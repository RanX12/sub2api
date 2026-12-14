package service

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/tidwall/gjson"
)

// Process-level atomic flags for Claude OAuth anti-ban policies in code paths
// that do not directly receive *config.Config (e.g. proxy expiry sweep, OAuth
// service, identity service, and usage fetcher). Default to false so upstream
// behavior stays untouched unless explicitly enabled in config.
var (
	claudeOAuthStrictProxyFlag        atomic.Bool
	claudeOAuthDisableCookieAuthFlag  atomic.Bool
	claudeOAuthPersistentIdentityFlag atomic.Bool
	claudeOAuthPassiveUsageOnlyFlag   atomic.Bool
	claudeOAuthStrictOfficialFlag     atomic.Bool
	claudeOAuthTLSDefaultFlag         atomic.Bool
	claudeOAuthMaxAccountsPerProxyVal atomic.Int64
)

// PublishClaudeAntiBanFlags publishes process-level Claude OAuth anti-ban flags from config.
func PublishClaudeAntiBanFlags(cfg *config.Config) {
	if cfg == nil {
		return
	}
	claudeOAuthStrictProxyFlag.Store(cfg.Gateway.ClaudeOAuthStrictProxy)
	claudeOAuthDisableCookieAuthFlag.Store(cfg.Gateway.ClaudeOAuthDisableCookieAuth)
	claudeOAuthPersistentIdentityFlag.Store(cfg.Gateway.ClaudeOAuthPersistentIdentity)
	claudeOAuthPassiveUsageOnlyFlag.Store(cfg.Gateway.ClaudeOAuthPassiveUsageOnly)
	claudeOAuthStrictOfficialFlag.Store(cfg.Gateway.ClaudeOAuthStrictOfficialClient)
	claudeOAuthTLSDefaultFlag.Store(cfg.Gateway.ClaudeOAuthTLSFingerprintEnabled)
	claudeOAuthMaxAccountsPerProxyVal.Store(int64(cfg.Gateway.MaxClaudeOAuthAccountsPerProxy))
}

func SetClaudeOAuthStrictProxyEnabled(enabled bool) {
	claudeOAuthStrictProxyFlag.Store(enabled)
}

func IsClaudeOAuthStrictProxyEnabled() bool {
	return claudeOAuthStrictProxyFlag.Load()
}

func ClaudeOAuthMaxAccountsPerProxy() int {
	return int(claudeOAuthMaxAccountsPerProxyVal.Load())
}

func SetClaudeOAuthDisableCookieAuthEnabled(enabled bool) {
	claudeOAuthDisableCookieAuthFlag.Store(enabled)
}

func IsClaudeOAuthDisableCookieAuthEnabled() bool {
	return claudeOAuthDisableCookieAuthFlag.Load()
}

func SetClaudeOAuthPersistentIdentityEnabled(enabled bool) {
	claudeOAuthPersistentIdentityFlag.Store(enabled)
}

func IsClaudeOAuthPersistentIdentityEnabled() bool {
	return claudeOAuthPersistentIdentityFlag.Load()
}

func SetClaudeOAuthPassiveUsageOnlyEnabled(enabled bool) {
	claudeOAuthPassiveUsageOnlyFlag.Store(enabled)
}

func IsClaudeOAuthPassiveUsageOnlyEnabled() bool {
	return claudeOAuthPassiveUsageOnlyFlag.Load()
}

func SetClaudeOAuthStrictOfficialClientEnabled(enabled bool) {
	claudeOAuthStrictOfficialFlag.Store(enabled)
}

func IsClaudeOAuthStrictOfficialClientEnabled() bool {
	return claudeOAuthStrictOfficialFlag.Load()
}

func IsClaudeOAuthTLSDefaultEnabled() bool {
	return claudeOAuthTLSDefaultFlag.Load()
}

// Persistent device identity keys stored in accounts.extra so device_id and
// OS/Arch/Runtime survive Redis restarts/evictions and cannot drift across users.
const (
	claudeFPExtraUserID         = "claude_user_id"
	claudeFPExtraOS             = "claude_fp_os"
	claudeFPExtraArch           = "claude_fp_arch"
	claudeFPExtraRuntime        = "claude_fp_runtime"
	claudeFPExtraRuntimeVersion = "claude_fp_runtime_version"
	claudeFPExtraSDKVersion     = "claude_fp_sdk_version"
	claudeFPExtraLocked         = "claude_fp_locked"
	claudeFPExtraUserAgent      = "claude_fp_user_agent"
)

type claudeDeviceProfilePreset struct {
	OS             string
	Arch           string
	Runtime        string
	RuntimeVersion string
	SDKVersion     string
}

// Realistic developer workstation profiles so multiple Claude OAuth accounts
// do not present an identical Linux/arm64/v24.3.0 cluster fingerprint.
var claudeDeviceProfilePresets = []claudeDeviceProfilePreset{
	{OS: "MacOS", Arch: "arm64", Runtime: "node", RuntimeVersion: "v22.14.0", SDKVersion: "0.94.0"},
	{OS: "MacOS", Arch: "arm64", Runtime: "node", RuntimeVersion: "v24.3.0", SDKVersion: "0.94.0"},
	{OS: "Linux", Arch: "x64", Runtime: "node", RuntimeVersion: "v22.14.0", SDKVersion: "0.94.0"},
	{OS: "Linux", Arch: "x64", Runtime: "node", RuntimeVersion: "v24.3.0", SDKVersion: "0.94.0"},
	{OS: "Windows", Arch: "x64", Runtime: "node", RuntimeVersion: "v22.14.0", SDKVersion: "0.94.0"},
	{OS: "MacOS", Arch: "x64", Runtime: "node", RuntimeVersion: "v22.14.0", SDKVersion: "0.94.0"},
}

var claudeHexDeviceIDRe = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)

func selectClaudeDeviceProfilePreset(seed string) claudeDeviceProfilePreset {
	if strings.TrimSpace(seed) == "" {
		return claudeDeviceProfilePresets[rand.IntN(len(claudeDeviceProfilePresets))]
	}
	sum := sha256.Sum256([]byte("claude-device-preset:" + seed))
	idx := binary.BigEndian.Uint64(sum[:8]) % uint64(len(claudeDeviceProfilePresets))
	return claudeDeviceProfilePresets[idx]
}

// EnsureClaudePersistentIdentityExtra populates missing persistent Claude device
// identity fields in extra and returns (updatedExtra, changed).
func EnsureClaudePersistentIdentityExtra(extra map[string]any, seed string) (map[string]any, bool) {
	var out map[string]any
	if extra != nil {
		out = maps.Clone(extra)
	} else {
		out = make(map[string]any, 8)
	}
	changed := false

	userID := strings.TrimSpace(fmt.Sprint(out[claudeFPExtraUserID]))
	if out[claudeFPExtraUserID] == nil || userID == "" || userID == "<nil>" {
		out[claudeFPExtraUserID] = generateClientID()
		changed = true
	}

	presetSeed := seed
	if presetSeed == "" {
		presetSeed = fmt.Sprint(out[claudeFPExtraUserID])
	}
	preset := selectClaudeDeviceProfilePreset(presetSeed)

	setIfMissing := func(key, val string) {
		if existing, ok := out[key]; !ok || existing == nil || strings.TrimSpace(fmt.Sprint(existing)) == "" {
			out[key] = val
			changed = true
		}
	}
	setIfMissing(claudeFPExtraOS, preset.OS)
	setIfMissing(claudeFPExtraArch, preset.Arch)
	setIfMissing(claudeFPExtraRuntime, preset.Runtime)
	setIfMissing(claudeFPExtraRuntimeVersion, preset.RuntimeVersion)
	setIfMissing(claudeFPExtraSDKVersion, preset.SDKVersion)

	if _, ok := out[claudeFPExtraLocked]; !ok {
		out[claudeFPExtraLocked] = true
		changed = true
	}

	return out, changed
}

// ExtractPersistedClaudeFingerprint builds a Fingerprint from accounts.extra when
// persistent identity fields exist. When persistent identity mode is enabled for a
// pre-existing account that lacks claude_user_id in Extra, derives a deterministic
// 64-hex device_id + heterogeneous OS/Arch/Runtime preset from account ID/UUID so
// Redis restarts or 48MB LRU eviction never rotate the account's device identity.
func ExtractPersistedClaudeFingerprint(account *Account) *Fingerprint {
	if account == nil || !account.IsAnthropicOAuthOrSetupToken() {
		return nil
	}
	deviceID := strings.TrimSpace(account.GetClaudeUserID())
	presetSeed := ""
	if deviceID == "" {
		if !IsClaudeOAuthPersistentIdentityEnabled() || account.ID <= 0 {
			return nil
		}
		// Derive solely from immutable account.ID so later account_uuid backfill never
		// rotates the account's device_id or OS/Arch preset mid-life.
		seedInput := fmt.Sprintf("claude-persistent-device:%d", account.ID)
		sum := sha256.Sum256([]byte(seedInput))
		deviceID = hex.EncodeToString(sum[:])
		presetSeed = seedInput
	} else {
		presetSeed = "claude-device:" + deviceID
	}
	df := defaultFingerprint()
	if presetSeed != "" {
		preset := selectClaudeDeviceProfilePreset(presetSeed)
		df.StainlessOS = preset.OS
		df.StainlessArch = preset.Arch
		df.StainlessRuntime = preset.Runtime
		df.StainlessRuntimeVersion = preset.RuntimeVersion
		df.StainlessPackageVersion = preset.SDKVersion
	}
	fp := &Fingerprint{
		ClientID:                deviceID,
		UserAgent:               df.UserAgent,
		StainlessLang:           df.StainlessLang,
		StainlessPackageVersion: df.StainlessPackageVersion,
		StainlessOS:             df.StainlessOS,
		StainlessArch:           df.StainlessArch,
		StainlessRuntime:        df.StainlessRuntime,
		StainlessRuntimeVersion: df.StainlessRuntimeVersion,
		UpdatedAt:               time.Now().Unix(),
	}
	if v := strings.TrimSpace(account.GetExtraString(claudeFPExtraUserAgent)); v != "" && isAcceptableFingerprintUserAgent(v) {
		fp.UserAgent, _ = floorClaudeCLIUserAgentVersion(v)
	}
	if v := strings.TrimSpace(account.GetExtraString(claudeFPExtraOS)); v != "" {
		fp.StainlessOS = v
	}
	if v := strings.TrimSpace(account.GetExtraString(claudeFPExtraArch)); v != "" {
		fp.StainlessArch = v
	}
	if v := strings.TrimSpace(account.GetExtraString(claudeFPExtraRuntime)); v != "" {
		fp.StainlessRuntime = v
	}
	if v := strings.TrimSpace(account.GetExtraString(claudeFPExtraRuntimeVersion)); v != "" {
		fp.StainlessRuntimeVersion = v
	}
	if v := strings.TrimSpace(account.GetExtraString(claudeFPExtraSDKVersion)); v != "" {
		fp.StainlessPackageVersion = v
	}
	return fp
}

// IsClaudeFingerprintLocked reports whether the account's OS/Arch/Runtime/SDK
// headers are locked against being mutated by incoming client headers.
func IsClaudeFingerprintLocked(account *Account) bool {
	if account == nil || !account.IsAnthropicOAuthOrSetupToken() {
		return false
	}
	if account.Extra != nil {
		if raw, ok := account.Extra[claudeFPExtraLocked]; ok {
			if locked, ok := raw.(bool); ok {
				return locked
			}
		}
	}
	return IsClaudeOAuthPersistentIdentityEnabled()
}

func isClaudeOAuthGuardedAccount(platform, accountType string, isShadow bool) bool {
	if isShadow {
		return false
	}
	return platform == PlatformAnthropic && (accountType == AccountTypeOAuth || accountType == AccountTypeSetupToken)
}

func isHTTPSProxyProtocol(protocol string) bool {
	return strings.EqualFold(strings.TrimSpace(protocol), "https")
}

func isClaudeOAuthStrictProxyEnabledForConfig(cfg *config.Config) bool {
	return cfg != nil && cfg.Gateway.ClaudeOAuthStrictProxy
}

// isClaudeOAuthTLSEffectivelyEnabled reports whether uTLS fingerprinting is
// active for a Claude OAuth account via explicit per-account setting or global default.
func isClaudeOAuthTLSEffectivelyEnabled(cfg *config.Config, account *Account) bool {
	if account == nil || !account.IsAnthropicOAuthOrSetupToken() {
		return false
	}
	if account.IsTLSFingerprintEnabled() {
		return true
	}
	if account.Extra != nil {
		if raw, exists := account.Extra["enable_tls_fingerprint"]; exists {
			if v, ok := raw.(bool); ok && !v {
				return false
			}
		}
	}
	if cfg != nil {
		return cfg.Gateway.ClaudeOAuthTLSFingerprintEnabled
	}
	return IsClaudeOAuthTLSDefaultEnabled()
}

// isClaudeOAuthBlockedByStrictProxy returns true when strict-proxy mode is active
// and this Claude OAuth/SetupToken account lacks an active, non-expired proxy
// (or uses an https:// proxy while uTLS is enabled, which silently drops uTLS).
func isClaudeOAuthBlockedByStrictProxy(cfg *config.Config, account *Account, now time.Time) bool {
	if !isClaudeOAuthStrictProxyEnabledForConfig(cfg) || account == nil {
		return false
	}
	if !isClaudeOAuthGuardedAccount(account.Platform, account.Type, account.IsCredentialShadow()) {
		return false
	}
	if !hasActiveUnexpiredProxy(account, now) {
		return true
	}
	if isClaudeOAuthTLSEffectivelyEnabled(cfg, account) && isHTTPSProxyProtocol(account.Proxy.Protocol) {
		return true
	}
	return false
}

// applyClaudeOAuthSafeDefaultsForCreate injects conservative anti-ban defaults for
// newly created Claude OAuth/SetupToken accounts unless explicitly overridden.
func applyClaudeOAuthSafeDefaultsForCreate(
	cfg *config.Config,
	input *CreateAccountInput,
	accountExtra map[string]any,
) map[string]any {
	if cfg == nil || input == nil {
		return accountExtra
	}
	if !isClaudeOAuthGuardedAccount(input.Platform, input.Type, false) {
		return accountExtra
	}

	if cfg.Gateway.ClaudeOAuthDefaultConcurrency > 0 && input.Concurrency <= 0 {
		input.Concurrency = cfg.Gateway.ClaudeOAuthDefaultConcurrency
	}

	needTLS := cfg.Gateway.ClaudeOAuthTLSFingerprintEnabled
	needMaxSessions := cfg.Gateway.ClaudeOAuthDefaultMaxSessions > 0
	needBaseRPM := cfg.Gateway.ClaudeOAuthDefaultBaseRPM > 0
	needPersistentID := cfg.Gateway.ClaudeOAuthPersistentIdentity
	if !needTLS && !needMaxSessions && !needBaseRPM && !needPersistentID {
		return accountExtra
	}

	var out map[string]any
	if accountExtra != nil {
		out = maps.Clone(accountExtra)
	} else {
		out = make(map[string]any, 10)
	}

	if needTLS {
		if _, exists := out["enable_tls_fingerprint"]; !exists {
			out["enable_tls_fingerprint"] = true
		}
	}
	if needMaxSessions {
		if _, exists := out["max_sessions"]; !exists {
			out["max_sessions"] = cfg.Gateway.ClaudeOAuthDefaultMaxSessions
		}
	}
	if needBaseRPM {
		if _, exists := out["base_rpm"]; !exists {
			out["base_rpm"] = cfg.Gateway.ClaudeOAuthDefaultBaseRPM
		}
	}
	if needPersistentID {
		out, _ = EnsureClaudePersistentIdentityExtra(out, input.Name)
	}
	return out
}

// validateClaudeOAuthProxyPolicy enforces strict proxy binding, uTLS-compatible
// proxy schemes (http/socks5/socks5h), and "1 account = 1 static residential IP"
// for Claude OAuth/SetupToken accounts during admin create/update operations.
func (s *adminServiceImpl) validateClaudeOAuthProxyPolicy(
	ctx context.Context,
	platform, accountType string,
	isShadow bool,
	excludeAccountID int64,
	proxyID *int64,
	tlsEnabled bool,
) error {
	if s == nil || s.cfg == nil {
		return nil
	}
	if !isClaudeOAuthGuardedAccount(platform, accountType, isShadow) {
		return nil
	}

	strictProxy := s.cfg.Gateway.ClaudeOAuthStrictProxy
	maxPerProxy := s.cfg.Gateway.MaxClaudeOAuthAccountsPerProxy
	if !strictProxy && maxPerProxy <= 0 {
		return nil
	}

	if proxyID == nil || *proxyID <= 0 {
		if strictProxy {
			return infraerrors.BadRequest(
				"CLAUDE_OAUTH_PROXY_REQUIRED",
				"Claude OAuth accounts must be bound to an active static residential proxy (direct VPS egress is disabled)",
			)
		}
		return nil
	}

	if s.proxyRepo == nil {
		return nil
	}

	proxy, err := s.proxyRepo.GetByID(ctx, *proxyID)
	if err != nil || proxy == nil {
		return infraerrors.BadRequest(
			"CLAUDE_OAUTH_PROXY_NOT_FOUND",
			"selected proxy does not exist",
		)
	}
	if strictProxy && (!proxy.IsActive() || proxy.IsExpired(time.Now())) {
		return infraerrors.BadRequest(
			"CLAUDE_OAUTH_PROXY_INACTIVE",
			fmt.Sprintf("selected proxy %q is inactive or expired and cannot be assigned to a Claude OAuth account", proxy.Name),
		)
	}
	if strictProxy && (tlsEnabled || s.cfg.Gateway.ClaudeOAuthTLSFingerprintEnabled) && isHTTPSProxyProtocol(proxy.Protocol) {
		return infraerrors.BadRequest(
			"CLAUDE_OAUTH_HTTPS_PROXY_UNSUPPORTED_FOR_UTLS",
			fmt.Sprintf("proxy %q uses https:// protocol which bypasses uTLS fingerprinting; use http:// or socks5:// / socks5h:// residential proxy instead", proxy.Name),
		)
	}

	if maxPerProxy > 0 {
		summaries, err := s.proxyRepo.ListAccountSummariesByProxyID(ctx, *proxyID)
		if err != nil {
			return err
		}
		boundCount := 0
		var conflictNames []string
		for _, acc := range summaries {
			if excludeAccountID > 0 && acc.ID == excludeAccountID {
				continue
			}
			if isClaudeOAuthGuardedAccount(acc.Platform, acc.Type, false) {
				boundCount++
				if len(conflictNames) < 3 {
					conflictNames = append(conflictNames, acc.Name)
				}
			}
		}
		if boundCount >= maxPerProxy {
			return infraerrors.BadRequest(
				"CLAUDE_OAUTH_PROXY_LIMIT_EXCEEDED",
				fmt.Sprintf(
					"proxy %q already binds %d Claude OAuth account(s) (%s); max allowed per proxy is %d to prevent IP cross-contamination and linked bans",
					proxy.Name, boundCount, strings.Join(conflictNames, ", "), maxPerProxy,
				),
			)
		}
	}

	return nil
}

// validateProxyDirectFallbackForClaude prevents setting fallback_mode=direct on a
// proxy currently bound to Claude OAuth accounts when strict-proxy mode is active.
func (s *adminServiceImpl) validateProxyDirectFallbackForClaude(ctx context.Context, proxyID int64, fallbackMode string) error {
	if s == nil || s.cfg == nil || !s.cfg.Gateway.ClaudeOAuthStrictProxy {
		return nil
	}
	if fallbackMode != FallbackModeDirect || s.proxyRepo == nil {
		return nil
	}
	summaries, err := s.proxyRepo.ListAccountSummariesByProxyID(ctx, proxyID)
	if err != nil {
		return err
	}
	for _, acc := range summaries {
		if isClaudeOAuthGuardedAccount(acc.Platform, acc.Type, false) {
			return infraerrors.BadRequest(
				"CLAUDE_OAUTH_DIRECT_FALLBACK_FORBIDDEN",
				fmt.Sprintf("cannot set fallback_mode=direct while Claude OAuth account %q is bound to this proxy", acc.Name),
			)
		}
	}
	return nil
}

// applyClaudeOAuthRequestJitter inserts a small randomized pacing delay (0..maxMs)
// before dispatching Claude OAuth requests to smooth bursty concurrency spikes.
func applyClaudeOAuthRequestJitter(ctx context.Context, cfg *config.Config, account *Account) error {
	if cfg == nil || account == nil || cfg.Gateway.ClaudeOAuthRequestJitterMaxMs <= 0 {
		return nil
	}
	if !account.IsAnthropicOAuthOrSetupToken() {
		return nil
	}
	delayMs := rand.IntN(cfg.Gateway.ClaudeOAuthRequestJitterMaxMs + 1)
	if delayMs <= 0 {
		return nil
	}
	timer := time.NewTimer(time.Duration(delayMs) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// isStrictOfficialClaudeCodeTraffic determines whether an incoming /v1/messages
// request originates from an official Claude Code client (CLI, VSCode extension,
// or JetBrains plugin). Unlike the permissive fallback used for mimicry, this
// check rejects third-party clients so they can never touch Claude OAuth accounts
// when ClaudeOAuthStrictOfficialClient is enabled.
func isStrictOfficialClaudeCodeTraffic(ctx context.Context, headers http.Header, body []byte, parsed *ParsedRequest) bool {
	if headers == nil {
		return false
	}
	ua := strings.TrimSpace(headers.Get("User-Agent"))
	if !claudeCodeUAPattern.MatchString(ua) {
		return false
	}

	// Connectivity probes (max_tokens=1) from official CC may omit X-App and system prompts.
	if gjson.GetBytes(body, "max_tokens").Int() == 1 {
		return true
	}
	if isMaxTokensOne, ok := IsMaxTokensOneHaikuRequestFromContext(ctx); ok && isMaxTokensOne {
		return true
	}

	// Official Claude Code (CLI / VSCode / JetBrains) sets x-app on regular traffic.
	if strings.TrimSpace(headers.Get("X-App")) == "" {
		return false
	}

	if strings.TrimSpace(headers.Get("anthropic-beta")) == "" {
		return false
	}

	metadataUserID := ""
	if parsed != nil {
		metadataUserID = parsed.MetadataUserID
	}
	if metadataUserID == "" {
		metadataUserID = gjson.GetBytes(body, "metadata.user_id").String()
	}
	if ParseMetadataUserID(metadataUserID) == nil {
		return false
	}

	// Fast path: official CC sends x-anthropic-billing-header with cc_entrypoint=...
	if systemHasBillingAttributionBlock(body) {
		return true
	}

	// Fallback: middleware validator already verified official CC system prompt / security monitor.
	if IsClaudeCodeClient(ctx) {
		return true
	}

	// Direct body check via ClaudeCodeValidator for routes where middleware didn't pre-set ctx.
	var bodyMap map[string]any
	if err := json.Unmarshal(body, &bodyMap); err == nil {
		v := NewClaudeCodeValidator()
		if v.hasClaudeCodeSystemPrompt(bodyMap) {
			return true
		}
	}
	return false
}

// --- Claude Passive Anti-Ban Risk Guard & Graduated Auto-Cooling ---

type claudeRiskSignal string

const (
	claudeRiskSignalThirdPartyWarning claudeRiskSignal = "third_party_warning"
	claudeRiskSignalForbidden         claudeRiskSignal = "forbidden"
	claudeRiskSignalImplicitRateLimit claudeRiskSignal = "implicit_rate_limit"
	claudeRiskSignalWAFChallenge      claudeRiskSignal = "waf_challenge"
)

const claudeRiskHealthyResetStreak = 8

type claudeRiskAccountState struct {
	events        map[claudeRiskSignal][]time.Time
	coolingStage  int
	lastCooledAt  time.Time
	cooldownUntil time.Time
	healthyStreak int
}

// ClaudeRiskGuard tracks passive anti-ban risk signals for Claude OAuth accounts
// and applies graduated temporary cooling (e.g. 2h -> 12h -> 48h) before Anthropic
// escalates anomalies to a permanent account ban.
type ClaudeRiskGuard struct {
	mu             sync.Mutex
	cfg            *config.Config
	accountRepo    AccountRepository
	runtimeBlocker AccountRuntimeBlocker
	states         map[int64]*claudeRiskAccountState
	nowFunc        func() time.Time
}

func NewClaudeRiskGuard(cfg *config.Config, accountRepo AccountRepository, runtimeBlocker AccountRuntimeBlocker) *ClaudeRiskGuard {
	return &ClaudeRiskGuard{
		cfg:            cfg,
		accountRepo:    accountRepo,
		runtimeBlocker: runtimeBlocker,
		states:         make(map[int64]*claudeRiskAccountState),
		nowFunc:        time.Now,
	}
}

func (g *ClaudeRiskGuard) isEnabled() bool {
	return g != nil && g.cfg != nil && g.cfg.Gateway.ClaudeRiskGuard.Enabled
}

func (g *ClaudeRiskGuard) windowDuration() time.Duration {
	mins := 60
	if g != nil && g.cfg != nil && g.cfg.Gateway.ClaudeRiskGuard.WindowMinutes > 0 {
		mins = g.cfg.Gateway.ClaudeRiskGuard.WindowMinutes
	}
	return time.Duration(mins) * time.Minute
}

func (g *ClaudeRiskGuard) thresholdFor(signal claudeRiskSignal) int {
	if g == nil || g.cfg == nil {
		return 0
	}
	rc := g.cfg.Gateway.ClaudeRiskGuard
	switch signal {
	case claudeRiskSignalThirdPartyWarning:
		return rc.ThirdPartyWarningThreshold
	case claudeRiskSignalForbidden:
		return rc.ForbiddenThreshold
	case claudeRiskSignalImplicitRateLimit:
		return rc.ImplicitRateLimitThreshold
	case claudeRiskSignalWAFChallenge:
		return rc.WAFChallengeThreshold
	default:
		return 0
	}
}

func (g *ClaudeRiskGuard) cooldownSteps() []int {
	if g != nil && g.cfg != nil && len(g.cfg.Gateway.ClaudeRiskGuard.CooldownStepsMinutes) > 0 {
		return g.cfg.Gateway.ClaudeRiskGuard.CooldownStepsMinutes
	}
	return []int{120, 720, 2880}
}

// RecordSuccess resets the graduated cooling stage only after sustained healthy
// traffic strictly *after* the most recent cooldown window has expired.
func (g *ClaudeRiskGuard) RecordSuccess(account *Account) {
	if !g.isEnabled() || account == nil || !account.IsAnthropicOAuthOrSetupToken() {
		return
	}
	now := g.nowFunc()
	g.mu.Lock()
	defer g.mu.Unlock()
	state, ok := g.states[account.ID]
	if !ok {
		return
	}
	if !state.cooldownUntil.IsZero() && now.Before(state.cooldownUntil) {
		return
	}
	state.healthyStreak++
	if state.healthyStreak >= claudeRiskHealthyResetStreak ||
		(!state.cooldownUntil.IsZero() && now.Sub(state.cooldownUntil) > 2*g.windowDuration() && state.healthyStreak >= 3) {
		state.coolingStage = 0
		state.healthyStreak = 0
	}
}

// RecordSignal records a Claude risk signal and cools the account when the configured
// threshold is reached within the sliding window. Returns true if cooling was triggered.
func (g *ClaudeRiskGuard) RecordSignal(ctx context.Context, account *Account, signal claudeRiskSignal, detail string) bool {
	if !g.isEnabled() || account == nil || !account.IsAnthropicOAuthOrSetupToken() {
		return false
	}
	threshold := g.thresholdFor(signal)
	if threshold <= 0 {
		return false
	}

	now := g.nowFunc()
	window := g.windowDuration()
	cutoff := now.Add(-window)

	g.mu.Lock()
	state, ok := g.states[account.ID]
	if !ok {
		state = &claudeRiskAccountState{
			events: make(map[claudeRiskSignal][]time.Time),
		}
		g.states[account.ID] = state
	}
	// Reset escalation stage if clean for >= 72h.
	if !state.lastCooledAt.IsZero() && now.Sub(state.lastCooledAt) > 72*time.Hour {
		state.coolingStage = 0
	}

	hist := state.events[signal]
	kept := hist[:0]
	for _, ts := range hist {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	state.events[signal] = kept
	count := len(kept)

	if count < threshold {
		g.mu.Unlock()
		return false
	}

	steps := g.cooldownSteps()
	stageIdx := state.coolingStage
	if stageIdx >= len(steps) {
		stageIdx = len(steps) - 1
	}
	cooldownMinutes := steps[stageIdx]
	until := now.Add(time.Duration(cooldownMinutes) * time.Minute)
	state.coolingStage++
	state.lastCooledAt = now
	state.cooldownUntil = until
	state.healthyStreak = 0
	state.events[signal] = nil
	g.mu.Unlock()

	reason := fmt.Sprintf(
		"claude_risk_guard: signal=%s count=%d/%d window=%dm stage=%d cooldown=%dm detail=%s",
		signal, count, threshold, int(window.Minutes()), stageIdx+1, cooldownMinutes, strings.TrimSpace(detail),
	)

	if g.runtimeBlocker != nil {
		g.runtimeBlocker.BlockAccountScheduling(account, until, "claude_risk_guard_"+string(signal))
	}
	if g.accountRepo != nil {
		bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := g.accountRepo.SetTempUnschedulable(bgCtx, account.ID, until, reason); err != nil {
			logger.LegacyPrintf("service.claude_risk", "account=%d failed to persist risk cooldown: %v", account.ID, err)
		}
	}

	logger.LegacyPrintf("service.claude_risk",
		"account=%d (%s) auto-cooled for %dm due to %s (%d/%d in %dm): %s",
		account.ID, account.Name, cooldownMinutes, signal, count, threshold, int(window.Minutes()), strings.TrimSpace(detail),
	)
	return true
}

// isClaudeThirdPartyWarning detects Anthropic's third-party client enforcement message
// on OAuth credentials (usually HTTP 403 or 400).
func isClaudeThirdPartyWarning(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	lower := strings.ToLower(string(body))
	return strings.Contains(lower, "third-party apps now draw from your extra usage") ||
		strings.Contains(lower, "not your plan limits") ||
		strings.Contains(lower, "only authorized for use with claude code") ||
		strings.Contains(lower, "credential is only authorized for use with claude code")
}

// isClaudeFatalBanMessage detects unambiguous Anthropic account ban/suspension errors
// that must immediately disable the account rather than cool down or retry.
func isClaudeFatalBanMessage(upstreamMsg string, body []byte) (string, bool) {
	combined := strings.ToLower(strings.TrimSpace(upstreamMsg) + " " + string(body))
	if combined == "" {
		return "", false
	}
	switch {
	case strings.Contains(combined, "organization has been disabled"):
		return "Organization disabled", true
	case strings.Contains(combined, "account has been suspended") || strings.Contains(combined, "account suspended"):
		return "Account suspended", true
	case strings.Contains(combined, "identity verification is required"):
		return "Identity verification required", true
	case strings.Contains(combined, "terms of service") && (strings.Contains(combined, "suspend") || strings.Contains(combined, "terminat") || strings.Contains(combined, "disabled") || strings.Contains(combined, "banned")):
		return "Terms of service suspension", true
	case strings.Contains(combined, "account has been terminated") || strings.Contains(combined, "account terminated"):
		return "Account terminated", true
	case strings.Contains(combined, "account has been banned") || strings.Contains(combined, "account banned"):
		return "Account banned", true
	default:
		return "", false
	}
}

// isClaudeWAFChallenge403 detects Cloudflare / edge WAF HTML or bot-block 403 pages
// that indicate proxy/edge friction rather than a banned Anthropic account.
func isClaudeWAFChallenge403(body []byte) bool {
	if isCloudflareBotBlockResponse(body) || isHTMLResponse(body) {
		return true
	}
	lower := strings.ToLower(string(body))
	return strings.Contains(lower, "just a moment") ||
		strings.Contains(lower, "attention required") ||
		strings.Contains(lower, "cf-chl-") ||
		strings.Contains(lower, "cloudflare")
}

// --- Native Claude Code Credentials + Device Profile Import ---

// NativeClaudeCredentialsImportInput represents the admin payload for importing
// official Claude Code CLI login files (~/.claude/.credentials.json + optional ~/.claude.json).
type NativeClaudeCredentialsImportInput struct {
	Name                 string  `json:"name"`
	Notes                *string `json:"notes"`
	ProxyID              *int64  `json:"proxy_id"`
	GroupIDs             []int64 `json:"group_ids"`
	Concurrency          int     `json:"concurrency"`
	Priority             int     `json:"priority"`
	AccountType          string  `json:"type"` // optional: "oauth" (default) or "setup-token"
	CredentialsJSON      string  `json:"credentials_json"`
	ClaudeJSON           string  `json:"claude_json"`
	DeviceOS             string  `json:"device_os"`
	DeviceArch           string  `json:"device_arch"`
	DeviceRuntimeVersion string  `json:"device_runtime_version"`
	DeviceSDKVersion     string  `json:"device_sdk_version"`
	DeviceUserAgent      string  `json:"device_user_agent"`
}

// ParsedNativeClaudeImport holds normalized credentials and persistent device extra
// parsed from official Claude Code CLI login files.
type ParsedNativeClaudeImport struct {
	AccountType string
	Credentials map[string]any
	Extra       map[string]any
	Email       string
}

type nativeClaudeCredentialsFile struct {
	ClaudeAiOAuth *struct {
		AccessToken      string   `json:"accessToken"`
		RefreshToken     string   `json:"refreshToken"`
		ExpiresAt        int64    `json:"expiresAt"` // milliseconds in official CLI, seconds also tolerated
		Scopes           []string `json:"scopes"`
		SubscriptionType string   `json:"subscriptionType"`
		RateLimitTier    string   `json:"rateLimitTier"`
	} `json:"claudeAiOauth"`
	// Also tolerate flat snake_case/camelCase exports
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresAt    int64  `json:"expires_at"`
	Scope        string `json:"scope"`
}

type nativeClaudeConfigFile struct {
	UserID       string `json:"userID"`
	OAuthAccount *struct {
		AccountUUID      string `json:"accountUuid"`
		EmailAddress     string `json:"emailAddress"`
		OrganizationUUID string `json:"organizationUuid"`
		OrganizationName string `json:"organizationName"`
	} `json:"oauthAccount"`
}

// ParseNativeClaudeCredentialsImport parses official Claude Code ~/.claude/.credentials.json
// and optional ~/.claude.json into Sub2API account credentials + persisted device profile.
func ParseNativeClaudeCredentialsImport(input *NativeClaudeCredentialsImportInput) (*ParsedNativeClaudeImport, error) {
	if input == nil {
		return nil, infraerrors.BadRequest("INVALID_IMPORT_INPUT", "import payload is required")
	}
	rawCreds := strings.TrimSpace(input.CredentialsJSON)
	if rawCreds == "" {
		return nil, infraerrors.BadRequest("CLAUDE_CREDENTIALS_REQUIRED", "credentials_json (~/.claude/.credentials.json) is required")
	}

	var credsFile nativeClaudeCredentialsFile
	if err := json.Unmarshal([]byte(rawCreds), &credsFile); err != nil {
		return nil, infraerrors.BadRequest("CLAUDE_CREDENTIALS_INVALID_JSON", fmt.Sprintf("failed to parse credentials_json: %v", err))
	}

	var accessToken, refreshToken, scope, subscriptionType, rateLimitTier string
	var rawExpiresAt int64
	if credsFile.ClaudeAiOAuth != nil {
		accessToken = strings.TrimSpace(credsFile.ClaudeAiOAuth.AccessToken)
		refreshToken = strings.TrimSpace(credsFile.ClaudeAiOAuth.RefreshToken)
		rawExpiresAt = credsFile.ClaudeAiOAuth.ExpiresAt
		scope = strings.TrimSpace(strings.Join(credsFile.ClaudeAiOAuth.Scopes, " "))
		subscriptionType = strings.TrimSpace(credsFile.ClaudeAiOAuth.SubscriptionType)
		rateLimitTier = strings.TrimSpace(credsFile.ClaudeAiOAuth.RateLimitTier)
	} else {
		accessToken = strings.TrimSpace(credsFile.AccessToken)
		refreshToken = strings.TrimSpace(credsFile.RefreshToken)
		rawExpiresAt = credsFile.ExpiresAt
		scope = strings.TrimSpace(credsFile.Scope)
	}

	if accessToken == "" {
		return nil, infraerrors.BadRequest("CLAUDE_ACCESS_TOKEN_MISSING", "credentials_json does not contain claudeAiOauth.accessToken or access_token")
	}

	// Normalize expiresAt: official Claude Code stores milliseconds (~1.7e12), Sub2API stores Unix seconds.
	expiresAtSec := rawExpiresAt
	if expiresAtSec > 1_000_000_000_000 {
		expiresAtSec = expiresAtSec / 1000
	}
	if expiresAtSec <= 0 {
		// Default to 8h from now if omitted
		expiresAtSec = time.Now().Add(8 * time.Hour).Unix()
	}

	accountType := strings.TrimSpace(input.AccountType)
	if accountType == "" {
		if scope == "user:inference" && refreshToken == "" {
			accountType = AccountTypeSetupToken
		} else {
			accountType = AccountTypeOAuth
		}
	}
	if accountType != AccountTypeOAuth && accountType != AccountTypeSetupToken {
		return nil, infraerrors.BadRequest("INVALID_CLAUDE_ACCOUNT_TYPE", "type must be 'oauth' or 'setup-token'")
	}

	credentials := map[string]any{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_at":   strconv.FormatInt(expiresAtSec, 10),
	}
	if refreshToken != "" {
		credentials["refresh_token"] = refreshToken
	}
	if scope != "" {
		credentials["scope"] = scope
	}

	extra := map[string]any{
		"enable_tls_fingerprint": true,
		claudeFPExtraLocked:      true,
		"claude_import_source":   "native_cli",
	}
	if subscriptionType != "" {
		extra["subscription_type"] = subscriptionType
	}
	if rateLimitTier != "" {
		extra["rate_limit_tier"] = rateLimitTier
	}

	email := ""
	if rawCfg := strings.TrimSpace(input.ClaudeJSON); rawCfg != "" {
		var cfgFile nativeClaudeConfigFile
		if err := json.Unmarshal([]byte(rawCfg), &cfgFile); err != nil {
			return nil, infraerrors.BadRequest("CLAUDE_CONFIG_INVALID_JSON", fmt.Sprintf("failed to parse claude_json: %v", err))
		}
		if uid := strings.TrimSpace(cfgFile.UserID); uid != "" {
			if !claudeHexDeviceIDRe.MatchString(uid) {
				return nil, infraerrors.BadRequest("CLAUDE_INVALID_DEVICE_ID", "claude_json userID must be a 64-character hex string")
			}
			extra[claudeFPExtraUserID] = strings.ToLower(uid)
		}
		if cfgFile.OAuthAccount != nil {
			if v := strings.TrimSpace(cfgFile.OAuthAccount.AccountUUID); v != "" {
				extra["account_uuid"] = v
			}
			if v := strings.TrimSpace(cfgFile.OAuthAccount.OrganizationUUID); v != "" {
				extra["org_uuid"] = v
			}
			if v := strings.TrimSpace(cfgFile.OAuthAccount.EmailAddress); v != "" {
				extra["email_address"] = v
				email = v
			}
		}
	}

	if v := strings.TrimSpace(input.DeviceOS); v != "" {
		extra[claudeFPExtraOS] = v
	}
	if v := strings.TrimSpace(input.DeviceArch); v != "" {
		extra[claudeFPExtraArch] = v
	}
	if v := strings.TrimSpace(input.DeviceRuntimeVersion); v != "" {
		extra[claudeFPExtraRuntimeVersion] = v
	}
	if v := strings.TrimSpace(input.DeviceSDKVersion); v != "" {
		extra[claudeFPExtraSDKVersion] = v
	}
	if v := strings.TrimSpace(input.DeviceUserAgent); v != "" && isAcceptableFingerprintUserAgent(v) {
		extra[claudeFPExtraUserAgent], _ = floorClaudeCLIUserAgentVersion(v)
	}

	// Fill any remaining device profile fields cleanly (preserving native userID/OS/Arch if supplied).
	seed := strings.TrimSpace(input.Name)
	if seed == "" {
		seed = email
	}
	extra, _ = EnsureClaudePersistentIdentityExtra(extra, seed)

	return &ParsedNativeClaudeImport{
		AccountType: accountType,
		Credentials: credentials,
		Extra:       extra,
		Email:       email,
	}, nil
}

// buildClaudeAccountTestPayload constructs an official-looking Claude Code test
// request payload using the account's persisted device_id, account_uuid, and
// billing attribution block (instead of a random legacy test payload).
func buildClaudeAccountTestPayload(account *Account, fp *Fingerprint, modelID string) (map[string]any, string, error) {
	ua := claude.DefaultUserAgent()
	if fp != nil && strings.TrimSpace(fp.UserAgent) != "" {
		ua = fp.UserAgent
	}
	cliVersion := ExtractCLIVersion(ua)
	if cliVersion == "" {
		cliVersion = claude.EffectiveCLIVersion()
	}

	deviceID := ""
	if fp != nil && strings.TrimSpace(fp.ClientID) != "" {
		deviceID = fp.ClientID
	}
	if deviceID == "" && account != nil {
		deviceID = strings.TrimSpace(account.GetClaudeUserID())
	}
	if deviceID == "" {
		deviceID = generateClientID()
	}
	accountUUID := ""
	if account != nil {
		accountUUID = strings.TrimSpace(account.GetExtraString("account_uuid"))
	}
	sessionID := generateRandomUUID()
	metadataUserID := FormatMetadataUserID(deviceID, accountUUID, sessionID, cliVersion)

	payload := map[string]any{
		"model": modelID,
		"messages": []map[string]any{
			{
				"role": "user",
				"content": []map[string]any{
					{
						"type": "text",
						"text": "hi",
						"cache_control": map[string]string{
							"type": "ephemeral",
						},
					},
				},
			},
		},
		"max_tokens": 1024,
		"stream":     true,
		"metadata": map[string]string{
			"user_id": metadataUserID,
		},
	}
	if !claude.RejectsTemperature(modelID) {
		payload["temperature"] = 1
	}

	// Build billing attribution block matching the first user message ("hi") and CLI version.
	rawForFP, _ := json.Marshal(payload)
	billingText, err := buildBillingAttributionText(rawForFP, cliVersion)
	if err != nil {
		return nil, "", err
	}
	payload["system"] = []map[string]any{
		{
			"type": "text",
			"text": billingText,
		},
		{
			"type": "text",
			"text": claudeCodeSystemPrompt,
			"cache_control": map[string]string{
				"type": "ephemeral",
			},
		},
	}
	return payload, ua, nil
}
