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
	"net/url"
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
	claudeOAuthStrictProxyFlag              atomic.Bool
	claudeOAuthDisableCookieAuthFlag        atomic.Bool
	claudeOAuthPersistentIdentityFlag       atomic.Bool
	claudeOAuthPassiveUsageOnlyFlag         atomic.Bool
	claudeOAuthStrictOfficialFlag           atomic.Bool
	claudeOAuthTLSDefaultFlag               atomic.Bool
	claudeOAuthBlockCrossAccountHistoryFlag atomic.Bool
	claudeOAuthStrictLocalCacheGuardFlag    atomic.Bool
	claudeOAuthDisableSideChannelProbesFlag atomic.Bool
	claudeOAuthEnforceRuntimeLimitsFlag     atomic.Bool
	claudeOAuthMaxAccountsPerProxyVal       atomic.Int64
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
	claudeOAuthBlockCrossAccountHistoryFlag.Store(cfg.Gateway.ClaudeOAuthBlockCrossAccountHistory)
	claudeOAuthStrictLocalCacheGuardFlag.Store(cfg.Gateway.ClaudeOAuthStrictLocalCacheGuard)
	claudeOAuthDisableSideChannelProbesFlag.Store(cfg.Gateway.ClaudeOAuthDisableSideChannelProbes)
	claudeOAuthEnforceRuntimeLimitsFlag.Store(cfg.Gateway.ClaudeOAuthEnforceRuntimeLimits)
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

func SetClaudeOAuthBlockCrossAccountHistoryEnabled(enabled bool) {
	claudeOAuthBlockCrossAccountHistoryFlag.Store(enabled)
}

func IsClaudeOAuthBlockCrossAccountHistoryEnabled() bool {
	return claudeOAuthBlockCrossAccountHistoryFlag.Load()
}

func SetClaudeOAuthStrictLocalCacheGuardEnabled(enabled bool) {
	claudeOAuthStrictLocalCacheGuardFlag.Store(enabled)
}

func IsClaudeOAuthStrictLocalCacheGuardEnabled() bool {
	return claudeOAuthStrictLocalCacheGuardFlag.Load()
}

func SetClaudeOAuthDisableSideChannelProbesEnabled(enabled bool) {
	claudeOAuthDisableSideChannelProbesFlag.Store(enabled)
}

func IsClaudeOAuthDisableSideChannelProbesEnabled() bool {
	return claudeOAuthDisableSideChannelProbesFlag.Load()
}

func SetClaudeOAuthEnforceRuntimeLimitsEnabled(enabled bool) {
	claudeOAuthEnforceRuntimeLimitsFlag.Store(enabled)
}

func IsClaudeOAuthEnforceRuntimeLimitsEnabled() bool {
	return claudeOAuthEnforceRuntimeLimitsFlag.Load()
}

// redactProxyURLForLog removes embedded proxy credentials (user:pass@) before writing logs.
func redactProxyURLForLog(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "<invalid-proxy-url>"
	}
	if u.User != nil {
		u.User = nil
	}
	return u.String()
}

// Persistent device identity keys stored in accounts.extra so device_id and
// OS/Arch/Runtime/App/UASuffix survive Redis restarts/evictions and cannot drift across users.
const (
	claudeFPExtraUserID         = "claude_user_id"
	claudeFPExtraOS             = "claude_fp_os"
	claudeFPExtraArch           = "claude_fp_arch"
	claudeFPExtraRuntime        = "claude_fp_runtime"
	claudeFPExtraRuntimeVersion = "claude_fp_runtime_version"
	claudeFPExtraSDKVersion     = "claude_fp_sdk_version"
	claudeFPExtraLocked         = "claude_fp_locked"
	claudeFPExtraUserAgent      = "claude_fp_user_agent"
	claudeFPExtraApp            = "claude_fp_app"
	claudeFPExtraUASuffix       = "claude_fp_ua_suffix"
)

type claudeDeviceProfilePreset struct {
	OS             string
	Arch           string
	Runtime        string
	RuntimeVersion string
	SDKVersion     string
	App            string
	UASuffix       string
}

// Realistic developer workstation profiles aligned with the built-in Node.js 24.x
// OpenSSL 3.5 uTLS stack so X-Stainless-Runtime-Version never contradicts JA3/JA4.
var claudeDeviceProfilePresets = []claudeDeviceProfilePreset{
	{OS: "MacOS", Arch: "arm64", Runtime: "node", RuntimeVersion: "v24.3.0", SDKVersion: "0.94.0", App: "cli", UASuffix: "(external, cli)"},
	{OS: "MacOS", Arch: "arm64", Runtime: "node", RuntimeVersion: "v24.2.0", SDKVersion: "0.94.0", App: "cli", UASuffix: "(external, cli)"},
	{OS: "Linux", Arch: "x64", Runtime: "node", RuntimeVersion: "v24.3.0", SDKVersion: "0.94.0", App: "cli", UASuffix: "(external, cli)"},
	{OS: "Linux", Arch: "x64", Runtime: "node", RuntimeVersion: "v24.1.0", SDKVersion: "0.94.0", App: "cli", UASuffix: "(external, cli)"},
	{OS: "Windows", Arch: "x64", Runtime: "node", RuntimeVersion: "v24.2.0", SDKVersion: "0.94.0", App: "cli", UASuffix: "(external, cli)"},
	{OS: "MacOS", Arch: "x64", Runtime: "node", RuntimeVersion: "v24.1.0", SDKVersion: "0.94.0", App: "cli", UASuffix: "(external, cli)"},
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
	setIfMissing(claudeFPExtraApp, preset.App)
	setIfMissing(claudeFPExtraUASuffix, preset.UASuffix)

	if _, ok := out[claudeFPExtraLocked]; !ok {
		out[claudeFPExtraLocked] = true
		changed = true
	}

	return out, changed
}

// extractClaudeUASuffix returns the trailing parenthetical/client descriptor from a
// claude-cli UA (e.g. "(external, cli)" from "claude-cli/2.1.321 (external, cli)").
func extractClaudeUASuffix(ua string) string {
	trimmed := strings.TrimSpace(ua)
	idx := strings.IndexByte(trimmed, ' ')
	if idx <= 0 {
		return ""
	}
	return strings.TrimSpace(trimmed[idx+1:])
}

// upgradeClaudeUAVersionPreservingSuffix replaces only the semver in cachedUA with
// incomingUA's semver while preserving the account's locked client suffix (e.g. "(external, cli)").
func upgradeClaudeUAVersionPreservingSuffix(cachedUA, incomingUA, lockedSuffix string) string {
	incomingVer := ExtractCLIVersion(incomingUA)
	if incomingVer == "" {
		return cachedUA
	}
	suffix := strings.TrimSpace(lockedSuffix)
	if suffix == "" {
		suffix = extractClaudeUASuffix(cachedUA)
	}
	if suffix == "" {
		suffix = "(external, cli)"
	}
	return claudeCLIUserAgentProduct + "/" + incomingVer + " " + suffix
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
		App:                     "cli",
		UASuffix:                "(external, cli)",
		UpdatedAt:               time.Now().Unix(),
	}
	if v := strings.TrimSpace(account.GetExtraString(claudeFPExtraApp)); v != "" {
		fp.App = v
	}
	if v := strings.TrimSpace(account.GetExtraString(claudeFPExtraUASuffix)); v != "" {
		fp.UASuffix = v
	}
	if v := strings.TrimSpace(account.GetExtraString(claudeFPExtraUserAgent)); v != "" && isAcceptableFingerprintUserAgent(v) {
		fp.UserAgent, _ = floorClaudeCLIUserAgentVersion(v)
		if sfx := extractClaudeUASuffix(fp.UserAgent); sfx != "" && strings.TrimSpace(account.GetExtraString(claudeFPExtraUASuffix)) == "" {
			fp.UASuffix = sfx
		}
	} else if fp.UASuffix != "" {
		fp.UserAgent = upgradeClaudeUAVersionPreservingSuffix(fp.UserAgent, fp.UserAgent, fp.UASuffix)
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
// and this Claude OAuth/SetupToken account lacks an active, non-expired proxy,
// enables custom_base_url (which bypasses transport proxy & leaks credentials),
// or uses an https:// proxy while uTLS is enabled (which silently drops uTLS).
func isClaudeOAuthBlockedByStrictProxy(cfg *config.Config, account *Account, now time.Time) bool {
	if account == nil {
		return false
	}
	if !isClaudeOAuthGuardedAccount(account.Platform, account.Type, account.IsCredentialShadow()) {
		return false
	}
	// Unconditionally block custom_base_url for Claude OAuth/SetupToken accounts:
	// custom relay mode bypasses transport proxy and leaks OAuth Bearer + proxy credentials in URL query.
	if account.IsCustomBaseURLEnabled() {
		return true
	}
	strict := isClaudeOAuthStrictProxyEnabledForConfig(cfg)
	if !strict && cfg == nil {
		strict = IsClaudeOAuthStrictProxyEnabled()
	}
	if !strict {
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

// Effective runtime ceilings for Claude OAuth accounts when claude_oauth_enforce_runtime_limits
// is enabled (so pre-existing accounts also inherit safe anti-ban bounds).
func effectiveClaudeOAuthConcurrency(cfg *config.Config, account *Account) int {
	if account == nil {
		return 0
	}
	conc := account.Concurrency
	if cfg != nil && cfg.Gateway.ClaudeOAuthEnforceRuntimeLimits &&
		cfg.Gateway.ClaudeOAuthDefaultConcurrency > 0 &&
		account.IsAnthropicOAuthOrSetupToken() {
		if conc <= 0 || conc > cfg.Gateway.ClaudeOAuthDefaultConcurrency {
			return cfg.Gateway.ClaudeOAuthDefaultConcurrency
		}
	}
	return conc
}

func effectiveClaudeOAuthLoadFactor(cfg *config.Config, account *Account) int {
	if account == nil {
		return 0
	}
	lf := account.EffectiveLoadFactor()
	if cfg != nil && cfg.Gateway.ClaudeOAuthEnforceRuntimeLimits &&
		account.IsAnthropicOAuthOrSetupToken() {
		effConc := effectiveClaudeOAuthConcurrency(cfg, account)
		if effConc > 0 && (lf <= 0 || lf > effConc) {
			return effConc
		}
	}
	return lf
}

func effectiveClaudeOAuthMaxSessions(cfg *config.Config, account *Account) int {
	if account == nil {
		return 0
	}
	maxSess := account.GetMaxSessions()
	if cfg != nil && cfg.Gateway.ClaudeOAuthEnforceRuntimeLimits &&
		cfg.Gateway.ClaudeOAuthDefaultMaxSessions > 0 &&
		account.IsAnthropicOAuthOrSetupToken() {
		if maxSess <= 0 || maxSess > cfg.Gateway.ClaudeOAuthDefaultMaxSessions {
			return cfg.Gateway.ClaudeOAuthDefaultMaxSessions
		}
	}
	return maxSess
}

func effectiveClaudeOAuthBaseRPM(cfg *config.Config, account *Account) int {
	if account == nil {
		return 0
	}
	baseRPM := account.GetBaseRPM()
	if cfg != nil && cfg.Gateway.ClaudeOAuthEnforceRuntimeLimits &&
		cfg.Gateway.ClaudeOAuthDefaultBaseRPM > 0 &&
		account.IsAnthropicOAuthOrSetupToken() {
		if baseRPM <= 0 || baseRPM > cfg.Gateway.ClaudeOAuthDefaultBaseRPM {
			return cfg.Gateway.ClaudeOAuthDefaultBaseRPM
		}
	}
	return baseRPM
}

var claudeProxyPolicyBindMu sync.Mutex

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
	if s == nil {
		return nil
	}
	return validateClaudeOAuthProxyPolicyWithRepo(ctx, s.cfg, s.proxyRepo, platform, accountType, isShadow, excludeAccountID, proxyID, tlsEnabled)
}

func validateClaudeOAuthProxyPolicyWithRepo(
	ctx context.Context,
	cfg *config.Config,
	proxyRepo ProxyRepository,
	platform, accountType string,
	isShadow bool,
	excludeAccountID int64,
	proxyID *int64,
	tlsEnabled bool,
) error {
	if cfg == nil {
		return nil
	}
	if !isClaudeOAuthGuardedAccount(platform, accountType, isShadow) {
		return nil
	}

	strictProxy := cfg.Gateway.ClaudeOAuthStrictProxy
	maxPerProxy := cfg.Gateway.MaxClaudeOAuthAccountsPerProxy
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

	if proxyRepo == nil {
		return nil
	}

	proxy, err := proxyRepo.GetByID(ctx, *proxyID)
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
	if strictProxy && (tlsEnabled || cfg.Gateway.ClaudeOAuthTLSFingerprintEnabled) && isHTTPSProxyProtocol(proxy.Protocol) {
		return infraerrors.BadRequest(
			"CLAUDE_OAUTH_HTTPS_PROXY_UNSUPPORTED_FOR_UTLS",
			fmt.Sprintf("proxy %q uses https:// protocol which bypasses uTLS fingerprinting; use http:// or socks5:// / socks5h:// residential proxy instead", proxy.Name),
		)
	}

	if maxPerProxy > 0 {
		summaries, err := proxyRepo.ListAccountSummariesByProxyID(ctx, *proxyID)
		if err != nil {
			return err
		}
		boundCount := 0
		var conflictNames []string
		seenAccountIDs := make(map[int64]struct{}, len(summaries))
		for _, acc := range summaries {
			if excludeAccountID > 0 && acc.ID == excludeAccountID {
				continue
			}
			if isClaudeOAuthGuardedAccount(acc.Platform, acc.Type, false) {
				seenAccountIDs[acc.ID] = struct{}{}
				boundCount++
				if len(conflictNames) < 3 {
					conflictNames = append(conflictNames, acc.Name)
				}
			}
		}
		// Also detect duplicate proxy records sharing the exact same exit endpoint
		// (protocol + host + port + username) so multiple proxy rows pointing to the
		// same static residential IP cannot bypass the 1-account-per-IP cap.
		if allProxies, listErr := proxyRepo.ListActive(ctx); listErr == nil {
			targetEndpoint := normalizedProxyExitKey(proxy)
			for i := range allProxies {
				other := &allProxies[i]
				if other.ID == proxy.ID || normalizedProxyExitKey(other) != targetEndpoint {
					continue
				}
				otherSummaries, sumErr := proxyRepo.ListAccountSummariesByProxyID(ctx, other.ID)
				if sumErr != nil {
					continue
				}
				for _, acc := range otherSummaries {
					if excludeAccountID > 0 && acc.ID == excludeAccountID {
						continue
					}
					if _, dup := seenAccountIDs[acc.ID]; dup {
						continue
					}
					if isClaudeOAuthGuardedAccount(acc.Platform, acc.Type, false) {
						seenAccountIDs[acc.ID] = struct{}{}
						boundCount++
						if len(conflictNames) < 3 {
							conflictNames = append(conflictNames, fmt.Sprintf("%s@%s", acc.Name, other.Name))
						}
					}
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

func normalizedProxyExitKey(p *Proxy) string {
	if p == nil {
		return ""
	}
	return fmt.Sprintf("%s://%s@%s:%d",
		strings.ToLower(strings.TrimSpace(p.Protocol)),
		strings.TrimSpace(p.Username),
		strings.ToLower(strings.TrimSpace(p.Host)),
		p.Port,
	)
}

func validateClaudeOAuthCustomBaseURLForbidden(_ *config.Config, platform, accountType string, extra map[string]any) error {
	if !isClaudeOAuthGuardedAccount(platform, accountType, false) {
		return nil
	}
	if extra == nil {
		return nil
	}
	if raw, ok := extra["custom_base_url_enabled"]; ok {
		if enabled, ok := raw.(bool); ok && enabled {
			return infraerrors.BadRequest(
				"CLAUDE_OAUTH_CUSTOM_BASE_URL_FORBIDDEN",
				"custom_base_url is forbidden for Claude OAuth accounts (it bypasses transport proxy and exposes OAuth bearer + proxy credentials)",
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

// --- Claude Human-Like Request Pacing & Session Cadence Shaping ---

type claudeHumanAccountPacingState struct {
	lastUserMsgAt   time.Time
	lastAnyDispatch time.Time
	newSessions     map[string]time.Time // sessionID -> firstSeenAt within sliding 1h window
}

type claudeHumanPacer struct {
	mu      sync.Mutex
	states  map[int64]*claudeHumanAccountPacingState
	nowFunc func() time.Time
}

var defaultClaudeHumanPacer = &claudeHumanPacer{
	states:  make(map[int64]*claudeHumanAccountPacingState),
	nowFunc: time.Now,
}

// triangularRandomMs returns a bell-like non-uniform random delay in [minMs, maxMs]
// (average of two uniform samples), which looks much more human than flat uniform noise.
func triangularRandomMs(minMs, maxMs int) int {
	if maxMs <= 0 {
		return 0
	}
	if minMs < 0 {
		minMs = 0
	}
	if minMs >= maxMs {
		return minMs
	}
	span := maxMs - minMs
	a := rand.IntN(span + 1)
	b := rand.IntN(span + 1)
	return minMs + (a+b)/2
}

// CanAcceptNewSession checks whether a Claude OAuth account has hourly new-session
// headroom for a brand-new session_id (existing sessions always pass).
func (p *claudeHumanPacer) CanAcceptNewSession(cfg *config.Config, account *Account, sessionID string) bool {
	if p == nil || cfg == nil || account == nil || !account.IsAnthropicOAuthOrSetupToken() {
		return true
	}
	hp := cfg.Gateway.ClaudeOAuthHumanPacing
	if !hp.Enabled || hp.MaxNewSessionsPerHour <= 0 {
		return true
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return true
	}
	now := p.nowFunc()
	cutoff := now.Add(-time.Hour)

	p.mu.Lock()
	defer p.mu.Unlock()
	st, ok := p.states[account.ID]
	if !ok || st.newSessions == nil {
		return true
	}
	for sid, ts := range st.newSessions {
		if ts.Before(cutoff) {
			delete(st.newSessions, sid)
		}
	}
	if _, exists := st.newSessions[sessionID]; exists {
		return true
	}
	return len(st.newSessions) < hp.MaxNewSessionsPerHour
}

// RecordSessionSeen registers a session_id against the account's 1h sliding window.
func (p *claudeHumanPacer) RecordSessionSeen(cfg *config.Config, account *Account, sessionID string) {
	if p == nil || cfg == nil || account == nil || !account.IsAnthropicOAuthOrSetupToken() {
		return
	}
	if !cfg.Gateway.ClaudeOAuthHumanPacing.Enabled {
		return
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return
	}
	now := p.nowFunc()
	cutoff := now.Add(-time.Hour)

	p.mu.Lock()
	defer p.mu.Unlock()
	st, ok := p.states[account.ID]
	if !ok {
		st = &claudeHumanAccountPacingState{newSessions: make(map[string]time.Time)}
		p.states[account.ID] = st
	}
	if st.newSessions == nil {
		st.newSessions = make(map[string]time.Time)
	}
	for sid, ts := range st.newSessions {
		if ts.Before(cutoff) {
			delete(st.newSessions, sid)
		}
	}
	if _, exists := st.newSessions[sessionID]; !exists {
		st.newSessions[sessionID] = now
	}
}

// PaceBeforeDispatch enforces human-like request cadence for Claude OAuth traffic:
//   - Real user turns: minimum spacing since last user turn + triangular human jitter.
//   - Automated tool_result / agent turns: lighter realistic local-tool execution jitter.
//   - Falls back to legacy ClaudeOAuthRequestJitterMaxMs if human pacing is disabled.
func (p *claudeHumanPacer) PaceBeforeDispatch(ctx context.Context, cfg *config.Config, account *Account, isRealUserTurn bool, isProbe bool) error {
	if cfg == nil || account == nil || !account.IsAnthropicOAuthOrSetupToken() {
		return nil
	}
	hp := cfg.Gateway.ClaudeOAuthHumanPacing
	if !hp.Enabled {
		return applyClaudeOAuthRequestJitter(ctx, cfg, account)
	}
	if isProbe {
		return nil
	}

	var waitDuration time.Duration
	now := p.nowFunc()

	p.mu.Lock()
	st, ok := p.states[account.ID]
	if !ok {
		st = &claudeHumanAccountPacingState{newSessions: make(map[string]time.Time)}
		p.states[account.ID] = st
	}
	if isRealUserTurn {
		jitterMs := triangularRandomMs(hp.UserTurnJitterMinMs, hp.UserTurnJitterMaxMs)
		target := now.Add(time.Duration(jitterMs) * time.Millisecond)
		if hp.MinUserMessageIntervalMs > 0 && !st.lastUserMsgAt.IsZero() {
			minNext := st.lastUserMsgAt.Add(time.Duration(hp.MinUserMessageIntervalMs) * time.Millisecond)
			if minNext.After(target) {
				// Add slight extra randomness on top of the floor so intervals aren't clockwork-exact.
				extra := triangularRandomMs(30, 180)
				target = minNext.Add(time.Duration(extra) * time.Millisecond)
			}
		}
		waitDuration = target.Sub(now)
		st.lastUserMsgAt = target
		st.lastAnyDispatch = target
	} else {
		jitterMs := triangularRandomMs(hp.ToolTurnJitterMinMs, hp.ToolTurnJitterMaxMs)
		target := now.Add(time.Duration(jitterMs) * time.Millisecond)
		// Avoid two requests on the same account firing within the exact same millisecond.
		if !st.lastAnyDispatch.IsZero() && target.Sub(st.lastAnyDispatch) < 50*time.Millisecond {
			target = st.lastAnyDispatch.Add(time.Duration(50+rand.IntN(60)) * time.Millisecond)
		}
		waitDuration = target.Sub(now)
		st.lastAnyDispatch = target
	}
	p.mu.Unlock()

	if waitDuration <= 0 {
		return nil
	}
	// Cap maximum pacing wait so stalled bursts cannot hold client connections excessively.
	if waitDuration > 8*time.Second {
		waitDuration = 8 * time.Second
	}
	timer := time.NewTimer(waitDuration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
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
	claudeRiskSignalTokenConflict     claudeRiskSignal = "token_conflict"
)

const claudeRiskHealthyResetStreak = 8

var (
	claudeRiskStageRe = regexp.MustCompile(`\bstage=(\d+)\b`)

	// Process-level fast-path runtime block registry for Claude accounts.
	// Unlike OpenAIGatewayService.BlockAccountScheduling (which ignores Anthropic),
	// this registry immediately blocks scheduling & forwarding on the local node
	// even if DB persistence fails or scheduler_outbox propagation lags.
	claudeRuntimeBlockMu    sync.RWMutex
	claudeRuntimeBlockUntil = make(map[int64]time.Time)
)

// BlockClaudeAccountRuntime immediately blocks scheduling/forwarding for a Claude account locally.
func BlockClaudeAccountRuntime(accountID int64, until time.Time) {
	if accountID <= 0 || until.IsZero() {
		return
	}
	claudeRuntimeBlockMu.Lock()
	if existing, ok := claudeRuntimeBlockUntil[accountID]; !ok || until.After(existing) {
		claudeRuntimeBlockUntil[accountID] = until
	}
	claudeRuntimeBlockMu.Unlock()
}

// ClearClaudeAccountRuntimeBlock removes a local fast-path block for a Claude account.
func ClearClaudeAccountRuntimeBlock(accountID int64) {
	if accountID <= 0 {
		return
	}
	claudeRuntimeBlockMu.Lock()
	delete(claudeRuntimeBlockUntil, accountID)
	claudeRuntimeBlockMu.Unlock()
}

// IsClaudeAccountRuntimeBlocked reports whether a Claude account is currently fast-path blocked locally.
func IsClaudeAccountRuntimeBlocked(accountID int64, now time.Time) bool {
	if accountID <= 0 {
		return false
	}
	claudeRuntimeBlockMu.RLock()
	until, ok := claudeRuntimeBlockUntil[accountID]
	claudeRuntimeBlockMu.RUnlock()
	if !ok {
		return false
	}
	if !now.Before(until) {
		claudeRuntimeBlockMu.Lock()
		if cur, exists := claudeRuntimeBlockUntil[accountID]; exists && !now.Before(cur) {
			delete(claudeRuntimeBlockUntil, accountID)
		}
		claudeRuntimeBlockMu.Unlock()
		return false
	}
	return true
}

// IsRiskGuardCooldownReason reports whether a temp-unschedulable reason was placed by
// ClaudeRiskGuard or OpenAIDegradationGuard and must not be auto-cleared by routine tests/refreshes.
func IsRiskGuardCooldownReason(reason string) bool {
	trimmed := strings.TrimSpace(reason)
	return strings.HasPrefix(trimmed, "claude_risk_guard:") ||
		strings.HasPrefix(trimmed, "openai_degradation_guard:")
}

func parseClaudeRiskStageFromReason(reason string) int {
	if !strings.HasPrefix(strings.TrimSpace(reason), "claude_risk_guard:") {
		return 0
	}
	m := claudeRiskStageRe.FindStringSubmatch(reason)
	if len(m) < 2 {
		return 0
	}
	stage, err := strconv.Atoi(m[1])
	if err != nil || stage <= 0 {
		return 0
	}
	return stage
}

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
	mu               sync.Mutex
	cfg              *config.Config
	accountRepo      AccountRepository
	runtimeBlocker   AccountRuntimeBlocker
	tempUnschedCache TempUnschedCache
	states           map[int64]*claudeRiskAccountState
	nowFunc          func() time.Time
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

func (g *ClaudeRiskGuard) SetTempUnschedCache(cache TempUnschedCache) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.tempUnschedCache = cache
	g.mu.Unlock()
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
	case claudeRiskSignalTokenConflict:
		if rc.TokenConflictThreshold > 0 {
			return rc.TokenConflictThreshold
		}
		return 1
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
		// Restore prior escalation stage from persisted DB reason across restarts so
		// process restarts cannot reset the 2h -> 12h -> 48h cooling ladder.
		if persistedStage := parseClaudeRiskStageFromReason(account.TempUnschedulableReason); persistedStage > 0 {
			state.coolingStage = persistedStage
			if account.TempUnschedulableUntil != nil {
				state.cooldownUntil = *account.TempUnschedulableUntil
				state.lastCooledAt = *account.TempUnschedulableUntil
			}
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
	tempCache := g.tempUnschedCache
	g.mu.Unlock()

	reason := fmt.Sprintf(
		"claude_risk_guard: signal=%s count=%d/%d window=%dm stage=%d cooldown=%dm detail=%s",
		signal, count, threshold, int(window.Minutes()), stageIdx+1, cooldownMinutes, strings.TrimSpace(detail),
	)

	// 1. Immediate in-process fast-path block (works for Anthropic immediately even if DB lags or fails).
	BlockClaudeAccountRuntime(account.ID, until)
	if g.runtimeBlocker != nil {
		g.runtimeBlocker.BlockAccountScheduling(account, until, "claude_risk_guard_"+string(signal))
	}
	// 2. Persist to DB + Redis tempUnschedCache using detached context so client disconnects cannot abort.
	bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if g.accountRepo != nil {
		if err := g.accountRepo.SetTempUnschedulable(bgCtx, account.ID, until, reason); err != nil {
			logger.LegacyPrintf("service.claude_risk", "account=%d failed to persist risk cooldown: %v", account.ID, err)
		}
	}
	if tempCache != nil {
		_ = tempCache.SetTempUnsched(bgCtx, account.ID, &TempUnschedState{
			UntilUnix:       until.Unix(),
			TriggeredAtUnix: now.Unix(),
			ErrorMessage:    reason,
		})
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
		"tools":      []any{},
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
