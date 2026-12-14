package service

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
)

// openAIOAuthStrictProxyFlag publishes the process-level strict-proxy policy for
// code paths that do not directly receive *config.Config (e.g. proxy expiry sweep
// and OAuth token refresh service). Defaults to false to keep upstream behavior intact.
var (
	openAIOAuthStrictProxyFlag        atomic.Bool
	openAIOAuthTLSDefaultFlag         atomic.Bool
	openAIOAuthMaxAccountsPerProxyVal atomic.Int64
)

// PublishOpenAIAntiDowngradeFlags publishes process-level OpenAI anti-risk flags from config.
func PublishOpenAIAntiDowngradeFlags(cfg *config.Config) {
	if cfg == nil {
		return
	}
	openAIOAuthStrictProxyFlag.Store(cfg.Gateway.OpenAIOAuthStrictProxy)
	openAIOAuthTLSDefaultFlag.Store(cfg.Gateway.OpenAIOAuthTLSFingerprintEnabled)
	openAIOAuthMaxAccountsPerProxyVal.Store(int64(cfg.Gateway.MaxOpenAIOAuthAccountsPerProxy))
}

// SetOpenAIOAuthStrictProxyEnabled sets the process-level strict-proxy flag for OpenAI OAuth accounts.
func SetOpenAIOAuthStrictProxyEnabled(enabled bool) {
	openAIOAuthStrictProxyFlag.Store(enabled)
}

// IsOpenAIOAuthStrictProxyEnabled reports whether OpenAI OAuth strict-proxy mode is active.
func IsOpenAIOAuthStrictProxyEnabled() bool {
	return openAIOAuthStrictProxyFlag.Load()
}

// IsOpenAIOAuthTLSDefaultEnabled reports whether OpenAI OAuth uTLS fingerprinting is enabled by default.
func IsOpenAIOAuthTLSDefaultEnabled() bool {
	return openAIOAuthTLSDefaultFlag.Load()
}

// OpenAIOAuthMaxAccountsPerProxy returns the published max OpenAI OAuth accounts per proxy (0 = unlimited).
func OpenAIOAuthMaxAccountsPerProxy() int {
	return int(openAIOAuthMaxAccountsPerProxyVal.Load())
}

func isOpenAIOAuthGuardedAccount(platform, accountType string, isShadow bool) bool {
	if isShadow {
		return false
	}
	return platform == PlatformOpenAI && (accountType == AccountTypeOAuth || accountType == AccountTypeSetupToken)
}

func hasActiveUnexpiredProxy(account *Account, now time.Time) bool {
	if account == nil || account.ProxyID == nil || *account.ProxyID <= 0 {
		return false
	}
	if account.Proxy == nil {
		return false
	}
	return account.Proxy.IsActive() && !account.Proxy.IsExpired(now)
}

func isOpenAIOAuthStrictProxyEnabledForConfig(cfg *config.Config) bool {
	return cfg != nil && cfg.Gateway.OpenAIOAuthStrictProxy
}

// isOpenAIOAuthBlockedByStrictProxy returns true when strict-proxy mode is enabled
// and this OpenAI OAuth/SetupToken account (including Spark shadows, which inherit
// their parent's proxy) lacks an active, non-expired proxy (or uses an https://
// proxy while uTLS is active, which silently bypasses uTLS).
func isOpenAIOAuthBlockedByStrictProxy(cfg *config.Config, account *Account, now time.Time) bool {
	if !isOpenAIOAuthStrictProxyEnabledForConfig(cfg) || account == nil {
		return false
	}
	if !isOpenAIOAuthGuardedAccount(account.Platform, account.Type, false) {
		return false
	}
	if !hasActiveUnexpiredProxy(account, now) {
		return true
	}
	if (account.IsTLSFingerprintEnabled() || (cfg != nil && cfg.Gateway.OpenAIOAuthTLSFingerprintEnabled)) &&
		isHTTPSProxyProtocol(account.Proxy.Protocol) {
		return true
	}
	return false
}

// resolveOpenAIOAuthStrictProxyURL resolves an OpenAI OAuth account's bound proxy
// for background/side-channel calls (privacy opt-out, quota/usage probes). Under
// strict-proxy mode it returns an error instead of falling back to direct VPS egress.
func resolveOpenAIOAuthStrictProxyURL(ctx context.Context, proxyRepo ProxyRepository, account *Account) (string, error) {
	if account == nil {
		return "", fmt.Errorf("account is nil")
	}
	strict := IsOpenAIOAuthStrictProxyEnabled()
	var proxy *Proxy
	if account.Proxy != nil {
		proxy = account.Proxy
	} else if account.ProxyID != nil && proxyRepo != nil {
		p, err := proxyRepo.GetByID(ctx, *account.ProxyID)
		if err != nil {
			if strict {
				return "", infraerrors.Newf(http.StatusServiceUnavailable, "OPENAI_OAUTH_PROXY_UNAVAILABLE", "failed to load bound proxy: %v", err)
			}
			return "", nil
		}
		proxy = p
	}
	if proxy == nil {
		if strict {
			return "", infraerrors.New(http.StatusServiceUnavailable, "OPENAI_OAUTH_PROXY_REQUIRED", "OpenAI OAuth account has no active proxy; refusing direct VPS egress")
		}
		return "", nil
	}
	if strict && (!proxy.IsActive() || proxy.IsExpired(time.Now())) {
		return "", infraerrors.New(http.StatusServiceUnavailable, "OPENAI_OAUTH_PROXY_INACTIVE", "bound proxy is inactive or expired; refusing direct VPS egress")
	}
	if strict && (account.IsTLSFingerprintEnabled() || IsOpenAIOAuthTLSDefaultEnabled()) && isHTTPSProxyProtocol(proxy.Protocol) {
		return "", infraerrors.New(http.StatusServiceUnavailable, "OPENAI_OAUTH_HTTPS_PROXY_UNSUPPORTED_FOR_UTLS", "bound https:// proxy bypasses uTLS; refusing OpenAI OAuth call")
	}
	return proxy.URL(), nil
}

// applyOpenAIOAuthSafeDefaultsForCreate injects anti-risk defaults for newly created
// OpenAI OAuth/SetupToken accounts when configured and not explicitly overridden.
func applyOpenAIOAuthSafeDefaultsForCreate(
	cfg *config.Config,
	input *CreateAccountInput,
	accountExtra map[string]any,
) map[string]any {
	if cfg == nil || input == nil {
		return accountExtra
	}
	if !isOpenAIOAuthGuardedAccount(input.Platform, input.Type, false) {
		return accountExtra
	}

	// Conservative default concurrency when omitted
	if cfg.Gateway.OpenAIOAuthDefaultConcurrency > 0 && input.Concurrency <= 0 {
		input.Concurrency = cfg.Gateway.OpenAIOAuthDefaultConcurrency
	}

	mode := strings.TrimSpace(cfg.Gateway.OpenAIOAuthDefaultFingerprintMode)
	needFingerprintDefault := mode != "" && mode != string(codexFingerprintOff)
	needTLSDefault := cfg.Gateway.OpenAIOAuthTLSFingerprintEnabled
	if !needFingerprintDefault && !needTLSDefault {
		return accountExtra
	}

	var out map[string]any
	if accountExtra != nil {
		out = maps.Clone(accountExtra)
	} else {
		out = make(map[string]any, 2)
	}

	if needFingerprintDefault {
		if existing, exists := out[codexFingerprintModeExtraKey]; !exists || strings.TrimSpace(fmt.Sprint(existing)) == "" {
			out[codexFingerprintModeExtraKey] = mode
		}
	}
	if needTLSDefault {
		if _, exists := out["enable_tls_fingerprint"]; !exists {
			out["enable_tls_fingerprint"] = true
		}
	}
	return out
}

// validateOpenAIOAuthProxyPolicy enforces strict proxy binding and max OpenAI OAuth accounts
// per proxy ("1 account = 1 static residential IP") during admin create/update operations.
func (s *adminServiceImpl) validateOpenAIOAuthProxyPolicy(
	ctx context.Context,
	platform, accountType string,
	isShadow bool,
	excludeAccountID int64,
	proxyID *int64,
) error {
	if s == nil || s.cfg == nil {
		return nil
	}
	if !isOpenAIOAuthGuardedAccount(platform, accountType, isShadow) {
		return nil
	}

	strictProxy := s.cfg.Gateway.OpenAIOAuthStrictProxy
	maxPerProxy := s.cfg.Gateway.MaxOpenAIOAuthAccountsPerProxy
	if !strictProxy && maxPerProxy <= 0 {
		return nil
	}

	if proxyID == nil || *proxyID <= 0 {
		if strictProxy {
			return infraerrors.BadRequest(
				"OPENAI_OAUTH_PROXY_REQUIRED",
				"OpenAI OAuth accounts must be bound to an active residential proxy (direct VPS egress is disabled)",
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
			"OPENAI_OAUTH_PROXY_NOT_FOUND",
			"selected proxy does not exist",
		)
	}
	if strictProxy && (!proxy.IsActive() || proxy.IsExpired(time.Now())) {
		return infraerrors.BadRequest(
			"OPENAI_OAUTH_PROXY_INACTIVE",
			fmt.Sprintf("selected proxy %q is inactive or expired and cannot be assigned to an OpenAI OAuth account", proxy.Name),
		)
	}
	if strictProxy && s.cfg.Gateway.OpenAIOAuthTLSFingerprintEnabled && isHTTPSProxyProtocol(proxy.Protocol) {
		return infraerrors.BadRequest(
			"OPENAI_OAUTH_HTTPS_PROXY_UNSUPPORTED_FOR_UTLS",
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
			if isOpenAIOAuthGuardedAccount(acc.Platform, acc.Type, acc.ParentAccountID != nil && *acc.ParentAccountID > 0) {
				boundCount++
				if len(conflictNames) < 3 {
					conflictNames = append(conflictNames, acc.Name)
				}
			}
		}
		if boundCount >= maxPerProxy {
			return infraerrors.BadRequest(
				"OPENAI_OAUTH_PROXY_LIMIT_EXCEEDED",
				fmt.Sprintf(
					"proxy %q already binds %d OpenAI OAuth account(s) (%s); max allowed per proxy is %d to prevent IP cross-contamination",
					proxy.Name, boundCount, strings.Join(conflictNames, ", "), maxPerProxy,
				),
			)
		}
	}

	return nil
}

// validateProxyDirectFallbackForOpenAI prevents setting fallback_mode=direct on a proxy
// currently bound to OpenAI OAuth accounts when strict-proxy mode is active.
func (s *adminServiceImpl) validateProxyDirectFallbackForOpenAI(ctx context.Context, proxyID int64, fallbackMode string) error {
	if s == nil || s.cfg == nil || !s.cfg.Gateway.OpenAIOAuthStrictProxy {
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
		if isOpenAIOAuthGuardedAccount(acc.Platform, acc.Type, acc.ParentAccountID != nil && *acc.ParentAccountID > 0) {
			return infraerrors.BadRequest(
				"OPENAI_OAUTH_DIRECT_FALLBACK_FORBIDDEN",
				fmt.Sprintf("cannot set fallback_mode=direct while OpenAI OAuth account %q is bound to this proxy", acc.Name),
			)
		}
	}
	return nil
}

// applyOpenAIOAuthRequestJitter inserts a small randomized pacing delay (0..maxMs)
// before dispatching OpenAI OAuth requests so concurrent bursts look less robotic.
func applyOpenAIOAuthRequestJitter(ctx context.Context, cfg *config.Config, account *Account) error {
	if cfg == nil || account == nil || cfg.Gateway.OpenAIOAuthRequestJitterMaxMs <= 0 {
		return nil
	}
	if !account.IsOpenAIOAuthLike() {
		return nil
	}
	delayMs := rand.IntN(cfg.Gateway.OpenAIOAuthRequestJitterMaxMs + 1)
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

// --- Passive Degradation & Risk Auto-Cooling Guard ---

type openAIDegradationSignal string

const (
	openAIDegradationSignalSilentRefusal openAIDegradationSignal = "silent_refusal"
	openAIDegradationSignalOverload      openAIDegradationSignal = "server_is_overloaded"
	openAIDegradationSignalRateLimit     openAIDegradationSignal = "rate_limit_429"
	openAIDegradationSignalForbidden     openAIDegradationSignal = "forbidden_403"
)

const (
	defaultDegradationWindowMinutes          = 30
	defaultDegradationSilentRefusalThreshold = 2
	defaultDegradationOverloadThreshold      = 3
	defaultDegradationRateLimitThreshold     = 4
	defaultDegradationForbiddenThreshold     = 2
	degradationHealthyResetStreak            = 8
)

var defaultDegradationCooldownStepsMinutes = []int{60, 720, 2880} // 1h -> 12h -> 48h

type openAIDegradationAccountState struct {
	events        map[openAIDegradationSignal][]time.Time
	strikeLevel   int
	healthyStreak int
	lastStrikeAt  time.Time
}

// openAIDegradationGuard tracks passive risk/degradation signals per OpenAI OAuth account
// and recommends graduated cooling windows (e.g. 1h -> 12h -> 48h) so flagged accounts
// can rest and recover their OpenAI trust score instead of burning reputation further.
type openAIDegradationGuard struct {
	mu      sync.Mutex
	cfg     config.GatewayOpenAIDegradationGuardConfig
	states  map[int64]*openAIDegradationAccountState
	nowFunc func() time.Time
}

func newOpenAIDegradationGuard(cfg config.GatewayOpenAIDegradationGuardConfig) *openAIDegradationGuard {
	return &openAIDegradationGuard{
		cfg:     cfg,
		states:  make(map[int64]*openAIDegradationAccountState),
		nowFunc: time.Now,
	}
}

func (g *openAIDegradationGuard) enabled() bool {
	return g != nil && g.cfg.Enabled
}

func (g *openAIDegradationGuard) windowDuration() time.Duration {
	mins := g.cfg.WindowMinutes
	if mins <= 0 {
		mins = defaultDegradationWindowMinutes
	}
	return time.Duration(mins) * time.Minute
}

func (g *openAIDegradationGuard) thresholdFor(sig openAIDegradationSignal) int {
	switch sig {
	case openAIDegradationSignalSilentRefusal:
		if g.cfg.SilentRefusalThreshold > 0 {
			return g.cfg.SilentRefusalThreshold
		}
		return defaultDegradationSilentRefusalThreshold
	case openAIDegradationSignalOverload:
		if g.cfg.OverloadThreshold > 0 {
			return g.cfg.OverloadThreshold
		}
		return defaultDegradationOverloadThreshold
	case openAIDegradationSignalRateLimit:
		if g.cfg.RateLimitThreshold > 0 {
			return g.cfg.RateLimitThreshold
		}
		return defaultDegradationRateLimitThreshold
	case openAIDegradationSignalForbidden:
		if g.cfg.ForbiddenThreshold > 0 {
			return g.cfg.ForbiddenThreshold
		}
		return defaultDegradationForbiddenThreshold
	default:
		return 0
	}
}

func (g *openAIDegradationGuard) cooldownForStrike(level int) time.Duration {
	steps := g.cfg.CooldownStepsMinutes
	if len(steps) == 0 {
		steps = defaultDegradationCooldownStepsMinutes
	}
	idx := level
	if idx < 0 {
		idx = 0
	}
	if idx >= len(steps) {
		idx = len(steps) - 1
	}
	return time.Duration(steps[idx]) * time.Minute
}

// ObserveSuccess records a clean successful completion; enough consecutive successes
// gently decay the account's strike escalation level.
func (g *openAIDegradationGuard) ObserveSuccess(accountID int64) {
	if !g.enabled() || accountID <= 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	st, ok := g.states[accountID]
	if !ok || st == nil {
		return
	}
	st.healthyStreak++
	if st.healthyStreak >= degradationHealthyResetStreak {
		st.strikeLevel = 0
		st.healthyStreak = 0
		for sig := range st.events {
			delete(st.events, sig)
		}
	}
}

// ObserveSignal records a passive degradation/risk signal for an OpenAI OAuth account.
// If the signal crosses its sliding-window threshold, it returns (true, duration, reason)
// and resets that signal's bucket while escalating the next strike level.
func (g *openAIDegradationGuard) ObserveSignal(accountID int64, sig openAIDegradationSignal) (bool, time.Duration, string) {
	if !g.enabled() || accountID <= 0 {
		return false, 0, ""
	}
	threshold := g.thresholdFor(sig)
	if threshold <= 0 {
		return false, 0, ""
	}

	now := g.nowFunc()
	cutoff := now.Add(-g.windowDuration())

	g.mu.Lock()
	defer g.mu.Unlock()

	st := g.states[accountID]
	if st == nil {
		st = &openAIDegradationAccountState{
			events: make(map[openAIDegradationSignal][]time.Time),
		}
		g.states[accountID] = st
	}
	st.healthyStreak = 0

	// Decay strike level automatically if the account has stayed clean for > 72h since last strike
	if st.strikeLevel > 0 && !st.lastStrikeAt.IsZero() && now.Sub(st.lastStrikeAt) > 72*time.Hour {
		st.strikeLevel = 0
	}

	recent := st.events[sig][:0]
	for _, ts := range st.events[sig] {
		if ts.After(cutoff) {
			recent = append(recent, ts)
		}
	}
	recent = append(recent, now)
	st.events[sig] = recent

	if len(recent) < threshold {
		return false, 0, ""
	}

	cooldown := g.cooldownForStrike(st.strikeLevel)
	strikeNum := st.strikeLevel + 1
	st.strikeLevel++
	st.lastStrikeAt = now
	st.events[sig] = nil

	reason := fmt.Sprintf(
		"openai_degradation_guard: %s hit %d/%dm (strike #%d, cooling %s)",
		sig, threshold, int(g.windowDuration().Minutes()), strikeNum, cooldown,
	)
	return true, cooldown, reason
}

// recordOpenAIDegradationSignal wires passive signals from OpenAIGatewayService into
// account temporary cooling (SetTempUnschedulable) so degraded accounts rest automatically.
func (s *OpenAIGatewayService) recordOpenAIDegradationSignal(ctx context.Context, account *Account, sig openAIDegradationSignal) {
	if s == nil || account == nil || !account.IsOpenAIOAuthLike() {
		return
	}
	guard := s.getOpenAIDegradationGuard()
	if guard == nil || !guard.enabled() {
		return
	}
	shouldCool, duration, reason := guard.ObserveSignal(account.ID, sig)
	if !shouldCool || duration <= 0 || s.accountRepo == nil {
		return
	}
	until := time.Now().Add(duration)
	bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.accountRepo.SetTempUnschedulable(bgCtx, account.ID, until, reason); err != nil {
		logger.LegacyPrintf("service.openai_degradation", "[OpenAIDegradationGuard] failed to cool account %d (%s): %v", account.ID, account.Name, err)
		return
	}
	logger.LegacyPrintf("service.openai_degradation", "[OpenAIDegradationGuard] account %d (%s) placed in auto-cooling until %s: %s", account.ID, account.Name, until.Format(time.RFC3339), reason)
}

func (s *OpenAIGatewayService) recordOpenAIDegradationSuccess(account *Account) {
	if s == nil || account == nil || !account.IsOpenAIOAuthLike() {
		return
	}
	if guard := s.getOpenAIDegradationGuard(); guard != nil {
		guard.ObserveSuccess(account.ID)
	}
}

func (s *OpenAIGatewayService) getOpenAIDegradationGuard() *openAIDegradationGuard {
	if s == nil || s.cfg == nil || !s.cfg.Gateway.OpenAIDegradationGuard.Enabled {
		return nil
	}
	s.openaiDegradationGuardOnce.Do(func() {
		s.openaiDegradationGuard = newOpenAIDegradationGuard(s.cfg.Gateway.OpenAIDegradationGuard)
	})
	return s.openaiDegradationGuard
}

// errOpenAIOAuthStrictProxyBlocked is returned when runtime dispatch blocks an OpenAI OAuth
// account that lacks an active residential proxy under strict-proxy mode.
var errOpenAIOAuthStrictProxyBlocked = infraerrors.New(
	http.StatusServiceUnavailable,
	"OPENAI_OAUTH_STRICT_PROXY_BLOCKED",
	"OpenAI OAuth account blocked from direct VPS egress because no active proxy is bound",
)
