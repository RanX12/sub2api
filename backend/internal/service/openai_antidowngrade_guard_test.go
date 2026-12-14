package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/pagination"
	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
	"github.com/stretchr/testify/require"
)

type stubAntiDowngradeProxyRepo struct {
	proxies   map[int64]*Proxy
	summaries map[int64][]ProxyAccountSummary
}

func (r *stubAntiDowngradeProxyRepo) Create(context.Context, *Proxy) error { return nil }
func (r *stubAntiDowngradeProxyRepo) GetByID(_ context.Context, id int64) (*Proxy, error) {
	p, ok := r.proxies[id]
	if !ok {
		return nil, ErrProxyNotFound
	}
	return p, nil
}
func (r *stubAntiDowngradeProxyRepo) ListByIDs(context.Context, []int64) ([]Proxy, error) {
	return nil, nil
}
func (r *stubAntiDowngradeProxyRepo) Update(context.Context, *Proxy) error { return nil }
func (r *stubAntiDowngradeProxyRepo) Delete(context.Context, int64) error  { return nil }
func (r *stubAntiDowngradeProxyRepo) List(context.Context, pagination.PaginationParams) ([]Proxy, *pagination.PaginationResult, error) {
	return nil, nil, nil
}
func (r *stubAntiDowngradeProxyRepo) ListWithFilters(context.Context, pagination.PaginationParams, string, string, string) ([]Proxy, *pagination.PaginationResult, error) {
	return nil, nil, nil
}
func (r *stubAntiDowngradeProxyRepo) ListWithFiltersAndAccountCount(context.Context, pagination.PaginationParams, string, string, string) ([]ProxyWithAccountCount, *pagination.PaginationResult, error) {
	return nil, nil, nil
}
func (r *stubAntiDowngradeProxyRepo) ListActive(context.Context) ([]Proxy, error) { return nil, nil }
func (r *stubAntiDowngradeProxyRepo) ListActiveWithAccountCount(context.Context) ([]ProxyWithAccountCount, error) {
	return nil, nil
}
func (r *stubAntiDowngradeProxyRepo) ExistsByHostPortAuth(context.Context, string, int, string, string) (bool, error) {
	return false, nil
}
func (r *stubAntiDowngradeProxyRepo) CountAccountsByProxyID(_ context.Context, proxyID int64) (int64, error) {
	return int64(len(r.summaries[proxyID])), nil
}
func (r *stubAntiDowngradeProxyRepo) ListAccountSummariesByProxyID(_ context.Context, proxyID int64) ([]ProxyAccountSummary, error) {
	return r.summaries[proxyID], nil
}
func (r *stubAntiDowngradeProxyRepo) SweepExpiredProxies(context.Context, time.Time) (int64, error) {
	return 0, nil
}
func (r *stubAntiDowngradeProxyRepo) ListAllForFallback(context.Context) ([]Proxy, error) {
	return nil, nil
}
func (r *stubAntiDowngradeProxyRepo) CountExpired(context.Context) (int64, error) { return 0, nil }
func (r *stubAntiDowngradeProxyRepo) CountExpiringSoon(context.Context, time.Time) (int64, error) {
	return 0, nil
}

type stubAntiDowngradeUpstream struct {
	doCalls        int
	doWithTLSCalls int
	lastProfile    *tlsfingerprint.Profile
}

func (u *stubAntiDowngradeUpstream) Do(_ *http.Request, _ string, _ int64, _ int) (*http.Response, error) {
	u.doCalls++
	rec := httptest.NewRecorder()
	rec.WriteHeader(http.StatusOK)
	return rec.Result(), nil
}

func (u *stubAntiDowngradeUpstream) DoWithTLS(_ *http.Request, _ string, _ int64, _ int, profile *tlsfingerprint.Profile) (*http.Response, error) {
	u.doWithTLSCalls++
	u.lastProfile = profile
	rec := httptest.NewRecorder()
	rec.WriteHeader(http.StatusOK)
	return rec.Result(), nil
}

func TestOpenAIOAuthSafeDefaultsForCreate(t *testing.T) {
	cfg := &config.Config{
		Gateway: config.GatewayConfig{
			OpenAIOAuthDefaultFingerprintMode: "session",
			OpenAIOAuthDefaultConcurrency:     2,
			OpenAIOAuthTLSFingerprintEnabled:  true,
		},
	}

	input := &CreateAccountInput{
		Platform: PlatformOpenAI,
		Type:     AccountTypeOAuth,
	}
	extra := applyOpenAIOAuthSafeDefaultsForCreate(cfg, input, nil)
	require.Equal(t, 2, input.Concurrency)
	require.Equal(t, "session", extra[codexFingerprintModeExtraKey])
	require.Equal(t, true, extra["enable_tls_fingerprint"])

	// Explicit overrides must be preserved
	overrideInput := &CreateAccountInput{
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Concurrency: 5,
	}
	overrideExtra := applyOpenAIOAuthSafeDefaultsForCreate(cfg, overrideInput, map[string]any{
		codexFingerprintModeExtraKey: "device",
		"enable_tls_fingerprint":     false,
	})
	require.Equal(t, 5, overrideInput.Concurrency)
	require.Equal(t, "device", overrideExtra[codexFingerprintModeExtraKey])
	require.Equal(t, false, overrideExtra["enable_tls_fingerprint"])

	// API Key accounts must not be modified
	apiKeyInput := &CreateAccountInput{
		Platform: PlatformOpenAI,
		Type:     AccountTypeAPIKey,
	}
	apiKeyExtra := applyOpenAIOAuthSafeDefaultsForCreate(cfg, apiKeyInput, nil)
	require.Equal(t, 0, apiKeyInput.Concurrency)
	require.Nil(t, apiKeyExtra)
}

func TestOpenAIOAuthStrictProxyPolicyAndOneAccountPerIP(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Hour)
	future := now.Add(24 * time.Hour)

	proxyRepo := &stubAntiDowngradeProxyRepo{
		proxies: map[int64]*Proxy{
			1: {ID: 1, Name: "us-la-res-1", Status: StatusActive, ExpiresAt: &future},
			2: {ID: 2, Name: "us-la-res-expired", Status: StatusActive, ExpiresAt: &past},
			3: {ID: 3, Name: "us-la-res-disabled", Status: StatusDisabled},
		},
		summaries: map[int64][]ProxyAccountSummary{
			1: {{ID: 10, Name: "openai-sub-1", Platform: PlatformOpenAI, Type: AccountTypeOAuth}},
		},
	}

	svc := &adminServiceImpl{
		cfg: &config.Config{
			Gateway: config.GatewayConfig{
				OpenAIOAuthStrictProxy:         true,
				MaxOpenAIOAuthAccountsPerProxy: 1,
			},
		},
		proxyRepo: proxyRepo,
	}

	ctx := context.Background()

	// Missing proxy rejected
	err := svc.validateOpenAIOAuthProxyPolicy(ctx, PlatformOpenAI, AccountTypeOAuth, false, 0, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "residential proxy")

	// Expired proxy rejected
	expiredID := int64(2)
	err = svc.validateOpenAIOAuthProxyPolicy(ctx, PlatformOpenAI, AccountTypeOAuth, false, 0, &expiredID)
	require.Error(t, err)
	require.Contains(t, err.Error(), "inactive or expired")

	// Disabled proxy rejected
	disabledID := int64(3)
	err = svc.validateOpenAIOAuthProxyPolicy(ctx, PlatformOpenAI, AccountTypeOAuth, false, 0, &disabledID)
	require.Error(t, err)

	// Reusing an already-bound proxy for a second OpenAI OAuth account rejected (1 account = 1 IP)
	activeID := int64(1)
	err = svc.validateOpenAIOAuthProxyPolicy(ctx, PlatformOpenAI, AccountTypeOAuth, false, 0, &activeID)
	require.Error(t, err)
	require.Contains(t, err.Error(), "max allowed per proxy is 1")

	// Updating the same account (ID=10) keeping its own proxy succeeds
	err = svc.validateOpenAIOAuthProxyPolicy(ctx, PlatformOpenAI, AccountTypeOAuth, false, 10, &activeID)
	require.NoError(t, err)

	// Direct fallback forbidden on proxy bound to OpenAI OAuth
	err = svc.validateProxyDirectFallbackForOpenAI(ctx, 1, FallbackModeDirect)
	require.Error(t, err)
	require.Contains(t, err.Error(), "fallback_mode=direct")
}

func TestDoOpenAIUpstreamStrictProxyAndUTLS(t *testing.T) {
	upstream := &stubAntiDowngradeUpstream{}
	gw := &OpenAIGatewayService{
		cfg: &config.Config{
			Gateway: config.GatewayConfig{
				OpenAIOAuthStrictProxy:           true,
				OpenAIOAuthTLSFingerprintEnabled: true,
			},
		},
		httpUpstream: upstream,
	}

	account := &Account{
		ID:          101,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Concurrency: 2,
	}

	// Strict proxy must block direct egress when proxyURL is empty
	req := httptest.NewRequest(http.MethodPost, "https://chatgpt.com/backend-api/codex/responses", nil)
	_, err := gw.doOpenAIUpstream(req, "", account)
	require.ErrorIs(t, err, errOpenAIOAuthStrictProxyBlocked)
	require.Equal(t, 0, upstream.doCalls)
	require.Equal(t, 0, upstream.doWithTLSCalls)

	// With active proxyURL, OpenAI OAuth routes through DoWithTLS (uTLS)
	resp, err := gw.doOpenAIUpstream(req, "socks5://127.0.0.1:1080", account)
	require.NoError(t, err)
	require.NotNil(t, resp)
	_ = resp.Body.Close()
	require.Equal(t, 0, upstream.doCalls)
	require.Equal(t, 1, upstream.doWithTLSCalls)
	require.NotNil(t, upstream.lastProfile)

	// Explicit per-account opt-out falls back to regular Do
	optOutAccount := &Account{
		ID:          102,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Concurrency: 2,
		Extra:       map[string]any{"enable_tls_fingerprint": false},
	}
	resp2, err := gw.doOpenAIUpstream(req, "socks5://127.0.0.1:1080", optOutAccount)
	require.NoError(t, err)
	require.NotNil(t, resp2)
	_ = resp2.Body.Close()
	require.Equal(t, 1, upstream.doCalls)
}

func TestOpenAIDegradationGuardGraduatedCooling(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	guard := newOpenAIDegradationGuard(config.GatewayOpenAIDegradationGuardConfig{
		Enabled:                true,
		WindowMinutes:          30,
		SilentRefusalThreshold: 2,
		OverloadThreshold:      3,
		CooldownStepsMinutes:   []int{60, 720, 2880},
	})
	guard.nowFunc = func() time.Time { return now }

	// First silent refusal does not trigger cooling yet
	cool, _, _ := guard.ObserveSignal(7, openAIDegradationSignalSilentRefusal)
	require.False(t, cool)

	// Second within window triggers strike #1 (60m)
	now = now.Add(5 * time.Minute)
	cool, dur, reason := guard.ObserveSignal(7, openAIDegradationSignalSilentRefusal)
	require.True(t, cool)
	require.Equal(t, 60*time.Minute, dur)
	require.Contains(t, reason, "strike #1")

	// Next threshold hit escalates to strike #2 (12h)
	now = now.Add(2 * time.Hour)
	cool, _, _ = guard.ObserveSignal(7, openAIDegradationSignalSilentRefusal)
	require.False(t, cool)
	cool, dur, reason = guard.ObserveSignal(7, openAIDegradationSignalSilentRefusal)
	require.True(t, cool)
	require.Equal(t, 720*time.Minute, dur)
	require.Contains(t, reason, "strike #2")

	// Consecutive healthy responses reset strike level back to #1
	for i := 0; i < degradationHealthyResetStreak; i++ {
		guard.ObserveSuccess(7)
	}
	cool, _, _ = guard.ObserveSignal(7, openAIDegradationSignalSilentRefusal)
	require.False(t, cool)
	cool, dur, _ = guard.ObserveSignal(7, openAIDegradationSignalSilentRefusal)
	require.True(t, cool)
	require.Equal(t, 60*time.Minute, dur)
}

func TestResolveUpdateGitHubRepo(t *testing.T) {
	t.Setenv("UPDATE_GITHUB_REPO", "")
	require.Equal(t, "RanX12/sub2api", resolveUpdateGitHubRepo())

	t.Setenv("UPDATE_GITHUB_REPO", "CustomOwner/sub2api-fork")
	require.Equal(t, "CustomOwner/sub2api-fork", resolveUpdateGitHubRepo())
}

func TestOpenAIOAuthStrictProxy_BlocksShadowWithoutProxy(t *testing.T) {
	parentID := int64(10)
	cfg := &config.Config{
		Gateway: config.GatewayConfig{
			OpenAIOAuthStrictProxy: true,
		},
	}
	shadow := &Account{
		ID:              11,
		Platform:        PlatformOpenAI,
		Type:            AccountTypeOAuth,
		ParentAccountID: &parentID,
	}
	require.True(t, isOpenAIOAuthBlockedByStrictProxy(cfg, shadow, time.Now()))
}

func TestShouldBypassMinRefreshInterval_NearExpiryAndExpired(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	farExp := &Account{
		Credentials: map[string]any{"expires_at": now.Add(2 * time.Hour).Format(time.RFC3339)},
	}
	require.False(t, shouldBypassMinRefreshInterval(farExp, now))

	nearExp := &Account{
		Credentials: map[string]any{"expires_at": now.Add(5 * time.Minute).Format(time.RFC3339)},
	}
	require.True(t, shouldBypassMinRefreshInterval(nearExp, now))

	expired := &Account{
		Credentials: map[string]any{"expires_at": now.Add(-1 * time.Minute).Format(time.RFC3339)},
	}
	require.True(t, shouldBypassMinRefreshInterval(expired, now))

	forced := &Account{
		Credentials: map[string]any{"expires_at": now.Add(2 * time.Hour).Format(time.RFC3339)},
		Extra:       map[string]any{"force_refresh": true},
	}
	require.True(t, shouldBypassMinRefreshInterval(forced, now))
}
