package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type claudeTempUnschedCall struct {
	accountID int64
	until     time.Time
	reason    string
}

type claudeGuardAccountRepoStub struct {
	AccountRepository
	tempUnschedCalls []claudeTempUnschedCall
}

func (r *claudeGuardAccountRepoStub) SetTempUnschedulable(_ context.Context, id int64, until time.Time, reason string) error {
	r.tempUnschedCalls = append(r.tempUnschedCalls, claudeTempUnschedCall{
		accountID: id,
		until:     until,
		reason:    reason,
	})
	return nil
}

type claudeGuardRuntimeBlockerStub struct {
	blocked []int64
}

func (b *claudeGuardRuntimeBlockerStub) BlockAccountScheduling(account *Account, _ time.Time, _ string) {
	if account != nil {
		b.blocked = append(b.blocked, account.ID)
	}
}

func (b *claudeGuardRuntimeBlockerStub) ClearAccountSchedulingBlock(int64) {}

type claudeMemoryIdentityCache struct {
	fps    map[int64]*Fingerprint
	masked map[int64]string
}

func newClaudeMemoryIdentityCache() *claudeMemoryIdentityCache {
	return &claudeMemoryIdentityCache{
		fps:    make(map[int64]*Fingerprint),
		masked: make(map[int64]string),
	}
}

func (c *claudeMemoryIdentityCache) GetFingerprint(_ context.Context, accountID int64) (*Fingerprint, error) {
	fp, ok := c.fps[accountID]
	if !ok {
		return nil, context.Canceled
	}
	cp := *fp
	return &cp, nil
}

func (c *claudeMemoryIdentityCache) SetFingerprint(_ context.Context, accountID int64, fp *Fingerprint) error {
	cp := *fp
	c.fps[accountID] = &cp
	return nil
}

func (c *claudeMemoryIdentityCache) GetMaskedSessionID(_ context.Context, accountID int64) (string, error) {
	return c.masked[accountID], nil
}

func (c *claudeMemoryIdentityCache) SetMaskedSessionID(_ context.Context, accountID int64, sessionID string) error {
	c.masked[accountID] = sessionID
	return nil
}

func TestClaudeTokenRefresher_CapsExcessiveGlobalRefreshWindow(t *testing.T) {
	refresher := &ClaudeTokenRefresher{}

	// Fresh 8-hour Claude token (7h remaining): even if global refresh_before_expiry_hours is 24h
	// (configured for 10-day OpenAI tokens), Claude must NOT trigger a 5-minute refresh loop!
	fresh := &Account{
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		Credentials: map[string]any{
			"expires_at": strconv.FormatInt(time.Now().Add(7*time.Hour).Unix(), 10),
		},
	}
	require.False(t, refresher.NeedsRefresh(fresh, 24*time.Hour))

	// Expiring soon (45m remaining): MUST trigger refresh even when global window was 24h (clamped to 2h).
	expiring := &Account{
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		Credentials: map[string]any{
			"expires_at": strconv.FormatInt(time.Now().Add(45*time.Minute).Unix(), 10),
		},
	}
	require.True(t, refresher.NeedsRefresh(expiring, 24*time.Hour))
}

func TestTokenRefreshService_PlatformWindowAndMinInterval(t *testing.T) {
	svc := &TokenRefreshService{
		cfg: &config.TokenRefreshConfig{
			RefreshBeforeExpiryHours:          24.0,
			AnthropicRefreshBeforeExpiryHours: 1.0,
			MinRefreshIntervalMinutes:         30,
		},
	}

	require.Equal(t, 24*time.Hour, svc.refreshWindowForPlatform(PlatformOpenAI, 24*time.Hour))
	require.Equal(t, 1*time.Hour, svc.refreshWindowForPlatform(PlatformAnthropic, 24*time.Hour))

	now := time.Now()
	require.False(t, svc.isWithinMinRefreshInterval(42, now))
	svc.markRefreshed(42, now)
	require.True(t, svc.isWithinMinRefreshInterval(42, now.Add(10*time.Minute)))
	require.False(t, svc.isWithinMinRefreshInterval(42, now.Add(31*time.Minute)))
}

func TestClaudeOAuthStrictProxyPolicyAndHTTPSRejection(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Hour)
	future := now.Add(24 * time.Hour)

	proxyRepo := &stubAntiDowngradeProxyRepo{
		proxies: map[int64]*Proxy{
			1: {ID: 1, Name: "res-socks-1", Protocol: "socks5", Status: StatusActive, ExpiresAt: &future},
			2: {ID: 2, Name: "res-expired", Protocol: "http", Status: StatusActive, ExpiresAt: &past},
			3: {ID: 3, Name: "res-https", Protocol: "https", Status: StatusActive, ExpiresAt: &future},
		},
		summaries: map[int64][]ProxyAccountSummary{
			1: {{ID: 10, Name: "claude-1", Platform: PlatformAnthropic, Type: AccountTypeOAuth}},
		},
	}

	cfg := &config.Config{
		Gateway: config.GatewayConfig{
			ClaudeOAuthStrictProxy:           true,
			MaxClaudeOAuthAccountsPerProxy:   1,
			ClaudeOAuthTLSFingerprintEnabled: true,
		},
	}
	svc := &adminServiceImpl{cfg: cfg, proxyRepo: proxyRepo}

	// Nil proxy rejected
	require.ErrorContains(t, svc.validateClaudeOAuthProxyPolicy(context.Background(), PlatformAnthropic, AccountTypeOAuth, false, 0, nil, true), "residential proxy")

	// Expired proxy rejected
	expiredID := int64(2)
	require.ErrorContains(t, svc.validateClaudeOAuthProxyPolicy(context.Background(), PlatformAnthropic, AccountTypeOAuth, false, 0, &expiredID, true), "inactive or expired")

	// https:// proxy rejected when uTLS is active (silently drops uTLS in http_upstream)
	httpsID := int64(3)
	require.ErrorContains(t, svc.validateClaudeOAuthProxyPolicy(context.Background(), PlatformAnthropic, AccountTypeOAuth, false, 0, &httpsID, true), "bypasses uTLS")

	// Second Claude OAuth account on proxy 1 rejected (1 account = 1 IP)
	activeID := int64(1)
	require.ErrorContains(t, svc.validateClaudeOAuthProxyPolicy(context.Background(), PlatformAnthropic, AccountTypeOAuth, false, 0, &activeID, true), "max allowed per proxy is 1")

	// Updating existing account 10 on its own proxy 1 allowed
	require.NoError(t, svc.validateClaudeOAuthProxyPolicy(context.Background(), PlatformAnthropic, AccountTypeOAuth, false, 10, &activeID, true))

	// Direct fallback forbidden on proxy bound to Claude OAuth
	require.ErrorContains(t, svc.validateProxyDirectFallbackForClaude(context.Background(), 1, FallbackModeDirect), "fallback_mode=direct")
	require.NoError(t, svc.validateProxyDirectFallbackForClaude(context.Background(), 1, FallbackModeNone))

	// Scheduling strict-proxy check also blocks https:// proxy when uTLS enabled
	accHTTPS := &Account{
		ID:       99,
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		ProxyID:  &httpsID,
		Proxy:    proxyRepo.proxies[3],
		Extra:    map[string]any{"enable_tls_fingerprint": true},
	}
	require.True(t, isClaudeOAuthBlockedByStrictProxy(cfg, accHTTPS, now))
}

func TestApplyClaudeOAuthSafeDefaultsForCreate(t *testing.T) {
	cfg := &config.Config{
		Gateway: config.GatewayConfig{
			ClaudeOAuthDefaultConcurrency:    1,
			ClaudeOAuthDefaultMaxSessions:    2,
			ClaudeOAuthDefaultBaseRPM:        12,
			ClaudeOAuthTLSFingerprintEnabled: true,
			ClaudeOAuthPersistentIdentity:    true,
		},
	}

	input := &CreateAccountInput{
		Name:     "claude-max-1",
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
	}
	extra := applyClaudeOAuthSafeDefaultsForCreate(cfg, input, nil)
	require.Equal(t, 1, input.Concurrency)
	require.Equal(t, true, extra["enable_tls_fingerprint"])
	require.Equal(t, 2, extra["max_sessions"])
	require.Equal(t, 12, extra["base_rpm"])
	require.Equal(t, true, extra[claudeFPExtraLocked])
	deviceID, ok := extra[claudeFPExtraUserID].(string)
	require.True(t, ok)
	require.True(t, claudeHexDeviceIDRe.MatchString(deviceID))
	require.NotEmpty(t, extra[claudeFPExtraOS])
	require.NotEmpty(t, extra[claudeFPExtraArch])
}

func TestIdentityService_PersistedClaudeFingerprintSurvivesEvictionAndLocksOS(t *testing.T) {
	cache := newClaudeMemoryIdentityCache()
	svc := NewIdentityService(cache)

	deviceID := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	account := &Account{
		ID:       77,
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		Extra: map[string]any{
			claudeFPExtraUserID:         deviceID,
			claudeFPExtraOS:             "MacOS",
			claudeFPExtraArch:           "arm64",
			claudeFPExtraRuntime:        "node",
			claudeFPExtraRuntimeVersion: "v22.14.0",
			claudeFPExtraSDKVersion:     "0.94.0",
			claudeFPExtraLocked:         true,
		},
	}

	// 1. Redis miss: must hydrate exact device_id & MacOS/arm64 from account.Extra
	winHeaders := http.Header{}
	winHeaders.Set("User-Agent", "claude-cli/2.1.321 (external, cli)")
	winHeaders.Set("X-Stainless-OS", "Windows")
	winHeaders.Set("X-Stainless-Arch", "x64")

	fp, err := svc.GetOrCreateFingerprintForAccount(context.Background(), account, winHeaders)
	require.NoError(t, err)
	require.Equal(t, deviceID, fp.ClientID)
	require.Equal(t, "MacOS", fp.StainlessOS)
	require.Equal(t, "arm64", fp.StainlessArch)

	// 2. Team member sends newer CLI version from Windows: UA upgrades, OS/Arch MUST stay locked to MacOS/arm64!
	newerWinHeaders := http.Header{}
	newerWinHeaders.Set("User-Agent", "claude-cli/2.1.399 (external, claude-vscode)")
	newerWinHeaders.Set("X-Stainless-OS", "Windows")
	newerWinHeaders.Set("X-Stainless-Arch", "x64")

	fp2, err := svc.GetOrCreateFingerprintForAccount(context.Background(), account, newerWinHeaders)
	require.NoError(t, err)
	require.Equal(t, deviceID, fp2.ClientID)
	// Locked device profile upgrades CLI semver while preserving its locked client suffix ("(external, cli)")
	// and OS/Arch/Runtime so teammate VSCode/JetBrains requests never flip the account's client identity.
	require.Equal(t, "claude-cli/2.1.399 (external, cli)", fp2.UserAgent)
	require.Equal(t, "MacOS", fp2.StainlessOS)
	require.Equal(t, "arm64", fp2.StainlessArch)

	// 3. Simulate Redis restart / LRU eviction: re-hydrates identical device_id & OS!
	delete(cache.fps, account.ID)
	fp3, err := svc.GetOrCreateFingerprintForAccount(context.Background(), account, winHeaders)
	require.NoError(t, err)
	require.Equal(t, deviceID, fp3.ClientID)
	require.Equal(t, "MacOS", fp3.StainlessOS)
}

func TestParseNativeClaudeCredentialsImport(t *testing.T) {
	deviceID := "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	credsJSON := `{
		"claudeAiOauth": {
			"accessToken": "sk-ant-oat01-test-access",
			"refreshToken": "sk-ant-ort01-test-refresh",
			"expiresAt": 1799999999000,
			"scopes": ["user:inference", "user:profile", "user:sessions:claude_code"],
			"subscriptionType": "max"
		}
	}`
	claudeJSON := `{
		"userID": "` + deviceID + `",
		"oauthAccount": {
			"accountUuid": "11111111-2222-3333-4444-555555555555",
			"organizationUuid": "66666666-7777-8888-9999-aaaaaaaaaaaa",
			"emailAddress": "dev@example.com"
		}
	}`

	parsed, err := ParseNativeClaudeCredentialsImport(&NativeClaudeCredentialsImportInput{
		Name:            "claude-native-1",
		CredentialsJSON: credsJSON,
		ClaudeJSON:      claudeJSON,
		DeviceOS:        "MacOS",
		DeviceArch:      "arm64",
	})
	require.NoError(t, err)
	require.Equal(t, AccountTypeOAuth, parsed.AccountType)
	require.Equal(t, "sk-ant-oat01-test-access", parsed.Credentials["access_token"])
	require.Equal(t, "sk-ant-ort01-test-refresh", parsed.Credentials["refresh_token"])
	require.Equal(t, "1799999999", parsed.Credentials["expires_at"]) // ms -> sec normalized
	require.Equal(t, deviceID, parsed.Extra[claudeFPExtraUserID])
	require.Equal(t, "11111111-2222-3333-4444-555555555555", parsed.Extra["account_uuid"])
	require.Equal(t, "66666666-7777-8888-9999-aaaaaaaaaaaa", parsed.Extra["org_uuid"])
	require.Equal(t, "MacOS", parsed.Extra[claudeFPExtraOS])
	require.Equal(t, "arm64", parsed.Extra[claudeFPExtraArch])
	require.Equal(t, true, parsed.Extra["enable_tls_fingerprint"])
	require.Equal(t, true, parsed.Extra[claudeFPExtraLocked])
}

func TestStrictOfficialClaudeCodeTrafficGate(t *testing.T) {
	validUserID := `{"device_id":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","account_uuid":"11111111-2222-3333-4444-555555555555","session_id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}`
	validBody, _ := json.Marshal(map[string]any{
		"model":      "claude-sonnet-4-6",
		"max_tokens": 4096,
		"system": []map[string]any{
			{"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.321.abc; cc_entrypoint=claude-vscode;"},
			{"type": "text", "text": "You are Claude Code, Anthropic's official CLI for Claude."},
		},
		"metadata": map[string]any{"user_id": validUserID},
		"messages": []map[string]any{{"role": "user", "content": "hello"}},
	})

	// Official VSCode Claude Code plugin passes
	vscodeHeaders := http.Header{}
	vscodeHeaders.Set("User-Agent", "claude-cli/2.1.321 (external, claude-vscode)")
	vscodeHeaders.Set("X-App", "cli")
	vscodeHeaders.Set("anthropic-beta", "claude-code-20250219,oauth-2025-04-20")
	require.True(t, isStrictOfficialClaudeCodeTraffic(context.Background(), vscodeHeaders, validBody, nil))

	// Official JetBrains plugin max_tokens=1 probe passes
	probeBody := []byte(`{"model":"claude-haiku-4-5","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}`)
	jbHeaders := http.Header{}
	jbHeaders.Set("User-Agent", "claude-cli/2.1.321 (external, jetbrains)")
	jbHeaders.Set("X-App", "cli")
	require.True(t, isStrictOfficialClaudeCodeTraffic(context.Background(), jbHeaders, probeBody, nil))

	// Third-party client (OpenCode / Cursor / curl) rejected!
	thirdPartyHeaders := http.Header{}
	thirdPartyHeaders.Set("User-Agent", "opencode/1.2.0")
	thirdPartyHeaders.Set("X-App", "cli")
	thirdPartyHeaders.Set("anthropic-beta", "oauth-2025-04-20")
	require.False(t, isStrictOfficialClaudeCodeTraffic(context.Background(), thirdPartyHeaders, validBody, nil))

	// Forged claude-cli UA without billing block / valid metadata rejected!
	forgedBody := []byte(`{"model":"claude-sonnet-4-6","max_tokens":4096,"system":[{"type":"text","text":"You are a helpful assistant."}],"messages":[{"role":"user","content":"hi"}]}`)
	require.False(t, isStrictOfficialClaudeCodeTraffic(context.Background(), vscodeHeaders, forgedBody, nil))
}

func TestClaudeAntiBanGuard_403RetryDisabledAndCookieAuthDisabled(t *testing.T) {
	cfg := &config.Config{
		Gateway: config.GatewayConfig{
			ClaudeOAuthDisable403Retry:   true,
			ClaudeOAuthDisableCookieAuth: true,
		},
	}
	gw := &GatewayService{cfg: cfg}
	claudeAcc := &Account{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth}
	require.False(t, gw.shouldRetryUpstreamError(claudeAcc, http.StatusForbidden))

	prev := IsClaudeOAuthDisableCookieAuthEnabled()
	SetClaudeOAuthDisableCookieAuthEnabled(true)
	defer SetClaudeOAuthDisableCookieAuthEnabled(prev)

	oauthSvc := NewOAuthService(nil, nil)
	defer oauthSvc.Stop()
	_, err := oauthSvc.CookieAuth(context.Background(), &CookieAuthInput{SessionKey: "sk-ant-sid01-test"})
	require.ErrorContains(t, err, "CookieAuth is disabled")
}

func TestClaudeRiskGuard_GraduatedCoolingAndTestPayload(t *testing.T) {
	now := time.Date(2026, 12, 12, 21, 0, 0, 0, time.UTC)
	repo := &claudeGuardAccountRepoStub{}
	blocker := &claudeGuardRuntimeBlockerStub{}
	cfg := &config.Config{
		Gateway: config.GatewayConfig{
			ClaudeRiskGuard: config.GatewayClaudeRiskGuardConfig{
				Enabled:                    true,
				WindowMinutes:              60,
				ThirdPartyWarningThreshold: 1,
				ForbiddenThreshold:         1,
				ImplicitRateLimitThreshold: 2,
				WAFChallengeThreshold:      2,
				CooldownStepsMinutes:       []int{120, 720, 2880},
			},
		},
	}
	guard := NewClaudeRiskGuard(cfg, repo, blocker)
	guard.nowFunc = func() time.Time { return now }

	acc := &Account{
		ID:       88,
		Name:     "claude-max-88",
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		Extra: map[string]any{
			claudeFPExtraUserID: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"account_uuid":      "11111111-2222-3333-4444-555555555555",
		},
	}

	// Stage 1: single third-party warning cools immediately for 120m (2h)
	require.True(t, guard.RecordSignal(context.Background(), acc, claudeRiskSignalThirdPartyWarning, "third-party apps"))
	require.Len(t, repo.tempUnschedCalls, 1)
	require.Equal(t, now.Add(120*time.Minute), repo.tempUnschedCalls[0].until)

	// Stage 2: 2 implicit 429s escalate to 720m (12h)
	now = now.Add(3 * time.Hour)
	require.False(t, guard.RecordSignal(context.Background(), acc, claudeRiskSignalImplicitRateLimit, "no reset header"))
	require.True(t, guard.RecordSignal(context.Background(), acc, claudeRiskSignalImplicitRateLimit, "no reset header"))
	require.Len(t, repo.tempUnschedCalls, 2)
	require.Equal(t, now.Add(720*time.Minute), repo.tempUnschedCalls[1].until)

	// Verify official-looking test payload reuses persisted device_id + billing attribution
	fp := ExtractPersistedClaudeFingerprint(acc)
	payload, ua, err := buildClaudeAccountTestPayload(acc, fp, "claude-sonnet-4-6")
	require.NoError(t, err)
	require.Contains(t, ua, "claude-cli/")
	meta, ok := payload["metadata"].(map[string]string)
	require.True(t, ok)
	parsedUID := ParseMetadataUserID(meta["user_id"])
	require.NotNil(t, parsedUID)
	require.Equal(t, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", parsedUID.DeviceID)
	require.Equal(t, "11111111-2222-3333-4444-555555555555", parsedUID.AccountUUID)
	rawPayload, _ := json.Marshal(payload)
	require.True(t, systemHasBillingAttributionBlock(rawPayload))
}

func TestOpenAIOAuthHTTPSProxyBlockedAndSideChannelStrictProxy(t *testing.T) {
	now := time.Now()
	future := now.Add(24 * time.Hour)
	past := now.Add(-time.Hour)

	proxyRepo := &stubAntiDowngradeProxyRepo{
		proxies: map[int64]*Proxy{
			1: {ID: 1, Name: "openai-https", Protocol: "https", Status: StatusActive, ExpiresAt: &future},
			2: {ID: 2, Name: "openai-socks5", Protocol: "socks5", Status: StatusActive, ExpiresAt: &future},
			3: {ID: 3, Name: "openai-expired", Protocol: "http", Status: StatusActive, ExpiresAt: &past},
		},
	}

	cfg := &config.Config{
		Gateway: config.GatewayConfig{
			OpenAIOAuthStrictProxy:           true,
			OpenAIOAuthTLSFingerprintEnabled: true,
		},
	}
	svc := &adminServiceImpl{cfg: cfg, proxyRepo: proxyRepo}

	httpsID := int64(1)
	socksID := int64(2)
	expiredID := int64(3)

	// https:// proxy rejected for OpenAI OAuth when uTLS is active
	require.ErrorContains(t, svc.validateOpenAIOAuthProxyPolicy(context.Background(), PlatformOpenAI, AccountTypeOAuth, false, 0, &httpsID), "bypasses uTLS")
	require.NoError(t, svc.validateOpenAIOAuthProxyPolicy(context.Background(), PlatformOpenAI, AccountTypeOAuth, false, 0, &socksID))

	// Runtime strict proxy check blocks https:// proxy
	accHTTPS := &Account{ID: 11, Platform: PlatformOpenAI, Type: AccountTypeOAuth, ProxyID: &httpsID, Proxy: proxyRepo.proxies[1]}
	require.True(t, isOpenAIOAuthBlockedByStrictProxy(cfg, accHTTPS, now))

	// Side-channel resolver (privacy opt-out, quota probe, codex probe) refuses nil/expired/https proxies
	prevStrict := IsOpenAIOAuthStrictProxyEnabled()
	prevTLS := IsOpenAIOAuthTLSDefaultEnabled()
	PublishOpenAIAntiDowngradeFlags(cfg)
	defer func() {
		SetOpenAIOAuthStrictProxyEnabled(prevStrict)
		openAIOAuthTLSDefaultFlag.Store(prevTLS)
	}()

	_, err := resolveOpenAIOAuthStrictProxyURL(context.Background(), proxyRepo, &Account{ID: 12, Platform: PlatformOpenAI, Type: AccountTypeOAuth})
	require.ErrorContains(t, err, "no active proxy")

	_, err = resolveOpenAIOAuthStrictProxyURL(context.Background(), proxyRepo, &Account{ID: 13, Platform: PlatformOpenAI, Type: AccountTypeOAuth, ProxyID: &expiredID})
	require.ErrorContains(t, err, "inactive or expired")

	_, err = resolveOpenAIOAuthStrictProxyURL(context.Background(), proxyRepo, &Account{ID: 14, Platform: PlatformOpenAI, Type: AccountTypeOAuth, ProxyID: &httpsID})
	require.ErrorContains(t, err, "bypasses uTLS")

	u, err := resolveOpenAIOAuthStrictProxyURL(context.Background(), proxyRepo, &Account{ID: 15, Platform: PlatformOpenAI, Type: AccountTypeOAuth, ProxyID: &socksID})
	require.NoError(t, err)
	require.NotEmpty(t, u)
}

func TestClaudePreExistingAccountDeterministicDeviceIDFallback(t *testing.T) {
	prev := IsClaudeOAuthPersistentIdentityEnabled()
	SetClaudeOAuthPersistentIdentityEnabled(true)
	defer SetClaudeOAuthPersistentIdentityEnabled(prev)

	// Legacy account without claude_user_id in Extra
	legacy := &Account{
		ID:       505,
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		Extra:    map[string]any{"account_uuid": "99999999-aaaa-4bbb-8ccc-dddddddddddd"},
	}

	fp1 := ExtractPersistedClaudeFingerprint(legacy)
	fp2 := ExtractPersistedClaudeFingerprint(legacy)
	require.NotNil(t, fp1)
	require.NotNil(t, fp2)
	require.True(t, claudeHexDeviceIDRe.MatchString(fp1.ClientID))
	require.Equal(t, fp1.ClientID, fp2.ClientID)
	require.Equal(t, fp1.StainlessOS, fp2.StainlessOS)
	require.Equal(t, fp1.StainlessArch, fp2.StainlessArch)

	// Backfilling account_uuid later must NOT rotate device_id or OS/Arch.
	withoutUUID := &Account{
		ID:       505,
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		Extra:    map[string]any{},
	}
	fpBeforeUUID := ExtractPersistedClaudeFingerprint(withoutUUID)
	require.NotNil(t, fpBeforeUUID)
	require.Equal(t, fpBeforeUUID.ClientID, fp1.ClientID)
	require.Equal(t, fpBeforeUUID.StainlessOS, fp1.StainlessOS)
	require.Equal(t, fpBeforeUUID.StainlessArch, fp1.StainlessArch)
}

func TestClaudeRiskGuard_GraduatedCoolingEscalatesAfterPostCooldownSuccess(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	cfg := &config.Config{
		Gateway: config.GatewayConfig{
			ClaudeRiskGuard: config.GatewayClaudeRiskGuardConfig{
				Enabled:                    true,
				WindowMinutes:              60,
				ThirdPartyWarningThreshold: 1,
				CooldownStepsMinutes:       []int{120, 720, 2880},
			},
		},
	}
	guard := NewClaudeRiskGuard(cfg, nil, nil)
	guard.nowFunc = func() time.Time { return now }
	acc := &Account{ID: 77, Name: "claude-1", Platform: PlatformAnthropic, Type: AccountTypeOAuth}

	// Stage 1: 120m cooldown
	require.True(t, guard.RecordSignal(context.Background(), acc, claudeRiskSignalThirdPartyWarning, "warn1"))
	require.Equal(t, 1, guard.states[acc.ID].coolingStage)
	require.Equal(t, now.Add(120*time.Minute), guard.states[acc.ID].cooldownUntil)

	// After the 120m cooldown expires, a single success must NOT reset coolingStage to 0
	now = now.Add(125 * time.Minute)
	guard.RecordSuccess(acc)
	require.Equal(t, 1, guard.states[acc.ID].coolingStage)

	// Next warning must escalate to stage 2 (720m)
	require.True(t, guard.RecordSignal(context.Background(), acc, claudeRiskSignalThirdPartyWarning, "warn2"))
	require.Equal(t, 2, guard.states[acc.ID].coolingStage)
	require.Equal(t, now.Add(720*time.Minute), guard.states[acc.ID].cooldownUntil)

	// Sustained post-cooldown healthy streak resets coolingStage back to 0
	now = now.Add(725 * time.Minute)
	for i := 0; i < claudeRiskHealthyResetStreak; i++ {
		guard.RecordSuccess(acc)
	}
	require.Equal(t, 0, guard.states[acc.ID].coolingStage)
}

func TestIsStrictOfficialClaudeCodeTraffic_MaxTokensOneProbeWithoutXApp(t *testing.T) {
	headers := http.Header{}
	headers.Set("User-Agent", "claude-cli/2.1.22 (external, cli)")
	body := []byte(`{"model":"claude-haiku-4-5-20251001","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}`)
	require.True(t, isStrictOfficialClaudeCodeTraffic(context.Background(), headers, body, nil))
}

func TestIsClaudeFatalBanMessage_IgnoresToSViolationContentError(t *testing.T) {
	_, isBan := isClaudeFatalBanMessage("Request rejected due to Terms of Service violation", nil)
	require.False(t, isBan)

	label, isBan := isClaudeFatalBanMessage("Your account has been suspended for Terms of Service suspension", nil)
	require.True(t, isBan)
	require.NotEmpty(t, label)
}

func TestIsClaudeOAuthBlockedByStrictProxy_HonorsGlobalTLSDefault(t *testing.T) {
	proxyID := int64(9)
	now := time.Now()
	cfg := &config.Config{
		Gateway: config.GatewayConfig{
			ClaudeOAuthStrictProxy:           true,
			ClaudeOAuthTLSFingerprintEnabled: true,
		},
	}
	// Pre-existing account without explicit extra.enable_tls_fingerprint
	accHTTPS := &Account{
		ID:       88,
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		ProxyID:  &proxyID,
		Proxy:    &Proxy{ID: proxyID, Protocol: "https", Status: StatusActive},
	}
	require.True(t, isClaudeOAuthBlockedByStrictProxy(cfg, accHTTPS, now))
}

func TestClaudeOAuth_NormalizesAcceptLanguageAndStandaloneSessionHeader(t *testing.T) {
	gin.SetMode(gin.TestMode)
	prev := IsClaudeOAuthPersistentIdentityEnabled()
	SetClaudeOAuthPersistentIdentityEnabled(true)
	defer SetClaudeOAuthPersistentIdentityEnabled(prev)

	cache := newClaudeMemoryIdentityCache()
	svc := &GatewayService{
		cfg:             &config.Config{},
		identityService: NewIdentityService(cache),
	}
	oauthAcc := &Account{
		ID:       91,
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		Extra: map[string]any{
			claudeFPExtraUserID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			claudeFPExtraOS:     "MacOS",
			claudeFPExtraArch:   "arm64",
			claudeFPExtraLocked: true,
		},
	}

	rawSess := "11111111-2222-4333-8444-555555555555"
	expectedSess := generateUUIDFromSeed("91::" + rawSess)

	// 1. /v1/messages OAuth without metadata.user_id (e.g. max_tokens=1 probe)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	c.Request.Header.Set("User-Agent", "claude-cli/2.1.321 (external, cli)")
	c.Request.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
	c.Request.Header.Set("X-Claude-Code-Session-Id", rawSess)
	probeBody := []byte(`{"model":"claude-haiku-4-5-20251001","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}`)

	req, _, err := svc.buildUpstreamRequest(context.Background(), c, oauthAcc, probeBody, "tok", "oauth", "claude-haiku-4-5-20251001", false, false)
	require.NoError(t, err)
	require.Equal(t, "*", getHeaderRaw(req.Header, "accept-language"))
	require.Equal(t, []string{"*"}, map[string][]string(req.Header)["accept-language"])
	require.Empty(t, req.Header["Accept-Language"])
	require.Equal(t, expectedSess, getHeaderRaw(req.Header, "X-Claude-Code-Session-Id"))

	// 2. /v1/messages/count_tokens OAuth without metadata.user_id
	ctReq, _, err := svc.buildCountTokensRequest(context.Background(), c, oauthAcc, probeBody, "tok", "oauth", "claude-haiku-4-5-20251001", false)
	require.NoError(t, err)
	require.Equal(t, "*", getHeaderRaw(ctReq.Header, "accept-language"))
	require.Equal(t, expectedSess, getHeaderRaw(ctReq.Header, "X-Claude-Code-Session-Id"))

	// 3. When client omits Accept-Language, do not inject one
	w2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(w2)
	c2.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	c2.Request.Header.Set("User-Agent", "claude-cli/2.1.321 (external, cli)")
	reqNoLang, _, err := svc.buildUpstreamRequest(context.Background(), c2, oauthAcc, probeBody, "tok", "oauth", "claude-haiku-4-5-20251001", false, false)
	require.NoError(t, err)
	require.Empty(t, getHeaderRaw(reqNoLang.Header, "accept-language"))

	// 4. API key account keeps client Accept-Language untouched
	apiKeyAcc := &Account{
		ID:       92,
		Platform: PlatformAnthropic,
		Type:     AccountTypeAPIKey,
	}
	apiReq, _, err := svc.buildUpstreamRequest(context.Background(), c, apiKeyAcc, probeBody, "sk-ant-test", "apikey", "claude-haiku-4-5-20251001", false, false)
	require.NoError(t, err)
	require.Equal(t, "zh-CN,zh;q=0.9,en;q=0.8", getHeaderRaw(apiReq.Header, "accept-language"))
}
