package service

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/stretchr/testify/require"
)

func newStrictClaudeHistoryConfig() *config.Config {
	cfg := &config.Config{}
	cfg.Gateway.ClaudeOAuthStrictProxy = true
	cfg.Gateway.ClaudeOAuthTLSFingerprintEnabled = true
	cfg.Gateway.ClaudeOAuthPersistentIdentity = true
	cfg.Gateway.ClaudeOAuthBlockCrossAccountHistory = true
	cfg.Gateway.ClaudeOAuthStrictLocalCacheGuard = true
	cfg.Gateway.ClaudeOAuthDisableSideChannelProbes = true
	cfg.Gateway.ClaudeOAuthEnforceRuntimeLimits = true
	cfg.Gateway.ClaudeOAuthDefaultConcurrency = 1
	cfg.Gateway.ClaudeOAuthDefaultMaxSessions = 2
	cfg.Gateway.ClaudeOAuthDefaultBaseRPM = 12
	cfg.Gateway.ClaudeOAuthHumanPacing = config.GatewayClaudeHumanPacingConfig{
		Enabled:                  true,
		MinUserMessageIntervalMs: 50,
		UserTurnJitterMinMs:      5,
		UserTurnJitterMaxMs:      15,
		ToolTurnJitterMinMs:      1,
		ToolTurnJitterMaxMs:      5,
		MaxNewSessionsPerHour:    2,
	}
	cfg.Gateway.ClaudeRiskGuard = config.GatewayClaudeRiskGuardConfig{
		Enabled:                    true,
		WindowMinutes:              60,
		ThirdPartyWarningThreshold: 1,
		ForbiddenThreshold:         1,
		ImplicitRateLimitThreshold: 2,
		WAFChallengeThreshold:      2,
		TokenConflictThreshold:     1,
		CooldownStepsMinutes:       []int{120, 720, 2880},
	}
	return cfg
}

func makeClaudeOAuthAccount(id int64, accountUUID string) *Account {
	return &Account{
		ID:          id,
		Name:        "claude-test",
		Platform:    PlatformAnthropic,
		Type:        AccountTypeOAuth,
		Status:      StatusActive,
		Schedulable: true,
		Extra: map[string]any{
			"account_uuid": accountUUID,
		},
	}
}

func TestClaudeHistoryGuard_SameAccountMultiTurnAllowedAndCrossAccountBlocked(t *testing.T) {
	cfg := newStrictClaudeHistoryConfig()
	guard := NewClaudeHistoryGuard(nil)
	acc1 := makeClaudeOAuthAccount(101, "11111111-1111-1111-1111-111111111111")
	acc2 := makeClaudeOAuthAccount(202, "22222222-2222-2222-2222-222222222222")

	session1 := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	headers1 := http.Header{}
	headers1.Set("X-Claude-Code-Session-Id", session1)
	turn1Body := []byte(`{
		"model":"claude-sonnet-4-6",
		"metadata":{"user_id":"{\"device_id\":\"` + strings.Repeat("a", 64) + `\",\"account_uuid\":\"\",\"session_id\":\"` + session1 + `\"}"},
		"messages":[{"role":"user","content":"Hello, help me refactor auth.go"}]
	}`)

	// Turn 1 (fresh conversation, no assistant history) is allowed on acc1.
	require.NoError(t, guard.ValidateRequestForAccount(context.Background(), cfg, acc1, headers1, turn1Body))

	// Simulate SSE response from acc1 containing thinking signature + tool_use + text.
	collector := NewClaudeStreamArtifactCollector()
	collector.ObserveEvent(map[string]any{
		"type":  "content_block_start",
		"index": float64(0),
		"content_block": map[string]any{
			"type": "thinking",
		},
	})
	collector.ObserveEvent(map[string]any{
		"type":  "content_block_delta",
		"index": float64(0),
		"delta": map[string]any{
			"type":      "signature_delta",
			"signature": "sig_part_1_",
		},
	})
	collector.ObserveEvent(map[string]any{
		"type":  "content_block_delta",
		"index": float64(0),
		"delta": map[string]any{
			"type":      "signature_delta",
			"signature": "sig_part_2_acc1",
		},
	})
	collector.ObserveEvent(map[string]any{
		"type":  "content_block_start",
		"index": float64(1),
		"content_block": map[string]any{
			"type": "tool_use",
			"id":   "toolu_01acc1xyz",
			"name": "Read",
		},
	})
	collector.ObserveEvent(map[string]any{
		"type":  "content_block_delta",
		"index": float64(2),
		"delta": map[string]any{
			"type": "text_delta",
			"text": "Sure, reading auth.go now.",
		},
	})
	guard.RecordServedRequest(context.Background(), cfg, acc1, headers1, turn1Body, collector.Artifacts())

	// Turn 2 on SAME acc1 with returned thinking signature & tool_use passes!
	turn2Body := []byte(`{
		"model":"claude-sonnet-4-6",
		"metadata":{"user_id":"{\"device_id\":\"` + strings.Repeat("a", 64) + `\",\"account_uuid\":\"\",\"session_id\":\"` + session1 + `\"}"},
		"messages":[
			{"role":"user","content":"Hello, help me refactor auth.go"},
			{"role":"assistant","content":[
				{"type":"thinking","thinking":"...","signature":"sig_part_1_sig_part_2_acc1"},
				{"type":"tool_use","id":"toolu_01acc1xyz","name":"Read","input":{}},
				{"type":"text","text":"Sure, reading auth.go now."}
			]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_01acc1xyz","content":"ok"}]}
		]
	}`)
	require.NoError(t, guard.ValidateRequestForAccount(context.Background(), cfg, acc1, headers1, turn2Body))

	// ResolvePinnedOwner must pin this request strictly to acc1.
	pinnedID, _ := guard.ResolvePinnedOwner(context.Background(), headers1, turn2Body)
	require.Equal(t, acc1.ID, pinnedID)

	// Replaying the SAME conversation on acc2 MUST be rejected with ClaudeAntiBanBlockError.
	err := guard.ValidateRequestForAccount(context.Background(), cfg, acc2, headers1, turn2Body)
	var blockErr *ClaudeAntiBanBlockError
	require.ErrorAs(t, err, &blockErr)
	require.Equal(t, "CLAUDE_CROSS_ACCOUNT_HISTORY", blockErr.Code)

	// Even if client generates a brand-new session_id, carrying acc1's thinking signature to acc2 MUST be rejected!
	sessionNew := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	headersNew := http.Header{}
	headersNew.Set("X-Claude-Code-Session-Id", sessionNew)
	replayedWithNewSession := []byte(strings.ReplaceAll(string(turn2Body), session1, sessionNew))
	err = guard.ValidateRequestForAccount(context.Background(), cfg, acc2, headersNew, replayedWithNewSession)
	require.ErrorAs(t, err, &blockErr)
	require.Equal(t, "CLAUDE_CROSS_ACCOUNT_HISTORY", blockErr.Code)
}

func TestClaudeHistoryGuard_BlocksUncleanedLocalCacheArtifacts(t *testing.T) {
	cfg := newStrictClaudeHistoryConfig()
	guard := NewClaudeHistoryGuard(nil)
	acc1 := makeClaudeOAuthAccount(101, "11111111-1111-1111-1111-111111111111")

	// Case 1: Foreign account_uuid from uncleaned ~/.claude.json oauthAccount
	sessA := "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	hA := http.Header{}
	hA.Set("X-Claude-Code-Session-Id", sessA)
	bodyForeignUUID := []byte(`{
		"model":"claude-sonnet-4-6",
		"metadata":{"user_id":"{\"device_id\":\"` + strings.Repeat("b", 64) + `\",\"account_uuid\":\"99999999-9999-9999-9999-999999999999\",\"session_id\":\"` + sessA + `\"}"},
		"messages":[{"role":"user","content":"hi"}]
	}`)
	err := guard.ValidateRequestForAccount(context.Background(), cfg, acc1, hA, bodyForeignUUID)
	var blockErr *ClaudeAntiBanBlockError
	require.ErrorAs(t, err, &blockErr)
	require.Equal(t, "CLAUDE_FOREIGN_ACCOUNT_UUID", blockErr.Code)

	// Case 2: Header vs Body session_id mismatch
	hMismatch := http.Header{}
	hMismatch.Set("X-Claude-Code-Session-Id", "dddddddd-dddd-4ddd-8ddd-dddddddddddd")
	bodySessMismatch := []byte(`{
		"model":"claude-sonnet-4-6",
		"metadata":{"user_id":"{\"device_id\":\"` + strings.Repeat("b", 64) + `\",\"account_uuid\":\"\",\"session_id\":\"` + sessA + `\"}"},
		"messages":[{"role":"user","content":"hi"}]
	}`)
	err = guard.ValidateRequestForAccount(context.Background(), cfg, acc1, hMismatch, bodySessMismatch)
	require.ErrorAs(t, err, &blockErr)
	require.Equal(t, "CLAUDE_LOCAL_CACHE_SESSION_MISMATCH", blockErr.Code)

	// Case 3: Unverified external multi-turn history (--resume from another account's ~/.claude/projects)
	bodyExternalThinking := []byte(`{
		"model":"claude-sonnet-4-6",
		"metadata":{"user_id":"{\"device_id\":\"` + strings.Repeat("b", 64) + `\",\"account_uuid\":\"\",\"session_id\":\"` + sessA + `\"}"},
		"messages":[
			{"role":"user","content":"old prompt from native login"},
			{"role":"assistant","content":[{"type":"thinking","thinking":"...","signature":"foreign_native_sig_123"},{"type":"text","text":"old answer"}]},
			{"role":"user","content":"continue"}
		]
	}`)
	err = guard.ValidateRequestForAccount(context.Background(), cfg, acc1, hA, bodyExternalThinking)
	require.ErrorAs(t, err, &blockErr)
	require.Equal(t, "CLAUDE_FOREIGN_HISTORY_UNVERIFIED", blockErr.Code)

	// Case 4: Unowned plain-text multi-turn history under strict local cache guard
	bodyUnownedPlain := []byte(`{
		"model":"claude-sonnet-4-6",
		"metadata":{"user_id":"{\"device_id\":\"` + strings.Repeat("b", 64) + `\",\"account_uuid\":\"\",\"session_id\":\"` + sessA + `\"}"},
		"messages":[
			{"role":"user","content":"old prompt"},
			{"role":"assistant","content":"old answer"},
			{"role":"user","content":"continue"}
		]
	}`)
	err = guard.ValidateRequestForAccount(context.Background(), cfg, acc1, hA, bodyUnownedPlain)
	require.ErrorAs(t, err, &blockErr)
	require.Equal(t, "CLAUDE_UNOWNED_MULTI_TURN_HISTORY", blockErr.Code)

	// Case 5: Foreign file_id reference
	bodyForeignFile := []byte(`{
		"model":"claude-sonnet-4-6",
		"metadata":{"user_id":"{\"device_id\":\"` + strings.Repeat("b", 64) + `\",\"account_uuid\":\"\",\"session_id\":\"` + sessA + `\"}"},
		"messages":[{"role":"user","content":[{"type":"document","source":{"type":"file","file_id":"file_01foreign"}}]}]
	}`)
	err = guard.ValidateRequestForAccount(context.Background(), cfg, acc1, hA, bodyForeignFile)
	require.ErrorAs(t, err, &blockErr)
	require.Equal(t, "CLAUDE_FOREIGN_RESOURCE_REF", blockErr.Code)
}

func TestClaudeRiskGuard_FastPathBlockAndStageRestoreAcrossRestart(t *testing.T) {
	cfg := newStrictClaudeHistoryConfig()
	acc := makeClaudeOAuthAccount(303, "33333333-3333-3333-3333-333333333333")
	ClearClaudeAccountRuntimeBlock(acc.ID)
	defer ClearClaudeAccountRuntimeBlock(acc.ID)

	// Simulate persisted stage=1 from before a process restart
	pastCooldown := time.Now().Add(-10 * time.Minute)
	acc.TempUnschedulableUntil = &pastCooldown
	acc.TempUnschedulableReason = "claude_risk_guard: signal=forbidden count=1/1 window=60m stage=1 cooldown=120m detail=403"

	guard := NewClaudeRiskGuard(cfg, nil, nil)
	now := time.Now()
	guard.nowFunc = func() time.Time { return now }

	// Next signal should escalate directly to stage 2 (720m), NOT reset to stage 1 (120m),
	// and immediately set the in-process fast-path runtime block even without DB/runtimeBlocker.
	cooled := guard.RecordSignal(context.Background(), acc, claudeRiskSignalForbidden, "second 403")
	require.True(t, cooled)
	require.True(t, IsClaudeAccountRuntimeBlocked(acc.ID, now.Add(1*time.Minute)))
	require.True(t, IsClaudeAccountRuntimeBlocked(acc.ID, now.Add(11*time.Hour)))
	require.False(t, IsClaudeAccountRuntimeBlocked(acc.ID, now.Add(13*time.Hour)))
}

func TestIdentityService_RewriteUserIDWorksWhenAccountUUIDEmptyAndLocksUASuffix(t *testing.T) {
	idSvc := NewIdentityService(nil)
	clientDevice := strings.Repeat("f", 64)
	accountDevice := strings.Repeat("1", 64)
	rawBody := []byte(`{"metadata":{"user_id":"{\"device_id\":\"` + clientDevice + `\",\"account_uuid\":\"foreign-uuid\",\"session_id\":\"11111111-1111-4111-8111-111111111111\"}"}}`)

	rewritten, err := idSvc.RewriteUserID(rawBody, 42, "", accountDevice, "claude-cli/2.1.321 (external, cli)")
	require.NoError(t, err)
	require.NotContains(t, string(rewritten), clientDevice)
	require.NotContains(t, string(rewritten), "foreign-uuid")
	require.Contains(t, string(rewritten), accountDevice)

	// Locked UA suffix upgrade preserves "(external, cli)" even when an incoming client sends "(external, vscode)".
	upgraded := upgradeClaudeUAVersionPreservingSuffix("claude-cli/2.1.321 (external, cli)", "claude-cli/2.1.330 (external, vscode)", "(external, cli)")
	require.Equal(t, "claude-cli/2.1.330 (external, cli)", upgraded)

	// Billing entrypoint sync aligns cc_entrypoint with locked x-app.
	billingBody := []byte(`{"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.321.abc; cc_entrypoint=vscode;"}]}`)
	synced := syncBillingHeaderEntrypoint(billingBody, "cli")
	require.Contains(t, string(synced), "cc_entrypoint=cli;")
	require.NotContains(t, string(synced), "cc_entrypoint=vscode;")
}

func TestClaudeHumanPacer_NewSessionCapAndMinInterval(t *testing.T) {
	cfg := newStrictClaudeHistoryConfig()
	acc := makeClaudeOAuthAccount(404, "44444444-4444-4444-4444-444444444444")
	pacer := &claudeHumanPacer{
		states:  make(map[int64]*claudeHumanAccountPacingState),
		nowFunc: time.Now,
	}

	require.True(t, pacer.CanAcceptNewSession(cfg, acc, "sess-1"))
	pacer.RecordSessionSeen(cfg, acc, "sess-1")
	require.True(t, pacer.CanAcceptNewSession(cfg, acc, "sess-2"))
	pacer.RecordSessionSeen(cfg, acc, "sess-2")
	// Cap is 2 new sessions/hour: existing sessions still pass, 3rd new session is rejected!
	require.True(t, pacer.CanAcceptNewSession(cfg, acc, "sess-1"))
	require.False(t, pacer.CanAcceptNewSession(cfg, acc, "sess-3"))

	// Pacing enforces minimum spacing on back-to-back real user turns.
	start := time.Now()
	require.NoError(t, pacer.PaceBeforeDispatch(context.Background(), cfg, acc, true, false))
	require.NoError(t, pacer.PaceBeforeDispatch(context.Background(), cfg, acc, true, false))
	require.GreaterOrEqual(t, time.Since(start), 50*time.Millisecond)
}

func TestClaudeStrictProxyBlocksCustomBaseURLAndRedactsLogs(t *testing.T) {
	cfg := newStrictClaudeHistoryConfig()
	proxyID := int64(10)
	acc := &Account{
		ID:       505,
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		ProxyID:  &proxyID,
		Proxy: &Proxy{
			ID:       proxyID,
			Protocol: "http",
			Host:     "1.2.3.4",
			Port:     8080,
			Status:   StatusActive,
		},
		Extra: map[string]any{
			"custom_base_url_enabled": true,
			"custom_base_url":         "https://relay.example.com",
		},
	}
	require.True(t, isClaudeOAuthBlockedByStrictProxy(cfg, acc, time.Now()))
	require.Error(t, validateClaudeOAuthCustomBaseURLForbidden(cfg, acc.Platform, acc.Type, acc.Extra))

	// Proxy credential redaction
	require.Equal(t, "http://1.2.3.4:8080", redactProxyURLForLog("http://secretuser:secretpass@1.2.3.4:8080"))
	require.Equal(t, "socks5://1.2.3.4:1080", redactProxyURLForLog("socks5://u:p@1.2.3.4:1080"))

	// Side-channel disable switch blocks ClaudeResetCreditService immediately.
	prev := IsClaudeOAuthDisableSideChannelProbesEnabled()
	SetClaudeOAuthDisableSideChannelProbesEnabled(true)
	defer SetClaudeOAuthDisableSideChannelProbesEnabled(prev)
	resetSvc := &ClaudeResetCreditService{now: time.Now}
	_, _, _, err := resetSvc.account(context.Background(), 505)
	require.Error(t, err)
	require.True(t, errors.Is(err, err) && strings.Contains(err.Error(), "disabled"))

	// All built-in Claude device presets must match Node.js 24.x uTLS stack.
	for _, preset := range claudeDeviceProfilePresets {
		require.True(t, strings.HasPrefix(preset.RuntimeVersion, "v24."), "preset runtime version %s must match Node.js 24.x uTLS", preset.RuntimeVersion)
		require.Equal(t, "cli", preset.App)
		require.Equal(t, "(external, cli)", preset.UASuffix)
	}

	// Custom base URL must be blocked for Claude OAuth even when strict_proxy is false (default config).
	defaultCfg := &config.Config{}
	require.True(t, isClaudeOAuthBlockedByStrictProxy(defaultCfg, acc, time.Now()))
	require.Error(t, validateClaudeOAuthCustomBaseURLForbidden(defaultCfg, acc.Platform, acc.Type, acc.Extra))
}

func TestClaudeHistoryGuard_CodexAdversarialRegressions(t *testing.T) {
	guard := NewClaudeHistoryGuard(nil)
	cfg := newStrictClaudeHistoryConfig()
	acc1 := makeClaudeOAuthAccount(11, "11111111-1111-1111-1111-111111111111")
	acc2 := makeClaudeOAuthAccount(22, "22222222-2222-2222-2222-222222222222")

	devHex := strings.Repeat("a", 64)
	// 1. max_tokens=1 probe must NOT bypass foreign thinking signatures or session mismatch.
	probeWithForeignSig := []byte(`{
		"model":"claude-sonnet-4-6",
		"max_tokens":1,
		"metadata":{"user_id":"{\"device_id\":\"` + devHex + `\",\"account_uuid\":\"\",\"session_id\":\"11111111-1111-4111-8111-111111111111\"}"},
		"messages":[
			{"role":"user","content":"hi"},
			{"role":"assistant","content":[{"type":"thinking","thinking":"x","signature":"forged-sig-probe"}]},
			{"role":"user","content":"continue"}
		]
	}`)
	err := guard.ValidateRequestForAccount(context.Background(), cfg, acc1, http.Header{}, probeWithForeignSig)
	var blockErr *ClaudeAntiBanBlockError
	require.ErrorAs(t, err, &blockErr)
	require.Equal(t, "CLAUDE_FOREIGN_HISTORY_UNVERIFIED", blockErr.Code)

	// 2. Known session_id of acc1 must NOT mask an unknown thinking signature or unknown file_id.
	knownSess := "22222222-2222-4222-8222-222222222222"
	turn1 := []byte(`{
		"model":"claude-sonnet-4-6",
		"metadata":{"user_id":"{\"device_id\":\"` + devHex + `\",\"account_uuid\":\"\",\"session_id\":\"` + knownSess + `\"}"},
		"messages":[{"role":"user","content":"first turn prompt"}]
	}`)
	require.NoError(t, guard.ValidateRequestForAccount(context.Background(), cfg, acc1, http.Header{}, turn1))
	guard.RecordServedRequest(context.Background(), cfg, acc1, http.Header{}, turn1, &ClaudeResponseArtifacts{
		AssistantSummary: "t:first reply",
	})

	injectedSig := []byte(`{
		"model":"claude-sonnet-4-6",
		"metadata":{"user_id":"{\"device_id\":\"` + devHex + `\",\"account_uuid\":\"\",\"session_id\":\"` + knownSess + `\"}"},
		"messages":[
			{"role":"user","content":"first turn prompt"},
			{"role":"assistant","content":[{"type":"thinking","thinking":"x","signature":"unknown-external-sig"}]},
			{"role":"user","content":"next"}
		]
	}`)
	err = guard.ValidateRequestForAccount(context.Background(), cfg, acc1, http.Header{}, injectedSig)
	require.ErrorAs(t, err, &blockErr)
	require.Equal(t, "CLAUDE_FOREIGN_HISTORY_UNVERIFIED", blockErr.Code)

	injectedFile := []byte(`{
		"model":"claude-sonnet-4-6",
		"metadata":{"user_id":"{\"device_id\":\"` + devHex + `\",\"account_uuid\":\"\",\"session_id\":\"` + knownSess + `\"}"},
		"messages":[
			{"role":"user","content":[{"type":"document","source":{"type":"file","file_id":"file_foreign_999"}}]}
		]
	}`)
	err = guard.ValidateRequestForAccount(context.Background(), cfg, acc1, http.Header{}, injectedFile)
	require.ErrorAs(t, err, &blockErr)
	require.Equal(t, "CLAUDE_FOREIGN_RESOURCE_REF", blockErr.Code)

	// 3. Concurrent first-turn race on the same session_id: acc1 claims first, acc2 is rejected immediately.
	raceSess := "33333333-3333-4333-8333-333333333333"
	raceTurn := []byte(`{
		"model":"claude-sonnet-4-6",
		"metadata":{"user_id":"{\"device_id\":\"` + devHex + `\",\"account_uuid\":\"\",\"session_id\":\"` + raceSess + `\"}"},
		"messages":[{"role":"user","content":"start race"}]
	}`)
	require.NoError(t, guard.ValidateRequestForAccount(context.Background(), cfg, acc1, http.Header{}, raceTurn))
	err = guard.ValidateRequestForAccount(context.Background(), cfg, acc2, http.Header{}, raceTurn)
	require.ErrorAs(t, err, &blockErr)
	require.Equal(t, "CLAUDE_CROSS_ACCOUNT_HISTORY", blockErr.Code)

	// 4. Trivial greeting ("hi" -> "Hello! How can I help?") must NOT collide across accounts.
	require.Empty(t, buildConversationAnchor("hi", "t:Hello! How can I help you today?"))
	require.NotEmpty(t, buildConversationAnchor("Refactor our billing service", "t:I have analyzed the billing service architecture and identified three concrete modules to refactor."))

	// 5. SSE fast-path artifact detector must flag signature/thinking/tool/file/text events.
	require.True(t, sseEventMayCarryClaudeArtifact("content_block_delta", []byte(`{"type":"content_block_delta","delta":{"type":"signature_delta","signature":"abc"}}`)))
	require.True(t, sseEventMayCarryClaudeArtifact("content_block_start", []byte(`{"type":"content_block_start","content_block":{"type":"tool_use","id":"toolu_1"}}`)))
	require.False(t, sseEventMayCarryClaudeArtifact("ping", []byte(`{"type":"ping"}`)))
}

type claudeTestRefreshRepo struct {
	AccountRepository
	account *Account
}

func (r *claudeTestRefreshRepo) GetByID(_ context.Context, _ int64) (*Account, error) {
	clone := *r.account
	return &clone, nil
}

func (r *claudeTestRefreshRepo) Update(_ context.Context, acc *Account) error {
	clone := *acc
	r.account = &clone
	return nil
}

func (r *claudeTestRefreshRepo) UpdateCredentials(_ context.Context, _ int64, creds map[string]any) error {
	r.account.Credentials = creds
	return nil
}

type claudeTestRefreshCache struct {
	lockOK  bool
	lockErr error
}

func (c *claudeTestRefreshCache) GetAccessToken(context.Context, string) (string, error) {
	return "", nil
}
func (c *claudeTestRefreshCache) SetAccessToken(context.Context, string, string, time.Duration) error {
	return nil
}
func (c *claudeTestRefreshCache) DeleteAccessToken(context.Context, string) error { return nil }
func (c *claudeTestRefreshCache) AcquireRefreshLock(context.Context, string, time.Duration) (bool, error) {
	return c.lockOK, c.lockErr
}
func (c *claudeTestRefreshCache) ReleaseRefreshLock(context.Context, string) error { return nil }

type claudeTestRefreshExec struct {
	needsRefresh bool
	refreshCalls int
	creds        map[string]any
}

func (e *claudeTestRefreshExec) CanRefresh(*Account) bool                  { return true }
func (e *claudeTestRefreshExec) NeedsRefresh(*Account, time.Duration) bool { return e.needsRefresh }
func (e *claudeTestRefreshExec) CacheKey(a *Account) string {
	return "claude:" + string(rune('0'+a.ID%10))
}
func (e *claudeTestRefreshExec) Refresh(context.Context, *Account) (map[string]any, error) {
	e.refreshCalls++
	return e.creds, nil
}

func TestOAuthRefreshAPI_ForceRefreshAndClaudeLockFailClosed(t *testing.T) {
	futureExpiry := time.Now().Add(6 * time.Hour).Format(time.RFC3339)
	acc := &Account{
		ID:       77,
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		Status:   StatusActive,
		Credentials: map[string]any{
			"access_token":  "old-token",
			"refresh_token": "old-refresh",
			"expires_at":    futureExpiry,
		},
	}
	repo := &claudeTestRefreshRepo{account: acc}
	cache := &claudeTestRefreshCache{lockOK: true}
	exec := &claudeTestRefreshExec{
		needsRefresh: false,
		creds: map[string]any{
			"access_token":  "new-token",
			"refresh_token": "new-refresh",
		},
	}
	api := NewOAuthRefreshAPI(repo, cache)
	res, err := api.ForceRefresh(context.Background(), acc, exec)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.True(t, res.Refreshed)
	require.Equal(t, 1, exec.refreshCalls)

	failCache := &claudeTestRefreshCache{lockErr: errors.New("redis unavailable")}
	apiFail := NewOAuthRefreshAPI(repo, failCache)
	_, err = apiFail.ForceRefresh(context.Background(), acc, exec)
	require.Error(t, err)
	require.Contains(t, err.Error(), "claude oauth refresh lock unavailable")
}

type claudeTestIdentityCache struct {
	fp *Fingerprint
}

func (c *claudeTestIdentityCache) GetFingerprint(context.Context, int64) (*Fingerprint, error) {
	if c.fp == nil {
		return nil, nil
	}
	cp := *c.fp
	return &cp, nil
}
func (c *claudeTestIdentityCache) SetFingerprint(_ context.Context, _ int64, fp *Fingerprint) error {
	cp := *fp
	c.fp = &cp
	return nil
}
func (c *claudeTestIdentityCache) GetMaskedSessionID(context.Context, int64) (string, error) {
	return "", nil
}
func (c *claudeTestIdentityCache) SetMaskedSessionID(context.Context, int64, string) error {
	return nil
}

func TestIdentityService_EnforcesLockedUASuffixOnPreExistingCachedFingerprint(t *testing.T) {
	cache := &claudeTestIdentityCache{
		fp: &Fingerprint{
			ClientID:  "legacy-client-id",
			UserAgent: "claude-cli/2.1.350 (external, claude-vscode)",
			UpdatedAt: time.Now().Unix(),
		},
	}
	svc := NewIdentityService(cache)
	extra, _ := EnsureClaudePersistentIdentityExtra(nil, "locked-ua-test")
	acc := &Account{
		ID:       88,
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		Extra:    extra,
	}
	headers := http.Header{"User-Agent": []string{"claude-cli/2.1.340 (external, claude-vscode)"}}
	fp, err := svc.GetOrCreateFingerprintForAccount(context.Background(), acc, headers)
	require.NoError(t, err)
	require.Equal(t, "claude-cli/2.1.350 (external, cli)", fp.UserAgent)
	require.Equal(t, "cli", fp.App)
}
