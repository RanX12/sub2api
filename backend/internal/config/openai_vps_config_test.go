package config

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOpenAIVPSExampleConfigValidates(t *testing.T) {
	configPath, err := filepath.Abs(filepath.Join("..", "..", "..", "deploy", "vps", "config.openai-vps.yaml"))
	require.NoError(t, err)

	t.Setenv("CONFIG_FILE", configPath)
	t.Setenv("JWT_SECRET", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	t.Setenv("TOTP_ENCRYPTION_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

	cfg, err := Load()
	require.NoError(t, err)
	require.NotNil(t, cfg)

	require.True(t, cfg.Gateway.OpenAIOAuthStrictProxy)
	require.Equal(t, 1, cfg.Gateway.MaxOpenAIOAuthAccountsPerProxy)
	require.Equal(t, "session", cfg.Gateway.OpenAIOAuthDefaultFingerprintMode)
	require.Equal(t, 2, cfg.Gateway.OpenAIOAuthDefaultConcurrency)
	require.True(t, cfg.Gateway.OpenAIOAuthTLSFingerprintEnabled)
	require.Equal(t, 150, cfg.Gateway.OpenAIOAuthRequestJitterMaxMs)
	require.True(t, cfg.Gateway.OpenAIDegradationGuard.Enabled)
	require.Equal(t, []int{60, 720, 2880}, cfg.Gateway.OpenAIDegradationGuard.CooldownStepsMinutes)

	// Claude anti-ban guardrails & safe token refresh window
	require.True(t, cfg.Gateway.ClaudeOAuthStrictProxy)
	require.Equal(t, 1, cfg.Gateway.MaxClaudeOAuthAccountsPerProxy)
	require.True(t, cfg.Gateway.ClaudeOAuthDisableCookieAuth)
	require.True(t, cfg.Gateway.ClaudeOAuthStrictOfficialClient)
	require.Equal(t, 1, cfg.Gateway.ClaudeOAuthDefaultConcurrency)
	require.Equal(t, 2, cfg.Gateway.ClaudeOAuthDefaultMaxSessions)
	require.Equal(t, 12, cfg.Gateway.ClaudeOAuthDefaultBaseRPM)
	require.True(t, cfg.Gateway.ClaudeOAuthTLSFingerprintEnabled)
	require.Equal(t, 250, cfg.Gateway.ClaudeOAuthRequestJitterMaxMs)
	require.True(t, cfg.Gateway.ClaudeOAuthDisable403Retry)
	require.True(t, cfg.Gateway.ClaudeOAuthPassiveUsageOnly)
	require.True(t, cfg.Gateway.ClaudeOAuthLocalCountTokens)
	require.True(t, cfg.Gateway.ClaudeOAuthPersistentIdentity)
	require.True(t, cfg.Gateway.ClaudeOAuthBlockCrossAccountHistory)
	require.True(t, cfg.Gateway.ClaudeOAuthStrictLocalCacheGuard)
	require.True(t, cfg.Gateway.ClaudeOAuthDisableSideChannelProbes)
	require.True(t, cfg.Gateway.ClaudeOAuthEnforceRuntimeLimits)
	require.True(t, cfg.Gateway.ClaudeOAuthHumanPacing.Enabled)
	require.Equal(t, 1200, cfg.Gateway.ClaudeOAuthHumanPacing.MinUserMessageIntervalMs)
	require.Equal(t, 6, cfg.Gateway.ClaudeOAuthHumanPacing.MaxNewSessionsPerHour)
	require.True(t, cfg.Gateway.ClaudeRiskGuard.Enabled)
	require.Equal(t, 1, cfg.Gateway.ClaudeRiskGuard.TokenConflictThreshold)
	require.Equal(t, []int{120, 720, 2880}, cfg.Gateway.ClaudeRiskGuard.CooldownStepsMinutes)
	require.Equal(t, 1.0, cfg.TokenRefresh.AnthropicRefreshBeforeExpiryHours)
	require.Equal(t, 30, cfg.TokenRefresh.MinRefreshIntervalMinutes)

	require.Equal(t, "127.0.0.1", cfg.Server.Host)
	require.Equal(t, 18080, cfg.Server.Port)
	require.Equal(t, int64(67108864), cfg.Gateway.RequestBodyMemoryBudgetBytes)
	require.Equal(t, "account_proxy", cfg.Gateway.ConnectionPoolIsolation)
}
