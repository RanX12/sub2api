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
	require.Equal(t, "127.0.0.1", cfg.Server.Host)
	require.Equal(t, 18080, cfg.Server.Port)
	require.Equal(t, int64(67108864), cfg.Gateway.RequestBodyMemoryBudgetBytes)
	require.Equal(t, "account_proxy", cfg.Gateway.ConnectionPoolIsolation)
}
