package service

import (
	"net/http"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
)

func (s *OpenAIGatewayService) SetPluginManager(manager *PluginManager) {
	s.pluginManager = manager
}

func (s *OpenAIGatewayService) SetTLSFingerprintProfileService(svc *TLSFingerprintProfileService) {
	s.tlsFPProfileService = svc
}

func (s *OpenAIGatewayService) resolveOpenAITLSProfile(account *Account) *tlsfingerprint.Profile {
	if account == nil || !account.IsOpenAIOAuthLike() {
		return nil
	}
	enabled := account.IsTLSFingerprintEnabled()
	if !enabled && s.cfg != nil && s.cfg.Gateway.OpenAIOAuthTLSFingerprintEnabled {
		// Honor explicit per-account false override if set; otherwise default enabled.
		if account.Extra != nil {
			if raw, exists := account.Extra["enable_tls_fingerprint"]; exists {
				if v, ok := raw.(bool); ok && !v {
					return nil
				}
			}
		}
		enabled = true
	}
	if !enabled {
		return nil
	}
	if s.tlsFPProfileService != nil {
		if id := account.GetTLSFingerprintProfileID(); id > 0 {
			if p := s.tlsFPProfileService.GetProfileByID(id); p != nil {
				return p
			}
		} else if id == -1 {
			if p := s.tlsFPProfileService.getRandomProfile(); p != nil {
				return p
			}
		}
	}
	return &tlsfingerprint.Profile{Name: "Built-in Default (OpenAI OAuth uTLS)"}
}

// doOpenAIUpstream 只在 OpenAI OAuth 能力绑定已启用时把真实请求交给插件。
// 插件返回标准 http.Response，响应解析、错误映射、SSE 和计费仍由现有核心链处理。
func (s *OpenAIGatewayService) doOpenAIUpstream(request *http.Request, proxyURL string, account *Account) (*http.Response, error) {
	// Defense-in-depth: refuse direct VPS egress for OpenAI OAuth accounts (including Spark shadows) under strict-proxy mode.
	if isOpenAIOAuthStrictProxyEnabledForConfig(s.cfg) &&
		account != nil &&
		isOpenAIOAuthGuardedAccount(account.Platform, account.Type, false) &&
		strings.TrimSpace(proxyURL) == "" {
		return nil, errOpenAIOAuthStrictProxyBlocked
	}
	if err := applyOpenAIOAuthRequestJitter(request.Context(), s.cfg, account); err != nil {
		return nil, err
	}
	if s.pluginManager != nil {
		response, handled, err := s.pluginManager.RoundTripOpenAIOAuth(request.Context(), request, proxyURL, account)
		if handled {
			return response, err
		}
	}
	// Compress only what goes over the wire, after every step that reads or
	// rewrites the body (including plugins) has run.
	if err := applyCodexRequestCompression(request, account); err != nil {
		return nil, err
	}
	if profile := s.resolveOpenAITLSProfile(account); profile != nil {
		return s.httpUpstream.DoWithTLS(request, proxyURL, account.ID, account.Concurrency, profile)
	}
	return s.httpUpstream.Do(request, proxyURL, account.ID, account.Concurrency)
}

// doOpenAIAccountTestUpstream 让 OpenAI OAuth 账号测试与真实转发使用同一插件路径。
// API Key 和未命中插件的账号保持各自原有的 HTTPUpstream 行为。
func (s *AccountTestService) doOpenAIAccountTestUpstream(
	request *http.Request,
	proxyURL string,
	account *Account,
	useTLSFallback bool,
) (*http.Response, error) {
	if s.pluginManager != nil {
		response, handled, err := s.pluginManager.RoundTripOpenAIOAuth(request.Context(), request, proxyURL, account)
		if handled {
			return response, err
		}
	}
	if useTLSFallback {
		return s.httpUpstream.DoWithTLS(
			request,
			proxyURL,
			account.ID,
			account.Concurrency,
			s.tlsFPProfileService.ResolveTLSProfile(account),
		)
	}
	return s.httpUpstream.Do(request, proxyURL, account.ID, account.Concurrency)
}
