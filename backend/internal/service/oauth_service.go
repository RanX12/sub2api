package service

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/Wei-Shaw/sub2api/internal/pkg/oauth"
	"github.com/Wei-Shaw/sub2api/internal/pkg/openai"
	"github.com/Wei-Shaw/sub2api/internal/pkg/xai"
)

// OpenAIOAuthClient interface for OpenAI OAuth operations
type OpenAIOAuthClient interface {
	ExchangeCode(ctx context.Context, code, codeVerifier, redirectURI, proxyURL, clientID string) (*openai.TokenResponse, error)
	RefreshToken(ctx context.Context, refreshToken, proxyURL string) (*openai.TokenResponse, error)
	RefreshTokenWithClientID(ctx context.Context, refreshToken, proxyURL string, clientID string) (*openai.TokenResponse, error)
}

// GrokOAuthClient interface for xAI/Grok OAuth operations.
type GrokOAuthClient interface {
	ExchangeCode(ctx context.Context, code, codeVerifier, redirectURI, proxyURL, clientID string) (*xai.TokenResponse, error)
	RefreshToken(ctx context.Context, refreshToken, proxyURL, clientID string) (*xai.TokenResponse, error)
	// LoginWithPassword exchanges email/password for a short-lived Web SSO cookie.
	// Callers must convert via ConvertSSOToBuild and must not persist password or raw SSO.
	LoginWithPassword(ctx context.Context, email, password, proxyURL string) (*GrokPasswordLoginResult, error)
	ConvertSSOToBuild(ctx context.Context, ssoToken, proxyURL string) (*xai.TokenResponse, error)
}

// GrokOAuthTokenService is the narrow refresh port used by Grok token providers.
type GrokOAuthTokenService interface {
	RefreshAccountToken(ctx context.Context, account *Account) (*GrokTokenInfo, error)
	BuildAccountCredentials(tokenInfo *GrokTokenInfo) map[string]any
}

// ClaudeOAuthClient handles HTTP requests for Claude OAuth flows
type ClaudeOAuthClient interface {
	GetOrganizationUUID(ctx context.Context, sessionKey, proxyURL string) (string, error)
	GetAuthorizationCode(ctx context.Context, sessionKey, orgUUID, scope, codeChallenge, state, proxyURL string) (string, error)
	ExchangeCodeForToken(ctx context.Context, code, codeVerifier, state, proxyURL string, isSetupToken bool) (*oauth.TokenResponse, error)
	RefreshToken(ctx context.Context, refreshToken, proxyURL string) (*oauth.TokenResponse, error)
}

// OAuthService handles OAuth authentication flows
type OAuthService struct {
	sessionStore    *oauth.SessionStore
	proxyRepo       ProxyRepository
	oauthClient     ClaudeOAuthClient
	refreshCoordMu  sync.RWMutex
	refreshAPI      *OAuthRefreshAPI
	refreshExecutor OAuthRefreshExecutor
}

// SetRefreshCoordinator attaches the unified OAuthRefreshAPI + Claude executor so
// manual/batch admin refreshes and CRS sync share the exact same distributed lock
// and detached-context rotation persistence as background and request-path refreshes.
func (s *OAuthService) SetRefreshCoordinator(api *OAuthRefreshAPI, executor OAuthRefreshExecutor) {
	if s == nil {
		return
	}
	s.refreshCoordMu.Lock()
	s.refreshAPI = api
	s.refreshExecutor = executor
	s.refreshCoordMu.Unlock()
}

// RefreshAccountCredentialsLocked performs a force refresh under the unified
// distributed + local lock and persists rotated credentials atomically.
// Returns (updatedAccount, true, nil) when handled by the unified coordinator,
// or (nil, false, nil) when no coordinator is configured (unit tests).
func (s *OAuthService) RefreshAccountCredentialsLocked(ctx context.Context, account *Account) (*Account, bool, error) {
	if s == nil || account == nil {
		return nil, false, nil
	}
	s.refreshCoordMu.RLock()
	api := s.refreshAPI
	exec := s.refreshExecutor
	s.refreshCoordMu.RUnlock()
	if api == nil || exec == nil {
		return nil, false, nil
	}
	// ForceRefresh skips the proactive NeedsRefresh window while still acquiring
	// the exact same local+Redis lock and detached persistence.
	res, err := api.ForceRefresh(ctx, account, exec)
	if err != nil {
		return nil, true, err
	}
	if res == nil {
		return nil, true, fmt.Errorf("oauth refresh returned empty result")
	}
	if res.LockHeld {
		return nil, true, infraerrors.Conflict("CLAUDE_REFRESH_IN_PROGRESS", "token refresh for this Claude account is already in progress; please retry in a few seconds")
	}
	if !res.Refreshed {
		return nil, true, fmt.Errorf("claude oauth refresh did not execute (account may be inactive or non-refreshable)")
	}
	return res.Account, true, nil
}

// NewOAuthService creates a new OAuth service
func NewOAuthService(proxyRepo ProxyRepository, oauthClient ClaudeOAuthClient) *OAuthService {
	return &OAuthService{
		sessionStore: oauth.NewSessionStore(),
		proxyRepo:    proxyRepo,
		oauthClient:  oauthClient,
	}
}

// GenerateAuthURLResult contains the authorization URL and session info
type GenerateAuthURLResult struct {
	AuthURL   string `json:"auth_url"`
	SessionID string `json:"session_id"`
}

// GenerateAuthURL generates an OAuth authorization URL with full scope
func (s *OAuthService) GenerateAuthURL(ctx context.Context, proxyID *int64) (*GenerateAuthURLResult, error) {
	return s.generateAuthURLWithScope(ctx, oauth.ScopeOAuth, proxyID)
}

// GenerateSetupTokenURL generates an OAuth authorization URL for setup token (inference only)
func (s *OAuthService) GenerateSetupTokenURL(ctx context.Context, proxyID *int64) (*GenerateAuthURLResult, error) {
	scope := oauth.ScopeInference
	return s.generateAuthURLWithScope(ctx, scope, proxyID)
}

func (s *OAuthService) generateAuthURLWithScope(ctx context.Context, scope string, proxyID *int64) (*GenerateAuthURLResult, error) {
	// Generate PKCE values
	state, err := oauth.GenerateState()
	if err != nil {
		return nil, fmt.Errorf("failed to generate state: %w", err)
	}

	codeVerifier, err := oauth.GenerateCodeVerifier()
	if err != nil {
		return nil, fmt.Errorf("failed to generate code verifier: %w", err)
	}

	codeChallenge := oauth.GenerateCodeChallenge(codeVerifier)

	// Generate session ID
	sessionID, err := oauth.GenerateSessionID()
	if err != nil {
		return nil, fmt.Errorf("failed to generate session ID: %w", err)
	}

	// Get proxy URL if specified
	proxyURL, err := s.resolveClaudeOAuthProxyURL(ctx, proxyID, "initiate Claude OAuth")
	if err != nil {
		return nil, err
	}

	// Store session
	session := &oauth.OAuthSession{
		State:        state,
		CodeVerifier: codeVerifier,
		Scope:        scope,
		ProxyURL:     proxyURL,
		CreatedAt:    time.Now(),
	}
	s.sessionStore.Set(sessionID, session)

	// Build authorization URL
	authURL := oauth.BuildAuthorizationURL(state, codeChallenge, scope)

	return &GenerateAuthURLResult{
		AuthURL:   authURL,
		SessionID: sessionID,
	}, nil
}

// ExchangeCodeInput represents the input for code exchange
type ExchangeCodeInput struct {
	SessionID string
	Code      string
	ProxyID   *int64
}

// TokenInfo represents the token information stored in credentials
type TokenInfo struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	ExpiresAt    int64  `json:"expires_at"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
	OrgUUID      string `json:"org_uuid,omitempty"`
	AccountUUID  string `json:"account_uuid,omitempty"`
	EmailAddress string `json:"email_address,omitempty"`
}

// ExchangeCode exchanges authorization code for tokens
func (s *OAuthService) ExchangeCode(ctx context.Context, input *ExchangeCodeInput) (*TokenInfo, error) {
	// Get session
	session, ok := s.sessionStore.Get(input.SessionID)
	if !ok {
		return nil, fmt.Errorf("session not found or expired")
	}

	// Get proxy URL
	proxyURL := session.ProxyURL
	if input.ProxyID != nil {
		resolved, err := s.resolveClaudeOAuthProxyURL(ctx, input.ProxyID, "exchange Claude OAuth code")
		if err != nil {
			return nil, err
		}
		proxyURL = resolved
	} else if IsClaudeOAuthStrictProxyEnabled() && proxyURL == "" {
		return nil, infraerrors.BadRequest("CLAUDE_OAUTH_PROXY_REQUIRED", "an active residential proxy is required to exchange Claude OAuth code")
	}

	// Determine if this is a setup token (scope is inference only)
	isSetupToken := session.Scope == oauth.ScopeInference

	// Exchange code for token
	tokenInfo, err := s.exchangeCodeForToken(ctx, input.Code, session.CodeVerifier, session.State, proxyURL, isSetupToken)
	if err != nil {
		return nil, err
	}

	// Delete session after successful exchange
	s.sessionStore.Delete(input.SessionID)

	return tokenInfo, nil
}

// CookieAuthInput represents the input for cookie-based authentication
type CookieAuthInput struct {
	SessionKey string
	ProxyID    *int64
	Scope      string // "full" or "inference"
}

// CookieAuth performs OAuth using sessionKey (cookie-based auto-auth)
func (s *OAuthService) CookieAuth(ctx context.Context, input *CookieAuthInput) (*TokenInfo, error) {
	if IsClaudeOAuthDisableCookieAuthEnabled() {
		return nil, infraerrors.BadRequest(
			"CLAUDE_COOKIE_AUTH_DISABLED",
			"Claude sessionKey CookieAuth is disabled for anti-ban protection; use strict same-proxy PKCE OAuth or native Claude Code credentials import instead",
		)
	}
	// Get proxy URL if specified
	proxyURL, err := s.resolveClaudeOAuthProxyURL(ctx, input.ProxyID, "perform Claude CookieAuth")
	if err != nil {
		return nil, err
	}

	// Determine scope and if this is a setup token
	// Internal API call uses ScopeAPI (org:create_api_key not supported)
	scope := oauth.ScopeAPI
	isSetupToken := false
	if input.Scope == "inference" {
		scope = oauth.ScopeInference
		isSetupToken = true
	}

	// Step 1: Get organization info using sessionKey
	orgUUID, err := s.getOrganizationUUID(ctx, input.SessionKey, proxyURL)
	if err != nil {
		return nil, fmt.Errorf("failed to get organization info: %w", err)
	}

	// Step 2: Generate PKCE values
	codeVerifier, err := oauth.GenerateCodeVerifier()
	if err != nil {
		return nil, fmt.Errorf("failed to generate code verifier: %w", err)
	}
	codeChallenge := oauth.GenerateCodeChallenge(codeVerifier)

	state, err := oauth.GenerateState()
	if err != nil {
		return nil, fmt.Errorf("failed to generate state: %w", err)
	}

	// Step 3: Get authorization code using cookie
	authCode, err := s.getAuthorizationCode(ctx, input.SessionKey, orgUUID, scope, codeChallenge, state, proxyURL)
	if err != nil {
		return nil, fmt.Errorf("failed to get authorization code: %w", err)
	}

	// Step 4: Exchange code for token
	tokenInfo, err := s.exchangeCodeForToken(ctx, authCode, codeVerifier, state, proxyURL, isSetupToken)
	if err != nil {
		return nil, fmt.Errorf("failed to exchange code: %w", err)
	}

	// Ensure org_uuid is set (from step 1 if not from token response)
	if tokenInfo.OrgUUID == "" && orgUUID != "" {
		tokenInfo.OrgUUID = orgUUID
		log.Printf("[OAuth] Set org_uuid from cookie auth")
	}

	return tokenInfo, nil
}

// getOrganizationUUID gets the organization UUID from claude.ai using sessionKey
func (s *OAuthService) getOrganizationUUID(ctx context.Context, sessionKey, proxyURL string) (string, error) {
	return s.oauthClient.GetOrganizationUUID(ctx, sessionKey, proxyURL)
}

// getAuthorizationCode gets the authorization code using sessionKey
func (s *OAuthService) getAuthorizationCode(ctx context.Context, sessionKey, orgUUID, scope, codeChallenge, state, proxyURL string) (string, error) {
	return s.oauthClient.GetAuthorizationCode(ctx, sessionKey, orgUUID, scope, codeChallenge, state, proxyURL)
}

// exchangeCodeForToken exchanges authorization code for tokens
func (s *OAuthService) exchangeCodeForToken(ctx context.Context, code, codeVerifier, state, proxyURL string, isSetupToken bool) (*TokenInfo, error) {
	tokenResp, err := s.oauthClient.ExchangeCodeForToken(ctx, code, codeVerifier, state, proxyURL, isSetupToken)
	if err != nil {
		return nil, err
	}

	tokenInfo := &TokenInfo{
		AccessToken:  tokenResp.AccessToken,
		TokenType:    tokenResp.TokenType,
		ExpiresIn:    tokenResp.ExpiresIn,
		ExpiresAt:    time.Now().Unix() + tokenResp.ExpiresIn,
		RefreshToken: tokenResp.RefreshToken,
		Scope:        tokenResp.Scope,
	}

	if tokenResp.Organization != nil && tokenResp.Organization.UUID != "" {
		tokenInfo.OrgUUID = tokenResp.Organization.UUID
		log.Printf("[OAuth] Got org_uuid")
	}
	if tokenResp.Account != nil {
		if tokenResp.Account.UUID != "" {
			tokenInfo.AccountUUID = tokenResp.Account.UUID
			log.Printf("[OAuth] Got account_uuid")
		}
		if tokenResp.Account.EmailAddress != "" {
			tokenInfo.EmailAddress = tokenResp.Account.EmailAddress
			log.Printf("[OAuth] Got email_address")
		}
	}

	return tokenInfo, nil
}

// RefreshToken refreshes an OAuth token
func (s *OAuthService) RefreshToken(ctx context.Context, refreshToken string, proxyURL string) (*TokenInfo, error) {
	tokenResp, err := s.oauthClient.RefreshToken(ctx, refreshToken, proxyURL)
	if err != nil {
		return nil, err
	}

	return &TokenInfo{
		AccessToken:  tokenResp.AccessToken,
		TokenType:    tokenResp.TokenType,
		ExpiresIn:    tokenResp.ExpiresIn,
		ExpiresAt:    time.Now().Unix() + tokenResp.ExpiresIn,
		RefreshToken: tokenResp.RefreshToken,
		Scope:        tokenResp.Scope,
	}, nil
}

// RefreshAccountToken refreshes token for an account
func (s *OAuthService) RefreshAccountToken(ctx context.Context, account *Account) (*TokenInfo, error) {
	refreshToken := account.GetCredential("refresh_token")
	if refreshToken == "" {
		return nil, fmt.Errorf("no refresh token available")
	}

	var proxyURL string
	if account.ProxyID != nil && s.proxyRepo != nil {
		proxy, err := s.proxyRepo.GetByID(ctx, *account.ProxyID)
		if err != nil {
			if IsClaudeOAuthStrictProxyEnabled() {
				return nil, infraerrors.Newf(http.StatusServiceUnavailable, "CLAUDE_OAUTH_PROXY_UNAVAILABLE", "failed to load bound proxy for Claude token refresh: %v", err)
			}
		} else if proxy != nil {
			if IsClaudeOAuthStrictProxyEnabled() && (!proxy.IsActive() || proxy.IsExpired(time.Now())) {
				return nil, infraerrors.New(http.StatusServiceUnavailable, "CLAUDE_OAUTH_PROXY_INACTIVE", "bound proxy is inactive or expired; refusing direct VPS Claude token refresh")
			}
			if IsClaudeOAuthStrictProxyEnabled() && isClaudeOAuthTLSEffectivelyEnabled(nil, account) && isHTTPSProxyProtocol(proxy.Protocol) {
				return nil, infraerrors.New(http.StatusServiceUnavailable, "CLAUDE_OAUTH_HTTPS_PROXY_UNSUPPORTED_FOR_UTLS", "bound https:// proxy bypasses uTLS; refusing Claude token refresh")
			}
			proxyURL = proxy.URL()
		}
	}
	if IsClaudeOAuthStrictProxyEnabled() && proxyURL == "" {
		return nil, infraerrors.New(http.StatusServiceUnavailable, "CLAUDE_OAUTH_PROXY_REQUIRED", "Claude OAuth account has no active proxy; refusing direct VPS token refresh")
	}

	return s.RefreshToken(ctx, refreshToken, proxyURL)
}

func (s *OAuthService) resolveClaudeOAuthProxyURL(ctx context.Context, proxyID *int64, action string) (string, error) {
	var proxyURL string
	if proxyID != nil && s.proxyRepo != nil {
		proxy, err := s.proxyRepo.GetByID(ctx, *proxyID)
		if err != nil {
			if IsClaudeOAuthStrictProxyEnabled() {
				return "", infraerrors.BadRequest("CLAUDE_OAUTH_PROXY_NOT_FOUND", fmt.Sprintf("proxy not found: %v", err))
			}
		} else if proxy != nil {
			if IsClaudeOAuthStrictProxyEnabled() && (!proxy.IsActive() || proxy.IsExpired(time.Now())) {
				return "", infraerrors.BadRequest("CLAUDE_OAUTH_PROXY_INACTIVE", "selected proxy is inactive or expired")
			}
			if IsClaudeOAuthStrictProxyEnabled() && IsClaudeOAuthTLSDefaultEnabled() && isHTTPSProxyProtocol(proxy.Protocol) {
				return "", infraerrors.BadRequest("CLAUDE_OAUTH_HTTPS_PROXY_UNSUPPORTED_FOR_UTLS", "https:// proxy bypasses uTLS; use http:// or socks5:// residential proxy")
			}
			proxyURL = proxy.URL()
		}
	}
	if IsClaudeOAuthStrictProxyEnabled() && proxyURL == "" {
		return "", infraerrors.BadRequest("CLAUDE_OAUTH_PROXY_REQUIRED", fmt.Sprintf("an active residential proxy is required to %s", action))
	}
	return proxyURL, nil
}

// Stop stops the session store cleanup goroutine
func (s *OAuthService) Stop() {
	s.sessionStore.Stop()
}
