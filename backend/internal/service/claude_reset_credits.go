package service

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/Wei-Shaw/sub2api/internal/pkg/httpclient"
	"github.com/Wei-Shaw/sub2api/internal/pkg/proxyurl"
	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
)

var claudeResetGrantIDPattern = regexp.MustCompile(`^[a-z0-9_-]{1,40}$`)

const claudeResetUsageURL = "https://api.anthropic.com/api/oauth/usage?cedar_ember=1&skip_spend=1"

// ClaudeResetCredit is deliberately free of upstream grant and organization IDs.
type ClaudeResetCredit struct {
	Label            string             `json:"label"`
	ResetsLeft       int                `json:"resets_left"`
	StartsAt         *time.Time         `json:"starts_at,omitempty"`
	ExpiresAt        *time.Time         `json:"expires_at,omitempty"`
	Clears           []string           `json:"clears"`
	PercentUsed      map[string]float64 `json:"percent_used"`
	Blocking         []string           `json:"blocking"`
	UseRequiresLimit bool               `json:"use_requires_limit"`
	Redeemable       bool               `json:"redeemable"`
}

type ClaudeResetCredits struct {
	Eligible       bool                `json:"eligible"`
	AvailableCount int                 `json:"available_count"`
	Credits        []ClaudeResetCredit `json:"credits"`
	CooldownUntil  *time.Time          `json:"cooldown_until,omitempty"`
	WeeklyResetsAt *time.Time          `json:"weekly_resets_at,omitempty"`
	FetchedAt      time.Time           `json:"fetched_at"`
}

type claudeResetGrant struct {
	ID               string             `json:"id"`
	Label            string             `json:"label"`
	ResetsLeft       int                `json:"resets_left"`
	StartsAt         *time.Time         `json:"starts_at"`
	EndsAt           *time.Time         `json:"ends_at"`
	Clears           []string           `json:"clears"`
	Paused           bool               `json:"paused"`
	UsableNow        bool               `json:"usable_now"`
	UseRequiresLimit *bool              `json:"use_requires_limit"`
	PercentUsed      map[string]float64 `json:"percent_used"`
	Blocking         []string           `json:"blocking"`
}
type claudeResetBlock struct {
	Eligible       bool               `json:"eligible"`
	AtLimit        bool               `json:"at_limit"`
	Grants         []claudeResetGrant `json:"grants"`
	NextGrantID    string             `json:"next_grant_id"`
	CooldownUntil  *time.Time         `json:"cooldown_until"`
	WeeklyResetsAt *time.Time         `json:"weekly_resets_at"`
}

type claudeResetAccounts interface {
	GetByID(context.Context, int64) (*Account, error)
}
type claudeResetTokens interface {
	GetAccessToken(context.Context, *Account) (string, error)
}

type ClaudeResetCreditService struct {
	accounts claudeResetAccounts
	tokens   claudeResetTokens
	proxies  ProxyRepository
	settings *SettingService
	do       func(*http.Request, string) (*http.Response, error)
	now      func() time.Time

	// Redemption only; both are mandatory and never fail open.
	idempotency *IdempotencyCoordinator
	locks       LeaderLockCache
}

func NewClaudeResetCreditService(accounts AccountRepository, tokens *ClaudeTokenProvider, proxies ProxyRepository, settings *SettingService) *ClaudeResetCreditService {
	s := &ClaudeResetCreditService{accounts: accounts, tokens: tokens, proxies: proxies, settings: settings, now: time.Now}
	s.do = func(req *http.Request, proxy string) (*http.Response, error) {
		client, err := newClaudeResetUTLSHTTPClient(proxy)
		if err != nil {
			return nil, err
		}
		return client.Do(req)
	}
	return s
}

func newClaudeResetUTLSHTTPClient(proxy string) (*http.Client, error) {
	trimmed, parsedProxy, err := proxyurl.Parse(proxy)
	if err != nil {
		return nil, err
	}
	if IsClaudeOAuthTLSDefaultEnabled() || parsedProxy != nil {
		profile := &tlsfingerprint.Profile{Name: "Built-in Default (Node.js 24.x)"}
		tr := &http.Transport{
			DisableKeepAlives:     true,
			ForceAttemptHTTP2:     false,
			ResponseHeaderTimeout: 20 * time.Second,
			Proxy:                 nil, // Never let HTTP_PROXY/HTTPS_PROXY bypass uTLS or strict proxy.
		}
		if parsedProxy == nil {
			tr.DialTLSContext = tlsfingerprint.NewDialer(profile, nil).DialTLSContext
		} else {
			switch strings.ToLower(parsedProxy.Scheme) {
			case "socks5", "socks5h":
				tr.DialTLSContext = tlsfingerprint.NewSOCKS5ProxyDialer(profile, parsedProxy).DialTLSContext
			case "http":
				tr.DialTLSContext = tlsfingerprint.NewHTTPProxyDialer(profile, parsedProxy).DialTLSContext
			default:
				if IsClaudeOAuthStrictProxyEnabled() {
					return nil, infraerrors.ServiceUnavailable("CLAUDE_OAUTH_HTTPS_PROXY_UNSUPPORTED_FOR_UTLS", "https:// proxy bypasses uTLS; refusing Claude reset side-channel request")
				}
				client, clientErr := httpclient.GetClient(httpclient.Options{ProxyURL: trimmed, Timeout: 25 * time.Second, ValidateResolvedIP: true})
				if clientErr != nil {
					return nil, clientErr
				}
				isolated := *client
				isolated.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
				return &isolated, nil
			}
		}
		return &http.Client{
			Transport:     tr,
			Timeout:       25 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}, nil
	}
	client, err := httpclient.GetClient(httpclient.Options{ProxyURL: trimmed, Timeout: 25 * time.Second, ValidateResolvedIP: true})
	if err != nil {
		return nil, err
	}
	// Never forward OAuth credentials across redirects, even to another public host.
	isolated := *client
	isolated.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &isolated, nil
}

func (s *ClaudeResetCreditService) account(ctx context.Context, id int64) (*Account, string, string, error) {
	if IsClaudeOAuthDisableSideChannelProbesEnabled() {
		return nil, "", "", infraerrors.Forbidden("CLAUDE_SIDE_CHANNEL_DISABLED", "Claude reset credit side-channel probes are disabled for anti-ban protection")
	}
	a, err := s.accounts.GetByID(ctx, id)
	if err != nil {
		return nil, "", "", err
	}
	if a == nil || a.Platform != PlatformAnthropic || a.Type != AccountTypeOAuth {
		return nil, "", "", infraerrors.BadRequest("CLAUDE_RESET_OAUTH_REQUIRED", "Claude OAuth account required")
	}
	profile := false
	for _, scope := range strings.Fields(a.GetCredential("scope")) {
		if scope == "user:profile" {
			profile = true
		}
	}
	if !profile {
		return nil, "", "", infraerrors.BadRequest("CLAUDE_RESET_PROFILE_SCOPE_REQUIRED", "user:profile scope required")
	}
	proxy := ""
	if a.ProxyID != nil {
		p, e := s.proxies.GetByID(ctx, *a.ProxyID)
		if e != nil || p == nil {
			return nil, "", "", infraerrors.ServiceUnavailable("CLAUDE_RESET_PROXY_UNAVAILABLE", "account proxy unavailable")
		}
		if IsClaudeOAuthStrictProxyEnabled() {
			if !p.IsActive() || p.IsExpired(s.now()) {
				return nil, "", "", infraerrors.ServiceUnavailable("CLAUDE_OAUTH_PROXY_INACTIVE", "bound proxy is inactive or expired; refusing Claude reset side-channel request")
			}
			if isClaudeOAuthTLSEffectivelyEnabled(nil, a) && isHTTPSProxyProtocol(p.Protocol) {
				return nil, "", "", infraerrors.ServiceUnavailable("CLAUDE_OAUTH_HTTPS_PROXY_UNSUPPORTED_FOR_UTLS", "bound https:// proxy bypasses uTLS; refusing Claude reset side-channel request")
			}
		}
		proxy = p.URL()
	}
	if IsClaudeOAuthStrictProxyEnabled() && proxy == "" {
		return nil, "", "", infraerrors.ServiceUnavailable("CLAUDE_OAUTH_PROXY_REQUIRED", "Claude OAuth account lacks an active residential proxy; refusing direct VPS reset request")
	}
	token, err := s.tokens.GetAccessToken(ctx, a)
	if err != nil || strings.TrimSpace(token) == "" {
		return nil, "", "", infraerrors.ServiceUnavailable("CLAUDE_RESET_TOKEN_UNAVAILABLE", "OAuth token unavailable")
	}
	return a, token, proxy, nil
}

func (s *ClaudeResetCreditService) headers(ctx context.Context, req *http.Request, account *Account, token string) {
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("anthropic-beta", "oauth-2025-04-20")
	app := "cli"
	ua := ""
	if fp := ExtractPersistedClaudeFingerprint(account); fp != nil {
		ua = fp.UserAgent
		if fp.App != "" {
			app = fp.App
		}
	}
	if ua == "" {
		ua = "claude-cli/" + s.settings.GetClaudeCodeClientVersion(ctx) + " (external, cli)"
	}
	req.Header.Set("x-app", app)
	req.Header.Set("User-Agent", ua)
}

func (s *ClaudeResetCreditService) query(ctx context.Context, id int64) (*ClaudeResetCredits, error) {
	acct, token, proxy, err := s.account(ctx, id)
	if err != nil {
		return nil, err
	}
	block, err := s.fetchBlock(ctx, acct, token, proxy)
	if err != nil {
		return nil, err
	}
	return projectClaudeResetCredits(block, s.now()), nil
}

// fetchBlock returns the raw cedar_ember block (nil when absent). It carries grant
// IDs, so it must never leave the service.
func (s *ClaudeResetCreditService) fetchBlock(ctx context.Context, account *Account, token, proxy string) (*claudeResetBlock, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, claudeResetUsageURL, nil)
	if err != nil {
		return nil, err
	}
	s.headers(ctx, req, account, token)
	resp, err := s.do(req, proxy)
	if err != nil {
		return nil, infraerrors.ServiceUnavailable("CLAUDE_RESET_QUERY_FAILED", "reset status request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, infraerrors.New(http.StatusBadGateway, "CLAUDE_RESET_QUERY_FAILED", fmt.Sprintf("reset status upstream HTTP %d", resp.StatusCode))
	}
	var envelope map[string]json.RawMessage
	if err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&envelope); err != nil || envelope == nil {
		return nil, infraerrors.New(http.StatusBadGateway, "CLAUDE_RESET_STATUS_INVALID", "invalid reset status")
	}
	if _, ok := envelope["error"]; ok {
		return nil, infraerrors.New(http.StatusBadGateway, "CLAUDE_RESET_STATUS_INVALID", "invalid reset status")
	}
	var block *claudeResetBlock
	raw, present := envelope["cedar_ember"]
	if present && string(raw) != "null" {
		if err = json.Unmarshal(raw, &block); err != nil || block == nil || block.Grants == nil {
			return nil, infraerrors.New(http.StatusBadGateway, "CLAUDE_RESET_STATUS_INVALID", "invalid reset grants")
		}
	}
	return block, nil
}

func (s *ClaudeResetCreditService) Query(ctx context.Context, id int64) (*ClaudeResetCredits, error) {
	return s.query(ctx, id)
}

func projectClaudeResetCredits(b *claudeResetBlock, now time.Time) *ClaudeResetCredits {
	r := &ClaudeResetCredits{Credits: []ClaudeResetCredit{}, FetchedAt: now.UTC()}
	if b == nil {
		return r
	}
	r.Eligible = b.Eligible
	if b.CooldownUntil != nil && now.Before(*b.CooldownUntil) {
		r.CooldownUntil = b.CooldownUntil
	}
	r.WeeklyResetsAt = b.WeeklyResetsAt
	for _, g := range b.Grants {
		if !claudeResetGrantHeld(g, now) {
			continue
		}
		requires := g.UseRequiresLimit == nil || *g.UseRequiresLimit
		usable := claudeResetGrantRedeemable(b, g, now)
		used := map[string]float64{}
		for k, v := range g.PercentUsed {
			if v >= 0 && v <= 100 {
				used[k] = v
			}
		}
		r.Credits = append(r.Credits, ClaudeResetCredit{Label: g.Label, ResetsLeft: g.ResetsLeft, StartsAt: g.StartsAt, ExpiresAt: g.EndsAt, Clears: g.Clears, PercentUsed: used, Blocking: g.Blocking, UseRequiresLimit: requires, Redeemable: usable})
		if usable {
			r.AvailableCount += g.ResetsLeft
		}
	}
	return r
}

// claudeResetGrantHeld reports whether a grant is a live, well-formed credit.
func claudeResetGrantHeld(g claudeResetGrant, now time.Time) bool {
	return claudeResetGrantIDPattern.MatchString(g.ID) && len(g.Clears) > 0 && g.ResetsLeft > 0 && !g.Paused &&
		(g.StartsAt == nil || !now.Before(*g.StartsAt)) && (g.EndsAt == nil || now.Before(*g.EndsAt))
}

// claudeResetGrantRedeemable is the single gate shared by the query projection and
// redemption: only the upstream next grant, usable now, unblocked, outside cooldown,
// and with its at-limit requirement satisfied.
func claudeResetGrantRedeemable(b *claudeResetBlock, g claudeResetGrant, now time.Time) bool {
	if b == nil || !claudeResetGrantHeld(g, now) {
		return false
	}
	requires := g.UseRequiresLimit == nil || *g.UseRequiresLimit
	return b.Eligible && g.UsableNow && g.ID == b.NextGrantID && (!requires || b.AtLimit) && len(g.Blocking) == 0 &&
		(b.CooldownUntil == nil || !now.Before(*b.CooldownUntil))
}
