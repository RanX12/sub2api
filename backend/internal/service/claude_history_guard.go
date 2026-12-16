package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/tidwall/gjson"
)

const (
	claudeHistoryOwnerTTL         = 7 * 24 * time.Hour
	claudeHistoryMaxMemoryEntries = 50000
	claudeHistoryKindSession      = "sid"
	claudeHistoryKindAnchor       = "anc"
	claudeHistoryKindThinkingSig  = "sig"
	claudeHistoryKindRedacted     = "red"
	claudeHistoryKindToolUse      = "tul"
	claudeHistoryKindContainer    = "ctr"
	claudeHistoryKindFile         = "fil"
)

// ClaudeHistoryOwnerCache is an optional Redis-backed persistence layer implemented
// by repository.gatewayCache so session/history ownership survives process restarts.
type ClaudeHistoryOwnerCache interface {
	GetClaudeArtifactOwner(ctx context.Context, kind, key string) (int64, error)
	SetClaudeArtifactOwner(ctx context.Context, kind, key string, accountID int64, ttl time.Duration) error
}

// ClaudeHistoryOwnerClaimer is an optional atomic compare-and-claim extension
// implemented by repository.gatewayCache so concurrent first-turn requests across
// instances cannot overwrite an existing owner.
type ClaudeHistoryOwnerClaimer interface {
	ClaimClaudeArtifactOwner(ctx context.Context, kind, key string, accountID int64, ttl time.Duration) (int64, error)
}

// ClaudeAntiBanBlockError signals a hard, non-failover rejection for anti-ban safety
// (e.g. cross-account conversation history or uncleaned local Claude Code cache).
// GatewayHandler must return this directly to the client without failing over to
// another Claude OAuth account.
type ClaudeAntiBanBlockError struct {
	StatusCode int
	ErrorType  string
	Code       string
	Message    string
}

func (e *ClaudeAntiBanBlockError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

type claudePinnedOwnerCtxKey struct{}

// WithPinnedClaudeOwnerAccountID attaches a resolved Claude OAuth owner account ID
// to ctx so scheduling strictly pins the conversation to its original account.
func WithPinnedClaudeOwnerAccountID(ctx context.Context, accountID int64) context.Context {
	if ctx == nil || accountID <= 0 {
		return ctx
	}
	return context.WithValue(ctx, claudePinnedOwnerCtxKey{}, accountID)
}

// PinnedClaudeOwnerAccountIDFromContext returns the strictly pinned Claude OAuth
// owner account ID for the current request, or 0 if none.
func PinnedClaudeOwnerAccountIDFromContext(ctx context.Context) int64 {
	if ctx == nil {
		return 0
	}
	if id, ok := ctx.Value(claudePinnedOwnerCtxKey{}).(int64); ok && id > 0 {
		return id
	}
	return 0
}

// ClaudeIncomingHistoryArtifacts holds conversation/cache lineage signals extracted
// from an incoming Anthropic /v1/messages or /v1/messages/count_tokens request.
type ClaudeIncomingHistoryArtifacts struct {
	MetadataSessionID         string
	HeaderSessionID           string
	EffectiveSessionID        string
	MetadataAccountUUID       string
	HeaderBodySessionMismatch bool
	HasAssistantHistory       bool
	FirstUserText             string
	FirstTurnAnchor           string
	ThinkingSigHashes         []string
	RedactedThinkingHashes    []string
	ToolUseIDs                []string
	FileIDs                   []string
	ContainerIDs              []string
	HasProbeMaxTokensOne      bool
}

// ClaudeResponseArtifacts holds cryptographic/stateful markers returned by Anthropic
// for a single assistant turn so future turns can prove ownership by the same account.
type ClaudeResponseArtifacts struct {
	ThinkingSigHashes      []string
	RedactedThinkingHashes []string
	ToolUseIDs             []string
	ContainerIDs           []string
	FileIDs                []string
	AssistantSummary       string
}

type claudeArtifactOwnerEntry struct {
	accountID int64
	expiresAt time.Time
}

// ClaudeHistoryGuard enforces strict account ownership over Claude OAuth sessions
// and multi-turn conversation histories to prevent cross-account replay and
// uncleaned local-cache history leaks.
type ClaudeHistoryGuard struct {
	mu      sync.RWMutex
	entries map[string]claudeArtifactOwnerEntry
	cache   ClaudeHistoryOwnerCache
	nowFunc func() time.Time
}

func NewClaudeHistoryGuard(gatewayCache GatewayCache) *ClaudeHistoryGuard {
	g := &ClaudeHistoryGuard{
		entries: make(map[string]claudeArtifactOwnerEntry),
		nowFunc: time.Now,
	}
	if ownerCache, ok := gatewayCache.(ClaudeHistoryOwnerCache); ok {
		g.cache = ownerCache
	}
	return g
}

func hashClaudeArtifact(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16]) // 128-bit hex key is collision-safe and compact for Redis
}

func claudeArtifactCompositeKey(kind, key string) string {
	return kind + ":" + key
}

func (g *ClaudeHistoryGuard) lookupOwner(ctx context.Context, kind, key string) int64 {
	if g == nil || key == "" {
		return 0
	}
	now := g.nowFunc()
	ck := claudeArtifactCompositeKey(kind, key)

	g.mu.RLock()
	if entry, ok := g.entries[ck]; ok && now.Before(entry.expiresAt) {
		g.mu.RUnlock()
		return entry.accountID
	}
	g.mu.RUnlock()

	if g.cache != nil {
		lookupCtx := ctx
		if lookupCtx == nil {
			lookupCtx = context.Background()
		}
		if ownerID, err := g.cache.GetClaudeArtifactOwner(lookupCtx, kind, key); err == nil && ownerID > 0 {
			g.setLocalOwner(ck, ownerID, now.Add(claudeHistoryOwnerTTL))
			return ownerID
		}
	}
	return 0
}

func (g *ClaudeHistoryGuard) recordOwner(ctx context.Context, kind, key string, accountID int64) {
	if g == nil || key == "" || accountID <= 0 {
		return
	}
	now := g.nowFunc()
	ck := claudeArtifactCompositeKey(kind, key)
	owner, claimed := g.setLocalOwner(ck, accountID, now.Add(claudeHistoryOwnerTTL))
	if !claimed && owner > 0 && owner != accountID {
		// Never overwrite an existing owner on concurrent races.
		return
	}

	if g.cache != nil {
		writeCtx, cancel := context.WithTimeout(context.WithoutCancel(nonNilContext(ctx)), 2*time.Second)
		defer cancel()
		if claimer, ok := g.cache.(ClaudeHistoryOwnerClaimer); ok {
			if existing, err := claimer.ClaimClaudeArtifactOwner(writeCtx, kind, key, accountID, claudeHistoryOwnerTTL); err == nil && existing > 0 && existing != accountID {
				g.forceLocalOwner(ck, existing, now.Add(claudeHistoryOwnerTTL))
			}
			return
		}
		_ = g.cache.SetClaudeArtifactOwner(writeCtx, kind, key, accountID, claudeHistoryOwnerTTL)
	}
}

// claimOrVerifyOwner atomically claims (kind, key) for accountID if unowned, or returns
// the existing owner ID when another account already owns it. Prevents concurrent
// first-turn races on the same session_id from passing on two accounts simultaneously.
func (g *ClaudeHistoryGuard) claimOrVerifyOwner(ctx context.Context, kind, key string, accountID int64) int64 {
	if g == nil || key == "" || accountID <= 0 {
		return 0
	}
	now := g.nowFunc()
	ck := claudeArtifactCompositeKey(kind, key)
	owner, claimed := g.setLocalOwner(ck, accountID, now.Add(claudeHistoryOwnerTTL))
	if !claimed && owner > 0 && owner != accountID {
		return owner
	}
	if g.cache != nil {
		opCtx, cancel := context.WithTimeout(nonNilContext(ctx), 2*time.Second)
		defer cancel()
		if claimer, ok := g.cache.(ClaudeHistoryOwnerClaimer); ok {
			if winner, err := claimer.ClaimClaudeArtifactOwner(opCtx, kind, key, accountID, claudeHistoryOwnerTTL); err == nil && winner > 0 {
				if winner != accountID {
					g.forceLocalOwner(ck, winner, now.Add(claudeHistoryOwnerTTL))
				}
				return winner
			}
		} else if existing, err := g.cache.GetClaudeArtifactOwner(opCtx, kind, key); err == nil && existing > 0 {
			if existing != accountID {
				g.forceLocalOwner(ck, existing, now.Add(claudeHistoryOwnerTTL))
				return existing
			}
		}
	}
	return accountID
}

func nonNilContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func (g *ClaudeHistoryGuard) setLocalOwner(compositeKey string, accountID int64, expiresAt time.Time) (int64, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.nowFunc()
	if existing, ok := g.entries[compositeKey]; ok && now.Before(existing.expiresAt) {
		if existing.accountID != accountID {
			return existing.accountID, false
		}
		g.entries[compositeKey] = claudeArtifactOwnerEntry{
			accountID: accountID,
			expiresAt: expiresAt,
		}
		return accountID, true
	}
	if len(g.entries) >= claudeHistoryMaxMemoryEntries {
		for k, v := range g.entries {
			if !now.Before(v.expiresAt) {
				delete(g.entries, k)
			}
		}
		// If still at capacity after pruning expired entries, drop ~10% arbitrarily to bound RAM on 1 GiB VPS.
		if len(g.entries) >= claudeHistoryMaxMemoryEntries {
			dropTarget := claudeHistoryMaxMemoryEntries / 10
			dropped := 0
			for k := range g.entries {
				delete(g.entries, k)
				dropped++
				if dropped >= dropTarget {
					break
				}
			}
		}
	}
	g.entries[compositeKey] = claudeArtifactOwnerEntry{
		accountID: accountID,
		expiresAt: expiresAt,
	}
	return accountID, true
}

func (g *ClaudeHistoryGuard) forceLocalOwner(compositeKey string, accountID int64, expiresAt time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.entries[compositeKey] = claudeArtifactOwnerEntry{
		accountID: accountID,
		expiresAt: expiresAt,
	}
}

// ExtractIncomingArtifacts inspects headers and request body for all session,
// account_uuid, and multi-turn conversation history markers.
func ExtractIncomingArtifacts(headers http.Header, body []byte) ClaudeIncomingHistoryArtifacts {
	var out ClaudeIncomingHistoryArtifacts

	if headers != nil {
		out.HeaderSessionID = strings.TrimSpace(getHeaderRaw(headers, "X-Claude-Code-Session-Id"))
	}
	if len(body) == 0 {
		out.EffectiveSessionID = out.HeaderSessionID
		return out
	}

	if gjson.GetBytes(body, "max_tokens").Int() == 1 {
		out.HasProbeMaxTokensOne = true
	}

	if rawUID := strings.TrimSpace(gjson.GetBytes(body, "metadata.user_id").String()); rawUID != "" {
		if parsed := ParseMetadataUserID(rawUID); parsed != nil {
			out.MetadataSessionID = strings.TrimSpace(parsed.SessionID)
			out.MetadataAccountUUID = strings.TrimSpace(parsed.AccountUUID)
		}
	}
	if out.MetadataSessionID != "" && out.HeaderSessionID != "" &&
		!strings.EqualFold(out.MetadataSessionID, out.HeaderSessionID) {
		out.HeaderBodySessionMismatch = true
	}
	if out.MetadataSessionID != "" {
		out.EffectiveSessionID = out.MetadataSessionID
	} else {
		out.EffectiveSessionID = out.HeaderSessionID
	}

	// Top-level container reference (Anthropic code execution container)
	if container := gjson.GetBytes(body, "container"); container.Exists() {
		switch {
		case container.Type == gjson.String && strings.TrimSpace(container.String()) != "":
			out.ContainerIDs = append(out.ContainerIDs, strings.TrimSpace(container.String()))
		case container.IsObject():
			if cid := strings.TrimSpace(container.Get("id").String()); cid != "" {
				out.ContainerIDs = append(out.ContainerIDs, cid)
			}
		}
	}

	var firstUserText string
	var firstAssistantSummary string
	seenSig := make(map[string]struct{})
	seenRed := make(map[string]struct{})
	seenTool := make(map[string]struct{})
	seenFile := make(map[string]struct{})
	seenContainer := make(map[string]struct{})
	for _, cid := range out.ContainerIDs {
		seenContainer[cid] = struct{}{}
	}

	messages := gjson.GetBytes(body, "messages")
	if messages.IsArray() {
		messages.ForEach(func(_, msg gjson.Result) bool {
			role := strings.TrimSpace(msg.Get("role").String())
			content := msg.Get("content")

			if role == "user" && firstUserText == "" {
				firstUserText = extractMessageTextSummary(content, 512)
			}

			// Collect file_id references from any message block (user or assistant)
			if content.IsArray() {
				content.ForEach(func(_, block gjson.Result) bool {
					if fid := strings.TrimSpace(block.Get("source.file_id").String()); fid != "" {
						if _, dup := seenFile[fid]; !dup {
							seenFile[fid] = struct{}{}
							out.FileIDs = append(out.FileIDs, fid)
						}
					}
					if fid := strings.TrimSpace(block.Get("file_id").String()); fid != "" {
						if _, dup := seenFile[fid]; !dup {
							seenFile[fid] = struct{}{}
							out.FileIDs = append(out.FileIDs, fid)
						}
					}
					return true
				})
			}

			if role != "assistant" {
				return true
			}
			out.HasAssistantHistory = true
			if firstAssistantSummary == "" {
				firstAssistantSummary = extractAssistantSummaryFromContent(content)
			}
			if !content.IsArray() {
				return true
			}
			content.ForEach(func(_, block gjson.Result) bool {
				btype := strings.TrimSpace(block.Get("type").String())
				switch btype {
				case "thinking":
					if sig := strings.TrimSpace(block.Get("signature").String()); sig != "" {
						h := hashClaudeArtifact(sig)
						if _, dup := seenSig[h]; !dup {
							seenSig[h] = struct{}{}
							out.ThinkingSigHashes = append(out.ThinkingSigHashes, h)
						}
					}
				case "redacted_thinking":
					if data := strings.TrimSpace(block.Get("data").String()); data != "" {
						h := hashClaudeArtifact(data)
						if _, dup := seenRed[h]; !dup {
							seenRed[h] = struct{}{}
							out.RedactedThinkingHashes = append(out.RedactedThinkingHashes, h)
						}
					}
				case "tool_use", "server_tool_use":
					if tid := strings.TrimSpace(block.Get("id").String()); tid != "" {
						if _, dup := seenTool[tid]; !dup {
							seenTool[tid] = struct{}{}
							out.ToolUseIDs = append(out.ToolUseIDs, tid)
						}
					}
				}
				if cid := strings.TrimSpace(block.Get("container.id").String()); cid != "" {
					if _, dup := seenContainer[cid]; !dup {
						seenContainer[cid] = struct{}{}
						out.ContainerIDs = append(out.ContainerIDs, cid)
					}
				}
				return true
			})
			return true
		})
	}

	out.FirstUserText = firstUserText
	if out.HasAssistantHistory && firstUserText != "" && firstAssistantSummary != "" {
		out.FirstTurnAnchor = buildConversationAnchor(firstUserText, firstAssistantSummary)
	}
	return out
}

func extractMessageTextSummary(content gjson.Result, maxLen int) string {
	var b strings.Builder
	switch {
	case content.Type == gjson.String:
		_, _ = b.WriteString(strings.TrimSpace(content.String()))
	case content.IsArray():
		content.ForEach(func(_, block gjson.Result) bool {
			if b.Len() >= maxLen {
				return false
			}
			if block.Get("type").String() == "text" {
				t := strings.TrimSpace(block.Get("text").String())
				if t != "" {
					if b.Len() > 0 {
						_ = b.WriteByte('\n')
					}
					_, _ = b.WriteString(t)
				}
			}
			return true
		})
	}
	s := b.String()
	if len(s) > maxLen {
		return s[:maxLen]
	}
	return s
}

func extractAssistantSummaryFromContent(content gjson.Result) string {
	var b strings.Builder
	switch {
	case content.Type == gjson.String:
		_, _ = b.WriteString(strings.TrimSpace(content.String()))
	case content.IsArray():
		content.ForEach(func(_, block gjson.Result) bool {
			if b.Len() >= 512 {
				return false
			}
			switch block.Get("type").String() {
			case "text":
				if t := strings.TrimSpace(block.Get("text").String()); t != "" {
					if b.Len() > 0 {
						_ = b.WriteByte('|')
					}
					_, _ = b.WriteString("t:")
					_, _ = b.WriteString(t)
				}
			case "tool_use", "server_tool_use":
				if id := strings.TrimSpace(block.Get("id").String()); id != "" {
					if b.Len() > 0 {
						_ = b.WriteByte('|')
					}
					_, _ = b.WriteString("u:")
					_, _ = b.WriteString(id)
				}
			}
			return true
		})
	}
	s := b.String()
	if len(s) > 512 {
		return s[:512]
	}
	return s
}

func buildConversationAnchor(firstUserText, firstAssistantSummary string) string {
	u := strings.TrimSpace(firstUserText)
	a := strings.TrimSpace(firstAssistantSummary)
	// Require sufficient specificity so trivial greetings ("hi" -> "Hello! How can I help?")
	// cannot collide across independent users on different accounts.
	if len(u) == 0 || len(a) < 48 || len(u)+len(a) < 64 {
		return ""
	}
	return hashClaudeArtifact(u + "\x00" + a)
}

func isPureClaudeProbeRequest(art ClaudeIncomingHistoryArtifacts) bool {
	return art.HasProbeMaxTokensOne &&
		!art.HasAssistantHistory &&
		len(art.ThinkingSigHashes) == 0 &&
		len(art.RedactedThinkingHashes) == 0 &&
		len(art.ToolUseIDs) == 0 &&
		len(art.ContainerIDs) == 0 &&
		len(art.FileIDs) == 0
}

// ResolvePinnedOwner inspects incoming headers/body and returns the known Claude OAuth
// account ID that owns this session or history (0 if brand new / unknown).
func (g *ClaudeHistoryGuard) ResolvePinnedOwner(ctx context.Context, headers http.Header, body []byte) (int64, string) {
	if g == nil {
		return 0, ""
	}
	art := ExtractIncomingArtifacts(headers, body)
	if art.EffectiveSessionID != "" {
		if owner := g.lookupOwner(ctx, claudeHistoryKindSession, hashClaudeArtifact(art.EffectiveSessionID)); owner > 0 {
			return owner, "session_id"
		}
	}
	for _, sigHash := range art.ThinkingSigHashes {
		if owner := g.lookupOwner(ctx, claudeHistoryKindThinkingSig, sigHash); owner > 0 {
			return owner, "thinking_signature"
		}
	}
	for _, redHash := range art.RedactedThinkingHashes {
		if owner := g.lookupOwner(ctx, claudeHistoryKindRedacted, redHash); owner > 0 {
			return owner, "redacted_thinking"
		}
	}
	for _, tid := range art.ToolUseIDs {
		if owner := g.lookupOwner(ctx, claudeHistoryKindToolUse, hashClaudeArtifact(tid)); owner > 0 {
			return owner, "tool_use_id"
		}
	}
	for _, cid := range art.ContainerIDs {
		if owner := g.lookupOwner(ctx, claudeHistoryKindContainer, hashClaudeArtifact(cid)); owner > 0 {
			return owner, "container_id"
		}
	}
	if art.FirstTurnAnchor != "" {
		if owner := g.lookupOwner(ctx, claudeHistoryKindAnchor, art.FirstTurnAnchor); owner > 0 {
			return owner, "conversation_anchor"
		}
	}
	return 0, ""
}

// ValidateRequestForAccount enforces cross-account history and local-cache hygiene
// checks BEFORE a request is allowed to touch a Claude OAuth/SetupToken account.
// Any rejection returns *ClaudeAntiBanBlockError (non-failover).
func (g *ClaudeHistoryGuard) ValidateRequestForAccount(
	ctx context.Context,
	cfg *config.Config,
	account *Account,
	headers http.Header,
	body []byte,
) error {
	if g == nil || cfg == nil || account == nil || !account.IsAnthropicOAuthOrSetupToken() {
		return nil
	}
	blockCrossHistory := cfg.Gateway.ClaudeOAuthBlockCrossAccountHistory
	strictLocalCache := cfg.Gateway.ClaudeOAuthStrictLocalCacheGuard
	if !blockCrossHistory && !strictLocalCache {
		return nil
	}

	art := ExtractIncomingArtifacts(headers, body)
	isPureProbe := isPureClaudeProbeRequest(art)

	// 1. Local cache / proxy header-body session mismatch check (applies even to max_tokens=1 probes)
	if strictLocalCache && art.HeaderBodySessionMismatch {
		logger.LegacyPrintf("service.claude_history",
			"Blocked account=%d due to header/body session_id mismatch (likely corrupted local cache or relay residue)",
			account.ID)
		return &ClaudeAntiBanBlockError{
			StatusCode: http.StatusForbidden,
			ErrorType:  "permission_error",
			Code:       "CLAUDE_LOCAL_CACHE_SESSION_MISMATCH",
			Message:    "检测到 X-Claude-Code-Session-Id 与 metadata.user_id 中的 session_id 不一致（可能存在本地缓存残留或中间代理污染），为防封号已拒绝通行，请清理本地会话后重试。",
		}
	}

	// 2. Foreign account_uuid check (uncleaned ~/.claude.json oauthAccount residue)
	if strictLocalCache && art.MetadataAccountUUID != "" {
		accountUUID := strings.TrimSpace(account.GetExtraString("account_uuid"))
		if (accountUUID != "" && !strings.EqualFold(art.MetadataAccountUUID, accountUUID)) ||
			(accountUUID == "" && art.HasAssistantHistory) {
			logger.LegacyPrintf("service.claude_history",
				"Blocked account=%d due to foreign metadata.user_id account_uuid (uncleaned local ~/.claude.json oauthAccount)",
				account.ID)
			return &ClaudeAntiBanBlockError{
				StatusCode: http.StatusForbidden,
				ErrorType:  "permission_error",
				Code:       "CLAUDE_FOREIGN_ACCOUNT_UUID",
				Message:    "检测到请求携带其他 Claude 账户的 account_uuid（通常因本地 ~/.claude.json 未清理旧登录态 oauthAccount 导致），为防关联封号已拒绝通行，请清理 ~/.claude.json 后执行 /clear 开启新会话。",
			}
		}
	}

	if !blockCrossHistory {
		return nil
	}

	// 3. Cross-account ownership checks (known owner != current account)
	sessionOwnedByAccount := false
	verifiedOwnedByAccount := false
	checkOwner := func(kind, key, label string) error {
		if key == "" {
			return nil
		}
		owner := g.lookupOwner(ctx, kind, key)
		if owner > 0 {
			if owner != account.ID {
				logger.LegacyPrintf("service.claude_history",
					"Blocked cross-account %s replay: target_account=%d owner_account=%d",
					label, account.ID, owner)
				return &ClaudeAntiBanBlockError{
					StatusCode: http.StatusForbidden,
					ErrorType:  "permission_error",
					Code:       "CLAUDE_CROSS_ACCOUNT_HISTORY",
					Message:    fmt.Sprintf("检测到该会话携带其他账户的历史记录（%s 归属于账号 #%d，不能转发至账号 #%d），为防封号已拒绝通行，请在 Claude Code 中执行 /clear 开启全新会话。", label, owner, account.ID),
				}
			}
			verifiedOwnedByAccount = true
			if kind == claudeHistoryKindSession {
				sessionOwnedByAccount = true
			}
		}
		return nil
	}

	if art.EffectiveSessionID != "" {
		if err := checkOwner(claudeHistoryKindSession, hashClaudeArtifact(art.EffectiveSessionID), "session_id"); err != nil {
			return err
		}
	}
	// Only enforce conversation_anchor cross-account check when the session itself is not
	// already proven owned by this account (prevents false positives when two distinct
	// sessions happen to share an identical first turn).
	if art.FirstTurnAnchor != "" && !sessionOwnedByAccount {
		if err := checkOwner(claudeHistoryKindAnchor, art.FirstTurnAnchor, "conversation_history"); err != nil {
			return err
		}
	}

	// Cryptographic thinking signatures & redacted_thinking are account/org-bound on Anthropic:
	// EVERY incoming signature/redacted block must belong to account.ID — a known session_id
	// must NEVER mask foreign or unverified thinking signatures.
	for _, sigHash := range art.ThinkingSigHashes {
		owner := g.lookupOwner(ctx, claudeHistoryKindThinkingSig, sigHash)
		if owner > 0 && owner != account.ID {
			logger.LegacyPrintf("service.claude_history",
				"Blocked cross-account thinking.signature replay: target_account=%d owner_account=%d",
				account.ID, owner)
			return &ClaudeAntiBanBlockError{
				StatusCode: http.StatusForbidden,
				ErrorType:  "permission_error",
				Code:       "CLAUDE_CROSS_ACCOUNT_HISTORY",
				Message:    fmt.Sprintf("检测到请求携带其他账户签发的 thinking 签名历史（归属于账号 #%d，不能转发至账号 #%d），为防封号已拒绝通行，请执行 /clear 开启新会话。", owner, account.ID),
			}
		}
		if owner == 0 {
			logger.LegacyPrintf("service.claude_history",
				"Blocked unverified thinking.signature on account=%d (session_owned=%v)",
				account.ID, sessionOwnedByAccount)
			return &ClaudeAntiBanBlockError{
				StatusCode: http.StatusForbidden,
				ErrorType:  "permission_error",
				Code:       "CLAUDE_FOREIGN_HISTORY_UNVERIFIED",
				Message:    "检测到请求携带未经当前账户签发的 thinking 签名（可能来自外部账户历史或本地缓存注入），为防封号已拒绝通行，请在 Claude Code 中执行 /clear 开启全新会话。",
			}
		}
		verifiedOwnedByAccount = true
	}

	for _, redHash := range art.RedactedThinkingHashes {
		owner := g.lookupOwner(ctx, claudeHistoryKindRedacted, redHash)
		if owner > 0 && owner != account.ID {
			logger.LegacyPrintf("service.claude_history",
				"Blocked cross-account redacted_thinking replay: target_account=%d owner_account=%d",
				account.ID, owner)
			return &ClaudeAntiBanBlockError{
				StatusCode: http.StatusForbidden,
				ErrorType:  "permission_error",
				Code:       "CLAUDE_CROSS_ACCOUNT_HISTORY",
				Message:    fmt.Sprintf("检测到请求携带其他账户的 redacted_thinking 加密历史（归属于账号 #%d），为防封号已拒绝通行，请执行 /clear 开启新会话。", owner),
			}
		}
		if owner == 0 {
			logger.LegacyPrintf("service.claude_history",
				"Blocked unverified redacted_thinking on account=%d (session_owned=%v)",
				account.ID, sessionOwnedByAccount)
			return &ClaudeAntiBanBlockError{
				StatusCode: http.StatusForbidden,
				ErrorType:  "permission_error",
				Code:       "CLAUDE_FOREIGN_HISTORY_UNVERIFIED",
				Message:    "检测到请求携带未经当前账户签发的 redacted_thinking 加密历史，为防封号已拒绝通行，请执行 /clear 开启新会话。",
			}
		}
		verifiedOwnedByAccount = true
	}

	ownedToolCount := 0
	for _, tid := range art.ToolUseIDs {
		owner := g.lookupOwner(ctx, claudeHistoryKindToolUse, hashClaudeArtifact(tid))
		if owner > 0 && owner != account.ID {
			logger.LegacyPrintf("service.claude_history",
				"Blocked cross-account tool_use history replay: target_account=%d owner_account=%d",
				account.ID, owner)
			return &ClaudeAntiBanBlockError{
				StatusCode: http.StatusForbidden,
				ErrorType:  "permission_error",
				Code:       "CLAUDE_CROSS_ACCOUNT_HISTORY",
				Message:    fmt.Sprintf("检测到请求携带其他账户的 tool_use 历史记录（归属于账号 #%d），为防封号已拒绝通行，请执行 /clear 开启新会话。", owner),
			}
		}
		if owner == account.ID {
			ownedToolCount++
			verifiedOwnedByAccount = true
		}
	}
	if len(art.ToolUseIDs) > 0 && ownedToolCount == 0 {
		logger.LegacyPrintf("service.claude_history",
			"Blocked unverified tool_use history on account=%d (count=%d session_owned=%v)",
			account.ID, len(art.ToolUseIDs), sessionOwnedByAccount)
		return &ClaudeAntiBanBlockError{
			StatusCode: http.StatusForbidden,
			ErrorType:  "permission_error",
			Code:       "CLAUDE_FOREIGN_HISTORY_UNVERIFIED",
			Message:    "检测到该会话包含非本账户生成的 tool_use 历史记录（常见于本地 ~/.claude/projects 缓存 --resume 或切换中转前旧对话），为防封号已拒绝通行，请在 Claude Code 中执行 /clear 开启全新会话。",
		}
	}

	for _, cid := range art.ContainerIDs {
		owner := g.lookupOwner(ctx, claudeHistoryKindContainer, hashClaudeArtifact(cid))
		if owner != account.ID {
			logger.LegacyPrintf("service.claude_history",
				"Blocked foreign container.id reference: target_account=%d owner_account=%d",
				account.ID, owner)
			return &ClaudeAntiBanBlockError{
				StatusCode: http.StatusForbidden,
				ErrorType:  "permission_error",
				Code:       "CLAUDE_FOREIGN_RESOURCE_REF",
				Message:    "检测到请求引用了非当前账户创建的 container 容器标识（可能来自旧会话缓存或跨账号切换），为防封号已拒绝通行，请执行 /clear 开启新会话。",
			}
		}
		verifiedOwnedByAccount = true
	}

	// File IDs are organization-scoped on Anthropic: EVERY file_id must be verified owned
	// by account.ID; a known session_id must NOT mask a foreign file_id.
	for _, fid := range art.FileIDs {
		owner := g.lookupOwner(ctx, claudeHistoryKindFile, hashClaudeArtifact(fid))
		if owner != account.ID {
			logger.LegacyPrintf("service.claude_history",
				"Blocked unverified file_id reference on account=%d (owner=%d)",
				account.ID, owner)
			return &ClaudeAntiBanBlockError{
				StatusCode: http.StatusForbidden,
				ErrorType:  "permission_error",
				Code:       "CLAUDE_FOREIGN_RESOURCE_REF",
				Message:    "检测到请求引用了非当前账户归属的 file_id 文件资源（可能来自其他账号会话缓存），为防封号已拒绝通行，请开启新会话并重新上传。",
			}
		}
	}

	// 4. Unverified external / uncleaned local-cache multi-turn history detection
	if art.HasAssistantHistory && strictLocalCache && !verifiedOwnedByAccount {
		logger.LegacyPrintf("service.claude_history",
			"Blocked unowned multi-turn assistant history on account=%d under strict local cache guard",
			account.ID)
		return &ClaudeAntiBanBlockError{
			StatusCode: http.StatusForbidden,
			ErrorType:  "permission_error",
			Code:       "CLAUDE_UNOWNED_MULTI_TURN_HISTORY",
			Message:    "检测到多轮历史会话未在当前账户下创建（可能来自本地旧会话缓存 --resume/--continue 或其他账户），为防封号已拒绝通行，请在 Claude Code 中执行 /clear 开启全新会话。",
		}
	}

	// 5. Atomic first-turn session ownership claim to prevent concurrent first-turn races
	// on the same session_id from hitting two accounts simultaneously.
	if !isPureProbe && art.EffectiveSessionID != "" {
		winner := g.claimOrVerifyOwner(ctx, claudeHistoryKindSession, hashClaudeArtifact(art.EffectiveSessionID), account.ID)
		if winner > 0 && winner != account.ID {
			logger.LegacyPrintf("service.claude_history",
				"Blocked concurrent session_id race: target_account=%d owner_account=%d",
				account.ID, winner)
			return &ClaudeAntiBanBlockError{
				StatusCode: http.StatusForbidden,
				ErrorType:  "permission_error",
				Code:       "CLAUDE_CROSS_ACCOUNT_HISTORY",
				Message:    fmt.Sprintf("检测到并发会话归属冲突（session_id 已归属于账号 #%d，不能转发至账号 #%d），为防封号已拒绝通行，请执行 /clear 开启新会话。", winner, account.ID),
			}
		}
	}

	return nil
}

// RecordServedRequest binds the session, conversation anchor, and returned
// thinking/tool/container artifacts to the serving Claude OAuth account.
func (g *ClaudeHistoryGuard) RecordServedRequest(
	ctx context.Context,
	cfg *config.Config,
	account *Account,
	reqHeaders http.Header,
	reqBody []byte,
	respArtifacts *ClaudeResponseArtifacts,
) {
	if g == nil || account == nil || !account.IsAnthropicOAuthOrSetupToken() {
		return
	}
	art := ExtractIncomingArtifacts(reqHeaders, reqBody)
	if isPureClaudeProbeRequest(art) {
		return
	}
	if art.EffectiveSessionID != "" {
		g.recordOwner(ctx, claudeHistoryKindSession, hashClaudeArtifact(art.EffectiveSessionID), account.ID)
		defaultClaudeHumanPacer.RecordSessionSeen(cfg, account, art.EffectiveSessionID)
	}
	if art.FirstTurnAnchor != "" {
		g.recordOwner(ctx, claudeHistoryKindAnchor, art.FirstTurnAnchor, account.ID)
	}
	if respArtifacts == nil {
		return
	}
	// If this was turn 1 (no prior assistant history), anchor (firstUserText + firstAssistantReply) now!
	if !art.HasAssistantHistory && art.FirstUserText != "" && respArtifacts.AssistantSummary != "" {
		if anchor := buildConversationAnchor(art.FirstUserText, respArtifacts.AssistantSummary); anchor != "" {
			g.recordOwner(ctx, claudeHistoryKindAnchor, anchor, account.ID)
		}
	}
	for _, sigHash := range respArtifacts.ThinkingSigHashes {
		g.recordOwner(ctx, claudeHistoryKindThinkingSig, sigHash, account.ID)
	}
	for _, redHash := range respArtifacts.RedactedThinkingHashes {
		g.recordOwner(ctx, claudeHistoryKindRedacted, redHash, account.ID)
	}
	for _, tid := range respArtifacts.ToolUseIDs {
		g.recordOwner(ctx, claudeHistoryKindToolUse, hashClaudeArtifact(tid), account.ID)
	}
	for _, cid := range respArtifacts.ContainerIDs {
		g.recordOwner(ctx, claudeHistoryKindContainer, hashClaudeArtifact(cid), account.ID)
	}
	for _, fid := range respArtifacts.FileIDs {
		g.recordOwner(ctx, claudeHistoryKindFile, hashClaudeArtifact(fid), account.ID)
	}
}

// ClaudeStreamArtifactCollector accumulates thinking signatures, redacted_thinking
// payloads, tool_use IDs, container IDs, and assistant text summary during SSE streaming.
type ClaudeStreamArtifactCollector struct {
	thinkingSigsByIdx map[int]*strings.Builder
	redactedHashes    []string
	toolUseIDs        []string
	containerIDs      []string
	fileIDs           []string
	summaryBuilder    strings.Builder
}

var (
	sseClaudeSigBytes      = []byte(`"signature`)
	sseClaudeRedactedBytes = []byte(`"redacted_thinking"`)
	sseClaudeToolUseBytes  = []byte(`"tool_use"`)
	sseClaudeServerTool    = []byte(`"server_tool_use"`)
	sseClaudeContainer     = []byte(`"container"`)
	sseClaudeFileID        = []byte(`"file_id"`)
	sseClaudeTextDelta     = []byte(`"text_delta"`)
)

// sseEventMayCarryClaudeArtifact returns true when an SSE data line may contain
// Claude ownership artifacts (thinking signature, redacted_thinking, tool_use,
// container.id, file_id, or assistant text for first-turn anchor).
func sseEventMayCarryClaudeArtifact(eventName string, data []byte) bool {
	if len(data) == 0 {
		return false
	}
	if strings.EqualFold(eventName, "message_start") || strings.EqualFold(eventName, "content_block_start") {
		return true
	}
	return bytes.Contains(data, sseClaudeSigBytes) ||
		bytes.Contains(data, sseClaudeRedactedBytes) ||
		bytes.Contains(data, sseClaudeToolUseBytes) ||
		bytes.Contains(data, sseClaudeServerTool) ||
		bytes.Contains(data, sseClaudeContainer) ||
		bytes.Contains(data, sseClaudeFileID) ||
		bytes.Contains(data, sseClaudeTextDelta)
}

func NewClaudeStreamArtifactCollector() *ClaudeStreamArtifactCollector {
	return &ClaudeStreamArtifactCollector{
		thinkingSigsByIdx: make(map[int]*strings.Builder),
	}
}

// ObserveEvent parses one SSE event map (from handleStreamingResponse) and collects
// ownership markers with minimal overhead.
func (c *ClaudeStreamArtifactCollector) ObserveEvent(event map[string]any) {
	if c == nil || event == nil {
		return
	}
	eventType, _ := event["type"].(string)
	switch eventType {
	case "message_start":
		if msg, ok := event["message"].(map[string]any); ok {
			if ctr, ok := msg["container"].(map[string]any); ok {
				if cid, _ := ctr["id"].(string); strings.TrimSpace(cid) != "" {
					c.containerIDs = append(c.containerIDs, strings.TrimSpace(cid))
				}
			}
		}
	case "content_block_start":
		idx, _ := sseEventIndex(event)
		if cb, ok := event["content_block"].(map[string]any); ok {
			btype, _ := cb["type"].(string)
			switch btype {
			case "thinking":
				if sig, _ := cb["signature"].(string); sig != "" {
					b := c.ensureSigBuilder(idx)
					_, _ = b.WriteString(sig)
				}
			case "redacted_thinking":
				if data, _ := cb["data"].(string); strings.TrimSpace(data) != "" {
					c.redactedHashes = append(c.redactedHashes, hashClaudeArtifact(strings.TrimSpace(data)))
				}
			case "tool_use", "server_tool_use":
				if id, _ := cb["id"].(string); strings.TrimSpace(id) != "" {
					tid := strings.TrimSpace(id)
					c.toolUseIDs = append(c.toolUseIDs, tid)
					c.appendSummary("u:" + tid)
				}
			case "text":
				if t, _ := cb["text"].(string); strings.TrimSpace(t) != "" {
					c.appendSummary("t:" + strings.TrimSpace(t))
				}
			}
			c.collectFileIDsFromValue(cb)
		}
	case "content_block_delta":
		idx, _ := sseEventIndex(event)
		if delta, ok := event["delta"].(map[string]any); ok {
			dtype, _ := delta["type"].(string)
			switch dtype {
			case "signature_delta":
				if sig, _ := delta["signature"].(string); sig != "" {
					b := c.ensureSigBuilder(idx)
					_, _ = b.WriteString(sig)
				}
			case "text_delta":
				if t, _ := delta["text"].(string); t != "" && c.summaryBuilder.Len() < 512 {
					if c.summaryBuilder.Len() == 0 {
						_, _ = c.summaryBuilder.WriteString("t:")
					}
					rem := 512 - c.summaryBuilder.Len()
					if len(t) > rem {
						t = t[:rem]
					}
					_, _ = c.summaryBuilder.WriteString(t)
				}
			}
		}
	}
}

func (c *ClaudeStreamArtifactCollector) ensureSigBuilder(idx int) *strings.Builder {
	b, ok := c.thinkingSigsByIdx[idx]
	if !ok {
		b = &strings.Builder{}
		c.thinkingSigsByIdx[idx] = b
	}
	return b
}

func (c *ClaudeStreamArtifactCollector) appendSummary(part string) {
	if part == "" || c.summaryBuilder.Len() >= 512 {
		return
	}
	if c.summaryBuilder.Len() > 0 {
		_ = c.summaryBuilder.WriteByte('|')
	}
	rem := 512 - c.summaryBuilder.Len()
	if len(part) > rem {
		part = part[:rem]
	}
	_, _ = c.summaryBuilder.WriteString(part)
}

func (c *ClaudeStreamArtifactCollector) collectFileIDsFromValue(v any) {
	switch node := v.(type) {
	case map[string]any:
		if fid, ok := node["file_id"].(string); ok && strings.TrimSpace(fid) != "" {
			c.fileIDs = append(c.fileIDs, strings.TrimSpace(fid))
		}
		for _, child := range node {
			c.collectFileIDsFromValue(child)
		}
	case []any:
		for _, elem := range node {
			c.collectFileIDsFromValue(elem)
		}
	}
}

func (c *ClaudeStreamArtifactCollector) Artifacts() *ClaudeResponseArtifacts {
	if c == nil {
		return nil
	}
	out := &ClaudeResponseArtifacts{
		RedactedThinkingHashes: c.redactedHashes,
		ToolUseIDs:             c.toolUseIDs,
		ContainerIDs:           c.containerIDs,
		FileIDs:                c.fileIDs,
		AssistantSummary:       strings.TrimSpace(c.summaryBuilder.String()),
	}
	for _, b := range c.thinkingSigsByIdx {
		if sig := strings.TrimSpace(b.String()); sig != "" {
			out.ThinkingSigHashes = append(out.ThinkingSigHashes, hashClaudeArtifact(sig))
		}
	}
	return out
}

// ExtractResponseArtifacts parses a non-streaming Anthropic /v1/messages JSON response
// for thinking signatures, redacted_thinking, tool_use IDs, container IDs, and summary.
func ExtractResponseArtifacts(body []byte) *ClaudeResponseArtifacts {
	if len(body) == 0 {
		return nil
	}
	out := &ClaudeResponseArtifacts{}
	if cid := strings.TrimSpace(gjson.GetBytes(body, "container.id").String()); cid != "" {
		out.ContainerIDs = append(out.ContainerIDs, cid)
	}
	content := gjson.GetBytes(body, "content")
	if content.IsArray() {
		out.AssistantSummary = extractAssistantSummaryFromContent(content)
		content.ForEach(func(_, block gjson.Result) bool {
			switch strings.TrimSpace(block.Get("type").String()) {
			case "thinking":
				if sig := strings.TrimSpace(block.Get("signature").String()); sig != "" {
					out.ThinkingSigHashes = append(out.ThinkingSigHashes, hashClaudeArtifact(sig))
				}
			case "redacted_thinking":
				if data := strings.TrimSpace(block.Get("data").String()); data != "" {
					out.RedactedThinkingHashes = append(out.RedactedThinkingHashes, hashClaudeArtifact(data))
				}
			case "tool_use", "server_tool_use":
				if id := strings.TrimSpace(block.Get("id").String()); id != "" {
					out.ToolUseIDs = append(out.ToolUseIDs, id)
				}
			}
			if fid := strings.TrimSpace(block.Get("file_id").String()); fid != "" {
				out.FileIDs = append(out.FileIDs, fid)
			}
			if fid := strings.TrimSpace(block.Get("source.file_id").String()); fid != "" {
				out.FileIDs = append(out.FileIDs, fid)
			}
			return true
		})
	}
	return out
}
