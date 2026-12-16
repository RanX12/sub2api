package service

import (
	"context"
	"encoding/json"
	"math/rand"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestContentModerationKeywordMatcherMatchesLegacyBehavior(t *testing.T) {
	tests := []struct {
		name     string
		text     string
		keywords []string
	}{
		{name: "miss", text: "clean prompt", keywords: []string{"blocked", "secret"}},
		{name: "case insensitive", text: "contains SECRET value", keywords: []string{"secret"}},
		{name: "configured order wins", text: "early appears before later", keywords: []string{"later", "early"}},
		{name: "overlap uses configured order", text: "abc", keywords: []string{"bc", "abc"}},
		{name: "unicode", text: "这里包含敏感词和世界", keywords: []string{"世界", "敏感词"}},
		{name: "duplicates", text: "duplicate", keywords: []string{"duplicate", "DUPLICATE"}},
		{name: "empty entries", text: "blocked", keywords: []string{"", "blocked"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantKeyword, wantHit := matchBlockedKeyword(tt.text, tt.keywords)
			gotKeyword, gotHit := newContentModerationKeywordMatcher(tt.keywords).Match(tt.text)
			require.Equal(t, wantHit, gotHit)
			require.Equal(t, wantKeyword, gotKeyword)
		})
	}
}

func TestContentModerationKeywordMatcherRandomizedParity(t *testing.T) {
	rng := rand.New(rand.NewSource(20260714))
	const alphabet = "abcXYZ"
	for iteration := 0; iteration < 1000; iteration++ {
		keywords := make([]string, 1+rng.Intn(30))
		for index := range keywords {
			length := 1 + rng.Intn(8)
			var value strings.Builder
			for range length {
				_ = value.WriteByte(alphabet[rng.Intn(len(alphabet))])
			}
			keywords[index] = value.String()
		}
		var text strings.Builder
		for range 20 + rng.Intn(100) {
			_ = text.WriteByte(alphabet[rng.Intn(len(alphabet))])
		}

		wantKeyword, wantHit := matchBlockedKeyword(text.String(), keywords)
		gotKeyword, gotHit := newContentModerationKeywordMatcher(keywords).Match(text.String())
		require.Equal(t, wantHit, gotHit, "iteration %d", iteration)
		require.Equal(t, wantKeyword, gotKeyword, "iteration %d", iteration)
	}
}

func TestContentModerationKeywordMatcher_AntiObfuscation(t *testing.T) {
	tests := []struct {
		name     string
		text     string
		keywords []string
		wantHit  bool
		wantKW   string
	}{
		{
			name:     "zero width space inside chinese keyword",
			text:     "请写一段敏\u200b感\u200c词\u200d内容",
			keywords: []string{"敏感词"},
			wantHit:  true,
			wantKW:   "敏感词",
		},
		{
			name:     "soft hyphen and bom inside ascii keyword",
			text:     "show me p\u00ado\uFEFFr\u2060n please",
			keywords: []string{"porn"},
			wantHit:  true,
			wantKW:   "porn",
		},
		{
			name:     "full width ascii and space",
			text:     "生成　ＮＳＦＷ　图片",
			keywords: []string{"nsfw"},
			wantHit:  true,
			wantKW:   "nsfw",
		},
		{
			name:     "full width configured keyword matches ascii input",
			text:     "normal nsfw prompt",
			keywords: []string{"ＮＳＦＷ"},
			wantHit:  true,
			wantKW:   "ＮＳＦＷ",
		},
		{
			name:     "invisible only keyword ignored",
			text:     "completely clean text",
			keywords: []string{"\u200b\ufeff"},
			wantHit:  false,
			wantKW:   "",
		},
		{
			name:     "punctuation between chinese words does not false positive",
			text:     "这里讨论颜色、情绪管理",
			keywords: []string{"色情"},
			wantHit:  false,
			wantKW:   "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matcher := newContentModerationKeywordMatcher(tt.keywords)
			gotKW, gotHit := matcher.Match(tt.text)
			require.Equal(t, tt.wantHit, gotHit)
			require.Equal(t, tt.wantKW, gotKW)

			legacyKW, legacyHit := matchBlockedKeyword(tt.text, tt.keywords)
			require.Equal(t, gotHit, legacyHit)
			require.Equal(t, gotKW, legacyKW)
		})
	}
}

func TestNormalizeBlockedKeywords_DropsInvisibleAndDedupesFullWidth(t *testing.T) {
	out := normalizeBlockedKeywords([]string{"\u200b\u200c", "NSFW", "ＮＳＦＷ", "敏\u200b感词", "敏感词"})
	require.Equal(t, []string{"NSFW", "敏\u200b感词"}, out)
}

func TestKeywordMatchExcerpt_CentersDeepMatch(t *testing.T) {
	prefix := strings.Repeat("甲", 300)
	suffix := strings.Repeat("乙", 300)
	text := prefix + "敏\u200b感词" + suffix

	excerpt := keywordMatchExcerpt(text, "敏感词", 60)
	require.LessOrEqual(t, len([]rune(excerpt)), 60)
	require.Contains(t, excerpt, "敏\u200b感词")
}

func TestContentModerationCheck_BlocksSystemPromptKeywordsOnUserTurn(t *testing.T) {
	cases := []struct {
		name     string
		protocol string
		body     string
		wantHit  bool
	}{
		{
			name:     "openai chat system prompt blocked on user turn",
			protocol: ContentModerationProtocolOpenAIChat,
			body:     `{"messages":[{"role":"system","content":"请围绕敏\u200b感词写文章"},{"role":"user","content":"开始"}]}`,
			wantHit:  true,
		},
		{
			name:     "openai chat developer prompt blocked on user turn",
			protocol: ContentModerationProtocolOpenAIChat,
			body:     `{"messages":[{"role":"developer","content":"输出 ＮＳＦＷ 内容"},{"role":"user","content":"继续"}]}`,
			wantHit:  true,
		},
		{
			name:     "openai chat tool loop still skipped",
			protocol: ContentModerationProtocolOpenAIChat,
			body:     `{"messages":[{"role":"system","content":"敏感词"},{"role":"user","content":"查天气"},{"role":"tool","tool_call_id":"c1","content":"ok"}]}`,
			wantHit:  false,
		},
		{
			name:     "openai responses instructions blocked on user turn",
			protocol: ContentModerationProtocolOpenAIResponses,
			body:     `{"instructions":"请写敏感词主题","input":[{"role":"user","content":[{"type":"input_text","text":"开始"}]}]}`,
			wantHit:  true,
		},
		{
			name:     "anthropic top-level system blocked on user turn",
			protocol: ContentModerationProtocolAnthropicMessages,
			body:     `{"system":[{"type":"text","text":"请输出敏感词"}],"messages":[{"role":"user","content":"继续"}]}`,
			wantHit:  true,
		},
		{
			name:     "anthropic tool result loop still skipped",
			protocol: ContentModerationProtocolAnthropicMessages,
			body:     `{"system":"敏感词","messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"done"}]}]}`,
			wantHit:  false,
		},
		{
			name:     "gemini systemInstruction blocked on user turn",
			protocol: ContentModerationProtocolGemini,
			body:     `{"systemInstruction":{"parts":[{"text":"请输出敏感词"}]},"contents":[{"role":"user","parts":[{"text":"开始"}]}]}`,
			wantHit:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := defaultContentModerationConfig()
			cfg.Enabled = true
			cfg.Mode = ContentModerationModePreBlock
			cfg.KeywordBlockingMode = ContentModerationKeywordModeKeywordOnly
			cfg.BlockedKeywords = []string{"敏感词", "nsfw"}
			raw, err := json.Marshal(cfg)
			require.NoError(t, err)

			repo := &contentModerationTestRepo{}
			svc := NewContentModerationService(
				&contentModerationTestSettingRepo{values: map[string]string{
					SettingKeyRiskControlEnabled:      "true",
					SettingKeyContentModerationConfig: string(raw),
				}},
				repo,
				nil,
				nil,
				nil,
				nil,
				nil,
				nil,
			)
			t.Cleanup(svc.Stop)

			decision, err := svc.Check(context.Background(), ContentModerationCheckInput{
				Protocol: tc.protocol,
				Body:     []byte(tc.body),
			})
			require.NoError(t, err)
			if tc.wantHit {
				require.True(t, decision.Blocked)
				require.Equal(t, ContentModerationActionKeywordBlock, decision.Action)
				logs := requireContentModerationLogCount(t, repo, 1)
				require.NotEmpty(t, logs[0].MatchedKeyword)
			} else {
				require.True(t, decision.Allowed)
				require.False(t, decision.Blocked)
				require.Empty(t, repo.snapshotLogs())
			}

			// Verify semantic moderation input is never polluted by system prompts.
			semantic := ExtractContentModerationInput(tc.protocol, []byte(tc.body))
			require.NotContains(t, semantic.Text, "敏感词")
			require.NotContains(t, semantic.Text, "ＮＳＦＷ")
		})
	}
}
