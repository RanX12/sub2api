package service

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

func isInvisibleKeywordRune(r rune) bool {
	switch {
	case r == '\u00AD', r == '\u034F', r == '\u061C', r == '\u180E', r == '\uFEFF':
		return true
	case r >= '\u200B' && r <= '\u200F':
		return true
	case r >= '\u202A' && r <= '\u202E':
		return true
	case r >= '\u2060' && r <= '\u2064':
		return true
	case r >= '\u2066' && r <= '\u206F':
		return true
	default:
		return false
	}
}

// normalizeKeywordMatchText folds case, converts full-width ASCII/spaces to
// half-width, and strips zero-width/bidi/soft-hyphen obfuscation runes so
// simple evasion tricks cannot bypass local keyword blocking.
func normalizeKeywordMatchText(text string) string {
	if text == "" {
		return ""
	}
	asciiOnly := true
	hasUpper := false
	for i := 0; i < len(text); i++ {
		b := text[i]
		if b >= utf8.RuneSelf {
			asciiOnly = false
			break
		}
		if b >= 'A' && b <= 'Z' {
			hasUpper = true
		}
	}
	if asciiOnly {
		if !hasUpper {
			return text
		}
		return strings.ToLower(text)
	}

	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		if isInvisibleKeywordRune(r) {
			continue
		}
		switch {
		case r == '\u3000':
			_ = b.WriteByte(' ')
		case r >= '\uFF01' && r <= '\uFF5E':
			r -= 0xFEE0
			if r >= 'A' && r <= 'Z' {
				r += 'a' - 'A'
			}
			_, _ = b.WriteRune(r)
		default:
			_, _ = b.WriteRune(unicode.ToLower(r))
		}
	}
	return b.String()
}

// keywordMatchExcerpt returns an excerpt of at most maxRunes runes that keeps
// the matched keyword visible even when it appears deep inside a long prompt.
func keywordMatchExcerpt(text, keyword string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	origRunes := []rune(text)
	if len(origRunes) <= maxRunes {
		return text
	}
	normKW := normalizeKeywordMatchText(keyword)
	if normKW == "" {
		return trimRunes(text, maxRunes)
	}

	var normBuilder strings.Builder
	normBuilder.Grow(len(text))
	normByteToOrigRune := make([]int, 0, len(text))
	for idx, r := range origRunes {
		if isInvisibleKeywordRune(r) {
			continue
		}
		var mapped rune
		switch {
		case r == '\u3000':
			mapped = ' '
		case r >= '\uFF01' && r <= '\uFF5E':
			mapped = r - 0xFEE0
			if mapped >= 'A' && mapped <= 'Z' {
				mapped += 'a' - 'A'
			}
		default:
			mapped = unicode.ToLower(r)
		}
		n := utf8.RuneLen(mapped)
		_, _ = normBuilder.WriteRune(mapped)
		for k := 0; k < n; k++ {
			normByteToOrigRune = append(normByteToOrigRune, idx)
		}
	}

	matchByte := strings.Index(normBuilder.String(), normKW)
	if matchByte < 0 || matchByte >= len(normByteToOrigRune) {
		return trimRunes(text, maxRunes)
	}
	endByte := matchByte + len(normKW) - 1
	if endByte >= len(normByteToOrigRune) {
		endByte = len(normByteToOrigRune) - 1
	}
	matchStart := normByteToOrigRune[matchByte]
	matchEnd := normByteToOrigRune[endByte] + 1
	if matchEnd <= maxRunes {
		return trimRunes(text, maxRunes)
	}

	matchLen := matchEnd - matchStart
	if matchLen >= maxRunes {
		return string(origRunes[matchStart : matchStart+maxRunes])
	}
	pad := (maxRunes - matchLen) / 2
	start := matchStart - pad
	if start < 0 {
		start = 0
	}
	end := start + maxRunes
	if end > len(origRunes) {
		end = len(origRunes)
		start = end - maxRunes
		if start < 0 {
			start = 0
		}
	}
	return string(origRunes[start:end])
}

type contentModerationKeywordMatcher struct {
	nodes           []contentModerationKeywordNode
	edges           []contentModerationKeywordEdge
	rootTransitions [256]int32
	keywords        []string
}

type contentModerationKeywordNode struct {
	failure     int32
	bestKeyword int32
	edgeStart   uint32
	edgeCount   uint16
}

type contentModerationKeywordEdge struct {
	target int32
	label  byte
}

type contentModerationKeywordBuildEdge struct {
	target      int32
	nextSibling int32
	label       byte
}

func newContentModerationKeywordMatcher(keywords []string) *contentModerationKeywordMatcher {
	if len(keywords) == 0 {
		return nil
	}

	buildNodes := []contentModerationKeywordNode{newContentModerationKeywordNode()}
	buildEdges := make([]contentModerationKeywordBuildEdge, 0)
	originalKeywords := append([]string(nil), keywords...)

	for keywordIndex, keyword := range keywords {
		normalized := normalizeKeywordMatchText(keyword)
		if normalized == "" {
			continue
		}
		state := int32(0)
		for _, label := range []byte(normalized) {
			next := contentModerationKeywordBuildTransition(buildNodes, buildEdges, state, label)
			if next < 0 {
				next = int32(len(buildNodes))
				buildNodes = append(buildNodes, newContentModerationKeywordNode())
				buildEdges = append(buildEdges, contentModerationKeywordBuildEdge{
					target:      next,
					nextSibling: contentModerationKeywordBuildFirstEdge(buildNodes[state]),
					label:       label,
				})
				buildNodes[state].edgeStart = uint32(len(buildEdges))
			}
			state = next
		}
		if current := buildNodes[state].bestKeyword; current < 0 || int32(keywordIndex) < current {
			buildNodes[state].bestKeyword = int32(keywordIndex)
		}
	}

	if len(buildNodes) == 1 {
		return nil
	}

	queue := make([]int32, 0, len(buildNodes)-1)
	var rootTransitions [256]int32
	for edgeIndex := contentModerationKeywordBuildFirstEdge(buildNodes[0]); edgeIndex >= 0; edgeIndex = buildEdges[edgeIndex].nextSibling {
		edge := buildEdges[edgeIndex]
		rootTransitions[edge.label] = edge.target
		queue = append(queue, edge.target)
	}

	for queueIndex := 0; queueIndex < len(queue); queueIndex++ {
		state := queue[queueIndex]
		for edgeIndex := contentModerationKeywordBuildFirstEdge(buildNodes[state]); edgeIndex >= 0; edgeIndex = buildEdges[edgeIndex].nextSibling {
			edge := buildEdges[edgeIndex]
			failure := buildNodes[state].failure
			fallback := contentModerationKeywordBuildTransition(buildNodes, buildEdges, failure, edge.label)
			for fallback < 0 && failure != 0 {
				failure = buildNodes[failure].failure
				fallback = contentModerationKeywordBuildTransition(buildNodes, buildEdges, failure, edge.label)
			}
			if fallback >= 0 {
				buildNodes[edge.target].failure = fallback
			}
			buildNodes[edge.target].bestKeyword = minKeywordIndex(
				buildNodes[edge.target].bestKeyword,
				buildNodes[buildNodes[edge.target].failure].bestKeyword,
			)
			queue = append(queue, edge.target)
		}
	}

	edges := make([]contentModerationKeywordEdge, 0, len(buildEdges))
	var outgoing [256]contentModerationKeywordEdge
	for nodeIndex := range buildNodes {
		count := 0
		for edgeIndex := contentModerationKeywordBuildFirstEdge(buildNodes[nodeIndex]); edgeIndex >= 0; edgeIndex = buildEdges[edgeIndex].nextSibling {
			edge := buildEdges[edgeIndex]
			outgoing[count] = contentModerationKeywordEdge{target: edge.target, label: edge.label}
			count++
		}
		for index := 1; index < count; index++ {
			current := outgoing[index]
			insertAt := index
			for insertAt > 0 && current.label < outgoing[insertAt-1].label {
				outgoing[insertAt] = outgoing[insertAt-1]
				insertAt--
			}
			outgoing[insertAt] = current
		}
		buildNodes[nodeIndex].edgeStart = uint32(len(edges))
		buildNodes[nodeIndex].edgeCount = uint16(count)
		edges = append(edges, outgoing[:count]...)
	}

	return &contentModerationKeywordMatcher{
		nodes:           buildNodes,
		edges:           edges,
		rootTransitions: rootTransitions,
		keywords:        originalKeywords,
	}
}

func newContentModerationKeywordNode() contentModerationKeywordNode {
	return contentModerationKeywordNode{bestKeyword: -1}
}

func contentModerationKeywordBuildFirstEdge(node contentModerationKeywordNode) int32 {
	if node.edgeStart == 0 {
		return -1
	}
	return int32(node.edgeStart - 1)
}

func contentModerationKeywordBuildTransition(
	nodes []contentModerationKeywordNode,
	edges []contentModerationKeywordBuildEdge,
	state int32,
	label byte,
) int32 {
	if state < 0 || int(state) >= len(nodes) {
		return -1
	}
	for edgeIndex := contentModerationKeywordBuildFirstEdge(nodes[state]); edgeIndex >= 0; edgeIndex = edges[edgeIndex].nextSibling {
		if edges[edgeIndex].label == label {
			return edges[edgeIndex].target
		}
	}
	return -1
}

func minKeywordIndex(left, right int32) int32 {
	if left < 0 {
		return right
	}
	if right < 0 || left < right {
		return left
	}
	return right
}

func (m *contentModerationKeywordMatcher) Match(text string) (string, bool) {
	if m == nil || text == "" || len(m.nodes) == 0 || len(m.keywords) == 0 {
		return "", false
	}
	normalized := normalizeKeywordMatchText(text)
	if normalized == "" {
		return "", false
	}
	state := int32(0)
	bestKeyword := int32(-1)
	for index := 0; index < len(normalized); index++ {
		label := normalized[index]
		for {
			next := m.next(state, label)
			if next != 0 {
				state = next
				break
			}
			if state == 0 {
				break
			}
			state = m.nodes[state].failure
		}
		bestKeyword = minKeywordIndex(bestKeyword, m.nodes[state].bestKeyword)
		if bestKeyword == 0 {
			return m.keywords[0], true
		}
	}
	if bestKeyword < 0 || int(bestKeyword) >= len(m.keywords) {
		return "", false
	}
	return m.keywords[bestKeyword], true
}

func (m *contentModerationKeywordMatcher) next(state int32, label byte) int32 {
	if state == 0 {
		return m.rootTransitions[label]
	}
	if state < 0 || int(state) >= len(m.nodes) {
		return 0
	}
	node := m.nodes[state]
	left := int(node.edgeStart)
	right := left + int(node.edgeCount)
	for left < right {
		middle := left + (right-left)/2
		edge := m.edges[middle]
		if edge.label < label {
			left = middle + 1
			continue
		}
		right = middle
	}
	end := int(node.edgeStart) + int(node.edgeCount)
	if left < end && m.edges[left].label == label {
		return m.edges[left].target
	}
	return 0
}
