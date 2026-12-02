package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

type ChromiumRootStore struct {
	SourceURL        string   `json:"source_url,omitempty"`
	Tag              string   `json:"tag"`
	VersionMajor     int64    `json:"version_major"`
	TrustAnchorCount int      `json:"trust_anchor_count"`
	TrustAnchorIDs   []string `json:"trust_anchor_ids"`
	ContentHash      string   `json:"content_hash"`
}

func stripTextprotoComments(src string) string {
	var out strings.Builder
	out.Grow(len(src))
	var quote byte
	escaped := false

	for i := 0; i < len(src); i++ {
		ch := src[i]
		if quote != 0 {
			out.WriteByte(ch)
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}

		if ch == '"' || ch == '\'' {
			quote = ch
			out.WriteByte(ch)
			continue
		}
		if ch == '#' {
			for i < len(src) && src[i] != '\n' {
				i++
			}
			if i < len(src) {
				out.WriteByte('\n')
			}
			continue
		}
		out.WriteByte(ch)
	}
	return out.String()
}

func decodeTextprotoString(raw string) ([]byte, error) {
	var out []byte
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			out = append(out, raw[i])
			continue
		}
		i++
		if i >= len(raw) {
			return nil, errors.New("dangling backslash in textproto string")
		}
		switch raw[i] {
		case 'a':
			out = append(out, '\a')
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'v':
			out = append(out, '\v')
		case '\\':
			out = append(out, '\\')
		case '\'':
			out = append(out, '\'')
		case '"':
			out = append(out, '"')
		case '?':
			out = append(out, '?')
		case 'x', 'X':
			if i+2 >= len(raw) {
				return nil, errors.New("short \\x escape in textproto string")
			}
			b, err := strconv.ParseUint(raw[i+1:i+3], 16, 8)
			if err != nil {
				return nil, fmt.Errorf("invalid \\x escape %q: %w", raw[i+1:i+3], err)
			}
			out = append(out, byte(b))
			i += 2
		case '0', '1', '2', '3', '4', '5', '6', '7':
			end := i + 1
			for end < len(raw) && end < i+3 && raw[end] >= '0' && raw[end] <= '7' {
				end++
			}
			val, err := strconv.ParseUint(raw[i:end], 8, 8)
			if err != nil {
				return nil, fmt.Errorf("invalid octal escape %q: %w", raw[i:end], err)
			}
			out = append(out, byte(val))
			i = end - 1
		default:
			return nil, fmt.Errorf("unsupported escape \\%c in textproto string", raw[i])
		}
	}
	return out, nil
}

func skipSpaceAndComments(s string, pos int) int {
	for pos < len(s) {
		c := s[pos]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			pos++
			continue
		}
		break
	}
	return pos
}

func isIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func readQuotedLiteral(s string, pos int) ([]byte, int, error) {
	if pos >= len(s) || (s[pos] != '"' && s[pos] != '\'') {
		return nil, pos, errors.New("expected quoted string literal")
	}
	quote := s[pos]
	pos++
	start := pos
	escaped := false
	for pos < len(s) {
		c := s[pos]
		if escaped {
			escaped = false
			pos++
			continue
		}
		if c == '\\' {
			escaped = true
			pos++
			continue
		}
		if c == quote {
			decoded, err := decodeTextprotoString(s[start:pos])
			if err != nil {
				return nil, pos, err
			}
			return decoded, pos + 1, nil
		}
		pos++
	}
	return nil, pos, errors.New("unterminated quoted string literal")
}

// ParseRootStoreTextproto parses Chromium's root_store.textproto and extracts
// version_major and sorted unique trust_anchor_id values.
func ParseRootStoreTextproto(text string) (*ChromiumRootStore, error) {
	clean := stripTextprotoComments(text)

	var versionMajor int64
	seenIDs := make(map[string][]byte)

	for i := 0; i < len(clean); i++ {
		if !isIdentChar(clean[i]) {
			continue
		}
		// Ensure identifier starts on a token boundary.
		if i > 0 && isIdentChar(clean[i-1]) {
			continue
		}

		end := i
		for end < len(clean) && isIdentChar(clean[end]) {
			end++
		}
		ident := clean[i:end]

		if ident == "version_major" {
			pos := skipSpaceAndComments(clean, end)
			if pos < len(clean) && clean[pos] == ':' {
				pos = skipSpaceAndComments(clean, pos+1)
				numStart := pos
				for pos < len(clean) && clean[pos] >= '0' && clean[pos] <= '9' {
					pos++
				}
				if pos > numStart {
					if v, err := strconv.ParseInt(clean[numStart:pos], 10, 64); err == nil {
						versionMajor = v
					}
					i = pos - 1
					continue
				}
			}
		}

		if ident == "trust_anchor_id" {
			pos := skipSpaceAndComments(clean, end)
			if pos < len(clean) && clean[pos] == ':' {
				pos = skipSpaceAndComments(clean, pos+1)
				var combined []byte
				readAny := false
				for pos < len(clean) && (clean[pos] == '"' || clean[pos] == '\'') {
					part, nextPos, err := readQuotedLiteral(clean, pos)
					if err != nil {
						return nil, fmt.Errorf("parse trust_anchor_id: %w", err)
					}
					combined = append(combined, part...)
					readAny = true
					pos = skipSpaceAndComments(clean, nextPos)
				}
				if readAny && len(combined) > 0 {
					seenIDs[hex.EncodeToString(combined)] = combined
					i = pos - 1
					continue
				}
			}
		}

		i = end - 1
	}

	rawList := make([][]byte, 0, len(seenIDs))
	for _, b := range seenIDs {
		rawList = append(rawList, b)
	}
	sort.Slice(rawList, func(i, j int) bool {
		return bytes.Compare(rawList[i], rawList[j]) < 0
	})

	hexIDs := make([]string, len(rawList))
	var hashInput strings.Builder
	for i, b := range rawList {
		h := hex.EncodeToString(b)
		hexIDs[i] = h
		hashInput.WriteString(h)
		hashInput.WriteByte('\n')
	}

	sum := sha256.Sum256([]byte(hashInput.String()))
	return &ChromiumRootStore{
		VersionMajor:     versionMajor,
		TrustAnchorCount: len(hexIDs),
		TrustAnchorIDs:   hexIDs,
		ContentHash:      hex.EncodeToString(sum[:]),
	}, nil
}

func chromiumRootStoreURL(ref string) string {
	return fmt.Sprintf("https://chromium.googlesource.com/chromium/src/+/%s/net/data/ssl/chrome_root_store/root_store.textproto?format=TEXT", ref)
}

func fetchURLText(ctx context.Context, client *http.Client, url string) (string, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", "utls-fp-capture/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return "", resp.StatusCode, err
	}
	return string(body), resp.StatusCode, nil
}

// FetchChromiumRootStore fetches root_store.textproto from Chromium Gitiles.
// If a specific tag returns HTTP 404, it falls back to refs/heads/main.
func FetchChromiumRootStore(ctx context.Context, tag string) (*ChromiumRootStore, error) {
	client := &http.Client{Timeout: 30 * time.Second}

	refs := []string{"refs/heads/main"}
	resolvedTag := "main"
	if tag != "" && tag != "main" {
		refs = []string{"refs/tags/" + tag, "refs/heads/main"}
		resolvedTag = tag
	}

	var lastErr error
	for idx, ref := range refs {
		url := chromiumRootStoreURL(ref)
		b64Body, status, err := fetchURLText(ctx, client, url)
		if err != nil {
			lastErr = err
			continue
		}
		if status == http.StatusNotFound && idx+1 < len(refs) {
			resolvedTag = "main"
			continue
		}
		if status != http.StatusOK {
			lastErr = fmt.Errorf("HTTP %d from %s", status, url)
			continue
		}

		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64Body))
		if err != nil {
			// Gitiles ?format=TEXT includes newlines in base64 output.
			compact := strings.Map(func(r rune) rune {
				if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
					return -1
				}
				return r
			}, b64Body)
			decoded, err = base64.StdEncoding.DecodeString(compact)
			if err != nil {
				return nil, fmt.Errorf("decode base64 from %s: %w", url, err)
			}
		}

		store, err := ParseRootStoreTextproto(string(decoded))
		if err != nil {
			return nil, err
		}
		store.SourceURL = strings.TrimSuffix(url, "?format=TEXT")
		store.Tag = resolvedTag
		return store, nil
	}

	if lastErr == nil {
		lastErr = errors.New("failed to fetch Chromium root store")
	}
	return nil, lastErr
}

// FormatTrustAnchorGoSnippet formats TrustAnchorIDs as a Go helper matching u_chrome155.go.
func FormatTrustAnchorGoSnippet(funcName string, store *ChromiumRootStore) string {
	if funcName == "" {
		funcName = "chromiumTrustAnchorIDs"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "// %s returns the Chrome Root Store Trust Anchor IDs in lexicographic order.\n", funcName)
	if store.SourceURL != "" {
		fmt.Fprintf(&b, "// Source: %s (version_major=%d, count=%d)\n", store.SourceURL, store.VersionMajor, store.TrustAnchorCount)
	}
	fmt.Fprintf(&b, "func %s() [][]byte {\n\treturn [][]byte{\n", funcName)
	for _, h := range store.TrustAnchorIDs {
		raw, err := hex.DecodeString(h)
		if err != nil {
			continue
		}
		b.WriteString("\t\t{")
		for i, by := range raw {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "0x%02x", by)
		}
		b.WriteString("},\n")
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}
