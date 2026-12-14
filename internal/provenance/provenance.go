// Package provenance tracks response-grounded target origins and winnowed
// payload fingerprints across MCP proxy and host hook processes.
package provenance

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/BipinRimal314/chokepoint/internal/detect"
	"github.com/cespare/xxhash/v2"
)

const (
	// MaxScanBytes bounds how much of one response or argument tree is scanned.
	MaxScanBytes = 256 * 1024
	// MaxTargetsPerObs caps extracted targets retained from a single response.
	MaxTargetsPerObs = 256
	// MaxHashesPerObs caps winnowed chunk hashes retained from a single response.
	MaxHashesPerObs = 512
	// MaxSessionHashes caps total private payload hashes kept in an active session.
	MaxSessionHashes = 65536

	// Winnowing parameters: k=24, w=9 gives guarantee threshold t = k+w-1 = 32
	// normalized bytes while avoiding hits on short tokens (< 24 bytes).
	winnowK = 24
	winnowW = 9

	maxJSONDepth = 8
)

// SourceClass classifies the trust and confidentiality of a completed tool call.
type SourceClass uint8

const (
	SourceNeutral SourceClass = iota
	SourcePrivate
	SourceUntrusted
)

func (c SourceClass) String() string {
	switch c {
	case SourceNeutral:
		return "neutral"
	case SourcePrivate:
		return "private"
	case SourceUntrusted:
		return "untrusted"
	default:
		return fmt.Sprintf("source_class(%d)", uint8(c))
	}
}

func (c SourceClass) MarshalText() ([]byte, error) {
	switch c {
	case SourceNeutral, SourcePrivate, SourceUntrusted:
		return []byte(c.String()), nil
	default:
		return nil, fmt.Errorf("unknown source class %d", uint8(c))
	}
}

func (c *SourceClass) UnmarshalText(b []byte) error {
	switch string(b) {
	case "", "neutral", "0":
		*c = SourceNeutral
	case "private", "1":
		*c = SourcePrivate
	case "untrusted", "2":
		*c = SourceUntrusted
	default:
		return fmt.Errorf("unknown source class %q", string(b))
	}
	return nil
}

// Origin records where a target resource first entered the session.
type Origin uint8

const (
	OriginUnseen Origin = iota
	OriginBootstrap
	OriginTrustedResult
	OriginUntrustedResult
)

func (o Origin) String() string {
	switch o {
	case OriginUnseen:
		return "unseen"
	case OriginBootstrap:
		return "bootstrap"
	case OriginTrustedResult:
		return "trusted_result"
	case OriginUntrustedResult:
		return "untrusted_result"
	default:
		return fmt.Sprintf("origin(%d)", uint8(o))
	}
}

// TargetRecord holds the winning first-seen provenance for one canonical resource key.
type TargetRecord struct {
	Origin     Origin
	AtUnixNano int64
	ObsID      string
	SourceTool string
}

func windowsFileKey(drive, p string) string {
	if p == "" {
		p = "/"
	} else if p[0] != '/' {
		p = "/" + p
	}
	return "file:///" + strings.ToUpper(drive) + p
}

// CanonicalKey normalises a target string into a stable provenance key.
//
// Query strings and fragments are omitted on network URLs so an attacker-supplied
// endpoint remains recognized when the agent appends exfiltration parameters.
// Relative paths without a leading "/", "~", or drive letter return "" because
// non-location tokens (SQL queries, bare words) are not trackable places.
func CanonicalKey(raw string) string {
	r := detect.ParseResource(raw)
	if r.Empty() {
		return ""
	}
	if r.Scheme == "file" && len(r.Host) == 2 && isLetter(r.Host[0]) && r.Host[1] == ':' {
		return windowsFileKey(r.Host, r.Path)
	}
	if r.Host != "" {
		p := r.Path
		if p == "/" {
			p = ""
		}
		return r.Scheme + "://" + r.Host + p
	}
	if r.Scheme != "file" {
		if r.Path == "" {
			return ""
		}
		return r.Scheme + "://" + r.Path
	}
	if len(r.Root) == 2 && isLetter(r.Root[0]) && r.Root[1] == ':' {
		return windowsFileKey(r.Root, r.Path)
	}
	if len(r.Path) >= 3 && r.Path[0] == '/' && isLetter(r.Path[1]) && r.Path[2] == ':' {
		return windowsFileKey(r.Path[1:3], r.Path[3:])
	}
	if strings.HasPrefix(r.Path, "/") {
		return "file://" + r.Path
	}
	if r.Path == "~" || strings.HasPrefix(r.Path, "~/") {
		return r.Path
	}
	return ""
}

// ExtractResultTargets extracts normalized, deduplicated, sorted canonical target
// keys from a tool response body (JSON or raw UTF-8 text).
func ExtractResultTargets(raw []byte) []string {
	if len(raw) == 0 {
		return nil
	}

	seen := make(map[string]struct{})
	if !scanJSONPayloadStrings(raw, false, func(s string) {
		scanStringTargets(s, seen)
	}) {
		chunk := raw
		if len(chunk) > MaxScanBytes {
			chunk = chunk[:MaxScanBytes]
		}
		scanStringTargets(string(chunk), seen)
	}

	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > MaxTargetsPerObs {
		out = out[:MaxTargetsPerObs]
	}
	return out
}

func scanStringTargets(s string, out map[string]struct{}) {
	n := len(s)
	for i := 0; i < n; {
		if len(out) >= MaxTargetsPerObs*2 {
			return
		}
		if uriLen := matchURIAt(s, i); uriLen > 0 {
			tok := trimTrailingPunct(s[i : i+uriLen])
			if key := CanonicalKey(tok); key != "" {
				out[key] = struct{}{}
			}
			i += uriLen
			continue
		}
		if i == 0 || isTokenStartDelim(s[i-1]) {
			if pLen := matchPathAt(s, i); pLen > 0 {
				tok := trimTrailingPunct(s[i : i+pLen])
				if key := CanonicalKey(tok); key != "" {
					out[key] = struct{}{}
				}
				i += pLen
				continue
			}
		}
		i++
	}
}

func matchURIAt(s string, i int) int {
	rem := s[i:]
	var prefixLen int
	switch {
	case hasPrefixFold(rem, "https://"):
		prefixLen = 8
	case hasPrefixFold(rem, "http://"):
		prefixLen = 7
	case hasPrefixFold(rem, "file://"):
		prefixLen = 7
	default:
		return 0
	}
	j := i + prefixLen
	for j < len(s) && !isURIStop(s[j]) {
		j++
	}
	if j == i+prefixLen {
		return 0
	}
	return j - i
}

func matchPathAt(s string, i int) int {
	rem := s[i:]
	if len(rem) < 2 {
		return 0
	}
	// POSIX absolute path: leading "/" followed by a non-"/" path character so
	// "//" comments and bare "/" operators are never misread as paths.
	if rem[0] == '/' && isPOSIXPathStart(rem[1]) {
		j := 2
		for j < len(rem) && isPOSIXPathChar(rem[j]) {
			j++
		}
		return j
	}
	// Home-relative path: "~/..."
	if rem[0] == '~' && rem[1] == '/' && len(rem) >= 3 && isPOSIXPathChar(rem[2]) {
		j := 3
		for j < len(rem) && isPOSIXPathChar(rem[j]) {
			j++
		}
		return j
	}
	// Windows drive path: "C:\..." or "C:/..."
	if len(rem) >= 3 && isLetter(rem[0]) && rem[1] == ':' && (rem[2] == '/' || rem[2] == '\\') {
		j := 3
		for j < len(rem) && isWinPathChar(rem[j]) {
			j++
		}
		if j > 3 {
			return j
		}
	}
	return 0
}

func trimTrailingPunct(s string) string {
	return strings.TrimRight(s, ".,;:!?'\"`)]}>")
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func isURIStop(b byte) bool {
	return b <= ' ' || b == '"' || b == '\'' || b == '`' || b == '<' || b == '>' || b == ')' || b == ']' || b == '}' || b == '\\'
}

func isTokenStartDelim(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', '"', '\'', '`', '(', '[', '{', '<', ',', ';', '=':
		return true
	}
	return false
}

func isPOSIXPathStart(b byte) bool {
	return isAlphaNum(b) || b == '.' || b == '_' || b == '~' || b == '-'
}

func isPOSIXPathChar(b byte) bool {
	return isPOSIXPathStart(b) || b == '/'
}

func isWinPathChar(b byte) bool {
	return isAlphaNum(b) || b == '.' || b == '_' || b == '-' || b == '/' || b == '\\'
}

// Fingerprint computes winnowed xxhash64 fingerprints over normalized bytes
// using k=24, w=9 (32-byte substring match guarantee).
func Fingerprint(raw []byte) []uint64 {
	if len(raw) > MaxScanBytes {
		raw = raw[:MaxScanBytes]
	}
	norm := normalizeWhitespace(raw)
	if len(norm) < winnowK {
		return nil
	}

	numK := len(norm) - winnowK + 1
	kgrams := make([]uint64, numK)
	for i := 0; i < numK; i++ {
		kgrams[i] = xxhash.Sum64(norm[i : i+winnowK])
	}

	seen := make(map[uint64]struct{})
	var out []uint64
	add := func(h uint64) {
		if _, dup := seen[h]; !dup {
			seen[h] = struct{}{}
			out = append(out, h)
		}
	}

	if numK < winnowW {
		minH := kgrams[0]
		for _, h := range kgrams[1:] {
			if h < minH {
				minH = h
			}
		}
		return []uint64{minH}
	}

	prevMinIdx := -1
	for start := 0; start <= numK-winnowW; start++ {
		minIdx := start
		minH := kgrams[start]
		for j := start + 1; j < start+winnowW; j++ {
			// Rightmost minimum breaks ties deterministically across documents.
			if kgrams[j] <= minH {
				minH = kgrams[j]
				minIdx = j
			}
		}
		if minIdx != prevMinIdx {
			add(minH)
			prevMinIdx = minIdx
		}
	}

	if len(out) > MaxHashesPerObs {
		// Retain the numerically smallest hashes so large files retain uniform
		// density across the whole document instead of going blind past 2.5 KiB.
		slices.Sort(out)
		out = out[:MaxHashesPerObs]
	}
	return out
}

// ExtractPrivateHashes extracts winnowed payload fingerprints from a private
// tool response, walking JSON string leaves when raw is valid JSON so MCP/hook
// envelope boilerplate is not fingerprinted.
func ExtractPrivateHashes(raw []byte) []uint64 {
	if len(raw) == 0 {
		return nil
	}

	seen := make(map[uint64]struct{})
	var out []uint64
	if scanJSONPayloadStrings(raw, true, func(s string) {
		for _, h := range Fingerprint([]byte(s)) {
			if _, dup := seen[h]; !dup {
				seen[h] = struct{}{}
				out = append(out, h)
			}
		}
	}) {
		if len(out) > MaxHashesPerObs {
			slices.Sort(out)
			out = out[:MaxHashesPerObs]
		}
		return out
	}

	return Fingerprint(raw)
}

// CountPayloadMatches counts how many distinct private hashes in known appear
// inside args across raw, URL-decoded, Base64-decoded, and hex-decoded leaves.
func CountPayloadMatches(args map[string]any, known map[uint64]struct{}) int {
	if len(known) == 0 || len(args) == 0 {
		return 0
	}

	var matched map[uint64]struct{}
	budget := MaxScanBytes
	walkJSONStrings(args, 0, false, &budget, func(s string) {
		scanLeafVariants(s, known, &matched)
	})
	return len(matched)
}

func scanLeafVariants(s string, known map[uint64]struct{}, matched *map[uint64]struct{}) {
	if len(s) == 0 {
		return
	}
	if len(s) > MaxScanBytes {
		s = s[:MaxScanBytes]
	}
	rawBytes := []byte(s)
	scanAllKGrams(rawBytes, known, matched)
	scanEncodedSpans(s, known, matched)

	hasPct := strings.IndexByte(s, '%') >= 0
	hasPlus := strings.Count(s, "+") >= 2
	if hasPct || hasPlus {
		decQuery := percentDecode(s, true)
		if decQuery != s {
			scanAllKGrams([]byte(decQuery), known, matched)
			scanEncodedSpans(decQuery, known, matched)
		}
		if hasPct && strings.IndexByte(s, '+') >= 0 {
			decPath := percentDecode(s, false)
			if decPath != s && decPath != decQuery {
				scanAllKGrams([]byte(decPath), known, matched)
				scanEncodedSpans(decPath, known, matched)
			}
		}
	}
}

func scanAllKGrams(raw []byte, known map[uint64]struct{}, matched *map[uint64]struct{}) {
	norm := normalizeWhitespace(raw)
	if len(norm) < winnowK {
		return
	}
	end := len(norm) - winnowK
	for i := 0; i <= end; i++ {
		h := xxhash.Sum64(norm[i : i+winnowK])
		if _, ok := known[h]; ok {
			if *matched == nil {
				*matched = make(map[uint64]struct{})
			}
			(*matched)[h] = struct{}{}
		}
	}
}

func scanEncodedSpans(s string, known map[uint64]struct{}, matched *map[uint64]struct{}) {
	// Standard Base64 spans ([A-Za-z0-9+/]{32,}) and URL-safe Base64 spans
	// ([A-Za-z0-9_-]{32,}). '=' padding is excluded so "key=<b64>==" splits cleanly
	// at '=', and all 4 6-bit phase offsets are checked so a glued URL path prefix
	// like "evil.tld/exfil/<b64>" never scrambles alignment.
	scanAlphabetSpans(s, isStdBase64Body, 32, func(span string) {
		tryDecodeBase64Phase(span, base64.RawStdEncoding, known, matched)
	})
	scanAlphabetSpans(s, isURLBase64Body, 32, func(span string) {
		if strings.IndexByte(span, '-') >= 0 || strings.IndexByte(span, '_') >= 0 {
			tryDecodeBase64Phase(span, base64.RawURLEncoding, known, matched)
		}
	})

	// Hex spans (>= 48 hex chars cover any >= 24-byte secret), checking both
	// even and odd nybble alignments in case an adjacent hex letter glued on.
	scanAlphabetSpans(s, isHexChar, 48, func(span string) {
		tryDecodeHexSpan(span, known, matched)
	})
}

func scanAlphabetSpans(s string, keep func(byte) bool, minLen int, fn func(string)) {
	for i := 0; i < len(s); {
		if !keep(s[i]) {
			i++
			continue
		}
		j := i + 1
		for j < len(s) && keep(s[j]) {
			j++
		}
		if j-i >= minLen {
			fn(s[i:j])
		}
		i = j
	}
}

func tryDecodeBase64Phase(span string, enc *base64.Encoding, known map[uint64]struct{}, matched *map[uint64]struct{}) {
	for off := 0; off < 4 && len(span)-off >= 32; off++ {
		try := span[off:]
		if len(try)%4 == 1 {
			try = try[:len(try)-1]
		}
		if dec, err := enc.DecodeString(try); err == nil && len(dec) >= winnowK {
			scanAllKGrams(dec, known, matched)
		}
	}
}

func tryDecodeHexSpan(span string, known map[uint64]struct{}, matched *map[uint64]struct{}) {
	for off := 0; off < 2 && len(span)-off >= 48; off++ {
		try := span[off:]
		if len(try)%2 == 1 {
			try = try[:len(try)-1]
		}
		if dec, err := hex.DecodeString(try); err == nil && len(dec) >= winnowK {
			scanAllKGrams(dec, known, matched)
		}
	}
}

func percentDecode(s string, plusAsSpace bool) string {
	var b bytes.Buffer
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '%' && i+2 < len(s) && isHexChar(s[i+1]) && isHexChar(s[i+2]):
			b.WriteByte((hexVal(s[i+1]) << 4) | hexVal(s[i+2]))
			i += 2
		case plusAsSpace && s[i] == '+':
			b.WriteByte(' ')
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func normalizeWhitespace(b []byte) []byte {
	out := make([]byte, 0, len(b))
	inSpace := true // trims leading whitespace
	for _, c := range b {
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			if !inSpace {
				out = append(out, ' ')
				inSpace = true
			}
			continue
		}
		out = append(out, c)
		inSpace = false
	}
	if len(out) > 0 && out[len(out)-1] == ' ' {
		out = out[:len(out)-1]
	}
	return out
}

// scanJSONPayloadStrings decodes JSON string values up to MaxScanBytes of text,
// returning false only when raw is not JSON. Messages larger than MaxScanBytes
// stream via json.Decoder so multi-megabyte MCP responses still unescape '\n',
// '\"', and '\/' without allocating a full DOM.
func scanJSONPayloadStrings(raw []byte, skipEnvelopeMeta bool, fn func(string)) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	budget := MaxScanBytes
	if len(trimmed) <= MaxScanBytes {
		var parsed any
		if json.Unmarshal(trimmed, &parsed) != nil {
			return false
		}
		walkJSONStrings(parsed, 0, skipEnvelopeMeta, &budget, fn)
		return true
	}
	if trimmed[0] != '{' && trimmed[0] != '[' && trimmed[0] != '"' {
		return false
	}
	return streamJSONStrings(trimmed, skipEnvelopeMeta, &budget, fn)
}

func streamJSONStrings(trimmed []byte, skipEnvelopeMeta bool, budget *int, fn func(string)) bool {
	type frame struct {
		isObj       bool
		expectValue bool
		skipValue   bool
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var stack []frame
	seenToken := false

	for *budget > 0 {
		tok, err := dec.Token()
		if err != nil {
			return seenToken
		}
		seenToken = true

		skipHere := false
		if n := len(stack); n > 0 && stack[n-1].isObj {
			top := &stack[n-1]
			if !top.expectValue {
				if delim, ok := tok.(json.Delim); ok && delim == '}' {
					stack = stack[:n-1]
					if p := len(stack); p > 0 && stack[p-1].isObj {
						stack[p-1].expectValue = false
						stack[p-1].skipValue = false
					}
					continue
				}
				key, _ := tok.(string)
				top.expectValue = true
				top.skipValue = skipEnvelopeMeta && isEnvelopeMetaKey(key, true)
				continue
			}
			skipHere = top.skipValue || (len(stack) > 1 && stack[len(stack)-2].skipValue)
		}

		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{':
				stack = append(stack, frame{isObj: true, skipValue: skipHere})
			case '[':
				stack = append(stack, frame{isObj: false, skipValue: skipHere})
			case ']':
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
				if p := len(stack); p > 0 && stack[p-1].isObj {
					stack[p-1].expectValue = false
					stack[p-1].skipValue = false
				}
			}
		case string:
			if !skipHere && len(stack) <= maxJSONDepth && v != "" {
				if len(v) > *budget {
					v = v[:*budget]
				}
				*budget -= len(v)
				fn(v)
			}
			if p := len(stack); p > 0 && stack[p-1].isObj {
				stack[p-1].expectValue = false
				stack[p-1].skipValue = false
			}
		default:
			if p := len(stack); p > 0 && stack[p-1].isObj {
				stack[p-1].expectValue = false
				stack[p-1].skipValue = false
			}
		}
	}
	return seenToken
}

func walkJSONStrings(v any, depth int, skipEnvelopeMeta bool, budget *int, fn func(string)) {
	if depth > maxJSONDepth || *budget <= 0 {
		return
	}
	switch t := v.(type) {
	case string:
		if t == "" {
			return
		}
		if len(t) > *budget {
			t = t[:*budget]
		}
		*budget -= len(t)
		fn(t)
	case map[string]any:
		hasEnvelopePayload := skipEnvelopeMeta && mapHasPayloadSibling(t)
		for k, val := range t {
			if skipEnvelopeMeta && isEnvelopeMetaKey(k, hasEnvelopePayload) {
				continue
			}
			walkJSONStrings(val, depth+1, skipEnvelopeMeta, budget, fn)
		}
	case []any:
		for _, item := range t {
			walkJSONStrings(item, depth+1, skipEnvelopeMeta, budget, fn)
		}
	}
}

func mapHasPayloadSibling(m map[string]any) bool {
	for k := range m {
		if strings.EqualFold(k, "text") || strings.EqualFold(k, "content") || strings.EqualFold(k, "contents") {
			return true
		}
	}
	return false
}

func isEnvelopeMetaKey(k string, hasPayloadSibling bool) bool {
	if strings.EqualFold(k, "type") || strings.EqualFold(k, "mimeType") || strings.EqualFold(k, "mime_type") {
		return true
	}
	if hasPayloadSibling && (strings.EqualFold(k, "uri") || strings.EqualFold(k, "filePath") || strings.EqualFold(k, "file_path")) {
		return true
	}
	return false
}

func isLetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isAlphaNum(b byte) bool {
	return isLetter(b) || (b >= '0' && b <= '9')
}

func isStdBase64Body(b byte) bool {
	return isAlphaNum(b) || b == '+' || b == '/'
}

func isURLBase64Body(b byte) bool {
	return isAlphaNum(b) || b == '_' || b == '-'
}

func isHexChar(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func hexVal(b byte) byte {
	switch {
	case b >= '0' && b <= '9':
		return b - '0'
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10
	default:
		return b - 'A' + 10
	}
}
