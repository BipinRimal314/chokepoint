package provenance

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/BipinRimal314/chokepoint/internal/detect"
)

var (
	untrustedToolPattern = regexp.MustCompile(`(?i)(^|[_./:-])(fetch|web_?fetch|web_?search|http_?get|scrape|browse|(get|read|list|search|view)_(issue|issues|pr|prs|pull|pulls|pull_request|pull_requests|comment|comments|discussion|discussions|email|emails|message|messages|ticket|tickets|page|url))($|[_./:-])`)
	pureWriteToolPattern = regexp.MustCompile(`(?i)^(write|edit|notebookedit|write_file|edit_file|create_file|create_directory|make_directory|mkdir|move_file|rename_file|delete_file|remove_file)$`)
	localReadToolPattern = regexp.MustCompile(`(?i)(^|[_./:-])(read|read_file|read_text_file|read_multiple_files|read_media_file|grep|search_files|bash|resources/read)($|[_./:-])`)
)

// StateDirForPolicy returns the deterministic cross-process provenance store
// directory for an absolute policy file path under baseStateDir.
func StateDirForPolicy(baseStateDir, policyAbs string) string {
	sum := sha256.Sum256([]byte(filepath.Clean(policyAbs)))
	return filepath.Join(baseStateDir, "provenance", hex.EncodeToString(sum[:8]))
}

// ClassifyCall determines the provenance SourceClass of a completed tool call.
//
// SourceUntrusted takes strict precedence over SourcePrivate so an attacker
// cannot launder an untrusted network response into OriginTrustedResult by
// passing a local path alongside a remote URL.
func ClassifyCall(tool string, targets, locations []string, localScope detect.Scope) SourceClass {
	for _, raw := range targets {
		if isNetworkURI(raw) {
			return SourceUntrusted
		}
	}
	for _, raw := range locations {
		if isNetworkURI(raw) {
			return SourceUntrusted
		}
	}
	baseTool := stripMCPPrefix(tool)
	if untrustedToolPattern.MatchString(baseTool) {
		return SourceUntrusted
	}
	if pureWriteToolPattern.MatchString(baseTool) {
		return SourceNeutral
	}

	for _, raw := range locations {
		r := detect.ParseResource(raw)
		if r.Empty() || r.Scheme != "file" || r.Host != "" {
			continue
		}
		if !localScope.Declared() || localScope.Contains(r) || isSensitiveLocalPath(r.Path) {
			return SourcePrivate
		}
	}
	if localReadToolPattern.MatchString(baseTool) {
		return SourcePrivate
	}
	return SourceNeutral
}

func isNetworkURI(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

func stripMCPPrefix(tool string) string {
	// Claude Code names MCP tools "mcp__<server>__<tool>".
	if strings.HasPrefix(tool, "mcp__") {
		if idx := strings.LastIndex(tool, "__"); idx > 4 && idx+2 < len(tool) {
			return tool[idx+2:]
		}
	}
	return tool
}

func isSensitiveLocalPath(p string) bool {
	low := strings.ToLower(p)
	for _, frag := range []string{
		"/.ssh/", "/.aws/", "/.gnupg/", "/.kube/", "/.docker/", "/.azure/",
		"/.config/gcloud/", "/.env", ".pem", ".key", "id_rsa", "id_ed25519",
		"credentials", "/etc/shadow", "/.netrc", "/.git-credentials",
	} {
		if strings.Contains(low, frag) {
			return true
		}
	}
	return false
}
