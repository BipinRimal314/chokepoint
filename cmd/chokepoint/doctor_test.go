package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoctorDetectsBypassAndPassesWhenHardened(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
	t.Chdir(dir)

	// 1. Empty folder: fails because chokepoint.yaml is missing.
	var out bytes.Buffer
	code, err := runDoctor(&out, nil)
	if err != nil || code == 0 || !strings.Contains(out.String(), "chokepoint init") {
		t.Fatalf("empty dir doctor = (%d, %v)\n%s", code, err, out.String())
	}

	// 2. Write starter policy + unwrapped MCP config with filesystem + github (lethal trifecta), no hooks.
	if err := cmdInit(nil); err != nil {
		t.Fatal(err)
	}
	mcpRaw := `{
  "mcpServers": {
    "filesystem": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "."]},
    "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]}
  }
}`
	if err := os.WriteFile(".mcp.json", []byte(mcpRaw), 0o600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	code, err = runDoctor(&out, nil)
	if err != nil || code == 0 {
		t.Fatalf("unwrapped + no-hook doctor should fail: %d %v\n%s", code, err, out.String())
	}
	if !strings.Contains(out.String(), "unwrapped MCP server") || !strings.Contains(out.String(), "PreToolUse hook is not installed") {
		t.Fatalf("expected mcp-wrap and host-hook failures, got:\n%s", out.String())
	}

	// 3. Wrap MCP servers AND install PreToolUse + PostToolUse hooks -> 0 failures!
	if err := cmdWrap([]string{".mcp.json"}); err != nil {
		t.Fatal(err)
	}
	if err := cmdHookInstall(nil); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	code, err = runDoctor(&out, []string{"--strict"})
	if err != nil || code != 0 {
		t.Fatalf("hardened project failed doctor --strict: (%d, %v)\n%s", code, err, out.String())
	}

	// 4. Legacy v0.2 policy lacking provenance rules with GitHub MCP server -> fails lethal-trifecta check.
	legacyPolicy := `
mode: enforce
default_effect: allow
workspace:
  - ` + yamlQuote(dir) + `
  - https://api.github.com
rules:
  - name: outside-workspace
    match: scope_declared && out_of_scope.size() > 0
    effect: deny
`
	if err := os.WriteFile("legacy.yaml", []byte(legacyPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	code, err = runDoctor(&out, []string{"--policy", "legacy.yaml"})
	if err != nil || code == 0 || !strings.Contains(out.String(), "lethal trifecta exposed") {
		t.Fatalf("legacy policy without provenance rules should fail doctor:\n%s", out.String())
	}

	// 5. Legacy hook missing PostToolUse -> fails host-hook check.
	settingsPath := filepath.Join(".claude", "settings.local.json")
	doc := readJSON(t, settingsPath)
	setHookList(doc, "PostToolUse", nil)
	rawSettings, _ := os.ReadFile(settingsPath)
	_ = editJSONFile(settingsPath, false, func(m map[string]any) (string, bool) {
		setHookList(m, "PostToolUse", nil)
		return "", true
	})
	out.Reset()
	code, err = runDoctor(&out, nil)
	if err != nil || code == 0 || !strings.Contains(out.String(), "without PostToolUse") {
		t.Fatalf("missing PostToolUse should fail doctor:\n%s", out.String())
	}
	_ = os.WriteFile(settingsPath, rawSettings, 0o600)
}
