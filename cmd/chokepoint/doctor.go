package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/BipinRimal314/chokepoint/internal/policy"
)

type doctorStatus string

const (
	statusOK   doctorStatus = "OK"
	statusWarn doctorStatus = "WARN"
	statusFail doctorStatus = "FAIL"
)

type doctorFinding struct {
	Status doctorStatus `json:"status"`
	Check  string       `json:"check"`
	Detail string       `json:"detail"`
	Fix    string       `json:"fix,omitempty"`
}

var externalServerPattern = regexp.MustCompile(`(?i)(fetch|http|web|browser|playwright|puppeteer|github|gitlab|slack|discord|linear|jira|notion|gmail|email|search|brave|exa)`)

// cmdDoctor audits a project folder for unguarded MCP servers, missing host
// hooks, and lethal-trifecta exfiltration gaps before an agent session runs.
func cmdDoctor(args []string) error {
	code, err := runDoctor(os.Stdout, args)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("found configuration gaps (exit %d)", code)
	}
	return nil
}

func runDoctor(w io.Writer, args []string) (int, error) {
	policyPath := defaultPolicyFile
	var mcpPaths []string
	strict := false
	jsonOut := false

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--policy":
			if i+1 >= len(args) {
				return 1, errors.New("--policy needs a path")
			}
			i++
			policyPath = args[i]
		case "--mcp":
			if i+1 >= len(args) {
				return 1, errors.New("--mcp needs a path")
			}
			i++
			mcpPaths = append(mcpPaths, args[i])
		case "--strict":
			strict = true
		case "--json":
			jsonOut = true
		default:
			return 1, fmt.Errorf("doctor: unknown option %q", args[i])
		}
	}

	var findings []doctorFinding

	// 1. Policy check.
	pol, err := policy.Load(policyPath)
	if err != nil {
		fix := "fix syntax errors in " + policyPath
		if errors.Is(err, os.ErrNotExist) {
			fix = "chokepoint init"
		}
		findings = append(findings, doctorFinding{
			Status: statusFail,
			Check:  "policy",
			Detail: fmt.Sprintf("cannot load %s (%v)", policyPath, err),
			Fix:    fix,
		})
		return renderDoctor(w, findings, strict, jsonOut)
	}

	if pol.Mode == policy.ModeMonitor {
		findings = append(findings, doctorFinding{
			Status: statusWarn,
			Check:  "policy-mode",
			Detail: "policy is in monitor mode; breaches are logged and allowed unless a rule sets always_enforce: true",
			Fix:    "set mode: enforce in " + policyPath + " to block breaches",
		})
	} else {
		findings = append(findings, doctorFinding{
			Status: statusOK,
			Check:  "policy",
			Detail: fmt.Sprintf("%s loaded (mode: enforce, %d rules)", policyPath, len(pol.Rules)),
		})
	}

	hasNetworkWorkspace := false
	hasLocalWorkspace := false
	for _, entry := range pol.Workspace {
		low := strings.ToLower(strings.TrimSpace(entry))
		if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
			hasNetworkWorkspace = true
		} else if low != "" {
			hasLocalWorkspace = true
		}
	}
	if len(pol.Workspace) == 0 {
		findings = append(findings, doctorFinding{
			Status: statusWarn,
			Check:  "workspace",
			Detail: "no workspace boundary declared; outside-workspace rules stay inert",
			Fix:    "add your project folder under workspace: in " + policyPath,
		})
	}

	// 2. MCP server surface check.
	if len(mcpPaths) == 0 {
		for _, candidate := range []string{".mcp.json", filepath.Join(".cursor", "mcp.json")} {
			if _, err := os.Stat(candidate); err == nil {
				mcpPaths = append(mcpPaths, candidate)
			}
		}
	}

	unwrappedLocal := 0
	wrappedLocal := 0
	hasExternalMCP := false
	for _, p := range mcpPaths {
		mcpFindings, wrapped, unwrapped, ext := inspectMCPConfig(p)
		findings = append(findings, mcpFindings...)
		wrappedLocal += wrapped
		unwrappedLocal += unwrapped
		hasExternalMCP = hasExternalMCP || ext
	}
	if len(mcpPaths) == 0 {
		findings = append(findings, doctorFinding{
			Status: statusOK,
			Check:  "mcp-config",
			Detail: "no local MCP config (.mcp.json or .cursor/mcp.json) present",
		})
	}

	// 3. Host built-in tool surface check (Claude Code PreToolUse + PostToolUse).
	hasCursorMCP := pathExists(filepath.Join(".cursor", "mcp.json"))
	hasClaudeDir := pathExists(".claude")
	hookFindings := inspectClaudeHooks(hasClaudeDir || !hasCursorMCP, unwrappedLocal)
	findings = append(findings, hookFindings...)

	// 4. Lethal-trifecta and provenance rule check.
	hasTargetRule, hasPayloadRule := inspectProvenanceRules(pol)
	trifectaExposed := (hasLocalWorkspace || len(pol.Workspace) == 0) && (hasNetworkWorkspace || hasExternalMCP)
	switch {
	case hasTargetRule && hasPayloadRule:
		findings = append(findings, doctorFinding{
			Status: statusOK,
			Check:  "provenance",
			Detail: "response-grounded target and payload provenance deny rules are active",
		})
	case trifectaExposed:
		missing := missingRuleNames(hasTargetRule, hasPayloadRule)
		findings = append(findings, doctorFinding{
			Status: statusFail,
			Check:  "provenance",
			Detail: fmt.Sprintf("lethal trifecta exposed (local files + external content/sinks) without %s", missing),
			Fix:    "add no-untrusted-targets and no-private-exfiltration deny rules (see chokepoint init)",
		})
	default:
		missing := missingRuleNames(hasTargetRule, hasPayloadRule)
		findings = append(findings, doctorFinding{
			Status: statusWarn,
			Check:  "provenance",
			Detail: fmt.Sprintf("policy omits %s; enable them before adding allowed websites or external MCP servers", missing),
		})
	}

	return renderDoctor(w, findings, strict, jsonOut)
}

func inspectMCPConfig(path string) (findings []doctorFinding, wrapped, unwrapped int, hasExternal bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return []doctorFinding{{
			Status: statusFail,
			Check:  "mcp-config",
			Detail: fmt.Sprintf("cannot read %s (%v)", path, err),
		}}, 0, 0, false
	}
	var doc struct {
		MCPServers map[string]map[string]any `json:"mcpServers"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return []doctorFinding{{
			Status: statusFail,
			Check:  "mcp-config",
			Detail: fmt.Sprintf("invalid JSON in %s (%v)", path, err),
		}}, 0, 0, false
	}

	names := make([]string, 0, len(doc.MCPServers))
	for name := range doc.MCPServers {
		names = append(names, name)
	}
	sort.Strings(names)

	var unwrappedNames []string
	for _, name := range names {
		srv := doc.MCPServers[name]
		cmd, _ := srv["command"].(string)
		urlVal, _ := srv["url"].(string)
		joined := name + " " + cmd + " " + strings.Join(toStrings(srv["args"]), " ")
		if externalServerPattern.MatchString(joined) || urlVal != "" {
			hasExternal = true
		}
		if cmd == "" {
			findings = append(findings, doctorFinding{
				Status: statusWarn,
				Check:  "mcp-remote",
				Detail: fmt.Sprintf("%s (%s): remote server bypasses stdio wrap", name, path),
				Fix:    "install host hooks (`chokepoint hook install`) or restrict network egress",
			})
			continue
		}
		if isChokepoint(cmd) {
			wrapped++
		} else {
			unwrapped++
			unwrappedNames = append(unwrappedNames, name)
		}
	}

	if len(unwrappedNames) > 0 {
		findings = append(findings, doctorFinding{
			Status: statusFail,
			Check:  "mcp-wrap",
			Detail: fmt.Sprintf("%s has %d unwrapped MCP server(s): %s", path, len(unwrappedNames), strings.Join(unwrappedNames, ", ")),
			Fix:    "chokepoint wrap " + path,
		})
	} else if wrapped > 0 {
		findings = append(findings, doctorFinding{
			Status: statusOK,
			Check:  "mcp-wrap",
			Detail: fmt.Sprintf("%s: all %d local MCP server(s) wrapped", path, wrapped),
		})
	}
	return findings, wrapped, unwrapped, hasExternal
}

func inspectClaudeHooks(requireClaudeHook bool, unwrappedLocal int) []doctorFinding {
	var preCmd, postCmd string
	for _, path := range []string{
		filepath.Join(".claude", "settings.local.json"),
		filepath.Join(".claude", "settings.json"),
	} {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var doc map[string]any
		if json.Unmarshal(raw, &doc) != nil {
			continue
		}
		if c := hookCommandIn(preToolUse(doc)); c != "" && preCmd == "" {
			preCmd = c
		}
		if c := hookCommandIn(postToolUse(doc)); c != "" && postCmd == "" {
			postCmd = c
		}
	}

	if preCmd == "" {
		st := statusFail
		detail := "host PreToolUse hook is not installed; built-in tools (Bash, Read, WebFetch) can bypass MCP blocks"
		if !requireClaudeHook {
			st = statusWarn
			detail = "Cursor config detected without Claude Code hooks; disable built-in agent shell/network tools or run inside a sandbox"
		}
		return []doctorFinding{{
			Status: st,
			Check:  "host-hook",
			Detail: detail,
			Fix:    "chokepoint hook install",
		}}
	}
	if postCmd == "" {
		return []doctorFinding{{
			Status: statusFail,
			Check:  "host-hook",
			Detail: "PreToolUse hook is installed without PostToolUse; built-in tool responses are not tracked for provenance",
			Fix:    "chokepoint hook install",
		}}
	}
	if strings.Contains(preCmd, "--skip-mcp") && unwrappedLocal > 0 {
		return []doctorFinding{{
			Status: statusFail,
			Check:  "host-hook",
			Detail: "hook uses --skip-mcp while local MCP servers remain unwrapped",
			Fix:    "chokepoint wrap .mcp.json",
		}}
	}
	return []doctorFinding{{
		Status: statusOK,
		Check:  "host-hook",
		Detail: "Claude Code PreToolUse and PostToolUse hooks installed",
	}}
}

func inspectProvenanceRules(pol *policy.Policy) (hasTargetRule, hasPayloadRule bool) {
	for _, r := range pol.Rules {
		if r.Effect != policy.EffectDeny {
			continue
		}
		if strings.Contains(r.Match, "untrusted_targets") {
			hasTargetRule = true
		}
		if strings.Contains(r.Match, "private_payload_matches") {
			hasPayloadRule = true
		}
	}
	return hasTargetRule, hasPayloadRule
}

func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func missingRuleNames(hasTarget, hasPayload bool) string {
	var parts []string
	if !hasTarget {
		parts = append(parts, "untrusted_targets deny rule")
	}
	if !hasPayload {
		parts = append(parts, "private_payload_matches deny rule")
	}
	return strings.Join(parts, " and ")
}

func renderDoctor(w io.Writer, findings []doctorFinding, strict, jsonOut bool) (int, error) {
	fails, warns := 0, 0
	for _, f := range findings {
		switch f.Status {
		case statusFail:
			fails++
		case statusWarn:
			warns++
		}
	}

	if jsonOut {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(map[string]any{
			"ok":       fails == 0 && (!strict || warns == 0),
			"failures": fails,
			"warnings": warns,
			"findings": findings,
		}); err != nil {
			return 1, err
		}
	} else {
		fmt.Fprintln(w, "chokepoint doctor")
		for _, f := range findings {
			fmt.Fprintf(w, "  [%-4s] %-14s %s\n", f.Status, f.Check, f.Detail)
			if f.Fix != "" && f.Status != statusOK {
				fmt.Fprintf(w, "         %-14s fix: %s\n", "", f.Fix)
			}
		}
		fmt.Fprintf(w, "\nsummary: %d failure(s), %d warning(s)\n", fails, warns)
	}

	if fails > 0 || (strict && warns > 0) {
		return 1, nil
	}
	return 0, nil
}
