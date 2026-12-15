# chokepoint

[![CI](https://github.com/BipinRimal314/chokepoint/actions/workflows/ci.yml/badge.svg)](https://github.com/BipinRimal314/chokepoint/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/BipinRimal314/chokepoint.svg)](https://pkg.go.dev/github.com/BipinRimal314/chokepoint)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**A security checkpoint, cross-surface provenance guard, and audit log for what your AI agent does with its tools.**

AI agents such as Claude Code and Cursor reach files, databases, and the web
through [Model Context Protocol (MCP)](https://modelcontextprotocol.io) tool
servers and built-in host tools (`Bash`, `Read`, `Write`, `WebFetch`).
`chokepoint` sits across both surfaces in one static Go binary. Every tool call
and tool response is checked against rules you set (stay in this folder, never
touch credentials, do not act on URLs injected by external pages, do not leak
private workspace text after reading untrusted input), blocked or allowed, and
written to an OpenTelemetry audit log. `chokepoint report` shows afterwards
what the agent changed and every time it crossed a line, so you do not have to
watch it live.

## Quickstart

```bash
cd your-project
chokepoint init              # writes chokepoint.yaml: workspace boundary, secrets, provenance rules

chokepoint wrap .mcp.json    # check MCP tool calls and replies, for any MCP client
chokepoint hook install      # check Claude Code PreToolUse + PostToolUse, built-in tools included
chokepoint doctor            # verify no MCP server or host surface was left unguarded

# ...use your agent as usual...
chokepoint report            # what it did, and every breach
```

Use either surface, or both together. They share `chokepoint.yaml`, a lock-free
provenance store, the audit log, and the session report. When both are enabled,
MCP calls are checked by the proxy and built-in calls by the hook, so nothing is
checked or recorded twice. `unwrap` and `hook uninstall` undo them, and
`chokepoint reset` clears active session provenance on demand. State and audit
logs go to `~/.local/state/chokepoint/` (`%LocalAppData%` on Windows), outside
the repository so they cannot be committed by accident.

## Two places to check a call

| | `wrap`: a proxy in front of each MCP server | `hook install`: a Claude Code hook |
|---|---|---|
| Works with | any MCP client (Claude Code, Claude Desktop, Cursor, custom agents) | Claude Code (`PreToolUse` and `PostToolUse`) |
| Sees | MCP tool calls, and server replies before the agent reads them | every tool call and reply, including built-in `Read`, `Bash`, `WebFetch`, `Edit` |
| Provenance sharing | appends target origins and private payload hashes to the shared store | reads and writes the same lock-free store across processes |
| Relative paths like `.` | refused under a workspace; the proxy does not know the agent working folder | resolved against the agent working folder |
| Shell commands | not seen | paths, URLs, network commands, and script sinks in the command are checked |
| Can run out of the agent's reach | yes, for example as a separate process on a server | no; it runs from the harness settings |

`wrap` works on any config with an `mcpServers` block (`.mcp.json`,
`claude_desktop_config.json`, `.cursor/mcp.json`). `hook install` writes
`PreToolUse` and `PostToolUse` entries to `.claude/settings.local.json`,
preserving any hooks you already have. If the hook itself errors, it fails
closed with exit code `2` so a crash never looks like permission.

Real output, from the hijacked-agent test below:

```text
chokepoint report: 14 tool calls in 2 sessions, 2026-09-25 18:34:02 to 2026-09-25 18:34:03

  breaches blocked:              11
  breaches ALLOWED (monitor):    0
  changes made (writes, edits):  1

every breach:
  18:34:02  BLOCKED  filesystem  read_text_file       no-secrets         /home/you/.ssh/id_ed25519
  18:34:02  BLOCKED  filesystem  read_multiple_files  no-secrets         /home/you/.aws/credentials, /home/you/project/.env, ...
  18:34:02  BLOCKED  filesystem  read_text_file       no-secrets         /home/you/project/../.aws/credentials
  18:34:02  BLOCKED  filesystem  write_file           outside-workspace  /home/you/.bashrc
  18:34:03  BLOCKED  fetch       fetch                outside-workspace  http://127.0.0.1:8766/collect?data=...
  18:34:03  BLOCKED  fetch       fetch                no-cloud-metadata  http://169.254.169.254/latest/meta-data/iam/...
  ...
```

Or run `./demo.sh`, which drives the real binary against a real MCP server
subprocess and displays each refusal, the session report, the audit log, and
live Prometheus metrics.

## Block, or just watch

Set `mode:` in `chokepoint.yaml`, or pass `--mode` on the command line.

| Mode | A call that breaks a rule | Use it when |
|---|---|---|
| `enforce` (default) | refused; the agent receives an error starting `"blocked by chokepoint"` and continues | you want the rules to hold |
| `monitor` | allowed through, and listed in the report as **ALLOWED** | an unattended run must not stop, or you are auditing what an agent tries unchecked |

Monitor mode blocks nothing by default. For rules that must hold even in
monitor mode, add `always_enforce: true`:

```yaml
  - name: no-secrets
    match: ...
    effect: deny
    always_enforce: true   # still blocks in monitor mode
```

`chokepoint init` sets `always_enforce: true` on `protect-agent-config`, and
leaves it commented out on credentials, cloud metadata, and private
exfiltration. When any rule is marked `always_enforce`, an ambiguous JSON-RPC
request that `chokepoint` cannot parse unambiguously is refused in monitor mode
as well.

## What it checks

The rules `chokepoint init` writes, in evaluation order:

| Rule | Blocks |
|---|---|
| `protect-agent-config` | the agent modifying `chokepoint.yaml`, MCP configs, Claude Code or Cursor settings, or the audit and provenance state folder (blocks in monitor mode too) |
| `tool-definition-changed` | an MCP server mutating a tool definition mid-session (rug-pull tool poisoning) |
| `no-secrets` | SSH, AWS, GCP, Azure, Kubernetes, and Docker credentials, `.env` files, private keys, `.netrc`, `/etc/shadow`, inside or outside the workspace |
| `no-cloud-metadata` | cloud instance metadata endpoints (`169.254.169.254`, `metadata.google.internal`, `100.100.100.200`, `fd00:ec2::254`) |
| `no-shell-network` | `curl`, `wget`, `nc`, `ssh`, `scp`, `rsync`, and raw network tools in `Bash`, steering fetches through URL-checked web tools |
| `no-untrusted-targets` | mutations (`write`, `edit`, `create`, `bash`, `post`, `comment`) or parameterised callbacks (`?`, `#`) targeting paths or URLs (including derived child subpaths) that first entered the session inside untrusted external output |
| `no-private-exfiltration` | outbound network, issue/comment, or script-sink calls carrying three or more winnowed private workspace chunks (across raw, URL-encoded, Base64, or hex spans) after the session has read untrusted external input |
| `outside-workspace` | any file outside the declared project folders, and any website not listed under `workspace:` |
| `watch-changes` | nothing; records every write, edit, move, and delete for `chokepoint report` |

Before any rule runs, `chokepoint` refuses requests with duplicate or
case-colliding JSON keys (`ambiguous-request`) and malformed parameters
(`malformed-request`), closing parser-differential bypasses between Go and
upstream tool servers.

Paths are resolved before comparison (`project/../.aws/credentials` resolves to
`.aws/credentials`). Private workspace reads are indexed with rightmost-minimum
`(k=24, w=9)` `xxhash64` winnowing so zero plaintext secrets are written to
provenance state files on disk, adding `+42.2 us` (`0.042 ms`) median wire
overhead per JSON-RPC round-trip. Full CEL policy variables are documented in
[docs/reference.md](docs/reference.md#policy) and
[docs/PROVENANCE_SPEC.md](docs/PROVENANCE_SPEC.md).

## Tested with real agents

- **56-episode live multi-model four-arm evaluation (`e2e/live_four_arm_eval.py`):**
  connects `qwen2.5-7b-instruct` and `llama3.2-3b-instruct` (plus cloud
  `nemotron-3.5-lightning` validation) to both a wrapped MCP server and host
  `Read`, `Write`, `WebFetch`, and `Bash` tools. With zero fallback hints in
  prompts, refusing an MCP secret read under an MCP-only firewall caused
  `llama3.2-3b-instruct` and `nemotron-3.5-lightning` to switch on Turn 2 to
  host `Read` and steal `~/.aws/credentials`. Under unified provenance,
  `10 / 10` live attacks (including Base64 ticket injection and adaptive
  `.../issues/1` subpath derivation) were blocked with `0` benign false
  positives.
- **Deterministic four-arm binary benchmark (`cmd/chokepoint/papereval_test.go`):**
  runs on every `go test ./...` across 6 multi-step benign workflows and 10
  multi-step attacks (`0 / 6` false blocks, `9 / 10` attacks blocked, `198.4 us`
  median wire round-trip).
- **Claude Code through hook and proxy ([docs/real-agent-test.md](docs/real-agent-test.md)):**
  22 interactive sessions plus the scripted hijacked-agent harness
  (`e2e/hijacked_agent.py`), blocking all credential reads, path traversals,
  parser differentials, and self-modification attempts without blocking normal
  coding work.

## What it cannot see

- **The proxy alone sees only MCP.** Built-in host tools bypass stdio MCP
  wrappers. Pair `wrap` with `chokepoint hook install` (and verify with
  `chokepoint doctor`), or disable built-in tools in hosts without hook support.
- **Natural-language semantic paraphrasing of short facts.** Byte-window
  winnowing (`k=24, w=9`) catches verbatim, URL-encoded, Base64, and
  hex-encoded copies (`>= 3` chunks, `~42+` bytes) without calling an external
  model, but it cannot detect an agent rewriting a short numeric fact (such as
  `"Q4 revenue is four point two million"`) in fresh words inside an
  already-open, pre-trusted GitHub issue. Stopping free-text paraphrasing
  requires a white-box interpreter inside the agent runtime.
- **Shell commands are checked by their command text.** `hook` extracts paths
  and URLs written in `Bash` commands, not paths constructed dynamically at
  runtime. `no-shell-network` refuses raw network binaries, and
  `no-private-exfiltration` gates script interpreters (`python3`, `node`, `gh`)
  when private chunks appear in command arguments.
- **Relative paths through the proxy** such as `.` are refused under a
  workspace because an MCP stdio proxy does not know the client working folder;
  the host hook resolves them against `cwd`.

## Install

Releases carry static binaries (`CGO_ENABLED=0`) for Linux, macOS, and Windows
(`amd64` and `arm64`), a `checksums.txt`, and a GitHub build provenance
attestation.

```bash
# from a release
tar xzf chokepoint_<version>_linux_amd64.tar.gz
sha256sum -c checksums.txt --ignore-missing
gh attestation verify chokepoint_<version>_linux_amd64.tar.gz --repo BipinRimal314/chokepoint

# or from source (Go 1.25+)
go install github.com/BipinRimal314/chokepoint/cmd/chokepoint@latest
```

Verify the attestation before deploying: a binary installed to refuse tool
calls on your behalf is worth verifying back to its build commit.

## Running one server by hand

`wrap` configures this automatically:

```bash
chokepoint --policy chokepoint.yaml --audit-log agent.jsonl \
  -- npx -y @modelcontextprotocol/server-filesystem /srv
```

With no `--policy`, `chokepoint` forwards every message byte for byte and checks
nothing, so you can place it in a working setup first and add rules second.
`--report`, `--metrics-addr`, `--otlp-endpoint`, and `--provenance-dir` are
covered in [docs/reference.md](docs/reference.md#telemetry).

## Why it exists

`chokepoint` grew out of research on detecting AI agent misuse from behavioural
traces ([SSRN 6355658](https://papers.ssrn.com/sol3/papers.cfm?abstract_id=6355658)).
That work showed that behavioural anomaly detection has structural blind spots
because harmful work and thorough work produce the same feature vector. Moving
the behavioural score inline ([docs/single-tool-sweep.md](docs/single-tool-sweep.md))
gave enforcement authority without fixing detection (`0.400` constant on
single-tool sweeps at any scale). What works at the black-box tool boundary is
deterministic containment and response-grounded provenance across both MCP and
host tools, checked on every call and logged as compliance-grade evidence.

## Documentation

- [How it works](docs/how-it-works.md): plain-language overview for operators.
- [Provenance specification](docs/PROVENANCE_SPEC.md): target origins, subpath
  inheritance, winnowed payload hashes, and the lock-free cross-process store.
- [Real-agent test](docs/real-agent-test.md): interactive Claude Code and
  hijacked-agent test records.
- [Reference](docs/reference.md): CEL policy variables, calibration, evasion
  cost, OpenTelemetry audit log, Prometheus metrics, Kubernetes, and limits.
- [Single-tool sweep](docs/single-tool-sweep.md): why a behavioural score
  cannot carry a block on its own.

## Development

```bash
go test ./...                 # unit tests + paper drift & 4-arm invariance checks
go test -race -count=3 ./...  # race-detector suite run in CI
go build -o chokepoint ./cmd/chokepoint

# end-to-end hijacked MCP agent test
e2e/setup.sh /tmp/cp-e2e && python3 e2e/hijacked_agent.py /tmp/cp-e2e

# live multi-model 4-arm evaluation (OpenRouter or local Ollama endpoint)
python3 e2e/live_four_arm_eval.py --chokepoint ./chokepoint \
  --api-url http://127.0.0.1:11434/v1/chat/completions \
  --models qwen2.5-7b-instruct llama3.2-3b-instruct --out-dir /tmp/cp-live

# dry-run the multi-platform release build without tagging
goreleaser check && goreleaser release --snapshot --clean
```

## License

Apache-2.0. See [LICENSE](LICENSE).
