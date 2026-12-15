// Command chokepoint is a policy-enforcing proxy for Model Context Protocol
// tool servers.
//
// It runs an MCP server as a child process and sits between it and the agent,
// evaluating every tool call against a policy before forwarding it.
//
//	chokepoint --policy policy.yaml -- npx -y @modelcontextprotocol/server-filesystem /srv
//
// With no --policy it is a transparent proxy, which is the intended way to
// introduce it: put it in the path first, watch what the agent actually does,
// then write rules against observed behaviour.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/BipinRimal314/chokepoint/internal/audit"
	"github.com/BipinRimal314/chokepoint/internal/detect"
	"github.com/BipinRimal314/chokepoint/internal/gateway"
	"github.com/BipinRimal314/chokepoint/internal/policy"
	"github.com/BipinRimal314/chokepoint/internal/provenance"
	"github.com/BipinRimal314/chokepoint/internal/proxy"
	"github.com/BipinRimal314/chokepoint/internal/telemetry"
)

// version is overridden at build time with -ldflags "-X main.version=...".
var version = "dev"

// reportGroupLimit bounds each table in the session report. A sweep is both the
// session most worth reporting on and the one with thousands of groups, and a
// report that scrolls off the buffer is one nobody reads.
const reportGroupLimit = 10

type config struct {
	policyPath    string
	provenanceDir string
	mode          string
	window        time.Duration
	maxCalls      int
	logLevel      string
	metricsAddr   string
	otlpEndpoint  string
	otlpInsecure  bool
	auditLog      string
	report        bool
	showVersion   bool
	upstream      []string
}

func main() {
	if len(os.Args) > 1 {
		if cmd, ok := subcommands[os.Args[1]]; ok {
			if err := cmd(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "chokepoint %s: %v\n", os.Args[1], err)
				os.Exit(1)
			}
			return
		}
	}

	cfg, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "chokepoint: %v\n\n", err)
		usage()
		os.Exit(2)
	}
	if cfg.showVersion {
		fmt.Printf("chokepoint %s\n", version)
		return
	}

	if err := run(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "chokepoint: %v\n", err)
		var code upstreamExit
		if errors.As(err, &code) {
			os.Exit(int(code))
		}
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage:
  chokepoint init [--monitor]          write chokepoint.yaml for this folder
  chokepoint wrap [CONFIG]             route an MCP config's servers through chokepoint
                                       (default .mcp.json; also Claude Desktop, Cursor)
  chokepoint unwrap [CONFIG]           undo wrap
  chokepoint hook install              check every Claude Code tool call, built-in tools
                                       included (.claude/settings.local.json)
  chokepoint hook uninstall            undo hook install
  chokepoint doctor [--strict]         check MCP configs, hooks, and provenance rules
  chokepoint reset [--policy PATH]     clear active session provenance for a policy
  chokepoint report [--since 24h] [--all] [LOGS...]
                                       what the agent did, and every breach
  chokepoint [options] -- <mcp-server-command> [args...]
                                       run one server behind a policy (what wrap sets up)

options:
  --policy PATH     policy file (YAML); omit for a transparent proxy
  --mode MODE       enforce: refuse denied calls (default)
                    monitor: let them through and record each as a violation
                    overrides the policy file's mode
  --window DUR      behavioural window, e.g. 10m (default: whole session)
  --max-calls N     per-session call retention cap (default 10000)
  --metrics-addr A  serve Prometheus metrics on A, e.g. :9090 (default off)
  --otlp-endpoint E export OTLP/gRPC traces to E, e.g. localhost:4317 (default off)
                    TLS unless E is on this machine
  --otlp-insecure   send traces to a remote E without TLS (spans include paths)
  --log-level LEVEL debug, info, warn, error (default info)
  --audit-log PATH  append tool-call decisions to PATH as OTLP/JSON lines
  --provenance-dir PATH
                    directory for cross-process provenance state (default under state dir)
  --report          print a session report to stderr on exit (default off)
  --version         print version and exit

example:
  chokepoint --policy policy.yaml --metrics-addr :9090 \
    -- npx -y @modelcontextprotocol/server-filesystem /srv
`)
}

func parseArgs(args []string) (config, error) {
	cfg := config{logLevel: "info", maxCalls: detect.DefaultMaxCalls}

	i := 0
	for ; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			i++
			break
		}
		// Everything before `--` is a chokepoint flag. Parsed by hand rather
		// than with the flag package because the upstream command routinely
		// carries its own flags, and flag would try to interpret them.
		next := func() (string, error) {
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s requires a value", arg)
			}
			i++
			return args[i], nil
		}

		var err error
		switch arg {
		case "--policy":
			cfg.policyPath, err = next()
		case "--mode":
			cfg.mode, err = next()
			if err == nil {
				err = policy.Mode(cfg.mode).Valid()
			}
		case "--log-level":
			cfg.logLevel, err = next()
		case "--metrics-addr":
			cfg.metricsAddr, err = next()
		case "--otlp-endpoint":
			cfg.otlpEndpoint, err = next()
		case "--otlp-insecure":
			cfg.otlpInsecure = true
		case "--audit-log":
			cfg.auditLog, err = next()
		case "--provenance-dir":
			cfg.provenanceDir, err = next()
		case "--report":
			cfg.report = true
		case "--version", "-v":
			cfg.showVersion = true
		case "--help", "-h":
			usage()
			os.Exit(0)
		case "--window":
			var raw string
			if raw, err = next(); err == nil {
				cfg.window, err = time.ParseDuration(raw)
			}
		case "--max-calls":
			var raw string
			if raw, err = next(); err == nil {
				_, err = fmt.Sscanf(raw, "%d", &cfg.maxCalls)
			}
		default:
			return cfg, fmt.Errorf("unknown option %q", arg)
		}
		if err != nil {
			return cfg, err
		}
	}

	if cfg.mode != "" && cfg.policyPath == "" {
		// Without a policy nothing is evaluated, so a mode would describe
		// protection that is not there.
		return cfg, errors.New("--mode needs --policy")
	}

	cfg.upstream = args[i:]
	if !cfg.showVersion && len(cfg.upstream) == 0 {
		return cfg, errors.New("no upstream command given; pass it after --")
	}
	return cfg, nil
}

func run(cfg config) error {
	logger := newLogger(cfg.logLevel)

	var pol *policy.Policy
	var scope detect.Scope
	var provStore *provenance.Store
	if cfg.policyPath != "" {
		var err error
		pol, err = policy.Load(cfg.policyPath)
		if err != nil {
			// A policy that does not compile is a hard failure. Starting
			// anyway would run an agent with protection its operator believes
			// is in place.
			return fmt.Errorf("load policy: %w", err)
		}
		if cfg.mode != "" {
			pol.Mode = policy.Mode(cfg.mode)
		}
		logger.Info("policy loaded", "mode", string(pol.Mode), "rules", len(pol.Rules))
		// Same reasoning for the working set: a boundary that cannot be parsed
		// would contain nothing, so every scope rule would report clean while
		// enforcing nothing.
		scope, err = detect.NewScope(pol.Workspace)
		if err != nil {
			return fmt.Errorf("load policy: workspace: %w", err)
		}
		if pol.UsesProvenance() {
			provDir := cfg.provenanceDir
			if provDir == "" {
				policyAbs, err := filepath.Abs(cfg.policyPath)
				if err != nil {
					return fmt.Errorf("resolve policy path: %w", err)
				}
				stateDir, err := auditDir()
				if err != nil {
					return fmt.Errorf("provenance state dir: %w", err)
				}
				provDir = provenance.StateDirForPolicy(stateDir, policyAbs)
			}
			provStore, err = provenance.NewStore(provDir, provenance.StoreOptions{
				Workspace: pol.Workspace,
				Stream:    true,
			})
			if err != nil {
				return fmt.Errorf("provenance store: %w", err)
			}
			defer func() {
				if err := provStore.Close(); err != nil {
					logger.Warn("closing provenance store", "error", err)
				}
			}()
		}
		logger.Info("policy loaded",
			"path", cfg.policyPath,
			"rules", len(pol.Rules),
			"default_effect", pol.DefaultEffect,
			"workspace", pol.Workspace)
		if !scope.Declared() {
			logger.Info("no workspace declared; scope rules will not fire")
		}
	} else {
		logger.Warn("no policy configured; running as a transparent proxy")
	}

	// Signals are handled by cancelling the context, which tears the session
	// down in order rather than leaving an orphaned child process.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var observers gateway.Observers

	if cfg.auditLog != "" {
		// Appended to, never truncated: an audit log that a restart erases is
		// not an audit log. Opened before the upstream starts so a path that
		// cannot be written is a refusal to run rather than a session that
		// silently records nothing.
		f, err := os.OpenFile(cfg.auditLog, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("audit log: %w", err)
		}
		defer func() {
			if err := f.Close(); err != nil {
				logger.Warn("closing audit log", "error", err)
			}
		}()
		aw := audit.New(f, audit.Options{
			OnError: func(err error) { logger.Error("audit log write failed", "error", err) },
		})
		observers = append(observers, aw)
		logger.Info("audit log open", "path", cfg.auditLog, "trace_id", aw.TraceID())
	}

	if cfg.metricsAddr != "" || cfg.otlpEndpoint != "" {
		tel, err := telemetry.New(ctx, telemetry.Options{
			ServiceName:  "chokepoint",
			Version:      version,
			MetricsAddr:  cfg.metricsAddr,
			OTLPEndpoint: cfg.otlpEndpoint,
			OTLPInsecure: cfg.otlpInsecure,
			Logger:       logger,
		})
		if err != nil {
			// Refusing to start is deliberate. An operator who asked for
			// metrics and silently got none would believe they have
			// visibility they do not have, which is worse than a clear
			// failure at startup.
			return fmt.Errorf("telemetry: %w", err)
		}
		observers = append(observers, tel)
		defer func() {
			// A fresh context: the run context is already cancelled by the
			// time this runs, and an exporter given a dead context flushes
			// nothing — losing exactly the spans from the shutdown that is
			// most likely being investigated.
			flushCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := tel.Shutdown(flushCtx); err != nil {
				logger.Warn("telemetry shutdown", "error", err)
			}
		}()
	}

	cmd := exec.CommandContext(ctx, cfg.upstream[0], cfg.upstream[1:]...)
	// The child's stderr is passed through untouched: MCP servers log there,
	// and swallowing it would make debugging one impossible from behind the
	// proxy.
	cmd.Stderr = os.Stderr

	serverOut, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("upstream stdout: %w", err)
	}
	serverIn, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("upstream stdin: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start upstream %q: %w", cfg.upstream[0], err)
	}
	logger.Info("upstream started", "command", cfg.upstream[0], "pid", cmd.Process.Pid)

	gw := gateway.New(gateway.Options{
		Policy:  pol,
		Monitor: pol != nil && pol.Mode == policy.ModeMonitor,
		Detector: detect.NewSession(detect.Config{
			Window:   cfg.window,
			MaxCalls: cfg.maxCalls,
		}),
		Scope:      scope,
		Provenance: provStore,
		Logger:     logger,
		// Nil rather than an empty slice when nothing is configured, so the
		// gateway's "no observer" fast path still applies.
		Observer: observerOrNil(observers),
	})

	session := proxy.NewSession(proxy.Streams{
		ClientIn:  os.Stdin,
		ClientOut: os.Stdout,
		ServerIn:  serverIn,
		ServerOut: serverOut,
	}, proxy.Options{
		Interceptor:       gw,
		RejectUnparseable: pol != nil && (pol.Mode == policy.ModeEnforce || pol.HasAlwaysEnforce()),
		OnUnparseable:     unparseableRecorder(pol, gw),
		OnError: func(dir proxy.Direction, err error) {
			logger.Debug("proxy note", "direction", dir.String(), "error", err)
		},
	})

	runErr := session.Run(ctx)

	// Close the child's stdin so a well-behaved server exits on its own before
	// the context kills it.
	_ = serverIn.Close()
	waitErr := cmd.Wait()

	// The report goes out before any error is returned. A session that ended
	// badly is the one whose report is worth reading, and returning first would
	// throw it away exactly then. stderr, like the logs: stdout carries the MCP
	// stream and one stray line there corrupts the session.
	if cfg.report {
		if err := gw.SessionReport().Render(os.Stderr, reportGroupLimit); err != nil {
			logger.Warn("could not write session report", "error", err)
		}
	}

	if runErr != nil {
		return runErr
	}
	// A child killed by our own shutdown is not a failure to report.
	if waitErr != nil && ctx.Err() == nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			if code := exitErr.ExitCode(); code > 0 {
				// Passed on, so whatever supervises chokepoint sees that the
				// server failed rather than a clean exit.
				return upstreamExit(code)
			}
			return nil
		}
		return fmt.Errorf("upstream: %w", waitErr)
	}
	return nil
}

// unparseableRecorder records unparseable client messages when a policy is
// loaded. Without one the proxy is transparent and records nothing.
func unparseableRecorder(pol *policy.Policy, gw *gateway.Gateway) func(bool, error) {
	if pol == nil {
		return nil
	}
	return func(refused bool, err error) { gw.RecordUnparseable(refused, err.Error()) }
}

// upstreamExit is the MCP server's own non-zero exit code.
type upstreamExit int

func (e upstreamExit) Error() string { return fmt.Sprintf("upstream exited with code %d", int(e)) }

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	// Logs go to stderr without exception: stdout carries the MCP protocol
	// stream, and one stray log line there corrupts the session.
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
}

// observerOrNil keeps the gateway's nil-observer fast path reachable.
func observerOrNil(o gateway.Observers) gateway.Observer {
	if len(o) == 0 {
		return nil
	}
	return o
}
