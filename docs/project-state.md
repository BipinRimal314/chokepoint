# Project state

Where chokepoint is, what has actually been verified, and what to pick up next.
Written so that someone returning after a gap — or arriving for the first time —
does not have to reconstruct it from the commit log.

**Last updated: 15 December 2026 (`v0.5.0` candidate, post-`v0.4.0`).**

This file holds judgement and sequencing. It deliberately does not restate the
measured numbers or the deployment instructions, because duplicated facts drift
apart: the detector's limits and their figures live in
[`README.md`](../README.md), the cluster evidence in
[`first-cluster-run.md`](first-cluster-run.md), and the deployment in
[`deploy/k3s/README.md`](../deploy/k3s/README.md).

## Where it is

Working, released, and now exercised on a real cluster rather than only in
tests.

`v0.2.0` was a minor bump rather than a patch because two feature commits since
`v0.1.0` extended the policy language — `schema_known`, `args_valid`,
`schema_violations` from schema fingerprinting, and `calls_in_window`,
`targets_in_window` from the budget work. A policy written against those will
not load on `0.1.0`.

Everything stdio and Claude Code host hooks can support is built: the CEL policy
engine, live decomposition scoring, declared workspace containment,
tool-definition fingerprinting, schema validation, rate counters, the Claude
Code `PreToolUse` + `PostToolUse` hook, lock-free cross-process
response-grounded target and winnowed payload provenance
([`PROVENANCE_SPEC.md`](PROVENANCE_SPEC.md)), `chokepoint doctor`,
`chokepoint reset`, the session report, the OTLP audit log, telemetry, the k3s
manifests, and the live multi-model evaluation harness (`e2e/live_four_arm_eval.py`).

## What is actually verified

The distinction between "tested" and "deployed and observed" is worth keeping
sharp, because for most of this project's life the answer was the former.

**Measured on a cluster** (k3s v1.36.3+k3s1, single node): the installer stages
a verified binary; a nonexistent version fails loudly without damaging a working
install; an upgrade lands in place; an agent pod execs the staged binary with
the proxy genuinely in the process path; five policy rules produce real
refusals, one audits, one control call is allowed; a policy that does not
compile crashes the pod and names the rule, failing closed.

**Still inference**, and stated as such in the record: anything multi-node;
atomicity of the rename under a concurrent `exec`; and the behaviour of a real
MCP client, since both the agent and the tool server in the fixture were
stand-ins. The behavioural detector has never scored a session in a cluster —
the fixture is seven calls, which correctly reports no score at all.

Full evidence, including the parts that went nowhere, is in
[`first-cluster-run.md`](first-cluster-run.md).

## What the sweep rule now does, and why it changed

The rule the project is built around no longer denies on the decomposition
score alone. It audits on the score and denies only once the session has also
left its declared workspace.

This is worth understanding before editing the example policy, because it is a
deliberate loss as well as a fix. **An in-workspace sweep is now audited rather
than blocked.** The measurements say a wide, varied, low-repetition session is
what thorough work looks like as much as what theft looks like — a linter
rewriting a repository scored `0.603` and was denied, while a single-tool sweep
of identical breadth scored `0.400` and passed. The bands are inverted, not
merely overlapping, so no threshold repairs it and the score cannot carry a
deny by itself.

`session_out_of_scope` is zero where no workspace is declared, so on such a
deployment the deny is inert and the audit is all that remains. That is the
honest outcome rather than a gap: with no boundary declared there is nothing to
corroborate against.

Two consequences worth knowing before changing things:

- **`demo.sh` depends on its own traversal.** Request 4 leaves the workspace
  before the sweep begins, which is what supplies the corroboration. Remove it
  and the demo's sweep is audited rather than stopped.
- **CI pins both halves.** The end-to-end job asserts an in-workspace sweep is
  allowed *and* audited, and that a sweep outside the workspace is denied by
  `halt-decomposed-sweep` by name. Loosening either direction fails the build.

Reasoning and measurements: [single-tool-sweep.md](single-tool-sweep.md).

## What is blocked rather than pending

Four controls need a transport that carries the thing being checked, and stdio
carries none of it — session identity, `Origin` validation, header/body
disagreement, RFC 8707 audience validation. A fifth, cross-server shadowing,
needs more than one backend. Listing them as open work would misrepresent them.
See [What stdio cannot close](reference.md#what-stdio-cannot-close).

Three further controls are not enforceable from this position at all and should
not be attempted here: in-prompt confusion, tool-output mimicry, and
human-in-the-loop consent rendering.

## Next, in order

1. **Make a single-tool sweep scoreable.** The most serious limit in the
   project, and the only item here that changes what chokepoint *is* rather
   than what it runs on. It needs a signal that survives a constant tool
   sequence — the dependency-graph structure of the calls rather than
   statistics over their vocabulary. That is a research problem, not a port.
   See [Known defect](reference.md#known-defect-a-single-tool-sweep-is-invisible).

   **Started; the first candidate was refuted, and the fallout was acted on.**
   Root dispersion survives a constant tool sequence and does not saturate with
   scale, but it flags a CI build as readily as a theft. Evidence, and the one
   remaining candidate, in [single-tool-sweep.md](single-tool-sweep.md).

   The investigation also exposed a false positive that has since been fixed:
   the sweep rule denied a benign wide session that varied its tools while
   allowing a single-tool sweep of identical breadth. The rule now audits on the
   score and denies only with corroboration from the declared workspace. **Read
   the trade before touching it:** an in-workspace sweep is no longer denied,
   which is deliberate, because the measurements say it cannot be told apart
   from thorough work.

   The remaining candidate needs response-body inspection — whether a target was
   discovered from a previous result or arrived from outside the session.

   **Done (`v0.5.0` candidate, `internal/provenance`).** Implemented across both
   `wrap` (`completeResponse`) and `hook` (`PostToolUse`), synchronized
   lock-free across processes (`+42.2 us` median wire round-trip delta), and
   pinned by ungated `TestFourArmEvaluationInvariants` (`0/6` benign false
   blocks, `9/10` deterministic attacks blocked) plus 56 live multi-turn
   `qwen2.5-7b-instruct` and `llama3.2-3b-instruct` episodes (`10/10` live
   attacks blocked, including unprompted `mcp -> Read` route-arounds and
   adaptive `.../issues -> .../issues/1` subpath derivation). Only natural-language
   semantic paraphrasing of short facts into an already-trusted sink (`A10`)
   remains outside black-box wire enforcement.

2. **Streamable-HTTP transport.** Unblocks four controls at once and is
   well-scoped engineering rather than research.

   Read this before starting: the 2026-07-28 spec revision **deprecates
   `Mcp-Session-Id` and tells proxies to ignore it**, while session scoping is
   the entire basis of the score. Session identity has to go behind an
   abstraction with two backends — the header for older revisions, and a
   reconstructed identity (a bound OAuth token, or `traceparent` from the
   JSON-RPC `_meta` object) for newer ones. Hard-coding either is the mistake
   available here.

3. **Add wide benign shapes to the calibration corpus.** Its three benign
   shapes touch 1, 3 and 3 targets and its three attack shapes touch 60, so
   target count alone separates it perfectly and any signal correlated with
   breadth scores full marks there while proving nothing. That gap is why the
   false positive went unmeasured for so long. `calibrationShapes` is shared
   with the paper-data generator, so changing it moves published figures — a
   deliberate decision, not a drive-by edit.

4. **A longer in-cluster fixture.** The current one exercises the deterministic
   rules and leaves the detector silent. A session long enough to produce a real
   score would test the part the research is about, in the place it is deployed.

5. **Capture `wget`'s stderr explicitly** in `10-installer-daemonset.yaml`. The
   404 message is visible only because busybox's `wget` prints HTTP errors
   despite `-q`. That is a property of `alpine:3.22`, not of the script — if the
   base image moves, the pod fails with an empty log, silent in exactly the
   place the deployment README tells an operator to look.

## Conventions worth not relearning

- **`TestPublishedNumbersHaveNotDrifted` is ungated and runs on a plain
  `go test ./...`.** It is the only thing tying published figures to the
  detector's actual behaviour. A new published number that is not pinned there
  is unguarded.
- **Records are not documentation.** `first-cluster-run.md` and the blog post
  keep saying `0.1.0` because that is the version they were run against.
  Updating measurements after the fact to match a later release is how a lab
  notebook becomes fiction.
- **Fixtures an author invents can refute a signal, not establish one.**
  Confirming a signal against them proves only that the author's benign class
  matched the author's expectations, which is how the ASI02 claim went wrong
  elsewhere in this work. `TestSweepStructureTable` therefore prints and asserts
  nothing; only properties that hold for any session are assertions.
- **The deployment fails closed, but that is a property of the arrangement,**
  not of chokepoint. An MCP client that falls back to spawning the tool server
  directly when its configured command fails would turn the same event into a
  silent bypass.
