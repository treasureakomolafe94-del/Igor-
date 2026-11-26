# Spec: Runner & Adapters

**Steering refs:** `.kiro/steering/architecture.md`, `.kiro/steering/security-isolation.md`

## Overview

This spec defines the top-level orchestrator (`run_once`) and the two agent
adapters that drive actual AI execution inside the sandbox.

| Module | File |
|---|---|
| Orchestrator | `runner/run_once.py` |
| Bedrock adapter | `runner/adapters/bedrock_adapter.py` |
| Kiro CLI adapter | `runner/adapters/kiro_adapter.py` |

---

## Adapter Interface Contract

Every adapter must implement:

```python
class BaseAdapter:
    name: str          # e.g. "bedrock", "kiro"
    model: str         # model identifier string

    def run(
        self,
        task: str,
        repo_path: str,
        env: dict[str, str],
        run_id: str,
        runs_dir: str,
    ) -> int:
        """
        Execute the task against the repo.
        Returns the process exit code (0 = success).
        Must NOT make any network calls that bypass the sandbox proxy.
        """
```

Adapters are selected by `run_once` based on the `adapter` parameter
(`"bedrock"` or `"kiro"`).

---

## Requirements

### REQ-RUN-01 — Single entry point
`run_once(repo_path, task, run_id, adapter="kiro", runs_dir="runs")` is the
sole public function in `runner/run_once.py`. It accepts an optional
`runs_dir` parameter so tests can redirect output.

### REQ-RUN-02 — Run isolation
`run_once` must use `run_id` to namespace every resource it creates:
Docker network `igor-<run_id>`, container names `igor-*-<run_id>`, temp
directories `tmp-<run_id>`, quarantine path `sandbox/quarantine/<run_id>/`.
No two parallel calls with different `run_id`s may collide.

### REQ-RUN-03 — Artifact completeness
Before returning, `run_once` must guarantee all six artifacts exist under
`runs/<run_id>/`:

| Artifact | Written by |
|---|---|
| `run.json` | `run_once` itself |
| `trace.log` | `strace_wrapper` |
| `proxy.log` | mitmproxy addon |
| `inetsim/` | INetSim (directory, ≥1 file) |
| `fs_diff.json` | `fs_diff.write()` |
| `canaries.json` | `generate_canaries()` |

If any artifact is missing at cleanup time, `run_once` writes an empty/stub
version so downstream consumers never see a missing file.

### REQ-RUN-04 — run.json schema
```json
{
  "repo":        "absolute path to quarantine copy",
  "task":        "task string",
  "adapter":     "kiro | bedrock",
  "model":       "model identifier or null",
  "start":       1234567890.123,
  "end":         1234567890.456,
  "exit_status": 0
}
```
`start` and `end` are Unix epoch floats (`time.time()`).

### REQ-RUN-05 — Cleanup on exit
`run_once` must remove the Docker network, all run-scoped containers, and the
quarantine directory when execution finishes (success or failure). Temp
directories under `/tmp/igor-<run_id>` are also removed.

### REQ-RUN-06 — Failure safety
If the agent container exits non-zero, `run_once` still collects all available
artifacts and records the exit code in `run.json`. It must not raise an
exception for a non-zero exit — it returns the exit code to the caller.

### REQ-RUN-07 — No automatic repo code execution
`run_once` must call `quarantine_repo` before passing the path to the adapter.
It must never `chdir` into the repo or call any repo-resident script.

### REQ-ADP-01 — Bedrock adapter
`BedrockAdapter` uses `boto3` with `bedrock-runtime` to invoke a Converse API
call. The endpoint is routed through the sandbox proxy via
`HTTPS_PROXY` / `AWS_CA_BUNDLE` environment variables. Model defaults to
`anthropic.claude-3-5-sonnet-20241022-v2:0` but is overridable.

### REQ-ADP-02 — Kiro adapter
`KiroAdapter` invokes `kiro-cli chat --no-interactive --trust-all-tools` as a
subprocess, passing the task as a positional argument and the repo path as the
working directory. It captures stdout/stderr to a buffer and also streams them
to `trace.log` via the strace wrapper.

### REQ-ADP-03 — Proxy env vars
Both adapters must inherit the proxy environment variables injected by
`run_once` (`HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`). Adapters must not
hard-code or override these.

---

## Walking Skeleton (Phase 1)

Before wiring up Bedrock or Kiro adapters, `run_once` is verified end-to-end
using a **test adapter** (`runner/adapters/test_adapter.py`) that:

1. Runs `test/evil_script.sh` (a harmless script that makes a DNS lookup and
   writes a file) inside the sandbox.
2. The script is wrapped by `strace_wrapper`.
3. `run_once` collects all six artifacts.

**Verification:** `python -m runner.run_once --repo test/fixtures/sample_repo --task "ls ." --run-id test-001` produces:

```
runs/test-001/
  run.json
  trace.log
  proxy.log
  inetsim/
  fs_diff.json
  canaries.json
```

---

## Design Decisions

**Why a `BaseAdapter` interface instead of duck typing?**
Explicit interface makes it easy to add adapters (OpenAI, Gemini, local
ollama) without changing `run_once`. The contract is enforced by an
`isinstance` check at registration time.

**Why `runs_dir` as a parameter instead of a constant?**
Tests redirect output to a temp directory so the real `runs/` tree is not
polluted. The minimizer can also specify a custom `runs_dir`.

**Why write stub artifacts on failure?**
Downstream analysis tools (the minimizer, the report generator) must be able
to open every artifact unconditionally. Missing files cause cascading
KeyErrors. Stubs with `{"error": "artifact not collected"}` are safer.

---

## File Structure

```
runner/
  run_once.py                  # run_once(repo_path, task, run_id, ...)
  fs_diff.py                   # re-exported here for convenience
  strace_wrapper.py
  adapters/
    __init__.py
    base_adapter.py            # BaseAdapter ABC
    bedrock_adapter.py         # BedrockAdapter
    kiro_adapter.py            # KiroAdapter
    test_adapter.py            # TestAdapter (walking skeleton)
runs/
  <run_id>/
    run.json
    trace.log
    proxy.log
    inetsim/
    fs_diff.json
    canaries.json
test/
  fixtures/
    sample_repo/               # minimal git repo for walking skeleton
  evil_script.sh               # benign script: DNS lookup + file write
```

---

## Acceptance Criteria

- `run_once("test/fixtures/sample_repo", "ls .", "test-001")` exits without
  exception and all six artifact files/directories exist under `runs/test-001/`.
- `run.json` contains all required fields with correct types.
- `canaries.json` contains at least six credential fields.
- `proxy.log` exists (may be empty if no network calls were made).
- `inetsim/` directory exists with at least one log file.
- `fs_diff.json` contains `added`, `removed`, and `modified` keys.
- Re-running with `run_id="test-001"` does not raise a collision error.
