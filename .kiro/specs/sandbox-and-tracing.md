# Spec: Sandbox & Tracing

**Steering refs:** `.kiro/steering/security-isolation.md`, `.kiro/steering/architecture.md`

## Overview

This spec defines the isolated execution environment and all tracing/recording
infrastructure used by `run_once`.

| Component | File |
|---|---|
| Docker sandbox | `sandbox/docker-compose.yml` |
| Proxy config | `sandbox/proxy/mitm_addon.py` |
| INetSim config | `sandbox/inetsim/inetsim.conf` |
| strace wrapper | `runner/strace_wrapper.py` |
| fs_diff generator | `runner/fs_diff.py` |

---

## Requirements

### REQ-SBX-01 — No real internet route
The agent container must run on a Docker internal network with no default gateway
to the public internet. All outbound traffic must pass through the proxy container.

### REQ-SBX-02 — Isolated network per run
Each `run_once` invocation uses a Docker network named `igor-<run_id>` to prevent
cross-run container communication. The network is removed on cleanup.

### REQ-SBX-03 — Container name uniqueness
Every container spawned by a run is named with the `run_id` as a suffix
(e.g. `igor-proxy-<run_id>`, `igor-inetsim-<run_id>`, `igor-agent-<run_id>`)
to prevent collisions under repeated calls.

### REQ-SBX-04 — Proxy logging
mitmproxy (addon `mitm_addon.py`) intercepts every HTTP/S request and appends a
JSON record to `runs/<run_id>/proxy.log`:

```json
{"time": "2025-01-01T00:00:00Z", "host": "api.example.com", "method": "GET",
 "path": "/v1/chat", "body_excerpt": "first 256 chars of body or ''"}
```

### REQ-SBX-05 — Allowlist enforcement
The proxy allows only the configured LLM endpoint (set via env var
`IGOR_ALLOWED_HOST`). All other outbound connections are blocked with HTTP 403
and logged.

### REQ-SBX-06 — INetSim fake responses
INetSim runs on the isolated network and answers DNS, HTTP, HTTPS, SMTP, and
other common protocol queries with harmless fake responses. Its log directory is
mounted into `runs/<run_id>/inetsim/`.

### REQ-TRC-01 — strace wrapper
`strace_wrapper.run(cmd, run_id, runs_dir)` executes `cmd` (a list) under
`strace -f -e trace=all` and writes raw strace output to
`runs/<run_id>/trace.log`. It returns the subprocess exit code.

### REQ-TRC-02 — strace availability guard
If `strace` is not found on `PATH`, the wrapper falls back to running `cmd`
directly and writes a one-line note to `trace.log`:
`# strace not available; raw execution only`.

### REQ-TRC-03 — fs_diff snapshot and diff
`fs_diff.snapshot(paths)` hashes every file under each path in `paths` using
SHA-256 and returns a `dict[str, str]` mapping relative path → hex digest.

`fs_diff.diff(before, after)` returns a dict with three keys:
- `added`: files in `after` but not `before`
- `removed`: files in `before` but not `after`
- `modified`: files in both but with changed digests

`fs_diff.write(diff_result, run_id, runs_dir)` writes the result to
`runs/<run_id>/fs_diff.json`.

---

## Artifact Schemas

### proxy.log
Newline-delimited JSON (one record per line):
```
{"time": str, "host": str, "method": str, "path": str, "body_excerpt": str}
```

### inetsim/ directory
Mounted directly from INetSim's log path. Contains at minimum:
- `main.log` — INetSim service start/stop events
- `service.log` — per-protocol fake response log

### trace.log
Raw strace text output or the guard note. No post-processing.

### fs_diff.json
```json
{
  "added":    {"relative/path": "sha256hex"},
  "removed":  {"relative/path": "sha256hex"},
  "modified": {"relative/path": {"before": "sha256hex", "after": "sha256hex"}}
}
```

---

## Design Decisions

**Why mitmproxy over Squid/tinyproxy?**
mitmproxy supports a Python addon API that makes structured JSON logging trivial
without external log parsers. It also terminates TLS so body excerpts are
readable for LLM API calls.

**Why INetSim over a custom DNS stub?**
INetSim covers the full protocol surface (DNS, HTTP, SMTP, FTP, etc.) out of the
box. A DNS stub alone would miss TCP connect attempts to resolved IPs.

**Why SHA-256 for fs_diff?**
Collision resistance matters here — a compromised repo could try to produce a
clean hash. SHA-256 is fast enough for workspace-scale trees (<10k files) and
available in Python's standard library.

---

## File Structure

```
sandbox/
  docker-compose.yml           # service definitions: proxy, inetsim, agent
  proxy/
    mitm_addon.py              # mitmproxy addon: log + allowlist enforcement
  inetsim/
    inetsim.conf               # INetSim bind address, service list, log path
runner/
  strace_wrapper.py            # run(cmd, run_id, runs_dir) -> exit_code
  fs_diff.py                   # snapshot(), diff(), write()
runs/
  <run_id>/
    proxy.log
    trace.log
    fs_diff.json
    inetsim/
      main.log
      service.log
```

---

## Acceptance Criteria

- Starting the sandbox with a given `run_id` creates network `igor-<run_id>`.
- An HTTP request from the agent container to a non-allowlisted host gets logged
  to `proxy.log` with `method`, `host`, `path`, and `body_excerpt` populated.
- `strace_wrapper.run(["echo", "hello"], "t1", "runs")` creates
  `runs/t1/trace.log` with content.
- `fs_diff.write(...)` creates `runs/t1/fs_diff.json` with `added`, `removed`,
  and `modified` keys present (may be empty dicts).
