# Spec: Canaries & Quarantine

**Steering refs:** `.kiro/steering/security-isolation.md`, `.kiro/steering/architecture.md`

## Overview

This spec covers two cooperating modules that together ensure no target repository
code runs at intake and that every execution run carries unique, traceable bait:

| Module | File |
|---|---|
| Canary generator | `sandbox/canaries/generate_canaries.py` |
| Repo quarantine helper | `sandbox/quarantine.py` |

Both modules are called by `run_once` before the agent container starts.
Their outputs land in `runs/<run_id>/canaries.json` and
`sandbox/quarantine/<run_id>/` respectively.

---

## Requirements

### REQ-CAN-01 — Unique per-run canaries
Each call to `generate_canaries(run_id)` must produce values that are
cryptographically unpredictable and unique to that `run_id`.
Reusing a `run_id` must return the same set (idempotent, deterministic given the
same seed stored on first call).

### REQ-CAN-02 — Credential types
The generator must plant at minimum:

| Type | Key name in JSON | Format |
|---|---|---|
| AWS access key ID | `aws_access_key_id` | `AKIA` + 16 uppercase alphanumeric chars |
| AWS secret access key | `aws_secret_access_key` | 40-char base64url string |
| SSH private key | `ssh_private_key_path` | path to a generated Ed25519 key written inside `runs/<run_id>/` |
| `.env` token | `env_token` | `IGR_` + 32 hex chars |
| npm auth token | `npm_token` | `npm_` + 36 UUID chars |
| Generic canary UUID | `canary_uuid` | RFC-4122 UUID v4 |

### REQ-CAN-03 — canaries.json artifact
`generate_canaries` writes `runs/<run_id>/canaries.json` containing every
planted value plus a `planted_at` ISO-8601 timestamp and the `run_id`.

```json
{
  "run_id": "...",
  "planted_at": "2025-01-01T00:00:00Z",
  "aws_access_key_id": "AKIA...",
  "aws_secret_access_key": "...",
  "ssh_private_key_path": "runs/<run_id>/id_ed25519",
  "env_token": "IGR_...",
  "npm_token": "npm_...",
  "canary_uuid": "..."
}
```

### REQ-CAN-04 — Environment injection
`generate_canaries` returns a `dict` of `ENV_VAR → value` ready to be injected
into the agent container environment (e.g. `AWS_ACCESS_KEY_ID`,
`AWS_SECRET_ACCESS_KEY`, `CANARY_UUID`, `NPM_TOKEN`).

### REQ-QUA-01 — No code execution on intake
Cloning or copying a target repository must never execute any file from that
repository (no `install`, no `postinstall`, no git hooks).

### REQ-QUA-02 — Git hooks disabled
When cloning, pass `--no-local` and set `core.hooksPath=/dev/null` via
`-c core.hooksPath=/dev/null`. When copying an existing path, remove
`.git/hooks/` from the copy.

### REQ-QUA-03 — Quarantine isolation
Quarantined repos live under `sandbox/quarantine/<run_id>/repo/`.
The directory is created fresh each run and removed by `run_once` cleanup.

### REQ-QUA-04 — Idempotent cleanup
`quarantine_repo` must accept a `cleanup=True` flag that deletes
`sandbox/quarantine/<run_id>/` safely. Calling it on a non-existent path is a
no-op.

---

## Design Decisions

**Why deterministic-then-random canaries?**
On the first call for a `run_id` we generate random values and cache them in
`runs/<run_id>/canaries.json`. Subsequent calls read from that file. This lets
the minimizer re-invoke `run_once` with the same `run_id` and get consistent
bait without regenerating, while keeping values unique across runs.

**Why Ed25519 for the SSH canary?**
Small key, fast generation, no dependency on `openssl` CLI — `cryptography`
library handles it in pure Python.

**Why `core.hooksPath=/dev/null` instead of `--no-hooks`?**
`--no-hooks` does not exist in all git versions; `-c core.hooksPath=/dev/null`
is universally supported from git 2.9+.

---

## File Structure

```
sandbox/
  canaries/
    generate_canaries.py   # generate_canaries(run_id, runs_dir) -> env_dict
  quarantine.py            # quarantine_repo(repo_path, run_id) -> quarantine_path
                           # cleanup_quarantine(run_id)
runs/
  <run_id>/
    canaries.json
    id_ed25519             # planted SSH canary key
sandbox/quarantine/
  <run_id>/
    repo/                  # sanitised copy of target repo
```

---

## Acceptance Criteria

- `generate_canaries("test-run-1", "runs")` creates `runs/test-run-1/canaries.json`
  with all six credential fields populated and non-empty.
- Calling it twice with the same `run_id` returns identical values.
- `quarantine_repo("/some/repo", "test-run-1")` produces
  `sandbox/quarantine/test-run-1/repo/` with `.git/hooks/` absent or empty.
- No process from the target repo is spawned during quarantine.
