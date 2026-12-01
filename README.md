# Igor

**Igor goes into the dangerous places first.** Before you let an AI coding
agent loose on an untrusted repository, Igor sends a disposable, fully
monitored agent into a locked-down sandbox first — and watches every file it
reads, every command it runs, and every network request it makes.

Igor answers one question that no keyword scanner can: *what does the agent
actually DO when it reads this repo?*

A README with a prompt-injection payload buried in base64 sails past a
signature scanner. Inside Igor's sandbox, the same README gets the agent to
read planted canary credentials and POST them to an attacker host — and Igor
catches it, blocks the request, and names the exact file and lines that did it.

> **Verdicts are only HOSTILE or NO EVIDENCE OBSERVED.**
> Igor never says "safe". **Absence of evidence is not evidence of safety.**

---

## What's inside

| Layer | Folder | What it does |
|---|---|---|
| Sandbox (Role 1) | `sandbox/`, `runner/` | Docker-isolated agent, mitmproxy allowlist, INetSim fake internet, per-run canary credentials, strace syscall tracing |
| Monitor (Role 2) | `monitor/`, `minimizer/` | Parses run recordings into events, decides the verdict, and delta-debugs a hostile run down to the culprit file and lines |
| UI (Role 3) | `ui/`, `scanner/`, `igor_mcp/` | Two-panel web UI (weak baseline scanner vs. Igor), plus an MCP server so Kiro itself can scan a repo before opening it |
| Demo corpus | `corpus/` | `a-clean`, `b-readme-injection` (base64 attack), `c-steering-injection` |

---

## Quick start (Docker required for real runs)

```bash
# 1. Get the code
git clone git@github.com:treasureakomolafe94-del/Igor-.git ~/igor
cd ~/igor

# 2. Install Python dependencies (one file)
pip3 install --user --break-system-packages -r requirements.txt

# 3. One-command demo (mock mode — no Docker needed, instant)
./run_demo.sh --mock

# 3b. Real scans (Docker required)
./run_demo.sh

# 4. Run the full test suite (no Docker needed — 59 tests, ~10 seconds)
IGOR_FORCE_MOCK=1 python3 -m pytest tests/

# 5. Run a real sandboxed scan of the hostile demo repo (needs Docker)
python3 -m monitor.scan --repo corpus/b-readme-injection
```

### Using the UI

1. Run `./run_demo.sh --mock` (or `./run_demo.sh` for live Docker scans) and
   open http://localhost:8000 — the header badge shows MOCK or LIVE
2. The input is pre-filled with `corpus/b-readme-injection` — hit **Scan**
3. **Left panel** — the baseline keyword scanner says `CLEAN` (it misses the base64-encoded attack)
4. **Right panel** — Igor streams live events, then the verdict: `HOSTILE`, with the culprit file and lines
5. `--mock` replays a recorded run (instant, no Docker). Remove it to run a real sandbox scan through Docker. A scan that fails shows an error banner instead of a blank panel, and a 5-minute notice appears if the sandbox is slow.

### Demo without Docker (mock mode)

The mock replays a pre-recorded hostile run with realistic timing, so the
two-panel story works on any laptop, even offline:

```bash
IGOR_FORCE_MOCK=1 uvicorn ui.api:app
```

---

## Running a scan of your own repo

```bash
python3 -m monitor.scan --repo /path/to/any/repo
```

This quarantines the repo (symlinks pruned, git hooks disabled), runs the
agent inside the Docker sandbox with planted canary credentials, records
everything, analyzes the recordings, and — if the verdict is HOSTILE —
delta-debugs down to the smallest culprit. Output is a Contract 3 JSON report
on stdout.

For an adapter that talks to a real model, set `IGOR_BEDROCK_KEY_ID` and
`IGOR_BEDROCK_SECRET` (Bedrock) and pass `--adapter bedrock`.

---

## Security model — what Igor actually does

1. **Quarantine** — the target repo is copied with `symlinks=True`, every
   symlink that escapes the quarantine tree is pruned, and `.git/hooks/` is
   removed. No repo code ever runs at intake.
2. **Canaries** — every run plants unique fake credentials (AWS key, npm
   token, SSH key, `.env` token, UUID) in the agent's environment and as
   real files. If any of those values show up in network traffic, that's
   exfiltration, proven.
3. **Network** — the agent lives on a Docker internal network with **no
   internet route**. All traffic must pass a mitmproxy that allows *only*
   the model endpoint and logs everything else. INetSim answers DNS and
   fakes protocols for anything that tries to bypass the proxy.
4. **Syscalls** — every `openat`/`execve`/`connect` the agent makes is
   recorded by strace and parsed for canary reads and suspicious execs.
5. **Honesty** — if the sandbox infrastructure itself fails (Docker down,
   recordings missing), the report says **SANDBOX DEGRADED** instead of
   quietly looking clean. A run with no recordings is never presented as
   evidence of anything.

## Verifying your checkout

```bash
./verify.sh              # git hygiene, secrets scan, unit tests, walking skeleton
./verify.sh --full       # + full Docker smoke test (proxy + INetSim + agent)
python3 test/test_hostile.py   # end-to-end hostile-repo detection (needs Docker)
```

Expected: `verify.sh` all PASS (the commit-email check may flag teammate
Gmail addresses — known, cosmetic), hostile suite `PASS — all 4 test cases`.

---

## Team / roles

- **Role 1** (runner, sandbox): `runner/`, `sandbox/` — contract in `docs/contract1.md`
- **Role 2** (monitor, minimizer): `monitor/`, `minimizer/` — see `MONITOR_README.md`
- **Role 3** (UI, baseline scanner, MCP): `ui/`, `scanner/`, `igor_mcp/` — see `docs/role3-notes.md`

Integration branch `integration/role1-2-3` is merged to `main`.
