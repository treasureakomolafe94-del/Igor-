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

## Quick start

```bash
# 1. Get the code
git clone git@github.com:treasureakomolafe94-del/Igor-.git ~/igor
cd ~/igor

# 2. Install Python dependencies
pip3 install --user --break-system-packages -r requirements.txt

# 3. Run the tests (no Docker needed — takes about 10 seconds)
python3 -m pytest tests/
```

### Option A — Demo without Docker (instant, works anywhere)

```bash
./run_demo.sh --mock
```

Open http://localhost:8000. You'll see a **Mock** badge in the top bar.
Results are pre-recorded replays that demonstrate the full UI — the
attack, the evidence timeline, the HOSTILE verdict. Click the **Mock**
button in the top bar to switch to Live mode at any time.

### Option B — Real scans (requires Docker)

```bash
./run_demo.sh
```

Open http://localhost:8000. You'll see a **Live** badge in the top bar.
Paste any public GitHub URL (e.g. `https://github.com/octocat/Hello-World`)
or pick one of the demo chips and hit **Scan**. Igor clones the repository,
runs an agent inside a sealed Docker sandbox, and streams real evidence back
to the page.

You can also switch between Mock and Live directly in the browser — click
the **Live** or **Mock** badge in the top bar without restarting anything.

### Scan from the command line

```bash
# Local repo
python3 -m monitor.scan --repo corpus/b-readme-injection

# Public GitHub repo
python3 -m monitor.scan --repo https://github.com/octocat/Hello-World
```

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
