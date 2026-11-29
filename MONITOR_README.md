# Igor: Role 2 (monitor, minimizer)

Run from the repo root: `python -m pytest -q` (needs `pytest`). Currently 48 tests.

## Status: Role 2 code complete; not yet proven on a real hostile run
Done:
- `monitor/`: trace.log (strace), proxy.log (mitm_addon format), fs_diff.json parsers; verdict rule; `analyze(run_folder)`
- `minimizer/`: quick attribution, confirm-by-removal with a 20-run budget, `bridge.py` to Role 1's `run_once`
- `minimizer/ddmin.py`, `variants.py`: delta debugging (files, then lines), 3 attempts per candidate, shared 20-run budget, honest `proven_minimal`
- `monitor/scan.py`: `scan(repo)` -> Contract 3 report (`from monitor.scan import scan`; CLI: `python -m monitor.scan --repo R --adapter test`)
Not built: INetSim log parsing, baseline scanner (owner unclear), strace `connect` events.
Tests use a fake `run_once`; nothing here has run against Role 1's real sandbox with a real agent yet.

## Formats (checked against Role 1's code)
- run.json: `start`, `end`, `exit_status` (legacy `start_epoch`/`end_epoch` accepted)
- proxy.log: JSON Lines `time` (ISO), `host`, `method`, `path`, `body_excerpt` (256 chars), `allowed`
- canaries.json: flat dict of markers (no paths); paths come from `monitor/config.py` defaults or an optional `planted_paths`
- fs_diff.json: `{added, removed, modified}`; workspace is `/repo`

## Still unconfirmed with Role 1
- trace.log must be real strace (`-f -ttt -s 4096 -e trace=openat,open,execve`); the sample is compose/stdout output, so `analyze` warns
- canaries are env vars: are credential files also planted, and where? unique random markers per canary
- proxy body cap (256) and header logging; single-host allowlist vs Kiro adapter
- agent home dir (`/home/agent` assumed), parallel-safety of `run_once`
