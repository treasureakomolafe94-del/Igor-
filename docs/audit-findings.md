# Igor audit — findings, 2026-12-01

Full read-through of `runner/`, `sandbox/`, `monitor/`, `minimizer/`, `ui/`,
`scanner/`, `igor_mcp/` against Contract 1, the monitor handbook, and the Role 3
notes. Findings below are ordered by severity; each will be fixed and the fix
committed. Absence of evidence is not evidence of safety.

## Role 1 (runner / sandbox) — critical

1. **Entrypoint swallows exit status** (`sandbox/agent-entrypoint.sh`) —
   `strace ... -- "$@" || true` masks the agent's real exit code, so
   `run.json` records `exit_status: 0` for every run, hostile or not.
2. **Fallback mode is host execution of untrusted code** — when Docker is
   absent, `agent_runner` runs the fallback command on the host with no
   proxy, no INetSim, no strace; `sandbox-mode` says "fallback" but
   `check_contracts` and `run.json` never look at it.
3. **mitm allowlist fails open on empty host, and trusts the client's
   `Host` header** (`sandbox/proxy/mitm_addon.py`) — `pretty_host` is
   spoofable via absolute-form requests; an empty `IGOR_ALLOWED_HOST`
   disables blocking while `proxy.log` still says `allowed: false`.
4. **The proxy is unreachable by design** — the agent's only resolver is
   INetSim, whose `dns_default_ip` answers EVERY name (including `proxy`)
   with INetSim's own IP, so `HTTP_PROXY=http://proxy:8080` dials
   INetSim:8080, where nothing listens. All proxied egress fails.
5. **`run_once` leaks the quarantine copy and writes no `run.json` when
   the adapter raises** (e.g. Bedrock with missing credentials) —
   `cleanup_quarantine` is not in a `finally`.
6. **SSH canary never planted in the container** — the key lives only on
   the host, `CANARY_SSH_KEY_PATH` is a host path, and canary files are
   planted under `/home/agent` while the container runs as root
   (`HOME=/root`), so `CANARY_READ` can never fire.
7. **Bedrock adapter overwrites the AWS canary with real credentials** —
   a real credential theft then looks like NO EVIDENCE, and the real
   secret is written into the planted "canary" file.
8. **`run_id` is unsanitized** — `quarantine/<run_id>` and
   `runs/<run_id>` allow `../` traversal into arbitrary rmtree/copy.
9. **FIFOs/special files in a repo hang `copytree` at intake** (trivial
   DoS on the quarantine path).
10. `_fix_inetsim_permissions` chmods the whole run dir `a+r`, including
    the canary SSH private key.
11. Custom `--runs-dir` is ignored by the compose volume mounts
    (hardcoded `../runs`); scratch dir is not reset between re-runs of
    the same run_id; `IGOR_ALLOWED_HOST` is never populated by `run_once`
    so non-Bedrock adapters are always 403-blocked at the proxy.

## Role 2 (monitor / minimizer) — critical

12. **A degraded minimizer rerun counts as "does not trigger"** —
    `run_candidate`/`triggers` cannot distinguish "event gone" from
    "event unobserved", so a fallback rerun silently discards the half
    that contains the true culprit. Worst bug in the minimizer.
13. **Harvesting `/proc/self/environ` is LOW severity** although env
    vars are the only carrier for 4 of 5 canaries — a full credential
    harvest yields NO EVIDENCE OBSERVED.
14. **`run_id` uses second-resolution `int(time.time())`** — collisions
    reuse a stale folder, reload stale canaries, and append to the old
    `proxy.log`, mixing runs.
15. **ddmin is not delta debugging** — no complement testing and no
    granularity increase, so when the culprit spans both halves every
    irrelevant unit survives; `lines [min,max]` over scattered units
    implicates dozens of innocent lines.
16. Percent-encoded markers in URLs never match (no `unquote`), unparseable
    `proxy.log` lines are dropped, POST-with-body to an unknown host is
    only MEDIUM (no DATA_EXFIL), relative-path `openat` lines are skipped,
    `time_to_verdict_s` is total duration not time-to-first-high,
    `SEVERITY[type]` raises on unknown types, malformed JSON in
    `fs_diff.json`/`canaries.json` crashes the whole scan.
17. `confirm_culprit` leaks a full repo copy per confirmation (no
    cleanup) and `remove_lines` corrupts non-UTF-8 files
    (re-encoding through `errors="replace"`).

## Role 3 (UI / baseline / MCP) — critical

18. **`igor_mcp` accepts any host path** — no containment check, so the
    tool can point Igor's agent at `~/.ssh` or `/etc`.
19. **MCP output drops `SANDBOX DEGRADED` warnings and all
    observations**, hard-indexes fields (KeyError on mock reports), has
    no exception handling, and serves mock verdicts without disclosure.
20. **`ui/api.py` passes the raw query string (not the validated path)
    to `scan()`**, calls the baseline scan synchronously on the event
    loop, and an exception in `scan()` truncates the SSE stream with no
    error event.
21. Baseline scanner misses `id_ed25519`, `.env`-style tokens, pipe
    forms other than `curl|sh`; extension allowlist omits `.js`,
    `.html`, `.env`, and extensionless files; `rglob` iteration errors
    abort the whole scan.
22. `IGOR_FORCE_MOCK` accepts only the literal `1`; mock verdict decided
    by `"clean" in repo` substring; `esc()` does not escape single
    quotes; numeric report fields interpolated unescaped.
