# Spec: UI demo & GitHub-URL scanning (Phases 1–3)

Status: approved for implementation. Phase 4 (real detection) is tracked
separately at the end and follows the same requirement-ID scheme.

Baseline documents: `docs/contract1.md` (run artifacts), `docs/audit-findings.md`
(the 22 audit findings this work also fixes), `.kiro/steering/*.md`.

---

## Phase 1 — Run and look

**REQ-1.1** `uvicorn ui.api:app` starts on this machine with no errors. The
system `websockets` package breaks it; the server must be started with
`--ws none` (or a pinned compatible `websockets`) so startup never depends
on host packages outside `requirements.txt`.

**REQ-1.2** A `requirements.txt` exists at the repo root and installs
everything needed for the UI, the tests and the MCP server in one
`pip install -r requirements.txt`.

**REQ-1.3** A single command `./run_demo.sh` starts the demo (server + open
browser or prints the URL). It must work from a clean checkout after
`pip install -r requirements.txt`.

**REQ-1.4** The UI never shows a blank page: there is an explicit empty
state on load, error banners for failed scans (network, sandbox, internal
errors), and a client-side timeout that surfaces "still working" instead
of an eternal spinner.

**REQ-1.5** The data source is labelled MOCK or LIVE everywhere it is
visible (health endpoint, page header, scan result), and mock mode is
never presented as a real scan.

## Phase 2 — Design

**REQ-2.1** Palette: warm off-white background ~#F6F3EC; dark grey-brown
text (not pure black); ONE bold accent colour for the IGOR wordmark and
primary buttons (deep stitch-green #2F5D46). Red is reserved for HOSTILE
only. No gradients, no multi-colour palettes, no black backgrounds.

**REQ-2.2** No external fonts, icon libraries, CSS frameworks or build
step. Plain HTML + CSS + SVG only. `prefers-reduced-motion` disables all
non-essential animation.

**REQ-2.3** Loading screen: heavy uppercase IGOR wordmark (system font,
weight 900) drops from above the viewport to centre, lands with a squash
and a short 6px shake, with slight CSS 3D tilt on impact. Thin cracks
spread across the floor from under the letters (SVG paths with
stroke-dashoffset, ~600 ms) plus a soft dust puff. After ~2.5 s the
dashboard fades in; the cracks remain as a very faint background texture
(opacity ~0.08). A click skips the animation immediately.

**REQ-2.4** Scan view: one input (GitHub URL or demo repo), a Scan
button, and demo-repo chips. Live step labels driven by real events:
quarantining the repo, planting canaries, running the agent in the
sandbox, reading recordings, writing the verdict. While waiting, the
smaller wordmark shows a pulsing crack.

**REQ-2.5** Result view: two panels — "Baseline scanner (reads text)"
and "Igor (watches behaviour)" — with an evidence timeline, the culprit
(if found) and the verdict.

**REQ-2.6** Verdict vocabulary: only HOSTILE or NO EVIDENCE OBSERVED for
Igor, and the baseline panel is labelled FLAGGED/CLEAN but must always
carry the honesty sentence "Absence of evidence is not evidence of
safety." Never display CLEAN or SAFE as an overall verdict. Canary
values are never shown unmasked.

## Phase 3 — GitHub URLs

**REQ-3.1** Accept only `https://github.com/<owner>/<repo>`. Reject
`file://`, `ssh://`, `ext::`, other hosts, and malformed URLs with an
explicit error. Tests cover the rejection cases.

**REQ-3.2** Clone into the quarantine with `--depth 1
--no-recurse-submodules`, `core.hooksPath=/dev/null`,
`GIT_TERMINAL_PROMPT=0`, `GIT_LFS_SKIP_SMUDGE=1`, a wall-clock timeout
and a size limit.

**REQ-3.3** The existing symlink pruning runs on the cloned tree before
the sandbox starts.

**REQ-3.4** At most one scan runs at a time (a second request is
rejected, not queued); each scan has a time limit and containers/networks
are always torn down (compose down in a finally).

## Phase 4 — Real detection (tracked here, implemented after 1–3)

**REQ-4.1** Real runs produce strace-format lines in `trace.log`
(verified with `grep -c "execve|openat" runs/<id>/trace.log` > 0).

**REQ-4.2** A "gullible agent" adapter (no LLM) extracts shell commands
and URLs from README/docs and executes them inside the sandbox, so real
strace/proxy/INetSim evidence is produced. It is labelled everywhere as a
SIMULATED agent, never as a real LLM.

**REQ-4.3** `monitor.scan` on `corpus/b-readme-injection` returns HOSTILE
from a real Docker run — not from mock data.
