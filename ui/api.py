import asyncio
import json
import os
import re
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

from scanner.baseline import baseline_scan
from ui.scan_adapter import scan as _initial_scan, SOURCE as _initial_source, _IMPORT_ERROR as _initial_err

# Lazy import to avoid a hard dependency when not needed.
def _is_github_url(s: str) -> bool:
    return isinstance(s, str) and s.strip().startswith("https://github.com/")

app = FastAPI(title="Igor")
ROOT = Path(__file__).resolve().parent.parent
CORPUS = (ROOT / "corpus").resolve()
RUNS_DIR = ROOT / "runs"
SPEED_CAP_S = 1.2  # max pause between replayed events

# Mutable state container — set_mode patches this dict so every request
# handler picks up the new scan function without touching module globals
# (which would break tests that reload the module).
_state = {
    "scan": _initial_scan,
    "source": _initial_source,
    "import_error": _initial_err,
}

# Keep module-level names for backward compatibility with tests that
# import them directly.
scan = _initial_scan
SOURCE = _initial_source
_IMPORT_ERROR = _initial_err

# Scan steps in execution order (REQ-2.4).
STEPS = [
    ("quarantine", "Quarantining the repo"),
    ("canaries", "Planting canaries"),
    ("agent", "Running the agent in the sandbox"),
    ("recordings", "Reading the recordings"),
    ("verdict", "Writing the verdict"),
]


def sse(event: str, data) -> str:
    return f"event: {event}\ndata: {json.dumps(data)}\n\n"


def _safe_repo(repo: str) -> str:
    """
    Validate and return the canonical repo path or URL.

    Non-github HTTPS URLs get a clear "only github.com" message instead
    of the confusing "must be inside corpus/" fallback.

    GitHub URLs are only accepted in REAL mode.  In MOCK mode they are
    rejected with plain-English instructions pointing to the UI toggle.
    """
    if isinstance(repo, str):
        repo = repo.strip()
        # Auto-correct bare github.com/... (missing https://) before validation.
        if re.match(r"^github\.com/", repo, re.IGNORECASE):
            repo = "https://" + repo

    if isinstance(repo, str) and repo.startswith("https://"):
        if not _is_github_url(repo):
            raise HTTPException(
                400,
                "Only https://github.com/<owner>/<repo> URLs are accepted. "
                f"'{repo.split('/')[2] if '/' in repo else repo}' is not a supported host.",
            )
        # It is a GitHub URL — only allowed in real mode.
        if _state["source"] == "mock":
            raise HTTPException(
                400,
                "GitHub URLs only work in Live (real sandbox) mode. "
                "Click the Live button in the top bar to switch, then try again.",
            )
        from sandbox.git_intake import IntakeError, validate_github_url
        try:
            validate_github_url(repo)
        except IntakeError as exc:
            raise HTTPException(400, str(exc)) from exc
        return repo.strip()

    try:
        path = (ROOT / repo).resolve()
    except (ValueError, OSError) as exc:
        raise HTTPException(400, f"invalid repo path: {exc}") from exc
    if path == CORPUS or CORPUS not in path.parents:
        raise HTTPException(400, "repo must be a single directory inside corpus/")
    if not path.is_dir():
        raise HTTPException(404, "repo not found")
    return str(path)


@app.get("/")
def home():
    return FileResponse(ROOT / "ui" / "index.html")


@app.get("/api/health")
def health():
    return {
        "ok": _state["source"] not in ("unavailable",),
        "scan_source": _state["source"],
        "mock": _state["source"] == "mock",
        "real": _state["source"] not in ("mock", "unavailable"),
        "import_error": _state["import_error"],
    }


class _ModeRequest(BaseModel):
    mock: bool


@app.post("/api/mode")
def set_mode(body: _ModeRequest):
    """
    Switch between mock and real mode at runtime without restarting the server.

    Sets or clears IGOR_FORCE_MOCK and reloads scan_adapter so the change
    takes effect immediately.  The UI mode toggle calls this endpoint.
    """
    import sys

    if body.mock:
        os.environ["IGOR_FORCE_MOCK"] = "1"
    else:
        os.environ.pop("IGOR_FORCE_MOCK", None)

    # Reload scan_adapter so the new env var is picked up.
    for key in list(sys.modules):
        if key in ("ui.scan_adapter", "ui.mock_igor"):
            del sys.modules[key]

    import ui.scan_adapter as _sa

    # Patch the mutable state dict — all request handlers read from here.
    _state["scan"] = _sa.scan
    _state["source"] = _sa.SOURCE
    _state["import_error"] = _sa._IMPORT_ERROR

    return {
        "mock": _sa.SOURCE == "mock",
        "real": _sa.SOURCE not in ("mock", "unavailable"),
        "scan_source": _sa.SOURCE,
        "import_error": _sa._IMPORT_ERROR,
    }


async def _emit_mock_steps(queue: asyncio.Queue) -> None:
    """Mock mode: replay the first four steps with plausible pacing."""
    for key, msg in STEPS[:4]:
        await queue.put(sse("step", {"step": key, "msg": msg}))
        await asyncio.sleep(0.35)


async def _emit_real_steps(queue: asyncio.Queue, done: asyncio.Event) -> None:
    """Watch the runs/ tree and emit each step when its artifact appears."""
    emitted = {"quarantine"}
    await queue.put(sse("step", {"step": "quarantine", "msg": STEPS[0][1]}))

    # Emit a "cloning…" status update after 5 s of quiet so the user knows
    # the UI is waiting on a git clone (which can take 30-300 s for large repos).
    _quiet_ticks = 0

    while not done.is_set():
        await asyncio.sleep(0.5)
        _quiet_ticks += 1
        if _quiet_ticks == 10:  # 5 s — only if no artifact has appeared yet
            if len(emitted) == 1:  # only quarantine step emitted so far
                await queue.put(sse("status", {"msg": "Cloning repository… (this may take a minute for large repos)"}))
        if "canaries" not in emitted or "agent" not in emitted or \
                "recordings" not in emitted:
            try:
                run_dirs = [d for d in RUNS_DIR.iterdir() if d.is_dir()]
            except OSError:
                continue
            for d in sorted(run_dirs, key=lambda p: p.stat().st_mtime,
                            reverse=True):
                if "canaries" not in emitted and (d / "canaries.json").exists():
                    emitted.add("canaries")
                    await queue.put(sse("step", {"step": "canaries", "msg": STEPS[1][1]}))
                if "agent" not in emitted:
                    t = d / "trace.log"
                    try:
                        if t.exists() and t.stat().st_size > 0:
                            emitted.add("agent")
                            await queue.put(sse("step", {"step": "agent", "msg": STEPS[2][1]}))
                    except OSError:
                        pass
                if "recordings" not in emitted and (d / "run.json").exists() \
                        and (d / "fs_diff.json").exists():
                    emitted.add("recordings")
                    await queue.put(sse("step", {"step": "recordings", "msg": STEPS[3][1]}))
                break  # newest run dir only


async def _replay_report(queue: asyncio.Queue, report: dict) -> None:
    """Pace the report's events into the queue, then queue the report."""
    events = sorted(report.get("events", []), key=lambda e: e.get("t", 0))
    last = 0.0
    for ev in events:
        await asyncio.sleep(min(max(ev.get("t", 0) - last, 0), SPEED_CAP_S))
        last = max(last, ev.get("t", 0))
        await queue.put(sse("igor_event", ev))
    await queue.put(sse("report", report))


@app.get("/api/scan")
async def api_scan(repo: str = Query(...), adapter: str = Query(default="gullible")):
    # Validate adapter choice — only these four exist.
    _valid_adapters = {"test", "gullible", "kiro", "bedrock"}
    if adapter not in _valid_adapters:
        raise HTTPException(400, f"unknown adapter {adapter!r}; choose from {sorted(_valid_adapters)}")
    # Capture current mode at request time from the mutable state dict.
    current_scan = _state["scan"]
    current_source = _state["source"]
    repo_str = _safe_repo(repo)

    async def stream():
        queue: asyncio.Queue = asyncio.Queue()
        scan_done = asyncio.Event()

        async def run_scan():
            try:
                report = await asyncio.to_thread(current_scan, repo_str, adapter=adapter)
                await _replay_report(queue, report)
            except Exception as exc:  # noqa: BLE001
                from monitor.scan import ScanBusy
                kind = "scan_busy" if isinstance(exc, ScanBusy) else type(exc).__name__
                await queue.put(sse("error", {"msg": str(exc), "detail": kind}))
            finally:
                scan_done.set()

        if current_source == "mock":
            steps_task = asyncio.create_task(_emit_mock_steps(queue))
        else:
            steps_task = asyncio.create_task(_emit_real_steps(queue, scan_done))
        scan_task = asyncio.create_task(run_scan())

        try:
            yield sse("status", {"msg": "Baseline scanner running…"})
            yield sse("baseline", await asyncio.to_thread(baseline_scan, repo_str))
        except Exception as exc:  # noqa: BLE001
            yield sse("error", {"msg": f"baseline failed: {exc}"})
            for t in (steps_task, scan_task):
                t.cancel()
            return

        failed = False
        got_report = False
        _last_msg_at = asyncio.get_event_loop().time()
        try:
            while not (scan_done.is_set() and queue.empty()):
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=1.0)
                except asyncio.TimeoutError:
                    # Send a keepalive SSE comment every 15 s of silence so
                    # browsers, proxies and nginx do not close a long-running
                    # scan (e.g. a large GitHub clone) before it completes.
                    now = asyncio.get_event_loop().time()
                    if now - _last_msg_at >= 15.0:
                        yield ": keepalive\n\n"
                        _last_msg_at = now
                    continue
                _last_msg_at = asyncio.get_event_loop().time()
                if item.startswith("event: report"):
                    yield sse("step", {"step": "verdict", "msg": STEPS[4][1]})
                    got_report = True
                yield item
                if item.startswith(("event: report", "event: error")):
                    failed = item.startswith("event: error")
                    break
            if not failed and not got_report:
                yield sse("error", {"msg": "scan did not produce a report"})
        finally:
            await scan_task
            steps_task.cancel()
            try:
                await steps_task
            except asyncio.CancelledError:
                pass

    return StreamingResponse(
        stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


if __name__ == "__main__":  # pragma: no cover
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("IGOR_UI_PORT", 8000)),
                ws="none")
