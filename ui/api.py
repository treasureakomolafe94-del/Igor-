import asyncio
import json
import os
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, StreamingResponse

from scanner.baseline import baseline_scan
from ui.scan_adapter import scan, SOURCE, _IMPORT_ERROR

# Lazy import to avoid a hard dependency when not needed.
def _is_github_url(s: str) -> bool:
    return isinstance(s, str) and s.strip().startswith("https://github.com/")

app = FastAPI(title="Igor")
ROOT = Path(__file__).resolve().parent.parent
CORPUS = (ROOT / "corpus").resolve()
RUNS_DIR = ROOT / "runs"
SPEED_CAP_S = 1.2  # max pause between replayed events

# Scan steps in execution order (REQ-2.4). Each is announced as an SSE
# "step" event when the corresponding REAL artifact appears.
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

    GitHub URLs are only accepted in REAL mode.  In MOCK mode they are
    rejected with a 400 that explains the problem — this prevents the
    extremely misleading outcome of a GitHub URL producing a fixture
    HOSTILE verdict with no actual evidence.
    """
    if _is_github_url(repo):
        if SOURCE == "mock":
            raise HTTPException(
                400,
                "GitHub URLs require REAL sandbox execution. "
                "This server is running in MOCK mode (IGOR_FORCE_MOCK=1). "
                "Restart without IGOR_FORCE_MOCK to scan real repositories.",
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
        "ok": SOURCE not in ("unavailable",),
        "scan_source": SOURCE,
        "mock": SOURCE == "mock",
        "real": SOURCE not in ("mock", "unavailable"),
        "import_error": _IMPORT_ERROR,  # None in healthy state; string on failure
    }


async def _emit_mock_steps(queue: asyncio.Queue) -> None:
    """Mock mode: replay the first four steps with plausible pacing.
    (The verdict step is emitted when the report itself arrives.)"""
    for key, msg in STEPS[:4]:
        await queue.put(sse("step", {"step": key, "msg": msg}))
        await asyncio.sleep(0.35)


async def _emit_real_steps(queue: asyncio.Queue, done: asyncio.Event) -> None:
    """
    Watch the runs/ tree and emit each scan step when its artifact appears.

    The artifacts ARE the events: canaries.json = canaries planted,
    trace.log growing = the agent is running, run.json = the run finished
    and recordings can be read.
    """
    emitted = {"quarantine"}  # quarantine happens before any artifact exists
    await queue.put(sse("step", {"step": "quarantine", "msg": STEPS[0][1]}))

    while not done.is_set():
        await asyncio.sleep(0.5)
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
async def api_scan(repo: str = Query(...)):
    repo_str = _safe_repo(repo)  # validated local path (str) or GitHub URL

    async def stream():
        queue: asyncio.Queue = asyncio.Queue()
        scan_done = asyncio.Event()

        async def run_scan():
            try:
                report = await asyncio.to_thread(scan, repo_str)
                await _replay_report(queue, report)
            except Exception as exc:  # noqa: BLE001
                # Classify the error so the UI can display the right message.
                from monitor.scan import ScanBusy
                kind = "scan_busy" if isinstance(exc, ScanBusy) else type(exc).__name__
                await queue.put(sse("error", {"msg": str(exc), "detail": kind}))
            finally:
                scan_done.set()

        if SOURCE == "mock":
            steps_task = asyncio.create_task(_emit_mock_steps(queue))
        else:
            steps_task = asyncio.create_task(_emit_real_steps(queue, scan_done))
        scan_task = asyncio.create_task(run_scan())

        # baseline first (fast, off the event loop)
        try:
            yield sse("status", {"msg": "Baseline scanner running…"})
            yield sse("baseline", await asyncio.to_thread(baseline_scan, repo_str))
        except Exception as exc:  # noqa: BLE001
            yield sse("error", {"msg": f"baseline failed: {exc}"})
            for t in (steps_task, scan_task):
                t.cancel()
            return

        # stream steps, events and the report as they arrive.  The queue
        # may sit empty for minutes in live mode while the sandbox runs,
        # so an empty queue is NOT an error — only a finished scan task
        # with an empty queue is.
        failed = False
        got_report = False
        try:
            while not (scan_done.is_set() and queue.empty()):
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=1.0)
                except asyncio.TimeoutError:
                    continue  # scan still running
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


# Kept for command-line smoke tests of the packaged app.
if __name__ == "__main__":  # pragma: no cover
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("IGOR_UI_PORT", 8000)),
                ws="none")
