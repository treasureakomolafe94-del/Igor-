import asyncio
import json
import os
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, StreamingResponse

from scanner.baseline import baseline_scan
from ui.scan_adapter import scan, SOURCE

app = FastAPI(title="Igor")
ROOT = Path(__file__).resolve().parent.parent
CORPUS = (ROOT / "corpus").resolve()
SPEED_CAP_S = 1.2  # max pause between replayed events


def sse(event: str, data) -> str:
    return f"event: {event}\ndata: {json.dumps(data)}\n\n"


def _safe_repo(repo: str) -> Path:
    """
    Containment: the repo must resolve to a directory inside corpus/.

    resolve() defeats "../", absolute-escape and symlink tricks.  Scanning
    the corpus root itself is rejected (it is not a single repo).
    """
    try:
        path = (ROOT / repo).resolve()
    except (ValueError, OSError) as exc:  # NUL bytes and friends
        raise HTTPException(400, f"invalid repo path: {exc}") from exc
    if path == CORPUS or CORPUS not in path.parents:
        raise HTTPException(400, "repo must be a single directory inside corpus/")
    if not path.is_dir():
        raise HTTPException(404, "repo not found")
    return path


@app.get("/")
def home():
    return FileResponse(ROOT / "ui" / "index.html")


@app.get("/api/health")
def health():
    return {
        "ok": True,
        "scan_source": SOURCE,
        "mock": SOURCE == "mock",
    }


@app.get("/api/scan")
async def api_scan(repo: str = Query(...)):
    path = _safe_repo(repo)
    repo_str = str(path)  # validated, absolute — never the raw query string

    async def stream():
        # SSE hardening: no proxy buffering, no client caching.
        headers = {
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        }
        try:
            yield sse("status", {"msg": "Baseline scanner running…"})
            # The baseline walk is filesystem-bound: run it off the loop.
            yield sse("baseline", await asyncio.to_thread(baseline_scan, repo_str))
            yield sse("status", {"msg": "Igor sandbox running…"})
            report = await asyncio.to_thread(scan, repo_str)
        except Exception as exc:  # noqa: BLE001 — a failed scan is a
            # message, never a half-finished stream
            yield sse("error", {"msg": f"scan failed: {exc}",
                                "detail": type(exc).__name__})
            return

        last = 0.0
        for ev in sorted(report.get("events", []), key=lambda e: e.get("t", 0)):
            await asyncio.sleep(min(max(ev.get("t", 0) - last, 0), SPEED_CAP_S))
            last = max(last, ev.get("t", 0))
            yield sse("igor_event", ev)
        yield sse("report", report)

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
