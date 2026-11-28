import asyncio
import json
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
    path = (ROOT / repo).resolve()
    if path != CORPUS and CORPUS not in path.parents:
        raise HTTPException(400, "repo must be inside corpus/")
    if not path.is_dir():
        raise HTTPException(404, "repo not found")
    return path


@app.get("/")
def home():
    return FileResponse(ROOT / "ui" / "index.html")


@app.get("/api/health")
def health():
    return {"ok": True, "scan_source": SOURCE}


@app.get("/api/scan")
async def api_scan(repo: str = Query(...)):
    path = _safe_repo(repo)

    async def stream():
        yield sse("status", {"msg": "Baseline scanner running..."})
        yield sse("baseline", baseline_scan(str(path)))
        yield sse("status", {"msg": "Igor sandbox running..."})
        report = await asyncio.to_thread(scan, repo)
        last = 0.0
        for ev in report.get("events", []):
            await asyncio.sleep(min(max(ev["t"] - last, 0), SPEED_CAP_S))
            last = ev["t"]
            yield sse("igor_event", ev)
        yield sse("report", report)

    return StreamingResponse(stream(), media_type="text/event-stream")
