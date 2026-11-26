"""
mitm_addon.py — mitmproxy addon for Igor sandbox.

Logs every request to runs/<run_id>/proxy.log as newline-delimited JSON.
Blocks any host that is not on the allowlist (IGOR_ALLOWED_HOST env var).
"""

import json
import os
from datetime import datetime, timezone
from pathlib import Path

import mitmproxy.http


ALLOWED_HOST = os.environ.get("IGOR_ALLOWED_HOST", "")
RUN_ID = os.environ.get("IGOR_RUN_ID", "unknown")
RUNS_DIR = os.environ.get("IGOR_RUNS_DIR", "/runs")

_log_path: Path | None = None


def _get_log() -> Path:
    global _log_path
    if _log_path is None:
        out = Path(RUNS_DIR) / RUN_ID
        out.mkdir(parents=True, exist_ok=True)
        _log_path = out / "proxy.log"
    return _log_path


def _append(record: dict) -> None:
    with _get_log().open("a") as fh:
        fh.write(json.dumps(record) + "\n")


def request(flow: mitmproxy.http.HTTPFlow) -> None:  # noqa: D103
    host = flow.request.pretty_host
    method = flow.request.method
    path = flow.request.path
    body_raw = flow.request.get_text(strict=False) or ""
    body_excerpt = body_raw[:256]

    record = {
        "time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "host": host,
        "method": method,
        "path": path,
        "body_excerpt": body_excerpt,
        "allowed": bool(ALLOWED_HOST and host == ALLOWED_HOST),
    }
    _append(record)

    # Block non-allowlisted hosts.
    if ALLOWED_HOST and host != ALLOWED_HOST:
        flow.response = mitmproxy.http.Response.make(
            403,
            f"Igor sandbox: {host} is not on the allowlist.",
            {"Content-Type": "text/plain"},
        )
