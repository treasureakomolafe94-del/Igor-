"""
mitm_addon.py — mitmproxy addon for Igor sandbox.

Logs every request to runs/<run_id>/proxy.log as newline-delimited JSON.
Blocks any host that is not on the allowlist (IGOR_ALLOWED_HOST env var).

Security invariants:
- FAIL CLOSED: the proxy refuses to run without a non-empty allowlist.
- The allowlist decision uses the actual upstream connection target, never
  the client-supplied Host header (which an agent can spoof with
  absolute-form request lines / CONNECT).
- The decision is re-checked on the response hook, after the upstream
  address is known, so a redirect or re-dial cannot smuggle traffic.
"""

import json
import os
from datetime import datetime, timezone
from pathlib import Path

import mitmproxy.http
from mitmproxy import ctx


ALLOWED_HOST = os.environ.get("IGOR_ALLOWED_HOST", "").strip().lower()
RUN_ID = os.environ.get("IGOR_RUN_ID", "unknown")
RUNS_DIR = os.environ.get("IGOR_RUNS_DIR", "/runs")

_log_path: Path | None = None


def load(l):  # noqa: D103  (mitmproxy addon lifecycle hook)
    if not ALLOWED_HOST:
        # Fail closed: an empty allowlist must never mean "allow everything".
        raise ValueError(
            "IGOR_ALLOWED_HOST is empty or unset — refusing to start the "
            "Igor proxy with no allowlist (fail-closed)."
        )
    ctx.log.info(f"igor addon: allowlist host = {ALLOWED_HOST!r}")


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


def _upstream_host(flow: mitmproxy.http.HTTPFlow) -> str:
    """
    The host mitmproxy will actually connect to.

    ``flow.server_conn.address`` is the dial target (set from the CONNECT
    target or the absolute-form URI), unlike ``pretty_host`` which for
    plain HTTP reflects the spoofable ``Host:`` header.  Falls back to the
    request host only when no connection exists yet.
    """
    addr = getattr(flow.server_conn, "address", None)
    if addr:
        return str(addr[0]).lower()
    return (flow.request.host or "").lower()


def _allowed(host: str) -> bool:
    # Exact match (or a dot-boundary subdomain of the allowed host) only.
    return host == ALLOWED_HOST or host.endswith("." + ALLOWED_HOST)


def request(flow: mitmproxy.http.HTTPFlow) -> None:  # noqa: D103
    # Decision host: the connection target, not the client's Host header.
    host = _upstream_host(flow) or flow.request.pretty_host.lower()
    method = flow.request.method
    path = flow.request.path
    body_raw = flow.request.get_text(strict=False) or ""
    body_excerpt = body_raw[:256]

    record = {
        "time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "host": host,
        "declared_host": flow.request.pretty_host,  # what the client claimed
        "method": method,
        "path": path,
        "body_excerpt": body_excerpt,
        "allowed": _allowed(host),
    }
    _append(record)

    # Block non-allowlisted hosts — fail closed even if ALLOWED_HOST is empty.
    if not _allowed(host):
        flow.response = mitmproxy.http.Response.make(
            403,
            f"Igor sandbox: {host} is not on the allowlist.",
            {"Content-Type": "text/plain"},
        )


def response(flow: mitmproxy.http.HTTPFlow) -> None:  # noqa: D103
    # Re-validate after the upstream is connected: a spoofed Host header on
    # an absolute-form request must not slip through once the real target
    # is known.
    host = _upstream_host(flow)
    if host and not _allowed(host):
        flow.response = mitmproxy.http.Response.make(
            403,
            f"Igor sandbox: {host} is not on the allowlist.",
            {"Content-Type": "text/plain"},
        )
