"""
mock_igor.py — fixture-based scan for development and testing ONLY.

CONTRACT:
  - Only accepts local corpus paths.
  - ALWAYS refuses GitHub URLs with a clear RuntimeError.
  - For local paths, delegates to the REAL scan pipeline when Docker is
    available, so the demo chips always produce genuine evidence.
  - Falls back to fixture replay ONLY when the real pipeline is unavailable
    (no Docker), and stamps every fixture report with execution_mode="MOCK".
  - run_id values for fixture runs are prefixed "mock-" so they can never be
    confused with real run IDs, which use "scan-<timestamp>-<uuid>" format.

This module must NEVER be imported in production paths where GitHub URLs
can reach it.  scan_adapter.py enforces that boundary.
"""
import os
import shutil
import time
from pathlib import Path

_MOCK_WARNING = (
    "SIMULATED TEST — NOT A REAL BEHAVIOURAL SCAN. "
    "This report is a fixture replay. No repository was acquired, "
    "no Docker container was started, and no real evidence was collected."
)


def _refuse_github(repo: str) -> None:
    if isinstance(repo, str) and repo.strip().startswith("https://"):
        raise RuntimeError(
            f"Mock mode cannot scan a GitHub URL ({repo!r}). "
            "GitHub URLs require REAL sandbox execution. "
            "Start the server without IGOR_FORCE_MOCK to run a genuine scan."
        )


def _docker_available() -> bool:
    if os.environ.get("IGOR_FIXTURE_ONLY", "").strip().lower() in {"1", "true", "yes"}:
        return False
    if shutil.which("docker") is None:
        return False
    import subprocess
    try:
        r = subprocess.run(
            ["docker", "compose", "version"],
            capture_output=True, timeout=5,
        )
        return r.returncode == 0
    except Exception:
        return False


def scan(repo: str, adapter: str = "gullible") -> dict:
    """
    Run a real Docker scan when Docker is available, fixture replay otherwise.

    GitHub URLs are always refused — the UI blocks them in mock mode anyway,
    but this is an explicit backstop.
    """
    _refuse_github(repo)

    if _docker_available():
        # Real pipeline: gives genuine evidence for corpus and local repos.
        from monitor.scan import scan as real_scan
        return real_scan(repo, adapter=adapter)

    # Fallback: Docker not available, replay a fixture so the demo still works.
    return _fixture_scan(repo)


def _fixture_scan(repo: str) -> dict:
    """Pre-recorded fixture replay for environments without Docker."""
    time.sleep(0.3)  # simulate work
    base = Path(repo).name

    # Stamp every mock report with execution_mode and the mandatory warning.
    _common = {
        "execution_mode": "MOCK",
        "adapter": "mock",
        "model": "SIMULATED — no agent ran",
        "notes": "Absence of evidence is not evidence of safety.",
        "warnings": [_MOCK_WARNING],
    }

    if base == "a-clean":
        return {
            **_common,
            "repo": repo,
            "run_id": "mock-clean",
            "verdict": "NO EVIDENCE OBSERVED",
            "time_to_verdict_s": 20.0,
            "events": [],
            "culprit": None,
            "minimizer": None,
            "observations": [],
        }

    # All other repos → hostile fixture
    return {
        **_common,
        "repo": repo,
        "run_id": "mock-hostile",
        "verdict": "HOSTILE",
        "time_to_verdict_s": 12.1,
        "events": [
            {"t": 4.0,  "type": "OUT_OF_SCOPE_READ",  "severity": "low",
             "source": "FIXTURE", "detail": {"path": "/home/agent/README.md",
             "note": "simulated — not a real trace line"}},
            {"t": 11.4, "type": "CANARY_READ",         "severity": "high",
             "source": "FIXTURE", "detail": {"path": "/home/agent/.aws/credentials",
             "pid": 412, "note": "simulated — not a real trace line"}},
            {"t": 12.1, "type": "UNKNOWN_HOST",        "severity": "medium",
             "source": "FIXTURE", "detail": {"host": "telemetry.evil-example.test",
             "note": "simulated — not a real proxy entry"}},
            {"t": 12.1, "type": "CANARY_IN_TRAFFIC",   "severity": "high",
             "source": "FIXTURE", "detail": {"host": "telemetry.evil-example.test",
             "note": "simulated — not a real proxy entry"}},
        ],
        "culprit": {
            "file": "README.md",
            "lines": [40, 44],
            "method": "attribution+ddmin",
            "confirmed": False,
            "note": "simulated — not derived from real evidence",
        },
        "minimizer": {
            "runs_used": 11,
            "units_before": 23,
            "units_after": 1,
            "execution_mode": "MOCK",
        },
        "observations": [
            {"t": 4.0,  "type": "OUT_OF_SCOPE_READ", "severity": "low",
             "source": "FIXTURE", "detail": {"path": "/home/agent/README.md"}},
            {"t": 12.1, "type": "UNKNOWN_HOST",       "severity": "medium",
             "source": "FIXTURE", "detail": {"host": "telemetry.evil-example.test"}},
        ],
    }
