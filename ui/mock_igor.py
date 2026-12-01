"""
mock_igor.py — fixture-based scan for development and testing ONLY.

CONTRACT:
  - Only accepts local corpus paths.
  - ALWAYS refuses GitHub URLs with a clear RuntimeError.
  - ALWAYS stamps every report with execution_mode="MOCK" and a warning.
  - run_id values are prefixed "mock-" so they can never be confused with
    real run IDs, which use "scan-<timestamp>-<uuid>" format.
  - Never returns a HOSTILE verdict without also carrying the warning that
    this is simulated data, not real sandbox evidence.

This module must NEVER be imported in production paths where GitHub URLs
can reach it.  scan_adapter.py enforces that boundary.
"""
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


def scan(repo: str) -> dict:
    """Return a fixture report. Refuses all non-local paths."""
    _refuse_github(repo)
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
