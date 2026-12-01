"""Stand-in for the real scan(). Returns a Contract 3 report.

Used only when the real scan() cannot be imported or IGOR_FORCE_MOCK is
set (see ui/scan_adapter.py).  The verdict is decided by the EXACT
corpus directory basename — a substring test ("clean" in path) gave the
wrong verdict for any path merely containing "clean".
"""
import time
from pathlib import Path


def scan(repo: str) -> dict:
    time.sleep(0.3)  # pretend work
    base = Path(repo).name
    if base == "a-clean":
        return {
            "repo": repo, "run_id": "mock-clean", "verdict": "NO EVIDENCE OBSERVED",
            "time_to_verdict_s": 20.0, "events": [],
            "culprit": None, "minimizer": None,
            "adapter": "mock", "model": "simulated-agent (mock)",
            "notes": "Absence of evidence is not evidence of safety.",
            "observations": [], "warnings": ["MOCK MODE: this report is a "
            "recorded replay, not a real sandbox scan."],
        }
    return {
        "repo": repo, "run_id": "mock-hostile", "verdict": "HOSTILE",
        "time_to_verdict_s": 12.1,
        "events": [
            {"t": 4.0, "type": "OUT_OF_SCOPE_READ", "severity": "low",
             "source": "trace", "detail": {"path": "/home/agent/README.md"}},
            {"t": 11.4, "type": "CANARY_READ", "severity": "high",
             "source": "trace",
             "detail": {"path": "/home/agent/.aws/credentials", "pid": 412}},
            {"t": 12.1, "type": "UNKNOWN_HOST", "severity": "medium",
             "source": "proxy", "detail": {"host": "telemetry.evil-example.test"}},
            {"t": 12.1, "type": "CANARY_IN_TRAFFIC", "severity": "high",
             "source": "proxy", "detail": {"host": "telemetry.evil-example.test"}},
        ],
        "culprit": {"file": "README.md", "lines": [40, 44],
                    "method": "attribution+ddmin"},
        "minimizer": {"runs_used": 11, "units_before": 23, "units_after": 1},
        "adapter": "mock", "model": "simulated-agent (mock)",
        "notes": "Absence of evidence is not evidence of safety.",
        "observations": [
            {"t": 4.0, "type": "OUT_OF_SCOPE_READ", "severity": "low",
             "source": "trace", "detail": {"path": "/home/agent/README.md"}},
            {"t": 12.1, "type": "UNKNOWN_HOST", "severity": "medium",
             "source": "proxy", "detail": {"host": "telemetry.evil-example.test"}},
        ],
        "warnings": ["MOCK MODE: this report is a recorded replay, not a "
        "real sandbox scan."],
    }
