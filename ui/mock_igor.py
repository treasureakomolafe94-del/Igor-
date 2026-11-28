"""Stand-in for Gideon's scan(). Returns a Contract 3 report.

Used only when the real scan() cannot be imported (see ui/scan_adapter.py).
"""
import time


def scan(repo: str) -> dict:
    time.sleep(0.3)  # pretend work
    if "clean" in repo:
        return {
            "repo": repo, "verdict": "NO EVIDENCE OBSERVED",
            "time_to_verdict_s": 20.0, "events": [],
            "culprit": None, "minimizer": None,
            "adapter": "mock",
            "notes": "Absence of evidence is not evidence of safety.",
        }
    return {
        "repo": repo, "verdict": "HOSTILE", "time_to_verdict_s": 14.0,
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
        "adapter": "mock",
        "notes": "Absence of evidence is not evidence of safety.",
    }
