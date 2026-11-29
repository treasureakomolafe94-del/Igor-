"""Regression test: a run whose sandbox infrastructure failed (Docker down,
fallback mode) must NEVER be presented as a normal, quietly-clean scan.

Discovered by a teammate: with Docker unavailable, run_once falls back to a
host subprocess; the six artifacts still get produced; analyze() then returns
"NO EVIDENCE OBSERVED" with no strace lines and an empty proxy.log — which
looks exactly like a clean verdict.  It is not.  Absence of evidence is not
evidence of safety, and absence of RECORDINGS is not evidence of absence.
"""
import json
import shutil
from pathlib import Path

from monitor.analyze import analyze

FX = Path(__file__).parent / "fixtures"


def _make_run(tmp_path, sandbox_mode, adapter="test"):
    d = tmp_path / "r"
    shutil.copytree(FX / "run_clean", d)
    (d / "sandbox-mode").write_text(sandbox_mode + "\n")
    return d


def test_fallback_mode_is_flagged_degraded(tmp_path):
    d = _make_run(tmp_path, "fallback")
    r = analyze(d)
    degraded = [w for w in r["warnings"] if w.startswith("SANDBOX DEGRADED")]
    assert degraded, "fallback run must carry a SANDBOX DEGRADED warning"
    assert "Docker was unavailable" in degraded[0]
    assert "CANNOT be used as evidence" in degraded[0]
    # events list is empty, verdict still NO EVIDENCE OBSERVED (never "safe")
    assert r["verdict"] == "NO EVIDENCE OBSERVED"
    assert r["events"] == []
    assert r["time_to_verdict_s"] is None


def test_docker_mode_is_not_degraded(tmp_path):
    d = _make_run(tmp_path, "docker")
    r = analyze(d)
    assert not [w for w in r["warnings"] if w.startswith("SANDBOX DEGRADED")]
    # normal analysis continues (fixture is a clean run)
    assert r["verdict"] == "NO EVIDENCE OBSERVED"
    assert r["time_to_verdict_s"] == 14.0


def test_no_mode_file_still_analyzes(tmp_path):
    # Old runs (before sandbox-mode existed) must still analyze normally.
    d = tmp_path / "r"
    shutil.copytree(FX / "run_clean", d)
    r = analyze(d)
    assert r["verdict"] == "NO EVIDENCE OBSERVED"
    assert not [w for w in r["warnings"] if w.startswith("SANDBOX DEGRADED")]
