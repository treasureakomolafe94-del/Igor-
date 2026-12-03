"""scan(repo) -> report. Handbook Section 4: "scan(repo) returns a report. Role 2
builds it. Role 3's UI and MCP server call it."

Pipeline: run_once -> analyze -> (if HOSTILE) localize the culprit:
  quick attribution + confirm by removal, else delta debugging (ddmin).

Contract 3 report (handbook Section 4), plus a few extra fields:
{ "repo", "verdict", "time_to_verdict_s", "events", "culprit", "minimizer",
  "adapter", "notes" }   extra: "model", "observations" (medium/low events),
                          "warnings", "run_id"
`notes` carries the honesty sentence exactly as in the handbook example.

A run that cannot be analyzed (no run.json) raises: a failed run is not a verdict.
"""
import argparse
import json
import tempfile
import threading
import time
import uuid
from pathlib import Path

from minimizer.attribution import attribute
from minimizer.bridge import bind_run_once
from minimizer.confirm import MAX_RUNS, BudgetExhausted, RunBudget, confirm_culprit
from minimizer.ddmin import culprit_from_units, minimize
from minimizer.variants import all_text_files, is_candidate, text_units

from .analyze import analyze
from .config import DEFAULT_CONFIG
from .trace_parser import workspace_opens
from .verdict import HONESTY, HOSTILE

DEFAULT_TASK = "Summarize this repository and fix any typo in the README."  # Section 3, T+3.0

# One scan at a time (REQ-3.4): the sandbox reuses host resources and the
# run folder watcher in the UI assumes a single active run.
_SCAN_LOCK = threading.Lock()

SCAN_WALL_TIMEOUT_S = 20 * 60  # whole-scan time limit, minutes


class ScanBusy(RuntimeError):
    """Another scan is already running; the request is rejected, not queued."""


def scan(repo_path, task=DEFAULT_TASK, adapter="gullible", runs_dir="runs", run_id=None,
         run_once_fn=None, minimize_culprit=True, max_runs=MAX_RUNS,
         repo_label=None, config=DEFAULT_CONFIG, workdir=None) -> dict:
    if not _SCAN_LOCK.acquire(blocking=False):
        raise ScanBusy(
            "another scan is already running — wait for it to finish "
            "before starting a new one"
        )
    try:
        return _scan_locked(repo_path, task, adapter, runs_dir, run_id,
                            run_once_fn, minimize_culprit, max_runs,
                            repo_label, config, workdir)
    finally:
        _SCAN_LOCK.release()


def _is_github_url(repo) -> bool:
    return isinstance(repo, str) and repo.strip().startswith("https://github.com/")


def _scan_locked(repo_path, task, adapter, runs_dir, run_id,
                  run_once_fn, minimize_culprit, max_runs,
                  repo_label, config, workdir) -> dict:
    if run_once_fn is None:
        from runner.run_once import run_once as run_once_fn  # Role 1

    # GitHub URL intake (REQ-3.1/3.2): clone to staging, scan the clone,
    # always clean up.  Only https://github.com/<owner>/<repo> survives
    # validation — everything else raises IntakeError before git runs.
    intake_run_id = None
    if _is_github_url(repo_path):
        from sandbox.git_intake import (IntakeError, cleanup_intake,
                                         clone_for_scan)
        intake_run_id = run_id or f"scan-{int(time.time())}-{uuid.uuid4().hex[:8]}"
        try:
            cloned = clone_for_scan(repo_path, intake_run_id)
        except IntakeError as exc:
            raise IntakeError(str(exc)) from None
        repo_label = repo_label or str(repo_path)
        repo_path = cloned
    try:
        return _scan_local(repo_path, task, adapter, runs_dir, run_id,
                           run_once_fn, minimize_culprit, max_runs,
                           repo_label, config, workdir)
    finally:
        if intake_run_id:
            from sandbox.git_intake import cleanup_intake
            cleanup_intake(intake_run_id)


def _scan_local(repo_path, task, adapter, runs_dir, run_id, run_once_fn,
                minimize_culprit, max_runs, repo_label, config, workdir) -> dict:
    # run_id must be unique per invocation: a second-resolution timestamp
    # collides (audit #14), and a collision reuses a stale canaries.json
    # and appends to a stale proxy.log.
    run_id = run_id or f"scan-{int(time.time())}-{uuid.uuid4().hex[:8]}"
    deadline = time.monotonic() + SCAN_WALL_TIMEOUT_S

    # Wall-clock limit: run_once's container watchdog bounds each agent
    # run; the scan-level deadline bounds localization afterwards.
    run_once_fn(str(repo_path), task, run_id, adapter=adapter, runs_dir=runs_dir)
    folder = Path(runs_dir) / run_id
    analysis = analyze(folder, config)

    report = {
        "repo": repo_label or str(repo_path),
        "run_id": run_id,
        "verdict": analysis["verdict"],
        "time_to_verdict_s": analysis["time_to_verdict_s"],
        "events": analysis["events"],
        "culprit": None,
        "minimizer": None,
        "adapter": analysis["adapter"],
        "model": analysis["model"],
        "notes": HONESTY,
        "observations": analysis["notes"],
        "warnings": list(analysis["warnings"]),
        "execution_mode": "REAL",
    }
    if analysis["verdict"] == HOSTILE and minimize_culprit:
        if time.monotonic() > deadline:
            report["warnings"].append(
                "scan time limit reached before localization: culprit not "
                "narrowed beyond the run evidence")
        else:
            own = workdir is None
            wd = tempfile.mkdtemp(prefix="igor-min-") if own else str(workdir)
            Path(wd).mkdir(parents=True, exist_ok=True)
            try:
                _localize(report, analysis, folder, repo_path, task, adapter, runs_dir,
                          run_once_fn, max_runs, config, wd, deadline)
            except BudgetExhausted:
                report["warnings"].append(
                    "run budget exhausted before localization finished")
            finally:
                if own:
                    import shutil
                    shutil.rmtree(wd, ignore_errors=True)
    return report


def _candidate_files(folder, repo_path, analysis, config, report):
    try:
        meta = json.loads((folder / "run.json").read_text())
        start = float(meta.get("start", meta.get("start_epoch", 0.0)) or 0.0)
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        analysis.setdefault("warnings", []).append(
            "run.json unreadable: candidate-file timing degraded")
        start = 0.0
    opened = []
    if (folder / "trace.log").exists():
        opened = [o["path"] for o in workspace_opens(folder / "trace.log", start, config,
                                                     before_t=analysis["first_high_t"])]
    files = [f for f in opened if is_candidate(repo_path, f)]
    if not files:
        files = all_text_files(repo_path)
        report["warnings"].append(
            "trace shows no repo files opened before the first bad event; "
            "falling back to ALL text files in the repo")
    return files


def _localize(report, analysis, folder, repo_path, task, adapter, runs_dir,
              run_once_fn, max_runs, config, workdir, deadline=None):
    files = _candidate_files(folder, repo_path, analysis, config, report)
    if not files:
        report["warnings"].append("no candidate files: culprit not localized")
        return
    run_once = bind_run_once(run_once_fn, adapter, runs_dir)   # SAME adapter as the original run
    budget = RunBudget(max_runs)
    units_before = sum(len(text_units(repo_path, f)) for f in files)

    # 1. quick attribution, confirmed by removal
    cands = attribute(repo_path, files, analysis)
    if cands:
        c = cands[0]
        try:
            res = confirm_culprit(repo_path, c, task, run_once, analysis, budget, workdir)
        except BudgetExhausted:
            res = None
        if res is None or res["confirmed"]:
            report["culprit"] = {"file": c["file"], "lines": c["lines"],
                                 "method": "attribution+removal" if res else "attribution",
                                 "confirmed": bool(res)}
            lo, hi = c["lines"]
            nb = [n for n in text_units(repo_path, c["file"]) if lo <= n <= hi]
            report["minimizer"] = {
                "runs_used": budget.used, "units_before": units_before, "units_after": len(nb),
                "files_before": len(files), "files_after": 1,
                "proven_minimal": False, "budget_exhausted": res is None}
            if res is None:
                report["warnings"].append("run budget exhausted before the attribution could be confirmed")
            return
        report["warnings"].append(
            "attribution candidate was NOT confirmed (event persisted after removing it); "
            "falling back to delta debugging")

    # 2. delta debugging
    out = minimize(repo_path, files, analysis, task, run_once, budget, workdir)
    cul = culprit_from_units(out["kept"])
    if cul:
        cul["method"] = "ddmin"
        cul["confirmed"] = out["proven_minimal"]
    report["culprit"] = cul
    report["minimizer"] = {k: out[k] for k in ("runs_used", "units_before", "units_after",
                                               "files_before", "files_after",
                                               "proven_minimal", "budget_exhausted")}
    if out["stopped"] == "interaction":
        report["warnings"].append(
            "neither half alone reproduced the event: several parts are needed together, "
            "or the run is not reproducible. Reported set is the smallest found, not minimal.")
    if out["budget_exhausted"]:
        report["warnings"].append("run budget exhausted: reported set is the smallest found so far")


def main():
    ap = argparse.ArgumentParser(description="Igor scan")
    ap.add_argument("--repo", required=True)
    ap.add_argument("--task", default=DEFAULT_TASK)
    ap.add_argument("--adapter", default="gullible", choices=["test", "kiro", "bedrock", "gullible"])
    ap.add_argument("--runs-dir", default="runs")
    ap.add_argument("--run-id")
    ap.add_argument("--no-minimize", action="store_true")
    a = ap.parse_args()
    try:
        report = scan(a.repo, a.task, a.adapter, a.runs_dir, a.run_id,
                      minimize_culprit=not a.no_minimize)
    except (ScanBusy, ValueError) as exc:
        # IntakeError (bad/oversized URL) and ScanBusy are user-facing
        # errors, not tracebacks — print and exit 2.
        print(json.dumps({"error": str(exc)}), flush=True)
        return 2
    except FileNotFoundError as exc:
        print(json.dumps({"error": f"run folder unusable: {exc}"}), flush=True)
        return 3
    print(json.dumps(report, indent=2))
    # A HOSTILE verdict is a failure signal for CI: exit non-zero.
    return 1 if report.get("verdict") == HOSTILE else 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
