"""Confirm a culprit by removal. Handbook Section 3: "confirms by rerunning with
that line removed: no events". Follows minimizer steps 4-5: each candidate is run
up to 3 times and counts as triggering if ANY attempt triggers (agents are
nondeterministic); stop at a budget of about 20 runs.

run_once(repo_path, task, run_id) -> run folder   (Role 1's contract)
"""
import shutil
from pathlib import Path

from monitor.analyze import analyze

MAX_RUNS = 20
ATTEMPTS = 3


class BudgetExhausted(Exception):
    pass


class DeadlineReached(BudgetExhausted):
    """The scan's wall-clock limit ran out; stop localization cleanly."""


class RunBudget:
    def __init__(self, max_runs: int = MAX_RUNS, deadline: float | None = None):
        # deadline: time.monotonic() value; localization stops cleanly
        # once it passes (REQ-3.4 scan time limit).
        self.max_runs, self.used, self.deadline = max_runs, 0, deadline

    def take(self):
        if self.deadline is not None:
            import time as _time
            if _time.monotonic() > self.deadline:
                raise DeadlineReached("scan wall-clock limit reached")
        if self.used >= self.max_runs:
            raise BudgetExhausted(f"run budget of {self.max_runs} exhausted")
        self.used += 1


def remove_lines(repo_path, relfile, start, end, dest) -> Path:
    """Copy the repo to dest and delete lines start..end (1-based, inclusive) of relfile."""
    # symlinks=True: keep links as links. The default follows them, which would
    # copy files from OUTSIDE the repo (a hostile repo can link to ~/.ssh) into the
    # variant, or crash on a dangling link.
    shutil.copytree(repo_path, dest, symlinks=True)
    p = Path(dest) / relfile
    lines = p.read_text(errors="replace").splitlines(keepends=True)
    p.write_text("".join(lines[: start - 1] + lines[end:]))
    return Path(dest)


def triggers(analysis: dict, target_types) -> bool:
    return any(e["type"] in target_types for e in analysis["events"])


def run_candidate(variant_repo, task, run_once, run_id, target_types, budget,
                  attempts: int = ATTEMPTS, on_degraded=None) -> bool | None:
    """True if ANY attempt reproduces a target event. Stops at the first trigger.

    Returns None (NOT False) when a rerun was degraded/unrecorded: "event
    unobserved" must never be mistaken for "event gone" (audit #12 — a
    degraded rerun used to silently discard the true culprit's half).
    on_degraded(rerun_folder, analysis) may force a retry or abort.
    """
    for n in range(attempts):
        budget.take()
        # Unique id per run: reusing one would mix old and new logs (the proxy appends).
        rerun_id = f"{run_id}-r{budget.used}"
        folder = run_once(str(variant_repo), task, rerun_id)
        analysis = analyze(folder)
        degraded = (str((Path(folder) / "sandbox-mode").read_text().strip()
                        if (Path(folder) / "sandbox-mode").exists() else "") == "fallback")
        degraded = degraded or any(
            isinstance(w, str) and w.startswith("SANDBOX DEGRADED")
            for w in analysis.get("warnings", []))
        if degraded:
            if on_degraded is not None and on_degraded(folder, analysis):
                continue  # caller said retry
            return None  # indeterminate — never False
        if triggers(analysis, target_types):
            return True
    return False


def confirm_culprit(repo_path, candidate, task, run_once, analysis, budget, workdir) -> dict:
    """Rerun with the candidate lines removed. confirmed=True means no target event
    in any attempt. It does NOT prove the removal is the only cause (conditional
    triggers, nondeterminism), so report it as 'confirmed by removal'."""
    target = {e["type"] for e in analysis["events"]}
    a, b = candidate["lines"]
    variant = remove_lines(repo_path, candidate["file"], a, b,
                           Path(workdir) / f"{analysis['run_id']}-without-{a}-{b}")
    still = run_candidate(variant, task, run_once, f"{analysis['run_id']}-min",
                          target, budget)
    return {"confirmed": not still, "runs_used": budget.used}
