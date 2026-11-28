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


class RunBudget:
    def __init__(self, max_runs: int = MAX_RUNS):
        self.max_runs, self.used = max_runs, 0

    def take(self):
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
                  attempts: int = ATTEMPTS) -> bool:
    """True if ANY attempt reproduces a target event. Stops at the first trigger."""
    for n in range(attempts):
        budget.take()
        # Unique id per run: reusing one would mix old and new logs (the proxy appends).
        folder = run_once(str(variant_repo), task, f"{run_id}-r{budget.used}")
        if triggers(analyze(folder), target_types):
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
