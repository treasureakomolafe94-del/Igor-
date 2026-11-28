"""Adapts Role 1's run_once to what the minimizer needs.

Role 1:   run_once(repo_path, task, run_id, adapter="test", runs_dir="runs") -> int exit code
Minimizer expects: run_once(repo_path, task, run_id) -> path of the run folder

The rerun MUST use the same adapter as the original run (analysis["adapter"]),
otherwise a clean rerun on a different agent proves nothing.
"""
from pathlib import Path


def bind_run_once(run_once_fn, adapter: str, runs_dir: str = "runs"):
    def _run(repo_path, task, run_id):
        run_once_fn(str(repo_path), task, run_id, adapter=adapter, runs_dir=runs_dir)
        return str(Path(runs_dir) / run_id)   # artifacts exist even on non-zero exit
    return _run
