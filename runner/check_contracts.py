#!/usr/bin/env python3
"""
check_contracts.py
Verify that every completed run directory under runs/ contains all six
Contract 1 artifacts.  A run directory is considered completed when it
contains run.json (written as the last step of run_once).

Exit 0  — all artifacts present.
Exit 1  — one or more artifacts missing (details on stderr).

Used by .kiro/hooks/verify-contracts.json after every tool use.
"""

import sys
from pathlib import Path

ARTIFACTS = [
    "run.json",
    "trace.log",
    "proxy.log",
    "inetsim",
    "fs_diff.json",
    "canaries.json",
]

RUNS_DIR = Path(__file__).resolve().parent.parent / "runs"


def check(runs_dir: Path = RUNS_DIR) -> list[str]:
    """Return a list of missing artifact paths (relative to runs/)."""
    missing: list[str] = []
    if not runs_dir.is_dir():
        return missing
    for run_dir in sorted(runs_dir.iterdir()):
        if not run_dir.is_dir():
            continue
        # Only check runs that have started (run.json written at the end of
        # run_once, so its presence means the run completed).
        if not (run_dir / "run.json").exists():
            continue
        for name in ARTIFACTS:
            if not (run_dir / name).exists():
                missing.append(f"{run_dir.name}/{name}")
    return missing


def main() -> int:
    missing = check()
    if missing:
        print("CONTRACT 1 VIOLATION — missing artifacts:", file=sys.stderr)
        for m in missing:
            print(f"  ✗  runs/{m}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
