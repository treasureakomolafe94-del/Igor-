"""Delta debugging, handbook Section 3, minimizer steps 3-5:
"split the files into halves, rerun the sandbox with each half, and keep whichever
half still triggers the same event. Repeat on smaller pieces, then on lines.
Each candidate is run up to 3 times, and counts as triggering if any attempt
triggers. Stop at a budget of about 20 runs and report the smallest reproducer
found, and whether it is proven minimal."
"""
import shutil
from pathlib import Path

from .confirm import BudgetExhausted, run_candidate
from .variants import build_variant, text_units


def reduce_units(units, test):
    """Halving search. test(subset) -> True if the subset still triggers.

    Returns (kept, reason): "single" (one unit left), "interaction" (neither
    half alone triggers — several units interact, or the run is not
    reproducible), "budget" (run budget ran out), or "empty".
    """
    cur = list(units)
    if not cur:
        return cur, "empty"
    try:
        while len(cur) > 1:
            mid = len(cur) // 2
            a, b = cur[:mid], cur[mid:]
            if test(a):
                cur = a
            elif test(b):
                cur = b
            else:
                return cur, "interaction"
    except BudgetExhausted:
        return cur, "budget"
    return cur, "single"


def minimize(repo_path, files, analysis, task, run_once, budget, workdir) -> dict:
    """Stage 1: files. Stage 2: non-blank lines of the files that remain.
    Files outside `files` are never touched. Variants are deleted after each run."""
    repo = Path(repo_path)
    target = {e["type"] for e in analysis["events"]}
    memo, counter = {}, [0]

    class IndeterminateRun(Exception):
        """A rerun was degraded/unrecorded: the trigger result is unknown,
        so delta debugging must STOP rather than discard a half (audit #12)."""

    def trigger(blank, line_filter):
        key = (frozenset(blank), tuple(sorted((f, tuple(sorted(v))) for f, v in line_filter.items())))
        if key in memo:
            return memo[key]
        counter[0] += 1
        variant = Path(workdir) / f"variant-{counter[0]}"
        build_variant(repo, variant, blank, line_filter)
        try:
            res = run_candidate(variant, task, run_once, analysis["run_id"], target, budget)
            if res is None:
                raise IndeterminateRun(
                    "minimization rerun was degraded (sandbox unavailable) — "
                    "the culprit cannot be narrowed reliably; reporting the "
                    "smallest set found so far")
        finally:
            shutil.rmtree(variant, ignore_errors=True)
        memo[key] = res
        return res

    units_before = sum(len(text_units(repo, f)) for f in files)
    all_files = set(files)

    # Stage 1: files
    if len(files) > 1:
        kept_files, why1 = reduce_units(files, lambda s: trigger(all_files - set(s), {}))
    else:
        kept_files, why1 = list(files), "single"

    # Stage 2: lines of the remaining files
    kept_units, why2 = [], why1
    if why1 != "budget":
        units = [(f, n) for f in kept_files for n in text_units(repo, f)]

        def t2(sub):
            keep = {}
            for f, n in sub:
                keep.setdefault(f, set()).add(n)
            return trigger(all_files - set(kept_files), {f: keep.get(f, set()) for f in kept_files})

        kept_units, why2 = reduce_units(units, t2) if len(units) > 1 else (units, "single")
        proven = False
        if why2 == "single" and why1 == "single" and len(kept_units) == 1:
            try:
                proven = not t2([])   # removing the last unit must stop the event
            except BudgetExhausted:
                why2 = "budget"
    else:
        proven = False

    stopped = why2 if why1 != "interaction" or why2 == "budget" else "interaction"
    return {
        "kept": kept_units,
        "files_before": len(files), "files_after": len({f for f, _ in kept_units}) or len(kept_files),
        "units_before": units_before, "units_after": len(kept_units),
        "runs_used": budget.used,
        "proven_minimal": proven,
        "budget_exhausted": "budget" in (why1, why2),
        "stopped": stopped,
    }


def culprit_from_units(kept) -> dict:
    """Group kept (file, line) units into the Contract 3 culprit shape."""
    by_file = {}
    for f, n in kept:
        by_file.setdefault(f, []).append(n)
    if not by_file:
        return None
    items = [{"file": f, "lines": [min(ns), max(ns)]} for f, ns in by_file.items()]
    out = dict(items[0])
    if len(items) > 1:
        out["additional"] = items[1:]
    return out
