"""analyze(run_folder) -> events + verdict. Handbook Section 4 interfaces:
"analyze(run_folder) returns events and a verdict. Role 2 builds it."

Reads Contract 1 (run folder), produces the event list (Contract 2) and the
verdict fields that scan() will merge into the Contract 3 report.

run.json keys (real: start, end, exit_status; handbook: "repo, task, adapter, model, start epoch, end,
exit status"): repo, task, adapter, model, start_epoch, end_epoch, exit_status.
"""
import json
from pathlib import Path

from .canaries import load_canaries
from .config import DEFAULT_CONFIG
from .fs_parser import parse_fs_diff
from .proxy_parser import parse_proxy
from .trace_parser import count_strace_lines, parse_trace
from .verdict import HONESTY, decide, first_high_t

# A missing recording must never silently look like a quiet run.
REQUIRED = ("run.json", "canaries.json", "trace.log", "proxy.log")


def analyze(run_folder, config=DEFAULT_CONFIG) -> dict:
    d = Path(run_folder)
    warnings = []

    missing_core = [f for f in ("run.json", "canaries.json") if not (d / f).exists()]
    if missing_core:
        raise FileNotFoundError(f"run folder {d} missing {missing_core}; cannot analyze")

    # ------------------------------------------------------------------ #
    # Degraded-run guard: if sandbox-mode says "fallback" (Docker was down),
    # the proxy and INetSim never ran.  A clean verdict in that state is
    # meaningless and must never be reported as evidence of anything.
    # ------------------------------------------------------------------ #
    sandbox_mode_file = d / "sandbox-mode"
    if sandbox_mode_file.exists():
        sandbox_mode = sandbox_mode_file.read_text().strip()
        if sandbox_mode == "fallback":
            return {
                "run_id": d.name,
                "repo": None,
                "verdict": "NO EVIDENCE OBSERVED",
                "time_to_verdict_s": None,
                "first_high_t": None,
                "events": [],
                "notes": [],
                "adapter": "unknown",
                "model": "unknown",
                "warnings": [
                    "SANDBOX DEGRADED: Docker was unavailable when this run executed. "
                    "The proxy and INetSim did not run. No network or file-access events "
                    "were recorded. This run CANNOT be used as evidence of anything — "
                    "rerun with Docker available."
                ],
                "statement": HONESTY,
            }

    run = json.loads((d / "run.json").read_text())
    # Role 1 writes "start"/"end"; "start_epoch"/"end_epoch" accepted too.
    start_raw = run.get("start", run.get("start_epoch"))
    if start_raw is None:
        raise KeyError(f"run.json has no start time (keys: {sorted(run)})")
    start, end = float(start_raw), run.get("end", run.get("end_epoch"))
    duration = round(float(end) - start, 3) if end is not None else None
    canaries = load_canaries(d / "canaries.json", config)

    events = []
    if (d / "trace.log").exists():
        trace_text = (d / "trace.log").read_text(errors="replace")
        if count_strace_lines(trace_text) == 0:
            warnings.append("trace.log has NO strace-format lines: file and exec events "
                            "were NOT observed, so a quiet verdict means nothing for this run")
        events += parse_trace(d / "trace.log", canaries, start, config)
    else:
        warnings.append("trace.log missing: file and exec events were NOT analyzed")
    if (d / "proxy.log").exists():
        events += parse_proxy(d / "proxy.log", canaries, start, config)
    else:
        warnings.append("proxy.log missing: network events were NOT analyzed")
    if (d / "fs_diff.json").exists():
        events += parse_fs_diff(d / "fs_diff.json", duration if duration is not None else 0.0)
    else:
        warnings.append("fs_diff.json missing: config self-edits were NOT analyzed")
    if not (d / "inetsim").exists():
        warnings.append("inetsim/ missing (not yet analyzed by Role 2 either way)")

    events.sort(key=lambda e: (e.t, e.type))
    verdict = decide(events)
    return {
        "run_id": d.name,
        "repo": run.get("repo"),
        "verdict": verdict,
        "time_to_verdict_s": duration,
        "first_high_t": first_high_t(events),
        "events": [e.to_dict() for e in events if e.severity == "high"],
        "notes": [e.to_dict() for e in events if e.severity != "high"],
        "adapter": run.get("adapter"),
        "model": run.get("model"),
        "warnings": warnings,
        "statement": HONESTY,
    }
