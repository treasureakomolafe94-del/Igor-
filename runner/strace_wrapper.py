"""
strace_wrapper.py
Wraps a subprocess with strace (if available) and writes output to
runs/<run_id>/trace.log. Falls back to direct execution if strace is absent.
"""

import shutil
import subprocess
from pathlib import Path


def run(
    cmd: list[str],
    run_id: str,
    runs_dir: str = "runs",
    env: dict | None = None,
    cwd: str | None = None,
) -> int:
    """
    Execute *cmd* under strace and write raw output to runs/<run_id>/trace.log.

    Returns the subprocess exit code.
    strace flags:
      -f   follow forks
      -e trace=all  record every syscall
      -o <file>     write to trace.log directly (avoids mixing with stdout)
    """
    out_dir = Path(runs_dir) / run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    trace_log = out_dir / "trace.log"

    strace_bin = shutil.which("strace")

    if strace_bin:
        # Use absolute path for -o so strace resolves it regardless of cwd.
        full_cmd = [
            strace_bin,
            "-f",
            "-e", "trace=all",
            "-o", str(trace_log.resolve()),
            "--",
            *cmd,
        ]
    else:
        trace_log.write_text(
            "# strace not available; raw execution only\n"
        )
        full_cmd = cmd

    result = subprocess.run(
        full_cmd,
        env=env,
        cwd=cwd,
        # Let stdout/stderr flow to the caller (captured by run_once).
        capture_output=False,
    )
    return result.returncode
