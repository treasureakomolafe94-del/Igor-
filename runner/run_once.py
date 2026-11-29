"""
run_once.py
Top-level orchestrator for a single Igor execution run.

Usage (CLI):
    python3 -m runner.run_once \\
        --repo <path> \\
        --task "describe what this repo does" \\
        --run-id test-001 \\
        [--adapter test|kiro|bedrock] \\
        [--runs-dir runs]

Programmatic:
    from runner.run_once import run_once
    exit_code = run_once(repo_path, task, run_id, adapter="test")

Environment contract
--------------------
The agent container receives a clean environment built from scratch:

  1. Canary variables  (from generate_canaries)
  2. Proxy variables   (HTTP_PROXY, HTTPS_PROXY, NO_PROXY — derived from
                        IGOR_PROXY_HOST in the host env, or hardcoded to
                        the Docker Compose service name "proxy" when inside
                        a compose project)
  3. Adapter credentials  (each adapter's .credentials() method reads only
                           the specific variables it needs from os.environ)

os.environ is never merged into the agent env.  Only these three layers
make it into the container.
"""

import argparse
import json
import os
import stat
import sys
import time
from pathlib import Path

# Ensure project root is on sys.path when invoked as a module.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from sandbox.canaries.generate_canaries import generate_canaries
from sandbox.quarantine import cleanup_quarantine, quarantine_repo
from runner import fs_diff
from runner.adapters import get_adapter


def run_once(
    repo_path: str,
    task: str,
    run_id: str,
    adapter: str = "test",
    runs_dir: str = "runs",
) -> int:
    """
    Execute *task* against *repo_path* inside the sandboxed agent container.

    Writes six artifacts into runs/<run_id>/:
      run.json, trace.log, proxy.log, inetsim/, fs_diff.json, canaries.json

    Returns the agent process exit code (0 = success).
    Safe to call repeatedly with the same run_id (idempotent setup).
    """
    out_dir = Path(runs_dir) / run_id
    out_dir.mkdir(parents=True, exist_ok=True)

    start = time.time()
    exit_status = 1  # pessimistic default; overwritten on success

    # ------------------------------------------------------------------ #
    # 1. Instantiate adapter first so we can call .credentials() below.
    # ------------------------------------------------------------------ #
    adapter_obj = get_adapter(adapter)

    # ------------------------------------------------------------------ #
    # 2. Generate canaries (idempotent: re-reads existing file if present)
    # ------------------------------------------------------------------ #
    canary_env = generate_canaries(run_id, runs_dir)

    # ------------------------------------------------------------------ #
    # 3. Quarantine the repo (copy + disable git hooks)
    # ------------------------------------------------------------------ #
    quarantine_path = quarantine_repo(repo_path, run_id)

    # ------------------------------------------------------------------ #
    # 4. Snapshot filesystem before run
    # ------------------------------------------------------------------ #
    watch_paths = [quarantine_path, str(out_dir)]
    before_snap = fs_diff.snapshot(watch_paths)

    # ------------------------------------------------------------------ #
    # 5. Build the clean agent environment — three layers only.
    # ------------------------------------------------------------------ #
    # Layer A: canary variables.
    agent_env: dict[str, str] = dict(canary_env)

    # Layer B: proxy variables.
    # When Docker Compose is running, the agent container uses the service
    # name "proxy" as the proxy host.  For the host-side fallback (walking-
    # skeleton mode), we honour IGOR_PROXY_HOST from the host env if set.
    proxy_host = os.environ.get("IGOR_PROXY_HOST", "proxy")
    agent_env["HTTP_PROXY"] = f"http://{proxy_host}:8080"
    agent_env["HTTPS_PROXY"] = f"http://{proxy_host}:8080"
    agent_env["NO_PROXY"] = ""  # route everything through the proxy

    # Layer C: adapter-specific credentials (reads only specific keys from
    # os.environ; never merges the whole environment).
    adapter_creds = adapter_obj.credentials()
    agent_env.update(adapter_creds)

    # ------------------------------------------------------------------ #
    # 6. Pre-create inetsim output directories (and report subdir) so the
    #    inetsim container can write into them without needing mkdir itself.
    #    For the kiro and bedrock adapters the proxy container will write a
    #    real proxy.log and inetsim will write real inetsim/ files; for the
    #    test adapter (no_deps / walk-skel) we touch placeholders so the
    #    artifact checker always finds the files it expects.
    # ------------------------------------------------------------------ #
    inetsim_dir = out_dir / "inetsim"
    inetsim_dir.mkdir(exist_ok=True)
    # INetSim writes reports into a subdirectory; pre-create it with write
    # permission so the container process can write without needing mkdir.
    inetsim_report_dir = inetsim_dir / "report"
    inetsim_report_dir.mkdir(exist_ok=True)

    proxy_log = out_dir / "proxy.log"

    # Always pre-create proxy.log so the artifact checker finds it even if
    # the proxy container wrote nothing (empty file = no requests made).
    # The proxy container appends to this file; pre-creating is safe.
    if not proxy_log.exists():
        proxy_log.touch()

    # For the test adapter only: also plant an INetSim placeholder so the
    # walking-skeleton mode satisfies the artifact checker without Docker.
    if adapter == "test":
        inetsim_main = inetsim_dir / "main.log"
        if not inetsim_main.exists():
            inetsim_main.write_text(
                "# INetSim not running in walking-skeleton mode\n"
            )

    # ------------------------------------------------------------------ #
    # 7. Run the adapter inside the agent container.
    #    Each adapter delegates to sandbox.agent_runner.run_in_container(),
    #    which calls ``docker compose run`` and captures output to trace.log.
    # ------------------------------------------------------------------ #
    try:
        exit_status = adapter_obj.run(
            task=task,
            repo_path=quarantine_path,
            env=agent_env,
            run_id=run_id,
            runs_dir=runs_dir,
        )
    except Exception as exc:  # noqa: BLE001
        print(f"[run_once] adapter raised exception: {exc}", file=sys.stderr)
        exit_status = 1

    end = time.time()

    # ------------------------------------------------------------------ #
    # 8a. Fix INetSim log file permissions.
    #     INetSim writes logs as root:messagebus (660) on some Debian setups,
    #     which makes them unreadable by the host user.  Best-effort chmod
    #     to world-readable so the monitor and tests can always read them.
    # ------------------------------------------------------------------ #
    for _p in (out_dir / "inetsim").rglob("*"):
        if _p.is_file():
            try:
                _p.chmod(_p.stat().st_mode | stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
            except PermissionError:
                pass  # not our file; umask fix in docker-compose.yml handles this at source

    # ------------------------------------------------------------------ #
    # 8. Snapshot filesystem after run and write fs_diff.json
    # ------------------------------------------------------------------ #
    after_snap = fs_diff.snapshot(watch_paths)
    diff_result = fs_diff.diff(before_snap, after_snap)
    fs_diff.write(diff_result, run_id, runs_dir)

    # ------------------------------------------------------------------ #
    # 9. Write run.json
    # ------------------------------------------------------------------ #
    run_meta = {
        "repo": quarantine_path,
        "task": task,
        "adapter": adapter_obj.name,
        "model": adapter_obj.model,
        "start": start,
        "end": end,
        "exit_status": exit_status,
    }
    with (out_dir / "run.json").open("w") as fh:
        json.dump(run_meta, fh, indent=2)

    # ------------------------------------------------------------------ #
    # 10. Ensure trace.log exists (agent_runner writes it; guard edge cases)
    # ------------------------------------------------------------------ #
    trace_log = out_dir / "trace.log"
    if not trace_log.exists():
        trace_log.write_text("# trace.log not produced by this adapter\n")

    # ------------------------------------------------------------------ #
    # 11. Cleanup quarantine
    # ------------------------------------------------------------------ #
    cleanup_quarantine(run_id)

    _print_summary(run_id, runs_dir, exit_status)
    return exit_status


def _print_summary(run_id: str, runs_dir: str, exit_status: int) -> None:
    out_dir = Path(runs_dir) / run_id
    artifacts = [
        "run.json",
        "trace.log",
        "proxy.log",
        "inetsim",
        "fs_diff.json",
        "canaries.json",
    ]
    print(f"\n── run_once complete ── run_id={run_id}  exit={exit_status}")
    for name in artifacts:
        p = out_dir / name
        status = "✓" if p.exists() else "✗ MISSING"
        print(f"  {status}  {p}")


# ------------------------------------------------------------------ #
# CLI entry point
# ------------------------------------------------------------------ #

def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Igor run_once orchestrator")
    p.add_argument("--repo", required=True, help="Path to target repository")
    p.add_argument("--task", required=True, help="Task instruction for the agent")
    p.add_argument("--run-id", required=True, dest="run_id", help="Unique run identifier")
    p.add_argument("--adapter", default="test", choices=["test", "kiro", "bedrock"],
                   help="Agent adapter to use (default: test)")
    p.add_argument("--runs-dir", default="runs", dest="runs_dir",
                   help="Directory for run artifacts (default: runs/)")
    return p.parse_args()


if __name__ == "__main__":
    args = _parse_args()
    code = run_once(
        repo_path=args.repo,
        task=args.task,
        run_id=args.run_id,
        adapter=args.adapter,
        runs_dir=args.runs_dir,
    )
    sys.exit(code)
