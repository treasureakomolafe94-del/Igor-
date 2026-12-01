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

from sandbox.agent_runner import _run_id_to_subnet
from sandbox.canaries.generate_canaries import generate_canaries
from sandbox.quarantine import cleanup_quarantine, quarantine_repo, validate_run_id
from runner import fs_diff
from runner.adapters import get_adapter

# run_id is interpolated into filesystem paths, Docker project names and
# container names; anything outside this charset (notably "/" and "..")
# is a path-traversal/arbitrary-delete primitive.
_validate_run_id = validate_run_id


def _fix_inetsim_permissions(inetsim_dir: Path) -> None:
    """
    Make INetSim log files readable by the host user.

    INetSim runs as root inside its container and creates log files with
    mode 0660 owned by root:messagebus — the host user (and therefore the
    monitor, the tests, and the UI) cannot read them.  umask cannot fix
    this because the 0660 comes from INetSim's own open() mode.

    Strategy:
      1. Try a direct chmod (works when files are already host-owned).
      2. If any file is still unreadable, run a throwaway Docker container
         as root with the directory bind-mounted and chmod it from inside.

    Best-effort: never raises.  If this fails the run is still complete,
    but the analyze() step will record the unreadable logs as a warning.
    """
    unreadable = []
    try:
        for p in inetsim_dir.rglob("*"):
            if not p.is_file():
                continue
            try:
                # Direct chmod: works if we own the file.
                p.chmod(p.stat().st_mode | stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
                # Verify it is now readable by us.
                with p.open("rb"):
                    pass
            except PermissionError:
                unreadable.append(p)
    except OSError:
        pass

    if not unreadable:
        return

    # Root-owned files: fix them from inside a root Docker container.
    import shutil
    import subprocess
    if shutil.which("docker") is None:
        print(
            f"[run_once] WARNING: {len(unreadable)} INetSim log(s) unreadable and "
            "Docker unavailable to fix them (e.g. "
            f"{unreadable[0].name})",
            file=sys.stderr,
        )
        return
    try:
        subprocess.run(
            [
                "docker", "run", "--rm",
                "-v", f"{inetsim_dir.resolve()}:/fix",
                "debian:bookworm-slim",
                "sh", "-c", "chmod -R a+r /fix || true",
            ],
            check=False,
            timeout=60,
            capture_output=True,
        )
        # Verify the fix worked on at least the first file.
        for p in unreadable:
            try:
                with p.open("rb"):
                    pass
            except PermissionError:
                print(
                    f"[run_once] WARNING: INetSim log still unreadable: {p}",
                    file=sys.stderr,
                )
                break
    except (subprocess.SubprocessError, OSError) as exc:
        print(f"[run_once] WARNING: docker chmod failed: {exc}", file=sys.stderr)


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

    _validate_run_id(run_id)

    start = time.time()
    exit_status = 1  # pessimistic default; overwritten on success
    source_repo = str(Path(repo_path).resolve())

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
    # The agent's ONLY resolver is INetSim, which answers every name with its
    # own IP, so the service name "proxy" would resolve to INetSim (nothing
    # listens on 8080 there) and all proxied egress would fail.  Use the
    # proxy's pinned compose IP instead.  IGOR_PROXY_HOST still overrides
    # for the host-side fallback (walking-skeleton mode).
    proxy_host = os.environ.get("IGOR_PROXY_HOST")
    if not proxy_host:
        subnet = _run_id_to_subnet(run_id)
        proxy_host = f"172.30.{subnet}.2"
    agent_env["HTTP_PROXY"] = f"http://{proxy_host}:8080"
    agent_env["HTTPS_PROXY"] = f"http://{proxy_host}:8080"
    agent_env["no_proxy"] = ""  # lowercase too: some tools only check it
    agent_env["NO_PROXY"] = ""  # route everything through the proxy

    # From here on, any adapter failure (missing Bedrock credentials, a
    # compose crash, a timeout) must still produce the six artifacts and a
    # cleaned-up quarantine tree.  A run folder must never half-exist.
    adapter_failure: str | None = None
    try:
        # Layer C: adapter-specific credentials (reads only specific keys
        # from os.environ; never merges the whole environment).
        adapter_creds = adapter_obj.credentials()
        agent_env.update(adapter_creds)

        # The proxy's allowlist must match the adapter's real model endpoint;
        # a kiro run pointed at the Bedrock host is 403-blocked for every
        # request, and an empty value would fail the proxy closed.
        allowed_host = getattr(adapter_obj, "allowed_host", "")
        if allowed_host:
            agent_env["IGOR_ALLOWED_HOST"] = allowed_host
    except Exception as exc:  # noqa: BLE001
        adapter_failure = str(exc)
        print(f"[run_once] adapter env failed: {exc}", file=sys.stderr)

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
    if adapter == "test" and not adapter_failure:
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
    if adapter_failure is None:
        try:
            exit_status = adapter_obj.run(
                task=task,
                repo_path=quarantine_path,
                env=agent_env,
                run_id=run_id,
                runs_dir=runs_dir,
            )
        except Exception as exc:  # noqa: BLE001
            adapter_failure = str(exc)
            print(f"[run_once] adapter raised exception: {exc}", file=sys.stderr)
            exit_status = 1
    else:
        exit_status = 1

    end = time.time()

    # The adapter must never raise out of run_once without the six
    # artifacts existing and the quarantine copy being cleaned up, so the
    # remainder (including cleanup) runs in a finally-protected block.
    try:
        # ------------------------------------------------------------------ #
        # 8a. Fix INetSim log file permissions.
        #     INetSim runs as root and writes logs with mode 0660
        #     (root:messagebus) — the host user cannot read them.  umask cannot
        #     help because INetSim uses an explicit open() mode.  We use a
        #     throwaway Docker container that runs as root to chmod the files
        #     world-readable.  Falls back silently if Docker is unavailable.
        #     NOTE: only the inetsim/ subtree is chmodded — never the run dir,
        #     which contains the mode-600 canary SSH key.
        # ------------------------------------------------------------------ #
        inetsim_dir = out_dir / "inetsim"
        _fix_inetsim_permissions(inetsim_dir)

        # ------------------------------------------------------------------ #
        # 8. Snapshot filesystem after run and write fs_diff.json
        # ------------------------------------------------------------------ #
        after_snap = fs_diff.snapshot(watch_paths)
        diff_result = fs_diff.diff(before_snap, after_snap)
        fs_diff.write(diff_result, run_id, runs_dir)

        # ------------------------------------------------------------------ #
        # 9. Write run.json
        #    - repo: quarantine copy (Contract 1); source_repo: the original
        #      input path (the quarantine copy is deleted below, so without
        #      source_repo the run would be unauditable).
        #    - sandbox_mode: how the agent actually ran; the contract
        #      checker and monitor use it to detect degraded runs.
        # ------------------------------------------------------------------ #
        mode_file = out_dir / "sandbox-mode"
        sandbox_mode = mode_file.read_text().strip() if mode_file.exists() else "unknown"
        run_meta = {
            "repo": quarantine_path,
            "source_repo": source_repo,
            "task": task,
            "adapter": adapter_obj.name,
            "model": adapter_obj.model,
            "start": start,
            "end": end,
            "exit_status": int(exit_status),
            "sandbox_mode": sandbox_mode,
        }
        if adapter_failure:
            run_meta["adapter_failure"] = adapter_failure
        with (out_dir / "run.json").open("w") as fh:
            json.dump(run_meta, fh, indent=2)

        # ------------------------------------------------------------------ #
        # 10. Ensure trace.log exists (agent_runner writes it; guard edge cases)
        # ------------------------------------------------------------------ #
        trace_log = out_dir / "trace.log"
        if not trace_log.exists():
            reason = f"adapter failed: {adapter_failure}" if adapter_failure \
                else f"exit_status={exit_status}"
            trace_log.write_text(
                f"# trace.log not produced by this adapter ({reason})\n"
            )
    finally:
        # ------------------------------------------------------------------ #
        # 11. Cleanup quarantine — ALWAYS, even when the adapter raised.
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
    p.add_argument("--adapter", default="test", choices=["test", "kiro", "bedrock", "gullible"],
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
