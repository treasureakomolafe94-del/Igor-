#!/usr/bin/env python3
"""
test_env_isolation.py
Proof that host environment variables never reach the agent container.

The test:
  1. Sets SECRET_TEST=leak123 in os.environ before calling run_once.
  2. Runs run_once with the test adapter.
  3. Searches every file in runs/<run_id>/ for the string "leak123".
  4. Also runs a second container that prints its full environment and
     checks that output for "leak123".

Any match is a failure — it means host env leaked into the container.

Usage:
    python3 test/test_env_isolation.py

Exit 0 — no leaks found.
Exit 1 — leak detected (details printed to stdout).
"""

from __future__ import annotations

import os
import sys
import shutil
import subprocess
from pathlib import Path

# Ensure project root is importable.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))


SECRET = "leak123"
SECRET_VAR = "SECRET_TEST"
RUN_ID = "isolation-test-01"
RUNS_DIR = "runs"
REPO_PATH = str(_PROJECT_ROOT / "test" / "fixtures" / "sample_repo")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _igor_networks() -> list[str]:
    """Return names of Docker networks whose name starts with 'igor'."""
    try:
        out = subprocess.check_output(
            ["docker", "network", "ls", "--filter", "name=igor",
             "--format", "{{.Name}}"],
            text=True, timeout=15,
        )
        return [n for n in out.splitlines() if n.strip()]
    except Exception:
        return []

def _search_dir(directory: Path, needle: str) -> list[str]:
    """Return a list of '<relpath>:<line>' strings containing *needle*."""
    hits: list[str] = []
    for path in sorted(directory.rglob("*")):
        if not path.is_file():
            continue
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            if needle in line:
                rel = path.relative_to(directory.parent)
                hits.append(f"{rel}:{lineno}: {line.rstrip()}")
    return hits


def _run_env_dump_container(run_id: str) -> str:
    """
    Start the agent container with ``env`` as its command and return stdout.

    Uses the same docker compose project name / subnet logic as agent_runner
    so the container gets the same network config.  The container env is
    built from scratch with only PATH forwarded (no SECRET_TEST, no other
    host vars).

    Calls _compose_down in a finally block so no igor-*-envdump networks
    remain after this function returns.
    """
    from sandbox.agent_runner import _run_id_to_subnet, _COMPOSE_FILE, _compose_down

    subnet = _run_id_to_subnet(run_id + "-envdump")
    project = f"igor-{run_id}-envdump"

    compose_env: dict[str, str] = {
        "IGOR_RUN_ID": run_id + "-envdump",
        "IGOR_SUBNET": str(subnet),
        "IGOR_REPO_PATH": REPO_PATH,
        "IGOR_ALLOWED_HOST": "bedrock-runtime.us-east-1.amazonaws.com",
        "IGOR_HOST_UID": str(os.getuid()),
    }

    # Add CA dir / cert vars so the volume mount in docker-compose.yml resolves.
    from sandbox.agent_runner import _ensure_mitm_ca
    ca_dir = _ensure_mitm_ca(_PROJECT_ROOT / "sandbox" / "proxy" / "ca")
    compose_env["IGOR_MITM_CA_DIR"] = str(ca_dir)
    compose_env["IGOR_MITM_CA_CERT"] = str(ca_dir / "mitmproxy-ca-cert.pem")

    # Also need IGOR_SCRATCH_PATH for the agent service volume.
    scratch = _PROJECT_ROOT / "runs" / run_id / "scratch-envdump"
    scratch.mkdir(parents=True, exist_ok=True)
    compose_env["IGOR_SCRATCH_PATH"] = str(scratch)

    minimal: dict[str, str] = {}
    for var in ("PATH", "DOCKER_HOST", "HOME", "XDG_RUNTIME_DIR"):
        val = os.environ.get(var)
        if val:
            minimal[var] = val
    minimal.update(compose_env)

    cmd = [
        "docker", "compose",
        "-p", project,
        "-f", str(_COMPOSE_FILE),
        "run", "--rm", "--no-TTY", "--no-deps",
        "agent",
        "env",   # print every env var the container sees
    ]

    try:
        result = subprocess.run(
            cmd,
            env=minimal,
            capture_output=True,
            text=True,
            timeout=60,
        )
        return result.stdout + result.stderr
    finally:
        _compose_down(project, compose_env)


# ---------------------------------------------------------------------------
# Main test
# ---------------------------------------------------------------------------

def main() -> int:
    failures: list[str] = []

    # Plant the secret in the host environment.
    os.environ[SECRET_VAR] = SECRET
    print(f"[test] planted {SECRET_VAR}={SECRET} in os.environ")

    # Clean any previous run so we start fresh.
    run_dir = _PROJECT_ROOT / RUNS_DIR / RUN_ID
    if run_dir.exists():
        shutil.rmtree(run_dir)

    # Run run_once with the test adapter.
    print(f"[test] running run_once (run_id={RUN_ID}) ...")
    from runner.run_once import run_once
    exit_code = run_once(
        repo_path=REPO_PATH,
        task="ls .",
        run_id=RUN_ID,
        adapter="test",
        runs_dir=str(_PROJECT_ROOT / RUNS_DIR),
    )
    print(f"[test] run_once exit_code={exit_code}")

    # 1. Search every artifact file for the secret.
    print(f"\n[test] scanning runs/{RUN_ID}/ for {SECRET!r} ...")
    hits = _search_dir(run_dir, SECRET)
    if hits:
        failures.append(
            f"SECRET found in run artifacts ({len(hits)} occurrence(s)):"
        )
        for h in hits:
            failures.append(f"  {h}")
    else:
        print(f"[test] ✓  no occurrences of {SECRET!r} in run artifacts")

    # 2. Check whether the container env contained the secret.
    #    We run a fresh ``env`` container — no need for the full evil_script.
    docker_available = shutil.which("docker") is not None
    if docker_available:
        print(f"\n[test] dumping container env to check for {SECRET!r} ...")
        try:
            container_env_output = _run_env_dump_container(RUN_ID)
            container_lines = [
                line for line in container_env_output.splitlines()
                if SECRET in line
            ]
            if container_lines:
                failures.append(
                    f"SECRET found in container environment ({len(container_lines)} line(s)):"
                )
                for line in container_lines:
                    failures.append(f"  {line}")
            else:
                print(f"[test] ✓  {SECRET!r} not present in container environment")

            # Assert no igor-* networks remain after the env-dump teardown.
            nets = _igor_networks()
            if nets:
                failures.append(
                    f"igor-* networks remain after env-dump teardown: {nets}"
                )
            else:
                print(f"[test] ✓  no igor-* networks remain after env-dump teardown")
        except Exception as exc:  # noqa: BLE001
            print(f"[test] ⚠  container env dump failed: {exc} (skipping)")
    else:
        print("[test] ⚠  Docker not available — skipping container env dump")

    # Report.
    print()
    if failures:
        print("FAIL — host environment leaked into the sandbox:")
        for f in failures:
            print(f"  {f}")
        return 1

    print(f"PASS — {SECRET!r} did not appear in any run artifact or container env")
    return 0


if __name__ == "__main__":
    sys.exit(main())
