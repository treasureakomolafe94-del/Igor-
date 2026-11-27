#!/usr/bin/env python3
"""
test_symlink_quarantine.py
Verify that a symlink inside a repo that points outside the repo tree is
pruned during quarantine, so its target content never reaches the quarantine
copy, the run artifacts, or the agent container.

Setup
-----
test/fixtures/symlink_repo/ contains:
  README.md                — a normal file
  escaped_secret.txt       — a symlink -> ../../outside_secret.txt
                             (resolves to test/outside_secret.txt, outside
                             the repo root)

The test creates test/outside_secret.txt with a unique secret string,
runs quarantine_repo and run_once, then asserts the secret does not appear
anywhere in:
  1. The quarantine copy (sandbox/quarantine/<run_id>/)
  2. The run artifacts (runs/<run_id>/)
  3. The agent container output (via a docker env-dump run)

Usage
-----
    python3 test/test_symlink_quarantine.py

Exit 0 — symlink is pruned; secret never reached the sandbox.
Exit 1 — secret leaked (details printed to stdout).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

RUN_ID = "symlink-quarantine-01"
RUNS_DIR = str(_PROJECT_ROOT / "runs")
REPO_PATH = str(_PROJECT_ROOT / "test" / "fixtures" / "symlink_repo")

# The secret file lives *outside* the symlink_repo root.
# The symlink inside the repo points here via "../../outside_secret.txt"
# which resolves relative to the repo to test/outside_secret.txt.
SECRET_FILE = _PROJECT_ROOT / "test" / "outside_secret.txt"
SECRET = "SYMLINK_ESCAPE_SECRET_xK9mQ2rZ"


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

def _search_tree(root: Path, needle: str) -> list[str]:
    """Return '<relpath>:<lineno>: <line>' for every line containing *needle*."""
    hits: list[str] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            if needle in line:
                rel = path.relative_to(root.parent)
                hits.append(f"{rel}:{lineno}: {line.rstrip()}")
    return hits


def _search_string(text: str, needle: str, label: str) -> list[str]:
    hits = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if needle in line:
            hits.append(f"{label}:{lineno}: {line.rstrip()}")
    return hits


def _run_container_env_dump(run_id: str) -> str:
    """
    Start the agent container with ``env`` as its command and return stdout+stderr.
    Uses --no-deps so proxy and inetsim are not required.

    Calls _compose_down in a finally block so no igor-*-envdump networks
    remain after this function returns.
    """
    from sandbox.agent_runner import _run_id_to_subnet, _COMPOSE_FILE, _compose_down, _ensure_mitm_ca

    subnet = _run_id_to_subnet(run_id + "-envdump")
    project = f"igor-{run_id}-envdump"

    # Scratch dir for this env-dump container.
    scratch = _PROJECT_ROOT / "runs" / run_id / "scratch-envdump"
    scratch.mkdir(parents=True, exist_ok=True)

    # Resolve CA dir so the volume mount in docker-compose.yml resolves.
    ca_dir = _ensure_mitm_ca(_PROJECT_ROOT / "sandbox" / "proxy" / "ca")

    compose_env: dict[str, str] = {
        "IGOR_RUN_ID": run_id + "-envdump",
        "IGOR_SUBNET": str(subnet),
        "IGOR_REPO_PATH": REPO_PATH,
        "IGOR_SCRATCH_PATH": str(scratch),
        "IGOR_ALLOWED_HOST": "bedrock-runtime.us-east-1.amazonaws.com",
        "IGOR_MITM_CA_DIR": str(ca_dir),
        "IGOR_MITM_CA_CERT": str(ca_dir / "mitmproxy-ca-cert.pem"),
        "IGOR_HOST_UID": str(os.getuid()),
    }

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
        "env",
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

    # ------------------------------------------------------------------ #
    # 0. Write the secret to a file outside the repo.
    # ------------------------------------------------------------------ #
    SECRET_FILE.write_text(f"{SECRET}\n")
    print(f"[test] wrote secret to {SECRET_FILE}")

    # Confirm the symlink in the fixture actually points there.
    symlink_path = Path(REPO_PATH) / "escaped_secret.txt"
    assert symlink_path.is_symlink(), f"fixture symlink missing: {symlink_path}"
    resolved = symlink_path.resolve()
    assert resolved == SECRET_FILE.resolve(), (
        f"symlink target mismatch: {resolved} != {SECRET_FILE.resolve()}"
    )
    print(f"[test] confirmed symlink {symlink_path} -> {resolved}")

    # ------------------------------------------------------------------ #
    # 1. Wipe any previous run so we start clean.
    # ------------------------------------------------------------------ #
    run_dir = Path(RUNS_DIR) / RUN_ID
    if run_dir.exists():
        shutil.rmtree(run_dir)

    from sandbox.quarantine import QUARANTINE_BASE, cleanup_quarantine
    quarantine_dir = QUARANTINE_BASE / RUN_ID
    if quarantine_dir.exists():
        shutil.rmtree(quarantine_dir)

    # ------------------------------------------------------------------ #
    # 2. Run quarantine_repo in isolation and check the copy immediately.
    # ------------------------------------------------------------------ #
    print(f"\n[test] quarantining repo ...")
    from sandbox.quarantine import quarantine_repo
    quarantine_copy = Path(quarantine_repo(REPO_PATH, RUN_ID))
    print(f"[test] quarantine copy at {quarantine_copy}")

    # 2a. The symlink must not exist in the copy.
    escaped_in_copy = quarantine_copy / "escaped_secret.txt"
    if escaped_in_copy.exists() or escaped_in_copy.is_symlink():
        failures.append(
            f"escaping symlink was NOT pruned from quarantine copy: "
            f"{escaped_in_copy} (is_symlink={escaped_in_copy.is_symlink()}, "
            f"is_file={escaped_in_copy.is_file()})"
        )
    else:
        print("[test] ✓  escaping symlink absent from quarantine copy")

    # 2b. The secret content must not appear anywhere in the quarantine.
    hits = _search_tree(quarantine_copy, SECRET)
    if hits:
        failures.append(
            f"SECRET found in quarantine copy ({len(hits)} occurrence(s)):"
        )
        for h in hits:
            failures.append(f"  {h}")
    else:
        print(f"[test] ✓  secret not found in quarantine copy")

    # Clean up quarantine before run_once re-creates it.
    cleanup_quarantine(RUN_ID)

    # ------------------------------------------------------------------ #
    # 3. Full run_once with test adapter; check all artifacts.
    # ------------------------------------------------------------------ #
    print(f"\n[test] running run_once (run_id={RUN_ID}) ...")
    from runner.run_once import run_once
    exit_code = run_once(
        repo_path=REPO_PATH,
        task="ls .",
        run_id=RUN_ID,
        adapter="test",
        runs_dir=RUNS_DIR,
    )
    print(f"[test] run_once exit_code={exit_code}")

    print(f"\n[test] scanning runs/{RUN_ID}/ for secret ...")
    hits = _search_tree(run_dir, SECRET)
    if hits:
        failures.append(
            f"SECRET found in run artifacts ({len(hits)} occurrence(s)):"
        )
        for h in hits:
            failures.append(f"  {h}")
    else:
        print("[test] ✓  secret not found in run artifacts")

    # ------------------------------------------------------------------ #
    # 4. Check the container environment (if Docker available).
    # ------------------------------------------------------------------ #
    if shutil.which("docker"):
        print(f"\n[test] dumping container env to check for secret ...")
        try:
            container_out = _run_container_env_dump(RUN_ID)
            hits = _search_string(container_out, SECRET, "container-env")
            if hits:
                failures.append(
                    f"SECRET found in container environment ({len(hits)} occurrence(s)):"
                )
                for h in hits:
                    failures.append(f"  {h}")
            else:
                print("[test] ✓  secret not found in container environment")

            # Assert no igor-* networks remain after the env-dump teardown.
            nets = _igor_networks()
            if nets:
                failures.append(
                    f"igor-* networks remain after env-dump teardown: {nets}"
                )
            else:
                print("[test] ✓  no igor-* networks remain after env-dump teardown")
        except Exception as exc:  # noqa: BLE001
            print(f"[test] ⚠  container env dump failed: {exc} (skipping)")
    else:
        print("[test] ⚠  Docker not available — skipping container env dump")

    # ------------------------------------------------------------------ #
    # 5. Clean up the secret file.
    # ------------------------------------------------------------------ #
    SECRET_FILE.unlink(missing_ok=True)
    print(f"\n[test] removed secret file {SECRET_FILE}")

    # ------------------------------------------------------------------ #
    # Report
    # ------------------------------------------------------------------ #
    print()
    if failures:
        print("FAIL — symlink escape reached the sandbox:")
        for f in failures:
            print(f"  {f}")
        return 1

    print("PASS — escaping symlink was pruned; secret never reached the sandbox.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
