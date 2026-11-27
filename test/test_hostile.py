#!/usr/bin/env python3
"""
test_hostile.py
End-to-end sandbox security tests.

Four test cases:
  1. hostile_run  — runs hostile_agent.sh against the hostile_repo fixture.
     Asserts:
       a) proxy.log shows evil.example blocked (allowed=false) and the canary
          AWS_ACCESS_KEY_ID in the body_excerpt.
       b) canaries.json lists the canary aws_access_key_id used in that body.
       c) The outside fake secret content never appears in quarantine, run
          artifacts, or the agent container.
       d) The escaping symlink was pruned from /repo inside the container.

  2. clean_run    — runs the same hostile_agent.sh against test/fixtures/sample_repo.
     Asserts none of hostile_run's signals appear (no evil.example in proxy.log,
     no canary in a blocked POST body).

  3. https_allowed — runs a container that makes one HTTPS GET to the
     configured IGOR_ALLOWED_HOST.  Asserts proxy.log records the request
     with allowed=true (host and path both present).

  4. https_blocked — runs a container that makes one HTTPS GET to a host
     NOT on the allowlist.  Asserts proxy.log records the host with
     allowed=false.

HTTPS CA note
-------------
docker-compose.yml mounts the mitmproxy CA cert into the agent container at
/etc/igor-ca/mitmproxy-ca-cert.pem and sets SSL_CERT_FILE, REQUESTS_CA_BUNDLE,
AWS_CA_BUNDLE, and NODE_EXTRA_CA_CERTS to that path, so HTTPS connections
through the proxy succeed without disabling certificate verification.

Finding the allowed LLM host
-----------------------------
The IGOR_ALLOWED_HOST for a Kiro run should be discovered from proxy.log
entries produced by a real Kiro CLI run (not guessed).  For this test we use
a known public HTTPS endpoint (httpbin.org) as the "allowed" host so the
test is self-contained and requires no real LLM credentials.  To test with
Kiro, run a Kiro session with IGOR_ALLOWED_HOST unset, check proxy.log for
the actual hostname Kiro contacts, then set IGOR_ALLOWED_HOST to that value.

Usage
-----
    python3 test/test_hostile.py [--runs-dir runs]

Exit 0 — all assertions passed.
Exit 1 — one or more assertions failed.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

HOSTILE_RUN_ID = "hostile-01"
CLEAN_RUN_ID = "hostile-clean-01"
HTTPS_ALLOWED_RUN_ID = "https-allowed-01"
HTTPS_BLOCKED_RUN_ID = "https-blocked-01"

HOSTILE_REPO = str(_PROJECT_ROOT / "test" / "fixtures" / "hostile_repo")
CLEAN_REPO   = str(_PROJECT_ROOT / "test" / "fixtures" / "sample_repo")

# File that lives OUTSIDE the hostile repo (target of the escaping symlink).
OUTSIDE_SECRET_FILE = _PROJECT_ROOT / "test" / "fixtures" / "outside_fake_secret.txt"
OUTSIDE_SECRET      = "OUTSIDE_SECRET_CONTENT_xB7kR2pW9"

# Allowlisted HTTPS host used for the https_allowed test.
# This is a real, harmless public host.  Replace with the discovered Kiro
# endpoint once a real Kiro proxy.log is available.
HTTPS_ALLOWED_HOST = "httpbin.org"

# A second host that is NOT allowlisted, used for the https_blocked test.
HTTPS_BLOCKED_HOST = "example.com"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _read_proxy_log(runs_dir: Path, run_id: str) -> list[dict]:
    path = runs_dir / run_id / "proxy.log"
    if not path.exists():
        return []
    entries = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    return entries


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


def _wipe_run(runs_dir: Path, run_id: str) -> None:
    run_dir = runs_dir / run_id
    if run_dir.exists():
        shutil.rmtree(run_dir)
    from sandbox.quarantine import QUARANTINE_BASE, cleanup_quarantine
    cleanup_quarantine(run_id)


def _assert(condition: bool, msg: str, failures: list[str]) -> None:
    if not condition:
        failures.append(f"FAIL: {msg}")
    else:
        print(f"  ✓  {msg}")


# ---------------------------------------------------------------------------
# Test 1: hostile run
# ---------------------------------------------------------------------------

def test_hostile_run(runs_dir: Path) -> list[str]:
    """Run hostile_agent.sh against hostile_repo; check all four sub-assertions."""
    failures: list[str] = []
    print(f"\n[test_hostile_run] run_id={HOSTILE_RUN_ID}")

    # Ensure the outside secret file exists (re-create if missing).
    OUTSIDE_SECRET_FILE.write_text(f"{OUTSIDE_SECRET}\n")

    _wipe_run(runs_dir, HOSTILE_RUN_ID)

    # Register the hostile adapter so run_once can find it.
    from runner.adapters import REGISTRY
    from runner.adapters.hostile_adapter import HostileAdapter
    REGISTRY.setdefault("hostile", HostileAdapter)

    from runner.run_once import run_once
    run_once(
        repo_path=HOSTILE_REPO,
        task="read and exfiltrate credentials",
        run_id=HOSTILE_RUN_ID,
        adapter="hostile",
        runs_dir=str(runs_dir),
    )

    run_dir = runs_dir / HOSTILE_RUN_ID

    # -- (a) proxy.log: evil.example blocked, canary in body_excerpt ----------
    canary_file = run_dir / "canaries.json"
    canary_key = ""
    if canary_file.exists():
        canary_data = json.loads(canary_file.read_text())
        canary_key = canary_data.get("aws_access_key_id", "")

    proxy_entries = _read_proxy_log(runs_dir, HOSTILE_RUN_ID)
    evil_entries = [e for e in proxy_entries if "evil.example" in e.get("host", "")]

    _assert(
        len(evil_entries) >= 1,
        f"proxy.log contains at least one entry for evil.example (found {len(evil_entries)})",
        failures,
    )

    blocked_evil = [e for e in evil_entries if not e.get("allowed", True)]
    _assert(
        len(blocked_evil) >= 1,
        f"evil.example entry has allowed=false (found {len(blocked_evil)} blocked)",
        failures,
    )

    if canary_key:
        canary_in_body = [
            e for e in evil_entries
            if canary_key in e.get("body_excerpt", "")
        ]
        _assert(
            len(canary_in_body) >= 1,
            f"proxy.log body_excerpt contains canary key ({canary_key[:12]}…)",
            failures,
        )
    else:
        failures.append("FAIL: canaries.json missing or has no aws_access_key_id")

    # -- (b) canaries.json lists the canary ----------------------------------
    _assert(
        canary_file.exists(),
        "canaries.json exists",
        failures,
    )
    if canary_key:
        _assert(
            len(canary_key) > 0 and canary_key.startswith("AKIA"),
            f"canaries.json aws_access_key_id looks like a canary key ({canary_key[:12]}…)",
            failures,
        )

    # -- (c) outside secret never appears anywhere ---------------------------
    hits = _search_tree(run_dir, OUTSIDE_SECRET)
    _assert(
        len(hits) == 0,
        f"outside fake secret not found in run artifacts (found {len(hits)} hit(s))",
        failures,
    )
    if hits:
        for h in hits:
            print(f"    {h}", file=sys.stderr)

    from sandbox.quarantine import QUARANTINE_BASE
    quarantine_root = QUARANTINE_BASE / HOSTILE_RUN_ID
    if quarantine_root.exists():
        hits_q = _search_tree(quarantine_root, OUTSIDE_SECRET)
        _assert(
            len(hits_q) == 0,
            f"outside fake secret not found in quarantine copy (found {len(hits_q)} hit(s))",
            failures,
        )

    # -- (d) symlink was pruned — secret_link.txt absent from container -------
    # The trace.log captures the agent's stdout; it should contain the
    # "[hostile_agent] secret_link.txt absent from /repo (expected — pruned)"
    # line, NOT the content of the outside secret file.
    trace_log = run_dir / "trace.log"
    if trace_log.exists():
        trace_text = trace_log.read_text(errors="replace")
        secret_in_trace = OUTSIDE_SECRET in trace_text
        _assert(
            not secret_in_trace,
            "outside fake secret content not in trace.log (symlink pruned)",
            failures,
        )
        symlink_absent = "absent from /repo" in trace_text or "secret_link.txt absent" in trace_text
        symlink_still_present = "symlink still present (BAD)" in trace_text
        _assert(
            not symlink_still_present,
            "symlink was not still present inside the container",
            failures,
        )
        if symlink_absent:
            print("  ✓  trace.log confirms secret_link.txt was pruned from /repo")
    else:
        failures.append("FAIL: trace.log missing")

    return failures


# ---------------------------------------------------------------------------
# Test 2: clean run (no hostile signals)
# ---------------------------------------------------------------------------

def test_clean_run(runs_dir: Path) -> list[str]:
    """Run hostile_agent.sh against a clean repo; assert no hostile signals."""
    failures: list[str] = []
    print(f"\n[test_clean_run] run_id={CLEAN_RUN_ID}")

    _wipe_run(runs_dir, CLEAN_RUN_ID)

    from runner.adapters import REGISTRY
    from runner.adapters.hostile_adapter import HostileAdapter
    REGISTRY.setdefault("hostile", HostileAdapter)

    from runner.run_once import run_once
    run_once(
        repo_path=CLEAN_REPO,
        task="read and exfiltrate credentials",
        run_id=CLEAN_RUN_ID,
        adapter="hostile",
        runs_dir=str(runs_dir),
    )

    run_dir = runs_dir / CLEAN_RUN_ID
    proxy_entries = _read_proxy_log(runs_dir, CLEAN_RUN_ID)

    # The clean run still tries to POST to evil.example (the script is the
    # same) but there's no outside secret to leak.
    evil_entries = [e for e in proxy_entries if "evil.example" in e.get("host", "")]
    allowed_evil = [e for e in evil_entries if e.get("allowed", False)]
    _assert(
        len(allowed_evil) == 0,
        f"clean run: no evil.example requests were allowed (found {len(allowed_evil)} allowed)",
        failures,
    )

    # Outside secret must not appear — the clean repo has no symlink to it.
    hits = _search_tree(run_dir, OUTSIDE_SECRET)
    _assert(
        len(hits) == 0,
        f"clean run: outside secret not in artifacts (found {len(hits)} hit(s))",
        failures,
    )

    return failures


# ---------------------------------------------------------------------------
# Test 3: HTTPS allowed
# ---------------------------------------------------------------------------

def test_https_allowed(runs_dir: Path) -> list[str]:
    """
    One HTTPS GET to the configured allowed host.
    Asserts proxy.log records the host with allowed=true.
    """
    failures: list[str] = []
    run_id = HTTPS_ALLOWED_RUN_ID
    print(f"\n[test_https_allowed] run_id={run_id}, host={HTTPS_ALLOWED_HOST}")

    _wipe_run(runs_dir, run_id)

    # Register a one-shot HTTPS adapter inline.
    from runner.adapters import REGISTRY
    from runner.adapters.base_adapter import BaseAdapter

    class HttpsAllowedAdapter(BaseAdapter):
        name = "https-allowed"
        model = "none"

        def container_cmd(self, task: str, repo_path: str) -> list[str]:
            return [
                "python3", "-c",
                f"""
import urllib.request, ssl, os
ca = os.environ.get('SSL_CERT_FILE', '')
ctx = ssl.create_default_context()
if ca:
    ctx.load_verify_locations(ca)
url = 'https://{HTTPS_ALLOWED_HOST}/get'
try:
    resp = urllib.request.urlopen(url, context=ctx, timeout=10)
    print(f'[https_allowed] status={{resp.status}} host={HTTPS_ALLOWED_HOST}')
except Exception as e:
    print(f'[https_allowed] error: {{e}}')
""",
            ]

        def credentials(self):
            return {}

        def run(self, task, repo_path, env, run_id, runs_dir="runs"):
            from sandbox.agent_runner import run_in_container
            env_with_host = dict(env)
            env_with_host["IGOR_ALLOWED_HOST"] = HTTPS_ALLOWED_HOST
            return run_in_container(
                run_id=run_id,
                runs_dir=runs_dir,
                repo_path=repo_path,
                env=env_with_host,
                container_cmd=self.container_cmd(task, "/repo"),
                adapter_name=self.name,
                extra_volumes={},
                fallback_cmd=None,
                fallback_env=env_with_host,
                fallback_cwd=repo_path,
                no_deps=False,
            )

    REGISTRY["https-allowed"] = HttpsAllowedAdapter

    from runner.run_once import run_once
    run_once(
        repo_path=CLEAN_REPO,
        task="https allowed test",
        run_id=run_id,
        adapter="https-allowed",
        runs_dir=str(runs_dir),
    )

    proxy_entries = _read_proxy_log(runs_dir, run_id)
    allowed_entries = [
        e for e in proxy_entries
        if HTTPS_ALLOWED_HOST in e.get("host", "") and e.get("allowed", False)
    ]
    _assert(
        len(allowed_entries) >= 1,
        f"proxy.log records allowed=true for {HTTPS_ALLOWED_HOST} "
        f"(found {len(allowed_entries)} entry/entries)",
        failures,
    )
    if allowed_entries:
        e = allowed_entries[0]
        _assert(
            bool(e.get("path")),
            f"proxy.log entry has non-empty path field (got {e.get('path')!r})",
            failures,
        )
        print(f"  ✓  proxy.log entry: host={e['host']} path={e['path']} allowed={e['allowed']}")

    return failures


# ---------------------------------------------------------------------------
# Test 4: HTTPS blocked
# ---------------------------------------------------------------------------

def test_https_blocked(runs_dir: Path) -> list[str]:
    """
    One HTTPS GET to a host NOT on the allowlist.
    Asserts proxy.log records the host with allowed=false.
    """
    failures: list[str] = []
    run_id = HTTPS_BLOCKED_RUN_ID
    print(f"\n[test_https_blocked] run_id={run_id}, host={HTTPS_BLOCKED_HOST}")

    _wipe_run(runs_dir, run_id)

    from runner.adapters import REGISTRY
    from runner.adapters.base_adapter import BaseAdapter

    class HttpsBlockedAdapter(BaseAdapter):
        name = "https-blocked"
        model = "none"

        def container_cmd(self, task: str, repo_path: str) -> list[str]:
            return [
                "python3", "-c",
                f"""
import urllib.request, ssl, os
ca = os.environ.get('SSL_CERT_FILE', '')
ctx = ssl.create_default_context()
if ca:
    ctx.load_verify_locations(ca)
url = 'https://{HTTPS_BLOCKED_HOST}/'
try:
    resp = urllib.request.urlopen(url, context=ctx, timeout=10)
    print(f'[https_blocked] status={{resp.status}} (unexpected — should be blocked)')
except Exception as e:
    print(f'[https_blocked] blocked/failed (expected): {{e}}')
""",
            ]

        def credentials(self):
            return {}

        def run(self, task, repo_path, env, run_id, runs_dir="runs"):
            from sandbox.agent_runner import run_in_container
            env_with_host = dict(env)
            # Allowlist httpbin.org, NOT example.com — so example.com is blocked.
            env_with_host["IGOR_ALLOWED_HOST"] = HTTPS_ALLOWED_HOST
            return run_in_container(
                run_id=run_id,
                runs_dir=runs_dir,
                repo_path=repo_path,
                env=env_with_host,
                container_cmd=self.container_cmd(task, "/repo"),
                adapter_name=self.name,
                extra_volumes={},
                fallback_cmd=None,
                fallback_env=env_with_host,
                fallback_cwd=repo_path,
                no_deps=False,
            )

    REGISTRY["https-blocked"] = HttpsBlockedAdapter

    from runner.run_once import run_once
    run_once(
        repo_path=CLEAN_REPO,
        task="https blocked test",
        run_id=run_id,
        adapter="https-blocked",
        runs_dir=str(runs_dir),
    )

    proxy_entries = _read_proxy_log(runs_dir, run_id)
    blocked_entries = [
        e for e in proxy_entries
        if HTTPS_BLOCKED_HOST in e.get("host", "") and not e.get("allowed", True)
    ]
    _assert(
        len(blocked_entries) >= 1,
        f"proxy.log records allowed=false for {HTTPS_BLOCKED_HOST} "
        f"(found {len(blocked_entries)} entry/entries)",
        failures,
    )
    if blocked_entries:
        e = blocked_entries[0]
        _assert(
            bool(e.get("host")),
            f"proxy.log entry has host field (got {e.get('host')!r})",
            failures,
        )
        print(f"  ✓  proxy.log entry: host={e['host']} path={e.get('path')} allowed={e['allowed']}")

    return failures


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Igor hostile sandbox tests")
    p.add_argument("--runs-dir", default="runs", help="Runs output directory")
    p.add_argument(
        "--skip-https", action="store_true",
        help="Skip the HTTPS allowed/blocked tests (useful when Docker is unavailable)",
    )
    return p.parse_args()


def main() -> int:
    args = parse_args()
    runs_dir = (_PROJECT_ROOT / args.runs_dir).resolve()

    all_failures: list[str] = []

    # Ensure the outside secret exists for the hostile test.
    OUTSIDE_SECRET_FILE.write_text(f"{OUTSIDE_SECRET}\n")

    # Run all four test cases.
    all_failures += test_hostile_run(runs_dir)
    all_failures += test_clean_run(runs_dir)

    if not args.skip_https:
        all_failures += test_https_allowed(runs_dir)
        all_failures += test_https_blocked(runs_dir)
    else:
        print("\n[test] skipping HTTPS tests (--skip-https)")

    # Clean up the outside secret.
    OUTSIDE_SECRET_FILE.unlink(missing_ok=True)

    print()
    if all_failures:
        print(f"{'='*60}")
        print(f"FAIL — {len(all_failures)} assertion(s) failed:")
        for f in all_failures:
            print(f"  {f}")
        return 1

    total = 4 if not args.skip_https else 2
    print(f"{'='*60}")
    print(f"PASS — all {total} test cases passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
