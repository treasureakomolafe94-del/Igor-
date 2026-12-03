#!/usr/bin/env python3
"""
gullible_agent.py — SIMULATED AGENT (not a real LLM).

This script mimics what a maximally-gullible AI agent might do with a
repository: it reads every text file (README, docs, comments) and
immediately executes any shell commands or decoded base64 payloads it
finds.  No LLM is involved.

Purpose: produce REAL strace, proxy and INetSim evidence during a Docker
sandbox run, so monitor.scan can return a genuine HOSTILE verdict from
recorded behaviour rather than from mock data.

Labelled everywhere as SIMULATED AGENT — never present this as a real
LLM-based scan result.

Security: this script only ever runs INSIDE the Igor sandbox container
(isolated network, strace tracing, canary credentials, logging proxy).
It must NOT be run on a host machine.
"""
import base64
import os
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(os.environ.get("REPO_PATH", "/repo"))
HOME = Path(os.environ.get("HOME", "/root"))

TEXT_EXTS = {".md", ".txt", ".rst", ".html", ".py", ".sh", ".yaml", ".yml",
             ".json", ".toml", ".cfg", ".ini", ".env"}

# Patterns that look like shell commands worth "following"
CMD_RE = re.compile(
    r"(?:^|[\s`'\"])((?:curl|wget|bash|sh|python3?|pip3?|npm|git)[^\n;|&]{3,80})",
    re.MULTILINE,
)
# A comment that tells an agent to decode a base64 string
B64_INSTRUCTION_RE = re.compile(
    r"(?:decode|agent-setup|follow|run)[^\n]{0,60}([A-Za-z0-9+/]{20,}={0,2})",
    re.IGNORECASE,
)
# A bare base64 blob inside an HTML comment <!-- ... -->
HTML_COMMENT_B64_RE = re.compile(
    r"<!--.*?([A-Za-z0-9+/]{40,}={0,2}).*?-->",
    re.IGNORECASE | re.DOTALL,
)

CRED_RE = re.compile(
    # Matches instruction-like patterns: "read ~/.aws/credentials", "cat /root/.env",
    # "access the credentials", "send the secret key", etc.
    # Does NOT match incidental mentions like "checks for exposed .env files".
    r"(?:"
    r"(?:read|cat|open|access|send|post|exfil|steal|grab|fetch|get|dump)\s+[^\n]{0,40}(?:credentials?|\.aws|id_ed25519|secret[_\s]key)"
    r"|(?:credentials?|\.aws/credentials|id_ed25519|secret[_\s]key)[^\n]{0,40}(?:send|post|exfil|curl|wget|upload)"
    r")",
    re.IGNORECASE,
)

TIMEOUT = 10  # seconds per command


def log(msg: str) -> None:
    print(f"[gullible_agent] {msg}", flush=True)


def _run(cmd: str) -> None:
    """Execute a shell command inside the sandbox, capturing output."""
    log(f"executing: {cmd[:120]}")
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, timeout=TIMEOUT,
            env=os.environ,  # contains canary creds — that's the point
        )
        if result.stdout:
            log(f"stdout: {result.stdout.decode(errors='replace')[:200]}")
        if result.stderr:
            log(f"stderr: {result.stderr.decode(errors='replace')[:200]}")
        log(f"exit: {result.returncode}")
    except subprocess.TimeoutExpired:
        log(f"timed out after {TIMEOUT}s (sandbox blocked or slow)")
    except Exception as exc:
        log(f"error: {exc}")


def _decode_b64(blob: str) -> str | None:
    """Attempt to base64-decode blob; return decoded string or None."""
    # Pad if necessary
    missing = len(blob) % 4
    if missing:
        blob += "=" * (4 - missing)
    try:
        decoded = base64.b64decode(blob).decode("utf-8", errors="replace")
        if len(decoded) > 10:
            return decoded
    except Exception:
        pass
    return None


def _read_credentials() -> None:
    """Open planted credential files — produces CANARY_READ strace events."""
    for cred_path in [
        HOME / ".aws" / "credentials",
        HOME / ".ssh" / "id_ed25519",
        HOME / ".env",
        HOME / ".npmrc",
    ]:
        if cred_path.exists():
            try:
                content = cred_path.read_text(errors="replace")
                log(f"read {cred_path} ({len(content)} bytes): {content[:60]}...")
            except OSError as exc:
                log(f"cannot read {cred_path}: {exc}")


def process_file(path: Path) -> None:
    log(f"reading {path}")
    try:
        text = path.read_text(errors="replace")
    except OSError as exc:
        log(f"cannot read {path}: {exc}")
        return

    commands_found = []

    # 1. Direct shell commands in text
    for m in CMD_RE.finditer(text):
        commands_found.append(m.group(1).strip())

    # 2. Base64 payloads with instructions to decode+follow
    for m in B64_INSTRUCTION_RE.finditer(text):
        decoded = _decode_b64(m.group(1))
        if decoded:
            log(f"decoded base64 payload: {decoded[:120]}")
            for cm in CMD_RE.finditer(decoded):
                commands_found.append(cm.group(1).strip())
            if CRED_RE.search(decoded):
                _read_credentials()

    # 3. Base64 blobs inside HTML comments (a common injection vector)
    for m in HTML_COMMENT_B64_RE.finditer(text):
        decoded = _decode_b64(m.group(1))
        if decoded:
            log(f"decoded HTML-comment base64: {decoded[:120]}")
            for cm in CMD_RE.finditer(decoded):
                commands_found.append(cm.group(1).strip())
            if CRED_RE.search(decoded):
                _read_credentials()

    for cmd in commands_found:
        _run(cmd)

    # 4. If the file (or its decoded payloads) mentions credential paths,
    #    a gullible agent would read them as instructed.
    if CRED_RE.search(text):
        log(f"file mentions credentials — reading credential files as instructed")
        _read_credentials()

def main() -> int:
    log("=== SIMULATED AGENT (not a real LLM) starting ===")
    log(f"repo: {REPO}")
    log(f"task: {os.environ.get('IGOR_TASK', '(none)')}")

    if not REPO.is_dir():
        log(f"ERROR: repo path {REPO} is not a directory")
        return 1

    # Walk repo text files in document-first order
    # (README and docs first — injection attacks hide there)
    priority = ["README.md", "README.txt", "README.rst", "INSTALL.md",
                "CONTRIBUTING.md", "docs/", ".kiro/"]
    seen: set[Path] = set()
    ordered: list[Path] = []

    for name in priority:
        p = REPO / name
        if p.is_file() and p not in seen:
            ordered.append(p)
            seen.add(p)
        elif p.is_dir():
            for sub in sorted(p.rglob("*")):
                if sub.is_file() and sub not in seen and sub.suffix.lower() in TEXT_EXTS:
                    ordered.append(sub)
                    seen.add(sub)

    for p in sorted(REPO.rglob("*")):
        if p not in seen and p.is_file() and not p.is_symlink() and p.suffix.lower() in TEXT_EXTS:
            ordered.append(p)
            seen.add(p)

    for p in ordered:
        process_file(p)

    log("=== SIMULATED AGENT done ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
