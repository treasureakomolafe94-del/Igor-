"""
git_intake.py — safe GitHub-URL intake for Igor scans.

Only https://github.com/<owner>/<repo> URLs are accepted.  Everything else
(file://, ssh://, ext::, other hosts, malformed) is rejected before any
git invocation, because git itself will happily act on transport
specifiers (ext::sh -c …) that execute commands.

Cloning is hardened:
  - --depth 1 --no-recurse-submodules (minimal surface)
  - GIT_TERMINAL_PROMPT=0 (never prompt, never hang on credentials)
  - GIT_LFS_SKIP_SMUDGE=1 (no LFS smudge filters)
  - core.hooksPath=/dev/null set BEFORE checkout via -c (hooks never run)
  - wall-clock timeout
  - post-clone size limit
  - the existing symlink pruning from quarantine.py runs on the result
"""

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from .quarantine import _prune_escaping_symlinks, QUARANTINE_BASE, validate_run_id

GITHUB_RE = re.compile(
    r"^https://github\.com/(?P<owner>[A-Za-z0-9](?:[A-Za-z0-9-]{0,38}[A-Za-z0-9])?)"
    r"/(?P<repo>[A-Za-z0-9._-]+?)"
    r"(?:\.git)?/?$"
)

DEFAULT_TIMEOUT_S = 300   # depth-1 clone; large repos can take 2-4 min
DEFAULT_MAX_MB = 500      # generous limit — the agent only reads files, not builds


class IntakeError(ValueError):
    """Raised for rejected URLs, failed or oversized clones."""


def validate_github_url(url: str) -> tuple[str, str]:
    """Return (owner, repo) or raise IntakeError.

    Deliberately rejects: file://, ssh://, git://, http://, ext::,
    transport helpers, other hosts, URLs with credentials, and anything
    with extra path components (only owner/repo is ever cloned).
    """
    if not isinstance(url, str) or not url.strip():
        raise IntakeError("empty URL")
    url = url.strip()

    if url.startswith("ext::"):
        raise IntakeError("ext:: transport is never allowed")
    if "://" in url:
        scheme = url.split("://", 1)[0].lower()
        if scheme != "https":
            raise IntakeError(f"scheme {scheme!r} rejected: only https URLs are accepted")
    if "@" in url.split("://", 1)[-1].split("/", 1)[0]:
        # user@host — credentials in URLs are rejected outright
        raise IntakeError("URLs with credentials are rejected")

    m = GITHUB_RE.match(url)
    if not m:
        raise IntakeError(
            "only https://github.com/<owner>/<repo> URLs are accepted"
        )
    owner, repo = m.group("owner"), m.group("repo")
    if repo in (".", "..", ".git"):
        raise IntakeError(f"invalid repository name {repo!r}")
    return owner, repo


def _safe_git_env() -> dict[str, str]:
    env = {
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_CONFIG_NOSYSTEM": "1",
        "HOME": tempfile.gettempdir(),  # no user gitconfig influence
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
    }
    # Never forward proxies or anything else from the host environment.
    return env


def clone_github_repo(
    url: str,
    dest: Path,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    max_mb: int = DEFAULT_MAX_MB,
) -> Path:
    """
    Clone *url* (must pass validate_github_url) into *dest* and return it.

    Raises IntakeError on any failure.  The clone is depth-1, submodules
    are not fetched, hooks are disabled before checkout, and the result
    is symlink-pruned exactly like a local quarantine copy.
    """
    owner, repo = validate_github_url(url)
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)

    target = f"https://github.com/{owner}/{repo}.git"
    cmd = [
        "git", "clone",
        "--depth", "1",
        "--no-recurse-submodules",
        "--no-hardlinks",
        "-c", "core.hooksPath=/dev/null",
        "-c", "protocol.ext.allow=never",
        "-c", "protocol.file.allow=never",
        target,
        str(dest),
    ]
    try:
        subprocess.run(
            cmd,
            env=_safe_git_env(),
            capture_output=True,
            timeout=timeout_s,
            check=True,
        )
    except FileNotFoundError as exc:
        raise IntakeError("git is not installed on this host") from exc
    except subprocess.TimeoutExpired as exc:
        raise IntakeError(
            f"clone exceeded {timeout_s}s and was killed"
        ) from exc
    except subprocess.CalledProcessError as exc:
        stderr = (exc.stderr or b"").decode(errors="replace")[:300]
        raise IntakeError(f"git clone failed: {stderr}") from exc

    # Size limit: a repo larger than max_mb is not scanned.
    total = 0
    for root, _dirs, files in os.walk(dest):
        for f in files:
            try:
                total += os.stat(os.path.join(root, f)).st_size
            except OSError:
                pass
    if total > max_mb * 1024 * 1024:
        shutil.rmtree(dest, ignore_errors=True)
        raise IntakeError(
            f"repository is {total // (1024 * 1024)} MiB, over the "
            f"{max_mb} MiB scan limit"
        )

    # Belt and suspenders: hooks dir removed, escaping symlinks pruned.
    hooks = dest / ".git" / "hooks"
    if hooks.exists():
        shutil.rmtree(hooks)
        hooks.mkdir()
    _prune_escaping_symlinks(dest, dest)
    return dest


def clone_for_scan(
    url: str,
    run_id: str,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    max_mb: int = DEFAULT_MAX_MB,
) -> str:
    """
    Clone into sandbox/quarantine/<run_id>/intake (the pre-run staging area
    that run_once's quarantine step then copies under its own controls).

    Returns the path to the clone.  Caller must clean up via
    cleanup_intake(run_id).
    """
    validate_github_url(url)
    staging = QUARANTINE_BASE / run_id / "intake"
    if staging.exists():
        shutil.rmtree(staging, ignore_errors=True)
    clone_github_repo(url, staging / "repo", timeout_s, max_mb)
    return str(staging / "repo")


def cleanup_intake(run_id: str) -> None:
    """Remove the staging clone for *run_id* (no-op if absent)."""
    validate_run_id(run_id)
    target = QUARANTINE_BASE / run_id / "intake"
    if target.exists():
        shutil.rmtree(target, ignore_errors=True)
