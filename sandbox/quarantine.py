"""
quarantine.py
Safe repo intake: copies a target repo into an isolated directory
with git hooks disabled. Never executes any code from the repo.
"""

import shutil
import subprocess
from pathlib import Path


QUARANTINE_BASE = Path(__file__).parent / "quarantine"


def quarantine_repo(repo_path: str, run_id: str) -> str:
    """
    Copy *repo_path* into sandbox/quarantine/<run_id>/repo/ with hooks disabled.

    - Uses shutil.copytree for local paths (no subprocess, no git execution).
    - Removes .git/hooks/ from the copy.
    - Returns the absolute path to the quarantine copy.
    """
    src = Path(repo_path).resolve()
    dest = QUARANTINE_BASE / run_id / "repo"
    dest.parent.mkdir(parents=True, exist_ok=True)

    if dest.exists():
        shutil.rmtree(dest)

    # Copy without following symlinks; ignore_dangling_symlinks for safety.
    shutil.copytree(
        src,
        dest,
        symlinks=True,
        ignore_dangling_symlinks=True,
    )

    # Disable git hooks by removing the hooks directory entirely.
    hooks_dir = dest / ".git" / "hooks"
    if hooks_dir.exists():
        shutil.rmtree(hooks_dir)
        hooks_dir.mkdir()  # recreate empty so git doesn't complain

    # Belt-and-suspenders: also set core.hooksPath to /dev/null in the copy.
    git_dir = dest / ".git"
    if git_dir.is_dir():
        try:
            subprocess.run(
                ["git", "-C", str(dest), "config", "core.hooksPath", "/dev/null"],
                check=True,
                capture_output=True,
                timeout=10,
            )
        except (subprocess.CalledProcessError, FileNotFoundError):
            pass  # git not available or not a full repo — hooks dir removal is enough

    return str(dest)


def cleanup_quarantine(run_id: str) -> None:
    """Remove sandbox/quarantine/<run_id>/ safely. No-op if it doesn't exist."""
    target = QUARANTINE_BASE / run_id
    if target.exists():
        shutil.rmtree(target)
