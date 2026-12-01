"""
quarantine.py
Safe repo intake: copies a target repo into an isolated directory
with git hooks disabled. Never executes any code from the repo.
"""

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path


QUARANTINE_BASE = Path(__file__).parent / "quarantine"

# run_id is interpolated into filesystem paths (quarantine/, runs/) and
# Docker project/container names — anything outside this charset is a
# path-traversal primitive.
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def validate_run_id(run_id: str) -> str:
    if not run_id or not _RUN_ID_RE.match(run_id) or ".." in run_id:
        raise ValueError(
            f"invalid run_id {run_id!r}: must match [A-Za-z0-9][A-Za-z0-9._-] "
            "and contain no path separators or '..'"
        )
    return run_id


def _ignore_special(src, names: list[str]) -> set[str]:
    """
    copytree ignore= hook: skip FIFOs, sockets and device nodes.

    A repo containing a named FIFO makes copyfile's ``open(src, 'rb')``
    block forever — a trivially plantable DoS on the intake path.  Only
    regular files, directories and symlinks are copied.
    """
    src = Path(src)  # copytree passes the directory as a plain string
    skip: set[str] = set()
    for name in names:
        try:
            mode = os.lstat(src / name).st_mode
        except OSError:
            continue  # unstatable entry: copytree will surface an error later
        if stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode) or stat.S_ISBLK(mode) \
                or stat.S_ISCHR(mode):
            skip.add(name)
    return skip


def _prune_escaping_symlinks(dest: Path, src: Path) -> list[Path]:
    """
    Walk *dest* and delete every symlink whose target resolves to a path
    outside *src*.

    ``copytree(symlinks=True)`` copies symlinks as symlinks, preserving
    their original target strings verbatim.  A malicious repo can include a
    symlink like ``secret -> ../../../../etc/passwd`` that would let the agent
    read files from the host.  After the copy the symlink target is still the
    same string, so it may point outside the quarantine directory.

    We resolve each symlink *relative to its location inside dest*, checking
    whether the canonical target starts with the canonical dest prefix.
    Symlinks whose targets are inside dest (intra-repo links) are kept.
    Symlinks whose targets escape dest — whether via ``..`` traversal, an
    absolute path, or because the original target was outside src — are
    removed.

    Returns the list of deleted paths (for logging / test assertions).
    """
    deleted: list[Path] = []
    # Canonical dest prefix — resolve once so string comparison is reliable.
    dest_real = str(dest.resolve()) + os.sep

    for dirpath, dirnames, filenames in os.walk(dest, followlinks=False):
        dp = Path(dirpath)
        # Check symlinked directories too (they appear in dirnames).
        entries = [dp / n for n in dirnames + filenames]
        for entry in entries:
            if not entry.is_symlink():
                continue
            # Resolve the symlink target relative to the directory that
            # contains it, then check containment.
            try:
                resolved = str(entry.resolve()) + os.sep
            except OSError:
                # Dangling symlink — target doesn't exist on the host.
                # Remove it: a dangling link is harmless now but could
                # become dangerous if the target is later created.
                entry.unlink()
                deleted.append(entry)
                # If it was a directory symlink, stop os.walk from descending.
                name = entry.name
                if name in dirnames:
                    dirnames.remove(name)
                continue

            if not resolved.startswith(dest_real) or resolved.rstrip(os.sep) == dest_real.rstrip(os.sep):
                # escapes the quarantine tree, or points at the tree root
                # itself (a self-referencing loop)
                entry.unlink()
                deleted.append(entry)
                # Prevent os.walk from trying to descend into a removed dir.
                name = entry.name
                if name in dirnames:
                    dirnames.remove(name)

    return deleted


def quarantine_repo(repo_path: str, run_id: str) -> str:
    """
    Copy *repo_path* into sandbox/quarantine/<run_id>/repo/ with hooks disabled.

    - Uses shutil.copytree(symlinks=True) so symlinks are copied as symlinks,
      not followed — no host file is ever read during the copy.
    - After the copy, prunes every symlink whose target resolves outside the
      quarantine directory, preventing a malicious repo from using symlinks to
      read host files.
    - Removes .git/hooks/ from the copy.
    - Returns the absolute path to the quarantine copy.
    """
    src = Path(repo_path).resolve()
    validate_run_id(run_id)
    dest = QUARANTINE_BASE / run_id / "repo"
    dest.parent.mkdir(parents=True, exist_ok=True)

    if dest.exists():
        shutil.rmtree(dest)

    # Copy with symlinks=True: symlink metadata is preserved, targets are NOT
    # followed, so no file outside the repo is read during the copy.
    # Special files (FIFOs, sockets, devices) are skipped — see
    # _ignore_special — because reading a FIFO would hang the intake.
    shutil.copytree(
        src,
        dest,
        symlinks=True,
        ignore_dangling_symlinks=True,
        ignore=_ignore_special,
    )

    # Prune any symlink that escapes the quarantine tree.
    removed = _prune_escaping_symlinks(dest, src)
    if removed:
        import sys
        for p in removed:
            print(
                f"[quarantine] removed escaping symlink: {p.relative_to(dest)}",
                file=sys.stderr,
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
    validate_run_id(run_id)
    target = QUARANTINE_BASE / run_id
    if target.exists():
        shutil.rmtree(target)
