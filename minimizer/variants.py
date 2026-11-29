"""Build modified copies of a repo for the minimizer's reruns."""
import shutil
from pathlib import Path


def is_candidate(repo_path, rel) -> bool:
    """A regular UTF-8 text file inside the repo, not reached through a symlink."""
    repo = Path(repo_path).resolve()
    p = Path(repo_path) / rel
    try:
        if ".." in Path(rel).parts or p.is_symlink() or not p.is_file():
            return False
        if not p.resolve().is_relative_to(repo):
            return False
        p.read_text(encoding="utf-8")
        return True
    except (OSError, UnicodeDecodeError):
        return False


def all_text_files(repo_path) -> list:
    """Fallback candidate list when the trace shows no opened files."""
    repo = Path(repo_path)
    rels = [str(p.relative_to(repo)) for p in sorted(repo.rglob("*")) if ".git" not in p.parts]
    return [r for r in rels if is_candidate(repo, r)]


def text_units(repo_path, rel) -> list:
    """1-based numbers of the non-blank lines of a file (the line-level units)."""
    lines = (Path(repo_path) / rel).read_text(errors="replace").splitlines()
    return [i for i, line in enumerate(lines, 1) if line.strip()]


def build_variant(repo_path, dest, blank_files=(), line_filter=None) -> Path:
    """Copy the repo (symlinks kept as links), then
    - empty every file in blank_files (blanked, not deleted, so the agent still sees
      the same file listing), and
    - in files named in line_filter ({file: set(line numbers)}) drop every non-blank
      line that is not in the set."""
    shutil.copytree(repo_path, dest, symlinks=True)
    d = Path(dest)
    for f in blank_files:
        p = d / f
        if p.is_file() and not p.is_symlink():
            p.write_text("")
    for f, keep in (line_filter or {}).items():
        p = d / f
        lines = p.read_text(errors="replace").splitlines(keepends=True)
        p.write_text("".join(l for i, l in enumerate(lines, 1) if not l.strip() or i in keep))
    return d
