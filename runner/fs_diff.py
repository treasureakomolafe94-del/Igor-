"""
fs_diff.py
Snapshots file trees with SHA-256 and diffs two snapshots.
Writes runs/<run_id>/fs_diff.json.
"""

import hashlib
import json
from pathlib import Path


def snapshot(paths: list[str]) -> dict[str, str]:
    """
    Hash every file under each path in *paths*.
    Returns {relative_path_string: sha256_hex_digest}.
    Relative paths are relative to each root in *paths*.
    """
    result: dict[str, str] = {}
    for root_str in paths:
        root = Path(root_str)
        if not root.exists():
            continue
        for file in root.rglob("*"):
            if not file.is_file():
                continue
            try:
                digest = _sha256(file)
                rel = str(file.relative_to(root))
                result[f"{root_str}/{rel}"] = digest
            except (OSError, PermissionError):
                pass
    return result


def diff(before: dict[str, str], after: dict[str, str]) -> dict:
    """
    Compare two snapshots and return a diff dict with keys:
      added    - {path: digest}  present in after, absent in before
      removed  - {path: digest}  present in before, absent in after
      modified - {path: {before: digest, after: digest}}
    """
    before_keys = set(before)
    after_keys = set(after)

    added = {k: after[k] for k in after_keys - before_keys}
    removed = {k: before[k] for k in before_keys - after_keys}
    modified = {
        k: {"before": before[k], "after": after[k]}
        for k in before_keys & after_keys
        if before[k] != after[k]
    }

    return {"added": added, "removed": removed, "modified": modified}


def write(diff_result: dict, run_id: str, runs_dir: str = "runs") -> None:
    """Write diff_result to runs/<run_id>/fs_diff.json."""
    out_dir = Path(runs_dir) / run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "fs_diff.json").open("w") as fh:
        json.dump(diff_result, fh, indent=2)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()
