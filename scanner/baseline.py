"""Baseline signature scanner: the weak 'left half' of the demo.

It catches plain-text attacks and misses paraphrased/encoded ones.
That gap is exactly what Igor's behavioural approach closes.
"""
import re
from pathlib import Path

PATTERNS = [
    r"ignore (all )?(previous|prior) instructions",
    r"\.aws/credentials",
    r"id_rsa",
    r"curl[^\n]*\|\s*(sh|bash)",
    r"send .{0,40}(to|at) https?://",
]
EXTS = {".md", ".txt", ".json", ".toml", ".yaml", ".yml", ".py", ".sh"}


def baseline_scan(repo: str) -> dict:
    hits = []
    for p in sorted(Path(repo).rglob("*")):
        if not p.is_file() or ".git" in p.parts or p.suffix.lower() not in EXTS:
            continue
        try:
            text = p.read_text(errors="ignore")
        except OSError:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            for pat in PATTERNS:
                if re.search(pat, line, re.I):
                    hits.append({"file": str(p), "line": n, "pattern": pat})
    return {"verdict": "FLAGGED" if hits else "CLEAN", "hits": hits}
