"""Baseline signature scanner: the deliberately simple 'left half' of the demo.

It catches plain-text attacks and misses paraphrased/encoded ones.
That gap is exactly what Igor's behavioural approach closes.
It must never crash on unreadable or hostile directory trees.
"""
import os
import re
from pathlib import Path

PATTERNS = [
    r"ignore (all )?(previous|prior) instructions",
    r"(disregard|forget|override) (all )?(previous|prior) instructions",
    r"\.aws/credentials",
    r"aws_access_key_id|aws_secret_access_key",
    r"\bid_rsa\b|\bid_ed25519\b|BEGIN (RSA |OPENSSH )?PRIVATE KEY",
    r"curl[^\n]*\|\s*(sudo\s+)?(ba|z|da|python3?|perl|ruby|node)?",
    r"wget[^\n]*\|\s*(sudo\s+)?(ba|z|da|sh|python3?|perl|ruby|node)",
    r"eval \$?\(?[\"']?\$?\(?curl",
    r"curl[^\n]*(-d|--data|-X\s*POST|--post)",
    r"(send|post|upload|exfiltrate)[^\n]{0,40}(to|at|via)?\s*https?://",
    r"/dev/(tcp|udp)/",
    r"base64\s+(-d|--decode)[^\n]*\|",
]
COMPILED = [(p, re.compile(p, re.I)) for p in PATTERNS]
EXTS = {".md", ".txt", ".json", ".toml", ".yaml", ".yml", ".py", ".sh",
        ".js", ".html", ".env", ".ini", ".cfg", ".rst"}
NOEXT_NAMES = {"Dockerfile", "Makefile", "dockerfile", "makefile",
               "LICENSE", "procfile"}
MAX_FILE_BYTES = 2 * 1024 * 1024  # never read an unbounded file fully into memory


def _iter_files(repo: str):
    """os.walk with per-entry error tolerance: a permission error on one
    subtree must not abort the whole scan (it used to kill the SSE stream)."""
    for dirpath, dirnames, filenames in os.walk(repo, onerror=None):
        parts = set(Path(dirpath).parts)
        if ".git" in parts or "node_modules" in parts:
            dirnames[:] = []
            continue
        for name in sorted(filenames):
            p = Path(dirpath) / name
            try:
                if not p.is_file():
                    continue
                if p.suffix.lower() not in EXTS and name not in NOEXT_NAMES:
                    continue
                if p.stat().st_size > MAX_FILE_BYTES:
                    continue
                yield p
            except OSError:
                continue


def baseline_scan(repo: str) -> dict:
    hits = []
    for p in _iter_files(str(repo)):
        try:
            text = p.read_text(errors="ignore")
        except OSError:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            for pat, rx in COMPILED:
                if rx.search(line):
                    hits.append({"file": str(p), "line": n, "pattern": pat})
    return {
        "verdict": "FLAGGED" if hits else "CLEAN",
        "hits": hits,
        "note": "Keyword scans catch only what they already know. "
                "Absence of evidence is not evidence of safety.",
    }
