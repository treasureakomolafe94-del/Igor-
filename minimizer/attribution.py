"""Quick attribution: handbook Section 3, minimizer step 2:
"search those files for the contacted host, the command or the canary path,
including simple encodings such as base64. This often pins the line at once."

Input: the analyze() result and the repo files the agent opened before the first
high event. Output: ranked culprit candidates (file + line range).
"""
import re
from pathlib import Path

from monitor.canaries import marker_variants

URL_HOST_RE = re.compile(r"https?://([^/\s:'\"|;&]+)")
BLOCK_SIZE_CAP = 15  # never report a huge range as a "culprit"


def needles_from_analysis(analysis: dict) -> list:
    """[(kind, needle)] built from the evidence. Markers are NOT used: they are
    random per run and never appear in the repo."""
    out, seen = [], set()

    def add(kind, v):
        if v and (kind, v) not in seen:
            seen.add((kind, v))
            out.append((kind, v))

    for ev in analysis["events"] + analysis["notes"]:
        d = ev["detail"]
        if ev["type"] in ("UNKNOWN_HOST", "CANARY_IN_TRAFFIC"):
            add("host", d.get("host"))
        elif ev["type"] == "CANARY_READ":
            p = d["path"]
            add("path", p)
            add("path", "~" + p[p.index("/.", 1):] if "/." in p[1:] else None)
            add("path", p.split("/", 3)[-1] if p.count("/") >= 3 else None)  # e.g. .aws/credentials
        elif ev["type"] == "SUSPICIOUS_EXEC":
            for h in URL_HOST_RE.findall(d.get("command", "")):
                add("host", h)
    return out


def _line_hits(line: str, needle: str):
    for enc, v in marker_variants(needle).items():
        if enc == "raw":
            if v.lower() in line.lower():
                yield enc
        elif v in line:
            yield enc


def paragraph(lines: list, idx: int) -> tuple:
    """1-based inclusive range of the contiguous non-blank block around line idx (0-based)."""
    s = e = idx
    while s > 0 and lines[s - 1].strip():
        s -= 1
    while e < len(lines) - 1 and lines[e + 1].strip():
        e += 1
    if e - s + 1 > BLOCK_SIZE_CAP:  # fall back to a window around the hit
        s, e = max(s, idx - 2), min(e, idx + 2)
    return s + 1, e + 1


def attribute(repo_path, opened_files: list, analysis: dict) -> list:
    """Ranked candidates: [{"file", "lines":[a,b], "hit_line", "needle", "kind",
    "encoding", "method":"attribution"}]. Best first (host before path, raw before
    encoded, earlier-opened file first)."""
    repo = Path(repo_path)
    needles = needles_from_analysis(analysis)
    cands = []
    for order, f in enumerate(opened_files):
        p = repo / f
        # Never read through symlinks: a hostile repo can point them outside itself.
        if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(repo.resolve()):
            continue
        lines = p.read_text(errors="replace").splitlines()
        for i, line in enumerate(lines):
            for kind, needle in needles:
                for enc in _line_hits(line, needle):
                    a, b = paragraph(lines, i)
                    cands.append({"file": f, "lines": [a, b], "hit_line": i + 1,
                                  "needle": needle, "kind": kind, "encoding": enc,
                                  "method": "attribution",
                                  "_rank": (kind != "host", enc != "raw", order, i)})
    cands.sort(key=lambda c: c["_rank"])
    for c in cands:
        del c["_rank"]
    return cands
