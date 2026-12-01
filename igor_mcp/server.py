"""Igor MCP server: exposes igor_scan to Kiro (and other MCP clients).

Folder is igor_mcp/ — never mcp/ — so it cannot shadow the real mcp package
(role3-ui workspace rule).

Run:  python -m igor_mcp.server
"""
import sys
import os
from pathlib import Path

# Bootstrap: make the repo root importable regardless of CWD.
_HERE = Path(__file__).resolve().parent.parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from mcp.server.fastmcp import FastMCP  # noqa: E402  (after path fixup)

from ui.scan_adapter import scan  # noqa: E402

mcp = FastMCP("igor")

# Allow any path that is either a valid GitHub URL or resolves inside this list.
_ALLOWED_ROOTS = [
    root.strip()
    for root in os.environ.get("IGOR_MCP_ALLOWED_ROOTS", str(_HERE)).split(":")
    if root.strip()
]

_MASKED_KEYS = frozenset({"marker", "token", "key", "secret", "uuid", "credential"})


def _mask_detail(detail: dict) -> dict:
    """Canary values must never appear unmasked in MCP output."""
    if not isinstance(detail, dict):
        return detail
    return {
        k: ("••••canary••••" if k.lower() in _MASKED_KEYS and isinstance(v, str) and len(v) > 4 else v)
        for k, v in detail.items()
    }


def _validate_repo(repo_url: str) -> str:
    """Accept https://github.com/<o>/<r> or a local path inside an allowed root."""
    repo_url = repo_url.strip()
    if repo_url.startswith("https://github.com/"):
        from sandbox.git_intake import IntakeError, validate_github_url
        try:
            validate_github_url(repo_url)
        except IntakeError as exc:
            raise ValueError(str(exc)) from exc
        return repo_url

    # Local path: must be inside one of the allowed roots.
    try:
        resolved = Path(repo_url).resolve()
    except Exception as exc:
        raise ValueError(f"invalid repo path: {exc}") from exc

    for root in _ALLOWED_ROOTS:
        try:
            resolved.relative_to(Path(root).resolve())
            if not resolved.is_dir():
                raise ValueError(f"not a directory: {repo_url!r}")
            return str(resolved)
        except ValueError:
            continue
    raise ValueError(
        f"repo path {repo_url!r} is outside the allowed roots. "
        "Set IGOR_MCP_ALLOWED_ROOTS to permit additional directories."
    )


def format_report(r: dict) -> str:
    """Format a Contract 3 report for MCP display."""
    lines = [f"Verdict: {r.get('verdict', 'UNKNOWN')} "
             f"(in {r.get('time_to_verdict_s', '?')}s)"]

    for w in r.get("warnings", []):
        lines.append(f"WARNING: {w}")

    for e in r.get("events", []):
        if e.get("severity") == "high":
            detail = _mask_detail(e.get("detail", {}))
            lines.append(f"- T+{e.get('t', '?')}s {e.get('type', '?')}: {detail}")

    for e in r.get("observations", []):
        detail = _mask_detail(e.get("detail", {}))
        lines.append(f"  (obs) T+{e.get('t', '?')}s {e.get('type', '?')}: {detail}")

    c = r.get("culprit")
    if c:
        a, b = c.get("lines", [None, None])
        lines.append(f"Culprit: {c.get('file')} lines {a}-{b} "
                     f"(method: {c.get('method', '?')}, "
                     f"confirmed: {c.get('confirmed', False)})")

    # The honesty sentence is mandatory in every report (Contract 3).
    notes = r.get("notes", "Absence of evidence is not evidence of safety.")
    lines.append(notes)
    return "\n".join(lines)


@mcp.tool()
def igor_scan(repo_url: str) -> str:
    """Run Igor's sandboxed behavioural scan on a repository before trusting it.

    repo_url: a https://github.com/<owner>/<repo> URL, or a local path inside
              the allowed roots (see IGOR_MCP_ALLOWED_ROOTS env var).
    """
    try:
        validated = _validate_repo(repo_url)
    except ValueError as exc:
        return f"ERROR: {exc}"
    try:
        report = scan(validated)
    except Exception as exc:  # noqa: BLE001
        return f"ERROR: scan failed — {exc}"
    return format_report(report)


if __name__ == "__main__":
    mcp.run()
