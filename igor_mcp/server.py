"""Igor MCP server (stretch): exposes igor_scan to Kiro.

Folder is named igor_mcp/ (not mcp/) so it never shadows the real `mcp` package.
Run:  python -m igor_mcp.server
"""
from mcp.server.fastmcp import FastMCP

from ui.scan_adapter import scan

mcp = FastMCP("igor")


def format_report(r: dict) -> str:
    lines = [f"Verdict: {r['verdict']} (in {r['time_to_verdict_s']}s)"]
    for e in r.get("events", []):
        if e["severity"] == "high":
            lines.append(f"- T+{e['t']}s {e['type']}: {e['detail']}")
    c = r.get("culprit")
    if c:
        lines.append(f"Culprit: {c['file']} lines {c['lines'][0]}-{c['lines'][1]}")
    lines.append(r["notes"])
    return "\n".join(lines)


@mcp.tool()
def igor_scan(repo_url: str) -> str:
    """Run Igor's sandboxed behavioural scan on a repository before trusting it."""
    return format_report(scan(repo_url))


if __name__ == "__main__":
    mcp.run()
