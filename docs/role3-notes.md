# Role 3 (Funbi): UI, baseline scanner, MCP server

Run:  pip install -r requirements-ui.txt && uvicorn ui.api:app --port 8000
Test: pytest tests/test_role3.py
Real scan(): add its import path to CANDIDATES in ui/scan_adapter.py.
Force mock: IGOR_FORCE_MOCK=1
Note: MCP folder is igor_mcp/ (a folder named mcp/ would shadow the mcp package).
Note: pinned mcp<2 because mcp 2.x renamed FastMCP.
