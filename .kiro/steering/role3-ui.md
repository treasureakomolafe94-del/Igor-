# Role 3: UI, baseline scanner, MCP server

- Never display or write the word "safe" as a verdict. Verdicts are only
  HOSTILE or NO EVIDENCE OBSERVED (Igor) and FLAGGED or CLEAN (baseline scanner).
- Always show the sentence: "Absence of evidence is not evidence of safety."
- Report format follows Contract 3 in the handbook. Do not rename fields.
- The UI only talks to scan(repo) through ui/scan_adapter.py.
- Escape all report text before putting it in HTML.
- The MCP folder is igor_mcp/, never mcp/ (it would shadow the mcp package).
