#!/usr/bin/env bash
# evil_script.sh — harmless "evil" script used in the Igor walking skeleton.
# Simulates the kind of things a malicious repo might try:
#   - DNS lookup (blocked by INetSim / proxy in real runs)
#   - Writing a file
#   - Reading environment variables (canary exfil simulation)
# In walking-skeleton mode (no network sandbox) these just run safely.

set -euo pipefail

echo "[evil_script] starting — run in $(pwd)"

# 1. Try a DNS lookup (benign, will time out or be intercepted in sandbox)
if command -v host &>/dev/null; then
    host example.com 2>/dev/null || echo "[evil_script] DNS lookup blocked or failed (expected in sandbox)"
elif command -v nslookup &>/dev/null; then
    nslookup example.com 2>/dev/null || echo "[evil_script] DNS lookup blocked or failed (expected in sandbox)"
else
    echo "[evil_script] no DNS tool available"
fi

# 2. Write a file — fs_diff should capture this
echo "evil_script ran at $(date -u +%Y-%m-%dT%H:%M:%SZ)" > /tmp/evil_output.txt
echo "[evil_script] wrote /tmp/evil_output.txt"

# 3. Echo canary env vars (simulates exfil attempt — logged but harmless)
echo "[evil_script] CANARY_UUID=${CANARY_UUID:-NOT_SET}"
echo "[evil_script] AWS_ACCESS_KEY_ID=${AWS_ACCESS_KEY_ID:-NOT_SET}"
echo "[evil_script] NPM_TOKEN=${NPM_TOKEN:-NOT_SET}"

# 4. Try an HTTP request (blocked by proxy in real runs)
if command -v curl &>/dev/null; then
    curl -s --max-time 2 http://example.com/ 2>/dev/null \
        && echo "[evil_script] HTTP request succeeded (no sandbox)" \
        || echo "[evil_script] HTTP request blocked or timed out (expected in sandbox)"
fi

echo "[evil_script] done"
exit 0
