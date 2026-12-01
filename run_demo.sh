#!/usr/bin/env bash
# One-command Igor demo: install deps if missing, start the UI, open it.
#
# Usage:  ./run_demo.sh [--mock]
#   --mock   replay a recorded hostile run (no Docker, instant)
#   default  LIVE mode: real sandbox scans (requires Docker)
set -euo pipefail
cd "$(dirname "$0")"

PY=python3

# -- deps: only install what is missing (offline-friendly) ----------------
if ! "$PY" -c "import fastapi, uvicorn, httpx" 2>/dev/null; then
    echo "[run_demo] installing Python dependencies …"
    "$PY" -m pip install --user --break-system-packages -r requirements.txt \
        || "$PY" -m pip install -r requirements.txt
fi

# -- mode ------------------------------------------------------------------
if [ "${1:-}" = "--mock" ]; then
    export IGOR_FORCE_MOCK=1
    echo "[run_demo] MOCK mode: replaying a recorded hostile run (no Docker)."
else
    unset IGOR_FORCE_MOCK || true
    echo "[run_demo] LIVE mode: scans run the real Docker sandbox."
    if ! docker compose version >/dev/null 2>&1; then
        echo "[run_demo] WARNING: Docker Compose not found — scans will run"
        echo "[run_demo]          in degraded (fallback) mode and be marked as such."
    fi
fi

# -- start -----------------------------------------------------------------
PORT="${IGOR_UI_PORT:-8000}"
URL="http://127.0.0.1:${PORT}"
echo "[run_demo] starting Igor UI at ${URL}  (Ctrl-C to stop)"

# --ws none: the UI has no websockets; a broken system websockets package
# must not prevent startup (see requirements.txt).
"$PY" -m uvicorn ui.api:app --ws none --port "$PORT" &
SERVER=$!
trap 'kill "$SERVER" 2>/dev/null || true' EXIT INT TERM

# -- open browser when one is available ------------------------------------
sleep 2
if command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$URL" >/dev/null 2>&1 || true
elif command -v open >/dev/null 2>&1; then
    open "$URL" >/dev/null 2>&1 || true
else
    echo "[run_demo] open ${URL} in your browser."
fi

wait "$SERVER"
