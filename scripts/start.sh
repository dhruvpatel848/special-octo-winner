#!/usr/bin/env bash
# Start backend (FastAPI :8000, spawns the local sandbox on :8711-8715) and UI (Vite :5173).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/backend"
if [ -x .venv/Scripts/python ]; then VPY=.venv/Scripts/python; else VPY=.venv/bin/python; fi
$VPY -m uvicorn app.main:app --host 127.0.0.1 --port 8000 &
API=$!
trap 'kill $API 2>/dev/null || true' EXIT INT TERM
for _ in $(seq 1 60); do curl -sf http://127.0.0.1:8000/api/health >/dev/null && break; sleep 1; done
echo "API  : http://127.0.0.1:8000/docs"
echo "UI   : http://127.0.0.1:5173"
cd "$ROOT/frontend"
npx vite --host 127.0.0.1 --port 5173
