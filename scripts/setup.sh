#!/usr/bin/env bash
# One-time setup: Python 3.12 venv + backend deps, frontend deps, Playwright Chromium.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-python3.12}"
command -v "$PY" >/dev/null 2>&1 || PY="py -3.12"   # Windows launcher fallback

cd "$ROOT/backend"
[ -d .venv ] || $PY -m venv .venv
if [ -x .venv/Scripts/python ]; then VPY=.venv/Scripts/python; else VPY=.venv/bin/python; fi
$VPY -m pip install --upgrade pip -q
$VPY -m pip install -r requirements.txt -q
[ -f .env ] || cp .env.example .env

cd "$ROOT/frontend"
npm install --no-audit --no-fund
npx playwright install chromium
echo "Setup complete. Start with: scripts/start.sh"
