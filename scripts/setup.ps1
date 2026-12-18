# One-time setup on Windows (PowerShell): Python 3.12 venv, backend deps, frontend deps, Playwright Chromium.
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location "$Root\backend"
if (-not (Test-Path .venv)) { py -3.12 -m venv .venv }
.\.venv\Scripts\python -m pip install --upgrade pip -q
.\.venv\Scripts\python -m pip install -r requirements.txt -q
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
Set-Location "$Root\frontend"
npm install --no-audit --no-fund
npx playwright install chromium
Write-Host "Setup complete. Start with: scripts\start.ps1"
