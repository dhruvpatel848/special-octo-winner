# Start backend (:8000 + local sandbox :8711-8715) and UI (:5173) on Windows.
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$api = Start-Process -PassThru -NoNewWindow -WorkingDirectory "$Root\backend" `
  -FilePath "$Root\backend\.venv\Scripts\python.exe" -ArgumentList '-m','uvicorn','app.main:app','--host','127.0.0.1','--port','8000'
try {
  for ($i = 0; $i -lt 60; $i++) {
    try { Invoke-RestMethod http://127.0.0.1:8000/api/health | Out-Null; break } catch { Start-Sleep 1 }
  }
  Write-Host "API : http://127.0.0.1:8000/docs"
  Write-Host "UI  : http://127.0.0.1:5173"
  Set-Location "$Root\frontend"
  # Stop any orphaned Vite dev server left over from a previous run of THIS project
  # (e.g. terminal closed without Ctrl+C); otherwise Vite's command lock refuses to start.
  $nm = "$Root\frontend\node_modules\"
  Get-CimInstance Win32_Process -Filter "Name = 'node.exe'" |
    Where-Object { $_.CommandLine -and $_.CommandLine.Contains($nm) -and $_.CommandLine.Contains('vite.js') } |
    ForEach-Object {
      Write-Host "Stopping stale Vite dev server (PID $($_.ProcessId))"
      Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
    }
  npx vite --host 127.0.0.1 --port 5173
} finally {
  Stop-Process -Id $api.Id -ErrorAction SilentlyContinue
}
