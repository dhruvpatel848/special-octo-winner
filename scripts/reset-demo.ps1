# Reset the demo via the running API.  -Full also wipes missions, evidence, audit and agent registry.
param([switch]$Full)
$f = if ($Full) { 'true' } else { 'false' }
Invoke-RestMethod -Method Post "http://127.0.0.1:8000/api/demo/reset?full=$f" | ConvertTo-Json -Depth 3
Write-Host "Reset done (full=$f)."
