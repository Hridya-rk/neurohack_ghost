# SENTRA — single-command startup. Opens mock_api, gateway, and the dashboard each
# in their own window, waits for each to be ready before starting the next (the
# gateway needs mock_api up for its startup ownership bootstrap), then opens the
# dashboard in your browser. Each window shows that service's own live log.

$root = $PSScriptRoot
$pyExe = (Get-Command py -ErrorAction SilentlyContinue).Source
if (-not $pyExe) { $pyExe = "py" }

function Wait-ForHealth($url, $name) {
    Write-Host "Waiting for $name..." -NoNewline
    for ($i = 0; $i -lt 60; $i++) {
        try {
            $r = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop
            if ($r.StatusCode -eq 200) { Write-Host " up." ; return }
        } catch { }
        Write-Host "." -NoNewline
        Start-Sleep -Seconds 1
    }
    Write-Host " timed out after 60s -- check that service's own window for an error."
}

Write-Host "=== Starting mock API (:9000) ==="
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root'; py -m uvicorn mock_api.main:app --port 9000"
Wait-ForHealth "http://localhost:9000/health" "mock API"

Write-Host "`n=== Starting gateway (:8080) ==="
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root'; py -m uvicorn gateway.gateway:app --port 8080"
Wait-ForHealth "http://localhost:8080/_sentra/health" "gateway"

Write-Host "`n=== Starting dashboard (:5173) ==="
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root\dashboard'; npm run dev"
Wait-ForHealth "http://localhost:5173" "dashboard"

Write-Host "`nAll three running in their own windows:"
Write-Host "  mock API:  http://localhost:9000"
Write-Host "  gateway:   http://localhost:8080"
Write-Host "  dashboard: http://localhost:5173"
Write-Host "`nOpening the dashboard..."
Start-Process "http://localhost:5173"

Write-Host "`nTo throw an attack, open one more terminal and run e.g.:"
Write-Host "  py -m simulator.run --scenario mixed --target http://localhost:8080 --rate 3 --duration 60"
Write-Host "`nTo stop everything: .\stop.ps1"
