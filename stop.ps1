# SENTRA — stops whatever's running on the three project ports.
foreach ($port in 9000, 8080, 5173) {
    $procs = Get-NetTCPConnection -LocalPort $port -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique
    foreach ($p in $procs) {
        Write-Host "Stopping process on port $port (PID $p)"
        Stop-Process -Id $p -Force -ErrorAction SilentlyContinue
    }
}
Write-Host "Done."
