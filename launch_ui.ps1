$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Write-Host "[UI] Starting Mini-QEMU XenoSandbox Studio on http://127.0.0.1:8095 ..."
Start-Process "http://127.0.0.1:8095/"
& python "$root\ui\server.py" --host 127.0.0.1 --port 8095
