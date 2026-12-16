$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
python "$root\payloads\generate_payloads.py"
Get-ChildItem "$root\payloads\*.elf" | ForEach-Object {
    Write-Host "`n==================== $($_.Name) ===================="
    & "$root\miniqemu.exe" $_.FullName --mode compare
}
