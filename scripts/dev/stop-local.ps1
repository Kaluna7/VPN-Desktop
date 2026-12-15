<#
.SYNOPSIS
Stops the processes started by start-local.ps1.

.DESCRIPTION
Reads <DevDir>\pids.json and stops exactly those process ids. Nothing else on
the machine is touched: no service, no container, no other node process.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File scripts\dev\stop-local.ps1
#>
[CmdletBinding()]
param(
    [string]$DevDir = (Join-Path $env:TEMP 'aegis-dev')
)

$ErrorActionPreference = 'Stop'
$pidFile = Join-Path $DevDir 'pids.json'
if (-not (Test-Path -LiteralPath $pidFile)) {
    Write-Host "No running stack found ($pidFile is missing)."
    return
}

$pids = Get-Content -LiteralPath $pidFile -Raw | ConvertFrom-Json
foreach ($entry in $pids.PSObject.Properties) {
    $id = [int]$entry.Value
    $running = Get-Process -Id $id -ErrorAction SilentlyContinue
    if ($running) {
        Stop-Process -Id $id -Force -ErrorAction SilentlyContinue
        Write-Host "stopped $($entry.Name) (pid $id)"
    }
}

Remove-Item -LiteralPath $pidFile -Force
Write-Host 'Stack stopped.'
