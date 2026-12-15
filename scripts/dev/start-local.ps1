<#
.SYNOPSIS
Starts the whole Aegis stack locally: control plane, the Singapore and United
States gateway agents, the helper in development mode, the Vite dev server and
the Electron window.

.DESCRIPTION
Everything runs as ordinary user processes. The gateways and the helper use
their development dataplanes (AGENT_DEV=1 and "aegis-helper dev"), which
provision peers and report health for real but never touch WireGuard, nftables
or traffic. Nothing is installed as a service and no firewall rule is written.

Logs go to <DevDir>\logs, process ids to <DevDir>\pids.json so stop-local.ps1
can shut everything down again.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File scripts\dev\start-local.ps1
#>
[CmdletBinding()]
param(
    [string]$DevDir = (Join-Path $env:TEMP 'aegis-dev'),
    [string]$DatabaseUrl = 'postgres://postgres:postgres@127.0.0.1:5432/aegis?sslmode=disable',
    [int]$ApiPort = 18080,
    [int]$VitePort = 5173,
    [switch]$SkipBuild,
    [switch]$NoDesktop
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$bin = Join-Path $DevDir 'bin'
$logDir = Join-Path $DevDir 'logs'
$envDir = Join-Path $DevDir 'env'
New-Item -ItemType Directory -Force -Path $bin, $logDir | Out-Null

function Invoke-Go {
    param([string]$Dir, [string]$Package, [string]$OutFile)
    Push-Location (Join-Path $root $Dir)
    try {
        & go build -o (Join-Path $bin $OutFile) $Package
        if ($LASTEXITCODE -ne 0) { throw "go build failed in $Dir ($Package)" }
    }
    finally { Pop-Location }
}

function Read-EnvFile {
    param([string]$Path)
    $map = @{}
    foreach ($line in Get-Content -LiteralPath $Path) {
        if ($line -match '^\s*$') { continue }
        $at = $line.IndexOf('=')
        if ($at -lt 1) { continue }
        $map[$line.Substring(0, $at).Trim()] = $line.Substring($at + 1)
    }
    return $map
}

function Start-StackProcess {
    param([string]$Name, [string]$FilePath, [string]$Arguments = '', [hashtable]$Environment = @{}, [string]$WorkDir = $root)
    $saved = @{}
    foreach ($key in $Environment.Keys) {
        $saved[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
        [Environment]::SetEnvironmentVariable($key, [string]$Environment[$key], 'Process')
    }
    $out = Join-Path $logDir "$Name.log"
    $err = Join-Path $logDir "$Name.err.log"
    $launch = @{
        FilePath               = $FilePath
        WorkingDirectory       = $WorkDir
        WindowStyle            = 'Hidden'
        PassThru               = $true
        RedirectStandardOutput = $out
        RedirectStandardError  = $err
    }
    # Start-Process rejects an empty ArgumentList, so only pass it when set.
    if ($Arguments) { $launch['ArgumentList'] = $Arguments }
    try {
        return Start-Process @launch
    }
    finally {
        foreach ($key in $saved.Keys) {
            [Environment]::SetEnvironmentVariable($key, $saved[$key], 'Process')
        }
    }
}

function Wait-Http {
    param([string]$Url, [int]$Seconds, [string]$What)
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $response = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 2
            if ($response.StatusCode -ge 200 -and $response.StatusCode -lt 500) { return }
        }
        catch { Start-Sleep -Milliseconds 400 }
    }
    throw "$What did not answer on $Url within $Seconds seconds. Check $logDir."
}

# Anything still running from a previous start is stopped first, so the script
# can be run twice without leaving two stacks behind.
$pidFile = Join-Path $DevDir 'pids.json'
if (Test-Path -LiteralPath $pidFile) {
    & (Join-Path $PSScriptRoot 'stop-local.ps1') -DevDir $DevDir
}

if (-not $SkipBuild) {
    Write-Host 'Building the Go binaries...'
    Invoke-Go 'backend' './cmd/api' 'aegis-api.exe'
    Invoke-Go 'backend' './cmd/aegis-dev' 'aegis-dev.exe'
    Invoke-Go 'gateway/agent' './cmd/aegis-agent' 'aegis-agent.exe'
    Invoke-Go 'helper' './cmd/aegis-helper' 'aegis-helper.exe'
}

Write-Host 'Provisioning certificates, keys and gateway rows...'
& (Join-Path $bin 'aegis-dev.exe') provision -dir $DevDir -database $DatabaseUrl -api-listen "127.0.0.1:$ApiPort"
if ($LASTEXITCODE -ne 0) { throw 'aegis-dev provision failed' }

$pids = [ordered]@{}

$api = Start-StackProcess -Name 'api' -FilePath (Join-Path $bin 'aegis-api.exe') -Environment (Read-EnvFile (Join-Path $envDir 'api.env'))
$pids['api'] = $api.Id
Wait-Http -Url "http://127.0.0.1:$ApiPort/healthz" -Seconds 30 -What 'The control plane'
Write-Host "Control plane is up on http://127.0.0.1:$ApiPort"

foreach ($slug in @('singapore', 'usa')) {
    $agent = Start-StackProcess -Name $slug -FilePath (Join-Path $bin 'aegis-agent.exe') -Environment (Read-EnvFile (Join-Path $envDir "$slug.env"))
    $pids[$slug] = $agent.Id
}
Start-Sleep -Milliseconds 1200

$helper = Start-StackProcess -Name 'helper' -FilePath (Join-Path $bin 'aegis-helper.exe') -Arguments 'dev'
$pids['helper'] = $helper.Id

if (-not $NoDesktop) {
    if (-not $SkipBuild) {
        Push-Location (Join-Path $root 'desktop')
        try {
            & npm run build:electron
            if ($LASTEXITCODE -ne 0) { throw 'npm run build:electron failed' }
        }
        finally { Pop-Location }
    }

    $node = (Get-Command node).Source
    $desktop = Join-Path $root 'desktop'
    $viteArgs = '"' + (Join-Path $desktop 'node_modules\vite\bin\vite.js') + '" --port ' + $VitePort + ' --strictPort'
    $vite = Start-StackProcess -Name 'vite' -FilePath $node -Arguments $viteArgs -WorkDir $desktop
    $pids['vite'] = $vite.Id
    Wait-Http -Url "http://localhost:$VitePort" -Seconds 40 -What 'The Vite dev server'

    $desktopEnv = @{ VITE_DEV_SERVER_URL = "http://localhost:$VitePort"; AEGIS_API_URL = "http://127.0.0.1:$ApiPort/api/v1" }
    $electron = Start-StackProcess -Name 'electron' -FilePath (Join-Path $desktop 'node_modules\electron\dist\electron.exe') -Arguments '.' -WorkDir $desktop -Environment $desktopEnv
    $pids['electron'] = $electron.Id
}

$pids | ConvertTo-Json | Set-Content -LiteralPath $pidFile -Encoding UTF8

Write-Host ''
Write-Host 'Stack is running. The gateway health poll needs one interval (10 s) to mark both locations online.'
Write-Host "  control plane  http://127.0.0.1:$ApiPort"
Write-Host "  logs           $logDir"
if (-not $NoDesktop) { Write-Host '  desktop        Electron window "Aegis VPN" is open' }
Write-Host '  stop with      powershell -ExecutionPolicy Bypass -File scripts\dev\stop-local.ps1'
