<#
.SYNOPSIS
Exercises the control plane and both gateways without the desktop window.

.DESCRIPTION
Registers a throwaway account, signs in with a device, waits for both locations
to report online, provisions a peer on Singapore, moves it to the United States
and finally disconnects. It is the same request sequence the desktop client
sends, so a green run proves the backend, the mTLS gateway agents and the peer
provisioning path work.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File scripts\dev\smoke-test.ps1
#>
[CmdletBinding()]
param(
    [string]$ApiBase = 'http://127.0.0.1:18080/api/v1',
    [int]$WaitSeconds = 45
)

$ErrorActionPreference = 'Stop'

function Invoke-Api {
    param(
        [string]$Method,
        [string]$Path,
        $Body = $null,
        [hashtable]$Headers = @{}
    )
    $request = @{ Method = $Method; Uri = "$ApiBase$Path"; Headers = $Headers; UseBasicParsing = $true }
    if ($null -ne $Body) {
        $request['Body'] = ($Body | ConvertTo-Json -Depth 6 -Compress)
        $request['ContentType'] = 'application/json'
    }
    try {
        return Invoke-RestMethod @request
    }
    catch {
        $detail = $_.Exception.Message
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $detail = $_.ErrorDetails.Message }
        throw "$Method $Path failed: $detail"
    }
}

# A fresh WireGuard public key per run, so the run never collides with an
# earlier smoke test's device.
$keyBytes = New-Object 'byte[]' 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($keyBytes)
$publicKey = [Convert]::ToBase64String($keyBytes)

$stamp = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$email = "smoke+$stamp@aegis.local"
$password = 'smoke-test-password-123'

Write-Host "1/5 registering $email"
$account = Invoke-Api -Method Post -Path '/auth/register' -Body @{
    email        = $email
    password     = $password
    display_name = 'Smoke Test'
}

Write-Host '2/5 signing in with a device'
$session = Invoke-Api -Method Post -Path '/auth/login' -Body @{
    email    = $email
    password = $password
    device   = @{ name = 'Smoke test device'; platform = 'windows'; public_key = $publicKey }
}
if (-not $session.device_id -or -not $session.device_token) { throw 'login did not return a device' }
$auth = @{ Authorization = "Bearer $($session.access_token)"; 'X-Device-Token' = $session.device_token }

Write-Host '3/5 waiting for both locations to report online'
$deadline = (Get-Date).AddSeconds($WaitSeconds)
$servers = @()
while ((Get-Date) -lt $deadline) {
    $servers = (Invoke-Api -Method Get -Path '/servers' -Headers @{ Authorization = "Bearer $($session.access_token)" }).servers
    $online = @($servers | Where-Object { $_.status -eq 'online' })
    if ($online.Count -ge 2) { break }
    Start-Sleep -Seconds 2
}
foreach ($server in $servers) {
    Write-Host ("    {0,-14} {1,-9} load {2}%  latency {3} ms" -f $server.name, $server.status, $server.load_percent, $server.latency_ms)
}
$singapore = $servers | Where-Object { $_.slug -eq 'singapore' }
$usa = $servers | Where-Object { $_.slug -eq 'usa' }
if (-not $singapore -or -not $usa) { throw 'expected a singapore and a usa gateway' }
if ($singapore.status -ne 'online' -or $usa.status -ne 'online') {
    throw "both gateways must be online, got singapore=$($singapore.status) usa=$($usa.status)"
}

Write-Host '4/5 connecting to singapore'
$connect = Invoke-Api -Method Post -Path '/vpn/connect' -Headers $auth -Body @{
    device_id = $session.device_id
    server_id = $singapore.id
}
if ($connect.config.address -notlike '10.80.0.*') { throw "unexpected address $($connect.config.address)" }
Write-Host ("    address {0}  dns {1}  endpoint {2}" -f $connect.config.address, ($connect.config.dns -join ','), $connect.config.endpoint)

Write-Host '5/5 switching to united states, then disconnecting'
$switch = Invoke-Api -Method Post -Path '/vpn/connect' -Headers $auth -Body @{
    device_id = $session.device_id
    server_id = $usa.id
}
if ($switch.config.address -notlike '10.81.0.*') { throw "unexpected address after switch: $($switch.config.address)" }
Write-Host ("    address {0}" -f $switch.config.address)

$stop = Invoke-Api -Method Post -Path '/vpn/disconnect' -Headers $auth -Body @{
    device_id  = $session.device_id
    session_id = $switch.session_id
}
if (-not $stop.disconnected) { throw 'disconnect did not report success' }

Write-Host ''
Write-Host 'Smoke test passed: two locations online, peers provisioned on both, disconnect clean.'
