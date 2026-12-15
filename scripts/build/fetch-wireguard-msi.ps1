# Downloads the WireGuard for Windows MSI that is bundled inside the Aegis VPN
# installer, so a new machine needs no separate WireGuard download.
# The version and its SHA-256 are pinned: a changed or corrupted download stops
# the build instead of shipping a foreign binary.
param(
  [string]$Version = '1.1.1',
  [string]$OutDir = (Join-Path $PSScriptRoot '..\..\desktop\resources\wireguard')
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$pinned = @{
  '1.1.1' = '7bfed60ad61b785c914b38b61555a975488e1d3ec472dbfb2fcdf498fca75242'
}
if (-not $pinned.ContainsKey($Version)) {
  throw "No pinned checksum for WireGuard $Version; add it to `$pinned in this script."
}
$expected = $pinned[$Version]
$name = "wireguard-amd64-$Version.msi"
$url = "https://download.wireguard.com/windows-client/$name"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
# The installer (build/installer.nsh) references this exact file name, so the
# version stays out of it and is carried by the pinned checksum above.
$target = Join-Path $OutDir 'wireguard-amd64.msi'

function Get-Sha256([string]$Path) {
  (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant()
}

if ((Test-Path $target) -and ((Get-Sha256 $target) -eq $expected)) {
  Write-Host "WireGuard $Version already downloaded: $target"
  exit 0
}

Write-Host "Downloading $url"
Invoke-WebRequest -Uri $url -OutFile $target -UseBasicParsing
$actual = Get-Sha256 $target
if ($actual -ne $expected) {
  Remove-Item $target -Force -ErrorAction SilentlyContinue
  throw "WireGuard MSI checksum mismatch: expected $expected, got $actual"
}
Write-Host "Saved $target"
