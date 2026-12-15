#!/bin/bash
# Installs the app from the built arm64 dmg on this Mac and drives the helper the way the app
# does: the only proof that the helper starts. For CI, needs passwordless sudo;
# it installs software, so do not run it on a Mac you care about.
set -euo pipefail

cd "$(dirname "$0")/../.."
label=com.aegisvpn.helper
app="/Applications/Aegis VPN.app"
log=/Library/Logs/AegisVPN-helper.log

report() {
  echo "--- launchctl"; sudo launchctl print "system/$label" 2>&1 | grep -E 'state|last exit|runs|program' || true
  echo "--- helper log"; sudo tail -n 15 "$log" 2>&1 || true
  echo "--- installer log"; grep -iE 'aegis|postinstall' /var/log/install.log | tail -n 10 || true
}
trap 'code=$?; [ $code -eq 0 ] || { echo "smoke test failed: $step"; report; }' EXIT

step="app copied out of the dmg"
dmg="$(ls desktop/release/*-arm64.dmg)"
mnt="$RUNNER_TEMP/dmg"
hdiutil attach "$dmg" -nobrowse -readonly -mountpoint "$mnt" > /dev/null
ditto "$mnt/Aegis VPN.app" "$app"
hdiutil detach "$mnt" > /dev/null
codesign --verify --deep --strict "$app"
[ "$(lipo -archs "$app/Contents/MacOS/Aegis VPN")" = arm64 ]
# What Safari leaves on a downloaded app.
xattr -r -w com.apple.quarantine "0081;00000000;Safari;" "$app"

step="the app's own helper install"
sudo /bin/sh "$app/Contents/Resources/helper/install-helper.sh"
python3 scripts/build/smoke_mac_helper.py ping

step="helper install over a running helper"
sudo /bin/sh "$app/Contents/Resources/helper/install-helper.sh"
python3 scripts/build/smoke_mac_helper.py ping

step="helper starts again after dying"
sudo pkill -9 -f aegis-vpn/aegis-helper
python3 scripts/build/smoke_mac_helper.py ping

step="tunnel, kill switch and restoring the network"
(cd scripts/build/smoke-peer && go build -o "$RUNNER_TEMP/smoke-peer" .)
SMOKE_PEER="$RUNNER_TEMP/smoke-peer" python3 scripts/build/smoke_mac_helper.py tunnel

echo "helper smoke test: ok"
