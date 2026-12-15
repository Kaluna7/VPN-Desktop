#!/usr/bin/env bash
# Installs the Singapore chained location once an upstream provider config is
# present. Started by aegis-singapore-install.path, which watches the config
# path, so dropping the provider file on the host is the only manual step.
# Safe to re-run: add-chained-location.sh converges to the same state.
# Usage: install-singapore-when-ready.sh [--check-only]
set -euo pipefail

CONF="${AEGIS_UPSTREAM_CONF:-/root/aegis/proton-sg.conf}"
VARS=/root/aegis/install/singapore-chained.vars
INSTALLER=/root/aegis/scripts/add-chained-location.sh
CHECK_ONLY=0
[[ "${1:-}" == "--check-only" ]] && CHECK_ONLY=1

log() { printf '[aegis-singapore] %s\n' "$*"; }

if [[ ! -s "$CONF" ]]; then
  log "no upstream config at $CONF; nothing to do"
  exit 1
fi

# scp writes the file in place, so wait until its size stops changing before
# parsing it, otherwise a half-written config would be read.
prev=-1
for _ in $(seq 1 15); do
  size=$(stat -c %s "$CONF")
  if [[ "$size" == "$prev" && "$size" -gt 0 ]]; then
    break
  fi
  prev=$size
  sleep 2
done

# Only a provider config is accepted: an empty or unrelated file would make the
# installer fail halfway through the firewall and resolver changes.
for field in '^\[Interface\]' '^PrivateKey' '^\[Peer\]' '^Endpoint' '^AllowedIPs'; do
  if ! grep -Eq "$field" "$CONF"; then
    log "$CONF is not a WireGuard provider config: missing $field"
    exit 1
  fi
done

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  log "$CONF looks like a WireGuard provider config"
  exit 0
fi

chown root:root "$CONF"
chmod 600 "$CONF"

log "config accepted, installing Singapore through it"

status=0
"$INSTALLER" "$VARS" || status=$?
if [[ "$status" -ne 0 ]]; then
  log "install failed (exit $status); watcher stays armed, fix the config and re-run"
  exit "$status"
fi

# PathExists= makes the path unit fire again the moment the service goes
# inactive, which turns a finished install into an endless re-install loop. The
# gateway is in place now, so disarm the watcher.
if systemctl disable --now aegis-singapore-install.path >/dev/null 2>&1; then
  log "watcher aegis-singapore-install.path disarmed"
fi
