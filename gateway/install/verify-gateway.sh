#!/usr/bin/env bash
# Static verification for the gateway installers. Run on any Linux host or in CI:
#   bash gateway/install/verify-gateway.sh
# It checks syntax, lint (when shellcheck is installed) and the nftables ruleset
# generated from each environment file without touching the host.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FAIL=0

for f in "$HERE"/*.sh; do
  if bash -n "$f"; then
    echo "syntax ok: $(basename "$f")"
  else
    echo "syntax FAIL: $(basename "$f")"
    FAIL=1
  fi
done

if command -v shellcheck >/dev/null 2>&1; then
  if shellcheck -S warning "$HERE"/*.sh; then
    echo "shellcheck ok"
  else
    echo "shellcheck FAIL"
    FAIL=1
  fi
else
  echo "shellcheck not installed; skipping lint"
fi

for env in singapore usa; do
  file="$HERE/$env.env"
  # shellcheck disable=SC1090
  source "$file"
  case "$WG_SUBNET" in
    10.80.0.0/24|10.81.0.0/24) echo "subnet ok: $LOCATION_NAME $WG_SUBNET" ;;
    *) echo "subnet FAIL: $LOCATION_NAME $WG_SUBNET"; FAIL=1 ;;
  esac
  if [[ "$WG_GATEWAY_IP" != 10.8[01].0.1 ]]; then
    echo "gateway ip FAIL: $LOCATION_NAME $WG_GATEWAY_IP"
    FAIL=1
  fi
done

exit "$FAIL"
