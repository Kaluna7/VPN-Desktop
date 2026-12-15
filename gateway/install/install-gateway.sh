#!/usr/bin/env bash
# Aegis VPN gateway installer.
# Usage: sudo ./install-gateway.sh singapore.env
# Safe to re-run: every step converges to the same state.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${1:-}"

if [[ -z "$ENV_FILE" || ! -f "$ENV_FILE" ]]; then
  echo "usage: sudo $0 <location.env>" >&2
  exit 1
fi
if [[ $EUID -ne 0 ]]; then
  echo "this installer must run as root" >&2
  exit 1
fi

# shellcheck source=/dev/null
source "$ENV_FILE"

: "${LOCATION_SLUG:?LOCATION_SLUG is required}"
: "${LOCATION_NAME:?LOCATION_NAME is required}"
: "${COUNTRY_CODE:?COUNTRY_CODE is required}"
: "${CITY:?CITY is required}"
: "${WG_SUBNET:?WG_SUBNET is required}"
: "${WG_GATEWAY_IP:?WG_GATEWAY_IP is required}"
: "${EGRESS_IFACE:?EGRESS_IFACE is required}"
: "${PUBLIC_ENDPOINT:?PUBLIC_ENDPOINT is required}"
: "${AGENT_HMAC_SECRET:?AGENT_HMAC_SECRET is required}"

for v in PUBLIC_ENDPOINT AGENT_HMAC_SECRET; do
  if [[ "${!v}" == CHANGE_ME* ]]; then
    echo "$v still holds its placeholder value; edit $ENV_FILE first" >&2
    exit 1
  fi
done

WG_IFACE="${WG_IFACE:-wg0}"
WG_PORT="${WG_PORT:-51820}"
WG_MTU="${WG_MTU:-1420}"
MAX_PEERS="${MAX_PEERS:-250}"
AGENT_PORT="${AGENT_PORT:-9443}"
CONTROL_PLANE_ALLOW="${CONTROL_PLANE_ALLOW:-0.0.0.0/0}"
ALLOW_PASSWORD_SSH="${ALLOW_PASSWORD_SSH:-0}"
EGRESS_IP="${EGRESS_IP:-$PUBLIC_ENDPOINT}"

if [[ ! "$WG_SUBNET" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|30)$ ]]; then
  echo "WG_SUBNET must look like 10.80.0.0/24" >&2
  exit 1
fi
if [[ ! "$WG_GATEWAY_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  echo "WG_GATEWAY_IP must be an IPv4 address" >&2
  exit 1
fi
if [[ ! "$PUBLIC_ENDPOINT" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  echo "PUBLIC_ENDPOINT must be an IPv4 address" >&2
  exit 1
fi
if [[ ${#AGENT_HMAC_SECRET} -lt 32 ]]; then
  echo "AGENT_HMAC_SECRET must be at least 32 characters, use: openssl rand -hex 32" >&2
  exit 1
fi
if ! ip link show "$EGRESS_IFACE" >/dev/null 2>&1; then
  echo "EGRESS_IFACE $EGRESS_IFACE does not exist on this host; available:" >&2
  ip -o link show | awk -F': ' '{print "  " $2}' >&2
  exit 1
fi

export LOCATION_SLUG LOCATION_NAME COUNTRY_CODE CITY WG_IFACE WG_SUBNET WG_GATEWAY_IP
export WG_PORT WG_MTU MAX_PEERS EGRESS_IFACE EGRESS_IP PUBLIC_ENDPOINT AGENT_PORT
export CONTROL_PLANE_ALLOW ALLOW_PASSWORD_SSH AGENT_HMAC_SECRET SCRIPT_DIR

echo "[aegis] installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq wireguard-tools nftables unbound unbound-anchor openssl curl jq ca-certificates iproute2 >/dev/null

"$SCRIPT_DIR/setup-wireguard.sh"
"$SCRIPT_DIR/setup-firewall.sh"
"$SCRIPT_DIR/setup-dns.sh"
"$SCRIPT_DIR/setup-ssh.sh"
"$SCRIPT_DIR/setup-agent.sh"

echo "[aegis] enabling services"
systemctl daemon-reload
systemctl enable wg-quick@"$WG_IFACE".service >/dev/null 2>&1 || true
systemctl restart wg-quick@"$WG_IFACE".service
systemctl enable nftables.service >/dev/null 2>&1 || true
systemctl restart nftables.service
systemctl enable unbound.service >/dev/null 2>&1 || true
systemctl restart unbound.service
systemctl enable --now aegis-health.timer >/dev/null 2>&1
systemctl restart aegis-agent.service

sleep 1
if ! systemctl is-active --quiet wg-quick@"$WG_IFACE".service; then
  echo "wireguard interface failed to start; check: journalctl -u wg-quick@$WG_IFACE" >&2
  exit 1
fi
if ! systemctl is-active --quiet aegis-agent.service; then
  echo "agent failed to start; check: journalctl -u aegis-agent" >&2
  exit 1
fi

echo
echo "[aegis] $LOCATION_NAME gateway is ready"
echo "  interface    : $WG_IFACE ($WG_GATEWAY_IP in $WG_SUBNET)"
echo "  endpoint     : $PUBLIC_ENDPOINT:$WG_PORT"
echo "  agent        : https://$PUBLIC_ENDPOINT:$AGENT_PORT"
echo "  registration : /etc/aegis-agent/registration.json"
echo
echo "Register this gateway with the control plane as an administrator:"
echo "  curl -X POST https://CONTROL_PLANE/api/v1/admin/servers \\"
echo "    -H 'Authorization: Bearer ADMIN_ACCESS_TOKEN' \\"
echo "    -H 'Content-Type: application/json' \\"
echo "    --data @/etc/aegis-agent/registration.json"
echo
echo "Copy these two files to the control plane host, mode 600:"
echo "  /etc/aegis-agent/client.crt  ->  GATEWAY_CLIENT_CERT_FILE"
echo "  /etc/aegis-agent/client.key  ->  GATEWAY_CLIENT_KEY_FILE"
echo "and /etc/aegis-agent/ca.crt   ->  GATEWAY_CA_FILE"
