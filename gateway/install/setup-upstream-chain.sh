#!/usr/bin/env bash
# Routes one VPN subnet out through an upstream WireGuard tunnel (a commercial
# provider config) instead of the host uplink. Used when the gateway host is not
# in the location it advertises: clients terminate on wg0 here, and their
# traffic leaves through the upstream peer in the target country.
#
# The upstream config is never edited in place: the script reads the fields it
# needs and writes its own wg-quick file with Table = off, so the upstream
# tunnel never installs a default route on the host.
#
# Idempotent. Requires: wg-quick, iproute2.
set -euo pipefail

CHAIN_IFACE="${CHAIN_IFACE:?interface name for the upstream tunnel, e.g. wgup-sg}"
CHAIN_SOURCE_CONF="${CHAIN_SOURCE_CONF:?path to the provider .conf file}"
CHAIN_CLIENT_SUBNET="${CHAIN_CLIENT_SUBNET:?client subnet that must exit via the upstream, e.g. 10.80.0.0/24}"
CHAIN_TABLE="${CHAIN_TABLE:-200}"
CHAIN_PREF="${CHAIN_PREF:-2000}"
CHAIN_MTU="${CHAIN_MTU:-1420}"
CHAIN_DNS="${CHAIN_DNS:-}"
# The gateway's own address inside the client subnet. Traffic sourced from it
# must stay on the main table: replies the gateway sends to clients (DNS from the
# local resolver, for one) would otherwise match the policy rule below and leave
# through the upstream tunnel instead of reaching the client.
CHAIN_GATEWAY_IP="${CHAIN_GATEWAY_IP:-$(echo "$CHAIN_CLIENT_SUBNET" | awk -F'[./]' '{print $1"."$2"."$3".1"}')}"
CHAIN_GW_PREF="${CHAIN_GW_PREF:-$((CHAIN_PREF - 1))}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./upstream-fields.sh
. "$SCRIPT_DIR/upstream-fields.sh"

if ! wg_iface_valid "$CHAIN_IFACE"; then
  echo "[aegis] CHAIN_IFACE must be 1-15 characters: lowercase letters, digits, hyphen or underscore" >&2
  exit 1
fi
if [[ ! -f "$CHAIN_SOURCE_CONF" ]]; then
  echo "[aegis] upstream config not found: $CHAIN_SOURCE_CONF" >&2
  exit 1
fi

# Read the provider config without echoing secrets.
PRIVATE_KEY="$(upstream_field "$CHAIN_SOURCE_CONF" PrivateKey)"
PEER_PUBLIC_KEY="$(upstream_field "$CHAIN_SOURCE_CONF" PublicKey)"
ENDPOINT="$(upstream_field "$CHAIN_SOURCE_CONF" Endpoint)"
ADDRESS="$(upstream_field "$CHAIN_SOURCE_CONF" Address)"
PRESHARED_KEY="$(upstream_field "$CHAIN_SOURCE_CONF" PresharedKey)"

if [[ -z "$PRIVATE_KEY" || -z "$PEER_PUBLIC_KEY" || -z "$ENDPOINT" || -z "$ADDRESS" ]]; then
  echo "[aegis] upstream config is missing PrivateKey, PublicKey, Endpoint or Address" >&2
  exit 1
fi

# The provider hands out a /32 client address; keep only the IPv4 one.
CLIENT_ADDR="$(upstream_ipv4_address "$CHAIN_SOURCE_CONF")"
if [[ -z "$CLIENT_ADDR" ]]; then
  echo "[aegis] upstream config has no IPv4 Address" >&2
  exit 1
fi

CONF_DIR="/etc/wireguard"
CONF="$CONF_DIR/$CHAIN_IFACE.conf"
install -d -m 700 "$CONF_DIR"

# Both hooks are written to be safe to run twice: a leftover rule or route from a
# crashed run would otherwise make wireguard's PostUp fail and the interface
# never come up.
RULE_CLEAN="ip rule del from $CHAIN_CLIENT_SUBNET lookup $CHAIN_TABLE pref $CHAIN_PREF 2>/dev/null || true; ip rule del from $CHAIN_GATEWAY_IP lookup main pref $CHAIN_GW_PREF 2>/dev/null || true"
TABLE_CLEAN="ip route flush table $CHAIN_TABLE 2>/dev/null || true"
POST_UP="$RULE_CLEAN; $TABLE_CLEAN; ip route add default dev $CHAIN_IFACE table $CHAIN_TABLE; ip rule add from $CHAIN_GATEWAY_IP lookup main pref $CHAIN_GW_PREF; ip rule add from $CHAIN_CLIENT_SUBNET lookup $CHAIN_TABLE pref $CHAIN_PREF"
POST_DOWN="$RULE_CLEAN; $TABLE_CLEAN"
if [[ -n "$CHAIN_DNS" ]]; then
  POST_UP="$POST_UP; ip route replace $CHAIN_DNS/32 dev $CHAIN_IFACE"
  POST_DOWN="ip route del $CHAIN_DNS/32 dev $CHAIN_IFACE 2>/dev/null || true; $POST_DOWN"
fi

TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT
umask 077
{
  echo "# Managed by Aegis VPN gateway installer: upstream tunnel for $CHAIN_CLIENT_SUBNET."
  echo "[Interface]"
  echo "PrivateKey = $PRIVATE_KEY"
  echo "Address = $CLIENT_ADDR"
  echo "MTU = $CHAIN_MTU"
  echo "Table = off"
  echo "PostUp = $POST_UP"
  echo "PostDown = $POST_DOWN"
  echo
  echo "[Peer]"
  echo "PublicKey = $PEER_PUBLIC_KEY"
  if [[ -n "$PRESHARED_KEY" ]]; then
    echo "PresharedKey = $PRESHARED_KEY"
  fi
  echo "Endpoint = $ENDPOINT"
  echo "AllowedIPs = 0.0.0.0/0"
  echo "PersistentKeepalive = 25"
} > "$TMP"

install -m 600 "$TMP" "$CONF"
echo "[aegis] upstream tunnel config written: $CONF (endpoint $ENDPOINT)"

systemctl enable "wg-quick@$CHAIN_IFACE.service" >/dev/null 2>&1 || true
systemctl restart "wg-quick@$CHAIN_IFACE.service"

sleep 1
if ! systemctl is-active --quiet "wg-quick@$CHAIN_IFACE.service"; then
  echo "[aegis] upstream tunnel failed to start; check: journalctl -u wg-quick@$CHAIN_IFACE" >&2
  exit 1
fi

# An interface can be up while the provider never answers. Wait for a real
# handshake, otherwise the caller would configure firewall and DNS around a dead
# exit and only notice when a client connects.
HANDSHAKE=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if wg show "$CHAIN_IFACE" latest-handshakes 2>/dev/null |
    awk '$2 > 0 { found = 1 } END { exit(found ? 0 : 1) }'; then
    HANDSHAKE=1
    break
  fi
  sleep 1
done
if [[ "$HANDSHAKE" != "1" ]]; then
  echo "[aegis] $CHAIN_IFACE is up but the upstream peer did not answer a handshake within 10s" >&2
  echo "[aegis] check the provider endpoint, that the key pair is still valid, and: wg show $CHAIN_IFACE" >&2
  exit 1
fi
echo "[aegis] upstream tunnel $CHAIN_IFACE is up; $CHAIN_CLIENT_SUBNET exits through it (table $CHAIN_TABLE)"
