#!/usr/bin/env bash
# WireGuard interface + kernel forwarding settings. Idempotent.
set -euo pipefail

WG_IFACE="${WG_IFACE:?}"
WG_SUBNET="${WG_SUBNET:?}"
WG_GATEWAY_IP="${WG_GATEWAY_IP:?}"
WG_PORT="${WG_PORT:?}"
WG_MTU="${WG_MTU:?}"

WG_DIR="/etc/wireguard"
SYSCTL_FILE="/etc/sysctl.d/99-aegis-gateway.conf"

install -d -m 700 "$WG_DIR"

# --- kernel forwarding -------------------------------------------------------
# IPv4 forwarding on; IPv6 forwarding stays off so a v6 leak cannot be routed.
cat > "$SYSCTL_FILE" <<'EOF'
# Managed by Aegis VPN gateway installer.
net.ipv4.ip_forward=1
net.ipv6.conf.all.forwarding=0
net.ipv6.conf.default.forwarding=0
net.ipv4.conf.all.src_valid_mark=1
EOF
sysctl -q -p "$SYSCTL_FILE"

# --- keys --------------------------------------------------------------------
if [[ ! -s "$WG_DIR/$WG_IFACE.privatekey" ]]; then
  umask 077
  wg genkey > "$WG_DIR/$WG_IFACE.privatekey"
fi
if [[ ! -s "$WG_DIR/$WG_IFACE.publickey" ]]; then
  wg pubkey < "$WG_DIR/$WG_IFACE.privatekey" > "$WG_DIR/$WG_IFACE.publickey"
fi
chmod 600 "$WG_DIR/$WG_IFACE.privatekey"
chmod 644 "$WG_DIR/$WG_IFACE.publickey"

PRIVATE_KEY="$(cat "$WG_DIR/$WG_IFACE.privatekey")"
SUBNET_BITS="${WG_SUBNET#*/}"
CONF="$WG_DIR/$WG_IFACE.conf"

TMP_CONF="$(mktemp)"
chmod 600 "$TMP_CONF"
cat > "$TMP_CONF" <<EOF
# Managed by Aegis VPN gateway installer. Peers are added at runtime by aegis-agent.
[Interface]
Address = $WG_GATEWAY_IP/$SUBNET_BITS
ListenPort = $WG_PORT
PrivateKey = $PRIVATE_KEY
MTU = $WG_MTU
SaveConfig = false
EOF

if [[ -f "$CONF" ]] && cmp -s "$TMP_CONF" "$CONF"; then
  rm -f "$TMP_CONF"
  echo "[aegis] wireguard config unchanged"
else
  # Only reload the interface when it already exists; otherwise systemd starts it.
  if ip link show "$WG_IFACE" >/dev/null 2>&1; then
    install -m 600 "$TMP_CONF" "$CONF"
    rm -f "$TMP_CONF"
    systemctl restart wg-quick@"$WG_IFACE".service
  else
    install -m 600 "$TMP_CONF" "$CONF"
    rm -f "$TMP_CONF"
  fi
  echo "[aegis] wireguard config written"
fi

echo "[aegis] interface address must be $WG_GATEWAY_IP in $WG_SUBNET"
