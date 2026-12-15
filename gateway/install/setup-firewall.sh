#!/usr/bin/env bash
# nftables policy for the VPN gateway: default deny inbound, VPN clients may
# only egress through the uplink interface, IPv6 forwarding is refused.
# Idempotent: the ruleset is regenerated, validated, then swapped in atomically.
set -euo pipefail

WG_IFACE="${WG_IFACE:?}"
WG_SUBNET="${WG_SUBNET:?}"
WG_PORT="${WG_PORT:?}"
EGRESS_IFACE="${EGRESS_IFACE:?}"
AGENT_PORT="${AGENT_PORT:?}"
CONTROL_PLANE_ALLOW="${CONTROL_PLANE_ALLOW:-0.0.0.0/0}"

TARGET="/etc/nftables.conf"
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

if [[ "$CONTROL_PLANE_ALLOW" == "0.0.0.0/0" ]]; then
  AGENT_RULE="    tcp dport $AGENT_PORT accept"
else
  AGENT_RULE="    ip saddr $CONTROL_PLANE_ALLOW tcp dport $AGENT_PORT accept"
fi

cat > "$TMP" <<EOF
#!/usr/sbin/nft -f
# Managed by Aegis VPN gateway installer.
flush ruleset

table inet aegis {
  chain input {
    type filter hook input priority filter; policy drop;
    iif lo accept
    ct state established,related accept
    ct state invalid drop
    ip protocol icmp icmp type echo-request limit rate 5/second accept
    icmpv6 type { echo-request, nd-neighbor-solicit, nd-router-advert, nd-neighbor-advert } accept
    tcp dport 22 accept
    udp dport $WG_PORT accept
$AGENT_RULE
    iifname "$WG_IFACE" udp dport 53 accept
    iifname "$WG_IFACE" tcp dport 53 accept
  }

  chain forward {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
    meta nfproto ipv6 drop
    iifname "$WG_IFACE" oifname "$EGRESS_IFACE" ip saddr $WG_SUBNET accept
    iifname "$EGRESS_IFACE" oifname "$WG_IFACE" ct state established,related accept
  }

  chain output {
    type filter hook output priority filter; policy accept;
  }

  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "$EGRESS_IFACE" ip saddr $WG_SUBNET masquerade
  }
}
EOF

if ! nft -c -f "$TMP"; then
  echo "[aegis] generated nftables ruleset is invalid; existing rules left untouched" >&2
  exit 1
fi

if [[ -f "$TARGET" ]] && cmp -s "$TMP" "$TARGET"; then
  echo "[aegis] nftables ruleset unchanged"
else
  install -m 644 "$TMP" "$TARGET"
  echo "[aegis] nftables ruleset updated"
fi
nft -f "$TARGET"
echo "[aegis] nftables loaded: input deny by default, NAT for $WG_SUBNET via $EGRESS_IFACE"
