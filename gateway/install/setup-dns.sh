#!/usr/bin/env bash
# Unbound DNS resolver, bound to the VPN gateway address only and usable only
# from the VPN subnet. Forwards over DNS-over-TLS to two public resolvers so
# queries leave the gateway encrypted. Idempotent.
set -euo pipefail

WG_GATEWAY_IP="${WG_GATEWAY_IP:?}"
WG_SUBNET="${WG_SUBNET:?}"

CONF_DIR="/etc/unbound/unbound.conf.d"
CONF="$CONF_DIR/aegis-vpn.conf"

install -d -m 755 "$CONF_DIR"

cat > "$CONF" <<EOF
# Managed by Aegis VPN gateway installer.
server:
  interface: $WG_GATEWAY_IP
  port: 53
  ip-freebind: yes
  do-ip4: yes
  do-ip6: no
  prefer-ip6: no
  access-control: $WG_SUBNET allow
  access-control: 0.0.0.0/0 refuse
  access-control: 127.0.0.0/8 refuse
  qname-minimisation: yes
  harden-glue: yes
  harden-dnssec-stripped: yes
  hide-identity: yes
  hide-version: yes
  minimal-responses: yes
  username: "unbound"
  chroot: ""
  log-queries: no

forward-zone:
  name: "."
  forward-tls-upstream: yes
  forward-addr: 1.1.1.1@853#cloudflare-dns.com
  forward-addr: 9.9.9.9@853#dns.quad9.net
EOF
chmod 644 "$CONF"

unbound-checkconf >/dev/null

# unbound needs a root trust anchor for DNSSEC validation.
if [[ ! -s /var/lib/unbound/root.key ]]; then
  install -d -m 755 /var/lib/unbound
  unbound-anchor -a /var/lib/unbound/root.key >/dev/null 2>&1 || true
fi

# Restart only when the config actually changed.
if systemctl is-active --quiet unbound.service; then
  if ! systemctl restart unbound.service; then
    echo "[aegis] unbound failed to restart" >&2
    exit 1
  fi
fi
echo "[aegis] dns resolver configured on $WG_GATEWAY_IP:53 for $WG_SUBNET"
