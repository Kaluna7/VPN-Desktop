#!/usr/bin/env bash
# Adds a second location to a host that already runs a direct Aegis gateway.
# Clients of the new location terminate on their own interface here, but their
# traffic exits through an upstream WireGuard provider in the advertised
# country. Usage: sudo ./add-chained-location.sh singapore-chained.env
# Safe to re-run: every step converges to the same state.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./upstream-fields.sh
. "$SCRIPT_DIR/upstream-fields.sh"
ENV_FILE="${1:-}"

if [[ -z "$ENV_FILE" || ! -f "$ENV_FILE" ]]; then
  echo "usage: sudo $0 <chained-location.env>" >&2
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
: "${WG_IFACE:?WG_IFACE is required}"
: "${WG_SUBNET:?WG_SUBNET is required}"
: "${WG_GATEWAY_IP:?WG_GATEWAY_IP is required}"
: "${PUBLIC_ENDPOINT:?PUBLIC_ENDPOINT is required}"
: "${AGENT_HMAC_SECRET:?AGENT_HMAC_SECRET is required}"
: "${CHAIN_IFACE:?CHAIN_IFACE is required}"
: "${CHAIN_SOURCE_CONF:?CHAIN_SOURCE_CONF is required}"
: "${CHAIN_DNS:?CHAIN_DNS is required}"

for v in PUBLIC_ENDPOINT AGENT_HMAC_SECRET; do
  if [[ "${!v}" == CHANGE_ME* ]]; then
    echo "$v still holds its placeholder value; edit $ENV_FILE first" >&2
    exit 1
  fi
done

WG_PORT="${WG_PORT:-51821}"
WG_MTU="${WG_MTU:-1280}"
MAX_PEERS="${MAX_PEERS:-250}"
AGENT_PORT="${AGENT_PORT:-9444}"
EGRESS_IFACE="${EGRESS_IFACE:-eth0}"
EGRESS_IP="${EGRESS_IP:-}"
CONTROL_PLANE_ALLOW="${CONTROL_PLANE_ALLOW:-0.0.0.0/0}"
CHAIN_TABLE="${CHAIN_TABLE:-200}"
CHAIN_PREF="${CHAIN_PREF:-2000}"
CHAIN_MTU="${CHAIN_MTU:-1420}"

# The direct gateway already on this host; its rules are kept in the new ruleset.
PRIMARY_WG_IFACE="${PRIMARY_WG_IFACE:-wg0}"
PRIMARY_WG_PORT="${PRIMARY_WG_PORT:-51820}"
PRIMARY_WG_SUBNET="${PRIMARY_WG_SUBNET:-10.81.0.0/24}"
PRIMARY_AGENT_PORT="${PRIMARY_AGENT_PORT:-9443}"

CA_DIR="${CA_DIR:-/etc/aegis-agent}"
AGENT_DIR="${AGENT_DIR:-/etc/aegis-agent-$LOCATION_SLUG}"
AGENT_UNIT="${AGENT_UNIT:-aegis-agent-$LOCATION_SLUG}"
DNS_UNIT="${DNS_UNIT:-unbound-$LOCATION_SLUG}"
AGENT_BINARY="${AGENT_BINARY:-/usr/local/bin/aegis-agent}"

fail() {
  echo "[aegis] $1" >&2
  exit 1
}

# Both subnets in this project are /24; comparing three octets is enough and
# avoids depending on gawk for bitwise arithmetic.
if [[ ! "$WG_SUBNET" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/24$ ]]; then
  fail "WG_SUBNET must look like 10.80.0.0/24"
fi
if [[ ! "$WG_GATEWAY_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  fail "WG_GATEWAY_IP must be an IPv4 address"
fi
if [[ "$(cut -d. -f1-3 <<<"$WG_SUBNET")" != "$(cut -d. -f1-3 <<<"$WG_GATEWAY_IP")" ]]; then
  fail "WG_GATEWAY_IP must be inside WG_SUBNET"
fi
if [[ "$WG_SUBNET" == "$PRIMARY_WG_SUBNET" ]]; then
  fail "WG_SUBNET must differ from the direct gateway subnet $PRIMARY_WG_SUBNET"
fi
if [[ "$WG_IFACE" == "$PRIMARY_WG_IFACE" || "$WG_IFACE" == "$CHAIN_IFACE" ]]; then
  fail "WG_IFACE must differ from $PRIMARY_WG_IFACE and $CHAIN_IFACE"
fi
for iface in "$WG_IFACE" "$CHAIN_IFACE"; do
  if ! wg_iface_valid "$iface"; then
    fail "interface name '$iface' must be 1-15 characters: lowercase letters, digits, hyphen or underscore"
  fi
done
if [[ "$WG_PORT" == "$PRIMARY_WG_PORT" ]]; then
  fail "WG_PORT must differ from the direct gateway port $PRIMARY_WG_PORT"
fi
if [[ "$AGENT_PORT" == "$PRIMARY_AGENT_PORT" ]]; then
  fail "AGENT_PORT must differ from the direct gateway agent port $PRIMARY_AGENT_PORT"
fi
if [[ ! "$PUBLIC_ENDPOINT" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  fail "PUBLIC_ENDPOINT must be an IPv4 address"
fi
if [[ ! "$CHAIN_DNS" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  fail "CHAIN_DNS must be the upstream provider's IPv4 resolver"
fi
if [[ ${#AGENT_HMAC_SECRET} -lt 32 ]]; then
  fail "AGENT_HMAC_SECRET must be at least 32 characters, use: openssl rand -hex 32"
fi
if ! ip link show "$EGRESS_IFACE" >/dev/null 2>&1; then
  fail "EGRESS_IFACE $EGRESS_IFACE does not exist on this host"
fi
for f in "$CA_DIR/ca.crt" "$CA_DIR/server.crt" "$CA_DIR/server.key"; do
  [[ -f "$f" ]] || fail "missing $f; run install-gateway.sh for the direct gateway first"
done
[[ -x "$AGENT_BINARY" ]] || fail "missing $AGENT_BINARY; build the agent first"
[[ -f "$CHAIN_SOURCE_CONF" ]] || fail "upstream config not found: $CHAIN_SOURCE_CONF"

echo "[aegis] creating interface $WG_IFACE ($WG_GATEWAY_IP in $WG_SUBNET, port $WG_PORT, MTU $WG_MTU)"
install -d -m 700 /etc/wireguard
CONF="/etc/wireguard/$WG_IFACE.conf"
if [[ ! -f "$CONF" ]]; then
  PRIVATE_KEY="$(wg genkey)"
  umask 077
  cat > "$CONF" <<EOF
# Managed by Aegis VPN gateway installer. Peers are added at runtime by the agent.
[Interface]
Address = $WG_GATEWAY_IP/24
ListenPort = $WG_PORT
PrivateKey = $PRIVATE_KEY
MTU = $WG_MTU
SaveConfig = false
EOF
  chmod 600 "$CONF"
else
  echo "[aegis] keeping existing $CONF"
fi

echo "[aegis] building upstream tunnel $CHAIN_IFACE"
CHAIN_IFACE="$CHAIN_IFACE" \
  CHAIN_SOURCE_CONF="$CHAIN_SOURCE_CONF" \
  CHAIN_CLIENT_SUBNET="$WG_SUBNET" \
  CHAIN_TABLE="$CHAIN_TABLE" \
  CHAIN_PREF="$CHAIN_PREF" \
  CHAIN_MTU="$CHAIN_MTU" \
  CHAIN_DNS="$CHAIN_DNS" \
  "$SCRIPT_DIR/setup-upstream-chain.sh"

systemctl enable "wg-quick@$WG_IFACE.service" >/dev/null 2>&1 || true
systemctl restart "wg-quick@$WG_IFACE.service"
sleep 1
systemctl is-active --quiet "wg-quick@$WG_IFACE.service" ||
  fail "interface $WG_IFACE failed to start; check: journalctl -u wg-quick@$WG_IFACE"

echo "[aegis] writing nftables ruleset for both gateways"
if [[ "$CONTROL_PLANE_ALLOW" == "0.0.0.0/0" ]]; then
  AGENT_RULES="    tcp dport $PRIMARY_AGENT_PORT accept
    tcp dport $AGENT_PORT accept"
else
  AGENT_RULES="    ip saddr $CONTROL_PLANE_ALLOW tcp dport $PRIMARY_AGENT_PORT accept
    ip saddr $CONTROL_PLANE_ALLOW tcp dport $AGENT_PORT accept"
fi

TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT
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
    udp dport $PRIMARY_WG_PORT accept
    udp dport $WG_PORT accept
$AGENT_RULES
    iifname "$PRIMARY_WG_IFACE" udp dport 53 accept
    iifname "$PRIMARY_WG_IFACE" tcp dport 53 accept
    iifname "$WG_IFACE" udp dport 53 accept
    iifname "$WG_IFACE" tcp dport 53 accept
  }

  chain forward {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
    meta nfproto ipv6 drop
    iifname "$PRIMARY_WG_IFACE" oifname "$EGRESS_IFACE" ip saddr $PRIMARY_WG_SUBNET accept
    iifname "$EGRESS_IFACE" oifname "$PRIMARY_WG_IFACE" ct state established,related accept
    iifname "$WG_IFACE" oifname "$CHAIN_IFACE" ip saddr $WG_SUBNET accept
    iifname "$CHAIN_IFACE" oifname "$WG_IFACE" ct state established,related accept
  }

  chain output {
    type filter hook output priority filter; policy accept;
  }

  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "$EGRESS_IFACE" ip saddr $PRIMARY_WG_SUBNET masquerade
    oifname "$CHAIN_IFACE" ip saddr $WG_SUBNET masquerade
  }
}
EOF

if ! nft -c -f "$TMP"; then
  fail "generated nftables ruleset is invalid; existing rules left untouched"
fi
install -m 644 "$TMP" /etc/nftables.conf
nft -f /etc/nftables.conf
systemctl enable nftables.service >/dev/null 2>&1 || true
systemctl restart nftables.service

echo "[aegis] writing resolver $DNS_UNIT on $WG_GATEWAY_IP"
install -d -m 755 /etc/unbound
cat > "/etc/unbound/$DNS_UNIT.conf" <<EOF
# Managed by Aegis VPN gateway installer: resolver for $LOCATION_NAME.
server:
  interface: $WG_GATEWAY_IP
  port: 53
  # Own pidfile: the resolver of the direct gateway already owns the default one.
  pidfile: "/run/$DNS_UNIT.pid"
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
  forward-addr: $CHAIN_DNS
EOF
# The script runs under umask 077 for the key material it writes; the resolver
# config holds no secrets and is kept readable like the other unbound snippets.
chmod 644 "/etc/unbound/$DNS_UNIT.conf"
unbound-checkconf "/etc/unbound/$DNS_UNIT.conf" >/dev/null ||
  fail "unbound config for $DNS_UNIT is invalid"

cat > "/etc/systemd/system/$DNS_UNIT.service" <<EOF
[Unit]
Description=Aegis VPN resolver for $LOCATION_NAME ($WG_GATEWAY_IP)
After=network-online.target wg-quick@$WG_IFACE.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/sbin/unbound -d -c /etc/unbound/$DNS_UNIT.conf
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

echo "[aegis] writing agent $AGENT_UNIT on port $AGENT_PORT"
install -d -m 750 "$AGENT_DIR"
umask 077
cat > "$AGENT_DIR/agent.env" <<EOF
AGENT_LISTEN=0.0.0.0:$AGENT_PORT
AGENT_TLS_CERT=$CA_DIR/server.crt
AGENT_TLS_KEY=$CA_DIR/server.key
AGENT_CLIENT_CA=$CA_DIR/ca.crt
AGENT_HMAC_SECRET=$AGENT_HMAC_SECRET
AGENT_WG_INTERFACE=$WG_IFACE
AGENT_SUBNET=$WG_SUBNET
AGENT_GATEWAY_IP=$WG_GATEWAY_IP
AGENT_EGRESS_IP=$EGRESS_IP
AGENT_MAX_PEERS=$MAX_PEERS
AGENT_NFT_TABLE="inet aegis"
AGENT_DNS_SERVICE=$DNS_UNIT
EOF
chmod 600 "$AGENT_DIR/agent.env"

cat > "/etc/systemd/system/$AGENT_UNIT.service" <<EOF
[Unit]
Description=Aegis VPN gateway agent ($LOCATION_NAME)
After=network-online.target wg-quick@$WG_IFACE.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=$AGENT_DIR/agent.env
ExecStart=$AGENT_BINARY
Restart=always
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ProtectKernelTunables=yes
ProtectControlGroups=yes
ReadOnlyPaths=/etc /usr
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN

[Install]
WantedBy=multi-user.target
EOF

PUBLIC_KEY="$(wg show "$WG_IFACE" public-key)"
CERT_FP="$(openssl x509 -in "$CA_DIR/server.crt" -noout -fingerprint -sha256 |
  cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')"
EGRESS_LINE=""
if [[ -n "$EGRESS_IP" ]]; then
  EGRESS_LINE="  \"egress_ip\": \"$EGRESS_IP\","
fi
cat > "$AGENT_DIR/registration.json" <<EOF
{
  "slug": "$LOCATION_SLUG",
  "name": "$LOCATION_NAME",
  "country_code": "$COUNTRY_CODE",
  "city": "$CITY",
  "hostname": "$(hostname -f 2>/dev/null || hostname)",
  "endpoint": "$PUBLIC_ENDPOINT",
  "port": $WG_PORT,
  "subnet": "$WG_SUBNET",
  "gateway_ip": "$WG_GATEWAY_IP",
  "dns_servers": ["$WG_GATEWAY_IP"],
  "public_key": "$PUBLIC_KEY",
  "mtu": $WG_MTU,
$EGRESS_LINE
  "agent_url": "https://$PUBLIC_ENDPOINT:$AGENT_PORT",
  "agent_cert_fp": "$CERT_FP",
  "max_peers": $MAX_PEERS
}
EOF
chmod 600 "$AGENT_DIR/registration.json"

systemctl daemon-reload
systemctl enable "$DNS_UNIT.service" >/dev/null 2>&1 || true
systemctl restart "$DNS_UNIT.service"
systemctl enable "$AGENT_UNIT.service" >/dev/null 2>&1 || true
systemctl restart "$AGENT_UNIT.service"
sleep 2

for unit in "wg-quick@$WG_IFACE" "wg-quick@$CHAIN_IFACE" "$DNS_UNIT" "$AGENT_UNIT"; do
  systemctl is-active --quiet "$unit" || fail "$unit is not active; check: journalctl -u $unit"
done

echo "[aegis] checking the agent answers a signed request"
if ! AGENT_ENV="$AGENT_DIR/agent.env" AGENT_PORT="$AGENT_PORT" CA_DIR="$CA_DIR" python3 - <<'PY'
import hashlib, hmac, http.client, os, ssl, sys, time

env = dict(
    line.split("=", 1)
    for line in open(os.environ["AGENT_ENV"])
    if "=" in line and not line.startswith("#")
)
secret = env["AGENT_HMAC_SECRET"].strip()
ts = str(int(time.time()))
nl = chr(10)
sig = hmac.new(secret.encode(), (ts + nl + "GET" + nl + "/v1/health" + nl).encode(), hashlib.sha256).hexdigest()
# The probe runs over loopback while the certificate names the public endpoint,
# so the chain is verified against the gateway CA but not the hostname.
ctx = ssl.create_default_context(cafile=os.path.join(os.environ["CA_DIR"], "ca.crt"))
ctx.check_hostname = False
ctx.load_cert_chain(os.path.join(os.environ["CA_DIR"], "client.crt"), os.path.join(os.environ["CA_DIR"], "client.key"))
conn = http.client.HTTPSConnection("127.0.0.1", int(os.environ["AGENT_PORT"]), context=ctx, timeout=10)
conn.request("GET", "/v1/health", headers={"X-Aegis-Timestamp": ts, "X-Aegis-Signature": sig})
res = conn.getresponse()
body = res.read().decode()
conn.close()
print("[aegis] agent health:", res.status, body.strip())
sys.exit(0 if res.status == 200 else 1)
PY
then
  fail "agent $AGENT_UNIT did not answer a signed health request"
fi

echo
echo "[aegis] $LOCATION_NAME gateway is ready (exit via $CHAIN_IFACE)"
echo "  interface    : $WG_IFACE ($WG_GATEWAY_IP in $WG_SUBNET, port $WG_PORT, MTU $WG_MTU)"
echo "  upstream     : $CHAIN_IFACE -> $(awk -F' = ' '/^Endpoint/ {print $2}' "/etc/wireguard/$CHAIN_IFACE.conf")"
echo "  resolver     : $DNS_UNIT on $WG_GATEWAY_IP (forwards to $CHAIN_DNS)"
echo "  agent        : https://$PUBLIC_ENDPOINT:$AGENT_PORT ($AGENT_UNIT)"
echo "  registration : $AGENT_DIR/registration.json"
echo
echo "Register this gateway with the control plane as an administrator:"
echo "  curl -X POST https://CONTROL_PLANE/api/v1/admin/servers \\"
echo "    -H 'Authorization: Bearer ADMIN_ACCESS_TOKEN' \\"
echo "    -H 'Content-Type: application/json' \\"
echo "    --data @$AGENT_DIR/registration.json"
