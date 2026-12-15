#!/usr/bin/env bash
# Builds/installs the gateway agent binary, mints the mutual TLS material,
# writes env + systemd units and the control-plane registration payload.
# Idempotent: existing keys and certificates are kept.
set -euo pipefail

AGENT_DIR="/etc/aegis-agent"
BIN="/usr/local/bin/aegis-agent"
AGENT_SRC="$SCRIPT_DIR/../agent"

install -d -m 750 "$AGENT_DIR"

# --- binary ------------------------------------------------------------------
if [[ -n "${AGENT_BINARY:-}" && -f "${AGENT_BINARY}" ]]; then
  install -m 755 "${AGENT_BINARY}" "$BIN"
  echo "[aegis] agent binary installed from AGENT_BINARY"
elif command -v go >/dev/null 2>&1 && [[ -f "$AGENT_SRC/go.mod" ]]; then
  ( cd "$AGENT_SRC" && CGO_ENABLED=0 go build -trimpath -o "$BIN" ./cmd/aegis-agent )
  chmod 755 "$BIN"
  echo "[aegis] agent binary built from source"
elif [[ ! -x "$BIN" ]]; then
  echo "no Go toolchain and no AGENT_BINARY given; install golang or pass AGENT_BINARY=/path/to/aegis-agent" >&2
  exit 1
else
  echo "[aegis] keeping existing agent binary"
fi

# --- certificate authority ---------------------------------------------------
if [[ ! -s "$AGENT_DIR/ca.key" || ! -s "$AGENT_DIR/ca.crt" ]]; then
  openssl ecparam -name prime256v1 -genkey -noout -out "$AGENT_DIR/ca.key" 2>/dev/null
  openssl req -x509 -new -key "$AGENT_DIR/ca.key" -sha256 -days 3650 \
    -subj "/CN=Aegis VPN Gateway CA" -out "$AGENT_DIR/ca.crt"
  chmod 600 "$AGENT_DIR/ca.key"
  echo "[aegis] gateway CA created"
fi

EXT="$AGENT_DIR/server.ext"
cat > "$EXT" <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:$PUBLIC_ENDPOINT,IP:$WG_GATEWAY_IP,DNS:$(hostname -f 2>/dev/null || hostname)
EOF

if [[ ! -s "$AGENT_DIR/server.key" || ! -s "$AGENT_DIR/server.crt" ]]; then
  openssl ecparam -name prime256v1 -genkey -noout -out "$AGENT_DIR/server.key" 2>/dev/null
  openssl req -new -key "$AGENT_DIR/server.key" -subj "/CN=$LOCATION_SLUG" -out "$AGENT_DIR/server.csr"
  openssl x509 -req -in "$AGENT_DIR/server.csr" -CA "$AGENT_DIR/ca.crt" -CAkey "$AGENT_DIR/ca.key" \
    -CAcreateserial -out "$AGENT_DIR/server.crt" -days 3650 -sha256 -extfile "$EXT" >/dev/null 2>&1
  rm -f "$AGENT_DIR/server.csr"
  echo "[aegis] server certificate created"
fi

if [[ ! -s "$AGENT_DIR/client.key" || ! -s "$AGENT_DIR/client.crt" ]]; then
  cat > "$AGENT_DIR/client.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=clientAuth
EOF
  openssl ecparam -name prime256v1 -genkey -noout -out "$AGENT_DIR/client.key" 2>/dev/null
  openssl req -new -key "$AGENT_DIR/client.key" -subj "/CN=aegis-control-plane" -out "$AGENT_DIR/client.csr"
  openssl x509 -req -in "$AGENT_DIR/client.csr" -CA "$AGENT_DIR/ca.crt" -CAkey "$AGENT_DIR/ca.key" \
    -CAcreateserial -out "$AGENT_DIR/client.crt" -days 3650 -sha256 -extfile "$AGENT_DIR/client.ext" >/dev/null 2>&1
  rm -f "$AGENT_DIR/client.csr" "$AGENT_DIR/client.ext"
  echo "[aegis] control plane client certificate created"
fi
rm -f "$EXT"

chmod 600 "$AGENT_DIR/ca.key" "$AGENT_DIR/server.key" "$AGENT_DIR/client.key"
chmod 644 "$AGENT_DIR/ca.crt" "$AGENT_DIR/server.crt" "$AGENT_DIR/client.crt"

# --- agent environment -------------------------------------------------------
ENV_OUT="$AGENT_DIR/agent.env"
TMP_ENV="$(mktemp)"
cat > "$TMP_ENV" <<EOF
AGENT_LISTEN=0.0.0.0:$AGENT_PORT
AGENT_TLS_CERT=$AGENT_DIR/server.crt
AGENT_TLS_KEY=$AGENT_DIR/server.key
AGENT_CLIENT_CA=$AGENT_DIR/ca.crt
AGENT_HMAC_SECRET=$AGENT_HMAC_SECRET
AGENT_WG_INTERFACE=$WG_IFACE
AGENT_SUBNET=$WG_SUBNET
AGENT_GATEWAY_IP=$WG_GATEWAY_IP
AGENT_EGRESS_IP=$EGRESS_IP
AGENT_MAX_PEERS=$MAX_PEERS
AGENT_NFT_TABLE="inet aegis"
AGENT_DNS_SERVICE=unbound
EOF
if [[ -f "$ENV_OUT" ]] && cmp -s "$TMP_ENV" "$ENV_OUT"; then
  rm -f "$TMP_ENV"
else
  install -m 600 "$TMP_ENV" "$ENV_OUT"
  rm -f "$TMP_ENV"
  echo "[aegis] agent environment written"
fi

# --- systemd -----------------------------------------------------------------
cat > /etc/systemd/system/aegis-agent.service <<'EOF'
[Unit]
Description=Aegis VPN gateway agent
After=network-online.target wg-quick@wg0.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/aegis-agent/agent.env
ExecStart=/usr/local/bin/aegis-agent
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

install -m 755 "$SCRIPT_DIR/aegis-healthcheck.sh" /usr/local/bin/aegis-healthcheck.sh

cat > /etc/systemd/system/aegis-health.service <<'EOF'
[Unit]
Description=Aegis VPN gateway self-healing check
After=wg-quick@wg0.service nftables.service unbound.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/aegis-healthcheck.sh
EOF

cat > /etc/systemd/system/aegis-health.timer <<'EOF'
[Unit]
Description=Run the Aegis gateway self-healing check every 30 seconds

[Timer]
OnBootSec=30s
OnUnitActiveSec=30s
AccuracySec=5s
Unit=aegis-health.service

[Install]
WantedBy=timers.target
EOF

# --- registration payload ----------------------------------------------------
PUBLIC_KEY="$(wg pubkey < "/etc/wireguard/$WG_IFACE.privatekey")"
CERT_FP="$(openssl x509 -in "$AGENT_DIR/server.crt" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')"
HOST_FQDN="$(hostname -f 2>/dev/null || hostname)"

jq -n \
  --arg slug "$LOCATION_SLUG" \
  --arg name "$LOCATION_NAME" \
  --arg cc "$COUNTRY_CODE" \
  --arg city "$CITY" \
  --arg host "$HOST_FQDN" \
  --arg endpoint "$PUBLIC_ENDPOINT" \
  --argjson port "$WG_PORT" \
  --arg subnet "$WG_SUBNET" \
  --arg gwy "$WG_GATEWAY_IP" \
  --arg pubkey "$PUBLIC_KEY" \
  --argjson mtu "$WG_MTU" \
  --arg egress "$EGRESS_IP" \
  --arg agent "https://$PUBLIC_ENDPOINT:$AGENT_PORT" \
  --arg fp "$CERT_FP" \
  --argjson maxpeers "$MAX_PEERS" \
  '{
    slug: $slug, name: $name, country_code: $cc, city: $city, hostname: $host,
    endpoint: $endpoint, port: $port, subnet: $subnet, gateway_ip: $gwy,
    dns_servers: [$gwy], public_key: $pubkey, mtu: $mtu, egress_ip: $egress,
    agent_url: $agent, agent_cert_fp: $fp, max_peers: $maxpeers
  }' > "$AGENT_DIR/registration.json"
chmod 600 "$AGENT_DIR/registration.json"

echo "[aegis] agent installed"
echo "  wireguard public key : $PUBLIC_KEY"
echo "  agent certificate fp : $CERT_FP"
