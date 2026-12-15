#!/usr/bin/env bash
# Checks that a provider config is read correctly before it is turned into a
# tunnel. Runs anywhere bash and awk exist: bash gateway/install/test-upstream-fields.sh
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck source=./upstream-fields.sh
. ./upstream-fields.sh

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

# Shape of a Proton WireGuard config: comment lines that repeat "Key = value",
# a dual-stack Address and a commented-out IPv6 Endpoint. Keys are fake.
cat > "$tmp" <<'EOF'
[Interface]
# Bouncing = 2
PrivateKey = cHJpdmF0ZS1rZXktZm9yLXRlc3RzLTAwMDAwMDAwMDA=
Address = 10.2.0.2/32, 2a07:b944::2:2/128
DNS = 10.2.0.1, 2a07:b944::2:1

[Peer]
PublicKey = cHVibGljLWtleS1mb3ItdGVzdHMtMDAwMDAwMDAwMA==
AllowedIPs = 0.0.0.0/0, ::/0
# Endpoint = [2a02:6ea0:d33b:6282::10]:51820
Endpoint = 149.88.103.161:51820
PersistentKeepalive = 25
EOF

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

[[ "$(upstream_field "$tmp" PrivateKey)" == "cHJpdmF0ZS1rZXktZm9yLXRlc3RzLTAwMDAwMDAwMDA=" ]] || fail "PrivateKey"
[[ "$(upstream_field "$tmp" PublicKey)" == "cHVibGljLWtleS1mb3ItdGVzdHMtMDAwMDAwMDAwMA==" ]] || fail "PublicKey"
[[ "$(upstream_field "$tmp" Endpoint)" == "149.88.103.161:51820" ]] || fail "Endpoint must skip the commented IPv6 line"
[[ -z "$(upstream_field "$tmp" PresharedKey)" ]] || fail "an absent key must print nothing"
[[ "$(upstream_ipv4_address "$tmp")" == "10.2.0.2/32" ]] || fail "IPv4 address out of a dual-stack line"

# A config without any IPv4 address must yield nothing rather than an IPv6 one.
cat > "$tmp" <<'EOF'
[Interface]
PrivateKey = cHJpdmF0ZS1rZXktZm9yLXRlc3RzLTAwMDAwMDAwMDA=
Address = 2a07:b944::2:2/128
EOF
[[ -z "$(upstream_ipv4_address "$tmp")" ]] || fail "IPv6-only Address must not produce an IPv4 value"

# Interface names: the chained upstream tunnel is named wgup-sg, so a hyphen
# must pass while names that would break a systemd unit name, a quoted nftables
# match or a shell word must not.
for name in wg0 wgsg wgup-sg wg_up-sg1; do
  wg_iface_valid "$name" || fail "interface name '$name' must be accepted"
done
for name in "" "WG0" "wgup.sg" "wgup/sg" "wgup sg" "waytoolongifacen"; do
  if wg_iface_valid "$name"; then
    fail "interface name '$name' must be refused"
  fi
done

echo "[aegis] upstream field parsing: all assertions passed"
