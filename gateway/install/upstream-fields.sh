#!/usr/bin/env bash
# Reads values out of a WireGuard provider config without echoing secrets.
# Sourced by setup-upstream-chain.sh and exercised by test-upstream-fields.sh.

# upstream_field <conf> <key>: value of the first "Key = value" line, comments
# stripped. Prints nothing when the key is absent.
upstream_field() {
  local conf="$1" key="$2"
  awk -v key="$key" '
    {
      line = $0
      sub(/[[:space:]]*#.*$/, "", line)
      if (line ~ "^[[:space:]]*" key "[[:space:]]*=") {
        sub("^[[:space:]]*" key "[[:space:]]*=[[:space:]]*", "", line)
        gsub(/[[:space:]]+$/, "", line)
        print line
        exit
      }
    }
  ' "$conf"
}

# upstream_ipv4_address <conf>: the IPv4 entry of an "Address =" line, which some
# providers give as a dual-stack list ("10.2.0.2/32, 2a07:b944::2:2/128").
upstream_ipv4_address() {
  upstream_field "$1" Address | tr ',' '\n' |
    awk '/\./ { gsub(/[[:space:]]/, ""); print; exit }'
}

# wg_iface_valid <name>: an interface name the kernel accepts and that stays
# harmless inside a systemd unit name and a quoted nftables match. Hyphens are
# allowed: the chained upstream tunnel is named wgup-sg.
wg_iface_valid() {
  [[ "$1" =~ ^[a-z0-9_-]{1,15}$ ]]
}
