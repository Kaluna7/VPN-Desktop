#!/usr/bin/env bash
# Self-healing health check for the Aegis VPN gateway.
# Runs every 30 seconds from aegis-health.timer. Verifies forwarding, the
# WireGuard interface, the firewall table, DNS and the agent; repairs what it
# can and logs every repair. Exits non-zero when a repair did not succeed.
set -uo pipefail

ENV_FILE="/etc/aegis-agent/agent.env"
if [[ -r "$ENV_FILE" ]]; then
  # shellcheck source=/dev/null
  set -a
  source "$ENV_FILE"
  set +a
fi

WG_IFACE="${AGENT_WG_INTERFACE:-wg0}"
NFT_TABLE="${AGENT_NFT_TABLE:-inet aegis}"
DNS_SERVICE="${AGENT_DNS_SERVICE:-unbound}"
FAILED=0

log() { logger -t aegis-health -- "$*"; }

check_forwarding() {
  if [[ "$(sysctl -n net.ipv4.ip_forward 2>/dev/null)" != "1" ]]; then
    sysctl -q -w net.ipv4.ip_forward=1
    log "ip_forward was off; restored"
  fi
}

check_wireguard() {
  if ! ip link show "$WG_IFACE" >/dev/null 2>&1 || ! wg show "$WG_IFACE" >/dev/null 2>&1; then
    log "interface $WG_IFACE is down; restarting wg-quick@$WG_IFACE"
    systemctl restart wg-quick@"$WG_IFACE".service
    sleep 1
    if ! wg show "$WG_IFACE" >/dev/null 2>&1; then
      log "interface $WG_IFACE still down after restart"
      FAILED=1
    fi
  fi
}

check_firewall() {
  # shellcheck disable=SC2086
  if ! nft list table $NFT_TABLE >/dev/null 2>&1; then
    log "nftables table $NFT_TABLE missing; reloading /etc/nftables.conf"
    if ! nft -f /etc/nftables.conf; then
      log "nftables reload failed"
      FAILED=1
    fi
  fi
}

check_dns() {
  if [[ -n "$DNS_SERVICE" ]] && ! systemctl is-active --quiet "$DNS_SERVICE"; then
    log "$DNS_SERVICE is not active; restarting"
    if ! systemctl restart "$DNS_SERVICE"; then
      log "$DNS_SERVICE restart failed"
      FAILED=1
    fi
  fi
}

check_agent() {
  if ! systemctl is-active --quiet aegis-agent.service; then
    log "aegis-agent is not active; restarting"
    if ! systemctl restart aegis-agent.service; then
      log "aegis-agent restart failed"
      FAILED=1
    fi
  fi
}

check_forwarding
check_wireguard
check_firewall
check_dns
check_agent

exit "$FAILED"
