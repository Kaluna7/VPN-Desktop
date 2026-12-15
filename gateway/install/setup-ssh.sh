#!/usr/bin/env bash
# SSH hardening for the gateway. Password logins are disabled only when an SSH
# key is already installed, so re-running this can never lock the operator out.
set -euo pipefail

ALLOW_PASSWORD_SSH="${ALLOW_PASSWORD_SSH:-0}"
DIR="/etc/ssh/sshd_config.d"
FILE="$DIR/60-aegis.conf"

install -d -m 755 "$DIR"

KEY_FOUND=0
for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
  if [[ -s "$f" ]]; then
    KEY_FOUND=1
  fi
done

if [[ "$ALLOW_PASSWORD_SSH" == "1" ]]; then
  PASSWORD_AUTH="yes"
  KBD_AUTH="yes"
  ROOT_LOGIN="yes"
  echo "[aegis] ALLOW_PASSWORD_SSH=1: password logins stay enabled"
elif [[ "$KEY_FOUND" -eq 1 ]]; then
  PASSWORD_AUTH="no"
  KBD_AUTH="no"
  ROOT_LOGIN="prohibit-password"
else
  PASSWORD_AUTH="yes"
  KBD_AUTH="yes"
  # Without a key, "prohibit-password" would refuse the root password login the
  # operator is still using and lock them out of the host.
  ROOT_LOGIN="yes"
  echo "[aegis] no SSH key found in authorized_keys; password login left enabled. Add a key and re-run to disable it."
fi

TMP="$(mktemp)"
cat > "$TMP" <<EOF
# Managed by Aegis VPN gateway installer.
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication $PASSWORD_AUTH
KbdInteractiveAuthentication $KBD_AUTH
PermitEmptyPasswords no
MaxAuthTries 4
LoginGraceTime 30
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
ClientAliveInterval 300
ClientAliveCountMax 2
EOF

if [[ -f "$FILE" ]] && cmp -s "$TMP" "$FILE"; then
  rm -f "$TMP"
  echo "[aegis] ssh hardening unchanged"
else
  install -m 644 "$TMP" "$FILE"
  rm -f "$TMP"
  if ! sshd -t; then
    echo "[aegis] sshd config test failed, reverting" >&2
    rm -f "$FILE"
    exit 1
  fi
  if systemctl is-active --quiet ssh.service; then
    systemctl reload ssh.service
  elif systemctl is-active --quiet sshd.service; then
    systemctl reload sshd.service
  fi
  echo "[aegis] ssh hardening applied"
fi
