#!/usr/bin/env bash
# Runs the desktop client on a headless host: a virtual display, a window
# manager, a loopback VNC server and Electron. noVNC (separate unit) bridges the
# display to a browser; nothing here listens on a public interface.
set -euo pipefail

DESKTOP_DIR="${DESKTOP_DIR:-/root/aegis/src/desktop}"
DISPLAY_NUM="${DISPLAY_NUM:-99}"
export DISPLAY=":${DISPLAY_NUM}"
export AEGIS_API_URL="${AEGIS_API_URL:-https://2-25-248-184.sslip.io/api/v1}"
export ELECTRON_DISABLE_SECURITY_WARNINGS=1

Xvfb ":${DISPLAY_NUM}" -screen 0 1360x900x24 -nolisten tcp -ac >/var/log/aegis-xvfb.log 2>&1 &
trap 'kill 0' EXIT

# Xvfb creates the socket asynchronously; wait for it before starting clients.
for _ in $(seq 20); do
  [ -e "/tmp/.X11-unix/X${DISPLAY_NUM}" ] && break
  sleep 0.2
done

openbox >/var/log/aegis-openbox.log 2>&1 &
# The VNC server stays on loopback and relies on the reverse proxy for auth.
x11vnc -display ":${DISPLAY_NUM}" -rfbport 5900 -localhost -forever -shared -nopw -quiet \
  >/var/log/aegis-x11vnc.log 2>&1 &

cd "$DESKTOP_DIR"
# Chromium refuses its own sandbox when it runs as root.
"$DESKTOP_DIR/node_modules/.bin/electron" "$DESKTOP_DIR" \
  --no-sandbox --disable-gpu --disable-dev-shm-usage >/var/log/aegis-electron.log 2>&1 &

wait
