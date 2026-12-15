#!/bin/sh
# Installs the privileged helper from the app bundle this script ships in. The
# app runs it as root, after the macOS password prompt, when the helper is
# missing: a copy dragged from the .dmg never ran the .pkg's postinstall.
set -eu

src="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d /private/tmp/aegis-helper.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT

# A downloaded app carries the quarantine flag on every file, and macOS refuses
# to run a quarantined tool. cat copies the contents without the flag.
for bin in aegis-helper wireguard-go; do
  cat "$src/$bin" > "$tmp/$bin"
  chmod 755 "$tmp/$bin"
done
"$tmp/aegis-helper" install
