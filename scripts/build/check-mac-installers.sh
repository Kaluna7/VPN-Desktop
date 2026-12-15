#!/bin/bash
# Opens every built pkg and fails when the VPN helper or its install script is
# missing: electron-builder leaves a wrong path out without an error.
set -euo pipefail

cd "$(dirname "$0")/../../desktop/release"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

count=0
for pkg in *.pkg; do
  [ -e "$pkg" ] || { echo "no pkg was built" >&2; exit 1; }
  out="$tmp/$count"
  pkgutil --expand-full "$pkg" "$out"
  [ -n "$(find "$out" -path '*/Scripts/postinstall' -perm -u+x)" ] || { echo "$pkg: postinstall is missing" >&2; exit 1; }
  app="$(find "$out" -type d -name 'Aegis VPN.app' | head -n 1)"
  [ -n "$app" ] || { echo "$pkg: the app is missing" >&2; exit 1; }
  for bin in aegis-helper wireguard-go; do
    file="$app/Contents/Resources/helper/$bin"
    [ -x "$file" ] || { echo "$pkg: $bin is missing or not executable" >&2; exit 1; }
    lipo "$file" -verify_arch x86_64 arm64
  done
  codesign --verify --deep --strict "$app"
  echo "$pkg: ok ($(lipo -archs "$app/Contents/MacOS/Aegis VPN"))"
  count=$((count + 1))
done
for dmg in *.dmg; do hdiutil verify -quiet "$dmg"; echo "$dmg: ok"; done
