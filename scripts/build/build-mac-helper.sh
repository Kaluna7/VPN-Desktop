#!/bin/bash
# Builds the macOS pieces that ship inside the app: aegis-helper and
# wireguard-go as universal binaries, so one pkg covers Intel and Apple silicon.
# Run on macOS (lipo is only there); Xcode command line tools are enough.
set -euo pipefail

cd "$(dirname "$0")/../.."
out="$(pwd)/desktop/resources/helper"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$out"

for arch in amd64 arm64; do
  mkdir -p "$tmp/$arch"
  echo "building helper for darwin/$arch"
  (cd helper && CGO_ENABLED=0 GOOS=darwin GOARCH="$arch" go build -trimpath -o "$tmp/$arch/aegis-helper" ./cmd/aegis-helper)
  echo "building wireguard-go for darwin/$arch"
  (cd helper && CGO_ENABLED=0 GOOS=darwin GOARCH="$arch" GOBIN="$tmp/$arch" \
    go install golang.zx2c4.com/wireguard/cmd/wireguard-go@latest)
done

lipo -create "$tmp/amd64/aegis-helper" "$tmp/arm64/aegis-helper" -output "$out/aegis-helper"
lipo -create "$tmp/amd64/wireguard-go" "$tmp/arm64/wireguard-go" -output "$out/wireguard-go"
chmod 755 "$out/aegis-helper" "$out/wireguard-go"
echo "wrote $out/aegis-helper and $out/wireguard-go (universal)"
