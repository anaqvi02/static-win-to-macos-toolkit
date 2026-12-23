#!/usr/bin/env bash
set -euo pipefail

BIN="${1:?Usage: $0 <path-to-macos-binary>}"

echo "=== Architecture Check ==="
FILE_OUT="$(file "$BIN")"
echo "$FILE_OUT"
echo "$FILE_OUT" | grep -q "Mach-O 64-bit executable arm64" || {
  echo "FAIL: binary is not a native ARM64 Mach-O executable" >&2
  exit 1
}

echo
echo "=== Linked Libraries ==="
OTOOL_OUT="$(otool -L "$BIN")"
echo "$OTOOL_OUT"

if echo "$OTOOL_OUT" | grep -iE "wine|dxvk|vkd3d|d3dmetal|rosetta|crossover"; then
  echo "FAIL: forbidden wrapper/translation library detected" >&2
  exit 1
fi

echo
echo "PASS: pure native ARM64 Mach-O linking only expected libraries."
