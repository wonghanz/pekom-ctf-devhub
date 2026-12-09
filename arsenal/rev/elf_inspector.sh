#!/usr/bin/env bash
# PEKOM CTF DevHub — Rev Lab 01: 60-Second Read-Only ELF Static Inspector
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <path_to_binary>"
  exit 1
fi

BIN="$1"
echo "=== [1] FILE & ARCH ==="
file "$BIN"

echo "=== [2] INTERESTING STRINGS ==="
strings -n 6 "$BIN" | grep -iE "flag|correct|wrong|access|pekom|key|usage" | head -n 30 || true

echo "=== [3] SYMBOLS / IMPORTS ==="
nm -C "$BIN" 2>/dev/null | head -n 30 || readelf -Ws "$BIN" | head -n 30

echo "=== [4] MAIN / CHECK DISASSEMBLY (INTEL) ==="
objdump -d -M intel "$BIN" | grep -A 35 -E "<(main|check|verify)>" | head -n 80 || true
