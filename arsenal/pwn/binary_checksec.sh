#!/usr/bin/env bash
# PEKOM CTF DevHub — Pwn Lab: Read-Only Binary Hardening Audit
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <elf_binary>"
  exit 1
fi

BIN="$1"
echo "=== [1] FILE & CHECKSEC ==="
file "$BIN"
if command -v checksec >/dev/null 2>&1; then
  checksec --file="$BIN"
else
  echo "(checksec not installed; checking ELF headers with readelf)"
  readelf -h "$BIN" | grep -E "Type:|Machine:"
  readelf -l "$BIN" | grep -E "GNU_STACK|GNU_RELRO" || true
fi
