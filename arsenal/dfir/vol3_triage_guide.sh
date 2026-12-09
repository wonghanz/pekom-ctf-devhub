#!/usr/bin/env bash
# PEKOM CTF DevHub — DFIR Lab 03: Volatility 3 Memory Image Triage Checklist
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <memory_dump.raw>"
  exit 1
fi

MEM="$1"
echo "=== [1] OS PROFILE & INFO ==="
vol -f "$MEM" windows.info

echo "=== [2] PROCESS TREE (LOOK FOR ODD PARENT-CHILD PAIRS) ==="
vol -f "$MEM" windows.pstree

echo "=== [3] COMMAND LINE ARGUMENTS ==="
vol -f "$MEM" windows.cmdline

echo "=== [4] NETWORK CONNECTIONS ==="
vol -f "$MEM" windows.netscan

echo "=== [5] INTERESTING FILES ==="
vol -f "$MEM" windows.filescan | grep -iE "flag|secret|desktop|pekom|ps1|zip" || true
