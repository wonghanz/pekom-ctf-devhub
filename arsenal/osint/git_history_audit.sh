#!/usr/bin/env bash
# PEKOM CTF DevHub — OSINT Lab 01: Git Commit History & Reflog Audit
set -euo pipefail

REPO="${1:-.}"
echo "=== [1] ALL BRANCHES & COMMIT GRAPH ==="
git -C "$REPO" log --all --oneline --graph --decorate -n 30

echo "=== [2] SEARCH HISTORY FOR ACCIDENTAL SECRETS ==="
git -C "$REPO" log -p --all -S "PEKOM{" | head -n 80 || true

echo "=== [3] REFLOG / UNREACHABLE OBJECT CHECK ==="
git -C "$REPO" fsck --unreachable --no-reflogs 2>&1 | head -n 30 || true
