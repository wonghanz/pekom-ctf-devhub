#!/usr/bin/env python3
"""
PEKOM CTF DevHub — DFIR Lab 01: Magic-Byte & Polyglot Stream Carver
===================================================================
Scans any binary artifact for embedded container signatures (PNG, PNG IEND,
PKZIP, JPEG, ELF, PDF) and extracts trailing/embedded streams cleanly.

Usage:
  python polyglot_carver.py ../labs/dist/dfir_polyglot.png --extract out.zip
"""

import sys as _sys
try:  # keep output readable on Windows consoles (e.g. GBK/cp1252)
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass
import argparse
import os
import zipfile

SIGNATURES = [
    ("PNG_HEADER", b"\x89PNG\r\n\x1a\n"),
    ("PNG_IEND", b"IEND\xaeB`\x82"),
    ("PKZIP_LOCAL", b"PK\x03\x04"),
    ("JPEG_SOI", b"\xff\xd8\xff"),
    ("PDF_HEADER", b"%PDF-"),
    ("ELF_HEADER", b"\x7fELF"),
]


def scan_signatures(blob: bytes) -> list:
    hits = []
    for name, sig in SIGNATURES:
        start = 0
        while True:
            idx = blob.find(sig, start)
            if idx == -1:
                break
            hits.append((idx, name, sig.hex()))
            start = idx + 1
    hits.sort(key=lambda x: x[0])
    return hits


def main() -> int:
    parser = argparse.ArgumentParser(description="PEKOM CTF Magic-Byte Polyglot Carver")
    parser.add_argument("artifact", help="Path to suspect file")
    parser.add_argument("--extract", help="Optional output path for carved PKZIP payload")
    args = parser.parse_args()

    with open(args.artifact, "rb") as f:
        blob = f.read()

    print(f"[*] Inspecting {args.artifact} ({len(blob)} bytes)")
    hits = scan_signatures(blob)
    for offset, name, hx in hits:
        print(f"  0x{offset:08X} ({offset:>6} bytes)  {name:<14} [{hx}]")

    pk_offset = blob.find(b"PK\x03\x04")
    if pk_offset != -1 and args.extract:
        carved = blob[pk_offset:]
        with open(args.extract, "wb") as out:
            out.write(carved)
        print(f"[+] Carved {len(carved)} bytes starting at 0x{pk_offset:X} -> {args.extract}")
        if zipfile.is_zipfile(args.extract):
            with zipfile.ZipFile(args.extract, "r") as zf:
                print("[+] Valid ZIP archive! Entries:", zf.namelist())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
