#!/usr/bin/env python3
"""
PEKOM CTF DevHub — OSINT Lab 02: Pure-Python PNG/JPEG Metadata & Chunk Auditor
==============================================================================
Reads PNG tEXt/zTXt/iTXt chunks and JPEG APP1/COM markers without external
dependencies, teaching UM students how hidden metadata leaks OSINT clues.

Usage:
  python exif_metadata_audit.py ../labs/dist/osint_exif_note.png
"""

import argparse
import struct
import zlib


def audit_png_chunks(blob: bytes) -> list:
    if not blob.startswith(b"\x89PNG\r\n\x1a\n"):
        return []
    pos = 8
    chunks = []
    while pos + 8 <= len(blob):
        length, ctype = struct.unpack(">I4s", blob[pos : pos + 8])
        data = blob[pos + 8 : pos + 8 + length]
        ctype_str = ctype.decode("latin1")
        info = f"{ctype_str} ({length} bytes)"
        if ctype_str == "tEXt" and b"\x00" in data:
            k, v = data.split(b"\x00", 1)
            info += f" -> {k.decode('latin1')} = {v.decode('utf-8', errors='replace')}"
        elif ctype_str == "zTXt" and b"\x00" in data:
            k, rest = data.split(b"\x00", 1)
            val = zlib.decompress(rest[1:]).decode("utf-8", errors="replace") if len(rest) > 1 else ""
            info += f" -> {k.decode('latin1')} = {val}"
        chunks.append(info)
        pos += 12 + length
        if ctype_str == "IEND":
            break
    return chunks


def main() -> int:
    parser = argparse.ArgumentParser(description="PEKOM CTF Metadata Chunk Auditor")
    parser.add_argument("image", help="Path to PNG or JPEG artifact")
    args = parser.parse_args()

    with open(args.image, "rb") as f:
        blob = f.read()

    if blob.startswith(b"\x89PNG"):
        print(f"[*] Auditing PNG chunks in {args.image}:")
        for c in audit_png_chunks(blob):
            print("  -", c)
    else:
        print("[*] Non-PNG image detected; scanning printable ASCII strings (>=6 chars):")
        import re
        for m in re.findall(rb"[\x20-\x7e]{6,}", blob)[:25]:
            print("  -", m.decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
