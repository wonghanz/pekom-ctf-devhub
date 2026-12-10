#!/usr/bin/env python3
"""
PEKOM CTF DevHub — OSINT Lab 02: Pure-Python PNG/JPEG Metadata & Chunk Auditor
==============================================================================
Reads PNG tEXt/zTXt/iTXt chunks and JPEG APP1/COM markers without external
dependencies, teaching UM students how hidden metadata leaks OSINT clues.

Usage:
  python exif_metadata_audit.py ../labs/dist/osint_exif_note.png
"""

import sys as _sys
try:  # keep output readable on Windows consoles (e.g. GBK/cp1252)
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass
import argparse
import re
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


def dms_to_decimal(degrees: float, minutes: float, seconds: float, ref: str) -> float:
    """Convert degrees / minutes / seconds (e.g. 3 deg 7' 41.16" N) to decimal degrees.

    TODO (Year 1 Exercise): 1 degree = 60 minutes and 1 minute = 60 seconds.
    Return the decimal value, made negative for the S and W hemispheres.
    """
    raise NotImplementedError("fill in dms_to_decimal() to get a map link")


def parse_dms(text: str):
    m = re.search(r"(\d+(?:\.\d+)?)\s*deg\s*(\d+(?:\.\d+)?)'\s*(\d+(?:\.\d+)?)\"?\s*([NSEW])", text)
    return (float(m.group(1)), float(m.group(2)), float(m.group(3)), m.group(4)) if m else None


def gps_report(fields: dict) -> None:
    lat, lon = parse_dms(fields.get("GPSLatitude", "")), parse_dms(fields.get("GPSLongitude", ""))
    if not (lat and lon):
        return
    print("\n[*] GPS found in degrees/minutes/seconds:", fields["GPSLatitude"], "|", fields["GPSLongitude"])
    try:
        la, lo = dms_to_decimal(*lat), dms_to_decimal(*lon)
        print(f"[+] Decimal: {la:.5f}, {lo:.5f}")
        print(f"[+] Map: https://www.google.com/maps?q={la:.5f},{lo:.5f}")
    except NotImplementedError as e:
        print(f"[TODO] {e} (see the docstring in this file)")
    if "DateTimeOriginal" in fields:
        off = fields.get("OffsetTimeOriginal", "unknown")
        print(f"[*] Taken at {fields['DateTimeOriginal']} with UTC offset {off}. Is that local time where the photo was taken?")


def main() -> int:
    parser = argparse.ArgumentParser(description="PEKOM CTF Metadata Chunk Auditor")
    parser.add_argument("image", help="Path to PNG or JPEG artifact")
    args = parser.parse_args()

    with open(args.image, "rb") as f:
        blob = f.read()

    if blob.startswith(b"\x89PNG"):
        print(f"[*] Auditing PNG chunks in {args.image}:")
        fields = {}
        for c in audit_png_chunks(blob):
            print("  -", c)
            if " -> " in c and " = " in c:
                k, v = c.split(" -> ", 1)[1].split(" = ", 1)
                fields[k] = v
        gps_report(fields)
    else:
        print("[*] Non-PNG image detected; scanning printable ASCII strings (>=6 chars):")
        import re
        for m in re.findall(rb"[\x20-\x7e]{6,}", blob)[:25]:
            print("  -", m.decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
