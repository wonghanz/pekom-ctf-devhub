#!/usr/bin/env python3
"""
PEKOM CTF DevHub — DFIR Lab 02: DNS Subdomain Exfiltration Inspector
====================================================================
Reads a DNS query log (e.g., from tshark `-T fields -e dns.qry.name` or
labs/dist/dfir_dns_capture.log), deduplicates UDP retransmissions while
preserving packet order, and decodes hex-encoded subdomain chunks.
"""

import sys as _sys
try:  # keep output readable on Windows consoles (e.g. GBK/cp1252)
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass
import argparse
import re


def decode_dns_exfil(lines: list, suffix: str = ".exfil.pekom.local") -> str:
    seen = set()
    hex_chunks = []
    pattern = re.compile(r"(?:^|\s)([0-9a-fA-F]+)" + re.escape(suffix))
    for line in lines:
        m = pattern.search(line.strip())
        if not m:
            continue
        chunk = m.group(1).lower()
        if chunk in seen:
            continue
        seen.add(chunk)
        # Support optional "<seq>-<hex>" or pure "<hex>"
        hex_chunks.append(chunk)
    joined = "".join(hex_chunks)
    return bytes.fromhex(joined).decode("utf-8", errors="replace")


def main() -> int:
    parser = argparse.ArgumentParser(description="PEKOM CTF DNS Exfil Log Inspector")
    parser.add_argument("logfile", help="Path to DNS query log")
    args = parser.parse_args()

    with open(args.logfile, "r", encoding="utf-8") as f:
        lines = f.readlines()

    decoded = decode_dns_exfil(lines)
    print("[+] Reassembled DNS exfiltration payload:")
    print("   ", decoded)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
