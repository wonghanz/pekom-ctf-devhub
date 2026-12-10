#!/usr/bin/env python3
"""
PEKOM CTF DevHub — OSINT Lab 03: Certificate Transparency (crt.sh) Auditor
==========================================================================
Queries public TLS Certificate Transparency logs for authorized domain
inventory and staging subdomain discovery (no active scanning required).

Usage:
  python ct_log_inspector.py um.edu.my
"""

import sys as _sys
try:  # keep output readable on Windows consoles (e.g. GBK/cp1252)
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass
import argparse
import json
import urllib.parse
import urllib.request


def query_crtsh(domain: str, limit: int = 30) -> list:
    q = urllib.parse.quote(f"%.{domain}")
    url = f"https://crt.sh/?q={q}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": "PEKOM-CTF-OSINT-Audit/1.0"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    names = set()
    for row in data:
        for line in str(row.get("name_value", "")).splitlines():
            clean = line.strip().lower().lstrip("*.")
            if clean and domain.lower() in clean:
                names.add(clean)
    return sorted(names)[:limit]


def main() -> int:
    parser = argparse.ArgumentParser(description="PEKOM CTF Certificate Transparency Inspector")
    parser.add_argument("domain", help="Authorized target root domain (e.g. um.edu.my)")
    args = parser.parse_args()
    print(f"[*] Querying crt.sh for *.{args.domain} ...")
    try:
        subdomains = query_crtsh(args.domain)
        for s in subdomains:
            print("  -", s)
        print(f"[+] Listed {len(subdomains)} unique names from public CT logs.")
    except Exception as exc:
        print(f"[!] CT query failed: {exc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
