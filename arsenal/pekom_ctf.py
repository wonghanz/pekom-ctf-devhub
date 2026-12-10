#!/usr/bin/env python3
"""
PEKOM CTF Archipelago — Zero-Dependency CTF Swiss-Army CLI
==========================================================
Unified offline toolkit for Universiti Malaya (PEKOM) Y1/Y2 trainees:
  python arsenal/pekom_ctf.py doctor
  python arsenal/pekom_ctf.py decode "<base64|hex|text>"
  python arsenal/pekom_ctf.py magic <file>
  python arsenal/pekom_ctf.py verify <case_id> "<PEKOM{...}>"
  python arsenal/pekom_ctf.py writeup <case_id> "<callsign>"
"""

import sys as _sys
try:  # keep output readable on Windows consoles (e.g. GBK/cp1252)
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass
import argparse
import base64
import codecs
import hashlib
import json
import os
import re
import shutil
import sys
import urllib.parse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(BASE_DIR)
MANIFEST_PATH = os.path.join(REPO_DIR, "labs", "dist", "manifest_hashes.json")
SEED_PATH = os.path.join(REPO_DIR, "sheet", "live_ctf_seed.json")

TOOL_CHECKS = [
    ("python", "bin", "python / python3", "https://python.org"),
    ("git", "bin", "git CLI", "https://git-scm.com"),
    ("curl", "bin", "curl HTTP CLI", "https://curl.se"),
    ("objdump", "bin", "GNU binutils (objdump)", "sudo apt install binutils"),
    ("strings", "bin", "GNU binutils (strings)", "sudo apt install binutils"),
    ("file", "bin", "file magic utility", "sudo apt install file"),
    ("gdb", "bin", "GDB debugger", "sudo apt install gdb"),
    ("tshark", "bin", "Wireshark / tshark", "sudo apt install tshark"),
    ("exiftool", "bin", "ExifTool metadata reader", "sudo apt install libimage-exiftool-perl"),
    ("ffuf", "bin", "ffuf web fuzzer", "go install github.com/ffuf/ffuf/v2@latest"),
    ("z3", "py", "z3-solver Python SMT", "pip install z3-solver"),
    ("pwn", "py", "pwntools framework", "pip install pwntools"),
    ("Crypto", "py", "pycryptodome", "pip install pycryptodome"),
]

SIGNATURES = [
    ("PNG Header", bytes.fromhex("89504e470d0a1a0a")),
    ("PNG IEND+CRC", bytes.fromhex("49454e44ae426082")),
    ("PKZIP Local", bytes.fromhex("504b0304")),
    ("PKZIP EOCD", bytes.fromhex("504b0506")),
    ("ELF Binary", bytes.fromhex("7f454c46")),
    ("PDF Document", b"%PDF-"),
    ("JPEG SOI", bytes.fromhex("ffd8ff")),
    ("GZIP Stream", bytes.fromhex("1f8b08")),
    ("PCAP Magic (LE)", bytes.fromhex("d4c3b2a1")),
    ("PCAP-NG SHB", bytes.fromhex("0a0d0d0a")),
]


def cmd_doctor(_args: argparse.Namespace) -> int:
    print("PEKOM CTF Local Environment Check")
    print("=" * 42)
    ready = 0
    for name, kind, label, hint in TOOL_CHECKS:
        if kind == "bin":
            ok = shutil.which(name) is not None or (name == "python" and shutil.which("python3") is not None)
        else:
            try:
                __import__(name)
                ok = True
            except Exception:
                ok = False
        if ok:
            ready += 1
        status = "OK     " if ok else "MISSING"
        extra = "" if ok else f"  -> {hint}"
        print(f"  [{status}] {label:<26}{extra}")
    print(f"\nInstalled: {ready}/{len(TOOL_CHECKS)} checks ready.")
    return 0


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    good = sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13))
    return good / len(data)


def cmd_decode(args: argparse.Namespace) -> int:
    raw = args.text.strip()
    print(f"Input ({len(raw)} chars): {raw}\n")

    # URL decode
    try:
        u = urllib.parse.unquote(raw)
        if u != raw:
            print(f"[URL Decode]  {u}")
    except Exception:
        pass

    # Base64 / Base64URL
    for label, urlsafe in [("Base64", False), ("Base64URL", True)]:
        try:
            padded = raw + ("=" * ((4 - len(raw) % 4) % 4))
            dec = base64.urlsafe_b64decode(padded) if urlsafe else base64.b64decode(padded, validate=True)
            if _printable_ratio(dec) > 0.75:
                print(f"[{label:<10}]  {dec.decode('utf-8', errors='replace')}")
        except Exception:
            pass

    # Hex decode + XOR sweep
    hex_clean = re.sub(r"^0x", "", raw.replace(" ", ""))
    if len(hex_clean) >= 4 and len(hex_clean) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", hex_clean):
        raw_bytes = bytes.fromhex(hex_clean)
        if _printable_ratio(raw_bytes) > 0.75:
            print(f"[Hex ASCII]   {raw_bytes.decode('utf-8', errors='replace')}")
        print("\n[Single-Byte XOR Sweep (printable hits)]:")
        hits = 0
        for key in range(1, 256):
            xored = bytes(b ^ key for b in raw_bytes)
            if _printable_ratio(xored) >= 0.9:
                txt = xored.decode("ascii", errors="replace")
                if "PEKOM{" in txt or hits < 8:
                    tag = " <-- FLAG MATCH" if "PEKOM{" in txt else ""
                    print(f"  XOR 0x{key:02x}: {txt}{tag}")
                    hits += 1
        if hits == 0:
            print("  (no >=90% printable ASCII single-byte XOR candidates)")

    # ROT13
    rot = codecs.encode(raw, "rot_13")
    if rot != raw:
        print(f"\n[ROT13]       {rot}")
    return 0


def cmd_magic(args: argparse.Namespace) -> int:
    path = os.path.abspath(args.file)
    if not os.path.isfile(path):
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 1
    data = open(path, "rb").read()
    print(f"Scanning {path} ({len(data)} bytes):\n")
    found = []
    for name, sig in SIGNATURES:
        idx = 0
        while True:
            pos = data.find(sig, idx)
            if pos == -1:
                break
            found.append((pos, name, sig.hex().upper()))
            idx = pos + 1
    found.sort()
    if not found:
        print("No known magic signatures matched.")
        return 0
    for pos, name, sig_hex in found:
        print(f"  0x{pos:04X} ({pos:>6} B)  {name:<16} [{sig_hex}]")
    iend_hits = [p for p, n, _ in found if n == "PNG IEND+CRC"]
    zip_hits = [p for p, n, _ in found if n == "PKZIP Local"]
    if iend_hits and zip_hits and zip_hits[0] >= iend_hits[0] + 8:
        print(f"\n[!] Polyglot detected: PKZIP starts at 0x{zip_hits[0]:04X} ({zip_hits[0]}) after PNG IEND.")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    cid = args.case_id.strip()
    digest = hashlib.sha256(args.flag.strip().encode("utf-8")).hexdigest()
    expected = None
    if os.path.isfile(MANIFEST_PATH):
        m = json.load(open(MANIFEST_PATH, encoding="utf-8"))
        val = m.get(cid)
        expected = val if isinstance(val, str) else (val or {}).get("sha256")
    if not expected and os.path.isfile(SEED_PATH):
        seed = json.load(open(SEED_PATH, encoding="utf-8"))
        for c in seed.get("cases", []):
            if c.get("case_id") == cid:
                expected = c.get("flag_sha256")
                break
    if not expected:
        print(f"Unknown case_id '{cid}'. Check sheet/live_ctf_seed.json.", file=sys.stderr)
        return 1
    if digest == expected.lower():
        print(f"[PASS] Flag digest matches {cid} ({digest[:16]}...). Ready to write up!")
        return 0
    print(f"[FAIL] Digest mismatch for {cid}.")
    return 1


def cmd_writeup(args: argparse.Namespace) -> int:
    cid = args.case_id.strip().lower()
    callsign = re.sub(r"[^a-zA-Z0-9_\-]", "-", args.callsign.strip()).lower() or "um-trainee"
    domain = cid.split("-")[1] if cid.startswith("daily-") and "-" in cid else cid.split("-")[0]
    title, brief = cid, ""
    if os.path.isfile(SEED_PATH):
        seed = json.load(open(SEED_PATH, encoding="utf-8"))
        for c in seed.get("cases", []):
            if c.get("case_id") == cid:
                domain = c.get("domain_id", domain)
                title = c.get("title", cid)
                brief = c.get("brief", "")
                break
    out_dir = os.path.join(REPO_DIR, "writeups", domain)
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, f"{cid}-{callsign}.md")
    if os.path.exists(out_path):
        print(f"Writeup already exists: {out_path}")
        return 0
    content = f"""# {cid}: {title}

- **Author:** `{callsign}`
- **Domain:** `{domain}`

## Challenge
{brief or "Describe the vulnerability, artifact, or mathematical property analyzed."}

## Methodology
1. Inspect the artifact or endpoint cleanly.
2. Document exact verification steps and solver commands used.
3. Redact the plaintext flag as `PEKOM{{REDACTED}}` so classmates can learn without spoilers.

## Key Takeaway
Summarize the root cause and how developers prevent or detect this class of flaw.
"""
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(content)
    print(f"[+] Writeup template created: {out_path}")
    print(f"    Next steps:\n      git checkout -b community/writeups\n      git add {os.path.relpath(out_path, REPO_DIR).replace(os.sep, '/')}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="PEKOM CTF Swiss-Army CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("doctor", help="Audit local CTF tools and Python libraries").set_defaults(func=cmd_doctor)
    p_dec = sub.add_parser("decode", help="Multi-format decoder + single-byte XOR sweep")
    p_dec.add_argument("text")
    p_dec.set_defaults(func=cmd_decode)
    p_mag = sub.add_parser("magic", help="Scan file magic headers & polyglot offsets")
    p_mag.add_argument("file")
    p_mag.set_defaults(func=cmd_magic)
    p_ver = sub.add_parser("verify", help="Verify flag offline via SHA-256 digest")
    p_ver.add_argument("case_id")
    p_ver.add_argument("flag")
    p_ver.set_defaults(func=cmd_verify)
    p_wu = sub.add_parser("writeup", help="Scaffold spoiler-safe writeup markdown for PR")
    p_wu.add_argument("case_id")
    p_wu.add_argument("callsign")
    p_wu.set_defaults(func=cmd_writeup)
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
