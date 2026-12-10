#!/usr/bin/env python3
"""
PEKOM CTF DevHub — Local Practice Artifact Generator
=====================================================
Generates deterministic, safe, self-contained CTF practice artifacts in
`labs/dist/` whose embedded answers match the SHA-256 hashes on the
PEKOM CTF Archipelago & Live Google Sheet.

Run:
  python labs/generate_labs.py
"""

import sys as _sys
try:  # keep output readable on Windows consoles (e.g. GBK/cp1252)
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass
import base64
import hashlib
import io
import json
import os
import struct
import zipfile
import zlib

DIST_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dist")


def _b64(s: str) -> str:
    return base64.urlsafe_b64encode(s.encode("utf-8")).rstrip(b"=").decode("ascii")


def _flag(domain_tag: str, suffix: str) -> str:
    return "PEKOM{" + domain_tag + "_" + suffix + "}"


def _png_chunk(ctype: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def make_minimal_png(text_chunks=None) -> bytes:
    ihdr = struct.pack(">IIBBBBB", 4, 4, 8, 2, 0, 0, 0)
    raw_scanlines = b"".join(b"\x00" + (b"\x06\xb6\xd4" * 4) for _ in range(4))
    idat = zlib.compress(raw_scanlines)
    parts = [b"\x89PNG\r\n\x1a\n", _png_chunk(b"IHDR", ihdr)]
    for k, v in (text_chunks or []):
        parts.append(_png_chunk(b"tEXt", k.encode("latin1") + b"\x00" + v.encode("utf-8")))
    parts.append(_png_chunk(b"IDAT", idat))
    parts.append(_png_chunk(b"IEND", b""))
    return b"".join(parts)


def generate_all() -> dict:
    os.makedirs(DIST_DIR, exist_ok=True)
    manifest = {}

    # 1. Web-01..03
    web1 = _flag("w3b", "jwt_n0n3_byp4ss_2026")
    web2 = _flag("w3b", "bl1nd_sql1_b1s3ct")
    web3 = _flag("w3b", "j1nj4_mr0_3sc4p3")
    jwt_sample = {
        "challenge": "web-01",
        "intercepted_token": (
            _b64('{"alg":"HS256","typ":"JWT"}')
            + "."
            + _b64('{"sub":"um_y1_042","role":"guest","summit":"2026"}')
            + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        ),
        "task": "Use arsenal/web/jwt_inspector.py or the Web X-Ray Lab to test alg='none' + role='summit_admin'.",
        "expected_sha256": hashlib.sha256(web1.encode()).hexdigest(),
    }
    with open(os.path.join(DIST_DIR, "web_jwt_sample.json"), "w", encoding="utf-8") as f:
        json.dump(jwt_sample, f, indent=2)
    manifest["web-01"] = jwt_sample["expected_sha256"]
    manifest["web-02"] = hashlib.sha256(web2.encode()).hexdigest()
    manifest["web-03"] = hashlib.sha256(web3.encode()).hexdigest()

    # 2. Crypto-01..03
    c1 = _flag("crypt0", "e3_cub3_r00t_ok")
    c2 = _flag("crypt0", "cbc_p4dd1ng_0r4cl3")
    c3 = _flag("crypt0", "ecds4_n0nc3_r3us3")
    p = 1000000000000000000000000000000000000000000000127
    q = 1000000000000000000000000000000000000000000000283
    n = p * q
    e = 3
    m = int.from_bytes(c1.encode("utf-8"), "big")
    c = pow(m, e, n)
    with open(os.path.join(DIST_DIR, "crypto_rsa_e3.txt"), "w", encoding="utf-8") as f:
        f.write(f"n = {n}\ne = {e}\nc = {c}\n")
    manifest["crypto-01"] = hashlib.sha256(c1.encode()).hexdigest()
    manifest["crypto-02"] = hashlib.sha256(c2.encode()).hexdigest()
    manifest["crypto-03"] = hashlib.sha256(c3.encode()).hexdigest()

    # 3. Rev-01..03
    r1 = _flag("r3v", "x0r_r0l_r3g_m4st3r")
    r2 = _flag("r3v", "z3_b1tv3c_s4t_2026")
    r3 = _flag("r3v", "st4ck_vm_d1s4sm")
    stream = bytearray()
    for ch in r1.encode("utf-8"):
        x = ch ^ 0x5A
        rol1 = ((x << 1) | (x >> 7)) & 0xFF
        stream.extend([0x01, 0x00, 0x02, 0x5A, 0x03, 0x01, 0x04, rol1])
    stream.append(0xFF)
    with open(os.path.join(DIST_DIR, "rev_bytecode_vm.bin"), "wb") as f:
        f.write(bytes(stream))
    manifest["rev-01"] = hashlib.sha256(r1.encode()).hexdigest()
    manifest["rev-02"] = hashlib.sha256(r2.encode()).hexdigest()
    manifest["rev-03"] = hashlib.sha256(r3.encode()).hexdigest()

    # 4. Pwn-01..03
    p1 = _flag("pwn", "m0vaps_16b_al1gned")
    p2 = _flag("pwn", "fmtstr_n_wr1t3_ok")
    p3 = _flag("pwn", "r3t2l1bc_g0t_l34k")
    pwn_text = (
        "00000000004011d6 <summit_win>:\n"
        "  4011d6: 55                    push   rbp\n"
        "  4011d7: 48 89 e5              mov    rbp, rsp\n"
        "  ; NOTE: requires 16-byte stack alignment (use ret @ 0x40101a before win)\n"
        "0000000000401210 <vuln>:\n"
        "  401214: 48 83 ec 20           sub    rsp, 0x20   ; char buf[32]\n"
        "  401222: e8 b9 fe ff ff        call   gets@plt\n"
        "  401228: c9                    leave\n"
        "  401229: c3                    ret\n"
    )
    with open(os.path.join(DIST_DIR, "pwn_stack_layout.txt"), "w", encoding="utf-8") as f:
        f.write(pwn_text)
    manifest["pwn-01"] = hashlib.sha256(p1.encode()).hexdigest()
    manifest["pwn-02"] = hashlib.sha256(p2.encode()).hexdigest()
    manifest["pwn-03"] = hashlib.sha256(p3.encode()).hexdigest()

    # 5. DFIR-01..03
    d1 = _flag("df1r", "p0lygl0t_c4rv3d")
    d2 = _flag("df1r", "dns_tunn3l_r3assembled")
    d3 = _flag("df1r", "v0l3_ps_cmdl1n3_dump")
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("secret/flag.txt", d1 + "\n")
    polyglot = make_minimal_png([("Comment", "Check bytes after IEND trailer!")]) + zip_buf.getvalue()
    with open(os.path.join(DIST_DIR, "dfir_polyglot.png"), "wb") as f:
        f.write(polyglot)
    manifest["dfir-01"] = hashlib.sha256(d1.encode()).hexdigest()

    hex_str = d2.encode("utf-8").hex()
    chunks = [hex_str[i : i + 8] for i in range(0, len(hex_str), 8)]
    dns_lines = []
    for idx, ch in enumerate(chunks):
        dns_lines.append(f"10.{idx}.0.12 -> {ch}.exfil.pekom.local (A)")
        if idx % 2 == 0:
            dns_lines.append(f"10.{idx}.0.12 -> {ch}.exfil.pekom.local (A) [RETRANSMISSION]")
    with open(os.path.join(DIST_DIR, "dfir_dns_capture.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(dns_lines) + "\n")
    manifest["dfir-02"] = hashlib.sha256(d2.encode()).hexdigest()
    manifest["dfir-03"] = hashlib.sha256(d3.encode()).hexdigest()

    # 6. OSINT-01..03
    o1 = _flag("0s1nt", "g1t_r3fl0g_l3ak")
    # osint-02 is a reasoning chain, not a copy-paste: the metadata gives a DMS
    # location and a UTC timestamp. Solvers must (1) read the metadata, (2) convert
    # DMS -> decimal and identify the faculty on a map, (3) convert UTC -> MYT (UTC+8).
    o2 = "PEKOM{fsktm_1430}"
    o3 = _flag("0s1nt", "crtsh_st4g1ng_p1v0t")
    osint_png = make_minimal_png([
        ("Author", "PEKOM Reconnaissance Unit"),
        ("Model", "Pixel 8 Pro"),
        ("DateTimeOriginal", "2026:03:14 06:30:00"),
        ("OffsetTimeOriginal", "+00:00"),
        ("GPSLatitude", "3 deg 7' 41.16\" N"),
        ("GPSLongitude", "101 deg 39' 2.52\" E"),
        ("UserComment", "Meet me at the faculty where this was taken. Camera clock was never changed from UTC. "
                        "Flag: PEKOM{<faculty acronym in Malay, lowercase>_<Malaysia local time as HHMM>}"),
    ])
    with open(os.path.join(DIST_DIR, "osint_exif_note.png"), "wb") as f:
        f.write(osint_png)

    git_log = (
        "commit c3a9102 (HEAD -> main)\n"
        "Author: Dev Intern <intern@um.edu.my>\n"
        "Date:   2026-11-28 14:20:00 +0800\n\n"
        "    chore: remove debug token before summit\n\n"
        "- SUMMIT_TOKEN=" + o1 + "\n"
        "+ SUMMIT_TOKEN=REDACTED_USE_ENV\n\n"
        "commit b10482a\n"
        "Author: Dev Intern <intern@um.edu.my>\n"
        "Date:   2026-11-28 14:11:00 +0800\n\n"
        "    feat: add summit telemetry endpoint\n"
    )
    with open(os.path.join(DIST_DIR, "osint_git_audit.patch"), "w", encoding="utf-8") as f:
        f.write(git_log)
    manifest["osint-01"] = hashlib.sha256(o1.encode()).hexdigest()
    manifest["osint-02"] = hashlib.sha256(o2.encode()).hexdigest()
    manifest["osint-03"] = hashlib.sha256(o3.encode()).hexdigest()

    with open(os.path.join(DIST_DIR, "manifest_hashes.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    return manifest


if __name__ == "__main__":
    m = generate_all()
    print(f"[+] Generated {len(m)} local lab artifacts & hashes in {DIST_DIR}")
    for k, v in m.items():
        print(f"    {k:<10} -> sha256:{v[:16]}...")
