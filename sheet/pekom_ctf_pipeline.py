#!/usr/bin/env python3
"""
PEKOM CTF Archipelago & DevHub — Google Sheet & CTFtime Sync Pipeline
======================================================================
Zero-dependency Python 3 pipeline that:
  1. Fetches upcoming CTF competitions from CTFtime API (with safe curated fallback).
  2. Compiles the 5-tab PEKOM CTF readiness workbook (`pekom_ctf_sheet.xlsx`)
     and `live_ctf_seed.json` using SHA-256 flag verification hashes (no plaintext flags!).
  3. Can update the live Google Sheet `1nyeGzarGdHRWovM9oIFlmAHolF4cVg1GUWrecjxwUVY`
     in-place via `gdrive mutate update`.
"""

import datetime
import json
import os
import re
import time
import urllib.request
import zipfile
from typing import Any, Dict, List
from xml.sax.saxutils import escape as xml_escape

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(BASE_DIR)
MANIFEST_PATH = os.path.join(REPO_DIR, "labs", "dist", "manifest_hashes.json")
XLSX_PATH = os.path.join(BASE_DIR, "pekom_ctf_sheet.xlsx")
SEED_JSON_PATH = os.path.join(BASE_DIR, "live_ctf_seed.json")

LIVE_SHEET_ID = "1nyeGzarGdHRWovM9oIFlmAHolF4cVg1GUWrecjxwUVY"
USER_AGENT = "PEKOM-CTF-Archipelago/2.0 (Universiti Malaya)"

OVERVIEW_HEADERS = [
    "updated_at",
    "summit_date",
    "readiness_mode",
    "total_cases",
    "total_tools",
    "active_squads",
    "upcoming_ctfs_count",
    "featured_brief_json",
]

CASES_HEADERS = [
    "case_id",
    "domain_id",
    "tier",
    "xp",
    "title",
    "archetype",
    "brief",
    "sop_steps",
    "hint_1",
    "hint_2",
    "flag_sha256",
    "arsenal_script",
    "reference_url",
    "updated_at",
]

TOOLS_HEADERS = [
    "tool_id",
    "domain_id",
    "name",
    "role",
    "install_cmd",
    "pro_oneliner",
    "when_to_use",
    "docs_url",
]

BALLOONS_HEADERS = [
    "timestamp",
    "callsign",
    "domain_id",
    "batch",
    "xp",
    "solved_count",
    "source",
]

UPCOMING_HEADERS = [
    "event_id",
    "title",
    "format",
    "weight",
    "start_utc",
    "duration_hrs",
    "ctftime_url",
]


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_flag_hashes() -> Dict[str, str]:
    if not os.path.exists(MANIFEST_PATH):
        raise FileNotFoundError(f"Run labs/generate_labs.py first to create {MANIFEST_PATH}")
    with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def fetch_upcoming_ctfs() -> List[Dict[str, Any]]:
    now_ts = int(time.time())
    end_ts = now_ts + 45 * 86400
    url = f"https://ctftime.org/api/v1/events/?limit=10&start={now_ts}&finish={end_ts}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            raw = json.loads(resp.read().decode("utf-8", errors="replace"))
        events = []
        for ev in raw:
            dur = ev.get("duration") or {}
            hrs = int(dur.get("days", 0)) * 24 + int(dur.get("hours", 0))
            events.append({
                "event_id": str(ev.get("id", "")),
                "title": str(ev.get("title", "CTF Event"))[:90],
                "format": str(ev.get("format", "Jeopardy")),
                "weight": float(ev.get("weight", 0.0) or 0.0),
                "start_utc": str(ev.get("start", "")),
                "duration_hrs": hrs or 24,
                "ctftime_url": str(ev.get("url") or ev.get("ctftime_url") or "https://ctftime.org/calendar/"),
            })
        if events:
            return events[:8]
    except Exception as exc:
        print(f"[warn] CTFtime API unreachable ({exc}); using curated UM Summit calendar fallback.")

    return [
        {
            "event_id": "um-summit-2027",
            "title": "UM Cybersecurity Summit Qualifiers",
            "format": "Jeopardy",
            "weight": 50.0,
            "start_utc": "2027-03-14T09:00:00+08:00",
            "duration_hrs": 24,
            "ctftime_url": "https://ctftime.org/calendar/",
        },
        {
            "event_id": "pico-mini-prep",
            "title": "picoCTF Training Gym (Continuous)",
            "format": "Jeopardy",
            "weight": 0.0,
            "start_utc": "2026-12-15T00:00:00Z",
            "duration_hrs": 168,
            "ctftime_url": "https://picoctf.org/",
        },
        {
            "event_id": "cryptohack-weekly",
            "title": "CryptoHack Modular & Lattice Arena",
            "format": "Jeopardy",
            "weight": 0.0,
            "start_utc": "2026-12-20T00:00:00Z",
            "duration_hrs": 72,
            "ctftime_url": "https://cryptohack.org/",
        },
        {
            "event_id": "pwn-college-dojo",
            "title": "pwn.college Fundamentals Dojo",
            "format": "Jeopardy",
            "weight": 0.0,
            "start_utc": "2026-12-22T00:00:00Z",
            "duration_hrs": 168,
            "ctftime_url": "https://pwn.college/",
        },
    ]


def build_cases(hashes: Dict[str, str], now_iso: str) -> List[Dict[str, Any]]:
    raw_cases = [
        # WEB
        ("web-01", "web", "Recruit", 100, "JWT alg:none & Claim Elevation", "Auth / Token Forgery",
         "Audit an HS256 session cookie where the legacy backend trusts header['alg'] blindly.",
         "1. Decode header + payload from base64url | 2. Set alg='none' and role='summit_admin' | 3. Strip signature after trailing dot",
         "Decode segment 0 and 1 using base64url; notice the trailing dot format header.payload.",
         "Use the Web X-Ray Lab or arsenal/web/jwt_inspector.py to verify what happens when alg='none'.",
         "arsenal/web/jwt_inspector.py", "https://portswigger.net/web-security/jwt"),
        ("web-02", "web", "Operator", 250, "Boolean-Blind SQLi Binary Search", "Database AST Injection",
         "Extract a 24-char secret when the endpoint returns only HTTP 200 (True) vs 404 (False).",
         "1. Confirm AST truth diff ('1'='1 vs '1'='2) | 2. Probe LENGTH() | 3. Binary search ASCII > mid in 7 reqs/char",
         "Sequential brute force takes ~95 reqs/char; binary search cuts that to 7.",
         "Inspect arsenal/web/sqli_query_lab.py and implement the LENGTH check before bisecting.",
         "arsenal/web/sqli_query_lab.py", "https://portswigger.net/web-security/sql-injection/blind"),
        ("web-03", "web", "Apex", 450, "Jinja2 SSTI MRO Sandbox Escape", "Server-Side Template Injection",
         "Fingerprint template evaluation ({{7*'7'}} -> 7777777) and traverse Python's __mro__ chain.",
         "1. Confirm Jinja2 vs Twig | 2. Walk ''.__class__.__mro__[-1].__subclasses__() | 3. Audit exposed globals safely",
         "Check whether {{7*'7'}} yields 49 or 7777777 to identify Python Jinja2.",
         "Run arsenal/web/ssti_sandbox_audit.py to inspect loaded subclasses on `object`.",
         "arsenal/web/ssti_sandbox_audit.py", "https://book.hacktricks.wiki/en/pentesting-web/ssti-server-side-template-injection/jinja2-ssti.html"),
        # CRYPTO
        ("crypto-01", "crypto", "Recruit", 100, "RSA e=3 Unpadded Cube Root & CBC Flip", "Number Theory / Block XOR",
         "When e=3 and m^3 < n, RSA never wraps mod n; also flip 1 byte in AES-CBC IV to mutate guest->admin.",
         "1. Check bit-length of c vs n | 2. Compute exact BigInt iroot(3, c) | 3. XOR delta = P_old ^ P_new into IV",
         "Never use floating-point c**(1/3) on 2048-bit integers; precision fails after 53 bits.",
         "Open the Crypto X-Ray Lab or run arsenal/crypto/rsa_math_lab.py on labs/dist/crypto_rsa_e3.txt.",
         "arsenal/crypto/rsa_math_lab.py", "https://cryptohack.org/courses/public-key/rsa_starter_1/"),
        ("crypto-02", "crypto", "Operator", 250, "AES-CBC Padding Oracle Recovery", "Side-Channel Block Decryption",
         "Abuse distinct PKCS#7 padding errors to recover plaintext right-to-left without the AES key.",
         "1. Isolate C_{i-1} and C_i | 2. Sweep byte j=15 (0..255) for valid 0x01 pad | 3. Solve I_i[j] = C'[j] ^ pad",
         "Only 256 guesses per byte (4,096 max per 16-byte block) recovers the entire secret.",
         "Study CBC XOR diffusion in arsenal/crypto/cbc_block_visualizer.py.",
         "arsenal/crypto/cbc_block_visualizer.py", "https://cryptohack.org/challenges/aes/"),
        ("crypto-03", "crypto", "Apex", 450, "ECDSA Nonce Reuse Scalar Recovery", "Elliptic Curve Algebra",
         "Spot two signatures sharing identical r, recover nonce k, and solve the private signing key d.",
         "1. Compare r across signatures | 2. k = (z1-z2)*inv(s1-s2, n) | 3. d = (s1*k-z1)*inv(r, n)",
         "Two signatures sharing the exact same r mean k*G had the same x-coordinate -> k was reused.",
         "Run arsenal/crypto/ecdsa_audit_lab.py to verify modular inverse arithmetic.",
         "arsenal/crypto/ecdsa_audit_lab.py", "https://cryptohack.org/courses/elliptic/ecc0/"),
        # REV
        ("rev-01", "rev", "Recruit", 100, "x86-64 XOR+ROL Register Keygen", "Assembly & Bitwise Inversion",
         "Step through an x86-64 validation loop (`xor al, 0x5a; rol al, 1`) and invert operations in reverse order.",
         "1. Locate check loop in objdump/Ghidra | 2. Note operation order | 3. Apply ror(1) BEFORE xor(0x5a)",
         "Forward did XOR then ROL-1. Reversing MUST undo the last operation first: ROR-1 then XOR 0x5a.",
         "Use the Rev X-Ray Register Stepper or disassemble labs/dist/rev_bytecode_vm.bin.",
         "arsenal/rev/elf_inspector.sh", "https://beginners.re/"),
        ("rev-02", "rev", "Operator", 250, "Z3 BitVec Constraint License Gate", "Symbolic Execution / SMT",
         "Model multi-variable uint8_t arithmetic checks with z3.BitVec(8) to synthesize a valid key instantaneously.",
         "1. Extract check equations from decompiler | 2. Model each byte as BitVec(8) | 3. Add printable ASCII bounds",
         "Always use BitVec(8), never z3.Int, so bitwise XOR and 8-bit modular overflow match C.",
         "Inspect arsenal/rev/z3_constraint_solver.py to see the Z3 + pure-Python fallback.",
         "arsenal/rev/z3_constraint_solver.py", "https://ericpony.github.io/z3py-tutorial/guide-examples.htm"),
        ("rev-03", "rev", "Apex", 450, "Custom Stack-VM Bytecode Disassembly", "Virtual Machine Reversing",
         "Decode a custom bytecode VM (PUSH_IMM, XOR_IMM, ROL_IMM, CMP_EXPECT) without source code.",
         "1. Identify VM fetch-decode-execute switch | 2. Build opcode table | 3. Disassemble labs/dist/rev_bytecode_vm.bin",
         "Run python arsenal/rev/vm_disassembler.py labs/dist/rev_bytecode_vm.bin to dump the instruction stream.",
         "Each 8-byte sequence encodes one target character check ending in CMP_EXPECT <byte>.",
         "arsenal/rev/vm_disassembler.py", "https://ghidra-sre.org/"),
        # PWN
        ("pwn-01", "pwn", "Recruit", 100, "ret2win + movaps 16-Byte Stack Alignment", "Stack Buffer Overflow",
         "Overflow buf[32] -> saved RBP -> saved RIP, then prepend a `ret` gadget to satisfy System V 16-byte alignment.",
         "1. Run checksec + cyclic offset | 2. Pad buf[32]+RBP (40B) | 3. Chain ret (0x40101a) -> win (0x4011d6)",
         "Why does jumping straight to win() crash inside system()? Look at RSP % 16 before SSE movaps.",
         "Test this live in the Pwn X-Ray Stack Frame Lab or run arsenal/pwn/stack_frame_lab.py --align-ret.",
         "arsenal/pwn/stack_frame_lab.py", "https://pwn.college/"),
        ("pwn-02", "pwn", "Operator", 250, "Format String %n Arbitrary Write", "Memory Format Vulnerability",
         "Find your controlled buffer parameter index (%k$p) and overwrite a target global or GOT pointer.",
         "1. Probe AAAA.%p.%p... | 2. Confirm %6$p reflection | 3. Use pwntools fmtstr_payload(offset, writes)",
         "On 64-bit, addresses contain null bytes—place target addresses AFTER format specifiers, 8-byte aligned.",
         "Run arsenal/pwn/format_string_audit.py to see x86-64 register-to-stack parameter indexing.",
         "arsenal/pwn/format_string_audit.py", "https://ir0nstone.gitbook.io/notes/binexp/stack/format-string"),
        ("pwn-03", "pwn", "Apex", 450, "ret2libc ASLR Leak & /bin/sh Chain", "ROP Chain Exploitation",
         "No win() function and NX is enabled: leak puts@GOT via puts@PLT, return to main, and spawn /bin/sh.",
         "1. pop rdi; ret -> puts@GOT -> puts@PLT -> main | 2. Compute libc base | 3. ret -> pop rdi -> '/bin/sh' -> system",
         "Stage 1 MUST return to main() so you get a second read() after learning the randomized libc base.",
         "Audit ELF protections first with arsenal/pwn/binary_checksec.sh.",
         "arsenal/pwn/binary_checksec.sh", "https://ropemporium.com/"),
        # DFIR
        ("dfir-01", "dfir", "Recruit", 100, "PNG IEND + PKZIP Polyglot Carving", "File Container Forensics",
         "Inspect raw hex magic bytes to spot a hidden ZIP archive appended right after a PNG's IEND trailer.",
         "1. Inspect hex after IEND (49 45 4E 44 AE 42 60 82) | 2. Locate PK (50 4B 03 04) | 3. Carve bytes to out.zip",
         "PNG viewers stop reading at IEND, while unzip scans from the end for PKZIP central directory.",
         "Run python arsenal/dfir/polyglot_carver.py labs/dist/dfir_polyglot.png --extract out.zip.",
         "arsenal/dfir/polyglot_carver.py", "https://en.wikipedia.org/wiki/List_of_file_signatures"),
        ("dfir-02", "dfir", "Operator", 250, "PCAP DNS Subdomain Exfil Reassembly", "Network Packet Forensics",
         "Extract hex-encoded subdomain chunks from DNS query logs while deduplicating UDP retransmissions.",
         "1. Filter dns.flags.response == 0 | 2. Deduplicate packet retries in order | 3. Hex-decode joined labels",
         "Notice `[RETRANSMISSION]` lines in dfir_dns_capture.log—naive concatenation corrupts the ASCII.",
         "Run python arsenal/dfir/pcap_dns_inspector.py labs/dist/dfir_dns_capture.log.",
         "arsenal/dfir/pcap_dns_inspector.py", "https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection.html"),
        ("dfir-03", "dfir", "Apex", 450, "Volatility 3 RAM Process & Secret Dump", "Volatile Memory Forensics",
         "Trace suspicious parent-child process trees and recover encoded PowerShell payloads from a memory dump.",
         "1. windows.pstree -> spot odd child shells | 2. windows.cmdline | 3. Decode UTF-16LE Base64 + dumpfiles",
         "PowerShell -EncodedCommand uses UTF-16LE before Base64—decode with iconv -f UTF-16LE -t UTF-8.",
         "Follow the structured triage checklist in arsenal/dfir/vol3_triage_guide.sh.",
         "arsenal/dfir/vol3_triage_guide.sh", "https://volatility3.readthedocs.io/"),
        # OSINT
        ("osint-01", "osint", "Recruit", 100, "Git Reflog & Deleted Commit Archaeology", "Source History Intelligence",
         "Recover an API/summit secret that an intern deleted in HEAD—still preserved inside commit history.",
         "1. Inspect git log --all -p | 2. Search commits for deleted '-' lines | 3. Inspect labs/dist/osint_git_audit.patch",
         "Removing a line in a new commit leaves the previous blob permanently in .git/objects.",
         "Open the OSINT X-Ray Lab or inspect labs/dist/osint_git_audit.patch.",
         "arsenal/osint/git_history_audit.sh", "https://git-scm.com/docs/git-log"),
        ("osint-02", "osint", "Operator", 250, "EXIF Metadata & Campus GEOINT Pivot", "Image & Spatial Attribution",
         "Audit raw PNG tEXt / EXIF chunks to pinpoint exact FSKTM UM coordinates and concealed operator comments.",
         "1. Run exif_metadata_audit.py on labs/dist/osint_exif_note.png | 2. Verify GPS + UserComment | 3. Cross-check map",
         "Never trust visual pixels alone—tEXt/zTXt and APP1 EXIF chunks carry GPS & comments.",
         "Run python arsenal/osint/exif_metadata_audit.py labs/dist/osint_exif_note.png.",
         "arsenal/osint/exif_metadata_audit.py", "https://exiftool.org/"),
        ("osint-03", "osint", "Apex", 450, "Certificate Transparency (crt.sh) Pivot", "Passive Infrastructure Recon",
         "Enumerate unlisted staging subdomains permanently recorded in public TLS Certificate Transparency logs.",
         "1. Query crt.sh JSON API for %.domain | 2. Deduplicate SAN entries | 3. Correlate staging vs prod DNS",
         "Even private internal subdomains leak publicly if they ever obtained a Let's Encrypt certificate.",
         "Run python arsenal/osint/ct_log_inspector.py um.edu.my to audit public CT entries.",
         "arsenal/osint/ct_log_inspector.py", "https://crt.sh/"),
    ]
    out = []
    for c in raw_cases:
        cid = c[0]
        out.append({
            "case_id": cid,
            "domain_id": c[1],
            "tier": c[2],
            "xp": c[3],
            "title": c[4],
            "archetype": c[5],
            "brief": c[6],
            "sop_steps": c[7],
            "hint_1": c[8],
            "hint_2": c[9],
            "flag_sha256": hashes[cid],
            "arsenal_script": c[10],
            "reference_url": c[11],
            "updated_at": now_iso,
        })
    return out


def build_tools() -> List[Dict[str, Any]]:
    raw = [
        # WEB
        ("tool-web-1", "web", "Burp Suite Community", "HTTP Intercept Proxy", "Download from portswigger.net", "Proxy -> Repeater (Ctrl+R) -> Diff response lengths", "Inspecting cookies, headers, and parameter tampering live", "https://portswigger.net/burp"),
        ("tool-web-2", "web", "ffuf", "Fast Web Fuzzer", "go install github.com/ffuf/ffuf/v2@latest", "ffuf -u https://TARGET/FUZZ -w wordlist.txt -mc 200,403", "Discovering hidden API routes, backups, and vhosts", "https://github.com/ffuf/ffuf"),
        ("tool-web-3", "web", "sqlmap", "Automated SQLi Auditor", "pip install sqlmap", "sqlmap -r req.txt --level=3 --risk=2 --batch", "Confirming and dumping confirmed SQL injection points", "https://sqlmap.org/"),
        ("tool-web-4", "web", "jwt_inspector.py", "PEKOM JWT Lab Kit", "Included in arsenal/web/jwt_inspector.py", "python arsenal/web/jwt_inspector.py --inspect <JWT>", "Auditing JWT header alg downgrades and claim integrity", "https://github.com/wonghanz/pekom-ctf-devhub"),
        ("tool-web-5", "web", "curl", "Raw HTTP CLI", "Pre-installed (macOS/Linux/Win11)", "curl -i -s -X POST https://TARGET/api -H 'Content-Type: application/json' -d '{}'", "Reproducing exact requests cleanly in scripts", "https://curl.se/docs/manual.html"),
        # CRYPTO
        ("tool-crypto-1", "crypto", "Python + PyCryptodome", "Crypto Scripting", "pip install pycryptodome", "python -c 'from Crypto.Util.number import long_to_bytes'", "Fast modular arithmetic, AES modes, and BigInt scripts", "https://pycryptodome.readthedocs.io/"),
        ("tool-crypto-2", "crypto", "CyberChef", "Visual Cipher Pipeline", "Browser / Self-hosted HTML", "From Hex -> XOR -> From Base64 -> Magic", "Rapid encoding triage and XOR keystream testing", "https://gchq.github.io/CyberChef/"),
        ("tool-crypto-3", "crypto", "SageMath", "Lattice & Algebraic Solver", "conda install sage / sagecell", "Matrix(ZZ, basis).LLL()", "Solving Coppersmith, Hastad, and biased ECDSA nonces", "https://www.sagemath.org/"),
        ("tool-crypto-4", "crypto", "rsa_math_lab.py", "PEKOM BigInt RSA Kit", "Included in arsenal/crypto/rsa_math_lab.py", "python arsenal/crypto/rsa_math_lab.py", "Exact integer cube roots and Fermat close-prime checks", "https://github.com/wonghanz/pekom-ctf-devhub"),
        ("tool-crypto-5", "crypto", "RsaCtfTool", "Multi-Attack RSA Suite", "git clone RsaCtfTool && pip install -r reqs", "python3 RsaCtfTool.py --publickey pub.pem --uncipherfile c.bin", "Testing standard Wiener/Pollard-p-1/FactorDB attacks", "https://github.com/RsaCtfTool/RsaCtfTool"),
        # REV
        ("tool-rev-1", "rev", "Ghidra", "NSA Decompiler Suite", "Download ghidra-sre.org (requires JDK)", "Analyze -> Search Strings -> XREF -> Decompile C", "Reconstructing readable C pseudocode from stripped binaries", "https://ghidra-sre.org/"),
        ("tool-rev-2", "rev", "z3-solver", "SMT Constraint Solver", "pip install z3-solver", "python arsenal/rev/z3_constraint_solver.py", "Solving multi-equation license checks in milliseconds", "https://github.com/Z3Prover/z3"),
        ("tool-rev-3", "rev", "radare2 / Cutter", "CLI & GUI Disassembler", "apt install radare2", "r2 -AAA ./bin -> afl -> pdf @main", "Quick terminal CFG inspection and binary patching", "https://rada.re/n/"),
        ("tool-rev-4", "rev", "objdump + readelf", "GNU Binutils Triage", "apt install binutils", "objdump -d -M intel ./bin | grep -A 30 '<main>'", "60-second static disassembly without GUI overhead", "https://sourceware.org/binutils/docs/"),
        ("tool-rev-5", "rev", "vm_disassembler.py", "PEKOM VM Disassembler", "Included in arsenal/rev/vm_disassembler.py", "python arsenal/rev/vm_disassembler.py labs/dist/rev_bytecode_vm.bin", "Decoding custom stack-VM bytecode streams", "https://github.com/wonghanz/pekom-ctf-devhub"),
        # PWN
        ("tool-pwn-1", "pwn", "pwntools", "CTF Exploit Framework", "pip install pwntools", "from pwn import *; p = process('./vuln'); p.interactive()", "Packing addresses, cyclic patterns, ELF/ROP automation", "https://docs.pwntools.com/"),
        ("tool-pwn-2", "pwn", "gdb + pwndbg", "Dynamic Memory Debugger", "curl -qsL https://install.pwndbg.re | sh", "gdb -q ./vuln -> cyclic 128 -> r -> telescope $rsp", "Inspecting live stack frames, registers, and heap bins", "https://pwndbg.re/"),
        ("tool-pwn-3", "pwn", "checksec", "Mitigation Auditor", "Included with pwntools (pwn checksec)", "pwn checksec ./vuln", "Checking NX, PIE, Stack Canary, and RELRO before planning", "https://docs.pwntools.com/en/stable/commandline.html"),
        ("tool-pwn-4", "pwn", "ROPgadget", "Gadget Finder", "pip install ROPgadget", "ROPgadget --binary ./vuln --only 'pop|ret' | grep rdi", "Finding `ret` alignment and `pop rdi; ret` gadgets", "https://github.com/JonathanSalwan/ROPgadget"),
        ("tool-pwn-5", "pwn", "stack_frame_lab.py", "PEKOM Stack Visualizer", "Included in arsenal/pwn/stack_frame_lab.py", "python arsenal/pwn/stack_frame_lab.py --buf 32 --align-ret", "Verifying exact RBP/RIP offsets and 16-byte ABI alignment", "https://github.com/wonghanz/pekom-ctf-devhub"),
        # DFIR
        ("tool-dfir-1", "dfir", "Wireshark / tshark", "Packet Analyzer", "apt install wireshark tshark", "tshark -r cap.pcap -Y 'dns.flags.response==0' -T fields -e dns.qry.name", "Filtering protocols and carving transferred streams", "https://www.wireshark.org/docs/"),
        ("tool-dfir-2", "dfir", "Volatility 3", "RAM Forensics Framework", "pip install volatility3", "vol -f mem.raw windows.pstree && vol -f mem.raw windows.cmdline", "Inspecting processes, CLI history, and injected memory", "https://volatility3.readthedocs.io/"),
        ("tool-dfir-3", "dfir", "binwalk", "Firmware & Polyglot Scanner", "apt install binwalk", "binwalk -e suspect.png", "Detecting embedded ZIP/gzip/squashfs signatures by offset", "https://github.com/ReFirmLabs/binwalk"),
        ("tool-dfir-4", "dfir", "polyglot_carver.py", "PEKOM Magic-Byte Carver", "Included in arsenal/dfir/polyglot_carver.py", "python arsenal/dfir/polyglot_carver.py labs/dist/dfir_polyglot.png --extract out.zip", "Carving appended payloads past PNG IEND / JPEG EOI", "https://github.com/wonghanz/pekom-ctf-devhub"),
        ("tool-dfir-5", "dfir", "zsteg / steghide", "Image Stego Checkers", "gem install zsteg && apt install steghide", "zsteg -a image.png", "Rapid LSB bit-plane and embedded stego detection", "https://github.com/zed-0xff/zsteg"),
        # OSINT
        ("tool-osint-1", "osint", "ExifTool", "Metadata Inspector", "apt install libimage-exiftool-perl", "exiftool -a -u -g1 suspect.jpg", "Reading GPS, camera serials, XMP, and UserComment tags", "https://exiftool.org/"),
        ("tool-osint-2", "osint", "git CLI Archaeology", "Commit History Auditor", "apt install git", "git log -p --all -S 'PEKOM{'", "Finding secrets deleted in HEAD but stored in .git/objects", "https://git-scm.com/docs/git-log"),
        ("tool-osint-3", "osint", "crt.sh / CT Inspector", "TLS Subdomain Inventory", "Included in arsenal/osint/ct_log_inspector.py", "python arsenal/osint/ct_log_inspector.py um.edu.my", "Discovering staging subdomains from public TLS logs", "https://crt.sh/"),
        ("tool-osint-4", "osint", "Overpass Turbo", "OpenStreetMap Spatial Query", "Browser: overpass-turbo.eu", "Query node[amenity=cafe](around:80, ...)", "Geolocating photos by unique nearby street furniture/POIs", "https://overpass-turbo.eu/"),
        ("tool-osint-5", "osint", "SunCalc", "Shadow Chronolocation", "Browser: suncalc.org", "Match measured shadow azimuth + elevation angle", "Determining exact time of day and hemisphere from shadows", "https://www.suncalc.org/"),
    ]
    return [
        {
            "tool_id": r[0],
            "domain_id": r[1],
            "name": r[2],
            "role": r[3],
            "install_cmd": r[4],
            "pro_oneliner": r[5],
            "when_to_use": r[6],
            "docs_url": r[7],
        }
        for r in raw
    ]


def build_seed_balloons(now_iso: str) -> List[Dict[str, Any]]:
    return [
        {"timestamp": now_iso, "callsign": "PEKOM-Cmdr", "domain_id": "pwn", "batch": "Y3", "xp": 1450, "solved_count": 6, "source": "summit-core"},
        {"timestamp": now_iso, "callsign": "FSKTM-Kestrel", "domain_id": "web", "batch": "Y1", "xp": 450, "solved_count": 3, "source": "summit-core"},
        {"timestamp": now_iso, "callsign": "Lattice-Adi", "domain_id": "crypto", "batch": "Y2", "xp": 800, "solved_count": 4, "source": "summit-core"},
        {"timestamp": now_iso, "callsign": "Byte-Aina", "domain_id": "rev", "batch": "Y1", "xp": 350, "solved_count": 2, "source": "summit-core"},
        {"timestamp": now_iso, "callsign": "Pcap-Zaf", "domain_id": "dfir", "batch": "Y1", "xp": 600, "solved_count": 3, "source": "summit-core"},
        {"timestamp": now_iso, "callsign": "Orbital-Maya", "domain_id": "osint", "batch": "Y2", "xp": 550, "solved_count": 3, "source": "summit-core"},
        {"timestamp": now_iso, "callsign": "ZeroDay-Rafi", "domain_id": "pwn", "batch": "Y1", "xp": 350, "solved_count": 2, "source": "summit-core"},
        {"timestamp": now_iso, "callsign": "SSTI-Nadia", "domain_id": "web", "batch": "Y1", "xp": 250, "solved_count": 1, "source": "summit-core"},
    ]


def _xlsx_col_letter(n: int) -> str:
    letters = []
    while n > 0:
        n, rem = divmod(n - 1, 26)
        letters.append(chr(65 + rem))
    return "".join(reversed(letters))


def _xml_safe_text(val: Any) -> str:
    s = "" if val is None else str(val)
    return re.sub(r"[\x00-\x08\x0B\x0C\x0E-\x1F]", "", s)


def _build_worksheet_xml(
    rows: List[List[Any]],
    string_index: Dict[str, int],
    string_list: List[str],
    col_widths: List[int],
) -> str:
    def intern_str(text: str) -> int:
        safe = _xml_safe_text(text)
        idx = string_index.get(safe)
        if idx is None:
            idx = len(string_list)
            string_list.append(safe)
            string_index[safe] = idx
        return idx

    cols_xml = "".join(
        f'<col min="{i}" max="{i}" width="{w}" customWidth="1"/>'
        for i, w in enumerate(col_widths, start=1)
    )
    row_chunks: List[str] = []
    for r_idx, row in enumerate(rows, start=1):
        style_attr = ' s="1"' if r_idx == 1 else ""
        cell_chunks: List[str] = []
        for c_idx, val in enumerate(row, start=1):
            ref = f"{_xlsx_col_letter(c_idx)}{r_idx}"
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                cell_chunks.append(f'<c r="{ref}"{style_attr}><v>{val}</v></c>')
            else:
                s_idx = intern_str("" if val is None else str(val))
                cell_chunks.append(f'<c r="{ref}" t="s"{style_attr}><v>{s_idx}</v></c>')
        row_chunks.append(f'<row r="{r_idx}">{"".join(cell_chunks)}</row>')

    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheetViews><sheetView workbookViewId="0">'
        '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
        "</sheetView></sheetViews>"
        '<sheetFormatPr defaultRowHeight="18"/>'
        f"<cols>{cols_xml}</cols>"
        f'<sheetData>{"".join(row_chunks)}</sheetData>'
        "</worksheet>"
    )


def write_xlsx(payload: Dict[str, Any], out_path: str = XLSX_PATH) -> None:
    ov = payload["overview"]
    overview_rows = [
        list(OVERVIEW_HEADERS),
        [
            ov["updated_at"],
            ov["summit_date"],
            ov["readiness_mode"],
            ov["total_cases"],
            ov["total_tools"],
            ov["active_squads"],
            ov["upcoming_ctfs_count"],
            ov["featured_brief_json"],
        ],
    ]
    cases_rows = [list(CASES_HEADERS)] + [[c.get(h, "") for h in CASES_HEADERS] for c in payload["cases"]]
    tools_rows = [list(TOOLS_HEADERS)] + [[t.get(h, "") for h in TOOLS_HEADERS] for t in payload["tools"]]
    balloons_rows = [list(BALLOONS_HEADERS)] + [[b.get(h, "") for h in BALLOONS_HEADERS] for b in payload["balloons"]]
    upcoming_rows = [list(UPCOMING_HEADERS)] + [[u.get(h, "") for h in UPCOMING_HEADERS] for u in payload["upcoming_ctfs"]]

    sheets_spec = [
        ("Summit_Overview", overview_rows, [22, 22, 18, 12, 12, 14, 18, 60]),
        ("CTF_Cases", cases_rows, [12, 12, 12, 8, 34, 24, 48, 52, 42, 42, 66, 30, 38, 22]),
        ("CTF_Tools_Arsenal", tools_rows, [14, 12, 24, 24, 34, 48, 44, 38]),
        ("Squad_Balloons", balloons_rows, [22, 18, 12, 8, 10, 12, 16]),
        ("Upcoming_CTFs", upcoming_rows, [16, 36, 14, 10, 24, 14, 40]),
    ]

    string_index: Dict[str, int] = {}
    string_list: List[str] = []
    sheet_xmls = [_build_worksheet_xml(rows, string_index, string_list, widths) for _, rows, widths in sheets_spec]

    sheet_overrides = "".join(
        f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        for i in range(1, len(sheets_spec) + 1)
    )
    content_types_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        f"{sheet_overrides}"
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
        '<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>'
        "</Types>"
    )
    root_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    wb_sheets_xml = "".join(
        f'<sheet name="{xml_escape(name)}" sheetId="{idx}" r:id="rId{idx}"/>'
        for idx, (name, _, _) in enumerate(sheets_spec, start=1)
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f"<sheets>{wb_sheets_xml}</sheets></workbook>"
    )
    n_sheets = len(sheets_spec)
    sheet_rels = "".join(
        f'<Relationship Id="rId{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{i}.xml"/>'
        for i in range(1, n_sheets + 1)
    )
    wb_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f"{sheet_rels}"
        f'<Relationship Id="rId{n_sheets + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
        f'<Relationship Id="rId{n_sheets + 2}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>'
        "</Relationships>"
    )
    styles_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>'
        '<font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
        '<fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>'
        '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        '<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
        '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>'
        '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
        "</styleSheet>"
    )
    si_chunks = "".join(f'<si><t xml:space="preserve">{xml_escape(text)}</t></si>' for text in string_list)
    shared_strings_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        f'count="{len(string_list)}" uniqueCount="{len(string_list)}">{si_chunks}</sst>'
    )
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types_xml)
        zf.writestr("_rels/.rels", root_rels_xml)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels_xml)
        zf.writestr("xl/styles.xml", styles_xml)
        zf.writestr("xl/sharedStrings.xml", shared_strings_xml)
        for idx, s_xml in enumerate(sheet_xmls, start=1):
            zf.writestr(f"xl/worksheets/sheet{idx}.xml", s_xml)


def main() -> int:
    now_iso = utc_now_iso()
    hashes = load_flag_hashes()
    cases = build_cases(hashes, now_iso)
    tools = build_tools()
    balloons = build_seed_balloons(now_iso)
    upcoming = fetch_upcoming_ctfs()

    featured_brief = [
        {"domain_id": "web", "title": "Web X-Ray: JWT alg:none & Blind SQLi", "tip": "Inspect token segment headers before trusting signatures."},
        {"domain_id": "pwn", "title": "Pwn X-Ray: 16-Byte Stack Alignment", "tip": "Prepend a single `ret` gadget before win() to prevent movaps SIGSEGV."},
        {"domain_id": "dfir", "title": "DFIR X-Ray: PNG IEND + PKZIP Polyglot", "tip": "Check raw bytes past IEND (49 45 4E 44 AE 42 60 82) for hidden archives."},
    ]
    overview = {
        "updated_at": now_iso,
        "summit_date": "2027-03-14T09:00:00+08:00",
        "readiness_mode": "SUMMIT PREP ACTIVE",
        "total_cases": len(cases),
        "total_tools": len(tools),
        "active_squads": len(balloons),
        "upcoming_ctfs_count": len(upcoming),
        "featured_brief_json": json.dumps(featured_brief, ensure_ascii=False),
    }
    payload = {
        "updated_at": now_iso,
        "overview": overview,
        "cases": cases,
        "tools": tools,
        "balloons": balloons,
        "upcoming_ctfs": upcoming,
    }
    with open(SEED_JSON_PATH, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
        f.write("\n")
    write_xlsx(payload, XLSX_PATH)
    print(f"[+] Wrote {len(cases)} cases, {len(tools)} tools, {len(balloons)} squad balloons, {len(upcoming)} upcoming CTFs")
    print(f"[+] Saved: {SEED_JSON_PATH}")
    print(f"[+] Saved: {XLSX_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
