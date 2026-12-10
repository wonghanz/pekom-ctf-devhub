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

import base64
import datetime
import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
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


def myt_date_str() -> str:
    tz = datetime.timezone(datetime.timedelta(hours=8))
    return datetime.datetime.now(tz).strftime("%Y-%m-%d")


def fetch_daily_signals() -> List[Dict[str, str]]:
    """Scrape public cybersecurity & CTF signals (CISA KEV, THN RSS, GitHub)."""
    signals: List[Dict[str, str]] = []
    # 1. CISA KEV recent entries
    try:
        req = urllib.request.Request(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            headers={"User-Agent": USER_AGENT},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            kev = json.loads(resp.read().decode("utf-8", errors="replace"))
        for v in (kev.get("vulnerabilities") or [])[-4:][::-1]:
            signals.append({
                "source": "CISA KEV",
                "title": f"{v.get('cveID', '')} — {str(v.get('vulnerabilityName', ''))[:80]}",
                "summary": str(v.get("shortDescription", ""))[:180],
            })
    except Exception:
        pass

    # 2. The Hacker News RSS
    try:
        req = urllib.request.Request("https://feeds.feedburner.com/TheHackersNews", headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=10) as resp:
            root = ET.fromstring(resp.read().decode("utf-8", errors="replace"))
        for item in root.findall("./channel/item")[:4]:
            title = (item.findtext("title") or "").strip()[:90]
            desc = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", item.findtext("description") or "")).strip()[:180]
            if title:
                signals.append({"source": "The Hacker News", "title": title, "summary": desc})
    except Exception:
        pass

    # 3. GitHub recent security / CTF repos
    try:
        since = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=14)).strftime("%Y-%m-%d")
        q = urllib.parse.quote(f"(ctf OR appsec OR reverse-engineering OR forensics) pushed:>{since} stars:>20")
        headers = {"Accept": "application/vnd.github+json", "User-Agent": USER_AGENT}
        gh_token = os.environ.get("GITHUB_TOKEN", "").strip()
        if gh_token:
            headers["Authorization"] = f"Bearer {gh_token}"
        req = urllib.request.Request(f"https://api.github.com/search/repositories?q={q}&sort=stars&order=desc&per_page=4", headers=headers)
        with urllib.request.urlopen(req, timeout=10) as resp:
            repos = (json.loads(resp.read().decode("utf-8", errors="replace")).get("items")) or []
        for r in repos:
            signals.append({
                "source": "GitHub",
                "title": str(r.get("full_name", "")),
                "summary": str(r.get("description") or "")[:180],
            })
    except Exception:
        pass

    if not signals:
        signals.append({
            "source": "UM Summit Desk",
            "title": "Web Auth, Applied Crypto, x86-64 ABI, Forensics & OSINT Practice",
            "summary": "Daily foundational CTF micro-drills rotated on UTC+8 schedule.",
        })
    return signals


def build_daily_ai_cases(signals: List[Dict[str, str]], date_myt: str, now_iso: str) -> List[Dict[str, Any]]:
    """Build 6 date-seeded daily CTF questions (with optional Gemini API override)."""
    tag = hashlib.sha256(f"pekom:{date_myt}".encode("utf-8")).hexdigest()[:6]
    seed = int(hashlib.sha256(date_myt.encode("utf-8")).hexdigest()[:8], 16)
    sig_web = (signals[0]["title"] if len(signals) > 0 else "API Gateway Header Verification")[:55]
    sig_crypto = (signals[1]["title"] if len(signals) > 1 else "Session Keystream XOR")[:55]
    sig_dfir = (signals[2]["title"] if len(signals) > 2 else "Container Magic-Byte Triage")[:55]

    web_flag = f"PEKOM{{daily_web_{tag}}}"
    web_b64 = base64.urlsafe_b64encode(
        json.dumps({"sub": "um_y1", "date": date_myt, "scope": "audit", "token": web_flag}, separators=(",", ":")).encode("utf-8")
    ).decode("ascii").rstrip("=")

    crypto_flag = f"PEKOM{{daily_crypto_{tag}}}"
    xor_key = 0x20 + (seed % 0x4F)
    cipher_hex = "".join(f"{ord(ch) ^ xor_key:02x}" for ch in crypto_flag)

    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    rev_key = "".join(alphabet[(seed >> (r * 5)) % len(alphabet)] for r in range(4))
    rev_target = [f"0x{((((ord(c) ^ 0x5A) << 1) | ((ord(c) ^ 0x5A) >> 7)) & 0xFF):02x}" for c in rev_key]
    rev_flag = f"PEKOM{{daily_rev_{rev_key}}}"

    buf_size = 24 + ((seed % 4) * 8)
    total_off = buf_size + 8
    pwn_flag = f"PEKOM{{daily_pwn_off{total_off}_{tag[:4]}}}"

    zip_off = 0x30 + ((seed % 6) * 8)
    hex_off = f"0x{zip_off:04x}"
    dfir_flag = f"PEKOM{{daily_dfir_{hex_off}_{tag[:4]}}}"

    commit_hash = hashlib.sha256(f"commit:{date_myt}".encode("utf-8")).hexdigest()[:7]
    osint_flag = f"PEKOM{{daily_osint_{commit_hash}}}"

    fallback = [
        {
            "case_id": "daily-web", "domain_id": "web", "tier": "Daily AI", "xp": 150,
            "title": f"Daily AI [{date_myt}]: JWT Claim Leak Audit ({sig_web[:28]})",
            "archetype": "Daily Signal / Base64URL Audit",
            "brief": f"Inspired by {sig_web}: decode the Base64URL token payload `{web_b64}` to extract today's verification flag.",
            "sop_steps": "1. Copy Base64URL payload segment | 2. Decode UTF-8 JSON (e.g. Web X-Ray scratchpad) | 3. Submit token field",
            "hint_1": "Use the Web X-Ray Lab Base64URL decoder scratchpad or Python base64.urlsafe_b64decode.",
            "hint_2": "Remember Base64URL uses '-' and '_' instead of '+' and '/', and strips trailing '='.",
            "flag_plaintext": web_flag,
            "arsenal_script": "arsenal/web/jwt_inspector.py", "reference_url": "https://portswigger.net/web-security/jwt",
        },
        {
            "case_id": "daily-crypto", "domain_id": "crypto", "tier": "Daily AI", "xp": 150,
            "title": f"Daily AI [{date_myt}]: Single-Byte XOR Keystream ({sig_crypto[:26]})",
            "archetype": "Daily Signal / XOR Stream Audit",
            "brief": f"Recover plaintext from hex `{cipher_hex}` knowing the cipher XORs every byte with key `0x{xor_key:02x}`.",
            "sop_steps": f"1. Parse hex string into bytes | 2. XOR each byte with 0x{xor_key:02x} | 3. Verify ASCII PEKOM{{...}} header",
            "hint_1": f"In Python: bytes([b ^ 0x{xor_key:02x} for b in bytes.fromhex(h)]).decode().",
            "hint_2": "Or paste the hex into CyberChef -> From Hex -> XOR.",
            "flag_plaintext": crypto_flag,
            "arsenal_script": "arsenal/crypto/cbc_block_visualizer.py", "reference_url": "https://gchq.github.io/CyberChef/",
        },
        {
            "case_id": "daily-rev", "domain_id": "rev", "tier": "Daily AI", "xp": 150,
            "title": f"Daily AI [{date_myt}]: Daily Register Check [{', '.join(rev_target)}]",
            "archetype": "Daily Signal / Bitwise Inversion",
            "brief": f"Invert `xor al, 0x5a; rol al, 1` on target array `[{', '.join(rev_target)}]` to recover the 4-char KEY and wrap as `PEKOM{{daily_rev_<KEY>}}`.",
            "sop_steps": "1. Rotate right (ror) each byte by 1 bit | 2. XOR each result with 0x5a | 3. Wrap KEY inside PEKOM{daily_rev_<KEY>}",
            "hint_1": "Right-rotate 8-bit: ((b >> 1) | ((b & 1) << 7)) & 0xFF before XOR 0x5a.",
            "hint_2": "All 4 characters are uppercase alphanumeric ASCII.",
            "flag_plaintext": rev_flag,
            "arsenal_script": "arsenal/rev/vm_disassembler.py", "reference_url": "https://beginners.re/",
        },
        {
            "case_id": "daily-pwn", "domain_id": "pwn", "tier": "Daily AI", "xp": 150,
            "title": f"Daily AI [{date_myt}]: x86-64 Frame Offset (buf[{buf_size}])",
            "archetype": "Daily Signal / Stack ABI Arithmetic",
            "brief": f"On 64-bit SysV ABI, `char buf[{buf_size}]` sits just below saved RBP (8B) and saved RIP. Compute OFFSET = bytes to saved RIP; flag is `PEKOM{{daily_pwn_off<OFFSET>_{tag[:4]}}}`.",
            "sop_steps": f"1. Sum local char buf[{buf_size}] and saved RBP (8B) | 2. Confirm OFFSET = {buf_size} + 8 | 3. Format flag cleanly",
            "hint_1": "On 64-bit x86-64, saved RBP occupies 8 bytes right above local stack buffers.",
            "hint_2": "Replace <OFFSET> with the decimal sum without spaces.",
            "flag_plaintext": pwn_flag,
            "arsenal_script": "arsenal/pwn/stack_frame_lab.py", "reference_url": "https://pwn.college/",
        },
        {
            "case_id": "daily-dfir", "domain_id": "dfir", "tier": "Daily AI", "xp": 150,
            "title": f"Daily AI [{date_myt}]: Header Carving Offset ({sig_dfir[:26]})",
            "archetype": "Daily Signal / Magic-Byte Offset",
            "brief": f"PNG image IEND ends at decimal byte {zip_off - 1}. What 4-digit lowercase hex offset `0x....` starts the appended PKZIP? Flag: `PEKOM{{daily_dfir_0x...._{tag[:4]}}}`.",
            "sop_steps": f"1. Convert decimal {zip_off} to hexadecimal | 2. Pad to 4 lowercase hex digits (`0x00xx`) | 3. Format flag",
            "hint_1": f"Next byte right after index {zip_off - 1} is decimal {zip_off}.",
            "hint_2": f"In Python: hex({zip_off}) gives the offset (pad to 4 digits after 0x).",
            "flag_plaintext": dfir_flag,
            "arsenal_script": "arsenal/dfir/polyglot_carver.py", "reference_url": "https://en.wikipedia.org/wiki/List_of_file_signatures",
        },
        {
            "case_id": "daily-osint", "domain_id": "osint", "tier": "Daily AI", "xp": 150,
            "title": f"Daily AI [{date_myt}]: Commit Metadata Artifact Inspection",
            "archetype": "Daily Signal / Source Archaeology",
            "brief": f"Audit release note digest `{commit_hash}` (source blob `.env.backup`: `AUDIT_KEY={osint_flag}`) and record the verified identifier.",
            "sop_steps": "1. Inspect extracted blob value for AUDIT_KEY | 2. Confirm PEKOM{daily_osint_<7hex>} format | 3. Submit flag",
            "hint_1": f"The commit hash prefix `{commit_hash}` matches the scrubbed environment key identifier.",
            "hint_2": "Always check deleted `.env*` blobs with `git log --all -p`.",
            "flag_plaintext": osint_flag,
            "arsenal_script": "arsenal/osint/git_history_audit.sh", "reference_url": "https://git-scm.com/docs/git-log",
        },
    ]

    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    model = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
    if api_key:
        try:
            prompt = (
                "You are an educational Capture-The-Flag (CTF) mentor designing 6 daily beginner-to-intermediate training micro-challenges.\n"
                f"Today date (UTC+8): {date_myt}.\nToday public cybersecurity signals:\n{json.dumps(signals)}\n\n"
                'Return ONLY valid JSON: { "cases": [ ... ] } with 6 objects for ["web","crypto","rev","pwn","dfir","osint"], '
                'fields: case_id ("daily-"+domain_id), domain_id, title, archetype, brief, sop_steps, hint_1, hint_2, '
                'flag_plaintext (PEKOM{daily_<domain>_<short>}), arsenal_script, reference_url.'
            )
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{urllib.parse.quote(model)}:generateContent?key={urllib.parse.quote(api_key)}"
            req = urllib.request.Request(
                url,
                data=json.dumps({"contents": [{"parts": [{"text": prompt}]}], "generationConfig": {"temperature": 0.4, "responseMimeType": "application/json"}}).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=25) as resp:
                body = json.loads(resp.read().decode("utf-8", errors="replace"))
            txt = body["candidates"][0]["content"]["parts"][0]["text"]
            parsed = json.loads(re.sub(r"^```(?:json)?\s*|\s*```$", "", txt.strip(), flags=re.I))
            by_dom = {str(c.get("domain_id", "")).lower(): c for c in (parsed.get("cases") or []) if isinstance(c, dict)}
            for idx, base in enumerate(fallback):
                ai = by_dom.get(base["domain_id"])
                if ai and re.match(r"^PEKOM\{[A-Za-z0-9_\-]{6,48}\}$", str(ai.get("flag_plaintext", "")).strip()):
                    for fld in ("title", "archetype", "brief", "sop_steps", "hint_1", "hint_2", "arsenal_script", "reference_url"):
                        if ai.get(fld):
                            fallback[idx][fld] = str(ai[fld])
                    fallback[idx]["flag_plaintext"] = str(ai["flag_plaintext"]).strip()
        except Exception as exc:
            print(f"[warn] Gemini daily generation fallback ({exc}); using UTC+8 date-seeded questions.")

    out: List[Dict[str, Any]] = []
    for item in fallback:
        pt = item.pop("flag_plaintext")
        item["flag_sha256"] = hashlib.sha256(pt.encode("utf-8")).hexdigest()
        item["updated_at"] = now_iso
        out.append(item)
    return out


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
        # WEB (8)
        ("tool-web-1", "web", "Burp Suite Community", "HTTP Intercept Proxy", "Download from portswigger.net/burp", "Proxy -> Repeater (Ctrl+R) -> Diff response lengths", "Inspecting cookies, headers, and parameter tampering live", "https://github.com/PortSwigger/burp-extensions"),
        ("tool-web-2", "web", "ffuf", "Fast Web Fuzzer", "go install github.com/ffuf/ffuf/v2@latest", "ffuf -u https://TARGET/FUZZ -w wordlist.txt -mc 200,403", "Discovering hidden API routes, backups, and vhosts", "https://github.com/ffuf/ffuf"),
        ("tool-web-3", "web", "sqlmap", "Automated SQLi Auditor", "pip install sqlmap", "sqlmap -r req.txt --level=3 --risk=2 --batch", "Confirming and dumping confirmed SQL injection points", "https://github.com/sqlmapproject/sqlmap"),
        ("tool-web-4", "web", "jwt_tool", "JWT Audit Suite", "git clone https://github.com/ticarpi/jwt_tool", "python3 jwt_tool.py <JWT> -X a", "Testing alg:none, weak HMAC secrets, and kid injection", "https://github.com/ticarpi/jwt_tool"),
        ("tool-web-5", "web", "nuclei", "Template Vuln Scanner", "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", "nuclei -u https://TARGET -tags cve,misconfig", "Rapidly scanning exposed configs, panels, and known CVEs", "https://github.com/projectdiscovery/nuclei"),
        ("tool-web-6", "web", "SecLists", "CTF Wordlist Standard", "git clone --depth 1 https://github.com/danielmiessler/SecLists", "ffuf -w SecLists/Discovery/Web-Content/raft-medium-files.txt -u https://T/FUZZ", "Canonical fuzzing wordlists for routes, subdomains, and payloads", "https://github.com/danielmiessler/SecLists"),
        ("tool-web-7", "web", "jwt_inspector.py", "PEKOM JWT Lab Kit", "Included in arsenal/web/jwt_inspector.py", "python arsenal/web/jwt_inspector.py --inspect <JWT>", "Auditing JWT header alg downgrades offline in labs", "https://github.com/wonghanz/pekom-ctf-devhub"),
        ("tool-web-8", "web", "curl", "Raw HTTP CLI", "Pre-installed (macOS/Linux/Win11)", "curl -i -s -X POST https://TARGET/api -H 'Content-Type: application/json' -d '{}'", "Reproducing exact requests cleanly in Python/shell scripts", "https://github.com/curl/curl"),
        # CRYPTO (8)
        ("tool-crypto-1", "crypto", "PyCryptodome", "Crypto Scripting Library", "pip install pycryptodome", "python -c 'from Crypto.Util.number import long_to_bytes'", "Fast modular arithmetic, AES modes, and BigInt solvers", "https://github.com/Legrandin/pycryptodome"),
        ("tool-crypto-2", "crypto", "CyberChef", "Visual Cipher Pipeline", "Hosted HTML / Offline ZIP", "From Hex -> XOR -> From Base64 -> Magic", "Rapid encoding triage and XOR keystream testing", "https://github.com/gchq/CyberChef"),
        ("tool-crypto-3", "crypto", "RsaCtfTool", "Multi-Attack RSA Suite", "git clone https://github.com/RsaCtfTool/RsaCtfTool", "python3 RsaCtfTool.py --publickey pub.pem --uncipherfile c.bin", "Testing Wiener, Fermat, Pollard-p-1, and Hastad attacks", "https://github.com/RsaCtfTool/RsaCtfTool"),
        ("tool-crypto-4", "crypto", "SageMath", "Lattice & ECC Solver", "conda install sage / sagecell", "Matrix(ZZ, basis).LLL()", "Solving Coppersmith bounds and biased ECDSA nonces", "https://github.com/sagemath/sage"),
        ("tool-crypto-5", "crypto", "xortool", "Repeating-XOR Analyzer", "pip install xortool", "xortool -l 8 -c 20 cipher.bin", "Estimating XOR key length via Index of Coincidence", "https://github.com/hellman/xortool"),
        ("tool-crypto-6", "crypto", "factordb-pycli", "Prime Factor Lookup", "pip install factordb-pycli", "factordb 115792089237316195423570985008687907853269984665640564039457584007913129639937", "Checking known integer factorizations on FactorDB API", "https://github.com/SySS-Research/factordb-pycli"),
        ("tool-crypto-7", "crypto", "hashcat", "GPU Hash Cracker", "apt install hashcat", "hashcat -m 0 hashes.txt rockyou.txt", "Cracking leaked salted/unsalted hashes at speed", "https://github.com/hashcat/hashcat"),
        ("tool-crypto-8", "crypto", "rsa_math_lab.py", "PEKOM BigInt RSA Kit", "Included in arsenal/crypto/rsa_math_lab.py", "python arsenal/crypto/rsa_math_lab.py", "Exact integer cube roots and CBC XOR verification", "https://github.com/wonghanz/pekom-ctf-devhub"),
        # REV (8)
        ("tool-rev-1", "rev", "Ghidra", "NSA Decompiler Suite", "Download from ghidra-sre.org (requires JDK)", "Analyze -> Search Strings -> XREF -> Decompile C", "Reconstructing readable C pseudocode from stripped binaries", "https://github.com/NationalSecurityAgency/ghidra"),
        ("tool-rev-2", "rev", "z3-solver", "SMT Constraint Solver", "pip install z3-solver", "python arsenal/rev/z3_constraint_solver.py", "Solving multi-equation license checks in milliseconds", "https://github.com/Z3Prover/z3"),
        ("tool-rev-3", "rev", "radare2 / Cutter", "CLI & GUI Disassembler", "apt install radare2", "r2 -AAA ./bin -> afl -> pdf @main", "Quick terminal CFG inspection and binary patching", "https://github.com/radareorg/radare2"),
        ("tool-rev-4", "rev", "angr", "Symbolic Binary Analysis", "pip install angr", "proj.factory.simulation_manager(state).explore(find=WIN)", "Automating complex path constraint solving on ELF challenges", "https://github.com/angr/angr"),
        ("tool-rev-5", "rev", "Detect It Easy (DiE)", "Packer & Compiler ID", "github.com/horsicq/Detect-It-Easy", "diec ./sample.bin", "Detecting UPX/PyInstaller packers, entropy, and compiler signatures", "https://github.com/horsicq/Detect-It-Easy"),
        ("tool-rev-6", "rev", "x64dbg", "Windows PE Debugger", "x64dbg.com", "Load .exe -> Search Intermodular Calls -> Set Breakpoint", "Debugging Windows GUI/CLI binaries dynamically", "https://github.com/x64dbg/x64dbg"),
        ("tool-rev-7", "rev", "objdump + readelf", "GNU Binutils Triage", "apt install binutils", "objdump -d -M intel ./bin | grep -A 30 '<main>'", "60-second static disassembly without GUI overhead", "https://sourceware.org/binutils/docs/"),
        ("tool-rev-8", "rev", "vm_disassembler.py", "PEKOM VM Disassembler", "Included in arsenal/rev/vm_disassembler.py", "python arsenal/rev/vm_disassembler.py labs/dist/rev_bytecode_vm.bin", "Decoding custom stack-VM bytecode streams", "https://github.com/wonghanz/pekom-ctf-devhub"),
        # PWN (8)
        ("tool-pwn-1", "pwn", "pwntools", "CTF Exploit Framework", "pip install pwntools", "from pwn import *; p = process('./vuln'); p.interactive()", "Packing addresses, cyclic patterns, ELF/ROP automation", "https://github.com/Gallopsled/pwntools"),
        ("tool-pwn-2", "pwn", "pwndbg", "Modern GDB Enhancer", "curl -qsL https://install.pwndbg.re | sh", "gdb -q ./vuln -> cyclic 128 -> r -> telescope $rsp", "Inspecting live stack frames, registers, and heap chunks", "https://github.com/pwndbg/pwndbg"),
        ("tool-pwn-3", "pwn", "checksec", "Mitigation Auditor", "Included with pwntools (pwn checksec)", "pwn checksec ./vuln", "Checking NX, PIE, Stack Canary, and RELRO before planning", "https://github.com/Gallopsled/pwntools"),
        ("tool-pwn-4", "pwn", "ROPgadget", "ROP Gadget Finder", "pip install ROPgadget", "ROPgadget --binary ./vuln --only 'pop|ret' | grep rdi", "Finding `ret` alignment and `pop rdi; ret` gadgets", "https://github.com/JonathanSalwan/ROPgadget"),
        ("tool-pwn-5", "pwn", "Ropper", "Fast Gadget Searcher", "pip install ropper", "ropper --file ./vuln --search 'pop rdi'", "Alternative multi-arch gadget finder for ARM/MIPS/x64", "https://github.com/sashs/Ropper"),
        ("tool-pwn-6", "pwn", "one_gadget", "Libc Execve Offsets", "gem install one_gadget", "one_gadget libc.so.6", "Finding single-address shell gadgets inside target libc", "https://github.com/david942j/one_gadget"),
        ("tool-pwn-7", "pwn", "libc-database", "Remote Libc Fingerprinter", "git clone https://github.com/niklasb/libc-database", "./find puts 690 printf 2b0", "Identifying exact remote libc version from leaked GOT offsets", "https://github.com/niklasb/libc-database"),
        ("tool-pwn-8", "pwn", "stack_frame_lab.py", "PEKOM Stack Visualizer", "Included in arsenal/pwn/stack_frame_lab.py", "python arsenal/pwn/stack_frame_lab.py --buf 32 --align-ret", "Verifying exact RBP/RIP offsets and 16-byte ABI alignment", "https://github.com/wonghanz/pekom-ctf-devhub"),
        # DFIR (8)
        ("tool-dfir-1", "dfir", "Wireshark / tshark", "Packet Analyzer", "apt install wireshark tshark", "tshark -r cap.pcap -Y 'dns.flags.response==0' -T fields -e dns.qry.name", "Filtering protocols and carving transferred streams", "https://github.com/wireshark/wireshark"),
        ("tool-dfir-2", "dfir", "Volatility 3", "RAM Forensics Framework", "pip install volatility3", "vol -f mem.raw windows.pstree && vol -f mem.raw windows.cmdline", "Inspecting processes, CLI history, and injected memory", "https://github.com/volatilityfoundation/volatility3"),
        ("tool-dfir-3", "dfir", "binwalk", "Firmware & Polyglot Scanner", "apt install binwalk", "binwalk -e suspect.png", "Detecting embedded ZIP/gzip/squashfs signatures by offset", "https://github.com/ReFirmLabs/binwalk"),
        ("tool-dfir-4", "dfir", "stegseek", "Fast Steghide Cracker", "github.com/RickReddington/stegseek", "stegseek image.jpg rockyou.txt", "Cracking steghide passphrases at millions of keys/sec", "https://github.com/RickReddington/stegseek"),
        ("tool-dfir-5", "dfir", "zsteg", "PNG/BMP LSB Auditor", "gem install zsteg", "zsteg -a image.png", "Rapid LSB bit-plane and embedded stego detection", "https://github.com/zed-0xff/zsteg"),
        ("tool-dfir-6", "dfir", "Autopsy / SleuthKit", "Disk Image Forensics", "sleuthkit.org / apt install sleuthkit", "fls -r -p disk.img", "Recovering deleted files and timeline metadata from E01/dd images", "https://github.com/sleuthkit/sleuthkit"),
        ("tool-dfir-7", "dfir", "apsdehal/awesome-ctf", "Master CTF Tool Index", "github.com/apsdehal/awesome-ctf", "Browse categorized forensic, stego, and reversing libraries", "Curated open-source master list covering every CTF category", "https://github.com/apsdehal/awesome-ctf"),
        ("tool-dfir-8", "dfir", "polyglot_carver.py", "PEKOM Magic-Byte Carver", "Included in arsenal/dfir/polyglot_carver.py", "python arsenal/dfir/polyglot_carver.py labs/dist/dfir_polyglot.png --extract out.zip", "Carving appended payloads past PNG IEND / JPEG EOI", "https://github.com/wonghanz/pekom-ctf-devhub"),
        # OSINT (8)
        ("tool-osint-1", "osint", "ExifTool", "Metadata Inspector", "apt install libimage-exiftool-perl", "exiftool -a -u -g1 suspect.jpg", "Reading GPS, camera serials, XMP, and UserComment tags", "https://github.com/exiftool/exiftool"),
        ("tool-osint-2", "osint", "git CLI Archaeology", "Commit History Auditor", "apt install git", "git log -p --all -S 'PEKOM{'", "Finding secrets deleted in HEAD but stored in .git/objects", "https://git-scm.com/docs/git-log"),
        ("tool-osint-3", "osint", "sherlock", "Username Recon", "pip install sherlock-project", "sherlock target_handle --timeout 5", "Hunting social accounts matching a CTF persona handle across 400+ sites", "https://github.com/sherlock-project/sherlock"),
        ("tool-osint-4", "osint", "holehe", "Email Registration Check", "pip install holehe", "holehe target@example.org", "Checking where an OSINT clue email is registered cleanly", "https://github.com/megadose/holehe"),
        ("tool-osint-5", "osint", "gau (GetAllUrls)", "Wayback & Archive Pivot", "go install github.com/lc/gau/v2/cmd/gau@latest", "gau um.edu.my --subs", "Pulling historical indexed endpoints from Wayback/CommonCrawl", "https://github.com/lc/gau"),
        ("tool-osint-6", "osint", "sajjadium/ctf-archives", "Past CTF Archive", "github.com/sajjadium/ctf-archives", "Study real competition source files and docker setups", "Massive open archive of real international CTF challenges", "https://github.com/sajjadium/ctf-archives"),
        ("tool-osint-7", "osint", "Overpass Turbo", "OpenStreetMap GEOINT", "Browser: overpass-turbo.eu", "Query node[amenity=cafe](around:80, ...)", "Geolocating photos by nearby street furniture & campus POIs", "https://overpass-turbo.eu/"),
        ("tool-osint-8", "osint", "SunCalc + CT Inspector", "Chronolocation & TLS", "Included in arsenal/osint/ct_log_inspector.py", "python arsenal/osint/ct_log_inspector.py um.edu.my", "Shadow azimuth timing + crt.sh passive subdomain enumeration", "https://github.com/wonghanz/pekom-ctf-devhub"),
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
    date_myt = myt_date_str()
    hashes = load_flag_hashes()
    core_cases = build_cases(hashes, now_iso)
    signals = fetch_daily_signals()
    daily_cases = build_daily_ai_cases(signals, date_myt, now_iso)
    cases = core_cases + daily_cases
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
    print(f"[+] Daily date (UTC+8): {date_myt} | Signals scraped: {len(signals)} | Daily AI cases: {len(daily_cases)}")
    print(f"[+] Wrote {len(cases)} cases, {len(tools)} tools, {len(balloons)} squad balloons, {len(upcoming)} upcoming CTFs")
    print(f"[+] Saved: {SEED_JSON_PATH}")
    print(f"[+] Saved: {XLSX_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
