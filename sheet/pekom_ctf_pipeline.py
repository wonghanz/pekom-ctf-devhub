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

REELS_HEADERS = [
    "reel_id",
    "domain_id",
    "title",
    "creator",
    "video_id",
    "shorts_url",
    "summary",
    "updated_at",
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
            "title": f"Daily AI [{date_myt}]: Decode a JWT Token ({sig_web[:26]})",
            "archetype": "Web / Base64URL Decode",
            "brief": f"Based on today's news ({sig_web}): decode the Base64URL payload `{web_b64}` to read today's hidden flag.",
            "sop_steps": "1. Copy the Base64URL string | 2. Decode it to plain UTF-8 text (you can use Toolbox -> Codec) | 3. Submit the token value",
            "hint_1": "Use the browser Toolbox (Codec -> B64URL Dec) or Python base64.urlsafe_b64decode.",
            "hint_2": "Base64URL uses '-' and '_' instead of '+' and '/', and leaves out trailing '='.",
            "flag_plaintext": web_flag,
            "arsenal_script": "arsenal/web/jwt_inspector.py", "reference_url": "https://portswigger.net/web-security/jwt",
        },
        {
            "case_id": "daily-crypto", "domain_id": "crypto", "tier": "Daily AI", "xp": 150,
            "title": f"Daily AI [{date_myt}]: Simple XOR Cipher ({sig_crypto[:26]})",
            "archetype": "Crypto / Single-Byte XOR",
            "brief": f"Read the original message from hex `{cipher_hex}`. Every byte was XORed with the single key `0x{xor_key:02x}`.",
            "sop_steps": f"1. Turn the hex string into bytes | 2. XOR each byte with 0x{xor_key:02x} | 3. Read the PEKOM{{...}} flag",
            "hint_1": f"Use Toolbox -> XOR & Bits with key {xor_key:02x}, or run: bytes([b ^ 0x{xor_key:02x} for b in bytes.fromhex(h)]).",
            "hint_2": "You can also paste the hex into CyberChef (From Hex -> XOR).",
            "flag_plaintext": crypto_flag,
            "arsenal_script": "arsenal/crypto/cbc_block_visualizer.py", "reference_url": "https://gchq.github.io/CyberChef/",
        },
        {
            "case_id": "daily-rev", "domain_id": "rev", "tier": "Daily AI", "xp": 150,
            "title": f"Daily AI [{date_myt}]: Reverse a 4-Byte Key [{', '.join(rev_target)}]",
            "archetype": "Rev / Reverse Bit Math",
            "brief": f"A program checks each letter with `xor 0x5a` then `rol 1` to match `[{', '.join(rev_target)}]`. Reverse the steps to find the 4-letter KEY and submit `PEKOM{{daily_rev_<KEY>}}`.",
            "sop_steps": "1. Rotate each byte right by 1 bit | 2. XOR the result with 0x5a | 3. Put the 4 letters inside PEKOM{daily_rev_<KEY>}",
            "hint_1": "Undo the last step first: rotate right 1 bit (`((b >> 1) | ((b & 1) << 7)) & 0xFF`), then XOR 0x5a.",
            "hint_2": "All 4 characters are uppercase letters or digits.",
            "flag_plaintext": rev_flag,
            "arsenal_script": "arsenal/rev/vm_disassembler.py", "reference_url": "https://beginners.re/",
        },
        {
            "case_id": "daily-pwn", "domain_id": "pwn", "tier": "Daily AI", "xp": 150,
            "title": f"Daily AI [{date_myt}]: Stack Padding Math (buf[{buf_size}])",
            "archetype": "Pwn / 64-Bit Stack Layout",
            "brief": f"In 64-bit Linux, `char buf[{buf_size}]` sits right below saved RBP (8 bytes) and the return address. Find total padding bytes to reach the return address, then submit `PEKOM{{daily_pwn_off<BYTES>_{tag[:4]}}}`.",
            "sop_steps": f"1. Add buf size ({buf_size}) + saved RBP (8) | 2. Check the sum ({buf_size} + 8) | 3. Replace <BYTES> in the flag",
            "hint_1": "On 64-bit x86-64, saved RBP always takes 8 bytes right before the saved return address.",
            "hint_2": "Write the total byte count as a plain number with no spaces.",
            "flag_plaintext": pwn_flag,
            "arsenal_script": "arsenal/pwn/stack_frame_lab.py", "reference_url": "https://pwn.college/",
        },
        {
            "case_id": "daily-dfir", "domain_id": "dfir", "tier": "Daily AI", "xp": 150,
            "title": f"Daily AI [{date_myt}]: Find Hidden ZIP Offset ({sig_dfir[:24]})",
            "archetype": "DFIR / File Magic Offset",
            "brief": f"A PNG file ends after byte {zip_off - 1}. Find the 4-digit hex address (`0x....`) where the hidden ZIP starts next, and submit `PEKOM{{daily_dfir_0x...._{tag[:4]}}}`.",
            "sop_steps": f"1. Take the next byte ({zip_off}) and convert it to hex | 2. Pad it to 4 lowercase hex digits (`0x00xx`) | 3. Put it in the flag",
            "hint_1": f"The byte right after index {zip_off - 1} is decimal {zip_off}.",
            "hint_2": f"Use Toolbox -> Hash & Radix on {zip_off} (or Python hex({zip_off})).",
            "flag_plaintext": dfir_flag,
            "arsenal_script": "arsenal/dfir/polyglot_carver.py", "reference_url": "https://en.wikipedia.org/wiki/List_of_file_signatures",
        },
        {
            "case_id": "daily-osint", "domain_id": "osint", "tier": "Daily AI", "xp": 150,
            "title": f"Daily AI [{date_myt}]: Check Leaked Release Note",
            "archetype": "OSINT / Config Leak Check",
            "brief": f"Inspect this old release note from commit `{commit_hash}` (`AUDIT_KEY={osint_flag}`) and submit the leaked key.",
            "sop_steps": "1. Read the AUDIT_KEY value from the snippet | 2. Check that it matches PEKOM{daily_osint_<7hex>} | 3. Submit the flag",
            "hint_1": f"Look at the value right after `AUDIT_KEY=` using commit hash `{commit_hash}`.",
            "hint_2": "In real Git repos, use `git log --all -p` to find deleted keys.",
            "flag_plaintext": osint_flag,
            "arsenal_script": "arsenal/osint/git_history_audit.sh", "reference_url": "https://git-scm.com/docs/git-log",
        },
    ]

    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    model = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
    if api_key:
        try:
            prompt = (
                "You are an educational Capture-The-Flag (CTF) mentor writing 6 daily beginner-friendly practice challenges.\n"
                "Language rule: Write every title, brief, sop_steps, hint_1, and hint_2 in simple, clear CEFR B2 English with short direct sentences.\n"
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
        ("web-01", "web", "Recruit", 100, "JWT alg:none Admin Bypass", "Web / Token Check",
         "Test a login cookie where the server trusts the 'alg' field inside the token header without checking the key.",
         "1. Decode header and payload from Base64URL | 2. Change alg to 'none' and role to 'summit_admin' | 3. Remove the signature but keep the final dot",
         "Decode the first two token parts using Base64URL in Toolbox -> Codec.",
         "Try it in the Web X-ray lab or run arsenal/web/jwt_inspector.py to see how unsigned tokens behave.",
         "arsenal/web/jwt_inspector.py", "https://portswigger.net/web-security/jwt"),
        ("web-02", "web", "Operator", 250, "Blind SQLi Binary Search", "Web / Database Injection",
         "Find a 24-character secret when a page only shows True (200 OK) or False (404 Not Found).",
         "1. Confirm a True vs False SQL test | 2. Check the secret length | 3. Use binary search (7 guesses per letter) to read each character",
         "Checking one letter at a time takes ~95 requests per letter. Binary search cuts that down to 7.",
         "Read arsenal/web/sqli_query_lab.py and check LENGTH() before running binary search.",
         "arsenal/web/sqli_query_lab.py", "https://portswigger.net/web-security/sql-injection/blind"),
        ("web-03", "web", "Apex", 450, "Jinja2 Template Sandbox Check", "Web / Template Injection",
         "Check how a Python Jinja2 template handles expressions like {{7*'7'}} and inspect its Python class chain.",
         "1. Test {{7*'7'}} to spot Jinja2 | 2. Inspect ''.__class__.__mro__[-1].__subclasses__() | 3. List exposed helpers safely",
         "If {{7*'7'}} gives 7777777 instead of 49, the server is using Python Jinja2.",
         "Run arsenal/web/ssti_sandbox_audit.py to see which Python classes are loaded.",
         "arsenal/web/ssti_sandbox_audit.py", "https://book.hacktricks.wiki/en/pentesting-web/ssti-server-side-template-injection/jinja2-ssti.html"),
        # CRYPTO
        ("crypto-01", "crypto", "Recruit", 100, "Small RSA Root & CBC Byte Flip", "Crypto / Math & XOR",
         "When e=3 and m^3 is smaller than n, RSA never wraps around n. You can also flip IV bytes in AES-CBC to change guest into admin.",
         "1. Compare bit length of ciphertext vs n | 2. Compute exact integer cube root | 3. XOR the needed letter change into the IV",
         "Do not use float math like c**(1/3) on huge integers. It loses accuracy after 53 bits.",
         "Practice in the Crypto X-ray lab or run arsenal/crypto/rsa_math_lab.py on labs/dist/crypto_rsa_e3.txt.",
         "arsenal/crypto/rsa_math_lab.py", "https://cryptohack.org/courses/public-key/rsa_starter_1/"),
        ("crypto-02", "crypto", "Operator", 250, "AES-CBC Padding Oracle", "Crypto / Block Cipher Side-Channel",
         "Use different error messages from invalid padding to recover plaintext byte by byte without knowing the AES key.",
         "1. Split ciphertext into 16-byte blocks | 2. Test byte values 0..255 from right to left for valid padding | 3. Solve the hidden intermediate bytes",
         "Testing 0..255 takes at most 256 tries per byte (4,096 per block) to unlock the full text.",
         "Check how CBC XOR works in arsenal/crypto/cbc_block_visualizer.py.",
         "arsenal/crypto/cbc_block_visualizer.py", "https://cryptohack.org/challenges/aes/"),
        ("crypto-03", "crypto", "Apex", 450, "ECDSA Reused Nonce Key Recovery", "Crypto / Elliptic Curves",
         "Spot two signatures that share the same r value, recover the random nonce k, and solve the private key d.",
         "1. Compare r across messages | 2. Solve k = (z1-z2)*inv(s1-s2, n) | 3. Solve private key d = (s1*k-z1)*inv(r, n)",
         "If two signatures share the exact same r, they reused the same random number k.",
         "Run arsenal/crypto/ecdsa_audit_lab.py to verify modular inverse math.",
         "arsenal/crypto/ecdsa_audit_lab.py", "https://cryptohack.org/courses/elliptic/ecc0/"),
        # REV
        ("rev-01", "rev", "Recruit", 100, "x86-64 Bitwise Key Check", "Rev / Assembly Math",
         "Read a short assembly loop (`xor al, 0x5a; rol al, 1`) and undo the steps in reverse order.",
         "1. Find the check loop in objdump or Ghidra | 2. Write down the exact order | 3. Undo ROR-1 first, then XOR 0x5a",
         "The code did XOR first and ROL-1 second. To reverse it, undo the last step first (ROR-1, then XOR 0x5a).",
         "Practice in the Rev X-ray lab or inspect labs/dist/rev_bytecode_vm.bin.",
         "arsenal/rev/elf_inspector.sh", "https://beginners.re/"),
        ("rev-02", "rev", "Operator", 250, "Solve License Rules with Z3", "Rev / Constraint Solver",
         "Turn multiple 8-bit arithmetic checks into Z3 rules using z3.BitVec(8) to find the valid key fast.",
         "1. Copy the math checks from the decompiler | 2. Represent each byte as BitVec(8) | 3. Keep answers within printable text",
         "Always use BitVec(8) instead of z3.Int so 8-bit wraparound and XOR match C code.",
         "Open arsenal/rev/z3_constraint_solver.py to see the Z3 solver example.",
         "arsenal/rev/z3_constraint_solver.py", "https://ericpony.github.io/z3py-tutorial/guide-examples.htm"),
        ("rev-03", "rev", "Apex", 450, "Decode a Custom Stack VM", "Rev / Bytecode Analysis",
         "Read custom virtual machine opcodes (PUSH_IMM, XOR_IMM, ROL_IMM, CMP_EXPECT) without source code.",
         "1. Find the VM switch loop | 2. Map each opcode number to its action | 3. Run the disassembler on labs/dist/rev_bytecode_vm.bin",
         "Run python arsenal/rev/vm_disassembler.py labs/dist/rev_bytecode_vm.bin to print the instructions.",
         "Each 8-byte block checks one password character ending with CMP_EXPECT <byte>.",
         "arsenal/rev/vm_disassembler.py", "https://ghidra-sre.org/"),
        # PWN
        ("pwn-01", "pwn", "Recruit", 100, "Stack Overflow & 16-Byte Alignment", "Pwn / Stack Frames",
         "Fill past buf[32] and saved RBP to reach the return address, and add a `ret` gadget so the stack stays 16-byte aligned.",
         "1. Find exact buffer + RBP padding (40 bytes) | 2. See what happens without alignment | 3. Jump via ret (0x40101a) -> win (0x4011d6)",
         "If jumping straight to win() crashes inside system(), check whether RSP % 16 == 0 before movaps.",
         "Test this in the Pwn X-ray lab or run arsenal/pwn/stack_frame_lab.py --align-ret.",
         "arsenal/pwn/stack_frame_lab.py", "https://pwn.college/"),
        ("pwn-02", "pwn", "Operator", 250, "Format String Memory Audit", "Pwn / Format Strings",
         "Find which parameter index holds your input (%k$p) and safely inspect how printf writes memory.",
         "1. Send AAAA.%p.%p... to find your offset | 2. Confirm %6$p position | 3. Study pwntools fmtstr_payload layout",
         "On 64-bit Linux, addresses contain 0x00 bytes, so put target addresses after the format specifiers.",
         "Run arsenal/pwn/format_string_audit.py to practice x86-64 parameter offsets.",
         "arsenal/pwn/format_string_audit.py", "https://ir0nstone.gitbook.io/notes/binexp/stack/format-string"),
        ("pwn-03", "pwn", "Apex", 450, "Leak Libc & Bypass ASLR (ret2libc)", "Pwn / ROP Chains",
         "When NX is on and win() does not exist, print a libc address via puts@PLT, return to main, and locate system.",
         "1. Call puts(puts@GOT) and return to main | 2. Calculate libc base address | 3. Call system('/bin/sh') with 16-byte alignment",
         "Stage 1 must jump back to main() so the program waits for your second input after leaking libc.",
         "Check ELF protections first with arsenal/pwn/binary_checksec.sh.",
         "arsenal/pwn/binary_checksec.sh", "https://ropemporium.com/"),
        # DFIR
        ("dfir-01", "dfir", "Recruit", 100, "Carve a ZIP Hidden Inside a PNG", "DFIR / File Signatures",
         "Look at raw hex bytes to find a hidden ZIP file attached right after the PNG image trailer (IEND).",
         "1. Find the PNG IEND bytes (49 45 4E 44 AE 42 60 82) | 2. Spot PK (50 4B 03 04) right after it | 3. Save those bytes as out.zip",
         "Image viewers stop reading at IEND, while unzip reads from the end of the file to open the hidden archive.",
         "Run python arsenal/dfir/polyglot_carver.py labs/dist/dfir_polyglot.png --extract out.zip.",
         "arsenal/dfir/polyglot_carver.py", "https://en.wikipedia.org/wiki/List_of_file_signatures"),
        ("dfir-02", "dfir", "Operator", 250, "Rebuild Data from DNS Traffic", "DFIR / Network Packets",
         "Collect hex chunks from DNS query subdomains and remove duplicate UDP retries to read the message.",
         "1. Keep only DNS query lines | 2. Skip repeated [RETRANSMISSION] packets | 3. Join and hex-decode the labels",
         "Watch out for `[RETRANSMISSION]` lines in dfir_dns_capture.log. Reading duplicates will scramble the text.",
         "Run python arsenal/dfir/pcap_dns_inspector.py labs/dist/dfir_dns_capture.log.",
         "arsenal/dfir/pcap_dns_inspector.py", "https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection.html"),
        ("dfir-03", "dfir", "Apex", 450, "Memory Dump Process & Script Hunt", "DFIR / RAM Forensics",
         "Check running process trees in a RAM image and decode hidden UTF-16LE Base64 commands.",
         "1. Run windows.pstree to find odd child shells | 2. Inspect windows.cmdline | 3. Decode UTF-16LE Base64 text",
         "PowerShell -EncodedCommand encodes text as UTF-16LE before Base64. Decode it cleanly with UTF-16LE.",
         "Follow the step-by-step checklist in arsenal/dfir/vol3_triage_guide.sh.",
         "arsenal/dfir/vol3_triage_guide.sh", "https://volatility3.readthedocs.io/"),
        # OSINT
        ("osint-01", "osint", "Recruit", 100, "Find Secrets in Old Git Commits", "OSINT / Git History",
         "Recover an API key that a developer deleted in the latest commit but left inside Git history.",
         "1. List commit history with git log | 2. View full diffs with git log -p or git show | 3. Inspect labs/dist/osint_git_audit.patch",
         "Deleting a line in a new commit does not erase it from older commits stored in .git.",
         "Practice in the OSINT X-ray lab or read labs/dist/osint_git_audit.patch.",
         "arsenal/osint/git_history_audit.sh", "https://git-scm.com/docs/git-log"),
        ("osint-02", "osint", "Operator", 250, "Where and When? Photo Metadata", "OSINT / Image Metadata",
         "An operator photo hides where and when to meet. Read its metadata, place the GPS point on a map, fix the time zone, and build the flag yourself.",
         "1. Read every metadata field in labs/dist/osint_exif_note.png (exif_metadata_audit.py or exiftool) | 2. Convert the GPS from degrees/minutes/seconds to decimal and find the faculty on a map | 3. Convert the photo time from UTC to Malaysia time (UTC+8) and follow the flag format in UserComment",
         "The metadata gives you a location and a time, but neither is the flag yet. Read the UserComment for the flag format.",
         "Finish the dms_to_decimal() TODO in arsenal/osint/exif_metadata_audit.py (degrees + minutes/60 + seconds/3600), then open the map link. Malaysia is UTC+8.",
         "arsenal/osint/exif_metadata_audit.py", "https://exiftool.org/"),
        ("osint-03", "osint", "Apex", 450, "Find Subdomains in TLS Logs", "OSINT / Public Certificates",
         "Check public Certificate Transparency logs (crt.sh) to discover unlisted staging or test subdomains.",
         "1. Query crt.sh for %.domain | 2. Remove duplicate hostnames | 3. Compare staging and production domains",
         "Even internal subdomains appear in public logs if anyone ever issued an HTTPS certificate for them.",
         "Run python arsenal/osint/ct_log_inspector.py um.edu.my to check public TLS entries.",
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
        ("tool-web-1", "web", "Burp Suite Community", "HTTP Intercept Proxy", "Download from portswigger.net/burp", "Proxy -> Repeater (Ctrl+R) -> Diff response lengths", "View and edit cookies, headers, and requests before sending them.", "https://github.com/PortSwigger/burp-extensions"),
        ("tool-web-2", "web", "ffuf", "Fast Web Fuzzer", "go install github.com/ffuf/ffuf/v2@latest", "ffuf -u https://TARGET/FUZZ -w wordlist.txt -mc 200,403", "Quickly find hidden folders, API routes, and backup files.", "https://github.com/ffuf/ffuf"),
        ("tool-web-3", "web", "sqlmap", "SQL Injection Helper", "pip install sqlmap", "sqlmap -r req.txt --level=3 --risk=2 --batch", "Test and confirm SQL injection inputs automatically.", "https://github.com/sqlmapproject/sqlmap"),
        ("tool-web-4", "web", "jwt_tool", "JWT Testing Kit", "git clone https://github.com/ticarpi/jwt_tool", "python3 jwt_tool.py <JWT> -X a", "Check JWT tokens for alg:none bugs and weak signing keys.", "https://github.com/ticarpi/jwt_tool"),
        ("tool-web-5", "web", "nuclei", "Template Scanner", "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", "nuclei -u https://TARGET -tags cve,misconfig", "Scan web apps for common setup mistakes and known CVEs.", "https://github.com/projectdiscovery/nuclei"),
        ("tool-web-6", "web", "SecLists", "CTF Wordlist Pack", "git clone --depth 1 https://github.com/danielmiessler/SecLists", "ffuf -w SecLists/Discovery/Web-Content/raft-medium-files.txt -u https://T/FUZZ", "Use trusted wordlists for endpoints, subdomains, and test payloads.", "https://github.com/danielmiessler/SecLists"),
        ("tool-web-7", "web", "jwt_inspector.py", "PEKOM JWT Lab Kit", "Included in arsenal/web/jwt_inspector.py", "python arsenal/web/jwt_inspector.py --inspect <JWT>", "Inspect JWT headers and practice token checks offline.", "https://github.com/wonghanz/pekom-ctf-devhub"),
        ("tool-web-8", "web", "curl", "Command-Line HTTP", "Pre-installed (macOS/Linux/Win11)", "curl -i -s -X POST https://TARGET/api -H 'Content-Type: application/json' -d '{}'", "Send exact HTTP requests and check response headers quickly.", "https://github.com/curl/curl"),
        # CRYPTO (8)
        ("tool-crypto-1", "crypto", "PyCryptodome", "Python Crypto Library", "pip install pycryptodome", "python -c 'from Crypto.Util.number import long_to_bytes'", "Write clean Python solvers for AES modes, RSA math, and big numbers.", "https://github.com/Legrandin/pycryptodome"),
        ("tool-crypto-2", "crypto", "CyberChef", "Browser Cipher Lab", "Hosted HTML / Offline ZIP", "From Hex -> XOR -> From Base64 -> Magic", "Decode Hex, Base64, and XOR strings visually without writing code.", "https://github.com/gchq/CyberChef"),
        ("tool-crypto-3", "crypto", "RsaCtfTool", "RSA Solver Suite", "git clone https://github.com/RsaCtfTool/RsaCtfTool", "python3 RsaCtfTool.py --publickey pub.pem --uncipherfile c.bin", "Check weak RSA keys for Wiener, Fermat, and small-exponent bugs.", "https://github.com/RsaCtfTool/RsaCtfTool"),
        ("tool-crypto-4", "crypto", "SageMath", "Math & Lattice Toolkit", "conda install sage / sagecell", "Matrix(ZZ, basis).LLL()", "Solve harder lattice, modular polynomial, and elliptic-curve tasks.", "https://github.com/sagemath/sage"),
        ("tool-crypto-5", "crypto", "xortool", "XOR Key Finder", "pip install xortool", "xortool -l 8 -c 20 cipher.bin", "Guess repeating XOR key length and recover encrypted text.", "https://github.com/hellman/xortool"),
        ("tool-crypto-6", "crypto", "factordb-pycli", "Prime Factor Lookup", "pip install factordb-pycli", "factordb 115792089237316195423570985008687907853269984665640564039457584007913129639937", "Check if an RSA modulus n is already factored on FactorDB.", "https://github.com/SySS-Research/factordb-pycli"),
        ("tool-crypto-7", "crypto", "hashcat", "Fast Hash Cracker", "apt install hashcat", "hashcat -m 0 hashes.txt rockyou.txt", "Crack weak hashes with a wordlist or simple mask rules.", "https://github.com/hashcat/hashcat"),
        ("tool-crypto-8", "crypto", "rsa_math_lab.py", "PEKOM RSA Kit", "Included in arsenal/crypto/rsa_math_lab.py", "python arsenal/crypto/rsa_math_lab.py", "Practice integer cube roots and CBC XOR math offline.", "https://github.com/wonghanz/pekom-ctf-devhub"),
        # REV (8)
        ("tool-rev-1", "rev", "Ghidra", "Free Decompiler Suite", "Download from ghidra-sre.org (requires JDK)", "Analyze -> Search Strings -> XREF -> Decompile C", "Turn compiled machine code into readable C-like functions.", "https://github.com/NationalSecurityAgency/ghidra"),
        ("tool-rev-2", "rev", "z3-solver", "Logic & Math Solver", "pip install z3-solver", "python arsenal/rev/z3_constraint_solver.py", "Solve multi-equation password checks automatically in Python.", "https://github.com/Z3Prover/z3"),
        ("tool-rev-3", "rev", "radare2 / Cutter", "CLI & GUI Disassembler", "apt install radare2", "r2 -AAA ./bin -> afl -> pdf @main", "Inspect function flow and patch binaries from the terminal.", "https://github.com/radareorg/radare2"),
        ("tool-rev-4", "rev", "angr", "Path Constraint Solver", "pip install angr", "proj.factory.simulation_manager(state).explore(find=WIN)", "Search program paths automatically to reach a target branch.", "https://github.com/angr/angr"),
        ("tool-rev-5", "rev", "Detect It Easy (DiE)", "Packer & Compiler ID", "github.com/horsicq/Detect-It-Easy", "diec ./sample.bin", "Spot UPX packers, PyInstaller bundles, and compiler details quickly.", "https://github.com/horsicq/Detect-It-Easy"),
        ("tool-rev-6", "rev", "x64dbg", "Windows Debugger", "x64dbg.com", "Load .exe -> Search Intermodular Calls -> Set Breakpoint", "Step through Windows .exe programs and watch registers live.", "https://github.com/x64dbg/x64dbg"),
        ("tool-rev-7", "rev", "objdump + readelf", "GNU Binary Tools", "apt install binutils", "objdump -d -M intel ./bin | grep -A 30 '<main>'", "Read assembly code and ELF sections in seconds without a GUI.", "https://sourceware.org/binutils/docs/"),
        ("tool-rev-8", "rev", "vm_disassembler.py", "PEKOM VM Disassembler", "Included in arsenal/rev/vm_disassembler.py", "python arsenal/rev/vm_disassembler.py labs/dist/rev_bytecode_vm.bin", "Decode custom stack-VM bytecode instructions into readable text.", "https://github.com/wonghanz/pekom-ctf-devhub"),
        # PWN (8)
        ("tool-pwn-1", "pwn", "pwntools", "Python Pwn Library", "pip install pwntools", "from pwn import *; p = process('./vuln'); p.interactive()", "Build clean Python payloads, pack addresses, and connect to targets.", "https://github.com/Gallopsled/pwntools"),
        ("tool-pwn-2", "pwn", "pwndbg", "GDB Pwn Plugin", "curl -qsL https://install.pwndbg.re | sh", "gdb -q ./vuln -> cyclic 128 -> r -> telescope $rsp", "See stack frames, registers, and heap layout clearly inside GDB.", "https://github.com/pwndbg/pwndbg"),
        ("tool-pwn-3", "pwn", "checksec", "Protection Checker", "Included with pwntools (pwn checksec)", "pwn checksec ./vuln", "Check if NX, PIE, Canary, and RELRO are turned on before starting.", "https://github.com/Gallopsled/pwntools"),
        ("tool-pwn-4", "pwn", "ROPgadget", "Gadget Finder", "pip install ROPgadget", "ROPgadget --binary ./vuln --only 'pop|ret' | grep rdi", "Find short `ret` and `pop rdi; ret` instruction gadgets.", "https://github.com/JonathanSalwan/ROPgadget"),
        ("tool-pwn-5", "pwn", "Ropper", "Multi-Arch Gadget Tool", "pip install ropper", "ropper --file ./vuln --search 'pop rdi'", "Search ROP gadgets across x64, ARM, and MIPS binaries.", "https://github.com/sashs/Ropper"),
        ("tool-pwn-6", "pwn", "one_gadget", "Libc Offset Finder", "gem install one_gadget", "one_gadget libc.so.6", "List single jump addresses inside a target libc file.", "https://github.com/david942j/one_gadget"),
        ("tool-pwn-7", "pwn", "libc-database", "Libc Version Lookup", "git clone https://github.com/niklasb/libc-database", "./find puts 690 printf 2b0", "Match leaked memory offsets to find the exact server libc file.", "https://github.com/niklasb/libc-database"),
        ("tool-pwn-8", "pwn", "stack_frame_lab.py", "PEKOM Stack Visualizer", "Included in arsenal/pwn/stack_frame_lab.py", "python arsenal/pwn/stack_frame_lab.py --buf 32 --align-ret", "Check buffer offsets and 16-byte stack alignment safely.", "https://github.com/wonghanz/pekom-ctf-devhub"),
        # DFIR (8)
        ("tool-dfir-1", "dfir", "Wireshark / tshark", "Packet Analyzer", "apt install wireshark tshark", "tshark -r cap.pcap -Y 'dns.flags.response==0' -T fields -e dns.qry.name", "Filter network captures and pull out files or DNS queries.", "https://github.com/wireshark/wireshark"),
        ("tool-dfir-2", "dfir", "Volatility 3", "RAM Forensics Tool", "pip install volatility3", "vol -f mem.raw windows.pstree && vol -f mem.raw windows.cmdline", "Inspect running programs and command history in a memory dump.", "https://github.com/volatilityfoundation/volatility3"),
        ("tool-dfir-3", "dfir", "binwalk", "Embedded File Scanner", "apt install binwalk", "binwalk -e suspect.png", "Scan files for hidden ZIP archives or embedded file headers.", "https://github.com/ReFirmLabs/binwalk"),
        ("tool-dfir-4", "dfir", "stegseek", "Fast Stego Cracker", "github.com/RickReddington/stegseek", "stegseek image.jpg rockyou.txt", "Test rockyou passwords against steghide images very fast.", "https://github.com/RickReddington/stegseek"),
        ("tool-dfir-5", "dfir", "zsteg", "PNG/BMP Stego Checker", "gem install zsteg", "zsteg -a image.png", "Check PNG and BMP images for hidden text in color bits.", "https://github.com/zed-0xff/zsteg"),
        ("tool-dfir-6", "dfir", "Autopsy / SleuthKit", "Disk Forensics Suite", "sleuthkit.org / apt install sleuthkit", "fls -r -p disk.img", "Recover deleted files and timelines from disk image files.", "https://github.com/sleuthkit/sleuthkit"),
        ("tool-dfir-7", "dfir", "apsdehal/awesome-ctf", "Master CTF List", "github.com/apsdehal/awesome-ctf", "Browse categorized forensic, stego, and reversing libraries", "Explore the top community-curated list of open-source CTF tools.", "https://github.com/apsdehal/awesome-ctf"),
        ("tool-dfir-8", "dfir", "polyglot_carver.py", "PEKOM File Carver", "Included in arsenal/dfir/polyglot_carver.py", "python arsenal/dfir/polyglot_carver.py labs/dist/dfir_polyglot.png --extract out.zip", "Extract ZIP archives attached after a PNG or JPEG end marker.", "https://github.com/wonghanz/pekom-ctf-devhub"),
        # OSINT (8)
        ("tool-osint-1", "osint", "ExifTool", "Metadata Reader", "apt install libimage-exiftool-perl", "exiftool -a -u -g1 suspect.jpg", "Read hidden GPS coordinates, camera IDs, and comments inside files.", "https://github.com/exiftool/exiftool"),
        ("tool-osint-2", "osint", "git CLI Archaeology", "Git History Search", "apt install git", "git log -p --all -S 'PEKOM{'", "Find keys or clues deleted in HEAD but saved in older Git commits.", "https://git-scm.com/docs/git-log"),
        ("tool-osint-3", "osint", "sherlock", "Username Search", "pip install sherlock-project", "sherlock target_handle --timeout 5", "Check where a username appears across 400+ public websites.", "https://github.com/sherlock-project/sherlock"),
        ("tool-osint-4", "osint", "holehe", "Email Account Check", "pip install holehe", "holehe target@example.org", "See which websites have an account registered for a target email.", "https://github.com/megadose/holehe"),
        ("tool-osint-5", "osint", "gau (GetAllUrls)", "Archive URL Finder", "go install github.com/lc/gau/v2/cmd/gau@latest", "gau um.edu.my --subs", "Pull old indexed URLs from Wayback Machine and CommonCrawl.", "https://github.com/lc/gau"),
        ("tool-osint-6", "osint", "sajjadium/ctf-archives", "Past CTF Challenge Archive", "github.com/sajjadium/ctf-archives", "Study real competition source files and docker setups", "Browse real challenge files from past international CTFs.", "https://github.com/sajjadium/ctf-archives"),
        ("tool-osint-7", "osint", "Overpass Turbo", "Map POI Query", "Browser: overpass-turbo.eu", "Query node[amenity=cafe](around:80, ...)", "Find real map locations using nearby shops, roads, or landmarks.", "https://overpass-turbo.eu/"),
        ("tool-osint-8", "osint", "SunCalc + CT Inspector", "Shadow & TLS Recon", "Included in arsenal/osint/ct_log_inspector.py", "python arsenal/osint/ct_log_inspector.py um.edu.my", "Estimate time of day from shadows and list public TLS subdomains.", "https://github.com/wonghanz/pekom-ctf-devhub"),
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


def scrape_ctf_reels(now_iso: str) -> List[Dict[str, str]]:
    """Scrape public YouTube Shorts per CTF domain and verify via oEmbed."""
    queries = {
        "web": ("jwt sql injection web ctf #shorts", "Quick 60s breakdown of web authentication, SQL, and HTTP bugs."),
        "crypto": ("rsa aes xor cryptography ctf #shorts", "Short visual guide to modular math, XOR, and cipher weaknesses."),
        "rev": ("reverse engineering ghidra assembly #shorts", "Fast walkthrough of reading assembly, strings, and binary checks."),
        "pwn": ("buffer overflow stack binary exploitation #shorts", "Bite-sized visual explanation of stack memory and return addresses."),
        "dfir": ("wireshark forensics steganography ctf #shorts", "60-second demo of inspecting packets, file bytes, and hidden data."),
        "osint": ("osint exiftool git recon ctf #shorts", "Quick tip on finding clues in metadata, git history, and public records."),
    }
    fallback = {
        "web": [
            ("vB6vBQzaRNw", "Kerem Tech", "7 JWT Attacks Every Bug Hunter Should Know #shorts"),
            ("soKG5rbfQbE", "WhiteHatWay", "JWT Tampering Explained in Seconds! #Shorts"),
            ("AVuzr2-vxvc", "0xshahriar", "How Hackers Hijack JWT Auth (alg: none) #shorts"),
        ],
    }
    reels: List[Dict[str, str]] = []
    for dom, (q, default_sum) in queries.items():
        found_for_dom: List[Dict[str, str]] = []
        try:
            url = "https://www.youtube.com/results?search_query=" + urllib.parse.quote(q)
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "Accept-Language": "en-US,en;q=0.9"},
            )
            html = urllib.request.urlopen(req, timeout=8).read().decode("utf-8", errors="ignore")
            ids = list(dict.fromkeys(re.findall(r'"reelWatchEndpoint":\{"videoId":"([A-Za-z0-9_-]{11})"', html)))
            for vid in ids[:10]:
                if len(found_for_dom) >= 4:
                    break
                try:
                    oe_url = f"https://www.youtube.com/oembed?url=https://www.youtube.com/shorts/{vid}&format=json"
                    oe = json.loads(urllib.request.urlopen(oe_url, timeout=5).read().decode("utf-8"))
                    title = str(oe.get("title") or "").strip()
                    creator = str(oe.get("author_name") or "YouTube Creator").strip()
                    if not title:
                        continue
                    idx = len(found_for_dom) + 1
                    found_for_dom.append({
                        "reel_id": f"reel-{dom}-{idx}",
                        "domain_id": dom,
                        "title": title[:110],
                        "creator": creator[:48],
                        "video_id": vid,
                        "shorts_url": f"https://www.youtube.com/shorts/{vid}",
                        "summary": default_sum,
                        "updated_at": now_iso,
                    })
                except Exception:
                    continue
        except Exception:
            pass
        if not found_for_dom and dom in fallback:
            for idx, (vid, creator, title) in enumerate(fallback[dom], start=1):
                found_for_dom.append({
                    "reel_id": f"reel-{dom}-{idx}",
                    "domain_id": dom,
                    "title": title,
                    "creator": creator,
                    "video_id": vid,
                    "shorts_url": f"https://www.youtube.com/shorts/{vid}",
                    "summary": default_sum,
                    "updated_at": now_iso,
                })
        reels.extend(found_for_dom)
    return reels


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
    reels_rows = [list(REELS_HEADERS)] + [[r.get(h, "") for h in REELS_HEADERS] for r in payload.get("reels", [])]

    sheets_spec = [
        ("Summit_Overview", overview_rows, [22, 22, 18, 12, 12, 14, 18, 60]),
        ("CTF_Cases", cases_rows, [12, 12, 12, 8, 34, 24, 48, 52, 42, 42, 66, 30, 38, 22]),
        ("CTF_Tools_Arsenal", tools_rows, [14, 12, 24, 24, 34, 48, 44, 38]),
        ("Squad_Balloons", balloons_rows, [22, 18, 12, 8, 10, 12, 16]),
        ("Upcoming_CTFs", upcoming_rows, [16, 36, 14, 10, 24, 14, 40]),
        ("CTF_Reels", reels_rows, [14, 10, 48, 24, 14, 42, 48, 22]),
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
    reels = scrape_ctf_reels(now_iso)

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
        "reels": reels,
    }
    with open(SEED_JSON_PATH, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
        f.write("\n")
    write_xlsx(payload, XLSX_PATH)
    print(f"[+] Daily date (UTC+8): {date_myt} | Signals scraped: {len(signals)} | Daily AI cases: {len(daily_cases)}")
    print(f"[+] Wrote {len(cases)} cases, {len(tools)} tools, {len(reels)} reels, {len(balloons)} squad balloons, {len(upcoming)} upcoming CTFs")
    print(f"[+] Saved: {SEED_JSON_PATH}")
    print(f"[+] Saved: {XLSX_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
