#!/usr/bin/env python3
"""
PEKOM CTF DevHub — Web Lab 01: JWT Header & Signature Verification Inspector
============================================================================
Educational security lab demonstrating how JSON Web Tokens (JWTs) are parsed
and why servers MUST strictly enforce an allowlist of signing algorithms
(e.g., HS256/RS256) rather than trusting the unverified "alg" header field.

Usage:
  python jwt_inspector.py --inspect <JWT_STRING>
  python jwt_inspector.py --demo-lab
"""

import sys as _sys
try:  # keep output readable on Windows consoles (e.g. GBK/cp1252)
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass
import argparse
import base64
import hashlib
import hmac
import json
from typing import Any, Dict, Tuple


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def parse_jwt(token: str) -> Tuple[Dict[str, Any], Dict[str, Any], str]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError(f"Expected 3 dot-separated JWT segments, got {len(parts)}")
    header = json.loads(b64url_decode(parts[0]).decode("utf-8"))
    payload = json.loads(b64url_decode(parts[1]).decode("utf-8"))
    return header, payload, parts[2]


def insecure_legacy_verify(token: str, secret: bytes) -> Tuple[bool, Dict[str, Any]]:
    """
    VULNERABLE REFERENCE (for CTF inspection):
    Trusts header['alg'] blindly, allowing 'none' to bypass signature verification.
    """
    header, payload, sig = parse_jwt(token)
    alg = str(header.get("alg", "")).lower()
    if alg == "none":
        return True, payload
    if alg == "hs256":
        signing_input = ".".join(token.split(".")[:2]).encode("ascii")
        expected = b64url_encode(hmac.new(secret, signing_input, hashlib.sha256).digest())
        return hmac.compare_digest(expected, sig), payload
    return False, payload


def secure_verify(token: str, secret: bytes) -> Tuple[bool, Dict[str, Any]]:
    """
    SECURE PATTERN:
    Always pin expected algorithms server-side (never read alg='none' as valid).
    """
    header, payload, sig = parse_jwt(token)
    if header.get("alg") != "HS256":
        raise ValueError("Rejected: unsupported or downgraded JWT algorithm")
    signing_input = ".".join(token.split(".")[:2]).encode("ascii")
    expected = b64url_encode(hmac.new(secret, signing_input, hashlib.sha256).digest())
    if not hmac.compare_digest(expected, sig):
        raise ValueError("Rejected: invalid HMAC signature")
    return True, payload


def build_unverified_sample(header: Dict[str, Any], payload: Dict[str, Any]) -> str:
    """
    TODO (Year 1 Exercise):
    Modify header & payload in your local CTF lab script to test how
    `insecure_legacy_verify` behaves vs `secure_verify`.
    """
    h = b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p = b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    return f"{h}.{p}."


def main() -> int:
    parser = argparse.ArgumentParser(description="PEKOM CTF JWT Inspector")
    parser.add_argument("--inspect", help="JWT string to decode and audit")
    parser.add_argument("--demo-lab", action="store_true", help="Run local verification comparison")
    args = parser.parse_args()

    if args.inspect:
        header, payload, sig = parse_jwt(args.inspect)
        print("[+] Header :", json.dumps(header, indent=2))
        print("[+] Payload:", json.dumps(payload, indent=2))
        print("[+] Sig    :", sig or "<EMPTY>")
        return 0

    demo_secret = b"pekom_local_lab_hmac_key"
    sample_header = {"alg": "HS256", "typ": "JWT"}
    sample_payload = {"sub": "um_y1_student", "role": "guest", "cohort": "2026"}
    h = b64url_encode(json.dumps(sample_header, separators=(",", ":")).encode())
    p = b64url_encode(json.dumps(sample_payload, separators=(",", ":")).encode())
    sig = b64url_encode(hmac.new(demo_secret, f"{h}.{p}".encode(), hashlib.sha256).digest())
    valid_jwt = f"{h}.{p}.{sig}"

    print("[*] Valid HS256 JWT:")
    print("   ", valid_jwt)
    ok_secure, claims = secure_verify(valid_jwt, demo_secret)
    print(f"[+] secure_verify -> ok={ok_secure}, role={claims['role']}")

    # Exercise slot: test what happens when header['alg'] == 'none'
    test_token = build_unverified_sample({"alg": "none", "typ": "JWT"}, {"sub": "um_y1_student", "role": "guest"})
    ok_legacy, legacy_claims = insecure_legacy_verify(test_token, demo_secret)
    print(f"[!] insecure_legacy_verify on alg=none -> ok={ok_legacy}, role={legacy_claims['role']}")
    print("[*] Remediation: Always enforce an explicit algorithm allowlist on the server.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
