#!/usr/bin/env python3
"""
PEKOM CTF DevHub — Crypto Lab 03: ECDSA Nonce-Reuse Mathematical Audit
======================================================================
Educational demonstration of why ECDSA requires a fresh, cryptographically
random (or RFC 6979 deterministic) nonce k for EVERY signature.
If two signatures share the same r = (k*G).x mod n:
    k = (z1 - z2) * inv(s1 - s2, n) mod n
    d = (s1 * k - z1) * inv(r, n) mod n
"""


def recover_private_scalar(n: int, r: int, s1: int, z1: int, s2: int, z2: int) -> tuple:
    k = ((z1 - z2) * pow(s1 - s2, -1, n)) % n
    d = ((s1 * k - z1) * pow(r, -1, n)) % n
    return k, d


def main() -> int:
    # Toy prime-order group demonstration (real secp256k1/P-256 uses 256-bit n)
    n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    true_d = 0x1337C0DE2026CAFEBABE
    true_k = 0xCAFE1234567890ABCDEF
    r = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798  # demo x-coord

    z1 = 0x4B688DF40BCEEDBE641DDB16FF0A1842D9C67EA1C3BF63F3E0471BAA664531D1
    z2 = 0x7E255682D05F3C1B99E3D89D240E8E2A64F7B043934B2D7E8A2E6F3C418A1102

    k_inv = pow(true_k, -1, n)
    s1 = (k_inv * (z1 + r * true_d)) % n
    s2 = (k_inv * (z2 + r * true_d)) % n

    recovered_k, recovered_d = recover_private_scalar(n, r, s1, z1, s2, z2)
    print(f"[+] Recovered nonce k matches? {recovered_k == true_k}")
    print(f"[+] Recovered scalar d matches? {recovered_d == true_d}")
    print("[*] Defense: Always use RFC 6979 deterministic nonces or hardware CSPRNG.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
