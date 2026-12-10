#!/usr/bin/env python3
"""
PEKOM CTF DevHub — Crypto Lab 01: RSA Parameter Triage & Exact BigInt Math
==========================================================================
Pure-Python (zero external libraries) RSA diagnostic suite for CTF math puzzles:
  1. Exact integer e-th root (`iroot`) — avoids 64-bit float precision loss!
  2. Common-factor GCD check across multiple RSA moduli.
  3. Fermat factorization check for close primes (|p - q| small).
"""

import sys as _sys
try:  # keep output readable on Windows consoles (e.g. GBK/cp1252)
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass
import math
from typing import Optional, Tuple


def iroot(k: int, n: int) -> Tuple[int, bool]:
    """Return (floor(n^(1/k)), exact_bool) using pure-Python BigInt binary search."""
    if n < 0:
        raise ValueError("n must be non-negative")
    if n == 0:
        return 0, True
    if k == 1:
        return n, True

    lo, hi = 1, 1 << ((n.bit_length() + k - 1) // k + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if pow(mid, k) <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo, (pow(lo, k) == n)


def fermat_factor(n: int, max_steps: int = 100000) -> Optional[Tuple[int, int]]:
    """Factor n = p * q when p and q are close to sqrt(n)."""
    if n % 2 == 0:
        return 2, n // 2
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_steps):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b, a + b
        a += 1
    return None


def int_to_text(m: int) -> str:
    length = (m.bit_length() + 7) // 8
    raw = m.to_bytes(length, "big")
    return raw.decode("utf-8", errors="replace")


def main() -> int:
    # Local self-test with e=3 unpadded textbook RSA (demonstrating why OAEP padding is mandatory!)
    p = 1000000000000000000000000000000000000000000000127
    q = 1000000000000000000000000000000000000000000000283
    n = p * q
    e = 3
    demo_msg = b"UM_RSA_E3_DEMO"
    m = int.from_bytes(demo_msg, "big")
    c = pow(m, e, n)

    print(f"[*] Modulus bits: {n.bit_length()}, e={e}")
    root, exact = iroot(e, c)
    print(f"[+] Exact integer cube root found? {exact} -> '{int_to_text(root)}'")

    # TODO (Year 1 Exercise): Load n, e, c from labs/dist/crypto_rsa_e3.txt
    # and run iroot(e, c) to recover the lab message!
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
