#!/usr/bin/env python3
"""
PEKOM CTF DevHub — Crypto Lab 02: AES-CBC XOR Diffusion & Integrity Audit
=========================================================================
Demonstrates why unauthenticated AES-CBC allows deterministic byte modification
in plaintext block P_i when modifying ciphertext block C_{i-1} (or IV for P_0):
    P_i[j] = D_K(C_i)[j] XOR C_{i-1}[j]

Remediation: Always pair encryption with an HMAC (Encrypt-then-MAC) or use AEAD
such as AES-GCM / ChaCha20-Poly1305.
"""


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def compute_cbc_flip_delta(original_block: bytes, target_block: bytes) -> bytes:
    if len(original_block) != len(target_block):
        raise ValueError("Blocks must be the same length (16 bytes for AES)")
    return xor_bytes(original_block, target_block)


def main() -> int:
    iv = bytearray(b"0123456789ABCDEF")
    p0_original = b"user=um01;role=g"
    p0_desired  = b"user=um01;role=a"  # Flip 'g' -> 'a' at index 15

    # Simulated decrypted block state D_K(C_0) = P_0 XOR IV
    dk_c0 = xor_bytes(p0_original, bytes(iv))

    delta = compute_cbc_flip_delta(p0_original, p0_desired)
    modified_iv = xor_bytes(bytes(iv), delta)
    resulting_p0 = xor_bytes(dk_c0, modified_iv)

    print("[*] Original IV :", iv.hex())
    print("[*] Original P0 :", p0_original)
    print("[*] XOR Delta   :", delta.hex())
    print("[+] Modified IV :", modified_iv.hex())
    print("[+] Decrypted P0:", resulting_p0)
    assert resulting_p0 == p0_desired
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
