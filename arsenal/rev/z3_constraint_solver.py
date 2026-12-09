#!/usr/bin/env python3
"""
PEKOM CTF DevHub — Rev Lab 02: Z3 BitVec License Constraint Solver
==================================================================
Shows how to translate decompiled C `uint8_t` bitwise checks into Z3 BitVec
equations (falling back to pure-Python inversion if `z3-solver` is absent).
"""

TARGET_BYTES = [0x6E, 0x7F, 0x65, 0x73, 0x79, 0x26, 0x68, 0x72]


def pure_python_solve() -> bytes:
    """
    Forward transform in demo crackme:
        encoded[i] = ((plain[i] ^ 0x5A) + i) & 0xFF
    Inverse transform:
        plain[i]   = ((encoded[i] - i) & 0xFF) ^ 0x5A
    """
    out = []
    for idx, val in enumerate(TARGET_BYTES):
        out.append(((val - idx) & 0xFF) ^ 0x5A)
    return bytes(out)


def main() -> int:
    try:
        from z3 import BitVec, Solver, sat  # type: ignore

        s = Solver()
        vars_b = [BitVec(f"b_{i}", 8) for i in range(len(TARGET_BYTES))]
        for i, v in enumerate(vars_b):
            s.add(v >= 0x20, v <= 0x7E)
            s.add(((v ^ 0x5A) + i) == TARGET_BYTES[i])
        if s.check() == sat:
            m = s.model()
            solved = bytes(m[v].as_long() for v in vars_b)
            print("[+] Solved with Z3 BitVec:", solved.decode("ascii"))
            return 0
    except ImportError:
        print("[*] z3-solver not installed; running pure-Python inverse solver...")

    solved = pure_python_solve()
    print("[+] Solved via inverse arithmetic:", solved.decode("ascii", errors="replace"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
