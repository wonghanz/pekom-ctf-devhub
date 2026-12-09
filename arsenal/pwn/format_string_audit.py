#!/usr/bin/env python3
"""
PEKOM CTF DevHub — Pwn Lab 02: Format String Vulnerability & Memory Audit
=========================================================================
Demonstrates why `printf(user_input)` is dangerous compared to
`printf("%s", user_input)`, and how stack parameter indices map in x86-64
System V ABI (registers RDI, RSI, RDX, RCX, R8, R9 = args 1..5, then stack arg 6+).
"""


def simulate_format_leak(stack_slots: list, fmt: str) -> str:
    tokens = fmt.split(".")
    out = []
    idx = 0
    for tok in tokens:
        if tok == "%p":
            val = stack_slots[idx] if idx < len(stack_slots) else 0
            out.append(f"0x{val:x}")
            idx += 1
        elif tok.startswith("%") and tok.endswith("$p"):
            pos = int(tok[1:-2]) - 1
            val = stack_slots[pos] if 0 <= pos < len(stack_slots) else 0
            out.append(f"0x{val:x}")
        else:
            out.append(tok)
    return ".".join(out)


def main() -> int:
    # Simulated x86-64 register/stack slots: [RSI, RDX, RCX, R8, R9, RSP+0, RSP+8...]
    mock_slots = [
        0x7FFFFFFFE100,
        0x0,
        0x7FFFF7E1A000,
        0x1,
        0x0,
        0x4141414141414141,  # 6th argument = start of user buffer on stack!
        0x70252E70252E7025,
    ]
    probe = "AAAAAAAA.%p.%p.%p.%p.%p.%p"
    print("[*] Simulated printf(user_buf) output:")
    print("   ", simulate_format_leak(mock_slots, probe))
    print("[+] Notice slot #6 (6th param) reflects 0x4141414141414141 -> `%6$p`!")
    print("[*] Fix: Always use `printf(\"%s\", user_buf)` or `puts(user_buf)`.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
