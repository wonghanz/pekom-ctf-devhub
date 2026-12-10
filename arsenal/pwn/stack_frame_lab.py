#!/usr/bin/env python3
"""
PEKOM CTF DevHub — Pwn Lab 01: x86-64 Stack Frame & ABI Alignment Visualizer
============================================================================
Pure-Python educational calculator showing:
  - Exact byte layout of [buf[N]] + [saved RBP (8B)] + [saved RIP (8B)]
  - Why jumping directly to win() often causes a movaps SIGSEGV on Ubuntu 20.04+
    unless RSP is 16-byte aligned via a single `ret` gadget!
"""

import sys as _sys
try:  # keep output readable on Windows consoles (e.g. GBK/cp1252)
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass
import argparse


def print_stack_diagram(buf_size: int, align_ret: bool, ret_addr: int, win_addr: int) -> None:
    rip_offset = buf_size + 8
    # On function entry after CALL, RSP % 16 == 8.
    # Returning into win() directly adds +8 (RSP % 16 == 0? Wait: CALL pushed 8,
    # epilogue `leave; ret` popped saved RBP and saved RIP, so entering win() directly
    # leaves RSP % 16 == 0, whereas win()'s `push rbp` shifts it to 8 mod 16 -> misaligned
    # when win() calls system()!). Adding one extra `ret` gadget restores alignment.
    rsp_before_system_call = 0 if align_ret else 8

    print(f"=== x86-64 Stack Frame Audit (char buf[{buf_size}]) ===")
    print(f"  [0x00 .. 0x{buf_size - 1:02X}]  buf[{buf_size}]        ({buf_size} bytes)")
    print(f"  [0x{buf_size:02X} .. 0x{buf_size + 7:02X}]  saved RBP       (8 bytes)")
    print(f"  [0x{rip_offset:02X} .. 0x{rip_offset + 7:02X}]  saved RIP       -> 0x{ret_addr if align_ret else win_addr:016x}")
    if align_ret:
        print(f"  [0x{rip_offset + 8:02X} .. 0x{rip_offset + 15:02X}]  next RIP        -> 0x{win_addr:016x} (win)")
    print(f"\n[*] RSP % 16 before SSE movaps in system(): {rsp_before_system_call}")
    if rsp_before_system_call == 0:
        print("[+] ALIGNED: 16-byte ABI satisfied -> clean execution.")
    else:
        print("[!] MISALIGNED: movaps will trigger SIGSEGV! Enable --align-ret to insert a `ret` gadget.")


def main() -> int:
    parser = argparse.ArgumentParser(description="PEKOM CTF x86-64 Stack Frame Visualizer")
    parser.add_argument("--buf", type=int, default=32, help="Local buffer size in bytes")
    parser.add_argument("--align-ret", action="store_true", help="Include 8-byte `ret` alignment gadget")
    args = parser.parse_args()
    print_stack_diagram(args.buf, args.align_ret, ret_addr=0x40101A, win_addr=0x4011D6)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
