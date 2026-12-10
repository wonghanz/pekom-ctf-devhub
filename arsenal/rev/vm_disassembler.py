#!/usr/bin/env python3
"""
PEKOM CTF DevHub — Rev Lab 03: Custom Stack-VM Bytecode Disassembler
====================================================================
Reads a compact bytecode stream (from labs/dist/rev_bytecode_vm.bin or stdin),
decodes custom opcodes into human-readable mnemonics, and reconstructs the
expected input bytes.
"""

import sys as _sys
try:  # keep output readable on Windows consoles (e.g. GBK/cp1252)
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass
import argparse
import os
import struct
from typing import List, Tuple

OPCODES = {
    0x01: ("PUSH_IMM", 1),
    0x02: ("XOR_IMM", 1),
    0x03: ("ROL_IMM", 1),
    0x04: ("CMP_EXPECT", 1),
    0xFF: ("HALT", 0),
}


def disassemble(bytecode: bytes) -> List[Tuple[int, str, int]]:
    pc = 0
    listing: List[Tuple[int, str, int]] = []
    while pc < len(bytecode):
        op = bytecode[pc]
        if op not in OPCODES:
            listing.append((pc, f"DB 0x{op:02X}", 0))
            pc += 1
            continue
        name, arity = OPCODES[op]
        arg = bytecode[pc + 1] if (arity == 1 and pc + 1 < len(bytecode)) else 0
        listing.append((pc, name, arg))
        pc += 1 + arity
        if op == 0xFF:
            break
    return listing


def main() -> int:
    parser = argparse.ArgumentParser(description="PEKOM CTF Custom VM Disassembler")
    parser.add_argument("binfile", nargs="?", help="Path to bytecode .bin file")
    args = parser.parse_args()

    if args.binfile and os.path.exists(args.binfile):
        with open(args.binfile, "rb") as f:
            code = f.read()
    else:
        # Built-in 2-character sample bytecode
        code = bytes([0x01, 0x41, 0x02, 0x10, 0x04, 0x51, 0xFF])

    print("[*] Disassembly Listing:")
    for pc, name, arg in disassemble(code):
        if name == "HALT":
            print(f"  0x{pc:04X}: {name}")
        else:
            print(f"  0x{pc:04X}: {name:<12} 0x{arg:02X} ({arg})")
    # TODO (Year 1 Exercise): Invert XOR_IMM + ROL_IMM per CMP_EXPECT to solve rev_bytecode_vm.bin!
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
