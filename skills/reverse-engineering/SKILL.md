---
name: pekom-reverse-engineering
description: Competition Reverse Engineering SOP for PEKOM CTF Island & UM Cybersecurity Summit (ELF triage, Ghidra, anti-debug bypass, Z3/angr, VM reversing).
---

# Reverse Engineering Tactical Coach (`skills/reverse-engineering/SKILL.md`)

## Competition Mindset
Never read 5,000 lines of assembly top-to-bottom. Locate `main` or the verification sink (`"Correct!"` / `"Access Denied"` cross-references), reconstruct the **mathematical invariant** inside the check loop, and invert it or hand it to Z3.

---

## Phase 1: 60-Second Static & Dynamic Triage
Always run `arsenal/rev/elf_inspector.sh` (or these commands) first:
```bash
file target
checksec --file=target
strings -n 6 target | grep -iE "flag|correct|wrong|pass|pekom|key"
nm -C target 2>/dev/null || readelf -Ws target
objdump -d -M intel target | grep -A 35 "<check"
ltrace ./target testinput 2>&1 | head -n 40
strace ./target testinput 2>&1 | head -n 40
```

---

## Core Techniques

### 1. Register & Bitwise Loop Inversion — `rev-01`
When reversing x86-64 validation loops in `objdump -M intel` or Ghidra:
- Watch **System V AMD64 ABI** arguments: `RDI` (arg1), `RSI` (arg2), `RDX` (arg3), `RCX` (arg4), return value in `RAX`.
- Common reversible byte transforms:
  - `xor al, K` -> inverse is `xor al, K`
  - `add al, K` -> inverse is `sub al, K` (mod 256)
  - `rol al, r` -> inverse is `ror al, r` (`((b >> r) | (b << (8 - r))) & 0xff`)
- Always verify **order of operations**! Forward: `(b ^ 0x5a)` then `rol 1`. Inverse: `ror 1` FIRST, then `^ 0x5a`.

### 2. Constraint Solving with Z3 & angr — `rev-02`
When a binary checks 16–32 equations across `input[0..N]` (linear systems, modular sums, bitmasks):
1. Do NOT guess by hand. Copy the decompiled equations verbatim into `z3.BitVec(f'k_{i}', 8)` (not `Int`, so bitshifts and overflow match C `uint8_t`!).
2. Add ASCII printable bounds (`0x20 <= b <= 0x7e`).
3. Check `s.check() == sat` and print `bytes([m[v].as_long() for v in flag_vars])`.
- **Arsenal Script:** `arsenal/rev/z3_constraint_solver.py`

### 3. Anti-Debugging & Patching
- **`ptrace(PTRACE_TRACEME, 0, 1, 0) == -1`:** Either `LD_PRELOAD` a stub returning `0`, or in GDB set `catch syscall ptrace` and `set $rax = 0`, or patch the `jns`/`jz` in Ghidra/Binary Ninja.
- **Self-Modifying / Packed Binaries (`UPX`):** Check `strings` for `UPX!`; run `upx -d target`. If custom XOR unpacker, break on `mprotect` or the decoded jump target in `gdb` and `dump memory`.

### 4. Custom Stack/Register VM Bytecode — `rev-03`
1. Find the **fetch-decode-execute dispatcher** (`while (1) { op = bytecode[pc++]; switch(op) { ... } }`).
3. Dump the disassembled mnemonic stream before trying to solve the input check.
- **Arsenal Script:** `arsenal/rev/vm_disassembler.py`

---

## Socratic Coaching Rules for Cases `rev-01..03`
- **`rev-01`:** Have the student trace a single input byte `'A' (0x41)` through `xor 0x5a` and `rol 1` by hand first, then ask why reversing requires `ror 1` BEFORE `xor 0x5a`.
- **`rev-02`:** Ask why `z3.BitVec(..., 8)` is required instead of `z3.Int` when bitwise `&`, `^`, or `uint8_t` wraparound exists.
- **`rev-03`:** Require them to inspect the opcode map table in `arsenal/rev/vm_disassembler.py` before analyzing the flag check logic.


---

## Real-World Practice Generator & External Drills
When the student finishes `rev-01..03` or asks for **real-world reversing practice**:
1. **Recommend Live Labs:** Point them to **Crackmes.one**, **Beginners.re**, or **picoCTF** Reverse Engineering, or today's `daily-rev` in `sheet/live_ctf_seed.json`.
2. **Generate a Local Reversing Drill:** Offer to build a compiled/obfuscated Python or C check under `labs/practice_rev_<topic>.py` (or `.c` compiled binary if `gcc` is available) with a randomized `PEKOM{...}` flag and coach them through `objdump`, Ghidra, or Z3 without giving away the key.