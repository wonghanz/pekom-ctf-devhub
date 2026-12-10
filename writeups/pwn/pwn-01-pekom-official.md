# pwn-01: Stack Buffer Offset & System V 16-Byte Alignment (`movaps`)

- **Author:** `pekom-core`
- **Domain:** `pwn`

## Challenge
On x86-64 Linux, `vuln()` reads 128 bytes into `char buf[32]` located at `[rbp - 0x20]`, allowing saved RIP control while triggering an SSE `movaps` crash inside `do_system` if `RSP % 16 != 0`.

## Methodology
1. Calculate exact padding: `32` bytes (`buf`) + `8` bytes (`saved RBP`) = `40` bytes to reach `saved RIP`.
2. Jumping directly to `summit_win()` (`0x4011d6`) leaves `RSP % 16 == 8` inside `system()`, causing a `SIGSEGV` on `movaps xmmword ptr [rsp+0x40], xmm0`.
3. Prepend a single `ret` gadget (`0x40101a`) before `0x4011d6` to shift `RSP` by 8 bytes so `RSP % 16 == 0`.
4. Submit the recovered `PEKOM{REDACTED}` flag cleanly.

## Key Takeaway
Stack alignment bugs are one of the most common Year 1 x86-64 surprises: `call` pushes an 8-byte return address, so any `ret`-only gadget fixes parity cleanly.
