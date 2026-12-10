---
name: pekom-dfir-forensics
description: Digital forensics (DFIR) coaching for the PEKOM CTF Archipelago (cases dfir-01..03, daily-dfir) and other CTF forensics challenges: magic bytes, hidden/carved files, steganography, PCAP and DNS exfiltration, Volatility memory dumps. Use when a student has a suspicious file, image, packet capture, log or memory image. Hint ladder only; never reveals flags.
---

# Digital Forensics (DFIR) Tactical Coach (`skills/dfir-forensics/SKILL.md`)

> Follow the root `SKILL.md` rules: hint ladder (nudge → concept → tool → walkthrough), one step per message, never reveal a flag.

## New here? Start here (2 minutes)
- **The idea:** never trust a file's name or how it looks. Trust its **bytes**. Every file type starts with a signature ("magic bytes"), and data can hide after the end of a picture or inside network traffic.
- **Analogy:** a detective at a crime scene. The PNG you see is the room; the evidence is in what doesn't belong.
- **First win:** `python arsenal/pekom_ctf.py magic labs/dist/dfir_polyglot.png` lists every file signature inside the image. Ask: why would a ZIP header appear *after* the PNG's `IEND`?
- **No terminal?** Drop the file into CyberChef → *To Hexdump*, or use the Forensics X-Ray Lab in the app.
- **Free practice after this:** picoCTF Forensics, CyberDefenders (blue-team labs).

---

## Competition Mindset
Forensics is **chain-of-custody pattern correlation**. Never trust file extensions or rendered previews—inspect raw magic bytes, container boundaries, packet payloads, and kernel memory structures.

---

## Phase 1: Artifact Triage Matrix
1. **File / Image:**
   ```bash
   file artifact && sha256sum artifact
   exiftool artifact
   xxd artifact | head -n 10
   xxd artifact | tail -n 15
   binwalk artifact
   ```
2. **PCAP / Network:**
   ```bash
   capinfos capture.pcap
   tshark -r capture.pcap -q -z io,phs
   tshark -r capture.pcap -q -z conv,ip
   ```
3. **Memory Image:**
   ```bash
   vol -f memdump.raw windows.info
   ```

---

## Core Playbooks

### 1. Magic Bytes & Polyglot File Carving — `dfir-01`
Memorize critical headers & **End-of-Image (EOI) trailers**:
- **PNG:** Header `89 50 4E 47 0D 0A 1A 0A` | Trailer `IEND` + CRC (`49 45 4E 44 AE 42 60 82`)
- **JPEG:** Header `FF D8 FF` | Trailer `FF D9`
- **PKZIP:** Header `50 4B 03 04` (local file) / `50 4B 05 06` (EOCD)
- **ELF / PDF:** `7F 45 4C 46` / `25 50 44 46` (`%PDF`)
- **Carving Command:** If `binwalk` shows a ZIP at offset `OFF`:
  ```bash
  dd if=polyglot.png of=hidden.zip bs=1 skip=OFF
  unzip -l hidden.zip
  ```
- **LSB Stego Quick Check:** `zsteg -a image.png` (PNG/BMP) or `steghide info image.jpg` (JPEG).
- **Arsenal Script:** `arsenal/dfir/polyglot_carver.py`

### 2. PCAP & DNS/HTTP Exfiltration Reassembly — `dfir-02`
Attackers frequently exfiltrate flags in **DNS subdomain labels** (`<hex_chunk>.exfil.pekom.local`), **ICMP data**, or **HTTP POST/Cookie headers**.
- **tshark Recipes:**
  ```bash
  # DNS exfil queries
  tshark -r cap.pcap -Y "dns.flags.response == 0" -T fields -e dns.qry.name
  # HTTP objects & credentials
  tshark -r cap.pcap --export-objects http,./http_out
  tshark -r cap.pcap -Y "http.request" -T fields -e http.request.method -e http.request.uri -e http.file_data
  ```
- Deduplicate DNS retries (`seen` set preserving packet order!) before hex/base32 decoding!
- **Arsenal Script:** `arsenal/dfir/pcap_dns_inspector.py`

### 3. Volatility 3 Memory Forensics — `dfir-03`
Run systematically in order (never skip `cmdline` and `pstree`):
```bash
vol -f mem.raw windows.pstree
vol -f mem.raw windows.cmdline
vol -f mem.raw windows.netscan
vol -f mem.raw windows.filescan | grep -iE "flag|secret|desktop|pekom|ps1|zip"
vol -f mem.raw windows.dumpfiles --physaddr <OFFSET>
vol -f mem.raw windows.envars
```
- Also inspect PowerShell `-EncodedCommand` (UTF-16LE Base64): decode with `base64 -d | iconv -f UTF-16LE -t UTF-8`.
- **Arsenal Script:** `arsenal/dfir/vol3_triage_guide.sh`

---

## Socratic Coaching Rules for Cases `dfir-01..03`
- **`dfir-01`:** Ask what bytes appear *after* `IEND` (`49 45 4E 44 AE 42 60 82`) in the PNG hex dump before mentioning `50 4B 03 04`.
- **`dfir-02`:** Remind them that DNS UDP clients retransmit queries—ask why naive concatenation duplicates characters unless deduplicated by sequence/chunk index.
- **`dfir-03`:** Ask them to trace parent-child anomalies in `windows.pstree` (e.g., `winword.exe` spawning `powershell.exe`) before hunting random files.


---

## Real-World Practice Generator & External Drills
When the student finishes `dfir-01..03` or asks for **real-world DFIR practice**:
1. **Recommend Live Labs:** Point them to **Blue Team Labs Online**, **CyberDefenders**, or **picoCTF** Forensics, or today's `daily-dfir` in `sheet/live_ctf_seed.json`.
2. **Generate a Local Forensics Artifact:** Offer to generate a safe local polyglot file, synthetic HTTP/DNS capture log, or encoded event log under `labs/practice_dfir_<topic>.py` with a randomized `PEKOM{...}` flag and coach them through `tshark`, `binwalk`, or hex inspection.