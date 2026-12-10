# UM Year 1 7-Day PEKOM CTF Bootcamp Roadmap

From zero terminal experience to UM Cybersecurity Summit Qualifier readiness in 7 focused sessions:

| Day | Discipline | Target Cases | Tools & Skills |
| :--- | :--- | :--- | :--- |
| Day 1 | Environment + Web | `web-01` (`JWT alg:none`) | `python arsenal/pekom_ctf.py doctor`, Web X-Ray Lab, `skills/web-exploitation/SKILL.md` |
| Day 2 | Cryptography | `crypto-01` (`RSA e=3` + `CBC Flip`) | Browser `XOR & Bits` Toolbox, `arsenal/crypto/rsa_math_lab.py` |
| Day 3 | Reverse Engineering | `rev-01` (`XOR+ROL`), `rev-02` (`Z3`) | `objdump`, `arsenal/rev/z3_constraint_solver.py` |
| Day 4 | Binary Exploitation | `pwn-01` (`movaps` 16B alignment) | `arsenal/pwn/stack_frame_lab.py`, `pwntools`, `checksec` |
| Day 5 | Digital Forensics | `dfir-01` (PNG+PKZIP), `dfir-02` (DNS PCAP) | `python arsenal/pekom_ctf.py magic`, `arsenal/dfir/polyglot_carver.py` |
| Day 6 | OSINT & Recon | `osint-01` (Git reflog), `osint-02` (EXIF) | `git log -p`, `arsenal/osint/exif_metadata_audit.py` |
| Day 7 | Daily AI + First Writeup | Today's `Daily AI` + 1 writeup PR | `python arsenal/pekom_ctf.py writeup <case_id> <callsign>` -> `community/writeups` |
