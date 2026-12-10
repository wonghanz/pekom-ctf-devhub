# PEKOM CTF Archipelago & DevHub (Universiti Malaya)

An open-world **3D 6-Domain CTF Training Archipelago** + **1+6 Modular `SKILL.md` Socratic AI Coach** + **Live Google Sheets / Google Sites Ecosystem** built to prepare Universiti Malaya Year 1–4 students for the **UM Cybersecurity Summit** and CTFtime competitions.

---

## Live Links
- **3D Archipelago Web App (GitHub Pages):** https://wonghanz.github.io/pekom-ctf-devhub/
- **Live Google Sheet (`PEKOM CTF Island & DevHub Live`):** https://docs.google.com/spreadsheets/d/1nyeGzarGdHRWovM9oIFlmAHolF4cVg1GUWrecjxwUVY/edit
- **Google Sites Draft:** https://sites.google.com/d/1t0L3D7EWybGjrUdAbCBjdQuEdOmPKkHE/edit
- **Apps Script Auto-Pilot:** https://script.google.com/d/1-PkbNF2bwe9tNzTqzzg1BuBQZpAo3o1uMJXpTXmyZ96N7MSG5Vua0FHw/edit

---

## Architecture: Why This Isn't a Boring Textbook

1. **7-Island 3D WebGL Ocean + Custom GLSL Shader (`index.html`)**
   - **PEKOM Summit Citadel (`summit_hq`):** Live 6-Axis Skill Mastery Radar, UM Summit Countdown, CTFtime Upcoming Qualifiers, and Squad Hot-Air Balloon Launchpad.
   - **6 Domain Islands:** `Web`, `Crypto`, `Rev`, `Pwn`, `DFIR`, and `OSINT`.
   - **6 Bespoke Interactive X-Ray Workbenches:** Edit JWT headers live, flip AES-CBC XOR bytes, step through x86-64 bitwise checks, overflow a 64-bit stack frame (`movaps` 16-byte ABI alignment!), carve a PNG+PKZIP polyglot, and audit Git commit history.
   - **Beginner 60s First Flag Flow:** One click from the top HUD takes any Year 1 newcomer straight to `web-01` with step-by-step live guidance and a 3D shockwave celebration when captured.

2. **1+6 Modular `SKILL.md` Socratic AI Coach**
   Drop this repository into Antigravity, Cursor, Claude Code, or Codex:
   - Root Router: [`SKILL.md`](SKILL.md) — Enforces the **Anti-Spoiler Socratic SOP** (never gives away `PEKOM{...}` flags; guides one tool command at a time).
   - 6 Domain Coaches under `skills/`:
     - [`skills/web-exploitation/SKILL.md`](skills/web-exploitation/SKILL.md)
     - [`skills/cryptography/SKILL.md`](skills/cryptography/SKILL.md)
     - [`skills/reverse-engineering/SKILL.md`](skills/reverse-engineering/SKILL.md)
     - [`skills/pwn-binary-exploit/SKILL.md`](skills/pwn-binary-exploit/SKILL.md)
     - [`skills/dfir-forensics/SKILL.md`](skills/dfir-forensics/SKILL.md)
     - [`skills/osint-recon/SKILL.md`](skills/osint-recon/SKILL.md)

3. **Hands-On Educational Starter Kits (`arsenal/`) & Local Practice Artifacts (`labs/`)**
   ```bash
   git clone https://github.com/wonghanz/pekom-ctf-devhub.git
   cd pekom-ctf-devhub
   python labs/generate_labs.py
   python arsenal/pekom_ctf.py doctor
   ```
   Unified Swiss-Army CLI (`arsenal/pekom_ctf.py`) + per-domain starter kits:
   ```bash
   python arsenal/pekom_ctf.py decode "<base64_or_hex>"
   python arsenal/pekom_ctf.py magic labs/dist/dfir_polyglot.png
   python arsenal/pekom_ctf.py verify dfir-01 "PEKOM{df1r_p0lygl0t_c4rv3d}"
   python arsenal/pekom_ctf.py writeup web-01 my-callsign
   ```

## GitHub Ecosystem & Engagement Branches

| Branch | Purpose | How Students Participate |
| :--- | :--- | :--- |
| `main` | Core 3D Web App, `1+6 SKILL.md`, `48` curated open-source tools & daily workflow | Default clone + GitHub Pages (`?reset=1` resets local state) |
| `track/beginner-bootcamp` | 7-day Year 1 onboarding sprint to Summit readiness | Switch branch for guided daily Y1 checkpoints |
| `community/writeups` | Spoiler-free student CTF writeups & Hall of Fame PRs | Run `pekom_ctf.py writeup`, open PR (checked by GitHub Actions) |
| `community/tool-drops` | Student & senior curated CTF tool scripts and cheatsheets | Drop helper scripts or curated GitHub tools via PR |

4. **Zero-Touch Live Google Sheet & Apps Script (`sheet/`)**
   - `sheet/pekom_ctf_pipeline.py` builds the 5-tab workbook (`Summit_Overview`, `CTF_Cases` [24 rows incl. 6 Daily AI], `CTF_Tools_Arsenal` [48 open-source tools], `Squad_Balloons`, `Upcoming_CTFs`) with SHA-256 flag hashes only.
   - `.github/workflows/daily-ctf-refresh.yml` and `sheet/pekom_ctf_apps_script.gs` refresh `Daily AI` questions & CTFtime events daily.

---

## Quick Google Sites Embed
See [GOOGLE_SITES_AND_DEPLOY_GUIDE.md](GOOGLE_SITES_AND_DEPLOY_GUIDE.md) for 30-second Google Sites setup (`By URL` via GitHub Pages or full-file `Embed Code`).
