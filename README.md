# PEKOM CTF Archipelago (Universiti Malaya)

Learn cybersecurity by capturing flags across 7 islands. One island per hacking skill, plus an AI coach that gives hints, never answers.

Built for UM Year 1–4 students preparing for the **UM Cybersecurity Summit** and CTFtime competitions. No experience needed.

**▶ Play now:** https://wonghanz.github.io/pekom-ctf-devhub/

---

## Start in 3 steps

| You have… | Do this |
| :--- | :--- |
| **5 minutes, just a browser** | Open the link above → *Solve the 2AM case* (finds your hacker class) → sail to your island → solve its Recruit case with the X-Ray Lab. Try the **Daily Byte** puzzle too. |
| **30 minutes and a laptop** | Clone the repo and run the starter kit below. Then open the folder in your AI assistant and say *"I'm on web-01, help me"*. |
| **A solved flag** | Verify it, write a spoiler-free writeup, and get listed in the [Hall of Fame](writeups/HALL_OF_FAME.md). |

```bash
git clone https://github.com/wonghanz/pekom-ctf-devhub.git
cd pekom-ctf-devhub
python arsenal/pekom_ctf.py doctor      # checks your tools and tells you how to install missing ones
python labs/generate_labs.py            # builds the practice files in labs/dist/
```

> **On Windows?** The browser labs work everywhere. For terminal tools (`strings`, `gdb`, `tshark`…), install WSL once with `wsl --install` in PowerShell, then restart. Use `python` instead of `python3` if needed.

---

## The islands

| Island | Skill | Recruit case (start here) |
| :--- | :--- | :--- |
| Summit Harbour | Home base: progress, Summit countdown, squads | none |
| Neon Web City | Web exploitation | `web-01` JWT alg:none Admin Bypass |
| Cipher Crystal Dunes | Cryptography | `crypto-01` Small RSA Root & CBC Byte Flip |
| Reverse Gearworks | Reverse engineering | `rev-01` x86-64 Bitwise Key Check |
| Pwn Overflow Volcano | Binary exploitation | `pwn-01` Stack Overflow & 16-Byte Alignment |
| Forensics Evidence Jungle | Digital forensics | `dfir-01` Carve a ZIP Hidden Inside a PNG |
| OSINT Recon Glacier | Open-source intelligence | `osint-01` Find Secrets in Old Git Commits |

Each island has 3 core cases (Recruit 100 XP → Operator 250 XP → Apex 450 XP) and a new **Daily AI** case every day.

---

## The AI coach (`SKILL.md`)

The coach is a set of instructions for your AI assistant. It explains ideas in plain English, gives hints one step at a time (nudge → concept → tool → walkthrough), and **never hands you the flag**.

| Your tool | Setup |
| :--- | :--- |
| **Claude Code** | Open the repo folder. `CLAUDE.md` loads the coach automatically. |
| **Codex, Cursor, Antigravity, Copilot** | Open the repo folder. They read `AGENTS.md`, which points to the coach. |
| **ChatGPT, Gemini, Claude.ai (web)** | Upload [`SKILL.md`](SKILL.md) plus the guide for your island (below) and say *"Coach me on web-01 using these rules."* |

Domain guides, one per island:
[web](skills/web-exploitation/SKILL.md) ·
[crypto](skills/cryptography/SKILL.md) ·
[rev](skills/reverse-engineering/SKILL.md) ·
[pwn](skills/pwn-binary-exploit/SKILL.md) ·
[forensics](skills/dfir-forensics/SKILL.md) ·
[OSINT](skills/osint-recon/SKILL.md)

Only practise on PEKOM labs, in-scope CTF targets, or machines you own. In a live competition, check whether the event allows AI help.

---

## Starter kit (`arsenal/`)

`arsenal/pekom_ctf.py` is a Swiss-army CLI (Python standard library only):

```bash
python arsenal/pekom_ctf.py decode "UEVLT017aGVsbG99"          # tries Base64, hex, ROT13, XOR
python arsenal/pekom_ctf.py magic labs/dist/dfir_polyglot.png  # finds files hidden inside files
python arsenal/pekom_ctf.py verify dfir-01 "PEKOM{your_flag}"  # checks a flag offline via SHA-256
python arsenal/pekom_ctf.py writeup dfir-01 your-callsign      # creates a spoiler-free writeup file
```

Each `arsenal/<domain>/` folder has small, readable lab scripts. Several have a `TODO (Year 1 Exercise)` gap for you to fill in.

---

## Contribute on GitHub

| Branch | What it's for | How to join |
| :--- | :--- | :--- |
| `main` | The app, coach, starter kit and daily pipeline | Clone, play, open issues |
| `track/beginner-bootcamp` | A 7-day plan from zero to Summit-ready | `git checkout track/beginner-bootcamp` and read `BOOTCAMP_ROADMAP.md` |
| `community/writeups` | Spoiler-free writeups and the Hall of Fame | `writeup` command → redact the flag as `PEKOM{REDACTED}` → open a PR |
| `community/tool-drops` | Student-made helper scripts and cheat sheets | Add your script under `arsenal/<domain>/` → open a PR |

Every writeup PR is checked by GitHub Actions: it needs the `## Challenge`, `## Methodology` and `## Key Takeaway` sections, and it fails if a real flag is left unredacted.

Have an idea for a challenge or tool? [Open an issue](https://github.com/wonghanz/pekom-ctf-devhub/issues/new?template=propose-challenge.md).

---

## For organisers

- **Live Google Sheet:** https://docs.google.com/spreadsheets/d/1nyeGzarGdHRWovM9oIFlmAHolF4cVg1GUWrecjxwUVY/edit
- **Google Sites draft:** https://sites.google.com/d/1t0L3D7EWybGjrUdAbCBjdQuEdOmPKkHE/edit
- **Apps Script:** https://script.google.com/d/1-PkbNF2bwe9tNzTqzzg1BuBQZpAo3o1uMJXpTXmyZ96N7MSG5Vua0FHw/edit
- `sheet/pekom_ctf_pipeline.py` builds the workbook (cases, 48 tools, squads, upcoming CTFs). It stores only SHA-256 flag hashes.
- `.github/workflows/daily-ctf-refresh.yml` generates the 6 Daily AI cases every morning (08:00 MYT). Add a `GEMINI_API_KEY` repository secret for AI-written questions; without it, built-in templates are used.
- Embedding in Google Sites: see [GOOGLE_SITES_AND_DEPLOY_GUIDE.md](GOOGLE_SITES_AND_DEPLOY_GUIDE.md).
- URL switches: `?reset=1` clears local progress, `?notour=1` skips the intro, `?hour=22` previews night mode.
