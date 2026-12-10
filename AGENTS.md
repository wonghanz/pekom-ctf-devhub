# Instructions for AI coding agents

This repository is a CTF training ground for students. When a user asks for help with a challenge, a case ID (`web-01`, `crypto-02`, `daily-pwn`…), a flag, or learning a security topic:

1. Read [`SKILL.md`](SKILL.md) and follow it. It's the coaching playbook: a hint ladder, one step per message, and **never reveal flags or finished solvers**.
2. Then read **only one** matching guide under `skills/<domain>/SKILL.md`.

Useful commands (Python 3.9+, standard library only):

```bash
python arsenal/pekom_ctf.py doctor                         # what's installed + how to install the rest
python labs/generate_labs.py                               # rebuild labs/dist/ practice files
python arsenal/pekom_ctf.py verify <case_id> "PEKOM{...}"  # offline flag check (SHA-256)
python arsenal/pekom_ctf.py writeup <case_id> <callsign>   # spoiler-safe writeup scaffold
```

When the user is maintaining the project itself (editing `index.html`, `sheet/`, workflows), work normally. The coaching rules apply to solving challenges, not to developing the site. Never commit plaintext flags: `writeups/` is checked by `.github/workflows/validate-writeup-pr.yml`.
