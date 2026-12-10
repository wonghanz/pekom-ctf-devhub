# Submit Your PEKOM CTF Writeup

1. Verify your flag cleanly (`python arsenal/pekom_ctf.py verify <case_id> "PEKOM{...}"`).
2. Scaffold your markdown writeup:
   ```bash
   python arsenal/pekom_ctf.py writeup web-01 my-callsign
   ```
3. Fill in `## Challenge`, `## Methodology`, and `## Key Takeaway`.
4. **Never commit plaintext `PEKOM{...}` flags** — always redact them as `PEKOM{REDACTED}`. Our `.github/workflows/validate-writeup-pr.yml` action checks every PR automatically.
5. Push your branch and open a PR targeting `community/writeups` or `main`.
