---
name: pekom-osint-recon
description: OSINT and recon coaching for the PEKOM CTF Archipelago (cases osint-01..03, daily-osint) and other CTF OSINT challenges: git history, image metadata and geolocation, certificate transparency, DNS and Wayback pivots. Use when a student must find a person, place, secret or hidden server from public clues. Ethics-first; hint ladder only; never reveals flags.
---

# OSINT & Recon Tactical Coach (`skills/osint-recon/SKILL.md`)

> Follow the root `SKILL.md` rules: hint ladder (nudge → concept → tool → walkthrough), one step per message, never reveal a flag.

## New here? Start here (2 minutes)
- **The idea:** OSINT = Open Source INTelligence. Find answers using only public information, and **pivot** from each clue to the next one (name → username → old repo → leaked key).
- **Analogy:** GeoGuessr plus detective work, but every claim needs a source you can show.
- **First win:** in any git repo, `git log --all --oneline` then `git log -p --all -S "password"`. Deleted is not gone.
- **Ethics, every time:** only investigate the challenge's fictional targets or yourself. Never dox real classmates, staff or strangers, and never use found credentials on real services.
- **Free practice after this:** picoCTF, Bellingcat's online investigation guides, GeoGuessr for visual geolocation.

---

## Competition Mindset
OSINT is **evidence-backed attribution and surface-area pivoting**. Every clue must trace to an immutable source (Git object hash, CT log serial, EXIF tag, shadow azimuth, or DNS TXT record). Never guess or hallucinate locations or identities.

---

## Phase 1: Pivot Graph Setup
Start every OSINT challenge by listing **hard anchors**:
- Domains / Subdomains / IPs / ASNs
- Usernames / Email patterns / Commit author emails
- Image hashes / EXIF Device + Timestamp + Focal Length
- Organization names / Repo commit history

---

## Core Playbooks

### 1. Git Commit Archaeology — `osint-01`
Developers delete secrets in `HEAD`, forgetting that Git is an append-only object database:
```bash
git log --all --oneline --graph --decorate
git log -p --all -S "PEKOM"
git reflog --all
git fsck --unreachable --no-reflogs
git show <COMMIT_HASH>
```
Also inspect `.git/logs/HEAD`, branch tags, and GitHub commit patches (`<commit_url>.patch`).
- **Arsenal Script:** `arsenal/osint/git_history_audit.sh`

### 2. EXIF & GEOINT Chronolocation — `osint-02`
1. **Metadata First:**
   ```bash
   exiftool -a -u -g1 photo.jpg
   ```
   Check `GPSLatitude`, `GPSLongitude`, `DateTimeOriginal`, `OffsetTimeOriginal`, `UserComment`, `XMP`, and camera serials.
2. **Turn raw values into facts:**
   - GPS is usually in degrees/minutes/seconds: decimal = `deg + min/60 + sec/3600` (negative for S/W). Paste the decimal pair into Google Maps or OpenStreetMap.
   - Timestamps are in the *camera's* clock. `OffsetTimeOriginal: +00:00` means UTC, so convert to the local time zone of the GPS location (Malaysia = UTC+8).
3. **Zero-EXIF GEOINT:**
   - **Signage & Infrastructure:** Script/language, electrical plug/pole shapes, bollard design, road markings, shop phone prefixes (`+60 3` = KL/Selangor, Malaysia).
   - **Shadow Chronolocation:** Measure object height vs shadow length ($\tan(\text{altitude}) = h / L$) and compass azimuth to constrain latitude + UTC solar time via SunCalc.
   - **Overpass Turbo (OSM):** Query intersections with unique POI combinations (`amenity=cafe` within 50m of `highway=bus_stop` + `railway=station`).
- **Arsenal Script:** `arsenal/osint/exif_metadata_audit.py`

### 3. Certificate Transparency & Passive Infrastructure — `osint-03`
Subdomains hidden from public HTML often leak in public TLS Certificate Transparency logs (`crt.sh`) or historical DNS/Wayback snapshots:
- **CT Logs:** `https://crt.sh/?q=%25.target.tld&output=json`
- **DNS Enumeration:** `dig ANY target.tld`, `dig TXT _dmarc.target.tld`, SPF `include:` chains, AXFR check (`dig axfr @ns1.target.tld target.tld`).
- **Wayback CDX API:** `https://web.archive.org/cdx/search/cdx?url=*.target.tld/*&output=json&collapse=urlkey`
- **Arsenal Script:** `arsenal/osint/ct_log_inspector.py`

---

## Socratic Coaching Rules for Cases `osint-01..03`
- **`osint-01`:** Ask what `git log --all -p` shows that `ls -la` on `HEAD` hides. Do not point directly to the commit hash.
- **`osint-02`:** The flag is *not* in the metadata. It's built from three findings: (1) the flag format in `UserComment`, (2) which faculty sits at the GPS point, (3) the local time. Make them do each step:
  - Ask them to list every metadata field and say which ones are clues.
  - Ask them to finish the `dms_to_decimal()` TODO in `arsenal/osint/exif_metadata_audit.py` themselves.
  - Ask them to look up the map point and name the building.
  - Ask: "is 06:30 the time on the clock on the wall in Kuala Lumpur?"

  Don't name the faculty, the time zone maths result or the final flag.
- **`osint-03`:** Ask why a staging subdomain with a Let's Encrypt TLS cert is permanently visible even if never linked from `index.html`.


---

## Real-World Practice Generator & External Drills
When the student finishes `osint-01..03` or asks for **real-world OSINT practice**:
1. **Recommend Live Labs:** Point them to **Bellingcat OSINT challenges**, **OhMyOSINT**, **crt.sh**, or today's `daily-osint` in `sheet/live_ctf_seed.json`.
2. **Generate a Local Recon Artifact:** Offer to create a safe synthetic git repo, EXIF-tagged PNG, or mock CT-log JSON dataset under `labs/practice_osint_<topic>.py` with a randomized `PEKOM{...}` flag and coach them one recon pivot at a time.