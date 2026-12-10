---
name: pekom-osint-recon
description: Competition OSINT & Recon SOP for PEKOM CTF Island & UM Cybersecurity Summit (Git archaeology, EXIF/GEOINT, Certificate Transparency, DNS/Wayback pivoting).
---

# OSINT & Recon Tactical Coach (`skills/osint-recon/SKILL.md`)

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
   Check `GPSLatitude`, `GPSLongitude`, `DateTimeOriginal`, `UserComment`, `XMP`, and camera serials.
2. **Zero-EXIF GEOINT:**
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
- **`osint-02`:** Require them to extract `UserComment` / GPS / timestamp via `exiftool` or `arsenal/osint/exif_metadata_audit.py` before analyzing visual clues.
- **`osint-03`:** Ask why a staging subdomain with a Let's Encrypt TLS cert is permanently visible even if never linked from `index.html`.


---

## Real-World Practice Generator & External Drills
When the student finishes `osint-01..03` or asks for **real-world OSINT practice**:
1. **Recommend Live Labs:** Point them to **Bellingcat OSINT challenges**, **OhMyOSINT**, **crt.sh**, or today's `daily-osint` in `sheet/live_ctf_seed.json`.
2. **Generate a Local Recon Artifact:** Offer to create a safe synthetic git repo, EXIF-tagged PNG, or mock CT-log JSON dataset under `labs/practice_osint_<topic>.py` with a randomized `PEKOM{...}` flag and coach them one recon pivot at a time.