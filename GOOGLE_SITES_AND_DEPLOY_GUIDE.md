# PEKOM CTF Archipelago — Google Sites, Google Sheet & Apps Script Guide

All cloud resources are already linked to your account (`wonghanz2007@gmail.com`):

| Resource | Direct Link |
| :--- | :--- |
| **GitHub Repository** | https://github.com/wonghanz/pekom-ctf-devhub |
| **Live Web App (GitHub Pages)** | https://wonghanz.github.io/pekom-ctf-devhub/ |
| **Live Google Sheet (5 Tabs)** | https://docs.google.com/spreadsheets/d/1nyeGzarGdHRWovM9oIFlmAHolF4cVg1GUWrecjxwUVY/edit |
| **Google Sites Editor** | https://sites.google.com/d/1t0L3D7EWybGjrUdAbCBjdQuEdOmPKkHE/edit |
| **Google Apps Script Editor** | https://script.google.com/d/1-PkbNF2bwe9tNzTqzzg1BuBQZpAo3o1uMJXpTXmyZ96N7MSG5Vua0FHw/edit |

---

## 1. Embed into Google Sites (2 Ways, < 60 Seconds)

### Option A — Embed by URL (Recommended, Auto-Updates with `git push`)
1. Open your Google Site: https://sites.google.com/d/1t0L3D7EWybGjrUdAbCBjdQuEdOmPKkHE/edit
2. Click **Insert** -> **Embed** -> **By URL**.
3. Paste: `https://wonghanz.github.io/pekom-ctf-devhub/`
4. Choose **Whole page**, click **Insert**, drag the embed frame to full page width and ~`780px` height, then click **Publish**.

### Option B — Embed Full HTML Code (Self-Contained)
1. Open `index.html` (or `c:\Users\Hanz\Downloads\news\pekom-ctf-island.html`) and copy the entire file (`Ctrl+A`, `Ctrl+C`).
2. In Google Sites, click **Insert** -> **Embed** -> **Embed Code** and paste.
3. Click **Next** -> **Insert**, resize to full width, and **Publish**.

---

## 2. Optional: Enable Remote Balloon Signups & Flag Scoreboard in Apps Script

The 3D Island already reads all 5 tabs (`Summit_Overview`, `CTF_Cases`, `CTF_Tools_Arsenal`, `Squad_Balloons`, `Upcoming_CTFs`) live via Google's public `gviz/tq` JSONP endpoint.

To also enable **Daily AI Question Scraping (Gemini + CISA/THN/GitHub)**, **Squad Balloon signups**, and **Remote Scoreboard**:
1. Open your Apps Script project: https://script.google.com/d/1-PkbNF2bwe9tNzTqzzg1BuBQZpAo3o1uMJXpTXmyZ96N7MSG5Vua0FHw/edit
2. Replace `Code.gs` with the full contents of `sheet/pekom_ctf_apps_script.gs` and press `Ctrl+S`.
3. *(Optional Gemini AI Mode)* Open **Project Settings** -> **Script Properties** and add:
   - `GEMINI_API_KEY`: your Google AI Studio API key (`https://aistudio.google.com/apikey`).
   - `GEMINI_MODEL` *(optional)*: defaults to `gemini-2.5-flash`.
   *(If `GEMINI_API_KEY` is omitted, a deterministic UTC+8 daily fallback still rotates all 6 `daily-*` questions daily.)*
4. Run `setupAutoPilot` once to register the **daily 8:00 AM question scraper/generator trigger** + **6-hour CTFtime feed sync trigger**.
5. Click **Deploy** -> **New deployment** -> **Web app** (**Execute as:** `Me`, **Who has access:** `Anyone`).
6. Copy the `/exec` Web App URL into `CONFIG.GOOGLE_SHEET_WEBAPP_URL` inside `index.html` and push to GitHub.

---

## 3. Refreshing the Google Sheet Locally Anytime
```bash
cd pekom-ctf-devhub
python labs/generate_labs.py
python sheet/pekom_ctf_pipeline.py
gdrive mutate update 1nyeGzarGdHRWovM9oIFlmAHolF4cVg1GUWrecjxwUVY sheet/pekom_ctf_sheet.xlsx --json
```
