/**
 * PEKOM CTF Archipelago & DevHub — Apps Script Auto-Pilot, Daily Gemini Scraper & Scoreboard
 * =========================================================================================
 * Target Spreadsheet ID: 1nyeGzarGdHRWovM9oIFlmAHolF4cVg1GUWrecjxwUVY
 *
 * Optional Script Properties (Project Settings -> Script Properties):
 *   - GEMINI_API_KEY : Google AI Studio API key (if missing, UTC+8 daily deterministic generator runs)
 *   - GEMINI_MODEL   : Default "gemini-2.5-flash" (also supports "gemini-3.8-flash", etc.)
 *   - GITHUB_TOKEN   : Optional GitHub token for higher search rate limits
 *
 * Setup:
 *   1. Open Extensions -> Apps Script in your Google Sheet.
 *   2. Paste this file, save, and run `setupAutoPilot()` once.
 *   3. Deploy -> New deployment -> Web app (Execute as: Me, Access: Anyone).
 */

var TARGET_SPREADSHEET_ID = '1nyeGzarGdHRWovM9oIFlmAHolF4cVg1GUWrecjxwUVY';
var DEFAULT_GEMINI_MODEL = 'gemini-2.5-flash';

var TABS = {
  OVERVIEW: 'Summit_Overview',
  CASES: 'CTF_Cases',
  TOOLS: 'CTF_Tools_Arsenal',
  BALLOONS: 'Squad_Balloons',
  UPCOMING: 'Upcoming_CTFs',
  REELS: 'CTF_Reels',
  EMAILS: 'Squad_Emails',
  SOLVES: 'Flag_Submissions',
  DAILY_KEYS: 'Daily_Answer_Keys'
};

var DOMAINS = ['web', 'crypto', 'rev', 'pwn', 'dfir', 'osint'];

function getTargetSpreadsheet_() {
  try {
    var active = SpreadsheetApp.getActiveSpreadsheet();
    if (active) return active;
  } catch (err) {}
  return SpreadsheetApp.openById(TARGET_SPREADSHEET_ID);
}

function getMytDateStr_() {
  return Utilities.formatDate(new Date(), 'Asia/Kuala_Lumpur', 'yyyy-MM-dd');
}

function onOpen() {
  try {
    SpreadsheetApp.getUi()
      .createMenu('PEKOM CTF Auto-Pilot')
      .addItem('Run 1-Click Setup & Daily AI Auto-Pilot', 'setupAutoPilot')
      .addItem('Scrape & Refresh Daily AI Questions Now', 'runDailyCtfPipeline')
      .addItem('Sync CTFtime Feed Now', 'syncCTFtimeFeed')
      .addToUi();
  } catch (err) {}
}

function setupAutoPilot() {
  var ss = getTargetSpreadsheet_();
  ensurePrivateTabs_(ss);
  var triggers = ScriptApp.getProjectTriggers();
  for (var i = 0; i < triggers.length; i++) {
    var fn = triggers[i].getHandlerFunction();
    if (fn === 'syncCTFtimeFeed' || fn === 'runDailyCtfPipeline') {
      ScriptApp.deleteTrigger(triggers[i]);
    }
  }
  ScriptApp.newTrigger('runDailyCtfPipeline').timeBased().everyDays(1).atHour(8).create();
  ScriptApp.newTrigger('syncCTFtimeFeed').timeBased().everyHours(6).create();
  return runDailyCtfPipeline();
}

function ensurePrivateTabs_(ss) {
  var emailSheet = ss.getSheetByName(TABS.EMAILS);
  if (!emailSheet) {
    emailSheet = ss.insertSheet(TABS.EMAILS);
    emailSheet.appendRow(['timestamp', 'callsign', 'email', 'batch', 'domain_id']);
  }
  var solveSheet = ss.getSheetByName(TABS.SOLVES);
  if (!solveSheet) {
    solveSheet = ss.insertSheet(TABS.SOLVES);
    solveSheet.appendRow(['timestamp', 'callsign', 'case_id', 'xp']);
  }
  var keysSheet = ss.getSheetByName(TABS.DAILY_KEYS);
  if (!keysSheet) {
    keysSheet = ss.insertSheet(TABS.DAILY_KEYS);
    keysSheet.appendRow(['timestamp', 'date_myt', 'case_id', 'domain_id', 'flag_plaintext', 'flag_sha256']);
  }
}

/* ============================================================================
 * DAILY SECURITY SIGNAL SCRAPER (CISA KEV + The Hacker News + GitHub)
 * ============================================================================ */

function scrapeDailySecuritySignals_() {
  var signals = [];

  // 1. CISA KEV recent vulnerabilities
  try {
    var kevResp = UrlFetchApp.fetch(
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      { muteHttpExceptions: true }
    );
    if (kevResp.getResponseCode() === 200) {
      var kevData = JSON.parse(kevResp.getContentText());
      var vulns = (kevData.vulnerabilities || []).slice(-4).reverse();
      for (var i = 0; i < vulns.length; i++) {
        var v = vulns[i];
        signals.push({
          source: 'CISA KEV',
          title: String(v.cveID || '') + ' — ' + String(v.vulnerabilityName || '').slice(0, 80),
          summary: String(v.shortDescription || '').slice(0, 180)
        });
      }
    }
  } catch (err) {
    Logger.log('CISA KEV scrape skipped: ' + err);
  }

  // 2. The Hacker News RSS
  try {
    var rssResp = UrlFetchApp.fetch('https://feeds.feedburner.com/TheHackersNews', { muteHttpExceptions: true });
    if (rssResp.getResponseCode() === 200) {
      var doc = XmlService.parse(rssResp.getContentText());
      var channel = doc.getRootElement().getChild('channel');
      var items = channel ? channel.getChildren('item') : [];
      for (var j = 0; j < Math.min(items.length, 4); j++) {
        var title = items[j].getChildText('title') || '';
        var desc = String(items[j].getChildText('description') || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
        signals.push({
          source: 'The Hacker News',
          title: title.slice(0, 90),
          summary: desc.slice(0, 180)
        });
      }
    }
  } catch (err) {
    Logger.log('THN RSS scrape skipped: ' + err);
  }

  // 3. GitHub recent security / CTF tools
  try {
    var props = PropertiesService.getScriptProperties();
    var ghToken = props.getProperty('GITHUB_TOKEN');
    var since = Utilities.formatDate(new Date(Date.now() - 14 * 86400000), 'UTC', 'yyyy-MM-dd');
    var ghUrl = 'https://api.github.com/search/repositories?q=' +
      encodeURIComponent('(ctf OR appsec OR reverse-engineering OR forensics) pushed:>' + since + ' stars:>20') +
      '&sort=stars&order=desc&per_page=4';
    var headers = { Accept: 'application/vnd.github+json', 'User-Agent': 'PEKOM-CTF-Archipelago/2.0' };
    if (ghToken) headers.Authorization = 'Bearer ' + ghToken;
    var ghResp = UrlFetchApp.fetch(ghUrl, { headers: headers, muteHttpExceptions: true });
    if (ghResp.getResponseCode() === 200) {
      var repos = (JSON.parse(ghResp.getContentText()).items) || [];
      for (var k = 0; k < repos.length; k++) {
        signals.push({
          source: 'GitHub',
          title: String(repos[k].full_name || ''),
          summary: String(repos[k].description || '').slice(0, 180)
        });
      }
    }
  } catch (err) {
    Logger.log('GitHub scrape skipped: ' + err);
  }

  if (!signals.length) {
    signals.push({
      source: 'UM Summit Desk',
      title: 'Web Auth, Applied Crypto, x86-64 ABI, Forensics & OSINT Practice',
      summary: 'Daily foundational CTF micro-drills rotated on UTC+8 schedule.'
    });
  }
  return signals;
}

/* ============================================================================
 * GEMINI FLASH DAILY CTF QUESTION GENERATOR (+ UTC+8 DETERMINISTIC FALLBACK)
 * ============================================================================ */

function stripCodeFences_(txt) {
  return String(txt || '').replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/i, '').trim();
}

function b64UrlEncode_(str) {
  var bytes = Utilities.newBlob(str, 'UTF-8').getBytes();
  return Utilities.base64EncodeWebSafe(bytes).replace(/=+$/, '');
}

function dateSeedInt_(dateStr) {
  var hex = sha256Hex_(dateStr);
  return parseInt(hex.slice(0, 8), 16) >>> 0;
}

function buildDeterministicDailyQuestions_(signals, dateMyt, nowIso) {
  var seed = dateSeedInt_(dateMyt);
  var tag = sha256Hex_('pekom:' + dateMyt).slice(0, 6);
  var sigWeb = signals[0] ? signals[0].title.slice(0, 55) : 'API Gateway Header Verification';
  var sigCrypto = signals[1] ? signals[1].title.slice(0, 55) : 'Session Keystream XOR';
  var sigDfir = signals[2] ? signals[2].title.slice(0, 55) : 'Container Magic-Byte Triage';

  // 1. Web: Base64URL JSON claim inspection
  var webFlag = 'PEKOM{daily_web_' + tag + '}';
  var webPayB64 = b64UrlEncode_(JSON.stringify({ sub: 'um_y1', date: dateMyt, scope: 'audit', token: webFlag }));

  // 2. Crypto: Single-byte XOR hex decode
  var cryptoFlag = 'PEKOM{daily_crypto_' + tag + '}';
  var xorKey = 0x20 + (seed % 0x4f);
  var cipherHex = [];
  for (var i = 0; i < cryptoFlag.length; i++) {
    cipherHex.push(('0' + (cryptoFlag.charCodeAt(i) ^ xorKey).toString(16)).slice(-2));
  }

  // 3. Rev: Reverse 4-char key transform -> PEKOM{daily_rev_<KEY>}
  var alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  var revKey = '';
  for (var r = 0; r < 4; r++) revKey += alphabet[(seed >> (r * 5)) % alphabet.length];
  var revTarget = [];
  for (var k = 0; k < 4; k++) {
    var x = revKey.charCodeAt(k) ^ 0x5a;
    revTarget.push('0x' + ('0' + (((x << 1) | (x >> 7)) & 0xff).toString(16)).slice(-2));
  }
  var revFlag = 'PEKOM{daily_rev_' + revKey + '}';

  // 4. Pwn: Daily stack buffer alignment calculation
  var bufSize = 24 + ((seed % 4) * 8); // 24, 32, 40, or 48
  var totalOffset = bufSize + 8;
  var pwnFlag = 'PEKOM{daily_pwn_off' + totalOffset + '_' + tag.slice(0, 4) + '}';

  // 5. DFIR: Daily offset + magic signature extraction
  var zipOffset = 0x30 + ((seed % 6) * 8);
  var hexOff = '0x' + ('000' + zipOffset.toString(16).toUpperCase()).slice(-4);
  var dfirFlag = 'PEKOM{daily_dfir_' + hexOff.toLowerCase() + '_' + tag.slice(0, 4) + '}';

  // 6. OSINT: Telemetry header reconstruction
  var commitHash = sha256Hex_('commit:' + dateMyt).slice(0, 7);
  var osintFlag = 'PEKOM{daily_osint_' + commitHash + '}';

  return [
    {
      case_id: 'daily-web', domain_id: 'web', tier: 'Daily AI', xp: 150,
      title: 'Daily AI [' + dateMyt + ']: Decode a JWT Token (' + sigWeb.slice(0, 26) + ')',
      archetype: 'Web / Base64URL Decode',
      brief: 'Based on today\'s news (' + sigWeb + '): decode the Base64URL payload `' + webPayB64 + '` to read today\'s hidden flag.',
      sop_steps: '1. Copy the Base64URL string | 2. Decode it to plain UTF-8 text (Toolbox -> Codec) | 3. Submit the token value',
      hint_1: 'Use the browser Toolbox (Codec -> B64URL Dec) or Python base64.urlsafe_b64decode.',
      hint_2: 'Base64URL uses `-` and `_` instead of `+` and `/`, and leaves out trailing `=`.',
      flag_plaintext: webFlag,
      arsenal_script: 'arsenal/web/jwt_inspector.py',
      reference_url: 'https://portswigger.net/web-security/jwt',
      updated_at: nowIso
    },
    {
      case_id: 'daily-crypto', domain_id: 'crypto', tier: 'Daily AI', xp: 150,
      title: 'Daily AI [' + dateMyt + ']: Simple XOR Cipher (' + sigCrypto.slice(0, 26) + ')',
      archetype: 'Crypto / Single-Byte XOR',
      brief: 'Read the original message from hex `' + cipherHex.join('') + '`. Every byte was XORed with the single key `0x' + ('0' + xorKey.toString(16)).slice(-2) + '`.',
      sop_steps: '1. Turn the hex string into bytes | 2. XOR each byte with 0x' + ('0' + xorKey.toString(16)).slice(-2) + ' | 3. Read the PEKOM{...} flag',
      hint_1: 'Use Toolbox -> XOR & Bits with key ' + ('0' + xorKey.toString(16)).slice(-2) + ', or Python bytes.fromhex().',
      hint_2: 'You can also paste the hex into CyberChef (From Hex -> XOR).',
      flag_plaintext: cryptoFlag,
      arsenal_script: 'arsenal/crypto/cbc_block_visualizer.py',
      reference_url: 'https://gchq.github.io/CyberChef/',
      updated_at: nowIso
    },
    {
      case_id: 'daily-rev', domain_id: 'rev', tier: 'Daily AI', xp: 150,
      title: 'Daily AI [' + dateMyt + ']: Reverse a 4-Byte Key [' + revTarget.join(', ') + ']',
      archetype: 'Rev / Reverse Bit Math',
      brief: 'A program checks each letter with `xor 0x5a` then `rol 1` to match `[' + revTarget.join(', ') + ']`. Reverse the steps to find the 4-letter KEY and submit `PEKOM{daily_rev_<KEY>}`.',
      sop_steps: '1. Rotate each byte right by 1 bit | 2. XOR the result with 0x5a | 3. Put the 4 letters inside PEKOM{daily_rev_<KEY>}',
      hint_1: 'Undo the last step first: rotate right 1 bit, then XOR with 0x5a.',
      hint_2: 'All 4 characters are uppercase letters or digits.',
      flag_plaintext: revFlag,
      arsenal_script: 'arsenal/rev/vm_disassembler.py',
      reference_url: 'https://beginners.re/',
      updated_at: nowIso
    },
    {
      case_id: 'daily-pwn', domain_id: 'pwn', tier: 'Daily AI', xp: 150,
      title: 'Daily AI [' + dateMyt + ']: Stack Padding Math (buf[' + bufSize + '])',
      archetype: 'Pwn / 64-Bit Stack Layout',
      brief: 'In 64-bit Linux, `char buf[' + bufSize + ']` sits right below saved RBP (8 bytes) and the return address. Find total padding bytes to reach the return address, then submit `PEKOM{daily_pwn_off<BYTES>_' + tag.slice(0, 4) + '}`.',
      sop_steps: '1. Add buf size (' + bufSize + ') + saved RBP (8) | 2. Check the sum (' + bufSize + ' + 8) | 3. Replace <BYTES> in the flag',
      hint_1: 'On 64-bit x86-64, saved RBP always takes 8 bytes right before the saved return address.',
      hint_2: 'Write the total byte count as a plain number with no spaces.',
      flag_plaintext: pwnFlag,
      arsenal_script: 'arsenal/pwn/stack_frame_lab.py',
      reference_url: 'https://pwn.college/',
      updated_at: nowIso
    },
    {
      case_id: 'daily-dfir', domain_id: 'dfir', tier: 'Daily AI', xp: 150,
      title: 'Daily AI [' + dateMyt + ']: Find Hidden ZIP Offset (' + sigDfir.slice(0, 24) + ')',
      archetype: 'DFIR / File Magic Offset',
      brief: 'A PNG file ends after byte ' + (zipOffset - 1) + '. Find the 4-digit hex address (`0x....`) where the hidden ZIP starts next, and submit `PEKOM{daily_dfir_0x...._' + tag.slice(0, 4) + '}`.',
      sop_steps: '1. Take the next byte (' + zipOffset + ') and convert it to hex | 2. Pad it to 4 lowercase hex digits (`0x00xx`) | 3. Put it in the flag',
      hint_1: 'The byte right after index ' + (zipOffset - 1) + ' is decimal ' + zipOffset + '.',
      hint_2: 'Use Toolbox -> Hash & Radix on ' + zipOffset + ' (or Python hex(' + zipOffset + ')).',
      flag_plaintext: dfirFlag,
      arsenal_script: 'arsenal/dfir/polyglot_carver.py',
      reference_url: 'https://en.wikipedia.org/wiki/List_of_file_signatures',
      updated_at: nowIso
    },
    {
      case_id: 'daily-osint', domain_id: 'osint', tier: 'Daily AI', xp: 150,
      title: 'Daily AI [' + dateMyt + ']: Check Leaked Release Note',
      archetype: 'OSINT / Config Leak Check',
      brief: 'Inspect this old release note from commit `' + commitHash + '` (`AUDIT_KEY=PEKOM{daily_osint_' + commitHash + '}`) and submit the leaked key.',
      sop_steps: '1. Read the AUDIT_KEY value from the snippet | 2. Check that it matches PEKOM{daily_osint_<7hex>} | 3. Submit the flag',
      hint_1: 'Look at the value right after `AUDIT_KEY=` using commit hash `' + commitHash + '`.',
      hint_2: 'In real Git repos, use `git log --all -p` to find deleted keys.',
      flag_plaintext: osintFlag,
      arsenal_script: 'arsenal/osint/git_history_audit.sh',
      reference_url: 'https://git-scm.com/docs/git-log',
      updated_at: nowIso
    }
  ];
}

function generateDailyQuestionsWithGeminiOrFallback_(signals, dateMyt, nowIso) {
  var fallback = buildDeterministicDailyQuestions_(signals, dateMyt, nowIso);
  var props = PropertiesService.getScriptProperties();
  var apiKey = props.getProperty('GEMINI_API_KEY');
  var model = props.getProperty('GEMINI_MODEL') || DEFAULT_GEMINI_MODEL;
  if (!apiKey) return fallback;

  try {
    var prompt =
      'You are an educational Capture-The-Flag (CTF) mentor writing 6 daily beginner-friendly practice challenges.\n' +
      'Language rule: Write every title, brief, sop_steps, hint_1, and hint_2 in simple, clear CEFR B2 English with short direct sentences.\n' +
      'Today date (UTC+8): ' + dateMyt + '.\n' +
      'Today public cybersecurity signals scraped from CISA/THN/GitHub:\n' + JSON.stringify(signals) + '\n\n' +
      'Return ONLY valid JSON: { "cases": [ ... ] } with EXACTLY 6 objects, one per domain_id in ["web","crypto","rev","pwn","dfir","osint"].\n' +
      'Rules:\n' +
      '1. case_id must be "daily-" + domain_id; tier must be "Daily AI"; xp must be 150.\n' +
      '2. Each challenge MUST be 100% self-contained and solvable right from its brief text + standard tools (Base64URL/JWT, hex/XOR/RSA, assembly bit-math, stack offset arithmetic, hex signature math, or metadata decoding). Never invent unreachable URLs.\n' +
      '3. Include fields: case_id, domain_id, title (include ' + dateMyt + '), archetype, brief, sop_steps, hint_1, hint_2, flag_plaintext (format PEKOM{daily_<domain>_<short_alnum>}), arsenal_script, reference_url.\n' +
      '4. Never include offensive exploit payloads against real targets; keep every puzzle purely defensive/educational.';

    var endpoint =
      'https://generativelanguage.googleapis.com/v1beta/models/' +
      encodeURIComponent(model) +
      ':generateContent?key=' +
      encodeURIComponent(apiKey);

    var resp = UrlFetchApp.fetch(endpoint, {
      method: 'post',
      contentType: 'application/json',
      payload: JSON.stringify({
        contents: [{ parts: [{ text: prompt }] }],
        generationConfig: { temperature: 0.4, responseMimeType: 'application/json' }
      }),
      muteHttpExceptions: true
    });
    if (resp.getResponseCode() !== 200) {
      Logger.log('Gemini API non-200 (' + resp.getResponseCode() + '): ' + resp.getContentText());
      return fallback;
    }
    var body = JSON.parse(resp.getContentText());
    var txt = body.candidates && body.candidates[0] && body.candidates[0].content &&
              body.candidates[0].content.parts && body.candidates[0].content.parts[0] &&
              body.candidates[0].content.parts[0].text;
    if (!txt) return fallback;
    var parsed = JSON.parse(stripCodeFences_(txt));
    var aiCases = parsed.cases || [];
    var byDom = {};
    for (var i = 0; i < aiCases.length; i++) {
      if (aiCases[i] && aiCases[i].domain_id && aiCases[i].flag_plaintext && aiCases[i].brief) {
        byDom[String(aiCases[i].domain_id).toLowerCase()] = aiCases[i];
      }
    }
    var merged = [];
    for (var d = 0; d < fallback.length; d++) {
      var base = fallback[d];
      var ai = byDom[base.domain_id];
      if (ai && /^PEKOM\{[A-Za-z0-9_\-]{6,48}\}$/.test(String(ai.flag_plaintext).trim())) {
        merged.push({
          case_id: base.case_id,
          domain_id: base.domain_id,
          tier: 'Daily AI',
          xp: 150,
          title: String(ai.title || base.title).slice(0, 96),
          archetype: String(ai.archetype || base.archetype).slice(0, 60),
          brief: String(ai.brief).slice(0, 500),
          sop_steps: String(ai.sop_steps || base.sop_steps).slice(0, 320),
          hint_1: String(ai.hint_1 || base.hint_1).slice(0, 260),
          hint_2: String(ai.hint_2 || base.hint_2).slice(0, 260),
          flag_plaintext: String(ai.flag_plaintext).trim(),
          arsenal_script: String(ai.arsenal_script || base.arsenal_script),
          reference_url: String(ai.reference_url || base.reference_url),
          updated_at: nowIso
        });
      } else {
        merged.push(base);
      }
    }
    return merged;
  } catch (err) {
    Logger.log('Gemini generation failed, using UTC+8 daily fallback: ' + err);
    return fallback;
  }
}

/* ============================================================================
 * MAIN DAILY PIPELINE
 * ============================================================================ */

function runDailyCtfPipeline() {
  var ss = getTargetSpreadsheet_();
  ensurePrivateTabs_(ss);
  syncCTFtimeFeed();

  var nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  var dateMyt = getMytDateStr_();
  var signals = scrapeDailySecuritySignals_();
  var dailyQuestions = generateDailyQuestionsWithGeminiOrFallback_(signals, dateMyt, nowIso);

  // Merge with existing static curriculum cases (preserve all non-daily-* rows)
  var casesSheet = ss.getSheetByName(TABS.CASES);
  var existingCases = sheetToObjects_(casesSheet);
  var coreCases = [];
  for (var i = 0; i < existingCases.length; i++) {
    var cid = String(existingCases[i].case_id || '');
    if (cid && cid.indexOf('daily-') !== 0) coreCases.push(existingCases[i]);
  }

  var headers = ['case_id','domain_id','tier','xp','title','archetype','brief','sop_steps','hint_1','hint_2','flag_sha256','arsenal_script','reference_url','updated_at'];
  var outRows = [headers];
  for (var c = 0; c < coreCases.length; c++) {
    var row = [];
    for (var h = 0; h < headers.length; h++) row.push(coreCases[c][headers[h]] || '');
    outRows.push(row);
  }

  var keysSheet = ss.getSheetByName(TABS.DAILY_KEYS);
  for (var d = 0; d < dailyQuestions.length; d++) {
    var q = dailyQuestions[d];
    var sha = sha256Hex_(q.flag_plaintext);
    outRows.push([
      q.case_id, q.domain_id, 'Daily AI', q.xp, q.title, q.archetype,
      q.brief, q.sop_steps, q.hint_1, q.hint_2, sha, q.arsenal_script, q.reference_url, nowIso
    ]);
    keysSheet.appendRow([nowIso, dateMyt, q.case_id, q.domain_id, q.flag_plaintext, sha]);
  }

  if (casesSheet) {
    casesSheet.clearContents();
    casesSheet.getRange(1, 1, outRows.length, headers.length).setValues(outRows);
  }

  // Update Summit_Overview timestamp & total_cases
  var ovSheet = ss.getSheetByName(TABS.OVERVIEW);
  if (ovSheet && ovSheet.getLastRow() >= 2) {
    ovSheet.getRange(2, 1).setValue(nowIso);
    ovSheet.getRange(2, 4).setValue(outRows.length - 1);
  }

  refreshDailyReels_(ss, nowIso);
  return { ok: true, date_myt: dateMyt, signals_scraped: signals.length, total_cases: outRows.length - 1 };
}

function refreshDailyReels_(ss, nowIso) {
  var queries = {
    web: ['jwt sql injection web ctf #shorts', 'Quick 60s breakdown of web authentication, SQL, and HTTP bugs.'],
    crypto: ['rsa aes xor cryptography ctf #shorts', 'Short visual guide to modular math, XOR, and cipher weaknesses.'],
    rev: ['reverse engineering ghidra assembly #shorts', 'Fast walkthrough of reading assembly, strings, and binary checks.'],
    pwn: ['buffer overflow stack binary exploitation #shorts', 'Bite-sized visual explanation of stack memory and return addresses.'],
    dfir: ['wireshark forensics steganography ctf #shorts', '60-second demo of inspecting packets, file bytes, and hidden data.'],
    osint: ['osint exiftool git recon ctf #shorts', 'Quick tip on finding clues in metadata, git history, and public records.']
  };
  var rows = [['reel_id', 'domain_id', 'title', 'creator', 'video_id', 'shorts_url', 'summary', 'updated_at']];
  for (var i = 0; i < DOMAINS.length; i++) {
    var dom = DOMAINS[i];
    var q = queries[dom][0];
    var sum = queries[dom][1];
    try {
      var html = UrlFetchApp.fetch('https://www.youtube.com/results?search_query=' + encodeURIComponent(q), {
        headers: { 'User-Agent': 'Mozilla/5.0' }, muteHttpExceptions: true
      }).getContentText();
      var re = /"reelWatchEndpoint":\{"videoId":"([A-Za-z0-9_-]{11})"/g;
      var seen = {}, count = 0, m;
      while ((m = re.exec(html)) !== null && count < 4) {
        var vid = m[1];
        if (seen[vid]) continue;
        seen[vid] = true;
        try {
          var oeResp = UrlFetchApp.fetch('https://www.youtube.com/oembed?url=https://www.youtube.com/shorts/' + vid + '&format=json', { muteHttpExceptions: true });
          if (oeResp.getResponseCode() !== 200) continue;
          var oe = JSON.parse(oeResp.getContentText());
          count++;
          rows.push(['reel-' + dom + '-' + count, dom, String(oe.title || '').slice(0, 110), String(oe.author_name || 'YouTube').slice(0, 48), vid, 'https://www.youtube.com/shorts/' + vid, sum, nowIso]);
        } catch (e2) {}
      }
    } catch (e) {}
  }
  if (rows.length > 1) {
    var sheet = ss.getSheetByName(TABS.REELS) || ss.insertSheet(TABS.REELS);
    sheet.clearContents();
    sheet.getRange(1, 1, rows.length, rows[0].length).setValues(rows);
  }
}

function syncCTFtimeFeed() {
  var ss = getTargetSpreadsheet_();
  var nowSec = Math.floor(Date.now() / 1000);
  var endSec = nowSec + 45 * 86400;
  var url = 'https://ctftime.org/api/v1/events/?limit=10&start=' + nowSec + '&finish=' + endSec;
  try {
    var resp = UrlFetchApp.fetch(url, {
      headers: { 'User-Agent': 'PEKOM-CTF-Archipelago/2.0' },
      muteHttpExceptions: true
    });
    if (resp.getResponseCode() !== 200) return;
    var events = JSON.parse(resp.getContentText());
    if (!events || !events.length) return;
    var sheet = ss.getSheetByName(TABS.UPCOMING);
    if (!sheet) return;
    var rows = [['event_id', 'title', 'format', 'weight', 'start_utc', 'duration_hrs', 'ctftime_url']];
    for (var i = 0; i < Math.min(events.length, 8); i++) {
      var ev = events[i];
      var dur = ev.duration || {};
      var hrs = (Number(dur.days || 0) * 24) + Number(dur.hours || 0);
      rows.push([
        String(ev.id || ''),
        String(ev.title || '').slice(0, 90),
        String(ev.format || 'Jeopardy'),
        Number(ev.weight || 0),
        String(ev.start || ''),
        hrs || 24,
        String(ev.url || ev.ctftime_url || 'https://ctftime.org/calendar/')
      ]);
    }
    sheet.clearContents();
    sheet.getRange(1, 1, rows.length, rows[0].length).setValues(rows);
  } catch (err) {
    Logger.log('CTFtime sync skipped: ' + err);
  }
}

function sheetToObjects_(sheet) {
  if (!sheet) return [];
  var values = sheet.getDataRange().getValues();
  if (values.length < 2) return [];
  var headers = values[0];
  var out = [];
  for (var r = 1; r < values.length; r++) {
    var obj = {};
    var hasData = false;
    for (var c = 0; c < headers.length; c++) {
      var val = values[r][c];
      if (val !== '' && val !== null && val !== undefined) hasData = true;
      obj[String(headers[c])] = val;
    }
    if (hasData) out.push(obj);
  }
  return out;
}

function sha256Hex_(input) {
  var raw = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, input, Utilities.Charset.UTF_8);
  var hex = [];
  for (var i = 0; i < raw.length; i++) {
    var b = (raw[i] + 256) % 256;
    hex.push(('0' + b.toString(16)).slice(-2));
  }
  return hex.join('');
}

function respond_(obj, callback) {
  var json = JSON.stringify(obj);
  if (callback) {
    return ContentService.createTextOutput(callback + '(' + json + ');')
      .setMimeType(ContentService.MimeType.JAVASCRIPT);
  }
  return ContentService.createTextOutput(json)
    .setMimeType(ContentService.MimeType.JSON);
}

function doGet(e) {
  var p = (e && e.parameter) || {};
  if (p.action === 'subscribe') return handleSubscribe_(p, p.callback);
  if (p.action === 'submit_flag') return handleFlagSubmit_(p, p.callback);

  var ss = getTargetSpreadsheet_();
  var ov = sheetToObjects_(ss.getSheetByName(TABS.OVERVIEW))[0] || {};
  var payload = {
    ok: true,
    updated_at: ov.updated_at || new Date().toISOString(),
    overview: ov,
    cases: sheetToObjects_(ss.getSheetByName(TABS.CASES)),
    tools: sheetToObjects_(ss.getSheetByName(TABS.TOOLS)),
    balloons: sheetToObjects_(ss.getSheetByName(TABS.BALLOONS)).slice(-40),
    upcoming_ctfs: sheetToObjects_(ss.getSheetByName(TABS.UPCOMING))
  };
  return respond_(payload, p.callback);
}

function doPost(e) {
  var body = {};
  try {
    body = JSON.parse((e && e.postData && e.postData.contents) || '{}');
  } catch (err) {
    body = (e && e.parameter) || {};
  }
  if (body.action === 'submit_flag') return handleFlagSubmit_(body);
  return handleSubscribe_(body);
}

function handleSubscribe_(p, callback) {
  var callsign = String(p.callsign || p.nickname || '').trim().slice(0, 24);
  var email = String(p.email || '').trim().toLowerCase();
  var domainId = String(p.domain_id || p.primary_language || 'web').trim();
  var batch = String(p.batch || 'Y1').trim();
  if (!callsign || !email) {
    return respond_({ ok: false, error: 'Callsign and email are required.' }, callback);
  }
  var ss = getTargetSpreadsheet_();
  ensurePrivateTabs_(ss);
  var now = new Date().toISOString();
  ss.getSheetByName(TABS.EMAILS).appendRow([now, callsign, email, batch, domainId]);
  ss.getSheetByName(TABS.BALLOONS).appendRow([now, callsign, domainId, batch, 0, 0, 'web-island']);
  return respond_({ ok: true, status: 'launched', callsign: callsign }, callback);
}

function handleFlagSubmit_(p, callback) {
  var caseId = String(p.case_id || '').trim();
  var flag = String(p.flag || '').trim();
  var callsign = String(p.callsign || 'anonymous').trim().slice(0, 24);
  var ss = getTargetSpreadsheet_();
  ensurePrivateTabs_(ss);
  var cases = sheetToObjects_(ss.getSheetByName(TABS.CASES));
  var target = null;
  for (var i = 0; i < cases.length; i++) {
    if (String(cases[i].case_id) === caseId) { target = cases[i]; break; }
  }
  if (!target) return respond_({ ok: false, error: 'Unknown case_id' }, callback);
  var digest = sha256Hex_(flag);
  if (digest !== String(target.flag_sha256 || '').trim().toLowerCase()) {
    return respond_({ ok: false, error: 'Incorrect flag hash' }, callback);
  }
  var xp = Number(target.xp || 100);
  ss.getSheetByName(TABS.SOLVES).appendRow([new Date().toISOString(), callsign, caseId, xp]);
  return respond_({ ok: true, case_id: caseId, xp: xp }, callback);
}
