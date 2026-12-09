/**
 * PEKOM CTF Archipelago & DevHub — Apps Script Auto-Pilot & Scoreboard
 * =====================================================================
 * Target Spreadsheet ID: 1nyeGzarGdHRWovM9oIFlmAHolF4cVg1GUWrecjxwUVY
 *
 * Setup:
 *   1. Open Extensions -> Apps Script in your Google Sheet.
 *   2. Paste this file, save, and run `setupAutoPilot()` once.
 *   3. Deploy -> New deployment -> Web app (Execute as: Me, Access: Anyone).
 */

var TARGET_SPREADSHEET_ID = '1nyeGzarGdHRWovM9oIFlmAHolF4cVg1GUWrecjxwUVY';

var TABS = {
  OVERVIEW: 'Summit_Overview',
  CASES: 'CTF_Cases',
  TOOLS: 'CTF_Tools_Arsenal',
  BALLOONS: 'Squad_Balloons',
  UPCOMING: 'Upcoming_CTFs',
  EMAILS: 'Squad_Emails',
  SOLVES: 'Flag_Submissions'
};

function getTargetSpreadsheet_() {
  try {
    var active = SpreadsheetApp.getActiveSpreadsheet();
    if (active) return active;
  } catch (err) {}
  return SpreadsheetApp.openById(TARGET_SPREADSHEET_ID);
}

function onOpen() {
  try {
    SpreadsheetApp.getUi()
      .createMenu('PEKOM CTF Auto-Pilot')
      .addItem('Run 1-Click Setup & 6h Trigger', 'setupAutoPilot')
      .addItem('Sync CTFtime Feed Now', 'syncCTFtimeFeed')
      .addToUi();
  } catch (err) {}
}

function setupAutoPilot() {
  var ss = getTargetSpreadsheet_();
  ensurePrivateTabs_(ss);
  var triggers = ScriptApp.getProjectTriggers();
  for (var i = 0; i < triggers.length; i++) {
    if (triggers[i].getHandlerFunction() === 'syncCTFtimeFeed') {
      ScriptApp.deleteTrigger(triggers[i]);
    }
  }
  ScriptApp.newTrigger('syncCTFtimeFeed').timeBased().everyHours(6).create();
  syncCTFtimeFeed();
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
