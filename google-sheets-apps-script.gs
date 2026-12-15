/**
 * RxStore -> Google Sheets (read-only copy)
 * 1) Fill SB_URL and SB_KEY with Supabase project URL + publishable/anon key ONLY.
 * 2) Never put secret/service_role key here.
 * 3) After RxStore v9 RLS, anon access is intentionally blocked. Use an authorized
 *    server-side sync/account if Sheets must keep updating; do not reopen allow-all policies.
 */
const SB_URL = 'PUT_SUPABASE_PROJECT_URL_HERE';
const SB_KEY = 'PUT_PUBLISHABLE_OR_ANON_KEY_HERE';
// Optional: a user access token obtained through a secure server-side process.
// Do not paste a long-lived secret/service-role key.
const SB_ACCESS_TOKEN = '';

function doGet() {
  var n = syncFromSupabase();
  return ContentService.createTextOutput(JSON.stringify({ ok: true, rows: n || 0 }))
    .setMimeType(ContentService.MimeType.JSON);
}

function fetchAllRows_(table) {
  var pageSize = 1000, all = [];
  for (var from = 0; ; from += pageSize) {
    var headers = {
      apikey: SB_KEY,
      'Range-Unit': 'items',
      Range: from + '-' + (from + pageSize - 1)
    };
    if (SB_ACCESS_TOKEN) headers.Authorization = 'Bearer ' + SB_ACCESS_TOKEN;
    var resp = UrlFetchApp.fetch(
      SB_URL + '/rest/v1/' + table + '?select=*&order=created_at.asc,id.asc',
      { headers: headers, muteHttpExceptions: true }
    );
    var code = resp.getResponseCode();
    if (code < 200 || code >= 300) {
      throw new Error(table + ' HTTP ' + code + ': ' + resp.getContentText().slice(0, 300));
    }
    var data = JSON.parse(resp.getContentText());
    if (!Array.isArray(data)) throw new Error(table + ': bad response');
    all = all.concat(data);
    if (data.length < pageSize) break;
  }
  return all;
}

function writeSheet_(ss, name, data) {
  var sheet = ss.getSheetByName(name) || ss.insertSheet(name);
  sheet.clearContents();
  if (!data.length) {
    sheet.getRange(1, 1).setValue('لا توجد بيانات');
    return 0;
  }
  var headers = Object.keys(data[0]);
  var values = [headers].concat(data.map(function (row) {
    return headers.map(function (k) {
      var v = row[k];
      if (v === null || v === undefined) return '';
      if (typeof v === 'object') return JSON.stringify(v);
      return v;
    });
  }));
  // One batch write instead of appendRow in a loop.
  sheet.getRange(1, 1, values.length, headers.length).setValues(values);
  sheet.setFrozenRows(1);
  return data.length;
}

function syncFromSupabase() {
  var ss = SpreadsheetApp.getActiveSpreadsheet(), total = 0;
  var tables = [['items', 'الأصناف'], ['movements', 'الحركات'], ['staff', 'الموظفين']];
  // Fetch everything first; only clear/write sheets after all fetches succeed.
  var fetched = tables.map(function (t) { return { sheet: t[1], rows: fetchAllRows_(t[0]) }; });
  fetched.forEach(function (x) { total += writeSheet_(ss, x.sheet, x.rows); });
  return total;
}
