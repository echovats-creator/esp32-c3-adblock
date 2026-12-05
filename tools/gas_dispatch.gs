// 每 30 分鐘叫 GitHub 產生一次封鎖清單（Google Apps Script）。
// GitHub 自己的排程從 2026 年 11 月中起幾乎不觸發，但「手動執行」一直都正常，
// 所以改由 Google 定時呼叫 GitHub 的「手動執行」。
//
// 第一次設定或更新這份程式碼：
//   1. 把下面 TOKEN 引號裡換成 GitHub 通行碼（只給這個專案的 Actions 讀寫權限）
//   2. 存檔（Ctrl+S）
//   3. 上方函式選單選 setup，按「執行」，依畫面完成授權
//   setup 會把通行碼另外存一份在專案裡，所以之後更新程式碼時 TOKEN 可以維持「把通行碼貼在這裡」。
//
// 會自己處理的事：
//   - GitHub 或網路暫時出錯：同一次最多試 3 次，不行就等下次；連續 6 小時都失敗才寄信
//   - GitHub 因為 60 天沒有提交而停用工作流程：自動重新啟用再執行
//   - 清單連續失敗（例如來源網站掛了）：改成每 3 小時試一次，避免 GitHub 每 30 分鐘寄一封失敗信
//   - 上一次還在跑：這次跳過
//   - 定時被刪掉或重複：每次執行和每天檢查時自動補回、刪掉多的
// 需要你處理的事（會寄中文信說明怎麼做，同一個問題 24 小時最多寄一封，恢復時會再寄一封）：
//   - 通行碼失效、權限不夠、快到期，找不到專案，12 小時都沒有成功產生清單
// 在 GitHub 上手動停用 blocklist 工作流程 = 暫停：這裡會跳過，不寄信。

const TOKEN = '把通行碼貼在這裡';
const REPO = 'echovats-creator/esp32-c3-adblock';
const WORKFLOW = 'blocklist.yml';

const EVERY_MIN = 30;          // 多久叫一次
const BACKOFF_HOURS = 3;       // 連續失敗 2 次以上時，改成多久叫一次
const NET_ALERT_HOURS = 6;     // 連不上 GitHub 多久才寄信
const STALE_HOURS = 12;        // 多久沒有成功產生清單就寄信
const EXPIRY_WARN_DAYS = 14;   // 通行碼到期前幾天開始提醒

const PLACEHOLDER = '把通行碼貼在這裡';
const API = 'https://api.github.com/repos/' + REPO;
const ACTIONS_URL = 'https://github.com/' + REPO + '/actions/workflows/' + WORKFLOW;
const TOKENS_URL = 'https://github.com/settings/personal-access-tokens';
const NAME = 'GitHub ESP32';   // 這個 Apps Script 專案的名稱（只用在信裡）
const HOUR = 3600 * 1000;
const START = Date.now();      // 這次執行開始的時間：重試不超過 Apps Script 的 6 分鐘上限

// ===== 按「執行」用 =====

function setup() {
  const token = token_();
  if (!token) throw new Error('還沒貼通行碼：把 TOKEN 那一行引號裡換成 GitHub 通行碼，存檔後再執行 setup。');
  ScriptApp.getProjectTriggers().forEach(function (t) { ScriptApp.deleteTrigger(t); });
  ensureTriggers_();
  const p = PropertiesService.getScriptProperties();
  ['alertKey', 'alertAt', 'lastOk', 'lastDispatch', 'okSince', 'expiryAt'].forEach(function (k) { p.deleteProperty(k); });
  const r = dispatch_();
  if (!r.ok) throw new Error(r.msg);
  ['lastOk', 'lastDispatch', 'okSince'].forEach(function (k) { p.setProperty(k, String(Date.now())); });
  mail_('設定完成', '已經叫 GitHub 產生一次清單，之後每 ' + EVERY_MIN + ' 分鐘自動執行。\n' +
    '平常不會寄信；需要你處理的時候才會寄。\n\nGitHub 執行紀錄：' + ACTIONS_URL);
  console.log('設定完成：已叫 GitHub 產生清單，之後每 ' + EVERY_MIN + ' 分鐘自動執行。確認信已寄到 ' + email_());
}

// 手動檢查目前狀態（不會叫 GitHub 執行）
function status() {
  const p = PropertiesService.getScriptProperties();
  console.log('通行碼：' + (token_() ? '有' : '沒有'));
  console.log('定時：' + ScriptApp.getProjectTriggers().map(function (t) { return t.getHandlerFunction(); }).join('、'));
  console.log('上次成功叫 GitHub：' + when_(p.getProperty('lastOk')));
  console.log('目前的問題：' + (p.getProperty('alertKey') || '沒有'));
  const runs = runs_();
  if (runs) runs.slice(0, 5).forEach(function (r) {
    console.log(fmt_(Date.parse(r.created_at)) + '  ' + r.event + '  ' + (r.conclusion || r.status));
  });
}

// ===== 定時執行 =====

function runBlocklist() {
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(20000)) return;
  try { run_(); } finally { lock.releaseLock(); }
}

function dailyCheck() {
  ensureTriggers_();
}

function run_() {
  ensureTriggers_();
  const p = PropertiesService.getScriptProperties();
  const now = Date.now();
  if (!token_()) return problem_('notoken', '還沒有通行碼', '專案裡找不到 GitHub 通行碼。\n' + fixToken_());

  const runs = runs_();   // 讀不到（暫時錯誤）就是 null，照樣執行
  let skip = '';
  if (runs) {
    const busy = runs.filter(function (r) { return r.status !== 'completed' && now - Date.parse(r.created_at) < HOUR; });
    let fails = 0;
    for (let i = 0; i < runs.length; i++) {
      const r = runs[i];
      if (r.status !== 'completed' || r.conclusion === 'cancelled' || r.conclusion === 'skipped') continue;
      if (r.conclusion === 'success') break;
      fails++;
    }
    if (busy.length) skip = '上一次還在跑';
    else if (fails >= 2 && now - Number(p.getProperty('lastDispatch') || 0) < BACKOFF_HOURS * HOUR)
      skip = '已連續失敗 ' + fails + ' 次，改成每 ' + BACKOFF_HOURS + ' 小時試一次';
  }

  let dispatched = false;
  if (skip) {
    console.log('這次跳過：' + skip);
  } else {
    const r = dispatch_();
    if (!r.ok) p.deleteProperty('okSince');   // 「多久沒成功」從下次叫得到 GitHub 才開始算
    if (r.paused) { console.log(r.msg); return; }
    if (r.ok) {
      dispatched = true;
      p.setProperty('lastOk', String(now));
      p.setProperty('lastDispatch', String(now));
      if (!p.getProperty('okSince')) p.setProperty('okSince', String(now));
      console.log(r.msg);
      checkExpiry_(r.expires);
    } else if (r.temporary) {
      const lastOk = Number(p.getProperty('lastOk') || now);
      console.warn(r.msg);
      if (now - lastOk >= NET_ALERT_HOURS * HOUR)
        return problem_('net', '連不上 GitHub', '已經 ' + Math.round((now - lastOk) / HOUR) + ' 小時沒辦法叫 GitHub 執行。\n' +
          '最後的錯誤：' + r.msg + '\n\n通常是 GitHub 或 Google 暫時故障，會自己恢復，不用處理。\n' +
          'GitHub 狀態：https://www.githubstatus.com\n');
      return;   // 暫時錯誤：問題狀態不變，下次再試
    } else {
      return problem_(r.key, r.title, r.msg);
    }
  }

  // 有在叫，但 GitHub 是否真的有成功產生清單
  if (runs) {
    const ok = runs.filter(function (r) { return r.conclusion === 'success'; })[0];
    const lastSuccess = ok ? Date.parse(ok.created_at) : 0;
    const since = Number(p.getProperty('okSince') || 0);   // 從什麼時候開始一直叫得到 GitHub
    if (since && now - Math.max(lastSuccess, since) >= STALE_HOURS * HOUR) {
      const lines = runs.slice(0, 6).map(function (r) {
        return '  ' + fmt_(Date.parse(r.created_at)) + '  ' + ({ success: '成功', failure: '失敗', cancelled: '取消', timed_out: '逾時' }[r.conclusion] || r.status);
      }).join('\n');
      return problem_('stale', STALE_HOURS + ' 小時沒有成功產生清單',
        'GitHub 有收到執行要求，但 ' + STALE_HOURS + ' 小時內沒有一次成功' + (ok ? '（上次成功：' + fmt_(lastSuccess) + '）' : '') + '。\n' +
        '最近幾次：\n' + lines + '\n\n' +
        '點最近失敗的那一次，看哪一步是紅色：\n' +
        '  Build 紅色：清單來源網站暫時連不上，通常會自己恢復，不用處理\n' +
        '  False-positive guard 紅色：新清單多擋了熱門網站，要人看 guard.log 決定\n' +
        'GitHub 執行紀錄：' + ACTIONS_URL + '\n');
    }
  }
  // 這次有成功叫到 GitHub 才算恢復；「沒有成功產生清單」要讀得到執行紀錄才算恢復
  const open = p.getProperty('alertKey');
  if (open && (open === 'stale' ? runs : dispatched)) resolved_();
}

// ===== GitHub =====

// 叫 GitHub 執行一次。回傳 {ok} 或 {paused} 或 {temporary} 或 {key, title}，都帶 msg
function dispatch_() {
  const path = '/actions/workflows/' + WORKFLOW + '/dispatches';
  let r = gh_('post', path, { ref: 'main' });
  if (r.code !== 204 && !r.temporary && r.code !== 401) {
    // 失敗時看工作流程是不是被停用了
    const w = gh_('get', '/actions/workflows/' + WORKFLOW);
    if (w.code === 200) {
      const state = JSON.parse(w.text).state;
      if (state === 'disabled_manually')
        return { paused: true, msg: 'blocklist 工作流程在 GitHub 上被手動停用（暫停中），這次跳過。' };
      if (state && state.indexOf('disabled') === 0) {
        const e = gh_('put', '/actions/workflows/' + WORKFLOW + '/enable');
        if (e.code === 204) {
          console.log('工作流程被 GitHub 停用（' + state + '），已自動重新啟用');
          r = gh_('post', path, { ref: 'main' });
        }
      }
    }
  }
  if (r.code === 204) return { ok: true, msg: '已叫 GitHub 產生清單（204）', expires: r.expires };
  if (r.temporary) return { temporary: true, msg: r.text };
  const detail = 'GitHub 回應 ' + r.code + '：' + r.text.slice(0, 200);
  if (r.code === 401) return { key: 'auth', title: 'GitHub 通行碼失效',
    msg: 'GitHub 不接受目前的通行碼（可能被刪除、重新產生、撤銷或到期）。\n' + fixToken_() + '\n' + detail };
  if (r.code === 403) return { key: 'perm', title: 'GitHub 通行碼權限不夠',
    msg: '通行碼有效，但沒有執行權限。\n到 ' + TOKENS_URL + ' 點這把通行碼 → Edit，確認：\n' +
      '  Repository access：Only select repositories，有選 esp32-c3-adblock\n' +
      '  Permissions → Actions：Read and write\n按 Save，下一次就會恢復，不用改 Apps Script。\n\n' + detail };
  if (r.code === 404) return { key: 'notfound', title: '找不到 GitHub 專案',
    msg: '找不到專案或 blocklist 工作流程。可能是專案被改名、刪除、改成私人，或通行碼沒有選到這個專案。\n' +
      '到 ' + TOKENS_URL + ' 確認通行碼的 Repository access 有 esp32-c3-adblock。\n\n' + detail };
  return { key: 'http' + r.code, title: 'GitHub 回應 ' + r.code, msg: '叫 GitHub 執行時出錯，下次會再試。\n\n' + detail };
}

function runs_() {
  const r = gh_('get', '/actions/workflows/' + WORKFLOW + '/runs?per_page=20');
  if (r.code !== 200) return null;
  return JSON.parse(r.text).workflow_runs || [];
}

// 呼叫 GitHub API；網路錯誤、5xx、流量限制最多試 3 次
function gh_(method, path, body) {
  const opt = {
    method: method,
    muteHttpExceptions: true,
    headers: { Authorization: 'Bearer ' + token_(), Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' }
  };
  if (body) { opt.contentType = 'application/json'; opt.payload = JSON.stringify(body); }
  let last = '';
  for (let i = 0; i < 3; i++) {
    if (i) {
      if (Date.now() - START > 150000) break;
      Utilities.sleep(i * 10000);
    }
    try {
      const res = UrlFetchApp.fetch(API + path, opt);
      const code = res.getResponseCode();
      const text = res.getContentText() || '';
      const h = lower_(res.getAllHeaders());
      const limited = code === 429 || (code === 403 && (h['x-ratelimit-remaining'] === '0' || /rate limit/i.test(text)));
      if (code < 500 && !limited) return { code: code, text: text, expires: h['github-authentication-token-expiration'] };
      last = 'GitHub 回應 ' + code + (limited ? '（流量限制）' : '');
    } catch (e) {
      last = '連不上 GitHub：' + e.message;
    }
  }
  return { code: 0, temporary: true, text: last };
}

// ===== 通知 =====

function problem_(key, title, msg) {
  const p = PropertiesService.getScriptProperties();
  const now = Date.now();
  console.error(title + '：' + msg);
  if (p.getProperty('alertKey') === key && now - Number(p.getProperty('alertAt') || 0) < 24 * HOUR) return;
  mail_(title, msg);
  p.setProperties({ alertKey: key, alertAt: String(now) });
}

function resolved_() {
  const p = PropertiesService.getScriptProperties();
  if (!p.getProperty('alertKey')) return;
  p.deleteProperty('alertKey');
  p.deleteProperty('alertAt');
  mail_('已恢復', '已恢復正常，GitHub 又開始定時產生清單。\n\nGitHub 執行紀錄：' + ACTIONS_URL);
}

function checkExpiry_(expires) {
  if (!expires) return;   // 不過期的通行碼沒有這個資訊
  const t = Date.parse(expires) || Date.parse(expires.replace(' UTC', 'Z').replace(' ', 'T'));
  if (!t) return;
  const days = Math.floor((t - Date.now()) / (24 * HOUR));
  if (days > EXPIRY_WARN_DAYS) return;
  const p = PropertiesService.getScriptProperties();
  if (Date.now() - Number(p.getProperty('expiryAt') || 0) < 24 * HOUR) return;
  p.setProperty('expiryAt', String(Date.now()));
  mail_('GitHub 通行碼 ' + Math.max(days, 0) + ' 天後到期',
    '通行碼會在 ' + fmt_(t) + ' 到期，到期後就不能叫 GitHub 執行。\n' + fixToken_());
}

function mail_(subject, body) {
  MailApp.sendEmail(email_(), '[ESP32 清單] ' + subject, body + '\n\n—\n' +
    '這封信由 Apps Script「' + NAME + '」自動寄出。同一個問題 24 小時最多寄一封，恢復時會再寄一封。\n' +
    'ESP32 會繼續用手上的清單，上網不受影響。\n' +
    'Apps Script 執行紀錄：https://script.google.com/home/projects/' + ScriptApp.getScriptId() + '/executions');
}

function fixToken_() {
  return '處理方式：\n' +
    '  1. 開 ' + TOKENS_URL + '\n' +
    '  2. 點這把通行碼 → Regenerate token，到期日選 No expiration → 複製\n' +
    '     （清單裡已經沒有這把：按 Generate new token，Repository access 只選 esp32-c3-adblock，\n' +
    '       Permissions → Actions 選 Read and write，到期日選 No expiration）\n' +
    '  3. 開 Apps Script 專案，把新的通行碼貼到 TOKEN 那一行的引號裡，按 Ctrl+S\n' +
    '  不用重跑 setup，30 分鐘內會自己恢復，恢復時會再寄一封信。\n';
}

// ===== 小工具 =====

// 程式碼裡有貼就用程式碼的（並存一份），沒有就用之前存的
function token_() {
  const p = PropertiesService.getScriptProperties();
  const c = String(TOKEN || '').trim();
  if (c && c !== PLACEHOLDER) {
    if (p.getProperty('token') !== c) p.setProperty('token', c);
    return c;
  }
  return p.getProperty('token') || '';
}

function ensureTriggers_() {
  const want = { runBlocklist: false, dailyCheck: false };
  ScriptApp.getProjectTriggers().forEach(function (t) {
    const f = t.getHandlerFunction();
    if (!(f in want) || want[f]) ScriptApp.deleteTrigger(t);   // 不認得的或重複的
    else want[f] = true;
  });
  if (!want.runBlocklist) ScriptApp.newTrigger('runBlocklist').timeBased().everyMinutes(EVERY_MIN).create();
  if (!want.dailyCheck) ScriptApp.newTrigger('dailyCheck').timeBased().everyDays(1).atHour(9).create();
}

function email_() { return Session.getEffectiveUser().getEmail(); }
function lower_(h) { const o = {}; Object.keys(h || {}).forEach(function (k) { o[k.toLowerCase()] = String(h[k]); }); return o; }
function fmt_(t) { return Utilities.formatDate(new Date(t), 'Asia/Taipei', 'MM-dd HH:mm'); }
function when_(v) { return v ? fmt_(Number(v)) : '還沒有'; }
