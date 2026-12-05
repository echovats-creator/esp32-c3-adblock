// Tests tools/gas_dispatch.gs (the Google Apps Script timer) without Google or GitHub:
// Apps Script services (triggers, properties, mail, clock) and the GitHub API are mocked,
// and each scenario runs the script the way Google would (a fresh global scope per execution).
// usage: node tools/test_gas_dispatch.js            (build.yml runs this on every push)
//        node tools/test_gas_dispatch.js <other.gs>
const fs = require('fs'), vm = require('vm'), assert = require('assert'), path = require('path');
const SRC = fs.readFileSync(process.argv[2] || path.join(__dirname, 'gas_dispatch.gs'), 'utf8');
const H = 3600e3, M = 60e3;

function world() {
  const w = { clock: Date.parse('2026-12-06T00:00:00Z'), props: {}, triggers: [], mails: [], calls: [], logs: [],
    gh: { dispatch: 204, wf: 'active', enable: 204, runs: [], runsCode: 200, expires: null, throwNet: false } };
  w.exec = function (fn, token) {
    const FakeDate = class extends Date { static now() { return w.clock; } };
    const T = (o) => Object.assign({ getHandlerFunction() { return o.fn; } }, o);
    const ctx = {
      Date: FakeDate, JSON, Object, String, Number, Math, Error,
      console: { log: (m) => w.logs.push('LOG ' + m), warn: (m) => w.logs.push('WARN ' + m), error: (m) => w.logs.push('ERR ' + m) },
      PropertiesService: { getScriptProperties: () => ({
        getProperty: (k) => (k in w.props ? w.props[k] : null),
        setProperty: (k, v) => { w.props[k] = String(v); },
        setProperties: (o) => Object.keys(o).forEach((k) => { w.props[k] = String(o[k]); }),
        deleteProperty: (k) => { delete w.props[k]; } }) },
      ScriptApp: {
        getProjectTriggers: () => w.triggers.slice(),
        deleteTrigger: (t) => { w.triggers = w.triggers.filter((x) => x !== t); },
        getScriptId: () => 'SCRIPTID',
        newTrigger: (fn) => { const o = { fn }; const b = {
          timeBased: () => b, everyMinutes: (n) => { o.every = n + 'm'; return b; }, everyDays: (n) => { o.every = n + 'd'; return b; },
          atHour: (h) => { o.hour = h; return b; }, create: () => { const t = T(o); w.triggers.push(t); return t; } }; return b; } },
      MailApp: { sendEmail: (to, s, b) => w.mails.push({ to, s, b }) },
      Session: { getEffectiveUser: () => ({ getEmail: () => 'me@example.com' }) },
      Utilities: { sleep: (ms) => { w.clock += ms; }, formatDate: (d) => d.toISOString().slice(5, 16).replace('T', ' ') },
      LockService: { getScriptLock: () => ({ tryLock: () => true, releaseLock() {} }) },
      UrlFetchApp: { fetch: (url, opt) => {
        const path = url.replace('https://api.github.com/repos/echovats-creator/esp32-c3-adblock', '');
        w.calls.push(opt.method.toUpperCase() + ' ' + path);
        assert(opt.headers.Authorization.startsWith('Bearer '));
        if (w.gh.throwNet) throw new Error('Address unavailable');
        let code = 404, text = '{"message":"Not Found"}', hdr = {};
        if (path.endsWith('/dispatches')) {
          code = typeof w.gh.dispatch === 'function' ? w.gh.dispatch() : w.gh.dispatch; text = code === 204 ? '' : '{"message":"x"}';
          if (code === 204 && w.gh.wf !== 'active') { code = 422; text = '{"message":"Cannot trigger a \'workflow_dispatch\' on a disabled workflow"}'; }
          if (code === 204) w.gh.runs.unshift({ status: 'queued', conclusion: null, created_at: new Date(w.clock).toISOString(), event: 'workflow_dispatch' });
        } else if (path.endsWith('/enable')) { code = w.gh.enable; if (code === 204) w.gh.wf = 'active'; text = ''; }
        else if (path.indexOf('/runs') >= 0) { code = w.gh.runsCode; text = JSON.stringify({ workflow_runs: w.gh.runs }); }
        else if (path.endsWith('/actions/workflows/blocklist.yml')) { code = 200; text = JSON.stringify({ state: w.gh.wf }); }
        if (code === 403 && w.gh.rateLimited) hdr['X-RateLimit-Remaining'] = '0';
        if (w.gh.expires) hdr['GitHub-Authentication-Token-Expiration'] = w.gh.expires;
        return { getResponseCode: () => code, getContentText: () => text, getAllHeaders: () => hdr };
      } },
    };
    const src = token === undefined ? SRC.replace("const TOKEN = '把通行碼貼在這裡';", "const TOKEN = 'github_pat_TEST';")
      : SRC.replace("const TOKEN = '把通行碼貼在這裡';", "const TOKEN = '" + token + "';");
    vm.createContext(ctx);
    vm.runInContext(src + '\n;this.__f = ' + fn + ';', ctx);
    return ctx.__f();
  };
  // let queued runs finish (as GitHub would) with the given conclusion
  w.finish = (conclusion) => w.gh.runs.forEach((r) => { if (r.status !== 'completed') { r.status = 'completed'; r.conclusion = conclusion; } });
  w.tick = (ms, conclusion = 'success') => { w.clock += ms; w.finish(conclusion); };
  w.subjects = () => w.mails.map((m) => m.s);
  return w;
}
const ok = (name) => console.log('PASS ' + name);

// 1 setup without token -> clear error, nothing created
{ const w = world(); assert.throws(() => w.exec('setup', '把通行碼貼在這裡'), /還沒貼通行碼/); assert.equal(w.triggers.length, 0); ok('setup without token throws'); }

// 2 setup: two triggers, one dispatch, confirmation mail, token saved; later code without token still works
{ const w = world(); w.triggers.push({ getHandlerFunction: () => 'old' });
  w.exec('setup');
  assert.deepEqual(w.triggers.map((t) => t.fn + ':' + t.every).sort(), ['dailyCheck:1d', 'runBlocklist:30m']);
  assert.equal(w.calls.filter((c) => c.endsWith('/dispatches')).length, 1);
  assert.deepEqual(w.subjects(), ['[ESP32 清單] 設定完成']);
  assert.equal(w.props.token, 'github_pat_TEST');
  w.tick(30 * M); w.exec('runBlocklist', '把通行碼貼在這裡');
  assert.equal(w.calls.filter((c) => c.endsWith('/dispatches')).length, 2, 'token from properties');
  ok('setup + token persisted'); }

// 3 normal runs for a day: 48 dispatches, no mail
{ const w = world(); w.exec('setup'); w.mails = [];
  for (let i = 0; i < 48; i++) { w.tick(30 * M); w.exec('runBlocklist'); }
  assert.equal(w.mails.length, 0); assert.equal(w.calls.filter((c) => c.endsWith('/dispatches')).length, 49); ok('48 normal runs, no mail'); }

// 4 token revoked: one mail per 24 h, then recovery mail once fixed
{ const w = world(); w.exec('setup'); w.mails = [];
  w.gh.dispatch = 401; w.gh.runsCode = 401;
  for (let i = 0; i < 10; i++) { w.tick(30 * M); w.exec('runBlocklist'); }
  assert.deepEqual(w.subjects(), ['[ESP32 清單] GitHub 通行碼失效']);
  assert(/Regenerate token/.test(w.mails[0].b) && /No expiration/.test(w.mails[0].b));
  w.tick(20 * H); w.exec('runBlocklist'); assert.equal(w.mails.length, 2, 'reminder after 24h');
  w.gh.dispatch = 204; w.gh.runsCode = 200; w.tick(30 * M); w.exec('runBlocklist');
  assert.equal(w.subjects().pop(), '[ESP32 清單] 已恢復'); w.tick(30 * M); w.exec('runBlocklist'); assert.equal(w.mails.length, 3);
  ok('401 -> one mail/24h, recovery mail'); }

// 5 workflow disabled for inactivity -> auto re-enable + dispatch, no mail
{ const w = world(); w.exec('setup'); w.mails = []; w.gh.wf = 'disabled_inactivity';
  w.tick(30 * M); w.exec('runBlocklist');
  assert.equal(w.gh.wf, 'active'); assert(w.calls.includes('PUT /actions/workflows/blocklist.yml/enable'));
  assert.equal(w.gh.runs[0].status, 'queued'); assert.equal(w.mails.length, 0); ok('disabled_inactivity -> re-enabled'); }

// 6 disabled manually = paused: no enable, no mail, also no stale alarm for days
{ const w = world(); w.exec('setup'); w.mails = []; w.finish('success'); w.gh.wf = 'disabled_manually';
  for (let i = 0; i < 100; i++) { w.tick(30 * M); w.exec('runBlocklist'); }
  assert(!w.calls.some((c) => c.endsWith('/enable'))); assert.equal(w.mails.length, 0);
  w.gh.wf = 'active'; for (let i = 0; i < 6; i++) { w.tick(30 * M); w.exec('runBlocklist'); }
  assert.equal(w.mails.length, 0, 'no stale mail right after resuming'); ok('disabled_manually -> paused quietly, resumes quietly'); }

// 7 GitHub/network down: no mail before 6 h, one mail after, recovery after
{ const w = world(); w.exec('setup'); w.mails = []; w.finish('success'); w.gh.throwNet = true;
  for (let i = 0; i < 11; i++) { w.tick(30 * M); w.exec('runBlocklist'); }
  assert.equal(w.mails.length, 0, 'quiet for <6h');
  for (let i = 0; i < 3; i++) { w.tick(30 * M); w.exec('runBlocklist'); }
  assert.deepEqual(w.subjects(), ['[ESP32 清單] 連不上 GitHub']);
  w.gh.throwNet = false; w.tick(30 * M); w.exec('runBlocklist'); assert.equal(w.subjects().pop(), '[ESP32 清單] 已恢復');
  ok('network outage -> mail after 6h, recovery'); }

// 8 retries stay under the 6-minute execution limit
{ const w = world(); w.exec('setup'); w.gh.throwNet = true; const t0 = w.clock; w.tick(30 * M); const t1 = w.clock;
  w.exec('runBlocklist'); assert(w.clock - t1 < 4 * M, 'took ' + (w.clock - t1) / 1000 + ' s'); ok('retry time bounded (' + (w.clock - t1) / 1000 + ' s of sleeps)'); }

// 9 runs keep failing -> back off to every 3 h; stale mail after 12 h; recovery when a run succeeds
{ const w = world(); w.exec('setup'); w.mails = []; w.finish('success');
  for (let i = 0; i < 2; i++) { w.tick(30 * M, 'failure'); w.exec('runBlocklist'); }
  w.tick(30 * M, 'failure'); const before = w.calls.filter((c) => c.endsWith('/dispatches')).length;
  for (let i = 0; i < 5; i++) { w.exec('runBlocklist'); w.tick(30 * M, 'failure'); }
  const during = w.calls.filter((c) => c.endsWith('/dispatches')).length - before;
  assert(during <= 1, 'dispatches during 2.5h backoff: ' + during);
  for (let i = 0; i < 24; i++) { w.tick(30 * M, 'failure'); w.exec('runBlocklist'); }
  const d = w.calls.filter((c) => c.endsWith('/dispatches')).length;
  assert(d < 12, 'total dispatches over ~15h of failures: ' + d);
  assert.deepEqual(w.subjects(), ['[ESP32 清單] 12 小時沒有成功產生清單']);
  assert(/Build 紅色/.test(w.mails[0].b));
  for (let i = 0; i < 8; i++) { w.tick(30 * M, 'success'); w.exec('runBlocklist'); }
  assert.equal(w.subjects().pop(), '[ESP32 清單] 已恢復');
  ok('failures -> backoff (' + d + ' dispatches/15h), stale mail, recovery'); }

// 10 previous run still going -> skip
{ const w = world(); w.exec('setup'); w.tick(10 * M, null); w.gh.runs[0].status = 'in_progress'; const n = w.calls.length;
  w.exec('runBlocklist'); assert(!w.calls.slice(n).some((c) => c.endsWith('/dispatches'))); ok('busy -> skip'); }

// 11 trigger deleted / duplicated -> repaired by the next run or dailyCheck
{ const w = world(); w.exec('setup');
  w.triggers = w.triggers.filter((t) => t.fn !== 'runBlocklist'); w.exec('dailyCheck');
  assert.deepEqual(w.triggers.map((t) => t.fn).sort(), ['dailyCheck', 'runBlocklist']);
  w.exec('setup'); w.triggers.push(Object.assign({ getHandlerFunction: () => 'runBlocklist' }, { fn: 'runBlocklist' }));
  w.tick(30 * M); w.exec('runBlocklist'); assert.equal(w.triggers.filter((t) => t.fn === 'runBlocklist').length, 1);
  ok('triggers repaired'); }

// 12 token with an expiry date -> warning mail within 14 days, once a day
{ const w = world(); w.exec('setup'); w.mails = [];
  w.gh.expires = new Date(w.clock + 10 * 24 * H).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  for (let i = 0; i < 4; i++) { w.tick(30 * M); w.exec('runBlocklist'); }
  assert.deepEqual(w.subjects(), ['[ESP32 清單] GitHub 通行碼 9 天後到期']); ok('expiry warning'); }

// 13 token without repo/Actions permission -> 403 mail; rate limit 403 is treated as temporary
{ const w = world(); w.exec('setup'); w.mails = []; w.finish('success'); w.gh.dispatch = 403;
  w.tick(30 * M); w.exec('runBlocklist'); assert.deepEqual(w.subjects(), ['[ESP32 清單] GitHub 通行碼權限不夠']);
  const v = world(); v.exec('setup'); v.mails = []; v.finish('success'); v.gh.dispatch = 403; v.gh.rateLimited = true;
  v.tick(30 * M); v.exec('runBlocklist'); assert.equal(v.mails.length, 0); ok('403 permission vs rate limit'); }

// 14 status() runs
{ const w = world(); w.exec('setup'); w.finish('success'); w.logs = []; w.exec('status'); assert(w.logs.some((l) => /上次成功叫 GitHub/.test(l))); ok('status()'); }
console.log('all passed');
