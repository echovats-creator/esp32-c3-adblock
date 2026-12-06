#pragma once
// Dashboard HTML for the C3 AdBlocker web UI, kept in its own header so the
// Arduino IDE preprocessor doesn't choke on the inlined markup (issue #6).
// UI text is Traditional Chinese (UTF-8); serial logs stay English.

const char PAGE[] PROGMEM = R"HTML(<!doctype html><html lang=zh-Hant><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>C3 廣告封鎖器</title><style>
body{font:14px system-ui,"Microsoft JhengHei","PingFang TC",sans-serif;margin:0;background:#0d1117;color:#c9d1d9}
header{background:#161b22;padding:14px 18px;border-bottom:1px solid #30363d}
h1{margin:0;font-size:18px}h1 span{color:#3fb950}.wrap{padding:16px;max-width:1000px;margin:auto}
.cards{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:16px}
.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:12px 16px;flex:1;min-width:120px}
.card .v{font-size:22px;font-weight:600}.card .l{color:#8b949e;font-size:12px}
table{width:100%;border-collapse:collapse;background:#161b22;border-radius:8px;overflow:hidden;margin-bottom:18px}
th,td{padding:8px 10px;text-align:left;border-bottom:1px solid #21262d;font-size:13px}
th{background:#21262d;color:#8b949e}tr:hover td{background:#1c2128}
.b{color:#f85149}.a{color:#3fb950}.tag{background:#30363d;border-radius:4px;padding:1px 6px;font-size:11px}
button{background:#21262d;color:#c9d1d9;border:1px solid #30363d;border-radius:5px;padding:4px 9px;cursor:pointer}
button:hover{background:#30363d}.ban{color:#f85149}input{background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:5px;padding:6px}
h2{font-size:14px;color:#8b949e;margin:18px 0 8px}
</style></head><body>
<header><h1>🛡️ C3 廣告封鎖器 <span id=host></span></h1></header><div class=wrap>
<div id=credwarn style="display:none;background:#3b1d1d;border:1px solid #f85149;color:#ffb3ae;border-radius:8px;padding:10px 14px;margin-bottom:14px;font-size:13px">
⚠️ <b>仍在使用預設密碼。</b><code>secrets.h</code> 裡的 WEB_PASS／OTA_PASS 還是範本值，任何人都能在公開的原始碼裡看到。請改成你自己的密碼後重新燒錄。
</div>
<div id=listwarn style="display:none;background:#3b2a12;border:1px solid #f0883e;color:#ffd8a8;border-radius:8px;padding:10px 14px;margin-bottom:14px;font-size:13px"></div>
<div id=blockbar style="display:flex;align-items:center;gap:12px;margin-bottom:14px;padding:12px 14px;background:#161b22;border:1px solid #30363d;border-radius:8px">
<span id=blockdot style=font-size:20px>🛡️</span><b id=blockstate style=flex:1 data-on=1>封鎖中</b>
<select id=pausedur style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:5px;padding:5px"><option value=30>30 秒</option><option value=300 selected>5 分鐘</option><option value=1800>30 分鐘</option><option value=0>直到我手動恢復</option></select>
<button id=pausebtn onclick=togglePause()>暫停</button></div>
<div class=cards id=sys></div>
<div id=diag style="color:#8b949e;font-size:12px;margin:-6px 0 16px"></div>
<h2>裝置</h2><table id=ct><thead><tr><th>裝置 IP</th><th>MAC</th><th>已封鎖</th><th>已放行</th><th title="這台裝置最後一次來查詢網址是多久以前。超過 10 分鐘變灰：裝置可能在睡眠，或暫時改用了別的 DNS">最後查詢</th><th title="查詢太多被暫時不回應的次數">限流</th><th></th></tr></thead><tbody></tbody></table>
<h2>最近查詢</h2>
<div style=margin-bottom:8px><button onclick=loadLog()>載入／重新整理</button>
<select id=lf onchange=drawLog() style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:5px;padding:5px"><option value=a>全部</option><option value=b>只看封鎖</option><option value=o>只看放行</option></select>
<input id=lq placeholder="篩選網域或 IP" size=16 oninput=drawLog()>
<label style=color:#8b949e><input type=checkbox id=lg onchange=drawLog()> 合併相同網域</label> <span id=lmsg style=color:#8b949e></span></div>
<div style="color:#8b949e;font-size:12px;margin-bottom:8px">只存在裝置記憶體（最近 100 筆，重開機就清空），需要登入才看得到。看到廣告網域沒被擋就按「封鎖」；網站或 App 被誤擋就按「放行」，約 1 分鐘內生效（手機、電腦會先用完自己的快取）。</div>
<table id=lt style=display:none><thead><tr><th>時間</th><th>裝置</th><th>網域</th><th>結果</th><th></th></tr></thead><tbody></tbody></table>
<h2>熱門網域（開機以來）</h2>
<div style=margin-bottom:8px><button onclick=loadTop()>載入／重新整理</button> <span id=tmsg style=color:#8b949e></span></div>
<div style="color:#8b949e;font-size:12px;margin-bottom:8px">「放行最多」裡如果有廣告或追蹤網域就按「封鎖」；「封鎖最多」裡如果有你需要的服務就按「放行」。次數為約略值，重開機歸零。</div>
<div id=topw style="display:none;gap:12px;flex-wrap:wrap;align-items:flex-start">
<table id=ta style="flex:1;min-width:300px"><thead><tr><th>放行最多</th><th>次數</th><th></th></tr></thead><tbody></tbody></table>
<table id=tb style="flex:1;min-width:300px"><thead><tr><th>封鎖最多</th><th>次數</th><th></th></tr></thead><tbody></tbody></table></div>
<h2>自訂封鎖網域</h2>
<div style=margin-bottom:8px><input id=dom placeholder="ads.example.com" size=30 onkeydown="if(event.key=='Enter')addDom()"> <button onclick=addDom()>封鎖這個網域</button></div>
<table id=cl><tbody></tbody></table>
<h2>白名單（永遠放行）</h2>
<div style=margin-bottom:8px><input id=alw placeholder="shop.example.com" size=30 onkeydown="if(event.key=='Enter')addAllow()"> <button onclick=addAllow()>加入白名單</button></div>
<div style="color:#8b949e;font-size:12px;margin-bottom:8px">網站或 App 被誤擋時加在這裡，連同子網域一起放行，立即生效</div>
<table id=al><tbody></tbody></table>
<h2>封鎖清單 &mdash; 上傳</h2>
<form id=upf style=margin-bottom:6px><input type=file id=blf accept=.bin><button>上傳封鎖清單</button> <span id=upmsg style=color:#8b949e></span></form>
<div style="color:#8b949e;font-size:12px;margin-bottom:18px">先用 <code>tools/build_blocklist.py</code> 產生 <code>blocklist.bin</code>，再從這裡上傳，不需要接 USB</div>
<h2>封鎖清單 &mdash; 遠端自動更新</h2>
<div style=margin-bottom:6px><input id=uurl placeholder="https://host/blocklist.bin" size=40> 每天 <input id=uat type=time value="05:17"> 下載（清空時間則改成每 <input id=uiv size=2 value=24> 小時檢查；設 1 = 每 15 分鐘檢查一次，清單有變才下載）
<button onclick=saveUpd()>儲存</button> <button onclick=fetchNow()>立即下載</button></div>
<div style="color:#8b949e;font-size:12px;margin-bottom:6px">裝置會定期下載預先產生好的 <code>blocklist.bin</code>（例如 GitHub release 的檔案）。上次結果：<span id=ustat>&mdash;</span></div>
<div style="color:#8b949e;font-size:12px;margin-bottom:18px">雲端設定（GitHub 專案裡的 <code>cloud_settings.txt</code>，檢查清單時一起檢查）：<span id=cstat>&mdash;</span></div>
<div id=fwsec style=display:none>
<h2>韌體 &mdash; 無線更新 (OTA)</h2>
<form id=fwf style=margin-bottom:6px><input type=file id=fwb accept=.bin><button>更新韌體</button> <span id=fwmsg style=color:#8b949e></span></form>
<div style="color:#8b949e;font-size:12px;margin-bottom:18px">上傳 <code>.pio/build/c3/firmware.bin</code>，驗證通過後裝置會自動重開機</div>
</div>
<h2>上游 DNS &mdash; 轉發目標</h2>
<div style=margin-bottom:6px><input id=dnsip placeholder="1.1.1.2" size=18>
<button onclick=saveDns()>儲存</button> <button onclick="presetDns('9.9.9.9')">Quad9</button> <button onclick="presetDns('94.140.14.14')">AdGuard</button> <button onclick="dnsMode('router')">使用路由器的 DNS</button> <button onclick="dnsMode('reset')">預設（Cloudflare 1.1.1.2）</button> <span id=dnsmsg style=color:#8b949e></span></div>
<div style="color:#8b949e;font-size:12px;margin-bottom:18px">沒被封鎖的查詢會轉給這個 DNS。預設的 Cloudflare 1.1.1.2 在台灣最快，也會擋惡意網站；連續沒回應時會自動改用備援（預設 → Quad9；自訂或路由器 → 內建），30 分鐘後再試回原本的。如果這台是 Pi-hole／AdGuard 的<i>備援</i>，請保留預設值。</div>
<h2>設定備份</h2>
<div style=margin-bottom:6px><button onclick=dlBackup()>下載備份</button> <button onclick=rsf.click()>從備份還原…</button><input type=file id=rsf accept=.txt style=display:none> <span id=bkmsg style=color:#8b949e></span></div>
<div style="color:#8b949e;font-size:12px;margin-bottom:18px">包含自訂封鎖、白名單（標「雲端」的除外，那些由雲端設定提供）、封鎖的裝置、上游 DNS 和遠端更新網址。重新燒錄檔案系統會清掉這些設定，燒錄前先下載備份。</div>
<h2>WIFI</h2>
<div style=margin-bottom:18px><button onclick="if(confirm('要清除已儲存的 WiFi 並重新開機進入設定模式嗎？'))forgetWifi()">清除 WiFi 設定</button></div>
</div><script>
function fmt(n){return Number(n||0).toLocaleString()}
function since(s){return s==null?'—':s<60?'剛剛':s<3600?Math.floor(s/60)+' 分前':s<86400?Math.floor(s/3600)+' 小時前':Math.floor(s/86400)+' 天前'}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
const CLOUD='<span style=color:#8b949e title="雲端設定的項目：要在 GitHub 專案的 cloud_settings.txt 改">雲端</span>';
const CS=[[1,'自訂封鎖'],[2,'白名單'],[4,'上游 DNS'],[8,'更新時間'],[16,'暫停']];
// A plain <img>/<form> CSRF can't set a custom header, only same-origin fetch()
// can — so requiring this on every mutating request blocks drive-by CSRF even
// though the server can't otherwise tell a forged request from a real one over
// plain HTTP Basic Auth (browsers auto-replay cached Basic Auth cross-origin).
const CSRF_HDRS={'X-Requested-With':'c3-adblock'}
const DNS_SRC={'built-in':'內建預設（Cloudflare 1.1.1.2）','built-in (failover)':'⚠️ 主要 DNS 沒回應，暫用備援 Quad9','router (dhcp)':'路由器（DHCP）','router (gateway)':'路由器（閘道）','custom':'自訂','failover':'⚠️ 設定的 DNS 沒回應，暫用內建 Cloudflare'}
let loading=false;
async function chk(r){if(!r.ok)alert('✗ '+await r.text());return load()}
function togglePause(){fetch(blockstate.dataset.on=='1'?'/pause?s='+pausedur.value:'/resume',{headers:CSRF_HDRS}).then(load);}
async function load(){if(loading)return;loading=true;try{
let r=await fetch('/stats.json');if(!r.ok)return;let s=await r.json();
host.textContent='@ '+s.ip;
credwarn.style.display=s.defcreds?'block':'none';
fwsec.style.display=s.ota?'':'none';
let on=s.blocking!==false;blockstate.dataset.on=on?'1':'0';
blockdot.textContent=on?'🛡️':'⏸️';blockbar.style.borderColor=on?'#30363d':'#f0883e';
blockstate.textContent=on?'封鎖中':(s.resumeIn>0?'已暫停，'+s.resumeIn+' 秒後自動恢復':'已暫停');
pausebtn.textContent=on?'暫停':'恢復';pausedur.style.display=on?'':'none';
let hits=(s.cacheHits||0)+(s.cacheStale||0),hitPct=hits+s.cacheMisses?Math.round(100*hits/(hits+s.cacheMisses)):0;
sys.innerHTML=[['累計封鎖',fmt(s.blocked),'b'],['累計放行',fmt(s.allowed),'a'],['封鎖清單',fmt(s.domains)+' 個網域',''],
['CNAME / DoH 攔截',fmt(s.cnameBlocked)+' / '+fmt(s.bypassBlocked),'b'],
['快取命中率',hitPct+'% ('+(s.cacheUsed||0)+'/'+(s.cacheSlots||0)+')','a'],['裝置數',s.clients.length,''],['WiFi 訊號',s.rssi+' dBm',''],['溫度',s.temp+' °C',''],
['可用記憶體',Math.round(s.heap/1024)+' KB',''],['運行時間',esc(s.uptime),'']]
.map(c=>`<div class=card><div class="v ${c[2]}">${c[1]}</div><div class=l>${c[0]}</div></div>`).join('');
diag.textContent='上次啟動：'+(s.reset||'—')+' · 最大連續記憶體：'+Math.round((s.maxBlock||0)/1024)+' KB · 轉發佇列：'+(s.pending||0)+'（逾時 '+fmt(s.upTimeouts)+'／丟棄 '+fmt(s.upDropped)+'／太慢改問備用 '+fmt(s.upHedged)+'，備用先回 '+fmt(s.upHedgeWins)+'） · 接收佇列滿 '+fmt(s.rxOverflow)+' · 送出失敗 '+fmt(s.txFail)+' · 過期快取先用 '+fmt(s.cacheStale)+' · 限流未回應 '+fmt(s.upLimited)+' · 裝置時間 '+(s.time||'未校時');
ct.tBodies[0].innerHTML=s.clients.sort((a,b)=>(b.blocked+b.allowed)-(a.blocked+a.allowed)).map(c=>
`<tr><td>${c.ip}${c.banned?' <span class=tag style=color:#f85149>已封鎖</span>':''}</td><td>${c.mac}</td>
<td class=b>${fmt(c.blocked)}</td><td class=a>${fmt(c.allowed)}</td><td${c.idle>=600?' style=color:#8b949e':''}>${since(c.idle)}</td><td${c.limited?' style=color:#f0883e':''}>${c.limited?fmt(c.limited):'—'}</td>
<td><button class=ban data-ip="${c.ip}">${c.banned?'解除封鎖':'封鎖裝置'}</button></td></tr>`).join('');
const cn=s.customLocal??s.custom.length,an=s.allowLocal??(s.allow||[]).length;
cl.tBodies[0].innerHTML=s.custom.map((d,i)=>`<tr><td>${esc(d)}</td><td style=text-align:right>${i<cn?`<button class=rmbtn data-d="${esc(d)}">移除</button>`:CLOUD}</td></tr>`).join('')||'<tr><td style=color:#8b949e>目前沒有</td></tr>';
al.tBodies[0].innerHTML=(s.allow||[]).map((d,i)=>`<tr><td class=a>${esc(d)}</td><td style=text-align:right>${i<an?`<button class=unalw data-d="${esc(d)}">移除</button>`:CLOUD}</td></tr>`).join('')||'<tr><td style=color:#8b949e>目前沒有</td></tr>';
if(document.activeElement!=uurl)uurl.value=s.upurl||'';
if(document.activeElement!=uiv)uiv.value=s.upiv||24;
if(document.activeElement!=uat)uat.value=s.upat||'';
if(document.activeElement!=dnsip)dnsip.value=s.dns||'';
dnsmsg.textContent=DNS_SRC[s.dnsSource]||s.dnsSource||'';
const fd=t=>{if(!t)return '未知';let d=new Date(t*1000);return (d.getMonth()+1)+'/'+d.getDate()+' '+String(d.getHours()).padStart(2,'0')+':'+String(d.getMinutes()).padStart(2,'0')};
ustat.textContent=(s.upstat||'—')+' · 清單內容最後變動 '+fd(s.listChanged)+' · 最後檢查 '+fd(s.listChecked);
const sec=CS.filter(c=>s.cloudSecs&c[0]).map(c=>c[1]);
cstat.textContent=(s.cloudVer?'版本 '+s.cloudVer+'，'+fd(s.cloudAt)+' 套用'+(sec.length?'，管理：'+sec.join('、'):'')
+(s.cloudSecs&12?'（這頁改的上游 DNS／更新時間，雲端設定下次變動時會改回雲端的值）':'')
+(s.cloudFull?' · ⚠️ '+s.cloudFull+' 筆放不下（清單最多 200 筆）':'')+(s.cloudBad?' · ⚠️ '+s.cloudBad+' 項無效，已略過':''):'尚未收到')
+' · 最後檢查 '+fd(s.cloudChk)+(s.cloudErr?' · ⚠️ '+s.cloudErr:'');
let staleD=(s.now&&s.listChanged)?Math.floor((s.now-s.listChanged)/86400):-1,failed=s.upurl&&/^(已拒絕|下載失敗|無法)/.test(s.upstat||'');
if(s.upurl&&(staleD>=2||failed)){listwarn.style.display='block';listwarn.innerHTML='⚠️ '+(staleD>=2?'<b>封鎖清單已經 '+staleD+' 天沒有新內容。</b>雲端（GitHub）可能沒有產生新清單，請到 GitHub 專案的 Actions 頁面查看。':'')+(failed?' 最近一次下載：'+esc(s.upstat):'')}
else listwarn.style.display='none';
}finally{loading=false}}
function addDom(){let d=dom.value.trim();if(d){fetch('/addblock?d='+encodeURIComponent(d),{headers:CSRF_HDRS}).then(r=>{if(r.ok)dom.value='';return chk(r)})}}
ct.addEventListener('click',e=>{if(e.target.classList.contains('ban'))fetch('/ban?ip='+e.target.dataset.ip,{headers:CSRF_HDRS}).then(chk)});
cl.addEventListener('click',e=>{if(e.target.classList.contains('rmbtn'))fetch('/unblock?d='+encodeURIComponent(e.target.dataset.d),{headers:CSRF_HDRS}).then(load)});
function addAllow(){let d=alw.value.trim();if(d){fetch('/allow?d='+encodeURIComponent(d),{headers:CSRF_HDRS}).then(r=>{if(r.ok)alw.value='';return chk(r)})}}
al.addEventListener('click',e=>{if(e.target.classList.contains('unalw'))fetch('/unallow?d='+encodeURIComponent(e.target.dataset.d),{headers:CSRF_HDRS}).then(load)});
function saveUpd(){fetch('/setupdate?u='+encodeURIComponent(uurl.value.trim())+'&h='+(parseInt(uiv.value)||24)+'&at='+encodeURIComponent(uat.value),{headers:CSRF_HDRS}).then(load)}
function fetchNow(){ustat.textContent='下載中...';fetch('/fetchnow',{headers:CSRF_HDRS}).then(r=>r.text()).then(t=>{ustat.textContent=t;load()})}
function forgetWifi(){fetch('/forgetwifi',{headers:CSRF_HDRS}).then(r=>r.text()).then(t=>alert(t))}
function saveDns(){let v=dnsip.value.trim();if(!v)return;fetch('/setdns?ip='+encodeURIComponent(v),{headers:CSRF_HDRS}).then(chk)}
function presetDns(ip){dnsip.value=ip;saveDns()}
function dnsMode(m){fetch('/setdns?'+m+'=1',{headers:CSRF_HDRS}).then(load)}
fwf.onsubmit=async e=>{e.preventDefault();let f=fwb.files[0];if(!f)return;fwmsg.textContent='更新中 '+(f.size/1048576).toFixed(2)+' MB...';
let fd=new FormData();fd.append('f',f);
try{let r=await fetch('/update',{method:'POST',headers:CSRF_HDRS,body:fd});fwmsg.textContent=r.ok?'✓ 重新開機中，約 15 秒後重連':'✗ '+await r.text();}
catch(_){fwmsg.textContent='✓ 重新開機中，約 15 秒後重連';}};
upf.onsubmit=async e=>{e.preventDefault();let f=blf.files[0];if(!f)return;
upmsg.textContent='上傳中 '+(f.size/1048576).toFixed(2)+' MB...';
let fd=new FormData();fd.append('f',f);
try{let r=await fetch('/upload',{method:'POST',headers:CSRF_HDRS,body:fd});upmsg.textContent=r.ok?'✓ 已更新':'✗ '+await r.text();}
catch(_){upmsg.textContent='✗ 上傳失敗';}
blf.value='';setTimeout(load,600);};
const LST={F:['放行','a'],C:['放行（快取）','a'],B:['封鎖','b'],N:['封鎖（CNAME 偽裝）','b'],D:['擋加密 DNS','b'],X:['封鎖的裝置','b'],L:['限流未回應（裝置查詢太多）','']};
const isBlk=v=>'BNDX'.includes(v);
let LOG=null,LNOW=0,LMAX=0;
async function loadLog(){lmsg.textContent='載入中…';try{let r=await fetch('/log.json',{headers:CSRF_HDRS});
if(!r.ok){lmsg.textContent='✗ '+(r.status==401?'需要登入':await r.text());return}
let j=await r.json();LOG=j.log;LNOW=j.now;LMAX=j.max;lt.style.display='';drawLog()}catch(e){lmsg.textContent='✗ '+e}}
function ago(t){let s=Math.max(0,LNOW-t);return s<60?s+' 秒前':s<3600?Math.floor(s/60)+' 分前':Math.floor(s/3600)+' 小時前'}
function drawLog(){if(!LOG)return;let f=lf.value,q=lq.value.trim().toLowerCase();
let rows=LOG.filter(e=>(f=='a'||(f=='b')==isBlk(e[4]))&&(!q||e[2].includes(q)||e[1].includes(q)));
if(lg.checked){let m=new Map();for(let e of rows){let g=m.get(e[2]);if(g)g.n++;else m.set(e[2],{e,n:1})}
rows=[...m.values()].sort((a,b)=>b.n-a.n).map(g=>{let r=[...g.e];r.n=g.n;return r})}
lmsg.textContent=rows.length+' 筆（共 '+LOG.length+'／'+LMAX+'）';
lt.tBodies[0].innerHTML=rows.map(e=>{let s=LST[e[4]]||[e[4],''],b=isBlk(e[4]),cut=e[2].length>=63?'…':'';
return `<tr><td>${ago(e[0])}</td><td>${esc(e[1])}</td><td>${esc(e[2])}${cut}${e.n>1?' <span class=tag>×'+e.n+'</span>':''}</td><td class=${s[1]}>${s[0]}</td><td style=text-align:right>${'XDL'.includes(e[4])||cut?'':`<button class=${b?'lal':'lbk'} data-d="${esc(e[2])}">${b?'放行':'封鎖'}</button>`}</td></tr>`}).join('')||'<tr><td style=color:#8b949e>沒有符合的紀錄</td></tr>'}
function rowAct(e,reload){let t=e.target,d=t.dataset.d;if(!d)return;
if(t.classList.contains('lbk')&&confirm('封鎖 '+d+'（含它的子網域）？'))fetch('/addblock?d='+encodeURIComponent(d),{headers:CSRF_HDRS}).then(chk).then(reload);
if(t.classList.contains('lal')&&confirm('把 '+d+'（含它的子網域）加入白名單？'))fetch('/allow?d='+encodeURIComponent(d),{headers:CSRF_HDRS}).then(chk).then(reload)}
lt.addEventListener('click',e=>rowAct(e,loadLog));
topw.addEventListener('click',e=>rowAct(e,loadTop));
async function loadTop(){tmsg.textContent='載入中…';try{let r=await fetch('/top.json',{headers:CSRF_HDRS});
if(!r.ok){tmsg.textContent='✗ '+(r.status==401?'需要登入':await r.text());return}
let j=await r.json();tmsg.textContent='統計開機 '+(j.since/3600).toFixed(1)+' 小時以來';topw.style.display='flex';
const row=(e,b)=>{let cut=e[0].length>=55?'…':'';return `<tr><td>${esc(e[0])}${cut}</td><td>${fmt(e[1])}</td><td style=text-align:right>${cut?'':`<button class=${b?'lal':'lbk'} data-d="${esc(e[0])}">${b?'放行':'封鎖'}</button>`}</td></tr>`};
ta.tBodies[0].innerHTML=j.allow.map(e=>row(e,0)).join('')||'<tr><td style=color:#8b949e>還沒有資料</td></tr>';
tb.tBodies[0].innerHTML=j.block.map(e=>row(e,1)).join('')||'<tr><td style=color:#8b949e>還沒有資料</td></tr>'}catch(e){tmsg.textContent='✗ '+e}}
async function dlBackup(){bkmsg.textContent='下載中…';let r=await fetch('/backup.txt',{headers:CSRF_HDRS});
if(!r.ok){bkmsg.textContent='✗ '+(r.status==401?'需要登入':await r.text());return}
let a=document.createElement('a');a.href=URL.createObjectURL(await r.blob());a.download='c3adblock-backup-'+new Date().toISOString().slice(0,10)+'.txt';
document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(a.href),2000);bkmsg.textContent='✓ 已下載'}
rsf.onchange=async()=>{let f=rsf.files[0];if(!f)return;
if(confirm('用「'+f.name+'」覆蓋目前的自訂封鎖、白名單、封鎖裝置和 DNS 設定？')){
let r=await fetch('/restore',{method:'POST',headers:Object.assign({'Content-Type':'text/plain'},CSRF_HDRS),body:await f.text()});
bkmsg.textContent=(r.ok?'✓ ':'✗ ')+await r.text();load()}
rsf.value=''};
// Poll only while the tab is visible: a dashboard left open in a background tab used to hit the
// box every 3 s forever.
(async function poll(){if(!document.hidden)await load().catch(()=>{});setTimeout(poll,3000)})();
document.addEventListener('visibilitychange',()=>{if(!document.hidden)load().catch(()=>{})});
</script></body></html>)HTML";
