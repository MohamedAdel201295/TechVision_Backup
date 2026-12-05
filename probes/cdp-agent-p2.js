'use strict';
/* TechVision Agent — Phase 2 CDP probe.
   Launches the app (dev2 6921515 + Agent Phase 1) in the sandbox rig,
   unlocks the Master Password gate, and verifies the bot + panel:
   visible on every page, never covering the Settings gear, explains
   pages with highlight, answers free questions from real state;
   PLUS Phase 2: native bridge present + voiceReady in the live app,
   a task conversation (missing role -> plan -> confirm), a REAL
   task execution end to end (create backup user ahmed/admin) in the
   scratch profile, Stop enabled while it runs, journal entry, and
   history/settings/cloud still unchanged by the Agent.
   Usage: node probes/cdp-agent-p2.js */
const fs = require('fs');
const path = require('path');
const { spawn, execSync } = require('child_process');

const HOME = process.env.HOME;
const DIR = path.join(HOME, 'workspace/.tvwork-agent-p2');
const SCRATCH_HOME = path.join(DIR, 'regr-profile');
const APP = path.join(DIR, 'rigs/app2-AGENTP1');
const ELECTRON = path.join(APP, 'node_modules/electron/dist/electron');
const VPN_STUB = path.join(DIR, 'probes/stubs/vpn');
const WG_STUB = path.join(DIR, 'probes/stubs/wireguard');
const PROFILE_DIR = path.join(SCRATCH_HOME, '.config/TechVision Backup/.techvision');
const HISTORY = path.join(PROFILE_DIR, 'jobs/history.json');
const SETTINGS = path.join(PROFILE_DIR, 'settings.json');
const CLOUD_JSON = path.join(PROFILE_DIR, 'cloud.json');
const VAULT = path.join(PROFILE_DIR, 'vault.json');
const BLOB = path.join(PROFILE_DIR, 'vault-unlock.json');
const SHOTS = path.join(DIR, 'probes/shots');
const MASTER_PW = 'MasterPass123!';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sha = (p) => { try { return require('crypto').createHash('sha256').update(fs.readFileSync(p)).digest('hex').slice(0, 16); } catch (e) { return 'MISSING'; } };

async function main() {
  fs.mkdirSync(SHOTS, { recursive: true });
  fs.mkdirSync(path.join(PROFILE_DIR, 'jobs'), { recursive: true });
  // Seed jobs: 1 template (schedule OFF — must never fire) + 2 runs.
  const now = Date.now();
  const seed = [
    { id: 'tpl-mydocs', name: 'MyDocs', type: 'TEMPLATE', status: 'TEMPLATE', source: '/tmp/agent-src', destination: '/tmp/agent-dest', schedule: { enabled: false }, timestamp: new Date(now - 86400000).toISOString() },
    { id: 'run-1', name: 'MyDocs', type: 'FULL', status: 'COMPLETED', source: '/tmp/agent-src', destination: '/tmp/agent-dest', size: 1234567, duration: 42, timestamp: new Date(now - 3600000).toISOString() },
    { id: 'run-2', name: 'Photos', type: 'FULL', status: 'FAILED', source: '/tmp/agent-src', destination: '/tmp/agent-dest', size: 0, duration: 5, timestamp: new Date(now - 25 * 3600000).toISOString() }
  ];
  fs.mkdirSync('/tmp/agent-src', { recursive: true });
  fs.writeFileSync('/tmp/agent-src/seed.txt', 'agent probe seed\n');
  fs.mkdirSync('/tmp/agent-dest', { recursive: true });
  fs.writeFileSync(HISTORY, JSON.stringify(seed, null, 2));
  // Template FILE (job-list-stored reads *.json files, not history.json).
  fs.writeFileSync(path.join(PROFILE_DIR, 'jobs/mydocs.json'), JSON.stringify(
    { id: 'tpl-mydocs', name: 'MyDocs', type: 'TEMPLATE', status: 'TEMPLATE', source: '/tmp/agent-src', destination: '/tmp/agent-dest', schedule: { enabled: false }, templateFile: 'mydocs.json' }, null, 2));
  fs.writeFileSync(CLOUD_JSON, JSON.stringify({ server: { enabled: false, port: 8443, cert: null, users: [], accessMode: 'normal' }, clients: [] }));
  fs.writeFileSync(path.join(VPN_STUB, 'state'), 'connected');
  try { fs.unlinkSync(SETTINGS); } catch (e) {}
  try { fs.unlinkSync(VAULT); } catch (e) {}
  try { fs.unlinkSync(BLOB); } catch (e) {}
  try { execSync('xdpyinfo -display :99 >/dev/null 2>&1 || (Xvfb :99 -screen 0 1280x1024x24 >/dev/null 2>&1 &)'); } catch (e) {}
  await sleep(800);

  const env = {
    ...process.env, DISPLAY: ':99', HOME: SCRATCH_HOME, XDG_CONFIG_HOME: path.join(SCRATCH_HOME, '.config'), TV_STUB_DIR: VPN_STUB, TV_WG_STUB_DIR: WG_STUB,
    PATH: path.join(WG_STUB, 'bin') + ':' + path.join(VPN_STUB, 'bin') + ':' + process.env.PATH,
    NODE_USE_ENV_PROXY: '0', NO_PROXY: '127.0.0.0/8,localhost'
  };
  const child = spawn(ELECTRON, [APP, '--no-sandbox', '--disable-gpu', '--remote-debugging-port=9431'], { env, stdio: 'ignore' });
  const finish = () => {
    try { child.kill(); } catch (e) {}
    try { fs.unlinkSync(VAULT); } catch (e) {}
    try { fs.unlinkSync(BLOB); } catch (e) {}
  };
  let target = null;
  for (let i = 0; i < 60; i++) {
    try {
      const list = await (await fetch('http://127.0.0.1:9431/json')).json();
      target = list.find((t) => t.type === 'page');
      if (target) break;
    } catch (e) {}
    await sleep(500);
  }
  if (!target) { console.log('FAIL no CDP page target'); finish(); process.exit(2); }
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((res) => { ws.onopen = res; });
  let msgId = 0; const pending = new Map(); const errors = [];
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) { pending.get(m.id)(m.result); pending.delete(m.id); return; }
    if (m.method === 'Runtime.exceptionThrown') errors.push('exception: ' + JSON.stringify(m.params.exceptionDetails).slice(0, 500));
    if (m.method === 'Runtime.consoleAPICalled' && m.params.type === 'error') errors.push('console.error: ' + JSON.stringify(m.params.args).slice(0, 200));
  };
  const send = (method, params) => new Promise((res) => {
    const id = ++msgId; pending.set(id, res);
    ws.send(JSON.stringify({ id, method, params: params || {} }));
    setTimeout(() => { if (pending.has(id)) { pending.delete(id); res({ __timeout: true }); } }, 15000);
  });
  const ev = async (expr) => {
    const r = await send('Runtime.evaluate', { expression: expr, returnByValue: true, awaitPromise: true });
    if (r && r.__timeout) return 'EVAL-TIMEOUT';
    if (r.exceptionDetails) return 'EVAL-ERROR: ' + JSON.stringify(r.exceptionDetails).slice(0, 300);
    return r.result ? r.result.value : undefined;
  };
  const pollFor = async (expr, ok, timeout) => {
    const end = Date.now() + (timeout || 8000);
    while (Date.now() < end) { const v = await ev(expr); if (ok(v)) return v; await sleep(400); }
    return await ev(expr);
  };
  const shot = async (name) => { await send('Page.captureScreenshot', { format: 'png' }).then(async (r) => { if (r && r.data) fs.writeFileSync(path.join(SHOTS, name), Buffer.from(r.data, 'base64')); }); };
  await send('Runtime.enable');
  await send('Page.enable');
  await send('Emulation.setDeviceMetricsOverride', { width: 1200, height: 800, deviceScaleFactor: 1, mobile: false });
  await sleep(3500);
  /* Wait for the Agent to finish loading — on a slow start the early
     bot checks read the pre-init placeholder (40x40, top 10) and the
     panel is not clickable yet. */
  await pollFor(`(function(){var b=document.getElementById('tvAgentBot'); if(!b) return ''; var r=b.getBoundingClientRect(); return (r.width===46 && Math.abs(r.y-100)<=2) ? 'ready' : '';})()`, (v) => v === 'ready', 30000);

  let fail = 0;
  const check = (name, ok, extra) => {
    console.log((ok ? 'PASS ' : 'FAIL ') + name + (extra !== undefined ? ' — ' + extra : ''));
    if (!ok) fail++;
  };
  const lastAgentMsg = () => ev(`(function(){var m=document.querySelectorAll('#tvAgentMsgs .tv-agent-msg-agent'); return m.length ? m[m.length-1].textContent : '';})()`);
  const ask = async (q) => {
    await ev(`(function(){var i=document.getElementById('tvAgentInput'); i.value=${JSON.stringify(q)}; document.getElementById('tvAgentSend').click();})()`);
    await sleep(1200);
    return await lastAgentMsg();
  };
  const rectOf = (sel) => ev(`(function(){var e=document.querySelector(${JSON.stringify(sel)}); if(!e) return null; var r=e.getBoundingClientRect(); return {x:Math.round(r.x), y:Math.round(r.y), w:Math.round(r.width), h:Math.round(r.height), vis: getComputedStyle(e).display !== 'none' && r.width > 0};})()`);
  const intersects = (a, b) => a && b && a.x < b.x + b.w && a.x + a.w > b.x && a.y < b.y + b.h && a.y + a.h > b.y;
  const openGroup = async (groupId) => {
    await ev(`(function(){var g=document.getElementById('${groupId}'); if(g && g.classList.contains('collapsed')) g.querySelector('.nav-group-head').click();})()`);
    await sleep(500);
  };
  const navTo = async (nav) => {
    await ev(`(function(){var b=document.querySelector('[data-nav="${nav}"]'); if(b) b.click();})()`);
    await sleep(1200);
  };

  /* --- Gate: unlock (create path — fresh profile) --- */
  const gateVisible = async (id) => ev(`(function(){var e=document.getElementById('${id}'); return !!e && e.style.display !== 'none' && getComputedStyle(e).display !== 'none';})()`);
  let gatePath = null;
  for (let i = 0; i < 40; i++) {
    if (await gateVisible('masterKeyModal')) { gatePath = 'create'; break; }
    if (await gateVisible('vaultModal')) { gatePath = 'unlock'; break; }
    await sleep(300);
  }
  if (gatePath === 'create') {
    await ev(`document.getElementById('masterKeyGoBtn').click()`);
    await sleep(1200);
    await ev(`document.getElementById('vaultNewPass').value='${MASTER_PW}'`);
    await ev(`document.getElementById('vaultNewPassConfirm').value='${MASTER_PW}'`);
    await ev(`document.getElementById('vaultSetupBtn').click()`);
  } else if (gatePath === 'unlock') {
    await ev(`document.getElementById('vaultUnlockPass').value='${MASTER_PW}'`);
    await ev(`document.getElementById('vaultUnlockBtn').click()`);
  }
  let gateOpen = false;
  for (let i = 0; i < 50; i++) {
    gateOpen = await ev(`(function(){var o=document.getElementById('gateOverlay'); return !!o && getComputedStyle(o).display === 'none';})()`);
    if (gateOpen) break;
    await sleep(300);
  }
  check('gate unlocked', gateOpen === true, 'path=' + gatePath);
  if (gatePath === 'create') { await navTo('dashboard'); }

  /* --- Bot presence + placement (dashboard) --- */
  const botRect = await rectOf('#tvAgentBot');
  check('bot exists and is visible', !!botRect && botRect.vis, JSON.stringify(botRect));
  /* right offset is 14px, or 14+scrollbar (~15px) on pages that scroll */
  const rightOff = botRect ? (1200 - botRect.x - botRect.w) : -1;
  check('bot is 46x46 at top ~100, right 10-32px', !!botRect && botRect.w === 46 && botRect.h === 46 && Math.abs(botRect.y - 100) <= 2 && rightOff >= 10 && rightOff <= 32, JSON.stringify(botRect) + ' rightOff=' + rightOff);
  const botOpacity = await ev(`parseFloat(getComputedStyle(document.getElementById('tvAgentBot')).opacity)`);
  check('bot is semi-transparent at rest (opacity ~0.55)', typeof botOpacity === 'number' && botOpacity > 0.4 && botOpacity < 0.7, 'opacity=' + botOpacity);
  const botSvg = await ev(`(function(){var s=document.querySelector('#tvAgentBot svg'); return !!s && s.getBoundingClientRect().width > 0;})()`);
  check('bot robot SVG renders', botSvg === true);
  const gearRect = await rectOf('#settingsBtn');
  check('bot does NOT cover the Settings gear', !intersects(botRect, gearRect), 'gear=' + JSON.stringify(gearRect));
  const docOverBefore = await ev(`document.documentElement.scrollHeight - window.innerHeight`);
  check('dashboard fits without vertical scroll (bot does not affect layout)', typeof docOverBefore === 'number' && docOverBefore <= 1, 'overflow=' + docOverBefore + 'px');

  /* --- Silent sweep: visit every page once with NO Agent interaction.
     The app itself lazily writes settings.json when the VPN page is
     first visited (renderer key-expiry check -> saveVpnSettings), so
     the snapshot must come AFTER that sweep, or the app's own write
     looks like an Agent write. --- */
  const sweepPages = [
    ['jobs', 'navGroupBackup'], ['logs', 'navGroupBackup'],
    ['cloud', 'navGroupCloud'], ['backup-client', 'navGroupBackup'],
    ['backup-server', 'navGroupBackup'], ['vpn', 'navGroupVpn'],
    ['wireguard', 'navGroupWireguard']
  ];
  for (const [nav, group] of sweepPages) {
    if (group) await openGroup(group);
    await navTo(nav);
    await sleep(500);
  }
  await ev(`document.getElementById('settingsBtn').click()`);
  await sleep(800);
  await openGroup('navGroupCloud');
  await navTo('cloud-server'); await sleep(400);
  await navTo('cloud-client'); await sleep(400);
  await openGroup('navGroupBackup');
  await ev(`document.getElementById('navNewJob').click()`); await sleep(800);
  await ev(`document.getElementById('navRestore').click()`); await sleep(800);
  await navTo('dashboard'); await sleep(400);

  /* --- State snapshot before any Agent interaction --- */
  const hashBefore = { history: sha(HISTORY), settings: sha(SETTINGS), cloud: sha(CLOUD_JSON) };
  check('settings.json exists after sweep (app wrote its own defaults)', hashBefore.settings !== 'MISSING', 'settings=' + hashBefore.settings);

  /* --- Panel open + greeting --- */
  await ev(`document.getElementById('tvAgentBot').click()`);
  await sleep(800);
  const panelOpen = await ev(`document.getElementById('tvAgentPanel').classList.contains('tv-agent-open')`);
  check('panel opens on bot click', panelOpen === true);
  const greet = await lastAgentMsg();
  check('greeting message present', typeof greet === 'string' && greet.indexOf('أهلاً بيك') !== -1, greet.slice(0, 60));
  const lockVisible = await ev(`(function(){var e=document.getElementById('tvAgentLock'); return getComputedStyle(e).display !== 'none';})()`);
  check('lock note hidden after unlock', lockVisible === false);
  await shot('agent-panel-open.png');

  /* --- Explain this page (dashboard) --- */
  await ev(`(function(){var b=document.querySelector('[data-q="explain"]'); b.click();})()`);
  await sleep(1000);
  const expl = await lastAgentMsg();
  check('explain this page answers about the Dashboard', typeof expl === 'string' && expl.indexOf('لوحة التحكم') !== -1, expl.slice(0, 80));
  const hl1 = await ev(`!!document.querySelector('.tv-agent-highlight')`);
  check('explain highlights an element', hl1 === true);
  await shot('agent-explain-highlight.png');

  /* --- How-to with steps --- */
  const how = await ask('ازاي اعمل Backup Job جديد');
  check('how-to answers with steps', typeof how === 'string' && how.indexOf('Create Backup Job') !== -1, how.slice(0, 80));
  const stepsVisible = await ev(`(function(){var e=document.getElementById('tvAgentSteps'); return getComputedStyle(e).display !== 'none';})()`);
  const stepsCount = await ev(`document.querySelectorAll('#tvAgentStepsList li').length`);
  check('steps box shows 5 steps', stepsVisible === true && stepsCount === 5, 'steps=' + stepsCount);

  /* --- Live state answers (seeded history) --- */
  const last = await ask('اخر باك اب امتى؟');
  check('last backup answers from real state', typeof last === 'string' && last.indexOf('MyDocs') !== -1 && last.indexOf('نجح') !== -1, last.slice(0, 100));
  const count = await ask('عندي كام job؟');
  check('job count answers from real state', typeof count === 'string' && count.indexOf('1 شغلانة') !== -1, count.slice(0, 100));
  const running = await ask('فيه باك اب شغال دلوقتي؟');
  check('running answers from real state', typeof running === 'string' && running.indexOf('مفيش باك اب شغال') !== -1, running.slice(0, 80));

  /* --- Honest don't-know (free question goes to the LLM, ~5s — poll
     the UI until the thinking "…" is replaced, up to 20s) --- */
  await ev(`(function(){var i=document.getElementById('tvAgentInput'); i.value='حاجة غريبة مش معروفة xyz'; document.getElementById('tvAgentSend').click();})()`);
  const dk = await pollFor(`(function(){var m=document.querySelectorAll('#tvAgentMsgs .tv-agent-msg-agent'); return m.length ? m[m.length-1].textContent : '';})()`, (v) => typeof v === 'string' && v !== '…' && v !== '', 20000);
  check('unknown question -> "مش عارف"', typeof dk === 'string' && dk.indexOf('مش عارف') !== -1, (dk || '').slice(0, 60));
  await ev(`document.getElementById('tvAgentMic').click()`);
  await sleep(1500);
  const mic = await lastAgentMsg();
  check('mic button answers honestly (listening or no-mic)', typeof mic === 'string' && (mic.indexOf('بسمعك دلوقتي') !== -1 || mic.indexOf('مش قادر أفتح المايك') !== -1 || mic.indexOf('مش بيدعم المايك') !== -1 || mic.indexOf('الصوت مش جاهز') !== -1), mic.slice(0, 80));
  const stopDisabled = await ev(`document.getElementById('tvAgentStop').disabled`);
  check('Stop button disabled at rest in Phase 2', stopDisabled === true);

  /* --- Calm toggle --- */
  await ev(`document.getElementById('tvAgentCalm').click()`);
  await sleep(300);
  const calmOn = await ev(`document.body.classList.contains('tv-agent-calm')`);
  check('calm toggle adds body class', calmOn === true);
  await ev(`document.getElementById('tvAgentCalm').click()`);
  await sleep(300);
  const calmOff = await ev(`document.body.classList.contains('tv-agent-calm')`);
  check('calm toggle removes body class', calmOff === false);

  /* --- Close via X, reopen via bot --- */
  await ev(`document.getElementById('tvAgentClose').click()`);
  await sleep(500);
  const closedByX = await ev(`!document.getElementById('tvAgentPanel').classList.contains('tv-agent-open')`);
  check('panel closes via X', closedByX === true);
  await ev(`document.getElementById('tvAgentBot').click()`);
  await sleep(500);
  const reopened = await ev(`document.getElementById('tvAgentPanel').classList.contains('tv-agent-open')`);
  check('panel reopens via bot', reopened === true);
  await ev(`document.getElementById('tvAgentClose').click()`);
  await sleep(400);

  /* --- Test seam exists (read-only hook for the probe) --- */
  const seamType = await ev(`typeof window.__tvAgentTest`);
  check('test seam present', seamType === 'object', 'typeof=' + seamType);
  const seamAnswer = async (q) => ev(`(async () => (await window.__tvAgentTest.answer(${JSON.stringify(q)})).text)()`);

  /* --- Phase 2: native bridge + voice ready in the live app --- */
  const seamPhase = await ev(`window.__tvAgentTest.phase`);
  check('seam reports phase 2', seamPhase === 2, 'phase=' + seamPhase);
  const nativeKey = await ev(`!!(window.electronAPI && window.electronAPI.tvAgentNative)`);
  check('preload exposes tvAgentNative', nativeKey === true);
  const ms = await ev(`(async () => { try { return await window.__tvAgentTest.Native.modelsStatus(); } catch (e) { return { error: String(e) }; } })()`);
  check('modelsStatus voiceReady true in the live app', !!(ms && ms.voiceReady), JSON.stringify(ms && { voiceReady: ms.voiceReady, totalModelBytes: ms.totalModelBytes }));

  /* --- Bot on every page: visible, gear clear, explain names the page --- */
  const pages = [
    ['jobs', 'navGroupBackup', 'صفحة الـ Jobs'],
    ['logs', 'navGroupBackup', 'صفحة الـ Logs'],
    ['settings', null, 'الإعدادات'],
    ['cloud', 'navGroupCloud', 'الـ Cloud'],
    ['backup-client', 'navGroupBackup', 'الـ Backup Client'],
    ['backup-server', 'navGroupBackup', 'الـ Backup Server'],
    ['vpn', 'navGroupVpn', 'الـ Tailscale VPN'],
    ['wireguard', 'navGroupWireguard', 'الـ WireGuard VPN']
  ];
  for (const [nav, group, want] of pages) {
    if (group) await openGroup(group);
    if (nav === 'settings') { await ev(`document.getElementById('settingsBtn').click()`); }
    else await navTo(nav);
    await sleep(400);
    const br = await rectOf('#tvAgentBot');
    const gr = await rectOf('#settingsBtn');
    check('bot visible on ' + nav, !!br && br.vis, JSON.stringify(br));
    check('bot clear of gear on ' + nav, !intersects(br, gr));
    const ans = await seamAnswer('اشرح لي الصفحة دي');
    check('explain names ' + nav + ' correctly', typeof ans === 'string' && ans.indexOf(want) !== -1, String(ans).slice(0, 60));
  }
  /* Cloud sub-panels via sidebar */
  await openGroup('navGroupCloud');
  await navTo('cloud-server');
  await sleep(600);
  const csAns = await seamAnswer('اشرح لي الصفحة دي');
  check('explain names cloud-server correctly', typeof csAns === 'string' && (csAns.indexOf('سيرفر الـ Cloud') !== -1 || csAns.indexOf('Cloud — السيرفر') !== -1), String(csAns).slice(0, 60));
  await navTo('cloud-client');
  await sleep(600);
  const ccAns = await seamAnswer('اشرح لي الصفحة دي');
  check('explain names cloud-client correctly', typeof ccAns === 'string' && ccAns.indexOf('كلاينت') !== -1, String(ccAns).slice(0, 60));
  /* Wizard + restore via sidebar buttons */
  await openGroup('navGroupBackup');
  await ev(`document.getElementById('navNewJob').click()`);
  await sleep(1200);
  const wizAns = await seamAnswer('اشرح لي الصفحة دي');
  check('explain names wizard correctly', typeof wizAns === 'string' && wizAns.indexOf('Backup Job جديد') !== -1, String(wizAns).slice(0, 60));
  const wizGear = await rectOf('#settingsBtn');
  const wizBot = await rectOf('#tvAgentBot');
  check('bot clear of gear on wizard (backbar page)', !intersects(wizBot, wizGear), 'gear=' + JSON.stringify(wizGear) + ' bot=' + JSON.stringify(wizBot));
  await ev(`document.getElementById('navRestore').click()`);
  await sleep(1200);
  const resAns = await seamAnswer('اشرح لي الصفحة دي');
  check('explain names restore correctly', typeof resAns === 'string' && resAns.indexOf('استرجاع') !== -1, String(resAns).slice(0, 60));

  /* --- Phase 2: task conversation + REAL execution (scratch profile) --- */
  await navTo('dashboard'); await sleep(400);
  await ev(`document.getElementById('tvAgentBot').click()`); await sleep(500);
  const taskQ = await ask('اعمل لي يوزر جديد على الباك اب اسمه احمد');
  check('task question asks the missing role', typeof taskQ === 'string' && taskQ.indexOf('صلاحي') !== -1, (taskQ || '').slice(0, 80));
  const stopConv = await ev(`document.getElementById('tvAgentStop').disabled`);
  check('Stop disabled while only a conversation runs (no execution yet)', stopConv === true);
  const roleAns = await ask('admin');
  check('role answer leads to the plan + confirm step', typeof roleAns === 'string' && roleAns.indexOf('الخطة جاهزة') !== -1, (roleAns || '').slice(0, 100));
  await ev(`(function(){var b=document.querySelector('[data-choice="confirm"]'); if(b) b.click(); return !!b;})()`);
  let stopSeen = false;
  for (let i = 0; i < 40; i++) { const d = await ev(`document.getElementById('tvAgentStop').disabled`); if (d === false) { stopSeen = true; break; } await sleep(200); }
  check('Stop enabled while the task executes', stopSeen === true);
  /* The plan waits for the USER to type the password — the probe plays
     the user: type it into the program's own field, then "كتبته". */
  const pwMsg = await pollFor(`(function(){var m=document.querySelectorAll('#tvAgentMsgs .tv-agent-msg-agent'); return m.length ? m[m.length-1].textContent : '';})()`, (v) => typeof v === 'string' && v.indexOf('دلوقتي اكتب الباسورد') !== -1, 30000);
  check('task waits for the user-typed password', typeof pwMsg === 'string' && pwMsg.indexOf('دلوقتي اكتب الباسورد') !== -1, (pwMsg || '').slice(0, 80));
  await ev(`(function(){var pw=document.getElementById('bsUserPass'); if(!pw) return false; var s=Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype,'value'); if(s&&s.set) s.set.call(pw,'TestPass123!'); else pw.value='TestPass123!'; pw.dispatchEvent(new Event('input',{bubbles:true})); pw.dispatchEvent(new Event('change',{bubbles:true})); return true;})()`);
  await ev(`(function(){var b=document.querySelector('[data-choice="typed"]'); if(b) b.click(); return !!b;})()`);
  /* Pre-save checkpoint: the plan asks for «اعملها» again before saving. */
  const preSave = await pollFor(`(function(){var m=document.querySelectorAll('#tvAgentMsgs .tv-agent-msg-agent'); return m.length ? m[m.length-1].textContent : '';})()`, (v) => typeof v === 'string' && v.indexOf('الملخص قبل الحفظ') !== -1, 30000);
  check('pre-save checkpoint asks for confirmation', typeof preSave === 'string' && preSave.indexOf('الملخص قبل الحفظ') !== -1, (preSave || '').slice(0, 80));
  await ev(`(function(){var b=document.querySelector('[data-choice="confirm"]'); if(b) b.click(); return !!b;})()`);
  const doneMsg = await pollFor(`(function(){var m=document.querySelectorAll('#tvAgentMsgs .tv-agent-msg-agent'); return m.length ? m[m.length-1].textContent : '';})()`, (v) => typeof v === 'string' && v.indexOf('خلصت') !== -1, 30000);
  check('task finishes with a confirmation message', typeof doneMsg === 'string' && doneMsg.indexOf('خلصت') !== -1, (doneMsg || '').slice(0, 100));
  const stopAfter = await ev(`document.getElementById('tvAgentStop').disabled`);
  check('Stop disabled again after the task finishes', stopAfter === true);
  const bsCfg = await ev(`(async () => { try { return await window.electronAPI.backupServerGetConfig(); } catch (e) { return { error: String(e) }; } })()`);
  const bsUsers = (bsCfg && bsCfg.users) ? bsCfg.users : (bsCfg && bsCfg.server && bsCfg.server.users) || [];
  check('backup server now has user احمد/admin', Array.isArray(bsUsers) && bsUsers.some((u) => (u.name === 'احمد' || u.username === 'احمد') && ((u.role === 'admin') || (u.backupRole === 'admin'))), JSON.stringify(bsUsers).slice(0, 200));
  const journal = await ask('سجل مهامي');
  check('journal records the completed task', typeof journal === 'string' && journal.indexOf('احمد') !== -1, (journal || '').slice(0, 120));
  await shot('agent-task-done.png');

  /* --- No program state changed by the Agent --- */
  const hashAfter = { history: sha(HISTORY), settings: sha(SETTINGS), cloud: sha(CLOUD_JSON) };
  check('history.json unchanged by the Agent', hashAfter.history === hashBefore.history, hashBefore.history + ' -> ' + hashAfter.history);
  check('settings.json unchanged by the Agent', hashAfter.settings === hashBefore.settings, hashBefore.settings + ' -> ' + hashAfter.settings);
  check('cloud.json unchanged by the Agent', hashAfter.cloud === hashBefore.cloud, hashBefore.cloud + ' -> ' + hashAfter.cloud);

  /* --- No Agent-related exceptions --- */
  const agentErrors = errors.filter((e) => /agent|tvAgent|tv-agent/i.test(e));
  check('no Agent-related console errors/exceptions', agentErrors.length === 0, agentErrors.slice(0, 2).join(' | ') || 'none; total errors=' + errors.length);
  if (errors.length) console.log('INFO all console errors (' + errors.length + '): ' + errors.slice(0, 3).join(' | '));

  await shot('agent-final.png');
  console.log(fail === 0 ? 'AGENT-P2: ALL PASS' : 'AGENT-P2: ' + fail + ' FAILURES');
  finish();
  process.exit(fail ? 1 : 0);
}
main().catch((e) => { console.error('PROBE CRASH', e); process.exit(2); });
