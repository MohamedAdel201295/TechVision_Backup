'use strict';
/* TechVision Agent — Findings 2/3/4 CDP probe.
   Launches the app (dev2 + Agent fixes 2/3/4) in the sandbox rig,
   unlocks the Master Password gate, and verifies on the LIVE app:
   (1) "اعمل create jop" starts the create-job task (job-name slot
       question); (2) "كريت لي يوزر على الباك اب اسمه test" starts
       create-backup-user (role question); (3) "اعمل لي يوزر" asks
       Backup or Cloud with two chips, and the Backup chip starts the
       backup-user task with the name carried; (4) explain on the
       WireGuard page names the changed port 51899, tour active +
       spotlight visible; (5) explain on the Backup Server page names
       the shared port 8443 + local mode; (6) the AR/EN toggle switches
       the panel to English and back; (7) "اشرح لي صفحة الـ WireGuard"
       from the Dashboard navigates to WireGuard + tours it with
       spotlight + narration; (8) the "whole program" tab starts the
       full tour and walks through multiple pages with spotlight +
       Arabic narration; (9) the narration selector: text-only speaks
       nothing, voice-only speaks and posts no bubbles; (10) the whole
       tour in English narrates in English; (11) no Agent-related
       console errors.
   Usage: node probes/cdp-agent-p234.js */
const fs = require('fs');
const path = require('path');
const { spawn, execSync } = require('child_process');

const HOME = process.env.HOME;
const DIR = path.join(HOME, 'workspace/.tvwork-agent-p3');
const SCRATCH_HOME = path.join(DIR, 'regr-profile');
const APP = path.join(DIR, 'rigs/app2-AGENTP1');
const ELECTRON = path.join(APP, 'node_modules/electron/dist/electron');
const VPN_STUB = path.join(DIR, 'probes/stubs/vpn');
const WG_STUB = path.join(DIR, 'probes/stubs/wireguard');
const PROFILE_DIR = path.join(SCRATCH_HOME, '.config/TechVision Backup/.techvision');
const HISTORY = path.join(PROFILE_DIR, 'jobs/history.json');
const SETTINGS = path.join(PROFILE_DIR, 'settings.json');
const CLOUD_JSON = path.join(PROFILE_DIR, 'cloud.json');
const WG_JSON = path.join(PROFILE_DIR, 'wireguard.json');
const BACKUP_USERS = path.join(PROFILE_DIR, 'backup-users.json');
const VAULT = path.join(PROFILE_DIR, 'vault.json');
const BLOB = path.join(PROFILE_DIR, 'vault-unlock.json');
const SHOTS = path.join(DIR, 'probes/shots');
const MASTER_PW = 'MasterPass123!';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function main() {
  try { execSync('pkill -f "[e]lectron.*9435"'); } catch (e) {}
  await sleep(1000);
  fs.rmSync(SCRATCH_HOME, { recursive: true, force: true });
  fs.mkdirSync(SHOTS, { recursive: true });
  fs.mkdirSync(path.join(PROFILE_DIR, 'jobs'), { recursive: true });
  // Seed jobs: 1 template (schedule OFF) + 2 runs.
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
  fs.writeFileSync(path.join(PROFILE_DIR, 'jobs/mydocs.json'), JSON.stringify(
    { id: 'tpl-mydocs', name: 'MyDocs', type: 'TEMPLATE', status: 'TEMPLATE', source: '/tmp/agent-src', destination: '/tmp/agent-dest', schedule: { enabled: false }, templateFile: 'mydocs.json' }, null, 2));
  fs.writeFileSync(CLOUD_JSON, JSON.stringify({ server: { enabled: false, port: 8443, cert: null, users: [], accessMode: 'normal' }, clients: [] }));
  // WireGuard config with the DISTINCTIVE port 51899 (Finding 3).
  fs.writeFileSync(WG_JSON, JSON.stringify({
    server: { address: '10.0.0.1', listenPort: 51899, peers: [], privateKey: '', publicKey: '', endpoint: '' },
    client: null, nat: null, transport: {}
  }, null, 2));
  // One Backup user, so the Backup Server page has a user to count.
  fs.writeFileSync(BACKUP_USERS, JSON.stringify({
    users: [{ name: 'probeuser', passHash: 'probe', salt: 'probe', backupRole: 'operator' }]
  }, null, 2));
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
  try { execSync('pkill -f "[e]lectron.*9435"'); } catch (e) {}
  for (let i = 0; i < 20; i++) {
    try { await fetch('http://127.0.0.1:9435/json'); await sleep(500); } catch (e) { break; }
  }
  const child = spawn(ELECTRON, [APP, '--no-sandbox', '--disable-gpu', '--remote-debugging-port=9435'], { env, stdio: 'ignore' });
  const finish = () => {
    try { child.kill(); } catch (e) {}
    try { fs.unlinkSync(VAULT); } catch (e) {}
    try { fs.unlinkSync(BLOB); } catch (e) {}
  };
  let target = null;
  for (let i = 0; i < 60; i++) {
    try {
      const list = await (await fetch('http://127.0.0.1:9435/json')).json();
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
    if (!r) return 'EVAL-ERROR: empty CDP response';
    if (r.__timeout) return 'EVAL-TIMEOUT';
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
  await pollFor(`(function(){var b=document.getElementById('tvAgentBot'); if(!b) return ''; var r=b.getBoundingClientRect(); return (r.width===46 && Math.abs(r.y-100)<=2) ? 'ready' : '';})()`, (v) => v === 'ready', 30000);

  let fail = 0;
  const check = (name, ok, extra) => {
    console.log((ok ? 'PASS ' : 'FAIL ') + name + (extra !== undefined ? ' — ' + extra : ''));
    if (!ok) fail++;
  };
  const lastAgentMsg = () => ev(`(function(){var m=document.querySelectorAll('#tvAgentMsgs .tv-agent-msg-agent'); return m.length ? m[m.length-1].textContent : '';})()`);
  const agentMsgCount = () => ev(`document.querySelectorAll('#tvAgentMsgs .tv-agent-msg-agent').length`);
  const ask = async (q) => {
    await ev(`(function(){var i=document.getElementById('tvAgentInput'); i.value=${JSON.stringify(q)}; document.getElementById('tvAgentSend').click();})()`);
    await sleep(1200);
    return await lastAgentMsg();
  };
  const openGroup = async (groupId) => {
    await ev(`(function(){var g=document.getElementById('${groupId}'); if(g && g.classList.contains('collapsed')) g.querySelector('.nav-group-head').click();})()`);
    await sleep(500);
  };
  const navTo = async (nav) => {
    await ev(`(function(){var b=document.querySelector('[data-nav="${nav}"]'); if(b) b.click();})()`);
    await sleep(1200);
  };
  const stopTour = async () => { await ev(`window.__tvAgentTest.Tour.stop('probe')`); await sleep(400); };
  const tourState = () => ev(`window.__tvAgentTest.Tour.state()`);
  const spotVisible = () => ev(`(function(){var e=document.getElementById('tvAgentSpot'); if(!e) return false; var r=e.getBoundingClientRect(); return getComputedStyle(e).display !== 'none' && parseFloat(getComputedStyle(e).opacity) > 0.5 && r.width > 20 && r.height > 20;})()`);
  const stepsVisible = () => ev(`(function(){var e=document.getElementById('tvAgentSteps'); if(!e || getComputedStyle(e).display === 'none') return 0; return document.querySelectorAll('#tvAgentStepsList li').length;})()`);
  const spokenLogLen = () => ev(`window.__tvAgentTest.Voice.spokenLog.length`);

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

  /* --- Panel open --- */
  await ev(`document.getElementById('tvAgentBot').click()`);
  await sleep(800);
  const panelOpen = await ev(`document.getElementById('tvAgentPanel').classList.contains('tv-agent-open')`);
  check('panel opens on bot click', panelOpen === true);
  const seamType = await ev(`typeof window.__tvAgentTest`);
  check('test seam present', seamType === 'object', 'typeof=' + seamType);
  const langBtn = await ev(`!!document.getElementById('tvAgentLang')`);
  check('language toggle button exists at the top of the panel', langBtn === true);
  const tourTab = await ev(`!!document.getElementById('tvAgentTourTab')`);
  check('whole-program tour tab exists at the top of the panel', tourTab === true);
  const narrSel = await ev(`!!document.getElementById('tvAgentNarrate')`);
  check('narration-mode selector exists', narrSel === true);

  /* --- (1) "اعمل create jop" starts the create-job task --- */
  const jopQ = await ask('اعمل create jop');
  check('(1) "اعمل create jop" asks the job-name slot question', typeof jopQ === 'string' && jopQ.indexOf('اسم الشغلانة') !== -1, (jopQ || '').slice(0, 80));
  const jopCancel = await ask('لا');
  check('(1) the job task cancels cleanly', typeof jopCancel === 'string' && jopCancel.indexOf('ألغيت') !== -1, (jopCancel || '').slice(0, 80));

  /* --- (2) "كريت لي يوزر على الباك اب اسمه test" -> create-backup-user --- */
  const kreetQ = await ask('كريت لي يوزر على الباك اب اسمه test');
  check('(2) "كريت لي يوزر على الباك اب اسمه test" asks the role', typeof kreetQ === 'string' && kreetQ.indexOf('صلاحي') !== -1, (kreetQ || '').slice(0, 80));
  const kreetCancel = await ask('لا');
  check('(2) the backup-user task cancels cleanly', typeof kreetCancel === 'string' && kreetCancel.indexOf('ألغيت') !== -1, (kreetCancel || '').slice(0, 80));

  /* --- (3) "اعمل لي يوزر" asks Backup or Cloud, never guesses --- */
  const askQ = await ask('اعمل لي يوزر');
  check('(3) "اعمل لي يوزر" asks Backup or Cloud', typeof askQ === 'string' && askQ.indexOf('Backup') !== -1 && askQ.indexOf('Cloud') !== -1, (askQ || '').slice(0, 100));
  // Chip rows accumulate in the message list (earlier turns left
  // their own rows, e.g. the role chips) — count the LAST row only.
  const chipCount = await ev(`(function(){var rows=document.querySelectorAll('.tv-agent-chip-row'); if(!rows.length) return 0; return rows[rows.length-1].querySelectorAll('button').length;})()`);
  check('(3) two target chips are shown', chipCount === 2, 'chips=' + chipCount);
  await ev(`(function(){var bs=document.querySelectorAll('.tv-agent-chip-row button'); for(var i=0;i<bs.length;i++){ if(bs[i].textContent.indexOf('Backup')!==-1){ bs[i].click(); return true; } } return false;})()`);
  await sleep(1200);
  const chipQ = await lastAgentMsg();
  check('(3) the Backup chip asks for the user name', typeof chipQ === 'string' && chipQ.indexOf('اسم اليوزر') !== -1, (chipQ || '').slice(0, 80));
  const chipCancel = await ask('لا');
  check('(3) the chip-started task cancels cleanly', typeof chipCancel === 'string' && chipCancel.indexOf('ألغيت') !== -1, (chipCancel || '').slice(0, 80));

  /* --- (4) Explain on the WireGuard page names the changed port --- */
  await openGroup('navGroupWireguard');
  await navTo('wireguard');
  await sleep(600);
  const wgPortShown = await ev(`(function(){var e=document.getElementById('wgServerPort'); return e ? e.value : '';})()`);
  console.log('INFO wgServerPort input value: ' + wgPortShown);
  const wgExpl = await ask('اشرح لي الصفحة دي');
  check('(4) WG explain names the changed port 51899', typeof wgExpl === 'string' && wgExpl.indexOf('51899') !== -1, (wgExpl || '').slice(0, 120));
  const wgTour = await tourState();
  check('(4) a tour is running after the WG explain', !!(wgTour && wgTour.active), JSON.stringify(wgTour));
  const wgSpot = await pollFor(`(function(){var e=document.getElementById('tvAgentSpot'); if(!e) return false; var r=e.getBoundingClientRect(); return getComputedStyle(e).display !== 'none' && parseFloat(getComputedStyle(e).opacity) > 0.5 && r.width > 20;})()`, (v) => v === true, 20000);
  check('(4) spotlight is visible on the WG tour', wgSpot === true);
  const wgSteps = await stepsVisible();
  check('(4) the WG tour shows >= 3 steps', typeof wgSteps === 'number' && wgSteps >= 3, 'steps=' + wgSteps);
  await shot('p234-wg-tour.png');
  await stopTour();

  /* --- (5) Explain on the Backup Server page: port + mode --- */
  await openGroup('navGroupBackup');
  await navTo('backup-server');
  await sleep(600);
  const bsExpl = await ask('اشرح لي الصفحة دي');
  check('(5) Backup Server explain names the shared port 8443', typeof bsExpl === 'string' && bsExpl.indexOf('8443') !== -1, (bsExpl || '').slice(0, 120));
  check('(5) Backup Server explain names the local mode', typeof bsExpl === 'string' && bsExpl.indexOf('local') !== -1, (bsExpl || '').slice(0, 120));
  await stopTour();

  /* --- (6) AR/EN toggle --- */
  await ev(`document.getElementById('tvAgentLang').click()`);
  await sleep(600);
  const phEn = await ev(`document.getElementById('tvAgentInput').getAttribute('placeholder')`);
  check('(6) toggle -> English placeholder', phEn === 'Type your question…', 'placeholder=' + phEn);
  const quickEn = await ev(`(function(){var b=document.querySelector('[data-q="explain"]'); return b ? b.textContent : '';})()`);
  check('(6) toggle -> English quick button', quickEn === 'Explain this page', 'quick=' + quickEn);
  const storedEn = await ev(`localStorage.getItem('tv-agent-lang')`);
  check('(6) toggle -> choice persisted as en', storedEn === 'en', 'stored=' + storedEn);
  await ev(`document.getElementById('tvAgentLang').click()`);
  await sleep(600);
  const phAr = await ev(`document.getElementById('tvAgentInput').getAttribute('placeholder')`);
  check('(6) toggle back -> Arabic placeholder', typeof phAr === 'string' && phAr.indexOf('اكتب') !== -1, 'placeholder=' + phAr);
  const quickAr = await ev(`(function(){var b=document.querySelector('[data-q="explain"]'); return b ? b.textContent : '';})()`);
  check('(6) toggle back -> Arabic quick button', quickAr === 'اشرح لي الصفحة دي', 'quick=' + quickAr);

  /* --- (7) Show-page explain: ask about WG from the Dashboard --- */
  await navTo('dashboard');
  await sleep(600);
  await ask('اشرح لي صفحة الـ WireGuard');
  const navToWg = await pollFor(`window.__tvAgentTest.currentPageKey()`, (v) => v === 'wireguard', 15000);
  check('(7) asking about WG from the Dashboard navigates to WG', navToWg === 'wireguard', 'page=' + navToWg);
  const showSteps = await pollFor(`(function(){var e=document.getElementById('tvAgentSteps'); if(!e || getComputedStyle(e).display === 'none') return 0; return document.querySelectorAll('#tvAgentStepsList li').length;})()`, (v) => typeof v === 'number' && v >= 3, 20000);
  check('(7) the show-page tour shows >= 3 steps', typeof showSteps === 'number' && showSteps >= 3, 'steps=' + showSteps);
  const showSpot = await pollFor(`(function(){var e=document.getElementById('tvAgentSpot'); if(!e) return false; var r=e.getBoundingClientRect(); return getComputedStyle(e).display !== 'none' && parseFloat(getComputedStyle(e).opacity) > 0.5 && r.width > 20;})()`, (v) => v === true, 20000);
  check('(7) spotlight is visible on the show-page tour', showSpot === true);
  const narr = await lastAgentMsg();
  check('(7) narration text is present', typeof narr === 'string' && narr.length > 20, (narr || '').slice(0, 80));
  await shot('p234-show-page-tour.png');
  await stopTour();

  /* --- (8) Whole-program tour tab --- */
  await navTo('dashboard');
  await sleep(600);
  await ev(`document.getElementById('tvAgentTourTab').click()`);
  await sleep(1500);
  const wholeState = await tourState();
  check('(8) the tour tab starts a whole-program tour', !!(wholeState && wholeState.active && wholeState.whole), JSON.stringify(wholeState));
  const reachedJobs = await pollFor(`window.__tvAgentTest.currentPageKey()`, (v) => v === 'jobs', 90000);
  check('(8) the whole tour walks to the Jobs page', reachedJobs === 'jobs', 'page=' + reachedJobs);
  const wholeSpot = await spotVisible();
  check('(8) spotlight is visible during the whole tour', wholeSpot === true);
  const wholeNarr = await ev(`(function(){var m=document.querySelectorAll('#tvAgentMsgs .tv-agent-msg-agent'); var t=''; for(var i=m.length-1;i>=0;i--){ if(m[i].textContent.indexOf('البرنامج كله')!==-1 || m[i].textContent.indexOf('هنا')!==-1){ t=m[i].textContent; break; } } return t;})()`);
  check('(8) Arabic narration text is present', typeof wholeNarr === 'string' && wholeNarr.length > 20, (wholeNarr || '').slice(0, 80));
  await shot('p234-whole-tour.png');
  // Stop via the tab itself (toggle).
  await ev(`document.getElementById('tvAgentTourTab').click()`);
  await sleep(800);
  const wholeStopped = await tourState();
  check('(8) the tour tab stops the whole tour', !!(wholeStopped && wholeStopped.active === false), JSON.stringify(wholeStopped));

  /* --- (9) Narration selector: text-only vs voice-only --- */
  const setNarrate = async (mode) => {
    await ev(`(function(){var s=document.getElementById('tvAgentNarrate'); s.value='${mode}'; s.dispatchEvent(new Event('change',{bubbles:true})); return s.value;})()`);
    await sleep(400);
  };
  await navTo('dashboard');
  await sleep(600);
  await setNarrate('text');
  const spokenBefore = await spokenLogLen();
  await ev(`(async () => { await window.__tvAgentTest.answer('اشرح لي الصفحة دي'); })()`);
  await sleep(8000);
  const spokenAfterText = await spokenLogLen();
  check('(9) text-only: no speech is spoken during the tour', spokenAfterText === spokenBefore, 'spoken ' + spokenBefore + ' -> ' + spokenAfterText);
  const textTourRunning = await tourState();
  check('(9) text-only: the tour still runs (text narration)', !!(textTourRunning && textTourRunning.active), JSON.stringify(textTourRunning));
  await stopTour();
  await setNarrate('voice');
  const bubblesBefore = await agentMsgCount();
  const spokenBeforeVoice = await spokenLogLen();
  await ev(`(async () => { await window.__tvAgentTest.answer('اشرح لي الصفحة دي'); })()`);
  const spokenAfterVoice = await pollFor(`window.__tvAgentTest.Voice.spokenLog.length`, (v) => typeof v === 'number' && v > spokenBeforeVoice, 30000);
  check('(9) voice-only: speech is spoken during the tour', typeof spokenAfterVoice === 'number' && spokenAfterVoice > spokenBeforeVoice, 'spoken ' + spokenBeforeVoice + ' -> ' + spokenAfterVoice);
  await sleep(8000);
  const bubblesAfter = await agentMsgCount();
  check('(9) voice-only: no new text bubbles while the tour speaks', bubblesAfter === bubblesBefore, 'bubbles ' + bubblesBefore + ' -> ' + bubblesAfter);
  await stopTour();
  await setNarrate('both');

  /* --- (10) Whole tour in English --- */
  await ev(`document.getElementById('tvAgentLang').click()`);
  await sleep(600);
  await ev(`document.getElementById('tvAgentTourTab').click()`);
  const enOpening = await pollFor(`(function(){var m=document.querySelectorAll('#tvAgentMsgs .tv-agent-msg-agent'); for(var i=m.length-1;i>=0;i--){ if(m[i].textContent.indexOf('whole program')!==-1) return m[i].textContent; } return '';})()`, (v) => typeof v === 'string' && v.indexOf('whole program') !== -1, 30000);
  check('(10) English whole tour narrates in English', typeof enOpening === 'string' && enOpening.indexOf('whole program') !== -1, (enOpening || '').slice(0, 100));
  await stopTour();
  await ev(`document.getElementById('tvAgentLang').click()`);
  await sleep(600);
  const langBack = await ev(`localStorage.getItem('tv-agent-lang')`);
  check('(10) language back to Arabic', langBack === 'ar', 'stored=' + langBack);

  /* --- (11) No Agent-related console errors --- */
  const agentErrors = errors.filter((e) => /agent|tvAgent|tv-agent/i.test(e));
  check('(11) no Agent-related console errors/exceptions', agentErrors.length === 0, agentErrors.slice(0, 2).join(' | ') || 'none; total errors=' + errors.length);
  if (errors.length) console.log('INFO all console errors (' + errors.length + '): ' + errors.slice(0, 3).join(' | '));

  await shot('p234-final.png');
  console.log(fail === 0 ? 'AGENT-P234: ALL PASS' : 'AGENT-P234: ' + fail + ' FAILURES');
  finish();
  process.exit(fail ? 1 : 0);
}
main().catch((e) => { console.error('PROBE CRASH', e); process.exit(2); });
