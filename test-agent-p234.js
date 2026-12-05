/* Node harness: Findings 2/3/4 (p234) — typo tolerance (Rust + JS
   mirror parity), live-state explain, AR/EN toggle + narration mode,
   guided tours (single page + whole program), ask-user-target chips.
   Run: node test-agent-p234.js  (exit 0 = all pass) */
'use strict';
const fs = require('fs');

global.__agentMsgs = [];
function makeEl() {
  const el = {
    style: {}, classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
    setAttribute() {}, appendChild(child) { if (child && typeof child.className === 'string' && child.className.indexOf('tv-agent-msg') === 0) global.__agentMsgs.push(child); }, addEventListener() {}, removeEventListener() {}, remove() {},
    querySelector() { return makeEl(); }, querySelectorAll() { return []; },
    getElementById() { return null; },
    focus() {}, scrollIntoView() {}, click() {},
    textContent: '', innerHTML: '', value: '', checked: false,
    offsetParent: null
  };
  return el;
}
global.__gateOpen = true; // live-state reads need the gate open
const SAMPLE_HISTORY = [
  { name: 'MyDocs', status: 'COMPLETED', timestamp: Date.now() - 3600e3, size: 1234567, type: 'FULL' },
  { name: 'Photos', status: 'FAILED', timestamp: Date.now() - 86400e3, size: 0, type: 'FULL' }
];
const SAMPLE_TEMPLATES = [
  { name: 'MyDocs', type: 'TEMPLATE', source: 'C:\\Docs', destination: 'D:\\Backups' }
];
// Memory-backed localStorage — the panel persists Lang here.
const __store = {};
global.window = {
  electronAPI: {
    vaultStatus: async () => ({ exists: true, locked: !global.__gateOpen }),
    getJobHistory: async () => global.__gateOpen ? SAMPLE_HISTORY : [],
    getStoredJobs: async () => global.__gateOpen ? SAMPLE_TEMPLATES : [],
    getActiveJobs: async () => [],
    getSettings: async () => ({ theme: 'dark' }),
    getDrives: async () => [],
    getAppLog: async () => global.__gateOpen ? { success: true, lines: ['10:00 job MyDocs COMPLETED'] } : { success: false, error: 'GATE_LOCKED', lines: [] },
    cloudGetConfig: async () => ({ locked: !global.__gateOpen, server: { enabled: true, port: 8443, running: true, users: [{ name: 'cloud1' }, { name: 'cloud2' }], accessMode: 'normal' }, clients: [] }),
    backupServerGetConfig: async () => ({ locked: !global.__gateOpen, server: { enabled: true, port: 8443, running: true, users: [{ name: 'ahmed' }], accessMode: 'local' }, clients: [] }),
    vpnGetStatus: async () => global.__gateOpen ? { installed: true, connected: false } : { locked: true, installed: false, connected: false },
    wgGetStatus: async () => global.__gateOpen ? { installed: true, serverRunning: true, server: { listenPort: 51899, address: '10.0.0.1', peers: [{}, {}] }, peers: [{}, {}] } : { locked: true, installed: false, serverRunning: false, peers: [] },
    cloudMapdriveStatus: async () => ({ mappings: [] }),
    tvAgentNative: require('/home/hatch/workspace/.tvwork-agent-p3/src/agent/native-bridge.js')
  },
  localStorage: {
    getItem(k) { return Object.prototype.hasOwnProperty.call(__store, k) ? __store[k] : null; },
    setItem(k, v) { __store[k] = String(v); },
    removeItem(k) { delete __store[k]; }
  },
  __tvAgentTest: null
};
global.document = {
  createElement() { return makeEl(); },
  head: makeEl(), body: makeEl(),
  querySelector() { return null; },
  querySelectorAll() { return []; },
  getElementById() { return null; },
  addEventListener() {}
};
global.localStorage = global.window.localStorage;

const src = fs.readFileSync('/home/hatch/workspace/.tvwork-agent-p3/src/agent/agent.js', 'utf-8');
eval(src); // runs the IIFE against the stubs above

const T = global.window.__tvAgentTest;
if (!T) { console.error('FAIL: test seam missing'); process.exit(1); }

let pass = 0, fail = 0;
function check(name, ok, extra) {
  if (ok) { pass++; console.log('PASS  [' + name + ']'); }
  else { fail++; console.log('FAIL  [' + name + ']' + (extra !== undefined ? ' — ' + JSON.stringify(extra).slice(0, 300) : '')); }
}

(async () => {
  const N = T.Native, M = T.Mirror;

  // ---- Finding 2: typo tolerance, Rust + JS mirror in sync ----
  // "اعمل create jop" -> create-job task (both engines).
  let u = await N.understand('اعمل create jop');
  check('rust: "اعمل create jop" -> create-job', u && u.kind === 'task' && u.task === 'create-job', u);
  let m = M.understand('اعمل create jop');
  check('mirror: "اعمل create jop" -> create-job', m && m.kind === 'task' && m.task === 'create-job', m);
  // "كريت لي يوزر على الباك اب اسمه test" -> create-backup-user, name=test.
  u = await N.understand('كريت لي يوزر على الباك اب اسمه test');
  check('rust: "كريت لي يوزر على الباك اب اسمه test" -> create-backup-user name=test', u && u.kind === 'task' && u.task === 'create-backup-user' && u.slots && u.slots.name === 'test', u);
  m = M.understand('كريت لي يوزر على الباك اب اسمه test');
  check('mirror: "كريت لي يوزر على الباك اب اسمه test" -> create-backup-user name=test', m && m.kind === 'task' && m.task === 'create-backup-user' && m.slots && m.slots.name === 'test', m);
  // "اعمل لي يوزر" / "كريت لي يوزر" (no target) -> ask-user-target, never a guess.
  u = await N.understand('اعمل لي يوزر');
  check('rust: "اعمل لي يوزر" -> ask-user-target', u && u.kind === 'ask-user-target', u);
  m = M.understand('كريت لي يوزر');
  check('mirror: "كريت لي يوزر" -> ask-user-target', m && m.kind === 'ask-user-target', m);
  // Name rides along in the ask.
  u = await N.understand('اعمل لي يوزر اسمه احمد');
  check('rust: "اعمل لي يوزر اسمه احمد" -> ask-user-target name=احمد', u && u.kind === 'ask-user-target' && u.slots && u.slots.name === 'احمد', u);
  // Near-misses: usr, bakup.
  u = await N.understand('كريت لي usr على الباك اب اسمه test');
  check('rust: "كريت لي usr على الباك اب اسمه test" -> create-backup-user', u && u.kind === 'task' && u.task === 'create-backup-user' && u.slots && u.slots.name === 'test', u);
  m = M.understand('اعمل create bakup');
  check('mirror: "اعمل create bakup" -> create-job', m && m.kind === 'task' && m.task === 'create-job', m);
  // Run-7 garble (p3 probe, 2026-12-05): "لي يوزر" merges to "ليوز"
  // and "جديد" to "رجديد" — the task must still route (the garbled
  // name "احنا" is asked for afterwards, never taken as the name).
  u = await N.understand('أعمل ليوز رجديد على الباكي بسمه احنا');
  check('rust: run-7 garble "أعمل ليوز رجديد على الباكي بسمه احنا" -> create-backup-user', u && u.kind === 'task' && u.task === 'create-backup-user', u);
  m = M.understand('أعمل ليوز رجديد على الباكي بسمه احنا');
  check('mirror: run-7 garble "أعمل ليوز رجديد على الباكي بسمه احنا" -> create-backup-user', m && m.kind === 'task' && m.task === 'create-backup-user', m);
  // English "named" extraction (the "on" bug: named matched inside
  // "named" then fell through to the user marker).
  u = await N.understand('create a user on the backup named test');
  check('rust: "create a user on the backup named test" -> create-backup-user name=test', u && u.kind === 'task' && u.task === 'create-backup-user' && u.slots && u.slots.name === 'test', u);
  m = M.understand('create a user on the backup named test');
  check('mirror: "create a user on the backup named test" -> create-backup-user name=test', m && m.kind === 'task' && m.task === 'create-backup-user' && m.slots && m.slots.name === 'test', m);
  // Guards: how-to stays a question; "سلام" with choice context is
  // not a cancel; "لا" with choice context IS a cancel; bare "ليزر"
  // is not a task; "اعمل باكب دلوقتي" runs a backup; a state
  // question ("فيه باك اب شغال دلوقتي؟") is NOT a run command.
  u = await N.understand('ازاي اعمل يوزر');
  check('rust: "ازاي اعمل يوزر" -> question (how-to guard)', u && u.kind === 'question', u);
  m = M.understand('ازاي اعمل يوزر');
  check('mirror: "ازاي اعمل يوزر" -> question', m && m.kind === 'question', m);
  // NOTE: agent.js's Native.understand(text) builds its own ctx from
  // the Conversation (it ignores a second arg), so the Rust follow-up
  // path is tested here through the raw bridge instead — the panel
  // path ("سلام" mid-task) is already covered by test-agent-p3.js.
  const rawBridge = require('/home/hatch/workspace/.tvwork-agent-p3/src/agent/native-bridge.js');
  const rawUnderstand = function (text, ctxJson) {
    return JSON.parse(rawBridge.understand(text, ctxJson));
  };
  u = rawUnderstand('سلام', JSON.stringify({ activeChoice: true, turns: 1 }));
  check('rust: "سلام" with choice ctx -> not cancel', !(u && u.kind === 'followup' && u.ref === 'cancel'), u);
  u = rawUnderstand('لا', JSON.stringify({ activeChoice: true, turns: 1 }));
  check('rust: "لا" with choice ctx -> followup/cancel', u && u.kind === 'followup' && u.ref === 'cancel', u);
  m = M.understand('لا', { activeChoice: true, turns: 1 });
  check('mirror: "لا" with choice ctx -> followup/cancel', m && m.kind === 'followup' && m.ref === 'cancel', m);
  m = M.understand('سلام', { activeChoice: true, turns: 1 });
  check('mirror: "سلام" with choice ctx -> not cancel', !(m && m.kind === 'followup' && m.ref === 'cancel'), m);
  m = M.understand('ليزر');
  check('mirror: bare "ليزر" -> not a task', !(m && m.kind === 'task'), m);
  u = await N.understand('اعمل باكب دلوقتي');
  check('rust: "اعمل باكب دلوقتي" -> run-backup', u && u.kind === 'task' && u.task === 'run-backup', u);
  m = M.understand('اعمل باكب دلوقتي');
  check('mirror: "اعمل باكب دلوقتي" -> run-backup', m && m.kind === 'task' && m.task === 'run-backup', m);
  u = await N.understand('فيه باك اب شغال دلوقتي؟');
  check('rust: "فيه باك اب شغال دلوقتي؟" -> not run-backup (state question)', !(u && u.kind === 'task' && u.task === 'run-backup'), u);
  m = M.understand('فيه باك اب شغال دلوقتي؟');
  check('mirror: "فيه باك اب شغال دلوقتي؟" -> not run-backup', !(m && m.kind === 'task' && m.task === 'run-backup'), m);
  // The ask-user-target chips must themselves be understood as tasks.
  u = await N.understand('اعمل لي يوزر جديد على الباك اب اسمه test');
  check('rust: chip q "اعمل لي يوزر جديد على الباك اب اسمه test" -> create-backup-user', u && u.kind === 'task' && u.task === 'create-backup-user' && u.slots && u.slots.name === 'test', u);
  u = await N.understand('create a user on the cloud named test');
  check('rust: chip q "create a user on the cloud named test" -> create-cloud-user', u && u.kind === 'task' && u.task === 'create-cloud-user' && u.slots && u.slots.name === 'test', u);

  // ---- Finding 2 (panel): "اعمل لي يوزر" asks Backup or Cloud ----
  let r = await T.answer('اعمل لي يوزر');
  check('panel: "اعمل لي يوزر" -> 2 chips + Backup/Cloud question', r && Array.isArray(r.chips) && r.chips.length === 2 && /Backup|Cloud/.test(r.text || ''), r);
  // The Backup chip question starts create-backup-user with the name.
  r = await T.answer('اعمل لي يوزر اسمه احمد');
  check('panel: "اعمل لي يوزر اسمه احمد" -> chips carry the name', r && Array.isArray(r.chips) && r.chips.length === 2 && r.chips[0].q.indexOf('احمد') !== -1, r);

  // ---- Finding 3: live state in the explain ----
  let live = await T.liveStateLines('wireguard');
  check('live: wireguard names the changed port 51899', live && live.indexOf('51899') !== -1, live);
  check('live: wireguard names the server address 10.0.0.1', live && live.indexOf('10.0.0.1') !== -1, live);
  live = await T.liveStateLines('backup-server');
  check('live: backup-server names shared port 8443 + local mode', live && live.indexOf('8443') !== -1 && live.indexOf('local') !== -1, live);
  live = await T.liveStateLines('cloud-server');
  check('live: cloud-server names port 8443 + normal mode', live && live.indexOf('8443') !== -1 && live.indexOf('normal') !== -1, live);
  live = await T.liveStateLines('dashboard');
  check('live: dashboard names job count + MyDocs', live && live.indexOf('MyDocs') !== -1, live);

  // ---- Finding 4a: AR/EN toggle + narration mode ----
  check('lang: default is Arabic', T.Lang.current === 'ar');
  T.Lang.set('en');
  check('lang: set(en) -> quickExplain is English', T.t('quickExplain') === 'Explain this page', T.t('quickExplain'));
  check('lang: set(en) -> persisted in localStorage', __store['tv-agent-lang'] === 'en', __store);
  T.Lang.set('ar');
  check('lang: set(ar) -> quickExplain back to Arabic', T.t('quickExplain') === 'اشرح لي الصفحة دي', T.t('quickExplain'));
  check('lang: set(ar) -> persisted', __store['tv-agent-lang'] === 'ar', __store);
  // Narrate matrix: 'both' follows voice readiness, 'text' never
  // speaks, 'voice' falls back to text when voice is not ready.
  T.Lang.setNarrate('both');
  check('narrate: both + ready -> both (voice + text)', T.Lang.effectiveNarrate(true) === 'both');
  check('narrate: both + not ready -> text', T.Lang.effectiveNarrate(false) === 'text');
  T.Lang.setNarrate('text');
  check('narrate: text + ready -> text', T.Lang.effectiveNarrate(true) === 'text');
  T.Lang.setNarrate('voice');
  check('narrate: voice + ready -> voice', T.Lang.effectiveNarrate(true) === 'voice');
  check('narrate: voice + not ready -> text (honest fallback)', T.Lang.effectiveNarrate(false) === 'text');
  T.Lang.setNarrate('both');

  // ---- Finding 4b/6: tours ----
  const wgSteps = T.Tour.buildSteps('wireguard');
  check('tour: buildSteps(wireguard) >= 3 steps', Array.isArray(wgSteps) && wgSteps.length >= 3, wgSteps && wgSteps.length);
  check('tour: wireguard steps are bilingual (ar + en text)', wgSteps && wgSteps.length >= 3 && wgSteps.every(function (s) { return s.ar && s.en; }), wgSteps);
  check('tour: wholePages is 14, dashboard first, settings last', Array.isArray(T.Tour.wholePages) && T.Tour.wholePages.length === 14 && T.Tour.wholePages[0] === 'dashboard' && T.Tour.wholePages[13] === 'settings', T.Tour.wholePages);
  // A single-page tour runs to completion with a stub nav.
  const visited = [];
  const done = await T.Tour.start('wireguard', { navFn: function (k) { visited.push(k); return true; }, stepDelayMs: 5, pageDelayMs: 5, voiceReady: false });
  check('tour: single-page tour resolves done', done === true || done === undefined || (done && done.done !== false), done);
  check('tour: single-page tour navigated to wireguard', visited.indexOf('wireguard') !== -1, visited);
  check('tour: tour is idle after finishing', T.Tour.state() === null || T.Tour.state() === undefined || T.Tour.state().active === false, T.Tour.state());
  // Whole tour visits every page in order with a stub nav. The tour
  // is deliberately paced (~450 ms per step + reading time), so poll
  // until it has walked through several pages, then stop it.
  const wholeVisited = [];
  const wholeP = T.Tour.startWhole({ navFn: function (k) { wholeVisited.push(k); return true; }, stepDelayMs: 5, pageDelayMs: 5, voiceReady: false });
  const t0 = Date.now();
  while (wholeVisited.length < 3 && Date.now() - t0 < 20000) {
    await new Promise(function (res) { setTimeout(res, 200); });
  }
  T.Tour.stop('test');
  const wholeDone = await wholeP;
  check('tour: whole tour visited >= 3 pages before stop', wholeVisited.length >= 3, wholeVisited);
  check('tour: whole tour visited pages in WHOLE_TOUR_PAGES order', wholeVisited.every(function (k, i) { return T.Tour.wholePages[i] === k; }), wholeVisited);
  check('tour: whole tour done promise settled after stop', wholeDone === true || wholeDone === undefined || (wholeDone && wholeDone.stopped === true), wholeDone);
  // ---- Tour barge-in: a voice turn / conversation start stops the
  // tour at once — otherwise its narration keeps speaking (and its
  // Piper synthesis keeps the CPU) while Whisper transcribes, and
  // the heard line arrives too late (p3 probe voice turn 1 failed
  // twice on this: transcribe 10s -> 34s under a speaking tour).
  var bargeP = T.Tour.start('wireguard', { navFn: function (k) { return true; }, stepDelayMs: 60000, pageDelayMs: 60000, voiceReady: false });
  await new Promise(function (res) { setTimeout(res, 100); });
  check('tour: tour is active before the voice turn', T.Tour.active === true, T.Tour.state());
  T.Voice.voiceTurnFromWav('xxxx').catch(function () {});
  check('tour: voice turn stops the tour at once', T.Tour.active === false, T.Tour.state());
  await bargeP;
  var bargeP2 = T.Tour.start('wireguard', { navFn: function (k) { return true; }, stepDelayMs: 60000, pageDelayMs: 60000, voiceReady: false });
  await new Promise(function (res) { setTimeout(res, 100); });
  check('tour: tour is active before conversation start', T.Tour.active === true, T.Tour.state());
  T.ConvMode.start().catch(function () {});
  check('tour: conversation start stops the tour at once', T.Tour.active === false, T.Tour.state());
  T.ConvMode.stop('test');
  await bargeP2;

  // ---- Named-page routing: "اشرح لي صفحة الـ X" finds the page ----
  const found = T.findPageInText(T.norm('اشرح لي صفحة الـ WireGuard'));
  check('routing: findPageInText("اشرح لي صفحة الـ WireGuard") -> wireguard', found && found.nav === 'wireguard' && found.key === 'wireguard', found);
  const found2 = T.findPageInText(T.norm('what is the WireGuard Overview'));
  check('routing: findPageInText("what is the WireGuard Overview") -> wireguard', found2 && found2.nav === 'wireguard', found2);
  const found3 = T.findPageInText(T.norm('اشرح لي سيرفر الكلاود'));
  check('routing: "سيرفر الكلاود" wins over "الكلاود"', found3 && found3.nav === 'cloud-server', found3);

  console.log('\n' + pass + ' passed, ' + fail + ' failed');
  process.exit(fail ? 1 : 0);
})().catch(function (e) {
  console.error('HARNESS ERROR', e && e.stack || e);
  process.exit(1);
});
