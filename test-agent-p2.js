/* Node harness: load agent.js with DOM stubs, test intent routing +
   Phase 2 native bridge (real tvagent.node via native-bridge.js).
   Run: node test-agent-p2.js  (exit 0 = all pass) */
'use strict';
const fs = require('fs');

global.__agentMsgs = [];
function makeEl() {
  const el = {
    style: {}, classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
    setAttribute() {}, appendChild(child) { if (child && typeof child.className === 'string' && child.className.indexOf('tv-agent-msg') === 0) global.__agentMsgs.push(child.textContent); }, addEventListener() {}, removeEventListener() {},
    querySelector() { return makeEl(); }, querySelectorAll() { return []; },
    getElementById() { return null; },
    focus() {}, scrollIntoView() {}, click() {},
    textContent: '', innerHTML: '', value: '', checked: false,
    offsetParent: null
  };
  return el;
}
const listeners = {};
global.__gateOpen = false; // flip to true to test the unlocked path
const SAMPLE_HISTORY = [
  { name: 'MyDocs', status: 'COMPLETED', timestamp: Date.now() - 3600e3, size: 1234567, type: 'FULL' },
  { name: 'Photos', status: 'FAILED', timestamp: Date.now() - 86400e3, size: 0, type: 'FULL' }
];
const SAMPLE_TEMPLATES = [
  { name: 'MyDocs', type: 'TEMPLATE', source: 'C:\\Docs', destination: 'D:\\Backups' }
];
global.window = {
  // Mimics main's real gate behavior: locked -> empty/locked shapes.
  electronAPI: {
    vaultStatus: async () => ({ exists: true, locked: !global.__gateOpen }),
    getJobHistory: async () => global.__gateOpen ? SAMPLE_HISTORY : [],
    getStoredJobs: async () => global.__gateOpen ? SAMPLE_TEMPLATES : [],
    getActiveJobs: async () => [],
    getSettings: async () => ({ theme: 'dark' }),
    getDrives: async () => [],
    getAppLog: async () => global.__gateOpen ? { success: true, lines: ['10:00 job MyDocs COMPLETED'] } : { success: false, error: 'GATE_LOCKED', lines: [] },
    cloudGetConfig: async () => ({ locked: !global.__gateOpen, server: { enabled: false, port: 8443, running: false, users: [], accessMode: 'normal' }, clients: [] }),
    backupServerGetConfig: async () => ({ locked: !global.__gateOpen, server: { enabled: true, port: 8443, running: true, users: [{ name: 'ahmed' }], accessMode: 'local' }, clients: [] }),
    vpnGetStatus: async () => global.__gateOpen ? { installed: true, connected: false } : { locked: true, installed: false, connected: false },
    wgGetStatus: async () => global.__gateOpen ? { installed: true, serverRunning: true, server: { peers: [{}, {}] } } : { locked: true, installed: false, serverRunning: false, peers: [] },
    cloudMapdriveStatus: async () => ({ mappings: [] }),
    tvAgentNative: require('/home/hatch/workspace/.tvwork-agent-p3/src/agent/native-bridge.js')
  },
  localStorage: { getItem() { return null; }, setItem() {} },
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
global.console = console;

const src = fs.readFileSync('/home/hatch/workspace/.tvwork-agent-p3/src/agent/agent.js', 'utf-8');
eval(src); // runs the IIFE against the stubs above

const T = global.window.__tvAgentTest;
if (!T) { console.error('FAIL: test seam missing'); process.exit(1); }

const cases = [
  ['اشرح لي الصفحة دي', 'لوحة التحكم'],
  ['ايه ده؟', 'لوحة التحكم'],
  ['ازاي اعمل Backup Job جديد', 'Create Backup Job'],
  ['اعملها ازاي', 'تعمل إيه بالظبط'],
  ['وريني اهم حاجة في الصفحة', 'أهم حاجة'],
  ['ايه هو الكلاود؟', 'سحابتك'],
  ['ايه هو الـ VPN؟', 'Tailscale'],
  ['ازاي استرجع باك اب', 'Start Restore'],
  ['ازاي اغير الماستر باسورد', 'Change master password'],
  ['اخر باك اب امتى؟', 'مقفول'],
  ['عندي كام job؟', 'مقفول'],
  ['المساحة فاضية قد ايه', 'مش قادر أشوف الديسكات'],
  ['الصوت بيشتغل ازاي', 'الصوت جاهز'],
  ['سلام', 'أهلاً بيك'],
  ['انت مين', 'TechVision Agent'],
  ['حاجة غريبة مش معروفة xyz', 'مش عارف'],
  ['ايه هو الـ incremental؟', 'Allow incremental'],
  ['ازاي اضيف يوزر على الكلاود', 'Add user'],
];

(async () => {
  let pass = 0, fail = 0;
  for (const [q, want] of cases) {
    try {
      const res = await T.answer(q);
      const text = res.text || '';
      const ok = text.includes(want);
      // also: steps present for how-to with a task
      if (ok) { pass++; console.log('PASS  [' + q + ']'); }
      else { fail++; console.log('FAIL  [' + q + '] — want "' + want + '" in:\n' + text.slice(0, 200)); }
    } catch (e) {
      fail++; console.log('ERROR [' + q + '] ' + (e && e.message));
    }
  }
  // how-to must also return steps
  const r = await T.answer('ازاي اعمل Backup Job جديد');
  if (r.steps && r.steps.steps && r.steps.steps.length === 5) { pass++; console.log('PASS  [how-to returns 5 steps]'); }
  else { fail++; console.log('FAIL  [how-to steps] ' + JSON.stringify(r.steps)); }
  const r2 = await T.answer('اعملها ازاي');
  if (r2.chips && r2.chips.length >= 4) { pass++; console.log('PASS  [bare how-to returns chips]'); }
  else { fail++; console.log('FAIL  [bare how-to chips] ' + JSON.stringify(r2.chips)); }
  // Gate-open path: flip the stub, state answers must use real data.
  global.__gateOpen = true;
  const openCases = [
    ['اخر باك اب امتى؟', 'MyDocs'],
    ['عندي كام job؟', '1 شغلانة'],
    ['فيه باك اب شغال دلوقتي؟', 'مفيش باك اب شغال'],
    ['الـ Backup Server شغال؟', 'شغال'],
    ['الـ VPN شغال؟', 'مش متصل'],
    ['الواير جارد شغال؟', 'شغال'],
    ['اخر حاجة في اللوج ايه؟', 'MyDocs COMPLETED'],
  ];
  for (const [q, want] of openCases) {
    try {
      const res = await T.answer(q);
      const text = res.text || '';
      if (text.includes(want)) { pass++; console.log('PASS  [open: ' + q + ']'); }
      else { fail++; console.log('FAIL  [open: ' + q + '] — want "' + want + '" in:\n' + text.slice(0, 200)); }
    } catch (e) { fail++; console.log('ERROR [open: ' + q + '] ' + (e && e.message)); }
  }
  // ---- Phase 2: the native bridge is the REAL Rust core ----
  const N = T.Native;
  if (N.available()) { pass++; console.log('PASS  [p2: Native bridge present (Rust core)]'); }
  else { fail++; console.log('FAIL  [p2: Native bridge absent — panel fell back to the JS mirror]'); }
  const ms = await N.modelsStatus();
  if (ms && ms.voiceReady) { pass++; console.log('PASS  [p2: modelsStatus voiceReady]'); }
  else { fail++; console.log('FAIL  [p2: modelsStatus voiceReady] ' + JSON.stringify(ms)); }
  const u = await N.understand('اعمل لي يوزر جديد على الباك اب اسمه احمد');
  if (u && u.kind === 'task' && u.task === 'create-backup-user' && (u.slots || {}).name === 'احمد') { pass++; console.log('PASS  [p2: Native.understand via Rust]'); }
  else { fail++; console.log('FAIL  [p2: Native.understand] ' + JSON.stringify(u)); }
  const gDeny = await N.guardCheck({ task: 'create-backup-user', step: { action: 'fill', target: 'bsUserName' }, confirmed: false, roleOk: true });
  const gAllow = await N.guardCheck({ task: 'create-backup-user', step: { action: 'fill', target: 'bsUserName' }, confirmed: true, roleOk: true });
  if (gDeny && gDeny.allowed === false && gDeny.reason === 'needs-confirmation' && gAllow && gAllow.allowed === true) { pass++; console.log('PASS  [p2: Native.guardCheck deny/allow via Rust]'); }
  else { fail++; console.log('FAIL  [p2: Native.guardCheck] deny=' + JSON.stringify(gDeny) + ' allow=' + JSON.stringify(gAllow)); }
  // Task question starts a multi-turn conversation: answer() returns
  // {text:null} and the missing-slot question is posted to the chat.
  global.__agentMsgs.length = 0;
  const taskRes = await T.answer('اعمل لي يوزر جديد على الباك اب اسمه احمد');
  const lastTaskMsg = global.__agentMsgs[global.__agentMsgs.length - 1] || '';
  if (taskRes && taskRes.text === null && /صلاحي/.test(lastTaskMsg)) { pass++; console.log('PASS  [p2: task question asks the missing role in chat]'); }
  else { fail++; console.log('FAIL  [p2: task routing] res=' + JSON.stringify(taskRes) + ' lastMsg=' + JSON.stringify(lastTaskMsg)); }
  // Classifier parity (Rust vs Mirror): how-to stays a question.
  const hwRust = await N.understand('ازاي اعمل باك اب جديد');
  const hwMirror = T.Mirror.understand('ازاي اعمل باك اب جديد');
  if (hwRust && hwRust.kind === 'question' && hwMirror && hwMirror.kind === 'question') { pass++; console.log('PASS  [p2: how-to "ازاي اعمل" stays a question (Rust + Mirror)]'); }
  else { fail++; console.log('FAIL  [p2: how-to classification] rust=' + JSON.stringify(hwRust && hwRust.kind) + ' mirror=' + JSON.stringify(hwMirror && hwMirror.kind)); }
  // Mirror parity: the JS fallback must extract an Arabic name too
  // (its old ASCII-only strip turned احمد into '' — live probe found it).
  const mirName = T.Mirror.understand('اعمل لي يوزر جديد على الباك اب اسمه احمد');
  if (mirName && mirName.kind === 'task' && mirName.slots && mirName.slots.name === 'احمد' && mirName.missing && mirName.missing.indexOf('role') !== -1 && mirName.missing.indexOf('name') === -1) { pass++; console.log('PASS  [p2: Mirror extracts Arabic name احمد, missing role only]'); }
  else { fail++; console.log('FAIL  [p2: Mirror name parity] ' + JSON.stringify(mirName)); }
  const delRust = await N.understand('اعمل لي باك اب دلوقتي');
  if (delRust && delRust.kind === 'task') { pass++; console.log('PASS  [p2: delegated "اعمل لي" stays a task]'); }
  else { fail++; console.log('FAIL  [p2: delegation classification] ' + JSON.stringify(delRust && delRust.kind)); }
  // Free question through the LLM: whatever the 0.5B model returns, the
  // panel must never show a verbatim echo of its own system prompt.
  const freeRes = await T.answer('ليه الباك اب بياخد وقت طويل؟');
  const freeText = (freeRes && freeRes.text) || '';
  if (freeText.indexOf('أنت مساعد مصري ذكي اسمك TechVision Agent') === -1) { pass++; console.log('PASS  [p2: LLM reply is never a system-prompt echo] — ' + JSON.stringify(freeText.slice(0, 80))); }
  else { fail++; console.log('FAIL  [p2: LLM echo guard] ' + JSON.stringify(freeText.slice(0, 200))); }
  // Voice through the panel's Native layer (no AudioContext in Node).
  const sp = await N.speak('أهلاً بيك', 'arz');
  if (sp && sp.ok && sp.wavBase64 && sp.wavBase64.length > 1000) { pass++; console.log('PASS  [p2: Native.speak returns wav]'); }
  else { fail++; console.log('FAIL  [p2: Native.speak] ' + JSON.stringify(sp && { ok: sp.ok, error: sp.error })); }
  const fs2 = require('fs');
  const sil = '/tmp/tvagent-p3unit-silence.wav';
  const n = 16000, buf = Buffer.alloc(44 + n * 2);
  buf.write('RIFF', 0); buf.writeUInt32LE(36 + n * 2, 4); buf.write('WAVE', 8);
  buf.write('fmt ', 12); buf.writeUInt32LE(16, 16); buf.writeUInt16LE(1, 20);
  buf.writeUInt16LE(1, 22); buf.writeUInt32LE(16000, 24); buf.writeUInt32LE(32000, 28);
  buf.writeUInt16LE(2, 32); buf.writeUInt16LE(16, 34); buf.write('data', 36);
  buf.writeUInt32LE(n * 2, 40);
  fs2.writeFileSync(sil, buf);
  const vad = await N.vadSegments(sil);
  if (vad && vad.ok && Array.isArray(vad.segments) && vad.segments.length === 0) { pass++; console.log('PASS  [p2: Native.vadSegments silence -> 0]'); }
  else { fail++; console.log('FAIL  [p2: Native.vadSegments] ' + JSON.stringify(vad)); }
  // Journal seam still works.
  if (typeof T.journalText() === 'string' && T.journalText().indexOf('لسه مفيش مهام') !== -1) { pass++; console.log('PASS  [p2: journal empty state]'); }
  else { fail++; console.log('FAIL  [p2: journal] ' + JSON.stringify(T.journalText())); }

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
