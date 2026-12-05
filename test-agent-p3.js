/* Node harness: load agent.js with DOM stubs, test intent routing +
   Phase 3 native bridge (0.2.0) (real tvagent.node via native-bridge.js).
   Run: node test-agent-p3.js  (exit 0 = all pass) */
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
  const lastTaskMsg = (global.__agentMsgs[global.__agentMsgs.length - 1] || {}).textContent || '';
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
  const sil = '/tmp/tvagent-p2unit-silence.wav';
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

  // ================= PHASE 3 =================
  console.log('== Phase 3: conversation memory ==');
  if (T.phase === 3) { pass++; console.log('PASS  [p3: seam phase is 3]'); }
  else { fail++; console.log('FAIL  [p3: seam phase] ' + T.phase); }
  if (T.Conversation && T.ConvMode && typeof T.Voice.voiceTurnFromWav === 'function' && typeof T.Voice.finishRecordingAndAnswer === 'function') { pass++; console.log('PASS  [p3: Conversation + ConvMode + voice-turn seams present]'); }
  else { fail++; console.log('FAIL  [p3: seams missing]'); }
  // Memory-backed localStorage for the persistence checks (the stub
  // above is a no-op store; agent.js reads window.localStorage live).
  const memStore = {};
  global.window.localStorage = {
    getItem(k) { return (k in memStore) ? memStore[k] : null; },
    setItem(k, v) { memStore[k] = String(v); },
    removeItem(k) { delete memStore[k]; }
  };
  const C = T.Conversation;
  C.clear();
  if (C.turns.length === 0) { pass++; console.log('PASS  [p3: memory clear]'); }
  else { fail++; console.log('FAIL  [p3: memory clear] ' + C.turns.length); }
  C.add('user', 'ازيك عامل ايه');
  C.add('agent', 'أهلاً بيك! أقدر أساعدك إزاي؟');
  if (C.turns.length === 2 && C.turns[0].role === 'user' && C.turns[1].role === 'agent') { pass++; console.log('PASS  [p3: memory records user+agent turns]'); }
  else { fail++; console.log('FAIL  [p3: memory turns] ' + JSON.stringify(C.turns)); }
  // Sticky dialect: a marker-less turn keeps the conversation dialect.
  if (C.dialectFor('تمام') === 'arz') { pass++; console.log('PASS  [p3: sticky dialect arz after an Egyptian turn]'); }
  else { fail++; console.log('FAIL  [p3: sticky dialect] ' + C.dialectFor('تمام')); }
  C.add('user', 'how many jobs do I have');
  if (C.dialectFor('ok') === 'en') { pass++; console.log('PASS  [p3: sticky dialect switches to en after an English turn]'); }
  else { fail++; console.log('FAIL  [p3: sticky dialect en] ' + C.dialectFor('ok')); }
  // Ring cap: 25 more turns -> exactly 20 kept, oldest dropped.
  for (let i = 0; i < 25; i++) C.add('user', 'turn ' + i);
  if (C.turns.length === 20 && C.turns[0].text === 'turn 5') { pass++; console.log('PASS  [p3: ring cap 20, oldest dropped]'); }
  else { fail++; console.log('FAIL  [p3: ring cap] len=' + C.turns.length + ' first=' + JSON.stringify(C.turns[0] && C.turns[0].text)); }
  // Persistence: the ring is saved as JSON; a fresh load reads it back.
  const savedRaw = memStore['tvAgentConversationV1'] || '';
  let savedOk = false;
  try { const sv = JSON.parse(savedRaw); savedOk = Array.isArray(sv.turns) && sv.turns.length === 20; } catch (e) { savedOk = false; }
  if (savedOk) { pass++; console.log('PASS  [p3: memory persisted to localStorage as JSON]'); }
  else { fail++; console.log('FAIL  [p3: memory persist] ' + savedRaw.slice(0, 120)); }
  C.turns = null; C.facts = null; C._load();
  if (C.turns.length === 20 && C.turns[0].text === 'turn 5') { pass++; console.log('PASS  [p3: memory reloads from localStorage]'); }
  else { fail++; console.log('FAIL  [p3: memory reload] len=' + (C.turns && C.turns.length)); }
  // History text for the LLM prompt + rolling summary + context.
  const hist = C.historyText();
  if (hist.indexOf('المستخدم: turn 24') !== -1 && hist.split('\n').length === 6) { pass++; console.log('PASS  [p3: historyText quotes last 6 turns]'); }
  else { fail++; console.log('FAIL  [p3: historyText] ' + JSON.stringify(hist.slice(0, 200))); }
  C.noteTask('create-backup-user', { name: 'احمد', role: 'admin' });
  if (C.summaryText().indexOf('احمد') !== -1 && C.summaryText().indexOf('create-backup-user') !== -1) { pass++; console.log('PASS  [p3: summaryText carries name + last task]'); }
  else { fail++; console.log('FAIL  [p3: summaryText] ' + C.summaryText()); }
  const ctxObj = C.contextObj();
  if (ctxObj.turns === 20 && ctxObj.lastSlots && ctxObj.lastSlots.name === 'احمد' && ctxObj.pendingTask === null && ctxObj.activeChoice === false) { pass++; console.log('PASS  [p3: contextObj shape (turns/lastSlots/pending/active)]'); }
  else { fail++; console.log('FAIL  [p3: contextObj] ' + JSON.stringify(ctxObj)); }
  C.clear();
  if (C.turns.length === 0 && (memStore['tvAgentConversationV1'] === undefined)) { pass++; console.log('PASS  [p3: memory clear removes the stored key]'); }
  else { fail++; console.log('FAIL  [p3: memory clear key] ' + JSON.stringify(Object.keys(memStore))); }

  console.log('== Phase 3: Rust follow-ups + carry-over (context-aware understand) ==');
  // NOTE: the panel's Native.understand takes only the text — the
  // context comes from Conversation, not from a caller arg — so the
  // Rust context contract is tested through the bridge directly
  // (same call the panel makes, with the context JSON string).
  const bridge = require('/home/hatch/workspace/.tvwork-agent-p3/src/agent/native-bridge.js');
  const jb = (s) => { try { return JSON.parse(s); } catch (e) { return null; } };
  const ctxArz = JSON.stringify({ dialect: 'arz', turns: 3, pendingTask: null, activeChoice: false, lastTask: '', lastSlots: {} });
  const ctxPend = JSON.stringify({ dialect: 'arz', turns: 2, pendingTask: { task: 'create-backup-user', slots: { name: 'احمد' }, missing: ['role'] }, activeChoice: false, lastTask: 'create-backup-user', lastSlots: { name: 'احمد' } });
  const ctxChoice = JSON.stringify({ dialect: 'arz', turns: 2, pendingTask: null, activeChoice: true, lastTask: '', lastSlots: {} });
  const uNext = jb(bridge.understand('والتانية؟', ctxArz));
  if (uNext && uNext.kind === 'followup' && uNext.ref === 'next') { pass++; console.log('PASS  [p3: Rust "والتانية؟" -> followup/next]'); }
  else { fail++; console.log('FAIL  [p3: Rust next] ' + JSON.stringify(uNext)); }
  const uNextNoCtx = jb(bridge.understand('والتانية؟', '{}'));
  if (uNextNoCtx && uNextNoCtx.kind !== 'followup') { pass++; console.log('PASS  [p3: Rust "والتانية؟" without context is NOT a follow-up]'); }
  else { fail++; console.log('FAIL  [p3: Rust next w/o ctx] ' + JSON.stringify(uNextNoCtx)); }
  const uResume = jb(bridge.understand('كمّل', ctxPend));
  if (uResume && uResume.kind === 'followup' && uResume.ref === 'resume') { pass++; console.log('PASS  [p3: Rust "كمّل" with pending task -> followup/resume]'); }
  else { fail++; console.log('FAIL  [p3: Rust resume] ' + JSON.stringify(uResume)); }
  const uCancel = jb(bridge.understand('لا', ctxChoice));
  if (uCancel && uCancel.kind === 'followup' && uCancel.ref === 'cancel') { pass++; console.log('PASS  [p3: Rust "لا" with active choice -> followup/cancel]'); }
  else { fail++; console.log('FAIL  [p3: Rust cancel] ' + JSON.stringify(uCancel)); }
  const uSalam = jb(bridge.understand('سلام', ctxChoice));
  if (uSalam && uSalam.kind !== 'followup') { pass++; console.log('PASS  [p3: Rust "سلام" is NOT a cancel (substring "لا" trap)]'); }
  else { fail++; console.log('FAIL  [p3: Rust salam] ' + JSON.stringify(uSalam)); }
  const uSticky = jb(bridge.understand('تمام', ctxArz));
  if (uSticky && uSticky.dialect === 'arz') { pass++; console.log('PASS  [p3: Rust sticky dialect arz on a marker-less turn]'); }
  else { fail++; console.log('FAIL  [p3: Rust sticky] ' + JSON.stringify(uSticky)); }
  const uMsa = jb(bridge.understand('ماذا تريد', ctxArz));
  if (uMsa && uMsa.dialect === 'ar') { pass++; console.log('PASS  [p3: Rust MSA markers still win over sticky arz]'); }
  else { fail++; console.log('FAIL  [p3: Rust MSA] ' + JSON.stringify(uMsa)); }
  const uCarry = jb(bridge.understand('اعمل لي يوزر على الكلاود بنفس الاسم', ctxPend));
  if (uCarry && uCarry.kind === 'task' && uCarry.slots && uCarry.slots.name === 'احمد' && (uCarry.carried || []).indexOf('name') !== -1 && (uCarry.missing || []).indexOf('name') === -1) { pass++; console.log('PASS  [p3: Rust "بنفس الاسم" carries name احمد from context]'); }
  else { fail++; console.log('FAIL  [p3: Rust carry] ' + JSON.stringify(uCarry && { slots: uCarry.slots, missing: uCarry.missing, carried: uCarry.carried })); }
  // Mirror parity for the same context cases.
  const mNext = T.Mirror.understand('والتانية؟', JSON.parse(ctxArz));
  const mResume = T.Mirror.understand('كمّل', JSON.parse(ctxPend));
  const mCarry = T.Mirror.understand('اعمل لي يوزر على الكلاود بنفس الاسم', JSON.parse(ctxPend));
  const mSalam = T.Mirror.understand('سلام', JSON.parse(ctxChoice));
  if (mNext && mNext.kind === 'followup' && mNext.ref === 'next' && mResume && mResume.kind === 'followup' && mResume.ref === 'resume' && mCarry && mCarry.slots && mCarry.slots.name === 'احمد' && mSalam && mSalam.kind !== 'followup') { pass++; console.log('PASS  [p3: Mirror parity on follow-up / resume / carry / salam]'); }
  else { fail++; console.log('FAIL  [p3: Mirror parity] next=' + JSON.stringify(mNext) + ' resume=' + JSON.stringify(mResume) + ' carry=' + JSON.stringify(mCarry && mCarry.slots) + ' salam=' + JSON.stringify(mSalam)); }

  console.log('== Phase 3: name extraction (no "على" hallucination) ==');
  const n1 = jb(bridge.understand('اعمل لي يوزر على الباك اب', '{}'));
  const n2 = jb(bridge.understand('اعمل لي يوزر على الكلاود بنفس الاسم', '{}'));
  const n3 = jb(bridge.understand('اعمل لي يوزر جديد على الباك اب اسمه احمد', '{}'));
  const n4 = jb(bridge.understand('اعمل لي يوزر على الباك اب اسمه علي', '{}'));
  const m1 = T.Mirror.understand('اعمل لي يوزر على الباك اب', {});
  const m3 = T.Mirror.understand('اعمل لي يوزر جديد على الباك اب اسمه احمد', {});
  const m4 = T.Mirror.understand('اعمل لي يوزر على الباك اب اسمه علي', {});
  if (n1 && (n1.missing || []).indexOf('name') !== -1 && !(n1.slots && n1.slots.name)) { pass++; console.log('PASS  [p3: Rust "يوزر على الباك اب" has NO name (was "علي")]'); }
  else { fail++; console.log('FAIL  [p3: Rust no-name] ' + JSON.stringify(n1 && n1.slots)); }
  if (n2 && (n2.missing || []).indexOf('name') !== -1) { pass++; console.log('PASS  [p3: Rust "بنفس الاسم" w/o context asks for the name]'); }
  else { fail++; console.log('FAIL  [p3: Rust no-name carry] ' + JSON.stringify(n2 && n2.slots)); }
  if (n3 && n3.slots && n3.slots.name === 'احمد' && n4 && n4.slots && n4.slots.name === 'علي') { pass++; console.log('PASS  [p3: Rust real names still extracted (احمد, علي)]'); }
  else { fail++; console.log('FAIL  [p3: Rust names] ' + JSON.stringify({ n3: n3 && n3.slots, n4: n4 && n4.slots })); }
  if (m1 && (m1.missing || []).indexOf('name') !== -1 && m3 && m3.slots && m3.slots.name === 'احمد' && m4 && m4.slots && m4.slots.name === 'علي') { pass++; console.log('PASS  [p3: Mirror parity on name extraction]'); }
  else { fail++; console.log('FAIL  [p3: Mirror names] ' + JSON.stringify({ m1: m1 && m1.slots, m3: m3 && m3.slots, m4: m4 && m4.slots })); }

  console.log('== Phase 3: Whisper-garble aliases (Jordanian TTS -> Whisper base) ==');
  // Measured 2026-12-05 via Piper synth + Whisper transcribe: "يوزر"
  // is heard as "ليزر", "باك اب" as "باكب"/"الباكي", "اسمه احمد" as
  // "يباسمه احنا". The task must still trigger; the name must NOT be
  // invented from the garble ("احنا" is "we", never a name).
  const g1 = jb(bridge.understand('أعمل ليزر جديد على الباك يباسمه احنا', '{}'));
  const g2 = jb(bridge.understand('أعمل يوزر على الباكي بسمه يحمة', '{}'));
  const g3 = jb(bridge.understand('اعمل باكب دلوقتي', '{}'));
  const g4 = jb(bridge.understand('أعمل ليزر على الكلاود', '{}'));
  const g5 = jb(bridge.understand('ليزر', '{}'));
  if (g1 && g1.kind === 'task' && g1.task === 'create-backup-user' && !(g1.slots && g1.slots.name) && (g1.missing || []).indexOf('name') !== -1) { pass++; console.log('PASS  [p3: garble "ليزر/الباك/يباسمه احنا" -> task, NO name (احنا guarded)]'); }
  else { fail++; console.log('FAIL  [p3: garble g1] ' + JSON.stringify(g1 && { task: g1.task, slots: g1.slots, missing: g1.missing })); }
  if (g2 && g2.kind === 'task' && g2.task === 'create-backup-user' && !(g2.slots && g2.slots.name)) { pass++; console.log('PASS  [p3: garble "الباكي/بسمه يحمة" -> task, NO name]'); }
  else { fail++; console.log('FAIL  [p3: garble g2] ' + JSON.stringify(g2 && { task: g2.task, slots: g2.slots })); }
  if (g3 && g3.kind === 'task' && g3.task === 'run-backup') { pass++; console.log('PASS  [p3: garble "اعمل باكب دلوقتي" -> run-backup]'); }
  else { fail++; console.log('FAIL  [p3: garble g3] ' + JSON.stringify(g3 && g3.task)); }
  if (g4 && g4.kind === 'task' && g4.task === 'create-cloud-user') { pass++; console.log('PASS  [p3: garble "ليزر على الكلاود" -> create-cloud-user]'); }
  else { fail++; console.log('FAIL  [p3: garble g4] ' + JSON.stringify(g4 && g4.task)); }
  if (g5 && g5.kind !== 'task') { pass++; console.log('PASS  [p3: bare "ليزر" alone is NOT a task]'); }
  else { fail++; console.log('FAIL  [p3: garble g5] ' + JSON.stringify(g5 && g5.task)); }
  const mg1 = T.Mirror.understand('أعمل ليزر جديد على الباك يباسمه احنا', {});
  const mg2 = T.Mirror.understand('أعمل يوزر على الباكي بسمه يحمة', {});
  const mg3 = T.Mirror.understand('اعمل باكب دلوقتي', {});
  if (mg1 && mg1.kind === 'task' && mg1.task === 'create-backup-user' && !(mg1.slots && mg1.slots.name) && mg2 && mg2.kind === 'task' && mg3 && mg3.kind === 'task' && mg3.task === 'run-backup') { pass++; console.log('PASS  [p3: Mirror parity on garble aliases]'); }
  else { fail++; console.log('FAIL  [p3: Mirror garble] ' + JSON.stringify({ mg1: mg1 && mg1.task, mg2: mg2 && mg2.task, mg3: mg3 && mg3.task })); }
  // Panel: "كام جوب" (Arabic spelling of "job") counts jobs. answer()
  // directly — submit() would route it into the task conversation the
  // p2 section left open (it asks for the missing role).
  global.__gateOpen = true;
  const jc = await T.answer('عندي كام جوب متسجل');
  if (jc && jc.text && jc.text.indexOf('شغلانة') !== -1) { pass++; console.log('PASS  [p3: typed "كام جوب" answers the job count]'); }
  else { fail++; console.log('FAIL  [p3: كام جوب] ' + JSON.stringify(jc && jc.text)); }

  console.log('== Phase 3: ConvMode pure logic ==');  const CM = T.ConvMode;
  const stopCases = [['خلاص', true], ['كفاية', true], ['وقف', true], ['وقف الباك اب', false], ['سلام', false], ['شكرا خلاص', true], ['', false], ['تمام خلاص', true], ['اوقف', true]];
  let stopOk = true;
  stopCases.forEach(([t, want]) => { if (CM.isStopPhrase(t) !== want) { stopOk = false; console.log('    stop-phrase mismatch: ' + JSON.stringify(t) + ' -> ' + CM.isStopPhrase(t) + ' want ' + want); } });
  if (stopOk) { pass++; console.log('PASS  [p3: isStopPhrase (خلاص/كفاية/وقف vs وقف الباك اب/سلام)]'); }
  else { fail++; console.log('FAIL  [p3: isStopPhrase]'); }
  // Auto-stop: silence before speech never fires; 2 speech bufs + 7
  // silence bufs fire; a mid-level buffer resets the silence count.
  const V = T.Voice;
  const st1 = { speechBufs: 0, silenceBufs: 0 };
  let firedEarly = false;
  for (let i = 0; i < 7; i++) if (V.autoStopState(0.001, st1)) firedEarly = true;
  const st2 = { speechBufs: 0, silenceBufs: 0 };
  V.autoStopState(0.05, st2); V.autoStopState(0.05, st2);
  let firedAt = -1;
  for (let i = 0; i < 8; i++) if (V.autoStopState(0.001, st2)) { firedAt = i; break; }
  const st3 = { speechBufs: 0, silenceBufs: 0 };
  V.autoStopState(0.05, st3); V.autoStopState(0.05, st3);
  for (let i = 0; i < 5; i++) V.autoStopState(0.001, st3);
  V.autoStopState(0.010, st3); // in-between level: silence count resets
  let firedAfterReset = false;
  for (let i = 0; i < 7; i++) if (V.autoStopState(0.001, st3)) firedAfterReset = true;
  if (!firedEarly && firedAt === 6 && firedAfterReset) { pass++; console.log('PASS  [p3: autoStopState fires after 2 speech + 7 silence bufs, resets on mid-level]'); }
  else { fail++; console.log('FAIL  [p3: autoStopState] early=' + firedEarly + ' at=' + firedAt + ' afterReset=' + firedAfterReset); }
  const rmsSil = V.rmsOf(new Float32Array(4096));
  const rmsLoud = V.rmsOf(new Float32Array(4096).fill(0.5));
  if (rmsSil === 0 && rmsLoud > 0.49 && rmsLoud < 0.51) { pass++; console.log('PASS  [p3: rmsOf (silence 0, constant 0.5)]'); }
  else { fail++; console.log('FAIL  [p3: rmsOf] ' + rmsSil + ' / ' + rmsLoud); }
  // Echo-strip: pure narration is discarded; narration + user words
  // keeps only the user words.
  V.lastNarration = 'بفتح صفحة الباك اب سيرفر';
  const echoPure = V.stripNarrationEcho('بفتح صفحة الباك اب سيرفر');
  const echoMixed = V.stripNarrationEcho('بفتح صفحة الباك اب سيرفر admin');
  const echoOther = V.stripNarrationEcho('عندي كام job؟');
  if (echoPure === '' && echoMixed === 'admin' && echoOther.indexOf('job') !== -1) { pass++; console.log('PASS  [p3: stripNarrationEcho (pure echo "", mixed keeps user words)]'); }
  else { fail++; console.log('FAIL  [p3: stripNarrationEcho] pure=' + JSON.stringify(echoPure) + ' mixed=' + JSON.stringify(echoMixed) + ' other=' + JSON.stringify(echoOther)); }
  // Speakable cap: long text is cut at a sentence boundary <= ~601.
  const longText = ('جملة قصيرة. ').repeat(80);
  const shortSp = V.speakable(longText);
  if (shortSp.length <= 601 && shortSp.length > 200 && V.speakable('أهلاً') === 'أهلاً') { pass++; console.log('PASS  [p3: speakable caps long replies, keeps short ones]'); }
  else { fail++; console.log('FAIL  [p3: speakable] len=' + shortSp.length); }

  console.log('== Phase 3: multi-turn conversation via submit ==');
  global.__gateOpen = true;
  global.__agentMsgs.length = 0;
  // The p2 section above leaves a task conversation open (it asked
  // for the missing role via answer() directly) — close it through
  // the public path before the multi-turn conversation starts.
  await T.submit('الغاء');
  C.clear();
  await T.submit('ازيك عامل ايه');
  if (C.turns.length === 2 && C.facts.dialect === 'arz') { pass++; console.log('PASS  [p3: greeting turn records 2 turns, sticky dialect arz]'); }
  else { fail++; console.log('FAIL  [p3: greeting turn] turns=' + C.turns.length + ' dialect=' + (C.facts && C.facts.dialect)); }
  await T.submit('عندي كام job؟');
  const afterQ1 = C.turns.length;
  const lastMsg1 = (global.__agentMsgs[global.__agentMsgs.length - 1] || {}).textContent || '';
  if (afterQ1 === 4 && lastMsg1.indexOf('1 شغلانة') !== -1 && C.lastList.length === 1 && C.lastList[0].label === 'MyDocs') { pass++; console.log('PASS  [p3: turn 1 records user+agent, jobCount lists MyDocs]'); }
  else { fail++; console.log('FAIL  [p3: turn 1] turns=' + afterQ1 + ' lastMsg=' + JSON.stringify(lastMsg1.slice(0, 120)) + ' list=' + JSON.stringify(C.lastList)); }
  // Second job appears -> "والتانية؟" names it with its last run.
  SAMPLE_TEMPLATES.push({ name: 'Photos', type: 'TEMPLATE', source: 'C:\\Photos', destination: 'D:\\Backups' });
  await T.submit('عندي كام job؟');
  await T.submit('والتانية؟');
  const lastMsg2 = (global.__agentMsgs[global.__agentMsgs.length - 1] || {}).textContent || '';
  if (lastMsg2.indexOf('التانية: Photos') !== -1) { pass++; console.log('PASS  [p3: turn 2 "والتانية؟" answers the second job from memory]'); }
  else { fail++; console.log('FAIL  [p3: turn 2 next] ' + JSON.stringify(lastMsg2.slice(0, 160))); }
  SAMPLE_TEMPLATES.pop();
  if (C.turns.length >= 6 && C.facts.dialect === 'arz') { pass++; console.log('PASS  [p3: conversation memory grew across turns, dialect sticky arz]'); }
  else { fail++; console.log('FAIL  [p3: memory across turns] turns=' + C.turns.length + ' dialect=' + (C.facts && C.facts.dialect)); }
  // "سلام" mid-task must NOT cancel the task conversation (the "لا"
  // substring trap, Phase 3 fix): the role slot is still fillable.
  global.__agentMsgs.length = 0;
  await T.submit('اعمل لي يوزر جديد على الباك اب اسمه احمد');
  await T.submit('سلام');
  await T.submit('admin');
  await new Promise((r) => setTimeout(r, 400));
  const lastTaskMsg3 = (global.__agentMsgs[global.__agentMsgs.length - 1] || {}).textContent || '';
  if (lastTaskMsg3.indexOf('الخطة جاهزة') !== -1) { pass++; console.log('PASS  [p3: "سلام" mid-task does not cancel; role admin completes the plan]'); }
  else { fail++; console.log('FAIL  [p3: salam mid-task] lastMsg=' + JSON.stringify(lastTaskMsg3.slice(0, 160))); }

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
