/* Node harness: load agent.js with DOM stubs, test intent routing.
   Run: node test-agent-p1.js  (exit 0 = all pass) */
'use strict';
const fs = require('fs');

function makeEl() {
  return {
    style: {}, classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
    setAttribute() {}, appendChild() {}, addEventListener() {}, removeEventListener() {},
    querySelector() { return makeEl(); }, querySelectorAll() { return []; },
    getElementById() { return null; },
    focus() {}, scrollIntoView() {}, click() {},
    textContent: '', innerHTML: '', value: '', checked: false,
    offsetParent: null
  };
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
    cloudMapdriveStatus: async () => ({ mappings: [] })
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

const src = fs.readFileSync('/home/hatch/workspace/.tvwork-agent-p1/src/agent/agent.js', 'utf-8');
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
  ['الصوت بيشتغل ازاي', 'لسه بيتجرب'],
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
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
