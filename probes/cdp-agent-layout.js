'use strict';
// CDP check (TechVision Agent Phase 1): every main view fits WITHOUT
// vertical or horizontal scrolling at several window sizes (1200x800
// noscroll baseline + small laptop up to desktop), AND the Agent's
// floating bot + panel (position:fixed overlays) never change document
// overflow and never cover the Settings gear, on any view at any size.
// Adapted from the cloud-restyle cdp-responsive.js (same seed, same tour).
// Usage: node cdp-agent-layout.js
const fs = require('fs');
const path = require('path');
const { spawn, execSync } = require('child_process');

const HOME = process.env.HOME;
const SCRATCH_HOME = '/home/hatch/workspace/.tvwork-agent-p1/regr-profile';
const DIR = path.join(HOME, 'workspace/.tvwork-agent-p1/probes');
const APP = path.join(HOME, 'workspace/.tvwork-agent-p1/rigs/app2-AGENTP1');
const ELECTRON = path.join(APP, 'node_modules/electron/dist/electron');
const VPN_STUB = path.join(HOME, 'workspace/.tvwork-agent-p1/probes/stubs/vpn');
const WG_STUB = path.join(HOME, 'workspace/.tvwork-agent-p1/probes/stubs/wireguard');
const PROFILE_DIR = path.join(SCRATCH_HOME, '.config/TechVision Backup/.techvision');
const HISTORY = path.join(PROFILE_DIR, 'jobs/history.json');
const SETTINGS = path.join(PROFILE_DIR, 'settings.json');
const CLOUD_JSON = path.join(PROFILE_DIR, 'cloud.json');
const WG_CONFIG = path.join(PROFILE_DIR, 'wireguard.json');
const VAULT = path.join(PROFILE_DIR, 'vault.json');
const BLOB = path.join(PROFILE_DIR, 'vault-unlock.json');
// P5 gate (2026-11-29): no vault at launch, so the startup prompt
// offers create and the unlock helper below creates the shared test
// key 'MasterPass123!'. The vault is deleted again at the end so the
// next driver sees the same state.
const MASTER_PW = 'MasterPass123!';
const DEST = path.join(HOME, 'workspace/.tvwork-agent-p1/probes/work/cdp-dest');
const SRC = path.join(HOME, 'workspace/.tvwork-agent-p1/probes/work/cdp-src');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const VIEWPORTS = [
  [1200, 800], // noscroll baseline (default window)
  [1024, 768],
  [1280, 800],
  [1366, 768],
  [1366, 700], // maximized window on a 1366x768 laptop (title bar + taskbar eat ~68px)
  [1600, 900],
  [1920, 1080],
];

async function main() {
  fs.mkdirSync(path.join(DIR, 'shots'), { recursive: true });
  fs.mkdirSync(DEST, { recursive: true });
  fs.mkdirSync(SRC, { recursive: true });
  fs.writeFileSync(path.join(SRC, 'cdp-file.txt'), 'cdp responsive seed file\n');
  const now = new Date();
  const tLast = new Date(now.getTime() - 2 * 3600 * 1000);
  const tFail = new Date(now.getTime() - 25 * 3600 * 1000);
  const tDocs = new Date(now.getTime() - 49 * 3600 * 1000);
  const seed = [
    { id: 'run-rp-1', jobId: 'job-file-server', name: 'File Server', type: 'full', status: 'completed', success: true, timestamp: tLast.toISOString(), files: 24816, size: 9040666624, duration: 1107, source: SRC, destination: DEST, schedule: { enabled: true, frequency: 'Daily', time: '23:58' } },
    { id: 'run-rp-2', jobId: 'job-docs', name: 'Docs Backup', type: 'incremental', status: 'completed', success: true, timestamp: tDocs.toISOString(), files: 812, size: 1288490189, duration: 300, source: SRC, destination: DEST, schedule: { enabled: true, frequency: 'Daily', time: '23:59' } },
    { id: 'run-rp-3', jobId: 'job-photos', name: 'Photos Backup', type: 'full', status: 'failed', success: false, timestamp: tFail.toISOString(), files: 0, size: 0, duration: 45, source: SRC, destination: DEST, schedule: { enabled: false } },
    { id: 'job-rp-pending', name: 'CDP Pending', type: 'template', status: 'pending', timestamp: now.toISOString(), files: 0, size: 0, duration: 0, source: SRC, destination: DEST, schedule: { enabled: false } }
  ];
  const JOBS_DIR = path.join(PROFILE_DIR, 'jobs');
  const JOBS_BACKUP = path.join(PROFILE_DIR, 'jobs-driver-backup');
  try { fs.renameSync(JOBS_DIR, JOBS_BACKUP); } catch (e) {}
  fs.mkdirSync(JOBS_DIR, { recursive: true });
  fs.writeFileSync(HISTORY, JSON.stringify(seed, null, 2));
  let cloudOrig = null;
  try { cloudOrig = fs.readFileSync(CLOUD_JSON, 'utf8'); } catch (e) {}
  const baseline = { server: { enabled: false, port: 8443, cert: null, users: [], accessMode: 'normal' }, clients: [] };
  const cloudSeed = cloudOrig ? JSON.parse(cloudOrig) : baseline;
  cloudSeed.server = cloudSeed.server || baseline.server;
  cloudSeed.server.enabled = false; cloudSeed.server.port = 8443;
  cloudSeed.server.users = [{ name: 'admin', root: SRC, canWrite: true, passwordHash: 'seed' }];
  cloudSeed.clients = [{ id: 'srv-rp-test', name: 'Home server', host: '192.168.16.10', port: 8443, user: 'admin', fingerprint: null, certPem: null, accessMode: 'normal', password: null }];
  fs.writeFileSync(CLOUD_JSON, JSON.stringify(cloudSeed));
  fs.writeFileSync(path.join(VPN_STUB, 'state'), 'connected');
  try { fs.unlinkSync(path.join(VPN_STUB, 'peers')); } catch (e) {}
  try { fs.rmSync(path.join(WG_STUB, 'tunnels'), { recursive: true, force: true }); } catch (e) {}
  let wgOrig = null;
  try { wgOrig = fs.readFileSync(WG_CONFIG, 'utf8'); } catch (e) {}
  try { fs.unlinkSync(WG_CONFIG); } catch (e) {}
  try { fs.unlinkSync(SETTINGS); } catch (e) {}
  // P5 gate: no vault at launch, so the startup prompt offers create.
  try { fs.unlinkSync(VAULT); } catch (e) {}
  try { fs.unlinkSync(BLOB); } catch (e) {}
  // A leftover Electron from an earlier run holds port 9222 and the
  // new driver would attach to that stale instance (old code in
  // memory) and measure the wrong heights — kill it first.
  try { execSync('pkill -f "[e]lectron.*remote-debugging-port"'); } catch (e) {}
  await sleep(1500);
  try { execSync('xdpyinfo -display :99 >/dev/null 2>&1 || (Xvfb :99 -screen 0 1280x1024x24 >/dev/null 2>&1 &)'); } catch (e) {}
  await sleep(800);

  const env = {
    ...process.env, DISPLAY: ':99', HOME: SCRATCH_HOME, XDG_CONFIG_HOME: path.join(SCRATCH_HOME, '.config'), TV_STUB_DIR: VPN_STUB, TV_WG_STUB_DIR: WG_STUB,
    PATH: path.join(WG_STUB, 'bin') + ':' + path.join(VPN_STUB, 'bin') + ':' + process.env.PATH,
  };
  const child = spawn(ELECTRON, [APP, '--no-sandbox', '--disable-gpu', '--remote-debugging-port=9433'], { env, stdio: 'ignore' });
  const finish = () => {
    try { child.kill(); } catch (e) {}
    try { fs.rmSync(JOBS_DIR, { recursive: true, force: true }); } catch (e) {}
    try { fs.renameSync(JOBS_BACKUP, JOBS_DIR); } catch (e) {}
    try { if (cloudOrig !== null) fs.writeFileSync(CLOUD_JSON, cloudOrig); else fs.unlinkSync(CLOUD_JSON); } catch (e) {}
    try { if (wgOrig !== null) fs.writeFileSync(WG_CONFIG, wgOrig); else fs.unlinkSync(WG_CONFIG); } catch (e) {}
    try { fs.rmSync(path.join(WG_STUB, 'tunnels'), { recursive: true, force: true }); } catch (e) {}
    // P5 gate: leave no vault for the next driver.
    try { fs.unlinkSync(VAULT); } catch (e) {}
    try { fs.unlinkSync(BLOB); } catch (e) {}
  };
  let target = null;
  for (let i = 0; i < 60; i++) {
    try {
      const list = await (await fetch('http://127.0.0.1:9433/json')).json();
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
    if (m.method === 'Runtime.exceptionThrown') errors.push('exception: ' + JSON.stringify(m.params.exceptionDetails).slice(0, 1000));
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
    if (r.exceptionDetails) return 'EVAL-ERROR: ' + JSON.stringify(r.exceptionDetails).slice(0, 200);
    return r.result ? r.result.value : undefined;
  };
  const pollFor = async (expr, ok, timeout) => {
    const end = Date.now() + (timeout || 8000);
    while (Date.now() < end) { const v = await ev(expr); if (ok(v)) return v; await sleep(400); }
    return await ev(expr);
  };
  await send('Runtime.enable');
  await send('Page.enable');

  let fail = 0;
  const check = (name, ok, extra) => {
    console.log((ok ? 'PASS ' : 'FAIL ') + name + (extra !== undefined ? ' — ' + extra : ''));
    if (!ok) fail++;
  };
  const measure = async () => ev(`(function(){var d=document.documentElement; return {overV: d.scrollHeight - window.innerHeight, overH: d.scrollWidth - window.innerWidth, docH: d.scrollHeight, winH: window.innerHeight, docW: d.scrollWidth, winW: window.innerWidth};})()`);
  const rectOf = async (sel) => ev(`(function(){var e=document.querySelector('${sel}'); if(!e) return null; var r=e.getBoundingClientRect(); return {x:Math.round(r.x),y:Math.round(r.y),w:Math.round(r.width),h:Math.round(r.height),vis: r.width>0 && r.height>0 && getComputedStyle(e).visibility!=='hidden'};})()`);
  const intersects = (a, b) => a && b && a.vis && b.vis && a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
  /* Agent overlay checks (shared by checkView and checkViewH): the bot
     must be visible and clear of the gear while the panel is closed,
     and opening the panel must not change document overflow (both are
     position:fixed overlays). */
  const checkAgentOverlay = async (vp, name, closed) => {
    const bot = await rectOf('#tvAgentBot');
    const gear = await rectOf('#settingsBtn');
    check(vp + ' ' + name + ' agent bot visible', !!bot && bot.vis, JSON.stringify(bot));
    check(vp + ' ' + name + ' agent bot clear of gear', !intersects(bot, gear), 'bot=' + JSON.stringify(bot) + ' gear=' + JSON.stringify(gear));
    const isOpen = await ev(`document.getElementById('tvAgentPanel').classList.contains('tv-agent-open')`);
    if (!isOpen) { await ev(`document.getElementById('tvAgentBot').click()`); await sleep(600); }
    const open = await measure();
    check(vp + ' ' + name + ' agent panel open does not change overflow', open && closed && open.overV === closed.overV && open.overH === closed.overH, 'closed overV=' + (closed && closed.overV) + ' overH=' + (closed && closed.overH) + ' | open overV=' + (open && open.overV) + ' overH=' + (open && open.overH));
    await ev(`document.getElementById('tvAgentClose').click()`); await sleep(400);
  };
  const checkView = async (vp, name) => {
    const m = await measure();
    // Mohamed's decision 2026-12-03 (Phase 4 Audit card): "سيب الـ scroll
    // للكارت ده" — the Cloud Server page is ALLOWED to scroll vertically
    // for the Audit card. Horizontal overflow is still a failure here
    // and on every other page. Reachability by scroll is proven live by
    // probes/cdp-audit-scroll.js (32/32).
    const overVok = name === 'cloud server' ? true : (m && m.overV <= 1);
    const ok = m && overVok && m.overH <= 1;
    console.log((ok ? 'PASS ' : 'FAIL ') + vp + ' ' + name + (m ? ' — overV=' + m.overV + ' overH=' + m.overH + ' doc=' + m.docH + 'x' + m.docW + ' win=' + m.winH + 'x' + m.winW + (name === 'cloud server' && m.overV > 1 ? ' (vertical scroll allowed for the audit card)' : '') : ' — no measurement'));
    if (!ok) fail++;
    await checkAgentOverlay(vp, name, m);
  };
  /* Horizontal-only check for the stacked Backup pages (same treatment
     as Cloud Server): vertical scroll allowed, horizontal overflow fails. */
  const checkViewH = async (vp, name) => {
    const m = await measure();
    const ok = m && m.overH <= 1;
    console.log((ok ? 'PASS ' : 'FAIL ') + vp + ' ' + name + (m ? ' — overV=' + m.overV + ' (allowed, stacked layout) overH=' + m.overH + ' doc=' + m.docH + 'x' + m.docW + ' win=' + m.winH + 'x' + m.winW : ' — no measurement'));
    if (!ok) fail++;
    await checkAgentOverlay(vp, name, m);
  };
  const openGroup = async (groupId) => {
    await ev(`(function(){var g=document.getElementById('${groupId}'); if(g && g.classList.contains('collapsed')) g.querySelector('.nav-group-head').click();})()`);
    await sleep(400);
  };
  const tour = async (vp, first) => {
    const label = vp[0] + 'x' + vp[1];
    // Dashboard.
    await ev(`document.querySelector('[data-nav="dashboard"]').click()`); await sleep(900);
    await checkView(label, 'dashboard');
    // Jobs.
    await openGroup('navGroupBackup');
    await ev(`document.querySelector('[data-nav="jobs"]').click()`); await sleep(900);
    await checkView(label, 'jobs');
    // Logs today + full.
    await ev(`document.querySelector('[data-nav="logs"]').click()`); await sleep(900);
    await checkView(label, 'logs today');
    await ev(`(function(){var b=document.querySelector('#logsTabs .log-tab[data-logtab="full"]'); if(b) b.click();})()`); await sleep(700);
    await checkView(label, 'logs full');
    // Wizard step 1 + step 5.
    await ev(`document.getElementById('navNewJob').click()`); await sleep(900);
    await checkView(label, 'wizard step 1');
    await ev(`document.getElementById('jobName').value='x';document.getElementById('sourceDir').value='D:\\\\Data';document.getElementById('destDir').value='E:\\\\B';`);
    for (let i = 0; i < 4; i++) { await ev(`document.getElementById('nextBtn').click()`); await sleep(350); }
    await checkView(label, 'wizard step 5');
    await ev(`document.getElementById('cancelBtn').click()`); await sleep(700);
    // Restore.
    await ev(`document.getElementById('navRestore').click()`); await sleep(900);
    await checkView(label, 'restore');
    await ev(`document.getElementById('restoreCancelBtn').click()`); await sleep(700);
    // Cloud: home, server, client, map network.
    await openGroup('navGroupCloud');
    await ev(`document.querySelector('[data-nav="cloud"]').click()`); await sleep(900);
    await checkView(label, 'cloud home');
    await ev(`document.querySelector('[data-nav="cloud-server"]').click()`); await sleep(900);
    await checkView(label, 'cloud server');
    await ev(`document.querySelector('[data-nav="cloud-client"]').click()`); await sleep(900);
    await checkView(label, 'cloud client');
    await ev(`document.querySelector('[data-nav="cloud-mapdrive"]').click()`); await sleep(900);
    await checkView(label, 'cloud map network');
    // Backup Client + Backup Server (dev2 pages): stacked layout like
    // Cloud Server — vertical scroll allowed, horizontal overflow fails.
    await openGroup('navGroupBackup');
    await ev(`document.querySelector('[data-nav="backup-client"]').click()`); await sleep(900);
    await checkViewH(label, 'backup client');
    await ev(`document.querySelector('[data-nav="backup-server"]').click()`); await sleep(900);
    await checkViewH(label, 'backup server');
    // Tailscale VPN.
    await openGroup('navGroupVpn');
    await ev(`document.querySelector('[data-nav="vpn"]').click()`);
    await pollFor(`(document.getElementById('vpnStatusText')||{}).textContent`, (t) => t === 'Connected', 15000);
    await sleep(600);
    await checkView(label, 'vpn connected');
    // WireGuard server + nat tabs (server started + peer added once,
    // on the first viewport — later viewports just visit the view).
    await openGroup('navGroupWireguard');
    await ev(`document.querySelector('[data-nav="wireguard"]').click()`);
    await ev(`document.querySelector('[data-wg-tab="server"]').click()`); await sleep(400);
    if (first) {
      await pollFor(`(document.getElementById('wgStatusText')||{}).textContent`, (t) => t === 'Off', 15000);
      await ev(`document.getElementById('wgServerBtn').click()`);
      await pollFor(`(document.getElementById('wgStatusText')||{}).textContent`, (t) => t === 'Server running', 15000);
      await ev(`document.getElementById('wgPeerKey').value = 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB='`);
      await ev(`document.getElementById('wgPeerHost').value = '192.168.1.49'`);
      await ev(`document.getElementById('wgPeerPort').value = '51820'`);
      await ev(`document.getElementById('wgPeerAddBtn').click()`);
      await pollFor(`document.querySelectorAll('#wgPeerList .vpn-peer').length`, (n) => n === 1, 15000);
      await sleep(600);
    } else { await sleep(800); }
    await checkView(label, 'wireguard running');
    await ev(`document.querySelector('[data-wg-tab="nat"]').click()`); await sleep(700);
    await checkView(label, 'wireguard nat');
    await ev(`document.querySelector('[data-wg-tab="server"]').click()`); await sleep(400);
    // Settings: all four tabs.
    await ev(`document.getElementById('settingsBtn').click()`); await sleep(800);
    await checkView(label, 'settings general');
    for (const tab of ['backup', 'security', 'email']) {
      await ev(`(function(){var b=document.querySelector('[data-settings-tab="${tab}"]'); if(b) b.click();})()`); await sleep(700);
      await checkView(label, 'settings ' + tab);
    }
    await ev(`document.getElementById('topBackBtn').click()`); await sleep(700);
  };

  // P5 gate: unlock before any check. No vault -> masterKeyModal ->
  // Settings > Security, create the shared test key. Vault exists ->
  // vaultModal -> unlock with the same key. Wait for the overlay to
  // hide; the create path lands on Settings, so go back to Dashboard.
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
  if (gatePath === 'create') { await ev(`document.querySelector('[data-nav="dashboard"]').click()`); await sleep(1000); }

  for (let vi = 0; vi < VIEWPORTS.length; vi++) {
    const vp = VIEWPORTS[vi];
    await send('Emulation.setDeviceMetricsOverride', { width: vp[0], height: vp[1], deviceScaleFactor: 1, mobile: false });
    await sleep(1200);
    await tour(vp, vi === 0);
  }

  console.log('renderer errors: ' + (errors.length ? errors.join(' | ') : 'none'));
  if (errors.length) fail += errors.length;
  console.log(fail === 0 ? 'AGENT-LAYOUT: ALL PASS' : 'AGENT-LAYOUT: ' + fail + ' FAILURES');
  finish();
  process.exit(fail === 0 ? 0 : 1);
}
main().catch((e) => { console.log('DRIVER ERROR', e); process.exit(2); });
