/**
 * TechVision Backup - Main Process
 * Electron main process for backup application
 */

const { app, BrowserWindow, ipcMain, dialog, Tray, Menu, nativeImage } = require('electron');
const os = require('os');
const path = require('path');
const fs = require('fs');
const https = require('https');
const { BackupEngine, JobConfig, BackupResult } = require('./techvision-core.js');
const { createVssProvider } = require('./vss.js');
const { RestoreEngine } = require('./restore.js');
const mailer = require('./mailer.js');
const vault = require('./vault.js');
const driveResolver = require('./drive-resolver.js');
const cloudServerMod = require('./cloud-server.js');
const cloudClient = require('./cloud-client.js');
// Backup Separation (Phase 1, 2026-12-03): the Backup server and
// its client are their own modules now — own users, own sessions,
// own login. The Backup client no longer depends on cloud-client.js.
const backupServerMod = require('./backup-server.js');
const backupClient = require('./backup-client.js');
const cloudMapDrive = require('./cloud-mapdrive.js');
const { createMediaProxy } = require('./cloud-media-proxy.js');
const cloudSavebackMod = require('./cloud-saveback.js');
const vpn = require('./vpn.js');
const wireguard = require('./wireguard.js');
const natGateway = require('./nat-gateway.js');
const wgControl = require('./wg-control.js');
const tvb = require('./tvb.js');
// How long a due scheduled job waits for a missing removable drive
// before it is recorded as failed (and emailed about): 2 hours.
const DRIVE_WAIT_MS = 2 * 60 * 60 * 1000;
// Master-password vault: the derived key lives ONLY in memory while
// the vault is unlocked. Nothing about the master password or any job
// password is ever written to disk in the clear.
let vaultKey = null;

// Scheduler vault key (2026-12-02): a SEPARATE copy of the derived
// key, for scheduled backups only. It is set (as a copy — never the
// same Buffer object) every time vaultKey is set, and it is NEVER
// cleared by lockVault() / a tray-hide lock: the UI gate re-locks,
// but a scheduled password job keeps running on time once the master
// password was entered once since app start. It is replaced — never
// just cleared — on vault reset / master-password change, and it is
// gone on a full quit: in-memory only, nothing is ever persisted.
// vault.lockVault() zeroes the key Buffer in place, so sharing the
// object with vaultKey would wipe this copy too — always copy.
let schedulerVaultKey = null;
// Replace the scheduler key with a fresh copy of `key` (zeroing the
// old copy first). Called at every site that sets vaultKey.
function setSchedulerVaultKey(key) {
  if (schedulerVaultKey && Buffer.isBuffer(schedulerVaultKey)) schedulerVaultKey.fill(0);
  schedulerVaultKey = key && Buffer.isBuffer(key) ? Buffer.from(key) : null;
}

// Round 3 — vault overhaul: the vault now also holds the Cloud
// client, SMTP and Tailscale secrets (generic secrets), and legacy
// plaintext passwords are migrated into the vault on first unlock.
// Machine keys (Cloud TLS private key, WireGuard private keys) stay
// plaintext by design — auto-start — and are NOT vault secrets.
//
// Master-password model (changed 2026-11-27, replaces the round-3
// "remember-me" agreement): the program asks for the master
// password at EVERY startup — there is NO silent auto-unlock and no
// remember-me blob is written. Typing the existing key unlocks the
// vault and all saved passwords work again. Creating a NEW key at
// startup (without the old one) REPLACES the vault: every saved
// password is lost, so the UI warns first and requires a
// confirmation. Changing the key in Settings (old key known) is the
// opposite: it re-encrypts the vault and saved passwords are KEPT.

// After any successful unlock: migrate any plaintext passwords still
// sitting in cloud.json / settings.json into the vault. Never
// throws — a failure here must never block the app.
// ---------- Master Password as the ENTRY GATE (Problem 5, 2026-11-28) ----------
// The gate is the vault key itself: `vaultKey !== null` means the
// user entered the correct master password (or just created one) and
// the program may load and show saved state. While it is null the
// program is BLANK — no jobs, no history, no settings, no Cloud /
// WireGuard / VPN state is loaded, and every IPC handler that reads
// or writes saved state refuses (GATE_LOCKED). This is an ACCESS
// gate, not at-rest encryption: jobs/settings files stay plaintext
// on disk, exactly as before — the running program simply will not
// show or use them without the key. See DESIGN-vault-gate.md.
//   openGate()  — after any successful unlock/setup/reset: load the
//                 saved state, resume the scheduler, start the
//                 services that must never start before the gate
//                 (Cloud server, Map reconnect, WG control), then
//                 tell the renderer to load its views.
//   closeGate() — on lock (tray hide / vault-lock): drop the
//                 in-memory state and tell the renderer to blank.
//                 Disk is untouched: locking must never delete anything.
let gateLoaded = false;
let deferredServicesStarted = false;
function isGateOpen() { return vaultKey !== null; }
function notifyGateOpened() {
  try { if (mainWindow && !mainWindow.isDestroyed()) mainWindow.webContents.send('gate-opened'); } catch (e) {}
}
function notifyGateClosed() {
  try { if (mainWindow && !mainWindow.isDestroyed()) mainWindow.webContents.send('gate-closed'); } catch (e) {}
}
async function openGate() {
  if (!isGateOpen() || gateLoaded) return;
  gateLoaded = true;
  loadStoredJobs(); // Load stored jobs on unlock — never before the gate
  // The locked-schedule list is only a gate-closed stand-in: refresh
  // it from the same disk state, so a run that started while locked
  // (or a job queued then) is never judged against a stale list.
  loadLockedSchedules();
  checkMissedSchedules(); // Email if the app was closed and a schedule was missed
  startScheduler(); // No-op when the startup timer already runs (see app.whenReady)
  startDeferredServices();
  notifyGateOpened();
}
function startDeferredServices() {
  if (deferredServicesStarted) return;
  deferredServicesStarted = true;
  // Cloud server: start it if it was left enabled — it must keep
  // serving while the app lives in the tray. (Once running it keeps
  // running while tray-locked: it has its own user auth.)
  // Backup server: same — it must keep serving while the app lives
  // in the tray, even when the Cloud app is off (the two apps share
  // one listener; the Backup app brings it up on its own when the
  // Cloud app is off). When the Cloud app is on, its start() brings
  // the listener up with the combined bind.
  try {
    const cloudOn = !!(getCloudConfig().server && getCloudConfig().server.enabled);
    const backupOn = !!(getBackupConfig().server && getBackupConfig().server.enabled);
    if (cloudOn || backupOn) {
      // Learn this machine's Tailscale name BEFORE starting, so a
      // certificate issued at start covers it (see
      // refreshServerTailscaleHostname). A slow or missing Tailscale
      // never blocks the start — the refresh gives up on its own.
      // (P1 hunk relocated here from app.whenReady: the gate defers
      // the auto-start to openGate, but the refresh-before-start
      // order still applies.)
      refreshServerTailscaleHostname().catch(() => {}).finally(() => {
        if (cloudOn) {
          getCloudServer().start().catch((e) => appendAppLog('error', '[Cloud] Auto-start failed: ' + (e && e.message ? e.message : e)));
        } else {
          // Cloud off, Backup on: bring the shared listener up for
          // the Backup app alone.
          getCloudServer().ensureListener().catch((e) => appendAppLog('error', '[Backup] Auto-start failed: ' + (e && e.message ? e.message : e)));
        }
      });
    }
    // Map network drives: reconnect the ones the user asked to keep.
    // Best-effort and silent — a missing server never blocks startup.
    reconnectMapDrives().catch(() => {});
    // WireGuard control channel: if the tunnel was left running
    // (server or client), the listener starts again so the other
    // gateway can wake this gateway's NAT. Best-effort — a bind
    // failure never blocks the app.
    refreshWgControl();
  } catch (e) {}
}
function closeGate() {
  // Drop the in-memory saved state: the next job/settings/cloud read
  // must find nothing until the gate opens again and reloads it.
  // Disk is untouched — a later correct password brings back exactly
  // what was there. (A backup running right now keeps its engine;
  // its completion record is written normally and shows after unlock.)
  jobHistory = [];
  cloudConfig = null;
  wgConfig = null;
  mapdriveState = null;
  gateLoaded = false;
  // Schedules keep running while locked: reload the templates from
  // disk, so jobs created/edited/deleted while the gate was open are
  // reflected exactly. Password jobs run too once the master password
  // was entered once since app start (the scheduler key survives the
  // lock); only a never-unlocked app skips password jobs.
  loadLockedSchedules();
  notifyGateClosed();
}

// Migration failures from the last unlock (obs8 fix #6): a plaintext
// password that could not be moved into the vault is never used, so a
// failed migration used to look exactly like "no credentials saved".
// The failures are kept here so the VPN status check can say what
// actually happened. Reset on every unlock; only ever read while the
// gate is open — every gate-open runs through afterVaultUnlocked
// first, and the vpn-verify-api handler refuses while locked.
let vaultMigrationFailures = [];
// Plain-English labels for migration failure sections.
function vaultMigrationSectionLabel(section) {
  if (section === 'apiToken') return 'API token';
  if (section === 'oauthSecret') return 'OAuth client secret';
  if (section === 'smtp') return 'SMTP password';
  if (section === 'cloud') return 'Cloud client password';
  if (section === 'settings') return 'settings file';
  return section || 'saved password';
}

function afterVaultUnlocked() {
  try {
    vaultMigrationFailures = [];
    if (vaultKey) {
      const moved = vault.migrateLegacySecrets(app.getPath('userData'), vaultKey);
      vaultMigrationFailures = (moved && Array.isArray(moved.failures)) ? moved.failures : [];
      if (moved.cloud || moved.smtp || moved.apiToken || moved.oauthSecret) {
        console.log('[Vault] Migrated plaintext passwords into the vault: ' + JSON.stringify(moved));
        appendAppLog('info', 'Moved saved passwords (Cloud, email, Tailscale) into the encrypted vault — they no longer sit in plain text in the settings files.');
        // The in-memory cloud config may still hold a legacy password
        // field that migration just deleted from disk: drop it so the
        // record reads from the vault from now on.
        try { const cfg = getCloudConfig(); for (const c of (cfg.clients || [])) { if (c.passwordInVault) delete c.password; } } catch (e) {}
      }
      if (vaultMigrationFailures.length) {
        const detail = vaultMigrationFailures.map((f) => vaultMigrationSectionLabel(f.section) + ': ' + (f.reason || 'unknown error')).join('; ');
        console.log('[Vault] Migration failed — some saved passwords could not be moved to the vault and are NOT used: ' + detail + '. Re-enter them to save them again.');
        appendAppLog('warn', 'Migration failed — could not move some saved passwords into the encrypted vault — they are still in plain text in the settings files and are NOT used: ' + detail + '. Re-enter them to save them again.');
      }
    }
  } catch (e) { console.log('[Vault] Migration failed: ' + (e && e.message ? e.message : e)); }
}

// Saved password for a Cloud server record: the vault secret when the
// record was migrated (passwordInVault), else the legacy plaintext
// field until migration runs. Never throws.
function getClientPassword(rec) {
  if (!rec) return null;
  try {
    if (rec.passwordInVault && vaultKey) {
      const pw = vault.getSecret(app.getPath('userData'), vaultKey, 'cloud-client:' + rec.id);
      if (pw) return pw;
    }
  } catch (e) {}
  return rec.password || null;
}

// Saved password for a Backup server record — the mirror of
// getClientPassword, under its own vault key ('backup-client:<id>'):
// the Backup client records live in backup.json, never in the Cloud
// client records, and their passwords never mix with Cloud ones.
function getBackupClientPassword(rec) {
  if (!rec) return null;
  try {
    if (rec.passwordInVault && vaultKey) {
      const pw = vault.getSecret(app.getPath('userData'), vaultKey, 'backup-client:' + rec.id);
      if (pw) return pw;
    }
  } catch (e) {}
  return rec.password || null;
}

// Local loopback media proxy (2026-11-28): a non-WinINET player
// (PotPlayer, VLC) cannot use the seeded Credential Manager login,
// so it gets 401 from DAV and exits code 1. The proxy serves the
// file to ANY player over plain HTTP on 127.0.0.1 with a one-time
// token URL, fetching upstream from DAV with the app's own
// credentials (Basic auth over pinned TLS). The resolver runs per
// fetch, so it always uses the LIVE session first (the password
// that just authenticated) and the saved record second — a token
// minted before a disconnect finds no credentials and serves
// nothing. Tokens carry no password and no DAV URL.
function resolveMediaProxyCredentials(serverId) {
  try {
    const conn = cloudSessions.get(serverId);
    const cfg = getCloudConfig();
    const rec = (cfg.clients || []).find((c) => c.id === serverId);
    if (!rec) return null;
    const certPem = (conn && conn.certPem) || rec.certPem || null;
    const user = (conn && conn.user) || rec.user;
    const password = (conn && conn.password) || getClientPassword(rec);
    if (!rec.host || !rec.port || !certPem || !user || !password) return null;
    return { host: rec.host, port: rec.port, certPem, user, password };
  } catch (e) { return null; }
}
const mediaProxy = createMediaProxy(resolveMediaProxyCredentials);

function readSettingsFile() {
  try {
    const p = path.join(app.getPath('userData'), '.techvision', 'settings.json');
    if (fs.existsSync(p)) { const s = JSON.parse(fs.readFileSync(p, 'utf-8')); return (s && typeof s === 'object') ? s : {}; }
  } catch (e) {}
  return {};
}

// obs8b fix #1: restore destinations the user picked, recorded so
// the startup .tvtmp sweep can cover them. settings.json is plain
// text and readable before the entry gate, so startup can read this
// list without loading any saved state. Bounded (last 10), deduped,
// most-recent first; never holds anything secret — plain folder
// paths only. Written by recordRestoreDir via read-modify-write of
// the on-disk file, so no other setting (including plaintext secrets
// waiting for migration) is ever lost by the write.
function readPersistedRestoreDirs() {
  try {
    const s = readSettingsFile();
    if (Array.isArray(s.restoreDirs)) return s.restoreDirs.filter((d) => typeof d === 'string' && d);
  } catch (e) {}
  return [];
}
function recordRestoreDir(dir) {
  try {
    if (typeof dir !== 'string' || !dir) return;
    const abs = path.resolve(dir);
    const settingsDir = path.join(app.getPath('userData'), '.techvision');
    const settingsPath = path.join(settingsDir, 'settings.json');
    let s = {};
    try { if (fs.existsSync(settingsPath)) s = JSON.parse(fs.readFileSync(settingsPath, 'utf-8')) || {}; } catch (e) { s = {}; }
    if (!s || typeof s !== 'object') s = {};
    let list = Array.isArray(s.restoreDirs) ? s.restoreDirs.filter((d) => typeof d === 'string' && d) : [];
    list = [abs, ...list.filter((d) => path.resolve(d) !== abs)].slice(0, 10);
    s.restoreDirs = list;
    if (!fs.existsSync(settingsDir)) fs.mkdirSync(settingsDir, { recursive: true });
    const tmp = settingsPath + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(s, null, 2));
    fs.renameSync(tmp, settingsPath);
  } catch (e) { /* recording a restore dir must never fail a restore */ }
}

// Tailscale credentials for the vpn.* API calls: the renderer only
// ever sends the non-secret client id (secrets no longer reach it).
// Secrets come from the vault when unlocked. There is NO plaintext
// fallback: a legacy plaintext token/secret still sitting in
// settings.json is moved into the vault by vault.migrateLegacySecrets
// (afterVaultUnlocked, at every unlock) and deleted from the file, so
// a token that is only in settings.json must never be used. The
// renderer value wins when it actually carries a secret (it never
// should).
function resolveVpnAuth(auth) {
  const a = (auth && typeof auth === 'object') ? Object.assign({}, auth) : {};
  const settings = readSettingsFile();
  const legacy = (settings.vpn && typeof settings.vpn === 'object') ? settings.vpn : {};
  try {
    if (vaultKey) {
      if (!a.apiToken) a.apiToken = vault.getSecret(app.getPath('userData'), vaultKey, 'tailscale-api-token') || a.apiToken;
      if (!a.clientSecret) a.clientSecret = vault.getSecret(app.getPath('userData'), vaultKey, 'tailscale-oauth-secret') || a.clientSecret;
    }
  } catch (e) {}
  // oauthClientId is not a secret, so reading it from settings is fine.
  if (!a.clientId && legacy.oauthClientId) a.clientId = legacy.oauthClientId;
  return a;
}

// Email settings with the SMTP password resolved: vault secret when
// unlocked, else the legacy plaintext field until migration runs.
// mailer.js itself only ever reads the file — it never touches the
// vault — so callers that send mail go through here.
function resolveEmailSettings() {
  const settings = readSettingsFile();
  const email = (settings.email && typeof settings.email === 'object') ? Object.assign({}, settings.email) : {};
  try {
    if (vaultKey) {
      const pw = vault.getSecret(app.getPath('userData'), vaultKey, 'smtp');
      if (pw) email.smtpPass = pw;
    }
  } catch (e) {}
  return email;
}

// Strip plaintext secrets out of a settings object before it leaves
// main (settings-get): the renderer never receives a password or
// token. Instead it gets *InVault flags so the fields can show
// "saved — leave blank to keep it". A legacy plaintext field still
// on disk also counts as saved until migration moves it.
function stripSecretsFromSettings(settings) {
  const s = (settings && typeof settings === 'object') ? JSON.parse(JSON.stringify(settings)) : {};
  if (!s.email || typeof s.email !== 'object') s.email = {};
  if (!s.vpn || typeof s.vpn !== 'object') s.vpn = {};
  let smtpSaved = false, tokenSaved = false, oauthSaved = false;
  try {
    if (vaultKey) {
      smtpSaved = vault.hasSecret(app.getPath('userData'), vaultKey, 'smtp');
      tokenSaved = vault.hasSecret(app.getPath('userData'), vaultKey, 'tailscale-api-token');
      oauthSaved = vault.hasSecret(app.getPath('userData'), vaultKey, 'tailscale-oauth-secret');
    }
  } catch (e) {}
  if (s.email.smtpPass) smtpSaved = true;
  if (s.vpn.apiToken) tokenSaved = true;
  if (s.vpn.oauthClientSecret) oauthSaved = true;
  // A flag already on disk stays true even while the vault is locked
  // (the secret is in the vault, just unreadable right now).
  if (s.email.smtpPassInVault) smtpSaved = true;
  if (s.vpn.apiTokenInVault) tokenSaved = true;
  if (s.vpn.oauthClientSecretInVault) oauthSaved = true;
  delete s.email.smtpPass;
  delete s.vpn.apiToken;
  delete s.vpn.oauthClientSecret;
  s.email.smtpPassInVault = smtpSaved;
  s.vpn.apiTokenInVault = tokenSaved;
  s.vpn.oauthClientSecretInVault = oauthSaved;
  return s;
}

// ---------- TechVision Cloud ----------
// Config file: <userData>/.techvision/cloud.json — { server, clients }.
// The server instance holds a reference to this object, so user edits
// apply without a restart (except port changes, which restart it).
let cloudConfig = null;
function cloudConfigPath() {
  return path.join(app.getPath('userData'), '.techvision', 'cloud.json');
}
function getCloudConfig() {
  if (cloudConfig) return cloudConfig;
  try {
    const p = cloudConfigPath();
    if (fs.existsSync(p)) cloudConfig = JSON.parse(fs.readFileSync(p, 'utf-8'));
  } catch (e) { cloudConfig = null; }
  if (!cloudConfig || typeof cloudConfig !== 'object') cloudConfig = {};
  if (!cloudConfig.server || typeof cloudConfig.server !== 'object') cloudConfig.server = cloudServerMod.defaultServerConfig();
  if (!Array.isArray(cloudConfig.clients)) cloudConfig.clients = [];
  // Open mode: how a double-click opens a file — 'direct' (mapped
  // drive, then Office direct, then temp + save-back) or 'temp'
  // (always temp + save-back). The user picks it in the browser
  // toolbar; no mode ever creates a drive letter.
  if (cloudConfig.openMode !== 'temp' && cloudConfig.openMode !== 'direct') cloudConfig.openMode = 'direct';
  return cloudConfig;
}
function saveCloudConfig() {
  try {
    const dir = path.join(app.getPath('userData'), '.techvision');
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    const tmp = cloudConfigPath() + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(getCloudConfig(), null, 2));
    fs.renameSync(tmp, cloudConfigPath());
  } catch (e) { console.error('[Main] Could not save cloud config:', e.message); }
}
let cloudServer = null;
function getCloudServer() {
  if (!cloudServer) {
    cloudServer = new cloudServerMod.CloudServer({
      config: getCloudConfig(),
      onConfigChange: () => saveCloudConfig(),
      log: (level, message) => appendAppLog(level, message),
      // The WireGuard server tunnel address (wireguard.json
      // server.address, exactly as configured): the per-app gate
      // admits tunnel sources only in WireGuard mode, and a
      // WG-mode app with no tunnel address refuses to start
      // (cloud-server.js _validateWgModes). Read live at start
      // time so a WireGuard address change is picked up on
      // restart. Strict: no default is applied here — when no
      // address was ever configured this returns null and the
      // Cloud server refuses to start in WireGuard mode instead
      // of silently using the default 10.0.0.1
      // (getWgTunnelAddressStrict). Normal/Tailscale modes never
      // use this address.
      tunnelAddress: () => getWgTunnelAddressStrict(),
      // The persistent Cloud Audit Log (cloud-audit.json, next
      // to cloud.json) — lockouts and mode switches for the
      // admin, the counterpart of the Backup audit (Phase 4).
      cloudAuditFile: path.join(app.getPath('userData'), '.techvision', 'cloud-audit.json'),
      // Backup Separation (Phase 1, 2026-12-03): the Backup server
      // is its own app now (backup-server.js) with its own users,
      // sessions and audit. It shares this server's HTTPS listener
      // (port 8443, one cert) and is reached lazily here — the
      // Backup server is created after the Cloud server, so the
      // instance does not exist at construction time.
      backupApp: () => getBackupServer(),
    });
  }
  return cloudServer;
}

// ---------- Backup Server (Phase 1, 2026-12-03) ----------
// backup.json: { server: { enabled, accessMode }, clients: [...] }.
// No port lives here: the Backup app shares the Cloud listener's
// port (8443) and the Backup page only displays it. No certificate
// lives here either: the TLS cert is shared transport, owned by
// the listener. `local` is the default mode — the Backup server's
// natural home is the same network, with no outside service.
let backupConfig = null;
function backupConfigPath() {
  return path.join(app.getPath('userData'), '.techvision', 'backup.json');
}
function getBackupConfig() {
  if (backupConfig) return backupConfig;
  try {
    const p = backupConfigPath();
    if (fs.existsSync(p)) backupConfig = JSON.parse(fs.readFileSync(p, 'utf-8'));
  } catch (e) { backupConfig = null; }
  if (!backupConfig || typeof backupConfig !== 'object') backupConfig = {};
  if (!backupConfig.server || typeof backupConfig.server !== 'object') backupConfig.server = backupServerMod.defaultBackupServerConfig();
  if (!Array.isArray(backupConfig.clients)) backupConfig.clients = [];
  return backupConfig;
}
function saveBackupConfig() {
  try {
    const dir = path.join(app.getPath('userData'), '.techvision');
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    const tmp = backupConfigPath() + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(getBackupConfig(), null, 2));
    fs.renameSync(tmp, backupConfigPath());
  } catch (e) { console.error('[Main] Could not save backup config:', e.message); }
}
// Backup access mode, normalized. 'local' is the default: direct
// from the same network, from the program itself, no outside
// service. Anything else unknown normalizes to it — an old or
// hand-edited config never silently becomes Normal (the mode that
// advertises a public address).
function backupAccessMode(v) {
  const m = String(v || 'local').trim().toLowerCase();
  if (m === 'normal' || m === 'tailscale' || m === 'wireguard') return m;
  return 'local';
}
let backupServer = null;
function getBackupServer() {
  if (!backupServer) {
    backupServer = new backupServerMod.BackupServer({
      config: getBackupConfig(),
      usersFile: path.join(app.getPath('userData'), '.techvision', 'backup-users.json'),
      onConfigChange: () => saveBackupConfig(),
      log: (level, message) => appendAppLog(level, message),
      // The WireGuard server tunnel address, same strict source as
      // the Cloud server: the per-app gate admits tunnel sources
      // only in WireGuard mode, and a WG-mode app with no tunnel
      // address refuses to start. The listener itself always
      // binds 0.0.0.0 (Phase 4).
      tunnelAddress: () => getWgTunnelAddressStrict(),
      // The Backup Client provider: the SAME object the Cloud
      // server used before the move — the server's own Backup
      // store, same engine, same job store, so a remote run is
      // identical to a local one.
      backup: backupProvider(),
      // The persistent Backup Audit Log lives next to cloud.json
      // (backup-audit.json) — the SAME file the Cloud server wrote
      // before the move, so the audit history survives it.
      backupAuditFile: path.join(app.getPath('userData'), '.techvision', 'backup-audit.json'),
      // F3: the Backup endpoints gate-check the Master Password
      // lock — a session authenticated before the lock gets empty
      // reads while locked, and writes refuse while locked.
      isBackupGateLocked: () => !isGateOpen(),
    });
  }
  return backupServer;
}

// The Backup Client provider, shared by the Cloud server (before
// the move) and the Backup server (now): the server's /api/backup/*
// endpoints read and write the SERVER's own Backup store through
// these functions — same sources the local Jobs/Logs views read
// (jobHistory, activeJobs, app.log). Extracted from getCloudServer
// unchanged, so the move changes no behaviour.
function backupProvider() {
  return {
    listJobs: () => backupClientPublicJobs(),
    listHistory: () => backupClientPublicHistory(),
    getLogs: () => readAppLogLines(300),
    listRunning: () => backupClientPublicRunning(),
    getJob: (id) => backupClientGetJob(id),
    createJob: (config, passwords) => backupClientCreateJob(config, passwords),
    updateJob: (id, config, rev, passwords) => backupClientUpdateJob(id, config, rev, passwords),
    deleteJob: (id) => backupClientDeleteJob(id),
    runJob: (id) => backupClientRunJob(id),
    stopJob: (id) => backupClientStopJob(id),
    restoreJob: (id, destination) => backupClientRestoreJob(id, destination),
  };
}

// ---------- TechVision Backup Client (Phase 1) — server-side data ----------
// Public (client-safe) views of this machine's Backup store, for the
// Cloud server's /api/backup/* endpoints. Every shape is a whitelist:
// only the fields a remote viewer needs are copied out, and any key
// whose name contains "password" is dropped at every level — a job
// password or the Master Password can never travel to a client,
// even if a future job field carries one. (The server strips
// password keys a second time before sending — belt and braces.)
function backupClientStripPasswords(value) {
  if (Array.isArray(value)) return value.map(backupClientStripPasswords);
  if (value && typeof value === 'object') {
    const out = {};
    for (const k of Object.keys(value)) {
      // A boolean flag is never a secret: zipPasswordEnabled only
      // says a password EXISTS, so it survives — only string /
      // object values are stripped.
      if (/password/i.test(k) && typeof value[k] !== 'boolean') continue;
      out[k] = backupClientStripPasswords(value[k]);
    }
    return out;
  }
  return value;
}

// Backup Client (Phase 3): a job's STABLE keys for the per-job
// restriction (same scheme as backupJobKeys in backup-server.js —
// keep the two in sync). 'file:<templateFile>' is stable across
// restarts; 'id:<id>' is stable for every job the current code
// creates and for run-only jobs. The client stores both keys per
// job when an Admin restricts a user, and the server matches on
// ANY of them, so a restriction survives a restart and a
// legacy-job edit. Filenames and ids — never secrets.
function backupClientJobKeys(j) {
  const keys = [];
  if (j && typeof j.templateFile === 'string' && j.templateFile) keys.push('file:' + j.templateFile);
  if (j && j.id) keys.push('id:' + String(j.id));
  return keys;
}

function backupClientPublicJobs() {
  return (jobHistory || []).map((j) => backupClientStripPasswords({
    id: j.id || null,
    // Phase 3: the stable job keys (see backupClientJobKeys) —
    // the Admin's per-job restriction is keyed on these, and the
    // client needs them to offer the restriction checklist. A
    // template filename like <fileId>.json carries no secret.
    templateFile: j.templateFile || null,
    jobKeys: backupClientJobKeys(j),
    name: j.name || 'Unnamed Job',
    source: j.source || null,
    destination: j.destination || null,
    // Phase 2 fix (found while wiring the client edit form): the
    // public shape reported `type: j.schedule.type`, but the local
    // schedule shape carries `frequency` ('Daily' | 'Weekly' |
    // 'Monthly' | 'Custom') — so type was always null and the
    // client Jobs table could never show the frequency. Report
    // `frequency` (and keep `type` as an alias for old clients).
    // `rev` is the edit-conflict revision: bumped on every save.
    rev: (typeof j.rev === 'number' ? j.rev : 0),
    updatedAt: j.updatedAt || null,
    schedule: (j.schedule && typeof j.schedule === 'object')
      ? { enabled: !!j.schedule.enabled, frequency: j.schedule.frequency || null, type: j.schedule.frequency || null, time: j.schedule.time || null, days: Array.isArray(j.schedule.days) ? j.schedule.days.slice() : null }
      : { enabled: false },
    compression: j.compression || null,
    compress: j.compress !== undefined ? !!j.compress : undefined,
    allowIncremental: !!j.allowIncremental,
    encryptionEnabled: j.encryptionEnabled === true,
    zipPasswordEnabled: j.zipPasswordEnabled === true,
    includePatterns: Array.isArray(j.includePatterns) ? j.includePatterns.slice() : undefined,
    excludePatterns: Array.isArray(j.excludePatterns) ? j.excludePatterns.slice() : undefined,
    status: j.status || 'pending',
    type: j.type || 'full',
    lastRun: j.timestamp || null,
    runCount: j.runCount || 0,
    files: j.files || 0,
    size: j.size || 0,
    duration: j.duration || 0,
    lastBackupPath: (j.result && j.result.backup_path) || null,
  }));
}

function backupClientPublicHistory() {
  const runs = [];
  for (const j of (jobHistory || [])) {
    for (const r of (j.runs || [])) {
      runs.push(backupClientStripPasswords({
        id: r.id || null,
        jobId: j.id || r.jobId || null,
        // Phase 3: the parent job's stable keys, so the server can
        // filter history for a restricted user without a second
        // lookup (the dispatcher still re-resolves them itself).
        jobKeys: backupClientJobKeys(j),
        jobName: j.name || 'Unnamed Job',
        type: r.type || 'full',
        status: r.status || null,
        success: !!r.success,
        source: r.source || j.source || null,
        destination: r.destination || j.destination || null,
        timestamp: r.timestamp || null,
        startedAt: r.startedAt || null,
        origin: r.origin || null,
        files: r.files || 0,
        size: r.size || 0,
        duration: r.duration || 0,
        error: r.error || null,
      }));
    }
  }
  // Newest first — the client shows the latest runs at the top.
  runs.sort((a, b) => String(b.timestamp || '').localeCompare(String(a.timestamp || '')));
  return runs;
}

function backupClientPublicRunning() {
  // Phase 2: each running backup carries its live progress (see
  // recordRunProgress), and server-side restores in flight ride
  // along as kind 'restore' so the client sees them the same way.
  const jobKeysFor = (jobId) => {
    if (!jobId) return [];
    const j = (jobHistory || []).find((x) => x.id === jobId);
    return j ? backupClientJobKeys(j) : ['id:' + String(jobId)];
  };
  const runs = Array.from(activeJobs.values()).map((a) => backupClientStripPasswords({
    kind: 'backup',
    jobId: a.jobId || null,
    // Phase 3: stable keys, so the server can filter the running
    // list for a restricted user.
    jobKeys: jobKeysFor(a.jobId),
    name: a.name || 'Unnamed Job',
    status: a.status || 'running',
    progress: a.progress || null,
  }));
  for (const r of activeRestores.values()) {
    runs.push(backupClientStripPasswords({
      kind: 'restore',
      restoreId: r.id,
      jobId: r.jobId || null,
      jobKeys: jobKeysFor(r.jobId),
      name: r.name || 'Unnamed Job',
      status: r.status || 'running',
      progress: r.progress || null,
      destination: r.destination || null,
      files: r.files || 0,
      error: r.error || null,
    }));
  }
  return runs;
}

// Full (edit-form) view of one job: the template as saved on disk,
// with its revision — the client wizard edits from this, never from
// the summary list. Passwords are stripped by the caller (the
// server strips again before sending); the flags stay so the form
// can show "a password is set" without ever seeing the value.
function backupClientGetJob(id) {
  const job = (jobHistory || []).find((j) => j.id === id) || null;
  if (!job) return null;
  const tpl = normalizeJobObject(Object.assign({}, job, { loaded: true }));
  if (!tpl) return null;
  tpl.rev = (typeof job.rev === 'number' ? job.rev : 0);
  tpl.updatedAt = job.updatedAt || null;
  // Phase 3: stable keys on the full view too (the edit form and
  // the server's restriction check both read them off the job).
  tpl.jobKeys = backupClientJobKeys(tpl);
  return tpl;
}

// The vault key the SERVER side may use for job passwords: the
// unlocked Master Password key when the gate is open, else the
// scheduler key (set when the master password was entered once
// since app start). Null means the vault cannot be written — a
// password job created from a client then fails with a clear
// VAULT_LOCKED error instead of saving a job whose password is
// lost. Same fallback resolveBackupPassword already uses.
function serverVaultKey() {
  return vaultKey || schedulerVaultKey || null;
}

// ---------- Backup Client (Phase 2) — provider: writes ----------
// These run the server's own engine and job store, so a remote run
// is identical to a local one. They all refuse while the server's
// Master Password gate is closed (SERVER_LOCKED): the in-memory job
// store only exists while unlocked, and a parallel locked-mode store
// would bypass the gate's deliberate blanking and go stale against
// the scheduler's lockedSchedules. The client shows the message and
// the user unlocks on the server machine — the normal serving state
// is unlocked (the plan: password jobs run "after first unlock on
// the server itself"). Stop is the exception: it needs no job store
// and no vault key — a run in flight keeps its engine while locked,
// and stopping it must work (the local Stop button has no gate
// check either).
const SERVER_LOCKED_MESSAGE = 'The server\'s Master Password gate is locked. Unlock it on the server machine first, then try again.';
function backupClientGateCheck() {
  if (!isGateOpen()) return { error: 'SERVER_LOCKED', message: SERVER_LOCKED_MESSAGE };
  return null;
}

function backupClientCreateJob(config, passwords) {
  const gate = backupClientGateCheck();
  if (gate) return Promise.resolve(gate);
  const pw = passwords || {};
  const key = serverVaultKey();
  if ((config.encryptionEnabled || config.zipPasswordEnabled) && !key) {
    return Promise.resolve({ error: 'SERVER_LOCKED', message: SERVER_LOCKED_MESSAGE });
  }
  const id = 'job-' + Date.now().toString(36) + '-' + require('crypto').randomBytes(4).toString('hex');
  if ((jobHistory || []).some((j) => j.id === id)) return Promise.resolve({ error: 'Could not create the job. Try again.' });
  const cfg = Object.assign({}, config, { id: id });
  return saveJobTemplate(cfg).then((saved) => {
    if (!saved || !saved.success) return { error: (saved && saved.error) || 'Could not save the job.' };
    if (cfg.encryptionEnabled && pw.encryptionPassword) {
      try { vault.storeJobPassword(app.getPath('userData'), key, id, pw.encryptionPassword); }
      catch (e) { return { error: 'Job saved, but the backup password could not be stored: ' + e.message }; }
    }
    if (cfg.zipPasswordEnabled && pw.zipPassword) {
      try { vault.storeSecret(app.getPath('userData'), key, 'job-zip-password:' + id, pw.zipPassword); }
      catch (e) { return { error: 'Job saved, but the ZIP password could not be stored: ' + e.message }; }
    }
    return { job: backupClientGetJob(id) };
  });
}

function backupClientUpdateJob(id, config, rev, passwords) {
  const gate = backupClientGateCheck();
  if (gate) return Promise.resolve(gate);
  const job = (jobHistory || []).find((j) => j.id === id);
  if (!job) return Promise.resolve({ error: 'Job not found.' });
  const currentRev = (typeof job.rev === 'number' ? job.rev : 0);
  if (rev !== currentRev) return Promise.resolve({ conflict: true, job: backupClientGetJob(id) });
  const pw = passwords || {};
  const key = serverVaultKey();
  const wasEncrypted = job.encryptionEnabled === true;
  const wasZip = job.zipPasswordEnabled === true;
  // A password job keeps its stored password unless a new one is
  // explicitly given — but an enabled flag with NO stored password
  // anywhere is a broken job: refuse before saving, so the edit
  // cannot silently create one.
  if (config.encryptionEnabled && !pw.encryptionPassword) {
    if (!key) return Promise.resolve({ error: 'SERVER_LOCKED', message: SERVER_LOCKED_MESSAGE });
    if (!vault.hasJobPassword(app.getPath('userData'), key, id)) {
      return Promise.resolve({ error: 'This job is encrypted but no backup password is saved for it. Enter a new backup password.' });
    }
  }
  if (config.zipPasswordEnabled && !pw.zipPassword) {
    if (!key) return Promise.resolve({ error: 'SERVER_LOCKED', message: SERVER_LOCKED_MESSAGE });
    if (!vault.hasSecret(app.getPath('userData'), key, 'job-zip-password:' + id)) {
      return Promise.resolve({ error: 'This job has a ZIP password but none is saved for it. Enter a new ZIP password.' });
    }
  }
  const cfg = Object.assign({}, config, { id: id });
  // The server keeps the stored patterns when an update omits the
  // pattern keys (validateBackupJobConfig leaves them out of the
  // config): carry them here, so the saved template keeps them too
  // instead of dropping the keys. An explicit [] is a real clear
  // and passes through untouched (the key is present).
  if (cfg.includePatterns === undefined) cfg.includePatterns = Array.isArray(job.includePatterns) ? job.includePatterns.slice() : [];
  if (cfg.excludePatterns === undefined) cfg.excludePatterns = Array.isArray(job.excludePatterns) ? job.excludePatterns.slice() : [];
  return saveJobTemplate(cfg).then((saved) => {
    if (!saved || !saved.success) return { error: (saved && saved.error) || 'Could not save the job.' };
    try {
      if (config.encryptionEnabled && pw.encryptionPassword) vault.storeJobPassword(app.getPath('userData'), key, id, pw.encryptionPassword);
      if (!config.encryptionEnabled && wasEncrypted) vault.removeJobPassword(app.getPath('userData'), key, id);
      if (config.zipPasswordEnabled && pw.zipPassword) vault.storeSecret(app.getPath('userData'), key, 'job-zip-password:' + id, pw.zipPassword);
      if (!config.zipPasswordEnabled && wasZip) vault.removeSecret(app.getPath('userData'), key, 'job-zip-password:' + id);
    } catch (e) {
      return { error: 'Job saved, but the password could not be updated: ' + e.message };
    }
    return { job: backupClientGetJob(id) };
  });
}

function backupClientDeleteJob(id) {
  const gate = backupClientGateCheck();
  if (gate) return gate;
  // deleteJobById is shared with the local Jobs view: template +
  // history + waiting + schedule all go (delete means delete).
  // Vault passwords are left alone, exactly as a local delete
  // leaves them — they are keyed by the deleted job's id and are
  // never returned to any client.
  return deleteJobById(id);
}

async function backupClientRunJob(id) {
  const gate = backupClientGateCheck();
  if (gate) return gate;
  const job = (jobHistory || []).find((j) => j.id === id);
  if (!job) return { error: 'Job not found.' };
  const jobName = job.name || 'Unnamed Job';
  // Same pre-flight as the local job-run-backup handler: never run
  // the same job twice, resolve removable drives first, resolve
  // passwords from the vault. The run itself starts in the
  // background (fire-and-forget): the HTTP call returns at once
  // with { started / queued } and the client polls /api/backup/
  // running for live progress — a run outlasts the 15s client
  // timeout, so awaiting it here would always fail the call.
  if (isJobActiveOrQueued(jobName, job.id)) {
    return { error: 'ALREADY_RUNNING', message: 'A backup of "' + jobName + '" is already running.' };
  }
  const src = await driveResolver.resolvePathAsync(jobPathValue(job.source), job.sourceDriveMatch || job.sourceVolumeLabel || null);
  const dst = await driveResolver.resolvePathAsync(jobPathValue(job.destination), job.destinationDriveMatch || job.destinationVolumeLabel || null);
  if (!jobHistory.includes(job)) return { error: 'Job was deleted or changed before the backup started.' };
  const missing = !src.found ? { which: 'source', res: src } : ((!dst.found && dst.drivePresent === false) ? { which: 'destination', res: dst } : null);
  if (missing) {
    const errText = (missing.which === 'source' ? 'Source' : 'Destination') + ' drive not found: ' + missing.res.path + ' — plug the disk back in and run again.';
    appendAppLog('error', 'Manual backup "' + jobName + '" FAILED: ' + errText);
    return { error: 'SOURCE_DRIVE_NOT_FOUND', message: errText };
  }
  const backupConfig = {
    name: job.name,
    source: src.remapped ? src.path : job.source,
    destination: dst.remapped ? dst.path : job.destination,
    compression: job.compression,
    compress: job.compress,
    encryptionEnabled: job.encryptionEnabled === true,
    zipPasswordEnabled: job.zipPasswordEnabled === true,
    allowIncremental: job.allowIncremental,
    includePatterns: job.includePatterns,
    excludePatterns: job.excludePatterns,
    id: job.id,
    options: job.options || {}
  };
  if (backupConfig.encryptionEnabled) {
    const p = resolveBackupPassword(backupConfig);
    if (!p) return { error: 'ENCRYPTION_PASSWORD_REQUIRED', message: 'This backup is encrypted and no password is saved on the server. Unlock the vault on the server machine and try again.' };
    backupConfig.encryptionPassword = p;
  }
  if (backupConfig.zipPasswordEnabled) {
    const zp = resolveZipPassword(backupConfig);
    if (!zp) return { error: 'ZIP_PASSWORD_REQUIRED', message: 'This backup has a ZIP password and none is saved on the server. Unlock the vault on the server machine and try again.' };
    backupConfig.zipPassword = zp;
  }
  const useIncremental = backupConfig.allowIncremental === true && (job.runCount > 0 || (job.runs && job.runs.length > 0));
  const runType = useIncremental ? 'incremental' : 'full';
  if (isJobActiveOrQueued(jobName, job.id)) {
    return { error: 'ALREADY_RUNNING', message: 'A backup of "' + jobName + '" is already running.' };
  }
  if (isBackupRunning() || backupQueue.length) {
    enqueueBackup({ kind: 'manual-job', job: job, backupConfig: backupConfig, runType: runType });
    return { started: false, queued: true, name: jobName, runType: runType };
  }
  runManualJobBackup(job, backupConfig, runType).catch((e) => {
    console.error('[BackupClient] Remote run failed:', e && e.message ? e.message : e);
  });
  return { started: true, queued: false, name: jobName, runType: runType };
}

function backupClientStopJob(id) {
  // No gate check (see the note on backupClientGateCheck): stopping
  // reuses the existing cancellation path exactly.
  return stopJobById(id);
}

async function backupClientRestoreJob(id, destination) {
  const gate = backupClientGateCheck();
  if (gate) return gate;
  const job = (jobHistory || []).find((j) => j.id === id);
  if (!job) return { error: 'Job not found.' };
  const jobName = job.name || 'Unnamed Job';
  const backupPath = job.result && job.result.backup_path;
  if (!backupPath) return { error: 'This job has no backup to restore yet. Run it first.' };
  if (!fs.existsSync(backupPath)) return { error: 'The backup file is missing on the server: ' + backupPath };
  let restorePassword = null;
  if (job.encryptionEnabled === true) {
    restorePassword = resolveBackupPassword({ id: job.id, encryptionEnabled: true });
    if (!restorePassword) return { error: 'ENCRYPTION_PASSWORD_REQUIRED', message: 'This backup is encrypted and no password is saved on the server. Unlock the vault on the server machine and try again.' };
  }
  let restoreZipPassword = null;
  if (job.zipPasswordEnabled === true) {
    restoreZipPassword = resolveZipPassword({ id: job.id, zipPasswordEnabled: true });
    if (!restoreZipPassword) return { error: 'ZIP_PASSWORD_REQUIRED', message: 'This backup also has a ZIP password and none is saved on the server. Unlock the vault on the server machine and try again.' };
  }
  // The restore runs in the background on the SERVER (same engine
  // as a local restore) and reports into activeRestores, so the
  // client polls its progress — a restore outlasts the 15s client
  // timeout, so awaiting it here would always fail the call. The
  // destination is a folder ON THE SERVER: nothing is ever sent to
  // the employee's machine.
  const restoreId = 'restore-' + Date.now().toString(36) + '-' + require('crypto').randomBytes(4).toString('hex');
  const rec = {
    id: restoreId, jobId: job.id, name: jobName, status: 'running',
    destination: destination, startedAt: new Date().toISOString(),
    progress: { pct: 0, filesDone: 0, filesTotal: 0, currentFile: '' },
    files: 0, error: null,
  };
  activeRestores.set(restoreId, rec);
  const engine = new RestoreEngine({ metaDir: getBackupMetaDir() });
  engine.restore_all(backupPath, destination, restorePassword, {
    zipPassword: restoreZipPassword,
    // The engine keys the moved manifest by the raw id the run used
    // (backupConfig.id = job.id) — pass the id, not the name, or the
    // restore finds no manifest and restores unverified.
    jobKeyRaw: job.id || job.name || null,
    onProgress: (p) => {
      const r = activeRestores.get(restoreId);
      if (!r || !p) return;
      r.progress = {
        pct: (p.filesTotal > 0 && typeof p.filesDone === 'number') ? Math.round(100 * p.filesDone / p.filesTotal) : (r.progress && r.progress.pct) || 0,
        filesDone: p.filesDone || 0,
        filesTotal: p.filesTotal || 0,
        currentFile: p.currentFile || '',
      };
    },
  }).then((result) => {
    const r = activeRestores.get(restoreId);
    if (!r) return;
    if (result && result.success === false) {
      r.status = 'failed';
      r.error = (result.errors && result.errors[0]) || 'Restore failed.';
    } else {
      r.status = 'completed';
      r.files = (result && result.files_restored) || 0;
      r.progress = { pct: 100, filesDone: r.files, filesTotal: r.files, currentFile: '' };
      try { recordRestoreDir(destination); } catch (e) {}
    }
  }).catch((e) => {
    const r = activeRestores.get(restoreId);
    if (r) { r.status = 'failed'; r.error = e && e.message ? e.message : String(e); }
  });
  return { started: true, restoreId: restoreId, name: jobName };
}

// Client sessions live in main only (tokens never reach the renderer):
// serverId -> { host, port, certPem, token, user, root, canWrite }
const cloudSessions = new Map();
// Backup client sessions: server record id -> live connection
// (host, port, certPem, token, user, backupRole, password). Own
// map, own ids ('bsrv-…'), never the Cloud sessions — a Backup
// login never rides a Cloud token, and vice versa.
const backupSessions = new Map();

// App-owned credential prompt (2026-11-28): serverIds whose direct-open
// credentials were verified this session. A verified server never
// prompts again until the next launch (or a disconnect / forget /
// vault reset, which all clear the entry). The SET holds ids only —
// never a password.
const openCredResolved = new Set();

// "Prompt on next open" (2026-11-28): serverIds whose next direct
// open must show the app credential window EVEN THOUGH a password is
// saved. Set by "Forget password": the user asked to type the
// credentials again, and the connect-time auto-save must not silently
// satisfy the open gate. Cleared only when the credentials are
// verified (cloud-open-verify-password success) — a Cancel never
// clears it, so the window keeps appearing on every open attempt
// until the credentials are entered once. In-memory only: a fresh
// launch has no saved prompt to satisfy anyway (no saved password
// survives a launch without the vault), and a disconnect / record
// remove / vault lock / vault reset clears it like openCredResolved.
const promptOnNextOpen = new Set();

// ---------- TechVision Cloud — Map network drive ----------

// Tailscale MagicDNS name of THIS machine's Cloud server (2026-11-28,
// 1219 fix): learned from `tailscale status` and stored in the server
// config, so the certificate covers it and /api/info advertises it
// to clients. Best-effort: a null result NEVER clears a name learned
// earlier — Tailscale down at one start must not churn the
// fingerprint on the next. Returns true when the stored name changed.
async function refreshServerTailscaleHostname() {
  try {
    const name = await vpn.tailscaleSelfDnsName();
    if (!name) return false;
    const cfg = getCloudConfig();
    if (!cfg.server) cfg.server = cloudServerMod.defaultServerConfig();
    if (String(cfg.server.tailscaleHostname || '').trim().toLowerCase() === name) return false;
    cfg.server.tailscaleHostname = name;
    saveCloudConfig();
    return true;
  } catch (e) { return false; }
}

// The MagicDNS name of the server a client record points at, derived
// on THIS machine from its own Tailscale peer list: the peer whose
// Tailscale IP is the record's host. Null when the host is not a
// Tailscale address or Tailscale cannot answer. Best-effort: a
// failure never blocks a connect or a Map.
async function deriveMagicDnsAlt(rec) {
  try {
    if (!rec || !rec.host) return null;
    return await vpn.tailscaleDnsNameForIp(String(rec.host).trim());
  } catch (e) { return null; }
}

// Build + persist the alternate addresses for a client record from
// the addresses the server just reported and the locally derived
// MagicDNS name (see buildAltHosts: the MagicDNS name goes first,
// because it is the one alternate a remote Tailscale client can
// actually reach). Returns the built list. When nothing usable comes
// back, a previously saved list is KEPT (stale beats none) and the
// reason is logged — a 1219 with no alternate must be diagnosable
// from the Full log, not silent.
async function refreshAltHosts(rec, serverAddrs) {
  const derived = await deriveMagicDnsAlt(rec);
  const built = cloudMapDrive.buildAltHosts(rec.host, serverAddrs, derived);
  if (built.altHosts.length) {
    rec.altHosts = built.altHosts;
    saveCloudConfig();
    return built.altHosts;
  }
  if (Array.isArray(rec.altHosts) && rec.altHosts.length) {
    appendAppLog('warn', '[Cloud] No alternate addresses reported for ' + rec.host + ' — keeping the previously saved ones (' + rec.altHosts.join(', ') + '). If a second user mapping fails with error 1219, update the Cloud server on the server machine and restart it, then connect again.');
    return rec.altHosts.filter((h) => h && String(h).toLowerCase() !== String(rec.host || '').toLowerCase());
  }
  appendAppLog('warn', '[Cloud] No alternate addresses available for ' + rec.host + ' — the server reported none (an older server version sends no addresses) and no Tailscale MagicDNS name could be derived on this machine. A second user mapping this server will fail with Windows error 1219 until the Cloud server on the server machine is updated and restarted, then this client connects again.');
  rec.altHosts = [];
  saveCloudConfig();
  return [];
}
// State file: <userData>/.techvision/mapdrive.json —
// { mappings: [{ serverId, letter, host, port, user, reconnect }] }.
let mapdriveState = null;
function mapdriveConfigPath() {
  return path.join(app.getPath('userData'), '.techvision', 'mapdrive.json');
}
function getMapdriveState() {
  if (mapdriveState) return mapdriveState;
  mapdriveState = cloudMapDrive.loadState(mapdriveConfigPath());
  return mapdriveState;
}
function saveMapdriveState(state) {
  if (state) mapdriveState = state;
  cloudMapDrive.saveState(mapdriveConfigPath(), mapdriveState);
}

// ---------- TechVision Cloud — temp + save-back ----------
// After a server file is opened from a temp copy, watch the copy
// while the app is open; edits upload back to the same server path.
// Session-only: the watches live in this process, so a restart never
// re-uploads a stale temp file. See src/cloud-saveback.js.
async function cloudSavebackSnapshot(serverId, relPath) {
  const conn = cloudSessions.get(serverId);
  if (!conn) return null;
  try {
    const dir = String(relPath).split('/').slice(0, -1).join('/');
    const base = path.basename(relPath);
    const r = await cloudClient.list(conn, dir);
    const e = (r.entries || []).find((x) => x.name === base);
    return e ? { size: e.size, mtime: e.mtime } : null;
  } catch (e) { return null; }
}
const cloudSaveback = cloudSavebackMod.createSaveback({
  listEntry: (serverId, relPath) => cloudSavebackSnapshot(serverId, relPath),
  uploadFile: async (serverId, relPath, localPath) => {
    const conn = cloudSessions.get(serverId);
    if (!conn) throw new Error('Not connected to this server.');
    const dir = String(relPath).split('/').slice(0, -1).join('/');
    await cloudClient.upload(conn, localPath, dir, undefined, path.basename(relPath));
  },
  notify: (ev) => {
    const name = ev.name || path.basename(ev.relPath || '');
    if (ev.kind === 'saved-back') appendAppLog('info', '[Cloud] Saved back to the server: ' + name);
    else if (ev.kind === 'conflict') appendAppLog('warn', '[Cloud] Not overwritten — the server copy of ' + name + ' changed since the download. Your edits are still in the temp copy.');
    else appendAppLog('error', '[Cloud] Save-back failed for ' + name + ': ' + (ev.error || ''));
    try { if (typeof mainWindow !== 'undefined' && mainWindow && !mainWindow.isDestroyed()) mainWindow.webContents.send('cloud-saveback', ev); } catch (e) {}
  },
});

// ---------- TechVision WireGuard VPN ----------
// Config file: <userData>/.techvision/wireguard.json — { server, client }.
// Private keys are stored PLAINTEXT here — the same deliberate
// precedent as the Cloud server TLS key in cloud.json: the tunnel
// service must start at boot with nobody logged in and no vault
// unlocked, and a vault-stored key would block exactly that. See
// wireguard.js for the full reasoning.
let wgConfig = null;
function wgConfigPath() {
  return path.join(app.getPath('userData'), '.techvision', 'wireguard.json');
}
function getWgConfig() {
  if (wgConfig) return wgConfig;
  try {
    const p = wgConfigPath();
    if (fs.existsSync(p)) wgConfig = JSON.parse(fs.readFileSync(p, 'utf-8'));
  } catch (e) { wgConfig = null; }
  if (!wgConfig || typeof wgConfig !== 'object') wgConfig = {};
  if (!wgConfig.server || typeof wgConfig.server !== 'object') wgConfig.server = {};
  const s = wgConfig.server;
  if (typeof s.privateKey !== 'string') s.privateKey = '';
  if (typeof s.publicKey !== 'string') s.publicKey = '';
  if (typeof s.address !== 'string' || !s.address) s.address = wireguard.SERVER_ADDRESS;
  // Stored as a bare IPv4 (old configs carried '10.0.0.1/24'); the
  // builders add the /24 themselves, and the UI shows the bare IP.
  if (s.address.indexOf('/') >= 0) s.address = s.address.split('/')[0];
  if (!Number.isInteger(s.listenPort) || s.listenPort < 1 || s.listenPort > 65535) s.listenPort = wireguard.LISTEN_PORT;
  if (typeof s.endpoint !== 'string') s.endpoint = '';
  if (!Array.isArray(s.peers)) s.peers = [];
  if (!('client' in wgConfig)) wgConfig.client = null;
  if (!('nat' in wgConfig) || typeof wgConfig.nat !== 'object' || !wgConfig.nat) wgConfig.nat = null;
  if (!('transport' in wgConfig) || typeof wgConfig.transport !== 'object' || !wgConfig.transport) wgConfig.transport = {};
  /* Phase 2 (core requirement 2026-11-24): AmneziaWG is the
     transport — stock WireGuard cannot be used, it does not
     understand the obfuscation fields and both ends must run
     AmneziaWG. The choice lives in wireguard.json as
     `transportName` ('amneziawg' | 'wireguard'); a fresh config
     defaults to AmneziaWG, and an explicit 'wireguard' stays a
     fallback the user can go back to. The per-binary `transport`
     override below still wins when it is set (custom install path,
     tests). */
  if (wgConfig.transportName !== 'amneziawg' && wgConfig.transportName !== 'wireguard') wgConfig.transportName = 'amneziawg';
  wireguard.setTransport(wgConfig.transportName);
  wireguard.setTransportBinaries(wgConfig.transport);
  return wgConfig;
}
function saveWgConfig() {
  try {
    const dir = path.join(app.getPath('userData'), '.techvision');
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    const tmp = wgConfigPath() + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(getWgConfig(), null, 2));
    fs.renameSync(tmp, wgConfigPath());
  } catch (e) { console.error('[Main] Could not save WireGuard config:', e.message); }
}
/* The WireGuard server tunnel address EXACTLY as configured in
   wireguard.json (server.address, CIDR-stripped) — or null when no
   address was ever configured. Unlike getWgConfig(), this reads the
   file raw and applies NO default: a missing address must stay
   missing, so the Cloud server in WireGuard mode fails closed
   (cloud-server.js throws on a null tunnel address) instead of
   silently binding the default 10.0.0.1. Used ONLY by the Cloud
   server binding and the WireGuard-mode checks that must know
   whether an address was really configured (localServerHosts,
   wgTunnelToPeerCheck) — every other caller keeps the defaulting
   getWgConfig(). */
function getWgTunnelAddressStrict() {
  try {
    const raw = JSON.parse(fs.readFileSync(wgConfigPath(), 'utf-8'));
    const addr = raw && raw.server && typeof raw.server.address === 'string'
      ? raw.server.address.trim().split('/')[0].trim() : '';
    return addr || null;
  } catch (e) { return null; }
}
/* The configured tunnel-server address for THIS machine as a client:
   the strict server.address, but ONLY when it lies in the same /24
   as the client's tunnel IP. getWgConfig() defaults a missing
   server.address to 10.0.0.1 in memory and any save persists that
   default into the file — after which the strict getter can no
   longer tell a persisted default from a real configured address.
   Without this check, a client-only machine in a 10.8.0.0/24 tunnel
   would advertise/gate on the bogus persisted 10.0.0.1 after its
   first save. A strict address outside the client's /24 (a persisted
   default, or this machine's own server in another subnet) is not
   the tunnel server for this client, so fall back to .1 — the old
   behaviour, never worse than base. Returns null when there is no
   client tunnel IP or no same-subnet configured address. */
function wgConfiguredServerIpForClient(c) {
  if (!c || !c.client || !c.client.tunnelIp) return null;
  const strict = getWgTunnelAddressStrict();
  if (!strict || !wireguard.isValidIpv4(strict)) return null;
  if (wireguard.tunnelSubnetFor(strict) !== wireguard.tunnelSubnetFor(c.client.tunnelIp)) return null;
  return strict;
}
// The stored peer list joined with live handshake/transfer data from
// `wg show` (matched by public key). Live data is best-effort: a peer
// that never connected simply shows online:false.
function wgPeersWithLive(livePeers) {
  const live = {};
  for (const p of livePeers || []) live[p.publicKey] = p;
  return (getWgConfig().server.peers || []).map((p) => {
    const l = live[p.publicKey] || null;
    return Object.assign({}, p, l ? {
      // The live endpoint is where the peer was last seen from — it
      // is reported separately so it never overwrites the endpoint
      // the operator typed (the address the server dials).
      liveEndpoint: l.endpoint,
      latestHandshake: l.latestHandshake ? l.latestHandshake.getTime() : null,
      transferRx: l.transferRx, transferTx: l.transferTx,
      online: !!l.latestHandshake,
    } : { online: false, latestHandshake: null, transferRx: 0, transferTx: 0 });
  });
}
// The config as the renderer may see it: private keys stripped.
function wgPublicConfig() {
  const c = getWgConfig();
  const server = Object.assign({}, c.server);
  delete server.privateKey;
  const client = c.client ? Object.assign({}, c.client) : null;
  if (client) { delete client.privateKey; delete client.obfuscation; }
  return { server, client };
}
/* The obfuscation set every server/client config carries, as the
   [Interface] lines buildServerConf/buildClientConf take. Generated
   ONCE (generateObfuscationParams) and stored in wireguard.json
   under `obfuscation` — never regenerated silently, or every
   existing peer breaks (S1–S4/H1–H4 must match on both ends). A
   stored set that fails validation throws here instead of writing
   a .conf that silently fails to connect. */
function wgObfuscationLines() {
  const c = getWgConfig();
  if (!c.obfuscation || typeof c.obfuscation !== 'object') {
    const p = wireguard.generateObfuscationParams();
    const v = wireguard.validateObfuscationParams(p);
    if (!v.ok) throw new Error('Could not generate the obfuscation settings: ' + v.errors.join(' '));
    c.obfuscation = p;
    saveWgConfig();
    return wireguard.obfuscationParamsToLines(p);
  }
  return wireguard.obfuscationParamsToLines(c.obfuscation);
}
/* Lines for a stored client config: the set that was in effect when
   the client connected — the server's own set for our own clients, the
   imported set for a foreign .conf. A hand-typed foreign connect
   has no set: injecting ours would break its handshake, so it gets
   none and the user must import the server's .conf instead. */
function wgLinesForObfuscation(set) {
  if (!set || typeof set !== 'object') return undefined;
  return wireguard.obfuscationParamsToLines(set);
}
function wgHasObfuscation() {
  const c = getWgConfig();
  return !!c.obfuscation && wireguard.validateObfuscationParams(c.obfuscation).ok;
}

const isDevelopment = !app.isPackaged;

// ONE userData folder for every way of running the app. This was the
// settings bug: Electron picks userData from the app name, which is
// "techvision-backup" when run from source (`electron .`) but
// "TechVision Backup" (productName) once packaged — so settings (and
// jobs) saved in one mode were invisible in the other, and it looked
// like nothing had been saved at all. Pinning the path unifies them.
// (Dec 2026: productName is now "TechVision Suite", but this folder
// deliberately STAYS "TechVision Backup" — renaming it would orphan
// every existing install's settings, jobs and vault.)
const USER_DATA_DIR = path.join(app.getPath('appData'), 'TechVision Backup');
try {
  app.setPath('userData', USER_DATA_DIR);
} catch (e) {
  console.error('[Main] Could not pin userData path:', e.message);
}

// Bring over settings/jobs saved under the old per-mode folders
// (techvision-backup or TechVision Backup) into the pinned folder.
// MOVE, don't copy: the old code copied only files missing in the
// pinned folder and left the source behind forever — so a job the
// user deleted from the pinned folder was copied BACK on the next
// startup (it was "missing" there again), loaded as a template, and
// its missed schedule fired it the moment the app started. A deleted
// job came back RUNNING after a full Exit and reopen. Moving closes
// that hole: once adopted, nothing is left behind to resurrect
// anything. A file whose destination already exists is a stale
// duplicate of the live copy — it is removed too (the pinned folder
// is authoritative; nothing writes to the legacy folders anymore, so
// nothing live can be lost). A file that cannot be removed is logged
// loudly and left for the next startup to retry.
function migrateLegacyUserData() {
  try {
    const newBase = path.join(USER_DATA_DIR, '.techvision');
    for (const name of ['techvision-backup', 'TechVision Backup']) {
      const oldBase = path.join(app.getPath('appData'), name, '.techvision');
      if (oldBase === newBase || !fs.existsSync(oldBase)) continue;
      const moveMissing = (srcDir, destDir) => {
        if (!fs.existsSync(srcDir)) return;
        if (!fs.existsSync(destDir)) fs.mkdirSync(destDir, { recursive: true });
        for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
          const src = path.join(srcDir, entry.name);
          const dest = path.join(destDir, entry.name);
          if (entry.isDirectory()) {
            moveMissing(src, dest);
            try { fs.rmdirSync(src); } catch (e) {} // best effort: drop emptied legacy dirs
          } else {
            if (!fs.existsSync(dest)) {
              fs.copyFileSync(src, dest);
              console.log(`[Main] Migrated user data file: ${dest}`);
            }
            try { fs.unlinkSync(src); }
            catch (e) { console.error(`[Main] Could not remove migrated legacy file ${src} — it may resurrect deleted jobs on the next start: ${e.message}`); }
          }
        }
      };
      moveMissing(oldBase, newBase);
    }
  } catch (e) {
    console.error('[Main] User data migration failed:', e.message);
  }
}

// Assets path for icons
const ASSETS_PATH = path.join(__dirname, 'assets');
const APP_ICON = path.join(ASSETS_PATH, 'TechVision_Logo.png');

// System tray + auto-start: the app must keep running (and keep its
// scheduler alive) until the user explicitly quits from the tray.
// Closing the main window only hides it to the tray.
let tray = null;
let isQuitting = false;
let vaultLockedByTrayHide = false; // set when a tray hide locks the vault; cleared when the window shows again

// Main window — the only window. The job wizard, restore wizard, log
// viewer and settings used to be separate BrowserWindows; they are
// in-place views in index.html now, so no other window exists.
let mainWindow;
let pendingWizardJob = null;
let pendingRestoreJob = null;

// Single instance: a second launch must NOT open a second copy of
// the app — two processes would write the same jobs/history/vault
// files, both schedulers could fire the same backup at once, and the
// Cloud server port would clash. The lock is keyed by the userData
// folder, which was pinned to %APPDATA%\TechVision Backup above, so
// it covers both source and packaged runs. Requested here — early,
// before app.whenReady() creates any state — so a second process
// quits before it can touch anything. A second launch just brings
// the running window forward.
const gotSingleInstanceLock = app.requestSingleInstanceLock();
if (!gotSingleInstanceLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    // The window may be minimized, hidden to the tray (X hides it),
    // or gone — bring it back in front in every case. Never open a
    // second window.
    console.log('[Main] Second instance launch — bringing the running window forward');
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      if (!mainWindow.isVisible()) mainWindow.show();
      mainWindow.focus();
    } else {
      createMainWindow();
    }
  });
}

// Active jobs tracking (Map for tracking in-progress operations)
const activeJobs = new Map();
// Live engine per active run, keyed the same way as activeJobs, so
// job-stop-backup can cancel the exact run that is going. Entries
// are removed together with the activeJobs entry (finally in the
// scheduled path, after the record in the manual paths) so a
// finished run never stays registered.
const activeEngines = new Map();
// Backup Client (Phase 2): server-side restores in flight, keyed by
// restore id. Same shape idea as activeJobs (status + progress), so
// the client's Running tab shows a restore's live progress too.
// Finished restores stay here (status completed/failed) until the
// next one starts, so a client polling after the run still sees the
// outcome instead of an empty list.
const activeRestores = new Map();
let jobHistory = [];

// Backup Client (Phase 2): record one engine progress tick on the
// matching activeJobs entry, so the server's /api/backup/running
// payload carries live progress (pct, files, bytes) and the client
// can poll it. Additive only: local flows never read a.progress
// except the Jobs details bar, which already handles its absence.
function recordRunProgress(runKey, p) {
  const a = activeJobs.get(runKey);
  if (!a || !p || typeof p !== 'object') return;
  a.progress = {
    pct: typeof p.pct === 'number' ? p.pct : 0,
    phase: p.phase || '',
    currentFile: p.currentFile || '',
    filesDone: p.filesDone || 0,
    filesTotal: p.filesTotal || 0,
    bytesDone: p.bytesDone || 0,
    bytesTotal: p.bytesTotal || 0,
  };
}
// Locked-gate schedules (2026-12-02): job templates loaded from disk
// while the Master Password gate is closed, so password-less scheduled
// jobs can run on time. A SEPARATE list from jobHistory, never merged
// into it: jobHistory is emptied by closeGate() and history.json is
// never loaded while locked (nothing saved is shown to the renderer
// before unlock). Refreshed from disk on every gate close and on
// every unlock; only templates with an enabled schedule are kept.
let lockedSchedules = [];

// ---------- Backup FIFO queue (review 2026-11-29, item 1) ----------
// ONE backup runs at a time, globally. A scheduled job that becomes
// due while another backup runs waits here (FIFO) instead of starting
// in parallel, and a manual Run Now joins the same queue. Entries:
//   { kind: 'scheduled', job }                          — template job
//   { kind: 'manual-job', job, backupConfig, runType }  — job-run-backup
//   { kind: 'manual-full' | 'manual-incremental',
//     jobConfig, event, jobName }                       — ad-hoc manual run
// lastScheduledRun is set only when a scheduled job actually STARTS,
// never when it is queued, so a queued job stays due and is never
// dropped. A run's cleanup (finally / after the record) pumps the
// queue, so stopping a run lets the next queued job start.
const backupQueue = [];
let pumpActive = false;

function isBackupRunning() {
  for (const a of activeJobs.values()) {
    if (a.status === 'running') return true;
  }
  return false;
}

function queueEntryMatches(entry, name, jobId) {
  if (entry.kind === 'scheduled' || entry.kind === 'manual-job') {
    return !!entry.job && (entry.job.name === name || (jobId && entry.job.id === jobId));
  }
  return !!entry.jobConfig && (entry.jobConfig.name === name || (jobId && entry.jobConfig.id === jobId));
}

// Same job running OR already waiting in the queue: a second start
// (or a second enqueue) is ALREADY_RUNNING, never a duplicate entry.
function isJobActiveOrQueued(name, jobId) {
  for (const a of activeJobs.values()) {
    if (a.name === name || (jobId && a.jobId === jobId)) return true;
  }
  return backupQueue.some((e) => queueEntryMatches(e, name, jobId));
}

// Queue log lines go to both the app log and the console, so the
// Logs view and a device log both show the queue story.
function queueLog(message) {
  appendAppLog('info', message);
  console.log(message);
}

function enqueueBackup(entry) {
  backupQueue.push(entry);
  const name = entry.job ? entry.job.name : entry.jobName;
  const label = entry.kind === 'scheduled' ? `Job "${name}"` : `Manual backup "${name}"`;
  queueLog(`[Scheduler] ${label} queued — another backup is running; it will start when the current run finishes.`);
}

// Start a due scheduled job now, or queue it behind the running
// backup (and behind anything already queued — FIFO, no jumping).
// The same-job guard is re-checked here: two overlapping 30s ticks
// can both pass checkSchedules' check before either resolves drives,
// and the second must not enqueue a duplicate of a job that just started.
function startOrQueueScheduled(job, resolved) {
  if (isJobActiveOrQueued(job.name, job.id)) return;
  if (isBackupRunning() || backupQueue.length) {
    enqueueBackup({ kind: 'scheduled', job });
    return;
  }
  executeScheduledBackup(job, resolved);
}

// Drain the queue one run at a time. Re-entrant calls (a run's own
// cleanup calls this while the outer pump is still looping) return
// immediately — the outer loop picks up whatever was enqueued. A
// bad entry never stalls the queue: it is logged and skipped.
async function pumpBackupQueue() {
  if (pumpActive) return;
  if (isBackupRunning()) return;
  pumpActive = true;
  try {
    while (!isBackupRunning()) {
      const entry = backupQueue.shift();
      if (!entry) break;
      try {
        if (entry.kind === 'scheduled') {
          const job = entry.job;
          if (!isLiveScheduledJob(job)) {
            queueLog(`[Scheduler] Job "${job.name}" was deleted while queued — skipping it.`);
            continue;
          }
          // Drives may have moved while the job waited: re-resolve now.
          const resolved = await resolveJobPaths(job);
          if (!isLiveScheduledJob(job)) {
            queueLog(`[Scheduler] Job "${job.name}" was deleted while queued — skipping it.`);
            continue;
          }
          if (resolved.source.found && (resolved.destination.found || resolved.destination.drivePresent !== false)) {
            if (job.waitingForDrive) { delete job.waitingForDrive; persistWaitingState(job); notifyJobsUpdated(); }
            queueLog(`[Scheduler] Job "${job.name}" starting from the queue.`);
            await executeScheduledBackup(job, resolved);
          } else {
            // Drive vanished while the job waited: park it as
            // waiting-for-drive instead of failing it. It stays due
            // (lastScheduledRun untouched) and checkSchedules retries
            // it when the drive appears.
            const missing = !resolved.source.found ? 'source' : 'destination';
            const missingPath = !resolved.source.found ? resolved.source.path : resolved.destination.path;
            if (!job.waitingForDrive) {
              job.waitingForDrive = {
                since: new Date().toISOString(), due: new Date().toISOString(),
                which: missing, path: missingPath, label: driveMatchLabel(job, missing)
              };
              persistWaitingState(job);
            }
            const msg = `Job "${job.name}" is due but the ${missing} drive is missing (${missingPath}). Waiting for the drive — the job will run as soon as it appears.`;
            appendAppLog('warn', msg);
            console.log(`[Scheduler] ${msg}`);
            notifyJobsUpdated();
          }
        } else if (entry.kind === 'manual-job') {
          if (!jobHistory.includes(entry.job)) {
            queueLog(`[Scheduler] Manual backup "${entry.job.name}" was deleted while queued — skipping it.`);
            continue;
          }
          // Drives may have moved while the job waited: re-resolve
          // now, and fail loudly (no record — same as the handler's
          // missing-drive path) if the drive is gone.
          const msrc = await driveResolver.resolvePathAsync(jobPathValue(entry.job.source), entry.job.sourceDriveMatch || entry.job.sourceVolumeLabel || null);
          const mdst = await driveResolver.resolvePathAsync(jobPathValue(entry.job.destination), entry.job.destinationDriveMatch || entry.job.destinationVolumeLabel || null);
          if (!jobHistory.includes(entry.job)) {
            queueLog(`[Scheduler] Manual backup "${entry.job.name}" was deleted while queued — skipping it.`);
            continue;
          }
          const mmissing = !msrc.found ? { which: 'source', res: msrc } : ((!mdst.found && mdst.drivePresent === false) ? { which: 'destination', res: mdst } : null);
          if (mmissing) {
            const merrText = `${mmissing.which === 'source' ? 'Source' : 'Destination'} drive not found: ${mmissing.res.path} — plug the disk back in and run again.`;
            appendAppLog('error', `Manual backup "${entry.job.name}" FAILED: ${merrText}`);
            notifyEmail('failed', { name: entry.job.name, type: entry.runType, files: 0, size: 0, duration: 0, error: merrText });
            continue;
          }
          if (msrc.remapped) entry.backupConfig.source = msrc.path;
          if (mdst.remapped) entry.backupConfig.destination = mdst.path;
          queueLog(`[Scheduler] Manual backup "${entry.job.name}" starting from the queue.`);
          await runManualJobBackup(entry.job, entry.backupConfig, entry.runType);
        } else {
          // Ad-hoc manual run (backup-run-full / incremental): no
          // template to check, the config carries everything. Drives
          // may have moved while it waited: re-resolve now.
          const asrc = await driveResolver.resolvePathAsync(jobPathValue(entry.jobConfig.source), entry.jobConfig.sourceDriveMatch || entry.jobConfig.sourceVolumeLabel || null);
          const adst = await driveResolver.resolvePathAsync(jobPathValue(entry.jobConfig.destination), entry.jobConfig.destinationDriveMatch || entry.jobConfig.destinationVolumeLabel || null);
          const amissing = !asrc.found ? { which: 'source', res: asrc } : ((!adst.found && adst.drivePresent === false) ? { which: 'destination', res: adst } : null);
          if (amissing) {
            const aerrText = `${amissing.which === 'source' ? 'Source' : 'Destination'} drive not found: ${amissing.res.path}` +
              (amissing.res.label ? ` (volume "${amissing.res.label}")` : '') + ' — plug the disk back in and run again.';
            appendAppLog('error', `Manual ${entry.kind === 'manual-incremental' ? 'incremental ' : ''}backup "${entry.jobName}" FAILED: ${aerrText}`);
            notifyEmail('failed', { name: entry.jobName, type: entry.kind === 'manual-incremental' ? 'incremental' : 'full', files: 0, size: 0, duration: 0, error: aerrText });
            continue;
          }
          if (asrc.remapped) entry.jobConfig.source = asrc.path;
          if (adst.remapped) entry.jobConfig.destination = adst.path;
          queueLog(`[Scheduler] Manual backup "${entry.jobName}" starting from the queue.`);
          await runManualBackup(entry.event, entry.jobConfig, entry.jobName, entry.kind === 'manual-incremental' ? 'incremental' : 'full');
        }
      } catch (e) {
        console.error('[Scheduler] Queued backup failed to start:', e && e.message ? e.message : e);
        appendAppLog('error', '[Scheduler] Queued backup failed to start: ' + (e && e.message ? e.message : e));
      }
    }
  } finally {
    pumpActive = false;
  }
}

// Get jobs history file path
function getHistoryPath() {
  return path.join(app.getPath('userData'), '.techvision', 'jobs', 'history.json');
}

// Backup metadata (2026-12-02): the engine's per-job/per-destination
// state file and per-run manifests live here —
// <userData>/.techvision/backup-meta/ — never in the backup output
// folder, which holds only the user's files.
function getBackupMetaDir() {
  const dir = path.join(app.getPath('userData'), '.techvision', 'backup-meta');
  try { fs.mkdirSync(dir, { recursive: true }); } catch (e) { console.error('[Main] Could not create backup meta dir:', e.message); }
  return dir;
}

// Find the job key (template id, else job name) for a recorded
// backup path, so a restore can find the run's moved manifest in
// the meta dir. Returns null when the path is not a recorded run
// (e.g. the user browsed to a folder by hand) — restore then
// proceeds without the manifest, with the no-manifest warning.
function findJobKeyRawForBackup(backupPath) {
  try {
    if (!backupPath || !Array.isArray(jobHistory)) return null;
    const want = path.resolve(backupPath);
    for (const rec of jobHistory) {
      if (rec && rec.result && rec.result.backup_path && path.resolve(rec.result.backup_path) === want) {
        return rec.jobId || rec.name || null;
      }
    }
  } catch (e) {}
  return null;
}

// Job paths are stored as plain strings by the wizard
// (source: "C:\\...", destination: "D:\\..."). Keep them as strings
// here too — the renderer displays them directly, so an object
// { path } would render as "[object Object]".
function jobPathValue(value) {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object' && typeof value.path === 'string') return value.path;
  return '';
}

// Helper function to normalize job objects with uniform defaults
function normalizeJobObject(job, defaultType = 'full') {
  if (!job || typeof job !== 'object') return null;
  const normalized = {
    id: job.id || `job-${Date.now()}-${Math.random().toString(36).substr(2, 4)}`,
    name: job.name || 'Unnamed Job',
    status: job.status || 'pending',
    type: job.type || defaultType,
    source: jobPathValue(job.source || job.sourcePath || job.sourceDirectory),
    destination: jobPathValue(job.destination || job.destPath || job.destinationDirectory || job.dest),
    timestamp: job.timestamp || new Date().toISOString(),
    files: job.files ?? 0,
    size: job.size ?? 0,
    duration: job.duration ?? 0,
    result: job.result || null,
    jobId: job.jobId || null,
    // Settings must survive load/save: the wizard saves compress,
    // compression and schedule, but normalize used to drop them, so
    // a Run from History always ran with the defaults (compressed,
    // no schedule) no matter what the job was created with.
    schedule: job.schedule || { enabled: false },
    compress: job.compress !== undefined ? job.compress : undefined,
    compression: job.compression || (job.compress === false ? 'none' : undefined),
    allowIncremental: job.allowIncremental,
    // Include/exclude patterns used to be dropped here — the wizard
    // saved them and the engine honours them, but every run path
    // (scheduled, dashboard, job-run-backup) goes through normalize,
    // so no run ever used them and every backup took EVERYTHING.
    includePatterns: Array.isArray(job.includePatterns) ? job.includePatterns.filter((p) => typeof p === 'string') : undefined,
    excludePatterns: Array.isArray(job.excludePatterns) ? job.excludePatterns.filter((p) => typeof p === 'string') : undefined,
    sourceVolumeLabel: job.sourceVolumeLabel || null,
    destinationVolumeLabel: job.destinationVolumeLabel || null,
    sourceDriveMatch: job.sourceDriveMatch || null,
    destinationDriveMatch: job.destinationDriveMatch || null,
    waitingForDrive: job.waitingForDrive || null,
    encryptionEnabled: job.encryptionEnabled === true,
    zipPasswordEnabled: job.zipPasswordEnabled === true,
    verify: job.verify,
    options: job.options || {},
    lastScheduledRun: job.lastScheduledRun || null,
    runs: Array.isArray(job.runs) ? job.runs : [],
    // Review 2026-11-29, item 6: a run record reloaded from
    // history.json must keep its start time and origin — merge
    // reads them off the normalized record (runFromRecord), so
    // dropping them here would lose them on every restart.
    startedAt: job.startedAt || null,
    origin: job.origin || null,
    // Review 1b #2: same whitelist drop as startedAt/origin above
    // — a reloaded run record lost `success` and `error` here, so
    // the Logs view could only fall back to `status`. Keep them.
    success: job.success,
    error: job.error || null,
    runCount: job.runCount ?? (Array.isArray(job.runs) ? job.runs.length : 0),
    loaded: job.loaded || false,
    // Backup Client (Phase 2): the edit-conflict revision, bumped
    // on every save. Survives load/save like lastScheduledRun — a
    // restart must not reset it to 0, or two editors could both
    // pass with the same stale rev.
    rev: (typeof job.rev === 'number' ? job.rev : 0),
    updatedAt: job.updatedAt || null,
    // Name of the template file this job was loaded from, when it
    // was loaded from one (set by loadStoredJobs / job-save-config).
    // Delete uses it to remove the job's own file BY NAME instead of
    // relying only on the content scan — a file the scan skips
    // (unreadable under an odd filename, content that matches
    // nothing) used to survive while delete still reported success.
    templateFile: job.templateFile || null
  };
  // A job with runs is a real job, not a template: showing
  // "TEMPLATE / COMPLETED" is contradictory. Only a job that never
  // ran keeps type TEMPLATE.
  if (normalized.runs.length) {
    const lastRun = normalized.runs[normalized.runs.length - 1];
    normalized.type = lastRun.type === 'incremental' ? 'incremental' : 'full';
    normalized.status = lastRun.status || normalized.status;
  }
  return normalized;
}

// One entry per job in jobHistory: a job template (loaded from its
// <name>.json) plus the runs that belong to it. A run must NEVER create
// a second history entry: recordRun() appends the run to the job's own
// `runs` list and updates the job's latest-run stats in place.
function mergeJobEntries(entries) {
  const byName = new Map();
  const merged = [];
  function runFromRecord(rec) {
    return {
      id: rec.id || `run-${Date.now()}`,
      type: rec.type || 'full',
      status: rec.status || (rec.success ? 'completed' : 'failed'),
      success: rec.success,
      timestamp: rec.timestamp || new Date().toISOString(),
      startedAt: rec.startedAt || null,
      origin: rec.origin || null,
      // Review 1b #4: a run's OWN source/destination — the storage
      // fallback must show where THIS run actually wrote, not the
      // job template's current destination (which may have been
      // edited since the run). Empty for pre-fix records; the
      // consumer falls back to the job's destination then.
      source: jobPathValue(rec.source),
      destination: jobPathValue(rec.destination),
      files: rec.files ?? 0,
      size: rec.size ?? 0,
      duration: rec.duration ?? 0,
      error: rec.error || null,
      result: rec.result || null
    };
  }
  for (const entry of entries) {
    if (!entry) continue;
    const isRunRecord = (entry.type === 'full' || entry.type === 'incremental') && !entry.loaded;
    // Key by id, not by name: two jobs may share a name and must stay
    // two separate tasks. Run records carry jobId; templates carry id.
    const key = (isRunRecord ? (entry.jobId || entry.name) : (entry.id || entry.name) || 'Unnamed Job').toLowerCase();
    let job = byName.get(key);
    if (!job && !isRunRecord) {
      // Legacy run records (saved before jobId existed) key by name,
      // not by the job id — a template for the same job would
      // otherwise create a second, run-less entry. Adopt the
      // name-keyed job instead of duplicating it.
      const byNameKey = (entry.name || '').toLowerCase();
      for (const cand of merged) {
        if (!cand.loaded && (cand.name || '').toLowerCase() === byNameKey) {
          job = cand;
          byName.set(key, job); // the template's id-key points at it too
          break;
        }
      }
    }
    if (!job) {
      // A run record's own id is the RUN's id, not the job's: use the
      // record's jobId when it has one, so the merged job keeps the
      // identity its template file and vault entries use.
      const entryForJob = (isRunRecord && entry.jobId)
        ? Object.assign({}, entry, { id: entry.jobId })
        : entry;
      job = normalizeJobObject(entryForJob, isRunRecord ? 'full' : 'template');
      job.runs = [];
      job.runCount = 0;
      if (isRunRecord) {
        job.type = 'full';
        job.status = 'pending';
      }
      byName.set(key, job);
      merged.push(job);
    }
    if (isRunRecord) {
      const run = runFromRecord(entry);
      job.runs.push(run);
      job.runCount = job.runs.length;
      job.status = run.status;
      job.success = run.success;
      job.error = run.error;
      job.files = run.files;
      job.size = run.size;
      job.duration = run.duration;
      job.timestamp = run.timestamp;
      job.result = run.result;
      job.type = run.type === 'incremental' ? 'incremental' : 'full';
      // Review 1b #1: the record carries the job's lastScheduledRun
      // as saved by saveJobHistory — keep the NEWEST value across
      // records, so a restart never rewinds it to an older run.
      if (entry.lastScheduledRun && (!job.lastScheduledRun || entry.lastScheduledRun > job.lastScheduledRun)) job.lastScheduledRun = entry.lastScheduledRun;
    } else {
      // Template: keep the job's identity/paths, preserve any runs
      // already merged from history records.
      job.loaded = true;
      if (entry.id) job.id = entry.id; // the template's id is authoritative
      if (entry.source) job.source = entry.source;
      if (entry.destination) job.destination = entry.destination;
      if (entry.schedule) job.schedule = entry.schedule;
      if (entry.compress !== undefined) job.compress = entry.compress;
      if (entry.compression) job.compression = entry.compression;
      if (entry.allowIncremental !== undefined) job.allowIncremental = entry.allowIncremental;
      if (entry.verify !== undefined) job.verify = entry.verify;
      // These used to be lost when a job was rebuilt from its runs
      // after a restart: patterns, drive-match and encryption came
      // only from the template, and the merge never copied them.
      if (Array.isArray(entry.includePatterns)) job.includePatterns = entry.includePatterns.filter((p) => typeof p === 'string');
      if (Array.isArray(entry.excludePatterns)) job.excludePatterns = entry.excludePatterns.filter((p) => typeof p === 'string');
      if (entry.sourceDriveMatch) job.sourceDriveMatch = entry.sourceDriveMatch;
      if (entry.destinationDriveMatch) job.destinationDriveMatch = entry.destinationDriveMatch;
      if (entry.sourceVolumeLabel) job.sourceVolumeLabel = entry.sourceVolumeLabel;
      if (entry.destinationVolumeLabel) job.destinationVolumeLabel = entry.destinationVolumeLabel;
      if (entry.encryptionEnabled !== undefined) job.encryptionEnabled = entry.encryptionEnabled === true;
      // A job that has run before used to lose its ZIP-password flag
      // here (the run record carries none, and this branch never
      // copied the template's): after a restart its scheduled runs
      // went out with NO zip password. The locked scheduler also
      // reads this flag to decide whether a job must wait for unlock,
      // so a dropped flag would run a password job unprotected.
      if (entry.zipPasswordEnabled !== undefined) job.zipPasswordEnabled = entry.zipPasswordEnabled === true;
      if (entry.options) job.options = entry.options;
      // Review 1b #1: keep the NEWEST lastScheduledRun — a template
      // file whose value is older than the history records (e.g. its
      // persist write failed once) must never rewind the job.
      if (entry.lastScheduledRun && (!job.lastScheduledRun || entry.lastScheduledRun > job.lastScheduledRun)) job.lastScheduledRun = entry.lastScheduledRun;
      if (entry.templateFile) job.templateFile = entry.templateFile;
      // Backup Client (Phase 2): the edit revision survives a
      // restart the same way — keep the NEWEST rev, so a template
      // merged after its run records never rewinds it.
      if (typeof entry.rev === 'number' && entry.rev > (job.rev || 0)) job.rev = entry.rev;
      if (entry.updatedAt && (!job.updatedAt || entry.updatedAt > job.updatedAt)) job.updatedAt = entry.updatedAt;
      if (!job.runs.length) {
        job.status = entry.status || 'pending';
        job.type = 'template';
      }
    }
  }
  return merged;
}

// Tell the main window to reload its jobs/history. Called after every
// change (create, edit, delete, run, clear, scheduled run) so the
// Dashboard refreshes automatically — no manual Refresh needed.
// While the gate is closed the renderer shows only the unlock
// prompt: a jobs-updated ping would make it ask for jobs it must not
// see (the jobs-get handler refuses with GATE_LOCKED anyway), so
// nothing is sent until unlock — locked runs log only.
function notifyJobsUpdated() {
  if (!isGateOpen()) return;
  try {
    if (typeof mainWindow !== 'undefined' && mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.webContents.send('jobs-updated');
    }
  } catch (e) { /* window not ready yet */ }
}

// Email notification, fire-and-forget: a mail failure must never
// break or delay a backup. Logs the outcome, nothing else.
function notifyEmail(kind, job, extra) {
  try {
    // Pass the vault-resolved SMTP settings so notifications keep
    // working after the password moved out of settings.json.
    mailer.notify(app.getPath('userData'), kind, job, extra, resolveEmailSettings()).then(function (r) {
      if (r && !r.sent && r.reason !== 'off') console.log('[Mail] Notification not sent (' + kind + '): ' + r.reason);
      else if (r && r.sent) console.log('[Mail] Notification sent (' + kind + ')');
    }).catch(function (e) { console.log('[Mail] Notification error:', e.message); });
  } catch (e) { console.log('[Mail] Notification error:', e.message); }
}

// Resolve the password for an encrypted job, in order:
//  1. supplied with this call (wizard / run prompt — runtime only),
//  2. the vault, when it is unlocked (so scheduled runs work).
// Returns null when there is no password anywhere. Never throws.
function resolveBackupPassword(jobConfig) {
  if (jobConfig && typeof jobConfig.encryptionPassword === 'string' && jobConfig.encryptionPassword) {
    return jobConfig.encryptionPassword;
  }
  // Scheduler key fallback (2026-12-02): while the window is hidden
  // in the tray the UI vault is locked (vaultKey is null), but the
  // scheduler key still holds the key from the one unlock since app
  // start — scheduled encrypted backups keep running on time.
  const key = vaultKey || schedulerVaultKey;
  if (jobConfig && jobConfig.encryptionEnabled && key && jobConfig.id) {
    try { return vault.getJobPassword(app.getPath('userData'), key, jobConfig.id); } catch (e) { return null; }
  }
  return null;
}

// Resolve the ZIP password for a job, in the same order as the
// backup password above. The ZIP password lives in the vault's
// generic secrets namespace under 'job-zip-password:<jobId>' — a
// separate secret from the backup password, never the same value
// unless the user typed the same string twice.
function resolveZipPassword(jobConfig) {
  if (jobConfig && typeof jobConfig.zipPassword === 'string' && jobConfig.zipPassword) {
    return jobConfig.zipPassword;
  }
  // Scheduler key fallback (2026-12-02): same as the backup password
  // above — the ZIP password resolves while tray-locked too, from the
  // key kept from the one unlock since app start.
  const key = vaultKey || schedulerVaultKey;
  if (jobConfig && jobConfig.zipPasswordEnabled && key && jobConfig.id) {
    try { return vault.getSecret(app.getPath('userData'), key, 'job-zip-password:' + jobConfig.id); } catch (e) { return null; }
  }
  return null;
}

// Central app log: one file for everything the scheduler, the drive
// watcher and the backup runs do, so the Logs view has a full story
// instead of only per-backup files in the destination folder.
function appendAppLog(level, message) {
  try {
    const dir = path.join(app.getPath('userData'), '.techvision');
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    const logPath = path.join(dir, 'app.log');
    // Keep the file bounded: over 1 MB, keep only the last ~1000 lines.
    try {
      if (fs.existsSync(logPath) && fs.statSync(logPath).size > 1024 * 1024) {
        const lines = fs.readFileSync(logPath, 'utf-8').split(/\r?\n/);
        fs.writeFileSync(logPath, lines.slice(-1000).join('\n') + '\n');
      }
    } catch (e) {}
    fs.appendFileSync(logPath, `[${new Date().toISOString()}] ${String(level).toUpperCase()}: ${message}\n`);
  } catch (e) { /* logging must never break a backup */ }
}

// Last `limit` non-empty lines of the central app.log, newest last.
// Throws on a read error — callers decide what that means (the Logs
// view reports it, the Backup Client endpoint answers 500).
function readAppLogLines(limit) {
  const logPath = path.join(app.getPath('userData'), '.techvision', 'app.log');
  if (!fs.existsSync(logPath)) return [];
  const content = fs.readFileSync(logPath, 'utf-8');
  const lines = content.split(/\r?\n/).filter(function (l) { return l.trim().length > 0; });
  return lines.slice(-limit);
}

// Last resort: an uncaught exception used to kill the whole app —
// scheduler, tray and Cloud server included — with no message at all.
// Log it and keep running instead; the individual handlers are still
// responsible for their own errors, this only stops one bad request
// from taking everything down.
process.on('uncaughtException', (err) => {
  try {
    console.error('[Main] Uncaught exception:', err);
    appendAppLog('error', '[Main] Uncaught exception: ' + (err && err.stack ? err.stack : String(err)));
  } catch (e) { /* logging must never break the app */ }
});
process.on('unhandledRejection', (reason) => {
  try {
    console.error('[Main] Unhandled rejection:', reason);
    appendAppLog('error', '[Main] Unhandled rejection: ' + (reason && reason.stack ? reason.stack : String(reason)));
  } catch (e) { /* logging must never break the app */ }
});

// One-line failure reason for a run record. The Logs view only
// shows run.error under a failed run, and the failure email only
// prints job.error — but the engine's detailed reasons live in
// result.error_messages, which neither surface read. The LAST
// message is the summary line ("N file(s) failed to back up..." /
// "N file(s) skipped because they were locked..."), which reads
// best as a single line; the full per-file list stays in the log
// file. Returns null for a successful run.
function runErrorLine(result) {
  if (!result || result.success) return null;
  const msgs = result.error_messages;
  if (Array.isArray(msgs) && msgs.length) return String(msgs[msgs.length - 1]);
  return 'Backup failed — see the log for details.';
}

// A stopped run is recorded as 'cancelled' — not 'failed' (it is not
// an error) and not 'completed'. The Logs failed tab and the failure
// email both key off this status, so a stop stays out of both.
function runStatusOf(result) {
  if (result && result.cancelled) return 'cancelled';
  return result && result.success ? 'completed' : 'failed';
}

function recordRun(jobName, jobRecord) {
  const key = (jobName || 'Unnamed Job').toLowerCase();
  let job = jobRecord.jobId ? jobHistory.find(j => j.id === jobRecord.jobId) : null;
  if (!job) job = jobHistory.find(j => (j.name || '').toLowerCase() === key);
  if (!job) {
    job = normalizeJobObject({ name: jobName, type: 'full', status: 'pending' });
    job.runs = [];
    jobHistory.push(job);
  }
  const run = {
    id: jobRecord.id,
    type: jobRecord.type || 'full',
    status: jobRecord.status,
    success: jobRecord.success,
    timestamp: jobRecord.timestamp,
    // Review 2026-11-29, item 6: when the engine run started (its
    // end time is `timestamp`) and what started it. A record for a
    // run that never started (drive-wait timeout, vault skip) has
    // startedAt null — it never had an engine run.
    startedAt: jobRecord.startedAt !== undefined ? jobRecord.startedAt : null,
    origin: jobRecord.origin || 'manual',
    // Review 1b #4: the run's ACTUAL source/destination (resolved
    // paths for scheduled runs, the config paths for manual runs) —
    // every recordRun caller passes them. Fall back to the job's
    // current paths only if a caller ever omits them.
    source: jobRecord.source ? jobPathValue(jobRecord.source) : jobPathValue(job.source),
    destination: jobRecord.destination ? jobPathValue(jobRecord.destination) : jobPathValue(job.destination),
    files: jobRecord.files,
    size: jobRecord.size,
    duration: jobRecord.duration,
    error: jobRecord.error || null,
    result: jobRecord.result || null
  };
  job.runs.push(run);
  job.runCount = job.runs.length;
  job.status = run.status;
  job.files = run.files;
  job.size = run.size;
  job.duration = run.duration;
  job.timestamp = run.timestamp;
  job.result = run.result;
  job.type = run.type === 'incremental' ? 'incremental' : 'full';
  if (jobRecord.source) job.source = jobRecord.source;
  if (jobRecord.destination) job.destination = jobRecord.destination;
  return job;
}

// Load stored jobs from disk on app start
async function loadStoredJobs() {
  const jobsDir = path.join(app.getPath('userData'), '.techvision', 'jobs');
  jobHistory = [];
  
  // Load job history from disk
  try {
    const historyPath = getHistoryPath();
    if (fs.existsSync(historyPath)) {
      const historyContent = fs.readFileSync(historyPath, 'utf-8');
      const history = JSON.parse(historyContent);
      if (Array.isArray(history)) {
        for (const rawJob of history) {
          const normalized = normalizeJobObject(rawJob);
          if (normalized) {
            jobHistory.push(normalized);
          } else {
            console.warn('[Main] Skipping malformed job entry in history.json:', rawJob);
          }
        }
      }
      console.log(`[Main] Loaded ${jobHistory.length} job history records on startup`);
    }
  } catch (e) {
    console.error('[Main] Failed to load job history:', e.message);
  }
  
  // Load stored job templates
  try {
    if (!fs.existsSync(jobsDir)) return;
    const files = fs.readdirSync(jobsDir);
    const jsonFiles = files.filter(f => f.endsWith('.json') && f !== 'history.json' && f !== 'waiting.json');
    for (const file of jsonFiles) {
      try {
        const content = fs.readFileSync(path.join(jobsDir, file), 'utf-8');
        const rawJob = JSON.parse(content);
        const normalized = normalizeJobObject(rawJob, 'template');
        if (normalized) {
          normalized.loaded = true;
          // Remember which file this template came from, so delete
          // can remove it by name (see deleteTemplateFiles).
          normalized.templateFile = file;
          jobHistory.push(normalized);
          console.log(`[Main] Loaded stored job template: ${normalized.name}`);
        } else {
          console.warn(`[Main] Skipping malformed job template in ${file}:`, rawJob);
        }
      } catch (e) {
        console.error(`[Main] Failed to load job from ${file}:`, e.message);
      }
    }
    console.log(`[Main] Total jobs loaded: ${jobHistory.length}`);
  } catch (e) {
    console.error('[Main] Failed to load stored jobs:', e.message);
  }
  // Merge templates + run records so History shows one entry per job,
  // with the job's runs attached, instead of a PENDING template row
  // plus a separate row per run.
  jobHistory = mergeJobEntries(jobHistory);
  // Restore any drive-wait in progress from before the restart, so
  // its 2-hour budget continues instead of restarting.
  loadWaitingState();
}

// Save job history to disk
function saveJobHistory() {
  const historyPath = getHistoryPath();
  const jobsDir = path.dirname(historyPath);
  try {
    if (!fs.existsSync(jobsDir)) {
      fs.mkdirSync(jobsDir, { recursive: true });
    }
    // Persist runs as flat records (the on-disk history.json format),
    // one per run, so they survive a restart and merge back into their
    // job on load. Templates with no runs save nothing. Every record
    // carries its jobId: without it, a run record reloaded after a
    // restart was keyed by NAME and gave the job the RUN's id, so
    // Edit opened a blank wizard, vault lookups used the wrong id,
    // and two same-named jobs merged into one.
    const recordsToSave = [];
    for (const j of jobHistory) {
      for (const r of (j.runs || [])) {
        recordsToSave.push({
          id: r.id, jobId: j.id || r.jobId || null, name: j.name, type: r.type, status: r.status,
          success: r.success,
          // Review 1b #4: the RUN's own paths, not the job template's
          // current ones — the destination may have been edited since.
          source: r.source || j.source, destination: r.destination || j.destination,
          timestamp: r.timestamp, startedAt: r.startedAt || null, origin: r.origin || null,
          // Review 1b #1: the job's lastScheduledRun rides on its run
          // records too, so a job whose template file is ever missing
          // still does not refire after a restart. Merge keeps the
          // newest value across records (see mergeJobEntries).
          lastScheduledRun: j.lastScheduledRun || null,
          files: r.files, size: r.size,
          duration: r.duration, error: r.error || null, result: r.result || null
        });
      }
    }
    // Atomic write: a torn history.json used to lose every run record.
    const tmpPath = historyPath + '.tmp-' + process.pid;
    fs.writeFileSync(tmpPath, JSON.stringify(recordsToSave, null, 2));
    fs.renameSync(tmpPath, historyPath);
    console.log(`[Main] Saved ${recordsToSave.length} job history records`);
    return true;
  } catch (e) {
    console.error('[Main] Failed to save job history:', e.message);
    return false;
  }
}

// Persist the drive-wait state so the 2-hour budget survives an app
// restart: waitingForDrive used to live only in memory, so restarting
// the app while a job was waiting reset its 2h clock to zero.
function getWaitingPath() {
  return path.join(path.dirname(getHistoryPath()), 'waiting.json');
}

function saveWaitingState() {
  try {
    const waiting = [];
    for (const j of jobHistory) {
      if (j.waitingForDrive) {
        waiting.push({
          jobId: j.id || null, name: j.name,
          since: j.waitingForDrive.since, due: j.waitingForDrive.due,
          which: j.waitingForDrive.which, path: j.waitingForDrive.path,
          label: j.waitingForDrive.label || null
        });
      }
    }
    const waitingPath = getWaitingPath();
    const tmpPath = waitingPath + '.tmp-' + process.pid;
    fs.writeFileSync(tmpPath, JSON.stringify(waiting, null, 2));
    fs.renameSync(tmpPath, waitingPath);
  } catch (e) {
    console.error('[Main] Failed to save drive-wait state:', e.message);
  }
}

function loadWaitingState() {
  try {
    const waitingPath = getWaitingPath();
    if (!fs.existsSync(waitingPath)) return;
    const waiting = JSON.parse(fs.readFileSync(waitingPath, 'utf-8'));
    if (!Array.isArray(waiting)) return;
    for (const w of waiting) {
      const job = jobHistory.find(j => (w.jobId && j.id === w.jobId) || j.name === w.name);
      if (job && w.since) {
        job.waitingForDrive = {
          since: w.since, due: w.due || null,
          which: w.which || 'source', path: w.path || null, label: w.label || null
        };
      }
    }
  } catch (e) {
    console.error('[Main] Failed to load drive-wait state:', e.message);
  }
}

// Review 1b #1: lastScheduledRun must survive a restart. Its natural
// home is the job's template file (<fileId>.json — the schedule lives
// there, and loadStoredJobs + mergeJobEntries already restore it from
// the template). This is a read-modify-write of that one field only:
// every other field in the file is left exactly as it was, the write
// is atomic (tmp + rename, like saveJobHistory), and a job with no
// template file on disk is a silent no-op — its value still rides on
// its history.json run records (see saveJobHistory), so nothing is
// lost. Called at every site that sets job.lastScheduledRun.
function persistLastScheduledRun(job) {
  try {
    if (!job || !job.lastScheduledRun) return;
    // A run can straddle a gate transition, so the object it started
    // with is not always the object the scheduler reads now (a locked
    // run's object vs the reloaded jobHistory entry, and vice versa):
    // sync the value onto every in-memory copy of this job, newest
    // wins, so no list ever sees the job as still due and refires it.
    // This runs before the file write — the in-memory value is what
    // the next 30s tick reads.
    for (const list of [jobHistory, lockedSchedules]) {
      for (const other of list) {
        if (other === job) continue;
        if (job.id && other.id === job.id) {
          if (!other.lastScheduledRun || other.lastScheduledRun < job.lastScheduledRun) other.lastScheduledRun = job.lastScheduledRun;
        }
      }
    }
    const jobsDir = path.join(app.getPath('userData'), '.techvision', 'jobs');
    const candidates = [];
    if (job.templateFile) candidates.push(job.templateFile);
    if (job.id) candidates.push(`${job.id}.json`);
    if (job.name) candidates.push(`${job.name}.json`);
    for (const file of candidates) {
      // F1: history.json / waiting.json are record files, not job
      // templates — a job plain-named 'history' or 'waiting' must
      // never have its run record written into them. They live
      // inside jobsDir, so containment alone does not exclude them.
      const _base = String(file).split(/[\\/]/).pop().toLowerCase();
      if (_base === 'history.json' || _base === 'waiting.json') continue;
      const p = path.join(jobsDir, file);
      // F1: a traversal-named job used to make this rewrite a file
      // OUTSIDE jobsDir (e.g. ../../cloud.json gained a
      // lastScheduledRun field on every scheduled run). A candidate
      // that does not resolve inside jobsDir is skipped, never
      // written — a plain name still resolves inside and persists
      // exactly as before.
      if (!isPathInsideDir(jobsDir, p)) continue;
      if (!fs.existsSync(p)) continue;
      let raw;
      try { raw = JSON.parse(fs.readFileSync(p, 'utf-8')); } catch (e) { continue; }
      if (!raw || typeof raw !== 'object') continue;
      if (raw.lastScheduledRun === job.lastScheduledRun) return;
      raw.lastScheduledRun = job.lastScheduledRun;
      const tmpPath = p + '.tmp-' + process.pid;
      fs.writeFileSync(tmpPath, JSON.stringify(raw, null, 2));
      fs.renameSync(tmpPath, p);
      console.log(`[Main] Persisted lastScheduledRun for job "${job.name}" to ${file}`);
      return;
    }
  } catch (e) {
    console.error('[Main] Failed to persist lastScheduledRun:', e.message);
  }
}

function getAutoStartSetting() {
  try {
    const settingsPath = path.join(app.getPath('userData'), '.techvision', 'settings.json');
    if (fs.existsSync(settingsPath)) {
      const s = JSON.parse(fs.readFileSync(settingsPath, 'utf-8'));
      if (s && typeof s.autoStart === 'boolean') return s.autoStart;
    }
  } catch (e) {}
  return true; // default: start with Windows
}

function saveAutoStartSetting(value) {
  try {
    const dir = path.join(app.getPath('userData'), '.techvision');
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    const settingsPath = path.join(dir, 'settings.json');
    let s = {};
    try { s = JSON.parse(fs.readFileSync(settingsPath, 'utf-8')); } catch (e) {}
    s.autoStart = value;
    fs.writeFileSync(settingsPath, JSON.stringify(s, null, 2));
  } catch (e) {}
}

function applyAutoStart() {
  // Works for the installed app AND the portable exe: Electron
  // registers the current exe path in the Windows Run key, so the
  // app starts at login even when it was never installed.
  try {
    if (process.platform === 'win32' || process.platform === 'darwin') {
      app.setLoginItemSettings({ openAtLogin: getAutoStartSetting(), path: process.execPath });
    }
  } catch (e) {
    console.error('[Tray] Could not set auto-start:', e.message);
  }
}

function createTray() {
  try {
    let icon = nativeImage.createEmpty();
    if (fs.existsSync(APP_ICON)) icon = nativeImage.createFromPath(APP_ICON);
    tray = new Tray(icon);
    tray.setToolTip('TechVision Suite — running in the tray');
    const buildMenu = () => Menu.buildFromTemplate([
      { label: 'Show TechVision Suite', click: () => { if (mainWindow) { mainWindow.show(); mainWindow.focus(); } else createMainWindow(); } },
      { type: 'separator' },
      { label: 'Start with Windows', type: 'checkbox', checked: getAutoStartSetting(), click: (item) => { saveAutoStartSetting(item.checked); applyAutoStart(); } },
      { type: 'separator' },
      { label: 'Exit', click: () => { isQuitting = true; app.quit(); } }
    ]);
    tray.setContextMenu(buildMenu());
    tray.on('click', () => {
      if (!mainWindow) { createMainWindow(); return; }
      if (mainWindow.isVisible()) mainWindow.hide(); else { mainWindow.show(); mainWindow.focus(); }
    });
    // Rebuild the menu when it opens so the checkbox reflects the setting.
    tray.on('right-click', () => tray.setContextMenu(buildMenu()));
    console.log('[Tray] System tray icon created');
  } catch (e) {
    console.error('[Tray] Could not create tray icon:', e.message);
    tray = null;
  }
}

function createMainWindow() {
  mainWindow = new BrowserWindow({
    width: 1200,
    height: 800,
    icon: APP_ICON,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false
    }
  });

  mainWindow.loadFile(path.join(__dirname, 'index.html'));

  // The X button hides the window to the tray instead of quitting:
  // the app (and its scheduler) keeps running until Exit from the tray.
  mainWindow.on('close', (e) => {
    if (!isQuitting) {
      e.preventDefault();
      mainWindow.hide();
    }
  });

  // Tray Master Password (2026-11-28): hiding the window to the
  // tray locks the vault, so showing it again asks for the master
  // password — exactly like a fresh launch. The 'hide' event fires
  // for BOTH hide paths (the X close above and the tray click),
  // and for no other reason, so both go through the same lock.
  // The flag records that this hide locked the vault: a window
  // shown without it (first launch, a fresh window) shows the
  // startup prompt on its own and must not get a second modal.
  // Skip when already locked (startup prompt showing) or when no
  // vault exists — there is nothing to lock, and no modal to show.
  mainWindow.on('hide', () => {
    if (isQuitting) return;
    if (vaultKey) {
      vaultLockedByTrayHide = true;
      lockVault();
    }
  });
  mainWindow.on('show', () => {
    if (!vaultLockedByTrayHide) return;
    vaultLockedByTrayHide = false;
    try {
      if (mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.webContents.send('vault-show-unlock');
      }
    } catch (e) {}
  });

  mainWindow.on('closed', () => {
    mainWindow = null;
  });
}

/* The job wizard, restore wizard and log viewer used to be separate
   BrowserWindows (createJobWizardWindow / createRestoreWindow /
   createLogViewerWindow). They are in-place views in the main window
   now, so those functions are gone — the main window is the only one. */



// App lifecycle
app.whenReady().then(() => {
  migrateLegacyUserData(); // Bring old settings/jobs into the pinned folder
  // #3 startup sweep: delete stale .tvtmp files left behind by a
  // crashed/interrupted restore. The sweep lives in tvb.js and runs
  // once, here, before any service starts. Guarded: a sweep failure
  // can never block startup. It covers the fixed default restore
  // folder plus every restore dir recorded by recordRestoreDir
  // (obs8b fix #1): settings.json is plaintext and readable before
  // the entry gate, so the persisted list is knowable at startup.
  try {
    if (tvb && typeof tvb.sweepStaleTvtmpFiles === 'function') tvb.sweepStaleTvtmpFiles([path.join(app.getPath('documents'), 'TechVision Restores'), ...readPersistedRestoreDirs()]);
  } catch (e) {}
  // Master-password model (2026-11-27): NO auto-unlock at startup.
  // The renderer asks for the master password on every launch. Any
  // remember-me blob left over from the old build is deleted here
  // so it can never silently unlock the vault — and is never read.
  try { vault.clearUnlockBlob(app.getPath('userData')); } catch (e) {}
  // Entry gate (Problem 5): NO saved state is loaded here except the
  // locked schedules: jobs, history, settings, Cloud, WireGuard and
  // VPN state load only in openGate(), after the master password
  // verifies. The window opens blank with the unlock / create prompt;
  // it stays blank until the correct master password is entered.
  // The one exception is loadLockedSchedules(): templates only, into
  // a separate list the renderer never sees, so password-less
  // scheduled jobs can run while the gate is closed. The scheduler
  // timer starts here too, not only on unlock (see startScheduler).
  try { app.setAppUserModelId('com.techvision.backup'); } catch (e) {}
  applyAutoStart(); // Start with Windows, installed or portable
  createMainWindow();
  createTray(); // Keep running in the tray after the window closes
  loadLockedSchedules(); // Templates only — the gate stays closed
  startScheduler(); // Runs the locked schedule list until unlock

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createMainWindow();
    }
  });
});

app.on('window-all-closed', () => {
  // Do NOT quit when the window closes: the app lives in the tray
  // (and keeps running scheduled backups) until Exit from the tray.
  // Only quit if the tray could not be created at all.
  if (!tray && process.platform !== 'darwin') {
    app.quit();
  }
});

// Unmap every mapped drive the app owns (2026-11-28: a full Exit
// from the tray must disconnect the Map network drives). The state
// records are KEPT — the next launch's startup auto-reconnect
// re-maps them — only the live Windows mapping is removed. X to the
// tray does NOT call this: the app is still running.
let quittingAfterUnmap = false;
async function unmapAllMappedDrives() {
  const state = getMapdriveState();
  const letters = (state.mappings || []).map((m) => m.letter).filter(Boolean);
  const results = [];
  for (const letter of letters) {
    try {
      const r = await cloudMapDrive.unmapDrive(letter);
      results.push(r);
      if (!r.success && !r.alreadyGone) appendAppLog('warn', '[Cloud] Exit unmap of drive ' + letter + ': ' + (r.error || 'failed'));
    } catch (e) {
      results.push({ success: false, letter, error: e && e.message ? e.message : String(e) });
      appendAppLog('warn', '[Cloud] Exit unmap of drive ' + letter + ': ' + (e && e.message ? e.message : String(e)));
    }
  }
  return results;
}

app.on('before-quit', async (event) => {
  isQuitting = true;
  // A second process (no single-instance lock) must never unmap the
  // running instance's drives: mappings live in the logon session,
  // so a `net use /delete` from any process in the session removes
  // them.
  if (!gotSingleInstanceLock) return;
  if (quittingAfterUnmap) return;
  let state = null;
  try { state = getMapdriveState(); } catch (e) {}
  if (!state || !state.mappings || !state.mappings.length) return;
  event.preventDefault();
  quittingAfterUnmap = true;
  try {
    await Promise.race([
      unmapAllMappedDrives(),
      new Promise((resolve) => setTimeout(resolve, 15000)),
    ]);
  } catch (e) {}
  app.quit();
});

// ---------- Scheduler ----------
// The schedule a job is created with was saved but never executed:
// nothing in the app ever checked it. This timer runs while the app
// is open and fires each enabled job at its scheduled time.
function nextScheduledRun(schedule, fromDate, lastRun) {
  if (!schedule || !schedule.enabled) return null;
  const m = /^([01]?\d|2[0-3]):([0-5]\d)$/.exec(schedule.time || '02:00');
  if (!m) return null;
  const target = new Date(fromDate);
  target.setHours(parseInt(m[1], 10), parseInt(m[2], 10), 0, 0);
  const freq = (schedule.frequency || 'Daily').toLowerCase();
  if (freq === 'weekly') {
    const base = lastRun ? new Date(lastRun) : null;
    if (base && !isNaN(base)) {
      const next = new Date(base); next.setDate(next.getDate() + 7);
      next.setHours(target.getHours(), target.getMinutes(), 0, 0);
      if (next > fromDate) return next;
      return next; // due already; caller fires once then records lastScheduledRun
    }
    if (target > fromDate) return target;
    // No last run and the time already passed today: due now, like
    // daily/monthly — the old code waited a whole week for a brand
    // new weekly job whose time had passed.
    return target;
  }
  if (freq === 'custom') {
    // Custom: run on the picked weekdays (schedule.days, JS day
    // numbers 0=Sun..6=Sat) at the picked time. Scan today + the next
    // 7 days for the first picked weekday; a picked weekday today
    // whose time already passed is due now unless already run for it.
    const days = Array.isArray(schedule.days) ? schedule.days.map((d) => Number(d)).filter((d) => d >= 0 && d <= 6) : [];
    if (!days.length) return null;
    const lastDate = lastRun ? new Date(lastRun) : null;
    for (let i = 0; i < 8; i++) {
      const cand = new Date(fromDate);
      cand.setDate(cand.getDate() + i);
      if (!days.includes(cand.getDay())) continue;
      cand.setHours(target.getHours(), target.getMinutes(), 0, 0);
      if (cand > fromDate) return cand;
      if (i === 0 && (!lastDate || isNaN(lastDate) || lastDate < cand)) return cand;
    }
    return null;
  }
  // A run time that already passed TODAY is due, not tomorrow — but
  // only if we have not already run for it (lastRun at/after target).
  // This is what makes a daily/monthly job actually fire, and what
  // lets a missed job (app was closed) fire on the next tick.
  const lastDate = lastRun ? new Date(lastRun) : null;
  const alreadyRanForTarget = lastDate && !isNaN(lastDate) && lastDate >= target;
  if (freq === 'monthly') {
    if (target > fromDate) return target;
    if (!alreadyRanForTarget) return target; // due already; caller fires once then records lastScheduledRun
    // Clamp to the last day of the next month: Jan 31 + 1 month used
    // to roll over to Mar 3 (setMonth overflows the day).
    const day = target.getDate();
    target.setDate(1);
    target.setMonth(target.getMonth() + 1);
    const lastDay = new Date(target.getFullYear(), target.getMonth() + 1, 0).getDate();
    target.setDate(Math.min(day, lastDay));
    return target;
  }
  // Daily (default)
  if (target > fromDate) return target;
  if (!alreadyRanForTarget) return target; // due already
  target.setDate(target.getDate() + 1);
  return target;
}

// ---------- Locked-gate scheduler (2026-12-02) ----------
// Password-less scheduled jobs run ON TIME while the Master Password
// gate is closed (app open and locked, including tray-locked).
// Password-protected jobs wait and fire as missed on unlock.
// The UI stays fully locked: nothing here touches the renderer, and
// notifyJobsUpdated() sends nothing while the gate is closed.
//
// HARD RULES for everything in this section:
//  - NEVER call saveJobHistory() while the gate is closed: it rewrites
//    history.json from the (emptied) in-memory jobHistory and would
//    WIPE every run record. Locked completions merge one flat record
//    into history.json on disk instead (mergeRunRecordToHistory).
//  - NEVER call saveWaitingState() while closed, for the same reason
//    (waiting.json). Locked waits merge one entry instead.
//  - NEVER probe the vault while locked: whether a job needs a
//    password comes from its TEMPLATE FLAGS only (jobNeedsPassword).
//  - No history.json is ever loaded into memory while locked: a
//    locked run therefore always runs FULL (its template carries no
//    runCount, so the incremental check sees "never ran") — correct,
//    just not incremental. Its lastScheduledRun comes from the
//    template file alone, as persisted by persistLastScheduledRun.

// Template flags only — never the vault. A job needs a password while
// locked when its template says so; the vault cannot be asked.
function jobNeedsPassword(job) {
  return !!job && (job.encryptionEnabled === true || job.zipPasswordEnabled === true);
}

// Load ONLY job templates from disk into lockedSchedules: every
// <userData>/.techvision/jobs/*.json except history.json/waiting.json,
// normalized as templates, keeping enabled schedules only. No vault
// access, no history load, nothing sent to the renderer. A drive-wait
// in progress when the gate closed keeps its 2-hour budget: it is
// restored from waiting.json, the same way loadWaitingState does it
// for jobHistory on unlock.
function loadLockedSchedules() {
  const jobsDir = path.join(app.getPath('userData'), '.techvision', 'jobs');
  const list = [];
  try {
    if (fs.existsSync(jobsDir)) {
      for (const file of fs.readdirSync(jobsDir)) {
        if (!file.endsWith('.json') || file === 'history.json' || file === 'waiting.json') continue;
        try {
          const raw = JSON.parse(fs.readFileSync(path.join(jobsDir, file), 'utf-8'));
          const job = normalizeJobObject(raw, 'template');
          if (!job) continue;
          job.loaded = true;
          job.templateFile = file;
          if (job.schedule && job.schedule.enabled) list.push(job);
        } catch (e) {
          console.error(`[Main] Failed to load locked schedule from ${file}:`, e.message);
        }
      }
    }
  } catch (e) {
    console.error('[Main] Failed to load locked schedules:', e.message);
  }
  try {
    const waitingPath = getWaitingPath();
    if (fs.existsSync(waitingPath)) {
      const waiting = JSON.parse(fs.readFileSync(waitingPath, 'utf-8'));
      if (Array.isArray(waiting)) {
        for (const w of waiting) {
          const job = list.find((j) => (w.jobId && j.id === w.jobId) || j.name === w.name);
          if (job && w.since) {
            job.waitingForDrive = {
              since: w.since, due: w.due || null,
              which: w.which || 'source', path: w.path || null, label: w.label || null
            };
          }
        }
      }
    }
  } catch (e) {
    console.error('[Main] Failed to load locked drive-wait state:', e.message);
  }
  lockedSchedules = list;
  console.log(`[Main] Loaded ${lockedSchedules.length} locked schedule(s) (gate closed)`);
}

// A scheduled job is "live" when the list the scheduler is
// currently reading still contains it: jobHistory while the gate is
// open, lockedSchedules while it is closed. Match by VALUE, not by
// object identity: openGate() rebuilds both lists from disk with
// fresh objects, so an entry queued just before unlock holds an
// object no `includes()` call can find — identity alone dropped it
// as "deleted while queued" and the run only refired on the next
// 30 s tick (FIFO-queue unlock race, 2026-12-02). The template file
// the job was loaded from is the stable key across reloads (both
// loaders set it from the filename); id and name cover objects
// that somehow lack it. A job the user really deleted while queued
// is in neither list under any of its keys, so it is still dropped.
function isLiveScheduledJob(job) {
  if (!job) return false;
  const same = (j) => j === job
    || (job.templateFile && j.templateFile === job.templateFile)
    || (job.id && j.id === job.id)
    || (job.name && j.name === job.name);
  return jobHistory.some(same) || lockedSchedules.some(same);
}

// Merge ONE flat run record into history.json on disk — the locked
// equivalent of saveJobHistory(). Same record shape saveJobHistory
// writes (so loadStoredJobs merges it back identically), atomic
// tmp+rename, and it never touches the in-memory jobHistory. A
// history.json that cannot be parsed is left alone (the record is
// lost, the history is not); a record id already present is not
// appended twice. Callers set job.lastScheduledRun BEFORE this, so
// the record carries it, exactly like saveJobHistory does.
function mergeRunRecordToHistory(job, jobRecord) {
  try {
    const historyPath = getHistoryPath();
    let records = [];
    if (fs.existsSync(historyPath)) {
      const parsed = JSON.parse(fs.readFileSync(historyPath, 'utf-8'));
      if (!Array.isArray(parsed)) {
        console.error('[Main] history.json is not an array — not merging locked run record for "' + job.name + '"');
        return false;
      }
      records = parsed;
    }
    const r = jobRecord;
    if (records.some((x) => x && x.id === r.id)) return true;
    records.push({
      id: r.id, jobId: job.id || r.jobId || null, name: job.name, type: r.type, status: r.status,
      success: r.success,
      source: r.source || job.source, destination: r.destination || job.destination,
      timestamp: r.timestamp, startedAt: r.startedAt || null, origin: r.origin || null,
      lastScheduledRun: job.lastScheduledRun || null,
      files: r.files, size: r.size, duration: r.duration, error: r.error || null, result: r.result || null
    });
    const dir = path.dirname(historyPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    const tmpPath = historyPath + '.tmp-' + process.pid;
    fs.writeFileSync(tmpPath, JSON.stringify(records, null, 2));
    fs.renameSync(tmpPath, historyPath);
    return true;
  } catch (e) {
    console.error('[Main] Failed to merge run record into history:', e.message);
    return false;
  }
}

// Record a finished run, branching on the gate state AT COMPLETION
// TIME (a run may straddle an unlock or a tray-lock): gate open —
// the normal recordRun() + saveJobHistory(); gate closed — the disk
// merge above. Shared by the scheduled path and the manual paths:
// both can outlive a lock. Callers set job.lastScheduledRun and call
// persistLastScheduledRun(job) themselves, as before.
function saveRunRecord(job, jobRecord) {
  if (isGateOpen()) {
    const stored = recordRun(job.name, jobRecord);
    // A run that started while locked holds the locked-schedule
    // object, not the reloaded jobHistory entry recordRun just
    // appended to: carry lastScheduledRun (set by the caller on
    // `job` before this call) onto the stored job too, or the next
    // tick sees the stored job as still due and refires it.
    if (stored && stored !== job && job.lastScheduledRun) stored.lastScheduledRun = job.lastScheduledRun;
    saveJobHistory();
    return true;
  }
  return mergeRunRecordToHistory(job, jobRecord);
}

// Persist one job's drive-wait state, branching the same way:
// gate open — saveWaitingState() rewrites waiting.json from
// jobHistory; gate closed — merge this job's entry into waiting.json
// on disk (add it when waiting, remove it when the wait is over),
// so no other job's wait is ever wiped. Same entry shape.
function persistWaitingState(job) {
  if (isGateOpen()) { saveWaitingState(); return; }
  try {
    const waitingPath = getWaitingPath();
    let waiting = [];
    if (fs.existsSync(waitingPath)) {
      const parsed = JSON.parse(fs.readFileSync(waitingPath, 'utf-8'));
      if (Array.isArray(parsed)) waiting = parsed;
    }
    waiting = waiting.filter((w) => {
      if (!w) return false;
      if (w.jobId && job.id) return w.jobId !== job.id;
      return !(w.name && job.name && w.name === job.name);
    });
    if (job.waitingForDrive) {
      waiting.push({
        jobId: job.id || null, name: job.name,
        since: job.waitingForDrive.since, due: job.waitingForDrive.due,
        which: job.waitingForDrive.which, path: job.waitingForDrive.path,
        label: job.waitingForDrive.label || null
      });
    }
    const tmpPath = waitingPath + '.tmp-' + process.pid;
    fs.writeFileSync(tmpPath, JSON.stringify(waiting, null, 2));
    fs.renameSync(tmpPath, waitingPath);
  } catch (e) {
    console.error('[Main] Failed to merge drive-wait state:', e.message);
  }
}

async function executeScheduledBackup(job, resolved) {
  if (!job || !job.source || !job.destination) return;
  if (!isLiveScheduledJob(job)) return; // deleted/replaced while resolving drives
  // Resolved paths from the drive watcher: the source may have moved
  // to another letter (same volume label), or the destination too.
  const sourcePath = (resolved && resolved.source && resolved.source.path) || job.source;
  const destPath = (resolved && resolved.destination && resolved.destination.path) || job.destination;
  if (resolved && resolved.source && resolved.source.remapped) {
    appendAppLog('info', `Job "${job.name}": source drive moved — ${job.source} is now ${sourcePath} (volume "${resolved.source.label}").`);
  }
  if (resolved && resolved.destination && resolved.destination.remapped) {
    appendAppLog('info', `Job "${job.name}": destination drive moved — ${job.destination} is now ${destPath} (volume "${resolved.destination.label}").`);
  }
  if (Array.from(activeJobs.values()).some(a => a.name === job.name && a.status === 'running')) return;
  const jobConfig = {
    name: job.name, source: sourcePath, destination: destPath,
    compress: job.compress, compression: job.compression,
    allowIncremental: job.allowIncremental, schedule: job.schedule,
    includePatterns: job.includePatterns, excludePatterns: job.excludePatterns,
    encryptionEnabled: job.encryptionEnabled === true,
    zipPasswordEnabled: job.zipPasswordEnabled === true, id: job.id
  };
  // Encrypted job, vault locked (or no password saved): the schedule
  // cannot run without the password, so skip this run. The skip used
  // to be a single console.log — invisible in the app: no log entry,
  // no history record, and lastScheduledRun never advanced, so the
  // job was retried silently on every 30-second tick forever.
  if (jobConfig.encryptionEnabled) {
    const pw = resolveBackupPassword(jobConfig);
    if (!pw) {
      const msg = `Skipped encrypted job "${job.name}": the vault is locked or no password is saved. Open the app and unlock the vault with your master password to let scheduled encrypted backups run.`;
      console.log(`[Scheduler] ${msg}`);
      appendAppLog('warn', msg);
      job.lastScheduledRun = new Date().toISOString();
      saveRunRecord(job, {
        id: `${job.name}-scheduled-skipped-${Date.now()}`, jobId: job.id || null, name: job.name,
        type: 'full', success: false, status: 'skipped',
        source: jobPathValue(job.source), destination: jobPathValue(job.destination),
        timestamp: new Date().toISOString(), startedAt: null, origin: 'scheduled',
        files: 0, size: 0, duration: 0,
        error: msg, result: null
      });
      persistLastScheduledRun(job); // Review 1b #1: survive a restart
      notifyJobsUpdated();
      return;
    }
    jobConfig.encryptionPassword = pw;
  }
  // ZIP-password job, vault locked (or no ZIP password saved): the
  // schedule cannot run without it — same skip rule as the
  // encryption password above, naming which password is missing.
  if (jobConfig.zipPasswordEnabled) {
    const zpw = resolveZipPassword(jobConfig);
    if (!zpw) {
      const msg = `Skipped job "${job.name}": the ZIP password is not saved (the vault is locked or no ZIP password is stored). Open the app and unlock the vault with your master password to let scheduled backups of this job run.`;
      console.log(`[Scheduler] ${msg}`);
      appendAppLog('warn', msg);
      job.lastScheduledRun = new Date().toISOString();
      saveRunRecord(job, {
        id: `${job.name}-scheduled-skipped-${Date.now()}`, jobId: job.id || null, name: job.name,
        type: 'full', success: false, status: 'skipped',
        source: jobPathValue(job.source), destination: jobPathValue(job.destination),
        timestamp: new Date().toISOString(), startedAt: null, origin: 'scheduled',
        files: 0, size: 0, duration: 0,
        error: msg, result: null
      });
      persistLastScheduledRun(job); // Review 1b #1: survive a restart
      notifyJobsUpdated();
      return;
    }
    jobConfig.zipPassword = zpw;
  }
  const useIncremental = job.allowIncremental && (job.runCount || 0) > 0;
  const jobId = `${job.name}-scheduled-${Date.now()}`;
  // The engine run starts here: capture startedAt before the run so
  // the record carries start time (timestamp is the end time).
  const startedAt = new Date().toISOString();
  activeJobs.set(jobId, { name: job.name, jobId: job.id, status: 'running' });
  // The UI shows the job as RUNNING (with its Stop button) while the
  // run goes — it used to learn about the run only when it ended.
  notifyJobsUpdated();
  notifyEmail('started', { name: job.name, type: useIncremental ? 'incremental' : 'full', source: job.source, destination: job.destination });
  try {
    const engine = new BackupEngine(jobConfig, null, { metaDir: getBackupMetaDir() });
    activeEngines.set(jobId, engine);
    engine.logger = true;
    // VSS (2026-11-29): a scheduled run must never pop a UAC prompt
    // while the user is away, so interactive:false — the shadow copy
    // is created only when the app itself already runs elevated;
    // otherwise locked files are skipped, as before.
    engine.vssProvider = createVssProvider({ interactive: false });
    // Backup Client (Phase 2): a scheduled run reports live
    // progress into its activeJobs entry too, so the client sees
    // it — the scheduled path never had an onProgress before.
    engine.onProgress = (p) => { recordRunProgress(jobId, p); };
    const result = useIncremental ? await engine.run_incremental_backup() : await engine.run_full_backup();
    const jobRecord = {
      id: jobId, name: job.name, type: useIncremental ? 'incremental' : 'full',
      success: result.success, status: runStatusOf(result),
      source: jobPathValue(jobConfig.source), destination: jobPathValue(jobConfig.destination),
      timestamp: new Date().toISOString(), startedAt: startedAt, origin: 'scheduled',
      files: result.files_backed_up,
      size: result.total_bytes, duration: result.duration_seconds, result,
      error: runErrorLine(result)
    };
    job.lastScheduledRun = new Date().toISOString();
    saveRunRecord(job, jobRecord);
    persistLastScheduledRun(job); // Review 1b #1: survive a restart
    // A stopped run sends no finished/failed email — the user asked
    // for the stop, it is not a failure.
    if (!result.cancelled) notifyEmail(jobRecord.success ? 'finished' : 'failed', jobRecord);
    console.log(`[Scheduler] Scheduled backup ${useIncremental ? 'incremental' : 'full'} for ${job.name}: ${jobRecord.status}`);
    notifyJobsUpdated();
  } catch (e) {
    console.error(`[Scheduler] Scheduled backup failed for ${job.name}:`, e.message);
    const errText = e && e.message ? e.message : 'Unknown error';
    job.lastScheduledRun = new Date().toISOString();
    saveRunRecord(job, {
      id: jobId, jobId: job.id || null, name: job.name,
      type: useIncremental ? 'incremental' : 'full', success: false, status: 'failed',
      source: jobPathValue(job.source), destination: jobPathValue(job.destination),
      timestamp: new Date().toISOString(), startedAt: startedAt, origin: 'scheduled',
      files: 0, size: 0, duration: 0,
      error: errText, result: null
    });
    persistLastScheduledRun(job); // Review 1b #1: survive a restart
    appendAppLog('error', `Job "${job.name}" FAILED (scheduled): ${errText}`);
    notifyEmail('failed', { name: job.name, type: useIncremental ? 'incremental' : 'full', files: 0, size: 0, duration: 0, error: errText });
    notifyJobsUpdated();
  } finally {
    activeJobs.delete(jobId);
    activeEngines.delete(jobId);
    // The run is over: let the next queued backup start.
    pumpBackupQueue().catch(function (e) { console.error('[Scheduler] queue pump failed:', e && e.message ? e.message : e); });
  }
}

async function checkSchedules() {
  // Locked-gate scheduler (2026-12-02): the timer runs from app
  // startup, gate open or closed. Gate OPEN reads jobHistory, exactly
  // as before. Gate CLOSED reads lockedSchedules (templates only).
  // Password-less jobs run on time either way. A password-protected
  // job runs on time too once the master password was entered once
  // since app start (the scheduler key survives a tray-hide lock);
  // it is skipped entirely — no run, no record, no lastScheduledRun
  // advance — only when the master password was never entered, so it
  // stays due and fires as missed on unlock. Nothing runs blind: the
  // gate state only decides WHICH list is read.
  const locked = !isGateOpen();
  const jobs = locked ? lockedSchedules : jobHistory;
  const now = new Date();
  for (const job of jobs) {
    if (!job.schedule || !job.schedule.enabled) continue;
    const next = nextScheduledRun(job.schedule, now, job.lastScheduledRun);
    if (!next) continue;
    const last = job.lastScheduledRun ? new Date(job.lastScheduledRun) : null;
    // Due when the next run time has passed and we have not already
    // fired for it (lastScheduledRun is before that run time).
    // A job already waiting for its drive stays due: the due minute
    // passes while it waits, and it must still run (or time out)
    // instead of being silently dropped until tomorrow.
    const isWaiting = !!job.waitingForDrive;
    if (!isWaiting && !(next <= now && (!last || last < next))) continue;
    // A scheduled run can take longer than the 30s tick: never start
    // the same job again while its scheduled run is still going, and
    // never enqueue it twice while it waits in the queue.
    if (isJobActiveOrQueued(job.name, job.id)) continue;

    // Password-protected job with no scheduler key: the master
    // password was never entered since app start, so the vault key
    // is not available anywhere — wait for unlock. Template flags
    // only — the vault is never probed. Nothing is recorded and
    // lastScheduledRun is NOT advanced, so on unlock the normal path
    // fires it as missed (with the missed email), exactly as if the
    // app had been closed.
    if (schedulerVaultKey === null && jobNeedsPassword(job)) {
      const msg = `Skipped password-protected job "${job.name}" — the master password was never entered since app start. It will run as missed after unlock.`;
      console.log(`[Scheduler] ${msg}`);
      appendAppLog('info', msg);
      continue;
    }

    // Removable drive? Resolve source + destination: the volume may
    // have come back on another letter, or be unplugged right now.
    // A destination folder that does not exist yet is NOT a missing
    // drive — the engine creates it — so the job waits only when the
    // source is missing or the destination's drive is provably absent.
    const resolved = await resolveJobPaths(job);
    if (!isLiveScheduledJob(job)) continue;
    if (resolved.source.found && (resolved.destination.found || resolved.destination.drivePresent !== false)) {
      if (job.waitingForDrive) { delete job.waitingForDrive; persistWaitingState(job); notifyJobsUpdated(); }
      // One backup at a time: start now, or queue behind the running one.
      startOrQueueScheduled(job, resolved);
      continue;
    }
    const missing = !resolved.source.found ? 'source' : 'destination';
    const missingPath = !resolved.source.found ? resolved.source.path : resolved.destination.path;
    if (!job.waitingForDrive) {
      // First tick without the drive: wait for it instead of failing.
      // The scheduler retries every 30s; as soon as the disk is back
      // (any letter), the job runs.
      job.waitingForDrive = {
        since: now.toISOString(), due: next.toISOString(),
        which: missing, path: missingPath,
        label: missing === 'source' ? driveMatchLabel(job, 'source') : driveMatchLabel(job, 'destination')
      };
      persistWaitingState(job);
      appendAppLog('warn', `Job "${job.name}" is due but the ${missing} drive is missing (${missingPath}). Waiting for the drive — the job will run as soon as it appears.`);
      console.log(`[Scheduler] Job ${job.name} waiting for ${missing} drive: ${missingPath}`);
      notifyJobsUpdated();
      continue;
    }
    // Still waiting: give up after DRIVE_WAIT_MS, record the failure
    // and email about it — the user asked for an error, not silence.
    if (now - new Date(job.waitingForDrive.since) >= DRIVE_WAIT_MS) {
      const which = job.waitingForDrive.which || 'source';
      const errText = `${which === 'destination' ? 'Destination' : 'Source'} drive not found: ${job.waitingForDrive.path} (volume "${job.waitingForDrive.label || 'unknown'}") was not available within 2 hours of the scheduled time.`;
      const jobRecord = {
        id: `${job.name}-scheduled-${Date.now()}`, jobId: job.id || null, name: job.name,
        type: 'full', success: false, status: 'failed',
        source: jobPathValue(job.source), destination: jobPathValue(job.destination),
        timestamp: now.toISOString(), startedAt: null, origin: 'scheduled',
        files: 0, size: 0, duration: 0,
        error: errText, result: null
      };
      job.lastScheduledRun = now.toISOString();
      saveRunRecord(job, jobRecord);
      persistLastScheduledRun(job); // Review 1b #1: survive a restart
      delete job.waitingForDrive;
      persistWaitingState(job);
      notifyJobsUpdated();
      notifyEmail('failed', Object.assign({}, jobRecord, { error: errText }));
      appendAppLog('error', `Job "${job.name}" FAILED: ${errText}`);
      console.log(`[Scheduler] Job ${job.name} failed: drive never appeared.`);
    }
  }
}

// Fill in a job's drive-match record for one side (source/destination)
// from the live drive list: keep the mode the wizard sent (default
// 'label'), read the label and serial automatically. A value already
// stored survives when the drive is unplugged right now.
function captureDriveMatch(jobConfig, which, drives) {
  const pathKey = which === 'source' ? 'source' : 'destination';
  const matchKey = which === 'source' ? 'sourceDriveMatch' : 'destinationDriveMatch';
  const labelKey = which === 'source' ? 'sourceVolumeLabel' : 'destinationVolumeLabel';
  const letter = driveResolver.driveLetterOf(jobPathValue(jobConfig[pathKey]));
  if (!letter) return;
  const prev = (jobConfig[matchKey] && typeof jobConfig[matchKey] === 'object') ? jobConfig[matchKey] : {};
  const mode = (prev.mode === 'letter' || prev.mode === 'serial' || prev.mode === 'label') ? prev.mode : 'label';
  const info = driveResolver.driveInfoForLetter(drives, letter);
  const match = {
    mode: mode,
    // Drive present: take what it reports right now. An empty label
    // means the volume is unlabeled — keeping the previous label
    // would leave a stale match from before a rename. A serial that
    // cannot be read right now keeps the stored one (a hardware
    // serial does not change; unreadable now is not a different disk).
    // Drive absent: keep the stored values; an edit made while the
    // drive is unplugged must not wipe the match.
    label: info ? (info.label || null) : (prev.label || null),
    serial: info ? (info.serial || prev.serial || null) : (prev.serial || null),
    serialKind: info ? (info.serialKind || prev.serialKind || null) : (prev.serialKind || null)
  };
  jobConfig[matchKey] = match;
  if (match.label) jobConfig[labelKey] = match.label;
}

// The human-readable name of a job's drive for logs and messages:
// the match record's label first, then the legacy volume label.
function driveMatchLabel(job, which) {
  const m = which === 'source' ? job.sourceDriveMatch : job.destinationDriveMatch;
  if (m && m.label) return m.label;
  return which === 'source' ? (job.sourceVolumeLabel || null) : (job.destinationVolumeLabel || null);
}

// Resolve a job's source + destination through the drive watcher.
// Returns { source: {...}, destination: {...} } per drive-resolver.
async function resolveJobPaths(job) {
  const source = await driveResolver.resolvePathAsync(jobPathValue(job.source), job.sourceDriveMatch || job.sourceVolumeLabel || null);
  const destination = await driveResolver.resolvePathAsync(jobPathValue(job.destination), job.destinationDriveMatch || job.destinationVolumeLabel || null);
  return { source: source, destination: destination };
}

// The app was closed, so scheduled backups could not run: on startup,
// find enabled schedules whose run time already passed without a run
// and email about them. Only established schedules count (jobs that
// have run at least once), so a brand-new job never spams on day one.
// The scheduler then fires the missed jobs right away.
function checkMissedSchedules() {
  try {
    const now = new Date();
    const missed = [];
    for (const job of jobHistory) {
      if (!job.schedule || !job.schedule.enabled) continue;
      if (!job.lastScheduledRun && !(job.runCount > 0)) continue;
      // A run that started on time while locked and is still going
      // when the gate opens was not missed — skip it, or the unlock
      // would send a wrong "missed" email for a job that is running
      // right now (its lastScheduledRun advances at completion).
      if (isJobActiveOrQueued(job.name, job.id)) continue;
      const next = nextScheduledRun(job.schedule, now, job.lastScheduledRun);
      if (!next) continue;
      const last = job.lastScheduledRun ? new Date(job.lastScheduledRun) : null;
      if (next <= now && (!last || last < next)) missed.push({ job: job, due: next });
    }
    if (missed.length) {
      console.log('[Mail] ' + missed.length + ' scheduled backup(s) missed while the app was closed');
      notifyEmail('missed', null, missed);
    }
  } catch (e) { console.error('[Mail] Missed-schedule check failed:', e.message); }
}

function startScheduler() {
  if (global._schedulerTimer) return;
  checkSchedules().catch(function (e) { console.error('[Scheduler] check failed:', e.message); });
  global._schedulerTimer = setInterval(function () {
    checkSchedules().catch(function (e) { console.error('[Scheduler] check failed:', e.message); });
  }, 30000);
  console.log('[Scheduler] Started (checks every 30s while the app is open)');
}

// The actual manual run (full or incremental), shared by the
// backup-run-full / backup-run-incremental handlers and by the FIFO
// queue: the handler decides run-now vs queue, this runs the engine,
// records the run and pumps the queue when it finishes (so a stop
// lets the next queued backup start). Returns the job record, the
// same shape the handlers always returned for an immediate run.
async function runManualBackup(event, jobConfig, jobName, type) {
  const isIncremental = type === 'incremental';
  const engine = new BackupEngine(jobConfig, null, { metaDir: getBackupMetaDir() });
  // VSS (2026-11-29): a manual run may ask once for administrator
  // rights (one UAC prompt) when a locked file is actually found;
  // with no locked files VSS costs nothing — no snapshot, no prompt.
  engine.vssProvider = createVssProvider({ interactive: true });

  // Real progress for the window that started the run: the renderer
  // used to fake the bar (raced to 92% and froze). The engine now
  // reports real bytes; forward them as they arrive. The payload
  // carries the job id/name so the Jobs details progress bar can
  // match the event to the running job (dictation #2).
  engine.onProgress = (p) => {
    recordRunProgress(jobId, p);
    try { if (event.sender && !event.sender.isDestroyed()) event.sender.send('backup-progress', Object.assign({}, p, { jobId: jobConfig.id || null, jobName })); } catch (e) {}
  };

  const jobId = `${jobName}-${Date.now()}`;
  activeJobs.set(jobId, { name: jobName, jobId: jobConfig.id || null, status: 'running' });
  activeEngines.set(jobId, engine);
  // The UI shows the job as RUNNING (with its Stop button) while the
  // run goes — it used to learn about the run only when it ended.
  notifyJobsUpdated();

  notifyEmail('started', { name: jobName, type: type, source: jobPathValue(jobConfig.source), destination: jobPathValue(jobConfig.destination) });

  engine.logger = true; // Enable logging

  // The engine run starts here: capture startedAt before the run so
  // the record carries start time (timestamp is the end time).
  const startedAt = new Date().toISOString();
  // The engine returns failed results instead of throwing, but a
  // setup failure (bad destination, engine bug) must still be
  // recorded as a failed run — not an unhandled IPC rejection with
  // no history entry and no email.
  let result;
  try {
    result = isIncremental ? await engine.run_incremental_backup() : await engine.run_full_backup();
  } catch (e) {
    result = { success: false, files_backed_up: 0, total_bytes: 0, duration_seconds: 0, error_messages: [e.message], backup_path: '' };
    appendAppLog('error', `Manual ${isIncremental ? 'incremental ' : ''}backup "${jobName}" FAILED: ${e.message}`);
  }

  const jobRecord = {
    id: jobId,
    jobId: jobConfig.id || null,
    name: jobName,
    type: type,
    success: result.success,
    status: runStatusOf(result),
    source: jobPathValue(jobConfig.source),
    destination: jobPathValue(jobConfig.destination),
    timestamp: new Date().toISOString(),
    startedAt: startedAt,
    origin: 'manual',
    files: result.files_backed_up,
    size: result.total_bytes,
    duration: result.duration_seconds,
    result: result,
    error: runErrorLine(result)
  };

  // A manual run can straddle a tray-lock: if the gate closed
  // mid-run, saveJobHistory() would rewrite history.json from the
  // emptied jobHistory and wipe every other run record. Branch on
  // the gate state at completion, like the scheduled path.
  saveRunRecord({ name: jobName, id: jobConfig.id || null }, jobRecord);
  notifyJobsUpdated();
  activeJobs.delete(jobId);
  activeEngines.delete(jobId);
  // The run is over: let the next queued backup start.
  pumpBackupQueue().catch(function (e) { console.error('[Scheduler] queue pump failed:', e && e.message ? e.message : e); });

  // The run used a password the user typed: if the vault is unlocked,
  // save it there (encrypted) so scheduled runs of this job work too.
  // A failed store used to be swallowed silently — the job looked
  // encrypted while no password was stored, so scheduled runs were
  // then skipped with no explanation.
  if (jobRecord.success && jobConfig.encryptionEnabled && vaultKey && jobConfig.id && jobConfig.encryptionPassword) {
    try { vault.storeJobPassword(app.getPath('userData'), vaultKey, jobConfig.id, jobConfig.encryptionPassword); } catch (e) { appendAppLog('error', `Could not store the password for job "${jobName}" in the vault: ${e.message}. Scheduled encrypted backups of this job will be skipped until the password is stored.`); }
  }
  // After a successful manual run, store a typed ZIP password in
  // the vault (same rule as the backup password above) so scheduled
  // runs of this job work too.
  if (jobRecord.success && jobConfig.zipPasswordEnabled && vaultKey && jobConfig.id && jobConfig.zipPassword) {
    try { vault.storeSecret(app.getPath('userData'), vaultKey, 'job-zip-password:' + jobConfig.id, jobConfig.zipPassword); } catch (e) { appendAppLog('error', `Could not store the ZIP password for job "${jobName}" in the vault: ${e.message}. Scheduled backups of this job will be skipped until the ZIP password is stored.`); }
  }
  // A stopped run sends no finished/failed email — the user asked
  // for the stop, it is not a failure.
  if (!result.cancelled) notifyEmail(jobRecord.success ? 'finished' : 'failed', jobRecord);
  console.log(isIncremental ? `[Main] Incremental backup completed: ${jobName}` : `[Main] Backup completed: ${jobName}, saved to history`);
  return jobRecord;
}

// IPC Handlers

// Backup operations
ipcMain.handle('backup-run-full', async (event, jobConfig) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const jobName = jobConfig.name || `backup-${Date.now()}`;
  // Removable drive missing? Fail with a clear error (and an email)
  // instead of letting the engine fail on a path that does not exist.
  {
    const src = await driveResolver.resolvePathAsync(jobPathValue(jobConfig.source), jobConfig.sourceDriveMatch || jobConfig.sourceVolumeLabel || null);
    const dst = await driveResolver.resolvePathAsync(jobPathValue(jobConfig.destination), jobConfig.destinationDriveMatch || jobConfig.destinationVolumeLabel || null);
    // A missing DESTINATION blocks the run only when its drive is
    // provably absent: a destination folder that does not exist yet
    // is created by the engine, so reporting "drive not found" for
    // it was wrong (same rule as job-run-backup / the scheduler).
    const missing = !src.found ? { which: 'source', res: src } : ((!dst.found && dst.drivePresent === false) ? { which: 'destination', res: dst } : null);
    if (missing) {
      const errText = `${missing.which === 'source' ? 'Source' : 'Destination'} drive not found: ${missing.res.path}` +
        (missing.res.label ? ` (volume "${missing.res.label}")` : '') + ' — plug the disk back in and run again.';
      appendAppLog('error', `Manual backup "${jobName}" FAILED: ${errText}`);
      notifyEmail('failed', { name: jobName, type: 'full', files: 0, size: 0, duration: 0, error: errText });
      return { success: false, error: 'SOURCE_DRIVE_NOT_FOUND', message: errText, name: jobName, status: 'failed', type: 'full' };
    }
    if (src.remapped) jobConfig.source = src.path;
    if (dst.remapped) jobConfig.destination = dst.path;
  }
  // Encrypted job with no password anywhere: refuse up front instead
  // of starting a backup that cannot be written.
  if (jobConfig.encryptionEnabled) {
    const pw = resolveBackupPassword(jobConfig);
    if (!pw) return { success: false, error: 'ENCRYPTION_PASSWORD_REQUIRED', name: jobName, status: 'failed', type: 'full' };
    jobConfig.encryptionPassword = pw;
  }
  // A ZIP-password job with no ZIP password anywhere: refuse up
  // front, like the encryption password above. The renderer asks
  // for it (askJobPassword) and retries.
  if (jobConfig.zipPasswordEnabled) {
    const zpw = resolveZipPassword(jobConfig);
    if (!zpw) return { success: false, error: 'ZIP_PASSWORD_REQUIRED', name: jobName, status: 'failed', type: 'full' };
    jobConfig.zipPassword = zpw;
  }
  // Never run the same job twice at once (manual + scheduled, or a
  // double-click): two engines would write the same backup folder
  // and the same state file. Queued counts too — a job waiting in
  // the queue is already going to run.
  if (isJobActiveOrQueued(jobName, jobConfig.id)) {
    return { success: false, error: 'ALREADY_RUNNING', message: `A backup of "${jobName}" is already running.`, name: jobName, status: 'failed', type: 'full' };
  }
  // One backup at a time: run now, or join the FIFO queue behind
  // the running backup and return immediately — the caller gets
  // { queued: true } and the run starts when its turn comes.
  if (isBackupRunning() || backupQueue.length) {
    enqueueBackup({ kind: 'manual-full', jobConfig: jobConfig, event: event, jobName: jobName });
    return { success: true, queued: true, name: jobName };
  }
  return runManualBackup(event, jobConfig, jobName, 'full');
});

ipcMain.handle('backup-run-incremental', async (event, jobConfig) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const jobName = jobConfig.name || `incremental-${Date.now()}`;
  {
    const src = await driveResolver.resolvePathAsync(jobPathValue(jobConfig.source), jobConfig.sourceDriveMatch || jobConfig.sourceVolumeLabel || null);
    const dst = await driveResolver.resolvePathAsync(jobPathValue(jobConfig.destination), jobConfig.destinationDriveMatch || jobConfig.destinationVolumeLabel || null);
    // A missing DESTINATION blocks the run only when its drive is
    // provably absent: a destination folder that does not exist yet
    // is created by the engine, so reporting "drive not found" for
    // it was wrong (same rule as job-run-backup / the scheduler).
    const missing = !src.found ? { which: 'source', res: src } : ((!dst.found && dst.drivePresent === false) ? { which: 'destination', res: dst } : null);
    if (missing) {
      const errText = `${missing.which === 'source' ? 'Source' : 'Destination'} drive not found: ${missing.res.path}` +
        (missing.res.label ? ` (volume "${missing.res.label}")` : '') + ' — plug the disk back in and run again.';
      appendAppLog('error', `Manual incremental backup "${jobName}" FAILED: ${errText}`);
      notifyEmail('failed', { name: jobName, type: 'incremental', files: 0, size: 0, duration: 0, error: errText });
      return { success: false, error: 'SOURCE_DRIVE_NOT_FOUND', message: errText, name: jobName, status: 'failed', type: 'incremental' };
    }
    if (src.remapped) jobConfig.source = src.path;
    if (dst.remapped) jobConfig.destination = dst.path;
  }
  if (jobConfig.encryptionEnabled) {
    const pw = resolveBackupPassword(jobConfig);
    if (!pw) return { success: false, error: 'ENCRYPTION_PASSWORD_REQUIRED', name: jobName, status: 'failed', type: 'incremental' };
    jobConfig.encryptionPassword = pw;
  }
  // A ZIP-password job with no ZIP password anywhere: refuse up
  // front, like the encryption password above.
  if (jobConfig.zipPasswordEnabled) {
    const zpw = resolveZipPassword(jobConfig);
    if (!zpw) return { success: false, error: 'ZIP_PASSWORD_REQUIRED', name: jobName, status: 'failed', type: 'incremental' };
    jobConfig.zipPassword = zpw;
  }
  // Never run the same job twice at once (see the full backup).
  // Queued counts too — a job waiting in the queue is already
  // going to run.
  if (isJobActiveOrQueued(jobName, jobConfig.id)) {
    return { success: false, error: 'ALREADY_RUNNING', message: `A backup of "${jobName}" is already running.`, name: jobName, status: 'failed', type: 'incremental' };
  }
  // One backup at a time: run now, or join the FIFO queue behind
  // the running backup and return immediately — the caller gets
  // { queued: true } and the run starts when its turn comes.
  if (isBackupRunning() || backupQueue.length) {
    enqueueBackup({ kind: 'manual-incremental', jobConfig: jobConfig, event: event, jobName: jobName });
    return { success: true, queued: true, name: jobName };
  }
  return runManualBackup(event, jobConfig, jobName, 'incremental');
});

// Restore operations
// options is optional: { overwrite: true } replaces existing files;
// default (no option) leaves them alone and reports files_skipped.
ipcMain.handle('restore-all', async (event, zipPath, restoreDir, password, options) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const restoreEngine = new RestoreEngine({ metaDir: getBackupMetaDir() });
    // Live progress: the engine reports every file it settles
    // (restored, skipped or failed) through onProgress, forwarded
    // to the calling window as 'restore-progress' — the wizard bar
    // shows files done / files total, never a timer.
    const sender = event.sender;
    const result = await restoreEngine.restore_all(zipPath, restoreDir, password || null, Object.assign({}, options || {}, {
      jobKeyRaw: (options && options.jobKeyRaw) || findJobKeyRawForBackup(zipPath),
      onProgress: (p) => { try { if (sender && !sender.isDestroyed()) sender.send('restore-progress', p); } catch (e) {} },
    }));
    // restore_all reports failures in its result object instead of
    // throwing (wrong password, hash mismatch) — honour it, or a
    // failed restore would be reported as success. Its counters are
    // files_restored/total_bytes, not files/size.
    if (result && result.success === false) {
      return { success: false, error: (result.errors && result.errors[0]) || 'Restore failed.', files_skipped: (result && result.files_skipped) || 0 };
    }
    // obs8b fix #1: remember where this restore went, so the
    // startup .tvtmp sweep can cover this folder on the next launch.
    recordRestoreDir(restoreDir);
    return { success: true, files: (result && result.files_restored) || 0, size: (result && result.total_bytes) || 0, files_skipped: (result && result.files_skipped) || 0 };
  } catch (err) {
    return { success: false, error: err && err.message ? err.message : String(err) };
  }
});

ipcMain.handle('restore-single', async (event, zipPath, entryName, destPath, password, options) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const restoreEngine = new RestoreEngine({ metaDir: getBackupMetaDir() });
    const result = await restoreEngine.restoreFile(zipPath, entryName, destPath, password || null, Object.assign({}, options || {}, {
      jobKeyRaw: (options && options.jobKeyRaw) || findJobKeyRawForBackup(zipPath)
    }));
    // obs8b fix #1: remember the destination folder (its parent dir)
    // so the startup .tvtmp sweep can cover it on the next launch.
    try { if (typeof destPath === 'string' && destPath) recordRestoreDir(path.dirname(destPath)); } catch (e) {}
    return { success: true, files: result && result.files ? result.files : 0, skipped: result && result.skipped ? result.skipped : 0 };
  } catch (err) {
    return { success: false, error: err && err.message ? err.message : String(err) };
  }
});

// File operations
// Use the window that actually called the dialog as its parent.
// (The wizard windows used to be callers too; they are in-place views
// in the main window now, so the caller is always the main window.)
function dialogParentWindow(event) {
  try {
    const callerWindow = event && event.sender && BrowserWindow.fromWebContents(event.sender);
    return callerWindow || mainWindow;
  } catch (e) {
    return mainWindow;
  }
}

ipcMain.handle('dialog-showOpenDialog', async (event, options) => {
  // Entry gate (Problem 5): no file picking before the master password.
  if (!isGateOpen()) return { canceled: true, filePaths: [], error: 'GATE_LOCKED' };
  try {
    const result = await dialog.showOpenDialog(dialogParentWindow(event), options);
    return result;
  } catch (e) {
    console.error('[Main] showOpenDialog failed:', e.message);
    return { canceled: true, filePaths: [], error: e.message };
  }
});

ipcMain.handle('dialog-showSaveDialog', async (event, options) => {
  // Entry gate (Problem 5): no file picking before the master password.
  if (!isGateOpen()) return { canceled: true, filePath: '', error: 'GATE_LOCKED' };
  try {
    const result = await dialog.showSaveDialog(dialogParentWindow(event), options);
    return result;
  } catch (e) {
    console.error('[Main] showSaveDialog failed:', e.message);
    return { canceled: true, filePath: '', error: e.message };
  }
});

// #5 machine-secrets deny-list: once the gate is open the renderer
// can fs-read/write/delete ANY user-accessible path — including the
// plaintext TLS key in cloud.json and the WireGuard private keys in
// wireguard.json. A full allowlist is not practical, so these files
// are refused outright in every fs-* handler below. Legit-flow check
// (2026-12-01): NO renderer flow reads those files via fs-* — the
// configs are read via dedicated IPC (cloud/wireguard/vault), and the
// renderer only ever calls getDriveUsage/openPath on backup
// destination paths. The check resolves symlinks (realpath, falling
// back to realpath of the nearest existing ancestor) so a symlink to
// a secret file is refused too. Comparison is case-insensitive: on
// Windows cloud.JSON is the same file as cloud.json.
const MACHINE_SECRET_FILENAMES = ['cloud.json', 'wireguard.json', 'vault.json'];
function isMachineSecretPath(p) {
  try {
    if (typeof p !== 'string' || !p) return false;
    const dir = path.join(app.getPath('userData'), '.techvision').toLowerCase();
    let resolved;
    try {
      resolved = fs.realpathSync(p);
    } catch (e) {
      // Path does not exist (yet): realpath the nearest existing
      // ancestor and re-append the missing segments, so a
      // not-yet-created symlink target is still caught by its parent.
      let cur = path.resolve(p);
      const missing = [];
      let done = false;
      while (!done) {
        try {
          const rp = fs.realpathSync(cur);
          resolved = missing.reduceRight((acc, seg) => path.join(acc, seg), rp);
          done = true;
        } catch (e2) {
          const parent = path.dirname(cur);
          if (parent === cur) { resolved = path.resolve(p); done = true; }
          else { missing.push(path.basename(cur)); cur = parent; }
        }
      }
    }
    resolved = path.resolve(resolved).toLowerCase();
    for (const name of MACHINE_SECRET_FILENAMES) {
      const secret = path.join(dir, name);
      if (resolved === secret || resolved === secret + '.bak') return true;
    }
    return false;
  } catch (e) { return false; }
}
const MACHINE_SECRET_DENIED = 'Access denied: protected system file';

ipcMain.handle('fs-readdir', async (event, dirPath) => {
  // Entry gate (Problem 5): list handlers return blank [] while locked.
  if (!isGateOpen()) return [];
  if (isMachineSecretPath(dirPath)) return { error: MACHINE_SECRET_DENIED };
  try {
    const items = fs.readdirSync(dirPath, { withFileTypes: true });
    return items.map(item => ({
      name: item.name,
      isDirectory: item.isDirectory(),
      isFile: item.isFile()
    }));
  } catch (e) {
    return { error: e.message };
  }
});

ipcMain.handle('fs-stat', async (event, filePath) => {
  // Entry gate (Problem 5): matches this handler's { error } failure shape.
  if (!isGateOpen()) return { error: 'GATE_LOCKED' };
  if (isMachineSecretPath(filePath)) return { error: MACHINE_SECRET_DENIED };
  try {
    const stats = fs.statSync(filePath);
    return {
      size: stats.size,
      mtime: stats.mtime,
      isDirectory: stats.isDirectory(),
      isFile: stats.isFile()
    };
  } catch (e) {
    return { error: e.message };
  }
});

ipcMain.handle('fs-mkdir', async (event, dirPath, recursive = true) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  if (isMachineSecretPath(dirPath)) return { success: false, error: MACHINE_SECRET_DENIED };
  try {
    fs.mkdirSync(dirPath, { recursive });
    return { success: true };
  } catch (e) {
    return { success: false, error: e.message };
  }
});

ipcMain.handle('fs-read-file', async (event, filePath) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  if (isMachineSecretPath(filePath)) return { success: false, error: MACHINE_SECRET_DENIED };
  try {
    const content = fs.readFileSync(filePath, 'utf-8');
    return { success: true, content };
  } catch (e) {
    return { success: false, error: e.message };
  }
});

ipcMain.handle('fs-write-file', async (event, filePath, content) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  if (isMachineSecretPath(filePath)) return { success: false, error: MACHINE_SECRET_DENIED };
  try {
    const dir = path.dirname(filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    fs.writeFileSync(filePath, content);
    return { success: true };
  } catch (e) {
    return { success: false, error: e.message };
  }
});

ipcMain.handle('fs-delete', async (event, filePath) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  if (isMachineSecretPath(filePath)) return { success: false, error: MACHINE_SECRET_DENIED };
  try {
    if (fs.existsSync(filePath)) {
      fs.unlinkSync(filePath);
      return { success: true };
    }
    return { success: false, error: 'File not found' };
  } catch (e) {
    return { success: false, error: e.message };
  }
});

ipcMain.handle('fs-exists', async (event, filePath) => {
  // Entry gate (Problem 5): fail closed — a locked vault reports
  // "does not exist" rather than leaking whether a path is real.
  if (!isGateOpen()) return { exists: false };
  // #5: fail closed — never confirm whether a protected file exists.
  if (isMachineSecretPath(filePath)) return { exists: false };
  return { exists: fs.existsSync(filePath) };
});

// Drive usage + open a path in Explorer (Dashboard storage card)
ipcMain.handle('fs-drive-usage', async (event, targetPath) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    if (typeof targetPath !== 'string' || !targetPath) return { success: false, error: 'No path' };
    if (isMachineSecretPath(targetPath)) return { success: false, error: MACHINE_SECRET_DENIED };
    // Async on purpose (round 3): the sync statfs ran on the main
    // process, so a dead network share / removed USB / sleeping drive
    // blocked everything and the window went "Not Responding". The
    // async call still waits for a slow drive, but the UI stays alive
    // — and it gives up after 8s instead of hanging the hover forever.
    var st = await Promise.race([
      fs.promises.statfs(targetPath),
      new Promise(function (_, reject) { setTimeout(function () { reject(new Error('Drive read timed out')); }, 8000); })
    ]);
    var total = st.blocks * st.bsize;
    var free = st.bfree * st.bsize;
    if (!Number.isFinite(total) || total <= 0) return { success: false, error: 'Unknown drive' };
    return { success: true, total: total, free: free };
  } catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not read drive' }; }
});

ipcMain.handle('fs-open-path', async (event, targetPath) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    if (typeof targetPath !== 'string' || !targetPath) return { success: false, error: 'No path' };
    if (isMachineSecretPath(targetPath)) return { success: false, error: MACHINE_SECRET_DENIED };
    var err = await require('electron').shell.openPath(targetPath);
    if (err) return { success: false, error: err };
    return { success: true };
  } catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not open path' }; }
});

// ZIP operations
ipcMain.handle('zip-get-info', async (event, zipPath, password) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  // This is handled by the restore engine's getZipInfo method.
  // `password` is optional: the Restore view passes it after the
  // user types the backup password, so a v3 .tvb (encrypted index)
  // can reveal its entry names. Without it a v3 file reports no
  // names (indexEncrypted: true) — never the names themselves.
  const { RestoreEngine } = require('./restore.js');
  const engine = new RestoreEngine({ metaDir: getBackupMetaDir() });
  try {
    const entries = await engine.getZipInfo(zipPath, password);
    return { success: true, entries, layered: !!(entries && entries.layered), indexEncrypted: !!(entries && entries.indexEncrypted) };
  } catch (e) {
    return { success: false, error: e.message };
  }
});

// Job management
ipcMain.handle('job-get-all', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return [];
  return jobHistory;
});

ipcMain.handle('job-get-active', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return [];
  return Array.from(activeJobs.values());
});

ipcMain.handle('job-clear-history', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  // Delete means delete: clearing history used to empty the run
  // records while leaving every job template (and its schedule) on
  // disk, so the jobs came back on the next start and their missed
  // schedules fired them. A clear now removes EVERYTHING: template
  // files, run history and drive-wait state. A running backup blocks
  // the clear — its completion would re-create history for a job the
  // user just deleted. A template file that cannot be removed fails
  // the clear loudly instead of claiming success.
  if ([...activeJobs.values()].some(a => a.status === 'running')) {
    return { success: false, error: 'A backup is running. Wait for it to finish before clearing history.' };
  }
  const jobsDir = path.join(app.getPath('userData'), '.techvision', 'jobs');
  try {
    if (fs.existsSync(jobsDir)) {
      for (const file of fs.readdirSync(jobsDir)) {
        if (!file.endsWith('.json') || file === 'history.json' || file === 'waiting.json') continue;
        const p = path.join(jobsDir, file);
        try { fs.unlinkSync(p); console.log(`[Main] Deleted job template file: ${p}`); }
        catch (e) { return { success: false, error: `Cannot delete job template ${file}: ${e.message}` }; }
      }
    }
  } catch (e) { return { success: false, error: e.message }; }
  const previous = jobHistory;
  jobHistory = [];
  // saveWaitingState() derives waiting.json from jobHistory, so an
  // empty jobHistory writes an empty waiting file — the drive-wait
  // state for every job is gone too.
  saveWaitingState();
  if (!saveJobHistory()) {
    jobHistory = previous;
    saveWaitingState();
    return { success: false, error: 'Could not save cleared history. Deletion is incomplete; please retry.' };
  }
  notifyJobsUpdated();
  return { success: true };
});

ipcMain.handle('job-get-config', async (event, jobId) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return null;
  if (!jobId || jobId === 'null' || jobId === 'undefined') {
    // Edit opened the wizard with a job object: the wizard asks for the
    // config with no id, so hand it the pending job instead of null.
    const pending = pendingRestoreJob || pendingWizardJob;
    pendingWizardJob = null;
    pendingRestoreJob = null;
    if (pending) return pending;
  }
  const jobsDir = path.join(app.getPath('userData'), '.techvision', 'jobs');
  const jobPath = path.join(jobsDir, `${jobId}.json`);
  // Obs 2 (defence in depth): the id comes from the renderer — resolve
  // + require inside jobsDir before reading, same isPathInsideDir
  // pattern as job-save-config (F1). A traversal id (../cloud,
  // job-../vault, absolute path) must never read a file outside
  // jobsDir; it returns null exactly like a missing job.
  if (!isPathInsideDir(jobsDir, jobPath)) return null;
  try {
    // Obs 2 (defence in depth): the id comes from the renderer, so
    // a traversal id must never read outside jobsDir — resolve and
    // require containment before reading, with the same
    // isPathInsideDir helper the F1 fix introduced (it is a hoisted
    // function declaration, so it is available here). A rejected
    // path falls through to null, exactly like a missing job.
    if (isPathInsideDir(jobsDir, jobPath) && fs.existsSync(jobPath)) {
      const content = fs.readFileSync(jobPath, 'utf-8');
      return JSON.parse(content);
    }
    // Old configs were saved by name (<name>.json), not by id.
    if (typeof jobId === 'string' && jobId.startsWith('job-')) {
      const byName = path.join(jobsDir, `${jobId.slice(4)}.json`);
      // Obs 2: the by-name fallback is job-controlled too
      // (job-../../cloud) — same containment check before reading.
      if (!isPathInsideDir(jobsDir, byName)) return null;
      if (fs.existsSync(byName)) return JSON.parse(fs.readFileSync(byName, 'utf-8'));
    }
    return null;
  } catch (e) {
    return null;
  }
});

// Drive list for the job wizard: the wizard shows how each drive can
// be found again (by name / letter / serial) after Browse picks a path.
ipcMain.handle('get-drives', async () => {
  try { return await driveResolver.listDrives(); } catch (e) { return []; }
});

// F1: containment — is the resolved path inside the resolved dir?
// A traversal name (../../cloud) resolves outside jobsDir; this is
// the last line of defence wherever a job-controlled name becomes a
// file path (job-save-config, saveJobTemplate, persistLastScheduledRun).
function isPathInsideDir(dir, p) {
  const base = path.resolve(dir);
  const target = path.resolve(p);
  return target === base || target.startsWith(base + path.sep);
}

// Save a job template to disk + the in-memory list. Shared by the
// local wizard (job-save-config) and the Backup Client provider
// (backupClientCreateJob / backupClientUpdateJob) — one code path
// for both, so a remote save can never drift from a local one.
// The caller must already have validated the config; password
// values are stripped here again, belt and braces. Every save
// bumps the edit-conflict revision (rev) and stamps updatedAt.
// Returns { success, path, error }.
async function saveJobTemplate(jobConfig) {
  // F1 (HIGH, defence in depth): the server validates the name in
  // validateBackupJobConfig, but a local caller reaches this
  // function directly — reject a traversal name here too, before
  // it becomes a file path. No legitimate job name contains a
  // slash, a backslash, a control character, or is exactly . / ...
  if (!jobConfig || typeof jobConfig.name !== 'string') return { success: false, error: 'Job name is required.' };
  const _name = jobConfig.name.trim();
  if (!_name) return { success: false, error: 'Job name is required.' };
  if (/[/\\\x00-\x1f\x7f]/.test(_name) || _name === '.' || _name === '..') {
    return { success: false, error: 'Job name must not contain / or \\ or control characters.' };
  }
  // A job password must never reach disk in a job file: strip every
  // password field before writing, whatever the caller sent.
  if (jobConfig) {
    delete jobConfig.encryptionPassword;
    if (jobConfig.encryption && typeof jobConfig.encryption === 'object') delete jobConfig.encryption.password;
    delete jobConfig.zipPassword;
    delete jobConfig.password;
    // templateFile is derived state (which file the job was loaded
    // from), not config — it is re-set from the written filename
    // below and must not be persisted into the file itself.
    delete jobConfig.templateFile;
  }
  // Removable drives: remember HOW to find the source/destination
  // drive again — by name, by letter, or by serial number. The wizard
  // sends the mode the user picked; the label and serial are read
  // here from the live drive list, so the user never types a serial.
  // Only set when the drive is actually present right now; a stored
  // value survives an edit made while the drive is unplugged.
  try {
    const drives = await driveResolver.listDrives();
    if (jobConfig) {
      captureDriveMatch(jobConfig, 'source', drives);
      captureDriveMatch(jobConfig, 'destination', drives);
    }
  } catch (e) { /* match info stays as it was; literal paths still work */ }
  const jobsDir = path.join(app.getPath('userData'), '.techvision', 'jobs');
  if (!fs.existsSync(jobsDir)) {
    fs.mkdirSync(jobsDir, { recursive: true });
  }
  const fileId = jobConfig.id || ('job-' + jobConfig.name);
  jobConfig.id = fileId;
  const jobPath = path.join(jobsDir, `${fileId}.json`);
  // F1: the file id is job-controlled too (a forged id could carry
  // traversal) — the template must resolve inside jobsDir, or the
  // save is refused before anything is written.
  if (!isPathInsideDir(jobsDir, jobPath)) return { success: false, error: 'Job name must not contain / or \\ or control characters.' };
  // Review 1b #1: a re-save (edit) must not wipe lastScheduledRun —
  // the wizard config does not carry it, so without this an edit
  // would reset the template and the job would refire after a
  // restart. Carry over the in-memory value when the config has none.
  if (!jobConfig.lastScheduledRun) {
    const prev = jobHistory.find(j => j.id === fileId);
    if (prev && prev.lastScheduledRun) jobConfig.lastScheduledRun = prev.lastScheduledRun;
  }
  // Same idea for include/exclude patterns: a re-save (edit) must
  // not wipe them — an update that omits the pattern keys (or the
  // local wizard, which never sends excludePatterns at all) carries
  // no patterns, so without this an edit would silently clear them.
  // Carry over the in-memory values when the config has none. An
  // explicit [] is a real clear and is never overwritten here (the
  // key is present, so this does not run).
  if (jobConfig.includePatterns === undefined) {
    const prevP = jobHistory.find(j => j.id === fileId);
    if (prevP && Array.isArray(prevP.includePatterns)) jobConfig.includePatterns = prevP.includePatterns.slice();
  }
  if (jobConfig.excludePatterns === undefined) {
    const prevP = jobHistory.find(j => j.id === fileId);
    if (prevP && Array.isArray(prevP.excludePatterns)) jobConfig.excludePatterns = prevP.excludePatterns.slice();
  }
  // Backup Client (Phase 2): every save bumps the edit-conflict
  // revision. The previous in-memory value wins over a rev the
  // caller carried — a caller must never set the next rev itself.
  const prevForRev = jobHistory.find(j => j.id === fileId);
  jobConfig.rev = (prevForRev && typeof prevForRev.rev === 'number' ? prevForRev.rev : (typeof jobConfig.rev === 'number' ? jobConfig.rev : 0)) + 1;
  jobConfig.updatedAt = new Date().toISOString();
  try {
    // Atomic write: a torn job file used to load as a corrupt template
    // (or fail to load at all) after a crash mid-save.
    const tmpPath = jobPath + '.tmp-' + process.pid;
    fs.writeFileSync(tmpPath, JSON.stringify(jobConfig, null, 2));
    fs.renameSync(tmpPath, jobPath);
    // Migration: old configs were saved by name (<name>.json). If one
    // exists for this job, remove it so it is not loaded as a second job.
    // Same-name guard: <name>.json may be ANOTHER live job's legacy
    // template (same name, different id) — only remove it when its
    // stored id is this job's, or it carries no id and no other live
    // job shares the name. An unreadable file is left alone.
    const oldNamePath = path.join(jobsDir, `${jobConfig.name}.json`);
    // F1: resolve + require inside jobsDir before the unlink — the
    // legacy-migration delete must never reach outside it. (The
    // name check above already forbids traversal, so this is
    // defence in depth; a plain legacy name still resolves inside
    // jobsDir and unlinks exactly as before.)
    if (oldNamePath !== jobPath && isPathInsideDir(jobsDir, oldNamePath) && fs.existsSync(oldNamePath)) {
      let ownLegacy = true;
      try {
        const old = JSON.parse(fs.readFileSync(oldNamePath, 'utf-8'));
        // F1: only a genuine legacy job template may be unlinked
        // here — history.json / waiting.json are ARRAYS of run /
        // wait records, not templates, so a job plain-named
        // 'history' or 'waiting' must never delete them (that leg
        // needs no traversal at all). A non-object or array file
        // is left alone, exactly like an unreadable one.
        if (!old || typeof old !== 'object' || Array.isArray(old)) ownLegacy = false;
        else {
          const oldId = old.id;
          if (oldId && oldId !== fileId) ownLegacy = false;
          else if (!oldId && jobHistory.some(j => j.loaded && j.name === jobConfig.name && j.id !== fileId)) ownLegacy = false;
        }
      } catch (e) { ownLegacy = false; console.error(`[Main] Skipping unreadable legacy job file during save: ${oldNamePath} (${e.message})`); }
      if (ownLegacy) { try { fs.unlinkSync(oldNamePath); } catch (e) {} }
    }
    console.log(`[Main] Job saved to: ${jobPath}`);
    // The template only entered the list on the next startup before:
    // add it to the in-memory history now so Create Job shows it at once.
    const tpl = normalizeJobObject(Object.assign({}, jobConfig, {
      id: jobConfig.id || ('job-' + jobConfig.name),
      type: 'TEMPLATE', status: 'PENDING', loaded: true,
      templateFile: `${fileId}.json`
    }));
    if (tpl) {
      let existing = jobHistory.findIndex(j => j.id === tpl.id);
      // Same-name jobs are separate tasks: a save carrying a real id
      // must never fall through to the name match, or saving job B
      // (name X, id B) would replace job A (name X, id A) in the
      // list. The name fallback is only for a legacy template that
      // genuinely has no id: its id IS the fallback form 'job-<name>'
      // (fileId above), so a save carrying that id may still adopt
      // the loaded template — e.g. one whose in-memory id came from
      // a run record instead — and keep its run history.
      if (existing < 0 && tpl.id === ('job-' + tpl.name)) existing = jobHistory.findIndex(j => j.loaded && j.name === tpl.name);
      if (existing >= 0) {
        // Keep the job's run history: a re-save must not wipe its runs.
        tpl.runs = jobHistory[existing].runs || [];
        tpl.runCount = tpl.runs.length;
        if (tpl.runs.length) {
          const last = tpl.runs[tpl.runs.length - 1];
          // The job already ran: it is a FULL/INCREMENTAL job with a
          // COMPLETED status, not a TEMPLATE. Leaving type TEMPLATE
          // here showed the contradictory "TEMPLATE / COMPLETED".
          tpl.type = last.type === 'incremental' ? 'incremental' : 'full';
          tpl.status = last.status; tpl.files = last.files; tpl.size = last.size;
          tpl.duration = last.duration; tpl.timestamp = last.timestamp; tpl.result = last.result;
        }
        jobHistory[existing] = tpl;
      } else jobHistory.push(tpl);
    }
    notifyJobsUpdated();
    return { success: true, path: jobPath };
  } catch (e) {
    console.error(`[Main] Failed to save job config:`, e.message);
    return { success: false, error: e.message };
  }
}

ipcMain.handle('job-save-config', async (event, jobConfig) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  return saveJobTemplate(jobConfig);
});

ipcMain.handle('job-list-stored', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return [];
  const jobsDir = path.join(app.getPath('userData'), '.techvision', 'jobs');
  try {
    if (!fs.existsSync(jobsDir)) return [];
    const files = fs.readdirSync(jobsDir);
    return files.filter(f => f.endsWith('.json') && f !== 'history.json' && f !== 'waiting.json').map(f => {
      const content = fs.readFileSync(path.join(jobsDir, f), 'utf-8');
      return JSON.parse(content);
    });
  } catch (e) {
    return [];
  }
});

// Pending job for the in-place wizard / restore views. The renderer
// hands the job here before opening the view; the wizard scripts read
// it back with job-get-config (no id) when the view resets. No window
// is created — the wizard and restore live in the main window now.
ipcMain.handle('wizard-set-pending', async (event, job) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  if (job && typeof job === 'object') pendingWizardJob = job;
  return { success: true };
});

ipcMain.handle('restore-set-pending', async (event, job) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  if (job && typeof job === 'object') pendingRestoreJob = job;
  return { success: true };
});

// Full app log for the Logs view: the central app.log, newest last.
ipcMain.handle('logs-get', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED', lines: [] };
  try {
    return { success: true, lines: readAppLogLines(500) };
  } catch (e) {
    return { success: false, error: e.message, lines: [] };
  }
});

// Refresh jobs
ipcMain.handle('jobs-refresh', async (event, jobs) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: true }; // ignore: never apply renderer state while locked
  if (!Array.isArray(jobs)) {
    // If jobs parameter is not an array, keep existing jobHistory
    console.log('[Main] jobs-refresh called without valid jobs array, keeping existing history');
    return { success: true };
  }
  jobHistory.length = 0;
  jobHistory.push(...jobs);
  console.log(`[Main] Refreshed ${jobs.length} jobs`);
  return { success: true };
});

// Settings
ipcMain.handle('settings-get', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { theme: 'dark', language: 'en', defaultBackupLocation: app.getPath('documents') }; // defaults only — no saved values
  const settingsPath = path.join(app.getPath('userData'), '.techvision', 'settings.json');
  try {
    if (fs.existsSync(settingsPath)) {
      // Secrets never leave main: the renderer gets *InVault flags
      // instead of the passwords/tokens themselves.
      const stripped = stripSecretsFromSettings(JSON.parse(fs.readFileSync(settingsPath, 'utf-8')));
      // obs8b #7/#8: the VPN view needs the last unlock's migration
      // failures (a torn settings.json, a token that could not move)
      // — carried here, never persisted (settings-save deletes it).
      stripped.migrationFailures = vaultMigrationFailures.map((f) => ({ section: f.section, reason: f.reason }));
      return stripped;
    }
  } catch (e) {}
  // obs8b #8: even when settings.json is torn (unparseable) the
  // renderer must still learn about the recorded 'settings' failure
  // — the defaults below carry it, so the VPN view can say the file
  // could not be read instead of "No credentials saved yet".
  return {
    theme: 'dark',
    language: 'en',
    defaultBackupLocation: app.getPath('documents'),
    migrationFailures: vaultMigrationFailures.map((f) => ({ section: f.section, reason: f.reason }))
  };
});

// Vault-gate theme (2026-12-01): the unlock modal shows BEFORE the
// gate opens, and settings-get above deliberately returns dark
// defaults while locked — so a saved light theme never reached the
// modal and it always rendered dark. This channel returns ONLY the
// saved theme ('light'/'dark') from settings.json, so the modal can
// be themed before the gate opens. Theme is a display preference,
// not a secret: settings.json is plaintext on disk, and no password,
// token or other saved value is read or returned here. The gate
// itself is untouched: no saved state, no vault access, no unlock.
ipcMain.handle('theme-get', async () => {
  const s = readSettingsFile();
  const t = s.theme || s.appearance;
  return { theme: t === 'light' ? 'light' : 'dark' };
});

ipcMain.handle('settings-save', async (event, settings) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const settingsDir = path.join(app.getPath('userData'), '.techvision');
  if (!fs.existsSync(settingsDir)) {
    fs.mkdirSync(settingsDir, { recursive: true });
  }
  const settingsPath = path.join(settingsDir, 'settings.json');
  // Round 3: a typed password/token must never land in settings.json
  // in plain text. When the vault is unlocked it goes straight into
  // the vault; when there is NO master password yet the rest of the
  // settings still save, the secret is dropped, and the renderer is
  // told (needsMasterKey) so it can offer "Create a master key" and
  // retry. A blank field means "keep whatever is already saved" —
  // the renderer never sends a stored secret back, so blank cannot
  // mean "delete" here.
  const notSaved = [];
  let needsMasterKey = false;
  let needsUnlock = false;
  const next = (settings && typeof settings === 'object') ? JSON.parse(JSON.stringify(settings)) : {};
  if (!next.email || typeof next.email !== 'object') next.email = {};
  if (!next.vpn || typeof next.vpn !== 'object') next.vpn = {};
  // migrationFailures rides along on the settings object the
  // renderer got from settings-get (obs8b #7/#8) — it is main-side
  // state, never a setting to persist.
  delete next.migrationFailures;
  // obs8b fix #6 (b): re-run migration before the save, so a secret
  // whose move failed at unlock is re-attempted now instead of being
  // silently dropped by this save. afterVaultUnlocked refreshes
  // vaultMigrationFailures and moves anything that can move now.
  if (vaultKey) { try { afterVaultUnlocked(); } catch (e) {} }
  // obs8b fix #6 (a): the save MUST merge with the on-disk
  // settings.json for secret fields. The renderer sends a STRIPPED
  // copy — it never carries a stored secret back — so writing `next`
  // as-is deletes any plaintext secret still on disk (e.g. after a
  // failed migration) and the old code then wrote *InVault flags
  // copied blindly from disk, claiming a vault copy that did not
  // exist. From here on: a plaintext secret the save never received
  // is preserved on disk unless the vault really holds it, and an
  // *InVault flag is written true only when the vault was just
  // verified to hold that secret (or it was just stored there).
  const prevSettings = readSettingsFile();
  // The recorded restore dirs (obs8b #1) also ride on the settings
  // object: a renderer copy that predates them must not drop them.
  if (!Array.isArray(next.restoreDirs) && Array.isArray(prevSettings.restoreDirs)) next.restoreDirs = prevSettings.restoreDirs;
  const vaultExists = vault.vaultExists(app.getPath('userData'));
  function takeSecret(obj, field, secretName, label) {
    const value = obj[field];
    delete obj[field];
    // Never trust an incoming flag: recompute it from the vault
    // below. A flag the renderer echoed (from a plaintext-counts-as-
    // saved strip, or from a stale disk copy) must not survive a
    // save when the vault does not hold the secret.
    delete obj[field + 'InVault'];
    if (typeof value === 'string' && value) {
      if (vaultKey) {
        try {
          vault.storeSecret(app.getPath('userData'), vaultKey, secretName, value);
          obj[field + 'InVault'] = true;
        } catch (e) { notSaved.push(label); needsUnlock = true; }
      } else {
        notSaved.push(label);
        if (!vaultExists) needsMasterKey = true; else needsUnlock = true;
      }
    } else if (vaultKey) {
      // Blank field, secret already in the vault: keep the flag so
      // the renderer still shows it as saved.
      try { if (vault.hasSecret(app.getPath('userData'), vaultKey, secretName)) obj[field + 'InVault'] = true; } catch (e) {}
    }
  }
  takeSecret(next.email, 'smtpPass', 'smtp', 'smtp');
  takeSecret(next.vpn, 'apiToken', 'tailscale-api-token', 'apiToken');
  takeSecret(next.vpn, 'oauthClientSecret', 'tailscale-oauth-secret', 'oauthSecret');
  // Preserve a plaintext secret this save never received, unless
  // the vault now holds it (migration above just moved it, or it
  // was already there): the renderer never sends stored secrets
  // back, so a blank field means "keep", never "delete". When the
  // plaintext is preserved the *InVault flag stays off — the flag
  // must never claim a vault copy that does not exist.
  function preservePlaintext(obj, prevObj, field, secretName) {
    if (!obj || !prevObj || typeof prevObj !== 'object') return;
    if (obj[field + 'InVault']) return; // in the vault: plaintext stays deleted
    if (typeof prevObj[field] === 'string' && prevObj[field]) obj[field] = prevObj[field];
  }
  preservePlaintext(next.email, prevSettings.email, 'smtpPass', 'smtp');
  preservePlaintext(next.vpn, prevSettings.vpn, 'apiToken', 'tailscale-api-token');
  preservePlaintext(next.vpn, prevSettings.vpn, 'oauthClientSecret', 'tailscale-oauth-secret');
  fs.writeFileSync(settingsPath, JSON.stringify(next, null, 2));
  // Apply Start-with-Windows right away: saving the setting must
  // register/unregister the app at login without needing a restart.
  applyAutoStart();
  return { success: true, secretsNotSaved: notSaved, needsMasterKey, needsUnlock, migrationFailures: vaultMigrationFailures.map((f) => ({ section: f.section, reason: f.reason })) };
});

// Send a test notification with the saved email settings — the SMTP
// password is resolved from the vault (or the legacy field) here, so
// mailer never sees a settings object without it.
ipcMain.handle('email-test', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const r = await mailer.sendMail(app.getPath('userData'),
    'Test email from TechVision Suite',
    'This is a test notification from TechVision Suite.\n\nIf you got this, email notifications are set up correctly.\nTime: ' + new Date().toLocaleString(), resolveEmailSettings());
  return { success: r.sent, error: r.sent ? undefined : r.reason };
});

// Master-password vault: the key lives in memory only while unlocked.
ipcMain.handle('vault-status', async () => {
  return { exists: vault.vaultExists(app.getPath('userData')), locked: vaultKey === null };
});
ipcMain.handle('vault-setup', async (event, masterPassword) => {
  try {
    vaultKey = vault.setupVault(app.getPath('userData'), masterPassword);
    setSchedulerVaultKey(vaultKey);
    resetVaultUnlockFails(); // new vault: no stale lockout from the old one
    afterVaultUnlocked();
    await openGate(); // first run: the gate opens on empty state
    return { success: true };
  } catch (e) { return { success: false, error: e.message }; }
});

/* Replace the vault with a fresh one (the startup "I forgot my
   master password" path). Everything the old vault encrypted is
   LOST — the renderer warns and confirms before calling this. The
   "saved in the vault" flags in settings.json / cloud.json are
   cleared with it, so the app stops claiming passwords are saved
   when they no longer are. Legacy PLAINTEXT passwords are NOT
   touched: they are not in the vault, and migration moves them into
   the new vault on unlock.
   Entry gate (Problem 5): a create-new ALSO wipes the saved state
   itself — jobs, history, settings, Cloud, WireGuard, Map — so the
   program after a reset is blank, not showing the old jobs. The old
   state is copied to `.techvision-backup-<timestamp>` FIRST and the
   backup path is returned, so nothing is silently destroyed: quit
   the app, rename the backup dir back to `.techvision`, relaunch
   with the OLD master password, and everything comes back. */
ipcMain.handle('vault-reset', async (event, masterPassword) => {
  try {
    const hadVault = vault.vaultExists(app.getPath('userData'));
    // Back up FIRST: if the copy fails, the wipe never happens.
    let backupPath = null;
    try {
      const b = vault.backupAppData(app.getPath('userData'));
      backupPath = b && b.path ? b.path : null;
    } catch (e) {
      return { success: false, error: 'Could not back up the saved data before replacing the master password: ' + (e && e.message ? e.message : e) + ' Nothing was changed.' };
    }
    // The Cloud server holds the old users in memory: stop it before
    // its config file is wiped, or it keeps serving the old users.
    // The Backup server holds its own users the same way — and the
    // shared listener goes down with the full stop, so neither app
    // keeps serving after the wipe.
    try { if (cloudServer) await getCloudServer().stop(); } catch (e) {}
    try { if (backupServer) backupServer.revokeAllSessions(); } catch (e) {}
    vaultKey = vault.resetVault(app.getPath('userData'), masterPassword);
    setSchedulerVaultKey(vaultKey); // new vault: the scheduler key rotates with it
    resetVaultUnlockFails(); // new vault: no stale lockout from the old one
    // Wipe the saved state (never the new vault.json). Best-effort
    // per file; failures are logged, never hidden.
    try {
      const wiped = vault.wipeAppDataForReset(app.getPath('userData'));
      for (const f of (wiped.failed || [])) console.log('[Vault] Reset wipe could not remove: ' + f);
    } catch (e) { console.log('[Vault] Reset wipe failed: ' + (e && e.message ? e.message : e)); }
    // The wipe deleted settings.json / cloud.json outright, so there
    // are no "saved in the vault" flags left to clear anywhere.
    // (The old flag-clearing helper used to run here, but it re-created
    // cloud.json after the wipe, so it was removed with the wipe.)
    // The old vault is gone, so every saved password with it: direct
    // opens must prompt again (see the app-owned credential prompt).
    jobHistory = [];
    cloudConfig = null;
    backupConfig = null;
    backupServer = null;
    backupSessions.clear();
    wgConfig = null;
    mapdriveState = null;
    gateLoaded = false;
    openCredResolved.clear();
    promptOnNextOpen.clear();
    // And every media-proxy token with them: the credentials they
    // would fetch with no longer exist.
    try { mediaProxy.revokeAll(); } catch (e) {}
    afterVaultUnlocked();
    await openGate(); // the gate opens on the wiped, empty state
    return { success: true, replaced: hadVault, backupPath: backupPath };
  } catch (e) { return { success: false, error: e.message }; }
});

/* Vault-unlock lockout (F4, 2026-11-30): the master password used to
   be guessable without limit from the unlock prompt. Mirrors the
   Cloud login lockout (cloud-server.js: MAX_LOGIN_FAILS = 5,
   LOCKOUT_MS = 10 min): 5 consecutive wrong unlocks lock the prompt
   for 10 minutes, and while locked even the CORRECT password is
   refused. In-memory only, like the Cloud _lockInfo map — a restart
   resets it. A successful unlock (or a vault setup / reset / password
   change, which all replace the key) clears the counter, so a stale
   lockout can never block a new vault's first unlock.
   TEST ONLY: TV_VAULT_UNLOCK_LOCKOUT_MS overrides the window (ms,
   >= 1000) so the expiry path can be exercised without waiting
   10 real minutes. Production never sets it: the window is 10 min. */
const VAULT_UNLOCK_MAX_FAILS = 5;
const VAULT_UNLOCK_LOCKOUT_MS = (() => {
  const v = parseInt(process.env.TV_VAULT_UNLOCK_LOCKOUT_MS || '', 10);
  return Number.isFinite(v) && v >= 1000 ? v : 10 * 60 * 1000;
})();
let vaultUnlockFails = 0;
let vaultUnlockLockedUntil = 0;
function vaultUnlockLockoutMessage() {
  return 'Too many wrong attempts \u2014 try again in 10 minutes.';
}
function resetVaultUnlockFails() { vaultUnlockFails = 0; vaultUnlockLockedUntil = 0; }
// Shared by vault-unlock and vault-change-password (F4 fix, 2026-11-30):
// both paths guess the master password, so both count toward the same
// counter and both refuse while locked. Exactly +1 per wrong-password
// failure — the verify inside changeMasterPassword throws the same
// 'Wrong master password.' the unlock path throws, so a shared helper
// (not a second count in vault.js) is what keeps it at +1.
function isVaultUnlockLocked() { return Date.now() < vaultUnlockLockedUntil; }
function recordVaultUnlockFail() {
  vaultUnlockFails += 1;
  if (vaultUnlockFails >= VAULT_UNLOCK_MAX_FAILS) {
    vaultUnlockLockedUntil = Date.now() + VAULT_UNLOCK_LOCKOUT_MS;
    vaultUnlockFails = 0;
  }
}

ipcMain.handle('vault-unlock', async (event, masterPassword) => {
  // Vault-unlock lockout (F4): 5 wrong guesses lock the prompt for
  // 10 minutes — even the correct password is refused while locked.
  if (isVaultUnlockLocked()) return { success: false, error: vaultUnlockLockoutMessage() };
  try {
    vaultKey = vault.unlockVault(app.getPath('userData'), masterPassword);
    setSchedulerVaultKey(vaultKey);
    resetVaultUnlockFails();
    afterVaultUnlocked();
    await openGate(); // correct key: everything saved loads and shows
    return { success: true };
  } catch (e) {
    // Only a wrong password counts toward the lockout — a missing or
    // unreadable vault is not a guess, and the setup/reset/change
    // paths clear the counter when the vault is replaced.
    if (e && e.message === 'Wrong master password.') recordVaultUnlockFail();
    return { success: false, error: e.message };
  }
});
/* Lock the vault and drop everything derived from the key. Shared by
   the vault-lock IPC (tests / Settings) and the tray-hide lock below:
   one place, one behavior — the key, the resolved-open flags and the
   media-proxy tokens all go away together. */
function lockVault() {
  if (vaultKey) vault.lockVault(vaultKey);
  vaultKey = null;
  // NOTE (2026-12-02): schedulerVaultKey is deliberately NOT cleared
  // here — the UI gate re-locks, but scheduled password jobs keep
  // running on the key from the one unlock since app start. It is a
  // separate copy, so zeroing vaultKey above leaves it intact.
  // Entry gate: locking also drops the in-memory saved state and
  // blanks the UI (tray hide and the vault-lock IPC share this).
  closeGate();
  // A locked vault cannot read saved passwords: direct opens must
  // prompt again until the vault is unlocked (see the app-owned
  // credential prompt).
  openCredResolved.clear();
  promptOnNextOpen.clear();
  // Same for media-proxy tokens: no credentials, no fetch.
  try { mediaProxy.revokeAll(); } catch (e) {}
  // Also drop any leftover remember-me blob from the old build, so
  // the next launch asks for the master password again.
  try { vault.clearUnlockBlob(app.getPath('userData')); } catch (e) {}
}
ipcMain.handle('vault-lock', async () => { lockVault(); return { success: true }; });

// ---------- TechVision Cloud ----------
// Config + server status. Passwords and the server private key never
// leave main; the renderer only sees public config and user names.
/* The Cloud access mode: how the client reaches the server.
   'local' = the same network, direct from the program itself — no
   internet, no VPN, no port forwarding (the new Local tab);
   'normal' = the public address/DDNS + one forwarded port;
   'tailscale' = the Tailscale IP + port, no forwarding; 'wireguard'
   = the WireGuard tunnel address (10.0.0.x) + port, no forwarding
   (the one UDP 51820 forward that brings the tunnel up covers
   everything inside it). Anything else normalises to 'normal' —
   old records that predate the modes have no field at all. */
function cloudAccessMode(v) {
  // Normalized the same way as the Backup side (trim +
  // lowercase — Phase 4 item 4): a hand-edited 'WIREGUARD'
  // is WireGuard, not Normal. Anything else still falls back
  // to 'normal' — old records that predate the modes have no
  // field at all. NOTE: this is the DISPLAY / client-record
  // normalizer, not the gate: the server gate
  // (cloud-server.js _gateMode) fails CLOSED on an
  // unrecognized mode instead of falling back to Normal.
  const m = String(v == null ? '' : v).trim().toLowerCase();
  if (m === 'local') return 'local';
  if (m === 'tailscale') return 'tailscale';
  if (m === 'wireguard') return 'wireguard';
  return 'normal';
}
ipcMain.handle('cloud-get-config', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { locked: true, openMode: 'direct', server: { enabled: false, port: 8443, running: false, users: [], fingerprint: null, accessMode: 'normal', ddnsHostname: '', lanIPs: [], listenAddress: null, bindInfo: null }, clients: [] };
  const cfg = getCloudConfig();
  const srv = getCloudServer();
  return {
    openMode: cfg.openMode || 'direct',
    server: {
      enabled: !!cfg.server.enabled,
      port: cfg.server.port || 8443,
      running: srv.status().running,
      users: srv.listUsers(),
      fingerprint: cfg.server.cert ? cfg.server.cert.fingerprint : null,
      accessMode: cloudAccessMode(cfg.server.accessMode),
      ddnsHostname: cfg.server.ddnsHostname || '',
      // Local tab + bind line: the LAN addresses, the address the
      // shared listener actually bound on, and which app forced it.
      lanIPs: srv.status().lanIPs || [],
      listenAddress: srv.status().listenAddress,
      bindInfo: srv.status().bindInfo,
    },
    clients: (cfg.clients || []).map((c) => ({ id: c.id, name: c.name, host: c.host, port: c.port, user: c.user, fingerprint: c.fingerprint || null, hasPassword: !!c.password || !!c.passwordInVault, accessMode: cloudAccessMode(c.accessMode) })),
  };
});

ipcMain.handle('cloud-detect-ip', async () => {
  // Entry gate (Phase 4 item 3): the detected addresses are
  // this machine's topology (LAN + public IP) — they answer
  // only after unlock, like every other saved state. All
  // in-app callers are post-unlock UI (Detect buttons, the
  // Local-mode address line), so nothing legitimate needs
  // this before unlock; the locked shape still carries the
  // empty fields so callers that read r.lanIPs keep working.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED', publicIP: null, lanIPs: [] };
  const [publicIP, lanIPs] = await Promise.all([
    cloudServerMod.detectPublicIP(),
    Promise.resolve(cloudServerMod.lanIPs()),
  ]);
  return { publicIP, lanIPs };
});

// Cloud Audit Log (Phase 4): the persistent admin audit for the
// Cloud app — lockouts and mode switches. Local admin only
// (entry gate, like every other saved state); the entries are
// newest-first, capped at 500 per read.
ipcMain.handle('cloud-get-audit', async () => {
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    return { success: true, entries: getCloudServer().readCloudAudit(500) };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : 'Could not read the Cloud Audit Log.' };
  }
});

// Backup Audit Log (2026-12-04): the persistent admin audit for
// the Backup app — job create/edit/delete/run, disk ops, mode
// changes, lockouts. Same shape and cap as the Cloud audit, read
// back for the Logs view (local admin only, behind the entry
// gate); the recording itself is untouched.
ipcMain.handle('backup-get-audit', async () => {
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    return { success: true, entries: getBackupServer().readBackupAudit(500) };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : 'Could not read the Backup Audit Log.' };
  }
});

ipcMain.handle('cloud-server-save', async (event, opts) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const cfg = getCloudConfig();
  const port = parseInt(opts && opts.port, 10);
  if (!port || port < 1 || port > 65535) return { success: false, error: 'Port must be between 1 and 65535.' };
  const wasRunning = getCloudServer().status().running;
  const portChanged = cfg.server.port !== port;
  const accessMode = cloudAccessMode(opts && opts.accessMode);
  const modeChanged = cloudAccessMode(cfg.server.accessMode) !== accessMode;
  const oldMode = cloudAccessMode(cfg.server.accessMode);
  // Phase 4 (item 1): a switch INTO WireGuard mode with no tunnel
  // address configured is refused BEFORE anything is saved. The
  // old code saved the mode, then the restart threw, then the
  // catch set enabled=false while the app was still serving — so
  // the pill said Running while the toggle was off, and recovery
  // needed a mode flip before Start. Refusing the switch leaves
  // the mode, the app and the UI exactly as they were, and
  // Stop+Start converges (nothing half-applied).
  if (modeChanged && accessMode === 'wireguard' && !getCloudServer().hasTunnelAddress()) {
    return { success: false, error: 'WireGuard mode needs a tunnel address to listen on — set the WireGuard server address first.' };
  }
  // DDNS hostname (round 2 #9): recorded for clients — the server
  // itself listens on 0.0.0.0 and never consumes it. Also feeds the
  // certificate SANs (round 2 #12).
  const ddnsHostname = String((opts && opts.ddnsHostname) || '').trim().slice(0, 253);
  // A DDNS change feeds the cert SANs, so a running server must
  // restart for the new cert to take effect — same as a port change.
  const ddnsChanged = ddnsHostname.toLowerCase() !== String(cfg.server.ddnsHostname || '').trim().toLowerCase();
  cfg.server.enabled = !!(opts && opts.enabled);
  cfg.server.port = port;
  cfg.server.accessMode = accessMode;
  cfg.server.ddnsHostname = ddnsHostname;
  saveCloudConfig();
  // A settings save is also a chance to learn this machine's
  // Tailscale name (it may have appeared since the last start): a
  // newly learned name restarts the server below, so the new
  // certificate covers it — same as a DDNS change.
  const tsChanged = await refreshServerTailscaleHostname();
  let saveError = null;
  try {
    if (!cfg.server.enabled && wasRunning) {
      // The Cloud app turns off; the listener stays up while the
      // Backup app is on. A port change saved with the disable
      // still applies to the Backup listener (it shares this
      // port), so rebind it when the Backup app is on.
      await getCloudServer().stopCloudApp();
      if (portChanged && getBackupServer().isAppOn()) await getCloudServer().ensureListener();
    } else if (wasRunning && (portChanged || ddnsChanged || tsChanged || modeChanged)) {
      // Restart the shared listener (not a full stop + start):
      // the Backup app's sessions survive a listener restart, and
      // the listener never goes down for the Backup app.
      await getCloudServer().restartListener();
    } else if (cfg.server.enabled && !wasRunning) {
      await getCloudServer().start();
    }
  } catch (e) {
    saveError = e;
    // Phase 4 (item 1): the old catch set enabled=false
    // unconditionally — a lie when the restart failed but the app
    // is still serving (the validation throws before the listener
    // is touched, and restartListener keeps the flag when the
    // listener is up). Resync the saved flag to the live truth
    // instead: enabled stays true exactly when the app is still
    // running. When the user was turning the app OFF their false
    // stands — only resync a switch the user wanted ON.
    try { getCloudServer().syncCloudAppFlag(); } catch (_) {}
    try {
      if (opts && opts.enabled) { cfg.server.enabled = getCloudServer().status().running; saveCloudConfig(); }
    } catch (_) {}
  }
  // Phase 4 (item 2): every mode switch is audited (Cloud audit),
  // whether the restart succeeded or not — the mode WAS saved
  // either way, so the gate already enforces it.
  if (modeChanged) {
    try { getCloudServer().auditModeSwitch(oldMode, accessMode, saveError ? 'restart failed' : 'ok', saveError ? (saveError.message || String(saveError)) : null); } catch (_) {}
  }
  if (saveError) return { success: false, error: saveError.message || String(saveError) };
  return { success: true, status: getCloudServer().status() };
});

ipcMain.handle('cloud-server-start', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const cfg = getCloudConfig();
    cfg.server.enabled = true;
    saveCloudConfig();
    // Learn this machine's Tailscale name before starting, so a
    // certificate issued at start covers it.
    await refreshServerTailscaleHostname();
    const status = await getCloudServer().start();
    return { success: true, status };
  } catch (e) {
    // Do not leave enabled=true in the config when the server is
    // actually down — the next launch would fail the same way.
    try { const cfg = getCloudConfig(); cfg.server.enabled = false; saveCloudConfig(); } catch (_) {}
    try { getCloudServer().syncCloudAppFlag(); } catch (_) {}
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

ipcMain.handle('cloud-server-stop', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const cfg = getCloudConfig();
    cfg.server.enabled = false;
    saveCloudConfig();
    return { success: true, status: await getCloudServer().stopCloudApp() };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

ipcMain.handle('cloud-user-add', async (event, u) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const user = getCloudServer().addUser(u.name, u.password, u.root, u.canWrite);
    return { success: true, user };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

ipcMain.handle('cloud-user-remove', async (event, name) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    getCloudServer().removeUser(name);
    return { success: true };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

ipcMain.handle('cloud-user-set-password', async (event, name, password) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    getCloudServer().setUserPassword(name, password);
    return { success: true };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

// Edit a user (rename / new password / roots list / read-write).
// A rename follows saved client records that point at THIS server:
// they log in as the new name, or they would keep logging in as a
// user that no longer exists. This server is local, so a record
// matches when its host is one of this machine's own addresses
// (LAN, Tailscale, DDNS, localhost) on the same port. Records
// pointing at other servers are left alone, and a rename with no
// matching record reports updatedRecords: 0 — the user then has to
// reconnect that record by hand. A changed password is written into
// the vault for the matched records too (same secret key the
// connect flow reads), so saved logins keep working silently.
function localServerHosts(cfg) {
  const hosts = new Set(['localhost', '127.0.0.1']);
  try { for (const a of cloudServerMod.lanIPs()) hosts.add(String(a).toLowerCase()); } catch (e) {}
  // The WireGuard tunnel address from the config, not only the live
  // lanIPs() list: when the tunnel is down the address is not a live
  // interface, so lanIPs() misses it — but a client record pointing
  // at it is still this machine's server, and a rename must still
  // match it. Strict (configured address only, no default).
  try { const t = getWgTunnelAddressStrict(); if (t) hosts.add(t.toLowerCase()); } catch (e) {}
  try {
    const ddns = String((cfg.server && cfg.server.ddnsHostname) || '').trim().toLowerCase();
    if (ddns) hosts.add(ddns);
  } catch (e) {}
  return hosts;
}

ipcMain.handle('cloud-user-edit', async (event, name, updates) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const result = getCloudServer().editUser(name, updates);
    let updatedRecords = 0;
    let passwordUpdatedRecords = 0;
    if (result.renamed || result.passwordChanged) {
      const cfg = getCloudConfig();
      const localHosts = localServerHosts(cfg);
      const serverPort = cfg.server.port || 8443;
      for (const rec of (cfg.clients || [])) {
        if (rec.user !== name) continue;
        if (rec.port !== serverPort) continue;
        if (!localHosts.has(String(rec.host || '').toLowerCase())) continue;
        if (result.renamed) rec.user = result.name;
        updatedRecords++;
        if (result.passwordChanged && vaultKey && updates && updates.password) {
          try {
            vault.storeSecret(app.getPath('userData'), vaultKey, 'cloud-client:' + rec.id, String(updates.password));
            rec.passwordInVault = true;
            delete rec.password;
            passwordUpdatedRecords++;
          } catch (e) {}
        }
      }
      if (updatedRecords > 0) saveCloudConfig();
      // A live session keeps the old user name in main's session
      // map — drop it so the next request re-logs in with the new
      // name (the vault password above makes that silent).
      if (result.renamed) {
        for (const [id, s] of cloudSessions) {
          if (s && s.user === name) cloudSessions.delete(id);
        }
      }
    }
    return { success: true, user: result, updatedRecords, passwordUpdatedRecords };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

// ---------- Backup Server (Phase 1, 2026-12-03) ----------
// The Backup server's own page: start/stop, access mode, users.
// It shares the Cloud listener (port 8443, one cert) — there is no
// port of its own to set, and the DDNS / Tailscale names shown here
// come from the Cloud config (the cert is shared, so the names are
// shared too).
ipcMain.handle('backup-server-get-config', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { locked: true, server: { enabled: false, port: 8443, running: false, users: [], accessMode: 'local', ddnsHostname: '', bindInfo: null, lanIPs: [], cloudAccessMode: 'normal', cloudRunning: false }, clients: [] };
  const cfg = getBackupConfig();
  const srv = getBackupServer();
  const cloudCfg = getCloudConfig();
  return {
    server: {
      enabled: !!cfg.server.enabled,
      // Read-only display: the Backup app shares the Cloud
      // listener's port — it is set on the Cloud Server page.
      port: cloudCfg.server.port || 8443,
      running: srv.status().running,
      listenerUp: getCloudServer().isListenerUp(),
      listenAddress: getCloudServer().status().listenAddress,
      users: srv.listUsers(),
      accessMode: backupAccessMode(cfg.server.accessMode),
      ddnsHostname: cloudCfg.server.ddnsHostname || '',
      tailscaleHostname: cloudCfg.server.tailscaleHostname || '',
      // Bind line: which app forced the shared listener's bind,
      // the LAN addresses, and the Cloud app's own mode/state —
      // so this page can say why the listener is tunnel-only when
      // the Cloud app forced it (and vice versa on that page).
      bindInfo: getCloudServer().status().bindInfo,
      lanIPs: getCloudServer().status().lanIPs || [],
      cloudAccessMode: cloudAccessMode(cloudCfg.server.accessMode),
      cloudRunning: getCloudServer().status().running,
    },
    clients: (cfg.clients || []).map((c) => ({ id: c.id, name: c.name, host: c.host, port: c.port, user: c.user, fingerprint: c.fingerprint || null, hasPassword: !!c.password || !!c.passwordInVault, accessMode: backupAccessMode(c.accessMode) })),
  };
});

ipcMain.handle('backup-server-save', async (event, opts) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const cfg = getBackupConfig();
  const wasOn = getBackupServer().isAppOn();
  const accessMode = backupAccessMode(opts && opts.accessMode);
  const modeChanged = backupAccessMode(cfg.server.accessMode) !== accessMode;
  const oldMode = backupAccessMode(cfg.server.accessMode);
  // Phase 4 (item 1): a switch INTO WireGuard mode with no tunnel
  // address configured is refused BEFORE anything is saved — same
  // half-applied wrinkle as the Cloud side (saved mode, failed
  // restart, app wrongly off, recovery needing a mode flip
  // before Start). Refusing the switch leaves everything as it
  // was, and Stop+Start converges.
  if (modeChanged && accessMode === 'wireguard' && !getCloudServer().hasTunnelAddress()) {
    return { success: false, error: 'WireGuard mode needs a tunnel address to listen on — set the WireGuard server address first.' };
  }
  cfg.server.enabled = !!(opts && opts.enabled);
  cfg.server.accessMode = accessMode;
  saveBackupConfig();
  // A settings save is also a chance to learn this machine's
  // Tailscale name (it may have appeared since the last start): a
  // newly learned name restarts the listener below, so the new
  // certificate covers it — same as a DDNS change on the Cloud side.
  const tsChanged = await refreshServerTailscaleHostname();
  let saveError = null;
  try {
    if (!cfg.server.enabled && wasOn) {
      // The Backup app turns off: its server sessions die with it
      // (a re-enable requires a fresh login, like the Cloud app),
      // and the listener goes down unless the Cloud app is on.
      getBackupServer().revokeAllSessions();
      await getCloudServer().stopListenerIfIdle();
    } else if (wasOn && (modeChanged || tsChanged)) {
      // Restart the shared listener (not a full stop + start):
      // the Backup app's sessions survive a listener restart, and
      // the listener never goes down for the Cloud app either.
      await getCloudServer().restartListener();
    } else if (cfg.server.enabled && !wasOn) {
      // Bring the shared listener up for the Backup app (or
      // restart it, if the Cloud app already had it up).
      await getCloudServer().ensureListener();
    }
  } catch (e) {
    saveError = e;
    // Phase 4 (item 1): the old catch set enabled=false
    // unconditionally — a lie when the restart failed but the app
    // is still serving (the validation throws before the listener
    // is touched). The Backup app's on/off IS the saved flag, so
    // resync it to the live truth: enabled stays true exactly
    // when the app was already on and the listener is still up.
    // An app that was off and failed to start stays off.
    // When the user was turning the app OFF their false stands.
    try {
      if (opts && opts.enabled) { cfg.server.enabled = wasOn && getCloudServer().isListenerUp(); saveBackupConfig(); }
    } catch (_) {}
  }
  // Phase 4 (item 2): every mode switch is audited (Backup audit),
  // whether the restart succeeded or not — the mode WAS saved
  // either way, so the gate already enforces it.
  if (modeChanged) {
    try { getBackupServer().auditModeSwitch(oldMode, accessMode, saveError ? 'restart failed' : 'ok', saveError ? (saveError.message || String(saveError)) : null); } catch (_) {}
  }
  if (saveError) return { success: false, error: saveError.message || String(saveError) };
  return { success: true, status: getBackupServer().status() };
});

ipcMain.handle('backup-server-start', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const cfg = getBackupConfig();
    cfg.server.enabled = true;
    saveBackupConfig();
    // Learn this machine's Tailscale name before starting, so a
    // certificate issued at start covers it.
    await refreshServerTailscaleHostname();
    await getCloudServer().ensureListener();
    return { success: true, status: getBackupServer().status() };
  } catch (e) {
    // Do not leave enabled=true in the config when the server is
    // actually down — the next launch would fail the same way.
    try { const cfg = getBackupConfig(); cfg.server.enabled = false; saveBackupConfig(); } catch (_) {}
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

ipcMain.handle('backup-server-stop', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const cfg = getBackupConfig();
    cfg.server.enabled = false;
    saveBackupConfig();
    getBackupServer().revokeAllSessions();
    await getCloudServer().stopListenerIfIdle();
    return { success: true, status: getBackupServer().status() };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

ipcMain.handle('backup-user-add', async (event, u) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const user = getBackupServer().addUser(u.name, u.password, u.roots, u.backupRole, u.backupJobs);
    return { success: true, user };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

ipcMain.handle('backup-user-remove', async (event, name) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    getBackupServer().removeUser(name);
    return { success: true };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

ipcMain.handle('backup-user-set-password', async (event, name, password) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    getBackupServer().setUserPassword(name, password);
    return { success: true };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

// Edit a Backup user (rename / new password / folders list / role /
// per-job restriction). A rename follows saved Backup client records
// that point at THIS server (same host/port match as the Cloud edit:
// this server is local, so a record matches when its host is one of
// this machine's own addresses on the shared port). A changed
// password is written into the vault for the matched records too, so
// saved logins keep working silently.
ipcMain.handle('backup-user-edit', async (event, name, updates) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const result = getBackupServer().editUser(name, updates);
    let updatedRecords = 0;
    let passwordUpdatedRecords = 0;
    if (result.renamed || result.passwordChanged) {
      const cfg = getBackupConfig();
      const cloudCfg = getCloudConfig();
      const localHosts = localServerHosts(cloudCfg);
      const serverPort = cloudCfg.server.port || 8443;
      for (const rec of (cfg.clients || [])) {
        if (rec.user !== name) continue;
        if (rec.port !== serverPort) continue;
        if (!localHosts.has(String(rec.host || '').toLowerCase())) continue;
        if (result.renamed) rec.user = result.name;
        updatedRecords++;
        if (result.passwordChanged && vaultKey && updates && updates.password) {
          try {
            vault.storeSecret(app.getPath('userData'), vaultKey, 'backup-client:' + rec.id, String(updates.password));
            rec.passwordInVault = true;
            delete rec.password;
            passwordUpdatedRecords++;
          } catch (e) {}
        }
      }
      if (updatedRecords > 0) saveBackupConfig();
      // A live Backup session keeps the old user name in main's
      // session map — drop it so the next request re-logs in with
      // the new name (the vault password above makes that silent).
      if (result.renamed) {
        for (const [id, s] of backupSessions) {
          if (s && s.user === name) backupSessions.delete(id);
        }
      }
    }
    return { success: true, user: result, updatedRecords, passwordUpdatedRecords };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

// Saved servers (client side). The password for a server is stored
// in the master-password vault (secret 'cloud-client:<id>') when the
// vault is unlocked — never in plain text in cloud.json. The record
// keeps passwordInVault:true so the connect flow reads the vault.
// A legacy plaintext `password` still in the file is honoured until
// migration moves it (first unlock). It never leaves main: the
// renderer only sees hasPassword, and connect uses the stored password
// when none is typed. Remove it any time with "Forget saved password"
// on the server card; changing the password on the server just means
// the next connect asks for the new one. When there is NO master
// password yet, the server still saves — just without the password —
// and the renderer is told (needsMasterKey) so it can offer to
// create one and retry; the app is never blocked on this.
ipcMain.handle('cloud-client-save', async (event, s) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const cfg = getCloudConfig();
    const host = String(s.host || '').trim();
    const port = parseInt(s.port, 10);
    if (!host) return { success: false, error: 'Server address is required.' };
    if (!port || port < 1 || port > 65535) return { success: false, error: 'Port must be between 1 and 65535.' };
    const id = s.id || ('srv-' + Date.now());
    // Same host + port + user is the same server: update it in place
    // instead of adding a duplicate row every time it is saved again.
    let i = cfg.clients.findIndex((c) => c.id === id);
    // A match BY ID is an edit of a record the user already trusted
    // (rename, password save, trust flow) — keeping its fingerprint
    // is legitimate. A match only by host+port+user dedupe is a fresh
    // add that happens to match: it must NOT inherit trust. NOTE: this
    // flag is read BEFORE the dedupe fallback below reassigns `i` —
    // after the fallback `i >= 0` is true for either kind of match.
    const matchedById = i >= 0;
    if (i < 0) i = cfg.clients.findIndex((c) => c.host === host && c.port === port && c.user === String(s.user || ''));
    const existing = i >= 0 ? cfg.clients[i] : null;
    // Keep the saved access mode when the caller did not send one
    // (e.g. the trust flow): a Tailscale or WireGuard server must
    // not silently become Normal on re-save.
    const accessMode = s.accessMode ? cloudAccessMode(s.accessMode)
      : (existing ? cloudAccessMode(existing.accessMode) : 'normal');
    const rec = { id, name: String(s.name || host), host, port, user: String(s.user || ''), fingerprint: s.fingerprint || null, certPem: s.certPem || null, accessMode };
    // Update-in-place keeps the pre-existing id — resolve it BEFORE
    // storing any secret, or the vault key would name a fresh id the
    // record is never stored under.
    if (i >= 0) rec.id = cfg.clients[i].id;
    // Keep a previously migrated/vault password marker, and a legacy
    // plaintext password, when no new password was sent.
    if (existing && existing.passwordInVault) rec.passwordInVault = true;
    if (existing && existing.password) rec.password = existing.password;
    // Keep the alternate addresses learned at connect time (from
    // /api/info): a re-save after a connect must not wipe them, or
    // the Map tab loses the addresses it retries under when Windows
    // refuses a second user with error 1219.
    if (existing && Array.isArray(existing.altHosts)) rec.altHosts = existing.altHosts.slice();
    let passwordNotSaved = false;
    let needsMasterKey = false;
    let needsUnlock = false;
    const newPassword = (s.password && String(s.password)) || '';
    if (newPassword) {
      if (vaultKey) {
        try {
          vault.storeSecret(app.getPath('userData'), vaultKey, 'cloud-client:' + rec.id, newPassword);
          rec.passwordInVault = true;
          delete rec.password;
        } catch (e) { passwordNotSaved = true; needsUnlock = true; }
      } else {
        // No vault to store it in: save the server without the
        // password and let the renderer offer to create a master key.
        passwordNotSaved = true;
        if (!vault.vaultExists(app.getPath('userData'))) needsMasterKey = true; else needsUnlock = true;
      }
    }
    if (i >= 0) {
      // Inherit the fingerprint / pinned cert only when the save
      // matched BY ID (an edit of an already-trusted record). A
      // fresh add that only deduped by host+port+user stays
      // untrusted (fingerprint/certPem null) until the user
      // explicitly trusts it through Trust & connect — silently
      // reusing the old fingerprint would skip the first-trust
      // ceremony the user never saw for this add.
      if (matchedById) { if (!rec.fingerprint) rec.fingerprint = cfg.clients[i].fingerprint; if (!rec.certPem) rec.certPem = cfg.clients[i].certPem; }
      cfg.clients[i] = rec;
    }
    else cfg.clients.push(rec);
    saveCloudConfig();
    // Return the id the record is actually stored under: on an
    // update-in-place that is the pre-existing id, NOT the fresh
    // 'srv-…' id generated above — callers (connect) look the
    // record up by the returned id, and a wrong one made reconnects
    // fail with "Password needed" on every re-save.
    return { success: true, id: rec.id, passwordNotSaved, needsMasterKey, needsUnlock };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

ipcMain.handle('cloud-client-forget-password', async (event, id) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const cfg = getCloudConfig();
  const rec = (cfg.clients || []).find((c) => c.id === id);
  if (!rec) return { success: false, error: 'Server not found.' };
  // (1) Forget means disconnected: drop the live session exactly the
  // way cloud-client-disconnect does (server logout + session delete
  // + stop save-back), so the user is actually signed out — the
  // browser, the badge and the file list all go away with it.
  const conn = cloudSessions.get(id);
  if (conn) {
    try { await cloudClient.logout(conn); } catch (e) { /* local drop is enough */ }
  }
  cloudSessions.delete(id);
  try { cloudSaveback.stop(id); } catch (e) {}
  // The session is gone, so its media-proxy tokens are too: a token
  // minted before the Forget must not keep serving the file.
  try { mediaProxy.revokeServer(id); } catch (e) {}
  // (3) The next direct open must show the app credential window
  // again, even though the connect auto-saves the typed password:
  // the flag forces the open gate to answer password-needed until
  // the credentials are verified once. Cancel never clears it.
  promptOnNextOpen.add(id);
  rec.password = null;
  rec.passwordInVault = false;
  openCredResolved.delete(id);
  // (2) Trust reset: the fingerprint and pinned cert belong to the
  // saved credentials. Forgetting them means the next connect starts
  // from scratch — nothing Trust-related shows for this server until
  // the user probes and trusts it again, which re-installs the cert
  // on the next connect (Trust & connect).
  rec.fingerprint = null;
  rec.certPem = null;
  try { if (vaultKey) vault.removeSecret(app.getPath('userData'), vaultKey, 'cloud-client:' + id); } catch (e) {}
  saveCloudConfig();
  appendAppLog('info', '[Cloud] Saved password forgotten for ' + (rec.name || rec.host) + ' — disconnected, trust cleared, next open will ask for the credentials again.');
  return { success: true };
});

ipcMain.handle('cloud-client-remove', async (event, id) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const cfg = getCloudConfig();
  cfg.clients = cfg.clients.filter((c) => c.id !== id);
  cloudSessions.delete(id);
  try { mediaProxy.revokeServer(id); } catch (e) {}
  openCredResolved.delete(id);
  promptOnNextOpen.delete(id);
  saveCloudConfig();
  return { success: true };
});

// First contact: read the presented certificate (nothing sensitive sent).
ipcMain.handle('cloud-client-probe', async (event, host, port) => {
  try {
    const p = await cloudClient.probeServer(String(host), parseInt(port, 10));
    return { success: true, fingerprint: p.fingerprint, certPem: p.certPem };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

/* WireGuard tunnel check for a Cloud server record in 'wireguard'
   mode: the tunnel must actually be up between the two machines
   before any connection is attempted, or the login would wait out
   the 15s probe timeout and fail with a network error. Server role:
   the record's host must be a live peer (a recent handshake);
   client role: the client must be online and the host must be the
   server's tunnel address — the configured server.address when one
   is configured, else .1 of the tunnel subnet. */
async function wgTunnelToPeerCheck(host, serverLabel) {
  try {
    const st = await wireguard.getStatus();
    const c = getWgConfig();
    const liveServerPeers = (st.server && Array.isArray(st.server.peers)) ? st.server.peers : [];
    const livePeer = liveServerPeers.find((p) => {
      const cfgPeer = (c.server.peers || []).find((x) => x.publicKey === p.publicKey);
      return cfgPeer && cfgPeer.tunnelIp === host;
    });
    if (livePeer) {
      if (livePeer.latestHandshake) return { ok: true };
      return { ok: false, error: 'The WireGuard tunnel to ' + host + ' is not up — the peer is known but has not handshaken yet. Start the server on the other machine and check it connects.' };
    }
    const liveClientPeer = (st.client && Array.isArray(st.client.peers) && st.client.peers[0]) || null;
    if (c.client && c.client.tunnelIp && liveClientPeer && liveClientPeer.latestHandshake) {
      // The server's tunnel address: the configured server.address
      // when one IS configured — the server need not sit at .1 of
      // the tunnel subnet — else .1 of the client's subnet (the old
      // behaviour). A record pointing at the real server address
      // passes; anything else is refused with the address the gate
      // expected, so the user can see what to pick.
      const configuredServerIp = wgConfiguredServerIpForClient(c);
      const serverIp = configuredServerIp || wireguard.serverTunnelIpFor(wireguard.tunnelSubnetFor(c.client.tunnelIp));
      if (host === serverIp) return { ok: true };
      return { ok: false, error: 'The WireGuard tunnel is up, but the server address ' + host + ' is not the tunnel server (' + serverIp + '). Pick the server from the WireGuard peer list.' };
    }
    return { ok: false, error: 'The WireGuard tunnel is not up — connect the WireGuard client (or start the server) first, then connect to the ' + (serverLabel || 'Cloud server') + '.' };
  } catch (e) {
    return { ok: false, error: 'Could not check the WireGuard tunnel: ' + (e && e.message ? e.message : String(e)) };
  }
}

// Is any of the app's Cloud drives currently mapped (live in this
// logon session)? A mapping survives an app restart, so at connect
// time — on a reconnect or a relaunch — a drive can already be live
// BEFORE this connect runs, and a WebClient restart would drop it.
// The connect handler passes the answer to
// ensureAuthForwardServerList so it writes a new list entry without
// restarting while a mapping is live. Best-effort: a status check
// that errors is treated as "not mapped" for that letter (the old
// behaviour), never as a reason to fail the connect.
async function hasLiveCloudMapping() {
  try {
    const state = getMapdriveState();
    for (const m of (state.mappings || [])) {
      if (!m || !m.letter) continue;
      try {
        const st = await cloudMapDrive.getDriveStatus(m.letter);
        if (st && st.success && st.mapped) return true;
      } catch (e) {}
    }
  } catch (e) {}
  return false;
}

ipcMain.handle('cloud-client-connect', async (event, opts) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    // No password typed: use the one saved for this server, so a
    // reconnect is one click. A password the user types wins, and a
    // successful login with it remembers it for next time.
    const cfg = getCloudConfig();
    const rec = (cfg.clients || []).find((c) => c.id === opts.serverId);
    const password = (opts.password && String(opts.password)) || getClientPassword(rec) || '';
    if (!password) return { success: false, error: 'Password needed — enter the password for user ' + (opts.user || '') + '.' };
    /* WireGuard mode: the tunnel has to be up first — a down tunnel
       fails fast here with a clear message instead of waiting out
       the 15s probe timeout. The renderer pre-checks the same way
       before probing an untrusted server. */
    if (rec && cloudAccessMode(rec.accessMode) === 'wireguard') {
      const check = await wgTunnelToPeerCheck(String(opts.host || '').trim());
      if (!check.ok) return { success: false, error: check.error };
    }
    /* Defense in depth (checkServerIdentity audit): the renderer is
       the trust gate, but a forged or buggy renderer call must not
       log in to a different certificate than the one the user
       trusted for this server. When a fingerprint is stored, the
       certificate the caller passes must hash to it — otherwise
       refuse before any password leaves this machine. A first trust
       has no stored fingerprint yet (the trust flow saves it before
       connecting), and a re-trust saves the new fingerprint first
       too, so a legitimate connect always matches. */
    if (rec && rec.fingerprint && opts.certPem) {
      let presentedFp = null;
      try { presentedFp = cloudServerMod.fingerprintOfCertPem(String(opts.certPem)); } catch (e) { presentedFp = null; }
      if (!presentedFp || presentedFp !== rec.fingerprint) {
        return { success: false, error: 'The server certificate does not match the trusted fingerprint. Remove the server and add it again.' };
      }
    }
    const conn = await cloudClient.login(opts.host, parseInt(opts.port, 10), opts.certPem, opts.user, password);
    const info = await cloudClient.info(conn);
    // Keep the password that just authenticated in the session
    // (memory only, never written to disk): the record may not have
    // one — e.g. after "Forget password" while still connected — and
    // Office/media opens need a password to seed or they prompt.
    cloudSessions.set(opts.serverId, Object.assign({}, conn, { user: info.user, root: info.root, roots: info.roots || [info.root], canWrite: info.canWrite, password }));
    // Alternate addresses of this server: what /api/info reported,
    // plus the server's Tailscale MagicDNS name derived locally
    // (a server too old to report addresses still gets a usable
    // retry that way). See refreshAltHosts — it also logs when
    // there is nothing at all, so a later 1219 is diagnosable.
    if (rec) {
      try { await refreshAltHosts(rec, info && info.addrs); } catch (e) { /* saved altHosts stand */ }
    }
    // Seed the login into Windows Credential Manager NOW, at connect
    // time, automatically and without asking: the first direct open
    // (Office, media player) must not prompt — seeding only at open
    // time used to be too late for a player that had already asked.
    // Best-effort: a failure never blocks the connect.
    if (rec) { try { await seedCloudCredentialsForOpen(opts.serverId, rec); } catch (e) {} }
    // WebDAV AuthForwardServerList (2026-11-28): the redirector
    // (WinHTTP) only forwards a stored credential for servers on
    // this list — without it, non-Office files opened from the
    // mapped drive prompt. One UAC prompt, only when an entry is
    // actually missing. Best-effort: a failure never blocks the
    // connect — the Intranet-zone fix (in
    // seedCloudCredentialsForOpen) still covers Office.
    // WebClient restart (2026-11-30 fix): the restart that makes a
    // new list entry take effect briefly drops live WebDAV
    // connections, and this handler runs at connect time — on a
    // reconnect or a relaunch a mapping from the earlier session
    // can ALREADY be live here (mappings survive an app restart in
    // the same logon session), so "before any mapping exists" was
    // never true for reconnects. When a drive is live, the list is
    // still written but the restart is deferred (the new entry
    // takes effect on the next WebClient start; the live
    // connection's host is already listed, so it keeps working).
    if (rec) {
      try {
        const liveMappingExists = await hasLiveCloudMapping();
        const a = await cloudMapDrive.ensureAuthForwardServerList(cloudMapDrive.zoneHostsFor(rec), { liveMappingExists });
        if (a.success && a.added && a.restarted) console.log(`[Cloud] WebDAV server list updated for ${rec.host} (WebClient restarted).`);
        else if (a.success && a.added && a.restartDeferred) appendAppLog('info', `[Cloud] WebDAV server list updated for ${rec.host} — WebClient restart deferred because a mapped drive is live; the new entry takes effect when WebClient next starts.`);
        else if (!a.success) appendAppLog('warn', `[Cloud] Could not add ${rec.host} to the WebDAV server list (${a.error || 'unknown error'}) — non-Office files from the mapped drive may still ask for the Cloud login.`);
      } catch (e) {}
    }
    // A typed password that just authenticated is remembered for next
    // time — in the vault when it is unlocked. When there is no
    // master password yet it is NOT written to cloud.json in plain
    // text; the renderer is told so it can offer to create one.
    let passwordNotSaved = false;
    let needsMasterKey = false;
    if (rec && opts.password && String(opts.password)) {
      if (vaultKey) {
        try {
          vault.storeSecret(app.getPath('userData'), vaultKey, 'cloud-client:' + rec.id, String(opts.password));
          rec.passwordInVault = true;
          delete rec.password;
          saveCloudConfig();
        } catch (e) { passwordNotSaved = true; }
      } else {
        passwordNotSaved = true;
        if (!vault.vaultExists(app.getPath('userData'))) needsMasterKey = true;
      }
    }
    // A connect re-establishes any mapping that dropped while the
    // Client was disconnected (2026-11-28: auto-remap). Fire and
    // forget: a down server's probe can take seconds and must never
    // slow the connect, and a failed re-map never changes the
    // connect result. The Map panel re-renders when it finishes.
    try {
      reconnectMapDrives().then(function () {
        try { if (mainWindow && !mainWindow.isDestroyed()) mainWindow.webContents.send('cloud-mapdrive-changed'); } catch (e) {}
      }).catch(function () {});
    } catch (e) {}
    return { success: true, info, passwordNotSaved, needsMasterKey };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

ipcMain.handle('cloud-client-disconnect', async (event, serverId) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const conn = cloudSessions.get(serverId);
  if (conn) {
    try { await cloudClient.logout(conn); } catch (e) { /* local drop is enough */ }
  }
  cloudSessions.delete(serverId);
  openCredResolved.delete(serverId);
  // The session is gone, so its media-proxy tokens are too.
  try { mediaProxy.revokeServer(serverId); } catch (e) {}
  // NOTE: promptOnNextOpen is deliberately NOT cleared here. It
  // means "the user asked to type the credentials again" (set by
  // Forget), and a plain disconnect does not satisfy that request —
  // only a verified credential entry does. Clearing it here would
  // silently drop the Forget request the moment the renderer
  // disconnects after forgetting (which it does).
  // No session, no save-back: a disconnected server's temp copies
  // stop being watched (their edits stay in the temp copy).
  try { cloudSaveback.stop(serverId); } catch (e) {}
  // The mapping itself is NOT removed here — a disconnect only ends
  // the Client session; the drive stays mapped. But the Map panel
  // must follow the Client state: it re-renders only on
  // 'cloud-mapdrive-changed', and the connect path already sends
  // it, so the disconnect path sends it too. Without this the panel
  // keeps showing the old connected state (enabled Map button,
  // "Mapped" with no "disconnected" note) until something else
  // happens to re-render it.
  try { if (mainWindow && !mainWindow.isDestroyed()) mainWindow.webContents.send('cloud-mapdrive-changed', serverId); } catch (e) {}
  return { success: true };
});

ipcMain.handle('cloud-client-list', async (event, serverId, relPath) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const conn = cloudSessions.get(serverId);
  if (!conn) return { success: false, error: 'Not connected to this server.', code: 'auth' };
  try {
    const r = await cloudClient.list(conn, relPath || '');
    return { success: true, path: r.path, entries: r.entries };
  } catch (e) {
    const msg = e && e.message ? e.message : String(e);
    // The auto-refresh poller needs to tell "server gone" from
    // "session dead" from "something else", without parsing toasts.
    const code = /Not signed in/i.test(msg) ? 'auth'
      : /certificate/i.test(msg) ? 'cert'
      : /Cannot reach the server|did not answer in time|ECONNREFUSED|ENOTFOUND|socket hang up/i.test(msg) ? 'unreachable'
      : 'other';
    return { success: false, error: msg, code };
  }
});

// ---------- Backup Client (Phase 1, 2026-12-03) — saved servers ----------
// Saved Backup servers. The mirror of the Cloud client records, in
// backup.json (never in the Cloud records) under ids 'bsrv-…', with
// passwords in the vault under 'backup-client:<id>'. No altHosts
// (no Map tab on the Backup client), no Credential Manager seeding,
// no WebDAV AuthForwardServerList — those are Cloud-only.
ipcMain.handle('backup-client-save', async (event, s) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const cfg = getBackupConfig();
    const host = String(s.host || '').trim();
    const port = parseInt(s.port, 10);
    if (!host) return { success: false, error: 'Server address is required.' };
    if (!port || port < 1 || port > 65535) return { success: false, error: 'Port must be between 1 and 65535.' };
    const id = s.id || ('bsrv-' + Date.now());
    // Same host + port + user is the same server: update it in place
    // instead of adding a duplicate row every time it is saved again.
    let i = cfg.clients.findIndex((c) => c.id === id);
    // A match BY ID is an edit of a record the user already trusted
    // (rename, password save, trust flow) — keeping its fingerprint
    // is legitimate. A match only by host+port+user dedupe is a fresh
    // add that happens to match: it must NOT inherit trust. NOTE: this
    // flag is read BEFORE the dedupe fallback below reassigns `i` —
    // after the fallback `i >= 0` is true for either kind of match.
    const matchedById = i >= 0;
    if (i < 0) i = cfg.clients.findIndex((c) => c.host === host && c.port === port && c.user === String(s.user || ''));
    const existing = i >= 0 ? cfg.clients[i] : null;
    // Keep the saved access mode when the caller did not send one
    // (e.g. the trust flow): a Tailscale or WireGuard server must
    // not silently become Local on re-save.
    const accessMode = s.accessMode ? backupAccessMode(s.accessMode)
      : (existing ? backupAccessMode(existing.accessMode) : 'local');
    const rec = { id, name: String(s.name || host), host, port, user: String(s.user || ''), fingerprint: s.fingerprint || null, certPem: s.certPem || null, accessMode };
    // Update-in-place keeps the pre-existing id — resolve it BEFORE
    // storing any secret, or the vault key would name a fresh id the
    // record is never stored under.
    if (i >= 0) rec.id = cfg.clients[i].id;
    // Keep a previously migrated/vault password marker, and a legacy
    // plaintext password, when no new password was sent.
    if (existing && existing.passwordInVault) rec.passwordInVault = true;
    if (existing && existing.password) rec.password = existing.password;
    let passwordNotSaved = false;
    let needsMasterKey = false;
    let needsUnlock = false;
    const newPassword = (s.password && String(s.password)) || '';
    if (newPassword) {
      if (vaultKey) {
        try {
          vault.storeSecret(app.getPath('userData'), vaultKey, 'backup-client:' + rec.id, newPassword);
          rec.passwordInVault = true;
          delete rec.password;
        } catch (e) { passwordNotSaved = true; needsUnlock = true; }
      } else {
        // No vault to store it in: save the server without the
        // password and let the renderer offer to create a master key.
        passwordNotSaved = true;
        if (!vault.vaultExists(app.getPath('userData'))) needsMasterKey = true; else needsUnlock = true;
      }
    }
    if (i >= 0) {
      // Inherit the fingerprint / pinned cert only when the save
      // matched BY ID (an edit of an already-trusted record). A
      // fresh add that only deduped by host+port+user stays
      // untrusted (fingerprint/certPem null) until the user
      // explicitly trusts it through Trust & connect — silently
      // reusing the old fingerprint would skip the first-trust
      // ceremony the user never saw for this add.
      if (matchedById) { if (!rec.fingerprint) rec.fingerprint = cfg.clients[i].fingerprint; if (!rec.certPem) rec.certPem = cfg.clients[i].certPem; }
      cfg.clients[i] = rec;
    }
    else cfg.clients.push(rec);
    saveBackupConfig();
    // Return the id the record is actually stored under: on an
    // update-in-place that is the pre-existing id, NOT the fresh
    // 'bsrv-…' id generated above — callers (connect) look the
    // record up by the returned id, and a wrong one made reconnects
    // fail with "Password needed" on every re-save.
    return { success: true, id: rec.id, passwordNotSaved, needsMasterKey, needsUnlock };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

ipcMain.handle('backup-client-forget-password', async (event, id) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const cfg = getBackupConfig();
  const rec = (cfg.clients || []).find((c) => c.id === id);
  if (!rec) return { success: false, error: 'Server not found.' };
  // Forget means disconnected: drop the live session exactly the
  // way backup-client-disconnect does (server logout + session
  // delete), so the user is actually signed out.
  const conn = backupSessions.get(id);
  if (conn) {
    try { await backupClient.logout(conn); } catch (e) { /* local drop is enough */ }
  }
  backupSessions.delete(id);
  rec.password = null;
  rec.passwordInVault = false;
  // Trust reset: the fingerprint and pinned cert belong to the saved
  // credentials. Forgetting them means the next connect starts from
  // scratch — nothing Trust-related shows for this server until the
  // user probes and trusts it again, which re-installs the cert on
  // the next connect (Trust & connect).
  rec.fingerprint = null;
  rec.certPem = null;
  try { if (vaultKey) vault.removeSecret(app.getPath('userData'), vaultKey, 'backup-client:' + id); } catch (e) {}
  saveBackupConfig();
  appendAppLog('info', '[Backup] Saved password forgotten for ' + (rec.name || rec.host) + ' — disconnected, trust cleared.');
  return { success: true };
});

ipcMain.handle('backup-client-remove', async (event, id) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const cfg = getBackupConfig();
  cfg.clients = cfg.clients.filter((c) => c.id !== id);
  backupSessions.delete(id);
  saveBackupConfig();
  return { success: true };
});

// First contact: read the presented certificate (nothing sensitive sent).
ipcMain.handle('backup-client-probe', async (event, host, port) => {
  try {
    const p = await backupClient.probeServer(String(host), parseInt(port, 10));
    return { success: true, fingerprint: p.fingerprint, certPem: p.certPem };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

ipcMain.handle('backup-client-connect', async (event, opts) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    // No password typed: use the one saved for this server, so a
    // reconnect is one click. A password the user types wins, and a
    // successful login with it remembers it for next time.
    const cfg = getBackupConfig();
    const rec = (cfg.clients || []).find((c) => c.id === opts.serverId);
    const password = (opts.password && String(opts.password)) || getBackupClientPassword(rec) || '';
    if (!password) return { success: false, error: 'Password needed — enter the password for user ' + (opts.user || '') + '.' };
    /* WireGuard mode: the tunnel has to be up first — a down tunnel
       fails fast here with a clear message instead of waiting out
       the 15s probe timeout. The renderer pre-checks the same way
       before probing an untrusted server. The SELECTED mode wins
       over the saved record: a new server has no record yet, and a
       record re-saved under another mode must not keep the old
       mode's pre-check (or skip the new one's). */
    const connMode = opts.accessMode ? backupAccessMode(opts.accessMode)
      : (rec ? backupAccessMode(rec.accessMode) : 'local');
    if (connMode === 'wireguard') {
      const check = await wgTunnelToPeerCheck(String(opts.host || '').trim(), 'Backup server');
      if (!check.ok) return { success: false, error: check.error };
    }
    /* Defense in depth (checkServerIdentity audit): the renderer is
       the trust gate, but a forged or buggy renderer call must not
       log in to a different certificate than the one the user
       trusted for this server. When a fingerprint is stored, the
       certificate the caller passes must hash to it — otherwise
       refuse before any password leaves this machine. A first trust
       has no stored fingerprint yet (the trust flow saves it before
       connecting), and a re-trust saves the new fingerprint first
       too, so a legitimate connect always matches. */
    if (rec && rec.fingerprint && opts.certPem) {
      let presentedFp = null;
      try { presentedFp = backupClient.fingerprintOfPem(String(opts.certPem)); } catch (e) { presentedFp = null; }
      if (!presentedFp || presentedFp !== rec.fingerprint) {
        return { success: false, error: 'The server certificate does not match the trusted fingerprint. Remove the server and add it again.' };
      }
    }
    const conn = await backupClient.login(opts.host, parseInt(opts.port, 10), opts.certPem, opts.user, password);
    // The login answer carries the Backup role (there is no /api/info
    // on the Backup app): keep it in the session with the password
    // that just authenticated (memory only, never written to disk).
    backupSessions.set(opts.serverId, Object.assign({}, conn, { user: conn.user, backupRole: conn.backupRole, password }));
    // A typed password that just authenticated is remembered for next
    // time — in the vault when it is unlocked. When there is no
    // master password yet it is NOT written to backup.json in plain
    // text; the renderer is told so it can offer to create one.
    let passwordNotSaved = false;
    let needsMasterKey = false;
    if (rec && opts.password && String(opts.password)) {
      if (vaultKey) {
        try {
          vault.storeSecret(app.getPath('userData'), vaultKey, 'backup-client:' + rec.id, String(opts.password));
          rec.passwordInVault = true;
          delete rec.password;
          saveBackupConfig();
        } catch (e) { passwordNotSaved = true; }
      } else {
        passwordNotSaved = true;
        if (!vault.vaultExists(app.getPath('userData'))) needsMasterKey = true;
      }
    }
    return { success: true, info: { user: conn.user, backupRole: conn.backupRole }, passwordNotSaved, needsMasterKey };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

ipcMain.handle('backup-client-disconnect', async (event, serverId) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const conn = backupSessions.get(serverId);
  if (conn) {
    try { await backupClient.logout(conn); } catch (e) { /* local drop is enough */ }
  }
  backupSessions.delete(serverId);
  return { success: true };
});

// ---------- TechVision Backup Client (Phase 1) — read-only fetch ----------
// One handler for the five read-only Backup sections (jobs, history,
// logs, running, drives). It uses the live BACKUP session for the
// server (own login, own pinned cert, own token) — a Backup Client
// connection is NOT a Cloud connection any more (Backup Separation,
// Phase 1). The server refuses reads for users without a Backup
// role, and an empty shape while the Master Password gate is locked.
ipcMain.handle('backup-client-fetch', async (event, serverId, section, arg) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const conn = backupSessions.get(serverId);
  if (!conn) return { success: false, error: 'Not connected to this server. Connect first.', code: 'auth' };
  const fetchers = {
    jobs: () => backupClient.backupJobs(conn),
    // Phase 3: history is capped server-side at 200 (the client
    // only ever shows 200) — the uncapped payload was the slowest
    // Backup Client fetch.
    history: () => backupClient.backupHistory(conn, 200),
    logs: () => backupClient.backupLogs(conn),
    running: () => backupClient.backupRunning(conn),
    drives: () => backupClient.backupDrives(conn),
    // Phase 3: notifications. `arg` is the last event id the
    // client has seen ('' = seed: recent events, no toast).
    notifications: () => backupClient.backupNotifications(conn, arg || ''),
  };
  const fetch = fetchers[String(section || '')];
  if (!fetch) return { success: false, error: 'Unknown section: ' + String(section || '') };
  try {
    const r = await fetch();
    return { success: true, data: r };
  } catch (e) {
    const msg = e && e.message ? e.message : String(e);
    const code = /no Backup permission/i.test(msg) ? 'nopermission'
      : /Not signed in/i.test(msg) ? 'auth'
      : /certificate/i.test(msg) ? 'cert'
      : /Cannot reach the server|did not answer in time|ECONNREFUSED|ENOTFOUND|socket hang up/i.test(msg) ? 'unreachable'
      : 'other';
    return { success: false, error: msg, code };
  }
});

// ---------- TechVision Backup Client (Phase 2) — write commands ----------
// One handler for every mutating Backup Client command. The server
// enforces the Backup role on each one (403 for a forbidden role,
// 409 for a stale edit, 501 for disk mutation on a non-Windows
// server) — the renderer only carries the command and shows the
// answer. A 409 from updateJob arrives as a normal result (with the
// current job), never as a throw, so the UI can show the conflict.
ipcMain.handle('backup-client-command', async (event, serverId, action, payload) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const conn = backupSessions.get(serverId);
  if (!conn) return { success: false, error: 'Not connected to this server. Connect first.', code: 'auth' };
  const p = (payload && typeof payload === 'object') ? payload : {};
  const commands = {
    explore: () => backupClient.backupExplore(conn, p.path || ''),
    getJob: () => backupClient.backupGetJob(conn, p.jobId),
    createJob: () => backupClient.backupCreateJob(conn, p.job || {}),
    updateJob: () => backupClient.backupUpdateJob(conn, p.jobId, p.job || {}),
    deleteJob: () => backupClient.backupDeleteJob(conn, p.jobId),
    runJob: () => backupClient.backupRunJob(conn, p.jobId),
    stopJob: () => backupClient.backupStopJob(conn, p.jobId),
    restoreJob: () => backupClient.backupRestoreJob(conn, p.jobId, p.destination),
    audit: () => backupClient.backupAudit(conn),
    disks: () => backupClient.backupDisks(conn),
    diskOp: () => backupClient.backupDiskOp(conn, p.op, p.body || {}),
  };
  const cmd = commands[String(action || '')];
  if (!cmd) return { success: false, error: 'Unknown command: ' + String(action || '') };
  try {
    const r = await cmd();
    if (r && r.conflict) return { success: false, conflict: true, error: r.error || 'This job was changed by someone else.', job: r.job || null, code: 'conflict' };
    return { success: true, data: r };
  } catch (e) {
    const msg = (e && e.serverMessage) || (e && e.message ? e.message : String(e));
    // Classify from the structured code the server sent, not from the
    // human sentence: backup-client puts the machine code in
    // e.message ('SERVER_LOCKED') and the whole body in e.data, while
    // e.serverMessage is the human sentence, which never contains
    // 'SERVER_LOCKED' — testing msg first always fell through to
    // 'other'. The message regex stays as a fallback.
    const code = (e && e.message === 'SERVER_LOCKED') || (e && e.data && e.data.error === 'SERVER_LOCKED') || /SERVER_LOCKED/i.test(msg) ? 'serverlocked'
      : /no Backup permission|may not/i.test(msg) ? 'nopermission'
      : /Not signed in/i.test(msg) ? 'auth'
      : /certificate/i.test(msg) ? 'cert'
      : /Cannot reach the server|did not answer in time|ECONNREFUSED|ENOTFOUND|socket hang up/i.test(msg) ? 'unreachable'
      : (e && e.status === 501) ? 'unsupported'
      : 'other';
    return { success: false, error: msg, code: code };
  }
});

ipcMain.handle('cloud-client-download', async (event, serverId, relPath, destDir) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const conn = cloudSessions.get(serverId);
  if (!conn) return { success: false, error: 'Not connected to this server.' };
  const dest = path.join(destDir, path.basename(relPath));
  try {
    const r = await cloudClient.download(conn, relPath, dest, (done, total) => {
      try {
        if (event.sender && !event.sender.isDestroyed()) {
          event.sender.send('cloud-progress', { kind: 'download', pct: total ? Math.min(99, 99 * done / total) : 0, done, total, name: path.basename(relPath) });
        }
      } catch (e) {}
    });
    return { success: true, dest, size: r.size };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

ipcMain.handle('cloud-client-upload', async (event, serverId, localPath, remoteDir) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const conn = cloudSessions.get(serverId);
  if (!conn) return { success: false, error: 'Not connected to this server.' };
  try {
    const r = await cloudClient.upload(conn, localPath, remoteDir || '', (sent, total) => {
      try {
        if (event.sender && !event.sender.isDestroyed()) {
          event.sender.send('cloud-progress', { kind: 'upload', pct: total ? Math.min(99, 99 * sent / total) : 0, done: sent, total, name: path.basename(localPath) });
        }
      } catch (e) {}
    });
    return { success: true, name: r.name };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

ipcMain.handle('cloud-client-mkdir', async (event, serverId, relPath) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const conn = cloudSessions.get(serverId);
  if (!conn) return { success: false, error: 'Not connected to this server.' };
  try { await cloudClient.mkdir(conn, relPath); return { success: true }; }
  catch (e) { return { success: false, error: e && e.message ? e.message : String(e) }; }
});

ipcMain.handle('cloud-client-delete', async (event, serverId, relPath) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const conn = cloudSessions.get(serverId);
  if (!conn) return { success: false, error: 'Not connected to this server.' };
  try { await cloudClient.remove(conn, relPath); return { success: true }; }
  catch (e) { return { success: false, error: e && e.message ? e.message : String(e) }; }
});

ipcMain.handle('cloud-client-rename', async (event, serverId, from, to) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const conn = cloudSessions.get(serverId);
  if (!conn) return { success: false, error: 'Not connected to this server.' };
  try { await cloudClient.rename(conn, from, to); return { success: true }; }
  catch (e) { return { success: false, error: e && e.message ? e.message : String(e) }; }
});

ipcMain.handle('cloud-client-copy', async (event, serverId, from, to) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const conn = cloudSessions.get(serverId);
  if (!conn) return { success: false, error: 'Not connected to this server.' };
  try { await cloudClient.copy(conn, from, to); return { success: true }; }
  catch (e) { return { success: false, error: e && e.message ? e.message : String(e) }; }
});

// Files the user copied in Windows Explorer: the clipboard holds them
// as a "FileNameW" list of local paths. The renderer asks for that list
// when pasting, so a copy in Explorer can land on the server.
ipcMain.handle('cloud-clipboard-files', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return [];
  try {
    const buf = require('electron').clipboard.readBuffer('FileNameW');
    return cloudClient.parseClipboardFiles(buf);
  } catch (e) { return []; }
});

// Upload local paths (files and folders) into a remote folder — the
// other half of pasting from Windows Explorer.
ipcMain.handle('cloud-client-upload-files', async (event, serverId, localPaths, remoteDir) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const conn = cloudSessions.get(serverId);
  if (!conn) return { success: false, error: 'Not connected to this server.' };
  try {
    const r = await cloudClient.uploadPaths(conn, localPaths || [], remoteDir || '', (name, sent, total) => {
      try {
        if (event.sender && !event.sender.isDestroyed()) {
          event.sender.send('cloud-progress', { kind: 'upload', pct: total ? Math.min(99, 99 * sent / total) : 0, done: sent, total, name });
        }
      } catch (e) {}
    });
    return { success: true, uploaded: r.uploaded, failed: r.failed || [] };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

// Open a server file with the app Windows would use for it: download a
// copy into the temp folder and hand it to the OS (music plays, pictures
// open). The copy is then WATCHED while the app is open: edits save
// back to the same server path (temp + save-back). Programs (.exe and
// friends) never come through here — the renderer blocks them, and
// this guard stops any other caller too: a game is a whole folder of
// files, and one temp file can never run it.
const CLOUD_PROGRAM_EXTS = new Set(['exe', 'msi', 'bat', 'cmd', 'com', 'scr']);
ipcMain.handle('cloud-client-open', async (event, serverId, relPath) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const conn = cloudSessions.get(serverId);
  if (!conn) return { success: false, error: 'Not connected to this server.' };
  const openExt = String(path.basename(relPath || '')).split('.').pop().toLowerCase();
  if (CLOUD_PROGRAM_EXTS.has(openExt)) return { success: false, error: 'program-needs-drive' };
  const tmpRoot = path.join(os.tmpdir(), 'TechVision-Cloud');
  try { fs.mkdirSync(tmpRoot, { recursive: true }); } catch (e) {}
  // Best-effort cleanup of opened copies older than 7 days, so the temp
  // folder does not grow forever. Never fails the open.
  try {
    const cutoff = Date.now() - 7 * 24 * 3600 * 1000;
    for (const f of fs.readdirSync(tmpRoot)) {
      try {
        const p = path.join(tmpRoot, f);
        const st = fs.statSync(p);
        if (st.isFile() && st.mtimeMs < cutoff) fs.unlinkSync(p);
      } catch (e) {}
    }
  } catch (e) {}
  // The tag keeps two same-named files from different server folders
  // from overwriting each other in the temp folder.
  const tag = require('crypto').createHash('sha1').update(String(relPath)).digest('hex').slice(0, 8);
  const dest = path.join(tmpRoot, tag + '-' + path.basename(relPath));
  try {
    await cloudClient.download(conn, relPath, dest, (done, total) => {
      try {
        if (event.sender && !event.sender.isDestroyed()) {
          event.sender.send('cloud-progress', { kind: 'download', pct: total ? Math.min(99, 99 * done / total) : 0, done, total, name: path.basename(relPath) });
        }
      } catch (e) {}
    });
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
  const err = await require('electron').shell.openPath(dest);
  if (err) return { success: false, error: 'Downloaded to ' + dest + ' but Windows could not open it: ' + err, dest };
  // Temp + save-back: snapshot the server copy now, then watch the
  // temp copy. A later edit uploads back silently; a server-side
  // change since the download blocks the overwrite instead.
  try {
    const snap = await cloudSavebackSnapshot(serverId, relPath);
    if (snap) cloudSaveback.watch(serverId, relPath, dest, snap);
  } catch (e) {}
  return { success: true, dest, mode: 'temp' };
});

// ---------- TechVision Cloud — Map network drive ----------
ipcMain.handle('cloud-mapdrive-status', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { locked: true, success: false, error: 'GATE_LOCKED', mappings: [], freeLetters: [], elevated: null };
  try {
    const state = getMapdriveState();
    const cfg = getCloudConfig();
    const free = await cloudMapDrive.listFreeLetters();
    // Whether the app itself runs elevated: the mapping belongs to
    // the session the app runs in, so the panel says which one.
    let elevated = null;
    try { const el = await cloudMapDrive.isElevated(); if (el && el.success) elevated = !!el.elevated; } catch (e) {}
    const out = [];
    for (const m of state.mappings) {
      const rec = cfg.clients.find((c) => c.id === m.serverId);
      let status = 'not-mapped';
      let error = null;
      let remote = null;
      if (!rec) { status = 'error'; error = 'This server was removed from the Client tab.'; }
      else if (!getClientPassword(rec)) { status = 'password-needed'; }
      else {
        const st = await cloudMapDrive.getDriveStatus(m.letter);
        if (st.success && st.mapped) {
          // Windows reports the remote as \\host@SSL@port\dav, never
          // as the https URL — compare with remoteMatchesDav, or the
          // app keeps saying "Not mapped" about its own mapping.
          status = cloudMapDrive.remoteMatchesDav(st.remote, m.host, m.port) ? 'mapped' : 'not-mapped';
          remote = st.remote || null;
        } else if (!st.success) { status = 'error'; error = st.error; }
      }
      out.push({
        serverId: m.serverId, letter: m.letter, host: m.host, port: m.port, user: m.user,
        reconnect: !!m.reconnect, status, error, remote,
        name: rec ? rec.name : m.serverId, hasPassword: !!(rec && getClientPassword(rec)),
        // Whether the Client tab is connected to this server RIGHT
        // NOW: the Map panel shows a mapped-but-disconnected drive
        // as "still there, connect again to use it" instead of
        // flipping to "Not mapped" when the session drops.
        connected: cloudSessions.has(m.serverId),
      });
    }
    return { success: true, mappings: out, freeLetters: free.success ? free.letters : [], elevated };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

ipcMain.handle('cloud-mapdrive-map', async (event, serverId, letter, reconnect) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const cfg = getCloudConfig();
    const rec = cfg.clients.find((c) => c.id === serverId);
    if (!rec) return { success: false, error: 'Server not found.' };
    // Client-connection guard (the user asked for this, 2026-11-27):
    // never attempt a mapping when the Client is not connected to
    // THIS server. A live session proves the server answers, the
    // password is right and the certificate is the pinned one —
    // without it, `net use` fails with a cryptic error (e.g. 1244)
    // for a problem the Client tab would have shown plainly. The
    // renderer answers 'not-connected' with a message and a jump to
    // the Client tab. (Startup auto-reconnect is separate and keeps
    // working without a session — see reconnectMapDrives.)
    if (!cloudSessions.get(serverId)) return { success: false, error: 'not-connected' };
    if (!getClientPassword(rec)) return { success: false, error: 'password-needed' };
    const l = String(letter || '').toUpperCase();
    if (!/^[A-Z]$/.test(l)) return { success: false, error: 'Pick a drive letter (A–Z).' };
    const state = getMapdriveState();
    // One server per letter, one mapping per server: disconnect the
    // old letter (or the old mapping on this letter) first.
    const sameLetter = state.mappings.find((m) => m.letter === l && m.serverId !== serverId);
    if (sameLetter) {
      await cloudMapDrive.unmapDrive(l);
      state.mappings = state.mappings.filter((m) => m.serverId !== sameLetter.serverId);
    }
    const sameServer = state.mappings.find((m) => m.serverId === serverId);
    if (sameServer && sameServer.letter !== l) await cloudMapDrive.unmapDrive(sameServer.letter);
    // Certificate trust (once per server, admin): the saved record
    // holds certPem from the probe/trust flow. The fingerprint must
    // match the saved record before anything is installed — never
    // install any other certificate. Timings are kept for the Map
    // trace: a failed Map logs the cert steps too (certutil -store
    // Root can be slow), so the Full log shows the whole attempt.
    const mapPreTrace = [];
    if (rec.certPem) {
      const fp = cloudServerMod.fingerprintOfCertPem(rec.certPem);
      if (rec.fingerprint && rec.fingerprint !== fp) {
        return { success: false, error: 'The saved certificate does not match this server. Remove the server in the Client tab and add it again.' };
      }
      const tCert0 = Date.now();
      const trusted = await cloudMapDrive.isCertTrusted(rec.certPem);
      mapPreTrace.push('cert check: ' + (trusted.success ? (trusted.trusted ? 'trusted' : 'not trusted yet') : 'FAILED — ' + (trusted.error || '')) + ' in ' + (Date.now() - tCert0) + 'ms');
      if (!trusted.success) return { success: false, error: trusted.error };
      if (!trusted.trusted) {
        const tInst0 = Date.now();
        const inst = await cloudMapDrive.installCert(rec.certPem);
        mapPreTrace.push('cert install: ' + (inst.success ? 'ok' : 'FAILED — ' + (inst.error || '')) + ' in ' + (Date.now() - tInst0) + 'ms');
        if (!inst.success) return { success: false, declined: !!inst.declined, error: inst.error };
      }
    } else {
      // No trusted certificate saved for this server at all: the
      // install step used to be skipped silently here and `net use`
      // then failed with System error 1244. Say so plainly instead
      // — connecting once in the Client tab trusts the certificate
      // and saves it. (Unreachable from the Map button itself now
      // that the connection guard above requires a live session,
      // which implies a trusted certificate — kept as a loud guard
      // for direct IPC callers.)
      return { success: false, error: 'This server has no trusted certificate saved yet — connect once in the Client tab first (it trusts the certificate), then map the drive.' };
    }
    // Windows hostname validation: `net use` only sends the login
    // when the certificate covers the mapped host (IP SAN for an IP,
    // DNS SAN for a name). A certificate issued before this address
    // existed on the server (e.g. Tailscale came up after the server
    // first started) never gains the SAN — certNeedsRegen
    // deliberately does not churn on interface changes — so check
    // here and fail with the actual cause instead of letting
    // `net use` answer with System error 1244. (null = host form
    // this check cannot judge, e.g. IPv6: proceed as before.)
    const covers = cloudServerMod.certCoversHost(rec.certPem, rec.host);
    if (covers === false) {
      return { success: false, error: 'The server certificate does not cover this address (' + rec.host + '). It was issued before this address existed on the server — restart the Cloud server on the server machine so it issues a new certificate covering it, then connect again in the Client tab (Trust & connect) and map the drive.' };
    }
    // Refresh the alternate addresses from the LIVE session before
    // mapping (2026-11-28: the saved list can be empty or stale — a
    // record re-saved after its connect lost it, or the server's
    // addresses changed since). The session is the source of truth;
    // a failed refresh keeps the saved list. refreshAltHosts also
    // derives the server's Tailscale MagicDNS name locally and logs
    // when there is no alternate at all (a later 1219 with nothing
    // to retry under must be diagnosable from the Full log).
    try {
      const live = cloudSessions.get(serverId);
      if (live) {
        const liveInfo = await cloudClient.info(live);
        await refreshAltHosts(rec, liveInfo && liveInfo.addrs);
      } else if (!Array.isArray(rec.altHosts) || !rec.altHosts.length) {
        appendAppLog('warn', '[Cloud] Map ' + rec.host + ': no live session to refresh alternate addresses from, and none are saved — a second user mapping will fail with Windows error 1219.');
      }
    } catch (e) { /* saved altHosts stand */ }
    // Alternate addresses for the same server (saved at connect time
    // from /api/info): when a second user maps the same host, Windows
    // refuses with error 1219 — one credential set per server NAME
    // per logon session. mapDrive retries under another address for
    // the same physical server, skipping any the cert does not cover.
    const altHosts = Array.isArray(rec.altHosts) ? rec.altHosts.filter((h) => h && String(h).toLowerCase() !== String(rec.host).toLowerCase()) : [];
    // Stale-credential check (2026-11-28): when the letter is already
    // mapped to this server, mapDrive verifies the mapping with the
    // CURRENT saved password (a DAV PROPFIND — the exact credential
    // path the redirector uses) and drops + re-creates it on 401
    // instead of silently reusing a dead mapping that locks the IP.
    const mapped = await cloudMapDrive.mapDrive({ letter: l, host: rec.host, port: rec.port, user: rec.user, password: getClientPassword(rec), altHosts, coversHost: (h) => cloudServerMod.certCoversHost(rec.certPem, h), verifyCredentials: () => davProbeCredentials(rec.host, rec.port, rec.certPem, rec.user, getClientPassword(rec)) });
    if (!mapped.success) {
      // A failed Map MUST leave a trace in the app log: before this
      // change the failure path logged nothing, so the Full log had
      // no record of a Map that failed at all. The trace (cert
      // steps, WebClient, net use exit code + output, verification
      // attempts, timings) is what reveals the real cause on the
      // device — the password is never in it (scrubbed in mapDrive).
      appendAppLog('error', '[Cloud] Map failed: ' + rec.host + ':' + rec.port + ' as drive ' + l + ': ' + (mapped.error || ''));
      for (const line of mapPreTrace) appendAppLog('error', '[Cloud] Map trace ' + l + ': ' + line);
      if (Array.isArray(mapped.trace)) for (const line of mapped.trace) appendAppLog('error', '[Cloud] Map trace ' + l + ': ' + line);
      return { success: false, error: mapped.error };
    }
    // mapDrive verifies the drive exists in this session before
    // reporting success, so this record means a real, visible drive.
    state.mappings = state.mappings.filter((m) => m.serverId !== serverId && m.letter !== l);
    state.mappings.push({ serverId, letter: l, host: mapped.host || rec.host, port: rec.port, user: rec.user, reconnect: !!reconnect });
    saveMapdriveState(state);
    appendAppLog('info', '[Cloud] Mapped ' + (mapped.host || rec.host) + ':' + rec.port + ' as drive ' + l + ':' + (mapped.viaAltHost ? ' (via alternate address ' + mapped.host + ')' : ''));
    // Seed the credentials now, automatically and without asking:
    // a mapped drive never prompts (the redirector uses the `net
    // use` login), and a direct open of the same server afterwards
    // finds the login already stored. Best-effort — a failure never
    // blocks the mapping.
    try { await seedCloudCredentialsForOpen(serverId, rec); } catch (e) {}
    return { success: true, letter: l, host: mapped.host || rec.host, viaAltHost: !!mapped.viaAltHost };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

ipcMain.handle('cloud-mapdrive-disconnect', async (event, serverId) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const state = getMapdriveState();
    const m = state.mappings.find((x) => x.serverId === serverId);
    if (!m) return { success: true, alreadyGone: true };
    const r = await cloudMapDrive.unmapDrive(m.letter);
    state.mappings = state.mappings.filter((x) => x.serverId !== serverId);
    saveMapdriveState(state);
    if (!r.success) return { success: false, error: r.error };
    return { success: true, letter: m.letter };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

ipcMain.handle('cloud-mapdrive-open-explorer', async (event, letter) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    return await cloudMapDrive.openExplorer(letter);
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

// Open a file straight from the mapped drive: no download, no temp
// copy. The path is joined onto the letter in cloud-mapdrive.js and
// proven to stay under the letter root.
ipcMain.handle('cloud-mapdrive-open-mapped', async (event, serverId, relPath) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const state = getMapdriveState();
    const m = state.mappings.find((x) => x.serverId === serverId);
    if (!m) return { success: false, error: 'not-mapped' };
    const joined = cloudMapDrive.mappedPathFor(m.letter, relPath);
    if (!joined.success) return { success: false, error: joined.error };
    // Six-decisions #2: a mapped-drive open skipped the open-time
    // credential seed the direct (Office/media) opens do, so a stale
    // stored login made the redirector answer 401/429 and the exists
    // check below reported "File not found". Seed first, best-effort,
    // before anything touches the drive — the same call as
    // cloud-media-open / cloud-office-open, so a fresh password from
    // the live session replaces the stale stored one and the open
    // proceeds. A failure never blocks the open.
    try {
      const cfg = getCloudConfig();
      const rec = (cfg.clients || []).find((c) => c.id === serverId);
      if (rec) await seedCloudCredentialsForOpen(serverId, rec);
    } catch (e) {}
    const st = await cloudMapDrive.getDriveStatus(m.letter);
    if (!st.success || !st.mapped) return { success: false, error: 'not-mapped' };
    if (st.remote && !cloudMapDrive.remoteMatchesDav(st.remote, m.host, m.port)) return { success: false, error: 'not-mapped' };
    let exists = false;
    try { exists = fs.existsSync(joined.path); } catch (e) {}
    if (!exists) return { success: false, error: 'File not found on the mapped drive.' };
    const err = await require('electron').shell.openPath(joined.path);
    if (err) return { success: false, error: 'Windows could not open it: ' + err };
    return { success: true, path: joined.path };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

// Open mode (browser toolbar): how a double-click opens a file.
// 'direct' = mapped drive, then Office direct, then temp + save-back;
// 'temp' = always temp + save-back. Persisted in cloud.json.
ipcMain.handle('cloud-set-open-mode', async (event, mode) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const m = mode === 'temp' ? 'temp' : 'direct';
    const cfg = getCloudConfig();
    cfg.openMode = m;
    saveCloudConfig();
    return { success: true, openMode: m };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

// Open an Office document straight from the server: ms-word:ofe|u|
// (and friends) hand the WebDAV URL to Word/Excel/PowerPoint, which
// opens it read-write with no temp copy; saves go back through
// WebDAV. The server cert must be trusted first — the same one-time
// install as the Map network tab (admin once); a decline falls
// through to the temp open (the renderer tries the next method).
// Returns { success: false } on any failure so the caller can fall
// through silently — only the temp path shows an error to the user.
// Round 2 #14: seed the Cloud credentials for an Office/media open
// so no login prompt appears. The password comes from the live
// session first (it is the one that just authenticated) and the
// saved record second — a connected session may have no stored
// password (e.g. after "Forget password"), and seeding with nothing
// used to fail silently and leave Office prompting. The result is
// LOGGED, never swallowed: a silent seed failure used to look
// exactly like "the prompt is unavoidable". Best-effort: a failure
// never blocks the open — Office then prompts once and Windows can
// remember it. Never throws.
async function seedCloudCredentialsForOpen(serverId, rec) {
  try {
    const conn = cloudSessions.get(serverId);
    const user = (conn && conn.user) || rec.user;
    const password = (conn && conn.password) || getClientPassword(rec);
    if (!user || !password) {
      console.log(`[Cloud] No saved password for ${rec.host} — Office/media will prompt for the Cloud login once.`);
      appendAppLog('warn', `[Cloud] Opening a file on ${rec.host} without a saved password — Windows will ask for the Cloud login.`);
      return { success: false, error: 'No password saved for this server.' };
    }
    const r = await cloudMapDrive.seedCredentials(rec.host, rec.port, user, password);
    if (r.success) console.log(`[Cloud] Credentials seeded for ${rec.host}:${rec.port} (${r.seeded || '?'} targets).`);
    else {
      console.log(`[Cloud] Credential seeding failed for ${rec.host}:${rec.port}: ${r.error}`);
      appendAppLog('warn', `[Cloud] Could not store the login for ${rec.host} in Windows Credential Manager (${r.error || 'unknown error'}) — Office may ask for the Cloud user and password.`);
    }
    // Local Intranet zone (2026-11-28): a saved login is only used
    // silently for Intranet-zone sites, and this server's address
    // (a Tailscale IP, not on the LAN) is an Internet site by
    // default — register the server's addresses so Office stops
    // prompting on every open. HKCU, no elevation, idempotent;
    // a failure never blocks the open.
    try {
      const z = await cloudMapDrive.ensureIntranetZone(cloudMapDrive.zoneHostsFor(rec));
      if (z.success) console.log(`[Cloud] Intranet zone ensured for ${rec.host}.`);
      else appendAppLog('warn', `[Cloud] Could not register ${rec.host} in the Local Intranet zone — Office may still ask for the Cloud login.`);
    } catch (e) {}
    return r;
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
}

// App-owned credential prompt (2026-11-28): check a typed user name +
// password against the Cloud server WITHOUT creating a session and
// WITHOUT opening anything. A DAV PROPFIND on /dav/ with HTTP Basic
// auth exercises the exact credential path the players and Office
// use, pinned to the record's certificate — or, when the record's
// trust was cleared by Forget, to the live session's certificate
// (the session was connected with that pin, so it is the same
// server). The password travels only in the Authorization header
// over pinned TLS — never in the URL, never in a log line. 2xx = the
// credentials are right; 401 = wrong user name or password; 429 =
// locked out after too many failures.
function davProbeCredentials(host, port, certPem, user, password) {
  return new Promise((resolve) => {
    if (!certPem) return resolve({ error: 'No trusted certificate for this server.' });
    // Exact SHA-256 fingerprint pinning (2026-12-01), same design as
    // cloud-client.js: rejectUnauthorized:false skips chain
    // verification (a self-signed leaf can never verify as its own
    // trust anchor under Electron's Node); the peer fingerprint is
    // verified at the TLS handshake (pin guard below, before any
    // request bytes are sent) and again in the response handler.
    // Hostname check stays off: access is by IP. Cert-agnostic:
    // leaf and CA certs both pass when the fingerprint matches.
    let expectedFp = null;
    try {
      const fp = cloudServerMod.fingerprintOfCertPem(certPem);
      if (typeof fp === 'string' && /^[0-9a-f]{64}$/.test(fp)) expectedFp = fp;
    } catch (e) { expectedFp = null; }
    const peerMatches = (sock) => {
      if (!expectedFp) return false;
      let cert = null;
      try { cert = sock && sock.getPeerCertificate ? sock.getPeerCertificate(true) : null; } catch (e) { return false; }
      if (!cert || !cert.raw) return false;
      try { return require('crypto').createHash('sha256').update(cert.raw).digest('hex') === expectedFp; } catch (e) { return false; }
    };
    let req;
    try {
      req = https.request({
        host, port, path: '/dav/', method: 'PROPFIND',
        rejectUnauthorized: false, checkServerIdentity: () => undefined,
        headers: {
          Authorization: 'Basic ' + Buffer.from(String(user) + ':' + String(password)).toString('base64'),
          Depth: '0',
        },
        timeout: 15000,
      }, (res) => {
        // Pin layer two: never trust a status from an untrusted cert.
        if (!peerMatches(res.socket)) {
          try { req.destroy(new Error('The server certificate does not match the trusted one.')); } catch (e) {}
          return resolve({ error: 'The server certificate could not be verified.' });
        }
        res.resume();
        resolve({ status: res.statusCode });
      });
    } catch (e) { return resolve({ error: e && e.message ? e.message : String(e) }); }
    // Pin layer one (handshake-time): destroy before Node flushes
    // the request — the Authorization header must never reach an
    // untrusted cert. (checkServerIdentity cannot do this job: with
    // rejectUnauthorized:false Node never calls it.)
    try {
      const guard = (sock) => {
        if (!sock) return;
        const check = () => {
          if (peerMatches(sock)) return;
          try { req.destroy(new Error('The server certificate does not match the trusted one.')); } catch (e) {}
          try { if (sock.destroy) sock.destroy(); } catch (e) {}
        };
        if (sock.connecting === false) check();
        else if (typeof sock.once === 'function') sock.once('secureConnect', check);
      };
      if (req.socket) guard(req.socket);
      else req.on('socket', guard);
    } catch (e) {}
    req.on('timeout', () => { try { req.destroy(); } catch (e) {} resolve({ error: 'The server did not answer in time.' }); });
    req.on('error', (e) => {
      const msg = e && e.message ? e.message : String(e);
      if (e && e.code === 'ECONNREFUSED') return resolve({ error: 'Cannot reach the server at ' + host + ':' + port + '.' });
      if (/certificate/i.test(msg)) return resolve({ error: 'The server certificate could not be verified.' });
      resolve({ error: msg });
    });
    req.end();
  });
}

ipcMain.handle('cloud-open-verify-password', async (event, serverId, user, password) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const cfg = getCloudConfig();
    const rec = (cfg.clients || []).find((c) => c.id === serverId);
    if (!rec) return { ok: false, code: 'no-server', error: 'Server not found.' };
    const u = String(user || '').trim();
    const pw = String(password || '');
    if (!u || !pw) return { ok: false, code: 'missing', error: 'Enter the user name and password.' };
    // Pin to the record's certificate; when Forget cleared the
    // record's trust, fall back to the live session's pin (the
    // session was connected with it). Without either, the window
    // could never verify — the probe refuses instead of guessing.
    const liveConn = cloudSessions.get(serverId);
    const pinPem = rec.certPem || (liveConn && liveConn.certPem) || null;
    const probe = await davProbeCredentials(rec.host, rec.port, pinPem, u, pw);
    if (probe.status === 401) return { ok: false, code: 'wrong-password', error: 'Wrong user name or password. Try again.' };
    if (probe.status === 429) return { ok: false, code: 'locked', error: 'Too many failed logins. Try again later.' };
    if (probe.error) return { ok: false, code: 'unreachable', error: probe.error };
    if (probe.status >= 200 && probe.status < 300) {
      // Verified: the live session now uses these credentials, the
      // server stops prompting for this server this session, and
      // players get the login seeded so they open without asking.
      const conn = cloudSessions.get(serverId);
      if (conn) cloudSessions.set(serverId, Object.assign({}, conn, { user: u, password: pw }));
      openCredResolved.add(serverId);
      // The credentials were entered and verified: the "prompt on
      // next open" request from Forget is satisfied — never ask again
      // for this server (until another Forget).
      promptOnNextOpen.delete(serverId);
      try { await cloudMapDrive.seedCredentials(rec.host, rec.port, u, pw); } catch (e) {}
      // Same seeding moment as a connect: register the server in
      // the Local Intranet zone so Office stops prompting.
      try { await cloudMapDrive.ensureIntranetZone(cloudMapDrive.zoneHostsFor(rec)); } catch (e) {}
      return { ok: true };
    }
    return { ok: false, code: 'unreachable', error: 'Server error ' + probe.status + '.' };
  } catch (e) {
    return { ok: false, code: 'unreachable', error: e && e.message ? e.message : String(e) };
  }
});

ipcMain.handle('cloud-office-open', async (event, serverId, relPath) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const conn = cloudSessions.get(serverId);
    if (!conn) return { success: false, error: 'Not connected to this server.' };
    const cfg = getCloudConfig();
    const rec = (cfg.clients || []).find((c) => c.id === serverId);
    if (!rec) return { success: false, error: 'Server not found.' };
    // App-owned credential prompt (2026-11-28): a direct open with
    // no SAVED password must not reach the browser/Office prompt.
    // The renderer shows the app's own window instead; this handler
    // reports the need and opens nothing. Mapped-drive opens never
    // call this handler, so they never prompt. A "prompt on next
    // open" flag (set by Forget) asks for the window even when a
    // password IS saved — the connect-time auto-save must not
    // silently satisfy the gate.
    if ((!getClientPassword(rec) || promptOnNextOpen.has(serverId)) && !openCredResolved.has(serverId)) {
      return { success: false, code: 'password-needed', user: rec.user };
    }
    const uri = cloudMapDrive.officeUriFor(rec.host, rec.port, relPath);
    if (!uri) return { success: false, error: 'not-office' };
    if (rec.certPem) {
      const fp = cloudServerMod.fingerprintOfCertPem(rec.certPem);
      if (rec.fingerprint && rec.fingerprint !== fp) {
        return { success: false, error: 'The saved certificate does not match this server. Remove the server in the Client tab and add it again.' };
      }
      const trusted = await cloudMapDrive.isCertTrusted(rec.certPem);
      if (!trusted.success) return { success: false, error: trusted.error };
      if (!trusted.trusted) {
        const inst = await cloudMapDrive.installCert(rec.certPem);
        if (!inst.success) return { success: false, declined: !!inst.declined, error: inst.error };
      }
    }
    // Seed the credentials so Office does not prompt for a login
    // (round 2 #14: generic URL targets + session-password fallback,
    // result logged — see seedCloudCredentialsForOpen).
    await seedCloudCredentialsForOpen(serverId, rec);
    const err = await require('electron').shell.openExternal(uri);
    if (err) return { success: false, error: String(err) };
    return { success: true, mode: 'direct' };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

// Media in direct mode (round 2 #11): same shape as the Office open
// above — the default player streams the WebDAV URL with Range
// requests, so a video starts playing without downloading first.
// Cert trust + credential seeding are identical to Office: the
// player must trust the server cert, and must not be asked for a
// login it cannot answer. A player failure returns code
// 'player-failed' so the caller shows the real reason in the app
// instead of falling through to temp or the browser; other failures
// (not connected, cert declined) still fall through to temp. The
// built URL is returned even on failure (the sandbox has no player,
// so the Windows-only cert step blocks the open there — the
// caller/driver can still assert the exact URL).
// --- Cloud playlist (.m3u) ---
// Opening one file from the Cloud page used to hand the player a
// single proxy URL, so the player showed one file and no playlist —
// unlike a mapped drive, where the player sees the whole folder.
// Now the app builds a .m3u for the file + its media siblings in the
// same folder (the same /api/list the Cloud page itself uses), each
// entry a proxy URL with its real name, and opens the .m3u instead.
// A player starts a playlist at its FIRST entry, so the opened file
// goes first and the remaining siblings follow in listing order —
// that matches the mapped drive, where double-clicking a file starts
// that file. Any failure (no siblings, listing failed, a mint
// failed) falls back to the single URL, exactly as before.
// The playlist is capped by the proxy's token table (MAX_TOKENS =
// 256 in cloud-media-proxy.js — this number must stay below it):
// a playlist mints one token per entry as a single generation, and
// the proxy revokes the previous generation first, so a new playlist
// never truncates for lack of room and a later open never evicts a
// live entry of the loaded playlist (2026-11-28: with the old 64
// cap, every open after the first evicted the oldest token — a live
// playlist entry — and PotPlayer reported "file not found" for
// 002.mp3 after two further opens). 200 covers a 100-file folder
// twice over and still leaves 56 table slots for direct-mode opens.
const PLAYLIST_MAX_ENTRIES = 200;
const PLAYLIST_TMP_PREFIX = 'techvision-playlist-';

function playlistTmpPath() {
  const rand = require('crypto').randomBytes(6).toString('hex');
  return path.join(os.tmpdir(), PLAYLIST_TMP_PREFIX + Date.now().toString(36) + '-' + rand + '.m3u');
}

// Best-effort removal of playlist files from earlier opens (never the
// one just written). A failure here must never block the open.
function cleanupStalePlaylists(keepPath) {
  try {
    const dir = os.tmpdir();
    for (const name of fs.readdirSync(dir)) {
      if (!name.startsWith(PLAYLIST_TMP_PREFIX) || !name.endsWith('.m3u')) continue;
      const p = path.join(dir, name);
      if (keepPath && p === keepPath) continue;
      try { fs.unlinkSync(p); } catch (e) {}
    }
  } catch (e) {}
}

// Build the .m3u for a Cloud media open. Returns the .m3u path, or
// null when no playlist applies (the caller then opens the single
// proxy URL). The file carries only proxy URLs — one-time tokens, no
// passwords — and #EXTINF titles with the real filenames.
async function buildCloudPlaylist(serverId, conn, rec, relPath) {
  try {
    const dir = String(relPath || '').split('/').slice(0, -1).join('/');
    const r = await cloudClient.list(conn, dir);
    const entries = (r && r.entries) || [];
    const rels = [];
    for (const e of entries) {
      if (!e || e.isDir || !e.name) continue;
      const rel = (dir ? dir + '/' : '') + e.name;
      if (!cloudMapDrive.mediaUrlFor(rec.host, rec.port, rel)) continue;
      rels.push(rel);
    }
    const at = rels.indexOf(relPath);
    if (rels.length < 2 || at < 0) return null;
    // Opened file first, then the following siblings in listing
    // order, wrapping to the top of the folder when the cap is hit.
    const ordered = [];
    for (let i = 0; i < rels.length && ordered.length < PLAYLIST_MAX_ENTRIES; i++) ordered.push(rels[(at + i) % rels.length]);
    if (ordered.length < 2) return null;
    // Mint the whole playlist as one generation: the proxy revokes
    // the previous generation first, so the new playlist always fits
    // and later opens can never evict one of its entries (see
    // mintBatch). Any failure (no mintBatch, a mint failed) means no
    // playlist at all — the caller falls back to the single URL.
    if (!mediaProxy || typeof mediaProxy.mintBatch !== 'function') return null;
    const urls = await mediaProxy.mintBatch(serverId, ordered);
    if (!urls || urls.length !== ordered.length) return null;
    const lines = ['#EXTM3U'];
    for (let i = 0; i < ordered.length; i++) {
      lines.push('#EXTINF:-1,' + ordered[i].split('/').pop().replace(/[\r\n]/g, ' '), urls[i]);
    }
    const p = playlistTmpPath();
    // UTF-8 BOM + CRLF: Windows players (PotPlayer) read Arabic
    // titles correctly only from a BOM-marked .m3u.
    fs.writeFileSync(p, '\uFEFF' + lines.join('\r\n') + '\r\n', 'utf8');
    cleanupStalePlaylists(p);
    return p;
  } catch (e) { return null; }
}

ipcMain.handle('cloud-media-open', async (event, serverId, relPath) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const conn = cloudSessions.get(serverId);
    if (!conn) return { success: false, error: 'Not connected to this server.' };
    const cfg = getCloudConfig();
    const rec = (cfg.clients || []).find((c) => c.id === serverId);
    if (!rec) return { success: false, error: 'Server not found.' };
    // App-owned credential prompt (2026-11-28): see cloud-office-open.
    // A "prompt on next open" flag (set by Forget) forces the window
    // even when a password is saved.
    if ((!getClientPassword(rec) || promptOnNextOpen.has(serverId)) && !openCredResolved.has(serverId)) {
      return { success: false, code: 'password-needed', user: rec.user };
    }
    const url = cloudMapDrive.mediaUrlFor(rec.host, rec.port, relPath);
    if (!url) return { success: false, error: 'not-media' };
    if (rec.certPem) {
      const fp = cloudServerMod.fingerprintOfCertPem(rec.certPem);
      if (rec.fingerprint && rec.fingerprint !== fp) {
        return { success: false, url, error: 'The saved certificate does not match this server. Remove the server in the Client tab and add it again.' };
      }
      const trusted = await cloudMapDrive.isCertTrusted(rec.certPem);
      if (!trusted.success) return { success: false, url, error: trusted.error };
      if (!trusted.trusted) {
        const inst = await cloudMapDrive.installCert(rec.certPem);
        if (!inst.success) return { success: false, url, declined: !!inst.declined, error: inst.error };
      }
    }
    // Seed the credentials so the player does not prompt for a login
    // (round 2 #14: same generic URL targets as Office — players
    // fetch over HTTPS the same way; result logged).
    await seedCloudCredentialsForOpen(serverId, rec);
    // Open in the device's media player, not the browser: handing
    // an https URL to the shell always opens the default browser.
    // The player is launched with a LOCAL proxy URL instead of the
    // DAV URL (2026-11-28): a non-WinINET player (PotPlayer, VLC)
    // cannot use the seeded Credential Manager login, so DAV
    // answers 401 and the player exits code 1. The proxy serves the
    // file over plain HTTP on 127.0.0.1 with a one-time token — no
    // auth, no credentials in the URL — so ANY registered player
    // plays it, and Range requests still stream/seek. If the proxy
    // itself cannot start, fall back to the DAV URL (the old path:
    // WinINET players still play it) and say so in the log.
    // Chrome must NEVER open for media (2026-11-28): when the
    // player cannot open the file, the handler returns the real
    // reason with code 'player-failed' and the renderer shows it in
    // the app — no browser, no silent temp fallback. The failure is
    // logged so the reason is visible in the Full log too.
    const ext = (relPath.split('.').pop() || '').toLowerCase();
    const proxyUrl = await mediaProxy.mint(serverId, relPath);
    const playUrl = proxyUrl || url;
    if (!proxyUrl) appendAppLog('warn', '[Cloud] Media proxy unavailable — opening the DAV URL directly in the player.');
    // Playlist: when the proxy is up, open the folder's media as an
    // .m3u so the player shows the real names AND the playlist (like
    // a mapped drive does). Any failure here falls back to the single
    // URL, exactly as before.
    let playlistPath = null;
    if (proxyUrl) {
      try { playlistPath = await buildCloudPlaylist(serverId, conn, rec, relPath); } catch (e) { playlistPath = null; }
    }
    const openTarget = playlistPath || playUrl;
    const played = await cloudMapDrive.openMediaInPlayer(openTarget, ext);
    if (played.success) return { success: true, mode: playlistPath ? 'playlist' : 'direct', url: openTarget, player: played.player };
    const playerError = (played && played.error) || 'The media player could not open this file.';
    appendAppLog('info', '[Cloud] Media player open failed for ' + relPath + ': ' + playerError);
    return { success: false, code: 'player-failed', playerFailed: true, url: playUrl, error: playerError };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
});

// Reconnect at app start: only mappings the user marked "reconnect",
// only when the password is saved, the letter is free and the server
// answers a probe. Never installs a certificate at startup (no
// surprise UAC prompt when the app opens) — a mapping whose cert is
// not trusted yet simply waits for the user to map it by hand.
async function reconnectMapDrives() {
  try {
    const state = getMapdriveState();
    if (!state.mappings.length) return;
    const cfg = getCloudConfig();
    for (const m of state.mappings) {
      if (!m.reconnect) continue;
      const rec = cfg.clients.find((c) => c.id === m.serverId);
      if (!rec || !getClientPassword(rec)) continue;
      const st = await cloudMapDrive.getDriveStatus(m.letter);
      if (st.success && st.mapped) {
        // Already mapped — but the mapping may hold an OLD password
        // (mapped when the password was different): the redirector
        // re-authenticates from the stored login, so seed the
        // CURRENT saved password now instead of skipping seeding
        // entirely (2026-11-28: a stale mapping locks the IP after
        // 3 player opens while the player reports "file not found").
        // The re-map itself is still skipped, as before.
        try { await seedCloudCredentialsForOpen(m.serverId, rec); } catch (e) {}
        continue;
      }
      let probeOk = true;
      try { await cloudClient.probeServer(String(rec.host), parseInt(rec.port, 10)); }
      catch (e) { probeOk = false; }
      if (!probeOk) { appendAppLog('info', '[Cloud] Map drive ' + m.letter + ': server did not answer, skipping reconnect.'); continue; }
      if (rec.certPem) {
        const trusted = await cloudMapDrive.isCertTrusted(rec.certPem);
        if (trusted.success && !trusted.trusted) { appendAppLog('info', '[Cloud] Map drive ' + m.letter + ': certificate is not trusted yet, skipping reconnect.'); continue; }
      }
      // A second user's mapping hits Windows error 1219 when the
      // first user's login is already held for this server name:
      // retry under an alternate address (LAN / DDNS) from the
      // record, skipping any the certificate does not cover.
      const altHosts = Array.isArray(rec.altHosts) ? rec.altHosts.filter((h) => h && String(h).toLowerCase() !== String(rec.host).toLowerCase()) : [];
      const r = await cloudMapDrive.mapDrive({ letter: m.letter, host: rec.host, port: rec.port, user: rec.user, password: getClientPassword(rec), altHosts, coversHost: rec.certPem ? (h) => cloudServerMod.certCoversHost(rec.certPem, h) : null });
      appendAppLog(r.success ? 'info' : 'error', '[Cloud] Map drive ' + m.letter + ': reconnect ' + (r.success ? 'ok' : ('failed — ' + (r.error || ''))));
      if (!r.success && Array.isArray(r.trace)) for (const line of r.trace) appendAppLog('error', '[Cloud] Map trace ' + m.letter + ': ' + line);
      // A re-mapped drive must be seeded like a hand-made Map
      // (2026-11-28): without it, the login is never stored in this
      // session and Office prompts on the first open — and the
      // Intranet-zone entries (in seedCloudCredentialsForOpen) never
      // get written either.
      if (r.success) { try { await seedCloudCredentialsForOpen(m.serverId, rec); } catch (e) {} }
    }
  } catch (e) {}
}

// ---------- TechVision Tailscale VPN (Tailscale client manager) ----------
// The module only shells out to the Tailscale CLI that is already
// installed on the machine; it implements no VPN of its own.
ipcMain.handle('vpn-get-status', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { locked: true, installed: false, connected: false };
  try { vpn.setTunnelAddress(getWgConfig().server.address); return await vpn.getStatus(); }
  catch (e) { return { installed: true, connected: false, error: e && e.message ? e.message : 'Could not read Tailscale status.' }; }
});
ipcMain.handle('vpn-set-connected', async (event, on) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    // Open the sign-in page at most once per press, as soon as a login
    // URL is known — never after a 60-second wait for `tailscale up`.
    let openedUrl = null;
    const openOnce = (url) => { if (openedUrl === url) return; openedUrl = url; openLoginUrl(url); };
    if (on) {
      // Fast path: the daemon usually already holds a pending login URL
      // (getStatus reports it), so the browser can open in ~1s without
      // waiting for `tailscale up` to print one.
      try { const st = await vpn.getStatus(); if (st && st.needsLogin && st.authUrl) openOnce(st.authUrl); } catch (e) {}
    }
    const r = await vpn.setConnected(!!on, undefined, (url) => openOnce(url));
    if (r && r.authUrl) openOnce(r.authUrl);
    return r;
  }
  catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not change the VPN connection.' }; }
});
ipcMain.handle('vpn-set-routes', async (event, on, auth) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  // Secrets come from the vault here, not the renderer: the renderer
  // only ever sends the OAuth client id.
  try { vpn.setTunnelAddress(getWgConfig().server.address); return await vpn.setSubnetRouter(!!on, resolveVpnAuth(auth)); }
  catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not change the subnet router setting.' }; }
});
// Re-advertise the home LAN when the advertised route went stale
// (2026-11-27: the router advertised the 10.0.0.0/24 tunnel subnet).
// `status` is the renderer's already-fetched status, so no second
// status read is needed; without it the module reads its own.
ipcMain.handle('vpn-reconcile-subnet', async (event, auth, status) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try { vpn.setTunnelAddress(getWgConfig().server.address); return await vpn.reconcileSubnetRouter(resolveVpnAuth(auth), status || null); }
  catch (e) { return { success: false, reconciled: false, error: e && e.message ? e.message : 'Could not check the subnet router.' }; }
});
ipcMain.handle('vpn-get-routes', async (event, auth) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try { return await vpn.getDeviceRoutes(resolveVpnAuth(auth)); }
  catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not read routes.' }; }
});
ipcMain.handle('vpn-approve-routes', async (event, auth, routes) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try { return await vpn.approveRoutes(resolveVpnAuth(auth), routes); }
  catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not approve routes.' }; }
});
ipcMain.handle('vpn-disable-key-expiry', async (event, auth) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try { return await vpn.disableKeyExpiry(resolveVpnAuth(auth)); }
  catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not disable key expiry.' }; }
});
ipcMain.handle('vpn-enable-key-expiry', async (event, auth) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try { return await vpn.enableKeyExpiry(resolveVpnAuth(auth)); }
  catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not enable key expiry.' }; }
});
ipcMain.handle('vpn-key-expiry-state', async (event, auth) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try { return await vpn.getKeyExpiryState(resolveVpnAuth(auth)); }
  catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not read key expiry state.' }; }
});
ipcMain.handle('vpn-verify-api', async (event, auth) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  // obs8b #7: the view needs the recorded migration failures even
  // when the credential verifies, so a failed token can be warned
  // about alongside "Connected".
  const attachMig = (res) => {
    try { res.migrationFailures = vaultMigrationFailures.map((f) => ({ section: f.section, reason: f.reason })); } catch (e) {}
    return res;
  };
  try {
    // A credential IS saved but the vault is locked: say so plainly
    // instead of "No API credential saved" — the token exists, the
    // app just cannot read it until the vault is unlocked. (There is
    // no plaintext fallback any more: a token that is only in
    // settings.json is never used.)
    if (!vaultKey && vault.vaultExists(app.getPath('userData'))) {
      const s = readSettingsFile();
      if (s.vpn && (s.vpn.apiTokenInVault || s.vpn.oauthClientSecretInVault) && !s.vpn.apiToken && !s.vpn.oauthClientSecret) {
        return attachMig({ valid: false, error: 'The vault is locked — unlock it with your master password to use the saved credential.' });
      }
    }
    const resolved = resolveVpnAuth(auth);
    const r = await vpn.verifyApiAuth(resolved);
    // Obs8 fix #6: a credential that exists in plain text but could
    // not be moved to the vault is never used, so verifyApiAuth
    // reports the bare "No API credentials saved." — true of the
    // vault, false of the user's saved credential. When the last
    // unlock's migration failed for a VPN secret that is still
    // missing here, say so instead: the user must re-enter it. Only
    // when the result is invalid AND the failed secret is still
    // missing — a credential that verifies (e.g. via OAuth while only
    // the token failed) is never overridden, and a fresh install (no
    // failures recorded) still gets the plain message.
    if (!r.valid && vaultMigrationFailures.length) {
      const missing = vaultMigrationFailures.filter((f) => (f.section === 'apiToken' && !resolved.apiToken) || (f.section === 'oauthSecret' && !resolved.clientSecret));
      if (missing.length) {
        const detail = missing.every((f) => f.reason === missing[0].reason)
          ? (missing[0].reason || 'unknown error')
          : missing.map((f) => vaultMigrationSectionLabel(f.section) + ': ' + (f.reason || 'unknown error')).join('; ');
        return attachMig({ valid: false, via: r.via || null, error: 'VPN credentials could not be moved to the vault (' + detail + ') — re-enter them below.', missingScopes: r.missingScopes || null });
      }
    }
    return attachMig(r);
  } catch (e) { return attachMig({ valid: false, error: e && e.message ? e.message : 'Could not check the credentials.' }); }
});
ipcMain.handle('vpn-install-connect', async (event, adminCreds) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    let openedUrl = null;
    const openOnce = (url) => { if (openedUrl === url) return; openedUrl = url; openLoginUrl(url); };
    // Administrator credentials, if the user typed them: used once for
    // this install, never stored, never logged.
    const creds = (adminCreds && typeof adminCreds === 'object' && adminCreds.user && adminCreds.password)
      ? { user: String(adminCreds.user), password: String(adminCreds.password) } : null;
    const r = await vpn.installAndConnect((p) => {
      try { if (!event.sender.isDestroyed()) event.sender.send('vpn-install-progress', p); } catch (e) {}
    }, (url) => openOnce(url), creds);
    if (r && r.authUrl) openOnce(r.authUrl);
    return r;
  } catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not install Tailscale.' }; }
});
ipcMain.handle('vpn-open-download', async () => {
  try { await require('electron').shell.openExternal('https://tailscale.com/download'); return { success: true }; }
  catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not open the download page.' }; }
});
// Opens a Tailscale sign-in link in the default browser. Only
// login.tailscale.com URLs are ever opened from here.
function openLoginUrl(url) {
  try {
    if (typeof url === 'string' && /^https:\/\/login\.tailscale\.com\/[A-Za-z0-9/?=&._-]+$/.test(url)) require('electron').shell.openExternal(url);
  } catch (e) {}
}
ipcMain.handle('vpn-open-auth-url', async (event, url) => {
  try {
    if (typeof url !== 'string' || !/^https:\/\/login\.tailscale\.com\/[A-Za-z0-9/?=&._-]+$/.test(url)) return { success: false, error: 'Not a Tailscale sign-in link.' };
    await require('electron').shell.openExternal(url);
    return { success: true };
  } catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not open the sign-in page.' }; }
});
// Opens the Tailscale admin console (Machines page), where subnet routes
// are approved. The app cannot approve its own route — Tailscale requires
// the tailnet admin to do it in the console.
ipcMain.handle('vpn-open-admin', async () => {
  try { await require('electron').shell.openExternal('https://login.tailscale.com/admin/machines'); return { success: true }; }
  catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not open the admin console.' }; }
});
ipcMain.handle('vpn-open-keys-page', async () => {
  try { await require('electron').shell.openExternal('https://login.tailscale.com/admin/settings/keys'); return { success: true }; }
  catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not open the Keys page.' }; }
});
ipcMain.handle('vpn-open-oauth-page', async () => {
  try { await require('electron').shell.openExternal('https://login.tailscale.com/admin/settings/oauth'); return { success: true }; }
  catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not open the OAuth clients page.' }; }
});

// ---------- TechVision WireGuard VPN (self-hosted WireGuard) ----------
// The module shells out to the AmneziaWG CLI (awg / amneziawg.exe);
// when it is missing, the UI offers a one-click install of the
// official MSI (verified signature, one UAC prompt). It implements
// no VPN protocol of its own. Live state comes from `awg show`;
// stored state (keys, peers, client config, obfuscation set) comes
// from wireguard.json.
ipcMain.handle('wg-get-status', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { locked: true, installed: false, serverRunning: false, clientRunning: false, peers: [], server: {}, client: null };
  try {
    const st = await wireguard.getStatus();
    const c = getWgConfig();
    const liveServerPeers = (st.server && Array.isArray(st.server.peers)) ? st.server.peers : [];
    const liveClientPeer = (st.client && Array.isArray(st.client.peers) && st.client.peers[0]) || null;
    const pub = wgPublicConfig();
    return Object.assign({}, st, {
      transport: wireguard.getTransport(),
      obfuscated: wgHasObfuscation(),
      server: Object.assign({}, pub.server, { publicKey: c.server.publicKey || (st.server && st.server.publicKey), listenPort: c.server.listenPort, address: c.server.address }),
      client: c.client ? Object.assign({}, pub.client, liveClientPeer ? {
        latestHandshake: liveClientPeer.latestHandshake ? liveClientPeer.latestHandshake.getTime() : null,
        transferRx: liveClientPeer.transferRx, transferTx: liveClientPeer.transferTx,
        endpoint: liveClientPeer.endpoint, online: !!liveClientPeer.latestHandshake,
      } : { online: false, latestHandshake: null, transferRx: 0, transferTx: 0 }) : null,
      peers: wgPeersWithLive(liveServerPeers),
      /* The server this machine connects to as a client, as a peer
         candidate (for the NAT peer picker and the Cloud WireGuard
         peer picker): { tunnelIp, online }. Kept separate from
         `peers` on purpose — appending it there would render a
         bogus removable "Server" row in DEVICES. Null when this
         machine is not a client. */
      tunnelServer: c.client && c.client.tunnelIp ? {
        // The server's tunnel address: the configured server.address
        // when one IS configured — the server need not sit at .1 of
        // the tunnel subnet — else .1 of the client's subnet (the old
        // behaviour). Same pattern as wgTunnelToPeerCheck (#12).
        tunnelIp: wgConfiguredServerIpForClient(c) || wireguard.serverTunnelIpFor(wireguard.tunnelSubnetFor(c.client.tunnelIp)),
        online: !!(liveClientPeer && liveClientPeer.latestHandshake),
      } : null,
      nat: natGateway.natService.status(),
      /* The saved site-to-site config (wireguard.json `nat`), or
         null when nothing has been saved yet — the NAT editor form
         prefills from this, and Start stays disabled without it. */
      natConfig: c.nat || null,
    });
  } catch (e) { return { installed: false, serverRunning: false, clientRunning: false, server: null, client: null, peers: [], error: e && e.message ? e.message : 'Could not read WireGuard status.' }; }
});
ipcMain.handle('wg-list-peers', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED', peers: [], serverRunning: false };
  try {
    const st = await wireguard.getStatus();
    const liveServerPeers = (st.server && Array.isArray(st.server.peers)) ? st.server.peers : [];
    return { success: true, peers: wgPeersWithLive(liveServerPeers), serverRunning: !!st.serverRunning };
  } catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not list WireGuard peers.' }; }
});
ipcMain.handle('wg-start-server', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const c = getWgConfig();
    if (!c.server.privateKey || !wireguard.isWgKey(c.server.privateKey)) {
      const kp = await wireguard.genkeypair();
      if (!kp.success) return { success: false, error: kp.error };
      c.server.privateKey = kp.privateKey;
      c.server.publicKey = kp.publicKey;
      saveWgConfig();
    }
    if (!c.server.endpoint) {
      // The endpoint clients must reach: the public IP, read the same
      // way the Cloud module reads it. Null means no public IPv4 was
      // found (CGNAT) — the UI then says a VPS is needed instead of
      // showing a wrong address.
      try { const ip = await cloudServerMod.detectPublicIP(); if (ip) { c.server.endpoint = ip; saveWgConfig(); } } catch (e) {}
    }
    const conf = wireguard.buildServerConf({ privateKey: c.server.privateKey, address: c.server.address, listenPort: c.server.listenPort, peers: c.server.peers, extraInterfaceLines: wgObfuscationLines() });
    const r = await wireguard.installTunnelService(wireguard.SERVER_TUNNEL, conf);
    if (!r.success) return { success: false, error: r.error, declined: !!r.declined };
    refreshWgControl();
    return { success: true, publicKey: c.server.publicKey, endpoint: c.server.endpoint || null, listenPort: c.server.listenPort };
  } catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not start the WireGuard server.' }; }
});
ipcMain.handle('wg-stop-server', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try { const r = await wireguard.uninstallTunnelService(wireguard.SERVER_TUNNEL); refreshWgControl(); return r; }
  catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not stop the WireGuard server.' }; }
});
ipcMain.handle('wg-set-endpoint', async (event, endpoint) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const host = String(endpoint || '').trim();
    if (!host) { getWgConfig().server.endpoint = ''; saveWgConfig(); return { success: true, endpoint: '' }; }
    if (!wireguard.isValidEndpointHost(host)) return { success: false, error: 'Endpoint must be a hostname or an IP address, e.g. myhome.ddns.net or 203.0.113.10.' };
    getWgConfig().server.endpoint = host;
    saveWgConfig();
    return { success: true, endpoint: host };
  } catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not save the endpoint.' }; }
});
// Editable server settings (the server card's tunnel address + UDP
// port inputs). Validated by wireguard.validateServerSettings —
// bad input saves nothing. A same-/24 address change is allowed
// anytime (peers keep their tunnel IPs); a move to another /24
// while peers exist is refused there. The port is derived into the
// endpoint (host:port) automatically. If the server is running and
// anything changed, the tunnel service is rebuilt with the new
// config — the same build + install calls wg-start-server uses —
// so the change takes effect at once; a stopped server just picks
// the new values up at the next start.
async function wgApplyServerSettings(opts) {
  const c = getWgConfig();
  const v = wireguard.validateServerSettings(
    { address: c.server.address, listenPort: c.server.listenPort, peerCount: (c.server.peers || []).length },
    opts || {});
  if (!v.ok) return { success: false, error: v.error };
  const changed = v.address !== c.server.address || v.listenPort !== c.server.listenPort;
  const addressChanged = v.address !== c.server.address;
  c.server.address = v.address;
  c.server.listenPort = v.listenPort;
  saveWgConfig();
  let restarted = false, restartError = null;
  if (changed) {
    try {
      const st = await wireguard.getStatus();
      if (st.serverRunning) {
        const conf = wireguard.buildServerConf({ privateKey: c.server.privateKey, address: c.server.address, listenPort: c.server.listenPort, peers: c.server.peers, extraInterfaceLines: wgObfuscationLines() });
        const r = await wireguard.installTunnelService(wireguard.SERVER_TUNNEL, conf);
        if (!r.success) restartError = r.error;
        else restarted = true;
      }
    } catch (e) { restartError = e && e.message ? e.message : String(e); }
  }
  if (restartError) return { success: false, error: 'Settings saved, but the running server could not be rebuilt: ' + restartError + ' Restart the server to apply them.', address: v.address, listenPort: v.listenPort };
  if (changed) refreshWgControl();
  /* The gate admits tunnel clients by the tunnel address, and the
     cert must carry it as an IP SAN — so when the tunnel address
     itself changes, a running WireGuard-mode server must restart
     for the new address to take effect (gate + cert), or it keeps
     serving the old one until a manual restart. Same stop + start
     pattern as cloud-server-save's port/mode restart, and only
     when an app is actually running in WG mode: a stopped server
     is never started by this, and normal/Tailscale modes keep
     serving (a listen-port-only change restarts nothing either).
     The new address is already saved (saveWgConfig above), so the
     strict tunnel-address getter hands the restart the new
     address. A failed restart leaves the server stopped and is
     reported like the tunnel-rebuild failure above — the settings
     themselves are saved. */
  let cloudRebound = false, cloudRebindError = null;
  if (addressChanged) {
    try {
      const cloudCfg = getCloudConfig();
      // The tunnel address changed: the gate and the cert depend
      // on it whenever an active app is in WireGuard mode (Cloud
      // or Backup). Restart the listener so the new cert carries
      // the new tunnel address as an IP SAN — a listener restart
      // keeps Backup sessions alive, where a full stop + start
      // would drop the listener for the Backup app too. (The gate
      // itself reads the new address live, so reachability never
      // waits for the restart.)
      const cloudWgOn = getCloudServer().status().running && cloudAccessMode(cloudCfg.server.accessMode) === 'wireguard';
      const backupWgOn = getBackupServer().isAppOn() && backupAccessMode(getBackupConfig().server.accessMode) === 'wireguard';
      if (getCloudServer().isListenerUp() && (cloudWgOn || backupWgOn)) {
        await getCloudServer().restartListener();
        cloudRebound = true;
      }
    } catch (e) { cloudRebindError = e && e.message ? e.message : String(e); }
  }
  if (cloudRebindError) return { success: false, error: 'Settings saved, but the Cloud server could not be rebound to the new tunnel address (' + v.address + '): ' + cloudRebindError + ' Restart the Cloud server to apply it.', address: v.address, listenPort: v.listenPort, restarted, cloudRebound: false };
  return { success: true, address: v.address, listenPort: v.listenPort, restarted, cloudRebound };
}
ipcMain.handle('wg-set-server-settings', async (event, opts) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try { return await wgApplyServerSettings(opts); }
  catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not save the server settings.' }; }
});
/* Import/export, JSON files through the system file dialog.
   Server export is the connection detail only — endpoint host,
   port, tunnel address — and deliberately NOT the public key: the
   key is regenerated when the program is reinstalled, so an
   exported key would be wrong on the new machine. Server import
   validates with validateServerSettings (including the
   cross-subnet-change-with-peers refusal) and applies through the
   same path as the settings form. NAT export/import carries the
   full saved NAT config; import validates with validateNatConfig
   plus the peer-exists and tunnel-clash checks a save does. */
ipcMain.handle('wg-server-export', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const c = getWgConfig();
    const r = await dialog.showSaveDialog({ title: 'Export WireGuard server', defaultPath: 'techvision-server.json', filters: [{ name: 'JSON files', extensions: ['json'] }] });
    if (r.canceled || !r.filePath) return { success: false, canceled: true };
    const data = wireguard.buildServerExport(c.server);
    fs.writeFileSync(r.filePath, JSON.stringify(data, null, 2), 'utf8');
    return { success: true, filePath: r.filePath };
  } catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not export the server.' }; }
});
ipcMain.handle('wg-server-import', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const r = await dialog.showOpenDialog({ title: 'Import WireGuard server', filters: [{ name: 'JSON files', extensions: ['json'] }], properties: ['openFile'] });
    if (r.canceled || !r.filePaths || !r.filePaths[0]) return { success: false, canceled: true };
    let data;
    try { data = JSON.parse(fs.readFileSync(r.filePaths[0], 'utf8')); } catch (e) { return { success: false, error: 'That file is not valid JSON.' }; }
    const c = getWgConfig();
    const v = wireguard.validateServerImport(data, { address: c.server.address, listenPort: c.server.listenPort, peerCount: (c.server.peers || []).length });
    if (!v.ok) return { success: false, error: v.error };
    getWgConfig().server.endpoint = v.endpoint;
    const r2 = await wgApplyServerSettings({ address: v.address, listenPort: v.listenPort });
    if (!r2.success) return r2;
    return { success: true, endpoint: v.endpoint, address: v.address, listenPort: v.listenPort, restarted: r2.restarted, cloudRebound: !!r2.cloudRebound };
  } catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not import the server.' }; }
});
ipcMain.handle('wg-nat-export', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const c = getWgConfig();
    if (!c.nat) return { success: false, error: 'No site-to-site configuration saved yet — nothing to export.' };
    const r = await dialog.showSaveDialog({ title: 'Export site-to-site configuration', defaultPath: 'techvision-site-to-site.json', filters: [{ name: 'JSON files', extensions: ['json'] }] });
    if (r.canceled || !r.filePath) return { success: false, canceled: true };
    fs.writeFileSync(r.filePath, JSON.stringify(Object.assign({ version: 1, kind: 'techvision-nat' }, c.nat), null, 2), 'utf8');
    return { success: true, filePath: r.filePath };
  } catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not export the configuration.' }; }
});
ipcMain.handle('wg-nat-import', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const r = await dialog.showOpenDialog({ title: 'Import site-to-site configuration', filters: [{ name: 'JSON files', extensions: ['json'] }], properties: ['openFile'] });
    if (r.canceled || !r.filePaths || !r.filePaths[0]) return { success: false, canceled: true };
    let data;
    try { data = JSON.parse(fs.readFileSync(r.filePaths[0], 'utf8')); } catch (e) { return { success: false, error: 'That file is not valid JSON.' }; }
    if (!data || typeof data !== 'object' || data.kind !== 'techvision-nat') return { success: false, error: 'That file is not a TechVision site-to-site configuration.' };
    const v = natGateway.validateNatConfig(data);
    if (!v.ok) return { success: false, error: v.errors[0], errors: v.errors };
    const cfg = v.config;
    const c = getWgConfig();
    const peer = (c.server.peers || []).find((p) => p.tunnelIp === cfg.remoteTunnelIp);
    const serverIp = wgTunnelServerIp();
    const isClientServer = !peer && !!c.client && c.client.serverPublicKey && serverIp && serverIp === cfg.remoteTunnelIp;
    if (!peer && !isClientServer) return { success: false, error: 'The remote gateway (' + cfg.remoteTunnelIp + ') is not a WireGuard peer here — add it first with the 3-field add-peer form in the WireGuard view, then import.' };
    const tunnelSubnet = wireguard.tunnelSubnetFor(c.server.address);
    const clash = natGateway.tunnelSubnetClashes(cfg, tunnelSubnet);
    if (clash.length > 0) return { success: false, error: clash[0], errors: clash };
    c.nat = cfg;
    saveWgConfig();
    return { success: true, nat: cfg };
  } catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not import the configuration.' }; }
});
// Add one peer by hand: the client shows its public key, the user
// pastes it here (one paste, once). The tunnel address is allocated
// by the app — the user never picks an IP. If the server is running,
// the peer is applied live with `wg set`; otherwise it lands in the
// config and applies at the next start.
// Add one peer: the single code path for adding a peer — the
// wg-add-peer handler below calls this (Cloud join is not wired
// up: the join module exists in src/cloud-join.js but no approve
// handler calls this — if one ever does, it MUST use this same
// path). Validate, allocate the next free tunnel address with
// nextTunnelIp, push, save, and apply live with `wg set` when the
// server is running. The tunnel address is allocated here, inside
// this function.
async function wgAddPeerInternal(name, publicKey, endpoint) {
  if (!name) return { success: false, error: 'Give the device a name first.' };
  if (!wireguard.isWgKey(publicKey)) return { success: false, error: 'That is not a valid WireGuard public key (44 characters, ending in =).' };
  // The endpoint is optional here — a peer added without one can
  // only ever be reached when IT connects first (the client
  // initiates, so the server needs no address for it). The manual
  // form requires it (see the wg-add-peer handler below): without
  // an endpoint the server can never start a handshake with this
  // peer.
  let ep = null;
  if (endpoint !== undefined && endpoint !== null && String(endpoint).trim() !== '') {
    ep = String(endpoint).trim();
    if (!wireguard.isValidEndpoint(ep)) return { success: false, error: 'Endpoint must be host:port, e.g. 192.168.1.49:51820 or myhome.ddns.net:51820.' };
  }
  const c = getWgConfig();
  if ((c.server.peers || []).some((p) => p.publicKey === publicKey)) return { success: false, error: 'This device is already a peer.' };
  const subnet = wireguard.tunnelSubnetFor(c.server.address);
  const tunnelIp = wireguard.nextTunnelIp((c.server.peers || []).map((p) => p.tunnelIp), subnet);
  if (!tunnelIp) { const b = subnet.replace(/\.0\/24$/, ''); return { success: false, error: 'No free tunnel address left (' + b + '.2 – ' + b + '.254 are all taken).' }; }
  const peer = { name, publicKey, tunnelIp, allowedIPs: tunnelIp + '/32', endpoint: ep, createdAt: new Date().toISOString() };
  c.server.peers.push(peer);
  saveWgConfig();
  let liveApplied = false, liveError = null;
  try {
    const st = await wireguard.getStatus();
    if (st.serverRunning) {
      const r = await wireguard.setPeer(wireguard.SERVER_TUNNEL, publicKey, peer.allowedIPs, ep);
      liveApplied = !!r.success;
      if (!r.success) liveError = r.error;
    }
  } catch (e) { liveError = e && e.message ? e.message : String(e); }
  return { success: true, peer, liveApplied, liveError };
}
ipcMain.handle('wg-add-peer', async (event, opts) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    // The one way to add a peer: exactly three fields — the public
    // key, the real IP or DDNS hostname, and the port. The device
    // name is just a label, so the endpoint host is the display
    // name (the form has no separate name field).
    const publicKey = String((opts && opts.publicKey) || '').trim();
    const host = String((opts && opts.endpointHost) || '').trim();
    const portRaw = String((opts && opts.endpointPort) || '').trim();
    if (!host) return { success: false, error: 'Type the real IP or DDNS hostname of this device.' };
    if (!wireguard.isValidEndpointHost(host)) return { success: false, error: 'That is not a valid IP address or hostname.' };
    if (!portRaw) return { success: false, error: 'Type the port of this device (usually 51820).' };
    if (!/^\d+$/.test(portRaw)) return { success: false, error: 'Port must be a number from 1 to 65535.' };
    const port = Number(portRaw);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return { success: false, error: 'Port must be a number from 1 to 65535.' };
    return await wgAddPeerInternal(host, publicKey, host + ':' + port);
  } catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not add the peer.' }; }
});
ipcMain.handle('wg-remove-peer', async (event, opts) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const publicKey = String((opts && opts.publicKey) || '').trim();
    if (!wireguard.isWgKey(publicKey)) return { success: false, error: 'Not a valid WireGuard public key.' };
    const c = getWgConfig();
    const before = (c.server.peers || []).length;
    c.server.peers = (c.server.peers || []).filter((p) => p.publicKey !== publicKey);
    if (c.server.peers.length === before) return { success: false, error: 'No such peer.' };
    saveWgConfig();
    let liveApplied = false, liveError = null;
    try {
      const st = await wireguard.getStatus();
      if (st.serverRunning) {
        const r = await wireguard.removePeer(wireguard.SERVER_TUNNEL, publicKey);
        liveApplied = !!r.success;
        if (!r.success) liveError = r.error;
      }
    } catch (e) { liveError = e && e.message ? e.message : String(e); }
    return { success: true, liveApplied, liveError };
  } catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not remove the peer.' }; }
});
ipcMain.handle('wg-open-download', async () => {
  // Manual fallback for the one-click install: the official
  // AmneziaWG releases page (same MSI the installer downloads).
  try { await require('electron').shell.openExternal(wireguard.AMNEZIAWG_RELEASES_URL); return { success: true }; }
  catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not open the download page.' }; }
});
// ---------- TechVision WireGuard VPN — gateway NAT service ----------
// One TechVision PC per site is the gateway (see src/nat-gateway.js):
// it forwards + NATs for its whole LAN, so printers/cameras/PCs need
// no install. The config is stored in wireguard.json under `nat`
// (IPs and names only, no secrets). A config passed here is
// validated and saved; with no config, the stored one is used.
// On non-Windows the service validates the config and then fails
// cleanly with "Windows only" — it never pretends to run.
/* ---------- WireGuard control channel (remote NAT start/stop) ----------
   The two gateways talk over the tunnel (wg-control.js): when the
   user presses Start NAT on one gateway, the other gateway's NAT
   service starts by itself, and when the user presses Stop NAT,
   the other gateway's NAT service stops too. The listener binds to
   the local tunnel address only and starts when the tunnel comes
   up, stops when it goes down. Best-effort: a bind failure never
   breaks the tunnel. */
const wgControlServer = wgControl.createControlServer({ logger: (m) => console.error('[Main] ' + m) });
async function wgOwnTunnelIp() {
  try {
    const st = await wireguard.getStatus();
    const c = getWgConfig();
    if (st.serverRunning) return c.server.address;
    if (st.clientRunning && c.client && c.client.tunnelIp) return c.client.tunnelIp;
  } catch (e) {}
  const c = getWgConfig();
  return c.server.address || (c.client && c.client.tunnelIp) || null;
}
/* The server's tunnel address from this machine's client config:
   the configured server.address when one IS configured — the server
   need not sit at .1 of the tunnel subnet — else .1 of the tunnel
   subnet (the app's convention). Same pattern as wgTunnelToPeerCheck
   (#12). Null when this machine is not a client. */
function wgTunnelServerIp() {
  const c = getWgConfig();
  if (!c.client || !c.client.tunnelIp) return null;
  return wgConfiguredServerIpForClient(c) || wireguard.serverTunnelIpFor(wireguard.tunnelSubnetFor(c.client.tunnelIp));
}
async function refreshWgControl() {
  try {
    const tunnelIp = await wgOwnTunnelIp();
    if (!tunnelIp) { wgControlServer.stop(); return; }
    const c = getWgConfig();
    const r = await wgControlServer.start({
      tunnelIp,
      tunnelSubnet: wireguard.tunnelSubnetFor(tunnelIp),
      peerTunnelIps: (c.server.peers || []).map((p) => p.tunnelIp).filter(Boolean),
      handleNatStart: handleRemoteNatStart,
      handleNatStop: handleRemoteNatStop,
    });
    if (r && !r.success && !r.alreadyRunning) console.error('[Main] WireGuard control channel: ' + r.error);
  } catch (e) { /* best-effort: the tunnel still works without it */ }
}
/* The other gateway asked this machine to start its NAT service
   (a command over the tunnel — see wg-control.js). This side needs
   no configuration typed by anyone: the LAN address/subnet are
   auto-detected, the farVirtIp is verified/adjusted on this LAN,
   and the rest comes in the command. Idempotent: an already-running
   service answers "already running" instead of restarting.
   sourceTunnelIp is the verified socket source wg-control.js
   passes in: the command is only honoured when the tunnel address
   it claims to come from (initiatorTunnelIp) IS that source — a
   listed peer claiming to be another peer is rejected (403) before
   anything is touched. Residual risk: a peer replaying its OWN
   genuine start command is not detected (no HMAC/nonce on the
   channel, by design — the tunnel keys are the credential); a
   replay only repeats a start that peer was already allowed to
   ask for. */
async function handleRemoteNatStart(command, sourceTunnelIp) {
  try {
    if (!command || command.type !== 'nat-start') return { ok: false, error: 'Unknown command.' };
    const initiatorIp = command.initiatorTunnelIp;
    if (!sourceTunnelIp || String(initiatorIp || '').trim() !== String(sourceTunnelIp).trim()) return { ok: false, rejected: true, error: 'Rejected: the initiating gateway (' + (initiatorIp || 'unknown') + ') does not match the tunnel address this command came from.' };
    const mode = command.mode === 'different-subnet' ? 'different-subnet' : 'same-subnet';
    const running = natGateway.natService.status();
    if (running.running) {
      const c0 = getWgConfig();
      return { ok: true, alreadyRunning: true, mode: running.mode, farVirtIp: (c0.nat && c0.nat.farVirtIp) || '', remoteLanSubnet: (c0.nat && c0.nat.localSubnet) || '', remoteLanIp: (c0.nat && c0.nat.gatewayLanIp) || '' };
    }
    if (process.platform !== 'win32') return { ok: false, error: 'The gateway NAT service runs on Windows only.' };
    const ownTunnelIp = await wgOwnTunnelIp();
    if (!ownTunnelIp) return { ok: false, error: 'The WireGuard tunnel is not up on this computer.' };
    const c = getWgConfig();
    const tunnelSubnet = wireguard.tunnelSubnetFor(ownTunnelIp);
    const own = natGateway.detectLanAddress(undefined, [tunnelSubnet]);
    if (!own) return { ok: false, error: 'Could not detect this gateway\'s LAN address.' };
    let farVirtIp = '';
    if (mode === 'same-subnet') {
      const adj = await natGateway.adjustFarVirtIp(command.farVirtIp, own.subnet, (ip) => natGateway.isIpFreeOnLan(ip));
      if (!adj) return { ok: false, error: 'No free address in ' + own.subnet + ' for the gateway\'s virtual address.' };
      farVirtIp = adj.farVirtIp;
    }
    /* Which config this side runs: if the rows were added HERE,
       start with them (this machine owns the pair — the helper
       translates the mapped devices); otherwise run the empty
       remote config (remote: true) — the helper only needs
       farVirtIp + the tunnel IPs for the return path, and the
       rows live on the initiating gateway. Either way the
       farVirtIp is the adjusted proposal from the command: the
       address the initiating gateway is known by on THIS lan. */
    let remoteCfg;
    const savedNat = c.nat;
    if (mode === 'same-subnet' && savedNat && savedNat.mode === 'same-subnet' && Array.isArray(savedNat.mappings) && savedNat.mappings.length > 0 && savedNat.remoteTunnelIp === initiatorIp) {
      remoteCfg = {
        mode: 'same-subnet',
        localSubnet: own.subnet,
        remoteSubnet: own.subnet,
        gatewayLanIp: own.address,
        gatewayTunnelIp: ownTunnelIp,
        remoteTunnelIp: initiatorIp,
        farVirtIp,
        interfaceName: '',
        mappings: savedNat.mappings,
      };
    } else {
      remoteCfg = natGateway.buildRemoteNatConfig(command, { address: own.address, subnet: own.subnet, tunnelIp: ownTunnelIp }, farVirtIp);
    }
    const v = natGateway.validateNatConfig(remoteCfg);
    if (!v.ok) return { ok: false, error: v.errors[0], errors: v.errors };
    const clash = natGateway.tunnelSubnetClashes(v.config, tunnelSubnet);
    if (clash.length > 0) return { ok: false, error: clash[0] };
    /* The initiator must be a peer (its AllowedIPs get extended):
       a server peer, or — when this machine is a client — the
       server it connects to. */
    const peer = (c.server.peers || []).find((p) => p.tunnelIp === initiatorIp);
    const serverIp = wgTunnelServerIp();
    const isClientServer = !peer && !!c.client && c.client.serverPublicKey && serverIp && serverIp === initiatorIp;
    if (!peer && !isClientServer) return { ok: false, error: 'The initiating gateway (' + initiatorIp + ') is not a WireGuard peer here.' };
    const r = await natGateway.natService.start(v.config, buildNatHooks());
    if (!r.success) return { ok: false, error: r.error };
    c.nat = v.config;
    saveWgConfig();
    return { ok: true, farVirtIp, remoteLanSubnet: own.subnet, remoteLanIp: own.address, mode };
  } catch (e) { return { ok: false, error: e && e.message ? e.message : 'Remote NAT start failed.' }; }
}
/* The other gateway asked this machine to stop its NAT service
   (the mirror of handleRemoteNatStart, over the same control
   channel). Idempotent: an already-stopped service answers
   "already stopped" instead of failing. No Windows gate here —
   a service that is not running stops trivially on any platform,
   and a running service only exists after a Windows start. The
   same initiator binding check as the start: the stop must come
   from the gateway that started the NAT — the command carries
   that gateway's tunnel address as initiatorTunnelIp (wg-nat-stop
   sends its own). A sender that carries none (an older peer) is
   matched against the running/saved NAT config's remote gateway
   instead. Anything else is rejected (403) before the service is
   touched. */
async function handleRemoteNatStop(command, sourceTunnelIp) {
  try {
    if (!command || command.type !== 'nat-stop') return { ok: false, error: 'Unknown command.' };
    const claimed = command && typeof command.initiatorTunnelIp === 'string' ? command.initiatorTunnelIp.trim() : '';
    const running = natGateway.natService.status();
    const expected = claimed || (running && running.remoteTunnelIp) || (getWgConfig().nat && getWgConfig().nat.remoteTunnelIp) || '';
    if (!sourceTunnelIp || !expected || String(sourceTunnelIp).trim() !== expected) return { ok: false, rejected: true, error: 'Rejected: the stop command did not come from the gateway that started the NAT service' + (claimed ? ' (' + claimed + ' is not ' + (sourceTunnelIp || 'unknown') + ')' : '') + '.' };
    if (!running.running) return { ok: true, alreadyStopped: true };
    const r = await natGateway.natService.stop();
    if (!r.success) return { ok: false, error: r.error || 'Could not stop the NAT service.' };
    return { ok: true };
  } catch (e) { return { ok: false, error: e && e.message ? e.message : 'Remote NAT stop failed.' }; }
}
/* The peer-route wiring for the NAT service (AllowedIPs): the remote
   gateway peer's routes are extended while the service runs and put
   back on stop. Two roles: server (the remote gateway is one of our
   peers) and client (the remote gateway is the server this client
   connects to — its routes live in the client config). The service
   cannot translate without it, so a start with no resolvable peer
   is refused rather than silently broken. */
function buildNatHooks() {
  const applyOne = async (remoteTunnelIp, allowedIPs, previous, forRestore) => {
    const cc = getWgConfig();
    const p = (cc.server.peers || []).find((x) => x.tunnelIp === remoteTunnelIp);
    if (p) {
      let live = null;
      try { live = await wireguard.getStatus(); } catch (e) {}
      if (live && live.serverRunning) {
        // setPeer throws on a bad AllowedIPs (fail-closed
        // validation) — convert the throw into the failure result
        // this hook's contract promises, so the NAT service's
        // start still rolls the network setup back instead of
        // leaving a half-started gateway.
        let r;
        try { r = await wireguard.setPeer(wireguard.SERVER_TUNNEL, p.publicKey, allowedIPs); }
        catch (e) { return { success: false, error: 'Could not extend the remote gateway peer\'s routes live: ' + (e && e.message ? e.message : String(e)) }; }
        if (!r.success) return { success: false, error: 'Could not extend the remote gateway peer\'s routes live: ' + (r.error || 'wireguard set failed') };
      }
      p.allowedIPs = allowedIPs;
      saveWgConfig();
      return { success: true, previousAllowedIPs: previous };
    }
    const serverIp = wgTunnelServerIp();
    if (cc.client && cc.client.serverPublicKey && serverIp && serverIp === remoteTunnelIp) {
      let live = null;
      try { live = await wireguard.getStatus(); } catch (e) {}
      if (live && live.clientRunning) {
        // Same throw-to-failure conversion as the server branch
        // above (setPeer validates AllowedIPs fail-closed).
        let r;
        try { r = await wireguard.setPeer(wireguard.CLIENT_TUNNEL, cc.client.serverPublicKey, allowedIPs); }
        catch (e) { return { success: false, error: 'Could not extend the server peer\'s routes live: ' + (e && e.message ? e.message : String(e)) }; }
        if (!r.success) return { success: false, error: 'Could not extend the server peer\'s routes live: ' + (r.error || 'wireguard set failed') };
      }
      cc.client.allowedIPs = allowedIPs;
      saveWgConfig();
      return { success: true, previousAllowedIPs: previous };
    }
    /* Restore is best-effort: the peer is gone, so there is nothing
       left to put back — report success rather than failing the
       stop. An apply to a missing peer is a real failure. */
    if (forRestore) return { success: true };
    return { success: false, error: 'The remote gateway peer (' + remoteTunnelIp + ') was removed.' };
  };
  return {
    applyPeerAllowedIPs: async (remoteTunnelIp, allowedIPs) => {
      const cc = getWgConfig();
      const p = (cc.server.peers || []).find((x) => x.tunnelIp === remoteTunnelIp);
      const previous = p ? (p.allowedIPs || (p.tunnelIp + '/32'))
        : (cc.client ? (cc.client.allowedIPs || wireguard.TUNNEL_SUBNET) : (remoteTunnelIp + '/32'));
      return applyOne(remoteTunnelIp, allowedIPs, previous, false);
    },
    restorePeerAllowedIPs: async (remoteTunnelIp, previousAllowedIPs) => {
      return applyOne(remoteTunnelIp, previousAllowedIPs, previousAllowedIPs, true);
    },
  };
}
ipcMain.handle('wg-nat-start', async (event, opts) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const c = getWgConfig();
    const saved = c.nat;
    const mode = (opts && opts.mode) || (saved && saved.mode) || 'same-subnet';
    const peerTunnelIp = (opts && opts.peerTunnelIp) || (saved && saved.remoteTunnelIp) || null;
    if (!peerTunnelIp) return { success: false, error: 'Pick the other gateway first — the remote gateway peer has to be set up before the NAT service can start.' };
    /* The remote gateway peer must exist before the NAT service can
       run: its AllowedIPs are extended with the mapped remote
       addresses (same-subnet) or the remote subnet (different-
       subnet), so translated packets actually enter the tunnel.
       Checked here, before any UAC prompt or network attempt, so a
       missing peer is a clean error instead of a half-started
       gateway. Either role counts: a server peer, or — when this
       machine is a client — the server it connects to. */
    const peer = (c.server.peers || []).find((p) => p.tunnelIp === peerTunnelIp);
    const serverIp = wgTunnelServerIp();
    const isClientServer = !peer && !!c.client && c.client.serverPublicKey && serverIp && serverIp === peerTunnelIp;
    if (!peer && !isClientServer) return { success: false, error: 'The remote gateway (' + peerTunnelIp + ') is not a WireGuard peer yet — add it first with the 3-field add-peer form in the WireGuard view, then start the NAT service.' };
    /* This gateway's own LAN, auto-detected (the tunnel subnet is
       excluded — the AmneziaWG adapter is not a LAN address). The
       form no longer asks for any of this: the user only adds
       devices (name + real IP + alias IP). */
    const ownTunnelIp = await wgOwnTunnelIp();
    if (!ownTunnelIp) return { success: false, error: 'The WireGuard tunnel is not up on this computer — start the server or connect the client first, then start the NAT service.' };
    const tunnelSubnet = wireguard.tunnelSubnetFor(ownTunnelIp);
    const own = natGateway.detectLanAddress(undefined, [tunnelSubnet]);
    if (!own) return { success: false, error: 'Could not detect this gateway PC\'s LAN address — check it is connected to the local network.' };
    let config;
    if (mode === 'same-subnet') {
      /* Rows live on one side of the pair only: when this gateway
         has none saved, it starts as the remote side (remote: true
         — the helper only needs farVirtIp + the tunnel IPs for the
         return path) and the other gateway runs the rows. The
         command below wakes the other side, which starts with its
         own rows if it has them. */
      const hasMappings = saved && Array.isArray(saved.mappings) && saved.mappings.length > 0;
      config = {
        mode: 'same-subnet',
        localSubnet: own.subnet,
        remoteSubnet: own.subnet,
        gatewayLanIp: own.address,
        gatewayTunnelIp: ownTunnelIp,
        remoteTunnelIp: peerTunnelIp,
        farVirtIp: (saved && saved.farVirtIp) || '',
        interfaceName: (saved && saved.interfaceName) || '',
        mappings: hasMappings ? saved.mappings : [],
        remote: !hasMappings,
      };
      /* farVirtIp (the address the remote gateway is known by on
         this LAN): reuse the saved one while it is still free here,
         else pick a fresh free address in the LAN. */
      if (!config.farVirtIp || !(await natGateway.isIpFreeOnLan(config.farVirtIp))) {
        const picked = await natGateway.pickFreeAddress(own.subnet, [own.address, ...(config.mappings || []).map((m) => m.real)], undefined, (ip) => natGateway.isIpFreeOnLan(ip));
        if (!picked) return { success: false, error: 'No free address in ' + own.subnet + ' for the gateway\'s virtual address.' };
        config.farVirtIp = picked;
      }
      const v = natGateway.validateNatConfig(config);
      if (!v.ok) return { success: false, error: v.errors[0], errors: v.errors };
      const clash = natGateway.tunnelSubnetClashes(v.config, tunnelSubnet);
      if (clash.length > 0) return { success: false, error: clash[0], errors: clash };
      config = v.config;
    } else {
      config = {
        mode: 'different-subnet',
        localSubnet: own.subnet,
        remoteSubnet: '',
        gatewayLanIp: own.address,
        gatewayTunnelIp: ownTunnelIp,
        remoteTunnelIp: peerTunnelIp,
        farVirtIp: '',
        interfaceName: '',
        mappings: [],
      };
    }
    /* Fail fast on a non-Windows machine, before any network
       attempt: the service needs WinDivert and admin rights. */
    if (process.platform !== 'win32') return { success: false, error: 'The gateway NAT service runs on Windows only (it needs WinDivert and administrator permission once). The configuration itself is valid.' };
    /* Remote start first: the other gateway must be translating
       too, or the return path has nowhere to go. The command
       carries the mode, this gateway's subnet, and the farVirtIp
       this gateway proposes as its source identity on the remote
       LAN; the remote side verifies/adjusts it and starts with
       zero configuration typed there. */
    const farVirtProposal = mode === 'same-subnet' ? (await natGateway.pickFreeAddress(own.subnet, [own.address, config.farVirtIp, ...(config.mappings || []).map((m) => m.real)], undefined, (ip) => natGateway.isIpFreeOnLan(ip))) : '';
    const command = natGateway.buildRemoteStartCommand({
      mode, localSubnet: own.subnet, gatewayLanIp: own.address, gatewayTunnelIp: ownTunnelIp, farVirtIpProposal: farVirtProposal || '',
    });
    const ack = await wgControl.sendRemoteNatStart(peerTunnelIp, command);
    if (!ack || !ack.ok) return { success: false, error: 'The other gateway did not start the NAT service: ' + ((ack && ack.error) || 'no answer') + ' Start it there by hand, or check its tunnel is up, then try again.' };
    /* Finalise the config from the ack: the remote side reports its
       own LAN subnet (the remote subnet in different-subnet mode;
       in same-subnet mode it must equal this LAN, or the pair is
       not actually on the same subnet). */
    if (mode === 'same-subnet') {
      if (ack.remoteLanSubnet && ack.remoteLanSubnet !== own.subnet) return { success: false, error: 'The other network is ' + ack.remoteLanSubnet + ', not ' + own.subnet + ' — the two networks are not on the same subnet. Use different-subnet mode for this pair.' };
    } else {
      config.remoteSubnet = ack.remoteLanSubnet || '';
      if (!config.remoteSubnet) return { success: false, error: 'The other gateway did not report its network — try starting again.' };
      const v = natGateway.validateNatConfig(config);
      if (!v.ok) return { success: false, error: v.errors[0], errors: v.errors };
      const clash = natGateway.tunnelSubnetClashes(v.config, tunnelSubnet);
      if (clash.length > 0) return { success: false, error: clash[0], errors: clash };
      config = v.config;
    }
    /* Persist the negotiated config in same-subnet mode (so the UI
       shows it and a later start reuses the same farVirtIp). A
       different-subnet start is ephemeral — it must not clobber
       the saved mappings. */
    if (mode === 'same-subnet') { c.nat = config; saveWgConfig(); }
    const r = await natGateway.natService.start(config, buildNatHooks());
    if (!r.success) return { success: false, error: r.error, declined: !!r.declined, remoteStarted: true };
    return Object.assign({}, r, { remoteStarted: true, remoteNote: ack.alreadyRunning ? 'The other gateway was already running its NAT service.' : 'The other gateway started its NAT service too.' });
  } catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not start the NAT service.' }; }
});
ipcMain.handle('wg-nat-stop', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    /* Stop the other gateway too — the mirror of wg-nat-start,
       which starts it. The peer address comes from the running
       service first (different-subnet configs are ephemeral and
       never saved) and falls back to the saved config, so a
       remote side left running by an earlier stop still gets
       told even when this side is already stopped. Remote first,
       like the start: if the other gateway cannot be reached the
       failure is logged and the local stop still goes ahead —
       a remote error must never fail, or delay past its
       timeouts, the local stop. */
    const c = getWgConfig();
    const st = natGateway.natService.status();
    const peerTunnelIp = (st && st.remoteTunnelIp) || (c.nat && c.nat.remoteTunnelIp) || null;
    let remoteStopped = false;
    let remoteNote = '';
    let remoteError = '';
    if (peerTunnelIp) {
      let ack = null;
      // The stop carries this gateway's tunnel address as the
      // initiator, so the other side can check the stop really
      // comes from the gateway that started its NAT service (the
      // binding check in handleRemoteNatStop).
      let ownTunnelIp = null;
      try { ownTunnelIp = await wgOwnTunnelIp(); } catch (e) {}
      try { ack = await wgControl.sendRemoteNatStop(peerTunnelIp, ownTunnelIp ? { initiatorTunnelIp: ownTunnelIp } : undefined); } catch (e) { ack = { ok: false, error: e && e.message ? e.message : 'Could not reach the other gateway.' }; }
      if (ack && ack.ok) {
        remoteStopped = true;
        remoteNote = ack.alreadyStopped ? 'The other gateway was already stopped.' : 'The other gateway stopped its NAT service too.';
      } else {
        remoteError = (ack && ack.error) || 'no answer';
        console.error('[Main] WireGuard control channel: could not stop the NAT service on the other gateway at ' + peerTunnelIp + ' (' + remoteError + ') — stopping the local NAT service anyway.');
      }
    }
    const r = await natGateway.natService.stop();
    return Object.assign({}, r, { remoteStopped, remoteNote, remoteError });
  }
  catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not stop the NAT service.' }; }
});
ipcMain.handle('wg-nat-status', async () => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try { return { success: true, nat: natGateway.natService.status() }; }
  catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not read the NAT status.' }; }
});
/* Save the site-to-site config only — the NAT editor form calls
   this; Start reads the saved config back. The form sends just
   { mode, mappings, peerTunnelIp }: the subnets, the gateway LAN
   address and the farVirtIp are auto-detected / auto-picked here
   and validated with validateNatConfig, plus the remote gateway
   must be an existing peer and no virtual address may sit inside
   the tunnel subnet. Nothing is written unless every check passes.
   Different-subnet mode has no form at all, so there is nothing
   to save for it — Start builds that config from scratch. */
ipcMain.handle('wg-nat-save', async (event, input) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    const mode = (input && input.mode) || 'same-subnet';
    if (mode !== 'same-subnet') return { success: false, error: 'Different-subnet mode needs no configuration — just pick the other gateway and press Start NAT service.' };
    const c = getWgConfig();
    const peerTunnelIp = (input && (input.peerTunnelIp || input.remoteTunnelIp)) || '';
    const peer = (c.server.peers || []).find((p) => p.tunnelIp === peerTunnelIp);
    const serverIp = wgTunnelServerIp();
    const isClientServer = !peer && !!c.client && c.client.serverPublicKey && serverIp && serverIp === peerTunnelIp;
    if (!peer && !isClientServer) return { success: false, error: 'The remote gateway (' + (peerTunnelIp || '—') + ') is not a WireGuard peer yet — add it first with the 3-field add-peer form in the WireGuard view, then save the NAT configuration.', errors: ['The remote gateway (' + (peerTunnelIp || '—') + ') is not a WireGuard peer yet — add it first with the 3-field add-peer form in the WireGuard view, then save the NAT configuration.'] };
    const ownTunnelIp = await wgOwnTunnelIp();
    const tunnelSubnet = wireguard.tunnelSubnetFor(ownTunnelIp || c.server.address);
    const own = natGateway.detectLanAddress(undefined, [tunnelSubnet]);
    if (!own) return { success: false, error: 'Could not detect this gateway PC\'s LAN address — check it is connected to the local network.' };
    const mappings = Array.isArray(input.mappings) ? input.mappings : [];
    /* farVirtIp (the address the remote gateway is known by on
       this LAN): reuse the saved one while it is still free here,
       else pick a fresh free address. It is replaced by the
       negotiated value at start time. */
    let farVirtIp = (c.nat && c.nat.farVirtIp) || '';
    if (!farVirtIp || !(await natGateway.isIpFreeOnLan(farVirtIp))) {
      farVirtIp = (await natGateway.pickFreeAddress(own.subnet, [own.address, ...mappings.map((m) => m.real)], undefined, (ip) => natGateway.isIpFreeOnLan(ip))) || '';
    }
    const full = {
      mode: 'same-subnet',
      localSubnet: own.subnet,
      remoteSubnet: own.subnet,
      gatewayLanIp: own.address,
      gatewayTunnelIp: ownTunnelIp || c.server.address,
      remoteTunnelIp: peerTunnelIp,
      farVirtIp,
      interfaceName: '',
      mappings,
    };
    const v = natGateway.validateNatConfig(full);
    if (!v.ok) return { success: false, error: v.errors[0], errors: v.errors };
    const clash = natGateway.tunnelSubnetClashes(v.config, tunnelSubnet);
    if (clash.length > 0) return { success: false, error: clash[0], errors: clash };
    c.nat = v.config;
    saveWgConfig();
    return { success: true, nat: v.config };
  } catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not save the NAT configuration.' }; }
});
// One-click AmneziaWG install: download the official MSI, verify its
// Authenticode signature, install silently (one UAC prompt). Progress
// mirrors vpn-install-connect: { phase, pct, text } on
// 'wg-install-progress'. On Windows only — anywhere else the wrapper
// refuses before fetching anything.
ipcMain.handle('wg-install-amneziawg', async (event) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  try {
    return await wireguard.downloadAndInstallAmnezia((p) => {
      try { if (!event.sender.isDestroyed()) event.sender.send('wg-install-progress', p); } catch (e) {}
    });
  } catch (e) { return { success: false, error: e && e.message ? e.message : 'Could not install AmneziaWG.' }; }
});
ipcMain.handle('vault-change-password', async (event, oldPassword, newPassword) => {
  // F4 lockout (2026-11-30): change-password verifies the old master
  // password, so it is a guessing path too — refuse while locked, and
  // count a wrong old password toward the SAME counter as
  // vault-unlock. A weak NEW password throws before the old one is
  // verified and is not a guess, so it never counts (only
  // 'Wrong master password.' counts, below).
  if (isVaultUnlockLocked()) return { success: false, error: vaultUnlockLockoutMessage() };
  try {
    vaultKey = vault.changeMasterPassword(app.getPath('userData'), oldPassword, newPassword);
    setSchedulerVaultKey(vaultKey); // new key: the scheduler key rotates with it
    resetVaultUnlockFails(); // new key: failures against the old one no longer count
    // Change re-encrypts the vault with the new key: saved passwords
    // are KEPT (unlike the startup reset, which replaces the vault).
    // afterVaultUnlocked only migrates leftover plaintext now — there
    // is no remember-me blob any more, and the next launch still
    // asks for the master password.
    afterVaultUnlocked();
    return { success: true };
  } catch (e) {
    if (e && e.message === 'Wrong master password.') recordVaultUnlockFail();
    return { success: false, error: e.message };
  }
});
ipcMain.handle('vault-has-job-password', async (event, jobId) => {
  if (!vaultKey || !jobId) return { has: false };
  try { return { has: vault.hasJobPassword(app.getPath('userData'), vaultKey, jobId) }; }
  catch (e) { return { has: false }; }
});
ipcMain.handle('vault-store-job-password', async (event, jobId, jobPassword) => {
  if (!vaultKey) return { success: false, error: 'Vault is locked.' };
  try {
    vault.storeJobPassword(app.getPath('userData'), vaultKey, jobId, jobPassword);
    return { success: true };
  } catch (e) { return { success: false, error: e.message }; }
});
// ZIP password: the same vault flow, but a separate secret
// ('job-zip-password:<jobId>') — never the backup password.
ipcMain.handle('vault-has-job-zip-password', async (event, jobId) => {
  if (!vaultKey || !jobId) return { has: false };
  try { return { has: vault.hasSecret(app.getPath('userData'), vaultKey, 'job-zip-password:' + jobId) }; }
  catch (e) { return { has: false }; }
});
ipcMain.handle('vault-store-job-zip-password', async (event, jobId, jobPassword) => {
  if (!vaultKey) return { success: false, error: 'Vault is locked.' };
  try {
    vault.storeSecret(app.getPath('userData'), vaultKey, 'job-zip-password:' + jobId, jobPassword);
    return { success: true };
  } catch (e) { return { success: false, error: e.message }; }
});

// Settings is a full page in the main window now (view-settings) —
// the old separate settings window is gone.

// Job detail actions
ipcMain.handle('job-open-edit', async (event, jobId) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  // This will open the job edit modal - for now just return the job
  const job = jobHistory.find(j => j.id === jobId);
  if (job) {
    // Open edit wizard or modal
    return { success: true, job: job };
  }
  return { success: false, error: 'Job not found' };
});

// The actual job-run-backup run, shared by the job-run-backup
// handler and by the FIFO queue: the handler decides run-now vs
// queue, this runs the engine, records the run and pumps the queue
// when it finishes (so a stop lets the next queued backup start).
// Returns the handler's usual shape: { success, job, result }.
async function runManualJobBackup(job, backupConfig, runType) {
  const jobName = job.name || 'Unnamed Job';
  const useIncremental = runType === 'incremental';
  const runJobId = `${jobName}-${Date.now()}`;
  activeJobs.set(runJobId, { name: jobName, jobId: job.id, status: 'running' });
  // The UI shows the job as RUNNING (with its Stop button) while the
  // run goes — it used to learn about the run only when it ended.
  notifyJobsUpdated();
  notifyEmail('started', { name: jobName, type: runType, source: jobPathValue(backupConfig.source), destination: jobPathValue(backupConfig.destination) });

  let result;
  // The engine run starts here: capture startedAt before the run so
  // the record carries start time (timestamp is the end time).
  const startedAt = new Date().toISOString();
  try {
    const engine = new BackupEngine(backupConfig, null, { metaDir: getBackupMetaDir() });
    activeEngines.set(runJobId, engine);
    // VSS (2026-11-29): manual Run Now — one UAC prompt at most, and
    // only when a locked file is actually found (see runManualBackup).
    engine.vssProvider = createVssProvider({ interactive: true });
    // Scheduled runs never reported progress to the window, so a
    // running job showed no % anywhere. Broadcast the engine's
    // progress with the job id (dictation #2) — the Jobs details
    // progress bar matches it to the selected job. Same payload
    // shape as the manual runs, plus the identity.
    engine.onProgress = (p) => {
      recordRunProgress(runJobId, p);
      try { if (mainWindow && !mainWindow.isDestroyed()) mainWindow.webContents.send('backup-progress', Object.assign({}, p, { jobId: job.id || null, jobName })); } catch (e) {}
    };
    engine.logger = true;
    result = useIncremental ? await engine.run_incremental_backup() : await engine.run_full_backup();
  } catch (e) {
    result = { success: false, files_backed_up: 0, total_bytes: 0, duration_seconds: 0, error_messages: [e.message], backup_path: '' };
    appendAppLog('error', `Manual backup "${jobName}" FAILED: ${e.message}`);
  }

  const jobRecord = {
    id: runJobId,
    jobId: job.id || null,
    name: jobName,
    type: runType,
    success: result.success,
    status: runStatusOf(result),
    source: jobPathValue(backupConfig.source),
    destination: jobPathValue(backupConfig.destination),
    timestamp: new Date().toISOString(),
    startedAt: startedAt,
    origin: 'manual',
    files: result.files_backed_up,
    size: result.total_bytes,
    duration: result.duration_seconds,
    result: result,
    error: runErrorLine(result)
  };
  // Same straddle rule as runManualBackup: a run that outlives a
  // tray-lock must merge its record, never rewrite history.json
  // from the emptied jobHistory.
  saveRunRecord(job, jobRecord);
  notifyJobsUpdated();
  activeJobs.delete(runJobId);
  activeEngines.delete(runJobId);
  // The run is over: let the next queued backup start.
  pumpBackupQueue().catch(function (e) { console.error('[Scheduler] queue pump failed:', e && e.message ? e.message : e); });
  // A stopped run sends no finished/failed email — the user asked
  // for the stop, it is not a failure.
  if (!result.cancelled) notifyEmail(jobRecord.success ? 'finished' : 'failed', jobRecord);
  return { success: result.success, job: job, result: result };
}

ipcMain.handle('job-run-backup', async (event, jobId) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const job = jobHistory.find(j => j.id === jobId);
  if (!job) {
    return { success: false, error: 'Job not found' };
  }
  const jobName = job.name || 'Unnamed Job';
  // Never run the same job twice at once (see backup-run-full).
  // Queued counts too — a job waiting in the queue is already
  // going to run.
  if (isJobActiveOrQueued(jobName, job.id)) {
    return { success: false, error: 'ALREADY_RUNNING', message: `A backup of "${jobName}" is already running.`, name: jobName };
  }
  // Resolve removable drives first (the old handler skipped this
  // entirely, so a job whose disk had moved letters failed inside
  // the engine with a confusing error).
  const src = await driveResolver.resolvePathAsync(jobPathValue(job.source), job.sourceDriveMatch || job.sourceVolumeLabel || null);
  const dst = await driveResolver.resolvePathAsync(jobPathValue(job.destination), job.destinationDriveMatch || job.destinationVolumeLabel || null);
  if (!jobHistory.includes(job)) return { success: false, error: 'Job was deleted or changed before the backup started.' };
  // A missing SOURCE always blocks the run. A missing DESTINATION
  // blocks it only when its drive is provably absent: a destination
  // folder that does not exist yet is created by the engine, so
  // reporting "drive not found" for it was wrong.
  const missing = !src.found ? { which: 'source', res: src } : ((!dst.found && dst.drivePresent === false) ? { which: 'destination', res: dst } : null);
  if (missing) {
    const errText = `${missing.which === 'source' ? 'Source' : 'Destination'} drive not found: ${missing.res.path} — plug the disk back in and run again.`;
    appendAppLog('error', `Manual backup "${jobName}" FAILED: ${errText}`);
    notifyEmail('failed', { name: jobName, type: 'full', files: 0, size: 0, duration: 0, error: errText });
    return { success: false, error: 'SOURCE_DRIVE_NOT_FOUND', message: errText, name: jobName, status: 'failed' };
  }

  // Use the job's full configuration — the old handler rebuilt a
  // partial config that dropped the include/exclude patterns, ran
  // FULL every time, and never passed the compression setting.
  const backupConfig = {
    name: job.name,
    source: src.remapped ? src.path : job.source,
    destination: dst.remapped ? dst.path : job.destination,
    compression: job.compression,
    compress: job.compress,
    encryptionEnabled: job.encryptionEnabled === true,
    zipPasswordEnabled: job.zipPasswordEnabled === true,
    allowIncremental: job.allowIncremental,
    includePatterns: job.includePatterns,
    excludePatterns: job.excludePatterns,
    id: job.id,
    options: job.options || {}
  };
  if (backupConfig.encryptionEnabled) {
    const pw = resolveBackupPassword(backupConfig);
    if (!pw) return { success: false, error: 'ENCRYPTION_PASSWORD_REQUIRED' };
    backupConfig.encryptionPassword = pw;
  }
  if (backupConfig.zipPasswordEnabled) {
    const zpw = resolveZipPassword(backupConfig);
    if (!zpw) return { success: false, error: 'ZIP_PASSWORD_REQUIRED' };
    backupConfig.zipPassword = zpw;
  }

  const useIncremental = backupConfig.allowIncremental === true && (job.runCount > 0 || (job.runs && job.runs.length > 0));
  const runType = useIncremental ? 'incremental' : 'full';
  // Re-check after the awaits above: a second call for the same job
  // can pass the first check while this one is still resolving
  // drives, and the second must be ALREADY_RUNNING, not queued
  // behind the first (it IS the same job).
  if (isJobActiveOrQueued(jobName, job.id)) {
    return { success: false, error: 'ALREADY_RUNNING', message: `A backup of "${jobName}" is already running.`, name: jobName };
  }
  // One backup at a time: run now, or join the FIFO queue behind
  // the running backup and return immediately — the caller gets
  // { queued: true } and the run starts when its turn comes.
  if (isBackupRunning() || backupQueue.length) {
    enqueueBackup({ kind: 'manual-job', job: job, backupConfig: backupConfig, runType: runType });
    return { success: true, queued: true, name: jobName };
  }
  return runManualJobBackup(job, backupConfig, runType);
});

// Stop a running backup. jobId is the job's id (job.id); the name is
// used as a fallback so runs started without a stored id (ad-hoc
// runs) stop too. Returns promptly — the run's own await unwinds
// through the engine's cancel flag, deletes the partial artifact
// and records the run as 'cancelled'. Stopping a job that is not
// running is NOT_RUNNING, not an error.
// Stop a running backup. Shared by the local Stop button
// (job-stop-backup) and the Backup Client provider
// (backupClientStopJob) — one code path, so a remote stop cancels
// through the exact same engine cancel flag as a local one.
// Returns { success, stopped, error }. NOT_RUNNING is not an error.
function stopJobById(jobId) {
  let name = null;
  if (jobId) {
    const job = jobHistory.find((j) => j.id === jobId);
    if (job) name = job.name;
  }
  let stopped = 0;
  for (const [key, engine] of activeEngines) {
    const a = activeJobs.get(key);
    if (!a) continue;
    if ((jobId && a.jobId === jobId) || (name && a.name === name)) {
      try { engine.requestCancel(); stopped++; } catch (e) {}
    }
  }
  if (!stopped) return { success: false, error: 'NOT_RUNNING' };
  return { success: true, stopped: stopped };
}

ipcMain.handle('job-stop-backup', async (event, jobId) => {
  return stopJobById(jobId);
});

ipcMain.handle('job-restore', async (event, jobId) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  const job = jobHistory.find(j => j.id === jobId);
  if (!job) {
    return { success: false, error: 'Job not found' };
  }
  
  if (!job.result || !job.result.backup_path) {
    return { success: false, error: 'Job has no backup to restore' };
  }
  
  const restoreDir = promptRestoreDir();
  if (!restoreDir) {
    return { success: false, error: 'Restore cancelled' };
  }

  // An encrypted job's restore used to call restore_all with no
  // password at all, so it always failed with "password required".
  // Resolve it the same way a backup run does (typed password, then
  // the vault when unlocked).
  let restorePassword = null;
  if (job.encryptionEnabled === true) {
    restorePassword = resolveBackupPassword({ id: job.id, encryptionEnabled: true });
    if (!restorePassword) return { success: false, error: 'ENCRYPTION_PASSWORD_REQUIRED', message: 'This backup is encrypted. Unlock the vault (or enter the backup password) and try again.' };
  }
  // A job with a ZIP password needs that password too (a layered
  // backup's inner ZIP, or a plain password-protected ZIP). Resolve
  // it the same way; when it is missing the restore reports
  // ZIP_PASSWORD_REQUIRED and the Restore page asks for it.
  let restoreZipPassword = null;
  if (job.zipPasswordEnabled === true) {
    restoreZipPassword = resolveZipPassword({ id: job.id, zipPasswordEnabled: true });
    if (!restoreZipPassword) return { success: false, error: 'ZIP_PASSWORD_REQUIRED', message: 'This backup is also password-protected (ZIP). Unlock the vault (or enter the ZIP password on the Restore page) and try again.' };
  }
  const restoreEngine = new RestoreEngine({ metaDir: getBackupMetaDir() });
  const result = await restoreEngine.restore_all(job.result.backup_path, restoreDir, restorePassword, { zipPassword: restoreZipPassword, jobKeyRaw: job.jobId || job.name || null });
  // obs8b fix #1: remember the (default) restore dir used here, so
  // the startup .tvtmp sweep can cover it on the next launch.
  if (result && result.success !== false) recordRestoreDir(restoreDir);

  return { success: result.success, files_restored: result.files_restored || 0, errors: result.errors || [] };
});

// Delete a job completely (template + history + waiting + schedule)
// — delete means delete. Shared by the local Jobs view (job-delete)
// and the Backup Client provider (backupClientDeleteJob): one code
// path, so a remote delete removes exactly what a local delete
// removes. Returns { success, error }. Note the local handler
// gates on the Master Password, and
// the provider re-checks the gate too (backupClientDeleteJob
// refuses with SERVER_LOCKED while the gate is closed) — delete is
// gate-refused like the other writes; only Stop is exempt, because
// it needs no job store and no vault key.
function deleteJobById(jobId) {
  // Round 2 #13: the template file is NOT always named after the
  // job's id or name. job-save-config names it <fileId>.json where
  // fileId is the id the wizard generated — but a job folded from
  // legacy run records (no jobId) carries the RUN's id, so neither
  // `<id>.json` nor `<name>.json` matches and the template survived
  // the delete, came back on the next start as a PENDING template,
  // and the scheduler fired it for the missed daily slot. Scan the
  // jobs dir and delete every template whose content matches this
  // job by id or by name — except one that belongs to a different
  // job still listed (same-name jobs stay separate tasks).
  const jobsDir = path.join(app.getPath('userData'), '.techvision', 'jobs');
  function deleteTemplateFiles(id, name, source, destination, knownFiles) {
    const removed = [];
    try {
      if (!fs.existsSync(jobsDir)) return removed;
      // A loaded template's own file is known by name from load time
      // (job.templateFile) — delete it directly instead of relying
      // only on the content scan below. This closes the silent-
      // success hole: a file the scan skips (unreadable under an odd
      // filename, content that matches nothing) used to survive
      // while delete still reported success, so the row vanished and
      // the template came back on the next start. Unlink needs no
      // read, so even a corrupt or read-locked file is removed; a
      // file that cannot be unlinked fails the delete loudly instead
      // of lying about it. A known file already gone from disk is
      // simply skipped — the job is already gone for good.
      for (const known of new Set(knownFiles || [])) {
        if (!known) continue;
        const kp = path.join(jobsDir, known);
        if (!fs.existsSync(kp)) continue;
        try { fs.unlinkSync(kp); removed.push(known); console.log(`[Main] Deleted job template file: ${kp}`); }
        catch (e) { throw new Error(`Cannot delete job template ${known}: ${e.message}`); }
      }
      // Ids of jobs other than the one being deleted: a template
      // whose content id is one of these belongs to that other job
      // and must survive even if the name matches.
      const otherIds = new Set(jobHistory.filter(j => j.id !== id).map(j => j.id).filter(Boolean));
      for (const file of fs.readdirSync(jobsDir)) {
        if (!file.endsWith('.json') || file === 'history.json' || file === 'waiting.json') continue;
        const p = path.join(jobsDir, file);
        // Read the template FIRST: the filename alone cannot tell
        // whose job it is — a legacy <name>.json may belong to a
        // different live job that happens to share the name, and a
        // file named <id>.json may carry another job's content.
        // An unreadable file that could be this job's own template
        // (<id>.json / <name>.json) makes deletion inconclusive:
        // report failure instead of claiming success with a live
        // template. Any other unreadable file is skipped (logged) —
        // it belongs to another job or is junk, and must not block
        // every delete forever.
        let content;
        try {
          content = JSON.parse(fs.readFileSync(p, 'utf-8'));
        } catch (e) {
          console.error(`[Main] Skipping unreadable job template file during delete: ${p} (${e.message})`);
          if (file === id + '.json' || file === name + '.json') {
            throw new Error(`Cannot verify job template ${file}: ${e.message}`);
          }
          continue;
        }
        const cid = content && content.id;
        const cname = content && content.name;
        let match = false;
        if (cid && cid === id) match = true;
        else if (cname && cname === name) {
          // Same name, but the file may belong to a different job
          // that happens to share the name — keep it, unless it
          // is the same job by paths (a stale second template
          // file for this job: an old <name>.json plus the
          // current <id>.json both survive a delete otherwise).
          const samePaths = source && destination && content.source && content.destination
            && jobPathValue(content.source) === jobPathValue(source)
            && jobPathValue(content.destination) === jobPathValue(destination);
          if (!(cid && otherIds.has(cid)) || samePaths) match = true;
        }
        if (match) {
          try { fs.unlinkSync(p); removed.push(file); console.log(`[Main] Deleted job template file: ${p}`); }
          catch (e) { throw new Error(`Cannot delete job template ${file}: ${e.message}`); }
        }
      }
    } catch (e) { console.error('[Main] Failed to scan jobs dir for templates:', e.message); throw e; }
    return removed;
  }
  let idx = jobHistory.findIndex(j => j.id === jobId);
  if (idx < 0) idx = jobHistory.findIndex(j => j.name === jobId);
  if (idx >= 0) {
    const job = jobHistory[idx];
    // Old name/id files can represent the same task. Remove their
    // in-memory entries too, or a remaining schedule recreates history.
    const sameTask = j => j.id === job.id || (j.name === job.name
      && job.source && job.destination
      && jobPathValue(j.source) === jobPathValue(job.source)
      && jobPathValue(j.destination) === jobPathValue(job.destination));
    const deleting = jobHistory.filter(sameTask);
    if ([...activeJobs.values()].some(a => deleting.some(j => a.jobId ? a.jobId === j.id : a.name === j.name))) {
      return { success: false, error: 'This backup is running. Wait for it to finish before deleting the job.' };
    }
    try { deleteTemplateFiles(job.id, job.name, job.source, job.destination, deleting.filter(j => j.loaded).map(j => j.templateFile)); }
    catch (e) { return { success: false, error: e.message }; }
    const previous = jobHistory;
    jobHistory = jobHistory.filter(j => !sameTask(j));
    if (!saveJobHistory()) {
      jobHistory = previous;
      return { success: false, error: 'Could not save deleted job history. Deletion is incomplete; please retry.' };
    }
    saveWaitingState();
    notifyJobsUpdated();
    return { success: true };
  }
  // Orphan: no job in memory matches, but a template file may still
  // exist on disk. Delete it (by content match) and persist the
  // history — before this the handler returned success without ever
  // saving, so any run records on disk came back on the next start.
  let removed;
  try { removed = deleteTemplateFiles(jobId, jobId); }
  catch (e) { return { success: false, error: e.message }; }
  // No blind fallback unlink of <jobId>.json here: if the content
  // scan skipped that file it either belongs to a different live job
  // or is unreadable, and both must survive the delete.
  if (removed.length) {
    if (!saveJobHistory()) return { success: false, error: 'Could not save deleted job history.' };
    saveWaitingState(); notifyJobsUpdated(); return { success: true };
  }
  return { success: false, error: 'Job not found' };
}

ipcMain.handle('job-delete', async (event, jobId) => {
  // Entry gate (Problem 5): no saved state before the master password.
  if (!isGateOpen()) return { success: false, error: 'GATE_LOCKED' };
  return deleteJobById(jobId);
});

function promptRestoreDir() {
  // Return a default restore directory
  return path.join(app.getPath('documents'), 'TechVision Restores');
}

