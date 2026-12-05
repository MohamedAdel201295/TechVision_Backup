/**
 * TechVision Backup - Standalone Backup Server (Phase 1, 2026-12-03)
 *
 * The Backup server, fully separate from the Cloud server: its own
 * users (backup-users.json), its own scrypt passwords, its own
 * sessions, its own audit log, its own login lockout. It owns NO
 * socket: the shared HTTPS listener on port 8443 (created by
 * cloud-server.js) routes /api/backup/login, /api/backup/logout and
 * /api/backup/* here, and everything else to the Cloud app. The
 * Backup app keeps working while the Cloud app is stopped — the
 * listener only goes down when BOTH apps are off.
 *
 * What moved here from cloud-server.js (verbatim, same behaviour):
 * validateBackupJobConfig, the Backup roles, backupJobKeys /
 * normalizeBackupJobs / stripPasswordKeys, the scrypt helpers, the
 * audit log, the per-job restriction, the notifications collector,
 * the path jail, the login lockout, and the whole /api/backup/*
 * dispatcher (jobs, history, logs, running, drives, explore,
 * notifications, audit, disk ops, create/edit/delete/run/stop/
 * restore) — including every security fix already on dev2 (F1 job
 * name + jobsDir containment, F3 gate-checked reads, F4 fail-closed
 * disk guard, F6 drives throttle, the SERVER_LOCKED gate refusal on
 * disk mutations, the edit-conflict rev protection). The local
 * Backup (jobs on this machine) is untouched — the provider main.js
 * passes in is the same one the Cloud server used.
 *
 * What is new here: the user store (backup-users.json — username +
 * scrypt hash + backupRole + optional backupJobs restriction +
 * optional roots list, the folders a non-Admin user may use), the
 * sessions, and the login/logout endpoints (POST /api/backup/login
 * answers { token, user, backupRole } — there is no /api/info on
 * the Backup app). Backup users have NO Cloud roots and NO
 * read/write flag: their folders are their own `roots`, and Admin
 * may use any absolute path on the server (same rule as before).
 */
'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
// Backup Client (Phase 1): server drive enumeration for the
// read-only Disk Management screen (GET /api/backup/drives).
// Backup Client (Phase 2): full Server Disk Management
// (backup-disks.js) and the Audit Log.
const backupDrives = require('./backup-drives.js');
const backupDisks = require('./backup-disks.js');


// Same scrypt parameters as the vault (vault.js). Cloud user
// passwords created before this upgrade used N=16384; they still
// verify (see verifyPassword) and are re-hashed at the new N on
// first successful login (see _migrateUserHash). New users and
// password changes always hash at the new N.
const SCRYPT_OPTS = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const SCRYPT_OPTS_LEGACY = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const TOKEN_TTL_MS = 12 * 60 * 60 * 1000;
// Absolute session cap (fix #5, 2026-12-01): a token dies 7 days
// after creation no matter how active it was — the 12h sliding
// expiry alone let a token live forever while the client kept
// using it.
const TOKEN_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_LOGIN_FAILS = 5;
const LOCKOUT_MS = 10 * 60 * 1000;

const MAX_JSON_BYTES = 1024 * 1024;
const MAX_AUDIT_ENTRIES = 1000;

// F6: light per-session throttle for GET /api/backup/drives —
// listServerDrives spawns PowerShell on Windows, so the same
// session re-reading drives inside this window gets its cached
// answer instead of a fresh enumeration. 5s is short enough that
// the Drives view never looks stale, long enough to blunt a
// polling loop. The cache rides on the session object, so it dies
// with the session (logout / expiry) and never leaks across users.
const DRIVES_THROTTLE_MS = 5000;

// --- Backup Client (Phase 2): job-config validation ---
// The server never trusts a client-built job: every field is
// validated here before the provider sees it. Returns { error } or
// { config, passwords } where config is the whitelisted job shape
// (no password values in it) and passwords carries the two optional
// job passwords separately, so they can be stored in the server
// vault without ever being written to a job file or a log.
// `isUpdate` relaxes the password rule: editing a password job
// keeps its stored password unless a new one is explicitly given.
// It also relaxes the pattern rule the same way: an update that
// omits a pattern key keeps the stored patterns (key-absent means
// "keep", only a present key — even an empty one — replaces them).
// Schedule shape is the local one (see job-wizard.js / the
// scheduler in main.js): { enabled, frequency: Daily | Weekly |
// Monthly | Custom, time: 'HH:MM', days: [0..6] for Custom }.
// `type` is accepted as an alias for `frequency` (the Phase 1
// public job shape reported it as `type`).
const BACKUP_COMPRESSIONS = ['none', 'standard', 'advanced'];
const BACKUP_FREQUENCIES = ['Daily', 'Weekly', 'Monthly', 'Custom'];
function validateBackupJobConfig(body, isUpdate) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return { error: 'Job is required.' };
  const name = String(body.name == null ? '' : body.name).trim();
  if (!name) return { error: 'Job name is required.' };
  if (name.length > 128) return { error: 'Job name must be at most 128 characters.' };
  // F1 (HIGH): a job name is also a file name on the server — the
  // template is saved as <name>.json under jobsDir and the legacy
  // migration unlinks <name>.json. A name with a slash or
  // backslash (../../cloud, ..\vault, history) escapes jobsDir and
  // deletes the server's own files, so it is rejected here, before
  // the provider ever sees it. saveJobTemplate enforces the same
  // rule as defence in depth. No legitimate job name contains a
  // slash, a backslash, a control character, or is exactly . / ...
  if (/[/\\\x00-\x1f\x7f]/.test(name)) return { error: 'Job name must not contain / or \\ or control characters.' };
  if (name === '.' || name === '..') return { error: 'Job name must not be . or ...' };
  const source = String(body.source == null ? '' : body.source).trim();
  const destination = String(body.destination == null ? '' : body.destination).trim();
  if (!source) return { error: 'Source folder is required.' };
  if (!destination) return { error: 'Destination folder is required.' };
  if (!path.isAbsolute(source)) return { error: 'Source must be an absolute path on the server.' };
  if (!destination || !path.isAbsolute(destination)) return { error: 'Destination must be an absolute path on the server.' };
  if (path.normalize(source) === path.normalize(destination)) return { error: 'Source and destination must be different folders.' };
  const compression = String(body.compression == null || body.compression === '' ? 'standard' : body.compression).trim().toLowerCase();
  if (BACKUP_COMPRESSIONS.indexOf(compression) < 0) return { error: 'Compression must be one of: none, standard, advanced.' };
  const scheduleIn = (body.schedule && typeof body.schedule === 'object') ? body.schedule : {};
  const enabled = !!scheduleIn.enabled;
  let frequency = 'Daily';
  if (scheduleIn.frequency !== undefined && scheduleIn.frequency !== null && String(scheduleIn.frequency) !== '') {
    frequency = String(scheduleIn.frequency).trim();
  } else if (scheduleIn.type !== undefined && scheduleIn.type !== null && String(scheduleIn.type) !== '') {
    frequency = String(scheduleIn.type).trim();
  }
  const freqNorm = BACKUP_FREQUENCIES.find((f) => f.toLowerCase() === frequency.toLowerCase());
  if (!freqNorm) return { error: 'Schedule frequency must be one of: Daily, Weekly, Monthly, Custom.' };
  const time = String(scheduleIn.time == null || scheduleIn.time === '' ? '02:00' : scheduleIn.time).trim();
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(time)) return { error: 'Schedule time must be HH:MM (24-hour).' };
  let days = [];
  if (Array.isArray(scheduleIn.days)) {
    days = scheduleIn.days.map((d) => Number(d)).filter((d) => Number.isInteger(d) && d >= 0 && d <= 6);
    if (days.length !== scheduleIn.days.length) return { error: 'Schedule days must be numbers 0 (Sunday) to 6 (Saturday).' };
  }
  if (enabled && freqNorm === 'Custom' && !days.length) return { error: 'A custom schedule needs at least one day selected.' };
  const patterns = (v, what) => {
    if (v === undefined || v === null) return [];
    if (!Array.isArray(v)) return { error: what + ' must be a list.' };
    if (v.length > 50) return { error: what + ' must have at most 50 entries.' };
    for (const p of v) {
      if (typeof p !== 'string' || !p.trim() || p.length > 256) return { error: what + ' entries must be non-empty text (max 256 characters).' };
    }
    return v.map((p) => p.trim());
  };
  // Update semantics for patterns: a key the update OMITS entirely
  // keeps the job's stored patterns — the provider merges the config
  // over the stored job, so a config without the key leaves them
  // alone. Only a key that is PRESENT replaces them, so an explicit
  // [] still clears. Without this, every edit from a client that
  // does not send patterns (the Backup Client form has no pattern
  // fields) silently wiped them. Creates always get both keys
  // (empty when omitted). Key-absent is NOT the same as
  // key-present-empty: never treat a missing key as "clear".
  const incPresent = body.includePatterns !== undefined;
  const excPresent = body.excludePatterns !== undefined;
  const inc = patterns(body.includePatterns, 'Include patterns');
  if (inc && inc.error) return { error: inc.error };
  const exc = patterns(body.excludePatterns, 'Exclude patterns');
  if (exc && exc.error) return { error: exc.error };
  const encryptionEnabled = body.encryptionEnabled === true;
  const zipPasswordEnabled = body.zipPasswordEnabled === true;
  const passwords = {};
  if (typeof body.encryptionPassword === 'string' && body.encryptionPassword) passwords.encryptionPassword = body.encryptionPassword;
  if (typeof body.zipPassword === 'string' && body.zipPassword) passwords.zipPassword = body.zipPassword;
  if (!isUpdate) {
    if (encryptionEnabled && !passwords.encryptionPassword) return { error: 'This job is encrypted: a backup password is required.' };
    if (encryptionEnabled && passwords.encryptionPassword.length < 1) return { error: 'This job is encrypted: a backup password is required.' };
    if (zipPasswordEnabled && !passwords.zipPassword) return { error: 'This job has a ZIP password: enter one.' };
  }
  if (passwords.encryptionPassword !== undefined && passwords.encryptionPassword.length > 256) return { error: 'Backup password is too long.' };
  if (passwords.zipPassword !== undefined && passwords.zipPassword.length > 256) return { error: 'ZIP password is too long.' };
  const config = {
    name: name,
    source: path.normalize(source),
    destination: path.normalize(destination),
    compression: compression,
    compress: compression !== 'none',
    allowIncremental: body.allowIncremental === true,
    encryptionEnabled: encryptionEnabled,
    zipPasswordEnabled: zipPasswordEnabled,
    schedule: { enabled: enabled, frequency: freqNorm, time: time, days: days },
  };
  // Pattern keys are added only when present (or on create, where
  // they default to []): an update that omits a key leaves it out
  // of the config, so the stored patterns survive the merge.
  if (incPresent || !isUpdate) config.includePatterns = inc;
  if (excPresent || !isUpdate) config.excludePatterns = exc;
  return { config: config, passwords: passwords };
}

// --- Backup Client (Phase 1): Backup permission roles ---
// One role per Cloud user, independent of the Cloud read/write flag:
//   'none'     — no Backup access at all (the default for every
//                 pre-existing user: access is granted explicitly
//                 by the server admin, never inherited silently).
//   'viewer'   — read-only: jobs, history, logs, running jobs, drives.
//   'operator' — Phase 2: create / edit / run / delete (delete is
//                 allowed for Operator AND Admin by decision).
//   'admin'    — Phase 2: everything, plus user management and full
//                 Server Disk Management from the client tab.
// Phase 1 has NO write endpoints at all, so 'viewer', 'operator'
// and 'admin' all read exactly the same things — the roles exist
// now so Phase 2 can enforce them without a migration.
const BACKUP_ROLES = ['none', 'viewer', 'operator', 'admin'];
const BACKUP_VIEW_ROLES = ['viewer', 'operator', 'admin'];
// Phase 2: who may CHANGE things. Viewer is view-only; Operator
// does everything except user management and full Disk Management
// (but CAN delete, by approved decision); Admin does everything.
const BACKUP_WRITE_ROLES = ['operator', 'admin'];
const BACKUP_ADMIN_ROLES = ['admin'];
function backupRoleOf(user) {
  const r = user && typeof user.backupRole === 'string' ? user.backupRole.trim().toLowerCase() : '';
  return BACKUP_ROLES.indexOf(r) >= 0 ? r : 'none';
}
function canBackupView(user) {
  return BACKUP_VIEW_ROLES.indexOf(backupRoleOf(user)) >= 0;
}

// --- Backup Client (Phase 3): per-job restriction keys ---
// A job's STABLE identity. The public job shape does not carry
// templateFile in Phase 2, and `id` is UNSTABLE for legacy
// templates (normalizeJobObject assigns a random id on every load
// — racefix finding), so neither alone is a safe restriction key.
// A job therefore carries every stable key it has, and a
// restriction matches when ANY of them is allowed:
//   'file:<templateFile>' — the template file on disk, e.g.
//     'file:job-abc123.json'. Stable across restarts AND across
//     edits (saveJobTemplate re-saves under the same file id).
//     A legacy '<name>.json' template keeps this key across
//     restarts too; its first edit re-saves it as '<id>.json'
//     (file id = the job id), so the file key changes then —
//     which is why the id key below is stored alongside it.
//   'id:<id>' — the job id. Stable for every job the current code
//     creates (the id is written into the template file and the
//     history records), and for run-only jobs (their jobId is in
//     history.json). Unstable ONLY for a legacy template that was
//     never edited — exactly the case the file key covers.
// Storing both keys per job (the Admin UI does) makes a
// restriction survive a restart AND a legacy-job edit. Two jobs
// never share a key (template files and ids are unique per job),
// so "match any" cannot leak a different job.
// A job key is a filename or an id — never a secret.
function backupJobKeys(job) {
  const keys = [];
  if (job && typeof job.templateFile === 'string' && job.templateFile) keys.push('file:' + job.templateFile);
  if (job && (typeof job.id === 'string' || typeof job.id === 'number') && String(job.id)) keys.push('id:' + String(job.id));
  return keys;
}

// Normalize a stored backupJobs value: an array of key strings,
// trimmed, de-duplicated, empties dropped. Anything else is not a
// usable list — callers treat non-arrays as "leave it alone"
// (editUser) or "no restriction" (reads). An empty array means
// unrestricted, exactly like a missing field.
function normalizeBackupJobs(value) {
  if (!Array.isArray(value)) return null;
  const seen = new Set();
  const out = [];
  for (const v of value) {
    const s = String(v == null ? '' : v).trim();
    if (!s || seen.has(s)) continue;
    seen.add(s);
    out.push(s);
  }
  return out;
}

// Defense in depth: no password value ever leaves the server in a
// /api/backup/* response. The provider (main.js) already strips
// them; this strips again — recursively, any key whose name
// contains "password" — so a future provider change cannot leak
// one either. Applied to every Backup payload before it is sent.
// A boolean flag is never a secret: keys like zipPasswordEnabled
// only say a password EXISTS (the client already shows that), so
// they survive — only string/object values are stripped.
function stripPasswordKeys(value) {
  if (Array.isArray(value)) return value.map(stripPasswordKeys);
  if (value && typeof value === 'object') {
    const out = {};
    for (const k of Object.keys(value)) {
      if (/password/i.test(k) && typeof value[k] !== 'boolean') continue;
      out[k] = stripPasswordKeys(value[k]);
    }
    return out;
  }
  return value;
}

function hashPassword(password, saltB64) {
  const salt = saltB64 ? Buffer.from(saltB64, 'base64') : crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 32, SCRYPT_OPTS);
  return { salt: salt.toString('base64'), hash: hash.toString('base64') };
}

// Async on purpose: scrypt blocks the event loop for ~50-100 ms, and
// login is the one endpoint anyone on the network can hit repeatedly.
// Tries the current N first, then the legacy N=16384 (users created
// before the N upgrade). A wrong password fails BOTH, so it still
// fails exactly as before — the two Ns are never told apart.
function _scryptCheck(password, salt, expected, opts) {
  return new Promise((resolve) => {
    crypto.scrypt(password, salt, 32, opts, (err, actual) => {
      if (err) return resolve(false);
      resolve(actual.length === expected.length && crypto.timingSafeEqual(actual, expected));
    });
  });
}

function verifyPassword(password, saltB64, hashB64) {
  return verifyPasswordDetailed(password, saltB64, hashB64).then((r) => r.ok);
}

// Same as verifyPassword, but also reports whether the stored hash
// verified at the legacy N — the caller re-hashes it at the current
// N then (login-time migration; see _migrateUserHash). `legacy` is
// only ever true together with `ok: true`: a wrong password never
// triggers a migration.
async function verifyPasswordDetailed(password, saltB64, hashB64) {
  let salt, expected;
  try {
    salt = Buffer.from(saltB64, 'base64');
    expected = Buffer.from(hashB64, 'base64');
  } catch (e) { return { ok: false, legacy: false }; }
  if (await _scryptCheck(password, salt, expected, SCRYPT_OPTS)) return { ok: true, legacy: false };
  if (await _scryptCheck(password, salt, expected, SCRYPT_OPTS_LEGACY)) return { ok: true, legacy: true };
  return { ok: false, legacy: false };
}

// Fixed dummy credentials, computed once at load: a login for a user
// that does not exist still runs one scrypt, so the timing does not
// reveal whether the user name exists.
const DUMMY_CREDENTIALS = hashPassword('techvision-dummy-password-never-a-real-user');

// The Backup server's own config section (backup.json `server`).
// No port lives here: the port is the SHARED listener's (8443,
// owned by the Cloud config) and the Backup page only displays it.
// No certificate lives here either: the TLS cert is shared
// transport, owned by the listener. `local` is the default mode —
// the Backup server's natural home is the same network, with no
// outside service.
function defaultBackupServerConfig() {
  return { enabled: false, accessMode: 'local' };
}

class BackupServer {
  // opts: { config, usersFile, onConfigChange, log, tunnelAddress,
  //         backup, backupAuditFile, isBackupGateLocked,
  //         backupNotifDriveIntervalMs }
  //   config: the backup.json object; the server reads cfg.server
  //   live on every request, so settings apply without a restart
  //   (except a bind change, which rebinds the shared listener).
  //   usersFile: absolute path of backup-users.json (the Backup
  //   user store — NOT cloud.json).
  //   log(level, message): audit log, e.g. main.js appendAppLog.
  //   tunnelAddress: the WireGuard server tunnel address (a bare
  //   IPv4 string, or a () => string getter evaluated at gate
  //   time — main passes one reading wireguard.json, the single
  //   source of truth). Used ONLY when an active app is in
  //   WireGuard mode: the per-app gate admits tunnel sources
  //   only then (see the gate decision in cloud-server.js), and
  //   a WG-mode app with no tunnel address refuses to start.
  //   The listener itself always binds 0.0.0.0 (Phase 4).
  //   backup: the Backup Client provider (same object main passed
  //   to the Cloud server — listJobs, listHistory, getLogs,
  //   listRunning, getJob, createJob, updateJob, deleteJob,
  //   runJob, stopJob, restoreJob). Absent, the /api/backup/*
  //   endpoints answer 503 instead of crashing.
  //   backupAuditFile: absolute path of the persistent Backup Audit
  //   Log file (backup-audit.json, next to cloud.json — the SAME
  //   file the Cloud server wrote before the move, so the audit
  //   history survives it). When unset the audit log lives in
  //   memory only.
  //   isBackupGateLocked: () => boolean — the Master Password gate.
  constructor(opts) {
    this.cfg = opts.config;
    this.usersFile = opts.usersFile;
    this.onConfigChange = opts.onConfigChange || (() => {});
    this.log = opts.log || (() => {});
    this.tunnelAddress = (opts && opts.tunnelAddress) || null;
    this.backup = (opts && opts.backup) || null;
    this.backupAuditFile = (opts && opts.backupAuditFile) || null;
    this.isBackupGateLocked = (opts && typeof opts.isBackupGateLocked === 'function') ? opts.isBackupGateLocked : (() => false);
    this._backupAuditMemory = []; // used when no audit file is configured
    this._backupNotif = {
      boot: crypto.randomBytes(8).toString('hex'),
      seq: 0,
      events: [], // last ~100, oldest dropped
      runSeeded: false,
      runMaxTs: null,
      runIdsAtMax: new Set(),
      driveStatus: {}, // drive name -> last seen status
      driveEvalAt: 0,
      driveCache: null,
    };
    this.backupNotifDriveIntervalMs = (opts && Number(opts.backupNotifDriveIntervalMs) > 0) ? Number(opts.backupNotifDriveIntervalMs) : 60000;
    this.sessions = new Map(); // token -> { user, root, roots, backupRole, expiresAt, createdAt }
    this.loginFails = new Map(); // 'login:<ip>' -> { fails, lockedUntil, lastFailAt }
    this._usersCache = null; // { users: [...] } — loaded lazily from usersFile
  }

  _serverCfg() {
    return this.cfg.server || (this.cfg.server = defaultBackupServerConfig());
  }

  // The mode this app wants, normalized. 'local' is the default:
  // direct from the same network, from the program itself, no
  // outside service. Anything else unknown normalizes to it — an
  // old or hand-edited config never silently becomes Normal (the
  // mode that advertises a public address).
  accessMode() {
    const m = String((this._serverCfg().accessMode) || 'local').trim().toLowerCase();
    if (m === 'normal' || m === 'tailscale' || m === 'wireguard') return m;
    return 'local';
  }

  // The RAW saved mode string (may be undefined when the field is
  // absent). The Cloud server's gate normalizes it itself and
  // fails closed on a present-but-garbage value — accessMode()
  // above must never be the gate's input, because its 'local'
  // fallback would hide a garbage mode from the gate.
  rawAccessMode() {
    return this._serverCfg().accessMode;
  }

  isAppOn() {
    return !!this._serverCfg().enabled;
  }

  status() {
    return {
      running: this.isAppOn(),
      port: 8443,
      accessMode: this.accessMode(),
      users: this._usersList().length,
    };
  }

  _audit(ip, user, action, detail) {
    // Strip newlines: a user name or file name must never be able to
    // forge log lines.
    const safe = (v) => String(v == null ? '' : v).replace(/[\r\n]+/g, ' ');
    this.log('info', `[Backup] ${safe(user) || '-'} @ ${safe(ip) || '-'}: ${safe(action)}${detail ? ' — ' + safe(detail) : ''}`);
  }

  // Record an access-mode switch in both audit channels (app.log
  // via _audit, persistent file via _backupAuditAppend). Called
  // from main.js after the save — the switch is a local-admin
  // action, so the actor is 'admin'. The modes passed are the
  // normalized ones.
  auditModeSwitch(oldMode, newMode, result, detail) {
    const change = String(oldMode) + ' -> ' + String(newMode);
    this._audit('local', 'admin', 'mode changed', change + (detail ? ' — ' + detail : ''));
    try {
      this._backupAuditAppend({ user: 'admin', role: 'admin', action: 'mode changed', jobId: null, jobName: null, result: result || 'ok', detail: change + (detail ? ' — ' + detail : '') });
    } catch (_) {}
  }

  // --- Backup user store (backup-users.json) ---
  // One file, one shape: { users: [ { name, passHash, salt,
  // backupRole, backupJobs?, roots? } ] }. Written atomically
  // (tmp + rename), like cloud.json. A corrupt or missing file
  // reads as no users — the server still starts, and the admin
  // creates users on the Backup Server page. The file is NEVER
  // read before the store is needed (lazy load), and every
  // mutation saves at once.
  _loadUsers() {
    if (this._usersCache) return this._usersCache;
    let data = null;
    try {
      if (this.usersFile && fs.existsSync(this.usersFile)) {
        data = JSON.parse(fs.readFileSync(this.usersFile, 'utf8'));
      }
    } catch (e) { data = null; }
    if (!data || typeof data !== 'object' || !Array.isArray(data.users)) data = { users: [] };
    this._usersCache = data;
    return data;
  }
  _saveUsers() {
    const data = this._loadUsers();
    if (!this.usersFile) return;
    try {
      const dir = path.dirname(this.usersFile);
      fs.mkdirSync(dir, { recursive: true });
      const tmp = this.usersFile + '.tmp-' + process.pid;
      fs.writeFileSync(tmp, JSON.stringify(data, null, 2));
      fs.renameSync(tmp, this.usersFile);
    } catch (e) {
      // A failed save must not crash the request that triggered it;
      // the in-memory store still holds the change for this run,
      // and the error is visible in the log. The next mutation
      // retries the write.
      try { this.log('error', '[Backup] Could not save backup-users.json: ' + (e && e.message ? e.message : e)); } catch (_) {}
    }
  }
  _usersList() {
    return this._loadUsers().users;
  }


  // --- Backup Client (Phase 2): persistent Audit Log ---
  // Every Backup Client command is recorded: who, their Backup
  // role, what, which job, when, and the result. The entries live
  // in backup-audit.json (capped at 1000, oldest dropped) so they
  // survive a server restart; an Admin reads them back through
  // GET /api/backup/audit. NO password value ever goes in: callers
  // pass only names, ids, paths and results — never a request body.
  _readBackupAuditFile() {
    if (!this.backupAuditFile) return this._backupAuditMemory.slice();
    try {
      const parsed = JSON.parse(fs.readFileSync(this.backupAuditFile, 'utf8'));
      return Array.isArray(parsed) ? parsed : [];
    } catch (e) { return []; }
  }
  _writeBackupAuditFile(entries) {
    if (!this.backupAuditFile) { this._backupAuditMemory = entries.slice(); return; }
    try {
      const dir = path.dirname(this.backupAuditFile);
      fs.mkdirSync(dir, { recursive: true });
      const tmp = this.backupAuditFile + '.tmp-' + process.pid;
      fs.writeFileSync(tmp, JSON.stringify(entries, null, 2));
      fs.renameSync(tmp, this.backupAuditFile);
    } catch (e) { this._backupAuditMemory = entries.slice(); }
  }
  // F3: is the server's Master Password gate locked right now?
  // The app wires this to () => !isGateOpen(); standalone /
  // harness servers never lock, so this is false there.
  _backupGateLocked() {
    try { return !!(this.isBackupGateLocked && this.isBackupGateLocked()); }
    catch (e) { return true; } // gate state unknown: fail closed
  }
  _backupAuditAppend(entry) {
    const safe = (v) => String(v == null ? '' : v).replace(/[\r\n]+/g, ' ').slice(0, 500);
    const rec = {
      ts: new Date().toISOString(),
      user: safe(entry.user),
      role: safe(entry.role),
      action: safe(entry.action),
      jobId: entry.jobId ? safe(entry.jobId) : null,
      jobName: entry.jobName ? safe(entry.jobName) : null,
      result: safe(entry.result),
      detail: entry.detail ? safe(entry.detail) : null,
    };
    const entries = this._readBackupAuditFile();
    entries.push(rec);
    while (entries.length > MAX_AUDIT_ENTRIES) entries.shift();
    this._writeBackupAuditFile(entries);
    return rec;
  }
  readBackupAudit(limit) {
    const entries = this._readBackupAuditFile();
    const n = Number(limit) > 0 ? Math.min(Number(limit), MAX_AUDIT_ENTRIES) : 500;
    return entries.slice(-n).reverse();
  }

  // --- Backup Client (Phase 3): per-job restriction, read live ---
  // The allowed job keys for this session, read from the user
  // record on EVERY request — never from the login-time session
  // snapshot, so an admin's restriction applies at once, with no
  // re-login. Null = unrestricted (no backupJobs field, or an
  // empty one): the user sees and manages all jobs, exactly as
  // in Phase 2. A Set = restricted to exactly those keys.
  _backupAllowedKeys(session) {
    if (!session || !session.user) return null;
    const u = (this._usersList() || []).find((x) => x.name === session.user);
    if (!u) return null;
    const jobs = normalizeBackupJobs(u.backupJobs);
    if (!jobs || !jobs.length) return null;
    return new Set(jobs);
  }
  // Is this job (or run, or event) visible to a restricted user?
  // Unrestricted (allowed === null) sees everything. A job is
  // allowed when ANY of its stable keys is in the set (see
  // backupJobKeys: a job carries its file key and its id key).
  // `jobOrKeys` is a job object, a keys array, or null (a run
  // whose job is gone: only its id key can still match).
  _backupJobAllowed(allowed, jobOrKeys) {
    if (allowed === null) return true;
    const keys = Array.isArray(jobOrKeys) ? jobOrKeys : backupJobKeys(jobOrKeys);
    return keys.some((k) => allowed.has(k));
  }

  // --- Backup Client (Phase 3): notifications ---
  // Detected lazily, on each /api/backup/notifications fetch — no
  // hooks into the backup engine. Two sources:
  //   * Failed backups: the provider's listHistory() against the
  //     watermark (newest run timestamp seen + the ids at that
  //     timestamp). A run is new when its timestamp is newer than
  //     the watermark, or shares it with an unseen id. The list
  //     is newest-first, so the scan stops at the first run older
  //     than the watermark — a 3000-run history costs one short
  //     scan, not a full walk. Only status 'failed' notifies (a
  //     cancelled run was stopped on purpose).
  //   * Nearly-full disks: listServerDrives() against the
  //     remembered status per drive. A transition INTO warning or
  //     critical notifies — including the first sight of a drive
  //     that is already nearly full (its state is current, not
  //     history). Recovery to ok/unknown is remembered silently,
  //     so a later re-fill notifies again. Drive evaluation is
  //     throttled (backupNotifDriveIntervalMs, default 60s) and
  //     cached — listServerDrives spawns PowerShell on Windows
  //     and must never run on every poll from every client.
  // The first history check only seeds the watermark (runs that
  // failed before the server started are history, not news — the
  // History tab already shows them). Events live in a bounded
  // in-memory ring (last 100); a server restart clears it, and
  // the boot id in every event id tells clients to re-seed.
  // Event payloads go through stripPasswordKeys like every other
  // Backup payload: job names, drive names, free/total bytes and
  // error text only — never a password value.
  _backupNotifPush(event) {
    const st = this._backupNotif;
    const clean = stripPasswordKeys(event);
    clean.id = 'evt-' + st.boot + '-' + (++st.seq);
    clean.seq = st.seq;
    clean.ts = clean.ts || new Date().toISOString();
    st.events.push(clean);
    while (st.events.length > 100) st.events.shift();
    return clean;
  }
  async _backupNotifCollect() {
    const st = this._backupNotif;
    try {
      if (this.backup && typeof this.backup.listHistory === 'function') {
        const runs = this.backup.listHistory() || [];
        if (!st.runSeeded) {
          // Baseline: remember what is already there, announce nothing.
          let maxTs = null;
          const ids = new Set();
          for (const r of runs) {
            const ts = String((r && r.timestamp) || '');
            if (!ts) continue;
            if (maxTs === null || ts > maxTs) { maxTs = ts; ids.clear(); ids.add(String(r.id || '')); }
            else if (ts === maxTs) ids.add(String(r.id || ''));
          }
          st.runMaxTs = maxTs;
          st.runIdsAtMax = ids;
          st.runSeeded = true;
        } else {
          // Newest-first: stop at the first run older than the mark.
          let newMaxTs = st.runMaxTs;
          // Union with the ids already seen at the max timestamp —
          // replacing the set with only the new ids would make the
          // old ones at the same timestamp look new again on the
          // next fetch and re-notify them.
          let newIds = new Set(st.runIdsAtMax);
          const jobKeysById = new Map();
          if (typeof this.backup.listJobs === 'function') {
            try {
              for (const j of (this.backup.listJobs() || [])) {
                if (j && j.id) jobKeysById.set(String(j.id), backupJobKeys(j));
              }
            } catch (e) { /* history still works without the map */ }
          }
          for (const r of runs) {
            const ts = String((r && r.timestamp) || '');
            if (!ts) continue;
            if (st.runMaxTs !== null && ts < st.runMaxTs) break;
            const isNew = st.runMaxTs === null || ts > st.runMaxTs || !st.runIdsAtMax.has(String(r.id || ''));
            if (isNew) {
              if (ts > (newMaxTs || '')) { newMaxTs = ts; newIds = new Set([String(r.id || '')]); }
              else newIds.add(String(r.id || ''));
              if (String(r.status || '').toLowerCase() === 'failed') {
                const keys = jobKeysById.get(String(r.jobId || '')) || (r.jobId ? ['id:' + String(r.jobId)] : []);
                this._backupNotifPush({
                  type: 'backup-failed',
                  jobName: r.jobName || r.name || 'Unnamed Job',
                  jobKeys: keys,
                  error: r.error || null,
                  ts: ts,
                });
              }
            }
          }
          st.runMaxTs = newMaxTs;
          st.runIdsAtMax = newIds;
        }
      }
    } catch (e) { /* a broken provider must never fail the endpoint */ }
    try {
      const now = Date.now();
      if (!st.driveCache || (now - st.driveEvalAt) >= this.backupNotifDriveIntervalMs) {
        let drives = [];
        try { drives = await backupDrives.listServerDrives(); } catch (e) { drives = []; }
        st.driveCache = Array.isArray(drives) ? drives : [];
        st.driveEvalAt = now;
      }
      for (const d of st.driveCache) {
        const name = String((d && (d.name || d.id)) || '');
        if (!name) continue;
        const status = String((d && d.status) || 'unknown');
        const prev = st.driveStatus[name];
        st.driveStatus[name] = status;
        if ((status === 'warning' || status === 'critical') && prev !== status) {
          this._backupNotifPush({
            type: status === 'critical' ? 'disk-critical' : 'disk-warning',
            drive: name,
            free: (d && typeof d.free === 'number') ? d.free : null,
            total: (d && typeof d.total === 'number') ? d.total : null,
          });
        }
      }
    } catch (e) { /* a broken drive listing must never fail the endpoint */ }
  }

  // --- Backup Client (Phase 2): is this absolute server path one
  // this session may use as a backup source / destination / restore
  // target? Admin may use any absolute path on the server (that is
  // what "browse all server drives" means). Operator / Viewer are
  // jailed to their Backup root(s): the resolved path must sit inside
  // one of them, symlinks included (realpath on both sides). A path
  // that does not exist yet (a new destination folder) is judged by
  // its nearest existing ancestor — the folder itself is created by
  // the backup engine, so "does not exist" must not mean "refused".
  // Design decision (recorded here, carried over from the Cloud
  // server the code moved from): browsing is jailed to the user's
  // Backup root(s) for Operator/Viewer;
  // Admin may browse all server drives.
  _backupPathAllowed(session, absPath) {
    if (!absPath || !path.isAbsolute(String(absPath))) return false;
    if (session && session.backupRole === 'admin') return true;
    const roots = (session && session.roots) || (session && session.root ? [session.root] : []);
    if (!roots.length) return false;
    let probe = path.normalize(String(absPath));
    while (!fs.existsSync(probe)) {
      const parent = path.dirname(probe);
      if (parent === probe) return false;
      probe = parent;
    }
    let realProbe;
    try { realProbe = fs.realpathSync(probe); } catch (e) { return false; }
    const remainder = path.relative(probe, path.normalize(String(absPath)));
    const resolved = remainder ? path.join(realProbe, remainder) : realProbe;
    for (const root of roots) {
      let realRoot;
      try { realRoot = fs.realpathSync(root); } catch (e) { continue; }
      const prefix = realRoot.endsWith(path.sep) ? realRoot : realRoot + path.sep;
      if (resolved === realRoot || resolved.startsWith(prefix)) return true;
    }
    return false;
  }

  _userRoots(u) {
    if (Array.isArray(u.roots) && u.roots.length) return u.roots.map((r) => path.normalize(String(r)));
    return u.root ? [path.normalize(String(u.root))] : [];
  }

  _rootDisplayName(root) {
    const base = String(root || '').replace(/[\\/]+$/, '');
    const m = /([^\\/]+)$/.exec(base);
    if (m) return m[1];
    const drive = /^([A-Za-z]):$/.exec(base);
    if (drive) return drive[1];
    return 'Cloud';
  }
  _rootDisplayNames(roots) {
    const names = [];
    for (const r of roots || []) {
      let name = this._rootDisplayName(r);
      if (names.indexOf(name) >= 0) {
        let n = 2;
        while (names.indexOf(name + ' (' + n + ')') >= 0) n++;
        name = name + ' (' + n + ')';
      }
      names.push(name);
    }
    return names;
  }
  // Resolve a client-relative path against a user's roots. With ONE
  // root the path resolves directly under it, exactly as before
  // (rel == '' is the root itself) — a single-root user sees no
  // extra folder level, in the browser, the DAV layer or the mapped
  // drive. With TWO OR MORE roots the first segment names the root
  // (its display name); the rest is jailed inside that root, and
  // rel == '' is the virtual root itself (no single target).
  // Returns { target, root, displayName, isVirtualRoot, isRoot } or
  // null when it escapes / names no root.
  // Decode a client-relative /api path until stable (at most 5
  // passes) BEFORE the jail check — the same double-encoding fix
  // _davRel applies to /dav (2026-12-01), extended to the /api
  // layer (obs8b #3, 2026-12-01). /api paths arrive once-decoded
  // (URLSearchParams on the ?path= query) or raw (JSON body), so a
  // double-encoded traversal (%252e%252e%252f -> %2e%2e%2f -> ../)
  // used to split into the single literal segment '%2e%2e%2f' and
  // land as a literal file inside the root. Decoding until stable
  // makes _jail see the real '../' and reject it. A decode that
  // throws stops the loop and keeps the last good value, so a
  // legit '%' in a name (e.g. '50%off.txt') still works — unlike
  // _davRel, a first decode that throws is NOT an error here:
  // /api names arrive raw and a bare '%' is a legal filename
  // character. Tradeoff (same as the DAV fix): a name that decodes
  // into a traversal within the cap is rejected even if it was
  // meant literally, and a 6x-encoded traversal still lands as a
  // literal file — cap limit, not an escape. _resolveUserPath is
  // the single choke point for every /api and /dav path, so this
  // covers list/download/upload/mkdir/delete/rename/copy and the
  // DAV Destination too; re-running it over an already-decoded
  // DAV rel is a no-op (stable strings decode to themselves, and
  // a throwing decode keeps the value).
  _decodeApiRel(rel) {
    let cur = String(rel || '');
    for (let i = 0; i < 5; i++) {
      let next;
      try { next = decodeURIComponent(cur); }
      catch (e) { break; }
      if (next === cur) break;
      cur = next;
    }
    return cur;
  }

  _resolveUserPath(roots, rel) {
    const clean = this._decodeApiRel(rel).replace(/^[/\\]+/, '').split(/[\\/]+/).filter((p) => p && p !== '.');
    const names = this._rootDisplayNames(roots);
    if (roots.length === 1) {
      const root = roots[0];
      const target = this._jail(root, clean.join('/'));
      if (target === null) return null;
      const realRoot = this._realRoot(root);
      return { target, root, displayName: names[0], isVirtualRoot: false, isRoot: realRoot !== null && target === realRoot };
    }
    if (!clean.length) return { target: null, root: null, displayName: '', isVirtualRoot: true, isRoot: false };
    const idx = names.indexOf(clean[0]);
    if (idx < 0) return null;
    const root = roots[idx];
    const target = this._jail(root, clean.slice(1).join('/'));
    if (target === null) return null;
    const realRoot = this._realRoot(root);
    return { target, root, displayName: names[idx], isVirtualRoot: false, isRoot: realRoot !== null && target === realRoot };
  }

  _realRoot(root) {
    try { return fs.realpathSync(root); } catch (e) { return null; }
  }

  // Jail a client-relative path inside the user's root. Returns the
  // absolute path, or null when it escapes (including via symlinks).
  _jail(root, rel) {
    let realRoot;
    try { realRoot = fs.realpathSync(root); }
    catch (e) { return null; }
    // A filesystem root is "D:\" (or "/") — it already ends with the
    // separator, so blindly appending another one ("D:\\") would make
    // every child path fail the prefix check.
    const prefix = realRoot.endsWith(path.sep) ? realRoot : realRoot + path.sep;
    const clean = String(rel || '').replace(/^[/\\]+/, '').split(/[\\/]+/).filter((p) => p && p !== '.').join(path.sep);
    const target = path.join(realRoot, clean);
    if (target !== realRoot && !target.startsWith(prefix)) return null;
    // Symlink escape: resolve the nearest existing ancestor.
    let probe = target;
    while (!fs.existsSync(probe)) {
      const parent = path.dirname(probe);
      if (parent === probe) break;
      probe = parent;
    }
    let realProbe;
    try { realProbe = fs.realpathSync(probe); }
    catch (e) { return null; }
    if (realProbe !== realRoot && !realProbe.startsWith(prefix)) return null;
    return target;
  }

  // Re-resolve a jailed path immediately before opening it (TOCTOU
  // fix, 2026-12-01). _jail checks the path, but a symlink in it
  // could be swapped between the check and the open — by another
  // request from an authenticated write user, or any other process
  // on the machine — and the open would then follow the swapped
  // link outside the root. This resolves the target (or, when it
  // does not exist yet, its nearest existing ancestor) through any
  // symlinks a second time, right at the open, and verifies the
  // resolved path is still inside the real root. Callers open the
  // RETURNED path, never the lexical one, so a swap after this
  // call cannot redirect the open: the returned path no longer
  // traverses the swappable link. The re-resolve and the open run
  // in the same synchronous stretch (no await between them), so no
  // other request can interleave there; and for the upload/PUT
  // rename — which happens after a long await while the file
  // streams — the destination is re-resolved AGAIN immediately
  // before the rename. Returns the resolved absolute path, or
  // null when it escapes.
  _resolveAtOpen(root, target) {
    let realRoot;
    try { realRoot = fs.realpathSync(root); }
    catch (e) { return null; }
    const prefix = realRoot.endsWith(path.sep) ? realRoot : realRoot + path.sep;
    if (target !== realRoot && !target.startsWith(prefix)) return null;
    let probe = target;
    while (!fs.existsSync(probe)) {
      const parent = path.dirname(probe);
      if (parent === probe) break;
      probe = parent;
    }
    let realProbe;
    try { realProbe = fs.realpathSync(probe); }
    catch (e) { return null; }
    if (realProbe !== realRoot && !realProbe.startsWith(prefix)) return null;
    const remainder = path.relative(probe, target);
    const resolved = remainder ? path.join(realProbe, remainder) : realProbe;
    if (resolved !== realRoot && !resolved.startsWith(prefix)) return null;
    return resolved;
  }

  _clientIP(req) {
    const fwd = req.socket && req.socket.remoteAddress ? req.socket.remoteAddress : '';
    return String(fwd).replace(/^::ffff:/, '');
  }

  _sendJson(res, code, obj) {
    const body = JSON.stringify(obj);
    res.writeHead(code, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
    res.end(body);
  }

  _readJsonBody(req) {
    return new Promise((resolve, reject) => {
      let size = 0;
      const chunks = [];
      req.on('data', (c) => {
        size += c.length;
        if (size > MAX_JSON_BYTES) { req.destroy(); reject(new Error('Request body too large.')); return; }
        chunks.push(c);
      });
      req.on('end', () => {
        try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); }
        catch (e) { reject(new Error('Invalid JSON body.')); }
      });
      req.on('error', reject);
    });
  }

  // Login lockout (same shape as the Cloud server's fix #7,
  // 2026-12-01, minus DAV — the Backup server has no DAV layer):
  // failures are counted per endpoint key ('login'), 5 fails ->
  // 10-minute lockout, and the audit lines name the IP + user,
  // never the password. The map key is '<endpoint>:<ip>'. The
  // Backup lockout map is its own instance, so a Backup lockout
  // never 429s a Cloud login from the same IP, and vice versa.
  _lockKey(ip, kind) { return (kind || 'login') + ':' + ip; }

  _lockInfo(ip, kind) {
    // Prune stale entries so the map does not grow forever: expired
    // locks and fail counts older than an hour.
    const now = Date.now();
    for (const [k, rec] of this.loginFails) {
      const locked = rec.lockedUntil && now < rec.lockedUntil;
      const recent = rec.lastFailAt && (now - rec.lastFailAt) <= 60 * 60 * 1000;
      if (!locked && !recent) this.loginFails.delete(k);
    }
    const rec = this.loginFails.get(this._lockKey(ip, kind));
    if (rec && rec.lockedUntil && Date.now() < rec.lockedUntil) return rec;
    return null;
  }

  _noteLoginFail(ip, kind, user) {
    const key = this._lockKey(ip, kind);
    const rec = this.loginFails.get(key) || { fails: 0, lockedUntil: 0, lastFailAt: 0 };
    rec.fails += 1;
    rec.lastFailAt = Date.now();
    if (rec.fails >= MAX_LOGIN_FAILS) {
      rec.lockedUntil = Date.now() + LOCKOUT_MS;
      rec.fails = 0;
      this._audit(ip, null, 'login locked out', `too many failed attempts (${MAX_LOGIN_FAILS})`);
      // Phase 4 (item 5): the lockout CREATION also goes to the
      // persistent Backup Audit Log (admin-only read) — one entry
      // per lockout, never one per 429, so the capped log cannot
      // flood. The attempted user name rides along (the caller
      // passes it); no password ever does.
      try {
        this._backupAuditAppend({ user: user || '', role: '', action: 'login locked out', jobId: null, jobName: null, result: 'locked', detail: `too many failed attempts (${MAX_LOGIN_FAILS}) from ${ip}` });
      } catch (_) {}
    }
    this.loginFails.set(key, rec);
  }

  // A successful login clears only that endpoint's fail count for
  // the IP — the other endpoint's count (if any) stands.
  _clearLoginFails(ip, kind) {
    this.loginFails.delete(this._lockKey(ip, kind));
  }


  _auth(req) {
    const h = req.headers.authorization || '';
    const m = /^Bearer\s+(\S+)$/.exec(h);
    if (!m) return null;
    const s = this.sessions.get(m[1]);
    if (!s) return null;
    if (Date.now() > s.expiresAt) { this.sessions.delete(m[1]); return null; }
    // Absolute cap: a session dies 7 days after creation no matter
    // how active it was — the sliding expiry below must never keep
    // a token alive past it. Sessions minted before the cap existed
    // carry no createdAt; grandfather them with a fresh 7-day window
    // from first use after the upgrade instead of killing them at
    // once. The expired session is deleted, so the next request
    // gets a clean 401 (same as an idle-expired token).
    if (s.createdAt == null) s.createdAt = Date.now();
    if (Date.now() > s.createdAt + TOKEN_MAX_AGE_MS) { this.sessions.delete(m[1]); return null; }
    // Sliding expiry: an actively used session stays alive; only an
    // idle one dies after 12 hours.
    s.expiresAt = Date.now() + TOKEN_TTL_MS;
    return s;
  }



  // --- users (passwords are never stored or returned in the clear) ---
  listUsers() {
    return this._usersList().map((u) => {
      const roots = this._userRoots(u);
      return {
        name: u.name,
        root: roots[0] || null,
        roots,
        backupRole: backupRoleOf(u),
        // Per-job restriction — the stable job keys this user may
        // see and manage. A list of filenames/ids, not a secret.
        // Absent/empty = unrestricted (sees all jobs).
        backupJobs: normalizeBackupJobs(u.backupJobs) || [],
      };
    });
  }

  // A Backup user's folders: the absolute folders a Viewer /
  // Operator may use as backup sources / destinations / restore
  // targets and browse in Explore. Admin ignores them (any
  // absolute path on the server). Validated on write: every entry
  // must be an absolute path to a folder that exists right now.
  // `roots` missing or empty is allowed ONLY for Admin — a Viewer /
  // Operator with no folders could not do anything at all.
  _validateRoots(roots, role) {
    if (roots === undefined || roots === null) return null; // caller decides: keep / default
    if (!Array.isArray(roots)) throw new Error('Folders must be a list of folders.');
    const seen = new Set();
    const out = [];
    for (const r of roots) {
      if (!r || !path.isAbsolute(String(r))) throw new Error('Each folder must be an absolute path.');
      const norm = path.normalize(String(r));
      let st = null;
      try { st = fs.statSync(norm); } catch (e) { st = null; }
      if (!st || !st.isDirectory()) throw new Error('Folder does not exist or is not a folder: ' + norm);
      if (seen.has(norm.toLowerCase())) throw new Error('The same folder is listed twice: ' + norm);
      seen.add(norm.toLowerCase());
      out.push(norm);
    }
    if (!out.length && role !== 'admin') throw new Error('At least one folder is required.');
    return out;
  }

  addUser(name, password, roots, backupRole, backupJobs) {
    const clean = String(name || '').trim();
    if (!clean) throw new Error('User name is required.');
    if (typeof password !== 'string' || password.length < 12) {
      throw new Error('Password must be at least 12 characters (this server is reachable from the internet).');
    }
    const users = this._usersList();
    if (users.some((u) => u.name === clean)) throw new Error('A user with this name already exists.');
    // Backup role: 'none' unless the admin grants one — a missing
    // or invalid value never silently becomes a higher role.
    const role = backupRoleOf({ backupRole: backupRole });
    const validatedRoots = this._validateRoots(roots, role);
    const { salt, hash } = hashPassword(password);
    // Phase 3: per-job restriction (optional — the Add form does not
    // offer it, but the field is accepted so a future caller can).
    // An empty list is stored as "no field" — absent = unrestricted.
    const jobs = normalizeBackupJobs(backupJobs);
    const rec = { name: clean, passHash: hash, salt, backupRole: role };
    if (validatedRoots && validatedRoots.length) rec.roots = validatedRoots;
    else if (validatedRoots && !validatedRoots.length) rec.roots = [];
    if (jobs && jobs.length) rec.backupJobs = jobs;
    users.push(rec);
    this._saveUsers();
    return { name: clean, root: (rec.roots && rec.roots[0]) || null, roots: (rec.roots || []).slice(), backupRole: role, backupJobs: jobs || [] };
  }

  // Edit a user: rename, rotate the password, replace the folders
  // list, change the Backup role, change the per-job restriction.
  // password ''/missing = keep the old one; roots missing = keep
  // the old list. A rename updates the user in place; the caller
  // (main.js) updates saved Backup client records that point at
  // this server. Any change drops the user's sessions at once:
  // the login-time snapshot (name, roots, role) must never outlive
  // the edit.
  editUser(name, updates) {
    const users = this._usersList();
    const u = users.find((x) => x.name === name);
    if (!u) throw new Error('User not found.');
    const clean = (updates && updates.name !== undefined) ? String(updates.name || '').trim() : u.name;
    if (!clean) throw new Error('User name is required.');
    if (clean !== name && users.some((x) => x.name === clean)) throw new Error('A user with this name already exists.');
    const oldRoots = this._userRoots(u).slice();
    const oldRole = backupRoleOf(u);
    let roots = this._userRoots(u);
    if (updates && updates.roots !== undefined) {
      // The role the roots are validated against is the NEW role
      // when the edit changes it (an Admin-to-be may clear the
      // list; a Viewer-to-be may not).
      const newRole = (updates && updates.backupRole !== undefined && updates.backupRole !== null && updates.backupRole !== '')
        ? String(updates.backupRole).trim().toLowerCase() : oldRole;
      const roleForRoots = BACKUP_ROLES.indexOf(newRole) >= 0 ? newRole : oldRole;
      roots = this._validateRoots(updates.roots, roleForRoots);
    }
    let passwordChanged = false;
    if (updates && updates.password !== undefined && updates.password !== null && updates.password !== '') {
      if (typeof updates.password !== 'string' || updates.password.length < 12) throw new Error('Password must be at least 12 characters.');
      const { salt, hash } = hashPassword(updates.password);
      u.passHash = hash;
      u.salt = salt;
      passwordChanged = true;
    }
    const renamed = clean !== name;
    u.name = clean;
    u.roots = roots;
    if (updates && updates.backupRole !== undefined && updates.backupRole !== null && updates.backupRole !== '') {
      const role = String(updates.backupRole).trim().toLowerCase();
      if (BACKUP_ROLES.indexOf(role) < 0) throw new Error('Unknown Backup role: ' + updates.backupRole);
      u.backupRole = role;
    }
    // Per-job restriction. Missing = leave it unchanged; null or
    // [] = clear it (unrestricted — the user sees all jobs); a
    // list = the only jobs the user may see and manage. A non-list
    // value is a caller bug, refused, never stored.
    if (updates && updates.backupJobs !== undefined) {
      if (updates.backupJobs === null) delete u.backupJobs;
      else {
        const jobs = normalizeBackupJobs(updates.backupJobs);
        if (jobs === null) throw new Error('Backup job restriction must be a list of jobs.');
        if (jobs.length) u.backupJobs = jobs;
        else delete u.backupJobs;
      }
    }
    // Sessions are dropped only when a field the login-time
    // snapshot carries changed (name, password, roots, backupRole)
    // — the snapshot must never outlive such an edit. A
    // backupJobs-only edit changes no snapshot field, so the user's
    // session survives it, and the restriction — read live from the
    // user record on every request — applies at once, with no
    // re-login.
    const rootsChanged = roots.length !== oldRoots.length || roots.some((r, i) => r !== oldRoots[i]);
    if (renamed || passwordChanged || rootsChanged || backupRoleOf(u) !== oldRole) {
      this._revokeSessionsFor(name);
      if (renamed) this._revokeSessionsFor(clean);
    }
    this._saveUsers();
    return { name: clean, root: roots[0] || null, roots: roots.slice(), backupRole: backupRoleOf(u), backupJobs: normalizeBackupJobs(u.backupJobs) || [], renamed, passwordChanged };
  }

  removeUser(name) {
    const users = this._usersList();
    const i = users.findIndex((u) => u.name === name);
    if (i < 0) throw new Error('User not found.');
    users.splice(i, 1);
    this._revokeSessionsFor(name);
    this._saveUsers();
  }

  setUserPassword(name, password) {
    if (typeof password !== 'string' || password.length < 12) {
      throw new Error('Password must be at least 12 characters.');
    }
    const u = this._usersList().find((x) => x.name === name);
    if (!u) throw new Error('User not found.');
    const { salt, hash } = hashPassword(password);
    u.passHash = hash;
    u.salt = salt;
    this._revokeSessionsFor(name);
    this._saveUsers();
  }

  // Login-time scrypt migration: a user whose stored hash still
  // verifies at the legacy N=16384 is re-hashed at the current
  // N=32768 (fresh salt, same password — it just verified) and the
  // new hash is persisted at once. Only ever called with a
  // password that just verified at the legacy N, so a wrong
  // password can never trigger it, and no user is ever locked out
  // or needs a password reset. New users and password changes
  // already hash at the new N (hashPassword), so they never need
  // this.
  _migrateUserHash(user, password) {
    const { salt, hash } = hashPassword(password);
    user.salt = salt;
    user.passHash = hash;
    this._saveUsers();
  }

  // A removed user (or a rotated password) must lose access at once —
  // their token must not keep working for the rest of its 12 hours.
  _revokeSessionsFor(name) {
    for (const [t, s] of this.sessions) {
      if (s.user === name) this.sessions.delete(t);
    }
  }

  // Drop every session at once — the Backup app turning off (like
  // the Cloud app's stop): a re-enable requires a fresh login. A
  // listener restart deliberately does NOT call this (the app never
  // stopped, so its sessions survive the restart).
  revokeAllSessions() {
    this.sessions.clear();
  }



  // --- request handling (called by the shared listener) ---
  // The listener routes here for POST /api/backup/login, POST
  // /api/backup/logout and every /api/backup/* path, and only when
  // this app is ON (it answers 503 itself when the app is off —
  // the listener checks first, so this is defence in depth).
  // Login answers { token, user, backupRole }: the client learns
  // the Backup role from the login itself — there is no /api/info
  // on the Backup app, and the Backup client never touches the
  // Cloud login, Cloud users or Cloud sessions.
  async handleBackup(req, res, ip) {
    const u = new URL(req.url || '/', 'https://localhost');
    const pathname = u.pathname;
    if (req.method === 'POST' && pathname === '/api/backup/login') {
      // 2026-11-30 (carried over from the Cloud login): a 429 used
      // to leave NO audit line, so lockout responses were invisible
      // in the Full log. Audit each one (IP + lockout reason; no
      // user is known yet — the body has not been read — and no
      // password is ever logged).
      if (this._lockInfo(ip, 'login')) { this._audit(ip, null, 'login locked out', `too many failed attempts (${MAX_LOGIN_FAILS})`); this._sendJson(res, 429, { error: 'Too many failed logins. Try again later.' }); return; }
      let body;
      try { body = await this._readJsonBody(req); }
      catch (e) { this._sendJson(res, 400, { error: e.message }); return; }
      if (!body || typeof body !== 'object') { this._sendJson(res, 400, { error: 'Invalid request.' }); return; }
      const users = this._usersList();
      const user = users.find((x) => x.name === String(body.user || ''));
      let ok = false;
      let legacy = false;
      if (user) {
        const r = await verifyPasswordDetailed(String(body.password || ''), user.salt, user.passHash);
        ok = r.ok;
        legacy = r.legacy;
      } else {
        // Same scrypt cost as a real check, so the timing does not
        // reveal whether the user name exists.
        await verifyPassword(String(body.password || ''), DUMMY_CREDENTIALS.salt, DUMMY_CREDENTIALS.hash);
      }
      if (!ok) {
        this._noteLoginFail(ip, 'login', String(body.user || ''));
        this._audit(ip, String(body.user || ''), 'login failed', '');
        this._sendJson(res, 401, { error: 'Wrong user name or password.' });
        return;
      }
      // Legacy-N hash verified: re-hash at the current N and persist
      // before issuing the token, so the next login uses the new N.
      if (legacy) this._migrateUserHash(user, String(body.password || ''));
      this._clearLoginFails(ip, 'login');
      const token = crypto.randomBytes(32).toString('hex');
      const roots = this._userRoots(user);
      // The Backup role and the roots ride in the session snapshot,
      // so a role/roots change revokes the session with the user
      // edit and the next login picks the new values up.
      this.sessions.set(token, { user: user.name, root: roots[0], roots, backupRole: backupRoleOf(user), expiresAt: Date.now() + TOKEN_TTL_MS, createdAt: Date.now() });
      this._audit(ip, user.name, 'login ok', '');
      this._sendJson(res, 200, { token, user: user.name, backupRole: backupRoleOf(user) });
      return;
    }

    // Logout: drop the session server-side (disconnecting the client
    // alone used to leave the token valid for up to 12 hours).
    if (req.method === 'POST' && pathname === '/api/backup/logout') {
      const h = req.headers.authorization || '';
      const m = /^Bearer\s+(\S+)$/.exec(h);
      if (m) this.sessions.delete(m[1]);
      this._sendJson(res, 200, { ok: true });
      return;
    }

    const session = this._auth(req);
    if (!session) { this._sendJson(res, 401, { error: 'Not signed in.' }); return; }

    const section = pathname.slice('/api/backup/'.length);
    const parts = section.split('/').filter((p) => p !== '');
    const role = session.backupRole || 'none';
    const auditCmd = (action, jobId, jobName, result, detail) => {
      this._backupAuditAppend({ user: session.user, role: role, action: action, jobId: jobId || null, jobName: jobName || null, result: result, detail: detail || null });
    };
    const needRole = (allowed, what) => {
      if (allowed.indexOf(role) < 0) {
        this._audit(ip, session.user, 'backup denied', pathname + ' — role ' + role + ' may not ' + what);
        auditCmd('denied: ' + what, null, null, 'refused', pathname + ' (role ' + role + ')');
        this._sendJson(res, 403, { error: 'This user may not ' + what + '. Backup access: ' + role + '.' });
        return false;
      }
      return true;
    };
    const needProvider = (method) => {
      if (!this.backup || typeof this.backup[method] !== 'function') {
        this._sendJson(res, 503, { error: 'Backup service is not available on this server.' });
        return false;
      }
      return true;
    };
    // Phase 3: per-job restriction, read live from the user
    // record (see _backupAllowedKeys) — null = unrestricted,
    // the user sees and manages all jobs exactly as in Phase 2.
    const allowedKeys = this._backupAllowedKeys(session);
    // Refuse one job for a restricted user (403 + audit, like
    // needRole). Returns true when the request must stop. The
    // job object carries the stable keys (backupJobKeys); a
    // missing job (null) is NOT refused here — the endpoint's
    // own "Job not found" answer covers it.
    const jobForbidden = (job, what) => {
      if (!job || this._backupJobAllowed(allowedKeys, job)) return false;
      this._audit(ip, session.user, 'backup denied', pathname + ' — job is not one of this user\'s allowed jobs');
      auditCmd('denied: ' + what, (job && job.id) || null, (job && job.name) || null, 'refused', pathname + ' (job not allowed for this user)');
      this._sendJson(res, 403, { error: 'This job is not one of the jobs this user is allowed to manage.' });
      return true;
    };
    // Phase 3: job-id/name -> stable keys, for filtering history
    // and running lists (their records carry an id or a name,
    // not the job object). Built lazily, once per request, from
    // the provider's own job list. A name maps only when it is
    // unique — two same-name jobs must never leak through a
    // shared name. A record whose job is gone keeps only its id
    // key, so it stays hidden from a restricted user unless that
    // id key was explicitly allowed.
    let _jobKeyMaps = null;
    const jobKeyMaps = () => {
      if (_jobKeyMaps) return _jobKeyMaps;
      const byId = new Map();
      const byName = new Map();
      const nameCount = new Map();
      try {
        const jobs = (this.backup && typeof this.backup.listJobs === 'function') ? (this.backup.listJobs() || []) : [];
        for (const j of jobs) {
          if (j && j.id) byId.set(String(j.id), backupJobKeys(j));
          if (j && j.name) nameCount.set(String(j.name), (nameCount.get(String(j.name)) || 0) + 1);
        }
        for (const j of jobs) {
          if (j && j.name && nameCount.get(String(j.name)) === 1) byName.set(String(j.name), backupJobKeys(j));
        }
      } catch (e) { /* empty maps: restricted lists show nothing new */ }
      _jobKeyMaps = { byId, byName };
      return _jobKeyMaps;
    };
    const runKeys = (r) => {
      const maps = jobKeyMaps();
      if (r && r.jobId && maps.byId.has(String(r.jobId))) return maps.byId.get(String(r.jobId));
      if (r && r.jobName && maps.byName.has(String(r.jobName))) return maps.byName.get(String(r.jobName));
      if (r && r.jobId) return ['id:' + String(r.jobId)];
      if (r && r.jobName) return [];
      return [];
    };
    const readBody = async () => {
      try { const b = await this._readJsonBody(req); return (b && typeof b === 'object' && !Array.isArray(b)) ? b : {}; }
      catch (e) { this._sendJson(res, 400, { error: e.message }); return null; }
    };
    try {
      // F3 (gate-check variant): while the server's Master
      // Password gate is locked, a session authenticated BEFORE
      // the lock must not keep live read access to server state
      // that the locked job store no longer holds. Job and
      // history reads already come back empty while locked (the
      // gate blanks the in-memory store); the live reads —
      // logs, drives, disks, explore, audit, notifications,
      // running, one job — return the same empty shape instead.
      // The role check still runs first, exactly as each
      // endpoint checks it, so a forbidden role still gets 403
      // (not a misleading empty 200). Writes are untouched:
      // they keep their existing SERVER_LOCKED refusal in the
      // provider. Session revocation was NOT chosen: the gate
      // state is a single synchronous boolean, the check closes
      // the exposure window completely, and a legitimately
      // authenticated session working again after the server is
      // unlocked is the same behaviour as the local UI (which
      // also just re-reads after unlock) — revoking would force
      // every remote client to re-login after every lock, for
      // no additional protection while locked.
      if (req.method === 'GET' && this._backupGateLocked()) {
        if (parts[0] === 'audit') {
          if (!needRole(BACKUP_ADMIN_ROLES, 'read the Audit Log')) return;
          this._sendJson(res, 200, { entries: [] });
          return;
        }
        if (BACKUP_VIEW_ROLES.indexOf(role) < 0) {
          this._audit(ip, session.user, 'backup denied', pathname + ' — no Backup permission');
          auditCmd('denied: view', null, null, 'refused', pathname + ' (role ' + role + ')');
          this._sendJson(res, 403, { error: 'This user has no Backup permission. Ask the server admin to grant Backup access for this user.' });
          return;
        }
        if (parts[0] === 'explore') { this._sendJson(res, 200, { path: u.searchParams.get('path') || '', entries: [], canBrowseAll: role === 'admin', absPath: null }); return; }
        if (parts[0] === 'disks') { this._sendJson(res, 200, []); return; }
        if (parts[0] === 'notifications') {
          const st = this._backupNotif;
          this._sendJson(res, 200, { events: [], latestId: 'evt-' + st.boot + '-' + st.seq, seed: false });
          return;
        }
        if (parts[0] === 'jobs' && parts.length === 1) { this._sendJson(res, 200, { jobs: [], restricted: allowedKeys !== null }); return; }
        if (parts[0] === 'jobs' && parts.length === 2) { this._sendJson(res, 404, { error: 'Job not found.' }); return; }
        if (parts[0] === 'history') { this._sendJson(res, 200, { runs: [], total: 0 }); return; }
        if (parts[0] === 'logs') { this._sendJson(res, 200, { lines: [] }); return; }
        if (parts[0] === 'running') { this._sendJson(res, 200, { running: [] }); return; }
        if (parts[0] === 'drives') { this._sendJson(res, 200, { drives: [], platform: process.platform }); return; }
        // Unknown section while locked: fall through to the
        // normal 404 below.
      }
      // --- GET: explore (server folder browser) ---
      // ?path= is RELATIVE to the user's Backup roots for
      // Operator/Viewer ('' = the virtual root, first segment =
      // the root's display name — same semantics as /api/list),
      // and an ABSOLUTE server path for Admin ('' = the server's
      // drives). Every returned entry is stat'ed under the
      // re-resolved directory, never the lexical one.
      if (req.method === 'GET' && parts[0] === 'explore') {
        if (!needRole(BACKUP_VIEW_ROLES, 'browse server folders')) return;
        const rel = u.searchParams.get('path') || '';
        if (role === 'admin') {
          if (!rel) {
            const drives = await backupDrives.listServerDrives();
            const entries = drives.map((d) => ({ name: String(d.name || d.id), path: String(d.name || d.id), isDir: true, size: d.total || 0, free: d.free || 0, mtime: 0, label: d.label || '' }));
            this._sendJson(res, 200, { path: '', entries: entries, canBrowseAll: true, absPath: null });
            return;
          }
          if (!path.isAbsolute(rel)) { this._sendJson(res, 400, { error: 'Path must be an absolute path on the server.' }); return; }
          let real;
          try { real = fs.realpathSync(rel); } catch (e) { this._sendJson(res, 404, { error: 'Folder not found.' }); return; }
          if (!fs.existsSync(real) || !fs.statSync(real).isDirectory()) { this._sendJson(res, 404, { error: 'Folder not found.' }); return; }
          const entries = fs.readdirSync(real, { withFileTypes: true }).map((e) => {
            let size = 0, mtime = 0, isDir = e.isDirectory();
            try { const st = fs.statSync(path.join(real, e.name)); size = st.size; mtime = st.mtimeMs; isDir = st.isDirectory(); } catch (_) {}
            return { name: e.name, path: path.join(real, e.name), isDir: isDir, size: size, mtime: mtime };
          });
          entries.sort((a, b) => (a.isDir === b.isDir ? a.name.localeCompare(b.name) : (a.isDir ? -1 : 1)));
          this._sendJson(res, 200, { path: rel, entries: entries, canBrowseAll: true, absPath: real });
          return;
        }
        const resolved = this._resolveUserPath(session.roots || [session.root], rel);
        if (resolved === null) { this._sendJson(res, 404, { error: 'Folder not found.' }); return; }
        if (resolved.isVirtualRoot) {
          const names = this._rootDisplayNames(session.roots || [session.root]);
          const entries = (session.roots || [session.root]).map((r, i) => {
            let mtime = 0;
            try { mtime = fs.statSync(r).mtimeMs; } catch (_) {}
            return { name: names[i], path: names[i], absPath: r, isDir: true, size: 0, mtime: mtime };
          });
          this._sendJson(res, 200, { path: rel, entries: entries, canBrowseAll: false, isVirtualRoot: true, absPath: null });
          return;
        }
        const openTarget = this._resolveAtOpen(resolved.root, resolved.target);
        if (openTarget === null || !fs.existsSync(openTarget) || !fs.statSync(openTarget).isDirectory()) {
          this._sendJson(res, 404, { error: 'Folder not found.' }); return;
        }
        const entries = fs.readdirSync(openTarget, { withFileTypes: true }).map((e) => {
          let size = 0, mtime = 0, isDir = e.isDirectory();
          try { const st = fs.statSync(path.join(openTarget, e.name)); size = st.size; mtime = st.mtimeMs; isDir = st.isDirectory(); } catch (_) {}
          return { name: e.name, path: (rel ? rel + '/' : '') + e.name, absPath: path.join(openTarget, e.name), isDir: isDir, size: size, mtime: mtime };
        });
        entries.sort((a, b) => (a.isDir === b.isDir ? a.name.localeCompare(b.name) : (a.isDir ? -1 : 1)));
        this._sendJson(res, 200, { path: rel, entries: entries, canBrowseAll: false, absPath: resolved.target });
        return;
      }

      // --- GET: audit log (Admin only) ---
      if (req.method === 'GET' && parts[0] === 'audit' && parts.length === 1) {
        if (!needRole(BACKUP_ADMIN_ROLES, 'read the Audit Log')) return;
        this._sendJson(res, 200, { entries: this.readBackupAudit(500) });
        return;
      }

      // --- GET: full disk inventory (view roles may read) ---
      if (req.method === 'GET' && parts[0] === 'disks' && parts.length === 1) {
        if (!needRole(BACKUP_VIEW_ROLES, 'view disk management')) return;
        const disks = await backupDisks.listServerDisks();
        this._sendJson(res, 200, disks);
        return;
      }

      // --- POST: disk mutations (Admin only) ---
      if (req.method === 'POST' && parts[0] === 'disks' && parts.length === 2) {
        const op = parts[1];
        const ops = ['letter', 'extend', 'shrink', 'create', 'format'];
        if (ops.indexOf(op) < 0) { this._sendJson(res, 404, { error: 'Unknown endpoint.' }); return; }
        if (!needRole(BACKUP_ADMIN_ROLES, 'manage server disks')) return;
        // Obs 1: while the server's Master Password gate is locked,
        // disk mutations refuse like every other write — the
        // provider's SERVER_LOCKED refusal (HTTP 400, same shape
        // as createJob/updateJob), audited as a denial. These
        // POSTs call backup-disks.js directly and bypassed the
        // provider's gate entirely; the F3 fix covered GET reads
        // only. Role still checks first (a forbidden role gets
        // 403, not a gate refusal), and the check runs before any
        // mutation is attempted.
        if (this._backupGateLocked()) {
          this._audit(ip, session.user, 'backup denied', pathname + ' — server gate locked');
          auditCmd('disk ' + op, null, null, 'refused', 'server gate locked');
          this._sendJson(res, 400, { error: 'SERVER_LOCKED', message: 'The server\'s Master Password gate is locked. Unlock it on the server machine first, then try again.' });
          return;
        }
        const body = await readBody();
        if (body === null) return;
        let result;
        if (op === 'letter') result = await backupDisks.setDriveLetter(body.volume, body.letter);
        else if (op === 'extend') result = await backupDisks.extendVolume(body.volume, body.sizeMB);
        else if (op === 'shrink') result = await backupDisks.shrinkVolume(body.volume, body.sizeMB);
        else if (op === 'create') result = await backupDisks.createVolume(body.diskNumber, body.sizeMB, body.letter, body.filesystem, body.label);
        else result = await backupDisks.formatVolume(body.volume, body.filesystem, body.label, body.quick);
        if (result && result.supported === false) {
          auditCmd('disk ' + op, null, null, 'unsupported', String(body.volume || body.diskNumber || ''));
          this._sendJson(res, 501, { error: result.error });
          return;
        }
        if (!result || !result.ok) {
          auditCmd('disk ' + op, null, null, 'failed', String(body.volume || body.diskNumber || ''));
          this._sendJson(res, 400, { error: (result && result.error) || 'Disk operation failed.' });
          return;
        }
        auditCmd('disk ' + op, null, null, 'ok', String(body.volume || body.diskNumber || ''));
        this._audit(ip, session.user, 'backup disk ' + op, String(body.volume || body.diskNumber || ''));
        this._sendJson(res, 200, { ok: true, driveLetter: result.driveLetter || null });
        return;
      }

      // --- GET: one job (for the edit form) ---
      if (req.method === 'GET' && parts[0] === 'jobs' && parts.length === 2) {
        if (!needRole(BACKUP_VIEW_ROLES, 'view backup jobs')) return;
        if (!needProvider('getJob')) return;
        const job = await this.backup.getJob(parts[1]);
        if (!job) { this._sendJson(res, 404, { error: 'Job not found.' }); return; }
        if (jobForbidden(job, 'view backup jobs')) return;
        // Phase 3: the stable keys ride on the job (see
        // backupJobKeys) — attached here, not left to the
        // provider, so every provider answers the same shape.
        this._sendJson(res, 200, { job: stripPasswordKeys(Object.assign({}, job, { jobKeys: backupJobKeys(job) })) });
        return;
      }

      // --- POST: create a job ---
      if (req.method === 'POST' && parts[0] === 'jobs' && parts.length === 1) {
        if (!needRole(BACKUP_WRITE_ROLES, 'create backup jobs')) return;
        // Phase 3: a restricted user may NOT create — a new job
        // would be outside their allowed set by definition.
        if (allowedKeys !== null) {
          this._audit(ip, session.user, 'backup denied', pathname + ' — restricted users may not create jobs');
          auditCmd('denied: create backup jobs', null, null, 'refused', pathname + ' (restricted user)');
          this._sendJson(res, 403, { error: 'This user is restricted to specific jobs and cannot create new ones.' });
          return;
        }
        const body = await readBody();
        if (body === null) return;
        const v = validateBackupJobConfig(body, false);
        if (v.error) { auditCmd('create job', null, String(body.name || ''), 'refused', v.error); this._sendJson(res, 400, { error: v.error }); return; }
        if (!this._backupPathAllowed(session, v.config.source)) {
          auditCmd('create job', null, v.config.name, 'refused', 'source outside allowed folders');
          this._sendJson(res, 403, { error: 'Source folder is outside the folders this user may back up.' }); return;
        }
        if (!this._backupPathAllowed(session, v.config.destination)) {
          auditCmd('create job', null, v.config.name, 'refused', 'destination outside allowed folders');
          this._sendJson(res, 403, { error: 'Destination folder is outside the folders this user may use.' }); return;
        }
        if (!needProvider('createJob')) return;
        const r = await this.backup.createJob(v.config, v.passwords);
        if (r && r.error) {
          auditCmd('create job', null, v.config.name, 'failed', r.error);
          this._sendJson(res, 400, { error: r.error, message: r.message }); return;
        }
        auditCmd('create job', r.job && r.job.id, v.config.name, 'ok', null);
        this._audit(ip, session.user, 'backup create job', v.config.name);
        this._sendJson(res, 200, { job: stripPasswordKeys(r.job) });
        return;
      }

      // --- PUT: edit a job (revision-checked) ---
      if (req.method === 'PUT' && parts[0] === 'jobs' && parts.length === 2) {
        if (!needRole(BACKUP_WRITE_ROLES, 'edit backup jobs')) return;
        // Phase 3: the restriction is checked against the CURRENT
        // job, before any validation — a forbidden job is refused
        // even with a perfectly valid body.
        const curJob = (typeof this.backup.getJob === 'function') ? await this.backup.getJob(parts[1]) : null;
        if (jobForbidden(curJob, 'edit backup jobs')) return;
        const body = await readBody();
        if (body === null) return;
        if (body.rev === undefined || body.rev === null || !Number.isInteger(Number(body.rev))) {
          this._sendJson(res, 400, { error: 'A job revision (rev) is required to edit. Reload the job and try again.' }); return;
        }
        const v = validateBackupJobConfig(body, true);
        if (v.error) { auditCmd('edit job', parts[1], String(body.name || ''), 'refused', v.error); this._sendJson(res, 400, { error: v.error }); return; }
        if (!this._backupPathAllowed(session, v.config.source)) {
          auditCmd('edit job', parts[1], v.config.name, 'refused', 'source outside allowed folders');
          this._sendJson(res, 403, { error: 'Source folder is outside the folders this user may back up.' }); return;
        }
        if (!this._backupPathAllowed(session, v.config.destination)) {
          auditCmd('edit job', parts[1], v.config.name, 'refused', 'destination outside allowed folders');
          this._sendJson(res, 403, { error: 'Destination folder is outside the folders this user may use.' }); return;
        }
        if (!needProvider('updateJob')) return;
        const r = await this.backup.updateJob(parts[1], v.config, Number(body.rev), v.passwords);
        if (r && r.conflict) {
          auditCmd('edit job', parts[1], v.config.name, 'conflict', 'stale rev ' + body.rev);
          this._sendJson(res, 409, { error: 'This job was changed by someone else since you opened it. Review the current job before saving.', job: stripPasswordKeys(r.job) });
          return;
        }
        if (r && r.error) {
          auditCmd('edit job', parts[1], v.config.name, 'failed', r.error);
          this._sendJson(res, 400, { error: r.error, message: r.message }); return;
        }
        auditCmd('edit job', parts[1], v.config.name, 'ok', null);
        this._audit(ip, session.user, 'backup edit job', v.config.name);
        this._sendJson(res, 200, { job: stripPasswordKeys(r.job) });
        return;
      }

      // --- DELETE: delete a job (Operator and Admin) ---
      if (req.method === 'DELETE' && parts[0] === 'jobs' && parts.length === 2) {
        if (!needRole(BACKUP_WRITE_ROLES, 'delete backup jobs')) return;
        if (!needProvider('deleteJob')) return;
        const cur = (typeof this.backup.getJob === 'function') ? await this.backup.getJob(parts[1]) : null;
        if (jobForbidden(cur, 'delete backup jobs')) return;
        const r = await this.backup.deleteJob(parts[1]);
        if (r && r.error) {
          auditCmd('delete job', parts[1], cur && cur.name, 'failed', r.error);
          this._sendJson(res, 400, { error: r.error, message: r.message }); return;
        }
        auditCmd('delete job', parts[1], cur && cur.name, 'ok', null);
        this._audit(ip, session.user, 'backup delete job', (cur && cur.name) || parts[1]);
        this._sendJson(res, 200, { ok: true });
        return;
      }

      // --- POST: run now / stop / restore (on the server) ---
      if (req.method === 'POST' && parts[0] === 'jobs' && parts.length === 3 && (parts[2] === 'run' || parts[2] === 'stop' || parts[2] === 'restore')) {
        const verb = parts[2];
        if (!needRole(BACKUP_WRITE_ROLES, verb + ' backup jobs')) return;
        const body = verb === 'restore' ? await readBody() : {};
        if (body === null) return;
        if (verb === 'restore') {
          const dest = String(body.destination == null ? '' : body.destination).trim();
          if (!dest || !path.isAbsolute(dest)) { this._sendJson(res, 400, { error: 'Restore destination must be an absolute path on the server.' }); return; }
          if (!this._backupPathAllowed(session, dest)) {
            auditCmd('restore job', parts[1], null, 'refused', 'destination outside allowed folders');
            this._sendJson(res, 403, { error: 'Restore destination is outside the folders this user may use.' }); return;
          }
        }
        const method = verb === 'run' ? 'runJob' : verb === 'stop' ? 'stopJob' : 'restoreJob';
        if (!needProvider(method)) return;
        const cur = (typeof this.backup.getJob === 'function') ? await this.backup.getJob(parts[1]) : null;
        if (jobForbidden(cur, verb + ' backup jobs')) return;
        const r = verb === 'restore'
          ? await this.backup.restoreJob(parts[1], String(body.destination).trim())
          : await this.backup[method](parts[1]);
        if (r && r.error) {
          auditCmd(verb + ' job', parts[1], cur && cur.name, 'failed', r.error);
          this._sendJson(res, 400, { error: r.error, message: r.message }); return;
        }
        if (r && r.conflict) {
          auditCmd(verb + ' job', parts[1], cur && cur.name, 'conflict', 'job changed');
          this._sendJson(res, 409, { error: 'This job changed. Reload it and try again.', job: stripPasswordKeys(r.job) });
          return;
        }
        auditCmd(verb + ' job', parts[1], cur && cur.name, 'ok', verb === 'restore' ? String(body.destination) : null);
        this._audit(ip, session.user, 'backup ' + verb + ' job', (cur && cur.name) || parts[1]);
        this._sendJson(res, 200, stripPasswordKeys(r));
        return;
      }

      // --- GET: notifications (Phase 3) ---
      // ?since=<last event id seen>. No since — or a since from a
      // previous server boot (the boot id in the event id no
      // longer matches) — seeds: the last 20 allowed events come
      // back with seed:true and the client shows them WITHOUT
      // toasting. Otherwise only newer events come back
      // (seed:false) and the client toasts each one. Restricted
      // users only ever see their own jobs' failures; disk
      // events go to every viewer (drives are visible to all
      // view roles already). Reads are not audited (Phase 2
      // decision); refusals go through needRole like the rest.
      if (req.method === 'GET' && parts[0] === 'notifications' && parts.length === 1) {
        if (!needRole(BACKUP_VIEW_ROLES, 'view backup notifications')) return;
        await this._backupNotifCollect();
        const st = this._backupNotif;
        const since = u.searchParams.get('since') || '';
        let sinceSeq = 0;
        let seed = true;
        if (since) {
          const m = /^evt-([0-9a-f]+)-(\d+)$/.exec(since);
          if (m && m[1] === st.boot) { sinceSeq = parseInt(m[2], 10) || 0; seed = false; }
        }
        const visible = st.events.filter((e) => !e.jobKeys || !e.jobKeys.length || this._backupJobAllowed(allowedKeys, e.jobKeys));
        const events = seed ? visible.slice(-20) : visible.filter((e) => (e.seq || 0) > sinceSeq);
        // The cursor must anchor even when there is nothing to
        // show yet: a null latestId would make the client seed
        // on every poll, and a failure after that would arrive
        // with seed:true and never toast. The synthetic id is
        // the current sequence position ("caught up through
        // here") and parses like a real event id on the next
        // fetch.
        const latest = visible.length ? visible[visible.length - 1].id : ('evt-' + st.boot + '-' + st.seq);
        this._sendJson(res, 200, { events: stripPasswordKeys(events), latestId: latest, seed: seed });
        return;
      }

      // --- GET: the Phase 1 read sections ---
      if (req.method === 'GET' && parts.length === 1) {
        const section = parts[0];
        const known = ['jobs', 'history', 'logs', 'running', 'drives'];
        if (known.indexOf(section) < 0) { this._sendJson(res, 404, { error: 'Unknown endpoint.' }); return; }
        if (BACKUP_VIEW_ROLES.indexOf(role) < 0) {
          this._audit(ip, session.user, 'backup denied', pathname + ' — no Backup permission');
          auditCmd('denied: view', null, null, 'refused', pathname + ' (role ' + role + ')');
          this._sendJson(res, 403, { error: 'This user has no Backup permission. Ask the server admin to grant Backup access for this user.' });
          return;
        }
        if (section === 'drives') {
          // F6: light per-session throttle — a repeat read inside
          // DRIVES_THROTTLE_MS gets the session's cached answer
          // instead of a fresh enumeration (PowerShell on
          // Windows). The cache rides on the session object, so
          // it dies with the session.
          const now = Date.now();
          if (session._drivesCache && (now - (session._drivesAt || 0)) < DRIVES_THROTTLE_MS) {
            this._sendJson(res, 200, session._drivesCache);
            return;
          }
          const drives = await backupDrives.listServerDrives();
          const payload = { drives, platform: process.platform };
          session._drivesAt = now;
          session._drivesCache = payload;
          this._sendJson(res, 200, payload);
          return;
        }
        if (!this.backup || typeof this.backup.listJobs !== 'function') {
          this._sendJson(res, 503, { error: 'Backup service is not available on this server.' });
          return;
        }
        // Phase 3: a restricted user sees only their own jobs
        // (and the runs / live entries of those jobs). The list
        // just omits the rest — a direct fetch of one forbidden
        // job is refused with 403 above, never silently empty.
        // `restricted` tells the client to hide Create (a
        // restricted user may not create jobs).
        if (section === 'jobs') {
          const all = this.backup.listJobs() || [];
          const jobs = allowedKeys === null ? all : all.filter((j) => this._backupJobAllowed(allowedKeys, j));
          // Phase 3: the stable keys ride on each job (attached
          // here, not left to the provider — see the single-job
          // endpoint above).
          const withKeys = jobs.map((j) => Object.assign({}, j, { jobKeys: backupJobKeys(j) }));
          this._sendJson(res, 200, { jobs: stripPasswordKeys(withKeys), restricted: allowedKeys !== null });
          return;
        }
        // Phase 3: history is capped server-side (?limit=, default
        // 200 — the client only ever shows 200). The uncapped
        // payload was the slowest Backup Client fetch: 3000 runs
        // cost ~20 ms and 1.1 MB per poll-adjacent fetch. `total`
        // is the full count AFTER the restriction filter, so the
        // client can still say "newest 200 of N".
        if (section === 'history') {
          const all = this.backup.listHistory() || [];
          const runs = allowedKeys === null ? all : all.filter((r) => this._backupJobAllowed(allowedKeys, runKeys(r)));
          const rawLimit = u.searchParams.get('limit');
          let limit = 200;
          if (rawLimit !== null) {
            if (String(rawLimit).toLowerCase() === 'all') limit = 0;
            else { const n = parseInt(rawLimit, 10); if (Number.isFinite(n) && n > 0) limit = Math.min(n, 1000); }
          }
          const capped = limit > 0 ? runs.slice(0, limit) : runs;
          this._sendJson(res, 200, { runs: stripPasswordKeys(capped), total: runs.length });
          return;
        }
        if (section === 'logs') { this._sendJson(res, 200, { lines: this.backup.getLogs() }); return; }
        if (section === 'running') {
          const all = this.backup.listRunning() || [];
          const running = allowedKeys === null ? all : all.filter((r) => this._backupJobAllowed(allowedKeys, runKeys(r)));
          this._sendJson(res, 200, { running: stripPasswordKeys(running) });
          return;
        }
      }
    } catch (e) {
      this._sendJson(res, 500, { error: 'Could not complete the backup request.' });
      return;
    }
    this._sendJson(res, 404, { error: 'Unknown endpoint.' });
    return;

  }
}

module.exports = { BackupServer, defaultBackupServerConfig, BACKUP_ROLES, BACKUP_VIEW_ROLES, BACKUP_WRITE_ROLES, BACKUP_ADMIN_ROLES, backupRoleOf, canBackupView, stripPasswordKeys, validateBackupJobConfig, backupJobKeys, normalizeBackupJobs, hashPassword, verifyPassword, verifyPasswordDetailed };
