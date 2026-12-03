/**
 * TechVision Cloud - Server
 * HTTPS file server that runs inside the main process (the app already
 * stays alive in the tray). TLS only, scrypt-hashed users, per-user
 * root folders, session tokens, login lockout, audit logging.
 *
 * Config lives in <userData>/.techvision/cloud.json (owned by main.js,
 * passed in here). The server never trusts a client-supplied path:
 * every path is jailed inside the caller's root, including symlinks.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');
const net = require('net');
const crypto = require('crypto');
const https = require('https');
const stream = require('stream');
// Backup Client (Phase 1): server drive enumeration for the
// read-only Disk Management screen (GET /api/backup/drives).
// Backup Client (Phase 2): full Server Disk Management
// (backup-disks.js) and the Audit Log.
const backupDrives = require('./backup-drives.js');
const backupDisks = require('./backup-disks.js');
// Lazy: the app must still open when this package is missing (e.g. a
// source checkout where `npm install` was not run yet). The server
// refuses to start with a clear message instead of crashing the app.
let selfsigned = null;
try { selfsigned = require('selfsigned'); } catch (e) { selfsigned = null; }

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
// DAV auth cache: a correct Basic credential is re-verified with a
// full scrypt (~50 ms) on EVERY DAV request, and a player open/play
// is dozens of requests — so seconds accumulate. The cache remembers
// a verified credential for 5 minutes (sliding), so repeat requests
// skip scrypt. A wrong password never hits the cache (different key
// -> miss -> full scrypt -> 401 + lockout counting, exactly as
// before); a password change / user delete takes effect at once
// because every hit re-checks the live passHash, and
// _revokeSessionsFor purges the user's entries too. In-memory only:
// a server restart clears it. The key is a SHA-256 of the presented
// base64 token — the password itself is never stored or logged.
const DAV_AUTH_CACHE_TTL_MS = 5 * 60 * 1000;
const DAV_AUTH_CACHE_MAX = 128;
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
// Largest single upload the server accepts. A client streaming past
// this gets a 413 and the partial file is deleted.
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024 * 1024;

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

function fingerprintOfCertPem(certPem) {
  const b64 = certPem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  return crypto.createHash('sha256').update(Buffer.from(b64, 'base64')).digest('hex');
}

function defaultServerConfig() {
  return { enabled: false, port: 8443, cert: null, users: [], accessMode: 'normal', ddnsHostname: '', tailscaleHostname: '' };
}

// Is this PEM a CA certificate (basicConstraints cA:true)? Node's
// X509Certificate exposes it as .ca. (Do NOT use .keyUsage here:
// in this Node build it returns the extKeyUsage OIDs instead.)
// Unparseable input is treated as "not a CA" — a missing/broken
// cert is already handled by the !cfg.cert check in certNeedsRegen.
function certIsCA(certPem) {
  try { return new crypto.X509Certificate(certPem).ca === true; }
  catch (e) { return false; }
}

function certSans(certPem) {
  try {
    const x = new crypto.X509Certificate(certPem);
    const san = x.subjectAltName || '';
    const dns = [], ips = [];
    for (const part of san.split(',')) {
      const p = part.trim();
      if (p.startsWith('DNS:')) dns.push(p.slice(4));
      else if (p.startsWith('IP Address:')) ips.push(p.slice(11));
    }
    return { dns, ips, hasSans: dns.length > 0 || ips.length > 0 };
  } catch (e) { return { dns: [], ips: [], hasSans: false }; }
}

// One-time migration (round 2 #12): a stored cert is regenerated
// when it has no usable SANs at all (every cert made before this fix
// — CN only, or the selfsigned default URI SAN that matches no host,
// which is exactly why `net use` failed with error 1244), or when
// the DDNS hostname was added/changed and is not in the cert yet, or
// when the DDNS hostname recorded on the cert at issuance no longer
// matches the configured one (changed or removed since). The same
// rule applies to the WireGuard tunnel address (tunnelIp, WG mode
// only — null elsewhere): see the WG block at the end of the function.
// Nothing else regenerates it: LAN addresses come and go (a VPN
// going up/down adds/removes interfaces), and churning the
// fingerprint on every such change would force every client to
// re-trust for no reason.
function certNeedsRegen(cfg, tunnelIp) {
  if (!cfg.cert || !cfg.cert.cert) return true;
  // Leaf-only certs (fix #2, 2026-12-01): certs issued before this
  // fix are CA certs (basicConstraints cA:true + keyCertSign).
  // Regenerate exactly once: the replacement is a plain leaf, so
  // this check no longer fires for it, and none of the checks
  // below re-trigger on a leaf cert by themselves.
  if (certIsCA(cfg.cert.cert)) return true;
  const sans = certSans(cfg.cert.cert);
  if (!sans.hasSans) return true;
  const ddns = String((cfg.ddnsHostname) || '').trim().toLowerCase();
  // The DDNS hostname recorded when the cert was issued: a mismatch
  // means the config changed (or the DDNS was removed) since, so the
  // cert no longer matches and must be regenerated once.
  if (typeof cfg.cert.ddnsHostname === 'string' && cfg.cert.ddnsHostname !== ddns) return true;
  if (ddns) {
    const dns = sans.dns.map(function (n) { return String(n).toLowerCase(); });
    if (dns.indexOf(ddns) < 0) return true;
  }
  // The Tailscale MagicDNS hostname, same rule as DDNS (2026-11-28,
  // 1219 fix): the name is learned at server start from `tailscale
  // status`, and a cert issued before it was known does not cover
  // it — so a client mapping a second user under that name would
  // fail with System error 1244 instead of succeeding. A name that
  // changed (machine renamed in the tailnet) regenerates once, the
  // same way a DDNS change does. A missing name (Tailscale down at
  // start) never forces a regen on its own.
  const tsName = String((cfg.tailscaleHostname) || '').trim().toLowerCase();
  if (typeof cfg.cert.tailscaleHostname === 'string' && cfg.cert.tailscaleHostname !== tsName) return true;
  if (tsName) {
    const dns = sans.dns.map(function (n) { return String(n).toLowerCase(); });
    if (dns.indexOf(tsName) < 0) return true;
  }
  // WireGuard mode (fix #2, 2026-12-01): the tunnel address is the
  // ONLY address a WG client connects by, so it must be an IP SAN —
  // same one-regen rule as the DDNS/Tailscale names. tunnelIp is
  // null outside WG mode, so this never fires there; a cert issued
  // before this fix has no recorded tunnelAddress, so the SAN check
  // below is what triggers its one regen. A tunnel address that
  // changed (or was removed) since issuance regenerates once, and
  // clients re-trust once, exactly as for a DDNS change.
  const wgIp = String(tunnelIp || '').trim();
  if (wgIp) {
    if (typeof cfg.cert.tunnelAddress === 'string' && cfg.cert.tunnelAddress !== wgIp) return true;
    if (sans.ips.indexOf(wgIp) < 0) return true;
  }
  return false;
}

// Does this certificate cover `host` for Windows hostname validation
// (`net use` / WebClient)? An IPv4 host needs an IP SAN, a hostname
// needs a DNS SAN. Returns true / false, or null when the host form
// cannot be judged here (IPv6) — the caller then proceeds as before
// instead of blocking a mapping it cannot evaluate.
// This is the 1244 hole (2026-11-27): the SANs are frozen at issuance
// — an address that appears later (Tailscale coming up after the
// server first started) is never in the cert, certNeedsRegen never
// fires for it, and `net use` fails with System error 1244 while the
// in-app Client still connects fine (fingerprint pinning does no
// hostname validation). The map flow must check coverage and fail
// with the actual cause instead of the cryptic 1244.
function certCoversHost(certPem, host) {
  const h = String(host || '').trim().toLowerCase().replace(/\.$/, '');
  if (!h) return false;
  if (h.indexOf(':') >= 0) return null; // IPv6 (incl. bracketed): not judged here
  const sans = certSans(certPem);
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return sans.ips.indexOf(h) >= 0;
  return sans.dns.map(function (n) { return String(n).toLowerCase(); }).indexOf(h) >= 0;
}

function certExtensions(cfg, publicIp, tunnelIp) {
  const altNames = [];
  const seen = new Set();
  const addDns = (v) => { const k = 'd:' + v; if (v && !seen.has(k)) { seen.add(k); altNames.push({ type: 2, value: v }); } };
  const addIp = (v) => { const k = 'i:' + v; if (v && !seen.has(k)) { seen.add(k); altNames.push({ type: 7, ip: v }); } };
  addDns(os.hostname() || 'TechVision-Cloud');
  for (const ip of lanIPs()) addIp(ip);
  addDns(String((cfg && cfg.ddnsHostname) || '').trim());
  // The server's Tailscale MagicDNS name ("machine.tailnet.ts.net"):
  // a remote Tailscale client reaches the server by its Tailscale
  // IP, and this name is the same server under a different Windows
  // server name — the only alternate address that client can use
  // when a second user hits error 1219. Without the DNS SAN here,
  // `net use` under this name fails with System error 1244.
  addDns(String((cfg && cfg.tailscaleHostname) || '').trim());
  // The WireGuard tunnel address (WG mode only — null elsewhere):
  // a WG client connects by this address alone, so without the IP
  // SAN here `net use` under it fails with System error 1244, the
  // same hole the DDNS/Tailscale SANs above already close.
  addIp(String(tunnelIp || '').trim());
  if (publicIp) addIp(publicIp);
  // Plain leaf certificate (fix #2, 2026-12-01): basicConstraints
  // cA:false and keyUsage for a TLS server only (digitalSignature
  // + keyEncipherment — RSA key exchange and signatures), with
  // extKeyUsage serverAuth. The old cert was a CA cert (cA:true +
  // keyCertSign), which a leaf never needs: with the pinned cert
  // as the sole trust anchor, a compromised server key could
  // otherwise mint subordinate certs. RSA-2048/SHA-256 and the
  // SAN list are unchanged, so fingerprint pinning behaviour is
  // the same apart from the one re-trust when the cert regenerates.
  return [
    { name: 'basicConstraints', cA: false },
    { name: 'keyUsage', digitalSignature: true, keyEncipherment: true },
    { name: 'extKeyUsage', serverAuth: true },
    { name: 'subjectAltName', altNames },
  ];
}

async function ensureCert(cfg, tunnelIp) {
  if (cfg.cert && cfg.cert.cert && cfg.cert.key && cfg.cert.fingerprint && !certNeedsRegen(cfg, tunnelIp)) return cfg.cert;
  if (!selfsigned) {
    throw new Error('The "selfsigned" package is not installed. Run "npm install" in the project folder, then start the server again.');
  }
  // Public IP only when it can be detected (best-effort, 5s): the
  // DDNS name already covers the public path, and a failed detect
  // just leaves the IP out.
  let publicIp = null;
  try { publicIp = await detectPublicIP(); } catch (e) { publicIp = null; }
  const attrs = [{ name: 'commonName', value: os.hostname() || 'TechVision-Cloud' }];
  const pems = selfsigned.generate(attrs, { days: 3650, keySize: 2048, algorithm: 'sha256', extensions: certExtensions(cfg, publicIp, tunnelIp) });
  cfg.cert = {
    cert: pems.cert,
    key: pems.private,
    fingerprint: fingerprintOfCertPem(pems.cert),
    ddnsHostname: String(cfg.ddnsHostname || '').trim().toLowerCase(),
    tailscaleHostname: String(cfg.tailscaleHostname || '').trim().toLowerCase(),
    tunnelAddress: String(tunnelIp || '').trim(),
  };
  return cfg.cert;
}

// LAN IPv4 addresses (non-internal) for the Server card.
function lanIPs() {
  const out = [];
  try {
    const ifs = os.networkInterfaces();
    for (const name of Object.keys(ifs)) {
      for (const a of ifs[name] || []) {
        if (a.family === 'IPv4' && !a.internal) out.push(a.address);
      }
    }
  } catch (e) {}
  return out;
}

// Public IP, asked from an external service on demand (5s timeout).
// Returns null when it cannot be determined.
function detectPublicIP() {
  return new Promise((resolve) => {
    try {
      const req = https.get('https://api.ipify.org', { timeout: 5000 }, (res) => {
        let body = '';
        res.on('data', (c) => { if (body.length < 64) body += c; });
        res.on('end', () => {
          const ip = body.trim();
          resolve(res.statusCode === 200 && /^\d{1,3}(\.\d{1,3}){3}$/.test(ip) ? ip : null);
        });
      });
      req.on('timeout', () => { req.destroy(); resolve(null); });
      req.on('error', () => resolve(null));
    } catch (e) {
      resolve(null);
    }
  });
}

class CloudServer {
  // opts: { config, onConfigChange, log, tunnelAddress }
  //   config: the cloud.json object (server + clients); the server reads
  //   cfg.server at start and re-reads it on every request, so user
  //   edits apply without a restart (except port / cert changes).
  //   log(level, message): audit log, e.g. main.js appendAppLog.
  //   tunnelAddress: the WireGuard server tunnel address (a bare IPv4
  //   string, or a () => string getter evaluated at start time — main
  //   passes one reading wireguard.json, the single source of truth).
  //   Used ONLY when accessMode is 'wireguard'; see listenAddress().
  //   backup: optional Backup Client provider (Phase 1) —
  //   { listJobs, listHistory, getLogs, listRunning } (functions
  //   returning sanitized data from the server's own Backup store).
  //   Absent (e.g. in unit tests that construct the server bare),
  //   the /api/backup/* endpoints answer 503 instead of crashing.
  //   backupAuditFile (Phase 2): absolute path of the persistent
  //   Backup Audit Log file (backup-audit.json, next to cloud.json).
  //   When unset the audit log lives in memory only — a bare
  //   test server still records, but nothing survives a restart.
  constructor(opts) {
    this.cfg = opts.config;
    this.onConfigChange = opts.onConfigChange || (() => {});
    this.log = opts.log || (() => {});
    this.tunnelAddress = (opts && opts.tunnelAddress) || null;
    this.backup = (opts && opts.backup) || null;
    this.backupAuditFile = (opts && opts.backupAuditFile) || null;
    // F3: the server's Master Password gate, as seen by the Backup
    // read endpoints. The app passes () => !isGateOpen(); without
    // it (standalone / harness use) the gate is never locked, so
    // reads behave exactly as before.
    this.isBackupGateLocked = (opts && typeof opts.isBackupGateLocked === 'function') ? opts.isBackupGateLocked : (() => false);
    this._backupAuditMemory = []; // used when no audit file is configured
    // Backup Client (Phase 3): in-memory notification state. Events
    // are detected lazily, on each /api/backup/notifications fetch
    // — no hooks into the backup engine. `boot` makes event ids
    // unique across server restarts, so a client whose cursor
    // predates a restart re-seeds instead of missing everything
    // after it. `runSeeded` / `driveStatus` are the watermarks:
    // failed runs already in history when the server starts are
    // the baseline (never re-announced), while a drive ALREADY
    // nearly full on first sight IS announced once — its state is
    // current, not history. `backupNotifDriveIntervalMs` is the
    // drive-evaluation throttle (default 60s — listServerDrives
    // spawns PowerShell on Windows and must never run per poll per
    // client); a test may pass a shorter interval.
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
    this.bindAddress = null; // the address start() actually bound on
    this.httpsServer = null;
    this.port = 0;
    this.sessions = new Map(); // token -> { user, root, canWrite, expiresAt, createdAt }
    this.loginFails = new Map(); // '<endpoint>:<ip>' -> { fails, lockedUntil, lastFailAt } — login and DAV counted separately (fix #7), so a lockout on one endpoint never 429s the other
    this._davAuthCache = new Map(); // SHA-256 of Basic token -> { name, passHash, expiresAt } (in-memory only)
    this._davLocks = new Map(); // absolute path -> { token, expiresAt, owner } (WebDAV LOCK, in-memory only)
    this._uploadsInFlight = new Set(); // dest paths with an upload running
    this.maxUploadBytes = (opts && opts.maxUploadBytes) || MAX_UPLOAD_BYTES;
  }

  isRunning() {
    return !!this.httpsServer;
  }

  status() {
    return {
      running: this.isRunning(),
      port: this.port,
      listenAddress: this.bindAddress,
      users: (this.cfg.server.users || []).length,
      fingerprint: this.cfg.server.cert ? this.cfg.server.cert.fingerprint : null,
      lanIPs: lanIPs(),
    };
  }

  _audit(ip, user, action, detail) {
    // Strip newlines: a user name or file name must never be able to
    // forge log lines.
    const safe = (v) => String(v == null ? '' : v).replace(/[\r\n]+/g, ' ');
    this.log('info', `[Cloud] ${safe(user) || '-'} @ ${safe(ip) || '-'}: ${safe(action)}${detail ? ' — ' + safe(detail) : ''}`);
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
    const u = (this._serverCfg().users || []).find((x) => x.name === session.user);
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
  // jailed to their Cloud root(s): the resolved path must sit inside
  // one of them, symlinks included (realpath on both sides). A path
  // that does not exist yet (a new destination folder) is judged by
  // its nearest existing ancestor — the folder itself is created by
  // the backup engine, so "does not exist" must not mean "refused".
  // Design decision (coordinator's call, recorded here): browsing
  // is jailed to the user's Cloud root(s) for Operator/Viewer;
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

  _serverCfg() {
    return this.cfg.server || (this.cfg.server = defaultServerConfig());
  }

  // --- users (passwords are never stored or returned in the clear) ---
  // Multi-root users: a user has a LIST of roots (folders) instead
  // of one root. Old single-root users migrate on first read:
  // root -> [root]. The `root` field is kept as roots[0] so old
  // callers keep working. One read/write flag per user (not per
  // root) — per-folder permissions are still out of scope.
  _userRoots(u) {
    if (Array.isArray(u.roots) && u.roots.length) return u.roots.map((r) => path.normalize(String(r)));
    return u.root ? [path.normalize(String(u.root))] : [];
  }
  _migrateUsers() {
    const users = this._serverCfg().users || [];
    let changed = false;
    for (const u of users) {
      if (!Array.isArray(u.roots) || !u.roots.length) {
        if (u.root) { u.roots = [path.normalize(String(u.root))]; changed = true; }
      }
      if (u.roots && u.roots.length && u.root !== u.roots[0]) { u.root = u.roots[0]; changed = true; }
    }
    if (changed) this.onConfigChange();
  }
  // Display name of one root folder inside the user's virtual root:
  // the folder's own name (a drive root 'D:\' shows as 'D'). Two
  // roots with the same name get a number suffix so the virtual root
  // listing never has two identical folders.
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
  listUsers() {
    this._migrateUsers();
    return (this._serverCfg().users || []).map((u) => {
      const roots = this._userRoots(u);
      return {
        name: u.name, root: roots[0] || u.root, roots, canWrite: !!u.canWrite,
        backupRole: backupRoleOf(u),
        // Phase 3: per-job restriction — the stable job keys this
        // user may see and manage. A list of filenames/ids, not a
        // secret. Absent/empty = unrestricted (sees all jobs).
        backupJobs: normalizeBackupJobs(u.backupJobs) || [],
      };
    });
  }

  addUser(name, password, root, canWrite, backupRole, backupJobs) {
    const clean = String(name || '').trim();
    if (!clean) throw new Error('User name is required.');
    if (typeof password !== 'string' || password.length < 12) {
      throw new Error('Password must be at least 12 characters (this server is reachable from the internet).');
    }
    if (!root || !path.isAbsolute(root)) throw new Error('Root folder must be an absolute path.');
    let rootStat = null;
    try { rootStat = fs.statSync(root); } catch (e) { rootStat = null; }
    if (!rootStat || !rootStat.isDirectory()) throw new Error('Root folder does not exist or is not a folder.');
    const users = this._serverCfg().users || (this._serverCfg().users = []);
    if (users.some((u) => u.name === clean)) throw new Error('A user with this name already exists.');
    const { salt, hash } = hashPassword(password);
    const normRoot = path.normalize(root);
    // Backup role: 'none' unless the admin grants one — pre-existing
    // users carry no field at all and read as 'none' (backupRoleOf).
    const role = backupRoleOf({ backupRole: backupRole });
    // Phase 3: per-job restriction (optional — the Add form does not
    // offer it, but the field is accepted so a future caller can).
    // An empty list is stored as "no field" — absent = unrestricted.
    const jobs = normalizeBackupJobs(backupJobs);
    const rec = { name: clean, passHash: hash, salt, root: normRoot, roots: [normRoot], canWrite: !!canWrite, backupRole: role };
    if (jobs && jobs.length) rec.backupJobs = jobs;
    users.push(rec);
    this.onConfigChange();
    return { name: clean, root: normRoot, roots: [normRoot], canWrite: !!canWrite, backupRole: role, backupJobs: jobs || [] };
  }

  // Edit a user: rename, rotate the password, replace the roots
  // list, flip read/write — everything the Edit form changes.
  // password ''/missing = keep the old one; roots missing = keep
  // the old list. A rename updates the user in place; the caller
  // (main.js) updates saved client records that point at this
  // server. Any change drops the user's sessions at once: the
  // login-time snapshot (name, roots) must never outlive the edit.
  editUser(name, updates) {
    const users = this._serverCfg().users || [];
    const u = users.find((x) => x.name === name);
    if (!u) throw new Error('User not found.');
    const clean = (updates && updates.name !== undefined) ? String(updates.name || '').trim() : u.name;
    if (!clean) throw new Error('User name is required.');
    if (clean !== name && users.some((x) => x.name === clean)) throw new Error('A user with this name already exists.');
    let roots = this._userRoots(u);
    // Phase 3: snapshot values for the session-revocation decision
    // below — a backupJobs-only edit must NOT drop sessions (the
    // restriction is read live on every request, so it takes effect
    // at once without a re-login).
    const oldRoots = roots.slice();
    const oldCanWrite = !!u.canWrite;
    const oldRole = backupRoleOf(u);
    if (updates && updates.roots !== undefined) {
      if (!Array.isArray(updates.roots) || !updates.roots.length) throw new Error('At least one folder is required.');
      const seen = new Set();
      roots = updates.roots.map((r) => {
        if (!r || !path.isAbsolute(String(r))) throw new Error('Each folder must be an absolute path.');
        const norm = path.normalize(String(r));
        let st = null;
        try { st = fs.statSync(norm); } catch (e) { st = null; }
        if (!st || !st.isDirectory()) throw new Error('Folder does not exist or is not a folder: ' + norm);
        if (seen.has(norm.toLowerCase())) throw new Error('The same folder is listed twice: ' + norm);
        seen.add(norm.toLowerCase());
        return norm;
      });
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
    u.root = roots[0];
    if (updates && updates.canWrite !== undefined) u.canWrite = !!updates.canWrite;
    // Backup role (Phase 1): the admin grants / revokes Backup
    // access here. An invalid or missing value leaves the role
    // unchanged — it never silently becomes 'none' or 'viewer'.
    if (updates && updates.backupRole !== undefined && updates.backupRole !== null && updates.backupRole !== '') {
      const role = String(updates.backupRole).trim().toLowerCase();
      if (BACKUP_ROLES.indexOf(role) < 0) throw new Error('Unknown Backup role: ' + updates.backupRole);
      u.backupRole = role;
    }
    // Phase 3: per-job restriction. Missing = leave it unchanged;
    // null or [] = clear it (unrestricted — the user sees all
    // jobs); a list = the only jobs the user may see and manage.
    // A non-list value is a caller bug, refused, never stored.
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
    // snapshot carries changed (name, password, roots, canWrite,
    // backupRole) — the snapshot must never outlive such an edit.
    // A backupJobs-only edit changes no snapshot field, so the
    // user's session survives it, and the restriction — read live
    // from the user record on every request — applies at once,
    // with no re-login.
    const rootsChanged = roots.length !== oldRoots.length || roots.some((r, i) => r !== oldRoots[i]);
    if (renamed || passwordChanged || rootsChanged || u.canWrite !== oldCanWrite || backupRoleOf(u) !== oldRole) {
      this._revokeSessionsFor(name);
      if (renamed) this._revokeSessionsFor(clean);
    }
    this.onConfigChange();
    return { name: clean, root: roots[0], roots: roots.slice(), canWrite: !!u.canWrite, backupRole: backupRoleOf(u), backupJobs: normalizeBackupJobs(u.backupJobs) || [], renamed, passwordChanged };
  }

  removeUser(name) {
    const users = this._serverCfg().users || [];
    const i = users.findIndex((u) => u.name === name);
    if (i < 0) throw new Error('User not found.');
    users.splice(i, 1);
    this._revokeSessionsFor(name);
    this.onConfigChange();
  }

  setUserPassword(name, password) {
    if (typeof password !== 'string' || password.length < 12) {
      throw new Error('Password must be at least 12 characters.');
    }
    const u = (this._serverCfg().users || []).find((x) => x.name === name);
    if (!u) throw new Error('User not found.');
    const { salt, hash } = hashPassword(password);
    u.passHash = hash;
    u.salt = salt;
    this._revokeSessionsFor(name);
    this.onConfigChange();
  }

  // Login-time scrypt migration: a user whose stored hash still
  // verifies at the legacy N=16384 is re-hashed at the current
  // N=32768 (fresh salt, same password — it just verified) and the
  // new hash is persisted at once via onConfigChange. Only ever
  // called with a password that just verified at the legacy N, so
  // a wrong password can never trigger it, and no user is ever
  // locked out or needs a password reset. New users and password
  // changes already hash at the new N (hashPassword), so they
  // never need this.
  _migrateUserHash(user, password) {
    const { salt, hash } = hashPassword(password);
    user.salt = salt;
    user.passHash = hash;
    this.onConfigChange();
  }

  // A removed user (or a rotated password) must lose access at once —
  // their token must not keep working for the rest of its 12 hours.
  _revokeSessionsFor(name) {
    for (const [t, s] of this.sessions) {
      if (s.user === name) this.sessions.delete(t);
    }
    // The DAV auth cache is keyed by credential, not by user — drop
    // this user's entries too, so a removed / re-passworded user loses
    // DAV access at once. (The passHash check on a cache hit already
    // makes stale entries unusable; this is belt-and-braces.)
    if (this._davAuthCache) {
      for (const [k, v] of this._davAuthCache) {
        if (v.name === name) this._davAuthCache.delete(k);
      }
    }
  }

  // The WireGuard server tunnel address this machine holds, bare IPv4
  // (no /24): the configured wireguard.json server.address ONLY, as
  // returned by the strict getter main passes at construction (null
  // when unset). There is deliberately NO fallback to the WireGuard
  // module's own default server address (10.0.0.1) here: that default
  // is a WireGuard-side value, and binding/listening on it when
  // nothing configured it would advertise an address no tunnel
  // holds. Null means "no tunnel address available" — in WG mode
  // listenAddress() then refuses to start (fail-closed) instead of
  // silently falling back to any default.
  _tunnelAddress() {
    let addr = null;
    try { addr = typeof this.tunnelAddress === 'function' ? this.tunnelAddress() : this.tunnelAddress; } catch (e) { addr = null; }
    addr = String(addr || '').trim().split('/')[0];
    if (net.isIP(addr) === 4) return addr;
    return null;
  }

  // Which local address the server listens on, by access mode.
  // Normal / Tailscale mode: 0.0.0.0 (unchanged — LAN, DDNS and
  // Tailscale clients all reach it the way they always did).
  // WireGuard mode: the tunnel address ONLY, so the server is
  // reachable through the tunnel and not from the LAN. This touches
  // only this HTTPS server's listen socket (port 8443): the tunnel
  // itself, the NAT rules and the routes are untouched, and LAN-to-
  // LAN traffic never goes through this server. A WireGuard-mode
  // client always connects by the tunnel address — the WG peer
  // picker only offers tunnel IPs, and both pre-connect gates
  // (renderer wgTunnelUpFor, main wgTunnelToPeerCheck) refuse any
  // other host — so binding here cannot break Cloud access.
  // Fail-closed: with no usable tunnel address the server refuses
  // to start rather than silently falling back to 0.0.0.0.
  listenAddress() {
    if (String((this._serverCfg().accessMode) || 'normal') !== 'wireguard') return '0.0.0.0';
    const addr = this._tunnelAddress();
    if (!addr) throw new Error('WireGuard mode needs a tunnel address to listen on — set the WireGuard server address first.');
    return addr;
  }

  // --- lifecycle ---
  async start() {
    if (this.httpsServer) return this.status();
    const scfg = this._serverCfg();
    const host = this.listenAddress();
    // In WG mode the listen address IS the tunnel address (and
    // listenAddress() just threw if there is none), so thread it
    // into cert generation from this same strict source: the cert
    // must carry it as an IP SAN (fix #2). Other modes pass null.
    const tunnelIp = String((scfg.accessMode) || 'normal') === 'wireguard' ? host : null;
    await ensureCert(scfg, tunnelIp);
    this.onConfigChange();
    const port = scfg.port || 8443;
    const server = https.createServer({ key: scfg.cert.key, cert: scfg.cert.cert }, (req, res) => {
      this._handle(req, res).catch((e) => {
        try { this._sendJson(res, 500, { error: 'Server error.' }); } catch (_) {}
      });
    });
    try {
      await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => { server.removeListener('error', reject); resolve(); });
      });
    } catch (e) {
      if (host !== '0.0.0.0') {
        throw new Error('Could not listen on ' + host + ':' + port + ' (' + (e && e.message ? e.message : String(e)) + '). In WireGuard mode the Cloud server only listens on the tunnel address — start the WireGuard tunnel first.');
      }
      throw e;
    }
    this.httpsServer = server;
    this.port = port;
    this.bindAddress = host;
    this.log('info', `[Cloud] Server started on ${host}:${port} (fingerprint ${scfg.cert.fingerprint.slice(0, 16)}…)`);
    return this.status();
  }

  async stop() {
    if (!this.httpsServer) return this.status();
    const s = this.httpsServer;
    this.httpsServer = null;
    this.port = 0;
    this.bindAddress = null;
    this.sessions.clear();
    this._davAuthCache.clear();
    this._davLocks.clear();
    // close() alone waits for open connections forever; destroy them
    // so Stop never hangs on a client holding a connection open.
    const closed = new Promise((resolve) => s.close(() => resolve()));
    try { s.closeAllConnections(); } catch (e) {}
    await Promise.race([closed, new Promise((resolve) => setTimeout(resolve, 5000))]);
    this.log('info', '[Cloud] Server stopped.');
    return this.status();
  }

  // --- request handling ---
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

  // Per-endpoint lockout (fix #7, 2026-12-01): /api/login and DAV
  // failures are counted separately ('login' vs 'dav'), so a login
  // lockout no longer 429s DAV and vice versa — a locked-out API
  // login used to block a mapped drive's playback auth from the
  // same IP, and the reverse. Thresholds are unchanged (5 fails ->
  // 10-minute lockout), and the audit lines are unchanged in format
  // (IP + user, never the password). The map key is '<endpoint>:<ip>'.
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

  _noteLoginFail(ip, kind) {
    const key = this._lockKey(ip, kind);
    const rec = this.loginFails.get(key) || { fails: 0, lockedUntil: 0, lastFailAt: 0 };
    rec.fails += 1;
    rec.lastFailAt = Date.now();
    if (rec.fails >= MAX_LOGIN_FAILS) {
      rec.lockedUntil = Date.now() + LOCKOUT_MS;
      rec.fails = 0;
      this._audit(ip, null, 'login locked out', `too many failed attempts (${MAX_LOGIN_FAILS})`);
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

  // Re-resolve the PARENT of a jailed path immediately before
  // operating on it (TOCTOU fix #5, 2026-12-01): the final name
  // stays lexical, so deleting / moving / copying a symlink itself
  // touches the link, never follows it — the same reason the DAV
  // PUT re-resolves only the parent (renaming onto an existing
  // symlink replaces the link rather than following it). A parent
  // swapped outside the root after _jail returns null here, so the
  // operation refuses instead of landing outside. Returns
  // { dir, base, full } or null when the parent escapes.
  _resolveParentAtOpen(root, target) {
    const dir = this._resolveAtOpen(root, path.dirname(target));
    if (dir === null) return null;
    const base = path.basename(target);
    return { dir, base, full: path.join(dir, base) };
  }

  async _handle(req, res) {
    const ip = this._clientIP(req);
    const u = new URL(req.url || '/', 'https://localhost');
    const pathname = u.pathname;
    if (req.method === 'POST' && pathname === '/api/login') {
      // 2026-11-30: a 429 used to leave NO audit line, so lockout
      // responses were invisible in the Full log — the lockout
      // itself is logged once when created (_noteLoginFail), but
      // every rejected attempt after that was silent. Audit each
      // one (IP + lockout reason; no user is known yet — the body
      // has not been read — and no password is ever logged).
      if (this._lockInfo(ip, 'login')) { this._audit(ip, null, 'login locked out', `too many failed attempts (${MAX_LOGIN_FAILS})`); this._sendJson(res, 429, { error: 'Too many failed logins. Try again later.' }); return; }
      let body;
      try { body = await this._readJsonBody(req); }
      catch (e) { this._sendJson(res, 400, { error: e.message }); return; }
      if (!body || typeof body !== 'object') { this._sendJson(res, 400, { error: 'Invalid request.' }); return; }
      const users = this._serverCfg().users || [];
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
        this._noteLoginFail(ip, 'login');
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
      // The Backup role rides in the session snapshot (like canWrite),
      // so a role change revokes the session with the user edit and
      // the next login picks the new role up.
      this.sessions.set(token, { user: user.name, root: roots[0], roots, canWrite: !!user.canWrite, backupRole: backupRoleOf(user), expiresAt: Date.now() + TOKEN_TTL_MS, createdAt: Date.now() });
      this._audit(ip, user.name, 'login ok', '');
      this._sendJson(res, 200, { token });
      return;
    }

    // Logout: drop the session server-side (disconnecting the client
    // alone used to leave the token valid for up to 12 hours).
    if (req.method === 'POST' && pathname === '/api/logout') {
      const h = req.headers.authorization || '';
      const m = /^Bearer\s+(\S+)$/.exec(h);
      if (m) this.sessions.delete(m[1]);
      this._sendJson(res, 200, { ok: true });
      return;
    }

    // WebDAV (Map network drive): /dav/<path> = the authenticated
    // user's root folder. Basic auth, not Bearer — the Windows
    // redirector cannot send Bearer tokens. Handled before the
    // session check below.
    if (pathname === '/dav' || pathname.startsWith('/dav/')) {
      await this._handleDav(req, res, ip, pathname);
      return;
    }

    const session = this._auth(req);
    if (!session) { this._sendJson(res, 401, { error: 'Not signed in.' }); return; }

    if (req.method === 'GET' && pathname === '/api/info') {
      // addrs: the server's other addresses (LAN IPs + DDNS +
      // Tailscale MagicDNS name). A client that maps the same server
      // as a second user hits Windows error 1219 on the first
      // address; the Map tab retries under one of these — same
      // physical server, different name. The MagicDNS name matters
      // most to a remote Tailscale client: the LAN IPs are
      // unreachable from its network, and the Tailscale IP itself
      // is the address it already connected by (filtered out by
      // the client), so without this name it has no usable retry
      // at all. (The client re-orders with this name first and
      // also derives it locally when talking to an older server
      // that does not send it — see buildAltHosts.)
      // WireGuard mode (fix #3, 2026-12-01): the server binds the
      // tunnel address ONLY, so LAN IPs are unreachable by
      // construction (LAN IP:8443 refuses) and must not be
      // advertised — a client retrying under one would fail. The
      // tunnel address goes FIRST: it is the only reachable
      // alternate for the 1219 retry (buildAltHosts/mapDrive).
      // DDNS / Tailscale name entries stay as-is.
      const wgMode = String((this._serverCfg().accessMode) || 'normal') === 'wireguard';
      const addrs = wgMode ? [] : lanIPs();
      if (wgMode) {
        const tun = this._tunnelAddress();
        if (tun) addrs.push(tun);
      }
      const ddns = this._serverCfg().ddnsHostname;
      if (ddns) addrs.push(ddns);
      const tsName = String(this._serverCfg().tailscaleHostname || '').trim();
      if (tsName) addrs.push(tsName);
      this._sendJson(res, 200, { name: 'TechVision Cloud', version: 1, user: session.user, root: session.root, roots: session.roots || [session.root], canWrite: session.canWrite, backupRole: session.backupRole || 'none', addrs });
      return;
    }

    // --- Backup Client (Phase 2): full control endpoints ---
    // Same HTTPS channel, same Bearer session, same lockout as the
    // Cloud file API — plus a Backup permission check that is real,
    // server-side, on EVERY command: a forbidden command is refused
    // here with a clear error, never just hidden by the client UI.
    //   Viewer   — reads only (jobs, history, logs, running, drives,
    //              explore, one job). Any write gets 403.
    //   Operator — reads + create / edit / run / stop / delete /
    //              restore. Delete IS allowed for Operator (approved
    //              decision 2). No user management, no Disk
    //              Management mutations.
    //   Admin    — everything, plus the Audit Log read and full
    //              Server Disk Management (decision 6).
    //   none     — 403 on every /api/backup/* endpoint.
    // Every payload is sanitized (stripPasswordKeys) before it
    // leaves the server: job and Master passwords never travel to
    // a client. Every write (allowed or refused) is written to the
    // persistent Audit Log — with names/ids/paths only, never a
    // password value.
    if (pathname.startsWith('/api/backup/')) {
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
        // ?path= is RELATIVE to the user's Cloud roots for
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

    if (req.method === 'GET' && pathname === '/api/list') {
      const rel = u.searchParams.get('path') || '';
      const resolved = this._resolveUserPath(session.roots || [session.root], rel);
      if (resolved === null) {
        this._sendJson(res, 404, { error: 'Folder not found.' });
        return;
      }
      // The virtual root: one folder per root the user has.
      if (resolved.isVirtualRoot) {
        const names = this._rootDisplayNames(session.roots || [session.root]);
        const entries = (session.roots || [session.root]).map((r, i) => {
          let mtime = 0;
          try { mtime = fs.statSync(r).mtimeMs; } catch (_) {}
          return { name: names[i], isDir: true, size: 0, mtime };
        });
        this._sendJson(res, 200, { path: rel, entries });
        return;
      }
      const target = resolved.target;
      // TOCTOU fix (obs8b #4): re-resolve at read time — a symlink
      // in the path swapped after _jail must not make this listing
      // read outside the root (names/metadata only, no write, but
      // outside names still leak). The entries are then read and
      // stat'ed under the RESOLVED directory, never the lexical one.
      const openTarget = this._resolveAtOpen(resolved.root, target);
      if (openTarget === null || !fs.existsSync(openTarget) || !fs.statSync(openTarget).isDirectory()) {
        this._sendJson(res, 404, { error: 'Folder not found.' });
        return;
      }
      let entries = [];
      try {
        entries = fs.readdirSync(openTarget, { withFileTypes: true }).map((e) => {
          let size = 0, mtime = 0, isDir = e.isDirectory();
          try { const st = fs.statSync(path.join(openTarget, e.name)); size = st.size; mtime = st.mtimeMs; isDir = st.isDirectory(); }
          catch (_) {}
          return { name: e.name, isDir, size, mtime };
        });
        entries.sort((a, b) => (a.isDir === b.isDir ? a.name.localeCompare(b.name) : (a.isDir ? -1 : 1)));
      } catch (e) {
        this._sendJson(res, 500, { error: 'Could not read folder.' });
        return;
      }
      this._sendJson(res, 200, { path: u.searchParams.get('path') || '', entries });
      return;
    }

    if (req.method === 'GET' && pathname === '/api/download') {
      const rel = u.searchParams.get('path') || '';
      const resolved = this._resolveUserPath(session.roots || [session.root], rel);
      const target = resolved && !resolved.isVirtualRoot ? resolved.target : null;
      if (target === null) {
        this._sendJson(res, 404, { error: 'File not found.' });
        return;
      }
      // TOCTOU fix (#4): open the re-resolved path, not the lexical
      // one checked by _jail — a symlink swapped after the check
      // must not redirect this read outside the root.
      const openTarget = this._resolveAtOpen(resolved.root, target);
      if (openTarget === null || !fs.existsSync(openTarget) || !fs.statSync(openTarget).isFile()) {
        this._sendJson(res, 404, { error: 'File not found.' });
        return;
      }
      const size = fs.statSync(openTarget).size;
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Content-Length': size,
        'Content-Disposition': 'attachment; filename="' + path.basename(openTarget).replace(/["\r\n]/g, '') + '"',
      });
      this._audit(ip, session.user, 'download', rel || path.basename(openTarget));
      // A read stream with no error listener throws as an uncaught
      // exception if the file vanishes mid-download — and that kills
      // the whole app (scheduler, tray and server included).
      const rs = fs.createReadStream(openTarget);
      rs.on('error', () => { try { if (!res.headersSent) res.writeHead(410, { 'Content-Type': 'application/json' }); res.end(); } catch (_) {} });
      rs.pipe(res);
      return;
    }

    if (req.method === 'POST' && pathname === '/api/upload') {
      if (!session.canWrite) { this._sendJson(res, 403, { error: 'This user is read-only.' }); return; }
      const rel = u.searchParams.get('path') || '';
      const resolved = this._resolveUserPath(session.roots || [session.root], rel);
      const dir = resolved && !resolved.isVirtualRoot ? resolved.target : null;
      // Obs8b #3: the upload NAME is a path too — an X-Filename of
      // '%252e%252e%252fevil.txt' used to land as a literal file of
      // that confusing name (headers are never URL-decoded, so
      // _resolveUserPath never saw it). Decode it until stable with
      // the same cap, then reject it when the decoded name still
      // carries a separator or is '.' / '..' — a real client never
      // sends a separator in a filename (it sends a basename), so
      // this cannot break legit uploads, and a legit '%' name
      // ('50%off.txt') survives because a throwing decode keeps
      // the value. A decoded plain name is kept and saved as-is.
      let fileName = String(req.headers['x-filename'] || '').split(/[\\/]/).pop();
      if (fileName) {
        fileName = this._decodeApiRel(fileName);
        if (!fileName || fileName === '.' || fileName === '..' || fileName.indexOf('/') >= 0 || fileName.indexOf('\\') >= 0) {
          this._sendJson(res, 400, { error: 'Bad upload destination.' });
          return;
        }
      }
      if (dir === null || !fileName || !fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) {
        this._sendJson(res, 400, { error: 'Bad upload destination.' });
        return;
      }
      const declared = parseInt(req.headers['content-length'] || '', 10);
      if (declared > this.maxUploadBytes) { this._sendJson(res, 413, { error: 'File is too large.' }); return; }
      const dest = path.join(dir, fileName);
      if (this._uploadsInFlight.has(dest)) { this._sendJson(res, 409, { error: 'An upload to this file is already in progress.' }); return; }
      // Write to a temp file and rename into place only on success:
      // a failed or aborted upload must never leave a truncated file
      // that looks complete, and two uploads to the same name must
      // never interleave into one file.
      // TOCTOU fix (#4): write the temp file inside the RESOLVED
      // destination directory — a symlink in the path swapped
      // after _jail must not redirect the temp file outside the
      // root. The temp file keeps the same '<name>.part-<rand>'
      // form as before, only under the resolved directory.
      const openDir = this._resolveAtOpen(resolved.root, dir);
      if (openDir === null || !fs.existsSync(openDir) || !fs.statSync(openDir).isDirectory()) {
        this._sendJson(res, 400, { error: 'Bad upload destination.' });
        return;
      }
      const tmp = path.join(openDir, fileName + '.part-' + crypto.randomBytes(6).toString('hex'));
      this._uploadsInFlight.add(dest);
      let received = 0;
      let tooBig = false;
      const self = this;
      const counter = new stream.Transform({
        transform(chunk, enc, cb) {
          received += chunk.length;
          if (received > self.maxUploadBytes) { tooBig = true; cb(new Error('File is too large.')); }
          else cb(null, chunk);
        },
      });
      try {
        await stream.promises.pipeline(req, counter, fs.createWriteStream(tmp));
      } catch (e) {
        this._uploadsInFlight.delete(dest);
        try { fs.unlinkSync(tmp); } catch (_) {}
        if (tooBig) { try { this._sendJson(res, 413, { error: 'File is too large.' }); } catch (_) {} }
        else if (!res.headersSent) { try { this._sendJson(res, 400, { error: 'Upload failed.' }); } catch (_) {} }
        return;
      }
      this._uploadsInFlight.delete(dest);
      // TOCTOU fix (#4): the upload streamed for a while (an await
      // gap), during which a symlink in the path could have been
      // swapped. Re-resolve the destination directory immediately
      // before the rename and rename into the RESOLVED directory —
      // a swapped-out parent refuses the upload instead of letting
      // the file land outside the root. (On the old code the rename
      // went through the lexical path, so a swap here failed the
      // rename with a 500 and leaked the temp file.)
      const finalDir = this._resolveAtOpen(resolved.root, dir);
      if (finalDir === null) {
        try { fs.unlinkSync(tmp); } catch (_) {}
        this._sendJson(res, 400, { error: 'Bad upload destination.' });
        return;
      }
      try { fs.renameSync(tmp, path.join(finalDir, fileName)); }
      catch (e) {
        try { fs.unlinkSync(tmp); } catch (_) {}
        this._sendJson(res, 500, { error: 'Could not save the uploaded file.' });
        return;
      }
      this._audit(ip, session.user, 'upload', (rel ? rel + '/' : '') + fileName);
      this._sendJson(res, 200, { ok: true, name: fileName });
      return;
    }

    if (req.method === 'POST' && (pathname === '/api/mkdir' || pathname === '/api/delete' || pathname === '/api/rename' || pathname === '/api/copy')) {
      if (!session.canWrite) { this._sendJson(res, 403, { error: 'This user is read-only.' }); return; }
      let body;
      try { body = await this._readJsonBody(req); }
      catch (e) { this._sendJson(res, 400, { error: e.message }); return; }
      if (!body || typeof body !== 'object') { this._sendJson(res, 400, { error: 'Invalid request.' }); return; }
      // Multi-root: every path resolves through the user's roots
      // (first segment = the root's display name). resolve() returns
      // null for the virtual root itself and for paths that escape.
      const roots = session.roots || [session.root];
      const resolve = (p) => {
        const r = this._resolveUserPath(roots, p || '');
        return r && !r.isVirtualRoot ? r : null;
      };
      try {
        if (pathname === '/api/mkdir') {
          const r = resolve(body.path || '');
          if (r === null) throw new Error('Bad path.');
          // TOCTOU fix (#5): mkdir under the re-resolved target —
          // a symlink in the path swapped after _jail must not
          // redirect the new folder outside the root.
          const openTarget = this._resolveAtOpen(r.root, r.target);
          if (openTarget === null) throw new Error('Bad path.');
          fs.mkdirSync(openTarget, { recursive: true });
          this._audit(ip, session.user, 'mkdir', body.path || '');
          this._sendJson(res, 200, { ok: true });
          return;
        }
        // A shared folder itself can never be deleted, moved or
        // copied: deleting it would brick the user until an admin
        // fixes it. Each root guards itself (r.isRoot).
        // copy (duplicate): file or folder, to a path that must not
        // exist yet — the client picks a free "name - copy" name.
        // Never the shared folder itself, never a folder into itself.
        if (pathname === '/api/copy') {
          const from = resolve(body.from || '');
          if (!from || !fs.existsSync(from.target)) throw new Error('Bad path.');
          if (from.isRoot) throw new Error('Cannot copy the shared folder itself.');
          const to = resolve(body.to || '');
          if (!to) throw new Error('Bad path.');
          if (to.target === from.target || to.target.startsWith(from.target + path.sep)) throw new Error('Cannot copy a folder into itself.');
          if (fs.existsSync(to.target)) throw new Error('A file or folder with that name already exists.');
          // TOCTOU fix (#5): copy between re-resolved parents —
          // the final names stay lexical, so a symlink source is
          // copied as a link, never followed, and a swapped parent
          // cannot redirect the copy outside the root.
          const fromOpen = this._resolveParentAtOpen(from.root, from.target);
          const toOpen = this._resolveParentAtOpen(to.root, to.target);
          if (!fromOpen || !toOpen) throw new Error('Bad path.');
          fs.mkdirSync(toOpen.dir, { recursive: true });
          fs.cpSync(fromOpen.full, toOpen.full, { recursive: true, force: false, errorOnExist: true });
          this._audit(ip, session.user, 'copy', (body.from || '') + ' -> ' + (body.to || ''));
          this._sendJson(res, 200, { ok: true });
          return;
        }
        // delete
        if (pathname === '/api/delete') {
          const r = resolve(body.path || '');
          if (r === null || !fs.existsSync(r.target)) throw new Error('Not found.');
          if (r.isRoot) throw new Error('Cannot delete the shared folder itself.');
          // TOCTOU fix (#5): delete the re-resolved parent's
          // lexical name — a swapped parent cannot redirect the
          // delete outside the root, and a symlink itself is
          // unlinked, never followed (lstat, not stat).
          const open = this._resolveParentAtOpen(r.root, r.target);
          if (open === null || !fs.existsSync(open.full)) throw new Error('Not found.');
          const st = fs.lstatSync(open.full);
          if (st.isDirectory()) fs.rmSync(open.full, { recursive: true, force: true });
          else fs.unlinkSync(open.full);
          this._audit(ip, session.user, 'delete', body.path || '');
          this._sendJson(res, 200, { ok: true });
          return;
        }
        // rename
        const from = resolve(body.from || '');
        if (!from || !fs.existsSync(from.target)) throw new Error('Bad path.');
        if (from.isRoot) throw new Error('Cannot move the shared folder itself.');
        const to = resolve(body.to || '');
        if (!to) throw new Error('Bad path.');
        // TOCTOU fix (#5): rename between re-resolved parents —
        // the final names stay lexical, so moving a symlink moves
        // the link, renaming onto a symlink replaces the link, and
        // a swapped parent cannot redirect the move outside.
        const fromOpen = this._resolveParentAtOpen(from.root, from.target);
        const toOpen = this._resolveParentAtOpen(to.root, to.target);
        if (!fromOpen || !toOpen) throw new Error('Bad path.');
        fs.mkdirSync(toOpen.dir, { recursive: true });
        fs.renameSync(fromOpen.full, toOpen.full);
        this._audit(ip, session.user, 'rename', (body.from || '') + ' -> ' + (body.to || ''));
        this._sendJson(res, 200, { ok: true });
        return;
      } catch (e) {
        this._sendJson(res, 400, { error: e.message || 'Operation failed.' });
        return;
      }
    }

    this._sendJson(res, 404, { error: 'Unknown endpoint.' });
  }

  // ---------- WebDAV (Map network drive, /dav) ----------
  // Same server, port, TLS cert, users and jail as /api/*. The
  // Windows WebClient (Map network drive) speaks WebDAV over HTTPS
  // with HTTP Basic auth — it cannot send our Bearer tokens, so DAV
  // authenticates per request against the same scrypt store, with
  // the same login lockout. No new dependencies, pure Node.
  _davXmlEscape(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&apos;');
  }

  _davMime(name) {
    const ext = String(name || '').split('.').pop().toLowerCase();
    const map = {
      txt: 'text/plain', html: 'text/html', htm: 'text/html', css: 'text/css',
      js: 'application/javascript', json: 'application/json', xml: 'application/xml',
      pdf: 'application/pdf', zip: 'application/zip',
      png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif',
      bmp: 'image/bmp', webp: 'image/webp', svg: 'image/svg+xml',
      mp3: 'audio/mpeg', wav: 'audio/wav', mp4: 'video/mp4', mkv: 'video/x-matroska',
      avi: 'video/x-msvideo', mov: 'video/quicktime',
      doc: 'application/msword',
      docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      xls: 'application/vnd.ms-excel',
      xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
      ppt: 'application/vnd.ms-powerpoint',
      pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
    };
    return map[ext] || 'application/octet-stream';
  }

  // href for a resource: /dav + URL-encoded segments. Collections
  // end with a slash (the redirector expects it).
  _davHref(rel, isDir) {
    const segs = String(rel || '').split('/').filter((s) => s !== '');
    const href = '/dav' + (segs.length ? '/' + segs.map((s) => encodeURIComponent(s)).join('/') : '/');
    return isDir && !href.endsWith('/') ? href + '/' : href;
  }

  _readTextBody(req, limit) {
    return new Promise((resolve, reject) => {
      let size = 0;
      const chunks = [];
      req.on('data', (c) => {
        size += c.length;
        if (size > (limit || 64 * 1024)) { req.destroy(); reject(new Error('Request body too large.')); return; }
        chunks.push(c);
      });
      req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      req.on('error', reject);
    });
  }

  // Basic auth for DAV. Returns { name, root, canWrite } or null
  // (the 401/429 response is already sent).
  async _davAuth(req, res, ip) {
    // The Basic credential is decoded FIRST (username only — the
    // password is never logged) so the lockout audit below can name
    // who was locked out, exactly like the 'dav login failed' audit
    // further down. Decoding here changes nothing about the auth
    // decision: verification still happens only after the lockout
    // check, as before.
    const h = req.headers.authorization || '';
    const m = /^Basic\s+(\S+)$/.exec(h);
    let name = '', password = '';
    if (m) {
      try {
        const decoded = Buffer.from(m[1], 'base64').toString('utf8');
        const i = decoded.indexOf(':');
        if (i >= 0) { name = decoded.slice(0, i); password = decoded.slice(i + 1); }
      } catch (e) {}
    }
    // 2026-11-30: this 429 used to leave NO audit line, so lockout
    // responses were invisible in the Full log — a player hitting a
    // locked-out server reported every open as "file not found"
    // with nothing in the log to explain it. Audit each 429 (client
    // IP, user if one was presented, reason = lockout), the same
    // fields as the other auth events. Lockout behaviour is
    // unchanged: still 5 counted fails -> 10-minute lockout per
    // socket IP, still 429 on further attempts.
    if (this._lockInfo(ip, 'dav')) {
      this._audit(ip, name || null, 'dav login locked out', `too many failed attempts (${MAX_LOGIN_FAILS})`);
      this._sendJson(res, 429, { error: 'Too many failed logins. Try again later.' });
      return null;
    }
    const users = this._serverCfg().users || [];
    const user = users.find((x) => x.name === name);
    // Fast path: this exact credential verified recently, and the
    // user + password hash are unchanged since then — skip scrypt.
    // A wrong password can never hit here (different credential ->
    // different key -> miss -> full scrypt below), and a lockout
    // above already 429s before this point, exactly as before.
    if (m && user && name) {
      const key = crypto.createHash('sha256').update(m[1]).digest('hex');
      const hit = this._davAuthCache.get(key);
      if (hit && hit.name === name && hit.passHash === user.passHash && hit.expiresAt > Date.now()) {
        // Sliding expiry: active playback keeps the entry alive.
        hit.expiresAt = Date.now() + DAV_AUTH_CACHE_TTL_MS;
        this._clearLoginFails(ip, 'dav');
        const roots = this._userRoots(user);
        return { name: user.name, root: roots[0], roots, canWrite: !!user.canWrite };
      }
      if (hit) this._davAuthCache.delete(key);
    }
    let ok = false;
    let legacy = false;
    if (user && name) {
      const r = await verifyPasswordDetailed(password, user.salt, user.passHash);
      ok = r.ok;
      legacy = r.legacy;
    } else {
      // Same scrypt cost as a real check, so the timing does not
      // reveal whether the user name exists.
      await verifyPassword(password, DUMMY_CREDENTIALS.salt, DUMMY_CREDENTIALS.hash);
    }
    if (!ok) {
      // A request with no Authorization header at all is a discovery
      // probe — the WebDAV redirector/WinHTTP sends one before
      // retrying with the saved login — not a failed login, so it
      // must not count toward the lockout: 5 probes alone used to
      // lock the client IP for 10 minutes (the fast auth cache made
      // the race reachable where slow scrypt masked it). Only a
      // credential that was actually presented and wrong counts; the
      // 5-wrong-passwords lockout itself is unchanged. The dummy
      // scrypt above still runs on this path, so timing reveals
      // nothing about whether the user exists.
      if (m) this._noteLoginFail(ip, 'dav');
      this._audit(ip, name, 'dav login failed', '');
      res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="TechVision Cloud"', 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Wrong user name or password.' }));
      return null;
    }
    // Legacy-N hash verified: re-hash at the current N and persist
    // before caching, so the cached entry carries the new passHash.
    if (legacy) this._migrateUserHash(user, password);
    // Remember this verified credential so repeat requests skip
    // scrypt. The key is a hash of the presented token, never the
    // password; the live passHash is re-checked on every hit.
    if (m) {
      const key = crypto.createHash('sha256').update(m[1]).digest('hex');
      if (this._davAuthCache.size >= DAV_AUTH_CACHE_MAX) {
        let oldest = null; let oldestAt = Infinity;
        for (const [k, v] of this._davAuthCache) { if (v.expiresAt < oldestAt) { oldestAt = v.expiresAt; oldest = k; } }
        if (oldest) this._davAuthCache.delete(oldest);
      }
      this._davAuthCache.set(key, { name: user.name, passHash: user.passHash, expiresAt: Date.now() + DAV_AUTH_CACHE_TTL_MS });
    }
    this._clearLoginFails(ip, 'dav');
    const roots = this._userRoots(user);
    return { name: user.name, root: roots[0], roots, canWrite: !!user.canWrite };
  }

  // Relative path inside the user's root for a /dav request.
  // Returns '' for /dav or /dav/, null on a malformed escape.
  _davRel(pathname) {
    let rest = pathname === '/dav' ? '' : pathname.slice(4);
    if (rest.startsWith('/')) rest = rest.slice(1);
    if (!rest) return '';
    // Decode until stable (at most 5 passes) BEFORE the jail /
    // traversal check: a double-encoded traversal (%252e%252e%252f
    // -> %2e%2e%2f -> ../) must be rejected by _jail instead of
    // landing as a literal file named '%2e%2e%2f...'. A decode that
    // throws stops the loop and keeps the last good value, so a
    // legit '%' in a name (e.g. '50%off.txt', sent as 50%25off.txt)
    // still works, and a name that decodes to no '%' at all is
    // stable after one pass. Tradeoff: a name that decodes into a
    // traversal within the cap is rejected even if it was meant
    // literally — a doubly-encoded '../' and a literal '%2e%2e%2f'
    // filename are indistinguishable, and rejecting is the safe
    // choice. (Same for a literal '%20' inside a name: it decodes
    // to a space.) A first decode that throws outright is still a
    // malformed path (400), as before.
    let cur = rest;
    let decoded = false;
    for (let i = 0; i < 5; i++) {
      let next;
      try { next = decodeURIComponent(cur); }
      catch (e) { break; }
      decoded = true;
      if (next === cur) break;
      cur = next;
    }
    if (!decoded) return null;
    return cur;
  }

  // Destination header of a MOVE/COPY: an absolute URI. Returns the
  // client-relative path, or null when it is not one of ours.
  _davDestRel(req) {
    const dest = req.headers.destination;
    if (!dest) return null;
    let p;
    try { p = new URL(String(dest)).pathname; }
    catch (e) { return null; }
    if (p !== '/dav' && !p.startsWith('/dav/')) return null;
    return this._davRel(p);
  }

  _davLockPrune() {
    const now = Date.now();
    for (const [k, l] of this._davLocks) {
      if (!l || l.expiresAt <= now) this._davLocks.delete(k);
    }
  }

  // Does the request carry the token that locks this path? A locked
  // resource refuses writes without it (423). Tokens arrive in the
  // If header (and, for UNLOCK, the Lock-Token header).
  _davLockCheck(target, req) {
    this._davLockPrune();
    const lock = this._davLocks.get(target);
    if (!lock) return true;
    const hay = (req.headers.if || '') + ' ' + (req.headers['lock-token'] || '');
    const tokens = hay.match(/opaquelocktoken:[^\s)>]+/g) || [];
    return tokens.indexOf(lock.token) >= 0;
  }

  _davLockXml(lock, href) {
    return '<?xml version="1.0" encoding="utf-8" ?>\n' +
      '<D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock>' +
      '<D:locktype><D:write/></D:locktype>' +
      '<D:lockscope><D:exclusive/></D:lockscope>' +
      '<D:depth>0</D:depth>' +
      '<D:owner>' + this._davXmlEscape(lock.owner || '') + '</D:owner>' +
      '<D:timeout>Second-3600</D:timeout>' +
      '<D:locktoken><D:href>' + this._davXmlEscape(lock.token) + '</D:href></D:locktoken>' +
      '<D:lockroot><D:href>' + this._davXmlEscape(href) + '</D:href></D:lockroot>' +
      '</D:activelock></D:lockdiscovery></D:prop>';
  }

  _davPropXml(target, rel, isDir) {
    let size = 0, mtime = 0;
    try { const st = fs.statSync(target); size = st.size; mtime = st.mtimeMs; } catch (_) {}
    const name = rel ? rel.split('/').pop() : (path.basename(path.normalize(this._realRoot(target) || target)) || 'Cloud');
    const lines = [];
    lines.push('<D:response>');
    lines.push('<D:href>' + this._davXmlEscape(this._davHref(rel, isDir)) + '</D:href>');
    lines.push('<D:propstat><D:prop>');
    lines.push('<D:displayname>' + this._davXmlEscape(name) + '</D:displayname>');
    if (isDir) lines.push('<D:resourcetype><D:collection/></D:resourcetype>');
    else {
      lines.push('<D:resourcetype/>');
      lines.push('<D:getcontentlength>' + size + '</D:getcontentlength>');
      lines.push('<D:getcontenttype>' + this._davMime(name) + '</D:getcontenttype>');
    }
    lines.push('<D:getlastmodified>' + new Date(mtime).toUTCString() + '</D:getlastmodified>');
    lines.push('</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>');
    lines.push('</D:response>');
    return lines.join('\n');
  }

  // Parse a Range header into satisfiable byte ranges for a file of
  // `size` bytes. Returns null when there is no usable Range header
  // (absent, not a `bytes=` range, or a syntactically bad part) — the
  // caller then serves the whole file, exactly as before. Returns
  // { unsatisfiable: true } when the header parses but NO range is
  // satisfiable — the caller answers 416, exactly as a single bad
  // range did before. Otherwise returns { ranges: [{start,end}] }
  // with unsatisfiable parts dropped and the rest clamped to the
  // file, per RFC 7233 (overlapping ranges are allowed and returned
  // as separate parts).
  _parseByteRanges(header, size) {
    if (!header) return null;
    const m = /^bytes=(.+)$/.exec(String(header).trim());
    if (!m) return null;
    const ranges = [];
    for (const rawPart of m[1].split(',')) {
      const part = rawPart.trim();
      const rm = /^(\d*)-(\d*)$/.exec(part);
      if (!rm) return null;
      let start, end;
      if (rm[1] === '' && rm[2] !== '') {
        const suffix = parseInt(rm[2], 10);
        if (isNaN(suffix)) return null;
        start = Math.max(0, size - suffix);
        end = size - 1;
      } else {
        start = parseInt(rm[1] || '0', 10);
        end = rm[2] !== '' ? Math.min(parseInt(rm[2], 10), size - 1) : size - 1;
      }
      if (isNaN(start) || isNaN(end)) return null;
      if (start >= size || end < start) continue; // unsatisfiable part: drop it
      ranges.push({ start, end });
    }
    if (!ranges.length) return { unsatisfiable: true };
    return { ranges };
  }

  async _handleDav(req, res, ip, pathname) {
    // OPTIONS needs no auth: the redirector sends it first, without
    // credentials, to discover the server.
    if (req.method === 'OPTIONS') {
      res.writeHead(200, {
        DAV: '1, 2',
        Allow: 'OPTIONS, PROPFIND, GET, HEAD, PUT, MKCOL, DELETE, MOVE, COPY, LOCK, UNLOCK',
        'MS-Author-Via': 'DAV',
        'Content-Length': '0',
      });
      res.end();
      return;
    }
    const user = await this._davAuth(req, res, ip);
    if (!user) return;
    const rel = this._davRel(pathname);
    if (rel === null) { this._sendJson(res, 400, { error: 'Bad path.' }); return; }
    // Multi-root: the first segment names the root; '' is the
    // virtual root (one folder per root). It has no single target —
    // PROPFIND lists it, anything else gets a 404.
    const resolved = this._resolveUserPath(user.roots, rel);
    if (resolved === null) { this._sendJson(res, 404, { error: 'Not found.' }); return; }
    const target = resolved.target;
    const isRoot = resolved.isRoot;
    const writeMethod = ['PUT', 'MKCOL', 'DELETE', 'MOVE', 'COPY', 'LOCK', 'UNLOCK'].indexOf(req.method) >= 0;
    if (writeMethod && !user.canWrite) { this._sendJson(res, 403, { error: 'This user is read-only.' }); return; }

    if (req.method === 'PROPFIND') {
      try { await this._readTextBody(req, 64 * 1024); } catch (e) { this._sendJson(res, 400, { error: e.message }); return; }
      if (resolved.isVirtualRoot) {
        const depth = String(req.headers.depth || '1').toLowerCase();
        const names = this._rootDisplayNames(user.roots);
        let xml = '<?xml version="1.0" encoding="utf-8" ?>\n<D:multistatus xmlns:D="DAV:">\n';
        xml += '<D:response><D:href>/dav/</D:href><D:propstat><D:prop><D:displayname>Cloud</D:displayname><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>\n';
        if (depth !== '0') {
          for (let i = 0; i < user.roots.length; i++) {
            xml += this._davPropXml(user.roots[i], names[i], true) + '\n';
          }
        }
        xml += '</D:multistatus>';
        const body = Buffer.from(xml, 'utf8');
        res.writeHead(207, { 'Content-Type': 'application/xml; charset="utf-8"', 'Content-Length': body.length });
        res.end(body);
        return;
      }
      // TOCTOU fix (obs8b #4): re-resolve at read time — a symlink
      // in the path swapped after _jail must not make this listing
      // read outside the root (names/metadata only, no write, but
      // outside names still leak). The self entry, the readdir and
      // every child stat below all use the RESOLVED directory,
      // never the lexical one.
      const openTarget = this._resolveAtOpen(resolved.root, target);
      if (openTarget === null || !fs.existsSync(openTarget)) { this._sendJson(res, 404, { error: 'Not found.' }); return; }
      const depth = String(req.headers.depth || '1').toLowerCase();
      const deep = depth !== '0';
      let st;
      try { st = fs.statSync(openTarget); } catch (e) { this._sendJson(res, 404, { error: 'Not found.' }); return; }
      const isDir = st.isDirectory();
      let xml = '<?xml version="1.0" encoding="utf-8" ?>\n<D:multistatus xmlns:D="DAV:">\n';
      xml += this._davPropXml(openTarget, rel, isDir) + '\n';
      if (deep && isDir) {
        let names = [];
        try { names = fs.readdirSync(openTarget); } catch (e) { names = []; }
        for (const name of names) {
          const child = path.join(openTarget, name);
          let cisDir = false;
          try { cisDir = fs.statSync(child).isDirectory(); } catch (e) {}
          xml += this._davPropXml(child, (rel ? rel + '/' : '') + name, cisDir) + '\n';
        }
      }
      xml += '</D:multistatus>';
      const body = Buffer.from(xml, 'utf8');
      res.writeHead(207, { 'Content-Type': 'application/xml; charset="utf-8"', 'Content-Length': body.length });
      res.end(body);
      return;
    }

    // The virtual root is a listing only: no file to GET, no folder
    // to create, delete or move.
    if (resolved.isVirtualRoot) { this._sendJson(res, 404, { error: 'Not found.' }); return; }

    // GET and HEAD share the headers and the range logic; HEAD just
    // never sends a body.
    if (req.method === 'GET' || req.method === 'HEAD') {
      // TOCTOU fix (#4): open the re-resolved path, not the lexical
      // one checked by _jail — a symlink swapped after the check
      // must not redirect this read outside the root. Every stream
      // below (whole file, single range, each multirange part) opens
      // the resolved path.
      const openTarget = this._resolveAtOpen(resolved.root, target);
      if (openTarget === null || !fs.existsSync(openTarget) || !fs.statSync(openTarget).isFile()) { this._sendJson(res, 404, { error: 'File not found.' }); return; }
      const stat = fs.statSync(openTarget);
      const size = stat.size;
      const mime = this._davMime(path.basename(openTarget));
      const lastMod = new Date(stat.mtimeMs).toUTCString();
      const isHead = req.method === 'HEAD';
      const parsed = this._parseByteRanges(req.headers.range || '', size);
      if (parsed && parsed.unsatisfiable) {
        res.writeHead(416, { 'Content-Range': 'bytes */' + size });
        res.end();
        return;
      }
      if (!parsed) {
        // No usable Range header: whole file, exactly as before.
        res.writeHead(200, {
          'Content-Type': mime,
          'Content-Length': size,
          'Accept-Ranges': 'bytes',
          'Last-Modified': lastMod,
        });
        if (isHead || !size) { res.end(); return; }
        const rs = fs.createReadStream(openTarget);
        rs.on('error', () => { try { if (!res.headersSent) res.writeHead(410, { 'Content-Type': 'application/json' }); res.end(); } catch (_) {} });
        rs.pipe(res);
        return;
      }
      const ranges = parsed.ranges;
      if (ranges.length === 1) {
        // Single range: 206 with Content-Range, exactly as before.
        const { start, end } = ranges[0];
        res.writeHead(206, {
          'Content-Type': mime,
          'Content-Length': end - start + 1,
          'Accept-Ranges': 'bytes',
          'Last-Modified': lastMod,
          'Content-Range': 'bytes ' + start + '-' + end + '/' + size,
        });
        if (isHead || !size) { res.end(); return; }
        const rs = fs.createReadStream(openTarget, { start, end });
        rs.on('error', () => { try { if (!res.headersSent) res.writeHead(410, { 'Content-Type': 'application/json' }); res.end(); } catch (_) {} });
        rs.pipe(res);
        return;
      }
      // Multiple ranges: 206 multipart/byteranges. Each part carries
      // its own Content-Type and Content-Range; the body is streamed
      // part by part so a big file is never buffered whole.
      const boundary = 'TechVision-' + crypto.randomBytes(16).toString('hex');
      const partHeaders = ranges.map(({ start, end }) =>
        Buffer.from('--' + boundary + '\r\nContent-Type: ' + mime + '\r\nContent-Range: bytes ' + start + '-' + end + '/' + size + '\r\n\r\n', 'utf8'));
      const closing = Buffer.from('--' + boundary + '--\r\n', 'utf8');
      let total = closing.length;
      for (let i = 0; i < ranges.length; i++) total += partHeaders[i].length + (ranges[i].end - ranges[i].start + 1) + 2; // +2: CRLF after each part
      res.writeHead(206, {
        'Content-Type': 'multipart/byteranges; boundary=' + boundary,
        'Content-Length': total,
        'Accept-Ranges': 'bytes',
        'Last-Modified': lastMod,
      });
      if (isHead) { res.end(); return; }
      try {
        for (let i = 0; i < ranges.length; i++) {
          res.write(partHeaders[i]);
          await new Promise((resolve, reject) => {
            const rs = fs.createReadStream(openTarget, { start: ranges[i].start, end: ranges[i].end });
            rs.on('error', reject);
            res.on('error', reject);
            rs.on('end', resolve);
            rs.pipe(res, { end: false });
          });
          res.write('\r\n');
        }
        res.write(closing);
        res.end();
      } catch (e) {
        try { res.end(); } catch (_) {}
      }
      return;
    }

    if (req.method === 'PUT') {
      if (!this._davLockCheck(target, req)) { this._sendJson(res, 423, { error: 'File is locked.' }); return; }
      if (fs.existsSync(target) && fs.statSync(target).isDirectory()) { this._sendJson(res, 405, { error: 'Target is a folder.' }); return; }
      const parent = path.dirname(target);
      if (!fs.existsSync(parent) || !fs.statSync(parent).isDirectory()) { this._sendJson(res, 409, { error: 'Parent folder does not exist.' }); return; }
      const declared = parseInt(req.headers['content-length'] || '', 10);
      if (!isNaN(declared) && declared > this.maxUploadBytes) { this._sendJson(res, 413, { error: 'File is too large.' }); return; }
      // TOCTOU fix (#4): write the temp file inside the RESOLVED
      // parent directory — a symlink in the path swapped after
      // _jail must not redirect the temp file outside the root.
      const openParent = this._resolveAtOpen(resolved.root, parent);
      if (openParent === null || !fs.existsSync(openParent) || !fs.statSync(openParent).isDirectory()) { this._sendJson(res, 409, { error: 'Parent folder does not exist.' }); return; }
      const existed = fs.existsSync(target);
      const tmp = path.join(openParent, path.basename(target) + '.part-' + crypto.randomBytes(6).toString('hex'));
      let received = 0;
      let tooBig = false;
      const self = this;
      const counter = new stream.Transform({
        transform(chunk, enc, cb) {
          received += chunk.length;
          if (received > self.maxUploadBytes) { tooBig = true; cb(new Error('File is too large.')); }
          else cb(null, chunk);
        },
      });
      try {
        await stream.promises.pipeline(req, counter, fs.createWriteStream(tmp));
      } catch (e) {
        try { fs.unlinkSync(tmp); } catch (_) {}
        if (tooBig) { try { this._sendJson(res, 413, { error: 'File is too large.' }); } catch (_) {} }
        else if (!res.headersSent) { try { this._sendJson(res, 400, { error: 'Upload failed.' }); } catch (_) {} }
        return;
      }
      // TOCTOU fix (#4): the PUT streamed for a while (an await
      // gap), during which a symlink in the path could have been
      // swapped. Re-resolve the parent immediately before the
      // rename and rename into the RESOLVED parent — a swapped-out
      // parent refuses the PUT instead of letting the file land
      // outside the root. Only the parent is re-resolved: the final
      // name itself stays lexical, so renaming onto an existing
      // symlink still replaces the link (as before) rather than
      // following it.
      const finalParent = this._resolveAtOpen(resolved.root, parent);
      if (finalParent === null) {
        try { fs.unlinkSync(tmp); } catch (_) {}
        this._sendJson(res, 409, { error: 'Parent folder does not exist.' });
        return;
      }
      try { fs.renameSync(tmp, path.join(finalParent, path.basename(target))); }
      catch (e) {
        try { fs.unlinkSync(tmp); } catch (_) {}
        this._sendJson(res, 500, { error: 'Could not save the file.' });
        return;
      }
      this._audit(ip, user.name, 'dav put', rel);
      if (existed) { res.writeHead(204); res.end(); return; }
      this._sendJson(res, 201, { ok: true });
      return;
    }

    if (req.method === 'MKCOL') {
      try { await this._readTextBody(req, 64 * 1024); } catch (e) {}
      if (fs.existsSync(target)) { this._sendJson(res, 405, { error: 'A file or folder with that name already exists.' }); return; }
      const parent = path.dirname(target);
      if (!fs.existsSync(parent) || !fs.statSync(parent).isDirectory()) { this._sendJson(res, 409, { error: 'Parent folder does not exist.' }); return; }
      // TOCTOU fix (#5): create under the re-resolved target — a
      // symlink in the path swapped after _jail must not redirect
      // the new folder outside the root.
      const openTarget = this._resolveAtOpen(resolved.root, target);
      if (openTarget === null) { this._sendJson(res, 409, { error: 'Parent folder does not exist.' }); return; }
      try { fs.mkdirSync(openTarget); } catch (e) { this._sendJson(res, 500, { error: 'Could not create the folder.' }); return; }
      this._audit(ip, user.name, 'dav mkdir', rel);
      this._sendJson(res, 201, { ok: true });
      return;
    }

    if (req.method === 'DELETE') {
      if (isRoot) { this._sendJson(res, 403, { error: 'Cannot delete the shared folder itself.' }); return; }
      if (!fs.existsSync(target)) { this._sendJson(res, 404, { error: 'Not found.' }); return; }
      if (!this._davLockCheck(target, req)) { this._sendJson(res, 423, { error: 'File is locked.' }); return; }
      // TOCTOU fix (#5): delete the re-resolved parent's lexical
      // name — a swapped parent cannot redirect the delete outside
      // the root, and a symlink itself is unlinked, never followed
      // (lstat, not stat).
      const open = this._resolveParentAtOpen(resolved.root, target);
      if (open === null || !fs.existsSync(open.full)) { this._sendJson(res, 404, { error: 'Not found.' }); return; }
      try {
        const st = fs.lstatSync(open.full);
        if (st.isDirectory()) fs.rmSync(open.full, { recursive: true, force: true });
        else fs.unlinkSync(open.full);
      } catch (e) { this._sendJson(res, 500, { error: 'Could not delete.' }); return; }
      this._audit(ip, user.name, 'dav delete', rel);
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method === 'MOVE' || req.method === 'COPY') {
      const destRel = this._davDestRel(req);
      if (destRel === null) { this._sendJson(res, 400, { error: 'Destination header is missing or invalid.' }); return; }
      // The source root itself can never be moved: check it before
      // the destination (a new top-level name has no root to resolve
      // against, and must still get the shared-folder error).
      if (isRoot) { this._sendJson(res, 403, { error: 'Cannot move the shared folder itself.' }); return; }
      const destResolved = this._resolveUserPath(user.roots, destRel);
      if (destResolved === null || destResolved.isVirtualRoot) { this._sendJson(res, 404, { error: 'Destination not found.' }); return; }
      if (destResolved.isRoot) { this._sendJson(res, 403, { error: 'Cannot replace a shared folder.' }); return; }
      const dest = destResolved.target;
      if (!fs.existsSync(target)) { this._sendJson(res, 404, { error: 'Not found.' }); return; }
      if (req.method === 'MOVE' && !this._davLockCheck(target, req)) { this._sendJson(res, 423, { error: 'File is locked.' }); return; }
      if (dest === target) { this._sendJson(res, 403, { error: 'Source and destination are the same.' }); return; }
      if (dest.startsWith(target + path.sep)) { this._sendJson(res, 403, { error: 'Cannot move a folder into itself.' }); return; }
      const destExists = fs.existsSync(dest);
      const overwrite = String(req.headers.overwrite || 'T').toUpperCase() !== 'F';
      if (destExists && !overwrite) { this._sendJson(res, 412, { error: 'Destination already exists.' }); return; }
      const destParent = path.dirname(dest);
      if (!fs.existsSync(destParent) || !fs.statSync(destParent).isDirectory()) { this._sendJson(res, 409, { error: 'Destination folder does not exist.' }); return; }
      if (destExists) {
        const srcIsDir = fs.statSync(target).isDirectory();
        const dstIsDir = fs.statSync(dest).isDirectory();
        if (srcIsDir !== dstIsDir) { this._sendJson(res, 409, { error: 'Cannot replace a file with a folder (or the other way round).' }); return; }
      }
      // TOCTOU fix (#5): move/copy between re-resolved parents —
      // the final names stay lexical, so a symlink source is moved
      // / copied as a link, never followed, and a swapped parent
      // cannot redirect the operation outside the root.
      const srcOpen = this._resolveParentAtOpen(resolved.root, target);
      const dstOpen = this._resolveParentAtOpen(destResolved.root, dest);
      if (!srcOpen || !dstOpen) { this._sendJson(res, 409, { error: 'Destination folder does not exist.' }); return; }
      try {
        if (destExists) {
          const dst = fs.lstatSync(dstOpen.full);
          if (dst.isDirectory()) fs.rmSync(dstOpen.full, { recursive: true, force: true });
          else fs.unlinkSync(dstOpen.full);
        }
        if (req.method === 'MOVE') {
          try { fs.renameSync(srcOpen.full, dstOpen.full); }
          catch (e) {
            if (e.code !== 'EXDEV') throw e;
            fs.cpSync(srcOpen.full, dstOpen.full, { recursive: true, force: false, errorOnExist: true });
            const st = fs.lstatSync(srcOpen.full);
            if (st.isDirectory()) fs.rmSync(srcOpen.full, { recursive: true, force: true });
            else fs.unlinkSync(srcOpen.full);
          }
        } else {
          fs.cpSync(srcOpen.full, dstOpen.full, { recursive: true, force: false, errorOnExist: true });
        }
      } catch (e) {
        this._sendJson(res, 500, { error: 'Could not ' + (req.method === 'MOVE' ? 'move' : 'copy') + ' the file.' });
        return;
      }
      this._audit(ip, user.name, req.method === 'MOVE' ? 'dav move' : 'dav copy', rel + ' -> ' + destRel);
      if (destExists) { res.writeHead(204); res.end(); return; }
      this._sendJson(res, 201, { ok: true });
      return;
    }

    if (req.method === 'LOCK') {
      let body = '';
      try { body = await this._readTextBody(req, 64 * 1024); } catch (e) { this._sendJson(res, 400, { error: e.message }); return; }
      if (!fs.existsSync(target)) { this._sendJson(res, 404, { error: 'Not found.' }); return; }
      this._davLockPrune();
      const ifTokens = (req.headers.if || '').match(/opaquelocktoken:[^\s)>]+/g) || [];
      // Refresh: an empty body with the token in the If header just
      // extends the lock instead of creating a new one.
      if (!body.trim() && ifTokens.length) {
        const existing = this._davLocks.get(target);
        if (existing && existing.token === ifTokens[0]) {
          existing.expiresAt = Date.now() + 3600 * 1000;
          const xml = this._davLockXml(existing, this._davHref(rel, false));
          const b = Buffer.from(xml, 'utf8');
          res.writeHead(200, { 'Content-Type': 'application/xml; charset="utf-8"', 'Content-Length': b.length, 'Lock-Token': '<' + existing.token + '>' });
          res.end(b);
          return;
        }
        this._sendJson(res, 412, { error: 'Lock token does not match.' });
        return;
      }
      const existing = this._davLocks.get(target);
      if (existing) { this._sendJson(res, 423, { error: 'File is already locked.' }); return; }
      const lock = {
        token: 'opaquelocktoken:' + crypto.randomUUID(),
        expiresAt: Date.now() + 3600 * 1000,
        owner: user.name,
      };
      this._davLocks.set(target, lock);
      this._audit(ip, user.name, 'dav lock', rel);
      const xml = this._davLockXml(lock, this._davHref(rel, false));
      const b = Buffer.from(xml, 'utf8');
      res.writeHead(200, { 'Content-Type': 'application/xml; charset="utf-8"', 'Content-Length': b.length, 'Lock-Token': '<' + lock.token + '>' });
      res.end(b);
      return;
    }

    if (req.method === 'UNLOCK') {
      const m = /opaquelocktoken:[^\s)>]+/.exec(req.headers['lock-token'] || '');
      if (!m) { this._sendJson(res, 400, { error: 'Lock-Token header is missing.' }); return; }
      this._davLockPrune();
      for (const [k, l] of this._davLocks) {
        if (l.token === m[0]) { this._davLocks.delete(k); break; }
      }
      this._audit(ip, user.name, 'dav unlock', rel);
      res.writeHead(204);
      res.end();
      return;
    }

    this._sendJson(res, 405, { error: 'Method not supported for WebDAV.' });
  }
}

module.exports = { CloudServer, defaultServerConfig, ensureCert, certSans, certCoversHost, certNeedsRegen, certIsCA, fingerprintOfCertPem, hashPassword, verifyPassword, verifyPasswordDetailed, lanIPs, detectPublicIP, MAX_UPLOAD_BYTES, BACKUP_ROLES, BACKUP_VIEW_ROLES, BACKUP_WRITE_ROLES, BACKUP_ADMIN_ROLES, backupRoleOf, canBackupView, stripPasswordKeys, validateBackupJobConfig };
