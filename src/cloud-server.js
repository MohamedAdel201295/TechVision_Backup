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

// Largest single upload the server accepts. A client streaming past
// this gets a 413 and the partial file is deleted.
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024 * 1024;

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

// LAN-only gate (Phase 3, 2026-12-03 — Mohamed: Local = LAN ONLY).
// The two apps share ONE listener on one bind (0.0.0.0, or the tunnel
// address when an app is in WireGuard mode), so Local cannot be
// enforced by binding: the listener cannot hold a different bind per
// app, and binding one LAN address would break multi-interface
// machines. Instead each app refuses non-LAN sources at its own
// door (_localSourceAllowed, called from _handle): an app in Local
// mode answers only to clients on one of this machine's LAN subnets.
// What counts as LAN: an IPv4 address in the same subnet as one of
// this machine's non-internal interfaces (netmask-compared, so a
// second interface's subnet counts too). NOT LAN: the rest of
// 127.0.0.0/8, Tailscale 100.x, WireGuard tunnel addresses, public
// IPs, and any IPv6 address except the single loopback ::1.
// LOOPBACK: exactly 127.0.0.1 is allowed, because in-app flows need
// it — the media proxy fetches upstream DAV with the saved record's
// host (cloud-media-proxy.js), and a saved client record may point
// at 127.0.0.1/localhost (main.js localServerHosts). 127.0.0.2 and
// every other 127.x address are refused. ::1 is the IPv6 loopback
// single address, listed for completeness (unreachable on today's
// IPv4-only listener, allowed if the bind ever goes dual-stack).
// The source is always the SOCKET address (_clientIP, no
// X-Forwarded-For — a client-sent header must never widen the LAN).
function _ipv4Int(ip) {
  const parts = String(ip).split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const v = parseInt(p, 10);
    if (v > 255) return null;
    n = (n * 256 + v) >>> 0;
  }
  return n;
}

function lanSubnets() {
  const out = [];
  try {
    const ifs = os.networkInterfaces();
    for (const name of Object.keys(ifs)) {
      for (const a of ifs[name] || []) {
        if (a.family !== 'IPv4' || a.internal) continue;
        const addr = _ipv4Int(a.address);
        if (addr === null) continue;
        // A missing netmask means "this host only" (/32).
        const mask = a.netmask ? _ipv4Int(a.netmask) : 0xFFFFFFFF;
        if (mask === null) continue;
        out.push({ address: a.address, netmask: a.netmask || '255.255.255.255', network: (addr & mask) >>> 0, mask: mask >>> 0 });
      }
    }
  } catch (e) {}
  return out;
}

function isLanSource(ip) {
  let v = String(ip || '').trim().toLowerCase().replace(/^::ffff:/, '');
  if (v === '127.0.0.1' || v === '::1') return true;
  const n = _ipv4Int(v);
  if (n === null) return false;
  if (n >>> 24 === 127) return false; // the rest of 127.0.0.0/8
  for (const s of lanSubnets()) {
    if (((n & s.mask) >>> 0) === s.network) return true;
  }
  return false;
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
  //   Used ONLY when an active app is in 'wireguard' mode; see
  //   _combinedBindAddress() (the shared listener binds the tunnel
  //   address ONLY then — Normal / Tailscale / Local all bind
  //   0.0.0.0. That bind is NOT the whole story for Local: a Local
  //   app refuses non-LAN sources at its own door (LAN-only gate,
  //   Phase 3 — see _localSourceAllowed), so DDNS / Tailscale
  //   clients reach a Normal app the way they always did, but never
  //   a Local one.
  //   backupApp: the Backup server app — a BackupServer instance,
  //   or a () => BackupServer lazy getter (main passes the getter:
  //   the Backup server is created after the Cloud server, so the
  //   instance does not exist at construction time). The two apps
  //   share ONE HTTPS listener (port 8443, one TLS cert, owned by
  //   this server): the listener routes /api/backup/* to the Backup
  //   app and everything else here. It stays up while EITHER app
  //   is on, so the Backup app keeps working while the Cloud app
  //   is stopped. A bare server (no backupApp, e.g. unit tests)
  //   answers 503 for the Backup routes instead of crashing.
  constructor(opts) {
    this.cfg = opts.config;
    this.onConfigChange = opts.onConfigChange || (() => {});
    this.log = opts.log || (() => {});
    this.tunnelAddress = (opts && opts.tunnelAddress) || null;
    this.backupAppOpt = (opts && opts.backupApp) || null;
    // The Cloud app's own on/off switch, live (not the saved config
    // flag): the listener stays up while EITHER app is on, so the
    // Cloud app being off no longer means the socket is down.
    // Initialized from the saved flag, so a server constructed with
    // enabled:true starts "on" — start() still has to be called to
    // bring the listener up.
    this.cloudAppOn = !!(opts && opts.config && opts.config.server && opts.config.server.enabled);
    this.bindAddress = null; // the address the listener actually bound on
    this.httpsServer = null;
    this.port = 0;
    this.sessions = new Map(); // token -> { user, root, canWrite, expiresAt, createdAt }
    this.loginFails = new Map(); // '<endpoint>:<ip>' -> { fails, lockedUntil, lastFailAt } — login and DAV counted separately (fix #7), so a lockout on one endpoint never 429s the other
    this._davAuthCache = new Map(); // SHA-256 of Basic token -> { name, passHash, expiresAt } (in-memory only)
    this._davLocks = new Map(); // absolute path -> { token, expiresAt, owner } (WebDAV LOCK, in-memory only)
    this._uploadsInFlight = new Set(); // dest paths with an upload running
    this.maxUploadBytes = (opts && opts.maxUploadBytes) || MAX_UPLOAD_BYTES;
  }

  // The listener is up (it may be up for the Backup app while the
  // Cloud app itself is off — see status().running for the Cloud
  // app's own state).
  isRunning() {
    return !!this.httpsServer;
  }

  isListenerUp() {
    return !!this.httpsServer;
  }

  status() {
    return {
      // Cloud-app-on AND listener-up: the Cloud page's status pill
      // must say stopped while the Cloud app is off even when the
      // listener is up serving the Backup app.
      running: this.cloudAppOn && !!this.httpsServer,
      port: this.port,
      listenAddress: this.bindAddress,
      // Which app's WireGuard mode forced the current (or next)
      // bind — see bindInfo(). The server pages show it so the
      // admin sees why the other app's reachability changed.
      bindInfo: this.bindInfo(),
      users: (this.cfg.server.users || []).length,
      fingerprint: this.cfg.server.cert ? this.cfg.server.cert.fingerprint : null,
      lanIPs: lanIPs(),
    };
  }

  // Which app forces the shared listener's bind, from the modes of
  // the apps that are actually on. 'cloud' / 'backup' = that app is
  // on in WireGuard mode, so the listener binds the tunnel address
  // only — and the OTHER app inherits that bind (one listener, one
  // bind: the two apps cannot hold different effective binds).
  // 'both' = both are on in WireGuard mode. null = no app forces a
  // tunnel bind (the listener binds 0.0.0.0). The modes are read
  // live, so a mode switch is reflected at once — and cloudAppOn
  // must reflect reality (see start()/restartListener()), or a
  // failed Cloud start would keep forcing the tunnel bind here.
  // Security: forcedBy describes the EFFECTIVE bind, not the
  // intended one. After a failed restart the listener stays up on
  // the old bind (0.0.0.0) while the saved mode already says
  // wireguard — reporting forcedBy 'cloud' then would claim a
  // tunnel-only bind that does not exist, i.e. over-state the
  // restriction. When the listener is actually on 0.0.0.0 nothing
  // forces a tunnel bind. When the listener is down (bindAddress
  // null) the mode-derived value stands: it is the bind the next
  // start would demand.
  bindInfo() {
    const cloudMode = String((this._serverCfg().accessMode) || 'normal');
    const b = this._getBackupApp();
    const backupMode = (b && typeof b.accessMode === 'function') ? b.accessMode() : 'local';
    const backupOn = this._backupAppOn();
    const cloudWg = this.cloudAppOn && cloudMode === 'wireguard';
    const backupWg = backupOn && backupMode === 'wireguard';
    const forcedBy = (this.bindAddress === '0.0.0.0') ? null
      : (cloudWg && backupWg) ? 'both' : cloudWg ? 'cloud' : backupWg ? 'backup' : null;
    // LAN-only (Phase 3): per-app Local restriction, mode-based, so
    // the server pages can show it. lanOnly says the app's MODE is
    // Local (its requests are LAN-gated at the door — see
    // _localSourceAllowed); listenerLanOnly says the LISTENER as a
    // whole only serves Local apps right now (every ON app is in
    // Local mode and at least one app is on) — that is what the
    // Local tab's bind line reports, since the tab describes the
    // shared listener, not one app. The Cloud mode is normalized
    // (trim + lowercase) here, as the Backup side already does in
    // accessMode(): a hand-edited ' Local ' is still LAN-gated
    // (fail-closed direction). The BIND itself still uses the raw
    // Cloud mode string (Phase 2 report-only item 5, untouched).
    const cloudLocal = cloudMode.trim().toLowerCase() === 'local';
    const backupLocal = backupMode === 'local';
    const anyOn = !!(this.cloudAppOn || backupOn);
    const listenerLanOnly = anyOn && (!this.cloudAppOn || cloudLocal) && (!backupOn || backupLocal);
    return {
      listenAddress: this.bindAddress,
      forcedBy: forcedBy,
      cloudMode: cloudMode,
      backupMode: backupMode,
      cloudOn: !!this.cloudAppOn,
      backupOn: backupOn,
      lanOnly: { cloud: cloudLocal, backup: backupLocal },
      listenerLanOnly: listenerLanOnly,
    };
  }

  // This app's access mode, normalized (trim + lowercase). The
  // Cloud config string is normalized here only — the bind decision
  // still uses the raw string (Phase 2 item 5, untouched).
  _localMode(app) {
    if (app === 'backup') {
      const b = this._getBackupApp();
      return (b && typeof b.accessMode === 'function') ? b.accessMode() : 'local';
    }
    return String((this._serverCfg().accessMode) || 'normal').trim().toLowerCase();
  }

  // LAN-only gate (Phase 3): true when this request may reach the
  // named app. An app NOT in Local mode is unaffected (always
  // true); an app in Local mode admits only LAN clients — refused
  // requests never reach login, auth, DAV or any endpoint, so a
  // non-LAN client cannot even learn whether a user exists. The
  // gate runs AFTER the app's on/off check in _handle, so an off
  // app still answers 503 (not 403) as before.
  // BOTH ends of the socket are checked, because the source alone
  // cannot see which local address the client aimed at: a client
  // on this machine connecting to 127.0.0.2 carries source
  // 127.0.0.1 (the kernel picks the primary loopback address), so
  // a source-only check would still let "login via 127.0.0.2"
  // through. The destination must therefore ALSO be the LAN (or
  // exactly 127.0.0.1): a connection aimed at 127.0.0.2, a public
  // IP, a 100.x address or a tunnel address is refused even when
  // its source looks local. Legitimate flows all aim at a LAN
  // address or 127.0.0.1 (LAN clients, the media proxy upstream,
  // saved localhost records), so none of them trips the
  // destination check.
  _localSourceAllowed(req, app) {
    if (this._localMode(app) !== 'local') return true;
    const sock = req.socket || {};
    return isLanSource(this._clientIP(req)) && isLanSource(sock.localAddress || '');
  }

  // The Cloud app's on/off flag, resynced to reality: false whenever
  // the listener is down. A failed start/restart must not leave the
  // flag true — a stale true poisons _combinedBindAddress (a failed
  // Cloud WireGuard start would keep forcing the tunnel bind for
  // the Backup app). Idempotent: a no-op when the listener is up.
  syncCloudAppFlag() {
    if (this.cloudAppOn && !this.httpsServer) this.cloudAppOn = false;
  }

  _audit(ip, user, action, detail) {
    // Strip newlines: a user name or file name must never be able to
    // forge log lines.
    const safe = (v) => String(v == null ? '' : v).replace(/[\r\n]+/g, ' ');
    this.log('info', `[Cloud] ${safe(user) || '-'} @ ${safe(ip) || '-'}: ${safe(action)}${detail ? ' — ' + safe(detail) : ''}`);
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
      // Cloud users carry NO Backup role and NO per-job restriction
      // any more (Backup Separation, Phase 1): those live on the
      // Backup server's own users now. A pre-existing cloud.json
      // record may still carry stale backupRole / backupJobs
      // fields — they are ignored here, never surfaced, never
      // migrated, and never deleted silently.
      return {
        name: u.name, root: roots[0] || u.root, roots, canWrite: !!u.canWrite,
      };
    });
  }

  addUser(name, password, root, canWrite) {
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
    const rec = { name: clean, passHash: hash, salt, root: normRoot, roots: [normRoot], canWrite: !!canWrite };
    users.push(rec);
    this.onConfigChange();
    return { name: clean, root: normRoot, roots: [normRoot], canWrite: !!canWrite };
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
    const oldRoots = roots.slice();
    const oldCanWrite = !!u.canWrite;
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
    // Backup role / per-job restriction are NOT edited here any
    // more (Backup Separation, Phase 1): they live on the Backup
    // server's own users. An update carrying backupRole or
    // backupJobs is ignored — the fields are never stored on a
    // Cloud user, and a stale field already in cloud.json is left
    // exactly as it is.
    // Sessions are dropped only when a field the login-time
    // snapshot carries changed (name, password, roots, canWrite)
    // — the snapshot must never outlive such an edit.
    const rootsChanged = roots.length !== oldRoots.length || roots.some((r, i) => r !== oldRoots[i]);
    if (renamed || passwordChanged || rootsChanged || u.canWrite !== oldCanWrite) {
      this._revokeSessionsFor(name);
      if (renamed) this._revokeSessionsFor(clean);
    }
    this.onConfigChange();
    return { name: clean, root: roots[0], roots: roots.slice(), canWrite: !!u.canWrite, renamed, passwordChanged };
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
  // _combinedBindAddress() then refuses to start (fail-closed)
  // instead of silently falling back to any default.
  _tunnelAddress() {
    let addr = null;
    try { addr = typeof this.tunnelAddress === 'function' ? this.tunnelAddress() : this.tunnelAddress; } catch (e) { addr = null; }
    addr = String(addr || '').trim().split('/')[0];
    if (net.isIP(addr) === 4) return addr;
    return null;
  }

  // --- lifecycle: one shared listener, two apps ---
  // The listener (port 8443, TLS cert from cloud.json) is SHARED:
  // it routes /api/backup/* to the Backup app and everything else
  // to the Cloud app, and it stays up while EITHER app is on.
  //
  // BIND DECISION (recorded here, 2026-12-03): the listener bind
  // respects the MOST RESTRICTIVE ACTIVE mode of the two apps.
  // WireGuard mode binds the tunnel address ONLY; Normal /
  // Tailscale / Local all bind 0.0.0.0. So: if EITHER active app is
  // in WireGuard mode -> bind the tunnel address (fail closed with
  // no tunnel address, exactly as the Cloud server did alone);
  // otherwise bind 0.0.0.0. An OFF app contributes no mode. The
  // port is always the Cloud port (default 8443); the Backup app
  // has no port of its own.
  //
  // LOCAL IS LAN-ONLY (Phase 3, 2026-12-03 — Mohamed's decision):
  // the 0.0.0.0 bind above does NOT mean a Local app answers the
  // world. A Local app refuses non-LAN clients at its own door
  // (_localSourceAllowed in _handle, per app, per request): only
  // clients on this machine's LAN subnets, AIMED at a LAN address
  // or exactly 127.0.0.1 — plus exactly 127.0.0.1 as the source
  // for in-app flows (media proxy, saved localhost records) — ever
  // reach a Local app's login or endpoints. A Normal / Tailscale /
  // WireGuard app is unaffected by the other app's Local gate.
  //
  //   start()           — the Cloud app turns on (+ listener up /
  //                       rebinds to the combined bind).
  //   stop()            — FULL stop: Cloud off + listener down +
  //                       Cloud sessions cleared. Used by shutdown,
  //                       the WireGuard restart path and the vault
  //                       reset — NOT by the Cloud page's Stop
  //                       button (that is stopCloudApp()).
  //   stopCloudApp()    — the Cloud app turns off; the listener
  //                       stays up while the Backup app is on.
  //   ensureListener()  — start the listener if down, rebind it
  //                       if the combined bind / port / cert
  //                       changed. The Backup start path calls this
  //                       directly (via main) when the Cloud app is
  //                       off, so the Backup app can bring the
  //                       listener up on its own.
  //   restartListener() — stop + start the listener, keeping the
  //                       app flags. The Backup app's sessions
  //                       survive (they live on the BackupServer);
  //                       Cloud sessions are dropped, as they were
  //                       on every Cloud restart before.
  //   stopListenerIfIdle() — stop the listener when neither app
  //                       is on.
  _getBackupApp() {
    const b = this.backupAppOpt;
    if (!b) return null;
    try { return typeof b === 'function' ? b() : b; } catch (e) { return null; }
  }

  _backupAppOn() {
    const b = this._getBackupApp();
    return !!(b && typeof b.isAppOn === 'function' && b.isAppOn());
  }

  // The bind the listener needs right now, from the modes of the
  // apps that are actually on. Throws (before anything is stopped
  // or changed) when a WireGuard-mode app is on with no tunnel
  // address — fail closed, exactly as the Cloud server did alone
  // before the separation.
  _combinedBindAddress() {
    const cloudWg = this.cloudAppOn && String((this._serverCfg().accessMode) || 'normal') === 'wireguard';
    let backupWg = false;
    const b = this._getBackupApp();
    if (b && typeof b.isAppOn === 'function' && b.isAppOn() && typeof b.accessMode === 'function') backupWg = b.accessMode() === 'wireguard';
    if (!cloudWg && !backupWg) return '0.0.0.0';
    const addr = this._tunnelAddress();
    if (!addr) throw new Error('WireGuard mode needs a tunnel address to listen on — set the WireGuard server address first.');
    return addr;
  }

  async ensureListener() {
    // Compute the bind FIRST: in WireGuard mode with no tunnel
    // address this throws before the running listener is touched,
    // so a failed start leaves the working listener up.
    const host = this._combinedBindAddress();
    const scfg = this._serverCfg();
    const port = scfg.port || 8443;
    // In WG mode the listen address IS the tunnel address, so
    // thread it into cert generation from this same strict source:
    // the cert must carry it as an IP SAN (fix #2). Other modes
    // pass null. The fingerprint is captured first: if the cert
    // was regenerated, the running listener (which holds the old
    // cert) must be restarted even when the bind did not change.
    const fpBefore = scfg.cert ? scfg.cert.fingerprint : null;
    const tunnelIp = host !== '0.0.0.0' ? host : null;
    await ensureCert(scfg, tunnelIp);
    const certChanged = (scfg.cert ? scfg.cert.fingerprint : null) !== fpBefore;
    if (this.httpsServer && this.bindAddress === host && this.port === port && !certChanged) return this.status();
    if (this.httpsServer) await this._stopListener();
    this.onConfigChange();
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
        throw new Error('Could not listen on ' + host + ':' + port + ' (' + (e && e.message ? e.message : String(e)) + '). In WireGuard mode the server only listens on the tunnel address — start the WireGuard tunnel first.');
      }
      throw e;
    }
    this.httpsServer = server;
    this.port = port;
    this.bindAddress = host;
    this.log('info', `[Cloud] Server started on ${host}:${port} (fingerprint ${scfg.cert.fingerprint.slice(0, 16)}…)`);
    return this.status();
  }

  async _stopListener() {
    if (!this.httpsServer) return;
    const s = this.httpsServer;
    this.httpsServer = null;
    this.port = 0;
    this.bindAddress = null;
    // close() alone waits for open connections forever; destroy them
    // so a stop never hangs on a client holding a connection open.
    const closed = new Promise((resolve) => s.close(() => resolve()));
    try { s.closeAllConnections(); } catch (e) {}
    await Promise.race([closed, new Promise((resolve) => setTimeout(resolve, 5000))]);
  }

  async stopListenerIfIdle() {
    if (!this.cloudAppOn && !this._backupAppOn()) await this._stopListener();
  }

  async restartListener() {
    // A listener restart keeps the Backup app running: its sessions
    // live on the BackupServer and survive (the Backup app never
    // stopped). Cloud sessions are dropped — the Cloud app restarts
    // with the listener, as it did before the separation.
    if (!this.httpsServer && !this.cloudAppOn) return this.status();
    // Compute the bind BEFORE stopping the listener: a WireGuard
    // start with no tunnel address throws here, while the working
    // listener is still up, instead of after it was torn down.
    // (ensureListener computes it first for the same reason — a
    // restart must not lose a good listener to a bad bind.)
    const wasOn = this.cloudAppOn;
    this._combinedBindAddress();
    if (this.httpsServer) await this._stopListener();
    this.sessions.clear();
    this._davAuthCache.clear();
    this._davLocks.clear();
    try {
      await this.ensureListener();
    } catch (e) {
      // The restart failed and the listener is down: the Cloud app
      // flag must say so — a stale true would keep forcing the
      // WireGuard bind for the Backup app (see syncCloudAppFlag).
      // When the listener is somehow still up, keep the old flag.
      this.cloudAppOn = this.httpsServer ? wasOn : false;
      throw e;
    }
    return this.status();
  }

  async start() {
    // The Cloud app turns on. The listener comes up with it — or
    // rebinds, if the Backup app already had it up on another bind
    // (e.g. the Backup app is on in Local mode and the Cloud app
    // starts in WireGuard mode). A failed start leaves the flag
    // true only when the listener is still up (the app is still
    // serving); when the listener is down the flag is cleared, so
    // a half-started Cloud app never reports itself on while its
    // listener is bound wrong — and a stale true flag never forces
    // a tunnel bind for the Backup app.
    const wasOn = this.cloudAppOn;
    this.cloudAppOn = true;
    try {
      await this.ensureListener();
    } catch (e) {
      // Phase 2 fix: "as it was" is wrong when the listener is
      // DOWN — wasOn is true at launch (the constructor seeds the
      // flag from the saved enabled flag), so a failed auto-start
      // in WireGuard mode with no tunnel address left cloudAppOn
      // true forever, and _combinedBindAddress kept forcing the
      // tunnel bind for the Backup app. When the listener is still
      // up (e.g. serving Backup) keep wasOn; when it is down the
      // app is off, whatever the flag said before.
      this.cloudAppOn = this.httpsServer ? wasOn : false;
      throw e;
    }
    return this.status();
  }

  async stop() {
    // FULL stop: the Cloud app turns off AND the listener goes
    // down, Cloud sessions cleared. Used by shutdown, the
    // WireGuard restart path and the vault reset — callers that
    // want the whole socket down. The Cloud page's Stop button
    // calls stopCloudApp() instead, so the Backup app keeps
    // serving while the Cloud app is off.
    this.cloudAppOn = false;
    await this._stopListener();
    this.sessions.clear();
    this._davAuthCache.clear();
    this._davLocks.clear();
    this.log('info', '[Cloud] Server stopped.');
    return this.status();
  }

  async stopCloudApp() {
    // The Cloud app turns off. Its sessions die with it; the
    // listener stays up while the Backup app is on, so Backup
    // routes keep answering — that is the point of the separation.
    this.cloudAppOn = false;
    this.sessions.clear();
    this._davAuthCache.clear();
    this._davLocks.clear();
    await this.stopListenerIfIdle();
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
    // Backup Separation (Phase 1, 2026-12-03): the Backup app is a
    // separate server with its own users, sessions and audit — but
    // it shares this one HTTPS listener (port 8443, one cert), so
    // its routes are handled FIRST, before the Cloud app's own
    // on/off gate below: the Backup app keeps working while the
    // Cloud app is stopped. When the Backup app is off its routes
    // refuse with 503 (the listener stays up for the Cloud app).
    if (pathname === '/api/backup/login' || pathname === '/api/backup/logout' || pathname.startsWith('/api/backup/')) {
      const b = this._getBackupApp();
      if (!b || typeof b.isAppOn !== 'function' || !b.isAppOn()) { this._sendJson(res, 503, { error: 'Backup server is not running.' }); return; }
      // LAN-only (Phase 3): a Backup app in Local mode refuses
      // non-LAN sources before login or any endpoint (403, never a
      // login success). Checked after the on/off gate, so an off
      // app still answers 503 as before.
      if (!this._localSourceAllowed(req, 'backup')) { this._sendJson(res, 403, { error: 'This server only accepts clients on the same network (Local mode).' }); return; }
      await b.handleBackup(req, res, ip);
      return;
    }

    // The Cloud app is off: its routes refuse (the listener is up
    // because the Backup app is on). Fail-closed AND: both the live
    // switch and the saved flag must say on.
    if (!this.cloudAppOn || !this._serverCfg().enabled) { this._sendJson(res, 503, { error: 'Cloud server is not running.' }); return; }

    // LAN-only (Phase 3): a Cloud app in Local mode refuses
    // non-LAN sources before login, DAV or any endpoint (403).
    // Same placement as the Backup gate: after the on/off gate.
    if (!this._localSourceAllowed(req, 'cloud')) { this._sendJson(res, 403, { error: 'This server only accepts clients on the same network (Local mode).' }); return; }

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
      // The read/write flag rides in the session snapshot, so a
      // change revokes the session with the user edit and the next
      // login picks the new value up. (The Backup role used to ride
      // here too; it moved to the Backup server's own sessions.)
      this.sessions.set(token, { user: user.name, root: roots[0], roots, canWrite: !!user.canWrite, expiresAt: Date.now() + TOKEN_TTL_MS, createdAt: Date.now() });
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
      this._sendJson(res, 200, { name: 'TechVision Cloud', version: 1, user: session.user, root: session.root, roots: session.roots || [session.root], canWrite: session.canWrite, addrs });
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

module.exports = { CloudServer, defaultServerConfig, ensureCert, certSans, certCoversHost, certNeedsRegen, certIsCA, fingerprintOfCertPem, hashPassword, verifyPassword, verifyPasswordDetailed, lanIPs, lanSubnets, isLanSource, detectPublicIP, MAX_UPLOAD_BYTES };
