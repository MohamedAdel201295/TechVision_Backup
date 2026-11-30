'use strict';
/**
 * TechVision Cloud — Map network drive (client side, main process).
 *
 * Windows-only: trusts the picked server's pinned certificate once
 * (Local Machine Trusted Root store — the WebClient service runs as
 * SYSTEM and validates against the machine store, NOT the user
 * store), then maps https://<host>:<port>/dav as a drive letter with
 * `net use` in the app's OWN session (2026-11-28 correction: the
 * mapping belongs to the session the app runs in — a normal-user run
 * maps in the user session, an elevated run maps in the admin
 * session — and is NEVER duplicated into the other session; an
 * elevated mapping is invisible to a normal Explorer, so the panel
 * says which session the drive belongs to).
 *
 * Every function returns { success, ... } / { success: false, error }
 * instead of throwing, and on non-Windows returns a clear error
 * instead of crashing. Passwords are passed as argv elements (never
 * through a shell) and never logged.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFile, spawn } = require('child_process');

function isWindows() {
  return process.platform === 'win32';
}

function winOnlyError() {
  return { success: false, error: 'Mapping a network drive is available on Windows only.' };
}

// Thumbprints of a PEM certificate (hex, lowercase, no separators):
// the machine Root store dump shows both, so checking either is
// enough to know the cert is already trusted.
function thumbprintsOfCertPem(certPem) {
  try {
    const b64 = String(certPem || '').replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
    const der = Buffer.from(b64, 'base64');
    return {
      sha1: crypto.createHash('sha1').update(der).digest('hex'),
      sha256: crypto.createHash('sha256').update(der).digest('hex'),
    };
  } catch (e) {
    return { sha1: '', sha256: '' };
  }
}

function runCmd(exe, args, timeoutMs) {
  return new Promise((resolve) => {
    if (!isWindows()) return resolve({ success: false, error: 'Windows only.' });
    execFile(exe, args, { windowsHide: true, timeout: timeoutMs || 30000, maxBuffer: 16 * 1024 * 1024 }, (err, stdout, stderr) => {
      resolve({
        success: !err,
        code: err ? err.code : 0,
        stdout: String(stdout || ''),
        stderr: String(stderr || ''),
        error: err ? (String(stderr || '').trim() || err.message) : '',
      });
    });
  });
}

/* One UAC prompt, then the command runs elevated and we wait for it
 * (same $p.WaitForExit() pattern as wireguard.js / nat-gateway.js —
 * Start-Process -Wait returns early with -Verb RunAs). The temp
 * launcher is deleted afterwards either way. */
function runElevatedCommand(exe, args) {
  return new Promise((resolve) => {
    if (!isWindows()) return resolve({ success: false, error: 'Windows only.' });
    const q = (s) => "'" + String(s).replace(/'/g, "''") + "'";
    const scriptText = [
      '$ErrorActionPreference = "Stop"',
      'try {',
      '  $p = Start-Process -FilePath ' + q(exe) + ' -ArgumentList ' + args.map(q).join(', ') + ' -Verb RunAs -PassThru',
      '  $p.WaitForExit()',
      '  exit $p.ExitCode',
      '} catch {',
      '  exit 2',
      '}',
    ].join('\r\n');
    const launcherPath = path.join(os.tmpdir(), 'techvision-mapdrive-launcher.ps1');
    try { fs.writeFileSync(launcherPath, scriptText, 'utf8'); } catch (e) { return resolve({ success: false, error: 'Could not write the elevation script.' }); }
    execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', launcherPath], { timeout: 120000, windowsHide: true }, (err) => {
      try { fs.unlinkSync(launcherPath); } catch (e) {}
      if (err) {
        if (err.code === 2) return resolve({ success: false, declined: true, error: 'Administrator permission was not granted.' });
        return resolve({ success: false, error: 'The elevated command failed (code ' + err.code + ').' });
      }
      resolve({ success: true });
    });
  });
}

// Is this exact certificate already in the Local Machine Trusted
// Root store? Checked first so a repeat mapping never asks for UAC
// again. certutil -store Root lists the store; the dump shows both
// the SHA-1 and the SHA-256 hash of every certificate.
async function isCertTrusted(certPem) {
  if (!isWindows()) return { success: false, error: 'Windows only.' };
  const tp = thumbprintsOfCertPem(certPem);
  if (!tp.sha256) return { success: false, error: 'The server certificate could not be read.' };
  const r = await runCmd('certutil.exe', ['-store', 'Root'], 60000);
  if (!r.success) return { success: false, error: 'Could not read the Windows certificate store: ' + (r.error || 'certutil failed.') };
  const flat = r.stdout.toLowerCase().replace(/[^0-9a-f]/g, '');
  return { success: true, trusted: flat.includes(tp.sha256) || flat.includes(tp.sha1) };
}

// Install the server's pinned certificate into the Local Machine
// Trusted Root store (admin once). ONLY the exact cert of the server
// the user picked — the caller matches its fingerprint against the
// saved record first. The temp PEM file is deleted afterwards.
async function installCert(certPem) {
  if (!isWindows()) return winOnlyError();
  const pemPath = path.join(os.tmpdir(), 'techvision-cloud-cert-' + crypto.randomBytes(6).toString('hex') + '.pem');
  try { fs.writeFileSync(pemPath, String(certPem || ''), 'utf8'); } catch (e) {
    return { success: false, error: 'Could not write the certificate file.' };
  }
  const r = await runElevatedCommand('certutil.exe', ['-addstore', 'Root', pemPath]);
  try { fs.unlinkSync(pemPath); } catch (e) {}
  if (!r.success) {
    return { success: false, declined: !!r.declined, error: r.declined ? 'Certificate install was cancelled (administrator permission was not granted).' : 'Could not install the server certificate. Install it manually into the Local Machine Trusted Root store, then try again.' };
  }
  return { success: true };
}

// The WebDAV redirector needs the WebClient service running.
async function ensureWebClient() {
  if (!isWindows()) return winOnlyError();
  const q = await runCmd('sc.exe', ['query', 'WebClient'], 15000);
  if (q.success && /RUNNING/.test(q.stdout)) return { success: true };
  const start = await runElevatedCommand('net.exe', ['start', 'WebClient']);
  if (!start.success) {
    return { success: false, declined: !!start.declined, error: start.declined ? 'The WebClient service could not be started (administrator permission was not granted).' : 'The WebClient service is not running and could not be started. Start it from services.msc, then try again.' };
  }
  return { success: true };
}

function davUrl(host, port) {
  return 'https://' + host + ':' + port + '/dav';
}

// Is the app itself running elevated (as administrator)? `net
// session` succeeds only for an elevated process (error 5
// otherwise). The mapping lives in the session the app runs in —
// normal-user run: user session; elevated run: admin session —
// so the Map panel can say which one this drive belongs to.
async function isElevated() {
  if (!isWindows()) return { success: false, error: 'Windows only.' };
  const r = await runCmd('net.exe', ['session'], 15000);
  return { success: true, elevated: !!r.success };
}

// Windows reports a WebDAV mapping's remote as a UNC path
// (\\host@SSL@port\dav), not the https URL the app mapped —
// comparing the two strings can never match, so the app kept
// saying "Not mapped" about its own mapping and re-ran `net use`
// on every press. Accept every form Windows can report for the
// same DAV root: the UNC form (with or without @SSL@), the URL
// form, and the \DavWWWRoot form the redirector sometimes shows.
// Real Windows reports the remote with TWO segments —
// \\host@SSL@port\DavWWWRoot\dav — and that is the form the
// redirector actually uses on the device (2026-11-28, drive M:);
// a one-segment-only match rejected a drive that was really
// mapped and declared "verification failed".
function normalizeDavRemote(remote) {
  const s = String(remote || '').trim();
  let m = /^\\\\([^@\\]+)(?:@SSL@|@)(\d+)\\(?:DavWWWRoot(?:\\dav)?|dav)\\?$/i.exec(s);
  if (m) return { host: m[1].toLowerCase(), port: parseInt(m[2], 10), ssl: /@SSL@/i.test(s) };
  m = /^(https?):\/\/([^/:]+):(\d+)\/dav\/?$/i.exec(s);
  if (m) return { host: m[2].toLowerCase(), port: parseInt(m[3], 10), ssl: m[1].toLowerCase() === 'https' };
  m = /^\\\\DavWWWRoot\\(?:dav|DavWWWRoot)\\?$/i.exec(s);
  if (m) return { host: null, port: null, ssl: null, davWwwRoot: true };
  return null;
}

function remoteMatchesDav(remote, host, port) {
  const n = normalizeDavRemote(remote);
  if (!n) return false;
  // The host-less \DavWWWRoot form carries no address to compare:
  // it can only be a WebDAV mapping, and this app only ever maps
  // its own DAV root, so it counts as ours.
  if (n.davWwwRoot) return true;
  return n.host === String(host).toLowerCase() && n.port === parseInt(port, 10);
}

// Office documents open straight from a WebDAV URL with the Office
// URI scheme (ms-word:ofe|u|… = open for edit). No download; saves
// go back to the server through WebDAV. Returns null for anything
// that is not an Office document.
const OFFICE_SCHEMES = { doc: 'ms-word', docx: 'ms-word', xls: 'ms-excel', xlsx: 'ms-excel', ppt: 'ms-powerpoint', pptx: 'ms-powerpoint' };
function officeSchemeFor(name) {
  const i = String(name || '').lastIndexOf('.');
  if (i <= 0) return null;
  return OFFICE_SCHEMES[String(name).slice(i + 1).toLowerCase()] || null;
}
function officeUriFor(host, port, rel) {
  const scheme = officeSchemeFor(rel);
  if (!scheme || !host || !port) return null;
  const segs = String(rel || '').split('/').filter((s) => s !== '');
  if (!segs.length) return null;
  return scheme + ':ofe|u|' + davUrl(host, port) + '/' + segs.map((s) => encodeURIComponent(s)).join('/');
}

// Media (video/audio) URL for a file — used only to build the DAV
// address the app itself fetches from. The PLAYER never sees this
// URL any more: it gets a plain local proxy URL instead (see
// cloud-media-proxy.js), because a non-WinINET player cannot answer
// the DAV login and exits with an error. The proxy still streams
// ranges, so a big video starts playing without downloading first.
// Returns null for anything that is not media.
const MEDIA_EXTS = ['mp4', 'mkv', 'avi', 'mov', 'wmv', 'flv', 'webm', 'm4v', '3gp', 'mp3', 'wav', 'flac', 'ogg', 'm4a', 'aac', 'wma'];
function mediaUrlFor(host, port, rel) {
  const i = String(rel || '').lastIndexOf('.');
  if (i <= 0 || MEDIA_EXTS.indexOf(String(rel).slice(i + 1).toLowerCase()) < 0) return null;
  if (!host || !port) return null;
  const segs = String(rel || '').split('/').filter((s) => s !== '');
  if (!segs.length) return null;
  return davUrl(host, port) + '/' + segs.map((s) => encodeURIComponent(s)).join('/');
}

// --- default media player (Part D) ---
// shell.openExternal('https://…') always opens the DEFAULT BROWSER
// for an https URL — that is why videos opened in Chrome instead of
// the media player. A player is found the way Windows finds one:
// the per-extension UserChoice ProgId, then that ProgId's
// shell\open\command. WinINET-based players also consult the
// Credential Manager generic credentials seeded at connect time,
// so the player does not prompt for the Cloud login.
function parseRegValue(output, name) {
  const lines = String(output || '').split(/\r?\n/);
  for (const line of lines) {
    const m = /^\s*(.*?)\s+REG_\w+\s+(.*)$/.exec(line);
    if (!m) continue;
    const n = m[1].trim();
    if (name === '(Default)' ? (n === '(Default)' || n === '') : n === name) return m[2].trim();
  }
  return null;
}

async function regQueryValue(key, valueName) {
  const args = ['query', key];
  if (valueName === '(Default)') args.push('/ve');
  else args.push('/v', valueName);
  const r = await runCmd('reg.exe', args, 15000);
  if (!r.success) return null;
  return parseRegValue(r.stdout, valueName);
}

async function resolvePlayerCommand(ext) {
  const e = String(ext || '').replace(/^\./, '').toLowerCase();
  if (!e) return null;
  const progId = await regQueryValue('HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\.' + e + '\\UserChoice', 'ProgId');
  if (!progId) return null;
  const keys = [
    'HKCU\\Software\\Classes\\' + progId + '\\shell\\open\\command',
    'HKCR\\' + progId + '\\shell\\open\\command',
  ];
  for (const k of keys) {
    const cmd = await regQueryValue(k, '(Default)');
    if (cmd) return { progId, command: cmd };
  }
  return null;
}

// Split a Windows command template ("C:\Program Files\...\player.exe"
// "%1" /play) into tokens the way the shell would: quoted parts stay
// whole, "" inside quotes is a literal quote. No shell is ever run
// on the result — the tokens go straight to spawn() as argv.
function splitCommandLine(s) {
  const out = [];
  let cur = '';
  let inQ = false;
  let has = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === '"') {
      if (inQ && s[i + 1] === '"') { cur += '"'; i++; }
      else inQ = !inQ;
      has = true;
    } else if (!inQ && (ch === ' ' || ch === '\t')) {
      if (has) { out.push(cur); cur = ''; has = false; }
    } else { cur += ch; has = true; }
  }
  if (has) out.push(cur);
  return out;
}

// Build the argv for a registered player open command. The %1 (or
// %L) placeholder is replaced with the media URL as ONE argument —
// never re-parsed, never expanded — so a percent-encoded URL keeps
// its %XX sequences intact (an Arabic filename becomes %D8%B3... and
// must reach the player exactly like that). Only the EXE path gets
// %VAR% expansion (Windows expands those in the template itself); a
// command with no placeholder gets the URL appended. Returns null
// when the template is empty.
function buildPlayerArgv(command, url) {
  const parts = splitCommandLine(String(command || ''));
  if (!parts.length) return null;
  // Windows expands %VAR% case-insensitively; match that so a
  // template using %systemroot% still resolves.
  const envLower = {};
  for (const k of Object.keys(process.env)) envLower[k.toLowerCase()] = process.env[k];
  const exe = parts[0].replace(/%([^%]+)%/g, (m, name) => (envLower[String(name).toLowerCase()] !== undefined ? envLower[String(name).toLowerCase()] : m));
  const args = [];
  let replaced = false;
  for (const p of parts.slice(1)) {
    if (/%1|%L/i.test(p)) { args.push(p.replace(/%1|%L/gi, url)); replaced = true; }
    else args.push(p);
  }
  if (!replaced) args.push(url);
  return { exe, args };
}

// Open a media URL in the registered media player for its
// extension. The URL is normally the local proxy URL minted by
// cloud-media-proxy.js — plain HTTP on 127.0.0.1, no login — so ANY
// player plays it. The player is launched DIRECTLY (spawn exe +
// argv) — never through cmd.exe, which expands %...% as environment
// variables and mangles a percent-encoded URL, so an Arabic filename
// never reached the player intact. Returns { success: false,
// playerFailed: true, error } when there is no association or the
// launch fails — the caller shows the error in the app instead of
// falling back to the browser.
async function openMediaInPlayer(url, ext) {
  if (!isWindows()) return { success: false, playerFailed: true, error: 'Windows only.' };
  const resolved = await resolvePlayerCommand(ext);
  if (!resolved || !resolved.command) return { success: false, playerFailed: true, error: 'No media player is registered for .' + String(ext || '').replace(/^\./, '') + ' files.' };
  const argv = buildPlayerArgv(resolved.command, url);
  if (!argv) return { success: false, playerFailed: true, error: 'The registered media player command could not be read.' };
  return new Promise((resolve) => {
    let done = false;
    const finish = (r) => { if (!done) { done = true; resolve(r); } };
    let child;
    try {
      child = spawn(argv.exe, argv.args, { windowsHide: true, detached: true });
    } catch (e) {
      return finish({ success: false, playerFailed: true, error: 'Could not start the media player: ' + (e && e.message ? e.message : String(e)) });
    }
    child.on('error', (e) => finish({ success: false, playerFailed: true, error: 'Could not start the media player: ' + (e && e.message ? e.message : String(e)) }));
    // A player that exits at once with an error never took the URL;
    // one that stays up (or detaches) has it. 500 ms is enough to tell.
    const timer = setTimeout(() => { try { child.unref(); } catch (e) {} finish({ success: true, player: resolved.progId }); }, 500);
    child.on('exit', (code) => {
      if (code !== 0 && code !== null) { clearTimeout(timer); finish({ success: false, playerFailed: true, error: 'The media player exited with an error (code ' + code + ').' }); }
    });
  });
}

// The Credential Manager targets a Cloud login is seeded under.
// Round 2 #14: the old code only seeded DOMAIN credentials
// (`cmdkey /add:<host>` and `/add:<host:port>`) — those are what
// `net use`/SMB consults. Office opens the file over HTTPS through
// WinINET, which looks up GENERIC credentials keyed by the URL — a
// bare-host domain credential never matches, so Office kept
// prompting (and pre-filled the Windows logon user instead of the
// Cloud user). The documented fix (Office WebDAV + Credential
// Manager) is a generic credential whose address is the site URL, so
// seed both kinds, under every target form WinINET and the WebClient
// redirector may look up: the URL, the DAV root URL, and the bare
// host forms, as generic and as domain credentials.
//
// Six-decisions #1 (per-user WinINET credentials): Credential
// Manager holds ONE credential per target name — a second Cloud user
// connecting to the same server used to overwrite the first user's
// entry under every shared target above, so the first user's saved
// login silently became the second user's. The targets are therefore
// per-(host, username) whenever the user is known: the user is
// embedded in each target name (userinfo position for the URL forms,
// `user@host` for the bare-host / domain forms, `user@host@SSL@port`
// for the UNC form), so each user's entries live under distinct
// target names and no seed ever touches another user's entry. With
// no user (the old 2-argument call) the legacy shared targets are
// returned unchanged, so existing callers and tests that never knew
// a user keep the old shape.
function encodeCredentialUser(user) {
  const u = String(user || '').trim();
  if (!u) return '';
  // Cloud user names are free-form (no charset rule on the server),
  // so percent-encode anything that would blur the boundary between
  // the user part and the host part of a target (`@`, `:`, `/`, `\`,
  // spaces). Plain names pass through untouched: 'mohamed' stays
  // 'mohamed', so the stored targets stay readable in Credential
  // Manager. The `/user:` argument still carries the exact name.
  return encodeURIComponent(u);
}

function credentialTargetsFor(host, port, user) {
  const h = String(host);
  const p = String(port);
  const base = 'https://' + h + ':' + p;
  const eu = encodeCredentialUser(user);
  if (!eu) {
    return [
      { kind: 'generic', name: base },
      { kind: 'generic', name: base + '/dav' },
      // The UNC form the redirector reports (\\host@SSL@port\DavWWWRoot\dav):
      // Office/a redirector re-auth can look the login up under this
      // target instead of the URL one, so seed it too (2026-11-28).
      { kind: 'generic', name: '\\\\' + h + '@SSL@' + p + '\\DavWWWRoot\\dav' },
      { kind: 'generic', name: h },
      { kind: 'generic', name: h + ':' + p },
      { kind: 'add', name: h },
      { kind: 'add', name: h + ':' + p },
    ];
  }
  const userBase = 'https://' + eu + '@' + h + ':' + p;
  return [
    { kind: 'generic', name: userBase },
    { kind: 'generic', name: userBase + '/dav' },
    // Same UNC form, with the user in front of the host so a second
    // user mapping the same server gets a distinct entry.
    { kind: 'generic', name: '\\\\' + eu + '@' + h + '@SSL@' + p + '\\DavWWWRoot\\dav' },
    { kind: 'generic', name: eu + '@' + h },
    { kind: 'generic', name: eu + '@' + h + ':' + p },
    { kind: 'add', name: eu + '@' + h },
    { kind: 'add', name: eu + '@' + h + ':' + p },
  ];
}

// Seed the Cloud credentials into the Windows Credential Manager so
// Word/Excel (and media players) do not prompt for a login when they
// open the WebDAV URL. Best-effort per target (a failure on one must
// not block the rest); the caller logs the summary. Passwords are
// passed as argv elements (never through a shell) and never logged.
// Per-user targets (six-decisions #1): the targets are keyed by
// (host, user), so seeding one user never overwrites another user's
// entry for the same server. This is the ONLY writer of these
// credentials — every seeding path in main.js (connect-time seed,
// Map seed, reconnect seed, Office open, media open, and the
// verify-password seed) funnels through here, so all of them are
// per-user with no further change.
async function seedCredentials(host, port, user, password) {
  if (!isWindows()) return { success: false, error: 'Windows only.' };
  if (!host || !port || !user || !password) return { success: false, error: 'Missing credentials.' };
  const targets = credentialTargetsFor(host, port, user);
  const failed = [];
  let ok = 0;
  for (const t of targets) {
    const flag = t.kind === 'generic' ? '/generic:' : '/add:';
    const r = await runCmd('cmdkey.exe', [flag + t.name, '/user:' + String(user), '/pass:' + String(password)], 15000);
    if (r.success) ok++;
    else failed.push(t.kind + ':' + t.name + ' (' + (r.error || 'cmdkey failed') + ')');
  }
  if (!ok) return { success: false, error: 'Could not store the Cloud credentials in Windows Credential Manager: ' + failed.join('; ') };
  return { success: true, seeded: ok, failed: failed.length ? failed : undefined };
}

// --- Local Intranet zone + WebDAV AuthForwardServerList (2026-11-28) ---
// Why a prompt survives a saved password: Windows only auto-uses a
// stored Credential Manager login for sites in the Local Intranet
// zone (default policy "Automatic logon only in Intranet zone").
// The Cloud server sits on a Tailscale CGNAT address
// (100.109.240.86), not on the user's LAN, so WinINET classifies
// it as an Internet site and Office prompts on every open even
// though the login IS saved (the user name comes pre-filled — the
// credential was found, the zone policy blocks its silent use).
// Office opens its OWN connection to the DAV server, so it hits
// this gate on every file, from the Map and from inside the Cloud
// page alike. Registering the server's addresses in the Intranet
// zone lets WinINET use the already-seeded login silently. The
// redirector itself uses WinHTTP and needs the server in
// AuthForwardServerList (KB 941050) before it forwards a stored
// credential for non-Office files. Zone entries hold no passwords
// — only an address + a zone number — and the server's 401 +
// scrypt + lockout are untouched.
const ZONE_MAP_KEY = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap';
const ZONE_MAP_RANGES_KEY = ZONE_MAP_KEY + '\\Ranges';
const ZONE_MAP_DOMAINS_KEY = ZONE_MAP_KEY + '\\Domains';
const WEBCLIENT_PARAMS_KEY = 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\WebClient\\Parameters';

function isIpAddress(host) {
  const h = String(host || '').trim();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return true; // IPv4
  if (h.indexOf(':') >= 0 && /^[0-9a-fA-F:]+$/.test(h)) return true; // IPv6 literal
  return false;
}

// The addresses to register for a client record: the server address
// itself plus every alternate address learned at connect time (LAN
// addresses + DDNS hostname from /api/info). Deduped,
// case-insensitive — a hostname used as the record host is already
// the first entry, and an alt host equal to it adds nothing.
function zoneHostsFor(rec) {
  const out = [];
  const seen = new Set();
  const add = (h) => {
    const s = String(h || '').trim();
    if (!s) return;
    const k = s.toLowerCase();
    if (seen.has(k)) return;
    seen.add(k);
    out.push(s);
  };
  if (rec) {
    add(rec.host);
    if (Array.isArray(rec.altHosts)) for (const h of rec.altHosts) add(h);
  }
  return out;
}

// Parse `reg query` output (plain, /v, or /s) into sections:
// [{ key, values: { name: { type, data } } }]. A section starts at
// a line naming a registry key; value lines are `name REG_TYPE
// data`. REG_MULTI_SZ values may continue on following indented
// lines (one more string each) — those are folded into the same
// value, separated by '\n'.
function parseRegQueryOutput(output) {
  const sections = [];
  let cur = null;
  const lines = String(output || '').split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.replace(/\s+$/, '');
    if (!line.trim()) continue;
    const keyMatch = /^(HKEY_[A-Z_]+\\.*)$/i.exec(line.trim());
    if (keyMatch) { cur = { key: keyMatch[1], values: {} }; sections.push(cur); continue; }
    if (!cur) continue;
    const vm = /^\s*(.*?)\s+(REG_SZ|REG_DWORD|REG_MULTI_SZ|REG_EXPAND_SZ|REG_BINARY|REG_QWORD)\s+(.*)$/.exec(line);
    if (vm) {
      cur.values[vm[1].trim()] = { type: vm[2], data: vm[3] };
      cur._lastMulti = vm[2] === 'REG_MULTI_SZ' ? vm[1].trim() : null;
      continue;
    }
    // Continuation line of a REG_MULTI_SZ value: one more string.
    if (cur._lastMulti && /^\s+\S/.test(line)) {
      cur.values[cur._lastMulti].data += '\n' + line.trim();
      continue;
    }
    cur._lastMulti = null;
  }
  for (const s of sections) delete s._lastMulti;
  return sections;
}

function regDwordIsOne(data) {
  if (data === null || data === undefined) return false;
  const s = String(data).trim().toLowerCase();
  return s === '0x1' || s === '1';
}

async function regQuerySections(key, recursive) {
  const args = ['query', key];
  if (recursive) args.push('/s');
  const r = await runCmd('reg.exe', args, 15000);
  if (!r.success) return null; // key absent (or unreadable): caller treats as empty
  return parseRegQueryOutput(r.stdout);
}

async function regQueryValueRaw(key, valueName) {
  const args = ['query', key];
  if (valueName === '(Default)') args.push('/ve');
  else args.push('/v', valueName);
  const r = await runCmd('reg.exe', args, 15000);
  if (!r.success) return null;
  const sections = parseRegQueryOutput(r.stdout);
  if (!sections.length) return null;
  const v = sections[0].values[valueName];
  return v ? v.data : null;
}

async function regQueryMultiSz(key, valueName) {
  const raw = await regQueryValueRaw(key, valueName);
  if (raw === null || raw === undefined) return [];
  return String(raw).split(/\\0|\n/).map((s) => s.trim()).filter(Boolean);
}

// Raw `reg query <key> [/v <name>]` result, for failure
// diagnosis: runCmd's { success, stdout, stderr }. The parse
// helpers throw the text away, but the text is the only thing that
// tells a missing key/value apart from an unreadable registry —
// real reg.exe reports a missing key/value as "ERROR: The system
// was unable to find the specified registry key or value.", while
// a denied or failed read says something else (e.g. "ERROR:
// Access is denied."). An exit code alone cannot tell them apart
// (both exit 1), and the fake reg.exe prints the same not-found
// text, so the distinction holds in the harness too.
async function regQueryAttempt(key, valueName) {
  const args = ['query', key];
  if (valueName === '(Default)') args.push('/ve');
  else if (valueName) args.push('/v', valueName);
  return runCmd('reg.exe', args, 15000);
}

function regReadFailedNotFound(attempt) {
  const text = ((attempt.stdout || '') + '\n' + (attempt.stderr || '')).toLowerCase();
  return /unable to find the specified registry/i.test(text);
}

// Checked read of a REG_MULTI_SZ value: null when the current list
// is UNKNOWN — the registry could not be read — [] when it is
// genuinely empty. The two empty cases are the normal first run:
// the KEY is absent (no list was ever written — the seed-creds
// contract: an empty store appends + restarts) or the key exists
// but the VALUE is absent. Both report "unable to find" and count
// as empty. Anything else — denied, reg.exe itself failing — is
// UNKNOWN and must never be treated as empty: the old code read
// through regQueryMultiSz, which returns [] on ANY read failure,
// so a failed read looked like "everything missing" and rewrote
// the list + restarted WebClient on every connect.
async function regQueryMultiSzChecked(key, valueName) {
  const keyAttempt = await regQueryAttempt(key);
  if (!keyAttempt.success) {
    if (regReadFailedNotFound(keyAttempt)) return [];
    return null;
  }
  const valAttempt = await regQueryAttempt(key, valueName);
  if (!valAttempt.success) {
    if (regReadFailedNotFound(valAttempt)) return [];
    return null;
  }
  const sections = parseRegQueryOutput(valAttempt.stdout);
  if (!sections.length) return [];
  const v = sections[0].values[valueName];
  if (!v || v.data === null || v.data === undefined) return [];
  return String(v.data).split(/\\0|\n/).map((s) => s.trim()).filter(Boolean);
}

async function regAddValue(key, valueName, type, data) {
  const r = await runCmd('reg.exe', ['add', key, '/v', valueName, '/t', type, '/d', String(data), '/f'], 15000);
  return { success: !!r.success, error: r.success ? '' : (r.error || 'reg add failed') };
}

// Register ONE address in the Local Intranet zone. IPs go to
// ZoneMap\Ranges\Range<N> (:Range = the IP, https = 1); hostnames go
// to ZoneMap\Domains\<hostname> (https = 1). Idempotent: an address
// already covered is left alone; a Range for the IP with https unset
// is fixed in place instead of duplicating the Range. Best-effort
// per address — a failure is reported, never thrown.
async function ensureIntranetZoneForAddress(addr) {
  if (!isWindows()) return { success: false, address: addr, error: 'Windows only.' };
  const a = String(addr || '').trim();
  if (!a) return { success: false, address: addr, error: 'Empty address.' };
  if (isIpAddress(a)) {
    const sections = (await regQuerySections(ZONE_MAP_RANGES_KEY, true)) || [];
    let maxN = -1;
    let existing = null;
    for (const s of sections) {
      const last = String(s.key || '').split('\\').pop() || '';
      const m = /^Range(\d+)$/i.exec(last);
      if (m) {
        const n = parseInt(m[1], 10);
        if (n > maxN) maxN = n;
        const rangeVal = s.values[':Range'];
        if (rangeVal && String(rangeVal.data || '').trim().toLowerCase() === a.toLowerCase()) {
          existing = { key: s.key, https: s.values['https'] ? s.values['https'].data : null };
        }
      }
    }
    if (existing) {
      if (regDwordIsOne(existing.https)) return { success: true, address: a, alreadyCovered: true };
      const w = await regAddValue(existing.key, 'https', 'REG_DWORD', '1');
      return w.success ? { success: true, address: a, updated: true } : { success: false, address: a, error: w.error };
    }
    const key = ZONE_MAP_RANGES_KEY + '\\Range' + (maxN + 1);
    const w1 = await regAddValue(key, ':Range', 'REG_SZ', a);
    if (!w1.success) return { success: false, address: a, error: w1.error };
    const w2 = await regAddValue(key, 'https', 'REG_DWORD', '1');
    if (!w2.success) return { success: false, address: a, error: w2.error };
    return { success: true, address: a, added: true, range: 'Range' + (maxN + 1) };
  }
  const key = ZONE_MAP_DOMAINS_KEY + '\\' + a;
  const cur = await regQueryValueRaw(key, 'https');
  if (regDwordIsOne(cur)) return { success: true, address: a, alreadyCovered: true };
  const w = await regAddValue(key, 'https', 'REG_DWORD', '1');
  return w.success ? { success: true, address: a, added: true } : { success: false, address: a, error: w.error };
}

async function ensureIntranetZone(hosts) {
  if (!isWindows()) return { success: false, error: 'Windows only.' };
  const list = Array.isArray(hosts) ? hosts : [hosts];
  const results = [];
  for (const h of list) {
    try { results.push(await ensureIntranetZoneForAddress(h)); }
    catch (e) { results.push({ success: false, address: h, error: e && e.message ? e.message : String(e) }); }
  }
  const failed = results.filter((r) => !r.success);
  return { success: failed.length === 0, results, failed: failed.length ? failed : undefined };
}

// Add the server's addresses to the WebDAV redirector's
// AuthForwardServerList (KB 941050): without an entry, WinHTTP
// never forwards a stored credential for that server, so
// non-Office files opened from the mapped drive prompt. Entries
// are `https://<host>` — no port, no share. HKLM, so one UAC
// prompt, and only when an entry is actually missing. Best-effort
// — a failure never blocks the connect; the Intranet-zone fix
// above still covers Office.
//
// The WebClient restart (2026-11-30 fix): restarting the service
// briefly drops live WebDAV connections, so it must never fire
// while a mapping is live. The old code restarted at connect time
// on the claim that "no mapping exists yet" — false on a reconnect
// or a relaunch, where the mapping survives in the logon session
// and the connect runs BEFORE reconnectMapDrives. So the caller
// passes opts.liveMappingExists (true when any of the app's drives
// is currently mapped): the list is still written — the new entry
// takes effect the next time WebClient starts, and the live
// connection keeps working because its host is already listed —
// but the restart is SKIPPED and the result reports
// restartDeferred: true instead of restarted: true. A registry
// read that fails for any reason other than "not found" is
// likewise never treated as "empty": the list is left untouched
// and the result reports readFailed: true, so a denied or failed
// read cannot trigger a rewrite + restart on every connect (a
// missing key/value is the normal first run and counts as empty —
// see regQueryMultiSzChecked).
async function ensureAuthForwardServerList(hosts, opts) {
  if (!isWindows()) return { success: false, error: 'Windows only.' };
  const list = (Array.isArray(hosts) ? hosts : [hosts]).map((h) => String(h || '').trim()).filter(Boolean);
  if (!list.length) return { success: false, error: 'No server address.' };
  const current = await regQueryMultiSzChecked(WEBCLIENT_PARAMS_KEY, 'AuthForwardServerList');
  if (current === null) return { success: false, readFailed: true, error: 'Could not read the current WebDAV server list — leaving it unchanged (no restart).' };
  const lower = new Set(current.map((c) => String(c).trim().toLowerCase()));
  const missing = list.filter((h) => !lower.has(('https://' + h).toLowerCase()));
  if (!missing.length) return { success: true, alreadyPresent: true, entries: current };
  const next = current.concat(missing.map((h) => 'https://' + h));
  const liveMapping = !!(opts && opts.liveMappingExists);
  // One elevation for the whole step: write the list, then restart
  // the WebClient service so it picks the list up — unless a
  // mapping is live, in which case the restart is skipped (see
  // above): the written entry takes effect on the next WebClient
  // start, and nothing live is dropped.
  const dataArg = next.join('\\0');
  const writeCmd = 'reg.exe add "' + WEBCLIENT_PARAMS_KEY + '" /v AuthForwardServerList /t REG_MULTI_SZ /d "' + dataArg + '" /f; if ($LASTEXITCODE -ne 0) { exit 1 }';
  const script = liveMapping
    ? '$ErrorActionPreference = "Stop"; ' + writeCmd
    : '$ErrorActionPreference = "Stop"; ' + writeCmd + '; Restart-Service -Name WebClient -Force';
  const r = await runElevatedCommand('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script]);
  if (!r.success) return { success: false, declined: !!r.declined, error: r.error || 'Could not update the WebDAV server list.' };
  if (liveMapping) return { success: true, added: missing, entries: next, restarted: false, restartDeferred: true };
  return { success: true, added: missing, entries: next, restarted: true };
}

function mapErrorText(r) {
  const text = (r.stdout + ' ' + r.stderr).toLowerCase();
  if (/system error 86/.test(text)) return 'Wrong user name or password for this Cloud server.';
  if (/system error 1219/.test(text)) return 'Windows already has a connection to this server with different credentials (System error 1219) — disconnect the other mapping to this server first, or map the second user under a different address for the same server (its LAN address or hostname).';
  if (/system error 85/.test(text)) return 'That drive letter is already in use — pick a different letter.';
  if (/system error 67/.test(text)) return 'The server could not be reached at that address, or Windows does not trust its certificate yet.';
  if (/system error 53/.test(text)) return 'The network path was not found — check the server address and port.';
  if (/system error 1326/.test(text)) return 'Wrong user name or password for this Cloud server.';
  // 1244 = Windows refused to send the login at all: the TLS
  // handshake failed, so no credentials ever went over the wire.
  // That is a certificate problem (not trusted for this address, or
  // the certificate does not cover this address), not a wrong
  // password — saying so plainly instead of quoting the raw error.
  if (/system error 1244/.test(text)) return 'Windows refused to send your login (System error 1244): it does not trust the server certificate for this address. If the address was added after the server started, restart the Cloud server on the server machine so it issues a new certificate covering it, then connect again and map.';
  const raw = (r.stderr || r.stdout || '').trim().replace(/\s+/g, ' ');
  return raw ? 'Mapping failed: ' + raw.slice(0, 300) : 'Mapping failed (net use error ' + (r.code || '?') + ').';
}

// --- Map attempt trace (2026-11-28 diagnostics round) ---
// A failed Map used to leave NO trace in the app log: `net use`
// exits 0 while the drive never sticks, and the failure path logged
// nothing at all — the Full log ended with old success lines. The
// trace records every step (timings, net use exit code + output,
// verification results) so a failed Map on the device explains
// itself. Passwords never enter the trace: outputs are scrubbed of
// the exact password string before they are recorded.
function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// One line for the trace: single-line, whitespace collapsed, capped
// so a chatty command cannot flood the app log.
function traceText(s, maxLen) {
  return String(s || '').replace(/\s+/g, ' ').trim().slice(0, maxLen || 400);
}

// Map https://host:port/dav as a drive letter, in the app's OWN
// session (2026-11-28 correction: a normal-user run maps in the
// user session, an elevated run maps in the admin session — the
// mapping is NEVER duplicated into the other session). Assumes the
// certificate is already trusted; call isCertTrusted/installCert
// first. Verifies afterwards that the drive really exists in this
// session before reporting success: `net use` exiting 0 used to be
// reported as "Drive mapped" even when the drive never appeared.
// On Windows error 1219 (one credential set per server NAME per
// logon session) retries the same physical server under each
// alternate host in opts.altHosts (e.g. LAN address instead of the
// Tailscale IP), skipping any the certificate does not cover
// (opts.coversHost, may be async; false = skip, true/null = try).
// Returns { success, letter, host } — host is the address the
// mapping actually ended up under (viaAltHost: true when it took
// an alternate), or { success: false, error, code: '1219' }.
async function mapDrive(opts) {
  if (!isWindows()) return winOnlyError();
  const letter = String((opts && opts.letter) || '').toUpperCase();
  const host = String((opts && opts.host) || '').trim();
  const port = parseInt((opts && opts.port) || '', 10);
  const user = String((opts && opts.user) || '').trim();
  const password = String((opts && opts.password) || '');
  if (!/^[A-Z]$/.test(letter)) return { success: false, error: 'Pick a drive letter (A–Z).' };
  if (!host || !port || port < 1 || port > 65535) return { success: false, error: 'Bad server address or port.' };
  if (!user || !password) return { success: false, error: 'password-needed' };
  const altHosts = Array.isArray(opts && opts.altHosts) ? opts.altHosts.map((h) => String(h || '').trim()).filter(Boolean) : [];
  const coversHost = opts && typeof opts.coversHost === 'function' ? opts.coversHost : null;
  // The attempt trace: every step of this mapping, with timings and
  // the raw output of the commands that ran. Returned on every
  // result so the caller can write it to the app log on failure.
  // The password is scrubbed out of any recorded output first.
  const trace = [];
  const scrub = (s) => {
    const t = String(s || '');
    return password ? t.split(password).join('[password]') : t;
  };
  const tWc0 = Date.now();
  const wc = await ensureWebClient();
  trace.push('webclient: ' + (wc.success ? 'running' : 'FAILED — ' + traceText(wc.error || '')) + ' in ' + (Date.now() - tWc0) + 'ms');
  if (!wc.success) return Object.assign({}, wc, { trace });
  // A letter that is already mapped to THIS server is fine — reuse
  // it instead of failing with error 85. The remote is compared
  // with remoteMatchesDav, not string equality: Windows reports the
  // remote as \\host@SSL@port\dav, never as the https URL.
  const tPre0 = Date.now();
  const cur = await getDriveStatus(letter);
  trace.push('precheck ' + letter + ': ' + (cur.success ? (cur.mapped ? 'mapped to "' + traceText(scrub(cur.remote || '')) + '"' : 'not mapped') : 'status error — ' + traceText(cur.error || '')) + ' in ' + (Date.now() - tPre0) + 'ms');
  if (cur.success && cur.mapped && remoteMatchesDav(cur.remote, host, port)) {
    // Stale-credential check (2026-11-28): the letter is already
    // mapped to this server, but the mapping may hold an OLD
    // password (mapped when the password was different) — every
    // player open with the old login counts as a failed login and
    // 3 opens lock the IP for 10 minutes, while the player reports
    // 401/404/429 alike as "file not found". When the caller
    // supplies verifyCredentials, check the CURRENT saved password
    // against the server first: 2xx = the saved login is good and
    // the mapping was made with it — reuse it; 401 = the saved
    // login is wrong, so the mapping is dead weight that only
    // generates lockout fails — drop it and map fresh below (the
    // fresh attempt surfaces the real error); 429 = already locked
    // out — fail plainly without touching the mapping; anything
    // else (unreachable, cert error) = keep the old behaviour and
    // reuse the mapping. No verifier supplied = old behaviour.
    if (typeof opts.verifyCredentials === 'function') {
      let probe;
      try { probe = await opts.verifyCredentials(); } catch (e) { probe = { error: e && e.message ? e.message : String(e) }; }
      const pStatus = probe && probe.status;
      if (pStatus === 401) {
        trace.push('stale-credential check: saved password rejected (401) — dropping the old mapping and mapping fresh');
        const drop = await unmapDrive(letter);
        trace.push('drop stale mapping ' + letter + ': ' + (drop.success ? 'removed' : 'FAILED — ' + traceText(drop.error || '')));
        // Fall through to attempt(host) below — the mapping is gone,
        // so this maps fresh with the current password. Do NOT
        // return alreadyMapped here.
      } else if (pStatus === 429) {
        trace.push('stale-credential check: server locked out (429) — failing without touching the mapping');
        return { success: false, error: 'Too many failed logins — the server locked this address for 10 minutes. Wait, then try again.', trace };
      } else if (pStatus >= 200 && pStatus < 300) {
        trace.push('stale-credential check: saved password accepted (' + pStatus + ') — reusing the existing mapping');
        return { success: true, letter, host, alreadyMapped: true, trace };
      } else {
        trace.push('stale-credential check: inconclusive (' + (probe && probe.error ? traceText(probe.error) : ('status ' + pStatus)) + ') — reusing the existing mapping');
        return { success: true, letter, host, alreadyMapped: true, trace };
      }
    } else {
      return { success: true, letter, host, alreadyMapped: true, trace };
    }
  }

  const attempt = async (h) => {
    const tNet0 = Date.now();
    const r = await runCmd('net.exe', ['use', letter + ':', davUrl(h, port), '/user:' + user, password, '/persistent:no'], 60000);
    trace.push('net use ' + letter + ': ' + davUrl(h, port) + ' /user:' + user + ': exit=' + (r.code === undefined || r.code === null ? '?' : r.code) + ' in ' + (Date.now() - tNet0) + 'ms; stdout: "' + traceText(scrub(r.stdout)) + '"; stderr: "' + traceText(scrub(r.stderr)) + '"');
    if (!r.success) {
      const is1219 = /system error 1219/.test((r.stdout + ' ' + r.stderr).toLowerCase());
      return { success: false, error: mapErrorText(r), code: is1219 ? '1219' : undefined, trace };
    }
    // Post-map verification, in THIS session, before any success is
    // reported: the status must show this server's mapping AND the
    // drive root must open. A `net use` that exits 0 while the
    // drive never sticks is a failure, not a mapped drive. The
    // redirector may need a moment to surface the drive, so
    // re-check a few times with a short delay before giving up.
    let sawStatus = false;
    for (let v = 1; v <= 3; v++) {
      const tV0 = Date.now();
      const st = await getDriveStatus(letter);
      let reachable = false;
      try { reachable = fs.existsSync(letter + ':\\'); } catch (e) {}
      const statusOk = !!(st.success && st.mapped && remoteMatchesDav(st.remote, h, port));
      if (statusOk) sawStatus = true;
      trace.push('verify attempt ' + v + '/3: mapped=' + (st.success && st.mapped ? 'yes' : 'no') + ' remote="' + traceText(scrub(st.remote || '')) + '" exists=' + reachable + ' in ' + (Date.now() - tV0) + 'ms; net use ' + letter + ': output: "' + traceText(scrub(st.raw || '')) + '"');
      if (statusOk && reachable) return { success: true, letter, host: h, trace };
      if (v < 3) await sleep(1000);
    }
    // A failed Map must leave nothing behind: `net use` exited 0
    // above, so this attempt may have created a mapping that never
    // verified — every failed Map on the device left one behind
    // (seven stale mappings to the same server, 2026-11-28).
    // Best-effort unmap of the letter this attempt just created.
    // The precheck already returned early for a letter mapped to
    // this server, and a failed `net use` never reaches here, so
    // this only ever removes what this attempt made. An unmap
    // failure must not change the reported error.
    let cleanup = '';
    try {
      const u = await unmapDrive(letter);
      cleanup = u.success ? 'removed' : 'FAILED — ' + traceText(u.error || '');
    } catch (e) { cleanup = 'FAILED — ' + traceText(e && e.message ? e.message : String(e)); }
    trace.push('cleanup ' + letter + ': ' + cleanup);
    if (!sawStatus) {
      return { success: false, error: 'Mapping reported success, but drive ' + letter + ': did not appear afterwards (verification failed) — the mapping did not stick. Try again, or disconnect any other mapping to this server first.', trace };
    }
    return { success: false, error: 'Mapping reported success, but drive ' + letter + ': cannot be opened afterwards (verification failed) — the mapping did not stick.', trace };
  };

  const first = await attempt(host);
  if (first.success) return first;
  if (first.code !== '1219') return first;
  if (!altHosts.length) {
    // Diagnosability (2026-11-28): a 1219 with no alternate address
    // used to look in the Full log exactly like a 1219 whose retry
    // was tried and failed. Say which one it is — and why there is
    // nothing to try (old server that reports no addresses, or no
    // Tailscale name could be derived on this machine).
    first.trace.push('1219 with no alternate addresses to retry under — the server reported no usable alternate address (an older server version sends none) and no Tailscale MagicDNS name could be derived on this machine. Update the Cloud server on the server machine and restart it, then connect again.');
    return first;
  }
  const skippedUncovered = [];
  for (const alt of altHosts) {
    if (!alt || alt.toLowerCase() === host.toLowerCase()) continue;
    if (coversHost) {
      let ok = null;
      try { ok = await coversHost(alt); } catch (e) { ok = false; }
      if (ok === false) {
        // Same diagnosability: a skipped alternate must be visible
        // in the trace, or the log shows a 1219 that "could not be
        // retried" with no hint that the certificate is the reason
        // (the server cert predates this address — restart the
        // server so it issues one covering it, then Trust & connect
        // again).
        skippedUncovered.push(alt);
        first.trace.push('1219 retry skipped alternate address ' + alt + ' — the server certificate does not cover it');
        continue;
      }
    }
    const r = await attempt(alt);
    if (r.success) { r.viaAltHost = true; return r; }
    if (r.code !== '1219') return r; // a different failure: report it, don't keep guessing
  }
  if (skippedUncovered.length) first.trace.push('1219 retry exhausted: every alternate address was skipped because the server certificate does not cover it (' + skippedUncovered.join(', ') + ') — restart the Cloud server on the server machine so it issues a certificate covering the new address, then connect again (Trust & connect).');
  return { success: false, code: '1219', error: 'Windows already has a connection to this server with different credentials (System error 1219) — the other mapping to ' + host + ' must be disconnected first, or the second user must reach the server under a different address (its LAN address or hostname). The automatic retry under another address could not be used (no alternate address, or the server certificate does not cover it).', trace };
}

async function unmapDrive(letter) {
  if (!isWindows()) return winOnlyError();
  const l = String(letter || '').toUpperCase();
  if (!/^[A-Z]$/.test(l)) return { success: false, error: 'Bad drive letter.' };
  const r = await runCmd('net.exe', ['use', l + ':', '/delete', '/y'], 30000);
  if (!r.success) {
    const text = (r.stdout + ' ' + r.stderr).toLowerCase();
    if (/no entries|not found|there are no/i.test(text)) return { success: true, letter: l, alreadyGone: true };
    return { success: false, error: 'Could not disconnect the drive: ' + ((r.stderr || r.stdout || '').trim().replace(/\s+/g, ' ').slice(0, 200) || ('net use error ' + (r.code || '?'))) };
  }
  return { success: true, letter: l };
}

// `net use X:` — the remote is what Windows reports (usually the
// UNC form \\host@SSL@port\dav). Callers compare it with
// remoteMatchesDav, never with the https URL.
async function getDriveStatus(letter) {
  if (!isWindows()) return { success: false, error: 'Windows only.' };
  const l = String(letter || '').toUpperCase();
  if (!/^[A-Z]$/.test(l)) return { success: false, error: 'Bad drive letter.' };
  const r = await runCmd('net.exe', ['use', l + ':'], 15000);
  const text = r.stdout || '';
  // `raw` is the verbatim `net use X:` output, for the Map trace:
  // on a failed Map it shows exactly what Windows reported.
  if (!r.success || /there are no entries in the list/i.test(text)) return { success: true, mapped: false, letter: l, raw: text };
  const m = /Remote name\s+(\S+)/i.exec(text);
  const remote = m ? m[1].trim() : '';
  let exists = false;
  try { exists = fs.existsSync(l + ':\\'); } catch (e) {}
  return { success: true, mapped: !!remote, letter: l, remote, reachable: exists, raw: text };
}

// Letters Windows already uses (local drives + mapped drives), so
// the picker only offers free ones. Z first — the usual default.
async function listFreeLetters() {
  if (!isWindows()) return { success: false, error: 'Windows only.' };
  const used = new Set();
  for (let c = 65; c <= 90; c++) {
    const l = String.fromCharCode(c);
    try { if (fs.existsSync(l + ':\\')) used.add(l); } catch (e) {}
  }
  const r = await runCmd('net.exe', ['use'], 15000);
  if (r.success) {
    const re = /^([A-Z]):\s+/gm;
    let m;
    while ((m = re.exec(r.stdout || '')) !== null) used.add(m[1]);
  }
  const free = [];
  for (let c = 90; c >= 67; c--) {
    const l = String.fromCharCode(c);
    if (!used.has(l)) free.push(l);
  }
  return { success: true, letters: free };
}

async function openExplorer(letter) {
  if (!isWindows()) return winOnlyError();
  const l = String(letter || '').toUpperCase();
  if (!/^[A-Z]$/.test(l)) return { success: false, error: 'Bad drive letter.' };
  try {
    const { shell } = require('electron');
    const err = await shell.openPath(l + ':\\');
    return err ? { success: false, error: 'Windows could not open the drive: ' + err } : { success: true, letter: l };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
}

// Join a server-relative path (forward slashes, from a listing) onto
// a mapped letter and prove it stays under the letter root. The rel
// comes from the server, so it is validated anyway: no '..' escape.
function mappedPathFor(letter, rel) {
  const l = String(letter || '').toUpperCase();
  if (!/^[A-Z]$/.test(l)) return { success: false, error: 'Bad drive letter.' };
  const root = l + ':\\';
  const parts = String(rel || '').split('/').filter((p) => p && p !== '.');
  if (parts.some((p) => p === '..' || /[<>:"|?*]/.test(p))) return { success: false, error: 'Bad file path.' };
  // Backslash-joined by hand, not path.join: on a Windows machine
  // path.join would do the same, but this module must also stay
  // correct when loaded (not run) on other platforms.
  const joined = root + parts.join('\\');
  if (joined !== root && !joined.startsWith(root)) return { success: false, error: 'Bad file path.' };
  return { success: true, path: joined };
}

// --- state: mapdrive.json in .techvision ---
// { mappings: [{ serverId, letter, host, port, user, reconnect }] }
function loadState(filePath) {
  try {
    if (fs.existsSync(filePath)) {
      const s = JSON.parse(fs.readFileSync(filePath, 'utf-8'));
      if (s && Array.isArray(s.mappings)) return s;
    }
  } catch (e) {}
  return { mappings: [] };
}

function saveState(filePath, state) {
  try {
    const dir = path.dirname(filePath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    const tmp = filePath + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(state, null, 2));
    fs.renameSync(tmp, filePath);
    return { success: true };
  } catch (e) {
    return { success: false, error: e && e.message ? e.message : String(e) };
  }
}

// Alternate addresses for one server, for the Windows error 1219
// retry (see mapDrive below). Pure — no I/O — so the harness can
// test the ordering without a CLI or a server.
//
// Inputs: the address the client connected by (`host`), the
// addresses the server reported in /api/info (`addrs`: LAN IPs +
// DDNS + MagicDNS name on a new server, missing entirely on an old
// one), and the server's Tailscale MagicDNS name as derived locally
// from this machine's own `tailscale status` (`magicDnsName`, null
// when Tailscale is absent or the host is not a Tailscale address).
//
// The ORDER is load-bearing. The MagicDNS name goes FIRST: it
// resolves to the same reachable Tailscale IP the client already
// uses, only under a different Windows server name — so it is the
// one alternate that can actually succeed for a remote client. The
// LAN IPs come after: from another network they are unreachable,
// and mapDrive stops the retry at the first alternate that fails
// with anything other than 1219 (a dead LAN address would end the
// retry before the working name is ever tried, after a long `net
// use` timeout). The connected-by host itself is dropped, and
// duplicates (case-insensitive, trailing dot ignored) are dropped.
//
// Returns { altHosts, derivedMagicDns, serverAddrs, emptyReason }:
// `emptyReason` is null when there is at least one alternate, else
// 'no-addresses' — the caller logs it, because a 1219 with no
// alternate is otherwise indistinguishable in the log from a 1219
// whose retry was tried and failed.
function buildAltHosts(host, addrs, magicDnsName) {
  const norm = (v) => String(v || '').trim().toLowerCase().replace(/\.$/, '');
  const hostNorm = norm(host);
  const out = [];
  const seen = new Set();
  if (hostNorm) seen.add(hostNorm);
  const add = (v) => {
    const s = String(v || '').trim();
    if (!s) return false;
    const k = norm(s);
    if (!k || seen.has(k)) return false;
    seen.add(k);
    out.push(s);
    return true;
  };
  const magic = String(magicDnsName || '').trim();
  const derivedMagicDns = (magic && norm(magic) !== hostNorm) ? magic : null;
  if (derivedMagicDns) add(derivedMagicDns);
  const serverAddrs = [];
  for (const a of Array.isArray(addrs) ? addrs : []) {
    const s = String(a || '').trim();
    if (!s || norm(s) === hostNorm) continue;
    serverAddrs.push(s);
    add(s);
  }
  return {
    altHosts: out,
    derivedMagicDns,
    serverAddrs,
    emptyReason: out.length ? null : 'no-addresses',
  };
}

module.exports = {
  isWindows,
  isElevated,
  thumbprintsOfCertPem,
  isCertTrusted,
  installCert,
  ensureWebClient,
  mapDrive,
  buildAltHosts,
  mapErrorText,
  remoteMatchesDav,
  normalizeDavRemote,
  unmapDrive,
  getDriveStatus,
  listFreeLetters,
  openExplorer,
  mappedPathFor,
  davUrl,
  officeSchemeFor,
  officeUriFor,
  mediaUrlFor,
  openMediaInPlayer,
  buildPlayerArgv,
  splitCommandLine,
  resolvePlayerCommand,
  seedCredentials,
  credentialTargetsFor,
  zoneHostsFor,
  isIpAddress,
  parseRegQueryOutput,
  ensureIntranetZone,
  ensureIntranetZoneForAddress,
  ensureAuthForwardServerList,
  loadState,
  saveState,
};

