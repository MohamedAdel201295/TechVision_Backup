/**
 * TechVision Cloud - Client
 * Talks to a Cloud server over pinned TLS. The server uses a
 * self-signed certificate, so the client pins it: the first connect
 * (probe) reads the presented certificate and returns its SHA-256
 * fingerprint + PEM; the user trusts that fingerprint once, and every
 * later call verifies the server against that exact certificate
 * (exact SHA-256 fingerprint pinning — NOT chain verification:
 * rejectUnauthorized:false skips the chain check, which a
 * self-signed leaf can never pass as its own trust anchor under
 * Electron's Node; the peer fingerprint is checked at the TLS
 * handshake, before any request bytes are sent, and again in the
 * response handler. Hostname check skipped — access is by IP).
 * No request carrying a password or token is ever sent before the
 * certificate has been verified by the TLS layer.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const https = require('https');

const API_TIMEOUT_MS = 15000;
const TRANSFER_STALL_MS = 60000; // no data for this long = give up
const MAX_JSON_RESPONSE_BYTES = 10 * 1024 * 1024;

function fingerprintOfDer(derBuffer) {
  return crypto.createHash('sha256').update(derBuffer).digest('hex');
}

// SHA-256 fingerprint of a PEM certificate (same logic as
// fingerprintOfCertPem in cloud-server.js; kept local — the client
// must not import the server module). Null when unparseable: callers
// fail closed on null, never on a guessed fingerprint.
function fingerprintOfPem(certPem) {
  if (typeof certPem !== 'string') return null;
  const b64 = certPem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  if (!b64) return null;
  try { return crypto.createHash('sha256').update(Buffer.from(b64, 'base64')).digest('hex'); }
  catch (e) { return null; }
}

// The expected fingerprint for a connection, or null when the stored
// PEM is missing/broken. Null means "trust nothing": every check
// below fails closed.
function expectedFingerprint(conn) {
  const fp = fingerprintOfPem(conn && conn.certPem);
  return fp && /^[0-9a-f]{64}$/.test(fp) ? fp : null;
}

const CERT_MISMATCH_MESSAGE = 'The server certificate does not match the trusted one. If the server was reinstalled, remove it and add it again to trust the new certificate.';

// Exact fingerprint check of the peer certificate on a socket:
// SHA-256 hex of cert.raw, full-length equality, no prefix/partial
// match. False on a missing cert, a missing raw, or any mismatch.
function peerFingerprintMatches(sock, expectedFp) {
  if (!expectedFp || typeof expectedFp !== 'string') return false;
  let cert = null;
  try { cert = sock && sock.getPeerCertificate ? sock.getPeerCertificate(true) : null; } catch (e) { return false; }
  if (!cert || !cert.raw) return false;
  let fp;
  try { fp = crypto.createHash('sha256').update(cert.raw).digest('hex'); } catch (e) { return false; }
  return fp === expectedFp;
}

// Handshake-time pin guard: verify the peer fingerprint at
// 'secureConnect', BEFORE Node flushes the buffered request (headers
// + body) — proven under Electron Node v24.22.3: on mismatch the
// server sees zero requests and zero bytes. (checkServerIdentity
// cannot do this job: with rejectUnauthorized:false Node never calls
// it.) A reused keep-alive socket already finished its handshake
// before we saw it, so it is checked immediately instead.
function attachPinGuard(req, expectedFp) {
  const checkSocket = (sock) => {
    if (peerFingerprintMatches(sock, expectedFp)) return;
    try { req.destroy(new Error(CERT_MISMATCH_MESSAGE)); } catch (e) {}
    try { if (sock && sock.destroy) sock.destroy(); } catch (e) {}
  };
  const guard = (sock) => {
    if (!sock) return;
    if (sock.connecting === false) checkSocket(sock);
    else if (typeof sock.once === 'function') sock.once('secureConnect', () => checkSocket(sock));
  };
  try {
    if (req.socket) guard(req.socket);
    else req.on('socket', guard);
  } catch (e) {}
}

function derToPem(derBuffer) {
  const b64 = derBuffer.toString('base64');
  const lines = b64.match(/.{1,64}/g) || [];
  return '-----BEGIN CERTIFICATE-----\n' + lines.join('\n') + '\n-----END CERTIFICATE-----\n';
}

// TLS handshake only: read the certificate the server presents.
// Nothing sensitive is sent.
function probeServer(host, port) {
  return new Promise((resolve, reject) => {
    const req = https.request({
      host, port, path: '/api/info', method: 'GET',
      rejectUnauthorized: false, timeout: API_TIMEOUT_MS,
    }, (res) => {
      const cert = res.socket && res.socket.getPeerCertificate ? res.socket.getPeerCertificate(true) : null;
      res.resume();
      req.destroy();
      if (!cert || !cert.raw) return reject(new Error('Server did not present a certificate.'));
      resolve({ fingerprint: fingerprintOfDer(cert.raw), certPem: derToPem(cert.raw) });
    });
    req.on('timeout', () => { req.destroy(new Error('Server did not answer in time.')); });
    req.on('error', (e) => reject(new Error(e.code === 'ECONNREFUSED' ? 'Cannot reach the server (connection refused). Check the address, port and that the server is running.' : (e.message || String(e)))));
    req.end();
  });
}

function pinnedOptions(conn, method, apiPath, extraHeaders) {
  return {
    host: conn.host, port: conn.port, path: apiPath, method,
    // Fingerprint pinning (2026-12-01): rejectUnauthorized:false
    // skips chain verification entirely — a self-signed leaf can
    // never verify as its own trust anchor under Electron's Node
    // (UNABLE_TO_VERIFY_LEAF_SIGNATURE), while a CA cert could,
    // so chain verification cannot be the check. The peer cert is
    // verified by exact SHA-256 fingerprint instead: attachPinGuard
    // at the handshake (before any request bytes are sent) and
    // again in the response handler. Access is by IP, so the
    // hostname check stays off. Works for leaf and CA certs alike:
    // the check is cert-agnostic, only the fingerprint matters.
    rejectUnauthorized: false,
    checkServerIdentity: () => undefined,
    headers: Object.assign({}, extraHeaders || {}),
  };
}

function doJson(conn, method, apiPath, body) {
  return new Promise((resolve, reject) => {
    const data = body ? JSON.stringify(body) : null;
    const headers = { 'Content-Type': 'application/json' };
    if (conn.token) headers.Authorization = 'Bearer ' + conn.token;
    if (data) headers['Content-Length'] = Buffer.byteLength(data);
    const expectedFp = expectedFingerprint(conn);
    const req = https.request(pinnedOptions(conn, method, apiPath, headers), (res) => {
      // Second pin layer (the first is attachPinGuard at the
      // handshake): never process a response from an untrusted cert.
      if (!peerFingerprintMatches(res.socket, expectedFp)) {
        try { req.destroy(new Error(CERT_MISMATCH_MESSAGE)); } catch (e) {}
        return reject(new Error(CERT_MISMATCH_MESSAGE));
      }
      const chunks = [];
      let size = 0;
      let tooBig = false;
      res.on('data', (c) => {
        size += c.length;
        if (size > MAX_JSON_RESPONSE_BYTES) { tooBig = true; req.destroy(new Error('Server response is too large.')); return; }
        chunks.push(c);
      });
      res.on('end', () => {
        if (tooBig) return reject(new Error('Server response is too large.'));
        let obj = {};
        try { obj = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); } catch (e) { /* keep {} */ }
        // Phase 2: the caller may need the status and the body, not
        // just the message — a 409 edit conflict carries the current
        // job, a 501 disk op carries "unsupported". Attach them to
        // the error (additive: existing callers only read .message).
        if (res.statusCode >= 400) {
          const err = new Error((obj && obj.error) || ('Server error ' + res.statusCode));
          err.status = res.statusCode;
          err.data = obj;
          if (obj && obj.message) err.serverMessage = obj.message;
          return reject(err);
        }
        resolve(obj);
      });
    });
    attachPinGuard(req, expectedFp);
    req.setTimeout(API_TIMEOUT_MS, () => req.destroy(new Error('Server did not answer in time.')));
    req.on('error', (e) => reject(new Error(mapTlsError(e))));
    if (data) req.write(data);
    req.end();
  });
}

function mapTlsError(e) {
  if (!e) return 'Connection failed.';
  if (e.code === 'ECONNREFUSED') return 'Cannot reach the server (connection refused).';
  if (e.code === 'CERT_HAS_EXPIRED') return 'The server certificate has expired.';
  if (e.code === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' || e.code === 'DEPTH_ZERO_SELF_SIGNED_CERT' || e.code === 'SELF_SIGNED_CERT_IN_CHAIN') {
    return 'The server certificate does not match the trusted one. If the server was reinstalled, remove it and add it again to trust the new certificate.';
  }
  return e.message || String(e);
}

async function logout(conn) {
  try { await doJson(conn, 'POST', '/api/logout'); } catch (e) { /* the token is dropped locally either way */ }
}

async function login(host, port, certPem, user, password) {
  const conn = { host, port, certPem, token: null };
  const r = await doJson(conn, 'POST', '/api/login', { user, password });
  if (!r || !r.token) throw new Error('Login failed.');
  conn.token = r.token;
  return conn;
}

async function info(conn) {
  return doJson(conn, 'GET', '/api/info');
}

// --- Backup Client (Phase 1): read-only server data ---
// All five calls ride the same pinned agent, session token and
// 15s timeout as the file calls above — no new TLS code, no new
// trust logic. The server refuses them (403) for users without a
// Backup role, and there are no write calls in Phase 1.
async function backupJobs(conn) {
  return doJson(conn, 'GET', '/api/backup/jobs');
}

async function backupHistory(conn, limit) {
  // Phase 3: the server caps history at 200 by default (the client
  // only shows 200); `limit` asks for more/fewer, 'all' for all.
  const q = (limit === undefined || limit === null) ? '' : '?limit=' + encodeURIComponent(String(limit));
  return doJson(conn, 'GET', '/api/backup/history' + q);
}

// --- Backup Client (Phase 3): notifications ---
// GET /api/backup/notifications?since=<last event id>. No since
// (or a stale one) seeds: the server answers with the recent
// events + seed:true. With a current since it answers with only
// the newer events + seed:false. Same pinned channel, same token,
// no new port or protocol.
async function backupNotifications(conn, since) {
  const q = since ? '?since=' + encodeURIComponent(String(since)) : '';
  return doJson(conn, 'GET', '/api/backup/notifications' + q);
}

async function backupLogs(conn) {
  return doJson(conn, 'GET', '/api/backup/logs');
}

async function backupRunning(conn) {
  return doJson(conn, 'GET', '/api/backup/running');
}

async function backupDrives(conn) {
  return doJson(conn, 'GET', '/api/backup/drives');
}

// --- Backup Client (Phase 2): writes + explore + audit + disks ---
// Same pinned agent / session / timeout as the reads above. The
// server refuses forbidden commands with 403 and stale edits with
// 409 (the current job rides on the error as err.data.job —
// backupUpdateJob surfaces it instead of throwing, so the UI can
// show "changed by someone else, review before saving").
async function backupExplore(conn, relPath) {
  return doJson(conn, 'GET', '/api/backup/explore?path=' + encodeURIComponent(relPath || ''));
}

async function backupGetJob(conn, jobId) {
  return doJson(conn, 'GET', '/api/backup/jobs/' + encodeURIComponent(jobId));
}

async function backupCreateJob(conn, job) {
  return doJson(conn, 'POST', '/api/backup/jobs', job);
}

async function backupUpdateJob(conn, jobId, job) {
  try {
    return await doJson(conn, 'PUT', '/api/backup/jobs/' + encodeURIComponent(jobId), job);
  } catch (e) {
    if (e && e.status === 409) return { conflict: true, error: e.message, job: (e.data && e.data.job) || null };
    throw e;
  }
}

async function backupDeleteJob(conn, jobId) {
  return doJson(conn, 'DELETE', '/api/backup/jobs/' + encodeURIComponent(jobId));
}

async function backupRunJob(conn, jobId) {
  return doJson(conn, 'POST', '/api/backup/jobs/' + encodeURIComponent(jobId) + '/run');
}

async function backupStopJob(conn, jobId) {
  return doJson(conn, 'POST', '/api/backup/jobs/' + encodeURIComponent(jobId) + '/stop');
}

async function backupRestoreJob(conn, jobId, destination) {
  return doJson(conn, 'POST', '/api/backup/jobs/' + encodeURIComponent(jobId) + '/restore', { destination });
}

async function backupAudit(conn) {
  return doJson(conn, 'GET', '/api/backup/audit');
}

async function backupDisks(conn) {
  return doJson(conn, 'GET', '/api/backup/disks');
}

async function backupDiskOp(conn, op, body) {
  return doJson(conn, 'POST', '/api/backup/disks/' + encodeURIComponent(op), body || {});
}

async function list(conn, relPath) {
  return doJson(conn, 'GET', '/api/list?path=' + encodeURIComponent(relPath || ''));
}

async function mkdir(conn, relPath) {
  return doJson(conn, 'POST', '/api/mkdir', { path: relPath });
}

async function remove(conn, relPath) {
  return doJson(conn, 'POST', '/api/delete', { path: relPath });
}

async function rename(conn, from, to) {
  return doJson(conn, 'POST', '/api/rename', { from, to });
}

async function copy(conn, from, to) {
  return doJson(conn, 'POST', '/api/copy', { from, to });
}

function download(conn, relPath, destPath, onProgress) {
  return new Promise((resolve, reject) => {
    let done = false;
    const fail = (e) => {
      if (done) return;
      done = true;
      try { req.destroy(); } catch (_) {}
      try { if (ws) ws.destroy(); } catch (_) {}
      // Never leave a truncated file that looks like a good download.
      try { fs.unlinkSync(destPath); } catch (_) {}
      reject(e);
    };
    let ws = null;
    let stallTimer = null;
    const armStall = () => {
      if (stallTimer) clearTimeout(stallTimer);
      stallTimer = setTimeout(() => fail(new Error('Download stalled — no data for a minute.')), TRANSFER_STALL_MS);
      if (stallTimer.unref) stallTimer.unref();
    };
    const headers = {};
    if (conn.token) headers.Authorization = 'Bearer ' + conn.token;
    const expectedFp = expectedFingerprint(conn);
    const req = https.request(pinnedOptions(conn, 'GET', '/api/download?path=' + encodeURIComponent(relPath), headers), (res) => {
      // Pin layer two (layer one is attachPinGuard at the handshake):
      // never write a file from an untrusted cert. fail() destroys
      // the request/stream and unlinks the partial file.
      if (!peerFingerprintMatches(res.socket, expectedFp)) return fail(new Error(CERT_MISMATCH_MESSAGE));
      if (res.statusCode >= 400) {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          let msg = 'Download failed.';
          try { msg = JSON.parse(Buffer.concat(chunks).toString('utf8')).error || msg; } catch (e) {}
          fail(new Error(msg));
        });
        return;
      }
      const total = parseInt(res.headers['content-length'] || '0', 10) || 0;
      let received = 0;
      ws = fs.createWriteStream(destPath);
      armStall();
      res.on('data', (c) => {
        received += c.length;
        armStall();
        if (typeof onProgress === 'function') { try { onProgress(received, total); } catch (e) {} }
      });
      res.pipe(ws);
      ws.on('finish', () => {
        if (stallTimer) clearTimeout(stallTimer);
        if (done) return;
        // The server promised `total` bytes: a short file is a failed
        // download, not a successful one.
        if (total > 0 && received !== total) return fail(new Error('Download was cut short (' + received + ' of ' + total + ' bytes). Try again.'));
        done = true;
        resolve({ size: received });
      });
      ws.on('error', (e) => fail(e));
      res.on('error', (e) => fail(e));
    });
    attachPinGuard(req, expectedFp);
    req.on('error', (e) => fail(new Error(mapTlsError(e))));
    req.end();
  });
}

function upload(conn, localPath, remoteDir, onProgress, asName) {
  return new Promise((resolve, reject) => {
    let total = 0;
    try { total = fs.statSync(localPath).size; } catch (e) { return reject(e); }
    let done = false;
    const fail = (e) => {
      if (done) return;
      done = true;
      try { rs.destroy(); } catch (_) {}
      try { req.destroy(); } catch (_) {}
      reject(e);
    };
    // The name the server saves the file under. By default the local
    // file's name; save-back passes the original server name, because
    // a temp copy is named "<tag>-<name>" and must not land on the
    // server under the tagged name.
    const fileName = String(asName || '').split(/[\\/]/).pop() || path.basename(localPath);
    const headers = { 'X-Filename': fileName };
    if (conn.token) headers.Authorization = 'Bearer ' + conn.token;
    const expectedFp = expectedFingerprint(conn);
    let stallTimer = null;
    const armStall = () => {
      if (stallTimer) clearTimeout(stallTimer);
      stallTimer = setTimeout(() => fail(new Error('Upload stalled — no data sent for a minute.')), TRANSFER_STALL_MS);
      if (stallTimer.unref) stallTimer.unref();
    };
    const req = https.request(pinnedOptions(conn, 'POST', '/api/upload?path=' + encodeURIComponent(remoteDir || ''), headers), (res) => {
      // Pin layer two (layer one is attachPinGuard at the handshake):
      // never accept an upload answer from an untrusted cert.
      if (!peerFingerprintMatches(res.socket, expectedFp)) return fail(new Error(CERT_MISMATCH_MESSAGE));
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        if (stallTimer) clearTimeout(stallTimer);
        // The server answered early (e.g. read-only or too large):
        // stop sending the rest of the file.
        try { rs.destroy(); } catch (_) {}
        let obj = {};
        try { obj = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); } catch (e) {}
        if (done) return;
        if (res.statusCode >= 400) return fail(new Error((obj && obj.error) || ('Upload failed (' + res.statusCode + ')')));
        done = true;
        resolve(obj);
      });
    });
    req.on('error', (e) => fail(new Error(mapTlsError(e))));
    attachPinGuard(req, expectedFp);
    let sent = 0;
    const rs = fs.createReadStream(localPath);
    armStall();
    rs.on('data', (c) => {
      sent += c.length;
      armStall();
      if (typeof onProgress === 'function') { try { onProgress(sent, total); } catch (e) {} }
    });
    rs.on('error', (e) => fail(e));
    rs.pipe(req);
  });
}

function joinRemote(a, b) {
  if (!a) return b;
  if (!b) return a;
  return a.replace(/\/+$/, '') + '/' + b;
}

/* Upload a list of local paths (files and folders, e.g. copied in
   Windows Explorer) into a remote folder. Folders are walked
   recursively; each file keeps its relative path under the folder.
   Returns { uploaded, failed: [{ path, error }] } — one bad file never
   stops the rest. */
async function uploadPaths(conn, localPaths, remoteDir, onProgress) {
  const out = { uploaded: 0, failed: [] };
  // One listing per destination folder, so a file that already exists
  // on the server is skipped (never silently overwritten) instead of
  // replacing it.
  const dirListings = new Map();
  async function existingNames(destDir) {
    if (dirListings.has(destDir)) return dirListings.get(destDir);
    let names = new Set();
    try { const r = await list(conn, destDir); names = new Set((r.entries || []).map((e) => e.name)); }
    catch (e) { /* an unreadable folder is treated as empty */ }
    dirListings.set(destDir, names);
    return names;
  }
  const walk = async (localPath, destDir) => {
    let st;
    try { st = fs.statSync(localPath); } catch (e) { out.failed.push({ path: localPath, error: e.message }); return; }
    if (st.isFile()) {
      const names = await existingNames(destDir);
      const base = path.basename(localPath);
      if (names.has(base)) { out.failed.push({ path: localPath, error: 'already exists on the server — skipped' }); return; }
      try {
        await upload(conn, localPath, destDir, (sent, total) => { if (typeof onProgress === 'function') { try { onProgress(base, sent, total); } catch (e) {} } });
        out.uploaded++;
        names.add(base);
      } catch (e) { out.failed.push({ path: localPath, error: e.message }); }
      return;
    }
    if (st.isDirectory()) {
      // The upload endpoint refuses a destination folder that does not
      // exist yet, so create the remote folder first.
      const here = joinRemote(destDir, path.basename(localPath));
      try { await mkdir(conn, here); } catch (e) { out.failed.push({ path: localPath, error: e.message }); return; }
      let kids;
      try { kids = fs.readdirSync(localPath); } catch (e) { out.failed.push({ path: localPath, error: e.message }); return; }
      if (!kids.length) { out.uploaded++; return; } // an empty folder still counts as copied
      for (const kid of kids) await walk(path.join(localPath, kid), here);
      return;
    }
    out.failed.push({ path: localPath, error: 'Not a file or folder.' });
  };
  for (const p of localPaths || []) await walk(p, remoteDir || '');
  return out;
}

/* Parse the Windows clipboard file list ("FileNameW"): a sequence of
   UTF-16LE null-terminated paths, terminated by an extra null. Returns
   the local paths (drive-letter or UNC) the user copied in Explorer. */
function parseClipboardFiles(buf) {
  if (!buf || !buf.length) return [];
  const text = buf.toString('utf16le');
  return text.split('\0').map((s) => s.trim()).filter((s) => s && (/^[A-Za-z]:[\\/]/.test(s) || s.startsWith('\\\\')));
}

module.exports = { probeServer, login, logout, info, list, mkdir, remove, rename, copy, download, upload, uploadPaths, parseClipboardFiles, fingerprintOfDer, derToPem, fingerprintOfPem, CERT_MISMATCH_MESSAGE, backupJobs, backupHistory, backupLogs, backupRunning, backupDrives, backupExplore, backupGetJob, backupCreateJob, backupUpdateJob, backupDeleteJob, backupRunJob, backupStopJob, backupRestoreJob, backupAudit, backupDisks, backupDiskOp, backupNotifications };
