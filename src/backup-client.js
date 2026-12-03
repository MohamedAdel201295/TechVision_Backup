/**
 * TechVision Backup - Backup Client transport
 * Talks to a Backup server over pinned TLS — the same first-trust /
 * fingerprint-pinning model as the Cloud client, but against the
 * BACKUP app only: it posts to /api/backup/login, never to the
 * Cloud login, and it never imports or depends on cloud-client.js.
 * The server uses a self-signed certificate, so the client pins it:
 * the first connect (probe) reads the presented certificate and
 * returns its SHA-256 fingerprint + PEM; the user trusts that
 * fingerprint once, and every later call verifies the server
 * against that exact certificate (exact SHA-256 fingerprint
 * pinning — NOT chain verification: rejectUnauthorized:false skips
 * the chain check, which a self-signed leaf can never pass as its
 * own trust anchor under Electron's Node; the peer fingerprint is
 * checked at the TLS handshake, before any request bytes are sent,
 * and again in the response handler. Hostname check skipped —
 * access is by IP). No request carrying a password or token is
 * ever sent before the certificate has been verified by the TLS
 * layer.
 *
 * What lives here: the pinned transport (probe/login/logout) and
 * the backup* API functions (jobs, history, logs, running, drives,
 * explore, notifications, audit, disks, create/edit/delete/run/
 * stop/restore) — moved verbatim from cloud-client.js. What does
 * NOT live here: the Cloud file operations (list/mkdir/remove/
 * rename/copy/download/upload) — the Backup client never transfers
 * files. There is no info() here either: the Backup app has no
 * /api/info; the login answer carries { token, user, backupRole }
 * and login() keeps user + backupRole on the connection.
 */
'use strict';

const crypto = require('crypto');
const https = require('https');


const API_TIMEOUT_MS = 15000;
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
// Nothing sensitive is sent. The path is the Backup login: a GET
// there answers 401 (only POST logs in), but the certificate is
// read from the handshake regardless of the status — the probe
// never needed a 200, only the peer cert.
function probeServer(host, port) {
  return new Promise((resolve, reject) => {
    const req = https.request({
      host, port, path: '/api/backup/login', method: 'GET',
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
  try { await doJson(conn, 'POST', '/api/backup/logout'); } catch (e) { /* the token is dropped locally either way */ }
}

async function login(host, port, certPem, user, password) {
  const conn = { host, port, certPem, token: null };
  const r = await doJson(conn, 'POST', '/api/backup/login', { user, password });
  if (!r || !r.token) throw new Error('Login failed.');
  conn.token = r.token;
  conn.user = r.user || user;
  conn.backupRole = r.backupRole || 'none';
  return conn;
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

module.exports = { probeServer, login, logout, fingerprintOfDer, derToPem, fingerprintOfPem, CERT_MISMATCH_MESSAGE, backupJobs, backupHistory, backupLogs, backupRunning, backupDrives, backupExplore, backupGetJob, backupCreateJob, backupUpdateJob, backupDeleteJob, backupRunJob, backupStopJob, backupRestoreJob, backupAudit, backupDisks, backupDiskOp, backupNotifications };
