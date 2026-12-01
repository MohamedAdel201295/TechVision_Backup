'use strict';
// Local loopback media proxy (2026-11-28).
//
// Why: a non-WinINET player (PotPlayer, VLC, ...) cannot use the
// Credential Manager login the app seeds, so the DAV server answers
// 401 and the player exits with an error (code 1) — nothing plays.
// Chrome used to hide that by prompting / using cached credentials;
// the Chrome fallback is gone by Mohamed's decision, so the failure
// became visible instead.
//
// How: the app serves the file to the player itself over plain HTTP
// on 127.0.0.1 with a one-time token URL — no auth, no credentials —
// and fetches upstream from DAV with the app's own credentials (HTTP
// Basic over pinned TLS, the same path the credential-verify probe
// uses). Range requests are forwarded so seeking/scrubbing works.
// The URL carries the token + the real (percent-encoded) filename,
// so the player shows the real title instead of a random token; a
// Content-Disposition header names it too (Arabic names via RFC 5987).
// The URL works for ANY registered player, because from the player's
// side it is a plain local HTTP stream with no login.
//
// Security:
// - Binds 127.0.0.1 ONLY (never 0.0.0.0); ephemeral port.
// - Tokens are random 192-bit base64url, bound to one server record
//   + one file; the file identity lives server-side in the token
//   record — the filename suffix in the URL is display-only and is
//   NEVER used for lookup (a forged suffix still serves the token's
//   own file, or 404s with a forged token). The extension in the
//   suffix still lets players that sniff it pick the right demuxer.
// - Tokens slide-expire 15 minutes after the last fetch (absolute
//   cap 4 hours) and are revoked on disconnect / Forget / record
//   remove / vault lock / vault reset. Wrong or expired token -> 404.
// - Upstream 401/429 never reaches the player (mapped to 502), so
//   no player can pop a login dialog for the Cloud server.
// - Nothing sensitive is ever logged: no token, no password, no DAV
//   URL, no filename — the module logs nothing at all.
//
// Warm-up (slowness fix, 2026-11-28): at mint time the proxy
// fetches the ranges a player always asks for first — the first
// chunk and the tail — in the background, while the player is
// still launching. The player's HEAD probe + first GETs are then
// answered from this in-memory cache with zero upstream round
// trips: an open drops from 4 serialized round trips to ~1 (the
// tail when the prefetch has not finished yet, 0 when it has).
// Anything the cache cannot answer falls through to the normal
// upstream fetch, so a failed or unfinished prefetch changes
// nothing. The cache is bounded (see MAX_CACHE_BYTES): at most
// one head + one tail per token, dropped on token expiry /
// revocation, so a prefetched file that is never played leaks
// nothing.
const http = require('http');
const https = require('https');
const crypto = require('crypto');

const DEFAULT_TOKEN_TTL_MS = 15 * 60 * 1000;
const TOKEN_MAX_AGE_MS = 4 * 60 * 60 * 1000;
// Token table bound. A playlist is one generation ("batch") of at
// most PLAYLIST_MAX_ENTRIES (200) tokens, so 256 leaves headroom for
// the single-URL fallback tokens of direct-mode opens. Each record
// is ~200 bytes, so the whole table is ~50 KB at most.
const MAX_TOKENS = 256;
const UPSTREAM_TIMEOUT_MS = 30000;
const SWEEP_MS = 60 * 1000;
// Warm-up sizes: the first chunk a player reads (header + first
// audio frames) and the tail it sniffs (tags / index). 64KB each
// covers every first probe the players issue (1KB header sniffs,
// 64KB first chunks, suffix tails) while bounding the cache to
// at most MAX_CACHE_BYTES (16MB): 256 tokens x 128KB would be
// 32MB unguarded, so evictCacheForSpace drops the oldest tokens'
// prefetched bytes first to stay under the cap.
const DEFAULT_WARMUP_HEAD_BYTES = 64 * 1024;
const DEFAULT_WARMUP_TAIL_BYTES = 64 * 1024;
const DEFAULT_MAX_CACHE_BYTES = 16 * 1024 * 1024;

// Headers a player needs, copied from the upstream DAV response.
// Anything else (notably WWW-Authenticate / Set-Cookie / Server)
// is never forwarded.
const FORWARDED_HEADERS = ['content-type', 'content-length', 'content-range', 'accept-ranges', 'last-modified', 'etag'];

function davPathFor(relPath) {
  const segs = String(relPath || '').split('/').filter((s) => s !== '');
  return '/dav/' + segs.map((s) => encodeURIComponent(s)).join('/');
}

function extOf(relPath) {
  const base = String(relPath || '').split('/').pop() || '';
  const i = base.lastIndexOf('.');
  if (i <= 0) return '';
  return base.slice(i + 1).toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 8);
}

// Content-Disposition naming the real file: players use the URL's
// last segment or this header as the title. Arabic names go in the
// RFC 5987 filename* (UTF-8, percent-encoded); filename= carries an
// ASCII-only fallback — a pure-Arabic name collapses to just its
// extension there, so it falls back to "file" + ext instead.
function contentDispositionFor(relPath) {
  const base = String(relPath || '').split('/').pop() || 'file';
  let ascii = base.replace(/[^\x20-\x7E]/g, '').replace(/["\\]/g, '').trim();
  // If the name's stem has no ASCII letters/digits left (a pure
  // Arabic name collapses to just ".mp3"), fall back to "file" + ext.
  const dot = ascii.lastIndexOf('.');
  const stem = dot >= 0 ? ascii.slice(0, dot) : ascii;
  if (!/[A-Za-z0-9]/.test(stem)) {
    const ext = extOf(relPath);
    ascii = 'file' + (ext ? '.' + ext : '');
  }
  const encoded = encodeURIComponent(base).replace(/['()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
  return 'inline; filename="' + ascii + '"; filename*=UTF-8\'\'' + encoded;
}

// Exact SHA-256 fingerprint pinning for upstream DAV fetches
// (2026-12-01) — same design as cloud-client.js. rejectUnauthorized:
// false skips chain verification entirely (a self-signed leaf can
// never verify as its own trust anchor under Electron's Node); the
// peer cert is verified by exact fingerprint at the TLS handshake
// (attachPinGuard, before any request bytes are sent) and again in
// the response handler. checkServerIdentity stays on the shared
// upstream agent — NOT per-request (a fresh function per request
// breaks agent pooling) — and only skips the hostname check; it does
// not verify the fingerprint. Cert-agnostic: leaf and CA certs both
// pass when the fingerprint matches.
function fingerprintOfPem(certPem) {
  if (typeof certPem !== 'string') return null;
  const b64 = certPem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  if (!b64) return null;
  try { return crypto.createHash('sha256').update(Buffer.from(b64, 'base64')).digest('hex'); }
  catch (e) { return null; }
}

function expectedFingerprint(creds) {
  const fp = fingerprintOfPem(creds && creds.certPem);
  return fp && /^[0-9a-f]{64}$/.test(fp) ? fp : null;
}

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
// 'secureConnect', BEFORE Node flushes the buffered request.
// (checkServerIdentity cannot do this job: with
// rejectUnauthorized:false Node never calls it.) A reused keep-alive
// socket already finished its handshake before we saw it, so it is
// checked immediately instead.
function attachPinGuard(req, expectedFp) {
  const checkSocket = (sock) => {
    if (peerFingerprintMatches(sock, expectedFp)) return;
    try { req.destroy(new Error('Server certificate does not match the trusted one.')); } catch (e) {}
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

function createMediaProxy(resolveCredentials, opts) {
  opts = opts || {};
  const tokenTtlMs = opts.tokenTtlMs || DEFAULT_TOKEN_TTL_MS;
  // token -> { serverId, relPath, ext, createdAt, expiresAt, lastFetchAt, batch }
  // `batch` is the playlist generation the token was minted in, or
  // null for a single-URL mint. `currentBatch` is the generation of
  // the most recently built playlist — the one the player has loaded.
  // Eviction NEVER takes a current-batch token while any other token
  // exists: that was the 2026-11-28 "file not found" bug — with a
  // 64-slot table, every Cloud open after the first evicted the
  // oldest token, which was a live entry of the still-loaded
  // playlist (002.mp3 404d after two further opens), and the player
  // reported "file not found" while the Map path kept working.
  const tokens = new Map();
  let currentBatch = 0;
  // One shared upstream agent: without it, every proxied player
  // request opens a fresh TLS connection to the DAV server (the
  // default https.request has keep-alive off) — a handshake per
  // chunk on top of the per-request scrypt the DAV cache now skips.
  // NOTE: checkServerIdentity MUST live on the agent, not on each
  // request — a fresh arrow function per request makes the agent
  // treat every request as a different pool (measured: 48 TLS
  // connections for 48 chunks) and reuse never happens. The check
  // itself is unchanged (hostname verification off; the peer cert is
  // verified by exact SHA-256 fingerprint instead — attachPinGuard
  // at the handshake plus the response handler — exactly as in
  // cloud-client.js) — only where the option sits moved.
  // `rejectUnauthorized: false` stays per-request because the pin is
  // per server record, and that does not break reuse.
  const upstreamAgent = new https.Agent({ keepAlive: true, maxSockets: 8, checkServerIdentity: () => undefined });
  const warmupHeadBytes = opts.warmupHeadBytes || DEFAULT_WARMUP_HEAD_BYTES;
  const warmupTailBytes = opts.warmupTailBytes || DEFAULT_WARMUP_TAIL_BYTES;
  const maxCacheBytes = opts.maxCacheBytes || DEFAULT_MAX_CACHE_BYTES;
  let cacheBytes = 0; // bytes held by all per-token warm-up caches
  let server = null;
  let address = null;
  let sweepTimer = null;

  // --- warm-up cache bookkeeping (bounded: see MAX_CACHE_BYTES) ---
  function dropCache(rec) {
    if (!rec || !rec.cache) return;
    cacheBytes -= rec.cache.bytes || 0;
    if (cacheBytes < 0) cacheBytes = 0;
    rec.cache = null;
  }

  // Make room for `needed` more cached bytes by dropping the
  // warm-up cache of the oldest tokens first. Their tokens stay —
  // only the prefetched bytes go; playback falls back upstream.
  function evictCacheForSpace(needed) {
    if (cacheBytes + needed <= maxCacheBytes) return;
    const withCache = [];
    for (const [, r] of tokens) { if (r.cache) withCache.push(r); }
    withCache.sort((a, b) => a.createdAt - b.createdAt);
    for (const r of withCache) {
      dropCache(r);
      if (cacheBytes + needed <= maxCacheBytes) break;
    }
  }

  function totalFromContentRange(headers) {
    const cr = String((headers && headers['content-range']) || '');
    let m = /^bytes \d+-\d+\/(\d+)$/.exec(cr);
    if (m) return parseInt(m[1], 10);
    m = /^bytes \*\/(\d+)$/.exec(cr);
    if (m) return parseInt(m[1], 10);
    return null;
  }

  // One upstream ranged GET, body fully buffered. The body is
  // capped at `limit` bytes: a server that ignored the range must
  // not make the prefetch buffer a whole file. Resolves null on
  // any failure — the warm-up is best-effort and must never break
  // mint or playback.
  function fetchUpstreamRange(creds, rec, range, limit) {
    return new Promise((resolve) => {
      let req;
      let done = false;
      const finish = (v) => { if (!done) { done = true; resolve(v); } };
      const expectedFp = expectedFingerprint(creds);
      try {
        req = https.request({
          host: String(creds.host), port: parseInt(creds.port, 10),
          path: davPathFor(rec.relPath), method: 'GET',
          // Fingerprint pinning (2026-12-01): no chain verification;
          // the peer fingerprint is verified at the handshake
          // (attachPinGuard) and again in the response handler below.
          rejectUnauthorized: false,
          agent: upstreamAgent,
          headers: {
            Authorization: 'Basic ' + Buffer.from(String(creds.user) + ':' + String(creds.password)).toString('base64'),
            Range: range,
          },
        }, (res) => {
          // Pin layer two: a response from an untrusted cert is
          // dropped — the warm-up is best-effort, so this just
          // leaves the token uncached (playback falls through).
          if (!peerFingerprintMatches(res.socket, expectedFp)) { try { req.destroy(); } catch (e) {} return finish(null); }
          const chunks = [];
          let total = 0;
          let over = false;
          res.on('data', (c) => {
            if (over) return;
            total += c.length;
            if (total > limit) { over = true; try { req.destroy(); } catch (e) {} finish(null); return; }
            chunks.push(c);
          });
          res.on('end', () => { if (!over) finish({ status: res.statusCode, headers: res.headers || {}, body: Buffer.concat(chunks) }); });
          res.on('error', () => finish(null));
        });
      } catch (e) { return finish(null); }
      attachPinGuard(req, expectedFp);
      req.setTimeout(UPSTREAM_TIMEOUT_MS, () => { try { req.destroy(new Error('upstream timeout')); } catch (e) {} });
      req.on('error', () => finish(null));
      req.end();
    });
  }

  // Prefetch the first chunk + the tail for a freshly minted
  // token, in the background while the player launches. Every
  // step is guarded; a revoked or expired token is never written
  // back into the cache, and any failure simply leaves the token
  // uncached (playback falls through to upstream as before).
  function startWarmup(token, rec, creds) {
    const stillLive = () => tokens.get(token) === rec;
    fetchUpstreamRange(creds, rec, 'bytes=0-' + (warmupHeadBytes - 1), warmupHeadBytes).then((headRes) => {
      if (!stillLive() || !headRes) return;
      let length = null;
      let head = null;
      if (headRes.status === 206) {
        length = totalFromContentRange(headRes.headers);
        if (length === null) return;
        head = headRes.body;
      } else if (headRes.status === 200) {
        // Server ignored the range: the body is the whole file (or
        // its capped prefix). Length comes from Content-Length.
        const cl = parseInt(headRes.headers['content-length'] || '', 10);
        length = Number.isFinite(cl) ? cl : headRes.body.length;
        head = headRes.body.length > warmupHeadBytes ? headRes.body.subarray(0, warmupHeadBytes) : headRes.body;
      } else if (headRes.status === 416) {
        // Empty file (or out of range): length from bytes */N.
        length = totalFromContentRange(headRes.headers);
        if (length === null) return;
        head = Buffer.alloc(0);
      } else {
        return; // 404 / 401 / 429 / anything else: no cache.
      }
      // Store the head first: HEAD + header GETs are served from
      // it even while the tail fetch is still in flight.
      const cache = {
        length,
        head,
        tail: null,
        tailStart: length,
        tailReady: false,
        headReady: true,
        contentType: headRes.headers['content-type'],
        lastModified: headRes.headers['last-modified'],
        bytes: head.length,
      };
      evictCacheForSpace(head.length);
      if (!stillLive()) return;
      // A file that fits in the head needs no tail fetch.
      if (length <= head.length) cache.tailReady = true;
      rec.cache = cache;
      cacheBytes += head.length;
      if (cache.tailReady) return;
      return fetchUpstreamRange(creds, rec, 'bytes=-' + warmupTailBytes, warmupTailBytes).then((tailRes) => {
        if (!stillLive() || !rec.cache || !tailRes) return;
        if (tailRes.status !== 206) return; // tail stays uncached.
        const m = /^bytes (\d+)-\d+\/(\d+)$/.exec(String(tailRes.headers['content-range'] || ''));
        if (!m) return;
        const tailStart = parseInt(m[1], 10);
        evictCacheForSpace(tailRes.body.length);
        if (!stillLive() || !rec.cache) return;
        rec.cache.tail = tailRes.body;
        rec.cache.tailStart = tailStart;
        rec.cache.tailReady = true;
        rec.cache.bytes += tailRes.body.length;
        cacheBytes += tailRes.body.length;
      });
    }).catch(() => {});
  }

  // Parse a single-range header the way the DAV server does.
  // Returns { kind: 'none' } for no range, null for a multi-range
  // or malformed header — the caller falls through to upstream.
  function parsePlayerRange(rangeHeader) {
    if (!rangeHeader) return { kind: 'none' };
    const rm = /^bytes=(\d*)-(\d*)$/.exec(String(rangeHeader).trim());
    if (!rm) return null;
    if (rm[1] === '' && rm[2] !== '') return { kind: 'suffix', n: parseInt(rm[2], 10) };
    const start = parseInt(rm[1] || '0', 10);
    if (rm[2] === '') return { kind: 'open', start };
    return { kind: 'bytes', start, end: parseInt(rm[2], 10) };
  }

  // Resolve a parsed range against the known total length the way
  // the DAV server does. Returns { start, end } (a 206) or
  // { status: 416 }, or null when the range cannot be decided from
  // the cache alone (fall through to upstream).
  function rangeForCache(range, length) {
    if (range.kind === 'suffix') {
      if (!Number.isFinite(range.n)) return null;
      return { start: Math.max(0, length - range.n), end: length - 1 };
    }
    if (range.kind === 'open') {
      if (!Number.isFinite(range.start) || range.start < 0) return null;
      if (range.start >= length) return { status: 416 };
      return { start: range.start, end: length - 1 };
    }
    if (!Number.isFinite(range.start) || !Number.isFinite(range.end)) return null;
    if (range.start < 0 || range.end < range.start) return null;
    if (range.start >= length) return { status: 416 };
    return { start: range.start, end: Math.min(range.end, length - 1) };
  }

  // Bytes [start, end] from the warm-up cache, or null when the
  // range is not fully cached. Head covers [0, head.length), tail
  // covers [tailStart, length); a file that fits in the head is
  // covered whole. A partially covered range returns null — the
  // player gets the whole range from upstream instead of a
  // stitched answer.
  function sliceFromCache(cache, start, end) {
    if (!cache || !cache.headReady) return null;
    if (start < 0 || end < start || end >= cache.length) return null;
    if (end < cache.head.length) return cache.head.subarray(start, end + 1);
    if (cache.tailReady && cache.tail && start >= cache.tailStart) {
      return cache.tail.subarray(start - cache.tailStart, end - cache.tailStart + 1);
    }
    return null;
  }

  // Answer a HEAD/GET from the warm-up cache when the request is
  // fully covered. Returns true when the response was sent.
  function tryServeFromCache(req, res, rec) {
    const cache = rec.cache;
    if (!cache || !cache.headReady || cache.length === null || cache.length === undefined) return false;
    const range = parsePlayerRange(req.headers.range);
    if (range === null) return false;
    const length = cache.length;
    const base = {};
    if (cache.contentType) base['content-type'] = cache.contentType;
    base['accept-ranges'] = 'bytes';
    if (cache.lastModified) base['last-modified'] = cache.lastModified;
    base['content-disposition'] = contentDispositionFor(rec.relPath);
    if (req.method === 'HEAD') {
      if (range.kind === 'none') {
        try { res.writeHead(200, Object.assign({}, base, { 'content-length': String(length) })); res.end(); } catch (e) { return false; }
        return true;
      }
      // A ranged HEAD is answered like a ranged GET, without a body.
      const r = rangeForCache(range, length);
      if (!r) return false;
      if (r.status === 416) {
        try { res.writeHead(416, Object.assign({}, base, { 'content-range': 'bytes */' + length })); res.end(); } catch (e) { return false; }
        return true;
      }
      if (!sliceFromCache(cache, r.start, r.end)) return false;
      try { res.writeHead(206, Object.assign({}, base, { 'content-length': String(r.end - r.start + 1), 'content-range': 'bytes ' + r.start + '-' + r.end + '/' + length })); res.end(); } catch (e) { return false; }
      return true;
    }
    // GET
    if (range.kind === 'none') {
      // A whole-file GET is served only when the head holds the
      // whole file; anything bigger streams from upstream.
      if (length > cache.head.length) return false;
      try { res.writeHead(200, Object.assign({}, base, { 'content-length': String(length) })); res.end(cache.head.subarray(0, length)); } catch (e) { return false; }
      return true;
    }
    const r = rangeForCache(range, length);
    if (!r) return false;
    if (r.status === 416) {
      try { res.writeHead(416, Object.assign({}, base, { 'content-range': 'bytes */' + length })); res.end(); } catch (e) { return false; }
      return true;
    }
    const body = sliceFromCache(cache, r.start, r.end);
    if (!body) return false;
    try { res.writeHead(206, Object.assign({}, base, { 'content-length': String(body.length), 'content-range': 'bytes ' + r.start + '-' + r.end + '/' + length })); res.end(body); } catch (e) { return false; }
    return true;
  }


  function purgeExpired() {
    const now = Date.now();
    for (const [t, rec] of tokens) {
      if (rec.expiresAt <= now) { dropCache(rec); tokens.delete(t); }
    }
  }

  function startSweep() {
    if (sweepTimer) return;
    sweepTimer = setInterval(purgeExpired, SWEEP_MS);
    if (sweepTimer.unref) sweepTimer.unref();
  }

  function lookupToken(token) {
    const rec = tokens.get(token);
    if (!rec) return null;
    if (rec.expiresAt <= Date.now()) { dropCache(rec); tokens.delete(token); return null; }
    // Sliding expiry: the token stays alive while the player is
    // actively fetching (long playback + seeks), and dies 15 min
    // after the last fetch. Absolute cap: 4 hours from mint.
    rec.expiresAt = Math.min(Date.now() + tokenTtlMs, rec.createdAt + TOKEN_MAX_AGE_MS);
    // Last-fetch drives eviction order (see evictOne): a token the
    // player is actively streaming is the last victim, never the first.
    rec.lastFetchAt = Date.now();
    return rec;
  }

  // Drop ONE token, choosing the victim so a loaded playlist is
  // never eaten from under the player: previous-generation playlist
  // tokens and single-URL tokens go first (least recently fetched
  // first — an actively streaming token has a fresh lastFetchAt and
  // survives longest); current-generation tokens only if the table
  // holds nothing else (unreachable while a batch is at most 200 of
  // 256 slots, but kept so the table stays bounded no matter what).
  function evictOne() {
    if (!tokens.size) return;
    let victim = null; let victimAt = Infinity;
    for (const [t, r] of tokens) {
      if (r.batch === currentBatch) continue;
      const at = r.lastFetchAt || r.createdAt;
      if (at < victimAt) { victimAt = at; victim = t; }
    }
    if (!victim) {
      for (const [t, r] of tokens) {
        const at = r.lastFetchAt || r.createdAt;
        if (at < victimAt) { victimAt = at; victim = t; }
      }
    }
    if (victim) { dropCache(tokens.get(victim)); tokens.delete(victim); }
  }

  function send404(res) {
    try { res.writeHead(404, { 'Content-Type': 'text/plain' }); res.end('Not found'); } catch (e) {}
  }
  function send502(res) {
    try { if (!res.headersSent) res.writeHead(502, { 'Content-Type': 'text/plain' }); res.end('Bad gateway'); } catch (e) {}
  }

  function onRequest(req, res) {
    // Only media fetches: GET (play/seek) and HEAD (probe).
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      try { res.writeHead(405, { 'Content-Type': 'text/plain' }); res.end('Method not allowed'); } catch (e) {}
      return;
    }
    let pathname = '';
    try { pathname = decodeURIComponent(new URL(req.url, 'http://127.0.0.1').pathname); } catch (e) { return send404(res); }
    const m = /^\/([A-Za-z0-9_-]{16,})(?:\.[A-Za-z0-9]{1,8})?(?:\/.*)?$/.exec(pathname);
    if (!m) return send404(res);
    // The token is the FIRST path segment only. A trailing "/name"
    // suffix (the minted filename) — or the old ".ext" form — is
    // display-only and never used for lookup: the file always comes
    // from the token record's relPath.
    const rec = lookupToken(m[1]);
    if (!rec) return send404(res);

    let creds = null;
    try { creds = resolveCredentials(rec.serverId); } catch (e) { creds = null; }
    if (!creds || !creds.host || !creds.port || !creds.certPem || !creds.user || !creds.password) return send502(res);

    // Warm-up cache: the player's HEAD + first GETs are answered
    // from memory with no upstream round trip. Anything the cache
    // cannot answer falls through to the normal upstream fetch
    // below, exactly as before.
    try { if (tryServeFromCache(req, res, rec)) return; } catch (e) {}

    const headers = {
      Authorization: 'Basic ' + Buffer.from(String(creds.user) + ':' + String(creds.password)).toString('base64'),
    };
    if (req.headers.range) headers.Range = req.headers.range;
    // A HEAD is a probe: the player wants headers, not bytes. Ask
    // upstream for one byte only instead of opening a full stream
    // that gets destroyed — but only when the player did not ask for
    // a range itself (its range is forwarded as-is).
    const headProbe = req.method === 'HEAD' && !req.headers.range;
    if (headProbe) headers.Range = 'bytes=0-0';
    let upReq;
    // True once the upstream response has finished normally. The
    // player's close handler below must only destroy the upstream
    // request on a PREMATURE close — destroying it after a normal
    // finish would kill the keep-alive socket and lose reuse.
    let upFinished = false;
    const expectedFp = expectedFingerprint(creds);
    try {
      upReq = https.request({
        host: String(creds.host), port: parseInt(creds.port, 10),
        path: davPathFor(rec.relPath), method: 'GET',
        // Fingerprint pinning (2026-12-01): no chain verification;
        // the peer fingerprint is verified at the handshake
        // (attachPinGuard) and again in the response handler below.
        rejectUnauthorized: false,
        agent: upstreamAgent,
        headers,
      }, (upRes) => {
        // Pin layer two: never serve bytes from an untrusted cert to
        // the player — a 502, exactly like any other upstream
        // failure, so no login dialog can pop in the player.
        if (!peerFingerprintMatches(upRes.socket, expectedFp)) { try { upReq.destroy(); } catch (e) {} return send502(res); }
        // Never let an auth challenge reach the player: a 401 here
        // would pop a login dialog in some players.
        if (upRes.statusCode === 401 || upRes.statusCode === 429) {
          try { upRes.resume(); } catch (e) {}
          return send502(res);
        }
        // Pass through only the statuses a player understands;
        // anything else is an upstream failure, not a playable file.
        if (upRes.statusCode !== 200 && upRes.statusCode !== 206 && upRes.statusCode !== 404 && upRes.statusCode !== 416) {
          try { upRes.resume(); } catch (e) {}
          return send502(res);
        }
        const out = {};
        for (const h of FORWARDED_HEADERS) {
          if (upRes.headers[h] !== undefined) out[h] = upRes.headers[h];
        }
        // Name the real file for the player (GET and HEAD alike):
        // without this the player titles the stream with the random
        // token from the URL instead of the filename.
        out['content-disposition'] = contentDispositionFor(rec.relPath);
        if (req.method === 'HEAD') {
          // Headers only: the player is probing. Do not stream the
          // file — end the response. For a 1-byte probe, drain that
          // byte so the socket returns to the keep-alive pool; for
          // anything else (a full 200 stream) drop the socket
          // instead, so the file is not downloaded for a probe.
          let status = upRes.statusCode;
          if (headProbe) {
            // The probe fetched one byte upstream (Range: bytes=0-0),
            // so the answer must NOT look like a range answer: a 206
            // whose Content-Length is the whole file and whose
            // Content-Range covers one byte is self-contradictory,
            // and players (PotPlayer) reject it as "file not found"
            // without ever issuing a GET. Synthesize the 200 a plain
            // GET would have carried: full length, no Content-Range.
            // The 1-byte upstream fetch stays (the speed win stays).
            const cr = String(upRes.headers['content-range'] || '');
            if (upRes.statusCode === 206) {
              const cm = /^bytes \d+-\d+\/(\d+)$/.exec(cr);
              if (cm) { status = 200; out['content-length'] = cm[1]; delete out['content-range']; }
            } else if (upRes.statusCode === 416) {
              // Empty file: the 1-byte probe is out of range upstream
              // (Content-Range: bytes */N). Answer 200 with the
              // total length, as the old proxy did.
              const cm = /^bytes \*\/(\d+)$/.exec(cr);
              if (cm) { status = 200; out['content-length'] = cm[1]; delete out['content-range']; }
            }
            // 404 passes through untouched (file really missing /
            // wrong user); 200 passes through as today.
          }
          try { res.writeHead(status, out); res.end(); } catch (e) {}
          if (upRes.statusCode === 206) { upFinished = true; try { upRes.resume(); } catch (e) {} }
          else { try { upReq.destroy(); } catch (e) {} }
          return;
        }
        try { res.writeHead(upRes.statusCode, out); } catch (e) { try { upReq.destroy(); } catch (e2) {} return; }
        upRes.on('end', () => { upFinished = true; try { upReq.setTimeout(0); } catch (e) {} });
        upRes.on('error', () => { try { res.destroy(); } catch (e) {} });
        upRes.pipe(res);
      });
      attachPinGuard(upReq, expectedFp);
    } catch (e) { return send502(res); }
    upReq.setTimeout(UPSTREAM_TIMEOUT_MS, () => { try { upReq.destroy(new Error('upstream timeout')); } catch (e) {} });
    upReq.on('timeout', () => { try { upReq.destroy(new Error('upstream timeout')); } catch (e) {} });
    upReq.on('error', () => send502(res));
    // The player gave up mid-stream: stop fetching upstream too.
    // (After a normal finish the socket belongs to the keep-alive
    // pool — destroying the request then would lose reuse.)
    res.on('close', () => { if (!upFinished) { try { upReq.destroy(); } catch (e) {} } });
    upReq.end();
  }

  function start() {
    if (server && address) return Promise.resolve(address);
    if (server) return new Promise((resolve, reject) => { server.once('listening', () => resolve(address)); server.once('error', reject); });
    return new Promise((resolve, reject) => {
      server = http.createServer(onRequest);
      server.on('error', (e) => { server = null; address = null; reject(e); });
      server.listen(0, '127.0.0.1', () => {
        address = server.address();
        startSweep();
        resolve(address);
      });
    });
  }

  function stop() {
    return new Promise((resolve) => {
      for (const [, rec] of tokens) dropCache(rec);
      tokens.clear();
      cacheBytes = 0;
      try { upstreamAgent.destroy(); } catch (e) {}
      if (sweepTimer) { clearInterval(sweepTimer); sweepTimer = null; }
      if (!server) { address = null; return resolve(); }
      const s = server; server = null; address = null;
      try { s.close(() => resolve()); } catch (e) { resolve(); }
      setTimeout(resolve, 1000);
    });
  }

  async function mint(serverId, relPath) {
    if (!serverId || !relPath) return null;
    let addr;
    try { addr = await start(); } catch (e) { return null; }
    if (!addr || !addr.port) return null;
    purgeExpired();
    // Bound the token table (see evictOne): a single-URL mint never
    // eats a live playlist entry while any older token exists.
    // evictOne also drops the victim's warm-up cache (see its body).
    if (tokens.size >= MAX_TOKENS) evictOne();
    const token = crypto.randomBytes(24).toString('base64url');
    const ext = extOf(relPath);
    const base = String(relPath).split('/').pop() || '';
    const now = Date.now();
    tokens.set(token, { serverId, relPath: String(relPath), ext, createdAt: now, expiresAt: now + tokenTtlMs, lastFetchAt: now, batch: null });
    // Warm-up (slowness fix): fetch the first chunk + the tail in
    // the background while the player launches. Fire-and-forget —
    // a missing credential or a failed fetch simply leaves the
    // token uncached, and playback falls through to upstream.
    try {
      const creds = resolveCredentials(serverId);
      if (creds && creds.host && creds.port && creds.certPem && creds.user && creds.password) {
        startWarmup(token, tokens.get(token), creds);
      }
    } catch (e) {}
    // The URL carries the real filename (percent-encoded) after the
    // token, so the player shows the real title. The extension rides
    // in the basename, so extension-sniffing players still pick the
    // right demuxer; the old "/token.ext" form still resolves.
    return 'http://127.0.0.1:' + addr.port + '/' + token + (base ? '/' + encodeURIComponent(base) : '');
  }

  // Mint a whole playlist as ONE generation. Returns an array of
  // URLs (same order as rels), or null when no URL could be minted.
  // All-or-nothing: a partial batch would hand the player a .m3u
  // whose later entries 404, so on any failure the tokens minted
  // in this call are revoked again and null is returned (the caller
  // then falls back to the single URL, exactly as before).
  // Before minting, the previous generation's tokens are revoked:
  // its .m3u is deleted when the new one is built and the player
  // opens the new playlist, so the old entries are stale by
  // definition — freeing them is what makes room for the new
  // playlist instead of truncating it. Single-URL tokens are only
  // evicted (least recently fetched first) when still more room is
  // needed; the just-minted fallback single is the newest single,
  // so it survives. The new generation becomes currentBatch, so
  // later single mints (evictOne) can never eat it while any older
  // token exists. Bounded: rels is capped to MAX_TOKENS, and the
  // table never exceeds MAX_TOKENS.
  async function mintBatch(serverId, rels) {
    if (!serverId || !Array.isArray(rels) || !rels.length) return null;
    rels = rels.slice(0, MAX_TOKENS);
    let addr;
    try { addr = await start(); } catch (e) { return null; }
    if (!addr || !addr.port) return null;
    purgeExpired();
    const batch = ++currentBatch;
    for (const [t, r] of tokens) {
      if (r.batch !== null && r.batch !== batch) tokens.delete(t);
    }
    while (tokens.size + rels.length > MAX_TOKENS && tokens.size > 0) evictOne();
    const minted = [];
    const urls = [];
    for (const rel of rels) {
      if (!rel) { for (const t of minted) tokens.delete(t); return null; }
      const token = crypto.randomBytes(24).toString('base64url');
      const base = String(rel).split('/').pop() || '';
      const now = Date.now();
      tokens.set(token, { serverId, relPath: String(rel), ext: extOf(rel), createdAt: now, expiresAt: now + tokenTtlMs, lastFetchAt: now, batch });
      minted.push(token);
      urls.push('http://127.0.0.1:' + addr.port + '/' + token + (base ? '/' + encodeURIComponent(base) : ''));
    }
    return urls;
  }

  function revokeServer(serverId) {
    for (const [t, r] of tokens) { if (r.serverId === serverId) { dropCache(r); tokens.delete(t); } }
  }
  function revokeAll() { for (const [, r] of tokens) dropCache(r); tokens.clear(); cacheBytes = 0; }

  return {
    start,
    stop,
    mint,
    mintBatch,
    revokeServer,
    revokeAll,
    address: () => (address ? { address: address.address, port: address.port } : null),
    tokenCount: () => tokens.size,
    // Warm-up cache introspection (tests / diagnostics only):
    // live entries, bytes held, and the byte cap.
    cacheStats: () => {
      let entries = 0;
      for (const [, r] of tokens) { if (r.cache) entries++; }
      return { entries, bytes: cacheBytes, maxBytes: maxCacheBytes, tokens: tokens.size };
    },
  };
}

module.exports = { createMediaProxy };
