/**
 * TechVision Restore Engine
 * Restore from ZIP / .tvb with hash verification
 * Uses yauzl for streaming extraction (memory efficient)
 */

const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const yauzl = require('yauzl');
const EventEmitter = require('events');
const { Transform } = require('stream');
// TechVision-only encrypted backups (.tvb): yauzl cannot decrypt,
// so encrypted backups go through this module instead. A .tvb is
// NOT a ZIP — no outside program can open it.
const tvb = require('./tvb.js');
// ZIP-password layer (WinZip AES): yauzl cannot decrypt, so a
// password-protected ZIP goes through this module instead. The
// format is standard, so 7-Zip opens the same file with the same
// password — deliberately unlike the .tvb layer above.
const zipAes = require('./zip-aes.js');

// --- CRC32 (for the plain-ZIP restore paths below, which verify each
// entry against its central-directory CRC) ---
const CRC_TABLE = (function () {
  const table = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    table[n] = c;
  }
  return table;
})();
function crc32(buf, prev) {
  // Chainable: crc32(chunk2, crc32(chunk1)) === crc32(Buffer.concat([chunk1, chunk2])).
  // `prev` is a previously returned value; with no prev it behaves
  // exactly as before (single-shot CRC of the whole buffer).
  let c = (prev === undefined ? 0xFFFFFFFF : (prev ^ 0xFFFFFFFF)) >>> 0;
  for (let i = 0; i < buf.length; i++) c = (CRC_TABLE[(c ^ buf[i]) & 0xFF] ^ (c >>> 8)) >>> 0;
  return (c ^ 0xFFFFFFFF) >>> 0;
}

/**
 * Restore Result Class
 */
class RestoreResult extends EventEmitter {
  constructor() {
    super();
    this.success = false;
    this.files_restored = 0;
    this.files_verified = 0;
    this.files_mismatched = 0;
    // Destination files left untouched because they already exist
    // and overwrite was OFF (the default) — never replaced, counted
    // here and listed in skipped_files (entry paths, '/'-separated).
    this.files_skipped = 0;
    this.skipped_files = [];
    this.total_bytes = 0;
    this.duration_seconds = 0;
    this.errors = [];
    // Non-fatal notes (e.g. a legacy backup restored without a
    // manifest): the restore succeeded, but the user should know
    // what was NOT verified.
    this.warnings = [];
    // The backup chain that was applied, oldest first (basenames) —
    // empty for a plain single-artifact restore.
    this.chain = [];
  }
}

// Name of the SHA-256 integrity manifest the engine writes for
// plain-folder backups (see techvision-core.js). It is metadata, not
// user data: never restored as a file, never listed in getZipInfo.
// Since 2026-12-02 the manifest lives in the meta dir, not in the
// backup folder — the in-folder name below is only the LEGACY
// location, still checked first on restore.
const MANIFEST_NAME = '.techvision-manifest.json';

// Meta-dir keying (2026-12-02) — the engine writes per-run manifests
// to <userData>/.techvision/backup-meta/manifests/<file>, keyed by
// job + destination + artifact base name. These three helpers MUST
// produce exactly the names the engine writes: KEEP IN SYNC with
// the copies in src/techvision-core.js (same algorithm, same
// truncation, same hash lengths). destHashFor resolves the
// destination the artifact sits under (the artifact path's
// grandparent: dest/<job>/<artifact>).
function sanitizeMetaKey(raw) {
  return String(raw || '').replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^\.+$/, '_') || 'job';
}
function jobKeyFor(rawIdOrName) {
  const raw = String(rawIdOrName || '');
  const base = sanitizeMetaKey(raw).slice(0, 48);
  const hash = crypto.createHash('sha256').update(raw, 'utf8').digest('hex').slice(0, 8);
  return base + '_' + hash;
}
function destHashFor(destPath) {
  let resolved;
  try { resolved = fs.realpathSync(destPath); } catch (e) { resolved = path.resolve(String(destPath || '')); }
  return crypto.createHash('sha256').update(resolved, 'utf8').digest('hex').slice(0, 12);
}
function manifestFileName(jobKey, destHash, artifactBase) {
  return jobKey + '_' + destHash + '_' + artifactBase + '.json';
}

// Overwrite option (restore): default OFF — an existing destination
// file is SKIPPED, never replaced, unless the caller passes
// { overwrite: true }. The option is optional everywhere so older
// callers keep the safe default.
function restoreOptions(options) {
  // chainWritten (a Set of resolved destination paths written by
  // earlier artifacts of THIS chain restore) passes through: a
  // later artifact must overwrite files the chain itself wrote,
  // while files that existed before the restore are still skipped.
  // zipPassword is the ZIP-layer password (a layered .tvb's inner
  // ZIP, or a plain password-protected ZIP) — a non-string or empty
  // value is treated as "no ZIP password given".
  // onProgress / progress: the live progress channel (point 13B).
  // onProgress is the main-process callback that forwards each
  // settled file to the renderer; progress is the shared mutable
  // state { done, total, onProgress } created once per restore_all
  // so chain artifacts and the layered recursion accumulate into
  // one count instead of each reporting its own.
  // jobKeyRaw is the raw job key (template id, else job name) the
  // moved-manifest lookup needs (see readManifest): main.js resolves
  // it from the history record for the backup path, so a restore
  // opened from a job finds its manifest. A restore of a file the
  // user browsed to by hand has no jobKeyRaw, so the lookup is
  // skipped and the restore proceeds without the manifest.
  return {
    overwrite: !!(options && options.overwrite),
    chainWritten: (options && options.chainWritten) || null,
    zipPassword: (options && typeof options.zipPassword === 'string' && options.zipPassword) ? options.zipPassword : null,
    onProgress: (options && typeof options.onProgress === 'function') ? options.onProgress : null,
    progress: (options && options.progress && typeof options.progress === 'object') ? options.progress : null,
    jobKeyRaw: (options && typeof options.jobKeyRaw === 'string' && options.jobKeyRaw) ? options.jobKeyRaw : null
  };
}

// The shared progress state for one restore_all call. Each artifact
// adds its file count when it starts (addTotal) and reports every
// file it settles (bump) — restored, skipped or failed — so the
// percentage the wizard shows is files really processed, never a
// timer. When a total is not known yet (a layered archive's inner
// count is only known once it is opened) total stays short and the
// wizard shows the count with no percentage.
function progressFor(opts) {
  const prog = (opts && opts.progress) || { done: 0, total: 0, onProgress: (opts && opts.onProgress) || null };
  if (!prog.onProgress && opts && opts.onProgress) prog.onProgress = opts.onProgress;
  return {
    addTotal: function (n) { if (typeof n === 'number' && n > 0) prog.total += n; },
    bump: function (name) {
      prog.done++;
      if (typeof prog.onProgress === 'function') {
        try { prog.onProgress({ filesDone: prog.done, filesTotal: prog.total, currentFile: name || '' }); } catch (e) {}
      }
    },
    state: prog
  };
}

// The error a layered restore returns (as the first error string)
// when the inner ZIP is password-protected and no ZIP password was
// given. The restore page watches for this prefix and shows the
// second (ZIP) password field; the backup password stays the one
// that opened the .tvb.
const ZIP_PASSWORD_REQUIRED = 'ZIP_PASSWORD_REQUIRED';

// Skip decision for overwrite OFF: only an existing regular FILE is
// skipped. A directory at the destination path must NOT count as a
// skip — e.g. a zip holding both `a` and `a/b.txt`: the `a/b.txt`
// entry creates dir `a`, and the `a` entry must fail on the rename
// (reported as an error), not vanish silently as "skipped".
function destIsFile(dest) {
  try { return fs.statSync(dest).isFile(); } catch (e) { return false; }
}

// Write-then-commit: stream to a temp file in the SAME directory as the
// final path (so the rename stays on one filesystem), then rename over
// the destination only after verification. A failed write or verify
// removes the TEMP file — the destination, and any good file already
// there, is never touched. (A restore used to write straight to the
// destination and delete it on a CRC mismatch, destroying a good file
// that was already there.)
let tempCounter = 0;
function tempPathFor(dest) {
  return dest + '.tvtmp-' + process.pid + '-' + (++tempCounter);
}

// Best-effort temp-file removal with a Windows close-race retry.
// stream.destroy() closes the fd asynchronously, so an unlinkSync()
// issued in the same tick can fail EPERM on Windows while the handle
// is still open — and the temp file (decrypted plaintext) survives
// until the startup sweep. Retry a few times with a short pause so
// the file does not survive on that account; the startup .tvtmp
// sweep stays the backstop. Never throws. Returns true when the file
// is gone (or never existed), false when it is still there after all
// tries. (Same helper in tvb.js / restore.js / zip-aes.js: each
// module stays independently requireable, no new cross-dependency.)
const UNLINK_RETRY_ATTEMPTS = 3;
const UNLINK_RETRY_DELAY_MS = 50;
function sleepSync(ms) {
  try {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
  } catch (e) {
    const end = Date.now() + ms;
    while (Date.now() < end) { /* spin: Atomics.wait unavailable */ }
  }
}
function unlinkWithRetry(filePath) {
  if (typeof filePath !== 'string' || !filePath) return true;
  for (let attempt = 0; attempt < UNLINK_RETRY_ATTEMPTS; attempt++) {
    try {
      if (!fs.existsSync(filePath)) return true;
      fs.unlinkSync(filePath);
      return true;
    } catch (e) {
      if (attempt === UNLINK_RETRY_ATTEMPTS - 1) return false;
      sleepSync(UNLINK_RETRY_DELAY_MS);
    }
  }
  return false;
}

// Read a backup folder's integrity manifest, or null when there is
// none (backups made before manifests were added) or it is unreadable
// — a bad manifest must never fail a restore, it just means the files
// are restored unverified. Lookup order: (1) the LEGACY in-folder
// manifest (backups made before 2026-12-02 still carry it); (2) the
// moved manifest in the meta dir (opts.metaDir + opts.jobKeyRaw —
// the engine keys it by job + destination + artifact base name).
// A miss on both just means "no manifest": the caller restores
// unverified, with a warning, exactly like a backup made before
// manifests existed.
function readManifest(backupDir, opts) {
  try {
    const raw = fs.readFileSync(path.join(backupDir, MANIFEST_NAME), 'utf8');
    const m = JSON.parse(raw);
    if (m && m.version === 1 && m.files && typeof m.files === 'object') return m;
  } catch (e) {}
  try {
    const metaDir = opts && opts.metaDir;
    const jobKeyRaw = opts && opts.jobKeyRaw;
    if (metaDir && jobKeyRaw) {
      const destDir = path.dirname(path.dirname(backupDir));
      const file = path.join(metaDir, 'manifests', manifestFileName(jobKeyFor(jobKeyRaw), destHashFor(destDir), path.basename(backupDir)));
      const raw = fs.readFileSync(file, 'utf8');
      const m = JSON.parse(raw);
      if (m && m.version === 1 && m.files && typeof m.files === 'object') return m;
    }
  } catch (e) {}
  return null;
}

// Stream-copy src -> dest while computing the SHA-256 of the bytes
// actually written. Resolves { hash, size }. A failed copy removes
// the partial destination.
function copyFileHashed(src, dest) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    let size = 0;
    const rs = fs.createReadStream(src);
    const ws = fs.createWriteStream(dest);
    let failed = false;
    const fail = (err) => {
      if (failed) return;
      failed = true;
      try { rs.destroy(); } catch (e) {}
      try { ws.destroy(); } catch (e) {}
      unlinkWithRetry(dest);
      reject(err);
    };
    const tee = new Transform({
      transform(chunk, encoding, callback) {
        hash.update(chunk);
        size += chunk.length;
        callback(null, chunk);
      }
    });
    rs.on('error', fail);
    tee.on('error', fail);
    ws.on('error', fail);
    ws.on('finish', () => resolve({ hash: hash.digest('hex'), size: size }));
    rs.pipe(tee).pipe(ws);
  });
}

/**
 * Incremental chain restore (P1-8).
 *
 * A job's artifacts live side by side in one folder. Legacy naming
 * (before 2026-12-02) was `<job>_full_<ISO-stamp>.zip` (or a plain
 * folder without .zip) and `<job>_incremental_<ISO-stamp>.zip` (or
 * folder); new naming names artifacts after the SOURCE folder:
 * `<source>_<ISO-stamp>.zip` for a Full (the `_full_` infix is gone)
 * and `<source>_incremental_<ISO-stamp>.zip` for an incremental
 * delta. A plain-copy incremental is ONE stable folder, `<source>`
 * (no stamp) — it holds the current contents, so it restores on its
 * own and never joins a chain. The ISO stamps sort lexicographically
 * in chronological order. An incremental on its own is only a DELTA
 * — restoring it alone silently drops every unchanged file (they
 * live only in the base Full). So restoring any artifact restores
 * its whole chain: the newest Full at or before it, then every
 * incremental after that Full up to and including it, oldest first,
 * so newer files overwrite older ones.
 *
 * Deletions are a known limitation: an incremental records no
 * tombstones, so a file deleted from the source after the Full is
 * still restored from the Full. Removing it would need deletion
 * records in the backup state, which do not exist yet.
 *
 * Name ambiguity, documented: a source folder literally named
 * `X_incremental` produces a Full called `X_incremental_<stamp>`,
 * which parses as a legacy incremental of job `X` (the two shapes
 * are the same string) and reports "base full not found" on
 * restore. Workaround: rename the artifact file to drop the
 * `_incremental` segment. The legacy-first parse order below is
 * deliberate — the reverse would silently restore legacy
 * incrementals as standalone fulls, dropping unchanged files.
 */

// `<job>_full_<stamp>` / `<job>_incremental_<stamp>`, stamp =
// new Date().toISOString().replace(/[:.]/g, '-') (see
// techvision-core.js). The job name is greedy: a job literally
// named `my_full_job` still parses as job `my_full_job`.
const ARTIFACT_RE = /^(.*)_(full|incremental)_(\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z)(\.(zip|tvb))?$/;
// New Full naming (2026-12-02): `<source>_<stamp>` — no `_full_`
// infix. Tried AFTER the legacy pattern above, so a legacy
// incremental is never misread as a new Full.
const ARTIFACT_RE_NEW_FULL = /^(.*)_(\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z)(\.(zip|tvb))?$/;

function parseArtifactName(fileName) {
  const m = ARTIFACT_RE.exec(fileName);
  if (m) return { jobName: m[1], kind: m[2], stamp: m[3] };
  const n = ARTIFACT_RE_NEW_FULL.exec(fileName);
  if (n) return { jobName: n[1], kind: 'full', stamp: n[2] };
  return null;
}

// Resolve the chain for one artifact. Returns null when the path
// is not a job artifact (or does not exist) — the caller then
// restores just that artifact, as before. Otherwise returns
// { chain, baseMissing }: `chain` is the artifact paths oldest
// first ending with the selected one; `baseMissing` is true when
// the selected artifact is an incremental whose base Full is not
// in the folder (the chain is then just the selected artifact).
function findBackupChain(artifactPath) {
  let stat = null;
  try { stat = fs.statSync(artifactPath); } catch (e) { return null; }
  if (!stat.isFile() && !stat.isDirectory()) return null;
  const dir = path.dirname(artifactPath);
  const selected = parseArtifactName(path.basename(artifactPath));
  if (!selected) return null;
  let names = null;
  try { names = fs.readdirSync(dir); } catch (e) { return null; }
  const siblings = [];
  for (const name of names) {
    const parsed = parseArtifactName(name);
    if (!parsed || parsed.jobName !== selected.jobName) continue;
    const full = path.join(dir, name);
    try {
      const s = fs.statSync(full);
      if (!s.isFile() && !s.isDirectory()) continue;
    } catch (e) { continue; }
    siblings.push({ path: full, kind: parsed.kind, stamp: parsed.stamp });
  }
  siblings.sort((a, b) => (a.stamp < b.stamp ? -1 : (a.stamp > b.stamp ? 1 : 0)));
  const selIdx = siblings.findIndex((s) => path.resolve(s.path) === path.resolve(artifactPath));
  if (selIdx < 0) return null;
  if (selected.kind === 'full') return { chain: [artifactPath], baseMissing: false };
  // Newest Full at or before the selected incremental is the base.
  let baseIdx = -1;
  for (let i = selIdx; i >= 0; i--) {
    if (siblings[i].kind === 'full') { baseIdx = i; break; }
  }
  if (baseIdx < 0) return { chain: [artifactPath], baseMissing: true };
  const chain = siblings.slice(baseIdx, selIdx + 1).map((s) => s.path);
  return { chain: chain, baseMissing: false };
}

/**
 * Restore Engine Class
 * Uses streaming extraction with yauzl for memory efficiency
 */
class RestoreEngine {
  constructor(opts) {
    this.errors = [];
    // Meta dir for moved manifests (2026-12-02): main.js passes
    // <userData>/.techvision/backup-meta/; without it, default to
    // the same ~/.techvision/backup-meta BackupEngine uses, so a
    // direct (no-options) RestoreEngine finds the moved manifests
    // too. Without a manifest only the legacy in-folder manifest
    // is found (see readManifest).
    this.metaDir = (opts && (opts.metaDir || opts.backupMetaDir)) || path.join(os.homedir(), '.techvision', 'backup-meta');
  }

  /**
   * Calculate SHA-256 hash of content
   */
  calculateHash(content) {
    if (Buffer.isBuffer(content)) {
      return crypto.createHash('sha256').update(content).digest('hex');
    } else if (typeof content === 'string') {
      return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
    }
    return null;
  }

  /**
   * Restore all files from one backup artifact, or from its whole
   * incremental chain when it is an incremental (see findBackupChain
   * above): the base Full plus every incremental up to it, oldest
   * first. A Full on its own restores exactly as before.
   */
  async restore_all(zipPath, restoreDir, password, options) {
    const opts = restoreOptions(options);
    // One shared progress state for the whole restore (single
    // artifact, chain, or layered recursion) — see progressFor.
    const progress = opts.progress || { done: 0, total: 0, onProgress: opts.onProgress || null };
    const optsWithProgress = Object.assign({}, opts, { progress });
    const chain = findBackupChain(zipPath);
    if (!chain || (chain.chain.length === 1 && !chain.baseMissing)) {
      return this._restoreSingle(zipPath, restoreDir, password, optsWithProgress);
    }
    const result = new RestoreResult();
    const startTime = Date.now();
    // A recorded backup path that no longer exists (the file or its
    // folder was renamed/moved): say so plainly instead of a raw
    // ENOENT — the Restore page shows the same warning and the user
    // picks the renamed file with Browse.
    if (!zipPath || !fs.existsSync(zipPath)) {
      throw new Error('Backup file not found — it may have been renamed or moved. Choose it with Browse on the Restore page.');
    }
    result.chain = chain.chain.map((p) => path.basename(p));
    const skippedNames = new Set();
    // Files this chain restore writes itself: a later artifact must
    // overwrite them (newest version wins), while files that existed
    // before the restore started are still skipped when overwrite is
    // OFF. Without this set the incremental's changed files were
    // skipped as "already exist" and the restore came back stale.
    const chainWritten = new Set();
    const chainOpts = Object.assign({}, optsWithProgress, { chainWritten: chainWritten });
    for (const artifact of chain.chain) {
      const one = await this._restoreSingle(artifact, restoreDir, password, chainOpts);
      result.files_restored += one.files_restored;
      result.files_verified += one.files_verified;
      result.files_mismatched += one.files_mismatched;
      result.total_bytes += one.total_bytes;
      // An incremental with zero changed files is a legitimate empty
      // artifact — its own _restoreSingle reports "Nothing to
      // restore", but inside a chain that is a no-op, not a failure:
      // the base Full (and the other deltas) already restored the
      // files. Filter it here so one no-change run cannot fail the
      // whole chain restore; if the ENTIRE chain restores nothing,
      // the message is added back once below.
      for (const e of one.errors) {
        if (e === 'Nothing to restore: the backup contains no files.' || e === 'Nothing to restore: the backup folder is empty.') continue;
        result.errors.push(e);
      }
      result.warnings.push(...one.warnings);
      // A file skipped in two chain artifacts is one skipped file,
      // not two — dedupe by entry name.
      for (const name of (one.skipped_files || [])) skippedNames.add(name);
    }
    result.skipped_files = [...skippedNames];
    result.files_skipped = result.skipped_files.length;
    if (chain.baseMissing) {
      result.errors.push('Base full backup not found — this incremental backup is only a delta; files that did not change are missing from this restore.');
    } else {
      result.warnings.push('Restored a backup chain, oldest first: ' + result.chain.join(' + ') + '.');
    }
    result.duration_seconds = Math.floor((Date.now() - startTime) / 1000);
    // A restore that only skipped (every file already exists) still
    // succeeded — nothing was lost and nothing failed. And a chain
    // that restored nothing at all still says so once (the per-
    // artifact "Nothing to restore" was filtered above).
    if (result.files_restored === 0 && result.files_skipped === 0 && result.errors.length === 0) {
      result.errors.push('Nothing to restore: the backup chain contains no files.');
    }
    result.success = (result.files_restored > 0 || result.files_skipped > 0) && result.errors.length === 0 && result.files_mismatched === 0;
    return result;
  }

  /**
   * Restore all files from a SINGLE artifact (one ZIP or one plain
   * folder). This is the old restore_all body, unchanged — the chain
   * wrapper above calls it once per artifact.
   */
  async _restoreSingle(zipPath, restoreDir, password, options) {
    const opts = restoreOptions(options);
    const prog = progressFor(opts);
    const result = new RestoreResult();
    const startTime = Date.now();
    // Same friendly missing-file error as restore_all above: a
    // single artifact that no longer exists says so plainly.
    if (!zipPath || !fs.existsSync(zipPath)) {
      throw new Error('Backup file not found — it may have been renamed or moved. Choose it with Browse on the Restore page.');
    }
    // Overwrite OFF (default): an existing destination file is
    // skipped, never replaced. Callers check this AFTER the entry
    // verified (CRC / manifest hash) — a corrupt backup file still
    // errors instead of silently skipping. Returns true when the
    // entry was counted as skipped (temp file already removed).
    function skipIfExists(tmp, dest, rel) {
      if (opts.overwrite || !destIsFile(dest)) return false;
      // Written by an earlier artifact of this same chain restore:
      // the newer version must replace it, not be skipped.
      if (opts.chainWritten && opts.chainWritten.has(path.resolve(dest))) return false;
      unlinkWithRetry(tmp);
      result.files_skipped++;
      result.skipped_files.push(rel);
      return true;
    }
    // TechVision-only encrypted backup (.tvb): yauzl cannot decrypt,
    // so the TVB reader handles the whole restore. A wrong password
    // fails fast on the first entry; a truncated file fails at
    // inspect time with "corrupt or truncated", never as a wrong
    // password. This branch runs only for .tvb files — a plain ZIP
    // goes to the yauzl path below.
    if (zipPath && /\.tvb$/i.test(zipPath) && fs.existsSync(zipPath) && !fs.statSync(zipPath).isDirectory()) {
      try {
        if (!password) throw new Error('This backup is encrypted — a password is required to restore it.');
        if (!fs.existsSync(restoreDir)) fs.mkdirSync(restoreDir, { recursive: true });
        // Layered backup (both passwords): the .tvb holds ONE entry
        // — a whole password-protected ZIP — not files. Decrypt it
        // to a temp file inside the restore folder, then restore
        // THAT as a ZIP (the encrypted-ZIP branch below, or the
        // plain yauzl path). The temp file is always removed
        // afterwards. The encryption password opens the .tvb; the
        // ZIP password (opts.zipPassword) opens the ZIP inside.
        // A layered .tvb is recognised by the header flag, not by
        // the entry name alone — a per-file .tvb that happens to
        // hold one file called 'archive.zip' is not layered.
        const layeredInfo = tvb.inspectTvb(zipPath, password);
        // Progress total: every entry of a per-file .tvb. A layered
        // .tvb adds nothing here — its one entry is a whole ZIP,
        // and the inner restore (recursion below) adds its own count.
        if (!layeredInfo.layered) prog.addTotal(layeredInfo.entries.filter(function (e) { return !String(e.name || '').endsWith('/'); }).length);
        if (layeredInfo.layered) {
          if (layeredInfo.entries.length !== 1 || layeredInfo.entries[0].name !== tvb.TVB_LAYERED_ENTRY) {
            throw new Error('This backup is damaged: a layered backup must hold exactly one archive entry.');
          }
          const innerZip = path.join(restoreDir, '.' + path.basename(zipPath, path.extname(zipPath)) + '-inner.zip');
          try {
            await tvb.decryptEntryToFile(zipPath, layeredInfo.entries[0], password, innerZip);
            // The inner ZIP is a whole artifact: restore it through
            // the same single-artifact path. The recursion cannot
            // loop — innerZip is a .zip, never a .tvb.
            const inner = await this._restoreSingle(innerZip, restoreDir, opts.zipPassword, opts);
            result.files_restored = inner.files_restored;
            result.files_verified = inner.files_verified;
            result.files_mismatched = inner.files_mismatched;
            result.files_skipped = inner.files_skipped;
            result.skipped_files = inner.skipped_files;
            result.total_bytes = inner.total_bytes;
            result.errors = inner.errors;
            result.success = inner.success;
            result.duration_seconds = Math.floor((Date.now() - startTime) / 1000);
            return result;
          } finally {
            unlinkWithRetry(innerZip);
          }
        }
        const extracted = await tvb.extractTvb(zipPath, restoreDir, password, {
          onFile: function (name, size) {
            result.files_restored++;
            result.total_bytes += size;
          },
          commit: function (rel, tmp, dest) {
            // Verified already (GCM tag + SHA-256 inside the reader):
            // rename over the destination — unless it already exists
            // and overwrite is OFF, in which case the good file
            // there is left alone. Every entry settles here
            // (restored or skipped) — that is the progress tick.
            // A layered .tvb's single entry is a whole ZIP, not a
            // file: it does NOT bump — the inner restore (recursion
            // below) bumps each real file it restores.
            if (skipIfExists(tmp, dest, rel)) { if (!layeredInfo.layered) prog.bump(rel); return false; }
            fs.renameSync(tmp, dest);
            if (opts.chainWritten) opts.chainWritten.add(path.resolve(dest));
            if (!layeredInfo.layered) prog.bump(rel);
            return true;
          }
        });
        result.errors = extracted.errors;
        // Every file was authenticated by its GCM tag at decrypt
        // time and SHA-256-verified after writing, so restored ==
        // verified here. An empty .tvb (a 0-file incremental) restores
        // as success with 0 files — deliberately different from the
        // yauzl path, which errors on an empty ZIP.
        result.files_verified = result.files_restored;
        result.success = result.files_mismatched === 0 && result.errors.length === 0;
        result.duration_seconds = Math.floor((Date.now() - startTime) / 1000);
        return result;
      } catch (e) {
        result.success = false;
        result.errors.push(e.message);
        result.duration_seconds = Math.floor((Date.now() - startTime) / 1000);
        return result;
      }
    }
    // Plain-copy backup: backup_path is a folder with the same files,
    // not a ZIP. Restore is a straight copy back, same structure.
    try {
      if (zipPath && fs.existsSync(zipPath) && fs.statSync(zipPath).isDirectory()) {
        if (!fs.existsSync(restoreDir)) fs.mkdirSync(restoreDir, { recursive: true });
        // Never restore a folder into itself: the copy would re-copy
        // its own output as it walks.
        const srcAbs = path.resolve(zipPath);
        const dstAbs = path.resolve(restoreDir);
        if (dstAbs === srcAbs || dstAbs.startsWith(srcAbs + path.sep)) {
          throw new Error('Cannot restore into the backup folder itself.');
        }
        // F2: the realpath containment root for the plain-copy walk
        // — the same realpath-parent rule the ZIP path uses.
        // restoreDir itself may be reached through a symlink; the
        // guard is relative to where it really is.
        const realBase = fs.realpathSync(restoreDir);
        const walk = async (dir) => {
          for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
            const src = path.join(dir, entry.name);
            const rel = path.relative(zipPath, src);
            const dest = path.join(restoreDir, rel);
            try {
              if (entry.isDirectory()) {
                // F2: a pre-existing symlink (or junction) inside
                // the restore target must not redirect the restore
                // outside it. The parent must already resolve
                // inside the target, and an existing destination
                // must resolve inside it too and really be a
                // directory — otherwise the whole subtree is
                // skipped with an error, like the ZIP path skips
                // an unsafe entry.
                let dirOk = true;
                try {
                  const realParent = fs.realpathSync(path.dirname(dest));
                  if (realParent !== realBase && !realParent.startsWith(realBase + path.sep)) dirOk = false;
                  else if (fs.existsSync(dest)) {
                    const realDest = fs.realpathSync(dest);
                    if ((realDest !== realBase && !realDest.startsWith(realBase + path.sep)) || !fs.statSync(realDest).isDirectory()) dirOk = false;
                  }
                } catch (e) { dirOk = false; }
                if (!dirOk) {
                  result.errors.push('Skipped unsafe path: ' + rel);
                  prog.bump(rel);
                } else { fs.mkdirSync(dest, { recursive: true }); await walk(src); }
              }
              else if (entry.isSymbolicLink()) { result.errors.push('Skipped symbolic link: ' + rel); prog.bump(rel); }
              else if (rel === MANIFEST_NAME) {
                // The integrity manifest is metadata, not user data —
                // never restored as a file.
                continue;
              }
              else {
                fs.mkdirSync(path.dirname(dest), { recursive: true });
                // F2: resolve the parent and check the real location
                // before writing — the same guard the ZIP path uses.
                // A pre-existing symlink inside the restore target
                // must not redirect this write outside it. The file
                // is written through its real parent, never the
                // lexical path.
                let writeDest = dest;
                try {
                  const realParent = fs.realpathSync(path.dirname(dest));
                  if (realParent !== realBase && !realParent.startsWith(realBase + path.sep)) {
                    result.errors.push('Skipped unsafe path: ' + rel);
                    prog.bump(rel);
                    continue;
                  }
                  writeDest = path.join(realParent, path.basename(dest));
                } catch (e) {
                  result.errors.push('Failed to restore ' + rel + ': ' + e.message);
                  prog.bump(rel);
                  continue;
                }
                // Copy to a temp file, verify against the manifest,
                // then rename: a corrupt backup file must never
                // overwrite a good file at the destination.
                const tmp = tempPathFor(writeDest);
                const copied = await copyFileHashed(src, tmp);
                if (manifest) {
                  const want = manifest.files[rel.replace(/\\/g, '/')];
                  if (!want) {
                    unlinkWithRetry(tmp);
                    result.errors.push(`No manifest entry for ${rel} — refusing to restore an unverified file`);
                    result.files_mismatched++;
                  } else if (copied.hash !== want.sha256 || copied.size !== want.size) {
                    unlinkWithRetry(tmp);
                    result.errors.push(`Hash mismatch (corrupt backup file): ${rel}`);
                    result.files_mismatched++;
                  } else {
                    // Verified: rename over the destination — unless
                    // it already exists and overwrite is OFF, in
                    // which case the good file there is left alone.
                    // A failed rename must not leave the temp file
                    // behind: remove it and report the error.
                    if (!skipIfExists(tmp, writeDest, rel.replace(/\\/g, '/'))) {
                      try { fs.renameSync(tmp, writeDest); } catch (e) {
                        unlinkWithRetry(tmp);
                        throw e;
                      }
                      if (opts.chainWritten) opts.chainWritten.add(path.resolve(writeDest));
                      result.files_restored++; result.files_verified++; result.total_bytes += copied.size;
                    }
                  }
                } else {
                  if (!skipIfExists(tmp, writeDest, rel.replace(/\\/g, '/'))) {
                    try { fs.renameSync(tmp, writeDest); } catch (e) {
                      unlinkWithRetry(tmp);
                      throw e;
                    }
                    if (opts.chainWritten) opts.chainWritten.add(path.resolve(writeDest));
                    result.files_restored++; result.total_bytes += copied.size;
                  }
                }
                prog.bump(rel);
              }
            } catch (e) {
              result.errors.push('Failed to restore ' + rel + ': ' + e.message);
            }
          }
        };
        const manifest = readManifest(zipPath, { metaDir: this.metaDir, jobKeyRaw: opts.jobKeyRaw });
        // Progress total: every file under the backup folder
        // (manifest excluded, symlinks counted — they settle as
        // errors, not as restored files).
        const countFolderFiles = (dir) => {
          let n = 0;
          for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
            const full = path.join(dir, e.name);
            if (e.isDirectory()) n += countFolderFiles(full);
            else if (path.relative(zipPath, full) !== MANIFEST_NAME) n++;
          }
          return n;
        };
        try { prog.addTotal(countFolderFiles(zipPath)); } catch (e) {}
        await walk(zipPath);
        if (!manifest) {
          result.warnings.push('This backup has no integrity manifest (created before verification was added) — files were copied without hash verification.');
        }
        result.success = (result.files_restored > 0 || result.files_skipped > 0) && result.errors.length === 0;
        if (result.files_restored === 0 && result.files_skipped === 0 && result.errors.length === 0) {
          result.errors.push('Nothing to restore: the backup folder is empty.');
        }
        result.duration_seconds = Math.floor((Date.now() - startTime) / 1000);
        return result;
      }
    } catch (e) {
      result.success = false;
      result.errors.push(e.message);
      result.duration_seconds = Math.floor((Date.now() - startTime) / 1000);
      return result;
    }
    // Password-protected ZIP (WinZip AES): yauzl cannot decrypt, so
    // the ZIP-AES reader handles the whole restore. This is the
    // ZIP-password layer — a plain .zip whose entries are AES
    // encrypted (7-Zip opens the same file with the same password),
    // or the inner ZIP of a layered .tvb (see the .tvb branch
    // above). A ZIP whose central directory cannot be read at all
    // falls through to the yauzl path below (it may be a plain ZIP
    // the reader could not parse); a wrong password fails the whole
    // restore, and no partial file is left behind — the reader
    // checks the password verification value BEFORE it streams any
    // plaintext, and every entry is hash-verified before the rename.
    let encryptedInfo = null;
    try { encryptedInfo = zipAes.inspectZip(zipPath); } catch (e) { encryptedInfo = null; }
    if (encryptedInfo && encryptedInfo.encrypted) {
      try {
        if (!password) {
          throw new Error(ZIP_PASSWORD_REQUIRED + ': This backup is password-protected. Enter its ZIP password and try again.');
        }
        if (!fs.existsSync(restoreDir)) fs.mkdirSync(restoreDir, { recursive: true });
        // Progress total: every non-directory entry. Each entry
        // settles via options.onSettled (restored, skipped or
        // failed) — the onFile callback below only fires for files
        // actually written, so it cannot drive progress alone.
        prog.addTotal(encryptedInfo.entries.filter(function (e) { return !e.isDir; }).length);
        const extracted = await zipAes.extractEncrypted(zipPath, restoreDir, password, (rel, size) => {
          result.files_restored++;
          result.total_bytes += size;
        }, {
          overwrite: opts.overwrite,
          chainWritten: opts.chainWritten,
          onSettled: function (rel) { prog.bump(rel); }
        });
        result.files_skipped = extracted.skipped;
        result.skipped_files = extracted.skipped_files;
        result.errors = extracted.errors;
        result.files_verified = result.files_restored;
        result.success = result.files_mismatched === 0 && result.errors.length === 0;
        result.duration_seconds = Math.floor((Date.now() - startTime) / 1000);
        return result;
      } catch (e) {
        result.success = false;
        result.errors.push(e.message);
        result.duration_seconds = Math.floor((Date.now() - startTime) / 1000);
        return result;
      }
    }
    return new Promise((resolve, reject) => {
      let pendingEntries = 0;
      let ended = false;      // the zipfile emitted 'end' (all entries seen)
      let finished = false;   // the result was already resolved
      const seenNames = new Set();

      // Ensure restore directory exists
      if (!fs.existsSync(restoreDir)) {
        fs.mkdirSync(restoreDir, { recursive: true });
      }
      const restoreBase = path.resolve(restoreDir);

      const maybeFinish = () => {
        if (finished) return;
        // Finish only once enumeration is done AND every entry stream
        // has settled — pendingEntries===0 alone does not prove that
        // (unread entries have not incremented it yet).
        if (!ended || pendingEntries !== 0) return;
        finished = true;
        try { if (zipfileRef) zipfileRef.close(); } catch (e) {}
        result.errors = [...new Set(result.errors)];
        result.duration_seconds = Math.floor((Date.now() - startTime) / 1000);
        // A restore that restored nothing, or failed on any entry, is
        // a failure — the old code reported success whenever no hash
        // mismatched, even with 0 files and a list of errors. (A
        // restore that only skipped existing files still succeeded.)
        if (result.files_restored === 0 && result.files_skipped === 0 && result.errors.length === 0) {
          result.errors.push('Nothing to restore: the backup contains no files.');
        }
        result.success = (result.files_restored > 0 || result.files_skipped > 0) && result.errors.length === 0 && result.files_mismatched === 0;
        resolve(result);
      };
      // A zipfile-level error (bad entry name, corrupt central
      // directory mid-read) must not hang the restore: record it and
      // finish with what was restored so far.
      const failZip = (err) => {
        if (finished) return;
        result.errors.push(err && err.message ? err.message : String(err));
        ended = true;
        // Do NOT zero pendingEntries or close the zipfile here: an
        // entry whose stream is already open must be allowed to
        // settle (verify + rename) instead of being discarded — a
        // traversal entry later in the archive must not throw away a
        // good file that was already streaming. maybeFinish fires
        // once the in-flight entries settle; every opened stream
        // settles on its own (finish or error), so this cannot hang
        // the restore.
        maybeFinish();
      };

      let zipfileRef = null;
      yauzl.open(zipPath, { lazyEntries: true }, (err, zipfile) => {
        if (err) {
          result.success = false;
          result.errors.push(err.message);
          result.duration_seconds = Math.floor((Date.now() - startTime) / 1000);
          return resolve(result);
        }
        zipfileRef = zipfile;
        // Progress total: every entry in the central directory
        // (files and folders alike — folders settle instantly below,
        // so done reaches total exactly when the restore ends).
        prog.addTotal(zipfile.entryCount || 0);
        zipfile.on('error', failZip);
        zipfile.on('end', () => { ended = true; maybeFinish(); });

        zipfile.readEntry();

        zipfile.on('entry', (entry) => {
          zipfile.readEntry();

          // Directory entries: the DOS directory bit (0x10) lives in
          // the LOW byte of externalAttributes — the old check shifted
          // the Unix mode down and compared it with 0x10, so a real
          // `subdir/` was written as an empty FILE named `subdir`
          // and `subdir/a.txt` then failed with ENOTDIR. A trailing
          // slash is the reliable test (same as the TVB reader).
          if (entry.fileName.endsWith('/') || (entry.externalAttributes & 0x10) !== 0) {
            prog.bump(entry.fileName);
            return;
          }

          // Duplicate entry names: only the first copy is restored;
          // a second copy would silently overwrite it while both
          // were counted as restored.
          if (seenNames.has(entry.fileName)) {
            result.errors.push(`Duplicate entry skipped: ${entry.fileName}`);
            prog.bump(entry.fileName);
            return;
          }
          seenNames.add(entry.fileName);

          // Zip-slip guard (defence in depth — yauzl already rejects
          // '..', absolute and '\' names, but this is the check that
          // also catches a pre-existing symlink inside restoreDir).
          const entryPath = path.resolve(restoreBase, entry.fileName.replace(/\//g, path.sep));
          if (entryPath !== restoreBase && !entryPath.startsWith(restoreBase + path.sep)) {
            result.errors.push(`Skipped unsafe path: ${entry.fileName}`);
            prog.bump(entry.fileName);
            return;
          }

          pendingEntries++;

          // Create directories (an uncaught throw here used to crash
          // the whole process).
          const dirName = path.dirname(entryPath);
          try {
            if (!fs.existsSync(dirName)) fs.mkdirSync(dirName, { recursive: true });
          } catch (e) {
            result.errors.push(`Failed to create folder for ${entry.fileName}: ${e.message}`);
            pendingEntries--;
            prog.bump(entry.fileName);
            maybeFinish();
            return;
          }
          // A pre-existing symlink inside the restore folder could
          // redirect this write outside it — resolve the parent and
          // check the real location before writing.
          let writePath = entryPath;
          try {
            const realBase = fs.realpathSync(restoreBase);
            const realParent = fs.realpathSync(dirName);
            if (realParent !== realBase && !realParent.startsWith(realBase + path.sep)) {
              result.errors.push(`Skipped unsafe path: ${entry.fileName}`);
              pendingEntries--;
              prog.bump(entry.fileName);
              maybeFinish();
              return;
            }
            writePath = path.join(realParent, path.basename(entryPath));
          } catch (e) {
            result.errors.push(`Failed to create folder for ${entry.fileName}: ${e.message}`);
            pendingEntries--;
            prog.bump(entry.fileName);
            maybeFinish();
            return;
          }

          // Read the entry and stream it straight to disk — the old
          // code buffered every file's content in a Map until the
          // end, so a multi-GB restore held the whole backup in RAM.
          // The ZIP's stored CRC32 is the independent check: yauzl
          // does NOT verify it (verified: a flipped byte in a STORED
          // entry restores silently), so compute it while streaming
          // and compare with entry.crc32 at the end.
          zipfile.openReadStream(entry, (err, ReadStream) => {
            if (err) {
              result.errors.push(`Failed to open ${entry.fileName}: ${err.message}`);
              pendingEntries--;
              prog.bump(entry.fileName);
              maybeFinish();
              return;
            }

            // Write to a temp file in the same folder and rename over
            // the destination only after the CRC passes — a failed
            // restore must never destroy a good file that was already
            // at the destination.
            const tmpPath = tempPathFor(writePath);
            const ws = fs.createWriteStream(tmpPath);
            let crc = 0;
            let bytes = 0;
            let failed = false;
            const failEntry = (msg) => {
              if (failed) return;
              failed = true;
              try { ReadStream.destroy(); } catch (e) {}
              try { ws.destroy(); } catch (e) {}
              unlinkWithRetry(tmpPath);
              result.errors.push(msg);
              pendingEntries--;
              prog.bump(entry.fileName);
              maybeFinish();
            };
            // CRC through a Transform so backpressure is honoured
            // (a 'data' listener + pipe would buffer unboundedly).
            const crcStream = new Transform({
              transform(chunk, encoding, callback) {
                crc = crc32(chunk, crc);
                bytes += chunk.length;
                callback(null, chunk);
              }
            });
            crcStream.on('error', (e) => failEntry(`Read error for ${entry.fileName}: ${e.message}`));
            ReadStream.on('error', (e) => failEntry(`Read error for ${entry.fileName}: ${e.message}`));
            ws.on('error', (e) => failEntry(`Failed to write ${entry.fileName}: ${e.message}`));
            ws.on('finish', () => {
              if (failed) return;
              if ((crc >>> 0) !== (entry.crc32 >>> 0)) {
                unlinkWithRetry(tmpPath);
                result.errors.push(`CRC mismatch (corrupt data): ${entry.fileName}`);
                result.files_mismatched++;
              } else if (bytes !== entry.uncompressedSize) {
                unlinkWithRetry(tmpPath);
                result.errors.push(`Size mismatch (truncated data): ${entry.fileName}`);
                result.files_mismatched++;
              } else {
                // CRC and size passed: rename over the destination —
                // unless it already exists and overwrite is OFF, in
                // which case the good file there is left alone.
                if (skipIfExists(tmpPath, writePath, entry.fileName)) {
                  pendingEntries--;
                  prog.bump(entry.fileName);
                  maybeFinish();
                  return;
                }
                try { fs.renameSync(tmpPath, writePath); } catch (e) {
                  unlinkWithRetry(tmpPath);
                  result.errors.push(`Failed to write ${entry.fileName}: ${e.message}`);
                  pendingEntries--;
                  prog.bump(entry.fileName);
                  maybeFinish();
                  return;
                }
                if (opts.chainWritten) opts.chainWritten.add(path.resolve(writePath));
                result.files_restored++;
                result.files_verified++;
                result.total_bytes += bytes;
              }
              pendingEntries--;
              prog.bump(entry.fileName);
              maybeFinish();
            });
            ReadStream.pipe(crcStream).pipe(ws);
          });
        });
      });
    });
  }

  /**
   * Get ZIP file info (streaming)
   */
  async getZipInfo(zipPath, password) {
    // Plain-copy backup folder: list its files instead of opening a ZIP.
    if (zipPath && fs.existsSync(zipPath) && fs.statSync(zipPath).isDirectory()) {
      const entries = [];
      const walk = (dir) => {
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
          const full = path.join(dir, entry.name);
          if (path.relative(zipPath, full) === MANIFEST_NAME) continue; // integrity manifest: metadata, not a restorable file
          if (entry.isDirectory()) walk(full);
          else entries.push({ path: path.relative(zipPath, full), size: fs.statSync(full).size, isDir: false, encrypted: false });
        }
      };
      walk(zipPath);
      return entries;
    }
    // .tvb: the TVB inspector lists entries AND flags them encrypted,
    // so the restore wizard knows when to ask for a password. A
    // corrupt/truncated .tvb throws here — a clear error, never a
    // silent fallback to yauzl (which cannot read a .tvb at all).
    // Since v3 the index is encrypted: WITHOUT a password the
    // inspector returns no entry names at all (entries: []) and
    // indexEncrypted: true — the wizard then shows the password
    // field and reveals the names only after the password verifies
    // (it re-calls getZipInfo WITH the password). The layered flag
    // lives in the header, so it is known even without a password
    // and both password fields still appear up front for a layered
    // backup. A WRONG password throws here (TVB_AUTH_FAILED) — the
    // wizard treats that as "wrong password, no names", never as a
    // readable backup.
    if (zipPath && /\.tvb$/i.test(zipPath) && fs.existsSync(zipPath) && !fs.statSync(zipPath).isDirectory()) {
      const info = tvb.inspectTvb(zipPath, password);
      const entries = info.entries.map(function (e) {
        return { path: e.name.replace(/\//g, path.sep), size: e.size, isDir: false, encrypted: true };
      });
      // A layered .tvb's single entry is a whole ZIP, not a file —
      // the info card must not report "1 file" and the ZIP's size.
      // Carried as properties on the array so the return shape (an
      // array of entries) does not change for other callers; the
      // IPC handler forwards them as top-level fields (array
      // properties do not survive structured clone).
      entries.layered = !!info.layered;
      entries.indexEncrypted = !!info.indexEncrypted;
      return entries;
    }
    // Plain ZIP: yauzl lists the entries (no `encrypted` flag on
    // yauzl, but bit 0 of the general-purpose flag is the encryption
    // bit — a legacy encrypted ZIP still shows as encrypted so the
    // wizard asks for a password, even though only .tvb backups are
    // created anymore).
    return new Promise((resolve, reject) => {
      yauzl.open(zipPath, { lazyEntries: true }, (err, zipfile) => {
        if (err) return reject(err);

        const entries = [];

        zipfile.readEntry();

        zipfile.on('entry', (entry) => {
          zipfile.readEntry();

          // Same directory test as the restore path (trailing slash,
          // not the shifted Unix mode).
          if (!entry.fileName.endsWith('/')) {
            entries.push({
              path: entry.fileName.replace(/\//g, path.sep),
              size: entry.uncompressedSize,
              isDir: false,
              // yauzl does not expose an `encrypted` flag, but bit 0
              // of the general-purpose flag is the encryption bit.
              // Without it a Zip64 encrypted backup was listed as
              // unencrypted and the wizard never asked for a password.
              encrypted: (entry.generalPurposeBitFlag & 0x01) !== 0
            });
          }
        });

        zipfile.on('end', () => {
          try { zipfile.close(); } catch (e) {}
          resolve(entries);
        });
        zipfile.on('error', (e) => reject(e));
      });
    });
  }

  /**
   * Restore a single file to a specific location. When the file is
   * not in the picked artifact, the chain is searched backwards:
   * an unchanged file lives only in the base Full, not in the
   * incremental that was picked.
   */
  async restoreFile(zipPath, entryName, destPath, password, options) {
    const opts = restoreOptions(options);
    const chain = findBackupChain(zipPath);
    try {
      return await this._restoreFileSingle(zipPath, entryName, destPath, password, opts);
    } catch (e) {
      if (e.code !== 'ENTRY_NOT_FOUND' || !chain || chain.chain.length < 2) throw e;
      const earlier = chain.chain.slice(0, -1).reverse();
      for (const artifact of earlier) {
        try {
          return await this._restoreFileSingle(artifact, entryName, destPath, password, opts);
        } catch (e2) {
          if (e2.code !== 'ENTRY_NOT_FOUND') throw e2;
          // Not in this one either — keep looking backwards.
        }
      }
      throw e; // not in any artifact of the chain
    }
  }

  /**
   * Restore a single file from ONE artifact (ZIP or plain folder).
   * Rejects with code 'ENTRY_NOT_FOUND' when the file is not in
   * this artifact, so the chain wrapper above can keep looking.
   */
  async _restoreFileSingle(zipPath, entryName, destPath, password, options) {
    const opts = restoreOptions(options);
    // Overwrite OFF (default): an existing destination file is
    // skipped, never replaced — reported as { files: 0, skipped: 1 }.
    // Checked AFTER the entry verified, like the bulk path.
    function skippedResult(tmp) {
      if (!opts.overwrite && destIsFile(destPath)) {
        unlinkWithRetry(tmp);
        return { files: 0, skipped: 1 };
      }
      return null;
    }
    // Plain-copy backup folder: the entry is a plain file inside
    // it. (Single-file restore never supported folders before —
    // yauzl cannot open a directory — so this branch also fixes
    // that gap. The manifest check mirrors the bulk folder path.)
    if (zipPath && fs.existsSync(zipPath) && fs.statSync(zipPath).isDirectory()) {
      const rel = entryName.replace(/\\/g, '/');
      const src = path.join(zipPath, rel);
      if (rel === MANIFEST_NAME || rel.startsWith('../') || path.isAbsolute(rel) ||
          !fs.existsSync(src) || !fs.statSync(src).isFile()) {
        const e = new Error('Entry not found in backup: ' + entryName);
        e.code = 'ENTRY_NOT_FOUND';
        throw e;
      }
      const manifest = readManifest(zipPath, { metaDir: this.metaDir, jobKeyRaw: opts.jobKeyRaw });
      const dir = path.dirname(destPath);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      // Containment (same policy as the TVB single-file path and the
      // bulk restore): the destination is the restore folder + the
      // entry's path inside the backup, so the root is destPath with
      // the entry's path segments removed. A pre-existing symlink
      // (or Windows junction) in between must not redirect the write
      // outside that root — resolve the REAL parent and write
      // through it. (When the caller renames the file, the derived
      // root is wider than the real folder — the check then passes,
      // and the write still goes through the real parent.)
      let realDest = destPath;
      try {
        const parts = rel.split('/').filter(function (p) { return p && p !== '.'; });
        let root = destPath;
        for (let i = 0; i < parts.length; i++) root = path.dirname(root);
        const realRoot = fs.realpathSync(root);
        const realParent = fs.realpathSync(dir);
        if (realParent !== realRoot && !realParent.startsWith(realRoot + path.sep)) {
          throw new Error('Skipped unsafe path: ' + entryName);
        }
        realDest = path.join(realParent, path.basename(destPath));
      } catch (e) {
        if (/Skipped unsafe path/.test(e.message)) throw e;
        throw new Error('Failed to create folder for ' + entryName + ': ' + e.message);
      }
      const tmpPath = tempPathFor(realDest);
      const copied = await copyFileHashed(src, tmpPath);
      if (manifest) {
        const want = manifest.files[rel];
        if (!want || copied.hash !== want.sha256 || copied.size !== want.size) {
          unlinkWithRetry(tmpPath);
          throw new Error('Hash mismatch (corrupt backup file): ' + rel);
        }
      }
      const skipped = skippedResult(tmpPath);
      if (skipped) return skipped;
      // A failed rename must not leave the temp file behind:
      // remove it and report the error to the caller.
      try { fs.renameSync(tmpPath, realDest); } catch (e) {
        unlinkWithRetry(tmpPath);
        throw e;
      }
      return { files: 1 };
    }
    // TechVision-only encrypted backup (.tvb): decrypt the entry
    // directly with the TVB reader. A decrypt failure (wrong
    // password, tampered ciphertext) is reported as-is, never
    // retried through yauzl — which cannot decrypt and would either
    // fail confusingly or write garbage.
    if (zipPath && /\.tvb$/i.test(zipPath) && fs.existsSync(zipPath) && !fs.statSync(zipPath).isDirectory()) {
      // The password is passed so the index tag is verified BEFORE
      // the entry is trusted for a restore (a null password only
      // happens when the caller did not give one — the explicit
      // check below then refuses, before anything is written).
      const info = tvb.inspectTvb(zipPath, password);
      const wanted = entryName.replace(/\\/g, '/');
      if (!password) throw new Error('This backup is encrypted — a password is required to restore it.');
      // Layered backup (both passwords): the .tvb holds ONE entry —
      // a whole password-protected ZIP. Any entry other than the
      // ZIP itself lives INSIDE it: decrypt the ZIP to a temp file
      // and restore the entry from there. (The ZIP itself, asked
      // for by name, falls through to the direct path below — it
      // IS an entry of the .tvb.)
      if (info.layered && wanted !== tvb.TVB_LAYERED_ENTRY) {
        if (info.entries.length !== 1 || info.entries[0].name !== tvb.TVB_LAYERED_ENTRY) {
          throw new Error('This backup is damaged: a layered backup must hold exactly one archive entry.');
        }
        const innerDir = path.dirname(destPath);
        if (!fs.existsSync(innerDir)) fs.mkdirSync(innerDir, { recursive: true });
        const innerZip = path.join(innerDir, '.' + path.basename(zipPath, path.extname(zipPath)) + '-inner.zip');
        try {
          await tvb.decryptEntryToFile(zipPath, info.entries[0], password, innerZip);
          // The recursion cannot loop — innerZip is a .zip, never a
          // .tvb — and it routes to the encrypted-ZIP or plain-ZIP
          // single-file path below.
          return await this._restoreFileSingle(innerZip, entryName, destPath, opts.zipPassword, opts);
        } finally {
          unlinkWithRetry(innerZip);
        }
      }
      const hit = info.entries.find(function (e) { return e.name === wanted; });
      if (!hit) {
        const e = new Error('Entry not found in backup: ' + entryName);
        e.code = 'ENTRY_NOT_FOUND';
        throw e;
      }
      // The inspected entry already carries the full fields
      // (dataOffset, storedSize, iv, sha256, ...) — stream-decrypt
      // it straight into the temp file, never buffering the entry
      // (see tvb.js decryptEntryToFile).
      const dir = path.dirname(destPath);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      // Containment (same policy as the bulk restore): the
      // destination is the restore folder + the entry's path inside
      // the backup, so the root is destPath with the entry's path
      // segments removed. A pre-existing symlink (or Windows
      // junction) in between must not redirect the write outside
      // that root — resolve the REAL parent and write through it.
      // (When the caller renames the file, the derived root is
      // wider than the real folder — the check then passes, and
      // the write still goes through the real parent.)
      let realDest = destPath;
      try {
        const parts = wanted.split('/').filter(function (p) { return p && p !== '.'; });
        let root = destPath;
        for (let i = 0; i < parts.length; i++) root = path.dirname(root);
        const realRoot = fs.realpathSync(root);
        const realParent = fs.realpathSync(dir);
        if (realParent !== realRoot && !realParent.startsWith(realRoot + path.sep)) {
          throw new Error('Skipped unsafe path: ' + entryName);
        }
        realDest = path.join(realParent, path.basename(destPath));
      } catch (e) {
        if (/Skipped unsafe path/.test(e.message)) throw e;
        throw new Error('Failed to create folder for ' + entryName + ': ' + e.message);
      }
      // Write-then-rename (same rule as the plain path): a failed
      // write must not leave a partial file at the destination.
      const tmpPath = tempPathFor(realDest);
      try {
        await tvb.decryptEntryToFile(zipPath, hit, password, tmpPath);
        const skipped = skippedResult(tmpPath);
        if (skipped) return skipped;
        fs.renameSync(tmpPath, realDest);
      } catch (e) {
        unlinkWithRetry(tmpPath);
        throw e;
      }
      return { files: 1 };
    }
    // Password-protected ZIP (WinZip AES), single file: yauzl
    // cannot decrypt, so the ZIP-AES reader decrypts the entry
    // straight into the temp file. A wrong password fails before
    // any byte is written (the reader checks the password
    // verification value first), and the HMAC + CRC are checked
    // before the rename.
    let encInfo = null;
    try { encInfo = zipAes.inspectZip(zipPath); } catch (e) { encInfo = null; }
    if (encInfo && encInfo.encrypted) {
      const wanted = entryName.replace(/\\/g, '/');
      const hit = encInfo.entries.find(function (e) { return e.name === wanted; });
      if (!hit) {
        const e = new Error('Entry not found in backup: ' + entryName);
        e.code = 'ENTRY_NOT_FOUND';
        throw e;
      }
      if (!password) {
        throw new Error(ZIP_PASSWORD_REQUIRED + ': This backup is password-protected. Enter its ZIP password and try again.');
      }
      const dir = path.dirname(destPath);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      // Containment (same policy as the TVB single-file path and the
      // bulk restore): the destination is the restore folder + the
      // entry's path inside the backup, so the root is destPath with
      // the entry's path segments removed. A pre-existing symlink
      // (or Windows junction) in between must not redirect the write
      // outside that root — resolve the REAL parent and write
      // through it. (When the caller renames the file, the derived
      // root is wider than the real folder — the check then passes,
      // and the write still goes through the real parent.)
      let realDest = destPath;
      try {
        const parts = wanted.split('/').filter(function (p) { return p && p !== '.'; });
        let root = destPath;
        for (let i = 0; i < parts.length; i++) root = path.dirname(root);
        const realRoot = fs.realpathSync(root);
        const realParent = fs.realpathSync(dir);
        if (realParent !== realRoot && !realParent.startsWith(realRoot + path.sep)) {
          throw new Error('Skipped unsafe path: ' + entryName);
        }
        realDest = path.join(realParent, path.basename(destPath));
      } catch (e) {
        if (/Skipped unsafe path/.test(e.message)) throw e;
        throw new Error('Failed to create folder for ' + entryName + ': ' + e.message);
      }
      const tmpPath = tempPathFor(realDest);
      try {
        await zipAes.decryptEntryToFile(zipPath, hit, password, tmpPath);
        const skipped = skippedResult(tmpPath);
        if (skipped) return skipped;
        fs.renameSync(tmpPath, realDest);
      } catch (e) {
        unlinkWithRetry(tmpPath);
        throw e;
      }
      return { files: 1 };
    }
    return new Promise((resolve, reject) => {
      let settled = false;
      let zipfileRef = null;
      const done = (err, value) => {
        if (settled) return;
        settled = true;
        try { if (zipfileRef) zipfileRef.close(); } catch (e) {}
        if (err) reject(err);
        else resolve(value);
      };
      yauzl.open(zipPath, { lazyEntries: true }, (err, zipfile) => {
        if (err) return done(err);
        zipfileRef = zipfile;
        let found = false;
        zipfile.on('error', (e) => done(e));
        zipfile.on('end', () => {
          if (!found) {
            const e = new Error('Entry not found in backup: ' + entryName);
            e.code = 'ENTRY_NOT_FOUND';
            done(e);
          }
        });
        zipfile.readEntry();

        zipfile.on('entry', (entry) => {
          zipfile.readEntry();

          if (entry.fileName === entryName.replace(/\\/g, '/')) {
            found = true;
            zipfile.openReadStream(entry, (err, ReadStream) => {
              if (err) return done(err);

              const dir = path.dirname(destPath);
              try {
                if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
              } catch (e) { return done(e); }

              // Containment (same policy as the TVB single-file path
              // and the bulk restore): the destination is the restore
              // folder + the entry's path inside the backup, so the
              // root is destPath with the entry's path segments
              // removed. A pre-existing symlink (or Windows junction)
              // in between must not redirect the write outside that
              // root — resolve the REAL parent and write through it.
              // (When the caller renames the file, the derived root
              // is wider than the real folder — the check then
              // passes, and the write still goes through the real
              // parent.)
              const wanted = entry.fileName;
              let realDest = destPath;
              try {
                const parts = wanted.split('/').filter(function (p) { return p && p !== '.'; });
                let root = destPath;
                for (let i = 0; i < parts.length; i++) root = path.dirname(root);
                const realRoot = fs.realpathSync(root);
                const realParent = fs.realpathSync(dir);
                if (realParent !== realRoot && !realParent.startsWith(realRoot + path.sep)) {
                  try { ReadStream.destroy(); } catch (e2) {}
                  return done(new Error('Skipped unsafe path: ' + entry.fileName));
                }
                realDest = path.join(realParent, path.basename(destPath));
              } catch (e) {
                try { ReadStream.destroy(); } catch (e2) {}
                if (/Skipped unsafe path/.test(e.message)) return done(e);
                return done(new Error('Failed to create folder for ' + entry.fileName + ': ' + e.message));
              }

              // Stream through a CRC check into a temp file and rename
              // over the destination only when the CRC (and size)
              // match: the old code piped straight to the destination
              // and reported success on 'finish' with no check at
              // all, so a corrupt entry was restored as if it were
              // good — and a good file at the destination was
              // overwritten with corrupt bytes.
              const tmpPath = tempPathFor(realDest);
              const file = fs.createWriteStream(tmpPath);
              let crc = 0;
              let bytes = 0;
              let settled2 = false;
              const fail = (e) => {
                if (settled2) return;
                settled2 = true;
                try { ReadStream.destroy(); } catch (e2) {}
                try { file.destroy(); } catch (e2) {}
                unlinkWithRetry(tmpPath);
                done(e);
              };
              const crcStream = new Transform({
                transform(chunk, encoding, callback) {
                  crc = crc32(chunk, crc);
                  bytes += chunk.length;
                  callback(null, chunk);
                }
              });
              crcStream.on('error', fail);
              ReadStream.on('error', fail);
              file.on('error', fail);
              file.on('finish', () => {
                if (settled2) return;
                settled2 = true;
                if ((crc >>> 0) !== (entry.crc32 >>> 0)) {
                  unlinkWithRetry(tmpPath);
                  return done(new Error(`CRC mismatch (corrupt data): ${entry.fileName}`));
                }
                if (bytes !== entry.uncompressedSize) {
                  unlinkWithRetry(tmpPath);
                  return done(new Error(`Size mismatch (truncated data): ${entry.fileName}`));
                }
                // Verified: rename over the destination — unless it
                // already exists and overwrite is OFF.
                if (!opts.overwrite && destIsFile(destPath)) {
                  unlinkWithRetry(tmpPath);
                  return done(null, { files: 0, skipped: 1 });
                }
                try { fs.renameSync(tmpPath, realDest); } catch (e) {
                  unlinkWithRetry(tmpPath);
                  return done(e);
                }
                done(null, { files: 1 });
              });
              ReadStream.pipe(crcStream).pipe(file);
            });
          }
        });
      });
    });
  }
}

module.exports = {
  RestoreEngine,
  RestoreResult,
  findBackupChain,
  unlinkWithRetry,
  // Exported for probes / the verifier: the manifest lookup and the
  // key helpers must agree with src/techvision-core.js.
  readManifest,
  parseArtifactName,
  jobKeyFor,
  destHashFor,
  manifestFileName
};
