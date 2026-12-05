/**
 * TechVision.Core - Backup Engine for Node.js
 * Ported from Python implementation
 */

const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const archiver = require('archiver');
// TechVision-only encrypted backups (.tvb): AES-256-GCM + scrypt,
// per-file encryption in a proprietary container (see src/tvb.js).
// No outside program can open a .tvb — that is the point.
// The ZIP-password layer is a SEPARATE, independent password: a job
// with a ZIP password writes a normal WinZip AES ZIP (which 7-Zip
// CAN open with the password) — either on its own, or encrypted
// inside the .tvb when the job ALSO has an encryption password
// (layered: the ZIP streams into the .tvb as one 'archive.zip'
// entry). The 'zip-encrypted' archiver format is registered once
// at load; if the optional plugin is missing, a ZIP password is
// refused with a clear error instead of silently writing an
// unprotected ZIP (see createArchive).
let zipEncryptedAvailable = false;
try {
  archiver.registerFormat('zip-encrypted', require('archiver-zip-encrypted'));
  zipEncryptedAvailable = true;
} catch (e) { /* optional plugin missing — createArchive reports it */ }
const tvb = require('./tvb.js');
const { EventEmitter } = require('events');
const { Transform } = require('stream');

/**
 * Job Configuration Class
 */
function normalizePathValue(value) {
  // Accept a plain string ("C:\\..."), an object { path: "C:\\..." },
  // or nothing. The job wizard saves flat strings, the engine used to
  // expect { path } objects — normalize both shapes here so a string
  // source/destination can never silently become undefined.
  if (typeof value === 'string') return { path: value };
  if (value && typeof value === 'object') return value;
  return { path: '' };
}

class JobConfig {
  constructor(data = {}) {
    // The job's stable id (main.js template id, e.g. `job-<ms>-<rand>`),
    // when the caller has one. The engine uses it (not the name) to
    // key the per-job metadata in the meta dir, so a rename does not
    // orphan the state. Null for ad-hoc runs — the name is the key
    // then. Never a password; never written to a job file by toJson.
    this.id = typeof data.id === 'string' ? data.id : null;
    this.name = data.name || 'DefaultJob';
    this.source = normalizePathValue(data.source || data.sourcePath || data.sourceDirectory);
    this.destination = normalizePathValue(data.destination || data.destPath || data.destinationDirectory || data.dest);
    // The job wizard saves include patterns at the top level
    // (includePatterns: ["*.txt"]), not under source.include.
    if (Array.isArray(data.includePatterns) && data.includePatterns.length && !this.source.include) {
      this.source.include = data.includePatterns;
    }
    if (Array.isArray(data.excludePatterns) && data.excludePatterns.length && !this.source.exclude) {
      this.source.exclude = data.excludePatterns;
    }
    this.schedule = data.schedule || { enabled: false };
    // Compression: the wizard saves `compress` (boolean) and/or
    // `compression` ('none' | 'standard' | 'advanced'). The engine used
    // to ignore both and always used zlib level 9, so "no compression"
    // still produced a compressed ZIP. Honour the setting here.
    if (typeof data.compression === 'string') {
      this.compression = data.compression;
    } else if (data.options && typeof data.options.compression === 'string') {
      this.compression = data.options.compression;
    } else if (data.compress === false) {
      this.compression = 'none';
    } else {
      this.compression = 'standard';
    }
    this.options = data.options || {};
    // Encryption is INDEPENDENT of compression: encrypt only (stored)
    // or compression + encryption — both make a .tvb file (see
    // src/tvb.js), never a ZIP. `encryptionEnabled` is a job setting
    // and may be saved; `encryptionPassword` is runtime-only and must
    // NEVER be written to a job file or history — the vault holds it
    // encrypted, main.js strips it before any save.
    this.encryptionEnabled = data.encryptionEnabled === true ||
      (data.encryption && data.encryption.enabled === true);
    this.encryptionPassword = typeof data.encryptionPassword === 'string' ? data.encryptionPassword :
      (data.encryption && typeof data.encryption.password === 'string' ? data.encryption.password : null);
    // The ZIP password is a SECOND, INDEPENDENT password (WinZip
    // AES — 7-Zip can open such a ZIP). It is set in the wizard's
    // Options step and never sets, or is set by, the encryption
    // password. Same runtime-only rule as the encryption password:
    // never written to a job file or history, the vault holds it.
    this.zipPasswordEnabled = data.zipPasswordEnabled === true;
    this.zipPassword = typeof data.zipPassword === 'string' ? data.zipPassword : null;
  }

  static fromJson(filePath) {
    const content = fs.readFileSync(filePath, 'utf-8');
    const data = JSON.parse(content);
    return new JobConfig(data);
  }

  toJson() {
    return JSON.stringify({
      name: this.name,
      source: this.source,
      destination: this.destination,
      schedule: this.schedule,
      compression: this.compression,
      encryptionEnabled: this.encryptionEnabled,
      options: this.options
    }, null, 2);
  }

  /**
   * archiver options for the configured compression.
   * 'none' = store entries uncompressed (zlib level 0),
   * 'standard' = deflate level 6, 'advanced' = deflate level 9.
   */
  getArchiveOptions() {
    if (this.compression === 'none') return { zlib: { level: 0 } };
    if (this.compression === 'advanced') return { zlib: { level: 9 } };
    return { zlib: { level: 6 } };
  }

  /**
   * Build the archiver for this job. With a ZIP password the ZIP is
   * WinZip AES-256 (archiver-zip-encrypted) — a normal ZIP any
   * archiver can open with the password; without one it is a plain
   * 'zip'. The .tvb encryption never goes through archiver: an
   * encrypted job writes a .tvb file with the TVB writer (see
   * run_full_backup / run_incremental_backup), and a layered job
   * (both passwords) streams this archiver into the TVB writer as
   * one 'archive.zip' entry.
   */
  createArchive() {
    if (this.zipPasswordEnabled && this.zipPassword) {
      if (!zipEncryptedAvailable) {
        throw new Error('ZIP password is set but the WinZip AES plugin (archiver-zip-encrypted) is not installed — run npm install and try again.');
      }
      return archiver('zip-encrypted', Object.assign({}, this.getArchiveOptions(), { encryptionMethod: 'aes256', password: this.zipPassword }));
    }
    return archiver('zip', this.getArchiveOptions());
  }

  /**
   * Get include patterns (minimum 1 char)
   */
  getIncludePatterns() {
    const patterns = this.source && this.source.include;
    if (!Array.isArray(patterns) || patterns.length === 0) {
      return ['*.*'];
    }
    const clean = patterns.filter((p) => typeof p === 'string' && p.length > 0);
    // A list that filters down to nothing (['', 123]) used to match
    // NO file at all — treat it as "no filter", like an empty list.
    return clean.length ? clean : ['*.*'];
  }

  /**
   * Get exclude patterns
   */
  getExcludePatterns() {
    if (!this.source.exclude) {
      return [];
    }
    // Same filter as include patterns: a non-string entry (e.g. a
    // number from a hand-edited job file) used to throw TypeError
    // inside shouldExclude and fail EVERY file in the run.
    if (!Array.isArray(this.source.exclude)) return [];
    return this.source.exclude.filter((p) => typeof p === 'string' && p.length > 0);
  }

  /**
   * Match one pattern against a file. Patterns are case-insensitive
   * (Windows paths are): `*.txt` matches the extension, `report.pdf`
   * matches that exact file name, and a bare word like `temp` matches
   * any file under a folder of that name (or a file of that name).
   */
  _matchPattern(filePath, pattern) {
    const p = String(pattern).toLowerCase();
    if (p === '*' || p === '*.*') return true;
    const fileName = path.basename(filePath).toLowerCase();
    const rel = path.relative(
      (this.source && this.source.path) || '', filePath).replace(/\\/g, '/').toLowerCase();
    if (p.indexOf('*') !== -1) {
      // `*.ext` — extension match; anything else with a `*` is a
      // simple "ends with the part after the star" match.
      if (p.startsWith('*')) return fileName.endsWith(p.substring(1));
      return fileName.indexOf(p.replace(/\*/g, '')) !== -1;
    }
    if (p.indexOf('/') !== -1) return rel === p || rel.endsWith('/' + p);
    if (fileName === p) return true;
    // Bare word: a folder segment of that name anywhere in the path.
    return rel.split('/').indexOf(p) !== -1;
  }

  /**
   * Check if path should be included
   */
  shouldInclude(filePath) {
    const patterns = this.getIncludePatterns();
    for (const pattern of patterns) {
      if (this._matchPattern(filePath, pattern)) return true;
    }
    return false;
  }

  /**
   * Check if path should be excluded
   */
  shouldExclude(filePath) {
    const patterns = this.getExcludePatterns();
    for (const pattern of patterns) {
      if (this._matchPattern(filePath, pattern)) return true;
    }
    return false;
  }
}

/**
 * Backup Result Class
 *
 * VSS (Volume Shadow Copy) IS implemented (2026-11-29): when a file
 * is locked, the engine retries it from a shadow copy of its volume
 * (see src/vss.js). When VSS cannot run — not Windows, not elevated
 * on a scheduled run, UAC declined, any VSS error — the run falls
 * back to the old behaviour and the file is skipped with
 * SKIPPED-LOCKED. vss_files_copied counts the files the shadow copy
 * saved; vss_status says whether VSS was used, unneeded, or fell
 * back (with the reason).
 */
class BackupResult extends EventEmitter {
  constructor() {
    super();
    this.success = false;
    this.cancelled = false; // stopped by the user — not a failure
    this.files_backed_up = 0;
    this.files_skipped = 0;
    this.files_failed = 0;
    this.locked_files_skipped = 0;  // Files skipped due to being locked (EACCES)
    this.total_bytes = 0;
    this.duration_seconds = 0;
    this.backup_path = '';  // Path to the created ZIP file or plain-copy folder
    this.backup_format = 'zip'; // 'zip', 'folder' (plain copy, same files) or 'tvb' (TechVision-only encrypted)
    this.log_file = '';
    this.error_messages = [];
    this.timestamp = new Date().toISOString();
    this.vss_files_copied = 0;   // locked files copied via a shadow copy
    this.vss_snapshot_seconds = 0; // time spent creating shadow copies
    this.vss_status = '';        // 'used' | 'not-needed' | 'fallback: <reason>'
  }
}

/**
 * Backup State Class
 */
class BackupState {
  constructor(stateFile) {
    this.stateFile = stateFile;
    this.state = this.load();
  }

  load() {
    try {
      if (fs.existsSync(this.stateFile)) {
        const content = fs.readFileSync(this.stateFile, 'utf-8');
        return JSON.parse(content);
      }
    } catch (e) {
      console.error('Error loading backup state:', e.message);
    }
    return {};
  }

  save() {
    const dir = path.dirname(this.stateFile);
    // Atomic write: a torn .backup_state.json (crash / disk full
    // mid-write) used to load as {} and silently re-back up everything
    // — or worse, lose the record of what was backed up. Write to a
    // temp file in the same folder and rename over it.
    const tmp = this.stateFile + '.tmp-' + process.pid;
    try {
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2));
      fs.renameSync(tmp, this.stateFile);
      return true;
    } catch (e) {
      // Retry the remove: destroy() closes the fd asynchronously, so a
      // single unlinkSync() in the same tick can fail EPERM on Windows
      // while the handle is still open (see tvb.unlinkWithRetry).
      tvb.unlinkWithRetry(tmp);
      // The state is advisory (a stale state only costs a re-backup),
      // so a failed save must never fail the backup itself.
      console.error('Error saving backup state:', e.message);
      return false;
    }
  }

  get(filePath) {
    const relative = path.relative(this.getBaseDir(), filePath).replace(/\\/g, '/');
    return this.state[relative];
  }

  set(filePath, info) {
    const relative = path.relative(this.getBaseDir(), filePath).replace(/\\/g, '/');
    if (relative === '__meta__') return; // metadata key, never a file
    this.state[relative] = info;
  }

  getBaseDir() {
    // Metadata lives under __meta__ now: a real source file literally
    // named __base_dir__ used to collide with the old flat key and
    // turn getBaseDir() into a file-info object (TypeError on the next
    // run). Old state files still have the flat key — read it as a
    // fallback.
    const meta = this.state['__meta__'];
    if (meta && typeof meta === 'object' && typeof meta.baseDir === 'string') return meta.baseDir;
    if (typeof this.state['__base_dir__'] === 'string') return this.state['__base_dir__'];
    return process.cwd();
  }

  setBaseDir(dir) {
    this.state['__meta__'] = { baseDir: dir };
    // Remove the LEGACY flat metadata key — but only when it is a
    // string. A real source file literally named __base_dir__ stores
    // its file info under that key; deleting it unconditionally made
    // every incremental re-back that file up forever.
    if (typeof this.state['__base_dir__'] === 'string') delete this.state['__base_dir__'];
  }
}

/**
 * Thrown (internally) when the user stops a running backup. The run
 * methods catch it, delete the partial artifact and return a result
 * with cancelled:true — it never escapes to main.js as a throw.
 */
class BackupCancelled extends Error {
  constructor() {
    super('Backup stopped by user');
    this.code = 'BACKUP_CANCELLED';
  }
}

/**
 * Source-based artifact naming (2026-12-02). Run artifacts are named
 * after the SOURCE folder, never the job and never a default name.
 */
const RESERVED_WINDOWS_NAMES = /^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i;

function sanitizeArtifactBase(raw) {
  return String(raw || '').replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^\.+$/, '_');
}

// Derive the run-artifact base name from the (realpath-resolved)
// source: a folder source keeps its folder name; a single-file source
// keeps the file name WITHOUT its extension (the artifact format adds
// its own extension). Same sanitization as the job-named backup
// folder, plus: trailing dots/spaces trimmed, reserved Windows device
// names (CON, PRN, AUX, NUL, COM1-9, LPT1-9 — checked on the stem
// before the first dot) prefixed with '_', truncated to 80 chars.
// Falls back to `fallback` (the job name) when nothing is left.
function deriveSourceBaseName(resolvedSource, fallback) {
  let raw = '';
  try {
    if (fs.statSync(resolvedSource).isFile()) raw = path.parse(resolvedSource).name;
    else raw = path.basename(resolvedSource);
  } catch (e) {
    raw = path.basename(String(resolvedSource || ''));
  }
  let name = sanitizeArtifactBase(raw).replace(/[.\s]+$/, '');
  const stem = name.split('.')[0];
  if (RESERVED_WINDOWS_NAMES.test(stem)) name = '_' + name;
  if (name.length > 80) name = name.slice(0, 80).replace(/[.\s]+$/, '');
  return name || fallback;
}

// Meta-dir keying (2026-12-02): the backup state and the per-run
// manifests live under <userData>/.techvision/backup-meta/ (see the
// constructor), keyed per job and per destination. The state describes
// what is in ONE destination — keyed by job + a short hash of the
// resolved destination path, so changing the destination never reuses
// a stale state (the next run copies everything once, then
// incremental resumes). The manifest is per run artifact: job +
// destination + artifact base name. The raw key (job id, else job
// name) is sanitized, truncated, and suffixed with a short hash of
// the raw value, so two jobs that sanitize alike still get different
// files. KEEP IN SYNC with the copies in src/restore.js — restore
// looks these files up by the same names.
// Source hash (2026-12-02, security LOW fix): the state key and the
// plain-copy stable folder ALSO carry a short hash of the RESOLVED
// source path. Two different folders that sanitize to the same name
// ("My Docs" vs "My_Docs") must never share one folder, one state,
// or one manifest — a key-only change would still mix old + new
// files in the same folder. The human-readable source name stays
// first, hash suffix after it (same style as the keys above).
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
function sourceHashFor(sourcePath) {
  let resolved = String(sourcePath || '');
  if (resolved) {
    try { resolved = fs.realpathSync(resolved); } catch (e) { resolved = path.resolve(resolved); }
  }
  return crypto.createHash('sha256').update(resolved, 'utf8').digest('hex').slice(0, 8);
}
function manifestFileName(jobKey, destHash, artifactBase) {
  return jobKey + '_' + destHash + '_' + artifactBase + '.json';
}

/**
 * Backup Engine Class
 */
class BackupEngine {
  constructor(jobConfig, logger = null, options = {}) {
    // main.js passes the raw job object from the renderer, not a
    // JobConfig instance — normalize it here so shouldInclude /
    // shouldExclude and source.path / destination.path always exist.
    this.jobConfig = jobConfig instanceof JobConfig ? jobConfig : new JobConfig(jobConfig || {});
    this.logger = logger;
    // Stop support (one flag per engine — a fresh engine is created
    // for every run, so the flag starts false and is never reused):
    // requestCancel() sets it; the run loops and the finalize race
    // check it. _activeStreams is the stream of the file currently
    // being read (gate / plain copy), _activeArchive/_activeOutput
    // are the ZIP being written, _activeTvb is the .tvb writer —
    // requestCancel() tears all of them down so a stop lands
    // promptly, not just between files.
    this._cancelRequested = false;
    this._cancelWait = null;
    this._cancelResolve = null;
    this._activeStreams = null;
    this._activeArchive = null;
    this._activeOutput = null;
    this._activeTvb = null;
    // VSS (2026-11-29): the shadow-copy provider, set by main.js
    // (createVssProvider({ interactive })) — null in tests / when
    // the caller does not wire one in, which means "VSS off, skip
    // locked files as before". The engine never creates a provider
    // itself: main.js decides interactive vs. scheduled.
    this.vssProvider = null;
    // Per-run VSS bookkeeping (reset by each run method before the
    // file loop): files rescued from a shadow copy, seconds spent
    // creating snapshots, and whether the fallback reason was
    // already logged once (the provider's reason must not spam the
    // log once per locked file).
    this._vssFilesCopied = 0;
    this._vssSnapshotSeconds = 0;
    this._vssFallbackLogged = false;
    this._vssVolumesLogged = new Set();
    const destPath = (this.jobConfig.destination && this.jobConfig.destination.path) || '';
    this.logsDir = destPath ? path.join(destPath, 'logs') : './logs';
    this.backupDir = destPath || './backup';
    // The backup folder is named after the job: sanitize it, because
    // a job literally named ".." used to make the backup folder the
    // PARENT of the destination (and "." the destination itself).
    this.backupName = String(this.jobConfig.name || 'job')
      .replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^\.+$/, '_') || 'job';
    // Backup metadata lives OUTSIDE the backup output folder
    // (2026-12-02): the backup folder holds only the user's files —
    // no .backup_state.json, no .techvision-manifest.json. The state
    // (per job + destination) and the per-run manifests live under
    // <userData>/.techvision/backup-meta/, passed in by main.js
    // (app.getPath('userData')). Direct engine use (tests, probes)
    // falls back to ~/.techvision/backup-meta. The files are created
    // lazily by BackupState.save() / the manifest writer — never
    // here in the constructor.
    const metaOpts = options || {};
    this.metaDir = metaOpts.metaDir || metaOpts.backupMetaDir || path.join(os.homedir(), '.techvision', 'backup-meta');
    this.jobKey = jobKeyFor((this.jobConfig && this.jobConfig.id) || this.jobConfig.name || 'job');
    this._destHash = destHashFor(destPath);
    // Source hash (2026-12-02, security LOW fix): the state is keyed
    // job + destination + SOURCE, so changing a job's source to a
    // different folder that sanitizes to the same name starts fresh
    // (copies everything once) instead of reusing the old source's
    // state. Same resolved path the run methods realpath below.
    const _srcPath = (this.jobConfig.source && this.jobConfig.source.path) || '';
    this._sourceHash = sourceHashFor(_srcPath);
    this.stateFile = path.join(this.metaDir, 'state', this.jobKey + '_' + this._destHash + '_' + this._sourceHash + '.json');
    this._collectErrors = [];

    // Setup must not throw out of the constructor: a destination that
    // is an existing file, read-only, or on a disconnected drive used
    // to crash the IPC handler with no history record. Record the
    // failure and let the run methods return it as a failed result.
    this._initError = null;
    if (!destPath) {
      // No destination at all: the run methods report "no destination"
      // — but the constructor used to mkdir ./backup (and ./logs) in
      // the working directory first, so a job with an empty destination
      // "succeeded" into <cwd>/backup with no warning. Create nothing.
      this._initError = new Error('No destination folder is set for this job.');
    } else {
      try {
        if (!fs.existsSync(this.logsDir)) {
          fs.mkdirSync(this.logsDir, { recursive: true });
        }
        if (!fs.existsSync(this.backupDir)) {
          fs.mkdirSync(this.backupDir, { recursive: true });
        }
      } catch (e) {
        this._initError = e;
      }
    }
  }

  /**
   * Stop this run. Synchronous and prompt: it only sets the flag and
   * tears down the live streams — the run's own awaits then unwind
   * through the cancel checks (per-file loop, finalize race) and the
   * outer catch deletes the partial artifact and returns
   * { cancelled: true }. Safe to call when no run is active (a fresh
   * engine just records the flag). Mid-file: destroying the active
   * read stream with a BackupCancelled error settles the gate /
   * plain-copy await at once; a stream already handed to archiver is
   * stopped by archive.abort() instead, and a .tvb writer is stopped
   * by its destroy(); the finalize race (which also listens on the
   * cancel waiter) plus the post-race flag check end the run even if
   * the archive never reports the abort.
   */
  requestCancel() {
    this._cancelRequested = true;
    if (typeof this._cancelResolve === 'function') { try { this._cancelResolve(); } catch (e) {} }
    const streams = this._activeStreams;
    this._activeStreams = null;
    if (streams) {
      const err = new BackupCancelled();
      try { if (streams.rs) streams.rs.destroy(err); } catch (e) {}
      try { if (streams.tee) streams.tee.destroy(err); } catch (e) {}
      try { if (streams.ws) streams.ws.destroy(); } catch (e) {}
    }
    try { if (this._activeArchive && typeof this._activeArchive.abort === 'function') this._activeArchive.abort(); } catch (e) {}
    try { if (this._activeOutput) this._activeOutput.destroy(); } catch (e) {}
    try { if (this._activeTvb && typeof this._activeTvb.destroy === 'function') this._activeTvb.destroy(); } catch (e) {}
  }

  /**
   * Real progress reporting for the UI. main.js sets engine.onProgress
   * to forward these to the window; scheduled runs leave it unset
   * (no-op). Payload: { pct, phase, filesDone, filesTotal, bytesDone,
   * bytesTotal, currentFile }. Only emits when the rounded percent
   * moves, so the IPC channel is not flooded on many-small-file jobs.
   * Never goes backwards and never reaches 100 — the caller sets 100
   * when the IPC reply arrives.
   */
  _emitProgress(pct, phase, currentFile, filesDone, filesTotal, bytesDone, bytesTotal) {
    if (typeof this.onProgress !== 'function') return;
    const p = Math.max(0, Math.min(99, Math.round(pct * 10) / 10));
    if (p <= this._lastProgressPct) return;
    this._lastProgressPct = p;
    try {
      this.onProgress({ pct: p, phase, currentFile: currentFile || '', filesDone, filesTotal, bytesDone, bytesTotal });
    } catch (e) { /* progress is best-effort */ }
  }

  /**
   * VSS helpers (2026-11-29, Backup review item 5).
   *
   * The engine is lazy about shadow copies: a snapshot is created
   * only when a file is actually found locked, and only for that
   * file's volume (the provider caches one snapshot per volume for
   * the run). A run with no locked files never touches VSS at all —
   * that is what keeps Mohamed's 11.2 GB / 2:16 baseline intact.
   * _vssSnapshotFor() returns { path, root, volume } for the file
   * inside the snapshot, or null when VSS cannot help — the caller
   * then falls back to skipping the file, exactly as before.
   * _releaseVss() deletes every snapshot created in this run and
   * fills in the result's VSS fields; it runs from the run methods'
   * `finally`, so cleanup happens on success, failure, and cancel.
   */
  _isLockedError(err) {
    return !!err && (err.code === 'EACCES' || err.code === 'EPERM' || err.code === 'EBUSY');
  }

  _resetVssRunState() {
    this._vssFilesCopied = 0;
    this._vssSnapshotSeconds = 0;
    this._vssFallbackLogged = false;
    this._vssVolumesLogged = new Set();
  }

  async _vssSnapshotFor(livePath) {
    const provider = this.vssProvider;
    if (!provider || typeof provider.snapshotPathFor !== 'function') return null;
    const t0 = Date.now();
    let snap = null;
    try { snap = await provider.snapshotPathFor(livePath); } catch (e) { snap = null; }
    if (!snap) {
      // One plain line per run, not one per locked file: the reason
      // (not Windows / not elevated / UAC declined / VSS error) is
      // the same for every file in the run.
      if (!this._vssFallbackLogged) {
        this._vssFallbackLogged = true;
        const why = (provider.lastError || 'VSS is unavailable.').replace(/\.?\s*$/, '');
        this.log('warn', `VSS unavailable: ${why}. Locked files will be skipped (today's behaviour).`);
      }
      return null;
    }
    const secs = (Date.now() - t0) / 1000;
    this._vssSnapshotSeconds += secs;
    if (typeof provider.snapshotSeconds === 'number') this._vssSnapshotSeconds = provider.snapshotSeconds;
    if (!this._vssVolumesLogged.has(snap.volume)) {
      this._vssVolumesLogged.add(snap.volume);
      this.log('info', `VSS: shadow copy ready for volume ${snap.volume} — locked files will be read from the snapshot.`);
    }
    return snap;
  }

  // Point one locked file's read at its snapshot copy. `state` is
  // the loop's mutable per-file state ({ readPath, readBase, stats,
  // vssRetried }); returns true when the retry may proceed. The
  // snapshot's own stat replaces the live stat, so the size/mtime
  // recorded in the ZIP / .tvb index describe the bytes that were
  // actually read — a locked file that is still growing (a mailbox,
  // a database) can otherwise disagree with its live stat.
  async _applyVssRetry(livePath, state) {
    const snap = await this._vssSnapshotFor(livePath);
    if (!snap) return false;
    state.readPath = snap.path;
    // readBase must follow the file INTO the snapshot: it is the
    // snapshot's copy of the source folder, not the snapshot root
    // itself — the root is the whole volume, so using it made plain
    // copies land under <volume-relative-path>/... instead of the
    // source-relative path (found by the CDP end-to-end trial:
    // sub/locked.bin landed at plain/src/sub/locked.bin). The
    // provider maps any live path on the volume into the snapshot;
    // fall back to the snapshot root for providers without the
    // mapping (none shipped — every provider offers mapPath).
    state.readBase = (typeof snap.mapPath === 'function') ? snap.mapPath(state.readBase) : snap.root;
    state.vssRetried = true;
    try { const s = fs.statSync(snap.path); if (s) state.stats = s; } catch (e) {}
    return true;
  }

  async _releaseVss(result) {
    if (result) {
      result.vss_files_copied = this._vssFilesCopied;
      result.vss_snapshot_seconds = Math.round(this._vssSnapshotSeconds * 100) / 100;
      if (this._vssFilesCopied > 0) result.vss_status = 'used';
      else if (this._vssFallbackLogged) result.vss_status = 'fallback: ' + (this.vssProvider && this.vssProvider.lastError ? this.vssProvider.lastError : 'VSS unavailable.');
      else result.vss_status = 'not-needed';
    }
    const provider = this.vssProvider;
    if (!provider || typeof provider.releaseAll !== 'function') return;
    try {
      const rel = await provider.releaseAll();
      if (provider.snapshotsCreated > 0) {
        if (rel.released > 0) this.log('info', `VSS: ${rel.released} shadow copy(ies) deleted at end of run.`);
        if (rel.pending > 0) this.log('warn', `VSS: ${rel.pending} shadow-copy deletion(s) unconfirmed — the helper deletes them when it notices the run ended.`);
        if (rel.errors && rel.errors.length) for (const e of rel.errors) this.log('warn', 'VSS cleanup: ' + e);
      }
    } catch (e) {
      this.log('warn', `VSS cleanup failed: ${e.message} — the helper still deletes its shadow copies when it notices the app process ended.`);
    }
  }

  /**
   * Calculate SHA-256 hash of a file
   */
  calculateHash(filePath) {
    return new Promise((resolve, reject) => {
      const hash = crypto.createHash('sha256');
      const stream = fs.createReadStream(filePath);
      
      stream.on('data', data => hash.update(data));
      stream.on('end', () => {
        resolve(hash.digest('hex'));
      });
      stream.on('error', reject);
    });
  }

  /**
   * Get file info (size, mtime, hash)
   */
  async getFileInfo(filePath) {
    const stats = fs.statSync(filePath);
    const hash = await this.calculateHash(filePath);
    
    return {
      path: filePath,
      size: stats.size,
      mtime: stats.mtimeMs,
      hash: hash
    };
  }

  /**
   * Copy one file into a plain-copy backup folder, keeping the same
   * relative path it had in the source. Used when compression is 'none':
   * the user wants the backup to be the same files, not a ZIP.
   * Streamed (not copyFileSync) so a single huge file reports progress
   * per chunk through onProgress(chunkBytes) instead of jumping 0→100.
   * Resolves { dest, hash, size }: the SHA-256 is computed from the
   * very bytes that were written, so the state file and the integrity
   * manifest record what is actually in the backup — a file edited
   * mid-copy no longer leaves a stale pre-read hash behind.
   */
  _copyPlainFile(file, sourceDir, destRoot, onProgress) {
    const relativePath = path.relative(sourceDir, file).replace(/\\/g, '/');
    const dest = path.join(destRoot, relativePath);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    return new Promise((resolve, reject) => {
      const rs = fs.createReadStream(file);
      const ws = fs.createWriteStream(dest);
      // Stop support: requestCancel() destroys these, so a stop
      // mid-copy settles this promise at once (via fail, below)
      // instead of waiting for the whole file to copy.
      this._activeStreams = { rs: rs, ws: ws };
      const hash = crypto.createHash('sha256');
      let bytesCopied = 0;
      let failed = false;
      const fail = (err) => {
        if (failed) return;
        failed = true;
        if (this._activeStreams && this._activeStreams.rs === rs) this._activeStreams = null;
        try { rs.destroy(); } catch (e) {}
        try { ws.destroy(); } catch (e) {}
        // A failed copy must not leave a truncated file behind that
        // looks like a successful backup — remove the partial file.
        // Retry the remove: the stream destroy() above closes the fd
        // asynchronously, so a single unlinkSync() can fail EPERM on
        // Windows while the handle is still open (tvb.unlinkWithRetry).
        tvb.unlinkWithRetry(dest);
        reject(err);
      };
      rs.on('data', chunk => {
        hash.update(chunk);
        bytesCopied += chunk.length;
        if (typeof onProgress === 'function') { try { onProgress(chunk.length); } catch (e) {} }
      });
      rs.on('error', fail);
      ws.on('error', fail);
      ws.on('finish', () => { if (this._activeStreams && this._activeStreams.rs === rs) this._activeStreams = null; resolve({ dest: dest, hash: hash.digest('hex'), size: bytesCopied }); });
      rs.pipe(ws);
    });
  }

  /**
   * Run full backup
   */
  async run_full_backup() {
    const result = new BackupResult();
    const startTime = Date.now();
    const logFile = path.join(this.logsDir, `full_backup_${new Date().toISOString().replace(/[:.]/g, '-')}.log`);
    result.log_file = logFile;

    let sourceDir = this.jobConfig.source.path;
    const backupName = this.backupName;

    // Setup failed in the constructor (destination is a file, is
    // read-only, or sits on a disconnected drive): report it as a
    // failed run instead of throwing out of the IPC handler.
    if (this._initError) {
      result.success = false;
      result.error_messages.push(`Cannot use destination: ${this._initError.message}`);
      this.log('error', `Full backup failed: ${this._initError.message}`);
      this._writeLog(logFile, result);
      return result;
    }
    // An empty destination used to silently fall back to ./backup in
    // the process working directory — a backup the user never asked
    // for, in a place they never look.
    if (!this.jobConfig.destination || !this.jobConfig.destination.path) {
      result.success = false;
      result.error_messages.push('No destination folder is set for this job.');
      this.log('error', 'Full backup failed: no destination folder is set for this job.');
      this._writeLog(logFile, result);
      return result;
    }

    // Never record a 0-file backup as COMPLETED when the source is
    // missing — that was the old bug (source.path was undefined).
    if (!sourceDir || !fs.existsSync(sourceDir)) {
      result.success = false;
      result.error_messages.push(`Source folder does not exist: ${sourceDir || '(empty)'}`);
      this.log('error', `Full backup failed: source folder does not exist: ${sourceDir}`);
      this._writeLog(logFile, result);
      return result;
    }

    // A symlinked source folder is followed to its real path, so
    // relative entry names stay consistent (see _collectFiles).
    try { sourceDir = fs.realpathSync(sourceDir); } catch (e) {}

    // Single-file source: relative paths are computed from the file's
    // parent folder, so the backed-up file keeps its own name.
    let sourceBase;
    try {
      sourceBase = fs.statSync(sourceDir).isFile() ? path.dirname(sourceDir) : sourceDir;
    } catch (e) {
      result.success = false;
      result.error_messages.push(`Cannot read source: ${e.message}`);
      this.log('error', `Full backup failed: ${e.message}`);
      this._writeLog(logFile, result);
      return result;
    }

    // Create backup directory
    const backupSubDir = path.join(this.backupDir, backupName);
    if (!fs.existsSync(backupSubDir)) {
      fs.mkdirSync(backupSubDir, { recursive: true });
    }

    // Run artifacts are named after the SOURCE folder, never the job
    // (2026-12-02): `<source>_<stamp>` — the `_full_` infix is gone.
    const sourceName = deriveSourceBaseName(sourceDir, backupName);
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const zipPath = path.join(backupSubDir, `${sourceName}_${stamp}.zip`);
    const tvbPath = path.join(backupSubDir, `${sourceName}_${stamp}.tvb`);
    // Encryption is on: the backup is a .tvb file (TechVision-only
    // AES-256-GCM, see src/tvb.js), never a ZIP. No compression at
    // all means: no ZIP either — a plain folder with the same files,
    // same names, same folder structure — unless encryption is on,
    // or a ZIP password is set (a ZIP password forces a ZIP even
    // with compression 'none': stored entries + WinZip AES).
    const useTvb = this.jobConfig.encryptionEnabled === true;
    // The ZIP password is independent of the encryption password:
    // either, both or neither may be set. When BOTH are set, the
    // ZIP streams into the .tvb as one 'archive.zip' entry
    // (layered) — the .tvb is still the artifact, the ZIP is inside.
    const hasZipPw = this.jobConfig.zipPasswordEnabled === true && !!this.jobConfig.zipPassword;
    const useLayered = useTvb && hasZipPw;
    const plainCopy = this.jobConfig.compression === 'none' && !useTvb && !hasZipPw;
    const copyDir = path.join(backupSubDir, `${sourceName}_${stamp}`);
    // The artifact this run writes, whichever kind it is — the catch
    // below deletes it on failure/cancel, whatever the format.
    const artifactPath = plainCopy ? copyDir : (useTvb ? tvbPath : zipPath);
    if (plainCopy) fs.mkdirSync(copyDir, { recursive: true });
    // Never back the backup up into itself: when the destination
    // lives inside the source, the backup folder, the logs folder and
    // the state file are excluded from collection.
    // The state file lives in the meta dir (see the constructor), not
    // in the backup folder — and the whole meta dir is excluded from
    // collection, so a meta dir sitting inside a source is never
    // backed up into itself.
    const stateFile = this.stateFile;
    const excludePaths = [path.resolve(backupSubDir), path.resolve(this.logsDir), path.resolve(this.metaDir)];

    this.log('info', `Starting FULL backup for job: ${this.jobConfig.name}`);
    this.log('info', `Source: ${sourceDir}`);
    this.log('info', `Destination: ${plainCopy ? copyDir + ' (plain files, no ZIP)' : artifactPath + (useTvb ? ' (TechVision-only AES-256-GCM encrypted)' : '')}`);

    try {
      // Stop support: a waiter the finalize race listens on, so a
      // stop during finalize ends the run at once. The flag itself
      // starts false in the constructor (one engine per run).
      this._cancelWait = new Promise((resolve) => { this._cancelResolve = resolve; });
      // VSS: fresh per-run counters (files rescued, snapshot seconds).
      this._resetVssRunState();
      // Real progress: one metric — bytes actually read from the
      // source (plus bytes of skipped files) over total source bytes,
      // 0→99%. The old renderer-side fake bar raced to 92% and froze
      // there, and archiver's own 'progress' event fires only once per
      // file, so it cannot drive a smooth bar for one huge file
      // either. ZIP entries are therefore appended as counted read
      // streams (paused until archiver pipes them, so no chunk can
      // flow — and be lost — before archiver is listening).
      this._lastProgressPct = -1;
      let totalBytes = 0;
      let bytesDone = 0;
      let filesSeen = 0;
      let currentFileName = '';
      // Create ZIP archive (skipped for plain-copy backups)
      let archive = null;
      let outputClosed = null;
      let outputStream = null;
      // A failing source stream never surfaces as an archiver error
      // (verified against the installed archiver: the queue stalls
      // and finalize()/outputClosed never settle), so the stream's
      // own error handler rejects this promise and the finalize race
      // below fails the run cleanly instead of hanging forever.
      let streamError = null;
      let failArchive = null;
      const archiveFailed = new Promise((_, reject) => { failArchive = reject; });
      // These promises can reject while the file loop is still
      // running — before the race below attaches to them. Mark the
      // rejections handled at once; the race still reports them.
      archiveFailed.catch(() => {});
      const onStreamError = (err) => {
        if (!streamError) {
          streamError = err;
          if (failArchive) failArchive(err);
          // Release the output file handle so the partial ZIP can be
          // deleted by the failure path.
          try { if (outputStream) outputStream.destroy(); } catch (e) {}
        }
      };
      let tvbWriter = null;
      let layeredAdd = null; // promise for the single archive.zip entry (layered only)
      if (useTvb) {
        if (useLayered) {
          // Both passwords: the ZIP (possibly WinZip AES) streams
          // into the .tvb as ONE entry. The archiver is the writer's
          // source — start its addFile now, WITHOUT awaiting it:
          // the file loop drives the ZIP (and the writer) forward,
          // and the post-loop finalize waits for it. The writer
          // compresses nothing here ('none') — the ZIP is already
          // compressed and encrypted.
          archive = this.jobConfig.createArchive();
          archive.on('progress', prog => {
            this.log('debug', `Processed: ${prog.entries.processed}/${prog.entries.total}`);
          });
          // An archiver error must fail the run through archiveFailed
          // (see onStreamError) — the writer's addFile would
          // otherwise wait forever for ZIP bytes that never come.
          archive.on('error', onStreamError);
          tvbWriter = new tvb.TvbWriter(tvbPath, this.jobConfig.encryptionPassword, 'none', { layered: true });
          this._activeTvb = tvbWriter;
          this._activeArchive = archive;
          // The writer's per-file progress callback is a no-op here:
          // the ZIP bytes are not original bytes, and the file loop
          // already counts the real bytes as they flow into the ZIP.
          layeredAdd = tvbWriter.addFile(tvb.TVB_LAYERED_ENTRY, archive, null, () => {});
          // The post-loop race reports this promise; a rejection
          // before then must not be unhandled.
          layeredAdd.catch(() => {});
        } else {
          // Encrypted backup: a .tvb file, written by the TVB writer
          // (streaming AES-256-GCM per file). No archiver, no ZIP.
          // Throws here (inside the try) when no password was provided
          // for the job — the outer catch reports it as a failed run.
          tvbWriter = new tvb.TvbWriter(tvbPath, this.jobConfig.encryptionPassword, this.jobConfig.compression);
          this._activeTvb = tvbWriter;
        }
      } else if (!plainCopy) {
        const output = fs.createWriteStream(zipPath);
        outputStream = output;
        archive = this.jobConfig.createArchive();
        // An archiver error must settle the run as a failure through
        // outputClosed's reject (below) — the old listener threw here,
        // which is an uncaught exception in an async event handler:
        // it skipped the reject listener, so the backup promise never
        // settled and the UI hung forever.
        archive.on('progress', prog => {
          this.log('debug', `Processed: ${prog.entries.processed}/${prog.entries.total}`);
        });
        // finalize() resolves when archiver finishes queueing, NOT when
        // the file is fully written — awaiting only it returned while
        // the ZIP was still truncated (no central directory). Wait for
        // the output stream to close before the backup is "done".
        outputClosed = new Promise((resolve, reject) => {
          output.on('close', resolve);
          output.on('error', reject);
          archive.on('error', reject);
        });
        // The archive can emit 'error' while the file loop is still
        // running, before the race below awaits this promise — mark
        // the rejection handled now; the race still reports it.
        outputClosed.catch(() => {});
        // A dead output (disk full) also aborts the archive at once:
        // archiver's queue would otherwise sit stalled mid-entry
        // forever, holding the source streams open, even after the
        // run below fails. Aborting is the same teardown
        // requestCancel() does, and appends after it only emit a
        // QUEUECLOSED error the reject above already swallowed.
        outputClosed.catch(() => { try { archive.abort(); } catch (e) {} });
        output.on('close', () => {
          this.log('info', `Archive created: ${archive.pointer()} bytes`);
        });
        archive.pipe(output);
        // Stop support: requestCancel() aborts this archive and
        // destroys this output stream.
        this._activeArchive = archive;
        this._activeOutput = outputStream;
      }

      // Collect all files
      const files = this._collectFiles(sourceDir, excludePaths);
      this.log('info', `Found ${files.length} files to backup`);
      // Unreadable subtrees found during collection are failures, not
      // silent omissions: report them instead of a clean COMPLETED.
      for (const ce of this._collectErrors) {
        result.files_failed++;
        result.error_messages.push(ce);
        this.log('error', ce);
      }
      this._collectErrors = [];
      // Stable denominator for real progress: total bytes of all files.
      for (const f of files) { try { totalBytes += fs.statSync(f).size; } catch (e) {} }
      const emitLive = (name) => {
        this._emitProgress(99 * bytesDone / (totalBytes || 1), plainCopy ? 'copying' : 'writing', name, filesSeen, files.length, bytesDone, totalBytes);
      };
      // Files that are never read (excluded, locked, failed, or not
      // included) still count, so the bar keeps moving past them.
      // `counted` is how many bytes of this file already flowed through
      // a data handler — a file that failed halfway must not be
      // counted twice (the old code added its full size on top).
      const markSkipped = (size, name, counted) => {
        bytesDone += Math.max(0, size - (counted || 0));
        filesSeen++;
        emitLive(name);
      };
      // Info (size/mtime/hash) of files actually backed up in this
      // run — the state file is built from this, and only this.
      const backedUpInfo = new Map();

      fullFileLoop:
      for (const file of files) {
        let stats = null;
        try { stats = fs.statSync(file); } catch (e) {}
        const fileSize = stats ? stats.size : 0;
        let fileCounted = 0;
        // VSS (2026-11-29): the path actually read this iteration.
        // Normally the live file; when this file turns out locked,
        // the retry below points it at the same file inside the
        // volume's shadow copy, and readBase follows it (plain
        // copies compute the relative path from the base, so both
        // must move together). stats is the stat of the path
        // actually read — refreshed from the snapshot on retry, so
        // the size/mtime in the ZIP / .tvb index describe the bytes
        // that were really copied.
        const vss = { readPath: file, readBase: sourceBase, stats: stats, vssRetried: false };
        // One retry, from the shadow copy, for a file that turns out
        // locked. The `continue`s inside the body are all labelled
        // fullFileLoop (they leave the whole file, not just this attempt);
        // a bare `continue` retries the attempt.
        while (true) {
          try {
            // Stop requested (between files): end the run now — the
            // outer catch deletes the partial artifact and records
            // the run as cancelled.
            if (this._cancelRequested) throw new BackupCancelled();
            const relativePath = path.relative(sourceBase, file).replace(/\\/g, '/');
            currentFileName = relativePath;

            if (this.jobConfig.shouldExclude(file)) {
              this.log('debug', `Excluded: ${relativePath}`);
              result.files_skipped++;
              markSkipped(fileSize, relativePath, 0);
              continue fullFileLoop;
            }

            if (!this.jobConfig.shouldInclude(file)) {
              result.files_skipped++;
              markSkipped(fileSize, relativePath, 0);
              continue fullFileLoop;
            }

            // Locked-file probe: accessSync fails for a file the OS
            // will not let us open. On the FIRST sight of a lock, try
            // the volume's shadow copy instead of skipping (the retry
            // re-runs this probe against the snapshot path, so a
            // snapshot that cannot be read either still ends in the
            // skip below). NOTE: on Windows access() checks
            // permissions, not the share lock, so a file locked by
            // another process often passes this probe and fails at the
            // read instead — the per-file catch below retries those
            // the same way.
            try {
              fs.accessSync(vss.readPath, fs.constants.R_OK);
            } catch (e) {
              if (this._isLockedError(e) && !vss.vssRetried) {
                // First sight of this lock: try the shadow copy.
                if (await this._applyVssRetry(file, vss)) continue;
              }
              if (this._isLockedError(e)) {
                result.locked_files_skipped++;
                result.files_skipped++;
                this.log('warn', `[SKIPPED-LOCKED] ${relativePath}: ${e.code} — VSS unavailable, or the file is unreadable even from the shadow copy`);
                result.error_messages.push(`SKIPPED-LOCKED: ${relativePath}: ${e.code}`);
                markSkipped(fileSize, relativePath, 0);
                continue fullFileLoop;
              }
            }

            // A file that vanished after collection must not fail the
            // whole run: archive.file() used to warn and skip it, so do
            // the same here instead of appending a broken stream.
            if (!stats) {
              result.files_failed++;
              result.error_messages.push(`Failed to backup ${file}: file disappeared before it could be read`);
              this.log('error', `Failed to backup ${file}: file disappeared before it could be read`);
              markSkipped(0, relativePath, 0);
              continue fullFileLoop;
            }

            // The state must record the hash of the bytes that actually
            // went into the backup — not a separate pre-read. A file
            // edited mid-run used to get the pre-read hash in the state
            // while the archive held different bytes (and the next
            // incremental then trusted the wrong hash). So the hash is
            // computed from the same stream that feeds the archive /
            // the plain copy: for a plain copy it is final as soon as
            // the copy finishes; for a ZIP it resolves when the stream
            // has been fully consumed (after finalize, below).
            // The state records the LIVE path: the snapshot path is
            // gone once the run releases the shadow copy, so a state
            // entry pointing at it would name a file that no longer
            // exists. Size/mtime/hash still describe the snapshot
            // bytes that were actually copied.
            const fileInfo = { path: file, size: vss.stats.size, mtime: vss.stats.mtimeMs, hash: null };
            const hashState = { hash: null };

            // File is readable: copy it as-is, add it to the ZIP, or
            // encrypt it into the .tvb
            if (plainCopy) {
              const copied = await this._copyPlainFile(vss.readPath, vss.readBase, copyDir, (n) => {
                bytesDone += n;
                fileCounted += n;
                emitLive(relativePath);
              });
              // The plain copy finished here: its hash IS the hash of
              // the backed-up bytes.
              fileInfo.hash = copied.hash;
              fileInfo.size = copied.size;
            } else if (useTvb && !useLayered) {
              // Encrypted backup: the TVB writer streams the file
              // (hash tee -> deflate? -> cipher -> .tvb) and returns
              // the hash of the original bytes for the state file —
              // final as soon as the file is written, like a plain
              // copy. A source error fails ONE file (the writer
              // accounts for the partial entry so the container stays
              // valid); an output error (disk full) fails the whole
              // run (see the per-file catch). A layered backup does
              // NOT take this branch — its files go into the ZIP
              // (the else below), which streams into the .tvb.
              const added = await tvbWriter.addFile(relativePath, vss.readPath, vss.stats, (n) => {
                bytesDone += n;
                fileCounted += n;
                emitLive(relativePath);
              });
              hashState.hash = added.hash;
              fileInfo.hash = added.hash;
            } else {
              // Counted read stream: archiver reads the file through it
              // while compressing, so the bytes that flow ARE the real
              // work. The stream passes through a hashing Transform so
              // the hash is of the exact bytes archiver received
              // (pipe() applies backpressure, so a huge file cannot
              // grow the buffer unboundedly).
              const hash = crypto.createHash('sha256');
              const tee = new Transform({
                transform(chunk, encoding, callback) {
                  hash.update(chunk);
                  bytesDone += chunk.length;
                  fileCounted += chunk.length;
                  emitLive(relativePath);
                  callback(null, chunk);
                },
                flush(callback) { hashState.hash = hash.digest('hex'); callback(); }
              });
              const rs = fs.createReadStream(vss.readPath);
              // Stop support: requestCancel() destroys this stream, so
              // a stop while the gate waits settles it at once.
              this._activeStreams = { rs: rs, tee: null };
              // Gate: wait until the stream has its first chunk (or EOF)
              // BEFORE handing it to archiver. A file that fails to open
              // or read at all (deleted mid-run, transient error) is then
              // caught by the per-file catch below and counted as one
              // failed file — instead of stalling archiver's queue and
              // failing the whole run. The gate's error listener must
              // CAPTURE the error into gateError (not just reject the
              // gate promise): the stream fills its buffer synchronously
              // after the first chunk, so an error can fire before the
              // await continuation runs — a bare once('error', reject)
              // would swallow it and the run would hang in finalize on
              // the stalled stream.
              let gateError = null;
              const onGateError = (err) => { if (!gateError) gateError = err; };
              rs.on('error', onGateError);
              await new Promise((resolve) => {
                rs.once('readable', resolve);
                rs.once('error', resolve);
                rs.once('end', resolve);
              });
              rs.removeListener('error', onGateError);
              if (gateError) throw gateError;
              // A stream error needs its own listener (otherwise it is
              // an uncaught exception) and it must fail the run: see
              // onStreamError — archiver alone never reports it.
              rs.on('error', onStreamError);
              tee.on('error', onStreamError);
              rs.pipe(tee);
              this._activeStreams = { rs: rs, tee: tee };
              archive.append(tee, { name: relativePath, stats: vss.stats });
              // From here the stream belongs to archiver (a stop aborts
              // the archive instead of destroying the stream).
              this._activeStreams = null;
            }
            backedUpInfo.set(relativePath, { info: fileInfo, hashState: hashState });
            result.files_backed_up++;
            result.total_bytes += fileSize;
            this.log('info', `Backed up: ${relativePath}`);
            filesSeen++;
            if (vss.vssRetried) { this._vssFilesCopied++; this.log('info', `VSS: copied ${relativePath} from the shadow copy`); }
            break; // file done — leave the retry loop
          } catch (err) {
            // A stop turns into a cancelled run, not a failed file:
            // rethrow so the outer catch handles the cleanup.
            if (this._cancelRequested || (err && err.code === 'BACKUP_CANCELLED')) throw new BackupCancelled();
            // An output error (disk full, dead drive) fails the whole
            // run — it is not one failed file.
            if (err && err.code === 'TVB_OUTPUT_FAILED') throw err;
            // A file that fails on the actual read (locked between the
            // probe and the read, deleted mid-run, I/O error) is a
            // locked skip when the OS says so, a failure otherwise —
            // never a silent success. The lock case gets one retry
            // from the volume's shadow copy first (the probe above
            // does not always see a Windows share lock); bytes
            // already counted for the failed attempt are taken back
            // so the progress bar is not double-charged.
            if (this._isLockedError(err) && !vss.vssRetried) {
              if (await this._applyVssRetry(file, vss)) {
                bytesDone = Math.max(0, bytesDone - fileCounted);
                fileCounted = 0;
                continue; // retry the attempt from the snapshot
              }
            }
            if (this._isLockedError(err)) {
              result.locked_files_skipped++;
              result.files_skipped++;
              this.log('warn', `[SKIPPED-LOCKED] ${file}: ${err.code} — VSS unavailable, or the file is unreadable even from the shadow copy`);
              result.error_messages.push(`SKIPPED-LOCKED: ${file}: ${err.code}`);
            } else {
              result.files_failed++;
              result.error_messages.push(`Failed to backup ${file}: ${err.message}`);
              this.log('error', `Failed to backup ${file}: ${err.message}`);
            }
            markSkipped(fileSize, file, fileCounted);
            break; // handled — leave the retry loop
          }
        } // end while (true) — VSS retry loop
      }

      if (useLayered) {
        // Both passwords: finish the ZIP, wait for its bytes to
        // land in the .tvb, then finish the .tvb (index + trailer).
        // The cancel waiter joins the race so a stop during
        // finalize ends the run at once; the writer's own errors
        // (disk full) fail the run. layeredAdd was started in the
        // setup without awaiting it — the file loop drove it.
        const layeredDone = (async () => { await archive.finalize(); await layeredAdd; })();
        layeredDone.catch(() => {});
        // Same sequencing trap as the ZIP branch below: layeredDone
        // awaits finalize() first, and finalize() never settles once
        // the .tvb output is dead — but layeredAdd DOES reject with
        // the writer's TVB_OUTPUT_FAILED (disk full). Race it too,
        // so a full disk fails the run instead of hanging it. (On
        // success layeredAdd resolves only after every ZIP byte has
        // flowed into the writer, which is after the archive ended.)
        await Promise.race([layeredDone, layeredAdd, archiveFailed, this._cancelWait]);
        if (this._cancelRequested) throw new BackupCancelled();
        if (streamError) {
          // A failed source stream stalled the archiver, so the
          // writer is still waiting for ZIP bytes that will never
          // come — destroy it so layeredAdd settles and the .tvb
          // output handle is released for the failure cleanup.
          try { tvbWriter.destroy(); } catch (e) {}
          throw streamError;
        }
        await tvbWriter.finish();
        this._activeTvb = null;
        this._activeArchive = null;
        if (this._cancelRequested) throw new BackupCancelled();
      } else if (useTvb) {
        // The TVB writer finishes the file: index + trailer. A stop
        // that lands here is caught by the cancel check below; the
        // writer's own errors (disk full) fail the run.
        await tvbWriter.finish();
        this._activeTvb = null;
        if (this._cancelRequested) throw new BackupCancelled();
      } else if (!plainCopy) {
        // Race the normal completion against a source-stream failure:
        // archiver never reports a failing stream, so without this
        // race the run would hang here forever. The loser's rejection
        // is swallowed — the race reports the outcome. The cancel
        // waiter joins the race so a stop during finalize ends the
        // run at once instead of waiting for the archive to finish.
        const normalPath = (async () => { await archive.finalize(); await outputClosed; })();
        normalPath.catch(() => {});
        // A dead destination never settles finalize(): archiver only
        // resolves it when the ZIP module ends, and the module never
        // ends once its output is gone (the pipe unpipes silently on
        // the output's error, so no archiver error fires either).
        // The output stream itself DOES reject outputClosed with the
        // ENOSPC error — but normalPath awaits finalize() first, so
        // without outputClosed in this race the run would hang here
        // forever on a full disk. Racing it makes the run fail fast
        // with the disk-full error instead. (On success outputClosed
        // resolves only after the archive has ended, so racing it
        // cannot end the run before the ZIP is complete.)
        await Promise.race([normalPath, outputClosed, archiveFailed, this._cancelWait]);
        // A stop during finalize ends the run here — the archive is
        // aborted by requestCancel and the partial ZIP is deleted by
        // the outer catch, like any other cancellation.
        if (this._cancelRequested) throw new BackupCancelled();
        if (streamError) throw streamError;
        this._activeArchive = null;
        this._activeOutput = null;
      }

      // Set the backup path on result
      result.backup_path = artifactPath;
      result.backup_format = plainCopy ? 'folder' : (useTvb ? 'tvb' : 'zip');
      result.encrypted = this.jobConfig.encryptionEnabled;

      // Save state for incremental backups: a FRESH state built only
      // from the files this run actually backed up. The old code
      // re-hashed every included file after the run — so excluded
      // files, locked files and files that failed all got recorded as
      // backed up, and the next incremental silently skipped them
      // forever. Files deleted from the source drop out of the state
      // with the rebuild, instead of accumulating forever.
      const backupState = new BackupState(stateFile);
      backupState.state = {};
      backupState.setBaseDir(sourceBase);
      for (const [relativePath, entry] of backedUpInfo) {
        // A stop that lands while the state is being built still
        // cancels the run (the complete ZIP is removed by the catch
        // — a cancelled run leaves no artifact behind).
        if (this._cancelRequested) throw new BackupCancelled();
        // The ZIP-path hash resolves only once the stream was fully
        // consumed (after finalize, which already happened above);
        // the plain-copy hash was final at copy time, and the .tvb
        // hash was final when addFile returned. Either way the state
        // now records the hash of the bytes that actually went into
        // the backup. If a hash somehow never resolved (a stream
        // that never flushed), fall back to one fresh read rather
        // than recording a null hash the next incremental would
        // misread as "unchanged". A plain copy / .tvb entry already
        // carries its hash in info.hash (set when the copy/add
        // finished) — re-hashing it here would read the LIVE file
        // again, which fails outright for a locked file that was
        // copied from the shadow copy (EACCES after the copy loop
        // fails the whole run). Only re-hash when NO hash was
        // recorded anywhere.
        if (entry.hashState.hash) entry.info.hash = entry.hashState.hash;
        else if (!entry.info.hash) entry.info.hash = await this.calculateHash(entry.info.path);
        backupState.state[relativePath] = entry.info;
      }
      backupState.save();

      // A plain-folder backup gets a SHA-256 manifest of the bytes
      // that were actually written, so a restore can verify each
      // file instead of trusting the copy. Written after the copy
      // loop, so it describes the finished backup — never a
      // half-written one — and written to the META dir, never into
      // the backup folder. (ZIP backups need none: every entry
      // already carries its own CRC32, checked at restore time —
      // and .tvb entries carry their own GCM tag + SHA-256.)
      if (plainCopy) {
        const manifest = { version: 1, files: {} };
        for (const [relativePath, entry] of backedUpInfo) {
          // mtime rides along (restore ignores it): the stable
          // folder's manifest is also the next incremental's change
          // baseline, and the baseline needs size+mtime+hash.
          manifest.files[relativePath] = { sha256: entry.info.hash, size: entry.info.size, mtime: entry.info.mtime };
        }
        this._writeManifestFile(`${sourceName}_${stamp}`, manifest);
      }

      // A full backup that archived 0 files (empty source, everything
      // excluded, or all files locked) must not be reported COMPLETED —
      // and neither must a run where any file failed OR any file was
      // skipped because it was locked: 99 of 100 files is a partial
      // backup, not a completed one.
      result.success = result.files_backed_up > 0 && result.files_failed === 0 && result.locked_files_skipped === 0;
      if (result.files_backed_up === 0) result.error_messages.push('No files were backed up (source empty, everything excluded, or all files locked).');
      if (result.files_failed > 0) result.error_messages.push(`${result.files_failed} file(s) failed to back up — see the log for details.`);
      if (result.locked_files_skipped > 0) result.error_messages.push(`${result.locked_files_skipped} file(s) skipped because they were locked — the backup is incomplete, see the log for details.`);
      const duration = (Date.now() - startTime) / 1000;
      result.duration_seconds = duration;
      const mbSize = (result.total_bytes / 1024 / 1024).toFixed(2);
      this.log('info', `Full backup completed: ${result.files_backed_up} files, ${mbSize} MB`);
      this.log('info', `Duration: ${duration.toFixed(2)}s`);

    } catch (err) {
      result.success = false;
      // A stop is a cancelled run, not a failure: one clean message,
      // no failure email (main.js keys off result.cancelled), and
      // the partial artifact is removed — a failed plain-copy folder
      // keeps the files that did copy, but a cancelled run leaves
      // nothing behind at all.
      if (this._cancelRequested || (err && err.code === 'BACKUP_CANCELLED')) {
        result.cancelled = true;
        result.error_messages = ['Backup stopped by user'];
        result.duration_seconds = (Date.now() - startTime) / 1000;
        this.log('info', 'Full backup stopped by user');
        if (plainCopy) {
          try { if (fs.existsSync(copyDir)) fs.rmSync(copyDir, { recursive: true, force: true }); } catch (e) {}
        } else {
          // Retry the remove: the output stream was just destroyed and
          // its fd closes asynchronously, so a single unlinkSync()
          // can fail EPERM on Windows and leave the partial artifact
          // behind (tvb.unlinkWithRetry: 3 attempts, never throws).
          tvb.unlinkWithRetry(artifactPath);
        }
      } else {
        result.error_messages.push(err.message);
        this.log('error', `Full backup failed: ${err.message}`);
        // A failed ZIP/.tvb is truncated (no central directory /
        // no index) — delete it so it can never be mistaken for a
        // valid backup. A failed plain-copy folder keeps the files
        // that did copy (only the failed file's partial is removed,
        // in _copyPlainFile).
        if (!plainCopy) {
          // Retry the remove (same Windows close race as the cancel
          // path above — tvb.unlinkWithRetry: 3 attempts, never throws).
          tvb.unlinkWithRetry(artifactPath);
        }
      }
    } finally {
      this._activeArchive = null;
      this._activeOutput = null;
      this._activeTvb = null;
      this._activeStreams = null;
      // VSS: delete every shadow copy this run created — success,
      // failure, or cancel (releaseAll is idempotent when no
      // snapshot was created). Runs before _writeLog, so the log
      // file carries the final VSS status.
      await this._releaseVss(result);
    }

    this._writeLog(logFile, result);
    return result;
  }

  /**
   * Run incremental backup
   */
  async run_incremental_backup() {
    const result = new BackupResult();
    const startTime = Date.now();
    const logFile = path.join(this.logsDir, `incremental_backup_${new Date().toISOString().replace(/[:.]/g, '-')}.log`);
    result.log_file = logFile;

    let sourceDir = this.jobConfig.source.path;
    const backupName = this.backupName;

    if (this._initError) {
      result.success = false;
      result.error_messages.push(`Cannot use destination: ${this._initError.message}`);
      this.log('error', `Incremental backup failed: ${this._initError.message}`);
      this._writeLog(logFile, result);
      return result;
    }
    if (!this.jobConfig.destination || !this.jobConfig.destination.path) {
      result.success = false;
      result.error_messages.push('No destination folder is set for this job.');
      this.log('error', 'Incremental backup failed: no destination folder is set for this job.');
      this._writeLog(logFile, result);
      return result;
    }

    if (!sourceDir || !fs.existsSync(sourceDir)) {
      result.success = false;
      result.error_messages.push(`Source folder does not exist: ${sourceDir || '(empty)'}`);
      this.log('error', `Incremental backup failed: source folder does not exist: ${sourceDir}`);
      this._writeLog(logFile, result);
      return result;
    }

    try { sourceDir = fs.realpathSync(sourceDir); } catch (e) {}

    // Create backup directory
    const backupSubDir = path.join(this.backupDir, backupName);
    if (!fs.existsSync(backupSubDir)) {
      fs.mkdirSync(backupSubDir, { recursive: true });
    }

    // Initialize backup state — the state file lives in the meta dir
    // (see the constructor), keyed per job + destination, never in
    // the backup folder. A missing state file loads as {} (see
    // BackupState.load): the next run copies everything once, then
    // incremental resumes.
    const stateFile = this.stateFile;
    const backupState = new BackupState(stateFile);
    let sourceBaseInc;
    try {
      sourceBaseInc = fs.statSync(sourceDir).isFile() ? path.dirname(sourceDir) : sourceDir;
    } catch (e) {
      result.success = false;
      result.error_messages.push(`Cannot read source: ${e.message}`);
      this.log('error', `Incremental backup failed: ${e.message}`);
      this._writeLog(logFile, result);
      return result;
    }
    backupState.setBaseDir(sourceBaseInc);

    // Run artifacts are named after the SOURCE folder (2026-12-02).
    // ZIP/.tvb incrementals stay per-run DELTA files,
    // `<source>_incremental_<stamp>` — the chain restore (restore.js)
    // needs the `_incremental_` kind marker to find the base Full.
    // A single stable file would either lose intermediate deltas on
    // every overwrite, or need a full rewrite each run (no
    // incremental speed, and an unchanged-but-locked file would fail
    // every scheduled run instead of being skipped as unchanged).
    const sourceNameInc = deriveSourceBaseName(sourceDir, backupName);
    const stampInc = new Date().toISOString().replace(/[:.]/g, '-');
    const zipPath = path.join(backupSubDir, `${sourceNameInc}_incremental_${stampInc}.zip`);
    const tvbPathInc = path.join(backupSubDir, `${sourceNameInc}_incremental_${stampInc}.tvb`);
    // See the full backup: encryption means .tvb, never a ZIP. A
    // ZIP password forces a ZIP even with compression 'none', and
    // when encryption is ALSO on the ZIP streams into the .tvb as
    // one 'archive.zip' entry (layered).
    const useTvbInc = this.jobConfig.encryptionEnabled === true;
    const hasZipPwInc = this.jobConfig.zipPasswordEnabled === true && !!this.jobConfig.zipPassword;
    const useLayeredInc = useTvbInc && hasZipPwInc;
    const plainCopyInc = this.jobConfig.compression === 'none' && !useTvbInc && !hasZipPwInc;
    // Plain-copy incrementals update ONE stable folder, in place, on
    // every run — no stamp, no infix. The state file drives the
    // changed-only updates; files deleted from the source stay in
    // the folder (no deletion pass — the state prune only drops them
    // from future decisions). The folder name carries the resolved
    // source path's hash (2026-12-02, security LOW fix): two
    // different folders that sanitize to the same name ("My Docs" vs
    // "My_Docs") get SEPARATE stable folders — a fresh state writing
    // into the same folder would still mix old + new files. The
    // stamped delta files above need no hash: the stamp already
    // separates runs.
    const stableNameInc = sourceNameInc + '_' + this._sourceHash;
    const copyDirInc = path.join(backupSubDir, stableNameInc);
    const artifactPathInc = plainCopyInc ? copyDirInc : (useTvbInc ? tvbPathInc : zipPath);
    if (plainCopyInc) fs.mkdirSync(copyDirInc, { recursive: true });
    // Same exclusion as full backups: never back the backup up into
    // itself when the destination lives inside the source.
    const excludePathsInc = [path.resolve(backupSubDir), path.resolve(this.logsDir), path.resolve(this.metaDir)];

    this.log('info', `Starting INCREMENTAL backup for job: ${this.jobConfig.name}`);
    this.log('info', `Source: ${sourceDir}`);
    this.log('info', `Destination: ${plainCopyInc ? copyDirInc + ' (plain files, no ZIP)' : artifactPathInc + (useTvbInc ? ' (TechVision-only AES-256-GCM encrypted)' : '')}`);

    try {
      // Stop support: a waiter the finalize race listens on (see the
      // full backup — the flag itself starts false in the constructor).
      this._cancelWait = new Promise((resolve) => { this._cancelResolve = resolve; });
      // VSS: fresh per-run counters (files rescued, snapshot seconds).
      this._resetVssRunState();
      // Get previous state
      const prevState = backupState.state;
      // Plain-copy incrementals update ONE stable folder, so the
      // change decision must be driven by what is actually IN that
      // folder — the previous run's manifest — not by the last-run
      // state: a Full rebuilds the state from scratch, so after a
      // Full the state can call a file "unchanged" whose folder copy
      // is still the older version (changed between the last
      // incremental and the Full). The manifest is the folder's own
      // ledger; without it (first incremental, manifest deleted)
      // every file is copied once, seeding the folder.
      const folderBaseline = plainCopyInc ? this._readManifestFile(stableNameInc) : null;

      // Real progress — same scheme as full backups: bytes actually
      // read (plus bytes of skipped files) over total source bytes.
      this._lastProgressPct = -1;
      let totalBytes = 0;
      let bytesDone = 0;
      let filesSeen = 0;
      let currentFileName = '';

      // Create ZIP archive (skipped for plain-copy backups)
      let archive = null;
      let outputClosed = null;
      let outputStream = null;
      // See the full backup: a failing source stream never surfaces
      // as an archiver error, so the stream's own error handler
      // rejects this promise and the finalize race fails the run.
      let streamError = null;
      let failArchive = null;
      const archiveFailed = new Promise((_, reject) => { failArchive = reject; });
      archiveFailed.catch(() => {});
      const onStreamError = (err) => {
        if (!streamError) {
          streamError = err;
          if (failArchive) failArchive(err);
          try { if (outputStream) outputStream.destroy(); } catch (e) {}
        }
      };
      let tvbWriterInc = null;
      let layeredAddInc = null; // promise for the single archive.zip entry (layered only)
      if (useTvbInc) {
        if (useLayeredInc) {
          // Both passwords: the ZIP streams into the .tvb as ONE
          // entry (see the full backup — same shape, same reason).
          archive = this.jobConfig.createArchive();
          archive.on('progress', prog => {
            this.log('debug', `Processed: ${prog.entries.processed}/${prog.entries.total}`);
          });
          archive.on('error', onStreamError);
          tvbWriterInc = new tvb.TvbWriter(tvbPathInc, this.jobConfig.encryptionPassword, 'none', { layered: true });
          this._activeTvb = tvbWriterInc;
          this._activeArchive = archive;
          layeredAddInc = tvbWriterInc.addFile(tvb.TVB_LAYERED_ENTRY, archive, null, () => {});
          layeredAddInc.catch(() => {});
        } else {
          // See the full backup: encrypted runs write a .tvb.
          tvbWriterInc = new tvb.TvbWriter(tvbPathInc, this.jobConfig.encryptionPassword, this.jobConfig.compression);
          this._activeTvb = tvbWriterInc;
        }
      } else if (!plainCopyInc) {
        const output = fs.createWriteStream(zipPath);
        outputStream = output;
        archive = this.jobConfig.createArchive();
        // An archiver error must settle the run as a failure through
        // outputClosed's reject (below) — the old listener threw here,
        // which is an uncaught exception in an async event handler:
        // it skipped the reject listener, so the backup promise never
        // settled and the UI hung forever.
        archive.on('progress', prog => {
          this.log('debug', `Processed: ${prog.entries.processed}/${prog.entries.total}`);
        });
        // Same as full backups: finalize() alone does not mean the file
        // is fully written — wait for the output stream to close.
        outputClosed = new Promise((resolve, reject) => {
          output.on('close', resolve);
          output.on('error', reject);
          archive.on('error', reject);
        });
        outputClosed.catch(() => {}); // see the full backup
        // See the full backup: a dead output aborts the archive at
        // once, so its queue cannot sit stalled mid-entry holding
        // the source streams open after the run fails.
        outputClosed.catch(() => { try { archive.abort(); } catch (e) {} });
        output.on('close', () => {
          this.log('info', `Archive created: ${archive.pointer()} bytes`);
        });
        archive.pipe(output);
        // Stop support: requestCancel() aborts this archive and
        // destroys this output stream.
        this._activeArchive = archive;
        this._activeOutput = outputStream;
      }

      // Collect current files
      const currentFiles = this._collectFiles(sourceDir, excludePathsInc);
      let filesNeedingBackup = 0;
      // Files actually backed up in THIS run (relative path -> { info, hashState }):
      // the state and the integrity manifest are built from this after
      // finalize, once every stream hash has resolved.
      const incBackedUp = new Map();
      for (const f of currentFiles) { try { totalBytes += fs.statSync(f).size; } catch (e) {} }
      const emitLive = (name) => {
        this._emitProgress(99 * bytesDone / (totalBytes || 1), plainCopyInc ? 'copying' : 'writing', name, filesSeen, currentFiles.length, bytesDone, totalBytes);
      };
      const markSkipped = (size, name, counted) => {
        bytesDone += Math.max(0, size - (counted || 0));
        filesSeen++;
        emitLive(name);
      };

      incFileLoop:
      for (const file of currentFiles) {
        let stats = null;
        try { stats = fs.statSync(file); } catch (e) {}
        const fileSize = stats ? stats.size : 0;
        let fileCounted = 0;
        // VSS (2026-11-29): the path actually read this iteration.
        // Normally the live file; when this file turns out locked,
        // the retry below points it at the same file inside the
        // volume's shadow copy, and readBase follows it (plain
        // copies compute the relative path from the base, so both
        // must move together). stats is the stat of the path
        // actually read — refreshed from the snapshot on retry, so
        // the size/mtime in the ZIP / .tvb index describe the bytes
        // that were really copied.
        const vss = { readPath: file, readBase: sourceBaseInc, stats: stats, vssRetried: false };
        // One retry, from the shadow copy, for a file that turns out
        // locked. The `continue`s inside the body are all labelled
        // incFileLoop (they leave the whole file, not just this attempt);
        // a bare `continue` retries the attempt.
        while (true) {
          try {
            // Stop requested (between files): end the run now — the
            // outer catch deletes the partial artifact and records
            // the run as cancelled.
            if (this._cancelRequested) throw new BackupCancelled();
            const relativePath = path.relative(sourceBaseInc, file).replace(/\\/g, '/');
            currentFileName = relativePath;

            if (this.jobConfig.shouldExclude(file)) {
              this.log('debug', `Excluded: ${relativePath}`);
              result.files_skipped++;
              markSkipped(fileSize, relativePath, 0);
              continue incFileLoop;
            }

            if (!this.jobConfig.shouldInclude(file)) {
              result.files_skipped++;
              markSkipped(fileSize, relativePath, 0);
              continue incFileLoop;
            }

            // Does this file need backing up? Size + mtime first (cheap):
            // only when they match do we hash to confirm it is really
            // unchanged. The old code hashed every file in full before
            // even looking at size/mtime, so a changed 10 GB file was
            // read twice for no reason.
            // Plain-copy incrementals are decided against the stable
            // folder's own manifest (see folderBaseline above), not
            // the last-run state — a Full rebuilds the state, so the
            // state alone would call a file "unchanged" whose folder
            // copy is still the older version.
            const prevInfo = plainCopyInc
              ? (folderBaseline && folderBaseline[relativePath] ? { size: folderBaseline[relativePath].size, mtime: folderBaseline[relativePath].mtime, hash: folderBaseline[relativePath].sha256 } : undefined)
              : prevState[relativePath];
            let currentInfo = null;
            let needsBackup;
            // mtime is stored as stats.mtimeMs (a number) by
            // getFileInfo — comparing it with stats.mtime (a Date)
            // is always false and would re-back up every file.
            if (prevInfo && vss.stats && prevInfo.size === vss.stats.size && prevInfo.mtime === vss.stats.mtimeMs) {
              // The hash confirms the file is really unchanged — but
              // a LOCKED file cannot be hashed at all. Its size and
              // mtime already match the last backup, so there is
              // nothing to copy: treat it as unchanged WITHOUT
              // spending a shadow copy on it. A snapshot just to
              // confirm "still the same" would cost a snapshot — and
              // on a manual run a UAC prompt — on every incremental
              // that contains a locked file, and on a scheduled run
              // (no UAC possible) the old code failed the whole run
              // as incomplete for exactly this case. The residual
              // risk is a file whose content changed with identical
              // size AND identical mtime, which the hash would have
              // caught; mtime has millisecond precision, so that
              // needs deliberate tampering, not ordinary use.
              let hashConfirmed = true;
              try {
                currentInfo = await this.getFileInfo(vss.readPath);
              } catch (e) {
                if (this._isLockedError(e)) {
                  currentInfo = prevInfo;
                  needsBackup = false;
                  hashConfirmed = false;
                } else throw e;
              }
              if (hashConfirmed) needsBackup = this._needsBackup(file, prevInfo, currentInfo);
            } else {
              needsBackup = true; // new file, or size/mtime changed
            }

            if (needsBackup) {
              // A file that vanished after collection must not fail the
              // whole run (same guard as full backups).
              if (!stats) {
                result.files_failed++;
                result.error_messages.push(`Failed to backup ${file}: file disappeared before it could be read`);
                this.log('error', `Failed to backup ${file}: file disappeared before it could be read`);
                markSkipped(0, relativePath, 0);
                // No state update: the next run retries it.
                continue incFileLoop;
              }
              // Locked-file probe — AFTER the needsBackup decision:
              // an unchanged file is never read at all (its hash was
              // confirmed above, or it is a locked file whose
              // size+mtime match — see there), so probing it first
              // would spend a shadow copy — and on a manual run a
              // UAC prompt — just to confirm "still the same". Only
              // a file that actually needs copying is probed.
              // accessSync fails for a file the OS will not let us
              // open. On the FIRST sight of a lock, try the volume's
              // shadow copy instead of skipping (the retry re-runs
              // this probe against the snapshot path, so a snapshot
              // that cannot be read either still ends in the skip
              // below). NOTE: on Windows access() checks permissions,
              // not the share lock, so a file locked by another
              // process often passes this probe and fails at the read
              // instead — the per-file catch below retries those the
              // same way.
              try {
                fs.accessSync(vss.readPath, fs.constants.R_OK);
              } catch (e) {
                if (this._isLockedError(e) && !vss.vssRetried) {
                  // First sight of this lock: try the shadow copy.
                  if (await this._applyVssRetry(file, vss)) continue;
                }
                if (this._isLockedError(e)) {
                  result.locked_files_skipped++;
                  result.files_skipped++;
                  this.log('warn', `[SKIPPED-LOCKED] ${relativePath}: ${e.code} — VSS unavailable, or the file is unreadable even from the shadow copy`);
                  result.error_messages.push(`SKIPPED-LOCKED: ${relativePath}: ${e.code}`);
                  markSkipped(fileSize, relativePath, 0);
                  continue incFileLoop;
                }
              }
              // The state must record the hash of the bytes that
              // actually went into this backup (same rule as full
              // backups): the plain-copy hash is final when the copy
              // finishes; the ZIP hash resolves after finalize; the
              // .tvb hash is final when addFile returns.
              const incHashState = { hash: null };
              if (plainCopyInc) {
                const copied = await this._copyPlainFile(vss.readPath, vss.readBase, copyDirInc, (n) => {
                  bytesDone += n;
                  fileCounted += n;
                  emitLive(relativePath);
                });
                currentInfo = { path: file, size: copied.size, mtime: vss.stats.mtimeMs, hash: copied.hash };
                result.files_backed_up++;
                result.total_bytes += fileSize;
                filesNeedingBackup++;
                this.log('info', `Incremental update: ${relativePath}`);
                filesSeen++;
              } else if (useTvbInc && !useLayeredInc) {
                // See the full-backup loop: one streamed, encrypted
                // entry; a source error fails one file, an output
                // error fails the whole run. A layered backup does
                // NOT take this branch — its files go into the ZIP
                // (the else below), which streams into the .tvb.
                const added = await tvbWriterInc.addFile(relativePath, vss.readPath, vss.stats, (n) => {
                  bytesDone += n;
                  fileCounted += n;
                  emitLive(relativePath);
                });
                incHashState.hash = added.hash;
                currentInfo = { path: file, size: vss.stats.size, mtime: vss.stats.mtimeMs, hash: added.hash };
                result.files_backed_up++;
                result.total_bytes += fileSize;
                filesNeedingBackup++;
                this.log('info', `Incremental update: ${relativePath}`);
                filesSeen++;
              } else {
                const hash = crypto.createHash('sha256');
                const tee = new Transform({
                  transform(chunk, encoding, callback) {
                    hash.update(chunk);
                    bytesDone += chunk.length;
                    fileCounted += chunk.length;
                    emitLive(relativePath);
                    callback(null, chunk);
                  },
                  flush(callback) { incHashState.hash = hash.digest('hex'); callback(); }
                });
                const rs = fs.createReadStream(vss.readPath);
                // Stop support: requestCancel() destroys this stream,
                // so a stop while the gate waits settles it at once.
                this._activeStreams = { rs: rs, tee: null };
                // Same gate as full backups: a file that fails to open
                // or read at all is one failed file, not a failed run
                // (the error is captured, never swallowed — see the
                // full-backup gate comment).
                let gateError = null;
                const onGateError = (err) => { if (!gateError) gateError = err; };
                rs.on('error', onGateError);
                await new Promise((resolve) => {
                  rs.once('readable', resolve);
                  rs.once('error', resolve);
                  rs.once('end', resolve);
                });
                rs.removeListener('error', onGateError);
                if (gateError) throw gateError;
                // See the full-backup loop: the stream error must fail
                // the run through onStreamError, archiver never does.
                rs.on('error', onStreamError);
                tee.on('error', onStreamError);
                rs.pipe(tee);
                this._activeStreams = { rs: rs, tee: tee };
                archive.append(tee, { name: relativePath, stats: vss.stats });
                // From here the stream belongs to archiver (a stop aborts
                // the archive instead of destroying the stream).
                this._activeStreams = null;
                // State records the LIVE path (see the full loop:
                // the snapshot path is gone once the run ends).
                currentInfo = { path: file, size: vss.stats.size, mtime: vss.stats.mtimeMs, hash: null };
                result.files_backed_up++;
                result.total_bytes += fileSize;
                filesNeedingBackup++;
                this.log('info', `Incremental update: ${relativePath}`);
                filesSeen++;
              }
              if (currentInfo) {
                backupState.set(file, currentInfo);
                incBackedUp.set(relativePath, { info: currentInfo, hashState: incHashState });
              }
            } else {
              result.files_skipped++;
              this.log('debug', `Skipped (unchanged): ${relativePath}`);
              markSkipped(fileSize, relativePath, 0);
              // Unchanged: refresh the state entry with the (identical)
              // info so the state stays in sync.
              if (currentInfo) backupState.set(file, currentInfo);
            }
            // Count a file the shadow copy actually saved: a retry
            // that ended unchanged read nothing from the snapshot, so
            // it does not count.
            if (vss.vssRetried && needsBackup) { this._vssFilesCopied++; this.log('info', `VSS: copied ${relativePath} from the shadow copy`); }
            break; // file done — leave the retry loop
          } catch (err) {
            // A stop turns into a cancelled run, not a failed file:
            // rethrow so the outer catch handles the cleanup.
            if (this._cancelRequested || (err && err.code === 'BACKUP_CANCELLED')) throw new BackupCancelled();
            // An output error (disk full, dead drive) fails the whole
            // run — it is not one failed file (see the full backup).
            if (err && err.code === 'TVB_OUTPUT_FAILED') throw err;
            // A file that fails on the actual read (locked between the
            // probe and the read, deleted mid-run, I/O error) gets one
            // retry from the volume's shadow copy when the OS says it
            // is locked (see the full backup — same rule); bytes
            // already counted for the failed attempt are taken back
            // so the progress bar is not double-charged.
            if (this._isLockedError(err) && !vss.vssRetried) {
              if (await this._applyVssRetry(file, vss)) {
                bytesDone = Math.max(0, bytesDone - fileCounted);
                fileCounted = 0;
                continue; // retry the attempt from the snapshot
              }
            }
            if (this._isLockedError(err)) {
              result.locked_files_skipped++;
              result.files_skipped++;
              this.log('warn', `[SKIPPED-LOCKED] ${file}: ${err.code} — VSS unavailable, or the file is unreadable even from the shadow copy`);
              result.error_messages.push(`SKIPPED-LOCKED: ${file}: ${err.code}`);
            } else {
              result.files_failed++;
              result.error_messages.push(`Failed to backup ${file}: ${err.message}`);
              this.log('error', `Failed to backup ${file}: ${err.message}`);
            }
            markSkipped(fileSize, file, fileCounted);
            break; // handled — leave the retry loop
          }
        } // end while (true) — VSS retry loop
      }

      if (useLayeredInc) {
        // Both passwords: finish the ZIP, wait for its bytes to
        // land in the .tvb, then finish the .tvb (see the full
        // backup — same shape, same reason).
        const layeredDone = (async () => { await archive.finalize(); await layeredAddInc; })();
        layeredDone.catch(() => {});
        // See the full backup: layeredAdd must join this race, or a
        // dead .tvb output (disk full) hangs the run on finalize().
        await Promise.race([layeredDone, layeredAddInc, archiveFailed, this._cancelWait]);
        if (this._cancelRequested) throw new BackupCancelled();
        if (streamError) {
          try { tvbWriterInc.destroy(); } catch (e) {}
          throw streamError;
        }
        await tvbWriterInc.finish();
        this._activeTvb = null;
        this._activeArchive = null;
        if (this._cancelRequested) throw new BackupCancelled();
      } else if (useTvbInc) {
        // See the full backup: index + trailer, then the cancel check.
        await tvbWriterInc.finish();
        this._activeTvb = null;
        if (this._cancelRequested) throw new BackupCancelled();
      } else if (!plainCopyInc) {
        const normalPath = (async () => { await archive.finalize(); await outputClosed; })();
        normalPath.catch(() => {});
        // The cancel waiter joins the race so a stop during finalize
        // ends the run at once (see the full backup). outputClosed
        // joins it too — see the full backup: without it a dead
        // destination (disk full) hangs the run on finalize() forever.
        await Promise.race([normalPath, outputClosed, archiveFailed, this._cancelWait]);
        // A stop during finalize ends the run here — the archive is
        // aborted by requestCancel and the partial ZIP is deleted by
        // the outer catch, like any other cancellation.
        if (this._cancelRequested) throw new BackupCancelled();
        if (streamError) throw streamError;
        this._activeArchive = null;
        this._activeOutput = null;
      }

      // Set the backup path on result
      result.backup_path = artifactPathInc;
      result.backup_format = plainCopyInc ? 'folder' : (useTvbInc ? 'tvb' : 'zip');
      result.encrypted = this.jobConfig.encryptionEnabled;

      // Resolve the streamed hashes now that every stream has been
      // fully consumed (after finalize). A hash that never resolved
      // falls back to one fresh read, never a null. The state entries
      // were stored by reference, so mutating the info objects here
      // updates what gets saved.
      for (const [relativePath, entry] of incBackedUp) {
        // A stop that lands while the hashes resolve still cancels
        // the run (the complete ZIP is removed by the catch — a
        // cancelled run leaves no artifact behind).
        if (this._cancelRequested) throw new BackupCancelled();
        // Same rule as the full backup: a plain copy / .tvb entry
        // already carries its hash in info.hash — re-hashing the
        // live file here would fail outright for a locked file
        // copied from the shadow copy. Only re-hash when no hash
        // was recorded anywhere (a ZIP stream that never flushed).
        if (entry.hashState.hash) entry.info.hash = entry.hashState.hash;
        else if (!entry.info.hash) entry.info.hash = await this.calculateHash(entry.info.path);
      }
      // Prune the state: files deleted from the source drop out, so
      // the state file stops growing forever and cannot resurrect
      // deleted files into the next incremental's decisions.
      const liveKeys = new Set(currentFiles.map((f) => path.relative(sourceBaseInc, f).replace(/\\/g, '/')));
      for (const key of Object.keys(backupState.state)) {
        if (key !== '__meta__' && key !== '__base_dir__' && !liveKeys.has(key)) delete backupState.state[key];
      }
      // Save updated state
      backupState.save();
      // A plain-folder incremental gets a SHA-256 manifest in the
      // META dir (never in the backup folder), rewritten every run.
      // The stable folder holds the CURRENT contents — every live
      // file plus files deleted from the source, which stay in the
      // folder by design — so the manifest must describe everything
      // physically in the folder, not just this run's delta: live
      // files come from the saved state, and anything else in the
      // folder (deleted-from-source leftovers) is hashed fresh from
      // the backup copy. Restore refuses folder files with no
      // manifest entry, so a delta-only manifest would fail restores
      // as soon as any source file was deleted. Entries also carry
      // mtime: this manifest is the NEXT run's change baseline for
      // the stable folder (see folderBaseline above).
      if (plainCopyInc) {
        const manifest = { version: 1, files: {} };
        for (const [key, info] of Object.entries(backupState.state)) {
          if (key === '__meta__' || key === '__base_dir__') continue;
          if (info && typeof info === 'object' && info.hash) manifest.files[key] = { sha256: info.hash, size: info.size, mtime: info.mtime };
        }
        const orphans = [];
        const collectOrphans = (dir) => {
          let entries = [];
          try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
          for (const entry of entries) {
            const full = path.join(dir, entry.name);
            if (entry.isDirectory()) { collectOrphans(full); continue; }
            if (!entry.isFile()) continue;
            const rel = path.relative(copyDirInc, full).replace(/\\/g, '/');
            if (rel === '.techvision-manifest.json' || manifest.files[rel]) continue;
            orphans.push(rel);
          }
        };
        collectOrphans(copyDirInc);
        for (const rel of orphans) {
          try {
            const full = path.join(copyDirInc, rel);
            const st = fs.statSync(full);
            const hash = await this.calculateHash(full);
            manifest.files[rel] = { sha256: hash, size: st.size, mtime: st.mtimeMs };
          } catch (e) {
            this.log('warn', `Could not hash leftover file for the manifest: ${rel}: ${e.message}`);
          }
        }
        this._writeManifestFile(stableNameInc, manifest);
      }

      // An incremental that failed on any file — or skipped any file
      // because it was locked — must not report success. Zero changed
      // files is still a success (nothing to do).
      result.success = result.files_failed === 0 && result.locked_files_skipped === 0;
      if (result.files_failed > 0) result.error_messages.push(`${result.files_failed} file(s) failed to back up — see the log for details.`);
      if (result.locked_files_skipped > 0) result.error_messages.push(`${result.locked_files_skipped} file(s) skipped because they were locked — the backup is incomplete, see the log for details.`);
      const duration = (Date.now() - startTime) / 1000;
      result.duration_seconds = duration;
      const mbSize = (result.total_bytes / 1024 / 1024).toFixed(2);
      this.log('info', `Incremental backup completed: ${result.files_backed_up} files, ${mbSize} MB`);
      this.log('info', `Files skipped: ${result.files_skipped}, Files updated: ${filesNeedingBackup}`);
      this.log('info', `Duration: ${duration.toFixed(2)}s`);

    } catch (err) {
      result.success = false;
      // A stop is a cancelled run, not a failure (see the full
      // backup): one clean message, no failure email, and the
      // partial artifact is removed — including the plain-copy
      // folder, which a failed run keeps.
      if (this._cancelRequested || (err && err.code === 'BACKUP_CANCELLED')) {
        result.cancelled = true;
        result.error_messages = ['Backup stopped by user'];
        result.duration_seconds = (Date.now() - startTime) / 1000;
        this.log('info', 'Incremental backup stopped by user');
        if (plainCopyInc) {
          // The stable incremental folder is NOT deleted on a stop:
          // it holds every earlier run's files, not just this run's.
          // The state was not saved, so the next run re-copies
          // whatever this run left half-updated.
          this.log('info', 'Incremental backup stopped — the stable folder keeps its earlier files; the next run repairs the partial update.');
        } else {
          // Retry the remove: same Windows close race as the full
          // backup cancel path (tvb.unlinkWithRetry: 3 attempts,
          // never throws).
          tvb.unlinkWithRetry(artifactPathInc);
        }
      } else {
        result.error_messages.push(err.message);
        this.log('error', `Incremental backup failed: ${err.message}`);
        if (!plainCopyInc) {
          // Retry the remove (same Windows close race — see the cancel
          // path above; tvb.unlinkWithRetry: 3 attempts, never throws).
          tvb.unlinkWithRetry(artifactPathInc);
        }
      }
    } finally {
      this._activeArchive = null;
      this._activeOutput = null;
      this._activeTvb = null;
      this._activeStreams = null;
      // VSS: delete every shadow copy this run created — success,
      // failure, or cancel (releaseAll is idempotent when no
      // snapshot was created). Runs before _writeLog, so the log
      // file carries the final VSS status.
      await this._releaseVss(result);
    }

    this._writeLog(logFile, result);
    return result;
  }

  /**
   * Check if file needs backup
   */
  _needsBackup(filePath, prevInfo, currentInfo) {
    if (!prevInfo) {
      return true;
    }

    // Check size and mtime first (faster)
    if (prevInfo.size !== currentInfo.size || prevInfo.mtime !== currentInfo.mtime) {
      return true;
    }

    // Check hash
    if (prevInfo.hash !== currentInfo.hash) {
      return true;
    }

    return false;
  }

  /**
   * Collect all files from directory. Symlinked directories are
   * skipped (a symlink loop used to recurse until the stack overflowed
   * and the same file landed in the ZIP dozens of times); symlinked
   * files are skipped too (F5) — the engine used to back up the
   * target's content under the link's name, following the link out of
   * the source tree. `excludePaths` are
   * absolute paths (the backup folder itself, the logs folder, the
   * state file) that must never be collected when the destination
   * lives inside the source. The engine's own metadata filenames
   * (.techvision-manifest.json, .backup_state.json) are never
   * collected either, at any depth: an old backup output sitting
   * inside a source used to get its manifest copied into the new
   * backup (same name, different content), and a source file
   * literally named .techvision-manifest.json was silently
   * overwritten by the manifest written into the run folder.
   */
  _collectFiles(dir, excludePaths) {
    const files = [];

    if (!fs.existsSync(dir)) {
      return files;
    }
    // Single-file source: the backup is just that one file.
    // (A symlinked source folder itself is followed here — the loop
    // risk is only from links *inside* the tree, which are skipped
    // below — but the run methods resolve the source to its real path
    // first, so this stays consistent.)
    try {
      if (fs.statSync(dir).isFile()) return [dir];
    } catch (e) {
      return files;
    }

    const isExcluded = (p) => {
      if (!excludePaths || !excludePaths.length) return false;
      const abs = path.resolve(p);
      return excludePaths.some((x) => abs === x || abs.startsWith(x + path.sep));
    };
    if (isExcluded(dir)) return files;

    const items = fs.readdirSync(dir);

    for (const item of items) {
      const fullPath = path.join(dir, item);

      try {
        const lst = fs.lstatSync(fullPath);

        // Engine metadata is never user content (see the header
        // comment): skip it wherever it appears in the source tree.
        if (item === '.techvision-manifest.json' || item === '.backup_state.json') continue;

        if (lst.isSymbolicLink()) {
          // Resolve the target to decide: directory link -> skip
          // (prevents loops and escaping the source tree); file link
          // -> skipped too (F5), like the directory case — the
          // engine used to back up the target's content under the
          // link's name, following the link out of the source tree.
          let targetIsDir = false;
          try { targetIsDir = fs.statSync(fullPath).isDirectory(); } catch (e) { targetIsDir = false; }
          if (targetIsDir) {
            this.log('warn', `Skipped symlinked directory: ${fullPath}`);
            continue;
          }
          this.log('warn', `Skipped symlinked file: ${fullPath}`);
          continue;
        }

        if (lst.isDirectory()) {
          if (isExcluded(fullPath)) continue;
          const subFiles = this._collectFiles(fullPath, excludePaths);
          files.push(...subFiles);
        } else {
          files.push(fullPath);
        }
      } catch (e) {
        // An unreadable subfolder used to vanish silently: the run
        // reported success while a whole subtree was missing. Record
        // it so the run reports the failure.
        this._collectErrors.push(`Cannot access: ${fullPath}: ${e.message}`);
        this.log('warn', `Cannot access: ${fullPath}`);
      }
    }

    return files;
  }

  /**
   * Path of one run's integrity manifest in the meta dir, keyed by
   * job + destination + artifact base name (see the module helpers
   * above). The manifest is per-run; the stable incremental folder
   * reuses its artifact base name, so its manifest is rewritten
   * every run.
   */
  _manifestFilePath(artifactBase) {
    return path.join(this.metaDir, 'manifests', manifestFileName(this.jobKey, this._destHash, artifactBase));
  }

  /**
   * Read one run's integrity manifest from the meta dir, or null
   * when there is none / it is unreadable. The stable incremental
   * folder's manifest doubles as that folder's ledger for the next
   * run's change decisions (see run_incremental_backup).
   */
  _readManifestFile(artifactBase) {
    try {
      const raw = fs.readFileSync(this._manifestFilePath(artifactBase), 'utf8');
      const m = JSON.parse(raw);
      if (m && m.version === 1 && m.files && typeof m.files === 'object') return m.files;
    } catch (e) {}
    return null;
  }

  /**
   * Write one run's integrity manifest to the meta dir (never into
   * the backup folder). Atomic (temp file + rename), and a failure
   * here must never fail the backup itself — the run already
   * succeeded; restore just falls back to unverified copying with
   * a warning.
   */
  _writeManifestFile(artifactBase, manifest) {
    try {
      const file = this._manifestFilePath(artifactBase);
      fs.mkdirSync(path.dirname(file), { recursive: true });
      const tmp = file + '.tmp-' + process.pid;
      fs.writeFileSync(tmp, JSON.stringify(manifest, null, 2));
      fs.renameSync(tmp, file);
    } catch (e) {
      this.log('warn', `Could not write backup manifest: ${e.message}`);
    }
  }

  /**
   * Logging
   */
  log(level, message) {
    const timestamp = new Date().toISOString();
    // Strip newlines: a file or job name containing \n could forge
    // log lines (log injection) in the written log files.
    const clean = String(message).replace(/[\r\n]+/g, ' ');
    const logMessage = `[${timestamp}] ${level.toUpperCase()}: ${clean}`;

    if (this.logger) {
      console.log(logMessage);
    }
  }

  _writeLog(logFile, result) {
    // No destination means no log folder either: never create ./logs
    // in the working directory for a job that has nowhere to back up to.
    if (!this.jobConfig.destination || !this.jobConfig.destination.path) return;
    // Writing the log must never throw the backup result away: a full
    // disk after a good ZIP used to make the caller see a throw
    // instead of the successful result.
    try {
      const content = [
        `== TechVision Suite Log ==`,
        `Backup: ${this.jobConfig.name}`,
        `Timestamp: ${result.timestamp}`,
        ``,
        `Result:`,
        `  Success: ${result.success}`,
        `  Files backed up: ${result.files_backed_up}`,
        `  Files skipped: ${result.files_skipped}`,
        `  Locked files skipped: ${result.locked_files_skipped}`,
        `  Files copied from shadow copy (VSS): ${result.vss_files_copied || 0}`,
        `  VSS snapshot time: ${result.vss_snapshot_seconds || 0}s`,
        `  VSS status: ${result.vss_status || 'not started'}`,
        `  Files failed: ${result.files_failed}`,
        `  Total bytes: ${result.total_bytes}`,
        `  Duration: ${result.duration_seconds}s`,
        `  Log file: ${result.log_file}`,
        ``,
        result.error_messages.length > 0 ? `Errors:` : `No errors`,
        ...result.error_messages
      ].join('\n');

      const dir = path.dirname(logFile);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      fs.writeFileSync(logFile, content);
    } catch (e) {
      console.error('Error writing backup log:', e.message);
    }
  }
}

module.exports = {
  JobConfig,
  BackupEngine,
  BackupResult,
  BackupState,
  // Naming + meta-dir helpers (2026-12-02), exported for probes and
  // for restore.js's lookup parity checks — not part of the run API.
  deriveSourceBaseName,
  jobKeyFor,
  destHashFor,
  sourceHashFor,
  manifestFileName,
  zipEncryptedAvailable: () => zipEncryptedAvailable
};