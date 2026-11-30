'use strict';
/**
 * TechVision Backup — VSS (Volume Shadow Copy Service) support.
 *
 * Goal (Backup review 2026-11-29, item 5, LAST): backups COPY locked /
 * open files instead of skipping them (SKIPPED-LOCKED, job incomplete).
 *
 * DESIGN (chosen after checking the Windows facts, 2026-11-29):
 *
 * 1. Mechanism — PowerShell + WMI, NO native code, NO new binary.
 *    `([WMICLASS]"root\\cimv2:Win32_ShadowCopy").Create("C:\\",
 *    "ClientAccessible")` works on Windows 10/11 *client* and returns
 *    a ShadowID; the shadow's DeviceObject
 *    (`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN`) is the path
 *    the backup reads the locked file from. The alternatives do NOT
 *    work on a client machine: diskshadow.exe ships with Windows
 *    Server only, and `vssadmin create shadow` is Server-only too.
 *    (Verified by web search, 2026-11-29: Microsoft Learn
 *    "Diskshadow" — "Membership in the local Administrators group
 *    ... is the minimum required"; Microsoft Q&A — "DiskShadow is
 *    available only on Windows Server operating systems. It is not
 *    available on Windows client operating systems"; Win32_ShadowCopy
 *    docs — Create(Volume, Context="ClientAccessible") with
 *    ReturnValue 0 = success, 1 = access denied.)
 *    Creating a shadow copy needs administrator rights, and so does
 *    deleting one.
 *
 * 2. Scope — LAZY / on-demand, per volume, NOT snapshot-everything.
 *    A snapshot is created only when a file is actually found locked,
 *    and then cached per volume for the rest of the run. That is the
 *    speed-safe choice for Mohamed's hard requirement (his 11.2 GB
 *    job takes 2:16 and must not regress): a run with no locked files
 *    pays ZERO VSS cost — no snapshot, no UAC prompt, not even an
 *    elevation check — and a run with locked files pays one snapshot
 *    creation per volume (seconds) while every other file is still
 *    read from the live disk exactly as today, so copy speed is
 *    unchanged. The trade-off, stated plainly: the backup is not a
 *    single point-in-time image of the volume — but it never was one,
 *    so this regresses nothing.
 *
 * 3. Elevation — the app runs as a normal user (Map must work without
 *    admin), so VSS is attempted through one elevated helper process:
 *      - app already elevated: the helper script runs directly
 *        (no UAC prompt at all);
 *      - app not elevated + interactive run (manual Run Now / UI):
 *        ONE UAC prompt, via Start-Process -Verb RunAs — the same
 *        pattern cloud-mapdrive.js uses for the cert install /
 *        WebClient start. If the user declines, VSS is off for the
 *        rest of the run (no re-prompting per file) and the run falls
 *        back (see 4);
 *      - app not elevated + scheduled run: NO prompt is possible, so
 *        VSS is skipped silently and the run falls back (see 4).
 *
 * 4. Fallback — if VSS cannot run for any reason (not Windows,
 *    service disabled, not elevated on a scheduled run, UAC declined,
 *    no space for the snapshot, any WMI error), the backup MUST fall
 *    back to today's behaviour: skip the locked file, mark the job
 *    incomplete. A VSS failure NEVER fails the whole job. The engine
 *    logs the reason once per run.
 *
 * 5. Cleanup — every shadow copy created is deleted at the end of the
 *    run (success, failure, or cancel): the engine calls
 *    releaseAll() from the run methods' `finally`. The helper also
 *    deletes its shadow if the app process dies (it polls the parent
 *    PID) or after a 6-hour cap, so a crash cannot leak a snapshot
 *    forever. releaseAll() reports how many deletions were confirmed
 *    vs. merely requested.
 *
 * How it works: for each volume, the provider writes a small
 * PowerShell helper script to %TEMP% and starts it (directly when
 * elevated, via a RunAs launcher when not). The helper creates the
 * shadow copy, writes an info JSON file { ok, shadowId,
 * deviceObject, tag } — tag is the run's 128-bit token, echoed so
 * the Node side accepts only its own helper's file — then WAITS —
 * parent process to disappear — and deletes the shadow copy before
 * it exits. The Node side polls for the info file (up to 120 s, so
 * the user has time to answer the UAC prompt), maps live paths to
 * snapshot paths, and at the end of the run writes the "done" file
 * and waits for the "deleted" marker.
 *
 * Non-Windows (the Linux sandbox): the provider reports itself
 * unavailable with a plain reason and every snapshotPathFor() call
 * returns null — the engine then runs exactly today's code path.
 * Tests inject a fake provider with the same interface instead
 * (see the VSS harness): the fake maps live paths onto a snapshot
 * directory, which proves the engine's retry + cleanup paths. A
 * fake provider proves the code paths, NOT a real shadow copy —
 * that proof stays a device step on Mohamed's Windows machine.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFile, spawn } = require('child_process');

const INFO_WAIT_MS = 120000;   // time to answer the UAC prompt + create
const DELETE_WAIT_MS = 20000;  // per snapshot, waiting for the deleted marker
const HELPER_MAX_WAIT_S = 6 * 3600; // helper self-cleans after 6 h at most
const LAUNCHER_TIMEOUT_MS = 30000;  // the RunAs launcher itself returns fast

function isWindowsPlatform(platform) {
  return (platform || process.platform) === 'win32';
}

// Volume root of a path, or null when the path is not on a local
// Windows volume (UNC, relative, or '/'). Uses path.win32 explicitly
// so the mapping behaves identically on Linux (tests) and Windows.
function volumeRootOf(p) {
  if (typeof p !== 'string' || !p) return null;
  const norm = p.replace(/\//g, '\\');
  const root = path.win32.parse(norm).root || '';
  if (/^[A-Za-z]:\\$/.test(root)) return root.toUpperCase();
  return null;
}

// Live path -> path of the same file inside the snapshot whose root
// is snapshotRoot (a DeviceObject path with a trailing backslash).
function joinSnapshotPath(snapshotRoot, volumeRoot, livePath) {
  const norm = String(livePath).replace(/\//g, '\\');
  const rel = path.win32.relative(volumeRoot, norm);
  return path.win32.join(snapshotRoot, rel);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function qPs(s) {
  return "'" + String(s).replace(/'/g, "''") + "'";
}

// The helper script: create the shadow copy, publish the info file,
// wait for the done file (or the parent process to die, or the cap),
// delete the shadow copy, publish the deleted marker. Written to
// %TEMP% fresh for every snapshot attempt (unique names). The info
// JSON echoes the run's $Tag back so the Node side can tell its own
// helper's file apart from a pre-placed forgery (see _waitForInfo);
// the deleted marker echoes the same $Tag back and _waitForDeleted
// verifies it the same way, so a forged marker cannot fake a
// confirmed deletion.
function helperScriptText() {
  return [
    'param([string]$Volume, [string]$InfoPath, [string]$DonePath, [string]$DeletedPath, [int]$ParentPid, [int]$MaxWaitSeconds, [string]$Tag)',
    '$ErrorActionPreference = "Stop"',
    'function Write-JsonFile($p, $o) { ($o | ConvertTo-Json -Compress) | Out-File -FilePath $p -Encoding utf8 }',
    'try {',
    '  $class = [WMICLASS]"root\\cimv2:win32_shadowcopy"',
    '  $r = $class.create($Volume, "ClientAccessible")',
    '  if ($r.ReturnValue -ne 0) {',
    '    $msg = "Shadow copy creation failed (WMI return value " + $r.ReturnValue + ")."',
    '    if ($r.ReturnValue -eq 1) { $msg = "Access denied creating the shadow copy — administrator rights are required." }',
    '    Write-JsonFile $InfoPath @{ ok = $false; returnValue = $r.ReturnValue; error = $msg; tag = $Tag }',
    '    exit 1',
    '  }',
    '  $id = [string]$r.ShadowID',
    '  $dev = (Get-WmiObject -Query "SELECT DeviceObject FROM Win32_ShadowCopy WHERE ID=\'$id\'").DeviceObject',
    '  if (-not $dev) {',
    '    try { $sc = Get-WmiObject -Query "SELECT * FROM Win32_ShadowCopy WHERE ID=\'$id\'"; if ($sc) { $null = $sc.Delete() } } catch {}',
    '    Write-JsonFile $InfoPath @{ ok = $false; error = "Shadow copy created but its device path could not be read."; tag = $Tag }',
    '    exit 1',
    '  }',
    '  Write-JsonFile $InfoPath @{ ok = $true; shadowId = $id; deviceObject = [string]$dev; volume = $Volume; tag = $Tag }',
    '} catch {',
    '  Write-JsonFile $InfoPath @{ ok = $false; error = $_.Exception.Message; tag = $Tag }',
    '  exit 1',
    '}',
    '$deadline = (Get-Date).AddSeconds($MaxWaitSeconds)',
    'while ((Get-Date) -lt $deadline) {',
    '  if (Test-Path $DonePath) { break }',
    '  try { $null = Get-Process -Id $ParentPid -ErrorAction Stop } catch { break }',
    '  Start-Sleep -Seconds 2',
    '}',
    'try {',
    '  $sc = Get-WmiObject -Query "SELECT * FROM Win32_ShadowCopy WHERE ID=\'$id\'"',
    '  if ($sc) { $null = $sc.Delete() }',
    '} catch {}',
    'Write-JsonFile $DeletedPath @{ deleted = $true; shadowId = $id; tag = $Tag }',
  ].join('\r\n');
}

// The RunAs launcher: start the helper elevated and return at once
// (no -Wait: the helper lives until the run ends). Exit 2 when the
// user declines the UAC prompt, like cloud-mapdrive.js.
function launcherScriptText(helperPath, helperArgs) {
  const argList = ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', helperPath]
    .concat(helperArgs).map(qPs).join(', ');
  return [
    '$ErrorActionPreference = "Stop"',
    'try {',
    '  $null = Start-Process -FilePath ' + qPs('powershell.exe') + ' -ArgumentList ' + argList + ' -Verb RunAs -PassThru',
    '  exit 0',
    '} catch {',
    '  exit 2',
    '}',
  ].join('\r\n');
}

function createVssProvider(options) {
  const opts = options || {};
  const platform = opts.platform || process.platform;
  const interactive = opts.interactive === true; // may we show a UAC prompt?
  const log = typeof opts.log === 'function' ? opts.log : function () {};

  const provider = {
    supported: isWindowsPlatform(platform),
    interactive: interactive,
    lastError: '',
    snapshotSeconds: 0,
    snapshotsCreated: 0,
    _snaps: new Map(),    // volume root -> entry (live snapshot)
    _pending: new Map(),  // volume root -> entry (helper started, no info yet / failed)
    _failedVolumes: new Set(),
    _declined: false,
    _elevated: null,      // cached isElevated() answer for this run

    isActive: function () { return this._snaps.size > 0; },

    // Live file -> { path, root, volume, mapPath } inside the volume's
    // shadow copy, creating the shadow copy on first use for that
    // volume. `path` is the file itself in the snapshot; `mapPath`
    // maps ANY other live path on the same volume (e.g. the source
    // folder, for plain copies that compute relative paths from a
    // base) into the snapshot. Returns null on ANY failure (caller
    // falls back to skipping the locked file); the reason is in
    // lastError.
    snapshotPathFor: async function (livePath) {
      const volume = volumeRootOf(livePath);
      if (!volume) {
        this.lastError = 'VSS cannot snapshot this path: it is not on a local Windows volume (network and relative paths have no shadow copy).';
        return null;
      }
      const hit = this._snaps.get(volume);
      if (hit) return { path: joinSnapshotPath(hit.snapshotRoot, volume, livePath), root: hit.snapshotRoot, volume: volume, mapPath: function (p) { return joinSnapshotPath(hit.snapshotRoot, volume, p); } };
      if (this._failedVolumes.has(volume)) {
        this.lastError = 'VSS already failed for volume ' + volume + ' in this run — not retrying.';
        return null;
      }
      if (!isWindowsPlatform(platform)) {
        this.lastError = 'VSS is available on Windows only — this machine is not Windows, so locked files will be skipped.';
        this._failedVolumes.add(volume);
        return null;
      }
      if (this._declined) {
        this.lastError = 'Administrator permission was declined earlier in this run — locked files will be skipped.';
        this._failedVolumes.add(volume);
        return null;
      }
      const t0 = Date.now();
      const elevated = await this._isElevated();
      let entry = null;
      if (elevated) {
        entry = await this._startHelper(volume, true);
      } else if (interactive) {
        entry = await this._startHelper(volume, false);
      } else {
        this.lastError = 'VSS needs administrator rights and this run cannot ask for them (scheduled run) — locked files will be skipped.';
        this._failedVolumes.add(volume);
        return null;
      }
      if (!entry) { this._failedVolumes.add(volume); return null; } // lastError set by _startHelper
      // The helper writes the info file once the shadow copy exists
      // (or once creation fails). Wait for it — the user may need a
      // while to answer the UAC prompt.
      const info = await this._waitForInfo(entry);
      if (!info || !info.ok) {
        this.lastError = (info && info.error) || 'Timed out waiting for the shadow-copy helper to report back.';
        // A helper that starts late (UAC answered after our timeout)
        // must still delete its shadow at once: mark it done now.
        this._writeDoneFile(entry);
        this._pending.set(volume, entry);
        this._failedVolumes.add(volume);
        return null;
      }
      entry.shadowId = info.shadowId;
      entry.deviceObject = info.deviceObject;
      entry.snapshotRoot = String(info.deviceObject).replace(/\\+$/, '') + '\\';
      this._snaps.set(volume, entry);
      this._pending.delete(volume);
      this.snapshotSeconds += (Date.now() - t0) / 1000;
      this.snapshotsCreated++;
      log('info', 'VSS: shadow copy created for volume ' + volume + ' in ' + ((Date.now() - t0) / 1000).toFixed(1) + 's.');
      return { path: joinSnapshotPath(entry.snapshotRoot, volume, livePath), root: entry.snapshotRoot, volume: volume, mapPath: function (p) { return joinSnapshotPath(entry.snapshotRoot, volume, p); } };
    },

    // Delete every shadow copy this provider created (and tell every
    // helper that started — even one whose info never arrived — to
    // clean up). Called from the engine's `finally`, so it runs on
    // success, failure, and cancel. Idempotent. Returns
    // { released, pending, errors }: released = deletions the helper
    // confirmed, pending = done file written but unconfirmed (the
    // helper still deletes within seconds, or when it notices the
    // app process is gone).
    releaseAll: async function () {
      const out = { released: 0, pending: 0, errors: [] };
      const entries = Array.from(this._snaps.values()).concat(Array.from(this._pending.values()));
      this._snaps.clear();
      this._pending.clear();
      for (const entry of entries) {
        try { this._writeDoneFile(entry); } catch (e) {}
        const confirmed = await this._waitForDeleted(entry);
        if (confirmed) out.released++;
        else {
          out.pending++;
          out.errors.push('Shadow copy ' + (entry.shadowId || entry.volume) + ': the helper did not confirm deletion within ' + (DELETE_WAIT_MS / 1000) + 's — it deletes the shadow when it notices the run ended.');
        }
        // Best-effort removal of our own temp files (never the
        // snapshot itself — only the helper deletes that).
        for (const f of [entry.helperPath, entry.launcherPath, entry.infoPath, entry.donePath, entry.deletedPath]) {
          try { if (f && fs.existsSync(f)) fs.unlinkSync(f); } catch (e) {}
        }
      }
      return out;
    },

    // `net session` succeeds only for an elevated process (error 5
    // otherwise) — the same check cloud-mapdrive.js uses.
    _isElevated: function () {
      const self = this;
      if (self._elevated !== null) return Promise.resolve(self._elevated);
      return new Promise((resolve) => {
        if (!isWindowsPlatform(platform)) return resolve(false);
        execFile('net.exe', ['session'], { windowsHide: true, timeout: 15000 }, (err) => {
          self._elevated = !err;
          resolve(self._elevated);
        });
      });
    },

    _startHelper: async function (volume, direct) {
      const self = this;
      // F7: 128-bit tag (32 hex chars). The tag names the temp files
      // AND is echoed by the helper into the info JSON, where
      // _waitForInfo verifies it — guessing it is 2^128, not 2^48.
      const tagHex = crypto.randomBytes(16).toString('hex');
      const tag = 'techvision-vss-' + tagHex;
      const dir = os.tmpdir();
      const entry = {
        volume: volume,
        tag: tagHex,
        helperPath: path.join(dir, tag + '-helper.ps1'),
        launcherPath: null,
        infoPath: path.join(dir, tag + '-info.json'),
        donePath: path.join(dir, tag + '.done'),
        deletedPath: path.join(dir, tag + '-deleted.json'),
        child: null,
        shadowId: null,
      };
      const helperArgs = [volume, entry.infoPath, entry.donePath, entry.deletedPath, String(process.pid), String(HELPER_MAX_WAIT_S), tagHex];
      try {
        fs.writeFileSync(entry.helperPath, helperScriptText(), 'utf8');
      } catch (e) {
        self.lastError = 'VSS could not write its helper script: ' + e.message;
        self._cleanupStartFiles(entry);
        return null;
      }
      if (direct) {
        // Already elevated: run the helper as a child process we hold.
        try {
          entry.child = spawn('powershell.exe',
            ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', entry.helperPath].concat(helperArgs),
            { windowsHide: true });
          entry.child.on('error', function () {});
        } catch (e) {
          self.lastError = 'VSS could not start its helper: ' + e.message;
          self._cleanupStartFiles(entry);
          return null;
        }
        return entry;
      }
      // Not elevated: one UAC prompt to start the helper elevated.
      entry.launcherPath = path.join(dir, tag + '-launcher.ps1');
      try {
        fs.writeFileSync(entry.launcherPath, launcherScriptText(entry.helperPath, helperArgs), 'utf8');
      } catch (e) {
        self.lastError = 'VSS could not write its elevation script: ' + e.message;
        self._cleanupStartFiles(entry);
        return null;
      }
      const code = await new Promise((resolve) => {
        execFile('powershell.exe',
          ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', entry.launcherPath],
          { windowsHide: true, timeout: LAUNCHER_TIMEOUT_MS }, (err) => {
            if (err) resolve(err.code === 2 ? 2 : -1);
            else resolve(0);
          });
      });
      if (code === 2) {
        self._declined = true;
        self.lastError = 'Administrator permission was not granted — locked files will be skipped.';
        self._cleanupStartFiles(entry);
        return null;
      }
      if (code !== 0) {
        self.lastError = 'VSS could not start its elevated helper (launcher failed).';
        self._cleanupStartFiles(entry);
        return null;
      }
      return entry;
    },

    // F6: best-effort removal of the helper/launcher scripts written
    // by a _startHelper attempt that failed. The success path is
    // untouched (releaseAll cleans files for live/pending entries).
    // Never throws: cleanup must not mask the original failure.
    // Covers the partial-write case too — a file may exist even
    // though its writeFileSync threw.
    _cleanupStartFiles: function (entry) {
      if (!entry) return;
      for (const f of [entry.helperPath, entry.launcherPath]) {
        try { if (f && fs.existsSync(f)) fs.unlinkSync(f); } catch (e) {}
      }
    },

    _waitForInfo: async function (entry) {
      const deadline = Date.now() + INFO_WAIT_MS;
      while (Date.now() < deadline) {
        try {
          if (fs.existsSync(entry.infoPath)) {
            // 2026-11-30: the helper writes this file with
            // `Out-File -Encoding utf8` under Windows PowerShell
            // 5.1, which ALWAYS writes a UTF-8 BOM — and
            // JSON.parse throws on a leading U+FEFF. Without the
            // strip below, a perfectly valid info file was never
            // accepted (the throw was caught as "half-written file:
            // keep polling") and _waitForInfo polled to its 120 s
            // deadline and returned null, so every locked file was
            // SKIPPED and VSS silently never worked on real
            // Windows. Strip one leading BOM before parsing; the
            // tag check below still runs unchanged.
            const info = JSON.parse(fs.readFileSync(entry.infoPath, 'utf8').replace(/^\uFEFF/, ''));
            // F7: accept the info file ONLY when it echoes back this
            // run's 128-bit tag. A pre-placed forgery (no tag, or a
            // guessed/wrong tag) is ignored and polling continues —
            // the real helper overwrites the file when it reports,
            // so a forgery can only delay, never poison, the read.
            // An entry without a tag accepts nothing (safe default).
            if (info && entry.tag && info.tag === entry.tag) return info;
            if (!entry._tagMismatchLogged) {
              entry._tagMismatchLogged = true;
              log('warn', 'VSS: ignoring an info file whose tag does not match this run — waiting for the helper to report.');
            }
          }
        } catch (e) { /* half-written file: keep polling */ }
        // If our own direct child already exited without writing an
        // info file, it is never coming back.
        if (entry.child && entry.child.exitCode !== null && !fs.existsSync(entry.infoPath)) return null;
        await sleep(250);
      }
      return null;
    },

    _writeDoneFile: function (entry) {
      try { fs.writeFileSync(entry.donePath, 'done', 'utf8'); } catch (e) {}
    },

    _waitForDeleted: async function (entry) {
      const deadline = Date.now() + DELETE_WAIT_MS;
      while (Date.now() < deadline) {
        try {
          if (fs.existsSync(entry.deletedPath)) {
            // 2026-11-30: same BOM strip as _waitForInfo — the
            // helper writes this marker with `Out-File -Encoding
            // utf8` under Windows PowerShell 5.1, which ALWAYS
            // writes a UTF-8 BOM. Without the strip, the marker
            // was never accepted and _waitForDeleted stalled the
            // full 20 s per snapshot with a false "deletion
            // unconfirmed" warning (the shadow itself was still
            // deleted by the helper). The tag check below still
            // runs unchanged.
            const marker = JSON.parse(fs.readFileSync(entry.deletedPath, 'utf8').replace(/^\uFEFF/, ''));
            // Tag-verified, same class as the F7 info check: accept
            // the deleted marker ONLY when it echoes back this run's
            // 128-bit tag. A pre-placed forgery (no tag, or a
            // guessed/wrong tag) is ignored and polling continues —
            // the real helper overwrites the file when it reports,
            // so a forgery can only delay, never poison, the read.
            // An entry without a tag accepts nothing (safe default).
            // A half-written file throws in JSON.parse and is
            // retried on the next poll, as before.
            if (marker && entry.tag && marker.tag === entry.tag) return true;
            if (!entry._deletedTagMismatchLogged) {
              entry._deletedTagMismatchLogged = true;
              log('warn', 'VSS: ignoring a deleted marker whose tag does not match this run — waiting for the helper to confirm.');
            }
          }
        } catch (e) { /* half-written file: keep polling */ }
        if (entry.child && entry.child.exitCode !== null && !fs.existsSync(entry.deletedPath)) return false;
        await sleep(250);
      }
      return false;
    },
  };
  return provider;
}

module.exports = {
  createVssProvider: createVssProvider,
  volumeRootOf: volumeRootOf,
  joinSnapshotPath: joinSnapshotPath,
  isVssSupported: function () { return isWindowsPlatform(); },
};
