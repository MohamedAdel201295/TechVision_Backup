/**
 * TechVision Backup Client (Phase 1) — server drive enumeration.
 *
 * The Backup Client's Disk Management screen shows the SERVER's drives
 * with total size, free space and fill percentage — view only. The
 * server calls listServerDrives() when answering GET /api/backup/drives.
 *
 * Windows (the real server): PowerShell Win32_LogicalDisk, WMIC as a
 * fallback. Linux (the sandbox rig, so probes show real sizes):
 * mounted filesystems from /proc/mounts + fs.statfsSync.
 *
 * Drive-full warnings (documented thresholds — the client shows the
 * same text the server computes here):
 *   critical — free < 5% of the drive OR free < 1 GB
 *   warning  — free < 10% of the drive OR free < 5 GB
 *   ok       — anything else
 * A drive with an unknown size (total 0) reports status 'unknown'
 * and never warns — a missing number must not cry wolf.
 */
'use strict';

const fs = require('fs');
const { execFile } = require('child_process');

const WARN_FREE_PCT = 10;
const WARN_FREE_BYTES = 5 * 1024 * 1024 * 1024;
const CRIT_FREE_PCT = 5;
const CRIT_FREE_BYTES = 1 * 1024 * 1024 * 1024;

// Status of one drive from its total/free bytes. Pure function so the
// thresholds are testable without touching a real disk.
function driveStatus(total, free) {
  if (!total || total <= 0 || free == null || free < 0) return 'unknown';
  const freePct = (free / total) * 100;
  if (freePct < CRIT_FREE_PCT || free < CRIT_FREE_BYTES) return 'critical';
  if (freePct < WARN_FREE_PCT || free < WARN_FREE_BYTES) return 'warning';
  return 'ok';
}

function warningText(drive) {
  if (drive.status === 'critical') return 'Nearly full — a backup destination on this drive may fail.';
  if (drive.status === 'warning') return 'Getting full — a backup destination on this drive is running low on space.';
  return null;
}

function execTimeout(file, args, ms) {
  return new Promise(function (resolve) {
    execFile(file, args, { timeout: ms, windowsHide: true }, function (err, stdout) {
      if (err) return resolve(null);
      resolve(stdout || '');
    });
  });
}

const PS_DRIVES_COMMAND = "Get-CimInstance Win32_LogicalDisk -Filter \"DriveType=3\" | Select-Object DeviceID,VolumeName,Size,FreeSpace,FileSystem | ConvertTo-Json -Compress";

function parsePsDrives(text) {
  const trimmed = (text || '').trim();
  if (!trimmed) return [];
  let data;
  try { data = JSON.parse(trimmed); } catch (e) { return []; }
  const rows = Array.isArray(data) ? data : [data];
  const out = [];
  for (const r of rows) {
    const letter = String(r.DeviceID || '').replace(':', '').toUpperCase();
    if (!/^[A-Z]$/.test(letter)) continue;
    const total = Number(r.Size) || 0;
    const free = Number(r.FreeSpace) || 0;
    out.push({
      id: letter + ':',
      name: letter + ':',
      label: String(r.VolumeName || '').trim(),
      total: total,
      free: free,
      usedPct: total > 0 ? Math.round(((total - free) / total) * 100) : 0,
      filesystem: String(r.FileSystem || '').trim(),
    });
  }
  return out;
}

function parseWmicDrives(text) {
  // CSV: Node,DeviceID,FileSystem,FreeSpace,Size,VolumeName
  const out = [];
  for (const line of String(text || '').split(/\r?\n/)) {
    const parts = line.split(',');
    if (parts.length < 6) continue;
    const letter = (parts[1] || '').replace(':', '').trim().toUpperCase();
    if (!/^[A-Z]$/.test(letter)) continue;
    const total = Number(parts[4]) || 0;
    const free = Number(parts[3]) || 0;
    out.push({
      id: letter + ':',
      name: letter + ':',
      label: String(parts[5] || '').trim(),
      total: total,
      free: free,
      usedPct: total > 0 ? Math.round(((total - free) / total) * 100) : 0,
      filesystem: String(parts[2] || '').trim(),
    });
  }
  return out;
}

async function listWindowsDrives() {
  const ps = await execTimeout('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', PS_DRIVES_COMMAND], 15000);
  if (ps) {
    const drives = parsePsDrives(ps);
    if (drives.length) return drives;
  }
  const wmic = await execTimeout('wmic', ['logicaldisk', 'where', 'DriveType=3', 'get', 'DeviceID,FileSystem,FreeSpace,Size,VolumeName', '/format:csv'], 10000);
  if (wmic) return parseWmicDrives(wmic);
  return [];
}

// Filesystem types that are not real disks — listing them would fill
// Disk Management with kernel pseudo-mounts (/proc, /sys, cgroups).
// 'overlay' is deliberately NOT in this list: in a container it IS
// the real disk backing /, and the sandbox rig runs on it.
const PSEUDO_FS = new Set([
  'proc', 'sysfs', 'cgroup', 'cgroup2', 'devpts', 'mqueue', 'devtmpfs',
  'securityfs', 'pstore', 'debugfs', 'tracefs', 'fusectl', 'configfs',
  'tmpfs', 'ramfs', 'autofs', 'binfmt_misc', 'bpf', 'sockfs', 'pipefs',
  'anon_inodefs', 'nsfs', 'efivarfs', 'fuse', 'fuseblk',
]);

function listLinuxDrives() {
  const out = [];
  const seenDevices = new Set();
  let mounts = '';
  try { mounts = fs.readFileSync('/proc/mounts', 'utf8'); } catch (e) { return []; }
  for (const line of mounts.split('\n')) {
    const parts = line.split(/\s+/);
    if (parts.length < 3) continue;
    const device = parts[0];
    const mountpoint = parts[1];
    const fstype = parts[2];
    if (!mountpoint || mountpoint === '/') {
      // The root filesystem is always listed, even when its device
      // is an odd name — fall through to the statfs check below.
    } else if (PSEUDO_FS.has(fstype)) {
      continue;
    }
    let st;
    try { st = fs.statfsSync(mountpoint); } catch (e) { continue; }
    if (!st || !st.blocks || !st.bsize) continue;
    // Same backing device mounted twice (bind mounts): show it once.
    let devKey = null;
    try { devKey = device + ':' + fs.statSync(mountpoint).dev; } catch (e) { devKey = device; }
    if (seenDevices.has(devKey)) continue;
    seenDevices.add(devKey);
    const total = st.blocks * st.bsize;
    const free = st.bavail * st.bsize;
    if (total <= 0) continue;
    out.push({
      id: mountpoint,
      name: mountpoint,
      label: device,
      total: total,
      free: free,
      usedPct: Math.round(((total - free) / total) * 100),
      filesystem: fstype,
    });
  }
  // Root first, then the rest alphabetically — the same stable order
  // on every call, so the client never re-sorts a live list.
  out.sort((a, b) => (a.name === '/' ? -1 : b.name === '/' ? 1 : a.name.localeCompare(b.name)));
  return out;
}

// The server's drives, each with a status + warning text (see the
// header for the thresholds). Never throws: a failed enumeration is
// an empty list, and the endpoint says so instead of crashing the
// server — Disk Management is a view, not a reason to die.
async function listServerDrives() {
  let drives = [];
  try {
    if (process.platform === 'win32') drives = await listWindowsDrives();
    else drives = listLinuxDrives();
  } catch (e) {
    drives = [];
  }
  return drives.map((d) => {
    const status = driveStatus(d.total, d.free);
    const drive = Object.assign({}, d, { status: status });
    const warning = warningText(drive);
    if (warning) drive.warning = warning;
    return drive;
  });
}

module.exports = { listServerDrives, driveStatus, warningText, parsePsDrives, parseWmicDrives, WARN_FREE_PCT, WARN_FREE_BYTES, CRIT_FREE_PCT, CRIT_FREE_BYTES };
