/**
 * TechVision Backup Client (Phase 2) — full Server Disk Management.
 *
 * Admin-only, from the Backup Client tab: list disks / partitions /
 * volumes, change a drive letter, extend / shrink a volume, create a
 * volume, format a volume — on the SERVER machine. Every mutating
 * call is audited server-side (cloud-server.js) and refused there
 * for non-Admins; this module only executes, after strict input
 * validation. The UI confirms every mutating op before calling.
 *
 * Windows (the real server): PowerShell Get-Disk / Get-Partition /
 * Get-Volume for listing, Set-/Resize-/New-Partition and
 * Format-Volume for mutations. PowerShell is invoked with execFile
 * (no shell), one -Command argument, and every user-supplied value
 * is validated against a strict allowlist BEFORE it reaches the
 * command — a value that fails validation never becomes part of a
 * PowerShell string. Sizes are numbers, never pasted text.
 *
 * Non-Windows (the sandbox rig): every call fails gracefully as
 * { supported: false, error: '...' } — disk mutation is a
 * Windows-only operation. The API surface, role refusals and input
 * validation are what the sandbox proves; real mutation is
 * device-proof on Mohamed's Windows machines later.
 *
 * Volume identity: a drive letter ('C:') or a volume GUID path
 * ('\\?\Volume{...}\'). A drive letter is what the UI shows; the
 * GUID form is accepted so a letter-less volume can still be
 * managed. Anything else is rejected.
 */
'use strict';

const { execFile } = require('child_process');

const SUPPORTED_ERROR = 'Disk management is only available on the Windows server.';
const FILESYSTEMS = ['NTFS', 'exFAT', 'FAT32', 'ReFS'];

// --- strict input validation (pure, unit-testable) ---

function validateDriveLetter(v) {
  const s = String(v == null ? '' : v).trim().toUpperCase().replace(/:$/, '');
  if (!/^[A-Z]$/.test(s)) return { ok: false, error: 'Drive letter must be a single letter A-Z.' };
  return { ok: true, value: s };
}

function validateVolumeId(v) {
  const s = String(v == null ? '' : v).trim();
  if (/^[A-Za-z]:$/.test(s)) return { ok: true, value: s.toUpperCase(), kind: 'letter' };
  if (/^\\\\\?\\Volume\{[0-9a-fA-F-]{36}\}\\$/.test(s)) return { ok: true, value: s, kind: 'guid' };
  return { ok: false, error: 'Volume must be a drive letter (e.g. D:) or a volume GUID path.' };
}

function validateSizeMB(v, what) {
  const n = Number(v);
  if (!Number.isFinite(n) || !Number.isInteger(n) || n <= 0) {
    return { ok: false, error: (what || 'Size') + ' must be a whole number of MB greater than 0.' };
  }
  if (n > 16 * 1024 * 1024) return { ok: false, error: (what || 'Size') + ' is unreasonably large (max 16 TB).' };
  return { ok: true, value: n };
}

function validateDiskNumber(v) {
  const n = Number(v);
  if (!Number.isFinite(n) || !Number.isInteger(n) || n < 0 || n > 255) {
    return { ok: false, error: 'Disk number must be a whole number between 0 and 255.' };
  }
  return { ok: true, value: n };
}

function validateLabel(v) {
  const s = String(v == null ? '' : v).trim();
  if (!s) return { ok: true, value: '' };
  if (s.length > 32) return { ok: false, error: 'Volume label must be at most 32 characters.' };
  if (/[<>:"/\\|?*\x00-\x1f]/.test(s)) return { ok: false, error: 'Volume label contains characters Windows does not allow in a label.' };
  return { ok: true, value: s };
}

function validateFilesystem(v) {
  const s = String(v == null ? '' : v).trim();
  const found = FILESYSTEMS.find((f) => f.toLowerCase() === s.toLowerCase());
  if (!found) return { ok: false, error: 'File system must be one of: ' + FILESYSTEMS.join(', ') + '.' };
  return { ok: true, value: found };
}

function validateQuick(v) {
  return { ok: true, value: v !== false };
}

// --- PowerShell execution (Windows only) ---

function execPs(script, timeoutMs) {
  return new Promise((resolve) => {
    execFile('powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', script],
      { timeout: timeoutMs || 60000, windowsHide: true },
      (err, stdout, stderr) => {
        if (err) {
          const msg = String((stderr && stderr.trim()) || (err && err.message) || 'PowerShell failed.').split('\n')[0].slice(0, 300);
          return resolve({ ok: false, error: msg });
        }
        resolve({ ok: true, stdout: stdout || '' });
      });
  });
}

// A validated value is safe to embed in a single-quoted PowerShell
// string only after doubling any single quote it contains —
// validateVolumeId / validateLabel already reject the dangerous
// characters, so this is belt-and-braces, not the validation itself.
function psQuote(s) {
  return "'" + String(s).replace(/'/g, "''") + "'";
}

const PS_LIST_COMMAND = [
  '$d = Get-Disk | Select-Object Number,FriendlyName,Size,AllocatedSize,PartitionStyle,OperationalStatus,HealthStatus,BusType;',
  // Each partition also carries its volume's UniqueId (the
  // \\?\Volume{guid}\ path): that is the ONLY link between a
  // letter-less volume and its partition flags, so the boot/system
  // guard can find a GUID volume too. Without it the inventory
  // could only map a volume by drive letter.
  '$p = Get-Partition | ForEach-Object { $pv = $_ | Get-Volume -ErrorAction SilentlyContinue; $_ | Select-Object DiskNumber,PartitionNumber,DriveLetter,Size,Type,IsActive,IsBoot,IsSystem,@{ Name="VolumeUniqueId"; Expression={ if ($pv) { @($pv)[0].UniqueId } else { $null } } }; };',
  '$v = Get-Volume | Select-Object DriveLetter,UniqueId,FileSystemLabel,FileSystem,Size,SizeRemaining,HealthStatus,DriveType;',
  '@{ disks = $d; partitions = $p; volumes = $v } | ConvertTo-Json -Compress -Depth 3',
].join(' ');

function parsePsDisks(text) {
  const trimmed = String(text || '').trim();
  if (!trimmed) return { disks: [], partitions: [], volumes: [] };
  let data;
  try { data = JSON.parse(trimmed); } catch (e) { return { disks: [], partitions: [], volumes: [] }; }
  const asArray = (v) => (Array.isArray(v) ? v : (v ? [v] : []));
  const disks = asArray(data.disks).map((d) => ({
    number: Number(d.Number),
    name: String(d.FriendlyName || ''),
    total: Number(d.Size) || 0,
    allocated: Number(d.AllocatedSize) || 0,
    partitionStyle: String(d.PartitionStyle || ''),
    operationalStatus: String(d.OperationalStatus || ''),
    healthStatus: String(d.HealthStatus || ''),
    busType: String(d.BusType || ''),
  })).filter((d) => Number.isInteger(d.number));
  const partitions = asArray(data.partitions).map((p) => ({
    diskNumber: Number(p.DiskNumber),
    partitionNumber: Number(p.PartitionNumber),
    driveLetter: p.DriveLetter ? String(p.DriveLetter).toUpperCase() : null,
    size: Number(p.Size) || 0,
    type: String(p.Type || ''),
    isActive: !!p.IsActive,
    isBoot: !!p.IsBoot,
    isSystem: !!p.IsSystem,
    // The volume GUID this partition belongs to (null when the
    // partition has no volume, e.g. a recovery partition, or when
    // the data predates this field): the boot/system guard matches
    // GUID-identified volumes against this.
    volumeUniqueId: p.VolumeUniqueId ? String(p.VolumeUniqueId) : null,
  })).filter((p) => Number.isInteger(p.diskNumber) && Number.isInteger(p.partitionNumber));
  const volumes = asArray(data.volumes).map((v) => ({
    driveLetter: v.DriveLetter ? String(v.DriveLetter).toUpperCase() : null,
    // The volume's own GUID path (null in old/stubbed data): how a
    // letter-less volume is addressed.
    uniqueId: v.UniqueId ? String(v.UniqueId) : null,
    label: String(v.FileSystemLabel || ''),
    filesystem: String(v.FileSystem || ''),
    total: Number(v.Size) || 0,
    free: Number(v.SizeRemaining) || 0,
    usedPct: (Number(v.Size) || 0) > 0 ? Math.round(((Number(v.Size) - Number(v.SizeRemaining)) / Number(v.Size)) * 100) : 0,
    healthStatus: String(v.HealthStatus || ''),
    driveType: String(v.DriveType || ''),
  }));
  return { disks, partitions, volumes };
}

// --- boot/system guard (pure, unit-testable with stubbed data) ---

// Find the partition backing a volume in a parsed inventory.
// `vol` is a validated volume id ({ ok, value, kind } from
// validateVolumeId). Letter volumes match by drive letter; GUID
// volumes match by the partition's VolumeUniqueId (the list query
// records each partition's volume GUID, so a letter-less volume is
// found too). GUIDs compare case-insensitively — Windows returns
// them in mixed case. Returns the partition object, or null when
// the volume is not in the inventory.
function findVolumePartition(inv, vol) {
  if (!inv || !vol || !vol.ok || !Array.isArray(inv.partitions)) return null;
  if (vol.kind === 'letter') {
    const letter = String(vol.value).replace(':', '');
    return inv.partitions.find((p) => p.driveLetter === letter) || null;
  }
  const guid = String(vol.value).toLowerCase();
  return inv.partitions.find((p) => p.volumeUniqueId && String(p.volumeUniqueId).toLowerCase() === guid) || null;
}

// Is this volume the one Windows booted from, or the one Windows
// itself lives on? Either flag refuses a letter change and a
// format — losing the boot/system volume mid-run bricks the
// server. Applies to letter AND GUID volumes alike.
function isBootSystemVolume(inv, vol) {
  const mine = findVolumePartition(inv, vol);
  return !!(mine && (mine.isBoot || mine.isSystem));
}

// F4: fail CLOSED. The boot/system guard can only run on a readable
// inventory — when the inventory cannot be read (PowerShell failed,
// empty result) the mutation is refused instead of proceeding
// unguarded. Returns an error string, or null when the inventory
// is usable and the volume is not boot/system. `what` is the verb
// phrase for the message ('change the drive letter of', 'format',
// 'extend', 'shrink').
function guardNotBootSystem(inv, vol, what) {
  if (!inv || inv.error || !Array.isArray(inv.partitions) || !inv.partitions.length) {
    return 'Could not read the disk inventory — refusing to ' + what + ' without the boot/system check.';
  }
  if (isBootSystemVolume(inv, vol)) return 'Refusing to ' + what + ' the boot/system volume.';
  return null;
}

// Detailed disk inventory for the Admin Disk Management screen.
// Windows: real disks/partitions/volumes. Anywhere else:
// { supported: false } — the caller shows "not supported here".
async function listServerDisks() {
  if (process.platform !== 'win32') return { supported: false, platform: process.platform, error: SUPPORTED_ERROR, disks: [], partitions: [], volumes: [] };
  const r = await execPs(PS_LIST_COMMAND, 30000);
  if (!r.ok) return { supported: true, platform: 'win32', error: r.error, disks: [], partitions: [], volumes: [] };
  const parsed = parsePsDisks(r.stdout);
  return Object.assign({ supported: true, platform: 'win32' }, parsed);
}

// Change a volume's drive letter. Refuses the system/boot volume
// letters and the letter the volume already has; refuses a letter
// already in use (PowerShell would fail anyway — this gives the
// clear message first).
async function setDriveLetter(volume, newLetter) {
  // Validation runs BEFORE the platform check, on purpose: the
  // sandbox (Linux) proves validation even though it cannot prove
  // the mutation itself — a bad letter is a 400 there, not a 501.
  const vol = validateVolumeId(volume);
  if (!vol.ok) return { ok: false, error: vol.error };
  const letter = validateDriveLetter(newLetter);
  if (!letter.ok) return { ok: false, error: letter.error };
  if (process.platform !== 'win32') return { ok: false, supported: false, error: SUPPORTED_ERROR };
  if (vol.kind === 'letter' && vol.value === letter.value + ':') {
    return { ok: false, error: 'The volume already uses drive letter ' + letter.value + ':' };
  }
  // Never move the letter off the volume Windows booted from, or
  // the volume Windows itself lives on — losing C: mid-run bricks
  // the server. The inventory records each partition's volume GUID,
  // so a letter-less GUID volume is checked by its partition flags
  // too (isBootSystemVolume matches GUID volumes, not just letters).
  // F4: fail closed — an unreadable inventory refuses the change
  // instead of skipping the guard.
  const inv = await listServerDisks();
  const guardErr = guardNotBootSystem(inv, vol, 'change the drive letter of');
  if (guardErr) return { ok: false, error: guardErr };
  if (inv.partitions.some((p) => p.driveLetter === letter.value)) {
    return { ok: false, error: 'Drive letter ' + letter.value + ': is already in use.' };
  }
  const target = vol.kind === 'letter'
    ? 'Get-Partition -DriveLetter ' + psQuote(vol.value.replace(':', ''))
    : 'Get-Volume -UniqueId ' + psQuote(vol.value) + ' | Get-Partition';
  const r = await execPs(target + ' | Set-Partition -NewDriveLetter ' + psQuote(letter.value) + ' -ErrorAction Stop', 30000);
  if (!r.ok) return { ok: false, error: r.error };
  return { ok: true };
}

// Extend a volume by sizeMB (grow into free space on its disk), or
// to the maximum available when sizeMB is omitted.
async function extendVolume(volume, sizeMB) {
  const vol = validateVolumeId(volume);
  if (!vol.ok) return { ok: false, error: vol.error };
  let sizeCheck = null;
  if (sizeMB !== undefined && sizeMB !== null && String(sizeMB) !== '') {
    sizeCheck = validateSizeMB(sizeMB, 'Extend size');
    if (!sizeCheck.ok) return { ok: false, error: sizeCheck.error };
  }
  if (process.platform !== 'win32') return { ok: false, supported: false, error: SUPPORTED_ERROR };
  // F4: the boot/system guard applies to extend too — growing the
  // boot/system volume is a mutation of the volume Windows runs
  // from — and it fails closed on an unreadable inventory.
  const inv = await listServerDisks();
  const guardErr = guardNotBootSystem(inv, vol, 'extend');
  if (guardErr) return { ok: false, error: guardErr };
  let growBytes = null;
  if (sizeCheck) growBytes = sizeCheck.value * 1024 * 1024;
  const target = vol.kind === 'letter'
    ? 'Get-Partition -DriveLetter ' + psQuote(vol.value.replace(':', ''))
    : 'Get-Volume -UniqueId ' + psQuote(vol.value) + ' | Get-Partition';
  let script = target + ' | Resize-Partition -ErrorAction Stop';
  if (growBytes !== null) {
    // Resize-Partition -Size is the NEW total size, not the growth:
    // read the current size first and add the growth to it.
    const cur = vol.kind === 'letter'
      ? (inv.volumes || []).find((v) => v.driveLetter === vol.value.replace(':', ''))
      : null;
    if (!cur || !cur.total) return { ok: false, error: 'Could not read the volume size — extend by an explicit size needs it.' };
    script = target + ' | Resize-Partition -Size ' + String(cur.total + growBytes) + ' -ErrorAction Stop';
  }
  const r = await execPs(script, 60000);
  if (!r.ok) return { ok: false, error: r.error };
  return { ok: true };
}

// Shrink a volume to a new total size of sizeMB (the volume keeps
// sizeMB, the rest becomes free space on the disk).
async function shrinkVolume(volume, sizeMB) {
  const vol = validateVolumeId(volume);
  if (!vol.ok) return { ok: false, error: vol.error };
  const s = validateSizeMB(sizeMB, 'New size');
  if (!s.ok) return { ok: false, error: s.error };
  if (process.platform !== 'win32') return { ok: false, supported: false, error: SUPPORTED_ERROR };
  // F4: the boot/system guard applies to shrink too — shrinking
  // the volume Windows runs from can brick the server — and it
  // fails closed on an unreadable inventory.
  const inv = await listServerDisks();
  const guardErr = guardNotBootSystem(inv, vol, 'shrink');
  if (guardErr) return { ok: false, error: guardErr };
  const target = vol.kind === 'letter'
    ? 'Get-Partition -DriveLetter ' + psQuote(vol.value.replace(':', ''))
    : 'Get-Volume -UniqueId ' + psQuote(vol.value) + ' | Get-Partition';
  const r = await execPs(target + ' | Resize-Partition -Size ' + String(s.value * 1024 * 1024) + ' -ErrorAction Stop', 60000);
  if (!r.ok) return { ok: false, error: r.error };
  return { ok: true };
}

// Create a new volume on a disk: a partition using sizeMB of the
// disk's free space (or all of it when sizeMB is omitted), assigned
// the requested letter, then formatted with the requested file
// system and label. Two PowerShell steps, both validated above.
async function createVolume(diskNumber, sizeMB, letter, filesystem, label) {
  const disk = validateDiskNumber(diskNumber);
  if (!disk.ok) return { ok: false, error: disk.error };
  const letV = validateDriveLetter(letter);
  if (!letV.ok) return { ok: false, error: letV.error };
  const fsV = validateFilesystem(filesystem);
  if (!fsV.ok) return { ok: false, error: fsV.error };
  const lab = validateLabel(label);
  if (!lab.ok) return { ok: false, error: lab.error };
  let sizeCheck = null;
  if (sizeMB !== undefined && sizeMB !== null && String(sizeMB) !== '') {
    sizeCheck = validateSizeMB(sizeMB, 'Size');
    if (!sizeCheck.ok) return { ok: false, error: sizeCheck.error };
  }
  if (process.platform !== 'win32') return { ok: false, supported: false, error: SUPPORTED_ERROR };
  let sizeBytes = sizeCheck ? sizeCheck.value * 1024 * 1024 : null;
  // F4 (same fail-closed principle): creating a partition without
  // a readable inventory cannot check the letter or the disk, so
  // it is refused instead of letting PowerShell fail later with a
  // murkier error.
  const inv = await listServerDisks();
  if (inv.error || !Array.isArray(inv.partitions) || !inv.partitions.length || !Array.isArray(inv.disks)) {
    return { ok: false, error: 'Could not read the disk inventory — refusing to create a volume without checking it.' };
  }
  if (inv.partitions.some((p) => p.driveLetter === letV.value)) {
    return { ok: false, error: 'Drive letter ' + letV.value + ': is already in use.' };
  }
  if (!inv.disks.some((d) => d.number === disk.value)) {
    return { ok: false, error: 'No disk number ' + disk.value + ' on this server.' };
  }
  const sizeArg = sizeBytes !== null ? ' -Size ' + String(sizeBytes) : ' -UseMaximumSize';
  const mk = await execPs(
    'New-Partition -DiskNumber ' + String(disk.value) + sizeArg +
    ' -DriveLetter ' + psQuote(letV.value) + ' -ErrorAction Stop | Out-Null', 60000);
  if (!mk.ok) return { ok: false, error: mk.error };
  const fmt = await execPs(
    'Format-Volume -DriveLetter ' + psQuote(letV.value) +
    ' -FileSystem ' + psQuote(fsV.value) +
    ' -NewFileSystemLabel ' + psQuote(lab.value) +
    ' -Confirm:$false -Force -ErrorAction Stop | Out-Null', 120000);
  if (!fmt.ok) return { ok: false, error: 'Partition created as ' + letV.value + ': but formatting failed: ' + fmt.error };
  return { ok: true, driveLetter: letV.value + ':' };
}

// Format an existing volume. Refuses the boot/system volume —
// formatting it would brick the server — and refuses a format
// whose file system is not in the allowlist (validated above).
async function formatVolume(volume, filesystem, label, quick) {
  const vol = validateVolumeId(volume);
  if (!vol.ok) return { ok: false, error: vol.error };
  const fsV = validateFilesystem(filesystem);
  if (!fsV.ok) return { ok: false, error: fsV.error };
  const lab = validateLabel(label);
  if (!lab.ok) return { ok: false, error: lab.error };
  if (process.platform !== 'win32') return { ok: false, supported: false, error: SUPPORTED_ERROR };
  const q = validateQuick(quick);
  // Refuse the boot/system volume for BOTH kinds, before branching:
  // the check used to sit inside the letter branch only, so a GUID
  // boot/system volume could be formatted. Letter behavior is
  // unchanged — the same refusal, now shared. F4: fail closed —
  // an unreadable inventory refuses the format instead of skipping
  // the guard.
  const inv = await listServerDisks();
  const guardErr = guardNotBootSystem(inv, vol, 'format');
  if (guardErr) return { ok: false, error: guardErr };
  if (vol.kind === 'letter') {
    const r = await execPs(
      'Format-Volume -DriveLetter ' + psQuote(vol.value.replace(':', '')) +
      ' -FileSystem ' + psQuote(fsV.value) +
      ' -NewFileSystemLabel ' + psQuote(lab.value) +
      (q.value ? ' -Full:$false' : ' -Full:$true') +
      ' -Confirm:$false -Force -ErrorAction Stop | Out-Null', 300000);
    if (!r.ok) return { ok: false, error: r.error };
    return { ok: true };
  }
  const r = await execPs(
    'Get-Volume -UniqueId ' + psQuote(vol.value) +
    ' | Format-Volume -FileSystem ' + psQuote(fsV.value) +
    ' -NewFileSystemLabel ' + psQuote(lab.value) +
    (q.value ? ' -Full:$false' : ' -Full:$true') +
    ' -Confirm:$false -Force -ErrorAction Stop | Out-Null', 300000);
  if (!r.ok) return { ok: false, error: r.error };
  return { ok: true };
}

module.exports = {
  listServerDisks, setDriveLetter, extendVolume, shrinkVolume, createVolume, formatVolume,
  validateDriveLetter, validateVolumeId, validateSizeMB, validateDiskNumber, validateLabel, validateFilesystem,
  parsePsDisks, findVolumePartition, isBootSystemVolume, guardNotBootSystem, FILESYSTEMS, SUPPORTED_ERROR,
};
