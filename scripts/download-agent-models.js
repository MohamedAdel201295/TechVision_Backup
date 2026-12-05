/**
 * TechVision Agent — download + verify the voice models and engine
 * binaries into src/agent/models/ and src/agent/bin/.
 *
 * Runs as `npm run download:agent-models` and as part of `prebuild`
 * (before scripts/rebuild-agent-native.js, which needs the ONNX
 * Runtime library from here). It is VERIFY-FIRST: every file already
 * present with the right size (and SHA-256 where one is pinned) is
 * left untouched, so a repeat run downloads nothing.
 *
 * Sources (all official releases, pinned versions):
 *   Whisper base   ggml-base.bin — whisper.cpp / ggerganov (Hugging Face)
 *   Qwen 0.5B      Qwen2.5-0.5B-Instruct Q4_K_M GGUF — Qwen (Hugging Face)
 *   Piper voice    ar_JO-kareem-medium.onnx + .json — rhasspy/piper-voices
 *   Silero VAD     silero_vad.onnx — snakers4/silero-vad (GitHub)
 *   Engines        whisper.cpp / llama.cpp b13002 / piper release
 *                  tarballs (Linux) or zips (Windows)
 *   ONNX Runtime   1.31.0 — Microsoft (Windows: the official NuGet
 *                  package Microsoft.ML.OnnxRuntime, which also carries
 *                  onnxruntime.lib for the cargo link step; the GitHub
 *                  repo microsoft/onnxruntime vanished 2026-11-17 — repo
 *                  + releases all 404. Linux: the PyPI wheel, which is
 *                  where the sandbox copy actually came from.)
 *
 * Offline / sandbox: set TV_AGENT_MODEL_CACHE to a directory holding
 * already-downloaded files (e.g. the Phase 0 models-cache). Missing
 * files are copied from the cache when the download fails, and the run
 * FAILS loudly naming the file when neither source has it — a build
 * must never ship with a silently missing voice engine.
 *
 * Piper IR re-stamp: the voice model ships as ONNX IR 9, but the
 * piper binary bundles onnxruntime 1.14.1 (max IR 8) and refuses to
 * load it ("Unsupported model IR version: 9" — reproduced in the
 * sandbox 2026-12-05). The shipped copy is re-stamped byte 1: 09->08
 * AFTER the SHA-256 check on the downloaded bytes. One header byte,
 * weights untouched; verified by actually running piper on the
 * stamped file. The manifest records stamped:true.
 *
 * Size cap: the Setup budget is 1,000,000,000 bytes (plan v5 p.9).
 * The manifest is written to src/agent/models/manifest.json and the
 * run prints the full accounting; it FAILS if models+bins exceed the
 * cap (a human must then decide what to trim — never silently drop
 * a voice).
 */
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const https = require('https');
const http = require('http');
const { execFileSync } = require('child_process');

const root = path.resolve(__dirname, '..');
const agentDir = path.join(root, 'src', 'agent');
const modelsDir = path.join(agentDir, 'models');
const binDir = path.join(agentDir, 'bin');
const ortDir = path.join(agentDir, 'native', 'ort');
const cacheDir = process.env.TV_AGENT_MODEL_CACHE || null;
const CAP_BYTES = 1000000000;

const IS_WIN = process.platform === 'win32';
const IS_MAC = process.platform === 'darwin';

// Pinned model files: size + SHA-256 measured in the sandbox 2026-12-05
// (Whisper SHA prefix 60ed5bc3 matches plan v5 p.9 footnote).
const MODELS = [
  {
    name: 'ggml-base.bin', size: 147951465,
    sha256: '60ed5bc3dd14eea856493d334349b405782ddcaf0028d4b5df4088345fba2efe',
    url: 'https://huggingface.co/ggerganov/whisper.cpp/resolve/main/ggml-base.bin',
  },
  {
    name: 'qwen2.5-0.5b-instruct-q4_k_m.gguf', size: 491400032,
    sha256: '74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db',
    url: 'https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/main/qwen2.5-0.5b-instruct-q4_k_m.gguf',
  },
  {
    // Upstream re-issued this file 2026-12-05 (old pinned size was
    // 63149190): new size + SHA below, measured in the sandbox; the new
    // file already ships as ONNX IR 8, so the re-stamp is a no-op.
    name: 'ar_JO-kareem-medium.onnx', size: 63201294,
    sha256: '9e95cab07b679da603bba17c4dec7ab3111320571964ee95c0379603c086491e',
    url: 'https://huggingface.co/rhasspy/piper-voices/resolve/main/ar/ar_JO/kareem/medium/ar_JO-kareem-medium.onnx',
    restampIr8: true,
  },
  {
    name: 'ar_JO-kareem-medium.onnx.json', size: 5024,
    sha256: 'ea6d9b9d9076dbdb6bf5c98c6a141ef154959d2359709b37855727964e7d6c4d',
    url: 'https://huggingface.co/rhasspy/piper-voices/resolve/main/ar/ar_JO/kareem/medium/ar_JO-kareem-medium.onnx.json',
  },
  {
    name: 'silero_vad.onnx', size: 2204103,
    sha256: 'f6f4407b41e05e277e7f5cfd9b9ae957b1dfe763c6076a934734c0b448e09b31',
    url: 'https://raw.githubusercontent.com/snakers4/silero-vad/master/src/silero_vad/data/silero_vad.onnx',
  },
];

// Engine tarballs (pinned releases, as measured in Phase 0). Only the
// files listed under `keep` are copied into bin/ — the release
// tarballs also contain test binaries and benches we do not ship.
// Windows zips carry a size+SHA-256 pin (measured 2026-12-05) and are
// verified right after download, like the models: a truncated or
// re-issued archive must fail loudly there, not later as a confusing
// "not found after extracting".
const ENGINES = IS_WIN ? [
  // v1.8.2 renamed its Windows asset (whisper-bin-win64.zip is gone);
  // the Windows binary is whisper-bin-x64.zip in the same release.
  // All files sit under a Release/ subfolder inside the zip.
  { name: 'whisper', url: 'https://github.com/ggml-org/whisper.cpp/releases/download/v1.8.2/whisper-bin-x64.zip', bin: 'whisper-cli.exe', keep: ['whisper-cli.exe', 'whisper.dll', 'ggml.dll', 'ggml-base.dll', 'ggml-cpu.dll'], size: 3832432, sha256: 'b1514ebc099765e39fa37eb780b92a140a94c86bb0b3b3d98226b38825979732' },
  // b13002 renamed its Windows CPU asset (llama-b13002-bin-win-x64.zip
  // is gone). Keep list measured from the PE import tables 2026-12-05:
  // llama-cli-impl also pulls llama-server-impl + llama-common + mtmd;
  // ggml loads ggml-cpu-<arch>.dll at runtime, so all arch DLLs ship
  // (libomp.dll is imported by ggml-cpu-x64.dll). No libssl/libcrypto:
  // nothing in this asset imports them.
  { name: 'llama', url: 'https://github.com/ggml-org/llama.cpp/releases/download/b13002/llama-b13002-bin-win-cpu-x64.zip', bin: 'llama-cli.exe', keep: ['llama-cli.exe', 'llama-cli-impl.dll', 'llama-server-impl.dll', 'llama-common.dll', 'llama.dll', 'ggml.dll', 'ggml-base.dll', 'mtmd.dll', 'libomp.dll', /^ggml-cpu.*\.dll$/], size: 25611608, sha256: '1828900b9eb96130717f720291b344f5936c8c233ed94523dd680af0d8140f23' },
  // piper.exe imports onnxruntime.dll (not libonnxruntime.dll) and the
  // tashkeel file is named libtashkeel_model.ort in the zip.
  // All files sit under a piper/ subfolder inside the zip.
  { name: 'piper', url: 'https://github.com/rhasspy/piper/releases/download/2023.11.14-2/piper_windows_amd64.zip', bin: 'piper.exe', keep: ['piper.exe', 'espeak-ng.dll', 'piper_phonemize.dll', 'onnxruntime.dll', 'libtashkeel_model.ort', 'espeak-ng-data'], size: 22477236, sha256: 'f3c58906402b24f3a96d92145f58acba6d86c9b5db896d207f78dc80811efcea' },
] : [
  // v1.8.2 ships no ubuntu asset at all; 1.8.7's tarball is static (no
  // .so files) — whisper-cli alone. Verified in the sandbox 2026-12-05:
  // runs with the Agent's exact flags and transcribes correctly.
  { name: 'whisper', url: 'https://github.com/ggml-org/whisper.cpp/releases/download/v1.8.7/whisper-bin-ubuntu-x64.tar.gz', bin: 'whisper-cli', keep: [/^whisper-cli$/, /^libwhisper\.so/, /^libggml.*\.so/] },
  { name: 'llama', url: 'https://github.com/ggml-org/llama.cpp/releases/download/b13002/llama-b13002-bin-ubuntu-x64.tar.gz', bin: 'llama-cli', keep: [/^llama-cli$/, /^libllama.*\.so(\.\d+)?$/, /^libggml.*\.so/, /^libmtmd\.so/] }, // the anchored libllama pattern keeps libllama.so.1 but NOT the byte-identical libllama.so.1.1.1 duplicate (nothing loads it — Phase 3 trim, 6,050,584 bytes)
  { name: 'piper', url: 'https://github.com/rhasspy/piper/releases/download/2023.11.14-2/piper_linux_x86_64.tar.gz', bin: 'piper', keep: [/^piper$/, /^libespeak-ng\.so/, /^libpiper_phonemize\.so/, /^libonnxruntime\.so/, /^libtashkeel_model\.ort$/, /^espeak-ng-data$/] },
];

function fail(msg) {
  console.error('[agent-models] FAILED: ' + msg);
  process.exit(1);
}
function log(msg) { console.log('[agent-models] ' + msg); }

function sha256File(p) {
  const h = crypto.createHash('sha256');
  h.update(fs.readFileSync(p));
  return h.digest('hex');
}

function download(url, dest, redirects = 5) {
  return new Promise((resolve, reject) => {
    const lib = url.startsWith('https:') ? https : http;
    const req = lib.get(url, { headers: { 'User-Agent': 'TechVision-Agent-Setup/1.0' } }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        if (redirects <= 0) return reject(new Error('too many redirects'));
        res.resume();
        return download(new URL(res.headers.location, url).toString(), dest, redirects - 1).then(resolve, reject);
      }
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error('HTTP ' + res.statusCode + ' for ' + url));
      }
      const ws = fs.createWriteStream(dest);
      res.pipe(ws);
      ws.on('finish', () => ws.close(resolve));
      ws.on('error', reject);
    });
    req.setTimeout(120000, () => req.destroy(new Error('download timeout (120s) for ' + url)));
    req.on('error', reject);
  });
}

function cacheLookup(name) {
  if (!cacheDir) return null;
  const direct = path.join(cacheDir, name);
  if (fs.existsSync(direct)) return direct;
  // The Phase 0 cache nests engines under engines/min/<engine>/ and
  // the ONNX Runtime under ort-linux/.
  for (const sub of ['engines/min', 'engines', 'ort-linux', 'ort', '']) {
    const p = path.join(cacheDir, sub, name);
    if (fs.existsSync(p)) return p;
  }
  return null;
}

function copyTree(src, dest) {
  fs.mkdirSync(dest, { recursive: true });
  for (const e of fs.readdirSync(src, { withFileTypes: true })) {
    const s = path.join(src, e.name);
    const d = path.join(dest, e.name);
    if (e.isDirectory()) copyTree(s, d);
    else if (e.isSymbolicLink()) {
      try { fs.unlinkSync(d); } catch (_) {}
      fs.symlinkSync(fs.readlinkSync(s), d);
    } else fs.copyFileSync(s, d);
  }
}

async function ensureModel(m) {
  const dest = path.join(modelsDir, m.name);
  const ok = () => {
    if (!fs.existsSync(dest)) return false;
    if (fs.statSync(dest).size !== m.size) return false;
    // The Piper onnx is re-stamped after download: its shipped bytes
    // differ from the pinned hash by one header byte. Verify the
    // ORIGINAL hash when the file is still IR 9; a stamped file is
    // verified by size + the IR byte check below.
    if (m.restampIr8) {
      const fd = fs.openSync(dest, 'r');
      const b = Buffer.alloc(2);
      fs.readSync(fd, b, 0, 2, 0);
      fs.closeSync(fd);
      if (b[1] === 8) return true; // already stamped + right size
    }
    return sha256File(dest) === m.sha256;
  };
  if (ok()) { log('verified (present): ' + m.name); return 'present'; }
  const tmp = dest + '.download';
  let got = null;
  // Cache FIRST: a verified cached copy beats a network round-trip
  // (in the sandbox the HF Xet CDN stalls for 120s per large file).
  const c0 = cacheLookup(m.name);
  if (c0) {
    fs.copyFileSync(c0, tmp);
    if (fs.statSync(tmp).size === m.size && sha256File(tmp) === m.sha256) {
      fs.renameSync(tmp, dest);
      log('verified (cache): ' + m.name);
      return 'cache:' + c0;
    }
    log('cached copy of ' + m.name + ' failed verification — downloading.');
    fs.unlinkSync(tmp);
  }
  try {
    log('downloading ' + m.name + ' ...');
    await download(m.url, tmp);
    got = 'download';
  } catch (e) {
    log('download failed for ' + m.name + ': ' + e.message);
    if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    fail('cannot obtain ' + m.name + ' — download failed and no verified cached copy in ' + (cacheDir || '(no TV_AGENT_MODEL_CACHE set)') + '.');
  }
  // Verify the downloaded bytes BEFORE any re-stamp.
  if (fs.statSync(tmp).size !== m.size) {
    fs.unlinkSync(tmp);
    fail(m.name + ': size mismatch after ' + got + ' (expected ' + m.size + ').');
  }
  if (sha256File(tmp) !== m.sha256) {
    fs.unlinkSync(tmp);
    fail(m.name + ': SHA-256 mismatch after ' + got + ' — refusing a corrupt model.');
  }
  fs.renameSync(tmp, dest);
  log('verified (' + got + '): ' + m.name);
  return got;
}

function restampPiperIr8() {
  const p = path.join(modelsDir, 'ar_JO-kareem-medium.onnx');
  const fd = fs.openSync(p, 'r+');
  const b = Buffer.alloc(2);
  fs.readSync(fd, b, 0, 2, 0);
  if (b[1] === 9) {
    fs.writeSync(fd, Buffer.from([8]), 0, 1, 1);
    log('re-stamped ar_JO-kareem-medium.onnx IR 9 -> 8 (piper bundles ORT 1.14.1, max IR 8)');
  } else if (b[1] === 8) {
    log('ar_JO-kareem-medium.onnx already IR 8');
  } else {
    fs.closeSync(fd);
    fail('ar_JO-kareem-medium.onnx has unexpected IR version ' + b[1] + ' (expected 9 to stamp, or 8 already stamped).');
  }
  fs.closeSync(fd);
}

function keepMatch(name, keep) {
  return keep.some((k) => (k instanceof RegExp ? k.test(name) : k === name));
}

// List a directory tree as relative paths (for failure diagnostics).
// Capped so a huge tree cannot flood the build log.
function listTree(dir, limit) {
  const out = [];
  const rec = (d, prefix) => {
    if (out.length >= limit) return;
    let entries;
    try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch (_) { return; }
    for (const e of entries) {
      if (out.length >= limit) return;
      const rel = prefix + e.name;
      if (e.isDirectory()) { out.push(rel + '/'); rec(path.join(d, e.name), rel + '/'); }
      else {
        let sz = '';
        try { sz = ' (' + fs.statSync(path.join(d, e.name)).size + ' bytes)'; } catch (_) {}
        out.push(rel + sz);
      }
    }
  };
  rec(dir, '');
  return out;
}

// Extract a .zip archive. Primary: PowerShell Expand-Archive on
// Windows, python zipfile elsewhere. Throws if the extractor fails;
// callers that need a second chance use extractZipFallback.
function extractZip(arcPath, destDir) {
  if (IS_WIN) execFileSync('powershell', ['-NoProfile', '-Command', 'Expand-Archive', '-LiteralPath', arcPath, '-DestinationPath', destDir, '-Force'], { stdio: 'ignore' });
  else execFileSync('python3', ['-m', 'zipfile', '-e', arcPath, destDir], { stdio: 'ignore' });
}

// Second-chance extractor for .zip archives: bsdtar ships with
// Windows 10+ (C:\Windows\System32\tar.exe, present on the
// windows-latest runner) and reads zips with an implementation
// independent of PowerShell's Expand-Archive. Used only when the
// primary extraction "succeeded" yet the wanted file is still missing
// (release run #58, 2026-12-05: Expand-Archive exited 0 but
// whisper-cli.exe was not found afterwards, while the same zip
// extracts fine with python zipfile — the runner-side mechanism was
// never reproduced in the sandbox, so the script no longer trusts a
// single extractor).
function extractZipFallback(arcPath, destDir) {
  if (IS_WIN) execFileSync('tar', ['-xf', arcPath, '-C', destDir], { stdio: 'ignore' });
  else execFileSync('python3', ['-m', 'zipfile', '-e', arcPath, destDir], { stdio: 'ignore' });
}

async function ensureEngine(e) {
  const binPath = path.join(binDir, e.bin);
  if (fs.existsSync(binPath) && fs.statSync(binPath).size > 0) {
    log('verified (present): engine ' + e.name + ' (' + e.bin + ')');
    return 'present';
  }
  // Look for a cached extracted engine dir first (Phase 0 cache).
  const cachedDir = cacheDir ? cacheLookup(e.name) : null;
  if (cachedDir && fs.statSync(cachedDir).isDirectory()) {
    for (const entry of fs.readdirSync(cachedDir)) {
      const s = path.join(cachedDir, entry);
      const d = path.join(binDir, entry);
      if (!keepMatch(entry, e.keep)) continue;
      if (fs.statSync(s).isDirectory()) copyTree(s, d);
      else { fs.copyFileSync(s, d); if (!IS_WIN) fs.chmodSync(d, 0o755); }
    }
    if (fs.existsSync(binPath)) { log('verified (cache): engine ' + e.name); return 'cache'; }
  }
  // Otherwise download the release tarball/zip and extract the kept files.
  const tmpDir = fs.mkdtempSync(path.join(require('os').tmpdir(), 'tvagent-eng-'));
  const arcName = e.url.split('/').pop();
  const arcPath = path.join(tmpDir, arcName);
  try {
    log('downloading engine ' + e.name + ' ...');
    await download(e.url, arcPath);
  } catch (err) {
    fail('cannot obtain engine ' + e.name + ': download failed (' + err.message + ')' +
      (cacheDir ? ' and no cached copy in ' + cacheDir : ' (no TV_AGENT_MODEL_CACHE set)') + '.');
  }
  // Verify the downloaded archive BEFORE extracting (same rule as the
  // models: a truncated or re-issued archive must fail loudly here,
  // not surface later as a confusing "not found after extracting").
  if (e.size || e.sha256) {
    const arcSize = fs.statSync(arcPath).size;
    if (e.size && arcSize !== e.size) {
      fail('engine ' + e.name + ': size mismatch after download (expected ' + e.size + ', got ' + arcSize + ').');
    }
    if (e.sha256 && sha256File(arcPath) !== e.sha256) {
      fail('engine ' + e.name + ': SHA-256 mismatch after download — refusing a corrupt engine.');
    }
  }
  const extDir = path.join(tmpDir, 'x');
  fs.mkdirSync(extDir);
  try {
    if (arcName.endsWith('.zip')) extractZip(arcPath, extDir);
    else execFileSync('tar', ['-xzf', arcPath, '-C', extDir], { stdio: 'ignore' });
  } catch (err) {
    fail('cannot extract engine ' + e.name + ': ' + err.message);
  }
  // Archives nest their files under one top-level dir (whisper:
  // Release/, piper: piper/, llama: root) — walk the whole tree for
  // kept names, wherever they sit.
  const walk = (d) => {
    for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
      const s = path.join(d, entry.name);
      if (entry.isDirectory()) { if (keepMatch(entry.name, e.keep)) copyTree(s, path.join(binDir, entry.name)); else walk(s); }
      else if (keepMatch(entry.name, e.keep)) {
        const dest = path.join(binDir, entry.name);
        fs.copyFileSync(s, dest);
        if (!IS_WIN) fs.chmodSync(dest, 0o755);
      }
    }
  };
  walk(extDir);
  let tree = null;
  if (!fs.existsSync(binPath)) {
    // The primary extraction exited 0 yet the binary is missing
    // (run #58). Do not fail blind: show what extraction actually
    // produced, then retry with the independent extractor before
    // giving up — the two extractors have never both failed on the
    // same archive in testing.
    tree = listTree(extDir, 40);
    log('engine ' + e.name + ': ' + e.bin + ' not found after primary extraction; extracted tree: ' + (tree.length ? tree.join(', ') : '(empty)') + ' — retrying with fallback extractor');
    const extDir2 = path.join(tmpDir, 'x2');
    fs.mkdirSync(extDir2);
    try {
      if (arcName.endsWith('.zip')) extractZipFallback(arcPath, extDir2);
      else execFileSync('tar', ['-xzf', arcPath, '-C', extDir2], { stdio: 'ignore' });
      walk(extDir2);
      if (!fs.existsSync(binPath)) tree = tree.concat(['--- fallback tree: ' + listTree(extDir2, 40).join(', ')]);
    } catch (err) {
      log('fallback extraction failed: ' + err.message);
    }
  }
  fs.rmSync(tmpDir, { recursive: true, force: true });
  if (!fs.existsSync(binPath)) fail('engine ' + e.name + ': ' + e.bin + ' not found after extracting ' + e.url + ' (extracted: ' + (tree && tree.length ? tree.join(', ') : '(empty)') + ')');
  log('verified (download): engine ' + e.name);
  return 'download';
}

async function ensureOrt() {
  // The Rust crate links ONNX Runtime 1.31.0 (ORT_LIB_LOCATION).
  const wantSo = IS_WIN ? 'onnxruntime.dll' : 'libonnxruntime.so.1.31.0';
  const wantProv = IS_WIN ? 'onnxruntime_providers_shared.dll' : 'libonnxruntime_providers_shared.so';
  const dest = path.join(ortDir, wantSo);
  if (fs.existsSync(dest) && fs.statSync(dest).size > 1000000) {
    log('verified (present): ONNX Runtime ' + wantSo);
    return;
  }
  fs.mkdirSync(ortDir, { recursive: true });
  // Cache FIRST (same reason as the models: no wasted network waits).
  const c = cacheDir ? cacheLookup(wantSo) : null;
  if (c && fs.statSync(c).size > 1000000) {
    fs.copyFileSync(c, dest);
    const prov = cacheDir ? cacheLookup(wantProv) : null;
    if (prov) fs.copyFileSync(prov, path.join(ortDir, path.basename(prov)));
    // Windows link step also needs onnxruntime.lib (see the download path).
    if (IS_WIN) {
      const lib = cacheDir ? cacheLookup('onnxruntime.lib') : null;
      if (lib) fs.copyFileSync(lib, path.join(ortDir, 'onnxruntime.lib'));
    }
    log('verified (cache): ONNX Runtime');
    return;
  }
  // Linux primary: the PyPI wheel (the GitHub release tgz 404'd in the
  // sandbox on 2026-12-05; the working sandbox copy came from the
  // wheel). The wheel is a zip holding onnxruntime/capi/*.so.
  // Windows primary: the NuGet package (the GitHub repo is gone).
  const tmpDir = fs.mkdtempSync(path.join(require('os').tmpdir(), 'tvagent-ort-'));
  let arcPath = null;
  let arcKind = null;
  try {
    if (IS_WIN) {
      // microsoft/onnxruntime vanished from GitHub 2026-11-17 (repo +
      // releases all 404; Microsoft: repos made private while
      // investigating malicious content). The same official 1.31.0
      // binaries ship in Microsoft's NuGet package — including
      // onnxruntime.lib, which the cargo link step needs (ort-sys emits
      // rustc-link-lib=onnxruntime under ORT_PREFER_DYNAMIC_LINK).
      // Size + SHA-256 measured in the sandbox 2026-12-05.
      const url = 'https://api.nuget.org/v3-flatcontainer/microsoft.ml.onnxruntime/1.31.0/microsoft.ml.onnxruntime.1.31.0.nupkg';
      const nupkgSize = 159626085;
      const nupkgSha256 = '7e35fdb4f5adb62f01e60798e2e5ed05108f5fbbe1cca03fbcc37903cf7c5e3b';
      arcPath = path.join(tmpDir, 'microsoft.ml.onnxruntime.1.31.0.nupkg');
      log('downloading ONNX Runtime 1.31.0 (NuGet) ...');
      await download(url, arcPath);
      if (fs.statSync(arcPath).size !== nupkgSize || sha256File(arcPath) !== nupkgSha256) {
        throw new Error('ONNX Runtime NuGet package failed verification (size/SHA mismatch)');
      }
      arcKind = 'zip';
    } else {
      const api = await new Promise((resolve, reject) => {
        https.get('https://pypi.org/pypi/onnxruntime/1.31.0/json', { headers: { 'User-Agent': 'TechVision-Agent-Setup/1.0' } }, (res) => {
          let body = '';
          res.on('data', (d) => { body += d; });
          res.on('end', () => resolve(body));
        }).on('error', reject);
      });
      const urls = JSON.parse(api).urls
        .map((u) => u.url)
        .filter((u) => /manylinux.*x86_64\.whl$/.test(u));
      if (!urls.length) throw new Error('no manylinux x86_64 wheel in the PyPI 1.31.0 metadata');
      const wheel = urls.find((u) => u.includes('cp312')) || urls[0];
      arcPath = path.join(tmpDir, wheel.split('/').pop());
      log('downloading ONNX Runtime 1.31.0 wheel ...');
      await download(wheel, arcPath);
      arcKind = 'zip';
    }
    const extDir = path.join(tmpDir, 'x');
    fs.mkdirSync(extDir);
    if (arcKind === 'zip') extractZip(arcPath, extDir);
    else execFileSync('tar', ['-xzf', arcPath, '-C', extDir], { stdio: 'ignore' });
    const walk = (d) => {
      for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
        const s = path.join(d, entry.name);
        if (entry.isDirectory()) walk(s);
        // Windows also needs the import libraries: ort-sys links
        // onnxruntime.lib at cargo build time (the DLLs alone are not
        // enough for the MSVC linker). The .lib files stay in ortDir;
        // only the DLLs are copied next to the .node.
        else if (entry.name === wantSo || entry.name === wantProv ||
            (IS_WIN && /^onnxruntime(_providers_shared)?\.lib$/.test(entry.name))) {
          fs.copyFileSync(s, path.join(ortDir, entry.name));
        }
      }
    };
    walk(extDir);
    if (arcKind === 'zip' && !fs.existsSync(dest)) {
      // Same run-#58 lesson as the engines: a "successful" extraction
      // that yields nothing must not fail blind. Show what extraction
      // produced, retry once with the independent extractor, then let
      // the check below decide.
      log('ONNX Runtime: ' + wantSo + ' not found after primary extraction; extracted tree: ' + (listTree(extDir, 40).join(', ') || '(empty)') + ' — retrying with fallback extractor');
      const extDir2 = path.join(tmpDir, 'x2');
      fs.mkdirSync(extDir2);
      try { extractZipFallback(arcPath, extDir2); walk(extDir2); } catch (err) { log('fallback extraction failed: ' + err.message); }
    }
  } catch (err) {
    fail('cannot obtain ONNX Runtime 1.31.0: ' + err.message + ' — set TV_AGENT_MODEL_CACHE to a directory holding ' + wantSo + '.');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
  if (!fs.existsSync(dest)) fail('ONNX Runtime: ' + wantSo + ' not found after extracting the package.');
  // Linux link-time name: the linker looks for libonnxruntime.so in
  // ORT_LIB_LOCATION, while the runtime resolves libonnxruntime.so.1
  // (SONAME). Keep both symlinks next to the versioned file.
  if (!IS_WIN) {
    for (const link of ['libonnxruntime.so', 'libonnxruntime.so.1']) {
      const p = path.join(ortDir, link);
      try { fs.unlinkSync(p); } catch (_) {}
      fs.symlinkSync(wantSo, p);
    }
  }
  log('verified (download): ONNX Runtime');
}

function dirBytes(d) {
  let n = 0;
  if (!fs.existsSync(d)) return 0;
  for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    const s = path.join(d, e.name);
    if (e.isDirectory()) n += dirBytes(s);
    else if (e.isSymbolicLink()) { try { n += fs.statSync(s).size; } catch (_) {} }
    else n += fs.statSync(s).size;
  }
  return n;
}

async function main() {
  fs.mkdirSync(modelsDir, { recursive: true });
  fs.mkdirSync(binDir, { recursive: true });
  fs.mkdirSync(ortDir, { recursive: true });
  log('models -> ' + modelsDir);
  if (cacheDir) log('cache  -> ' + cacheDir);
  for (const m of MODELS) await ensureModel(m);
  restampPiperIr8();
  for (const e of ENGINES) await ensureEngine(e);
  await ensureOrt();

  // Manifest + full size accounting vs the 1 GB cap.
  const manifest = { generated: new Date().toISOString(), capBytes: CAP_BYTES, models: {}, bins: {} };
  let modelsBytes = 0;
  for (const m of MODELS) {
    const p = path.join(modelsDir, m.name);
    const st = fs.statSync(p);
    modelsBytes += st.size;
    manifest.models[m.name] = { bytes: st.size, expectedBytes: m.size, sha256Original: m.sha256, restampedIr8: !!m.restampIr8 };
  }
  const binsBytes = dirBytes(binDir);
  const ortBytes = dirBytes(ortDir);
  const total = modelsBytes + binsBytes + ortBytes;
  manifest.binsBytes = binsBytes;
  manifest.ortBytes = ortBytes;
  manifest.totalModelBinBytes = total;
  fs.writeFileSync(path.join(modelsDir, 'manifest.json'), JSON.stringify(manifest, null, 2));
  const mb = (n) => (n / 1000000).toFixed(1) + ' MB';
  console.log('[agent-models] ---- size accounting (decimal MB, cap 1000.0 MB) ----');
  console.log('[agent-models] models:  ' + mb(modelsBytes));
  console.log('[agent-models] bin:     ' + mb(binsBytes));
  console.log('[agent-models] ort:     ' + mb(ortBytes));
  console.log('[agent-models] TOTAL models+bin+ort: ' + mb(total));
  console.log('[agent-models] (program itself ~121 MB + tvagent.node ~2 MB are counted separately; see the Phase 2 report)');
  if (total > CAP_BYTES) {
    fail('models+bin+ort alone (' + mb(total) + ') already exceed the 1 GB cap — a human must decide what to trim.');
  }
  console.log('[agent-models] OK — under the cap, manifest written to models/manifest.json');
}

main().catch((e) => fail((e && e.stack) || String(e)));
