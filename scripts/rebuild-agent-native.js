/**
 * Rebuild the TechVision Agent native core (src/agent/native) against
 * the Rust toolchain installed on this machine.
 *
 * Runs as `npm run rebuild:agent-native` and as part of `prebuild`
 * (after scripts/download-agent-models.js, which provides the ONNX
 * Runtime library this crate links against). The Agent addon is a
 * napi-rs cdylib — N-API is ABI-stable, so the SAME .node loads in
 * plain Node and in any Electron version; no electron-rebuild step
 * is needed (unlike the tvcrypto addon, which uses node-gyp).
 *
 * Layout (mirrors tvcrypto):
 *   src/agent/native/            Rust crate (Cargo.toml, src/lib.rs)
 *   src/agent/native/build/Release/tvagent.node   <- the built addon
 *   src/agent/native/build/Release/libonnxruntime.*  <- ORT runtime,
 *       copied next to the .node: on Linux the addon is linked with
 *       RUNPATH $ORIGIN (see src/agent/native/build.rs), on Windows
 *       the DLL is resolved from the addon's own directory.
 *
 * The ONNX Runtime library comes from scripts/download-agent-models.js
 * (src/agent/native/ort/); ORT_LIB_LOCATION may also point at it
 * directly. A failure exits non-zero: a build without the Agent core
 * must never proceed silently — the panel would fall back to its JS
 * mirror and the voice engines would go quiet without anyone noticing.
 *
 * Set TVAGENT_CARGO_OFFLINE=1 to pass --offline to cargo (sandbox /
 * warm registry cache). Default is online (first build on a fresh
 * machine needs crates.io).
 */
'use strict';
const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const crateDir = path.join(root, 'src', 'agent', 'native');
const outDir = path.join(crateDir, 'build', 'Release');
const ortDir = path.join(crateDir, 'ort');

function fail(msg) {
  console.error('[agent-native] ' + msg);
  process.exit(1);
}

function findCargo() {
  const names = process.platform === 'win32' ? ['cargo.exe', 'cargo'] : ['cargo'];
  for (const dir of (process.env.PATH || '').split(path.delimiter)) {
    for (const n of names) {
      const p = path.join(dir, n);
      if (fs.existsSync(p)) return p;
    }
  }
  // rustup default location (Windows: %USERPROFILE%\.cargo\bin).
  const home = process.env.USERPROFILE || process.env.HOME || '';
  for (const n of names) {
    const p = path.join(home, '.cargo', 'bin', n);
    if (fs.existsSync(p)) return p;
  }
  return null;
}

const cargo = findCargo();
if (!cargo) {
  fail('cargo is not installed (install Rust via https://rustup.rs, then re-run).');
}

// ONNX Runtime: the download script puts the platform library in
// src/agent/native/ort/. Honor an explicit env override first.
const env = Object.assign({}, process.env);
if (!env.ORT_LIB_LOCATION) {
  if (fs.existsSync(ortDir)) {
    env.ORT_LIB_LOCATION = ortDir;
  } else {
    fail(
      'ONNX Runtime library not found: src/agent/native/ort/ is missing. ' +
      'Run `node scripts/download-agent-models.js` first.'
    );
  }
}
// Linux link-time name: the linker looks for libonnxruntime.so in
// ORT_LIB_LOCATION (the runtime resolves libonnxruntime.so.1 via the
// SONAME). Make sure the unversioned symlink exists before cargo runs.
if (process.platform !== 'win32') {
  const soFiles = fs.existsSync(ortDir) ? fs.readdirSync(ortDir).filter((f) => /^libonnxruntime\.so\.\d+\.\d+\.\d+$/.test(f)) : [];
  if (soFiles.length) {
    const link = path.join(ortDir, 'libonnxruntime.so');
    if (!fs.existsSync(link)) fs.symlinkSync(soFiles[0], link);
  }
}
env.ORT_PREFER_DYNAMIC_LINK = '1';

const args = ['build', '--release'];
if (process.env.TVAGENT_CARGO_OFFLINE === '1') args.push('--offline');
console.log('[agent-native] Building tvagent (release) with ' + cargo + ' ...');
const r = spawnSync(cargo, args, { cwd: crateDir, stdio: 'inherit', env });
if (r.error) fail('Failed to start cargo: ' + (r.error.message || r.error));
if (r.status !== 0) fail('cargo build failed (exit ' + r.status + ').');

// cdylib output name: libtvagent.so (Linux/macOS) / tvagent.dll (Windows).
const builtName = process.platform === 'win32' ? 'tvagent.dll' : 'libtvagent.so';
const built = path.join(crateDir, 'target', 'release', builtName);
if (!fs.existsSync(built)) fail('cargo finished but ' + built + ' is missing.');
fs.mkdirSync(outDir, { recursive: true });
const nodeFile = path.join(outDir, 'tvagent.node');
fs.copyFileSync(built, nodeFile);

// Copy the ONNX Runtime next to the .node so it resolves at load
// time (Linux $ORIGIN RUNPATH / Windows DLL search order).
const isWin = process.platform === 'win32';
if (isWin) {
  for (const f of fs.readdirSync(ortDir)) {
    if (/^onnxruntime.*\.dll$/i.test(f) || /^onnxruntime_providers_shared\.dll$/i.test(f)) {
      fs.copyFileSync(path.join(ortDir, f), path.join(outDir, f));
    }
  }
  if (!fs.existsSync(path.join(outDir, 'onnxruntime.dll'))) {
    fail('onnxruntime.dll not found in ' + ortDir + ' — re-run download-agent-models.js.');
  }
} else {
  const so = fs.readdirSync(ortDir).filter((f) => /^libonnxruntime\.so\.\d+\.\d+\.\d+$/.test(f));
  if (!so.length) {
    fail('libonnxruntime.so.* not found in ' + ortDir + ' — re-run download-agent-models.js.');
  }
  const lib = so[0];
  fs.copyFileSync(path.join(ortDir, lib), path.join(outDir, lib));
  const link1 = path.join(outDir, 'libonnxruntime.so.1');
  try { fs.unlinkSync(link1); } catch (e) {}
  fs.symlinkSync(lib, link1);
  const providers = path.join(ortDir, 'libonnxruntime_providers_shared.so');
  if (fs.existsSync(providers)) fs.copyFileSync(providers, path.join(outDir, 'libonnxruntime_providers_shared.so'));
}

// Verify: the .node must load in plain Node and answer version().
const check = spawnSync(
  process.execPath,
  ['-e', 'const a=require(' + JSON.stringify(nodeFile) + ');const v=JSON.parse(a.version());if(!v.ok)throw new Error("version() not ok");console.log("[agent-native] tvagent.node loads: "+v.name+" "+v.version+" ("+v.rustc+")");'],
  { stdio: 'inherit' }
);
if (check.error || check.status !== 0) {
  fail('tvagent.node was built but does not load in Node — see the error above.');
}
console.log('[agent-native] tvagent.node ready at ' + nodeFile);
