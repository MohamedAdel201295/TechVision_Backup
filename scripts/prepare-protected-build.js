/**
 * TechVision Backup — protected build preparation (runs as `prebuild`).
 *
 * What it does, and what it does NOT do:
 * - It never touches the real source in src/. Everything it produces
 *   goes into build-protected/ (gitignored), and electron-builder
 *   packages that staging copy instead of src/ (see package.json
 *   build.files). `npm start` / `electron .` never run this script,
 *   so day-to-day development is unchanged.
 * - Main-process files (main.js, engine, vault, mailer, restore,
 *   tvb, drive-resolver, cloud-server, cloud-client, vpn, wireguard,
 *   nat-gateway, cloud-mapdrive, cloud-media-proxy, zip-aes,
 *   wg-control, cloud-saveback, ui-bridge, vss, cloud-join) are
 *   compiled to V8 bytecode (.jsc) with bytenode, so the shipped app
 *   contains no readable JavaScript for the engine. main.js becomes
 *   a tiny loader that requires('bytenode') and loads main.jsc.
 *   (Dec 2026: the WireGuard / Cloud / NAT / VSS modules used to
 *   ship as plain readable JS — they are main-process code too, so
 *   they compile like the rest now. cloud-join is unwired dead code,
 *   but it requires wireguard.js, so it compiles as well — otherwise
 *   its require would dangle once wireguard.js becomes .jsc.)
 * - Test files (src/test/) and C sources (src/nat/*.c, *.h,
 *   Makefile, src/nat/test/) are NOT shipped: they are deleted from
 *   the staging copy. The WinDivert binaries under src/nat/vendor/
 *   stay — the NAT service loads them at runtime.
 * - preload.js stays PLAIN JavaScript, deliberately: a preload runs in
 *   Electron's sandboxed renderer context, whose require() cannot load
 *   bare node_modules packages (verified: require('bytenode') fails
 *   there with "module not found"). The preload is only a thin IPC
 *   bridge — it exposes method names the renderer already calls, and
 *   holds no secrets — so leaving it readable costs nothing.
 * - Renderer files (renderer.js, job-wizard.js, restore-wizard.js,
 *   log-viewer.js) cannot be bytecode (they run in the browser
 *   context), so they are obfuscated with javascript-obfuscator.
 * - Main-process files are obfuscated FIRST (strings + control flow),
 *   with every exported name reserved, so cross-file requires keep
 *   working: `module.exports = { BackupEngine }` in one file and
 *   `const { BackupEngine } = require(...)` in another must agree.
 *
 * NATIVE CRYPTO (Dec round, point #5 option 3): vault.js / tvb.js
 * now load the compiled addon src/native/tvcrypto/build/Release/
 * tvcrypto.node. The rebuild runs BEFORE this script (prebuild:
 * rebuild-native.js && prepare-protected-build.js), so the .node
 * is already in src/ when this script copies src/ to
 * build-protected/src/. This script FAILS if the .node is missing
 * — a protected build without it would ship an app whose vault
 * refuses to work — and prunes the native build intermediates
 * (*.o, .deps) so only the .node ships. vault.js / tvb.js are
 * STILL bytenode-compiled: they are thin loaders now, but compiling
 * them keeps the .node path and the call sites out of readable JS,
 * and the MAIN_FILES require-rewriting keeps working unchanged.
 * The .node itself is unpacked from the asar at install time (see
 * package.json "asarUnpack": native modules cannot load from
 * inside an asar; Electron redirects the require to
 * app.asar.unpacked automatically).
 *
 * TECHVISION AGENT (dev2 only): the Agent ships as the removable
 * folder src/agent/ — agent.js / agent.css / native-bridge.js /
 * models/ / bin/ / native/build/Release/tvagent.node — plus the
 * main-process host src/agent-main.js (one defensive require line in
 * main.js). The preload cannot require the bridge itself (Electron
 * 45's preload require only loads 'electron'), so the bridge lives
 * behind the 'tvagent-native' IPC channel hosted by agent-main.js
 * and the preload exposes a thin forwarder. This script FAILS if
 * tvagent.node or any model/bin file is missing (same fail-closed
 * rule as tvcrypto), and prunes the Rust source + cargo target dir
 * + the ORT download dir from the staging copy — only the built
 * .node and the ONNX Runtime next to it ship. The Agent's JS files
 * stay PLAIN (not obfuscated, not bytecode): they are the removable
 * module, and the panel's __tvAgentTest seam must survive
 * byte-identical.
 * The models and engine binaries are read by spawned child
 * processes from real disk paths, so they ride in asarUnpack (see
 * package.json) — an asar path would not resolve for them.
 *
 * Bytecode is tied to the exact Electron version (V8). This script
 * compiles with the Electron binary from node_modules, so the .jsc
 * always matches the Electron version being packaged. If Electron is
 * upgraded past v41, bytenode needs compileElectronMainCode /
 * compileElectronRendererCode instead of compileElectronCode — the
 * version check below switches automatically.
 *
 * Any failure here aborts the build (exit 1): a broken protected
 * build must never ship a Release.
 */
'use strict';
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const srcDir = path.join(root, 'src');
const stagingDir = path.join(root, 'build-protected');
const stagingSrc = path.join(stagingDir, 'src');

const MAIN_FILES = [
  'main.js', 'techvision-core.js', 'restore.js', 'tvb.js',
  'mailer.js', 'vault.js', 'drive-resolver.js',
  'cloud-server.js', 'cloud-client.js', 'vpn.js',
  'wireguard.js', 'nat-gateway.js', 'cloud-mapdrive.js',
  'cloud-media-proxy.js', 'zip-aes.js', 'wg-control.js',
  'cloud-saveback.js', 'ui-bridge.js', 'vss.js', 'cloud-join.js',
];
// preload.js is deliberately NOT compiled (see the header comment).
const RENDERER_FILES = [
  'renderer.js', 'job-wizard.js', 'restore-wizard.js', 'log-viewer.js',
];
const COMPILED = new Set(MAIN_FILES);

function fail(message) {
  console.error('[Protected build] FAILED: ' + message);
  process.exit(1);
}

function copyDirRecursive(from, to) {
  fs.mkdirSync(to, { recursive: true });
  for (const entry of fs.readdirSync(from, { withFileTypes: true })) {
    const s = path.join(from, entry.name);
    const d = path.join(to, entry.name);
    if (entry.isDirectory()) copyDirRecursive(s, d);
    else fs.copyFileSync(s, d);
  }
}

// Exported names of a file: anything another file can require from it.
// Those identifiers must NOT be renamed by the obfuscator, or the
// cross-file contract breaks (e.g. { BackupEngine } exported here and
// destructured there).
function exportedNames(code) {
  const names = new Set();
  const brace = code.match(/module\.exports\s*=\s*\{([\s\S]*?)\}/);
  if (brace) {
    for (const part of brace[1].split(',')) {
      const token = part.trim().split(':')[0].trim();
      if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(token)) names.add(token);
    }
  }
  for (const m of code.matchAll(/(?:module\.exports|exports)\.([A-Za-z_$][A-Za-z0-9_$]*)\s*=/g)) {
    names.add(m[1]);
  }
  return [...names];
}

function obfuscate(code, reserved) {
  const JavaScriptObfuscator = require('javascript-obfuscator');
  const result = JavaScriptObfuscator.obfuscate(code, {
    compact: true,
    controlFlowFlattening: true,
    controlFlowFlatteningThreshold: 0.5,
    deadCodeInjection: false,
    debugProtection: false,
    disableConsoleOutput: false,
    identifierNamesGenerator: 'hexadecimal',
    renameGlobals: false,
    reservedNames: reserved.map(function (n) { return '^' + n + '$'; }),
    selfDefending: false,
    stringArray: true,
    stringArrayEncoding: ['base64'],
    stringArrayThreshold: 0.75,
    stringArrayRotate: true,
    stringArrayShuffle: true,
    sourceMap: false,
  });
  return result.getObfuscatedCode();
}

async function main() {
  console.log('[Protected build] Preparing protected staging copy in build-protected/ ...');
  let bytenode;
  try { bytenode = require('bytenode'); } catch (e) { fail('bytenode is not installed (npm ci). ' + e.message); }
  let electronPath;
  try { electronPath = require('electron'); } catch (e) { fail('electron is not installed (npm ci). ' + e.message); }
  let electronVersion = '0';
  try { electronVersion = require(path.join(root, 'node_modules', 'electron', 'package.json')).version; } catch (e) {}
  const major = parseInt(String(electronVersion).split('.')[0], 10) || 0;
  // Electron <= 41: bytenode.compileFile({ electron: true }) compiles
  // via ELECTRON_RUN_AS_NODE, whose bytecode the main process accepts.
  // Electron >= 42: bytecode must be compiled in the process type
  // that will load it — electronMain for main-process files,
  // electronRenderer for the preload.
  console.log(`[Protected build] Electron ${electronVersion} — using ${major >= 42 ? 'process-specific' : 'compileElectronCode'} compilation.`);

  fs.rmSync(stagingDir, { recursive: true, force: true });
  copyDirRecursive(srcDir, stagingSrc);

  // Not shipped: test harnesses and C sources. The test files and
  // the NAT C sources / Makefile are dev-only — the packaged app
  // never requires them — but they used to ride along in the asar
  // as readable files. Delete them from the staging copy. The
  // WinDivert binaries under nat/vendor/ stay: the NAT service
  // loads them at runtime.
  (function pruneUnshipped() {
    fs.rmSync(path.join(stagingSrc, 'test'), { recursive: true, force: true });
    fs.rmSync(path.join(stagingSrc, 'nat', 'test'), { recursive: true, force: true });
    var natDir = path.join(stagingSrc, 'nat');
    if (fs.existsSync(natDir)) {
      for (const entry of fs.readdirSync(natDir, { withFileTypes: true })) {
        if (entry.isFile() && (entry.name.endsWith('.c') || entry.name.endsWith('.h') || entry.name === 'Makefile')) {
          fs.unlinkSync(path.join(natDir, entry.name));
        }
      }
    }
    console.log('[Protected build] pruned test files + NAT C sources from staging');
  })();

  // Native crypto addon: it must be present (rebuilt by
  // scripts/rebuild-native.js in `prebuild` before this script
  // runs). Ship ONLY the compiled .node — the C++ source
  // (binding.cc), the build files and the test vectors must NOT
  // ship in the package: the whole point is that the sensitive
  // code is compiled, not readable. Also drop electron-rebuild's
  // second copy under bin/ and the compiler intermediates (*.o,
  // .deps) — the app requires build/Release/tvcrypto.node only.
  const nativeDir = path.join(stagingSrc, 'native', 'tvcrypto');
  const nativeNode = path.join(nativeDir, 'build', 'Release', 'tvcrypto.node');
  if (!fs.existsSync(nativeNode)) {
    fail('native crypto addon is missing: src/native/tvcrypto/build/Release/tvcrypto.node not found. Run `npm run rebuild:native` first (it runs automatically as prebuild/postinstall).');
  }
  const nativeBuildDir = path.join(nativeDir, 'build');
  for (const entry of fs.readdirSync(nativeDir, { withFileTypes: true })) {
    if (entry.name === 'build') continue;
    fs.rmSync(path.join(nativeDir, entry.name), { recursive: true, force: true });
  }
  for (const entry of fs.readdirSync(nativeBuildDir, { withFileTypes: true })) {
    if (entry.name === 'Release') {
      for (const f of fs.readdirSync(path.join(nativeBuildDir, 'Release'))) {
        if (f !== 'tvcrypto.node') fs.rmSync(path.join(nativeBuildDir, 'Release', f), { recursive: true, force: true });
      }
    } else {
      fs.rmSync(path.join(nativeBuildDir, entry.name), { recursive: true, force: true });
    }
  }
  console.log('[Protected build] native tvcrypto.node present, source + intermediates pruned');

  // TechVision Agent (dev2 only): the addon + models + engines must
  // be present (built by scripts/rebuild-agent-native.js and
  // scripts/download-agent-models.js in `prebuild` before this
  // script runs). Ship ONLY the built .node + the ONNX Runtime next
  // to it — the Rust source, Cargo files, target/ intermediates and
  // the ORT download dir must NOT ship. The Agent JS files stay
  // plain (see the header comment).
  const agentDir = path.join(stagingSrc, 'agent');
  const agentNode = path.join(agentDir, 'native', 'build', 'Release', 'tvagent.node');
  if (!fs.existsSync(agentNode)) {
    fail('TechVision Agent addon is missing: src/agent/native/build/Release/tvagent.node not found. Run `npm run rebuild:agent-native` first (it runs automatically as prebuild).');
  }
  const agentModels = ['ggml-base.bin', 'qwen2.5-0.5b-instruct-q4_k_m.gguf', 'ar_JO-kareem-medium.onnx', 'ar_JO-kareem-medium.onnx.json', 'silero_vad.onnx'];
  for (const m of agentModels) {
    if (!fs.existsSync(path.join(agentDir, 'models', m))) {
      fail('TechVision Agent model is missing: src/agent/models/' + m + ' not found. Run `node scripts/download-agent-models.js` first.');
    }
  }
  for (const b of ['whisper-cli', 'llama-cli', 'piper']) {
    const binName = process.platform === 'win32' ? b + '.exe' : b;
    if (!fs.existsSync(path.join(agentDir, 'bin', binName))) {
      fail('TechVision Agent engine is missing: src/agent/bin/' + binName + ' not found. Run `node scripts/download-agent-models.js` first.');
    }
  }
  if (!fs.existsSync(path.join(agentDir, 'bin', 'espeak-ng-data'))) {
    fail('TechVision Agent engine data is missing: src/agent/bin/espeak-ng-data not found. Run `node scripts/download-agent-models.js` first.');
  }
  const agentNativeDir = path.join(agentDir, 'native');
  for (const entry of fs.readdirSync(agentNativeDir, { withFileTypes: true })) {
    if (entry.name === 'build') continue;
    fs.rmSync(path.join(agentNativeDir, entry.name), { recursive: true, force: true });
  }
  const agentReleaseDir = path.join(agentNativeDir, 'build', 'Release');
  for (const f of fs.readdirSync(agentReleaseDir)) {
    if (f === 'tvagent.node') continue;
    if (/^libonnxruntime/.test(f) || /^onnxruntime.*\.dll$/i.test(f)) continue;
    fs.rmSync(path.join(agentReleaseDir, f), { recursive: true, force: true });
  }
  for (const entry of fs.readdirSync(path.join(agentNativeDir, 'build'), { withFileTypes: true })) {
    if (entry.name !== 'Release') fs.rmSync(path.join(agentNativeDir, 'build', entry.name), { recursive: true, force: true });
  }
  console.log('[Protected build] TechVision Agent present (tvagent.node + models + engines), Rust source pruned');

  // Main-process files: rewrite relative requires to .jsc, obfuscate,
  // compile to bytecode. main.js keeps a tiny .js loader.
  for (const file of MAIN_FILES) {
    const staged = path.join(stagingSrc, file);
    if (!fs.existsSync(staged)) fail('missing source file: src/' + file);
    let code = fs.readFileSync(staged, 'utf-8');
    const reserved = exportedNames(code);
    code = code.replace(/require\(\s*(['"])(\.\/[^'"]+)\.js\1\s*\)/g, function (m, q, base) {
      const target = path.basename(base) + '.js';
      if (!COMPILED.has(target)) return m;
      return 'require(' + q + base + '.jsc' + q + ')';
    });
    const obfuscated = obfuscate(code, reserved);
    const tmpJs = staged + '.obf.js';
    fs.writeFileSync(tmpJs, obfuscated);
    const outJsc = staged.replace(/\.js$/, '.jsc');
    try {
      await bytenode.compileFile({
        filename: tmpJs,
        output: outJsc,
        electron: true,
        electronMain: major >= 42,
        electronPath: electronPath,
      });
    } catch (e) {
      fail('bytenode failed for ' + file + ': ' + (e && e.message ? e.message : e));
    }
    fs.unlinkSync(tmpJs);
    if (file === 'main.js') {
      fs.writeFileSync(staged,
        '// Protected build loader — the real code is main.jsc (V8 bytecode).\n' +
        "require('bytenode');\n" +
        "require('./main.jsc');\n");
    } else {
      fs.unlinkSync(staged);
    }
    console.log(`[Protected build] ${file} -> ${path.basename(outJsc)} (obfuscated + bytecode)`);
  }

  // Renderer files: obfuscate only, same filename.
  for (const file of RENDERER_FILES) {
    const staged = path.join(stagingSrc, file);
    if (!fs.existsSync(staged)) { console.log('[Protected build] skip missing renderer file: ' + file); continue; }
    const code = fs.readFileSync(staged, 'utf-8');
    fs.writeFileSync(staged, obfuscate(code, []));
    console.log(`[Protected build] ${file} obfuscated`);
  }

  console.log('[Protected build] Staging ready: build-protected/src/');
}

main().catch(function (e) { fail(e && e.stack ? e.stack : String(e)); });
