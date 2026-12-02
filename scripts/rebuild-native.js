/**
 * Rebuild the native crypto addon (src/native/tvcrypto) against the
 * Electron version installed in this checkout.
 *
 * Runs as `npm run rebuild:native`, as `postinstall` (so a fresh
 * clone can `npm start` without a manual step), and as the first
 * half of `prebuild` (so the protected Windows build always ships
 * the addon built for the packaged Electron version).
 *
 * The Electron version is read from node_modules/electron and
 * passed explicitly — never auto-detected — so the .node always
 * matches the Electron being packaged. A failure exits non-zero:
 * a build without the addon must never proceed silently, because
 * vault.js / tvb.js fail closed without it.
 *
 * @electron/rebuild 4.x is ESM-only, so this CommonJS script spawns
 * its CLI with node instead of requiring it — that works unchanged
 * on Windows, macOS and Linux.
 */
'use strict';
const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const addonDir = path.join(root, 'src', 'native', 'tvcrypto');

let electronVersion = null;
try {
  electronVersion = require(path.join(root, 'node_modules', 'electron', 'package.json')).version;
} catch (e) {
  console.error('[native] Electron is not installed (run `npm ci` first).');
  process.exit(1);
}
const cli = path.join(root, 'node_modules', '@electron', 'rebuild', 'lib', 'cli.js');
if (!fs.existsSync(cli)) {
  console.error('[native] @electron/rebuild is not installed (run `npm ci` first).');
  process.exit(1);
}
console.log('[native] Rebuilding tvcrypto for Electron ' + electronVersion + ' ...');
const r = spawnSync(
  process.execPath,
  [cli, '--version', electronVersion, '--module-dir', addonDir, '-f'],
  { stdio: 'inherit' }
);
if (r.error) {
  console.error('[native] Failed to start electron-rebuild: ' + (r.error.message || r.error));
  process.exit(1);
}
if (r.status !== 0) {
  console.error('[native] electron-rebuild failed (exit ' + r.status + ').');
  process.exit(r.status || 1);
}
const built = path.join(addonDir, 'build', 'Release', 'tvcrypto.node');
if (!fs.existsSync(built)) {
  console.error('[native] electron-rebuild finished but ' + built + ' is missing.');
  process.exit(1);
}
console.log('[native] tvcrypto.node ready for Electron ' + electronVersion);
