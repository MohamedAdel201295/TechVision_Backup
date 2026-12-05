'use strict';
/**
 * TechVision Agent — main-process side (dev2 only, Agent-owned).
 *
 * Why this file exists: the preload's `require` can ONLY load
 * 'electron' — Electron 45 runs the preload in a restricted context
 * (no __dirname, no process.cwd, no fs/path/os/crypto, no local
 * files; measured 2026-12-05 in the sandbox rig). The native bridge
 * therefore cannot be required from preload.js at all. The main
 * process has full Node (it already requires tvcrypto.node from
 * tvb.js/vault.js), so the bridge lives here, behind ONE IPC
 * channel, and the preload exposes a thin forwarder over it.
 *
 * Wiring (all Agent-owned, removable):
 *   main.js:  try { require('./agent-main.js'); } catch (e) {}
 *   preload:  sendSync('tvagent-native-sync') for the loaded flag +
 *             invoke('tvagent-native', method, ...args) per call.
 * Delete src/agent/ + this file + those two one-liners and the
 * program is exactly as before (the panel falls back to its JS
 * mirror; voice goes quiet, honestly).
 *
 * Security: the channel only forwards to functions that exist on
 * the Agent's own bridge object (same surface as a direct require —
 * no new capability). Method names are validated on every call;
 * __bridge (a plain object, not a function) can never be invoked.
 * Every answer is the bridge's JSON string, passed through.
 */
const { ipcMain } = require('electron');

let bridge = null;
try {
  bridge = require('./agent/native-bridge.js');
} catch (e) {
  bridge = null; // Agent absent — the channel answers native-unavailable.
}

ipcMain.handle('tvagent-native', async (event, method, ...args) => {
  if (!bridge || typeof bridge[method] !== 'function') {
    return JSON.stringify({ ok: false, error: 'native-unavailable' });
  }
  try {
    const r = bridge[method](...args);
    return r instanceof Promise ? await r : r;
  } catch (e) {
    return JSON.stringify({
      ok: false,
      error: 'native-error',
      detail: (e && e.message) || String(e),
    });
  }
});

// Synchronous loaded-flag for the preload (one call at preload
// time, before any window exists — handlers are registered here at
// startup, so the flag is always answered).
ipcMain.on('tvagent-native-sync', (event) => {
  event.returnValue = bridge
    ? bridge.__bridge
    : { loaded: false, loadError: 'agent bridge not loaded' };
});
