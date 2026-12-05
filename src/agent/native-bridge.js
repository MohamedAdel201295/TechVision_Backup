'use strict';
/**
 * TechVision Agent — native bridge (dev2 only, Agent-owned).
 *
 * Loaded by preload.js with ONE defensive line:
 *   try { require('./agent/native-bridge.js'); } catch (e) {}
 * and exposed as electronAPI.tvAgentNative (see the preload one-liner).
 * If src/agent/ is deleted, the require throws, is swallowed, and the
 * program runs exactly as before — the panel falls back to its JS
 * mirror (tasks keep working, voice goes quiet, honestly).
 *
 * What this file does:
 * - requires the Rust addon (src/agent/native/build/Release/tvagent.node,
 *   built by scripts/rebuild-agent-native.js — napi-rs, same in-process
 *   pattern as the program's tvcrypto addon),
 * - calls addon.init(modelsDir, binDir) once, with
 *   modelsDir = src/agent/models  (Whisper / Qwen / Piper / VAD files)
 *   binDir    = src/agent/bin     (whisper-cli / llama-cli / piper +
 *                                  their .so/.dll files + espeak-ng-data),
 * - exports the method map the panel (agent.js) calls through
 *   api.tvAgentNative. Every method answers a JSON STRING, exactly as
 *   the addon returns it (async addon methods return Promises of JSON
 *   strings — passed through untouched).
 *
 * If the addon or the models are missing, every method answers
 *   {"ok":false,"error":"native-unavailable",...}
 * and the panel uses its JS mirror instead. NOTHING here throws: a
 * broken Agent must never break the program.
 *
 * Export names: napi-rs exports camelCase (planFor, guardCheck, ...).
 * The map below exposes BOTH spellings, so a snake_case caller (the
 * panel used to call plan_for) still lands on the Rust core instead of
 * silently falling back to the mirror.
 */
const fs = require('fs');
const path = require('path');

const here = __dirname;
// In the PACKAGED app __dirname is .../resources/app.asar/src/agent.
// Node/Electron fs can read through app.asar, but Rust (std::fs) and
// spawned child processes cannot — they need real disk paths, which
// live under app.asar.unpacked (see package.json asarUnpack).
// build-dev-59 shipped the models, the engines AND onnxruntime.dll
// trapped inside app.asar, so the addon could not even load on
// Windows and modelsStatus reported everything missing — voice and
// the LLM were dead while the JS mirror kept working. Map the
// app.asar segment to app.asar.unpacked for every path handed to
// Rust or to a child process. Unpackaged (dev/sandbox) runs have no
// app.asar segment and are unchanged.
function toUnpackedPath(p) {
  const parts = p.split(path.sep);
  const i = parts.indexOf('app.asar');
  if (i === -1) return p;
  parts[i] = 'app.asar.unpacked';
  return parts.join(path.sep);
}
const modelsDir = toUnpackedPath(path.join(here, 'models'));
const binDir = toUnpackedPath(path.join(here, 'bin'));
const nodePath = toUnpackedPath(path.join(here, 'native', 'build', 'Release', 'tvagent.node'));

let addon = null;
let loadError = null;
try {
  // The .node needs libonnxruntime next to it: on Linux the addon is
  // linked with RUNPATH $ORIGIN (see src/agent/native/build.rs), on
  // Windows the DLL is resolved from the addon's own directory.
  addon = require(nodePath);
} catch (e) {
  addon = null;
  loadError = (e && e.message) || String(e);
}

if (addon) {
  try {
    const r = JSON.parse(addon.init(modelsDir, binDir));
    if (!r || r.ok !== true) {
      loadError = (r && (r.error || r.detail)) || 'init-failed';
      addon = null;
    }
  } catch (e) {
    loadError = (e && e.message) || String(e);
    addon = null;
  }
}

function unavailable() {
  return JSON.stringify({
    ok: false,
    error: 'native-unavailable',
    detail: loadError
      ? 'TechVision Agent native core is not loaded: ' + loadError
      : 'TechVision Agent native core is not loaded.',
  });
}

// Wrap one addon method: when the addon is absent, answer
// native-unavailable (sync string — the panel's callAddon wraps the
// result in Promise.resolve, so sync and async answers are equivalent).
function wrap(name) {
  return function () {
    if (!addon || typeof addon[name] !== 'function') return unavailable();
    try {
      return addon[name].apply(addon, arguments);
    } catch (e) {
      return JSON.stringify({
        ok: false,
        error: 'native-error',
        detail: (e && e.message) || String(e),
      });
    }
  };
}

const tvAgentNative = {
  // Sync, pure-Rust (brain + guardrails + inventory).
  version: wrap('version'),
  understand: wrap('understand'),
  detectDialect: wrap('detectDialect'),
  planFor: wrap('planFor'),
  validatePlan: wrap('validatePlan'),
  guardCheck: wrap('guardCheck'),
  modelsStatus: wrap('modelsStatus'),
  planGrammar: wrap('planGrammar'),
  // Async, engine-backed (voice). The addon returns Promises of JSON.
  saveWav: wrap('saveWav'),
  transcribe: wrap('transcribe'),
  llmAsk: wrap('llmAsk'),
  speak: wrap('speak'),
  vadSegments: wrap('vadSegments'),
};

// snake_case aliases — same functions, so either spelling reaches Rust.
tvAgentNative.plan_for = tvAgentNative.planFor;
tvAgentNative.validate_plan = tvAgentNative.validatePlan;
tvAgentNative.guard_check = tvAgentNative.guardCheck;
tvAgentNative.models_status = tvAgentNative.modelsStatus;
tvAgentNative.plan_grammar = tvAgentNative.planGrammar;
tvAgentNative.detect_dialect = tvAgentNative.detectDialect;
tvAgentNative.save_wav = tvAgentNative.saveWav;
tvAgentNative.llm_ask = tvAgentNative.llmAsk;
tvAgentNative.vad_segments = tvAgentNative.vadSegments;

// Diagnostics for the panel status line / tests (not part of the
// panel contract — the panel never depends on these).
tvAgentNative.__bridge = {
  loaded: !!addon,
  loadError: loadError,
  nodePath: nodePath,
  modelsDir: modelsDir,
  binDir: binDir,
  modelsPresent: fs.existsSync(path.join(modelsDir, 'ggml-base.bin')),
};

module.exports = tvAgentNative;
