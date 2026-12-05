# TechVision Agent — module folder (dev2 only)

All Agent code lives in this folder, plus the two scripts that build it
and fetch its models, plus ONE main-process file. The program links it
with **one line** in `src/index.html` (after the other scripts), **one
line** in `src/main.js` and **one block** in `src/preload.js`:

```html
<script src="agent/agent.js"></script>
```

```js
// main.js — registers the Agent's main-process IPC channel:
try { require('./agent-main.js'); } catch (e) { /* Agent absent */ }
```

```js
// preload.js — asks the main process (one synchronous call) whether
// the bridge loaded, and exposes a thin IPC forwarder as
// electronAPI.tvAgentNative when it did:
const tvAgentInfo = ipcRenderer.sendSync('tvagent-native-sync');
// ... tvAgentNative = { <method>: (...a) => ipcRenderer.invoke('tvagent-native', <method>, ...a), __bridge: tvAgentInfo }
```

Why the indirection: the preload's `require` can ONLY load
'electron' — Electron 45 runs the preload in a restricted context
(no `__dirname`, no `process.cwd`, no fs/path, no local files;
measured 2026-12-05). The native bridge therefore cannot be
required from the preload at all; the main process has full Node
(it already requires tvcrypto.node), so the bridge lives behind ONE
IPC channel (`tvagent-native` + the sync `tvagent-native-sync`
loaded-flag), hosted by `src/agent-main.js`. The channel only
forwards to functions that exist on the Agent's own bridge object —
same surface as a direct require, no new capability.

`agent.js` injects `agent.css` itself. **Remove this folder +
`src/agent-main.js` + those three link points and the program is
exactly as it was** — no program file is modified by the Agent, and
the Agent never touches a program variable. (Every link is
defensive: if the folder is gone the main require throws and is
swallowed, the preload's sync call answers "not loaded", and
`electronAPI` simply has no `tvAgentNative` key — the panel falls
back to its JS mirror.)

## Files

- `agent.js` — the whole Agent: bot + panel + knowledge base + Q&A
  engine + read-only live-state readers + task engine (Phase 2) +
  voice (Phase 2) + continuous voice conversation with memory
  (Phase 3). No dependencies.
- `agent.css` — bot + panel styles (uses the app's own theme variables,
  so it follows dark/light automatically).
- `native-bridge.js` — loads `native/build/Release/tvagent.node`,
  calls `init(modelsDir, binDir)`, and exports the `tvAgentNative`
  method map the panel calls through `electronAPI.tvAgentNative`.
  Every method answers a JSON string; when the addon is absent every
  method answers `{ok:false, error:"native-unavailable"}` and the
  panel falls back to its JS mirror. Exposes both camelCase and
  snake_case spellings (napi-rs exports camelCase only; the panel
  used to call snake_case, which silently bypassed the Rust core).
- `native/` — the Rust core (napi-rs, same in-process pattern as the
  program's tvcrypto addon): `Cargo.toml`, `src/lib.rs`, `build.rs`,
  `ort/` (ONNX Runtime 1.31.0 library, put there by
  `scripts/download-agent-models.js`), `build/Release/tvagent.node`
  (built by `scripts/rebuild-agent-native.js`).
- `models/` — the voice models (see `models/manifest.json`):
  Whisper base `ggml-base.bin`, Qwen 0.5B `qwen2.5-0.5b-instruct-q4_k_m.gguf`,
  Piper `ar_JO-kareem-medium.onnx` (+ `.onnx.json`, re-stamped IR 9→8 —
  piper bundles ORT 1.14.1, max IR 8), Silero VAD `silero_vad.onnx`.
- `bin/` — the voice engines: `whisper-cli`, `llama-cli`, `piper`
  (+ their `.so`/`.dll` files) and `espeak-ng-data/`. All three
  binaries carry RUNPATH `$ORIGIN`, so their libraries resolve from
  this folder; the addon itself is linked the same way (see
  `native/build.rs`) for `libonnxruntime`. The byte-identical
  `libllama.so.1.1.1` duplicate was removed in Phase 3 (nothing loads
  it — only the `libllama.so.1` SONAME is referenced; the download
  script's keep-pattern is anchored so a re-run does not restore it).
- `README.md` — this file.

## Phase 2 scope — "اعملها لي" (tasks + voice)

- Floating transparent bot, top-right on every page (below the topbar,
  so it never covers the Settings gear — the only way into Settings).
- Click opens the panel: conversation, quick buttons
  («اشرح لي الصفحة دي» / «اعملها ازاي؟» / «ورّيني أهم حاجة في الصفحة»),
  text input, mic button, task-steps list, Stop button, calm toggle.
- «اشرح لي الصفحة دي»: explains the current page + highlights elements.
- «ورّيني X»: highlights element X (outline only — never clicks it).
- «اعملها ازاي؟»: shows numbered steps (read-only — the user clicks).
- Ready tasks (plan p.6): create a user on Backup / Cloud, create a
  Backup Job, run a backup now. Flow: understand → ask missing data
  one by one (never invent) → role check → show steps + summary →
  wait for his «اعملها» → execute the steps IN FRONT of him through
  the program's own UI → confirm-before-save → result + journal entry.
  Every write step goes through the Rust `guard_check` first.
- Free questions: the deterministic engine stays primary; Qwen 0.5B is
  a fallback for free questions only. It repeats itself and
  code-switches to Chinese (measured) — the panel strips CJK and
  treats a system-prompt echo as "don't know" instead of showing it.
- "ازاي اعمل X" is a HOW-TO question, not a task — only an explicit
  delegation ("اعمل لي / اعملي") starts a task.
- Voice: mic button records (browser AudioContext, 16 kHz) →
  `saveWav` → Silero VAD segments → Whisper `transcribe` → the same
  router as typed text → reply spoken with Piper (`speak`). Reply
  text and voice follow the speaker's dialect (Egyptian first).
- Stop button: stops the running task immediately, mid-step.
- Calm toggle: panel-local, stored in localStorage.

## Hard rules (enforced in code, Rust + JS mirror)

1. **Read-only IPC.** Only the methods in `READ_IPC` in `agent.js` may be
   called (vaultStatus, getJobHistory, getStoredJobs, getActiveJobs,
   getSettings, getDrives, getAppLog, cloudGetConfig,
   backupServerGetConfig, vpnGetStatus, wgGetStatus, cloudMapdriveStatus).
   No run/save/start/stop/delete anywhere in this folder — the task
   engine only clicks/fills the program's own UI, never calls its IPC.
2. **Guardrails (Rust `guard_check` + `validate_plan`, mirrored in JS).**
   Never modify code; never exceed the current user's permissions;
   never create an admin or anything by itself; never execute a write
   without his «اعملها». The Agent NEVER reads, holds, or types a
   password — a password step highlights the program's own field and
   waits for HIM to type it.
3. **No clicks on program elements except the task engine's own
   steps** (the exact buttons/fields a person would use, in front of
   him, after his confirmation). Highlighting only adds an outline.
4. **No invention.** Uncovered questions get «مش عارف» + what it CAN answer.
5. **No network.** No fetch/XHR/WebSocket in this folder.
6. **Gate-aware.** Before the Master Password unlock, live-state answers
   say the program is locked; knowledge-base Q&A still works. Task
   execution needs the gate open (role check).

## The Audit gap (honest note, flagged — not fixed here)

The program audits remote server actions, but a LOCAL user-add /
job-create leaves no entry in the Backup/Cloud audit files — for a
human or for the Agent. So the Agent records every task in its own
journal (localStorage, shown in the panel) AND the program's own
Logs/History show the action itself. Adding a program-side audit line
for local actions would need a `main.js` change — flagged for Mohamed,
not done here.

## Build (dev2 only)

```sh
node scripts/download-agent-models.js   # verify-or-download models + engines + ORT 1.31.0
node scripts/rebuild-agent-native.js    # cargo build --release -> src/agent/native/build/Release/tvagent.node
```

`download-agent-models.js` verifies size + SHA-256 for every model,
re-stamps the Piper onnx IR 9→8, writes `models/manifest.json`, and
prints the size accounting vs the 1 GB cap. It prefers
`TV_AGENT_MODEL_CACHE` (a directory with already-downloaded files)
before the network — in the sandbox the Hugging Face Xet CDN stalls,
so the cache is the working source there. `prebuild` runs both scripts
before `prepare-protected-build.js`, which fails the build if
`tvagent.node`, any model, or any engine is missing, and prunes the
Rust source from the staging copy (only the built `.node` + the ONNX
Runtime next to it ship; the Agent's JS stays plain, like
`preload.js`). Models + engines ride in `asarUnpack` — spawned child
processes cannot read them from inside an asar.

## Phase 3 scope — full free-voice conversation (محادثة صوتية كاملة)

- **Conversation mode** («💬 محادثة صوتية» button in the input row):
  listen → understand → answer → speak → listen again, with no
  keyboard and no button presses. The mic stops itself on ~2s of
  silence after speech (VAD-style RMS auto-stop in the recorder);
  "خلاص" / "كفاية" (or Stop, or closing the panel) ends the loop.
  Safety caps: 30 turns per session, and 3 consecutive empty hearings
  stop the loop instead of listening forever.
- **Conversation memory** ("Tree Ring", JS/localStorage — no new
  native dependency): a ring of the last 20 turns + deterministic
  facts (sticky dialect, last task/slots, last list), persisted
  across restarts. The context travels with every turn: Rust
  `understand(text, contextJson)` resolves follow-ups ("والتانية؟"
  → the next item of the last list; "كمّل" → resume the waiting
  task; "بنفس الاسم" → carry the slot from an earlier turn) and
  keeps a marker-less turn in the conversation's dialect (Egyptian
  stays Egyptian); the LLM prompt quotes the last 6 turns so free
  answers follow the thread. The JS mirror implements the same rules.
- **Voice-guided tasks**: in conversation mode every slot question,
  the plan announcement, and each step label is spoken aloud as it
  runs (short narrations, capped length); the reply to every turn is
  spoken too (free answers already were). The guardrails are
  unchanged — confirmation before any write, password typed by the
  user — voice turns run through the same `submit()` path as typed
  text.
- **Echo handling**: the agent's own narration can leak into the mic
  (speakers + imperfect echo cancellation). While narration plays, a
  flag is set; a turn recorded during narration has the narration
  prefix stripped from its transcript, and a pure-echo turn is
  discarded silently (counted). Re-arming the mic waits for the
  current speech to finish first, and playback promises carry a
  safety timeout (clip length + 3s) so a dead audio device can never
  stall the loop.
- **Fixes found while building Phase 3**: (1) name extraction took
  the preposition "على" as a name ("يوزر على الكلاود" → name "علي"),
  which also silently broke the "بنفس الاسم" carry-over — fixed in
  Rust + Mirror, with the "اسمه علي" case (a real name) still working;
  (2) Rust length checks used byte length, so 1-char Arabic words
  passed a >= 2 check — now char counts; (3) "سلام" mid-task
  cancelled the task (substring "لا") — "لا" is now a whole-word
  match, in Rust and in the panel; (4) the "والتانية؟" list detail
  could report a template as the last run — list details now use runs
  only; (5) **Whisper-garble aliases** (measured 2026-12-05, Piper
  ar_JO voice → Whisper base): "يوزر" is heard as "ليزر", "باك اب"
  as "باكب"/"الباكي", "كام job" as "كام جوب" — the task triggers now
  accept those spellings (they only matter next to the task verb +
  target, so a bare "ليزر" can never start a task), and "احنا" can
  never be taken as a name (Whisper hears "احمد" as "احنا" — "احنا"
  means "we"; a garbled name is asked for, never invented). A name
  Whisper renders as a wrong-but-plausible word ("أحمة") is still
  taken as the name and shown in the plan summary for his
  confirmation — the plan is the safeguard there, and only his real
  voice on his device will show how often that happens.
- **Sizes (measured 2026-12-05)**: Phase 3 adds 19,080 bytes to
  `tvagent.node` (1,991,448) and removes the 6,050,584-byte
  `libllama.so.1.1.1` duplicate → net −6.0 MB vs Phase 2. Totals:
  models 704,711,084 (incl. manifest), engines 102,659,227,
  ORT 29,366,880, tvagent.node 1,991,448. The 1 GB cap question
  (installer vs installed size) is still Mohamed's to answer.

## What is NOT here yet

- Egyptian TTS voice (Piper has Jordanian only — Windows ar-EG check /
  Qwen3-TTS cloning is a Phase 0 device-test item; the device voice
  test on Mohamed's PC still gates final voice validation).
- Program-side audit entries for local actions (needs a `main.js`
  change — Mohamed's call).
