/* TechVision Agent Phase 3 — voice-pipeline proof harness (sandbox).
 *
 * Phase 2 base (VAD -> transcribe -> llm_ask -> speak, brain/guardrail
 * vectors) PLUS the Phase 3 multi-turn conversation: each spoken turn
 * carries the conversation context, so a follow-up ("والتانية؟") and a
 * carry-over ("بنفس الاسم") resolve from what was said before, and a
 * free answer is generated WITH the quoted history.
 *
 * Test audio is synthesized by Piper itself from the Phase 0
 * device-test sentences (files/phase0-device-test/test-voice.py):
 * a TTS->STT round trip. It proves the pipeline end to end in the
 * sandbox; it does NOT prove Egyptian-voice understanding — Piper's
 * voice is Jordanian and the real voice test on Mohamed's PC
 * (test-voice.py, his own speech) still gates final validation.
 *
 * Run:  node test-agent-p3-voice.js     (exit 0 = all hard checks pass)
 * Soft checks (WARN) are documented model limits, not failures:
 * the 0.5B model repeats itself / code-switches, so the deterministic
 * parser stays primary and the LLM is fallback for free questions only.
 */
'use strict';
const fs = require('fs');
const path = require('path');
const os = require('os');

const STAGING = '/home/hatch/workspace/.tvwork-agent-p3';
const bridge = require(path.join(STAGING, 'src/agent/native-bridge.js'));

let pass = 0, fail = 0, warn = 0;
function check(name, ok, extra) {
  if (ok) { pass++; console.log('  PASS  ' + name + (extra ? ' — ' + extra : '')); }
  else { fail++; console.log('  FAIL  ' + name + (extra ? ' — ' + extra : '')); }
}
function soft(name, ok, extra) {
  if (ok) { pass++; console.log('  PASS  ' + name + (extra ? ' — ' + extra : '')); }
  else { warn++; console.log('  WARN  ' + name + (extra ? ' — ' + extra : '')); }
}
function j(s) { try { return JSON.parse(s); } catch (e) { return null; } }
function hasCjk(s) { return /[\u2E80-\u9FFF\uF900-\uFAFF]/.test(s || ''); }
function hasArabic(s) { return /[\u0600-\u06FF]/.test(s || ''); }

const SENTENCES = [
  'أنا عاوز أعمل باك اب للملفات بتاعتي النهاردة',
  'اعمل Backup للـ Documents',
  'آخر باك اب اتعمل إمتى؟',
];
const KEYWORDS = [
  ['باك', 'الملفات', 'النهاردة'],
  ['Backup', 'Documents'],
  ['باك', 'اتعمل', 'إمتى'],
];
const TTS_TEXT = 'أهلاً بيك! أنا TechVision Agent. آخر باك اب اتعمل النهاردة الساعة ستة.';
const FREE_Q = 'رد عليا بالمصري: إزاي أعمل Backup؟';

function writeWavMono16(file, samples, rate) {
  const n = samples.length;
  const buf = Buffer.alloc(44 + n * 2);
  buf.write('RIFF', 0); buf.writeUInt32LE(36 + n * 2, 4); buf.write('WAVE', 8);
  buf.write('fmt ', 12); buf.writeUInt32LE(16, 16); buf.writeUInt16LE(1, 20);
  buf.writeUInt16LE(1, 22); buf.writeUInt32LE(rate, 24); buf.writeUInt32LE(rate * 2, 28);
  buf.writeUInt16LE(2, 32); buf.writeUInt16LE(16, 34); buf.write('data', 36);
  buf.writeUInt32LE(n * 2, 40);
  for (let i = 0; i < n; i++) buf.writeInt16LE(Math.max(-32768, Math.min(32767, Math.round(samples[i] * 32767))), 44 + i * 2);
  fs.writeFileSync(file, buf);
}

async function main() {
  console.log('== bridge ==');
  console.log('  loaded: ' + bridge.__bridge.loaded + ' loadError: ' + (bridge.__bridge.loadError || 'none'));
  check('bridge loaded', bridge.__bridge.loaded === true, bridge.__bridge.loadError || '');

  console.log('== models_status ==');
  const ms = j(bridge.modelsStatus());
  console.log('  ' + JSON.stringify(ms && ms.models) + ' bins: ' + JSON.stringify(ms && ms.bins));
  check('models_status ok', !!(ms && ms.ok), ms && (ms.error || ''));
  check('voiceReady', !!(ms && ms.voiceReady), 'totalModelBytes=' + (ms && ms.totalModelBytes));
  check('totalModelBytes = 704709814', ms && ms.totalModelBytes === 704709814, String(ms && ms.totalModelBytes));
  check('piper size = 63149190 (IR-stamped copy)', ms && ms.models.piper.bytes === 63149190, String(ms && ms.models.piper.bytes));

  console.log('== brain / guardrails (pure Rust) ==');
  const u = j(bridge.understand('اعمل لي يوزر جديد على الباك اب اسمه احمد'));
  check('understand: create-backup-user, name احمد, missing role', !!(u && u.task === 'create-backup-user' && u.slots && u.slots.name === 'احمد' && (u.missing || []).includes('role')), JSON.stringify(u && { task: u.task, slots: u.slots, missing: u.missing }));
  check('understand: dialect arz', !!(u && u.dialect === 'arz'), u && u.dialect);
  const d = j(bridge.detectDialect('اعمل لي باك اب'));
  check('detectDialect arz', !!(d && d.dialect === 'arz'), JSON.stringify(d));
  const g1 = j(bridge.guardCheck(JSON.stringify({ task: 'create-backup-user', step: { action: 'fill', target: 'bsUserName' }, confirmed: false, roleOk: true })));
  check('guard: write without confirmation denied', !!(g1 && g1.allowed === false && g1.reason === 'needs-confirmation'), JSON.stringify(g1));
  const g2 = j(bridge.guardCheck(JSON.stringify({ task: 'create-backup-user', step: { action: 'fill', target: 'bsUserName' }, confirmed: true, roleOk: true })));
  check('guard: confirmed write allowed', !!(g2 && g2.allowed === true), JSON.stringify(g2));
  const g3 = j(bridge.guardCheck(JSON.stringify({ task: 'create-backup-user', step: { action: 'fill', target: 'bsUserPass' }, confirmed: true, roleOk: true })));
  check('guard: password target forbidden', !!(g3 && g3.allowed === false && g3.reason === 'password-forbidden'), JSON.stringify(g3));
  const g4 = j(bridge.guardCheck(JSON.stringify({ task: 'create-backup-user', step: { action: 'click', target: 'bsUserAddBtn' }, confirmed: true, roleOk: false })));
  check('guard: needs-admin without roleOk', !!(g4 && g4.allowed === false && g4.reason === 'needs-admin'), JSON.stringify(g4));
  const plan = { task: 'create-backup-user', slots: { name: 'ahmed', role: 'admin' }, steps: [{ id: 'nav', labelAr: 'افتح صفحة الـ Backup Server', action: 'navigate', target: 'backup-server' }] };
  const v = j(bridge.validatePlan(JSON.stringify(plan)));
  check('validatePlan: good plan ok', !!(v && v.ok), JSON.stringify(v));
  const badPlan = { task: 'create-backup-user', slots: { name: 'ahmed', password: 'x' }, steps: [{ id: 's', labelAr: 'x', action: 'fill', target: 'bsUserPass' }] };
  const v2 = j(bridge.validatePlan(JSON.stringify(badPlan)));
  check('validatePlan: password slot rejected', !!(v2 && v2.ok === false && (v2.errors || []).some((e) => /pass/i.test(e))), JSON.stringify(v2 && v2.errors));

  console.log('== speak (Piper ar_JO, IR-8 stamped model) ==');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tvagent-p3voice-'));
  const sp = j(await bridge.speak(TTS_TEXT, 'arz'));
  check('speak ok', !!(sp && sp.ok), sp && (sp.error || sp.detail || ''));
  check('speak sampleRate 22050', !!(sp && sp.sampleRate === 22050), String(sp && sp.sampleRate));
  check('speak bytes > 10000', !!(sp && sp.bytes > 10000), String(sp && sp.bytes));
  let speechWav = null;
  if (sp && sp.ok) {
    speechWav = path.join(tmp, 'reply.wav');
    fs.writeFileSync(speechWav, Buffer.from(sp.wavBase64, 'base64'));
    check('speak wav is RIFF', fs.readFileSync(speechWav).subarray(0, 4).toString() === 'RIFF');
  }

  console.log('== VAD (Silero, ORT 1.31) ==');
  const silenceWav = path.join(tmp, 'silence.wav');
  writeWavMono16(silenceWav, new Float32Array(16000), 16000);
  const vadSil = j(await bridge.vadSegments(silenceWav));
  check('vad: silence -> 0 segments', !!(vadSil && vadSil.ok && Array.isArray(vadSil.segments) && vadSil.segments.length === 0), JSON.stringify(vadSil && vadSil.segments));
  if (speechWav) {
    const vadSp = j(await bridge.vadSegments(speechWav));
    check('vad: speech -> >=1 segment', !!(vadSp && vadSp.ok && Array.isArray(vadSp.segments) && vadSp.segments.length >= 1), JSON.stringify(vadSp && vadSp.segments));
    const saved = j(bridge.saveWav(fs.readFileSync(speechWav).toString('base64')));
    check('saveWav round-trip', !!(saved && saved.ok && fs.existsSync(saved.path)), JSON.stringify(saved));
  }

  console.log('== transcribe (Whisper base) — Piper TTS round trip ==');
  for (let i = 0; i < SENTENCES.length; i++) {
    const s = j(await bridge.speak(SENTENCES[i], 'arz'));
    if (!s || !s.ok) { check('transcribe[' + (i + 1) + '] speak first', false, s && (s.error || '')); continue; }
    const wav = path.join(tmp, 's' + (i + 1) + '.wav');
    fs.writeFileSync(wav, Buffer.from(s.wavBase64, 'base64'));
    const t0 = Date.now();
    const tr = j(await bridge.transcribe(wav));
    const secs = ((Date.now() - t0) / 1000).toFixed(1);
    const text = (tr && tr.text) || '';
    const hits = KEYWORDS[i].filter((k) => text.includes(k)).length;
    console.log('  heard[' + (i + 1) + '] (' + secs + 's, lang=' + (tr && tr.language) + '): "' + text + '"');
    check('transcribe[' + (i + 1) + '] non-empty, lang ar', !!(tr && tr.ok && text.length > 2 && tr.language === 'ar'), 'lang=' + (tr && tr.language));
    soft('transcribe[' + (i + 1) + '] keyword hits ' + hits + '/' + KEYWORDS[i].length + ' (Jordanian TTS voice, Egyptian text)', hits >= 1, 'heard: "' + text + '"');
  }

  console.log('== llm_ask (Qwen 0.5B) ==');
  const prompt = '<|im_start|>system\nأنت مساعد مصري ذكي اسمك TechVision Agent، جوّه برنامج TechVision Suite. جاوب بنفس اللهجة اللي في السؤال بالظبط (مصري لو السؤال مصري، فصحى لو السؤال فصحى). متكتبش ولا كلمة صيني ولا إنجليزي. جاوب باختصار (جملتين بالكتير) وبكلام عادي بسيط من غير مصطلحات صعبة. لو مش عارف الإجابة قول «مش عارف» وخلاص.<|im_end|>\n<|im_start|>user\n' + FREE_Q + '<|im_end|>\n<|im_start|>assistant\n';
  const t0 = Date.now();
  const llm = j(await bridge.llmAsk(prompt, ''));
  const lsecs = ((Date.now() - t0) / 1000).toFixed(1);
  const raw = (llm && llm.text) || '';
  console.log('  llm raw (' + lsecs + 's): "' + raw.slice(0, 300) + '"');
  check('llm_ask ok', !!(llm && llm.ok), llm && (llm.error || ''));
  const stripped = raw.replace(/[\u2E80-\u9FFF\uF900-\uFAFF]+/g, '').replace(/[ \t]+/g, ' ').trim();
  check('llm reply non-empty after CJK strip (panel behavior)', stripped.length >= 2, '"' + stripped.slice(0, 120) + '"');
  soft('llm reply has Arabic (no bare Chinese leak past the strip)', hasArabic(stripped), '"' + stripped.slice(0, 120) + '"');
  if (hasCjk(raw)) console.log('  NOTE  raw LLM output contained CJK (code-switch, known 0.5B limit) — panel strips it; deterministic parser stays primary.');

  console.log('== llm_ask with task grammar ==');
  const gram = j(bridge.planGrammar());
  const gprompt = '<|im_start|>system\nYou output ONLY a JSON object for a Backup user task.<|im_end|>\n<|im_start|>user\nCreate a backup user named ahmed with role admin.<|im_end|>\n<|im_start|>assistant\n';
  const lg = j(await bridge.llmAsk(gprompt, gram && gram.grammar ? gram.grammar : ''));
  const gtext = (lg && lg.text) || '';
  console.log('  grammar raw: "' + gtext.slice(0, 300) + '"');
  let gparsed = null;
  try { gparsed = JSON.parse(gtext); } catch (e) { gparsed = null; }
  check('grammar-constrained output is valid JSON', !!(lg && lg.ok && gparsed), 'llm error: ' + ((lg && lg.error) || '') + ' raw: ' + gtext.slice(0, 120));
  soft('grammar JSON task == create-backup-user (0.5B mis-maps under grammar — known limit, panel re-validates)', !!(gparsed && gparsed.task === 'create-backup-user'), JSON.stringify(gparsed));

  console.log('== Phase 3: multi-turn spoken conversation (voice -> context -> follow-up) ==');
  // Each turn is REAL Piper audio -> Whisper -> understand(context):
  // the conversation context travels with the turn, so a follow-up
  // ("والتانية؟") and a carry-over ("بنفس الاسم") resolve from what
  // was said before — not from a fresh parse. STT quality on the
  // Jordanian TTS voice is a SOFT check (same known limit as
  // Phase 2); the context logic on the heard text is HARD.
  const ctxEmpty = JSON.stringify({ dialect: 'arz', turns: 0, pendingTask: null, activeChoice: false, lastTask: '', lastSlots: {} });
  const ctxAfterQ1 = JSON.stringify({ dialect: 'arz', turns: 2, pendingTask: null, activeChoice: false, lastTask: '', lastSlots: {} });
  const ctxWithName = JSON.stringify({ dialect: 'arz', turns: 4, pendingTask: null, activeChoice: false, lastTask: 'create-backup-user', lastSlots: { name: 'احمد' } });
  async function voiceTurn(sentence, ctxJson) {
    const t0 = Date.now();
    const s = j(await bridge.speak(sentence, 'arz'));
    if (!s || !s.ok) return { ok: false, error: 'speak-failed' };
    const wav = path.join(tmp, 'p3turn-' + Date.now() + '-' + Math.floor(Math.random() * 1e6) + '.wav');
    fs.writeFileSync(wav, Buffer.from(s.wavBase64, 'base64'));
    const vad = j(await bridge.vadSegments(wav));
    const t1 = Date.now();
    const tr = j(await bridge.transcribe(wav));
    const t2 = Date.now();
    const heard = (tr && tr.text) || '';
    const u = j(bridge.understand(heard, ctxJson));
    return { ok: !!(tr && tr.ok), heard, lang: tr && tr.language, vadSegs: (vad && vad.segments || []).length, understood: u, speakMs: t1 - t0, sttMs: t2 - t1 };
  }
  const turn1 = await voiceTurn('عندي كام job متسجل في البرنامج دلوقتي', ctxEmpty);
  console.log('  turn1 heard (' + turn1.sttMs + 'ms): "' + turn1.heard + '" -> ' + JSON.stringify(turn1.understood && turn1.understood.kind));
  check('turn1: transcribe non-empty, lang ar', !!(turn1.ok && turn1.heard.length > 2 && turn1.lang === 'ar'), 'heard: "' + turn1.heard + '"');
  check('turn1: vad found speech', turn1.vadSegs >= 1, String(turn1.vadSegs));
  soft('turn1: heard contains "job" (Jordanian TTS voice, Egyptian text)', /job/i.test(turn1.heard), 'heard: "' + turn1.heard + '"');
  const turn2 = await voiceTurn('والتانية؟', ctxAfterQ1);
  console.log('  turn2 heard (' + turn2.sttMs + 'ms): "' + turn2.heard + '" -> ' + JSON.stringify(turn2.understood));
  check('turn2: transcribe non-empty', !!(turn2.ok && turn2.heard.length > 2), 'heard: "' + turn2.heard + '"');
  soft('turn2: lang ar (tiny clip — Whisper language-ID is unreliable here)', turn2.lang === 'ar', 'lang=' + turn2.lang + ' heard: "' + turn2.heard + '"');
  if (/تاني/.test(turn2.heard)) {
    check('turn2: heard follow-up resolves to followup/next WITH context', !!(turn2.understood && turn2.understood.kind === 'followup' && turn2.understood.ref === 'next'), JSON.stringify(turn2.understood));
  } else {
    soft('turn2: STT missed "والتانية" (Jordanian TTS voice) — logic checked on the intended sentence below', false, 'heard: "' + turn2.heard + '"');
    const u2 = j(bridge.understand('والتانية؟', ctxAfterQ1));
    check('turn2-logic: "والتانية؟" + context -> followup/next', !!(u2 && u2.kind === 'followup' && u2.ref === 'next'), JSON.stringify(u2));
  }
  const turn3 = await voiceTurn('اعمل لي يوزر على الكلاود بنفس الاسم', ctxWithName);
  console.log('  turn3 heard (' + turn3.sttMs + 'ms): "' + turn3.heard + '" -> ' + JSON.stringify(turn3.understood && { kind: turn3.understood.kind, slots: turn3.understood.slots, carried: turn3.understood.carried }));
  check('turn3: transcribe non-empty', !!(turn3.ok && turn3.heard.length > 2), 'heard: "' + turn3.heard + '"');
  soft('turn3: lang ar', turn3.lang === 'ar', 'lang=' + turn3.lang + ' heard: "' + turn3.heard + '"');
  if (/(اعمل|أعمل)/.test(turn3.heard) && /بنفس/.test(turn3.heard)) {
    check('turn3: heard carry-over fills name احمد from context', !!(turn3.understood && turn3.understood.kind === 'task' && turn3.understood.slots && turn3.understood.slots.name === 'احمد' && (turn3.understood.carried || []).indexOf('name') !== -1), JSON.stringify(turn3.understood && turn3.understood.slots));
  } else {
    soft('turn3: STT garbled the verb or "بنفس الاسم" (Jordanian TTS voice) — logic checked on the intended sentence below', false, 'heard: "' + turn3.heard + '"');
    const u3 = j(bridge.understand('اعمل لي يوزر على الكلاود بنفس الاسم', ctxWithName));
    check('turn3-logic: carry-over fills name احمد from context', !!(u3 && u3.kind === 'task' && u3.slots && u3.slots.name === 'احمد' && (u3.carried || []).indexOf('name') !== -1), JSON.stringify(u3 && u3.slots));
  }
  console.log('== Phase 3: free answer WITH conversation history (llm_ask) ==');
  // The panel's answerFree prompt, with the last turns quoted: the
  // 0.5B model answers the follow-up in context instead of cold.
  const histPrompt = '<|im_start|>system\nأنت مساعد مصري ذكي اسمك TechVision Agent، جوّه برنامج TechVision Suite. جاوب بنفس اللهجة اللي في السؤال بالظبط (مصري لو السؤال مصري، فصحى لو السؤال فصحى). متكتبش ولا كلمة صيني ولا إنجليزي. جاوب باختصار (جملتين بالكتير) وبكلام عادي بسيط من غير مصطلحات صعبة. لو مش عارف الإجابة قول «مش عارف» وخلاص.\nسياق المحادثة اللي فاتت (كلام حقيقي اتقال قبل كده):\nالمستخدم: عندي كام job؟\nأنت: عندك 1 شغلانة (job) متسجلة: MyDocs.\n<|im_end|>\n<|im_start|>user\nوالتانية؟<|im_end|>\n<|im_start|>assistant\n';
  const t3 = Date.now();
  const llmH = j(await bridge.llmAsk(histPrompt, ''));
  const hsecs = ((Date.now() - t3) / 1000).toFixed(1);
  const rawH = (llmH && llmH.text) || '';
  console.log('  llm+history raw (' + hsecs + 's): "' + rawH.slice(0, 300) + '"');
  check('llm+history ok', !!(llmH && llmH.ok), llmH && (llmH.error || ''));
  const strippedH = rawH.replace(/[\u2E80-\u9FFF\uF900-\uFAFF]+/g, '').replace(/[ \t]+/g, ' ').trim();
  if (strippedH.indexOf('أنت مساعد مصري ذكي اسمك TechVision Agent') !== -1) {
    soft('llm+history echoed the system prompt (known 0.5B limit — the panel answers "مش عارف" instead)', false, '"' + strippedH.slice(0, 80) + '"');
  } else {
    check('llm+history reply non-empty after CJK strip', strippedH.length >= 2, '"' + strippedH.slice(0, 120) + '"');
  }
  soft('llm+history reply has Arabic', hasArabic(strippedH), '"' + strippedH.slice(0, 120) + '"');
  console.log('  per-turn latency: turn1 speak ' + turn1.speakMs + 'ms / stt ' + turn1.sttMs + 'ms; turn2 stt ' + turn2.sttMs + 'ms; turn3 stt ' + turn3.sttMs + 'ms; llm+history ' + hsecs + 's');

  console.log('\nVOICE HARNESS: ' + pass + ' passed, ' + fail + ' failed, ' + warn + ' warnings');
  process.exit(fail ? 1 : 0);
}

main().catch((e) => { console.error('HARNESS CRASH: ' + (e && e.stack ? e.stack : e)); process.exit(2); });
