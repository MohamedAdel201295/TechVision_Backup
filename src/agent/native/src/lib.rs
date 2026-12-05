//! TechVision Agent — Rust core (brain + guardrails + voice orchestration).
//!
//! What this is
//! -------------
//! The Agent's brain. It runs as a napi-rs addon (same in-process pattern
//! as the program's tvcrypto addon) and is loaded by the renderer through
//! the preload bridge (`src/agent/native-bridge.js`). It NEVER touches the
//! program's code, files, or network on its own: it only answers questions
//! the panel asks it, validates task plans, and spawns the bundled voice
//! engines (whisper-cli / llama-cli / piper) with model files that ship
//! with the Setup.
//!
//! The four guardrails (plan p.5) are enforced here, in code — not by
//! promise — through `guard_check` (called before EVERY write step) and
//! `validate_plan` (called on every task plan before it is shown):
//!   1. Never modify code.            (no step vocabulary for it — rejected)
//!   2. Never exceed current-user permissions. (role check — see guard_check)
//!   3. Never create an admin or anything by itself. (admin creation needs
//!      an explicit role-check pass + the user's confirmation)
//!   4. Never execute a write without his "اعملها" confirmation.
//! Plus the standing rule the panel also enforces: the Agent NEVER reads,
//! holds, or types a password. Any step that would touch a password field
//! is rejected here (`password-forbidden`), and password entry is always a
//! "user types it" step in the program's own field.
//!
//! Voice engines are official release binaries, NOT re-implementations:
//! whisper.cpp (whisper-cli), llama.cpp (llama-cli), piper (official
//! binary). They run as short-lived child processes with timeouts, so a
//! stuck engine can never hang the panel. Silero VAD runs in-process
//! through the `ort` crate (ONNX Runtime).
//!
//! Structured output discipline: `llm_ask` constrains Qwen with a GBNF
//! grammar file (llama.cpp's built-in grammar-constrained sampling — the
//! same mechanism XGrammar provides) whenever a grammar is supplied, and
//! the JSON it returns is re-validated by `validate_plan` before the panel
//! may show it. The deterministic `understand` path below needs no model
//! at all and is the primary route for ready tasks.

use napi_derive::napi;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Paths: set once by the bridge (src/agent/native-bridge.js) from __dirname,
// or by the test harness. Env overrides (TV_AGENT_MODELS_DIR /
// TV_AGENT_BIN_DIR) exist so tests can point at a scratch layout.
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Paths {
    models: PathBuf,
    bins: PathBuf,
}

static PATHS: OnceLock<Mutex<Option<Paths>>> = OnceLock::new();

fn paths_cell() -> &'static Mutex<Option<Paths>> {
    PATHS.get_or_init(|| Mutex::new(None))
}

fn resolve_paths() -> Option<Paths> {
    if let Ok(m) = std::env::var("TV_AGENT_MODELS_DIR") {
        let b = std::env::var("TV_AGENT_BIN_DIR").unwrap_or_else(|_| m.clone());
        return Some(Paths {
            models: PathBuf::from(m),
            bins: PathBuf::from(b),
        });
    }
    paths_cell().lock().ok()?.clone()
}

fn bin_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{}.exe", base)
    } else {
        base.to_string()
    }
}

/// Called once by the bridge with absolute dirs (models + engine bins).
/// Returns { ok, modelsDir, binDir } as JSON.
#[napi]
pub fn init(models_dir: String, bin_dir: String) -> String {
    let p = Paths {
        models: PathBuf::from(&models_dir),
        bins: PathBuf::from(&bin_dir),
    };
    if let Ok(mut g) = paths_cell().lock() {
        *g = Some(Paths {
            models: p.models.clone(),
            bins: p.bins.clone(),
        });
    }
    json_ok(&serde_json::json!({
        "ok": true,
        "modelsDir": models_dir,
        "binDir": bin_dir,
    }))
}

fn json_ok(v: &serde_json::Value) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "{\"ok\":false,\"error\":\"json\"}".to_string())
}

fn json_err(code: &str, detail: &str) -> String {
    json_ok(&serde_json::json!({ "ok": false, "error": code, "detail": detail }))
}

/// Addon version + build info (for the panel status line and tests).
#[napi]
pub fn version() -> String {
    json_ok(&serde_json::json!({
        "ok": true,
        "name": "tvagent",
        "version": env!("CARGO_PKG_VERSION"),
        "rustc": rustc_version_str(),
        "engines": { "stt": "whisper.cpp", "llm": "llama.cpp", "tts": "piper", "vad": "silero-vad/onnxruntime" },
    }))
}

fn rustc_version_str() -> String {
    // rustc --version is baked in at build time by the build script
    // through the RUSTC_VERSION env var; fall back gracefully.
    option_env!("TVAGENT_RUSTC").unwrap_or("unknown").to_string()
}

// ---------------------------------------------------------------------------
// Arabic normalization — mirrors agent.js `norm()` exactly (same rules,
// same order) so the Rust brain and the JS mirror agree on every input.
// ---------------------------------------------------------------------------

fn norm(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let c = match ch {
            '\u{064B}'..='\u{0652}' | '\u{0670}' | '\u{0640}' => continue, // diacritics + tatweel
            'أ' | 'إ' | 'آ' | 'ٱ' => 'ا',
            'ة' => 'ه',
            'ى' => 'ي',
            'ؤ' => 'و',
            'ئ' => 'ي',
            _ => ch,
        };
        out.push(c);
    }
    let lowered = out.to_lowercase();
    let mut cleaned = String::with_capacity(lowered.len());
    for ch in lowered.chars() {
        if ch == '؟' || ch == '،' || ch == '؛' || ch == '.' || ch == '!' || ch == '?' {
            cleaned.push(' ');
        } else if ch.is_ascii_alphanumeric() || ch == ' ' || ('\u{0600}'..='\u{06FF}').contains(&ch) {
            cleaned.push(ch);
        } else {
            cleaned.push(' ');
        }
    }
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn has(q: &str, words: &[&str]) -> bool {
    words.iter().any(|w| q.contains(&norm(w)))
}

fn count_hits(q: &str, words: &[&str]) -> usize {
    words.iter().filter(|w| q.contains(&norm(w))).count()
}

// Edit distance (Levenshtein) over chars — the typo-tolerance core.
// Used ONLY for the task nouns/verbs in understand(); confirm/cancel
// words are never fuzzy-matched (a fuzzy "اعملها" would be a safety
// hole: a typo could confirm a write).
fn levenshtein(a: &str, b: &str) -> usize {
    let av: Vec<char> = a.chars().collect();
    let bv: Vec<char> = b.chars().collect();
    if av.is_empty() {
        return bv.len();
    }
    if bv.is_empty() {
        return av.len();
    }
    let mut prev: Vec<usize> = (0..=bv.len()).collect();
    let mut cur: Vec<usize> = vec![0; bv.len() + 1];
    for i in 1..=av.len() {
        cur[0] = i;
        for j in 1..=bv.len() {
            let cost = if av[i - 1] == bv[j - 1] { 0 } else { 1 };
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[bv.len()]
}

// Fuzzy word match: exact substring first; otherwise a token of q
// within edit distance 1 of a single-word target (>= 3 chars).
// Multi-word targets ("باك اب") only match exactly — their words are
// too short to fuzzy-match safely ("اب" would match everything).
fn fuzzy_has(q: &str, words: &[&str]) -> bool {
    for w in words {
        let nw = norm(w);
        if q.contains(&nw) {
            return true;
        }
        if nw.contains(' ') || nw.chars().count() < 3 {
            continue;
        }
        for tok in q.split(' ') {
            if tok.is_empty() || tok.chars().count() < 3 {
                continue;
            }
            if levenshtein(tok, &nw) <= 1 {
                return true;
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Dialect detection — Egyptian (arz) first, then MSA (ar), then English.
// Returns { dialect, confidence, markers[] }.
// ---------------------------------------------------------------------------

const ARZ_MARKERS: &[&str] = &[
    "ايه", "ازاي", "عاوز", "عايز", "كده", "دي", "ده", "دول", "فين", "ليه", "مش", "ازيك",
    "دلوقتي", "النهارده", "يعني", "بقى", "كمان", "عشان", "بتاع", "حاجه", "حاجة",
    "شغلانه", "دوس", "وريني", "اعملها", "اعمل", "خلص", "كلم", "اسمعني", "احنا", "انت",
];
const MSA_MARKERS: &[&str] = &[
    "ماذا", "كيف", "أريد", "اريد", "هذا", "هذه", "هؤلاء", "لماذا", "أين", "متى", "الآن",
    "اليوم", "من فضلك", "هل", "قم", "إنشاء", "انشاء", "مستخدم", "نسخة", "احتياطي",
    "الرجاء", "شكرا", "لو سمحت",
];

#[napi]
pub fn detect_dialect(text: String) -> String {
    let q = norm(&text);
    let latin = q.chars().filter(|c| c.is_ascii_alphabetic()).count();
    let arabic = q.chars().filter(|c| ('\u{0600}'..='\u{06FF}').contains(c)).count();
    let total = latin + arabic;
    let mut markers: Vec<String> = Vec::new();
    let arz = count_hits(&q, ARZ_MARKERS);
    let msa = count_hits(&q, MSA_MARKERS);
    for w in ARZ_MARKERS {
        if q.contains(&norm(w)) {
            markers.push(w.to_string());
        }
    }
    let (dialect, confidence) = if total > 0 && latin * 2 > total {
        ("en", 0.9)
    } else if arz > 0 && arz >= msa {
        ("arz", (0.55 + 0.09 * arz.min(5) as f64).min(0.97))
    } else if msa > 0 {
        ("ar", (0.55 + 0.09 * msa.min(5) as f64).min(0.95))
    } else if arabic > 0 {
        ("ar", 0.5)
    } else if latin > 0 {
        ("en", 0.6)
    } else {
        ("ar", 0.3)
    };
    json_ok(&serde_json::json!({
        "ok": true, "dialect": dialect, "confidence": confidence, "markers": markers,
        "arzHits": arz, "msaHits": msa,
    }))
}

// ---------------------------------------------------------------------------
// Understanding — deterministic intent parser for the ready tasks.
// The LLM (Qwen) is only a fallback for free-form questions; ready tasks
// are matched here, fast and offline, with no invention: a slot that is
// not in the text is reported missing and asked for — never guessed.
// ---------------------------------------------------------------------------

const READY_TASKS: &[&str] = &[
    "create-backup-user",
    "create-cloud-user",
    "create-job",
    "run-backup",
];

/// Steps the task engine may execute, in the plan p.6 order. This is the
/// ONLY vocabulary `validate_plan` and `guard_check` accept.
const STEP_ACTIONS: &[&str] = &[
    "navigate",      // open a page of the program (target: page key)
    "click",         // click a program button (target: element id or label)
    "fill",          // set a program field (target: field id; NEVER a password)
    "set-select",    // pick a value in a program <select> (target: field id)
    "set-toggle",    // flip a program switch (target: field id, value: on/off)
    "wait-password", // the USER types a password in the program's own field
    "wait-user",     // wait for the user to do one manual thing (target: label)
    "confirm",       // panel checkpoint: show summary, wait for "اعملها"
    "verify",        // read-only check that the result is really there
];

#[derive(Serialize, Deserialize, Debug, Clone)]
struct TaskStep {
    id: String,
    #[serde(rename = "labelAr")]
    label_ar: String,
    action: String,
    target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "fieldType")]
    field_type: Option<String>,
}

fn step(id: &str, label_ar: &str, action: &str, target: &str) -> TaskStep {
    TaskStep {
        id: id.to_string(),
        label_ar: label_ar.to_string(),
        action: action.to_string(),
        target: target.to_string(),
        value: None,
        field_type: None,
    }
}

fn step_val(id: &str, label_ar: &str, action: &str, target: &str, value: &str) -> TaskStep {
    let mut s = step(id, label_ar, action, target);
    s.value = Some(value.to_string());
    s
}

/// Extract a name after "اسمه/اسم/name" or inside «...» / "..." quotes.
/// Returns None when nothing is there — the caller must ask, not invent.
fn extract_name(q: &str) -> Option<String> {
    // «name» or "name" quotes first.
    for (open, close) in [('«', '»'), ('"', '"'), ('\'', '\'')] {
        if let Some(a) = q.find(open) {
            if let Some(b) = q[a + open.len_utf8()..].find(close) {
                let v = q[a + open.len_utf8()..a + open.len_utf8() + b].trim();
                if !v.is_empty() && v.chars().count() <= 64 {
                    return Some(v.to_string());
                }
            }
        }
    }
    // "اسمه X" / "اسم X" / "name X" / "named X" — take the next word.
    // "named" must come before "name": "named test" contains "name"
    // as a substring, and the old order took the "d" after it, then
    // fell through to the "user" marker and returned "on" (Finding 2:
    // the English chip question "create a user on the backup named
    // test" extracted the name "on").
    let not_a_name: &[&str] = &[
        "علي", "في", "فيه", "من", "الي", "بنفس", "نفس", "الكلاود", "cloud", "الباك", "backup",
        "السيرفر", "server", "بتاع", "بتاعه", "لل", "مع", "احنا",
    ];
    for (mi, marker) in ["اسمه", "اسم", "named", "name", "يوزر", "user"].iter().enumerate() {
        if let Some(pos) = q.find(&norm(marker)) {
            let rest = q[pos + norm(marker).len()..].trim_start();
            let mut words = rest.split(' ').filter(|w| !w.is_empty());
            let first: String = words
                .next()
                .unwrap_or("")
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
                .collect();
            if first.is_empty() {
                continue;
            }
            if mi <= 3 {
                // "احنا" is never a name — it is "we". Whisper hears
                // "احمد" as "احنا" from the Jordanian TTS voice, so
                // without this guard the task would carry a wrong name
                // instead of asking. A missing name is asked for; a
                // wrong name must never be invented.
                if first == "احنا" {
                    continue;
                }
                if first.chars().count() >= 2 && first.chars().count() <= 64 {
                    return Some(first);
                }
                continue;
            }
            // "يوزر X" — X is the name UNLESS it is a preposition or a
            // location word: "يوزر على الكلاود" used to extract "على"
            // (norm: "علي") as the name (Phase 3 catch — it broke the
            // "بنفس الاسم" carry-over, which never fired because the
            // slot looked filled). "جديد" is skipped ahead ("يوزر
            // جديد احمد"). After "اسمه" the word IS the name whatever
            // it is — even "علي" (a real name).
            let mut cand = first;
            if cand == "جديد" || cand == "جديده" {
                cand = words
                    .next()
                    .unwrap_or("")
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
                    .collect();
                if cand.is_empty() {
                    continue;
                }
            }
            if not_a_name.contains(&cand.as_str()) {
                continue;
            }
            if cand.chars().count() >= 2 && cand.chars().count() <= 64 {
                return Some(cand);
            }
        }
    }
    None
}

fn extract_role(q: &str) -> Option<String> {
    if has(q, &["admin", "ادمن", "أدمن"]) {
        Some("admin".to_string())
    } else if has(q, &["operator", "اوبريتور", "أوبريتور", "مشغل"]) {
        Some("operator".to_string())
    } else if has(q, &["viewer", "فيور", "مشاهد", "قارئ"]) {
        Some("viewer".to_string())
    } else {
        None
    }
}

fn extract_path_after(q: &str, markers: &[&str]) -> Option<String> {
    for m in markers {
        let nm = norm(m);
        if let Some(pos) = q.find(&nm) {
            let rest = q[pos + nm.len()..].trim_start();
            // A path: letters/digits/_/-/. plus / or \ separators, no spaces.
            let word: String = rest
                .chars()
                .take_while(|c| {
                    c.is_alphanumeric()
                        || *c == '/'
                        || *c == '\\'
                        || *c == ':'
                        || *c == '_'
                        || *c == '-'
                        || *c == '.'
                        || *c == '~'
                })
                .collect();
            if word.chars().count() >= 2 && (word.contains('/') || word.contains('\\') || word.contains(':'))
            {
                return Some(word);
            }
        }
    }
    None
}

fn task_slots(task: &str, q: &str) -> (HashMap<String, String>, Vec<String>) {
    let mut slots: HashMap<String, String> = HashMap::new();
    let mut missing: Vec<String> = Vec::new();
    match task {
        "create-backup-user" | "create-cloud-user" => {
            if let Some(n) = extract_name(q) {
                slots.insert("name".to_string(), n);
            } else {
                missing.push("name".to_string());
            }
            if let Some(r) = extract_role(q) {
                slots.insert("role".to_string(), r);
            } else if task == "create-backup-user" {
                missing.push("role".to_string());
            }
            if task == "create-cloud-user" {
                // Root folder: ask unless a path was given.
                if let Some(p) = extract_path_after(q, &["فولدر", "مجلد", "folder", "root", "من"]) {
                    slots.insert("root".to_string(), p);
                } else {
                    missing.push("root".to_string());
                }
                // Read/write: default is read+write; ask only if he says read-only.
                if has(q, &["قرايه بس", "قراءة بس", "read-only", "readonly", "مشاهدة بس"]) {
                    slots.insert("canWrite".to_string(), "false".to_string());
                } else {
                    slots.insert("canWrite".to_string(), "true".to_string());
                }
            } else if let Some(p) = extract_path_after(q, &["فولدر", "مجلد", "folder", "root"]) {
                slots.insert("root".to_string(), p);
            }
            // Password is NEVER a slot: it is a wait-password step.
        }
        "create-job" => {
            if let Some(n) = extract_name(q) {
                slots.insert("name".to_string(), n);
            } else {
                missing.push("name".to_string());
            }
            if let Some(p) = extract_path_after(q, &["المصدر", "من", "source", "الفولدر"]) {
                slots.insert("source".to_string(), p);
            } else {
                missing.push("source".to_string());
            }
            if let Some(p) = extract_path_after(q, &["الوجهه", "الوجهة", "destination", "الي", "إلى", "فين"]) {
                slots.insert("destination".to_string(), p);
            } else {
                missing.push("destination".to_string());
            }
            slots.insert("compress".to_string(), "standard".to_string());
            slots.insert("encrypt".to_string(), "false".to_string());
        }
        "run-backup" => {
            if let Some(n) = extract_name(q) {
                slots.insert("jobName".to_string(), n);
            } else {
                missing.push("jobName".to_string());
            }
        }
        _ => {}
    }
    (slots, missing)
}

fn task_steps(task: &str, slots: &HashMap<String, String>) -> Vec<TaskStep> {
    match task {
        "create-backup-user" => {
            let mut steps = vec![
                step("nav", "افتح صفحة الـ Backup Server", "navigate", "backup-server"),
                step("fill-name", "اكتب اسم اليوزر", "fill", "bsUserName"),
                step("fill-role", "اختار الصلاحية", "set-select", "bsUserRole"),
            ];
            if slots.contains_key("root") {
                steps.push(step("fill-root", "اكتب الفولدر بتاعه", "fill", "bsUserRoot"));
            }
            steps.push(step(
                "wait-pw",
                "اكتب الباسورد في خانة البرنامج (انت اللي بتكتبه — انا مش بلمسه)",
                "wait-password",
                "bsUserPass",
            ));
            steps.push(step("confirm", "راجع الملخص ودوس «اعملها» عشان احفظ", "confirm", "panel"));
            steps.push(step("save", "دوس «Add user» في البرنامج", "click", "bsUserAddBtn"));
            steps.push(step("verify", "اتأكد إن اليوزر ظهر في القايمة", "verify", "bsUsersList"));
            steps
        }
        "create-cloud-user" => {
            let mut steps = vec![
                step("nav", "افتح صفحة الـ Cloud Server", "navigate", "cloud-server"),
                step("fill-name", "اكتب اسم اليوزر", "fill", "cloudUserName"),
                step("fill-root", "اكتب الفولدر بتاعه", "fill", "cloudUserRoot"),
            ];
            if slots.get("canWrite").map(|v| v == "true").unwrap_or(true) {
                steps.push(step_val(
                    "set-write",
                    "فعّل صلاحية الكتابة",
                    "set-toggle",
                    "cloudUserCanWrite",
                    "on",
                ));
            }
            steps.push(step(
                "wait-pw",
                "اكتب الباسورد في خانة البرنامج (انت اللي بتكتبه — انا مش بلمسه)",
                "wait-password",
                "cloudUserPass",
            ));
            steps.push(step("confirm", "راجع الملخص ودوس «اعملها» عشان احفظ", "confirm", "panel"));
            steps.push(step("save", "دوس «Add user» في البرنامج", "click", "cloudUserAddBtn"));
            steps.push(step("verify", "اتأكد إن اليوزر ظهر في القايمة", "verify", "cloudUsersList"));
            steps
        }
        "create-job" => {
            let mut steps = vec![
                step("nav", "افتح صفحة الـ Jobs", "navigate", "jobs"),
                step("open-wizard", "دوس «New Job»", "click", "jobsNewJobBtn"),
                step("fill-name", "اكتب اسم الشغلانة", "fill", "jobName"),
                step("fill-source", "اكتب فولدر المصدر", "fill", "sourceDir"),
                step("next1", "دوس «Next» للخطوة اللي بعدها", "click", "nextBtn"),
                step("fill-dest", "اكتب فولدر الوجهة", "fill", "destDir"),
                step("next2", "دوس «Next» للخطوة اللي بعدها", "click", "nextBtn"),
                step("next3", "عدّي خطوة الاختيارات (الضغط والجدولة زي ما هي)", "click", "nextBtn"),
            ];
            if slots.get("encrypt").map(|v| v == "true").unwrap_or(false) {
                steps.push(step_val("enc-on", "فعّل التشفير", "set-toggle", "optEncrypt", "on"));
                steps.push(step(
                    "wait-pw",
                    "اكتب باسورد التشفير في خانة البرنامج (انت اللي بتكتبه)",
                    "wait-password",
                    "encPassword",
                ));
                steps.push(step(
                    "wait-pw2",
                    "أكّد باسورد التشفير في خانة التأكيد",
                    "wait-password",
                    "encPasswordConfirm",
                ));
            }
            steps.push(step("next4", "دوس «Next» لصفحة المراجعة", "click", "nextBtn"));
            steps.push(step("confirm", "راجع الملخص ودوس «اعملها» عشان احفظ", "confirm", "panel"));
            steps.push(step("save", "دوس «Create Job» في البرنامج", "click", "createBtn"));
            steps.push(step("verify", "اتأكد إن الشغلانة ظهرت في الـ Jobs", "verify", "jobsTableBody"));
            steps
        }
        "run-backup" => {
            vec![
                step("nav", "افتح صفحة الـ Jobs", "navigate", "jobs"),
                step("pick-job", "اختار الشغلانة من القايمة", "click", "jobsTableBody"),
                step("confirm", "راجع الملخص ودوس «اعملها» عشان اشغّل", "confirm", "panel"),
                step("run", "دوس «Run Now» في البرنامج", "click", "jobsRunBtn"),
                step("verify", "اتأكد إن الباك اب شغال دلوقتي", "verify", "jobsDetailsProgress"),
            ]
        }
        _ => vec![],
    }
}

fn task_summary_ar(task: &str, slots: &HashMap<String, String>) -> String {
    match task {
        "create-backup-user" => format!(
            "هعمل يوزر جديد على الـ Backup Server: الاسم «{}»، والصلاحية «{}»{}.",
            slots.get("name").map(|s| s.as_str()).unwrap_or("؟"),
            slots.get("role").map(|s| s.as_str()).unwrap_or("؟"),
            slots
                .get("root")
                .map(|r| format!("، والفولدر «{}»", r))
                .unwrap_or_default()
        ),
        "create-cloud-user" => format!(
            "هعمل يوزر جديد على الـ Cloud: الاسم «{}»، والفولدر «{}»، و{} كتابة.",
            slots.get("name").map(|s| s.as_str()).unwrap_or("؟"),
            slots.get("root").map(|s| s.as_str()).unwrap_or("؟"),
            if slots.get("canWrite").map(|v| v == "true").unwrap_or(true) {
                "معاه"
            } else {
                "من غير"
            }
        ),
        "create-job" => format!(
            "هعمل Backup Job جديد: الاسم «{}»، والمصدر «{}»، والوجهة «{}».",
            slots.get("name").map(|s| s.as_str()).unwrap_or("؟"),
            slots.get("source").map(|s| s.as_str()).unwrap_or("؟"),
            slots.get("destination").map(|s| s.as_str()).unwrap_or("؟")
        ),
        "run-backup" => format!(
            "هشغّل باك اب «{}» دلوقتي.",
            slots.get("jobName").map(|s| s.as_str()).unwrap_or("؟")
        ),
        _ => String::new(),
    }
}

/// Understand a request. Returns JSON:
/// { kind: 'task'|'question'|'free'|'unknown', task?, slots?, missing?,
///   summary?, steps?, needsAdmin, dialect }
/// Phase 3 — conversation context (JSON from the panel, see
/// agent.js Conversation.contextJson()). Shape:
/// { dialect, turns, pendingTask:{task,slots,missing}|null,
///   activeChoice:bool, lastTask, lastSlots:{...} }
/// Everything is optional: a missing/empty context behaves exactly
/// like Phase 2 (no context at all).
struct ConvCtx {
    dialect: String,
    turns: usize,
    has_pending_task: bool,
    active_choice: bool,
    last_slots: serde_json::Map<String, serde_json::Value>,
}

fn parse_conv_ctx(raw: &Option<String>) -> ConvCtx {
    let mut c = ConvCtx {
        dialect: String::new(),
        turns: 0,
        has_pending_task: false,
        active_choice: false,
        last_slots: serde_json::Map::new(),
    };
    let Some(s) = raw else { return c };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(s) else {
        return c;
    };
    if let Some(d) = v.get("dialect").and_then(|x| x.as_str()) {
        c.dialect = d.to_string();
    }
    if let Some(t) = v.get("turns").and_then(|x| x.as_u64()) {
        c.turns = t as usize;
    }
    if let Some(p) = v.get("pendingTask") {
        c.has_pending_task = p.is_object();
    }
    if let Some(a) = v.get("activeChoice").and_then(|x| x.as_bool()) {
        c.active_choice = a;
    }
    if let Some(m) = v.get("lastSlots").and_then(|x| x.as_object()) {
        c.last_slots = m.clone();
    }
    c
}

#[napi]
pub fn understand(text: String, context: Option<String>) -> String {
    let q = norm(&text);
    let ctx = parse_conv_ctx(&context);
    let mut dialect = detect_dialect_json(&text);
    // Sticky dialect (Phase 3): a turn with no markers of its own
    // ("تمام", "دي") keeps the conversation's dialect instead of
    // falling back to neutral "ar" — Egyptian stays Egyptian across
    // turns. A turn WITH markers (confidence >= 0.55) always wins.
    if dialect.as_str() == Some("ar") {
        let conf: f64 = serde_json::from_str::<serde_json::Value>(&detect_dialect(text.to_string()))
            .ok()
            .and_then(|v| v.get("confidence").and_then(|x| x.as_f64()))
            .unwrap_or(0.0);
        if conf < 0.55 && ["arz", "jo", "en"].contains(&ctx.dialect.as_str()) {
            dialect = serde_json::json!(ctx.dialect);
        }
    }
    if q.is_empty() {
        return json_ok(&serde_json::json!({ "ok": true, "kind": "unknown", "dialect": dialect }));
    }
    // ---- Phase 3: follow-ups only make sense with context; without
    // it they fall through to the Phase 2 classification below. ----
    if ctx.turns > 0 || ctx.has_pending_task || ctx.active_choice {
        // "والتانية؟" — the next item of the last list the Agent gave
        // ("عندي كام job؟" -> "عندك 2 ..." -> "والتانية؟").
        if has(&q, &["والتانيه", "والتاني", "واللي بعدها", "واللي بعد"]) {
            return json_ok(&serde_json::json!({ "ok": true, "kind": "followup", "ref": "next", "dialect": dialect }));
        }
        // "كمّل" — resume the task that waited for the Master Password.
        if ctx.has_pending_task && has(&q, &["كمل", "كمل المهمه", "ايوه كمل", "تمام كمل"]) {
            return json_ok(&serde_json::json!({ "ok": true, "kind": "followup", "ref": "resume", "dialect": dialect }));
        }
        // Yes / no to the choice the panel is showing ("اعملها؟").
        // NOTE: "لا" is matched as a whole word only — a substring
        // check would also match "سلام" (it contains "لا").
        if ctx.active_choice {
            if has(&q, &["ايوه", "ايوه اعملها", "تمام", "موافق", "نفذها", "اعملها"]) {
                return json_ok(&serde_json::json!({ "ok": true, "kind": "followup", "ref": "confirm", "dialect": dialect }));
            }
            if has(&q, &["بلاش", "الغي", "الغاء", "مش عاوز"]) || q.split(' ').any(|w| w == "لا") {
                return json_ok(&serde_json::json!({ "ok": true, "kind": "followup", "ref": "cancel", "dialect": dialect }));
            }
        }
    }
    // Ready tasks — intent first, slots second. Order matters: the most
    // specific pattern wins (cloud user before backup user).
    // Whisper-garble aliases (measured 2026-12-05, Piper ar_JO voice ->
    // Whisper base): "يوزر" is heard as "ليزر" or "ليوز" ("لي يوزر"
    // merged into one word), "باك اب" as "باكب" or
    // "الباكي" (so "الباك" covers it as a substring). They only matter
    // next to the task verb + target, so a typed "ليزر" alone can never
    // start a task — and "ليزر"/"باكب" have no other meaning in this app.
    // Typo tolerance (Finding 2, 2026-12-05): "اعمل create jop" must
    // still start the create-job task — "jop" is edit-distance 1 from
    // "job". Fuzzy matching applies ONLY to the task verbs and nouns
    // below; confirm/cancel words stay exact (see the follow-up block
    // above — no fuzzy there, ever). "كريت" is the Arabic spelling of
    // "create" he uses ("كريت لي يوزر").
    let task: Option<&str> = if (fuzzy_has(&q, &["اعمل", "انشئ", "ضيف", "create", "add", "اعمل لي", "اعملي", "كريت"])
        && fuzzy_has(&q, &["يوزر", "user", "مستخدم", "ليزر", "ليوز"]))
        && fuzzy_has(&q, &["كلاود", "cloud"])
    {
        Some("create-cloud-user")
    } else if (fuzzy_has(&q, &["اعمل", "انشئ", "ضيف", "create", "add", "اعمل لي", "اعملي", "كريت"])
        && fuzzy_has(&q, &["يوزر", "user", "مستخدم", "ليزر", "ليوز"]))
        && fuzzy_has(&q, &["باك اب", "backup", "باكب", "الباك"])
    {
        Some("create-backup-user")
    } else if fuzzy_has(&q, &["شغل", "شغّل", "نفذ", "run", "اعمل"])
        && fuzzy_has(&q, &["باك اب", "backup", "باكب", "الباك"])
        && (has(&q, &["دلوقتي", "حالا", "النهارده", "الان", "now"]) || fuzzy_has(&q, &["job", "شغلانه", "جوب"]))
        // "فيه باك اب شغال دلوقتي؟" is a STATE question (is a backup
        // running?), not a command: fuzzy "شغل" also matches the
        // adjective "شغال" (edit distance 1), so question markers
        // must veto the run command here.
        && !has(&q, &["فيه", "هل", "ايه اللي", "ايه اللى"])
    {
        Some("run-backup")
    } else if (fuzzy_has(&q, &["اعمل", "انشئ", "create", "اعمل لي", "اعملي", "كريت"])
        && fuzzy_has(&q, &["job", "شغلانه", "جوب", "باك اب جديد", "backup"]))
    {
        Some("create-job")
    } else {
        None
    };
    // "ازاي اعمل X" (how do I do X) is a HOW-TO question, not a task
    // request — Phase 1 answered it with steps, and Phase 2 must keep
    // that. Only an explicit delegation ("اعمل لي / اعملي") stays a
    // task. (norm() folds إ→ا, so "ازاي" covers "إزاي".)
    let howto = has(&q, &["ازاي", "كيف", "how"]);
    let delegated = has(&q, &["اعمل لي", "اعملي", "اعمللي", "اعملها لي", "سوي لي"]);
    let task: Option<&str> = if howto && !delegated { None } else { task };
    // "اعمل لي يوزر" with NO target (no Backup, no Cloud): never
    // guess which one — ask. Same how-to guard as the tasks above
    // ("ازاي اعمل يوزر" stays a how-to question).
    let ask_target = task.is_none()
        && fuzzy_has(&q, &["اعمل", "انشئ", "ضيف", "create", "add", "اعمل لي", "اعملي", "كريت"])
        && fuzzy_has(&q, &["يوزر", "user", "مستخدم", "ليزر", "ليوز"])
        && !fuzzy_has(&q, &["كلاود", "cloud", "باك اب", "backup", "باكب", "الباك"])
        && !(howto && !delegated);
    if ask_target {
        let mut slots: HashMap<String, String> = HashMap::new();
        if let Some(n) = extract_name(&q) {
            slots.insert("name".to_string(), n);
        }
        return json_ok(&serde_json::json!({
            "ok": true, "kind": "ask-user-target", "slots": slots, "dialect": dialect,
        }));
    }
    if let Some(t) = task {
        let (mut slots, mut missing) = task_slots(t, &q);
        // Phase 3 — slot carry-over: "بنفس الاسم" / "زي اللي فات"
        // reuses a slot the user gave in an earlier turn of THIS
        // conversation. Only when they explicitly say "same" — a slot
        // is never carried silently, and never invented.
        let mut carried: Vec<String> = Vec::new();
        if has(&q, &["نفس", "زي اللي فات"]) && !ctx.last_slots.is_empty() {
            for m in missing.clone() {
                if let Some(v) = ctx.last_slots.get(&m).and_then(|x| x.as_str()) {
                    if !v.is_empty() {
                        slots.insert(m.clone(), v.to_string());
                        carried.push(m.clone());
                    }
                }
            }
            missing.retain(|m| !carried.contains(m));
        }
        let steps = task_steps(t, &slots);
        return json_ok(&serde_json::json!({
            "ok": true,
            "kind": "task",
            "task": t,
            "slots": slots,
            "missing": missing,
            "carried": carried,
            "summary": task_summary_ar(t, &slots),
            "steps": steps,
            "needsAdmin": true,
            "dialect": dialect,
        }));
    }
    // Questions / how-tos / explanations go to the panel's knowledge base.
    if has(&q, &["اشرح", "وريني", "ازاي", "اعملها", "ايه", "فين", "كام", "اخر", "شغال", "مساحه", "لوج", "explain", "how", "show", "what", "سلام", "انت مين", "بتعمل ايه"]) {
        return json_ok(&serde_json::json!({ "ok": true, "kind": "question", "dialect": dialect }));
    }
    // Free-form: the LLM path (Qwen). If it cannot answer, the panel
    // falls back to "مش عارف" — never an invented answer.
    if q.chars().count() >= 2 {
        return json_ok(&serde_json::json!({ "ok": true, "kind": "free", "dialect": dialect }));
    }
    json_ok(&serde_json::json!({ "ok": true, "kind": "unknown", "dialect": dialect }))
}

fn detect_dialect_json(text: &str) -> serde_json::Value {
    let parsed: serde_json::Value =
        serde_json::from_str(&detect_dialect(text.to_string())).unwrap_or_default();
    parsed.get("dialect").cloned().unwrap_or(serde_json::json!("ar"))
}

/// Rebuild a plan from a task + collected slots (after the user
/// answered the missing-data questions one by one). The plan is the
/// deterministic one — never LLM output — and the panel re-validates
/// it with validate_plan before anything runs.
#[napi]
pub fn plan_for(task: String, slots_json: String) -> String {
    if !READY_TASKS.contains(&task.as_str()) {
        return json_err("unknown-task", &format!("{} is not a ready task", task));
    }
    let slots: HashMap<String, String> = match serde_json::from_str(&slots_json) {
        Ok(m) => m,
        Err(e) => return json_err("bad-slots", &format!("{}", e)),
    };
    for k in slots.keys() {
        if is_password_target(k) {
            return json_err("password-slot-forbidden", k);
        }
    }
    let steps = task_steps(&task, &slots);
    json_ok(&serde_json::json!({
        "ok": true,
        "task": task,
        "slots": slots,
        "summary": task_summary_ar(&task, &slots),
        "steps": steps,
        "needsAdmin": true,
    }))
}

// ---------------------------------------------------------------------------
// Plan validation — the XGrammar-style discipline, enforced in code.
// A task plan is valid ONLY if: the task is a known ready task, every
// step uses the step vocabulary, no step touches a password field, slots
// are plain strings with no password keys, and no unknown keys exist.
// The LLM's JSON is always re-validated here; the deterministic parser
// is the primary route and wins on any disagreement.
// ---------------------------------------------------------------------------

fn is_password_target(t: &str) -> bool {
    let l = t.to_lowercase();
    l.contains("pass") || l.contains("password") || l.contains("pw")
}

#[napi]
pub fn validate_plan(plan_json: String) -> String {
    let mut errors: Vec<String> = Vec::new();
    let v: serde_json::Value = match serde_json::from_str(&plan_json) {
        Ok(v) => v,
        Err(e) => {
            return json_ok(&serde_json::json!({
                "ok": false, "errors": [format!("not-json: {}", e)]
            }));
        }
    };
    let obj = match v.as_object() {
        Some(o) => o,
        None => {
            return json_ok(
                &serde_json::json!({ "ok": false, "errors": ["plan is not an object"] }),
            );
        }
    };
    for k in obj.keys() {
        // "ok" is emitted by plan_for itself — the validator must accept
        // its own planner's output (caught by the live-app probe
        // 2026-12-05: plan_for's "ok" made every real plan fail here).
        if !["task", "slots", "steps", "summary", "needsAdmin", "ok"].contains(&k.as_str()) {
            errors.push(format!("unknown top-level key: {}", k));
        }
    }
    let task = obj.get("task").and_then(|t| t.as_str()).unwrap_or("");
    if !READY_TASKS.contains(&task) {
        errors.push(format!("unknown task: {}", task));
    }
    if let Some(slots) = obj.get("slots") {
        match slots.as_object() {
            Some(m) => {
                for (k, val) in m {
                    if is_password_target(k) {
                        errors.push(format!("password slot forbidden: {}", k));
                    }
                    if !val.is_string() {
                        errors.push(format!("slot is not a string: {}", k));
                    }
                }
            }
            None => errors.push("slots is not an object".to_string()),
        }
    } else {
        errors.push("missing slots".to_string());
    }
    match obj.get("steps") {
        Some(serde_json::Value::Array(steps)) => {
            if steps.is_empty() {
                errors.push("steps is empty".to_string());
            }
            for (i, s) in steps.iter().enumerate() {
                let o = match s.as_object() {
                    Some(o) => o,
                    None => {
                        errors.push(format!("step {} is not an object", i));
                        continue;
                    }
                };
                for k in o.keys() {
                    if !["id", "labelAr", "action", "target", "value", "fieldType"]
                        .contains(&k.as_str())
                    {
                        errors.push(format!("step {}: unknown key {}", i, k));
                    }
                }
                let action = o.get("action").and_then(|a| a.as_str()).unwrap_or("");
                if !STEP_ACTIONS.contains(&action) {
                    errors.push(format!("step {}: unknown action {}", i, action));
                }
                let target = o.get("target").and_then(|t| t.as_str()).unwrap_or("");
                if target.is_empty() {
                    errors.push(format!("step {}: empty target", i));
                }
                // "wait-password" is a WAIT, not a write: the Agent
                // highlights the program's own password field and the
                // USER types it — the Agent never touches it. Only
                // write actions on a password target are forbidden
                // (caught by the live-app probe 2026-12-05: the
                // wait-password step made every user-add plan fail).
                if is_password_target(target) && action != "wait-password" {
                    errors.push(format!("step {}: password target forbidden {}", i, target));
                }
                if let Some(ft) = o.get("fieldType").and_then(|f| f.as_str()) {
                    if ft == "password" && action != "wait-password" {
                        errors.push(format!("step {}: password field forbidden", i));
                    }
                }
                if o.get("id").and_then(|x| x.as_str()).unwrap_or("").is_empty() {
                    errors.push(format!("step {}: empty id", i));
                }
                if o.get("labelAr").and_then(|x| x.as_str()).unwrap_or("").is_empty() {
                    errors.push(format!("step {}: empty labelAr", i));
                }
            }
        }
        _ => errors.push("steps is not an array".to_string()),
    }
    json_ok(&serde_json::json!({ "ok": errors.is_empty(), "errors": errors }))
}

// ---------------------------------------------------------------------------
// Guard check — called before EVERY write step, at execution time.
// action JSON: { task, step: { action, target, fieldType? },
//                confirmed, roleOk }
// ---------------------------------------------------------------------------

const SAVE_TARGETS: &[&str] = &["bsUserAddBtn", "cloudUserAddBtn", "createBtn", "jobsRunBtn"];
const WRITE_ACTIONS: &[&str] = &["fill", "set-select", "set-toggle"];

#[napi]
pub fn guard_check(action_json: String) -> String {
    let deny = |code: &str, msg: &str| {
        json_ok(&serde_json::json!({ "ok": true, "allowed": false, "reason": code, "message": msg }))
    };
    let v: serde_json::Value = match serde_json::from_str(&action_json) {
        Ok(v) => v,
        Err(_) => return deny("bad-json", "الإجراء مش مفهوم — اترفض."),
    };
    let task = v.get("task").and_then(|t| t.as_str()).unwrap_or("");
    if !READY_TASKS.contains(&task) {
        return deny("unknown-task", "المهمة دي مش من المهام الجاهزة — اترفضت.");
    }
    let step = match v.get("step") {
        Some(s) => s,
        None => return deny("no-step", "مفيش خطوة — اترفضت."),
    };
    let action = step.get("action").and_then(|a| a.as_str()).unwrap_or("");
    if !STEP_ACTIONS.contains(&action) {
        return deny(
            "unknown-action",
            "الإجراء ده مش من اللي مسموح لي أعمله — اترفض.",
        );
    }
    let target = step.get("target").and_then(|t| t.as_str()).unwrap_or("");
    if target.is_empty() {
        return deny("empty-target", "الخطوة من غير هدف — اترفضت.");
    }
    // Guardrail: the Agent NEVER touches a password field.
    if is_password_target(target)
        || step.get("fieldType").and_then(|f| f.as_str()) == Some("password")
    {
        return deny(
            "password-forbidden",
            "ممنوع ألمس خانة باسورد — الباسورد انت اللي بتكتبه بنفسك.",
        );
    }
    // Guardrail: no write without his "اعملها".
    let confirmed = v.get("confirmed").and_then(|c| c.as_bool()).unwrap_or(false);
    let is_write = WRITE_ACTIONS.contains(&action)
        || (action == "click" && SAVE_TARGETS.contains(&target));
    if is_write && !confirmed {
        return deny(
            "needs-confirmation",
            "لازم تدوس «اعملها» الأول قبل ما أحفظ أو أشغّل أي حاجة.",
        );
    }
    // Guardrail: admin tasks need the role check to have passed.
    // (All four ready tasks touch the server or jobs, so they all need it.)
    let role_ok = v.get("roleOk").and_then(|r| r.as_bool()).unwrap_or(false);
    if !role_ok {
        return deny(
            "needs-admin",
            "المهمة دي محتاجة أدمن — افتح البرنامج بالـ Master Password الأول.",
        );
    }
    json_ok(&serde_json::json!({ "ok": true, "allowed": true, "reason": "ok", "message": "" }))
}

// ---------------------------------------------------------------------------
// Models + engines status — honest inventory, with the measured sizes.
// ---------------------------------------------------------------------------

fn file_status(dir: &Path, name: &str, expected: u64) -> serde_json::Value {
    let p = dir.join(name);
    match std::fs::metadata(&p) {
        Ok(m) => {
            let bytes = m.len();
            // expected == 0 means "any non-empty file counts" (binaries,
            // whose size varies by release).
            let matched = if expected == 0 { bytes > 0 } else { bytes == expected };
            serde_json::json!({
                "present": true, "bytes": bytes, "expected": expected,
                "match": matched, "path": p.to_string_lossy(),
            })
        }
        Err(_) => serde_json::json!({
            "present": false, "bytes": 0, "expected": expected,
            "match": false, "path": p.to_string_lossy(),
        }),
    }
}

#[napi]
pub fn models_status() -> String {
    let paths = match resolve_paths() {
        Some(p) => p,
        None => {
            return json_ok(&serde_json::json!({
                "ok": false, "error": "not-initialized",
                "detail": "init() was not called — the bridge sets the model/bin dirs.",
            }));
        }
    };
    let models = serde_json::json!({
        // Measured 2026-12-05 in the sandbox (see report for SHAs).
        "whisper": file_status(&paths.models, "ggml-base.bin", 147951465),
        "qwen": file_status(&paths.models, "qwen2.5-0.5b-instruct-q4_k_m.gguf", 491400032),
        "piper": file_status(&paths.models, "ar_JO-kareem-medium.onnx", 63201294),
        "piperJson": file_status(&paths.models, "ar_JO-kareem-medium.onnx.json", 5024),
        "vad": file_status(&paths.models, "silero_vad.onnx", 2204103),
    });
    let bins = serde_json::json!({
        "whisperCli": file_status(&paths.bins, &bin_name("whisper-cli"), 0),
        "llamaCli": file_status(&paths.bins, &bin_name("llama-cli"), 0),
        "piper": file_status(&paths.bins, &bin_name("piper"), 0),
    });
    // Binaries have no fixed expected size (they vary by release); for
    // them "match" means "present and non-empty" (see file_status).
    let total_models: u64 = ["whisper", "qwen", "piper", "piperJson", "vad"]
        .iter()
        .map(|k| models[k]["bytes"].as_u64().unwrap_or(0))
        .sum();
    let all_models_present = ["whisper", "qwen", "piper", "piperJson", "vad"]
        .iter()
        .all(|k| models[k]["present"].as_bool().unwrap_or(false));
    let all_bins_present = ["whisperCli", "llamaCli", "piper"]
        .iter()
        .all(|k| bins[k]["present"].as_bool().unwrap_or(false));
    json_ok(&serde_json::json!({
        "ok": true,
        "modelsDir": paths.models.to_string_lossy(),
        "binDir": paths.bins.to_string_lossy(),
        "models": models,
        "bins": bins,
        "totalModelBytes": total_models,
        "capBytes": 1000000000,
        "allModelsPresent": all_models_present,
        "allBinsPresent": all_bins_present,
        "voiceReady": all_models_present && all_bins_present,
    }))
}

// ---------------------------------------------------------------------------
// WAV reading — PCM16, any channel count / sample rate, resampled to
// 16 kHz mono float32 (what Silero VAD needs; whisper.cpp resamples
// internally, so transcribe() only validates that the file parses).
// ---------------------------------------------------------------------------

fn read_wav_mono16(path: &Path) -> Result<(Vec<f32>, u32), String> {
    let data = std::fs::read(path).map_err(|e| format!("read wav: {}", e))?;
    if data.len() < 44 || &data[0..4] != b"RIFF" || &data[8..12] != b"WAVE" {
        return Err("not a wav file".to_string());
    }
    let mut pos = 12usize;
    let mut channels: u16 = 0;
    let mut sample_rate: u32 = 0;
    let mut bits: u16 = 0;
    let mut audio_format: u16 = 0;
    let mut pcm: Vec<u8> = Vec::new();
    while pos + 8 <= data.len() {
        let id = &data[pos..pos + 4];
        let size = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let body = pos + 8;
        if body + size > data.len() {
            break;
        }
        match id {
            b"fmt " => {
                if size >= 16 {
                    audio_format = u16::from_le_bytes(data[body..body + 2].try_into().unwrap());
                    channels = u16::from_le_bytes(data[body + 2..body + 4].try_into().unwrap());
                    sample_rate =
                        u32::from_le_bytes(data[body + 4..body + 8].try_into().unwrap());
                    bits = u16::from_le_bytes(data[body + 14..body + 16].try_into().unwrap());
                }
            }
            b"data" => {
                pcm = data[body..body + size].to_vec();
            }
            _ => {}
        }
        pos = body + size + (size % 2);
    }
    if audio_format != 1 || bits != 16 || channels == 0 || sample_rate == 0 || pcm.is_empty() {
        return Err(format!(
            "unsupported wav (format={} bits={} ch={} rate={} bytes={})",
            audio_format,
            bits,
            channels,
            sample_rate,
            pcm.len()
        ));
    }
    let n = pcm.len() / 2 / channels as usize;
    let mut mono = Vec::with_capacity(n);
    for i in 0..n {
        let mut acc: i32 = 0;
        for c in 0..channels as usize {
            let idx = (i * channels as usize + c) * 2;
            let s = i16::from_le_bytes([pcm[idx], pcm[idx + 1]]) as i32;
            acc += s;
        }
        mono.push((acc as f32 / channels as f32) / 32768.0);
    }
    if sample_rate == 16000 {
        return Ok((mono, 16000));
    }
    // Linear resample to 16 kHz.
    let ratio = sample_rate as f64 / 16000.0;
    let out_len = (mono.len() as f64 / ratio).floor() as usize;
    let mut out = Vec::with_capacity(out_len);
    for i in 0..out_len {
        let pos_f = i as f64 * ratio;
        let idx = pos_f.floor() as usize;
        let frac = (pos_f - idx as f64) as f32;
        let a = mono.get(idx).copied().unwrap_or(0.0);
        let b = mono.get(idx + 1).copied().unwrap_or(a);
        out.push(a + (b - a) * frac);
    }
    Ok((out, 16000))
}

fn tmp_path(prefix: &str, ext: &str) -> PathBuf {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("tvagent-{}-{}-{}.{}", prefix, std::process::id(), n, ext))
}

fn base64_encode(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((bytes.len() + 2) / 3 * 4);
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut vals: Vec<u8> = Vec::with_capacity(s.len() / 4 * 3);
    let mut buf: u32 = 0;
    let mut nbits = 0u32;
    for ch in s.chars() {
        let v: u32 = match ch {
            'A'..='Z' => ch as u32 - 'A' as u32,
            'a'..='z' => ch as u32 - 'a' as u32 + 26,
            '0'..='9' => ch as u32 - '0' as u32 + 52,
            '+' => 62,
            '/' => 63,
            '=' => break,
            c if c.is_whitespace() => continue,
            _ => return Err(format!("bad base64 char: {}", ch)),
        };
        buf = (buf << 6) | v;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            vals.push(((buf >> nbits) & 0xFF) as u8);
        }
    }
    Ok(vals)
}

/// Save a base64 WAV (from the panel's mic capture) to a temp file and
/// return its path, so transcribe() / vad_segments() can read it.
/// The bytes are written verbatim; nothing is parsed here.
#[napi]
pub fn save_wav(base64_wav: String) -> String {
    let bytes = match base64_decode(&base64_wav) {
        Ok(b) => b,
        Err(e) => return json_err("bad-base64", &e),
    };
    if bytes.len() < 44 || &bytes[0..4] != b"RIFF" {
        return json_err("bad-wav", "not a RIFF/WAVE file");
    }
    if bytes.len() > 16000 * 2 * 60 + 1024 {
        return json_err("too-long", "recording is longer than 60 seconds");
    }
    let path = tmp_path("mic", "wav");
    match std::fs::write(&path, &bytes) {
        Ok(()) => json_ok(&serde_json::json!({
            "ok": true,
            "path": path.to_string_lossy().to_string(),
            "bytes": bytes.len(),
        })),
        Err(e) => json_err("write-failed", &format!("{}", e)),
    }
}

/// Run a child process with a timeout. stdin_text is piped to its stdin
/// (None = null stdin). Returns (exit code, stdout, stderr).
fn run_child(
    prog: &Path,
    args: &[String],
    stdin_text: Option<&str>,
    timeout: Duration,
) -> Result<(i32, String, String), String> {
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(if stdin_text.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("spawn {}: {}", prog.display(), e))?;
    if let Some(text) = stdin_text {
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(text.as_bytes());
        }
    }
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut out = String::new();
                let mut err = String::new();
                if let Some(mut so) = child.stdout.take() {
                    let _ = so.read_to_string(&mut out);
                }
                if let Some(mut se) = child.stderr.take() {
                    let _ = se.read_to_string(&mut err);
                }
                return Ok((status.code().unwrap_or(-1), out, err));
            }
            Ok(None) => {
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("timeout after {}s", timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("wait: {}", e)),
        }
    }
}

fn engine_paths() -> Result<(Paths, PathBuf, PathBuf, PathBuf), String> {
    let p = resolve_paths().ok_or_else(|| "not-initialized".to_string())?;
    let whisper = p.bins.join(bin_name("whisper-cli"));
    let llama = p.bins.join(bin_name("llama-cli"));
    let piper = p.bins.join(bin_name("piper"));
    Ok((p, whisper, llama, piper))
}

// ---------------------------------------------------------------------------
// GBNF grammar for the task-plan JSON (llama.cpp built-in grammar
// constraints — the same mechanism XGrammar provides). The grammar pins
// the SHAPE; `validate_plan` + the deterministic parser pin the MEANING.
// ---------------------------------------------------------------------------

const PLAN_GBNF: &str = r#"root ::= "{" ws "\"kind\"" ws ":" ws "\"task\"" ws "," ws "\"task\"" ws ":" ws task ws "," ws "\"name\"" ws ":" ws string ws "," ws "\"role\"" ws ":" ws role ws "}"
task ::= "\"create-backup-user\"" | "\"create-cloud-user\"" | "\"create-job\"" | "\"run-backup\""
role ::= "\"admin\"" | "\"operator\"" | "\"viewer\"" | "\"\""
string ::= "\"" ([^"\\\n] | "\\" .)* "\""
ws ::= " "*
"#;

/// Speech-to-text: Whisper base via whisper-cli. Returns
/// { ok, text, language, seconds } — or { ok:false, error } when the
/// engine/model is missing or the run fails. Never invents text: an
/// empty transcription is returned as "".
#[napi]
pub async fn transcribe(wav_path: String) -> String {
    let out = tokio::task::spawn_blocking(move || transcribe_sync(&wav_path))
        .await
        .unwrap_or_else(|e| json_err("spawn", &format!("{}", e)));
    out
}

fn transcribe_sync(wav_path: &str) -> String {
    let (paths, whisper, _, _) = match engine_paths() {
        Ok(t) => t,
        Err(e) => return json_err("not-initialized", &e),
    };
    let model = paths.models.join("ggml-base.bin");
    if !whisper.exists() {
        return json_err("engine-missing", "whisper-cli is not bundled");
    }
    if !model.exists() {
        return json_err("model-missing", "ggml-base.bin is not bundled");
    }
    if read_wav_mono16(Path::new(wav_path)).is_err() {
        return json_err("bad-wav", "the recording is not a readable wav file");
    }
    let base = tmp_path("stt", "json");
    let base_str = base.with_extension("").to_string_lossy().to_string();
    let args: Vec<String> = vec![
        "-m".into(),
        model.to_string_lossy().to_string(),
        "-f".into(),
        wav_path.to_string(),
        "-l".into(),
        "auto".into(),
        "-oj".into(),
        "-of".into(),
        base_str.clone(),
        "-np".into(),
        "--no-timestamps".into(),
    ];
    let started = Instant::now();
    let run = run_child(&whisper, &args, None, Duration::from_secs(180));
    let json_path = PathBuf::from(format!("{}.json", base_str));
    let mut text = String::new();
    let mut language = String::new();
    if let Ok(json_bytes) = std::fs::read(&json_path) {
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&json_bytes) {
            if let Some(arr) = v.get("transcription").and_then(|t| t.as_array()) {
                let parts: Vec<String> = arr
                    .iter()
                    .filter_map(|t| t.get("text").and_then(|x| x.as_str()).map(|s| s.to_string()))
                    .collect();
                text = parts.join(" ").split_whitespace().collect::<Vec<_>>().join(" ");
            }
            language = v
                .get("result")
                .and_then(|r| r.get("language"))
                .and_then(|l| l.as_str())
                .unwrap_or("")
                .to_string();
        }
        let _ = std::fs::remove_file(&json_path);
    }
    match run {
        Ok((code, stdout, _stderr)) => {
            if text.is_empty() {
                // Fallback: whisper-cli prints the plain transcription on
                // stdout with -np; use it only when the JSON is absent.
                text = stdout
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .collect::<Vec<_>>()
                    .join(" ")
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
            }
            if code != 0 && text.is_empty() {
                return json_err("stt-failed", &format!("whisper-cli exit {}", code));
            }
            json_ok(&serde_json::json!({
                "ok": true, "text": text, "language": language,
                "seconds": started.elapsed().as_secs_f64(),
            }))
        }
        Err(e) => json_err("stt-failed", &e),
    }
}

/// Free-form understanding / reply: Qwen 0.5B via llama-cli.
/// prompt is the full prompt (the panel builds the ChatML wrapper).
/// grammar is a GBNF grammar ("" = none). The output is returned raw;
/// the panel re-validates any JSON with validate_plan() and never
/// trusts the LLM alone for a task (see the report: the 0.5B model
/// mis-mapped the worked example under grammar constraint).
#[napi]
pub async fn llm_ask(prompt: String, grammar: Option<String>) -> String {
    let g = grammar.unwrap_or_default();
    tokio::task::spawn_blocking(move || llm_ask_sync(&prompt, &g))
        .await
        .unwrap_or_else(|e| json_err("spawn", &format!("{}", e)))
}

fn llm_ask_sync(prompt: &str, grammar: &str) -> String {
    let (paths, _, llama, _) = match engine_paths() {
        Ok(t) => t,
        Err(e) => return json_err("not-initialized", &e),
    };
    let model = paths.models.join("qwen2.5-0.5b-instruct-q4_k_m.gguf");
    if !llama.exists() {
        return json_err("engine-missing", "llama-cli is not bundled");
    }
    if !model.exists() {
        return json_err("model-missing", "qwen2.5-0.5b-instruct-q4_k_m.gguf is not bundled");
    }
    let mut grammar_file: Option<PathBuf> = None;
    let mut args: Vec<String> = vec![
        "-m".into(),
        model.to_string_lossy().to_string(),
        "-c".into(),
        "2048".into(),
        "-n".into(),
        "192".into(),
        "--temp".into(),
        "0.3".into(),
        "--top-p".into(),
        "0.9".into(),
        "--single-turn".into(),
        "--no-display-prompt".into(),
        "--log-disable".into(),
    ];
    if !grammar.trim().is_empty() {
        let gf = tmp_path("grammar", "gbnf");
        if std::fs::write(&gf, grammar).is_ok() {
            args.push("--grammar-file".into());
            args.push(gf.to_string_lossy().to_string());
            grammar_file = Some(gf);
        }
    }
    args.push("-p".into());
    args.push(prompt.to_string());
    let started = Instant::now();
    let run = run_child(&llama, &args, None, Duration::from_secs(180));
    if let Some(gf) = grammar_file {
        let _ = std::fs::remove_file(gf);
    }
    match run {
        Ok((code, stdout, _stderr)) => {
            if code != 0 {
                return json_err("llm-failed", &format!("llama-cli exit {}", code));
            }
            // llama-cli prints log lines to stdout even with --log-disable
            // on some builds; strip the known non-generation lines.
            // llama-cli prints a "Loading model..." spinner plus box
            // art to stdout, then echoes the prompt after "> ", then
            // the completion. Strip all three, in order:
            //  1. banner / help / spinner / box-art lines;
            //  2. the leading prompt-echo lines (matched against the
            //     known prompt lines, with or without the "> " prefix
            //     — the old joined.find(prompt) failed because the
            //     "> " first line was filtered out while the echo's
            //     continuation lines survived, so the completion came
            //     back glued to prompt fragments and grammar JSON
            //     failed to parse).
            let mut lines: Vec<&str> = stdout
                .lines()
                .filter(|l| {
                    let t = l.trim();
                    if t.is_empty() { return false; }
                    if t.starts_with("llama")
                        || t.starts_with("build")
                        || t.starts_with("model")
                        || t.starts_with("ftype")
                        || t.starts_with("modalities")
                        || t.starts_with("available commands")
                        || t.starts_with("/exit")
                        || t.starts_with("/regen")
                        || t.starts_with("/clear")
                        || t.starts_with("/read")
                        || t.starts_with("/glob")
                        || t.starts_with("[ Prompt:")
                        || t.starts_with("Exiting")
                        || t.starts_with("Loading model")
                    {
                        return false;
                    }
                    // Box-art / spinner lines: no letters, digits, or
                    // JSON structure — only drawing/spinner characters.
                    let has_text = t.chars().any(|c| {
                        c.is_alphanumeric() || c == '{' || c == '}' || c == '"' || c == ':'
                    });
                    if !has_text { return false; }
                    true
                })
                .collect();
            let prompt_lines: std::collections::HashSet<&str> =
                prompt.lines().collect();
            let mut start = 0usize;
            for (i, l) in lines.iter().enumerate() {
                let t = l.trim();
                let bare = t.strip_prefix('>').map(|s| s.trim()).unwrap_or(t);
                if prompt_lines.contains(bare) {
                    start = i + 1;
                } else {
                    break;
                }
            }
            let text = lines[start..].join("\n").trim().to_string();
            let _ = &mut lines;
            // A grammar-constrained answer must be valid JSON, or it is
            // not trusted at all.
            if !grammar.trim().is_empty() && serde_json::from_str::<serde_json::Value>(&text).is_err() {
                return json_err("llm-bad-json", "the model did not return valid JSON");
            }
            json_ok(&serde_json::json!({
                "ok": true, "text": text,
                "seconds": started.elapsed().as_secs_f64(),
            }))
        }
        Err(e) => json_err("llm-failed", &e),
    }
}

/// Text-to-speech: Piper ar_JO-kareem-medium (reply-voice fallback).
/// Returns { ok, wavBase64, bytes, sampleRate, seconds }.
/// The model file is re-stamped IR 9 -> IR 8 at build time (1-byte
/// header patch, weights untouched) because piper 2023.11.14-2 bundles
/// onnxruntime 1.14.1 (max IR 8); see scripts/download-agent-models.js.
#[napi]
pub async fn speak(text: String, _dialect: Option<String>) -> String {
    tokio::task::spawn_blocking(move || speak_sync(&text))
        .await
        .unwrap_or_else(|e| json_err("spawn", &format!("{}", e)))
}

fn speak_sync(text: &str) -> String {
    let (paths, _, _, piper) = match engine_paths() {
        Ok(t) => t,
        Err(e) => return json_err("not-initialized", &e),
    };
    let model = paths.models.join("ar_JO-kareem-medium.onnx");
    let config = paths.models.join("ar_JO-kareem-medium.onnx.json");
    let data_dir = paths.bins.join("espeak-ng-data");
    if !piper.exists() {
        return json_err("engine-missing", "piper is not bundled");
    }
    if !model.exists() || !config.exists() {
        return json_err("model-missing", "ar_JO-kareem-medium is not bundled");
    }
    if !data_dir.exists() {
        return json_err("engine-missing", "espeak-ng-data is not bundled");
    }
    let out_wav = tmp_path("tts", "wav");
    let args: Vec<String> = vec![
        "--model".into(),
        model.to_string_lossy().to_string(),
        "--config".into(),
        config.to_string_lossy().to_string(),
        "--data-dir".into(),
        data_dir.to_string_lossy().to_string(),
        "--output_file".into(),
        out_wav.to_string_lossy().to_string(),
    ];
    let started = Instant::now();
    let run = run_child(&piper, &args, Some(text), Duration::from_secs(120));
    match run {
        Ok((code, _out, _err)) => {
            if code != 0 {
                return json_err("tts-failed", &format!("piper exit {}", code));
            }
            match std::fs::read(&out_wav) {
                Ok(bytes) => {
                    let _ = std::fs::remove_file(&out_wav);
                    let b64 = base64_encode(&bytes);
                    json_ok(&serde_json::json!({
                        "ok": true, "wavBase64": b64, "bytes": bytes.len(),
                        "sampleRate": 22050,
                        "seconds": started.elapsed().as_secs_f64(),
                    }))
                }
                Err(e) => json_err("tts-failed", &format!("read wav: {}", e)),
            }
        }
        Err(e) => json_err("tts-failed", &e),
    }
}

/// The GBNF grammar the panel passes to llm_ask for task plans.
#[napi]
pub fn plan_grammar() -> String {
    json_ok(&serde_json::json!({ "ok": true, "grammar": PLAN_GBNF }))
}

// ---------------------------------------------------------------------------
// Silero VAD — speech segments from a recording, in-process via ONNX
// Runtime (ort crate). The model takes 1024-sample (64 ms) windows at
// 16 kHz plus a carried state tensor; a window is "speech" at prob >=
// 0.5 (the model's default). Segments shorter than 250 ms are dropped;
// gaps under ~192 ms are merged. This is what tells the mic button
// where speech starts and ends — it never transcribes silence.
// ---------------------------------------------------------------------------

static VAD_SESSION: OnceLock<Mutex<Option<(String, ort::environment::Environment, ort::session::Session)>>> =
    OnceLock::new();

fn vad_session_cell() -> &'static Mutex<Option<(String, ort::environment::Environment, ort::session::Session)>> {
    VAD_SESSION.get_or_init(|| Mutex::new(None))
}

fn vad_run_windows(
    session: &mut ort::session::Session,
    samples: &[f32],
) -> Result<Vec<f32>, String> {
    // Window size is 1024 samples (64 ms) — NOT 512. Measured
    // 2026-12-05 on the shipped model (silero_vad.onnx, current
    // upstream master, 2,204,103 bytes): 512-sample windows score a
    // flat ~0.03 on loud speech, while 256 / 1024 / 2048 all detect
    // properly (1024: max 0.97 on Piper TTS). The old 512 assumption
    // came from the v4 model (different file, h/c states); this file
    // is the newer one, so the window is 1024.
    const WIN: usize = 1024;
    let mut state = vec![0f32; 2 * 1 * 128];
    let mut probs: Vec<f32> = Vec::new();
    let n_win = (samples.len() + WIN - 1) / WIN;
    for w in 0..n_win {
        let mut win = vec![0f32; WIN];
        let start = w * WIN;
        let end = (start + WIN).min(samples.len());
        win[..end - start].copy_from_slice(&samples[start..end]);
        let input = ort::value::Tensor::from_array(
            ndarray::Array::from_shape_vec((1, WIN), win)
                .map_err(|e| format!("vad tensor: {}", e))?,
        )
        .map_err(|e| format!("vad tensor: {}", e))?;
        let state_in = ort::value::Tensor::from_array(
            ndarray::Array::from_shape_vec((2, 1, 128), state.clone())
                .map_err(|e| format!("vad tensor: {}", e))?,
        )
        .map_err(|e| format!("vad tensor: {}", e))?;
        let sr = ort::value::Tensor::from_array(
            ndarray::Array::from_shape_vec((1,), vec![16000i64])
                .map_err(|e| format!("vad tensor: {}", e))?,
        )
        .map_err(|e| format!("vad tensor: {}", e))?;
        let outputs = session
            .run(ort::inputs!["input" => input, "state" => state_in, "sr" => sr])
            .map_err(|e| format!("vad run: {}", e))?;
        let (_shape, prob) = outputs["output"]
            .try_extract_tensor::<f32>()
            .map_err(|e| format!("vad output: {}", e))?;
        probs.push(prob.first().copied().unwrap_or(0.0));
        // The carried state OUTPUT is named "stateN" in this model
        // (the INPUT is "state") — measured 2026-12-05 with
        // onnxruntime 1.31: outputs are [output, stateN]. Fall back
        // to position 1 so a renamed model still works.
        let state_val = outputs
            .get("stateN")
            .or_else(|| if outputs.iter().count() > 1 { Some(&outputs[1]) } else { None })
            .ok_or_else(|| "vad state: no stateN output".to_string())?;
        let (_shape2, new_state) = state_val
            .try_extract_tensor::<f32>()
            .map_err(|e| format!("vad state: {}", e))?;
        state = new_state.to_vec();
    }
    Ok(probs)
}

#[napi]
pub async fn vad_segments(wav_path: String) -> String {
    tokio::task::spawn_blocking(move || vad_segments_sync(&wav_path))
        .await
        .unwrap_or_else(|e| json_err("spawn", &format!("{}", e)))
}

fn vad_segments_sync(wav_path: &str) -> String {
    let paths = match resolve_paths() {
        Some(p) => p,
        None => return json_err("not-initialized", "init() was not called"),
    };
    let model = paths.models.join("silero_vad.onnx");
    if !model.exists() {
        return json_err("model-missing", "silero_vad.onnx is not bundled");
    }
    let (samples, _rate) = match read_wav_mono16(Path::new(wav_path)) {
        Ok(t) => t,
        Err(e) => return json_err("bad-wav", &e),
    };
    let model_key = model.to_string_lossy().to_string();
    let mut guard = match vad_session_cell().lock() {
        Ok(g) => g,
        Err(_) => return json_err("vad-failed", "vad session lock poisoned"),
    };
    let need_new = match &*guard {
        Some((k, _, _)) => k != &model_key,
        None => true,
    };
    if need_new {
        // ort 2.x allows exactly one Environment per process: build it once
        // and keep it alive in the static next to the session (reused when
        // the model path changes and the session must be rebuilt).
        let env = match &*guard {
            Some((_, env, _)) => env.clone(),
            None => match ort::init().with_name("tvagent").build() {
                Ok(e) => e,
                Err(e) => return json_err("vad-failed", &format!("ort env: {}", e)),
            },
        };
        match ort::session::Session::builder(&env)
            .and_then(|mut b| b.commit_from_file(&model))
        {
            Ok(s) => *guard = Some((model_key.clone(), env, s)),
            Err(e) => return json_err("vad-failed", &format!("load silero_vad.onnx: {}", e)),
        }
    }
    let session = match &mut *guard {
        Some((_, _, s)) => s,
        None => return json_err("vad-failed", "no vad session"),
    };
    let started = Instant::now();
    let probs = match vad_run_windows(session, &samples) {
        Ok(p) => p,
        Err(e) => return json_err("vad-failed", &e),
    };
    // Hysteresis: speech at >= 0.5; a segment ends after 3 quiet windows
    // (~192 ms at 64 ms/window); drop segments < 250 ms; merge gaps < 3 windows.
    const WIN_SEC: f64 = 1024.0 / 16000.0;
    let mut segments: Vec<serde_json::Value> = Vec::new();
    let mut cur: Option<(usize, f32)> = None; // (start window, max prob)
    let mut quiet = 0usize;
    let mut last_end: Option<usize> = None;
    let mut flush = |segments: &mut Vec<serde_json::Value>, start: usize, end: usize, maxp: f32| {
        let dur = (end - start) as f64 * WIN_SEC;
        if dur >= 0.25 {
            segments.push(serde_json::json!({
                "start": (start as f64 * WIN_SEC),
                "end": (end as f64 * WIN_SEC),
                "maxProb": maxp,
            }));
        }
    };
    for (i, p) in probs.iter().enumerate() {
        if *p >= 0.5 {
            if cur.is_none() {
                // Merge with the previous segment if the gap is tiny.
                if let Some(le) = last_end {
                    if i - le < 3 {
                        if let Some(prev) = segments.pop() {
                            let ps = (prev["start"].as_f64().unwrap_or(0.0) / WIN_SEC) as usize;
                            cur = Some((ps, prev["maxProb"].as_f64().unwrap_or(0.0) as f32));
                        }
                    }
                }
                if cur.is_none() {
                    cur = Some((i, *p));
                }
            }
            if let Some((_, m)) = &mut cur {
                if *p > *m {
                    *m = *p;
                }
            }
            quiet = 0;
        } else if let Some((s, m)) = cur {
            quiet += 1;
            if quiet >= 3 {
                let end = i - quiet + 1;
                flush(&mut segments, s, end, m);
                last_end = Some(end);
                cur = None;
                quiet = 0;
            }
        }
    }
    if let Some((s, m)) = cur {
        flush(&mut segments, s, probs.len(), m);
    }
    json_ok(&serde_json::json!({
        "ok": true,
        "segments": segments,
        "windows": probs.len(),
        "sampleRate": 16000,
        "seconds": started.elapsed().as_secs_f64(),
    }))
}
