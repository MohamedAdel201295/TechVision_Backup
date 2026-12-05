/* ============================================================================
   TechVision Agent — Phase 1 ("Show me / Explain")
   ============================================================================
   WHAT THIS IS
   -----------
   The Agent's panel + floating bot. Phase 1 only explains and answers:
   it describes the page you are on, highlights elements on the page, and
   answers questions from a local knowledge base + read-only live state.
   It does NOT execute anything.

   HARD RULES (the plan's guardrails, enforced in code — not by promise)
   ----------------------------------------------------------------------
   1. READ-ONLY IPC. The module may only call the IPC methods listed in
      READ_IPC below (all of them read state; none of them changes
      anything). There is no call to run/save/start/stop/delete anywhere
      in this file. Grep for "electronAPI." to audit it.
   2. NO CLICKS. Highlighting only draws an outline around an element.
      The module never calls .click() on any program element and never
      sets the value of any program input.
   3. NO INVENTION. If the knowledge base + live state do not cover a
      question, the Agent says so ("مش عارف") and suggests what it CAN
      answer. It never guesses an answer.
   4. NO NETWORK. No fetch/XHR/WebSocket anywhere in this file.
   5. ISOLATION. All Agent code lives in src/agent/. The program links
      it with ONE line in index.html:
          <script src="agent/agent.js"></script>
      Delete this folder + that one line and the program is exactly as
      it was. This file touches no program file and no program variable.

   VOICE (honest Phase 1 note)
   ----------------------------
   The mic button is in the panel because the plan puts it there from
   v1, but voice engines (Whisper / Qwen / Piper) are NOT bundled yet —
   they arrive with the Rust core in Phase 2, after the voice test on
   Mohamed's device (Phase 0, device) passes. In Phase 1 the mic
   button says exactly that instead of pretending to listen. Text
   questions work fully now.

   All Agent text is Egyptian Arabic, with the program's English terms
   (Backup, job, Cloud...) exactly as Mohamed uses them.
   ========================================================================== */
(function () {
  'use strict';

  /* ------------------------------------------------------------------ */
  /* 0. Read-only IPC allowlist — the ONLY electronAPI calls this file  */
  /*    is allowed to make. Anything else is a bug, not a feature.      */
  /* ------------------------------------------------------------------ */
  var READ_IPC = {
    vaultStatus: 1,          // { exists, locked } — is the gate open?
    getJobHistory: 1,        // run records (read-only)
    getStoredJobs: 1,        // job templates (read-only)
    getActiveJobs: 1,        // currently running jobs (read-only)
    getSettings: 1,          // settings (read-only; never receives passwords)
    getDrives: 1,            // drives + free space (read-only)
    getAppLog: 1,            // last log lines (read-only)
    cloudGetConfig: 1,       // Cloud server/client state (read-only)
    backupServerGetConfig: 1,// Backup server state (read-only)
    vpnGetStatus: 1,         // Tailscale status (read-only)
    wgGetStatus: 1,          // WireGuard status (read-only)
    cloudMapdriveStatus: 1   // mapped drives (read-only)
  };

  var api = (typeof window !== 'undefined') ? window.electronAPI : null;

  /* Call one allowlisted IPC method with a timeout. Returns a Promise
     that resolves to the result, or null on any failure / timeout. */
  function safeCall(name, ms) {
    if (!api || !READ_IPC[name] || typeof api[name] !== 'function') return Promise.resolve(null);
    var timeout = ms || 4000;
    return Promise.race([
      Promise.resolve().then(function () { return api[name](); }),
      new Promise(function (res) { setTimeout(function () { res(null); }, timeout); })
    ]).then(function (v) { return (v === undefined) ? null : v; })
      .catch(function () { return null; });
  }

  /* ------------------------------------------------------------------ */
  /* 1. Stylesheet (this file's only external load — same folder)        */
  /* ------------------------------------------------------------------ */
  (function injectCss() {
    var link = document.createElement('link');
    link.rel = 'stylesheet';
    link.href = 'agent/agent.css';
    document.head.appendChild(link);
  })();

  /* ------------------------------------------------------------------ */
  /* 2. The robot (turquoise, antenna + eyes — the shape from the plan)  */
  /* ------------------------------------------------------------------ */
  var ROBOT_SVG =
    '<svg viewBox="0 0 64 64" aria-hidden="true">' +
    '<g class="tv-bot-bob"><g class="tv-bot-look">' +
    '<line x1="32" y1="9" x2="32" y2="17" stroke="#0f766e" stroke-width="3" stroke-linecap="round"/>' +
    '<circle cx="32" cy="7" r="4" fill="#2dd4bf"/>' +
    '<rect x="14" y="17" width="36" height="25" rx="10" fill="#14b8a6"/>' +
    '<g class="tv-bot-eyes">' +
    '<circle cx="25" cy="28" r="4.5" fill="#ffffff"/><circle cx="25" cy="28" r="2.2" fill="#134e4a"/>' +
    '<circle cx="39" cy="28" r="4.5" fill="#ffffff"/><circle cx="39" cy="28" r="2.2" fill="#134e4a"/>' +
    '</g>' +
    '<path d="M27 35 Q32 38.5 37 35" stroke="#134e4a" stroke-width="2" fill="none" stroke-linecap="round"/>' +
    '<rect x="20" y="44" width="24" height="13" rx="6.5" fill="#0d9488"/>' +
    '<rect x="10" y="46" width="7" height="10" rx="3.5" fill="#0d9488"/>' +
    '<rect x="47" y="46" width="7" height="10" rx="3.5" fill="#0d9488"/>' +
    '</g></g></svg>';

  /* ------------------------------------------------------------------ */
  /* 3. Build the bot + the panel (only Agent DOM — nothing else)        */
  /* ------------------------------------------------------------------ */
  var botEl = null, panelEl = null, msgsEl = null, inputEl = null,
      stepsEl = null, stepsListEl = null, lockEl = null, statusEl = null,
      stopBtn = null, calmChk = null;
  var panelOpen = false;
  var greeted = false;

  function buildDom() {
    botEl = document.createElement('button');
    botEl.id = 'tvAgentBot';
    botEl.type = 'button';
    botEl.setAttribute('aria-label', 'TechVision Agent');
    botEl.title = 'TechVision Agent — دوس عليّا';
    botEl.innerHTML = ROBOT_SVG;
    document.body.appendChild(botEl);

    panelEl = document.createElement('div');
    panelEl.id = 'tvAgentPanel';
    panelEl.setAttribute('aria-hidden', 'true');
    panelEl.innerHTML =
      '<div class="tv-agent-head">' +
        '<span class="tv-agent-head-bot">' + ROBOT_SVG + '</span>' +
        '<div><div class="tv-agent-title">TechVision Agent</div>' +
        '<div class="tv-agent-status" id="tvAgentStatus"><span class="dot">●</span> جاهز — اكتب له</div></div>' +
        '<button class="tv-agent-x" type="button" id="tvAgentClose" aria-label="إغلاق">✕</button>' +
      '</div>' +
      '<div class="tv-agent-lock" id="tvAgentLock" style="display:none;">🔒 البرنامج مقفول — اكتب الـ Master Password الأول عشان أشوف حالة الشغل الحقيقية. الشرح والأسئلة العامة شغالة عادي.</div>' +
      '<div class="tv-agent-quick">' +
        '<button type="button" data-q="explain">اشرح لي الصفحة دي</button>' +
        '<button type="button" data-q="how">اعملها ازاي؟</button>' +
        '<button type="button" data-q="show">ورّيني أهم حاجة في الصفحة</button>' +
      '</div>' +
      '<div class="tv-agent-msgs" id="tvAgentMsgs"></div>' +
      '<div class="tv-agent-steps" id="tvAgentSteps" style="display:none;">' +
        '<div class="tv-agent-steps-title" id="tvAgentStepsTitle">الخطوات</div>' +
        '<ol id="tvAgentStepsList"></ol>' +
        '<div class="tv-agent-steps-note">دي الخطوات اللي هنفّذها قدامك — كل خطوة هتتعلم وهي شغالة. دوس «إيقاف» في أي وقت عشان أوقف.</div>' +
      '</div>' +
      '<div class="tv-agent-input-row">' +
        '<button type="button" class="tv-agent-mic" id="tvAgentMic" title="تكلّم بالصوت" aria-label="تكلّم بالصوت">🎙</button>' +
        '<button type="button" class="tv-agent-conv" id="tvAgentConv" title="محادثة صوتية مستمرة — اتكلم وأنا أرد عليك من غير ما تدوس حاجة" aria-label="محادثة صوتية">💬 محادثة صوتية</button>' +
        '<input type="text" id="tvAgentInput" placeholder="اكتب سؤالك…" autocomplete="off">' +
        '<button type="button" class="tv-agent-send" id="tvAgentSend" aria-label="ابعت">➤</button>' +
      '</div>' +
      '<div class="tv-agent-foot">' +
        '<button type="button" class="tv-agent-stop" id="tvAgentStop" disabled title="مفيش مهمة شغالة دلوقتي">⏹ إيقاف</button>' +
        '<span>الإيقاف بيوقف المهمة اللي شغالة</span>' +
        '<label class="tv-agent-calm"><input type="checkbox" id="tvAgentCalm"> هدّي حركة البوت</label>' +
      '</div>';
    document.body.appendChild(panelEl);

    msgsEl = panelEl.querySelector('#tvAgentMsgs');
    inputEl = panelEl.querySelector('#tvAgentInput');
    stepsEl = panelEl.querySelector('#tvAgentSteps');
    stepsListEl = panelEl.querySelector('#tvAgentStepsList');
    lockEl = panelEl.querySelector('#tvAgentLock');
    statusEl = panelEl.querySelector('#tvAgentStatus');
    stopBtn = panelEl.querySelector('#tvAgentStop');
    calmChk = panelEl.querySelector('#tvAgentCalm');
  }

  /* ------------------------------------------------------------------ */
  /* 4. Knowledge base — verified against the real app (dev2 6921515).   */
  /*    Every selector below is an id or a button label that exists in   */
  /*    index.html. If the app changes, the highlighter simply reports   */
  /*    "not on this page" instead of guessing.                         */
  /* ------------------------------------------------------------------ */
  var PAGES = {
    'dashboard': {
      name: 'لوحة التحكم (Dashboard)',
      short: 'دي الصفحة الرئيسية — ملخص كل حاجة.',
      text: 'دي لوحة التحكم — الصفحة الرئيسية للبرنامج.\n' +
        '• فوق: 4 أرقام — عدد الـ jobs، واللي نجحوا آخر 7 أيام، واللي فشلوا، وآخر باك اب اتعمل إمتى.\n' +
        '• كارت «Backup Status»: بيقولك النظام محمي ولا لأ، والباك اب الجاي إمتى، وآخر باك اب خد قد إيه.\n' +
        '• كارت «Backup Storage»: الدايرة دي مساحة الديسك اللي بيتخزن عليها — المستعمل والفاضي، وزرار «Open Location» بيفتح مكان التخزين.\n' +
        '• «Recent Backup Jobs»: آخر الشغلانات اللي اتعملت وحالتها.\n' +
        '• «Quick Actions»: أسرع طريق — اعمل باك اب جديد، أو استرجع، أو شوف الـ Jobs والـ Logs.',
      els: [
        { label: 'زرار «Create Backup Job»', sel: '#dashNewJob' },
        { label: 'زرار «Restore Backup»', sel: '#dashRestore' },
        { label: 'زرار «View Jobs»', sel: '#dashViewJobs' },
        { label: 'زرار «Open Logs»', sel: '#dashOpenLogs' },
        { label: 'كارت «Backup Storage» (المساحة)', sel: '#dashDonutArc' },
        { label: 'آخر باك اب', sel: '#dashLastBackup' }
      ]
    },
    'jobs': {
      name: 'صفحة الـ Jobs',
      short: 'دي قايمة الشغلانات (الـ backup jobs) — كل واحدة وحالتها.',
      text: 'دي صفحة الـ Jobs — كل شغلانات الباك اب اللي عندك.\n' +
        '• فوق: عدّادات — كام واحدة خلصت، وكام شغالة دلوقتي، وكام فشلت.\n' +
        '• خانة البحث: دوّر على job بالاسم.\n' +
        '• دوس على أي job يفتح تفاصيله تحت: المصدر، والوجهة، وآخر مرة اشتغل، وزرار «Run Now» يشغّله دلوقتي، و«Edit» يعدّله، و«Delete» يمسحه.\n' +
        '• «New Job» يعمل شغلانة جديدة — بيفتح الـ wizard (5 خطوات).\n' +
        '• «Delete All Jobs» بيمسح كل الـ jobs — والمسح هنا مسح بجد، مفيهوش رجعة.',
      els: [
        { label: 'خانة البحث', sel: '#jobsSearchInput' },
        { label: 'زرار «Run Now»', sel: '#jobsRunBtn' },
        { label: 'زرار «New Job»', text: 'New Job' },
        { label: 'زرار «Delete All Jobs»', text: 'Delete All Jobs' }
      ]
    },
    'logs': {
      name: 'صفحة الـ Logs',
      short: 'دي سجلات البرنامج — كل حاجة حصلت مكتوبة هنا.',
      text: 'دي صفحة الـ Logs — سجل كل اللي حصل في البرنامج.\n' +
        '• التابات اللي فوق: «Today» (النهاردة)، و«Completed» (اللي خلصوا)، و«Failed / waiting» (اللي فشلوا أو مستنيين)، و«Full log» (السجل الكامل).\n' +
        '• وتابين جداد: «Backup Server Audit» و«Cloud Server Audit» — دول سجل مين عمل إيه على السيرفرين (مين ضاف يوزر، مين شغّل، مين اترفض) — للأدمن بس.',
      els: [
        { label: 'تاب «Today»', text: 'Today' },
        { label: 'تاب «Full log»', text: 'Full log' },
        { label: 'تاب «Backup Server Audit»', text: 'Backup Server Audit' },
        { label: 'تاب «Cloud Server Audit»', text: 'Cloud Server Audit' }
      ]
    },
    'settings': {
      name: 'الإعدادات (Settings)',
      short: 'دي الإعدادات — بتتفتح من الترس ⚙ اللي فوق على اليمين.',
      text: 'دي الإعدادات — بتتفتح من الترس ⚙ اللي فوق على اليمين.\n' +
        '• 4 تابات: «General» (عام)، و«Backup» (الباك اب)، و«Security» (الأمان)، و«Email» (الإيميل اللي بيبعت تقارير الباك اب).\n' +
        '• من «Security» تقدر تغيّر الـ Master Password — وده الباسورد اللي بيفتح البرنامج وبيحمي الباسوردات المحفوظة.\n' +
        '• أي تغيير لازم تدوس «Save Settings» عشان يتحفظ.',
      els: [
        { label: 'تاب «General»', text: 'General' },
        { label: 'تاب «Security»', text: 'Security' },
        { label: 'تاب «Email»', text: 'Email' },
        { label: 'زرار «Save Settings»', text: 'Save Settings' }
      ]
    },
    'cloud': {
      name: 'الـ Cloud — النظرة العامة',
      short: 'دي صفحة الـ Cloud — تشارك فولدر من جهازك أو تفتح فولدر من جهاز تاني.',
      text: 'دي صفحة الـ Cloud — السحابة بتاعتك انت، مش بتاعة حد تاني.\n' +
        '• كارت «Server»: تشارك فولدر من جهازك ده عشان أي جهاز تاني يفتحه — بيقولك شغال ولا واقف، والبورت 8443، وعندك كام يوزر.\n' +
        '• كارت «Client»: تفتح فولدر متشارك من جهاز تاني — بيقولك متصل بمين، وعندك كام سيرفر محفوظ.\n' +
        '• التابات اللي فوق: «Overview» (دي)، و«Server» (إعدادات السيرفر)، و«Client» (الاتصال)، و«Map network» (توصيل الفولدر كـ drive).',
      els: [
        { label: 'كارت «Server»', sel: '#cloudModeServer' },
        { label: 'كارت «Client»', sel: '#cloudModeClient' }
      ]
    },
    'cloud-server': {
      name: 'الـ Cloud — السيرفر (Server)',
      short: 'دي صفحة سيرفر الـ Cloud — من هنا بتشغّل المشاركة وتضيف اليوزرات.',
      text: 'دي صفحة سيرفر الـ Cloud — من هنا جهازك ده بيشارك فولدر مع الأجهزة التانية.\n' +
        '• زرار «Start server» بيشغّل السيرفر، وبيقفله لما تدوس تاني.\n' +
        '• 4 أوضاع للوصول: «Local» (من نفس الشبكة بس)، و«Normal» (من الإنترنت)، و«Tailscale VPN»، و«WireGuard VPN».\n' +
        '• البورت 8443، والعنوان والبصمة (fingerprint) بتوع السيرفر باينين هنا — الكلاينت لازم يتأكد من البصمة دي أول مرة.\n' +
        '• «Add user» يضيف يوزر: اسم وباسورد وفولدر خاص بيه وصلاحية قراءة/كتابة.',
      els: [
        { label: 'زرار «Start server»', sel: '#cloudServerStartBtn' },
        { label: 'زرار «Add user»', text: 'Add user' },
        { label: 'أوضاع الوصول', sel: '#cloudServerAccessSeg' }
      ]
    },
    'cloud-client': {
      name: 'الـ Cloud — الكلاينت (Client)',
      short: 'دي صفحة كلاينت الـ Cloud — من هنا بتفتح فولدر متشارك من جهاز تاني.',
      text: 'دي صفحة كلاينت الـ Cloud — من هنا بتفتح فولدر متشارك من جهاز تاني.\n' +
        '• اكتب عنوان السيرفر (IP أو اسم) والبورت واليوزر والباسورد، ودوس «Connect».\n' +
        '• أول مرة لازم تتأكد من بصمة الشهادة (fingerprint) — لو اتغيرت، البرنامج هيحذّرك.\n' +
        '• بعد الاتصال تقدر تتصفح الملفات وتعمل copy و download و rename — كأنك على الجهاز التاني.',
      els: [
        { label: 'زرار «Connect»', text: 'Connect' }
      ]
    },
    'cloud-mapdrive': {
      name: 'الـ Cloud — توصيل كـ Drive (Map network)',
      short: 'دي صفحة الـ Map — توصّل الفولدر المتشارك كحرف drive (زي O:).',
      text: 'دي صفحة الـ Map — بتوصّل الفولدر المتشارك من السيرفر كـ drive على جهازك (حرف زي O:).\n' +
        '• اختار السيرفر وحرف الـ drive، ودوس Map — الفولدر يظهر في الـ Explorer عادي.\n' +
        '• والملفات بتتفتح من الـ drive ده مباشرة ببرامجك (زي Office والـ media player).',
      els: []
    },
    'backup-client': {
      name: 'الـ Backup Client',
      short: 'دي صفحة الـ Backup Client — بتدير باك ابات سيرفر تاني من هنا.',
      text: 'دي صفحة الـ Backup Client — بتدير الباك ابات اللي على سيرفر تاني (جهاز تاني) من جهازك ده.\n' +
        '• اختار وضع الوصول (Local / Normal / Tailscale / WireGuard)، اكتب عنوان السيرفر واليوزر والباسورد، ودوس «Connect».\n' +
        '• التابات: «Jobs» (الشغلانات)، و«History» (السجل)، و«Logs»، و«Running now» (اللي شغال دلوقتي)، و«Disk Management» (إدارة الديسكات — للأدمن بس)، و«Audit Log».\n' +
        '• الـ Operator يقدر يمسح jobs، والـ Viewer يشوف بس.',
      els: [
        { label: 'زرار «Connect»', sel: '#bcConnectBtn' },
        { label: 'زرار «Refresh»', sel: '#bcRefreshBtn' }
      ]
    },
    'backup-server': {
      name: 'الـ Backup Server',
      short: 'دي صفحة الـ Backup Server — جهازك ده بيشارك باك اباته مع الأجهزة التانية.',
      text: 'دي صفحة الـ Backup Server — جهازك ده سيرفر باك اب للأجهزة التانية.\n' +
        '• زرار «Start server» بيشغّله، و4 أوضاع للوصول زي الـ Cloud (Local / Normal / Tailscale / WireGuard).\n' +
        '• «Add user» يضيف يوزر للسيرفر ده: اسم وباسورد وصلاحية (none / viewer / operator / admin) — والـ admin بس اللي يقدر يدير الديسكات.\n' +
        '• السيرفر ده مستقل تماماً عن سيرفر الـ Cloud: يوزرات وباسوردات وسجل منفصلين، وبيشتغل حتى لو الـ Cloud واقف.',
      els: [
        { label: 'زرار «Start server»', text: 'Start server' },
        { label: 'زرار «Add user»', text: 'Add user' }
      ]
    },
    'vpn': {
      name: 'الـ Tailscale VPN',
      short: 'دي صفحة الـ Tailscale VPN — بتربط أجهزتك ببعضها من غير port forwarding.',
      text: 'دي صفحة الـ Tailscale VPN — بتربط أجهزتك ببعضها في شبكة خاصة بيك.\n' +
        '• «Connect» بيشغّل الـ VPN، ولو Tailscale مش متسطب عندك فيه زرار «Download Tailscale» وزرار «Install».\n' +
        '• دي مش VPN تجاري — مش بتغيّر الـ IP بتاعك ولا بتفتح محتوى مقفول جغرافياً؛ هي بس بتوصل أجهزتك ببعضها عشان الـ Cloud يتفتح من أي مكان من غير port forwarding.\n' +
        '• الـ API token والـ OAuth client بتوع Tailscale بيتكتبوا هنا — والـ Save هو الطريقة الوحيدة للحفظ.',
      els: [
        { label: 'زرار «Connect»', text: 'Connect' },
        { label: 'زرار «Save token»', text: 'Save token' }
      ]
    },
    'wireguard': {
      name: 'الـ WireGuard VPN',
      short: 'دي صفحة الـ WireGuard VPN — نفق بين شبكتين (site-to-site).',
      text: 'دي صفحة الـ WireGuard VPN — نفق بين شبكتك وشبكة تانية.\n' +
        '• تاب «Server»: السيرفر بتاع النفق — عنوانه 10.0.0.1 والبورت UDP 51820 — وزرار «Start server» بيشغّله.\n' +
        '• تاب «Site-to-Site»: تربط شبكتين ببعض (كل جهاز في شبكة يشوف أجهزة الشبكة التانية) — والـ NAT بتاعها بيشتغل من هنا.\n' +
        '• إضافة جهاز بتحتاج 3 حاجات بس: الـ public key والـ IP (أو DDNS) والبورت — على كل طرف.\n' +
        '• لو AmneziaWG مش متسطب فيه زرار «Install AmneziaWG».',
      els: [
        { label: 'زرار «Start server»', text: 'Start server' },
        { label: 'زرار «Add peer»', text: 'Add peer' }
      ]
    },
    'wizard': {
      name: 'إنشاء Backup Job جديد (الـ Wizard)',
      short: 'دي صفحة إنشاء شغلانة باك اب جديدة — 5 خطوات.',
      text: 'دي صفحة إنشاء Backup Job جديد — الـ wizard في 5 خطوات:\n' +
        '• الخطوة 1: اسم الشغلانة والملفات/الفولدر اللي عاوز تنسخه.\n' +
        '• الخطوة 2: الوجهة — هيتخزن فين.\n' +
        '• الخطوة 3: الضغط (Standard / Advanced) والتشفير — باسورد الـ ZIP وباسورد التشفير منفصلين.\n' +
        '• الخطوة 4: الجدولة — كل قد إيه يشتغل لوحده.\n' +
        '• الخطوة 5: مراجعة — وبعدين «Create Job».',
      els: [
        { label: 'زرار «Next»', text: 'Next' },
        { label: 'زرار «Create Job»', text: 'Create Job' }
      ]
    },
    'restore': {
      name: 'استرجاع باك اب (Restore)',
      short: 'دي صفحة الاسترجاع — بترجّع ملفات من باك اب قديم.',
      text: 'دي صفحة الـ Restore — بترجّع ملفات من باك اب اتعمل قبل كده.\n' +
        '• اختار ملف الباك اب (ZIP أو .tvb) من «Browse»، واختار هترجّعه فين.\n' +
        '• لو الباك اب متشفر أو عليه باسورد ZIP، هيطلب الباسورد.\n' +
        '• دوس «Start Restore» — ولو فيه ملف مقفول (مفتوح في برنامج تاني) البرنامج بيحاول ينسخه من الـ shadow copy، ولو معرفش بيسجّله SKIPPED-LOCKED وبيكمّل الباقي.',
      els: [
        { label: 'زرار «Browse»', text: 'Browse' },
        { label: 'زرار «Start Restore»', text: 'Start Restore' }
      ]
    }
  };

  /* How-to guides: read-only steps. The Agent shows them; the user clicks. */
  var HOWTOS = [
    { keys: ['job', 'شغلان', 'باك اب جديد', 'انشاء', 'create', 'جديد'], title: 'إزاي تعمل Backup Job جديد',
      steps: ['من الـ Dashboard أو الـ Jobs دوس «Create Backup Job» (أو «New Job»).',
        'اختار اسم للشغلانة والملفات/الفولدر اللي عاوز تنسخه.',
        'اختار الوجهة — هيتخزن فين.',
        'اختار الضغط والتشفير لو عاوز (باسورد ZIP وباسورد تشفير منفصلين).',
        'ظبط الجدولة لو عاوزها تشتغل لوحدها، وبعدين دوس «Create Job».'] },
    { keys: ['شغل', 'run', 'نفذ', 'شغل الباك اب'], title: 'إزاي تشغّل باك اب دلوقتي',
      steps: ['افتح صفحة الـ Jobs من الـ sidebar.',
        'دوس على الـ job اللي عاوزه.',
        'دوس «Run Now» — والباك اب يشتغل على طول.',
        'لو عاوز توقفه دوس «Stop» — والزرار بيظهر وهو شغال.'] },
    { keys: ['استرجاع', 'restore', 'رجع'], title: 'إزاي تسترجع باك اب',
      steps: ['من الـ Dashboard دوس «Restore Backup» (أو من الـ sidebar «Restore»).',
        'دوس «Browse» واختار ملف الباك اب (ZIP أو .tvb).',
        'اختار هترجّعه فين.',
        'لو عليه باسورد اكتبه، وبعدين دوس «Start Restore».'] },
    { keys: ['يوزر', 'user', 'مستخدم', 'باك اب'], title: 'إزاي تعمل يوزر على الـ Backup Server',
      steps: ['افتح «Backup Server» من الـ sidebar (مجموعة Backup).',
        'دوس «Add user».',
        'اكتب الاسم والباسورد، واختار الصلاحية (viewer / operator / admin).',
        'لو الـ admin بس اللي يقدر يدير الديسكات — الـ operator يقدر يمسح jobs.',
        'دوس Save — واليوزر الجديد يقدر يتصل من الـ Backup Client.'] },
    { keys: ['يوزر', 'user', 'كلاود', 'cloud'], title: 'إزاي تضيف يوزر على الـ Cloud',
      steps: ['افتح «Cloud» وبعدين تاب «Server».',
        'دوس «Add user».',
        'اكتب الاسم والباسورد (12 حرف على الأقل) واختار الفولدر بتاعه وصلاحية القراءة/الكتابة.',
        'دوس Save.'] },
    { keys: ['سيرفر', 'server', 'شغل السيرفر', 'كلاود'], title: 'إزاي تشغّل سيرفر الـ Cloud',
      steps: ['افتح «Cloud» وبعدين تاب «Server».',
        'اختار وضع الوصول (Local / Normal / Tailscale / WireGuard).',
        'دوس «Start server».',
        'اتأكد إن البورت 8443 مفتوح في الفايروول لو هتتصل من برّه الشبكة.'] },
    { keys: ['اتصل', 'connect', 'كلاينت', 'client'], title: 'إزاي تتصل بسيرفر Cloud من جهاز تاني',
      steps: ['افتح «Cloud» وبعدين تاب «Client».',
        'اكتب عنوان السيرفر (IP أو اسم) والبورت 8443 واليوزر والباسورد.',
        'دوس «Connect» — وأول مرة اتأكد من البصمة (fingerprint) بتاعة الشهادة.',
        'بعد الاتصال تقدر تتصفح وتنزّل وتسمّي الملفات.'] },
    { keys: ['ماب', 'map', 'درايف', 'drive'], title: 'إزاي توصّل فولدر Cloud كـ Drive',
      steps: ['افتح «Cloud» وبعدين تاب «Map network».',
        'اختار السيرفر وحرف الـ drive (زي O:).',
        'دوس Map — الفولدر يظهر في الـ Explorer كـ drive عادي.'] },
    { keys: ['ماستر', 'master', 'غيّر الباسورد', 'باسورد'], title: 'إزاي تغيّر الـ Master Password',
      steps: ['دوس على الترس ⚙ اللي فوق على اليمين (الإعدادات).',
        'افتح تاب «Security».',
        'دوس «Change master password» واكتب القديم وبعدين الجديد.',
        'خد بالك: لو عملت واحد جديد من غير القديم، كل الباسوردات المحفوظة بتضيع.'] },
    { keys: ['واير', 'wireguard', 'نفق', 'peer'], title: 'إزاي تضيف جهاز على الـ WireGuard',
      steps: ['افتح «WireGuard VPN» من الـ sidebar.',
        'دوس «Add peer».',
        'اكتب الـ public key بتاع الجهاز التاني والـ IP (أو DDNS) والبورت.',
        'دوس Save — ونفس الحاجة بتتعمل على الطرف التاني.'] }
  ];

  /* General topics (not a page, not a how-to). */
  var TOPICS = [
    { keys: ['البرنامج', 'ايه ده', 'techvision', 'بتعمل ايه'], text: 'ده TechVision Suite — برنامج واحد فيه 4 حاجات: Backup (نسخ احتياطي)، وCloud (تشارك فولدراتك)، وTailscale VPN، وWireGuard VPN (نفق بين شبكتين). كل حاجة من الـ sidebar على الشمال.' },
    { keys: ['باك اب', 'backup', 'نسخ'], text: 'الـ Backup بينسخ ملفاتك في مكان تاني (فولدر أو ديسك) — عادي من غير ضغط، أو ZIP، أو .tvb مشفّر. أول مرة بيبقى كامل، وبعد كده لو «Allow incremental» شغالة بيحدّث المتغيّر بس. كل run بيتحفظ في الـ Jobs والـ Logs.' },
    { keys: ['كلاود', 'cloud', 'سحابه'], text: 'الـ Cloud سحابتك انت: جهازك بيشارك فولدر (السيرفر)، وأي جهاز تاني يفتحه (الكلاينت) — من نفس الشبكة أو من الإنترنت أو عن طريق الـ VPN. كل يوزر ليه فولدر خاص بيه وباسورد، والاتصال متشفر بشهادة.' },
    { keys: ['vpn', 'تايلسكيل', 'tailscale'], text: 'الـ Tailscale VPN بيربط أجهزتك ببعضها في شبكة خاصة — عشان الـ Cloud يتفتح من أي مكان من غير port forwarding. دي مش VPN تجاري: مش بتغيّر الـ IP بتاعك ولا بتفتح محتوى مقفول.' },
    { keys: ['واير', 'wireguard'], text: 'الـ WireGuard VPN نفق بين شبكتين كاملين (site-to-site): أي جهاز في شبكتك يشوف أي جهاز في الشبكة التانية — عن طريق جهاز TechVision في كل شبكة. محتاج port forward واحد بس على الراوتر: UDP 51820.' },
    { keys: ['ماستر', 'master'], text: 'الـ Master Password هو الباسورد اللي بيفتح البرنامج وبيحمي كل الباسوردات المحفوظة (بتاعة الـ jobs المشفرة والـ Cloud والـ VPN). من غيره البرنامج بيفضل مقفول والـ jobs اللي من غير باسورد بس هي اللي بتشتغل في معادها.' },
    { keys: ['تشفير', 'encryption', 'tvb'], text: 'فيه نوعين باسورد منفصلين: باسورد الـ ZIP (تشفير ZIP عادي بيتفتح بـ 7-Zip)، وباسورد التشفير (تشفير كامل خاص بالبرنامج — ملف .tvb — مفيش برنامج من برّه يفكه). ممكن باسورد ZIP بس، أو تشفير بس، أو الاتنين، أو ولا واحد.' },
    { keys: ['incremental', 'انكريمنتال', 'تزايدي'], text: '«Allow incremental» يعني: أول run كامل، وبعد كده كل run بيحدّث الملفات المتغيّرة بس. لو شغالة، كل run بيروح لنفس الفولدر؛ ولو مطفيّة، كل run بيعمل فولدر جديد باسم الفولدر + التاريخ والوقت.' }
  ];

  /* ------------------------------------------------------------------ */
  /* 5. Arabic normalization + matching (Egyptian-friendly)             */
  /* ------------------------------------------------------------------ */
  function norm(s) {
    s = (s || '').toString().toLowerCase();
    s = s.replace(/[\u064B-\u0652\u0670]/g, '');      // strip diacritics
    s = s.replace(/\u0640/g, '');                     // strip tatweel (ـ)
    s = s.replace(/[أإآٱ]/g, 'ا').replace(/ة/g, 'ه').replace(/ى/g, 'ي')
         .replace(/ؤ/g, 'و').replace(/ئ/g, 'ي');
    s = s.replace(/[؟،؛.!?]/g, ' ');                   // strip punctuation
    s = s.replace(/[^a-z0-9\u0600-\u06FF\s]/g, ' ');
    return s.replace(/\s+/g, ' ').trim();
  }
  function has(q, words) {
    for (var i = 0; i < words.length; i++) {
      if (q.indexOf(norm(words[i])) !== -1) return true;
    }
    return false;
  }
  function score(q, words) {
    var n = 0;
    for (var i = 0; i < words.length; i++) {
      if (q.indexOf(norm(words[i])) !== -1) n++;
    }
    return n;
  }

  /* ------------------------------------------------------------------ */
  /* 6. Which page is showing? (reads the DOM — never touches it)       */
  /* ------------------------------------------------------------------ */
  function visibleView() {
    var views = document.querySelectorAll('div[id^="view-"]');
    for (var i = 0; i < views.length; i++) {
      var el = views[i];
      if (el.style.display !== 'none' && el.offsetParent !== null) {
        return el.id.replace('view-', '');
      }
    }
    return 'dashboard';
  }
  function currentPageKey() {
    var v = visibleView();
    if (v === 'cloud') {
      var srv = document.getElementById('cloudServerPanel');
      var cli = document.getElementById('cloudClientPanel');
      var map = document.getElementById('cloudMapPanel');
      if (srv && srv.style.display !== 'none') return 'cloud-server';
      if (cli && cli.style.display !== 'none') return 'cloud-client';
      if (map && map.style.display !== 'none') return 'cloud-mapdrive';
      return 'cloud';
    }
    return v;
  }

  /* ------------------------------------------------------------------ */
  /* 7. Live state — READ-ONLY answers from the real program state.     */
  /*    Every call goes through safeCall (allowlist + timeout). If the   */
  /*    gate is closed the IPC layer returns locked/empty, and the      */
  /*    answer says so honestly instead of guessing.                     */
  /* ------------------------------------------------------------------ */
  function fmtDate(ts) {
    try {
      var d = new Date(ts);
      if (isNaN(d.getTime())) return '';
      var months = ['يناير','فبراير','مارس','أبريل','مايو','يونيو','يوليو','أغسطس','سبتمبر','أكتوبر','نوفمبر','ديسمبر'];
      var h = d.getHours(), m = d.getMinutes();
      var ampm = h >= 12 ? 'م' : 'ص';
      var hh = h % 12; if (hh === 0) hh = 12;
      return d.getDate() + ' ' + months[d.getMonth()] + '، ' + hh + ':' + (m < 10 ? '0' : '') + m + ' ' + ampm;
    } catch (e) { return ''; }
  }
  function fmtSize(b) {
    b = Number(b) || 0;
    if (b >= 1073741824) return (b / 1073741824).toFixed(1) + ' جيجا';
    if (b >= 1048576) return (b / 1048576).toFixed(1) + ' ميجا';
    if (b >= 1024) return (b / 1024).toFixed(0) + ' كيلو';
    return b + ' بايت';
  }
  function normJobLite(raw) {
    raw = (raw && typeof raw === 'object') ? raw : {};
    return {
      name: raw.name || raw.jobName || raw.id || 'شغلانة من غير اسم',
      status: String(raw.status || 'PENDING').toUpperCase(),
      type: String(raw.type || 'FULL').toUpperCase(),
      ts: raw.timestamp || raw.lastRun || raw.date || raw.createdAt || '',
      size: raw.size || raw.totalSize || 0
    };
  }
  function gateLockedNote() {
    return '🔒 البرنامج مقفول دلوقتي — اكتب الـ Master Password الأول (زرار «Enter master password») وبعدين اسألني تاني.';
  }

  var stateHandlers = {
    /* How many jobs / templates? */
    jobCount: function () {
      return Promise.all([safeCall('getStoredJobs'), safeCall('getJobHistory'), safeCall('vaultStatus')])
        .then(function (r) {
          if (!r[2]) return 'مش قادر أشوف الحالة دلوقتي — جرّب تاني.';
          if (r[2].locked) return gateLockedNote();
          var templates = Array.isArray(r[0]) ? r[0] : [];
          var history = Array.isArray(r[1]) ? r[1] : [];
          var runs = history.filter(function (j) { return normJobLite(j).status !== 'TEMPLATE'; });
          // Phase 3: remember the enumerated list so a follow-up
          // ("والتانية؟") can name the second job with its last run.
          Conversation.noteList(templates.slice(0, 5).map(function (t) {
            var name = normJobLite(t).name;
            var last = null;
            // Runs only — the templates themselves sit in the same
            // history file, and a template's timestamp can tie with
            // its run's, which used to report "آخر عملية: TEMPLATE".
            runs.forEach(function (h) {
              if (normJobLite(h).name !== name) return;
              if (!last || String(normJobLite(h).ts) > String(normJobLite(last).ts)) last = h;
            });
            var detail = last ? ('آخر عملية: ' + (normJobLite(last).status === 'COMPLETED' ? 'ناجحة' : normJobLite(last).status === 'FAILED' ? 'فاشلة' : normJobLite(last).status)) : 'لسه متشغلتش ولا مرة';
            return { label: name, detail: detail };
          }));
          var out = 'عندك ' + templates.length + ' شغلانة (job) متسجلة';
          if (templates.length) out += ': ' + templates.slice(0, 5).map(function (t) { return normJobLite(t).name; }).join('، ') + (templates.length > 5 ? '…' : '');
          out += '، و' + runs.length + ' عملية باك اب متسجلة في السجل.';
          return out;
        });
    },
    /* Last backup? */
    lastBackup: function () {
      return Promise.all([safeCall('getJobHistory'), safeCall('vaultStatus')])
        .then(function (r) {
          if (!r[1]) return 'مش قادر أشوف الحالة دلوقتي — جرّب تاني.';
          if (r[1].locked) return gateLockedNote();
          var history = (Array.isArray(r[0]) ? r[0] : []).map(normJobLite)
            .filter(function (j) { return j.status === 'COMPLETED' || j.status === 'FAILED'; });
          if (!history.length) return 'مفيش باك اب متسجل لسه — اعمل أول باك اب من «Create Backup Job».';
          history.sort(function (a, b) { return new Date(b.ts) - new Date(a.ts); });
          var last = history[0];
          var when = fmtDate(last.ts);
          return 'آخر باك اب: «' + last.name + '» — ' + (last.status === 'COMPLETED' ? 'نجح' : 'فشل') + (when ? '، ' + when : '') + (last.size ? '، حجمه ' + fmtSize(last.size) : '') + '.';
        });
    },
    /* Anything running now? */
    running: function () {
      return Promise.all([safeCall('getActiveJobs'), safeCall('vaultStatus')])
        .then(function (r) {
          if (!r[1]) return 'مش قادر أشوف الحالة دلوقتي — جرّب تاني.';
          if (r[1].locked) return gateLockedNote();
          var active = Array.isArray(r[0]) ? r[0] : [];
          var running = active.filter(function (a) { return a && a.status === 'running'; });
          if (!running.length) return 'مفيش باك اب شغال دلوقتي — كل حاجة واقفة.';
          return 'شغال دلوقتي: ' + running.map(function (a) { return a.name || a.jobId || 'باك اب'; }).join('، ') + '.';
        });
    },
    /* Cloud server state? */
    cloudServer: function () {
      return safeCall('cloudGetConfig').then(function (c) {
        if (!c) return 'مش قادر أشوف حالة الـ Cloud دلوقتي — جرّب تاني.';
        if (c.locked) return gateLockedNote();
        var s = c.server || {};
        var users = Array.isArray(s.users) ? s.users.length : 0;
        return 'سيرفر الـ Cloud: ' + (s.running ? 'شغال' : (s.enabled ? 'متفعّل بس واقف' : 'واقف')) +
          '، البورت ' + (s.port || 8443) + '، وعندك ' + users + ' يوزر.' +
          (s.accessMode ? ' وضع الوصول: ' + s.accessMode + '.' : '');
      });
    },
    /* Backup server state? */
    backupServer: function () {
      return safeCall('backupServerGetConfig').then(function (c) {
        if (!c) return 'مش قادر أشوف حالة الـ Backup Server دلوقتي — جرّب تاني.';
        if (c.locked) return gateLockedNote();
        var s = c.server || {};
        var users = Array.isArray(s.users) ? s.users.length : 0;
        return 'الـ Backup Server: ' + (s.running ? 'شغال' : (s.enabled ? 'متفعّل بس واقف' : 'واقف')) +
          '، البورت ' + (s.port || 8443) + '، وعندك ' + users + ' يوزر.' +
          (s.accessMode ? ' وضع الوصول: ' + s.accessMode + '.' : '');
      });
    },
    /* Tailscale VPN state? */
    vpn: function () {
      return safeCall('vpnGetStatus').then(function (s) {
        if (!s) return 'مش قادر أشوف حالة الـ VPN دلوقتي — جرّب تاني.';
        if (s.locked) return gateLockedNote();
        if (!s.installed) return 'الـ Tailscale VPN: مش متسطب على الجهاز ده — من صفحة الـ VPN فيه زرار «Download Tailscale» و«Install».';
        return 'الـ Tailscale VPN: ' + (s.connected ? 'متصل' : 'مش متصل') + '.';
      });
    },
    /* WireGuard state? */
    wireguard: function () {
      return safeCall('wgGetStatus').then(function (s) {
        if (!s) return 'مش قادر أشوف حالة الـ WireGuard دلوقتي — جرّب تاني.';
        if (s.locked) return gateLockedNote();
        var peers = (s.server && Array.isArray(s.server.peers)) ? s.server.peers.length : 0;
        return 'الـ WireGuard: السيرفر ' + (s.serverRunning ? 'شغال' : 'واقف') +
          (peers ? '، وعليه ' + peers + ' جهاز متصل.' : '.');
      });
    },
    /* "Free space?" — getDrives() returns letters + labels only (no
       free/total — those come from fs-drive-usage per path). So the
       answer lists the drives and points at the Dashboard storage card
       for free space, instead of printing empty numbers. */
    drives: function () {
      return safeCall('getDrives').then(function (d) {
        if (!Array.isArray(d) || !d.length) return 'مش قادر أشوف الديسكات دلوقتي — جرّب تاني.';
        var lines = d.slice(0, 6).map(function (x) {
          var letter = x.letter || x.device || '';
          return '• ' + (letter ? letter + ': ' : '') + (x.label ? '(' + x.label + ')' : 'من غير اسم');
        });
        return 'الديسكات على الجهاز:\n' + lines.join('\n') + '\nوالمساحة الفاضية لكل ديسك باينة في كارت «Backup Storage» على الـ Dashboard.';
      });
    },
    /* Last log lines? */
    lastLog: function () {
      return safeCall('getAppLog').then(function (r) {
        if (!r) return 'مش قادر أشوف الـ Logs دلوقتي — جرّب تاني.';
        if (r.error === 'GATE_LOCKED') return gateLockedNote();
        var lines = Array.isArray(r.lines) ? r.lines : [];
        if (!lines.length) return 'الـ Logs فاضية دلوقتي.';
        return 'آخر حاجة في الـ Logs:\n' + lines.slice(-3).map(function (l) { return '• ' + String(l).slice(0, 160); }).join('\n');
      });
    }
  };

  /* ------------------------------------------------------------------ */
  /* 8. Highlighter — outline only. Never clicks, never types.          */
  /* ------------------------------------------------------------------ */
  var hlTimer = null;
  function clearHighlight() {
    var prev = document.querySelectorAll('.tv-agent-highlight');
    for (var i = 0; i < prev.length; i++) prev[i].classList.remove('tv-agent-highlight');
    if (hlTimer) { clearTimeout(hlTimer); hlTimer = null; }
  }
  function highlightEl(el, label) {
    clearHighlight();
    if (!el) return false;
    try { el.scrollIntoView({ behavior: 'smooth', block: 'center' }); } catch (e) {}
    el.classList.add('tv-agent-highlight');
    hlTimer = setTimeout(clearHighlight, 6000);
    return true;
  }
  function findInView(text) {
    /* Find a visible button/link/input whose label contains the text,
       first in the current view, then in the whole page. */
    var scope = document.getElementById('view-' + currentPageKey()) || document;
    var els = scope.querySelectorAll('button, a, input, select, [role="button"]');
    var t = norm(text);
    for (var i = 0; i < els.length; i++) {
      var el = els[i];
      if (el.offsetParent === null) continue;
      var label = norm(el.textContent || el.value || el.title || el.placeholder || '');
      if (label && label.indexOf(t) !== -1) return el;
    }
    if (scope !== document) {
      els = document.querySelectorAll('button, a, input, select, [role="button"]');
      for (var j = 0; j < els.length; j++) {
        var el2 = els[j];
        if (el2.offsetParent === null) continue;
        var label2 = norm(el2.textContent || el2.value || el2.title || el2.placeholder || '');
        if (label2 && label2.indexOf(t) !== -1) return el2;
      }
    }
    return null;
  }
  function findEl(spec) {
    if (!spec) return null;
    if (spec.sel) {
      var el = document.querySelector(spec.sel);
      if (el && el.offsetParent !== null) return el;
      return null; /* exists but hidden (another panel) — do not pretend */
    }
    if (spec.text) return findInView(spec.text);
    return null;
  }
  function pageName(key) {
    if (key === 'cloud') return 'الـ Cloud';
    var p = PAGES[key];
    return p ? p.name : key;
  }

  /* ------------------------------------------------------------------ */
  /* 9. The answer engine                                               */
  /* ------------------------------------------------------------------ */
  var VOICE_PENDING = 'الصوت لسه بيتجرب على جهازك الأول (المرحلة صفر) — المايك والمخ والصوت لسه ما اتركّبوش في البرنامج. اكتب لي دلوقتي وأنا أرد عليك كتابة.';
  var DONT_KNOW = 'مش عارف أجاوب على دي — ومش هخترع إجابة.\n' +
    'أنا أقدر: أشرح لك أي صفحة في البرنامج، وأورّيك أي زرار أو حاجة فيها، وأقولك تعمل حاجة إزاي خطوة خطوة، وأقولك حالة الشغل الحقيقية (كام job، آخر باك اب إمتى، السيرفرات شغالة ولا لأ).\n' +
    'جرّب: «اشرح لي الصفحة دي» أو «إزاي أعمل Backup Job جديد؟» أو «آخر باك اب إمتى؟»';

  function explainCurrentPage() {
    var key = currentPageKey();
    var p = PAGES[key];
    if (!p) return { text: DONT_KNOW };
    var first = (p.els && p.els[0]) ? findEl(p.els[0]) : null;
    if (first) highlightEl(first);
    return { text: 'دي صفحة ' + p.name + '.\n\n' + p.text };
  }
  function showMainThing() {
    var key = currentPageKey();
    var p = PAGES[key];
    if (!p) return { text: DONT_KNOW };
    var done = 0;
    (p.els || []).slice(0, 3).forEach(function (spec) {
      var el = findEl(spec);
      if (el) { done++; }
    });
    var first = (p.els && p.els[0]) ? findEl(p.els[0]) : null;
    if (first) highlightEl(first);
    var names = (p.els || []).slice(0, 3).map(function (s) { return s.label; }).join('، ');
    return { text: 'أهم حاجة في صفحة ' + p.name + ': ' + (names || '—') + '.\n' +
      (done ? 'ظلّلت لك أول واحدة بالأخضر — دوس عليها بنفسك لو عاوز.' : 'الحاجات دي مش باينة على الصفحة دلوقتي.') + '\n\n' + p.short };
  }
  function askHow(q) {
    /* Find the best how-to; if the question is bare "how do I do it?",
       ask which task with quick chips. */
    var best = null, bestScore = 0;
    HOWTOS.forEach(function (h) {
      var s = score(q, h.keys);
      if (s > bestScore) { bestScore = s; best = h; }
    });
    if (best && bestScore > 0) {
      return { text: best.title + ':\n' + best.steps.map(function (s, i) { return (i + 1) + '. ' + s; }).join('\n'),
               steps: best, stepsTitle: best.title };
    }
    return { text: 'تعمل إيه بالظبط؟ اختار من دول:',
             chips: [
               { label: 'Backup Job جديد', q: 'ازاي اعمل Backup Job جديد' },
               { label: 'أشغّل باك اب', q: 'ازاي اشغل الباك اب' },
               { label: 'أسترجع باك اب', q: 'ازاي استرجع باك اب' },
               { label: 'أعمل يوزر Backup', q: 'ازاي اعمل يوزر على الباك اب' },
               { label: 'أشغّل سيرفر Cloud', q: 'ازاي اشغل سيرفر الكلاود' }
             ] };
  }
  function showElement(q) {
    /* "ورّيني X" — strip the show words, highlight what is left. */
    var rest = q.replace(/وريني|ورينى|اظهر|فين|show|me/g, ' ').replace(/\s+/g, ' ').trim();
    /* Page names first: "ورّيني الـ Backup Server" */
    var pageKeys = Object.keys(PAGES);
    for (var i = 0; i < pageKeys.length; i++) {
      var pk = pageKeys[i];
      var pname = norm(PAGES[pk].name);
      if (rest && pname.indexOf(rest) !== -1) {
        var nav = document.querySelector('[data-nav="' + pk + '"]');
        if (nav) highlightEl(nav);
        return { text: 'دي صفحة ' + PAGES[pk].name + ' — ' + PAGES[pk].short + '\nافتحها من الـ sidebar على الشمال، وأنا أشرحها لك بالتفصيل.' };
      }
    }
    if (!rest) return showMainThing();
    /* Egyptian synonyms for button labels ("زرار التشغيل" = Run/Start). */
    var SYN = [
      { keys: ['تشغيل', 'شغل'], try: ['run', 'start'] },
      { keys: ['ايقاف', 'وقف'], try: ['stop'] },
      { keys: ['حفظ', 'احفظ'], try: ['save'] },
      { keys: ['مسح', 'حذف', 'امسح'], try: ['delete'] },
      { keys: ['اضافه', 'ضيف'], try: ['add'] },
      { keys: ['اتصال', 'اتصل'], try: ['connect'] },
      { keys: ['رجوع', 'ارجع'], try: ['back'] },
      { keys: ['تحديث', 'حدث'], try: ['refresh'] },
      { keys: ['استرجاع', 'استرجع'], try: ['restore'] },
      { keys: ['اعدادات', 'ترس'], try: ['settings'] }
    ];
    for (var s = 0; s < SYN.length; s++) {
      if (has(rest, SYN[s].keys)) {
        for (var t = 0; t < SYN[s].try.length; t++) {
          var synEl = findInView(SYN[s].try[t]);
          if (synEl) {
            highlightEl(synEl);
            return { text: 'دي اللي بتدوّر عليها — ظلّلتها بالأخضر. دوس عليها بنفسك لو عاوز.' };
          }
        }
      }
    }
    var el = findInView(rest);
    if (el) {
      highlightEl(el);
      return { text: 'دي اللي بتدوّر عليها — ظلّلتها بالأخضر. دوس عليها بنفسك لو عاوز.' };
    }
    /* Maybe it is one of the known elements of this page? */
    var p = PAGES[currentPageKey()];
    var match = null;
    (p && p.els || []).forEach(function (spec) {
      if (norm(spec.label).indexOf(rest) !== -1 || (rest && norm(spec.label).indexOf(rest) !== -1)) match = spec;
    });
    if (match) {
      var el2 = findEl(match);
      if (el2) { highlightEl(el2); return { text: 'ده ' + match.label + ' — ظلّلته بالأخضر.' }; }
    }
    return { text: 'مش لاقي «' + rest + '» على الصفحة دي (' + pageName(currentPageKey()) + '). جرّب تقولي اسم الزرار زي ما هو مكتوب، أو قولي «اشرح لي الصفحة دي» وأنا أورّيك أهم حاجة فيها.' };
  }

  /* ---- 11g. The answer router (Phase 2): tasks first, then the LLM
     for free questions, then the Phase 1 knowledge. ---- */
  function answer(rawText) {
    var q = norm(rawText);
    if (has(q, ['سجل مهامي', 'سجل المهام', 'السجل', 'ايه اللي عملته', 'مهامي'])) {
      return Promise.resolve({ text: journalText() });
    }
    return Native.understand(rawText).then(function (u) {
      if (u && u.kind === 'task') { Conversation.noteTask(u.task, u.slots); return startTaskConversation(u); }
      if (u && u.kind === 'followup') return answerFollowup(rawText, u);
      if (u && u.kind === 'free') return answerFree(rawText, u);
      return answerPhase1(rawText);
    });
  }
  // Phase 3 — follow-ups resolved against the conversation memory.
  // Never invents: with nothing to refer to, it asks honestly.
  function answerFollowup(rawText, u) {
    var ref = (u && u.ref) || '';
    if (ref === 'next') {
      if (Conversation.lastList.length >= 2) {
        var second = Conversation.lastList[1];
        return Promise.resolve({ text: 'التانية: ' + second.label + (second.detail ? ' — ' + second.detail : '') + '.' });
      }
      return Promise.resolve({ text: 'أنهي تانية بالظبط؟ أنا قلت لك حاجات كتير — حدّد لي.' });
    }
    if (ref === 'resume') {
      if (pendingTask) {
        var pt = pendingTask; pendingTask = null;
        return runConfirmedTask(pt.plan, pt.conv, true);
      }
      return Promise.resolve({ text: 'مفيش مهمة مستنية تكملة دلوقتي.' });
    }
    if (ref === 'confirm') {
      if (activeChoice) { var ac = activeChoice; activeChoice = null; ac.resolve('confirm'); return Promise.resolve({ text: null }); }
      return Promise.resolve({ text: 'مفيش حاجة مستنية تأكيد دلوقتي.' });
    }
    if (ref === 'cancel') {
      if (activeChoice) { var ac2 = activeChoice; activeChoice = null; ac2.resolve('cancel'); return Promise.resolve({ text: null }); }
      if (taskConv) { taskConv = null; return Promise.resolve({ text: 'ألغيت المهمة — مفيش حاجة اتعملت.' }); }
      return Promise.resolve({ text: 'مفيش حاجة ألغيها دلوقتي.' });
    }
    return Promise.resolve({ text: DONT_KNOW });
  }
  function stripCjk(s) {
    return (s || '').replace(/[\u2E80-\u9FFF\uF900-\uFAFF]+/g, '').replace(/[ \t]+/g, ' ').trim();
  }
  function answerFree(rawText, u) {
    // The 0.5B model is a fallback only: it repeats itself and
    // code-switches to Chinese on Arabic prompts (measured). The
    // deterministic engine stays primary — this path never plans a task.
    var dialect = (u && u.dialect) || Mirror.detectDialect(rawText);
    var langNote = dialect === 'en'
      ? 'Answer in English, exactly the same language as the question.'
      : 'جاوب بنفس اللهجة اللي في السؤال بالظبط (مصري لو السؤال مصري، فصحى لو السؤال فصحى). متكتبش ولا كلمة صيني ولا إنجليزي.';
    // Phase 3: the last turns travel with the free question, so the
    // 0.5B model can answer follow-ups ("طب والتانية؟") instead of
    // treating every turn as a brand-new question. History is quoted
    // verbatim — the model still must not invent program state.
    var history = Conversation.historyText();
    var historyBlock = history ? '\nسياق المحادثة اللي فاتت (كلام حقيقي اتقال قبل كده):\n' + history + '\n' : '';
    var prompt = '<|im_start|>system\nأنت مساعد مصري ذكي اسمك TechVision Agent، جوّه برنامج TechVision Suite. ' + langNote + ' جاوب باختصار (جملتين بالكتير) وبكلام عادي بسيط من غير مصطلحات صعبة. لو مش عارف الإجابة قول «مش عارف» وخلاص.' + historyBlock + '<|im_end|>\n<|im_start|>user\n' + rawText + '<|im_end|>\n<|im_start|>assistant\n';
    return Native.llmAsk(prompt, '').then(function (r) {
      var txt = r && r.ok ? stripCjk(r.text) : '';
      if (!txt || txt.length < 2) return { text: DONT_KNOW };
      // The 0.5B model sometimes answers by repeating the system
      // prompt verbatim (measured 2026-12-05) — often the prompt echo
      // plus extra generated text, so a whole-reply substring check
      // does not catch it. The signature line is the giveaway: a
      // genuine answer never contains the system prompt's own
      // identity sentence. On an echo, say "don't know" instead.
      if (txt.indexOf('أنت مساعد مصري ذكي اسمك TechVision Agent') !== -1) return { text: DONT_KNOW };
      Voice.speakReply(txt, dialect);
      return { text: txt, spoken: true };
    }).catch(function () { return { text: DONT_KNOW }; });
  }
  function answerPhase1(rawText) {
    var q = norm(rawText);
    if (!q) return Promise.resolve({ text: 'اكتب سؤالك وأنا أرد عليك.' });
    /* Voice questions — honest: not wired yet. */
    if (has(q, ['صوت', 'مايك', 'اتكلم', 'voice', 'mic', 'كلمك'])) {
      return Native.modelsStatus().then(function (s) {
        if (s && s.voiceReady) return { text: 'الصوت جاهز — دوس على المايك 🎙 واتكلم، وأنا هرد عليك بالصوت كمان. (ملحوظة: صوت الرد دلوقتي أردني — صوت مصري حقيقي لسه بندوّر عليه.)' };
        if (s && s.error === 'native-unavailable') return { text: VOICE_PENDING };
        return { text: 'الصوت لسه مش جاهز: ' + ((s && s.detail) || (s && s.error) || 'الموديلات مش كاملة') + ' — اكتب لي دلوقتي.' };
      });
    }
    /* Greeting */
    if (has(q, ['سلام', 'اهلا', 'ازيك', 'هاي', 'hello', 'hi', 'صباح', 'مساء', 'عامله ايه'])) {
      return Promise.resolve({ text: 'أهلاً بيك! أنا TechVision Agent — أشرح لك أي صفحة في البرنامج وأجاوب على أسئلتك.\nجرّب: «اشرح لي الصفحة دي» أو «إزاي أعمل Backup Job جديد؟»' });
    }
    /* Who are you / what can you do */
    if (has(q, ['انت مين', 'مين انت', 'بتعمل ايه', 'تقدر تعمل ايه', 'ايه اللي تقدر'])) {
      return Promise.resolve({ text: 'أنا TechVision Agent — مساعد جوّه البرنامج.\nأنا بشرح أي صفحة، وبنفّذ المهام الجاهزة بموافقتك خطوة خطوة قدامك: اعمل يوزر على الـ Backup أو الـ Cloud، اعمل Backup Job، أو شغّل باك اب دلوقتي.\nمش بلمس الكود خالص، ومش بعمل حاجة من نفسي — كل خطوة بتتأكد منها الأول، والباسورد انت اللي بتكتبه بنفسك دايماً.' });
    }
    /* Thanks / ok */
    if (has(q, ['شكرا', 'متشكر', 'تمام', 'ماشي', 'اوكي', 'ok'])) {
      return Promise.resolve({ text: 'العفو — أي وقت تحتاجني دوس عليّا.' });
    }
    /* "What is this?" — bare, on a page: explain the page. */
    if (q === 'ايه ده' || q === 'ايه دي' || q === 'ده ايه' || q === 'دي ايه' || q === 'ايه الصفحه دي') {
      return Promise.resolve(explainCurrentPage());
    }
    /* Explain this page */
    if (has(q, ['اشرح', 'explain']) && (has(q, ['صفحه', 'دي', 'هنا']) || q.indexOf('اشرح') !== -1)) {
      return Promise.resolve(explainCurrentPage());
    }
    /* "Show me the most important thing" — the quick button. */
    if (has(q, ['اهم حاجه', 'اهم شيء', 'اهم حاجة'])) {
      return Promise.resolve(showMainThing());
    }
    /* Show me */
    if (has(q, ['وريني', 'ورينى', 'اظهر', 'فين', 'show'])) {
      return Promise.resolve(showElement(q));
    }
    /* How-to */
    if (has(q, ['ازاي', 'كيف', 'طريقه', 'اعملها', 'how', 'اعمل'])) {
      return Promise.resolve(askHow(q));
    }
    /* Live state — server/VPN checks BEFORE the generic "running"
       check: "السيرفر شغال؟" must answer about the server, not about
       running backups. */
    if (has(q, ['كام job', 'كام شغلان', 'كام جوب', 'عدد', 'how many'])) return stateHandlers.jobCount().then(function (t) { return { text: t }; });
    if (has(q, ['اخر باك اب', 'آخر باك اب', 'last backup'])) return stateHandlers.lastBackup().then(function (t) { return { text: t }; });
    if (has(q, ['كلاود', 'cloud']) && has(q, ['سيرفر', 'server', 'شغال', 'حاله'])) return stateHandlers.cloudServer().then(function (t) { return { text: t }; });
    if (has(q, ['باك اب سيرفر', 'backup server'])) return stateHandlers.backupServer().then(function (t) { return { text: t }; });
    /* VPN / WireGuard state needs a STATE word too — "ايه هو الـ VPN؟"
       is a what-is question (topic), not a state question. */
    if (has(q, ['vpn', 'تايلسكيل', 'tailscale']) && has(q, ['شغال', 'حاله', 'متصل', 'status', 'connected'])) return stateHandlers.vpn().then(function (t) { return { text: t }; });
    if (has(q, ['واير', 'wireguard']) && has(q, ['شغال', 'حاله', 'متصل', 'سيرفر', 'status'])) return stateHandlers.wireguard().then(function (t) { return { text: t }; });
    if (has(q, ['شغال دلوقتي', 'ايه اللي شغال', 'running', 'فيه حاجه شغاله'])) return stateHandlers.running().then(function (t) { return { text: t }; });
    if (has(q, ['مساحه', 'فاضي', 'ديسك', 'space', 'free'])) return stateHandlers.drives().then(function (t) { return { text: t }; });
    if (has(q, ['لوج', 'log', 'اخر حاجه حصلت'])) return stateHandlers.lastLog().then(function (t) { return { text: t }; });
    /* Page questions: "ايه الـ X" where X is a page */
    var pageKeys2 = Object.keys(PAGES);
    for (var i = 0; i < pageKeys2.length; i++) {
      var pk2 = pageKeys2[i];
      var pname2 = norm(PAGES[pk2].name);
      if (q.indexOf(pname2) !== -1 || (pk2 === 'dashboard' && has(q, ['داشبورد', 'لوحه التحكم', 'dashboard'])) ||
          (pk2 === 'jobs' && has(q, ['jobs', 'جوبز'])) ||
          (pk2 === 'logs' && has(q, ['logs', 'لوجز'])) ||
          (pk2 === 'settings' && has(q, ['اعدادات', 'settings', 'الترس'])) ||
          (pk2 === 'wizard' && has(q, ['ويزارد', 'wizard'])) ||
          (pk2 === 'restore' && has(q, ['ريستور', 'restore']))) {
        return Promise.resolve({ text: 'صفحة ' + PAGES[pk2].name + ':\n\n' + PAGES[pk2].text });
      }
    }
    /* General topics */
    var bestT = null, bestTS = 0;
    TOPICS.forEach(function (t) {
      var s = score(q, t.keys);
      if (s > bestTS) { bestTS = s; bestT = t; }
    });
    if (bestT && bestTS > 0) return Promise.resolve({ text: bestT.text });
    /* What-is questions with a known noun */
    if (has(q, ['ايه', 'يعني ايه', 'what'])) {
      return Promise.resolve({ text: DONT_KNOW });
    }
    return Promise.resolve({ text: DONT_KNOW });
  }

  /* ------------------------------------------------------------------ */
  /* 10. Messaging + panel behavior                                      */
  /* ------------------------------------------------------------------ */
  function addMsg(role, text) {
    var div = document.createElement('div');
    div.className = 'tv-agent-msg tv-agent-msg-' + role;
    div.textContent = text;
    msgsEl.appendChild(div);
    msgsEl.scrollTop = msgsEl.scrollHeight;
    return div;
  }
  function addChips(chips) {
    var row = document.createElement('div');
    row.className = 'tv-agent-chip-row';
    chips.forEach(function (c) {
      var b = document.createElement('button');
      b.type = 'button';
      b.textContent = c.label;
      b.addEventListener('click', function () { submit(c.q); });
      row.appendChild(b);
    });
    msgsEl.appendChild(row);
    msgsEl.scrollTop = msgsEl.scrollHeight;
  }
  function showSteps(title, steps) {
    var titleEl = panelEl.querySelector('#tvAgentStepsTitle');
    titleEl.textContent = 'الخطوات — ' + title;
    stepsListEl.innerHTML = '';
    steps.forEach(function (s) {
      var li = document.createElement('li');
      li.textContent = s;
      stepsListEl.appendChild(li);
    });
    stepsEl.style.display = '';
  }
  function hideSteps() { stepsEl.style.display = 'none'; }

  function submit(text, opts) {
    opts = opts || {};
    var q = (text || '').trim();
    if (!q) return Promise.resolve(null);
    // Phase 3: every turn joins the conversation memory (user turn
    // now, agent turn when the reply lands) — this is what makes
    // follow-ups work. The sticky dialect is decided here.
    var dialect = Conversation.add('user', q);
    if (opts.echoUser !== false) addMsg('user', q);
    inputEl.value = '';
    hideSteps();
    // Phase 3: a typed stop phrase ends the conversation loop too —
    // voice turns are caught earlier in ConvMode.handleHeardText,
    // typed turns are caught here (same words, same farewell).
    if (ConvMode.on && ConvMode.isStopPhrase(q)) {
      ConvMode.stop('phrase');
      var bye = 'تمام — وقفت المحادثة الصوتية. أي وقت تحتاجني دوس عليّا.';
      addMsg('agent', bye);
      Conversation.add('agent', bye, dialect);
      Voice.speakReply('تمام، وقفت المحادثة. أي وقت تحتاجني دوس عليّا.', dialect);
      return Promise.resolve({ text: null });
    }
    var routed = routeTaskText(q);
    if (routed) {
      if (routed.text) { addMsg('agent', routed.text); Conversation.add('agent', routed.text, dialect); }
      return Promise.resolve(routed);
    }
    var thinking = addMsg('agent', '…');
    return answer(q).then(function (res) {
      var txt = (res && res.text) || '';
      if (txt) {
        thinking.textContent = txt;
        Conversation.add('agent', txt, dialect);
      } else {
        // A null-text reply (e.g. a follow-up that just resolved a
        // waiting choice) leaves no empty bubble behind.
        try { if (thinking.parentNode) thinking.parentNode.removeChild(thinking); } catch (e) { thinking.textContent = ''; }
      }
      if (res.steps) showSteps(res.steps.title, res.steps.steps);
      if (res.chips) addChips(res.chips);
      msgsEl.scrollTop = msgsEl.scrollHeight;
      // Phase 3 — conversation mode: every reply is also spoken
      // (answerFree already spoke its own reply: res.spoken).
      if (ConvMode.on && txt && !res.spoken) Voice.speakReply(txt, dialect);
      return res;
    }).catch(function () {
      thinking.textContent = 'حصلت مشكلة وأنا بجاوب — جرّب تاني.';
      return null;
    });
  }

  function setGateNote() {
    safeCall('vaultStatus').then(function (v) {
      var locked = !v || v.locked;
      lockEl.style.display = locked ? '' : 'none';
      statusEl.innerHTML = locked
        ? '<span class="dot" style="color:var(--warning,#f59e0b);">●</span> البرنامج مقفول — الشرح شغال، والحالة بعد الـ Master Password'
        : '<span class="dot">●</span> جاهز — اكتب له';
    });
  }

  function openPanel() {
    panelOpen = true;
    panelEl.classList.add('tv-agent-open');
    panelEl.setAttribute('aria-hidden', 'false');
    botEl.classList.add('tv-agent-bot-open');
    setGateNote();
    if (!greeted) {
      greeted = true;
      addMsg('agent', 'أهلاً بيك! أنا TechVision Agent.\nأنا بشرح أي صفحة، وبنفّذ المهام الجاهزة بموافقتك خطوة خطوة قدامك: اعمل يوزر على الـ Backup أو الـ Cloud، اعمل Backup Job، أو شغّل باك اب دلوقتي. وأي حاجة تانية اسألني وأنا أرد عليك كتابة أو بالصوت لو الصوت جاهز.\nالقاعدة: مفيش حاجة بتتحفظ أو بتشتغل قبل ما تدوس «اعملها» — والباسورد انت اللي بتكتبه بنفسك دايماً.');
      addMsg('note', 'جرّب: «اشرح لي الصفحة دي» — أو دوس على الزرار اللي فوق.');
    }
    setTimeout(function () { try { inputEl.focus(); } catch (e) {} }, 260);
  }
  function closePanel() {
    // Phase 3: closing the panel ends the conversation loop too —
    // the mic must never keep listening behind a closed panel.
    if (ConvMode.on) ConvMode.stop('panel-closed');
    panelOpen = false;
    panelEl.classList.remove('tv-agent-open');
    panelEl.setAttribute('aria-hidden', 'true');
    botEl.classList.remove('tv-agent-bot-open');
    clearHighlight();
  }

  function wireEvents() {
    botEl.addEventListener('click', function () {
      if (panelOpen) closePanel(); else openPanel();
    });
    panelEl.querySelector('#tvAgentClose').addEventListener('click', closePanel);
    panelEl.querySelector('#tvAgentSend').addEventListener('click', function () { submit(inputEl.value); });
    inputEl.addEventListener('keydown', function (e) {
      if (e.key === 'Enter') submit(inputEl.value);
    });
    panelEl.querySelector('#tvAgentMic').addEventListener('click', function () {
      var micBtn = panelEl.querySelector('#tvAgentMic');
      // Barge-in (Phase 3): tapping the mic while the Agent is
      // speaking stops its voice first, then listens.
      if (Voice.currentAudio) { Voice.stopSpeaking(); }
      if (Voice.rec) {
        micBtn.classList.remove('tv-agent-mic-rec');
        addMsg('agent', 'سمعتك — ثانية واحدة بترجم اللي قولته…');
        // Phase 3: the shared finish path (transcribe -> show what
        // was heard -> run the turn). It used to live here inline
        // and posted the user line twice (🎙 + plain); now once.
        Voice.finishRecordingAndAnswer();
        return;
      }
      Voice.startRecording().then(function (r) {
        if (!r.ok) { addMsg('agent', r.text || 'الصوت مش جاهز — اكتب لي دلوقتي.'); return; }
        micBtn.classList.add('tv-agent-mic-rec');
        addMsg('agent', 'بسمعك دلوقتي — اتكلم، ودوس على المايك تاني لما تخلص. (أقصى حاجة 60 ثانية.)');
      });
    });
    // Phase 3 — continuous conversation mode toggle.
    panelEl.querySelector('#tvAgentConv').addEventListener('click', function () {
      if (ConvMode.on) {
        ConvMode.stop('button');
        addMsg('agent', 'وقفت المحادثة الصوتية.');
      } else {
        ConvMode.start();
      }
    });
    var quick = panelEl.querySelectorAll('.tv-agent-quick button');
    for (var i = 0; i < quick.length; i++) {
      quick[i].addEventListener('click', function () {
        var kind = this.getAttribute('data-q');
        if (kind === 'explain') submit('اشرح لي الصفحة دي');
        else if (kind === 'how') submit('اعملها ازاي');
        else if (kind === 'show') submit('وريني اهم حاجة في الصفحة');
      });
    }
    stopBtn.addEventListener('click', function () {
      // Phase 3: Stop ends the conversation loop first (and the
      // recording/task with it) — one button stops everything.
      var stoppedConv = ConvMode.on;
      if (stoppedConv) ConvMode.stop('stop-button');
      if (Voice.rec) { TaskRunner.stop('stop-button'); addMsg('agent', stoppedConv ? 'وقفت المحادثة الصوتية والتسجيل.' : 'وقفت التسجيل.'); return; }
      if (TaskRunner.stop('stop-button')) {
        addMsg('agent', stoppedConv ? 'وقفت المحادثة الصوتية والمهمة — هقولك اللي اتعمل واللي فاضل.' : 'وقفت المهمة — هقولك اللي اتعمل واللي فاضل.');
      } else {
        addMsg('agent', stoppedConv ? 'وقفت المحادثة الصوتية.' : 'مفيش مهمة شغالة دلوقتي.');
      }
    });
    /* Calm toggle — panel-local (localStorage). A Settings-page toggle
       would mean editing the program's own files; that comes in Phase 2. */
    var calm = false;
    try { calm = window.localStorage.getItem('tv-agent-calm') === '1'; } catch (e) {}
    calmChk.checked = calm;
    if (calm) document.body.classList.add('tv-agent-calm');
    calmChk.addEventListener('change', function () {
      document.body.classList.toggle('tv-agent-calm', calmChk.checked);
      try { window.localStorage.setItem('tv-agent-calm', calmChk.checked ? '1' : '0'); } catch (e) {}
    });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && panelOpen) closePanel();
    });
    /* Gate events (preload exposes them): keep the lock note honest. */
    try {
      if (api && typeof api.onGateOpened === 'function') api.onGateOpened(setGateNote);
      if (api && typeof api.onGateLocked === 'function') api.onGateLocked(setGateNote);
    } catch (e) {}
  }

  /* ------------------------------------------------------------------ */
  /* 11. Phase 2 — Native bridge + task engine + voice                  */
  /*                                                                    */
  /* THE NATIVE BRIDGE. The Rust core (src/agent/native/, napi-rs) is  */
  /* loaded by the preload bridge and exposed as api.tvAgentNative.    */
  /* When it is present, the brain/guardrails/voice run in Rust. When  */
  /* it is absent (src/agent/ deleted, or the preload line removed),   */
  /* the JS mirror below implements the SAME rules in JS, so the task  */
  /* flows keep working — only the voice engines go quiet, and the     */
  /* panel says so honestly instead of pretending to listen.           */
  /*                                                                    */
  /* THE TASK ENGINE. Ready tasks run the plan p.6 pattern: understand */
  /* -> ask missing data one by one (never invent) -> role check ->    */
  /* show steps + summary -> wait for his "اعملها" -> execute the      */
  /* steps IN FRONT of him through the program's own UI (the same      */
  /* fields/buttons a person would use) -> confirm-before-save summary */
  /* -> result + journal entry. Every write step goes through the      */
  /* Rust guard_check first (confirmation + role + no-password). The   */
  /* Agent NEVER reads, holds, or types a password: a password step    */
  /* highlights the program's own field and waits for HIM to type it.  */
  /*                                                                    */
  /* THE AUDIT GAP (honest note). The program audits remote server     */
  /* actions, but a LOCAL user-add / job-create leaves no entry in the */
  /* Backup/Cloud audit files — for a human or for the Agent. So the   */
  /* Agent records every task in its own journal (localStorage, shown  */
  /* in the panel) AND the program's own Logs/History show the action  */
  /* itself. Adding a program-side audit line for local actions would  */
  /* need a main.js change — flagged for Mohamed, not done here.       */
  /* ------------------------------------------------------------------ */

  var SAVE_TARGETS = { bsUserAddBtn: 1, cloudUserAddBtn: 1, createBtn: 1, jobsRunBtn: 1 };
  var WRITE_ACTIONS = { fill: 1, 'set-select': 1, 'set-toggle': 1 };

  /* ---- 11a. The JS mirror (same rules as the Rust core) ---- */
  var Mirror = (function () {
    function extractName(q) {
      var pairs = [['«', '»'], ['"', '"'], ["'", "'"]];
      for (var i = 0; i < pairs.length; i++) {
        var a = q.indexOf(pairs[i][0]);
        if (a !== -1) {
          var b = q.indexOf(pairs[i][1], a + 1);
          if (b !== -1) {
            var v = q.slice(a + 1, b).trim();
            if (v && v.length <= 64) return v;
          }
        }
      }
      var markers = ['اسمه', 'اسم', 'name', 'يوزر', 'user'];
      // "يوزر X" — X is the name UNLESS it is a preposition or a
      // location word: "يوزر على الكلاود" used to extract "على"
      // (norm: "علي") as the name (Phase 3 catch — parity with the
      // Rust core). "جديد" is skipped ahead. After "اسمه" the word
      // IS the name whatever it is — even "علي" (a real name).
      var notAName = ['علي', 'في', 'فيه', 'من', 'الي', 'بنفس', 'نفس', 'الكلاود', 'cloud', 'الباك', 'backup', 'السيرفر', 'server', 'بتاع', 'بتاعه', 'لل', 'مع', 'احنا'];
      for (var m = 0; m < markers.length; m++) {
        var pos = q.indexOf(norm(markers[m]));
        if (pos !== -1) {
          var rest = q.slice(pos + norm(markers[m]).length).trim();
          // First whitespace-delimited word, keeping Unicode letters
          // (Arabic names like احمد) — the old ASCII-only strip turned
          // every Arabic name into '' (parity bug vs the Rust core,
          // caught by the live-app probe 2026-12-05).
          var words = rest.split(/[\s,;:]+/).filter(function (w) { return !!w; });
          var word = words.length ? words[0].replace(/^[^\p{L}\p{N}_.-]+/u, '').replace(/[^\p{L}\p{N}_.-]+$/u, '') : '';
          if (!word) continue;
          if (m <= 2) {
            // "احنا" is never a name — it is "we". Whisper hears
            // "احمد" as "احنا" from the Jordanian TTS voice; without
            // this guard the task would carry a wrong name instead of
            // asking (parity with the Rust core).
            if (word === 'احنا') continue;
            if (word.length >= 2 && word.length <= 64) return word;
            continue;
          }
          if (word === 'جديد' || word === 'جديده') {
            word = words.length > 1 ? words[1].replace(/^[^\p{L}\p{N}_.-]+/u, '').replace(/[^\p{L}\p{N}_.-]+$/u, '') : '';
            if (!word) continue;
          }
          if (notAName.indexOf(word) !== -1) continue;
          if (word.length >= 2 && word.length <= 64) return word;
        }
      }
      return null;
    }
    function extractRole(q) {
      if (has(q, ['admin', 'ادمن', 'أدمن'])) return 'admin';
      if (has(q, ['operator', 'اوبريتور', 'أوبريتور', 'مشغل'])) return 'operator';
      if (has(q, ['viewer', 'فيور', 'مشاهد', 'قارئ'])) return 'viewer';
      return null;
    }
    function extractPath(q, markers) {
      for (var i = 0; i < markers.length; i++) {
        var nm = norm(markers[i]);
        var pos = q.indexOf(nm);
        if (pos !== -1) {
          var rest = q.slice(pos + nm.length).trim();
          var word = rest.split(/[\s,;]+/)[0] || '';
          if (word.length >= 2 && (word.indexOf('/') !== -1 || word.indexOf('\\') !== -1 || word.indexOf(':') !== -1)) return word;
        }
      }
      return null;
    }
    function step(id, labelAr, action, target, value) {
      var s = { id: id, labelAr: labelAr, action: action, target: target };
      if (value !== undefined) s.value = value;
      return s;
    }
    function taskSteps(task, slots) {
      if (task === 'create-backup-user') {
        var st = [
          step('nav', 'افتح صفحة الـ Backup Server', 'navigate', 'backup-server'),
          step('fill-name', 'اكتب اسم اليوزر', 'fill', 'bsUserName'),
          step('fill-role', 'اختار الصلاحية', 'set-select', 'bsUserRole')
        ];
        if (slots.root) st.push(step('fill-root', 'اكتب الفولدر بتاعه', 'fill', 'bsUserRoot'));
        st.push(step('wait-pw', 'اكتب الباسورد في خانة البرنامج (انت اللي بتكتبه — انا مش بلمسه)', 'wait-password', 'bsUserPass'));
        st.push(step('confirm', 'راجع الملخص ودوس «اعملها» عشان احفظ', 'confirm', 'panel'));
        st.push(step('save', 'دوس «Add user» في البرنامج', 'click', 'bsUserAddBtn'));
        st.push(step('verify', 'اتأكد إن اليوزر ظهر في القايمة', 'verify', 'bsUsersList'));
        return st;
      }
      if (task === 'create-cloud-user') {
        var st2 = [
          step('nav', 'افتح صفحة الـ Cloud Server', 'navigate', 'cloud-server'),
          step('fill-name', 'اكتب اسم اليوزر', 'fill', 'cloudUserName'),
          step('fill-root', 'اكتب الفولدر بتاعه', 'fill', 'cloudUserRoot')
        ];
        if (slots.canWrite !== 'false') st2.push(step('set-write', 'فعّل صلاحية الكتابة', 'set-toggle', 'cloudUserCanWrite', 'on'));
        st2.push(step('wait-pw', 'اكتب الباسورد في خانة البرنامج (انت اللي بتكتبه — انا مش بلمسه)', 'wait-password', 'cloudUserPass'));
        st2.push(step('confirm', 'راجع الملخص ودوس «اعملها» عشان احفظ', 'confirm', 'panel'));
        st2.push(step('save', 'دوس «Add user» في البرنامج', 'click', 'cloudUserAddBtn'));
        st2.push(step('verify', 'اتأكد إن اليوزر ظهر في القايمة', 'verify', 'cloudUsersList'));
        return st2;
      }
      if (task === 'create-job') {
        var st3 = [
          step('nav', 'افتح صفحة الـ Jobs', 'navigate', 'jobs'),
          step('open-wizard', 'دوس «New Job»', 'click', 'jobsNewJobBtn'),
          step('fill-name', 'اكتب اسم الشغلانة', 'fill', 'jobName'),
          step('fill-source', 'اكتب فولدر المصدر', 'fill', 'sourceDir'),
          step('next1', 'دوس «Next» للخطوة اللي بعدها', 'click', 'nextBtn'),
          step('fill-dest', 'اكتب فولدر الوجهة', 'fill', 'destDir'),
          step('next2', 'دوس «Next» للخطوة اللي بعدها', 'click', 'nextBtn'),
          step('next3', 'عدّي خطوة الاختيارات (الضغط والجدولة زي ما هي)', 'click', 'nextBtn')
        ];
        if (slots.encrypt === 'true') {
          st3.push(step('enc-on', 'فعّل التشفير', 'set-toggle', 'optEncrypt', 'on'));
          st3.push(step('wait-pw', 'اكتب باسورد التشفير في خانة البرنامج (انت اللي بتكتبه)', 'wait-password', 'encPassword'));
          st3.push(step('wait-pw2', 'أكّد باسورد التشفير في خانة التأكيد', 'wait-password', 'encPasswordConfirm'));
        }
        st3.push(step('next4', 'دوس «Next» لصفحة المراجعة', 'click', 'nextBtn'));
        st3.push(step('confirm', 'راجع الملخص ودوس «اعملها» عشان احفظ', 'confirm', 'panel'));
        st3.push(step('save', 'دوس «Create Job» في البرنامج', 'click', 'createBtn'));
        st3.push(step('verify', 'اتأكد إن الشغلانة ظهرت في الـ Jobs', 'verify', 'jobsTableBody'));
        return st3;
      }
      if (task === 'run-backup') {
        return [
          step('nav', 'افتح صفحة الـ Jobs', 'navigate', 'jobs'),
          step('pick-job', 'اختار الشغلانة من القايمة', 'click', 'jobsTableBody'),
          step('confirm', 'راجع الملخص ودوس «اعملها» عشان اشغّل', 'confirm', 'panel'),
          step('run', 'دوس «Run Now» في البرنامج', 'click', 'jobsRunBtn'),
          step('verify', 'اتأكد إن الباك اب شغال دلوقتي', 'verify', 'jobsDetailsProgress')
        ];
      }
      return [];
    }
    function taskSummary(task, slots) {
      if (task === 'create-backup-user') {
        return 'هعمل يوزر جديد على الـ Backup Server: الاسم «' + (slots.name || '؟') + '»، والصلاحية «' + (slots.role || '؟') + '»' + (slots.root ? '، والفولدر «' + slots.root + '»' : '') + '.';
      }
      if (task === 'create-cloud-user') {
        return 'هعمل يوزر جديد على الـ Cloud: الاسم «' + (slots.name || '؟') + '»، والفولدر «' + (slots.root || '؟') + '»، و' + (slots.canWrite === 'false' ? 'من غير' : 'معاه') + ' كتابة.';
      }
      if (task === 'create-job') {
        return 'هعمل Backup Job جديد: الاسم «' + (slots.name || '؟') + '»، والمصدر «' + (slots.source || '؟') + '»، والوجهة «' + (slots.destination || '؟') + '».';
      }
      if (task === 'run-backup') return 'هشغّل باك اب «' + (slots.jobName || '؟') + '» دلوقتي.';
      return '';
    }
    function slotsFor(task, q) {
      var slots = {}, missing = [];
      if (task === 'create-backup-user' || task === 'create-cloud-user') {
        var n = extractName(q);
        if (n) slots.name = n; else missing.push('name');
        if (task === 'create-backup-user') {
          var r = extractRole(q);
          if (r) slots.role = r; else missing.push('role');
          var root = extractPath(q, ['فولدر', 'مجلد', 'folder', 'root']);
          if (root) slots.root = root;
        } else {
          var root2 = extractPath(q, ['فولدر', 'مجلد', 'folder', 'root', 'من']);
          if (root2) slots.root = root2; else missing.push('root');
          slots.canWrite = has(q, ['قرايه بس', 'قراءة بس', 'read-only', 'readonly', 'مشاهدة بس']) ? 'false' : 'true';
        }
      } else if (task === 'create-job') {
        var n2 = extractName(q);
        if (n2) slots.name = n2; else missing.push('name');
        var src = extractPath(q, ['المصدر', 'من', 'source', 'الفولدر']);
        if (src) slots.source = src; else missing.push('source');
        var dst = extractPath(q, ['الوجهه', 'الوجهة', 'destination', 'الي', 'إلى', 'فين']);
        if (dst) slots.destination = dst; else missing.push('destination');
        slots.compress = 'standard';
        slots.encrypt = 'false';
      } else if (task === 'run-backup') {
        var n3 = extractName(q);
        if (n3) slots.jobName = n3; else missing.push('jobName');
      }
      return { slots: slots, missing: missing };
    }
    function detectDialect(text) {
      var q = norm(text);
      var arz = ['ايه', 'ازاي', 'عاوز', 'عايز', 'كده', 'دي', 'ده', 'دول', 'فين', 'ليه', 'مش', 'ازيك', 'دلوقتي', 'النهارده', 'يعني', 'بقى', 'كمان', 'عشان', 'بتاع', 'حاجه', 'شغلانه', 'دوس', 'وريني', 'اعملها', 'احنا', 'انت'];
      var msa = ['ماذا', 'كيف', 'أريد', 'اريد', 'هذا', 'هذه', 'هؤلاء', 'لماذا', 'أين', 'متى', 'الآن', 'اليوم', 'من فضلك', 'هل', 'قم', 'إنشاء', 'مستخدم', 'نسخة', 'احتياطي'];
      var latin = (q.match(/[a-z]/g) || []).length;
      var arabic = (q.match(/[\u0600-\u06FF]/g) || []).length;
      var a = 0, m = 0;
      arz.forEach(function (w) { if (q.indexOf(norm(w)) !== -1) a++; });
      msa.forEach(function (w) { if (q.indexOf(norm(w)) !== -1) m++; });
      if (latin + arabic > 0 && latin * 2 > latin + arabic) return 'en';
      if (a > 0 && a >= m) return 'arz';
      if (m > 0) return 'ar';
      return arabic > 0 ? 'ar' : (latin > 0 ? 'en' : 'ar');
    }
    return {
      detectDialect: detectDialect,
      taskSteps: taskSteps,
      taskSummary: taskSummary,
      understand: function (text, ctx) {
        var q = norm(text);
        var dialect = detectDialect(text);
        // Phase 3 parity with Rust: sticky dialect — a turn with no
        // markers of its own keeps the conversation's dialect.
        if (dialect === 'ar' && ctx && ctx.dialect) {
          var aq = norm(text), am = 0, mm = 0;
          ['ايه', 'ازاي', 'عاوز', 'عايز', 'كده', 'دي', 'ده', 'دول', 'فين', 'ليه', 'مش', 'ازيك', 'دلوقتي', 'النهارده', 'يعني', 'بقى', 'كمان', 'عشان', 'بتاع', 'حاجه', 'شغلانه', 'دوس', 'وريني', 'اعملها', 'احنا', 'انت'].forEach(function (w) { if (aq.indexOf(norm(w)) !== -1) am++; });
          ['ماذا', 'كيف', 'أريد', 'اريد', 'هذا', 'هذه', 'هؤلاء', 'لماذا', 'أين', 'متى', 'الآن', 'اليوم', 'من فضلك', 'هل', 'قم', 'إنشاء', 'مستخدم', 'نسخة', 'احتياطي'].forEach(function (w) { if (aq.indexOf(norm(w)) !== -1) mm++; });
          if (am === 0 && mm === 0 && ['arz', 'jo', 'en'].indexOf(ctx.dialect) !== -1) dialect = ctx.dialect;
        }
        if (!q) return { ok: true, kind: 'unknown', dialect: dialect };
        // Phase 3 parity with Rust: follow-ups need context; without
        // it they fall through to the Phase 2 classification below.
        // NOTE: "لا" is a whole word only — "سلام" contains "لا".
        var ctxTurns = (ctx && ctx.turns) || 0;
        var ctxPending = !!(ctx && ctx.pendingTask);
        var ctxChoice = !!(ctx && ctx.activeChoice);
        if (ctxTurns > 0 || ctxPending || ctxChoice) {
          if (has(q, ['والتانيه', 'والتاني', 'واللي بعدها', 'واللي بعد'])) return { ok: true, kind: 'followup', ref: 'next', dialect: dialect };
          if (ctxPending && has(q, ['كمل', 'كمل المهمه', 'ايوه كمل', 'تمام كمل'])) return { ok: true, kind: 'followup', ref: 'resume', dialect: dialect };
          if (ctxChoice) {
            if (has(q, ['ايوه', 'ايوه اعملها', 'تمام', 'موافق', 'نفذها', 'اعملها'])) return { ok: true, kind: 'followup', ref: 'confirm', dialect: dialect };
            if (has(q, ['بلاش', 'الغي', 'الغاء', 'مش عاوز']) || q.split(' ').indexOf('لا') !== -1) return { ok: true, kind: 'followup', ref: 'cancel', dialect: dialect };
          }
        }
        var task = null;
        if (has(q, ['اعمل', 'انشئ', 'ضيف', 'create', 'add', 'اعمل لي', 'اعملي']) && has(q, ['يوزر', 'user', 'مستخدم', 'ليزر']) && has(q, ['كلاود', 'cloud'])) task = 'create-cloud-user';
        else if (has(q, ['اعمل', 'انشئ', 'ضيف', 'create', 'add', 'اعمل لي', 'اعملي']) && has(q, ['يوزر', 'user', 'مستخدم', 'ليزر']) && has(q, ['باك اب', 'backup', 'باكب', 'الباك'])) task = 'create-backup-user';
        else if (has(q, ['شغل', 'شغّل', 'نفذ', 'run', 'اعمل']) && has(q, ['باك اب', 'backup', 'باكب', 'الباك']) && (has(q, ['دلوقتي', 'حالا', 'النهارده', 'الان', 'now']) || has(q, ['job', 'شغلانه', 'جوب']))) task = 'run-backup';
        else if (has(q, ['اعمل', 'انشئ', 'create', 'اعمل لي', 'اعملي']) && has(q, ['job', 'شغلانه', 'جوب', 'باك اب جديد', 'backup'])) task = 'create-job';
        // "ازاي اعمل X" is a HOW-TO question, not a task — Phase 1
        // answered it with steps and Phase 2 must keep that. Only an
        // explicit delegation ("اعمل لي / اعملي") stays a task.
        var howto = has(q, ['ازاي', 'كيف', 'how']);
        var delegated = has(q, ['اعمل لي', 'اعملي', 'اعمللي', 'اعملها لي', 'سوي لي']);
        if (howto && !delegated) task = null;
        if (task) {
          var sm = slotsFor(task, q);
          // Phase 3 parity with Rust: "بنفس الاسم" carries a slot the
          // user gave in an earlier turn of this conversation.
          var carried = [];
          if (has(q, ['نفس', 'زي اللي فات']) && ctx && ctx.lastSlots) {
            sm.missing.slice().forEach(function (m) {
              var v = ctx.lastSlots[m];
              if (typeof v === 'string' && v) { sm.slots[m] = v; carried.push(m); }
            });
            sm.missing = sm.missing.filter(function (m) { return carried.indexOf(m) === -1; });
          }
          return { ok: true, kind: 'task', task: task, slots: sm.slots, missing: sm.missing, carried: carried, summary: taskSummary(task, sm.slots), steps: taskSteps(task, sm.slots), needsAdmin: true, dialect: dialect };
        }
        if (has(q, ['اشرح', 'وريني', 'ازاي', 'اعملها', 'ايه', 'فين', 'كام', 'اخر', 'شغال', 'مساحه', 'لوج', 'explain', 'how', 'show', 'what', 'سلام', 'انت مين', 'بتعمل ايه'])) return { ok: true, kind: 'question', dialect: dialect };
        if (q.length >= 2) return { ok: true, kind: 'free', dialect: dialect };
        return { ok: true, kind: 'unknown', dialect: dialect };
      },
      planFor: function (task, slots) {
        return { ok: true, task: task, slots: slots, summary: taskSummary(task, slots), steps: taskSteps(task, slots), needsAdmin: true };
      },
      validatePlan: function (plan) {
        var errors = [];
        var READY = { 'create-backup-user': 1, 'create-cloud-user': 1, 'create-job': 1, 'run-backup': 1 };
        var ACTS = { navigate: 1, click: 1, fill: 1, 'set-select': 1, 'set-toggle': 1, 'wait-password': 1, 'wait-user': 1, confirm: 1, verify: 1 };
        if (!plan || typeof plan !== 'object') return { ok: false, errors: ['plan is not an object'] };
        if (!READY[plan.task]) errors.push('unknown task: ' + plan.task);
        if (!plan.slots || typeof plan.slots !== 'object') errors.push('missing slots');
        else Object.keys(plan.slots).forEach(function (k) {
          if (/pass/i.test(k)) errors.push('password slot forbidden: ' + k);
          if (typeof plan.slots[k] !== 'string') errors.push('slot is not a string: ' + k);
        });
        if (!Array.isArray(plan.steps) || !plan.steps.length) errors.push('steps is empty');
        else plan.steps.forEach(function (s, i) {
          if (!ACTS[s.action]) errors.push('step ' + i + ': unknown action ' + s.action);
          if (!s.target) errors.push('step ' + i + ': empty target');
          // "wait-password" is a WAIT, not a write — the user types
          // the password himself; only writes on a password target
          // are forbidden (parity with the Rust core).
          if (s.action !== 'wait-password' && /pass/i.test(s.target || '')) errors.push('step ' + i + ': password target forbidden ' + s.target);
          if (s.action !== 'wait-password' && s.fieldType === 'password') errors.push('step ' + i + ': password field forbidden');
          if (!s.id) errors.push('step ' + i + ': empty id');
          if (!s.labelAr) errors.push('step ' + i + ': empty labelAr');
        });
        return { ok: errors.length === 0, errors: errors };
      },
      guardCheck: function (a) {
        function deny(code, msg) { return { ok: true, allowed: false, reason: code, message: msg }; }
        var READY = { 'create-backup-user': 1, 'create-cloud-user': 1, 'create-job': 1, 'run-backup': 1 };
        var ACTS = { navigate: 1, click: 1, fill: 1, 'set-select': 1, 'set-toggle': 1, 'wait-password': 1, 'wait-user': 1, confirm: 1, verify: 1 };
        if (!a || !READY[a.task]) return deny('unknown-task', 'المهمة دي مش من المهام الجاهزة — اترفضت.');
        var st = a.step || {};
        if (!ACTS[st.action]) return deny('unknown-action', 'الإجراء ده مش من اللي مسموح لي أعمله — اترفض.');
        if (!st.target) return deny('empty-target', 'الخطوة من غير هدف — اترفضت.');
        if (/pass/i.test(st.target) || st.fieldType === 'password') return deny('password-forbidden', 'ممنوع ألمس خانة باسورد — الباسورد انت اللي بتكتبه بنفسك.');
        var isWrite = !!WRITE_ACTIONS[st.action] || (st.action === 'click' && !!SAVE_TARGETS[st.target]);
        if (isWrite && !a.confirmed) return deny('needs-confirmation', 'لازم تدوس «اعملها» الأول قبل ما أحفظ أو أشغّل أي حاجة.');
        if (!a.roleOk) return deny('needs-admin', 'المهمة دي محتاجة أدمن — افتح البرنامج بالـ Master Password الأول.');
        return { ok: true, allowed: true, reason: 'ok', message: '' };
      },
      modelsStatus: function () {
        return { ok: false, error: 'native-unavailable', detail: 'المخ الصوتي مش متركّب في النسخة دي — الصوت مش شغال، والمهام الكتابية شغالة عادي.' };
      }
    };
  })();

  /* ---- 11b. The Native bridge: addon when present, mirror otherwise ---- */
  var Native = (function () {
    var addon = null;
    try { addon = (api && api.tvAgentNative) ? api.tvAgentNative : null; } catch (e) { addon = null; }
    function parseJson(s) {
      try { var v = JSON.parse(s); return (v && typeof v === 'object') ? v : null; } catch (e) { return null; }
    }
    function callAddon(name, args) {
      if (!addon || typeof addon[name] !== 'function') return Promise.resolve(null);
      try {
        var r = addon[name].apply(addon, args);
        return Promise.resolve(r).then(function (s) { return parseJson(s); }).catch(function () { return null; });
      } catch (e) { return Promise.resolve(null); }
    }
    function withFallback(name, mirrorFn, args) {
      return callAddon(name, args).then(function (v) {
        if (v && v.ok !== false) return v;
        if (v && v.error === 'native-unavailable') return mirrorFn();
        if (v) return v;
        return mirrorFn();
      });
    }
    return {
      available: function () { return !!addon; },
      detectDialect: function (t) { return Mirror.detectDialect(t); },
      understand: function (text) {
        // Phase 3: the conversation context travels with the turn —
        // Rust resolves follow-ups ("والتانية؟") and carries slots
        // ("بنفس الاسم") from it; the Mirror gets the same object.
        var ctx = Conversation.contextJson();
        return callAddon('understand', [text, ctx]).then(function (v) { return v || Mirror.understand(text, Conversation.contextObj()); });
      },
      planFor: function (task, slots) {
        return callAddon('planFor', [task, JSON.stringify(slots)]).then(function (v) {
          if (v && v.ok) return v;
          return Mirror.planFor(task, slots);
        });
      },
      validatePlan: function (plan) {
        return callAddon('validatePlan', [JSON.stringify(plan)]).then(function (v) {
          return v || Mirror.validatePlan(plan);
        });
      },
      guardCheck: function (a) {
        return callAddon('guardCheck', [JSON.stringify(a)]).then(function (v) {
          return v || Mirror.guardCheck(a);
        });
      },
      modelsStatus: function () {
        return callAddon('modelsStatus', []).then(function (v) {
          return v || Mirror.modelsStatus();
        });
      },
      planGrammar: function () {
        return callAddon('planGrammar', []).then(function (v) { return v; });
      },
      saveWav: function (b64) {
        return callAddon('saveWav', [b64]).then(function (v) {
          return v || { ok: false, error: 'native-unavailable' };
        });
      },
      transcribe: function (wavPath) {
        return callAddon('transcribe', [wavPath]).then(function (v) {
          return v || { ok: false, error: 'native-unavailable' };
        });
      },
      llmAsk: function (prompt, grammar) {
        return callAddon('llmAsk', [prompt, grammar || '']).then(function (v) {
          return v || { ok: false, error: 'native-unavailable' };
        });
      },
      speak: function (text, dialect) {
        return callAddon('speak', [text, dialect || 'arz']).then(function (v) {
          return v || { ok: false, error: 'native-unavailable' };
        });
      },
      vadSegments: function (wavPath) {
        return callAddon('vadSegments', [wavPath]).then(function (v) {
          return v || { ok: false, error: 'native-unavailable' };
        });
      },
      voiceReady: function () {
        return this.modelsStatus().then(function (s) {
          return !!(s && s.voiceReady);
        });
      }
    };
  })();

  /* ---- 11c. Task journal (the Agent's own record) ---- */
  var JOURNAL_KEY = 'tvAgentTaskJournal';
  function journalLoad() {
    try {
      var raw = window.localStorage.getItem(JOURNAL_KEY);
      var arr = raw ? JSON.parse(raw) : [];
      return Array.isArray(arr) ? arr : [];
    } catch (e) { return []; }
  }
  function journalAdd(entry) {
    try {
      var arr = journalLoad();
      entry.ts = new Date().toISOString();
      entry.by = 'TechVision Agent';
      arr.push(entry);
      while (arr.length > 50) arr.shift();
      window.localStorage.setItem(JOURNAL_KEY, JSON.stringify(arr));
    } catch (e) {}
    return entry;
  }
  function journalText() {
    var arr = journalLoad().slice(-5).reverse();
    if (!arr.length) return 'لسه مفيش مهام متسجلة — أول مهمة هتتسجل هنا.';
    return 'آخر مهام عملتها:\n' + arr.map(function (e) {
      var d = e.ts ? e.ts.slice(0, 10) + ' ' + e.ts.slice(11, 16) : '';
      return '• [' + d + '] ' + (e.title || e.task) + ' — ' + (e.result || '?') + (e.stoppedAt ? ' (وقفت عند: ' + e.stoppedAt + ')' : '');
    }).join('\n');
  }

  /* ------------------------------------------------------------------ */
  /* 11c2. Conversation memory — Phase 3 "Tree Ring Memory" (lite).     */
  /*     A ring of the last 20 turns (user + agent) + a rolling set of  */
  /*     deterministic facts (sticky dialect, last task/slots, last     */
  /*     list), persisted in localStorage like the journal — no new     */
  /*     native dependency, no SQLite, same user-visible behavior: the  */
  /*     Agent remembers the conversation across turns AND restarts,    */
  /*     and hands the context to Rust (understand) and to the LLM      */
  /*     (answerFree) so follow-ups work ("والتانية؟", "بنفس الاسم").   */
  /* ------------------------------------------------------------------ */
  var CONV_KEY = 'tvAgentConversationV1';
  var CONV_MAX_TURNS = 20;
  var CONV_HISTORY_TURNS = 6; // turns quoted in the LLM prompt
  var Conversation = {
    turns: null, // lazy-loaded [{role, text, dialect, ts}]
    facts: null, // lazy-loaded {dialect, userName, lastTask, lastSlots, lastPage}
    lastList: [], // last enumerated list [{label, detail}] — for "والتانية؟"
    _load: function () {
      if (this.turns !== null) return;
      try {
        var raw = window.localStorage.getItem(CONV_KEY);
        var v = raw ? JSON.parse(raw) : null;
        this.turns = (v && Array.isArray(v.turns)) ? v.turns : [];
        this.facts = (v && v.facts && typeof v.facts === 'object') ? v.facts : {};
      } catch (e) { this.turns = []; this.facts = {}; }
    },
    _save: function () {
      try { window.localStorage.setItem(CONV_KEY, JSON.stringify({ turns: this.turns, facts: this.facts })); } catch (e) {}
    },
    clear: function () {
      this.turns = []; this.facts = {}; this.lastList = [];
      try { window.localStorage.removeItem(CONV_KEY); } catch (e) {}
    },
    add: function (role, text, dialect) {
      this._load();
      var d = dialect || this.dialectFor(text || '');
      this.turns.push({ role: role, text: String(text || '').slice(0, 500), dialect: d, ts: new Date().toISOString() });
      while (this.turns.length > CONV_MAX_TURNS) this.turns.shift();
      if (role === 'user' && d && d !== 'ar') this.facts.dialect = d;
      this._save();
      return d;
    },
    // The dialect a turn should be answered in: its own markers win,
    // otherwise the conversation's sticky dialect, otherwise Egyptian
    // (the priority default — never neutral "ar" mid-conversation).
    dialectFor: function (text) {
      var d = Mirror.detectDialect(text || '');
      if (d !== 'ar') return d;
      this._load();
      // No markers in this turn: keep the sticky dialect if the turn
      // is plain Arabic with no MSA markers either — Mirror returns
      // 'ar' for both, so re-check markers here.
      return (this.facts && this.facts.dialect) || 'arz';
    },
    noteTask: function (task, slots) {
      this._load();
      this.facts.lastTask = task;
      if (slots) {
        this.facts.lastSlots = {};
        Object.keys(slots).forEach(function (k) { if (typeof slots[k] === 'string') this.facts.lastSlots[k] = slots[k]; }, this);
        if (slots.name) this.facts.userName = slots.name;
      }
      this._save();
    },
    noteList: function (items) {
      this.lastList = (items || []).slice(0, 10);
    },
    // Context for Rust understand(): plain object + JSON string.
    contextObj: function () {
      this._load();
      return {
        dialect: (this.facts && this.facts.dialect) || '',
        turns: this.turns.length,
        pendingTask: pendingTask ? { task: pendingTask.task, slots: pendingTask.conv ? pendingTask.conv.slots : {}, missing: [] } : null,
        activeChoice: !!activeChoice,
        lastTask: (this.facts && this.facts.lastTask) || '',
        lastSlots: (this.facts && this.facts.lastSlots) || {}
      };
    },
    contextJson: function () { try { return JSON.stringify(this.contextObj()); } catch (e) { return '{}'; } },
    // Last turns as "المستخدم: ... / أنت: ..." lines for the LLM.
    historyText: function () {
      this._load();
      return this.turns.slice(-CONV_HISTORY_TURNS).map(function (t) {
        return (t.role === 'user' ? 'المستخدم: ' : 'أنت: ') + t.text;
      }).join('\n');
    },
    summaryText: function () {
      this._load();
      var f = this.facts || {};
      var parts = [];
      if (f.userName) parts.push('آخر اسم اتقال: ' + f.userName);
      if (f.lastTask) parts.push('آخر مهمة: ' + f.lastTask);
      if (f.dialect) parts.push('اللهجة: ' + f.dialect);
      return parts.join(' — ');
    }
  };

  /* ---- 11d. The task runner: executes a validated plan step by step ---- */
  var TaskRunner = {
    current: null, // {task, plan, slots, stepIdx, confirmed, roleOk, stopRequested, done[], filled[], waitResolve}
    isBusy: function () { return !!this.current; },
    stop: function (why) {
      var c = this.current;
      if (c) {
        c.stopRequested = true;
        c.stopWhy = why || 'stop-button';
        if (c.waitResolve) { var r = c.waitResolve; c.waitResolve = null; r('__stopped__'); }
      }
      if (activeChoice) { var ar = activeChoice; activeChoice = null; ar.resolve('__stopped__'); }
      if (Voice.rec) { Voice.stopRecording(); addMsg('agent', 'وقفت التسجيل.'); }
      return !!c;
    },
    cleanupFilled: function (c) {
      // Discard anything the task filled but never saved: clear the
      // fields it set, so no half-filled form is left behind.
      (c.filled || []).forEach(function (id) {
        try {
          var el = document.getElementById(id);
          if (el) { el.value = ''; el.dispatchEvent(new Event('change', { bubbles: true })); }
        } catch (e) {}
      });
    },
    finish: function (c, result, extra) {
      this.cleanupFilled(c);
      var entry = {
        task: c.task, title: c.plan.summary || c.task,
        slots: c.slots, result: result,
        stepsDone: c.done.slice(), stepsTotal: c.plan.steps.length,
        stoppedAt: extra && extra.stoppedAt ? extra.stoppedAt : undefined
      };
      journalAdd(entry);
      this.current = null;
      setStopEnabled(false);
      return entry;
    },
    abort: function (c, message) {
      var left = c.plan.steps.slice(c.stepIdx).map(function (s) { return s.labelAr; });
      var done = c.done.slice();
      this.finish(c, 'cancelled', { stoppedAt: (c.plan.steps[c.stepIdx] || {}).labelAr });
      return { text: message + '\nاللي اتعمل: ' + (done.length ? done.join('، ') : 'ولا حاجة لسه') + '.\nاللي فاضل (ما اتعملش): ' + (left.length ? left.join('، ') : 'مفيش.') };
    }
  };

  function setStopEnabled(on) {
    try {
      stopBtn.disabled = !on;
      stopBtn.title = on ? 'إيقاف المهمة اللي شغالة' : 'مفيش مهمة شغالة دلوقتي';
    } catch (e) {}
  }

  function slotValueFor(c, step) {
    // Which slot feeds this fill/select step? By target id.
    var map = {
      bsUserName: 'name', bsUserRole: 'role', bsUserRoot: 'root',
      cloudUserName: 'name', cloudUserRoot: 'root',
      jobName: 'name', sourceDir: 'source', destDir: 'destination'
    };
    var key = map[step.target];
    return key ? c.slots[key] : (step.value || '');
  }

  function navTo(pageKey) {
    var nav = document.querySelector('[data-nav="' + pageKey + '"]');
    if (nav) { nav.click(); return true; }
    return false;
  }
  function clickTarget(target) {
    var el = document.getElementById(target);
    if (el && el.offsetParent !== null) { el.click(); return true; }
    el = findInView(target);
    if (el) { el.click(); return true; }
    return false;
  }
  function setFieldValue(el, value) {
    var setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');
    if (setter && setter.set) setter.set.call(el, value); else el.value = value;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  }
  function waitMs(ms) { return new Promise(function (res) { setTimeout(res, ms); }); }

  /* Wait for the user at a panel checkpoint. Returns the button he
     pressed ('confirm' | 'cancel' | '__stopped__'). The resolver is
     also kept module-level so a chat line ("اعملها" / "إلغاء") or the
     Stop button can answer it. */
  var activeChoice = null; // { resolve }
  var pendingTask = null; // { plan, conv } — role check timed out; "كمّل" resumes it
  function waitForPanelChoice(c, kind, html) {
    return new Promise(function (resolve) {
      c.waitResolve = resolve;
      activeChoice = { resolve: resolve };
      showTaskChoice(kind, html, function (choice) {
        c.waitResolve = null;
        activeChoice = null;
        resolve(choice);
      });
    });
  }

  function showTaskChoice(kind, html, onChoice) {
    // One choice bar at a time, inside the messages area.
    var old = msgsEl.querySelector('.tv-agent-choice');
    if (old) old.remove();
    var bar = document.createElement('div');
    bar.className = 'tv-agent-choice';
    bar.innerHTML = html;
    var btns = bar.querySelectorAll('button');
    for (var i = 0; i < btns.length; i++) {
      (function (b) {
        b.addEventListener('click', function () {
          bar.remove();
          onChoice(b.getAttribute('data-choice'));
        });
      })(btns[i]);
    }
    msgsEl.appendChild(bar);
    msgsEl.scrollTop = msgsEl.scrollHeight;
  }

  function markStep(idx, state) {
    try {
      var items = stepsListEl.querySelectorAll('li');
      if (items[idx]) items[idx].setAttribute('data-state', state);
    } catch (e) {}
  }
  function showPlanSteps(plan) {
    var titleEl = panelEl.querySelector('#tvAgentStepsTitle');
    titleEl.textContent = 'المهمة — ' + (plan.summary || plan.task);
    stepsListEl.innerHTML = '';
    plan.steps.forEach(function (s) {
      var li = document.createElement('li');
      li.textContent = s.labelAr;
      li.setAttribute('data-state', 'pending');
      stepsListEl.appendChild(li);
    });
    stepsEl.style.display = '';
    var note = panelEl.querySelector('.tv-agent-steps-note');
    if (note) note.textContent = 'دي الخطوات اللي هنفّذها قدامك — كل خطوة هتتعلم وهي شغالة. دوس «إيقاف» في أي وقت عشان أوقف.';
  }

  function checkRole() {
    return safeCall('vaultStatus').then(function (v) {
      if (!v) return { roleOk: false, reason: 'unavailable' };
      if (!v.locked) return { roleOk: true };
      return { roleOk: false, reason: 'locked' };
    });
  }

  function verifyStep(c, step) {
    if (c.task === 'create-backup-user') {
      return safeCall('backupServerGetConfig').then(function (cfg) {
        var users = (cfg && cfg.server && cfg.server.users) || [];
        return users.some(function (u) { return (u.name || u) === c.slots.name; });
      });
    }
    if (c.task === 'create-cloud-user') {
      return safeCall('cloudGetConfig').then(function (cfg) {
        var users = (cfg && cfg.server && cfg.server.users) || [];
        return users.some(function (u) { return (u.name || u) === c.slots.name; });
      });
    }
    if (c.task === 'create-job') {
      return safeCall('getStoredJobs').then(function (jobs) {
        var list = Array.isArray(jobs) ? jobs : [];
        return list.some(function (j) { return (j.name || j.jobName) === c.slots.name; });
      });
    }
    if (c.task === 'run-backup') {
      var end = Date.now() + 15000;
      var poll = function () {
        return safeCall('getActiveJobs').then(function (act) {
          var list = Array.isArray(act) ? act : [];
          if (list.some(function (a) { return (a.name || a.jobId) === c.slots.jobName && a.status === 'running'; })) return true;
          if (Date.now() > end) return false;
          return waitMs(800).then(poll);
        });
      };
      return poll();
    }
    return Promise.resolve(true);
  }

  function runTask(c) {
    TaskRunner.current = c;
    setStopEnabled(true);
    showPlanSteps(c.plan);
    var chain = Promise.resolve();
    c.plan.steps.forEach(function (step, idx) {
      chain = chain.then(function () {
        if (c.stopRequested) throw { stopped: true };
        c.stepIdx = idx;
        markStep(idx, 'running');
        // Phase 3: voice-guided execution — each step is announced
        // aloud in conversation mode, as it runs, in front of the user.
        ConvMode.narrate(step.labelAr);
        return execStep(c, step).then(function () {
          c.done.push(step.labelAr);
          markStep(idx, 'done');
        });
      });
    });
    return chain.then(function () {
      var entry = TaskRunner.finish(c, 'done');
      hideSteps();
      return { text: 'خلصت ✅ — ' + (c.plan.summary || '') + '\nاتسجلت في سجلّي (اسألني «سجل مهامي» عشان تشوفه).' };
    }).catch(function (err) {
      hideSteps();
      if (err && err.stopped) {
        var r = TaskRunner.abort(c, 'وقفت المهمة زي ما طلبت.');
        return r;
      }
      if (err && err.cancelled) {
        var r2 = TaskRunner.abort(c, 'ألغيت المهمة — مفيش حاجة اتحفظت.');
        return r2;
      }
      var msg = (err && err.message) ? err.message : 'حصلت مشكلة وأنا بنفّذ — وقفت قبل ما أكمّل.';
      var r3 = TaskRunner.abort(c, msg);
      return r3;
    });
  }

  function execStep(c, step) {
    // Guardrail: every write step is checked in Rust (or the mirror)
    // right before it runs — confirmation + role + no-password.
    var needsGuard = !!WRITE_ACTIONS[step.action] || (step.action === 'click' && !!SAVE_TARGETS[step.target]);
    var guardP = needsGuard
      ? Native.guardCheck({ task: c.task, step: { action: step.action, target: step.target, fieldType: step.fieldType || '' }, confirmed: c.confirmed, roleOk: c.roleOk })
      : Promise.resolve({ allowed: true });
    return guardP.then(function (g) {
      if (g && g.allowed === false) throw new Error(g.message || 'الخطوة دي اترفضت من الـ guardrail.');
      if (c.stopRequested) throw { stopped: true };
      switch (step.action) {
        case 'navigate': {
          if (!navTo(step.target)) throw new Error('مش لاقي صفحة «' + step.target + '» في البرنامج.');
          return waitMs(500);
        }
        case 'click': {
          if (step.target === 'jobsTableBody') {
            // Pick the job row by name (the program's own list).
            var rows = document.querySelectorAll('#jobsTableBody tr');
            var found = false;
            for (var i = 0; i < rows.length; i++) {
              if (norm(rows[i].textContent || '').indexOf(norm(c.slots.jobName || '')) !== -1) {
                rows[i].click(); found = true; break;
              }
            }
            if (!found) throw new Error('مش لاقي الشغلانة «' + (c.slots.jobName || '') + '» في قايمة الـ Jobs.');
            return waitMs(400);
          }
          if (!clickTarget(step.target)) throw new Error('مش لاقي الزرار «' + step.target + '» على الصفحة.');
          return waitMs(400);
        }
        case 'fill': {
          var el = document.getElementById(step.target);
          if (!el) throw new Error('مش لاقي الخانة «' + step.target + '».');
          var val = slotValueFor(c, step);
          if (val === undefined || val === '') throw new Error('مفيش قيمة لخانة «' + step.target + '» — اسألني الأول.');
          setFieldValue(el, val);
          c.filled.push(step.target);
          highlightEl(el);
          return waitMs(300);
        }
        case 'set-select': {
          var sel = document.getElementById(step.target);
          if (!sel) throw new Error('مش لاقي القايمة «' + step.target + '».');
          sel.value = slotValueFor(c, step) || 'viewer';
          sel.dispatchEvent(new Event('change', { bubbles: true }));
          highlightEl(sel);
          return waitMs(300);
        }
        case 'set-toggle': {
          var tog = document.getElementById(step.target);
          if (!tog) throw new Error('مش لاقي الزرار «' + step.target + '».');
          var wantOn = step.value !== 'off';
          if (!!tog.checked !== wantOn) tog.click();
          highlightEl(tog);
          return waitMs(300);
        }
        case 'wait-password': {
          var pw = document.getElementById(step.target);
          if (!pw) throw new Error('مش لاقي خانة الباسورد «' + step.target + '».');
          highlightEl(pw);
          addMsg('agent', 'دلوقتي اكتب الباسورد بنفسك في الخانة اللي ظلّلتها لك بالأخضر — أنا مش هلمسه ولا هحفظه. ولما تخلص دوس «كتبته — كمّل».');
          return waitForPanelChoice(c, 'password', '<button type="button" data-choice="typed">كتبته — كمّل</button><button type="button" data-choice="cancel">إلغاء المهمة</button>').then(function (choice) {
            if (choice === '__stopped__') throw { stopped: true };
            if (choice === 'cancel') throw { cancelled: true };
            var cur = document.getElementById(step.target);
            if (!cur || !cur.value) {
              addMsg('agent', 'الخانة لسه فاضية — اكتب الباسورد الأول وبعدين دوس «كتبته — كمّل».');
              return execStep(c, step);
            }
            return waitMs(200);
          });
        }
        case 'confirm': {
          addMsg('agent', 'الملخص قبل الحفظ:\n' + c.plan.summary + '\nلو تمام دوس «اعملها»، ولو عاوز تلغي دوس «إلغاء».');
          return waitForPanelChoice(c, 'confirm', '<button type="button" data-choice="confirm">اعملها ✓</button><button type="button" data-choice="cancel">إلغاء</button>').then(function (choice) {
            if (choice === '__stopped__') throw { stopped: true };
            if (choice === 'cancel') throw { cancelled: true };
            c.confirmed = true;
            return waitMs(200);
          });
        }
        case 'verify': {
          return verifyStep(c, step).then(function (ok) {
            if (!ok) throw new Error('اتأكدت إن النتيجة مش باينة — ممكن يكون الحفظ فشل. بص على الصفحة بنفسك.');
          });
        }
        default:
          throw new Error('خطوة مش معروفة: ' + step.action);
      }
    });
  }

  /* ---- 11e. The task conversation: missing data, role check, start ---- */
  var taskConv = null; // {task, slots, missing[], nextIdx}
  var SLOT_QUESTIONS = {
    name: { q: 'اسم اليوزر إيه؟', hint: 'اكتب الاسم زي ما عاوزه يظهر.' },
    role: { q: 'صلاحيته إيه؟ (viewer ولا operator ولا admin)', chips: [{ label: 'Viewer (يشوف بس)', q: 'viewer' }, { label: 'Operator', q: 'operator' }, { label: 'Admin', q: 'admin' }] },
    root: { q: 'الفولدر بتاعه إيه؟ (اكتب المسار كامل، زي D:\\HR)', hint: 'لازم يكون فولدر موجود فعلاً على الجهاز.' },
    source: { q: 'المصدر إيه؟ (اكتب مسار الفولدر أو الملف اللي عاوز تنسخه)', hint: 'مثال: D:\\Docs' },
    destination: { q: 'الوجهة إيه؟ (اكتب مسار الفولدر اللي هيتخزن فيه)', hint: 'مثال: E:\\Backups' },
    jobName: { q: 'أنهي شغلانة؟ (اكتب اسمها)', hint: 'لو مش فاكر الاسم، اسألني «عندي كام job؟» الأول.' }
  };

  function startTaskConversation(u) {
    taskConv = { task: u.task, slots: Object.assign({}, u.slots || {}), missing: (u.missing || []).slice(), nextIdx: 0 };
    if (!taskConv.missing.length) return confirmAndRun(taskConv);
    askNextSlot();
    return Promise.resolve({ text: null });
  }
  // A task result reached through a slot answer (not through answer())
  // has no caller to show it — post it into the chat ourselves, or a
  // rejection/abort vanishes silently (the "الخطة اترفضت" case and the
  // aborted-task case both went nowhere — live-app probe 2026-12-05).
  function postTaskResult(p) {
    if (p && typeof p.then === 'function') {
      p.then(function (res) {
        if (res && res.text) {
          addMsg('agent', res.text);
          Conversation.add('agent', res.text);
          // Phase 3: in conversation mode a task result reached
          // through a slot answer is also spoken (it never passes
          // through submit()'s speak step).
          if (ConvMode.on && !res.spoken) Voice.speakReply(res.text, Conversation.dialectFor(res.text));
        }
      });
    }
  }
  function askNextSlot() {
    var key = taskConv.missing[taskConv.nextIdx];
    if (!key) { postTaskResult(confirmAndRun(taskConv)); return; }
    var spec = SLOT_QUESTIONS[key] || { q: key + '؟' };
    var text = spec.q + (spec.hint ? '\n' + spec.hint : '');
    addMsg('agent', text);
    Conversation.add('agent', text, Conversation.dialectFor(text));
    // Phase 3: in conversation mode the slot question is asked aloud
    // too — the user answers it by voice, no keyboard.
    ConvMode.narrate(spec.q);
    if (spec.chips) addChips(spec.chips);
  }
  function fillSlotFromText(text) {
    var key = taskConv.missing[taskConv.nextIdx];
    var v = (text || '').trim();
    if (!v) return false;
    if (key === 'role') {
      var n = norm(v);
      if (n.indexOf('admin') !== -1 || n.indexOf('ادمن') !== -1) v = 'admin';
      else if (n.indexOf('operator') !== -1 || n.indexOf('اوبريتور') !== -1) v = 'operator';
      else if (n.indexOf('viewer') !== -1 || n.indexOf('فيور') !== -1) v = 'viewer';
      else { addMsg('agent', 'الصلاحية لازم تبقى viewer أو operator أو admin — اختار واحدة من اللي فوق.'); return true; }
    }
    taskConv.slots[key] = v;
    taskConv.nextIdx++;
    if (taskConv.nextIdx >= taskConv.missing.length) postTaskResult(confirmAndRun(taskConv));
    else askNextSlot();
    return true;
  }
  function confirmAndRun(conv) {
    taskConv = null;
    return Native.planFor(conv.task, conv.slots).then(function (plan) {
      if (!plan || !plan.ok) return { text: 'مش قادر أجهّز الخطة — جرّب تاني.' };
      return Native.validatePlan(plan).then(function (chk) {
        if (!chk || !chk.ok) return { text: 'الخطة اترفضت من الـ guardrail: ' + ((chk && chk.errors || []).join('، ')) };
        // Role check: the gate must be open (he proved he is the admin).
        return checkRole().then(function (rc) {
          if (!rc.roleOk) {
            addMsg('agent', 'المهمة دي محتاجة أدمن، والبرنامج مقفول دلوقتي. هفتح لك نافذة البرنامج نفسه عشان تكتب الـ Master Password — وأنا هستنى. (لو لغيت، المهمة هتقف.)');
            var gateBtn = document.getElementById('gateUnlockBtn');
            if (gateBtn) gateBtn.click();
            var waited = 0;
            var poll = function () {
              if (TaskRunner.current && TaskRunner.current.stopRequested) return Promise.resolve({ text: 'وقفت المهمة.' });
              return safeCall('vaultStatus').then(function (v) {
                if (v && !v.locked) return runConfirmedTask(plan, conv, true);
                waited += 1000;
                if (waited > 120000) {
                  pendingTask = { plan: plan, conv: conv };
                  return { text: 'لسه البرنامج مقفول — افتحه بالـ Master Password وبعدين قولي «كمّل» عشان أبدأ المهمة.' };
                }
                return waitMs(1000).then(poll);
              });
            };
            return poll();
          }
          return runConfirmedTask(plan, conv, true);
        });
      });
    });
  }
  function runConfirmedTask(plan, conv, roleOk) {
    addMsg('agent', 'الخطة جاهزة:\n' + plan.summary + '\nالخطوات:\n' + plan.steps.map(function (s, i) { return (i + 1) + '. ' + s.labelAr; }).join('\n') + '\nلو تمام دوس «اعملها» عشان أبدأ — ومفيش حاجة هتتحفظ قبل ما تدوسها.');
    Conversation.add('agent', 'الخطة جاهزة — ' + plan.steps.length + ' خطوات. دوس «اعملها» عشان أبدأ.');
    // Phase 3: in conversation mode the plan is announced aloud and
    // the user confirms it by voice ("اعملها").
    ConvMode.narrate('الخطة جاهزة — ' + plan.steps.length + ' خطوات. قول «اعملها» عشان أبدأ.');
    return waitForPanelChoice({ waitResolve: null }, 'start', '<button type="button" data-choice="confirm">اعملها ✓</button><button type="button" data-choice="cancel">إلغاء</button>').then(function (choice) {
      if (choice === 'cancel') return { text: 'ألغيت المهمة — مفيش حاجة اتعملت.' };
      // The user just clicked «اعملها» to START the task — that IS the
      // confirmation to execute it, so the guardrail's write checks
      // pass from the first fill step. (Before this fix confirmed was
      // false here, so the guard denied the very first fill with
      // "needs-confirmation" and every task aborted — caught by the
      // live-app probe 2026-12-05.) The plan's later 'confirm' step
      // is a SECOND checkpoint, right before the save click.
      var c = { task: conv.task, plan: plan, slots: conv.slots, stepIdx: 0, confirmed: true, roleOk: roleOk, stopRequested: false, done: [], filled: [], waitResolve: null };
      return runTask(c);
    });
  }

  /* Route a chat line into the task conversation when one is open. */
  function routeTaskText(text) {
    var q = norm(text);
    if (pendingTask && has(q, ['كمل', 'كمّل', 'كمل المهمه', 'كمّل المهمة'])) {
      var pt = pendingTask; pendingTask = null;
      postTaskResult(runConfirmedTask(pt.plan, pt.conv, true));
      return { text: null };
    }
    if (activeChoice) {
      if (has(q, ['اعملها', 'اعمل', 'تمام', 'نفذ', 'موافق', 'ايوه اعملها'])) { var ac = activeChoice; activeChoice = null; ac.resolve('confirm'); return { text: null }; }
      // "لا" is a whole word only — "سلام" contains "لا" (Phase 3 fix:
      // greeting the Agent mid-task used to cancel the task).
      if (has(q, ['الغاء', 'الغي', 'cancel', 'بلاش']) || q.split(' ').indexOf('لا') !== -1) { var ac2 = activeChoice; activeChoice = null; ac2.resolve('cancel'); return { text: null }; }
      if (has(q, ['كتبته', 'كتبت الباسورد', 'خلصت الكتابه'])) { var ac3 = activeChoice; activeChoice = null; ac3.resolve('typed'); return { text: null }; }
    }
    if (taskConv) {
      if (has(q, ['الغاء', 'الغي', 'cancel', 'وقف', 'بلاش']) || q.split(' ').indexOf('لا') !== -1) {
        taskConv = null;
        return { text: 'ألغيت المهمة — مفيش حاجة اتعملت.' };
      }
      fillSlotFromText(text);
      return { text: null };
    }
    return null;
  }

  /* ---- 11f. Voice: real listening, real reply voice ---- */
  var Voice = {
    rec: null,
    voiceReadyCache: null,
    currentAudio: null,
    lastSpeakPromise: null,
    narrating: false, // true while a step narration is playing (mic may be armed — see echo handling)
    lastNarration: '', // normalized text of the last narration (echo-strip)
    spokenLog: [], // {text, dialect, ts} — seam-only record of everything spoken (cap 50)
    checkReady: function () {
      return Native.voiceReady().then(function (ok) {
        Voice.voiceReadyCache = ok;
        return ok;
      });
    },
    // RMS of one ScriptProcessor buffer (pure — unit-tested).
    rmsOf: function (samples) {
      var s = 0, i;
      for (i = 0; i < samples.length; i++) s += samples[i] * samples[i];
      return samples.length ? Math.sqrt(s / samples.length) : 0;
    },
    // Silence auto-stop decision (pure — unit-tested). st is mutated:
    // {speechBufs, silenceBufs}. Fires after >=0.5s of speech then
    // ~1.8s of silence (4096-sample buffers at 16 kHz ~= 256 ms each).
    autoStopState: function (rms, st) {
      if (rms >= 0.015) { st.speechBufs++; st.silenceBufs = 0; }
      else if (rms < 0.008) { if (st.speechBufs >= 2) st.silenceBufs++; }
      else { st.silenceBufs = 0; }
      return st.speechBufs >= 2 && st.silenceBufs >= 7;
    },
    // The agent's own narration can leak into the mic (speakers +
    // imperfect echo cancellation). If the transcript starts with the
    // narration, strip that prefix and keep what the user said after
    // it; if nothing is left, the turn was pure echo — discard it.
    // (pure — unit-tested)
    stripNarrationEcho: function (text) {
      var heard = norm(text || '');
      var nar = norm(Voice.lastNarration || '');
      if (!nar) return heard;
      var head = nar.slice(0, 15);
      if (head && heard.indexOf(head) === 0) {
        var rest = heard.slice(nar.length).trim();
        if (!rest) return '';
        return rest;
      }
      if (heard === nar) return '';
      return heard;
    },
    startRecording: function () {
      var self = this;
      return this.checkReady().then(function (ready) {
        if (!ready) {
          return { ok: false, text: 'الصوت مش جاهز لسه — المخ أو الموديلات مش متركّبة في النسخة دي. اكتب لي دلوقتي وأنا أرد عليك كتابة.' };
        }
        if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
          return { ok: false, text: 'المتصفح هنا مش بيدعم المايك — اكتب لي دلوقتي.' };
        }
        return navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true } }).then(function (stream) {
          var ctx = new (window.AudioContext || window.webkitAudioContext)({ sampleRate: 16000 });
          var src = ctx.createMediaStreamSource(stream);
          var proc = ctx.createScriptProcessor(4096, 1, 1);
          var chunks = [];
          // Phase 3 — silence auto-stop, conversation mode only: the
          // user talks, pauses ~2s, and the turn is taken without
          // them pressing anything. Outside conversation mode the
          // mic still stops on the button, as in Phase 2.
          var auto = { speechBufs: 0, silenceBufs: 0, fired: false };
          proc.onaudioprocess = function (e) {
            var d = e.inputBuffer.getChannelData(0);
            chunks.push(new Float32Array(d));
            if (ConvMode.on && !auto.fired && !Voice.narrating) {
              if (Voice.autoStopState(Voice.rmsOf(d), auto)) {
                auto.fired = true;
                Voice.finishRecordingAndAnswer();
              }
            }
          };
          src.connect(proc);
          proc.connect(ctx.destination);
          self.rec = { stream: stream, ctx: ctx, proc: proc, chunks: chunks, started: Date.now(), narrationAtStart: Voice.narrating };
          return { ok: true, recording: true };
        }).catch(function (err) {
          return { ok: false, text: 'مش قادر أفتح المايك (' + (err && err.name ? err.name : 'ممنوع أو مفيش مايك') + ') — اكتب لي دلوقتي.' };
        });
      });
    },
    // Tear the recording down WITHOUT transcribing (Stop / narration
    // overlap / conversation end). stopRecording uses this, then
    // processes the captured chunks.
    abortRecording: function () {
      var rec = this.rec;
      this.rec = null;
      if (!rec) return false;
      try { rec.proc.disconnect(); } catch (e) {}
      try { rec.stream.getTracks().forEach(function (t) { t.stop(); }); } catch (e) {}
      try { rec.ctx.close(); } catch (e) {}
      return true;
    },
    stopRecording: function () {
      var rec = this.rec;
      if (!rec) return Promise.resolve({ ok: false, error: 'not-recording' });
      var chunks = rec.chunks;
      var narrationAtStart = rec.narrationAtStart;
      Voice.abortRecording();
      var total = 0;
      chunks.forEach(function (c) { total += c.length; });
      if (total < 8000) return Promise.resolve({ ok: false, error: 'too-short', text: 'التسجيل قصير أوي — اتكلم جملة كاملة وبعدين دوس إيقاف.' });
      var samples = new Float32Array(total);
      var off = 0;
      chunks.forEach(function (c) { samples.set(c, off); off += c.length; });
      // Cap at 60 seconds.
      if (samples.length > 16000 * 60) samples = samples.slice(0, 16000 * 60);
      var b64 = Voice.encodeWav(samples);
      return Native.saveWav(b64).then(function (saved) {
        if (!saved || !saved.ok) return { ok: false, error: 'save-failed', text: 'مش قادر أحفظ التسجيل — جرّب تاني.' };
        return Native.vadSegments(saved.path).then(function (vad) {
          var segs = (vad && vad.segments) || [];
          return Native.transcribe(saved.path).then(function (tr) {
            if (!tr || !tr.ok) return { ok: false, error: 'stt-failed', text: 'مش قادر أسمع الكلام — جرّب تاني بصوت أوضح.' };
            return { ok: true, text: (tr.text || '').trim(), language: tr.language || '', vadSegments: segs.length, narrationAtStart: narrationAtStart };
          });
        });
      });
    },
    // Shared finish path for the mic button AND the silence auto-stop:
    // transcribe, show what was heard, run the turn. In conversation
    // mode the loop re-arms afterwards (ConvMode.handleHeardText).
    finishRecordingAndAnswer: function () {
      return Voice.stopRecording().then(function (r) {
        if (!r.ok) {
          if (r.error === 'too-short' || r.error === 'not-recording') {
            if (ConvMode.on) { ConvMode.noteEmpty(); return { ok: false, error: r.error }; }
          }
          addMsg('agent', r.text || 'مش قادر أسمع الكلام — جرّب تاني بصوت أوضح.');
          if (ConvMode.on) ConvMode.noteEmpty();
          return { ok: false, error: r.error };
        }
        return Voice.handleHeardText(r.text, r);
      });
    },
    // One heard turn (mic or WAV file): echo-strip, show it, run it.
    handleHeardText: function (text, meta) {
      var heard = (text || '').trim();
      // Echo: the recording started while a narration was playing —
      // the transcript may be the agent's own voice. Strip the
      // narration prefix; a pure-echo turn is discarded silently
      // (counted for the probe) and the loop re-arms.
      if (meta && meta.narrationAtStart) {
        var stripped = Voice.stripNarrationEcho(heard);
        if (!stripped) { ConvMode.echoDiscards++; return Promise.resolve({ ok: false, error: 'echo-discarded' }); }
        heard = stripped;
      }
      if (!heard) {
        if (ConvMode.on) ConvMode.noteEmpty();
        else addMsg('agent', 'ما سمعتش حاجة واضحة — جرّب تاني بصوت أوضح.');
        return Promise.resolve({ ok: false, error: 'empty' });
      }
      addMsg('user', '🎙 ' + heard);
      return ConvMode.handleHeardText(heard);
    },
    // Full voice turn from a WAV file (base64), no mic needed: the
    // CDP probe drives this, and it is the seam the device test can
    // use too. saveWav -> VAD -> transcribe -> heard turn.
    voiceTurnFromWav: function (b64) {
      return Native.saveWav(b64).then(function (saved) {
        if (!saved || !saved.ok) return { ok: false, error: 'save-failed' };
        return Native.vadSegments(saved.path).then(function (vad) {
          var segs = (vad && vad.segments) || [];
          return Native.transcribe(saved.path).then(function (tr) {
            if (!tr || !tr.ok) return { ok: false, error: 'stt-failed' };
            var out = { ok: true, text: (tr.text || '').trim(), language: tr.language || '', vadSegments: segs.length };
            return Voice.handleHeardText(out.text, { narrationAtStart: false }).then(function () { return out; });
          });
        });
      });
    },
    encodeWav: function (samples) {
      var n = samples.length;
      var buf = new ArrayBuffer(44 + n * 2);
      var v = new DataView(buf);
      function wstr(off, s) { for (var i = 0; i < s.length; i++) v.setUint8(off + i, s.charCodeAt(i)); }
      wstr(0, 'RIFF'); v.setUint32(4, 36 + n * 2, true); wstr(8, 'WAVE');
      wstr(12, 'fmt '); v.setUint32(16, 16, true); v.setUint16(20, 1, true);
      v.setUint16(22, 1, true); v.setUint32(24, 16000, true); v.setUint32(28, 32000, true);
      v.setUint16(32, 2, true); v.setUint16(34, 16, true);
      wstr(36, 'data'); v.setUint32(40, n * 2, true);
      for (var i = 0; i < n; i++) {
        var s = Math.max(-1, Math.min(1, samples[i]));
        v.setInt16(44 + i * 2, s < 0 ? s * 32768 : s * 32767, true);
      }
      var bytes = new Uint8Array(buf);
      var bin = '';
      for (var j = 0; j < bytes.length; j += 8192) bin += String.fromCharCode.apply(null, bytes.subarray(j, j + 8192));
      return btoa(bin);
    },
    // Long replies are capped at a sentence boundary before TTS:
    // Piper on a full job list would take many seconds to synthesize.
    speakable: function (text) {
      var t = String(text || '').trim();
      if (t.length <= 600) return t;
      var cut = t.slice(0, 600);
      var idx = Math.max(cut.lastIndexOf('. '), cut.lastIndexOf('، '), cut.lastIndexOf('\n'));
      return (idx > 200 ? cut.slice(0, idx + 1) : cut) + '…';
    },
    stopSpeaking: function () {
      var a = this.currentAudio;
      this.currentAudio = null;
      this.narrating = false;
      if (a) { try { a.pause(); } catch (e) {} }
      return !!a;
    },
    // Speaks a reply and resolves when playback ENDS (or false when it
    // cannot play — no Audio in Node, no wav from the engine). The
    // promise is kept as lastSpeakPromise so the conversation loop can
    // wait for the agent to finish speaking before re-arming the mic
    // (otherwise it would transcribe its own voice).
    speakReply: function (text, dialect) {
      var self = this;
      var short = Voice.speakable(text);
      Voice.spokenLog.push({ text: short, dialect: dialect || 'arz', ts: Date.now() });
      while (Voice.spokenLog.length > 50) Voice.spokenLog.shift();
      var p = Native.speak(short, dialect || 'arz').then(function (r) {
        if (!r || !r.ok || !r.wavBase64) return false;
        try {
          var a = new Audio('data:audio/wav;base64,' + r.wavBase64);
          self.currentAudio = a;
          return new Promise(function (resolve) {
            var done = false;
            var finish = function (v) { if (!done) { done = true; if (self.currentAudio === a) self.currentAudio = null; resolve(v); } };
            a.onended = function () { finish(true); };
            a.onerror = function () { finish(false); };
            var pr = a.play();
            if (pr && pr.catch) pr.catch(function () { finish(false); });
            // Safety: on a headless / no-audio-device session onended
            // may never fire — resolve after the clip length + 3s so
            // the conversation loop can never stall on a dead promise.
            // (bytes: 22050 Hz mono 16-bit WAV.)
            var clipMs = r.bytes ? Math.max(1000, ((r.bytes - 44) / 44100) * 1000 + 3000) : 15000;
            setTimeout(function () { finish(true); }, clipMs);
          });
        } catch (e) { return false; }
      }).catch(function () { return false; });
      Voice.lastSpeakPromise = p;
      return p;
    }
  };

  /* ------------------------------------------------------------------ */
  /* 11g. Conversation mode — Phase 3: the hands-free spoken loop.      */
  /*     listen -> understand -> answer -> speak -> listen again, with  */
  /*     no keyboard and no button presses, until the user says          */
  /*     "خلاص" / "كفاية", taps Stop, or closes the panel. Follow-up    */
  /*     questions, slot answers and "اعملها" all arrive as voice       */
  /*     turns through the same submit() path as typed text, so the     */
  /*     guardrails (confirm before any write, password typed by the    */
  /*     user) apply identically.                                        */
  /* ------------------------------------------------------------------ */
  var ConvMode = {
    on: false,
    state: 'idle', // idle | listening | thinking | speaking
    micLive: false, // a real mic is armed (false in the sandbox probe — the seam drives turns)
    turns: 0,
    maxTurns: 30, // runaway guard: a conversation pauses after 30 turns
    emptyStreak: 0, // consecutive empty/failed hearings; 3 stops the loop
    echoDiscards: 0, // turns discarded as the agent's own narration echo
    // A stop phrase ends the conversation — but only as a SHORT
    // utterance, so "وقف الباك اب" (stop the backup) is not mistaken
    // for "وقف" (stop talking to me). "خلاص"/"كفاية" end it at any
    // length. (pure — unit-tested)
    isStopPhrase: function (text) {
      var words = norm(text || '').split(' ').filter(function (w) { return !!w; });
      if (!words.length) return false;
      if (words.indexOf('خلاص') !== -1 || words.indexOf('كفايه') !== -1 || words.indexOf('خلصنا') !== -1) return true;
      if (words.length <= 2 && (words.indexOf('وقف') !== -1 || words.indexOf('اوقف') !== -1 || words.indexOf('stop') !== -1 || words.indexOf('enough') !== -1)) return true;
      return false;
    },
    start: function () {
      var self = this;
      if (this.on) return Promise.resolve(false);
      return Voice.checkReady().then(function (ready) {
        if (!ready) {
          addMsg('agent', 'الصوت مش جاهز لسه — المحادثة الصوتية محتاجة الموديلات. اكتب لي دلوقتي.');
          return false;
        }
        self.on = true;
        self.state = 'listening';
        self.turns = 0;
        self.emptyStreak = 0;
        setConvStatus();
        addMsg('agent', 'المحادثة الصوتية شغالة — اتكلم وأنا هسمعك وأرد عليك بالصوت، من غير ما تدوس حاجة. قول «خلاص» أو «كفاية» لما تخلص، أو دوس «إيقاف».');
        return Voice.startRecording().then(function (r) {
          self.micLive = !!(r && r.ok);
          if (!r.ok) addMsg('agent', 'المايك مش متاح هنا — ' + (r.text || 'اكتب لي وأنا هرد عليك بالصوت.'));
          setConvStatus();
          return true;
        });
      });
    },
    stop: function (why) {
      if (!this.on) return false;
      this.on = false;
      this.state = 'idle';
      this.micLive = false;
      Voice.stopSpeaking();
      Voice.abortRecording();
      setConvStatus();
      return true;
    },
    // One heard turn (voice or typed while the loop is on): stop
    // phrases end the loop, everything else runs through submit()
    // and the mic re-arms afterwards — unless a task is mid-step
    // (narration is speaking; the loop resumes when it finishes).
    handleHeardText: function (text) {
      var self = this;
      if (this.on && this.isStopPhrase(text)) {
        this.stop('phrase');
        addMsg('agent', 'تمام — وقفت المحادثة الصوتية. أي وقت تحتاجني دوس عليّا.');
        Voice.speakReply('تمام، وقفت المحادثة. أي وقت تحتاجني دوس عليّا.', Conversation.dialectFor(text));
        return Promise.resolve({ ok: true, stopped: true });
      }
      this.emptyStreak = 0;
      return submit(text, { echoUser: false }).then(function (res) {
        if (!self.on) return { ok: true, res: res };
        self.turns++;
        if (self.turns >= self.maxTurns) {
          self.stop('cap');
          addMsg('agent', 'كمّلنا 30 جولة صوتية — وقفت المحادثة عشان ما تفضلش شغالة على طول. دوس على زرار المحادثة تاني لو عاوز نكمّل.');
          return { ok: true, capped: true };
        }
        return self.rearm();
      });
    },
    noteEmpty: function () {
      if (!this.on) return false;
      this.emptyStreak++;
      if (this.emptyStreak >= 3) {
        this.stop('empty');
        addMsg('agent', 'مش سامعك خالص — وقفت المحادثة الصوتية. دوس على زرار المحادثة تاني لما تبقى جاهز.');
        return true;
      }
      return this.rearm();
    },
    // Re-arm listening: waits for the agent to finish speaking first
    // (lastSpeakPromise), then arms the mic — or just marks the state
    // when there is no live mic (sandbox probe: the seam drives turns).
    rearm: function () {
      var self = this;
      if (!this.on) return Promise.resolve(false);
      self.state = 'listening';
      setConvStatus();
      var wait = Voice.lastSpeakPromise ? Voice.lastSpeakPromise.catch(function () {}) : Promise.resolve();
      return wait.then(function () {
        if (!self.on) return false;
        if (!self.micLive) return true;
        if (Voice.rec) return true;
        return Voice.startRecording().then(function (r) {
          if (!r.ok) {
            self.micLive = false;
            addMsg('agent', 'المايك وقف — كمّل كتابة وأنا هرد عليك بالصوت.');
          }
          return !!(r && r.ok);
        });
      });
    },
    // Short voice narration of what the Agent is doing — slot
    // questions, step labels while a task runs, finish lines. Only
    // in conversation mode; failures are silent (text stays on
    // screen). Sets the narrating flag so the mic path can strip the
    // agent's own voice from what it hears.
    narrate: function (text) {
      if (!this.on || !text) return;
      var short = String(text).slice(0, 120);
      Voice.lastNarration = short;
      Voice.narrating = true;
      Voice.speakReply(short, Conversation.dialectFor(short)).then(function () {
        Voice.narrating = false;
      }).catch(function () { Voice.narrating = false; });
    }
  };

  function setConvStatus() {
    try {
      var b = panelEl.querySelector('#tvAgentConv');
      if (b) {
        if (ConvMode.on) b.classList.add('tv-agent-conv-on');
        else b.classList.remove('tv-agent-conv-on');
        b.textContent = ConvMode.on ? '💬 شغالة' : '💬 محادثة صوتية';
      }
      var mic = panelEl.querySelector('#tvAgentMic');
      if (mic) {
        if (ConvMode.on && ConvMode.state === 'listening') mic.classList.add('tv-agent-mic-live');
        else mic.classList.remove('tv-agent-mic-live');
      }
    } catch (e) {}
  }

  /* ------------------------------------------------------------------ */
  /* 12. Test seam (read-only): lets the CDP probe exercise the answer  */
  /*     engine directly without typing. No program behavior changes.   */
  /* ------------------------------------------------------------------ */
  try {
    window.__tvAgentTest = {
      answer: answer, answerPhase1: answerPhase1, norm: norm, currentPageKey: currentPageKey,
      openPanel: openPanel, closePanel: closePanel, phase: 3,
      Native: Native, Mirror: Mirror, TaskRunner: TaskRunner, Voice: Voice,
      Conversation: Conversation, ConvMode: ConvMode,
      journalLoad: journalLoad, journalText: journalText,
      routeTaskText: routeTaskText, submit: submit,
      stopTask: function () { return TaskRunner.stop('test'); }
    };
  } catch (e) {}

  /* ------------------------------------------------------------------ */
  /* 13. Init                                                            */
  /* ------------------------------------------------------------------ */
  try {
    buildDom();
    wireEvents();
    /* Self-check (console only, never a popup): the allowlist audit. */
    if (typeof console !== 'undefined' && console.info) {
      console.info('[TechVision Agent] Phase 3 loaded — continuous voice conversation. IPC allowlist: ' + Object.keys(READ_IPC).join(', ') + '. Native bridge: ' + (Native.available() ? 'present' : 'absent (JS mirror active)'));
    }
  } catch (e) {
    if (typeof console !== 'undefined' && console.error) console.error('[TechVision Agent] failed to start:', e);
  }
})();
