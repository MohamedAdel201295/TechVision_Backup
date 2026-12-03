/* ==========================================================================
   TechVision Backup — dashboard renderer (index.html)
   Stack: Electron + Node.js + plain JavaScript ONLY. No Java, no Python,
   no C# / .NET / WPF. No require() here — all native calls go through
   window.electronAPI, exposed by preload.js via contextBridge.
   Every field access is guarded: a malformed job entry can never crash
   the history list. Missing values render as "—", never as undefined.
   ========================================================================== */
(function () {
  'use strict';

  var api = (typeof window !== 'undefined' && window.electronAPI) ? window.electronAPI : null;

  /* ---------- small helpers ---------- */
  function $(id) { return document.getElementById(id); }
  function safeStr(v, fallback) { return (v === null || v === undefined || v === '') ? (fallback || '—') : String(v); }
  function safeNum(v, fallback) { var n = Number(v); return Number.isFinite(n) ? n : (fallback || 0); }
  function escapeHtml(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function formatBytes(bytes) {
    var n = safeNum(bytes, 0);
    if (n <= 0) return '0 B';
    var units = ['B', 'KB', 'MB', 'GB', 'TB'];
    var i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
    var v = n / Math.pow(1024, i);
    return (v >= 100 ? Math.round(v) : v.toFixed(1)) + ' ' + units[i];
  }
  function formatDuration(sec) {
    var n = safeNum(sec, 0);
    if (!n) return '0.0s';
    if (n < 60) return n.toFixed(1) + 's';
    var m = Math.floor(n / 60);
    return m + 'm ' + Math.round(n % 60) + 's';
  }
  function formatDate(v) {
    if (!v) return '—';
    var d = v instanceof Date ? v : new Date(v);
    if (isNaN(d.getTime())) return safeStr(v);
    var p = function (x) { return String(x).padStart(2, '0'); };
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
  }
  function normJob(raw) {
    raw = (raw && typeof raw === 'object') ? raw : {};
    var name = safeStr(raw.name || raw.jobName || raw.id, 'Unnamed job');
    var type = safeStr(raw.type, 'FULL').toUpperCase();
    if (type !== 'FULL' && type !== 'INCREMENTAL' && type !== 'TEMPLATE') type = 'FULL';
    var status = safeStr(raw.status, 'PENDING').toUpperCase();
    if (['COMPLETED', 'RUNNING', 'PENDING', 'FAILED', 'CANCELLED', 'TEMPLATE'].indexOf(status) === -1) status = 'PENDING';
    var job = {
      id: raw.id || raw.jobId || '',
      name: name,
      type: type,
      status: status,
      source: raw.source || raw.sourceDirectory || raw.sourceDir || '',
      destination: raw.destination || raw.destinationDirectory || raw.dest || raw.output || '',
      files: safeNum(raw.files ?? raw.fileCount ?? raw.totalFiles, 0),
      size: safeNum(raw.size ?? raw.totalSize ?? raw.sizeBytes, 0),
      duration: safeNum(raw.duration ?? raw.durationSeconds ?? raw.elapsed, 0),
      timestamp: raw.timestamp || raw.lastRun || raw.date || raw.createdAt || '',
      schedule: raw.schedule || null,
      compression: raw.compression || (raw.compress === false ? 'none' : 'standard'),
      runs: Array.isArray(raw.runs) ? raw.runs : [],
      runCount: raw.runCount ?? (Array.isArray(raw.runs) ? raw.runs.length : 0),
      raw: raw
    };
    if (job.runs && job.runs.length) {
      var last = job.runs[job.runs.length - 1];
      job.status = (last.status || job.status || 'PENDING').toUpperCase();
      job.files = safeNum(last.files, job.files);
      job.size = safeNum(last.size, job.size);
      job.duration = safeNum(last.duration, job.duration);
      job.timestamp = last.timestamp || job.timestamp;
    }
    return job;
  }

  /* ---------- state ---------- */
  var jobs = [];
  var currentJob = null;
  var settings = {};
  var currentLogTab = 'today';
  var logsTimer = null;
  var fullLogLines = [];
  // Signatures of what the Logs view currently shows. The 10s
  // auto-refresh re-renders the same data most of the time — when the
  // signature matches, the DOM is left completely alone so the view
  // never flashes. (Same pattern as the Cloud file-list poller.)
  var lastLogsSig = '';
  var lastFullLogSig = '';

  /* ---------- toasts (never alert()) ---------- */
  function toast(title, message, kind) {
    var box = $('toasts');
    if (!box) return;
    var el = document.createElement('div');
    el.className = 'toast ' + (kind || '');
    el.innerHTML = '<div><b></b><span></span></div>';
    el.querySelector('b').textContent = title;
    el.querySelector('span').textContent = message || '';
    box.appendChild(el);
    setTimeout(function () {
      el.classList.add('leaving');
      setTimeout(function () { if (el.parentNode) el.parentNode.removeChild(el); }, 260);
    }, 4200);
  }

  /* ---------- theme: real CSS variables, persisted ---------- */
  function applyTheme(theme) {
    var t = theme === 'light' ? 'light' : 'dark';
    document.body.setAttribute('data-theme', t);
    var toggle = $('themeToggle');
    if (toggle) toggle.textContent = t === 'light' ? '☀️' : '🌙';
    var lightBox = $('settingLightTheme');
    if (lightBox) lightBox.checked = (t === 'light');
  }
  /* Vault-gate theme (2026-12-01): apply the saved theme BEFORE the
     gate shows, from the theme-only channel — settings-get returns
     dark defaults while the gate is locked, so loadSettings() alone
     can never theme the unlock modal. Dark stays the default when
     nothing is saved or the channel is unavailable. */
  async function applySavedThemeEarly() {
    if (!api || typeof api.getTheme !== 'function') return;
    try {
      var r = await api.getTheme();
      if (r && (r.theme === 'light' || r.theme === 'dark')) applyTheme(r.theme);
    } catch (e) { /* keep the dark default */ }
  }
  async function loadSettings() {
    if (!api || typeof api.getSettings !== 'function') return;
    try {
      var s = await api.getSettings();
      settings = (s && typeof s === 'object') ? s : {};
      // While the gate is closed settings-get returns dark defaults,
      // not the saved theme — a re-lock (tray) would flip the gate
      // back to dark through blankUI. Ask the theme-only channel
      // instead; once unlocked, the saved theme comes from settings.
      if (gateClosed && typeof api.getTheme === 'function') {
        try {
          var tr = await api.getTheme();
          applyTheme((tr && tr.theme) || settings.theme || settings.appearance || 'dark');
        } catch (e) { applyTheme(settings.theme || settings.appearance || 'dark'); }
      } else applyTheme(settings.theme || settings.appearance || 'dark');
      if ($('settingAutoStart')) $('settingAutoStart').checked = settings.autoStart !== false;
      var em = (settings.email && typeof settings.email === 'object') ? settings.email : {};
      if ($('settingEmailEnabled')) $('settingEmailEnabled').checked = em.enabled === true;
      if ($('settingEmailStart')) $('settingEmailStart').checked = em.notifyOnStart !== false;
      if ($('settingEmailFinish')) $('settingEmailFinish').checked = em.notifyOnFinish !== false;
      if ($('settingEmailMissed')) $('settingEmailMissed').checked = em.notifyOnMissed !== false;
      if ($('settingEmailTo')) $('settingEmailTo').value = em.to || '';
      if ($('settingEmailUser')) $('settingEmailUser').value = em.smtpUser || '';
      // The SMTP password never comes back from main (round 3): the
      // field stays blank, and the placeholder says it is saved in
      // the vault when it is. A typed value is a NEW password.
      if ($('settingEmailPass')) {
        $('settingEmailPass').value = '';
        $('settingEmailPass').placeholder = em.smtpPassInVault ? 'Saved in the vault — leave blank to keep it' : 'App Password';
      }
      if ($('settingEmailHost')) $('settingEmailHost').value = em.smtpHost || 'smtp.gmail.com';
      if ($('settingEmailPort')) $('settingEmailPort').value = String(em.smtpPort || 465);
      if ($('settingVerify')) $('settingVerify').checked = settings.verify !== false;
      if ($('settingIncremental')) $('settingIncremental').checked = settings.allowIncremental !== false;
      refreshEmailMenuStatus();
    } catch (e) { /* settings are optional; keep defaults */ }
  }
  async function saveSettings() {
    if (!api || typeof api.saveSettings !== 'function') { toast('Settings', 'Settings API is not available.', 'error'); return; }
    var next = Object.assign({}, settings, {
      theme: document.body.getAttribute('data-theme') || 'dark',
      compress: $('settingCompress') ? $('settingCompress').checked : true,
      verify: $('settingVerify') ? $('settingVerify').checked : true,
      allowIncremental: $('settingIncremental') ? $('settingIncremental').checked : true,
      autoStart: $('settingAutoStart') ? $('settingAutoStart').checked : true,
      email: {
        enabled: $('settingEmailEnabled') ? $('settingEmailEnabled').checked : false,
        notifyOnStart: $('settingEmailStart') ? $('settingEmailStart').checked : true,
        notifyOnFinish: $('settingEmailFinish') ? $('settingEmailFinish').checked : true,
        notifyOnMissed: $('settingEmailMissed') ? $('settingEmailMissed').checked : true,
        to: $('settingEmailTo') ? $('settingEmailTo').value.trim() : '',
        smtpUser: $('settingEmailUser') ? $('settingEmailUser').value.trim() : '',
        smtpPass: $('settingEmailPass') ? $('settingEmailPass').value : '',
        smtpHost: $('settingEmailHost') ? $('settingEmailHost').value.trim() || 'smtp.gmail.com' : 'smtp.gmail.com',
        smtpPort: $('settingEmailPort') ? parseInt($('settingEmailPort').value, 10) || 465 : 465
      }
    });
    try {
      var res = await api.saveSettings(next);
      // A refused save (the gate is locked, or any other error) must
      // not look like a success: nothing was written, so keep the
      // typed password in the field, keep smtpPassInVault false, and
      // say so instead of toasting "Settings saved".
      if (!res || res.success === false) {
        if (res && res.error === 'GATE_LOCKED') toast('Settings not saved', 'The settings were not saved because the app is locked. Unlock the app first.', 'error');
        else toast('Settings not saved', (res && res.error) || 'Could not save settings.', 'error');
        return false;
      }
      settings = next;
      // obs8b #6 (b): the save re-ran migration — refresh the
      // recorded failures so the VPN view does not keep warning
      // about a secret that just moved into the vault.
      if (res && Array.isArray(res.migrationFailures)) settings.migrationFailures = res.migrationFailures;
      // A password just stored in the vault must not sit in the field
      // or in the in-memory settings: the next save reads the fields,
      // and a blank field means "keep what is saved".
      var notSaved = (res && res.secretsNotSaved) || [];
      // Only when a password was actually typed and stored: a blank
      // field means "keep what is saved", not "a new secret exists".
      if (notSaved.indexOf('smtp') < 0 && next.email.smtpPass) {
        if ($('settingEmailPass')) {
          $('settingEmailPass').value = '';
          $('settingEmailPass').placeholder = 'Saved in the vault — leave blank to keep it';
        }
        if (settings.email) { settings.email.smtpPass = ''; settings.email.smtpPassInVault = true; }
      } else if (settings.email) settings.email.smtpPass = '';
      refreshEmailMenuStatus();
      toast('Settings saved', 'Your preferences have been saved.', 'success');
      if (res && res.needsMasterKey && notSaved.length) {
        askCreateMasterKey('the email / VPN password', function () { saveSettings(); },
          function () { toast('Password not saved', 'The password was not saved because there is no master key yet. The rest of your settings were saved.', 'warning'); });
      } else if (res && res.needsUnlock && notSaved.length) {
        // The vault is locked: show the unlock modal itself and
        // re-run the save after unlocking (the typed password is
        // still in the field) — the old toast pointed at Settings,
        // where no Unlock button ever existed.
        var unlocked = await offerVaultUnlockThen(function () { saveSettings(); }, 'The vault is locked. Enter your master password to save the email password.');
        if (!unlocked) toast('Vault is locked', 'The password was not saved because the vault is locked.', 'warning');
      }
      return true;
    } catch (e) {
      toast('Settings failed', e && e.message ? e.message : 'Could not save settings.', 'error');
      return false;
    }
  }

  /* ---------- Yes/No confirm dialog ---------- */
  var confirmCallback = null;
  // opts: { title, yesLabel, noLabel } — the labels are restored to
  // the delete-all defaults when the dialog closes, so callers that
  // do not pass opts are unaffected.
  function askConfirm(message, onYes, opts) {
    var modal = $('confirmModal'); var back = $('confirmBackdrop');
    if (!modal) { if (window.confirm(message)) onYes(); return; }
    $('confirmText').textContent = message;
    if (opts && opts.title) $('confirmTitle').textContent = opts.title;
    if (opts && opts.yesLabel) $('confirmYes').textContent = opts.yesLabel;
    if (opts && opts.noLabel) $('confirmNo').textContent = opts.noLabel;
    confirmCallback = onYes;
    modal.style.display = 'block';
    if (back) back.classList.add('show');
  }
  function closeConfirm() {
    var modal = $('confirmModal'); var back = $('confirmBackdrop');
    if (modal) modal.style.display = 'none';
    if (back) back.classList.remove('show');
    $('confirmTitle').textContent = 'Are you sure?';
    $('confirmYes').textContent = 'Yes, delete all';
    $('confirmNo').textContent = 'No, keep it';
    confirmCallback = null;
  }

  /* ---------- dashboard 01: stats, status, recent, storage ---------- */
  /* Time + day split out of formatDashboardTime: the LAST BACKUP stat
     card is narrow, and "Today, 10:44 AM" clipped even at 17px. The
     card shows just the time, and the day + type move to the sub
     line — short, always fully visible. */
  function formatTimeOnly(v) {
    if (!v) return '—';
    var d = v instanceof Date ? v : new Date(v);
    if (isNaN(d.getTime())) return safeStr(v);
    var h = d.getHours(); var ampm = h >= 12 ? 'PM' : 'AM'; var h12 = h % 12; if (h12 === 0) h12 = 12;
    return h12 + ':' + String(d.getMinutes()).padStart(2, '0') + ' ' + ampm;
  }
  function formatDayWord(v) {
    if (!v) return '';
    var d = v instanceof Date ? v : new Date(v);
    if (isNaN(d.getTime())) return '';
    var now = new Date();
    var sameDay = function (a, b) { return a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate(); };
    var y = new Date(now); y.setDate(y.getDate() - 1);
    if (sameDay(d, now)) return 'Today';
    if (sameDay(d, y)) return 'Yesterday';
    var months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    return months[d.getMonth()] + ' ' + d.getDate() + ', ' + d.getFullYear();
  }
  function formatDashboardTime(v) {
    if (!v) return '—';
    var d = v instanceof Date ? v : new Date(v);
    if (isNaN(d.getTime())) return safeStr(v);
    return formatDayWord(v) + ', ' + formatTimeOnly(v);
  }
  function formatHMS(sec) {
    var n = Math.max(0, Math.round(safeNum(sec, 0)));
    var h = Math.floor(n / 3600), m = Math.floor((n % 3600) / 60), s = n % 60;
    var p = function (x) { return String(x).padStart(2, '0'); };
    return p(h) + ':' + p(m) + ':' + p(s);
  }
  function lastCompletedRun(list) {
    var last = null;
    list.forEach(function (j) {
      if (j.status !== 'COMPLETED') return;
      var d = j.timestamp ? new Date(j.timestamp) : null;
      if (d && !isNaN(d.getTime()) && (!last || d > new Date(last.timestamp))) last = j;
    });
    return last;
  }
  function renderStats() {
    var list = jobs.filter(function (j) { return j.type !== 'TEMPLATE'; });
    var seven = new Date(); seven.setDate(seven.getDate() - 7);
    var recent = list.filter(function (j) { var d = j.timestamp ? new Date(j.timestamp) : null; return d && !isNaN(d.getTime()) && d >= seven; });
    var ok = recent.filter(function (j) { return j.status === 'COMPLETED'; });
    var bad = recent.filter(function (j) { return j.status === 'FAILED'; });
    var active = list.filter(function (j) { var s = j.schedule || (j.raw && j.raw.schedule); return s && s.enabled; }).length;
    var set = function (id, v) { var el = $(id); if (el) el.textContent = v; };
    set('dashTotalJobs', String(list.length));
    set('dashTotalJobsSub', active ? active + ' Active' : (list.length ? 'No schedules' : 'No jobs yet'));
    set('dashSuccessJobs', String(ok.length));
    set('dashFailedJobs', String(bad.length));
    var last = lastCompletedRun(list);
    set('dashLastBackup', last ? formatTimeOnly(last.timestamp) : '—');
    set('dashLastBackupSub', last ? formatDayWord(last.timestamp) + ' · ' + (last.type === 'INCREMENTAL' ? 'Incremental' : 'Full') : 'No backups yet');
    renderDashboardStatus(list, bad, last);
    // A template on its very first run has no row yet (the list
    // above excludes templates) — but it IS the most recent backup
    // activity, so the Recent list includes it while it runs, with
    // its Stop button. The counts above keep excluding templates,
    // as before.
    renderDashboardRecent(list.concat(jobs.filter(function (j) { return j.type === 'TEMPLATE' && j.running; })));
  }
  function renderDashboardStatus(list, bad, last) {
    var banner = $('dashBanner'); if (!banner) return;
    var title = $('dashBannerTitle'), sub = $('dashBannerSub'), ico = $('dashBannerIco');
    banner.classList.remove('warn', 'idle');
    if (!list.length) {
      banner.classList.add('idle');
      if (ico) ico.textContent = 'ⓘ';
      if (title) title.textContent = 'No backups yet';
      if (sub) sub.textContent = 'Create your first backup job to protect your files.';
    } else if (bad.length) {
      banner.classList.add('warn');
      if (ico) ico.textContent = '!';
      if (title) title.textContent = 'Attention needed';
      if (sub) sub.textContent = bad.length + (bad.length === 1 ? ' job failed' : ' jobs failed') + ' in the last 7 days — check the Jobs page.';
    } else {
      if (ico) ico.textContent = '✓';
      if (title) title.textContent = 'System Protected';
      if (sub) sub.textContent = 'All scheduled backups are running normally.';
    }
    var best = null, bestDate = null;
    list.forEach(function (j) {
      var d = nextRunDate(j);
      if (d && (!bestDate || d < bestDate)) { bestDate = d; best = j; }
    });
    var set = function (id, v) { var el = $(id); if (el) el.textContent = v; };
    set('dashNextRun', bestDate ? formatDashboardTime(bestDate) : '—');
    set('dashNextRunSub', best ? best.name + ' – ' + (best.type === 'INCREMENTAL' ? 'Incremental' : 'Full') : 'No scheduled jobs');
    set('dashLastSize', last ? formatBytes(last.size) : '—');
    set('dashLastDuration', last ? formatHMS(last.duration) : '—');
  }
  function renderDashboardRecent(list) {
    var body = $('dashRecentBody'); if (!body) return;
    var sorted = list.slice().sort(function (a, b) { return new Date(b.timestamp || 0) - new Date(a.timestamp || 0); }).slice(0, 5);
    var empty = $('dashRecentEmpty');
    if (empty) empty.style.display = sorted.length ? 'none' : 'block';
    body.innerHTML = '';
    sorted.forEach(function (job) {
      var tr = document.createElement('tr');
      var typePill = '<span class="pill ' + (job.type === 'INCREMENTAL' ? 'pill-incremental' : 'pill-full') + '">' + (job.type === 'INCREMENTAL' ? 'Incremental' : 'Full') + '</span>';
      var statusPill = '<span class="pill ' + pillClass(job.status, job.type) + '">' + escapeHtml(job.status) + '</span>';
      tr.innerHTML = '<td class="job-name-cell"></td><td>' + typePill + '</td><td>' + statusPill + '</td><td></td><td></td><td></td>';
      tr.querySelector('.job-name-cell').textContent = job.name;
      var tds = tr.querySelectorAll('td');
      tds[3].textContent = formatBytes(job.size);
      tds[4].textContent = formatHMS(job.duration);
      tds[5].textContent = formatDashboardTime(job.timestamp);
      // A running job gets its Stop button right next to the RUNNING
      // pill. The row click still opens the drawer — the button
      // stops the click from reaching it.
      if (job.running) {
        var stopBtn = document.createElement('button');
        stopBtn.type = 'button';
        stopBtn.className = 'btn btn-sm dash-stop-btn';
        stopBtn.textContent = '■ Stop';
        stopBtn.title = 'Stop this backup';
        stopBtn.addEventListener('click', function (ev) {
          ev.stopPropagation();
          stopJobById(job.id);
        });
        tds[2].appendChild(stopBtn);
      }
      // Review 1b #4 (renderer completion): the row carries the
      // destination of the RUN it represents — the latest run's OWN
      // destination (see storageDestForJob) — not the merged job's
      // top-level destination, which is the template's and may have
      // been edited since the run wrote. A pre-fix run with no own
      // destination falls back to the job destination, as before.
      tr.dataset.dest = storageDestForJob(job) || '';
      // Review 1 #2: the row carries its JOB IDENTITY, not just its
      // destination string — the storage lookup resolves the job by
      // id (never by name: two jobs may share a name) and the
      // destination is the latest run's OWN destination, falling
      // back to the merged job's destination for pre-fix runs with
      // none (see storageDestForJob, review 1b #4).
      tr.dataset.jobId = job.id || '';
      tr.addEventListener('click', function () { selectStorageJob(job); openDrawer(job); });
      body.appendChild(tr);
    });
    // Review 1 #2 (sticky): the card keeps the last selected job's
    // storage across re-builds — a rebuild never clears it, and the
    // re-apply below keys off the stored selection, never off :hover
    // (a fresh row under a stationary mouse may not match :hover yet,
    // and the old guard cleared the card in exactly that case).
    // loadJobs() calls refreshStorageCard() right after renderStats(),
    // which re-renders the sticky selection; nothing more is needed
    // here.
  }
  /* Storage donut — review 1 #2 (supersedes dictation #1 and the
     batch-1 "clears on leave" rule): EMPTY by default, but once a
     Recent row is hovered/selected the card shows THAT job's storage
     and KEEPS showing it — leaving the list, or a background refresh
     rebuilding the list, never clears it back to dashes.
     ROOT CAUSE (verified in code + rig probe): the old lookup keyed
     the card off the row's bare destination string
     (tr.dataset.dest). A job whose merged destination is empty —
     e.g. a legacy run record with no jobId, keyed by NAME in main's
     merge and carrying no destination and no template — resolved to
     '' and the card showed all dashes, as if the row did not exist
     at all. The lookup is now by JOB IDENTITY: the row carries its
     job id, the job is found by id (never by name — two jobs may
     share a name), and the destination resolves from the latest
     run's OWN destination first, falling back to the job's
     destination for pre-fix runs with none (run records carry
     their destination; see storageDestForJob, review 1b #4). A row whose destination cannot be resolved
     at all shows all dashes with a "No destination" note on the
     drive line (review 1b #3) — it never keeps showing the previous
     job's storage.
     The latest backup's destination is still tracked in storageDest
     for "Open Location" (it opens the latest backup's folder when
     nothing is selected). A failed drive read shows "—", never a
     fake number. A request token keeps a stale read from overwriting
     a newer selection (round 2 #6). */
  var storageDest = '';
  var storageReq = 0;
  var storageShownDest = ''; // destination currently displayed on the card
  // Sticky selection: { jobId, dest } of the last row hovered or
  // clicked. Set on hover/click, never cleared on mouse-leave or by
  // a background refresh — the card keeps showing this job's storage
  // until another row is selected. A row with NO resolvable
  // destination is also sticky (review 1b #3): it replaces the card
  // with all dashes + a "no destination" note instead of keeping
  // the previous job's storage; storageNoDest marks that state.
  var storageSelected = null;
  var storageNoDest = false;
  var storageHoverTimer = null;
  /* Drive-usage reads, guarded (round 3): a dead share / sleeping
     drive answers slowly or never, so reads are cached per destination
     (30s), duplicate in-flight reads for the same destination share
     one IPC call, and at most 2 run at once. A single call still gives
     up after 10s so a stalled drive can never wedge the card. Only
     successful reads are cached; failures stay uncached and retry. */
  var DRIVE_USAGE_TTL = 30000;
  var DRIVE_USAGE_MAX_IN_FLIGHT = 2;
  var DRIVE_USAGE_TIMEOUT = 10000;
  var driveUsageCache = Object.create(null);    // dest -> { at, result }
  var driveUsageInflight = Object.create(null); // dest -> Promise
  var driveUsageQueue = [];                     // { dest, resolve, reject }
  var driveUsageActive = 0;
  function driveUsagePump() {
    while (driveUsageActive < DRIVE_USAGE_MAX_IN_FLIGHT && driveUsageQueue.length) {
      (function (job) {
        driveUsageActive++;
        driveUsageFetchNow(job.dest).then(function (r) {
          driveUsageActive--; job.resolve(r); driveUsagePump();
        }, function (e) {
          driveUsageActive--; job.reject(e); driveUsagePump();
        });
      })(driveUsageQueue.shift());
    }
  }
  function driveUsageFetchNow(dest) {
    return Promise.race([
      api.getDriveUsage(dest),
      new Promise(function (resolve) { setTimeout(function () { resolve({ success: false, error: 'Drive read timed out' }); }, DRIVE_USAGE_TIMEOUT); })
    ]);
  }
  function getDriveUsageCached(dest) {
    var hit = driveUsageCache[dest];
    if (hit && Date.now() - hit.at < DRIVE_USAGE_TTL) return Promise.resolve(hit.result);
    if (driveUsageInflight[dest]) return driveUsageInflight[dest];
    var p = new Promise(function (resolve, reject) {
      driveUsageQueue.push({ dest: dest, resolve: resolve, reject: reject });
      driveUsagePump();
    }).then(function (r) {
      delete driveUsageInflight[dest];
      if (r && r.success) driveUsageCache[dest] = { at: Date.now(), result: r };
      return r;
    }, function (e) {
      delete driveUsageInflight[dest];
      throw e;
    });
    driveUsageInflight[dest] = p;
    return p;
  }
  async function renderStorageFor(dest, req) {
    syncOpenLocationBtn();
    var pctEl = $('dashStoragePct'); if (!pctEl) return;
    var arc = $('dashDonutArc');
    var set = function (id, v) {
      var el = $(id); if (!el) return;
      el.textContent = v;
      // 3-digit "100%" is wider than 2-digit values: shrink it so it
      // stays inside the donut hole (round 3). 2-digit values keep
      // the 20px/17px size.
      if (id === 'dashStoragePct') el.classList.toggle('donut-narrow', String(v).length >= 4);
    };
    if (!dest) {
      // Empty by default — but ONLY when nothing is selected. A
      // sticky RESOLVABLE selection is never cleared by an empty
      // render (that was the old "revert on leave": a background
      // refresh landing mid-hover discarded the hover read and left
      // dashes). A sticky NO-DESTINATION selection (review 1b #3)
      // renders as all dashes with a "no destination" note instead
      // of keeping the previous job's storage.
      if (storageSelected && !storageNoDest) return;
      if (req !== storageReq) return;
      storageShownDest = '';
      set('dashStoragePct', '—');
      set('dashUsed', '—'); set('dashFree', '—'); set('dashTotal', '—');
      if (storageNoDest) {
        set('dashStorageDrive', 'No destination — this backup has no destination folder.');
        if (arc) arc.setAttribute('stroke-dasharray', '0 339.292');
        return;
      }
      // The card shows a job's storage only once a Recent row is
      // hovered/selected. When jobs exist the hint says so; with no
      // jobs at all it says there are none.
      var anyJob = jobs.some(function (j) { return j.type !== 'TEMPLATE'; });
      set('dashStorageDrive', anyJob ? 'Hover a backup job to see its storage.' : 'No backups yet — run a job to see storage.');
      if (arc) arc.setAttribute('stroke-dasharray', '0 339.292');
      return;
    }
    set('dashStorageDrive', dest);
    if (!api || typeof api.getDriveUsage !== 'function') return;
    // Switching the card to another job's drive: show the neutral
    // placeholder at once instead of the previous job's numbers
    // while the read is in flight. Re-rendering the SAME drive the
    // card already shows keeps its old values until the fresh read
    // lands — no flicker on background refreshes.
    if (dest !== storageShownDest) {
      set('dashStoragePct', '—');
      set('dashUsed', '—'); set('dashFree', '—'); set('dashTotal', '—');
    }
    try {
      var r = await getDriveUsageCached(dest);
      if (req !== storageReq) return;
      if (!r || !r.success) {
        // The drive itself is unreadable (unplugged, sleeping): the
        // card says so plainly for THIS destination instead of
        // showing another drive's numbers.
        storageShownDest = dest;
        set('dashStoragePct', '—');
        set('dashUsed', '—'); set('dashFree', '—'); set('dashTotal', '—');
        set('dashStorageDrive', dest + ' — could not read drive usage.');
        if (arc) arc.setAttribute('stroke-dasharray', '0 339.292');
        return;
      }
      var total = r.total, free = r.free, used = Math.max(0, total - free);
      var pct = total > 0 ? Math.round((used / total) * 100) : 0;
      var C = 339.292;
      storageShownDest = dest;
      if (arc) arc.setAttribute('stroke-dasharray', (pct / 100 * C).toFixed(1) + ' ' + C);
      set('dashStoragePct', pct + '%');
      set('dashUsed', formatBytes(used));
      set('dashFree', formatBytes(free));
      set('dashTotal', formatBytes(total));
    } catch (e) {
      if (req !== storageReq) return;
      storageShownDest = dest;
      set('dashStoragePct', '—');
    }
  }
  async function refreshStorageCard() {
    var pctEl = $('dashStoragePct'); if (!pctEl) return;
    // Track the latest destination for "Open Location" only.
    var last = lastCompletedRun(jobs.filter(function (j) { return j.type !== 'TEMPLATE'; }));
    storageDest = last ? (last.destination || '') : '';
    // Sticky (review 1 #2): a selection survives background refreshes
    // — re-read ITS drive (cached, so this is cheap) instead of
    // clearing the card. Only with no selection does the card go back
    // to its empty default.
    // But a selection pointing at a job that no longer exists
    // (deleted — or every job deleted) must NOT keep the card on
    // the deleted job's drive: clear it, so the card falls back to
    // its empty "No backups yet" state.
    if (storageSelected && !jobs.some(function (j) { return j.id === storageSelected.jobId; })) {
      storageSelected = null; storageNoDest = false;
    }
    if (storageSelected) {
      var req = ++storageReq;
      await renderStorageFor(storageSelected.dest, req);
      return;
    }
    var req2 = ++storageReq;
    await renderStorageFor('', req2);
  }
  /* Storage selection (round 2 #6, review 1 #2): hovering — or
     clicking — a row in Recent Backup Jobs shows THAT job's backup
     storage in the card at once: its destination, donut %,
     Used/Free/Total. The selection is by job id (never by name) and
     STICKY: leaving the list never clears it, and neither does a
     background refresh. The selection never touches storageDest (the
     "Open Location" cache). */
  /* Resolve a job's destination for the card, by identity: the
     LATEST run's OWN destination first — that is where the run the
     Recent row represents actually wrote (review 1b #4: the merged
     job's top-level destination is the template's, which may have
     been edited since the run). A pre-fix run record carries no own
     destination (''), so it falls back to the job's destination,
     exactly as main.js runFromRecord documents; and a job whose
     merged destination is empty too falls back to any run's OWN
     destination (the review-1 legacy case). A job with no
     destination anywhere resolves to '' — and selectStorageJob
     renders the card as all dashes with a "no destination" note
     (review 1b #3). */
  /* The run a Recent row represents: the latest run by timestamp
     (ties: the last one in the list, matching merge order). */
  function latestRunForJob(job) {
    var runs = (job && (job.runs || (job.raw && job.raw.runs))) || [];
    var best = null, bestT = -1;
    runs.forEach(function (r) {
      if (!r) return;
      var t = r.timestamp ? new Date(r.timestamp).getTime() : 0;
      if (isNaN(t)) t = 0;
      if (!best || t >= bestT) { best = r; bestT = t; }
    });
    return best;
  }
  function storageDestForJob(job) {
    if (!job) return '';
    var latest = latestRunForJob(job);
    if (latest && latest.destination) return latest.destination;
    if (job.destination) return job.destination;
    var runs = job.runs || (job.raw && job.raw.runs) || [];
    var best = null, bestT = -1;
    runs.forEach(function (r) {
      if (!r || !r.destination) return;
      var t = r.timestamp ? new Date(r.timestamp).getTime() : 0;
      if (isNaN(t)) t = 0;
      if (!best || t >= bestT) { best = r; bestT = t; }
    });
    return best ? best.destination : '';
  }
  /* The selection itself: review 1b #3 — a row with no resolvable
     destination does NOT keep the previous job's storage on the
     card: the card goes to all dashes with a "no destination" note
     on the drive line. Resolvable rows stay sticky exactly as
     before (review 1 #2). */
  /* Review 1c: the "Open Location" button must never open the wrong
     folder. While a no-destination row is selected it is disabled
     (greyed out); the click handler guards the same state, so even a
     programmatic click cannot open the latest backup's folder. The
     state is synced at the top of renderStorageFor, which runs on
     every selection change and background refresh. */
  function syncOpenLocationBtn() {
    var dopen = $('dashOpenLocation');
    if (!dopen) return;
    var noDest = !!(storageSelected && storageNoDest);
    dopen.disabled = noDest;
    dopen.title = noDest ? 'No destination — this backup has no destination folder.' : '';
  }
  function selectStorageJob(job) {
    if (!job) return;
    var dest = storageDestForJob(job);
    if (!dest) {
      if (storageSelected && storageNoDest && storageSelected.jobId === (job.id || '')) return;
      storageSelected = { jobId: job.id || '', dest: '' };
      storageNoDest = true;
      var req0 = ++storageReq;
      renderStorageFor('', req0);
      return;
    }
    storageNoDest = false;
    if (storageSelected && storageSelected.jobId === job.id && storageSelected.dest === dest) return;
    storageSelected = { jobId: job.id || '', dest: dest };
    var req = ++storageReq;
    renderStorageFor(dest, req);
  }
  /* Debounced (round 3): sweeping the mouse across rows used to fire
     a drive read per row. The read only starts 150ms after the mouse
     settles on a row, so a quick pass costs nothing. The hover
     resolves the row's JOB by id — never by name and never by the
     bare destination string alone. */
  function showStorageHover(jobId, dest) {
    if (storageHoverTimer) { clearTimeout(storageHoverTimer); storageHoverTimer = null; }
    if (storageSelected && storageSelected.jobId === jobId && storageSelected.dest === dest) return;
    storageHoverTimer = setTimeout(function () {
      storageHoverTimer = null;
      var job = null;
      if (jobId) {
        for (var i = 0; i < jobs.length; i++) { if (jobs[i].id === jobId) { job = jobs[i]; break; } }
      }
      if (job) selectStorageJob(job);
      else if (dest) {
        // The row's job is gone from the list (deleted mid-hover):
        // fall back to the row's own destination rather than nothing.
        if (!storageSelected || storageSelected.dest !== dest) {
          storageSelected = { jobId: jobId || '', dest: dest };
          storageNoDest = false;
          var req = ++storageReq;
          renderStorageFor(dest, req);
        }
      }
    }, 150);
  }

  /* ---------- history list ---------- */
  function pillClass(status, type) {
    if (status === 'COMPLETED') return 'pill-completed';
    if (status === 'RUNNING') return 'pill-running';
    if (status === 'FAILED') return 'pill-failed';
    if (status === 'CANCELLED') return 'pill-cancelled';
    if (status === 'TEMPLATE' || type === 'TEMPLATE') return 'pill-template';
    return 'pill-pending';
  }
  /* ---------- history list (Jobs page, step 4) ---------- */

  /* ---------- views: Dashboard / Jobs ---------- */
  /* ---------- modules: Backup / Cloud / VPN / WireGuard ----------
     The sidebar shows every module at once, grouped with section
     labels (Dashboard / Backup / Cloud / VPN / WireGuard / System).
     There is no module chooser screen: the app opens on the Dashboard
     and the sidebar is the only navigation. Switching views only swaps
     the visible view; going back to Backup returns to the last backup
     view instead of always resetting to Dashboard. */
  var currentModule = 'backup';
  var lastBackupView = 'dashboard'; // the view Back / closing Settings returns to (any module)
  var currentView = 'dashboard'; // the view currently shown in the main area
  var wizardReturnView = 'dashboard'; // the view the wizard / restore returns to on Back or Cancel

  function applyModuleUI(mod) {
    currentModule = mod;
    /* All nav groups stay visible: the sidebar lists every module. */
    ['navGroupBackup', 'navGroupCloud', 'navGroupVpn', 'navGroupWireguard'].forEach(function (id) { var g = $(id); if (g) g.style.display = ''; });
  }

  function setModule(mod) {
    applyModuleUI(mod);
    if (mod === 'backup') showView(lastBackupView || 'dashboard');
    else if (mod === 'cloud') showView('cloud');
    else if (mod === 'vpn') showView('vpn');
    else if (mod === 'wireguard') showView('wireguard');
  }

  function syncCloudNav() {
    document.querySelectorAll('[data-nav="cloud-local"], [data-nav="cloud-server"], [data-nav="cloud-client"], [data-nav="cloud-mapdrive"]').forEach(function (b) { b.classList.remove('active'); });
    if (cloudPanel === 'local' || cloudPanel === 'server' || cloudPanel === 'client' || cloudPanel === 'mapdrive') {
      var btn = document.querySelector('[data-nav="cloud-' + cloudPanel + '"]');
      if (btn) btn.classList.add('active');
    }
    /* The in-view tab bar mirrors the same panel. */
    document.querySelectorAll('[data-cloud-tab]').forEach(function (t) { t.classList.toggle('active', t.getAttribute('data-cloud-tab') === cloudPanel); });
  }

  function setBackTitle(t) { var b = $('backBarTitle'); if (b) b.textContent = t; }
  function setAppTitle(t, s) { var h = $('appTitle'); if (h) { h.style.display = ''; h.textContent = t; } var p = $('appSubtitle'); if (p) p.textContent = s; }

  /* Back from the very top: from a Server/Client/Map panel back to the
     Cloud home, from anywhere else back to the Dashboard. */
  function goBack() {
    var settingsView = $('view-settings');
    if (settingsView && settingsView.style.display !== 'none') { showView(lastBackupView || 'dashboard'); return; }
    var wizView = $('view-wizard');
    if (wizView && wizView.style.display !== 'none') { showView(wizardReturnView || 'dashboard'); return; }
    var resView = $('view-restore');
    if (resView && resView.style.display !== 'none') { showView(wizardReturnView || 'dashboard'); return; }
    var cloudView = $('view-cloud');
    if (cloudView && cloudView.style.display !== 'none' && (cloudPanel === 'local' || cloudPanel === 'server' || cloudPanel === 'client' || cloudPanel === 'mapdrive')) { showCloudPanel('home'); return; }
    showView('dashboard');
  }

  /* The in-place wizard / restore close by going back — there is no
     separate window any more, so the wizard scripts call this. */
  window.__closeWizardView = function () { showView(wizardReturnView || 'dashboard'); };

  function showView(name) {
    // Leaving Settings abandons a half-started vault reset (the
    // setup box goes back to the normal create/change boxes).
    if (name !== 'settings') vaultResetArmed = false;
    currentView = name;
    var dash = $('view-dashboard'); var jobsView = $('view-jobs'); var logsView = $('view-logs'); var cloudView = $('view-cloud');
    var vpnView = $('view-vpn');
    var wgView = $('view-wireguard');
    var settingsView = $('view-settings');
    var wizView = $('view-wizard');
    var resView = $('view-restore');
    var bcView = $('view-backup-client');
    var bsView = $('view-backup-server');
    if (dash) dash.style.display = name === 'dashboard' ? '' : 'none';
    if (jobsView) jobsView.style.display = name === 'jobs' ? '' : 'none';
    if (logsView) logsView.style.display = name === 'logs' ? '' : 'none';
    if (cloudView) cloudView.style.display = name === 'cloud' ? '' : 'none';
    if (vpnView) vpnView.style.display = name === 'vpn' ? '' : 'none';
    if (wgView) wgView.style.display = name === 'wireguard' ? '' : 'none';
    if (settingsView) settingsView.style.display = name === 'settings' ? '' : 'none';
    if (wizView) wizView.style.display = name === 'wizard' ? '' : 'none';
    if (resView) resView.style.display = name === 'restore' ? '' : 'none';
    if (bcView) bcView.style.display = name === 'backup-client' ? '' : 'none';
    if (bsView) bsView.style.display = name === 'backup-server' ? '' : 'none';
    /* One refresh per module, at the top — the same ⟳ icon-button
       pattern as the Tailscale one, shown only while its module is
       active. The settings gear is always visible (the sidebar has
       no Settings item — the gear at the top right is the only way
       in, from any module). */
    var isBackup = name === 'dashboard' || name === 'jobs' || name === 'logs' || name === 'wizard' || name === 'restore' || name === 'backup-client' || name === 'backup-server';
    var gb2 = $('settingsBtn'); if (gb2) gb2.style.display = '';
    var brb = $('backupTopRefreshBtn'); if (brb) brb.style.display = isBackup ? '' : 'none';
    var crb2 = $('cloudTopRefreshBtn'); if (crb2) crb2.style.display = name === 'cloud' ? '' : 'none';
    var tr = $('vpnTopRefreshBtn'); if (tr) tr.style.display = name === 'vpn' ? '' : 'none';
    var wrb = $('wgTopRefreshBtn'); if (wrb) wrb.style.display = name === 'wireguard' ? '' : 'none';
    /* The Back buttons live in the header, next to the TOP page
       title — one per view, shown only on its own view. Every
       other view (Dashboard included) has no Back. */
    var wb = $('wizardBackBtn'); if (wb) wb.style.display = name === 'wizard' ? '' : 'none';
    var rb = $('restoreBackBtn'); if (rb) rb.style.display = name === 'restore' ? '' : 'none';
    document.querySelectorAll('.nav-item').forEach(function (n) { n.classList.remove('active'); });
    var btn = document.querySelector('[data-nav="' + name + '"]');
    /* Inside Cloud the active item is the open panel, not Overview:
       syncCloudNav() marks it (called by showView('cloud') below and
       by showCloudPanel). Only mark Overview when the home panel is open. */
    /* Same for WireGuard: the active item is the open panel, marked
       by syncWgNav() (called by showView('wireguard') below and by
       showWgPanel) — never mark Overview unconditionally here. */
    if (btn && !(name === 'cloud' && (cloudPanel === 'server' || cloudPanel === 'client' || cloudPanel === 'mapdrive')) && name !== 'wireguard') btn.classList.add('active');
    /* The wizard / restore have no data-nav item — their sidebar
       buttons are #navNewJob / #navRestore, marked active here. */
    if (name === 'wizard') { var nw = $('navNewJob'); if (nw) nw.classList.add('active'); }
    if (name === 'restore') { var nr = $('navRestore'); if (nr) nr.classList.add('active'); }
    /* Groups open ONLY when the user clicks the group header — never
       on navigation. A view reached from elsewhere (Back button, jump
       button, Quick Action) shows in the main area on the right while
       the sidebar stays exactly as the user left it. */
    if (name === 'jobs') {
      /* Review 1 #3: opening the Jobs page never auto-selects a row
         — the table is full-width with no details panel until the
         user clicks a row. (Background refreshes via loadJobs() keep
         the selection; only entering the view clears it.) */
      jobsSelectedId = null;
      renderJobsView();
    }
    if (name === 'logs') { renderLogs(currentLogTab); startLogsAutoRefresh(); }
    else stopLogsAutoRefresh();
    /* The dashboard has nowhere to go back to — hiding its back bar
       buys the tallest page ~48px so the whole page fits. The wizard
       and restore have their own Cancel button that returns to the
       origin view (the same destination as Back), so their back bar
       is redundant too — hiding it buys the wizard card the same
       ~30px, which is what finally lets the tallest steps fit with
       no scroll at all (round 2 #5). Batch 2 #6 put a Back button
       beside the wizard/restore card title; it has since moved to
       the header, next to the top page title — the top back bar
       stays hidden on both views. */
    var bb = $('backBar'); if (bb) bb.style.display = (name === 'dashboard' || name === 'wizard' || name === 'restore') ? 'none' : '';
    /* The top-bar subtitle is redundant — every view carries its own
       heading and description in the page — so it stays hidden and
       every page gains ~15px of room. */
    var asub = $('appSubtitle'); if (asub) asub.style.display = 'none';
    if (name === 'dashboard' || name === 'jobs' || name === 'logs') {
      lastBackupView = name; applyModuleUI('backup');
      setBackTitle('Backup');
      /* Review 1 #7: the big top title is the PAGE title, not the
         module name — "Backup Dashboard" stays only on the Dashboard
         itself. Jobs and Logs carry their own titles (their view
         heads already say "Jobs" / "Logs"), so the big top title
         only repeated the same word — it stays hidden on these two
         views. (setAppTitle above restores it on every other view.) */
      if (name === 'dashboard') setAppTitle('Backup Dashboard', 'Manage backups, monitor jobs, and protect your data.');
      else { var at = $('appTitle'); if (at) at.style.display = 'none'; }
    }
    if (name === 'settings') {
      /* A full page, not a drawer: it belongs to the Backup module
         but is NOT a lastBackupView — Back returns to the view it was
         opened from, and no sidebar item is ever active here. */
      applyModuleUI('backup');
      setBackTitle('Settings');
      setAppTitle('Settings', 'Your preferences for TechVision Suite.');
    }
    if (name === 'wizard') {
      /* In-place wizard: it belongs to the Backup module but is NOT
         a lastBackupView — Back / Cancel returns to the view it was
         opened from (wizardReturnView). Review 1 #7: the header is
         "< Back" + "Backup" (the module name) — the card keeps its
         own title "New Backup Job" (h1 #wizardTitle, unchanged). */
      applyModuleUI('backup');
      setBackTitle('Backup');
      setAppTitle('Backup', 'Five quick steps — pick folders, options and encryption.');
    }
    if (name === 'restore') {
      /* Same rule as the wizard: Back / Cancel returns to
         wizardReturnView, never to the dashboard unconditionally.
         Review 1 #7: the header is "< Back" + "Backup" — the card
         keeps its own title "Restore Backup" (unchanged). */
      applyModuleUI('backup');
      setBackTitle('Backup');
      setAppTitle('Backup', 'Pick a .zip backup file and a folder to restore it into.');
    }
    if (name === 'cloud') {
      lastBackupView = name;
      applyModuleUI('cloud'); syncCloudNav();
      setBackTitle(cloudPanel === 'server' ? 'Cloud — Server' : cloudPanel === 'client' ? 'Cloud — Client' : cloudPanel === 'mapdrive' ? 'Cloud — Map network' : 'Cloud');
      setAppTitle('TechVision Cloud', 'Your own remote drive — share a folder or open one, encrypted.');
      loadCloud();
    }
    if (name === 'backup-client') {
      // Backup Client lives in the Backup sidebar group: Back from
      // anywhere returns here (lastBackupView), like Dashboard/Jobs.
      lastBackupView = name;
      applyModuleUI('backup');
      setBackTitle('Backup');
      setAppTitle('Backup Client', 'The server\'s backups, from this computer — view only.');
      loadBackupClient();
    }
    if (name === 'backup-server') {
      // Backup Server lives in the Backup sidebar group: Back from
      // anywhere returns here (lastBackupView), like Dashboard/Jobs.
      lastBackupView = name;
      applyModuleUI('backup');
      setBackTitle('Backup');
      setAppTitle('Backup Server', 'This machine\'s backups, for other computers.');
      loadBackupServer();
    }
    if (name === 'vpn') {
      lastBackupView = name;
      applyModuleUI('vpn');
      setBackTitle('VPN');
      setAppTitle('TechVision Tailscale VPN', 'Your private network — every device, anywhere, as if it were home.');
      loadVpn(true); // fresh open: credential fields reset (typed-but-unsaved input from last visit is dropped)
    }
    if (name === 'wireguard') {
      lastBackupView = name;
      applyModuleUI('wireguard');
      setBackTitle('WireGuard VPN');
      setAppTitle('TechVision WireGuard VPN', 'Your own VPN server — no accounts, no middleman, one port on the router.');
      loadWireGuard();
      syncWgNav();
    }
  }
  function startLogsAutoRefresh() {
    stopLogsAutoRefresh();
    logsTimer = setInterval(function () { renderLogs(currentLogTab); }, 10000);
  }
  function stopLogsAutoRefresh() {
    if (logsTimer) { clearInterval(logsTimer); logsTimer = null; }
  }

  /* ---------- Logs view: Today / Completed / Failed / Full log ---------- */
  function collectRuns() {
    var out = [];
    jobs.forEach(function (job) {
      (job.runs || []).forEach(function (run) {
        out.push({ job: job, run: run });
      });
    });
    out.sort(function (a, b) {
      return new Date(b.run.timestamp || 0) - new Date(a.run.timestamp || 0);
    });
    return out;
  }
  function isToday(ts) {
    var d = new Date(ts); if (isNaN(d.getTime())) return false;
    var n = new Date();
    return d.getFullYear() === n.getFullYear() && d.getMonth() === n.getMonth() && d.getDate() === n.getDate();
  }
  function waitingOf(job) { return job.waitingForDrive || (job.raw && job.raw.waitingForDrive) || null; }
  function logLevelOf(text) {
    var s = String(text || '').toUpperCase();
    if (s.indexOf('ERROR') !== -1 || s.indexOf('FAIL') !== -1) return 'ERROR';
    if (s.indexOf('WARN') !== -1 || s.indexOf('SKIPPED') !== -1) return 'WARN';
    if (s.indexOf('SUCCESS') !== -1 || s.indexOf('COMPLETED') !== -1) return 'SUCCESS';
    return 'INFO';
  }
  function runRow(item, extraStatus) {
    var job = item.job, run = item.run;
    var div = document.createElement('article');
    div.className = 'job-card';
    var status = extraStatus || String((run.status || (run.success ? 'COMPLETED' : 'FAILED'))).toUpperCase();
    var body = document.createElement('div'); body.className = 'job-body';
    var h = document.createElement('h3'); h.className = 'job-name'; h.textContent = job.name;
    var meta = document.createElement('div'); meta.className = 'job-meta';
    var pill = document.createElement('span'); pill.className = 'pill ' + pillClass(status, run.type || 'full'); pill.textContent = status;
    /* Review 1 #6: every run shows its start time, its end time and
       whether it was scheduled or manual. End time is the existing
       timestamp field; start time is run.startedAt (ISO string, or
       null when the run never started — shown as "—"); origin is
       run.origin ('scheduled' | 'manual', "—" when unknown, e.g. a
       run still waiting for its drive). */
    var started = document.createElement('span'); started.textContent = ' Started ' + (run.startedAt ? formatDate(run.startedAt) : '—');
    var when = document.createElement('span'); when.textContent = ' Ended ' + formatDate(run.timestamp);
    var origin = document.createElement('span'); origin.textContent = ' ' + (run.origin === 'scheduled' ? 'Scheduled' : run.origin === 'manual' ? 'Manual' : '—');
    var files = document.createElement('span'); files.textContent = ' ' + safeNum(run.files, 0) + ' files · ' + formatBytes(run.size);
    meta.appendChild(pill); meta.appendChild(started); meta.appendChild(when); meta.appendChild(origin); meta.appendChild(files);
    body.appendChild(h); body.appendChild(meta);
    var pathLine = document.createElement('div'); pathLine.className = 'job-path';
    pathLine.textContent = (job.source || '—') + '  →  ' + (job.destination || '—');
    body.appendChild(pathLine);
    if (run.error) {
      var err = document.createElement('div'); err.className = 'log-run-error'; err.textContent = run.error;
      body.appendChild(err);
    }
    if (extraStatus === 'WAITING' && item.waiting) {
      var w = item.waiting;
      var wdiv = document.createElement('div'); wdiv.className = 'job-waiting';
      wdiv.textContent = '⏳ Waiting for the ' + (w.which || 'source') + ' drive since ' + formatDate(w.since) + ' — ' + (w.path || '') + (w.label ? ' (volume "' + w.label + '")' : '') + '. The job runs as soon as the disk is back.';
      body.appendChild(wdiv);
    }
    div.appendChild(body);
    return div;
  }
  function renderLogs(tab) {
    currentLogTab = tab || currentLogTab;
    var list = $('logsList'); var fullBox = $('logsFullBox'); var toolbar = $('logsToolbar');
    var empty = $('logsEmptyState'); var emptyText = $('logsEmptyText');
    if (!list) return;
    document.querySelectorAll('#logsTabs .log-tab').forEach(function (b) {
      b.classList.toggle('active', b.getAttribute('data-logtab') === currentLogTab);
    });
    var isFull = currentLogTab === 'full';
    if (toolbar) toolbar.style.display = isFull ? '' : 'none';
    if (fullBox) fullBox.style.display = isFull ? '' : 'none';
    list.style.display = isFull ? 'none' : '';
    if (isFull) { loadFullLog(); if (empty) empty.style.display = 'none'; return; }
    var runs = collectRuns();
    var items = [];
    if (currentLogTab === 'today') {
      items = runs.filter(function (it) { return isToday(it.run.timestamp); });
      if (emptyText) emptyText.textContent = 'No tasks ran today yet.';
    } else if (currentLogTab === 'completed') {
      items = runs.filter(function (it) { return it.run.success === true || String(it.run.status || '').toUpperCase() === 'COMPLETED'; });
      if (emptyText) emptyText.textContent = 'No completed backups yet.';
    } else if (currentLogTab === 'failed') {
      // A run stopped by the user is 'cancelled', not failed: it
      // stays out of this tab (it still shows under Today).
      items = runs.filter(function (it) { return (it.run.success === false || String(it.run.status || '').toUpperCase() === 'FAILED') && String(it.run.status || '').toUpperCase() !== 'CANCELLED'; });
      // Jobs still waiting for their drive belong here too — they have
      // not run, and the user asked to see what did not happen.
      jobs.forEach(function (job) {
        var w = waitingOf(job);
        if (w) items.push({ job: job, run: { status: 'WAITING', timestamp: w.since, files: 0, size: 0 }, waiting: w });
      });
      items.sort(function (a, b) { return new Date(b.run.timestamp || 0) - new Date(a.run.timestamp || 0); });
      if (emptyText) emptyText.textContent = 'No failed or waiting tasks. Everything ran fine.';
    }
    // Silent background refresh: if the list would look exactly the
    // same, do not touch the DOM at all — no flash, no scroll jump.
    // A tab switch or a new/changed run changes the signature, so
    // those still rebuild.
    var sig = currentLogTab + '|' + items.map(function (it) {
      var r = it.run;
      return (it.job.id || it.job.name) + '|' + (r.timestamp || '') + '|' +
        String(r.status || (r.success ? 'COMPLETED' : 'FAILED')).toUpperCase() + '|' +
        safeNum(r.files, 0) + '|' + (r.size || 0) + '|' + (r.error || '') + '|' + (it.waiting ? 'W' : '') + '|' +
        (r.startedAt || '') + '|' + (r.origin || '');
    }).join('\n');
    if (sig === lastLogsSig) {
      // The list is unchanged, so the DOM is left alone (no flicker)
      // — but the empty state still has to match: after a Full-log
      // detour the list is empty AND the empty message is hidden,
      // and this early return used to leave the page blank white.
      if (empty) empty.style.display = items.length ? 'none' : 'block';
      return;
    }
    lastLogsSig = sig;
    list.innerHTML = '';
    if (!items.length) { if (empty) empty.style.display = 'block'; return; }
    if (empty) empty.style.display = 'none';
    items.forEach(function (it) {
      var status = it.waiting ? 'WAITING' : null;
      list.appendChild(runRow(it, status));
    });
  }
  async function loadFullLog() {
    var box = $('logsFullBox'); if (!box) return;
    if (!api || typeof api.getAppLog !== 'function') {
      box.textContent = 'Log API is not available.';
      return;
    }
    try {
      var res = await api.getAppLog();
      fullLogLines = (res && Array.isArray(res.lines)) ? res.lines : [];
    } catch (e) { fullLogLines = ['[ERROR] Could not load the log: ' + (e && e.message ? e.message : 'unknown error')]; }
    renderFullLog();
  }
  function renderFullLog() {
    var box = $('logsFullBox'); if (!box) return;
    var level = $('logsLevelFilter') ? $('logsLevelFilter').value : 'all';
    var q = $('logsSearch') ? $('logsSearch').value.trim().toLowerCase() : '';
    var visible = fullLogLines.filter(function (l) {
      if (level !== 'all' && logLevelOf(l) !== level) return false;
      if (q && String(l).toLowerCase().indexOf(q) === -1) return false;
      return true;
    });
    // Silent background refresh: same filter + same lines means the
    // box already shows exactly this — leave the DOM alone.
    var sig = level + '|' + q + '|' + visible.join('\n');
    if (sig === lastFullLogSig) return;
    lastFullLogSig = sig;
    // Keep the reader's place: only follow the tail when he was
    // already at the bottom; otherwise restore his scroll position
    // instead of yanking him to the end every 10 seconds.
    var atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 4;
    var prevTop = box.scrollTop;
    box.innerHTML = '';
    if (!visible.length) {
      box.textContent = fullLogLines.length ? 'No log lines match this filter.' : 'No log lines yet. Run a backup or wait for a scheduled one to see activity here.';
      return;
    }
    visible.forEach(function (l) {
      var div = document.createElement('div');
      div.className = 'log-line log-' + logLevelOf(l).toLowerCase();
      div.textContent = String(l);
      box.appendChild(div);
    });
    box.scrollTop = atBottom ? box.scrollHeight : prevTop;
  }
  function compressionLabel(job) {
    var c = (job.compression || (job.raw && job.raw.compression) || 'standard').toLowerCase();
    if (c === 'none') return 'No compression — plain files';
    if (c === 'advanced') return 'Advanced — Deflate level 9';
    return 'Standard — Deflate level 6';
  }
  /* ---------- Jobs page 02: table + details panel ---------- */
  var jobsSelectedId = null; // id of the job shown in the details panel
  /* Live % for the Jobs details progress bar (dictation #2). The map
     keeps the last known % per running job (by id, falling back to
     the lowercase name) so a re-render mid-run keeps the bar instead
     of resetting it. A pct of null means "running, no % reported
     yet" — never a fake number. */
  var jobProgressByKey = {};
  function jobProgressKey(job) {
    if (!job) return null;
    if (job.id) return 'id:' + job.id;
    if (job.name) return 'name:' + String(job.name).toLowerCase();
    return null;
  }
  function updateJobsProgressBar(pct, sub) {
    var pctEl = $('jobsDetailsProgressPct');
    var fill = $('jobsDetailsProgressFill');
    var subEl = $('jobsDetailsProgressSub');
    if (pct === null || pct === undefined) {
      if (pctEl) pctEl.textContent = '—';
      if (fill) fill.style.width = '0%';
      if (subEl) subEl.textContent = 'Running…';
      return;
    }
    var p = Math.max(0, Math.min(100, Number(pct) || 0));
    if (pctEl) pctEl.textContent = Math.round(p) + '%';
    if (fill) fill.style.width = p + '%';
    if (subEl) subEl.textContent = sub || 'Running…';
  }
  function selectedJob() {
    if (!jobsSelectedId) return null;
    var found = jobs.filter(function (j) { return j.id === jobsSelectedId; });
    return found.length ? found[0] : null;
  }
  function renderJobsView() {
    var body = $('jobsTableBody');
    if (!body) return;
    /* Every job, including never-run templates: a template is a real
       job with no runs yet, not a history entry to hide. */
    var list = jobs.slice();
    var set = function (id, v) { var el = $(id); if (el) el.textContent = v; };
    set('jobsChipTotal', String(list.length));
    set('jobsChipCompleted', String(list.filter(function (j) { return j.status === 'COMPLETED'; }).length));
    set('jobsChipRunning', String(list.filter(function (j) { return j.status === 'RUNNING'; }).length));
    set('jobsChipFailed', String(list.filter(function (j) { return j.status === 'FAILED'; }).length));
    var q = ($('jobsSearchInput') ? $('jobsSearchInput').value : '').trim().toLowerCase();
    var sf = $('jobsStatusFilter') ? $('jobsStatusFilter').value : 'all';
    var sort = $('jobsSortSelect') ? $('jobsSortSelect').value : 'newest';
    var visible = list.filter(function (j) {
      if (q && j.name.toLowerCase().indexOf(q) === -1 && (j.source || '').toLowerCase().indexOf(q) === -1) return false;
      if (sf !== 'all' && j.status !== sf) return false;
      return true;
    });
    visible.sort(function (a, b) {
      if (sort === 'name') return a.name.localeCompare(b.name);
      /* Never-run jobs have no last run: they sort last in "newest". */
      var ts = function (j) { return j.runs && j.runs.length ? new Date(j.timestamp || 0).getTime() : 0; };
      return sort === 'oldest' ? ts(a) - ts(b) : ts(b) - ts(a);
    });
    var sel = selectedJob();
    if (sel && visible.indexOf(sel) === -1) sel = null;
    // No auto-select (dictation #2): the details panel stays hidden
    // until the user clicks a row. jobsSelectedId only changes on a
    // click (or when the selected job leaves the visible list).
    jobsSelectedId = sel ? sel.id : null;
    body.innerHTML = '';
    var empty = $('jobsEmptyState');
    if (empty) empty.style.display = list.length === 0 ? 'block' : 'none';
    if (list.length && visible.length === 0) {
      body.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:18px;">No matching jobs — try a different search or filter.</td></tr>';
    }
    visible.forEach(function (job) {
      var tr = document.createElement('tr');
      if (sel && job.id === sel.id) tr.classList.add('selected');
      var sched = job.schedule || (job.raw && job.raw.schedule) || null;
      tr.innerHTML = '<td class="job-name-cell"></td><td></td><td class="jobs-src-cell"></td><td></td><td></td><td></td>';
      tr.querySelector('.job-name-cell').textContent = job.name;
      var tds = tr.querySelectorAll('td');
      tds[1].innerHTML = '<span class="pill ' + (job.type === 'TEMPLATE' ? 'pill-template' : job.type === 'INCREMENTAL' ? 'pill-incremental' : 'pill-full') + '">' + (job.type === 'TEMPLATE' ? 'Template' : job.type === 'INCREMENTAL' ? 'Incremental' : 'Full') + '</span>';
      /* Sources shows just the folder name (full path on hover): the
         full path is in the details panel and would push the Status
         column off-screen. */
      var srcName = job.source ? job.source.replace(/[/\\]+$/, '').split(/[/\\]/).pop() : '—';
      tds[2].textContent = srcName;
      if (job.source) tds[2].title = job.source;
      tds[3].textContent = scheduleLabel(sched) || 'Manual only';
      tds[4].textContent = job.runs && job.runs.length ? formatDate(job.timestamp) : 'Never run';
      tds[5].innerHTML = '<span class="pill ' + pillClass(job.status, job.type) + '">' + escapeHtml(job.status) + '</span>';
      tr.addEventListener('click', function () { jobsSelectedId = job.id; renderJobsView(); });
      body.appendChild(tr);
    });
    renderJobsDetails(sel);
    var dis = !sel;
    ['jobsRunBtn', 'jobsEditBtn', 'jobsDeleteBtn', 'jobsDetailsRun', 'jobsDetailsRestore', 'jobsDetailsEdit'].forEach(function (id) { var b = $(id); if (b) b.disabled = dis; });
  }
  function renderJobsDetails(job) {
    var panel = $('jobsDetails'); if (!panel) return;
    // The panel appears only when a job is clicked (dictation #2):
    // on page open, with nothing selected, it is hidden entirely
    // and the table takes the full width.
    panel.style.display = job ? '' : 'none';
    var jl = document.querySelector('.jobs-layout'); if (jl) jl.classList.toggle('no-details', !job);
    var name = $('jobsDetailsName'), pill = $('jobsDetailsPill');
    var banner = $('jobsDetailsBanner'), bIco = $('jobsDetailsBannerIco'), bTitle = $('jobsDetailsBannerTitle'), bSub = $('jobsDetailsBannerSub');
    var listEl = $('jobsDetailsList'), waitEl = $('jobsDetailsWaiting');
    if (!job) {
      if (name) name.textContent = 'No job selected';
      if (pill) { pill.className = 'pill'; pill.textContent = '—'; }
      if (banner) { banner.classList.remove('warn', 'bad'); banner.classList.add('idle'); }
      if (bIco) bIco.textContent = 'ⓘ';
      if (bTitle) bTitle.textContent = 'No jobs yet';
      if (bSub) bSub.textContent = 'Create your first backup job to protect your files.';
      if (listEl) listEl.innerHTML = '';
      if (waitEl) waitEl.innerHTML = '';
      var sb0 = $('jobsDetailsStop'); if (sb0) sb0.style.display = 'none';
      return;
    }
    if (name) name.textContent = job.name;
    if (pill) { pill.className = 'pill ' + pillClass(job.status, job.type); pill.textContent = job.status; }
    // Stop is visible only while THIS job is actually running; the
    // jobs-updated refresh at run end hides it again.
    var stopBtn = $('jobsDetailsStop');
    if (stopBtn) stopBtn.style.display = job.running ? '' : 'none';
    if (banner) {
      banner.classList.remove('warn', 'bad', 'idle');
      if (job.status === 'COMPLETED') {
        if (bIco) bIco.textContent = '✓';
        if (bTitle) bTitle.textContent = 'Last Backup: Completed';
        if (bSub) bSub.textContent = formatDashboardTime(job.timestamp);
      } else if (job.status === 'FAILED') {
        banner.classList.add('bad');
        if (bIco) bIco.textContent = '!';
        if (bTitle) bTitle.textContent = 'Last Backup: Failed';
        if (bSub) bSub.textContent = 'Failed at ' + formatDashboardTime(job.timestamp);
      } else if (job.status === 'RUNNING') {
        banner.classList.add('idle');
        if (bIco) bIco.textContent = '◷';
        if (bTitle) bTitle.textContent = 'Backup running';
        if (bSub) bSub.textContent = 'Started ' + formatDashboardTime(job.timestamp);
      } else {
        banner.classList.add('idle');
        if (bIco) bIco.textContent = 'ⓘ';
        if (bTitle) bTitle.textContent = job.runs && job.runs.length ? 'Last Backup: ' + job.status : 'Never run yet';
        if (bSub) bSub.textContent = job.runs && job.runs.length ? formatDashboardTime(job.timestamp) : 'Run this job to create its first backup.';
      }
    }
    if (listEl) {
      listEl.innerHTML = '';
      var sched = job.schedule || (job.raw && job.raw.schedule) || null;
      var enc = job.encryptionEnabled === true || (job.raw && job.raw.encryptionEnabled === true);
      var rows = [
        ['Backup Type', job.type === 'TEMPLATE' ? '—' : job.type === 'INCREMENTAL' ? 'Incremental' : 'Full'],
        ['Sources', job.source || '—'],
        ['Destination', job.destination || '—'],
        ['Schedule', scheduleLabel(sched) || 'Manual only'],
        ['Next run', nextRunText(job)],
        ['Compression', compressionLabel(job)],
        ['Encryption', enc ? 'Enabled (TechVision-only AES-256-GCM)' : 'Off'],
        ['Last Run Result', job.runs && job.runs.length ? job.status + ' — ' + formatDate(job.timestamp) : 'Never run'],
        ['Files Backed Up', job.runs && job.runs.length ? String(job.files) : '—'],
        ['Total Size', job.runs && job.runs.length ? formatBytes(job.size) : '—']
      ];
      rows.forEach(function (r) {
        var div = document.createElement('div');
        var dt = document.createElement('dt'); dt.textContent = r[0];
        var dd = document.createElement('dd'); dd.textContent = r[1]; dd.title = r[1];
        div.appendChild(dt); div.appendChild(dd); listEl.appendChild(div);
      });
    }
    if (waitEl) {
      waitEl.innerHTML = '';
      var w = waitingOf(job);
      if (w) {
        var wdiv = document.createElement('div');
        wdiv.className = 'job-waiting';
        wdiv.textContent = '⏳ Waiting for the ' + (w.which || 'source') + ' drive since ' + formatDate(w.since) + ' — ' + (w.path || '') + (w.label ? ' (volume "' + w.label + '")' : '');
        waitEl.appendChild(wdiv);
      }
    }
    // Progress bar under the details (dictation #2): shown only
    // while THIS job is running. The % comes from the live progress
    // map; a running job with no % reported yet shows "Running…"
    // with no fake number.
    var prog = $('jobsDetailsProgress');
    if (prog) {
      if (job && job.running) {
        prog.style.display = '';
        var pk = jobProgressKey(job);
        var last = pk ? jobProgressByKey[pk] : null;
        updateJobsProgressBar(last ? last.pct : null, last ? last.sub : null);
      } else {
        prog.style.display = 'none';
      }
    }
  }
  async function deleteSelectedJob() {
    var j = selectedJob();
    if (!j || !api || typeof api.deleteJob !== 'function') return;
    // Scoped confirmation (round 3): deleting a job removes its
    // template file and its run history. Cancel leaves everything
    // untouched — nothing is deleted until the user confirms.
    askConfirm('Delete "' + j.name + '"? This removes the job template file and its run history. This cannot be undone.', async function () {
      try {
        var res = await api.deleteJob(j.id);
        if (res && res.success) { toast('Job deleted', j.name + ' has been deleted.', 'success'); await refreshJobs(); }
        else toast('Delete failed', (res && res.error) || 'Could not delete job.', 'error');
      } catch (e) { toast('Delete error', e && e.message ? e.message : 'Could not delete job.', 'error'); }
    }, { title: 'Delete job?', yesLabel: 'Yes, delete job', noLabel: 'Keep job' });
  }

  /* ---------- stop a running backup ---------- */
  // One stop path for every Stop button (Jobs details, Dashboard row,
  // progress card): main matches the job id against the live runs
  // (falling back to the job name) and cancels the engine. The run
  // unwinds on its own; the jobs-updated refresh at the end hides
  // the button and shows the run as CANCELLED.
  async function stopJobById(jobId) {
    if (!jobId || !api || typeof api.stopBackup !== 'function') return;
    try {
      var res = await api.stopBackup(jobId);
      if (res && res.success) toast('Stopping backup', 'The backup is stopping — the partial files are removed.', '');
      else toast('Nothing to stop', (res && res.error === 'NOT_RUNNING') ? 'That backup is not running any more.' : ((res && res.error) || 'Could not stop the backup.'), 'error');
    } catch (e) { toast('Stop failed', e && e.message ? e.message : 'Could not stop the backup.', 'error'); }
  }
  async function stopSelectedJob() {
    var j = selectedJob();
    if (j) stopJobById(j.id);
  }

  /* ---------- TechVision Cloud ---------- */
  var cloudCfg = null;           // last cloud-get-config result
  var cloudSelectedUser = null;  // server user whose card is selected (shows Delete + Edit)
  var cloudEditingUser = null;   // server user open in the Edit form, if any
  var cloudPanel = 'home';       // 'home' | 'local' | 'server' | 'client' | 'mapdrive'
  var wgPanel = 'server';        // 'server' | 'nat' — WireGuard tabs
  var cloudSelected = null;      // saved server record being connected to
  var cloudPendingProbe = null;  // { fingerprint, certPem, changed } awaiting trust
  var cloudConn = null;          // { serverId, info } of the VIEWED connection
  // Every live connection, keyed by server record id: two records
  // for the same server (Mohamed / Mohamed 2) stay connected at the
  // same time — connecting one must never flip the other one to
  // "not connected". cloudConn above is the one the file browser is
  // showing; badges, the Map panel and the poller read this map.
  var cloudConns = {};
  var cloudPath = '';            // current remote path, '' = root, '/' separators
  var cloudTransferTimer = null;

  function cloudMissing() {
    toast('Cloud unavailable', 'Cloud API is not available in this build.', 'error');
    return true;
  }

  async function loadCloud() {
    if (!api || typeof api.cloudGetConfig !== 'function') return;
    try {
      cloudCfg = await api.cloudGetConfig();
      // Entry gate: while locked the config comes back empty — the
      // panels render with no servers and no clients, never the
      // saved ones.
      if (cloudCfg && cloudCfg.locked) {
        cloudCfg = { openMode: 'direct', server: { enabled: false, port: 8443, running: false, users: [], fingerprint: null, accessMode: 'normal', ddnsHostname: '' }, clients: [] };
      }
      renderCloudOpenMode();
      renderCloudHome();
      if (cloudPanel === 'local') renderCloudLocal();
      if (cloudPanel === 'server') renderCloudServer();
      if (cloudPanel === 'client') renderCloudClientList();
      if (cloudPanel === 'mapdrive') renderMapdrivePanel();
    } catch (e) {
      toast('Cloud', e && e.message ? e.message : 'Could not load Cloud settings.', 'error');
    }
  }

  /* WireGuard tabs (Server / Site-to-Site): one card visible at a
     time, like the Cloud tabs, so each tab fits the window height. */
  function showWgPanel(panel) {
    wgPanel = panel;
    var server = $('wgServerCard'); if (server) server.style.display = panel === 'server' ? '' : 'none';
    var nat = $('wgNatCard'); if (nat) nat.style.display = panel === 'nat' ? '' : 'none';
    document.querySelectorAll('[data-wg-tab]').forEach(function (t) { t.classList.toggle('active', t.getAttribute('data-wg-tab') === panel); });
    syncWgNav();
  }

  /* WireGuard sidebar highlight follows the open panel, like
     syncCloudNav does for Cloud: showView('wireguard') used to
     mark Overview active unconditionally, so clicking Site-to-Site
     changed the content but the highlight stayed on Overview. */
  function syncWgNav() {
    document.querySelectorAll('[data-nav="wireguard"], [data-nav="wireguard-site"]').forEach(function (b) { b.classList.remove('active'); });
    var btn = document.querySelector('[data-nav="' + (wgPanel === 'nat' ? 'wireguard-site' : 'wireguard') + '"]');
    if (btn) btn.classList.add('active');
  }

  function showCloudPanel(panel) {
    cloudPanel = panel;
    var modes = $('cloudModes'); if (modes) modes.style.display = panel === 'home' ? '' : 'none';
    // The "your own remote drive" intro belongs to the Cloud home only —
    // inside Server/Client it is just a repeated sentence above the panel.
    var ht = $('cloudViewHeadText'); if (ht) ht.style.display = panel === 'home' ? '' : 'none';
    var lp = $('cloudLocalPanel'); if (lp) lp.style.display = panel === 'local' ? '' : 'none';
    var sp = $('cloudServerPanel'); if (sp) sp.style.display = panel === 'server' ? '' : 'none';
    var cp = $('cloudClientPanel'); if (cp) cp.style.display = panel === 'client' ? '' : 'none';
    var mp = $('cloudMapPanel'); if (mp) mp.style.display = panel === 'mapdrive' ? '' : 'none';
    if (panel === 'local') renderCloudLocal();
    if (panel === 'server') renderCloudServer();
    if (panel === 'mapdrive') renderMapdrivePanel();
    if (panel === 'client') {
      // Open on the kind of server the user actually has: if the
      // current picker mode matches none of the saved servers, switch
      // it to the first server's mode so the list is never empty
      // while servers exist. An explicit picker click still filters
      // strictly to the picked kind.
      var saved = (cloudCfg && cloudCfg.clients) || [];
      if (saved.length) {
        var hasCurrent = saved.some(function (s) { return (s.accessMode || 'normal') === cloudClientAccess; });
        if (!hasCurrent) setClientAccess(saved[0].accessMode || 'normal');
      }
      renderCloudClientList(); if (cloudClientAccess === 'tailscale') populateCloudPeers(); if (cloudClientAccess === 'wireguard') populateCloudWgPeers();
    }
    syncCloudNav();
    if (panel === 'home') {
      var ov = document.querySelector('[data-nav="cloud"]');
      if (ov) ov.classList.add('active');
    }
    setBackTitle(panel === 'local' ? 'Cloud — Local' : panel === 'server' ? 'Cloud — Server' : panel === 'client' ? 'Cloud — Client' : panel === 'mapdrive' ? 'Cloud — Map network' : 'Cloud');
  }

  function renderCloudHome() {
    if (!cloudCfg) return;
    var s = cloudCfg.server || {};
    var badge = $('cloudServerModeBadge');
    if (badge) {
      badge.textContent = s.running ? 'Running' : 'Stopped';
      badge.className = 'pill ' + (s.running ? 'pill-completed' : 'pill-pending');
    }
    var sp = $('cloudServerModePort'); if (sp) sp.textContent = String(s.port || 8443);
    var su = $('cloudServerModeUsers'); if (su) su.textContent = String((s.users || []).length);
    var lb = $('cloudLocalModeBadge');
    if (lb) {
      // Local is the shared listener on the LAN, not the Cloud app
      // alone: the badge says Running while EITHER app serves (the
      // Backup server shares this address, port and certificate).
      var listening = !!(s.bindInfo && s.bindInfo.listenAddress);
      lb.textContent = listening ? 'Running' : 'Stopped';
      lb.className = 'pill ' + (listening ? 'pill-completed' : 'pill-pending');
    }
    var la = $('cloudLocalModeAddr'); if (la) la.textContent = (s.lanIPs && s.lanIPs.length) ? s.lanIPs[0] : '—';
    var lpo = $('cloudLocalModePort'); if (lpo) lpo.textContent = String(s.port || 8443);
    var cb = $('cloudClientModeBadge');
    var _liveCount = Object.keys(cloudConns).length;
    if (cb) {
      cb.textContent = _liveCount ? 'Connected' + (_liveCount > 1 ? ' (' + _liveCount + ')' : '') : 'Not connected';
      cb.className = 'pill ' + (_liveCount ? 'pill-completed' : 'pill-pending');
    }
    var ca = $('cloudClientModeAddr'); if (ca) ca.textContent = cloudConn ? ((cloudConn.name || '—') + ' — user ' + (cloudConn.info && cloudConn.info.user ? cloudConn.info.user : '—')) : '—';
    var cc = $('cloudClientModeCount'); if (cc) cc.textContent = String(((cloudCfg.clients) || []).length);
  }

  /* ---------- Cloud access: Normal vs Tailscale VPN ----------
     The server and the client each have two ways to reach each other.
     Normal = public IP / DDNS + port forwarding. Tailscale = the
     server's 100.x address on the private Tailscale network, no port
     forwarding. The server itself listens on all interfaces either way;
     the mode only changes what the UI shows and what gets saved. */
  var cloudServerAccess = 'normal';
  var cloudClientAccess = 'normal';
  // Serializes Cloud server saves: an auto-save triggered by a blur can
  // otherwise race Start's own save, and two concurrent saves could both
  // try to start the server (main's save handler applies the config —
  // starting/stopping the server to match `enabled`).
  var cloudServerSaveQueue = Promise.resolve();

  // Server settings save themselves the moment anything changes — the
  // old "Save settings" button was the only thing standing between a
  // change and the config file, so it is gone. Silent on success (the
  // status pill / Tailscale line already show the result); a toast only
  // when the save fails. Note main's save handler also APPLIES the
  // config: flipping "Server enabled" on starts the server, off stops it.
  // The two failure shapes of cloud-server-save, said distinctly
  // (fix #17, known #2 follow-up): main saves the config BEFORE it
  // tries to start/stop the server, so a failure while applying is
  // NOT a failed save. Only a pre-save refusal (bad port, locked
  // gate) saved nothing. Either way the checkbox/pill must show the
  // true saved state afterwards — on an apply failure main flips
  // enabled back to false and saves that, so the toggle the user
  // just flipped is stale until the reload below.
  async function cloudServerSaveFailed(r, enabled, wasRunning, port) {
    await loadCloud();
    if (r && r.error === 'GATE_LOCKED') { toast('Save failed', 'The Cloud settings were not saved because the app is locked. Unlock the app first.', 'error'); return; }
    if (!(port >= 1 && port <= 65535)) { toast('Save failed', (r && r.error) || 'Could not save Cloud settings.', 'error'); return; }
    var verb = !enabled ? 'stopped' : wasRunning ? 'restarted' : 'started';
    toast('Cloud settings saved — server not ' + verb, 'The new settings were saved, but the server could not be ' + verb + ': ' + ((r && r.error) || 'unknown error'), 'warning');
  }

  function saveCloudServerSettings() {
    cloudServerSaveQueue = cloudServerSaveQueue.then(async function () {
      if (!api || typeof api.cloudServerSave !== 'function') { cloudMissing(); return; }
      try {
        var port = parseInt(($('cloudServerPort') || {}).value, 10);
        var enabled = $('cloudServerEnabled') ? $('cloudServerEnabled').checked : false;
        var wasRunning = cloudCfg && cloudCfg.server && cloudCfg.server.running;
        var r = await api.cloudServerSave({ enabled: enabled, port: port, accessMode: cloudServerAccess, ddnsHostname: ($('cloudServerDdns') || {}).value || '' });
        if (r && r.success) { await loadCloud(); }
        else await cloudServerSaveFailed(r, enabled, wasRunning, port);
      } catch (e) { await loadCloud(); toast('Save error', e && e.message ? e.message : 'Could not save Cloud settings.', 'error'); }
    });
    return cloudServerSaveQueue;
  }

  function setServerAccess(mode) {
    cloudServerAccess = mode === 'local' ? 'local' : mode === 'tailscale' ? 'tailscale' : mode === 'wireguard' ? 'wireguard' : 'normal';
    document.querySelectorAll('#cloudServerAccessSeg .seg-btn').forEach(function (b) { b.classList.toggle('active', b.getAttribute('data-access') === cloudServerAccess); });
    var hint = $('cloudServerAccessHint');
    if (hint) hint.textContent = cloudServerAccess === 'local'
      ? 'Clients on the same network use the LAN address below + this port. No internet, no VPN, no port forwarding.'
      : cloudServerAccess === 'tailscale'
        ? 'Clients on the same Tailscale network use the Tailscale address below + this port. No port forwarding needed.'
        : cloudServerAccess === 'wireguard'
          ? 'Clients on the same WireGuard tunnel use the tunnel address below + this port. No port forwarding needed.'
          : 'Clients use your public static IP or DDNS + this port (forward the port in your router).';
    var li = $('cloudLocalInfo'); if (li) li.style.display = cloudServerAccess === 'local' ? '' : 'none';
    var ti = $('cloudTailscaleInfo'); if (ti) ti.style.display = cloudServerAccess === 'tailscale' ? '' : 'none';
    var wi = $('cloudWireguardInfo'); if (wi) wi.style.display = cloudServerAccess === 'wireguard' ? '' : 'none';
    var fg = $('cloudForwardGuide'); if (fg) fg.style.display = cloudServerAccess === 'normal' ? '' : 'none';
    // The port is the port the server listens on in every mode — but
    // the "forward it in your router" note only applies to Normal
    // mode. In either VPN mode it was telling the user to forward a
    // port that needs no forwarding. Same for the Addresses block:
    // in VPN modes the public and LAN addresses are useless here
    // (the tunnel address above is the only one clients need), so
    // hide the whole block. Local mode has its own LAN-address field
    // above instead (the Addresses block's DDNS input does not apply
    // to it).
    var ph = $('cloudServerPortHint');
    if (ph) ph.textContent = cloudServerAccess === 'local'
      ? 'The port this server listens on. Clients connect to the LAN address above + this port — no port forwarding needed.'
      : cloudServerAccess === 'tailscale'
        ? 'The port this server listens on. Clients connect to the Tailscale address above + this port — no port forwarding needed.'
        : cloudServerAccess === 'wireguard'
          ? 'The port this server listens on. Clients connect to the WireGuard tunnel address above + this port — no port forwarding needed.'
          : 'Forward this TCP port in your router to this computer. Do not open DMZ — forward this one port only.';
    var af = $('cloudServerAddrsField'); if (af) af.style.display = cloudServerAccess === 'normal' ? '' : 'none';
    if (cloudServerAccess === 'local') refreshCloudLocalIp();
    if (cloudServerAccess === 'tailscale') refreshCloudTailscaleIp();
    if (cloudServerAccess === 'wireguard') refreshCloudWireguardIp();
  }

  /* Local mode: the LAN address clients need is this computer's own
     LAN address — from the config when it has one, otherwise detected
     on the spot (the config only learns it through Detect). */
  async function refreshCloudLocalIp() {
    var el = $('cloudLocalIp'); if (!el) return;
    var port = String((cloudCfg && cloudCfg.server && cloudCfg.server.port) || 8443);
    var ips = (cloudCfg && cloudCfg.server && cloudCfg.server.lanIPs) || (cloudDetectedAddresses && cloudDetectedAddresses.lanIPs) || [];
    if (!ips.length) {
      el.textContent = 'Detecting…';
      if (api && typeof api.cloudDetectIP === 'function') {
        try { var r = await api.cloudDetectIP(); if (r) { cloudDetectedAddresses = r; ips = r.lanIPs || []; } } catch (e) { /* fall through */ }
      }
    }
    el.textContent = ips.length
      ? ips.join(', ') + ' — give clients this address + port ' + port + '.'
      : 'No LAN address found — is this computer on a network?';
  }

  async function refreshCloudTailscaleIp() {
    var el = $('cloudTailscaleIp'); if (!el) return;
    if (!api || typeof api.vpnGetStatus !== 'function') { el.textContent = 'VPN module is not available.'; return; }
    el.textContent = 'Checking Tailscale…';
    try {
      var st = await api.vpnGetStatus();
      if (!st || !st.installed) el.textContent = 'Tailscale is not installed — install it from the VPN module.';
      else if (!st.connected) el.textContent = 'Tailscale is not connected on this computer — connect it from the VPN module.';
      else el.textContent = (st.selfIp || '—') + (st.tailnet ? '  (' + st.tailnet + ')' : '') + ' — give clients this address + port ' + String((cloudCfg && cloudCfg.server && cloudCfg.server.port) || 8443) + '.';
    } catch (e) { el.textContent = 'Could not read Tailscale status.'; }
  }

  /* Same idea as refreshCloudTailscaleIp, for the WireGuard tunnel:
     the address clients need is this computer's tunnel address —
     the server address when this machine is the hub, or the client
     tunnel address when it joined as a client (the Cloud server
     listens on all interfaces, so it is reachable on the tunnel
     interface either way). */
  async function refreshCloudWireguardIp() {
    var el = $('cloudWireguardIp'); if (!el) return;
    if (!api || typeof api.wgGetStatus !== 'function') { el.textContent = 'WireGuard module is not available.'; return; }
    el.textContent = 'Checking WireGuard…';
    try {
      var st = await api.wgGetStatus();
      var addr = null;
      if (st && st.serverRunning && st.server && st.server.address) addr = String(st.server.address).split('/')[0];
      else if (st && st.clientRunning && st.client && st.client.tunnelIp) addr = st.client.tunnelIp;
      if (!st || !st.installed) el.textContent = 'AmneziaWG is not installed — install it from the WireGuard module.';
      else if (!addr) el.textContent = 'WireGuard is not connected on this computer — start the server or connect the client from the WireGuard module.';
      else el.textContent = addr + ' — give clients this address + port ' + String((cloudCfg && cloudCfg.server && cloudCfg.server.port) || 8443) + '.';
    } catch (e) { el.textContent = 'Could not read WireGuard status.'; }
  }

  function setClientAccess(mode) {
    cloudClientAccess = mode === 'local' ? 'local' : mode === 'tailscale' ? 'tailscale' : mode === 'wireguard' ? 'wireguard' : 'normal';
    document.querySelectorAll('#cloudClientAccessSeg .seg-btn').forEach(function (b) { b.classList.toggle('active', b.getAttribute('data-access') === cloudClientAccess); });
    var hint = $('cloudClientAccessHint');
    if (hint) hint.textContent = cloudClientAccess === 'local'
      ? 'LAN address of the server on the same network — no internet, no VPN.'
      : cloudClientAccess === 'tailscale'
        ? 'Tailscale IP (100.x.x.x) of the server — pick a device below.'
        : cloudClientAccess === 'wireguard'
          ? 'WireGuard tunnel address (10.0.0.x) of the server — pick a device below.'
          : 'Public IP, DDNS hostname or LAN IP of the server.';
    var host = $('cloudClientHost');
    if (host) host.placeholder = cloudClientAccess === 'local' ? '192.168.1.10' : cloudClientAccess === 'tailscale' ? '100.64.0.1' : cloudClientAccess === 'wireguard' ? '10.0.0.1' : '203.0.113.10';
    var pf = $('cloudClientPeerField'); if (pf) pf.style.display = (cloudClientAccess === 'tailscale' || cloudClientAccess === 'wireguard') ? '' : 'none';
    /* Round 2 #7: the address field is the picker's output in VPN
       modes — typing it is redundant — so it hides there and shows
       only in Normal mode, where it is the only way to enter an
       address. The hidden input still holds the picker's value, so
       the connect logic reads it unchanged. Local mode types the
       address too, so the field shows there as well. */
    var hf = $('cloudClientHostField'); if (hf) hf.style.display = (cloudClientAccess === 'normal' || cloudClientAccess === 'local') ? '' : 'none';
    var apb = $('cloudClientWgAddPeerBtn'); if (apb) apb.style.display = cloudClientAccess === 'wireguard' ? '' : 'none';
    var pl = $('cloudClientPeerLabel');
    if (pl) pl.textContent = cloudClientAccess === 'wireguard' ? 'Pick a device from your WireGuard tunnel' : 'Pick a device from your Tailscale network';
    var ph2 = $('cloudClientPeerHint');
    if (ph2) ph2.textContent = cloudClientAccess === 'wireguard'
      ? 'Both devices must be on the same WireGuard tunnel — see the WireGuard module.'
      : 'Both devices must be on the same Tailscale network — see the VPN module.';
    if (cloudClientAccess === 'tailscale') populateCloudPeers();
    if (cloudClientAccess === 'wireguard') populateCloudWgPeers();
    renderCloudClientList();
  }

  // Signature of the last peer list the picker was built from. The list
  // is re-read on a timer while the client panel is open (see the
  // poller in the wiring), so a device that joins later appears on its
  // own — but rebuilding the <select> on every tick would close an open
  // dropdown and drop the selection, so an unchanged list is left alone.
  var lastCloudPeerSig = null;
  async function populateCloudPeers() {
    var sel = $('cloudClientPeer'); if (!sel) return;
    if (!sel.options.length) { var chk = document.createElement('option'); chk.value = ''; chk.textContent = 'Checking Tailscale…'; sel.appendChild(chk); }
    if (!api || typeof api.vpnGetStatus !== 'function') { sel.innerHTML = ''; var na = document.createElement('option'); na.value = ''; na.textContent = 'VPN module is not available.'; sel.appendChild(na); return; }
    var st;
    try { st = await api.vpnGetStatus(); }
    catch (e) { sel.innerHTML = ''; var oe = document.createElement('option'); oe.value = ''; oe.textContent = 'Could not read Tailscale status.'; sel.appendChild(oe); return; }
    var sig = JSON.stringify({ installed: !!st.installed, connected: !!st.connected, peers: (st.peers || []).map(function (p) { return [p.ip, p.name, p.online]; }) });
    if (sig === lastCloudPeerSig) return;
    lastCloudPeerSig = sig;
    var prevValue = sel.value;
    sel.innerHTML = '';
    if (!st || !st.installed) { var o1 = document.createElement('option'); o1.value = ''; o1.textContent = 'Tailscale is not installed — see the VPN module.'; sel.appendChild(o1); return; }
    if (!st.connected) { var o2 = document.createElement('option'); o2.value = ''; o2.textContent = 'Tailscale is not connected — connect it from the VPN module.'; sel.appendChild(o2); return; }
    var peers = st.peers || [];
    if (!peers.length) { var o3 = document.createElement('option'); o3.value = ''; o3.textContent = 'No other devices on your Tailscale network yet.'; sel.appendChild(o3); return; }
    var blank = document.createElement('option'); blank.value = ''; blank.textContent = 'Choose a device…'; sel.appendChild(blank);
    peers.forEach(function (p) {
      if (!p.ip) return;
      var o = document.createElement('option'); o.value = p.ip; o.textContent = p.name + ' — ' + p.ip + (p.online ? '' : ' (offline)');
      o.setAttribute('data-peer-name', p.name);
      sel.appendChild(o);
    });
    // A rebuild must not drop the device the user already picked.
    if (prevValue) { for (var i = 0; i < sel.options.length; i++) if (sel.options[i].value === prevValue) { sel.value = prevValue; break; } }
  }

  /* Same idea as populateCloudPeers, for the WireGuard tunnel: the
     picker lists the WireGuard peers (name + tunnel IP) and — when
     this machine is a client — the server it connects to
     (tunnelServer). Same signature guard so an open dropdown is
     never disturbed. */
  var lastCloudWgPeerSig = null;
  async function populateCloudWgPeers() {
    var sel = $('cloudClientPeer'); if (!sel) return;
    if (!sel.options.length) { var chk = document.createElement('option'); chk.value = ''; chk.textContent = 'Checking WireGuard…'; sel.appendChild(chk); }
    if (!api || typeof api.wgGetStatus !== 'function') { sel.innerHTML = ''; var na = document.createElement('option'); na.value = ''; na.textContent = 'WireGuard module is not available.'; sel.appendChild(na); return; }
    var st;
    try { st = await api.wgGetStatus(); }
    catch (e) { sel.innerHTML = ''; var oe = document.createElement('option'); oe.value = ''; oe.textContent = 'Could not read WireGuard status.'; sel.appendChild(oe); return; }
    var cands = (st.peers || []).map(function (p) { return [p.tunnelIp, p.name, p.online]; });
    if (st.tunnelServer && st.tunnelServer.tunnelIp) cands.push([st.tunnelServer.tunnelIp, 'Server', st.tunnelServer.online]);
    var sig = JSON.stringify({ installed: !!st.installed, serverRunning: !!st.serverRunning, clientRunning: !!st.clientRunning, peers: cands });
    if (sig === lastCloudWgPeerSig) return;
    lastCloudWgPeerSig = sig;
    var prevValue = sel.value;
    sel.innerHTML = '';
    if (!st || !st.installed) { var o1 = document.createElement('option'); o1.value = ''; o1.textContent = 'AmneziaWG is not installed — see the WireGuard module.'; sel.appendChild(o1); return; }
    if (!st.serverRunning && !st.clientRunning) { var o2 = document.createElement('option'); o2.value = ''; o2.textContent = 'WireGuard is not connected — start the server or connect the client from the WireGuard module.'; sel.appendChild(o2); return; }
    if (!cands.length) { var o3 = document.createElement('option'); o3.value = ''; o3.textContent = 'No other devices on your WireGuard tunnel yet.'; sel.appendChild(o3); return; }
    var blank = document.createElement('option'); blank.value = ''; blank.textContent = 'Choose a device…'; sel.appendChild(blank);
    cands.forEach(function (c) {
      if (!c[0]) return;
      var o = document.createElement('option'); o.value = c[0]; o.textContent = c[1] + ' — ' + c[0] + (c[2] ? '' : ' (offline)');
      o.setAttribute('data-peer-name', c[1]);
      sel.appendChild(o);
    });
    if (prevValue) { for (var i = 0; i < sel.options.length; i++) if (sel.options[i].value === prevValue) { sel.value = prevValue; break; } }
  }

  // Last detected addresses, kept so the Server panel can re-render
  // them (with the saved DDNS) without re-detecting every time.
  var cloudDetectedAddresses = null;
  function renderCloudServerAddresses() {
    var addrs = $('cloudServerAddrs'); if (!addrs) return;
    var lines = [];
    if (cloudDetectedAddresses) {
      var r = cloudDetectedAddresses;
      lines.push(r.publicIP ? 'Public (from outside): ' + r.publicIP : 'Public: unknown (no internet or detection failed)');
      if (r.lanIPs && r.lanIPs.length) lines.push('LAN (same network): ' + r.lanIPs.join(', '));
    }
    var ddns = cloudCfg && cloudCfg.server && cloudCfg.server.ddnsHostname;
    if (ddns) lines.push('DDNS: ' + ddns);
    addrs.textContent = lines.join(' — ') || 'Detect your addresses to see them here.';
  }

  // One shared listener, one bind: the text both server pages show
  // about the effective listen address (Phase 2, rewritten Phase
  // 4). The listener ALWAYS binds 0.0.0.0 now, and each app's
  // reachability is decided by ITS OWN mode at its own door
  // (per-app gate) — so the line names both apps' gates instead
  // of claiming a tunnel-only bind. A WireGuard-mode app is
  // reachable only inside the tunnel even though the socket is
  // on 0.0.0.0: a wrong-network client is refused 403 before
  // login. `lanOnly` is kept for call compatibility; the line no
  // longer needs it, because it describes both apps at once.
  function bindListenText(bindInfo, port, lanOnly) {
    if (!bindInfo || !bindInfo.listenAddress) return 'Listener is down — start a server to bring it up.';
    var p = String(port || 8443);
    var gateText = function (mode) {
      if (mode === 'local') return 'answers only to computers on the same network (plus this computer itself, 127.0.0.1)';
      if (mode === 'tailscale') return 'answers only to computers on the Tailscale network (plus this computer itself)';
      if (mode === 'wireguard') return 'answers only to computers inside the WireGuard tunnel (plus this computer itself)';
      if (mode === 'unknown') return 'refuses all clients until its access mode is fixed';
      return 'answers any client';
    };
    if (bindInfo.listenAddress === '0.0.0.0') {
      return 'Listening on 0.0.0.0:' + p + ' — the Cloud server ' + gateText(bindInfo.cloudMode) + '; the Backup server ' + gateText(bindInfo.backupMode) + '.';
    }
    return 'Listening on ' + bindInfo.listenAddress + ':' + p + ' — the Cloud server ' + gateText(bindInfo.cloudMode) + '; the Backup server ' + gateText(bindInfo.backupMode) + '.';
  }

  /* Local tab (Phase 2): the same-network way into this computer's
     own server — LAN address + port + fingerprint, straight from
     the server config (no new endpoint: the Local tab reads what
     cloud-get-config already returns). */
  function renderCloudLocal() {
    if (!cloudCfg) return;
    var s = cloudCfg.server || {};
    // Local is the shared listener on the LAN, not the Cloud app
    // alone: Running while EITHER app serves (the Backup server
    // shares this address, port and certificate). Showing the
    // Cloud app's pill here would say Stopped while the Backup
    // server is answering on the LAN.
    var listening = !!(s.bindInfo && s.bindInfo.listenAddress);
    var pill = $('cloudLocalPill');
    if (pill) {
      pill.textContent = listening ? 'Running' : 'Stopped';
      pill.className = 'pill ' + (listening ? 'pill-completed' : 'pill-pending');
    }
    var ips = (s.lanIPs && s.lanIPs.length) ? s.lanIPs : (cloudDetectedAddresses && cloudDetectedAddresses.lanIPs) || [];
    var addr = $('cloudLocalAddr'); if (addr) addr.textContent = ips.length ? ips.join(', ') : '—';
    var port = $('cloudLocalPort'); if (port) port.textContent = String(s.port || 8443);
    var info = $('cloudLocalInfo');
    if (info) {
      info.textContent = listening
        ? (ips.length ? ('Running — open it from any computer on the same network at ' + ips[0] + ':' + (s.port || 8443)) : 'Running — detect your addresses to see the LAN address.')
        : 'Not running — start the Cloud or Backup server first.';
    }
    var fp = $('cloudLocalFingerprint'); if (fp) fp.textContent = s.fingerprint || '—';
    var bl = $('cloudLocalBindLine'); if (bl) bl.textContent = bindListenText(s.bindInfo, s.port, s.bindInfo && s.bindInfo.listenerLanOnly);
    var btn = $('cloudLocalConnectBtn'); if (btn) btn.disabled = !listening || !ips.length;
  }

  function renderCloudServer() {
    if (!cloudCfg) return;
    var s = cloudCfg.server || {};
    var pill = $('cloudServerPill');
    if (pill) {
      pill.textContent = s.running ? 'Running' : 'Stopped';
      pill.className = 'pill ' + (s.running ? 'pill-completed' : 'pill-pending');
    }
    var info = $('cloudServerInfo');
    if (info) {
      info.textContent = s.running
        ? ('Listening on port ' + (s.port || 8443) + ' — ' + (s.users || []).length + ' user(s)' + (s.fingerprint ? ' — fingerprint ' + s.fingerprint.slice(0, 16) + '…' : ''))
        : 'Not running';
    }
    var bl = $('cloudBindLine'); if (bl) bl.textContent = bindListenText(s.bindInfo, s.port, s.bindInfo && s.bindInfo.lanOnly && s.bindInfo.lanOnly.cloud);
    var en = $('cloudServerEnabled'); if (en) en.checked = !!s.enabled;
    var port = $('cloudServerPort'); if (port) port.value = String(s.port || 8443);
    var dd = $('cloudServerDdns'); if (dd) dd.value = s.ddnsHostname || '';
    renderCloudServerAddresses();
    var gp = $('cloudGuidePort'); if (gp) gp.textContent = String(s.port || 8443);
    var fp = $('cloudServerFactPort'); if (fp) fp.textContent = String(s.port || 8443);
    var fu = $('cloudServerFactUsers'); if (fu) fu.textContent = String((s.users || []).length);
    setServerAccess(s.accessMode || 'normal');
    var startBtn = $('cloudServerStartBtn');
    if (startBtn) startBtn.textContent = s.running ? '■ Stop server' : '▶ Start server';
    var list = $('cloudUsersList');
    if (list) {
      list.innerHTML = '';
      var users = s.users || [];
      if (!users.length) {
        var empty = document.createElement('div');
        empty.className = 'empty-state'; empty.style.display = '';
        empty.innerHTML = '<div class="big">👤</div><h3>No users yet</h3><p>Add at least one user before anyone can connect.</p>';
        list.appendChild(empty);
      }
      users.forEach(function (u) {
        var card = document.createElement('div');
        card.className = 'job-card' + (cloudSelectedUser === u.name ? ' selected' : '');
        // Click a row to select it — Delete and Edit appear beside
        // it, like the Jobs details-on-click pattern. Nothing is
        // deleted or edited by the click itself.
        card.addEventListener('click', function () {
          cloudSelectedUser = (cloudSelectedUser === u.name) ? null : u.name;
          if (cloudSelectedUser !== u.name) closeCloudUserEdit();
          renderCloudServer();
        });
        var body = document.createElement('div'); body.className = 'job-body';
        var h = document.createElement('h3'); h.className = 'job-name'; h.textContent = u.name;
        var meta = document.createElement('div'); meta.className = 'job-meta';
        var roots = (u.roots && u.roots.length) ? u.roots : [u.root];
        meta.textContent = (u.canWrite ? 'Read + write' : 'Read-only') + ' — ' + roots.join(' · ');
        meta.title = roots.join('\n');
        var acts = document.createElement('div'); acts.className = 'drawer-actions';
        if (cloudSelectedUser === u.name) {
          var edit = document.createElement('button'); edit.className = 'btn btn-sm'; edit.type = 'button'; edit.textContent = '✎ Edit user';
          edit.addEventListener('click', function (ev) { ev.stopPropagation(); openCloudUserEdit(u); });
          acts.appendChild(edit);
          var del = document.createElement('button'); del.className = 'btn btn-danger btn-sm'; del.type = 'button'; del.textContent = '🗑 Delete user';
          del.addEventListener('click', function (ev) {
            ev.stopPropagation();
            askConfirm('Delete user "' + u.name + '"? They will no longer be able to connect.', async function () {
              if (!api || typeof api.cloudUserRemove !== 'function') return cloudMissing();
              try {
                var r = await api.cloudUserRemove(u.name);
                if (r && r.success) { cloudSelectedUser = null; closeCloudUserEdit(); toast('User deleted', u.name + ' was removed.', 'success'); await loadCloud(); }
                else toast('Delete failed', (r && r.error) || 'Could not delete user.', 'error');
              } catch (e) { toast('Delete error', e && e.message ? e.message : 'Could not delete user.', 'error'); }
            });
          });
          acts.appendChild(del);
        }
        body.appendChild(h); body.appendChild(meta);
        card.appendChild(body); card.appendChild(acts);
        list.appendChild(card);
      });
    }
    // The edited user vanished (deleted from another view): close
    // the form instead of editing a ghost.
    if (cloudEditingUser && !(users || []).some(function (x) { return x.name === cloudEditingUser; })) closeCloudUserEdit();
    // Cloud Audit Log (Phase 4): lockouts + mode changes, loaded
    // with the Server panel — throttled inside loadCloudAudit.
    loadCloudAudit();
  }

  /* Cloud Audit Log (Phase 4): the persistent admin audit for the
     Cloud app — login lockouts (one entry per lockout, never per
     429) and access-mode switches. Same entry shape as the Backup
     Audit Log, newest first. The card is built here (no new
     markup in index.html) and reuses the page's own classes, so
     the Server panel keeps its design; the list shows the latest
     8 so the panel stays compact. */
  var cloudAuditEntries = null;
  var cloudAuditLoading = false;
  var cloudAuditLoadedAt = 0;
  async function loadCloudAudit() {
    if (!api || typeof api.cloudGetAudit !== 'function') return;
    if (cloudAuditLoading) return;
    if (cloudAuditEntries && (Date.now() - cloudAuditLoadedAt) < 30000) { renderCloudAudit(); return; }
    cloudAuditLoading = true;
    try {
      var r = await api.cloudGetAudit();
      if (r && r.success) { cloudAuditEntries = r.entries || []; cloudAuditLoadedAt = Date.now(); }
    } catch (e) { /* keep the previous list; the card says so */ }
    cloudAuditLoading = false;
    renderCloudAudit();
  }
  function renderCloudAudit() {
    var panel = $('cloudServerPanel'); if (!panel) return;
    var card = $('cloudAuditCard');
    if (!card) {
      card = document.createElement('div');
      card.className = 'card cloud-section';
      card.id = 'cloudAuditCard';
      panel.appendChild(card);
    }
    card.innerHTML = '';
    var title = document.createElement('h3');
    title.style.cssText = 'margin:0 0 4px;font-size:14px;';
    title.textContent = 'Audit Log — lockouts and mode changes' + (cloudAuditEntries ? ' (' + cloudAuditEntries.length + ')' : '');
    card.appendChild(title);
    var note = document.createElement('p');
    note.className = 'cloud-muted';
    note.style.cssText = 'margin:0 0 8px;';
    note.textContent = 'Recorded on this server: who was locked out, and when the access mode changed. Passwords are never written here.';
    card.appendChild(note);
    if (!cloudAuditEntries) {
      var loading = document.createElement('div');
      loading.className = 'cloud-muted';
      loading.textContent = cloudAuditLoading ? 'Loading…' : 'Could not load the Audit Log.';
      card.appendChild(loading);
      return;
    }
    if (!cloudAuditEntries.length) {
      var empty = document.createElement('div');
      empty.className = 'cloud-muted';
      empty.textContent = 'No lockouts or mode changes recorded yet.';
      card.appendChild(empty);
      return;
    }
    cloudAuditEntries.slice(0, 8).forEach(function (e) {
      var row = document.createElement('div');
      row.className = 'job-meta';
      row.style.cssText = 'padding:4px 0;border-top:1px solid var(--border);';
      row.textContent = (e.ts ? formatDate(e.ts) : '—') + ' — ' + (e.user || '—') + ' — ' + (e.action || '—') + ' — ' + (e.result || '—') + (e.detail ? ' — ' + e.detail : '');
      card.appendChild(row);
    });
  }

  // --- Edit user form (Server tab) ---
  function cloudEditRootRow(value) {
    var row = document.createElement('div');
    row.style.cssText = 'display:flex; gap:8px; margin-bottom:6px;';
    var input = document.createElement('input');
    input.type = 'text'; input.className = 'cloud-edit-root'; input.autocomplete = 'off';
    input.placeholder = 'D:\\ or D:\\HR'; input.style.flex = '1'; input.value = value || '';
    var browse = document.createElement('button');
    browse.className = 'btn'; browse.type = 'button'; browse.textContent = 'Browse…';
    browse.addEventListener('click', async function () {
      if (!api || typeof api.showOpenDialog !== 'function') return cloudMissing();
      try {
        var pick = await api.showOpenDialog({ properties: ['openDirectory'] });
        if (pick && !pick.canceled && pick.filePaths && pick.filePaths.length) input.value = pick.filePaths[0];
      } catch (e) { toast('Browse error', e && e.message ? e.message : 'Could not open the folder picker.', 'error'); }
    });
    var remove = document.createElement('button');
    remove.className = 'btn'; remove.type = 'button'; remove.textContent = '✕'; remove.title = 'Remove this folder';
    remove.addEventListener('click', function () {
      var rows = document.querySelectorAll('#cloudEditRoots .cloud-edit-root');
      if (rows.length <= 1) { toast('One folder is required', 'A user needs at least one folder.', 'warning'); return; }
      row.remove();
    });
    row.appendChild(input); row.appendChild(browse); row.appendChild(remove);
    return row;
  }
  // Phase 3: a LOCAL job's stable keys (same scheme as the
  // server's backupJobKeys — file key + id key). The Admin's
  // per-job restriction checklist in the Edit user form uses them.
  function bcLocalJobKeys(job) {
    var keys = [];
    if (job && typeof job.templateFile === 'string' && job.templateFile) keys.push('file:' + job.templateFile);
    if (job && job.id) keys.push('id:' + String(job.id));
    return keys;
  }
  function openCloudUserEdit(u) {
    cloudEditingUser = u.name;
    var t = $('cloudEditTitle'); if (t) t.textContent = u.name;
    var n = $('cloudEditName'); if (n) n.value = u.name;
    var p = $('cloudEditPass'); if (p) p.value = '';
    var w = $('cloudEditCanWrite'); if (w) w.checked = !!u.canWrite;
    var box = $('cloudEditRoots');
    if (box) {
      box.innerHTML = '';
      var roots = (u.roots && u.roots.length) ? u.roots : [u.root];
      roots.forEach(function (r) { box.appendChild(cloudEditRootRow(r)); });
    }
    var f = $('cloudUserEditForm'); if (f) { f.style.display = ''; f.scrollIntoView({ block: 'nearest' }); }
  }
  function closeCloudUserEdit() {
    cloudEditingUser = null;
    var f = $('cloudUserEditForm'); if (f) f.style.display = 'none';
  }

  function renderCloudClientList() {
    if (!cloudCfg) return;
    var list = $('cloudServersList');
    if (!list) return;
    list.innerHTML = '';
    // The list follows the Connection picker above it: pick WireGuard
    // and the Tailscale servers hide (and vice versa) — the picker
    // chooses which kind of server this panel is about, so a server
    // of another kind must not sit above the form for this kind.
    var mode = cloudClientAccess || 'normal';
    var servers = (cloudCfg.clients || []).filter(function (srv) {
      return (srv.accessMode || 'normal') === mode;
    });
    if (!servers.length) {
      var empty = document.createElement('div');
      empty.className = 'empty-state'; empty.style.display = '';
      var label = mode === 'wireguard' ? 'No WireGuard servers yet' : mode === 'tailscale' ? 'No Tailscale servers yet' : mode === 'local' ? 'No Local servers yet' : 'No servers yet';
      empty.innerHTML = '<div class="big">☁️</div><h3>' + label + '</h3><p>Add the server you want to open below.</p>';
      list.appendChild(empty);
    }
    servers.forEach(function (srv) {
      var card = document.createElement('div');
      card.className = 'job-card';
      var body = document.createElement('div'); body.className = 'job-body';
      var h = document.createElement('h3'); h.className = 'job-name'; h.textContent = srv.name;
      var meta = document.createElement('div'); meta.className = 'job-meta';
      meta.textContent = (srv.accessMode === 'tailscale' ? '🛡️ Tailscale' : srv.accessMode === 'wireguard' ? '🔐 WireGuard' : srv.accessMode === 'local' ? '🏠 Local' : '🌐 Normal') + ' — ' + srv.host + ':' + srv.port + ' — user ' + (srv.user || '—') + (srv.fingerprint ? ' — certificate trusted' : ' — not trusted yet') + (srv.hasPassword ? ' — password saved on this device' : '');
      var acts = document.createElement('div'); acts.className = 'drawer-actions';
      // Already connected to this server: say so instead of offering
      // Connect again — Disconnect lives here on the card too (round
      // 2 #8), next to the badge, so Connect / Disconnect / Forget
      // are all together on the card.
      if (cloudConns[srv.id]) {
        var badge = document.createElement('span'); badge.className = 'cloud-connected-badge'; badge.textContent = '● Connected';
        acts.appendChild(badge);
        var disc = document.createElement('button'); disc.className = 'btn btn-ghost btn-sm'; disc.type = 'button'; disc.textContent = 'Disconnect';
        disc.addEventListener('click', function () { cloudDisconnect(srv.id); });
        acts.appendChild(disc);
      } else {
        // One click when the password is saved on this device: connect
        // straight in (the main process uses the stored password). Without
        // one, the connect box opens and asks for it.
        var open = document.createElement('button'); open.className = 'btn btn-primary btn-sm'; open.type = 'button'; open.textContent = (srv.hasPassword && srv.fingerprint) ? 'Connect' : 'Open';
        open.addEventListener('click', function () {
          if (srv.hasPassword && srv.fingerprint) cloudConnectSaved(srv);
          else openCloudConnect(srv);
        });
        acts.appendChild(open);
      }
      var forget = null;
      if (srv.hasPassword) {
        forget = document.createElement('button'); forget.className = 'btn btn-ghost btn-sm'; forget.type = 'button'; forget.textContent = '🔑 Forget password';
        forget.addEventListener('click', async function () {
          if (!api || typeof api.cloudClientForgetPassword !== 'function') return cloudMissing();
          try {
            var r = await api.cloudClientForgetPassword(srv.id);
            if (r && r.success) {
              // Forget disconnects the server (main drops the session),
              // so the renderer must drop its side too: no Connected
              // badge, no file browser, no poller, no pending trust
              // offer and no connect box for that server. The card
              // re-renders from the reloaded config, which now has no
              // fingerprint — so nothing Trust-related shows until the
              // user trusts the server again on the next connect.
              if (cloudConns[srv.id]) await cloudDisconnect(srv.id);
              closeCloudConnect();
              toast('Cloud', 'Saved password forgotten — disconnected. The next open will ask for the user name and password again.', 'success');
              await loadCloud();
            } else toast('Forget failed', (r && r.error) || 'Could not forget the password.', 'error');
          }
          catch (e) { toast('Forget error', e && e.message ? e.message : 'Could not forget the password.', 'error'); }
        });
      }
      var del = document.createElement('button'); del.className = 'btn btn-danger btn-sm'; del.type = 'button'; del.textContent = '🗑 Remove';
      del.addEventListener('click', function () {
        askConfirm('Remove server "' + srv.name + '" from the list?', async function () {
          if (!api || typeof api.cloudClientRemove !== 'function') return cloudMissing();
          try {
            if (cloudConns[srv.id]) await cloudDisconnect(srv.id);
            await api.cloudClientRemove(srv.id); await loadCloud();
          }
          catch (e) { toast('Remove error', e && e.message ? e.message : 'Could not remove server.', 'error'); }
        });
      });
      if (forget) acts.appendChild(forget); acts.appendChild(del);
      body.appendChild(h); body.appendChild(meta); body.appendChild(acts);
      card.appendChild(body);
      list.appendChild(card);
    });
  }

  /* ---------- Backup Server (Phase 1, 2026-12-03) ---------- */
  // This machine's own Backup server — start/stop, access mode,
  // users. Mirrors the Cloud Server page (loadCloud /
  // renderCloudServer / setServerAccess / saveCloudServerSettings),
  // against backupServerGetConfig / backupServerSave / backupUser*.
  // The Backup server shares the Cloud listener (port 8443, one
  // cert): the port is display-only here, and the DDNS / Tailscale
  // names come from the Cloud config.
  var backupCfg = null;
  var backupServerAccess = 'local';
  // Serializes Backup server saves, like cloudServerSaveQueue does
  // for the Cloud server: an auto-save triggered by a blur can
  // otherwise race Start's own save.
  var backupServerSaveQueue = Promise.resolve();
  var backupSelectedUser = null;
  var backupEditingUser = null;
  // Whether the Admin job checklist in the Edit user form has
  // loaded — only then does a save send backupJobs.
  // (Moved here from the Cloud edit form, which no longer has one.)

  async function loadBackupServer() {
    if (!api || typeof api.backupServerGetConfig !== 'function') return;
    try {
      backupCfg = await api.backupServerGetConfig();
      // Entry gate: while locked the config comes back empty — the
      // page renders with no users and no clients, never the saved ones.
      if (backupCfg && backupCfg.locked) {
        backupCfg = { server: { enabled: false, port: 8443, running: false, users: [], accessMode: 'local', ddnsHostname: '' }, clients: [] };
      }
      renderBackupServer();
    } catch (e) {
      toast('Backup Server', e && e.message ? e.message : 'Could not load Backup Server settings.', 'error');
    }
  }

  function renderBackupServer() {
    if (!backupCfg) return;
    var s = backupCfg.server || {};
    var pill = $('bsPill');
    if (pill) {
      pill.textContent = s.running ? 'Running' : 'Stopped';
      pill.className = 'pill ' + (s.running ? 'pill-completed' : 'pill-pending');
    }
    var info = $('bsInfo');
    if (info) {
      info.textContent = s.running
        ? ('Listening on port ' + (s.port || 8443) + ' — ' + (s.users || []).length + ' user(s)')
        : 'Not running';
    }
    var bl = $('bsBindLine'); if (bl) bl.textContent = bindListenText(s.bindInfo, s.port, s.bindInfo && s.bindInfo.lanOnly && s.bindInfo.lanOnly.backup);
    var en = $('bsEnabled'); if (en) en.checked = !!s.enabled;
    var pd = $('bsPortDisplay'); if (pd) pd.textContent = String(s.port || 8443);
    var dd = $('bsDdns'); if (dd) dd.textContent = s.ddnsHostname || '—';
    var gp = $('bsGuidePort'); if (gp) gp.textContent = String(s.port || 8443);
    var fp = $('bsFactPort'); if (fp) fp.textContent = String(s.port || 8443);
    var fu = $('bsFactUsers'); if (fu) fu.textContent = String((s.users || []).length);
    setBackupServerAccess(s.accessMode || 'local');
    var startBtn = $('bsStartBtn');
    if (startBtn) startBtn.textContent = s.running ? '■ Stop server' : '▶ Start server';
    var list = $('bsUsersList');
    if (list) {
      list.innerHTML = '';
      var users = s.users || [];
      if (!users.length) {
        var empty = document.createElement('div');
        empty.className = 'empty-state'; empty.style.display = '';
        empty.innerHTML = '<div class="big">👤</div><h3>No users yet</h3><p>Add at least one user before anyone can connect.</p>';
        list.appendChild(empty);
      }
      users.forEach(function (u) {
        var card = document.createElement('div');
        card.className = 'job-card' + (backupSelectedUser === u.name ? ' selected' : '');
        // Click a row to select it — Delete and Edit appear beside
        // it, like the Jobs details-on-click pattern. Nothing is
        // deleted or edited by the click itself.
        card.addEventListener('click', function () {
          backupSelectedUser = (backupSelectedUser === u.name) ? null : u.name;
          if (backupSelectedUser !== u.name) closeBackupUserEdit();
          renderBackupServer();
        });
        var body = document.createElement('div'); body.className = 'job-body';
        var h = document.createElement('h3'); h.className = 'job-name'; h.textContent = u.name;
        var meta = document.createElement('div'); meta.className = 'job-meta';
        var roots = (u.roots && u.roots.length) ? u.roots : [];
        var role = bcRoleLabel(u.backupRole);
        meta.textContent = role + ' — ' + (roots.length ? roots.join(' · ') : 'any folder on the server (Admin)') + ((u.backupJobs && u.backupJobs.length) ? ' — restricted to ' + u.backupJobs.length + ' job key(s)' : '');
        meta.title = roots.join('\n');
        var acts = document.createElement('div'); acts.className = 'drawer-actions';
        if (backupSelectedUser === u.name) {
          var edit = document.createElement('button'); edit.className = 'btn btn-sm'; edit.type = 'button'; edit.textContent = '✎ Edit user';
          edit.addEventListener('click', function (ev) { ev.stopPropagation(); openBackupUserEdit(u); });
          acts.appendChild(edit);
          var del = document.createElement('button'); del.className = 'btn btn-danger btn-sm'; del.type = 'button'; del.textContent = '🗑 Delete user';
          del.addEventListener('click', function (ev) {
            ev.stopPropagation();
            askConfirm('Delete user "' + u.name + '"? They will no longer be able to connect.', async function () {
              if (!api || typeof api.backupUserRemove !== 'function') return cloudMissing();
              try {
                var r = await api.backupUserRemove(u.name);
                if (r && r.success) { backupSelectedUser = null; closeBackupUserEdit(); toast('User deleted', u.name + ' was removed.', 'success'); await loadBackupServer(); }
                else toast('Delete failed', (r && r.error) || 'Could not delete user.', 'error');
              } catch (e) { toast('Delete error', e && e.message ? e.message : 'Could not delete user.', 'error'); }
            });
          });
          acts.appendChild(del);
        }
        body.appendChild(h); body.appendChild(meta);
        card.appendChild(body); card.appendChild(acts);
        list.appendChild(card);
      });
    }
    // The edited user vanished (deleted from another view): close
    // the form instead of editing a ghost.
    if (backupEditingUser && !(users || []).some(function (x) { return x.name === backupEditingUser; })) closeBackupUserEdit();
  }

  // Server settings save themselves the moment anything changes —
  // the old "Save settings" button was the only thing standing
  // between a change and the config file, so it is gone. Silent on
  // success (the status pill already shows the result); a toast only
  // when the save fails. Note main's save handler also APPLIES the
  // config: flipping "Server enabled" on starts the server, off stops
  // it. main saves the config BEFORE it tries to start/stop the
  // server, so a failure while applying is NOT a failed save — the
  // checkbox/pill must show the true saved state afterwards, so an
  // apply failure reloads below (main flips enabled back to false
  // and saves that).
  async function backupServerSaveFailed(r, enabled, wasRunning) {
    await loadBackupServer();
    if (r && r.error === 'GATE_LOCKED') { toast('Save failed', 'The Backup Server settings were not saved because the app is locked. Unlock the app first.', 'error'); return; }
    var verb = !enabled ? 'stopped' : wasRunning ? 'restarted' : 'started';
    toast('Backup Server settings saved — server not ' + verb, 'The new settings were saved, but the server could not be ' + verb + ': ' + ((r && r.error) || 'unknown error'), 'warning');
  }

  function saveBackupServerSettings() {
    backupServerSaveQueue = backupServerSaveQueue.then(async function () {
      if (!api || typeof api.backupServerSave !== 'function') { cloudMissing(); return; }
      try {
        var enabled = $('bsEnabled') ? $('bsEnabled').checked : false;
        var wasRunning = backupCfg && backupCfg.server && backupCfg.server.running;
        var r = await api.backupServerSave({ enabled: enabled, accessMode: backupServerAccess });
        if (r && r.success) { await loadBackupServer(); }
        else await backupServerSaveFailed(r, enabled, wasRunning);
      } catch (e) { await loadBackupServer(); toast('Save error', e && e.message ? e.message : 'Could not save Backup Server settings.', 'error'); }
    });
    return backupServerSaveQueue;
  }

  function setBackupServerAccess(mode) {
    backupServerAccess = mode === 'normal' ? 'normal' : mode === 'tailscale' ? 'tailscale' : mode === 'wireguard' ? 'wireguard' : 'local';
    document.querySelectorAll('#bsAccessSeg .seg-btn').forEach(function (b) { b.classList.toggle('active', b.getAttribute('data-access') === backupServerAccess); });
    var hint = $('bsAccessHint');
    if (hint) hint.textContent = backupServerAccess === 'tailscale'
      ? 'Clients on the same Tailscale network use the Tailscale address below + this port. No port forwarding needed.'
      : backupServerAccess === 'wireguard'
        ? 'Clients on the same WireGuard tunnel use the tunnel address below + this port. No port forwarding needed.'
        : backupServerAccess === 'normal'
          ? 'Clients use your public static IP or DDNS + this port (forward the port in your router).'
          : 'Clients on the same network use this computer\'s LAN address + the port. No internet, no VPN, no port forwarding.';
    var ti = $('bsTailscaleInfo'); if (ti) ti.style.display = backupServerAccess === 'tailscale' ? '' : 'none';
    var wi = $('bsWireguardInfo'); if (wi) wi.style.display = backupServerAccess === 'wireguard' ? '' : 'none';
    // The forward guide only applies to Local / Normal — in either
    // VPN mode the tunnel address above is the only one clients need.
    var fg = $('bsForwardGuide'); if (fg) fg.style.display = (backupServerAccess === 'local' || backupServerAccess === 'normal') ? '' : 'none';
    var gt = document.querySelector('#bsForwardGuide .settings-guide-title');
    if (gt) gt.textContent = backupServerAccess === 'normal' ? 'To reach this server from outside' : 'To reach this server from the same network';
    var gl = $('bsGuideList');
    if (gl) {
      var port = String((backupCfg && backupCfg.server && backupCfg.server.port) || 8443);
      if (backupServerAccess === 'normal') {
        gl.innerHTML = '<li>Router: forward TCP port <b>' + port + '</b> to this computer\'s LAN address.</li><li>From outside, clients use your public static IP + this port.</li><li>From the same network, clients use the LAN address + this port.</li>';
      } else {
        gl.innerHTML = '<li>Clients use this computer\'s LAN address + port <b>' + port + '</b>.</li><li>No internet, no VPN and no port forwarding needed.</li>';
      }
    }
    // The Addresses block only applies to Local / Normal: in VPN
    // modes the tunnel address above is the only one clients need.
    var af = $('bsAddrsField'); if (af) af.style.display = (backupServerAccess === 'local' || backupServerAccess === 'normal') ? '' : 'none';
    var ad = $('bsAddrs');
    if (ad) ad.textContent = backupServerAccess === 'normal'
      ? 'Clients use your public static IP or DDNS + the port from outside, or the LAN address + the port from the same network.'
      : 'Clients use this computer\'s LAN address + the port from the same network.';
    if (backupServerAccess === 'tailscale') refreshBackupTailscaleIp();
    if (backupServerAccess === 'wireguard') refreshBackupWireguardIp();
  }

  async function refreshBackupTailscaleIp() {
    var el = $('bsTailscaleIp'); if (!el) return;
    if (!api || typeof api.vpnGetStatus !== 'function') { el.textContent = 'VPN module is not available.'; return; }
    el.textContent = 'Checking Tailscale…';
    try {
      var st = await api.vpnGetStatus();
      if (!st || !st.installed) el.textContent = 'Tailscale is not installed — install it from the VPN module.';
      else if (!st.connected) el.textContent = 'Tailscale is not connected on this computer — connect it from the VPN module.';
      else el.textContent = (st.selfIp || '—') + (st.tailnet ? '  (' + st.tailnet + ')' : '') + ' — give clients this address + port ' + String((backupCfg && backupCfg.server && backupCfg.server.port) || 8443) + '.';
    } catch (e) { el.textContent = 'Could not read Tailscale status.'; }
  }

  async function refreshBackupWireguardIp() {
    var el = $('bsWireguardIp'); if (!el) return;
    if (!api || typeof api.wgGetStatus !== 'function') { el.textContent = 'WireGuard module is not available.'; return; }
    el.textContent = 'Checking WireGuard…';
    try {
      var st = await api.wgGetStatus();
      var addr = null;
      if (st && st.serverRunning && st.server && st.server.address) addr = String(st.server.address).split('/')[0];
      else if (st && st.clientRunning && st.client && st.client.tunnelIp) addr = st.client.tunnelIp;
      if (!st || !st.installed) el.textContent = 'AmneziaWG is not installed — install it from the WireGuard module.';
      else if (!addr) el.textContent = 'WireGuard is not connected on this computer — start the server or connect the client from the WireGuard module.';
      else el.textContent = addr + ' — give clients this address + port ' + String((backupCfg && backupCfg.server && backupCfg.server.port) || 8443) + '.';
    } catch (e) { el.textContent = 'Could not read WireGuard status.'; }
  }

  // --- Edit user form (Backup Server tab) ---
  function bsEditRootRow(value) {
    var row = document.createElement('div');
    row.style.cssText = 'display:flex; gap:8px; margin-bottom:6px;';
    var input = document.createElement('input');
    input.type = 'text'; input.className = 'bs-edit-root'; input.autocomplete = 'off';
    input.placeholder = 'D:\\ or D:\\HR'; input.style.flex = '1'; input.value = value || '';
    var browse = document.createElement('button');
    browse.className = 'btn'; browse.type = 'button'; browse.textContent = 'Browse…';
    browse.addEventListener('click', async function () {
      if (!api || typeof api.showOpenDialog !== 'function') return cloudMissing();
      try {
        var pick = await api.showOpenDialog({ properties: ['openDirectory'] });
        if (pick && !pick.canceled && pick.filePaths && pick.filePaths.length) input.value = pick.filePaths[0];
      } catch (e) { toast('Browse error', e && e.message ? e.message : 'Could not open the folder picker.', 'error'); }
    });
    var remove = document.createElement('button');
    remove.className = 'btn'; remove.type = 'button'; remove.textContent = '✕'; remove.title = 'Remove this folder';
    // Any row may be removed — even the last: an Admin may have no
    // folders at all, and for a Viewer / Operator the server refuses
    // the save with a clear error instead of the form guessing.
    remove.addEventListener('click', function () { row.remove(); });
    row.appendChild(input); row.appendChild(browse); row.appendChild(remove);
    return row;
  }
  function openBackupUserEdit(u) {
    backupEditingUser = u.name;
    var t = $('bsEditTitle'); if (t) t.textContent = u.name;
    var n = $('bsEditName'); if (n) n.value = u.name;
    var p = $('bsEditPass'); if (p) p.value = '';
    var rl = $('bsEditRole'); if (rl) rl.value = u.backupRole || 'none';
    // Per-job restriction checklist. The form runs on the server
    // machine, so the server's own jobs are the local jobs
    // (api.getJobHistory). Each job contributes BOTH stable keys
    // (file + id); a ticked job stores both, so the restriction
    // survives a restart and a legacy-job edit. Unticked = not
    // stored; none ticked at all = unrestricted (all jobs).
    bsEditJobsLoaded = false;
    var jb = $('bsEditJobs');
    if (jb) {
      jb.innerHTML = '';
      var loading = document.createElement('span');
      loading.className = 'cloud-muted';
      loading.textContent = 'Loading jobs…';
      jb.appendChild(loading);
      var editingName = u.name;
      var allowed = Array.isArray(u.backupJobs) ? u.backupJobs : [];
      if (api && typeof api.getJobHistory === 'function') {
        api.getJobHistory().then(function (data) {
          if (backupEditingUser !== editingName) return; // form moved on
          var arr = Array.isArray(data) ? data : [];
          jb.innerHTML = '';
          if (!arr.length) {
            var none = document.createElement('span');
            none.className = 'cloud-muted';
            none.textContent = 'No jobs on this server yet — save the user first, then restrict after jobs exist.';
            jb.appendChild(none);
            bsEditJobsLoaded = true;
            return;
          }
          arr.forEach(function (job) {
            var keys = bcLocalJobKeys(job);
            var label = document.createElement('label');
            label.style.cssText = 'display:flex; gap:8px; align-items:center; margin-bottom:4px; font-size:13px;';
            var cb = document.createElement('input');
            cb.type = 'checkbox';
            cb.setAttribute('data-keys', JSON.stringify(keys));
            cb.checked = keys.some(function (k) { return allowed.indexOf(k) >= 0; });
            label.appendChild(cb);
            var nm = document.createElement('span');
            nm.textContent = (job.name || 'Unnamed Job') + (job.source ? ' — ' + job.source : '');
            label.appendChild(nm);
            jb.appendChild(label);
          });
          bsEditJobsLoaded = true;
        }).catch(function () {
          if (backupEditingUser !== editingName) return;
          jb.innerHTML = '';
          var err = document.createElement('span');
          err.className = 'cloud-muted';
          err.textContent = 'Could not load the server jobs — the restriction is left unchanged.';
          jb.appendChild(err);
        });
      } else {
        jb.innerHTML = '';
        var na = document.createElement('span');
        na.className = 'cloud-muted';
        na.textContent = 'Job list unavailable — the restriction is left unchanged.';
        jb.appendChild(na);
      }
    }
    var box = $('bsEditRoots');
    if (box) {
      box.innerHTML = '';
      var roots = (u.roots && u.roots.length) ? u.roots : [''];
      roots.forEach(function (r) { box.appendChild(bsEditRootRow(r)); });
    }
    var f = $('bsUserEditForm'); if (f) { f.style.display = ''; f.scrollIntoView({ block: 'nearest' }); }
  }
  function closeBackupUserEdit() {
    backupEditingUser = null;
    var f = $('bsUserEditForm'); if (f) f.style.display = 'none';
  }

  /* ---------- Backup Client (Phase 2): full remote Backup control ---------- */
  // The Backup Client tab connects to a Backup server with its OWN
  // login, certificate pinning and session (the connect flow below
  // mirrors cloudConnectFlow, but against backup-client.js), then manages the
  // SERVER's backups: create / edit / delete / run / stop / restore
  // jobs, browse the server's folders to pick sources and
  // destinations, read the Audit Log (Admin) and manage the server's
  // disks (Admin). Everything executes on the server, through the
  // server's own engine — the client is a remote control, never a
  // backup runner. The server enforces the Backup role on EVERY
  // command (a forbidden command is refused with 403, a stale edit
  // with 409); the UI only hides buttons, it never grants anything.
  // Job and Master passwords never come back: the server strips
  // them before sending, and the client never asks for them. A new
  // job's password is sent once and stored in the SERVER vault.
  var bcServers = [];        // saved Backup servers (backupServerGetConfig)
  var bcConn = null;         // { serverId, name, host, port, user, backupRole }
  var bcClientAccess = 'local'; // picked Connection mode for the Backup client (Phase 2): 'local' | 'normal' | 'tailscale' | 'wireguard'
  var bcSection = 'jobs';    // jobs | history | logs | running | drives | audit
  var bcPendingProbe = null; // fingerprint waiting for the user to compare
  var bcData = {};           // section -> server payload (or { error, code })
  var bcPlatform = null;     // server platform from /api/backup/drives
  var bcBusy = false;
  var bcWired = false;
  var bcPollTimer = null;    // running/jobs refresh while connected
  var bcPollBusy = false;
  var bcEdit = null;         // { id, rev } while the job form edits
  // Hidden form state for the job being edited: its stored
  // include/exclude patterns, loaded by bcFillJobForm. The client
  // has NO pattern-editing UI, so the form must carry the stored
  // patterns through the save untouched — sending empty lists here
  // used to silently wipe a job's patterns on every remote edit.
  var bcJobPatterns = { include: [], exclude: [] };
  var bcExplorer = null;     // { target, path, canBrowseAll, absPath }
  var bcConfirmResolve = null;
  var bcDiskOp = null;       // { op, volume, diskNumber } while the disk modal is open
  var bcDisksData = null;    // last GET /api/backup/disks payload
  // Phase 3: notifications. bcNotifCursor is the last event id the
  // server sent ('' = not seeded yet); bcNotifSeen dedupes by id so
  // an event is never toasted twice; bcNotifs is the persistent
  // list (newest first, capped at 50) shown in the Backup Client
  // tab, so a missed toast is never lost.
  var bcNotifCursor = '';
  var bcNotifSeen = {};
  var bcNotifs = [];
  // Phase 3: render fingerprints — what the Jobs / Running tables
  // last painted. The 5s poll skips the (expensive) table rebuild
  // when nothing visible changed; a tab switch or Refresh always
  // repaints.
  var bcLastJobsFp = null;
  var bcLastRunningFp = null;
  // Phase 3: whether the Admin job checklist in the Edit user form
  // has loaded — only then does a save send backupJobs.
  var bsEditJobsLoaded = false;

  function bcCanWrite() {
    return !!bcConn && (bcConn.backupRole === 'operator' || bcConn.backupRole === 'admin');
  }
  function bcIsAdmin() {
    return !!bcConn && bcConn.backupRole === 'admin';
  }

  function bcRoleLabel(role) {
    if (role === 'viewer') return 'Viewer';
    if (role === 'operator') return 'Operator';
    if (role === 'admin') return 'Admin';
    return 'None';
  }

  function bcRoleText(role) {
    if (role === 'viewer') return 'Viewer — you can look, but not change anything.';
    if (role === 'operator') return 'Operator — you can create, edit, run, stop, delete and restore jobs.';
    if (role === 'admin') return 'Admin — everything, plus the Audit Log and full Server Disk Management.';
    return 'None';
  }

  function bcPill(status) {
    var s = String(status || 'pending').toLowerCase();
    var cls = s === 'completed' ? 'pill-completed' : s === 'failed' ? 'pill-failed'
      : s === 'running' ? 'pill-running' : s === 'cancelled' ? 'pill-cancelled'
      : s === 'template' ? 'pill-template' : 'pill-pending';
    var el = document.createElement('span');
    el.className = 'pill ' + cls;
    el.textContent = s.charAt(0).toUpperCase() + s.slice(1);
    return el;
  }

  function bcDrivePill(status) {
    var el = document.createElement('span');
    if (status === 'ok') { el.className = 'pill pill-completed'; el.textContent = 'OK'; }
    else if (status === 'warning') { el.className = 'pill pill-pending'; el.textContent = 'Warning'; }
    else if (status === 'critical') { el.className = 'pill pill-failed'; el.textContent = 'Critical'; }
    else { el.className = 'pill pill-template'; el.textContent = 'Unknown'; }
    return el;
  }

  function bcEmpty(title, sub) {
    var d = document.createElement('div');
    d.className = 'empty-state'; d.style.display = '';
    var h = document.createElement('h3'); h.textContent = title; d.appendChild(h);
    if (sub) { var p = document.createElement('p'); p.textContent = sub; d.appendChild(p); }
    return d;
  }

  function bcBuildTable(headers, rows) {
    var wrap = document.createElement('div');
    wrap.className = 'jobs-table-wrap';
    var table = document.createElement('table');
    table.className = 'dash-table bc-table';
    var thead = document.createElement('thead');
    var hr = document.createElement('tr');
    headers.forEach(function (h) { var th = document.createElement('th'); th.textContent = h; hr.appendChild(th); });
    thead.appendChild(hr); table.appendChild(thead);
    var tbody = document.createElement('tbody');
    rows.forEach(function (row) {
      var tr = document.createElement('tr');
      row.forEach(function (cell) {
        var td = document.createElement('td');
        if (cell && typeof cell === 'object' && cell.nodeType) td.appendChild(cell);
        else td.textContent = (cell == null || cell === '' ? '—' : String(cell));
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    return wrap;
  }

  function bcButton(label, cls, onClick) {
    var b = document.createElement('button');
    b.className = 'btn ' + (cls || '');
    b.type = 'button';
    b.textContent = label;
    b.addEventListener('click', onClick);
    return b;
  }

  function bcScheduleText(sch) {
    if (!sch || !sch.enabled) return 'Not scheduled';
    var freq = String(sch.frequency || sch.type || 'Daily');
    var time = sch.time || '';
    var days = Array.isArray(sch.days) ? sch.days : [];
    var dayNames = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
    var dayText = days.length ? ' ' + days.map(function (d) { return dayNames[d] || d; }).join(', ') : '';
    if (freq.toLowerCase() === 'custom') return 'Custom' + dayText + (time ? ' ' + time : '');
    return freq.charAt(0).toUpperCase() + freq.slice(1).toLowerCase() + (time ? ' ' + time : '');
  }

  // The drive a job's destination lives on, for the "nearly full"
  // warning in the Jobs table. Windows: the drive letter. Linux:
  // the longest mountpoint that is a prefix of the path (so /
  // matches everything as the fallback).
  function bcDriveForPath(p) {
    var drives = (bcData.drives && bcData.drives.drives) || [];
    if (!p || !drives.length) return null;
    if (bcPlatform === 'win32') {
      var m = /^([A-Za-z]):/.exec(String(p));
      if (!m) return null;
      var want = m[1].toUpperCase() + ':';
      for (var i = 0; i < drives.length; i++) {
        if (String(drives[i].id || drives[i].name || '').toUpperCase() === want) return drives[i];
      }
      return null;
    }
    var best = null;
    for (var j = 0; j < drives.length; j++) {
      var mp = String(drives[j].name || '');
      if (!mp) continue;
      if (p === mp || p.indexOf(mp.replace(/\/$/, '') + '/') === 0) {
        if (!best || mp.length > String(best.name || '').length) best = drives[j];
      }
    }
    return best;
  }

  function bcSelectedTarget() {
    var sel = $('bcServerSelect');
    var id = sel ? sel.value : '';
    if (!id) return null;
    for (var i = 0; i < bcServers.length; i++) if (bcServers[i].id === id) return bcServers[i];
    return null;
  }

  function bcFillFromSelection() {
    if (bcConn) return; // the form shows the live connection while connected
    var saved = bcSelectedTarget();
    // A saved server brings its own mode with it; a new server
    // keeps whatever mode the picker already shows.
    if (saved) setBcAccess(saved.accessMode || 'local');
    var host = $('bcHost'), port = $('bcPort'), user = $('bcUser'), name = $('bcName');
    if (saved) {
      if (host) { host.value = saved.host; host.disabled = true; }
      if (port) { port.value = String(saved.port || 8443); port.disabled = true; }
      if (user) { user.value = saved.user || ''; user.disabled = true; }
      if (name) { name.value = saved.name || ''; name.disabled = true; }
    } else {
      if (host) { host.disabled = false; host.value = ''; }
      if (port) { port.disabled = false; port.value = '8443'; }
      if (user) { user.disabled = false; user.value = ''; }
      if (name) { name.value = ''; name.disabled = false; }
    }
  }

  function renderBcConnectForm() {
    var sel = $('bcServerSelect');
    if (sel) {
      var cur = sel.value;
      sel.innerHTML = '';
      var optNew = document.createElement('option'); optNew.value = ''; optNew.textContent = 'New server…'; sel.appendChild(optNew);
      bcServers.forEach(function (srv) {
        var o = document.createElement('option');
        o.value = srv.id;
        o.textContent = srv.name + ' — ' + srv.host + ':' + srv.port + ' — ' + (srv.user || '');
        sel.appendChild(o);
      });
      if (bcConn && bcServers.some(function (s) { return s.id === bcConn.serverId; })) sel.value = bcConn.serverId;
      else if (cur === '' || bcServers.some(function (s) { return s.id === cur; })) sel.value = cur;
    }
    var host = $('bcHost'), port = $('bcPort'), user = $('bcUser'), name = $('bcName');
    if (bcConn) {
      if (host) { host.value = bcConn.host; host.disabled = true; }
      if (port) { port.value = String(bcConn.port || 8443); port.disabled = true; }
      if (user) { user.value = bcConn.user || ''; user.disabled = true; }
      if (name) { name.value = bcConn.name || ''; name.disabled = true; }
    } else {
      bcFillFromSelection();
    }
    var conn = $('bcConnectBtn'); if (conn) conn.style.display = bcConn ? 'none' : '';
    var disc = $('bcDisconnectBtn'); if (disc) disc.style.display = bcConn ? '' : 'none';
    var ref = $('bcRefreshBtn'); if (ref) ref.style.display = bcConn ? '' : 'none';
    var tabs = $('bcTabs'); if (tabs) tabs.style.display = (bcConn && bcConn.backupRole !== 'none') ? '' : 'none';
    var auditTab = $('bcAuditTab'); if (auditTab) auditTab.style.display = bcIsAdmin() ? '' : 'none';
    var st = $('bcStatus');
    if (st) st.textContent = bcConn ? ('Connected to ' + bcConn.name + ' as ' + (bcConn.user || '') + '.') : 'Not connected';
    var rl = $('bcRoleLine');
    if (rl) {
      if (bcConn) { rl.style.display = ''; rl.textContent = 'Backup access: ' + bcRoleLabel(bcConn.backupRole) + ' — ' + bcRoleText(bcConn.backupRole); }
      else rl.style.display = 'none';
    }
    var np = $('bcNoPerm');
    if (np) np.style.display = (bcConn && bcConn.backupRole === 'none') ? '' : 'none';
    if (!bcPendingProbe) { var fp = $('bcFingerprintBox'); if (fp) fp.style.display = 'none'; }
    // The mode seg follows the selected mode (saved record's mode
    // on pick, the picker's own mode for a new server).
    setBcAccess(bcClientAccess);
  }

  function bcOfferTrust(probe, changed) {
    bcPendingProbe = { fingerprint: probe.fingerprint, certPem: probe.certPem, changed: !!changed };
    var ft = $('bcFingerprintText'); if (ft) ft.textContent = probe.fingerprint;
    var fb = $('bcFingerprintBox'); if (fb) fb.style.display = '';
    var btn = $('bcConnectBtn'); if (btn) btn.textContent = 'Trust & connect';
    toast(changed ? 'Server certificate changed' : 'Check the fingerprint',
      'Compare it with the fingerprint shown on the server, then press Trust & connect.', '');
  }

  // One command channel for every Phase 2 write. Returns the IPC
  // result ({ success, data } or { success:false, error, code,
  // conflict, job }); a GATE_LOCKED / auth failure is a normal
  // failed result, never a throw.
  async function bcCmd(action, payload) {
    if (!bcConn) return { success: false, error: 'Not connected to a server.' };
    if (!api || typeof api.backupClientCommand !== 'function') return cloudMissing();
    try {
      return await api.backupClientCommand(bcConn.serverId, action, payload || {});
    } catch (e) {
      return { success: false, error: e && e.message ? e.message : 'Could not reach the server.' };
    }
  }

  function bcCmdError(r) {
    if (!r) return 'Could not reach the server.';
    if (r.code === 'serverlocked') return 'The server\'s Master Password gate is locked. Unlock it on the server machine first, then try again.';
    if (r.code === 'nopermission') return 'Your Backup role does not allow this. ' + (r.error || '');
    if (r.code === 'unsupported') return 'This server does not support it: ' + (r.error || '');
    return r.error || 'Could not complete the command.';
  }

  // Backup Client connection mode (Phase 2): mirrors the Cloud
  // client's #cloudClientAccessSeg pattern — one seg, one hint and
  // one host placeholder per mode. Local = LAN host, Normal =
  // static IP/host, Tailscale = MagicDNS, WireGuard = tunnel
  // address. No peer picker here (the Cloud client's pickers list
  // Cloud peers); the address is typed, with the right suggestion
  // per mode. The WireGuard tunnel pre-check in bcConnect reads
  // this selected mode, not only a saved record.
  function setBcAccess(mode) {
    bcClientAccess = mode === 'normal' ? 'normal' : mode === 'tailscale' ? 'tailscale' : mode === 'wireguard' ? 'wireguard' : 'local';
    document.querySelectorAll('#bcAccessSeg .seg-btn').forEach(function (b) { b.classList.toggle('active', b.getAttribute('data-access') === bcClientAccess); });
    var hint = $('bcAccessHint');
    if (hint) hint.textContent = bcClientAccess === 'local'
      ? 'LAN address of the Backup server on the same network — no internet, no VPN.'
      : bcClientAccess === 'tailscale'
        ? 'Tailscale IP (100.x.x.x) or MagicDNS name of the Backup server.'
        : bcClientAccess === 'wireguard'
          ? 'WireGuard tunnel address (10.0.0.x) of the Backup server.'
          : 'Public static IP, DDNS hostname or LAN IP of the Backup server.';
    var host = $('bcHost');
    if (host) host.placeholder = bcClientAccess === 'local' ? '192.168.1.10' : bcClientAccess === 'tailscale' ? '100.64.0.1' : bcClientAccess === 'wireguard' ? '10.0.0.1' : 'e.g. 192.168.1.10 or server.ddns.net';
  }

  async function bcConnect() {
    if (bcBusy) return;
    if (!api || typeof api.backupClientProbe !== 'function' || typeof api.backupClientConnect !== 'function') return cloudMissing();
    var saved = bcSelectedTarget();
    var host = (($('bcHost') || {}).value || '').trim();
    var port = parseInt((($('bcPort') || {}).value || '8443'), 10);
    var user = (($('bcUser') || {}).value || '').trim();
    var password = (($('bcPass') || {}).value || '');
    var name = (($('bcName') || {}).value || '').trim() || host;
    if (!host) { toast('Server address needed', 'Enter the server address.', 'error'); return; }
    if (!port || port < 1 || port > 65535) { toast('Port needed', 'Port must be between 1 and 65535.', 'error'); return; }
    if (!user) { toast('User needed', 'Enter the Backup user name.', 'error'); return; }
    var btn = $('bcConnectBtn');
    bcBusy = true;
    if (btn) { btn.disabled = true; btn.textContent = 'Checking server…'; }
    try {
      // WireGuard mode: the tunnel has to be up before probing — a
      // down tunnel fails fast here instead of waiting out the 15s
      // probe timeout (same pre-check the Cloud client makes). The
      // SELECTED mode drives it: a new server has no saved record
      // yet, and a saved record's mode is already the selected one
      // (bcFillFromSelection sets it on pick).
      if (bcClientAccess === 'wireguard') {
        var wgCheck = await wgTunnelUpFor(host);
        if (!wgCheck.ok) { toast('WireGuard tunnel is down', wgCheck.error, 'error'); return; }
      }
      // No trusted certificate yet (or the trusted one changed):
      // probe first (nothing sensitive is sent to probe), then
      // trust its fingerprint — the same ceremony as the Cloud
      // client. The renderer never holds the certificate itself:
      // the probe returns it, and the fingerprint is compared
      // here before anything else happens.
      var probe = bcPendingProbe;
      var certPem = null;
      if (!probe && (!saved || !saved.fingerprint)) {
        probe = await api.backupClientProbe(host, port);
        if (!probe || !probe.success) { toast('Cannot reach server', (probe && probe.error) || 'Check the address and port.', 'error'); return; }
        if (saved && saved.fingerprint && probe.fingerprint !== saved.fingerprint) { bcOfferTrust(probe, true); return; }
        bcOfferTrust(probe, false);
        return;
      }
      if (!probe) {
        probe = await api.backupClientProbe(host, port);
        if (!probe || !probe.success) { toast('Cannot reach server', (probe && probe.error) || 'Check the address and port.', 'error'); return; }
        if (probe.fingerprint !== saved.fingerprint) { bcOfferTrust(probe, true); return; }
      }
      // Trust the probed fingerprint: the user pressed Trust &
      // connect after comparing it (first trust and changed
      // certificate alike). Saving stores the fingerprint + pinned
      // certificate for this server, exactly like the Cloud client.
      var targetId = saved ? saved.id : null;
      if (probe && probe.fingerprint !== (saved && saved.fingerprint)) {
        if (btn) btn.textContent = 'Saving…';
        var savedRec = await api.backupClientSave({
          id: targetId, name: name, host: host, port: port, user: user,
          fingerprint: probe.fingerprint, certPem: probe.certPem,
          accessMode: bcClientAccess,
          password: password || undefined,
        });
        if (!savedRec || !savedRec.success) { toast('Save failed', (savedRec && savedRec.error) || 'Could not save server.', 'error'); return; }
        targetId = savedRec.id;
        bcPendingProbe = null;
        var fb = $('bcFingerprintBox'); if (fb) fb.style.display = 'none';
      }
      certPem = probe.certPem;
      if (!password && !(saved && saved.hasPassword)) { toast('Password needed', 'Enter the password for user ' + user + '.', 'error'); return; }
      if (btn) btn.textContent = 'Connecting…';
      var r = await api.backupClientConnect({
        serverId: targetId, host: host, port: port, certPem: certPem, user: user, password: password || null,
        accessMode: bcClientAccess,
      });
      if (!r || !r.success) {
        var connErr = (r && r.error) || 'Wrong user name or password.';
        // The server's certificate changed since this record was
        // trusted: probe for the new fingerprint and offer to trust
        // it — never silently accept a different certificate.
        if (/certificat/i.test(connErr) && saved && saved.fingerprint) {
          var replacement = null;
          try { replacement = await api.backupClientProbe(host, port); } catch (e) {}
          if (replacement && replacement.success && replacement.fingerprint && replacement.fingerprint !== saved.fingerprint) {
            bcOfferTrust(replacement, true);
            return;
          }
        }
        toast('Connection failed', connErr, 'error');
        return;
      }
      var pass = $('bcPass'); if (pass) pass.value = '';
      bcConn = { serverId: targetId, name: name, host: host, port: port, user: (r.info && r.info.user) || user, backupRole: (r.info && r.info.backupRole) || 'none' };
      toast('Connected', 'Signed in as ' + bcConn.user + ' — Backup access: ' + bcRoleLabel(bcConn.backupRole) + '.');
      renderBcConnectForm();
      // A typed password was just saved on this device, so the
      // server list must re-render from the reloaded config.
      await loadBackupClient();
      if (bcConn.backupRole === 'none') {
        // Connected, but this user may not see any backups: the
        // server would refuse every fetch with 403, so say so
        // here instead of showing empty tables.
        renderBcConnectForm();
        return;
      }
      bcStartPoll();
      bcFetchAll();
    } catch (e) {
      toast('Connection failed', e && e.message ? e.message : 'Could not connect.', 'error');
    } finally {
      bcBusy = false;
      if (btn) {
        btn.disabled = false;
        btn.textContent = bcPendingProbe ? 'Trust & connect' : 'Connect';
      }
    }
  }

  async function bcDisconnect() {
    if (!bcConn) return;
    var id = bcConn.serverId;
    if (api && typeof api.backupClientDisconnect === 'function') {
      try { await api.backupClientDisconnect(id); } catch (e) {}
    }
    bcStopPoll();
    bcConn = null; bcData = {}; bcPlatform = null; bcPendingProbe = null; bcEdit = null; bcDisksData = null;
    // Phase 3: a disconnect drops the notification cursor and the
    // fingerprints, so the next connect re-seeds from scratch.
    bcNotifCursor = ''; bcNotifSeen = {}; bcNotifs = []; bcLastJobsFp = null; bcLastRunningFp = null;
    ['bcJobsWrap', 'bcHistoryWrap', 'bcLogsWrap', 'bcRunningWrap', 'bcDrivesWrap', 'bcAuditWrap', 'bcNotifWrap'].forEach(function (w) {
      var el = $(w); if (el) el.style.display = 'none';
    });
    renderBcNotifs();
    bcCloseJobForm(); bcCloseExplorer(); bcCloseRestore(); bcCloseConfirm(); bcCloseDiskModal();
    var btn = $('bcConnectBtn'); if (btn) btn.textContent = 'Connect';
    renderBcConnectForm();
    await loadBackupClient();
  }

  // Live progress: while connected, refresh the running list (and
  // the jobs list, so a finished run shows at once) every 5s. Only
  // the two light sections are polled — logs and history stay on
  // manual Refresh.
  function bcStartPoll() {
    bcStopPoll();
    bcPollTimer = setInterval(function () { bcPollTick(); }, 5000);
  }
  function bcStopPoll() {
    if (bcPollTimer) { clearInterval(bcPollTimer); bcPollTimer = null; }
  }
  async function bcPollTick() {
    if (!bcConn || bcPollBusy || !api || typeof api.backupClientFetch !== 'function') return;
    bcPollBusy = true;
    try {
      // Phase 3: the three poll sections go out together, not one
      // after another — a slow jobs fetch used to delay the running
      // list by a full round-trip. Each fetch fails on its own: a
      // dead notifications endpoint must not blank jobs/running.
      var results = await Promise.all([
        api.backupClientFetch(bcConn.serverId, 'running').catch(function (e) { return null; }),
        api.backupClientFetch(bcConn.serverId, 'jobs').catch(function (e) { return null; }),
        api.backupClientFetch(bcConn.serverId, 'notifications', bcNotifCursor).catch(function (e) { return null; }),
      ]);
      var run = results[0], jobs = results[1], notif = results[2];
      if (run && run.success) bcData.running = run.data;
      if (jobs && jobs.success) bcData.jobs = jobs.data;
      if (notif && notif.success) bcHandleNotifications(notif.data);
      // Phase 3: skip the table rebuild when nothing visible
      // changed — with hundreds of jobs the full rebuild on every
      // 5s tick was the slowest part of the tick (see the speed
      // probe: ~113 ms per rebuild for 300 rows).
      if (bcSection === 'running') {
        if (bcRunningFingerprint(bcData.running) !== bcLastRunningFp) renderBcSection('running');
      } else if (bcSection === 'jobs') {
        if (bcJobsFingerprint(bcData.jobs) !== bcLastJobsFp) renderBcSection('jobs');
      }
    } catch (e) {}
    bcPollBusy = false;
  }

  // Phase 3: cheap fingerprints of what the Jobs / Running tables
  // actually show. Two polls with the same fingerprint paint the
  // same table, so the rebuild is skipped. Everything the table
  // shows must be in the fingerprint — a missing field would
  // freeze a real change (the drive warnings under destinations
  // are in the jobs fingerprint for exactly that reason).
  function bcJobsFingerprint(data) {
    if (!data || data.error) return 'error:' + ((data && data.error) || '');
    var parts = ['restricted:' + (data.restricted === true ? '1' : '0'), 'write:' + (bcCanWrite() ? '1' : '0')];
    var jobs = data.jobs || [];
    for (var i = 0; i < jobs.length; i++) {
      var j = jobs[i];
      var sch = j.schedule || {};
      parts.push([j.id, j.name, j.source, j.destination, sch.enabled, sch.frequency, sch.time, (sch.days || []).join(','), j.lastRun, j.status].join('|'));
    }
    var drives = (bcData.drives && bcData.drives.drives) || [];
    for (var k = 0; k < drives.length; k++) parts.push('drive:' + drives[k].name + ':' + drives[k].status + ':' + drives[k].free);
    return parts.join('\n');
  }
  function bcRunningFingerprint(data) {
    if (!data || data.error) return 'error:' + ((data && data.error) || '');
    var parts = ['write:' + (bcCanWrite() ? '1' : '0')];
    var running = data.running || [];
    for (var i = 0; i < running.length; i++) {
      var r = running[i];
      var p = r.progress || {};
      parts.push([r.kind, r.jobId, r.name, r.status, p.pct, p.filesDone, p.filesTotal, p.bytesDone, p.bytesTotal, p.phase, p.currentFile, r.destination, r.files, r.error].join('|'));
    }
    return parts.join('\n');
  }

  // Phase 3: notifications. `data` is { events, latestId, seed }.
  // A seeded fetch (connect, or a server restart) only fills the
  // persistent list — old events must never spam toasts. A live
  // fetch toasts every event the client has not seen yet (deduped
  // by id, so a retry or an overlap never double-toasts), then
  // prepends it to the persistent list.
  function bcHandleNotifications(data) {
    if (!data || !Array.isArray(data.events)) return;
    var fresh = [];
    data.events.forEach(function (e) {
      if (!e || !e.id || bcNotifSeen[e.id]) return;
      bcNotifSeen[e.id] = true;
      bcNotifs.unshift(e);
      if (!data.seed) fresh.push(e);
    });
    if (bcNotifs.length > 50) bcNotifs.length = 50;
    if (data.latestId) bcNotifCursor = data.latestId;
    fresh.forEach(function (e) {
      var t = bcNotifText(e);
      toast(t.title, t.message, (e.type === 'disk-critical' || e.type === 'backup-failed') ? 'error' : 'warning');
    });
    renderBcNotifs();
  }
  function bcNotifText(e) {
    if (e.type === 'backup-failed') return { title: 'Backup failed', message: '"' + (e.jobName || 'Unnamed Job') + '" failed on the server.' + (e.error ? ' ' + e.error : '') };
    if (e.type === 'disk-critical') return { title: 'Server disk nearly full', message: 'Drive ' + (e.drive || '?') + ' is nearly full — ' + formatBytes(e.free || 0) + ' free of ' + formatBytes(e.total || 0) + '. Backups to this drive may fail.' };
    if (e.type === 'disk-warning') return { title: 'Server disk getting full', message: 'Drive ' + (e.drive || '?') + ' is getting full — ' + formatBytes(e.free || 0) + ' free of ' + formatBytes(e.total || 0) + '.' };
    return { title: 'Backup notification', message: e.type || '' };
  }
  // The persistent notification list, above the tabs: the newest 10
  // events, so a toast that scrolled away is never lost.
  function renderBcNotifs() {
    var wrap = $('bcNotifWrap');
    if (!wrap) return;
    if (!bcConn) { wrap.style.display = 'none'; wrap.innerHTML = ''; return; }
    wrap.style.display = '';
    wrap.innerHTML = '';
    var head = document.createElement('div');
    head.style.cssText = 'display:flex; align-items:center; gap:10px; margin-bottom:4px; flex-wrap:wrap;';
    var title = document.createElement('h3');
    title.style.cssText = 'margin:0; font-size:14px;';
    title.textContent = 'Notifications (' + bcNotifs.length + ')';
    head.appendChild(title);
    var hint = document.createElement('span');
    hint.className = 'bc-note'; hint.style.margin = '0';
    hint.textContent = 'Failed backups and nearly-full server disks, newest first.';
    head.appendChild(hint);
    wrap.appendChild(head);
    if (!bcNotifs.length) {
      var none = document.createElement('p');
      none.className = 'bc-note'; none.style.margin = '0';
      none.textContent = 'No notifications yet — a failed backup or a nearly-full server disk will appear here.';
      wrap.appendChild(none);
      return;
    }
    var list = document.createElement('div');
    list.style.cssText = 'max-height:180px; overflow:auto; display:flex; flex-direction:column; gap:6px;';
    bcNotifs.slice(0, 10).forEach(function (e) {
      var t = bcNotifText(e);
      var item = document.createElement('div');
      item.style.cssText = 'display:flex; gap:8px; align-items:baseline; font-size:13px;';
      var when = document.createElement('span');
      when.className = 'bc-note'; when.style.cssText = 'margin:0; white-space:nowrap;';
      when.textContent = e.ts ? formatDate(e.ts) : '';
      var msg = document.createElement('span');
      var b = document.createElement('b'); b.textContent = t.title + ': ';
      msg.appendChild(b);
      msg.appendChild(document.createTextNode(t.message));
      item.appendChild(when); item.appendChild(msg);
      list.appendChild(item);
    });
    wrap.appendChild(list);
    if (bcNotifs.length > 10) {
      var more = document.createElement('p');
      more.className = 'bc-note'; more.style.margin = '4px 0 0';
      more.textContent = 'And ' + (bcNotifs.length - 10) + ' older notification' + ((bcNotifs.length - 10 === 1) ? '' : 's') + '.';
      wrap.appendChild(more);
    }
  }

  async function bcFetchAll() {
    if (!bcConn) return;
    if (!api || typeof api.backupClientFetch !== 'function') return cloudMissing();
    var sections = ['jobs', 'history', 'logs', 'running', 'drives'];
    for (var i = 0; i < sections.length; i++) {
      try {
        var r = await api.backupClientFetch(bcConn.serverId, sections[i]);
        if (r && r.success) bcData[sections[i]] = r.data;
        else bcData[sections[i]] = { error: (r && r.error) || 'Could not load.', code: r && r.code };
      } catch (e) {
        bcData[sections[i]] = { error: e && e.message ? e.message : 'Could not load.' };
      }
    }
    var dr = bcData.drives;
    bcPlatform = dr && dr.platform ? dr.platform : null;
    // The server refused every section: the role was revoked
    // mid-session, or the server went away.
    if (bcData.jobs && bcData.jobs.code === 'nopermission') {
      toast('No Backup permission', 'This user has no Backup permission. Ask the server admin to grant Backup access for this user.', 'error');
      if (bcConn) bcConn.backupRole = 'none';
      renderBcConnectForm();
      return;
    }
    if (bcData.jobs && bcData.jobs.code === 'unreachable') {
      toast('Server unavailable', 'The server did not answer. Press Refresh to try again.', 'error');
      var st = $('bcStatus'); if (st) st.textContent = 'Server unavailable — press Refresh to try again.';
      return;
    }
    if (bcIsAdmin()) {
      var a = await bcCmd('audit', {});
      if (a && a.success) bcData.audit = a.data;
      else bcData.audit = { error: a ? bcCmdError(a) : 'Could not load the Audit Log.' };
    }
    // Phase 3: seed the notifications (recent events, no toasts)
    // so the persistent list is populated at connect / Refresh.
    // The 5s poll keeps it live from here.
    if (api && typeof api.backupClientFetch === 'function') {
      try {
        var n = await api.backupClientFetch(bcConn.serverId, 'notifications', '');
        if (n && n.success) bcHandleNotifications(n.data);
      } catch (e) {}
    }
    renderBcSection(bcSection);
  }

  // Fetch one section fresh from the server and re-render it if it is
  // still the visible tab. bcFetchAll only runs at connect / Refresh /
  // after a save, and the 5s poll only refreshes jobs + running — so
  // without this, History / Logs / Drives / Audit would show the
  // connect-time snapshot forever (a run that finished after connect
  // would never appear in History until Refresh). Fetching on tab
  // switch keeps every tab live without refetching everything.
  async function bcFetchSection(section) {
    if (!bcConn) return;
    if (section === 'audit') {
      if (!bcIsAdmin()) return;
      var a = await bcCmd('audit', {});
      if (a && a.success) bcData.audit = a.data;
      else bcData.audit = { error: a ? bcCmdError(a) : 'Could not load the Audit Log.' };
    } else {
      if (!api || typeof api.backupClientFetch !== 'function') return;
      try {
        var r = await api.backupClientFetch(bcConn.serverId, section);
        if (r && r.success) bcData[section] = r.data;
        else bcData[section] = { error: (r && r.error) || 'Could not load.', code: r && r.code };
      } catch (e) {
        bcData[section] = { error: e && e.message ? e.message : 'Could not load.' };
      }
    }
    if (bcSection === section) renderBcSection(section);
  }

  function bcShowTab(section) {
    bcSection = section;
    document.querySelectorAll('[data-bc-tab]').forEach(function (t) {
      t.classList.toggle('active', t.getAttribute('data-bc-tab') === section);
    });
    renderBcSection(section);
    // Jobs + Running are kept fresh by the 5s poll; the other tabs
    // fetch fresh data when shown (see bcFetchSection).
    if (section === 'history' || section === 'logs' || section === 'drives' || section === 'audit') bcFetchSection(section);
  }

  function renderBcSection(section) {
    var wraps = { jobs: 'bcJobsWrap', history: 'bcHistoryWrap', logs: 'bcLogsWrap', running: 'bcRunningWrap', drives: 'bcDrivesWrap', audit: 'bcAuditWrap' };
    Object.keys(wraps).forEach(function (k) { var el = $(wraps[k]); if (el) el.style.display = k === section ? '' : 'none'; });
    var wrap = $(wraps[section]);
    if (!wrap || !bcConn) return;
    wrap.innerHTML = '';
    var data = bcData[section];
    if (!data) { wrap.appendChild(bcEmpty('Loading…', 'Fetching from the server.')); return; }
    if (data.error) {
      var err = document.createElement('p'); err.className = 'bc-note'; err.textContent = data.error; wrap.appendChild(err);
      return;
    }
    if (section === 'jobs') { renderBcJobs(wrap, data.jobs || [], data.restricted === true); bcLastJobsFp = bcJobsFingerprint(data); }
    else if (section === 'history') renderBcHistory(wrap, data.runs || [], data.total);
    else if (section === 'logs') renderBcLogs(wrap, data.lines || []);
    else if (section === 'running') { renderBcRunning(wrap, data.running || []); bcLastRunningFp = bcRunningFingerprint(data); }
    else if (section === 'drives') renderBcDrives(wrap, data.drives || []);
    else if (section === 'audit') renderBcAudit(wrap, data.entries || []);
  }

  function renderBcJobs(wrap, jobs, restricted) {
    var head = document.createElement('div');
    head.style.cssText = 'display:flex; align-items:center; gap:10px; margin-bottom:4px; flex-wrap:wrap;';
    var title = document.createElement('h3');
    title.style.cssText = 'margin:0; font-size:14px;';
    title.textContent = 'Jobs on the server (' + jobs.length + ')';
    head.appendChild(title);
    // Phase 3: a restricted user may not create jobs (the server
    // refuses it with 403) — no Create button for them. Edit, run,
    // stop, delete and restore stay available for the jobs they
    // ARE allowed to manage.
    if (bcCanWrite() && !restricted) {
      var create = bcButton('+ Create job', 'btn-primary', function () { bcOpenJobForm(null); });
      create.id = 'bcCreateJobBtn';
      head.appendChild(create);
    }
    wrap.appendChild(head);
    var note = document.createElement('p');
    note.className = 'bc-note';
    note.textContent = restricted
      ? 'You are restricted to specific jobs — you only see and manage the jobs the server admin allowed for you.'
      : bcCanWrite()
        ? 'Jobs run on the server. Create, edit, run, stop, delete and restore from here — the server does the work.'
        : 'View only — your Backup role (Viewer) does not allow changing jobs.';
    wrap.appendChild(note);
    if (!jobs.length) { wrap.appendChild(bcEmpty('No jobs on the server', 'The server has no backup jobs yet.')); return; }
    var headers = ['Job', 'Source', 'Destination', 'Schedule', 'Last run', 'Status'];
    if (bcCanWrite()) headers.push('Actions');
    var rows = jobs.map(function (j) {
      var destCell = document.createElement('span');
      destCell.textContent = j.destination || '—';
      var drive = bcDriveForPath(j.destination);
      if (drive && (drive.status === 'warning' || drive.status === 'critical')) {
        destCell.appendChild(document.createElement('br'));
        var warn = document.createElement('div');
        warn.className = drive.status === 'critical' ? 'bc-crit-text' : 'bc-warn-text';
        warn.textContent = '⚠ ' + (drive.warning || 'This drive is running low on space.');
        destCell.appendChild(warn);
      }
      var row = [j.name || 'Unnamed Job', j.source || '—', destCell, bcScheduleText(j.schedule), j.lastRun ? formatDate(j.lastRun) : 'Never', bcPill(j.status)];
      if (bcCanWrite()) {
        var acts = document.createElement('div');
        acts.className = 'bc-actions';
        acts.appendChild(bcButton('Edit', 'btn-sm', function () { bcOpenJobForm(j.id); }));
        acts.appendChild(bcButton('Run', 'btn-sm', function () { bcRunJob(j); }));
        acts.appendChild(bcButton('Restore', 'btn-sm', function () { bcOpenRestore(j); }));
        acts.appendChild(bcButton('Delete', 'btn-sm btn-danger', function () { bcDeleteJob(j); }));
        row.push(acts);
      }
      return row;
    });
    wrap.appendChild(bcBuildTable(headers, rows));
  }

  function renderBcHistory(wrap, runs, total) {
    // Phase 3: the server caps history at 200 and reports the full
    // count as `total`, so the title still says how many runs there
    // really are. `total` missing (old payload) = runs.length.
    var count = (typeof total === 'number') ? total : runs.length;
    var title = document.createElement('h3');
    title.style.cssText = 'margin:0 0 4px;font-size:14px;';
    title.textContent = 'Run history (' + count + ')';
    wrap.appendChild(title);
    if (!runs.length) { wrap.appendChild(bcEmpty('No runs yet', 'No backup has run on the server yet.')); return; }
    var shown = runs.slice(0, 200);
    if (count > shown.length) {
      var note = document.createElement('p');
      note.className = 'bc-note';
      note.textContent = 'Showing the newest 200 of ' + count + ' runs.';
      wrap.appendChild(note);
    }
    var rows = shown.map(function (r) {
      return [r.jobName || 'Unnamed Job', r.type || 'full', bcPill(r.status), r.files || 0, formatBytes(r.size), formatDuration(r.duration), r.timestamp ? formatDate(r.timestamp) : '—', r.error || '—'];
    });
    wrap.appendChild(bcBuildTable(['Job', 'Type', 'Status', 'Files', 'Size', 'Duration', 'When', 'Error'], rows));
  }

  function renderBcLogs(wrap, lines) {
    var title = document.createElement('h3');
    title.style.cssText = 'margin:0 0 4px;font-size:14px;';
    title.textContent = 'Server log (last ' + lines.length + ' lines)';
    wrap.appendChild(title);
    if (!lines.length) { wrap.appendChild(bcEmpty('Log is empty', 'The server has not logged anything yet.')); return; }
    var list = document.createElement('div');
    list.className = 'bc-log-list';
    lines.forEach(function (l) { var d = document.createElement('div'); d.textContent = l; list.appendChild(d); });
    wrap.appendChild(list);
  }

  function bcProgressCell(p) {
    var cell = document.createElement('div');
    cell.className = 'bc-progress';
    if (!p) { cell.textContent = 'Starting…'; return cell; }
    var bar = document.createElement('div'); bar.className = 'bc-progress-bar';
    var fill = document.createElement('div'); fill.className = 'bc-progress-fill';
    fill.style.width = Math.min(100, Math.max(0, p.pct || 0)) + '%';
    bar.appendChild(fill); cell.appendChild(bar);
    var t = document.createElement('div'); t.className = 'bc-progress-text';
    var bits = [];
    if (typeof p.pct === 'number') bits.push(Math.round(p.pct) + '%');
    if (p.filesTotal) bits.push((p.filesDone || 0) + ' / ' + p.filesTotal + ' files');
    if (p.bytesTotal) bits.push(formatBytes(p.bytesDone || 0) + ' / ' + formatBytes(p.bytesTotal));
    if (p.phase) bits.push(p.phase);
    if (p.currentFile) bits.push(p.currentFile);
    t.textContent = bits.join(' · ') || 'Running…';
    cell.appendChild(t);
    return cell;
  }

  function renderBcRunning(wrap, running) {
    var title = document.createElement('h3');
    title.style.cssText = 'margin:0 0 4px;font-size:14px;';
    title.textContent = 'Running now';
    wrap.appendChild(title);
    if (!running.length) { wrap.appendChild(bcEmpty('Nothing running', 'No backup or restore is running on the server right now.')); return; }
    var rows = running.map(function (r) {
      var kind = r.kind === 'restore' ? 'Restore' : 'Backup';
      var status = r.status === 'completed' ? 'completed' : r.status === 'failed' ? 'failed' : 'running';
      var row = [r.name || 'Unnamed Job', kind, bcProgressCell(r.progress), bcPill(status)];
      if (r.status === 'failed' && r.error) row.push(r.error);
      else if (r.kind === 'restore' && r.destination) row.push('To: ' + r.destination);
      else row.push(r.files ? (r.files + ' files') : '—');
      if (bcCanWrite() && r.kind === 'backup' && r.status === 'running' && r.jobId) {
        var stop = document.createElement('div'); stop.className = 'bc-actions';
        stop.appendChild(bcButton('■ Stop', 'btn-sm btn-danger', function () { bcStopJob(r.jobId, r.name); }));
        row.push(stop);
      } else row.push('—');
      return row;
    });
    wrap.appendChild(bcBuildTable(['Job', 'What', 'Progress', 'Status', 'Detail', ''], rows));
  }

  function renderBcDrives(wrap, drives) {
    var title = document.createElement('h3');
    title.style.cssText = 'margin:0 0 4px;font-size:14px;';
    title.textContent = 'Disk Management — server drives (' + drives.length + ')';
    wrap.appendChild(title);
    var note = document.createElement('p');
    note.className = 'bc-note';
    note.textContent = bcIsAdmin()
      ? 'A drive warns when less than 10% or 5 GB is free, and is critical when less than 5% or 1 GB is free. As Admin you can also manage the server disks below.'
      : 'A drive warns when less than 10% or 5 GB is free, and is critical when less than 5% or 1 GB is free. Disk changes need an Admin.';
    wrap.appendChild(note);
    if (!drives.length) { wrap.appendChild(bcEmpty('No drives reported', 'The server could not list its drives.')); return; }
    var rows = drives.map(function (d) {
      var used = document.createElement('div');
      var bar = document.createElement('div'); bar.className = 'bc-drive-bar';
      var fill = document.createElement('div');
      fill.className = 'bc-drive-fill' + (d.status === 'critical' ? ' crit' : d.status === 'warning' ? ' warn' : '');
      fill.style.width = Math.min(100, Math.max(0, d.usedPct || 0)) + '%';
      bar.appendChild(fill); used.appendChild(bar);
      var pct = document.createElement('div'); pct.textContent = (d.usedPct || 0) + '% used'; used.appendChild(pct);
      var st = document.createElement('span');
      st.appendChild(bcDrivePill(d.status));
      if (d.warning) {
        st.appendChild(document.createElement('br'));
        var w = document.createElement('span');
        w.className = d.status === 'critical' ? 'bc-crit-text' : 'bc-warn-text';
        w.textContent = d.warning;
        st.appendChild(w);
      }
      return [d.name + (d.label ? ' (' + d.label + ')' : ''), d.filesystem || '—', formatBytes(d.total), formatBytes(d.free), used, st];
    });
    wrap.appendChild(bcBuildTable(['Drive', 'File system', 'Total', 'Free', 'Used', 'Status'], rows));
    if (bcIsAdmin()) {
      var manage = document.createElement('div');
      manage.style.cssText = 'margin-top:12px; display:flex; gap:8px; flex-wrap:wrap; align-items:center;';
      var mb = bcButton('Manage server disks…', '', function () { bcLoadDisks(); });
      mb.id = 'bcDisksManageBtn';
      manage.appendChild(mb);
      var hint = document.createElement('span');
      hint.className = 'bc-note'; hint.style.margin = '0';
      hint.textContent = 'Full disk management: change drive letters, extend / shrink / create / format volumes. Every change asks first and is written to the Audit Log.';
      manage.appendChild(hint);
      wrap.appendChild(manage);
      var holder = document.createElement('div');
      holder.id = 'bcDisksManageWrap';
      wrap.appendChild(holder);
      if (bcDisksData) bcRenderDisksManage(holder);
    }
  }

  function renderBcAudit(wrap, entries) {
    var title = document.createElement('h3');
    title.style.cssText = 'margin:0 0 4px;font-size:14px;';
    title.textContent = 'Audit Log — every Backup Client command (' + entries.length + ')';
    wrap.appendChild(title);
    var note = document.createElement('p');
    note.className = 'bc-note';
    note.textContent = 'Recorded on the server: who, their role, what, which job, when, and the result. Passwords are never written here.';
    wrap.appendChild(note);
    if (!entries.length) { wrap.appendChild(bcEmpty('No commands yet', 'No Backup Client command has been recorded on this server.')); return; }
    var rows = entries.slice(0, 200).map(function (e) {
      return [e.ts ? formatDate(e.ts) : '—', e.user || '—', bcRoleLabel(e.role), e.action || '—', e.jobName || (e.jobId || '—'), e.result || '—', e.detail || '—'];
    });
    wrap.appendChild(bcBuildTable(['When', 'User', 'Role', 'Command', 'Job', 'Result', 'Detail'], rows));
  }

  /* ----- job actions ----- */
  async function bcRunJob(j) {
    var r = await bcCmd('runJob', { jobId: j.id });
    if (!r || !r.success) { toast('Could not run the job', bcCmdError(r), 'error'); return; }
    if (r.data && r.data.queued) toast('Job queued', '"' + (j.name || 'Unnamed Job') + '" will start when the running backup finishes.');
    else toast('Job started', '"' + (j.name || 'Unnamed Job') + '" is running on the server. Watch it in Running now.');
    bcShowTab('running');
    bcPollTick();
  }

  async function bcStopJob(jobId, jobName) {
    var ok = await bcConfirm('Stop this backup?', '"' + (jobName || 'This job') + '" stops on the server. The partial backup is removed and the run is recorded as cancelled.');
    if (!ok) return;
    var r = await bcCmd('stopJob', { jobId: jobId });
    if (!r || !r.success) { toast('Could not stop the job', bcCmdError(r), 'error'); return; }
    toast('Stopping…', 'The server is stopping the backup.');
    bcPollTick();
  }

  async function bcDeleteJob(j) {
    var ok = await bcConfirm('Delete this job?', 'Job "' + (j.name || 'Unnamed Job') + '" will be deleted from the server completely — its template, its history and its schedule. Delete means delete: there is no undo.');
    if (!ok) return;
    var r = await bcCmd('deleteJob', { jobId: j.id });
    if (!r || !r.success) { toast('Could not delete the job', bcCmdError(r), 'error'); return; }
    toast('Job deleted', '"' + (j.name || 'Unnamed Job') + '" is gone from the server.');
    bcFetchAll();
  }

  /* ----- job form (create / edit) ----- */
  function bcShowModal(id) {
    var bd = $('bcBackdrop'); if (bd) bd.style.display = '';
    var m = $(id); if (m) m.style.display = '';
  }
  function bcHideModal(id) {
    var m = $(id); if (m) m.style.display = 'none';
    var anyOpen = ['bcJobModal', 'bcExplorerModal', 'bcRestoreModal', 'bcConfirmModal', 'bcDiskModal'].some(function (x) { var e = $(x); return e && e.style.display !== 'none'; });
    if (!anyOpen) { var bd = $('bcBackdrop'); if (bd) bd.style.display = 'none'; }
  }

  function bcFillSchedDays(days) {
    var row = $('bcJobSchedDaysRow');
    if (!row) return;
    row.innerHTML = '';
    var names = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
    names.forEach(function (n, i) {
      var lab = document.createElement('label');
      lab.style.cssText = 'font-weight:normal; margin-right:10px;';
      var cb = document.createElement('input');
      cb.type = 'checkbox'; cb.name = 'bcSchedDay'; cb.value = String(i);
      if (Array.isArray(days) && days.indexOf(i) >= 0) cb.checked = true;
      lab.appendChild(cb); lab.appendChild(document.createTextNode(' ' + n));
      row.appendChild(lab);
    });
  }

  function bcSyncJobForm() {
    var schedOn = $('bcJobSchedEnabled') && $('bcJobSchedEnabled').checked;
    var sf = $('bcJobSchedFields'); if (sf) sf.style.display = schedOn ? '' : 'none';
    var freq = $('bcJobSchedFreq') ? $('bcJobSchedFreq').value : 'Daily';
    var days = $('bcJobSchedDays'); if (days) days.style.display = (schedOn && freq === 'Custom') ? '' : 'none';
    var encOn = $('bcJobEnc') && $('bcJobEnc').checked;
    var ef = $('bcJobEncFields'); if (ef) ef.style.display = encOn ? '' : 'none';
    var zipOn = $('bcJobZip') && $('bcJobZip').checked;
    var zf = $('bcJobZipFields'); if (zf) zf.style.display = zipOn ? '' : 'none';
    var hint = $('bcJobEncHint');
    if (hint) hint.textContent = bcEdit
      ? 'Leave the password fields blank to keep the current password. Enter a new one only to change it.'
      : 'The password is sent once over the secure channel and stored in the server\'s vault. It is never shown again.';
  }

  function bcFillJobForm(job) {
    var set = function (id, v) { var el = $(id); if (el) el.value = (v == null ? '' : v); };
    var setChecked = function (id, v) { var el = $(id); if (el) el.checked = !!v; };
    set('bcJobName', job ? job.name : '');
    set('bcJobSource', job ? (job.source || '') : '');
    set('bcJobDest', job ? (job.destination || '') : '');
    set('bcJobCompression', job && job.compression ? job.compression : 'standard');
    setChecked('bcJobIncremental', job ? !!job.allowIncremental : false);
    var sch = (job && job.schedule) || {};
    setChecked('bcJobSchedEnabled', !!sch.enabled);
    set('bcJobSchedFreq', sch.frequency || sch.type || 'Daily');
    set('bcJobSchedTime', sch.time || '02:00');
    bcFillSchedDays(Array.isArray(sch.days) ? sch.days : []);
    setChecked('bcJobEnc', job ? !!job.encryptionEnabled : false);
    setChecked('bcJobZip', job ? !!job.zipPasswordEnabled : false);
    set('bcJobEncPw', ''); set('bcJobEncPw2', ''); set('bcJobZipPw', ''); set('bcJobZipPw2', '');
    // Carry the job's stored patterns into the hidden form state
    // (see bcJobPatterns): an edit sends them back unchanged, so
    // saving never wipes them. A new job has none.
    var pats = function (v) { return Array.isArray(v) ? v.filter(function (p) { return typeof p === 'string'; }) : []; };
    bcJobPatterns = {
      include: pats(job && job.includePatterns),
      exclude: pats(job && job.excludePatterns),
    };
    var conf = $('bcJobConflict'); if (conf) { conf.style.display = 'none'; conf.innerHTML = ''; }
    bcSyncJobForm();
  }

  async function bcOpenJobForm(jobId) {
    if (!bcCanWrite()) { toast('Not allowed', 'Your Backup role does not allow creating or editing jobs.', 'error'); return; }
    bcEdit = null;
    var title = $('bcJobTitle');
    if (jobId) {
      var r = await bcCmd('getJob', { jobId: jobId });
      if (!r || !r.success || !r.data || !r.data.job) { toast('Could not open the job', bcCmdError(r), 'error'); return; }
      var job = r.data.job;
      bcEdit = { id: job.id, rev: (typeof job.rev === 'number' ? job.rev : 0) };
      if (title) title.textContent = 'Edit job (on the server)';
      bcFillJobForm(job);
    } else {
      if (title) title.textContent = 'New backup job (on the server)';
      bcFillJobForm(null);
    }
    bcShowModal('bcJobModal');
  }

  function bcCloseJobForm() {
    bcHideModal('bcJobModal');
    bcEdit = null;
    bcJobPatterns = { include: [], exclude: [] };
  }

  function bcShowConflict(job, message) {
    var conf = $('bcJobConflict');
    if (!conf) return;
    conf.innerHTML = '';
    var t = document.createElement('div');
    t.textContent = message || 'This job was changed by someone else since you opened it.';
    conf.appendChild(t);
    if (job) {
      var cur = document.createElement('div');
      cur.style.marginTop = '6px';
      cur.textContent = 'Current job on the server: "' + (job.name || 'Unnamed Job') + '" — source ' + (job.source || '—') + ', destination ' + (job.destination || '—') + ', schedule ' + bcScheduleText(job.schedule) + '.';
      conf.appendChild(cur);
      var reload = bcButton('Reload the current job', 'btn-sm', function () {
        bcEdit = { id: job.id, rev: (typeof job.rev === 'number' ? job.rev : 0) };
        bcFillJobForm(job);
        toast('Reloaded', 'The form now shows the current job. Review it before saving.');
      });
      reload.style.marginTop = '8px';
      conf.appendChild(reload);
    }
    conf.style.display = '';
  }

  async function bcSaveJob() {
    var name = (($('bcJobName') || {}).value || '').trim();
    var source = (($('bcJobSource') || {}).value || '').trim();
    var dest = (($('bcJobDest') || {}).value || '').trim();
    var compression = ($('bcJobCompression') || {}).value || 'standard';
    var allowIncremental = !!($('bcJobIncremental') && $('bcJobIncremental').checked);
    var schedEnabled = !!($('bcJobSchedEnabled') && $('bcJobSchedEnabled').checked);
    var freq = ($('bcJobSchedFreq') || {}).value || 'Daily';
    var time = (($('bcJobSchedTime') || {}).value || '02:00').trim();
    var days = [];
    if (freq === 'Custom') {
      document.querySelectorAll('input[name="bcSchedDay"]:checked').forEach(function (cb) { days.push(parseInt(cb.value, 10)); });
    }
    var encOn = !!($('bcJobEnc') && $('bcJobEnc').checked);
    var encPw = ($('bcJobEncPw') || {}).value || '';
    var encPw2 = ($('bcJobEncPw2') || {}).value || '';
    var zipOn = !!($('bcJobZip') && $('bcJobZip').checked);
    var zipPw = ($('bcJobZipPw') || {}).value || '';
    var zipPw2 = ($('bcJobZipPw2') || {}).value || '';
    if (!name) { toast('Job name needed', 'Enter a name for the job.', 'error'); return; }
    if (!source) { toast('Source needed', 'Pick a source folder on the server.', 'error'); return; }
    if (!dest) { toast('Destination needed', 'Pick a destination folder on the server.', 'error'); return; }
    if (encOn && encPw !== encPw2) { toast('Passwords do not match', 'The two backup passwords are different.', 'error'); return; }
    if (zipOn && zipPw !== zipPw2) { toast('Passwords do not match', 'The two ZIP passwords are different.', 'error'); return; }
    if (!bcEdit && encOn && !encPw) { toast('Backup password needed', 'An encrypted job needs a backup password.', 'error'); return; }
    if (!bcEdit && zipOn && !zipPw) { toast('ZIP password needed', 'A ZIP-protected job needs a ZIP password.', 'error'); return; }
    var job = {
      name: name, source: source, destination: dest,
      compression: compression, allowIncremental: allowIncremental,
      encryptionEnabled: encOn, zipPasswordEnabled: zipOn,
      schedule: { enabled: schedEnabled, frequency: freq, time: time, days: days },
      // An edit carries the job's stored patterns through untouched
      // (bcJobPatterns, loaded from the fetched job) — the form has
      // no pattern fields, so this is the only way an edit keeps
      // them. A client-created job can never have patterns: it is
      // created with empty ones (accepted limitation — patterns are
      // set where the job was first created, e.g. on the server).
      includePatterns: bcEdit ? bcJobPatterns.include.slice() : [],
      excludePatterns: bcEdit ? bcJobPatterns.exclude.slice() : [],
    };
    if (encOn && encPw) job.encryptionPassword = encPw;
    if (zipOn && zipPw) job.zipPassword = zipPw;
    var saveBtn = $('bcJobSave');
    if (saveBtn) { saveBtn.disabled = true; saveBtn.textContent = 'Saving…'; }
    try {
      var r;
      if (bcEdit) {
        job.rev = bcEdit.rev;
        r = await bcCmd('updateJob', { jobId: bcEdit.id, job: job });
      } else {
        r = await bcCmd('createJob', { job: job });
      }
      if (!r || !r.success) {
        if (r && r.conflict) {
          // Never silently overwrite: show the current job and let
          // the user review before saving again.
          bcShowConflict(r.job, r.error || 'This job was changed by someone else since you opened it. Review the current job before saving.');
          toast('Job changed', 'Someone else changed this job. Review the current values, then save again.', 'error');
          return;
        }
        toast('Could not save the job', bcCmdError(r), 'error');
        return;
      }
      toast(bcEdit ? 'Job updated' : 'Job created', '"' + name + '" is now on the server.');
      bcCloseJobForm();
      bcFetchAll();
    } finally {
      if (saveBtn) { saveBtn.disabled = false; saveBtn.textContent = 'Save job'; }
    }
  }

  /* ----- server folder picker (Explore) ----- */
  // The picker browses the SERVER's folders: for Operator/Viewer it
  // is jailed to the user's Cloud roots (the server enforces that),
  // for Admin it can walk any server drive. The picked value is the
  // folder's absolute path on the server — the Jobs table already
  // shows those paths, so this reveals nothing new.
  function bcOpenExplorer(target, initialPath) {
    if (!bcConn) return;
    bcExplorer = { target: target, path: initialPath || '', canBrowseAll: false, absPath: null };
    var title = $('bcExplorerTitle');
    if (title) title.textContent = target === 'restore' ? 'Pick a restore folder on the server' : (target === 'dest' ? 'Pick a destination folder on the server' : 'Pick a source folder on the server');
    bcShowModal('bcExplorerModal');
    bcExplorerLoad(bcExplorer.path);
  }

  function bcCloseExplorer() {
    bcHideModal('bcExplorerModal');
    bcExplorer = null;
  }

  async function bcExplorerLoad(pathStr) {
    if (!bcExplorer) return;
    var list = $('bcExplorerList');
    if (list) list.innerHTML = '';
    var pathInput = $('bcExplorerPath');
    if (pathInput) pathInput.value = 'Loading…';
    var r = await bcCmd('explore', { path: pathStr || '' });
    if (!r || !r.success) {
      if (pathInput) pathInput.value = '';
      if (list) list.appendChild(bcEmpty('Could not browse', bcCmdError(r)));
      return;
    }
    var data = r.data || {};
    bcExplorer.path = (data.path != null ? data.path : (pathStr || ''));
    bcExplorer.canBrowseAll = !!data.canBrowseAll;
    bcExplorer.absPath = data.absPath || null;
    if (pathInput) pathInput.value = data.absPath || data.path || (data.isVirtualRoot ? '(your shared folders)' : '');
    bcExplorerRender(data.entries || []);
  }

  function bcExplorerRender(entries) {
    var list = $('bcExplorerList');
    if (!list) return;
    list.innerHTML = '';
    if (!entries.length) { list.appendChild(bcEmpty('Empty folder', 'Nothing here.')); return; }
    entries.forEach(function (e) {
      if (!e.isDir) return; // the picker only picks folders
      var row = document.createElement('button');
      row.className = 'bc-explorer-row';
      row.type = 'button';
      row.textContent = '📁 ' + e.name;
      row.addEventListener('click', function () { bcExplorerLoad(e.path); });
      list.appendChild(row);
    });
    if (!list.children.length) list.appendChild(bcEmpty('No folders here', 'This folder has no subfolders. You can still use it.'));
  }

  function bcExplorerUp() {
    if (!bcExplorer) return;
    var p = bcExplorer.path || '';
    if (!p) return;
    if (bcExplorer.canBrowseAll) {
      // Absolute server path: go to the parent folder.
      var parent = p.replace(/[/\\]+$/, '').replace(/[/\\][^/\\]*$/, '');
      if (!parent) parent = '';
      // A bare drive letter ('C:') has no parent: back to the drives list.
      if (/^[A-Za-z]:$/.test(parent)) parent = '';
      bcExplorerLoad(parent);
      return;
    }
    var segs = p.split('/').filter(function (s) { return s !== ''; });
    segs.pop();
    bcExplorerLoad(segs.join('/'));
  }

  function bcExplorerPick() {
    if (!bcExplorer) return;
    var value = bcExplorer.absPath || bcExplorer.path || '';
    if (!value) { toast('Pick a folder', 'Open a folder first, or use the current one.', 'error'); return; }
    if (bcExplorer.target === 'source') { var s = $('bcJobSource'); if (s) s.value = value; }
    else if (bcExplorer.target === 'dest') { var d = $('bcJobDest'); if (d) d.value = value; }
    else if (bcExplorer.target === 'restore') { var rd = $('bcRestoreDest'); if (rd) rd.value = value; }
    bcCloseExplorer();
  }

  /* ----- restore (on the server) ----- */
  var bcRestoreJob = null;
  function bcOpenRestore(j) {
    if (!bcCanWrite()) { toast('Not allowed', 'Your Backup role does not allow restores.', 'error'); return; }
    bcRestoreJob = j;
    var t = $('bcRestoreText');
    if (t) t.textContent = 'Restore "' + (j.name || 'Unnamed Job') + '" to a folder on the server itself. Nothing is downloaded to this machine.';
    var d = $('bcRestoreDest'); if (d) d.value = '';
    bcShowModal('bcRestoreModal');
  }
  function bcCloseRestore() {
    bcHideModal('bcRestoreModal');
    bcRestoreJob = null;
  }
  async function bcDoRestore() {
    if (!bcRestoreJob) return;
    var dest = (($('bcRestoreDest') || {}).value || '').trim();
    if (!dest) { toast('Destination needed', 'Pick a folder on the server to restore to.', 'error'); return; }
    var go = $('bcRestoreGo');
    if (go) { go.disabled = true; go.textContent = 'Starting…'; }
    try {
      var r = await bcCmd('restoreJob', { jobId: bcRestoreJob.id, destination: dest });
      if (!r || !r.success) { toast('Could not restore', bcCmdError(r), 'error'); return; }
      toast('Restore started', 'Restoring "' + (bcRestoreJob.name || 'Unnamed Job') + '" to ' + dest + ' on the server. Watch it in Running now.');
      bcCloseRestore();
      bcShowTab('running');
      bcPollTick();
    } finally {
      if (go) { go.disabled = false; go.textContent = 'Restore'; }
    }
  }

  /* ----- generic confirm ----- */
  function bcConfirm(title, text) {
    return new Promise(function (resolve) {
      var t = $('bcConfirmTitle'); if (t) t.textContent = title || 'Are you sure?';
      var x = $('bcConfirmText'); if (x) x.textContent = text || '';
      bcConfirmResolve = resolve;
      bcShowModal('bcConfirmModal');
    });
  }
  function bcCloseConfirm() {
    bcHideModal('bcConfirmModal');
    if (bcConfirmResolve) { var r = bcConfirmResolve; bcConfirmResolve = null; r(false); }
  }

  /* ----- Admin: full Server Disk Management ----- */
  async function bcLoadDisks() {
    var holder = $('bcDisksManageWrap');
    if (holder) holder.innerHTML = '';
    var r = await bcCmd('disks', {});
    if (!r || !r.success) {
      toast('Could not list server disks', bcCmdError(r), 'error');
      return;
    }
    bcDisksData = r.data || {};
    if (bcDisksData.supported === false) {
      toast('Not supported here', bcDisksData.error || 'Disk management is only available on the Windows server.');
      if (holder) holder.appendChild(bcEmpty('Not supported on this server', bcDisksData.error || 'Disk management is only available on the Windows server.'));
      return;
    }
    if (holder) bcRenderDisksManage(holder);
  }

  function bcRenderDisksManage(holder) {
    holder.innerHTML = '';
    var d = bcDisksData || {};
    if (d.error) {
      var err = document.createElement('p'); err.className = 'bc-note'; err.textContent = d.error; holder.appendChild(err);
    }
    var disks = d.disks || [], parts = d.partitions || [], vols = d.volumes || [];
    var h = document.createElement('h3');
    h.style.cssText = 'margin:12px 0 4px;font-size:14px;';
    h.textContent = 'Server disks, partitions and volumes';
    holder.appendChild(h);
    if (disks.length) {
      holder.appendChild(bcBuildTable(['Disk', 'Name', 'Total', 'Allocated', 'Style', 'Health'], disks.map(function (x) {
        var row = ['Disk ' + x.number, x.name || '—', formatBytes(x.total), formatBytes(x.allocated), x.partitionStyle || '—', x.healthStatus || '—'];
        return row;
      })));
      var createRow = document.createElement('div');
      createRow.style.cssText = 'margin:6px 0 12px; display:flex; gap:8px; flex-wrap:wrap;';
      disks.forEach(function (x) {
        createRow.appendChild(bcButton('＋ Create volume on Disk ' + x.number, 'btn-sm', function () { bcOpenDiskOp('create', null, x.number); }));
      });
      holder.appendChild(createRow);
    }
    if (parts.length) {
      holder.appendChild(bcBuildTable(['Disk', 'Part.', 'Letter', 'Size', 'Type', 'Flags'], parts.map(function (x) {
        var flags = [];
        if (x.isBoot) flags.push('boot');
        if (x.isSystem) flags.push('system');
        if (x.isActive) flags.push('active');
        return ['Disk ' + x.diskNumber, String(x.partitionNumber), x.driveLetter ? x.driveLetter + ':' : '—', formatBytes(x.size), x.type || '—', flags.join(', ') || '—'];
      })));
    }
    if (vols.length) {
      var rows = vols.map(function (v) {
        var acts = document.createElement('div');
        acts.className = 'bc-actions';
        if (v.driveLetter) {
          acts.appendChild(bcButton('Letter', 'btn-sm', function () { bcOpenDiskOp('letter', v.driveLetter + ':', null); }));
          acts.appendChild(bcButton('Extend', 'btn-sm', function () { bcOpenDiskOp('extend', v.driveLetter + ':', null); }));
          acts.appendChild(bcButton('Shrink', 'btn-sm', function () { bcOpenDiskOp('shrink', v.driveLetter + ':', null); }));
          acts.appendChild(bcButton('Format', 'btn-sm btn-danger', function () { bcOpenDiskOp('format', v.driveLetter + ':', null); }));
        } else {
          acts.textContent = 'No drive letter';
        }
        return [v.driveLetter ? v.driveLetter + ':' : '—', v.label || '—', v.filesystem || '—', formatBytes(v.total), formatBytes(v.free), (v.usedPct || 0) + '%', v.healthStatus || '—', acts];
      });
      holder.appendChild(bcBuildTable(['Volume', 'Label', 'File system', 'Total', 'Free', 'Used', 'Health', 'Manage'], rows));
    }
    if (!disks.length && !parts.length && !vols.length) {
      holder.appendChild(bcEmpty('No disk data', 'The server returned no disks, partitions or volumes.'));
    }
  }

  function bcDiskField(label, id, type, placeholder) {
    var f = document.createElement('div');
    f.className = 'field';
    var l = document.createElement('label');
    l.setAttribute('for', id); l.textContent = label;
    f.appendChild(l);
    var input = document.createElement('input');
    input.type = type || 'text'; input.id = id;
    if (placeholder) input.placeholder = placeholder;
    input.autocomplete = 'off';
    f.appendChild(input);
    return f;
  }

  function bcOpenDiskOp(op, volume, diskNumber) {
    bcDiskOp = { op: op, volume: volume || null, diskNumber: (diskNumber == null ? null : diskNumber) };
    var title = $('bcDiskTitle');
    var text = $('bcDiskText');
    var body = $('bcDiskBody');
    if (!body) return;
    body.innerHTML = '';
    var go = $('bcDiskGo');
    if (op === 'letter') {
      if (title) title.textContent = 'Change drive letter';
      if (text) text.textContent = 'Change the drive letter of volume ' + volume + '. The server refuses the boot/system volume.';
      body.appendChild(bcDiskField('New drive letter (A–Z)', 'bcDiskLetter', 'text', 'E'));
    } else if (op === 'extend') {
      if (title) title.textContent = 'Extend volume';
      if (text) text.textContent = 'Grow volume ' + volume + ' into free space on its disk. Leave the size empty to use all available space.';
      body.appendChild(bcDiskField('Grow by (MB, empty = maximum)', 'bcDiskSizeMB', 'text', 'e.g. 10240'));
    } else if (op === 'shrink') {
      if (title) title.textContent = 'Shrink volume';
      if (text) text.textContent = 'Shrink volume ' + volume + ' to a new total size. The freed space stays on the disk.';
      body.appendChild(bcDiskField('New total size (MB)', 'bcDiskSizeMB', 'text', 'e.g. 51200'));
    } else if (op === 'create') {
      if (title) title.textContent = 'Create volume on Disk ' + diskNumber;
      if (text) text.textContent = 'Create a new partition on Disk ' + diskNumber + ' and format it. This writes to the server disk — double-check the letter and size.';
      body.appendChild(bcDiskField('Size (MB, empty = all free space)', 'bcDiskSizeMB', 'text', 'e.g. 51200'));
      body.appendChild(bcDiskField('Drive letter (A–Z)', 'bcDiskLetter', 'text', 'E'));
      var fsF = document.createElement('div'); fsF.className = 'field';
      var fsL = document.createElement('label'); fsL.setAttribute('for', 'bcDiskFs'); fsL.textContent = 'File system';
      fsF.appendChild(fsL);
      var fsS = document.createElement('select'); fsS.id = 'bcDiskFs';
      ['NTFS', 'exFAT', 'FAT32', 'ReFS'].forEach(function (f) { var o = document.createElement('option'); o.value = f; o.textContent = f; fsS.appendChild(o); });
      fsF.appendChild(fsS); body.appendChild(fsF);
      body.appendChild(bcDiskField('Volume label (optional)', 'bcDiskLabel', 'text', 'e.g. Backups'));
    } else if (op === 'format') {
      if (title) title.textContent = 'Format volume ' + volume;
      if (text) text.textContent = 'Formatting ERASES ALL DATA on volume ' + volume + '. This cannot be undone. The server refuses the boot/system volume.';
      var fsF2 = document.createElement('div'); fsF2.className = 'field';
      var fsL2 = document.createElement('label'); fsL2.setAttribute('for', 'bcDiskFs'); fsL2.textContent = 'File system';
      fsF2.appendChild(fsL2);
      var fsS2 = document.createElement('select'); fsS2.id = 'bcDiskFs';
      ['NTFS', 'exFAT', 'FAT32', 'ReFS'].forEach(function (f) { var o = document.createElement('option'); o.value = f; o.textContent = f; fsS2.appendChild(o); });
      fsF2.appendChild(fsS2); body.appendChild(fsF2);
      body.appendChild(bcDiskField('Volume label (optional)', 'bcDiskLabel', 'text', 'e.g. Backups'));
      var q = document.createElement('label');
      q.style.fontWeight = 'normal';
      var qc = document.createElement('input'); qc.type = 'checkbox'; qc.id = 'bcDiskQuick'; qc.checked = true;
      q.appendChild(qc); q.appendChild(document.createTextNode(' Quick format'));
      body.appendChild(q);
    }
    if (go) go.textContent = op === 'format' ? 'Format — erase everything' : 'Do it';
    bcShowModal('bcDiskModal');
  }

  function bcCloseDiskModal() {
    bcHideModal('bcDiskModal');
    bcDiskOp = null;
  }

  async function bcDoDiskOp() {
    if (!bcDiskOp) return;
    var op = bcDiskOp.op;
    var body = {};
    var val = function (id) { var el = $(id); return el ? el.value.trim() : ''; };
    if (op === 'letter') { body.volume = bcDiskOp.volume; body.letter = val('bcDiskLetter'); }
    else if (op === 'extend' || op === 'shrink') { body.volume = bcDiskOp.volume; body.sizeMB = val('bcDiskSizeMB') === '' ? null : Number(val('bcDiskSizeMB')); }
    else if (op === 'create') { body.diskNumber = bcDiskOp.diskNumber; body.sizeMB = val('bcDiskSizeMB') === '' ? null : Number(val('bcDiskSizeMB')); body.letter = val('bcDiskLetter'); body.filesystem = val('bcDiskFs'); body.label = val('bcDiskLabel'); }
    else if (op === 'format') { body.volume = bcDiskOp.volume; body.filesystem = val('bcDiskFs'); body.label = val('bcDiskLabel'); var q = $('bcDiskQuick'); body.quick = q ? !!q.checked : true; }
    if ((op === 'extend' || op === 'shrink' || op === 'create') && body.sizeMB !== null && (!Number.isInteger(body.sizeMB) || body.sizeMB <= 0)) {
      toast('Size needed', 'Enter a whole number of MB greater than 0.', 'error');
      return;
    }
    // The modal itself is the confirmation step: the user opened it
    // on purpose, read the warning, and pressed the action button.
    var go = $('bcDiskGo');
    if (go) { go.disabled = true; go.textContent = 'Working…'; }
    try {
      var r = await bcCmd('diskOp', { op: op, body: body });
      if (!r || !r.success) { toast('Disk operation failed', bcCmdError(r), 'error'); return; }
      toast('Done', 'The disk operation completed on the server.');
      bcCloseDiskModal();
      bcDisksData = null;
      bcLoadDisks();
      bcFetchAll(); // the drives view (sizes/letters) changed too
    } finally {
      if (go) { go.disabled = false; go.textContent = 'Do it'; }
    }
  }

  function bcWireOnce() {
    if (bcWired) return; bcWired = true;
    var cb = $('bcConnectBtn'); if (cb) cb.addEventListener('click', bcConnect);
    var db = $('bcDisconnectBtn'); if (db) db.addEventListener('click', bcDisconnect);
    var rb = $('bcRefreshBtn'); if (rb) rb.addEventListener('click', function () { bcFetchAll(); });
    var sel = $('bcServerSelect'); if (sel) sel.addEventListener('change', bcFillFromSelection);
    document.querySelectorAll('#bcAccessSeg .seg-btn').forEach(function (b) {
      b.addEventListener('click', function () { setBcAccess(b.getAttribute('data-access')); });
    });
    document.querySelectorAll('[data-bc-tab]').forEach(function (t) {
      t.addEventListener('click', function () { bcShowTab(t.getAttribute('data-bc-tab')); });
    });
    var js = $('bcJobSave'); if (js) js.addEventListener('click', bcSaveJob);
    var jc = $('bcJobCancel'); if (jc) jc.addEventListener('click', bcCloseJobForm);
    var se = $('bcJobSchedEnabled'); if (se) se.addEventListener('change', bcSyncJobForm);
    var sf = $('bcJobSchedFreq'); if (sf) sf.addEventListener('change', bcSyncJobForm);
    var enc = $('bcJobEnc'); if (enc) enc.addEventListener('change', bcSyncJobForm);
    var zp = $('bcJobZip'); if (zp) zp.addEventListener('change', bcSyncJobForm);
    var bs = $('bcJobBrowseSource'); if (bs) bs.addEventListener('click', function () { bcOpenExplorer('source', ''); });
    var bd = $('bcJobBrowseDest'); if (bd) bd.addEventListener('click', function () { bcOpenExplorer('dest', ''); });
    var eu = $('bcExplorerUp'); if (eu) eu.addEventListener('click', bcExplorerUp);
    var ep = $('bcExplorerPick'); if (ep) ep.addEventListener('click', bcExplorerPick);
    var ec = $('bcExplorerCancel'); if (ec) ec.addEventListener('click', bcCloseExplorer);
    var rg = $('bcRestoreGo'); if (rg) rg.addEventListener('click', bcDoRestore);
    var rc = $('bcRestoreCancel'); if (rc) rc.addEventListener('click', bcCloseRestore);
    var rb2 = $('bcRestoreBrowse'); if (rb2) rb2.addEventListener('click', function () { bcOpenExplorer('restore', ''); });
    var co = $('bcConfirmOk'); if (co) co.addEventListener('click', function () { bcHideModal('bcConfirmModal'); if (bcConfirmResolve) { var r = bcConfirmResolve; bcConfirmResolve = null; r(true); } });
    var cc = $('bcConfirmCancel'); if (cc) cc.addEventListener('click', bcCloseConfirm);
    var dg = $('bcDiskGo'); if (dg) dg.addEventListener('click', bcDoDiskOp);
    var dc = $('bcDiskCancel'); if (dc) dc.addEventListener('click', bcCloseDiskModal);
    var bd2 = $('bcBackdrop'); if (bd2) bd2.addEventListener('click', function () { bcCloseJobForm(); bcCloseExplorer(); bcCloseRestore(); bcCloseConfirm(); bcCloseDiskModal(); });
  }

  async function loadBackupClient() {
    bcWireOnce();
    if (!api || typeof api.backupServerGetConfig !== 'function') return;
    try {
      var cfg = await api.backupServerGetConfig();
      // Entry gate: while locked the config comes back empty — the
      // form renders with no saved servers, never the saved ones.
      bcServers = (cfg && !cfg.locked && cfg.clients) ? cfg.clients : [];
    } catch (e) {
      bcServers = [];
    }
    renderBcConnectForm();
    if (bcConn && bcConn.backupRole !== 'none') renderBcSection(bcSection);
  }
  /* ---------- Map network drive ---------- */
  // The letter the connected server is mapped to, if any — cached
  // per connection so a double-click does not run `net use` every
  // time. Invalidated on Map/Disconnect and when the connection
  // changes. A stale cache only ever falls back to the temp open.
  var cloudMapLetterCache = { serverId: null, letter: null, at: 0 };
  var cloudMapCurrentLetter = null; // letter of the mapping shown in the panel, if any
  function cloudMapInvalidateCache() { cloudMapLetterCache = { serverId: null, letter: null, at: 0 }; }

  async function cloudMapLetterFor(serverId) {
    if (!serverId || !api || typeof api.cloudMapdriveStatus !== 'function') return null;
    if (cloudMapLetterCache.serverId === serverId && Date.now() - cloudMapLetterCache.at < 30000) return cloudMapLetterCache.letter;
    var letter = null;
    try {
      var r = await api.cloudMapdriveStatus();
      if (r && r.success) {
        var m = (r.mappings || []).find(function (x) { return x.serverId === serverId && x.status === 'mapped'; });
        if (m) letter = m.letter;
      }
    } catch (e) {}
    cloudMapLetterCache = { serverId: serverId, letter: letter, at: Date.now() };
    return letter;
  }

  // The Map network panel: server picker (saved servers), letter
  // picker (free letters, Z first), Map / Disconnect / Open in
  // Explorer, status line, reconnect checkbox. Refreshes every time
  // the panel opens and after every Map/Disconnect.
  async function renderMapdrivePanel() {
    var sel = $('cloudMapServer');
    var letterSel = $('cloudMapLetter');
    var statusEl = $('cloudMapStatus');
    var mapBtn = $('cloudMapBtn');
    var disBtn = $('cloudMapDisconnectBtn');
    var expBtn = $('cloudMapExplorerBtn');
    var recBox = $('cloudMapReconnect');
    var recHint = $('cloudMapReconnectHint');
    var srvHint = $('cloudMapServerHint');
    if (!sel || !letterSel || !statusEl) return;
    var servers = (cloudCfg && cloudCfg.clients) || [];
    var prevServer = sel.value;
    sel.innerHTML = '';
    if (!servers.length) {
      var o0 = document.createElement('option'); o0.value = ''; o0.textContent = 'No servers yet — add one in the Client tab first.';
      sel.appendChild(o0);
    }
    servers.forEach(function (srv) {
      var o = document.createElement('option');
      o.value = srv.id;
      // The user name is part of the option: two records for the
      // same server (Mohamed / Mohamed 2) used to look identical.
      o.textContent = srv.name + ' — user ' + (srv.user || '—') + ' — ' + srv.host + ':' + srv.port + ' (' + (srv.accessMode === 'tailscale' ? 'Tailscale' : srv.accessMode === 'wireguard' ? 'WireGuard' : 'Normal') + ')';
      sel.appendChild(o);
    });
    if (prevServer) { for (var i = 0; i < sel.options.length; i++) if (sel.options[i].value === prevServer) { sel.value = prevServer; break; } }
    var serverId = sel.value || (servers[0] && servers[0].id) || '';
    if (!servers.length) {
      cloudMapCurrentLetter = null;
      if (mapBtn) mapBtn.disabled = true;
      if (disBtn) disBtn.style.display = 'none';
      if (expBtn) expBtn.style.display = 'none';
      statusEl.textContent = 'No servers yet — add one in the Client tab first.';
      return;
    }
    var status = null;
    try {
      if (api && typeof api.cloudMapdriveStatus === 'function') status = await api.cloudMapdriveStatus();
    } catch (e) { status = null; }
    if (!status || !status.success) {
      cloudMapCurrentLetter = null;
      statusEl.textContent = (status && status.error) || 'Mapping a network drive is available on Windows only.';
      if (disBtn) disBtn.style.display = 'none';
      if (expBtn) expBtn.style.display = 'none';
      return;
    }
    var letters = (status.freeLetters && status.freeLetters.length) ? status.freeLetters : ['Z'];
    var prevLetter = letterSel.value;
    letterSel.innerHTML = '';
    letters.forEach(function (l) {
      var o = document.createElement('option'); o.value = l; o.textContent = l + ':';
      letterSel.appendChild(o);
    });
    var mapping = (status.mappings || []).find(function (x) { return x.serverId === serverId; });
    if (mapping && mapping.status === 'mapped') {
      // The mapped letter is in use, so it is not among the free
      // letters — show it selected at the top so the picker and the
      // Explorer button agree on which drive this is.
      var mo = document.createElement('option'); mo.value = mapping.letter; mo.textContent = mapping.letter + ': — mapped';
      letterSel.insertBefore(mo, letterSel.firstChild);
      letterSel.value = mapping.letter;
      cloudMapCurrentLetter = mapping.letter;
      if (disBtn) disBtn.style.display = '';
      if (expBtn) expBtn.style.display = '';
      statusEl.textContent = 'Mapped: ' + mapping.letter + ': → ' + (mapping.name || mapping.host) + ' (' + mapping.host + ':' + mapping.port + ')'
        + (mapping.connected === false ? ' — disconnected. The drive is still there — connect in the Client tab to use it again.' : '');
    } else if (mapping && mapping.status === 'password-needed') {
      cloudMapCurrentLetter = null;
      if (disBtn) disBtn.style.display = 'none';
      if (expBtn) expBtn.style.display = 'none';
      statusEl.textContent = 'Not mapped — save the server password in the Client tab first (connect once with the password, and it is saved on this device).';
    } else if (mapping && mapping.status === 'error') {
      cloudMapCurrentLetter = null;
      if (disBtn) disBtn.style.display = 'none';
      if (expBtn) expBtn.style.display = 'none';
      statusEl.textContent = 'Not mapped — ' + (mapping.error || 'could not check the drive.');
    } else {
      cloudMapCurrentLetter = null;
      if (disBtn) disBtn.style.display = 'none';
      if (expBtn) expBtn.style.display = 'none';
      statusEl.textContent = 'Not mapped';
    }
    if (prevLetter && !mapping) { for (var j = 0; j < letterSel.options.length; j++) if (letterSel.options[j].value === prevLetter) { letterSel.value = prevLetter; break; } }
    var chosen = servers.find(function (s) { return s.id === serverId; });
    var hasPassword = !!(chosen && chosen.hasPassword);
    if (recBox) recBox.disabled = !hasPassword;
    if (recHint) recHint.textContent = hasPassword
      ? 'Maps this drive again every time the app opens.'
      : 'Save the server password in the Client tab to reconnect automatically.';
    // Say the connection state here too, before the user presses Map:
    // mapping needs a live Client connection to this server (the
    // guard in cloudMapDriveAction), not just a saved record.
    var connectedHere = !!cloudConns[serverId];
    if (srvHint) srvHint.textContent = (hasPassword ? 'Pick a saved server from the Client tab.' : 'This server has no saved password — connect once in the Client tab first.')
      + (connectedHere ? '' : ' Not connected — connect in the Client tab before mapping.');
    // The Map button stays disabled until this server is connected:
    // pressing it while not connected used to flash a small toast
    // and yank the user to the Client tab. The hint above says why.
    // It also follows the MAIN process's session state for a mapped
    // drive: after a Client disconnect the renderer may still hold
    // a stale connection entry (a session dropped in main), but the
    // status payload says connected:false — the button must not
    // stay enabled on that stale entry.
    if (mapBtn) mapBtn.disabled = !connectedHere || (mapping && mapping.connected === false);
    // The not-connected error lives INLINE in the status line (under
    // the button) and stays there across re-renders — it is the same
    // message the refused Map press shows, not a toast that vanishes.
    if (!connectedHere && (!mapping || mapping.status === 'not-mapped')) {
      statusEl.textContent = 'Not connected — connect in the Client tab first, then map the drive.';
    }
    // Which session this drive belongs to: the mapping is created
    // in the session the app runs in, never the other one — an
    // elevated run maps in the admin session, a normal run in the
    // user session.
    var elevEl = $('cloudMapElevated');
    if (elevEl) {
      if (status && status.elevated === true) elevEl.textContent = 'Running as administrator — this mapping belongs to the admin session. It shows in an administrator Explorer / command prompt, not in a normal one.';
      else if (status && status.elevated === false) elevEl.textContent = 'Running as a normal user — this mapping belongs to your user session.';
      else elevEl.textContent = '';
    }
  }

  async function cloudMapDriveAction() {
    var sel = $('cloudMapServer');
    var letterSel = $('cloudMapLetter');
    var recBox = $('cloudMapReconnect');
    var serverId = sel ? sel.value : '';
    if (!serverId) { toast('No server', 'Add a server in the Client tab first.', 'error'); return; }
    if (!api || typeof api.cloudMapdriveMap !== 'function') return cloudMissing();
    var statusEl = $('cloudMapStatus');
    // Not connected to this server: say so INLINE in the Map panel
    // status line and STAY here — no small toast, no jump to the
    // Client tab. The button is disabled in this state already; this
    // is the backstop for a race between render and press.
    var connectedHere = !!cloudConns[serverId];
    if (!connectedHere) {
      if (statusEl) statusEl.textContent = 'Not connected — connect in the Client tab first, then map the drive.';
      return;
    }
    if (statusEl) statusEl.textContent = 'Mapping… (Windows may ask for administrator permission once, to trust the server certificate.)';
    try {
      var r = await api.cloudMapdriveMap(serverId, letterSel ? letterSel.value : 'Z', !!(recBox && recBox.checked));
      if (r && r.success) {
        toast('Drive mapped', 'The server is now drive ' + r.letter + ':' + (r.viaAltHost ? ' — reached under its alternate address (' + (r.host || '') + '), because Windows allows only one login per server name.' : ' — open files straight from it.'), 'success');
        cloudMapInvalidateCache();
      } else if (r && r.error === 'password-needed') {
        toast('Password needed', 'Save the server password in the Client tab first — connect once with the password, and it is saved on this device.', 'error');
      } else if (r && r.error === 'not-connected') {
        // Backstop for the same guard in the main process (the
        // connection dropped between the check above and the call):
        // inline and stay, exactly like the local check.
        if (statusEl) statusEl.textContent = 'Not connected — connect in the Client tab first, then map the drive.';
        return;
      } else {
        toast('Mapping failed', (r && r.error) || 'Could not map the drive.', 'error');
      }
    } catch (e) {
      toast('Mapping error', e && e.message ? e.message : 'Could not map the drive.', 'error');
    }
    await renderMapdrivePanel();
  }

  // Pick the server a connect is for: close any open connect box and
  // take a COPY of the record, so later mutations (a newly trusted
  // fingerprint) do not rewrite the list entry before it is saved.
  function selectCloudServer(srv) {
    closeCloudConnect();
    cloudSelected = Object.assign({}, srv);
  }

  function openCloudConnect(srv, presetPassword) {
    selectCloudServer(srv);
    var box = $('cloudConnectBox'); if (box) box.style.display = '';
    var title = $('cloudConnectTitle'); if (title) title.textContent = 'Connect to ' + srv.name + (srv.user ? ' as ' + srv.user : '');
    var fp = $('cloudFingerprintBox'); if (fp) fp.style.display = 'none';
    var pass = $('cloudConnectPass'); if (pass) pass.value = presetPassword || '';
    var btn = $('cloudConnectBtn'); if (btn) btn.textContent = 'Connect';
    if (box) box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  function closeCloudConnect() {
    var box = $('cloudConnectBox'); if (box) box.style.display = 'none';
    cloudSelected = null;
    cloudPendingProbe = null;
    // Leave nothing typed or stuck behind: a failed probe must not
    // leave the button disabled or labelled "Checking server…".
    var pass = $('cloudConnectPass'); if (pass) pass.value = '';
    var btn = $('cloudConnectBtn'); if (btn) { btn.disabled = false; btn.textContent = 'Connect'; }
  }

  // One click on a saved server: the password is already on this device
  // (the main process uses the stored one), so go straight in — no box.
  async function cloudConnectSaved(srv) {
    selectCloudServer(srv);
    await cloudConnectFlow(true, null);
  }

  // passwordOverride: undefined = read the connect box (the usual path);
  // null = use the password saved on this device (one-click reconnect).
  /* WireGuard tunnel pre-check for a Cloud server in 'wireguard'
     mode — mirrors main's wgTunnelToPeerCheck: the tunnel has to be
     up before any probe/connect, or the login would wait out the
     15s probe timeout and fail with a network error. Server role:
     the host must be a live peer (a recent handshake); client
     role: the client must be online and the host must be the
     server's tunnel address — the configured server address when
     the status carries it, else .1 of the tunnel subnet. */
  async function wgTunnelUpFor(host) {
    if (!api || typeof api.wgGetStatus !== 'function') return { ok: false, error: 'WireGuard module is not available.' };
    try {
      var st = await api.wgGetStatus();
      var h = String(host || '').trim();
      var peer = (st.peers || []).find(function (p) { return p.tunnelIp === h; });
      if (peer) {
        if (peer.online) return { ok: true };
        return { ok: false, error: 'The WireGuard tunnel to ' + h + ' is not up — the peer is known but has not handshaken yet. Start the server on the other machine and check it connects.' };
      }
      if (st.client && st.client.tunnelIp && st.client.online) {
        // Gate = the tunnel address of the server this client
        // connects to. wg-get-status already publishes it as
        // tunnelServer.tunnelIp (main's single source of truth), so
        // use that first; without it, fall back to .1 of the
        // client's subnet — the app's convention (peers start at
        // .2 because .1 is the server).
        // A remote server on a non-.1 address IS recognised here:
        // main advertises the configured server.address as
        // tunnelServer.tunnelIp (fix #1) when it is in the client's
        // subnet — otherwise the .1 fallback below stands.
        var serverIp = (st.tunnelServer && st.tunnelServer.tunnelIp) || '';
        if (!serverIp) {
          var parts = String(st.client.tunnelIp).split('.');
          serverIp = parts.length === 4 ? (parts[0] + '.' + parts[1] + '.' + parts[2] + '.1') : '';
        }
        if (h === serverIp) return { ok: true };
        return { ok: false, error: 'The WireGuard tunnel is up, but the server address ' + h + ' is not the tunnel server (' + serverIp + '). Pick the server from the WireGuard peer list.' };
      }
      return { ok: false, error: 'The WireGuard tunnel is not up — connect the WireGuard client (or start the server) first, then connect to the Cloud server.' };
    } catch (e) { return { ok: false, error: 'Could not check the WireGuard tunnel: ' + (e && e.message ? e.message : String(e)) }; }
  }

  async function cloudConnectFlow(autoTrust, passwordOverride) {
    // Work on a local copy of the selected record: if the user picks
    // another server mid-flow, the stale flow must stop, not connect
    // to the wrong server.
    var selected = cloudSelected;
    if (!selected) return;
    if (!api || typeof api.cloudClientProbe !== 'function' || typeof api.cloudClientConnect !== 'function') return cloudMissing();
    var btn = $('cloudConnectBtn');
    // A double-click must not start the flow twice.
    if (btn && btn.disabled) return;
    if (btn) btn.disabled = true;
    var pass = $('cloudConnectPass');
    var password = passwordOverride !== undefined ? (passwordOverride || '') : (pass ? pass.value : '');
    var justTrusted = null; // fingerprint trusted in this very click
    // The server's certificate changed since this record was trusted
    // (round 2 #12: the cert was regenerated with SANs). Offer to
    // trust the new fingerprint — the same manual box as first trust,
    // with the new fingerprint to compare. Never silently accept a
    // different certificate.
    function offerTrust(probe, changed) {
      cloudPendingProbe = { fingerprint: probe.fingerprint, certPem: probe.certPem, changed: changed };
      var title = $('cloudConnectTitle');
      if (title) title.textContent = 'Connect to ' + selected.name + (selected.user ? ' as ' + selected.user : '');
      var ft = $('cloudFingerprintText'); if (ft) ft.textContent = probe.fingerprint;
      var fp = $('cloudFingerprintBox'); if (fp) fp.style.display = '';
      var box = $('cloudConnectBox'); if (box) box.style.display = '';
      if (pass && password) pass.value = password;
      if (btn) btn.textContent = 'Trust & connect';
      toast(changed ? 'Server certificate changed' : 'Check the fingerprint',
        'Compare it with the fingerprint shown on the server, then press Trust & connect.', '');
    }

    try {
      /* WireGuard mode: the tunnel has to be up before probing — a
         down tunnel fails fast here with a clear message instead of
         waiting out the 15s probe timeout. Main re-checks the same
         way in cloud-client-connect for the trusted path. */
      if ((selected.accessMode || cloudClientAccess) === 'wireguard') {
        var wgCheck = await wgTunnelUpFor(selected.host);
        if (selected !== cloudSelected) return;
        if (!wgCheck.ok) { toast('WireGuard tunnel is down', wgCheck.error, 'error'); return; }
      }

      // No trusted certificate yet (or the trusted one changed — see
      // below): probe the server first (nothing sensitive is sent to
      // probe), then trust its fingerprint.
      var probe = cloudPendingProbe;
      var certPem = selected.certPem;
      // A changed certificate must never be trusted by a one-click
      // Save & connect — only the manual Trust & connect button
      // (which calls this with no arguments, so autoTrust is
      // undefined) may accept it, after the user compared the
      // fingerprint.
      if (probe && probe.changed && autoTrust) return;
      if (!probe && (!selected.fingerprint || !certPem)) {
        if (btn) btn.textContent = 'Checking server…';
        probe = await api.cloudClientProbe(selected.host, selected.port);
        if (selected !== cloudSelected) return;
        if (!probe || !probe.success) {
          toast('Cannot reach server', (probe && probe.error) || 'Check the address and port.', 'error');
          return;
        }
        if (selected.fingerprint && probe.fingerprint !== selected.fingerprint) {
          offerTrust(probe, true);
          return;
        }
        if (!selected.fingerprint) {
          // First trust, manual or one-click: show the fingerprint
          // and wait for the user to compare it with the server
          // screen and press Trust & connect. A one-click Save &
          // connect must never trust a fingerprint the user has not
          // seen — the probed fingerprint is stored only after that
          // explicit press (in the save below), never on this path.
          offerTrust(probe, false);
          return;
        }
      }

      // Trust the probed fingerprint: the user pressed Trust & connect
      // after comparing it (first trust and changed certificate alike).
      if (probe && probe.fingerprint !== selected.fingerprint) {
        if (btn) btn.textContent = 'Saving…';
        var saved = await api.cloudClientSave({
          id: selected.id, name: selected.name, host: selected.host, port: selected.port,
          user: selected.user, fingerprint: probe.fingerprint, certPem: probe.certPem,
          accessMode: selected.accessMode,
        });
        if (selected !== cloudSelected) return;
        if (!saved || !saved.success) { toast('Save failed', (saved && saved.error) || 'Could not save server.', 'error'); return; }
        selected.fingerprint = probe.fingerprint;
        selected.certPem = probe.certPem;
        justTrusted = probe.fingerprint;
        cloudPendingProbe = null;
        var fp = $('cloudFingerprintBox'); if (fp) fp.style.display = 'none';
      }
      if (probe) certPem = probe.certPem;

      // Trusted certificate: connect with the password — typed in the box,
      // or the one saved on this device when this is a one-click reconnect.
      if (!password && !selected.hasPassword) { toast('Password needed', 'Enter the password for user ' + (selected.user || '') + '.', 'error'); return; }
      if (btn) btn.textContent = 'Connecting…';
      var r = await api.cloudClientConnect({
        serverId: selected.id, host: selected.host, port: selected.port,
        certPem: certPem, user: selected.user, password: password || null,
      });
      if (selected !== cloudSelected) return;
      if (!r || !r.success) {
        var connErr = (r && r.error) || 'Wrong user name or password.';
        // The server's certificate changed since this record was
        // trusted (round 2 #12: the cert was regenerated with SANs).
        // The pinned cert no longer validates it, so the login fails
        // with a certificate error. Probe for the new fingerprint and
        // offer to trust it — the same manual box as first trust, with
        // the new fingerprint to compare. Never silently accept a
        // different certificate.
        if (/certificat/i.test(connErr) && selected.fingerprint) {
          var replacement = null;
          try { replacement = await api.cloudClientProbe(selected.host, selected.port); } catch (e) {}
          if (selected !== cloudSelected) return;
          if (replacement && replacement.success && replacement.fingerprint && replacement.fingerprint !== selected.fingerprint) {
            offerTrust(replacement, true);
            return;
          }
        }
        toast('Connection failed', connErr, 'error'); return;
      }
      // `selected` is a local copy, so closeCloudConnect() clearing
      // cloudSelected below cannot lose the server name.
      var _conn = { serverId: selected.id, info: r.info, name: selected.name };
      cloudConns[selected.id] = _conn;
      delete cloudDownConns[selected.id];
      cloudReloginTriedByServer[selected.id] = false;
      cloudConn = _conn;
      cloudMapInvalidateCache();
      closeCloudConnect();
      cloudPath = '';
      var browser = $('cloudBrowser'); if (browser) browser.style.display = '';
      toast('Connected', 'Signed in as ' + (r.info.user || selected.user) + (r.info.canWrite ? ' (read + write).' : ' (read-only).') + (justTrusted ? ' Server fingerprint ' + justTrusted.slice(0, 16) + '… trusted.' : ''));
      renderCloudHome();
      // Re-read the config: a typed password was just saved on this
      // device, so the server card must now show Connect + Forget
      // without waiting for the user to navigate away and back.
      await loadCloud();
      await cloudBrowse('');
      // The typed password just authenticated but could not be stored
      // (no master key yet): offer to create one — the retry saves
      // it into the vault so the next connect is one click.
      if (r && r.passwordNotSaved && r.needsMasterKey && password) {
        askCreateMasterKey('the Cloud server password', async function () {
          var r2 = await api.cloudClientSave({
            id: selected.id, name: selected.name, host: selected.host, port: selected.port,
            user: selected.user, accessMode: selected.accessMode, password: password,
          });
          if (r2 && r2.success && !r2.passwordNotSaved) { toast('Password saved', 'The Cloud password is now saved in the vault.', 'success'); await loadCloud(); }
        }, function () { toast('Password not saved', 'Connected, but the password was not saved — you will be asked for it on every connect until a master key is created.', 'warning'); });
      }
      cloudStartPoller();
    } catch (e) {
      if (selected === cloudSelected) toast('Connection failed', e && e.message ? e.message : 'Could not connect.', 'error');
    } finally {
      if (btn && selected === cloudSelected) {
        btn.disabled = false;
        // A re-trust offer just set the label to "Trust & connect" —
        // do not overwrite it on the way out (a pending probe is the
        // sign that the offer is on screen).
        btn.textContent = cloudPendingProbe ? 'Trust & connect' : 'Connect';
      }
    }
  }

  // Disconnect ONE server (serverId, default = the viewed one).
  // The other live connections are never touched: their sessions
  // stay, their cards keep the Connected badge, and if the
  // disconnected one was the viewed one the browser switches to
  // another still-connected server instead of hiding.
  async function cloudDisconnect(serverId) {
    cloudHideContextMenu();
    var targetId = serverId || (cloudConn && cloudConn.serverId);
    if (targetId && api && typeof api.cloudClientDisconnect === 'function') {
      try { await api.cloudClientDisconnect(targetId); } catch (e) {}
    }
    if (targetId) { delete cloudConns[targetId]; delete cloudDownConns[targetId]; delete cloudReloginTriedByServer[targetId]; }
    var wasViewed = !!(cloudConn && cloudConn.serverId === targetId);
    if (wasViewed) {
      cloudStopPoller();
      cloudLinkDown = false;
      cloudReloginTried = false;
      cloudSetConnBanner(false);
      cloudConn = null;
      cloudMapInvalidateCache();
      cloudPath = '';
      cloudSelectedEntry = null;
      cloudClipboard = null;
      var remaining = Object.keys(cloudConns);
      if (remaining.length) {
        cloudConn = cloudConns[remaining[0]];
        renderCloudHome();
        // The server card must go back to Connect/Open instead of keeping
        // its "Connected" badge.
        renderCloudClientList();
        if (cloudPanel === 'mapdrive') renderMapdrivePanel();
        await cloudBrowse('');
        cloudStartPoller();
        return;
      }
      var browser = $('cloudBrowser'); if (browser) browser.style.display = 'none';
    }
    renderCloudHome();
    // The server card must go back to Connect/Open instead of keeping
    // its "Connected" badge.
    renderCloudClientList();
    if (cloudPanel === 'mapdrive') renderMapdrivePanel();
  }

  /* ---------- Cloud client auto-refresh ----------
     While connected, the file list is re-read every 10 seconds, so a
     file added on the server (or a server that goes down) shows up on
     its own — no manual Refresh, no disconnect + Save & connect.
     - List succeeds and the folder changed: re-render (the selection
       is kept by name, like a manual refresh).
     - Server unreachable: the browser shows "Disconnected — retrying"
       and the poller keeps trying; the moment the server answers, the
       list comes back on its own.
     - Session dead (the server was stopped — stopping clears sessions):
       sign in again automatically with the password saved on this
       device. Exactly one attempt per incident: a wrong saved password
       must not hammer the server into its login lockout. Without a
       saved password the client disconnects and says so. */
  var cloudPollTimer = null;
  var cloudPollBusy = false;
  var cloudLinkDown = false;
  var cloudReloginTried = false;
  var cloudLastSig = '';
  // Connection objects of servers whose link is down (their badge is
  // off, but the session object is kept so the badge can come back
  // on its own once the server answers again). cloudDisconnect() clears
  // both maps for its target, so a real disconnect is never resurrected.
  var cloudDownConns = {};
  var cloudReloginTriedByServer = {};
  // The "● Connected" badge on a server card is drawn from cloudConns,
  // and the poller is the only thing that learns a session died on its
  // own (server stopped, network cut): the banner already says
  // "Disconnected", so the badge must say so too. Dropping the entry
  // flips the badge; cloudConn (the viewed connection) stays, so the
  // poller keeps retrying — and the first successful list afterwards
  // puts the entry back. The mapping itself is never touched here.
  function cloudMarkLinkDown(serverId) {
    if (serverId && cloudConns[serverId]) {
      cloudDownConns[serverId] = cloudConns[serverId];
      delete cloudConns[serverId];
      renderCloudClientList();
    }
  }
  function cloudMarkLinkUp(serverId) {
    if (!serverId || cloudConns[serverId]) return;
    if (cloudDownConns[serverId]) {
      cloudConns[serverId] = cloudDownConns[serverId];
      delete cloudDownConns[serverId];
      renderCloudClientList();
    } else if (cloudConn && cloudConn.serverId === serverId) {
      cloudConns[serverId] = cloudConn;
      renderCloudClientList();
    }
  }
  function cloudStartPoller() {
    cloudStopPoller();
    cloudPollTimer = setInterval(cloudPollTick, 10000);
  }
  function cloudStopPoller() {
    if (cloudPollTimer) { clearInterval(cloudPollTimer); cloudPollTimer = null; }
  }
  function cloudEntriesSig(entries) {
    return (entries || []).map(function (e) { return e.name + '|' + (e.isDir ? 'd' : 'f') + '|' + (e.size || 0) + '|' + (e.mtime || ''); }).join('\n');
  }
  function cloudSetConnBanner(show, text) {
    var b = $('cloudConnBanner');
    if (!b) return;
    if (show) { b.style.display = ''; b.textContent = text || ''; }
    else b.style.display = 'none';
  }
  async function cloudPollTick() {
    if (!cloudConn || cloudPollBusy || cloudTransferBusy) return;
    if (cloudPanel !== 'client') return; // only while the client panel is open
    if (!api || typeof api.cloudClientList !== 'function') return;
    cloudPollBusy = true;
    try {
      // The viewed server is polled below; the other connected servers
      // get their own lightweight probe on the same cycle, so their
      // badges follow their own hosts dying and coming back.
      await cloudPollOtherServers();
      var r = await api.cloudClientList(cloudConn.serverId, cloudPath);
      if (r && r.success) {
        cloudMarkLinkUp(cloudConn.serverId);
        if (cloudLinkDown) { cloudLinkDown = false; cloudSetConnBanner(false); cloudReloginTried = false; toast('Reconnected', 'The server is reachable again.', 'success'); renderCloudHome(); }
        if ((r.path || '') === cloudPath && cloudEntriesSig(r.entries || []) !== cloudLastSig) renderCloudBrowser(r.entries || []);
        return;
      }
      if (r && r.code === 'auth') { await cloudPollRelogin(); return; }
      if (r && r.code === 'cert') {
        // The server certificate changed (rotated / reinstalled): the
        // pin guard rejects it and no amount of retrying can heal it —
        // say so honestly instead of promising an automatic retry.
        if (!cloudLinkDown) { cloudLinkDown = true; cloudSetConnBanner(true, 'Disconnected — the server certificate changed. Reconnect and trust the new certificate.'); cloudUpdateToolbar(); cloudMarkLinkDown(cloudConn.serverId); }
        return;
      }
      if (r && r.code === 'unreachable') {
        if (!cloudLinkDown) { cloudLinkDown = true; cloudSetConnBanner(true, 'Disconnected — the server is not reachable. Retrying automatically…'); cloudUpdateToolbar(); cloudMarkLinkDown(cloudConn.serverId); }
        return;
      }
      // Any other error (e.g. the folder was deleted on the server):
      // leave the view alone — a manual browse will surface it.
    } catch (e) {
      if (!cloudLinkDown) { cloudLinkDown = true; cloudSetConnBanner(true, 'Disconnected — the server is not reachable. Retrying automatically…'); cloudUpdateToolbar(); cloudMarkLinkDown(cloudConn.serverId); }
    } finally { cloudPollBusy = false; }
  }
  async function cloudPollRelogin() {
    if (cloudReloginTried) return;
    cloudReloginTried = true;
    var srv = (cloudCfg && cloudCfg.clients || []).find(function (c) { return c.id === cloudConn.serverId; });
    if (!srv || !srv.hasPassword) {
      // No saved password: nothing automatic to do — disconnect and
      // say so instead of looping on a dead session.
      toast('Session expired', 'The server was restarted or the session ended. Press Connect on the server to sign in again.', 'error');
      await cloudDisconnect();
      return;
    }
    try {
      // The renderer never holds the certificate itself — re-probe for
      // it (the fingerprint must still match the trusted one).
      var certPem = srv.certPem || null;
      if (!certPem) {
        var p = await api.cloudClientProbe(srv.host, srv.port);
        if (!p || !p.success) {
          cloudReloginTried = false;
          if (!cloudLinkDown) { cloudLinkDown = true; cloudSetConnBanner(true, 'Disconnected — the server is not reachable. Retrying automatically…'); cloudUpdateToolbar(); cloudMarkLinkDown(srv.id); }
          return;
        }
        if (p.fingerprint !== srv.fingerprint) {
          toast('Certificate changed', 'The server certificate does not match the trusted fingerprint. Remove the server and add it again.', 'error');
          await cloudDisconnect();
          return;
        }
        certPem = p.certPem;
      }
      var r = await api.cloudClientConnect({
        serverId: srv.id, host: srv.host, port: srv.port,
        certPem: certPem, user: srv.user, password: null,
      });
      if (r && r.success) {
        var _reConn = { serverId: srv.id, info: r.info, name: srv.name };
        cloudConns[srv.id] = _reConn;
        delete cloudDownConns[srv.id];
        cloudConn = _reConn;
        cloudMapInvalidateCache();
        cloudLinkDown = false;
        cloudSetConnBanner(false);
        cloudReloginTried = false;
        toast('Reconnected', 'Signed in again automatically.', 'success');
        renderCloudHome();
        renderCloudClientList();
        await cloudBrowse(cloudPath);
        return;
      }
      if (r && /Cannot reach the server|did not answer in time/i.test(r.error || '')) {
        // The server is down, not the password: keep retrying the list,
        // and allow one fresh login attempt once it answers again.
        cloudReloginTried = false;
        if (!cloudLinkDown) { cloudLinkDown = true; cloudSetConnBanner(true, 'Disconnected — the server is not reachable. Retrying automatically…'); cloudUpdateToolbar(); cloudMarkLinkDown(srv.id); }
        return;
      }
      toast('Session expired', 'Could not sign in again automatically: ' + ((r && r.error) || 'unknown error') + ' — press Connect on the server to sign in again.', 'error');
      await cloudDisconnect();
    } catch (e) {
      if (!cloudLinkDown) { cloudLinkDown = true; cloudSetConnBanner(true, 'Disconnected — the server is not reachable. Retrying automatically…'); cloudUpdateToolbar(); cloudMarkLinkDown(srv.id); }
    }
  }

  // Probe every connected server except the viewed one (the tick
  // already polls that one): one root list per server per cycle.
  // The banner belongs to the viewed connection and is never touched
  // here — only the badges move. A dead session is re-logged-in the
  // same way the viewed one is (saved password only, one attempt per
  // incident); without a saved password the server disconnects, as
  // the viewed one does.
  async function cloudPollOtherServers() {
    if (!api || typeof api.cloudClientList !== 'function') return;
    var ids = {};
    Object.keys(cloudConns).forEach(function (id) { ids[id] = true; });
    Object.keys(cloudDownConns).forEach(function (id) { ids[id] = true; });
    var viewedId = cloudConn && cloudConn.serverId;
    var list = Object.keys(ids).filter(function (id) { return id !== viewedId; });
    for (var i = 0; i < list.length; i++) {
      var serverId = list[i];
      try {
        var r = await api.cloudClientList(serverId, '');
        if (r && r.success) { cloudReloginTriedByServer[serverId] = false; cloudMarkLinkUp(serverId); }
        else if (r && r.code === 'auth') { await cloudPollReloginServer(serverId); }
        else if (r && (r.code === 'unreachable' || r.code === 'cert')) { cloudReloginTriedByServer[serverId] = false; cloudMarkLinkDown(serverId); }
        // Any other error (e.g. a folder deleted on the server):
        // leave the badge alone — a manual browse will surface it.
      } catch (e) { cloudReloginTriedByServer[serverId] = false; cloudMarkLinkDown(serverId); }
    }
  }

  async function cloudPollReloginServer(serverId) {
    if (cloudReloginTriedByServer[serverId]) return;
    cloudReloginTriedByServer[serverId] = true;
    var srv = (cloudCfg && cloudCfg.clients || []).find(function (c) { return c.id === serverId; });
    if (!srv || !srv.hasPassword) {
      // No saved password: nothing automatic to do — disconnect and
      // say so instead of looping on a dead session.
      toast('Session expired', 'The server was restarted or the session ended. Press Connect on the server to sign in again.', 'error');
      await cloudDisconnect(serverId);
      return;
    }
    try {
      // The renderer never holds the certificate itself — re-probe for
      // it (the fingerprint must still match the trusted one).
      var certPem = srv.certPem || null;
      if (!certPem) {
        var p = await api.cloudClientProbe(srv.host, srv.port);
        if (!p || !p.success) {
          cloudReloginTriedByServer[serverId] = false;
          cloudMarkLinkDown(serverId);
          return;
        }
        if (p.fingerprint !== srv.fingerprint) {
          toast('Certificate changed', 'The server certificate does not match the trusted fingerprint. Remove the server and add it again.', 'error');
          await cloudDisconnect(serverId);
          return;
        }
        certPem = p.certPem;
      }
      var r = await api.cloudClientConnect({
        serverId: srv.id, host: srv.host, port: srv.port,
        certPem: certPem, user: srv.user, password: null,
      });
      if (r && r.success) {
        var _reConn = { serverId: srv.id, info: r.info, name: srv.name };
        cloudConns[srv.id] = _reConn;
        delete cloudDownConns[srv.id];
        cloudReloginTriedByServer[serverId] = false;
        toast('Reconnected', srv.name + ' signed in again automatically.', 'success');
        renderCloudClientList();
        return;
      }
      if (r && /Cannot reach the server|did not answer in time/i.test(r.error || '')) {
        // The server is down, not the password: keep retrying the
        // list, and allow one fresh login attempt once it answers again.
        cloudReloginTriedByServer[serverId] = false;
        cloudMarkLinkDown(serverId);
        return;
      }
      toast('Session expired', 'Could not sign in again automatically: ' + ((r && r.error) || 'unknown error') + ' — press Connect on the server to sign in again.', 'error');
      await cloudDisconnect(serverId);
    } catch (e) {
      cloudReloginTriedByServer[serverId] = false;
      cloudMarkLinkDown(serverId);
    }
  }

  function cloudJoin(base, name) { return base ? base + '/' + name : name; }
  // A rename / new-folder name is one segment, not a path: no slashes,
  // no "..", none of the characters Windows forbids in a file name.
  function isSingleCloudName(val) {
    if (typeof val !== 'string') return false;
    var v = val.trim();
    if (!v || v === '.' || v === '..') return false;
    if (/[/\\]/.test(v)) return false;
    if (/[<>:"|?*\u0000-\u001f]/.test(v)) return false;
    return true;
  }
  var cloudTransferBusy = false; // one transfer at a time (no double-clicks)
  function cloudParent(p) {
    var i = p.lastIndexOf('/');
    return i < 0 ? '' : p.slice(0, i);
  }

  async function cloudBrowse(relPath) {
    if (!cloudConn) return;
    if (cloudLinkDown) return; // the banner already says why; the poller clears this
    if (!api || typeof api.cloudClientList !== 'function') return cloudMissing();
    try {
      var r = await api.cloudClientList(cloudConn.serverId, relPath || '');
      if (!r || !r.success) { toast('Cannot list folder', (r && r.error) || 'The server refused the request.', 'error'); return; }
      cloudPath = r.path || '';
      renderCloudBrowser(r.entries || []);
    } catch (e) {
      toast('Cannot list folder', e && e.message ? e.message : 'The server refused the request.', 'error');
    }
  }

  var cloudSelectedEntry = null; // { name, isDir, rel } — the one selected row
  var cloudClipboard = null;     // { rel, name, isDir } copied on the server
  var cloudLastEntries = [];     // entries of the folder now shown

  function cloudCanWrite() { return !!(cloudConn && cloudConn.info && cloudConn.info.canWrite); }

  // Explorer-style free name for a server-side copy: pasting into another
  // folder keeps the name when it is free, pasting next to the original
  // becomes "report - copy.pdf", then "report - copy (2).pdf".
  function cloudCopyName(name, isDir, existing) {
    if (existing.indexOf(name) < 0) return name;
    var base = name, ext = '';
    if (!isDir) { var i = name.lastIndexOf('.'); if (i > 0) { base = name.slice(0, i); ext = name.slice(i); } }
    var cand = base + ' - copy' + ext;
    if (existing.indexOf(cand) < 0) return cand;
    var n = 2;
    while (existing.indexOf(base + ' - copy (' + n + ')' + ext) >= 0) n++;
    return base + ' - copy (' + n + ')' + ext;
  }

  function cloudFileType(name) {
    var i = String(name || '').lastIndexOf('.');
    if (i <= 0) return 'File';
    var ext = name.slice(i + 1).toUpperCase();
    return ext ? ext + ' file' : 'File';
  }

  // Files copied in Windows Explorer also count for Paste: the check is
  // cheap (one local clipboard read) and cached for 2 seconds, so the
  // toolbar does not hammer it on every render.
  var cloudSysClipCache = { at: 0, has: false, count: 0 };
  async function cloudRefreshSysClip() {
    if (Date.now() - cloudSysClipCache.at < 2000) return cloudSysClipCache.has;
    cloudSysClipCache.at = Date.now();
    try {
      var f = (api && typeof api.cloudClipboardFiles === 'function') ? await api.cloudClipboardFiles() : [];
      cloudSysClipCache.has = Array.isArray(f) && f.length > 0;
      cloudSysClipCache.count = Array.isArray(f) ? f.length : 0;
    } catch (e) { cloudSysClipCache.has = false; cloudSysClipCache.count = 0; }
    return cloudSysClipCache.has;
  }

  function cloudUpdateToolbar() {
    var sel = cloudSelectedEntry, canWrite = cloudCanWrite() && !cloudLinkDown;
    var dl = $('cloudDownloadBtn'); if (dl) dl.disabled = !sel || sel.isDir || cloudLinkDown;
    var cp = $('cloudCopyBtn'); if (cp) cp.disabled = !sel || !canWrite;
    var ps = $('cloudPasteBtn'); if (ps) ps.disabled = (!cloudClipboard && !cloudSysClipCache.has) || !canWrite;
    var rn = $('cloudRenameBtn'); if (rn) rn.disabled = !sel || !canWrite;
    var del = $('cloudDeleteBtn'); if (del) del.disabled = !sel || !canWrite;
    var up = $('cloudUpBtn'); if (up) up.disabled = !cloudPath || cloudLinkDown;
    var ub = $('cloudUploadBtn'); if (ub) ub.disabled = !canWrite;
    var mb = $('cloudMkdirBtn'); if (mb) mb.disabled = !canWrite;
    var ci = $('cloudClipboardInfo');
    if (ci) {
      if (cloudClipboard) { ci.style.display = ''; ci.textContent = 'Copied: ' + cloudClipboard.name + ' — open a folder and press Paste.'; }
      else if (cloudSysClipCache.has) { ci.style.display = ''; ci.textContent = 'Windows clipboard: ' + cloudSysClipCache.count + ' item(s) copied — press Paste to upload here.'; }
      else ci.style.display = 'none';
    }
    // Re-check the Windows clipboard in the background: Paste lights up
    // on its own when the user copies a file in Explorer.
    if (canWrite && !cloudClipboard) {
      cloudRefreshSysClip().then(function (has) {
        if (!has || cloudClipboard) return;
        var ps2 = $('cloudPasteBtn'); if (ps2) ps2.disabled = false;
        var ci2 = $('cloudClipboardInfo');
        if (ci2) { ci2.style.display = ''; ci2.textContent = 'Windows clipboard: ' + cloudSysClipCache.count + ' item(s) copied — press Paste to upload here.'; }
      });
    }
  }

  function cloudSelectEntry(entry, rowEl) {
    cloudSelectedEntry = entry;
    var rows = document.querySelectorAll('#cloudFileList .cloud-row');
    rows.forEach(function (r) { r.classList.toggle('selected', r === rowEl); });
    cloudUpdateToolbar();
  }

  function cloudOpenEntry(entry) {
    if (!entry) return;
    if (entry.isDir) cloudBrowse(entry.rel);
    else cloudOpenFile(entry);
  }

  function cloudRenameSelected() {
    var entry = cloudSelectedEntry;
    if (!entry || !cloudCanWrite()) return;
    askCloudInput('Rename', 'New name', entry.name, async function (val) {
      if (!val || val === entry.name) return;
      if (!isSingleCloudName(val)) { toast('Invalid name', 'Use a plain name without / \\ or special characters.', 'error'); return; }
      if (!api || typeof api.cloudClientRename !== 'function') return cloudMissing();
      try {
        var r = await api.cloudClientRename(cloudConn.serverId, entry.rel, cloudJoin(cloudPath, val));
        if (r && r.success) { toast('Renamed', entry.name + ' → ' + val, 'success'); await cloudBrowse(cloudPath); }
        else toast('Rename failed', (r && r.error) || 'Could not rename.', 'error');
      } catch (err) { toast('Rename error', err && err.message ? err.message : 'Could not rename.', 'error'); }
    });
  }

  // New folder in a folder: the current one, or the folder the user
  // right-clicked.
  function cloudNewFolder(targetRel) {
    var target = (typeof targetRel === 'string') ? targetRel : cloudPath;
    if (!cloudConn || !cloudCanWrite()) return;
    askCloudInput('New folder', 'Folder name', '', async function (val) {
      if (!val) return;
      if (!isSingleCloudName(val)) { toast('Invalid name', 'Use a plain name without / \\ or special characters.', 'error'); return; }
      if (!api || typeof api.cloudClientMkdir !== 'function') return cloudMissing();
      try {
        var r = await api.cloudClientMkdir(cloudConn.serverId, cloudJoin(target, val));
        if (r && r.success) { toast('Folder created', val, 'success'); await cloudBrowse(target); }
        else toast('Create failed', (r && r.error) || 'Could not create folder.', 'error');
      } catch (e) { toast('Create error', e && e.message ? e.message : 'Could not create folder.', 'error'); }
    });
  }

  function cloudDeleteSelected() {
    var entry = cloudSelectedEntry;
    if (!entry || !cloudCanWrite()) return;
    askConfirm('Delete "' + entry.name + '" from the server? This cannot be undone.', async function () {
      if (!api || typeof api.cloudClientDelete !== 'function') return cloudMissing();
      try {
        var r = await api.cloudClientDelete(cloudConn.serverId, entry.rel);
        if (r && r.success) { cloudSelectedEntry = null; toast('Deleted', entry.name + ' was deleted.', 'success'); await cloudBrowse(cloudPath); }
        else toast('Delete failed', (r && r.error) || 'Could not delete.', 'error');
      } catch (err) { toast('Delete error', err && err.message ? err.message : 'Could not delete.', 'error'); }
    });
  }

  function cloudCopySelected() {
    var entry = cloudSelectedEntry;
    if (!entry || !cloudCanWrite()) return;
    cloudClipboard = { rel: entry.rel, name: entry.name, isDir: entry.isDir };
    toast('Copied', entry.name + ' copied — open a folder and press Paste.', 'success');
    cloudUpdateToolbar();
  }

  // Paste into a folder: the current one, or the folder the user
  // right-clicked. First the copy made inside this browser (server-side
  // /api/copy), then files copied in Windows Explorer (uploaded here).
  async function cloudPasteClipboard(targetRel) {
    var target = (typeof targetRel === 'string') ? targetRel : cloudPath;
    if (!cloudConn || !cloudCanWrite()) return;
    if (cloudClipboard) {
      if (!api || typeof api.cloudClientCopy !== 'function') return cloudMissing();
      var existing = (cloudLastEntries || []).map(function (e) { return e.name; });
      if (target !== cloudPath) {
        try {
          var lr = await api.cloudClientList(cloudConn.serverId, target);
          if (lr && lr.success) existing = (lr.entries || []).map(function (e) { return e.name; });
        } catch (e) {}
      }
      var destName = cloudCopyName(cloudClipboard.name, cloudClipboard.isDir, existing);
      try {
        var r = await api.cloudClientCopy(cloudConn.serverId, cloudClipboard.rel, cloudJoin(target, destName));
        if (r && r.success) { toast('Pasted', cloudClipboard.name + ' → ' + destName, 'success'); await cloudBrowse(target); }
        else toast('Paste failed', (r && r.error) || 'Could not copy.', 'error');
      } catch (err) { toast('Paste error', err && err.message ? err.message : 'Could not copy.', 'error'); }
      return;
    }
    var files = [];
    try { if (api && typeof api.cloudClipboardFiles === 'function') files = await api.cloudClipboardFiles() || []; } catch (e) {}
    if (files.length) { await cloudUploadClipboardFiles(files, target); return; }
    toast('Nothing to paste', 'Copy a file first — from this folder, or from Windows Explorer.', '');
  }

  async function cloudUploadClipboardFiles(files, target) {
    if (!cloudConn || cloudTransferBusy) return;
    if (!api || typeof api.cloudClientUploadFiles !== 'function') return cloudMissing();
    try {
      cloudTransferBusy = true;
      showCloudTransfer('Uploading ' + files.length + ' item(s)…', 0);
      var r = await api.cloudClientUploadFiles(cloudConn.serverId, files, target || '');
      hideCloudTransfer();
      if (r && r.success) {
        var failed = (r.failed || []).length;
        toast(failed ? 'Uploaded with errors' : 'Uploaded', (r.uploaded || 0) + ' item(s) uploaded' + (failed ? ' — ' + failed + ' failed: ' + (r.failed || []).slice(0, 3).map(function (f) { return f.path; }).join(', ') : '') + '.', failed ? 'error' : 'success');
        await cloudBrowse(target || '');
      } else toast('Upload failed', (r && r.error) || 'Could not upload.', 'error');
    } catch (e) {
      hideCloudTransfer();
      toast('Upload error', e && e.message ? e.message : 'Could not upload.', 'error');
    } finally {
      cloudTransferBusy = false;
    }
  }

  /* ---------- Open mode (spec v2) ---------- */
  // How a double-click opens a file: 'direct' (mapped drive, then
  // Office direct, then temp + save-back) or 'temp' (always temp +
  // save-back). Stored in cloud.json; default direct. No mode ever
  // creates a drive letter — a visible drive appears only via the
  // Map button in the Map network tab.
  function cloudOpenMode() { return (cloudCfg && cloudCfg.openMode === 'temp') ? 'temp' : 'direct'; }
  var CLOUD_PROGRAM_EXTS = ['exe', 'msi', 'bat', 'cmd', 'com', 'scr'];
  var CLOUD_OFFICE_EXTS = ['doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx'];
  var CLOUD_MEDIA_EXTS = ['mp4', 'mkv', 'avi', 'mov', 'wmv', 'flv', 'webm', 'm4v', '3gp', 'mp3', 'wav', 'flac', 'ogg', 'm4a', 'aac', 'wma'];
  function cloudFileExt(name) {
    var i = String(name || '').lastIndexOf('.');
    return i <= 0 ? '' : String(name).slice(i + 1).toLowerCase();
  }
  // Programs / games NEVER go through temp, in either mode: a game is
  // a whole folder of files that call each other, and temp downloads
  // ONE file only — the game would fail to start. Only the mapped
  // drive works for them.
  function cloudIsProgramFile(name) { return CLOUD_PROGRAM_EXTS.indexOf(cloudFileExt(name)) >= 0; }
  function cloudIsOfficeDoc(name) { return CLOUD_OFFICE_EXTS.indexOf(cloudFileExt(name)) >= 0; }
  function cloudIsMediaFile(name) { return CLOUD_MEDIA_EXTS.indexOf(cloudFileExt(name)) >= 0; }
  // The mode indicator: how the last file actually opened.
  function cloudSetLastOpenMode(mode) {
    var el = $('cloudOpenModeStatus');
    if (!el) return;
    el.textContent = mode === 'direct' ? 'Last file: Direct' : mode === 'temp' ? 'Last file: temp' : 'Last file: —';
  }
  function renderCloudOpenMode() {
    var sel = $('cloudOpenModeSel');
    if (sel) sel.value = cloudOpenMode();
    var st = $('cloudOpenModeStatus');
    if (st && !st.textContent) st.textContent = 'Last file: —';
  }
  // Mapped-drive open (v1), shared by the program branch and direct
  // mode. Returns true when the file opened from the drive.
  async function cloudTryMappedOpen(entry) {
    try {
      var letter = await cloudMapLetterFor(cloudConn.serverId);
      if (letter && api && typeof api.cloudMapdriveOpenMapped === 'function') {
        var m = await api.cloudMapdriveOpenMapped(cloudConn.serverId, entry.rel);
        if (m && m.success) return true;
        // A stale cache (mapped, then unmapped outside the app) must
        // not block the file: drop it and fall through.
        cloudMapInvalidateCache();
      }
    } catch (e) {}
    return false;
  }

  // Open a file the way Windows would: music plays, pictures open.
  // Direct mode tries, in order: the mapped drive, then (for Office
  // documents) the Office app straight from the server, then (for
  // video/audio) the default player straight from the server, then
  // temp + save-back. Temp mode goes straight to temp + save-back.
  // Any step that fails falls through AUTOMATICALLY to the next one;
  // only when every method fails does the user see an error. Programs
  // never go through temp: without a mapped drive they get the Map prompt.
  // Folders are entered, as before.
  async function cloudOpenFile(entry) {
    if (!entry) return;
    if (entry.isDir) { cloudBrowse(entry.rel); return; }
    if (!cloudConn || cloudTransferBusy) return;
    if (!api || typeof api.cloudClientOpen !== 'function') return cloudMissing();
    // Programs / games: mapped drive or nothing.
    if (cloudIsProgramFile(entry.name)) {
      if (await cloudTryMappedOpen(entry)) { cloudSetLastOpenMode('direct'); return; }
      askConfirm('"' + entry.name + '" is a program — it needs a mapped drive to run correctly. Without a map it will not run (temp downloads a single file only, and a game is a whole folder).', function () { showCloudPanel('mapdrive'); }, { title: 'This file is a program', yesLabel: 'Create Map', noLabel: 'Cancel' });
      return;
    }
    if (cloudOpenMode() === 'direct') {
      // (a) Mapped drive.
      if (await cloudTryMappedOpen(entry)) { cloudSetLastOpenMode('direct'); return; }
      // (b) Office document: open straight from the server in
      // Word/Excel/PowerPoint — no temp copy, saves go back.
      if (cloudIsOfficeDoc(entry.name) && api && typeof api.cloudOfficeOpen === 'function') {
        try {
          var o = await cloudDirectOpenWithCredPrompt('office', cloudConn.serverId, entry.rel);
          if (o && o.cancelled) return; // credential prompt cancelled: do not open at all
          if (o && o.success) { cloudSetLastOpenMode('direct'); return; }
        } catch (e) {}
      }
      // (b2) Media (round 2 #11): play it straight from the server —
      // the player streams ranges over WebDAV, so a video starts
      // without downloading first. Falls through to temp when the
      // direct open is unavailable (certificate declined, not
      // connected). A PLAYER failure is different: Chrome must never
      // open for media, and the file must not silently drop to temp
      // either — the app shows the real reason and stops there.
      if (cloudIsMediaFile(entry.name) && api && typeof api.cloudMediaOpen === 'function') {
        try {
          var md = await cloudDirectOpenWithCredPrompt('media', cloudConn.serverId, entry.rel);
          if (md && md.cancelled) return; // credential prompt cancelled: do not open at all
          if (md && md.success) { cloudSetLastOpenMode('direct'); return; }
          if (md && md.playerFailed) { toast('Could not open in the media player', (md && md.error) || 'The media player could not open this file.', 'error'); return; }
        } catch (e) {}
      }
    }
    // (c) Temp + save-back: download once, open, and edits upload
    // back to the server while the app is open.
    try {
      cloudTransferBusy = true;
      showCloudTransfer('Opening ' + entry.name + '…', 0);
      var r = await api.cloudClientOpen(cloudConn.serverId, entry.rel);
      hideCloudTransfer();
      // r.dest is present exactly when the download succeeded, even
      // when the OS open itself failed — the file still opened via
      // temp, so the indicator says temp either way.
      if (!r || (!r.success && !r.dest)) toast('Could not open', (r && r.error) || 'The file could not be opened.', 'error');
      else cloudSetLastOpenMode('temp');
    } catch (e) {
      hideCloudTransfer();
      toast('Open error', e && e.message ? e.message : 'Could not open the file.', 'error');
    } finally {
      cloudTransferBusy = false;
    }
  }

  /* ---------- Right-click menu (Windows Explorer style) ---------- */
  function cloudHideContextMenu() {
    var m = $('cloudContextMenu'); if (m) { m.style.display = 'none'; m.innerHTML = ''; }
  }
  function cloudContextItem(menu, label, disabled, onClick) {
    var b = document.createElement('button');
    b.className = 'cloud-context-item'; b.type = 'button'; b.textContent = label;
    b.disabled = !!disabled;
    b.addEventListener('click', function () { cloudHideContextMenu(); if (onClick) onClick(); });
    menu.appendChild(b);
    return b;
  }
  function cloudContextSep(menu) {
    var s = document.createElement('div'); s.className = 'cloud-context-sep'; menu.appendChild(s);
  }
  async function cloudShowContextMenu(x, y, entry) {
    var menu = $('cloudContextMenu');
    if (!menu || !cloudConn) return;
    var canWrite = cloudCanWrite() && !cloudLinkDown;
    var hasInternal = !!cloudClipboard;
    var hasSys = false;
    if (canWrite && !hasInternal) hasSys = await cloudRefreshSysClip();
    menu.innerHTML = '';
    var targetDir = entry && entry.isDir ? entry.rel : cloudPath;
    if (entry) {
      cloudContextItem(menu, 'Open', false, function () { cloudOpenEntry(entry); });
      if (!entry.isDir) cloudContextItem(menu, 'Download', cloudLinkDown, function () { cloudDownload(entry.rel); });
      cloudContextSep(menu);
      cloudContextItem(menu, 'Copy', !canWrite, function () { cloudCopySelected(); });
      cloudContextItem(menu, entry.isDir ? 'Paste into "' + entry.name + '"' : 'Paste here', !canWrite || (!hasInternal && !hasSys), function () { cloudPasteClipboard(targetDir); });
      cloudContextSep(menu);
      cloudContextItem(menu, 'Rename', !canWrite, function () { cloudRenameSelected(); });
      cloudContextItem(menu, 'Delete', !canWrite, function () { cloudDeleteSelected(); });
      cloudContextSep(menu);
    } else {
      cloudContextItem(menu, 'Paste here', !canWrite || (!hasInternal && !hasSys), function () { cloudPasteClipboard(targetDir); });
      cloudContextSep(menu);
    }
    cloudContextItem(menu, entry && entry.isDir ? 'New folder in "' + entry.name + '"' : 'New folder', !canWrite, function () { cloudNewFolder(targetDir); });
    cloudContextItem(menu, 'Refresh', cloudLinkDown, function () { cloudBrowse(cloudPath); });
    menu.style.display = '';
    menu.style.left = '0px'; menu.style.top = '0px';
    var w = menu.offsetWidth, h = menu.offsetHeight;
    menu.style.left = Math.max(4, Math.min(x, window.innerWidth - w - 4)) + 'px';
    menu.style.top = Math.max(4, Math.min(y, window.innerHeight - h - 4)) + 'px';
  }

  function renderCloudBrowser(entries) {
    cloudHideContextMenu();
    cloudLastEntries = entries || [];
    cloudLastSig = cloudEntriesSig(entries || []);
    var crumbs = $('cloudCrumbs');
    if (crumbs) {
      crumbs.innerHTML = '';
      var rootBtn = document.createElement('button');
      rootBtn.className = 'cloud-crumb'; rootBtn.type = 'button'; rootBtn.textContent = (cloudConn && cloudConn.name ? cloudConn.name : 'Server') + ' — user ' + (cloudConn && cloudConn.info && cloudConn.info.user ? cloudConn.info.user : '—') + ' /';
      rootBtn.addEventListener('click', function () { cloudBrowse(''); });
      crumbs.appendChild(rootBtn);
      var parts = cloudPath ? cloudPath.split('/') : [];
      var acc = '';
      parts.forEach(function (part, i) {
        var sep = document.createElement('span'); sep.className = 'cloud-crumb-sep'; sep.textContent = ' › ';
        crumbs.appendChild(sep);
        acc = cloudJoin(acc, part);
        var b = document.createElement('button');
        b.className = 'cloud-crumb'; b.type = 'button'; b.textContent = part;
        (function (target) { b.addEventListener('click', function () { cloudBrowse(target); }); })(acc);
        crumbs.appendChild(b);
      });
    }
    var info = $('cloudBrowserInfo');
    if (info) info.textContent = (cloudConn && cloudConn.info ? 'Signed in as ' + cloudConn.info.user + (cloudConn.info.canWrite ? ' (read + write)' : ' (read-only)') : '');
    var list = $('cloudFileList');
    var empty = $('cloudEmptyState');
    if (!list) return;
    list.innerHTML = '';
    if (!entries.length) { if (empty) empty.style.display = ''; }
    else if (empty) empty.style.display = 'none';
    // Keep the selection when the entry is still here (e.g. after a
    // refresh or a paste that did not touch it).
    var prevSel = cloudSelectedEntry ? cloudSelectedEntry.name : null;
    cloudSelectedEntry = null;
    entries.forEach(function (e) {
      var row = document.createElement('div');
      row.className = 'cloud-row';
      row.setAttribute('tabindex', '0');
      var rel = cloudJoin(cloudPath, e.name);
      var entry = { name: e.name, isDir: !!e.isDir, rel: rel };
      row.cloudEntry = entry;
      var nameEl = document.createElement('span'); nameEl.className = 'cx-name';
      nameEl.textContent = (e.isDir ? '📁 ' : '📄 ') + e.name;
      var sizeEl = document.createElement('span'); sizeEl.className = 'cx-size';
      sizeEl.textContent = e.isDir ? '—' : formatBytes(e.size);
      var mtimeEl = document.createElement('span'); mtimeEl.className = 'cx-mtime';
      mtimeEl.textContent = e.mtime ? formatDate(e.mtime) : '—';
      var typeEl = document.createElement('span'); typeEl.className = 'cx-type';
      typeEl.textContent = e.isDir ? 'Folder' : cloudFileType(e.name);
      row.appendChild(nameEl); row.appendChild(sizeEl); row.appendChild(mtimeEl); row.appendChild(typeEl);
      row.addEventListener('click', function () { cloudSelectEntry(entry, row); });
      row.addEventListener('dblclick', function () { cloudSelectEntry(entry, row); cloudOpenEntry(entry); });
      row.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter') { cloudOpenEntry(entry); }
        else if (ev.key === 'Delete') { cloudSelectEntry(entry, row); cloudDeleteSelected(); }
      });
      list.appendChild(row);
      if (prevSel && e.name === prevSel) { cloudSelectedEntry = entry; row.classList.add('selected'); }
    });
    cloudUpdateToolbar();
    cloudUpdateServerSwitch();
  }

  // Server switcher in the file browser head: shown only while two
  // or more servers are connected — picking one switches the file
  // browser to that user's files (each user is read with their own
  // permissions and roots).
  function cloudUpdateServerSwitch() {
    var sel = $('cloudServerSwitch');
    if (!sel) return;
    var ids = Object.keys(cloudConns);
    sel.innerHTML = '';
    if (ids.length < 2) { sel.style.display = 'none'; return; }
    sel.style.display = '';
    ids.forEach(function (id) {
      var c = cloudConns[id];
      var o = document.createElement('option');
      o.value = id;
      o.textContent = (c.name || 'Server') + ' — user ' + (c.info && c.info.user ? c.info.user : '—');
      sel.appendChild(o);
    });
    if (cloudConn) sel.value = cloudConn.serverId;
  }
  async function cloudSwitchServer(serverId) {
    if (!cloudConns[serverId]) return;
    cloudConn = cloudConns[serverId];
    cloudPath = '';
    cloudSelectedEntry = null;
    cloudClipboard = null;
    renderCloudHome();
    cloudUpdateServerSwitch();
    await cloudBrowse('');
  }

  async function cloudDownload(relPath) {
    if (!cloudConn || cloudTransferBusy) return;
    if (!api || typeof api.showOpenDialog !== 'function' || typeof api.cloudClientDownload !== 'function') return cloudMissing();
    try {
      var pick = await api.showOpenDialog({ properties: ['openDirectory', 'createDirectory'] });
      if (!pick || pick.canceled || !pick.filePaths || !pick.filePaths.length) return;
      cloudTransferBusy = true;
      showCloudTransfer('Downloading…', 0);
      var r = await api.cloudClientDownload(cloudConn.serverId, relPath, pick.filePaths[0]);
      hideCloudTransfer();
      if (r && r.success) toast('Downloaded', relPath.split('/').pop() + ' saved.', 'success');
      else toast('Download failed', (r && r.error) || 'Could not download.', 'error');
    } catch (e) {
      hideCloudTransfer();
      toast('Download error', e && e.message ? e.message : 'Could not download.', 'error');
    } finally {
      cloudTransferBusy = false;
    }
  }

  async function cloudUpload() {
    if (!cloudConn || cloudTransferBusy) return;
    if (!api || typeof api.showOpenDialog !== 'function' || typeof api.cloudClientUpload !== 'function') return cloudMissing();
    try {
      var pick = await api.showOpenDialog({ properties: ['openFile'] });
      if (!pick || pick.canceled || !pick.filePaths || !pick.filePaths.length) return;
      cloudTransferBusy = true;
      showCloudTransfer('Uploading…', 0);
      var r = await api.cloudClientUpload(cloudConn.serverId, pick.filePaths[0], cloudPath);
      hideCloudTransfer();
      if (r && r.success) { toast('Uploaded', (r.name || 'File') + ' uploaded.', 'success'); await cloudBrowse(cloudPath); }
      else toast('Upload failed', (r && r.error) || 'Could not upload.', 'error');
    } catch (e) {
      hideCloudTransfer();
      toast('Upload error', e && e.message ? e.message : 'Could not upload.', 'error');
    } finally {
      cloudTransferBusy = false;
    }
  }

  function showCloudTransfer(text, pct) {
    var box = $('cloudTransfer'); if (box) box.style.display = '';
    var fill = $('cloudTransferFill'); if (fill) fill.style.width = Math.round(pct || 0) + '%';
    var t = $('cloudTransferText'); if (t) t.textContent = text;
    if (cloudTransferTimer) { clearTimeout(cloudTransferTimer); cloudTransferTimer = null; }
  }

  function hideCloudTransfer() {
    var box = $('cloudTransfer'); if (box) box.style.display = 'none';
    var fill = $('cloudTransferFill'); if (fill) fill.style.width = '0%';
  }

  /* ---------- small input dialog (same pattern as askConfirm) ---------- */
  var cloudPromptCallback = null;
  function askCloudInput(title, label, defaultValue, onOk) {
    var modal = $('cloudPromptModal'); var back = $('cloudPromptBackdrop');
    if (!modal) { var v = window.prompt(label, defaultValue); if (v !== null) onOk(v); return; }
    $('cloudPromptTitle').textContent = title;
    $('cloudPromptText').textContent = '';
    $('cloudPromptLabel').textContent = label;
    var input = $('cloudPromptInput'); input.value = defaultValue || '';
    cloudPromptCallback = onOk;
    modal.style.display = 'block';
    if (back) back.classList.add('show');
    setTimeout(function () { input.focus(); input.select(); }, 30);
  }
  function closeCloudPrompt() {
    var modal = $('cloudPromptModal'); var back = $('cloudPromptBackdrop');
    if (modal) modal.style.display = 'none';
    if (back) back.classList.remove('show');
    cloudPromptCallback = null;
  }

  /* ---------- App-owned credential prompt (2026-11-28) ----------
     A direct Cloud open (Office doc or media) with no SAVED password
     asks here, in the app's own window — never the browser's auth
     popup, never Windows Security, never credentials in the URL.
     Submit: the typed password is verified against the server first
     (DAV PROPFIND, no session is created); only a verified password
     is saved to the vault and seeded, and only then does the file
     open. Cancel: nothing opens, nothing is saved, and the next open
     asks again — the cancel is never remembered. A wrong password
     shows a retry message inside this same modal. Mapped-drive opens
     never reach this code (cloudTryMappedOpen runs first), so they
     never prompt. */
  var cloudCredResolve = null;
  var cloudCredServerId = null;
  function cloudCredShowError(msg) {
    var e = $('cloudCredError');
    if (!e) return;
    if (msg) { e.textContent = msg; e.style.display = ''; } else { e.textContent = ''; e.style.display = 'none'; }
  }
  function cloudCloseCredModal() {
    var modal = $('cloudCredModal'); var back = $('cloudCredBackdrop');
    if (modal) modal.style.display = 'none';
    if (back) back.classList.remove('show');
    var p = $('cloudCredPass'); if (p) p.value = '';
    cloudCredShowError(null);
    cloudCredResolve = null;
    cloudCredServerId = null;
  }
  // Cancel: the file does NOT open and nothing is saved. The cancel
  // is never remembered — the next open asks again.
  function cloudCredCancel() {
    var resolve = cloudCredResolve;
    cloudCloseCredModal();
    if (resolve) resolve({ ok: false });
  }
  // Asks for the user name + password for one server. Resolves
  // { ok: true, user, password } on Open (after a verified save
  // attempt) or { ok: false } on Cancel. The password field is
  // cleared the moment the modal closes, so the typed value never
  // stays in the DOM.
  function cloudAskOpenCredentials(serverId, userHint) {
    return new Promise(function (resolve) {
      var modal = $('cloudCredModal'); var back = $('cloudCredBackdrop');
      if (!modal) return resolve({ ok: false });
      var u = $('cloudCredUser'); if (u) u.value = userHint || '';
      var p = $('cloudCredPass'); if (p) p.value = '';
      cloudCredShowError(null);
      modal.style.display = 'block';
      if (back) back.classList.add('show');
      cloudCredResolve = resolve;
      cloudCredServerId = serverId;
      setTimeout(function () { if (p) p.focus(); else if (u) u.focus(); }, 30);
    });
  }
  function cloudCredSubmit() {
    if (!cloudCredResolve) return;
    var resolve = cloudCredResolve;
    var serverId = cloudCredServerId;
    var user = (($('cloudCredUser') || {}).value || '').trim();
    var password = (($('cloudCredPass') || {}).value || '');
    if (!user || !password) { cloudCredShowError('Enter the user name and password.'); return; }
    var btn = $('cloudCredOpen'); if (btn) btn.disabled = true;
    cloudCredShowError(null);
    (async function () {
      try {
        if (!api || typeof api.cloudOpenVerifyPassword !== 'function') { cloudCredShowError('Could not check the password. Try again.'); return; }
        var v = await api.cloudOpenVerifyPassword(serverId, user, password);
        if (!v || !v.ok) {
          if (v && v.code === 'wrong-password') cloudCredShowError('Wrong user name or password. Try again.');
          else if (v && v.code === 'locked') cloudCredShowError('Too many failed logins. Try again later.');
          else cloudCredShowError((v && v.error) || 'Could not reach the server. Try again.');
          return; // stays open for a retry; nothing was saved or seeded
        }
        // Verified: save it to the vault (unlock/create-key flows
        // included), then close and open the file. A skipped unlock
        // still opens this session — the password was verified — but
        // nothing was saved, so the next launch asks again.
        await cloudSaveOpenPasswordFlow(serverId, user, password);
        cloudCloseCredModal();
        resolve({ ok: true, user: user, password: password });
      } catch (e) {
        cloudCredShowError('Could not check the password. Try again.');
      } finally {
        if (btn) btn.disabled = false;
      }
    })();
  }
  // Wait until the vault modal (unlock or create-key) closes, then
  // report whether the save retry ran. The unlock retry fires
  // fire-and-forget after the modal hides, so the waiter re-checks
  // the saved state instead of trusting the modal alone.
  function cloudWaitVaultSaveDone(getDone) {
    return new Promise(function (resolve) {
      var deadline = Date.now() + 8000;
      var timer = setInterval(function () {
        if (getDone()) { clearInterval(timer); resolve(true); return; }
        if (Date.now() > deadline) { clearInterval(timer); resolve(getDone()); return; }
        var m = $('vaultModal');
        var closed = !m || m.style.display === 'none';
        if (closed) {
          api.vaultStatus().then(function (st) {
            if (st && st.locked) { clearInterval(timer); resolve(false); }
          }).catch(function () {});
        }
      }, 200);
    });
  }
  // Save a verified Cloud password for the direct open. Returns true
  // when it is in the vault. False (skipped unlock / no vault yet)
  // still lets the open proceed this session — the password was
  // already verified — but the next launch prompts again.
  async function cloudSaveOpenPasswordFlow(serverId, user, password) {
    if (!api || typeof api.cloudClientSave !== 'function' || typeof api.vaultStatus !== 'function') return false;
    var rec = null;
    try { rec = ((cloudCfg && cloudCfg.clients) || []).find(function (c) { return c.id === serverId; }); } catch (e) {}
    if (!rec) return false;
    var saveOnce = async function () {
      try {
        var r = await api.cloudClientSave({ id: rec.id, name: rec.name, host: rec.host, port: rec.port, user: user, accessMode: rec.accessMode, password: password, fingerprint: rec.fingerprint, certPem: rec.certPem });
        if (r && r.success && !r.passwordNotSaved) { try { await loadCloud(); } catch (e) {} return true; }
        return r;
      } catch (e) { return { success: false }; }
    };
    var first = await saveOnce();
    if (first === true) return true;
    if (first && first.passwordNotSaved && first.needsMasterKey) {
      // The create-key retry fires fire-and-forget after the vault
      // is set up — resolve the wait FROM the retry itself. Waiting
      // only for Skip hangs forever after a successful create (the
      // modal never closes and the open never retries).
      var done = false, skipped = false;
      await new Promise(function (resolve) {
        var retry = function () { saveOnce().then(function (ok) { done = ok === true; resolve(); }); };
        askCreateMasterKey('the Cloud server password', retry, function () { skipped = true; resolve(); });
      });
      if (!done && skipped) {
        done = await cloudWaitVaultSaveDone(function () { return done; });
        if (!done) { var again = await saveOnce(); return again === true; }
      }
      return done;
    }
    if (first && first.passwordNotSaved && first.needsUnlock) {
      var unlocked = false;
      var retry2 = function () { saveOnce().then(function (ok) { unlocked = ok === true; }); };
      showVaultUnlockModal(retry2, 'Unlock the vault to save the Cloud server password for next time.');
      if (!unlocked) unlocked = await cloudWaitVaultSaveDone(function () { return unlocked; });
      if (!unlocked) { var again2 = await saveOnce(); return again2 === true; }
      return unlocked;
    }
    return false;
  }
  // Direct open (Office or media) with the credential prompt in front
  // of it. Returns the handler result, or { cancelled: true } when
  // the user cancelled the prompt — the caller must NOT fall through
  // to temp then. The open is retried exactly ONCE after a successful
  // prompt; a second password-needed result is treated as a cancel.
  async function cloudDirectOpenWithCredPrompt(kind, serverId, rel) {
    var call = kind === 'office' ? api.cloudOfficeOpen : api.cloudMediaOpen;
    var r = await call(serverId, rel);
    if (r && r.code === 'password-needed') {
      var ans = await cloudAskOpenCredentials(serverId, r.user || '');
      if (!ans || !ans.ok) return { cancelled: true };
      r = await call(serverId, rel);
      if (r && r.code === 'password-needed') return { cancelled: true };
    }
    return r;
  }

  /* ---------- schedule display ---------- */
  var DAY_NAMES = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
  function scheduleLabel(s) {
    if (!s || !s.enabled) return null;
    var time = s.time || '02:00';
    if ((s.frequency || '').toLowerCase() === 'custom') {
      var names = (Array.isArray(s.days) ? s.days : []).map(function (d) { return DAY_NAMES[d] || ''; }).filter(Boolean);
      return 'Custom (' + (names.join(', ') || 'no days') + ') at ' + time;
    }
    return (s.frequency || 'Daily') + ' at ' + time;
  }
  /* Next run of a scheduled job as a Date (null when unscheduled or
     unparseable). nextRunText() keeps its exact output for the Jobs
     page; the Dashboard reuses the Date to find the earliest run. */
  function nextRunDate(job) {
    var s = job.schedule || (job.raw && job.raw.schedule) || null;
    if (!s || !s.enabled) return null;
    var time = s.time || '02:00';
    var m = /^(\d{1,2}):(\d{2})$/.exec(time);
    if (!m) return null;
    var hh = parseInt(m[1], 10), mm = parseInt(m[2], 10);
    var now = new Date();
    if ((s.frequency || '').toLowerCase() === 'custom') {
      var days = Array.isArray(s.days) ? s.days : [];
      for (var i = 0; i < 8; i++) {
        var c = new Date(); c.setDate(c.getDate() + i);
        if (days.indexOf(c.getDay()) < 0) continue;
        c.setHours(hh, mm, 0, 0);
        if (c > now) return c;
        if (i === 0) return c; // due today
      }
      return null;
    }
    var next = new Date();
    next.setHours(hh, mm, 0, 0);
    if ((s.frequency || '').toLowerCase() === 'weekly') {
      if (next <= now) next.setDate(next.getDate() + 7);
    } else if ((s.frequency || '').toLowerCase() === 'monthly') {
      if (next <= now) next.setMonth(next.getMonth() + 1);
    } else if (next <= now) {
      next.setDate(next.getDate() + 1);
    }
    return next;
  }
  function nextRunText(job) {
    var s = job.schedule || (job.raw && job.raw.schedule) || null;
    if (!s || !s.enabled) return 'No schedule — manual only';
    var next = nextRunDate(job);
    if (!next) return scheduleLabel(s);
    return scheduleLabel(s) + ' — next: ' + formatDate(next.toISOString());
  }

  /* ---------- job details drawer ---------- */
  function openDrawer(job) {
    currentJob = job;
    $('drawerName').textContent = job.name;
    $('drawerPills').innerHTML = '';
    var p1 = document.createElement('span');
    p1.className = 'pill ' + pillClass(job.status, job.type);
    p1.textContent = job.status;
    var p2 = document.createElement('span');
    p2.className = 'pill ' + (job.type === 'INCREMENTAL' ? 'pill-incremental' : 'pill-full');
    p2.textContent = job.type;
    $('drawerPills').appendChild(p1);
    $('drawerPills').appendChild(p2);
    $('drawerSource').textContent = job.source || '—';
    $('drawerDest').textContent = job.destination || '—';
    $('drawerType').textContent = job.type;
    var enc = job.encryptionEnabled === true || (job.raw && job.raw.encryptionEnabled === true);
    if ($('drawerEncryption')) $('drawerEncryption').textContent = enc ? 'TechVision-only 🔒' : 'Off';
    $('drawerStatus').textContent = job.status;
    $('drawerFiles').textContent = String(job.files);
    $('drawerSize').textContent = formatBytes(job.size);
    $('drawerDuration').textContent = formatDuration(job.duration);
    $('drawerLastRun').textContent = formatDate(job.timestamp);
    var sched = job.schedule || (job.raw && job.raw.schedule) || null;
    $('drawerSchedule').textContent = scheduleLabel(sched) || 'Manual only — no schedule set';
    $('drawerNextRun').textContent = nextRunText(job);
    var runsBox = $('drawerRuns');
    if (runsBox) {
      if (job.runs && job.runs.length) {
        var html = '<h3 style="margin:14px 0 6px;font-size:13px;">Run history (' + job.runs.length + ')</h3>';
        job.runs.slice().reverse().forEach(function (r) {
          html += '<div class="run-row" style="display:flex;gap:8px;justify-content:space-between;padding:6px 0;border-top:1px solid var(--hatch-widget-border, #ddd);font-size:12px;">' +
            '<span>' + escapeHtml(formatDate(r.timestamp)) + '</span>' +
            '<span>' + escapeHtml((r.type || '').toUpperCase()) + '</span>' +
            '<span>' + escapeHtml((r.status || '').toUpperCase()) + '</span>' +
            '<span>' + r.files + ' files · ' + escapeHtml(formatBytes(r.size)) + '</span></div>';
        });
        runsBox.innerHTML = html;
      } else {
        runsBox.innerHTML = '<p style="margin:12px 0 0;font-size:12px;opacity:.7;">No runs yet — this job has never run.</p>';
      }
    }
    $('jobDrawer').classList.add('show');
    $('drawerBackdrop').classList.add('show');
  }
  function closeDrawer() {
    $('jobDrawer').classList.remove('show');
    $('drawerBackdrop').classList.remove('show');
    currentJob = null;
  }
  function showSettingsView(view) {
    /* Settings is a full page now: the four tabs switch sections. The
       old drawer view names still work: 'home' = General, 'email' = Email. */
    var tab = view === 'email' ? 'email' : view === 'backup' ? 'backup' : view === 'security' ? 'security' : 'general';
    // Switching away from the Security tab abandons a half-started
    // vault reset (see showView for the same on leaving Settings).
    if (tab !== 'security') vaultResetArmed = false;
    var sections = { general: 'settingsGeneralSection', backup: 'settingsBackupSection', security: 'settingsSecuritySection', email: 'settingsEmailSection' };
    Object.keys(sections).forEach(function (k) { var s = $(sections[k]); if (s) s.style.display = k === tab ? '' : 'none'; });
    document.querySelectorAll('[data-settings-tab]').forEach(function (t) { t.classList.toggle('active', t.getAttribute('data-settings-tab') === tab); });
  }
  function refreshEmailMenuStatus() {
    var el = $('emailTabStatus'); if (!el) return;
    var enabled = $('settingEmailEnabled') ? $('settingEmailEnabled').checked : false;
    var to = $('settingEmailTo') ? $('settingEmailTo').value.trim() : '';
    el.textContent = enabled ? ('On' + (to ? ' — ' + to : '')) : 'Off';
  }
  function openSettings() {
    showSettingsView('home');
    showView('settings');
  }
  function closeSettings() {
    /* The settings page is a view now, not a drawer: closing it goes
       back to the view it was opened from. */
    showView(lastBackupView || 'dashboard');
  }

  /* ---------- progress card ---------- */
  function showProgress(title) {
    $('progressTitle').textContent = title;
    $('progressPct').textContent = '0%';
    $('progressFill').style.width = '0%';
    $('progressCount').textContent = 'Starting…';
    $('progressSize').textContent = '';
    $('progressFile').textContent = '';
    $('progressCard').classList.add('show');
    // A fresh run gets a fresh Stop button (re-armed after the
    // previous run disabled it with "Stopping…").
    var psb = $('progressStopBtn'); if (psb) { psb.disabled = false; psb.textContent = '■ Stop backup'; }
    setProgressButtons(true);
  }
  function setProgress(pct, files, size, fileName) {
    var p = Math.max(0, Math.min(100, safeNum(pct, 0)));
    $('progressPct').textContent = Math.round(p) + '%';
    $('progressFill').style.width = p + '%';
    if (files !== undefined) $('progressCount').textContent = files + ' files';
    if (size !== undefined) $('progressSize').textContent = formatBytes(size);
    if (fileName !== undefined) $('progressFile').textContent = fileName;
  }
  function hideProgress() {
    $('progressCard').classList.remove('show');
    setProgressButtons(false);
  }
  function setProgressButtons(disabled) {
    ['backupTopRefreshBtn'].forEach(function (id) {
      var b = $(id);
      if (b) b.disabled = disabled;
    });
    var dr = $('drawerRun');
    if (dr) dr.disabled = disabled;
  }
  /* ---------- backup / restore actions ---------- */
  // Ask for a job password in a modal. Resolves to the password, or
  // null when the user cancels. `kind` is 'backup' (the encryption
  // password) or 'zip' (the ZIP password) — the two are independent,
  // so the modal must say which one it is asking for.
  function askJobPassword(jobName, kind) {
    return new Promise(function (resolve) {
      var modal = $('jobPwModal'); var back = $('jobPwBackdrop');
      var input = $('jobPwInput');
      $('jobPwText').textContent = kind === 'zip'
        ? 'Job "' + jobName + '" has a ZIP password that is not saved in the vault. Enter the ZIP password to run it.'
        : 'Job "' + jobName + '" is encrypted and its password is not saved in the vault. Enter the backup password to run it.';
      input.value = '';
      modal.style.display = 'block'; back.classList.add('show');
      setTimeout(function () { input.focus(); }, 50);
      function done(value) {
        modal.style.display = 'none'; back.classList.remove('show');
        $('jobPwRun').onclick = null; $('jobPwCancel').onclick = null; input.onkeydown = null;
        resolve(value);
      }
      $('jobPwRun').onclick = function () { done(input.value || null); };
      $('jobPwCancel').onclick = function () { done(null); };
      input.onkeydown = function (ev) { if (ev.key === 'Enter') done(input.value || null); };
    });
  }
  /* The job id of the manual run currently showing in the progress
     card — the card's Stop button stops THIS run. */
  var currentRunJobId = null;
  async function runBackup(job, incremental) {
    if (!job) return;
    if (!api || typeof api.runFullBackup !== 'function') { toast('Backup unavailable', 'Backup API is not available.', 'error'); return; }
    var cfg = job.raw || job;
    // The normalized job id — main matches it against the live runs
    // (by id, falling back to the job name).
    currentRunJobId = job.id || cfg.id || null;
    // Encrypted job whose password is not in the vault: ask now, and
    // pass it for this run only (main.js stores it if the vault is open).
    if (cfg.encryptionEnabled === true) {
      var hasPw = false;
      if (api && typeof api.vaultHasJobPassword === 'function') {
        try { var hr = await api.vaultHasJobPassword(cfg.id); hasPw = !!(hr && hr.has); } catch (e) {}
      }
      if (!hasPw) {
        var pw = await askJobPassword(job.name || cfg.name || 'backup job');
        if (!pw) return; // cancelled
        cfg = Object.assign({}, cfg, { encryptionPassword: pw });
      }
    }
    // ZIP-password job whose ZIP password is not in the vault: ask
    // now, and pass it for this run only (main.js stores it if the
    // vault is open). Independent of the encryption password above
    // — a job can need either, both, or neither.
    if (cfg.zipPasswordEnabled === true) {
      var hasZipPw = false;
      if (api && typeof api.vaultHasJobZipPassword === 'function') {
        try { var zhr = await api.vaultHasJobZipPassword(cfg.id); hasZipPw = !!(zhr && zhr.has); } catch (e) {}
      }
      if (!hasZipPw) {
        var zpw = await askJobPassword(job.name || cfg.name || 'backup job', 'zip');
        if (!zpw) return; // cancelled
        cfg = Object.assign({}, cfg, { zipPassword: zpw });
      }
    }
    closeDrawer();
    showProgress(incremental ? 'Running incremental backup…' : 'Running full backup…');
    // Real progress from the engine: main forwards 'backup-progress'
    // events as bytes are actually processed. This replaces the old
    // simulated bar that raced to 92% and froze there.
    var stopProgress = null;
    if (api && typeof api.onBackupProgress === 'function') {
      stopProgress = api.onBackupProgress(function (p) {
        setProgress(p.pct, p.filesDone, p.bytesDone, p.currentFile);
        var t = $('progressTitle');
        if (t) t.textContent = p.phase === 'writing' ? 'Writing archive…' : (p.phase === 'copying' ? 'Copying files…' : (incremental ? 'Running incremental backup…' : 'Running full backup…'));
      });
    }
    try {
      var result = incremental && typeof api.runIncrementalBackup === 'function'
        ? await api.runIncrementalBackup(cfg)
        : await api.runFullBackup(cfg);
      if (stopProgress) stopProgress();
      currentRunJobId = null;
      // Review 1 (queue): a run that lands while another backup is
      // active returns IMMEDIATELY { success: true, queued: true } —
      // it is NOT an error and NOT a completion. Hide the progress
      // card (nothing is running yet for this job), say it is queued,
      // and refresh the lists; main starts it when the current backup
      // finishes and notifies jobs-updated then.
      if (result && result.queued) {
        hideProgress();
        toast('Backup queued', (job.name || 'Backup') + ' is queued — it will start when the current backup finishes.', '');
        await loadJobs();
        return;
      }
      if (result && result.status === 'cancelled') {
        // Stopped by the user: the bar never reaches 100% (the run
        // did not finish), and it is neither a success nor a failure.
        setTimeout(function () { hideProgress(); }, 900);
        toast('Backup stopped', job.name + ' — the backup was stopped and the partial files were removed.', '');
      } else {
        setProgress(100, result && result.files, result && result.size);
        var files = result ? safeNum(result.files ?? result.fileCount, 0) : 0;
        setTimeout(function () { hideProgress(); }, 900);
        if (result && (result.success === false || result.status === 'failed')) {
          if (result.error === 'ENCRYPTION_PASSWORD_REQUIRED') {
            // The vault is locked: show the unlock modal itself and
            // run again after unlocking (the saved password is then
            // found). Otherwise say so plainly — the old toast
            // pointed at Settings, where no Unlock button exists.
            var shown = await offerVaultUnlockThen(function () { runBackup(job, incremental); }, 'The vault is locked. Enter your master password to run this encrypted backup.');
            if (!shown) toast('Password required', 'This job is encrypted and no password is saved. Run it again and enter the password when asked.', 'error');
          } else if (result.error === 'ZIP_PASSWORD_REQUIRED') {
            // Same flow for the ZIP password: unlock the vault and
            // run again (the saved ZIP password is then found).
            var zshown = await offerVaultUnlockThen(function () { runBackup(job, incremental); }, 'The vault is locked. Enter your master password to run this backup (it has a ZIP password).');
            if (!zshown) toast('Password required', 'This job has a ZIP password and none is saved. Run it again and enter the ZIP password when asked.', 'error');
          } else {
            toast('Backup failed', result.error || result.message || 'The backup did not complete.', 'error');
          }
        } else {
          toast('Backup completed', job.name + ' — ' + files + ' file' + (files === 1 ? '' : 's') + ' backed up.', 'success');
        }
      }
      await loadJobs();
    } catch (e) {
      if (stopProgress) stopProgress();
      currentRunJobId = null;
      hideProgress();
      toast('Backup failed', e && e.message ? e.message : 'The backup did not complete.', 'error');
    }
  }
  async function openRestore(job) {
    /* In-place restore: the pending job goes to main (the restore
       script reads it back with getJobConfig(null)), the view resets
       to a blank state, and it opens in the main area — no second
       window any more. */
    if (!api || typeof api.setRestorePending !== 'function') { toast('Restore unavailable', 'Restore API is not available.', 'error'); return; }
    try {
      await api.setRestorePending(job ? (job.raw || job) : null);
      wizardReturnView = lastBackupView || 'dashboard';
      if (window.__restoreWizard && typeof window.__restoreWizard.reset === 'function') window.__restoreWizard.reset();
      showView('restore');
    }
    catch (e) { toast('Restore failed', e && e.message ? e.message : 'Could not open Restore.', 'error'); }
  }
  async function openJobWizard(job) {
    /* In-place wizard: same pattern as openRestore — pending job to
       main, reset the wizard view, open it in the main area. */
    if (!api || typeof api.setWizardPending !== 'function') { toast('New Job unavailable', 'Job wizard API is not available.', 'error'); return; }
    try {
      await api.setWizardPending(job ? (job.raw || job) : null);
      wizardReturnView = lastBackupView || 'dashboard';
      if (window.__jobWizard && typeof window.__jobWizard.reset === 'function') window.__jobWizard.reset();
      showView('wizard');
    }
    catch (e) { toast('New Job failed', e && e.message ? e.message : 'Could not open the job wizard.', 'error'); }
  }

  /* ---------- load jobs ---------- */
  async function loadJobs() {
    if (!api || typeof api.getJobHistory !== 'function') {
      jobs = [];
      renderStats();
      refreshStorageCard();
      return;
    }
    try {
      var data = await api.getJobHistory();
      var arr = Array.isArray(data) ? data : (data && Array.isArray(data.jobs) ? data.jobs : (data && Array.isArray(data.history) ? data.history : []));
      jobs = arr.map(normJob);
      // Which jobs are running RIGHT NOW: main tracks live runs in
      // activeJobs (job-get-active). A running job shows RUNNING +
      // its Stop button; the jobs-updated event at run start/end
      // re-runs this, so the button appears and disappears with the
      // run. Name matching is the fallback for runs started without
      // a stored id — two same-name jobs can never run at once, so
      // the name cannot point at the wrong run.
      var active = [];
      if (api && typeof api.getActiveJobs === 'function') {
        try { active = await api.getActiveJobs() || []; } catch (e) { active = []; }
      }
      var runningById = {}, runningByName = {};
      active.forEach(function (a) {
        if (!a || a.status !== 'running') return;
        if (a.jobId) runningById[a.jobId] = true;
        if (a.name) runningByName[String(a.name).toLowerCase()] = true;
      });
      jobs.forEach(function (j) {
        j.running = !!(runningById[j.id] || runningByName[String(j.name).toLowerCase()]);
        if (j.running) j.status = 'RUNNING';
      });
    } catch (e) {
      toast('Could not load history', e && e.message ? e.message : 'History could not be loaded.', 'error');
      jobs = [];
    }
    renderStats();
    refreshStorageCard();
    renderJobsView();
  }
  if (api && typeof api.onJobsUpdated === 'function') {
    api.onJobsUpdated(function () { loadJobs(); });
  }
  // One visible spin on a refresh button the user pressed himself.
  // The background auto-refresh never calls this, so it stays silent.
  function spinOnce(el) {
    if (!el) return;
    el.classList.remove('spinning');
    void el.offsetWidth;
    el.classList.add('spinning');
    el.addEventListener('animationend', function h() { el.classList.remove('spinning'); el.removeEventListener('animationend', h); });
  }
  /* Manual refresh page animation (dictation #3): the page content
     briefly "goes and comes back" when the user presses a refresh
     button himself. Only the click handlers below call this —
     background refreshes (jobs-updated, pollers, loadJobs) never do,
     so an automatic refresh never animates. */
  function playManualRefreshAnim() {
    var m = document.querySelector('.main');
    if (!m) return;
    m.classList.remove('manual-refresh-anim');
    void m.offsetWidth;
    m.classList.add('manual-refresh-anim');
    m.addEventListener('animationend', function h() { m.classList.remove('manual-refresh-anim'); m.removeEventListener('animationend', h); });
  }
  async function refreshJobs() {
    spinOnce($('backupTopRefreshBtn'));
    if (api && typeof api.refreshJobs === 'function') {
      try { await api.refreshJobs(); } catch (e) { /* fall through to reload */ }
    }
    await loadJobs();
  }

  /* ---------- master-password vault ---------- */
  // Startup "create a new master password" (old key lost): while
  // this is set, Settings → Security shows the setup box with the
  // loss warning instead of the change box, and the Set button
  // replaces the vault instead of creating one. Cleared on a
  // successful setup or as soon as the user leaves the Security tab
  // / Settings.
  var vaultResetArmed = false;
  async function refreshVaultStatus() {
    var txt = $('vaultStatusText'); if (!txt) return;
    if (!api || typeof api.vaultStatus !== 'function') { txt.textContent = 'Vault API is not available.'; return; }
    try {
      var st = await api.vaultStatus();
      // Settings only says whether a master password is set — the
      // locked/unlocked state lives in the unlock modal, and there
      // is no Lock button here any more.
      txt.textContent = !st.exists ? 'No master password set up yet.' : 'Master password is set.';
      var showSetup = !st.exists || vaultResetArmed;
      if ($('vaultSetupBox')) $('vaultSetupBox').style.display = showSetup ? 'block' : 'none';
      if ($('vaultChangeBox')) $('vaultChangeBox').style.display = showSetup ? 'none' : 'block';
      if ($('vaultResetWarning')) $('vaultResetWarning').style.display = vaultResetArmed ? '' : 'none';
    } catch (e) { txt.textContent = 'Could not read the vault status.'; }
  }
  // The unlock modal's own wording — on-demand calls replace it with
  // a reason ("...to save the email password"), so the startup path
  // restores the default every time it shows the modal.
  var vaultUnlockDefaultText = '';
  try { var _vmt = $('vaultModalText'); if (_vmt) vaultUnlockDefaultText = _vmt.textContent; } catch (e) {}
  var startupKeyPromptShown = false; // once per launch: "Not now" asks again next launch, never twice in one launch
  async function checkVaultOnStartup() {
    if (!api || typeof api.vaultStatus !== 'function') return;
    try {
      var st = await api.vaultStatus();
      if (st.exists && st.locked) {
        var _t = $('vaultModalText'); if (_t && vaultUnlockDefaultText) _t.textContent = vaultUnlockDefaultText;
        // Startup only: offer the "I forgot it" path. On-demand
        // unlocks (mid-session) never show it — the key is not lost,
        // just locked.
        var _rb = $('vaultResetBtn'); if (_rb) _rb.style.display = '';
        $('vaultModal').style.display = 'block';
        $('vaultBackdrop').classList.add('show');
        setTimeout(function () { var i = $('vaultUnlockPass'); if (i) i.focus(); }, 50);
      } else if (!st.exists && !startupKeyPromptShown) {
        // No master password yet: ask to create one right away. The
        // app used to open silently with no key at all, and the only
        // way to create one was digging into Settings → Security.
        // "Not now" never blocks the app; the prompt comes back on
        // the next launch until a key is created.
        startupKeyPromptShown = true;
        askCreateMasterKey(null, null, null, {
          text: 'No master password yet. Create one master password to protect every saved password in the app — encrypted backups, Cloud servers, email and Tailscale. The program will ask for it every time it starts. You can skip for now — the prompt comes back on the next launch until a key is created.',
          skipLabel: 'Not now'
        });
      }
    } catch (e) { /* vault stays locked; encrypted runs will ask instead */ }
  }
  // Tray Master Password (2026-11-28): the window was hidden to the
  // tray, which locked the vault — showing it again asks for the
  // master password, the same unlock modal as at startup. The
  // "I forgot it" reset button stays hidden (showVaultUnlockModal
  // hides it): the key is locked, not lost. The modal cannot be
  // dismissed without unlocking — the app stays locked until the
  // correct master password is entered.
  async function showVaultModalOnTrayRestore() {
    if (!api || typeof api.vaultStatus !== 'function') return;
    try {
      var st = await api.vaultStatus();
      if (st.exists && st.locked) {
        // Entry gate: the hide already blanked the UI (gate-closed);
        // make sure it is blank behind the modal even if that event
        // was missed, then ask for the key.
        gateClosed = true; blankUI(); showGateOverlay();
        var _t = $('vaultModalText'); if (_t && vaultUnlockDefaultText) _t.textContent = vaultUnlockDefaultText;
        showVaultUnlockModal(null, null);
      }
    } catch (e) { /* vault stays locked; encrypted runs will ask instead */ }
  }
  if (api && typeof api.onVaultShowUnlock === 'function') {
    api.onVaultShowUnlock(function () { showVaultModalOnTrayRestore(); });
  }
  /* ---------- Master Password as the ENTRY GATE (Problem 5) ----------
     Without the correct master password the program is BLANK: the
     gate overlay covers the main area, no jobs / history / settings /
     Cloud / WireGuard / VPN state is loaded, and the unlock modal
     cannot be dismissed without unlocking — there is no Skip
     (nothing is deleted — a later correct password brings back
     exactly what was there). The overlay sits BELOW the modals, so
     the unlock modal always appears on top of it. */
  var gateClosed = true; // true until main says the gate opened
  function showGateOverlay() {
    var o = $('gateOverlay'); if (!o) return;
    o.style.display = 'flex';
    var b = $('gateUnlockBtn'); if (b) b.textContent = 'Enter master password';
  }
  function hideGateOverlay() {
    var o = $('gateOverlay'); if (o) o.style.display = 'none';
  }
  function blankUI() {
    // Drop everything the UI shows from saved state, then re-render
    // the visible views from the (gated, empty) main responses.
    jobs = [];
    settings = {};
    cloudCfg = null;
    vpnStatusCache = null;
    wgStatusCache = null;
    try { renderStats(); } catch (e) {}
    try { refreshStorageCard(); } catch (e) {}
    try { renderJobsView(); } catch (e) {}
    try { loadSettings(); } catch (e) {} // gated: defaults only while locked
    if (currentView === 'cloud') { try { loadCloud(); } catch (e) {} }
    if (currentView === 'vpn') { try { loadVpn(); } catch (e) {} }
    if (currentView === 'wireguard') { try { loadWireGuard(); } catch (e) {} }
    if (currentView === 'logs') { try { renderLogs(currentLogTab); } catch (e) {} }
  }
  function onGateOpened() {
    gateClosed = false;
    hideGateOverlay();
    loadSettings();
    loadJobs();
    refreshVaultStatus();
    if (currentView === 'cloud') loadCloud();
    if (currentView === 'vpn') loadVpn();
    if (currentView === 'wireguard') loadWireGuard();
  }
  async function checkGateOnStartup() {
    // Startup loads NOTHING until the gate opens (main loads nothing
    // either). Vault exists + locked -> unlock modal over a blank UI.
    // No vault yet -> create prompt over a blank UI ("Not now" leaves
    // it blank — the old "usable with no key" hole is closed).
    gateClosed = true;
    showGateOverlay();
    try {
      var st = await api.vaultStatus();
      if (st && st.exists && st.locked) { checkVaultOnStartup(); refreshVaultStatus(); return; }
      if (st && !st.exists) { checkVaultOnStartup(); refreshVaultStatus(); return; }
      if (st && !st.locked) { onGateOpened(); return; }
    } catch (e) { /* stay blank behind the prompt */ }
    checkVaultOnStartup();
    refreshVaultStatus();
  }
  if (api && typeof api.onGateOpened === 'function') {
    api.onGateOpened(function () { onGateOpened(); });
  }
  if (api && typeof api.onGateLocked === 'function') {
    api.onGateLocked(function () { gateClosed = true; blankUI(); showGateOverlay(); });
  }
  // The overlay's own button: locked with a vault -> unlock modal;
  // no vault yet -> the create-key prompt (same as startup). The
  // once-per-launch flag is reset: a manual click is a new intent,
  // not the automatic prompt repeating.
  document.addEventListener('click', function (ev) {
    if (!ev.target || ev.target.id !== 'gateUnlockBtn') return;
    if (gateClosed) { startupKeyPromptShown = false; checkVaultOnStartup(); }
  });
  // After a connect's auto-remap finishes, a dropped mapping may
  // have come back: re-render the Map panel if it is open.
  if (api && typeof api.onCloudMapdriveChanged === 'function') {
    api.onCloudMapdriveChanged(function () { if (cloudPanel === 'mapdrive') renderMapdrivePanel(); });
  }
  function hideVaultModal() {
    $('vaultModal').style.display = 'none';
    $('vaultBackdrop').classList.remove('show');
    var e = $('vaultUnlockError'); if (e) e.classList.remove('show');
  }

  // Startup "I forgot it" path: warn (the loss is permanent) and
  // confirm first; only then arm the reset and open Settings →
  // Security, where the setup box shows with the loss warning and
  // the Set button replaces the vault. The unlock modal itself is
  // hidden — the reset happens in Settings, the one place a master
  // password is created.
  function startVaultReset() {
    askConfirm('Creating a new master password REPLACES the vault. Every password saved with the old master password — encrypted backups, Cloud servers, email and Tailscale — will stop working and cannot be recovered. The saved jobs, history, settings, Cloud servers, WireGuard and VPN setup are wiped too, so the program starts blank. A backup copy of everything is kept on disk first, so nothing is silently destroyed. Are you sure you want to create a new one?', function () {
      hideVaultModal();
      openSettings();
      showSettingsView('security');
      // Arm AFTER the view switches: openSettings() opens the
      // General tab, and switching tabs clears the flag.
      vaultResetArmed = true;
      refreshVaultStatus();
      setTimeout(function () { var i = $('vaultNewPass'); if (i) i.focus(); }, 50);
    }, { title: 'Create a new master password?', yesLabel: 'Yes, replace the vault', noLabel: 'No, keep the old one' });
  }

  // Unlock on demand: when the vault is locked and an action needs a
  // secret, the unlock modal itself appears — the old toasts pointed
  // at "Settings → Security", where no Unlock button ever existed.
  // The retry runs once, after a successful unlock; the modal
  // cannot be dismissed, so the pending retry is never cleared
  // without running.
  var vaultUnlockPending = null;
  function showVaultUnlockModal(retry, text) {
    var modal = $('vaultModal'), back = $('vaultBackdrop');
    if (!modal) return false;
    if (text) { var t = $('vaultModalText'); if (t) t.textContent = text; }
    // The "I forgot it" reset path is offered here too, not only at
    // startup: the modal note points at it ("use 'I forgot it'
    // above"), so hiding it mid-session left a promise with no
    // button. The reset itself still asks first and wipes only on
    // "Yes, replace the vault".
    var _rb = $('vaultResetBtn'); if (_rb) _rb.style.display = '';
    if (retry) {
      if (vaultUnlockPending) {
        var prev = vaultUnlockPending;
        vaultUnlockPending = function () { try { prev(); } catch (e) {} try { retry(); } catch (e) {} };
      } else vaultUnlockPending = retry;
    }
    modal.style.display = 'block';
    if (back) back.classList.add('show');
    setTimeout(function () { var i = $('vaultUnlockPass'); if (i) i.focus(); }, 50);
    return true;
  }
  async function offerVaultUnlockThen(retry, text) {
    if (!api || typeof api.vaultStatus !== 'function') return false;
    try {
      var st = await api.vaultStatus();
      if (st.exists && st.locked) return showVaultUnlockModal(retry, text);
    } catch (e) {}
    return false;
  }
  // The job wizard runs in its own script, so it reaches the unlock
  // modal through window, like the create-key prompt.
  window.__showVaultUnlockModal = showVaultUnlockModal;
  window.__offerVaultUnlockThen = offerVaultUnlockThen;

  /* ---------- "Create a master key" prompt (round 3) ----------
     Any password-related action taken before a master password
     exists offers this instead of silently dropping the password:
     "Create a master key" jumps straight to Settings → Security →
     Master Password, and once the key is created the original action
     runs again on its own. "Continue without saving it" runs the
     action without storing the password — the app is never blocked. */
  var masterKeyPending = null; // { retry, skip } for the action that asked
  function askCreateMasterKey(actionLabel, retry, skip, opts) {
    var modal = $('masterKeyModal'), back = $('masterKeyBackdrop');
    if (!modal) { if (skip) skip(); return; }
    // opts.text replaces the whole line (the startup prompt has its
    // own wording); opts.skipLabel replaces the Skip button ("Not
    // now" at startup). Both are reset on every call so a later
    // prompt never inherits the startup wording.
    if (opts && opts.text) $('masterKeyText').textContent = opts.text;
    else if (actionLabel) $('masterKeyText').textContent = 'This password (' + actionLabel + ') can only be saved if you create a master key first. One master password protects every saved password in the app — encrypted backups, Cloud servers, email and Tailscale.';
    var skb = $('masterKeySkipBtn');
    if (skb) skb.textContent = (opts && opts.skipLabel) || 'Continue without saving it';
    if (masterKeyPending) {
      // A prompt is already showing (e.g. Save & connect just asked
      // and the connect flow asks again for the same password): chain
      // the new action onto the pending one instead of stacking a
      // second modal — one key creation runs both retries.
      var prev = masterKeyPending;
      masterKeyPending = {
        retry: function () { try { if (prev.retry) prev.retry(); } catch (e) {} try { if (retry) retry(); } catch (e) {} },
        skip: function () { try { if (prev.skip) prev.skip(); } catch (e) {} try { if (skip) skip(); } catch (e) {} },
      };
      return;
    }
    masterKeyPending = { retry: retry || null, skip: skip || null };
    modal.style.display = 'block';
    if (back) back.classList.add('show');
  }
  function hideMasterKeyModal() {
    var modal = $('masterKeyModal'), back = $('masterKeyBackdrop');
    if (modal) modal.style.display = 'none';
    if (back) back.classList.remove('show');
  }
  // The job wizard runs in the same window but in its own script, so
  // it reaches this prompt through window.
  window.__askCreateMasterKey = askCreateMasterKey;
  window.__vaultExists = async function () {
    try { var st = await api.vaultStatus(); return !!(st && st.exists); } catch (e) { return false; }
  };

  /* ---------- TechVision Tailscale VPN (Tailscale client manager) ----------
     One panel per machine: status, connect/disconnect, peers, subnet
     router. There is no VPN server to build — Tailscale is a mesh and
     its coordination server is Tailscale's own. The Cloud module plugs
     in here: "Open in Cloud" jumps to the Cloud client with a peer's
     Tailscale IP prefilled (and the connection mode set to Tailscale). */
  var vpnStatusCache = null;
  var vpnAuthUrlCache = null;
  var vpnBusy = false;

  function vpnMissing() { toast('VPN', 'The VPN bridge is not available in this build.', 'error'); }

  // API credential fields: what is typed stays typed while the VPN
  // page is open. A view refresh or a status poll used to blank the
  // token/secret fields and overwrite the client ID with the saved
  // value, wiping a credential mid-typing (2026-11-27). While the
  // page is open, a field is only ever filled on a fresh open
  // (reset=true: token/secret blank, client ID from settings) —
  // a poll or a refresh never overwrites a value, though the
  // placeholder still updates. Leaving the VPN page without Save
  // still drops what was typed: showView('vpn') resets on open,
  // and Save stays the only thing that persists anything.
  function fillVpnCredFields(reset) {
    var tok = $('vpnApiToken');
    if (tok) { if (reset) tok.value = ''; tok.placeholder = (settings.vpn && settings.vpn.apiTokenInVault) ? 'Saved in the vault — leave blank to keep it' : 'tskey-api-…'; }
    var ocid = $('vpnOauthClientId');
    if (ocid && reset) ocid.value = (settings.vpn && settings.vpn.oauthClientId) || '';
    var osec = $('vpnOauthClientSecret');
    if (osec) { if (reset) osec.value = ''; osec.placeholder = (settings.vpn && settings.vpn.oauthClientSecretInVault) ? 'Saved in the vault — leave blank to keep it' : 'OAuth client secret'; }
  }

  async function loadVpn(resetCreds) {
    if (!api || typeof api.vpnGetStatus !== 'function') return vpnMissing();
    var st;
    try { st = await api.vpnGetStatus(); } catch (e) { st = { installed: true, connected: false, error: e && e.message ? e.message : 'Could not read Tailscale status.' }; }
    // Entry gate: while locked there is no status to show.
    if (st && st.locked) {
      vpnStatusCache = { locked: true };
      var heroL = $('vpnHero'); if (heroL) heroL.className = 'card vpn-hero vpn-hero-idle';
      var dotL = $('vpnStatusDot'); if (dotL) dotL.className = 'vpn-dot';
      var txtL = $('vpnStatusText'); if (txtL) txtL.textContent = 'Locked';
      var subL = $('vpnStatusSub'); if (subL) subL.textContent = 'Enter your master password to see the VPN.';
      var btnL = $('vpnConnectBtn'); if (btnL) btnL.disabled = true;
      renderVpnPeers([]);
      return;
    }
    vpnStatusCache = st || {};
    /* The hero tints with the state (06 look): green while connected,
       red on error, neutral otherwise — the dot and text say the same. */
    var hero = $('vpnHero');
    if (hero) hero.className = 'card vpn-hero ' + ((!st || !st.installed) ? 'vpn-hero-idle' : (st.error && !st.connected && !st.needsLogin) ? 'vpn-hero-bad' : st.connected ? 'vpn-hero-ok' : 'vpn-hero-idle');
    // Status dot + Connect button styling live here, in one place:
    // green pulsing dot while connected, grey otherwise; the button is
    // the primary (gradient) action whenever there is something to do
    // (connect / sign in / install) and plain for Disconnect.
    var dot = $('vpnStatusDot'); if (dot) dot.className = 'vpn-dot' + ((st && st.connected) ? ' on' : '');
    var cbtn = $('vpnConnectBtn'); if (cbtn) cbtn.classList.toggle('btn-primary', !(st && st.connected));
    var txt = $('vpnStatusText'), sub = $('vpnStatusSub'), btn = $('vpnConnectBtn');
    var ni = $('vpnNotInstalled'), lb = $('vpnLoginBox'), dc = $('vpnDetailsCard');
    if (!st || !st.installed) {
      if (txt) txt.textContent = 'Not installed';
      if (sub) sub.textContent = 'Tailscale is not installed on this computer.';
      if (btn) { btn.textContent = 'Install & connect'; btn.disabled = false; }
      if (ni) ni.style.display = '';
      if (lb) lb.style.display = 'none';
      if (dc) dc.style.display = 'none';
      renderVpnPeers([]);
      return;
    }
    if (btn) btn.disabled = false;
    if (ni) ni.style.display = 'none';
    if (st.error && !st.connected && !st.needsLogin) {
      if (txt) txt.textContent = 'Error';
      if (sub) sub.textContent = st.error;
      if (btn) btn.textContent = 'Connect';
      if (lb) lb.style.display = 'none';
      if (dc) dc.style.display = 'none';
      renderVpnPeers([]);
      return;
    }
    if (st.needsLogin) {
      if (txt) txt.textContent = 'Not signed in';
      if (sub) sub.textContent = 'Sign in to Tailscale to join your private network.';
      if (btn) btn.textContent = 'Sign in';
      if (lb) {
        lb.style.display = '';
        vpnAuthUrlCache = st.authUrl || null;
        var au = $('vpnAuthUrl');
        if (au) au.textContent = st.authUrl ? ('Sign-in link: ' + st.authUrl) : '';
        var ob = $('vpnOpenAuthBtn');
        if (ob) ob.style.display = st.authUrl ? '' : 'none';
        // The hint must match what is actually on screen: when the
        // daemon has not handed us a login link yet there is no button
        // below to point at — Sign in is the way to open the page.
        var lh = $('vpnLoginHint');
        if (lh) lh.textContent = st.authUrl
          ? 'Complete the sign-in in your browser, then press Refresh. If no browser window opened, use the button below.'
          : 'Press Sign in — the sign-in page will open in your browser. Complete it there, then press Refresh.';
      }
      if (dc) dc.style.display = 'none';
      renderVpnPeers([]);
      return;
    }
    if (!st.connected) {
      if (txt) txt.textContent = st.backendState === 'Stopped' ? 'Disconnected' : 'Not connected';
      // The tray app is not running: the backend sits in NoState and
      // Connect looks dead until the app is opened. Connect opens it.
      if (sub) sub.textContent = st.guiRunning === false
        ? 'The Tailscale app is not running — press Connect and the app will open it for you.'
        : (st.backendState === 'Stopped' ? 'You are signed in, but the VPN is off.' : 'Tailscale is not connected — press Connect to start it.');
      if (btn) btn.textContent = 'Connect';
      if (lb) lb.style.display = 'none';
      // The settings live in this card (API credentials, key expiry,
      // subnet sharing) — they must be reachable BEFORE connecting:
      // the key-expiry choice and the API token are exactly what make
      // the first connect stay connected, so hiding the card until
      // after Connect made them unreachable when they matter most.
      // Show it while disconnected; the live facts stay "—" until
      // the VPN is on, and the routes note stays hidden (it only
      // applies while advertising).
      if (dc) dc.style.display = '';
      var ket0 = $('vpnKeyExpiryToggle'); if (ket0) ket0.checked = vpnKeyExpiryWanted();
      fillVpnCredFields(!!resetCreds);
      refreshVpnRoutesState();
      refreshVpnKeyExpiryState();
      refreshVpnApiCredsStatus(false);
      renderVpnPeers([]);
      return;
    }
    // Stale advertisement, fixed on sight (2026-11-27): the router
    // was advertising the 10.0.0.0/24 tunnel subnet instead of the
    // home LAN. When it is ON and the advertised set no longer
    // matches the freshly detected LAN, re-advertise the right
    // subnet and reload the status. At most one attempt every 5
    // minutes, so a failing daemon does not make every 15-second
    // poll run `tailscale up`.
    if (st.connected && (st.advertiseRoutes || []).length && st.lanSubnet && (st.advertiseRoutes || []).indexOf(st.lanSubnet) < 0
      && api && typeof api.vpnReconcileSubnet === 'function' && Date.now() - vpnLastSubnetReconcile > 5 * 60 * 1000) {
      vpnLastSubnetReconcile = Date.now();
      try {
        var rc = await api.vpnReconcileSubnet(vpnAuth(), st);
        if (rc && rc.reconciled) {
          st = await api.vpnGetStatus();
          vpnStatusCache = st || {};
          toast('VPN', 'Sharing your home network — the advertised route was corrected to ' + (rc.subnet || st.lanSubnet) + ' (it was ' + ((rc.previous || []).join(', ') || 'a stale route') + ').', 'success');
        }
      } catch (e) { /* next view load retries (throttled above) */ }
    }
    if (txt) txt.textContent = 'Connected';
    if (sub) sub.textContent = 'You are on your private network' + (st.tailnet ? (' — ' + st.tailnet) : '') + '.';
    if (btn) btn.textContent = 'Disconnect';
    if (lb) lb.style.display = 'none';
    if (dc) dc.style.display = '';
    var si = $('vpnSelfIp'); if (si) si.textContent = st.selfIp || '—';
    var tn = $('vpnTailnet'); if (tn) tn.textContent = st.tailnet || '—';
    var sn = $('vpnSelfName'); if (sn) sn.textContent = st.selfName || '—';
    var tg = $('vpnSubnetToggle');
    var advertising = (st.advertiseRoutes || []).indexOf(st.lanSubnet) >= 0;
    if (tg) tg.checked = !!advertising;
    refreshVpnRoutesState();
    var ss = $('vpnSubnetSub');
    if (ss) ss.textContent = st.lanSubnet
      ? ('Let devices on Tailscale reach your whole home network (' + st.lanSubnet + ' — printer, camera, router).')
      : 'Let devices on Tailscale reach your whole home network (printer, camera, router).';
    var ket = $('vpnKeyExpiryToggle'); if (ket) ket.checked = vpnKeyExpiryWanted();
    fillVpnCredFields(!!resetCreds);
    renderVpnPeers(st.peers || []);
    // First sign-in (or first view while connected): turn off the 180-day
    // key expiry automatically, so the device never asks to sign in again.
    maybeDisableVpnKeyExpiry();
    refreshVpnKeyExpiryState();
    refreshVpnApiCredsStatus(false);
  }

  // `tailscale up` can return before the daemon reports itself Running, so
  // a single status read right after connect can catch it mid-startup and
  // freeze the view on "Not connected" after a "VPN connected." toast.
  // Re-check a few times until the view agrees with the result.
  async function pollVpnUntilConnected() {
    for (var i = 0; i < 4; i++) {
      if (vpnStatusCache && vpnStatusCache.connected) return;
      await new Promise(function (res) { setTimeout(res, 2000); });
      await loadVpn();
    }
  }

  // `tailscale down` can return before the daemon reports itself Stopped,
  // so a single status read right after disconnect can catch it
  // mid-shutdown and freeze the view on "Connected" after a "VPN
  // disconnected." toast — the mirror of the connect race above.
  // Re-check a few times until the view agrees with the result.
  async function pollVpnUntilDisconnected() {
    for (var i = 0; i < 4; i++) {
      if (vpnStatusCache && !vpnStatusCache.connected) return;
      await new Promise(function (res) { setTimeout(res, 2000); });
      await loadVpn();
    }
  }

  /* ---------- VPN key expiry (stay connected forever) ---------- */
  var vpnKeyExpiryAttempted = false; // one auto attempt per app session
  function vpnKeyExpiryWanted() {
    return !(settings.vpn && settings.vpn.autoDisableKeyExpiry === false);
  }
  // The API credential for key expiry: OAuth client first (never
  // expires), API token second. null = nothing saved yet.
  // Round 3: the secrets themselves never reach the renderer — main
  // resolves them from the vault. Only the non-secret client id is
  // sent, and the *InVault flags say whether anything is saved.
  function vpnAuth() {
    var v = (settings.vpn && typeof settings.vpn === 'object') ? settings.vpn : {};
    if (!v.oauthClientId && !v.apiTokenInVault && !v.oauthClientSecretInVault) return null;
    return v.oauthClientId ? { clientId: v.oauthClientId } : {};
  }
  // After a credential is saved, say at once whether it actually
  // WORKS ("saved" alone says nothing) — the verify runs right now
  // and the toast carries the real outcome.
  async function confirmVpnCredentialSaved(kind) {
    var vr = await refreshVpnApiCredsStatus(true);
    if (vr && vr.valid && vr.missingScopes && vr.missingScopes.length) {
      // Same scope-check wording as refreshVpnApiCredsStatus: only a
      // missing WRITE scope (devices:routes) blocks route approval;
      // a missing READ scope only means the app cannot read that
      // state. Never a blanket "approval will fail".
      var missingWriteRoute = vr.missingScopes.indexOf('devices:routes') >= 0;
      toast('VPN', kind + ' saved and verified, but the scope check found it is missing the ' + vr.missingScopes.join(', ') + ' scope' + (vr.missingScopes.length > 1 ? 's' : '') + (missingWriteRoute ? ' — route approval needs that scope and will fail until it is added.' : ' — the app cannot read the state those scopes cover until they are added.'), 'warning');
    }
    else if (vr && vr.valid) toast('VPN', kind + ' saved and verified — it works with the Tailscale API.', 'success');
    else if (vr) toast('VPN', kind + ' saved, but it does not work: ' + (vr.error || 'could not verify it.'), 'error');
    else toast('VPN', kind + ' saved.', 'success');
  }
  async function saveVpnSettings(patch) {
    var v = Object.assign({}, (settings.vpn && typeof settings.vpn === 'object') ? settings.vpn : {}, patch);
    try {
      var next = Object.assign({}, settings, { vpn: v });
      var res = await api.saveSettings(next);
      // A refused save (the gate is locked, or any other error) must
      // not look like a success: nothing was written, so keep the
      // typed secrets in their fields and keep the in-vault flags
      // false. Same shape as the saveSettings fix.
      if (!res || res.success === false) {
        if (res && res.error === 'GATE_LOCKED') toast('VPN', 'The Tailscale credential was not saved because the app is locked. Unlock the app first.', 'error');
        else toast('VPN', 'The Tailscale credential was not saved: ' + ((res && res.error) || 'could not save settings.'), 'error');
        return res;
      }
      settings = next;
      // obs8b #6 (b): the save re-ran migration — refresh the
      // recorded failures so the VPN view does not keep warning
      // about a secret that just moved into the vault.
      if (res && Array.isArray(res.migrationFailures)) settings.migrationFailures = res.migrationFailures;
      // A secret just stored in the vault leaves the field: the next
      // save reads the fields, and a blank field means "keep it".
      var notSaved = (res && res.secretsNotSaved) || [];
      if (patch.apiToken !== undefined && notSaved.indexOf('apiToken') < 0) {
        var t = $('vpnApiToken'); if (t) { t.value = ''; if (patch.apiToken) t.placeholder = 'Saved in the vault — leave blank to keep it'; }
        if (settings.vpn) { settings.vpn.apiToken = ''; if (patch.apiToken) settings.vpn.apiTokenInVault = true; }
      }
      if (patch.oauthClientSecret !== undefined && notSaved.indexOf('oauthSecret') < 0) {
        var s = $('vpnOauthClientSecret'); if (s) { s.value = ''; if (patch.oauthClientSecret) s.placeholder = 'Saved in the vault — leave blank to keep it'; }
        if (settings.vpn) { settings.vpn.oauthClientSecret = ''; if (patch.oauthClientSecret) settings.vpn.oauthClientSecretInVault = true; }
      }
      if (res && res.needsMasterKey && notSaved.length) {
        askCreateMasterKey('the Tailscale credential', function () { saveVpnSettings(patch).then(function (r2) { if (r2 && !((r2.secretsNotSaved || []).length)) confirmVpnCredentialSaved(patch.apiToken !== undefined ? 'API token' : 'OAuth client'); }).catch(function () {}); },
          function () { toast('Credential not saved', 'The Tailscale credential was not saved because there is no master key yet.', 'warning'); });
      } else if (res && res.needsUnlock && notSaved.length) {
        // The vault is locked: show the unlock modal itself and
        // re-run the save after unlocking — the old toast pointed
        // at Settings, where no Unlock button ever existed.
        var shown = await offerVaultUnlockThen(function () { saveVpnSettings(patch).then(function (r2) { if (r2 && !((r2.secretsNotSaved || []).length)) confirmVpnCredentialSaved(patch.apiToken !== undefined ? 'API token' : 'OAuth client'); }).catch(function () {}); }, 'The vault is locked. Enter your master password to save the Tailscale credential.');
        if (!shown) toast('Vault is locked', 'The Tailscale credential was not saved because the vault is locked.', 'warning');
      }
      return res;
    } catch (e) { /* keep the in-memory value; the toggle still works this session */ return null; }
  }
  // Short failure line for the key-expiry toggle: one line per cause,
  // never the raw error and never the long admin-console sentence
  // (that is what made the automatic attempt show a huge red toast).
  // The full reason stays in the console log only.
  function keyExpiryFailureLine(err) {
    var m = String(err || '');
    if (!vpnAuth()) return 'Key expiry could not be turned off — save an API credential first.';
    if (m.indexOf('refused') >= 0) return 'Key expiry could not be turned off — the Tailscale credential was refused.';
    if (m.indexOf('Could not reach the Tailscale API') >= 0 || m.indexOf('did not answer in time') >= 0) return 'Key expiry could not be turned off — the Tailscale API could not be reached.';
    return 'Key expiry could not be turned off — try again later.';
  }
  async function disableVpnKeyExpiry(quiet) {
    if (!api || typeof api.vpnDisableKeyExpiry !== 'function') return false;
    try {
      var r = await api.vpnDisableKeyExpiry(vpnAuth());
      if (r && r.success) {
        await saveVpnSettings({ keyExpiryDisabled: true });
        if (!quiet) toast('VPN', 'Key expiry is off — this device will stay connected, no more sign-ins.', 'success');
        refreshVpnKeyExpiryState();
        return true;
      }
      var reason = (r && r.error) || 'unknown error';
      if (typeof console !== 'undefined' && console.error) console.error('[vpn] disable key expiry failed:', reason);
      if (!quiet) toast('VPN', keyExpiryFailureLine(reason), 'error');
      return false;
    } catch (e) {
      if (typeof console !== 'undefined' && console.error) console.error('[vpn] disable key expiry failed:', e && e.message ? e.message : e);
      if (!quiet) toast('VPN', keyExpiryFailureLine(e && e.message ? e.message : ''), 'error');
      return false;
    }
  }
  // The real key-expiry state from the Tailscale API — the toggle is a
  // real switch, and this line is its confirmation: it shows what the
  // API says, and the toggle is set to match it.
  async function refreshVpnKeyExpiryState() {
    var el = $('vpnKeyExpiryState');
    if (!el) return;
    var auth = vpnAuth();
    if (!auth) { el.textContent = 'Key expiry state: unknown — open “API credentials” above and save an OAuth client or a token.'; return; }
    if (!api || typeof api.vpnKeyExpiryState !== 'function') return;
    // Never flash "checking…" over a state that is already shown: the
    // view re-reads every 15 seconds, and the line used to blink to
    // "checking…" and back on every poll. Only show it on first load.
    if (!el.textContent) el.textContent = 'Key expiry state: checking…';
    try {
      var r = await api.vpnKeyExpiryState(auth);
      if (r && r.success) {
        var ket = $('vpnKeyExpiryToggle');
        if (ket) ket.checked = !!r.disabled;
        el.textContent = r.disabled
          ? 'Key expiry: OFF — this device stays connected, no more sign-ins.'
          : 'Key expiry: ON — the device will ask to sign in again when the key expires' + (r.expires ? ' (' + r.expires + ')' : '') + '.';
        // Save the state only when it actually changed: this runs on
        // every 15-second poll, and the old unconditional save rewrote
        // settings.json four times a minute forever, even when the
        // state had not moved at all.
        // An explicit opt-out must survive the poll: when the user
        // turned the auto-disable off (autoDisableKeyExpiry false),
        // the API reporting disabled must NOT flip the flag back to
        // true — the poll records the API state (keyExpiryDisabled)
        // and leaves the user's choice alone. Only a user who never
        // opted out gets autoDisableKeyExpiry true written.
        var curVpn = (settings.vpn && typeof settings.vpn === 'object') ? settings.vpn : {};
        var wantKeyExpiry = r.disabled
          ? { keyExpiryDisabled: true, autoDisableKeyExpiry: curVpn.autoDisableKeyExpiry === false ? false : true }
          : { keyExpiryDisabled: false };
        var keyExpiryChanged = Object.keys(wantKeyExpiry).some(function (k) { return curVpn[k] !== wantKeyExpiry[k]; });
        if (keyExpiryChanged) await saveVpnSettings(wantKeyExpiry);
      } else {
        el.textContent = 'Key expiry state: unknown — ' + ((r && r.error) || 'could not read it.');
      }
    } catch (e) { el.textContent = 'Key expiry state: unknown — ' + (e && e.message ? e.message : 'could not read it.'); }
  }
  // "Saved" says nothing about whether the credential actually works,
  // so the credentials box carries a word of its own — Connected or
  // Disconnected — visible in the summary even while the box is
  // collapsed, with the full reason inside. Verified on load (at most
  // once a minute) and right after every save.
  var vpnApiCredsLastVerify = 0;
  var vpnApiCredsVerifying = false;
  // The word sits in the collapsed summary, so it must say WHY on
  // its own — the full reason lives on the line inside the box.
  function vpnCredsShortReason(error) {
    var e = String(error || '');
    if (/refused the token/.test(e)) return 'token refused';
    if (/refused the OAuth client/.test(e)) return 'OAuth client refused';
    if (/Could not reach the Tailscale API|did not answer in time/.test(e)) return 'could not reach the Tailscale API';
    if (/vault is locked/i.test(e)) return 'vault is locked';
    if (/could not be moved to the vault/.test(e)) return 'could not be moved to the vault';
    if (/No API credential/.test(e)) return 'no credentials saved';
    if (/Connect to Tailscale first/.test(e)) return 'connect to Tailscale first';
    if (/not installed/.test(e)) return 'Tailscale is not installed';
    return e.length > 80 ? e.slice(0, 80) + '…' : (e || 'did not work');
  }
  // obs8b #7/#8: a recorded migration failure is shown in the VPN
  // view, not just in the unlock log. `failures` is the list main
  // attaches to vpn-verify-api results and to settings-get
  // (settings.migrationFailures). Only VPN-secret failures warn here;
  // a 'settings' failure is handled by the caller (it means the app
  // cannot even prove a credential existed).
  function vpnMigrationWarning(failures) {
    var list = (failures && Array.isArray(failures)) ? failures : [];
    var vpnFails = list.filter(function (f) { return f && (f.section === 'apiToken' || f.section === 'oauthSecret'); });
    if (!vpnFails.length) return '';
    var label = function (f) { return f.section === 'apiToken' ? 'API token' : 'OAuth client secret'; };
    return ' Warning: the saved ' + vpnFails.map(function (f) { return label(f) + ' could not be moved to the vault' + (f.reason ? ' (' + f.reason + ')' : '') + ' — it is still in plain text and is not used; re-enter it below.'; }).join(' ');
  }
  function vpnSettingsFailure(failures) {
    var list = (failures && Array.isArray(failures)) ? failures : [];
    for (var i = 0; i < list.length; i++) {
      if (list[i] && list[i].section === 'settings') return list[i];
    }
    return null;
  }
  async function refreshVpnApiCredsStatus(force) {
    var word = $('vpnApiCredsStatusWord');
    var line = $('vpnApiCredsStatus');
    if (!word && !line) return null;
    var setWord = function (text, cls) { if (word) { word.textContent = text; word.className = 't-sub ' + (cls || ''); } };
    var setLine = function (text, cls) { if (line) { line.textContent = text; line.className = 't-sub ' + (cls || ''); } };
    var auth = vpnAuth();
    // Two statuses, two labels — the connection word lives in the
    // hero above ("Tailscale connection"), this one is always the
    // API sign-in, so a lone "Disconnected" can never be read as
    // the VPN itself being down.
    if (!auth) {
      // obs8b #8: a torn settings.json records a 'settings' failure
      // at unlock — the app cannot prove a VPN credential existed,
      // so say the file could not be read instead of the plain
      // "No credentials saved yet".
      var settingsFail = vpnSettingsFailure(settings.migrationFailures);
      if (settingsFail) {
        setWord('· Settings unreadable', 'vpn-creds-bad');
        setLine('Settings file could not be read — credentials may exist but could not be loaded' + (settingsFail.reason ? ' (' + settingsFail.reason + ')' : '') + '.');
        return { valid: false, error: 'Settings file could not be read.' };
      }
      // obs8b #7 (no-auth side): a VPN secret failed to migrate and
      // nothing verifies — say so instead of "No credentials saved".
      var noAuthWarn = vpnMigrationWarning(settings.migrationFailures);
      if (noAuthWarn) {
        setWord('· Not saved — could not be moved to the vault', 'vpn-creds-bad');
        setLine('No usable credentials saved.' + noAuthWarn);
        return { valid: false, error: 'VPN credentials could not be moved to the vault.' };
      }
      setWord('· Not saved', ''); setLine('No credentials saved yet — save an OAuth client or a token below, and this line will say whether it works.'); return { valid: false, error: 'No credentials saved.' };
    }
    if (!force && Date.now() - vpnApiCredsLastVerify < 60000) return null;
    if (vpnApiCredsVerifying) return null;
    if (!api || typeof api.vpnVerifyApi !== 'function') return null;
    vpnApiCredsVerifying = true;
    setWord('· Verifying…', '');
    setLine('Verifying the credentials with the Tailscale API…');
    try {
      var r = await api.vpnVerifyApi(auth);
      vpnApiCredsLastVerify = Date.now();
      if (r && r.valid) {
        var via = r.via === 'oauth' ? 'OAuth client' : (r.via === 'token' ? 'API token' : 'credentials');
        // obs8b #7: the credential that verified may not be the only
        // saved one — a token whose migration failed stays plaintext
        // and unused while OAuth verifies, so "Connected" alone would
        // hide it. Warn alongside Connected (the verify result
        // carries the failures; settings-get is the fallback).
        var migWarn = vpnMigrationWarning((r && r.migrationFailures) || settings.migrationFailures);
        // "Connected" proves the credential authenticates, not that it
        // can do everything: a valid credential can still be missing
        // the devices:routes scope, and that must be said explicitly
        // instead of a plain "Connected". missingScopes null means the
        // probe could not tell (e.g. the routes read 404'd) — then the
        // plain word stands, with no scope claim either way.
        if (r.missingScopes && r.missingScopes.length) {
          var missing = r.missingScopes.join(', ');
          setWord('· Connected — missing scopes: ' + missing, 'vpn-creds-bad');
          // Scope-check wording only: the probe reports which scopes
          // are missing, it does not prove a write operation will
          // fail. A missing READ scope (devices:*:read) only means
          // the app cannot read that state; only a missing WRITE
          // scope (devices:routes) blocks route approval itself.
          // Say which one it is — never a blanket "approval will
          // fail" for a read-scope gap.
          var missingWriteRoute = r.missingScopes.indexOf('devices:routes') >= 0;
          var scopeNote = missingWriteRoute
            ? 'Route approval needs the devices:routes scope, so approval will fail until it is added.'
            : 'The app cannot read the state those scopes cover, so it cannot confirm or approve routes automatically.';
          setLine('Connected — the ' + via + ' works with the Tailscale API, but the scope check found it is missing the ' + missing + ' scope' + (r.missingScopes.length > 1 ? 's' : '') + '. ' + scopeNote + ' ' + (r.via === 'oauth' ? 'Add the scope to the OAuth client in the Tailscale admin console (Settings → Trust credentials), then save it again.' : 'Use a token from a user who has the scope, or an OAuth client with the scope.') + migWarn);
          return { valid: true, via: r.via, missingScopes: r.missingScopes };
        }
        setWord('· Connected', 'vpn-creds-ok');
        setLine('Connected — the ' + via + ' works with the Tailscale API.' + migWarn);
        return { valid: true, via: r.via };
      } else {
        var err = (r && r.error) || 'the credentials did not work.';
        setWord('· API: Disconnected — ' + vpnCredsShortReason(err), 'vpn-creds-bad');
        setLine('Disconnected — ' + err);
        return { valid: false, error: err };
      }
    } catch (e) {
      var err2 = e && e.message ? e.message : 'could not check the credentials.';
      setWord('· API: Disconnected — ' + vpnCredsShortReason(err2), 'vpn-creds-bad');
      setLine('Disconnected — ' + err2);
      return { valid: false, error: err2 };
    } finally { vpnApiCredsVerifying = false; }
  }
  // Turn key expiry back ON through the API (the toggle flipped off).
  async function enableVpnKeyExpiry() {
    if (!api || typeof api.vpnEnableKeyExpiry !== 'function') return false;
    try {
      var r = await api.vpnEnableKeyExpiry(vpnAuth());
      if (r && r.success) {
        await saveVpnSettings({ keyExpiryDisabled: false });
        toast('VPN', 'Key expiry is on again — the device will ask to sign in again when the key expires.', 'success');
        refreshVpnKeyExpiryState();
        return true;
      }
      toast('VPN', 'Could not turn key expiry back on: ' + ((r && r.error) || 'unknown error'), 'error');
      return false;
    } catch (e) {
      toast('VPN error', e && e.message ? e.message : 'Could not turn key expiry back on.', 'error');
      return false;
    }
  }
  // The real route state from the API: advertising + approved, or
  // advertising and still waiting. The toggle is a real switch like
  // the key-expiry one: when the route is advertising but not
  // approved yet and a credential is saved, the app approves it
  // itself — so a toggle that was turned on before the credential
  // existed still ends up approved without touching the console.
  // At most one approval attempt a minute, so a refused API (e.g. a
  // missing scope) does not hammer the API on every 15-second poll.
  // The console button only shows when the approval is missing and
  // the API cannot do it, and the note then carries the real reason.
  var vpnRoutesLastApproveTry = 0;
  var vpnLastSubnetReconcile = 0; // throttle for the stale-route fix above
  var vpnRoutesApprovedHint = null; // {subnet, at} — a successful approve
  // call is trusted for a minute, so the note says "approved" at once
  // instead of waiting for the control plane to show it on a re-read.
  // The last route read/approve failure, kept across polls: the
  // approve attempt is throttled to once a minute, and the polls in
  // between used to overwrite the note with a bare "waiting for
  // approval…", hiding the real reason (e.g. a missing scope) until
  // the next attempt. The note keeps the reason until it is fixed.
  var vpnRoutesLastFailure = null;
  async function refreshVpnRoutesState() {
    var rn = $('vpnRoutesNote');
    var ab = $('vpnApproveBtn');
    if (!rn && !ab) return;
    var st = vpnStatusCache || {};
    var advertising = (st.advertiseRoutes || []).indexOf(st.lanSubnet) >= 0;
    if (!advertising || !st.connected) { vpnRoutesLastFailure = null; if (rn) rn.style.display = 'none'; if (ab) ab.style.display = 'none'; return; }
    var waiting = 'Advertising ' + st.lanSubnet + ' — approve this route once in the Tailscale admin console.';
    var approvedNote = 'Advertising ' + st.lanSubnet + ' — approved.';
    var showWaiting = function (text) {
      if (rn) { rn.style.display = ''; rn.textContent = text || waiting; }
      if (ab) ab.style.display = '';
    };
    var showApproved = function () {
      vpnRoutesLastFailure = null;
      if (rn) { rn.style.display = ''; rn.textContent = approvedNote; }
      if (ab) ab.style.display = 'none';
    };
    if (vpnRoutesApprovedHint && vpnRoutesApprovedHint.subnet === st.lanSubnet && Date.now() - vpnRoutesApprovedHint.at < 60000) { showApproved(); return; }
    var auth = vpnAuth();
    // No credential saved (or no routes API): the note must keep a
    // stored failure reason instead of a bare "waiting…" — the
    // reason stays visible until it is fixed, same as the throttled
    // branch below. Only with no reason stored does the bare
    // waiting text show.
    if (!auth || !api || typeof api.vpnGetRoutes !== 'function') {
      if (vpnRoutesLastFailure) showWaiting('Advertising ' + st.lanSubnet + ' — ' + vpnRoutesLastFailure + ' — approve it in the Tailscale admin console.');
      else showWaiting();
      return;
    }
    try {
      var r = await api.vpnGetRoutes(auth);
      if (!r || !r.success) { vpnRoutesLastFailure = 'could not read the route state: ' + ((r && r.error) || 'unknown error'); showWaiting('Advertising ' + st.lanSubnet + ' — ' + vpnRoutesLastFailure + ' — approve it in the Tailscale admin console.'); return; }
      var approved = (r.routes || []).some(function (x) { return x.route === st.lanSubnet && x.enabled; });
      if (approved) { showApproved(); return; }
      if (typeof api.vpnApproveRoutes === 'function' && Date.now() - vpnRoutesLastApproveTry > 60000) {
        vpnRoutesLastApproveTry = Date.now();
        var ap = await api.vpnApproveRoutes(auth, [st.lanSubnet]);
        if (ap && ap.success) { vpnRoutesApprovedHint = { subnet: st.lanSubnet, at: Date.now() }; showApproved(); return; }
        vpnRoutesLastFailure = 'automatic approval failed: ' + ((ap && ap.error) || 'unknown error');
        showWaiting('Advertising ' + st.lanSubnet + ' — ' + vpnRoutesLastFailure + ' — approve it in the Tailscale admin console.');
        return;
      }
      // No fresh attempt (throttled): keep showing the last failure
      // instead of a bare "waiting…", so the reason stays visible
      // until the next attempt — or the route gets approved.
      if (vpnRoutesLastFailure) showWaiting('Advertising ' + st.lanSubnet + ' — waiting for approval… ' + vpnRoutesLastFailure + ' — approve it in the Tailscale admin console.');
      else showWaiting('Advertising ' + st.lanSubnet + ' — waiting for approval…');
    } catch (e) {
      vpnRoutesLastFailure = 'could not reach the Tailscale API: ' + (e && e.message ? e.message : 'unknown error');
      showWaiting('Advertising ' + st.lanSubnet + ' — ' + vpnRoutesLastFailure + ' — approve it in the Tailscale admin console.');
    }
  }
  async function maybeDisableVpnKeyExpiry() {
    if (vpnKeyExpiryAttempted) return;
    if (!vpnKeyExpiryWanted()) return;
    if (settings.vpn && settings.vpn.keyExpiryDisabled === true) return;
    vpnKeyExpiryAttempted = true;
    await disableVpnKeyExpiry(true);
  }

  // Same idea as populateCloudPeers: the VPN view is re-read on a timer
  // while it is open, so only rebuild the list when something actually
  // changed (a device joining/leaving, or a state change).
  var lastVpnPeersSig = null;
  function renderVpnPeers(peers) {
    var list = $('vpnPeersList'); if (!list) return;
    var cnt = $('vpnPeersCount');
    if (cnt) {
      if ((peers || []).length) { cnt.style.display = ''; cnt.textContent = peers.length + (peers.length === 1 ? ' device' : ' devices'); }
      else { cnt.style.display = 'none'; cnt.textContent = ''; }
    }
    var sig = JSON.stringify({ peers: (peers || []).map(function (p) { return [p.ip, p.name, p.online, p.os]; }), connected: !!(vpnStatusCache && vpnStatusCache.connected), installed: !!(vpnStatusCache && vpnStatusCache.installed), needsLogin: !!(vpnStatusCache && vpnStatusCache.needsLogin) });
    if (sig === lastVpnPeersSig) return;
    lastVpnPeersSig = sig;
    list.innerHTML = '';
    if (!peers.length) {
      var empty = document.createElement('div');
      empty.className = 'empty-state';
      // "Sign in..." is wrong once he is signed in — with no other
      // devices on the tailnet he is simply the only one there.
      var msg = 'Sign in to Tailscale and your devices will show up here.';
      if (vpnStatusCache && vpnStatusCache.connected) msg = 'No other devices on your network yet — install Tailscale on another device and it will show up here.';
      else if (vpnStatusCache && vpnStatusCache.installed && !vpnStatusCache.needsLogin) msg = 'Connect the VPN and your devices will show up here.';
      empty.innerHTML = '<div class="big">🛡️</div><h3>No devices yet</h3><p>' + msg + '</p>';
      list.appendChild(empty);
      return;
    }
    peers.forEach(function (p) {
      var row = document.createElement('div');
      row.className = 'vpn-peer';
      var d = document.createElement('span'); d.className = 'vpn-peer-dot' + (p.online ? ' on' : '');
      var h = document.createElement('h3'); h.className = 'vpn-peer-name'; h.textContent = p.name;
      var ip = document.createElement('span'); ip.className = 'vpn-peer-ip'; ip.textContent = p.ip || '—';
      var os = document.createElement('span'); os.className = 'vpn-peer-os'; os.textContent = p.os || '—';
      var st = document.createElement('span'); st.className = 'pill ' + (p.online ? 'pill-completed' : 'pill-pending'); st.textContent = p.online ? 'online' : 'offline';
      row.appendChild(d); row.appendChild(h); row.appendChild(ip); row.appendChild(os); row.appendChild(st);
      if (p.ip) {
        var open = document.createElement('button'); open.className = 'btn btn-primary btn-sm'; open.type = 'button'; open.textContent = 'Open in Cloud';
        open.addEventListener('click', function () { openCloudWithPeer(p); });
        row.appendChild(open);
      } else {
        var spacer = document.createElement('span'); row.appendChild(spacer);
      }
      list.appendChild(row);
    });
  }

  function openCloudWithPeer(peer) {
    setModule('cloud');
    showCloudPanel('client');
    setClientAccess('tailscale');
    var host = $('cloudClientHost'); if (host) host.value = peer.ip || '';
    var name = $('cloudClientName'); if (name && !name.value) name.value = peer.name || '';
    toast('Cloud client', 'Server address set to ' + (peer.name || peer.ip) + ' over Tailscale. Add your user and password, then Save & connect.', 'success');
  }

  /* ---------- TechVision WireGuard VPN (self-hosted WireGuard) ----------
     A fourth module: this machine as a WireGuard server (hub) and as a
     client. No coordination server, no account — the server IS this
     machine, and the only router step is one UDP 51820 forward. The
     UI mirrors the VPN view (status hero, facts tiles, peer rows). */
  var wgStatusCache = null;
  var wgBusy = false;
  var lastWgPeersSig = null;

  function wgMissing() { toast('WireGuard', 'The WireGuard bridge is not available in this build.', 'error'); }

  function wgHandshakeText(ms) {
    if (!ms) return 'never connected';
    var s = Math.max(0, Math.round((Date.now() - ms) / 1000));
    if (s < 60) return s + 's ago';
    var m = Math.round(s / 60);
    if (m < 60) return m + ' min ago';
    var h = Math.round(m / 60);
    if (h < 24) return h + 'h ago';
    return Math.round(h / 24) + 'd ago';
  }

  async function loadWireGuard() {
    if (!api || typeof api.wgGetStatus !== 'function') return wgMissing();
    var st;
    try { st = await api.wgGetStatus(); } catch (e) { st = { installed: false, serverRunning: false, clientRunning: false, error: e && e.message ? e.message : 'Could not read WireGuard status.' }; }
    // Entry gate: while locked there is no status to show.
    if (st && st.locked) {
      wgStatusCache = { locked: true };
      var txtW = $('wgStatusText'); if (txtW) txtW.textContent = 'Locked';
      var subW = $('wgStatusSub'); if (subW) subW.textContent = 'Enter your master password to see WireGuard.';
      renderWgPeers([]);
      return;
    }
    wgStatusCache = st || {};
    /* Same state tint as the Tailscale hero (06 look). */
    var wh = $('wgHero');
    if (wh) wh.className = 'card vpn-hero ' + (!st.installed ? 'vpn-hero-idle' : st.serverRunning ? 'vpn-hero-ok' : st.error ? 'vpn-hero-bad' : 'vpn-hero-idle');
    renderWgNat(st || {});
    var dot = $('wgStatusDot'); if (dot) dot.className = 'vpn-dot' + (st.serverRunning ? ' on' : '');
    var txt = $('wgStatusText'), sub = $('wgStatusSub');
    var ni = $('wgNotInstalled');
    var sc = $('wgServerCard');
    var tl = $('wgTransportLine');
    if (!st.installed) {
      if (txt) txt.textContent = 'Not installed';
      if (sub) sub.textContent = 'AmneziaWG is not installed on this computer.';
      if (tl) tl.style.display = 'none';
      if (ni) ni.style.display = '';
      if (sc) sc.style.display = 'none';
      // The early return below used to skip the button reset, so a
      // failed Start left the button stuck on "Working…" — reset
      // the button here too.
      var sb0 = $('wgServerBtn'); if (sb0) { sb0.textContent = 'Start server'; sb0.classList.add('btn-primary'); }
      renderWgPeers([]);
      return;
    }
    if (ni) ni.style.display = 'none';
    if (sc) sc.style.display = wgPanel === 'server' ? '' : 'none';
    if (tl) {
      if (st.transport === 'amneziawg') { tl.style.display = ''; tl.textContent = st.obfuscated ? 'Transport: AmneziaWG (obfuscated)' : 'Transport: AmneziaWG.'; }
      else { tl.style.display = ''; tl.textContent = 'Transport: stock WireGuard (no obfuscation).'; }
    }
    if (st.serverRunning) {
      if (txt) txt.textContent = 'Server running';
      if (sub) sub.textContent = 'This machine is the AmneziaWG hub — devices connect to it.';
    } else if (st.error) {
      if (txt) txt.textContent = 'Error';
      if (sub) sub.textContent = st.error;
    } else {
      if (txt) txt.textContent = 'Off';
      if (sub) sub.textContent = 'The server is stopped.';
    }
    var sb = $('wgServerBtn');
    if (sb) { sb.textContent = st.serverRunning ? 'Stop server' : 'Start server'; sb.classList.toggle('btn-primary', !st.serverRunning); }
    var sk = $('wgServerKey'); if (sk) sk.textContent = (st.server && st.server.publicKey) || '—';
    // Editable server settings: prefill from status, never clobber
    // typing (same guard as the endpoint input).
    var si = $('wgServerIp');
    if (si && document.activeElement !== si) si.value = (st.server && st.server.address) || '10.0.0.1';
    var sp = $('wgServerPort');
    if (sp && document.activeElement !== sp) sp.value = String((st.server && st.server.listenPort) || 51820);
    var ph = $('wgPortHint');
    if (ph) ph.textContent = 'On your router, forward UDP ' + ((st.server && st.server.listenPort) || 51820) + ' to this machine — the only router step.';
    var ep = $('wgEndpoint');
    if (ep && document.activeElement !== ep) ep.value = (st.server && st.server.endpoint) || '';
    renderWgPeers(st.peers || []);
  }

  /* Gateway NAT service status (site-to-site): the card lives in
     the WireGuard view next to the static-route guidance. The
     service itself is Windows-only — on Linux the status simply
     says stopped, and Start reports the real reason. The status
     line also carries the saved configuration summary, and Start
     stays disabled until a configuration has been saved. */
  function renderWgNat(st) {
    var ns = $('wgNatStatus'); if (!ns) return;
    var n = (st && st.nat) || {};
    var saved = (st && st.natConfig) || null;
    var summary = '';
    if (saved) {
      summary = ' Saved: ' + (saved.mode === 'same-subnet' ? 'same-subnet' : 'different-subnet') + ', ' +
        (saved.localSubnet || '') + ' ↔ ' + (saved.remoteSubnet || '') +
        (saved.mode === 'same-subnet' ? (', ' + (saved.mappings ? saved.mappings.length : 0) + ' mapped device' + ((saved.mappings || []).length === 1 ? '' : 's')) : ', no mappings') + '.';
    } else {
      summary = ' No site-to-site configuration saved yet — add devices below and press Save.';
    }
    if (n.running) {
      var s = n.stats || {};
      ns.textContent = 'NAT service: running — ' + (n.mode || '') + ' mode' +
        (n.mappings ? (', ' + n.mappings + ' mapped device' + (n.mappings === 1 ? '' : 's')) : '') +
        (s.translated ? (', ' + s.translated + ' packet' + (s.translated === 1 ? '' : 's') + ' translated') : '') + '.' + summary;
    } else {
      ns.textContent = 'NAT service: stopped.' + (n.lastError ? (' ' + n.lastError) : '') + summary;
    }
    ns.className = 't-sub vpn-note wg-nat-banner' + (n.running ? ' ok' : '');
    /* Start is available when the service is not running and the
       mode has what it needs: different-subnet needs only a peer
       picked (there is no configuration to save there); same-subnet
       needs a saved config OR a peer — with no rows of its own this
       gateway starts as the remote side and the other gateway runs
       the rows. */
    var modeNow = currentWgNatMode();
    var peersNow = (st && st.peers) || [];
    var hasPeer = peersNow.length > 0 || !!(st && st.tunnelServer);
    var canStart = modeNow === 'different-subnet' ? hasPeer : (!!saved || hasPeer);
    var startBtn = $('wgNatStartBtn'); if (startBtn) startBtn.disabled = !!n.running || !canStart;
    var stopBtn = $('wgNatStopBtn'); if (stopBtn) stopBtn.disabled = !n.running;
    renderWgNatForm(st);
  }

  /* The NAT mapping editor: prefill from the saved config, show or
     hide the same-subnet blocks by mode, and never clobber the
     user's edits — the 15s poller calls loadWireGuard, so once the
     form is dirty it is left alone, and the mappings rows rebuild
     only when the saved config actually changes. */
  var wgNatFormDirty = false;
  var lastWgNatSavedSig = null;
  var lastWgNatMappingsSig = null;
  var lastWgNatPeersSig = null;
  function currentWgNatMode() {
    var diff = $('wgNatModeDiff');
    return (diff && diff.checked) ? 'different-subnet' : 'same-subnet';
  }
  function setWgNatMode(m) {
    var same = $('wgNatModeSame'), diff = $('wgNatModeDiff');
    if (same) same.checked = m !== 'different-subnet';
    if (diff) diff.checked = m === 'different-subnet';
    /* Same subnet: the mapping rows show. Different subnets: the
       whole configuration form hides — only the mode radios, the
       peer picker and Start/Stop remain — and the router note
       shows instead. */
    var fb = $('wgNatFormBody'); if (fb) fb.style.display = m === 'different-subnet' ? 'none' : '';
    var rn = $('wgNatRouterNote'); if (rn) rn.style.display = m === 'different-subnet' ? '' : 'none';
  }
  function wgNatAddMappingRow(m) {
    var box = $('wgNatMappingsRows'); if (!box) return;
    var row = document.createElement('div');
    row.className = 'wg-nat-map-row';
    row.style.cssText = 'display:flex; gap:8px; flex-wrap:wrap; margin-top:6px; align-items:center;';
    var mk = function (cls, ph) {
      var el = document.createElement('input');
      el.type = 'text'; el.className = cls; el.placeholder = ph; el.autocomplete = 'off';
      el.style.cssText = 'flex:1; min-width:100px;';
      el.addEventListener('input', function () { wgNatFormDirty = true; });
      return el;
    };
    var name = mk('wg-nat-map-name', 'Name, e.g. file server'); name.value = (m && m.name) || '';
    var real = mk('wg-nat-map-real', 'Real IP, e.g. 192.168.1.49'); real.value = (m && m.real) || '';
    var virt = mk('wg-nat-map-virt', 'Alias IP, e.g. 192.168.2.3'); virt.value = (m && m.virt) || '';
    var rm = document.createElement('button');
    rm.className = 'btn btn-ghost btn-sm'; rm.type = 'button'; rm.textContent = 'Remove';
    rm.addEventListener('click', function () {
      var rows = box.querySelectorAll('.wg-nat-map-row');
      if (rows.length <= 1) { real.value = ''; virt.value = ''; name.value = ''; wgNatFormDirty = true; return; }
      row.remove(); wgNatFormDirty = true;
    });
    row.appendChild(name); row.appendChild(real); row.appendChild(virt); row.appendChild(rm);
    box.appendChild(row);
  }
  function wgNatRebuildMappings(list) {
    var box = $('wgNatMappingsRows'); if (!box) return;
    box.innerHTML = '';
    var rows = (list && list.length) ? list : [null];
    rows.forEach(function (m) { wgNatAddMappingRow(m); });
  }
  function wgNatReadMappings() {
    var out = [];
    document.querySelectorAll('#wgNatMappingsRows .wg-nat-map-row').forEach(function (row) {
      var real = (row.querySelector('.wg-nat-map-real') || {}).value || '';
      var virt = (row.querySelector('.wg-nat-map-virt') || {}).value || '';
      var name = (row.querySelector('.wg-nat-map-name') || {}).value || '';
      if (String(real).trim() === '' && String(virt).trim() === '' && String(name).trim() === '') return;
      out.push({ real: String(real).trim(), virt: String(virt).trim(), name: String(name).trim() });
    });
    return out;
  }
  function renderWgNatPeerPick(peers, tunnelServer) {
    var sel = $('wgNatRemotePeerPick'); if (!sel) return;
    /* Candidates: the server's peers, plus the server this machine
       connects to as a client (tunnelServer) — a gateway can be a
       client, and its remote gateway is that server. */
    var cands = (peers || []).map(function (p) { return { name: p.name || 'peer', tunnelIp: p.tunnelIp }; });
    if (tunnelServer && tunnelServer.tunnelIp && !cands.some(function (c) { return c.tunnelIp === tunnelServer.tunnelIp; })) {
      cands.push({ name: 'Server', tunnelIp: tunnelServer.tunnelIp });
    }
    var sig = JSON.stringify(cands.map(function (p) { return [p.name, p.tunnelIp]; }));
    if (sig === lastWgNatPeersSig) return;
    lastWgNatPeersSig = sig;
    var prev = sel.value;
    sel.innerHTML = '';
    var o0 = document.createElement('option'); o0.value = '';
    o0.textContent = cands.length ? 'Pick the other gateway…' : 'No peers yet — add one above first';
    sel.appendChild(o0);
    cands.forEach(function (p) {
      var opt = document.createElement('option'); opt.value = p.tunnelIp;
      opt.textContent = (p.name || 'peer') + ' — ' + p.tunnelIp;
      sel.appendChild(opt);
    });
    if (prev) sel.value = prev;
    /* Exactly one gateway to pick from: select it — the user only
       has one other gateway, so there is nothing to choose. */
    else if (cands.length === 1) sel.value = cands[0].tunnelIp;
  }
  function renderWgNatForm(st) {
    var fs = $('wgNatFieldset'); if (!fs) return;
    var n = (st && st.nat) || {};
    var saved = (st && st.natConfig) || null;
    fs.disabled = !!n.running;
    var savedSig = JSON.stringify(saved || null);
    if (!wgNatFormDirty && savedSig !== lastWgNatSavedSig) {
      lastWgNatSavedSig = savedSig;
      /* The form holds only the mode and the mapping rows now —
         the subnets, the gateway LAN address and the far virtual
         address are auto-detected / auto-picked in main. */
      if (saved) {
        setWgNatMode(saved.mode === 'different-subnet' ? 'different-subnet' : 'same-subnet');
      } else {
        setWgNatMode('same-subnet');
      }
    }
    setWgNatMode(currentWgNatMode());
    var mapSig = JSON.stringify((saved && saved.mode === 'same-subnet') ? (saved.mappings || []) : []);
    if (!wgNatFormDirty && mapSig !== lastWgNatMappingsSig) {
      lastWgNatMappingsSig = mapSig;
      wgNatRebuildMappings(saved && saved.mappings ? saved.mappings : [null]);
    }
    renderWgNatPeerPick(st.peers || [], st.tunnelServer || null);
    /* Restore the saved remote gateway into the picker (unless the
       user changed it — the dirty flag guards that). */
    if (!wgNatFormDirty && saved && saved.remoteTunnelIp) {
      var sel = $('wgNatRemotePeerPick');
      if (sel && sel.querySelector('option[value="' + saved.remoteTunnelIp + '"]')) sel.value = saved.remoteTunnelIp;
    }
  }
  async function wgNatSaveForm() {
    var errEl = $('wgNatFormError');
    var fail = function (msg) {
      if (errEl) errEl.textContent = msg;
      toast('NAT configuration', msg, 'error');
      return false;
    };
    if (errEl) errEl.textContent = '';
    if (!api || typeof api.wgNatSave !== 'function') return wgMissing();
    var mode = currentWgNatMode();
    if (mode === 'different-subnet') return fail('Different-subnet mode needs no configuration — just pick the other gateway and press Start NAT service.');
    /* The other gateway comes from the peer picker (auto-selected
       when there is exactly one peer). */
    var pick = $('wgNatRemotePeerPick');
    var peerTunnelIp = pick ? String(pick.value || '').trim() : '';
    if (!peerTunnelIp) return fail('Pick the other gateway first — the remote gateway peer has to be set up before the NAT service can start.');
    /* The remote gateway must be a peer — checked here for instant
       feedback, and again in main (the authoritative check, before
       anything is saved). Either role counts: a server peer, or
       the server this client connects to. */
    var peers = (wgStatusCache && wgStatusCache.peers) || [];
    var ts = wgStatusCache && wgStatusCache.tunnelServer;
    var known = peers.some(function (p) { return p.tunnelIp === peerTunnelIp; }) || (ts && ts.tunnelIp === peerTunnelIp);
    if (!known) return fail('The remote gateway (' + peerTunnelIp + ') is not a WireGuard peer yet — add it first in the WireGuard view, with the Add peer form (public key, endpoint host, port), then save.');
    /* The form sends just the mode, the mapping rows and the
       picked peer: the subnets, the gateway LAN address and the
       far virtual address are auto-detected / auto-picked in main,
       which validates everything with the real CIDR math. */
    var config = { mode: mode, mappings: wgNatReadMappings(), peerTunnelIp: peerTunnelIp };
    var saveBtn = $('wgNatSaveBtn'); if (saveBtn) saveBtn.disabled = true;
    try {
      var r = await api.wgNatSave(config);
      if (r && r.success) {
        wgNatFormDirty = false;
        toast('NAT configuration', 'Site-to-site configuration saved — press Start NAT service when ready.', 'success');
        await loadWireGuard();
      } else {
        var msg = (r && r.errors && r.errors.length > 1) ? r.errors.join(' ') : ((r && r.error) || 'Could not save the NAT configuration.');
        fail(msg);
      }
    } catch (e) { fail(e && e.message ? e.message : 'Could not save the NAT configuration.'); }
    finally { if (saveBtn) saveBtn.disabled = false; }
  }

  function renderWgPeers(peers) {
    var list = $('wgPeerList'); if (!list) return;
    var sig = JSON.stringify((peers || []).map(function (p) { return [p.name, p.tunnelIp, p.publicKey, p.endpoint, p.online, p.latestHandshake, p.transferRx, p.transferTx]; }));
    if (sig === lastWgPeersSig) return;
    lastWgPeersSig = sig;
    list.innerHTML = '';
    if (!peers.length) {
      var empty = document.createElement('div');
      empty.className = 'empty-state';
      empty.innerHTML = '<div class="big">🔐</div><h3>No devices yet</h3><p>Add a device above and it will show up here.</p>';
      list.appendChild(empty);
      return;
    }
    peers.forEach(function (p) {
      var row = document.createElement('div');
      row.className = 'vpn-peer wg-peer';
      var d = document.createElement('span'); d.className = 'vpn-peer-dot' + (p.online ? ' on' : '');
      var dev = document.createElement('div'); dev.className = 'wg-peer-dev';
      var h = document.createElement('h3'); h.className = 'vpn-peer-name'; h.textContent = p.name;
      var tip = document.createElement('div'); tip.className = 'vpn-peer-meta'; tip.textContent = (p.tunnelIp || '—') + (p.endpoint ? (' · endpoint ' + p.endpoint) : '');
      dev.appendChild(h); dev.appendChild(tip);
      var st = document.createElement('div'); st.className = 'wg-peer-status';
      var pill = document.createElement('span'); pill.className = 'pill ' + (p.online ? 'pill-completed' : 'pill-pending'); pill.textContent = p.online ? 'online' : 'offline';
      var hs = document.createElement('div'); hs.className = 'vpn-peer-meta'; hs.textContent = p.online ? ('last handshake ' + wgHandshakeText(p.latestHandshake)) : 'never connected';
      st.appendChild(pill); st.appendChild(hs);
      var tr = document.createElement('div'); tr.className = 'wg-peer-transfer';
      var dn = document.createElement('div'); dn.textContent = formatBytes(p.transferRx || 0) + ' down';
      var up = document.createElement('div'); up.className = 'vpn-peer-meta'; up.textContent = formatBytes(p.transferTx || 0) + ' up';
      tr.appendChild(dn); tr.appendChild(up);
      var key = document.createElement('span'); key.className = 'wg-peer-key'; key.textContent = String(p.publicKey || '').slice(0, 12) + '…';
      var ep = p.endpoint ? (' · ' + p.endpoint) : '';
      key.title = (p.publicKey || '') + ep;
      row.appendChild(d); row.appendChild(dev); row.appendChild(st); row.appendChild(tr); row.appendChild(key);
      var rm = document.createElement('button'); rm.className = 'btn btn-ghost btn-sm'; rm.type = 'button'; rm.textContent = 'Remove';
      rm.addEventListener('click', async function () {
        if (!api || typeof api.wgRemovePeer !== 'function') return wgMissing();
        rm.disabled = true;
        try {
          var r = await api.wgRemovePeer({ publicKey: p.publicKey });
          if (r && r.success) toast('Peer removed', p.name + ' can no longer connect.', 'success');
          else toast('Remove failed', (r && r.error) || 'Could not remove the peer.', 'error');
        } catch (e) { toast('Remove failed', e && e.message ? e.message : 'Could not remove the peer.', 'error'); }
        await loadWireGuard();
      });
      row.appendChild(rm);
      list.appendChild(row);
    });
  }

  /* Cloud join — server side: pending requests with Approve /
     Reject. The list rebuilds only when it changes (sig guard), so
     a button never disappears under the mouse on the 15s refresh. */

  /* ---------- wiring ---------- */
  document.addEventListener('DOMContentLoaded', async function () {
    var nnj = $('navNewJob'); if (nnj) nnj.addEventListener('click', function () { openJobWizard(null); });
    var jnb = $('jobsNewJobBtn'); if (jnb) jnb.addEventListener('click', function () { openJobWizard(null); });
    var jenb = $('jobsEmptyNewJobBtn'); if (jenb) jenb.addEventListener('click', function () { openJobWizard(null); });
    /* Jobs page 02 toolbar + details panel: everything acts on the
       selected row (nothing is selected until the user clicks a row
       — dictation #2). */
    var jrb = $('jobsRunBtn'); if (jrb) jrb.addEventListener('click', function () { var j = selectedJob(); if (j) runBackup(j, false); });
    var jsb = $('jobsDetailsStop'); if (jsb) jsb.addEventListener('click', stopSelectedJob);
    var psb = $('progressStopBtn'); if (psb) psb.addEventListener('click', function () {
      if (!currentRunJobId) return;
      psb.disabled = true; psb.textContent = 'Stopping…';
      stopJobById(currentRunJobId);
    });
    var jeb = $('jobsEditBtn'); if (jeb) jeb.addEventListener('click', function () { var j = selectedJob(); if (j) openJobWizard(j); });
    var jdb = $('jobsDeleteBtn'); if (jdb) jdb.addEventListener('click', deleteSelectedJob);
    /* Review 1 #4: the labeled Jobs Refresh button is gone (removed
       from the toolbar in index.html) — the topbar ⟳ icon next to
       the gear is the only refresh now, and it already refreshes the
       Jobs list (refreshJobs → loadJobs), so nothing is lost. */
    var jch = $('jobsClearHistoryBtn'); if (jch) jch.addEventListener('click', function () {
      if (!api || typeof api.clearJobHistory !== 'function') return;
      askConfirm('Delete ALL jobs? This removes every job template, its run history, its waiting state and its schedule. This cannot be undone.', async function () {
        try {
          var res = await api.clearJobHistory();
          if (res && res.success) { await loadJobs(); toast('All jobs deleted', 'Every job, its history and its schedule have been deleted.', 'success'); }
          else toast('Clear failed', (res && res.error) || 'History could not be cleared.', 'error');
        }
        catch (e) { toast('Clear failed', e && e.message ? e.message : 'History could not be cleared.', 'error'); }
      });
    });
    var jsi = $('jobsSearchInput'); if (jsi) jsi.addEventListener('input', renderJobsView);
    var jsf = $('jobsStatusFilter'); if (jsf) jsf.addEventListener('change', renderJobsView);
    var jss = $('jobsSortSelect'); if (jss) jss.addEventListener('change', renderJobsView);
    var jdr = $('jobsDetailsRun'); if (jdr) jdr.addEventListener('click', function () { var j = selectedJob(); if (j) runBackup(j, false); });
    var jdrs = $('jobsDetailsRestore'); if (jdrs) jdrs.addEventListener('click', function () { var j = selectedJob(); if (j) openRestore(j); });
    var jde = $('jobsDetailsEdit'); if (jde) jde.addEventListener('click', function () { var j = selectedJob(); if (j) openJobWizard(j); });
    /* Review 1 #3: click-outside clears the Jobs selection — clicking
       empty space in the main area (not a row, not the details panel,
       not the toolbar / chips / header / topbar) hides the details
       panel and returns the table to full width. The toolbar buttons
       keep working on the selection while it exists; with nothing
       selected they are disabled and their handlers no-op
       (selectedJob() returns null), so they can never act on a stale
       selection. (A row click re-renders the table first, which
       detaches the clicked row — its closest() then finds no .main
       ancestor, so the handler below returns without clearing the
       just-made selection.) */
    document.addEventListener('click', function (ev) {
      if (currentView !== 'jobs' || !jobsSelectedId) return;
      var t = ev.target;
      if (!t || !t.closest) return;
      if (t.closest('#jobsTableBody, #jobsDetails, .jobs-toolbar, .jobs-chips, .view-head, .topbar, .backbar')) return;
      if (!t.closest('.main')) return;
      jobsSelectedId = null;
      renderJobsView();
    });
    /* Live % for the Jobs details progress bar (dictation #2): one
       persistent backup-progress subscription, separate from the
       progress card's per-run one. Manual runs carry the job id in
       the event (main forwards it); scheduled runs are broadcast
       with a jobId by main; the currentRunJobId fallback covers a
       run started from this window. The % is stored per job and the
       bar is updated in place when the running job is the selected
       one — no full re-render, so the bar never flickers. */
    if (api && typeof api.onBackupProgress === 'function') {
      api.onBackupProgress(function (p) {
        if (!p) return;
        var key = null;
        if (p.jobId) key = 'id:' + p.jobId;
        else if (p.jobName) key = 'name:' + String(p.jobName).toLowerCase();
        else if (currentRunJobId) key = 'id:' + currentRunJobId;
        if (!key) return;
        var sub = (p.filesDone !== undefined && p.filesDone !== null) ? (p.filesDone + ' files') : null;
        jobProgressByKey[key] = { pct: p.pct, sub: sub };
        var sel = selectedJob();
        if (sel && jobProgressKey(sel) === key && sel.running) updateJobsProgressBar(p.pct, sub);
      });
    }
    /* Dashboard 01 quick actions. */
    var dnj = $('dashNewJob'); if (dnj) dnj.addEventListener('click', function () { openJobWizard(null); });
    var denj = $('dashEmptyNewJobBtn'); if (denj) denj.addEventListener('click', function () { openJobWizard(null); });
    var drs = $('dashRestore'); if (drs) drs.addEventListener('click', function () { openRestore(null); });
    var dvj = $('dashViewJobs'); if (dvj) dvj.addEventListener('click', function () { showView('jobs'); });
    var dval = $('dashViewAllJobs'); if (dval) dval.addEventListener('click', function () { showView('jobs'); });
    var dol = $('dashOpenLogs'); if (dol) dol.addEventListener('click', function () { showView('logs'); });
    /* Round 2 #10: Backup Settings and Check Storage were removed
       from Quick Actions — the gear (top bar) opens Settings, and
       the storage card re-reads on its own. */
    /* Recent Backup Jobs hover (round 2 #6, review 1 #2): the row
       under the mouse drives the Backup Storage card — by job id,
       and STICKY: there is no mouseleave handler any more, so
       leaving the list never clears the card. */
    var drb = $('dashRecentBody');
    if (drb) {
      drb.addEventListener('mouseover', function (e) {
        var tr = e.target && e.target.closest ? e.target.closest('tr') : null;
        if (!tr || !drb.contains(tr)) return;
        showStorageHover(tr.dataset.jobId || '', tr.dataset.dest || '');
      });
    }
    var dopen = $('dashOpenLocation'); if (dopen) dopen.addEventListener('click', function () {
      if (storageSelected && storageNoDest) return; // review 1c: never open the wrong folder
      var dest = (storageSelected && storageSelected.dest) || storageDest;
      if (dest && api && typeof api.openPath === 'function') api.openPath(dest).catch(function () {});
    });

    $('navRestore').addEventListener('click', function () { openRestore(null); });
    var brb = $('backupTopRefreshBtn');
    /* Batch 2 #4: the labeled Logs Refresh button is gone — the topbar
       icon is the only Logs refresh now, so it must re-render the Logs
       list too when the Logs view is showing (refreshJobs only reloads
       the job data). */
    if (brb) brb.addEventListener('click', function () { playManualRefreshAnim(); refreshJobs().then(function () { if (currentView === 'logs') renderLogs(currentLogTab); }); });
    $('themeToggle').addEventListener('click', async function () {
      var next = document.body.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      var prevTheme = settings.theme || 'dark';
      applyTheme(next);
      if (api && typeof api.saveSettings === 'function') {
        try {
          var res = await api.saveSettings(Object.assign({}, settings, { theme: next }));
          if (!res || res.success === false) {
            // The save was refused: revert the visual theme and keep
            // the in-memory flag on the last-saved value.
            applyTheme(prevTheme);
            if (res && res.error === 'GATE_LOCKED') toast('Settings not saved', 'The theme was not saved because the app is locked. Unlock the app first.', 'error');
            else toast('Settings not saved', (res && res.error) || 'Could not save settings.', 'error');
          } else settings.theme = next;
        } catch (e) { applyTheme(prevTheme); /* theme already applied visually */ }
      }
    });
    $('settingsBtn').addEventListener('click', function () { openSettings(); refreshVaultStatus(); });
    // Same strength rule as vault.js validateStrongPassword (the
    // renderer runs without require(), so the small check is
    // duplicated here — keep the copies in sync). Used for the
    // master password create/change below; the backup password
    // check lives in job-wizard.js.
    function strongPasswordError(pw) {
      if (!pw || typeof pw !== 'string') return 'Enter a password of at least 12 characters with uppercase, lowercase, numbers and symbols.';
      if (pw.length < 12) return 'Password must be at least 12 characters long.';
      if (!/[A-Z]/.test(pw)) return 'Password must contain at least one uppercase letter.';
      if (!/[a-z]/.test(pw)) return 'Password must contain at least one lowercase letter.';
      if (!/[0-9]/.test(pw)) return 'Password must contain at least one number.';
      if (!/[^A-Za-z0-9]/.test(pw)) return 'Password must contain at least one symbol.';
      return null;
    }
    var vsb = $('vaultSetupBtn');
    if (vsb) vsb.addEventListener('click', async function () {
      var p1 = $('vaultNewPass').value, p2 = $('vaultNewPassConfirm').value;
      // Batch 3: at least 12 characters with uppercase, lowercase,
      // a number and a symbol. (The master password already has
      // two fields — Password + Confirm — with a match check below;
      // only the strength rule changes here.)
      var weak = strongPasswordError(p1);
      if (weak) { toast('Password too weak', weak, 'warning'); return; }
      if (p1 !== p2) { toast('Passwords do not match', 'Please repeat the same master password.', 'warning'); return; }
      try {
        // Reset mode (started from the startup unlock modal): the Set
        // button REPLACES the vault — old saved passwords are gone.
        // Normal mode: first-time setup.
        var r = vaultResetArmed ? await api.vaultReset(p1) : await api.vaultSetup(p1);
        if (r && r.success) {
          $('vaultNewPass').value = ''; $('vaultNewPassConfirm').value = '';
          if (vaultResetArmed) {
            vaultResetArmed = false;
            // Entry gate: the reset wiped the saved jobs, history,
            // settings, Cloud, WireGuard and VPN setup — the program
            // is blank now. The old state was copied to disk first;
            // the toast names the backup so it can be found again.
            toast('New master password set', 'The old vault was replaced and the saved jobs, history and settings were wiped — the program starts blank. A backup copy was kept' + (r.backupPath ? ' at ' + r.backupPath : '') + '. Saved passwords from the old master password are gone — save them again where needed.', 'success');
            // The reset cleared the "saved in the vault" flags on
            // disk: reload so the UI stops claiming passwords are
            // saved (SMTP placeholder, Tailscale credentials line,
            // Cloud client records).
            onGateOpened();
            masterKeyPending = null;
          } else {
            toast('Vault set up', 'Master password saved. The vault is unlocked for this session.', 'success');
            // Entry gate: first-time setup opens the gate.
            onGateOpened();
            // A "Create a master key" prompt was waiting on this: run
            // the original action again now that the vault exists.
            if (masterKeyPending && masterKeyPending.retry) { var retry = masterKeyPending.retry; masterKeyPending = null; try { retry(); } catch (e) {} }
            else masterKeyPending = null;
          }
        }
        else toast('Setup failed', (r && r.error) || 'Could not set up the vault.', 'error');
      } catch (e) { toast('Setup failed', e && e.message ? e.message : 'Could not set up the vault.', 'error'); }
      refreshVaultStatus();
    });
    var vcb = $('vaultChangeBtn');
    if (vcb) vcb.addEventListener('click', async function () {
      var oldP = $('vaultOldPass').value, p1 = $('vaultChangeNew').value, p2 = $('vaultChangeConfirm').value;
      var weak = strongPasswordError(p1);
      if (weak) { toast('Password too weak', weak, 'warning'); return; }
      if (p1 !== p2) { toast('Passwords do not match', 'Please repeat the same new master password.', 'warning'); return; }
      try {
        var r = await api.vaultChangePassword(oldP, p1);
        if (r && r.success) { $('vaultOldPass').value = ''; $('vaultChangeNew').value = ''; $('vaultChangeConfirm').value = ''; toast('Master password changed', 'The vault was re-encrypted with the new master password.', 'success'); }
        else toast('Change failed', (r && r.error) || 'Could not change the master password.', 'error');
      } catch (e) { toast('Change failed', e && e.message ? e.message : 'Could not change the master password.', 'error'); }
      refreshVaultStatus();
    });
    // No Lock button any more (Settings → Security keeps only
    // create / change): the vault locks itself when the window
    // hides to the tray and when the app closes, and the next
    // show / launch asks for the master password again.
    // (The vault-lock IPC stays for tests; no UI calls it.)
    var vub = $('vaultUnlockBtn');
    if (vub) vub.addEventListener('click', async function () {
      var pw = $('vaultUnlockPass').value;
      try {
        var r = await api.vaultUnlock(pw);
        if (r && r.success) {
          $('vaultUnlockPass').value = '';
          var pend = vaultUnlockPending; vaultUnlockPending = null;
          hideVaultModal(); toast('Vault unlocked', 'Scheduled encrypted backups can run again.', 'success');
          // Entry gate: the correct key opens the gate — everything
          // saved loads and shows now.
          onGateOpened();
          if (pend) { try { pend(); } catch (e) {} }
        }
        else { var ue = $('vaultUnlockError'); if (ue) { ue.textContent = (r && r.error) || 'Wrong master password.'; ue.classList.add('show'); } }
      } catch (e) { var ue2 = $('vaultUnlockError'); if (ue2) { ue2.textContent = 'Wrong master password.'; ue2.classList.add('show'); } }
    });
    var vrb = $('vaultResetBtn');
    if (vrb) vrb.addEventListener('click', function () { startVaultReset(); });
    var mkg = $('masterKeyGoBtn');
    if (mkg) mkg.addEventListener('click', function () {
      hideMasterKeyModal();
      openSettings();
      showSettingsView('security');
      refreshVaultStatus();
      setTimeout(function () { var i = $('vaultNewPass'); if (i) i.focus(); }, 50);
    });
    var mks = $('masterKeySkipBtn');
    if (mks) mks.addEventListener('click', function () {
      hideMasterKeyModal();
      if (masterKeyPending && masterKeyPending.skip) { var skip = masterKeyPending.skip; masterKeyPending = null; try { skip(); } catch (e) {} }
      else masterKeyPending = null;
      // Entry gate: skipping the first-run create prompt leaves the
      // program blank (nothing is usable without a master password).
      if (gateClosed) { blankUI(); showGateOverlay(); }
    });
    var vup = $('vaultUnlockPass');
    if (vup) vup.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { ev.preventDefault(); $('vaultUnlockBtn').click(); } });
    document.querySelectorAll('[data-settings-tab]').forEach(function (tab) {
      tab.addEventListener('click', function () { showSettingsView(tab.getAttribute('data-settings-tab')); });
    });
    // Close Settings only when the save actually succeeded: on a
    // refused save the typed values must stay visible in their fields.
    $('settingsSave').addEventListener('click', async function () { if (await saveSettings()) closeSettings(); });
    var etb = $('emailTestBtn');
    if (etb) etb.addEventListener('click', async function () {
      await saveSettings();
      if (!api || typeof api.sendTestEmail !== 'function') { toast('Test unavailable', 'Test email API is not available.', 'error'); return; }
      try {
        var res = await api.sendTestEmail();
        if (res && res.success) toast('Test email sent', 'Check your inbox for the TechVision test email.', 'success');
        else toast('Test email failed', (res && res.error) || 'Could not send the test email.', 'error');
      } catch (e) { toast('Test email failed', e && e.message ? e.message : 'Could not send the test email.', 'error'); }
    });
    $('settingLightTheme').addEventListener('change', async function (ev) {
      var next = ev.target.checked ? 'light' : 'dark';
      var prevTheme = settings.theme || 'dark';
      applyTheme(next);
      /* Persist on change: before this, toggling Light only changed the
         main window visually, settings.json still said dark, and the next
         New Job wizard opened black. Save immediately, like themeToggle. */
      if (api && typeof api.saveSettings === 'function') {
        try {
          var res = await api.saveSettings(Object.assign({}, settings, { theme: next }));
          if (!res || res.success === false) {
            // The save was refused: revert the visual theme, the
            // checkbox, and the in-memory flag to the last-saved value.
            applyTheme(prevTheme);
            ev.target.checked = (prevTheme === 'light');
            if (res && res.error === 'GATE_LOCKED') toast('Settings not saved', 'The theme was not saved because the app is locked. Unlock the app first.', 'error');
            else toast('Settings not saved', (res && res.error) || 'Could not save settings.', 'error');
          } else settings.theme = next;
        } catch (e) { applyTheme(prevTheme); ev.target.checked = (prevTheme === 'light'); }
      }
    });
    var cy = $('confirmYes'); if (cy) cy.addEventListener('click', function () { var cb = confirmCallback; closeConfirm(); if (cb) cb(); });
    var cn = $('confirmNo'); if (cn) cn.addEventListener('click', closeConfirm);
    var cb2 = $('confirmBackdrop'); if (cb2) cb2.addEventListener('click', closeConfirm);
    /* Collapsible nav groups: the arrow next to Backup / Cloud / VPN
       folds its items away. All groups start collapsed and open only
       when the user clicks the header — navigation never opens one. */
    document.querySelectorAll('.nav-group-head').forEach(function (head) {
      head.addEventListener('click', function () {
        var g = head.closest('.nav-group');
        if (g) g.classList.toggle('collapsed');
      });
    });
    document.querySelectorAll('[data-wg-tab]').forEach(function (tab) {
      tab.addEventListener('click', function () { showWgPanel(tab.getAttribute('data-wg-tab')); });
    });
    document.querySelectorAll('[data-cloud-tab]').forEach(function (tab) {
      tab.addEventListener('click', function () {
        var panel = tab.getAttribute('data-cloud-tab');
        showCloudPanel(panel); setModule('cloud');
      });
    });
    document.querySelectorAll('[data-nav]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var nav = btn.getAttribute('data-nav');
        document.querySelectorAll('.nav-item').forEach(function (n) { n.classList.remove('active'); });
        btn.classList.add('active');
        if (nav === 'jobs') showView('jobs');
        if (nav === 'dashboard') showView('dashboard');
        if (nav === 'logs') showView('logs');
        if (nav === 'backup-client') showView('backup-client');
        if (nav === 'backup-server') showView('backup-server');
        if (nav === 'cloud') { showCloudPanel('home'); showView('cloud'); }
        if (nav === 'vpn') showView('vpn');
        if (nav === 'wireguard') { showView('wireguard'); showWgPanel('server'); }
        if (nav === 'wireguard-site') { showView('wireguard'); showWgPanel('nat'); }
        // (No 'wireguard-nat' item: it was a duplicate shortcut to the
        // same Site-to-Site panel — removed in round 2 #2.)
        if (nav === 'cloud-server') { showCloudPanel('server'); setModule('cloud'); }
        if (nav === 'cloud-local') { showCloudPanel('local'); setModule('cloud'); }
        if (nav === 'cloud-client') { showCloudPanel('client'); setModule('cloud'); }
        if (nav === 'cloud-mapdrive') { showCloudPanel('mapdrive'); setModule('cloud'); }
      });
    });
    document.querySelectorAll('#cloudServerAccessSeg .seg-btn').forEach(function (b) {
      b.addEventListener('click', function () { setServerAccess(b.getAttribute('data-access')); saveCloudServerSettings(); });
    });
    document.querySelectorAll('#cloudClientAccessSeg .seg-btn').forEach(function (b) {
      b.addEventListener('click', function () { setClientAccess(b.getAttribute('data-access')); });
    });
    // Jump to the WireGuard module's Add a device form: the picker
    // above lists tunnel devices, and when it is empty the device
    // has to be added first — this button is the shortcut there.
    var wgApb = $('cloudClientWgAddPeerBtn');
    if (wgApb) wgApb.addEventListener('click', function () {
      showView('wireguard');
      showWgPanel('server'); // the Add-a-device form lives in the server card
      // Focus AFTER the status load finishes: it hides the server
      // card when the transport is not installed, and focusing
      // before that races it (the card hides under the focus).
      var focusKey = function () {
        var key = $('wgPeerKey');
        if (key) { try { key.scrollIntoView({ block: 'center' }); } catch (e) {} key.focus(); }
      };
      if (typeof loadWireGuard === 'function') {
        try { var p = loadWireGuard(); if (p && typeof p.then === 'function') { p.then(focusKey); return; } } catch (e) {}
      }
      focusKey();
    });
    var cps = $('cloudClientPeer');
    if (cps) cps.addEventListener('change', function () {
      var host = $('cloudClientHost'); if (host && cps.value) host.value = cps.value;
      var port = $('cloudClientPort'); if (port && cps.value && !port.value) port.value = '8443';
      var name = $('cloudClientName');
      if (name && !name.value && cps.selectedOptions && cps.selectedOptions[0]) name.value = cps.selectedOptions[0].getAttribute('data-peer-name') || '';
    });
    var vcb = $('vpnConnectBtn');
    if (vcb) vcb.addEventListener('click', async function () {
      if (!api || typeof api.vpnSetConnected !== 'function') return vpnMissing();
      if (vpnBusy) return;
      // The first status read may still be in flight when the view
      // opens — read it once before deciding between Install and
      // Connect, or a fast click takes the wrong branch.
      if (!vpnStatusCache) await loadVpn();
      // Not installed yet → show the administrator step first. The user
      // picks the Windows UAC prompt (empty fields) or types an
      // administrator account (domain PC); the install itself starts
      // on Install in the box below.
      if (vpnStatusCache && !vpnStatusCache.installed) {
        if (typeof api.vpnInstallConnect !== 'function' || typeof api.onVpnInstallProgress !== 'function') return vpnMissing();
        var ib = $('vpnInstallBox'); if (ib) ib.style.display = '';
        var af = $('vpnAdminForm'); if (af) af.style.display = '';
        var ip = $('vpnInstallProgress'); if (ip) ip.style.display = 'none';
        var au = $('vpnAdminUser'); if (au) au.value = '';
        var ap = $('vpnAdminPass'); if (ap) ap.value = '';
        vcb.disabled = true;
        return;
      }
      vpnBusy = true; vcb.disabled = true; vcb.textContent = 'Working…';
      try {
        var wantOn = !(vpnStatusCache && vpnStatusCache.connected);
        var r = await api.vpnSetConnected(wantOn);
        if (r && r.success) {
          if (r.needsLogin) toast('VPN', 'Sign in to Tailscale in the browser window, then press Refresh.', '');
          else toast('VPN', wantOn ? 'VPN connected.' : 'VPN disconnected.', 'success');
        } else toast('VPN error', (r && r.error) || 'Could not change the VPN connection.', 'error');
        await loadVpn();
        if (r && r.success && !r.needsLogin) {
          if (wantOn) await pollVpnUntilConnected();
          else await pollVpnUntilDisconnected();
        }
      } catch (e) { toast('VPN error', e && e.message ? e.message : 'Could not change the VPN connection.', 'error'); }
      finally { vpnBusy = false; }
    });
    var vaib = $('vpnAdminInstallBtn');
    if (vaib) vaib.addEventListener('click', async function () {
      if (vpnBusy) return;
      if (typeof api.vpnInstallConnect !== 'function' || typeof api.onVpnInstallProgress !== 'function') return vpnMissing();
      var au = $('vpnAdminUser'); var ap = $('vpnAdminPass');
      var adminUser = au ? au.value.trim() : '';
      var adminPass = ap ? ap.value : '';
      // The password is used once for this install and never stored —
      // clear the field the moment it is read.
      if (ap) ap.value = '';
      if ((adminUser && !adminPass) || (!adminUser && adminPass)) { toast('Administrator account', 'Type both the administrator user name and password, or leave both empty for the Windows prompt.', 'error'); return; }
      var creds = (adminUser && adminPass) ? { user: adminUser, password: adminPass } : null;
      vpnBusy = true;
      var vcb2 = $('vpnConnectBtn'); if (vcb2) { vcb2.disabled = true; vcb2.textContent = 'Installing…'; }
      var af = $('vpnAdminForm'); if (af) af.style.display = 'none';
      var ip = $('vpnInstallProgress'); if (ip) ip.style.display = '';
      var stopListen = api.onVpnInstallProgress(function (p) {
        var f = $('vpnInstallFill'); if (f) f.style.width = Math.max(0, Math.min(100, p.pct || 0)) + '%';
        var t = $('vpnInstallText'); if (t) t.textContent = p.text || '';
      });
      try {
        var r = await api.vpnInstallConnect(creds);
        if (r && r.success) {
          if (r.needsLogin) toast('VPN', 'Tailscale is installed. Sign in to Tailscale in the browser window, then press Refresh.', '');
          else toast('VPN', 'Tailscale installed and connected.', 'success');
        } else toast('VPN error', (r && r.error) || 'Could not install Tailscale.', 'error');
      } catch (e) { toast('VPN error', e && e.message ? e.message : 'Could not install Tailscale.', 'error'); }
      finally { if (stopListen) stopListen(); vpnBusy = false; var ib2 = $('vpnInstallBox'); if (ib2) ib2.style.display = 'none'; await loadVpn(); if (r && r.success && !r.needsLogin) await pollVpnUntilConnected(); }
    });
    var vacb = $('vpnAdminCancelBtn');
    if (vacb) vacb.addEventListener('click', function () {
      var ib = $('vpnInstallBox'); if (ib) ib.style.display = 'none';
      var ap = $('vpnAdminPass'); if (ap) ap.value = '';
      var vcb3 = $('vpnConnectBtn'); if (vcb3) { vcb3.disabled = false; vcb3.textContent = 'Install & connect'; }
    });
    var vrb = $('vpnTopRefreshBtn');
    if (vrb) vrb.addEventListener('click', function () { playManualRefreshAnim(); loadVpn(); });
    // Peers appear on their own: while the VPN view is open, or the Cloud
    // client panel is open in Tailscale mode, re-read Tailscale status
    // every 15s so a device that joins shows up without re-opening the
    // view or re-picking anything. Both renderers skip rebuilding when
    // nothing changed, so an open dropdown or a selection is never
    // disturbed; skipped while an install/connect is in progress.
    setInterval(function () {
      if (vpnBusy) return;
      var vpnView = $('view-vpn');
      if (vpnView && vpnView.style.display !== 'none') loadVpn();
      var wgView = $('view-wireguard');
      if (wgView && wgView.style.display !== 'none' && !wgBusy) loadWireGuard();
      var cloudView = $('view-cloud');
      if (cloudView && cloudView.style.display !== 'none' && cloudPanel === 'client' && cloudClientAccess === 'tailscale') populateCloudPeers();
      if (cloudView && cloudView.style.display !== 'none' && cloudPanel === 'client' && cloudClientAccess === 'wireguard') populateCloudWgPeers();
    }, 15000);
    var vab = $('vpnOpenAuthBtn');
    if (vab) vab.addEventListener('click', async function () {
      if (!vpnAuthUrlCache) return;
      if (!api || typeof api.vpnOpenAuthUrl !== 'function') return vpnMissing();
      await api.vpnOpenAuthUrl(vpnAuthUrlCache);
    });
    var vdb = $('vpnDownloadBtn');
    if (vdb) vdb.addEventListener('click', async function () {
      if (!api || typeof api.vpnOpenDownload !== 'function') return vpnMissing();
      await api.vpnOpenDownload();
    });
    var vrc = $('vpnRecheckBtn');
    if (vrc) vrc.addEventListener('click', function () { loadVpn(); });
    var vke = $('vpnKeyExpiryToggle');
    if (vke) vke.addEventListener('change', async function () {
      var wantOff = vke.checked; // ON = key expiry OFF (stay connected forever)
      await saveVpnSettings({ autoDisableKeyExpiry: wantOff });
      var ok = wantOff ? await disableVpnKeyExpiry(false) : await enableVpnKeyExpiry();
      if (!ok) {
        // The switch must never lie: if the API said no, snap it back
        // to where it was, and open the credentials so the user can see
        // what is missing.
        vke.checked = !wantOff;
        await saveVpnSettings({ autoDisableKeyExpiry: !wantOff });
        if (!vpnAuth()) { var d = $('vpnApiCreds'); if (d) d.open = true; }
      }
      refreshVpnKeyExpiryState();
    });
    var vts = $('vpnApiTokenSaveBtn');
    if (vts) vts.addEventListener('click', async function () {
      var inp = $('vpnApiToken');
      var token = inp ? inp.value.trim() : '';
      var res = await saveVpnSettings({ apiToken: token });
      // A blank field keeps the saved token (it is in the vault now,
      // so the field never holds it) — it no longer deletes it.
      // The credentials box opens at once, before the verify: the
      // verify can take a few seconds when the API is slow.
      var d0 = $('vpnApiCreds'); if (d0) d0.open = true;
      if (!res || res.success === false) {
        // The save was refused (the error toast already showed) —
        // do not verify or congratulate a credential that was not saved.
      } else if (res && res.secretsNotSaved && res.secretsNotSaved.indexOf('apiToken') >= 0) {
        if (!res.needsMasterKey && !res.needsUnlock) toast('VPN', 'API token could not be saved.', 'error');
        // needsMasterKey / needsUnlock: the prompt or the unlock
        // modal is already showing; its retry saves and verifies.
        refreshVpnApiCredsStatus(true);
      } else if (token) {
        confirmVpnCredentialSaved('API token');
      } else {
        toast('VPN', 'No token entered — the saved one (if any) is kept.', 'success');
        refreshVpnApiCredsStatus(true);
      }
      refreshVpnKeyExpiryState();
      refreshVpnRoutesState();
    });
    var vos = $('vpnOauthSaveBtn');
    if (vos) vos.addEventListener('click', async function () {
      var idInp = $('vpnOauthClientId');
      var secInp = $('vpnOauthClientSecret');
      var id = idInp ? idInp.value.trim() : '';
      var sec = secInp ? secInp.value.trim() : '';
      var res2 = await saveVpnSettings({ oauthClientId: id, oauthClientSecret: sec });
      var d1 = $('vpnApiCreds'); if (d1) d1.open = true;
      if (!res2 || res2.success === false) {
        // The save was refused (the error toast already showed) —
        // do not verify or congratulate a credential that was not saved.
      } else if (res2 && res2.secretsNotSaved && res2.secretsNotSaved.indexOf('oauthSecret') >= 0) {
        if (!res2.needsMasterKey && !res2.needsUnlock) toast('VPN', 'OAuth client could not be saved.', 'error');
        refreshVpnApiCredsStatus(true);
      } else if (id && sec) {
        confirmVpnCredentialSaved('OAuth client');
      } else {
        toast('VPN', 'Nothing entered — the saved client (if any) is kept.', 'success');
        refreshVpnApiCredsStatus(true);
      }
      refreshVpnKeyExpiryState();
      refreshVpnRoutesState();
    });
    var voo = $('vpnOauthOpenBtn');
    if (voo) voo.addEventListener('click', async function () {
      if (!api || typeof api.vpnOpenOauthPage !== 'function') return vpnMissing();
      await api.vpnOpenOauthPage();
    });
    var vto = $('vpnApiTokenOpenBtn');
    if (vto) vto.addEventListener('click', async function () {
      if (!api || typeof api.vpnOpenKeysPage !== 'function') return vpnMissing();
      await api.vpnOpenKeysPage();
    });
    var vst = $('vpnSubnetToggle');
    if (vst) vst.addEventListener('change', async function () {
      if (!api || typeof api.vpnSetRoutes !== 'function') return vpnMissing();
      var on = vst.checked;
      try {
        var r = await api.vpnSetRoutes(on, vpnAuth());
        if (r && r.success) {
          // Update the cached status right away, so the view agrees
          // with the toggle without waiting for a slow `tailscale
          // status` re-read — and trust the approve call itself: the
          // note must say "approved" now, not after the next 15-second
          // poll (the control plane can take a few seconds to show it
          // on a re-read, which is exactly the long "waiting…" the
          // user saw).
          if (vpnStatusCache) {
            var adv = vpnStatusCache.advertiseRoutes || [];
            if (on && r.subnet && adv.indexOf(r.subnet) < 0) adv = adv.concat([r.subnet]);
            if (!on) adv = [];
            vpnStatusCache.advertiseRoutes = adv;
            if (r.subnet) vpnStatusCache.lanSubnet = r.subnet;
          }
          if (on) {
            if (r.approved) {
              vpnRoutesApprovedHint = { subnet: r.subnet, at: Date.now() };
              toast('VPN', 'Sharing your home network — the route was approved automatically.', 'success');
            } else {
              // The console never opens by itself: the "Open admin
              // console to approve the route" button below is the only
              // manual path. The approval itself is still attempted
              // automatically (and retried by the status poll).
              vpnRoutesApprovedHint = null;
              toast('VPN', r.approveError
                ? 'Sharing your home network — the route is advertising but still waiting for approval. The automatic approval failed: ' + r.approveError + ' — press "Open admin console to approve the route" below to approve it.'
                : 'Sharing your home network — the route is advertising but still waiting for approval. Press "Open admin console to approve the route" below to approve it.', 'success');
            }
          } else {
            vpnRoutesApprovedHint = null;
            toast('VPN', 'No longer sharing your home network.', 'success');
          }
          refreshVpnRoutesState();
        } else { toast('VPN error', (r && r.error) || 'Could not change the subnet router setting.', 'error'); vst.checked = !on; await loadVpn(); }
      } catch (e) { toast('VPN error', e && e.message ? e.message : 'Could not change the subnet router setting.', 'error'); vst.checked = !on; await loadVpn(); }
    });
    var vab2 = $('vpnApproveBtn');
    if (vab2) vab2.addEventListener('click', async function () {
      if (!api || typeof api.vpnOpenAdmin !== 'function') return vpnMissing();
      await api.vpnOpenAdmin();
    });
    $('drawerClose').addEventListener('click', closeDrawer);
    $('drawerBackdrop').addEventListener('click', closeDrawer);
    $('drawerRun').addEventListener('click', function () { if (currentJob) runBackup(currentJob, false); });
    $('drawerRestore').addEventListener('click', function () { if (currentJob) openRestore(currentJob); });
    $('drawerEdit').addEventListener('click', function () { var j = currentJob; if (j) { closeDrawer(); openJobWizard(j); } });
    $('drawerDelete').addEventListener('click', function () {
      if (!currentJob) return;
      // Same scoped confirmation as deleteSelectedJob (round 3): the
      // job is named, and the message states what goes away (template
      // file + run history). Cancel deletes nothing.
      var j = currentJob;
      askConfirm('Delete "' + j.name + '"? This removes the job template file and its run history. This cannot be undone.', async function () {
        try {
          const result = await api.deleteJob(j.id);
          if (result.success) {
            toast('Job deleted', j.name + ' has been deleted.', 'success');
            closeDrawer();
            await refreshJobs();
          } else {
            toast('Delete failed', result.error || 'Could not delete job.', 'error');
          }
        } catch (e) {
          toast('Delete error', e && e.message ? e.message : 'Could not delete job.', 'error');
        }
      }, { title: 'Delete job?', yesLabel: 'Yes, delete job', noLabel: 'Keep job' });
    });
    document.addEventListener('keydown', function (ev) { if (ev.key === 'Escape') { closeDrawer(); closeSettings(); cloudHideContextMenu(); } });

    document.querySelectorAll('#logsTabs .log-tab').forEach(function (btn) {
      btn.addEventListener('click', function () { renderLogs(btn.getAttribute('data-logtab')); });
    });
    var llf = $('logsLevelFilter');
    if (llf) llf.addEventListener('change', renderFullLog);
    var ls = $('logsSearch');
    if (ls) ls.addEventListener('input', renderFullLog);

    /* ---------- TechVision Cloud wiring ---------- */
    var crb = $('cloudTopRefreshBtn');
    if (crb) crb.addEventListener('click', function () { playManualRefreshAnim(); loadCloud(); });
    var cms = $('cloudModeServer');
    if (cms) cms.addEventListener('click', function () { showCloudPanel('server'); });
    var cml = $('cloudModeLocal');
    if (cml) cml.addEventListener('click', function () { showCloudPanel('local'); });
    var clc = $('cloudLocalConnectBtn');
    if (clc) clc.addEventListener('click', function () {
      // Open the Client tab prefilled for this server on the LAN:
      // Local mode + the first LAN address + the shared port. The
      // user still types their own user + password there.
      var s = (cloudCfg && cloudCfg.server) || {};
      var ips = (s.lanIPs && s.lanIPs.length) ? s.lanIPs : (cloudDetectedAddresses && cloudDetectedAddresses.lanIPs) || [];
      if (!ips.length) { toast('No LAN address yet', 'Detect your addresses first — there is no LAN address to connect to.', 'error'); return; }
      setClientAccess('local');
      var h = $('cloudClientHost'); if (h) h.value = ips[0];
      var p = $('cloudClientPort'); if (p) p.value = String(s.port || 8443);
      showCloudPanel('client');
    });
    var cld = $('cloudLocalDetectBtn');
    if (cld) cld.addEventListener('click', async function () {
      if (!api || typeof api.cloudDetectIP !== 'function') return cloudMissing();
      try {
        cld.disabled = true; cld.textContent = 'Detecting…';
        cloudDetectedAddresses = await api.cloudDetectIP();
        await loadCloud();
      } catch (e) { toast('Detect error', e && e.message ? e.message : 'Could not detect addresses.', 'error'); }
      finally { cld.disabled = false; cld.textContent = 'Detect my addresses'; }
    });
    var cls = $('cloudLocalServerBtn');
    if (cls) cls.addEventListener('click', function () { showCloudPanel('server'); });
    var cmc = $('cloudModeClient');
    if (cmc) cmc.addEventListener('click', function () { showCloudPanel('client'); });
    var css = $('cloudServerStartBtn');
    if (css) css.addEventListener('click', async function () {
      if (!api || typeof api.cloudServerStart !== 'function' || typeof api.cloudServerStop !== 'function') return cloudMissing();
      try {
        // Let any auto-save triggered by a blur finish first, so its
        // server start/stop cannot race the one below.
        await cloudServerSaveQueue;
        var running = cloudCfg && cloudCfg.server && cloudCfg.server.running;
        if (running) {
          var rs = await api.cloudServerStop();
          if (rs && rs.success) { toast('Server stopped', 'The Cloud server is stopped.', 'success'); await loadCloud(); }
          else toast('Server error', (rs && rs.error) || 'Could not stop the server.', 'error');
          return;
        }
        // Starting applies the port shown in the field first — changing
        // the port and pressing Start must not silently start the old one.
        var port = parseInt(($('cloudServerPort') || {}).value, 10);
        var enabled = $('cloudServerEnabled') ? $('cloudServerEnabled').checked : true;
        var saved = await api.cloudServerSave({ enabled: enabled, port: port, accessMode: cloudServerAccess, ddnsHostname: ($('cloudServerDdns') || {}).value || '' });
        // Same failure handling as the auto-save (fix #17): reload so
        // the checkbox/pill show the true saved state, and say
        // distinctly whether the save itself failed or the server
        // could not be started with the saved settings.
        if (!saved || !saved.success) { await cloudServerSaveFailed(saved, enabled, running, port); return; }
        var r = await api.cloudServerStart();
        if (r && r.success) { toast('Server started', 'The Cloud server is running.', 'success'); await loadCloud(); }
        else toast('Server error', (r && r.error) || 'Could not start the server.', 'error');
      } catch (e) { toast('Server error', e && e.message ? e.message : 'Could not change the server state.', 'error'); }
    });
    // Server settings auto-save: the enabled toggle, the port field
    // (on change = when the user leaves the field) and the access-mode
    // buttons all save immediately — there is no Save button anymore.
    var cse = $('cloudServerEnabled');
    if (cse) cse.addEventListener('change', function () { saveCloudServerSettings(); });
    var csp = $('cloudServerPort');
    if (csp) csp.addEventListener('change', function () { saveCloudServerSettings(); });
    var csd = $('cloudServerDdns');
    if (csd) csd.addEventListener('change', function () { saveCloudServerSettings(); });
    var cdi = $('cloudDetectIpBtn');
    if (cdi) cdi.addEventListener('click', async function () {
      if (!api || typeof api.cloudDetectIP !== 'function') return cloudMissing();
      try {
        cdi.disabled = true; cdi.textContent = 'Detecting…';
        cloudDetectedAddresses = await api.cloudDetectIP();
        renderCloudServerAddresses();
      } catch (e) { toast('Detect error', e && e.message ? e.message : 'Could not detect addresses.', 'error'); }
      finally { cdi.disabled = false; cdi.textContent = 'Detect my addresses'; }
    });
    var cub = $('cloudUserBrowseBtn');
    if (cub) cub.addEventListener('click', async function () {
      if (!api || typeof api.showOpenDialog !== 'function') return cloudMissing();
      try {
        var pick = await api.showOpenDialog({ properties: ['openDirectory'] });
        if (pick && !pick.canceled && pick.filePaths && pick.filePaths.length) {
          var f = $('cloudUserRoot'); if (f) f.value = pick.filePaths[0];
        }
      } catch (e) { toast('Browse error', e && e.message ? e.message : 'Could not open the folder picker.', 'error'); }
    });
    var cua = $('cloudUserAddBtn');
    if (cua) cua.addEventListener('click', async function () {
      if (!api || typeof api.cloudUserAdd !== 'function') return cloudMissing();
      var doAdd = async function () {
        try {
          var r = await api.cloudUserAdd({
            name: ($('cloudUserName') || {}).value || '',
            password: ($('cloudUserPass') || {}).value || '',
            root: ($('cloudUserRoot') || {}).value || '',
            canWrite: $('cloudUserCanWrite') ? $('cloudUserCanWrite').checked : false,
          });
          if (r && r.success) {
            toast('User added', r.user.name + ' can now connect.', 'success');
            var n = $('cloudUserName'); if (n) n.value = '';
            var p = $('cloudUserPass'); if (p) p.value = '';
            var rt = $('cloudUserRoot'); if (rt) rt.value = '';
            await loadCloud();
            return true;
          } else toast('Add user failed', (r && r.error) || 'Could not add user.', 'error');
        } catch (e) { toast('Add user error', e && e.message ? e.message : 'Could not add user.', 'error'); }
        return false;
      };
      // A server user has a password, so adding one is a
      // password-related action: with no master key yet, offer to
      // create one first (same gate as the Cloud Client save) and
      // add the user right after. Skipping still adds the user.
      // (The user password itself stays scrypt-hashed in
      // cloud.json, not in the vault — the prompt is the gate.)
      try {
        var hasKey = true;
        try { hasKey = await window.__vaultExists(); } catch (e) {}
        if (!hasKey) {
          askCreateMasterKey('the Cloud user password', function () { doAdd(); }, async function () { var ok = await doAdd(); if (ok) toast('User added without a master key', 'The user was added, but no master key was created — the app will ask you again when it starts.', 'warning'); });
          return;
        }
      } catch (e) {}
      doAdd();
    });
    // Edit user form: add another folder row, save, cancel.
    var cea = $('cloudEditAddRootBtn');
    if (cea) cea.addEventListener('click', function () {
      var box = $('cloudEditRoots'); if (box) box.appendChild(cloudEditRootRow(''));
    });
    var cec = $('cloudEditCancelBtn');
    if (cec) cec.addEventListener('click', function () { closeCloudUserEdit(); });
    var ces = $('cloudEditSaveBtn');
    if (ces) ces.addEventListener('click', async function () {
      if (!api || typeof api.cloudUserEdit !== 'function') return cloudMissing();
      if (!cloudEditingUser) return;
      var roots = [];
      document.querySelectorAll('#cloudEditRoots .cloud-edit-root').forEach(function (el) {
        var v = (el.value || '').trim();
        if (v) roots.push(v);
      });
      try {
        var updates = {
          name: ($('cloudEditName') || {}).value || '',
          password: ($('cloudEditPass') || {}).value || '',
          roots: roots,
          canWrite: $('cloudEditCanWrite') ? $('cloudEditCanWrite').checked : false,
        };
        var r = await api.cloudUserEdit(cloudEditingUser, updates);
        if (r && r.success) {
          var msg = 'User saved.';
          if (r.user && r.user.renamed) {
            msg += (r.updatedRecords > 0)
              ? ' ' + r.updatedRecords + ' saved server record' + (r.updatedRecords === 1 ? '' : 's') + ' now log in as ' + r.user.name + '.'
              : ' No saved server record pointed at this server — reconnect it by hand if you saved one.';
          }
          closeCloudUserEdit();
          cloudSelectedUser = null;
          toast('User saved', msg, 'success');
          await loadCloud();
        } else toast('Save failed', (r && r.error) || 'Could not save user.', 'error');
      } catch (e) { toast('Save error', e && e.message ? e.message : 'Could not save user.', 'error'); }
    });

    // Backup Server page: the access-mode buttons save immediately.
    document.querySelectorAll('#bsAccessSeg .seg-btn').forEach(function (b) {
      b.addEventListener('click', function () { setBackupServerAccess(b.getAttribute('data-access')); saveBackupServerSettings(); });
    });
    var bss = $('bsStartBtn');
    if (bss) bss.addEventListener('click', async function () {
      if (!api || typeof api.backupServerStart !== 'function' || typeof api.backupServerStop !== 'function') return cloudMissing();
      try {
        // Start's own save must not race the serialized auto-save:
        // wait for the queue to drain, then save-and-start in order.
        await backupServerSaveQueue;
        var running = backupCfg && backupCfg.server && backupCfg.server.running;
        if (running) {
          var rs = await api.backupServerStop();
          if (rs && rs.success) { toast('Server stopped', 'The Backup server is stopped.', 'success'); await loadBackupServer(); }
          else toast('Server error', (rs && rs.error) || 'Could not stop the server.', 'error');
          return;
        }
        var enabled = $('bsEnabled') ? $('bsEnabled').checked : true;
        var saved = await api.backupServerSave({ enabled: enabled, accessMode: backupServerAccess });
        if (!saved || !saved.success) { await backupServerSaveFailed(saved, enabled, running); return; }
        var r = await api.backupServerStart();
        if (r && r.success) { toast('Server started', 'The Backup server is running.', 'success'); await loadBackupServer(); }
        else toast('Server error', (r && r.error) || 'Could not start the server.', 'error');
      } catch (e) { toast('Server error', e && e.message ? e.message : 'Could not change the server state.', 'error'); }
    });
    var bse = $('bsEnabled');
    if (bse) bse.addEventListener('change', function () { saveBackupServerSettings(); });
    var bsb = $('bsUserBrowseBtn');
    if (bsb) bsb.addEventListener('click', async function () {
      if (!api || typeof api.showOpenDialog !== 'function') return cloudMissing();
      try {
        var pick = await api.showOpenDialog({ properties: ['openDirectory'] });
        if (pick && !pick.canceled && pick.filePaths && pick.filePaths.length) {
          var f = $('bsUserRoot'); if (f) f.value = pick.filePaths[0];
        }
      } catch (e) { toast('Browse error', e && e.message ? e.message : 'Could not open the folder picker.', 'error'); }
    });
    var bua = $('bsUserAddBtn');
    if (bua) bua.addEventListener('click', async function () {
      if (!api || typeof api.backupUserAdd !== 'function') return cloudMissing();
      var doAdd = async function () {
        try {
          var rootVal = (($('bsUserRoot') || {}).value || '').trim();
          var r = await api.backupUserAdd({
            name: ($('bsUserName') || {}).value || '',
            password: ($('bsUserPass') || {}).value || '',
            roots: rootVal ? [rootVal] : [],
            backupRole: ($('bsUserRole') || {}).value || 'viewer',
          });
          if (r && r.success) {
            toast('User added', r.user.name + ' can now connect.', 'success');
            var n = $('bsUserName'); if (n) n.value = '';
            var p = $('bsUserPass'); if (p) p.value = '';
            var rt = $('bsUserRoot'); if (rt) rt.value = '';
            await loadBackupServer();
            return true;
          } else toast('Add user failed', (r && r.error) || 'Could not add user.', 'error');
        } catch (e) { toast('Add user error', e && e.message ? e.message : 'Could not add user.', 'error'); }
        return false;
      };
      try {
        var hasKey = true;
        try { hasKey = await window.__vaultExists(); } catch (e) {}
        if (!hasKey) {
          askCreateMasterKey('the Backup user password', function () { doAdd(); }, async function () { var ok = await doAdd(); if (ok) toast('User added without a master key', 'The user was added, but no master key was created — the app will ask you again when it starts.', 'warning'); });
          return;
        }
      } catch (e) {}
      doAdd();
    });
    var bea = $('bsEditAddRootBtn');
    if (bea) bea.addEventListener('click', function () {
      var box = $('bsEditRoots'); if (box) box.appendChild(bsEditRootRow(''));
    });
    var bec = $('bsEditCancelBtn');
    if (bec) bec.addEventListener('click', function () { closeBackupUserEdit(); });
    var bes = $('bsEditSaveBtn');
    if (bes) bes.addEventListener('click', async function () {
      if (!api || typeof api.backupUserEdit !== 'function') return cloudMissing();
      if (!backupEditingUser) return;
      var roots = [];
      document.querySelectorAll('#bsEditRoots .bs-edit-root').forEach(function (el) {
        var v = (el.value || '').trim();
        if (v) roots.push(v);
      });
      try {
        var updates = {
          name: ($('bsEditName') || {}).value || '',
          password: ($('bsEditPass') || {}).value || '',
          roots: roots,
          backupRole: ($('bsEditRole') || {}).value || undefined,
        };
        // Per-job restriction — only sent when the checklist loaded;
        // otherwise the restriction is left unchanged. No box ticked
        // = [] = unrestricted (all jobs).
        if (bsEditJobsLoaded) {
          var keys = [];
          document.querySelectorAll('#bsEditJobs input[type="checkbox"]:checked').forEach(function (cb) {
            try {
              var ks = JSON.parse(cb.getAttribute('data-keys') || '[]');
              if (Array.isArray(ks)) ks.forEach(function (k) { if (keys.indexOf(k) < 0) keys.push(k); });
            } catch (e) {}
          });
          updates.backupJobs = keys;
        }
        var r = await api.backupUserEdit(backupEditingUser, updates);
        if (r && r.success) {
          var msg = 'User saved.';
          if (r.user && r.user.renamed) {
            msg += (r.updatedRecords > 0)
              ? ' ' + r.updatedRecords + ' saved server record' + (r.updatedRecords === 1 ? '' : 's') + ' now log in as ' + r.user.name + '.'
              : ' No saved server record pointed at this server — reconnect it by hand if you saved one.';
          }
          closeBackupUserEdit();
          backupSelectedUser = null;
          toast('User saved', msg, 'success');
          await loadBackupServer();
        } else toast('Save failed', (r && r.error) || 'Could not save user.', 'error');
      } catch (e) { toast('Save error', e && e.message ? e.message : 'Could not save user.', 'error'); }
    });

    var cca = $('cloudClientAddBtn');
    if (cca) cca.addEventListener('click', async function () {
      if (!api || typeof api.cloudClientSave !== 'function') return cloudMissing();
      try {
        var password = ($('cloudClientPass') || {}).value || '';
        // Captured now: the form is cleared after a successful save,
        // but a "Create a master key" retry below still needs them.
        var srvName = ($('cloudClientName') || {}).value || '';
        var srvHost = ($('cloudClientHost') || {}).value || '';
        var srvPort = parseInt(($('cloudClientPort') || {}).value, 10);
        var srvUser = ($('cloudClientUser') || {}).value || '';
        var r = await api.cloudClientSave({
          name: srvName,
          host: srvHost,
          port: srvPort,
          user: srvUser,
          accessMode: cloudClientAccess,
          password: password || undefined,
        });
        if (r && r.success) {
          // The server saved but the password could not be stored
          // (no master key yet): offer to create one — the retry
          // saves the same password into the vault afterwards.
          if (r.passwordNotSaved && r.needsMasterKey && password) {
            askCreateMasterKey('the Cloud server password', async function () {
              var r2 = await api.cloudClientSave({
                id: r.id,
                name: srvName,
                host: srvHost,
                port: srvPort,
                user: srvUser,
                accessMode: cloudClientAccess,
                password: password,
              });
              if (r2 && r2.success && !r2.passwordNotSaved) { toast('Password saved', 'The Cloud password is now saved in the vault.', 'success'); await loadCloud(); }
            }, function () { toast('Server saved without its password', 'The server was saved, but its password was not — you will be asked for it on every connect until a master key is created.', 'warning'); });
          }
          toast('Server saved', 'Server added to the list.', 'success');
          var n2 = $('cloudClientName'); if (n2) n2.value = '';
          var h2 = $('cloudClientHost'); if (h2) h2.value = '';
          var u2 = $('cloudClientUser'); if (u2) u2.value = '';
          var p2 = $('cloudClientPass'); if (p2) p2.value = '';
          await loadCloud();
          // Save & connect, one click: with a typed password go
          // straight in — the box would only flash open and close
          // again (it was pre-filled with the same password and the
          // flow auto-connects). Without a password the box opens so
          // the user can type it and press Connect there.
          var rec = (cloudCfg && cloudCfg.clients || []).find(function (c) { return c.id === r.id; });
          if (rec) {
            if (password) {
              selectCloudServer(rec);
              await cloudConnectFlow(true, password);
            } else {
              openCloudConnect(rec);
            }
          }
        } else toast('Save failed', (r && r.error) || 'Could not save server.', 'error');
      } catch (e) { toast('Save error', e && e.message ? e.message : 'Could not save server.', 'error'); }
    });
    var ccb2 = $('cloudConnectBtn');
    if (ccb2) ccb2.addEventListener('click', function () { cloudConnectFlow(); });
    var ccc = $('cloudConnectCancelBtn');
    if (ccc) ccc.addEventListener('click', function () { closeCloudConnect(); });
    var ccp = $('cloudConnectPass');
    if (ccp) ccp.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') cloudConnectFlow(); });
    var cdb = $('cloudDisconnectBtn');
    if (cdb) cdb.addEventListener('click', function () { cloudDisconnect(); });
    var cssw = $('cloudServerSwitch');
    if (cssw) cssw.addEventListener('change', function () { cloudSwitchServer(cssw.value); });
    var cmb2 = $('cloudMapBtn');
    if (cmb2) cmb2.addEventListener('click', function () { cloudMapDriveAction(); });
    var cmd = $('cloudMapDisconnectBtn');
    if (cmd) cmd.addEventListener('click', async function () {
      var sel = $('cloudMapServer');
      if (!sel || !sel.value) return;
      if (!api || typeof api.cloudMapdriveDisconnect !== 'function') return cloudMissing();
      try {
        var r = await api.cloudMapdriveDisconnect(sel.value);
        if (r && r.success) { toast('Drive disconnected', 'The mapped drive was removed.', 'success'); cloudMapInvalidateCache(); }
        else toast('Disconnect failed', (r && r.error) || 'Could not disconnect the drive.', 'error');
      } catch (e) { toast('Disconnect error', e && e.message ? e.message : 'Could not disconnect the drive.', 'error'); }
      await renderMapdrivePanel();
    });
    var cme = $('cloudMapExplorerBtn');
    if (cme) cme.addEventListener('click', async function () {
      if (!cloudMapCurrentLetter) return;
      if (!api || typeof api.cloudMapdriveOpenExplorer !== 'function') return cloudMissing();
      try {
        var r2 = await api.cloudMapdriveOpenExplorer(cloudMapCurrentLetter);
        if (!r2 || !r2.success) toast('Could not open Explorer', (r2 && r2.error) || 'The drive could not be opened.', 'error');
      } catch (e) { toast('Explorer error', e && e.message ? e.message : 'The drive could not be opened.', 'error'); }
    });
    var cms2 = $('cloudMapServer');
    if (cms2) cms2.addEventListener('change', function () { renderMapdrivePanel(); });
    var cub2 = $('cloudUploadBtn');
    if (cub2) cub2.addEventListener('click', function () { cloudUpload(); });
    var cmb = $('cloudMkdirBtn');
    if (cmb) cmb.addEventListener('click', function () { cloudNewFolder(cloudPath); });
    var cbr = $('cloudBrowserRefreshBtn');
    if (cbr) cbr.addEventListener('click', function () { playManualRefreshAnim(); cloudBrowse(cloudPath); });
    // Open mode (spec v2): which way a double-click opens a file.
    // The choice persists in cloud.json; no mode ever creates a
    // drive letter.
    var coms = $('cloudOpenModeSel');
    if (coms) coms.addEventListener('change', async function () {
      var next = coms.value === 'temp' ? 'temp' : 'direct';
      if (!api || typeof api.cloudSetOpenMode !== 'function') return cloudMissing();
      try {
        var r = await api.cloudSetOpenMode(next);
        if (r && r.success) { if (cloudCfg) cloudCfg.openMode = r.openMode; }
        else { toast('Could not save the open mode', (r && r.error) || 'The choice was not saved.', 'error'); renderCloudOpenMode(); }
      } catch (e) { toast('Could not save the open mode', e && e.message ? e.message : 'The choice was not saved.', 'error'); renderCloudOpenMode(); }
    });
    // Explorer toolbar: the actions apply to the selected row.
    var cub3 = $('cloudUpBtn');
    if (cub3) cub3.addEventListener('click', function () { if (cloudPath) cloudBrowse(cloudParent(cloudPath)); });
    var cbd2 = $('cloudDownloadBtn');
    if (cbd2) cbd2.addEventListener('click', function () { if (cloudSelectedEntry && !cloudSelectedEntry.isDir) cloudDownload(cloudSelectedEntry.rel); });
    var cbc2 = $('cloudCopyBtn');
    if (cbc2) cbc2.addEventListener('click', function () { cloudCopySelected(); });
    var cbp2 = $('cloudPasteBtn');
    if (cbp2) cbp2.addEventListener('click', function () { cloudPasteClipboard(); });
    var cbr2 = $('cloudRenameBtn');
    if (cbr2) cbr2.addEventListener('click', function () { cloudRenameSelected(); });
    var cbdel = $('cloudDeleteBtn');
    if (cbdel) cbdel.addEventListener('click', function () { cloudDeleteSelected(); });
    var cfl = $('cloudFileList');
    if (cfl) cfl.addEventListener('keydown', function (ev) {
      if (ev.ctrlKey && (ev.key === 'c' || ev.key === 'C')) { cloudCopySelected(); ev.preventDefault(); }
      else if (ev.ctrlKey && (ev.key === 'v' || ev.key === 'V')) { cloudPasteClipboard(); ev.preventDefault(); }
    });
    // Right-click in the file list: the Windows menu (Open, Copy, Paste,
    // Rename, Delete, New folder). A right-click selects the row first.
    if (cfl) cfl.addEventListener('contextmenu', function (ev) {
      ev.preventDefault();
      var row = ev.target && ev.target.closest ? ev.target.closest('.cloud-row') : null;
      var entry = row && row.cloudEntry ? row.cloudEntry : null;
      if (entry) cloudSelectEntry(entry, row);
      cloudShowContextMenu(ev.clientX, ev.clientY, entry);
    });
    document.addEventListener('click', function (ev) {
      var m = $('cloudContextMenu');
      if (m && m.style.display !== 'none' && !m.contains(ev.target)) cloudHideContextMenu();
    }, true);
    var cpo = $('cloudPromptOk');
    if (cpo) cpo.addEventListener('click', function () {
      var cb = cloudPromptCallback;
      var v = ($('cloudPromptInput') || {}).value || '';
      closeCloudPrompt();
      if (cb) cb(v);
    });
    var cpc = $('cloudPromptCancel');
    if (cpc) cpc.addEventListener('click', function () { closeCloudPrompt(); });
    var cpb = $('cloudPromptBackdrop');
    if (cpb) cpb.addEventListener('click', function () { closeCloudPrompt(); });
    var cpi = $('cloudPromptInput');
    if (cpi) cpi.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter') { var cb = cloudPromptCallback; var v = cpi.value || ''; closeCloudPrompt(); if (cb) cb(v); }
      if (ev.key === 'Escape') closeCloudPrompt();
    });
    // App-owned credential prompt (2026-11-28): Cancel (button,
    // backdrop or Escape) means the file does not open — the cancel
    // is never remembered, so the next open asks again.
    var cco = $('cloudCredOpen');
    if (cco) cco.addEventListener('click', function () { cloudCredSubmit(); });
    var ccc = $('cloudCredCancel');
    if (ccc) ccc.addEventListener('click', function () { cloudCredCancel(); });
    var ccb = $('cloudCredBackdrop');
    if (ccb) ccb.addEventListener('click', function () { cloudCredCancel(); });
    var ccu = $('cloudCredUser');
    if (ccu) ccu.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter') { var p = $('cloudCredPass'); if (p) p.focus(); }
      if (ev.key === 'Escape') cloudCredCancel();
    });
    var ccp = $('cloudCredPass');
    if (ccp) ccp.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter') cloudCredSubmit();
      if (ev.key === 'Escape') cloudCredCancel();
    });
    if (api && typeof api.onCloudProgress === 'function') {
      api.onCloudProgress(function (p) {
        if (!p) return;
        var kind = p.kind === 'upload' ? 'Uploading' : 'Downloading';
        showCloudTransfer(kind + ' ' + (p.name || '') + ' — ' + Math.round(p.pct || 0) + '%', p.pct || 0);
      });
    }
    // Temp + save-back results: a successful save-back stays silent
    // (that is the point); a conflict or a failure warns the user.
    if (api && typeof api.onCloudSaveback === 'function') {
      api.onCloudSaveback(function (ev) {
        if (!ev) return;
        if (ev.kind === 'conflict') toast('Not saved back', '«' + (ev.name || '') + '» changed on the server since you opened it — your edits were NOT overwritten onto the server. They are still in the temp copy.', 'error');
        else if (ev.kind === 'error') toast('Save-back failed', '«' + (ev.name || '') + '» could not be saved back to the server: ' + (ev.error || ''), 'error');
      });
    }


  // WireGuard view wiring — all buttons of #view-wireguard.
  var wgRb = $('wgTopRefreshBtn');
  if (wgRb) wgRb.addEventListener('click', function () { playManualRefreshAnim(); loadWireGuard(); });
  var wgDb = $('wgDownloadBtn');
  if (wgDb) wgDb.addEventListener('click', async function () {
    if (!api || typeof api.wgOpenDownload !== 'function') return wgMissing();
    await api.wgOpenDownload();
  });
  // One-click AmneziaWG install (the transport since Phase 2): the
  // button shows the download/verify/install phases live, mirroring
  // the Tailscale install button. On Linux this refuses in main
  // before fetching anything; on Windows it is one UAC prompt.
  var wgIb = $('wgInstallBtn');
  if (wgIb) wgIb.addEventListener('click', async function () {
    if (!api || typeof api.wgInstallAmneziawg !== 'function' || typeof api.onWgInstallProgress !== 'function') return wgMissing();
    if (wgBusy) return;
    wgBusy = true; wgIb.disabled = true; wgIb.textContent = 'Installing…';
    var stopListen = api.onWgInstallProgress(function (p) {
      if (!p) return;
      if (p.phase === 'downloading' && typeof p.pct === 'number') wgIb.textContent = 'Downloading… ' + p.pct + '%';
      else if (p.phase === 'verifying') wgIb.textContent = 'Verifying…';
      else if (p.phase === 'installing') wgIb.textContent = 'Installing…';
    });
    try {
      var r = await api.wgInstallAmneziawg();
      if (r && r.success) toast('AmneziaWG installed', 'AmneziaWG is ready — the server and client are now available.', 'success');
      else toast('Install failed', (r && r.error) || 'Could not install AmneziaWG.', 'error');
    } catch (e) { toast('Install failed', e && e.message ? e.message : 'Could not install AmneziaWG.', 'error'); }
    finally { if (stopListen) stopListen(); wgBusy = false; wgIb.disabled = false; wgIb.textContent = 'Install AmneziaWG'; await loadWireGuard(); }
  });
  var wgRc = $('wgRecheckBtn');
  if (wgRc) wgRc.addEventListener('click', function () { loadWireGuard(); });
  /* NAT mapping editor wiring: any edit marks the form dirty so the
     poller never overwrites it; mode radios toggle the same-subnet
     form; the peer picker marks the form dirty (the Start button
     reads the picked peer, the Save reads it too). */
  var wgNatFs = $('wgNatFieldset');
  if (wgNatFs) {
    wgNatFs.addEventListener('input', function () { wgNatFormDirty = true; });
    wgNatFs.addEventListener('change', function () { wgNatFormDirty = true; setWgNatMode(currentWgNatMode()); });
  }
  var wgNatPick = $('wgNatRemotePeerPick');
  if (wgNatPick) wgNatPick.addEventListener('change', function () { wgNatFormDirty = true; });
  var wgNatAddMap = $('wgNatAddMappingBtn');
  if (wgNatAddMap) wgNatAddMap.addEventListener('click', function () { wgNatAddMappingRow(null); wgNatFormDirty = true; });
  var wgNatSave = $('wgNatSaveBtn');
  if (wgNatSave) wgNatSave.addEventListener('click', function () { wgNatSaveForm(); });
  var wgNatExp = $('wgNatExportBtn');
  if (wgNatExp) wgNatExp.addEventListener('click', async function () {
    if (!api || typeof api.wgNatExport !== 'function') return wgMissing();
    try {
      var r = await api.wgNatExport();
      if (r && r.success) toast('Site-to-site', 'Configuration exported to ' + r.filePath + '.', 'success');
      else if (r && !r.canceled) toast('Export', (r && r.error) || 'Could not export the configuration.', 'error');
    } catch (e) { toast('Export', e && e.message ? e.message : 'Could not export the configuration.', 'error'); }
  });
  var wgNatImp = $('wgNatImportBtn');
  if (wgNatImp) wgNatImp.addEventListener('click', async function () {
    if (!api || typeof api.wgNatImport !== 'function') return wgMissing();
    try {
      var r2 = await api.wgNatImport();
      if (r2 && r2.success) { wgNatFormDirty = false; toast('Site-to-site', 'Configuration imported — press Start NAT service when ready.', 'success'); await loadWireGuard(); }
      else if (r2 && !r2.canceled) toast('Import', (r2 && r2.error) || 'Could not import the configuration.', 'error');
    } catch (e) { toast('Import', e && e.message ? e.message : 'Could not import the configuration.', 'error'); }
  });
  var wgNatStart = $('wgNatStartBtn');
  if (wgNatStart) wgNatStart.addEventListener('click', async function () {
    if (!api || typeof api.wgNatStart !== 'function') return wgMissing();
    if (wgBusy) return;
    wgBusy = true; wgNatStart.disabled = true; wgNatStart.textContent = 'Starting…';
    try {
      /* The mode and the picked remote gateway go with the start:
         in different-subnet mode there is no saved config at all,
         so the picker is the only place the peer comes from. */
      var pick2 = $('wgNatRemotePeerPick');
      var r = await api.wgNatStart({ mode: currentWgNatMode(), peerTunnelIp: pick2 ? String(pick2.value || '').trim() : '' });
      if (r && r.success) toast('NAT service', 'The gateway NAT service is running.' + ((r && r.remoteNote) ? ' ' + r.remoteNote : ''), 'success');
      else toast('NAT service', (r && r.error) || 'Could not start the NAT service.', 'error');
    } catch (e) { toast('NAT service', e && e.message ? e.message : 'Could not start the NAT service.', 'error'); }
    finally { wgBusy = false; wgNatStart.disabled = false; wgNatStart.textContent = 'Start NAT service'; await loadWireGuard(); }
  });
  var wgNatStop = $('wgNatStopBtn');
  if (wgNatStop) wgNatStop.addEventListener('click', async function () {
    if (!api || typeof api.wgNatStop !== 'function') return wgMissing();
    if (wgBusy) return;
    wgBusy = true; wgNatStop.disabled = true;
    try {
      var r = await api.wgNatStop();
      if (r && r.success) toast('NAT service', 'The gateway NAT service is stopped.', 'success');
      else toast('NAT service', (r && r.error) || 'Could not stop the NAT service.', 'error');
    } catch (e) { toast('NAT service', e && e.message ? e.message : 'Could not stop the NAT service.', 'error'); }
    finally { wgBusy = false; wgNatStop.disabled = false; await loadWireGuard(); }
  });
  var wgSb = $('wgServerBtn');
  if (wgSb) wgSb.addEventListener('click', async function () {
    if (!api || typeof api.wgStartServer !== 'function' || typeof api.wgStopServer !== 'function') return wgMissing();
    if (wgBusy) return;
    wgBusy = true; wgSb.disabled = true; wgSb.textContent = 'Working…';
    try {
      var running = !!(wgStatusCache && wgStatusCache.serverRunning);
      var r = running ? await api.wgStopServer() : await api.wgStartServer();
      if (r && r.success) toast('WireGuard', running ? 'Server stopped.' : 'Server is running.', 'success');
      else toast('WireGuard error', (r && r.error) || 'Could not change the server state.', 'error');
    } catch (e) { toast('WireGuard error', e && e.message ? e.message : 'Could not change the server state.', 'error'); }
    finally { wgBusy = false; wgSb.disabled = false; await loadWireGuard(); }
  });
  var wgEs = $('wgEndpointSaveBtn');
  if (wgEs) wgEs.addEventListener('click', async function () {
    if (!api || typeof api.wgSetEndpoint !== 'function') return wgMissing();
    var v = ($('wgEndpoint') || {}).value || '';
    try {
      var r = await api.wgSetEndpoint(v);
      if (r && r.success) toast('Endpoint saved', v.trim() ? ('Clients will connect to ' + r.endpoint + '.') : 'Endpoint cleared — the public IP will be read automatically.', 'success');
      else toast('Save failed', (r && r.error) || 'Could not save the endpoint.', 'error');
    } catch (e) { toast('Save failed', e && e.message ? e.message : 'Could not save the endpoint.', 'error'); }
    await loadWireGuard();
  });
  var wgSs = $('wgServerSettingsSaveBtn');
  if (wgSs) wgSs.addEventListener('click', async function () {
    if (!api || typeof api.wgSetServerSettings !== 'function') return wgMissing();
    var addr = ($('wgServerIp') || {}).value || '';
    var port = ($('wgServerPort') || {}).value || '';
    try {
      var r = await api.wgSetServerSettings({ address: addr, listenPort: port });
      if (r && r.success) toast('Server settings saved', 'Tunnel address ' + r.address + ', UDP port ' + r.listenPort + (r.restarted ? ' — the running server was rebuilt with them.' : ' — they apply the next time the server starts.'), 'success');
      else if (r && r.success === false && typeof r.address === 'string' && typeof r.error === 'string' && r.error.indexOf('Settings saved, but') === 0) {
        // Saved-but-rebuild-failed (fix #17): main saves the new
        // address/port BEFORE it tries to rebuild the running
        // server, so the values ARE saved — only the rebuild failed.
        // The old 'Save failed' title pretended the save didn't
        // happen. Say so honestly; the body already carries the
        // rebuild reason, and loadWireGuard below shows the true
        // saved values.
        toast('Server settings saved — but not rebuilt', r.error, 'warning');
      }
      else toast('Save failed', (r && r.error) || 'Could not save the server settings.', 'error');
    } catch (e) { toast('Save failed', e && e.message ? e.message : 'Could not save the server settings.', 'error'); }
    await loadWireGuard();
  });
  /* Server export/import (JSON): the export is the connection
     detail only — endpoint host, port, tunnel address — never the
     public key (it is regenerated when the program is
     reinstalled). Import validates with validateServerSettings,
     including the cross-subnet-change-with-peers refusal. */
  var wgSe = $('wgServerExportBtn');
  if (wgSe) wgSe.addEventListener('click', async function () {
    if (!api || typeof api.wgServerExport !== 'function') return wgMissing();
    try {
      var r2 = await api.wgServerExport();
      if (r2 && r2.success) toast('Server exported', 'Server saved to ' + r2.filePath + ' (endpoint, port and tunnel address — no keys).', 'success');
      else if (r2 && !r2.canceled) toast('Export', (r2 && r2.error) || 'Could not export the server.', 'error');
    } catch (e) { toast('Export', e && e.message ? e.message : 'Could not export the server.', 'error'); }
  });
  var wgSi = $('wgServerImportBtn');
  if (wgSi) wgSi.addEventListener('click', async function () {
    if (!api || typeof api.wgServerImport !== 'function') return wgMissing();
    try {
      var r3 = await api.wgServerImport();
      if (r3 && r3.success) toast('Server imported', 'Endpoint ' + r3.endpoint + ', tunnel address ' + r3.address + ', UDP port ' + r3.listenPort + (r3.restarted ? ' — the running server was rebuilt with them.' : ' — they apply the next time the server starts.'), 'success');
      else if (r3 && !r3.canceled) toast('Import', (r3 && r3.error) || 'Could not import the server.', 'error');
    } catch (e) { toast('Import', e && e.message ? e.message : 'Could not import the server.', 'error'); }
    await loadWireGuard();
  });
  var wgPa = $('wgPeerAddBtn');
  if (wgPa) wgPa.addEventListener('click', async function () {
    if (!api || typeof api.wgAddPeer !== 'function') return wgMissing();
    var key = ($('wgPeerKey') || {}).value || '';
    var host = ($('wgPeerHost') || {}).value || '';
    var port = ($('wgPeerPort') || {}).value || '';
    try {
      var r = await api.wgAddPeer({ publicKey: key, endpointHost: host, endpointPort: port });
      if (r && r.success) {
        toast('Peer added', r.peer.name + ' got tunnel address ' + r.peer.tunnelIp + (r.liveApplied === false && r.liveError ? ' (saved, but the running tunnel did not pick it up: ' + r.liveError + ')' : '') + '.', 'success');
        var k = $('wgPeerKey'); if (k) k.value = '';
        var h = $('wgPeerHost'); if (h) h.value = '';
        var pt = $('wgPeerPort'); if (pt) pt.value = '51820';
      } else toast('Add failed', (r && r.error) || 'Could not add the peer.', 'error');
    } catch (e) { toast('Add failed', e && e.message ? e.message : 'Could not add the peer.', 'error'); }
    await loadWireGuard();
  });
    var tbb = $('topBackBtn');
    if (tbb) tbb.addEventListener('click', goBack);
    /* Batch 2 #6: Back buttons in the header, next to the top page
       title — same destination as Cancel (goBack). */
    var wbb = $('wizardBackBtn');
    if (wbb) wbb.addEventListener('click', goBack);
    var rbb = $('restoreBackBtn');
    if (rbb) rbb.addEventListener('click', goBack);

    // Entry gate (Problem 5): startup loads NOTHING until the master
    // password verifies. Theme the gate FIRST from the theme-only
    // channel (awaited, so the unlock modal never paints dark when
    // light is saved), then checkGateOnStartup shows the unlock /
    // create prompt over a blank UI and loads only after the gate
    // opens.
    await applySavedThemeEarly();
    checkGateOnStartup();
    showView('dashboard');
  });
})();
