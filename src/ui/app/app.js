/* traceCORE app - the designed screens (proto.js, from the prototype) connected to the real engine.
   Everything the screens show comes from traceCORE.exe (UI-Bridge.ps1); nothing is simulated. Screens that have
   not moved into this window yet open their current window instead of showing sample data. */
(function () {
  'use strict';

  // ---------------------------------------------------------------- bridge to traceCORE.exe
  var host = window.chrome && window.chrome.webview ? window.chrome.webview : null;
  var pending = {}, seq = 0;
  function call(cmd, args) {
    return new Promise(function (resolve, reject) {
      if (!host) {
        if (window.tcMock) { window.tcMock(cmd, args || {}).then(resolve, reject); return; }
        reject(new Error('This page runs inside traceCORE.exe.')); return;
      }
      var id = ++seq; pending[id] = { resolve: resolve, reject: reject };
      host.postMessage(JSON.stringify({ id: id, cmd: cmd, args: args || {} }));
    });
  }
  if (host) {
    host.addEventListener('message', function (e) {
      var m = e.data; if (typeof m === 'string') { try { m = JSON.parse(m); } catch (x) { return; } }
      var p = pending[m.id]; if (!p) { return; } delete pending[m.id];
      if (m.ok) { p.resolve(m.value); } else { p.reject(new Error(m.error || 'The command failed.')); }
    });
  }
  window.tcCall = call;
  window.traceAppError = function (err) { call('log', { level: 'Error', text: String(err && err.stack || err) }).catch(function () {}); };

  // Screens that still open their current window (same engine) until they move into this one.
  var CLASSIC = { health: 'Health-Wizard.ps1', usage: 'Usage-Wizard.ps1', evidence: 'Evidence-Wizard.ps1', case: 'Case-Timeline.ps1', offline: 'PE-Start.ps1' };
  var CLASSIC_NAME = { health: 'IT health check', usage: 'Computer usage timeline', evidence: 'Evidence timeline', case: 'Case timeline', offline: 'Offline examination', settings: 'Settings' };
  var STEP_LABEL = { Done: 'Done', Running: 'Running', Partial: 'Partial', Failed: 'Failed', Skipped: 'Skipped', Unavailable: 'Not available', Waiting: 'Waiting' };
  var STEP_COLOR = { Done: '#34c759', Running: '#0a6cdb', Partial: '#ff9500', Failed: '#ff3b30', Skipped: '#c6c6c8', Unavailable: '#c6c6c8', Waiting: '#c6c6c8' };
  var KIND_PILL = { 'INCIDENT TRACE': 'orange', HEALTH: 'blue', USAGE: 'blue', EVIDENCE: 'gray', OFFLINE: 'gray', DIAGNOSTICS: 'gray', FOLDER: 'gray' };
  var KIND_TYPE = { 'INCIDENT TRACE': 'fraud', HEALTH: 'health', USAGE: 'usage', EVIDENCE: 'evidence', OFFLINE: 'evidence', DIAGNOSTICS: 'logs', FOLDER: 'logs' };

  function iso(d) { var z = function (n) { return (n < 10 ? '0' : '') + n; }; return d.getFullYear() + '-' + z(d.getMonth() + 1) + '-' + z(d.getDate()); }
  function msg(kind) { return 'font-size: 14px; ' + (kind === 'err' ? 'color: #c41e1e;' : (kind === 'ok' ? 'color: #1c6b31;' : 'color: #3c3c43;')); }

  class AppComponent extends Component {
    constructor(props) {
      super(props);
      var today = new Date(); var weekAgo = new Date(today.getTime() - 7 * 86400000);
      Object.assign(this.state, {
        screen: 'home', appInfo: null, appSetup: null, appReports: [], appBusy: '',
        fStep: 0, fMax: 0, fCase: '', fNotes: '', examiner: '', fUsers: {}, appUserPaths: {}, fBank: '', fStm: '',
        fFrom: iso(weekAgo), fTo: iso(today), fFromT: '00:00', fToT: '23:59', fWhole: true, fTimes: '', fTerms: '', fMailCopy: true,
        fChecks: {}, fScanFolder: '', fLimit: '30', fKeepPage: false, fSaveTo: '', fOpenPdf: true, fMsg: '', fMsgKind: '',
        fPre: '', appPre: null, appPreRes: null, appRun: null, appProg: null, appOpened: false
      });
    }
    componentDidMount() { var self = this; this.refresh(); window.addEventListener('resize', function () { self.setState({}); }); setInterval(function () { if (self.state.fStep === 4 && self.state.appRun) { self.setState({}); } }, 1000); }
    refresh() {
      var self = this;
      call('info').then(function (i) { self.setState({ appInfo: i }); }).catch(function (e) { self.say(e.message); });
      call('reports').then(function (r) { self.setState({ appReports: r.Items || [] }); }).catch(function () {});
      // 7.2.1: pick up a run that is still going (the window was closed, or the app was restarted)
      call('traceActive').then(function (r) {
        var a = (r.Items || [])[0]; if (!a || self.state.appRun) { return; }
        var st = a.Started ? Date.parse(a.Started) : Date.now();
        self.setState({ appRun: { Folder: a.Folder, Pid: a.Pid }, fCase: a.Case || self.state.fCase, fStep: 4, fMax: 4, appStarted: isNaN(st) ? Date.now() : st, appOpened: true });
        self.say('An incident trace is still running' + (a.Case ? ' (' + a.Case + ')' : '') + '. Open Incident trace to see its progress or stop it.');
        self.pollRun();
      }).catch(function () {});
      call('traceSetup').then(function (t) {
        var users = {}, paths = {};
        (t.Users || []).forEach(function (u) { users[u.Name] = true; paths[u.Name] = u.Path; });
        var on = {}; ((t.Presets && t.Presets.Bank) || []).forEach(function (k) { on[k] = true; });
        (t.Checks || []).forEach(function (c) { if (!c.Ready) { on[c.Id] = false; } });
        self.setState({ appSetup: t, fUsers: users, appUserPaths: paths, fChecks: on, fScanFolder: t.ScanFolder || '', fSaveTo: t.SaveTo || '', fBank: t.BankDefault || '', fStm: t.StatementsDefault || '' });
      }).catch(function (e) { self.say('Could not read this computer: ' + e.message); });
    }
    go(screen, extra) {
      if (CLASSIC[screen]) {
        var self = this;
        call('classic', { Script: CLASSIC[screen] }).then(function () { self.say(CLASSIC_NAME[screen] + ' opens in its own window in this build. It moves into this window in the next update.'); }, function (e) { self.say(e.message); });
        return;
      }
      if (screen === 'diag') { this.saveDiagnostics(); return; }
      super.go(screen, extra);
      if (screen === 'settings') { this.loadComponents(); this.loadSettings(); }
      if (screen === 'reports' || screen === 'home') { var me = this; call('reports').then(function (r) { me.setState({ appReports: r.Items || [] }); }).catch(function () {}); }
    }
    // ----- settings: components (7.2.2) and general
    loadComponents() {
      var self = this;
      call('components').then(function (r) {
        var first = (r.Items || []).filter(function (c) { return c.Policy === 'GetAndLink'; })[0];
        self.setState({ appComps: r, comp: (self.state.appComps && self.state.comp) || (first ? first.Id : self.state.comp) });
      }).catch(function (e) { self.say('Could not read the components: ' + e.message); });
    }
    loadSettings() {
      var self = this;
      call('settingsGet').then(function (g) {
        self.setState({ org: g.Organization || '', examiner: g.Examiner || self.state.examiner, tz: g.CaseTimeZone || self.state.tz, healthDaysSetting: String(g.HealthDays || 30), logDays: String(g.LogDays || 60), openWhenDone: !!g.OpenReportWhenDone, allowDl: g.AllowDownloads !== false });
      }).catch(function () {});
    }
    compAction(cmd, args, busyText) {
      var self = this; this.setState({ compBusy: busyText });
      call(cmd, args).then(function (r) {
        var list = r.List || r; var res = r.Result;
        var msg = r.Cancelled ? '' : (res && res.Refused && res.Refused.length ? 'Some files were refused: ' + res.Refused.join('; ') : (cmd === 'componentUnlink' ? 'Unlinked.' : 'Linked and fingerprinted. traceCORE checks these files again before every run.'));
        self.setState({ compBusy: '', appComps: list.Items ? list : self.state.appComps, accepted: false });
        if (msg) { self.say(msg); }
      }, function (e) { self.setState({ compBusy: '' }); self.say(e.message); });
    }
    saveDiagnostics() {
      var self = this; this.say('Saving diagnostics …');
      call('diagnostics').then(function (z) { self.say('Diagnostics saved: ' + z + ' (File Explorer shows it). Send this file for support; it has logs only, no evidence.'); }, function (e) { self.say(e.message); });
    }
    open(path, select) { var self = this; call('open', { Path: path, Select: !!select }).catch(function (e) { self.say(e.message); }); }
    pick(kind, key) {
      var self = this;
      call(kind === 'folder' ? 'pickFolder' : 'pickFile', { Filter: 'CSV files (*.csv)|*.csv' }).then(function (p) { if (p) { var o = {}; o[key] = p; self.setState(o); } }).catch(function (e) { self.say(e.message); });
    }

    // ----- incident trace
    traceArgs() {
      var s = this.state, self = this;
      return {
        Case: s.fCase.trim(), Examiner: s.examiner.trim(), Notes: s.fNotes.trim(),
        Users: Object.keys(s.fUsers).filter(function (u) { return s.fUsers[u]; }).map(function (u) { return self.state.appUserPaths[u]; }),
        Bank: s.fBank.trim(), Statements: s.fStm.trim(), From: s.fFrom, To: s.fTo, FromTime: s.fFromT, ToTime: s.fToT, Whole: s.fWhole,
        Times: s.fTimes, Terms: s.fTerms, MailCopy: s.fMailCopy, Checks: Object.keys(s.fChecks).filter(function (k) { return s.fChecks[k]; }),
        ScanFolder: s.fScanFolder.trim(), Limit: parseInt(s.fLimit, 10) || 30, KeepPage: s.fKeepPage, SaveTo: s.fSaveTo.trim(), Preset: 'Custom',
        PreflightResult: s.appPre ? s.appPre.Result : ''
      };
    }
    fValidate(step) {
      var s = this.state;
      if (step === 0) {
        if (!s.fCase.trim()) { return 'Enter a case or reference number.'; }
        if (!s.examiner.trim()) { return 'Enter who is collecting (your name).'; }
        if (!Object.keys(s.fUsers).some(function (u) { return s.fUsers[u]; })) { return 'Tick at least one Windows user.'; }
      }
      if (step === 1 && !(s.fTo >= s.fFrom)) { return 'The through date is before the start date.'; }
      if (step === 2 && (s.fChecks.Defender || s.fChecks.Yara) && !s.fScanFolder.trim()) { return 'Choose an existing scan folder for the current scans, or untick them.'; }
      return '';
    }
    fRunPreflight(then) {
      var self = this;
      // 7.2.1: one preflight at a time (repeated clicks started one each and their results replaced each other).
      if (this.state.fPre === 'running') { if (then === 'run') { this.setState({ fPreThen: 'run' }); } return; }
      this.setState({ fPre: 'running', appPreRes: null, fMsg: '', fPreThen: then, fPreNote: 'starting …' });
      call('preflightStart', this.traceArgs()).then(function (p) {
        self.setState({ appPre: p });
        var poll = function () {
          call('preflightGet', { Result: p.Result }).then(function (g) {
            if (!g.Done) { self.setState({ fPreNote: (g.Percent || 0) + '% ' + (g.Note || '') }); setTimeout(poll, 900); return; }
            var next = self.state.fPreThen;
            self.setState({ fPre: 'done', appPreRes: g.Result, fPreThen: '' });
            if (next === 'run') { self.afterPreflight(); }
          }, function (e) { self.setState({ fPre: '', fMsg: e.message, fMsgKind: 'err' }); });
        };
        poll();
      }, function (e) { self.setState({ fPre: '', fMsg: e.message, fMsgKind: 'err' }); });
    }
    afterPreflight() {
      var r = this.state.appPreRes || {};
      if (r.CoreBlocked) {
        var why = (r.Rows || []).filter(function (x) { return x.Result === 'FAIL'; }).slice(0, 4).map(function (x) { return x.Check + ': ' + x.Detail; }).join(' · ');
        this.setState({ fMsg: 'The incident trace cannot start until these are fixed: ' + (why || r.Error || 'see the preflight list.'), fMsgKind: 'err' }); return;
      }
      var off = (r.SwitchOff || []).filter(function (k) { return k !== 'Bank' && k !== 'Rsa' && k !== 'Statements'; });
      if (off.length) {
        var on = copy(this.state.fChecks); off.forEach(function (k) { on[k] = false; });
        this.setState({ fChecks: on });
        this.say('Preflight left out: ' + off.join(', ') + ' (they would not work on this computer). The rest runs.');
      }
      this.fStartRun();
    }
    fStartRun() {
      var self = this;
      if (this.state.fStarting) { return; }
      if (this.state.fPre !== 'done') { this.setState({ fMsg: 'Running the preflight first …', fMsgKind: '' }); this.fRunPreflight('run'); return; }
      this.setState({ fMsg: 'Starting …', fMsgKind: '', fStarting: true });
      call('traceStart', this.traceArgs()).then(function (r) {
        self.setState({ appRun: r, appProg: null, fStep: 4, fMax: 4, fMsg: '', appOpened: false, appStarted: Date.now(), fStarting: false, fStopAsk: false, fStopping: false });
        self.pollRun();
      }, function (e) { self.setState({ fMsg: e.message, fMsgKind: 'err', fStarting: false }); });
    }
    fStop() {
      var self = this, run = this.state.appRun; if (!run || this.state.fStopping) { return; }
      this.setState({ fStopAsk: false, fStopping: true });
      call('traceStop', { Folder: run.Folder, Pid: run.Pid }).then(function (r) {
        self.setState({ fStopping: false }); self.say(r.Text || 'Incident trace stopped.'); self.pollRun(true);
      }, function (e) { self.setState({ fStopping: false }); self.say('Could not stop the run: ' + e.message); });
    }
    pollRun(once) {
      var self = this, run = this.state.appRun; if (!run) { return; }
      if (!once && this.__polling) { return; } if (!once) { this.__polling = true; }
      call('traceProgress', { Folder: run.Folder, Pid: run.Pid }).then(function (p) {
        var was = self.state.appProg && self.state.appProg.Summary ? self.state.appProg.Summary.RunningIndex : -2;
        self.setState({ appProg: p });
        // keep the running step in view when it moves on (not while the examiner scrolls within the same step)
        if (p.Summary && p.Summary.RunningIndex !== was) { requestAnimationFrame(function () { requestAnimationFrame(function () {
          var cur = document.querySelector('section[aria-label="Steps"] button[style*="f3f8fe"]'); if (cur) { cur.scrollIntoView({ block: 'nearest' }); } }); }); }
        var done = p.Result && p.Result.Status;
        if (done === 'Complete' && self.state.fOpenPdf && !self.state.appOpened && p.Report) { self.setState({ appOpened: true }); self.open(p.Report); }
        if (once) { return; }
        self.__polling = false;
        if (!done && p.Alive) { setTimeout(function () { self.pollRun(); }, 1500); }
        else if (!done && !p.Alive) { setTimeout(function () { self.pollRun(); }, 4000); }
      }, function () { if (once) { return; } self.__polling = false; setTimeout(function () { self.pollRun(); }, 3000); });
    }

    renderVals() {
      var v = super.renderVals(), s = this.state, self = this;
      var info = s.appInfo || {}, setup = s.appSetup || {};
      var internal = info.Edition === 'Internal';
      // window and home
      v.internal = internal;
      v.windowTitle = (v.windowTitle || 'traceCORE').replace(/ - Internal edition$/, '') + (internal ? ' - Internal edition' : '');
      v.versionText = '7.2 · ' + (internal ? 'internal' : 'public') + ' edition';
      v.homeSub = (info.Computer || 'This computer') + ' · everything runs from this drive; results are saved in its Reports folder' + (info.Admin === false ? ' · NOT running as administrator (limited coverage)' : '');
      v.homeSigned = info.Verified ? info.Verified : 'Checking the tool files …';
      v.driveFree = info.SizeGB ? (info.FreeGB + ' GB free of ' + info.SizeGB + ' GB' + (info.DriveFormat ? ' · ' + info.DriveFormat : '')) : '…';
      v.driveBar = 'width: ' + (info.SizeGB ? Math.round(100 * (1 - info.FreeGB / info.SizeGB)) : 0) + '%; height: 6px; border-radius: 999px; background: #0a6cdb;';
      v.sysShort = info.Sysinternals || '…';
      v.recent = (info.Recent || []).map(function (r) {
        return { title: r.Name, sub: r.Kind + (r.Zips ? ' · ' + r.Zips + ' evidence ZIP' + (r.Zips > 1 ? 's' : '') + ' (' + r.ZipMB + ' MB)' : '') + (r.Status ? ' · ' + r.Status : ''), when: r.When, dot: dot(r.Status === 'Failed' ? '#ff3b30' : (r.Status === 'Stopped' ? '#ff9500' : '#34c759')), go: function () { self.open(r.Pdf || r.Path, !r.Pdf); } };
      });
      if (!v.recent.length) { v.recent = [{ title: 'Nothing saved yet', sub: 'Results appear here after the first run.', when: '', dot: dot('#c6c6c8'), go: function () {} }]; }
      v.goDiag = function () { self.saveDiagnostics(); };
      v.openReadMe = function () { self.open((info.AppRoot || '') + '\\READ-ME.txt'); };
      v.openFolder = function () {
        if (s.screen === 'fraud' && s.appRun) { self.open(s.appRun.Folder); return; }
        self.open((info.DataRoot || '') + '\\Reports');
      };
      // reports
      v.repIntro = 'Everything is saved in the Reports and Cases folders on this drive. Newest first.';
      v.reports = (s.appReports || []).filter(function (r) { return s.repFilter === 'all' || KIND_TYPE[r.Kind] === s.repFilter; }).map(function (r) {
        return { kind: r.Kind, pill: pill(KIND_PILL[r.Kind] || 'gray'), title: r.Name, path: r.Path + (r.Zips ? ' · ' + r.Zips + ' evidence ZIP(s), ' + r.ZipMB + ' MB' : ''), when: r.When, openLabel: r.Pdf ? 'Open report' : 'Show in folder', open: function () { self.open(r.Pdf || r.Path, !r.Pdf); } };
      });
      // incident trace: steps 1-4 from the real computer, step 5 from the real run
      v.fBrowse = function () { self.pick('file', 'fBank'); };
      v.fBrowseStm = function () { self.pick('file', 'fStm'); };
      v.fEditStm = function () { if (s.fStm) { self.open(s.fStm); } else { self.say('Choose or type the statements file first (case\\statements.csv on this drive is the template).'); } };
      v.fTestKit = function () { self.fRunPreflight('show'); };
      v.fKitText = setup.Kit ? 'Forensic toolkit found in tools\\Forensic-Bundle. Its files are integrity-checked at the start of every run.' : 'The forensic toolkit is not set up on this drive; toolkit checks are not available.';
      v.fFreeText = 'Free space on this drive: ' + (setup.FreeGB != null ? setup.FreeGB + ' GB' : '…') + ' · Administrator rights: ' + (setup.Admin ? 'yes.' : 'NO - start traceCORE again and accept the administrator prompt for full coverage.');
      v.fChecks = (setup.Checks || []).map(function (c) {
        var on = !!s.fChecks[c.Id] && c.Ready;
        return { name: c.Name, plain: c.Plain + (c.Why ? ' (' + c.Why + ')' : ''), on: on, disabled: !c.Ready, nameStyle: 'font-weight: 600;' + (c.Ready ? '' : ' color: #8e8e93;'), toggle: function () { var x = copy(self.state.fChecks); x[c.Id] = !x[c.Id]; self.setState({ fChecks: x, fPre: '' }); } };
      });
      var usersOn = Object.keys(s.fUsers).filter(function (u) { return s.fUsers[u]; });
      var nOn = Object.keys(s.fChecks).filter(function (k) { return s.fChecks[k]; }).length;
      v.fSummary = [
        ['Case', (s.fCase || '(none)') + ' · collected by ' + (s.examiner || '(not entered)')],
        ['Computer', (info.Computer || '') + (info.Admin ? ' · administrator' : ' · NOT administrator')],
        ['Windows users', usersOn.join(', ') || 'none'],
        ['Period', s.fFrom + ' ' + (s.fWhole ? '00:00' : s.fFromT) + ' – ' + s.fTo + ' ' + (s.fWhole ? '23:59' : s.fToT) + (s.fWhole ? ' (whole days)' : ' (end excluded)')],
        ['Bank login log', s.fBank || 'none (RSA review off)'],
        ['Statements', s.fStm || 'none'],
        ['Checks', nOn + ' selected'],
        ['Mail export', 'only matching messages, read in place (mailbox not changed)']
      ].map(function (x) { return { k: x[0], v: x[1] }; });
      var pr = s.appPreRes;
      v.fPreRows = pr ? (pr.Rows || []).filter(function (x) { return x.Result !== 'PASS'; }).slice(0, 40).map(function (x) { return { level: x.Result, pill: pill(x.Result === 'FAIL' ? 'red' : (x.Result === 'WARN' ? 'orange' : 'blue')), text: x.Check + ': ' + x.Detail }; }) : [];
      v.fPreText = s.fPre === 'running' ? 'Preflight running … ' + (s.fPreNote || '') : (pr ? 'Preflight: ' + pr.Verdict + ' (' + pr.Pass + ' passed, ' + pr.Warn + ' warnings, ' + pr.Fail + ' failed)' : 'Preflight: not run yet. It also runs automatically when you click "Run incident trace".');
      v.fPreStyle = 'font-size: 14px; font-weight: 600; color: ' + (pr ? (pr.CoreBlocked ? '#c41e1e' : (pr.Fail || pr.Warn ? '#8a4b00' : '#1c6b31')) : '#3c3c43') + ';';
      v.fRunPreflight = function () { self.fRunPreflight('show'); };
      v.fNext = function () {
        var err = self.fValidate(s.fStep);
        if (err) { self.setState({ fMsg: err, fMsgKind: 'err' }); return; }
        if (s.fStep === 3) { self.fStartRun(); return; }
        self.setState({ fStep: s.fStep + 1, fMax: Math.max(s.fMax, s.fStep + 1), fMsg: '' });
      };
      v.fMsgStyle = msg(s.fMsgKind);
      // progress (7.2.1: one screen - header with Stop, phases, compact steps, now / attention / activity)
      var p = s.appProg, sum = p && p.Summary, res = p && p.Result;
      var rs = res && res.Status;
      var state = rs === 'Complete' ? 'done' : (rs === 'Stopped' ? 'stopped' : (rs ? 'failed' : (s.fStopping ? 'stopping' : 'running')));
      var pct = sum ? sum.Overall : 0; if (state === 'done') { pct = 100; }
      var stages = (sum && sum.Stages ? sum.Stages : []).map(function (st) {
        return { name: st.Step, status: st.Status, percent: st.Status === 'Running' ? st.Percent : null, seconds: st.Seconds, note: st.Note || '', detail: st.Detail || '' };
      });
      var started = s.appStarted ? new Date(s.appStarted) : null;
      var el = started ? Math.round((Date.now() - s.appStarted) / 1000) : 0;
      var stateText = state === 'done' ? 'Finished. The master PDF and the compressed evidence are in the case folder.'
        : (state === 'stopped' ? (res.Error || 'Stopped. Everything collected up to then is in the case folder; no master PDF was made.')
        : (state === 'failed' ? 'The run could not finish: ' + (res.Error || 'see collection.log') + ' Partial evidence is kept in the case folder.'
        : (state === 'stopping' ? 'Stopping the collector and the tools it started …'
        : (p && !p.Alive ? 'The collector is not running any more and did not report a result. Open the case folder and check collection.log.' : 'You can close this window; the run keeps going and Reports picks it up again.'))));
      var hh = window.innerHeight || 900;
      Object.assign(v, tcRunView(stages, {
        title: 'Incident trace · ' + (s.fCase || (s.appRun ? s.appRun.Folder.split('\\').pop() : '')),
        sub: (info.Computer || '') + (started ? ' · started ' + started.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' }) + ' · ' + fmtSecs(el) + ' elapsed' : ''),
        pct: pct, state: state, left: p && p.Left, stateText: stateText, log: p && p.Log,
        open: s.fOpenStage, onToggle: function (n) { self.setState({ fOpenStage: n }); },
        listStyle: 'max-height: ' + Math.max(260, hh - 400) + 'px; overflow-y: auto;'
      }));
      v.fDone = state === 'done' || state === 'failed' || state === 'stopped'; v.fRunningNow = false;
      v.fCanStop = state === 'running' && !!s.appRun; v.fStopAsk = !!s.fStopAsk && state === 'running';
      v.fAskStop = function () { self.setState({ fStopAsk: true }); };
      v.fStopCancel = function () { self.setState({ fStopAsk: false }); };
      v.fStopNow = function () { self.fStop(); };
      v.fMasterLabel = state === 'done' ? 'Open the master PDF' : 'Show what was collected';
      v.fNextLabel = s.fStep === 3 ? (s.fPre === 'running' ? 'Preflight running …' : (s.fStarting ? 'Starting …' : 'Run incident trace')) : 'Next';
      v.fOpenMaster = function () { if (p && p.Report) { self.open(p.Report); } else if (s.appRun) { self.open(s.appRun.Folder); } };
      v.fNewCase = function () { self.__polling = false; self.setState({ fStep: 0, fMax: 0, fPre: '', appPreRes: null, appRun: null, appProg: null, fStopAsk: false, fStopping: false }); };
      // ----- settings > components, from the engine (7.2.2)
      var cs = s.appComps;
      if (cs && cs.Items) {
        var groupOf = function (c) { return c.Policy === 'GetAndLink' ? 'get' : (c.Policy === 'Included' ? 'inc' : (c.Policy === 'Windows' ? 'win' : 'build')); };
        var pillOf = function (c) {
          var st = c.Status;
          if (st === 'Ready') { return [internal ? 'INCLUDED (INTERNAL)' : 'READY', internal ? 'blue' : 'green']; }
          if (st === 'Included') { return ['INCLUDED', 'green']; }
          if (st === 'On this PC') { return ['ON THIS PC', 'gray']; }
          if (st === 'Not on this PC' || st === 'Not found') { return [st.toUpperCase(), 'gray']; }
          if (st === 'Changed' || st === 'Missing') { return [st.toUpperCase(), 'red']; }
          return [st.toUpperCase(), 'orange'];
        };
        var sel = cs.Items.filter(function (c) { return c.Id === s.comp; })[0] || cs.Items[0];
        var incN = cs.Items.filter(function (c) { return c.Policy === 'Included'; }).length;
        v.compGroups = [['get', 'GET FROM THE MAKER AND LINK'], ['inc', 'INCLUDED WITH traceCORE · ' + incN], ['win', 'PROVIDED BY WINDOWS'], ['build', 'BUILD TOOLS (ONLY ON YOUR OWN PC)']].map(function (g) {
          return { title: g[1], items: cs.Items.filter(function (c) { return groupOf(c) === g[0]; }).map(function (c) {
            var on = c.Id === sel.Id, pk = pillOf(c);
            return { name: c.Name, sub: c.UsedBy || c.Detail, state: pk[0], pill: pill(pk[1]), on: on, style: selRowStyle(on), pick: function () { self.setState({ comp: c.Id, accepted: false }); } };
          }) };
        }).filter(function (g) { return g.items.length; });
        var spk = pillOf(sel), get = sel.Policy === 'GetAndLink', ready = sel.Status === 'Ready';
        v.comp = { name: sel.Name, maker: sel.Maker, licence: sel.Licence, why: sel.Why || sel.Detail, purpose: sel.Purpose, usedBy: sel.UsedBy, parts: sel.Parts || [], hasParts: !!(sel.Parts && sel.Parts.length),
          state: spk[0], pill: pill(spk[1]), terms: sel.Terms || sel.Page, termsName: 'licence terms',
          checkNote: sel.Signer ? 'Only programs signed by ' + sel.Signer + ' are accepted.' : 'Each file must match the fingerprint the maker published.' };
        v.compHasPage = !!sel.Page;
        v.sysSelected = get; v.otherSelected = !get;
        v.sysNeedsLink = get && !ready; v.sysLinked = get && ready; v.canUnlink = get && ready && !internal;
        v.sysFiles = (sel.Files || []).map(function (n) { return { name: n, check: ready ? 'fingerprint checked' : '' }; });
        var busy = !!s.compBusy, can = s.accepted && !busy && s.allowDl !== false;
        v.downloadDisabled = !can; v.downloadStyle = primary(can);
        v.downloadLabel = s.allowDl === false ? 'Downloads are turned off in General' : 'Download from ' + (sel.Host || 'the maker');
        v.download = function () { if (can) { self.compAction('componentDownload', { Id: sel.Id, Accept: true }, 'Downloading from ' + (sel.Host || 'the maker') + ' and checking each file …'); } };
        v.downloading = busy; v.dlProgress = busy ? 50 : 0; v.dlText = s.compBusy || '';
        v.dlBar = 'height: 6px; border-radius: 999px; background: #0a6cdb; width: 100%; animation: tcpulse 1.2s ease-in-out infinite;';
        v.linkFiles = function () { if (!s.accepted) { self.say('Tick "I accept the maker\'s licence terms" first.'); return; } self.compAction('componentLink', { Id: sel.Id, Accept: true }, 'Waiting for you to choose the files …'); };
        v.linkFolder = function () { if (!s.accepted) { self.say('Tick "I accept the maker\'s licence terms" first.'); return; } self.compAction('componentLink', { Id: sel.Id, Accept: true, Folder: true }, 'Waiting for you to choose the folder …'); };
        v.unlink = function () { self.compAction('componentUnlink', { Id: sel.Id }, 'Unlinking …'); };
        v.openMaker = function () { call('openUrl', { Url: sel.Page }).catch(function (e) { self.say(e.message); }); };
        v.openLicence = function () { call('openUrl', { Url: sel.Terms || sel.Page }).catch(function (e) { self.say(e.message); }); };
        v.notices = cs.Items.filter(function (c) { return c.Policy === 'Included' || (c.Policy === 'GetAndLink' && internal && c.Status === 'Ready'); }).map(function (c) { return { name: c.Name, maker: c.Maker, licence: c.Licence }; });
      }
      v.saveSettings = function () {
        call('settingsSave', { Organization: s.org, Examiner: s.examiner, CaseTimeZone: s.tz, HealthDays: parseInt(s.healthDaysSetting, 10) || 30, LogDays: parseInt(s.logDays, 10) || 60, OpenReportWhenDone: !!s.openWhenDone, AllowDownloads: !!s.allowDl })
          .then(function () { self.say('Settings saved to settings.json on this drive.'); }, function (e) { self.say(e.message); });
      };
      return v;
    }
  }

  window.addEventListener('DOMContentLoaded', function () {
    var tpl = document.getElementById('tpl');
    var c = DCLite.mount(AppComponent, document.getElementById('app'), tpl, { edition: 'Public' });
    if (window.tcMock) { window.__tcApp = c; }   // test harness only (no bridge = not inside traceCORE.exe)
  });
})();
