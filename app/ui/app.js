/* traceCORE app - the designed screens (proto.js, from the prototype) connected to the real engine.
   Everything the screens show comes from traceCORE.exe (UI-Bridge.ps1); nothing is simulated. Screens that have
   not moved into this window yet open their current window instead of showing sample data. */
(function () {
  'use strict';

  // ---------------------------------------------------------------- bridge to traceCORE.exe
  // Windows: WebView2 (window.chrome.webview). macOS and Linux (7.5): the native host's webview (window.external), same messages.
  var host = window.chrome && window.chrome.webview ? window.chrome.webview : null;
  if (!host && window.external && typeof window.external.sendMessage === 'function' && typeof window.external.receiveMessage === 'function') {
    host = { postMessage: function (m) { window.external.sendMessage(m); }, addEventListener: function (t, f) { if (t === 'message') { window.external.receiveMessage(function (d) { f({ data: d }); }); } } };
  }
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
  function list(a) { return a ? (Array.isArray(a) ? a : [a]) : []; }
  var CLASSIC = {};
  var CLASSIC_NAME = { health: 'IT health check', usage: 'Computer usage timeline', evidence: 'Evidence timeline', case: 'Case timeline', offline: 'Offline examination', settings: 'Settings' };
  var STEP_LABEL = { Done: 'Done', Running: 'Running', Partial: 'Partial', Failed: 'Failed', Skipped: 'Skipped', Unavailable: 'Not available', Waiting: 'Waiting' };
  var STEP_COLOR = { Done: '#34c759', Running: '#0a6cdb', Partial: '#ff9500', Failed: '#ff3b30', Skipped: '#c6c6c8', Unavailable: '#c6c6c8', Waiting: '#c6c6c8' };
  var KIND_PILL = { 'INCIDENT TRACE': 'orange', HEALTH: 'blue', USAGE: 'blue', EVIDENCE: 'gray', OFFLINE: 'gray', DIAGNOSTICS: 'gray', FOLDER: 'gray' };
  var KIND_TYPE = { 'INCIDENT TRACE': 'fraud', HEALTH: 'health', USAGE: 'usage', EVIDENCE: 'evidence', OFFLINE: 'evidence', DIAGNOSTICS: 'logs', FOLDER: 'logs' };

  function copyText(t) {
    try { if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(t); return; } } catch (x) {}
    var a = document.createElement('textarea'); a.value = t; a.style.position = 'fixed'; a.style.opacity = '0'; document.body.appendChild(a); a.select();
    try { document.execCommand('copy'); } catch (x) {} document.body.removeChild(a);
  }
  function b64(buf) { var b = new Uint8Array(buf), out = '', i, chunk = 0x8000; for (i = 0; i < b.length; i += chunk) { out += String.fromCharCode.apply(null, b.subarray(i, i + chunk)); } return btoa(out); }
  function iso(d) { var z = function (n) { return (n < 10 ? '0' : '') + n; }; return d.getFullYear() + '-' + z(d.getMonth() + 1) + '-' + z(d.getDate()); }
  function msg(kind) { return 'font-size: 14px; ' + (kind === 'err' ? 'color: #c41e1e;' : (kind === 'ok' ? 'color: #1c6b31;' : 'color: #3c3c43;')); }

  class AppComponent extends Component {
    constructor(props) {
      super(props);
      var today = new Date(); var weekAgo = new Date(today.getTime() - 7 * 86400000);
      Object.assign(this.state, {
        screen: 'home', appInfo: null, appSetup: null, appReports: [], appBusy: '',
        clSetup: null, clStatus: null, clResult: null, clView: 'setup', clLoading: false, clRun: '',
        fStep: 0, fMax: 0, fCase: '', fNotes: '', examiner: '', fUsers: {}, appUserPaths: {}, fBank: '', fStm: '',
        fFrom: iso(weekAgo), fTo: iso(today), fFromT: '00:00', fToT: '23:59', fWhole: true, fTimes: '', fTerms: '', fMailCopy: true,
        fChecks: {}, fScanFolder: '', fLimit: '30', fKeepPage: false, fSaveTo: '', fOpenPdf: true, fMsg: '', fMsgKind: '',
        fPre: '', appPre: null, appPreRes: null, appRun: null, appProg: null, appOpened: false,
        appEmailRep: null, appEmailFolder: '', appEmailItems: [], appNet: null, eStage: 'pick', eNet: false,
        appKeys: { Exists: false, Last4: {} }, kpSession: '', olKeys: { vt: '', us: '', mx: '' }, olUsage: {},
        defVer: 'base-2026.11.27', defAge: 'built in', defAgeDays: 0,
        appCases: null, appLegacy: [], cmSel: 'c:', cmOpen: '', cmNew: '',
        appUpd: null, appRel: null, uSel: 'app'
      });
    }
    componentDidMount() {
      var self = this;
      // Files dropped on the window: Email check reads them (anywhere else the window ignores drops instead of opening the file).
      window.addEventListener('dragover', function (e) { e.preventDefault(); if (e.dataTransfer) { e.dataTransfer.dropEffect = self.state.screen === 'email' ? 'copy' : 'none'; } });
      window.addEventListener('drop', function (e) {
        e.preventDefault(); var f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]; if (!f) { return; }
        if (self.state.screen !== 'email') { self.say('Drop email files on the Email check screen.'); return; }
        if (!/\.(eml|msg|txt)$/i.test(f.name)) { self.say('Drop an .eml or .msg file (Outlook: drag the message to the desktop first).'); return; }
        var r = new FileReader(); r.onload = function () { self.eRun({ Name: f.name, B64: b64(r.result) }, f.name); }; r.readAsArrayBuffer(f);
      });
      this.mounted2();
    }
    mounted2() {
      var self = this; this.refresh(); this.loadCases(); this.loadUpd(); this.loadIt(true);
      // definitions update by themselves at start when there is internet and they are more than a day old
      call('netCheck').then(function (n) {
        self.setState({ appNet: !!n.Online, eNet: !!n.Online });
        if (!n.Online) { return; }
        call('defsStatus').then(function (d) { if (!d.Version || d.AgeDays >= 1) { self.defsUpdate(true); } }).catch(function () {});
      }).catch(function () {}); window.addEventListener('resize', function () { self.setState({}); }); setInterval(function () { if (self.state.fStep === 4 && self.state.appRun) { self.setState({}); } }, 1000); }
    refresh() {
      var self = this;
      call('info').then(function (i) { self.setState({ appInfo: i }); }).catch(function (e) { self.say(e.message); });
      call('reports').then(function (r) { self.setState({ appReports: r.Items || [] }); }).catch(function () {});
      // 7.5: what this computer can do; on macOS and Linux the Windows-only screens are greyed out with the reason
      call('capabilities').then(function (c) {
        self.setState({ appCaps: c });
        if (!c || c.Os === 'windows') { self.refreshWindows(); }
      }).catch(function () { self.refreshWindows(); });
    }
    // ----- collect from this computer (7.5 F2): tccollect on this Mac or Linux computer, straight into the open case
    clLoad() {
      var self = this; this.setState({ clLoading: true, clView: this.state.clView === 'running' ? 'running' : 'setup' });
      call('collectSetup', { Profile: this.state.clProfile || '' }).then(function (r) { self.setState({ clSetup: r, clLoading: false, clProfile: self.state.clProfile || r.Profile }); }, function (e) { self.setState({ clLoading: false }); self.say(e.message); });
    }
    clReplan(p) {
      var self = this;
      call('collectSetup', { Profile: p, Live: this.state.clLive !== false, Private: !!this.state.clPriv }).then(function (r) { self.setState({ clSetup: r }); }, function (e) { self.say(e.message); });
    }
    clStartRun(a) {
      var self = this; this.setState({ clStarting: true });
      call('collectStart', a).then(function (r) {
        self.setState({ clStarting: false, clRun: r.Run, clView: 'running', clStatus: { Run: r.Run, State: 'running', Stage: 'starting', Count: 0, Done: 0, Seconds: 0, Recent: [], LogDays: a.LogDays, Admin: a.Admin, Users: a.Users, Profile: '' }, clResult: null });
        self.clPoll();
      }, function (e) { self.setState({ clStarting: false }); self.say(e.message); });
    }
    clPoll() {
      var self = this, run = this.state.clRun; if (!run) { return; }
      call('collectStatus', { Run: run }).then(function (st) {
        if (self.state.clRun !== run) { return; }
        self.setState({ clStatus: st });
        if (st.State === 'running') { setTimeout(function () { self.clPoll(); }, 1500); return; }
        if (st.State === 'failed') { self.setState({ clView: 'failed', clFail: st.Message }); return; }
        call('collectResult', { Run: run }).then(function (r) {
          self.setState({ clView: 'done', clResult: r, toast: 'Collection verified and added to ' + r.CaseName + '.' });
          self.loadCases();
        }, function (e) { self.setState({ clView: 'failed', clFail: e.message }); });
      }, function (e) { setTimeout(function () { self.clPoll(); }, 3000); });
    }
    clStopRun() { var self = this; call('collectStop', { Run: this.state.clRun }).then(function () { self.setState({ clStatus: Object.assign({}, self.state.clStatus, { Stopping: true }) }); }, function (e) { self.say(e.message); }); }
    clAgainRun() { this.setState({ clView: 'setup', clResult: null, clStatus: null, clRun: '', clFail: '' }); this.clLoad(); }
    clPrivacy() { var self = this; call('collectPrivacy').then(function () { self.say('System Settings is open at Full Disk Access. Add traceCORE, then check this Mac again.'); }, function (e) { self.say(e.message); }); }
    clFolder() { var r = this.state.clResult; if (r && r.Folder) { var self = this; call('open', { Path: r.Folder }).catch(function (e) { self.say(e.message); }); } }
    capOff(key) { var c = this.state.appCaps; if (!c || !c.Unavailable) { return null; } var l = list(c.Unavailable); for (var i = 0; i < l.length; i++) { if (l[i].Screen === key) { return l[i]; } } return null; }
    refreshWindows() {
      var self = this;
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
        self.setState({ appSetup: t, fUsers: users, appUserPaths: paths, fChecks: on, fScanFolder: t.ScanFolder || '', fSaveTo: t.SaveTo || '', fBank: t.BankDefault || '', fStm: t.StatementsDefault || '', fTerms: t.Terms || '', fCase: t.Case || self.state.fCase });
      }).catch(function (e) { self.say('Could not read this computer: ' + e.message); });
    }
    go(screen, extra) {
      if (this.capOff(screen)) { super.go('unavail', { unKey: screen }); return; }
      if (CLASSIC[screen]) {
        var self = this;
        call('classic', { Script: CLASSIC[screen] }).then(function () { self.say(CLASSIC_NAME[screen] + ' opens in its own window in this build. It moves into this window in the next update.'); }, function (e) { self.say(e.message); });
        return;
      }
      super.go(screen, extra);
      if (screen === 'health') { this.hcLoad(extra); }
      if (screen === 'usage') { this.usLoad(extra); }
      if (screen === 'evidence') { this.evLoad(); }
      if (screen === 'diag') { this.dgLoad(); }
      if (screen === 'library') { this.alLoad(); }
      if (screen === 'collect' && this.state.clView !== 'running') { this.clLoad(); }
      if (screen === 'offline') { this.offLoad(); }
      if (screen === 'case') { this.ctLoad(); }
      if (screen === 'settings') { this.loadComponents(); this.loadSettings(); this.loadKeys(); this.crLoad(); }
      if (screen === 'email') { this.loadEmailList(); this.checkNet(); if (!extra || !extra.eQuick) { this.setState({ eQuick: false }); } }
      if (screen === 'cases') { this.loadCases(); }
      if (screen === 'upd') { this.loadUpd(); this.loadGh(); this.drvLoad(false); }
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
      call('diagnostics').then(function (z) { self.say('Diagnostics saved: ' + (z && z.Name ? z.Name : String(z)) + ' in Reports (File Explorer shows it). Send this file for support; it has logs only, no evidence.'); }, function (e) { self.say(e.message); });
    }
    // ----- diagnostics (Phase 15a)
    // ----- exchange packages (7.5 C2): verify (exVerify), add to a case (exAdd), export a run (exExport); nothing in a package is opened.
    exRun(path) {
      var self = this; this.setState({ exBusy: true, exErr: '' });
      return call('exVerify', { Path: path }).then(function (r) { self.setState({ exBusy: false, exRes: r }); return r; }, function (e) { self.setState({ exBusy: false, exErr: e.message }); return null; });
    }
    exPick(kind) {
      var self = this;
      call(kind === 'zip' ? 'pickFile' : 'pickFolder', kind === 'zip' ? { Filter: 'Zip files (*.zip)|*.zip|All files (*.*)|*.*' } : {}).then(function (p) { if (p) { self.exRun(p); } }, function (e) { self.say(e.message); });
    }
    exVerifyPath(p) { super.go('verify', { exRes: null }); if (p) { this.exRun(p); } }
    exSave() {
      var self = this, x = this.state.exRes; if (!x) { return; }
      call('pickFolder', {}).then(function (o) { if (!o) { return; } call('exSaveReport', { Path: x.Path, Out: o }).then(function (r) { self.say('Report saved: ' + r.Report); }, function (e) { self.say(e.message); }); }, function (e) { self.say(e.message); });
    }
    exAddFromVerify() { var x = this.state.exRes; if (x) { this.setState({ exDlg: { mode: 'add', res: x, caseName: x.OpenCase, matter: '', caseId: '' } }); } }
    exAddPick(k) {
      var self = this; if (!k) { return; }
      call('pickFile', { Filter: 'Exchange package (*.zip; manifest.json)|*.zip;manifest.json|All files (*.*)|*.*' }).then(function (p) {
        if (!p) { return; }
        self.setState({ exDlg: { mode: 'add', res: null, caseName: k.name, matter: k.matter, caseId: k.caseId, busy: true } });
        call('exVerify', { Path: p }).then(function (r) { self.setState({ exDlg: Object.assign({}, self.state.exDlg, { res: r, busy: false }) }); }, function (e) { self.setState({ exDlg: Object.assign({}, self.state.exDlg, { err: e.message, busy: false }) }); });
      }, function (e) { self.say(e.message); });
    }
    exAddConfirm() {
      var self = this, d = this.state.exDlg; if (!d || !d.res || d.busy) { return; }
      this.setState({ exDlg: Object.assign({}, d, { busy: true, err: '' }) });
      call('exAdd', { Path: d.res.Path, Matter: d.matter || '', Case: d.caseId || '' }).then(function (r) { self.setState({ exDlg: null }); if (r.Tree) { try { self.applyCases({ Json: r.Tree }); } catch (x) { self.loadCases(); } } self.say(r.Message); },
        function (e) { self.setState({ exDlg: Object.assign({}, self.state.exDlg, { busy: false, err: e.message }) }); });
    }
    exExportOpen(r, k) {
      var self = this; if (!r[3]) { return; }
      this.setState({ exDlg: { mode: 'export', runName: r[0] + ' · ' + r[1], run: r[3], out: '', zip: true, size: '', matter: k.matter, caseId: k.caseId } });
      call('exRunSize', { Run: r[3] }).then(function (z) { var d = self.state.exDlg; if (d && d.run === r[3]) { self.setState({ exDlg: Object.assign({}, d, { size: z.Files + ' files · ' + (z.Bytes / 1048576).toFixed(1) + ' MB' }) }); } }, function () {});
    }
    exPickOut() { var self = this; call('pickFolder', {}).then(function (o) { if (o) { self.setState({ exDlg: Object.assign({}, self.state.exDlg, { out: o }) }); } }, function (e) { self.say(e.message); }); }
    exExportGo() {
      var self = this, d = this.state.exDlg; if (!d || !d.out || d.busy) { return; }
      this.setState({ exDlg: Object.assign({}, d, { busy: true, err: '' }) });
      call('exExport', { Matter: d.matter, Case: d.caseId, Run: d.run, Out: d.out, Zip: d.zip !== false }).then(function (r) { self.setState({ exDlg: null }); if (r.Tree) { try { self.applyCases({ Json: r.Tree }); } catch (x) {} } self.say('Package written: ' + (r.Zip || r.Package) + ' (' + r.Files + ' files). The export is in the custody log.'); },
        function (e) { self.setState({ exDlg: Object.assign({}, self.state.exDlg, { busy: false, err: e.message }) }); });
    }
    // ----- artifact library (7.5 B3): the definitions pack in use, read from traceCORE (artifactsList, artifactsDef).
    alLoad() {
      var self = this;
      this.setState({ alErr: '' });
      call('artifactsList').then(function (r) { self.alCache = null; self.setState({ alData: r, alDet: {} }); }, function (e) { self.setState({ alErr: 'Could not read the artifact definitions: ' + e.message }); });
    }
    alGet(id) {
      var self = this; if (!id || (this.state.alDet || {})[id] || this.alAsking === id) { return; }
      this.alAsking = id;
      call('artifactsDef', { Id: id }).then(function (r) { self.alAsking = ''; var o = Object.assign({}, self.state.alDet || {}); o[id] = { Def: r.Def, Where: list(r.Where) }; self.setState({ alDet: o }); }, function (e) { self.alAsking = ''; self.say(e.message); });
    }
    alModel() {
      var self = this, d = this.state.alData;
      if (!d) { return { info: {}, pin: null, items: [], error: this.state.alErr || '', det: function () { return null; } }; }
      if (!this.alCache || this.alCache.src !== d) {
        var items = list(d.Items).map(function (x) { return { id: x.id, name: x.name, platform: x.platform, validation: x.validation, sensitivity: x.sensitivity, categories: list(x.categories), questions: list(x.questions), origin: x.origin, default_collect: !!x.default_collect, sel: x.sel || '', find: x.find || '', isNew: !!x.isNew }; });
        var counts = { all: items.length, windows: 0, macos: 0, linux: 0 }; items.forEach(function (x) { counts[x.platform] = (counts[x.platform] || 0) + 1; });
        this.alCache = { src: d, items: items, counts: counts };
      }
      var info = d.Info || {};
      return { info: info, pin: d.Pin || null, items: this.alCache.items, counts: this.alCache.counts, error: info.Available === false ? 'No artifact definitions were found in this build.' : (this.state.alErr || ''),
        det: function (id) { var c = (self.state.alDet || {})[id]; if (!c) { setTimeout(function () { self.alGet(id); }, 0); return null; } return c; } };
    }
    dgLoad() { var self = this; call('diagSummary').then(function (r) { self.setState({ appDg: JSON.parse(r.Json) }); }, function (e) { self.say('Could not read the run logs: ' + e.message); }); }
    dgModel() {
      var t = this.state.appDg; if (!t) { return { runs: 0, days: 14, items: [], cats: [], env: [] }; }
      return { runs: t.Runs, days: t.Days, items: list(t.Items).map(function (d) { return { cat: d.Cat, key: d.Key, kind: d.Kind, title: d.Title, help: d.Help, where: d.Where }; }),
        cats: list(t.Categories).map(function (c) { return [c.Key, c.Label + ' ' + c.Count]; }), env: list(t.Env).map(function (e) { return [e.K, e.V || '–']; }) };
    }
    // ----- evidence timeline (Phase 15c): the same engine (Evidence-Run.ps1), in this window
    evLoad() {
      var self = this; clearTimeout(this.evTimer);
      call('evSetup').then(function (r) {
        var s = self.state, st = { appEvSetup: r };
        if (!s.evKnownX) { st.evKnownX = list(r.Known).map(function (k) { return { value: k.Value, type: k.Type, label: k.Label, trust: k.Trust, note: k.Note }; }); }
        if (!s.evFilesX) { st.evFilesX = []; }
        self.setState(st);
        if (r.Running) { self.setState({ evSession: r.Running }); self.evPoll(); }
        else if (r.Last && !s.evSession) { self.setState({ evSession: r.Last.Session }); if (r.Last.Read) { self.evLoadRecords(r.Last.Built ? 'build' : 'check'); } if (r.Last.Built) { self.evLoadResult(); } }
      }, function (e) { self.say(e.message); });
    }
    evSetMeta(k, v) { var o = {}; o[{ case: 'evCaseX', examiner: 'examiner', window: 'evWindowX' }[k]] = v; this.setState(o); }
    evAddFileX() {
      var self = this, z = (this.state.appEvSetup || {}).Zone || 'Local';
      call('pickFile', { Filter: 'Records (*.csv;*.xlsx;*.txt;*.pdf;*.png;*.jpg;*.jpeg;*.bmp;*.tif;*.tiff;*.gif)|*.csv;*.xlsx;*.txt;*.pdf;*.png;*.jpg;*.jpeg;*.bmp;*.tif;*.tiff;*.gif|All files (*.*)|*.*', Start: 'last' }).then(function (p) {
        if (!p) { return; } return call('evGuess', { Path: p }).then(function (g) {
          var kb = g.Bytes > 1048576 ? (g.Bytes / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(g.Bytes / 1024)) + ' KB', ext = (g.Name.split('.').pop() || '').toUpperCase();
          self.setState({ evFilesX: (self.state.evFilesX || []).concat([{ path: g.Path, name: g.Name, size: ext + ' · ' + kb, kind: g.Kind, zone: z, engine: 'Auto', person: '' }]), evMsg: '' }); });
      }).catch(function (e) { self.say(e.message); });
    }
    evSetFile(i, k, v) { var a = (this.state.evFilesX || []).slice(); a[i] = Object.assign({}, a[i]); a[i][k] = v; this.setState({ evFilesX: a }); }
    evRemoveFile(i) { var a = (this.state.evFilesX || []).slice(); a.splice(i, 1); this.setState({ evFilesX: a }); }
    evKnownRowsOut() { return (this.state.evKnownX || []).map(function (k) { return { Value: k.value, Type: k.type, Label: k.label, Trust: k.trust, Note: k.note }; }); }
    evReadFiles() {
      var self = this, s = this.state, f = s.evFilesX || [];
      if (!f.length) { this.setState({ evMsg: 'Add at least one file.', evMsgKind: 'err' }); return; }
      call('evRead', { Case: s.evCaseX || '', Examiner: s.examiner || '', Files: f.map(function (x) { return { Path: x.path, Kind: x.kind, Zone: x.zone, Engine: x.engine, Person: x.person }; }), Known: this.evKnownRowsOut() }).then(function (r) {
        self.setState({ evSession: r.Session, appEvRecords: null, evRowsX: null, appEvResult: null, appEvPic: null, evBad: [], evMsg: '', appEvStatus: { State: 'running', Percent: 0, Text: 'Starting', Mode: 'Extract', Error: '' } }); self.evPoll(); }, function (e) { self.setState({ evMsg: e.message, evMsgKind: 'err' }); });
    }
    evPoll() {
      var self = this; clearTimeout(this.evTimer); var ses = this.state.evSession; if (!ses) { return; }
      call('evStatus', { Session: ses }).then(function (st) {
        if (self.state.evSession !== ses) { return; } self.setState({ appEvStatus: st });
        if (st.State === 'done') { if (st.Mode === 'Build') { self.evLoadResult(true); } else { self.evLoadRecords('check', true); } return; }
        if (st.State === 'running' && self.state.screen === 'evidence') { self.evTimer = setTimeout(function () { self.evPoll(); }, 1500); }
      }, function (e) { self.say(e.message); });
    }
    evStopRun() { var self = this; call('evStop', { Session: this.state.evSession }).then(function () { self.evPoll(); }, function (e) { self.say(e.message); }); }
    evLoadRecords(tab, justNow) {
      var self = this;
      call('evRecords', { Session: this.state.evSession }).then(function (r) { var t = JSON.parse(r.Json);
        self.setState({ appEvRecords: t, evRowsX: list(t.Rows).map(function (x) { return Object.assign({}, x); }), evKnownX: list(t.Known).map(function (k) { return { value: k.Value, type: k.Type, label: k.Label, trust: k.Trust, note: k.Note }; }), evWindowX: String(t.Window || 15),
          evFolderSel: {}, evCaseX: t.Case, examiner: t.Examiner || self.state.examiner, evTab: tab || 'check', evBad: [], evMsg: '', toast: justNow ? 'Files read. Copies and their SHA-256 are in the review folder; the originals were not changed. Check each row against its source.' : self.state.toast }); },
        function (e) { self.say(e.message); });
    }
    evLoadResult(justNow) {
      var self = this;
      call('evResult', { Session: this.state.evSession }).then(function (r) { var t = JSON.parse(r.Json); self.setState({ appEvResult: t, evTab: justNow ? 'build' : self.state.evTab, toast: justNow ? 'Timeline built. The report and the PDF are saved in the review folder.' : self.state.toast }); }, function () {});
    }
    evPick(id) {
      var self = this, row = (this.state.evRowsX || []).filter(function (x) { return x.Id === id; })[0]; this.setState({ evSel: id });
      if (!row || !row.Image) { this.setState({ appEvPic: null }); return; }
      call('evPicture', { Session: this.state.evSession, Image: row.Image }).then(function (p) {
        var b = String(row.Box || '').split(',').map(Number), box = b.length === 4 && p.Width && p.Height ? [b[0] / p.Width * 100, b[1] / p.Height * 100, b[2] / p.Width * 100, b[3] / p.Height * 100].map(function (n) { return n.toFixed(2); }) : null;
        self.setState({ appEvPic: { data: p.Data, name: p.Name, box: box } }); }, function () { self.setState({ appEvPic: null }); });
    }
    evRowSet(id, k, v) { var a = (this.state.evRowsX || []).map(function (x) { if (x.Id !== id) { return x; } var y = Object.assign({}, x); y[k] = v; if (k !== 'Include') { y.Check = ''; } return y; }); this.setState({ evRowsX: a, evSel: id }); }
    evAddRowX() { var a = (this.state.evRowsX || []).slice(), n = 1; while (a.some(function (x) { return x.Id === 'm' + n; })) { n++; } a.unshift({ Id: 'm' + n, Include: 'yes', Kind: 'Event', Time: '', Action: '', Detail: '', SourceFile: '(typed by examiner)', Engine: 'manual', Check: '', Image: '', Box: '' }); this.setState({ evRowsX: a, evSel: 'm' + n }); }
    evDelRowX() { var sel = this.state.evSel; if (!sel) { this.say('Choose a row first.'); return; } this.setState({ evRowsX: (this.state.evRowsX || []).filter(function (x) { return x.Id !== sel; }), evSel: '' }); }
    evSaveRows(then) {
      var self = this;
      return call('evSave', { Session: this.state.evSession, Rows: this.state.evRowsX || [] }).then(function (r) {
        self.setState({ evBad: list(r.Bad), evMsg: r.Message, evMsgKind: r.Saved ? 'ok' : 'err', evTab: r.Saved ? self.state.evTab : 'check' }); if (r.Saved && then) { then(); } return r.Saved; }, function (e) { self.say(e.message); });
    }
    evKnownSet(i, k, v) { var a = (this.state.evKnownX || []).slice(); a[i] = Object.assign({}, a[i]); a[i][k] = v; this.setState({ evKnownX: a }); }
    evKnownAddRow() { this.setState({ evKnownX: (this.state.evKnownX || []).concat([{ value: '', type: 'IP', label: '', trust: 'Unknown', note: '' }]) }); }
    evUnlistedAdd() {
      var self = this; if (!this.state.evSession || !this.state.appEvRecords) { this.say('Read the files first.'); return; }
      call('evUnlisted', { Session: this.state.evSession, Known: this.evKnownRowsOut() }).then(function (r) { var add = list(r.Rows).map(function (k) { return { value: k.Value, type: k.Type, label: k.Label, trust: k.Trust, note: k.Note }; });
        self.setState({ evKnownX: (self.state.evKnownX || []).concat(add), toast: add.length ? add.length + ' value' + (add.length === 1 ? '' : 's') + ' added. Give each a label and a trust level, then Save.' : 'Every phone number and IP address in the records is already listed.' }); }, function (e) { self.say(e.message); });
    }
    evKnownSave(asDefault) { var self = this; call('evKnown', { Session: this.state.appEvRecords ? this.state.evSession : '', Rows: this.evKnownRowsOut(), AsDefault: !!asDefault }).then(function (r) { self.setState({ toast: r.Message }); }, function (e) { self.say(e.message); }); }
    evToggleFolder(n) { var o = Object.assign({}, this.state.evFolderSel || {}); o[n] = !o[n]; this.setState({ evFolderSel: o }); }
    evBuildRun() {
      var self = this, s = this.state; if (!s.appEvRecords) { this.setState({ evBuildMsg: 'Read and check the files first.', evMsgKind: 'err' }); return; }
      var folders = Object.keys(s.evFolderSel || {}).filter(function (k) { return s.evFolderSel[k]; });
      this.evSaveRows(function () {
        call('evKnown', { Session: s.evSession, Rows: self.evKnownRowsOut() }).then(function () { return call('evBuild', { Session: s.evSession, Window: parseInt(s.evWindowX, 10) || 15, Folders: folders }); }).then(function () {
          self.setState({ evBuildMsg: '', appEvStatus: { State: 'running', Percent: 0, Text: 'Starting', Mode: 'Build', Error: '' } }); self.evPoll(); }, function (e) { self.setState({ evBuildMsg: e.message, evMsgKind: 'err' }); });
      });
    }
    evToCaseRun() {
      var self = this; if (!this.state.appEvRecords) { this.say('Read and check the files first.'); return; }
      this.evSaveRows(function () { call('evKnown', { Session: self.state.evSession, Rows: self.evKnownRowsOut() }).then(function () { return call('evToCase', { Session: self.state.evSession }); }).then(function (r) { self.setState({ toast: r.Message }); }, function (e) { self.say(e.message); }); });
    }
    evOpen(kind) { var t = this.state.appEvResult; if (kind === 'pdf') { if (t && (t.Pdf || t.Html)) { this.open(t.Pdf || t.Html, false); } return; } if (t) { this.open(t.Folder, false); } }
    evModel() {
      var s = this.state, su = s.appEvSetup || {}, st = s.appEvStatus, R = s.appEvRecords, res = s.appEvResult;
      var src = { SignIn: 'Sign-in log', Call: 'Calls', Text: 'Texts', Data: 'Data', Statement: 'Statement', Known: 'Known', Event: 'Other' };
      var rows = (s.evRowsX || []).map(function (r) {
        var vk = r.Kind === 'SignIn' ? 'IP' : (r.Kind === 'Call' || r.Kind === 'Text') ? 'Number' : r.Kind === 'Known' ? (r.IP ? 'IP' : r.Number ? 'Number' : 'User') : r.IP ? 'IP' : r.Number ? 'Number' : '';
        var wk = r.Kind === 'Statement' ? 'Detail' : 'Action', ocr = /^ocr/i.test(r.Engine || '') || !!r.Image;
        return { id: r.Id, time: r.Time || '', what: r[wk] || '', whatKey: wk, src: src[r.Kind] || r.Kind || 'Other', include: r.Include !== 'no', ocr: ocr, needs: !!r.Check && (ocr || r.Check !== 'Read by OCR - compare with the picture'),
          check: r.Check && r.Check !== 'Read by OCR - compare with the picture' ? r.Check : '', valueKey: vk, value: vk ? (r[vk] || '') : '', valueLabel: { IP: 'IP address', Number: 'Phone number', User: 'User or email' }[vk] || '' }; });
      return { caseName: s.evCaseX || '', examiner: s.examiner || '', kinds: list(su.Kinds).map(function (k) { return { id: k.Id, name: k.Name }; }), zones: list(su.Zones),
        files: s.evFilesX || [], busy: st && (st.State === 'running' || st.Error) ? { state: st.State, pct: st.Percent, text: (st.Mode === 'Build' ? 'Building the timeline: ' : 'Reading the files: ') + st.Text, err: st.Error ? 'Stopped: ' + st.Error : '' } : null,
        read: !!R, rows: rows, sel: s.evSel || '', bad: list(s.evBad), pic: s.appEvPic || null, known: s.evKnownX || [], window: s.evWindowX || '15',
        folders: list(su.Folders).map(function (f) { return { name: f.Name, kind: f.Kind, when: f.When, on: !!(s.evFolderSel || {})[f.Name] }; }),
        result: res ? { summary: res.Summary + (res.Unlisted ? ' ' + res.Unlisted + ' value' + (res.Unlisted === 1 ? '' : 's') + ' not in the known list.' : ''), rows: list(res.Rows).map(function (x) { return { time: x.Time, src: x.Record, what: x.What + (x.Label ? ' (' + x.Label + ')' : '') + (x.Detail && x.Record !== 'Phone call' ? ' · ' + x.Detail : '') }; }) } : null };
    }
    // ----- case timeline (Phase 15d): the same engine (V72-Case, Draft, Review, Publish), in this window
    ctLoad() {
      var self = this;
      call('ctList').then(function (r) { self.setState({ appCtList: list(r.Items) }); }, function (e) { self.say(e.message); });
      if (this.state.ctSlug) { this.ctOpen(this.state.ctSlug); }
    }
    ctOpen(slug, tab) {
      var self = this;
      return call('ctCase', { Slug: slug }).then(function (r) {
        var c = JSON.parse(r.Json), st = { ctSlug: slug, appCt: c, ctMsg: '', ctMsgReview: '' };
        if (slug !== self.state.ctSlug || !self.state.ctCs) {
          st.ctCs = { matter: c.Matter, org: c.Organization, accounts: c.Accounts, computers: c.Computers, people: c.People, zone: c.Zone, ps: c.PeriodStart, pe: c.PeriodEnd, ms: c.MainStart, me: c.MainEnd, still: c.StillToObtain };
          st.ctLabels = list(c.Labels).map(function (l) { return { Value: l.Value, Type: l.Type, Label: l.Label, Trust: l.Trust, Note: l.Note }; });
          st.ctSel = ''; st.ctZone = 'Case'; st.ctZoneCheck = null; st.caseTab = tab || (list(c.Rows).length ? 'review' : 'evidence'); st.filter = 'all'; st.ctAddOpen = false; st.ctRunsOpen = false;
        }
        var rows = list(c.Rows), sel = st.ctSel !== undefined ? st.ctSel : self.state.ctSel;
        if (!rows.some(function (x) { return x.Id === sel; })) { var first = rows.filter(function (x) { return x.NeedsReview; })[0] || rows[0]; st.ctSel = first ? first.Id : ''; st.ctEdit = first ? first.Edit : ''; }
        self.setState(st);
        if ((st.ctSel || self.state.ctSel)) { self.ctRowLoad(st.ctSel || self.state.ctSel); }
        return c;
      }, function (e) { self.say(e.message); self.setState({ ctSlug: '' }); });
    }
    ctReload(msg, where) { var self = this; this.ctOpen(this.state.ctSlug).then(function () { if (msg) { var o = {}; o[where || 'toast'] = msg; if (where) { o.ctMsgKind = 'ok'; } self.setState(o); } }); }
    ctRowLoad(id) { var self = this; this.setState({ ctRowInfo: null }); call('ctRow', { Slug: this.state.ctSlug, Id: id }).then(function (r) { if (self.state.ctSel === id) { self.setState({ ctRowInfo: r }); } }, function () {}); }
    ctPick(id) { var r = list(this.state.appCt && this.state.appCt.Rows).filter(function (x) { return x.Id === id; })[0]; this.setState({ ctSel: id, ctEdit: r ? r.Edit : '' }); this.ctRowLoad(id); }
    ctErr(e, where) { var o = {}; o[where || 'ctMsg'] = e.message; o.ctMsgKind = 'err'; this.setState(o); }
    ctCreate() {
      var self = this, s = this.state;
      var a = { Name: s.ctnName || '', Organization: s.ctnOrg || '', From: s.ctnFrom || '', To: s.ctnTo || '', Zone: s.ctnZone || 'Eastern', Accounts: s.ctnAccounts || '', Computers: s.ctnComputers || '', People: s.ctnPeople || '' };
      call('ctNew', a).then(function (r) { self.setState({ ctNewOpen: false, ctnMsg: '', ctCs: null }); self.ctOpen(r.Slug, 'evidence').then(function () { self.setState({ toast: 'Case timeline created in Cases. Add the evidence you were given, then make the first draft.' }); }); },
        function (e) { self.setState({ ctnMsg: e.message, ctnMsgKind: 'err' }); });
    }
    ctAddSource() {
      var self = this, s = this.state;
      var a = { Slug: s.ctSlug, File: s.ctaFile || '', Code: s.ctaCode || '', Type: s.ctaType || 'SignIn', Description: s.ctaDesc || '', Zone: s.ctaZone || 'Case', Person: s.ctaPerson || '' };
      this.setState({ ctMsg: 'Copying, fingerprinting and reading ' + (a.Code || 'the file') + ' …', ctMsgKind: '' });
      call('ctAddSource', a).then(function (r) { self.setState({ ctAddOpen: false, ctaFile: '', ctaCode: '', ctaDesc: '', ctaPerson: '' }); self.ctReload(r.Message, 'ctMsg'); }, function (e) { self.ctErr(e); });
    }
    ctRunsShow() { var self = this; this.setState({ ctRunsOpen: true, ctAddOpen: false, ctRuns: null }); call('ctRuns').then(function (r) { self.setState({ ctRuns: list(r.Items) }); }, function (e) { self.ctErr(e); }); }
    ctAddRun(folder) {
      var self = this; this.setState({ ctMsg: 'Reading the incident trace run …', ctMsgKind: '' });
      call('ctAddRun', { Slug: this.state.ctSlug, Folder: folder }).then(function (r) { self.setState({ ctRunsOpen: false }); self.ctReload(r.Message, 'ctMsg'); }, function (e) { self.ctErr(e); });
    }
    ctSaveSettings() {
      var self = this, c = this.state.ctCs || {};
      call('ctSettings', { Slug: this.state.ctSlug, Matter: c.matter, Organization: c.org, Accounts: c.accounts, Computers: c.computers, People: c.people, Zone: c.zone, PeriodStart: c.ps, PeriodEnd: c.pe, MainStart: c.ms, MainEnd: c.me, StillToObtain: c.still })
        .then(function (r) { self.ctReload(r.Message + ' Update the draft to use them.', 'ctMsg'); }, function (e) { self.ctErr(e); });
    }
    ctSaveLabels() {
      var self = this;
      call('ctLabels', { Slug: this.state.ctSlug, Rows: this.state.ctLabels || [] }).then(function (r) { self.setState({ ctLabels: null }); self.ctOpen(self.state.ctSlug).then(function (c) { self.setState({ toast: r.Message, ctLabels: list(c.Labels).map(function (l) { return { Value: l.Value, Type: l.Type, Label: l.Label, Trust: l.Trust, Note: l.Note }; }) }); }); }, function (e) { self.say(e.message); });
    }
    ctDraft() {
      var self = this; this.setState({ ctMsgReview: 'Merging the records and drafting the rows …', ctMsgKind: '' });
      call('ctDraft', { Slug: this.state.ctSlug }).then(function (r) { self.setState({ caseTab: 'review' }); self.ctReload(r.Message, 'ctMsgReview'); }, function (e) { self.ctErr(e, 'ctMsgReview'); });
    }
    ctSaveRow(patch, note) {
      var self = this, id = this.state.ctSel; if (!id) { return; }
      var a = Object.assign({ Slug: this.state.ctSlug, Id: id }, patch);
      call('ctSaveRow', a).then(function (r) { self.ctReload(note || r.Message); }, function (e) { self.say(e.message); });
    }
    ctLink(approve) {
      var self = this, info = this.state.ctRowInfo; if (!info || !info.Link) { return; }
      call('ctLink', { Slug: this.state.ctSlug, StatementId: info.Link.StatementId, Approve: approve, Id: this.state.ctSel }).then(function (r) { self.ctReload(r.Message); }, function (e) { self.say(e.message); });
    }
    ctPublish(draft, checked) {
      var self = this; this.setState({ ctPublishing: true, toast: 'Publishing …' });
      call('ctPublish', { Slug: this.state.ctSlug, Draft: !!draft, Zone: this.state.ctZone || 'Case', ZoneChecked: !!checked }).then(function (r) {
        self.setState({ ctPublishing: false });
        if (list(r.ZoneCheck).length) { self.setState({ ctZoneCheck: list(r.ZoneCheck), toast: '' }); return; }
        self.setState({ ctZoneCheck: null }); self.ctReload(r.Message);
      }, function (e) { self.setState({ ctPublishing: false, toast: '' }); self.say(e.message); });
    }
    ctView(v) {
      var self = this, s = this.state, c = s.appCt, open = !!(s.ctSlug && c);
      var set = function (k) { return function (e) { var o = {}; o[k] = e.target.value; self.setState(o); }; };
      var setIn = function (obj, k) { return function (e) { var o = Object.assign({}, s[obj] || {}); o[k] = e.target.value; var x = {}; x[obj] = o; self.setState(x); }; };
      v.windowTitle = 'Case timeline' + (open ? ' - ' + c.Matter : '') + (v.internal ? ' - Internal edition' : '');
      v.ctChoose = !open; v.ctOpenCase = open; v.ctShowBack = open;
      v.ctBack = function () { self.setState({ ctSlug: '', appCt: null, ctCs: null }); self.ctLoad(); };
      v.ctList = list(s.appCtList).map(function (x) {
        var st = !x.Rows ? (x.Sources ? ['NOT DRAFTED', 'gray'] : ['EMPTY', 'gray']) : (x.NeedsReview ? [x.NeedsReview + ' NEED REVIEW', 'orange'] : ['ALL REVIEWED', 'green']);
        return { name: x.Name, sub: [x.Organization, x.Sources + ' source' + (x.Sources === 1 ? '' : 's'), x.Rows + ' rows', x.Last ? 'last published v' + x.Last.N + ' (' + x.Last.Status.toLowerCase() + ') ' + x.Last.When.slice(0, 10) : 'not published'].filter(Boolean).join(' · '), state: st[0], pill: pill(st[1]), open: function () { self.setState({ ctCs: null }); self.ctOpen(x.Slug); } };
      });
      v.ctListEmpty = !v.ctList.length;
      v.ctNewOpen = !!s.ctNewOpen;
      v.ctOpenNew = function () { var pad = function (n) { return (n < 10 ? '0' : '') + n; }, d = new Date(), d0 = new Date(); d0.setDate(d0.getDate() - 14); var iso = function (x) { return x.getFullYear() + '-' + pad(x.getMonth() + 1) + '-' + pad(x.getDate()); };
        self.setState({ ctNewOpen: true, ctnName: '', ctnOrg: s.org || '', ctnFrom: iso(d0), ctnTo: iso(d), ctnZone: 'Eastern', ctnAccounts: '', ctnComputers: '', ctnPeople: '', ctnMsg: '' }); };
      ['Name', 'Org', 'From', 'To', 'Zone', 'Accounts', 'Computers', 'People'].forEach(function (k) { v['ctn' + k] = s['ctn' + k] || ''; v['ctnSet' + k] = set('ctn' + k); });
      v.ctnMsg = s.ctnMsg || ''; v.ctnMsgStyle = msg(s.ctnMsgKind);
      v.ctnCreate = function () { self.ctCreate(); }; v.ctnCancel = function () { self.setState({ ctNewOpen: false }); };
      if (!open) { return; }
      var rows = list(c.Rows), sum = c.Summary || {}, held = list(c.Held), vers = list(c.Versions);
      var pending = rows.filter(function (r) { return r.NeedsReview; }).length;
      v.ctTitle = c.Matter;
      v.ctSub = [c.Organization, c.Accounts, c.Computers, c.MainStart ? 'main period ' + c.MainStart + ' – ' + c.MainEnd : '', c.Zone].filter(Boolean).join(' · ');
      v.caseTabs = [['evidence', 'Case and evidence'], ['numbers', 'Known numbers and IPs'], ['review', 'Review the timeline'], ['publish', 'Publish']].map(function (t) {
        return { label: t[1] + (t[0] === 'review' && pending ? ' · ' + pending : ''), on: s.caseTab === t[0], style: seg(s.caseTab === t[0]), go: function () { self.setState({ caseTab: t[0] }); } };
      });
      v.tabEvidence = s.caseTab === 'evidence'; v.tabNumbers = s.caseTab === 'numbers'; v.tabReview = s.caseTab === 'review'; v.tabPublish = s.caseTab === 'publish';
      v.ctMsg = s.ctMsg || ''; v.ctMsgReview = s.ctMsgReview || ''; v.ctMsgStyle = msg(s.ctMsgKind);
      v.caseZoneWord = c.Zone; v.caseZoneVal = 'Case';
      // evidence
      v.sources = list(c.Sources).map(function (x) {
        return { id: x.Code, name: x.Description, sub: x.Type + ' · ' + x.Records + ' record' + (x.Records === 1 ? '' : 's') + (x.NeedsChecking ? ', ' + x.NeedsChecking + ' to check' : '') + (x.Person ? ' · ' + x.Person : '') + ' · ' + x.File, hasZone: true, zone: x.Zone,
          state: x.Held ? 'HELD – SET THE TIME ZONE' : 'IMPORTED', pill: pill(x.Held ? 'red' : 'green'), canReread: true,
          reread: function () { call('ctReread', { Slug: s.ctSlug, Code: x.Code }).then(function (r) { self.ctReload(r.Message, 'ctMsg'); }, function (e) { self.ctErr(e); }); },
          setZone: function (e) { call('ctZone', { Slug: s.ctSlug, Code: x.Code, Zone: e.target.value }).then(function (r) { self.ctReload(r.Message, 'ctMsg'); }, function (e2) { self.ctErr(e2); }); } };
      }).concat(list(c.Runs).map(function (r) { return { id: 'PC', name: (r.Computer || 'Computer') + ' incident trace ' + r.Run, sub: r.Records + ' records in the case period · Windows logs (UTC), shown in the case zone', hasZone: false, zone: 'Case', state: 'IMPORTED', pill: pill('green'), canReread: false, reread: function () {}, setZone: function () {} }; }));
      v.noSources = !v.sources.length;
      v.addSource = function () { self.setState({ ctAddOpen: true, ctRunsOpen: false, ctaType: s.ctaType || 'SignIn', ctaZone: s.ctaZone || 'Case', ctMsg: '' }); };
      v.reimport = function () { self.ctRunsShow(); };
      v.saveCaseSettings = function () { self.ctSaveSettings(); };
      v.ctAddOpen = !!s.ctAddOpen; v.ctaFile = s.ctaFile || 'No file chosen';
      ['Code', 'Type', 'Zone', 'Person', 'Desc'].forEach(function (k) { v['cta' + k] = s['cta' + k] || (k === 'Type' ? 'SignIn' : (k === 'Zone' ? 'Case' : '')); v['ctaSet' + k] = set('cta' + k); });
      v.ctaPick = function () { call('pickFile', { Filter: 'Records (*.csv;*.xlsx;*.txt;*.pdf;*.png;*.jpg;*.jpeg)|*.csv;*.xlsx;*.txt;*.pdf;*.png;*.jpg;*.jpeg|All files (*.*)|*.*' }).then(function (p) { if (p) { self.setState({ ctaFile: p }); } }, function (e) { self.say(e.message); }); };
      v.ctaAdd = function () { self.ctAddSource(); }; v.ctaCancel = function () { self.setState({ ctAddOpen: false }); };
      v.ctRunsOpen = !!s.ctRunsOpen; v.ctRuns = list(s.ctRuns).map(function (r) { return { name: r.Name, when: r.When, add: function () { self.ctAddRun(r.Path); } }; }); v.ctRunsEmpty = s.ctRuns !== null && s.ctRuns !== undefined && !v.ctRuns.length;
      v.ctrPick = function () { call('pickFolder', {}).then(function (p) { if (p) { self.ctAddRun(p); } }, function (e) { self.say(e.message); }); };
      v.ctrCancel = function () { self.setState({ ctRunsOpen: false }); };
      v.ctShowSettings = true;
      var cs = s.ctCs || {}; v.cs = {};
      [['matter', 'Matter'], ['org', 'Org'], ['accounts', 'Accounts'], ['computers', 'Computers'], ['people', 'People'], ['zone', 'Zone'], ['ps', 'Ps'], ['pe', 'Pe'], ['ms', 'Ms'], ['me', 'Me'], ['still', 'Still']].forEach(function (k) { v.cs[k[0]] = cs[k[0]] || ''; v.cs['set' + k[1]] = setIn('ctCs', k[0]); });
      // known numbers and IPs
      var labs = s.ctLabels || [];
      var setLab = function (i, k) { return function (e) { var a = labs.slice(); a[i] = Object.assign({}, a[i]); a[i][k] = e.target.value; self.setState({ ctLabels: a }); }; };
      v.numbers = labs.map(function (l, i) { return { value: l.Value, kind: (l.Type || 'Value') + (l.Note ? ' · ' + l.Note : ''), label: l.Label, edit: setLab(i, 'Label'), trust: l.Trust || 'Unknown', setTrust: setLab(i, 'Trust') }; });
      v.numAddShow = true; v.numNew = s.numNew || ''; v.setNumNew = set('numNew');
      v.numAdd = function () { var t = (s.numNew || '').trim(); if (!t) { return; } if (labs.some(function (l) { return l.Value === t; })) { self.say(t + ' is already listed.'); return; }
        var type = /^\d{1,3}(\.\d{1,3}){3}$/.test(t) || /:/.test(t) ? 'IP' : (/@/.test(t) ? 'Email' : (/^[+\d][\d\s().-]{6,}$/.test(t) ? 'Phone' : 'Other'));
        self.setState({ ctLabels: labs.concat([{ Value: t, Type: type, Label: '', Trust: 'Unknown', Note: '' }]), numNew: '' }); };
      v.saveNumbers = function () { self.ctSaveLabels(); };
      // review
      var f = s.filter || 'all';
      v.filters = [['all', 'All ' + rows.length], ['review', 'Needs review ' + pending], ['hl', 'Highlighted ' + rows.filter(function (r) { return r.Highlight; }).length], ['out', 'Left out ' + rows.filter(function (r) { return r.Out; }).length]].map(function (x) { return { label: x[1], on: f === x[0], style: chip(f === x[0]), go: function () { self.setState({ filter: x[0] }); } }; });
      var vis = rows.filter(function (r) { return f === 'review' ? r.NeedsReview : (f === 'hl' ? r.Highlight : (f === 'out' ? r.Out : true)); });
      var lastDay = '';
      var badge = function (r) { if (r.Out) { return ['LEFT OUT', 'gray']; } if (r.Status === 'changed') { return ['CHANGED – REVIEW', 'orange']; } if (r.Status === 'new') { return ['NEW – REVIEW', 'orange']; } if (r.Status === 'no longer supported') { return ['NO LONGER SUPPORTED – REVIEW', 'red']; } if (r.NeedsReview) { return ['LINK – REVIEW', 'orange']; } if (r.Edit) { return ['EDITED BY YOU', 'blue']; } return [r.Status === 'reviewed' ? 'REVIEWED' : '', 'green']; };
      v.rowList = vis.map(function (r) {
        var on = s.ctSel === r.Id, b = badge(r), shown = r.Edit || r.Draft, head = r.Section !== lastDay ? r.Section : ''; lastDay = r.Section;
        return { dayHead: head, t: r.T, time: r.Time, record: r.Record + (r.Address ? ' · ' + r.Address : ''), preview: shown.length > 140 ? shown.slice(0, 138) + '…' : shown, on: on, badge: b[0] === 'REVIEWED' ? '' : b[0], badgeStyle: pill(b[1]),
          style: 'width: 100%; display: flex; gap: 12px; align-items: flex-start; padding: 12px 20px; border: 0; border-top: 1px solid #e5e5ea; text-align: left; ' + (on ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : (r.Highlight ? 'background: #fff7f2;' : 'background: transparent;')) + (r.Out ? ' opacity: 0.6;' : ''),
          pick: function () { self.ctPick(r.Id); } };
      });
      v.noRows = !v.rowList.length; v.rowsHead = rows.length ? '' : 'No rows yet: add evidence, then make the first draft.';
      v.ctShowDraftBtn = true; v.ctDraftLabel = c.Drafted ? 'Update the draft' : 'Make the first draft'; v.ctDraft = function () { self.ctDraft(); };
      var cur = rows.filter(function (r) { return r.Id === s.ctSel; })[0] || { Id: '', T: '', Section: '', Time: '', Draft: 'Choose a row.', Edit: '', Out: false, Status: '', NeedsReview: false };
      var info = s.ctRowInfo && s.ctRowInfo.Id === cur.Id ? s.ctRowInfo : null, cb = badge(cur), link = info && info.Link;
      v.sel = { t: cur.T, day: cur.Section, time: cur.Time, draft: cur.Draft, statusText: cb[0] || 'DRAFT', badgeStyle: pill(cb[1]),
        records: info ? list(info.Records).map(function (x) { return { t: x.T, src: x.Src, text: x.Text + (x.Ref ? ' · ' + x.Ref : '') }; }) : [], recCount: info ? list(info.Records).length : '…',
        hasLink: !!link, linkMinutes: link ? link.Minutes : '', linkText: link ? link.Statement : '', approve: function () { self.ctLink(true); }, decline: function () { self.ctLink(false); } };
      v.editText = s.ctEdit || ''; v.onEdit = set('ctEdit');
      v.keepOn = !cur.Out; v.outOn = !!cur.Out; v.keepStyle = seg(!cur.Out); v.outStyle = seg(!!cur.Out);
      v.setKeep = function () { if (cur.Out) { self.ctSaveRow({ Out: false }, cur.T + ' kept.'); } };
      v.setOut = function () { if (!cur.Out) { self.ctSaveRow({ Out: true }, cur.T + ' left out of the published timeline (it stays in the case).'); } };
      v.saveRow = function () { self.ctSaveRow({ Edit: s.ctEdit || '', Out: !!cur.Out }); };
      v.useDraft = function () { self.setState({ ctEdit: '' }); self.ctSaveRow({ Edit: '' }, cur.T + ': the tool\'s draft is used.'); };
      var ids = rows.map(function (r) { return r.Id; }), at = ids.indexOf(cur.Id), nextId = '';
      for (var i = 1; i <= ids.length; i++) { var cand = rows[(at + i) % ids.length]; if (cand && cand.NeedsReview && cand.Id !== cur.Id) { nextId = cand.Id; break; } }
      v.noneLeft = !nextId; v.nextStyle = 'min-height: 44px; padding: 0 20px; border-radius: 999px; border: 0; background: transparent; font-weight: 600; ' + (nextId ? 'color: #0a6cdb;' : 'color: #6c6c70;');
      v.nextReview = function () { if (nextId) { self.ctPick(nextId); } };
      // publish
      var blocked = pending > 0 || held.length > 0 || !rows.length, kept = rows.filter(function (r) { return !r.Out; });
      var zoneWord = !s.ctZone || s.ctZone === 'Case' ? c.Zone : s.ctZone;
      v.pubHeading = !rows.length ? 'Nothing to publish yet' : (pending ? pending + (pending === 1 ? ' row still needs' : ' rows still need') + ' review' : (held.length ? 'A source has no time zone' : 'Ready to publish'));
      v.pubStats = [[kept.length, 'rows will print', false], [sum.Highlighted || 0, 'highlighted', false], [sum.Edited || 0, 'edited by you', false], [pending, 'still need review', pending > 0]].map(function (x) { return { n: x[0], label: x[1], numStyle: 'font-size: 26px; font-weight: 700; ' + (x[2] ? 'color: #a11b12;' : '') }; });
      v.pubNote = blocked ? 'A version can be published once every row has been reviewed and every source has a time zone. A draft can be published any time and is marked Draft on every page.' : 'Every row has been reviewed. Row numbers stay fixed across versions; new rows get letters.';
      v.blocked = blocked; v.finalStyle = primary(!blocked && !s.ctPublishing); v.nextVersion = (vers.length ? vers[0].N : 0) + 1;
      v.publishFinal = function () { if (!blocked && !s.ctPublishing) { self.ctPublish(false, false); } };
      v.publishDraft = function () { if (rows.length && !s.ctPublishing) { self.ctPublish(true, false); } };
      v.goReviewNeeded = function () { self.setState({ caseTab: 'review', filter: 'review' }); };
      v.pubZone = s.ctZone || 'Case'; v.pubZoneWord = zoneWord; v.setPubZone = function (e) { self.setState({ ctZone: e.target.value, ctZoneCheck: null }); };
      v.heldNote = held.length ? held.join(', ') + ' has no time zone set, so its records are held out of the timeline. Set it on Case and evidence, or publish as a draft.' : '';
      var zc = list(s.ctZoneCheck);
      v.zoneCheckOpen = zc.length > 0;
      v.zoneCheckTitle = zc.length + (zc.length === 1 ? ' row you edited has' : ' rows you edited have') + ' times converted to ' + zoneWord + '. Check before publishing:';
      v.zoneCheckRows = zc.map(function (z) { return { t: z.T, before: z.Before, after: z.After }; });
      v.confirmZone = function () { self.ctPublish(false, true); };
      v.cancelZone = function () { self.setState({ ctZoneCheck: null, caseTab: 'review' }); };
      v.pubSample = false;
      v.versionList = vers.map(function (x) { return { v: 'v' + x.N, tag: x.Final ? 'FINAL' : (x.Draft ? 'DRAFT' : ''), tagStyle: pill(x.Final ? 'green' : 'gray'), zone: x.Zone, text: x.Rows + ' rows' + (x.Status && !x.Final && !x.Draft ? ' · ' + x.Status : ''), when: x.When, openLabel: x.Pdf ? 'Open PDF' : 'Open page',
        open: function () { self.open(x.Pdf || x.Html || x.Folder, false); }, hasFolder: true, folder: function () { self.open(x.Folder, false); } }; });
      v.noVersions = !vers.length;
      v.previewRows = kept.slice(0, 5).map(function (r) { return { t: r.T, time: r.Time, orig: '', shows: r.Edit || r.Draft }; });
      v.previewStatus = (blocked ? 'Draft' : 'Final') + ', ' + new Date().toLocaleDateString('en-US');
      v.previewFooter = blocked ? 'Draft' : 'Final';
      v.pvTitle = c.Matter + ': Timeline of Events' + (c.MainStart ? ', ' + c.MainStart + ' – ' + c.MainEnd : '');
      v.pvSub = [c.Organization, c.Accounts ? 'User accounts ' + c.Accounts : '', c.Computers ? 'Computer ' + c.Computers : ''].filter(Boolean).join(' · ');
      v.pvSources = list(c.Sources).map(function (x) { return x.Code + ' ' + x.Description; }).concat(list(c.Runs).length ? ['computer records'] : []).join(' · ') || 'none yet';
      v.pvDay = kept.length ? kept[0].Section : ''; v.pvFoot = c.Matter; v.pvPages = '';
    }
    // ----- offline examination (Phase 15d): the same worker (PE-Run.ps1), in this window. Keys go to Windows and are dropped.
    offLoad() {
      var self = this; clearTimeout(this.offTimer);
      call('offSetup').then(function (r) {
        var st = { appOffSetup: r }, drives = list(r.Drives);
        if (!drives.some(function (d) { return d.Id === self.state.oSel; })) { var w = drives.filter(function (d) { return d.Windows && !d.Tool; })[0] || drives.filter(function (d) { return d.Locked; })[0] || drives[0]; st.oSel = w ? w.Id : ''; }
        self.setState(st);
        if (r.Running) { self.setState({ offRun: r.Running, oStage: 'running' }); self.offPoll(); }
        else if (self.state.oStage === 'running') { self.setState({ oStage: 'setup' }); }
      }, function (e) { self.say(e.message); });
    }
    offDrive() { var s = this.state; return list(s.appOffSetup && s.appOffSetup.Drives).filter(function (d) { return d.Id === s.oSel; })[0]; }
    oUnlock() {
      var self = this, s = this.state, d = this.offDrive(); if (!d) { return; }
      var secret = s.oSecret; this.setState({ oSecret: '', oUnlockErr: '', oBusy: true });
      call('offUnlock', { Letter: d.Letter, ByKey: !!s.oByKey, Secret: secret }).then(function (r) {
        var su = Object.assign({}, self.state.appOffSetup, { Drives: r.Drives });
        self.setState({ appOffSetup: su, oUnlockOpen: false, oShow: false, oBusy: false, toast: r.Message });
      }, function (e) { self.setState({ oUnlockErr: e.message, oBusy: false }); });
      secret = null;
    }
    oStart() {
      var self = this, s = this.state, d = this.offDrive();
      if (!d) { this.setState({ oMsg: 'Select a drive first.', oMsgKind: 'err' }); return; }
      var a = { Letter: d.Letter, Evidence: !!s.oEvid, Browsers: !!s.oBrowser, UpdateDb: !!s.oWu, Deleted: !!s.oDel, Health: !!s.oHealth, Days: +s.oDays || 30, CaseNumber: s.oCase || '', Examiner: s.examiner || '' };
      call('offStart', a).then(function (r) { self.setState({ offRun: r.Run, oStage: 'running', appOffStatus: null, appOffResult: null, oMsg: '', toast: '' }); self.offPoll(); },
        function (e) { self.setState({ oMsg: e.message, oMsgKind: 'err' }); });
    }
    offPoll() {
      var self = this; clearTimeout(this.offTimer); var run = this.state.offRun; if (!run) { return; }
      call('offStatus', { Run: run }).then(function (st) {
        if (self.state.offRun !== run) { return; }
        self.setState({ appOffStatus: st });
        if (st.State !== 'running') { self.offShow(run); return; }
        if (self.state.screen === 'offline') { self.offTimer = setTimeout(function () { self.offPoll(); }, 2000); }
      }, function (e) { self.say(e.message); });
    }
    offStop() { var self = this; call('offStop', { Run: this.state.offRun }).then(function () { self.offPoll(); }, function (e) { self.say(e.message); }); }
    offShow(run) {
      var self = this;
      call('offResult', { Run: run }).then(function (r) { self.setState({ appOffResult: r, oStage: 'done', toast: r.State === 'done' ? 'Finished. Everything is saved on the tool USB in Reports.' : '' }); }, function (e) { self.say(e.message); });
    }
    offOpen(kind) {
      var r = this.state.appOffResult; if (!r) { return; }
      if (kind === 'report' && this.state.appOffSetup && this.state.appOffSetup.InPE) { this.say('Restart the computer with the Restart button in the classic window, or with Windows PE\'s own restart.'); return; }
      var p = kind === 'folder' ? r.Folder : (r.Html || r.Pdf || r.Folder); if (p) { this.open(p, false); }
    }
    offAgain() { this.setState({ oStage: 'setup', offRun: '', appOffStatus: null, appOffResult: null }); this.offLoad(); }
    offModel() {
      var s = this.state, su = s.appOffSetup || { Drives: [], InPE: false }, st = s.appOffStatus, r = s.appOffResult;
      return {
        pe: !!su.InPE,
        drives: list(su.Drives).map(function (d) { return { id: d.Id, letter: d.Letter, name: d.Name, sub: d.Sub, bitlocker: d.BitLocker !== 'Off', unlocked: !!d.Unlocked || (d.BitLocker !== 'Off' && !d.Locked), windows: d.Windows, tool: !!d.Tool }; }),
        status: st ? { pct: st.Percent, text: st.Text, left: st.Left } : null,
        result: r ? { state: r.State, error: r.Error, html: r.Html, rows: list(r.Rows).map(function (x) { return [x.K, x.V]; }), findings: list(r.Findings).map(function (f) { return { p: f.P, title: f.Title }; }) } : null
      };
    }
    // ----- computer usage timeline (Phase 15b): the same engine (Usage-Run.ps1), in this window
    usLoad(extra) {
      var self = this; clearTimeout(this.usTimer);
      call('usageSetup').then(function (r) {
        var users = list(r.Users), s = self.state, pad = function (n) { return (n < 10 ? '0' : '') + n; }, iso = function (d) { return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()); };
        var st = { appUsSetup: r };
        if (!s.appUsSetup) { var d1 = new Date(), d0 = new Date(); d0.setDate(d0.getDate() - 13); st.uFrom = iso(d0); st.uTo = iso(d1); st.uSchedule = ''; st.uSites = ''; }
        if (!users.some(function (u) { return u.Name === s.uUser; })) { st.uUser = users.length ? users[0].Name : ''; }
        self.setState(st);
        if (r.Running) { self.setState({ usRun: r.Running, uStage: 'running' }); self.usPoll(); }
        else if (extra && extra.uStage === 'results') { self.usShowRun(''); }
        else if (s.uStage === 'running' && !s.appUsStatus) { self.setState({ uStage: 'form' }); }
      }, function (e) { self.say(e.message); });
    }
    buildUsage() {
      var self = this, s = this.state;
      var a = { User: s.uUser, From: s.uFrom, To: s.uTo, WorkStart: s.uStart, WorkEnd: s.uEnd, WorkDays: s.uWorkDays || [1, 2, 3, 4, 5], Sites: s.uSites || '', Claims: s.uSchedule || '', KeepFull: !!s.uFullUrls, Shadow: s.uShadow !== false, CaseNumber: s.uCase || '', Examiner: s.examiner || '' };
      call('usageStart', a).then(function (r) { self.setState({ usRun: r.Run, uStage: 'running', appUsStatus: null, appUsResult: null, uMsg: '', toast: '' }); self.usPoll(); },
        function (e) { self.setState({ uMsg: e.message, uMsgKind: 'err' }); });
    }
    usPoll() {
      var self = this; clearTimeout(this.usTimer); var run = this.state.usRun; if (!run) { return; }
      call('usageStatus', { Run: run }).then(function (st) {
        if (self.state.usRun !== run) { return; }
        self.setState({ appUsStatus: st });
        if (st.State === 'done') { self.usShowRun(run, true); return; }
        if (st.State === 'running' && self.state.screen === 'usage') { self.usTimer = setTimeout(function () { self.usPoll(); }, 2000); }
      }, function (e) { self.say(e.message); });
    }
    usStop() { var self = this; call('usageStop', { Run: this.state.usRun }).then(function () { self.setState({ toast: 'Stopped. Nothing was changed on this computer.' }); self.usPoll(); }, function (e) { self.say(e.message); }); }
    usShowRun(run, justNow) {
      var self = this;
      call('usageResult', run ? { Run: run } : {}).then(function (r) { var t = JSON.parse(r.Json); self.setState({ appUsResult: t, usRun: t.Run, uStage: 'results', uTab: 'summary', uDay: 0, toast: justNow ? 'Timeline built. The report and the PDF summary are saved in Reports.' : self.state.toast }); }, function (e) { self.say(e.message); });
    }
    usOpen(kind) { var t = this.state.appUsResult; if (!t) { return; } var p = kind === 'pdf' ? (t.Pdf || t.Html) : t.Folder; if (p) { this.open(p, false); } }
    usPickSchedule() { var self = this; call('pickFile', { Filter: 'CSV files (*.csv)|*.csv' }).then(function (p) { if (p) { self.setState({ uSchedule: p, uMsg: '', uMsgKind: '' }); } }, function (e) { self.say(e.message); }); }
    usTemplate() { var self = this; call('usageTemplate').then(function (r) { self.setState({ uSchedule: r.Path, uMsg: 'Template created and selected (it opens in Notepad). Replace the example rows with the schedule you were given, save, then build the timeline.', uMsgKind: 'ok' }); }, function (e) { self.say(e.message); }); }
    usModel() {
      var su = this.state.appUsSetup, st = this.state.appUsStatus, r = this.state.appUsResult;
      var M = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
      var day = function (w) { return w ? M[+w.slice(5, 7) - 1] + ' ' + (+w.slice(8, 10)) : ''; };
      var clock = function (hm) { if (!hm) { return ''; } var h = +hm.slice(0, 2), m = hm.slice(3, 5); return (h % 12 || 12) + ':' + m + ' ' + (h < 12 ? 'AM' : 'PM'); };
      var span = function (a, b) { if (!a) { return ''; } var e = new Date(b.replace(' ', 'T')); e.setMinutes(e.getMinutes() - 1); return day(a) + ' – ' + M[e.getMonth()] + ' ' + e.getDate() + ', ' + e.getFullYear(); };
      var mins = function (n) { n = Math.round(n); return n >= 60 ? Math.floor(n / 60) + ' h ' + (n % 60) + ' m' : n + ' m'; };
      var m = { users: list(su && su.Users).map(function (u) { return { v: u.Name, last: u.LastSignIn ? day(u.LastSignIn) + ', ' + u.LastSignIn.slice(0, 4) : '' }; }), status: null, result: null };
      if (st) { m.status = { pct: st.Percent, text: st.State === 'running' ? st.Text : (st.State === 'done' ? 'Finished' : 'Stopped at ' + st.Percent + '%'), left: st.Left, state: st.State, err: st.Error, user: st.User, period: span(st.From, st.To) }; }
      else if (this.state.uStage === 'running') { m.status = { pct: 0, text: 'Starting', left: '', state: 'running', err: '', user: this.state.uUser, period: '' }; }
      if (r) {
        var col = { High: '#ff3b30', Medium: '#ff9500' };
        m.result = { user: r.User, sub: span(r.From, r.To) + ' · work hours ' + clock(r.WorkStart) + '–' + clock(r.WorkEnd) + ' · ' + r.Computer, lead: r.Lead, avg: r.AvgWorkDayHours, outside: r.OutsideDays, nonWork: r.NonWorkPct, sites: r.Sites, keepFull: r.KeepFull, warnings: list(r.Warnings),
          points: list(r.Concerns).map(function (c) { return [col[c.Level] || '#8e8e93', c.Title + (c.Detail ? '. ' + c.Detail : '')]; }).concat(list(r.Normal).map(function (x) { return ['#0a6cdb', x]; }), list(r.Notes).map(function (x) { return ['#8e8e93', x]; }), r.HasClaims ? [] : [['#8e8e93', 'No claimed schedule was given.']]),
          claims: list(r.Claims).map(function (c) { return { when: day(c.Start) + ' · ' + clock(c.Start.slice(11, 16)) + '–' + clock(c.End.slice(11, 16)), activity: c.Activity, expected: c.Expected, match: c.Match }; }),
          cats: list(r.Categories).map(function (c) { return [c.Name, c.Pct]; }),
          days: list(r.Days).map(function (d) { return { day: d.Day, label: d.Label, work: d.WorkHours, other: d.OtherHours, firstInput: d.FirstInput ? clock(d.FirstInput.slice(0, 5)) : '', lastInput: d.LastInput ? clock(d.LastInput.slice(0, 5)) : '', inUse: d.InUseHours, outside: d.OutsideMinutes, locked: d.LockedMinutes, pages: d.Pages }; }),
          top: list(r.TopSites).map(function (x) { var how = []; if (x.Clicked) { how.push(x.Clicked + ' from links'); } if (x.Typed) { how.push(x.Typed + ' typed'); } if (x.FromOther) { how.push(x.FromOther + ' from other programs'); } return { site: x.Site, cat: x.Category, time: mins(x.Minutes), visits: x.Visits, how: how.join(', ') }; }),
          searchNote: r.Searches + ' search' + (r.Searches === 1 ? '' : 'es') + ' and ' + r.Pages + ' pages opened in the period; the full lists are in the report, searches.csv and pages-opened.csv.' };
      }
      return m;
    }
    // ----- IT health check (Phase 15a): the same check engine (Health-Run.ps1), in this window
    hcLoad(extra) {
      var self = this; clearTimeout(this.hcTimer);
      call('healthSetup').then(function (r) {
        self.setState({ appHcSetup: r, examiner: self.state.examiner });
        if (r.Running) { self.setState({ hcRun: r.Running, health: 'running' }); self.hcPoll(); }
        else if (extra && extra.health === 'results') { self.hcShowLast(); }
        else if (self.state.health === 'running' && !self.state.appHcStatus) { self.setState({ health: 'start' }); }
      }, function (e) { self.say(e.message); });
    }
    startHealth() {
      var self = this, s = this.state, areas = Object.keys(s.hcAreas).filter(function (k) { return s.hcAreas[k]; });
      var a = { Areas: areas, Options: s.opt, Ticket: s.hcTicket || '', Examiner: s.hcTech || s.examiner || '', Reason: s.hcReason || '' };
      if (s.healthDays === 'set') { a.From = s.hcFrom; a.To = s.hcTo; } else { a.Days = parseInt(s.healthDays, 10) || 30; }
      call('healthStart', a).then(function (r) {
        self.setState({ hcRun: r.Run, health: 'running', appHcStatus: null, appHcResult: null, toast: r.Note || '' }); self.hcPoll();
      }, function (e) { self.say(e.message); });
    }
    hcPoll() {
      var self = this; clearTimeout(this.hcTimer); var run = this.state.hcRun; if (!run) { return; }
      call('healthStatus', { Run: run }).then(function (st) {
        if (self.state.hcRun !== run) { return; }
        self.setState({ appHcStatus: st });
        if (st.State === 'done') { self.hcShowRun(run, true); return; }
        if (st.State === 'running' && self.state.screen === 'health') { self.hcTimer = setTimeout(function () { self.hcPoll(); }, 2000); }
      }, function (e) { self.say(e.message); });
    }
    hcStop() { var self = this; call('healthStop', { Run: this.state.hcRun }).then(function () { self.setState({ toast: 'Check stopped. Nothing was changed on this computer.' }); self.hcPoll(); }, function (e) { self.say(e.message); }); }
    hcShowRun(run, justNow) {
      var self = this;
      call('healthResult', run ? { Run: run } : {}).then(function (r) { var t = JSON.parse(r.Json); self.setState({ appHcResult: t, hcRun: t.Run, health: 'results', toast: justNow ? 'Check finished. The report and the PDF are saved in Reports.' : self.state.toast }); }, function (e) { self.say(e.message); });
    }
    hcShowLast() { this.hcShowRun('', false); }
    hcOpen(kind) {
      var t = this.state.appHcResult; if (!t) { return; }
      var p = kind === 'pdf' ? t.Pdf : kind === 'fix' ? (t.Fix ? t.Fix.Path : '') : t.Folder; if (p) { this.open(p, kind === 'fix'); }
    }
    hcRebuildLast() {
      var self = this, last = (this.state.appHcSetup || {}).Last; if (!last) { return; }
      call('healthRebuild', { Run: last.Run }).then(function (r) { self.say('Rebuilding the report from its saved data into ' + r.Run + ' beside the original. Nothing is read from this computer.');
        var tries = 0; var wait = function () { tries++; call('healthResult', { Run: r.Run }).then(function (x) { var t = JSON.parse(x.Json); self.setState({ appHcResult: t, health: 'results', toast: 'Report rebuilt.' }); }, function () { if (tries < 30) { setTimeout(wait, 2000); } }); };
        setTimeout(wait, 2000); }, function (e) { self.say(e.message); });
    }
    hcModel() {
      var su = this.state.appHcSetup, st = this.state.appHcStatus, r = this.state.appHcResult;
      if (!su) { return { computer: '', note: '', lastLabel: '', status: null, result: null }; }
      var note = (su.Admin ? '' : 'Not running as administrator: the Security log, disk health, BitLocker and several settings cannot be read. Close traceCORE and open it again as administrator. ') + (su.CaseOpen ? 'A case is open, so the Fix-it script is not written.' : '');
      var M = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
      var m = { computer: su.Computer, note: note.trim(), lastLabel: su.Last ? 'Open last results (' + su.Last.When.replace(/, \d{4}$/, '') + ')' : '', status: null, result: null };
      if (st) { m.status = { pct: st.Percent, area: st.Area, text: st.State === 'running' ? st.Text : (st.State === 'done' ? 'Finished' : 'Stopped at ' + st.Percent + '%'), left: st.Left, state: st.State, err: st.Error,
        areas: list(st.Areas).map(function (a) { return { name: a.Name, status: a.Status }; }), log: list(st.Log).map(function (l) { return { t: l.T, text: l.Text, kind: l.Kind }; }) }; }
      else { m.status = { pct: 0, area: 'Starting', text: 'Starting the check', left: '', state: 'running', err: '', areas: [], log: [] }; }
      if (r) {
        var short = { Performance: 'Performance', Security: 'Security', Updates: 'Updates', Hardware: 'Hardware', Network: 'Network' };
        m.result = { head: r.Headline, when: 'Checked ' + r.Checked + (r.Period ? ' · ' + r.Period : '') + ' · ' + r.Counts,
          note: r.NotAdmin ? 'Not run as administrator: a partial check. Run it again as administrator for the full picture.' : (r.Gaps ? r.Gaps + ' source' + (r.Gaps === 1 ? '' : 's') + ' could not be read; the report lists them.' : ''),
          scores: [['Overall', r.OverallScore]].concat(list(r.Scores).map(function (x) { return [short[x.Area] || x.Name, x.Score]; })),
          findings: list(r.Findings).map(function (f) { return { id: f.Id, p: f.P, area: f.Area, title: f.Title, text: f.Found, action: f.Action, source: f.Source || 'the check\'s own records', todo: f.Todo }; }),
          fix: r.Fix ? { name: r.Fix.Name, items: list(r.Fix.Items), manual: r.Fix.Manual } : null,
          products: list(r.Security && r.Security.Products).map(function (x) { return { type: x.Type, name: x.Name, note: '', state: String(x.State || '').toUpperCase(), kind: x.On ? 'green' : 'gray', defs: x.UpToDate === 'Yes' ? 'Up to date' : (x.UpToDate || '–'), path: x.Path, sig: x.Signer ? (x.SigOk ? 'Valid · ' : 'NOT VALID · ') + x.Signer : '', ok: x.SigOk }; }),
          history: list(r.Security && r.Security.History).map(function (x) { return { time: x.Time, kind: String(x.Kind || '').toUpperCase(), k: x.Kind === 'Off' ? 'orange' : 'green', what: x.What, src: x.Source }; }) };
        var np = m.result.products.length; m.result.secSource = 'Windows Security Center · ' + np + ' product' + (np === 1 ? '' : 's') + ' registered';
      }
      return m;
    }
    open(path, select) { var self = this; call('open', { Path: path, Select: !!select }).catch(function (e) { self.say(e.message); }); }
    pick(kind, key) {
      var self = this;
      call(kind === 'folder' ? 'pickFolder' : 'pickFile', { Filter: 'CSV files (*.csv)|*.csv' }).then(function (p) { if (p) { var o = {}; o[key] = p; self.setState(o); } }).catch(function (e) { self.say(e.message); });
    }

    // ----- email check (7.3)
    loadEmailList() { var self = this; call('emailList').then(function (r) { self.setState({ appEmailItems: r.Items || [] }); }).catch(function () {}); }
    checkNet() { var self = this; call('netCheck').then(function (r) { self.setState({ appNet: !!r.Online, eNet: !!r.Online }); }).catch(function () { self.setState({ appNet: false, eNet: false }); }); }
    eRun(args, label) {
      var self = this;
      if (this.state.eStage === 'checking') { return; }
      this.setState({ screen: 'email', eStage: 'checking', ePct: 5, eFileLabel: label || 'the email', toast: '' });
      this.tick('emailRun', 120, function () { var p = Math.min(92, self.state.ePct + 3); self.setState({ ePct: p }); return self.state.eStage === 'checking'; });
      if (this.state.eQuick) { args.Quick = true; }
      call('emailCheck', args).then(function (r) {
        self.stop('emailRun');
        try { JSON.parse(r.Json); } catch (x) { throw new Error('The email check returned no report.'); }
        self.setState({ appEmailRep: JSON.parse(r.Json), appEmailFolder: r.Folder, eStage: 'report', ePct: 100, eRowSel: '', eTab: 'checks', ePasteMode2: false });
        self.loadEmailList();
      }).catch(function (e) { self.stop('emailRun'); var pm = !!self.state.ePasteMode2; self.setState({ eStage: pm ? 'paste' : 'pick', ePasteErr: pm ? e.message : '', ePasteMode2: false }); if (!pm) { self.say(e.message); } });
    }
    eShow(folder) {
      var self = this;
      call('emailReport', { Folder: folder }).then(function (r) { self.setState({ screen: 'email', appEmailRep: JSON.parse(r.Json), appEmailFolder: r.Folder, eStage: 'report', eRowSel: '', eTab: 'checks' }); }, function (e) { self.say(e.message); });
    }
    eUpdate() {
      var self = this, s = this.state;
      if (!s.appEmailFolder || s.eUpdating) { return; }
      var locked = s.appKeys && s.appKeys.Exists && !s.kpSession;
      this.setState({ eUpdating: true, eUpdPct: 0 });
      this.tick('emailOnline', 300, function () { self.setState({ eUpdPct: Math.min(95, self.state.eUpdPct + 2) }); return !!self.state.eUpdating; });
      call('emailOnline', { Folder: s.appEmailFolder, Passphrase: s.kpSession || '' }).then(function (r) {
        self.stop('emailOnline');
        self.setState({ eUpdating: false, appEmailRep: JSON.parse(r.Json), eRowSel: '' });
        self.say('Online checks added' + (locked ? '. Your API keys were locked, so only the free lookups ran – unlock them in Settings › Online lookups.' : '.'));
        self.loadEmailList();
      }, function (e) { self.stop('emailOnline'); self.setState({ eUpdating: false }); self.say('Online checks could not run: ' + e.message); });
    }
    // ----- clients › matters › cases (7.3)
    loadCases() { var self = this; if (!this.state.invChoices) { call('invChoices').then(function (c) { self.setState({ invChoices: c }); }).catch(function () {}); } call('casesTree').then(function (r) { self.applyCases(r); }).catch(function (e) { self.say('Could not read the cases: ' + e.message); }); call('caseLegacy').then(function (r) { self.setState({ appLegacy: r.Items || [] }); }).catch(function () {}); }
    applyCases(r) {
      var t = JSON.parse(r.Json); var open = t.Open ? t.Open.Matter + '/' + t.Open.Case : '';
      var st = { appCases: t, cmOpen: open }; var self = this; this.cpFor = null; this.rpFor = null;
      if (this.state.appCases && open !== this.state.cmOpen) { setTimeout(function () { self.refresh(); }, 0); }
      if (this.state.cmSel === 'c:' || !this.state.cmSel) { st.cmSel = open ? 'k:' + open : (t.Clients && t.Clients.length ? 'c:' + t.Clients[0].Id : 'c:'); }
      if (t.Open && t.Open.Blocked) { st.cmOpen = ''; }
      if (t.Prompt) { st.lkPrompt = t.Prompt; st.lkReason = ''; if (t.Prompt.Matter) { st.cmSel = 'k:' + t.Prompt.Matter + '/' + t.Prompt.Case; } }
      if (t.StoreCheck && !(this.state.appCases && this.state.appCases.StoreCheck)) { st.cmChkShow = false; }
      if (t.Prompt && t.Prompt.Kind === 'unlock') { st.ulPass = ''; st.ulErr = ''; st.ulBusy = false; }
      if (t.Swept && !this.crSweptSaid) { this.crSweptSaid = true; var sw = [].concat(t.Swept), okN = sw.filter(function (x) { return x.Ok; }).length;
        this.say(okN ? okN + ' encrypted case' + (okN === 1 ? ' was' : 's were') + ' left decrypted (traceCORE ended or the drive was removed while open) and ' + (okN === 1 ? 'has' : 'have') + ' been checked and sealed again. Logged in the custody log.' : 'An encrypted case left decrypted could not be sealed: see Diagnostics.'); }
      this.setState(st); this.lkBeat();
    }
    cmModel() {
      var t = this.state.appCases; if (!t) { return []; }
      var list = function (a) { return a ? (Array.isArray(a) ? a : [a]) : []; };
      var fmtSize = function (n) { return n > 1048576 ? (n / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1024)) + ' KB'; };
      var matter = function (m) {
        var au = m.Authority || null, doc = au && au.Doc ? au.Doc.Name + ' · SHA-256 ' + String(au.Doc.SHA256 || '').slice(0, 4).toLowerCase() + '…' + String(au.Doc.SHA256 || '').slice(-4).toLowerCase() : '';
        var auth = au && m.AuthOk ? { by: au.By, role: au.Role || '–', how: au.How, date: au.Date || 'date not given', dateIso: au.Date || '', doc: doc || 'No proof attached', scope: au.Scope, notScope: au.NotScope || '–' } : null;
        return { id: m.Slug, name: m.Name, period: m.PeriodStart ? m.PeriodStart + (m.PeriodEnd ? ' – ' + m.PeriodEnd : '') : '', tz: m.TimeZone || '', color: '#0a6cdb', raw: m, auth: auth,
          inputs: list(m.Inputs).map(function (i) { return [i.Code, i.Description || i.File, i.Records ? i.Records + ' rows' : fmtSize(i.Bytes || 0), (i.Added || '').slice(0, 16) + (i.By ? ' · ' + i.By.split('\\').pop() : ''), (i.SHA256 || '').slice(0, 4).toLowerCase() + '…' + (i.SHA256 || '').slice(-4).toLowerCase()]; }),
          cases: list(m.Cases).map(function (k) {
            var who = k.Kind === 'Mailbox' ? (k.Mailbox || 'Mailbox') : ((k.Computer ? 'Computer ' + k.Computer : 'Any computer') + (k.WinUser ? ' · Windows user ' + k.WinUser : ''));
            var v = k.Versions || {};
            var co = k.Consent || null, cu = k.Custody || { Ok: true, Count: 0, Problem: '', Entries: [] };
            var consent = co && co.Custodian && co.Basis ? { custodian: co.Custodian, owner: co.Owner || '–', basis: co.Basis, note: co.Note || '–' } : null;
            var custody = list(cu.Entries).map(function (e) { return [String(e.TimeLocal || '').slice(0, 16), String(e.Who || '').split('\\').pop(), e.Action, (e.Item || '') + (e.Reason ? ' – ' + e.Reason : ''), String(e.Hash || '').slice(0, 4) + '…' + String(e.Hash || '').slice(-4)]; }).reverse();
            return { raw: k, crypt: k.Crypt || null, sealed: !!k.Sealed, id: m.Slug + '/' + k.Id, caseId: k.Id, name: k.Name, kind: k.Kind, who: who, uses: list(k.Uses), inMatter: !!k.InMatterTimeline, computer: k.Computer || '', path: k.Path,
              consent: consent, rawConsent: co, findingsCount: k.FindingsCount || 0, custody: custody, chainOk: cu.Ok !== false, chainCount: cu.Count, chainProblem: cu.Problem || '', block: k.Block || '',
              versions: 'App ' + (v.App || '?') + ' · Email engine ' + (v.MailEngine || '?') + ' · Definitions ' + (v.Definitions || '?'),
              matter: m.Slug,
              runs: list(k.Runs).map(function (r) {
                var pk = r.Package;
                if (pk) { return ['Exchange package · ' + ({ macos: 'macOS', linux: 'Linux', windows: 'Windows' }[pk.Os] || pk.Os), r.When, 'Verified at import · ' + pk.Files + ' files' + (pk.NotCollected ? ' · ' + pk.NotCollected + ' not collected' : ''), r.Path, pk, [pk.Device, pk.Account ? 'account ' + pk.Account : '', pk.Examiner ? 'collected by ' + pk.Examiner + (pk.Computer ? ' on ' + pk.Computer : '') : ''].filter(function (t) { return t; }).join(' · ')]; }
                return [r.Kind + (r.Linked ? ' (linked)' : '') + ' · ' + r.Name, r.When, r.Status || '', r.Path];
              }) };
          }) };
      };
      var self2 = this;
      var out = list(t.Clients).map(function (c) {
        var p = c.Profile || {}; var j = function (a) { return list(a).join(', ') || '–'; };
        var itAll = (self2.state.appIt && self2.state.appIt.Profiles) ? (Array.isArray(self2.state.appIt.Profiles) ? self2.state.appIt.Profiles : [self2.state.appIt.Profiles]) : [];
        var itIds = c.ItProfiles ? (Array.isArray(c.ItProfiles) ? c.ItProfiles : [c.ItProfiles]) : [];
        var itNames = itIds.length ? itAll.filter(function (p) { return itIds.indexOf(p.Id) >= 0; }).map(function (p) { return p.Name; }) : itAll.filter(function (p) { return p.Default; }).map(function (p) { return p.Name + ' (default)'; });
        return { id: c.Id, name: c.Name, itIds: itIds, itProfiles: itNames.length ? itNames : ['None yet: set one up in Settings › IT profiles'], profile: [['Office internet', j(p.OfficeIPs)], ['Home internet', j(p.HomeIPs)], ['Banks', j(p.Banks)], ['Bank email domains', j(p.BankDomains)], ['Vendors', j(p.Vendors)], ['Vendor email domains', j(p.VendorDomains)], ['May approve payments', j(p.Approvers)], ['Own mail domains', j(p.MailDomains)]],
          matters: list(t.Matters).filter(function (m) { return m.ClientId === c.Id; }).map(matter) };
      });
      var loose = list(t.Matters).filter(function (m) { return !m.ClientId || !list(t.Clients).some(function (c) { return c.Id === m.ClientId; }); });
      if (loose.length) { out.push({ id: '_none', name: 'Not assigned to a client', profile: [], matters: loose.map(matter) }); }
      return out;
    }
    cmCall(cmd, args, okText) { var self = this; return call(cmd, args).then(function (r) { self.applyCases(r); if (okText) { self.say(okText); } return r; }, function (e) { self.setState({ cmErr: e.message }); self.say(e.message); throw e; }); }
    cmUsesOf(k) { return k.uses; }
    cmInOf(k) { return !!k.inMatter; }
    cmToggleIn(m, k) { this.cmCall('caseSet', { Matter: m.id, Case: k.caseId, InMatterTimeline: !k.inMatter }); }
    cmToggleUse(m, k, code) { var u = k.uses.slice(); var at = u.indexOf(code); if (at >= 0) { u.splice(at, 1); } else { u.push(code); } this.cmCall('caseSet', { Matter: m.id, Case: k.caseId, Uses: u }); }
    cmOpenCase(m, k) { var self = this; this.cmCall('caseOpen', { Matter: m.id, Case: k.caseId }).then(function (r) { var t = JSON.parse(r.Json); if (!t.Prompt) { self.say('Case open: ' + k.name + '. New runs and email checks are saved in it.'); } }, function () {}); }
    lkCancel() { var p = this.state.lkPrompt; this.setState({ lkPrompt: null, lkReason: '' }); if (p && p.AtStart) { this.cmCall('caseClose', {}, 'The case was not opened here. It is still marked open on ' + p.Computer + '.'); } }
    lkOpen(mode) { var p = this.state.lkPrompt || {}, self = this, why = this.state.lkReason || ''; this.setState({ lkPrompt: null, lkReason: '' });
      this.cmCall('caseOpen', { Matter: p.Matter, Case: p.Case, Mode: mode, Reason: why }, mode === 'readonly' ? (p.Name || 'The case') + ' is open read-only: nothing in it can be changed here.' : 'Case taken over from ' + p.Computer + ' and checked. Logged in the custody log.').then(function () { if (mode === 'takeover') { self.setState({ cmChkShow: true }); } }, function () {}); }
    lkBeat() { var self = this, o = (this.state.appCases || {}).Open; if (o && !o.ReadOnly && !o.Blocked) { if (!this.lkBeating) { this.lkBeating = true; this.tick('caseBeat', 60000, function () { var oo = (self.state.appCases || {}).Open; if (!oo || oo.ReadOnly || oo.Blocked) { self.lkBeating = false; return false; } call('caseHeartbeat').catch(function () {}); return true; }); } } }
    cmChkDismiss() { this.setState({ cmChkShow: false }); this.cmCall('caseCheckDismiss', {}); }
    cmCloseCase() { var self = this, k = this.crOpenCase(); if (k && k.crypt && k.crypt.State) { this.crWatch(true); }
      this.cmCall('caseClose', {}, k && k.crypt && k.crypt.State ? 'Case closed and sealed: every change encrypted and checked, plain copies removed.' : 'Case closed. New runs and email checks are not linked to any case until you open one.').then(function () { self.crWatch(false); }, function () { self.crWatch(false); }); }
    // ----- investigation profile and plan (7.5 H3a)
    cpEnsure() { var s = this.state, self = this; if (s.screen !== 'cases' || !s.cmSel || s.cmSel.indexOf('k:') !== 0 || s.cmNew) { return; } if (this.cpFor === s.cmSel) { return; } this.cpFor = s.cmSel;
      var id = s.cmSel.slice(2), at = id.indexOf('/'), key = s.cmSel; var k = null; this.cmModel().forEach(function (c) { c.matters.forEach(function (m) { m.cases.forEach(function (x) { if (x.id === id) { k = x; } }); }); }); if (!k || k.sealed) { return; }
      call('casePlan', { Matter: id.slice(0, at), Case: id.slice(at + 1) }).then(function (p) { if (self.state.cmSel === key) { self.setState({ casePlan: p, casePlanFor: id, cpSrc: null }); } }, function (e) { self.setState({ casePlan: null }); self.say(e.message); }); }
    pfSave() { var s = this.state, self = this, o = s.pfOpen || {}; if (!s.ivProfile) { this.setState({ pfErr: 'Choose a profile.' }); return; }
      call('caseSetProfile', { Matter: o.m, Case: o.k, Reason: s.pfReason || '', Investigation: { Profile: s.ivProfile, Questions: s.ivQs || [], Target: s.ivTarget || '', From: s.ivFrom || '', To: s.ivTo || '', Sensitive: { Browser: !!s.ivBrowser, Messages: !!s.ivMsgs } } }).then(function (r) { self.setState({ pfOpen: null, pfErr: '' }); self.applyCases(r); self.say(o.had ? 'Profile changed. The old one and your reason are in the custody log.' : 'Profile set. Logged in the custody log.'); }, function (e) { self.setState({ pfErr: e.message }); }); }
    cpCollect(p) { if (!p) { return; } var t = p.Target, h = p.Here;
      if (t === h && t === 'windows') { this.go('fraud'); return; } if (t === h) { this.go('collect'); return; }
      if (t === 'm365') { this.say('Use Microsoft 365… on this case to collect from the tenant.'); return; } if (t === 'records') { this.say('Add the records with Import… on the matter or this case.'); return; }
      this.say('This case is for a ' + p.TargetName + '. Run traceCORE from this drive on that computer, open this case there and collect.'); }
    // ----- case encryption (7.5 H2b-2)
    crOpenCase() { var o = this.state.cmOpen, f = null; this.cmModel().forEach(function (c) { c.matters.forEach(function (m) { m.cases.forEach(function (k) { if (k.id === o) { f = k; } }); }); }); return f; }
    crWatch(on) { var self = this; if (this.crTimer) { clearInterval(this.crTimer); this.crTimer = null; } if (!on) { this.setState({ crProg: null }); return; }
      this.crTimer = setInterval(function () { call('cryptProgress').then(function (p) { if (self.crTimer) { self.setState({ crProg: p && p.Busy ? p : self.state.crProg }); } }).catch(function () {}); }, 700); }
    crLoad() { var self = this; call('cryptStatus').then(function (c) { self.setState({ appCrypt: c }); }).catch(function () {}); }
    crUnlock(mode) { var self = this, p = this.state.lkPrompt || {}, pass = this.state.ulPass || ''; this.setState({ ulBusy: true, ulErr: '' }); this.crWatch(true);
      call('caseOpen', { Matter: p.Matter, Case: p.Case, Mode: mode, Passphrase: pass }).then(function (r) { self.crWatch(false); self.setState({ lkPrompt: null, ulPass: '', ulBusy: false }); self.applyCases(r); self.say((p.Name || 'The case') + (mode === 'readonly' ? ' is open read-only. Closing it seals it again.' : ' is open. Closing it encrypts what changed and removes the plain copies.')); },
        function (e) { self.crWatch(false); self.setState({ ulBusy: false, ulErr: e.message, ulPass: '' }); }); }
    crExpand(rel) { var self = this; this.setState({ crProg: { Busy: true, Action: 'open', Case: rel, Pct: 0, Text: 'Decrypting' } }); this.cmCall('caseExpand', { Rel: rel }, 'Decrypted: ' + rel + '. It is encrypted again when the case closes.').then(function () { self.setState({ crProg: null }); }, function () { self.setState({ crProg: null }); }); }
    ecAsk(m, k) { var self = this; if (!m || !k) { return; } call('caseEncryptPlan', { Matter: m.id, Case: k.caseId }).then(function (p) { p.Matter = m.id; p.Case = k.caseId; self.setState({ ecPlan: p, ecErr: '' }); }, function (e) { self.say(e.message); }); }
    ecRun() { var self = this, p = this.state.ecPlan; this.setState({ ecBusy: true, ecErr: '' }); this.crWatch(true);
      call('caseEncrypt', { Matter: p.Matter, Case: p.Case }).then(function (r) { self.crWatch(false); self.setState({ ecPlan: null, ecBusy: false }); self.applyCases(r); self.say(p.Name + ' is encrypted: every file checked, plain copies overwritten and removed. Logged in the custody log.'); },
        function (e) { self.crWatch(false); self.setState({ ecBusy: false, ecErr: e.message }); }); }
    crSetupRun() { var self = this; this.setState({ crBusy: true, crErr: '' });
      call('cryptSetup', { Passphrase: this.state.crPass || '' }).then(function (r) { self.setState({ crBusy: false, crKey: r.RecoveryKey, crPass: '', crPass2: '', crStored: false, crLast6: '' }); }, function (e) { self.setState({ crBusy: false, crErr: e.message }); }); }
    crFinishRun() { var self = this;
      call('cryptConfirm', { LastSix: this.state.crLast6 || '' }).then(function (c) { self.setState({ appCrypt: c, crKey: '', crStored: false, crLast6: '', crErr: '' }); self.loadCases(); self.say('Case encryption is on. New cases are encrypted.'); }, function (e) { self.setState({ crErr: e.message }); }); }
    crSaveKey() { var self = this, key = this.state.crKey; call('pickFolder', {}).then(function (d) { if (!d) { return; } call('cryptSaveRecovery', { Key: key, Folder: d }).then(function (r) { self.say('Saved: ' + r.Path); }, function (e) { self.setState({ crErr: e.message }); self.say(e.message); }); }, function (e) { self.say(e.message); }); }
    crCopyKey() { copyText(this.state.crKey || ''); this.say('Recovery key copied. Paste it somewhere off this drive, then clear the clipboard.'); }
    crRecoverRun() { var self = this, id = String(this.state.rcCase || ''), at = id.indexOf('/'), key = String(this.state.rcKey || '').trim();
      call('pickFolder', {}).then(function (d) { if (!d) { return; } self.setState({ rcBusy: true, rcErr: '' });
        call('cryptRecover', { Matter: id.slice(0, at), Case: id.slice(at + 1), Key: key, Folder: d }).then(function (r) { self.setState({ rcBusy: false, rcKey: '' }); self.say(r.Files + ' files decrypted to ' + r.Folder + '.'); }, function (e) { self.setState({ rcBusy: false, rcErr: e.message }); }); }, function (e) { self.say(e.message); }); }
    // H4b: report versions are loaded lazily, never generated by Preview.
    rpEnsure() {
      var s = this.state, key = s.cmSel, self = this;
      if (s.rpOn && key !== 'k:' + s.rpMatter + '/' + s.rpCase && !s.rpBusy) { this.setState({ rpOn: false }); }
      if (s.screen !== 'cases' || !key || key.indexOf('k:') !== 0 || s.cmNew || this.rpFor === key) { return; }
      var found = null; this.cmModel().forEach(function (c) { c.matters.forEach(function (m) { m.cases.forEach(function (k) { if ('k:' + k.id === key && !k.sealed) { found = { m: m.id, k: k.caseId }; } }); }); });
      if (!found) { return; } this.rpFor = key; this.rpLoad(found.m, found.k);
    }
    rpLoad(m, k) {
      var self = this, key = m + '/' + k; if (this.state.cmSel !== 'k:' + key) { return Promise.resolve(); } this.setState({ rpListFor: key, rpLoading: true, rpList: [], rpListErr: '' });
      return call('caseReports', { Matter: m, Case: k }).then(function (r) { if (self.state.rpListFor === key) { self.setState({ rpLoading: false, rpList: list(JSON.parse(r.Json).Reports) }); } }, function (e) { if (self.state.rpListFor === key) { self.setState({ rpLoading: false, rpListErr: e.message }); } });
    }
    rpStart(m, k) { this.setState({ rpOn: true, rpMatter: m.id, rpCase: k.caseId, rpCrumb: 'CASE · ' + ((this.cmModel().filter(function (c) { return c.matters.some(function (x) { return x.id === m.id; }); })[0] || {}).name || '') + ' › ' + m.name + ' › ' + k.name, rpSummary: '', rpSummaryOn: false, rpPreview: false, rpPlan: null }); this.rpType('insurance'); }
    rpType(type) {
      var self = this, token = (this.rpPlanSeq || 0) + 1; this.rpPlanSeq = token;
      this.setState({ rpBusy: true, rpErr: '', rpPreview: false });
      return call('reportPlan', { Matter: this.state.rpMatter, Case: this.state.rpCase, Type: type }).then(function (r) {
        if (self.rpPlanSeq !== token) { return; } var p = JSON.parse(r.Json);
        p.Sections = list(p.Sections); p.Redactions = list(p.Redactions); p.Types = list(p.Types);
        self.setState({ rpBusy: false, rpPlan: p, rpSections: p.Sections.filter(function (x) { return x.On; }).map(function (x) { return x.Id; }), rpRedact: p.Redactions.filter(function (x) { return x.On; }).map(function (x) { return x.Id; }) });
      }, function (e) { if (self.rpPlanSeq === token) { self.setState({ rpBusy: false, rpErr: e.message }); } });
    }
    rpToggle(key, id) { if (this.state.rpBusy) { return; } var a = list(this.state[key]).slice(), i = a.indexOf(id); if (i < 0) { a.push(id); } else { a.splice(i, 1); } var x = { rpPreview: false }; x[key] = a; this.setState(x); }
    rpMake() {
      var self = this, s = this.state, p = s.rpPlan; if (s.rpBusy || !p || !list(s.rpSections).length) { return; }
      this.setState({ rpBusy: true, rpErr: '' });
      call('reportMake', { Matter: s.rpMatter, Case: s.rpCase, Type: p.Type, Sections: s.rpSections, Redact: s.rpRedact, Summary: s.rpSummary || '' }).then(function (r) {
        var made = JSON.parse(r.Json);
        // Do not claim verification until the new pack has actually passed it.
        return call('reportVerify', { Matter: s.rpMatter, Case: s.rpCase, Name: made.Name }).then(function (v) {
          var checked = JSON.parse(v.Json); self.setState({ rpOn: false, rpBusy: false }); self.rpLoad(s.rpMatter, s.rpCase);
          self.say(checked.Ok && checked.Anchored ? 'Report v' + made.Version + ' made and verified. Its fingerprint is in the custody log.' : 'Report v' + made.Version + ' was made but did not verify. Open it to see the problems.');
        }, function (e) { self.setState({ rpOn: false, rpBusy: false }); self.rpLoad(s.rpMatter, s.rpCase); self.say('Report v' + made.Version + ' was made. Verification failed: ' + e.message); });
      }, function (e) { self.setState({ rpBusy: false, rpErr: e.message }); });
    }
    rpOpen(m, k, row) {
      var self = this; this.go('verify', { exRes: null, exBusy: true, exErr: '' });
      call('reportVerify', { Matter: m.id, Case: k.caseId, Name: row.Name }).then(function (r) { self.setState({ exBusy: false, exRes: { Result: JSON.parse(r.Json), Name: row.Name, Path: row.Folder, OpenMatter: m.id, OpenCase: k.caseId, ReportName: row.Name } }); }, function (e) { self.setState({ exBusy: false, exErr: e.message }); });
    }
    rpCopy() {
      var self = this, x = this.state.exRes; if (!x || !x.ReportName || this.state.rpCopyBusy) { return; }
      this.setState({ rpCopyBusy: true, exErr: '' });
      call('pickFolder', {}).then(function (folder) { if (!folder) { return; } return call('reportCopy', { Matter: x.OpenMatter, Case: x.OpenCase, Name: x.ReportName, Folder: folder }).then(function (r) { self.say('Saved folder: ' + r.Folder + '. ZIP: ' + r.Zip); }); }).then(function () { self.setState({ rpCopyBusy: false }); }, function (e) { self.setState({ rpCopyBusy: false, exErr: e.message }); });
    }

    // ----- 7.5 H3b-2: Add a matter input, Linked leads
    cmImport(m) { this.setState({ miOn: true, miMatter: m, miKind: 'Payment', miFile: '', miBy: '', miWhen: '', miZone: 'Case', miErr: '', miResult: null, miBusy: false }); }
    miPick() {
      var self = this, k = this.state.miKind, f = { EmailOriginal: 'Email originals (*.eml;*.msg)|*.eml;*.msg', DocVersion: 'Documents (*.docx;*.xlsx;*.pptx;*.doc;*.xls;*.ppt;*.pdf)|*.docx;*.xlsx;*.pptx;*.docm;*.xlsm;*.doc;*.xls;*.ppt;*.pdf', Payment: 'Payments (*.csv;*.pdf;*.xlsx;*.png;*.jpg)|*.csv;*.pdf;*.xlsx;*.png;*.jpg' }[k] || 'Records (*.csv;*.xlsx;*.pdf;*.png;*.jpg;*.txt)|*.csv;*.xlsx;*.pdf;*.png;*.jpg;*.txt';
      call('pickFile', { Filter: f + '|All files (*.*)|*.*', Start: 'last' }).then(function (p) { if (p) { self.setState({ miFile: p, miErr: '' }); } }).catch(function (e) { self.setState({ miErr: e.message }); });
    }
    miRun() {
      var self = this, s = this.state, m = s.miMatter; this.setState({ miBusy: true, miErr: '' });
      call('matterInput', { Matter: m.id, Path: s.miFile, Type: s.miKind, ProvidedBy: s.miBy || '', ProvidedOn: s.miWhen || '', Zone: s.miZone || 'Case', Description: String(s.miFile).split(/[\\/]/).pop() }).then(function (r) {
        var o = JSON.parse(r.Json); self.applyCases({ Json: JSON.stringify(o.Tree) }); self.setState({ miBusy: false, miResult: o }); self.ldData = null;
      }, function (e) { self.setState({ miBusy: false, miErr: e.message }); });
    }
    ldOpen(m, back) { if (!m) { return; } this.setState({ ldOn: true, ldBack: back, ldMatter: m.id, ldData: null, ldLead: null, ldSel: '', ldErr: '' }); this.ldLoad(m.id); }
    ldLoad(id) {
      var self = this, mid = id || this.state.ldMatter; this.setState({ ldBusy: true, ldErr: '' });
      call('leads', { Matter: mid }).then(function (r) { var d = JSON.parse(r.Json); d.Leads = list(d.Leads); self.setState({ ldBusy: false, ldData: d }); if (d.Leads.length && !self.state.ldSel) { self.ldPick(d.Leads[0].Id); } }, function (e) { self.setState({ ldBusy: false, ldErr: e.message }); });
    }
    ldPick(id) {
      var self = this; this.setState({ ldSel: id, ldLead: null, ldErr: '' });
      call('lead', { Matter: this.state.ldMatter, Lead: id }).then(function (r) { if (self.state.ldSel !== id) { return; } var l = JSON.parse(r.Json); l.List = list(l.List); l.Limits = list(l.Limits); self.setState({ ldLead: l }); }, function (e) { self.setState({ ldErr: e.message }); });
    }
    ldCaseFor() {
      var mid = this.state.ldMatter, open = this.state.cmOpen || '', ks = [];
      this.cmModel().forEach(function (c) { c.matters.forEach(function (m) { if (m.id === mid) { ks = m.cases.filter(function (k) { return !k.sealed; }); } }); });
      var pick = ks.filter(function (k) { return k.id === open; })[0] || ks[0];
      return pick || null;
    }
    ldTimeline() {
      var l = this.state.ldLead, k = this.ldCaseFor(), m = null, mid = this.state.ldMatter; if (!l || !k) { this.say('Open the timeline from a case of this matter.'); return; }
      this.cmModel().forEach(function (c) { c.matters.forEach(function (x) { if (x.id === mid) { m = x; } }); });
      this.tlOpen(m, k); this.setState({ tlText: l.Value });
    }
    lfAsk() { var k = this.ldCaseFor(); this.setState({ lfOn: true, lfCase: k ? k.caseId : '', lfText: '', lfErr: '' }); }
    lfRun() {
      var self = this, s = this.state, l = s.ldLead;
      call('leadFinding', { Matter: s.ldMatter, Case: s.lfCase, Lead: l.Id, Statement: s.lfText || '' }).then(function (r) { self.setState({ lfOn: false }); var n = r.Skipped ? ' (' + r.Skipped + ' records are not used by this case and were left out)' : ''; self.say('Finding made as a hypothesis in the case, with this lead\'s records' + n + '. Add the records against and the other explanations in Findings.'); },
        function (e) { self.setState({ lfErr: e.message }); });
    }
    mkFind(q) {
      var self = this; this.setState({ mkSearch: q }); clearTimeout(this.mkT); if (String(q).trim().length < 2) { this.setState({ mkFoundList: [] }); return; }
      this.mkT = setTimeout(function () { call('leadSearch', { Matter: self.state.ldMatter, Search: q }).then(function (r) { if (self.state.mkSearch !== q) { return; } self.setState({ mkFoundList: list(JSON.parse(r.Json).Records) }); }, function (e) { self.setState({ mkErr: e.message }); }); }, 300);
    }
    mkRun() {
      var self = this, s = this.state; this.setState({ mkBusy: true });
      call('leadMark', { Matter: s.ldMatter, Lead: s.ldLead.Id, Record: s.mkRec, By: s.mkBy, Note: s.mkNote || '' }).then(function (r) { var l = JSON.parse(r.Json); l.List = list(l.List); l.Limits = list(l.Limits); self.setState({ mkBusy: false, mkOn: false, ldLead: l }); self.say('Marked and logged in the matter.'); },
        function (e) { self.setState({ mkBusy: false, mkErr: e.message }); });
    }
    cmMatterTimeline(m) { call('classic', { Script: 'Case-Timeline.ps1' }).then(function () {}, function () {}); this.say('The matter timeline opens in the Case timeline window for ' + m.name + '.'); }
    cmCreate(kind) {
      var s = this.state, self = this;
      if (kind === 'client') { this.cmCall('caseNewClient', { Name: s.cnName || '', Profile: { OfficeIPs: s.cnOffice || '', HomeIPs: s.cnHome || '', Banks: s.cnBanks || '', BankDomains: s.cnBankDomains || '', Vendors: s.cnVendors || '', VendorDomains: s.cnVendorDomains || '', Approvers: s.cnApprovers || '', MailDomains: s.cnMail || '' } }, 'Client created.').then(function () { self.setState({ cmNew: '', cmErr: '', cmSel: 'c:' + (s.cnName || '').replace(/[^A-Za-z0-9]+/g, '-').replace(/^-|-$/g, ''), cnName: '' }); }, function () {}); }
      if (kind === 'matter') { this.cmCall('caseNewMatter', { ClientId: s.mnClient, Name: s.mnName || '', PeriodStart: s.mnFrom || '', PeriodEnd: s.mnTo || '', AuthBy: s.mnAuthBy || '', AuthRole: s.mnAuthRole || '', AuthHow: s.mnAuthHow || '', AuthDate: s.mnAuthDate || '', Scope: s.mnScope || '', NotScope: s.mnNotScope || '', AuthDocPath: s.mnAuthDocPath || '' }, 'Matter created.').then(function () { self.setState({ cmNew: '', cmErr: '', mnName: '', mnAuthBy: '', mnAuthRole: '', mnAuthHow: '', mnAuthDate: '', mnScope: '', mnNotScope: '', mnAuthDocPath: '', mnAuthDoc: '' }); }, function () {}); }
      if (kind === 'case') { this.cmCall('caseNewCase', { Investigation: s.ivProfile ? { Profile: s.ivProfile, Questions: s.ivQs || [], Target: s.ivTarget || '', From: s.ivFrom || '', To: s.ivTo || '', Sensitive: { Browser: !!s.ivBrowser, Messages: !!s.ivMsgs } } : null, Matter: s.knMatter, Name: s.knName || '', Kind: s.knKind || 'Computer', Computer: s.knComputer || '', WinUser: s.knUser || '', Mailbox: s.knMailbox || '', Custodian: s.knCustodian || '', Owner: s.knOwner || '', ConsentBasis: s.knConsent || '', ConsentNote: s.knConsentNote || '', Open: true }, 'Case created and opened.').then(function (r) { var t = JSON.parse(r.Json); self.setState({ cmNew: '', cmErr: '', knName: '', cmSel: t.Open ? 'k:' + t.Open.Matter + '/' + t.Open.Case : self.state.cmSel }); }, function () {}); }
    }
    cmEditAuth(m, k) {
      if (k) { var c = k.rawConsent || {}; this.setState({ cmNew: 'consent', cmErr: '', cmReason: '', knCustodian: c.Custodian || '', knOwner: c.Owner || '', knConsent: c.Basis || '', knConsentNote: c.Note || '' }); return; }
      var a = (m && m.raw && m.raw.Authority) || {}; this.setState({ cmNew: 'auth', cmErr: '', cmReason: '', mnAuthBy: a.By || '', mnAuthRole: a.Role || '', mnAuthHow: a.How || '', mnAuthDate: a.Date || '', mnScope: a.Scope || '', mnNotScope: a.NotScope || '', mnAuthDoc: a.Doc ? a.Doc.Name + ' · SHA-256 ' + String(a.Doc.SHA256).slice(0, 4).toLowerCase() + '…' : '' });
    }
    cmSaveAuth(m) { var s = this.state, self = this; if (!m) { return; } this.cmCall('caseSetAuth', { Matter: m.id, AuthBy: s.mnAuthBy || '', AuthRole: s.mnAuthRole || '', AuthHow: s.mnAuthHow || '', AuthDate: s.mnAuthDate || '', Scope: s.mnScope || '', NotScope: s.mnNotScope || '', Reason: s.cmReason || '' }, 'Authority saved and written to the custody log.').then(function () { self.setState({ cmNew: '', cmErr: '', cmReason: '' }); }, function () {}); }
    cmSaveConsent(m, k) { var s = this.state, self = this; if (!m || !k) { return; } this.cmCall('caseSetConsent', { Matter: m.id, Case: k.caseId, Custodian: s.knCustodian || '', Owner: s.knOwner || '', ConsentBasis: s.knConsent || '', ConsentNote: s.knConsentNote || '', Reason: s.cmReason || '' }, 'Custodian and consent saved and written to the custody log.').then(function () { self.setState({ cmNew: '', cmErr: '', cmReason: '' }); }, function () {}); }
    mnAttach(m) {
      var self = this;
      call('pickFile', { Filter: 'Letters and emails (*.pdf;*.msg;*.eml;*.docx;*.png;*.jpg)|*.pdf;*.msg;*.eml;*.docx;*.png;*.jpg|All files (*.*)|*.*', Start: 'last' }).then(function (p) {
        if (!p) { return; }
        if (m) { self.cmCall('caseAttachAuth', { Matter: m.id, Path: p }, 'Proof of authority copied into the matter and fingerprinted.').then(function (r) { var t = JSON.parse(r.Json); var mm = (t.Matters || []).filter(function (x) { return x.Slug === m.id; })[0]; var d = mm && mm.Authority && mm.Authority.Doc; self.setState({ mnAuthDoc: d ? d.Name + ' · SHA-256 ' + String(d.SHA256).slice(0, 4).toLowerCase() + '…' : '' }); }, function () {}); return; }
        self.setState({ mnAuthDocPath: p, mnAuthDoc: p.split('\\').pop() + ' · copied and fingerprinted when the matter is created' });
      }).catch(function (e) { self.say(e.message); });
    }
    // ----- findings (Phase 2)
    fdModel() {
      var t = this.state.appFindings; if (!t) { return { findings: [], recs: {}, caseName: '', me: '' }; }
      var list = function (a) { return a ? (Array.isArray(a) ? a : [a]) : []; };
      var recs = {};
      var MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
      var fmtWhen = function (w) { var m = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})/.exec(String(w || '')); if (!m) { return String(w || ''); } var h = +m[4];
        return (+m[3]) + ' ' + MON[+m[2] - 1] + ' ' + m[1] + ' ' + (h % 12 || 12) + ':' + m[5] + ' ' + (h < 12 ? 'AM' : 'PM'); };
      var out = list(t.Findings).map(function (f) {
        list(f.Records).forEach(function (r) { recs[r.Ref] = { when: fmtWhen(r.When), source: r.Source, what: r.What, rows: list(r.Raw).map(function (kv) { return [kv.K, kv.V]; }).concat([['Linked', r.Linked], ['Snapshot hash', r.Hash]]) }; });
        var vs = list(f.Versions); var rv = f.Review;
        var reviewed = rv ? (rv.Decision === 'Agree' ? 'Reviewed' : 'Review: disagreed') + ' ' + String(rv.When || '').slice(0, 16) + ' by ' + String(rv.By || '').split('\\').pop() + (rv.Self ? ' (self-review)' : '') + ' · v' + rv.OfVersion : (f.Origin === 'tool' && vs.length === 1 ? 'Suggested by the tool · needs your decision' : 'Not reviewed');
        return { id: f.Id, no: f.Id, status: String(f.Status || 'Hypothesis').toLowerCase(), origin: f.Origin, rule: f.Rule || '', text: f.Statement, why: f.Why || (f.Status === 'Hypothesis' ? 'Not decided yet.' : ''), alt: f.Alt || 'None recorded yet.',
          for: list(f.For), against: list(f.Against), reviewed: reviewed, raw: f,
          history: vs.map(function (v) { return ['v' + v.V, String(v.When || '').slice(0, 16), (v.Change || '') + ' · ' + v.Status + ' · by ' + String(v.Who || '').split('\\').pop()]; }).concat(rv ? [['✓', String(rv.When || '').slice(0, 16), rv.Decision + ' by ' + String(rv.By || '').split('\\').pop() + (rv.Self ? ' (self-review)' : '') + (rv.Comment ? ': ' + rv.Comment : '')]] : []) };
      });
      return { findings: out, recs: recs, caseName: t.CaseName || '', me: String(t.Me || '').split('\\').pop() };
    }
    fdWhen(w) { var MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']; var m = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})/.exec(String(w || '')); if (!m) { return String(w || ''); } var h = +m[4]; return (+m[3]) + ' ' + MON[+m[2] - 1] + ' ' + m[1] + ' ' + (h % 12 || 12) + ':' + m[5] + ' ' + (h < 12 ? 'AM' : 'PM'); }
    fdApply(r) { var t = JSON.parse(r.Json); var st = { appFindings: t }; if (!this.state.fdSel && t.Findings && t.Findings.length) { st.fdSel = (Array.isArray(t.Findings) ? t.Findings : [t.Findings])[0].Id; } this.setState(st); return t; }
    fdOpen(m, k) {
      var self = this; if (!m || !k) { return; }
      this.setState({ fdCase: { Matter: m.id, Case: k.caseId }, appFindings: null, fdSel: '', fdRec: '', fdFilter: 'all', fdEdit: '', fdPick: '', fdReviewing: false });
      call('findings', { Matter: m.id, Case: k.caseId }).then(function (r) { self.fdApply(r); self.go('findings'); self.loadCases(); }, function (e) { self.say(e.message); });
    }
    fdCall(cmd, args, ok) { var self = this, c = this.state.fdCase || {}; return call(cmd, Object.assign({ Matter: c.Matter, Case: c.Case }, args)).then(function (r) { self.fdApply(r); self.setState({ fdEdit: '', fdReviewing: false, fdPick: '', fdErr: '' }); if (ok) { self.say(ok); } self.loadCases(); return r; }, function (e) { self.setState({ fdErr: e.message }); self.say(e.message); throw e; }); }
    fdSave(f) {
      var s = this.state, self = this;
      if (s.fdEdit === 'new') { this.fdCall('findingSave', { Statement: s.fdStmtIn || '', Status: 'Hypothesis', Why: s.fdWhyIn || '', Alt: s.fdAltIn || '' }, 'Finding written. Now link the records behind it.').then(function () { var t = self.state.appFindings; var l = Array.isArray(t.Findings) ? t.Findings : [t.Findings]; self.setState({ fdSel: l[l.length - 1].Id }); }, function () {}); return; }
      if (!f) { return; }
      var st = s.fdEditStatus.charAt(0).toUpperCase() + s.fdEditStatus.slice(1);
      this.fdCall('findingSave', { Id: f.id, Status: st, Why: s.fdWhyIn || '', Alt: s.fdAltIn || '', Reason: s.fdReasonIn || '' }, f.no + ' saved as a new version.').then(function () {}, function () {});
    }
    fdSaveReview(f) { var s = this.state; if (!f) { return; } this.fdCall('findingReview', { Id: f.id, Decision: s.fdDecision || 'Agree', Comment: s.fdCommentIn || '' }, 'Review signed for ' + f.no + '.').then(function () {}, function () {}); }
    fdStartPick(side) { this.setState({ fdPick: side, fdSearch: '', fdEdit: '', fdReviewing: false, fdCands: [] }); this.fdSearchRecords(''); }
    fdSearchRecords(q) {
      var self = this, c = this.state.fdCase || {};
      call('findingRecords', { Matter: c.Matter, Case: c.Case, Search: q || '' }).then(function (r) { var t = JSON.parse(r.Json); var l = t.Items ? (Array.isArray(t.Items) ? t.Items : [t.Items]) : [];
        self.setState({ fdCands: l.map(function (x) { return { ref: x.Ref, kind: x.Kind, when: self.fdWhen(x.When), source: x.Source, what: x.What }; }) }); }, function (e) { self.say(e.message); });
    }
    fdLink(f, side, c) {
      if (!f) { return; } var raw = f.raw; var arr = (side === 'against' ? f.against : f.for).concat([c.ref]);
      var args = { Id: f.id, Reason: 'Linked ' + c.source + (c.when ? ' (' + c.when + ')' : '') + (side === 'against' ? ' as speaking against it' : ' as support') };
      if (side === 'against') { args.Against = arr; } else { args.For = arr; }
      this.fdCall('findingSave', args, 'Record linked to ' + f.no + ' as a new version.').then(function () {}, function () {});
    }
    // ----- remote access audit (Phase 4)
    raModel() {
      var t = this.state.appRemote; var list = function (a) { return a ? (Array.isArray(a) ? a : [a]) : []; };
      if (!t) { return { caseName: '', noRun: true, scope: 'Reading the case…', window: ['2026-01-01T00:00', '2026-01-02T00:00'], axis: ['2026-01-01T00:00', '2026-01-02T00:00'], windowLabel: '', profiles: '', tools: [], recs: {} }; }
      var recs = {}; var r = t.Recs || {}; Object.keys(r).forEach(function (k) { recs[k] = [r[k].Title, list(r[k].Rows).map(function (x) { return list(x); })]; });
      var win = list(t.Window), axis = list(t.Axis);
      return { caseName: t.CaseName, noRun: !!t.NoRun, run: t.Run, scope: t.Scope, profiles: t.Profiles, windowLabel: t.WindowLabel, runningTaken: (list(t.RunningNow)[0] || {}).Taken ? String(list(t.RunningNow)[0].Taken).replace(' ', 'T').slice(0, 16) : '',
        running: list(t.RunningNow).map(function (x) { return { app: x.App, process: x.Process, pid: x.Pid, path: x.Path || '', started: x.Started ? String(x.Started).replace(' ', 'T').slice(0, 16) : '', connections: list(x.Connections), verdict: x.Verdict }; }), window: win.length ? win : ['2026-01-01T00:00', '2026-01-02T00:00'], axis: axis.length ? axis : ['2026-01-01T00:00', '2026-01-02T00:00'], recs: recs,
        tools: list(t.Tools).map(function (x) { return { id: x.Id, group: x.Group, name: x.Name, verdict: x.Verdict, profile: x.Profile, instance: x.Instance, signer: x.Signer, state: x.State, how: x.How,
          sessions: list(x.Sessions).map(function (s) { return list(s); }), sources: list(x.Sources).map(function (s) { return list(s); }) }; }) };
    }
    raOpen(m, k) {
      var self = this; if (!m || !k) { return; }
      this.setState({ raCase: { Matter: m.id, Case: k.caseId, m: m, k: k }, appRemote: null, raSel: '', raRec: '' }); this.go('remote');
      call('remoteAudit', { Matter: m.id, Case: k.caseId }).then(function (r) { self.setState({ appRemote: JSON.parse(r.Json) }); }, function (e) { self.say(e.message); });
    }
    raMakeFinding(tool, inWin) {
      var self = this, c = this.state.raCase || {}, run = (this.state.appRemote || {}).Run || '';
      var sess = tool.sessions.filter(function (s) { return s[4]; }); var inw = sess.filter(inWin);
      var refs = (inw.length ? inw : sess).map(function (s) { return 'remote:' + run + '#' + s[4]; });
      if (!refs.length) { refs = tool.sources.filter(function (s) { return s[3]; }).map(function (s) { return 'remote:' + run + '#' + s[3]; }); }
      var what = { 'not-yours': ' (same product as your IT, not your instance)', unknown: ' (not in this client\'s IT profiles)', never: ' (built into Windows)', yours: ' (your IT)' }[tool.verdict] || '';
      var stmt = tool.name + what + (inw.length ? ' was used for ' + inw.length + ' session' + (inw.length === 1 ? '' : 's') + ' in the incident window.' : (sess.length ? ' was used ' + sess.length + ' time' + (sess.length === 1 ? '' : 's') + ', outside the incident window.' : ' is present on this computer.'));
      call('findingSave', { Matter: c.Matter, Case: c.Case, Statement: stmt, Status: 'Hypothesis', Why: '', Alt: '', For: refs.slice(0, 25) }).then(function (r) {
        self.fdApply(r); var l = (JSON.parse(r.Json).Findings) || []; l = Array.isArray(l) ? l : [l];
        self.setState({ fdCase: { Matter: c.Matter, Case: c.Case }, fdSel: l.length ? l[l.length - 1].Id : '', fdRec: '', fdFilter: 'all', fdEdit: '', fdPick: '', fdReviewing: false }); self.go('findings');
        self.say('Finding written as a hypothesis with ' + refs.length + ' record' + (refs.length === 1 ? '' : 's') + ' linked. Decide its status when you have checked them.'); self.loadCases();
      }, function (e) { self.say(e.message); });
    }
    // ----- what the evidence covers (Phase 9)
    // ----- Microsoft 365 (Phase 14a)
    m3Open(m, k) {
      if (!m || !k) { return; }
      this.setState({ m3Case: { Matter: m.id, Case: k.caseId, m: m, k: k }, appM3: null, m3Step: 'out', m3Code: '', m3Sel: 'signins', m3Off: {}, m3From: '', m3To: '' }); this.go('m365'); this.m3Load();
    }
    m3Load() {
      var self = this, c = this.state.m3Case || {};
      call('m365Status', { Matter: c.Matter, Case: c.Case }).then(function (r) { var t = JSON.parse(r.Json), s = self.state, pad = function (n) { return (n < 10 ? '0' : '') + n; };
        var iso = function (d) { return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()); };
        var from = s.m3From, to = s.m3To; if (!from) { var d0 = t.PeriodStart ? new Date(t.PeriodStart + 'T00:00:00') : new Date(); d0.setDate(d0.getDate() - 14); from = iso(d0); } if (!to) { to = iso(new Date()); }
        var runs = t.Runs ? (Array.isArray(t.Runs) ? t.Runs : [t.Runs]) : []; t.Runs = runs;
        self.setState({ appM3: t, m3Step: t.SignedIn ? 'in' : (s.m3Step === 'code' ? 'code' : 'out'), m3From: from, m3To: to });
        if (runs.some(function (x) { return x.State === 'running' || x.State === 'starting'; }) && self.state.screen === 'm365') { clearTimeout(self.m3Timer); self.m3Timer = setTimeout(function () { if (self.state.screen === 'm365') { self.m3Load(); } }, 3000); }
      }, function (e) { self.say(e.message); });
    }
    m3SignIn() {
      var self = this, c = this.state.m3Case || {};
      call('m365Start', { Matter: c.Matter, Case: c.Case }).then(function (r) {
        self.setState({ m3Step: 'code', m3Code: r.UserCode }); var until = Date.now() + (r.ExpiresIn || 900) * 1000;
        var poll = function () { if (self.state.m3Step !== 'code' || self.state.screen !== 'm365') { return; }
          if (Date.now() > until) { self.setState({ m3Step: 'out' }); self.say('The code expired. Start again.'); return; }
          call('m365Poll', {}).then(function (p) { if (p.Done) { self.setState({ m3Step: 'in', toast: 'Signed in as ' + p.User + '.' }); self.m3Load(); }
            else if (p.State && p.State !== 'authorization_pending' && p.State !== 'slow_down') { self.setState({ m3Step: 'out' }); self.say(p.Message); } else { self.m3Timer = setTimeout(poll, Math.max(2, r.Interval || 5) * 1000); } },
            function (e) { self.setState({ m3Step: 'out' }); self.say(e.message); }); };
        self.m3Timer = setTimeout(poll, Math.max(2, r.Interval || 5) * 1000);
      }, function (e) { self.say(e.message); });
    }
    m3SignOut() { var self = this; call('m365SignOut', {}).then(function () { self.setState({ m3Step: 'out', toast: 'Signed out: the sign-in was forgotten.' }); self.m3Load(); }, function (e) { self.say(e.message); }); }
    m3Run(list) {
      var self = this, c = this.state.m3Case || {};
      call('m365Collect', { Matter: c.Matter, Case: c.Case, Items: list.map(function (x) { return x.id; }), From: this.state.m3From, To: this.state.m3To }).then(function () {
        self.setState({ toast: 'Collecting from Microsoft 365. The audit log search can take several minutes; you can leave this screen.' }); self.m3Load(); }, function (e) { self.say(e.message); });
    }
    m3Model() {
      var s = this.state, t = s.appM3, S = typeof M3_SAMPLE !== 'undefined' ? M3_SAMPLE : { items: [], scopes: [] };
      var M = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
      var day = function (w) { return w ? (+w.slice(8, 10)) + ' ' + M[+w.slice(5, 7) - 1] + ' ' + w.slice(0, 4) : ''; };
      var when = function (w) { if (!w) { return ''; } var d = new Date(w.replace(' ', 'T') + 'Z'); var h = d.getHours(); return d.getDate() + ' ' + M[d.getMonth()] + ' ' + d.getFullYear() + ' ' + (h % 12 || 12) + ':' + ('0' + d.getMinutes()).slice(-2) + ' ' + (h < 12 ? 'AM' : 'PM'); };
      var c = s.m3Case || {};
      if (!t) { return { caseName: c.k ? c.k.name || '' : '', scope: 'Reading this case…', who: '', tenant: '', code: s.m3Code, granted: '', items: S.items, runs: [], scopes: S.scopes }; }
      var plain = { 'AuditLog.Read.All': 'sign-ins and directory changes', 'Directory.Read.All': 'users and apps', 'UserAuthenticationMethod.Read.All': 'sign-in methods', 'AuditLogsQuery-Exchange.Read.All': 'the mailbox audit log', 'AuditLogsQuery-Entra.Read.All': 'the Entra audit log', 'IdentityRiskyUser.Read.All': 'risky users', 'IdentityRiskEvent.Read.All': 'risk detections', 'Policy.Read.All': 'Conditional Access policies', 'MailboxSettings.Read': 'your own mailbox rules' };
      var sc = (t.Scopes ? (Array.isArray(t.Scopes) ? t.Scopes : [t.Scopes]) : []).filter(function (x) { return plain[x]; });
      return { caseName: t.CaseName, scope: t.Domain + (t.PeriodStart ? ' · incident window ' + day(t.PeriodStart) + ' – ' + day(t.PeriodEnd) : '') + ' · read only: nothing in the tenant is changed',
        who: t.User, tenant: t.TenantId + ' (signed in for ' + t.Domain + ')', code: s.m3Code,
        granted: sc.length ? sc.map(function (x) { return plain[x]; }).join(', ') : 'nothing yet: the admin must consent to the permissions on the right',
        items: S.items, scopes: S.scopes,
        runs: t.Runs.map(function (r) { var it = r.Items ? (Array.isArray(r.Items) ? r.Items : [r.Items]) : []; var going = r.State === 'running' || r.State === 'starting';
          var parts = it.map(function (x) { var st = x.State === 'ok' ? 'ok' : (x.State === 'running' ? 'run' : (x.State === 'waiting' && going ? 'run' : 'gap'));
            return [st, x.Name, x.Note ? ' · ' + x.Note : '', x.State === 'ok' ? x.Count + (x.Id === 'methods' ? ' users' : x.Id === 'apps' ? ' consents' : x.Id === 'risk' ? ' detections' : x.Id === 'ca' ? ' policies' : ' records') : x.State === 'running' ? 'reading…' : x.State === 'waiting' ? (going ? 'waiting' : 'not tried') : 'not collected']; });
          if (r.Message) { parts.unshift(['gap', r.State === 'stopped' ? 'Stopped' : 'Failed', ' · ' + r.Message, '']); }
          return { title: (going ? 'Collecting… started ' : 'Collected ') + when(r.Started) + (r.Examiner ? ' by ' + r.Examiner : ''), sub: day(r.From) + ' – ' + day(r.To) + (r.Acquisition ? ' · ' + r.Acquisition + ' · list SHA-256 ' + String(r.ListSha256).slice(0, 4) + '…' + String(r.ListSha256).slice(-4) : ''), parts: parts }; }) };
    }
    // ----- import tool output (Phase 13a)
    imOpen(m, k) {
      if (!m || !k) { return; }
      this.setState({ imCase: { Matter: m.id, Case: k.caseId, m: m, k: k }, appIm: null, appImPast: null, imSel: '', imOff: {}, imWho: '', imOn: '' }); this.go('import'); this.imLoadPast();
    }
    imLoadPast() { var self = this, c = this.state.imCase || {}; call('importList', { Matter: c.Matter, Case: c.Case }).then(function (r) { self.setState({ appImPast: JSON.parse(r.Json) }); }, function (e) { self.say(e.message); }); }
    imPick(kind) {
      var self = this, c = this.state.imCase || {};
      call(kind === 'folder' ? 'pickFolder' : 'pickFile', { Filter: 'Tool output (*.csv;*.json;*.jsonl)|*.csv;*.json;*.jsonl' }).then(function (p) {
        if (!p) { return; } self.setState({ appIm: { Path: p, Files: [], scanning: true }, imSel: '', imOff: {} });
        self.setState({ imTenants: '', imTenDraft: undefined, imTenEdit: false, imExp: {} });
        return call('importScan', { Matter: c.Matter, Case: c.Case, Path: p }).then(function (r) { var t = JSON.parse(r.Json); var l = t.Files ? (Array.isArray(t.Files) ? t.Files : [t.Files]) : []; t.Files = l; var first = l.filter(function (f) { return f.Kind !== 'no'; })[0] || l[0]; self.setState({ appIm: t, imZone: t.Zone || '', imSel: first ? first.Id : '' }); });
      }).catch(function (e) { self.setState({ appIm: null }); self.say(e.message); });
    }
    imRescan(tenants) {
      var self = this, c = this.state.imCase || {}, t = this.state.appIm; if (!t || !t.Path) { return; }
      this.setState({ imTenants: tenants });
      call('importScan', { Matter: c.Matter, Case: c.Case, Path: t.Path, Tenants: tenants }).then(function (r) { var x = JSON.parse(r.Json); x.Files = x.Files ? (Array.isArray(x.Files) ? x.Files : [x.Files]) : []; self.setState({ appIm: x }); }, function (e) { self.say(e.message); });
    }
    imImport(list) {
      var self = this, c = this.state.imCase || {}, files = ((this.state.appIm || {}).Files || []);
      var paths = list.map(function (f) { var x = files.filter(function (y) { return y.Id === f.id; })[0]; return x ? x.Path : ''; }).filter(Boolean);
      self.setState({ toast: 'Copying, fingerprinting and reading ' + paths.length + ' file' + (paths.length === 1 ? '' : 's') + '…' });
      var exp = {}; list.forEach(function (f) { if (f.noTimes) { var v = (self.state.imExp || {})[f.id]; exp[f.path] = v === undefined ? f.exported : v; } });
      call('importRun', { Matter: c.Matter, Case: c.Case, Paths: paths, RanBy: this.state.imWho, On: this.state.imOn, Tenants: this.state.imTenants || '', Exported: exp }).then(function (r) {
        self.setState({ appIm: null, imOff: {}, imSel: '', toast: 'Imported ' + r.Files + ' file' + (r.Files === 1 ? '' : 's') + ' (' + String(r.Records).replace(/\B(?=(\d{3})+(?!\d))/g, ',') + ' records): copied into the case, made read-only and fingerprinted; recorded in the custody log. The timeline was rebuilt.' }); self.imLoadPast();
      }, function (e) { self.say(e.message); });
    }
    imModel() {
      var s = this.state, t = s.appIm, past = s.appImPast; var list = function (a) { return a ? (Array.isArray(a) ? a : [a]) : []; };
      var M = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
      var day = function (w) { return w ? (+w.slice(8, 10)) + ' ' + M[+w.slice(5, 7) - 1] + ' ' + w.slice(0, 4) : ''; };
      var when = function (w) { if (!w) { return ''; } var h = +w.slice(11, 13); return (+w.slice(8, 10)) + ' ' + M[+w.slice(5, 7) - 1] + ' ' + (h % 12 || 12) + ':' + w.slice(14, 16) + ' ' + (h < 12 ? 'AM' : 'PM'); };
      var size = function (n) { return n >= 1048576 ? (n / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1024)) + ' KB'; };
      var c = s.imCase || {};
      var cloud = list(t ? t.Files : []).some(function (f) { return !!f.Cloud; });
      return { cloud: cloud, tenants: t ? list(t.Tenants) : [], tenantsFrom: t ? t.TenantsFrom || '' : '', zone: t ? t.Zone : '', caseName: c.k ? (c.k.name || '') : (past ? past.CaseName : ''), scope: 'Times are read from each file and shown in ' + (t && t.Zone ? t.Zone : (s.imZone || 'the case\'s')) + ' time · originals are kept unchanged in the case',
        path: !t ? '' : t.scanning ? 'Reading ' + t.Path + '…' : t.Path + (t.IsFolder ? ' (folder, ' + list(t.Files).length + ' file' + (list(t.Files).length === 1 ? '' : 's') + ' found)' : ''),
        files: list(t ? t.Files : []).map(function (f) { var rd = f.Kind !== 'no';
          var rel = t.IsFolder && f.Path.indexOf(t.Path) === 0 ? f.Path.slice(t.Path.length).replace(/^[\\\/]+/, '') : f.Path;
          return { id: f.Id, path: f.Path, noTimes: !!f.NoTimes, exported: f.Exported || '', name: f.Name, sub: (rel === f.Name ? '' : rel + ' · ') + size(f.Size), format: f.FormatName + (!rd && f.Format ? ' (not read)' : ''), kind: f.Kind, zone: rd ? f.Zone + (f.Why ? ' · ' + f.Why : '') : f.Why, rows: f.Rows || 0,
            range: rd && f.From ? (f.From.slice(0, 10) === f.To.slice(0, 10) ? day(f.From) : day(f.From).replace(/ \d{4}$/, f.From.slice(0, 4) === f.To.slice(0, 4) ? '' : ' ' + f.From.slice(0, 4)) + ' – ' + day(f.To)) : '',
            levels: list(f.Levels).map(function (l) { return list(l); }), prev: list(f.Prev).map(function (r) { r = list(r); return [when(r[0]), r[1], r[2], r[3]]; }), map: list(f.Map).map(function (m) { return list(m); }) }; }),
        past: list(past ? past.Items : []).map(function (x) { var fl = list(x.Files); var n = fl.reduce(function (a, f) { return a + (+f.Rows || 0); }, 0);
          return [when(String(x.When).replace(' ', 'T')), fl.map(function (f) { return f.Format; }).filter(function (v, i, a) { return a.indexOf(v) === i; }).join(', '), fl.length + ' file' + (fl.length === 1 ? '' : 's') + ' · ' + n + ' records · run by ' + x.RanBy + (x.On ? ' on ' + x.On : '') + ' · list SHA-256 ' + String(x.ListSha256).slice(0, 4) + '…' + String(x.ListSha256).slice(-4), x.Who]; }) };
    }
    // ----- compromise check (Phase 12)
    // ----- exposure (7.5 G2): breach and vulnerability checks for one case
    xpOpen(m, k) {
      if (!m || !k) { return; }
      var self = this;
      this.setState({ xpCase: { Matter: m.id, Case: k.caseId }, xpData: null, xpFails: [], xpPrev: null, xpAllow: null, xpCrumbText: (m.name ? m.name + ' › ' : '') + (k.name || k.caseId), xpValue: '', xpCveText: '', xpDomain: '' });
      this.go('exposure');
      call('expGet', { Matter: m.id, Case: k.caseId }).then(function (r) { self.setState({ xpData: r, xpDomain: r.Domain || '', xpValue: r.Mailbox || '' }); }, function (e) { self.say(e.message); });
    }
    xpRun(cmd, a) {
      var self = this, c = this.state.xpCase; if (!c) { return; }
      this.setState({ xpBusy: true });
      return call(cmd, Object.assign({ Matter: c.Matter, Case: c.Case }, a || {})).then(function (r) { self.setState({ xpData: r, xpBusy: false }); return r; }, function (e) { self.setState({ xpBusy: false }); self.say(e.message); });
    }
    // ----- 7.5 H1b: this drive (copy to a drive, earlier versions, prepare a new drive)
    drvNorm(d) { if (!d) { return d; } d.Platforms = list(d.Platforms); d.Versions = list(d.Versions); d.Targets = list(d.Targets).map(function (t) { t.Copy = list(t.Copy).map(function (c) { c.Info = null; return c; }); t.Parts = list(t.Parts); return t; }); if (d.Zip) { d.Zip.Platforms = list(d.Zip.Platforms); } return d; }
    drvLoad(again) { var self = this; call('driveSetup').then(function (d) { d = self.drvNorm(d); var st = { drvSetup: d }; if (d.RunningJob && !self.state.drvJob) { st.drvJob = { kind: 'copy', id: d.RunningJob, prog: null }; } self.setState(st); if (st.drvJob) { self.drvPoll(); } if (again) { self.say('Looked again: ' + list(d.Targets).length + ' USB drive' + (list(d.Targets).length === 1 ? '' : 's') + '.'); } if (self.state.dcMount) { self.drvReplan(); } }, function (e) { self.say(e.message); }); }
    drvFrom(k) { this.setState({ dcFrom: k, dcPlan: null }); this.drvReplan(); }
    drvChooseZip() { var self = this; call('pickFile', { Filter: 'traceCORE release (*.zip)|*.zip', Start: 'last' }).then(function (p) { if (!p) { return; } self.say('Checking the release ZIP against its signed manifest…');
      return call('driveZip', { Path: p }).then(function (z) { z.Platforms = list(z.Platforms); var d = Object.assign({}, self.state.drvSetup || {}); d.Zip = z; self.setState({ drvSetup: d, dcFrom: 'zip', dcPlan: null }); self.say('Release ZIP ' + z.Version + ' ' + z.Edition + ': signed manifest valid.'); self.drvReplan(); }); }).catch(function (e) { self.say(e.message); }); }
    drvPick(m) { this.setState({ dcMount: m, dcPlan: null }); this.drvReplan(m); }
    drvPlats() { var s = this.state, d = s.drvSetup || {}, src = (s.dcFrom === 'zip' && d.Zip) ? list(d.Zip.Platforms) : list(d.Platforms), pick = s.dcPlats || {}; return src.map(function (p) { return p.Id; }).filter(function (id) { return id === 'windows-x64' || pick[id] !== false; }); }
    drvReplan(m) { var self = this, mount = m || this.state.dcMount; if (!mount) { return; } var from = (this.state.dcFrom === 'zip' && (this.state.drvSetup || {}).Zip) ? 'zip' : 'drive';
      call('drivePlan', { Source: from, Mount: mount, Platforms: this.drvPlats() }).then(function (p) { if (self.state.dcMount === mount) { p.Mount = mount; p.Problems = list(p.Problems); p.Warnings = list(p.Warnings); p.Kept = list(p.Kept); self.setState({ dcPlan: p }); } }, function (e) { self.setState({ dcPlan: null }); self.say(e.message); }); }
    drvCopy() { var self = this, s = this.state, from = (s.dcFrom === 'zip' && (s.drvSetup || {}).Zip) ? 'zip' : 'drive', lab = s.dcPlan && s.dcPlan.Identity ? s.dcPlan.Identity.Label : '';
      this.setState({ dcBusy: true }); call('driveCopy', { Source: from, Mount: s.dcMount, Platforms: this.drvPlats() }).then(function (r) { self.setState({ dcBusy: false, drvJob: { kind: 'copy', id: r.Job, label: lab, prog: null } }); self.drvPoll(); }, function (e) { self.setState({ dcBusy: false }); self.say(e.message); }); }
    drvPrepare(id, confirm) { var self = this; call('drivePrepare', { Disk: id, Confirm: confirm, Platforms: list((this.state.drvSetup || {}).Platforms).map(function (p) { return p.Id; }) }).then(function (r) { self.setState({ drvJob: { kind: 'prepare', id: r.Job, label: 'TRACECORE', prog: null } }); self.drvPoll(); }, function (e) { self.say(e.message); }); }
    drvPoll() { var self = this; this.tick('drv', 800, function () { var j = self.state.drvJob; if (!j || !j.id) { return false; }
      call('driveJob', { Job: j.id }).then(function (p) { var cur = self.state.drvJob; if (!cur || cur.id !== j.id) { return; } if (p) { p.Steps = list(p.Steps); if (p.Result) { p.Result.Changed = list(p.Result.Changed); } } self.setState({ drvJob: Object.assign({}, cur, { prog: p }) }); if (p && p.Done) { self.stop('drv'); self.drvLoad(false); } }, function () {}); return true; }); }
    drvStop() { var j = this.state.drvJob, self = this; if (j && j.id) { call('driveJobStop', { Job: j.id }).then(function () { self.say('Stopping after the current file…'); }, function (e) { self.say(e.message); }); } }
    drvEject() { var self = this, p = (this.state.drvJob || {}).prog, m = p && p.Result ? p.Result.Mount : ''; if (!m) { return; } call('driveEject', { Mount: m }).then(function (r) { self.say(r.Message); self.drvLoad(false); }, function (e) { self.say(e.message); }); }
    drvGoBack(folder) { var self = this; call('driveRollback', { Folder: folder }).then(function (r) { self.say(r.Message); self.drvLoad(false); }, function (e) { self.say(e.message); }); }
    drvCancelBack() { var self = this; call('driveRollbackCancel').then(function () { self.say('Going back cancelled. Nothing changed.'); self.drvLoad(false); }, function (e) { self.say(e.message); }); }
    drvTidy(folders) { var self = this; call('driveTidy', { Folders: folders }).then(function (r) { self.say('Removed ' + r.Removed + ' older version' + (r.Removed === 1 ? '' : 's') + ', ' + r.Freed + ' freed.'); self.drvLoad(false); }, function (e) { self.say(e.message); }); }
    xpDoAllow(a) { var self = this; this.xpRun('expPolicy', a).then(function (r) { if (r) { self.setState({ xpAllow: null }); self.say(a.Allow ? 'Online lookups allowed for this case; recorded in the custody log.' : 'Online lookups stopped for this case; recorded in the custody log.'); } }); }
    xpDoPreview(p, v) { var self = this; call('expPreview', { Provider: p, Value: v }).then(function (r) { self.setState({ xpPrev: r, xpPass: '' }); }, function (e) { self.say(e.message); }); }
    xpDoLookup() {
      var self = this, pv = this.state.xpPrev; if (!pv) { return; }
      var pass = this.state.kpSession || this.state.xpPass || '';
      this.xpRun('expLookup', { Provider: pv.Provider, Value: pv.Sends, Passphrase: pass }).then(function (r) {
        self.setState({ xpPass: '' }); if (!r) { return; }
        self.setState({ xpPrev: null });
        var last = r.Last || {};
        if (!last.Ok) { self.setState({ xpFails: [last].concat(self.state.xpFails || []).slice(0, 5) }); self.say(last.Message); } else { self.say('Looked up and saved in this case.'); }
      });
    }
    xpDoFinding(r) {
      var self = this, c = this.state.xpCase; if (!c) { return; }
      call('expFinding', { Matter: c.Matter, Case: c.Case, File: r.File }).then(function () { self.say('Finding written as a hypothesis, citing the saved result. Review it in Findings.'); }, function (e) { self.say(e.message); });
    }
    xpOpenFile(r) { var self = this; call('open', { Path: r.File }).catch(function (e) { self.say(e.message); }); }
    xpLink(u) { var self = this; call('openUrl', { Url: u }).catch(function (e) { self.say(e.message); }); }
    cxOpen(m, k) {
      if (!m || !k) { return; }
      this.setState({ cxCase: { Matter: m.id, Case: k.caseId, m: m, k: k }, appCx: null, cxSel: '', cxDone: {} }); this.go('compromise'); this.cxLoad(false);
    }
    cxLoad(rebuild) {
      var self = this, c = this.state.cxCase || {};
      call('compromise', { Matter: c.Matter, Case: c.Case, Rebuild: !!rebuild }).then(function (r) { var t = JSON.parse(r.Json); var ev = t.Evidence ? (Array.isArray(t.Evidence) ? t.Evidence : [t.Evidence]) : [];
        self.setState({ appCx: t, cxDone: t.Done || {}, cxSel: ev.length ? ev[0].Id : '', toast: rebuild ? 'Checked again from the records in the case.' : '' }); }, function (e) { self.say(e.message); });
    }
    cxRecheck() { this.setState({ appCx: null }); this.cxLoad(true); }
    cxMakeFindings() {
      var self = this, c = this.state.cxCase || {};
      call('compromiseFindings', { Matter: c.Matter, Case: c.Case }).then(function (r) { self.setState({ toast: r.Added ? r.Added + ' finding' + (r.Added === 1 ? '' : 's') + ' made as hypotheses, each linked to its evidence. Review them in Findings.' : 'These answers are already in Findings.' }); }, function (e) { self.say(e.message); });
    }
    cxToggle(id, title, on) {
      var self = this, c = this.state.cxCase || {};
      call('compromiseTodo', { Matter: c.Matter, Case: c.Case, Id: id, Title: title, Done: !!on }).then(function (r) { self.setState({ cxDone: r.Done || {} }); }, function (e) { self.say(e.message); });
    }
    cxJump(kind) { var c = this.state.cxCase || {}; if (kind === 'persist') { this.peOpen(c.m, c.k); } else if (kind === 'remote') { this.raOpen(c.m, c.k); } else if (kind === 'coverage') { this.cvOpen(c.m, c.k); } else if (kind === 'm365') { this.m3Open(c.m, c.k); } else { this.tlOpen(c.m, c.k); } }
    cxModel() {
      var t = this.state.appCx; var list = function (a) { return a ? (Array.isArray(a) ? a : [a]) : []; };
      if (!t) { return { caseName: (this.state.cxCase && this.state.cxCase.k) ? this.state.cxCase.k.name || '' : '', scope: 'Working out the answers from the records in the case…', zoneHead: 'TIME', overall: 'loading', headline: 'Working out the answers…', basis: '', gaps: '', parts: [], recs: {}, techs: {}, todo: [] }; }
      var M = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
      var fmt = function (w) { if (!w) { return 'No time'; } var h = +w.slice(11, 13), mi = w.slice(14, 16); return (+w.slice(8, 10)) + ' ' + M[+w.slice(5, 7) - 1] + (w.slice(0, 4) !== String(new Date().getFullYear()) ? ' ' + w.slice(0, 4) : '') + ' ' + (h % 12 || 12) + ':' + mi + ' ' + (h < 12 ? 'AM' : 'PM'); };
      var ev = {}; list(t.Evidence).forEach(function (e) { ev[e.Id] = e; });
      var recs = {}; list(t.Evidence).forEach(function (e) { recs[e.Id] = [e.Title, e.Why, list(e.Rows).map(function (r) { return list(r); }), e.False, e.Open]; });
      return { caseName: t.CaseName, scope: t.Scope, zoneHead: String(t.Zone || '').toUpperCase() + ' TIME', overall: t.Overall, headline: t.Headline, basis: t.Basis, gaps: t.Gaps, m365: t.Kind === 'M365', techs: t.Techs || {}, recs: recs,
        parts: list(t.Parts).map(function (p) { return { id: p.Id, q: p.Q, v: p.V, answer: p.Answer, limit: p.Limit || '', tech: list(p.Tech).map(function (x) { return list(x); }),
          ev: list(p.Ev).map(function (id) { var e = ev[id] || {}; return [id, fmt(e.When), e.What, e.Detail, e.Src]; }) }; }),
        todo: list(t.Todo).map(function (x) { return list(x); }) };
    }
    cvOpen(m, k) {
      var self = this; if (!m || !k) { return; }
      this.setState({ cvCase: { Matter: m.id, Case: k.caseId }, appCv: null, cvSel: '' }); this.go('coverage');
      call('coverage', { Matter: m.id, Case: k.caseId }).then(function (r) { var t = JSON.parse(r.Json); var l = t.Sources ? (Array.isArray(t.Sources) ? t.Sources : [t.Sources]) : []; self.setState({ appCv: t, cvSel: l.length ? 'src:' + l[0].Id : '' }); }, function (e) { self.say(e.message); });
    }
    cvModel() {
      var t = this.state.appCv; var list = function (a) { return a ? (Array.isArray(a) ? a : [a]) : []; };
      var pairs = function (a) { return list(a).map(function (x) { return list(x); }); };
      if (!t) { return { caseName: '', scope: 'Reading the case…', axis: ['', ''], window: ['', ''], ticks: [], sources: [], settings: [], av: [], avNote: '', noRun: false }; }
      var ax = list(t.Axis), win = list(t.Window);
      var ms = function (d) { return Date.UTC(+d.slice(0, 4), +d.slice(5, 7) - 1, +d.slice(8, 10)); };
      var iso = function (n) { var d = new Date(n); return d.getUTCFullYear() + '-' + String(d.getUTCMonth() + 1).padStart(2, '0') + '-' + String(d.getUTCDate()).padStart(2, '0'); };
      var mon = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
      var ticks = []; if (ax[0] && ax[1]) { var a = ms(ax[0]), z = ms(ax[1]); for (var i = 0; i < 5; i++) { var d = new Date(a + (z - a) * i / 4); ticks.push(d.getUTCDate() + ' ' + mon[d.getUTCMonth()]); } }
      return { caseName: t.CaseName, scope: t.Scope, noRun: !!t.NoRun, axis: ax.length === 2 ? ax : ['', ''], window: win[0] ? [win[0], iso(ms(win[1]) + 864e5)] : ['', ''], ticks: ticks,
        sources: list(t.Sources).map(function (x) { return { id: x.Id, name: x.Name, sub: x.Sub, from: x.From || '', to: x.To || '', status: x.Status === 'unknown' ? 'none' : x.Status, text: x.Text, rows: pairs(x.Rows), advice: x.Advice || '' }; }),
        settings: list(t.Settings).map(function (x) { return { id: x.Id, name: x.Name, state: x.State, meaning: x.Meaning, advice: x.Advice || '', bad: !!x.Bad }; }),
        av: list(t.Av).map(function (x) { return { id: x.Id, product: x.Product, tool: x.Tool, result: x.Result, state: x.State, when: x.When || '', rows: pairs(x.Rows) }; }), avNote: t.AvNote || '' };
    }
    // ----- unified timeline (Phase 8)
    tlRangeArgs() {
      var st = this.state, t = this.state.appTl || {}, win = t.Window || (st.tlBuilt && st.tlBuilt.Window) || ['', ''], r = st.tlRange || 'window';
      var pad = function (n) { return String(n).padStart(2, '0'); };
      if (r.indexOf('hour:') === 0) { var k = r.slice(5); return { From: k + ':00', To: k + ':59', Bucket: 'minute', step: 'minute', a: k + ':00', b: k + ':59' }; }
      if (r === 'day') { var cur = (t.Rows || []).filter(function (x) { return x.RecordId === st.tlSel; })[0]; var d = cur ? cur.Start.slice(0, 10) : (win[0] || ''); return d ? { From: d, To: d, Bucket: 'hour', step: 'hour', a: d + ' 00:00', b: d + ' 23:00' } : { Bucket: 'day', step: 'day' }; }
      if (r === 'window' && win[0]) { var days = (Date.UTC(+win[1].slice(0, 4), +win[1].slice(5, 7) - 1, +win[1].slice(8, 10)) - Date.UTC(+win[0].slice(0, 4), +win[0].slice(5, 7) - 1, +win[0].slice(8, 10))) / 864e5 + 1;
        return days <= 6 ? { From: win[0], To: win[1], Bucket: 'hour', step: 'hour', a: win[0] + ' 00:00', b: win[1] + ' 23:00' } : { From: win[0], To: win[1], Bucket: 'day', step: 'day', a: win[0] + ' 00:00', b: win[1] + ' 00:00' }; }
      return { Bucket: 'day', step: 'day' };
    }
    tlQuery(keepSel) {
      var self = this, c = this.state.tlCase; if (!c) { return; }
      var ra = this.tlRangeArgs(), st = this.state;
      var args = { Matter: c.Matter, Case: c.Case, Kinds: st.tlKinds, Accounts: st.tlAccts, Sources: st.tlSrcs, Text: st.tlText || '', Page: st.tlPage || 1, PageSize: 200, Bucket: ra.Bucket };
      if (ra.From) { args.From = ra.From; args.To = ra.To; }
      var seq = (this.tlSeq = (this.tlSeq || 0) + 1);
      return call('timelineQuery', args).then(function (r) { if (seq !== self.tlSeq) { return; } var t = JSON.parse(r.Json); t.range = ra; var o = { appTl: t }; if (!keepSel) { var l = t.Rows ? (Array.isArray(t.Rows) ? t.Rows : [t.Rows]) : []; o.tlSel = l.length ? l[0].RecordId : ''; } self.setState(o); }, function (e) { self.say(e.message); });
    }
    tlOpen(m, k) {
      var self = this; if (!m || !k) { return; }
      this.setState({ tlCase: { Matter: m.id, Case: k.caseId }, appTl: null, tlBuilding: true, tlKinds: [], tlAccts: [], tlSrcs: [], tlText: '', tlRange: 'window', tlPage: 1, tlSel: '', tlNoteDraft: {} }); this.go('timeline');
      call('timelineBuild', { Matter: m.id, Case: k.caseId }).then(function (r) { var b = JSON.parse(r.Json); self.setState({ tlBuilding: false, tlBuilt: b }); self.tlQuery(); }, function (e) { self.setState({ tlBuilding: false }); self.say(e.message); self.tlQuery(); });
    }
    tlFilter(o) { var self = this; this.setState(o); clearTimeout(this.tlT); this.tlT = setTimeout(function () { self.tlQuery(); }, o.tlText !== undefined ? 300 : 0); }
    tlZoom(b) { if (b && b.key) { this.tlFilter({ tlRange: b.zoom || ('hour:' + b.key.slice(0, 13)), tlPage: 1 }); } }
    tlPageBy(d) { var t = this.state.appTl || {}; var p = (this.state.tlPage || 1) + d; var max = Math.max(1, Math.ceil((t.Total || 0) / 200)); if (p < 1 || p > max) { return; } this.setState({ tlPage: p }); var self = this; setTimeout(function () { self.tlQuery(); }, 0); }
    tlMark(id, patch) {
      var self = this, c = this.state.tlCase; if (!c) { return; }
      call('timelineMark', Object.assign({ Matter: c.Matter, Case: c.Case, RecordId: id }, patch)).then(function (r) { var t = Object.assign({}, self.state.appTl); t.Marks = JSON.parse(r.Json); self.setState({ appTl: t }); }, function (e) { self.say(e.message); });
    }
    tlSetPin(id, on) { this.tlMark(id, { Pinned: !!on }); this.say(on ? 'Pinned to the case; it goes into the evidence pack with your note.' : 'Unpinned.'); }
    tlSetTags(id, tags) { this.tlMark(id, { Tags: tags }); }
    tlTypeNote(id, v) { var d = Object.assign({}, this.state.tlNoteDraft || {}); d[id] = v; this.setState({ tlNoteDraft: d }); }
    tlSaveNote(id, v) { var m = ((this.state.appTl || {}).Marks || {})[id]; if ((m ? m.Note || '' : '') === v) { return; } this.tlMark(id, { Note: v }); }
    tlMakeFinding(r) {
      var self = this, c = this.state.tlCase || {};
      call('findingSave', { Matter: c.Matter, Case: c.Case, Statement: r.kind + ': ' + r.act + ' (' + r.t + ').', Status: 'Hypothesis', Why: '', Alt: '', For: ['timeline:' + r.id] }).then(function (x) {
        self.fdApply(x); var l = (JSON.parse(x.Json).Findings) || []; l = Array.isArray(l) ? l : [l];
        self.setState({ fdCase: { Matter: c.Matter, Case: c.Case }, fdSel: l.length ? l[l.length - 1].Id : '', fdRec: '', fdFilter: 'all', fdEdit: '', fdPick: '', fdReviewing: false }); self.go('findings');
        self.say('Finding written as a hypothesis with this record linked.'); self.loadCases();
      }, function (e) { self.say(e.message); });
    }
    tlExport() {
      var self = this, c = this.state.tlCase; if (!c) { return; } this.say('Writing the evidence pack…');
      call('timelineExport', { Matter: c.Matter, Case: c.Case }).then(function (r) { self.say('Evidence pack written: ' + r.Records + ' records, ' + r.Pinned + ' pinned, ' + r.Sources + ' source files hashed. ' + r.Path + (r.CustodyOk ? '' : ' Warning: the custody log does not check out.')); self.loadCases(); }, function (e) { self.say(e.message); });
    }
    tlModel() {
      var t = this.state.appTl, st = this.state; var list = function (a) { return a ? (Array.isArray(a) ? a : [a]) : []; };
      var b = st.tlBuilt;
      if (!t) { return { caseName: '', zone: '', scope: st.tlBuilding ? 'Reading the case into the timeline…' : 'Reading the timeline…', window: ['', ''], total: 0, hours: [], bars: [], ticks: [], rows: [], serverFiltered: true, facets: { kind: [], acct: [], src: [] }, pins: {}, notes: {}, tagsOf: {}, title: st.tlBuilding ? 'Building the timeline…' : 'Loading…', pageText: '', histNote: '' }; }
      var marks = t.Marks || {}, pins = {}, notes = {}, tagsOf = {}; Object.keys(marks).forEach(function (k) { if (marks[k].Pinned) { pins[k] = true; } notes[k] = marks[k].Note || ''; tagsOf[k] = list(marks[k].Tags); });
      Object.keys(st.tlNoteDraft || {}).forEach(function (k) { notes[k] = st.tlNoteDraft[k]; });
      var zone = t.Zone || '';
      var rows = list(t.Rows).map(function (x) {
        var ap = x.Approximate || '', m = /PC clock was ([^;]+?) here/.exec(ap);
        var flag = x.Hold ? 'Held' : (/back-dated/.test(x.Kind) ? 'Back-dated?' : (m ? 'Clock ' + m[1] : (/clock-change hour/.test(ap) ? 'Clock-change hour' : '')));
        var warn = [x.Hold, ap].filter(function (v) { return v; }).join(' · ');
        var det = [['Source', x.SourceCode + (x.SourceRef ? ' · ' + x.SourceRef : '')]];
        if (x.Detail) { det.push(['Detail', x.Detail]); } if (x.Address) { det.push(['Address', x.Address]); } if (x.End) { det.push(['Until', x.End]); }
        return { id: x.RecordId, recId: x.RecordId, t: (x.Start || '').slice(0, 16), kind: x.Kind, acct: x.Account, act: x.Action, src: x.SourceCode, flag: flag, utc: x.Utc || '(not placed: held)', warn: warn, rows: det, computer: x.Computer };
      });
      var ra = t.range || {}; var bk = {}; list(t.Buckets).forEach(function (q) { q = list(q); bk[q[0]] = q[1]; });
      var keys = Object.keys(bk).filter(function (k) { return k !== 'held'; }).sort();
      var stepMs = { minute: 6e4, hour: 36e5, day: 864e5 }[ra.step || 'day'];
      var toMs = function (k) { return Date.UTC(+k.slice(0, 4), +k.slice(5, 7) - 1, +k.slice(8, 10), +(k.slice(11, 13) || 0), +(k.slice(14, 16) || 0)); };
      var trunc = function (k) { return ra.step === 'day' ? k.slice(0, 10) + ' 00:00' : (ra.step === 'hour' ? k.slice(0, 13) + ':00' : k.slice(0, 16)); };
      var nb = {}; keys.forEach(function (k) { var kk = trunc(k); nb[kk] = (nb[kk] || 0) + bk[k]; });
      var a = ra.a ? trunc(ra.a) : (keys.length ? trunc(keys[0]) : ''), z = ra.b ? trunc(ra.b) : (keys.length ? trunc(keys[keys.length - 1]) : '');
      var bars = [], fmtKey = function (ms) { var d = new Date(ms); var p = function (n) { return String(n).padStart(2, '0'); }; return d.getUTCFullYear() + '-' + p(d.getUTCMonth() + 1) + '-' + p(d.getUTCDate()) + ' ' + p(d.getUTCHours()) + ':' + p(d.getUTCMinutes()); };
      var mon = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
      var label = function (ms) { var d = new Date(ms); var h = d.getUTCHours(); return d.getUTCDate() + ' ' + mon[d.getUTCMonth()] + (ra.step === 'day' ? '' : ' ' + (h % 12 || 12) + (ra.step === 'minute' ? ':' + String(d.getUTCMinutes()).padStart(2, '0') : '') + ' ' + (h < 12 ? 'AM' : 'PM')); };
      if (a && z) { var n0 = toMs(a), n1 = toMs(z); if ((n1 - n0) / stepMs > 400) { stepMs = Math.ceil((n1 - n0) / 400 / stepMs) * stepMs; }
        for (var ms = n0; ms <= n1; ms += stepMs) { var key = fmtKey(ms), n = 0; Object.keys(nb).forEach(function (k) { var km = toMs(k); if (km >= ms && km < ms + stepMs) { n += nb[k]; } });
          bars.push({ n: n, key: key, zoom: ra.step === 'day' ? null : (ra.step === 'hour' ? 'hour:' + key.slice(0, 13) : null), tip: label(ms) + ': ' + n + ' record' + (n === 1 ? '' : 's') }); } }
      bars.forEach(function (x) { if (!x.zoom && ra.step === 'day') { x.zoom = null; } });
      var ticks = []; if (bars.length) { for (var i = 0; i < 5; i++) { var j = Math.round(i * (bars.length - 1) / 4); ticks.push(label(toMs(bars[j].key))); } }
      var win = list(t.Window), band = null;
      if (win[0] && a && z) { var w0 = toMs(win[0] + ' 00:00'), w1 = toMs(win[1] + ' 23:59'), r0 = toMs(a), r1 = toMs(z) + stepMs; var L = Math.max(w0, r0), R = Math.min(w1, r1); band = R > L ? [Math.round(100 * (L - r0) / (r1 - r0)), Math.round(100 * (R - L) / (r1 - r0))] : [0, 0]; }
      var facet = function (f) { return list(f).map(function (q) { return list(q); }); };
      var filtered = (st.tlKinds || []).length || (st.tlAccts || []).length || (st.tlSrcs || []).length || st.tlText || (st.tlRange || 'window') !== 'all';
      var page = t.Page || 1, from = t.Total ? (page - 1) * 200 + 1 : 0, to = Math.min(t.Total, page * 200);
      var built = st.tlBuilt, runs = built ? list(built.Runs).length : 0;
      var rangeWord = { window: 'in the incident window', day: 'on this day', all: '' }[st.tlRange] || 'in this hour';
      return { caseName: t.CaseName || '', zone: zone, scope: (t.MatterName || '') + (win[0] ? ' · ' + win[0] + ' to ' + win[1] : '') + (runs ? ' · ' + runs + ' incident trace' + (runs === 1 ? '' : 's') : '') + (built ? ' · ' + Number(built.Indexed).toLocaleString() + ' records' : ''),
        window: win, total: t.Total, rows: rows, serverFiltered: true, bars: bars, ticks: ticks, band: band, hours: [],
        facets: { kind: facet(t.Kinds), acct: facet(t.Accounts), src: facet(t.Sources) }, pins: pins, notes: notes, tagsOf: tagsOf, tags: list(t.Tags),
        title: Number(t.Total).toLocaleString() + ' record' + (t.Total === 1 ? '' : 's') + (rangeWord ? ' ' + rangeWord : ''),
        pageText: t.Total ? 'Showing ' + from.toLocaleString() + '–' + to.toLocaleString() + ' of ' + Number(t.Total).toLocaleString() + ' · oldest first · ' + t.Ms + ' ms' : (filtered ? 'Nothing matches these filters.' : 'No records yet: run an incident trace with this case open.'),
        histNote: 'Records per ' + ({ minute: 'minute', hour: 'hour', day: 'day' }[ra.step] || 'day') + ', ' + zone + ' time. The blue band is the incident window from the matter.' + (ra.step === 'hour' ? ' Click a bar to zoom into that hour.' : '') };
    }
    // ----- startup items / persistence explorer (Phase 6)
    peModel() {
      var t = this.state.appPersist; var list = function (a) { return a ? (Array.isArray(a) ? a : [a]) : []; };
      if (!t) { return { caseName: '', scope: 'Reading the case…', window: ['', ''], profiles: '', checked: {}, items: [], recs: {} }; }
      var recs = {}; var r = t.Recs || {}; Object.keys(r).forEach(function (k) { recs[k] = [r[k].Title, list(r[k].Rows).map(function (x) { return list(x); })]; });
      var win = list(t.Window);
      return { caseName: t.CaseName, run: t.Run, noRun: !!t.NoRun, scope: t.Scope, profiles: t.Profiles, window: win.length === 2 ? win : ['', ''], checked: t.Checked || {}, recs: recs,
        items: list(t.Items).map(function (x) { return { id: x.Id, cat: x.Cat, name: x.Name, cmd: x.Cmd, status: x.Status, profile: x.Profile, when: x.When || '', signer: x.Signer, where: x.Where, sha: x.Sha, basis: x.Basis, why: list(x.Why), rec: x.Rec }; }) };
    }
    peOpen(m, k) {
      var self = this; if (!m || !k) { return; }
      this.setState({ peCase: { Matter: m.id, Case: k.caseId }, appPersist: null, peCat: 'review', peSel: '', peRec: '', peFilter: 'all' }); this.go('persist');
      call('persistence', { Matter: m.id, Case: k.caseId }).then(function (r) { self.setState({ appPersist: JSON.parse(r.Json) }); }, function (e) { self.say(e.message); });
    }
    peMakeFinding(it) {
      var self = this, c = this.state.peCase || {}, run = (this.state.appPersist || {}).Run || '';
      var label = { review: 'needs review', notyours: 'is the same product as your IT but not your instance', unknown: 'has an unknown publisher' }[it.status];
      var stmt = it.name + ' is set to start automatically' + (label ? ' and ' + label : '') + (it.why.length ? ': ' + it.why[0].charAt(0).toLowerCase() + it.why[0].slice(1) + '.' : '.');
      call('findingSave', { Matter: c.Matter, Case: c.Case, Statement: stmt, Status: 'Hypothesis', Why: '', Alt: '', For: ['persist:' + run + '#' + it.id] }).then(function (r) {
        self.fdApply(r); var l = (JSON.parse(r.Json).Findings) || []; l = Array.isArray(l) ? l : [l];
        self.setState({ fdCase: { Matter: c.Matter, Case: c.Case }, fdSel: l.length ? l[l.length - 1].Id : '', fdRec: '', fdFilter: 'all', fdEdit: '', fdPick: '', fdReviewing: false }); self.go('findings');
        self.say('Finding written as a hypothesis with this startup item linked. Decide its status when you have checked it.'); self.loadCases();
      }, function (e) { self.say(e.message); });
    }
    // ----- IT profiles (Phase 3)
    loadIt(first) { var self = this; call('itProfiles').then(function (r) { if (!r || !r.Json) { return; } var t = JSON.parse(r.Json); self.setState({ appIt: t }); if (first && t.FirstRun && !self.state.itOffered) { self.setState({ itOffered: true }); self.itStartWizard(null, 1); } }, function () {}); }
    itModel() {
      var t = this.state.appIt; var list = function (a) { return a ? (Array.isArray(a) ? a : [a]) : []; };
      if (!t) { return { profiles: [], catalog: [], found: [], catVer: '', catSrc: '' }; }
      var cat = list(t.Catalog), byId = {}; cat.forEach(function (a) { byId[a.Id] = a; });
      var groups = [], gi = {}; cat.forEach(function (a) { if (a.Match === 'never') { return; } if (gi[a.Group] === undefined) { gi[a.Group] = groups.length; groups.push([a.Group, []]); } groups[gi[a.Group]][1].push([a.Id, a.Name, a.Match]); });
      var profiles = list(t.Profiles).map(function (p) {
        var used = list(p.UsedBy);
        return { id: p.Id, name: p.Name, isDefault: !!p.Default, source: p.Source, kind: String(p.Kind || 'IT').toUpperCase() + (p.Default ? ' · DEFAULT FOR NEW CLIENTS' : ''),
          badge: p.Source === 'elemental' ? 'From the Elemental private repository' : 'Made on this drive', usedBy: used.length ? 'Used by ' + used.join(', ') : 'Not used by any client yet',
          tools: list(p.Tools).map(function (tl) { var a = byId[tl.App] || { Name: tl.App, Fields: [] }; var v = tl.Values || {}; var keys = Object.keys(v).filter(function (k) { return v[k]; });
            var val = a.Match === 'instance' ? (keys.length ? keys.map(function (k) { return v[k]; }).join(' · ') : 'Not recorded yet: detect it on a PC you manage') : (list(a.Publishers).join(' or ') || 'publisher');
            return [a.Name, tl.App, list(a.Fields).map(function (f) { return f.Label; }).join(' and ') || 'Publisher', val, tl.Source ? tl.Source + (tl.Added ? ', ' + tl.Added.slice(0, 10) : '') : (p.Source === 'elemental' ? 'Elemental pack ' + (p.Version || '') : '')]; }) };
      });
      var found = list(this.state.appItFound).map(function (x) { var v = x.Values || {}; var keys = Object.keys(v).filter(function (k) { return v[k]; });
        return [x.App, x.Name, x.State, x.Match === 'instance' ? 'Your instance' : 'Publisher', x.Match === 'instance' ? (keys.map(function (k) { return v[k]; }).join(' · ') || 'type it in') : (x.Publisher || 'checked when seen'),
          x.Match === 'instance' ? list(x.Fields).map(function (f) { return { Key: f.Key, Label: f.Label, Value: v[f.Key] || '' }; }) : []]; });
      return { profiles: profiles, catalog: groups, found: found, me: t.Computer, catVer: (t.CatalogVersion || '') + ' · ' + cat.length + ' apps', catSrc: 'Public catalog ' + (t.CatalogVersion || '') + ' (' + (t.CatalogSource || '') + ')' + (t.ElementalVersion ? ' · Elemental additions ' + t.ElementalVersion : '') };
    }
    itStartWizard(p, step) {
      var pick = {}; if (p) { var m = this.itModel(); m.catalog.forEach(function (g) { g[1].forEach(function (a) { pick[a[0]] = false; }); }); p.tools.forEach(function (tl) { pick[tl[1]] = true; }); }
      var vals = {}; if (p && p.source !== 'elemental') { var raw = list2((this.state.appIt || {}).Profiles).filter(function (x) { return x.Id === p.id; })[0]; if (raw) { list2(raw.Tools).forEach(function (tl) { var v = tl.Values || {}; Object.keys(v).forEach(function (k) { vals[tl.App + '.' + k] = v[k]; }); }); } }
      this.setState({ itEditId: p && p.source !== 'elemental' ? p.id : '', itPick: pick, itVals: vals, itFoundOff: {}, appItFound: [], itNameIn: p ? (p.source === 'elemental' ? p.name + ' (this drive)' : p.name) : (this.state.itNameIn || ''), itRole: 'msp' });
      this.go('itwiz', { itStep: step });
      function list2(a) { return a ? (Array.isArray(a) ? a : [a]) : []; }
    }
    itPickedIds() { var s = this.state, out = []; this.itModel().catalog.forEach(function (g) { g[1].forEach(function (a) { var on = s.itPick[a[0]] !== undefined ? s.itPick[a[0]] : ['screenconnect', 'mde', 'entra', 'intune', 'teams', 'onedrive', 'edge', 'chrome', 'vmware', 'horizon', 'citrix', 'webex'].indexOf(a[0]) >= 0; if (on) { out.push(a[0]); } }); }); return out; }
    itDetectRun() { var self = this; this.setState({ appItFound: [] }); call('itDetect', { Apps: this.itPickedIds() }).then(function (r) { var t = JSON.parse(r.Json); self.setState({ appItFound: t.Items ? (Array.isArray(t.Items) ? t.Items : [t.Items]) : [], itComputer: t.Computer }); }, function (e) { self.say(e.message); }); }
    itSave() {
      var s = this.state, self = this; var tools = [];
      (s.appItFound || []).forEach(function (x) { var off = s.itFoundOff[x.App] !== undefined ? s.itFoundOff[x.App] : !x.Found; if (off) { return; } var v = {};
        (x.Fields ? (Array.isArray(x.Fields) ? x.Fields : [x.Fields]) : []).forEach(function (f) { var key = x.App + '.' + f.Key; var val = s.itVals[key] !== undefined ? s.itVals[key] : ((x.Values || {})[f.Key] || ''); if (val) { v[f.Key] = val; } });
        tools.push({ App: x.App, Values: v, Source: x.Found ? 'Detected on ' + (s.itComputer || 'this PC') : 'Typed in' }); });
      call('itSave', { Id: s.itEditId || '', Name: s.itNameIn || '', Kind: { msp: 'MSP', inhouse: 'In-house IT', examiner: 'Examiner' }[s.itRole] || 'MSP', MakeDefault: s.itUseFor !== 'Only clients I choose', Tools: tools }).then(function (r) {
        self.setState({ appIt: JSON.parse(r.Json) }); self.go('settings', { setTab: 'itp' }); self.say('IT profile saved on this drive.'); self.loadCases(); }, function (e) { self.say(e.message); });
    }
    itSkip() { var self = this; call('itDismiss').then(function (r) { self.setState({ appIt: JSON.parse(r.Json) }); }, function () {}); this.go('home'); }
    itMakeDefault(p) { var self = this; call('itSetDefault', { Id: p.id }).then(function (r) { self.setState({ appIt: JSON.parse(r.Json) }); self.say(p.name + ' is now the default for new clients.'); self.loadCases(); }, function (e) { self.say(e.message); }); }
    itExport(p) { var self = this; call('itExport', { Id: p.id }).then(function (r) { self.say('Saved ' + r.Path + '. Send it to add it to the Elemental pack in the private repository.'); }, function (e) { self.say(e.message); }); }
    itAssign(c, ids) { var self = this; if (!c) { return; } call('itAssign', { ClientId: c.id, Ids: ids }).then(function (r) { self.setState({ appIt: JSON.parse(r.Json), cmItEditing: false }); self.loadCases(); self.say('IT profiles saved for ' + c.name + '.'); }, function (e) { self.say(e.message); }); }
    itCatUpdate() { var self = this; call('itCatalogUpdate').then(function (r) { self.say(r.Updated ? 'App catalog updated to ' + r.Version + '.' : 'The app catalog is up to date (' + r.Version + ').'); self.loadIt(false); }, function (e) { self.say(e.message); }); }
    cmAssign(m, cid) { if (!cid) { this.say('Choose the client first.'); return; } this.cmCall('caseAssign', { Matter: m.id, ClientId: cid }, m.name + ' is now under its client.'); }
    cmLegacy() { return this.state.appLegacy || []; }
    cmLink(m, k, p) { var self = this; this.cmCall('caseLink', { Matter: m.id, Case: k.caseId, Path: p }, 'Linked. The run stays where it is; its file list fingerprint is recorded in the case.').then(function () { self.loadCases(); }, function () {}); }
    cmOpenRun(r) { if (r[3]) { this.open(r[3]); } }
    cmThisComputer() { return (this.state.appInfo && this.state.appInfo.Computer) || ''; }
    eAddToCase(x) { var self = this; if (!this.state.appEmailFolder) { return; } call('caseAddQuick', { Matter: x.m.id, Case: x.k.caseId, Folder: this.state.appEmailFolder }).then(function (r) { self.applyCases(r); self.setState({ eQuick: false }); self.say('Added to ' + x.k.name + ', marked "added later from a Quick check" with fingerprints.'); }, function (e) { self.say(e.message); }); }

    // ----- definitions and updates (7.3)
    loadUpd() { var self = this; call('updStatus').then(function (u) { self.applyDefs(u.Definitions); self.setState({ appUpd: u }); }).catch(function () {}); }
    applyDefs(d) {
      if (!d) { return; }
      var age = typeof d.AgeDays === 'number' ? d.AgeDays : -1;
      this.setState({ appDefs: d, defVer: d.Version || 'not downloaded yet', defAge: age < 0 ? 'never updated' : (age === 0 ? 'updated today' : age + ' day' + (age === 1 ? '' : 's') + ' old'), defAgeDays: age < 0 ? 99 : age });
    }
    defsUpdate(quiet) {
      var self = this; if (this.state.defUpd >= 0) { return; }
      this.setState({ defUpd: 5 });
      this.tick('defs', 400, function () { self.setState({ defUpd: Math.min(95, self.state.defUpd + 3) }); return self.state.defUpd >= 0; });
      call('defsUpdate').then(function (d) { self.stop('defs'); self.applyDefs(d); self.setState({ defUpd: -1 }); var e = (d.Errors || []).length;
        self.say((quiet ? 'Definitions updated automatically: ' : 'Definitions updated: ') + 'Mail Intel ' + d.Version + (e ? ' (' + e + ' source(s) did not answer; their previous lists are kept)' : '') + '.'); self.loadUpd(); },
        function (e) { self.stop('defs'); self.setState({ defUpd: -1 }); if (!quiet) { self.say('Definitions could not be updated: ' + e.message); } });
    }
    defsModel() {
      var d = this.state.appDefs; var src = d && d.Sources ? (Array.isArray(d.Sources) ? d.Sources : [d.Sources]) : [];
      var rows = src.map(function (x) { return [x.What, x.Name, typeof x.Count === 'number' ? x.Count.toLocaleString() : String(x.Count), x.Licence + ' · ' + String(x.Updated || '').slice(0, 10)]; });
      rows.unshift(['Built-in rules', 'Tricks, real mail services, Microsoft sign-in app IDs, brands', (d && d.Base) || 'base', 'Ships with traceCORE']);
      return rows;
    }
    updModel() {
      var u = this.state.appUpd || {}, r = this.state.appRel && this.state.appRel.Public, d = u.Definitions || {};
      var latest = r && r.Ok ? String(r.Tag || '').replace(/^v/i, '').replace(/-.*$/, '') : (u.App || '7.5.0');
      var sig = r && r.Ok ? (r.Signed === 'ok' ? 'Verified: signed by Elemental Enterprise (key ' + (r.KeyId || '') + ').' : (r.Signed === 'bad' ? 'NOT TRUSTED: ' + (r.SignedMessage || 'the signature does not match.') + ' Do not install this release.' : 'This release is not signed yet.')) : '';
      var notes = r && r.Ok ? String(r.Notes || '').split(/\r?\n/).map(function (l) { return l.replace(/^[-*#\s]+/, ''); }).filter(function (l) { return l; }).slice(0, 6) : [r && r.Message ? r.Message : 'Press Check now to look for a newer release.'];
      var list = [['app', 'APP', 'traceCORE', u.App || '7.5.0', latest || u.App, 'github.com/jmorgan895/traceCORE · Releases', 'The program, its scripts and this interface.', (sig ? [sig] : []).concat(notes.length ? notes : ['No notes.']), '', false],
        ['defs', 'DEFINITIONS', 'Mail Intel definitions', d.Version || 'not downloaded', d.Version || 'not downloaded', 'Spamhaus DROP, OpenPhish, Phishing.Database, iptoasn, LOLRMM', 'What Email check knows offline: phishing links and domains, criminal server ranges, who runs each server, remote-access tools.', (d.Errors && d.Errors.length ? d.Errors : ['Updated automatically when traceCORE starts with internet and they are more than a day old.']), '', d.AgeDays === 0],
        ['mailengine', 'ENGINES', 'Email check engine', d.Engine || '1.0.0', d.Engine || '1.0.0', 'Ships with traceCORE', 'Reads .eml, .msg and headers and makes the report.', ['Updated with the program.'], '', false]];
      (u.Packs || []).forEach(function (k) { var have = k.Present, f = String(k.Fetched || '').slice(0, 10), old = have && k.AgeDays > 7;
        list.push(['pack:' + k.Id, 'DEFINITIONS', k.Name + ' rule pack', have ? f : 'not downloaded', have ? (old ? 'newer may be available' : f) : 'from the maker', k.Id === 'loldrivers' ? 'loldrivers.io · ' + k.Licence : 'lolbas-project.github.io · ' + k.Licence,
          k.Id === 'loldrivers' ? 'Known vulnerable and malicious Windows drivers, checked against the drivers live response saw. Not shipped with traceCORE: downloaded from the maker.' : 'Windows programs attackers misuse and the switches they use, checked against command lines. Not shipped with traceCORE (GPL): downloaded from the maker.',
          have ? [k.Entries + ' entries, downloaded ' + k.Fetched + ' UTC from ' + k.Source + '.', 'SHA-256 of the download: ' + k.SourceSha256] : ['Not on this drive: the Compromise check says so instead of reporting "clear".'], '', false]); });
      (u.Components || []).forEach(function (c) { list.push(['c:' + c.Id, 'ENGINES', c.Name, c.Status, c.Status, c.Maker, c.Policy === 'GetAndLink' ? 'Not shipped with traceCORE; get it from the maker in Settings › Components.' : 'Ships with traceCORE.', ['Status: ' + c.Status], '', false]); });
      return list;
    }
    updCheck() { var self = this; this.say('Checking GitHub for a newer release …'); call('updCheck').then(function (r) { self.setState({ appRel: r }); var p = r.Public || {}; self.say(p.Ok ? 'Newest release: ' + p.Tag + ' (' + String(p.Published || '').slice(0, 10) + ').' : 'No newer release found: ' + (p.Message || '')); }, function (e) { self.say(e.message); }); }
    updInstall(ids) {
      var self = this, r = this.state.appRel && this.state.appRel.Public;
      if (ids.indexOf('defs') >= 0) { this.defsUpdate(false); }
      if (ids.indexOf('app') >= 0) {
        if (r && r.Ok && r.Url) { call('openUrl', { Url: r.Url }).catch(function () {}); self.say('The release page opens in your browser. Download the ZIP and copy it to the drive; signed one-click installs come in the next update.'); }
        else { this.updCheck(); }
      }
      if (ids.some(function (i) { return i.indexOf('c:') === 0; })) { this.go('settings', { setTab: 'components' }); }
      ids.filter(function (i) { return i.indexOf('pack:') === 0; }).forEach(function (i) { var n = i.slice(5); self.say('Downloading the ' + (n === 'loldrivers' ? 'LOLDrivers' : 'LOLBAS') + ' rule pack from its maker …');
        call('rulePackUpdate', { Name: n }).then(function (r) { self.say((n === 'loldrivers' ? 'LOLDrivers' : 'LOLBAS') + ' rule pack updated: ' + r.Entries + ' entries.'); self.loadUpd(); }, function (e) { self.say(e.message); }); });
    }
    updFromFile() { this.say('Signed .tcupdate files come with signed updates in the next step. For now copy the release ZIP to the drive.'); }

    // ----- technician sign-in to the private repo (Phase 10)
    loadGh() { var self = this; call('ghStatus').then(function (g) { self.setState({ ghReady: !!g.Ready, ghState: g.SignedIn ? 'on' : 'off', ghLogin: g.Login || '' }); }).catch(function () {}); }
    ghBegin() {
      var self = this, pass = this.state.ghPass || '';
      call('ghStart', { Passphrase: pass }).then(function (r) {
        self.setState({ ghState: 'wait', ghCode: r.UserCode, ghHandle: r.Handle, ghUrl: r.Url });
        var started = Date.now(), wait = Math.max(5, r.Interval || 5) * 1000;
        var poll = function () {
          if (self.state.ghState !== 'wait' || self.state.ghHandle !== r.Handle) { return; }
          if (Date.now() - started > (r.ExpiresIn || 900) * 1000) { self.setState({ ghState: 'off' }); self.say('The code expired. Start again.'); return; }
          call('ghPoll', { Handle: r.Handle, Passphrase: pass }).then(function (p) {
            if (p.Done) { self.setState({ ghState: 'on', ghLogin: p.Login, ghHandle: '', ghPass: '' }); self.say('Signed in as ' + p.Login + '. This drive can now read the private repo; the sign-in is saved encrypted on the drive.'); return; }
            if (p.State === 'expired_token' || p.State === 'access_denied') { self.setState({ ghState: 'off', ghHandle: '' }); self.say(p.Message); return; }
            if (p.State === 'slow_down') { wait += 5000; }
            setTimeout(poll, wait);
          }, function (e) { self.setState({ ghState: 'off', ghHandle: '' }); self.say(e.message); });
        };
        setTimeout(poll, wait);
      }, function (e) { self.say(e.message); });
    }
    ghOpenPage() { call('openUrl', { Url: this.state.ghUrl || 'https://github.com/login/device' }).catch(function () {}); this.say('Enter the code at github.com/login/device and approve "traceCORE Internal". This screen continues by itself.'); }
    ghCancelFlow() { this.setState({ ghState: 'off', ghHandle: '' }); }
    ghDisconnectDrive() {
      var self = this; if (!this.state.ghPass) { this.say('Type the drive passphrase first; it is needed to erase the saved sign-in.'); return; }
      call('ghDisconnect', { Passphrase: this.state.ghPass }).then(function () { self.setState({ ghState: 'off', ghLogin: '', ghPass: '' }); self.say('This drive is disconnected and its saved sign-in was erased. To cut it off from another computer, revoke "traceCORE Internal" at github.com › Settings › Applications.'); }, function (e) { self.say(e.message); });
    }
    ghFetchPack() {
      var self = this; if (!this.state.ghPass) { this.say('Type the drive passphrase first; it unlocks the saved sign-in.'); return; }
      call('ghFetchPack', { Passphrase: this.state.ghPass }).then(function (r) { self.setState({ ghPackNote: 'Elemental IT pack downloaded: SHA-256 ' + String(r.Sha256).slice(0, 16) + '…, ' + r.Size + ' bytes. Your IT profiles use it from now on.' }); self.say('Elemental IT pack downloaded.'); if (self.loadIt) { self.loadIt(); } }, function (e) { self.say(e.message); });
    }
    // ----- online lookup keys (7.3)
    loadKeys() {
      var self = this;
      call('keysStatus').then(function (k) { self.applyKeys(k); }).catch(function () {});
    }
    applyKeys(k) {
      var l = (k && k.Last4) || {}; var ks = {};
      ['vt', 'us', 'mx', 'hibp'].forEach(function (id) { ks[id] = l[id] ? '••••' + l[id] : ''; });
      this.setState({ appKeys: k || { Exists: false, Last4: {} }, kpExists: !!(k && k.Exists), olKeys: ks });
    }
    kpCreate() {
      var self = this, s = this.state;
      if ((s.kpPass || '').length < 12) { this.setState({ kpErr: 'Use 12 characters or more (a short sentence works well).' }); return; }
      if (s.kpPass !== s.kpPass2) { this.setState({ kpErr: 'The two passphrases are different.' }); return; }
      var p = s.kpPass;
      call('keysCreate', { Passphrase: p }).then(function (k) { self.applyKeys(k); self.setState({ kpUnlocked: true, kpSession: p, kpPass: '', kpPass2: '', kpErr: '' }); self.say('Passphrase set. Add your keys now.'); },
        function (e) { self.setState({ kpErr: e.message }); });
    }
    kpUnlock() {
      var self = this, p = this.state.kpPass || '';
      call('keysUnlock', { Passphrase: p }).then(function (k) { self.applyKeys(k); self.setState({ kpUnlocked: true, kpSession: p, kpPass: '', kpErr: '' }); self.say('Keys unlocked until traceCORE closes.'); },
        function (e) { self.setState({ kpErr: e.message, kpPass: '' }); });
    }
    keyAction(cmd, id, extra, okText) {
      var self = this, s = this.state;
      var a = Object.assign({ Id: id, Passphrase: s.kpSession }, extra || {});
      this.setState({ olBusy: true });
      return call(cmd, a).then(function (r) {
        var st = r && r.Status ? r.Status : r; if (st && st.Last4 !== undefined) { self.applyKeys(st); }
        var u = copy(self.state.olUsage); if (r && r.Usage) { u[id] = r.Usage; }
        var d = copy(self.state.olDraft || {}); d[id] = ''; var er = copy(self.state.olErr || {}); er[id] = '';
        self.setState({ olBusy: false, olUsage: u, olDraft: d, olErr: er }); self.say(okText + (r && r.Usage ? ' ' + r.Usage : ''));
      }, function (e) { var er = copy(self.state.olErr || {}); er[id] = e.message; self.setState({ olBusy: false, olErr: er }); });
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
      var ta = this.traceArgs(); if (this.state.fConfirmMismatch) { ta.ConfirmMismatch = true; }
      call('traceStart', ta).then(function (r) {
        self.setState({ appRun: r, appProg: null, fStep: 4, fMax: 4, fMsg: '', appOpened: false, appStarted: Date.now(), fStarting: false, fStopAsk: false, fStopping: false });
        self.pollRun();
      }, function (e) {
        if (/^CASE MISMATCH/.test(e.message)) { self.setState({ fMsg: e.message.replace(/^CASE MISMATCH: /, '') + ' Click "Run incident trace" again to confirm.', fMsgKind: 'err', fStarting: false, fConfirmMismatch: true }); return; }
        self.setState({ fMsg: e.message, fMsgKind: 'err', fStarting: false });
      });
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
      if (!this.cpTimer) { var me = this; this.cpTimer = true; setTimeout(function () { me.cpTimer = false; me.cpEnsure(); me.rpEnsure(); }, 0); }
      this.props.edition = (this.state.appInfo || {}).Edition === 'Internal' ? 'Internal' : 'Public';
      var v = super.renderVals(), s = this.state, self = this;
      var info = s.appInfo || {}, setup = s.appSetup || {};
      var internal = info.Edition === 'Internal';
      // window and home
      v.internal = internal;
      v.windowTitle = (v.windowTitle || 'traceCORE').replace(/ - Internal edition$/, '') + (internal ? ' - Internal edition' : '');
      v.versionShort = info.Version || '7.5';
      v.versionText = v.versionShort + ' · ' + (internal ? 'internal' : 'public') + ' edition';
      v.homeSub = (info.Computer || 'This computer') + ' · everything runs from this drive; results are saved in its Reports folder' + (info.Admin === false && !(this.state.appCaps && this.state.appCaps.Os && this.state.appCaps.Os !== 'windows') ? ' · NOT running as administrator (limited coverage)' : '');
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
      if (s.screen === 'case') { this.ctView(v); }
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
      if (cs && cs.Items && cs.Items.length) {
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
      // ----- email check (7.3): the real engine
      var er = s.appEmailRep;
      if (er) { Object.assign(v, eView(er, { s: s, self: self, net: !!s.appNet, updating: !!s.eUpdating, updPct: s.eUpdPct, copy: function (t) { copyText(t); self.say('Copied as safe text. It can\'t be clicked.'); } })); }
      v.eShowNetToggle = false;
      v.eFile = s.eFileLabel || 'the email';
      v.eList = (s.appEmailItems || []).map(function (it) { return eListRow(it.Subject, (it.From || '') + ' · ' + it.When, it.Level, it.Label, s.eStage === 'report' && it.Folder === s.appEmailFolder, function () { self.eShow(it.Folder); }); });
      if (!v.eList.length) { v.eList = [eListRow('No emails checked yet', 'Drop an .eml or .msg file here, or use the buttons above', '', ' ', false, function () {})]; }
      v.eBrowse = function () { call('pickFile', { Filter: 'Email (*.eml;*.msg)|*.eml;*.msg|Headers as text (*.txt)|*.txt|All files (*.*)|*.*', Start: 'last' }).then(function (p) { if (p) { self.eRun({ Path: p }, p.split('\\').pop()); } }).catch(function (e) { self.say(e.message); }); };
      v.eOpenSaved = function () { call('pickFolder').then(function (p) { if (p) { self.eShow(p); } }).catch(function (e) { self.say(e.message); }); };
      v.eSetPaste = function () { self.setState({ eStage: 'paste', ePasted: '', ePasteErr: '' }); };
      v.eCheckPasted = function () {
        var t = s.ePasted || ''; if (!/^(Received|Authentication-Results|From|Return-Path|Subject|X-[\w-]+):/im.test(t)) { self.setState({ ePasteErr: 'These don\'t look like email headers. Paste the whole header block (it starts with lines like Received: or From:).' }); return; }
        self.setState({ ePasteErr: '', ePasteMode2: true }); self.eRun({ Headers: t }, 'pasted headers');
      };
      v.eUpdate = function () { self.eUpdate(); };
      v.eSave = function () { if (s.appEmailFolder) { self.open(s.appEmailFolder); } };
      v.eOpenHtml = function () { if (s.appEmailFolder) { self.open(s.appEmailFolder + '\\report.html'); } };
      v.eCopy = function () { if (!er) { return; } var vv = eView(er, { s: s, self: self, copy: function () {} }); copyText(vv.eSummary + '\nChecked by traceCORE Email check. Report: ' + s.appEmailFolder); self.say('Summary copied for a ticket.'); };
      // ----- updates (7.3)
      var um = this.updModel(); var pend = um.filter(function (x) { return x[3] !== x[4] && x[0] === 'app'; }).length;
      v.uSummary = 'Running traceCORE ' + ((s.appUpd && s.appUpd.App) || '7.5.0') + ' · definitions ' + (s.defVer || '–') + ' (' + (s.defAge || '') + ')' + (s.appRel ? ' · checked ' + s.appRel.Checked : ' · not checked yet');
      v.homeUpd = pend ? 'New release available' : ('Definitions ' + (s.defAge || '–'));
      v.udCanRollback = false;
      v.uFootnote = 'Definitions download straight from their public sources and replace the old files only when the download is complete. Program updates come from the GitHub release ZIP for now; signed one-click installs, rollback and per-case versions come next. Nothing is installed on this computer.';
      v.defSignedText = ''; v.defUpdNote = 'Downloaded straight from each public source when traceCORE starts with internet and they are more than a day old, or when you press Update now. Each email report names the definitions version it used.';
      var su = um.filter(function (x) { return x[0] === (s.uSel || 'app'); })[0] || um[0];
      var rr = s.appRel && s.appRel.Public;
      v.udFacts = [{ k: 'Source', v: su[5] }, { k: 'Checked', v: su[0] === 'app' ? (s.appRel ? s.appRel.Checked : 'Not yet – press Check now') : (su[0] === 'defs' ? 'Every start with internet' : (su[0].indexOf('pack:') === 0 ? 'When you press Download from the maker' : 'With the program')) }];
      if (su[0] === 'app' && rr && rr.Ok) { v.udFacts.push({ k: 'Release page', v: rr.Url }); }
      v.udInstalledWhen = su[0] === 'defs' ? (s.defAge || '') : 'On this drive'; v.udLatestWhen = su[0] === 'app' ? (rr && rr.Ok ? 'Released ' + String(rr.Published || '').slice(0, 10) : 'Press Check now') : '';
      v.udUpdateLabel = su[0] === 'app' ? 'Get traceCORE ' + su[4] : (su[0] === 'defs' ? 'Update now' : (su[0].indexOf('pack:') === 0 ? 'Download from the maker' : 'Open Components'));
      v.udCanUpdate = su[0] === 'defs' || su[0].indexOf('pack:') === 0 || (su[0] === 'app' && su[3] !== su[4]) || su[0].indexOf('c:') === 0;
      v.udUpdate = function () { self.updInstall([su[0]]); };
      if (!internal) { v.uGroups = (v.uGroups || []).filter(function (g) { return g.title !== 'INTERNAL UPDATES'; }); }
      v.uHasPending = pend > 0; v.uInstallAllLabel = 'Get the new release';
      // ----- settings > online lookups (7.3)
      var oid = s.olSel;
      if (['vt', 'us', 'mx', 'hibp'].indexOf(oid) >= 0) {
        var urls = { vt: 'https://www.virustotal.com/gui/join-us', us: 'https://urlscan.io/user/signup', mx: 'https://mxtoolbox.com/c/products/mxtoolboxapi', hibp: 'https://haveibeenpwned.com/API/Key' };
        var names = { vt: 'VirusTotal', us: 'urlscan.io', mx: 'MXToolbox', hibp: 'Have I Been Pwned' };
        v.olDetSetDraft = function (e) { var d = copy(self.state.olDraft || {}); d[oid] = e.target.value; self.setState({ olDraft: d }); };
        v.olDetSave = function () { if (!s.olBusy) { self.keyAction('keysSave', oid, { Key: (s.olDraft || {})[oid] || '' }, names[oid] + ' key works and is saved, encrypted, on this drive.'); } };
        v.olDetTest = function () { self.keyAction('keysTest', oid, null, names[oid] + ':'); };
        v.olDetRemove = function () { self.keyAction('keysRemove', oid, null, names[oid] + ' key removed from this drive.'); };
        v.olDetGet = function () { call('openUrl', { Url: urls[oid] }).catch(function (e) { self.say(e.message); }); };
        v.olDetUsage = s.olUsage[oid] ? s.olUsage[oid] : 'Press Test to see today\'s usage.';
      }
      v.olForgetAll = function () { call('keysForget').then(function (k) { self.applyKeys(k); self.setState({ kpUnlocked: false, kpSession: '' }); self.say('All online lookup keys removed from this drive.'); }, function (e) { self.say(e.message); }); };
      v.kpLock = function () { self.setState({ kpUnlocked: false, kpSession: '', kpPass: '' }); self.say('Keys locked.'); };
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
