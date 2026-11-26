/* Screens and logic from src/ui/Prototype.tpl.html. Generated; do not edit. */

// traceCORE 7.2 interactive prototype. Screens follow the 7.2 source:
// Start-Menu, Health-Wizard/Run, Usage-Wizard, Evidence-Wizard, Case-Timeline + V72-*, Case-Wizard + Case-Progress,
// PE-Start + V7-Offline, WHAT-IT-CHECKS.html, V72-Diag, Settings + V72-Components (addons\components.json).
var ICONS = {
  home: 'M3 11l9-7 9 7v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z',
  health: 'M22 12h-4l-3 9L9 3l-3 9H2',
  usage: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18M12 7v5l3 2',
  evidence: 'M4 8h16M4 16h16M6.5 8a1.5 1.5 0 1 0 3 0a1.5 1.5 0 1 0-3 0M6.5 16a1.5 1.5 0 1 0 3 0a1.5 1.5 0 1 0-3 0',
  caseT: 'M4 6h16M4 12h10M4 18h13',
  fraud: 'M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z',
  offline: 'M5 4h14a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zM8 20h8M12 16v4',
  checks: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18M12 11v6M12 7.5v.5',
  reports: 'M3 7h18M3 12h18M3 17h12',
  diag: 'M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.6 2.6-2.4-.6-.6-2.4z',
  settings: 'M12 9a3 3 0 1 0 0 6a3 3 0 1 0 0-6M19 12h2M3 12h2M12 3v2M12 19v2M17 7l1.4-1.4M5.6 18.4L7 17M17 17l1.4 1.4M5.6 5.6L7 7'
};
var PILL = {
  red: 'background: #ffe5e3; color: #a11b12;',
  orange: 'background: #fff4e5; color: #8a4b00;',
  green: 'background: #e3f6e8; color: #1c6b31;',
  blue: 'background: #e8f1fc; color: #0858b3;',
  gray: 'background: #e3e3e8; color: #000000;'
};
function pill(kind) { return 'flex: none; align-self: flex-start; font-size: 12px; font-weight: 600; letter-spacing: 0.02em; padding: 3px 10px; border-radius: 999px; white-space: nowrap; ' + PILL[kind]; }
function seg(on) { return 'min-height: 36px; padding: 0 16px; border-radius: 999px; border: 0; font-weight: 600; font-size: 14px; ' + (on ? 'background: #ffffff; color: #000000; box-shadow: 0 1px 2px rgba(0,0,0,0.12);' : 'background: transparent; color: #3c3c43;'); }
function chip(on) { return 'min-height: 36px; padding: 0 14px; border-radius: 999px; font-weight: 600; font-size: 14px; ' + (on ? 'border: 1px solid #0a6cdb; background: #0a6cdb; color: #ffffff;' : 'border: 1px solid #c6c6c8; background: #ffffff; color: #000000;'); }
function dot(color) { return 'width: 8px; height: 8px; border-radius: 999px; flex: none; background: ' + color + ';'; }
function primary(enabled) { return 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; font-weight: 600; ' + (enabled ? 'background: #0a6cdb; color: #ffffff;' : 'background: #e3e3e8; color: #6c6c70;'); }
// ---------- Incident trace run page (shared with the app: app.js passes the real progress in) ----------
// Five phases, the way scan tools show milestones (done = check, running = blue, waiting = grey).
var F_PHASES = [
  { name: 'Windows evidence', rx: /Event logs|Windows probes|antivirus reports|evidence model|Defender detections|artifact hashing|Tamper|Malwarebytes|Security software/i },
  { name: 'Banking and sign-ins', rx: /Banking|Bank-session|RSA/i },
  { name: 'Deleted files and disk', rx: /Deleted files|toolkit integrity|Raw NTFS|File-system timeline|SRUM/i },
  { name: 'Browsers and email', rx: /Browser|SQLite|SQLECmd|CCL|Hindsight|Outlook|Pagefile/i },
  { name: 'Report and evidence', rx: /current scans|Compress|Master PDF|Evidence package/i }
];
function fmtSecs(n) { n = Math.max(0, Math.round(n || 0)); if (n < 60) { return n + ' s'; } var m = Math.floor(n / 60); if (m < 60) { return m + ' min'; } return Math.floor(m / 60) + ' h ' + (m % 60) + ' min'; }
var RUN_OK = { Done: 1, Partial: 1, Failed: 1, Skipped: 1, Unavailable: 1 };
function runMark(status, current) {
  var base = 'flex: none; width: 20px; height: 20px; border-radius: 999px; display: flex; align-items: center; justify-content: center; font-size: 12px; font-weight: 700; ';
  if (status === 'Done') { return [base + 'background: #34c759; color: #ffffff;', '✓']; }
  if (status === 'Partial') { return [base + 'background: #ff9500; color: #ffffff;', '!']; }
  if (status === 'Failed') { return [base + 'background: #ff3b30; color: #ffffff;', '×']; }
  if (status === 'Running') { return [base + 'background: #0a6cdb; color: #ffffff; box-shadow: 0 0 0 4px #d6e6fa;', '•']; }
  if (status === 'Skipped' || status === 'Unavailable') { return [base + 'background: #e5e5ea; color: #8e8e93;', '–']; }
  return [base + 'border: 2px solid #d1d1d6; box-sizing: border-box; color: transparent;', ''];
}
// stages: [{name, status, percent, note, detail, seconds}]; m: {title, sub, pct, state ('running'|'done'|'failed'|'stopped'), stateText, left, log, open, onToggle(name), listStyle}
function tcRunView(stages, m) {
  var running = stages.filter(function (x) { return x.status === 'Running'; })[0] || null;
  var doneN = stages.filter(function (x) { return RUN_OK[x.status]; }).length;
  var phases = F_PHASES.map(function (ph) {
    var mine = stages.filter(function (x) { return ph.rx.test(x.name); });
    var fin = mine.filter(function (x) { return RUN_OK[x.status]; }).length;
    var bad = mine.some(function (x) { return x.status === 'Failed' || x.status === 'Partial'; });
    var st = !mine.length ? 'Skipped' : (fin === mine.length ? (bad ? 'Partial' : 'Done') : (mine.some(function (x) { return x.status === 'Running'; }) || fin > 0 ? 'Running' : 'Waiting'));
    var mk = runMark(st);
    return { name: ph.name, sub: !mine.length ? 'not selected' : fin + ' of ' + mine.length + ' steps', mark: mk[0], markText: mk[1],
      style: 'display: flex; align-items: center; gap: 10px; padding: 8px 10px; border-radius: 10px; min-width: 0; ' + (st === 'Running' ? 'background: #e8f1fc;' : 'background: #f2f2f7;') };
  });
  var rows = stages.map(function (x) {
    var cur = x.status === 'Running'; var open = m.open === x.name; var mk = runMark(x.status, cur);
    var right = cur ? (x.percent != null ? x.percent + '% · ' : '') + fmtSecs(x.seconds) : (RUN_OK[x.status] && x.status !== 'Skipped' && x.status !== 'Unavailable' ? fmtSecs(x.seconds) : (x.status === 'Waiting' ? '' : (x.status === 'Unavailable' ? 'not available' : 'skipped')));
    var note = cur ? (x.note || '') : (open ? (x.detail || x.note || 'No details recorded for this step.') : ((x.status === 'Partial' || x.status === 'Failed') ? (x.detail || '') : ''));
    return { name: x.name, right: right, mark: mk[0], markText: mk[1], note: note, hasNote: !!note, open: open,
      nameStyle: 'font-size: 14px; ' + (cur ? 'font-weight: 600; color: #0858b3;' : (x.status === 'Waiting' || x.status === 'Skipped' ? 'color: #6c6c70;' : 'color: #000000;')),
      rowStyle: 'display: flex; align-items: flex-start; gap: 12px; width: 100%; min-height: 38px; padding: 9px 18px; border: 0; border-bottom: 1px solid #f2f2f7; text-align: left; ' + (cur ? 'background: #f3f8fe;' : 'background: transparent;'),
      toggle: function () { m.onToggle(open ? '' : x.name); } };
  });
  var issues = stages.filter(function (x) { return x.status === 'Partial' || x.status === 'Failed'; }).map(function (x) {
    return { name: x.name + '.\u00a0', detail: (x.detail || '').slice(0, 260), label: x.status === 'Failed' ? 'FAILED' : 'PARTIAL', pill: pill(x.status === 'Failed' ? 'red' : 'orange') };
  });
  var st = m.state || 'running';
  var lab = { running: 'RUNNING', done: 'FINISHED', failed: 'DID NOT FINISH', stopped: 'STOPPED', stopping: 'STOPPING' }[st] || 'RUNNING';
  var pk = { running: 'blue', done: 'green', failed: 'red', stopped: 'orange', stopping: 'orange' }[st] || 'blue';
  var pct = Math.max(0, Math.min(100, Math.round(m.pct || 0)));
  return {
    fRunTitle: m.title, fRunSub: m.sub, fStateLabel: lab, fStatePill: pill(pk), fPct: pct, fPctText: pct + '%',
    fBar: 'height: 100%; border-radius: 999px; transition: width 0.6s ease; width: ' + pct + '%; background: ' + (st === 'failed' ? '#ff3b30' : (st === 'done' ? '#34c759' : (st === 'stopped' || st === 'stopping' ? '#ff9500' : '#0a6cdb'))) + ';',
    fPhases: phases, fStages: rows, fStepCount: doneN + ' of ' + stages.length + ' finished' + (m.left && st === 'running' ? ' · about ' + m.left + ' left' : ''),
    fListStyle: m.listStyle || 'max-height: 520px; overflow-y: auto;',
    fNowName: running ? running.name : (st === 'running' ? 'Between steps …' : (st === 'done' ? 'All steps finished' : 'Nothing running')),
    fNowNote: running ? (running.note || 'Working. This step cannot report its own progress; the bar is estimated from its usual time.') : (m.stateText || ''),
    fNowBar: 'height: 100%; border-radius: 999px; background: #0a6cdb; width: ' + (running && running.percent != null ? running.percent : 0) + '%;',
    fNowTime: running ? fmtSecs(running.seconds) + ' in this step' : '',
    fIssues: issues, fNoIssues: !issues.length, fLog: m.log || 'Waiting for the collector …',
    fState: m.stateText || '', fStateStyle: 'font-size: 13px; line-height: 18px; ' + (st === 'failed' ? 'color: #c41e1e;' : (st === 'done' ? 'color: #1c6b31;' : 'color: #3c3c43;'))
  };
}
function secondary(enabled) { return 'min-height: 44px; padding: 0 20px; border-radius: 999px; font-weight: 600; ' + (enabled ? 'border: 1px solid #c6c6c8; background: #ffffff; color: #000000;' : 'border: 1px solid #e5e5ea; background: #ffffff; color: #8e8e93;'); }
function msgStyle(kind) { return 'font-size: 14px; ' + (kind === 'err' ? 'color: #a11b12;' : (kind === 'ok' ? 'color: #1c6b31;' : 'color: #3c3c43;')); }
function copy(o) { var r = {}; for (var k in o) { r[k] = o[k]; } return r; }
function selRowStyle(on) { return 'width: 100%; display: flex; gap: 12px; align-items: center; min-height: 60px; padding: 8px 20px; border: 0; border-top: 1px solid #e5e5ea; text-align: left; ' + (on ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : 'background: transparent;'); }

// ---------- IT health check (Health-Wizard.ps1) ----------
var HC_CARDS = [
  ['Performance', 'Performance & reliability', 'Slow start-up, crashes, freezes, blue screens, memory and disk load'],
  ['Security', 'Security health', 'Antivirus, firewall, encryption, admins, sign-in failures, risky settings'],
  ['Updates', 'Updates & software', 'Windows version support, update history and failures, old programs, drivers'],
  ['Hardware', 'Hardware & network', 'Disk health and space, battery, devices, Wi-Fi drops, router and DNS test']
];
var HC_SYS_OPTS = [
  ['Autoruns', 'Autoruns - every start-up item with its digital signature (adds 1 to 5 minutes)'],
  ['AccessChk', 'AccessChk - services an ordinary user could reconfigure (privilege-escalation check)'],
  ['SystemSummary', 'PsInfo and Coreinfo - system summary and processor security features'],
  ['Du', 'Du - largest folders, only when the system drive is low on space']
];
var HC_WIN_OPTS = [
  ['BatteryReport', 'Battery report (powercfg) - saved as battery-report.html with the results'],
  ['QuickNetworkTest', 'Quick network test - ping the router 10 times and look up www.microsoft.com'],
  ['OnlineUpdateSearch', 'Ask Windows Update which updates are missing (contacts Microsoft or your WSUS server; 1 to 5 minutes)'],
  ['WingetCheck', 'Check winget for program updates published by the makers (contacts the winget source)']
];
var HC_STEPS = {
  Performance: 'Reading reliability history, crashes and start-up times',
  Security: 'Reading Defender history and firewall profiles',
  Updates: 'Checking Windows Update history and installed programs',
  Hardware: 'Reading disk health, battery, Wi-Fi drops and the router test'
};
// Priorities and score rules from V7-Health-Report.ps1: Act now -35, Fix soon -20, Plan to fix -8, Worth a look -3.
var PRIORITY = { act: ['ACT NOW', 'red', 0], soon: ['FIX SOON', 'orange', 1], plan: ['PLAN TO FIX', 'blue', 2], look: ['WORTH A LOOK', 'gray', 3] };
var FINDINGS = [
  { id: 'f2', p: 'act', area: 'Security', title: 'ScreenConnect client installed and connected 731 times', text: 'Remote-control tool with no matching support ticket. Confirm who uses it, or remove it.', action: 'Needs a decision', source: 'Installed programs and the ScreenConnect event log', todo: 'Find out who set it up. If nobody claims it, uninstall it and change the passwords used on this computer.' },
  { id: 'f1', p: 'soon', area: 'Updates', title: 'Windows 11 Pro 24H2 support ended Oct 13, 2026', text: 'No more security updates. Upgrade to 25H2 through Windows Update.', action: 'In Fix-it script', source: 'Windows version and Microsoft lifecycle dates', todo: 'Run the Fix-it script with -Apply, or start the feature update from Windows Update.' },
  { id: 'f6', p: 'soon', area: 'Security', title: 'Security software was switched off during the period', text: 'Malwarebytes turned off Nov 2 10:41 AM; turned on again Nov 3 9:02 AM.', action: 'Check the timeline', source: 'Windows Security Center (Application log) and Defender log', todo: 'Find out who switched it off and why; check the timeline around that time.' },
  { id: 'f3', p: 'plan', area: 'Updates', title: 'Microsoft 365 Apps 3 updates behind', text: 'Current Channel build 18227; latest is 18324.', action: 'In Fix-it script', source: 'Click-to-Run configuration', todo: 'Run the Fix-it script, or File › Account › Update options › Update now.' },
  { id: 'f4', p: 'look', area: 'Security', title: 'Browser history cleared on Nov 2', text: 'Edge keeps nothing before 12:01 PM that day.', action: 'Recorded', source: 'Edge History database', todo: 'Nothing to fix. It is recorded in the report.' },
  { id: 'f5', p: 'look', area: 'Hardware', title: 'BitLocker status not readable for drive D:', text: 'Often normal for a removable drive.', action: 'Recorded', source: 'BitLocker WMI provider', todo: 'Nothing to fix if D: is a removable drive.' }
];
var SEC_PRODUCTS = [
  { type: 'Antivirus', name: 'Malwarebytes', state: 'ON', kind: 'green', defs: 'Up to date', path: 'C:\\Program Files\\Malwarebytes\\Anti-Malware\\mbam.exe', sig: 'Valid · Malwarebytes Inc', ok: true, note: 'Main antivirus' },
  { type: 'Antivirus', name: 'Microsoft Defender Antivirus', state: 'OFF (PASSIVE)', kind: 'gray', defs: 'Up to date', path: '%ProgramFiles%\\Windows Defender\\MsMpeng.exe', sig: 'Valid · Microsoft Windows', ok: true, note: 'Passive mode, as expected with another antivirus' },
  { type: 'Anti-spyware', name: 'Malwarebytes', state: 'ON', kind: 'green', defs: 'Up to date', path: 'C:\\Program Files\\Malwarebytes\\Anti-Malware\\mbam.exe', sig: 'Valid · Malwarebytes Inc', ok: true, note: '' },
  { type: 'Firewall', name: 'Windows Firewall', state: 'ON', kind: 'green', defs: '–', path: 'Built into Windows', sig: '', ok: true, note: 'No third-party firewall registered' }
];
var SEC_HISTORY = [
  { time: '2026-11-02 10:41:12', kind: 'OFF', k: 'orange', what: 'Malwarebytes turned off', src: 'Windows Security Center' },
  { time: '2026-11-02 10:41:15', kind: 'ON', k: 'green', what: 'Microsoft Defender real-time protection turned on', src: 'Defender log 5000' },
  { time: '2026-11-03 09:02:00', kind: 'ON', k: 'green', what: 'Malwarebytes turned on', src: 'Windows Security Center' }
];
var HC_LOG = [
  { at: 0, t: '21:31:02', text: 'Started on Windows 11 Pro 24H2 (26100.2605), administrator, PowerShell 5.1 FullLanguage' },
  { at: 22, t: '21:31:43', text: 'Performance & reliability done in 41 s' },
  { at: 28, t: '21:31:50', text: 'Autoruns signature check passed (Microsoft Corporation)', needsSys: 'Autoruns' },
  { at: 34, t: '21:32:06', text: 'BitLocker status not readable for drive D:', sub: 'Not found - often normal for a removable drive.', note: true },
  { at: 40, t: '21:32:31', text: 'Smart App Control is in evaluation mode', sub: 'Recorded for the report; nothing was blocked.', note: true },
  { at: 46, t: '21:32:48', text: 'Security software: 2 antivirus products registered with Windows Security Center (Malwarebytes on, Microsoft Defender passive)' },
  { at: 50, t: '21:32:55', text: 'Security software history: Malwarebytes turned off on Nov 2 at 10:41 AM', sub: 'Turned on again Nov 3 at 9:02 AM.', note: true },
  { at: 55, t: '21:33:10', text: 'Security health done' },
  { at: 78, t: '21:33:58', text: 'Updates & software done' },
  { at: 96, t: '21:34:30', text: 'Hardware & network done' },
  { at: 100, t: '21:34:41', text: 'Report saved to Reports\\Health on the tool drive' }
];

// ---------- Usage timeline (Usage-Wizard.ps1, V7-Usage-Summary.ps1) ----------
var U_USERS = { user2: '11/12/2026', user1: '11/23/2026', Administrator: '10/02/2026' };
var U_STEPS = ['Copying the app-usage database (SRUM)', 'Reading sign-in, lock and unlock events', 'Copying and reading browser history', 'Grouping websites by category', 'Writing the executive summary, timeline and PDF'];
var U_DAYS = [
  ['Mon', 'Nov 2', 5.8, 0.6], ['Tue', 'Nov 3', 6.4, 0.4], ['Wed', 'Nov 4', 3.1, 0.9], ['Thu', 'Nov 5', 6.0, 0.5], ['Fri', 'Nov 6', 5.2, 1.4],
  ['Mon', 'Nov 9', 6.6, 0.3], ['Tue', 'Nov 10', 5.9, 0.8], ['Wed', 'Nov 11', 6.2, 0.4], ['Thu', 'Nov 12', 4.4, 0.7]
];
var U_CATS = [['Work sites and Microsoft 365', 81], ['News / entertainment', 6], ['Video / streaming', 4], ['Shopping', 3], ['Banking / finance', 2], ['Social media', 2], ['Personal email', 1], ['Other', 1]];

// ---------- Evidence timeline (Evidence-Wizard.ps1) ----------
var EV_KINDS = ['Sign-in log (bank, vendor, Microsoft 365)', 'Calls and texts (phone carrier)', 'Known IP addresses and phone numbers', 'Statements (what people said or wrote)'];
var EV_EXTRA_FILES = [
  { name: 'Example Bank sign-ins page 2.png', size: 'PNG · 412 KB', kind: EV_KINDS[0], tz: 'Eastern', who: '' },
  { name: 'known-values.csv', size: 'CSV · 1 KB', kind: EV_KINDS[2], tz: 'This computer', who: '' }
];
var EV_ROWS = [
  { id: 'e1', src: 'Calls', time: '2026-11-02 10:03:00', what: 'Incoming call from 412-555-0142, 1 minute', ocr: false, pic: 'ATT-call-detail-Nov.pdf · page 2 · line 7' },
  { id: 'e2', src: 'Calls', time: '2026-11-02 1O:03:00', what: 'Incoming call from 412-555-0142, 99 minutes', ocr: true, low: true, pic: 'ATT-call-detail-Nov.pdf · page 2 · line 8' },
  { id: 'e3', src: 'Sign-in log', time: '2026-11-02 10:23:00', what: 'Password accepted · 203.0.113.30', ocr: true, pic: 'Example Bank sign-ins 11-02.png · line 1' },
  { id: 'e4', src: 'Sign-in log', time: '2026-11-02 10:36:00', what: 'Password accepted · Adaptive Authentication Login · 203.0.113.248', ocr: true, low: true, pic: 'Example Bank sign-ins 11-02.png · line 3' },
  { id: 'e5', src: 'Sign-in log', time: '2026-11-02 10:37:00', what: 'Token code accepted · 203.0.113.248', ocr: true, pic: 'Example Bank sign-ins 11-02.png · line 4' },
  { id: 'e6', src: 'Sign-in log', time: '2026-11-02 10:38:00', what: 'Logoff · 203.0.113.30', ocr: true, pic: 'Example Bank sign-ins 11-02.png · line 5' },
  { id: 'e7', src: 'Statement', time: '2026-11-02 10:05:00', what: 'user1: "The caller said he was from Example Bank fraud." (approximate)', ocr: false, pic: 'user1-statement.csv · row 2' }
];

// ---------- Case timeline (Case-Timeline.ps1, V72-Draft/Review/Publish) ----------
var ROWS = [
  { id: 'T05', time: '10:03–about 11:42 AM', record: 'Phone · fake caller', status: 'reviewed', hl: true,
    draft: '2 incoming calls from the fake Example Bank caller (412-555-0142), 1 minute and 99 minutes.',
    records: [{ t: '10:03', src: 'C01', text: 'Incoming 412-555-0142 · 1 min' }, { t: '10:03', src: 'C01', text: 'Incoming 412-555-0142 · 99 min' }] },
  { id: 'T07', time: '10:23–10:26 AM', record: 'Bank + laptop', status: 'reviewed',
    draft: 'Bank: password and token code accepted. Laptop: lid opened, unlocked 10:23:41, joins the office network; RSA app clicked 10:23:40–10:26:24 (±66 s).',
    records: [{ t: '10:23', src: 'B02', text: 'Password accepted · 203.0.113.30' }, { t: '10:23:41', src: 'Laptop', text: 'Unlocked (event 4801)' }, { t: '10:23:40', src: 'SRUM', text: 'RSA SecurID clicked or typed in' }] },
  { id: 'T13', time: '10:36 AM', record: 'Bank · attacker', status: 'new', hl: true,
    draft: 'Password accepted; "Adaptive Authentication Login". The 10:03 call from the fake Example Bank caller is in progress. Laptop: no keyboard input 10:34:41–10:39:03 (SRUM).',
    records: [{ t: '10:36', src: 'B02', text: 'Password accepted · 203.0.113.248' }, { t: '10:34:41', src: 'SRUM', text: 'No keyboard input until 10:39:03' }] },
  { id: 'T14', time: '10:36–10:40 AM', record: 'Bank + laptop', status: 'changed',
    draft: 'Bank: Logoff. Laptop: RSA app clicked 10:36:47–10:39:03 AM (±66 s); RSA app log entry 10:37:13; Typing in Edge 10:39:03–10:40:09 AM (±66 s).',
    edit: 'Bank: logoff (office). Laptop: RSA app clicked 10:36:47–10:39:03 (±66 s); RSA app log entry 10:37:13; typing in Edge resumes 10:39:03.',
    records: [{ t: '10:38', src: 'B02', text: 'Logoff · 203.0.113.30 · image 31 line 4' }, { t: '10:36:47', src: 'SRUM', text: 'RSA SecurID clicked or typed in' }, { t: '10:37:13', src: 'RSA log', text: 'App checks in · SecurIDOneClient log line 2214' }, { t: '10:39:03', src: 'SRUM', text: 'msedge.exe typing in' }] },
  { id: 'T15', time: '10:37 AM', record: 'Bank · attacker', status: 'new', hl: true,
    draft: 'Token code accepted. The 10:03 call from the fake Example Bank caller is in progress.',
    records: [{ t: '10:37', src: 'B02', text: 'Token code accepted · 203.0.113.248' }, { t: '10:03', src: 'C01', text: 'Call from 412-555-0142 still connected' }] },
  { id: 'T18', time: '11:07 AM', record: 'Bank email · attacker', status: 'new', hl: true,
    draft: 'ACH created (per Example Bank). The B02 records show the first entry from 203.0.113.248 at 10:36 AM.',
    records: [{ t: '11:07', src: 'B01', text: 'Example Bank email: ACH created' }, { t: '10:36', src: 'B02', text: 'First entry from 203.0.113.248' }] },
  { id: 'T19', time: '11:23:50 AM', record: 'Laptop', status: 'new',
    draft: 'Microsoft Edge update installs.',
    records: [{ t: '11:23:50', src: 'Laptop', text: 'MsiInstaller · Microsoft Edge update' }] }
];
// Report zones for the mockup (Nov 2026, after daylight saving ended): hours from Eastern.
var ZONE_OFFSET = { Eastern: 0, Central: -1, Mountain: -2, Arizona: -2, Pacific: -3, UTC: 5 };
function convertClock(text, off, refHour) {
  if (!off || !text) { return text; }
  var rx = /(^|[^\d:\/.])(\d{1,2}):(\d{2})(?::(\d{2}))?(\s?[AP]M)?(?![\d:])/g;
  var ms = []; var m;
  while ((m = rx.exec(text)) !== null) { ms.push({ idx: m.index + m[1].length, len: m[0].length - m[1].length, h: parseInt(m[2], 10), mi: m[3], sec: m[4], mer: m[5] || '' }); }
  var out = ''; var pos = 0;
  for (var i = 0; i < ms.length; i++) {
    var x = ms[i]; var mer = x.mer.trim(); var twentyFour = x.h > 12;
    if (!mer && !twentyFour && i + 1 < ms.length && ms[i + 1].mer && ms[i + 1].idx - (x.idx + x.len) <= 16) { mer = ms[i + 1].mer.trim(); }
    var h24 = twentyFour ? x.h : (mer ? (x.h % 12) + (mer === 'PM' ? 12 : 0) : (Math.abs(refHour - (x.h % 12)) <= Math.abs(refHour - (x.h % 12 + 12)) ? x.h % 12 : x.h % 12 + 12));
    var n = ((h24 + off) % 24 + 24) % 24;
    var rep;
    if (x.mer) { rep = ((n % 12) || 12) + ':' + x.mi + (x.sec ? ':' + x.sec : '') + ' ' + (n < 12 ? 'AM' : 'PM'); }
    else if (twentyFour) { rep = (n < 10 ? '0' : '') + n + ':' + x.mi + (x.sec ? ':' + x.sec : ''); }
    else { rep = ((n % 12) || 12) + ':' + x.mi + (x.sec ? ':' + x.sec : ''); }
    out += text.slice(pos, x.idx) + rep; pos = x.idx + x.len;
  }
  return out + text.slice(pos);
}
var DEFAULT_LABELS = { '412-555-0142': 'fake Example Bank caller', '203.0.113.248': 'attacker', '203.0.113.30': 'office' };

// ---------- Incident trace (Case-Wizard.ps1, Case-Progress.ps1, Get-V5ModuleCatalog) ----------
var F_STEP_NAMES = ['Case and people', 'Dates', 'Checks', 'Review and run', 'Progress'];
var F_CHECKS = [
  { id: 'Core', name: 'Browsers, all users, remote tools, ClickFix, proxies, known-bad files, RSA app', plain: 'Needed by most checks below.', on: true, locked: true },
  { id: 'Deep', name: 'Shadow copies for locked files, logged-off users, Sysinternals', plain: 'All logged.', on: true, sys: true },
  { id: 'Defender', name: 'Built-in Microsoft Defender custom scan of the scan folder', plain: 'No clean-up requested.', on: true },
  { id: 'Yara', name: 'Bundled YARA rules on the scan folder', plain: 'About 1,800 malware rules; the rule author is shown with every match.', on: false },
  { id: 'Deleted', name: 'Files deleted in the case period', plain: 'Change journal, file table and Recycle Bin. History, user files, temp files and programs are recovered where possible (Recycle Bin, shadow copies, free clusters); routine updates are summarized.', on: true },
  { id: 'Evtx', name: 'Save original event logs (.evtx)', plain: 'Original Windows log files for authorities.', on: true },
  { id: 'Seal', name: 'Compress and seal evidence', plain: 'Packed into ZIPs as the run goes (about 85% smaller). Every file is fingerprinted (SHA-256) and checked inside its ZIP before the loose copy is removed; chain-of-custody record.', on: true, locked: true },
  { id: 'RawNtfs', name: 'Raw NTFS copy and USN journal (traceCORE NTFS reader)', plain: 'Copy the file-system master table and change journal (shows when files such as the Edge history were changed or deleted).', on: true, kit: true },
  { id: 'MftTimeline', name: 'File-system timeline (MFTECmd)', plain: 'Build a file-system timeline from the master table copy.', on: true, kit: true, needs: 'RawNtfs' },
  { id: 'SrumCheck', name: 'SRUM cross-check (SrumECmd)', plain: 'Second, independent read of the app-usage database (SRUM).', on: true, kit: true },
  { id: 'Hindsight', name: 'Browser history deep parse (Hindsight)', plain: 'Full browser history, downloads and preferences (password and cookie stores excluded).', on: true, kit: true },
  { id: 'SqliteCarve', name: 'Deleted browser record carving (SQLite Dissect)', plain: 'Recover deleted browser history records from the database free space.', on: true, kit: true },
  { id: 'SqleParse', name: 'Browser database parse (SQLECmd)', plain: 'Standard parse of browser databases (cross-check).', on: true, kit: true },
  { id: 'CacheDecode', name: 'Browser cache decode (CCL)', plain: 'Decode the browser cache: pages that were loaded even if history was cleared.', on: true, kit: true },
  { id: 'Communications', name: 'Outlook and Teams (offline)', plain: 'Reads Outlook mailboxes and Teams chats in place (offline, no sign-in); exports only messages matching the incident rules.', on: true, kit: true },
  { id: 'MemoryRemnants', name: 'Pagefile memory-remnant search (bulk_extractor)', plain: 'Search the Windows page file for web addresses and email addresses left in memory (large, slow; needs bulk_extractor linked in Settings > Components).', on: false, kit: true }
];
var F_STAGES = [
  { name: 'Event logs and core evidence', always: true, w: 14 },
  { name: 'Third-party antivirus reports', always: true, w: 3 },
  { name: 'Retained Defender detections', always: true, w: 3 },
  { name: 'Tamper and missing-log review', always: true, w: 4 },
  { name: 'Malwarebytes logs and scan history', always: true, w: 3 },
  { name: 'Deleted files (case period)', id: 'Deleted', w: 8, detail: 'Files deleted in the case period with the exact time from the change journal; context files recovered; routine update activity summarized. Saved in deleted-files-v7.2\\ with SHA-256 for every recovered file.' },
  { name: 'Security software (Windows Security Center)', always: true, w: 3, detail: 'Antivirus, anti-spyware and firewall products Windows lists, their signatures, and every time security software was switched on, off, paused or changed, from 30 days before the case period.' },
  { name: 'Forensic toolkit integrity check', kit: true, w: 3 },
  { name: 'Raw NTFS copy and USN journal', id: 'RawNtfs', w: 10 },
  { name: 'File-system timeline (MFTECmd)', id: 'MftTimeline', w: 8 },
  { name: 'SRUM cross-check (SrumECmd)', id: 'SrumCheck', w: 5 },
  { name: 'Browser history deep parse (Hindsight)', id: 'Hindsight', w: 7 },
  { name: 'Deleted browser record carving (SQLite Dissect)', id: 'SqliteCarve', w: 6 },
  { name: 'Browser database parse (SQLECmd)', id: 'SqleParse', w: 4 },
  { name: 'Browser cache decode (CCL)', id: 'CacheDecode', w: 6 },
  { name: 'Outlook and Teams (offline)', id: 'Communications', w: 9 },
  { name: 'Pagefile memory-remnant search (bulk_extractor)', id: 'MemoryRemnants', w: 14 },
  { name: 'Compress raw copies', any: ['RawNtfs', 'MftTimeline', 'SrumCheck', 'MemoryRemnants'], w: 6, detail: 'The file table, hive, app-usage database and page file copies are packed into Evidence-NN-raw-copies.zip, every file checked against its fingerprint, then the loose copies are removed.' },
  { name: 'Master PDF report', always: true, w: 4 },
  { name: 'Evidence package and chain of custody', always: true, w: 5 }
];
var F_TERMS = 'officer2@examplebank.com; officer1@examplebank.com; examplebank.com; examplebank.com; donotreply@examplebank.com; Ashley Hernandez; 203.0.113.248; 412-555-0142';

// ---------- Offline examination (PE-Start.ps1) ----------
var O_DRIVES = [
  { id: 'D', letter: 'D:', name: 'OS', sub: '476 GB · NTFS · BitLocker', bitlocker: true, windows: 'Windows 11 Pro 24H2 · WORKSTATION-01' },
  { id: 'F', letter: 'F:', name: 'Data', sub: '931 GB · NTFS', bitlocker: false, windows: '' },
  { id: 'E', letter: 'E:', name: 'IT-TOOLKIT', sub: '238 GB · exFAT · this tool', tool: true }
];
var O_STEPS = ['Finding Windows on the drive', 'Copying event logs and registry hives', 'Searching for files deleted in the period (read-only)', 'Listing security software from the registry and folders', 'Copying app usage, Prefetch and tasks', 'Copying browser history files', 'Running the offline IT health check', 'Writing the HTML and PDF report'];

// ---------- What it checks (WHAT-IT-CHECKS.html) ----------
var GUIDE = [
  { title: 'Five ways to use one drive', items: ['IT health check: performance, security, updates and software, hardware and network for one computer. Findings with what to do, a checklist, a timeline and a PDF. Typical run: 2–8 minutes.', 'Computer usage timeline: one user and a period, when the computer was used, programs and websites, how each page was opened, and a check against a claimed schedule.', 'Evidence timeline and Case timeline: records from outside the computer, checked and compared with the computer, reviewed row by row and published.', 'Incident trace: trace what happened on one computer in a set period, one master PDF and sealed evidence for authorities.', 'Offline examination: a Windows drive that is not running, including from the bootable tool USB.'] },
  { title: 'IT health check', items: ['Reads Windows event logs for the chosen period (7, 30, 90 days or set dates) and the computer\'s current settings.', 'Hardware & network is one choice in the window and produces two report areas.', 'Security software: every antivirus, anti-spyware and firewall product Windows Security Center lists (Defender, Malwarebytes and others, one or several), whether each is on and up to date, its program signature, and every time one was switched off, paused or changed in the period.', 'Advanced options add the Sysinternals programs you linked, Windows tools (battery report, quick network test, Windows Update and winget checks) and the Fix-it script.'] },
  { title: 'How the health check decides', items: ['Fixed rules in V7-Health-Report.ps1. Priorities: Act now (today), Fix soon (this week), Plan to fix (this month), Worth a look.', 'Score per area starts at 100: Act now −35, Fix soon −20, Plan to fix −8, Worth a look −3.'] },
  { title: 'Computer usage timeline', items: ['App-usage database (SRUM, a copy): minute-level program in front, keyboard and mouse input; kept about 30–60 days.', 'Security log 4624, 4647, 4800–4803: sign-in, sign-out, lock, unlock, screen saver. System log: start-ups, shut-downs and sleep.', 'Browser history copies: websites, and how each page was opened (typed, link, bookmark, ad).', 'The executive summary lists what is worth discussing: activity on work days, use outside work hours, non-work browsing by category, and the claimed-schedule check.'] },
  { title: 'Evidence timeline', items: ['For records that come from outside the computer. Anyone can use it with their own files; nothing is specific to one bank or carrier.', 'Files are copied into the case folder (originals untouched) and fingerprinted. For each file you choose what it is and which time zone its times are in.', 'Pictures and PDFs are read with OCR and every row is checked against its picture before it is used.'] },
  { title: 'Case timeline (7.2)', items: ['Every record keeps the time exactly as its source showed it, with that source\'s zone, and the moment in UTC. Reports convert from these when printed; the evidence copies are never changed.', 'Show times in: print any version in the case zone, another zone or UTC. Rows you edited whose times were converted are checked once per zone before a non-draft version. A source whose zone is not known is held out until it is set.', 'One case folder: add evidence and collection runs, let the tool compare them and draft the timeline, then review every row.', 'Each published version keeps its PDF, HTML, the rows as published and an evidence index with SHA-256 of every file. Row numbers stay fixed; new rows get letters.'] },
  { title: 'Incident trace', items: ['Remote-access tools, sign-ins, bank-session comparison, RSA token, malware, forensic toolkit, chain of custody.', 'Security software registered with Windows and its on/off history are saved as evidence and placed on the case timeline.', 'Mailboxes are read where they are; only matching messages are exported. The RSA token is hashed only and quarantined malware is listed only.', 'Result: one master PDF, appendices, a Case-Timeline CSV, the evidence packed into ZIPs as the run goes (each file checked inside its ZIP before the loose copy is removed) and a chain-of-custody record.', 'Packed runs open in the case timeline directly; nothing needs unzipping by hand.'] },
  { title: 'Deleted files', items: ['Every file deleted during the case period, with the exact time from the NTFS change journal or the Recycle Bin. traceCORE reads NTFS itself (its own code, read-only; no third-party licence).', 'Files that give context are recovered as evidence: browser and app history and caches, user files and downloads, temp files and traces, programs and scripts. Order: the Recycle Bin copy, a shadow copy, then clusters NTFS still marks as free. Nothing is carved.', 'Routine updates (Windows Update, Defender and other definitions, Office, browsers) are summarized as update bursts, so the timeline shows when the system updated without thousands of rows.'] },
  { title: 'Offline examination and the bootable USB', items: ['The drive can start a computer by itself. The boot partition holds Microsoft Windows PE (Microsoft-signed, so it starts with Secure Boot on); the IT-TOOLKIT partition holds this tool and the Reports folder.', 'A BitLocker drive is unlocked with its recovery key or password. Keys are never saved or logged.', 'Security software on the disk is found from installed programs, services and folders; its on/off history comes from the copied logs.'] },
  { title: 'Fix-it script (Advanced option)', items: ['The checks never change anything. When "Write a Fix-it script" is ticked, the health check also saves a PowerShell script made for that computer and that run.', 'Running the script shows each item, why, and how to undo it. Nothing changes unless it is run with -Apply; it asks before each item and makes a restore point first.'] },
  { title: 'Never read or changed', items: ['Passwords and BitLocker recovery keys are never saved or logged. Defender exclusions are never added automatically.', 'The run log (Reports\\_logs) records only what the tool did: steps, timings, program exit codes, errors with the script line, and the starting conditions.'] },
  { title: 'Setting up the dedicated flash drive', items: ['Option A – bootable tool USB (recommended): Build-WinPE-USB.ps1 makes a Secure Boot Windows PE partition and an IT-TOOLKIT partition. It needs the Windows ADK on your PC.', 'Option B – tool only (no boot): copy the package to any drive and open traceCORE.exe or START-HERE.cmd.'] }
];

// ---------- Diagnostics (V72-Diag.ps1) ----------
var DIAG = [
  { cat: 'ACCESS DENIED', key: 'access', kind: 'red', title: 'autorunsc64.exe exited 5 after 3.2 s', help: 'No permission. Run as administrator, or the item is protected by Windows.', where: 'V7-Health.ps1:43 · HealthWorker · 1 time · 1 run' },
  { cat: 'BLOCKED', key: 'blocked', kind: 'red', title: 'Antivirus removed tools\\yara\\yara64.exe', help: 'Check Windows Security › Protection history. No exclusion is added without your approval.', where: 'V5-Forensic.ps1:366 · CaseReviewWorker · 2 times · 2 runs' },
  { cat: 'NOT FOUND', key: 'notfound', kind: 'gray', title: 'No events were found in Microsoft-Windows-WinRM/Operational', help: 'Something the step looks for is not on this computer (often normal).', where: 'V7-Health.ps1:211 · HealthWorker · 6 times · 4 runs' },
  { cat: 'MISSING TOOL', key: 'missing', kind: 'orange', title: 'Sysinternals tools are not linked', help: 'Get them in Settings › Components. The checks that use them were skipped and the report says so.', where: 'Preflight.ps1 · HealthWorker · 3 runs', publicOnly: true }
];

// ---------- Settings (addons\components.json) ----------
var COMPONENTS = [
  { id: 'sysinternals', terms: 'https://learn.microsoft.com/sysinternals/license-terms', termsName: 'Sysinternals licence terms', check: 'Signed · Microsoft Corporation', checkNote: 'Only programs with a valid Microsoft signature are accepted.', host: 'live.sysinternals.com', group: 'get', name: 'Sysinternals tools', maker: 'Microsoft (Sysinternals)', licence: 'Sysinternals Software License Terms (free; redistribution not permitted)', why: "Microsoft does not offer distribution licences for Sysinternals tools, even when given away free, so traceCORE can't ship them. Get them from Microsoft once and link them to this drive.", purpose: 'Start-up items (Autoruns), file signatures (Sigcheck), network connections (Tcpvcon), signed-in users (PsLoggedon), system summary (PsInfo), processor features (Coreinfo), service permissions (AccessChk), folder sizes (Du). Until linked, those checks are skipped and the report says so.', usedBy: 'IT health check (advanced options) · Incident trace (deep collection)', page: 'https://learn.microsoft.com/sysinternals/' },
  { id: 'velociraptor', group: 'get', name: 'Velociraptor 0.77.3 (optional fallback)', maker: 'Rapid7 / Velocidex', licence: 'AGPL-3.0 (copyleft; not shipped with traceCORE)', why: "Velociraptor's licence (AGPL) requires shipping its source code with every copy, so traceCORE does not include it. traceCORE's own NTFS reader now does the raw copies and the change journal; Velociraptor is only used if that reader cannot run on a computer (for example under an application control policy).", purpose: 'Raw NTFS copies of locked files and the USN change journal, when traceCORE\'s own reader cannot run.', usedBy: "Incident trace > Raw NTFS copy and USN journal (fallback only)", page: 'https://github.com/Velocidex/velociraptor/releases/tag/v0.77.3', terms: 'https://github.com/Velocidex/velociraptor/blob/master/LICENSE', termsName: 'AGPL-3.0 licence', files: ['velociraptor.exe'], check: 'Signed · Rapid7 LLC', checkNote: 'Only a copy with a valid Rapid7 LLC signature is accepted.', host: 'github.com (the maker\'s release)', parts: [{"part": "velociraptor.exe", "step": "Incident trace > Raw NTFS copy and USN journal", "reads": "The drive directly, only when traceCORE's own NTFS reader cannot run (for example under application control)", "gives": "The same copies the NTFS reader makes: master file table, SOFTWARE hive, SRUM database, page file, and the change journal"}] },
  { id: 'libpff', group: 'get', name: 'libpff 20261030 (pypff for Python 3.13)', maker: 'Joachim Metz', licence: 'LGPL-3.0-or-later (copyleft; not shipped with traceCORE)', why: "libpff's licence (LGPL) carries obligations when it is shipped, so traceCORE does not include it. Get the maker's Python package from PyPI once and link it; traceCORE checks its fingerprint before every use.", purpose: 'Reads classic Outlook PST/OST files in place. Without it, new Outlook and Teams are still read; classic Outlook files are listed as not read.', usedBy: "Incident trace > Outlook and Teams (offline)", page: 'https://pypi.org/project/libpff-python/20261030/', terms: 'https://github.com/libyal/libpff/blob/main/COPYING.LESSER', termsName: 'LGPL-3.0 licence', files: ['pypff.cp313-win_amd64.pyd'], check: 'Fingerprint matches the maker\'s release', checkNote: 'The maker does not sign this file, so only a copy whose SHA-256 matches the published release is accepted.', host: 'files.pythonhosted.org (PyPI)', parts: [{"part": "pypff (libpff for Python)", "step": "Incident trace > Outlook and Teams (offline)", "reads": "Classic Outlook .pst and .ost files, read in place without signing in", "gives": "Messages that match the incident rules (senders, subjects, words, addresses), exported with their times; nothing else is copied"}] },
  { id: 'bulk_extractor', group: 'get', name: 'bulk_extractor 2.2.0 (optional)', maker: 'Simson Garfinkel', licence: 'GPL-3.0-or-later (copyleft; not shipped with traceCORE)', why: "bulk_extractor's licence (GPL) requires shipping its source code with every copy, so traceCORE does not include it. Link it here to search the page file for web and email addresses left in memory.", purpose: 'Searches a copy of the Windows page file for web addresses, domains and email addresses.', usedBy: "Incident trace > Pagefile memory-remnant search", page: 'https://github.com/simsong/bulk_extractor/releases/tag/v2.2.0', terms: 'https://github.com/simsong/bulk_extractor/blob/main/LICENSE.md', termsName: 'GPL-3.0 licence', files: ['bulk_extractor64.exe'], check: 'Fingerprint matches the maker\'s release', checkNote: 'Only a copy whose SHA-256 matches the published 2.2.0 release is accepted.', host: 'github.com (the maker\'s release)', parts: [{"part": "bulk_extractor64.exe", "step": "Incident trace > Pagefile memory-remnant search", "reads": "A copy of pagefile.sys (memory Windows wrote to disk)", "gives": "Web addresses, domains and email addresses that were in memory, even if history was cleared; the ones that match the case are listed in the report"}] },
  { id: 'tcntfs', group: 'inc', name: 'traceCORE NTFS reader', maker: 'Elemental Enterprise', licence: 'Part of traceCORE', why: 'traceCORE\'s own code: reads NTFS directly, read-only.', purpose: 'Copies locked files ($MFT, registry hives, SRUDB.dat, page file), lists and recovers deleted files, reads the USN change journal.', usedBy: "Incident trace > Raw NTFS copy and USN journal · Incident trace > Deleted files (case period) · Offline examination > Find deleted files", page: '', parts: [{"part": "Raw copy", "step": "Incident trace > Raw NTFS copy and USN journal", "reads": "The NTFS file system directly, bypassing Windows file locks", "gives": "Copies of locked files: the master file table, SOFTWARE hive, SRUM database and (optionally) the page file"}, {"part": "Change journal", "step": "Incident trace > Raw NTFS copy and USN journal", "reads": "The USN change journal", "gives": "When each file was created, changed, renamed or deleted in the period (usn-journal-case-window.jsonl, plus usn-key-file-changes.csv for files such as the browser history)"}, {"part": "Deleted files", "step": "Incident trace > Deleted files (case period); Offline examination", "reads": "File records marked deleted, the Recycle Bin and shadow copies", "gives": "Every file deleted in the period with its path and times; files that matter recovered and hashed; Windows and security updates grouped as update bursts"}] },
  { id: 'sqlite', group: 'inc', name: 'SQLite command-line shell 3.54.1', maker: 'SQLite (D. Richard Hipp)', licence: 'Public domain', why: 'Shipped on the drive.', purpose: 'Reads copies of browser history databases.', usedBy: "Usage timeline > Websites · Incident trace > RSA authenticator review", page: 'https://sqlite.org/', parts: [{"part": "sqlite3.exe", "step": "Usage timeline; Incident trace > RSA authenticator review", "reads": "Copies of the Edge, Chrome and Firefox history databases (never the originals)", "gives": "Pages visited and downloads, with times, for the timeline and the bank-session comparison"}] },
  { id: 'managedesent', group: 'inc', name: 'ManagedEsent 1.9.4', maker: 'Microsoft', licence: 'MIT', why: 'Shipped on the drive under its own licence.', purpose: 'Reads copies of the SRUM app-usage database.', usedBy: "Usage timeline > App use · Incident trace > RSA authenticator review · Case timeline", page: 'https://github.com/microsoft/ManagedEsent', parts: [{"part": "Esent.Interop.dll", "step": "Usage timeline; Incident trace > RSA authenticator review", "reads": "A copy of SRUDB.dat, Windows' record of app and network use (usually the last 30 to 60 days)", "gives": "Which apps ran, for how long, with keyboard, microphone and network activity per hour"}] },
  { id: 'tesseract', group: 'inc', name: 'Tesseract OCR 5, Leptonica 1.82, English model', maker: 'Tesseract OCR project; Charles Weld; Dan Bloomberg', licence: 'Apache-2.0 (Tesseract, wrapper, model); BSD-2-Clause (Leptonica)', why: 'Shipped on the drive under its own licence.', purpose: 'Reads text from screenshots and scanned PDFs.', usedBy: "Evidence timeline > Add screenshots or scanned PDFs", page: 'https://github.com/tesseract-ocr/tesseract', parts: [{"part": "Tesseract OCR", "step": "Evidence timeline > import", "reads": "Screenshots and scanned PDFs you add (bank portals, phone call logs, texts)", "gives": "The text in the picture, turned into rows you check before they are used"}] },
  { id: 'vcredist', group: 'inc', name: 'Microsoft Visual C++ runtime 14.51 (app-local)', maker: 'Microsoft', licence: 'Microsoft Visual Studio redistributable files', why: 'Shipped on the drive as a redistributable.', purpose: 'Runtime the Tesseract libraries need.', usedBy: "Evidence timeline (needed by Tesseract)", page: 'https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist', parts: [{"part": "Visual C++ runtime", "step": "Evidence timeline", "reads": "Nothing; it is a support library", "gives": "Lets the Tesseract libraries run from the tool folder without installing anything"}] },
  { id: 'yara', group: 'inc', name: 'YARA 4.6.0', maker: 'VirusTotal', licence: 'BSD-3-Clause', why: 'Shipped on the drive under its own licence.', purpose: 'Signature scan of selected files.', usedBy: "Incident trace > Optional current scans", page: 'https://virustotal.github.io/yara/', parts: [{"part": "yara64.exe", "step": "Incident trace > Optional current scans", "reads": "Files in the folder you choose to scan (within size limits); nothing is changed or removed", "gives": "Files matching known malware patterns, with the rule name that matched"}] },
  { id: 'signature-base', group: 'inc', name: 'signature-base YARA rules (about 1,800 rules)', maker: 'Florian Roth / Nextron Systems', licence: 'Detection Rule License 1.1 (the rule author is shown with every match)', why: 'Shipped on the drive. The rule author is shown with every match, as the licence asks.', purpose: 'Rules for crimeware, remote-access trojans, stealers and hacking tools.', usedBy: "Incident trace > Optional current scans (rules for YARA)", page: 'https://github.com/Neo23x0/signature-base', parts: [{"part": "Curated rules (about 1,800)", "step": "Incident trace > Optional current scans", "reads": "Used by YARA", "gives": "Matches for crimeware, remote-access trojans, password stealers and hacking tools"}] },
  { id: 'eztools', group: 'inc', name: 'Eric Zimmerman tools 2026.10 (MFTECmd, SrumECmd, SQLECmd)', maker: 'Eric Zimmerman', licence: 'MIT', why: 'Shipped on the drive under its own licence.', purpose: 'Parses the MFT, USN journal, SRUM and SQLite databases.', usedBy: "Incident trace > File-system timeline · Incident trace > SRUM cross-check · Incident trace > Browser database parse", page: 'https://ericzimmerman.github.io/', parts: [{"part": "MFTECmd", "step": "Incident trace > File-system timeline (MFTECmd)", "reads": "The master file table copy", "gives": "Every file's created, changed and accessed times in one timeline"}, {"part": "SrumECmd", "step": "Incident trace > SRUM cross-check (SrumECmd)", "reads": "The SRUM database copy", "gives": "A second, independent read of app and network use, to confirm the first one"}, {"part": "SQLECmd", "step": "Incident trace > Browser database parse (SQLECmd)", "reads": "Copies of browser databases", "gives": "A standard parse of history and downloads, to cross-check the other browser readers"}] },
  { id: 'hindsight', group: 'inc', name: 'Hindsight 2026.06', maker: 'Ryan Benson (Obsidian Forensics)', licence: 'Apache-2.0 (source included)', why: 'Shipped on the drive under its own licence.', purpose: 'Browser history and cache timeline.', usedBy: "Incident trace > Browser history deep parse", page: 'https://github.com/obsidianforensics/hindsight', parts: [{"part": "hindsight.exe", "step": "Incident trace > Browser history deep parse (Hindsight)", "reads": "Copies of Chrome and Edge profiles (password and cookie stores are left out)", "gives": "Full history, downloads and browser settings, in one timeline"}] },
  { id: 'sqlite-dissect', group: 'inc', name: 'DC3 SQLite Dissect 1.0.0', maker: 'Department of Defense Cyber Crime Center (DC3)', licence: 'DC3 SQLite Dissect Open Source License (source included)', why: 'Shipped on the drive under its own licence.', purpose: 'Recovers deleted records from SQLite databases.', usedBy: "Incident trace > Deleted browser record carving", page: 'https://github.com/dod-cyber-crime-center/sqlite-dissect', parts: [{"part": "sqlite_dissect.exe", "step": "Incident trace > Deleted browser record carving (SQLite Dissect)", "reads": "The free space inside browser history databases", "gives": "History records that were deleted or cleared but are still in the file"}] },
  { id: 'ccl', group: 'inc', name: 'CCL Chromium Reader 0.3.19', maker: 'CCL Forensics', licence: 'MIT (source included)', why: 'Shipped on the drive under its own licence.', purpose: 'Browser cache, Teams and new Outlook data.', usedBy: "Incident trace > Browser cache decode · Incident trace > Outlook and Teams (offline)", page: 'https://github.com/cclgroupltd/ccl_chromium_reader', parts: [{"part": "CCL Chromium Reader", "step": "Incident trace > Browser cache decode (CCL)", "reads": "The Edge and Chrome cache", "gives": "Pages and files that were loaded, even if history was cleared"}, {"part": "CCL Chromium Reader", "step": "Incident trace > Outlook and Teams (offline)", "reads": "New Outlook and Teams local storage", "gives": "Chats and messages that match the incident rules"}] },
  { id: 'python', group: 'inc', name: 'Python 3.13.17 (private copy)', maker: 'Python Software Foundation', licence: 'PSF-2.0', why: 'Shipped on the drive; nothing is installed.', purpose: 'Runs Hindsight, SQLite Dissect and CCL without installing anything.', usedBy: "Incident trace (runs Hindsight, SQLite Dissect, CCL and libpff)", page: 'https://www.python.org/', parts: [{"part": "Python 3.13 (private copy)", "step": "Incident trace", "reads": "Nothing itself", "gives": "Runs the browser and email readers from the tool folder; nothing is installed on the computer"}] },
  { id: 'dotnet10', group: 'inc', name: '.NET 10.0.14 runtime (private copy)', maker: 'Microsoft', licence: 'MIT (with third-party notices)', why: 'Shipped on the drive; nothing is installed.', purpose: 'Runs the Eric Zimmerman tools without installing anything.', usedBy: "Incident trace (runs MFTECmd, SrumECmd, SQLECmd)", page: 'https://dotnet.microsoft.com/', parts: [{"part": ".NET 10 (private copy)", "step": "Incident trace", "reads": "Nothing itself", "gives": "Runs the Eric Zimmerman tools from the tool folder; nothing is installed on the computer"}] },
  { id: 'font-metrics', group: 'inc', name: 'Standard PDF font metrics', maker: 'Adobe (Core 14 AFM metrics)', licence: 'See LICENSE-FONT-METRICS.txt', why: 'Shipped on the drive.', purpose: 'Text widths for the built-in PDF writer.', usedBy: "Every PDF report", page: '' },
  { id: 'powershell', group: 'win', name: 'Windows PowerShell 5.1 and .NET Framework 4.7.2+', maker: 'Microsoft', licence: 'Part of Windows', why: 'Part of Windows. Nothing to get.', purpose: 'Runs the tool.', usedBy: "Everything", page: 'https://learn.microsoft.com/powershell/' },
  { id: 'edge', group: 'win', name: 'Microsoft Edge', maker: 'Microsoft', licence: 'Part of Windows', why: 'Part of Windows. Nothing to get.', purpose: 'Prints timeline PDFs in the final style. Without it, a plainer PDF is made.', usedBy: "Case timeline (PDF printing)", page: 'https://www.microsoft.com/edge' },
  { id: 'winget', group: 'win', name: 'Windows Package Manager (winget)', maker: 'Microsoft', licence: 'Part of Windows (App Installer)', why: 'Part of Windows. Nothing to get.', purpose: 'Checks for and installs updates from each software maker.', usedBy: "IT health check (optional update check) · Fix-it script", page: 'https://learn.microsoft.com/windows/package-manager/' },
  { id: 'adk', group: 'build', name: 'Windows ADK and Windows PE add-on', maker: 'Microsoft', licence: 'Free download from Microsoft; Windows PE is built on your PC, never shipped', why: 'Only needed on your own PC to build a bootable USB.', purpose: 'Builds the Secure Boot Windows PE start-up partition.', usedBy: "Make a bootable USB (Build-WinPE-USB.ps1)", page: 'https://learn.microsoft.com/windows-hardware/get-started/adk-install' },
  { id: 'artifact-signing', group: 'build', name: 'Azure Artifact Signing client tools', maker: 'Microsoft', licence: 'Free tools; the signing service is a paid Azure subscription in your organization\'s name', why: 'Only needed on your own PC to build a signed release.', purpose: 'Signs traceCORE.exe and the scripts with your verified identity.', usedBy: "Signed releases (build\\Build-Release.ps1)", page: 'https://learn.microsoft.com/azure/artifact-signing/' }
];
var SYS_FILES = ['autorunsc64.exe', 'sigcheck64.exe', 'tcpvcon64.exe', 'PsLoggedon64.exe', 'PsInfo64.exe', 'Coreinfo64.exe', 'accesschk64.exe', 'du64.exe'];

var OTHER_NOTE = 'In the real tool this opens ';

class Component extends DCLogic {
  constructor(props) {
    super(props);
    var rowState = {};
    ROWS.forEach(function (r) { rowState[r.id] = { status: r.status, edit: r.edit || '', decision: 'keep' }; });
    var evRows = {};
    EV_ROWS.forEach(function (r) { evRows[r.id] = { time: r.time, what: r.what, include: true, checked: !r.low }; });
    var fChecks = {};
    F_CHECKS.forEach(function (c) { fChecks[c.id] = c.on; });
    this.state = {
      screen: 'home', toast: '',
      // general settings (settings.json)
      org: 'Elemental Enterprise', examiner: 'examiner', tz: 'Eastern', healthDaysSetting: '30', logDays: '14', openWhenDone: true, allowDl: true,
      // health
      health: 'start', progress: 0, healthDays: '30', hcFrom: '2026-10-24', hcTo: '2026-11-23', ranNow: false,
      hcAreas: { Performance: true, Security: true, Updates: true, Hardware: true },
      opt: { Autoruns: true, AccessChk: true, SystemSummary: true, Du: true, BatteryReport: true, QuickNetworkTest: true, OnlineUpdateSearch: false, WingetCheck: false, FixScript: false },
      advOpen: false, hcTicket: '', hcTech: '', hcReason: '', findOpen: '', findTab: 'priority', fix: { a: true, b: true, c: true, d: true }, lastHadFix: true,
      // usage
      uStage: 'form', uUser: 'user2', uFrom: '2026-11-01', uTo: '2026-11-12', uStart: '8:00 AM', uEnd: '4:30 PM',
      uSites: 'example.com; accounting.example; examplebank.com; payroll.example', uSchedule: '', uFullUrls: false, uShadow: true, uCase: '', uMsg: '', uMsgKind: '', uProgress: 0, uTab: 'summary', uDay: 2,
      // evidence
      evTab: 'add', evFiles: [
        { name: 'Example Bank sign-ins 11-02.png', size: 'PNG · 388 KB', kind: EV_KINDS[0], tz: 'Eastern', who: '' },
        { name: 'ATT-call-detail-Nov.pdf', size: 'PDF · 2 pages · 96 KB', kind: EV_KINDS[1], tz: 'UTC', who: '' },
        { name: 'user1-statement.csv', size: 'CSV · 3 KB', kind: EV_KINDS[3], tz: 'Eastern', who: 'user1' }
      ], evExtra: 0, evRead: false, evRows: evRows, evSel: 'e2', evOnlyCheck: false, evMsg: '', evMsgKind: '', evUseInCase: true, evBuilt: false, evBuildMsg: '',
      evKnown: [
        { value: '412-555-0142', type: 'Phone', label: 'fake Example Bank caller', trust: 'Theirs', note: 'Caller ID shown as Example Bank' },
        { value: '203.0.113.248', type: 'IP', label: 'attacker', trust: 'Theirs', note: '' },
        { value: '203.0.113.30', type: 'IP', label: 'office', trust: 'Ours', note: 'Office internet' }
      ],
      // case timeline
      pubZone: 'Eastern', zoneChecked: {}, zoneCheckOpen: false, zoneCheckFinal: false, srcZones: { B01: 'Case', B02: 'Case', B03: 'Case', C01: 'Case', S01: 'Case' },
      caseTab: 'review', filter: 'all', selected: 'T14', rows: rowState, editText: rowState.T14.edit,
      labels: copy(DEFAULT_LABELS),
      versions: [
        { v: 'v6', tag: 'FINAL', text: '131 rows · printed by Edge', when: 'Nov 23, 8:43 PM', zone: 'Eastern' },
        { v: 'v5', tag: '', text: '130 rows · plain PDF (no browser)', when: 'Nov 23, 8:40 PM', zone: 'Eastern' },
        { v: 'v2', tag: 'DRAFT', text: '129 rows · 5 not yet reviewed', when: 'Nov 23, 8:39 PM', zone: 'Eastern' }
      ],
      // incident trace
      fStep: 0, fMax: 0, fCase: 'CASE-2026-0001', fNotes: '', fUsers: { user1: true, user2: true, Administrator: true },
      fBank: 'E:\\case\\bank-sessions.csv', fStm: 'E:\\case\\statements.csv',
      fFrom: '2026-11-02', fFromT: '00:00', fTo: '2026-11-05', fToT: '23:59', fWhole: true, fTimes: '2026-11-02 10:20-11:45', fTerms: F_TERMS, fMailCopy: true,
      fChecks: fChecks, fScanFolder: 'C:\\Users\\user1\\Downloads', fLimit: '20', fKeepPage: false,
      fSaveTo: 'E:\\Reports\\IncidentTrace_WORKSTATION-01', fPre: '', fOpenPdf: true, fMsg: '', fMsgKind: '', fPct: 0, fOpenStage: '',
      // offline
      oFrom: 'win', oStage: 'setup', oSel: 'D', oUnlocked: {}, oUnlockOpen: false, oByKey: true, oSecret: '', oShow: false, oUnlockErr: '',
      oEvid: true, oBrowser: true, oWu: false, oDel: true, oHealth: true, oDays: '30', oCase: '', oMsg: '', oMsgKind: '', oProgress: 0,
      // other screens
      guideOpen: 'Five ways to use one drive', repFilter: 'all', diagFilter: 'all',
      setTab: 'components', comp: 'sysinternals', accepted: false, linked: { sysinternals: false, velociraptor: false, libpff: false, bulk_extractor: false }, dl: -1, dlFor: ''
    };
  }

  componentWillUnmount() { var t = this.timers || {}; for (var k in t) { if (t[k]) { clearInterval(t[k]); } } }

  tick(name, ms, fn) {
    var self = this;
    this.timers = this.timers || {};
    if (this.timers[name]) { clearInterval(this.timers[name]); }
    this.timers[name] = setInterval(function () { if (fn() === false) { clearInterval(self.timers[name]); self.timers[name] = null; } }, ms);
  }
  stop(name) { if (this.timers && this.timers[name]) { clearInterval(this.timers[name]); this.timers[name] = null; } }

  go(screen, extra) { var s = { screen: screen, toast: '' }; if (extra) { for (var k in extra) { s[k] = extra[k]; } } this.setState(s); }
  say(text) { this.setState({ toast: text }); }
  sysReady() { return (this.props.edition ?? 'Internal') === 'Internal' || this.state.linked.sysinternals; }

  // ----- health
  startHealth() {
    var self = this;
    this.setState({ health: 'running', progress: 0, toast: '' });
    this.tick('health', 180, function () {
      var p = Math.min(100, self.state.progress + 2);
      if (p >= 100) { self.setState({ progress: 100, health: 'results', ranNow: true, lastHadFix: self.state.opt.FixScript, toast: self.state.openWhenDone ? 'Check finished. The report was saved to Reports\\Health on this drive.' : '' }); return false; }
      self.setState({ progress: p }); return true;
    });
  }

  // ----- usage
  buildUsage() {
    var s = this.state;
    var hrs = /^(1[0-2]|0?[1-9]):[0-5][0-9] ?(AM|PM)$/i;
    if (!s.uUser) { this.setState({ uMsg: 'Choose a Windows user.', uMsgKind: 'err' }); return; }
    if (!(s.uTo > s.uFrom)) { this.setState({ uMsg: 'The end of the period must be after the start.', uMsgKind: 'err' }); return; }
    if (!hrs.test(s.uStart.trim()) || !hrs.test(s.uEnd.trim())) { this.setState({ uMsg: 'Work hours must look like 8:00 AM and 4:30 PM.', uMsgKind: 'err' }); return; }
    var self = this;
    this.setState({ uStage: 'running', uProgress: 0, uMsg: '', toast: '' });
    this.tick('usage', 150, function () {
      var p = Math.min(100, self.state.uProgress + 2);
      if (p >= 100) { self.setState({ uProgress: 100, uStage: 'results', uTab: 'summary' }); return false; }
      self.setState({ uProgress: p }); return true;
    });
  }

  // ----- evidence
  setEvFile(i, key, value) {
    var files = this.state.evFiles.slice(); var f = copy(files[i]); f[key] = value; files[i] = f; this.setState({ evFiles: files });
  }
  setEvRow(id, key, value) {
    var rows = copy(this.state.evRows); var r = copy(rows[id]); r[key] = value; if (key === 'time' || key === 'what') { r.checked = true; } rows[id] = r; this.setState({ evRows: rows, evSel: id });
  }
  setKnown(i, key, value) {
    var k = this.state.evKnown.slice(); var r = copy(k[i]); r[key] = value; k[i] = r; this.setState({ evKnown: k });
  }

  // ----- case timeline
  needsReview(id) { var st = this.state.rows[id].status; return st === 'new' || st === 'changed'; }
  selectRow(id) { this.setState({ selected: id, editText: this.state.rows[id].edit }); }
  updateRow(id, patch, extra) {
    var rows = copy(this.state.rows); var r = copy(rows[id]);
    for (var p in patch) { r[p] = patch[p]; }
    rows[id] = r;
    var s = { rows: rows }; if (extra) { for (var e in extra) { s[e] = extra[e]; } }
    this.setState(s);
  }
  heldSources() { var z = this.state.srcZones; return Object.keys(z).filter(function (k) { return z[k] === 'Not known yet'; }); }
  zonePending() {
    var s = this.state; if (s.pubZone === 'Eastern') { return []; }
    return ROWS.filter(function (r) { var rs = s.rows[r.id]; return rs.decision !== 'out' && rs.edit && /\d:\d\d/.test(rs.edit) && !s.zoneChecked[r.id + '|' + s.pubZone + '|' + rs.edit]; });
  }
  tryPublish(final) {
    if (this.heldSources().length && final !== 'draft') { this.say('Set the time zone for ' + this.heldSources().join(', ') + ' first: its records are held out of the timeline. Or publish as a draft.'); return; }
    if (final !== 'draft' && this.zonePending().length) { this.setState({ zoneCheckOpen: true, zoneCheckFinal: final }); return; }
    this.publish(final === true);
  }
  publish(final) {
    var self = this;
    var pending = ROWS.filter(function (r) { return self.needsReview(r.id); }).length;
    var kept = 129 - ROWS.filter(function (r) { return self.state.rows[r.id].decision === 'out'; }).length;
    var n = 7 + this.state.versions.length - 3;
    var stamp = 'Nov 23, 9:' + (40 + this.state.versions.length - 3) + ' PM';
    var v = final
      ? { v: 'v' + n, tag: 'FINAL', text: kept + ' rows · printed by Edge', when: stamp, zone: this.state.pubZone }
      : { v: 'v' + n, tag: 'DRAFT', text: kept + ' rows · ' + pending + ' not yet reviewed', when: stamp, zone: this.state.pubZone };
    this.setState({ versions: [v].concat(this.state.versions), toast: 'Version ' + n + ' published to Cases\\Example Bank ACH Matter\\published\\v' + n + '_20261123.' });
  }

  // ----- incident trace
  fStagesList() {
    var on = this.state.fChecks; var kitAny = F_CHECKS.some(function (c) { return c.kit && on[c.id]; });
    return F_STAGES.filter(function (st) { return st.always || (st.kit && kitAny) || (st.id && on[st.id]) || (st.any && st.any.some(function (i) { return on[i]; })); });
  }
  fValidate(step) {
    var s = this.state;
    if (step === 0) {
      if (!s.fCase.trim()) { return 'Enter a case or reference number.'; }
      if (s.fBank.trim() && !/\.csv$/i.test(s.fBank.trim())) { return 'The bank login log file was not found. Fix the path or clear the box.'; }
      if (s.fStm.trim() && !/\.csv$/i.test(s.fStm.trim())) { return 'The statements file was not found. Fix the path, clear the box, or use "Open / edit statements" to create it.'; }
      if (!Object.keys(s.fUsers).some(function (u) { return s.fUsers[u]; })) { return 'Tick at least one Windows user.'; }
    }
    if (step === 1 && !(s.fTo >= s.fFrom)) { return 'INVALID - the through date is before the start date.'; }
    if (step === 2 && (s.fChecks.Defender || s.fChecks.Yara) && !s.fScanFolder.trim()) { return 'Choose an existing scan folder for the current scans, or untick them.'; }
    return '';
  }
  fRunPreflight() {
    var self = this;
    this.setState({ fPre: 'running' });
    setTimeout(function () { self.setState({ fPre: 'done' }); }, 900);
  }
  fStartRun() {
    var self = this;
    this.setState({ fStep: 4, fMax: 4, fPct: 0, fMsg: '', toast: '' });
    this.tick('fraud', 160, function () {
      var p = Math.min(100, self.state.fPct + 1);
      self.setState({ fPct: p });
      if (p >= 100) { if (self.state.fOpenPdf) { self.say('Finished. In the real tool the master PDF opens now.'); } return false; }
      return true;
    });
  }

  // ----- offline
  oStart() {
    var s = this.state; var d = O_DRIVES.filter(function (x) { return x.id === s.oSel; })[0];
    if (!d) { this.setState({ oMsg: 'Select a drive first.', oMsgKind: 'err' }); return; }
    if (d.tool) { this.setState({ oMsg: 'That is the tool drive. Pick the computer\'s own Windows drive.', oMsgKind: 'err' }); return; }
    if ((d.bitlocker && !s.oUnlocked[d.id]) || !d.windows) { this.setState({ oMsg: 'No Windows installation found on ' + d.letter + '. Unlock it if it is BitLocker-protected, or pick another drive.', oMsgKind: 'err' }); return; }
    if (!s.oEvid && !s.oHealth) { this.setState({ oMsg: 'Tick at least one thing to do.', oMsgKind: 'err' }); return; }
    var self = this;
    this.setState({ oStage: 'running', oProgress: 0, oMsg: '' });
    this.tick('offline', 150, function () {
      var p = Math.min(100, self.state.oProgress + 2);
      if (p >= 100) { self.setState({ oProgress: 100, oStage: 'done' }); return false; }
      self.setState({ oProgress: p }); return true;
    });
  }
  oUnlock() {
    var s = this.state; var v = s.oSecret.trim();
    var ok = s.oByKey ? /^\d{6}(-\d{6}){7}$/.test(v) : v.length >= 8;
    if (!v) { this.setState({ oUnlockErr: s.oByKey ? 'Type the 48-digit recovery key.' : 'Type the BitLocker password.' }); return; }
    if (!ok) { this.setState({ oUnlockErr: 'Not unlocked (code 0x80310027). Check the key or password and try again.', oSecret: '' }); return; }
    var u = copy(s.oUnlocked); u[s.oSel] = true;
    this.setState({ oUnlocked: u, oUnlockOpen: false, oSecret: '', oUnlockErr: '', oShow: false, toast: s.oSel + ': unlocked. The key was not saved or logged.' });
  }

  // ----- settings
  setLinked(id, val, extra) { var l = copy(this.state.linked); l[id] = val; var st = { linked: l }; if (extra) { for (var k in extra) { st[k] = extra[k]; } } this.setState(st); }
  startDownload() {
    var self = this; var id = this.state.comp;
    this.setState({ dl: 0, dlFor: id });
    this.tick('dl', 120, function () {
      var d = self.state.dl + 5;
      if (d >= 100) { var c = COMPONENTS.filter(function (x) { return x.id === id; })[0]; self.setLinked(id, true, { dl: -1, dlFor: '', toast: c.name + ' linked. ' + (id === 'libpff' || id === 'bulk_extractor' ? 'The fingerprint matches the maker\'s release.' : (id === 'velociraptor' ? 'Signed by Rapid7 LLC.' : 'All 8 programs are signed by Microsoft Corporation.')) }); return false; }
      self.setState({ dl: d }); return true;
    });
  }

  renderVals() {
    var self = this; var s = this.state;
    var internal = (this.props.edition ?? 'Internal') === 'Internal';
    var sysReady = internal || s.linked.sysinternals;
    function set(key) { return function (e) { var o = {}; o[key] = e.target.value; self.setState(o); }; }
    function flip(key) { return function () { var o = {}; o[key] = !self.state[key]; self.setState(o); }; }

    // ===== navigation
    function navItem(label, icon, key) {
      var on = s.screen === key;
      return {
        label: label, icon: ICONS[icon],
        style: 'display: flex; align-items: center; gap: 12px; min-height: 44px; padding: 0 12px; border-radius: 999px; border: 0; text-align: left; width: 100%; ' + (on ? 'background: #0a6cdb; color: #ffffff; font-weight: 600;' : 'background: transparent; color: #000000;'),
        go: function () { self.go(key); }
      };
    }
    var navMain = [
      navItem('Home', 'home', 'home'), navItem('IT health check', 'health', 'health'), navItem('Usage timeline', 'usage', 'usage'),
      navItem('Evidence timeline', 'evidence', 'evidence'), navItem('Case timeline', 'caseT', 'case'), navItem('Incident trace', 'fraud', 'fraud'),
      navItem('Offline examination', 'offline', 'offline')
    ];
    var navMore = [navItem('What it checks', 'checks', 'checks'), navItem('Reports', 'reports', 'reports'), navItem('Diagnostics', 'diag', 'diag'), navItem('Settings', 'settings', 'settings')];
    var titles = {
      home: 'traceCORE 7.2', health: 'IT health check - traceCORE 7.2', usage: 'traceCORE 7.2 | Computer usage timeline', evidence: 'Evidence timeline - traceCORE 7.2',
      case: 'Case timeline - Example Bank ACH Matter', fraud: 'traceCORE 7.2 | Incident trace', offline: 'Offline examination - traceCORE 7.2',
      checks: 'What this tool checks - traceCORE', reports: 'Reports - traceCORE', diag: 'Diagnostics - traceCORE', settings: 'traceCORE - Settings'
    };

    // ===== home
    function tile(title, text, icon, key, isNew) {
      return {
        title: title, text: text, icon: ICONS[icon], isNew: !!isNew, go: function () { self.go(key); },
        iconBox: 'width: 40px; height: 40px; border-radius: 10px; display: flex; align-items: center; justify-content: center; background: ' + (isNew ? '#0a6cdb' : '#e3e3e8') + ';',
        iconColor: isNew ? '#ffffff' : '#0a6cdb',
        style: 'display: flex; flex-direction: column; align-items: flex-start; gap: 10px; padding: 20px; border-radius: 18px; border: 0; background: #ffffff; text-align: left; min-height: 168px; box-sizing: border-box;' + (isNew ? ' box-shadow: inset 0 0 0 2px #0a6cdb;' : '')
      };
    }
    var tiles = [
      tile('IT health check', 'Performance, security, updates and software, hardware and network. Findings with what to do, a timeline, a PDF, and (Advanced) a Fix-it script.', 'health', 'health'),
      tile('Computer usage timeline', 'One user and a period: when the computer was used, programs and websites, what was clicked, an executive summary and a claimed-schedule check.', 'usage', 'usage'),
      tile('Evidence timeline', 'Bring in sign-in logs, phone records, known IPs/numbers and statements (files or screenshots); check them; build one timeline that compares them.', 'evidence', 'evidence'),
      tile('Case timeline (review and publish)', 'One case folder: add evidence and collection runs, let the tool compare them and draft the timeline, then review every row.', 'caseT', 'case', true),
      tile('Incident trace', 'Trace what happened on one computer in a set period: remote-access tools, sign-ins, browser and email traces, deleted files, security software and malware, compared with bank or provider records. Sealed with chain of custody.', 'fraud', 'fraud'),
      tile('Offline examination (disk from another computer)', 'Unlock BitLocker, copy evidence and run the offline health check on a Windows drive that is not running. Booting from this USB opens this automatically.', 'offline', 'offline')
    ];
    var pendingCount = ROWS.filter(function (r) { return self.needsReview(r.id); }).length;
    var recent = [
      { title: 'Example Bank ACH Matter', sub: 'Case timeline · 129 rows · ' + (pendingCount ? pendingCount + ' need review' : 'all reviewed'), when: 'Today 8:43 PM', dot: dot(pendingCount ? '#ff9500' : '#34c759'), go: function () { self.go('case', { caseTab: 'review' }); } },
      { title: 'IT health check · WORKSTATION-01', sub: 'Score 74 · 1 act now · 1 fix soon · 1 plan to fix', when: s.ranNow ? 'Today' : 'Nov 21', dot: dot('#34c759'), go: function () { self.go('health', { health: 'results' }); } },
      { title: 'Usage timeline · user2', sub: 'Nov 1 – Nov 12 · executive summary ready', when: 'Nov 12', dot: dot('#34c759'), go: function () { self.go('usage', { uStage: 'results', uTab: 'summary' }); } }
    ];

    // ===== health
    var p = s.progress;
    var selAreas = HC_CARDS.filter(function (c) { return s.hcAreas[c[0]]; });
    var nA = Math.max(1, selAreas.length);
    var areaIdx = Math.min(nA - 1, Math.floor(p / (100 / nA)));
    var hcCards = HC_CARDS.map(function (c) {
      var on = !!s.hcAreas[c[0]];
      return {
        name: c[1], text: c[2], on: on,
        toggle: function () { var a = copy(s.hcAreas); a[c[0]] = !a[c[0]]; self.setState({ hcAreas: a }); },
        box: 'width: 22px; height: 22px; flex: none; border-radius: 6px; display: flex; align-items: center; justify-content: center; ' + (on ? 'background: #0a6cdb;' : 'border: 2px solid #8e8e93; box-sizing: border-box;'),
        style: 'display: flex; gap: 12px; align-items: flex-start; padding: 16px; border-radius: 14px; text-align: left; ' + (on ? 'border: 2px solid #0a6cdb; background: #e8f1fc;' : 'border: 2px solid #e5e5ea; background: #ffffff;')
      };
    });
    function optRow(o, disabled) {
      return { label: o[1], on: !!s.opt[o[0]] && !disabled, disabled: !!disabled, textStyle: disabled ? 'color: #8e8e93;' : '', toggle: function () { var x = copy(s.opt); x[o[0]] = !x[o[0]]; self.setState({ opt: x }); } };
    }
    var advSys = HC_SYS_OPTS.map(function (o) { return optRow(o, !sysReady); });
    var advWin = HC_WIN_OPTS.map(function (o) { return optRow(o, false); });
    var extras = [];
    if (s.opt.OnlineUpdateSearch) { extras.push('missing-updates search'); }
    if (s.opt.WingetCheck) { extras.push('winget check'); }
    if (s.opt.FixScript) { extras.push('Fix-it script'); }
    if (!s.opt.Autoruns || !sysReady) { extras.push('no Autoruns'); }
    if (!s.opt.QuickNetworkTest) { extras.push('no network test'); }
    var periodText = s.healthDays === 'set' ? (s.hcFrom + ' to ' + s.hcTo) : ('Last ' + s.healthDays + ' days');
    var areas = selAreas.map(function (c, i) {
      var done = p >= (i + 1) * (100 / nA); var working = !done && i === areaIdx;
      return { name: c[1], status: done ? 'Done' : (working ? 'Working' : 'Waiting'), dot: dot(done ? '#34c759' : (working ? '#0a6cdb' : '#c6c6c8')) };
    });
    var logLines = HC_LOG.filter(function (l) { return p >= l.at && (!l.needsSys || (sysReady && s.opt[l.needsSys])); }).map(function (l) { return { t: l.t, text: l.text, sub: l.sub || '', note: !!l.note }; }).reverse();
    var notes = logLines.filter(function (l) { return l.note; }).length;
    var scoreData = [['Overall', 74], ['Performance', 88], ['Security', 61], ['Updates', 58], ['Hardware', 92], ['Network', 84]];
    var scores = scoreData.map(function (d, i) {
      var c = d[1] >= 80 ? '#34c759' : (d[1] >= 65 ? '#0a6cdb' : '#ff9500');
      return { name: d[0], value: d[1], style: 'display: flex; flex-direction: column; gap: 6px; padding: 16px; border-radius: 18px; background: #ffffff;' + (i === 0 ? ' box-shadow: inset 0 0 0 2px #0a6cdb;' : ''), bar: 'height: 4px; border-radius: 999px; width: ' + d[1] + '%; background: ' + c + ';' };
    });
    var fList = FINDINGS.slice().sort(function (a, b) {
      if (s.findTab === 'area') { return a.area === b.area ? PRIORITY[a.p][2] - PRIORITY[b.p][2] : (a.area < b.area ? -1 : 1); }
      return PRIORITY[a.p][2] - PRIORITY[b.p][2];
    });
    var findings = fList.map(function (f) {
      var open = s.findOpen === f.id;
      return { title: f.title, text: f.text, action: s.findTab === 'area' ? f.area : f.action, level: PRIORITY[f.p][0], pill: pill(PRIORITY[f.p][1]), area: f.area, source: f.source, todo: f.todo, open: open, toggle: function () { self.setState({ findOpen: open ? '' : f.id }); } };
    });
    var findTabs = [['priority', 'Fix first'], ['area', 'By area']].map(function (t) { return { label: t[1], on: s.findTab === t[0], style: seg(s.findTab === t[0]), go: function () { self.setState({ findTab: t[0] }); } }; });
    var fixDefs = [['a', 'Windows feature update', 'Microsoft'], ['b', 'Microsoft 365 Apps', 'Microsoft'], ['c', 'Adobe Acrobat Reader', 'winget · Adobe'], ['d', 'SMBv1 off', 'reversible']];
    var fixItems = fixDefs.map(function (x) { return { name: x[1], by: x[2], on: s.fix[x[0]], toggle: function () { var f = copy(s.fix); f[x[0]] = !f[x[0]]; self.setState({ fix: f }); } }; });
    var hasFixit = s.ranNow ? s.lastHadFix : true;

    // ===== usage
    var hrsOk = /^(1[0-2]|0?[1-9]):[0-5][0-9] ?(AM|PM)$/i;
    function fmtDate(iso) { var m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(iso || ''); if (!m) { return iso; } var mon = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][parseInt(m[2], 10) - 1]; return mon + ' ' + parseInt(m[3], 10); }
    var uPeriodText = fmtDate(s.uFrom) + ' – ' + fmtDate(s.uTo) + ', ' + (s.uTo || '').slice(0, 4);
    var uHasSchedule = !!s.uSchedule;
    var maxDay = 8;
    var uDays = U_DAYS.map(function (d, i) {
      var on = s.uDay === i;
      return {
        label: d[0] + ' ' + d[1].replace('Nov ', ''), total: (d[2] + d[3]).toFixed(1), on: on, aria: d[0] + ' ' + d[1] + ': ' + (d[2] + d[3]).toFixed(1) + ' hours on screen',
        work: 'width: 100%; border-radius: 0 0 6px 6px; background: #0a6cdb; height: ' + Math.round(d[2] / maxDay * 150) + 'px;',
        other: 'width: 100%; border-radius: 6px 6px 0 0; background: #ff9500; height: ' + Math.round(d[3] / maxDay * 150) + 'px;',
        col: 'flex: 1 0 44px; display: flex; flex-direction: column; justify-content: flex-end; align-items: center; gap: 4px; height: 100%; padding: 6px 4px; border-radius: 10px; border: 0; ' + (on ? 'background: #e8f1fc;' : 'background: transparent;'),
        pick: function () { self.setState({ uDay: i }); }
      };
    });
    var dd = U_DAYS[s.uDay] || U_DAYS[0];
    var uDay = { title: dd[0] + ' ' + dd[1] + ' · ' + (dd[2] + dd[3]).toFixed(1) + ' hours on screen', text: dd[1] === 'Nov 4' ? 'Low computer activity: first input 10:52 AM. Locked 12:10–1:05 PM. Excel and QuickBooks Online on screen 1.4 hours.' : (dd[1] === 'Nov 6' ? 'Use outside work hours: 5:02–6:20 PM (Edge: news and video sites).' : 'Mostly Outlook, Excel, Edge (accounting.example, examplebank.com) and Teams within work hours.') };
    var uStats = [['5.5 h', 'on screen per work day'], ['3', 'days with use outside work hours'], ['9%', 'non-work browsing'], ['412', 'websites visited']].map(function (x) { return { n: x[0], label: x[1] }; });
    var uPoints = [
      ['#0a6cdb', 'Computer activity on work days: about 5.5 hours a day on screen, lowest on Nov 4 (3.1 hours).'],
      ['#ff9500', 'Use outside work hours: 3 days (Nov 3, Nov 6, Nov 10), 2.1 hours in total.'],
      ['#ff9500', 'Some non-work browsing: about 9% of browsing time. Largest categories: News / entertainment, Video / streaming.'],
      ['#8e8e93', 'Personal banking or finance sites (2).'],
      [uHasSchedule ? '#ff9500' : '#8e8e93', uHasSchedule ? 'Less than 25% of on-screen time matched the expected programs or sites for: Nov 4 9:00–11:00 AM "Month-end reconciliation".' : 'No claimed schedule was given.']
    ].map(function (x) { return { dot: dot(x[0]), text: x[1] }; });
    var uSched = [
      { when: 'Nov 3 · 8:00–10:00 AM', activity: 'Vendor invoices', expected: 'accounting; excel', match: '82% ON SCREEN', pill: pill('green') },
      { when: 'Nov 4 · 9:00–11:00 AM', activity: 'Month-end reconciliation', expected: 'quickbooks; excel', match: '18% ON SCREEN', pill: pill('orange') },
      { when: 'Nov 10 · 1:00–3:00 PM', activity: 'Payroll entry', expected: 'payroll; excel', match: '71% ON SCREEN', pill: pill('green') }
    ];
    var uCats = U_CATS.map(function (c, i) { return { name: c[0], pct: c[1] + '%', bar: 'height: 10px; border-radius: 999px; width: ' + c[1] + '%; background: ' + (i === 0 ? '#0a6cdb' : '#ff9500') + ';' }; });
    var uTabs = [['summary', 'Executive summary'], ['days', 'Day by day'], ['sites', 'Websites']].map(function (t) { return { label: t[1], on: s.uTab === t[0], style: seg(s.uTab === t[0]), go: function () { self.setState({ uTab: t[0] }); } }; });
    var uStepIdx = Math.min(U_STEPS.length - 1, Math.floor(s.uProgress / (100 / U_STEPS.length)));

    // ===== evidence
    var evTabs = [['add', '1  Add evidence'], ['check', '2  Check what was read'], ['known', '3  Known numbers and IPs'], ['build', '4  Build the timeline']].map(function (t) { return { label: t[1], on: s.evTab === t[0], style: seg(s.evTab === t[0]), go: function () { self.setState({ evTab: t[0] }); } }; });
    var evFiles = s.evFiles.map(function (f, i) {
      var isPic = /\.(png|jpe?g|bmp|tiff?|gif|pdf)$/i.test(f.name);
      return {
        name: f.name, size: f.size, kind: f.kind, tz: f.tz, who: f.who, ocr: isPic ? 'Tesseract OCR' : 'Not needed', notStatement: f.kind !== EV_KINDS[3],
        setKind: function (e) { self.setEvFile(i, 'kind', e.target.value); }, setTz: function (e) { self.setEvFile(i, 'tz', e.target.value); }, setWho: function (e) { self.setEvFile(i, 'who', e.target.value); },
        remove: function () { var a = s.evFiles.slice(); a.splice(i, 1); self.setState({ evFiles: a, evRead: false }); }
      };
    });
    var timeOk = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}(:\d{2})?$/;
    var evAll = EV_ROWS.map(function (r) {
      var st = s.evRows[r.id]; var bad = !timeOk.test(st.time); var needs = r.ocr && (!st.checked || bad);
      return { r: r, st: st, bad: bad, needs: needs };
    });
    var evRows = s.evRead ? evAll.filter(function (x) { return !s.evOnlyCheck || x.needs; }).map(function (x) {
      var on = s.evSel === x.r.id;
      return {
        time: x.st.time, what: x.st.what, src: x.r.src, include: x.st.include, ocr: x.r.ocr,
        ocrText: x.needs ? 'READ BY OCR – COMPARE WITH THE PICTURE' : 'READ BY OCR · CHECKED', ocrPill: pill(x.needs ? 'orange' : 'green'),
        err: x.bad ? 'Time must be a date and time, for example 2026-11-02 16:19:00' : '',
        timeStyle: 'min-height: 38px; border-radius: 10px; padding: 0 12px; width: 200px; font-variant-numeric: tabular-nums; ' + (x.bad ? 'border: 2px solid #a11b12;' : 'border: 1px solid #c6c6c8;'),
        style: 'display: flex; gap: 12px; align-items: flex-start; padding: 12px 20px; border-top: 1px solid #e5e5ea; ' + (on ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : '') + (x.st.include ? '' : ' opacity: 0.55;'),
        pick: function () { self.setState({ evSel: x.r.id }); },
        toggleInclude: function () { self.setEvRow(x.r.id, 'include', !x.st.include); },
        setTime: function (e) { self.setEvRow(x.r.id, 'time', e.target.value); },
        setWhat: function (e) { self.setEvRow(x.r.id, 'what', e.target.value); }
      };
    }) : [];
    var evNeeds = evAll.filter(function (x) { return x.needs; }).length;
    var evPicRow = EV_ROWS.filter(function (r) { return r.id === s.evSel; })[0] || EV_ROWS[0];
    var evPic = { title: evPicRow.pic.split(' · ')[0], sub: evPicRow.pic.split(' · ').slice(1).join(' · '), line: s.evRows[evPicRow.id].time + '  ' + EV_ROWS.filter(function (r) { return r.id === evPicRow.id; })[0].what };
    var evIncluded = evAll.filter(function (x) { return x.st.include && !x.bad; });
    var evTimeline = evIncluded.slice().sort(function (a, b) { return a.st.time < b.st.time ? -1 : 1; }).map(function (x) {
      var what = x.st.what; s.evKnown.forEach(function (k) { if (k.label) { what = what.split(k.value).join(k.value + ' (' + k.label + ')'); } });
      return { time: x.st.time, src: x.r.src, what: what };
    });
    var evKnownRows = s.evKnown.map(function (k, i) {
      return { value: k.value, type: k.type, label: k.label, trust: k.trust, note: k.note, setLabel: function (e) { self.setKnown(i, 'label', e.target.value); }, setTrust: function (e) { self.setKnown(i, 'trust', e.target.value); }, setNote: function (e) { self.setKnown(i, 'note', e.target.value); } };
    });

    // ===== case timeline
    var caseTabs = [['evidence', 'Case and evidence'], ['numbers', 'Known numbers and IPs'], ['review', 'Review the timeline'], ['publish', 'Publish']].map(function (t) {
      var label = t[1] + (t[0] === 'review' && pendingCount ? ' · ' + pendingCount : '');
      return { label: label, on: s.caseTab === t[0], style: seg(s.caseTab === t[0]), go: function () { self.setState({ caseTab: t[0] }); } };
    });
    function applyLabels(text) {
      var out = text;
      for (var num in s.labels) { var def = DEFAULT_LABELS[num]; if (s.labels[num] && def && s.labels[num] !== def) { out = out.split(def).join(s.labels[num]); } }
      return out;
    }
    var outCount = ROWS.filter(function (r) { return s.rows[r.id].decision === 'out'; }).length;
    var hlCount = ROWS.filter(function (r) { return r.hl; }).length;
    var filters = [['all', 'All 129'], ['review', 'Needs review ' + pendingCount], ['hl', 'Highlighted ' + (hlCount + 14)], ['out', 'Left out ' + (11 + outCount)]].map(function (f) { return { label: f[1], on: s.filter === f[0], style: chip(s.filter === f[0]), go: function () { self.setState({ filter: f[0] }); } }; });
    var visible = ROWS.filter(function (r) {
      var rs = s.rows[r.id];
      if (s.filter === 'review') { return self.needsReview(r.id); }
      if (s.filter === 'hl') { return !!r.hl; }
      if (s.filter === 'out') { return rs.decision === 'out'; }
      return true;
    });
    function statusInfo(id) {
      var rs = s.rows[id];
      if (rs.decision === 'out') { return { text: 'LEFT OUT', kind: 'gray' }; }
      if (rs.status === 'changed') { return { text: 'CHANGED – REVIEW', kind: 'orange' }; }
      if (rs.status === 'new') { return { text: 'NEW – REVIEW', kind: 'orange' }; }
      if (rs.edit) { return { text: 'EDITED BY YOU', kind: 'blue' }; }
      return { text: 'REVIEWED', kind: 'green' };
    }
    var rowList = visible.map(function (r) {
      var rs = s.rows[r.id]; var on = s.selected === r.id; var si = statusInfo(r.id); var shown = applyLabels(rs.edit || r.draft);
      return {
        t: r.id, time: r.time, record: applyLabels(r.record), preview: shown.length > 120 ? shown.slice(0, 118) + '…' : shown,
        on: on, badge: si.text === 'REVIEWED' ? '' : si.text, badgeStyle: pill(si.kind),
        style: 'width: 100%; display: flex; gap: 12px; align-items: flex-start; padding: 12px 20px; border: 0; border-top: 1px solid #e5e5ea; text-align: left; ' + (on ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : 'background: transparent;') + (rs.decision === 'out' ? ' opacity: 0.6;' : ''),
        pick: function () { self.selectRow(r.id); }
      };
    });
    var selRow = ROWS.filter(function (r) { return r.id === s.selected; })[0];
    var selSi = statusInfo(selRow.id);
    var sel = { t: selRow.id, time: selRow.time, draft: applyLabels(selRow.draft), statusText: selSi.text, badgeStyle: pill(selSi.kind), records: selRow.records, recCount: selRow.records.length };
    var decision = s.rows[selRow.id].decision;
    var nextId = (function () {
      var ids = ROWS.map(function (r) { return r.id; }); var start = ids.indexOf(s.selected);
      for (var i = 1; i <= ids.length; i++) { var id = ids[(start + i) % ids.length]; if (self.needsReview(id) && id !== s.selected) { return id; } }
      return '';
    })();
    var numbers = [['412-555-0142', 'Phone number · C01'], ['203.0.113.248', 'IP address · B02'], ['203.0.113.30', 'IP address · B02']].map(function (n) {
      return { value: n[0], kind: n[1], label: s.labels[n[0]], edit: function (e) { var l = copy(s.labels); l[n[0]] = e.target.value; self.setState({ labels: l }); } };
    });
    var sources = [
      ['B01', 'Example Bank emails', 'Statement from the bank · its Written dates become events'],
      ['B02', 'Example Bank sign-in screenshots', 'Read with OCR · every line checked against its picture'],
      ['B03', 'ACH notices', 'Document · amounts and dates'],
      ['C01', 'AT&T call records', 'Phone records · 412-555-0142 labelled'],
      ['S01', 'Account statements', 'Statements'],
      ['Laptop', 'WORKSTATION-01 collection runs', 'Lid, unlock, network joins, sleep, SRUM, browser, RSA app log, remote sessions, Prefetch']
    ].map(function (x) {
      var z = s.srcZones[x[0]]; var has = x[0] !== 'Laptop'; var held = z === 'Not known yet';
      return { id: x[0], name: x[1], sub: x[2] + (has ? '' : ' · Windows logs (UTC), shown in the case zone'), hasZone: has, zone: z || 'Case',
        state: held ? 'HELD – SET THE TIME ZONE' : 'IMPORTED', pill: pill(held ? 'red' : 'green'),
        setZone: function (e) { var zz = copy(s.srcZones); zz[x[0]] = e.target.value; self.setState({ srcZones: zz, toast: x[0] + ': times in the file are ' + e.target.value + (e.target.value === 'Not known yet' ? '. Its records are held out of the comparison until a zone is set.' : '. The file was not changed; its records were re-read and the draft updated.') }); } };
    });
    var keptRows = 129 - outCount;
    var editedCount = ROWS.filter(function (r) { return !!s.rows[r.id].edit; }).length;
    var blocked = pendingCount > 0;
    var pubStats = [[keptRows, 'rows will print', false], [18, 'highlighted', false], [editedCount, 'edited by you', false], [pendingCount, 'still need review', blocked]].map(function (x) { return { n: x[0], label: x[1], numStyle: 'font-size: 26px; font-weight: 700; ' + (x[2] ? 'color: #a11b12;' : '') }; });
    var versionList = s.versions.map(function (v) { return { v: v.v, tag: v.tag, zone: v.zone || 'Eastern', tagStyle: pill(v.tag === 'FINAL' ? 'green' : 'gray'), text: v.text, when: v.when, open: function () { self.say(OTHER_NOTE + 'published\\' + v.v + '\\timeline.pdf.'); } }; });
    var zOff = ZONE_OFFSET[s.pubZone] || 0;
    var refHour = function (r) { var m = /^(\d{1,2}):(\d{2})/.exec(r.time); var h = m ? parseInt(m[1], 10) : 10; return (h < 8 ? h + 12 : h); };
    var previewRows = ROWS.filter(function (r) { return s.rows[r.id].decision !== 'out'; }).slice(0, 5).map(function (r) {
      var c01 = s.srcZones.C01; var rh = refHour(r);
      var orig = '';
      if (r.id === 'T05' && c01 !== 'Not known yet') { var srcZone = (c01 === 'Case') ? 'Eastern' : c01; if (srcZone !== s.pubZone) { var so = ZONE_OFFSET[srcZone] || 0; var hh = 10 + so; orig = '(' + (srcZone === 'UTC' ? hh + ':03' : ((hh % 12) || 12) + ':03 ' + (hh < 12 ? 'AM' : 'PM')) + ' ' + srcZone + ' as recorded)'; } }
      if (!orig && s.pubZone !== 'Eastern') { orig = '(' + r.time.split('–')[0].replace(/ (AM|PM)$/, '') + (/PM/.test(r.time) ? ' PM' : ' AM') + ' Eastern as recorded)'; }
      return { t: r.id, time: convertClock(r.time, zOff, rh), orig: orig, shows: convertClock(applyLabels(s.rows[r.id].edit || r.draft), zOff, rh) };
    });
    var zp = this.zonePending();
    var heldList = this.heldSources();

    // ===== incident trace
    var fStages = this.fStagesList();
    var totalW = fStages.reduce(function (a, b) { return a + b.w; }, 0);
    var acc = 0; var doneCount = 0; var runName = '';
    var fStageRows = fStages.map(function (st) {
      var start = acc / totalW * 100; acc += st.w; var end = acc / totalW * 100;
      var status = s.fPct >= end ? 'Done' : (s.fPct > start ? 'Running' : 'Waiting');
      if (status === 'Done') { doneCount++; } if (status === 'Running') { runName = st.name; }
      var open = s.fOpenStage === st.name;
      var cat = F_CHECKS.filter(function (c) { return c.id === st.id; })[0];
      return {
        name: st.name, status: status, open: open, dot: dot(status === 'Done' ? '#34c759' : (status === 'Running' ? '#0a6cdb' : '#c6c6c8')),
        detail: (st.detail ? st.detail + ' ' : '') + (cat ? cat.plain + ' ' : '') + (status === 'Done' ? 'Finished. Output and its SHA-256 are listed in the evidence index.' : (status === 'Running' ? 'Working (this stage cannot report its own progress; the bar is estimated from typical time).' : 'Not started yet.')),
        toggle: function () { self.setState({ fOpenStage: open ? '' : st.name }); }
      };
    });
    var fDone = s.fStep === 4 && s.fPct >= 100;
    var simAcc = 0, simTotal = fStages.reduce(function (a, b) { return a + b.w; }, 0);
    var fRun = tcRunView(fStages.map(function (st, i) {
      var start = simAcc / simTotal * 100; simAcc += st.w; var end = simAcc / simTotal * 100;
      var status = s.fPct >= end ? 'Done' : (s.fPct > start ? 'Running' : 'Waiting');
      if (s.fStopped && status === 'Running') { status = 'Failed'; } else if (s.fStopped && status === 'Waiting') { status = 'Skipped'; }
      if (status === 'Done' && st.id === 'SqleParse') { status = 'Partial'; }
      var part = status === 'Running' ? Math.round((s.fPct - start) / Math.max(0.01, end - start) * 100) : null;
      var cat = F_CHECKS.filter(function (c) { return c.id === st.id; })[0];
      return { name: st.name, status: status, percent: part, seconds: status === 'Running' ? st.w * 6 * part / 100 : st.w * 6,
        note: status === 'Running' ? (st.detail || (cat ? cat.plain : 'Working …')) : '', detail: status === 'Partial' ? '16 databases; 2,610 web addresses. One profile\'s history could not be read (path too long) - see sqlecmd\\.' : (status === 'Failed' ? 'Stopped by the examiner at 13:52. What this step had collected is kept.' : (st.detail || (cat ? cat.plain : ''))) };
    }), {
      title: 'Incident trace · ' + (s.fCase || 'test'), sub: 'WORKSTATION-01 · started 1:49 PM · ' + Math.round(s.fPct * 0.47) + ' min elapsed', pct: s.fPct,
      state: s.fStopped ? 'stopped' : (fDone ? 'done' : 'running'), left: fDone ? '' : Math.max(1, Math.round((100 - s.fPct) * 1.6)) + ' min',
      stateText: s.fStopped ? 'Stopped. Everything collected up to then is in the case folder; no master PDF was made.' : (fDone ? 'Finished. The master PDF and the compressed evidence are in the case folder (945 MB packed into 142 MB).' : 'You can close this window; the run keeps going and Reports picks it up again.'),
      log: 'Reading Security-access ...\nReading RDP-sessions ...\nGathering current inventory ...\nV3.5: running add-on collectors (browsers, user registry, network tampering, execution artifacts, IOC sweep) ...',
      open: s.fOpenStage, onToggle: function (n) { self.setState({ fOpenStage: n }); }, listStyle: 'max-height: 420px; overflow-y: auto;'
    });
    var fSteps = F_STEP_NAMES.map(function (n, i) {
      var cur = s.fStep === i; var locked = i === 4 ? s.fMax < 4 : (s.fStep === 4 && !fDone);
      return {
        n: i + 1, label: n, current: cur ? 'step' : 'false', locked: locked,
        go: function () { if (!locked) { self.setState({ fStep: i, fMsg: '' }); } },
        style: 'display: flex; align-items: center; gap: 8px; min-height: 40px; padding: 0 14px 0 6px; border-radius: 999px; font-weight: 600; font-size: 14px; ' + (cur ? 'border: 1px solid #0a6cdb; background: #e8f1fc; color: #0858b3;' : 'border: 1px solid #c6c6c8; background: #ffffff; color: ' + (locked ? '#8e8e93' : '#000000') + ';'),
        num: 'width: 28px; height: 28px; border-radius: 999px; display: flex; align-items: center; justify-content: center; font-size: 13px; ' + (cur ? 'background: #0a6cdb; color: #ffffff;' : 'background: #e3e3e8; color: #000000;')
      };
    });
    var kitOn = F_CHECKS.filter(function (c) { return c.kit && s.fChecks[c.id]; }).length;
    var fChecks = F_CHECKS.map(function (c) {
      var dis = !!c.locked || (c.sys && !sysReady) || (c.needs && !s.fChecks[c.needs]);
      var on = !!s.fChecks[c.id] && !(c.sys && !sysReady) && !(c.needs && !s.fChecks[c.needs]);
      var plain = c.plain + (c.sys && !sysReady ? ' Sysinternals parts are skipped until linked in Settings › Components.' : '') + (c.needs && !s.fChecks[c.needs] ? ' Needs the raw NTFS copy.' : '');
      return { name: c.name, plain: plain, on: on, disabled: dis, nameStyle: 'font-weight: 600;' + (dis && !c.locked ? ' color: #8e8e93;' : ''), toggle: function () { var x = copy(s.fChecks); x[c.id] = !x[c.id]; self.setState({ fChecks: x }); } };
    });
    var usersOn = Object.keys(s.fUsers).filter(function (u) { return s.fUsers[u]; });
    var rangeOk = s.fTo >= s.fFrom;
    var fSummary = [
      ['Case', s.fCase + ' · collected by ' + s.examiner],
      ['Windows users', usersOn.join(', ') || 'none'],
      ['Period', fmtDate(s.fFrom) + ' ' + (s.fWhole ? '00:00' : s.fFromT) + ' – ' + fmtDate(s.fTo) + ' ' + (s.fWhole ? '23:59' : s.fToT)],
      ['Bank login log', s.fBank || 'none (RSA review off)'],
      ['Statements', s.fStm || 'none'],
      ['Checks', F_CHECKS.filter(function (c) { return !c.kit && s.fChecks[c.id]; }).length + ' core checks · ' + kitOn + ' toolkit modules'],
      ['MAIL EXPORT', 'only matching messages, read in place (mailbox not changed)'],
      ['Stages', fStages.length + ' stages']
    ].map(function (x) { return { k: x[0], v: x[1] }; });
    var fPreRows = s.fPre === 'done' ? [
      { level: 'PASS', pill: pill('green'), text: 'Administrator rights and the forensic toolkit fingerprints.' },
      { level: 'PASS', pill: pill('green'), text: 'Tool drive: exFAT, 112 GB free of 128 GB. Evidence is compressed as it is collected.' },
      { level: 'WARN', pill: pill('orange'), text: 'Smart App Control is in evaluation mode. Toolkit programs may be blocked; the run continues and records it.' }
    ].concat(sysReady ? [] : [{ level: 'WARN', pill: pill('orange'), text: 'Sysinternals tools are not linked. Logged-off user and signature checks will be skipped.' }]) : [];
    var fPreText = s.fPre === 'running' ? 'Preflight running …' : (s.fPre === 'done' ? 'Preflight: Ready (' + (sysReady ? 41 : 39) + ' passed, ' + fPreRows.filter(function (r) { return r.level === 'WARN'; }).length + ' warnings, 0 failed)' : 'Preflight: not run yet. It also runs automatically when you click "Run incident trace".');
    var elapsedMin = Math.round(s.fPct * 0.47);

    // ===== offline
    var oDrive = O_DRIVES.filter(function (d) { return d.id === s.oSel; })[0];
    var oDrives = O_DRIVES.map(function (d) {
      var on = s.oSel === d.id; var unlocked = !!s.oUnlocked[d.id];
      var st = d.tool ? ['TOOL DRIVE', 'gray'] : (d.bitlocker && !unlocked ? ['LOCKED', 'orange'] : (d.windows ? ['WINDOWS FOUND', 'green'] : ['NO WINDOWS', 'gray']));
      return { letter: d.letter, name: d.name, sub: d.bitlocker && unlocked ? d.sub + ' · unlocked · ' + d.windows : d.sub, state: st[0], pill: pill(st[1]), on: on, style: selRowStyle(on), pick: function () { self.setState({ oSel: d.id, oMsg: '', oUnlockOpen: false }); } };
    });
    var oCantUnlock = !(oDrive && oDrive.bitlocker && !s.oUnlocked[oDrive.id]);
    var oSteps = O_STEPS.filter(function (x) { return (x.indexOf('browser') < 0 || (s.oBrowser && s.oEvid)) && (x.indexOf('health check') < 0 || s.oHealth) && ((x.indexOf('Copying') < 0) || s.oEvid) && (x.indexOf('security software') < 0 || s.oHealth) && (x.indexOf('deleted') < 0 || s.oDel); });
    var oStepIdx = Math.min(oSteps.length - 1, Math.floor(s.oProgress / (100 / oSteps.length)));
    var oFolder = 'E:\\Reports\\Offline_WORKSTATION-01_20261123-2148';
    var oResults = [['Saved on the tool USB', oFolder]];
    if (s.oEvid) { oResults.push(['Evidence copy', oFolder + '\\evidence (with SHA-256 for every file)']); }
    if (s.oHealth) { oResults.push(['Health check', oFolder + '\\HealthCheck_WORKSTATION-01.html and .pdf']); oResults.push(['Security software', 'Malwarebytes and Microsoft Defender installed (services enabled); on/off history from the copied logs']); }
    if (s.oDel) { oResults.push(['Deleted files', oFolder + '\\deleted-files (deleted-files.csv, recovered\\, update-activity.csv)']); }
    oResults.push(['Run log', oFolder + '\\run-log.txt']);

    // ===== what it checks
    var guide = GUIDE.map(function (g) {
      var open = s.guideOpen === g.title;
      return { title: g.title, open: open, sign: open ? 'Hide' : 'Show', items: g.items.map(function (t) { return { text: t }; }), toggle: function () { self.setState({ guideOpen: open ? '' : g.title }); } };
    });

    // ===== reports
    var REPORTS = [
      { type: 'health', kind: 'HEALTH', k: 'blue', title: 'IT health check · WORKSTATION-01', path: 'Reports\\Health\\WORKSTATION-01_20261121-2051', when: 'Nov 21, 8:51 PM', label: 'Open PDF' },
      { type: 'case', kind: 'CASE', k: 'green', title: 'Example Bank ACH Matter · timeline v6 (final)', path: 'Cases\\Example Bank ACH Matter\\published\\v6_20261123', when: 'Nov 23, 8:43 PM', label: 'Open PDF' },
      { type: 'fraud', kind: 'INCIDENT TRACE', k: 'orange', title: 'Incident trace · CASE-2026-0001', path: 'Reports\\Case_CASE-2026-0001_WORKSTATION-01 · report + 3 evidence ZIPs (142 MB)', when: 'Nov 9, 4:12 PM', label: 'Open report' },
      { type: 'fraud', kind: 'DELETED FILES', k: 'orange', title: 'Deleted files · CASE-2026-0001 · Nov 2 – Nov 5', path: 'Reports\\Case_CASE-2026-0001_WORKSTATION-01 · Evidence-03-collection.zip › deleted-files-v7.2', when: 'Nov 9, 4:12 PM', label: 'Open list' },
      { type: 'usage', kind: 'USAGE', k: 'blue', title: 'Usage timeline · user2 · Nov 1 – Nov 12', path: 'Reports\\Usage\\user2_20261101-20261112', when: 'Nov 12, 5:30 PM', label: 'Open summary' },
      { type: 'evidence', kind: 'EVIDENCE', k: 'gray', title: 'Evidence timeline · Example Bank records', path: 'Reports\\Evidence\\20261108-1415', when: 'Nov 8, 2:15 PM', label: 'Open PDF' },
      { type: 'logs', kind: 'RUN LOG', k: 'gray', title: 'Diagnostics_WORKSTATION-01_20261121-2104.zip', path: 'Reports\\_logs', when: 'Nov 21, 9:04 PM', label: 'Show in folder' }
    ];
    var repFilters = [['all', 'All'], ['health', 'Health'], ['usage', 'Usage'], ['evidence', 'Evidence'], ['case', 'Cases'], ['fraud', 'Incident traces'], ['logs', 'Run logs']].map(function (f) { return { label: f[1], on: s.repFilter === f[0], style: chip(s.repFilter === f[0]), go: function () { self.setState({ repFilter: f[0] }); } }; });
    var reports = REPORTS.filter(function (r) { return s.repFilter === 'all' || r.type === s.repFilter; }).map(function (r) { return { kind: r.kind, pill: pill(r.k), title: r.title, path: r.path, when: r.when, openLabel: r.label, open: function () { self.say(OTHER_NOTE + r.path + '.'); } }; });

    // ===== diagnostics
    var diagList = DIAG.filter(function (d) { return !d.publicOnly || !sysReady; });
    var count = function (k) { return diagList.filter(function (d) { return d.key === k; }).length; };
    var diagFilters = [['all', 'All ' + diagList.length], ['access', 'Access denied ' + count('access')], ['blocked', 'Blocked ' + count('blocked')], ['notfound', 'Not found 6 (normal)'], ['missing', 'Missing tool ' + count('missing')], ['timeout', 'Timeout 0']].map(function (f) { return { label: f[1], on: s.diagFilter === f[0], style: chip(s.diagFilter === f[0]), go: function () { self.setState({ diagFilter: f[0] }); } }; });
    var diagItems = diagList.filter(function (d) { return s.diagFilter === 'all' || d.key === s.diagFilter; }).map(function (d) { return { cat: d.cat, title: d.title, help: d.help, where: d.where, pill: pill(d.kind) }; });
    var env = [['Windows', '11 Pro 24H2 · 26100.2605'], ['Administrator', 'Yes'], ['PowerShell', '5.1 · FullLanguage'], ['Execution policy', 'Process Bypass'], ['Defender', 'Real-time on'], ['Smart App Control', 'Evaluation'], ['Code signature', 'Valid · Elemental Enterprise'], ['Edition', internal ? 'Internal' : 'Public'], ['Started by', 'traceCORE.exe (signed launcher)'], ['Tool drive', 'E:\\ · exFAT · 212 GB free']].map(function (e) { return { k: e[0], v: e[1] }; });

    // ===== settings
    var setTabs = [['components', 'Components'], ['general', 'General'], ['licences', 'Licences']].map(function (t) { return { label: t[1], on: s.setTab === t[0], style: seg(s.setTab === t[0]), go: function () { self.setState({ setTab: t[0] }); } }; });
    function compState(c) {
      if (c.group === 'get') {
        if (internal) { return { text: 'INCLUDED (INTERNAL)', kind: 'blue' }; }
        if (s.linked[c.id]) { return { text: 'READY', kind: 'green' }; }
        if (s.dl >= 0 && s.dlFor === c.id) { return { text: 'DOWNLOADING', kind: 'blue' }; }
        return { text: 'NOT LINKED', kind: 'orange' };
      }
      if (c.group === 'inc') { return { text: 'INCLUDED', kind: 'green' }; }
      if (c.group === 'win') { return { text: 'ON THIS PC', kind: 'gray' }; }
      return { text: 'YOUR PC ONLY', kind: 'gray' };
    }
    var incCount = COMPONENTS.filter(function (c) { return c.group === 'inc'; }).length;
    var compGroups = [['get', 'GET FROM THE MAKER AND LINK'], ['inc', 'INCLUDED WITH traceCORE · ' + incCount], ['win', 'PROVIDED BY WINDOWS'], ['build', 'BUILD TOOLS (ONLY ON YOUR OWN PC)']].map(function (g) {
      return {
        title: g[1],
        items: COMPONENTS.filter(function (c) { return c.group === g[0]; }).map(function (c) {
          var on = s.comp === c.id; var st = compState(c);
          return { name: c.name, sub: c.usedBy, state: st.text, pill: pill(st.kind), on: on, style: selRowStyle(on), pick: function () { self.setState({ comp: c.id }); } };
        })
      };
    });
    var cSel = COMPONENTS.filter(function (c) { return c.id === s.comp; })[0];
    var cSt = compState(cSel);
    var internalWhy = { sysinternals: 'This internal edition includes the Sysinternals programs, already linked. The public edition leaves them out because Microsoft does not offer distribution licences; its users get them from Microsoft and link them here.', velociraptor: 'This internal edition includes Velociraptor, already linked, for Elemental Enterprise\'s own use. The public edition leaves it out because its AGPL licence requires shipping its source code.', libpff: 'This internal edition includes libpff, already linked. The public edition leaves it out because of its LGPL licence obligations.', bulk_extractor: 'This internal edition includes bulk_extractor, already linked, for Elemental Enterprise\'s own use. The public edition leaves it out because its GPL licence requires shipping its source code.' };
    var comp = { name: cSel.name, maker: cSel.maker, licence: cSel.licence, why: internal && cSel.group === 'get' ? internalWhy[cSel.id] : cSel.why, purpose: cSel.purpose, usedBy: cSel.usedBy, parts: cSel.parts || [], hasParts: !!(cSel.parts && cSel.parts.length), state: cSt.text, pill: pill(cSt.kind), terms: cSel.terms || '', termsName: cSel.termsName || 'licence terms', checkNote: cSel.checkNote || '' };
    var downloading = s.dl >= 0;
    var dlEnabled = s.accepted && !downloading && s.allowDl;
    var notices = COMPONENTS.filter(function (c) { return c.group === 'inc' || (c.group === 'get' && internal); }).map(function (c) { return { name: c.name, maker: c.maker, licence: c.licence }; });

    return Object.assign({
      internal: internal, windowTitle: titles[s.screen] + (internal ? ' - Internal edition' : ''),
      toast: s.toast, closeToast: function () { self.setState({ toast: '' }); },
      navMain: navMain, navMore: navMore,
      goHome: function () { self.go('home'); }, goDiag: function () { self.go('diag'); }, goSettings: function () { self.go('settings', { setTab: 'components' }); },
      goComponents: function () { self.go('settings', { setTab: 'components', comp: 'sysinternals' }); },
      goUsbHowTo: function () { self.go('checks', { guideOpen: 'Setting up the dedicated flash drive' }); },
      openReadMe: function () { self.say(OTHER_NOTE + 'READ-ME.txt in Notepad.'); },
      openFolder: function () { self.say(OTHER_NOTE + 'the folder in File Explorer.'); },
      isHome: s.screen === 'home', isHealth: s.screen === 'health', isUsage: s.screen === 'usage', isEvidence: s.screen === 'evidence', isCase: s.screen === 'case',
      isFraud: s.screen === 'fraud', isOffline: s.screen === 'offline', isChecks: s.screen === 'checks', isReports: s.screen === 'reports', isDiag: s.screen === 'diag', isSettings: s.screen === 'settings',
      repIntro: 'Everything is saved in the Reports and Cases folders on this drive. 7.2 opens the folder in File Explorer; this is a proposed in-app list.',
      homeSub: 'WORKSTATION-01 · everything runs from this drive; results are saved in its Reports folder', homeSigned: 'Signed by Elemental Enterprise · 58 files verified', driveFree: '112 GB of 128 GB', driveBar: 'width: 12%; height: 6px; border-radius: 999px; background: #0a6cdb;',
      fKitText: 'Forensic toolkit found in tools\\Forensic-Bundle. Its files are integrity-checked at the start of every run.', fFreeText: 'Free space on this drive: 112 GB · Administrator rights: yes.',
      tiles: tiles, recent: recent, versionText: internal ? '7.2 · internal edition' : '7.2 · public edition',
      sysShort: internal ? 'Included (internal)' : (s.linked.sysinternals ? 'Linked · 8 of 8' : 'Not linked'),

      // health
      hStart: s.health === 'start', hRunning: s.health === 'running', hResults: s.health === 'results',
      hcCards: hcCards, healthDays: s.healthDays, setHealthDays: set('healthDays'), hcSetDates: s.healthDays === 'set', hcFrom: s.hcFrom, hcTo: s.hcTo, setHcFrom: set('hcFrom'), setHcTo: set('hcTo'),
      advOpen: s.advOpen, toggleAdv: flip('advOpen'), advToggleText: s.advOpen ? 'Hide' : 'Show',
      advSummary: extras.length ? 'Also: ' + extras.join(', ') : 'Standard checks only',
      extraToolsNote: 'Microsoft Sysinternals programs you linked in Settings > Components (Microsoft does not allow them to be shipped). Each one is checked against its fingerprint and Microsoft signature before it runs.' + (sysReady ? '' : ' Not linked on this drive, so these are off.'),
      advSys: advSys, advWin: advWin, sysMissing: !sysReady,
      optFix: s.opt.FixScript, toggleFix: function () { var x = copy(s.opt); x.FixScript = !x.FixScript; self.setState({ opt: x }); },
      hcTicket: s.hcTicket, hcTech: s.hcTech, hcReason: s.hcReason, setHcTicket: set('hcTicket'), setHcTech: set('hcTech'), setHcReason: set('hcReason'),
      noAreas: selAreas.length === 0, startHealthStyle: primary(selAreas.length > 0),
      hcHint: selAreas.length ? 'Choose what to check and select Start check. A typical check takes 2 to 8 minutes.' : 'Choose at least one area to check.',
      startHealth: function () { if (selAreas.length) { self.startHealth(); } },
      showResults: function () { self.setState({ health: 'results', ranNow: false }); },
      stopHealth: function () { self.stop('health'); self.setState({ health: 'start', progress: 0, toast: 'Check stopped. Nothing was changed on this computer.' }); },
      finishNow: function () { self.stop('health'); self.setState({ progress: 100, health: 'results', ranNow: true, lastHadFix: s.opt.FixScript }); },
      newCheck: function () { self.setState({ health: 'start', progress: 0 }); },
      periodText: periodText, progress: p, barStyle: 'height: 8px; border-radius: 999px; background: #0a6cdb; width: ' + p + '%;',
      curArea: p >= 100 ? 'Finishing' : (selAreas[areaIdx] ? selAreas[areaIdx][1] : ''), curStep: selAreas[areaIdx] ? HC_STEPS[selAreas[areaIdx][0]] : '',
      areas: areas, logLines: logLines, logCount: notes + (notes === 1 ? ' note' : ' notes') + ' · 0 problems',
      resultsWhen: s.ranNow ? 'Checked today · ' + periodText.toLowerCase() : 'Checked Nov 21, 2026 · last 30 days',
      secSource: 'Windows Security Center · 2 antivirus, 1 anti-spyware, firewall built in',
      secProducts: SEC_PRODUCTS.map(function (x) { return { type: x.type, name: x.name, note: x.note, state: x.state, pill: pill(x.kind), defs: x.defs, path: x.path, sig: x.sig, sigStyle: 'font-size: 12px; ' + (x.ok ? 'color: #1c6b31;' : 'color: #a11b12;') }; }),
      secHistory: SEC_HISTORY.map(function (x) { return { time: x.time, kind: x.kind, pill: pill(x.k), what: x.what, src: x.src }; }),
      scores: scores, findings: findings, findTabs: findTabs, fixItems: fixItems, hasFixit: hasFixit, noFixit: !hasFixit,
      fixName: s.ranNow ? 'Fix-It_WORKSTATION-01_20261123.ps1' : 'Fix-It_WORKSTATION-01_20261121.ps1',
      fixCount: fixDefs.filter(function (x) { return s.fix[x[0]]; }).length + ' of 4 items selected',
      openPdf: function () { self.say(OTHER_NOTE + 'HealthCheck_WORKSTATION-01.pdf from Reports\\Health.'); },
      openFixit: function () { self.say(OTHER_NOTE + 'the Fix-it script in Notepad so you can read it before running it.'); },

      // usage
      uForm: s.uStage === 'form', uRunning: s.uStage === 'running', uResults: s.uStage === 'results',
      uUser: s.uUser, setUUser: set('uUser'), uUserNote: s.uUser ? 'Last signed in to this computer about ' + U_USERS[s.uUser] : '',
      uFrom: s.uFrom, uTo: s.uTo, setUFrom: set('uFrom'), setUTo: set('uTo'), uStart: s.uStart, uEnd: s.uEnd, setUStart: set('uStart'), setUEnd: set('uEnd'),
      uCase: s.uCase, setUCase: set('uCase'), uSites: s.uSites, setUSites: set('uSites'),
      uScheduleText: s.uSchedule || 'No schedule chosen', chooseSchedule: function () { self.setState({ uSchedule: 'E:\\case\\claimed-schedule-user2.csv', uMsg: '', uMsgKind: '' }); },
      makeTemplate: function () { self.setState({ uSchedule: 'E:\\case\\claimed-schedule-template.csv', uMsg: 'Template created and selected. Replace the example rows with the schedule you were given, save, then build the timeline.', uMsgKind: 'ok' }); },
      uFullUrls: s.uFullUrls, toggleUFull: flip('uFullUrls'), uShadow: s.uShadow, toggleUShadow: flip('uShadow'),
      buildUsage: function () { self.buildUsage(); }, uMsg: s.uMsg || (hrsOk.test(s.uStart.trim()) && hrsOk.test(s.uEnd.trim()) ? 'Choose the user and period, then select Build the timeline.' : ''), uMsgStyle: msgStyle(s.uMsgKind),
      uProgress: s.uProgress, uBar: 'height: 8px; border-radius: 999px; background: #0a6cdb; width: ' + s.uProgress + '%;', uStepText: U_STEPS[uStepIdx], uPeriodText: uPeriodText,
      uSkip: function () { self.stop('usage'); self.setState({ uProgress: 100, uStage: 'results', uTab: 'summary' }); },
      uAgain: function () { self.setState({ uStage: 'form' }); },
      openUsagePdf: function () { self.say(OTHER_NOTE + 'Usage-Summary_' + s.uUser + '.pdf from Reports\\Usage.'); },
      uTabs: uTabs, uTabSummary: s.uTab === 'summary', uTabDays: s.uTab === 'days', uTabSites: s.uTab === 'sites',
      uStats: uStats, uPoints: uPoints, uHasSchedule: uHasSchedule, uNoSchedule: !uHasSchedule, uSched: uSched, uDays: uDays, uDay: uDay, uCats: uCats,
      uUrlNote: s.uFullUrls ? 'Full web addresses were kept, including the part after "?".' : 'Web addresses were shortened: the part after "?" was removed because it can contain sign-in tokens and personal data.',

      // evidence
      evTabs: evTabs, evAdd: s.evTab === 'add', evCheck: s.evTab === 'check', evKnown: s.evTab === 'known', evBuild: s.evTab === 'build',
      evFiles: evFiles,
      evAddFile: function () { var extra = EV_EXTRA_FILES[s.evExtra % EV_EXTRA_FILES.length]; self.setState({ evFiles: s.evFiles.concat([copy(extra)]), evExtra: s.evExtra + 1, evMsg: '', evRead: false }); },
      evRead: function () {
        if (!s.evFiles.length) { self.setState({ evMsg: 'Add at least one file.', evMsgKind: 'err' }); return; }
        self.setState({ evRead: true, evTab: 'check', evMsg: '', toast: 'Read ' + s.evFiles.length + ' files. Copies and fingerprints are in the case folder; the originals were not changed.' });
      },
      evMsg: s.evMsg, evMsgStyle: msgStyle(s.evMsgKind), evNotRead: !s.evRead,
      evRows: evRows, evOnlyCheck: s.evOnlyCheck, toggleEvOnly: flip('evOnlyCheck'), evCheckCount: s.evRead ? evNeeds + ' of ' + EV_ROWS.length + ' rows need checking' : '',
      evPic: evPic, evSaveChecked: function () { self.say(evNeeds ? 'Saved the checked records. ' + evNeeds + ' rows still need checking.' : 'Saved the checked records.'); },
      evKnownRows: evKnownRows,
      evAddValues: function () { self.say('Every phone number and IP address in the records is already listed.'); },
      evSaveKnown: function () { self.say('Known values saved for this review.'); },
      evSaveDefault: function () { self.say('Saved as the default list on this drive (case\\known-values.csv) and for this review.'); },
      evUseInCase: s.evUseInCase, toggleEvUse: flip('evUseInCase'), evBuilt: s.evBuilt, evIncludedCount: evIncluded.length, evTimeline: evTimeline,
      evBuildMsg: s.evBuildMsg,
      evBuildNow: function () {
        if (!s.evRead) { self.setState({ evBuildMsg: 'Read and check the files first.', evMsgKind: 'err' }); return; }
        self.setState({ evBuilt: true, evMsgKind: 'ok', evBuildMsg: s.evUseInCase ? 'Written for the incident trace: case\\bank-sessions.csv, case\\statements.csv, case\\known-locations.csv' : 'Timeline built. Results are in Reports\\Evidence.' });
      },
      openEvPdf: function () { self.say(OTHER_NOTE + 'Evidence-Timeline.pdf from Reports\\Evidence.'); },

      // case timeline
      caseTabs: caseTabs, tabEvidence: s.caseTab === 'evidence', tabNumbers: s.caseTab === 'numbers', tabReview: s.caseTab === 'review', tabPublish: s.caseTab === 'publish',
      sources: sources, numbers: numbers,
      addSource: function () { self.say(OTHER_NOTE + 'a file picker, then asks what the source is, who wrote it and its time zone.'); },
      reimport: function () { self.say('Collected records brought in again. Your edits, Keep/Leave out choices and approved links were kept.'); },
      saveCaseSettings: function () { self.say('Case settings saved to case.json.'); },
      saveNumbers: function () { self.say('Known numbers and IPs saved. The draft was updated with the new labels.'); },
      filters: filters, rowList: rowList, noRows: rowList.length === 0, sel: sel,
      editText: s.editText, onEdit: set('editText'),
      keepOn: decision === 'keep', outOn: decision === 'out', keepStyle: seg(decision === 'keep'), outStyle: seg(decision === 'out'),
      setKeep: function () { self.updateRow(s.selected, { decision: 'keep' }); },
      setOut: function () { self.updateRow(s.selected, { decision: 'out' }); },
      saveRow: function () { self.updateRow(s.selected, { edit: s.editText.trim(), status: 'reviewed' }, { toast: s.selected + ' saved and marked reviewed.' }); },
      useDraft: function () { self.updateRow(s.selected, { edit: '' }, { editText: '' }); },
      noneLeft: !nextId, nextStyle: 'min-height: 44px; padding: 0 20px; border-radius: 999px; border: 0; background: transparent; font-weight: 600; ' + (nextId ? 'color: #0a6cdb;' : 'color: #6c6c70;'),
      nextReview: function () { if (nextId) { self.selectRow(nextId); } },
      pubHeading: blocked ? pendingCount + (pendingCount === 1 ? ' row still needs' : ' rows still need') + ' review' : 'Ready to publish',
      pubStats: pubStats,
      pubNote: blocked ? 'A final version can be published once every row has been reviewed. A draft can be published any time and is marked Draft on every page.' : 'Every row has been reviewed. Row numbers T01–T127 stay fixed; new rows will get letters.',
      blocked: blocked, finalStyle: primary(!blocked), nextVersion: 7 + s.versions.length - 3,
      publishFinal: function () { if (!blocked) { self.tryPublish(true); } },
      publishDraft: function () { self.tryPublish('draft'); },
      goReviewNeeded: function () { self.setState({ caseTab: 'review', filter: 'review' }); },
      pubZone: s.pubZone, setPubZone: function (e) { self.setState({ pubZone: e.target.value, zoneCheckOpen: false }); },
      heldNote: heldList.length ? heldList.join(', ') + ' has no time zone set, so its records are held out of the timeline. Set it on Case and evidence, or publish as a draft.' : '',
      zoneCheckOpen: s.zoneCheckOpen && zp.length > 0,
      zoneCheckTitle: zp.length + (zp.length === 1 ? ' row you edited has' : ' rows you edited have') + ' times converted to ' + s.pubZone + '. Check before publishing:',
      zoneCheckRows: zp.map(function (r) { return { t: r.id + ' · ' + convertClock(r.time, zOff, refHour(r)), before: s.rows[r.id].edit, after: convertClock(s.rows[r.id].edit, zOff, refHour(r)) }; }),
      confirmZone: function () { var zc = copy(s.zoneChecked); zp.forEach(function (r) { zc[r.id + '|' + s.pubZone + '|' + s.rows[r.id].edit] = true; }); self.setState({ zoneChecked: zc, zoneCheckOpen: false }, function () { self.publish(s.zoneCheckFinal === true); }); },
      cancelZone: function () { self.setState({ zoneCheckOpen: false, caseTab: 'review' }); },
      versionList: versionList, previewRows: previewRows, previewStatus: blocked ? 'Draft, 11/23/2026' : 'Final, 11/23/2026', previewFooter: blocked ? 'Draft' : 'Final',

      // fraud
      fSteps: fSteps, f0: s.fStep === 0, f1: s.fStep === 1, f2: s.fStep === 2, f3: s.fStep === 3, f4: s.fStep === 4,
      fCase: s.fCase, setFCase: set('fCase'), fNotes: s.fNotes, setFNotes: set('fNotes'),
      fUsers: Object.keys(s.fUsers).map(function (u) { return { name: u, on: s.fUsers[u], toggle: function () { var x = copy(s.fUsers); x[u] = !x[u]; self.setState({ fUsers: x }); } }; }),
      fBank: s.fBank, setFBank: set('fBank'), fStm: s.fStm, setFStm: set('fStm'),
      fBrowse: function () { self.say(OTHER_NOTE + 'a file picker for CSV files.'); },
      fBrowseStm: function () { self.say(OTHER_NOTE + 'a file picker for CSV files.'); },
      fEditStm: function () { self.say(OTHER_NOTE + 'statements.csv in Excel or Notepad (it is created from a template if missing).'); },
      fFrom: s.fFrom, fTo: s.fTo, fFromT: s.fFromT, fToT: s.fToT, setFFrom: set('fFrom'), setFTo: set('fTo'), setFFromT: set('fFromT'), setFToT: set('fToT'),
      fWhole: s.fWhole, toggleFWhole: flip('fWhole'),
      fRangeText: rangeOk ? (Math.round((Date.parse(s.fTo) - Date.parse(s.fFrom)) / 86400000) + 1) + ' days: ' + fmtDate(s.fFrom) + ' ' + (s.fWhole ? '00:00' : s.fFromT) + ' through ' + fmtDate(s.fTo) + ' ' + (s.fWhole ? '23:59' : s.fToT) : 'INVALID - go back to step 2', fRangeStyle: msgStyle(rangeOk ? '' : 'err'),
      fTimes: s.fTimes, setFTimes: set('fTimes'), fTerms: s.fTerms, setFTerms: set('fTerms'), fMailCopy: s.fMailCopy, toggleFMail: flip('fMailCopy'),
      fChecks: fChecks, fScanFolder: s.fScanFolder, setFScan: set('fScanFolder'), fLimit: s.fLimit, setFLimit: set('fLimit'), fKeepPage: s.fKeepPage, toggleFKeepPage: flip('fKeepPage'),
      fTestKit: function () { self.say('Toolkit startup check passed: MFTECmd, SrumECmd, SQLECmd, Hindsight, SQLite Dissect and CCL all started. traceCORE\'s NTFS reader loaded.'); },
      fSaveTo: s.fSaveTo, setFSaveTo: set('fSaveTo'), fSummary: fSummary,
      fPreText: fPreText, fPreStyle: 'font-size: 14px; font-weight: 600; ' + (s.fPre === 'done' ? 'color: #1c6b31;' : 'color: #3c3c43;'), fPreRows: fPreRows,
      fRunPreflight: function () { self.fRunPreflight(); }, fOpenPdf: s.fOpenPdf, toggleFOpenPdf: flip('fOpenPdf'),
      fDone: fDone || !!s.fStopped, fRunningNow: s.fStep === 4 && !fDone && !s.fStopped,
      fCanStop: s.fStep === 4 && !fDone && !s.fStopped, fStopAsk: !!s.fStopAsk && !fDone && !s.fStopped,
      fAskStop: function () { self.setState({ fStopAsk: true }); }, fStopCancel: function () { self.setState({ fStopAsk: false }); },
      fStopNow: function () { self.stop('fraud'); self.setState({ fStopAsk: false, fStopped: true }); self.say('Incident trace stopped. What was collected stays in the case folder; no master PDF was made.'); },
      fMasterLabel: s.fStopped ? 'Show what was collected' : 'Open the master PDF',
      fSkip: function () { self.stop('fraud'); self.setState({ fPct: 100 }); },
      fOpenMaster: function () { self.say(OTHER_NOTE + 'the master PDF from ' + s.fSaveTo + '\\' + s.fCase + '.'); },
      fNewCase: function () { self.setState({ fStep: 0, fMax: 0, fPct: 0, fPre: '' }); },
      fShowNav: s.fStep < 4, __run: fRun, fAtStart: s.fStep === 0, fBackStyle: secondary(s.fStep > 0),
      fBack: function () { if (s.fStep > 0) { self.setState({ fStep: s.fStep - 1, fMsg: '' }); } },
      fNextLabel: s.fStep === 3 ? 'Run incident trace' : 'Next',
      fNext: function () {
        var err = self.fValidate(s.fStep);
        if (err) { self.setState({ fMsg: err, fMsgKind: 'err' }); return; }
        if (s.fStep === 3) { self.fStartRun(); return; }
        self.setState({ fStep: s.fStep + 1, fMax: Math.max(s.fMax, s.fStep + 1), fMsg: '' });
      },
      fMsg: s.fMsg, fMsgStyle: msgStyle(s.fMsgKind),

      // offline
      oIntro: s.oFrom === 'pe' ? 'Started from the tool USB (Windows PE). The computer\'s own Windows is not running.' : 'Examine a Windows disk from another computer that is connected to this one (USB dock or second drive).',
      oFromWin: s.oFrom === 'win', oFromPe: s.oFrom === 'pe', oWinStyle: seg(s.oFrom === 'win'), oPeStyle: seg(s.oFrom === 'pe'),
      oSetWin: function () { self.setState({ oFrom: 'win' }); }, oSetPe: function () { self.setState({ oFrom: 'pe' }); },
      oSetup: s.oStage === 'setup', oRunning: s.oStage === 'running', oDone: s.oStage === 'done',
      oDrives: oDrives, oCantUnlock: oCantUnlock, oUnlockBtnStyle: secondary(!oCantUnlock) + ' align-self: flex-start;',
      oOpenUnlock: function () { if (!oCantUnlock) { self.setState({ oUnlockOpen: true, oUnlockErr: '', oSecret: '' }); } },
      oUnlockOpen: s.oUnlockOpen, oSelLetter: oDrive ? oDrive.letter : '',
      oByKey: s.oByKey, oByPw: !s.oByKey, oKeyStyle: seg(s.oByKey), oPwStyle: seg(!s.oByKey),
      oUseKey: function () { self.setState({ oByKey: true, oSecret: '', oUnlockErr: '' }); }, oUsePw: function () { self.setState({ oByKey: false, oSecret: '', oUnlockErr: '' }); },
      oSecretLabel: s.oByKey ? 'Recovery key (48 digits)' : 'BitLocker password', oInputType: s.oShow ? 'text' : 'password',
      oSecret: s.oSecret, oSetSecret: set('oSecret'), oShow: s.oShow, oToggleShow: flip('oShow'), oUnlockErr: s.oUnlockErr,
      oUnlock: function () { self.oUnlock(); }, oCloseUnlock: function () { self.setState({ oUnlockOpen: false, oSecret: '', oUnlockErr: '' }); },
      oFillSample: function () { self.setState({ oByKey: true, oSecret: '111111-222222-333333-444444-555555-666666-777777-888888', oUnlockErr: '' }); },
      oEvid: s.oEvid, oNoEvid: !s.oEvid, oToggleEvid: flip('oEvid'), oBrowser: s.oBrowser && s.oEvid, oToggleBrowser: flip('oBrowser'), oWu: s.oWu && s.oEvid, oToggleWu: flip('oWu'),
      oDel: s.oDel, oToggleDel: flip('oDel'),
      oHealth: s.oHealth, oNoHealth: !s.oHealth, oToggleHealth: flip('oHealth'), oDays: s.oDays, oSetDays: set('oDays'),
      oCase: s.oCase, oSetCase: set('oCase'),
      oMsg: s.oMsg || 'Select the drive that has Windows on it (unlock it first if it says LOCKED), then Start. Results are saved on the tool USB in Reports.', oMsgStyle: msgStyle(s.oMsgKind),
      oStart: function () { self.oStart(); },
      oProgress: s.oProgress, oBar: 'height: 8px; border-radius: 999px; background: #0a6cdb; width: ' + s.oProgress + '%;', oStepText: oSteps[oStepIdx] || '',
      oSkip: function () { self.stop('offline'); self.setState({ oProgress: 100, oStage: 'done' }); },
      oResults: oResults.map(function (x) { return { k: x[0], v: x[1] }; }),
      oDoneNote: s.oFrom === 'pe' ? 'Open the HTML and PDF report on any computer after restarting.' : 'The drive was read without changing it.',
      oOpenLabel: s.oFrom === 'pe' ? 'Restart the computer' : 'Open the report',
      oOpenReport: function () { self.say(s.oFrom === 'pe' ? 'In the real tool this restarts the computer; remove the USB to start its own Windows.' : OTHER_NOTE + 'the HTML report.'); },
      oAgain: function () { self.setState({ oStage: 'setup', oProgress: 0 }); },

      // checks / reports
      guide: guide, openGuide: function () { self.say(OTHER_NOTE + 'WHAT-IT-CHECKS.html in the browser.'); },
      repFilters: repFilters, reports: reports,

      // diagnostics
      diagFilters: diagFilters, diagItems: diagItems, noDiag: diagItems.length === 0, env: env,
      saveDiag: function () { self.say('Saved Diagnostics_WORKSTATION-01_20261123-2148.zip to Reports\\_logs. It holds logs only, never evidence or reports.'); },

      // settings
      setTabs: setTabs, stComponents: s.setTab === 'components', stGeneral: s.setTab === 'general', stLicences: s.setTab === 'licences',
      compGroups: compGroups, comp: comp, compHasPage: !!cSel.page,
      sysSelected: cSel.group === 'get', otherSelected: cSel.group !== 'get',
      sysNeedsLink: !(internal || s.linked[cSel.id]), sysLinked: (cSel.group === 'get') && (internal || !!s.linked[cSel.id]), canUnlink: !internal,
      sysFiles: (cSel.id === 'sysinternals' ? SYS_FILES : (cSel.files || [])).map(function (n) { return { name: n, check: cSel.check || '' }; }),
      accepted: s.accepted, toggleAccept: flip('accepted'),
      downloadDisabled: !dlEnabled, downloadStyle: primary(dlEnabled),
      downloadLabel: s.allowDl ? 'Download for me' : 'Downloads are turned off in General',
      download: function () { if (dlEnabled) { self.startDownload(); } },
      downloading: downloading, dlProgress: Math.max(0, s.dl), dlBar: 'height: 6px; border-radius: 999px; background: #0a6cdb; width: ' + Math.max(0, s.dl) + '%;',
      dlText: 'Downloading from ' + (cSel.host || 'the maker') + (cSel.id === 'sysinternals' ? ' · ' + Math.min(8, Math.floor(Math.max(0, s.dl) / 12.5) + 1) + ' of 8' : '') + ' · ' + (cSel.id === 'libpff' || cSel.id === 'bulk_extractor' ? 'checking the fingerprint' : 'checking the signature'),
      linkFiles: function () { self.setLinked(cSel.id, true, { toast: cSel.name + ' linked from the files you chose. ' + (cSel.check || '') + '.' }); },
      linkFolder: function () { self.setLinked(cSel.id, true, { toast: cSel.name + ' linked from the folder. ' + (cSel.check || '') + '.' }); },
      unlink: function () { self.setLinked(cSel.id, false, { accepted: false, toast: cSel.name + ' unlinked.' + (cSel.id === 'sysinternals' ? ' The checks that use them will be skipped and the report will say so.' : (cSel.id === 'libpff' ? ' Classic Outlook PST/OST files will be listed as not read.' : cSel.id === 'bulk_extractor' ? ' The page-file search will be skipped and the report will say so.' : ' traceCORE\'s own NTFS reader is still used.')) }); },
      openLicence: function () { self.say(OTHER_NOTE + 'the licence file for ' + cSel.name + '.'); },
      openMaker: function () { self.say(OTHER_NOTE + (cSel.page || 'the maker\'s page') + ' in the browser.'); },
      org: s.org, setOrg: set('org'), examiner: s.examiner, setExaminer: set('examiner'), tz: s.tz, setTz: set('tz'),
      healthDaysSetting: s.healthDaysSetting, setHealthDaysSetting: set('healthDaysSetting'),
      logDays: s.logDays, setLogDays: set('logDays'), openWhenDone: s.openWhenDone, toggleOpen: flip('openWhenDone'), allowDl: s.allowDl, toggleAllowDl: flip('allowDl'),
      saveSettings: function () {
        var d = String(s.healthDaysSetting);
        self.setState({ healthDays: (d === '7' || d === '30' || d === '90') ? d : s.healthDays, toast: 'Settings saved to settings.json on this drive. New cases use ' + s.org + ' and ' + s.tz + ' time.' });
      },
      tz: s.tz, notices: notices
    }, fRun);
  }
}
