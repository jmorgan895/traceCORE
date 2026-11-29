# Builds a made-up macOS folder tree (Northwind-MBP, user sam) and stand-in programs for the collector tests.
# Every value is invented: documentation IPs (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), northwind.example names.
# Usage: python3 make_macroot.py <out folder>   -> <out>/root (the Mac) and <out>/bin (stand-ins for ps, lsof, log ...)
import os, plistlib, sqlite3, sys, stat
out = sys.argv[1]; R = os.path.join(out, 'root'); B = os.path.join(out, 'bin')
def put(rel, data, mode=None):
    p = os.path.join(R, rel.lstrip('/')); os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'wb') as f: f.write(data if isinstance(data, bytes) else data.encode('utf-8'))
    if mode: os.chmod(p, mode)
    return p
def db(rel, sql, wal=False):
    p = os.path.join(R, rel.lstrip('/')); os.makedirs(os.path.dirname(p), exist_ok=True)
    c = sqlite3.connect(p)
    if wal: c.execute('PRAGMA journal_mode=WAL')
    c.executescript(sql); c.commit()
    return c   # left open so a WAL file exists beside it while the test runs (closed by the caller)
H = '/Users/sam'
put('/var/log/install.log', '2026-11-02 16:05:11-05 Northwind-MBP installd[412]: PackageKit: Installed "RemoteHelper" (1.4.2)\n2026-11-02 16:05:12-05 Northwind-MBP installd[412]: Installed "RemoteHelper" ()\n')
put('/var/db/receipts/com.northwind-example.remotehelper.plist', plistlib.dumps({'PackageIdentifier': 'com.northwind-example.remotehelper', 'PackageVersion': '1.4.2', 'InstallDate': '2026-11-02T21:05:11Z'}))
put('/Library/LaunchDaemons/com.northwind-example.remotehelper.plist', plistlib.dumps({'Label': 'com.northwind-example.remotehelper', 'ProgramArguments': ['/Library/Application Support/RemoteHelper/rhd', '--connect', 'relay.northwind.example'], 'RunAtLoad': True}))
put(H + '/Library/LaunchAgents/com.northwind-example.updater.plist', plistlib.dumps({'Label': 'com.northwind-example.updater', 'ProgramArguments': [H + '/.local/bin/upd'], 'StartInterval': 3600}))
os.makedirs(os.path.join(R, 'etc'), exist_ok=True); put('/etc/passwd-of-the-mac', 'not to be copied through a link\n')
os.symlink(os.path.join(R, 'etc/passwd-of-the-mac'), os.path.join(R, 'Users/sam/Library/LaunchAgents/linked.plist'))
put('/Library/Logs/DiagnosticReports/RemoteHelper_2026-11-03-101500_Northwind-MBP.crash', 'Process: rhd [701]\nPath: /Library/Application Support/RemoteHelper/rhd\n')
put(H + '/Library/Logs/DiagnosticReports/odd:name.ips', '{"note":"a name with a colon, as macOS allows"}\n')
put(H + '/.zsh_history', ': 1793652101:0;curl -o /tmp/rh.pkg https://downloads.northwind.example/rh.pkg\n: 1793652160:0;sudo installer -pkg /tmp/rh.pkg -target /\n')
q = db(H + '/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2', "CREATE TABLE LSQuarantineEvent (LSQuarantineEventIdentifier TEXT, LSQuarantineTimeStamp REAL, LSQuarantineAgentName TEXT, LSQuarantineDataURLString TEXT, LSQuarantineOriginURLString TEXT);"
       "INSERT INTO LSQuarantineEvent VALUES ('E1', 815345100.0, 'Safari', 'https://downloads.northwind.example/rh.pkg', 'https://support.northwind.example/');", wal=True)
s = db(H + '/Library/Safari/History.db', "CREATE TABLE history_items (id INTEGER, url TEXT); INSERT INTO history_items VALUES (1, 'https://support.northwind.example/');"
       "CREATE TABLE history_visits (id INTEGER, history_item INTEGER, visit_time REAL, title TEXT); INSERT INTO history_visits VALUES (1, 1, 815345040.5, 'Northwind remote support');")
s.close()
ch = db(H + '/Library/Application Support/Google/Chrome/Default/History', "CREATE TABLE urls (id INTEGER, url TEXT, title TEXT); INSERT INTO urls VALUES (1, 'https://mail.northwind.example/', 'Inbox');"
        "CREATE TABLE visits (id INTEGER, url INTEGER, visit_time INTEGER); INSERT INTO visits VALUES (1, 1, 13438189140000000);"); ch.close()
put(H + '/Library/Application Support/Google/Chrome/Default/History-journal', '')
t = db('/Library/Application Support/com.apple.TCC/TCC.db', "CREATE TABLE access (service TEXT, client TEXT, auth_value INTEGER, last_modified INTEGER); INSERT INTO access VALUES ('kTCCServiceScreenCapture', 'com.northwind-example.remotehelper', 2, 1793653500);"
       "INSERT INTO access VALUES ('kTCCServiceAccessibility', 'com.northwind-example.remotehelper', 0, 1793653560);"); t.close()
m = db(H + '/Library/Messages/chat.db', "CREATE TABLE message (text TEXT); INSERT INTO message VALUES ('made-up private message');"); m.close()
os.makedirs(os.path.join(R, 'Users/Shared'), exist_ok=True); put('/Users/Shared/ignored.txt', 'x')
# stand-in programs: they print fixed made-up output and record the arguments they were given
os.makedirs(B, exist_ok=True)
def prog(name, body):
    p = os.path.join(B, name)
    with open(p, 'w') as f: f.write('#!/bin/sh\necho "$@" >> "%s/args-%s.txt"\n%s\n' % (out, name, body))
    os.chmod(p, 0o755)
prog('ps', 'echo "  PID  PPID USER STARTED COMMAND"; echo "  701     1 root Mon Nov  3 10:14:59 2026 /Library/Application Support/RemoteHelper/rhd --connect relay.northwind.example"')
prog('lsof', 'echo "rhd 701 root 5u IPv4 TCP 192.0.2.15:50122->203.0.113.45:443 (ESTABLISHED)"')
prog('netstat', 'echo "default 192.0.2.1 UGScg en0"')
prog('who', 'echo "sam console Nov  3 08:58"')
prog('last', 'echo "sam console Mon Nov  3 08:58 still logged in"')
prog('log', 'cat <<"EOF2"\n'
     '{"timestamp":"2026-11-02 21:20:40.100000+0000","process":"sshd","eventMessage":"Accepted keyboard-interactive for sam from 203.0.113.45 port 51122"}\n'
     '{"timestamp":"2026-11-02 16:19:02.000000-0500","process":"sshd","eventMessage":"Failed password for invalid user admin from 198.51.100.77 port 40211 ssh2"}\n'
     '{"timestamp":"2026-11-03 10:15:00.250000-0500","process":"screensharingd","eventMessage":"Authentication: SUCCEEDED :: User Name: sam :: Viewer Address: 203.0.113.45 :: Type: VNC DES"}\n'
     '{"timestamp":"2026-11-02 16:22:10.000000-0500","process":"sudo","eventMessage":"     sam : TTY=ttys001 ; PWD=/Users/sam ; USER=root ; COMMAND=/usr/sbin/installer -pkg /tmp/rh.pkg -target /"}\n'
     '{"timestamp":"2026-11-03 08:58:31.000000-0500","process":"loginwindow","eventMessage":"-[SessionAgentNotificationCenter sendBSDNotification:withDescription:] | sending BSD notification: com.apple.sessionagent.screenIsUnlocked"}\n'
     '{"timestamp":"2026-11-03 08:58:31.000000-0500","process":"authd","eventMessage":"Succeeded authorizing right system.login.screensaver"}\n'
     'not json at all\n'
     'EOF2')
prog('fdesetup', 'echo "FileVault is On."')
prog('sw_vers', 'echo "15.1"')
q.close()
put(H + '/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2-wal', b'WAL made-up bytes')   # a write-ahead file beside it, as on a Mac in use
print(R)
