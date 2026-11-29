# Builds a made-up Linux folder tree (nw-files, Ubuntu-style, users svc-backup and alex) and stand-in programs for the
# collector tests. Every value is invented: documentation IPs (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24),
# northwind.example names. Usage: python3 make_linuxroot.py <out>  -> <out>/root (the computer), <out>/bin (stand-ins)
import gzip, os, sqlite3, struct, sys
out = sys.argv[1]; R = os.path.join(out, 'root'); B = os.path.join(out, 'bin')
def put(rel, data, mode=None):
    p = os.path.join(R, rel.lstrip('/')); os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'wb') as f: f.write(data if isinstance(data, bytes) else data.encode('utf-8'))
    if mode is not None: os.chmod(p, mode)
    return p
put('/etc/hostname', 'nw-files\n')
os.symlink('../usr/share/zoneinfo/America/New_York', os.path.join(R, 'etc/localtime'))   # the computer's zone, as on a real system (link not followed)
put('/etc/os-release', 'PRETTY_NAME="Ubuntu 24.04.1 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\n')
os.makedirs(os.path.join(R, 'run/systemd/system'), exist_ok=True)
put('/var/log/auth.log', 'Nov  2 16:20:40 nw-files sshd[2211]: Accepted password for svc-backup from 198.51.100.23 port 40122 ssh2\n'
    'Nov  2 16:19:02 nw-files sshd[2190]: Failed password for invalid user admin from 198.51.100.77 port 40211 ssh2\n'
    'Nov  2 16:21:05 nw-files sudo: svc-backup : TTY=pts/0 ; PWD=/home/svc-backup ; USER=root ; COMMAND=/usr/bin/tar czf /tmp/payroll.tgz /srv/payroll\n'
    'Nov  2 16:25:00 nw-files useradd[2301]: new user: name=support2, UID=1003, GID=1003, home=/home/support2, shell=/bin/bash, from=/dev/pts/0\n'
    'Nov  2 16:26:12 nw-files su[2322]: (to root) svc-backup on pts/0\n')
put('/var/log/auth.log.2.gz', gzip.compress(b'Oct 20 09:00:00 nw-files sshd[100]: Accepted publickey for alex from 192.0.2.40 port 50000 ssh2\n'))
put('/var/log/syslog', 'Nov  2 16:30:00 nw-files systemd[1]: Started nw-sync.service - Northwind sync.\n')
put('/var/log/apt/history.log', 'Start-Date: 2026-11-02  16:22:31\nCommandline: apt-get install -y rclone\nRequested-By: svc-backup (1001)\nInstall: rclone:amd64 (1.60.1)\nEnd-Date: 2026-11-02  16:22:40\n')
put('/var/log/dpkg.log', '2026-11-02 16:22:38 install rclone:amd64 <none> 1.60.1\n')
# wtmp: two records (struct utmp, 384 bytes): login of svc-backup from 198.51.100.23
def utmp(t, pid, line, user, host, sec):
    return struct.pack('<hi32s4s32s256shhiii4i20s', t, pid, line.encode(), line[-4:].encode(), user.encode(), host.encode(), 0, 0, 0, sec, 0, 0, 0, 0, 0, b'')
put('/var/log/wtmp', utmp(7, 2211, 'pts/0', 'svc-backup', '198.51.100.23', 1793654440) + utmp(8, 2211, 'pts/0', '', '', 1793655600))
put('/var/log/btmp', utmp(6, 2190, 'ssh:notty', 'admin', '198.51.100.77', 1793654342), mode=0o600)
put('/etc/crontab', 'SHELL=/bin/sh\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n')
put('/etc/cron.d/nw-sync', '*/15 * * * * svc-backup /home/svc-backup/.local/bin/sync.sh\n')
put('/etc/systemd/system/nw-sync.service', '[Unit]\nDescription=Northwind sync\n[Service]\nExecStart=/usr/bin/rclone sync /srv/payroll remote:drop\n[Install]\nWantedBy=multi-user.target\n')
put('/home/svc-backup/.ssh/authorized_keys', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMadeUpMadeUpMadeUpMadeUpMadeUpMadeUp00 drop@northwind.example\n')
put('/home/svc-backup/.ssh/id_ed25519', '-----BEGIN OPENSSH PRIVATE KEY-----\nMADE-UP-PRIVATE-KEY-MUST-NEVER-BE-COLLECTED\n-----END OPENSSH PRIVATE KEY-----\n', mode=0o600)
put('/home/svc-backup/.bash_history', '#1793654465\ntar czf /tmp/payroll.tgz /srv/payroll\n#1793654500\nscp /tmp/payroll.tgz drop@192.0.2.200:/in/\n')
put('/home/alex/.local/share/recently-used.xbel', '<?xml version="1.0" encoding="UTF-8"?>\n<xbel version="1.0"><bookmark href="file:///home/alex/Documents/payroll-2026.ods" added="2026-11-02T21:10:00Z" modified="2026-11-02T21:10:00Z" visited="2026-11-02T21:10:00Z"/></xbel>\n')
put('/home/alex/.local/share/Trash/info/payroll-2026.ods.trashinfo', '[Trash Info]\nPath=/home/alex/Documents/payroll-2026.ods\nDeletionDate=2026-11-02T16:40:00\n')
c = sqlite3.connect(os.path.join(R, 'home/alex/.mozilla/firefox/ab12.default/places.sqlite') if os.makedirs(os.path.join(R, 'home/alex/.mozilla/firefox/ab12.default'), exist_ok=True) is None else '')
c.executescript("CREATE TABLE moz_places (id INTEGER, url TEXT, title TEXT); INSERT INTO moz_places VALUES (1, 'https://drop.northwind.example/upload', 'Upload');"
                "CREATE TABLE moz_historyvisits (id INTEGER, place_id INTEGER, visit_date INTEGER); INSERT INTO moz_historyvisits VALUES (1, 1, 1793654700000000);"); c.commit(); c.close()
put('/home/alex/.mozilla/firefox/ab12.default/cookies.sqlite', 'MADE-UP COOKIES MUST NEVER BE COLLECTED')
put('/etc/shadow', 'root:$6$MADE-UP-HASH-MUST-NEVER-BE-COLLECTED:19000:0:99999:7:::\n', mode=0o600)
put('/var/log/journal/0123456789abcdef0123456789abcdef/system.journal', b'LPKSHHRH' + b'\0' * 248)
put('/var/log/audit/audit.log', 'type=USER_LOGIN msg=audit(1793654440.123:410): pid=2211 uid=0 auid=1001 ses=5 msg=\'op=login acct="svc-backup" exe="/usr/sbin/sshd" hostname=? addr=198.51.100.23 terminal=ssh res=success\'\n')
put('/var/log/nginx/access.log', '198.51.100.23 - - [02/Nov/2026:16:31:00 -0500] "GET /payroll HTTP/1.1" 200 512\n')
# file times as the startup items would have them (2 Nov 2026 21:24 UTC), so they fall in the case period
for rel in ('etc/crontab', 'etc/cron.d/nw-sync', 'etc/systemd/system/nw-sync.service', 'home/svc-backup/.ssh/authorized_keys'):
    os.utime(os.path.join(R, rel), (1793654640, 1793654640))
os.makedirs(B, exist_ok=True)
def prog(name, body):
    p = os.path.join(B, name)
    with open(p, 'w') as f: f.write('#!/bin/sh\necho "$@" >> "%s/args-%s.txt"\n%s\n' % (out, name, body))
    os.chmod(p, 0o755)
prog('ps', 'echo "  PID  PPID USER STARTED COMMAND"; echo " 2400     1 svc-backup Mon Nov  2 16:30:00 2026 /usr/bin/rclone sync /srv/payroll remote:drop"')
prog('ss', 'echo "tcp ESTAB 0 0 192.0.2.10:44122 203.0.113.45:443 users:((\\"rclone\\",pid=2400,fd=7))"')
prog('ip', 'case "$1" in route) echo "default via 192.0.2.1 dev eth0";; neigh) echo "192.0.2.1 dev eth0 lladdr 00:00:5e:00:53:01 REACHABLE";; esac')
prog('who', 'echo "svc-backup pts/0 2026-11-02 16:20 (198.51.100.23)"')
prog('last', 'echo "svc-backup pts/0 198.51.100.23 Mon Nov  2 16:20:40 2026 - Mon Nov  2 16:40:00 2026 (00:19)"')
prog('journalctl', 'case "$1" in --list-boots) echo \'[{"index":0,"boot_id":"4f0c1d2e3a4b5c6d7e8f901234567890","first_entry":1793600000000000,"last_entry":1793660000000000}]\';; '
     '*) cat <<"EOF2"\n'
     '{"__REALTIME_TIMESTAMP":"1793654440000000","_BOOT_ID":"4f0c1d2e3a4b5c6d7e8f901234567890","_COMM":"sshd","_HOSTNAME":"nw-files","MESSAGE":"Accepted password for svc-backup from 198.51.100.23 port 40122 ssh2"}\n'
     '{"__REALTIME_TIMESTAMP":"1793654465000000","_BOOT_ID":"4f0c1d2e3a4b5c6d7e8f901234567890","_COMM":"sudo","_HOSTNAME":"nw-files","MESSAGE":"svc-backup : TTY=pts/0 ; PWD=/home/svc-backup ; USER=root ; COMMAND=/usr/bin/tar czf /tmp/payroll.tgz /srv/payroll"}\n'
     '{"__REALTIME_TIMESTAMP":"1793654442000000","_BOOT_ID":"4f0c1d2e3a4b5c6d7e8f901234567890","_COMM":"systemd-logind","_HOSTNAME":"nw-files","MESSAGE":"New session 5 of user svc-backup."}\n'
     'EOF2\n;; esac')
print(R)
