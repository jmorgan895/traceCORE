#!/usr/bin/env python3
"""traceCORE 7.5 - read a Linux exchange package (from tccollect) into timeline records. Python standard library only.

    python3 tclinux.py read <package folder> <out.jsonl>

Same output as tcmac.py: one JSON record per line, with Utc, or Local + Zone when the source wrote a local time
without its offset (classic syslog lines, apt history, Trash). The caller converts those with the computer's zone
recorded by the collector, and says so when it had to assume one. Rotated .gz logs are read without unpacking them
to disk. The package is never changed; nothing in it is run.
"""
import datetime, gzip, io, json, os, re, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tcmac import Out, Pkg, unix_s, MAX_ROWS   # shared package, database and output helpers
import tcmac

MONTHS = {m: i for i, m in enumerate(['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'], 1)}


def lines(p, f):
    path = p.path(f)
    raw = open(path, 'rb').read()
    if path.endswith('.gz'):
        try:
            raw = gzip.decompress(raw)[:512 * 1024 * 1024]
        except (OSError, EOFError):
            return []
    return io.StringIO(raw.decode('utf-8', 'replace'))


class Clock:
    """Turns a syslog time into UTC (RFC 3339 with offset) or a local time (classic 'Nov  2 16:20:40', year inferred)."""
    def __init__(self, m):
        self.zone = (m.get('Source') or {}).get('TimeZone', '') or ''
        t = (m.get('Acquisition') or {}).get('EndUtc', '')
        try:
            self.end = datetime.datetime.strptime(t[:19], '%Y-%m-%d %H:%M:%S')
        except ValueError:
            self.end = datetime.datetime.utcnow()

    def parse(self, s):
        """-> (utc, local, rest) for the start of a log line, or (None, None, None)."""
        m = re.match(r'^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?([+-]\d\d):?(\d\d)\s+(.*)$', s)
        if m:
            d = datetime.datetime.strptime(m.group(1), '%Y-%m-%dT%H:%M:%S')
            off = datetime.timedelta(hours=int(m.group(3)[1:]), minutes=int(m.group(4))) * (1 if m.group(3)[0] == '+' else -1)
            return d - off, None, m.group(5)
        m = re.match(r'^([A-Z][a-z]{2}) +(\d{1,2}) (\d\d):(\d\d):(\d\d)\s+(.*)$', s)
        if m and m.group(1) in MONTHS:
            y = self.end.year
            try:
                d = datetime.datetime(y, MONTHS[m.group(1)], int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)))
            except ValueError:
                return None, None, None
            if d > self.end + datetime.timedelta(days=2):      # a December line read in January belongs to last year
                d = d.replace(year=y - 1)
            return None, d, m.group(6)
        return None, None, None


SSHD = [
    (re.compile(r'Accepted (\S+) for (\S+) from (\S+) port'), 'Remote session', lambda m: ('SSH sign-in accepted (%s)' % m.group(1), m.group(2), m.group(3))),
    (re.compile(r'Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port'), 'Remote session', lambda m: ('SSH sign-in failed (%s)' % m.group(1), m.group(2), m.group(3))),
    (re.compile(r'Invalid user (\S+) from (\S+)'), 'Remote session', lambda m: ('SSH sign-in for an unknown user', m.group(1), m.group(2))),
]
OTHER = [
    (re.compile(r'^\s*(\S+) : .*?COMMAND=(.*)$'), 'Admin command', lambda m: ('sudo: %s' % m.group(2), m.group(1), '')),
    (re.compile(r'\(to (\S+)\) (\S+) on'), 'Admin command', lambda m: ('su to %s' % m.group(1), m.group(2), '')),
    (re.compile(r'new user: name=([^,]+),'), 'Account change', lambda m: ('New user created: %s' % m.group(1), m.group(1), '')),
    (re.compile(r'new group: name=([^,]+),'), 'Account change', lambda m: ('New group created: %s' % m.group(1), '', '')),
    (re.compile(r"add '(\S+)' to group '(\S+)'"), 'Account change', lambda m: ('User %s added to group %s' % (m.group(1), m.group(2)), m.group(1), '')),
    (re.compile(r'New session (\S+) of user (\S+)\.'), 'Sign-in', lambda m: ('Session %s started' % m.group(1), m.group(2), '')),
]


def classify(proc, msg):
    rules = SSHD if proc.startswith('sshd') else OTHER
    for rx, kind, fn in rules:
        m = rx.search(msg)
        if m:
            return (kind,) + fn(m)
    return None


def auth_logs(p, o, c):
    part = 'Sign-in log (auth.log / secure)'
    rxp = re.compile(r'^(\S+) ([A-Za-z0-9_.\-/]+?)(?:\[\d+\])?: (.*)$')
    for f in sorted(p.files('TC-LNX-AUTH-0001'), key=lambda f: f['Path']):
        for n, line in enumerate(lines(p, f), 1):
            utc, local, rest = c.parse(line.rstrip('\n'))
            if rest is None:
                if line.strip(): o.skip(part)
                continue
            m = rxp.match(rest)
            if not m:
                o.skip(part); continue
            r = classify(m.group(2), m.group(3))
            if not r:
                continue                                  # other auth messages (PAM noise) are not counted as problems
            kind, action, acct, addr = r
            o.add(part, utc, kind, action, '%s: %s' % (m.group(2), m.group(3)), acct, addr, ref='%s line %d' % (os.path.basename(f.get('Original', '')), n),
                  limit='' if utc else 'local time of the computer (zone %s)' % (c.zone or 'not recorded'), local=local, zone=c.zone)


def journal(p, o, c):
    part = 'Journal (SSH, sudo, sessions, user changes)'
    for f in p.files('TC-LNX-LOG-0003'):
        if not f['Path'].endswith('.jsonl'):
            continue
        for n, line in enumerate(lines(p, f), 1):
            if not line.strip():
                continue
            try:
                e = json.loads(line)
            except ValueError:
                o.skip(part); continue
            proc = str(e.get('_COMM', '')); msg = e.get('MESSAGE', '')
            if not isinstance(msg, str):
                o.skip(part); continue        # binary messages are stored as byte arrays: kept in the package, not read
            r = classify(proc, msg)
            if not r:
                o.skip(part); continue
            kind, action, acct, addr = r
            try:
                t = unix_s(int(e.get('__REALTIME_TIMESTAMP', 0)) / 1e6)
            except (TypeError, ValueError):
                t = None
            o.add(part, t, kind, action, '%s: %s (boot %s)' % (proc, msg, str(e.get('_BOOT_ID', ''))[:8]), acct, addr, ref='journal export line %d' % n,
                  limit='filtered export; entries age out; a volatile journal is lost at reboot')


UTMP = struct.Struct('<hi32s4s32s256shhiii4i20s')
UT_TYPES = {1: 'Run level change', 2: 'System booted', 7: 'Signed in', 8: 'Signed out', 6: 'Sign-in attempt'}


def utmp(p, o):
    for f in p.files('TC-LNX-LOGIN-0001'):
        name = os.path.basename(f.get('Original', ''))
        if not (name.startswith('wtmp') or name.startswith('btmp')):
            continue
        failed = name.startswith('btmp')
        part = 'Failed sign-ins (btmp)' if failed else 'Sign-ins and sign-outs (wtmp)'
        data = open(p.path(f), 'rb').read()
        if len(data) % UTMP.size:
            o.skip(part)
        for i in range(len(data) // UTMP.size):
            t, pid, line, _id, user, host, _t, _e, _sess, sec, _usec, *_rest = UTMP.unpack_from(data, i * UTMP.size)
            if t not in UT_TYPES:
                continue
            dec = lambda b: b.split(b'\0', 1)[0].decode('utf-8', 'replace')
            user, line, host = dec(user), dec(line), dec(host)
            action = ('Failed sign-in' if failed else UT_TYPES[t]) + (' ' + user if user else '') + (' on ' + line if line else '')
            o.add(part, unix_s(sec), 'Remote session' if host and not failed and t == 7 else ('Sign-in' if t in (6, 7, 8) else 'System'),
                  action, 'from %s' % host if host else '', user, host, ref='%s record %d' % (name, i + 1),
                  limit='binary log that is easy to alter; a sign-out record may be missing after a crash')


def audit(p, o):
    part = 'Audit log (sign-ins)'
    rx = re.compile(r'type=(USER_LOGIN|USER_AUTH|USER_START|ADD_USER|USER_CMD) msg=audit\((\d+)\.\d+:\d+\).*?acct="?([^"\s]+)"?.*?(?:addr=(\S+))?.*?res=(\w+)')
    for f in p.files('TC-LNX-LOG-0004'):
        for n, line in enumerate(lines(p, f), 1):
            m = rx.search(line)
            if not m:
                continue
            typ, sec, acct, addr, res = m.groups()
            addr = '' if addr in (None, '?') else addr.rstrip("'")
            o.add(part, unix_s(sec), 'Sign-in' if typ.startswith('USER_') else 'Account change', '%s %s (%s)' % (typ.replace('_', ' ').lower(), acct, res), line.strip()[:300], acct, addr,
                  ref='audit.log line %d' % n, limit='only what the audit rules recorded')


def packages(p, o, c):
    part = 'Software installed (apt, dpkg, dnf)'
    for f in p.files('TC-LNX-PKG-0001'):
        name = os.path.basename(f.get('Original', ''))
        if name.startswith('history.log'):
            block = {}
            for n, line in enumerate(list(lines(p, f)) + ['\n'], 1):
                line = line.rstrip('\n')
                if not line.strip():
                    if 'Start-Date' in block:
                        try:
                            local = datetime.datetime.strptime(re.sub(r'\s+', ' ', block['Start-Date']), '%Y-%m-%d %H:%M:%S')
                        except ValueError:
                            local = None
                        for verb in ('Install', 'Upgrade', 'Remove', 'Purge'):
                            if verb in block:
                                pk = re.sub(r'\(([^)]*)\)', lambda m: '(%s)' % m.group(1).split(',')[0], block[verb])
                                o.add(part, None, 'Program installed' if verb in ('Install', 'Upgrade') else 'Program removed', '%s: %s' % ('Installed' if verb == 'Install' else verb + 'd', pk[:200]),
                                      'apt: %s; requested by %s' % (block.get('Commandline', ''), block.get('Requested-By', 'not recorded')), block.get('Requested-By', '').split(' ')[0],
                                      ref='apt history.log entry ending line %d' % n, limit='an install is not proof the program ran; local time of the computer', local=local, zone=c.zone)
                    block = {}
                    continue
                k, _, v = line.partition(': ')
                block[k] = v
        elif name.startswith('dnf.rpm.log') or name.startswith('dnf.log'):
            for n, line in enumerate(lines(p, f), 1):
                m = re.match(r'^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)([+-]\d\d)(\d\d) \S+ (Installed|Upgraded|Erase|Removed): (\S+)', line)
                if m:
                    d = datetime.datetime.strptime(m.group(1), '%Y-%m-%dT%H:%M:%S') - datetime.timedelta(hours=int(m.group(2)[1:]), minutes=int(m.group(3))) * (1 if m.group(2)[0] == '+' else -1)
                    o.add(part, d, 'Program installed' if m.group(4) in ('Installed', 'Upgraded') else 'Program removed', '%s: %s' % (m.group(4), m.group(5)), 'dnf', ref='%s line %d' % (name, n),
                          limit='an install is not proof the program ran')
        # dpkg.log repeats what apt history records (with less context): kept in the package, not read twice


def startup(p, o):
    part = 'Startup items (cron, systemd, autostart, SSH keys)'
    for defn, label in (('TC-LNX-PER-0001', 'Scheduled job (cron)'), ('TC-LNX-PER-0002', 'systemd unit'), ('TC-LNX-PER-0003', 'Desktop autostart'), ('TC-LNX-PER-0004', 'SSH authorised keys')):
        for f in p.files(defn):
            orig = f.get('Original', '')
            try:
                text = open(p.path(f), encoding='utf-8', errors='replace').read(65536)
            except OSError:
                o.skip(part); continue
            if defn == 'TC-LNX-PER-0001':
                what = '; '.join(l.strip() for l in text.splitlines() if l.strip() and not l.lstrip().startswith('#') and not re.match(r'^\s*\w+=', l))[:250]
            elif defn == 'TC-LNX-PER-0002':
                what = '; '.join(l.strip() for l in text.splitlines() if l.startswith(('ExecStart', 'OnCalendar', 'OnBootSec', 'Description')))[:250]
            elif defn == 'TC-LNX-PER-0003':
                what = '; '.join(l.strip() for l in text.splitlines() if l.startswith(('Exec=', 'Name=')))[:250]
            else:
                keys = [l.split() for l in text.splitlines() if l.strip() and not l.startswith('#')]
                what = '%d key(s): %s' % (len(keys), ', '.join((k[-1] if len(k) > 2 else '(no comment)') for k in keys)[:200])
            t = (f.get('OriginalTimes') or {}).get('ModifiedUtc', '')
            try:
                when = datetime.datetime.strptime(t[:19], '%Y-%m-%d %H:%M:%S')
            except ValueError:
                when = None
            o.add(part, when, 'Startup item', '%s: %s' % (label, orig), what, p.user_of(f), ref=orig, limit='time = file last modified; configuration is not proof it ran')


def shell(p, o):
    part = 'Terminal commands (shell history)'
    for f in p.files('TC-LNX-USR-0001'):
        name = os.path.basename(f.get('Original', ''))
        stamp = None; n0 = 0
        for n, line in enumerate(lines(p, f), 1):
            line = line.rstrip('\n')
            if name == '.bash_history':
                m = re.match(r'^#(\d{9,11})$', line)
                if m:
                    stamp = unix_s(m.group(1)); continue
                if line.strip() and stamp is not None:
                    o.add(part, stamp, 'Command', 'Typed: %s' % line, 'bash (HISTTIMEFORMAT on)', p.user_of(f), ref='%s line %d' % (name, n), limit='written at exit; easily cleared')
                elif line.strip():
                    n0 += 1
                stamp = None
            elif name == '.zsh_history':
                m = re.match(r'^: (\d{9,11}):\d+;(.*)$', line)
                if m:
                    o.add(part, unix_s(m.group(1)), 'Command', 'Typed: %s' % m.group(2), 'zsh', p.user_of(f), ref='%s line %d' % (name, n), limit='written at exit; easily cleared')
                elif line.strip():
                    n0 += 1
        if n0:
            o.skip(part + ' (lines without times)', n0)


def desktop(p, o, c):
    part = 'Recent files and Trash'
    for f in p.files('TC-LNX-USR-0002'):
        orig = f.get('Original', '')
        text = open(p.path(f), encoding='utf-8', errors='replace').read(4 * 1024 * 1024)
        if orig.endswith('recently-used.xbel'):
            for m in re.finditer(r'<bookmark\s[^>]*href="([^"]+)"[^>]*?(?:visited="([^"]+)")?[^>]*>', text):
                href = m.group(1); v = m.group(2)
                if not v:
                    v = (re.search(r'modified="([^"]+)"', m.group(0)) or [None, None])[1]
                try:
                    t = datetime.datetime.strptime((v or '')[:19], '%Y-%m-%dT%H:%M:%S')
                except ValueError:
                    t = None
                o.add(part, t, 'Document', 'Opened (recent files): %s' % href.replace('file://', ''), 'recently-used.xbel', p.user_of(f), ref=orig + ' ' + href,
                      limit='desktop apps only; shows the file was opened through such an app, not what was done with it')
        elif orig.endswith('.trashinfo'):
            pm = re.search(r'^Path=(.*)$', text, re.M); dm = re.search(r'^DeletionDate=(\S+)$', text, re.M)
            try:
                local = datetime.datetime.strptime(dm.group(1)[:19], '%Y-%m-%dT%H:%M:%S') if dm else None
            except ValueError:
                local = None
            o.add(part, None, 'File deleted', 'Sent to Trash: %s' % (pm.group(1) if pm else os.path.basename(orig)), 'Trash info file', p.user_of(f), ref=orig,
                  limit='only what went through the desktop Trash; local time of the computer', local=local, zone=c.zone)


def linux_browsers(p, o):
    part = 'Browser history (Linux)'
    for f in p.files('TC-LNX-BRW-0001'):
        path = f['Path']
        try:
            if path.endswith('places.sqlite'):
                db = p.db(f)
                if {'moz_historyvisits', 'moz_places'} <= tcmac.tables(db):
                    for r in db.execute('SELECT v.visit_date AS t, p.url AS url, p.title AS title FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id LIMIT %d' % MAX_ROWS):
                        o.add(part, unix_s((r['t'] or 0) / 1e6), 'Browser', r['title'] or r['url'], r['url'], p.user_of(f), ref='Firefox places.sqlite')
                db.close()
            elif path.endswith('/History'):
                db = p.db(f)
                if {'visits', 'urls'} <= tcmac.tables(db):
                    for r in db.execute('SELECT v.visit_time AS t, u.url AS url, u.title AS title FROM visits v JOIN urls u ON u.id = v.url LIMIT %d' % MAX_ROWS):
                        t = tcmac.WEBKIT_EPOCH + datetime.timedelta(microseconds=int(r['t'])) if r['t'] else None
                        o.add(part, t, 'Browser', r['title'] or r['url'], r['url'], p.user_of(f), ref='Chrome History')
                db.close()
        except Exception:
            o.skip(part)


def main(argv):
    if len(argv) != 4 or argv[1] != 'read':
        raise SystemExit(__doc__)
    p = Pkg(argv[2], 'linux'); o = Out(argv[3]); c = Clock(p.m)
    try:
        auth_logs(p, o, c); journal(p, o, c); utmp(p, o); audit(p, o); packages(p, o, c); startup(p, o); shell(p, o); desktop(p, o, c); linux_browsers(p, o)
    finally:
        o.f.close(); p.close()
    print(json.dumps({'Ok': True, 'Parts': o.parts, 'NotUnderstood': o.unread, 'Computer': (p.m.get('Source') or {}).get('Device', ''), 'Zone': c.zone}))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
