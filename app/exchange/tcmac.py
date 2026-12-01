#!/usr/bin/env python3
"""traceCORE 7.5 - read a macOS exchange package (from tccollect) into timeline records. Python standard library only.

    python3 tcmac.py read <package folder> <out.jsonl>

Each output line is one record: Utc ('yyyy-MM-dd HH:MM:SS' UTC), Kind, Action, Detail, Account, Address, Ref, Part,
Precision, Limit. The last line printed to stdout is a JSON summary: records per part and lines not understood.
The package is never changed: databases are copied (with their write-ahead files) to a temporary folder and opened
there read-only. Nothing in the package is run. Every record carries the limit of its source, e.g. a quarantine record
is not proof the file was opened.
"""
import datetime, json, os, plistlib, re, shutil, sqlite3, sys, tempfile

MAC_EPOCH = datetime.datetime(2001, 1, 1)
UNIX_EPOCH = datetime.datetime(1970, 1, 1)
WEBKIT_EPOCH = datetime.datetime(1601, 1, 1)
MAX_ROWS = 200000


def fmt(d):
    return d.strftime('%Y-%m-%d %H:%M:%S') if d else ''


def mac_abs(v):
    try:
        v = float(v)
        if v > 1e11:          # some versions store nanoseconds
            v = v / 1e9
        return MAC_EPOCH + datetime.timedelta(seconds=v) if 0 < v < 4e9 else None
    except (TypeError, ValueError, OverflowError):
        return None


def unix_s(v):
    try:
        v = float(v)
        return UNIX_EPOCH + datetime.timedelta(seconds=v) if 0 < v < 4.1e9 else None
    except (TypeError, ValueError, OverflowError):
        return None


class Out:
    def __init__(self, path):
        self.f = open(path, 'w', encoding='utf-8', newline='\n'); self.parts = {}; self.unread = {}

    def add(self, part, utc, kind, action, detail='', account='', address='', ref='', precision='second', limit='', local=None, zone=''):
        """utc: a UTC time; or local + zone (IANA name) for a time written without its offset (converted by the caller)."""
        if utc is None and local is None:
            self.unread[part] = self.unread.get(part, 0) + 1; return
        r = {'Utc': fmt(utc), 'Local': fmt(local) if utc is None else '', 'Zone': zone if utc is None else '', 'Kind': kind, 'Action': action[:300], 'Detail': detail[:600], 'Account': account, 'Address': address,
             'Ref': ref, 'Part': part, 'Precision': precision, 'Limit': limit}
        self.f.write(json.dumps(r, ensure_ascii=False) + '\n'); self.parts[part] = self.parts.get(part, 0) + 1

    def skip(self, part, n=1):
        self.unread[part] = self.unread.get(part, 0) + n


class Pkg:
    def __init__(self, root, platform='macos'):
        # macOS /var and /tmp may alias /private/var and /private/tmp. Compare
        # canonical roots and files, retaining the containment check for links.
        self.root = os.path.realpath(root)
        with open(os.path.join(self.root, 'manifest.json'), encoding='utf-8') as f:
            self.m = json.load(f)
        if self.m.get('Format') != 'traceCORE exchange package' or (self.m.get('Source') or {}).get('Os') != platform:
            raise SystemExit('not a %s exchange package' % platform)
        self.tmp = tempfile.mkdtemp(prefix='tcmac-')

    def files(self, defn):
        return [f for f in self.m.get('Files', []) if f.get('Definition') == defn]

    def path(self, f):
        p = os.path.join(self.root, *f['Path'].split('/'))
        if not os.path.realpath(p).startswith(self.root + os.sep):
            raise SystemExit('refused: a listed file is outside the package')
        return p

    def db(self, f):
        """Copy a database and its -wal/-shm/-journal beside it into a temporary folder, open it read-only there."""
        src = self.path(f); d = tempfile.mkdtemp(dir=self.tmp); dst = os.path.join(d, 'db.sqlite')
        shutil.copyfile(src, dst)
        for suf in ('-wal', '-journal'):
            if os.path.exists(src + suf):
                shutil.copyfile(src + suf, dst + suf)
        c = sqlite3.connect('file:%s?mode=ro' % dst.replace('?', '%3f'), uri=True)
        c.row_factory = sqlite3.Row
        return c

    def user_of(self, f):
        u = f.get('User') or ''
        if not u:
            m = re.match(r'^/(?:Users|home)/([^/]+)/', f.get('Original', ''))
            u = m.group(1) if m else ''
        return u

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def tables(c):
    return {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def cols(c, t):
    return {r[1] for r in c.execute('PRAGMA table_info(%s)' % t)}


# ---------------------------------------------------------------- sources
def install_log(p, o):
    part = 'Software installed (install.log)'
    rx = re.compile(r'^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)([+-]\d\d)(\d\d)? (\S+) (\S+?)\[\d+\]: PackageKit: Installed "(.*)" \((.*)\)\s*$')
    for f in p.files('TC-MAC-SYS-0001'):
        with open(p.path(f), encoding='utf-8', errors='replace') as fh:
            for n, line in enumerate(fh, 1):
                m = rx.match(line)
                if not m:
                    continue
                local = datetime.datetime.strptime(m.group(1), '%Y-%m-%d %H:%M:%S')
                off = datetime.timedelta(hours=int(m.group(2)), minutes=int(m.group(3) or 0) * (1 if m.group(2)[0] == '+' else -1))
                o.add(part, local - off, 'Program installed', 'Installed: %s %s' % (m.group(6), m.group(7)), 'by %s; time from the log with its UTC offset' % m.group(5),
                      ref='install.log line %d' % n, limit='an install is not proof the program ran')


def receipts(p, o):
    part = 'Package receipts'
    for f in p.files('TC-MAC-SYS-0003'):
        if not f['Path'].endswith('.plist'):
            continue
        try:
            with open(p.path(f), 'rb') as fh:
                d = plistlib.load(fh)
        except Exception:
            o.skip(part); continue
        t = d.get('InstallDate')
        if isinstance(t, str):
            try:
                t = datetime.datetime.strptime(t.rstrip('Z'), '%Y-%m-%dT%H:%M:%S')
            except ValueError:
                t = None
        o.add(part, t if isinstance(t, datetime.datetime) else None, 'Program installed', 'Package receipt: %s %s' % (d.get('PackageIdentifier', ''), d.get('PackageVersion', '')),
              f.get('Original', ''), ref=f.get('Original', ''), limit='receipts can be removed; apps copied by dragging leave none')


def launch_items(p, o):
    part = 'Launch agents and daemons'
    for f in p.files('TC-MAC-PER-0001'):
        if not f['Path'].endswith('.plist'):
            continue
        try:
            with open(p.path(f), 'rb') as fh:
                d = plistlib.load(fh)
        except Exception:
            o.skip(part); continue
        if not isinstance(d, dict):
            o.skip(part); continue
        prog = d.get('Program') or ' '.join(str(x) for x in (d.get('ProgramArguments') or []))
        t = (f.get('OriginalTimes') or {}).get('ModifiedUtc', '')
        when = None
        try:
            when = datetime.datetime.strptime(t[:19], '%Y-%m-%d %H:%M:%S')
        except ValueError:
            pass
        kind = 'daemon (all users, at start-up)' if '/LaunchDaemons/' in f.get('Original', '') else 'agent (at login)'
        o.add(part, when, 'Startup item', 'Launch %s: %s' % (kind, d.get('Label', os.path.basename(f.get('Original', '')))), 'runs: %s%s' % (prog, '; at load' if d.get('RunAtLoad') else ''),
              account=p.user_of(f), ref=f.get('Original', ''), limit='time = file last modified, not when it first ran; copied, never loaded')


def quarantine(p, o):
    part = 'Downloads (quarantine events)'
    for f in p.files('TC-MAC-DL-0001'):
        if not f['Path'].endswith('QuarantineEventsV2'):
            continue
        try:
            c = p.db(f)
            if 'LSQuarantineEvent' not in tables(c):
                o.skip(part); continue
            for r in c.execute('SELECT * FROM LSQuarantineEvent LIMIT %d' % MAX_ROWS):
                url = r['LSQuarantineDataURLString'] or ''
                o.add(part, mac_abs(r['LSQuarantineTimeStamp']), 'Download', 'Downloaded by %s: %s' % (r['LSQuarantineAgentName'] or 'an app', url),
                      'from page %s' % (r['LSQuarantineOriginURLString'] or 'not recorded'), account=p.user_of(f), address=url,
                      ref='QuarantineEventsV2 %s' % r['LSQuarantineEventIdentifier'], limit='a quarantine record is not proof the file was opened or run')
            c.close()
        except sqlite3.DatabaseError as e:
            o.skip(part); sys.stderr.write('quarantine: %s\n' % e)


def browsers(p, o):
    part = 'Browser history (macOS)'
    for f in p.files('TC-MAC-BRW-0001'):
        if not f['Path'].endswith('History.db'):
            continue
        try:
            c = p.db(f)
            if {'history_visits', 'history_items'} <= tables(c):
                for r in c.execute('SELECT v.visit_time AS t, i.url AS url, v.title AS title FROM history_visits v JOIN history_items i ON i.id = v.history_item LIMIT %d' % MAX_ROWS):
                    o.add(part, mac_abs(r['t']), 'Browser', r['title'] or r['url'], r['url'], account=p.user_of(f), ref='Safari History.db', limit='history may sync from other devices on the same Apple Account')
            else:
                o.skip(part)
            c.close()
        except sqlite3.DatabaseError:
            o.skip(part)
    for f in p.files('TC-MAC-BRW-0002'):
        if not f['Path'].endswith('/History'):
            continue
        try:
            c = p.db(f)
            if {'visits', 'urls'} <= tables(c):
                for r in c.execute('SELECT v.visit_time AS t, u.url AS url, u.title AS title FROM visits v JOIN urls u ON u.id = v.url LIMIT %d' % MAX_ROWS):
                    t = WEBKIT_EPOCH + datetime.timedelta(microseconds=int(r['t'])) if r['t'] else None
                    o.add(part, t, 'Browser', r['title'] or r['url'], r['url'], account=p.user_of(f), ref='Chrome History', limit='history may sync from other devices signed in to the same Google account')
            else:
                o.skip(part)
            c.close()
        except sqlite3.DatabaseError:
            o.skip(part)
    for f in p.files('TC-MAC-BRW-0003'):
        if not f['Path'].endswith('places.sqlite'):
            continue
        try:
            c = p.db(f)
            if {'moz_historyvisits', 'moz_places'} <= tables(c):
                for r in c.execute('SELECT v.visit_date AS t, p.url AS url, p.title AS title FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id LIMIT %d' % MAX_ROWS):
                    o.add(part, unix_s((r['t'] or 0) / 1e6), 'Browser', r['title'] or r['url'], r['url'], account=p.user_of(f), ref='Firefox places.sqlite', limit='')
            else:
                o.skip(part)
            c.close()
        except sqlite3.DatabaseError:
            o.skip(part)


def tcc(p, o):
    part = 'Privacy permissions (TCC)'
    names = {'kTCCServiceScreenCapture': 'screen recording', 'kTCCServiceAccessibility': 'accessibility (control the Mac)', 'kTCCServiceSystemPolicyAllFiles': 'Full Disk Access',
             'kTCCServicePostEvent': 'send keystrokes', 'kTCCServiceListenEvent': 'input monitoring', 'kTCCServiceCamera': 'camera', 'kTCCServiceMicrophone': 'microphone'}
    for f in p.files('TC-MAC-TCC-0001'):
        if not f['Path'].endswith('TCC.db'):
            continue
        try:
            c = p.db(f)
            if 'access' not in tables(c):
                o.skip(part); continue
            have = cols(c, 'access')
            if 'last_modified' not in have:
                o.skip(part); continue
            allowed = 'auth_value' if 'auth_value' in have else ('allowed' if 'allowed' in have else None)
            for r in c.execute('SELECT * FROM access LIMIT %d' % MAX_ROWS):
                svc = r['service']; ok = (r[allowed] in (2, 1)) if allowed == 'auth_value' else bool(r[allowed]) if allowed else None
                o.add(part, unix_s(r['last_modified']), 'Permission', '%s %s %s' % (r['client'], 'allowed' if ok else ('refused' if ok is False else 'set for'), names.get(svc, svc)),
                      'TCC %s database' % ('system' if f.get('Original', '').startswith('/Library') else 'user'), account=p.user_of(f), ref=f.get('Original', ''),
                      limit='time = when the setting last changed; MDM-granted permissions are kept elsewhere')
            c.close()
        except sqlite3.DatabaseError:
            o.skip(part)


def zsh(p, o):
    part = 'Terminal commands (zsh history)'
    rx = re.compile(r'^: (\d{9,11}):\d+;(.*)$')
    for f in p.files('TC-MAC-USR-0001'):
        if not f['Path'].endswith('.zsh_history'):
            continue
        with open(p.path(f), encoding='utf-8', errors='replace') as fh:
            for n, line in enumerate(fh, 1):
                m = rx.match(line.rstrip('\n'))
                if m:
                    o.add(part, unix_s(m.group(1)), 'Command', 'Typed: %s' % m.group(2), '', account=p.user_of(f), ref='.zsh_history line %d' % n,
                          limit='only commands typed with extended history on; written when the window closes; easily cleared')
                elif line.strip():
                    o.skip(part)


ULOG = [
    (re.compile(r'Accepted (\S+) for (\S+) from (\S+) port'), 'Remote session', lambda m: ('SSH sign-in accepted (%s)' % m.group(1), m.group(2), m.group(3))),
    (re.compile(r'Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port'), 'Remote session', lambda m: ('SSH sign-in failed (%s)' % m.group(1), m.group(2), m.group(3))),
    (re.compile(r'Authentication: (SUCCEEDED|FAILED) :: User Name: (.+?) :: Viewer Address: (\S+)'), 'Remote session', lambda m: ('Screen sharing sign-in %s' % m.group(1).lower(), m.group(2), m.group(3))),
    (re.compile(r'^\s*(\S+) : .*?COMMAND=(.*)$'), 'Admin command', lambda m: ('sudo: %s' % m.group(2), m.group(1), '')),
    (re.compile(r'com\.apple\.sessionagent\.screenIsUnlocked'), 'Sign-in', lambda m: ('Screen unlocked', '', '')),
    (re.compile(r'com\.apple\.sessionagent\.screenIsLocked'), 'Sign-in', lambda m: ('Screen locked', '', '')),
]


def unified_log(p, o):
    part = 'System log (sign-ins, SSH, screen sharing, sudo)'
    for f in p.files('TC-MAC-LOG-0001'):
        with open(p.path(f), encoding='utf-8', errors='replace') as fh:
            for n, line in enumerate(fh, 1):
                if not line.strip():
                    continue
                try:
                    e = json.loads(line)
                except ValueError:
                    o.skip(part); continue
                if not isinstance(e, dict):
                    o.skip(part); continue
                msg = str(e.get('eventMessage', '')); ts = str(e.get('timestamp', ''))
                m2 = re.match(r'^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)(\.\d+)?([+-])(\d\d):?(\d\d)$', ts)
                when = None
                if m2:
                    when = datetime.datetime.strptime(m2.group(1), '%Y-%m-%d %H:%M:%S') - (1 if m2.group(3) == '+' else -1) * datetime.timedelta(hours=int(m2.group(4)), minutes=int(m2.group(5)))
                for rx, kind, fn in ULOG:
                    m = rx.search(msg)
                    if m:
                        action, acct, addr = fn(m)
                        o.add(part, when, kind, action, '%s: %s' % (e.get('process', ''), msg), account=acct, address=addr, ref='unified log line %d' % n, precision='second',
                              limit='filtered export; entries age out in days to weeks; macOS may redact private details')
                        break
                else:
                    o.skip(part)


def main(argv):
    if len(argv) != 4 or argv[1] != 'read':
        raise SystemExit(__doc__)
    p = Pkg(argv[2]); o = Out(argv[3])
    try:
        for fn in (install_log, receipts, launch_items, quarantine, browsers, tcc, zsh, unified_log):
            fn(p, o)
    finally:
        o.f.close(); p.close()
    print(json.dumps({'Ok': True, 'Parts': o.parts, 'NotUnderstood': o.unread, 'Computer': (p.m.get('Source') or {}).get('Device', '')}))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
