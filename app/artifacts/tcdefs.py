#!/usr/bin/env python3
"""traceCORE artifact definitions: validate, build, verify and search the registry (Python standard library only).

    tcdefs.py validate <definitions.json | folder> ...     check definitions; exit 1 and list every problem
    tcdefs.py build <src folder> <out pack.json> <version>   validate, then write one pack with its own SHA-256
    tcdefs.py verify <pack.json>                             check the pack's content hash and every definition
    tcdefs.py info <pack.json>                               version, hash, counts by platform and validation status
    tcdefs.py search <pack.json> [--platform p] [--text t] [--status s] [--question q]

A definition describes WHERE evidence is and HOW traceCORE may read it. It is data, never code: the validator
refuses anything that could run on the examined computer (commands, scripts, shell text), unsafe paths and unknown
parsers. The pack is shipped in the release and as a part of the signed update manifest (update.json + Ed25519).
"""
import hashlib, json, os, re, sys

FORMAT = 1
PLATFORMS = ('windows', 'macos', 'linux')
SOURCE_TYPES = ('file', 'directory', 'registry_key', 'registry_value', 'event_log', 'ese', 'sqlite', 'plist', 'journal',
                'wmi_query', 'live_state', 'cloud_api', 'export')
ADAPTERS = ('file_copy', 'consistent_file_set', 'directory_listing', 'registry_hive', 'event_log_copy', 'raw_ntfs',
            'wmi_query', 'live_response', 'native_log_export', 'cloud_api', 'examiner_export')
# Parsers that exist in traceCORE (own code or a bundled tool). A definition may also have no parser (null): it is
# then collected and kept, not interpreted.
PARSERS = ('prefetch', 'srum', 'amcache', 'mft', 'usn', 'evtx', 'browser_history', 'registry_values', 'task_xml',
           'remote_tool_logs', 'outlook_teams', 'deleted_files', 'security_products', 'live_response', 'm365_graph',
           'evidence_import', 'tool_output_import', 'usb_devices', 'network_list', 'wlan_profiles', 'rdp_client')
STATUSES = ('proposed', 'fixture-tested', 'lab-validated', 'deprecated')
SENSITIVITY = ('normal', 'restricted', 'private-content', 'secret')
VOLATILITY = ('persistent', 'rotating', 'volatile')
PRIVILEGE = ('user', 'admin', 'root', 'none')
CATEGORIES = ('execution', 'user-activity', 'filesystem', 'registry', 'events', 'devices', 'network', 'browser',
              'email-messaging', 'remote-access', 'persistence', 'accounts', 'security-software', 'system',
              'cloud', 'packages', 'shell', 'logs', 'documents', 'services')
PROFILES = ('triage', 'bec', 'wire-fraud', 'insider', 'ip-loss', 'ransomware', 'account-takeover', 'remote-access',
            'document-manipulation', 'evidence-destruction', 'misconduct', 'insurance')
QUESTIONS = ('who-accessed', 'remote-control', 'document-activity', 'external-storage', 'cloud-sign-ins', 'forwarding-changes',
             'exposure', 'incident-awareness', 'evidence-destruction', 'corroboration')
WIN_VARS = ('%SystemRoot%', '%SystemDrive%', '%WinDir%', '%ProgramData%', '%ProgramFiles%', '%ProgramFiles(x86)%',
            '%AllUsersProfile%', '%UserProfile%', '%AppData%', '%LocalAppData%', '%Temp%')
UNIX_VARS = ('{home}', '{user}', '{uid}')
REG_ROOTS = ('HKEY_LOCAL_MACHINE\\', 'HKEY_USERS\\', 'HKEY_CURRENT_USER\\', 'HKEY_CLASSES_ROOT\\', 'HKLM\\', 'HKU\\')
FORBIDDEN_KEYS = {'cmd', 'command', 'commands', 'exec', 'execute', 'run', 'script', 'shell', 'args', 'arguments',
                  'powershell', 'bash', 'eval', 'program', 'binary', 'download', 'url_fetch'}
REQUIRED = ('id', 'version', 'name', 'platform', 'source_type', 'selectors', 'adapter', 'parser', 'privilege',
            'sensitivity', 'volatility', 'categories', 'establishes', 'limitations', 'validation', 'origin', 'license')
ID_RX = re.compile(r'^TC-(WIN|MAC|LNX)-[A-Z]{2,5}-\d{4}$')
VER_RX = re.compile(r'^\d+\.\d+\.\d+$')


def _forbidden(obj, where, out):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in FORBIDDEN_KEYS: out.append('%s: "%s" is not allowed (definitions are data, not commands)' % (where, k))
            _forbidden(v, where, out)
    elif isinstance(obj, list):
        for v in obj: _forbidden(v, where, out)


def _path_problem(path, platform):
    if not isinstance(path, str) or not path.strip(): return 'empty path'
    if '\x00' in path or any(ord(c) < 32 for c in path): return 'control character in path'
    if len(path) > 400: return 'path too long'
    p = path.replace('\\', '/')
    if any(seg == '..' for seg in p.split('/')): return '".." is not allowed'
    if re.search(r'[`$;|&<>]', p.replace('%', '')) and not re.search(r'\$(MFT|Extend|UsnJrnl|J|LogFile|Secure|Recycle\.Bin|I30|STANDARD_INFORMATION|FILE_NAME|Boot)', p):
        return 'shell metacharacter in path'
    if platform == 'windows':
        if re.match(r'^[A-Za-z]:', p) or p.startswith('//'): return 'fixed drive letters and network paths are not allowed; use %SystemDrive% or %SystemRoot%'
        if not p.startswith('%'): return 'a Windows path must start with a path variable such as %SystemRoot%'
        var = p.split('/', 1)[0]
        if var not in WIN_VARS: return 'unknown path variable ' + var
    else:
        if not (p.startswith('/') or p.startswith('{home}')): return 'a macOS or Linux path must start with / or {home}'
        for v in re.findall(r'\{[a-z]+\}', p):
            if v not in UNIX_VARS: return 'unknown path variable ' + v
    return ''


def check(d, seen=None):
    """Returns the problems with one definition (an empty list when it is valid)."""
    out = []
    w = d.get('id', '(no id)') if isinstance(d, dict) else '(not an object)'
    if not isinstance(d, dict): return [w + ': a definition must be a JSON object']
    _forbidden(d, w, out)
    for k in REQUIRED:
        if k not in d: out.append('%s: missing "%s"' % (w, k))
    if out: return out
    if not ID_RX.match(str(d['id'])): out.append('%s: id must look like TC-WIN-EXE-0001' % w)
    if seen is not None:
        if d['id'] in seen: out.append('%s: duplicate id' % w)
        seen.add(d['id'])
    if not VER_RX.match(str(d['version'])): out.append('%s: version must be semantic (1.0.0)' % w)
    pf = d['platform']
    if pf not in PLATFORMS: out.append('%s: platform must be one of %s' % (w, ', '.join(PLATFORMS)))
    elif d['id'][3:6] != {'windows': 'WIN', 'macos': 'MAC', 'linux': 'LNX'}[pf]: out.append('%s: id does not match the platform' % w)
    for k, allowed in (('source_type', SOURCE_TYPES), ('adapter', ADAPTERS), ('privilege', PRIVILEGE), ('sensitivity', SENSITIVITY),
                       ('volatility', VOLATILITY), ('validation', STATUSES)):
        if d[k] not in allowed: out.append('%s: %s "%s" is not one of %s' % (w, k, d[k], ', '.join(allowed)))
    if d['parser'] is not None:
        if not isinstance(d['parser'], dict) or d['parser'].get('id') not in PARSERS: out.append('%s: unknown parser %r' % (w, d['parser']))
        elif not VER_RX.match(str(d['parser'].get('version', ''))): out.append('%s: parser version must be semantic' % w)
    for k, allowed in (('categories', CATEGORIES), ('profiles', PROFILES), ('questions', QUESTIONS)):
        v = d.get(k, [])
        if not isinstance(v, list) or (k == 'categories' and not v): out.append('%s: %s must be a list%s' % (w, k, ' with at least one item' if k == 'categories' else '')); continue
        for x in v:
            if x not in allowed: out.append('%s: unknown %s "%s"' % (w, k[:-1], x))
    sel = d['selectors']
    if not isinstance(sel, list) or not sel or len(sel) > 64: out.append('%s: selectors must be a list of 1 to 64 items' % w); sel = []
    for s in sel:
        if not isinstance(s, dict): out.append('%s: each selector must be an object' % w); continue
        st = d['source_type']
        if st in ('file', 'directory', 'ese', 'sqlite', 'plist', 'journal'):
            pr = _path_problem(s.get('path'), pf)
            if pr: out.append('%s: %s (%s)' % (w, pr, s.get('path')))
            for sp in s.get('supporting', []):
                pr = _path_problem(sp, pf)
                if pr: out.append('%s: supporting file: %s (%s)' % (w, pr, sp))
        elif st in ('registry_key', 'registry_value'):
            k = s.get('key', '')
            if pf != 'windows' or not isinstance(k, str) or not k.upper().startswith(tuple(r.upper() for r in REG_ROOTS)) or '..' in k.split('\\'):
                out.append('%s: registry key must start with HKEY_... and stay inside it (%s)' % (w, k))
        elif st == 'event_log':
            if not isinstance(s.get('channel'), str) or not s['channel'].strip(): out.append('%s: event_log needs a channel' % w)
            ids = s.get('event_ids', [])
            if not isinstance(ids, list) or any(not isinstance(i, int) or i < 0 or i > 65535 for i in ids): out.append('%s: event ids must be 0 to 65535' % w)
        elif st == 'wmi_query':
            q = s.get('query', '')
            if not isinstance(q, str) or not re.match(r'^\s*SELECT\s', q, re.I) or re.search(r';|\b(CREATE|DELETE|INVOKE|EXEC|CALL)\b', q, re.I):
                out.append('%s: a WMI selector may only be a single SELECT query' % w)
        elif st in ('live_state', 'cloud_api', 'export'):
            if not isinstance(s.get('what'), str) or not s['what'].strip(): out.append('%s: %s needs "what" (a description, never a command)' % (w, st))
    for k in ('establishes', 'limitations'):
        if not isinstance(d[k], str) or len(d[k].strip()) < 10: out.append('%s: %s must say something (at least 10 characters)' % (w, k))
    if d['validation'] in ('fixture-tested', 'lab-validated') and not d.get('fixtures'):
        out.append('%s: %s needs the fixtures or lab records that support it' % (w, d['validation']))
    if d['sensitivity'] == 'secret' and d.get('default_collect', False):
        out.append('%s: secret sources are never collected by default' % w)
    for u in d.get('citations', []):
        if not isinstance(u, str) or not re.match(r'^https://', u): out.append('%s: citations must be https links' % w)
    return out


def load_src(paths):
    defs = []
    for p in paths:
        files = [p] if os.path.isfile(p) else [os.path.join(r, f) for r, _, fs in os.walk(p) for f in sorted(fs) if f.endswith('.json')]
        for f in sorted(files):
            j = json.load(open(f, encoding='utf-8'))
            if os.path.isdir(p) and not (isinstance(j, dict) and 'definitions' in j): continue   # ids.json, reports, SOURCES.json
            items = j.get('definitions', j) if isinstance(j, dict) else j
            if not isinstance(items, list): raise SystemExit(f + ': expected a list of definitions')
            defs.extend(items)
    return defs


def validate(defs):
    seen, probs = set(), []
    for d in defs: probs.extend(check(d, seen))
    return probs


def content_hash(defs):
    return hashlib.sha256(json.dumps(defs, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')).hexdigest()


def summary(defs):
    by = {}
    for d in defs:
        k = by.setdefault(d['platform'], {})
        k[d['validation']] = k.get(d['validation'], 0) + 1
    return by


def build(src, out, version, sources_meta=None):
    defs = load_src([src])
    probs = validate(defs)
    if probs: return probs
    defs.sort(key=lambda d: d['id'])
    meta = []
    mp = os.path.join(src, 'SOURCES.json')
    if os.path.exists(mp): meta = json.load(open(mp, encoding='utf-8'))
    pack = {'Kind': 'traceCORE artifact definitions', 'Format': FORMAT, 'Version': version, 'Count': len(defs),
            'ContentSha256': content_hash(defs), 'Summary': summary(defs), 'Sources': meta, 'Definitions': defs}
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open(out, 'w', encoding='utf-8', newline='\n') as f: json.dump(pack, f, ensure_ascii=False, indent=0, sort_keys=False)
    return []


def read_pack(path):
    p = json.load(open(path, encoding='utf-8'))
    if p.get('Kind') != 'traceCORE artifact definitions' or p.get('Format') != FORMAT: raise ValueError('not a traceCORE artifact definitions pack (format %s)' % FORMAT)
    return p


def verify(path):
    p = read_pack(path)
    probs = validate(p['Definitions'])
    if content_hash(p['Definitions']) != p.get('ContentSha256'): probs.insert(0, 'content hash does not match: the pack was changed after it was built')
    if p.get('Count') != len(p['Definitions']): probs.insert(0, 'count does not match')
    return p, probs


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    return h.hexdigest()


def search(p, platform=None, text=None, status=None, question=None):
    t = (text or '').lower()
    for d in p['Definitions']:
        if platform and d['platform'] != platform: continue
        if status and d['validation'] != status: continue
        if question and question not in d.get('questions', []): continue
        if t and t not in (d['name'] + ' ' + d['id'] + ' ' + ' '.join(d['categories']) + ' ' + json.dumps(d['selectors'])).lower(): continue
        yield d


def main(argv):
    if len(argv) < 2: raise SystemExit(__doc__)
    cmd = argv[1]
    if cmd == 'validate':
        defs = load_src(argv[2:]); probs = validate(defs)
        for x in probs: print(x)
        print('%d definitions, %d problem(s)' % (len(defs), len(probs))); return 1 if probs else 0
    if cmd == 'build':
        probs = build(argv[2], argv[3], argv[4])
        for x in probs: print(x)
        if probs: print('not built: %d problem(s)' % len(probs)); return 1
        p = read_pack(argv[3]); print('built %s: %d definitions, content %s' % (argv[3], p['Count'], p['ContentSha256'][:16])); return 0
    if cmd == 'verify':
        try: p, probs = verify(argv[2])
        except (ValueError, KeyError, json.JSONDecodeError) as e: print('not a valid pack: %s' % e); return 1
        for x in probs: print(x)
        print(json.dumps({'Ok': not probs, 'Version': p.get('Version'), 'Count': p.get('Count'), 'ContentSha256': p.get('ContentSha256'), 'FileSha256': file_sha256(argv[2]), 'Problems': len(probs)}))
        return 1 if probs else 0
    if cmd == 'info':
        p = read_pack(argv[2])
        print(json.dumps({'Version': p['Version'], 'Count': p['Count'], 'ContentSha256': p['ContentSha256'], 'FileSha256': file_sha256(argv[2]), 'Summary': p['Summary'], 'Sources': p.get('Sources', [])}, indent=1)); return 0
    if cmd == 'search':
        a = argv[3:]; opt = {}
        while a:
            k = a.pop(0)
            if k in ('--platform', '--text', '--status', '--question') and a: opt[k[2:]] = a.pop(0)
        for d in search(read_pack(argv[2]), **opt): print('%s  %-8s %-14s %s' % (d['id'], d['platform'], d['validation'], d['name']))
        return 0
    raise SystemExit(__doc__)


if __name__ == '__main__':
    sys.exit(main(sys.argv))
