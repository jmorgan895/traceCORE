#!/usr/bin/env python3
"""Maps ForensicArtifacts definitions (https://github.com/ForensicArtifacts/artifacts, Apache-2.0) into traceCORE's
artifact registry, as 'proposed' locations. Developer tool: needs PyYAML; the output is plain JSON that the release
build and CI validate without PyYAML.

    python3 import_forensicartifacts.py <artifacts checkout> <commit> <out folder>

Stable IDs: names keep the ID they were given before (ids.json in the out folder); new names get the next number.
Skipped and why: artifact groups (lists of other definitions), COMMAND sources (definitions never run programs),
server products outside traceCORE's scope, sources with variables that cannot be mapped, and every definition that
traceCORE's own definitions already cover (native/*.json "forensicartifacts").
"""
import glob, json, os, re, sys
import yaml

OUT_OF_SCOPE = {'esxi.yaml', 'kubernetes.yaml', 'hadoop.yaml', 'tomcat.yaml', 'java.yaml', 'database_servers.yaml', 'ics.yaml',
                'kaspersky_careto.yaml', 'legacy.yaml', 'triage.yaml', 'installed_modules.yaml', 'installed_module_paths.yaml', 'linux_proc.yaml'}
OS = {'Windows': 'windows', 'Darwin': 'macos', 'Linux': 'linux'}
WIN = [('%%environ_systemroot%%', '%SystemRoot%'), ('%%environ_windir%%', '%WinDir%'), ('%%environ_programdata%%', '%ProgramData%'),
       ('%%environ_allusersappdata%%', '%ProgramData%'), ('%%environ_allusersprofile%%', '%AllUsersProfile%'), ('%%environ_systemdrive%%', '%SystemDrive%'),
       ('%%environ_programfilesx86%%', '%ProgramFiles(x86)%'), ('%%environ_programfiles%%', '%ProgramFiles%'), ('%%users.homedir%%', '%UserProfile%'),
       ('%%users.userprofile%%', '%UserProfile%'), ('%%users.appdata%%', '%AppData%'), ('%%users.localappdata%%', '%LocalAppData%'), ('%%users.temp%%', '%Temp%')]
UNIX = [('%%users.homedir%%', '{home}'), ('%%users.username%%', '{user}')]
SECRET = re.compile(r'(password|credential|keychain|\bshadow\b|cookie|login ?data|logins\.json|\btokens?\b|private ?key|id_rsa|id_ed25519|ntds|\blsa\b|dpapi|wallet|key4\.db|key3\.db|kwallet|keyring|\.pem\b|\bvault\b)', re.I)
PRIVATE = re.compile(r'(mail|message|imessage|chat|sms|skype|whatsapp|telegram|signal|teams|slack|outlook|thunderbird|notes|calendar|contacts|address ?book)', re.I)
RESTRICTED = re.compile(r'(history|recent|bash|zsh|shell|clipboard|knowledgec|biome|quarantine|tcc|downloads|search)', re.I)
CAT_RULES = [
    ('browser', r'browser|chrome|chromium|firefox|safari|edge|opera|brave|webcache|internet explorer|history\.db|places'),
    ('email-messaging', r'mail|message|chat|skype|teams|slack|outlook|thunderbird|imessage|whatsapp|telegram|signal'),
    ('remote-access', r'teamviewer|anydesk|vnc|ssh|rdp|terminal ?server|screenconnect|splashtop|logmein|remote'),
    ('persistence', r'launch(agent|daemon)|autorun|startup|run ?key|cron|systemd|service|scheduled|task|login ?item|init\.d|rc\.local|xdg.?autostart'),
    ('execution', r'prefetch|amcache|shimcache|appcompat|bam|userassist|execution|knowledgec|launch ?services'),
    ('accounts', r'user ?account|passwd|group|sam\b|login|logon|wtmp|btmp|lastlog|sudo|accounts|directory ?services'),
    ('logs', r'log\b|logs|syslog|journal|audit|evtx|event|asl|unified'),
    ('network', r'network|wifi|wlan|wireless|airport|dns|hosts|firewall|interface|proxy|dhcp|arp|vpn|netlog'),
    ('devices', r'usb|device|bluetooth|mounted|setupapi|disk'),
    ('packages', r'\binstall(ed|er|ation|s)?\b|package|\bapt\b|dpkg|\byum\b|\bdnf\b|\brpm\b|receipt'),
    ('shell', r'bash|zsh|\bshell\b|powershell|\bfish\b|command history'),
    ('security-software', r'antivirus|defender|malware|quarantine|security|xprotect|gatekeeper|mrt|tcc'),
    ('filesystem', r'mft|usn|fsevents|trash|recycle|volume|spotlight|thumbcache|thumbnail|file ?system|lnk|jump'),
    ('cloud', r'onedrive|dropbox|google ?drive|icloud|box|cloud'),
    ('user-activity', r'recent|mru|shellbag|jump|activities|timeline|clipboard|sharedfilelist|desktop|document'),
    ('registry', r'registry|hive|ntuser|usrclass'),
]
PROF_BY_CAT = {'browser': ['bec', 'account-takeover', 'insider'], 'email-messaging': ['bec', 'wire-fraud'], 'remote-access': ['remote-access', 'account-takeover'],
               'persistence': ['ransomware', 'remote-access'], 'execution': ['ransomware', 'remote-access'], 'accounts': ['account-takeover', 'insider'],
               'devices': ['ip-loss', 'insider'], 'filesystem': ['evidence-destruction', 'document-manipulation'], 'user-activity': ['insider', 'misconduct'],
               'cloud': ['ip-loss', 'account-takeover'], 'logs': ['triage'], 'security-software': ['ransomware']}
Q_BY_CAT = {'remote-access': ['remote-control'], 'devices': ['external-storage'], 'user-activity': ['document-activity'], 'filesystem': ['document-activity'],
            'accounts': ['who-accessed'], 'email-messaging': ['forwarding-changes'], 'cloud': ['cloud-sign-ins'], 'browser': ['cloud-sign-ins'],
            'security-software': ['incident-awareness']}
PREFIX = {'windows': 'WIN', 'macos': 'MAC', 'linux': 'LNX'}


def mapped_path(p, pf):
    for a, b in (WIN if pf == 'windows' else UNIX):
        p = p.replace(a, b)
    if '%%' in p: return None
    if pf == 'windows':
        p = p.replace('\\', '/')
        if re.match(r'^[A-Za-z]:', p) or p.lower().startswith('/efi/'): return None   # other partitions are not mapped
        if p.startswith('/'): p = '%SystemDrive%' + p
    return p


def categories(name, doc, paths):
    t = ' '.join([re.sub(r'([a-z])([A-Z])', r'\1 \2', name), doc or '', ' '.join(paths)]).lower()
    cats = [c for c, rx in CAT_RULES if re.search(rx, t)]
    return cats[:4] or ['system']


def main():
    root, commit, out = sys.argv[1], sys.argv[2], sys.argv[3]
    here = os.path.dirname(os.path.abspath(__file__))
    covered = set()
    for f in glob.glob(os.path.join(here, 'native', '*.json')):
        for d in json.load(open(f, encoding='utf-8'))['definitions']: covered.update(d.get('forensicartifacts', []))
    idf = os.path.join(out, 'ids.json'); ids = json.load(open(idf)) if os.path.exists(idf) else {}
    nxt = {k: max([int(v[-4:]) for kk, v in ids.items() if v.startswith('TC-%s-FA-' % k)] or [0]) for k in PREFIX.values()}
    defs, skipped = [], {}
    def skip(why, n): skipped.setdefault(why, []).append(n)
    for f in sorted(glob.glob(os.path.join(root, 'artifacts', 'data', '*.yaml'))):
        fn = os.path.basename(f)
        for a in yaml.safe_load_all(open(f, encoding='utf-8')):
            if not a: continue
            name = a['name']
            if fn in OUT_OF_SCOPE: skip('out of scope (%s)' % fn, name); continue
            if name in covered: skip('covered by a traceCORE definition', name); continue
            by_pf = {}
            for s in a.get('sources', []):
                oss = [OS[o] for o in (s.get('supported_os') or a.get('supported_os') or []) if o in OS]
                for pf in oss: by_pf.setdefault(pf, []).append(s)
            if not by_pf: skip('no supported Windows, macOS or Linux source', name); continue
            for pf, srcs in sorted(by_pf.items()):
                types = {s['type'] for s in srcs}
                if 'ARTIFACT_GROUP' in types: skip('artifact group', name); continue
                if 'COMMAND' in types: skip('command (definitions never run programs)', name); continue
                if len(types) > 1: skip('mixed source types', name); continue
                t = types.pop(); sel = []; bad = False
                for s in srcs:
                    at = s.get('attributes') or {}
                    if t in ('FILE', 'PATH'):
                        for p in at.get('paths', []):
                            mp = mapped_path(p, pf)
                            if mp is None:
                                if pf == 'windows' and p.replace('\\', '/').lower().startswith('/efi/'): continue
                                bad = True; break
                            sel.append({'path': mp})
                    elif t == 'REGISTRY_KEY':
                        sel += [{'key': k.replace('%%users.sid%%', '{sid}')} for k in at.get('keys', [])]
                    elif t == 'REGISTRY_VALUE':
                        sel += [{'key': kv['key'].replace('%%users.sid%%', '{sid}'), 'value': kv['value']} for kv in at.get('key_value_pairs', [])]
                    elif t == 'WMI':
                        q = at.get('query', '')
                        if '%%' in q: bad = True; break
                        sel.append({'query': q, 'namespace': (at.get('base_object') or 'winmgmts:root/cimv2').replace('winmgmts:', '').replace('\\', '/')})
                if bad or not sel: skip('variables traceCORE cannot map', name); continue
                if len(sel) > 64: sel = sel[:64]
                paths = [x.get('path') or x.get('key') or x.get('query', '') for x in sel]
                st = {'FILE': 'file', 'PATH': 'directory', 'REGISTRY_KEY': 'registry_key', 'REGISTRY_VALUE': 'registry_value', 'WMI': 'wmi_query'}[t]
                if st == 'file' and all(p.lower().endswith('.plist') for p in paths): st = 'plist'
                if st == 'file' and pf == 'linux' and all('/journal' in p for p in paths): st = 'journal'
                adapter = {'file': 'file_copy', 'plist': 'file_copy', 'journal': 'file_copy', 'directory': 'directory_listing', 'registry_key': 'registry_hive',
                           'registry_value': 'registry_hive', 'wmi_query': 'wmi_query'}[st]
                if st == 'file' and any(re.search(r'(\.db|\.sqlite|History|places|\.edb)$', p) for p in paths): adapter = 'consistent_file_set'
                doc = (a.get('doc') or '').strip()
                text = name + ' ' + doc + ' ' + ' '.join(paths)
                secret_text = re.sub(r'([a-z])([A-Z])', r'\1 \2', name) + ' ' + ' '.join(paths)
                sens = 'secret' if (SECRET.search(secret_text) and not re.search(r'shadow ?cop|provider|packages?|trusted ?keys', secret_text, re.I)) else ('private-content' if PRIVATE.search(name + ' ' + doc) else ('restricted' if RESTRICTED.search(text) else 'normal'))
                user_scope = any(x in p for p in paths for x in ('%UserProfile%', '%AppData%', '%LocalAppData%', '{home}', '{sid}', '%Temp%'))
                priv = 'user' if user_scope else ('admin' if pf == 'windows' else 'root')
                cats = categories(name, doc, paths)
                prof = sorted({p for c in cats for p in PROF_BY_CAT.get(c, [])})
                qs = sorted({q for c in cats for q in Q_BY_CAT.get(c, [])})
                vol = 'rotating' if re.search(r'log|journal|history|cache', text, re.I) else 'persistent'
                key = '%s|%s' % (pf, name)
                if key not in ids:
                    nxt[PREFIX[pf]] += 1; ids[key] = 'TC-%s-FA-%04d' % (PREFIX[pf], nxt[PREFIX[pf]])
                first = doc.split('\n')[0].strip().rstrip('.') or name
                defs.append({'id': ids[key], 'version': '1.0.0', 'name': first[:120], 'platform': pf, 'source_type': st, 'selectors': sel,
                             'adapter': adapter, 'parser': None, 'privilege': priv, 'sensitivity': sens, 'volatility': vol, 'categories': cats,
                             'profiles': prof, 'questions': qs,
                             'establishes': 'Where this source is kept (%s). A location only: traceCORE does not collect or interpret it unless a profile or the examiner asks for it.' % first[:160],
                             'limitations': 'A location from ForensicArtifacts, not validated by traceCORE: paths and formats vary by version, and the presence of a file or key is not proof of an action.' + (' Holds secrets: never collected by default.' if sens == 'secret' else (' Private content: opt-in only.' if sens == 'private-content' else '')),
                             'validation': 'proposed', 'fixtures': [], 'citations': [u for u in a.get('urls', []) if str(u).startswith('https://')][:6],
                             'origin': 'ForensicArtifacts:%s@%s' % (name, commit[:7]), 'license': 'Apache-2.0 (ForensicArtifacts project)',
                             'default_collect': False, 'aliases': a.get('aliases', [])})
    os.makedirs(out, exist_ok=True)
    json.dump({'definitions': sorted(defs, key=lambda d: d['id'])}, open(os.path.join(out, 'forensicartifacts.json'), 'w', encoding='utf-8'), indent=1, ensure_ascii=False)
    json.dump(dict(sorted(ids.items())), open(idf, 'w'), indent=1)
    json.dump({'Source': 'https://github.com/ForensicArtifacts/artifacts', 'Commit': commit, 'License': 'Apache-2.0', 'Imported': len(defs),
               'Skipped': {k: len(v) for k, v in sorted(skipped.items())}}, open(os.path.join(out, 'IMPORT-REPORT.json'), 'w'), indent=1)
    print('imported %d; skipped %s' % (len(defs), {k: len(v) for k, v in skipped.items()}))


if __name__ == '__main__':
    main()
