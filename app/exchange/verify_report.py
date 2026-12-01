#!/usr/bin/env python3
# traceCORE report pack verifier (7.5). Standard-library Python 3.8+, the same on Windows, macOS and Linux.
# Shipped inside every report pack as verify-report.py, so anyone can check a pack without traceCORE:
#
#     python3 verify-report.py <report pack folder | report pack .zip> [--json]
#
# Checks: every file listed in manifest.json is there with the same size and SHA-256; nothing missing; nothing extra;
# SHA256SUMS.txt agrees (so "sha256sum -c SHA256SUMS.txt" works too); the custody log's hash chain is intact; file
# names are safe. Prints what was redacted (kinds and counts, never the values). It reads bytes only: nothing in the
# pack is run or opened. Packs are not signed in 7.5: a verified pack shows the files are unchanged since it was made,
# not who made it. The anchor is the "Report made" entry in the case's custody log, which names the manifest's SHA-256.
import sys, os, json, hashlib, zipfile, csv, io, re

KIND = 'traceCORE report pack'
MAX_SMALL = 64 * 1024 * 1024


def _sha_stream(f):
    h = hashlib.sha256()
    for b in iter(lambda: f.read(1 << 20), b''):
        h.update(b)
    return h.hexdigest()


class _Folder:
    def __init__(self, p): self.p = p
    def names(self):
        out = {}
        for root, dirs, files in os.walk(self.p):
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
            for n in files:
                full = os.path.join(root, n)
                if os.path.islink(full): continue
                out[os.path.relpath(full, self.p).replace(os.sep, '/')] = os.path.getsize(full)
        return out
    def read(self, rel, limit=MAX_SMALL):
        with open(os.path.join(self.p, *rel.split('/')), 'rb') as f: return f.read(limit + 1)
    def sha(self, rel):
        with open(os.path.join(self.p, *rel.split('/')), 'rb') as f: return _sha_stream(f)


class _Zip:
    def __init__(self, p):
        self.z = zipfile.ZipFile(p)
        infos = [i for i in self.z.infolist() if not i.is_dir()]
        roots = {i.filename.split('/')[0] for i in infos}
        # a ZIP made by traceCORE holds one folder with the pack inside
        self.prefix = (list(roots)[0] + '/') if len(roots) == 1 and all('/' in i.filename for i in infos) else ''
        self.infos = {i.filename[len(self.prefix):]: i for i in infos}
    def names(self): return {k: v.file_size for k, v in self.infos.items()}
    def read(self, rel, limit=MAX_SMALL):
        with self.z.open(self.infos[rel]) as f: return f.read(limit + 1)
    def sha(self, rel):
        with self.z.open(self.infos[rel]) as f: return _sha_stream(f)


def _entry_hash(e):
    parts = [str(e.get(k, '')) for k in ('Seq', 'TimeUtc', 'Who', 'Computer', 'Action', 'Item', 'Reason', 'Prev')]
    return hashlib.sha256('\n'.join(parts).encode('utf-8')).hexdigest()


def custody_check(text):
    out, prev = [], ''
    for n, line in enumerate([x for x in text.splitlines() if x.strip()], 1):
        try:
            e = json.loads(line)
        except ValueError:
            return out, 'custody entry %d is not readable' % n
        if not isinstance(e, dict) or str(e.get('Seq')) != str(n):
            return out, 'custody entry %d is out of order' % n
        if e.get('Prev', '') != prev:
            return out, 'custody entry %d does not follow the one before it' % n
        if e.get('Hash') != _entry_hash(e):
            return out, 'custody entry %d was changed after it was written' % n
        prev = e['Hash']; out.append(e)
    return out, ''


def _bad_name(rel):
    if not rel or rel.startswith('/') or '\\' in rel or ':' in rel: return True
    return any(p in ('', '.', '..') for p in rel.split('/'))


def verify(path):
    r = {'Ok': False, 'Kind': '', 'Path': path, 'Problems': [], 'Files': 0, 'Checked': 0, 'Bytes': 0, 'ManifestSha256': '',
         'Signed': 'not signed', 'Report': None, 'Redactions': [], 'CustodyEntries': 0,
         'CustodyPresent': False, 'ExhibitSources': [], 'ExhibitsChecked': 0, 'ExhibitsPresent': False}
    prob = lambda code, item, text: r['Problems'].append({'Code': code, 'Item': item, 'Text': text})
    try:
        src = _Folder(path) if os.path.isdir(path) else (_Zip(path) if zipfile.is_zipfile(path) else None)
        if src is None:
            prob('not-package', path, 'not a folder or a zip file'); return r
        present = src.names()
    except (OSError, zipfile.BadZipFile, RuntimeError) as e:
        prob('unreadable', path, 'cannot be read: %s' % e); return r
    if 'manifest.json' not in present:
        prob('missing', 'manifest.json', 'manifest.json is missing: this is not a report pack'); return r
    mb = src.read('manifest.json')
    if len(mb) > MAX_SMALL:
        prob('too-big', 'manifest.json', 'manifest.json is too large'); return r
    r['ManifestSha256'] = hashlib.sha256(mb).hexdigest()
    try:
        m = json.loads(mb.decode('utf-8-sig'))
    except (ValueError, UnicodeDecodeError):
        prob('bad-manifest', 'manifest.json', 'manifest.json is not readable JSON'); return r
    if not isinstance(m, dict) or m.get('Kind') != KIND:
        prob('bad-manifest', 'manifest.json', 'not a traceCORE report pack manifest'); return r
    r['Kind'] = 'report pack'
    r['Report'] = {k: m.get(k) for k in ('Name', 'CaseId', 'Type', 'TypeName', 'Version', 'Matter', 'Case', 'Made', 'MadeBy', 'App', 'Definitions')}
    files = m.get('Files') or []
    listed = {}
    for f in files:
        rel = str(f.get('Path', ''))
        if _bad_name(rel):
            prob('unsafe-name', rel, 'unsafe file name in the manifest'); continue
        listed[rel] = f
    r['Files'] = len(listed)
    for rel, f in listed.items():
        if rel not in present:
            prob('missing', rel, 'listed in the manifest but not in the pack'); continue
        if present[rel] != int(f.get('Bytes', -1)):
            prob('changed', rel, 'size differs from the manifest (file changed)'); continue
        if src.sha(rel) != str(f.get('Sha256', '')).lower():
            prob('changed', rel, 'SHA-256 differs from the manifest (file changed)'); continue
        r['Checked'] += 1; r['Bytes'] += present[rel]
    for rel in present:
        if rel not in listed and rel not in ('manifest.json', 'SHA256SUMS.txt'):
            prob('extra', rel, 'in the pack but not in the manifest')
    if 'SHA256SUMS.txt' in present:
        sums = {}
        for line in src.read('SHA256SUMS.txt').decode('utf-8', 'replace').splitlines():
            h, _, name = line.partition('  ')
            if line.strip(): sums[name.strip().lstrip('*')] = h.strip().lower()
        if sums.get('manifest.json') != r['ManifestSha256']:
            prob('sums', 'SHA256SUMS.txt', 'SHA256SUMS.txt does not match manifest.json')
        for rel, f in listed.items():
            if sums.get(rel) != str(f.get('Sha256', '')).lower():
                prob('sums', rel, 'SHA256SUMS.txt and the manifest disagree'); break
    else:
        prob('missing', 'SHA256SUMS.txt', 'SHA256SUMS.txt is missing')
    if 'custody.jsonl' in listed and 'custody.jsonl' in present:
        r['CustodyPresent'] = True
        ent, cp = custody_check(src.read('custody.jsonl').decode('utf-8', 'replace'))
        r['CustodyEntries'] = len(ent)
        if cp: prob('custody', 'custody.jsonl', cp)
    if 'redactions.json' in listed and 'redactions.json' in present:
        try:
            r['Redactions'] = json.loads(src.read('redactions.json').decode('utf-8-sig')).get('Applied', [])
        except (ValueError, AttributeError):
            prob('bad-redactions', 'redactions.json', 'redactions.json is not readable')
    # The source index records the import fingerprint, independently of the pack manifest.
    # A re-made manifest must not conceal a changed exhibit. Never execute a pack's verifier.
    exhibits = [n for n in present if n.startswith('exhibits/')]
    r['ExhibitsPresent'] = bool(exhibits)
    if 'sources.csv' in listed and 'sources.csv' in present:
        try:
            raw = src.read('sources.csv')
            if len(raw) > MAX_SMALL: raise ValueError('source index too large')
            rows = csv.DictReader(io.StringIO(raw.decode('utf-8-sig')))
            expected = set()
            for row in rows:
                if str(row.get('Kind', '')).startswith('Acquisition'): continue
                entry = {k: row.get(k, '') for k in ('Exhibit', 'Code', 'File', 'SHA256')}
                r['ExhibitSources'].append(entry)
                digest = entry['SHA256'].lower()
                rel = 'exhibits/' + entry['Exhibit'] + '_' + re.sub(r'[^A-Za-z0-9._-]', '_', entry['File'])
                expected.add(rel)
                if not re.fullmatch(r'[0-9a-f]{64}', digest):
                    prob('exhibit-source', entry['Exhibit'], 'source fingerprint is missing or invalid')
                elif exhibits:
                    if rel not in present:
                        prob('exhibit-missing', rel, 'source index exhibit is missing')
                    elif src.sha(rel) != digest:
                        prob('exhibit-changed', rel, 'exhibit differs from its recorded import fingerprint')
                    else: r['ExhibitsChecked'] += 1
            for rel in exhibits:
                if rel not in expected: prob('exhibit-extra', rel, 'exhibit has no source index entry')
            if not exhibits and r['ExhibitSources'] and not m.get('Redactions'):
                prob('exhibit-missing', 'exhibits/', 'unredacted source index has no exhibits')
        except (ValueError, UnicodeDecodeError, csv.Error):
            prob('exhibit-source', 'sources.csv', 'source index is not readable')
    elif exhibits:
        prob('exhibit-source', 'sources.csv', 'exhibits have no source index')
    r['Ok'] = not r['Problems']
    return r


def text_report(r):
    rep = r.get('Report') or {}
    out = ['Report pack: %s' % r['Path']]
    if rep:
        out.append('%s report v%s for %s / %s, made %s by %s (traceCORE %s, definitions %s)' % (rep.get('TypeName'), rep.get('Version'), rep.get('Matter'), rep.get('Case'), rep.get('Made'), rep.get('MadeBy'), rep.get('App'), rep.get('Definitions') or '-'))
    out.append('Result: %s' % ('VERIFIED - every file matches the manifest, nothing missing or extra' if r['Ok'] else 'NOT VERIFIED - %d problem(s)' % len(r['Problems'])))
    out.append('Files checked: %d of %d (%d bytes)' % (r['Checked'], r['Files'], r['Bytes']))
    out.append('Manifest SHA-256: %s (compare with the "Report made" entry in the case\'s custody log)' % r['ManifestSha256'])
    out.append('Exhibits checked against source index: %d. Original import fingerprints and custody anchor require the source case.' % r['ExhibitsChecked'])
    out.append('Custody log in the pack: %d entries%s' % (r['CustodyEntries'], ', chain intact' if not any(p['Code'] == 'custody' for p in r['Problems']) else ''))
    for x in r['Redactions']:
        out.append('Redacted: %s (%s)' % (x.get('Name'), x.get('Count')))
    out.append('Signature: not signed (7.5). A verified pack shows the files are unchanged since it was made, not who made it.')
    for p in r['Problems'][:200]:
        out.append('  - %s: %s' % (p['Item'], p['Text']))
    return '\n'.join(out)


def main(argv):
    if len(argv) < 2:
        print(__doc__ or 'usage: verify-report.py <pack folder or zip> [--json]'); return 2
    r = verify(argv[1])
    print(json.dumps(r, ensure_ascii=False) if '--json' in argv else text_report(r))
    return 0 if r['Ok'] else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv))
