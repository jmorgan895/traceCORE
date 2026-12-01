#!/usr/bin/env python3
"""traceCORE exchange packages: write, verify and safely unpack (Python standard library only; Windows, macOS, Linux).

    python3 tcx.py write  --from <folder> --meta <meta.json> --out <package folder> [--zip <file.zip>]
    python3 tcx.py verify <package folder | package .zip | evidence pack folder | report pack> [--text]
    python3 tcx.py unpack <package .zip> <new folder>        (verifies first; refuses on any problem)

A package is a folder (optionally zipped as one file):
    manifest.json   what was collected, from where, by whom, when, with which definitions; every file with its size,
                    SHA-256, original location and times, definition ID and coverage status
    custody.jsonl   hash-chained log (same format as traceCORE case folders); the last entry names the SHA-256 of
                    manifest.json, so a changed manifest breaks it
    files/...       the collected files, exactly as copied
    manifest.sig    optional Ed25519 signature of manifest.json (checked when present; traceCORE 7.5 does not sign)

Verification checks every file, missing and extra entries, unsafe names (.., absolute paths, drive letters, device
names, data streams, links, names that collide on Windows or exFAT), sizes and compression ratios, the manifest's
shape and the custody chain. It never runs or opens anything in the package beyond reading bytes. Hashes alone do not
stop a whole package being replaced: the receiving case records the manifest's SHA-256 in its own custody log.
The last output line of every command is one JSON object.
"""
import base64, hashlib, json, os, stat, sys, time, unicodedata, uuid, zipfile

FORMAT = 'traceCORE exchange package'
FORMAT_VERSION = 1
TOP = ('manifest.json', 'custody.jsonl', 'manifest.sig')
MAX_MANIFEST = 32 * 1024 * 1024
MAX_FILES = 500000
MAX_TOTAL = 2 * 1024 ** 4          # 2 TB of package content
MAX_RATIO = 200                    # zip: uncompressed / compressed, for entries over 1 MB
MAX_PATH = 1024
RESERVED = {'CON', 'PRN', 'AUX', 'NUL'} | {'COM%d' % i for i in range(1, 10)} | {'LPT%d' % i for i in range(1, 10)}
COVERAGE = ('collected', 'partial', 'absent', 'disabled', 'denied', 'unsupported', 'failed', 'skipped by scope', 'not tested')
OSES = ('windows', 'macos', 'linux')
CHUNK = 1024 * 1024


def now_utc():
    return time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())


def sha256_stream(f):
    h = hashlib.sha256()
    for b in iter(lambda: f.read(CHUNK), b''):
        h.update(b)
    return h.hexdigest()


def sha256_file(p):
    with open(p, 'rb') as f:
        return sha256_stream(f)


# ---------------------------------------------------------------- custody (same chain as V74-Custody.ps1)
def entry_hash(e):
    parts = [str(e.get(k, '')) for k in ('Seq', 'TimeUtc', 'Who', 'Computer', 'Action', 'Item', 'Reason', 'Prev')]
    return hashlib.sha256('\n'.join(parts).encode('utf-8')).hexdigest()


def custody_add(lines, action, item='', reason='', who='', computer=''):
    prev = lines[-1]['Hash'] if lines else ''
    e = {'Seq': len(lines) + 1, 'TimeUtc': now_utc(), 'TimeLocal': time.strftime('%Y-%m-%d %H:%M:%S (UTC%z)'), 'Who': who,
         'Computer': computer, 'Action': action, 'Item': item, 'Reason': reason, 'Prev': prev, 'Hash': ''}
    e['Hash'] = entry_hash(e)
    lines.append(e)


def custody_check(text):
    """-> (entries, problem or '')"""
    out, prev = [], ''
    for n, line in enumerate([x for x in text.splitlines() if x.strip()], 1):
        try:
            e = json.loads(line)
        except ValueError:
            return out, 'custody entry %d is not readable' % n
        if not isinstance(e, dict):
            return out, 'custody entry %d is not readable' % n
        if str(e.get('Seq')) != str(n):
            return out, 'custody entry %d is out of order' % n
        if e.get('Prev', '') != prev:
            return out, 'custody entry %d does not follow the one before it' % n
        if e.get('Hash') != entry_hash(e):
            return out, 'custody entry %d was changed after it was written' % n
        prev = e['Hash']
        out.append(e)
    return out, ''


# ---------------------------------------------------------------- names
def name_problem(rel):
    """'' when a package-relative name (forward slashes) is safe on Windows, macOS, Linux and exFAT."""
    if not isinstance(rel, str) or not rel:
        return 'empty name'
    if len(rel) > MAX_PATH:
        return 'name longer than %d characters' % MAX_PATH
    if any(ord(c) < 32 or c in '<>"|?*' for c in rel):
        return 'name has control or reserved characters'
    if '\\' in rel:
        return 'name uses backslashes'
    if rel.startswith('/') or (len(rel) > 1 and rel[1] == ':') or rel.startswith('//'):
        return 'absolute path'
    if ':' in rel:
        return 'name has a colon (alternate data stream or drive)'
    for seg in rel.split('/'):
        if seg in ('', '.', '..'):
            return 'path goes up or has an empty part'
        if seg != seg.rstrip(' .'):
            return 'part ends with a space or dot'
        if seg.split('.')[0].upper() in RESERVED:
            return 'reserved device name (%s)' % seg
        if len(seg.encode('utf-8')) > 255:
            return 'part longer than 255 bytes'
    return ''


def fold(rel):
    return unicodedata.normalize('NFC', rel).casefold()


# ---------------------------------------------------------------- manifest shape
def manifest_problems(m):
    p = []
    if not isinstance(m, dict):
        return ['manifest.json is not an object']
    if m.get('Format') != FORMAT:
        p.append('not a traceCORE exchange package')
    if m.get('FormatVersion') != FORMAT_VERSION:
        p.append('unsupported package format version %r' % m.get('FormatVersion'))
    if not isinstance(m.get('PackageId'), str) or len(m.get('PackageId', '')) < 8:
        p.append('PackageId missing')
    for sec in ('Producer', 'Acquisition', 'Source'):
        if not isinstance(m.get(sec), dict):
            p.append('%s missing' % sec)
    src = m.get('Source') if isinstance(m.get('Source'), dict) else {}
    acq = m.get('Acquisition') if isinstance(m.get('Acquisition'), dict) else {}
    if src.get('Os') not in OSES:
        p.append('Source.Os must be one of %s' % ', '.join(OSES))
    if acq.get('Os') not in OSES:
        p.append('Acquisition.Os must be one of %s' % ', '.join(OSES))
    for k in ('StartUtc', 'EndUtc', 'Examiner'):
        if not isinstance(acq.get(k), str) or not acq.get(k):
            p.append('Acquisition.%s missing' % k)
    files = m.get('Files')
    if not isinstance(files, list):
        p.append('Files missing')
        return p
    if len(files) > MAX_FILES:
        p.append('more than %d files' % MAX_FILES)
    for i, f in enumerate(files[:MAX_FILES]):
        if not isinstance(f, dict):
            p.append('file entry %d is not an object' % (i + 1)); continue
        if not isinstance(f.get('Size'), int) or f['Size'] < 0:
            p.append('file entry %d has no valid size' % (i + 1))
        if not isinstance(f.get('Sha256'), str) or len(f['Sha256']) != 64 or any(c not in '0123456789abcdef' for c in f['Sha256']):
            p.append('file entry %d has no valid SHA-256' % (i + 1))
        if f.get('Coverage') is not None and f.get('Coverage') not in COVERAGE:
            p.append('file entry %d has an unknown coverage status' % (i + 1))
    for c in m.get('Coverage', []) if isinstance(m.get('Coverage'), list) else []:
        if not isinstance(c, dict) or c.get('Status') not in COVERAGE:
            p.append('coverage entry with an unknown status'); break
    return p


# ---------------------------------------------------------------- signature (optional)
def check_signature(sig_bytes, manifest_bytes, here):
    try:
        s = json.loads(sig_bytes.decode('utf-8'))
        pub = base64.b64decode(s['PublicKey']); sig = base64.b64decode(s['Signature'])
        if s.get('Alg') != 'Ed25519' or len(pub) != 32 or len(sig) != 64:
            return False, 'signature file is not an Ed25519 signature'
    except Exception:
        return False, 'signature file is not readable'
    sys.path.insert(0, os.path.join(os.path.dirname(here), 'mail'))
    try:
        from tctrust import ed25519_verify, _decode, _mul, _eq
    except Exception:
        return False, 'signature checker not available'
    kid = hashlib.sha256(pub).hexdigest()[:16]
    ident = (0, 1, 1, 0)
    for part in (pub, sig[:32]):       # keys or R of small order make any message "verify": refuse them
        P = _decode(part)
        if P is None or _eq(_mul(8, P), ident):
            return False, 'signature uses a weak or invalid key (key %s)' % kid
    ok = False
    try:
        ok = ed25519_verify(pub, manifest_bytes, sig)
    except Exception:
        ok = False
    if not ok:
        return False, 'signature does not match manifest.json (key %s)' % kid
    return True, 'signed by key %s, which this drive does not know: it shows the manifest was not changed after signing, not who signed it' % kid


# ---------------------------------------------------------------- readers (folder or zip) behind one interface
class FolderSrc:
    def __init__(self, root):
        self.root = os.path.abspath(root); self.kind = 'folder'

    def entries(self):
        """-> list of (rel name, size, problem) for every file; links and special files are problems."""
        out = []
        for dp, dns, fns in os.walk(self.root, followlinks=False):
            for d in list(dns):
                full = os.path.join(dp, d)
                if os.path.islink(full) or _reparse(full):
                    out.append((self._rel(full), 0, 'link or junction (not followed)')); dns.remove(d)
            for fn in fns:
                full = os.path.join(dp, fn); st = os.lstat(full)
                if stat.S_ISLNK(st.st_mode) or _reparse(full):
                    out.append((self._rel(full), 0, 'link (not followed)'))
                elif not stat.S_ISREG(st.st_mode):
                    out.append((self._rel(full), 0, 'not a regular file'))
                else:
                    out.append((self._rel(full), st.st_size, ''))
        return out

    def _rel(self, full):
        return os.path.relpath(full, self.root).replace(os.sep, '/')

    def read(self, rel, limit):
        with open(os.path.join(self.root, *rel.split('/')), 'rb') as f:
            b = f.read(limit + 1)
        return b

    def sha(self, rel):
        return sha256_file(os.path.join(self.root, *rel.split('/')))


def _reparse(p):
    try:
        a = getattr(os.lstat(p), 'st_file_attributes', 0)
        return bool(a & 0x400)  # FILE_ATTRIBUTE_REPARSE_POINT
    except OSError:
        return False


class ZipSrc:
    def __init__(self, path):
        self.z = zipfile.ZipFile(path); self.kind = 'zip'; self.base = ''
        names = [i.filename for i in self.z.infolist() if not i.is_dir()]
        tops = {n.split('/')[0] for n in names}
        if 'manifest.json' not in names and len(tops) == 1 and all('/' in n for n in names):
            self.base = tops.pop() + '/'          # one folder inside the zip

    def entries(self):
        out, seen = [], set()
        for i in self.z.infolist():
            if i.is_dir():
                continue
            name = i.filename
            if self.base and name.startswith(self.base):
                name = name[len(self.base):]
            prob = ''
            mode = (i.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                prob = 'link stored in the zip'
            elif i.flag_bits & 0x1:
                prob = 'encrypted zip entry'
            elif i.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                prob = 'unsupported compression'
            elif i.file_size > 1024 * 1024 and i.compress_size and i.file_size / i.compress_size > MAX_RATIO:
                prob = 'compression ratio over %d (zip bomb?)' % MAX_RATIO
            elif i.filename in seen:
                prob = 'listed twice in the zip'
            seen.add(i.filename)
            out.append((name, i.file_size, prob))
        return out

    def _info(self, rel):
        return self.z.getinfo(self.base + rel)

    def read(self, rel, limit):
        with self.z.open(self._info(rel)) as f:
            return f.read(limit + 1)

    def sha(self, rel):
        with self.z.open(self._info(rel)) as f:
            return sha256_stream(f)


# ---------------------------------------------------------------- verify
def verify(path, here=None):
    here = here or os.path.dirname(os.path.abspath(__file__))
    r = {'Ok': False, 'Kind': '', 'Path': path, 'Problems': [], 'Files': 0, 'Bytes': 0, 'Checked': 0, 'Signed': 'not signed',
         'ManifestSha256': '', 'PackageId': '', 'Source': None, 'Acquisition': None, 'CustodyEntries': 0, 'Coverage': []}
    prob = lambda code, item, text: r['Problems'].append({'Code': code, 'Item': item, 'Text': text})
    try:
        if os.path.isdir(path):
            src = FolderSrc(path)
        elif zipfile.is_zipfile(path):
            src = ZipSrc(path)
        else:
            prob('not-package', path, 'not a folder or a zip file'); return r
        ents = src.entries()
    except (OSError, zipfile.BadZipFile, RuntimeError) as e:
        prob('unreadable', path, 'cannot be read: %s' % e); return r
    names = {}
    for rel, size, p in ents:
        if p:
            prob('unsafe', rel, p)
        np = name_problem(rel)
        if np:
            prob('unsafe-name', rel, np)
        k = fold(rel)
        if k in names and names[k] != rel:
            prob('name-clash', rel, 'same name as %s on Windows or exFAT (case or Unicode form differs)' % names[k])
        names[k] = rel
    present = {rel: size for rel, size, p in ents if not p}
    if 'SHA256SUMS.txt' in present and 'manifest.json' not in present:
        return _verify_evidence_pack(src, present, r, prob)
    # 7.5 H4: a report pack (manifest Kind "traceCORE report pack") is checked by verify_report.py, the same code
    # that ships inside every pack as verify-report.py
    if 'manifest.json' in present and present['manifest.json'] <= MAX_MANIFEST:
        try:
            mk = json.loads(src.read('manifest.json', MAX_MANIFEST).decode('utf-8-sig')).get('Kind')
        except (ValueError, UnicodeDecodeError, AttributeError):
            mk = None
        if mk == 'traceCORE report pack':
            sys.path.insert(0, here)
            import verify_report
            rr = verify_report.verify(path)
            r.update({k: rr[k] for k in ('Ok', 'Kind', 'Problems', 'Files', 'Checked', 'Bytes', 'ManifestSha256', 'Signed', 'CustodyEntries')})
            r['Report'] = rr.get('Report'); r['Redactions'] = rr.get('Redactions', [])
            return r
    r['Kind'] = 'exchange package'
    if 'manifest.json' not in present:
        prob('missing', 'manifest.json', 'manifest.json is missing'); return _done(r)
    if present['manifest.json'] > MAX_MANIFEST:
        prob('too-big', 'manifest.json', 'manifest.json is larger than %d MB' % (MAX_MANIFEST // 1048576)); return _done(r)
    mb = src.read('manifest.json', MAX_MANIFEST)
    r['ManifestSha256'] = hashlib.sha256(mb).hexdigest()
    try:
        m = json.loads(mb.decode('utf-8'))
    except (ValueError, UnicodeDecodeError):
        prob('bad-manifest', 'manifest.json', 'manifest.json is not valid JSON'); return _done(r)
    for t in manifest_problems(m):
        prob('bad-manifest', 'manifest.json', t)
    if r['Problems'] and any(x['Code'] == 'bad-manifest' for x in r['Problems']):
        return _done(r)
    r['PackageId'] = m['PackageId']; r['Source'] = m['Source']; r['Acquisition'] = m['Acquisition']
    r['Coverage'] = [c for c in m.get('Coverage', []) if isinstance(c, dict) and c.get('Status') != 'collected'][:100]
    listed, total = {}, 0
    for f in m['Files']:
        rel = f.get('Path', '')
        np = name_problem(rel)
        if np or not rel.startswith('files/'):
            prob('unsafe-name', str(rel), np or 'listed file is outside files/'); continue
        if fold(rel) in listed:
            prob('duplicate', rel, 'listed twice'); continue
        listed[fold(rel)] = f; total += f['Size']
    r['Files'] = len(listed); r['Bytes'] = total
    if total > MAX_TOTAL:
        prob('too-big', 'Files', 'package content is larger than the limit'); return _done(r)
    for k, f in listed.items():
        rel = f['Path']
        if rel not in present:
            prob('missing', rel, 'listed in the manifest but not in the package'); continue
        if present[rel] != f['Size']:
            prob('changed', rel, 'size is %d, manifest says %d' % (present[rel], f['Size'])); continue
        try:
            h = src.sha(rel)
        except (OSError, zipfile.BadZipFile, RuntimeError) as e:
            prob('unreadable', rel, 'cannot be read: %s' % e); continue
        if h != f['Sha256']:
            prob('changed', rel, 'SHA-256 does not match the manifest (file changed)')
        else:
            r['Checked'] += 1
    for rel in present:
        if rel in TOP:
            continue
        if not rel.startswith('files/') or fold(rel) not in listed:
            prob('extra', rel, 'in the package but not in the manifest')
    if 'custody.jsonl' not in present:
        prob('missing', 'custody.jsonl', 'custody log is missing')
    elif present['custody.jsonl'] > MAX_MANIFEST:
        prob('too-big', 'custody.jsonl', 'custody log is too large')
    else:
        try:
            ent, cp = custody_check(src.read('custody.jsonl', MAX_MANIFEST).decode('utf-8'))
        except UnicodeDecodeError:
            ent, cp = [], 'custody log is not UTF-8'
        r['CustodyEntries'] = len(ent)
        if cp:
            prob('custody', 'custody.jsonl', cp)
        elif not ent or r['ManifestSha256'] not in str(ent[-1].get('Item', '')):
            prob('custody', 'custody.jsonl', 'the last custody entry does not name this manifest (manifest replaced or log cut)')
    if 'manifest.sig' in present:
        ok, txt = check_signature(src.read('manifest.sig', 65536), mb, here)
        r['Signed'] = txt
        if not ok:
            prob('signature', 'manifest.sig', txt)
    return _done(r)


def _verify_evidence_pack(src, present, r, prob):
    r['Kind'] = 'evidence pack'
    sums = src.read('SHA256SUMS.txt', MAX_MANIFEST).decode('utf-8', 'replace')
    listed = {}
    for line in sums.splitlines():
        if not line.strip():
            continue
        h, _, name = line.partition('  ')
        name = name.strip().lstrip('*')
        if len(h) != 64 or name_problem(name):
            prob('bad-manifest', 'SHA256SUMS.txt', 'line not understood: %s' % line[:80]); continue
        listed[name] = h.lower()
    r['Files'] = len(listed); r['ManifestSha256'] = hashlib.sha256(sums.encode('utf-8')).hexdigest()
    for name, h in listed.items():
        if name not in present:
            prob('missing', name, 'listed in SHA256SUMS.txt but not in the pack'); continue
        if src.sha(name) != h:
            prob('changed', name, 'SHA-256 does not match SHA256SUMS.txt (file changed)')
        else:
            r['Checked'] += 1; r['Bytes'] += present[name]
    for name in present:
        if name != 'SHA256SUMS.txt' and name not in listed:
            prob('extra', name, 'in the pack but not in SHA256SUMS.txt')
    if 'custody.jsonl' in present:
        ent, cp = custody_check(src.read('custody.jsonl', MAX_MANIFEST).decode('utf-8', 'replace'))
        r['CustodyEntries'] = len(ent)
        if cp:
            prob('custody', 'custody.jsonl', cp)
    return _done(r)


def _done(r):
    r['Ok'] = not r['Problems']
    return r


# ---------------------------------------------------------------- write
def write(src_dir, meta, out_dir, zip_path=None):
    if os.path.exists(out_dir):
        raise SystemExit('the package folder already exists: %s' % out_dir)
    src_dir = os.path.abspath(src_dir)
    picks = meta.get('Files')
    if not picks:
        picks = []
        for dp, dns, fns in os.walk(src_dir, followlinks=False):
            dns[:] = [d for d in dns if not os.path.islink(os.path.join(dp, d))]
            for fn in sorted(fns):
                full = os.path.join(dp, fn)
                if os.path.isfile(full) and not os.path.islink(full):
                    picks.append({'From': os.path.relpath(full, src_dir).replace(os.sep, '/')})
    tmp = out_dir + '.writing'
    os.makedirs(os.path.join(tmp, 'files'))
    files = []
    for p in picks:
        frm = p['From']; rel = 'files/' + p.get('As', frm)
        np = name_problem(rel)
        if np:
            raise SystemExit('%s: %s' % (rel, np))
        full = os.path.join(src_dir, *frm.split('/'))
        dst = os.path.join(tmp, *rel.split('/'))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        h = hashlib.sha256(); size = 0
        with open(full, 'rb') as fi, open(dst, 'xb') as fo:
            for b in iter(lambda: fi.read(CHUNK), b''):
                h.update(b); fo.write(b); size += len(b)
        st = os.stat(full)
        e = {'Path': rel, 'Size': size, 'Sha256': h.hexdigest(), 'Original': p.get('Original', frm),
             'OriginalTimes': p.get('OriginalTimes') or {'ModifiedUtc': time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(st.st_mtime)), 'Basis': 'file system of the copy', 'Precision': '1 s'},
             'Definition': p.get('Definition', ''), 'Coverage': p.get('Coverage', 'collected')}
        if sha256_file(dst) != e['Sha256']:
            raise SystemExit('%s: the copy does not match the source' % rel)
        files.append(e)
    m = {'Format': FORMAT, 'FormatVersion': FORMAT_VERSION, 'PackageId': meta.get('PackageId') or str(uuid.uuid4()), 'CreatedUtc': now_utc(),
         'Producer': meta.get('Producer', {'Tool': 'traceCORE'}), 'Acquisition': meta['Acquisition'], 'Source': meta['Source'],
         'Case': meta.get('Case', {}), 'Definitions': meta.get('Definitions', {}), 'Coverage': meta.get('Coverage', []), 'Files': files,
         'Limitations': meta.get('Limitations', 'Not a full disk image. Hashes show the files are unchanged since packaging; they do not show who packaged them.')}
    probs = manifest_problems(m)
    if probs:
        raise SystemExit('; '.join(probs))
    mb = json.dumps(m, indent=1, ensure_ascii=False).encode('utf-8')
    with open(os.path.join(tmp, 'manifest.json'), 'xb') as f:
        f.write(mb)
    acq = m['Acquisition']; lines = []
    for c in meta.get('Custody', []):
        custody_add(lines, c.get('Action', ''), c.get('Item', ''), c.get('Reason', ''), acq.get('Examiner', ''), acq.get('Computer', ''))
    custody_add(lines, 'Package created', '%d files, %d bytes' % (len(files), sum(f['Size'] for f in files)), '', acq.get('Examiner', ''), acq.get('Computer', ''))
    custody_add(lines, 'Package sealed', 'manifest.json SHA-256 ' + hashlib.sha256(mb).hexdigest(), '', acq.get('Examiner', ''), acq.get('Computer', ''))
    with open(os.path.join(tmp, 'custody.jsonl'), 'x', encoding='utf-8', newline='\n') as f:
        for e in lines:
            f.write(json.dumps(e, ensure_ascii=False, separators=(',', ':')) + '\n')
    os.rename(tmp, out_dir)
    if zip_path:
        if os.path.exists(zip_path):
            raise SystemExit('the zip file already exists: %s' % zip_path)
        top = os.path.basename(os.path.normpath(out_dir))
        with zipfile.ZipFile(zip_path + '.writing', 'x', zipfile.ZIP_DEFLATED) as z:
            for dp, dns, fns in os.walk(out_dir):
                dns.sort()
                for fn in sorted(fns):
                    full = os.path.join(dp, fn)
                    z.write(full, top + '/' + os.path.relpath(full, out_dir).replace(os.sep, '/'))
        os.rename(zip_path + '.writing', zip_path)
    return {'Ok': True, 'Package': out_dir, 'Zip': zip_path or '', 'PackageId': m['PackageId'], 'Files': len(files), 'ManifestSha256': hashlib.sha256(mb).hexdigest()}


# ---------------------------------------------------------------- unpack (zip -> folder), only after a clean verify
def unpack(zip_path, dest):
    if os.path.exists(dest):
        raise SystemExit('the destination already exists: %s' % dest)
    r = verify(zip_path)
    if not r['Ok']:
        return {'Ok': False, 'Verify': r}
    src = ZipSrc(zip_path)
    tmp = dest + '.unpacking'
    os.makedirs(tmp)
    root = os.path.realpath(tmp)
    for rel, size, p in src.entries():
        out = os.path.realpath(os.path.join(tmp, *rel.split('/')))
        if not out.startswith(root + os.sep):
            raise SystemExit('refused: %s would be written outside the folder' % rel)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with src.z.open(src._info(rel)) as fi, open(out, 'xb') as fo:
            n = 0
            for b in iter(lambda: fi.read(CHUNK), b''):
                n += len(b)
                if n > size:
                    raise SystemExit('refused: %s is larger than the zip says' % rel)
                fo.write(b)
    src.z.close()
    again = verify(tmp)
    if not again['Ok']:
        return {'Ok': False, 'Verify': again}
    os.rename(tmp, dest)
    return {'Ok': True, 'Folder': dest, 'Verify': again}


def text_report(r):
    out = ['%s: %s' % (r.get('Kind') or 'item', r['Path']),
           'Result: %s' % ('VERIFIED - every file matches' if r['Ok'] else 'NOT VERIFIED - %d problem(s)' % len(r['Problems'])),
           'Files checked: %d of %d (%d bytes)' % (r['Checked'], r['Files'], r['Bytes'])]
    if r.get('ManifestSha256'):
        out.append('Manifest SHA-256: %s' % r['ManifestSha256'])
    if r.get('Kind') in ('exchange package', 'report pack'):
        out.append('Signature: %s' % r['Signed'])
        out.append('Custody entries: %d' % r['CustodyEntries'])
    for p in r['Problems'][:200]:
        out.append('  - %s: %s' % (p['Item'], p['Text']))
    if len(r['Problems']) > 200:
        out.append('  ... and %d more' % (len(r['Problems']) - 200))
    out.append('A verified package shows the files are unchanged since it was sealed. It does not show who sealed it.')
    return '\n'.join(out)


def main(argv):
    if len(argv) < 3:
        raise SystemExit(__doc__)
    cmd = argv[1]
    if cmd == 'verify':
        r = verify(argv[2])
        if '--text' in argv:
            print(text_report(r))
        print(json.dumps(r, ensure_ascii=False))
        return 0 if r['Ok'] else 1
    if cmd == 'write':
        a = dict(zip(argv[2::2], argv[3::2]))
        meta = json.load(open(a['--meta'], encoding='utf-8-sig'))
        print(json.dumps(write(a['--from'], meta, a['--out'], a.get('--zip'))))
        return 0
    if cmd == 'unpack':
        r = unpack(argv[2], argv[3])
        print(json.dumps(r, ensure_ascii=False))
        return 0 if r['Ok'] else 1
    raise SystemExit(__doc__)


if __name__ == '__main__':
    sys.exit(main(sys.argv))
