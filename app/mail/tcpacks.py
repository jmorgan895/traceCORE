# traceCORE 7.4 - rule packs downloaded from their makers (standard library only).
#   loldrivers  LOLDrivers (Apache-2.0)  known vulnerable and malicious Windows drivers, by hash and file name
#   lolbas      LOLBAS (GPL-3.0)         built-in Windows programs and the switches attackers misuse them with
# Neither feed ships with traceCORE: the technician downloads it from the maker. What is kept on the drive is a compact
# copy with the source address, the download time, the SHA-256 of the downloaded feed and the licence.
import datetime, hashlib, json, re, urllib.request

PACKS = {
    'loldrivers': {'Name': 'LOLDrivers', 'Url': 'https://www.loldrivers.io/api/drivers.json', 'Page': 'https://www.loldrivers.io', 'Licence': 'Apache-2.0', 'Min': 100},
    'lolbas': {'Name': 'LOLBAS', 'Url': 'https://lolbas-project.github.io/api/lolbas.json', 'Page': 'https://lolbas-project.github.io', 'Licence': 'GPL-3.0', 'Min': 50},
}
_SHA = re.compile(r'^[0-9a-fA-F]{64}$')
# switches that say nothing on their own
_WEAK = {'f', 'y', 'q', 's', 'i', 'o', 'c', 'e', 'k', 'r', 'u', 'a', 'v', 'h', 'p', 'n', 'nologo', 'quiet', 'force'}


def _lower(v):
    return str(v or '').strip().lower()


def build_loldrivers(feed):
    items = []
    for d in feed:
        if not isinstance(d, dict):
            continue
        names, hashes = set(), set()
        for t in d.get('Tags') or []:
            if _lower(t).endswith('.sys'):
                names.add(_lower(t))
        for s in d.get('KnownVulnerableSamples') or []:
            if not isinstance(s, dict):
                continue
            for k in ('Filename', 'OriginalFilename'):
                v = _lower(s.get(k))
                if v.endswith('.sys'):
                    names.add(v)
            v = _lower(s.get('SHA256'))
            if _SHA.match(v):
                hashes.add(v)
            ah = s.get('Authentihash') or {}
            if isinstance(ah, dict) and _SHA.match(_lower(ah.get('SHA256'))):
                hashes.add(_lower(ah.get('SHA256')))
        if not names and not hashes:
            continue
        cat = _lower(d.get('Category'))
        items.append({'Id': str(d.get('Id', '')), 'Category': 'malicious' if 'malicious' in cat else 'vulnerable',
                      'Names': sorted(names), 'Sha256': sorted(hashes), 'Mitre': str(d.get('MitreID') or 'T1068')})
    return items


def _markers(cmd, exe):
    """Distinctive parts of one LOLBAS command: switches longer than one letter, script schemes, a remote URL."""
    c = re.sub(r'\{[^}]*\}', ' ', cmd or '')
    out = set()
    for tok in re.split(r'\s+', c):
        t = tok.strip('"\'').lower()
        if not t or t.rstrip('.exe') == exe.rstrip('.exe') or t == exe:
            continue
        m = re.match(r'^[-/]+([a-z][a-z0-9_-]+)[:=]?', t)
        if m and m.group(1) not in _WEAK and len(m.group(1)) >= 3:
            out.add(m.group(1))
        m = re.match(r'^(javascript|vbscript|mshtml):', t)
        if m:
            out.add(m.group(1) + ':')
    if '{REMOTEURL' in (cmd or '').upper() or re.search(r'https?://', cmd or '', re.I):
        out.add('http')
    return sorted(out)


def build_lolbas(feed):
    items = []
    for b in feed:
        if not isinstance(b, dict):
            continue
        name = _lower(b.get('Name'))
        if not name:
            continue
        uses = []
        for c in b.get('Commands') or []:
            if not isinstance(c, dict):
                continue
            mk = _markers(c.get('Command', ''), name)
            if not mk:
                continue
            uses.append({'Category': str(c.get('Category', '')), 'Usecase': str(c.get('Usecase', '')), 'Mitre': str(c.get('MitreID', '')), 'Markers': mk, 'Example': str(c.get('Command', ''))[:200]})
        if uses:
            paths = [str(p.get('Path', '')) for p in (b.get('Full_Path') or []) if isinstance(p, dict) and p.get('Path')]
            items.append({'Name': name, 'Paths': paths[:6], 'Uses': uses})
    return items


def build(pack, raw, source, min_entries=None):
    """raw feed bytes -> (Ok, pack dict | message)."""
    meta = PACKS[pack]
    try:
        feed = json.loads(raw.decode('utf-8-sig'))
    except Exception as e:
        return False, 'The download is not JSON (%s): not the %s feed.' % (e, meta['Name'])
    if not isinstance(feed, list):
        return False, 'The download is not a list: not the %s feed.' % meta['Name']
    items = build_loldrivers(feed) if pack == 'loldrivers' else build_lolbas(feed)
    need = meta['Min'] if min_entries is None else min_entries
    if len(items) < need:
        return False, 'Only %d usable entries in the download (expected at least %d): not the %s feed, or it changed format. Nothing was replaced.' % (len(items), need, meta['Name'])
    return True, {'Kind': 'traceCORE rule pack', 'Pack': pack, 'Name': meta['Name'], 'Source': source, 'Page': meta['Page'], 'Licence': meta['Licence'],
                  'Fetched': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S'), 'SourceSha256': hashlib.sha256(raw).hexdigest(),
                  'Entries': len(items), 'Items': items}


def update(pack, out_path, in_path=None, min_entries=None):
    if pack not in PACKS:
        return {'Ok': False, 'Message': 'Unknown rule pack: %s' % pack}
    meta = PACKS[pack]
    if in_path:
        raw = open(in_path, 'rb').read(); src = 'file: ' + in_path.replace('\\', '/').split('/')[-1]
    else:
        req = urllib.request.Request(meta['Url'], headers={'User-Agent': 'traceCORE', 'Accept': 'application/json'})
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read(60 * 1024 * 1024 + 1)
        if len(raw) > 60 * 1024 * 1024:
            return {'Ok': False, 'Message': 'The download is larger than expected; nothing was replaced.'}
        src = meta['Url']
    ok, p = build(pack, raw, src, min_entries)
    if not ok:
        return {'Ok': False, 'Message': p}
    tmp = out_path + '.download'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(p, f, separators=(',', ':'))
    import os
    os.replace(tmp, out_path)
    return {'Ok': True, 'Pack': pack, 'Entries': p['Entries'], 'SourceSha256': p['SourceSha256'], 'Fetched': p['Fetched'], 'Source': src}
