# traceCORE 7.5 Phase G1 - exposure and vulnerability lookups (Python standard library only).
#
# What it does, and only this:
#   providers                      the provider registry: what leaves the drive, where to, key needed, terms
#   catalog-update --provider P    downloads a PUBLIC catalogue to the drive (HIBP breaches, CISA KEV, FIRST EPSS)
#   catalog-status                 what is on the drive, when it was downloaded and its fingerprint
#   domain --domain D              OFFLINE: breaches in the HIBP catalogue for a domain (no network)
#   cves --cve ID ...              OFFLINE: KEV listing and EPSS score for CVE IDs (no network)
#   lookup --provider P --value V  ONE authorised lookup (HIBP account or verified domain); the key arrives on
#                                  standard input and is never written, printed or logged
#   testkey --provider P           checks a key (HIBP subscription status); key on standard input
#
# Never: passwords, stealer logs, paste dumps, session tokens, file uploads, mass enumeration. "Not found" means the
# provider has no public record, not that the address was never exposed. Every answer carries where it came from,
# when, the scope asked, and a SHA-256 of the raw response. The last line printed is one JSON object.
import csv, datetime, gzip, hashlib, io, json, os, re, sys, time, urllib.error, urllib.parse, urllib.request

VERSION = '7.5.0-dev'
UA = 'traceCORE-exposure/%s (Elemental Enterprise forensic toolkit)' % VERSION
HIBP = 'https://haveibeenpwned.com/api/v3'
KEV = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
EPSS = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz'
MAX_BYTES = 200 * 1024 * 1024
EMAIL = re.compile(r'^[A-Za-z0-9.!#$%&\'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$')
DOMAIN = re.compile(r'^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$')
CVE = re.compile(r'^CVE-\d{4}-\d{4,7}$')

PROVIDERS = [
    {'Id': 'hibp-catalog', 'Name': 'Have I Been Pwned: breach catalogue', 'Kind': 'catalogue', 'Key': False, 'Online': 'download only',
     'Sends': 'nothing about the case (the whole public catalogue is downloaded)', 'To': 'haveibeenpwned.com (Australia)',
     'Gives': 'public breaches with the site domain, breach date, date added and kinds of data exposed',
     'Terms': 'CC BY 4.0: name Have I Been Pwned as the source with a link to haveibeenpwned.com', 'Link': 'https://haveibeenpwned.com/API/v3', 'Limits': 'no key, no stated limit for the catalogue'},
    {'Id': 'hibp-account', 'Name': 'Have I Been Pwned: account lookup', 'Kind': 'lookup', 'Key': True, 'KeyId': 'hibp', 'Online': 'per lookup',
     'Sends': 'one email address', 'To': 'haveibeenpwned.com (Australia)',
     'Gives': 'the public breaches that include that address (not passwords)',
     'Terms': 'paid subscription (your own key); CC BY 4.0 attribution', 'Link': 'https://haveibeenpwned.com/API/Key', 'Limits': 'requests per minute set by the subscription'},
    {'Id': 'hibp-domain', 'Name': 'Have I Been Pwned: domain search', 'Kind': 'lookup', 'Key': True, 'KeyId': 'hibp', 'Online': 'per lookup',
     'Sends': 'one domain you have verified with Have I Been Pwned', 'To': 'haveibeenpwned.com (Australia)',
     'Gives': 'addresses at that domain in public breaches, and which breaches (not passwords)',
     'Terms': 'paid subscription; the domain must be verified on the HIBP dashboard first; CC BY 4.0 attribution', 'Link': 'https://haveibeenpwned.com/DomainSearch', 'Limits': 'no formal limit; frequent searches are refused'},
    {'Id': 'mozilla-monitor', 'Name': 'Mozilla Monitor', 'Kind': 'reference', 'Key': False, 'Online': 'link only',
     'Sends': 'nothing (a link the examiner opens in a browser)', 'To': 'monitor.mozilla.org', 'Gives': 'the person can check their own address there',
     'Terms': 'no supported integration', 'Link': 'https://monitor.mozilla.org/', 'Limits': ''},
    {'Id': 'kev', 'Name': 'CISA Known Exploited Vulnerabilities', 'Kind': 'catalogue', 'Key': False, 'Online': 'download only',
     'Sends': 'nothing about the case', 'To': 'cisa.gov (United States)', 'Gives': 'CVEs known to be exploited in the wild, with the date CISA added them',
     'Terms': 'US government work, public', 'Link': 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', 'Limits': ''},
    {'Id': 'epss', 'Name': 'FIRST EPSS', 'Kind': 'catalogue', 'Key': False, 'Online': 'download only',
     'Sends': 'nothing about the case', 'To': 'epss.empiricalsecurity.com (FIRST EPSS data)', 'Gives': 'the predicted chance a CVE is exploited in the next 30 days, and its percentile',
     'Terms': 'free; attribution to FIRST EPSS requested', 'Link': 'https://www.first.org/epss/', 'Limits': ''},
    {'Id': 'virustotal', 'Name': 'VirusTotal (existing, email check)', 'Kind': 'existing', 'Key': True, 'KeyId': 'vt', 'Online': 'per check',
     'Sends': 'domains, IP addresses and file hashes from the email being checked (never files)', 'To': 'virustotal.com',
     'Gives': 'reputation', 'Terms': 'your own key; free keys 500 lookups a day', 'Link': 'https://www.virustotal.com/', 'Limits': '4 a minute on free keys'},
    {'Id': 'rdap', 'Name': 'RDAP registration lookups (existing, email check)', 'Kind': 'existing', 'Key': False, 'Online': 'per check',
     'Sends': 'a domain or IP address', 'To': 'the registry for that domain or address (via rdap.org)', 'Gives': 'registration dates and holder', 'Terms': 'public', 'Link': 'https://about.rdap.org/', 'Limits': ''},
]
CATALOGS = {'hibp-catalog': 'hibp-breaches.json', 'kev': 'cisa-kev.json', 'epss': 'epss-scores.csv.gz'}


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')


def base(name, default):
    # Tests only (TC_EXPOSE_TEST=1): point a provider at a local fake server. Otherwise the fixed https address.
    v = os.environ.get('TC_EXPOSE_BASE_' + name)
    if v and os.environ.get('TC_EXPOSE_TEST') == '1':
        u = urllib.parse.urlparse(v)
        if u.hostname in ('127.0.0.1', 'localhost'):
            return v.rstrip('/')
    return default


class ProviderError(Exception):
    """kind: no-key, denied, not-found, quota, unavailable, malformed, bad-request, cancelled"""
    def __init__(self, kind, status, message):
        Exception.__init__(self, message); self.kind = kind; self.status = status; self.message = message


def cancelled(cancel_file):
    return bool(cancel_file) and os.path.exists(cancel_file)


def fetch(url, key=None, timeout=30, tries=3, cancel_file='', max_wait=60, sleep=time.sleep):
    """GET with bounded retries. Honours Retry-After on 429 and 503 (up to max_wait seconds). Never puts the key in a
    message. Returns (status, headers, raw bytes)."""
    h = {'User-Agent': UA, 'Accept': 'application/json'}
    if key: h['hibp-api-key'] = key
    last = None
    for attempt in range(tries):
        if cancelled(cancel_file): raise ProviderError('cancelled', 0, 'Stopped by the examiner.')
        req = urllib.request.Request(url, headers=h, method='GET')
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read(MAX_BYTES + 1)
                if len(raw) > MAX_BYTES: raise ProviderError('malformed', r.status, 'The answer was larger than traceCORE accepts.')
                return r.status, dict(r.headers), raw
        except urllib.error.HTTPError as e:
            code = e.code
            if code in (429, 503) and attempt < tries - 1:
                ra = e.headers.get('Retry-After') or e.headers.get('retry-after') or ''
                wait = int(ra) + 1 if ra.strip().isdigit() else 2 ** (attempt + 1)
                if wait > max_wait:
                    raise ProviderError('quota' if code == 429 else 'unavailable', code, 'The provider asked to wait %d seconds; try again later.' % wait)
                sleep(wait); last = code; continue
            if code == 400: raise ProviderError('bad-request', code, 'The provider did not accept the value (check its spelling).')
            if code == 401: raise ProviderError('denied', code, 'The key was refused (missing, wrong or expired).')
            if code == 403: raise ProviderError('denied', code, 'Access refused (for a domain search: the domain is not verified on your HIBP dashboard).')
            if code == 404: raise ProviderError('not-found', code, 'No public record.')
            if code == 429: raise ProviderError('quota', code, 'The provider\'s rate limit was reached; try again later.')
            raise ProviderError('unavailable', code, 'The provider did not answer (HTTP %d).' % code)
        except ProviderError:
            raise
        except Exception as e:
            last = str(e)
            if attempt < tries - 1:
                sleep(2 ** (attempt + 1)); continue
            raise ProviderError('unavailable', 0, 'The provider could not be reached (%s).' % type(e).__name__)
    raise ProviderError('unavailable', 0, 'The provider did not answer after %d tries.' % tries)


def parse_json(raw):
    try:
        return json.loads(raw.decode('utf-8'))
    except Exception:
        raise ProviderError('malformed', 200, 'The provider\'s answer was not readable (not JSON).')


BREACH_KEYS = ['Name', 'Title', 'Domain', 'BreachDate', 'AddedDate', 'ModifiedDate', 'PwnCount', 'DataClasses',
               'IsVerified', 'IsFabricated', 'IsSensitive', 'IsRetired', 'IsSpamList', 'IsMalware', 'IsSubscriptionFree']


def minimal_breach(b):
    if not isinstance(b, dict) or not isinstance(b.get('Name'), str): raise ProviderError('malformed', 200, 'A breach in the answer had no name.')
    out = {k: b.get(k) for k in BREACH_KEYS if k in b}
    if not isinstance(out.get('DataClasses', []), list): out['DataClasses'] = []
    return out


# ------------------------------------------------------------------ catalogues (public, downloaded to the drive)
def catalog_update(provider, folder, cancel_file='', sleep=time.sleep):
    if provider not in CATALOGS: raise ProviderError('bad-request', 0, 'Not a catalogue: %s' % provider)
    url = {'hibp-catalog': base('HIBP', HIBP) + '/breaches', 'kev': base('KEV', KEV), 'epss': base('EPSS', EPSS)}[provider]
    status, headers, raw = fetch(url, timeout=120, cancel_file=cancel_file, sleep=sleep)
    count = 0; detail = {}
    if provider == 'hibp-catalog':
        j = parse_json(raw)
        if not isinstance(j, list): raise ProviderError('malformed', status, 'The breach catalogue was not a list.')
        data = [minimal_breach(b) for b in j]; count = len(data)
        body = json.dumps(data, ensure_ascii=False, indent=0).encode('utf-8')
    elif provider == 'kev':
        j = parse_json(raw)
        vs = j.get('vulnerabilities') if isinstance(j, dict) else None
        if not isinstance(vs, list): raise ProviderError('malformed', status, 'The KEV catalogue had no vulnerabilities list.')
        for v in vs:
            if not isinstance(v, dict) or not CVE.match(str(v.get('cveID', ''))): raise ProviderError('malformed', status, 'A KEV entry had no valid CVE ID.')
        count = len(vs); detail = {'CatalogVersion': j.get('catalogVersion', ''), 'Released': j.get('dateReleased', '')}
        body = raw
    else:
        try:
            text = gzip.decompress(raw).decode('utf-8') if raw[:2] == b'\x1f\x8b' else raw.decode('utf-8')
        except Exception:
            raise ProviderError('malformed', status, 'The EPSS file could not be read.')
        lines = text.splitlines()
        head = lines[0] if lines and lines[0].startswith('#') else ''
        rows = [l for l in lines if l and not l.startswith('#')]
        if not rows or not rows[0].lower().startswith('cve,epss,percentile'): raise ProviderError('malformed', status, 'The EPSS file did not have the expected columns.')
        count = len(rows) - 1
        m = re.search(r'model_version:([^,]+),score_date:(\S+)', head)
        detail = {'ModelVersion': m.group(1) if m else '', 'ScoreDate': m.group(2) if m else ''}
        body = gzip.compress(text.encode('utf-8'), mtime=0)
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, CATALOGS[provider]); tmp = path + '.part'
    with open(tmp, 'wb') as f: f.write(body)
    os.replace(tmp, path)
    meta = {'Provider': provider, 'Source': url, 'DownloadedUtc': now(), 'Entries': count, 'Sha256': hashlib.sha256(body).hexdigest(),
            'RawSha256': hashlib.sha256(raw).hexdigest(), 'Bytes': len(body)}
    meta.update(detail)
    with open(path + '.meta.json', 'w', encoding='utf-8') as f: json.dump(meta, f, indent=1)
    return meta


def catalog_status(folder):
    out = {}
    for p, name in CATALOGS.items():
        path = os.path.join(folder, name)
        if not os.path.exists(path + '.meta.json') or not os.path.exists(path): out[p] = {'Present': False}; continue
        with open(path + '.meta.json', encoding='utf-8') as f: m = json.load(f)
        with open(path, 'rb') as f: ok = hashlib.sha256(f.read()).hexdigest() == m.get('Sha256')
        m['Present'] = True; m['Intact'] = ok; out[p] = m
    return out


def load_catalog(folder, provider):
    st = catalog_status(folder).get(provider, {})
    if not st.get('Present'): raise ProviderError('not-found', 0, 'The %s catalogue is not on this drive yet. Download it first.' % provider)
    if not st.get('Intact'): raise ProviderError('malformed', 0, 'The %s catalogue on this drive does not match its fingerprint; download it again.' % provider)
    path = os.path.join(folder, CATALOGS[provider])
    with open(path, 'rb') as f: raw = f.read()
    return st, raw


def domain_check(folder, domain):
    """OFFLINE: breaches in the HIBP catalogue whose site domain is this domain or one of its subdomains. This says the
    SITE was breached, not that anyone at the case's organisation was in it."""
    d = domain.strip().lower().rstrip('.')
    if not DOMAIN.match(d): raise ProviderError('bad-request', 0, 'Not a domain name.')
    st, raw = load_catalog(folder, 'hibp-catalog')
    hits = [b for b in json.loads(raw.decode('utf-8')) if (b.get('Domain') or '').lower() == d or (b.get('Domain') or '').lower().endswith('.' + d)]
    return {'Ok': True, 'Provider': 'hibp-catalog', 'Query': {'Domain': d, 'Scope': 'site domain in the public breach catalogue (offline)'},
            'Catalog': {k: st.get(k) for k in ('DownloadedUtc', 'Sha256', 'Entries', 'Source')}, 'LookupUtc': now(), 'Found': bool(hits),
            'Breaches': hits, 'Meaning': 'These are breaches OF this site. They do not show that any person in the case was affected.',
            'Attribution': 'Source: Have I Been Pwned (haveibeenpwned.com), CC BY 4.0'}


def cve_check(folder, cves):
    ids = []
    for c in cves:
        c = c.strip().upper()
        if not CVE.match(c): raise ProviderError('bad-request', 0, 'Not a CVE ID: %s' % c[:40])
        if c not in ids: ids.append(c)
    out = {'Ok': True, 'LookupUtc': now(), 'Items': [], 'Catalogs': {},
           'Meaning': 'KEV: known exploited somewhere in the world. EPSS: a prediction. Neither shows this case\'s systems were exploited.'}
    kev = {}; epss = {}
    try:
        st, raw = load_catalog(folder, 'kev'); out['Catalogs']['kev'] = {k: st.get(k) for k in ('DownloadedUtc', 'Sha256', 'CatalogVersion', 'Released')}
        for v in json.loads(raw.decode('utf-8')).get('vulnerabilities', []):
            if v.get('cveID') in ids: kev[v['cveID']] = {k: v.get(k) for k in ('vendorProject', 'product', 'vulnerabilityName', 'dateAdded', 'dueDate', 'knownRansomwareCampaignUse')}
    except ProviderError as e:
        out['Catalogs']['kev'] = {'Missing': e.message}
    try:
        st, raw = load_catalog(folder, 'epss'); out['Catalogs']['epss'] = {k: st.get(k) for k in ('DownloadedUtc', 'Sha256', 'ModelVersion', 'ScoreDate')}
        for row in csv.reader(io.StringIO(gzip.decompress(raw).decode('utf-8'))):
            if row and row[0] in ids and len(row) >= 3:
                try: epss[row[0]] = {'Score': float(row[1]), 'Percentile': float(row[2])}
                except ValueError: pass
    except ProviderError as e:
        out['Catalogs']['epss'] = {'Missing': e.message}
    for c in ids:
        out['Items'].append({'Cve': c, 'Kev': kev.get(c), 'InKev': c in kev, 'Epss': epss.get(c)})
    return out


# ------------------------------------------------------------------ one authorised lookup (key on standard input)
def lookup(provider, value, key, cancel_file='', sleep=time.sleep):
    if not key: raise ProviderError('no-key', 0, 'This lookup needs your Have I Been Pwned key (Settings > Online lookups).')
    v = value.strip()
    if provider == 'hibp-account':
        if not EMAIL.match(v): raise ProviderError('bad-request', 0, 'Not an email address.')
        url = base('HIBP', HIBP) + '/breachedaccount/' + urllib.parse.quote(v, safe='@') + '?truncateResponse=false&includeUnverified=true'
        scope = 'one email address'
    elif provider == 'hibp-domain':
        v = v.lower().rstrip('.')
        if not DOMAIN.match(v): raise ProviderError('bad-request', 0, 'Not a domain name.')
        url = base('HIBP', HIBP) + '/breacheddomain/' + urllib.parse.quote(v)
        scope = 'one verified domain'
    else:
        raise ProviderError('bad-request', 0, 'Not a lookup provider: %s' % provider)
    res = {'Ok': True, 'Provider': provider, 'ProviderVersion': 'Have I Been Pwned API v3', 'Query': {'Value': v, 'Scope': scope},
           'LookupUtc': now(), 'Attribution': 'Source: Have I Been Pwned (haveibeenpwned.com), CC BY 4.0',
           'Terms': 'https://haveibeenpwned.com/API/v3'}
    try:
        status, headers, raw = fetch(url, key=key, cancel_file=cancel_file, sleep=sleep)
    except ProviderError as e:
        if e.kind == 'not-found':
            res.update({'Found': False, 'Status': 404, 'ResponseSha256': '', 'Breaches': [],
                        'Meaning': 'No public record at this provider. This does not show the ' + ('address' if provider == 'hibp-account' else 'domain') + ' was never exposed.'})
            return res
        raise
    j = parse_json(raw)
    res['Status'] = status; res['ResponseSha256'] = hashlib.sha256(raw).hexdigest()
    if provider == 'hibp-account':
        if not isinstance(j, list): raise ProviderError('malformed', status, 'The answer was not a list of breaches.')
        res['Breaches'] = [minimal_breach(b) for b in j]
        res['Meaning'] = 'The address is in these public breaches. The breach date is when the site was breached, not something the person did.'
    else:
        if not isinstance(j, dict): raise ProviderError('malformed', status, 'The answer was not a list of addresses.')
        res['Aliases'] = {str(k)[:64]: [str(x)[:80] for x in (vv if isinstance(vv, list) else [])] for k, vv in list(j.items())[:5000]}
        res['Breaches'] = []
        res['Meaning'] = 'Addresses (the part before @) at this domain and the breaches each appears in.'
    res['Found'] = bool(res.get('Breaches') or res.get('Aliases'))
    return res


def testkey(provider, key, sleep=time.sleep):
    if provider != 'hibp': raise ProviderError('bad-request', 0, 'Unknown service.')
    if not key: raise ProviderError('no-key', 0, 'No key given.')
    status, headers, raw = fetch(base('HIBP', HIBP) + '/subscription/status', key=key, sleep=sleep)
    j = parse_json(raw)
    if not isinstance(j, dict): raise ProviderError('malformed', status, 'The answer was not readable.')
    return {'Ok': True, 'Message': 'Key works: %s, %s requests a minute, valid until %s.' % (j.get('SubscriptionName', '?'), j.get('Rpm', '?'), str(j.get('SubscribedUntil', '?'))[:10])}


def main(argv):
    import argparse
    p = argparse.ArgumentParser(prog='tcexpose')
    p.add_argument('command', choices=['providers', 'catalog-update', 'catalog-status', 'domain', 'cves', 'lookup', 'testkey'])
    p.add_argument('--provider', default=''); p.add_argument('--value', default=''); p.add_argument('--domain', default='')
    p.add_argument('--cve', action='append', default=[]); p.add_argument('--dir', default=''); p.add_argument('--cancel-file', default='')
    p.add_argument('--context', default='')   # traceCORE adds the case policy and examiner (no secrets) to the saved result
    a = p.parse_args(argv)
    try:
        if a.command == 'providers': r = {'Ok': True, 'Providers': PROVIDERS}
        elif a.command == 'catalog-update': r = {'Ok': True, 'Catalog': catalog_update(a.provider, a.dir, a.cancel_file)}
        elif a.command == 'catalog-status': r = {'Ok': True, 'Catalogs': catalog_status(a.dir)}
        elif a.command == 'domain': r = domain_check(a.dir, a.domain)
        elif a.command == 'cves': r = cve_check(a.dir, a.cve)
        elif a.command in ('lookup', 'testkey'):
            key = sys.stdin.readline().strip()
            r = lookup(a.provider, a.value, key, a.cancel_file) if a.command == 'lookup' else testkey(a.provider, key)
            key = None
    except ProviderError as e:
        r = {'Ok': False, 'Kind': e.kind, 'Status': e.status, 'Message': e.message}
    if a.context and r.get('Ok'):
        try:
            ctx = json.loads(a.context)
            if isinstance(ctx, dict): r.update({k: v for k, v in ctx.items() if k in ('Policy', 'Examiner', 'Case')})
        except ValueError:
            pass
    print(json.dumps(r, ensure_ascii=False))
    return 0 if r.get('Ok') else 3


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
