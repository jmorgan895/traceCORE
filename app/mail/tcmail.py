# traceCORE Email check engine.
# Runs on the Python that ships on the drive (tools\Forensic-Bundle\runtimes\python). Standard library only.
#
#   python tcmail.py analyze --in <file> --out <folder> [--kind eml|msg|headers] [--defs <folder>] [--profile <json>]
#   python tcmail.py online  --report <folder\report.json> [--defs <folder>]      (API keys arrive as JSON on stdin)
#   python tcmail.py render  --report <folder\report.json>
#
# analyze: reads the message, checks it offline, writes report.json + report.html into --out, prints the report.
# online:  adds the online checks (DNS records, blocklists, registry, optional VirusTotal / urlscan / MXToolbox).
#          Links are never opened. Only domains, server addresses and link addresses are sent.
# The original file is never changed; its SHA-256 is recorded.
import sys, os, re, json, base64, hashlib, struct, html, ipaddress, datetime, argparse, urllib.parse, socket
from email import policy
from email.parser import BytesParser, HeaderParser
from email.utils import parseaddr, getaddresses, parsedate_to_datetime

ENGINE_VERSION = '1.0.0'
HERE = os.path.dirname(os.path.abspath(__file__))

# ------------------------------------------------------------------ definitions (Mail Intel)
def load_defs(folder):
    d = {'Version': 'built-in', 'Services': [], 'Hosting': [], 'Brands': [], 'MicrosoftFirstParty': {}, 'RiskyExtensions': [],
         'BadDomains': set(), 'BadUrls': set(), 'BadNets': []}
    base = os.path.join(HERE, 'mailintel-base.json')
    for p in [base] + ([os.path.join(folder, 'mailintel.json')] if folder else []):
        if p and os.path.exists(p):
            j = json.load(open(p, encoding='utf-8-sig'))
            for k, v in j.items():
                if isinstance(v, list) and isinstance(d.get(k), list): d[k] = d[k] + v
                elif isinstance(v, dict) and isinstance(d.get(k), dict): d[k].update(v)
                else: d[k] = v
    if folder and os.path.exists(os.path.join(folder, 'defs-version.json')):
        try: d['Version'] = json.load(open(os.path.join(folder, 'defs-version.json'), encoding='utf-8')).get('Version', d['Version'])
        except Exception: pass
    d['AsnFile'] = os.path.join(folder, 'ip2asn-v4.tsv.gz') if folder and os.path.exists(os.path.join(folder, 'ip2asn-v4.tsv.gz')) else ''
    if folder:
        for name, key in (('bad-domains.txt', 'BadDomains'), ('bad-urls.txt', 'BadUrls')):
            p = os.path.join(folder, name)
            if os.path.exists(p):
                for line in open(p, encoding='utf-8', errors='ignore'):
                    line = line.strip().lower()
                    if line and not line.startswith('#'): d[key].add(line)
        p = os.path.join(folder, 'bad-nets.txt')
        if os.path.exists(p):
            for line in open(p, encoding='utf-8', errors='ignore'):
                line = line.split(';')[0].strip()
                if line and not line.startswith('#'):
                    try: d['BadNets'].append(ipaddress.ip_network(line, strict=False))
                    except ValueError: pass
    return d

def asn_lookup(defs, ip):
    """Who runs this IPv4 address, from the offline iptoasn table in the definitions (no network)."""
    f = defs.get('AsnFile')
    if not f or ':' in (ip or ''): return ''
    try: n = int(ipaddress.ip_address(ip))
    except ValueError: return ''
    import gzip
    with gzip.open(f, 'rt', encoding='utf-8', errors='ignore') as h:
        for line in h:
            p = line.rstrip('\n').split('\t')
            if len(p) < 5: continue
            try:
                a, b = int(ipaddress.ip_address(p[0])), int(ipaddress.ip_address(p[1]))
            except ValueError: continue
            if a <= n <= b: return ('AS%s %s (%s)' % (p[2], p[4], p[3])) if p[2] != '0' else ''
            if a > n: break
    return ''

# ------------------------------------------------------------------ Outlook .msg (compound file) reader
class Cfb:
    """Minimal reader for Microsoft compound files (the format of Outlook .msg)."""
    FREE, END = 0xFFFFFFFF, 0xFFFFFFFE
    def __init__(self, data):
        if data[:8] != b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1': raise ValueError('not an Outlook .msg file')
        self.d = data
        self.ss = 1 << struct.unpack_from('<H', data, 0x1E)[0]
        self.mss = 1 << struct.unpack_from('<H', data, 0x20)[0]
        nfat, dir1 = struct.unpack_from('<II', data, 0x2C)
        self.cutoff, minifat1, nminifat, difat1, ndifat = struct.unpack_from('<IIIII', data, 0x38)
        difat = list(struct.unpack_from('<109I', data, 0x4C))
        s, n = difat1, 0
        while s not in (self.FREE, self.END) and n < ndifat:
            vals = struct.unpack_from('<%dI' % (self.ss // 4), self.sector(s))
            difat += vals[:-1]; s = vals[-1]; n += 1
        fat = []
        for s in difat[:nfat]:
            if s in (self.FREE, self.END): continue
            fat += struct.unpack_from('<%dI' % (self.ss // 4), self.sector(s))
        self.fat = fat
        dirdata = self.chain(dir1)
        self.entries = []
        for i in range(len(dirdata) // 128):
            e = dirdata[i * 128:(i + 1) * 128]
            nl = struct.unpack_from('<H', e, 0x40)[0]
            name = e[:max(0, nl - 2)].decode('utf-16-le', errors='ignore')
            typ = e[0x42]
            left, right, child = struct.unpack_from('<III', e, 0x44)
            start, size = struct.unpack_from('<II', e, 0x74)
            self.entries.append({'name': name, 'type': typ, 'left': left, 'right': right, 'child': child, 'start': start, 'size': size})
        root = self.entries[0]
        self.ministream = self.chain(root['start'])[:root['size']] if root['start'] != self.END else b''
        mf = self.chain(minifat1) if nminifat else b''
        self.minifat = list(struct.unpack_from('<%dI' % (len(mf) // 4), mf)) if mf else []
    def sector(self, s):
        o = (s + 1) * self.ss
        return self.d[o:o + self.ss]
    def chain(self, s):
        out, seen = [], set()
        while s not in (self.FREE, self.END) and s < len(self.fat) and s not in seen:
            seen.add(s); out.append(self.sector(s)); s = self.fat[s]
        return b''.join(out)
    def stream(self, e):
        if e['size'] < self.cutoff:
            out, s, seen = [], e['start'], set()
            while s not in (self.FREE, self.END) and s < len(self.minifat) and s not in seen:
                seen.add(s); o = s * self.mss; out.append(self.ministream[o:o + self.mss]); s = self.minifat[s]
            return b''.join(out)[:e['size']]
        return self.chain(e['start'])[:e['size']]
    def children(self, idx):
        out, stack, seen = [], [self.entries[idx]['child']], set()
        while stack:
            i = stack.pop()
            if i == self.FREE or i >= len(self.entries) or i in seen: continue
            seen.add(i); e = self.entries[i]; out.append(i); stack += [e['left'], e['right']]
        return out

def read_msg(data):
    """Returns (headers_text, subject, sender, to, body_text, body_html, attachments[])."""
    c = Cfb(data)
    def props(idx):
        p = {}
        for i in c.children(idx):
            e = c.entries[i]
            m = re.match(r'__substg1\.0_([0-9A-Fa-f]{4})([0-9A-Fa-f]{4})$', e['name'])
            if e['type'] == 2 and m:
                tag, typ = m.group(1).upper(), m.group(2).upper()
                raw = c.stream(e)
                if typ == '001F': p[tag] = raw.decode('utf-16-le', errors='ignore').rstrip('\x00')
                elif typ == '001E': p[tag] = raw.decode('cp1252', errors='ignore').rstrip('\x00')
                else: p[tag] = raw
        return p
    top = props(0)
    atts = []
    for i in c.children(0):
        e = c.entries[i]
        if e['type'] == 1 and e['name'].startswith('__attach_version1.0_'):
            a = props(i)
            name = a.get('3707') or a.get('3704') or 'attachment'
            body = a.get('3701') if isinstance(a.get('3701'), bytes) else b''
            atts.append({'name': name if isinstance(name, str) else 'attachment', 'data': body, 'mime': a.get('370E') if isinstance(a.get('370E'), str) else ''})
    def txt(k):
        v = top.get(k); return v if isinstance(v, str) else ''
    htmlb = top.get('1013')
    body_html = ''
    if isinstance(htmlb, bytes):
        body_html = htmlb.decode('utf-8', errors='ignore') if b'charset=utf-8' in htmlb[:2000].lower() else htmlb.decode('cp1252', errors='ignore')
    elif isinstance(htmlb, str): body_html = htmlb
    return txt('007D'), txt('0037'), (txt('0C1A'), txt('5D01') or txt('0C1F')), txt('0E04'), txt('1000'), body_html, atts

# ------------------------------------------------------------------ helpers
PRIVATE_NETS = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '169.254.0.0/16', '100.64.0.0/10', '0.0.0.0/8', '255.255.255.255/32', 'fc00::/7', 'fe80::/10', '::1/128')]
def is_public(ip):
    try:
        a = ipaddress.ip_address(ip)
        return not any(a in n for n in PRIVATE_NETS) and not a.is_multicast and not a.is_reserved
    except ValueError: return False

def org_domain(d):
    d = (d or '').lower().strip('.')
    p = d.split('.')
    if len(p) >= 3 and p[-2] in ('co', 'com', 'org', 'net', 'gov', 'ac', 'edu') and len(p[-1]) == 2: return '.'.join(p[-3:])
    return '.'.join(p[-2:]) if len(p) >= 2 else d

def addr_domain(a):
    a = parseaddr(a or '')[1].lower()
    return a.split('@')[-1] if '@' in a else ''

def safe_text(u):
    """A link that can't be clicked: hxxps://example[.]com/... (only the scheme and the host are changed)."""
    m = re.match(r'(?i)(https?)(://)([^/?#]*)(.*)$', u, re.S)
    if not m: return u
    return m.group(1).lower().replace('http', 'hxxp') + m.group(2) + m.group(3).replace('.', '[.]') + m.group(4)

def sha256(b): return hashlib.sha256(b).hexdigest()

def b64try(v):
    s = urllib.parse.unquote(v)
    if not re.match(r'^[A-Za-z0-9+/_-]{8,}={0,2}$', s): return ''
    try:
        t = base64.b64decode(s.replace('-', '+').replace('_', '/') + '=' * (-len(s) % 4)).decode('utf-8')
    except Exception: return ''
    return t if re.match(r'^[\x20-\x7e]{4,}$', t) else ''

def edit_distance(a, b):
    if abs(len(a) - len(b)) > 2: return 9
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]

HOMO = str.maketrans({'0': 'o', '1': 'l', '3': 'e', '5': 's', '7': 't', '@': 'a', '$': 's'})
def skeleton(d):
    d = d.lower().translate(HOMO).replace('rn', 'm').replace('vv', 'w').replace('cl', 'd')
    try: d = d.encode('idna').decode('ascii') if not d.isascii() else d
    except Exception: pass
    return d

# ------------------------------------------------------------------ links
SKIP_LINK = re.compile(r'^https?://(www\.)?(w3\.org|schemas\.microsoft\.com|schemas\.openxmlformats\.org)/', re.I)
def find_links(text, html_body):
    out, seen = [], set()
    for src in (html_body or '', text or ''):
        for m in re.finditer(r'href\s*=\s*["\']([^"\']+)["\']', src, re.I) if src is html_body else []:
            u = html.unescape(m.group(1)).strip()
            if u.lower().startswith(('http://', 'https://')) and u not in seen: seen.add(u); out.append(u)
        for m in re.finditer(r'https?://[^\s"\'<>\]\)]+', src):
            u = html.unescape(m.group(0)).rstrip('.,;')
            if u not in seen: seen.add(u); out.append(u)
    return [u for u in out if not SKIP_LINK.match(u)]

def link_text_map(html_body):
    m = {}
    for a in re.finditer(r'<a\b[^>]*href\s*=\s*["\']([^"\']+)["\'][^>]*>(.*?)</a>', html_body or '', re.I | re.S):
        t = re.sub(r'<[^>]+>', ' ', a.group(2)); t = re.sub(r'\s+', ' ', html.unescape(t)).strip()
        if t: m.setdefault(html.unescape(a.group(1)).strip(), t[:80])
    return m

def unwrap(url, depth=0):
    """Follows wrappers that are written into the link itself (Safe Links, Google, Proofpoint, nested url= values).
    Returns a list of hops: {host, path, note, url}. Nothing is fetched."""
    hops = []
    try: p = urllib.parse.urlsplit(url)
    except ValueError: return [{'host': url[:60], 'path': '', 'note': 'Not a valid web address', 'url': url}]
    host = (p.hostname or '').lower()
    q = urllib.parse.parse_qs(p.query, keep_blank_values=True)
    notes = []
    inner = None
    if host.endswith('safelinks.protection.outlook.com') and 'url' in q:
        notes.append('Microsoft Safe Links wrapper'); inner = q['url'][0]
    elif host in ('www.google.com', 'google.com') and p.path == '/url' and ('q' in q or 'url' in q):
        notes.append('Google redirect'); inner = (q.get('q') or q.get('url'))[0]
    elif host.endswith('urldefense.proofpoint.com') and 'u' in q:
        notes.append('Proofpoint wrapper'); inner = q['u'][0].replace('-', '%').replace('_', '/'); inner = urllib.parse.unquote(inner)
    path = p.path
    if re.search(r'/{3,}', path): notes.append('Extra slashes in the address (used to slip past filters)')
    flags = {}
    if '/oauth2/' in path.lower() or path.lower().endswith('/authorize'):
        flags['oauth'] = True
        cid = (q.get('client_id') or [''])[0]
        if cid: notes.append('Sign-in for app ' + cid); flags['client_id'] = cid
        if (q.get('prompt') or [''])[0].lower() == 'none': notes.append('prompt=none: signs in silently, no password box if already signed in'); flags['silent'] = True
        ru = (q.get('redirect_uri') or [''])[0]
        if ru: notes.append('Sends the sign-in to ' + (urllib.parse.urlsplit(urllib.parse.unquote(ru)).hostname or ru[:60])); flags['redirect'] = urllib.parse.unquote(ru)
    for k, vals in q.items():
        for v in vals:
            dec = b64try(v)
            if dec and ('@' in dec or dec.startswith('http')):
                notes.append('%s decodes to %s' % (k, dec[:120])); flags.setdefault('decoded', []).append(dec)
            vv = urllib.parse.unquote(urllib.parse.unquote(v))
            if inner is None and k.lower() not in ('scope', 'redirect_uri') and re.match(r'https?://', vv) and depth < 4:
                inner = vv; notes.append('Carries another address in %s=' % k)
            em = re.search(r'[\w.+-]+@[\w-]+\.[\w.-]+', vv)
            if em and k.lower() not in ('state',) and not dec: flags.setdefault('emails', []).append(em.group(0))
    hops.append({'host': host, 'path': (path + ('?' + p.query[:90] + ('…' if len(p.query) > 90 else '') if p.query and not inner else ''))[:160], 'note': '; '.join(notes) or 'Address as written', 'url': url, 'flags': flags})
    if inner and depth < 4:
        hops += unwrap(inner, depth + 1)
    return hops

# ------------------------------------------------------------------ the check
def row(status, title, why, **kw):
    r = {'status': status, 'title': title, 'why': why}; r.update(kw); return r

def parse_auth(msg):
    ar = ' '.join(str(v) for v in (msg.get_all('Authentication-Results') or []) + (msg.get_all('ARC-Authentication-Results') or [])[:0])
    r = {}
    for k in ('spf', 'dkim', 'dmarc', 'compauth', 'arc'):
        m = re.search(r'\b' + k + r'=(\w+)', ar, re.I); r[k] = m.group(1).lower() if m else ''
    m = re.search(r'smtp\.mailfrom=([^\s;]+)', ar); r['mailfrom'] = m.group(1).lower() if m else ''
    ds = [x.lower() for x in re.findall(r'header\.d=([^\s;]+)', ar) if x.lower() != 'none']
    r['dkim_all'] = ds; r['dkim_d'] = ds[0] if ds else ''
    m = re.search(r'header\.from=([^\s;]+)', ar); r['header_from'] = m.group(1).lower() if m else ''
    m = re.search(r'compauth=\w+\s+reason=(\d+)', ar); r['reason'] = m.group(1) if m else ''
    m = re.search(r'action=(\w+)', ar); r['action'] = m.group(1).lower() if m else ''
    r['raw'] = ar
    return r

def parse_received(msg):
    hops = []
    for h in reversed(msg.get_all('Received') or []):
        h1 = re.sub(r'\s+', ' ', str(h))
        m = re.search(r'from\s+(\S+)(?:\s+\(([^)]*)\))?', h1, re.I)
        by = re.search(r'\bby\s+(\S+)', h1, re.I)
        ips = re.findall(r'\[?\b((?:\d{1,3}\.){3}\d{1,3})\b\]?', (m.group(0) if m else '') + ' ' + (m.group(2) if m and m.group(2) else ''))
        ip6 = re.findall(r'\[?(?:IPv6:)?([0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7})\]?', m.group(2) if m and m.group(2) else '')
        when = ''
        if ';' in h1:
            try: when = parsedate_to_datetime(h1.rsplit(';', 1)[1].strip()).astimezone(datetime.timezone.utc).isoformat()
            except Exception: pass
        hops.append({'from': m.group(1) if m else '', 'by': by.group(1) if by else '', 'ips': ips + ip6, 'when': when, 'raw': h1[:300]})
    return hops

def origin_of(hops, msg, defs):
    ip, name = '', ''
    for h in hops:
        pub = [i for i in h['ips'] if is_public(i)]
        if pub: ip, name = pub[0], h['from']; break
    ptr = ''
    m = re.search(r'PTR:([^;]*)', str(msg.get('X-Forefront-Antispam-Report', '')))
    if m: ptr = m.group(1).strip()
    cip = re.search(r'CIP:([^;]*)', str(msg.get('X-Forefront-Antispam-Report', '')))
    cipv = cip.group(1).strip() if cip and is_public(cip.group(1).strip()) else ''
    if not ip: ip = cipv
    ctry = re.search(r'CTRY:([^;]*)', str(msg.get('X-Forefront-Antispam-Report', '')))
    kind, svc = '', ''
    low = (ptr + ' ' + name).lower()
    for s in defs['Services']:
        if any(p in low for p in s.get('Hosts', [])): kind, svc = 'service', s['Name']; break
    if not kind:
        for h in defs['Hosting']:
            if h['Match'] in low: kind, svc = 'hosting', h['Name']; break
    bad_net = ''
    if ip:
        try:
            a = ipaddress.ip_address(ip)
            for n in defs['BadNets']:
                if a in n: bad_net = str(n); break
        except ValueError: pass
    return {'ip': ip, 'cip': cipv, 'name': name, 'ptr': ptr, 'country': ctry.group(1).strip() if ctry else '', 'kind': kind, 'service': svc, 'badNet': bad_net}

def text_of(msg):
    plain, htm = [], []
    for part in msg.walk():
        ct = part.get_content_type()
        if part.get_filename() or part.is_multipart(): continue
        try: c = part.get_content()
        except Exception:
            try: c = part.get_payload(decode=True).decode('utf-8', errors='ignore')
            except Exception: c = ''
        if not isinstance(c, str): continue
        if ct == 'text/html': htm.append(c)
        elif ct == 'text/plain': plain.append(c)
    return '\n'.join(plain), '\n'.join(htm)

def attachments_of(msg):
    out = []
    for part in msg.walk():
        fn = part.get_filename()
        if not fn or part.is_multipart(): continue
        data = part.get_payload(decode=True) or b''
        out.append({'name': fn, 'data': data, 'mime': part.get_content_type()})
    return out

def html_to_text(h):
    h = re.sub(r'(?is)<(script|style)\b.*?</\1>', ' ', h or '')
    return re.sub(r'\s+', ' ', html.unescape(re.sub(r'<[^>]+>', ' ', h))).strip()

BANK_WORDS = re.compile(r'\b(wire|ach|routing|account number|bank details|banking details|payment details|remit|remittance|invoice|payroll|direct deposit|w-?9|dual control|beneficiary)\b', re.I)
URGENT = re.compile(r'\b(urgent|immediately|today|within 24 hours|expires?|suspend|locked|verify your|confirm your|final notice|action required)\b', re.I)
PHONE = re.compile(r'(\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}')

def analyze(raw, kind, name, defs, profile, now=None):
    now = now or datetime.datetime.now(datetime.timezone.utc)
    atts, body_text, body_html = [], '', ''
    if kind == 'msg':
        hdr, subj, (sname, saddr), to_disp, body_text, body_html, atts = read_msg(raw)
        msg = HeaderParser(policy=policy.default).parsestr(hdr) if hdr else HeaderParser(policy=policy.default).parsestr('Subject: %s\nFrom: %s <%s>\nTo: %s\n\n' % (subj, sname, saddr, to_disp))
        headers_only = not hdr
    elif kind == 'headers':
        txt = raw.decode('utf-8', errors='ignore').replace('\r\n', '\n')
        txt = txt.split('\n\n', 1)[0] + '\n\n'
        msg = HeaderParser(policy=policy.default).parsestr(txt); headers_only = True
    else:
        msg = BytesParser(policy=policy.default).parsebytes(raw); headers_only = False
        body_text, body_html = text_of(msg); atts = attachments_of(msg)
    def H(k):
        try: return str(msg.get(k, '') or '')
        except Exception: return ''
    frm = H('From'); fname, faddr = parseaddr(frm); faddr = faddr.lower(); fdom = faddr.split('@')[-1] if '@' in faddr else ''
    rp = addr_domain(H('Return-Path')); rt_addr = parseaddr(H('Reply-To'))[1].lower(); rt = rt_addr.split('@')[-1] if '@' in rt_addr else ''
    to_list = [a.lower() for _, a in getaddresses([H('To'), H('Cc')]) if a]
    auth = parse_auth(msg)
    internal = H('X-MS-Exchange-Organization-AuthAs').lower() == 'internal' and not auth['spf']
    hops = parse_received(msg)
    org = origin_of(hops, msg, defs)
    org['owner'] = asn_lookup(defs, org['ip']) if org['ip'] and not internal else ''
    if org['owner'] and not org['kind']:
        for h in defs['Hosting']:
            if h['Match'] in org['owner'].lower(): org['kind'], org['service'] = 'hosting', h['Name']; break
    links = [] if kind == 'headers' else find_links(body_text, body_html)
    ltext = link_text_map(body_html)
    allbody = (body_text or '') + ' ' + html_to_text(body_html)
    own = set(d.lower() for d in profile.get('MailDomains', []))
    sections = []

    # --- 1. sender
    S = []
    dk_align = any(org_domain(x) == org_domain(fdom) for x in auth['dkim_all'])
    if dk_align: auth['dkim_d'] = [x for x in auth['dkim_all'] if org_domain(x) == org_domain(fdom)][0]
    spf_align = bool(auth['mailfrom']) and org_domain(auth['mailfrom']) == org_domain(fdom)
    if internal:
        S.append(row('ok', 'Sent inside your organisation', 'Microsoft 365 marked it as sent by a signed-in mailbox in your own organisation (AuthAs: Internal). Outside sender checks do not apply.'))
    elif headers_only and not auth['raw']:
        S.append(row('wait', 'No sender check results in these headers', 'The headers do not include Authentication-Results. Paste the complete header block, or check the .eml / .msg file.'))
    else:
        spf = auth['spf']
        if spf == 'pass': S.append(row('ok', 'Sending server allowed (SPF)', '%s lists %s as allowed to send its mail.' % (auth['mailfrom'] or fdom, org['ip'] or 'the sending server')))
        elif spf in ('fail', 'softfail'): S.append(row('bad' if spf == 'fail' else 'warn', 'Sending server not allowed (SPF)', '%s does not list %s as a server that may send its mail.' % (auth['mailfrom'] or fdom, org['ip'] or 'the sending server')))
        elif spf: S.append(row('warn', 'Sending server check (SPF): ' + spf, 'The domain has no clear rule for which servers may send its mail.'))
        dk = auth['dkim']
        if dk == 'pass': S.append(row('ok' if dk_align else 'warn', 'Signed by %s (DKIM)' % auth['dkim_d'], 'The signature matches and the message was not changed after it was sent.' + ('' if dk_align else ' The signing domain is not the From domain (%s).' % fdom)))
        elif dk in ('none', '') : S.append(row('bad' if auth['dmarc'] in ('fail',) else 'warn', 'No digital signature (DKIM)', 'The message is not signed, so nothing proves it came from %s.' % (fdom or 'the sender')))
        else: S.append(row('bad', 'Digital signature failed (DKIM)', 'A signature is present but does not match: the message was changed or forged.'))
        dm = auth['dmarc']
        if dm == 'pass': S.append(row('ok', 'Domain policy check (DMARC)', 'From, signature and sending domain line up with %s.' % fdom))
        elif dm == 'fail': S.append(row('bad', 'Domain policy check (DMARC)', 'Fails: neither SPF nor DKIM line up with the From address %s.' % faddr))
        elif dm in ('bestguesspass',): S.append(row('warn', 'Domain policy check (DMARC): no policy', '%s publishes no DMARC policy, so look-alike mail is not blocked.' % fdom))
        if auth['compauth'] == 'pass' and (auth['spf'] == 'fail' or auth['dmarc'] == 'fail'):
            S.append(row('warn', 'Microsoft delivered it anyway', 'Microsoft\'s overall result says "pass" (compauth reason %s) even though the checks failed. That is why it reached the inbox. Set the domain\'s DMARC policy to reject.' % (auth['reason'] or '?')))
    if rt and org_domain(rt) != org_domain(fdom) and not internal:
        S.append(row('warn', 'Replies go to a different domain', 'Reply-To is %s – not %s.' % (rt_addr, fdom)))
    if faddr and faddr in to_list and len(to_list) == 1 and not internal:
        S.append(row('warn', 'Sent to itself', 'From and To are both %s. Spoofers do this to hide the real recipient list.' % faddr))
    brand_hit = ''
    for b in defs['Brands']:
        if re.search(r'\b' + re.escape(b['Word']) + r'\b', fname or '', re.I) and not any(org_domain(fdom) == org_domain(x) for x in b.get('Domains', [])):
            brand_hit = b['Word']; break
    if brand_hit: S.append(row('warn', 'Name borrows a brand', 'Display name is "%s", but the address is %s – not %s.' % (fname, faddr, brand_hit)))
    # look-alike of own / bank / vendor / brand domains
    targets = set(own) | set(d.lower() for d in profile.get('BankDomains', [])) | set(d.lower() for d in profile.get('VendorDomains', []))
    for b in defs['Brands']: targets |= set(b.get('Domains', []))
    if fdom and fdom not in targets:
        fs = skeleton(org_domain(fdom).split('.')[0])
        for t in sorted(targets):
            ts = skeleton(org_domain(t).split('.')[0])
            if len(ts) >= 5 and fs != ts and edit_distance(fs, ts) <= 1 or (fs == ts and org_domain(fdom) != org_domain(t)):
                S.append(row('bad', 'Look-alike address', '%s looks like %s but is a different domain.' % (fdom, t))); break
    if fdom and (fdom in defs['BadDomains'] or org_domain(fdom) in defs['BadDomains']):
        S.append(row('bad', 'Sender domain is on the phishing list', '%s is listed in the definitions.' % fdom))
    first = 'aka.ms/LearnAboutSenderIdentification' in allbody or 'aka.ms/LearnAboutSenderIdentification' in body_html
    if first and not internal: S.append(row('warn', 'First contact', 'Microsoft added "You don\'t often get email from …": nobody in this mailbox has written to this sender before.'))
    if org['ip'] and not internal:
        if org['badNet']: S.append(row('bad', 'Started on a criminal network', '%s is inside %s, a range listed as run by criminals.' % (org['ip'], org['badNet'])))
        elif org['kind'] == 'hosting': S.append(row('warn', 'Started on a rented server', '%s (%s), not a mail service.' % (org['ptr'] or org['ip'], org['service'])))
    sections.append({'id': 'sender', 'title': 'DID IT REALLY COME FROM WHO IT SAYS?' if not internal else 'WHO SENT IT', 'rows': S})

    # --- 2. platform abuse (genuine service, someone else's message)
    P = []
    svc = None
    for s in defs['Services']:
        if s.get('Notifications') and (org_domain(fdom) in s.get('Domains', []) or org_domain(auth['dkim_d']) in s.get('Domains', [])):
            svc = s; break
    if svc and auth['dmarc'] == 'pass':
        envelope = [a.lower() for a in re.findall(r'[\w.+-]+@[\w.-]+', H('X-MS-Exchange-Organization-OriginalEnvelopeRecipients') + ' ' + H('Delivered-To') + ' ' + H('X-Original-To'))]
        P.append(row('info', 'Real %s message' % svc['Name'], 'Sent by %s itself. That proves the service, not the person behind it – anyone can make a free account.' % svc['Name']))
        if envelope and to_list and not set(envelope) & set(to_list):
            P.append(row('bad', 'Not addressed to you', 'The message is addressed to %s but was delivered to %s: a real %s alert forwarded on.' % (', '.join(to_list[:2]), envelope[0], svc['Name'])))
        if svc['Name'].startswith('Google'):
            if re.search(r'sites\.google\.com', ' '.join(links)): P.append(row('bad', 'Google "support" on sites.google.com', 'Real Google support pages are on support.google.com. sites.google.com pages can be made by anyone.'))
            if PHONE.search(allbody): P.append(row('bad', 'Phone number inside a Google alert', 'Google security alerts never ask you to call a number. The number was typed into an app or password name by whoever set this up.'))
            if re.search(r'recovery (email|contact|phone)', allbody, re.I): P.append(row('warn', 'Recovery request', 'If you did not ask to add or change a recovery contact, ignore it and check accounts.google.com directly.'))
        subj = H('Subject')
        if re.search(r'shared\s+"?\s*[,.]?\s*"?\s+with you', subj, re.I) or re.search(r'shared\s+""', subj): P.append(row('warn', 'The shared file has no name', 'The subject reads: %s. Real shares carry a document title.' % subj))
    if P: sections.append({'id': 'platform', 'title': 'WHO IS REALLY BEHIND IT', 'rows': P})

    # --- 3. links
    L = []
    ok_hosts = []
    trap = False
    for u in links[:30]:
        hops_l = unwrap(u)
        last = hops_l[-1]
        flags = {}
        for h in hops_l: flags.update(h.get('flags') or {})
        label = ltext.get(u, '')
        hosts = [h['host'] for h in hops_l]
        bad_list = any(h in defs['BadDomains'] or org_domain(h) in defs['BadDomains'] for h in hosts) or u.lower() in defs['BadUrls']
        title = ('"%s" → ' % label[:40] if label else '') + (last['host'] or u[:60])
        chain = [{'host': h['host'], 'path': h['path'], 'note': h['note']} for h in hops_l]
        st, why = 'ok', 'Goes to %s.' % (last['host'] or 'an address')
        if flags.get('oauth'):
            first_party = defs['MicrosoftFirstParty'].get((flags.get('client_id') or '').lower(), '')
            if flags.get('silent') or not first_party or flags.get('decoded') or flags.get('redirect'):
                st = 'bad'; trap = True
                title = ('"%s" → ' % label[:40] if label else '') + 'sign-in used as a doorway'
                why = 'A real %s sign-in page – that is why link scanners pass it – set up to hand a sign-in to %s.' % (hosts[0], ('"%s"' % first_party) if first_party else 'an app your organisation does not own')
            else: st, why = 'warn', 'Opens a sign-in page for %s.' % first_party
        elif bad_list: st, why = 'bad', 'On the phishing list in the definitions.'
        elif any('decoded' in (h.get('flags') or {}) for h in hops_l): st, why = 'warn', 'The link carries an encoded address – it is personalised to the recipient.'
        elif len(hops_l) > 1: st, why = 'warn' if not any(n in hops_l[0]['note'] for n in ('Safe Links', 'Google redirect', 'Proofpoint')) else 'ok', 'Goes through %d steps before %s.' % (len(hops_l) - 1, last['host'])
        if re.match(r'^\d+\.\d+\.\d+\.\d+$', last['host'] or ''): st, why = 'bad', 'Goes straight to a server address instead of a name.'
        if last['host'] and fdom and label and re.search(r'(microsoft|office|sharepoint|onedrive|docusign|adobe|dropbox|google)', label, re.I) and not re.search(r'(microsoft|office|sharepoint|onedrive|docusign|adobe|dropbox|google)', last['host'], re.I) and st == 'ok':
            st, why = 'warn', 'The button says "%s" but goes to %s.' % (label[:40], last['host'])
        trk = next((t['Name'] for t in defs.get('Trackers', []) if any(org_domain(h) == t['Domain'] for h in hosts[:1])), '')
        if trk and st == 'warn' and why.startswith('The button says'): st, why = 'ok', 'Click tracker of %s.' % trk
        if st == 'ok':
            ok_hosts.append(last['host'] or hosts[0]); continue
        L.append(row(st, title, why, chain=chain if len(chain) > 1 or flags else [], link=u, safe=safe_text(u)))
    if ok_hosts:
        uh = list(dict.fromkeys(ok_hosts))
        L.append(row('ok', '%d other link%s look normal' % (len(ok_hosts), '' if len(ok_hosts) == 1 else 's'), 'Go to ' + ', '.join(uh[:6]) + (' and %d more' % (len(uh) - 6) if len(uh) > 6 else '') + '.'))
    if kind == 'headers': L.append(row('wait', 'Links and attachments', 'Only headers were pasted. Check the whole .eml or .msg file to unwrap links and look at attachments.'))
    elif not links: L.append(row('ok', 'No links', 'Nothing to click.'))
    # attachments
    risky = tuple(defs['RiskyExtensions'])
    for a in atts:
        n = a['name'] or 'attachment'; data = a['data'] or b''
        ext = os.path.splitext(n.lower())[1]
        st, why = 'ok', '%s, %s KB.' % (a.get('mime') or ext or 'file', max(1, len(data) // 1024))
        if ext in ('.htm', '.html', '.shtml', '.svg', '.xhtml'):
            t = data[:200000].decode('utf-8', errors='ignore').lower()
            if re.search(r'<form|password|window\.location|location\.href|atob\(|document\.write', t): st, why = 'bad', 'A web page attachment with a form or script – opens a fake sign-in page from your own computer.'
            else: st, why = 'warn', 'A web page attachment. Real senders rarely send these.'
        elif ext in risky: st, why = 'bad', 'A file type that can run code (%s).' % ext
        elif ext in ('.docm', '.xlsm', '.pptm'): st, why = 'warn', 'An Office file with macros.'
        if re.search(r'^image\d{3}\.(png|jpg|gif)$', n.lower()) and st == 'ok' and len(data) < 200000: continue
        L.append(row(st, 'Attachment: ' + n, why + ' SHA-256 ' + sha256(data)[:12] + '…', sha256=sha256(data), size=len(data)))
    if not atts and kind != 'headers': L.append(row('ok', 'No attachments', 'Nothing to open or scan.'))
    sections.append({'id': 'links', 'title': 'WHERE THE LINKS REALLY GO', 'rows': L})

    # --- 4. what it asks for
    C = []
    subj = H('Subject')
    if BANK_WORDS.search(subj + ' ' + allbody[:20000]):
        known_bank = any(org_domain(fdom) == org_domain(b) for b in profile.get('BankDomains', []))
        C.append(row('warn', 'About money or payment details', 'Payment emails are the ones fraudsters copy most. Confirm any change by phone on a number you already have – not one from the email.' + (' The sender is your bank\'s real domain; a genuine mailbox can still be taken over.' if known_bank else '')))
    if URGENT.search(subj + ' ' + allbody[:5000]) and C == []:
        C.append(row('warn', 'Pressure to act fast', 'Urgent wording is a common push to act before checking.'))
    if C: sections.append({'id': 'content', 'title': 'WHAT IT ASKS FOR', 'rows': C})

    # --- online placeholders
    O = ([] if internal or not org['ip'] else [row('wait', 'Sending server owner and blocklists', 'Public blocklists and the registry record for %s.' % org['ip'])]) + \
        [row('wait', 'Today\'s mail records for %s' % (org_domain(fdom) or 'the sender'), 'Shows whether the DMARC policy is none, quarantine or reject.')]
    doms = sorted(set(org_domain(h['host']) for u in links[:30] for h in unwrap(u) if h['host'] and not h['host'].startswith(('login.microsoft', 'aka.ms'))))
    if doms: O.append(row('wait', 'Age and reputation of the linked domains', ', '.join(doms[:6])))
    sections.append({'id': 'online', 'title': 'ONLINE CHECKS', 'online': True, 'rows': O})

    # --- verdict
    allrows = [r for s in sections if not s.get('online') for r in s['rows']]
    n = {k: sum(1 for r in allrows if r['status'] == k) for k in ('bad', 'warn', 'ok')}
    spoof = any(r['title'].startswith(('Sending server not allowed', 'Domain policy check (DMARC)')) and r['status'] == 'bad' for r in S) or any(r['title'] in ('Look-alike address',) for r in S)
    platform_bad = any(r['status'] == 'bad' for r in P)
    bad_any = n['bad'] > 0
    if internal and not bad_any:
        v = ('info', 'INTERNAL MESSAGE', 'Sent from a mailbox inside your organisation.', 'Microsoft 365 recorded it as sent by a signed-in user of your own organisation. If the mailbox itself was taken over, check its sign-in log.')
    elif trap and spoof:
        v = ('bad', 'PHISHING – DO NOT CLICK OR SIGN IN', 'This email did not come from %s. It is a sign-in trap.' % (fname or fdom), 'It uses %s as the sender, but it was sent from %s, which is not allowed to send for %s. A link opens a real sign-in page set up to hand a sign-in to an outside app.' % (faddr, org['ptr'] or org['ip'] or 'a server', fdom))
    elif trap:
        v = ('bad', 'PHISHING – DO NOT CLICK OR SIGN IN', 'A link in this email is a sign-in trap.', 'The sender checks are not the problem: a link opens a real sign-in page set up to hand a sign-in to an outside app.')
    elif spoof:
        v = ('bad', 'FORGED SENDER – DO NOT TRUST', 'This email did not come from %s.' % fdom, 'The sender checks fail: %s is not allowed to send for %s.' % (org['ptr'] or org['ip'] or 'the sending server', fdom))
    elif platform_bad or (svc and n['warn'] >= 2):
        v = ('warn' if not platform_bad else 'bad', 'REAL SERVICE, UNTRUSTED MESSAGE', '%s really sent this, but someone else wrote it.' % (svc['Name'] if svc else 'The service'), 'Anyone can make a free account and have the real service email you. Sender checks pass because the service is genuine, so judge who is behind it and where it leads instead.')
    elif bad_any:
        v = ('bad', 'DANGEROUS – DO NOT OPEN', 'Something in this email is clearly wrong.', 'See the red items below.')
    elif auth['dmarc'] == 'pass' and (dk_align or spf_align):
        c = [r for r in allrows if r['status'] == 'warn']
        v = ('ok', 'GENUINE SENDER' + (' – ONE THING TO CONFIRM' if len(c) == 1 else (' – %d THINGS TO CONFIRM' % len(c) if c else '')), 'This really came from %s.' % fdom, 'Every sender check passes and lines up with %s.' % fdom + (' ' + c[0]['why'] if len(c) == 1 else ''))
    elif headers_only and not auth['raw']:
        v = ('warn', 'NOT ENOUGH TO DECIDE', 'These headers have no sender check results.', 'Check the complete .eml or .msg file.')
    else:
        v = ('warn', 'CAN\'T CONFIRM THE SENDER', 'Nothing proves this came from %s.' % (fdom or 'the sender'), 'The sender checks do not line up. Treat links and requests with care.')
    todo = []
    if trap:
        cids = sorted(set(h.get('flags', {}).get('client_id', '') for u in links for h in unwrap(u) if h.get('flags', {}).get('client_id')))
        todo.append('Delete it, and check whether anyone clicked: search Entra ID sign-in logs for app ' + ', '.join(cids or ['(see links)']) + '. If anyone did, revoke their sessions and remove the app\'s consent.')
    if any(r['title'] == 'Microsoft delivered it anyway' for r in S): todo.append('Set the DMARC policy for %s to quarantine, then reject, so mail like this is refused.' % org_domain(fdom))
    if v[0] == 'ok' and any(r['title'] == 'About money or payment details' for r in allrows): todo.append('Before changing any payment setting, call the sender on a number from a statement or contract – not one from the email.')
    if v[1].startswith('REAL SERVICE'): todo.append('Ask the recipient whether they know the person behind it, using a number you already have. Don\'t reply to the email.')
    if not todo: todo.append('Nothing to clean up.' if v[0] in ('ok', 'info') else 'Don\'t click or reply. Delete it, or report it as phishing.')
    meta = [['Subject', H('Subject')], ['From', frm], ['To', H('To')]]
    if H('Cc'): meta.append(['Cc', H('Cc')])
    if H('Reply-To'): meta.append(['Reply-To', H('Reply-To')])
    if rp: meta.append(['Return-Path', rp])
    meta.append(['Sent', H('Date')]); meta.append(['Message-ID', H('Message-ID')[:120]])
    orig_rows = [['First server', org['ip'] or '(not in the headers)'], ['Name it gave', org['name'] if org['name'] and not re.match(r'^\[?[\d.:a-fA-F]+\]?$', org['name']) else '(none – only its address)']]
    if org['cip'] and org['cip'] != org['ip']: orig_rows.append(['Handed to Microsoft by', org['cip'] + (' · ' + org['ptr'] if org['ptr'] else '')])
    elif org['ptr']: orig_rows.append(['Name in DNS', org['ptr']])
    if org['country']: orig_rows.append(['Country', org['country'] + ' (Microsoft\'s lookup)'])
    owner = org.get('owner', '')
    if owner: orig_rows.append(['Network owner', owner + ' · offline definitions'])
    orig_rows.append(['Kind', {'service': 'Mail service: ' + org['service'], 'hosting': 'Rented hosting server (' + org['service'] + ') – not a mail service'}.get(org['kind'], 'Internal' if internal else '–')])
    path = []
    prev = None
    for h in hops:
        pubs = list(dict.fromkeys(i for i in h['ips'] if is_public(i)))
        fr = h['from'] if h['from'] and not re.match(r'^\[?[\d.]+\]?$', h['from']) else ''
        label = (fr or (pubs[0] if pubs else '?')) + (' [' + ', '.join(pubs) + ']' if pubs and fr else '')
        delay = ''
        if h['when'] and prev:
            try:
                dsec = (datetime.datetime.fromisoformat(h['when']) - datetime.datetime.fromisoformat(prev)).total_seconds()
                if dsec > 120: delay = ' · %d min later' % (dsec // 60)
            except Exception: pass
        if h['when']: prev = h['when']
        path.append(label + (' → ' + h['by'] if '.' in (h['by'] or '') else '') + delay)
    return {
        'Engine': ENGINE_VERSION, 'Definitions': defs.get('Version', 'built-in'),
        'CheckedOffline': now.isoformat(timespec='seconds'), 'Computer': os.environ.get('COMPUTERNAME', ''),
        'File': {'Name': name, 'Kind': kind, 'Bytes': len(raw), 'SHA256': sha256(raw)},
        'Message': {'Subject': H('Subject'), 'From': frm, 'FromName': fname, 'FromAddress': faddr, 'FromDomain': fdom, 'To': H('To'), 'Date': H('Date')},
        'Verdict': {'Level': v[0], 'Label': v[1], 'Head': v[2], 'Text': v[3]},
        'Sections': sections, 'Meta': meta, 'Origin': orig_rows, 'OriginIp': org['ip'], 'Path': path, 'Todo': ' '.join(todo),
        'Auth': {k: auth[k] for k in ('spf', 'dkim', 'dmarc', 'compauth', 'reason', 'mailfrom', 'dkim_d')},
        'Internal': internal,
        'LinkDomains': doms, 'Online': None
    }

# ------------------------------------------------------------------ online
UA = 'traceCORE-EmailCheck/' + ENGINE_VERSION
def http_json(url, headers=None, timeout=12, data=None):
    import urllib.request
    req = urllib.request.Request(url, headers=dict({'User-Agent': UA, 'Accept': 'application/json'}, **(headers or {})), data=data)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode('utf-8', errors='ignore') or 'null')

def doh(name, rtype):
    for base in ('https://cloudflare-dns.com/dns-query', 'https://dns.google/resolve'):
        try:
            j = http_json(base + '?' + urllib.parse.urlencode({'name': name, 'type': rtype}), {'Accept': 'application/dns-json'})
            return [a.get('data', '').strip('"').replace('" "', '') for a in (j.get('Answer') or []) if a.get('type') in (16, 1, 15, 5)]
        except Exception:
            continue
    raise RuntimeError('DNS over HTTPS not reachable')

DNSBL = [('Spamhaus ZEN', 'zen.spamhaus.org'), ('SpamCop', 'bl.spamcop.net'), ('Barracuda', 'b.barracudacentral.org'), ('PSBL', 'psbl.surriel.com'),
         ('Mailspike', 'bl.mailspike.net'), ('UCEPROTECT 1', 'dnsbl-1.uceprotect.net'), ('DroneBL', 'dnsbl.dronebl.org'), ('s5h', 'all.s5h.net'),
         ('Manitu', 'ix.dnsbl.manitu.net'), ('GBUdb', 'truncate.gbudb.net'), ('WPBL', 'db.wpbl.info'), ('JustSpam', 'dnsbl.justspam.org')]
def dnsbl(ip):
    """Asks each blocklist about ip. Each list is first asked about its test entry (127.0.0.2); a list that does not
    answer that from this network is reported as not checked instead of 'not listed'."""
    if ':' in ip: return [], [], [], 'IPv6 addresses are not checked against blocklists.'
    rev = '.'.join(reversed(ip.split('.')))
    hits, refused, clean = [], [], []
    socket.setdefaulttimeout(4)
    def ask(q):
        try: return socket.gethostbyname(q)
        except (socket.gaierror, socket.herror, OSError): return ''
    for name, zone in DNSBL:
        t = ask('2.0.0.127.' + zone)
        if not t.startswith('127.') or t.startswith('127.255.255.') or t == '127.0.0.255':
            refused.append(name); continue
        a = ask(rev + '.' + zone)
        if a.startswith('127.255.255.') or a == '127.0.0.255': refused.append(name)
        elif a.startswith('127.'): hits.append(name)
        else: clean.append(name)
    return hits, refused, clean, ''

def rdap(kind, value):
    return http_json('https://rdap.org/%s/%s' % (kind, urllib.parse.quote(value)), {'Accept': 'application/rdap+json'}, timeout=15)

def rdap_reg_date(j):
    for e in (j or {}).get('events', []):
        if e.get('eventAction') == 'registration': return e.get('eventDate', '')[:10]
    return ''

def online(report, keys, defs):
    now = datetime.datetime.now(datetime.timezone.utc)
    stamp = now.isoformat(timespec='seconds')
    tag = 'ONLINE ' + now.astimezone().strftime('%H:%M')
    R, errors = [], []
    fdom = org_domain(report['Message'].get('FromDomain', ''))
    ip = '' if report.get('Internal') else report.get('OriginIp', '')
    # 1. server owner + blocklists
    if ip:
        owner = ''
        try:
            j = rdap('ip', ip)
            nm = j.get('name', '')
            for ent in j.get('entities', []) or []:
                for v in (ent.get('vcardArray') or [None, []])[1]:
                    if v[0] == 'fn': nm = v[3]; break
            owner = nm + (' (%s)' % j['country'] if j.get('country') else '')
        except Exception as e: errors.append('registry lookup for %s: %s' % (ip, e))
        hits, refused, clean, note = dnsbl(ip)
        st = 'bad' if hits else ('ok' if clean else 'warn')
        why = ('Listed on ' + ', '.join(hits) + '. ' if hits else ('Not listed on the %d blocklists that answered. ' % len(clean) if clean else 'No blocklist answered: this network\'s DNS server does not answer blocklist lookups (common on guest and cloud networks). ')) + ('Owner: ' + owner + '. ' if owner else '') + (('Not checked: ' + ', '.join(refused) if clean or hits else 'This network\'s DNS server does not answer blocklist lookups (common on guest and cloud networks)') if False else '') + (('Not checked: ' + ', '.join(refused) + ' (they refuse lookups through this network\'s DNS; an MXToolbox paid plan covers them). ') if refused and (clean or hits) else '') + note
        R.append(row(st, 'Sending server is blocklisted' if hits else ('Sending server not blocklisted' if clean else 'Blocklists could not be checked'), why.strip(), when=tag))
    # 2. today's DNS records for the From domain
    if fdom:
        try:
            spf = [t for t in doh(fdom, 'TXT') if t.lower().startswith('v=spf1')]
            dm = [t for t in doh('_dmarc.' + fdom, 'TXT') if t.lower().startswith('v=dmarc1')]
            pol = ''
            if dm:
                m = re.search(r'\bp=(\w+)', dm[0]); pol = (m.group(1) if m else '?').lower()
            if not dm: R.append(row('warn', 'No DMARC policy for %s' % fdom, 'Mail that pretends to be %s is not blocked anywhere. Publish a DMARC record.' % fdom, when=tag))
            elif pol == 'none': R.append(row('warn', 'DMARC policy for %s is "none"' % fdom, 'Mail that fails the checks is still delivered. Change it to quarantine, then reject.', when=tag))
            else: R.append(row('ok', 'DMARC policy for %s is %s' % (fdom, pol), 'Look-alike mail from this exact domain is %s.' % ('refused' if pol == 'reject' else 'sent to junk'), when=tag))
            R.append(row('ok' if spf else 'warn', 'SPF record for %s' % fdom, (spf[0][:200] if spf else 'No SPF record: any server can claim to send for this domain.'), when=tag))
        except Exception as e: errors.append('DNS records: %s' % e)
    # 3. domain age for the From domain and linked domains
    for d in ([fdom] if fdom else []) + [x for x in report.get('LinkDomains', [])[:4] if x != fdom]:
        try:
            reg = rdap_reg_date(rdap('domain', d))
            if reg:
                days = (now.date() - datetime.date.fromisoformat(reg)).days
                st = 'bad' if days < 30 else ('warn' if days < 180 else 'ok')
                R.append(row(st, '%s registered %s' % (d, reg), ('Only %d days old – a strong warning sign.' % days) if days < 180 else ('%d years old.' % (days // 365)), when=tag))
        except Exception as e: errors.append('registry for %s: %s' % (d, e))
    # 4. optional keys
    vt = (keys or {}).get('vt'); us = (keys or {}).get('us'); mx = (keys or {}).get('mx')
    links = [r['link'] for s in report['Sections'] for r in s['rows'] if r.get('link')]
    if vt:
        for u in links[:4]:
            try:
                uid = base64.urlsafe_b64encode(u.encode()).decode().strip('=')
                j = http_json('https://www.virustotal.com/api/v3/urls/' + uid, {'x-apikey': vt})
                st_ = j['data']['attributes'].get('last_analysis_stats', {})
                mal = st_.get('malicious', 0) + st_.get('suspicious', 0)
                R.append(row('bad' if mal >= 2 else ('warn' if mal else 'ok'), 'VirusTotal: %s' % (urllib.parse.urlsplit(u).hostname or u[:40]), '%d of %d services flag this link.' % (mal, sum(st_.values()) or 0), when=tag))
            except Exception as e:
                if '404' in str(e): R.append(row('info', 'VirusTotal: %s' % (urllib.parse.urlsplit(u).hostname or u[:40]), 'Not seen by VirusTotal before. traceCORE does not submit links.', when=tag))
                else: errors.append('VirusTotal: %s' % e)
    if us:
        for d in report.get('LinkDomains', [])[:3]:
            try:
                j = http_json('https://urlscan.io/api/v1/search/?' + urllib.parse.urlencode({'q': 'domain:' + d, 'size': 5}), {'API-Key': us})
                res = j.get('results', [])
                mal = [x for x in res if (x.get('verdicts') or {}).get('overall', {}).get('malicious')]
                R.append(row('bad' if mal else ('info' if res else 'ok'), 'urlscan: %s' % d, ('%d earlier scans, %d marked malicious.' % (len(res), len(mal))) if res else 'No earlier scans. traceCORE only searches; it never asks urlscan to open the link.', when=tag))
            except Exception as e: errors.append('urlscan: %s' % e)
    if mx and fdom:
        try:
            j = http_json('https://api.mxtoolbox.com/api/v1/Lookup/dmarc/?argument=' + urllib.parse.quote(fdom), {'Authorization': mx})
            fails = j.get('Failed') or []; warns = j.get('Warnings') or []
            R.append(row('bad' if fails else ('warn' if warns else 'ok'), 'MXToolbox DMARC check for %s' % fdom, ('; '.join((x.get('Name', '') + ': ' + x.get('Info', '')) for x in (fails + warns)[:3])) or 'No problems found.', when=tag))
            u = http_json('https://api.mxtoolbox.com/api/v1/Usage', {'Authorization': mx})
            report['MxUsage'] = {'Dns': u.get('DnsRequests'), 'DnsMax': u.get('DnsMax'), 'Network': u.get('NetworkRequests'), 'NetworkMax': u.get('NetworkMax')}
        except Exception as e:
            errors.append('MXToolbox: ' + ('daily limit reached (resets 00:00 UTC); free lookups used instead' if '429' in str(e) else str(e)))
    report['Online'] = {'When': stamp, 'Computer': os.environ.get('COMPUTERNAME', ''), 'Errors': errors, 'Keys': sorted(k for k in ('vt', 'us', 'mx') if (keys or {}).get(k))}
    for s in report['Sections']:
        if s.get('online'):
            s['rows'] = R or [row('warn', 'Online checks could not run', '; '.join(errors) or 'No answers.', when=tag)]
            s['title'] = 'ONLINE CHECKS · LOOKED UP ' + now.astimezone().strftime('%d %b %H:%M').upper()
    # an online red result can raise the verdict
    if any(r['status'] == 'bad' for r in R) and report['Verdict']['Level'] in ('ok', 'info'):
        report['Verdict']['Level'] = 'warn'; report['Verdict']['Label'] = 'CHECK – ONLINE RESULTS RAISED CONCERNS'
    return report

DEF_SOURCES = [
    ('drop', 'Criminal server ranges', 'Spamhaus DROP', 'https://www.spamhaus.org/drop/drop_v4.json', 'Free (Spamhaus DROP terms)'),
    ('openphish', 'Phishing links', 'OpenPhish community feed', 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt', 'OpenPhish community feed terms'),
    ('pdb', 'Phishing domains', 'Phishing.Database (active)', 'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt', 'MIT'),
    ('asn', 'Server owners', 'iptoasn.com', 'https://iptoasn.com/data/ip2asn-v4.tsv.gz', 'PDDL (public domain)'),
    ('lolrmm', 'Remote-access tools', 'LOLRMM', 'https://raw.githubusercontent.com/magicsword-io/LOLRMM/main/website/public/api/rmm_tools.json', 'Apache-2.0'),
]
def http_bytes(url, timeout=120):
    import urllib.request
    req = urllib.request.Request(url, headers={'User-Agent': UA})
    with urllib.request.urlopen(req, timeout=timeout) as r: return r.read()

def defs_update(folder):
    """Downloads the public feeds into the definitions folder. Each file is written next to the old one and only
    replaces it when it downloaded completely, so a failed update never leaves the definitions half-written."""
    os.makedirs(folder, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)
    vf = os.path.join(folder, 'defs-version.json')
    old = json.load(open(vf, encoding='utf-8')) if os.path.exists(vf) else {'Sources': []}
    oldsrc = {x['Id']: x for x in old.get('Sources', [])}
    out, errors = [], []
    def put(name, data):
        tmp = os.path.join(folder, name + '.new')
        with open(tmp, 'wb') as h: h.write(data)
        os.replace(tmp, os.path.join(folder, name))
    for sid, what, name, url, lic in DEF_SOURCES:
        try:
            raw = http_bytes(url)
            if sid == 'drop':
                nets = []
                for line in raw.decode('utf-8', errors='ignore').splitlines():
                    try: j = json.loads(line)
                    except ValueError: continue
                    if j.get('cidr'): nets.append(j['cidr'] + ' ; ' + j.get('sblid', ''))
                if len(nets) < 100: raise ValueError('too few entries (%d)' % len(nets))
                put('bad-nets.txt', ('# Spamhaus DROP – %s\n' % now.date() + '\n'.join(nets) + '\n').encode()); count = len(nets)
            elif sid == 'openphish':
                urls = [u.strip() for u in raw.decode('utf-8', errors='ignore').splitlines() if u.strip().startswith('http')]
                if len(urls) < 10: raise ValueError('too few entries')
                put('bad-urls.txt', ('# OpenPhish community feed – %s\n' % now.date() + '\n'.join(urls) + '\n').encode()); count = len(urls)
                doms = sorted(set((urllib.parse.urlsplit(u).hostname or '').lower() for u in urls) - {''})
                put('bad-domains-openphish.txt', ('\n'.join(doms) + '\n').encode())
            elif sid == 'pdb':
                doms = [d.strip().lower() for d in raw.decode('utf-8', errors='ignore').splitlines() if d.strip() and not d.startswith('#')]
                if len(doms) < 1000: raise ValueError('too few entries')
                put('bad-domains-pdb.txt', ('\n'.join(doms) + '\n').encode()); count = len(doms)
            elif sid == 'asn':
                if raw[:2] != b'\x1f\x8b' or len(raw) < 1000000: raise ValueError('not the expected file')
                put('ip2asn-v4.tsv.gz', raw); count = '%.1f MB' % (len(raw) / 1048576)
            elif sid == 'lolrmm':
                j = json.loads(raw.decode('utf-8', errors='ignore'))
                if not isinstance(j, list) or len(j) < 50: raise ValueError('unexpected format')
                put('lolrmm.json', raw); count = len(j)
            out.append({'Id': sid, 'What': what, 'Name': name, 'Count': count, 'Updated': now.isoformat(timespec='seconds'), 'Licence': lic, 'Url': url, 'SHA256': sha256(raw)})
        except Exception as e:
            errors.append('%s: %s' % (name, e))
            if sid in oldsrc: out.append(oldsrc[sid])
    # one combined domain list for the engine
    doms = set()
    for f in ('bad-domains-openphish.txt', 'bad-domains-pdb.txt'):
        p = os.path.join(folder, f)
        if os.path.exists(p): doms |= set(x.strip() for x in open(p, encoding='utf-8', errors='ignore') if x.strip())
    if doms: put('bad-domains.txt', ('\n'.join(sorted(doms)) + '\n').encode())
    ver = {'Version': now.strftime('%Y.%m.%d'), 'Updated': now.isoformat(timespec='seconds'), 'Computer': os.environ.get('COMPUTERNAME', ''), 'Sources': out, 'Errors': errors}
    if out: json.dump(ver, open(vf, 'w', encoding='utf-8'), indent=1)
    return ver

def test_key(kid, key):
    try:
        if kid == 'vt':
            http_json('https://www.virustotal.com/api/v3/domains/example.com', {'x-apikey': key})
            return {'Ok': True, 'Message': 'Key works. Free keys allow 500 lookups a day and 4 a minute.'}
        if kid == 'us':
            j = http_json('https://urlscan.io/user/quotas/', {'API-Key': key})
            lim = ((j.get('limits') or {}).get('search') or {}).get('day') or {}
            return {'Ok': True, 'Message': 'Key works. Searches today: %s of %s.' % (lim.get('used', '?'), lim.get('limit', '?'))}
        if kid == 'mx':
            u = http_json('https://api.mxtoolbox.com/api/v1/Usage', {'Authorization': key})
            return {'Ok': True, 'Message': 'Key works. Today: %s of %s DNS lookups used; blocklist lookups: %s of %s (free accounts have none). Resets at 00:00 UTC (7 PM Eastern).' % (u.get('DnsRequests', '?'), u.get('DnsMax', '?'), u.get('NetworkRequests', '?'), u.get('NetworkMax', '?'))}
        return {'Ok': False, 'Message': 'Unknown service.'}
    except Exception as e:
        m = str(e)
        if '401' in m or '403' in m: m = 'the service refused it (401/403). Check that the whole key was copied.'
        elif '429' in m: return {'Ok': True, 'Message': 'Key accepted, but today\'s limit is used up.'}
        return {'Ok': False, 'Message': m}

# ------------------------------------------------------------------ HTML report (self-contained)
CSS = """body{margin:0;background:#f2f2f7;font:15px/1.45 -apple-system,'Segoe UI',system-ui,sans-serif;color:#000}
.w{max-width:1040px;margin:0 auto;padding:24px 20px 40px}.card{background:#fff;border-radius:16px;padding:6px 0;margin:0 0 16px}
h3{margin:0;padding:12px 20px 8px;font-size:12px;letter-spacing:.04em;color:#636366}.r{display:flex;gap:12px;padding:12px 20px;border-top:1px solid #f0f0f3}
.r .t{flex:1;min-width:0}.r b{display:block}.why{font-size:13px;color:#3c3c43}.tag{font-size:12px;font-weight:600;white-space:nowrap}
.v{background:#fff;border-radius:16px;padding:20px 22px;margin:0 0 16px;display:flex;gap:16px;align-items:flex-start}.v h1{margin:2px 0 6px;font-size:22px;line-height:28px}
.chain{margin:8px 0 2px;padding:8px 12px;border-radius:10px;background:#f2f2f7;font-size:13px}.chain div{padding:3px 0;overflow-wrap:anywhere}
.kv{display:grid;grid-template-columns:130px 1fr;gap:6px 12px;font-size:13px;padding:6px 20px 14px}.kv span:nth-child(odd){color:#636366}.kv span{overflow-wrap:anywhere}
.top{display:flex;gap:10px;align-items:center;font-size:13px;color:#3c3c43;margin:0 0 14px}.btn{border:0;border-radius:999px;background:#0a6cdb;color:#fff;font-weight:600;padding:8px 16px;cursor:pointer}
.foot{font-size:12px;color:#636366;margin-top:18px}@media print{.btn{display:none}body{background:#fff}}"""
ICON = {'ok': '<svg width="18" height="18" viewBox="0 0 20 20"><circle cx="10" cy="10" r="10" fill="#1f9d45"/><path d="M5.5 10.5l3 3 6-6.5" stroke="#fff" stroke-width="2.2" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>',
        'warn': '<svg width="18" height="18" viewBox="0 0 20 20"><path d="M10 1.5L19 18H1z" fill="#f0a400"/><path d="M10 7.5v5" stroke="#000" stroke-width="2" stroke-linecap="round"/><circle cx="10" cy="15.2" r="1.2"/></svg>',
        'bad': '<svg width="18" height="18" viewBox="0 0 20 20"><path d="M6 0h8l6 6v8l-6 6H6l-6-6V6z" fill="#d70015"/><path d="M6.5 6.5l7 7M13.5 6.5l-7 7" stroke="#fff" stroke-width="2.2" stroke-linecap="round"/></svg>',
        'wait': '<svg width="18" height="18" viewBox="0 0 20 20"><circle cx="10" cy="10" r="8.5" fill="none" stroke="#8e8e93" stroke-width="2" stroke-dasharray="3 3"/></svg>',
        'info': '<svg width="18" height="18" viewBox="0 0 20 20"><circle cx="10" cy="10" r="10" fill="#0a6cdb"/><path d="M10 9v5M10 6v.5" stroke="#fff" stroke-width="2.2" stroke-linecap="round"/></svg>'}
TAG = {'ok': ('PASS', '#1c6b31'), 'warn': ('CHECK', '#8a5a00'), 'bad': ('FAIL', '#a11b12'), 'wait': ('ONLINE', '#8e8e93'), 'info': ('INFO', '#0858b3')}
VCOL = {'bad': '#d70015', 'warn': '#f0a400', 'ok': '#1f9d45', 'info': '#0a6cdb'}

def render_html(rep):
    e = html.escape
    v = rep['Verdict']
    out = ['<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
           '<title>Email check – %s</title><style>%s</style></head><body><div class="w">' % (e(rep['Message'].get('Subject', '')[:80]), CSS)]
    onl = rep.get('Online')
    out.append('<div class="top"><b>traceCORE Email check</b><span>· checked offline %s%s · definitions %s</span></div>' % (
        e(rep['CheckedOffline'][:16].replace('T', ' ')), (' · updated online ' + e(onl['When'][:16].replace('T', ' ')) + (' on ' + e(onl['Computer']) if onl.get('Computer') else '')) if onl else '', e(rep['Definitions'])))
    out.append('<div class="v" style="box-shadow:inset 6px 0 0 %s"><div>%s</div><div><div style="font-size:12px;font-weight:700;color:%s">%s</div><h1>%s</h1><div class="why">%s</div></div></div>' % (
        VCOL.get(v['Level'], '#636366'), ICON.get(v['Level'], '').replace('18', '40'), VCOL.get(v['Level'], '#636366'), e(v['Label']), e(v['Head']), e(v['Text'])))
    for s in rep['Sections']:
        out.append('<div class="card"><h3>%s</h3>' % e(s['title']))
        for r in s['rows']:
            t = TAG.get(r['status'], ('', '#000'))
            ch = ''
            if r.get('chain'):
                ch = '<div class="chain">' + ''.join('<div><b style="display:inline">%d. %s</b> %s<br><span class="why">%s</span></div>' % (i + 1, e(h['host']), e(h['path'][:140]), e(h['note'])) for i, h in enumerate(r['chain'])) + '</div>'
            if r.get('safe'): ch += '<div class="why" style="font-family:Consolas,monospace;font-size:12px;overflow-wrap:anywhere">%s</div>' % e(r['safe'][:300])
            out.append('<div class="r"><div>%s</div><div class="t"><b>%s</b><span class="why">%s</span>%s</div><span class="tag" style="color:%s">%s%s</span></div>' % (
                ICON.get(r['status'], ''), e(r['title']), e(r['why']), ch, t[1], t[0], (' · ' + e(r['when'])) if r.get('when') else ''))
        out.append('</div>')
    out.append('<div class="card"><h3>THE EMAIL</h3><div class="kv">' + ''.join('<span>%s</span><span>%s</span>' % (e(k), e(str(v_))) for k, v_ in rep['Meta']) +
               '<span>File</span><span>%s · %s bytes · SHA-256 %s</span></div></div>' % (e(rep['File']['Name']), rep['File']['Bytes'], rep['File']['SHA256']))
    out.append('<div class="card"><h3>WHERE IT STARTED</h3><div class="kv">' + ''.join('<span>%s</span><span>%s</span>' % (e(k), e(v_)) for k, v_ in rep['Origin']) + '</div>')
    out.append('<h3>PATH</h3><div class="kv" style="grid-template-columns:1fr">' + ''.join('<span style="color:#000">%d. %s</span>' % (i + 1, e(p)) for i, p in enumerate(rep['Path'])) + '</div></div>')
    out.append('<div class="card"><h3>WHAT TO DO</h3><div style="padding:4px 20px 16px">%s</div></div>' % e(rep['Todo']))
    out.append('<div class="foot">Links in this report are shown as text and cannot be clicked. Don\'t open them to check them: a link carries a code unique to its recipient, and opening it tells the sender the address is real. '
               'To add or refresh the online checks, open this report\'s folder in traceCORE (Email check › Open a saved report) on a computer with internet. '
               'traceCORE %s · Email check engine %s.</div>' % ('7.2', e(rep['Engine'])))
    out.append('<script type="application/json" id="tc-report">%s</script></div></body></html>' % json.dumps(rep).replace('</', '<\\/'))
    return ''.join(out)

# ------------------------------------------------------------------ CLI
def kind_of(path, data):
    if data[:8] == b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1': return 'msg'
    text = data[:2000000].decode('utf-8', errors='ignore').replace('\r\n', '\n').lstrip()
    if not re.match(r'(Received|From|Subject|Return-Path|Authentication-Results|Delivered-To|Date|To|Message-ID|MIME-Version|X-[\w-]+|ARC-[\w-]+|DKIM-Signature):', text, re.I):
        raise ValueError('This does not look like an email (.eml), an Outlook message (.msg) or email headers.')
    hdr, sep, body = text.partition('\n\n')
    return 'eml' if sep and (body.strip() or re.search(r'^Content-Type:', hdr, re.I | re.M)) else 'headers'

def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument('action', choices=['analyze', 'online', 'render', 'testkey', 'defs-update', 'defs-status', 'release-check', 'verify-manifest', 'part-fetch', 'gh-start', 'gh-poll', 'gh-refresh', 'gh-user', 'gh-fetch', 'rulepack-update'])
    ap.add_argument('--repo')
    ap.add_argument('--id')
    ap.add_argument('--in', dest='inp'); ap.add_argument('--out'); ap.add_argument('--kind'); ap.add_argument('--name')
    ap.add_argument('--defs'); ap.add_argument('--profile'); ap.add_argument('--report')
    a = ap.parse_args(argv)
    defs = load_defs(a.defs)
    if a.action == 'analyze':
        data = open(a.inp, 'rb').read()
        k2 = kind_of(a.inp, data)
        kind = a.kind or k2
        prof = json.load(open(a.profile, encoding='utf-8-sig')) if a.profile and os.path.exists(a.profile) else {}
        rep = analyze(data, kind, a.name or os.path.basename(a.inp), defs, prof)
        os.makedirs(a.out, exist_ok=True)
        json.dump(rep, open(os.path.join(a.out, 'report.json'), 'w', encoding='utf-8'), indent=1, ensure_ascii=False)
        open(os.path.join(a.out, 'report.html'), 'w', encoding='utf-8').write(render_html(rep))
        sys.stdout.write(json.dumps(rep, ensure_ascii=True))
    elif a.action == 'online':
        keys = {}
        if not sys.stdin.isatty():
            t = sys.stdin.read().strip()
            if t: keys = json.loads(t)
        rep = json.load(open(a.report, encoding='utf-8'))
        rep = online(rep, keys, defs)
        json.dump(rep, open(a.report, 'w', encoding='utf-8'), indent=1, ensure_ascii=False)
        open(os.path.join(os.path.dirname(a.report), 'report.html'), 'w', encoding='utf-8').write(render_html(rep))
        sys.stdout.write(json.dumps(rep, ensure_ascii=True))
    elif a.action == 'defs-update':
        sys.stdout.write(json.dumps(defs_update(a.defs)))
    elif a.action == 'defs-status':
        vf = os.path.join(a.defs or '', 'defs-version.json')
        st = json.load(open(vf, encoding='utf-8')) if a.defs and os.path.exists(vf) else {'Version': '', 'Sources': []}
        base = json.load(open(os.path.join(HERE, 'mailintel-base.json'), encoding='utf-8'))
        st['Base'] = base.get('Version', ''); st['Engine'] = ENGINE_VERSION
        sys.stdout.write(json.dumps(st))
    elif a.action == 'release-check':
        try:
            j = http_json('https://api.github.com/repos/%s/releases/latest' % (a.repo or 'jmorgan895/traceCORE'), {'Accept': 'application/vnd.github+json'})
            out = {'Ok': True, 'Tag': j.get('tag_name', ''), 'Name': j.get('name', ''), 'Published': j.get('published_at', ''), 'Url': j.get('html_url', ''), 'Notes': (j.get('body') or '')[:4000],
                   'Assets': [{'Name': x.get('name'), 'Size': x.get('size'), 'Url': x.get('browser_download_url')} for x in j.get('assets', [])]}
            import tctrust
            try:
                v = tctrust.release_manifest(j)
            except Exception as e:
                v = {'Signed': 'bad', 'Message': 'The signed manifest could not be read: %s' % e}
            out['Signed'] = v.get('Signed'); out['SignedMessage'] = v.get('Message', '')
            if v.get('Signed') == 'ok':
                m = v['Manifest']; out['KeyId'] = v.get('KeyId', ''); out['ManifestSha256'] = v.get('ManifestSha256', '')
                out['ManifestVersion'] = m.get('Version', ''); out['Parts'] = [{'Id': x.get('Id'), 'Kind': x.get('Kind'), 'Version': x.get('Version'), 'Sha256': x.get('Sha256'), 'Size': x.get('Size')} for x in m.get('Parts', [])]
            sys.stdout.write(json.dumps(out))
        except Exception as e:
            sys.stdout.write(json.dumps({'Ok': False, 'Message': 'No release published yet' if '404' in str(e) else str(e)}))
    elif a.action == 'verify-manifest':
        import tctrust
        r = tctrust.check_manifest(open(a.inp, 'rb').read(), open(a.out, encoding='ascii', errors='replace').read(), a.report or os.path.join(os.path.dirname(HERE), 'addons', 'update-key.json'))
        if r.get('Ok'): r = {'Ok': True, 'KeyId': r['KeyId'], 'Version': r['Manifest'].get('Version', ''), 'Edition': r['Manifest'].get('Edition', ''), 'Parts': len(r['Manifest'].get('Parts', [])),
                              'PartList': [{'Id': x.get('Id'), 'Kind': x.get('Kind'), 'Version': x.get('Version'), 'File': x.get('File'), 'Sha256': x.get('Sha256'), 'Size': x.get('Size')} for x in r['Manifest'].get('Parts', [])]}
        sys.stdout.write(json.dumps(r))
    elif a.action == 'part-fetch':
        import tctrust
        j = http_json('https://api.github.com/repos/%s/releases/latest' % (a.repo or 'jmorgan895/traceCORE'), {'Accept': 'application/vnd.github+json'})
        v = tctrust.release_manifest(j)
        if v.get('Signed') != 'ok':
            sys.stdout.write(json.dumps({'Ok': False, 'Signed': v.get('Signed'), 'Message': v.get('Message', '')}))
        else:
            r = tctrust.fetch_part(v['Manifest'], a.id, a.out); r['Signed'] = 'ok'; r['KeyId'] = v.get('KeyId', ''); r['Release'] = j.get('tag_name', '')
            sys.stdout.write(json.dumps(r))
    elif a.action == 'rulepack-update':
        import tcpacks
        try:
            r = tcpacks.update(a.name, a.out, a.inp, int(a.kind) if a.kind else None)
        except Exception as e:
            r = {'Ok': False, 'Message': 'Could not download the %s feed: %s' % (a.name, e)}
        sys.stdout.write(json.dumps(r))
    elif a.action in ('gh-start', 'gh-poll', 'gh-refresh', 'gh-user', 'gh-fetch'):
        import tctrust
        secret = '' if sys.stdin.isatty() else sys.stdin.read().strip()
        try:
            if a.action == 'gh-start': r = tctrust.gh_device_start(a.id)
            elif a.action == 'gh-poll': r = tctrust.gh_device_poll(a.id, secret)
            elif a.action == 'gh-refresh': r = tctrust.gh_refresh(a.id, secret)
            elif a.action == 'gh-user': r = {'Ok': True, 'Login': tctrust.gh_user(secret)}
            else: r = tctrust.gh_fetch(secret, a.repo, a.name, a.out)
        except Exception as e:
            msg = str(e)
            if '401' in msg: msg = 'GitHub did not accept the saved sign-in. Sign in again.'
            elif '404' in msg: msg = 'Not found, or this GitHub account has no access to the private repository.'
            r = {'Ok': False, 'Message': msg}
        sys.stdout.write(json.dumps(r))
    elif a.action == 'testkey':
        key = sys.stdin.read().strip()
        sys.stdout.write(json.dumps(test_key(a.id, key)))
    else:
        rep = json.load(open(a.report, encoding='utf-8'))
        open(os.path.join(os.path.dirname(a.report), 'report.html'), 'w', encoding='utf-8').write(render_html(rep))
        sys.stdout.write(json.dumps(rep, ensure_ascii=True))

if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except Exception as ex:
        sys.stdout.write(json.dumps({'Error': str(ex)}))
        sys.exit(2)
