# traceCORE 7.5 Phase H3b - matter inputs read for the wire-fraud profile. Standard library only.
#
#   python tcinputs.py email --in <file>   original email (.eml or Outlook .msg): headers, Message-ID, the servers it
#                                          passed, sender checks, attachments' names, sizes and SHA-256
#   python tcinputs.py doc   --in <file>   document version: Word/Excel/PowerPoint (2007+), PDF, older Office files
#   python tcinputs.py pay   --in <file>   payments and transactions (CSV): bank exports, QuickBooks audit log
#   python tcinputs.py leads --in <records.csv> [--key <type|value>]   linked leads of a matter (V75-Leads.ps1);
#                                          with --key, the record IDs of that lead
#
# Prints JSON: {Format, Sha256, Bytes, Facts:{...}, Notes:[...], Records:[{Time, Precision, Account, Address, Action,
# Detail, Ref}]}. Times: email and documents in UTC ("yyyy-MM-dd HH:mm:ss"); payments as written in the file.
# The file is only read. Attachments and documents are never opened by another program, run or rendered; an
# attachment is decoded in memory only to measure and hash it. Nothing is sent anywhere.
import sys, os, re, json, csv, io, zipfile, hashlib, struct, datetime, argparse
from email import policy
from email.parser import BytesParser, HeaderParser
from email.utils import getaddresses, parsedate_to_datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tcmail import Cfb, read_msg, parse_auth, parse_received, attachments_of, is_public  # noqa: E402

VERSION = '1.0.0'
MAX_BYTES = 200 * 1024 * 1024
UTC = datetime.timezone.utc


def sha256(b): return hashlib.sha256(b).hexdigest()


def fmt_utc(d):
    if d is None: return ''
    if d.tzinfo is None: d = d.replace(tzinfo=UTC)
    return d.astimezone(UTC).strftime('%Y-%m-%d %H:%M:%S')


def clean(s, n=300):
    s = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', '', str(s or '')).replace('\r', ' ').replace('\n', ' ').strip()
    return s[:n]


def rec(time, action, detail='', account='', address='', ref='', precision='second'):
    return {'Time': time, 'Precision': precision, 'Account': clean(account, 200), 'Address': clean(address, 100),
            'Action': clean(action, 200), 'Detail': clean(detail, 1500), 'Ref': clean(ref, 200)}


# ------------------------------------------------------------------ email originals
def addr_list(v):
    return ', '.join(a for _, a in getaddresses([str(v)]) if a) if v else ''


def first_addr(v):
    a = getaddresses([str(v)]) if v else []
    return a[0][1].lower() if a and a[0][1] else ''


def read_email(data, name):
    notes = []
    if data[:8] == b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
        fmt = 'msg'
        headers, subject, sender, to, _b, _h, atts = read_msg(data)
        if not headers.strip():
            notes.append('This Outlook message has no Internet headers (a draft, or saved from the sender\'s own mailbox): the servers it passed and the sender checks are not in it.')
        msg = HeaderParser(policy=policy.compat32).parsestr(headers or '')
        subj = msg.get('Subject') or subject
        frm = msg.get('From') or (sender[1] or sender[0])
        tos = msg.get('To') or to
    else:
        text = data[:4096].decode('utf-8', errors='ignore').lstrip()
        if not re.match(r'(Received|From|Subject|Return-Path|Authentication-Results|Delivered-To|Date|To|Message-ID|MIME-Version|X-[\w-]+|ARC-[\w-]+|DKIM-Signature):', text, re.I):
            raise ValueError('This does not look like an original email (.eml) or an Outlook message (.msg).')
        fmt = 'eml'
        msg = BytesParser(policy=policy.compat32).parsebytes(data)
        atts = attachments_of(msg)
        subj, frm, tos = msg.get('Subject'), msg.get('From'), msg.get('To')
    if msg.get('X-Forwarded-For') or re.match(r'^\s*(fw|fwd)\s*:', str(subj or ''), re.I):
        notes.append('This looks like a forward: its headers describe the forward, not the original message. Ask for the original (saved from the recipient\'s mailbox as .eml or .msg).')
    mid = clean(msg.get('Message-ID') or msg.get('Message-Id') or '', 300)
    sent = ''
    try:
        if msg.get('Date'): sent = fmt_utc(parsedate_to_datetime(str(msg.get('Date'))))
    except Exception:
        notes.append('The Date header could not be read: ' + clean(msg.get('Date'), 80))
    auth = parse_auth(msg)
    hops = parse_received(msg)
    origin = ''
    for h in hops:
        pub = [i for i in h['ips'] if is_public(i)]
        if pub: origin = pub[0]; break
    xip = clean(msg.get('X-Originating-IP') or '', 60).strip('[] ')
    if not origin and xip and is_public(xip): origin = xip
    fa = first_addr(frm); rt = first_addr(msg.get('Reply-To')); rp = first_addr(msg.get('Return-Path'))
    checks = 'SPF ' + (auth['spf'] or 'none') + ', DKIM ' + (auth['dkim'] or 'none') + ', DMARC ' + (auth['dmarc'] or 'none')
    if auth['dkim_d']: checks += ' (signed by ' + auth['dkim_d'] + ')'
    al = []
    for a in atts:
        b = a.get('data') or b''
        al.append({'Name': clean(a.get('name'), 200), 'Bytes': len(b), 'Sha256': sha256(b), 'Type': clean(a.get('mime'), 80)})
    parts = ['Message-ID ' + mid if mid else 'no Message-ID', 'From ' + addr_list(frm), 'To ' + addr_list(tos)]
    if rt and rt != fa: parts.append('Reply-To ' + rt + ' (differs from From)')
    elif rt: parts.append('Reply-To ' + rt)
    if rp: parts.append('Return-Path ' + rp)
    parts.append(checks)
    if origin: parts.append('first outside server ' + origin)
    if al: parts.append('attachments: ' + '; '.join(x['Name'] + ' (' + str(x['Bytes']) + ' bytes, SHA-256 ' + x['Sha256'] + ')' for x in al))
    records = []
    if sent:
        records.append(rec(sent, 'Email sent: ' + clean(subj, 150), '; '.join(parts), fa, origin, 'Date header'))
    else:
        notes.append('No sending time: the message is listed without a time.')
    for i, h in enumerate(hops):
        if not h['when']: continue
        ip = next((x for x in h['ips'] if is_public(x)), h['ips'][0] if h['ips'] else '')
        t = fmt_utc(datetime.datetime.fromisoformat(h['when']))
        records.append(rec(t, 'Email passed a server', 'hop ' + str(i + 1) + ' of ' + str(len(hops)) + ': from ' + clean(h['from'], 120) + ' by ' + clean(h['by'], 120) + '; Message-ID ' + mid, fa, ip, 'Received header ' + str(len(hops) - i)))
    for x in al:
        if sent:
            records.append(rec(sent, 'Email attachment: ' + x['Name'], str(x['Bytes']) + ' bytes; SHA-256 ' + x['Sha256'] + '; Message-ID ' + mid, fa, '', 'attachment ' + x['Name']))
    facts = {'Subject': clean(subj, 300), 'From': addr_list(frm), 'To': addr_list(tos), 'ReplyTo': rt, 'ReturnPath': rp, 'MessageId': mid,
             'Sent': sent, 'Spf': auth['spf'], 'Dkim': auth['dkim'], 'Dmarc': auth['dmarc'], 'DkimDomain': auth['dkim_d'],
             'Origin': origin, 'Hops': len(hops), 'Attachments': al}
    return fmt, facts, records, notes


# ------------------------------------------------------------------ document versions
def w3c(s):
    s = (s or '').strip()
    if not s: return None
    try:
        return datetime.datetime.fromisoformat(s.replace('Z', '+00:00'))
    except ValueError:
        return None


def ooxml(data):
    z = zipfile.ZipFile(io.BytesIO(data))
    names = set(z.namelist())
    def read(n):
        if n not in names: return ''
        i = z.getinfo(n)
        if i.file_size > 5 * 1024 * 1024: return ''
        return z.read(n).decode('utf-8', errors='ignore')
    core, app = read('docProps/core.xml'), read('docProps/app.xml')
    def tag(x, t):
        m = re.search(r'<(?:\w+:)?' + t + r'(?:\s[^>]*)?>(.*?)</(?:\w+:)?' + t + r'>', x, re.S)
        return re.sub(r'<[^>]+>', '', m.group(1)).strip() if m else ''
    kind = 'Word' if 'word/document.xml' in names else 'Excel' if 'xl/workbook.xml' in names else 'PowerPoint' if 'ppt/presentation.xml' in names else 'Office'
    return {'Kind': kind, 'Title': tag(core, 'title'), 'Author': tag(core, 'creator'), 'LastSavedBy': tag(core, 'lastModifiedBy'),
            'Created': w3c(tag(core, 'created')), 'Modified': w3c(tag(core, 'modified')), 'Printed': w3c(tag(core, 'lastPrinted')),
            'Revision': tag(core, 'revision'), 'Program': (tag(app, 'Application') + ' ' + tag(app, 'AppVersion')).strip(),
            'Company': tag(app, 'Company'), 'Template': tag(app, 'Template'), 'EditMinutes': tag(app, 'TotalTime'), 'Zoned': True}


def pdf_date(s):
    m = re.match(r"D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?([Zz+\-])?(\d{2})?'?(\d{2})?", s or '')
    if not m: return None, False
    y, mo, d, h, mi, se = (int(m.group(i) or dflt) for i, dflt in zip(range(1, 7), (0, 1, 1, 0, 0, 0)))
    try:
        dt = datetime.datetime(y, mo, d, h, mi, se)
    except ValueError:
        return None, False
    z = m.group(7)
    if z in ('Z', 'z'): return dt.replace(tzinfo=UTC), True
    if z in ('+', '-'):
        off = datetime.timedelta(hours=int(m.group(8) or 0), minutes=int(m.group(9) or 0))
        return dt.replace(tzinfo=datetime.timezone(off if z == '+' else -off)), True
    return dt.replace(tzinfo=UTC), False


def pdf_string(raw):
    raw = raw.strip()
    if raw.startswith('<') and not raw.startswith('<<'):
        try:
            b = bytes.fromhex(re.sub(r'[^0-9A-Fa-f]', '', raw[1:-1]))
            return b[2:].decode('utf-16-be', errors='ignore') if b[:2] == b'\xfe\xff' else b.decode('latin-1')
        except ValueError:
            return ''
    if raw.startswith('('):
        s = raw[1:-1] if raw.endswith(')') else raw[1:]
        s = re.sub(r'\\([nrtbf()\\])', lambda m: {'n': '\n', 'r': '\r', 't': '\t', 'b': '', 'f': ''}.get(m.group(1), m.group(1)), s)
        b = s.encode('latin-1', errors='ignore')
        return b[2:].decode('utf-16-be', errors='ignore') if b[:2] == b'\xfe\xff' else s
    return raw


def pdf(data):
    if not data.startswith(b'%PDF-'): raise ValueError('not a PDF')
    text = data.decode('latin-1')
    info = {}
    for key in ('Title', 'Author', 'Creator', 'Producer', 'CreationDate', 'ModDate'):
        vals = re.findall(r'/' + key + r'\s*(\((?:\\.|[^\\)])*\)|<[0-9A-Fa-f\s]*>)', text)
        if vals: info[key] = pdf_string(vals[-1])   # the last one: incremental saves append newer Info dictionaries
    xmp = {}
    m = re.search(r'<x:xmpmeta.*?</x:xmpmeta>', text, re.S)
    if m:
        x = m.group(0)
        for k, t in (('CreateDate', 'xmp:CreateDate'), ('ModifyDate', 'xmp:ModifyDate'), ('CreatorTool', 'xmp:CreatorTool'), ('Producer', 'pdf:Producer'), ('DocumentID', 'xmpMM:DocumentID'), ('InstanceID', 'xmpMM:InstanceID')):
            mm = re.search(t + r'\s*=\s*"([^"]*)"|<' + t + r'>([^<]*)</' + t + '>', x)
            if mm: xmp[k] = (mm.group(1) or mm.group(2) or '').strip()
    created, cz = pdf_date(info.get('CreationDate', ''))
    modified, mz = pdf_date(info.get('ModDate', ''))
    if created is None and xmp.get('CreateDate'): created, cz = w3c(xmp['CreateDate']), True
    if modified is None and xmp.get('ModifyDate'): modified, mz = w3c(xmp['ModifyDate']), True
    saves = len(re.findall(rb'%%EOF', data))
    return {'Kind': 'PDF', 'Title': info.get('Title', ''), 'Author': info.get('Author', ''), 'LastSavedBy': '',
            'Created': created, 'Modified': modified, 'Printed': None, 'Revision': '',
            'Program': ' / '.join(x for x in (info.get('Creator') or xmp.get('CreatorTool', ''), info.get('Producer') or xmp.get('Producer', '')) if x),
            'Company': '', 'Template': '', 'EditMinutes': '', 'Zoned': bool(cz and (modified is None or mz)),
            'Saves': saves, 'DocumentId': xmp.get('DocumentID', ''), 'InstanceId': xmp.get('InstanceID', ''),
            'Encrypted': bool(re.search(r'/Encrypt\s', text))}


def ole_summary(data):
    c = Cfb(data)
    ent = next((e for e in c.entries if e['name'] == '\x05SummaryInformation' and e['type'] == 2), None)
    kind = 'Word' if any(e['name'] == 'WordDocument' for e in c.entries) else 'Excel' if any(e['name'] in ('Workbook', 'Book') for e in c.entries) else 'PowerPoint' if any(e['name'] == 'PowerPoint Document' for e in c.entries) else 'Office'
    out = {'Kind': kind + ' (97-2003)', 'Title': '', 'Author': '', 'LastSavedBy': '', 'Created': None, 'Modified': None, 'Printed': None,
           'Revision': '', 'Program': '', 'Company': '', 'Template': '', 'EditMinutes': '', 'Zoned': True}
    if ent is None: return out
    s = c.stream(ent)
    if len(s) < 48: return out
    off = struct.unpack_from('<I', s, 44)[0]
    if off + 8 > len(s): return out
    n = struct.unpack_from('<I', s, off + 4)[0]
    for i in range(min(n, 64)):
        pid, po = struct.unpack_from('<II', s, off + 8 + i * 8)
        p = off + po
        if p + 8 > len(s): continue
        typ = struct.unpack_from('<I', s, p)[0]
        val = None
        if typ == 30:
            ln = struct.unpack_from('<I', s, p + 4)[0]
            val = s[p + 8:p + 8 + ln].split(b'\x00')[0].decode('cp1252', errors='ignore')
        elif typ == 64:
            ft = struct.unpack_from('<Q', s, p + 4)[0]
            if ft: val = datetime.datetime(1601, 1, 1, tzinfo=UTC) + datetime.timedelta(microseconds=ft // 10)
        elif typ == 3:
            val = struct.unpack_from('<i', s, p + 4)[0]
        names = {2: 'Title', 4: 'Author', 7: 'Template', 8: 'LastSavedBy', 9: 'Revision', 18: 'Program', 11: 'Printed', 12: 'Created', 13: 'Modified', 10: 'EditMinutes'}
        if pid in names and val is not None:
            k = names[pid]
            if k == 'EditMinutes' and isinstance(val, datetime.datetime): val = ''   # a duration stored as FILETIME
            if k in ('Printed', 'Created', 'Modified') and isinstance(val, datetime.datetime) and val.year < 1980: val = None
            out[k] = val if not isinstance(val, int) else str(val)
    return out


def read_doc(data, name):
    notes = []
    if data[:4] == b'PK\x03\x04':
        try: m = ooxml(data)
        except zipfile.BadZipFile: raise ValueError('The file is damaged (it is not a complete Office file).')
    elif data[:5] == b'%PDF-':
        m = pdf(data)
        if m.get('Saves', 0) > 1: notes.append('The PDF was saved ' + str(m['Saves']) + ' times (incremental updates): earlier versions may be inside it. A PDF tool can extract them; this reads only the newest details.')
        if m.get('Encrypted'): notes.append('The PDF is encrypted: its details may be unreadable here.')
    elif data[:8] == b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
        m = ole_summary(data)
    else:
        raise ValueError('Document versions reads Word, Excel and PowerPoint files (.docx, .xlsx, .pptx, .doc, .xls, .ppt) and PDF.')
    if not m.get('Zoned', True):
        notes.append('The file does not say which time zone its times are in: they are shown as UTC and marked "about".')
    h = sha256(data)
    prec = 'second' if m.get('Zoned', True) else 'about'
    base = name + '; SHA-256 ' + h + '; ' + m['Kind'] + ((' made with ' + m['Program']) if m.get('Program') else '')
    extra = '; '.join(x for x in (('revision ' + m['Revision']) if m.get('Revision') else '', ('title "' + clean(m['Title'], 120) + '"') if m.get('Title') else '',
                                  ('company ' + m['Company']) if m.get('Company') else '', ('saved ' + str(m['Saves']) + ' times') if m.get('Saves', 0) > 1 else '',
                                  ('PDF ID ' + m['DocumentId']) if m.get('DocumentId') else '') if x)
    det = base + ('; ' + extra if extra else '')
    records = []
    if m.get('Created'): records.append(rec(fmt_utc(m['Created']), 'Document created: ' + name, det, m.get('Author', ''), '', 'created (document properties)', prec))
    if m.get('Modified'): records.append(rec(fmt_utc(m['Modified']), 'Document last saved: ' + name, det, m.get('LastSavedBy') or m.get('Author', ''), '', 'last saved (document properties)', prec))
    if m.get('Printed'): records.append(rec(fmt_utc(m['Printed']), 'Document last printed: ' + name, det, '', '', 'last printed (document properties)', prec))
    if not records: notes.append('The file holds no dates of its own (created, saved). Its fingerprint is still recorded.')
    facts = {k: (fmt_utc(v) if isinstance(v, datetime.datetime) else v) for k, v in m.items()}
    facts['Name'] = name; facts['Sha256'] = h
    return m['Kind'], facts, records, notes


# ------------------------------------------------------------------ payments and transactions
REF_COL = re.compile(r'(ref|reference|confirmation|conf\b|conf #|conf\.|trace|imad|omad|check ?(no|num|#)|wire ?(no|num|#|id)|transaction ?(id|no|number)|fed ?ref|num$|^no\.?$)', re.I)
REF_TEXT = re.compile(r'\b(?:ref(?:erence)?|confirmation|conf|trace|imad|omad|wire|fed ?ref|transaction id)\s*(?:no\.?|number|#|id)?\s*[:#]?\s*([A-Z0-9][A-Z0-9\-]{5,40})', re.I)
TIME_COLS = ('date changed', 'date/time', 'datetime', 'timestamp', 'time stamp', 'date & time', 'posted date', 'posting date', 'transaction date', 'date', 'effective date', 'value date')


def parse_when(s):
    s = (s or '').strip()
    if not s: return '', ''
    s2 = re.sub(r'\s+(?:[A-Z][a-z]+ ){1,3}(?:Standard|Daylight) Time$|\s+(?:EST|EDT|CST|CDT|MST|MDT|PST|PDT)$', '', s)
    for f in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%dT%H:%M:%S', '%m/%d/%Y %I:%M:%S %p', '%m/%d/%Y %I:%M %p', '%m/%d/%Y %H:%M:%S', '%m/%d/%Y %H:%M',
              '%b %d, %Y %I:%M:%S %p', '%b %d, %Y %I:%M %p', '%b %d, %Y %I:%M:%S %p', '%m/%d/%y %I:%M %p'):
        try: return datetime.datetime.strptime(s2.replace(' am', ' AM').replace(' pm', ' PM'), f).strftime('%Y-%m-%d %H:%M:%S'), 'second' if '%S' in f else 'minute'
        except ValueError: pass
    for f in ('%Y-%m-%d', '%m/%d/%Y', '%m/%d/%y', '%b %d, %Y', '%d-%b-%Y'):
        try: return datetime.datetime.strptime(s2, f).strftime('%Y-%m-%d 00:00:00'), 'date only'
        except ValueError: pass
    return '', ''


def read_pay(data, name):
    notes = []
    text = data.decode('utf-8-sig', errors='replace')
    lines = text.splitlines()
    # skip report titles above the header row (QuickBooks puts the company name and report name first)
    start = 0
    for i, l in enumerate(lines[:30]):
        low = l.lower()
        if l.count(',') >= 2 and any(c in low for c in ('date', 'time')): start = i; break
    rows = list(csv.reader(lines[start:]))
    if not rows: raise ValueError('The file is empty.')
    head = [h.strip() for h in rows[0]]
    low = [h.lower() for h in head]
    def col(*names):
        for n in names:
            if n in low: return low.index(n)
        return -1
    tcol = next((low.index(n) for n in TIME_COLS if n in low), -1)
    if tcol < 0: raise ValueError('No date column found. Payments and transactions reads CSV exports with a date column (bank exports, QuickBooks audit log).')
    is_qbo = 'date changed' in low and 'user' in low and 'event' in low
    ucol = col('user', 'changed by', 'username', 'entered by', 'last modified by')
    ecol = col('event', 'action', 'transaction type', 'type')
    ncol = col('name', 'payee', 'beneficiary', 'vendor', 'customer', 'counterparty')
    dcol = col('description', 'memo', 'details', 'memo/description', 'history', 'narrative')
    acol = col('amount', 'debit', 'withdrawal', 'withdrawals', 'debit amount')
    ccol = col('credit', 'deposit', 'deposits', 'credit amount')
    tdcol = col('date') if is_qbo else -1
    rcols = [i for i, h in enumerate(head) if REF_COL.search(h) and i not in (tcol, acol, ccol)]
    records, refs = [], set()
    for n, r in enumerate(rows[1:], start=start + 2):
        if not any(x.strip() for x in r): continue
        g = lambda i: r[i].strip() if 0 <= i < len(r) else ''
        when, prec = parse_when(g(tcol))
        if not when:
            continue
        rr = []
        for i in rcols:
            v = g(i)
            if v and re.match(r'^[A-Za-z0-9][A-Za-z0-9\-/]{2,40}$', v): rr.append(v)
        for v in REF_TEXT.findall(' '.join((g(dcol), g(ecol), g(ncol)))):
            if any(ch.isdigit() for ch in v): rr.append(v)
        rr = list(dict.fromkeys(rr))
        refs.update(rr)
        amt = g(acol) or (('credit ' + g(ccol)) if g(ccol) else '')
        action = g(ecol) or g(dcol) or ('Payment' if g(acol) else 'Transaction')
        desc = g(dcol) if g(ecol) else ''
        det = '; '.join(x for x in ((g(ncol)), ('amount ' + amt) if amt else '', ('dated ' + g(tdcol)) if g(tdcol) else '', desc) if x)
        if rr: det = (det + '; ' if det else '') + '; '.join('Ref ' + x for x in rr)
        records.append(rec(when, action, det, g(ucol), '', 'line ' + str(n), prec))
    if not records: raise ValueError('No rows with a readable date were found.')
    fmt = 'QuickBooks Online audit log' if is_qbo else 'transactions (CSV)'
    if is_qbo: notes.append('QuickBooks audit log: times are as QuickBooks wrote them, in the company\'s time zone (set the source\'s time zone to match).')
    return fmt, {'Rows': len(records), 'References': sorted(refs), 'Columns': head}, records, notes


# ------------------------------------------------------------------ linked leads (keys shared across sources)
import ipaddress
LEAD_SKIP_ACC = {'', '-', 'n/a', 'none', 'system', 'local service', 'network service', 'nt authority\\system', 'anonymous', 'unknown', 'administrator'}
RX_REPLY = re.compile(r'(?i)reply-to\s+([^\s;,]+@[^\s;,]+)')
RX_MSGID = re.compile(r'<([^<>\s@]{1,200}@[^<>\s]{1,200})>')
RX_REF = re.compile(r'\bRef ([A-Za-z0-9][A-Za-z0-9\-/]{2,40})')
RX_SHA = re.compile(r'\b[0-9a-fA-F]{64}\b')
RX_IPTXT = re.compile(r'(?i)\b(?:ip|address|client|from|origin|server)\W{1,3}((?:\d{1,3}\.){3}\d{1,3})\b')
_ipc = {}


def lead_ip(s):
    if s in _ipc: return _ipc[s]
    ok = False
    try:
        a = ipaddress.ip_address(s)
        ok = not (a.is_private and not (a.version == 4 and (s.startswith('192.0.2.') or s.startswith('198.51.100.') or s.startswith('203.0.113.'))))             and not a.is_loopback and not a.is_link_local and not a.is_multicast and not a.is_unspecified and not a.is_reserved
        if a.version == 4 and a in ipaddress.ip_network('100.64.0.0/10'): ok = False
    except ValueError:
        ok = False
    _ipc[s] = ok
    return ok


def lead_keys(r):
    k = set()
    addr = (r.get('Address') or '').strip().strip('[]')
    if addr and lead_ip(addr): k.add('ip|' + addr.lower())
    acc = (r.get('Account') or '').strip().lower()
    if acc not in LEAD_SKIP_ACC and not acc.endswith('$'): k.add('account|' + acc)
    det = r.get('Detail') or ''
    txt = (r.get('Action') or '') + ' ' + det
    for m in RX_REPLY.findall(txt): k.add('account|' + m.lower())
    for m in RX_MSGID.findall(txt): k.add('msgid|<' + m.lower() + '>')
    for m in RX_REF.findall(txt): k.add('ref|' + m.upper())
    for m in REF_TEXT.findall(txt):
        if any(c.isdigit() for c in m): k.add('ref|' + m.upper())
    for m in RX_SHA.findall(txt): k.add('sha|' + m.lower())
    for m in RX_IPTXT.findall(det):
        if lead_ip(m): k.add('ip|' + m)
    return k


def search_records(path, text, limit=60):
    words = [w for w in text.lower().split() if w]
    out = []
    with open(path, newline='', encoding='utf-8-sig') as f:
        for r in csv.DictReader(f):
            hay = ' '.join((r.get(c) or '') for c in ('Start', 'SourceCode', 'Kind', 'RecordLabel', 'Account', 'Address', 'Action', 'Detail', 'Person', 'Computer')).lower()
            if all(w in hay for w in words):
                out.append({c: (r.get(c) or '') for c in ('RecordId', 'Start', 'Utc', 'Precision', 'SourceCode', 'Side', 'Kind', 'RecordLabel', 'Account', 'Address', 'Action', 'Detail', 'Computer', 'Person')})
                if len(out) >= limit: break
    return {'Records': out}


def read_leads(path, key=None, ids=None, show=200, max_per_key=5000):
    by, rows, full, want = {}, [], {}, set(ids or [])
    with open(path, newline='', encoding='utf-8-sig') as f:
        for r in csv.DictReader(f):
            if (r.get('Hold') or '') == 'yes': continue
            i = len(rows)
            rows.append((r.get('RecordId') or '', r.get('SourceCode') or '', r.get('Side') or '', r.get('Utc') or r.get('Start') or '', r.get('Start') or ''))
            ks = lead_keys(r)
            for kk in ks:
                lst = by.setdefault(kk, [])
                if len(lst) <= max_per_key: lst.append(i)
            if (key is not None and key in ks) or rows[i][0] in want:
                full[i] = {c: (r.get(c) or '') for c in ('RecordId', 'Start', 'Utc', 'Precision', 'SourceCode', 'Side', 'Kind', 'RecordLabel', 'Account', 'Address', 'Action', 'Detail', 'Computer', 'Person')}
    if key is not None:
        ix = sorted(by.get(key, []), key=lambda j: (rows[j][3], rows[j][0]))
        sel = ix[:show] + [i for i in full if rows[i][0] in want and i not in ix[:show]]
        return {'Key': key, 'Total': len(ix), 'Records': [full[i] for i in sorted(set(sel), key=lambda j: (rows[j][3], rows[j][0])) if i in full]}
    if ids:
        return {'Records': [full[i] for i in sorted(full)]}
    out = []
    for kk, ix in by.items():
        if len(ix) < 2 or len(ix) > max_per_key: continue
        codes, sides = {}, set()
        for i in ix:
            codes[rows[i][1]] = codes.get(rows[i][1], 0) + 1; sides.add(rows[i][2])
        if len(codes) < 2: continue
        ut = sorted(rows[i][3] for i in ix if rows[i][3])
        span = -1.0
        if len(ut) >= 2:
            try: span = round((datetime.datetime.strptime(ut[-1], '%Y-%m-%d %H:%M:%S') - datetime.datetime.strptime(ut[0], '%Y-%m-%d %H:%M:%S')).total_seconds() / 60, 1)
            except ValueError: pass
        st = sorted(rows[i][4] for i in ix if rows[i][4])
        t, v = kk.split('|', 1)
        out.append({'Key': kk, 'Type': t, 'Value': v, 'Sources': len(codes), 'Records': len(ix), 'Sides': sorted(sides),
                    'Codes': [{'Code': c, 'Records': codes[c]} for c in sorted(codes)], 'First': st[0] if st else '', 'Last': st[-1] if st else '', 'SpanMinutes': span})
    rank = {'msgid': 0, 'ref': 1, 'sha': 2, 'ip': 3, 'account': 4}
    out.sort(key=lambda x: (-x['Sources'], x['SpanMinutes'] if x['SpanMinutes'] >= 0 else float('inf'), rank.get(x['Type'], 9), x['Value']))
    return {'Rows': len(rows), 'Leads': out}


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument('action', choices=['email', 'doc', 'pay', 'leads', 'version'])
    ap.add_argument('--in', dest='inp'); ap.add_argument('--name'); ap.add_argument('--key'); ap.add_argument('--ids'); ap.add_argument('--search')
    a = ap.parse_args(argv)
    if a.action == 'version':
        print(json.dumps({'Version': VERSION})); return
    if a.action == 'leads' and a.search is not None:
        print(json.dumps(search_records(a.inp, a.search), ensure_ascii=True)); return
    if a.action == 'leads':
        print(json.dumps(read_leads(a.inp, a.key, [x for x in (a.ids or '').split(',') if x]), ensure_ascii=True)); return
    size = os.path.getsize(a.inp)
    if size > MAX_BYTES: raise ValueError('The file is larger than 200 MB.')
    data = open(a.inp, 'rb').read()
    name = a.name or os.path.basename(a.inp)
    fn = {'email': read_email, 'doc': read_doc, 'pay': read_pay}[a.action]
    fmt, facts, records, notes = fn(data, name)
    print(json.dumps({'Engine': 'tcinputs ' + VERSION, 'Format': fmt, 'Name': name, 'Sha256': sha256(data), 'Bytes': len(data),
                      'Facts': facts, 'Notes': notes, 'Records': records}, ensure_ascii=True))


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except Exception as ex:
        sys.stdout.write(json.dumps({'Error': str(ex)}))
        sys.exit(2)
