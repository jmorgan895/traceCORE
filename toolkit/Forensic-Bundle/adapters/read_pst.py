"""Remote Access Review 5.9 - classic Outlook PST/OST reader (replaces XstReader/XstExport, which Microsoft Defender quarantines).

Read-only parser for COPIES of .pst/.ost files using libpff (pypff, LGPL-3.0+, bundled in tools/pypff).
Writes, for each mailbox file:
  messages.jsonl      every message: folder, times (UTC), sender, recipients, subject, transport headers,
                      attachment names/sizes, plain-text body (capped), review hints
  in-window.jsonl     the same records whose delivery/submit time falls in --start/--end (no body)
  recovered.jsonl     orphan (deleted but recoverable) items libpff can still read
  status.json         counts, errors, limits
Nothing is decrypted, no attachment is opened or saved, no network is used.

5.9 adds --mode select: reads the live mailbox file read-only and exports ONLY messages that meet the incident
rules (as .eml), plus counts. --select-jsonl applies the same rules to Teams / new Outlook records.
"""
import sys, os, json, re, argparse, datetime, traceback

HERE = os.path.dirname(os.path.abspath(__file__))
# traceCORE 7.2: libpff (LGPL) is not shipped; it is linked by the user in Settings > Components (addons\Tools\libpff).
_tc_root = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
for _p in (os.path.join(_tc_root, 'addons', 'Tools', 'libpff'), os.path.join(os.path.dirname(HERE), 'tools', 'pypff'), os.path.join(os.path.dirname(HERE), 'pypff'), os.path.join(HERE, 'pypff')):
    if os.path.isdir(_p):
        sys.path.insert(0, _p)
import pypff  # noqa: E402

BODY_CAP = 262144
MAX_MESSAGES = 200000
RISKY_EXT = re.compile(r'\.(exe|scr|js|jse|vbs|vbe|wsf|hta|lnk|iso|img|vhd|msi|bat|cmd|ps1|zip|rar|7z|html?|one|docm|xlsm)$', re.I)
HINT_WORDS = re.compile(r'(?i)\b(verification code|security code|one[- ]time|passcode|\bOTP\b|\b2fa\b|mfa|authenticat|rsa|securid|token|password|log ?in|sign ?in|verify|account (locked|suspended)|wire|ach|payment|invoice|remote (support|session|access)|screenconnect|anydesk|teamviewer|quick ?assist|docusign|bank)')
IP_URL = re.compile(r'https?://\d{1,3}(?:\.\d{1,3}){3}')
HDR = re.compile(r'^(From|To|Cc|Reply-To|Return-Path|Message-ID|Date|Received-SPF|Authentication-Results):\s*(.*(?:\r?\n[ \t].*)*)', re.I | re.M)


def t(v):
    if v is None:
        return None
    try:
        if isinstance(v, datetime.datetime):
            return v.replace(tzinfo=datetime.timezone.utc).isoformat().replace('+00:00', 'Z')
    except Exception:
        pass
    return None


def text(v, cap=None):
    if v is None:
        return ''
    if isinstance(v, bytes):
        for enc in ('utf-8', 'cp1252', 'latin-1'):
            try:
                v = v.decode(enc)
                break
            except Exception:
                continue
    v = str(v).replace('\x00', '')
    return v[:cap] if cap else v


def get(obj, name, default=None):
    try:
        return getattr(obj, name)
    except Exception:
        return default


def headers(h):
    out = {}
    for m in HDR.finditer(h or ''):
        out.setdefault(m.group(1).lower(), re.sub(r'\s+', ' ', m.group(2)).strip()[:1000])
    return out


def record(msg, folder, source, recovered=False):
    subject = text(get(msg, 'subject'))
    sender = text(get(msg, 'sender_name'))
    th = text(get(msg, 'transport_headers'), 65536)
    hd = headers(th)
    body = text(get(msg, 'plain_text_body'), BODY_CAP)
    html_note = ''
    if not body:
        html = text(get(msg, 'html_body'), BODY_CAP)
        if html:
            body = re.sub(r'(?s)<[^>]+>', ' ', html)
            html_note = 'body taken from HTML (tags removed)'
    atts = []
    try:
        for i in range(get(msg, 'number_of_attachments', 0) or 0):
            a = msg.get_attachment(i)
            name = text(get(a, 'long_filename')) or ''
            size = get(a, 'size', None)
            atts.append({'Name': name, 'Bytes': size})
    except Exception as e:
        atts.append({'Name': '(attachment list unreadable: %s)' % e, 'Bytes': None})
    delivery = t(get(msg, 'delivery_time'))
    submit = t(get(msg, 'client_submit_time'))
    created = t(get(msg, 'creation_time'))
    hints = []
    blob = ' '.join([subject, sender, hd.get('from', ''), body[:20000]])
    m = HINT_WORDS.search(blob)
    if m:
        hints.append('wording: ' + m.group(0).lower())
    if IP_URL.search(body):
        hints.append('link to an IP address')
    if any(RISKY_EXT.search(a.get('Name') or '') for a in atts):
        hints.append('risky attachment type')
    auth = hd.get('authentication-results', '') + ' ' + hd.get('received-spf', '')
    if re.search(r'(?i)\b(fail|softfail)\b', auth):
        hints.append('header reports SPF/DKIM/DMARC fail')
    return {
        'Application': 'Classic Outlook', 'Source': source, 'Folder': folder, 'Recovered': recovered,
        'Identifier': get(msg, 'identifier'), 'TimeUtc': delivery or submit or created,
        'TimeMeaning': 'delivery time' if delivery else ('client submit time' if submit else 'creation time'),
        'DeliveryUtc': delivery, 'SubmitUtc': submit, 'CreatedUtc': created, 'ModifiedUtc': t(get(msg, 'modification_time')),
        'Sender': sender, 'From': hd.get('from', ''), 'To': hd.get('to', ''), 'Cc': hd.get('cc', ''), 'ReplyTo': hd.get('reply-to', ''),
        'ReturnPath': hd.get('return-path', ''), 'MessageId': hd.get('message-id', ''), 'Subject': subject,
        'Attachments': atts, 'Indicators': hints, 'BodyNote': html_note, 'Body': body, 'TransportHeaders': th,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--input', default='')
    ap.add_argument('--output', required=True)
    ap.add_argument('--start', default='1601-01-01T00:00:00Z', help='UTC ISO start (inclusive)')
    ap.add_argument('--end', default='9999-01-01T00:00:00Z', help='UTC ISO end (exclusive)')
    ap.add_argument('--format', choices=['rich', 'bundle'], default='rich',
                    help='bundle = same messages.jsonl/coverage.json layout the toolkit\'s Outlook/Teams analysis reads')
    ap.add_argument('--max-messages', type=int, default=MAX_MESSAGES)
    ap.add_argument('--mode', choices=['full', 'select'], default='full')
    ap.add_argument('--select-jsonl', default='')
    ap.add_argument('--terms-file', default='')
    ap.add_argument('--lookback-days', type=int, default=60)
    ap.add_argument('--max-export', type=int, default=500)
    ap.add_argument('--attachment-cap-mb', type=int, default=25)
    ap.add_argument('--source-label', default='')
    ap.add_argument('--read-method', default='read in place (read-only)')
    ap.add_argument('--no-hash', action='store_true')
    a = ap.parse_args()
    if a.select_jsonl:
        return select_jsonl_main(a)
    if a.mode == 'select':
        return select_main(a)
    os.makedirs(a.output, exist_ok=True)
    start = a.start.replace('+00:00', 'Z')
    end = a.end.replace('+00:00', 'Z')
    st = {'Input': a.input, 'Reader': 'libpff ' + pypff.get_version(), 'Messages': 0, 'InWindow': 0, 'Recovered': 0,
          'Folders': 0, 'Errors': [], 'Limited': False, 'StartUtc': start, 'EndUtc': end}
    f = pypff.file()
    try:
        f.open(a.input)
    except Exception as e:
        st['Errors'].append('Cannot open: %s' % e)
        json.dump(st, open(os.path.join(a.output, 'status.json'), 'w'), indent=1)
        return 2
    allf = open(os.path.join(a.output, 'messages.jsonl'), 'w', encoding='utf-8')
    winf = open(os.path.join(a.output, 'in-window.jsonl'), 'w', encoding='utf-8')
    recf = open(os.path.join(a.output, 'recovered.jsonl'), 'w', encoding='utf-8')

    def bundle_row(r):
        tm = r['TimeUtc'] or ''
        return {'MessageId': r['MessageId'], 'RecordId': '%08x' % (r['Identifier'] or 0), 'Folder': r['Folder'],
                'Subject': r['Subject'], 'From': r['From'] or r['Sender'], 'To': r['To'], 'TimeUtc': tm, 'RawTime': tm,
                'TimeMeaning': ('Mailbox delivery time' if r['TimeMeaning'] == 'delivery time' else ('Mailbox submitted time' if r['TimeMeaning'] == 'client submit time' else 'Unknown')) if tm else 'Unknown',
                'Body': r['Body'], 'BodyTruncated': len(r['Body']) >= BODY_CAP, 'Headers': r['TransportHeaders'],
                'Attachments': [{'Name': x.get('Name') or '', 'Size': x.get('Bytes') or 0, 'Mime': '', 'Meaning': 'Metadata only; not executed, decrypted or malware-scanned'} for x in r['Attachments']],
                'Recovered': r['Recovered']}

    def emit(r):
        allf.write(json.dumps(bundle_row(r) if a.format == 'bundle' else r, ensure_ascii=False) + '\n')
        tu = (r['TimeUtc'] or '').replace('+00:00', 'Z')
        if tu and start <= tu[:len(start)] < end or (tu and start <= tu < end):
            st['InWindow'] += 1
            w = {k: v for k, v in r.items() if k not in ('Body', 'TransportHeaders')}
            winf.write(json.dumps(w, ensure_ascii=False) + '\n')

    def walk(folder, path, depth=0):
        if depth > 40 or st['Messages'] >= a.max_messages:
            st['Limited'] = st['Limited'] or st['Messages'] >= a.max_messages
            return
        st['Folders'] += 1
        n = get(folder, 'number_of_sub_messages', 0) or 0
        for i in range(n):
            if st['Messages'] >= a.max_messages:
                st['Limited'] = True
                return
            try:
                m = folder.get_sub_message(i)
                if get(m, 'subject', None) is None and not hasattr(m, 'sender_name'):
                    continue
                emit(record(m, path, os.path.basename(a.input)))
                st['Messages'] += 1
            except Exception as e:
                if len(st['Errors']) < 200:
                    st['Errors'].append('%s message %d: %s' % (path, i, e))
        for i in range(get(folder, 'number_of_sub_folders', 0) or 0):
            try:
                s = folder.get_sub_folder(i)
                walk(s, path + '/' + text(get(s, 'name')), depth + 1)
            except Exception as e:
                if len(st['Errors']) < 200:
                    st['Errors'].append('%s folder %d: %s' % (path, i, e))

    try:
        root = f.get_root_folder()
        walk(root, '', 0)
        for i in range(get(f, 'number_of_orphan_items', 0) or 0):
            try:
                it = f.get_orphan_item(i)
                if hasattr(it, 'sender_name') or hasattr(it, 'subject'):
                    r = record(it, '(recovered / orphan item)', os.path.basename(a.input), True)
                    recf.write(json.dumps(r, ensure_ascii=False) + '\n')
                    st['Recovered'] += 1
                    emit(r)
            except Exception as e:
                if len(st['Errors']) < 200:
                    st['Errors'].append('orphan %d: %s' % (i, e))
    except Exception as e:
        st['Errors'].append('Walk failed: %s' % traceback.format_exc(limit=2))
    finally:
        for h in (allf, winf, recf):
            h.close()
        f.close()
    json.dump(st, open(os.path.join(a.output, 'status.json'), 'w'), indent=1)
    if a.format == 'bundle':
        status = 'Partial allocated mailbox parse' if (st['Limited'] or st['Errors']) else 'Allocated mailbox parse completed'
        cov = {'Status': status, 'Messages': st['Messages'], 'Folders': st['Folders'], 'Limited': st['Limited'], 'Errors': st['Errors'],
               'RecoveredOrphanItems': st['Recovered'], 'Reader': st['Reader'],
               'Meaning': 'Read-only PST/OST parse (libpff) of an acquired copy, including orphan items libpff can recover. Not complete server history, click/read proof, or attachment malware scan.'}
        json.dump(cov, open(os.path.join(a.output, 'coverage.json'), 'w', encoding='utf-8'), indent=1)
    return 0


# ---------------------------------------------------------------------------------------------------------------
# 5.9 SELECT MODE: read the mailbox where it sits (read-only) and export ONLY messages that meet the incident rules.
# Nothing in the mailbox is moved, flagged, marked read or deleted: libpff opens the file read-only and never writes.
# Unselected messages are never written anywhere; only counts (per folder / per day) are kept.
# ---------------------------------------------------------------------------------------------------------------
import hashlib, csv  # noqa: E402
from email.message import EmailMessage  # noqa: E402
from email import policy as _policy  # noqa: E402
from email.parser import HeaderParser  # noqa: E402

RULES = [
    # (category, weight, regex)  weight = points when found in subject/sender/recipients; body-only hits score 1
    ('bank', 5, r'\bbank(ing)?\b'),
    ('code or sign-in', 3, r'verification code|security code|one[- ]time (?:code|pass(?:code|word))|passcode|\botp\b|\b2fa\b|\bmfa\b|two[- ]factor|multi[- ]factor|\brsa\b|securid|authenticator|soft ?token|\btoken code\b|verify your|confirm your (?:identity|account)|account (?:is )?(?:locked|suspended|disabled)|unusual (?:sign[- ]?in|activity)|reset (?:your )?password|password (?:reset|expir)'),
    ('remote access', 4, r'screenconnect|connectwise control|anydesk|teamviewer|quick ?assist|remote (?:support|session|access|desktop)|logmein|splashtop|rustdesk|ultraviewer|support\.\w+\.com/join'),
    ('money movement', 2, r'\bach\b|\bwire\b|wire transfer|payroll|beneficiary|routing number|account number|direct deposit|bank (?:details|information|change)|payment (?:batch|file|approval)|remittance'),
    ('document or share lure', 2, r'docusign|docsend|adobe sign|shared (?:a file |a document )?with you|new file shared|sharepoint|onedrive|wetransfer|dropbox|view (?:the )?document|secure message'),
]
RULES = [(c, w, re.compile(r'(?i)(?:' + p + r')')) for c, w, p in RULES]
THRESHOLD = 3


def load_terms(path):
    out = []
    if path and os.path.isfile(path):
        for line in open(path, encoding='utf-8-sig'):
            for part in re.split(r'[;\r\n]', line):
                s = part.strip()
                if len(s) >= 3:
                    out.append(s)
    return sorted(set(out), key=str.lower)


def iso(s):
    return (s or '').replace('+00:00', 'Z')


def score_item(fields, body, urls, att_names, auth_hdr, terms):
    """fields = subject/sender/recipient text (full weight); body = message text (lower weight). Returns (score, reasons, strong)."""
    reasons, score, strong = [], 0, False
    head = ' '.join(fields)
    for t in terms:
        rx = re.compile(re.escape(t), re.I)
        if rx.search(head) or rx.search(body):
            reasons.append('examiner search term: ' + t)
            score += 5
            strong = True
    for cat, w, rx in RULES:
        m = rx.search(head)
        if m:
            reasons.append('%s wording in subject/sender: "%s"' % (cat, m.group(0)))
            score += w
            strong = strong or cat == 'bank'
            continue
        m = rx.search(body)
        if m:
            reasons.append('%s wording in message text: "%s"' % (cat, m.group(0)))
            score += 5 if cat == 'bank' else 1
            strong = strong or cat == 'bank'
    if any(IP_URL.match(u) for u in urls) or IP_URL.search(body):
        reasons.append('link to a bare IP address')
        score += 3
    risky = [n for n in att_names if RISKY_EXT.search(n or '')]
    if risky:
        reasons.append('attachment type often used to deliver malware: ' + ', '.join(risky[:5]))
        score += 3
    if re.search(r'(?i)\b(?:spf|dkim|dmarc)\s*=\s*(?:fail|softfail)\b|received-spf:\s*(?:fail|softfail)', auth_hdr or ''):
        reasons.append('message headers record an SPF/DKIM/DMARC failure')
        score += 2
    return score, reasons, strong


def window_test(tu, start, end, early):
    if not tu:
        return 'no date'
    tu = iso(tu)
    if start <= tu < end:
        return 'in period'
    if early <= tu < start:
        return 'before period'
    return 'outside'


def sha256_file(path, chunk=4 << 20):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        while True:
            b = fh.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest().upper()


SKIP_HDR = {'content-type', 'content-transfer-encoding', 'mime-version', 'content-disposition', 'content-id'}


def build_eml(msg, rec, reasons, att_cap):
    em = EmailMessage(policy=_policy.default.clone(max_line_length=998))
    th = rec['TransportHeaders']
    copied = False
    if th:
        try:
            parsed = HeaderParser(policy=_policy.compat32).parsestr(th)
            for k, v in parsed.items():
                if k.lower() in SKIP_HDR:
                    continue
                try:
                    em[k] = str(v).replace('\r', '').replace('\n', ' ')
                    copied = True
                except Exception:
                    continue
        except Exception:
            copied = False
    if not copied:
        for k, v in (('From', rec['From'] or rec['Sender']), ('To', rec['To']), ('Cc', rec['Cc']), ('Subject', rec['Subject'])):
            if v:
                try:
                    em[k] = v
                except Exception:
                    pass
    em['X-RAR-Export'] = ('Remote Access Review 5.9 selective export. Rebuilt from the Outlook data file by libpff (read-only). '
                          'Headers are the stored transport headers' + ('' if copied else ' (none stored; basic fields only)') + '; '
                          'body and attachments are the stored content. Not the original server copy.')
    em['X-RAR-Source'] = '%s | folder %s | item %s' % (rec['Source'], rec['Folder'] or '/', rec['Identifier'])
    em['X-RAR-Time'] = '%s (%s)' % (rec['TimeUtc'] or 'none', rec['TimeMeaning'])
    for r in reasons[:12]:
        em['X-RAR-Selected-Because'] = r[:300]
    plain = text(get(msg, 'plain_text_body'))
    html = text(get(msg, 'html_body'))
    if plain:
        em.set_content(plain)
        if html:
            em.add_alternative(html, subtype='html')
    elif html:
        em.set_content(html, subtype='html')
    else:
        em.set_content('(no text body stored in the mailbox for this item)')
    atts = []
    n = get(msg, 'number_of_attachments', 0) or 0
    for i in range(n):
        entry = {'Name': '', 'Bytes': None, 'SHA256': '', 'Exported': False, 'Note': ''}
        try:
            a = msg.get_attachment(i)
            name = text(get(a, 'long_filename')) or ('attachment-%d.bin' % (i + 1))
            size = get(a, 'size', None)
            entry['Name'], entry['Bytes'] = name, size
            if size is None or size <= 0:
                entry['Note'] = 'embedded item or no data; not exported'
            elif size > att_cap:
                entry['Note'] = 'larger than %d MB; listed only' % (att_cap >> 20)
            else:
                a.seek_offset(0, os.SEEK_SET)
                data = a.read_buffer(size)
                entry['SHA256'] = hashlib.sha256(data).hexdigest().upper()
                em.add_attachment(data, maintype='application', subtype='octet-stream', filename=name)
                entry['Exported'] = True
        except Exception as e:
            entry['Note'] = 'could not read: %s' % e
        atts.append(entry)
    return em, atts


def select_main(a):
    os.makedirs(a.output, exist_ok=True)
    start, end = iso(a.start), iso(a.end)
    early = (datetime.datetime.fromisoformat(start.replace('Z', '+00:00')) - datetime.timedelta(days=a.lookback_days)).astimezone(datetime.timezone.utc).isoformat().replace('+00:00', 'Z')
    terms = load_terms(a.terms_file)
    summ = {'Tool': 'read_pst select (libpff %s)' % pypff.get_version(), 'Mode': 'select',
            'Mailbox': a.source_label or a.input, 'ReadFrom': a.input, 'ReadMethod': a.read_method,
            'PeriodStartUtc': start, 'PeriodEndUtcExcluded': end, 'EarlyBankWindowStartUtc': early,
            'Rules': [c for c, _, _ in RULES], 'ExaminerTerms': terms, 'ScoreThreshold': THRESHOLD, 'MaxExport': a.max_export,
            'Counts': {'MessagesRead': 0, 'InPeriod': 0, 'MetRules': 0, 'Exported': 0, 'MetRulesNotExported': 0, 'Recovered': 0},
            'PerFolder': {}, 'PerDayInPeriod': {}, 'Errors': [], 'Limited': False}
    st0 = os.stat(a.input)
    summ['Before'] = {'Bytes': st0.st_size, 'LastWriteUtc': datetime.datetime.fromtimestamp(st0.st_mtime, datetime.timezone.utc).isoformat()}
    if not a.no_hash:
        try:
            summ['Before']['SHA256'] = sha256_file(a.input)
        except Exception as e:
            summ['Before']['SHA256'] = 'not readable for hashing: %s' % e
    f = pypff.file()
    try:
        f.open(a.input)  # read-only open
    except Exception as e:
        summ['Errors'].append('Cannot open the mailbox file (Outlook may be running and holding it, or the file is damaged): %s' % e)
        json.dump(summ, open(os.path.join(a.output, 'scan-summary.json'), 'w', encoding='utf-8'), indent=1)
        return 3
    cands = []  # (score, time, msgobj-locator, rec, reasons)

    def consider(m, path, recovered):
        r = record(m, path, a.source_label or os.path.basename(a.input), recovered)
        summ['Counts']['MessagesRead'] += 1
        if recovered:
            summ['Counts']['Recovered'] += 1
        pf = summ['PerFolder'].setdefault(path or '/', {'Read': 0, 'InPeriod': 0, 'Selected': 0})
        pf['Read'] += 1
        rel = window_test(r['TimeUtc'], start, end, early)
        if rel == 'in period':
            summ['Counts']['InPeriod'] += 1
            pf['InPeriod'] += 1
            d = iso(r['TimeUtc'])[:10]
            summ['PerDayInPeriod'][d] = summ['PerDayInPeriod'].get(d, 0) + 1
        if rel == 'outside':
            return
        auth = r['TransportHeaders']
        sc, why, strong = score_item([r['Subject'], r['Sender'], r['From'], r['To'], r['Cc'], r['ReplyTo']], r['Body'][:60000],
                                     [], [x.get('Name') or '' for x in r['Attachments']], auth, terms)
        if sc < THRESHOLD:
            return
        if rel in ('before period', 'no date') and not strong:
            return
        why = ['date: ' + rel + (' (bank or examiner term; %d-day look-back)' % a.lookback_days if rel == 'before period' else '')] + why
        if recovered:
            why.append('recovered (deleted but still readable) item')
        summ['Counts']['MetRules'] += 1
        pf['Selected'] += 1
        cands.append((sc, iso(r['TimeUtc']), r, why, m))
        if len(cands) > a.max_export * 4:  # keep memory bounded: drop the lowest scores
            cands.sort(key=lambda x: (-x[0], x[1]))
            del cands[a.max_export * 2:]
            summ['Limited'] = True

    def walk(folder, path, depth=0):
        if depth > 40:
            return
        for i in range(get(folder, 'number_of_sub_messages', 0) or 0):
            try:
                consider(folder.get_sub_message(i), path, False)
            except Exception as e:
                if len(summ['Errors']) < 200:
                    summ['Errors'].append('%s item %d: %s' % (path, i, e))
        for i in range(get(folder, 'number_of_sub_folders', 0) or 0):
            try:
                s = folder.get_sub_folder(i)
                walk(s, path + '/' + text(get(s, 'name')), depth + 1)
            except Exception as e:
                if len(summ['Errors']) < 200:
                    summ['Errors'].append('%s folder %d: %s' % (path, i, e))

    try:
        walk(f.get_root_folder(), '', 0)
        for i in range(get(f, 'number_of_orphan_items', 0) or 0):
            try:
                it = f.get_orphan_item(i)
                if hasattr(it, 'sender_name'):
                    consider(it, '(recovered item)', True)
            except Exception as e:
                if len(summ['Errors']) < 200:
                    summ['Errors'].append('recovered %d: %s' % (i, e))
        cands.sort(key=lambda x: (-x[0], x[1]))
        keep = cands[:a.max_export]
        summ['Counts']['MetRulesNotExported'] = summ['Counts']['MetRules'] - len(keep)
        keep.sort(key=lambda x: x[1] or '9')
        mdir = os.path.join(a.output, 'messages')
        os.makedirs(mdir, exist_ok=True)
        rows = []
        for n, (sc, tu, r, why, m) in enumerate(keep, 1):
            name = '%04d_%s.eml' % (n, (tu[:10].replace('-', '') if tu else 'nodate'))
            try:
                em, atts = build_eml(m, r, why, a.attachment_cap_mb << 20)
                data = em.as_bytes(policy=em.policy.clone(linesep='\r\n'))
                with open(os.path.join(mdir, name), 'wb') as fh:
                    fh.write(data)
                rows.append({'No': n, 'File': 'messages/' + name, 'FileSHA256': hashlib.sha256(data).hexdigest().upper(),
                             'TimeUtc': r['TimeUtc'], 'TimeMeaning': r['TimeMeaning'], 'Folder': r['Folder'] or '/', 'Recovered': r['Recovered'],
                             'From': r['From'] or r['Sender'], 'To': r['To'], 'Cc': r['Cc'], 'Subject': r['Subject'], 'MessageId': r['MessageId'],
                             'Score': sc, 'SelectedBecause': why, 'Attachments': atts, 'MailboxItemId': r['Identifier']})
                summ['Counts']['Exported'] += 1
            except Exception as e:
                summ['Errors'].append('export %d (%s): %s' % (n, r['Subject'][:60], e))
        with open(os.path.join(a.output, 'selected.jsonl'), 'w', encoding='utf-8') as fh:
            for x in rows:
                fh.write(json.dumps(x, ensure_ascii=False, default=str) + '\n')
        with open(os.path.join(a.output, 'selected.csv'), 'w', encoding='utf-8-sig', newline='') as fh:
            w = csv.writer(fh)
            w.writerow(['No', 'TimeUtc', 'From', 'To', 'Subject', 'Folder', 'Recovered', 'SelectedBecause', 'Attachments', 'File', 'FileSHA256'])
            for x in rows:
                w.writerow([x['No'], x['TimeUtc'], x['From'], x['To'], x['Subject'], x['Folder'], x['Recovered'], ' | '.join(x['SelectedBecause']),
                            '; '.join('%s%s' % (t['Name'], ' (sha256 ' + t['SHA256'][:16] + '...)' if t['SHA256'] else '') for t in x['Attachments']),
                            x['File'], x['FileSHA256']])
    except Exception:
        summ['Errors'].append('Read failed: %s' % traceback.format_exc(limit=2))
    finally:
        f.close()
    st1 = os.stat(a.input)
    summ['After'] = {'Bytes': st1.st_size, 'LastWriteUtc': datetime.datetime.fromtimestamp(st1.st_mtime, datetime.timezone.utc).isoformat()}
    summ['MailboxUnchangedByRead'] = (st0.st_size == st1.st_size and st0.st_mtime == st1.st_mtime)
    json.dump(summ, open(os.path.join(a.output, 'scan-summary.json'), 'w', encoding='utf-8'), indent=1, default=str)
    return 0 if not summ['Errors'] else 1


def select_jsonl_main(a):
    """Teams / new Outlook: apply the same rules to the toolkit's normalised records (temporary working folder)."""
    os.makedirs(a.output, exist_ok=True)
    start, end = iso(a.start), iso(a.end)
    early = (datetime.datetime.fromisoformat(start.replace('Z', '+00:00')) - datetime.timedelta(days=a.lookback_days)).astimezone(datetime.timezone.utc).isoformat().replace('+00:00', 'Z')
    terms = load_terms(a.terms_file)
    summ = {'Tool': 'read_pst select-jsonl', 'Mode': 'select-jsonl', 'Source': a.source_label or a.select_jsonl,
            'PeriodStartUtc': start, 'PeriodEndUtcExcluded': end, 'EarlyBankWindowStartUtc': early, 'ExaminerTerms': terms,
            'ScoreThreshold': THRESHOLD, 'MaxExport': a.max_export,
            'Counts': {'ItemsRead': 0, 'InPeriod': 0, 'MetRules': 0, 'Exported': 0, 'MetRulesNotExported': 0},
            'PerApplication': {}, 'PerDayInPeriod': {}, 'Errors': []}
    cands = []
    for line in open(a.select_jsonl, encoding='utf-8', errors='replace'):
        try:
            r = json.loads(line)
        except Exception:
            continue
        summ['Counts']['ItemsRead'] += 1
        app = str(r.get('SourceApplication') or r.get('Application') or 'unknown')
        pa = summ['PerApplication'].setdefault(app, {'Read': 0, 'InPeriod': 0, 'Selected': 0})
        pa['Read'] += 1
        tu = iso(str(r.get('TimeUtc') or ''))
        rel = window_test(tu, start, end, early)
        if rel == 'in period':
            summ['Counts']['InPeriod'] += 1
            pa['InPeriod'] += 1
            summ['PerDayInPeriod'][tu[:10]] = summ['PerDayInPeriod'].get(tu[:10], 0) + 1
        if rel == 'outside':
            continue
        atts = r.get('Attachments') if isinstance(r.get('Attachments'), list) else []
        names = [str(x.get('Name', '')) if isinstance(x, dict) else str(x) for x in atts]
        fields = [str(r.get(k) or '') for k in ('Subject', 'From', 'Sender', 'To', 'Author', 'DisplayName', 'Conversation')]
        sc, why, strong = score_item(fields, str(r.get('Body') or '')[:60000], [str(u) for u in (r.get('Urls') or [])], names, str(r.get('Headers') or ''), terms)
        if sc < THRESHOLD or (rel in ('before period', 'no date') and not strong):
            continue
        summ['Counts']['MetRules'] += 1
        pa['Selected'] += 1
        keep = {k: r.get(k) for k in ('EvidenceId', 'SourceApplication', 'Application', 'TimeUtc', 'TimeMeaning', 'Subject', 'From', 'Sender', 'To', 'Author',
                                      'Conversation', 'Body', 'Urls', 'Attachments', 'Headers', 'SourcePath', 'Locator', 'Confidence') if r.get(k) not in (None, '', [])}
        cands.append((sc, tu, keep, ['date: ' + rel] + why))
    cands.sort(key=lambda x: (-x[0], x[1]))
    kept = cands[:a.max_export]
    summ['Counts']['MetRulesNotExported'] = len(cands) - len(kept)
    kept.sort(key=lambda x: x[1] or '9')
    with open(os.path.join(a.output, 'selected.jsonl'), 'w', encoding='utf-8') as fh:
        for n, (sc, tu, k, why) in enumerate(kept, 1):
            k['No'], k['Score'], k['SelectedBecause'] = n, sc, why
            fh.write(json.dumps(k, ensure_ascii=False, default=str) + '\n')
            summ['Counts']['Exported'] += 1
    with open(os.path.join(a.output, 'selected.csv'), 'w', encoding='utf-8-sig', newline='') as fh:
        w = csv.writer(fh)
        w.writerow(['No', 'TimeUtc', 'App', 'From', 'Subject', 'SelectedBecause', 'EvidenceId'])
        for n, (sc, tu, k, why) in enumerate(kept, 1):
            w.writerow([n, k.get('TimeUtc'), k.get('SourceApplication') or k.get('Application'), k.get('From') or k.get('Sender') or k.get('Author'), k.get('Subject') or str(k.get('Body') or '')[:80], ' | '.join(why), k.get('EvidenceId')])
    json.dump(summ, open(os.path.join(a.output, 'scan-summary.json'), 'w', encoding='utf-8'), indent=1, default=str)
    return 0


if __name__ == '__main__':
    if '--version' in sys.argv:
        print('read_pst libpff ' + pypff.get_version() + ' select-5.9')
        sys.exit(0)
    sys.exit(main())
