# Synthetic Northwind wire-fraud inputs for tests (7.5 Phase H3b). Writes into the folder given:
#   payment-instruction.eml   the look-alike vendor's "new bank details" email, with Invoice-4471.docx attached
#   payment-instruction.msg   the same message saved from Outlook (compound file built here)
#   forwarded.eml             a forward of it (its headers describe the forward)
#   Invoice-4471.docx         the attachment on its own (same bytes, so the same SHA-256)
#   Vendor-W9.pdf             a PDF saved twice (an incremental update with a later ModDate)
#   Vendor-terms.doc          an older Word file (summary information only)
#   bank-transactions.csv     bank export with the wire and its reference
#   qbo-audit-log.csv         QuickBooks Online audit log export (title lines above the header)
# Only documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), .example domains and 555 numbers.
import sys, os, io, zipfile, struct, base64, datetime

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)
FIXED = (2026, 11, 2, 15, 30, 0)


def w(name, data):
    with open(os.path.join(OUT, name), 'wb') as f: f.write(data)


# ------------------------------------------------------------------ the attachment: a Word document
def docx():
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w', zipfile.ZIP_DEFLATED) as z:
        def add(n, t):
            i = zipfile.ZipInfo(n, FIXED); i.compress_type = zipfile.ZIP_DEFLATED; z.writestr(i, t)
        add('[Content_Types].xml', '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
        add('word/document.xml', '<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Invoice 4471 - remit to new account</w:t></w:r></w:p></w:body></w:document>')
        add('docProps/core.xml', '<?xml version="1.0" encoding="UTF-8"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            '<dc:title>Invoice 4471</dc:title><dc:creator>Dana Vendor</dc:creator><cp:lastModifiedBy>billing-desk</cp:lastModifiedBy><cp:revision>7</cp:revision>'
            '<dcterms:created xsi:type="dcterms:W3CDTF">2026-10-14T13:05:00Z</dcterms:created><dcterms:modified xsi:type="dcterms:W3CDTF">2026-11-02T22:41:00Z</dcterms:modified></cp:coreProperties>')
        add('docProps/app.xml', '<?xml version="1.0" encoding="UTF-8"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>Microsoft Office Word</Application><AppVersion>16.0000</AppVersion><Company>Vendor Supply</Company><TotalTime>12</TotalTime></Properties>')
    return b.getvalue()


DOCX = docx()
w('Invoice-4471.docx', DOCX)


# ------------------------------------------------------------------ the email
def eml(subject='Updated remittance details - Invoice 4471', extra=''):
    b64 = base64.encodebytes(DOCX).decode('ascii')
    return ('Received: from mx1.northwind-shelters.example (mx1.northwind-shelters.example [198.51.100.20])\r\n'
            '\tby mail.northwind-shelters.example with ESMTPS id 4fz; Mon, 2 Nov 2026 22:47:12 +0000\r\n'
            'Received: from mail.vend0r-supply.example (unknown [192.0.2.15])\r\n'
            '\tby mx1.northwind-shelters.example with ESMTP id 9aa; Mon, 2 Nov 2026 22:47:09 +0000\r\n'
            'Authentication-Results: mx1.northwind-shelters.example; spf=pass smtp.mailfrom=vend0r-supply.example; dkim=pass header.d=vend0r-supply.example; dmarc=none header.from=vendor-supply.example\r\n'
            + extra +
            'From: "Vendor Supply Billing" <billing@vendor-supply.example>\r\n'
            'Reply-To: accounts@vend0r-supply.example\r\n'
            'Return-Path: <bounce@vend0r-supply.example>\r\n'
            'To: ap@northwind-shelters.example\r\n'
            'Subject: ' + subject + '\r\n'
            'Date: Mon, 2 Nov 2026 17:47:05 -0500\r\n'
            'Message-ID: <7f3a91c2@mail.vend0r-supply.example>\r\n'
            'MIME-Version: 1.0\r\n'
            'Content-Type: multipart/mixed; boundary="b1"\r\n\r\n'
            '--b1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nPlease use our new account for invoice 4471. Call 555-0142 with questions.\r\n'
            '--b1\r\nContent-Type: application/vnd.openxmlformats-officedocument.wordprocessingml.document; name="Invoice-4471.docx"\r\n'
            'Content-Disposition: attachment; filename="Invoice-4471.docx"\r\nContent-Transfer-Encoding: base64\r\n\r\n' + b64 + '\r\n--b1--\r\n').encode('ascii')


EML = eml()
w('payment-instruction.eml', EML)
w('forwarded.eml', ('Received: from ap-laptop-02 ([203.0.113.40]) by mail.northwind-shelters.example; Tue, 3 Nov 2026 14:02:00 +0000\r\n'
                    'From: ap@northwind-shelters.example\r\nTo: it@northwind-shelters.example\r\nSubject: FW: Updated remittance details - Invoice 4471\r\n'
                    'Date: Tue, 3 Nov 2026 09:02:00 -0500\r\nMessage-ID: <fw-0001@mail.northwind-shelters.example>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nsee below\r\n').encode('ascii'))


# ------------------------------------------------------------------ a compound file (for .msg and .doc)
FREE, END, FATSECT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD


def cfb(tree):
    """tree: list of (name, bytes) streams or (name, [children]) storages under the root. 512-byte sectors, mini streams."""
    entries = [{'name': 'Root Entry', 'type': 5, 'kids': []}]
    def walk(items, parent):
        for name, val in items:
            e = {'name': name, 'type': 1 if isinstance(val, list) else 2, 'kids': [], 'data': None if isinstance(val, list) else val}
            entries.append(e); idx = len(entries) - 1; entries[parent]['kids'].append(idx)
            if isinstance(val, list): walk(val, idx)
    walk(tree, 0)
    mini = bytearray(); minifat = []
    for e in entries:
        if e['type'] == 2:
            d = e['data']; e['size'] = len(d)
            if len(d) < 4096:
                e['start'] = len(mini) // 64 if d else END
                n = (len(d) + 63) // 64
                for i in range(n): minifat.append(e['start'] + i + 1 if i < n - 1 else END)
                mini += d + b'\0' * (n * 64 - len(d))
            else:
                e['big'] = True
    sectors = []; fat = []
    def put(data):
        n = (len(data) + 511) // 512
        if n == 0: return END
        s = len(sectors)
        for i in range(n):
            sectors.append(bytes(data[i * 512:(i + 1) * 512]).ljust(512, b'\0')); fat.append(s + i + 1 if i < n - 1 else END)
        return s
    for e in entries:
        if e.get('big'): e['start'] = put(e['data'])
    entries[0]['start'] = put(bytes(mini)) if mini else END; entries[0]['size'] = len(mini)
    mfs = put(struct.pack('<%dI' % len(minifat), *minifat)) if minifat else END
    nmf = (len(minifat) * 4 + 511) // 512
    for e in entries:   # siblings as a right-leaning chain (all black)
        k = e['kids']; e['child'] = k[0] if k else FREE
        for i, c in enumerate(k): entries[c]['right'] = k[i + 1] if i + 1 < len(k) else FREE; entries[c]['left'] = FREE
    entries[0]['left'] = entries[0]['right'] = FREE
    d = bytearray()
    for e in entries:
        nm = e['name'].encode('utf-16-le') + b'\0\0'
        b = bytearray(128); b[:len(nm)] = nm
        struct.pack_into('<H', b, 0x40, len(nm)); b[0x42] = e['type']; b[0x43] = 1
        struct.pack_into('<III', b, 0x44, e['left'], e['right'], e['child'])
        if e['type'] != 1: struct.pack_into('<II', b, 0x74, e.get('start', END), e.get('size', 0))
        d += b
    dirs = put(bytes(d))
    nfat = 1
    while (len(sectors) + nfat) * 4 > nfat * 512: nfat += 1
    first = len(sectors)
    for i in range(nfat): sectors.append(b''); fat.append(FATSECT)
    fatb = struct.pack('<%dI' % len(fat), *fat).ljust(nfat * 512, b'\xff')
    for i in range(nfat): sectors[first + i] = fatb[i * 512:(i + 1) * 512]
    h = bytearray(512)
    h[:8] = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'
    struct.pack_into('<HHHHH', h, 0x18, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into('<IIIIIIII', h, 0x2C, nfat, dirs, 0, 4096, mfs, nmf, END, 0)
    difat = [first + i for i in range(nfat)] + [FREE] * (109 - nfat)
    struct.pack_into('<109I', h, 0x4C, *difat)
    return bytes(h) + b''.join(sectors)


def u16(s): return s.encode('utf-16-le')


hdr = EML.split(b'\r\n\r\n', 1)[0].decode('ascii') + '\r\n'
w('payment-instruction.msg', cfb([
    ('__substg1.0_007D001F', u16(hdr)),
    ('__substg1.0_0037001F', u16('Updated remittance details - Invoice 4471')),
    ('__substg1.0_0C1A001F', u16('Vendor Supply Billing')),
    ('__substg1.0_5D01001F', u16('billing@vendor-supply.example')),
    ('__substg1.0_0E04001F', u16('ap@northwind-shelters.example')),
    ('__substg1.0_1000001F', u16('Please use our new account for invoice 4471.')),
    ('__attach_version1.0_#00000000', [
        ('__substg1.0_3707001F', u16('Invoice-4471.docx')),
        ('__substg1.0_37010102', DOCX),
    ]),
]))


def summary_info():
    def s(t): b = t.encode('cp1252') + b'\0'; return struct.pack('<II', 30, len(b)) + b + b'\0' * ((4 - len(b) % 4) % 4)
    def ft(dt): v = int((dt - datetime.datetime(1601, 1, 1)).total_seconds() * 10000000); return struct.pack('<IQ', 64, v)
    props = [(2, s('Vendor terms')), (4, s('Dana Vendor')), (8, s('billing-desk')), (9, s('3')), (18, s('Microsoft Office Word')),
             (12, ft(datetime.datetime(2025, 6, 1, 14, 0, 0))), (13, ft(datetime.datetime(2026, 11, 2, 22, 30, 0)))]
    body = b''; offs = []
    base = 8 + 8 * len(props)
    for pid, v in props: offs.append((pid, base + len(body))); body += v
    section = struct.pack('<II', base + len(body), len(props)) + b''.join(struct.pack('<II', p, o) for p, o in offs) + body
    fmtid = bytes.fromhex('e0859ff2f94f6810ab9108002b27b3d9')
    head = struct.pack('<HHI', 0xFFFE, 0, 0x00020006) + b'\0' * 16 + struct.pack('<I', 1) + fmtid + struct.pack('<I', 48)
    return head + section


w('Vendor-terms.doc', cfb([('WordDocument', b'\xec\xa5' + b'\0' * 600), ('\x05SummaryInformation', summary_info())]))


# ------------------------------------------------------------------ a PDF saved twice
p1 = (b'%PDF-1.7\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[]/Count 0>>endobj\n'
      b"3 0 obj<</Title(Form W-9 Vendor Supply)/Author(Dana Vendor)/Creator(Microsoft Word)/Producer(Microsoft: Print To PDF)/CreationDate(D:20260115100000-05'00')/ModDate(D:20260115100000-05'00')>>endobj\n"
      b'trailer<</Root 1 0 R/Info 3 0 R>>\n%%EOF\n')
p2 = (b"4 0 obj<</Title(Form W-9 Vendor Supply)/Author(Dana Vendor)/Creator(Acrobat)/Producer(Acrobat PDF Library)/CreationDate(D:20260115100000-05'00')/ModDate(D:20261102224000Z)>>endobj\n"
      b'trailer<</Root 1 0 R/Info 4 0 R/Prev 0>>\n%%EOF\n')
w('Vendor-W9.pdf', p1 + p2)

# ------------------------------------------------------------------ payments
w('bank-transactions.csv', ('Posted Date,Description,Amount,Reference\r\n'
                            '11/02/2026,ACH DEBIT PAYROLL,-18250.00,ACH-77120\r\n'
                            '11/03/2026,OUTGOING WIRE TO VEND0R SUPPLY (new account),-48730.00,20261103-0091\r\n'
                            '11/04/2026,WIRE RECALL REQUEST FEE,-35.00,20261104-0017\r\n').encode('utf-8'))
w('qbo-audit-log.csv', ('Northwind Shelters\r\nAudit Log\r\nNovember 1-5, 2026\r\n\r\n'
                        'Date Changed,User,Event,Name,Date,Amount,History\r\n'
                        '"Nov 2, 2026 06:10:44 pm Eastern Standard Time",AP Clerk,Edited Vendor,Vendor Supply,,,"Bank account changed"\r\n'
                        '"Nov 3, 2026 09:41:02 am Eastern Standard Time",AP Clerk,Added Bill Payment (Wire),Vendor Supply,11/03/2026,48730.00,"Wire ref 20261103-0091"\r\n'
                        '"Nov 4, 2026 08:15:30 am Eastern Standard Time",Controller,Added Journal Entry,Vendor Supply,11/04/2026,48730.00,"Recall requested, conf 20261104-0017"\r\n').encode('utf-8'))
print('ok')
