# traceCORE 7.5 Phase G1 test fixture: a FAKE Have I Been Pwned / CISA KEV / FIRST EPSS server on 127.0.0.1 with
# made-up data only (northwind.example names, CVE-2099-* IDs). Never contacts the real services.
#   python3 mock_providers.py <port-file> <request-log>
# Behaviour by email local part: found@ 200, none@ 404, slow@ 429 (Retry-After 1) then 200, busy@ 503 always,
# garbled@ 200 not JSON, wait@ 429 with Retry-After 3600, bad@ 400. Key must be KEY_OK, user agent must be present.
import gzip, io, json, os, sys, threading, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY_OK = '0a1b2c3d4e5f60718293a4b5c6d7e8f9'   # made up, 32 hex like a real key
BREACHES = [
    {'Name': 'NorthwindForum', 'Title': 'Northwind Forum', 'Domain': 'forum.northwind.example', 'BreachDate': '2025-03-14', 'AddedDate': '2025-06-01T10:00:00Z',
     'ModifiedDate': '2025-06-01T10:00:00Z', 'PwnCount': 1200, 'Description': 'made up <a href="x">html</a>', 'LogoPath': 'https://example.invalid/x.png',
     'DataClasses': ['Email addresses', 'Passwords', 'Usernames'], 'IsVerified': True, 'IsFabricated': False, 'IsSensitive': False, 'IsRetired': False, 'IsSpamList': False, 'IsMalware': False, 'IsSubscriptionFree': False},
    {'Name': 'ContosoShop', 'Title': 'Contoso Shop', 'Domain': 'shop.contoso.example', 'BreachDate': '2024-11-02', 'AddedDate': '2025-01-15T08:00:00Z',
     'PwnCount': 50000, 'DataClasses': ['Email addresses', 'Phone numbers'], 'IsVerified': False, 'IsFabricated': False, 'IsSensitive': False, 'IsRetired': False, 'IsSpamList': False},
    {'Name': 'FabrikamMail', 'Title': 'Fabrikam Mail', 'Domain': 'fabrikam.example', 'BreachDate': '2023-07-20', 'AddedDate': '2023-09-01T00:00:00Z',
     'PwnCount': 999, 'DataClasses': ['Email addresses'], 'IsVerified': True, 'IsFabricated': False, 'IsSensitive': False, 'IsRetired': False, 'IsSpamList': False},
]
KEVDOC = {'title': 'CISA Catalog of Known Exploited Vulnerabilities (made up)', 'catalogVersion': '2099.01.01', 'dateReleased': '2099-01-01T00:00:00Z', 'count': 2,
          'vulnerabilities': [{'cveID': 'CVE-2099-0001', 'vendorProject': 'Northwind', 'product': 'Remote Helper', 'vulnerabilityName': 'Made-up remote code execution',
                               'dateAdded': '2099-01-01', 'dueDate': '2099-01-22', 'knownRansomwareCampaignUse': 'Known'},
                              {'cveID': 'CVE-2099-0002', 'vendorProject': 'Contoso', 'product': 'Web Mail', 'vulnerabilityName': 'Made-up bypass',
                               'dateAdded': '2099-01-01', 'dueDate': '2099-01-22', 'knownRansomwareCampaignUse': 'Unknown'}]}
EPSSCSV = '#model_version:v2099.01.01,score_date:2099-01-02T00:00:00+0000\ncve,epss,percentile\nCVE-2099-0001,0.97100,0.99900\nCVE-2099-0003,0.00050,0.10000\n'
state = {'slow': 0}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def send(self, code, body, ctype='application/json', extra=None):
        b = body if isinstance(body, bytes) else (json.dumps(body) if not isinstance(body, str) else body).encode()
        self.send_response(code); self.send_header('Content-Type', ctype); self.send_header('Content-Length', str(len(b)))
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path); p = urllib.parse.unquote(u.path)
        key = self.headers.get('hibp-api-key'); ua = self.headers.get('User-Agent', '')
        with open(LOG, 'a', encoding='utf-8') as f:   # what the server saw: path, whether a key and a user agent came (never the key)
            f.write(json.dumps({'Path': p, 'Query': u.query, 'Key': bool(key), 'KeyOk': key == KEY_OK, 'UA': ua}) + '\n')
        if p == '/api/v3/breaches': return self.send(200, BREACHES)
        if p == '/kev.json': return self.send(200, KEVDOC)
        if p == '/kev-bad.json': return self.send(200, {'vulnerabilities': [{'cveID': 'not-a-cve'}]})
        if p == '/epss.csv.gz': return self.send(200, gzip.compress(EPSSCSV.encode()), 'application/gzip')
        if not p.startswith('/api/v3/'): return self.send(404, '')
        if not ua: return self.send(403, 'no user agent', 'text/plain')
        if key != KEY_OK: return self.send(401, {'statusCode': 401, 'message': 'Access denied due to improperly formed hibp-api-key.'})
        if p == '/api/v3/subscription/status':
            return self.send(200, {'SubscriptionName': 'Pwned 1 (made up)', 'Description': 'test', 'SubscribedUntil': '2099-12-31T00:00:00', 'Rpm': 10, 'DomainSearchMaxBreachedAccounts': 25})
        if p.startswith('/api/v3/breacheddomain/'):
            d = p.rsplit('/', 1)[1]
            if d == 'northwind.example': return self.send(200, {'sam': ['NorthwindForum'], 'tech1': ['NorthwindForum', 'FabrikamMail']})
            return self.send(403, '', 'text/plain')
        if p.startswith('/api/v3/breachedaccount/'):
            local = p.rsplit('/', 1)[1].split('@')[0]
            if local == 'found': return self.send(200, [BREACHES[0], BREACHES[2]])
            if local == 'none': return self.send(404, '')
            if local == 'bad': return self.send(400, 'bad', 'text/plain')
            if local == 'slow':
                state['slow'] += 1
                if state['slow'] % 2 == 1: return self.send(429, {'statusCode': 429, 'message': 'Rate limit is exceeded. Try again in 1 seconds.'}, extra={'Retry-After': '1'})
                return self.send(200, [BREACHES[1]])
            if local == 'busy': return self.send(503, '<html>Service Unavailable</html>', 'text/html')
            if local == 'garbled': return self.send(200, '<html>not json</html>', 'text/html')
            if local == 'wait': return self.send(429, {'statusCode': 429}, extra={'Retry-After': '3600'})
            return self.send(404, '')
        return self.send(404, '')


if __name__ == '__main__':
    portfile, LOG = sys.argv[1], sys.argv[2]
    srv = ThreadingHTTPServer(('127.0.0.1', 0), H)
    with open(portfile + '.part', 'w') as f: f.write(str(srv.server_address[1]))
    os.replace(portfile + '.part', portfile)
    srv.serve_forever()
