# traceCORE 7.4 - Microsoft 365 collection (standard library only). READ ONLY: every request is a GET, except creating
# the audit log search, which Microsoft requires as a POST to /security/auditLog/queries (it does not change the tenant).
#   device_start / device_poll   device-code sign-in by the client's admin (public client, no secret)
#   collect                      reads the chosen items for a date range into a folder, writing progress.json as it goes
# The access token arrives on standard input and is never written to disk or printed.
import datetime, hashlib, json, os, time, urllib.error, urllib.parse, urllib.request

LOGIN = 'https://login.microsoftonline.com'
GRAPH = 'https://graph.microsoft.com/v1.0'
SCOPES = ['https://graph.microsoft.com/AuditLog.Read.All', 'https://graph.microsoft.com/Directory.Read.All',
          'https://graph.microsoft.com/UserAuthenticationMethod.Read.All', 'https://graph.microsoft.com/AuditLogsQuery-Exchange.Read.All',
          'https://graph.microsoft.com/AuditLogsQuery-Entra.Read.All', 'https://graph.microsoft.com/MailboxSettings.Read',
          # 7.5 G3 (read only): risky users and risk detections, Conditional Access policies and named locations
          'https://graph.microsoft.com/IdentityRiskyUser.Read.All', 'https://graph.microsoft.com/IdentityRiskEvent.Read.All',
          'https://graph.microsoft.com/Policy.Read.All', 'offline_access']
GRAPH_BETA = 'https://graph.microsoft.com/beta'
UAL_OPERATIONS = ['New-InboxRule', 'Set-InboxRule', 'UpdateInboxRules', 'Remove-InboxRule', 'Set-Mailbox', 'Add-MailboxPermission', 'Add-RecipientPermission', 'Set-OwaMailboxPolicy']
MAX_PAGES = 400


def _base(v, default):
    v = (v or default).rstrip('/')
    u = urllib.parse.urlparse(v)
    if u.scheme != 'https' and u.hostname not in ('127.0.0.1', 'localhost'):
        raise ValueError('Microsoft 365 addresses must use https')
    return v


PROV = []


def _strip(url):
    # the address as asked, without a skip token (long, and not useful as provenance beyond its page number)
    u = urllib.parse.urlsplit(url)
    q = [(k, v) for k, v in urllib.parse.parse_qsl(u.query, keep_blank_values=True) if k.lower() not in ('$skiptoken', '$skip')]
    return urllib.parse.urlunsplit((u.scheme, u.netloc, u.path, urllib.parse.urlencode(q, safe="$:,'() /"), ''))


class GraphError(Exception):
    def __init__(self, status, code, message):
        Exception.__init__(self, message); self.status = status; self.code = code; self.message = message


def _req(url, token=None, data=None, method=None, timeout=60, form=False):
    h = {'User-Agent': 'traceCORE', 'Accept': 'application/json'}
    body = None
    if token: h['Authorization'] = 'Bearer ' + token
    if data is not None:
        if form:
            body = urllib.parse.urlencode(data).encode(); h['Content-Type'] = 'application/x-www-form-urlencoded'
        else:
            body = json.dumps(data).encode(); h['Content-Type'] = 'application/json'
    r = urllib.request.Request(url, data=body, headers=h, method=method or ('POST' if body is not None else 'GET'))
    for attempt in range(4):
        try:
            with urllib.request.urlopen(r, timeout=timeout) as resp:
                raw = resp.read()
                if not form:   # provenance of every Graph answer (never the token): what was asked, when, Microsoft's request id
                    PROV.append({'Url': _strip(url), 'Method': r.get_method(), 'RequestUtc': _now(), 'Status': resp.status,
                                 'RequestId': resp.headers.get('request-id') or resp.headers.get('client-request-id') or '',
                                 'Bytes': len(raw), 'Sha256': hashlib.sha256(raw).hexdigest()})
                return json.loads(raw.decode('utf-8')) if raw else {}
        except urllib.error.HTTPError as e:
            raw = e.read().decode('utf-8', 'replace')
            try:
                j = json.loads(raw)
            except Exception:
                j = {}
            if e.code == 429 or e.code >= 500:
                if attempt < 3:
                    time.sleep(min(30, int(e.headers.get('Retry-After') or 2 ** (attempt + 1)))); continue
            if form:
                return j or {'error': 'http_%d' % e.code, 'error_description': raw[:300]}
            er = j.get('error') or {}
            raise GraphError(e.code, er.get('code', 'http_%d' % e.code), er.get('message', raw[:300]))
    raise GraphError(503, 'unavailable', 'Microsoft did not answer after several tries.')


# ---------------------------------------------------------------- sign-in (device code)
def device_start(client_id, login=None):
    j = _req(_base(login, LOGIN) + '/organizations/oauth2/v2.0/devicecode', data={'client_id': client_id, 'scope': ' '.join(SCOPES)}, form=True)
    if 'device_code' not in j:
        return {'Ok': False, 'Message': j.get('error_description') or j.get('error') or 'Microsoft did not start the sign-in.'}
    return {'Ok': True, 'UserCode': j['user_code'], 'Url': j.get('verification_uri', 'https://microsoft.com/devicelogin'), 'DeviceCode': j['device_code'],
            'Interval': int(j.get('interval', 5)), 'ExpiresIn': int(j.get('expires_in', 900))}


def _claims(id_token):
    import base64
    try:
        p = id_token.split('.')[1]; p += '=' * (-len(p) % 4)
        return json.loads(base64.urlsafe_b64decode(p.encode()).decode('utf-8'))
    except Exception:
        return {}


def device_poll(client_id, device_code, login=None):
    j = _req(_base(login, LOGIN) + '/organizations/oauth2/v2.0/token', data={'client_id': client_id, 'device_code': device_code,
             'grant_type': 'urn:ietf:params:oauth:grant-type:device_code'}, form=True)
    if 'access_token' not in j:
        e = j.get('error', '')
        words = {'authorization_pending': 'Waiting for the sign-in.', 'slow_down': 'Waiting for the sign-in.', 'expired_token': 'The code expired. Start again.',
                 'authorization_declined': 'The sign-in was cancelled.', 'access_denied': 'The sign-in was cancelled.'}
        return {'Ok': False, 'State': e, 'Message': words.get(e, j.get('error_description') or e or 'Microsoft did not answer.')}
    c = _claims(j.get('id_token', ''))
    return {'Ok': True, 'Token': j['access_token'], 'Refresh': j.get('refresh_token', ''), 'ExpiresIn': int(j.get('expires_in', 3600)),
            'Scopes': [s.split('/')[-1] for s in str(j.get('scope', '')).split() if s], 'TenantId': c.get('tid', ''),
            'User': c.get('preferred_username') or c.get('upn') or c.get('email') or '', 'Name': c.get('name', '')}


def refresh(client_id, refresh_token, login=None):
    j = _req(_base(login, LOGIN) + '/organizations/oauth2/v2.0/token', data={'client_id': client_id, 'refresh_token': refresh_token,
             'grant_type': 'refresh_token', 'scope': ' '.join(SCOPES)}, form=True)
    if 'access_token' not in j:
        return {'Ok': False, 'Message': j.get('error_description') or 'The sign-in has ended. Sign in again.'}
    return {'Ok': True, 'Token': j['access_token'], 'Refresh': j.get('refresh_token', refresh_token), 'ExpiresIn': int(j.get('expires_in', 3600))}


# ---------------------------------------------------------------- collection
def _all(url, token, limit=MAX_PAGES):
    out, n = [], 0
    while url and n < limit:
        j = _req(url, token); out.extend(j.get('value', [])); url = j.get('@odata.nextLink'); n += 1
    return out, bool(url)


def _why(e):
    if e.status == 403 and ('identityprotection' in e.message.lower() or e.code in ('accessDenied',) and 'risk' in e.message.lower()):
        return 'needs Entra ID P1 or P2 and a reader role (Global Reader or Security Reader) for risk data (%s)' % e.code
    if e.code == 'Authentication_RequestFromNonPremiumTenantOrB2CTenant' or 'premium' in e.message.lower():
        return 'needs Entra ID P1: this tenant cannot read sign-in logs through the API'
    if e.status == 401:
        return 'the sign-in has ended: sign in again and collect again'
    if e.status == 403:
        return 'not allowed: the signed-in account or the consent does not cover this (%s)' % e.code
    if e.status == 404:
        return 'not available in this tenant (%s)' % e.code
    return '%s (%s)' % (e.message[:200], e.code)


def collect(token, items, start, end, out_dir, graph=None, confirm_domain='', ual_wait=1800, ual_poll=15, graph_beta=None):
    g = _base(graph, GRAPH)
    gb = _base(graph_beta, GRAPH_BETA if not graph else g.rsplit('/', 1)[0] + '/beta')
    del PROV[:]
    os.makedirs(out_dir, exist_ok=True)
    prog = {'State': 'running', 'Started': _now(), 'Items': {i: {'State': 'waiting', 'Count': 0, 'Note': ''} for i in items}}

    def save():
        tmp = os.path.join(out_dir, 'progress.json.tmp')
        with open(tmp, 'w', encoding='utf-8') as f: json.dump(prog, f)
        os.replace(tmp, os.path.join(out_dir, 'progress.json'))

    def write(name, data):
        with open(os.path.join(out_dir, name), 'w', encoding='utf-8') as f: json.dump(data, f, ensure_ascii=False, indent=1)

    save()
    try:
        org = _req(g + '/organization', token).get('value', [{}])[0]
    except GraphError as e:
        prog['State'] = 'failed'; prog['Message'] = 'Could not read the tenant: ' + _why(e); save(); return prog
    domains = sorted(d.get('name', '').lower() for d in org.get('verifiedDomains', []))
    tenant = {'TenantId': org.get('id', ''), 'Name': org.get('displayName', ''), 'Domains': domains}
    write('tenant.json', tenant); prog['Tenant'] = tenant
    if confirm_domain and confirm_domain.lower() not in domains:
        prog['State'] = 'stopped'; prog['Message'] = 'This tenant (%s: %s) does not own %s, the domain of this case. Nothing was collected.' % (tenant['Name'], ', '.join(domains), confirm_domain)
        save(); return prog
    flt = lambda f: urllib.parse.quote('%s ge %s and %s le %s' % (f, start, f, end), safe=' ').replace(' ', '%20')
    plan = {
        'signins': lambda: _all(g + '/auditLogs/signIns?$filter=' + flt('createdDateTime') + '&$top=999', token),
        'dir': lambda: _all(g + '/auditLogs/directoryAudits?$filter=' + flt('activityDateTime') + '&$top=999', token),
        'methods': lambda: _methods(g, token),
        'apps': lambda: _apps(g, token),
        'ual': lambda: _ual(g, token, start, end, prog, save, ual_wait, ual_poll),
        'risk': lambda: _risk(g, token, start, end),
        'ca': lambda: _ca(g, token),
        'nisi': lambda: _other_signins(gb, token, flt),
    }
    files = {'signins': 'signins.json', 'dir': 'directory-audits.json', 'methods': 'auth-methods.json', 'apps': 'app-permissions.json', 'ual': 'audit-log.json',
             'risk': 'risk.json', 'ca': 'conditional-access.json', 'nisi': 'signins-other.json'}
    count_of = {'methods': 'Users', 'apps': 'Grants', 'risk': 'Detections', 'ca': 'Policies', 'nisi': None}
    prov_all = {}
    for i in items:
        if i not in plan: continue
        it = prog['Items'][i]; it['State'] = 'running'; save()
        p0 = len(PROV)
        try:
            data, more = plan[i]()
            write(files[i], data)
            it['State'] = 'ok'
            if isinstance(data, list): it['Count'] = len(data)
            elif i == 'nisi': it['Count'] = len(data.get('NonInteractive', [])) + len(data.get('ServicePrincipal', [])) + len(data.get('ManagedIdentity', []))
            else: it['Count'] = len(data.get(count_of.get(i) or 'Users', data.get('Grants', [])))
            if more: it['Note'] = 'stopped after %d pages; the rest was not read' % MAX_PAGES
            if i == 'nisi': it['Note'] = ((it.get('Note') or '') + '; ' if it.get('Note') else '') + 'Microsoft Graph beta (not covered by Microsoft\'s v1.0 stability)'
            if i == 'ca': it['Note'] = ((it.get('Note') or '') + '; ' if it.get('Note') else '') + 'policies as they are now (a snapshot), not as they were during the incident'
        except GraphError as e:
            it['State'] = 'gap'; it['Note'] = _why(e)
            if e.status == 401: break
        except Exception as e:
            it['State'] = 'gap'; it['Note'] = 'could not be read: %s' % e
        reqs = PROV[p0:]
        prov_all[i] = {'Item': i, 'RangeAsked': {'Start': start, 'End': end} if i not in ('methods', 'apps', 'ca') else 'current state (no range)',
                       'Requests': reqs, 'Pages': len(reqs), 'ResponsesSha256': hashlib.sha256(''.join(x['Sha256'] for x in reqs).encode()).hexdigest() if reqs else '',
                       'State': it['State'], 'Note': it.get('Note', '')}
        it['Pages'] = len(reqs); it['RequestIds'] = [x['RequestId'] for x in reqs if x['RequestId']][:5]
        save()
    write('provenance.json', {'Tenant': tenant, 'Tool': 'traceCORE tcm365.py', 'Graph': g, 'GraphBeta': gb, 'Items': prov_all,
                              'Note': 'Every Graph answer: address asked (without skip tokens), time, HTTP status, Microsoft request id and SHA-256 of the raw answer.'})
    prog['State'] = 'done'; prog['Ended'] = _now(); save()
    return prog


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def _methods(g, token):
    users, more = _all(g + '/users?$select=id,userPrincipalName,displayName,accountEnabled&$top=999', token)
    out = []
    for u in users:
        try:
            m, _ = _all(g + '/users/%s/authentication/methods' % urllib.parse.quote(u['id']), token, 5)
        except GraphError as e:
            if e.status == 401: raise
            m = [{'error': _why(e)}]
        out.append({'Id': u.get('id'), 'UserPrincipalName': u.get('userPrincipalName'), 'DisplayName': u.get('displayName'), 'Enabled': u.get('accountEnabled'), 'Methods': m})
    return {'Users': out}, more


def _apps(g, token):
    grants, more = _all(g + '/oauth2PermissionGrants?$top=999', token)
    ids = sorted({x.get('clientId') for x in grants if x.get('clientId')})
    sps = {}
    for i in ids:
        try:
            sps[i] = _req(g + '/servicePrincipals/%s?$select=id,appId,displayName,publisherName,verifiedPublisher,appOwnerOrganizationId,createdDateTime' % urllib.parse.quote(i), token)
        except GraphError as e:
            if e.status == 401: raise
            sps[i] = {'id': i, 'error': _why(e)}
    return {'Grants': grants, 'Apps': sps}, more


def _risk(g, token, start, end):
    # Risky users (current state) and the risk detections in the range. Entra ID P1 or P2; a reader role.
    users, more1 = _all(g + '/identityProtection/riskyUsers?$top=500', token)
    q = urllib.parse.quote('detectedDateTime ge %s and detectedDateTime le %s' % (start, end), safe=' ').replace(' ', '%20')
    try:
        det, more2 = _all(g + '/identityProtection/riskDetections?$filter=' + q + '&$top=500', token)
        filtered = 'by Microsoft'
    except GraphError as e:
        if e.status != 400: raise
        det, more2 = _all(g + '/identityProtection/riskDetections?$top=500', token)   # filter not accepted: read all, keep the range here
        det = [d for d in det if start <= str(d.get('detectedDateTime', '')) <= end + 'Z']; filtered = 'by traceCORE (Microsoft did not accept the date filter)'
    return {'RiskyUsers': users, 'Detections': det, 'RangeFilteredBy': filtered}, (more1 or more2)


def _ca(g, token):
    pol, more1 = _all(g + '/identity/conditionalAccess/policies', token)
    loc, more2 = _all(g + '/identity/conditionalAccess/namedLocations', token)
    return {'Policies': pol, 'NamedLocations': loc}, (more1 or more2)


def _other_signins(gb, token, flt):
    # Non-interactive user, service principal and managed identity sign-ins: only the beta sign-in log returns them.
    out, more = {}, False
    for key, kind in (('NonInteractive', 'nonInteractiveUser'), ('ServicePrincipal', 'servicePrincipal'), ('ManagedIdentity', 'managedIdentity')):
        f = flt('createdDateTime') + '%20and%20' + urllib.parse.quote("signInEventTypes/any(t: t eq '%s')" % kind, safe=' ').replace(' ', '%20')
        try:
            out[key], m = _all(gb + '/auditLogs/signIns?$filter=' + f + '&$top=999', token)
            more = more or m
        except GraphError as e:
            if e.status == 401: raise
            out[key] = []; out.setdefault('Gaps', {})[key] = _why(e)
    return out, more


def _ual(g, token, start, end, prog, save, wait, poll):
    q = _req(g + '/security/auditLog/queries', token, data={'@odata.type': '#microsoft.graph.security.auditLogQuery', 'displayName': 'traceCORE mailbox audit %s' % _now(),
             'filterStartDateTime': start, 'filterEndDateTime': end, 'operationFilters': UAL_OPERATIONS})
    qid = q.get('id'); t0 = time.time()
    if not qid: raise GraphError(500, 'no_query', 'Microsoft did not start the audit log search.')
    while True:
        s = _req(g + '/security/auditLog/queries/' + urllib.parse.quote(qid), token)
        st = s.get('status', '')
        prog['Items']['ual']['Note'] = 'searching (%s, %d min)' % (st or 'waiting', int((time.time() - t0) / 60)); save()
        if st == 'succeeded': break
        if st in ('failed', 'cancelled'): raise GraphError(500, 'query_' + st, 'Microsoft reported the audit log search as %s.' % st)
        if time.time() - t0 > wait: raise GraphError(504, 'query_timeout', 'The audit log search did not finish within %d minutes; collect it again later.' % (wait // 60))
        time.sleep(poll)
    recs, more = _all(g + '/security/auditLog/queries/%s/records?$top=1000' % urllib.parse.quote(qid), token)
    prog['Items']['ual']['Note'] = 'search took %d min' % max(1, round((time.time() - t0) / 60))
    return recs, more


def main():
    import argparse, sys
    ap = argparse.ArgumentParser(description='traceCORE Microsoft 365 collection (read only)')
    ap.add_argument('action', choices=['start', 'poll', 'refresh', 'collect'])
    ap.add_argument('--id', default='')
    ap.add_argument('--login', default='')
    ap.add_argument('--graph', default='')
    ap.add_argument('--out', default='')
    ap.add_argument('--items', default='signins,dir,ual,methods,apps')
    ap.add_argument('--graph-beta', default='')
    ap.add_argument('--start', default='')
    ap.add_argument('--end', default='')
    ap.add_argument('--domain', default='')
    ap.add_argument('--ual-wait', type=int, default=1800)
    ap.add_argument('--ual-poll', type=int, default=15)
    a = ap.parse_args()
    secret = sys.stdin.read().strip() if a.action in ('poll', 'refresh', 'collect') else ''
    try:
        if a.action == 'start': r = device_start(a.id, a.login)
        elif a.action == 'poll': r = device_poll(a.id, secret, a.login)
        elif a.action == 'refresh': r = refresh(a.id, secret, a.login)
        else: r = collect(secret, [x for x in a.items.split(',') if x], a.start, a.end, a.out, a.graph, a.domain, a.ual_wait, a.ual_poll, a.graph_beta)
    except Exception as e:
        r = {'Ok': False, 'State': 'failed', 'Message': 'Microsoft 365: %s' % e}
    sys.stdout.write(json.dumps(r))


if __name__ == '__main__':
    main()
