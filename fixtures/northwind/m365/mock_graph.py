# A stand-in for Microsoft's sign-in and Graph API, for traceCORE's tests only. Made-up data for "Northwind Shelters":
# a business email compromise (foreign sign-in, an authenticator added, a forwarding rule, a consented mail app).
# Usage: python mock_graph.py PORT SCENARIO   (SCENARIO: bec | nop1 | expired)
# 7.5 G3: risky users and risk detections, Conditional Access policies and named locations, and the beta sign-in log
# (non-interactive, service principal, managed identity). Every answer carries a made-up request-id header.
import base64, json, sys, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT = int(sys.argv[1]); SCEN = sys.argv[2] if len(sys.argv) > 2 else 'bec'
STATE = {'polls': 0, 'qpolls': 0, 'calls': []}
B = 'http://127.0.0.1:%d/v1.0' % PORT


def jwt(c):
    e = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip('=')
    return e({'alg': 'none'}) + '.' + e(c) + '.sig'


SIGNINS1 = [
    {'id': 's0a', 'createdDateTime': '2026-10-21T13:00:00Z', 'userPrincipalName': 'sam@northwind.example', 'appDisplayName': 'Office 365 Exchange Online', 'ipAddress': '198.51.100.20',
     'clientAppUsed': 'Browser', 'location': {'city': 'Pittsburgh', 'state': 'Pennsylvania', 'countryOrRegion': 'US'}, 'status': {'errorCode': 0, 'failureReason': 'Other.'},
     'authenticationRequirement': 'multiFactorAuthentication', 'conditionalAccessStatus': 'success', 'riskLevelDuringSignIn': 'none', 'deviceDetail': {'operatingSystem': 'Windows 10', 'browser': 'Edge 130'}},
    {'id': 's0b', 'createdDateTime': '2026-10-28T13:30:00Z', 'userPrincipalName': 'sam@northwind.example', 'appDisplayName': 'Office 365 Exchange Online', 'ipAddress': '198.51.100.20',
     'clientAppUsed': 'Browser', 'location': {'city': 'Pittsburgh', 'state': 'Pennsylvania', 'countryOrRegion': 'US'}, 'status': {'errorCode': 0, 'failureReason': 'Other.'},
     'authenticationRequirement': 'multiFactorAuthentication', 'conditionalAccessStatus': 'success', 'riskLevelDuringSignIn': 'none', 'deviceDetail': {'operatingSystem': 'Windows 10', 'browser': 'Edge 130'}},
    {'id': 's1', 'createdDateTime': '2026-11-02T14:05:11Z', 'userPrincipalName': 'sam@northwind.example', 'appDisplayName': 'Office 365 Exchange Online', 'ipAddress': '198.51.100.20',
     'clientAppUsed': 'Browser', 'location': {'city': 'Pittsburgh', 'state': 'Pennsylvania', 'countryOrRegion': 'US'}, 'status': {'errorCode': 0, 'failureReason': 'Other.'},
     'authenticationRequirement': 'multiFactorAuthentication', 'conditionalAccessStatus': 'success', 'riskLevelDuringSignIn': 'none', 'deviceDetail': {'operatingSystem': 'Windows 10', 'browser': 'Edge 130'}},
    {'id': 's2', 'createdDateTime': '2026-11-03T08:58:40Z', 'userPrincipalName': 'sam@northwind.example', 'appDisplayName': 'OfficeHome', 'ipAddress': '203.0.113.117',
     'clientAppUsed': 'Browser', 'location': {'city': 'Lagos', 'state': 'Lagos', 'countryOrRegion': 'NG'}, 'status': {'errorCode': 50126, 'failureReason': 'Invalid username or password.'},
     'authenticationRequirement': 'singleFactorAuthentication', 'conditionalAccessStatus': 'notApplied', 'riskLevelDuringSignIn': 'medium', 'deviceDetail': {'operatingSystem': 'Linux', 'browser': 'Chrome 129'}}]
SIGNINS2 = [
    {'id': 's2b', 'createdDateTime': '2026-11-03T09:01:00Z', 'userPrincipalName': 'sam@northwind.example', 'appDisplayName': 'OfficeHome', 'ipAddress': '203.0.113.117',
     'clientAppUsed': 'Browser', 'location': {'city': 'Lagos', 'state': 'Lagos', 'countryOrRegion': 'NG'}, 'status': {'errorCode': 50126, 'failureReason': 'Invalid username or password.'},
     'authenticationRequirement': 'singleFactorAuthentication', 'conditionalAccessStatus': 'notApplied', 'riskLevelDuringSignIn': 'medium', 'deviceDetail': {'operatingSystem': 'Linux', 'browser': 'Chrome 129'}},
    {'id': 's2c', 'createdDateTime': '2026-11-03T09:04:00Z', 'userPrincipalName': 'sam@northwind.example', 'appDisplayName': 'OfficeHome', 'ipAddress': '203.0.113.117',
     'clientAppUsed': 'Browser', 'location': {'city': 'Lagos', 'state': 'Lagos', 'countryOrRegion': 'NG'}, 'status': {'errorCode': 50126, 'failureReason': 'Invalid username or password.'},
     'authenticationRequirement': 'singleFactorAuthentication', 'conditionalAccessStatus': 'notApplied', 'riskLevelDuringSignIn': 'medium', 'deviceDetail': {'operatingSystem': 'Linux', 'browser': 'Chrome 129'}},
    {'id': 's2d', 'createdDateTime': '2026-11-03T09:07:00Z', 'userPrincipalName': 'sam@northwind.example', 'appDisplayName': 'OfficeHome', 'ipAddress': '203.0.113.117',
     'clientAppUsed': 'Browser', 'location': {'city': 'Lagos', 'state': 'Lagos', 'countryOrRegion': 'NG'}, 'status': {'errorCode': 50126, 'failureReason': 'Invalid username or password.'},
     'authenticationRequirement': 'singleFactorAuthentication', 'conditionalAccessStatus': 'notApplied', 'riskLevelDuringSignIn': 'medium', 'deviceDetail': {'operatingSystem': 'Linux', 'browser': 'Chrome 129'}},
    {'id': 's2e', 'createdDateTime': '2026-11-03T09:10:00Z', 'userPrincipalName': 'sam@northwind.example', 'appDisplayName': 'OfficeHome', 'ipAddress': '203.0.113.117',
     'clientAppUsed': 'Browser', 'location': {'city': 'Lagos', 'state': 'Lagos', 'countryOrRegion': 'NG'}, 'status': {'errorCode': 50126, 'failureReason': 'Invalid username or password.'},
     'authenticationRequirement': 'singleFactorAuthentication', 'conditionalAccessStatus': 'notApplied', 'riskLevelDuringSignIn': 'medium', 'deviceDetail': {'operatingSystem': 'Linux', 'browser': 'Chrome 129'}},
    {'id': 's3', 'createdDateTime': '2026-11-03T09:12:03Z', 'userPrincipalName': 'sam@northwind.example', 'appDisplayName': 'OfficeHome', 'ipAddress': '203.0.113.117',
     'clientAppUsed': 'Browser', 'location': {'city': 'Lagos', 'state': 'Lagos', 'countryOrRegion': 'NG'}, 'status': {'errorCode': 0, 'failureReason': 'Other.'},
     'authenticationRequirement': 'multiFactorAuthentication', 'conditionalAccessStatus': 'success', 'riskLevelDuringSignIn': 'high', 'deviceDetail': {'operatingSystem': 'Linux', 'browser': 'Chrome 129'}}]
DIRAUD = [
    {'id': 'd1', 'activityDateTime': '2026-11-03T09:20:44Z', 'activityDisplayName': 'User registered security info', 'category': 'UserManagement', 'result': 'success',
     'initiatedBy': {'user': {'userPrincipalName': 'sam@northwind.example', 'ipAddress': '203.0.113.117'}}, 'targetResources': [{'userPrincipalName': 'sam@northwind.example', 'displayName': 'Sam Example', 'modifiedProperties': []}],
     'additionalDetails': [{'key': 'Method', 'value': 'Microsoft Authenticator app'}]},
    {'id': 'd2', 'activityDateTime': '2026-11-03T09:31:02Z', 'activityDisplayName': 'Consent to application', 'category': 'ApplicationManagement', 'result': 'success',
     'initiatedBy': {'user': {'userPrincipalName': 'sam@northwind.example', 'ipAddress': '203.0.113.117'}}, 'targetResources': [{'displayName': 'Mail Sync Pro', 'id': 'sp-mailsync', 'modifiedProperties': [{'displayName': 'ConsentAction.Permissions', 'newValue': 'Scope: Mail.ReadWrite Mail.Send offline_access'}]}]}]
USERS = [{'id': 'u1', 'userPrincipalName': 'sam@northwind.example', 'displayName': 'Sam Example', 'accountEnabled': True},
         {'id': 'u2', 'userPrincipalName': 'it-admin@northwind.example', 'displayName': 'IT Admin', 'accountEnabled': True}]
METHODS = {'u1': [{'@odata.type': '#microsoft.graph.passwordAuthenticationMethod', 'id': 'pw'},
                  {'@odata.type': '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod', 'id': 'ma1', 'displayName': 'Pixel 6a', 'deviceTag': 'SoftwareTokenActivated', 'createdDateTime': '2026-03-01T10:00:00Z'},
                  {'@odata.type': '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod', 'id': 'ma2', 'displayName': 'SM-A155F', 'deviceTag': 'SoftwareTokenActivated', 'createdDateTime': '2026-11-03T09:20:44Z'}],
           'u2': [{'@odata.type': '#microsoft.graph.passwordAuthenticationMethod', 'id': 'pw'}, {'@odata.type': '#microsoft.graph.fido2AuthenticationMethod', 'id': 'f1', 'displayName': 'YubiKey 5', 'createdDateTime': '2025-08-01T12:00:00Z'}]}
GRANTS = [{'id': 'g1', 'clientId': 'sp-mailsync', 'consentType': 'Principal', 'principalId': 'u1', 'resourceId': 'sp-graph', 'scope': ' Mail.ReadWrite Mail.Send offline_access'}]
SP = {'sp-mailsync': {'id': 'sp-mailsync', 'appId': 'a1b2', 'displayName': 'Mail Sync Pro', 'publisherName': 'Mail Sync Ltd', 'verifiedPublisher': {}, 'appOwnerOrganizationId': '9e9e9e9e-0000-4000-8000-000000000009', 'createdDateTime': '2026-11-03T09:31:02Z'}}
UAL = [
    {'id': 'r1', 'createdDateTime': '2026-11-03T09:35:10Z', 'auditLogRecordType': 'exchangeAdmin', 'operation': 'New-InboxRule', 'userPrincipalName': 'sam@northwind.example', 'clientIp': '203.0.113.117', 'objectId': 'sam@northwind.example\\..',
     'auditData': {'Parameters': [{'Name': 'Name', 'Value': '..'}, {'Name': 'From', 'Value': 'payments@bank.example'}, {'Name': 'ForwardTo', 'Value': 'sam.example.ap@outlook-mail.example'}, {'Name': 'MoveToFolder', 'Value': 'RSS Feeds'}, {'Name': 'MarkAsRead', 'Value': 'True'}]}},
    {'id': 'r2', 'createdDateTime': '2026-11-03T09:40:00Z', 'auditLogRecordType': 'exchangeAdmin', 'operation': 'Set-Mailbox', 'userPrincipalName': 'sam@northwind.example', 'clientIp': '203.0.113.117', 'objectId': 'sam@northwind.example',
     'auditData': {'Parameters': [{'Name': 'Identity', 'Value': 'sam@northwind.example'}, {'Name': 'ForwardingSmtpAddress', 'Value': 'smtp:sam.example.ap@outlook-mail.example'}, {'Name': 'DeliverToMailboxAndForward', 'Value': 'True'}]}},
    {'id': 'r3', 'createdDateTime': '2026-11-01T15:00:00Z', 'auditLogRecordType': 'exchangeAdmin', 'operation': 'Add-MailboxPermission', 'userPrincipalName': 'it-admin@northwind.example', 'clientIp': '198.51.100.20', 'objectId': 'shared@northwind.example',
     'auditData': {'Parameters': [{'Name': 'Identity', 'Value': 'shared@northwind.example'}, {'Name': 'User', 'Value': 'sam@northwind.example'}, {'Name': 'AccessRights', 'Value': 'FullAccess'}]}}]

RISKYUSERS = [{'id': 'u1', 'userPrincipalName': 'sam@northwind.example', 'riskLevel': 'high', 'riskState': 'atRisk', 'riskDetail': 'none', 'riskLastUpdatedDateTime': '2026-11-03T09:15:00Z'}]
RISKDET = [{'id': 'rd1', 'userPrincipalName': 'sam@northwind.example', 'riskEventType': 'unfamiliarFeatures', 'riskLevel': 'high', 'riskState': 'atRisk', 'detectedDateTime': '2026-11-03T09:12:03Z',
            'ipAddress': '203.0.113.117', 'location': {'city': 'Lagos', 'countryOrRegion': 'NG'}, 'detectionTimingType': 'realtime', 'source': 'IdentityProtection'},
           {'id': 'rd0', 'userPrincipalName': 'sam@northwind.example', 'riskEventType': 'anonymizedIPAddress', 'riskLevel': 'low', 'riskState': 'dismissed', 'detectedDateTime': '2026-09-01T10:00:00Z',
            'ipAddress': '203.0.113.9', 'location': {'city': '', 'countryOrRegion': ''}, 'detectionTimingType': 'offline', 'source': 'IdentityProtection'}]
CAPOL = [{'id': 'ca1', 'displayName': 'Require MFA for all users', 'state': 'enabled', 'createdDateTime': '2025-01-10T12:00:00Z', 'modifiedDateTime': '2026-11-03T09:25:00Z',
          'conditions': {'users': {'includeUsers': ['All'], 'excludeUsers': ['u1']}}, 'grantControls': {'operator': 'OR', 'builtInControls': ['mfa']}}]
CALOC = [{'id': 'nl1', 'displayName': 'Office', '@odata.type': '#microsoft.graph.ipNamedLocation', 'isTrusted': True, 'ipRanges': [{'cidrAddress': '198.51.100.0/24'}], 'modifiedDateTime': '2025-01-10T12:00:00Z'}]
NISI = {'nonInteractiveUser': [{'id': 'n1', 'createdDateTime': '2026-11-03T10:02:00Z', 'userPrincipalName': 'sam@northwind.example', 'appDisplayName': 'Mail Sync Pro', 'ipAddress': '203.0.113.117',
                                'isInteractive': False, 'signInEventTypes': ['nonInteractiveUser'], 'status': {'errorCode': 0}, 'location': {'city': 'Lagos', 'countryOrRegion': 'NG'}}],
        'servicePrincipal': [{'id': 'p1', 'createdDateTime': '2026-11-03T10:05:00Z', 'servicePrincipalName': 'Mail Sync Pro', 'servicePrincipalId': 'sp-mailsync', 'appId': 'a1b2', 'ipAddress': '203.0.113.77',
                              'signInEventTypes': ['servicePrincipal'], 'status': {'errorCode': 0}, 'resourceDisplayName': 'Microsoft Graph'}],
        'managedIdentity': []}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def send(self, code, obj):
        b = json.dumps(obj).encode(); self.send_response(code); self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(b)))
        STATE.setdefault('rid', 0); STATE['rid'] += 1; self.send_header('request-id', '00000000-0000-4000-8000-%012d' % STATE['rid']); self.end_headers(); self.wfile.write(b)

    def body(self):
        n = int(self.headers.get('Content-Length') or 0); return self.rfile.read(n).decode() if n else ''

    def do_POST(self):
        p = urllib.parse.urlparse(self.path).path; b = self.body(); STATE['calls'].append(('POST', p))
        if p.endswith('/devicecode'):
            return self.send(200, {'device_code': 'DEV-CODE-123', 'user_code': 'F7K2-9QPL', 'verification_uri': 'https://microsoft.com/devicelogin', 'interval': 1, 'expires_in': 900})
        if p.endswith('/token'):
            f = urllib.parse.parse_qs(b)
            if f.get('grant_type', [''])[0] == 'refresh_token':
                return self.send(200, {'access_token': 'ACCESS-2', 'refresh_token': 'REFRESH-2', 'expires_in': 3600})
            STATE['polls'] += 1
            if STATE['polls'] < 2: return self.send(400, {'error': 'authorization_pending'})
            return self.send(200, {'access_token': 'ACCESS-1', 'refresh_token': 'REFRESH-1', 'expires_in': 3600, 'scope': 'https://graph.microsoft.com/AuditLog.Read.All https://graph.microsoft.com/Directory.Read.All https://graph.microsoft.com/UserAuthenticationMethod.Read.All https://graph.microsoft.com/AuditLogsQuery-Exchange.Read.All offline_access',
                                   'id_token': jwt({'tid': '1f6c2a3b-0000-4000-8000-0000000077d0', 'preferred_username': 'it-admin@northwind.example', 'name': 'IT Admin'})})
        if p == '/v1.0/security/auditLog/queries':
            if self.headers.get('Authorization') != 'Bearer ACCESS-1': return self.send(401, {'error': {'code': 'InvalidAuthenticationToken', 'message': 'expired'}})
            return self.send(201, {'id': 'q1', 'status': 'notStarted', 'body': json.loads(b)})
        return self.send(404, {'error': {'code': 'notFound', 'message': p}})

    def do_GET(self):
        u = urllib.parse.urlparse(self.path); p = u.path; q = urllib.parse.parse_qs(u.query); STATE['calls'].append(('GET', p))
        if p == '/calls': return self.send(200, STATE['calls'])
        if p == '/beta-filters': return self.send(200, STATE.get('beta', []))
        if self.headers.get('Authorization') != 'Bearer ACCESS-1': return self.send(401, {'error': {'code': 'InvalidAuthenticationToken', 'message': 'Access token is empty or expired.'}})
        if p == '/v1.0/organization':
            return self.send(200, {'value': [{'id': '1f6c2a3b-0000-4000-8000-0000000077d0', 'displayName': 'Northwind Shelters', 'verifiedDomains': [{'name': 'northwind.example'}, {'name': 'northwindshelters.onmicrosoft.com'}]}]})
        if p == '/v1.0/auditLogs/signIns':
            if SCEN == 'nop1': return self.send(403, {'error': {'code': 'Authentication_RequestFromNonPremiumTenantOrB2CTenant', 'message': 'Neither tenant is B2C or tenant doesn\'t have premium license'}})
            if q.get('page') == ['2']: return self.send(200, {'value': SIGNINS2})
            return self.send(200, {'value': SIGNINS1, '@odata.nextLink': B + '/auditLogs/signIns?page=2'})
        if p == '/v1.0/auditLogs/directoryAudits':
            if SCEN == 'expired': return self.send(401, {'error': {'code': 'InvalidAuthenticationToken', 'message': 'Lifetime validation failed, the token is expired.'}})
            return self.send(200, {'value': DIRAUD})
        if p == '/v1.0/users': return self.send(200, {'value': USERS})
        if p.startswith('/v1.0/users/') and p.endswith('/authentication/methods'):
            return self.send(200, {'value': METHODS.get(p.split('/')[3], [])})
        if p == '/v1.0/oauth2PermissionGrants': return self.send(200, {'value': GRANTS})
        if p.startswith('/v1.0/servicePrincipals/'): return self.send(200, SP.get(p.split('/')[-1], {'id': p.split('/')[-1]}))
        if p == '/v1.0/security/auditLog/queries/q1':
            STATE['qpolls'] += 1; return self.send(200, {'id': 'q1', 'status': 'running' if STATE['qpolls'] < 2 else 'succeeded'})
        if p == '/v1.0/security/auditLog/queries/q1/records': return self.send(200, {'value': UAL})
        if p.startswith('/v1.0/identityProtection/'):
            if SCEN == 'nop1': return self.send(403, {'error': {'code': 'Forbidden', 'message': 'Your tenant is not licensed for this feature. identityProtection requires Entra ID P1 or P2.'}})
            if p.endswith('/riskyUsers'): return self.send(200, {'value': RISKYUSERS})
            if p.endswith('/riskDetections'):
                f = (q.get('$filter') or [''])[0]
                if 'detectedDateTime ge' not in f or 'le' not in f: return self.send(400, {'error': {'code': 'BadRequest', 'message': 'filter expected'}})
                return self.send(200, {'value': [d for d in RISKDET if d['detectedDateTime'] >= '2026-10-19']})
        if p == '/v1.0/identity/conditionalAccess/policies': return self.send(200, {'value': CAPOL})
        if p == '/v1.0/identity/conditionalAccess/namedLocations': return self.send(200, {'value': CALOC})
        if p == '/beta/auditLogs/signIns':
            f = (q.get('$filter') or [''])[0]; STATE.setdefault('beta', []).append(f)
            for k, v in NISI.items():
                if "signInEventTypes/any(t: t eq '%s')" % k in f and 'createdDateTime ge' in f: return self.send(200, {'value': v})
            return self.send(400, {'error': {'code': 'BadRequest', 'message': 'unexpected filter ' + f}})
        if p == '/beta-filters': return self.send(200, STATE.get('beta', []))
        return self.send(404, {'error': {'code': 'notFound', 'message': p}})


HTTPServer(('127.0.0.1', PORT), H).serve_forever()
