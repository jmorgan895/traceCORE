# traceCORE 7.4 - trust helpers for the Python engine (standard library only).
#   ed25519_verify   RFC 8032 Ed25519 signature check (pure Python; one check takes well under a second)
#   check_manifest   reads update.json + update.json.sig and checks the signature with the Elemental public key
#   GitHub device sign-in for internal drives (traceCORE Internal GitHub App, no client secret)
# Nothing here signs anything: the private key never exists on a drive.
import base64, hashlib, json, os, time, urllib.parse, urllib.request

# ---------------------------------------------------------------- Ed25519 (RFC 8032, verification only)
_p = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_d = (-121665 * pow(121666, _p - 2, _p)) % _p
_I = pow(2, (_p - 1) // 4, _p)

def _xrecover(y, sign):
    x2 = (y * y - 1) * pow(_d * y * y + 1, _p - 2, _p) % _p
    if x2 == 0:
        if sign: return None
        return 0
    x = pow(x2, (_p + 3) // 8, _p)
    if (x * x - x2) % _p != 0: x = x * _I % _p
    if (x * x - x2) % _p != 0: return None
    if (x & 1) != sign: x = _p - x
    return x

def _add(P, Q):
    (X1, Y1, Z1, T1), (X2, Y2, Z2, T2) = P, Q
    A = (Y1 - X1) * (Y2 - X2) % _p; B = (Y1 + X1) * (Y2 + X2) % _p
    C = 2 * T1 * T2 * _d % _p; D = 2 * Z1 * Z2 % _p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _p, G * H % _p, F * G % _p, E * H % _p)

def _mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1: Q = _add(Q, P)
        P = _add(P, P); s >>= 1
    return Q

def _eq(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % _p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % _p == 0

def _decode(b):
    if len(b) != 32: return None
    y = int.from_bytes(b, 'little'); sign = y >> 255; y &= (1 << 255) - 1
    if y >= _p: return None
    x = _xrecover(y, sign)
    if x is None: return None
    return (x, y, 1, x * y % _p)

_gy = 4 * pow(5, _p - 2, _p) % _p
_G = (_xrecover(_gy, 0), _gy, 1, _xrecover(_gy, 0) * _gy % _p)

def ed25519_verify(public, message, signature):
    """True when signature (64 bytes) is a valid Ed25519 signature of message by public (32 bytes)."""
    if len(public) != 32 or len(signature) != 64: return False
    A = _decode(public); R = _decode(signature[:32])
    if A is None or R is None: return False
    S = int.from_bytes(signature[32:], 'little')
    if S >= _L: return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), 'little') % _L
    return _eq(_mul(S, _G), _add(R, _mul(h, A)))

# ---------------------------------------------------------------- manifests
def load_key(path):
    k = json.load(open(path, encoding='utf-8-sig'))
    return k.get('KeyId', ''), base64.b64decode(k['PublicKey'])

def check_manifest(manifest_bytes, sig_text, key_path):
    """-> dict Ok, KeyId, Manifest (parsed) or Message."""
    try:
        kid, pub = load_key(key_path)
    except Exception as e:
        return {'Ok': False, 'Message': 'The update key is missing from this drive: %s' % e}
    if not pub.strip(b'\0'):
        return {'Ok': False, 'Message': 'This build has no update key yet (development build).'}
    try:
        sig = base64.b64decode(sig_text.strip())
    except Exception:
        return {'Ok': False, 'Message': 'The signature file is not readable.'}
    if not ed25519_verify(pub, manifest_bytes, sig):
        return {'Ok': False, 'Message': 'The signature does not match: this update was not published by Elemental Enterprise, or it was changed after signing.'}
    try:
        m = json.loads(manifest_bytes.decode('utf-8-sig'))
    except Exception as e:
        return {'Ok': False, 'Message': 'The signed manifest is not readable: %s' % e}
    if m.get('KeyId') and kid and m.get('KeyId') != kid:
        return {'Ok': False, 'Message': 'The manifest names a different key (%s).' % m.get('KeyId')}
    return {'Ok': True, 'KeyId': kid, 'Manifest': m}

def _get(url, headers=None, timeout=20, limit=50 * 1024 * 1024):
    req = urllib.request.Request(url, headers=dict({'User-Agent': 'traceCORE'}, **(headers or {})))
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read(limit + 1)
    if len(data) > limit: raise ValueError('download larger than expected')
    return data

def release_manifest(release):
    """Given a GitHub release JSON: downloads update.json and its signature and checks them."""
    assets = {a.get('name'): a.get('browser_download_url') for a in release.get('assets', [])}
    if 'update.json' not in assets or 'update.json.sig' not in assets:
        return {'Signed': 'none', 'Message': 'This release has no signed manifest.'}
    key = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'addons', 'update-key.json')
    m = _get(assets['update.json'], limit=2 * 1024 * 1024); s = _get(assets['update.json.sig'], limit=4096).decode('ascii', 'replace')
    r = check_manifest(m, s, key)
    if not r['Ok']:
        return {'Signed': 'bad', 'Message': r['Message']}
    return {'Signed': 'ok', 'KeyId': r['KeyId'], 'Manifest': r['Manifest'], 'ManifestSha256': hashlib.sha256(m).hexdigest()}

def fetch_part(manifest, part_id, out_path):
    """Downloads one part listed in a verified manifest and checks its SHA-256 before keeping it."""
    parts = [p for p in manifest.get('Parts', []) if p.get('Id') == part_id]
    if not parts: return {'Ok': False, 'Message': 'The signed manifest does not list %s.' % part_id}
    p = parts[0]; data = _get(p['Url'], limit=int(p.get('Size') or 0) + 1024 if p.get('Size') else 200 * 1024 * 1024)
    h = hashlib.sha256(data).hexdigest()
    if h != str(p.get('Sha256', '')).lower():
        return {'Ok': False, 'Message': 'The download does not match the signed manifest (SHA-256 %s, expected %s).' % (h, p.get('Sha256'))}
    tmp = out_path + '.download'
    open(tmp, 'wb').write(data); os.replace(tmp, out_path)
    return {'Ok': True, 'Sha256': h, 'Version': p.get('Version', ''), 'Size': len(data)}

# ---------------------------------------------------------------- GitHub device sign-in (GitHub App user tokens)
def _post_form(url, fields, timeout=20):
    req = urllib.request.Request(url, data=urllib.parse.urlencode(fields).encode(), headers={'Accept': 'application/json', 'User-Agent': 'traceCORE'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode('utf-8'))

def gh_device_start(client_id):
    j = _post_form('https://github.com/login/device/code', {'client_id': client_id})
    if 'device_code' not in j: return {'Ok': False, 'Message': j.get('error_description') or j.get('error') or 'GitHub did not start the sign-in.'}
    return {'Ok': True, 'UserCode': j['user_code'], 'Url': j.get('verification_uri', 'https://github.com/login/device'), 'DeviceCode': j['device_code'], 'Interval': int(j.get('interval', 5)), 'ExpiresIn': int(j.get('expires_in', 900))}

def _token_result(j):
    if 'access_token' in j:
        now = int(time.time())
        return {'Ok': True, 'Token': {'Access': j['access_token'], 'Refresh': j.get('refresh_token', ''), 'Expires': now + int(j.get('expires_in', 0)) if j.get('expires_in') else 0,
                                      'RefreshExpires': now + int(j.get('refresh_token_expires_in', 0)) if j.get('refresh_token_expires_in') else 0}}
    e = j.get('error', '')
    words = {'authorization_pending': 'Waiting for you to approve on GitHub.', 'slow_down': 'Waiting for you to approve on GitHub.', 'expired_token': 'The code expired. Start again.',
             'access_denied': 'The sign-in was cancelled on GitHub.', 'bad_refresh_token': 'The saved sign-in has ended. Sign in again.'}
    return {'Ok': False, 'State': e, 'Message': words.get(e, j.get('error_description') or e or 'GitHub did not answer.')}

def gh_device_poll(client_id, device_code):
    return _token_result(_post_form('https://github.com/login/oauth/access_token', {'client_id': client_id, 'device_code': device_code, 'grant_type': 'urn:ietf:params:oauth:grant-type:device_code'}))

def gh_refresh(client_id, refresh_token):
    return _token_result(_post_form('https://github.com/login/oauth/access_token', {'client_id': client_id, 'refresh_token': refresh_token, 'grant_type': 'refresh_token'}))

def gh_user(access):
    j = json.loads(_get('https://api.github.com/user', {'Authorization': 'Bearer ' + access, 'Accept': 'application/vnd.github+json'}, limit=1024 * 1024).decode('utf-8'))
    return j.get('login', '')

def gh_fetch(access, repo, path, out_path):
    """Reads one file of the private repository (read-only) into out_path; -> Ok, Sha256, Size."""
    url = 'https://api.github.com/repos/%s/contents/%s' % (repo, urllib.parse.quote(path))
    data = _get(url, {'Authorization': 'Bearer ' + access, 'Accept': 'application/vnd.github.raw', 'X-GitHub-Api-Version': '2022-11-28'}, limit=20 * 1024 * 1024)
    tmp = out_path + '.download'
    open(tmp, 'wb').write(data); os.replace(tmp, out_path)
    return {'Ok': True, 'Sha256': hashlib.sha256(data).hexdigest(), 'Size': len(data)}
