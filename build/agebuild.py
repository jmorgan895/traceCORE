"""traceCORE 7.5 (H2b): age and age-keygen for case encryption, built from the pinned source tag.

age (https://age-encryption.org, BSD-3-Clause) is built here instead of downloaded: the tag's commit is checked, the
Go toolchain is the one age's go.mod names, the build is reproducible (-trimpath), and every binary must match the
SHA-256 pinned in build/components.json ("age"). A different hash stops the build. Needs git and Go on PATH
(Go fetches the pinned toolchain itself). Outputs go to <cache>/age-<tag>/<platform>/.
"""
import hashlib, json, os, shutil, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GO = {'windows-x64': ('windows', 'amd64'), 'macos-arm64': ('darwin', 'arm64'), 'macos-x64': ('darwin', 'amd64'),
      'linux-x64': ('linux', 'amd64'), 'linux-arm64': ('linux', 'arm64')}


def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def fail(msg):
    sys.exit('agebuild: ' + msg)


def pins(path=None):
    return json.load(open(path or os.path.join(ROOT, 'build', 'components.json'), encoding='utf-8'))['components']['age']


def build(platforms, cache, pin_path=None):
    """-> {platform: folder with age(.exe), age-keygen(.exe), LICENSE}"""
    # go build runs inside the source checkout; output paths must not depend on
    # that subprocess working directory when --out was given as a relative path.
    cache = os.path.abspath(cache)
    p = pins(pin_path)
    if not shutil.which('go'):
        fail('Go is needed to build age (case encryption). Install Go, or build with --no-age (encryption then shows age as missing).')
    src = os.path.join(cache, 'age-src-' + p['tag'])
    if not os.path.isdir(os.path.join(src, '.git')):
        if os.path.isdir(src):
            shutil.rmtree(src)
        subprocess.run(['git', 'clone', '-q', '--depth', '1', '--branch', p['tag'], p['repo'], src], check=True)
    head = subprocess.run(['git', '-C', src, 'rev-parse', 'HEAD'], check=True, capture_output=True, text=True).stdout.strip()
    if head != p['commit']:
        fail('age %s is commit %s, pinned %s' % (p['tag'], head, p['commit']))
    out = {}
    for plat in platforms:
        if plat not in GO:
            fail('no age build for ' + plat)
        goos, goarch = GO[plat]
        d = os.path.join(cache, 'age-' + p['tag'], plat)
        os.makedirs(d, exist_ok=True)
        ext = '.exe' if goos == 'windows' else ''
        env = dict(os.environ, CGO_ENABLED='0', GOOS=goos, GOARCH=goarch, GOTOOLCHAIN=p['toolchain'], GOFLAGS='-mod=readonly')
        for tool in ('age', 'age-keygen'):
            dest = os.path.join(d, tool + ext)
            want = p['sha256'][plat][tool]
            if not (os.path.exists(dest) and sha(dest) == want):
                subprocess.run(['go', 'build', '-trimpath', '-ldflags', '-s -w -X main.Version=' + p['tag'], '-o', dest, './cmd/' + tool],
                               cwd=src, env=env, check=True)
            got = sha(dest)
            if got != want:
                fail('%s for %s built to %s, pinned %s (not the reproducible build; check the Go toolchain)' % (tool, plat, got, want))
            os.chmod(dest, 0o755)
        shutil.copyfile(os.path.join(src, 'LICENSE'), os.path.join(d, 'LICENSE'))
        out[plat] = d
    return out


def component(plat):
    p = pins()
    return {'Id': 'age', 'Name': 'age %s (case encryption)' % p['tag'], 'Version': p['tag'], 'Licence': p['licence'], 'Page': p['page'],
            'Source': '%s@%s' % (p['repo'], p['commit']), 'Sha256': p['sha256'][plat]['age']}


if __name__ == '__main__':
    import argparse
    ap = argparse.ArgumentParser(description='build the pinned age binaries (case encryption)')
    ap.add_argument('--out', required=True, help='cache folder')
    ap.add_argument('--platforms', default=','.join(GO))
    a = ap.parse_args()
    for k, v in build(a.platforms.split(','), a.out).items():
        print(k, v)
