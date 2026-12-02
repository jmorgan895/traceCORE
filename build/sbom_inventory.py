"""Shared signing-free archive inventory. Reads bytes only; never extracts or executes them."""
import datetime
import hashlib
import importlib.util
import json
import re
import stat
import unicodedata
import uuid
import zipfile
from pathlib import Path
from go_metadata import build_info


class InventoryError(ValueError):
    def __init__(self, code, reason):
        self.code = code
        super().__init__(reason)


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for b in iter(lambda: f.read(1024 * 1024), b''):
            h.update(b)
    return h.hexdigest()


def prop(name, value):
    return {'name': 'traceCORE:' + name, 'value': str(value)}


def component(ref, name, version, licence, origin):
    if not all(isinstance(s, str) and s.strip() for s in (ref, name, version, licence, origin)):
        raise InventoryError('component-metadata', 'Missing version, licence or origin: ' + str(ref))
    return {'type': 'application', 'bom-ref': ref, 'name': name, 'version': version,
            'licenses': [{'license': {'name': licence}}], 'properties': [prop('origin', origin)]}


def inventory(archive, root, edition, finalization=None):
    root = Path(root)
    finalized = None
    if finalization is not None:
        from finalization import VerifiedFinalization
        finalized = VerifiedFinalization(finalization,archive,root,edition)
    # Reuse the portable path contract, without importing private release orchestration.
    spec = importlib.util.spec_from_file_location('tcx_sbom', root / 'app/exchange/tcx.py')
    tcx = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tcx)
    before = digest(archive)
    if finalized is not None and before!=finalized.data['archiveSha256']:
        raise InventoryError('source-changed','Archive changed after finalization authentication')
    try:
        z = zipfile.ZipFile(archive)
    except zipfile.BadZipFile as e:
        raise InventoryError('unsafe-archive', 'Not a valid ZIP') from e
    with z:
        if len(z.infolist()) > tcx.MAX_FILES:
            raise InventoryError('unsafe-archive','Archive member-count bound exceeded')
        entries, spellings, directories, total = {}, {}, set(), 0
        for f in z.infolist():
            name = f.filename.rstrip('/')
            problem = tcx.name_problem(name)
            if problem or f.flag_bits & 1:
                raise InventoryError('unsafe-archive', problem or 'Encrypted ZIP entry')
            mode = f.external_attr >> 16
            if stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR):
                raise InventoryError('unsafe-archive', 'Link or special archive member')
            for i in range(1, len(name.split('/')) + 1):
                part = '/'.join(name.split('/')[:i]); key = unicodedata.normalize('NFC', part).casefold()
                if key in spellings and spellings[key] != part:
                    raise InventoryError('unsafe-archive', 'Case or Unicode path collision')
                spellings[key] = part
            if f.is_dir():
                if name in entries: raise InventoryError('unsafe-archive', 'File/directory collision')
                directories.update('/'.join(name.split('/')[:i]) for i in range(1,len(name.split('/'))+1))
                continue
            if name in entries:
                raise InventoryError('unsafe-archive', 'Duplicate ZIP entry')
            if any('/'.join(name.split('/')[:i]) in entries for i in range(1,len(name.split('/')))) or name in directories:
                raise InventoryError('unsafe-archive', 'File/directory collision')
            total += f.file_size
            if total > tcx.MAX_TOTAL or len(entries) >= tcx.MAX_FILES or (f.file_size > 1024**2 and f.file_size > max(1, f.compress_size) * tcx.MAX_RATIO):
                raise InventoryError('unsafe-archive', 'Archive resource bound exceeded')
            directories.update('/'.join(name.split('/')[:i]) for i in range(1,len(name.split('/')))); entries[name] = f

        def read(name, limit=32 * 1024**2):
            if name not in entries or entries[name].file_size > limit:
                raise InventoryError('required-file', 'Missing or oversized metadata: ' + name)
            return z.read(entries[name])

        def js(name):
            return json.loads(read(name).decode('utf-8-sig'))

        member_hashes={}
        def member_digest(name):
            if name not in entries:raise InventoryError('required-file','Missing component payload: '+name)
            if name in member_hashes:return member_hashes[name]
            h=hashlib.sha256()
            with z.open(entries[name]) as stream:
                for block in iter(lambda:stream.read(1024**2),b''):h.update(block)
            member_hashes[name]=h.hexdigest()
            return member_hashes[name]

        def matches_pin(name,want):
            if member_digest(name)==want:return True
            return finalized is not None and finalized.allows(name,want,read(name,256*1024**2))

        eds = [n for n in entries if n.endswith('/traceCORE/edition.json') or n == 'traceCORE/edition.json']
        if len(eds) != 1:
            raise InventoryError('edition', 'Expected exactly one packaged edition')
        app = eds[0][:-len('edition.json')]; drive = app[:-len('traceCORE/')]
        ed = js(eds[0]); version = ed.get('Version')
        if str(ed.get('Edition', '')).lower() != edition or not isinstance(version, str) or not version:
            raise InventoryError('edition', 'Packaged edition/version does not match request')
        str_name = app + 'addons/components.json'
        if js(str_name) != json.loads((root / 'app/addons/components.json').read_text(encoding='utf-8-sig')):
            raise InventoryError('source-mismatch', 'Packaged component policy differs from source root')
        for required in ['LICENSE-TOOL.txt', 'THIRD-PARTY-NOTICES.txt']:
            if not read(app + required).strip():
                raise InventoryError('missing-license', 'Empty licence/notice: ' + required)
        if edition == 'public' and any(n.startswith(app + 'itcatalog/elemental') or '/build/release/' in n for n in entries):
            raise InventoryError('public-contamination', 'Private content in public archive')
        if any(n.startswith(drive + p) for n in entries for p in ('Cases/', 'Reports/', 'case/clients/')):
            raise InventoryError('case-data', 'Case/report data must not be packaged')
        secret_names = {'case-keys.dat', 'online-keys.dat', 'case-key.age'}
        if any(n.startswith(app+'config/') or Path(n).name in secret_names or Path(n).name.startswith('traceCORE-recovery-key-') for n in entries):
            raise InventoryError('runtime-state', 'Runtime configuration/key material must not be packaged')
        template_files = {n[len(drive+'case/'):]: hashlib.sha256(read(n)).hexdigest() for n in entries if n.startswith(drive+'case/')}
        if template_files and template_files != json.loads((root/'build/case-templates.json').read_text()):
            raise InventoryError('case-data', 'Case templates differ from the reviewed blank template pins')
        pins = json.loads((root / 'build/components.json').read_text())
        provenance = json.loads((root / 'toolkit/Forensic-Bundle/provenance/downloads.json').read_text())
        tools = js(app + 'addons/tools.manifest.json')
        catalog = js(str_name)['components']
        by_id = {c['id']: c for c in catalog}
        components, owners, deps, platform_set = {}, {}, {}, set()

        def age_dependencies(prefix, platform, owner):
            policy = json.loads((root/'build/age-dependencies.json').read_text())
            goos, goarch = {'windows-x64':('windows','amd64'),'linux-x64':('linux','amd64'),'linux-arm64':('linux','arm64'),'macos-x64':('darwin','amd64'),'macos-arm64':('darwin','arm64')}[platform]
            for tool, want in pins['components']['age']['sha256'][platform].items():
                binary = prefix+tool+('.exe' if goos=='windows' else '')
                raw = read(binary)
                if not matches_pin(binary,want): raise InventoryError('runtime-pin','age binary differs from pinned build')
                try: version, lines = build_info(raw)
                except ValueError as e: raise InventoryError('go-inventory',str(e)) from e
                settings = dict(line[1].split('=',1) for line in lines if line[0]=='build' and len(line)==2 and '=' in line[1])
                main = [line for line in lines if line[0]=='mod']
                if version != policy['toolchain'] or settings.get('GOOS') != goos or settings.get('GOARCH') != goarch or settings.get('vcs.revision') != pins['components']['age']['commit'] or settings.get('vcs.modified') != 'false' or not main or main[0][1:3] != ['filippo.io/age',pins['components']['age']['tag']]:
                    raise InventoryError('go-inventory','age build provenance differs from reviewed source/toolchain/platform')
                modules = [('stdlib',policy['standardLibrary'])]
                for line in lines:
                    if line[0] != 'dep': continue
                    if len(line) != 4 or line[1] not in policy['modules']: raise InventoryError('go-inventory','Unreviewed embedded Go module')
                    pin = policy['modules'][line[1]]
                    if [pin['version'],pin['goSum']] != line[2:]: raise InventoryError('go-inventory','Go module version/checksum differs')
                    modules.append((line[1],pin))
                for name,pin in modules:
                    evidence=prefix+'third-party/'+pin['licenseFile']
                    if evidence not in entries or hashlib.sha256(read(evidence)).hexdigest()!=pin['licenseSha256']:
                        raise InventoryError('missing-license','Missing or changed embedded Go dependency licence: '+name)
                    ref=owner+':go:'+name
                    c=component(ref,'Go standard library' if name=='stdlib' else name,pin['version'],pin['licence'],pin['origin']);c['type']='library'
                    c['properties'].append(prop('licenseEvidence',json.dumps([evidence])))
                    if name!='stdlib':c['properties'].append(prop('goModuleSum',pin['goSum']))
                    components[ref]=c;deps.setdefault(ref,[])
                    if ref not in deps.setdefault(owner,[]):deps[owner].append(ref)

        def add(ref, name, ver, licence, origin, members, notices):
            members = sorted(set(members))
            if not members:
                return
            proof = [n for n in entries if any(n == p or n.startswith(p.rstrip('/') + '/') for p in notices)]
            if not proof or not any(read(n).strip() for n in proof):
                raise InventoryError('missing-license', 'No packaged licence evidence for ' + ref)
            c = component(ref, name, ver, licence, origin)
            c['properties'].append(prop('licenseEvidence', json.dumps(sorted(proof))))
            components[ref] = c; deps[ref] = []
            for n in members:
                if n not in entries:
                    raise InventoryError('missing-component', 'Missing component file: ' + n)
                if n in owners:
                    raise InventoryError('component-overlap', 'Ambiguous file ownership: ' + n)
                owners[n] = ref

        def runtime_dependencies(prefix, platform, kind, owner):
            policy = root/'build/runtime-metadata'/(kind+'-'+platform+'.cdx.json')
            meta = prefix+'runtime-components.cdx.json'
            if not policy.is_file() or meta not in entries:
                raise InventoryError('runtime-inventory','Resolved '+kind+' dependency inventory is unavailable for '+platform)
            approved = json.loads(policy.read_text())
            if js(meta) != approved:raise InventoryError('runtime-inventory','Packaged runtime inventory differs from reviewed source metadata')
            values={p['name']:p['value'] for p in approved['metadata']['properties']}
            if values['traceCORE:sourceArchiveSha256']!=pins['components'][kind][platform]['sha256']:
                raise InventoryError('runtime-pin','Runtime inventory differs from source archive pin')
            if kind=='pwsh' and hashlib.sha256(read(prefix+'pwsh.deps.json')).hexdigest()!=values['traceCORE:depsSha256']:
                raise InventoryError('runtime-inventory','Runtime resolved dependency file changed')
            refs={c['bom-ref']:owner+':'+c['bom-ref'] for c in approved['components']}
            for c in approved['components']:
                c=json.loads(json.dumps(c));old=c['bom-ref'];c['bom-ref']=refs[old]
                props={p['name']:p['value'] for p in c['properties']}
                evidence=json.loads(props['traceCORE:licenseEvidenceHashes'])
                for name,want in evidence.items():
                    if not name.startswith('third-party/') or len(Path(name).parts)!=2 or prefix+name not in entries or hashlib.sha256(read(prefix+name)).hexdigest()!=want:
                        raise InventoryError('missing-license','Missing or changed runtime dependency licence')
                if not evidence:raise InventoryError('missing-license','Runtime dependency has no licence evidence')
                for proof in json.loads(props.get('traceCORE:payloadEvidence','[]')):
                    if not matches_pin(prefix+proof['path'],proof['sha256']):raise InventoryError('runtime-inventory','Runtime dependency payload fingerprint differs')
                c['properties']=[p for p in c['properties'] if p['name']!='traceCORE:licenseEvidence']+[prop('licenseEvidence',json.dumps([prefix+p for p in evidence]))]
                components[c['bom-ref']]=c;deps[c['bom-ref']]=[]
            for edge in approved['dependencies']:
                if any(child not in refs for child in edge['dependsOn']):raise InventoryError('runtime-inventory','Unresolved runtime dependency reference')
                parent=refs.get(edge['ref'],owner)
                deps[parent]+=list(refs[x] for x in edge['dependsOn'])

        # Existing catalog entries are included only when their actual paths are bundled.
        mappings = {
            'fonts-ui': ('ui/fonts/', ['ui/fonts/OFL-Poppins.txt', 'ui/fonts/OFL-Kristi.txt']),
            'signature-base': ('rules/', ['rules/LICENSE-signature-base.txt']),
            'webview2': ('bin/', ['bin/LICENSE-WebView2.txt']),
            'sqlite': ('addons/Tools/SQLite/', ['addons/Tools/SQLite/PROVENANCE.txt']),
            'managedesent': ('addons/Tools/ManagedEsent/', ['addons/Tools/ManagedEsent/PROVENANCE.txt']),
            'tesseract': ('addons/Tools/Tesseract/', ['addons/Tools/Tesseract/licenses/']),
        }
        for ident, (prefix, notices) in mappings.items():
            members = [n for n in entries if n.startswith(app + prefix)]
            if ident == 'webview2': members = [n for n in members if 'WebView2' in n]
            if ident == 'signature-base': members += [n for n in entries if n.startswith(app + 'addons/Rules/signature-base/')]
            c = by_id[ident]; match = re.search(r'\d+(?:\.\d+)+', c['name'])
            add('catalog:' + ident, c['name'], match.group() if match else 'content-sha256:' + hashlib.sha256(''.join(hashlib.sha256(read(n)).hexdigest() for n in members).encode()).hexdigest(), c['licence'], c.get('page', 'app/addons/components.json'), members, [app + n for n in notices])
        metric = app + 'pdf-font-widths.json'
        if metric in entries:
            c = by_id['font-metrics']
            add('catalog:font-metrics', c['name'], 'content-sha256:' + hashlib.sha256(read(metric)).hexdigest(), c['licence'], 'ReportLab-derived width facts; see packaged licence', [metric], [app + 'LICENSE-FONT-METRICS.txt'])
        age = pins['components']['age']
        add('age:windows-x64', age['name'], age['tag'].lstrip('v'), age['licence'], age['repo'],
            [n for n in entries if n.startswith(app + 'bin/age/')], [app + 'bin/age/LICENSE'])
        if 'age:windows-x64' in components: age_dependencies(app+'bin/age/','windows-x64','age:windows-x64')
        for exe, want in age['sha256']['windows-x64'].items():
            n = app + 'bin/age/' + exe + '.exe'
            if n in entries and not matches_pin(n,want):
                raise InventoryError('runtime-pin', 'age binary differs from pinned build')
        for tool in tools['files']:
            n = app + 'addons/' + tool['path'].replace('\\', '/')
            if n in entries and member_digest(n) != tool['sha256'].lower():
                raise InventoryError('tool-hash', 'Tool manifest fingerprint mismatch: ' + n)

        # Platform manifests cover the exact runtime files in each smaller archive.
        for n in sorted(entries):
            if not n.startswith(app + 'platform/') or not n.endswith('/MANIFEST.json'):
                continue
            m = js(n); plat = m['Platform']; platform_set.add(plat)
            if str(m['Edition']).lower() != edition or m['Version'] != version:
                raise InventoryError('platform-metadata', 'Platform edition/version mismatch')
            pd = n[:-len('MANIFEST.json')]
            if m.get('Kind') != 'traceCORE platform manifest' or pd.rstrip('/').split('/')[-1] != plat:
                raise InventoryError('platform-metadata', 'Platform identity is inconsistent')
            if plat != 'windows-x64':
                actual = {p[len(pd):] for p in entries if p.startswith(pd) and p not in {n, pd+'SHA256SUMS', pd+'EXECUTABLES'}}
                if actual != set(m['Files']):
                    raise InventoryError('platform-membership', 'Platform manifest does not cover its exact archive members')
            for rel, data in m['Files'].items():
                full = drive + rel if plat == 'windows-x64' else pd + rel
                if full not in entries or entries[full].file_size != data['size']:
                    raise InventoryError('platform-hash', 'Platform file missing or wrong size')
                with z.open(entries[full]) as stream:
                    h = hashlib.sha256()
                    for block in iter(lambda: stream.read(1024**2), b''): h.update(block)
                if h.hexdigest() != data['sha256']:
                    raise InventoryError('platform-hash', 'Platform file fingerprint mismatch')
            for c in m.get('Components', []):
                ident = c['Id']; prefix = pd + ident + '/'
                members = [p for p in entries if p.startswith(prefix)]
                if ident in ('pwsh', 'python'):
                    pin = pins['components'][ident][plat]
                    if c.get('Sha256') != pin['sha256'] or c['Version'] != pin['version']:
                        raise InventoryError('runtime-pin', 'Runtime provenance differs from source pin')
                elif ident == 'host-native':
                    meta = pd + 'native-components.cdx.json'
                    if meta not in entries:
                        raise InventoryError('native-inventory', 'Native dependency inventory is absent; rebuild with the current native builder')
                    native = js(meta)
                    if native.get('bomFormat') != 'CycloneDX' or native.get('specVersion') != '1.5' or native['metadata']['component']['version'] != version:
                        raise InventoryError('native-inventory', 'Native inventory contract/version mismatch')
                    dependencies = native.get('components', [])
                    if not dependencies or len(dependencies) > 5000:
                        raise InventoryError('native-inventory', 'Missing or excessive native dependencies')
                    refs = {}
                    for dependency in dependencies:
                        ref = 'platform:' + plat + ':' + dependency['bom-ref']
                        if ref in components: raise InventoryError('native-inventory', 'Duplicate native dependency')
                        evidence = next((p['value'] for p in dependency.get('properties', []) if p['name']=='traceCORE:licenseEvidence'), '[]')
                        paths = json.loads(evidence)
                        if not paths or not all(isinstance(p,str) and p.startswith('third-party/') and pd+p in entries for p in paths):
                            raise InventoryError('missing-license', 'Native dependency notice is absent')
                        if not all(read(pd+p).strip() for p in paths): raise InventoryError('missing-license', 'Empty native licence evidence')
                        label = dependency['licenses'][0]['license']
                        dep = component(ref, dependency['name'], dependency['version'], label.get('id') or label.get('name'), 'resolved native publish dependency')
                        dep['type']='library';dep['hashes']=dependency['hashes']
                        for value in dep['hashes']:
                            if value.get('alg') != 'SHA-512' or not re.fullmatch('[0-9a-f]{128}',value.get('content','')):
                                raise InventoryError('native-inventory','Invalid native package hash')
                        pin = json.loads((root/'build/native-licenses/pins.json').read_text()).get(dependency['name'])
                        if pin and (pin['version'] != dependency['version'] or pin['sha512'] != dep['hashes'][0]['content']):
                            raise InventoryError('native-inventory', 'Native dependency differs from reviewed pin')
                        dep['properties'].append(prop('licenseEvidence',json.dumps([pd+p for p in paths])))
                        components[ref]=dep;deps[ref]=[];refs[dependency['bom-ref']]=ref
                    for edge in native.get('dependencies', []):
                        if edge['ref'] in refs:
                            if any(child not in refs for child in edge['dependsOn']): raise InventoryError('native-inventory','Broken native dependency link')
                            deps[refs[edge['ref']]] += [refs[child] for child in edge['dependsOn']]
                    members = [p for p in entries if p.startswith(pd) and p not in {n,pd+'SHA256SUMS',pd+'EXECUTABLES',pd+'collector-components.cdx.json'} and not any(p.startswith(pd+kind+'/') for kind in ('pwsh','python','age','collector-licenses')) and p != pd+'tccollect']
                    add('platform:'+plat+':host-native',c['Name'],c['Version'],c['Licence'],c.get('Source','src/host-native'),members,[pd+'third-party/'])
                    deps['platform:'+plat+':host-native'] += list(refs.values())
                    continue
                elif ident == 'tccollect':
                    members = [pd + 'tccollect']
                    if (c.get('Version') != version or c.get('Source') != 'src/collectors/tccollect'
                            or c.get('Licence') != 'Apache-2.0' or not re.fullmatch('[0-9a-f]{64}',c.get('Sha256',''))
                            or not matches_pin(members[0],c['Sha256'])):
                        raise InventoryError('collector-inventory','Collector identity or fingerprint differs from its platform component')
                    raw=read(members[0],256*1024**2)
                    if raw[:4] in (b'\x7fELF',b'\xcf\xfa\xed\xfe',b'\xca\xfe\xba\xbe'):
                        import collector_components
                        try:approved,cp=collector_components.policy(root,plat)
                        except (ValueError,OSError,KeyError) as e:raise InventoryError('collector-dependencies',str(e)) from e
                        meta=pd+'collector-components.cdx.json'
                        if meta not in entries or js(meta)!=approved or not matches_pin(members[0],cp['traceCORE:payloadSha256']):raise InventoryError('collector-dependencies','Collector payload/dependency metadata differs from reviewed policy')
                        proof=json.loads(cp['traceCORE:licenseFileHashes'])
                        for path,want in proof.items():
                            if pd+path not in entries or member_digest(pd+path)!=want:raise InventoryError('missing-license','Collector incorporated-software notice is missing or changed')
                        extras=[p for p in entries if p.startswith(pd+'collector-licenses/')]
                        if set(extras)!={pd+p for p in proof}:raise InventoryError('collector-dependencies','Collector notice membership differs')
                        members += [meta]+extras
                        mapped={d['bom-ref']:'platform:'+plat+':collector:'+d['bom-ref'] for d in approved['components']}
                        for dep in approved['components']:
                            item=json.loads(json.dumps(dep));item['bom-ref']=mapped[dep['bom-ref']]
                            for p in item.get('properties',[]):
                                if p['name']=='traceCORE:licenseEvidence':p['value']=json.dumps([pd+n for n in json.loads(p['value'])])
                            components[item['bom-ref']]=item;deps[item['bom-ref']]=[]
                        collector_ref='platform:'+plat+':'+ident
                        add(collector_ref,c['Name'],c['Version'],c['Licence'],c['Source'],members,[app+'LICENSE-TOOL.txt'])
                        for edge in approved['dependencies']:
                            parent=collector_ref if edge['ref']==approved['metadata']['component']['bom-ref'] else mapped[edge['ref']]
                            deps[parent]=[mapped[n] for n in edge['dependsOn']]
                        components[collector_ref]['properties'] += [prop('buildSha256',c['Sha256']),prop('collectorPolicyVerified','true'),prop('reviewLimit',cp['traceCORE:provenanceLimit']),prop('releaseClearance',cp['traceCORE:releaseClearance'])]
                    else:
                        add('platform:' + plat + ':' + ident,c['Name'],c['Version'],c['Licence'],c['Source'],members,[app+'LICENSE-TOOL.txt'])
                        components['platform:'+plat+':'+ident]['properties'].append(prop('buildSha256',c['Sha256']))
                    continue
                add('platform:' + plat + ':' + ident, c['Name'], c['Version'], c['Licence'], c.get('Url') or c.get('Source', ''), members,
                    [p for p in members if re.search(r'(?i)(licen[cs]e|copying|third.party)', p)])
                ref = 'platform:' + plat + ':' + ident
                if ref in components and c.get('Sha256'):
                    components[ref]['properties'].append(prop('downloadSha256', c['Sha256']))
                if ident == 'age' and ref in components: age_dependencies(prefix,plat,ref)
                if ident in ('pwsh','python') and ref in components: runtime_dependencies(prefix,plat,ident,ref)
        toolkit = app + 'tools/Forensic-Bundle/'
        toolkit_members = [n for n in entries if n.startswith(toolkit)]
        if toolkit_members:
            # Source-only toolkit copies are valid; do not claim their catalogued optional tools are bundled.
            binaries = [n for n in toolkit_members if Path(n).suffix.lower() in {'.exe','.dll','.so','.dylib','.pyd','.whl','.zip'}]
            if binaries:
                raise InventoryError('toolkit-inventory', 'Bundled toolkit binaries require a reviewed resolved dependency/licence inventory. The source download list alone cannot establish embedded dependency coverage.')
            add('toolkit:scripts', 'traceCORE toolkit scripts (no third-party programs)', version, 'Apache-2.0', 'toolkit/Forensic-Bundle source', toolkit_members, [toolkit+'LICENSE-ADDON-SCRIPTS.txt'])
        # File inventory is exhaustive, including resources omitted by the old source-folder SBOM.
        file_components = []
        own = 'application:traceCORE'
        for n, f in sorted(entries.items()):
            if n not in owners:
                if n.startswith(app+'platform/') and n.endswith('/tccollect'):
                    raise InventoryError('collector-inventory','Collector has no declared platform component')
                with z.open(f) as stream: magic = stream.read(4)
                if (Path(n).suffix.lower() in {'.exe', '.dll', '.so', '.dylib', '.woff', '.woff2', '.ttf', '.otf'} or magic in (b'\x7fELF', b'\xcf\xfa\xed\xfe')) and n != drive + 'traceCORE.exe':
                    raise InventoryError('unresolved-component', 'Unmapped bundled binary: ' + n)
                owners[n] = own
            h = hashlib.sha256(); length = 0
            with z.open(f) as stream:
                for block in iter(lambda: stream.read(1024**2), b''):
                    length += len(block)
                    if length > f.file_size: raise InventoryError('unsafe-archive', 'Expanded size exceeded')
                    h.update(block)
            ref = 'file:' + n
            file_components.append({'type': 'file', 'bom-ref': ref, 'name': n, 'hashes': [{'alg': 'SHA-256', 'content': h.hexdigest()}],
                                    'properties': [prop('bytes', length), prop('owner', owners[n])]})
            deps.setdefault(owners[n], []).append(ref)
        if finalized is not None:finalized.finish(read,entries,drive,app,platform_set)
        if digest(archive) != before:
            raise InventoryError('source-changed', 'Archive changed during inventory')
        deps.setdefault(own, []).extend(sorted(components))
        app_c = component(own, 'traceCORE' + (' (internal edition)' if edition == 'internal' else ''), version, 'Apache-2.0', 'traceCORE source')
        app_c['properties'] += [prop('inputSha256:'+name, digest(root / name)) for name in ['build/components.json','toolkit/Forensic-Bundle/provenance/downloads.json','build/age-dependencies.json']]
        app_c['hashes'] = [{'alg': 'SHA-256', 'content': before}]
        app_c['properties'] += [prop('edition', edition), prop('platforms', ','.join(sorted(platform_set))), prop('archive', archive.name), prop('signed', 'false')]
        return {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'serialNumber': 'urn:uuid:' + str(uuid.uuid4()), 'version': 1,
                'metadata': {'timestamp': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'), 'component': app_c},
                'components': list(components.values()) + file_components,
                'dependencies': [{'ref': key, 'dependsOn': sorted(value)} for key, value in sorted(deps.items())]}
