"""Internal native build inventory: resolved runtime dependencies and their actual licence evidence.

No command-line interface, network access or signing. Called immediately after dotnet publish.
"""
import base64
import hashlib
import json
import re
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path


def write_native_inventory(project, intermediate, output, rid):
    project, intermediate, output = map(Path, (project, intermediate, output))
    root = project.parents[1]
    assets = json.loads((intermediate / 'project.assets.json').read_text())
    # Directory publishes retain this file beside the actual payload. Single-file
    # publishes embed it, leaving the resolved copy in the intermediate tree.
    published = output / 'traceCORE.deps.json'
    if published.is_file():
        dependency_file = published
    else:
        candidates = list(intermediate.glob('**/' + rid + '/traceCORE.deps.json'))
        if len(candidates) != 1:
            raise ValueError('Exactly one resolved native dependency file is required for ' + rid)
        dependency_file = candidates[0]
    deps = json.loads(dependency_file.read_text())
    if deps.get('runtimeTarget', {}).get('name', '').rsplit('/', 1)[-1] != rid:
        raise ValueError('Resolved native dependency platform differs from ' + rid)
    pins = json.loads((root / 'build/native-licenses/pins.json').read_text())
    packages, graph = [], []
    references = {}
    target = deps['targets'][deps['runtimeTarget']['name']]
    for key, info in deps['libraries'].items():
        if info['type'] == 'project':
            continue
        ident, version = key.rsplit('/', 1)
        ident = ident.removeprefix('runtimepack.') if hasattr(ident, 'removeprefix') else re.sub('^runtimepack\\.', '', ident)
        if not re.fullmatch(r'[A-Za-z0-9_.-]+', ident) or not re.fullmatch(r'[A-Za-z0-9.+-]+', version):
            raise ValueError('Unsafe resolved dependency identity')
        folders = [Path(p) / ident.lower() / version for p in assets['packageFolders']]
        folder = next((p for p in folders if p.is_dir()), None)
        if folder is None:
            raise ValueError('Resolved dependency is absent from the package cache: ' + ident)
        package = folder / (ident.lower() + '.' + version + '.nupkg')
        actual = hashlib.sha512(package.read_bytes()).digest()
        if actual != base64.b64decode(package.with_suffix('.nupkg.sha512').read_text()):
            raise ValueError('NuGet cache fingerprint differs: ' + ident)
        nuspec = folder / (ident.lower() + '.nuspec')
        tree = ET.fromstring(nuspec.read_bytes())
        licence = tree.find('.//{*}license')
        if licence is None or not licence.text:
            raise ValueError('Resolved package has no declared licence: ' + ident)
        evidence = [p for p in folder.iterdir() if p.is_file() and re.search(r'(?i)license|notice|copying', p.name)]
        if ident in pins:
            pin = pins[ident]
            if pin['version'] != version or pin['sha512'] != actual.hex():
                raise ValueError('Resolved package differs from the reviewed package pin: ' + ident)
            fallback = root / 'build/native-licenses' / pin['licenseFile']
            if hashlib.sha256(fallback.read_bytes()).hexdigest() != pin['licenseSha256']:
                raise ValueError('Pinned licence text differs: ' + ident)
            evidence.append(fallback)
        if not evidence:
            raise ValueError('No redistributable licence evidence is available: ' + ident)
        dest = output / 'third-party' / (ident + '-' + version)
        dest.mkdir(parents=True, exist_ok=True)
        copied = []
        for source in evidence + [nuspec]:
            p = dest / source.name
            shutil.copyfile(source, p)
            copied.append(p.relative_to(output).as_posix())
        ref = 'nuget:' + ident + '/' + version
        references[key] = ref
        packages.append({'type': 'library', 'bom-ref': ref, 'name': ident, 'version': version,
                         'licenses': [{'license': {'name': licence.text}}],
                         'hashes': [{'alg': 'SHA-512', 'content': actual.hex()}],
                         'externalReferences': [{'type': 'distribution', 'url': 'https://api.nuget.org/v3-flatcontainer/' + ident.lower() + '/' + version + '/' + package.name}],
                         'properties': [{'name': 'traceCORE:licenseEvidence', 'value': json.dumps(copied)}]})
    for key, ref in references.items():
        children = []
        for name, version in target.get(key, {}).get('dependencies', {}).items():
            child = next((r for k, r in references.items() if k.rsplit('/', 1) == [name, version]), None)
            if child is None:
                raise ValueError('Resolved dependency link is missing: ' + name)
            children.append(child)
        graph.append({'ref': ref, 'dependsOn': sorted(children)})
    graph.append({'ref': 'native:traceCORE', 'dependsOn': sorted(references.values())})
    version = json.loads((root / 'app/edition.json').read_text())['Version']
    result = {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'version': 1,
              'metadata': {'component': {'type': 'application', 'bom-ref': 'native:traceCORE', 'name': 'traceCORE native window', 'version': version,
                                         'licenses': [{'license': {'id': 'Apache-2.0'}}]}},
              'components': packages, 'dependencies': graph}
    (output / 'native-components.cdx.json').write_text(json.dumps(result, indent=2) + '\n')
    return result
