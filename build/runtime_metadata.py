"""Copy reviewed runtime inventories and their notices; never fetch or execute runtime code."""
from pathlib import Path
import hashlib,json,shutil

def install(root,kind,platform,pin,destination):
    root,destination=Path(root),Path(destination)
    source=root/'build/runtime-metadata'/(kind+'-'+platform+'.cdx.json')
    if not source.exists():
        return False  # Existing assembly remains possible; unsigned inventory refuses unresolved runtimes.
    data=json.loads(source.read_text())
    props={p['name']:p['value'] for p in data['metadata']['properties']}
    if props['traceCORE:sourceArchiveSha256']!=pin['sha256'] or data['metadata']['component']['version']!=pin['version']:
        raise ValueError('Reviewed runtime inventory differs from the current source pin')
    for component in data['components']:
        values={p['name']:p['value'] for p in component['properties']}
        for name,want in json.loads(values['traceCORE:licenseEvidenceHashes']).items():
            if not name.startswith('third-party/') or len(Path(name).parts)!=2:raise ValueError('Unsafe runtime notice path')
            src=root/'build/runtime-metadata/licenses'/Path(name).name
            if hashlib.sha256(src.read_bytes()).hexdigest()!=want:raise ValueError('Reviewed runtime notice fingerprint differs')
            dest=destination/name;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(src,dest)
    shutil.copyfile(source,destination/'runtime-components.cdx.json')
    return True
