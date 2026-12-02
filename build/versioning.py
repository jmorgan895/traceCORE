"""Release identity and numeric Apple bundle fields; no version bump or signing."""
import json
import re
from pathlib import Path

_IDENTITY = re.compile(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-rc\.([1-9][0-9]*))?\Z')
_BUILD = re.compile(r'(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*)){0,2}\Z')

def identity(version):
    m = _IDENTITY.fullmatch(version) if isinstance(version,str) else None
    if not m: raise ValueError('Expected a stable version or numbered release candidate')
    return '.'.join(m.group(i) for i in (1,2,3)), int(m.group(4)) if m.group(4) else None

def build_number(value):
    if not isinstance(value,str) or not _BUILD.fullmatch(value):
        raise ValueError('Mac build number must have one to three numeric components')
    return tuple(int(x) for x in value.split('.')) + (0,) * (3-len(value.split('.')))

def mac_versions(version, record_path=None):
    short, candidate = identity(version)
    record = None
    if record_path is not None and Path(record_path).is_file():
        record = json.loads(Path(record_path).read_text())
        if set(record) != {'schemaVersion','releaseIdentity','macBuildNumber','previousMacBuildNumber'} or record['schemaVersion'] != 1 or record['releaseIdentity'] != version:
            raise ValueError('Mac version record differs from this release identity')
        if build_number(record['macBuildNumber']) <= build_number(record['previousMacBuildNumber']):
            raise ValueError('Mac build number must advance the previously accepted build')
    if candidate and record is None:
        raise ValueError('Candidate Mac build requires an owner-reviewed numeric build record')
    return short, record['macBuildNumber'] if record else short

def asset_name(version, platform):
    identity(version)
    if platform not in ('universal','windows','macos','linux-x64'):
        raise ValueError('Unsupported release asset platform')
    return 'traceCORE-'+version+'-'+platform+'.zip'
