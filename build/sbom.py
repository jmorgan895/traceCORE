#!/usr/bin/env python3
"""Unsigned, offline per-archive CycloneDX inventory. No release or signing imports."""
import argparse
import hashlib
import json
import os
import sys
import zipfile
from pathlib import Path
from sbom_inventory import InventoryError, inventory


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--archive', required=True)
    p.add_argument('--root', required=True)
    p.add_argument('--edition', required=True, choices=('public', 'internal'))
    p.add_argument('--out', required=True)
    p.add_argument('--finalization', help='Owner-authenticated final-byte provenance record; no signing or key access')
    a = p.parse_args()
    output = Path(a.out)
    try:
        if output.exists() or output.is_symlink():
            raise InventoryError('destination-exists', 'Output already exists')
        bom = inventory(Path(a.archive), Path(a.root), a.edition, a.finalization)
        data = (json.dumps(bom, indent=2, ensure_ascii=True) + '\n').encode()
        # Exclusive creation: an existing file, including a raced symlink, is never replaced.
        fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        except BaseException:
            output.unlink()
            raise
        print(json.dumps({'Ok': True, 'Output': str(output), 'Sha256': hashlib.sha256(data).hexdigest(),
                          'ArchiveSha256': bom['metadata']['component']['hashes'][0]['content'],
                          'Components': len(bom['components']), 'Signed': False}))
        return 0
    except (InventoryError, OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as e:
        print(json.dumps({'Ok': False, 'Problems': [{'Code': getattr(e, 'code', 'inventory-error'),
                                                   'Reason': str(e)}]}))
        return 2


if __name__ == '__main__':
    sys.exit(main())
