"""Canonical package roots must allow host aliases without allowing evidence escapes."""
import importlib.util
import json
import os
import pathlib
import sys
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('tcmac', pathlib.Path(sys.argv.pop(1)) / 'exchange/tcmac.py')
tcmac = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tcmac)


class PackagePaths(unittest.TestCase):
    def test_canonical_root_and_escape_controls(self):
        with tempfile.TemporaryDirectory(prefix='tc-paths-') as folder:
            top = pathlib.Path(folder)
            root = top / 'pack'
            root.mkdir()
            (root / 'manifest.json').write_text(json.dumps({'Format': 'traceCORE exchange package', 'Source': {'Os': 'macos'}}))
            (root / 'inside.txt').write_text('synthetic inside')
            (top / 'outside.txt').write_text('synthetic outside')
            alias = top / 'alias'
            alias.symlink_to(root, target_is_directory=True)
            (root / 'escape.txt').symlink_to(top / 'outside.txt')
            package = tcmac.Pkg(str(alias))
            try:
                self.assertEqual(package.root, os.path.realpath(root))
                self.assertEqual(pathlib.Path(package.path({'Path': 'inside.txt'})).read_text(), 'synthetic inside')
                for name in ('../outside.txt', 'escape.txt', '../../pack-other/inside.txt'):
                    with self.subTest(path=name), self.assertRaises(SystemExit):
                        package.path({'Path': name})
            finally:
                package.close()


if __name__ == '__main__':
    unittest.main(testRunner=unittest.TextTestRunner(stream=sys.stdout, verbosity=2))
