"""Offline CCL cache entry point. Only process previously acquired cache copies."""
import argparse,json,sys
from pathlib import Path

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--self-test',action='store_true')
    p.add_argument('--input')
    p.add_argument('--output')
    a=p.parse_args()
    import brotli,zstd,ccl_simplesnappy
    from ccl_chromium_reader import ccl_chromium_cache
    if a.self_test:
        sample=b'Windows forensic bundle readiness fixture'
        assert brotli.decompress(brotli.compress(sample))==sample
        assert zstd.decompress(zstd.compress(sample))==sample
        from ccl_chromium_reader import ccl_chromium_indexeddb
        import importlib.util
        spec=importlib.util.spec_from_file_location('communications',Path(__file__).with_name('communications.py'));module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        assert module.date_utc('2026-11-02T16:00:00Z') is not None
        print('CCL_IMPORTS_OK')
        return
    if not a.input or not a.output:p.error('--input and --output are required')
    src=Path(a.input).resolve(strict=True);dest=Path(a.output).resolve()
    if not src.is_dir():p.error('Input must be an acquired cache directory')
    if src==dest or src in dest.parents or dest in src.parents:p.error('Input/output directories must be separate')
    if dest.exists():p.error('Output directory must not already exist')
    ccl_chromium_cache.main([str(src),str(dest)])

if __name__=='__main__':main()
