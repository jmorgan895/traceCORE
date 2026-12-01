"""Repackage a test-owned collector fixture with an explicit fixed acquisition clock.

Original file bytes, locators and source metadata are preserved. This helper is never shipped in app/.
"""
import importlib.util,json,os,pathlib,shutil,sys
app,pkg,work=map(pathlib.Path,sys.argv[1:]);pkg=pkg.resolve();work=work.resolve()
assert pkg!=work and os.path.commonpath([str(pkg),str(work)])==str(work)
spec=importlib.util.spec_from_file_location('tcx_fixture',app/'exchange/tcx.py');tcx=importlib.util.module_from_spec(spec);spec.loader.exec_module(tcx)
m=json.loads((pkg/'manifest.json').read_text());m['Acquisition']['StartUtc']=m['Acquisition']['EndUtc']='2026-12-01 12:00:00 UTC';m['Producer']['FixtureClock']='Fixed synthetic clock; not an actual acquisition timestamp'
m['Files']=[{**f,'From':f['Path'][6:],'As':f['Path'][6:]} for f in m['Files']]
new=pkg.with_name(pkg.name+'-clock-fixture');old=pkg.with_name(pkg.name+'-original-fixture')
tcx.write(str(pkg/'files'),m,str(new));assert tcx.verify(str(new))['Ok']
pkg.rename(old);new.rename(pkg);shutil.rmtree(old)
