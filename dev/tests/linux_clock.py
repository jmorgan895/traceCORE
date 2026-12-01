import importlib.util,pathlib,sys,datetime
p=pathlib.Path(sys.argv[1])/'exchange/tclinux.py';sys.path.insert(0,str(p.parent));s=importlib.util.spec_from_file_location('clock_tests',p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
def parse(end,line):return m.Clock({'Acquisition':{'EndUtc':end},'Source':{}}).parse(line)
assert parse('2026-12-01 12:00:00 UTC','Nov  2 16:25:00 host event')[1]==datetime.datetime(2026,11,2,16,25)
assert parse('2027-12-01 12:00:00 UTC','Nov  2 16:25:00 host event')[1]==datetime.datetime(2027,11,2,16,25)
assert parse('2027-01-01 12:00:00 UTC','Dec 31 16:25:00 host event')[1]==datetime.datetime(2026,12,31,16,25)
assert parse('2026-12-01 12:00:00 UTC','2026-11-02T16:25:00-05:00 host event')[0]==datetime.datetime(2026,11,2,21,25)
print('LINUX_CLOCK_CONTROLS_PASS')
