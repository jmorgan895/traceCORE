# Writes a made-up records.csv with N rows for the timeline speed test. Usage: gen_records.py <out> <N>
import csv, sys, random, datetime
random.seed(7); out, n = sys.argv[1], int(sys.argv[2])
cols = ['RecordId','Side','Kind','RecordLabel','Start','End','Precision','Account','Address','Action','Detail','Person','Written','Approximate','Computer','SourceCode','SourceRef','Checked','Hash','Utc','UtcEnd','RecordedZone','RecordedTime','Hold']
kinds = ['File change','Program run','Sign-in','App use','Remote session','File created']
progs = ['chrome.exe','outlook.exe','anydesk.exe','svchost.exe','excel.exe','teams.exe']
t0 = datetime.datetime(2026, 10, 20)
with open(out, 'w', newline='') as f:
    w = csv.writer(f); w.writerow(cols)
    for i in range(n):
        u = t0 + datetime.timedelta(seconds=random.randrange(0, 30 * 86400))
        l = u - datetime.timedelta(hours=5)
        p = random.choice(progs)
        w.writerow(['r%07d' % i, 'Computer', random.choice(kinds), 'Laptop', l.strftime('%Y-%m-%d %H:%M:%S'), '', 'second', random.choice(['user1', 'user2', 'admin']), '', 'C:\\Program Files\\x\\' + p + ' started', 'detail ' + str(i), '', '', '', 'WORKSTATION-0' + str(i % 3), random.choice(['Laptop Prefetch', 'Laptop USN journal', 'Laptop event logs']), 'ref ' + str(i), 'yes', '', u.strftime('%Y-%m-%d %H:%M:%S'), '', 'Eastern', l.strftime('%Y-%m-%d %H:%M:%S'), ''])
