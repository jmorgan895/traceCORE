"""Kill the actual generated Unix switch script at a completed move; replay update/rollback."""
import hashlib,json,os,pathlib,select,signal,subprocess,sys,tempfile,time
app=pathlib.Path(sys.argv[1]).resolve();pwsh=sys.argv[2]
if os.name=='nt':print('SKIP Unix switch process kill: requires Unix; Windows switch remains owner/CI coverage');sys.exit(0)
with tempfile.TemporaryDirectory(prefix='tc-drive-crash-') as tmp:
 root=pathlib.Path(tmp);disk=root/'disk';(disk/'traceCORE').mkdir(parents=True)
 protected={n:(b'synthetic '+n.encode()) for n in ['Cases/case.dat','Reports/report.dat','case/statement.csv','traceCORE/config/case-keys.dat']}
 for n,b in protected.items():p=disk/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
 def digest_protected():return {n:hashlib.sha256((disk/n).read_bytes()).hexdigest() for n in protected}
 before=digest_protected();(disk/'traceCORE/program.txt').write_text('old application');(disk/'traceCORE/.staging/new').mkdir(parents=True);(disk/'traceCORE/.staging/new/program.txt').write_text('new application')
 helper=root/'helpers';helper.mkdir();ready=root/'ready';wrapper=helper/'mv';wrapper.write_text('#!/bin/sh\n/bin/mv "$@" || exit $?\nprintf ready > "$TC_READY"\nwhile :; do sleep 1; done\n');wrapper.chmod(0o755)
 def run(direction,moves,expected):
  journal=disk/'traceCORE/.staging/switch.json';journal.parent.mkdir(parents=True,exist_ok=True);journal.write_text(json.dumps({'Kind':'traceCORE switch','Moves':moves}))
  config=root/'plan.json';config.write_text(json.dumps({'App':str(app),'Disk':str(disk),'Moves':moves,'Journal':str(journal),'Log':str(root/'switch.log'),'WaitPid':0}))
  script=root/'switch.sh';generator=root/'generate.ps1';generator.write_text("$ErrorActionPreference='Stop';$c=Get-Content -Raw -LiteralPath $env:TC_SWITCH_CONFIG | ConvertFrom-Json\n. (Join-Path $c.App 'V75-Drive.ps1')\n$p=[pscustomobject]@{From='synthetic';Moves=$c.Moves}\n[IO.File]::WriteAllText($env:TC_SWITCH_SCRIPT,(New-TcDrvSwitchScript $p $c.Disk $c.WaitPid 'linux' $c.Log $c.Journal))\n")
  env=dict(os.environ,TC_SWITCH_CONFIG=str(config),TC_SWITCH_SCRIPT=str(script));subprocess.run([pwsh,'-NoProfile','-File',str(generator)],env=env,check=True,capture_output=True)
  ready.unlink(missing_ok=True);env.update(PATH=str(helper)+os.pathsep+env['PATH'],TC_READY=str(ready));p=subprocess.Popen(['sh',str(script)],env=env,start_new_session=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
  try:
   end=time.monotonic()+15
   while not ready.exists() and p.poll() is None and time.monotonic()<end:time.sleep(.025)
   assert ready.exists() and p.poll() is None,'Did not observe completed move boundary'
   os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=5);assert journal.exists();assert digest_protected()==before
   # Real generated script restarts: already completed moves are skipped, remaining moves execute.
   for _ in range(2):subprocess.run(['sh',str(script)],env=os.environ.copy(),check=True,capture_output=True,timeout=20)
   assert not journal.exists();assert (disk/'traceCORE/program.txt').read_text()==expected;assert digest_protected()==before
   print('ok   '+direction+': process killed after actual move; replay is idempotent; cases/reports/config/key bytes retained')
  finally:
   if p.poll() is None:os.killpg(p.pid,signal.SIGKILL);p.wait()
 run('update',[{'From':str(disk/'traceCORE/program.txt'),'To':str(disk/'traceCORE/versions/old/program.txt')},{'From':str(disk/'traceCORE/.staging/new/program.txt'),'To':str(disk/'traceCORE/program.txt')}],'new application')
 run('rollback',[{'From':str(disk/'traceCORE/program.txt'),'To':str(disk/'traceCORE/versions/new/program.txt')},{'From':str(disk/'traceCORE/versions/old/program.txt'),'To':str(disk/'traceCORE/program.txt')}],'old application')
 # Observe the script actually waiting for its owner process, cancel its journal, then let it continue.
 waiter=subprocess.Popen(['sleep','60']);journal=disk/'traceCORE/.staging/cancel.json';journal.write_text('{}');script=root/'cancel.sh';config=root/'cancel-plan.json'
 config.write_text(json.dumps({'App':str(app),'Disk':str(disk),'Moves':[{'From':str(disk/'traceCORE/program.txt'),'To':str(disk/'traceCORE/versions/cancelled/program.txt')}],'Journal':str(journal),'Log':str(root/'cancel.log'),'WaitPid':waiter.pid}))
 env=dict(os.environ,TC_SWITCH_CONFIG=str(config),TC_SWITCH_SCRIPT=str(script));subprocess.run([pwsh,'-NoProfile','-File',str(root/'generate.ps1')],env=env,check=True,capture_output=True)
 p=subprocess.Popen(['sh','-x',str(script)],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,start_new_session=True)
 try:
  observed=False;deadline=time.monotonic()+10
  while p.poll() is None and time.monotonic()<deadline:
   if select.select([p.stderr],[],[],.2)[0]:
    line=p.stderr.readline()
    if ('kill -0 '+str(waiter.pid)).encode() in line:observed=True;break
  assert observed,'Did not observe script waiting for the owned process'
  journal.unlink();waiter.terminate();waiter.wait(timeout=5);p.communicate(timeout=10);assert p.returncode==0
  assert (disk/'traceCORE/program.txt').read_text()=='old application' and not (disk/'traceCORE/versions/cancelled').exists() and digest_protected()==before,'Cancelled switch still moved program files'
  print('ok   cancelled while waiting: journal rechecked after owner exit; no program or protected bytes moved')
 finally:
  if waiter.poll() is None:waiter.terminate();waiter.wait()
  if p.poll() is None:os.killpg(p.pid,signal.SIGKILL);p.wait()
print('0 failure(s)')
