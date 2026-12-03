$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
$app=(Resolve-Path $args[0]).Path;$repo=Split-Path $app -Parent
$py=$env:TC_PYTHON;if(-not $py){$py=(Get-Command python3).Source}
$base=[IO.Path]::GetTempPath();if(Test-Path '/private/tmp'){$base='/private/tmp'}
$work=Join-Path $base ('tct-'+[guid]::NewGuid().ToString('N').Substring(0,8));[void](New-Item -ItemType Directory $work)
$fail=0;function Check([bool]$Ok,[string]$What){if($Ok){"ok   $What"}else{"FAIL $What";$script:fail++}}
try{
 . (Join-Path $repo 'toolkit/Forensic-Bundle/Bundle-Common.ps1');. (Join-Path $app 'V5-Forensic.ps1')
 $code=@'
import os,sys,time
mode=sys.argv[1]
if mode=='timeout': time.sleep(10)
elif mode=='error': print('Synthetic parser failure',file=sys.stderr);sys.exit(3)
elif mode=='legacy':
    with open('legacy.csv','w',encoding='cp1252') as f:f.write(chr(0xfffd))
elif mode=='unicode':
    assert sys.flags.utf8_mode == 1
    assert os.environ['PYTHONIOENCODING']=='utf-8:backslashreplace'
    with open('unicode.csv','w') as f:f.write('Value\n'+chr(0xfffd)+'\n')
    print('Unicode exporter completed')
'@
 $scriptPath=Join-Path $work 'fixture.py';[IO.File]::WriteAllText($scriptPath,$code)
 foreach($mode in @('legacy','unicode','error','timeout')){
  $run=Join-Path $work $mode;[void](New-Item -ItemType Directory $run)
  $r=Invoke-BundleProcess $py @('-B',$scriptPath,$mode) $run (Join-Path $run 'stdout.txt') (Join-Path $run 'stderr.txt') $(if($mode -eq 'timeout'){1}else{10}) $work
  if($mode -eq 'legacy'){Check ($r.ExitCode -ne 0 -and (Get-Content -Raw $r.Stderr) -like '*UnicodeEncodeError*') 'positive control reproduces ANSI CSV export failure on a replacement character'}
  elseif($mode -eq 'unicode'){
   $saved=[IO.File]::ReadAllText((Join-Path $run 'unicode.csv'),[Text.Encoding]::UTF8)
   Check ($r.ExitCode -eq 0 -and $saved.Contains([string][char]0xfffd)) 'launcher UTF-8 mode preserves Unicode export without a code-page crash'
  }elseif($mode -eq 'error'){Check ($r.ExitCode -eq 3 -and -not $r.TimedOut -and (Get-Content -Raw $r.Stderr) -like '*Synthetic parser failure*') 'nonzero parser exit and stderr remain available, not reported as a clean result'}
  else{Check ($r.TimedOut -and (Test-Path $r.Stdout) -and (Test-Path $r.Stderr)) 'timeout terminates the owned fixture process and retains bounded diagnostics'}
 }
 foreach($c in @(@($true,0,4,'Incomplete - timeout'),@($false,3,4,'Failed or partial - inspect output'),@($false,0,0,'No structured output'),@($false,0,2,'Completed'))){
  $status=Get-V5ToolStatus ([pscustomobject]@{TimedOut=$c[0];ExitCode=$c[1]}) $c[2]
  Check ($status -eq $c[3]) ('tool-result classification: '+$c[3])
 }
 $bank=Import-Module (Join-Path $app 'addons/Modules/BankCorrelation.psm1') -PassThru -Force -DisableNameChecking
 $checks=& $bank {
  $start=[datetime]'2025-06-01';$late=Get-BcHistoryAssessment $start.AddHours(2) $start $true;$early=Get-BcHistoryAssessment $start.AddDays(-2) $start;$none=Get-BcHistoryAssessment $null $start
  return @([pscustomobject]@{Ok=($late -like 'RETENTION BOUNDARY*' -and $late -like '*not established*');What='even a same-day earliest history/low-ID boundary does not prove deletion'},[pscustomobject]@{Ok=($early -like '*does not establish uninterrupted coverage*');What='an earlier first visit is not proof of complete continuous browser coverage'},[pscustomobject]@{Ok=($none -like '*undetermined*');What='missing earliest visit produces undetermined coverage'})
 }
 foreach($r in $checks){Check $r.Ok $r.What};Remove-Module $bank
}finally{Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue}
"$fail failure(s)";exit $fail
