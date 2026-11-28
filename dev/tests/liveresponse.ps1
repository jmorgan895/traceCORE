$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# Runs on a fresh temporary drive folder with the made-up Northwind trace run. Args: app folder, fixtures\northwind folder.
$app=$(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'});$fx=$(if($args.Count -ge 2){$args[1]}elseif(Test-Path -LiteralPath (Join-Path $PSScriptRoot '../../fixtures/northwind')){Join-Path $PSScriptRoot '../../fixtures/northwind'}else{Join-Path $PSScriptRoot '../fixtures/northwind'})
if(-not $env:TC_PYTHON -and -not $IsWindows){$env:TC_PYTHON='/usr/bin/python3'}
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tclr-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
function Get-UiProp {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N]){return $O.$N};return $D}
. (Join-Path $app 'V72-Cases.ps1')
$cfgp=Get-TcItConfigPath;$keep=$null;if(Test-Path -LiteralPath $cfgp){$keep=[IO.File]::ReadAllText($cfgp);Remove-Item -LiteralPath $cfgp}
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
try{
$env:RAR_ROOT=$app
# the collection itself: every part that cannot be read is recorded, the rest still runs; outputs hashed
$tr=Join-Path $env:RAR_DATA 'trace1';[void](New-Item -ItemType Directory -Path $tr)
$lr=Save-TcLiveResponse $tr 'tech1'
$ac=@(Read-TcAcquisitions $tr)
Check ($ac.Count -eq 1 -and $ac[0].Kind -eq 'Live response' -and $ac[0].Operator -eq 'tech1' -and -not $ac[0].ChangedThePc -and $ac[0].Id -like 'LR-*') 'live response writes an acquisition record (read only, operator, times)'
$bad=@(@($ac[0].Files) | Where-Object {(Get-FileHash -LiteralPath (Join-Path $tr $_.File) -Algorithm SHA256).Hash.ToLowerInvariant() -ne $_.Sha256}).Count
Check ($bad -eq 0 -and (@($ac[0].Files).Count + @($ac[0].Notes).Count) -ge 9) ('every output file hashed; every part either saved or noted ('+@($ac[0].Files).Count+' saved, '+@($ac[0].Notes).Count+' noted here)')
# memory capture: checks before it runs, and a record when it is skipped
$root=Join-Path $env:RAR_DATA 'root';[void](New-Item -ItemType Directory -Force -Path (Join-Path $root 'tools\WinPmem'))
$env:RAR_ROOT=$root
$cw=@(([IO.File]::ReadAllText((Join-Path $app 'addons/components.json')) | ConvertFrom-Json).components | Where-Object {$_.id -eq 'winpmem'});Check ($cw.Count -eq 1 -and $cw[0].policy -eq 'GetAndLink' -and @($cw[0].files)[0].sha256 -eq 'a4d516b6fcaf3b5b1d4ee709ce86f8eabf1d8028b3a83101479b7568b933d21b' -and $cw[0].folder -eq 'Tools\WinPmem') 'components list pins WinPmem 4.0 rc1 by SHA-256 (get and link, never shipped in the repos)'
$x=Test-TcMemoryCapture $tr $false;Check (-not $x.Ready -and $x.Why -eq 'Needs administrator') 'memory capture needs administrator'
$x=Test-TcMemoryCapture $tr $true;Check (-not $x.Ready -and $x.Why -like 'WinPmem is not on this drive*') 'memory capture needs WinPmem on the drive'
[IO.File]::WriteAllText((Join-Path $root 'tools\WinPmem\winpmem_mini_x64_rc2.exe'),'placeholder')
$x=Test-TcMemoryCapture $tr $true;Check (-not $x.Ready -and $x.Why -like 'WinPmem on this drive does not match the fingerprint*') 'a WinPmem that does not match the pinned fingerprint is refused'
$ph=(Get-FileHash -LiteralPath (Join-Path $root 'tools\WinPmem\winpmem_mini_x64_rc2.exe') -Algorithm SHA256).Hash;[void](New-Item -ItemType Directory -Force -Path (Join-Path $root 'addons'))
[IO.File]::WriteAllText((Join-Path $root 'addons\components.json'),(ConvertTo-Json -Depth 5 -InputObject @{components=@(@{id='winpmem';files=@(@{name='winpmem_mini_x64_rc2.exe';sha256=$ph})})}))
function global:Get-TcFreeBytes {param($p) return 512MB}
$x=Test-TcMemoryCapture $tr $true;Check (-not $x.Ready -and $x.Why -like 'Needs * GB free on the drive, has 0 GB') ('too little room on the drive: '+$x.Why)
function global:Get-TcFreeBytes {param($p) return 900GB}
$x=Test-TcMemoryCapture $tr $true;Check ($x.Ready) 'enough room, administrator and WinPmem: ready'
$m=Save-TcMemoryCapture $tr 'tech1' $false
$ac=@(Read-TcAcquisitions $tr);Check ($ac.Count -eq 2 -and $ac[1].Kind -eq 'Memory capture (skipped)' -and @($ac[1].Notes)[0] -eq 'Needs administrator' -and -not $ac[1].ChangedThePc) 'a skipped memory capture is recorded with the reason'
Remove-Item Function:\global:Get-TcFreeBytes;. (Join-Path $app 'V72-Pack.ps1')
$env:RAR_ROOT=$app
# a case with the fixture run
[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters'}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-11-02';PeriodEnd='2026-11-05';TimeZone='Eastern Standard Time';AuthBy='Owner';AuthHow='Signed engagement letter';Scope='Office computers'}))
$ms=(Get-TcMatterDirs)[0].Name
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='WORKSTATION-01';Kind='Computer';Computer='WORKSTATION-01';Custodian='Sam Example';Owner='The client company';ConsentBasis='Custodian consented in writing'}))
$oc=Get-TcOpenCase;$rd=Join-Path $oc.CaseObj.Path 'runs\20261125-1349_WORKSTATION-01'
Copy-Item -LiteralPath (Join-Path $fx 'trace-run') -Destination $rd -Recurse
$hv=Join-Path $rd 'forensic-v5\raw-ntfs\Amcache.hve';if(-not (Test-Path -LiteralPath $hv)){& $(if($env:TC_PYTHON){$env:TC_PYTHON}else{'python'}) (Join-Path $fx 'make_amcache.py') $hv}
$n1=Sync-TcAcquisitions $oc.CaseObj;$n2=Sync-TcAcquisitions $oc.CaseObj;$cl=Read-TcCustody $oc.CaseObj.Path
$ae=@($cl.Entries | Where-Object {[string]$_.Action -like 'Acquisition*'})
Check ($n1 -eq 2 -and $n2 -eq 0 -and $ae.Count -eq 2 -and $cl.Ok) 'each acquisition goes into the custody log once; chain intact'
Check ([string]$ae[0].Item -like 'LR-20261125184855 Live response on WORKSTATION-01, 2026-11-25 18:48:55 to 2026-11-25 18:49:31 UTC; 9 file(s), list SHA-256 *') ('custody entry names the acquisition, times and file list hash')
# timeline
$b=(Invoke-UiTimelineBuild ([pscustomobject]@{Matter=$ms;Case=$oc.Case})).Json | ConvertFrom-Json
$part=@(@(@($b.Runs)[0].Parts) | Where-Object {$_.Part -like 'Live response*'})[0];Check ($null -ne $part -and $part.Records -eq 7) ('live response part read: '+$(if($part){$part.Records}else{'none'}))
$recs=@(Import-Csv -LiteralPath (Join-Path (Get-TcMatter $ms).Path 'records.csv'))
$a=@($recs | Where-Object {$_.Kind -eq 'Program running' -and $_.Action -like '*AnyDesk.exe*'});Check ($a.Count -eq 1 -and $a[0].Start -eq '2026-11-25 12:58:40' -and $a[0].Detail -like '*Signed by AnyDesk Software GmbH*') 'AnyDesk running at collection kept although after the matter period, at its start time'
Check (@($recs | Where-Object {$_.Kind -eq 'Program running' -and $_.Action -like '*svchost.exe (PID 812)*'}).Count -eq 0 -and @($recs | Where-Object {$_.Kind -eq 'Program running' -and $_.Action -like '*svchost.exe (PID 6010)*'}).Count -eq 1) 'Windows'' own svchost left out; the look-alike in AppData kept'
$c=@($recs | Where-Object {$_.Kind -eq 'Connection open'});Check ($c.Count -eq 2 -and @($c | Where-Object {$_.Address -eq '198.51.100.77' -and $_.Start -eq '2026-11-25 13:02:11'}).Count -eq 1) 'open connections kept (AnyDesk to 198.51.100.77 since 1:02 PM); loopback and listeners left out'
Check (@($recs | Where-Object {$_.Kind -eq 'Signed in at collection'}).Count -eq 2) 'two people signed in at collection'
# remote access: running now
$ra=(Get-UiRemoteAudit ([pscustomobject]@{Matter=$ms;Case=$oc.Case})).Json | ConvertFrom-Json;$rn=@($ra.RunningNow)
$ad=@($rn | Where-Object {$_.Process -eq 'AnyDesk.exe'});Check ($ad.Count -eq 1 -and @($ad[0].Connections)[0] -eq '198.51.100.77:6568') 'Remote access: AnyDesk running and connected at collection'
Check (@($rn | Where-Object {$_.Process -like 'ScreenConnect*' -and @($_.Connections)[0] -eq '203.0.113.30:443'}).Count -eq 1) 'Remote access: ScreenConnect running and connected at collection'
Check ([string]$ad[0].Started -match '^2026-11-25T\d\d:\d\d$' -and [string]$ad[0].Taken -match '^2026-11-25T\d\d:\d\d$') 'Remote access: running-now times are case-local'
Check ([string]@($rn | Where-Object {$_.Process -like 'ScreenConnect*'})[0].Verdict -eq 'unknown') 'Remote access: the running ScreenConnect takes the verdict of the instance in its folder'
$scs=@($ra.Tools | Where-Object {$_.Name -eq 'ScreenConnect'});Check (@($scs | Where-Object {[string]$_.Instance -like '*9b17aa00bb110c44*' -and [string]$_.State -like '*PID 2204*'}).Count -eq 1 -and @($scs | Where-Object {[string]$_.Instance -notlike '*9b17aa00bb110c44*' -and [string]$_.State -like '*PID*'}).Count -eq 0) 'Remote access: only the ScreenConnect whose folder matches says running at collection'
Check ([string]@($ra.Tools | Where-Object {$_.Name -eq 'AnyDesk'})[0].State -like 'ran 2026-11-01*portable*PID 5120*198.51.100.77:6568*') 'Remote access: AnyDesk keeps its history and gains the live connection'
# coverage
$cv=(Get-UiCoverage ([pscustomobject]@{Matter=$ms;Case=$oc.Case})).Json | ConvertFrom-Json
$l=@($cv.Sources | Where-Object {$_.Id -eq 'Live'})[0];$mm=@($cv.Sources | Where-Object {$_.Id -eq 'Memory'})[0]
Check ($l.Status -eq 'ok' -and @($l.Rows | Where-Object {$_[1] -eq '6 programs, 4 connections, 2 DNS entries, 2 sessions, 1 drivers'}).Count -eq 1) 'Coverage: live response taken, with counts'
Check ($mm.Status -eq 'none' -and $mm.Text -eq 'Skipped: Needs 17 GB free on the drive, has 9 GB') 'Coverage: memory skipped, with the reason'
# evidence pack
$pk=Invoke-UiTimelineExport ([pscustomobject]@{Matter=$ms;Case=$oc.Case});$aq=@(Import-Csv -LiteralPath (Join-Path $pk.Path 'acquisitions.csv'))
Check ($aq.Count -eq 10 -and @($aq | Where-Object {$_.File -like '*live-response\processes.json' -and $_.Sha256.Length -eq 64}).Count -eq 1 -and @($aq | Where-Object {$_.Kind -eq 'Memory capture (skipped)'}).Count -eq 1) ('evidence pack lists every acquisition and file: '+$aq.Count+' rows')
}finally{
  [void](Invoke-UiCaseClose)
  if($null -ne $keep){[IO.File]::WriteAllText($cfgp,$keep)}else{Remove-Item -LiteralPath $cfgp -Force -ErrorAction SilentlyContinue}
  if($env:TC_KEEP){"kept: $env:RAR_DATA"}else{Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue}
}
"$fail failure(s)";if($fail){exit 1}
