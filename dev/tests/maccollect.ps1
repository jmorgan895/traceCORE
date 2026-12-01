$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# 7.5 Phase D1: the macOS collector (tccollect, Swift) built and run on a made-up macOS folder with stand-in
# programs. This checks the plan, coverage, refusals and the package; it is not a test on a real Mac.
# Args: app folder, fixtures\northwind folder. Needs Swift (TC_SWIFT, PATH or /opt/swift-*) and Python 3.
$app=(Resolve-Path $(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})).Path
$fx=$(if($args.Count -ge 2){(Resolve-Path $args[1]).Path}else{(Resolve-Path (Join-Path $PSScriptRoot '../../fixtures/northwind')).Path})
$repo=Split-Path (Split-Path $fx -Parent) -Parent
$src=@((Join-Path $repo 'src/collectors/tccollect'),(Join-Path $repo 'collectors/tccollect')) | Where-Object {Test-Path -LiteralPath (Join-Path $_ 'Package.swift')} | Select-Object -First 1
if(-not $env:TC_PYTHON){$env:TC_PYTHON=$(if($IsWindows){'python'}else{'/usr/bin/python3'})}
$swift=$env:TC_SWIFT;if(-not $swift){$c=Get-Command swift -ErrorAction SilentlyContinue;if($c){$swift=$c.Source}};if(-not $swift){$swift=@(Get-ChildItem -Path '/opt' -Filter 'swift*' -Directory -ErrorAction SilentlyContinue | ForEach-Object {Join-Path $_.FullName 'usr/bin/swift'} | Where-Object {Test-Path $_} | Select-Object -First 1)[0]}
if(-not $swift -or -not $src){"SKIP Swift or the collector source is not available here: nothing tested (not a pass on a Mac)";"0 failure(s)";exit 0}
$work=Join-Path ([IO.Path]::GetTempPath()) ('tcmac-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $work)
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
function Last($o){$l=@($o | Where-Object {"$_".Trim().StartsWith('{')} | Select-Object -Last 1);if(-not $l.Count){return $null};return ("$($l[0])" | ConvertFrom-Json)}
try{
$pathCheck=& $env:TC_PYTHON -I -B (Join-Path $repo 'dev/tests/unixpaths.py') $app 2>&1
Check ($LASTEXITCODE -eq 0) ('canonical package aliases stay inside the package; traversal and escaping links are refused: '+(($pathCheck | Select-Object -Last 1) -join ''))
$scratch=$(if($env:TC_SWIFT_CACHE){$env:TC_SWIFT_CACHE}else{Join-Path $work 'build'})
$b=& $swift build -c release --package-path $src --scratch-path $scratch 2>&1;Check ($LASTEXITCODE -eq 0) ('the collector builds with Swift (Foundation only)'+$(if($LASTEXITCODE){': '+((@($b) | Select-Object -Last 3) -join ' ')}else{''}))
$tc=Join-Path $scratch 'release/tccollect';$pack=Join-Path $app 'artifacts/artifacts-pack.json'
& $env:TC_PYTHON (Join-Path $fx 'macos/make_macroot.py') $work | Out-Null
$root=Join-Path $work 'root';$bin=Join-Path $work 'bin'
function Tc([string[]]$a,[hashtable]$envs=@{}){
    foreach($k in @('TCCOLLECT_TEST','TCCOLLECT_FAKE_BIN','TCCOLLECT_TEST_DENY')){Remove-Item "env:$k" -ErrorAction SilentlyContinue}
    foreach($k in $envs.Keys){Set-Item "env:$k" $envs[$k]}
    if($a.Count -and $a -contains '--root' -and $a -notcontains '--platform'){$a=@($a[0])+@('--platform','macos')+@($a | Select-Object -Skip 1)}   # this test checks the macOS mode (the build here may be Linux)
    $o=& $tc @a 2>$null;$c=$LASTEXITCODE
    foreach($k in $envs.Keys){Remove-Item "env:$k" -ErrorAction SilentlyContinue}
    return [pscustomobject]@{Code=$c;R=(Last $o)}
}
$T=@{TCCOLLECT_TEST='1';TCCOLLECT_FAKE_BIN=$bin}

# refusals before anything is collected
$r=Tc @('plan','--defs',$pack,'--root',$root);Check ($r.Code -eq 2 -and [string]$r.R.Refused -like '*tests on made-up folders only*') 'a different root is refused outside a test (it cannot be pointed at another disk by accident)'
$r=Tc @('collect','--defs',$pack,'--root',$root,'--out',(Join-Path $work 'p0')) $T;Check ($r.Code -eq 2 -and [string]$r.R.Refused -like '*--examiner*') 'collection needs an examiner name'
$r=Tc @('plan','--defs',(Join-Path $fx 'expected.json')) $T;Check ($r.Code -eq 2 -and [string]$r.R.Refused -like '*not a traceCORE pack*') 'a file that is not the definitions pack is refused'

# the plan follows the definitions and the profile
$r=Tc @('plan','--defs',$pack,'--root',$root) $T;$col=@($r.R.Collect | ForEach-Object {[string]$_.Id});$skip=@($r.R.Skip | ForEach-Object {[string]$_.Id})
Check ($r.R.Ok -and $col -contains 'TC-MAC-DL-0001' -and $col -contains 'TC-MAC-LOG-0001' -and $col -contains 'TC-MAC-TCC-0001' -and $skip -contains 'TC-MAC-MSG-0001' -and $skip -contains 'TC-MAC-LIVE-0001' -and @($col | Where-Object {$_ -like 'TC-MAC-FA-*'}).Count -eq 0) ('triage plan: '+$col.Count+' macOS sources; Messages and running state only when chosen; ForensicArtifacts locations only when chosen')
$r=Tc @('plan','--defs',$pack,'--root',$root,'--profile','insider','--private','--live','--include','TC-MAC-FA-0046') $T;$col=@($r.R.Collect | ForEach-Object {[string]$_.Id})
Check ($col -contains 'TC-MAC-MSG-0001' -and $col -contains 'TC-MAC-LIVE-0001' -and $col -contains 'TC-MAC-FA-0046' -and $col -contains 'TC-MAC-USR-0001') 'insider profile with private content, running state and an added location'

# preflight changes nothing
$before=(@(Get-ChildItem -LiteralPath $root -Recurse -Force | ForEach-Object {$_.FullName+'|'+$_.LastWriteTimeUtc.Ticks}) -join "`n")
$r=Tc @('preflight','--defs',$pack,'--root',$root,'--out',(Join-Path $work 'x')) (@{TCCOLLECT_TEST='1';TCCOLLECT_FAKE_BIN=$bin;TCCOLLECT_TEST_DENY='com.apple.TCC'})
Check ($r.R.Ok -and [string]$r.R.Preflight.FullDiskAccess -like 'no (macOS refused*' -and $r.R.Preflight.TestMode) 'preflight reports that Full Disk Access is missing (refused TCC database)'

# collection
$pk=Join-Path $work 'pkg'
$r=Tc @('collect','--defs',$pack,'--root',$root,'--out',$pk,'--examiner','tech1 (made up)','--case','NW-1','--authority','Signed engagement letter (made up)','--live') (@{TCCOLLECT_TEST='1';TCCOLLECT_FAKE_BIN=$bin;TCCOLLECT_TEST_DENY='com.apple.TCC'})
Check ($r.Code -eq 0 -and $r.R.Ok -and (Test-Path -LiteralPath (Join-Path $pk 'manifest.json')) -and -not (Test-Path -LiteralPath ($pk+'.writing'))) 'collection writes a sealed package and leaves no unfinished folder'
$v=& $env:TC_PYTHON -B -s -I (Join-Path $app 'exchange/tcx.py') verify $pk;$v=Last $v
Check ($v.Ok -and $v.Source.Os -eq 'macos' -and $v.Checked -eq $v.Files -and $v.CustodyEntries -eq 4) ('the package verifies with the cross-platform verifier ('+$v.Checked+' files, custody sealed)')
$m=[IO.File]::ReadAllText((Join-Path $pk 'manifest.json')) | ConvertFrom-Json;$cov=@{};foreach($c in @($m.Coverage)){if([string]$c.Definition){$cov[[string]$c.Definition]=$c}}
function St([string]$id){if($cov.ContainsKey($id)){return [string]$cov[$id].Status};return 'none'}
Check ((St 'TC-MAC-TCC-0001') -eq 'denied' -and [string]$cov['TC-MAC-TCC-0001'].Why -like '*macOS refused access*') 'access macOS refuses is recorded as denied, with the reason (never worked around)'
Check ((St 'TC-MAC-DL-0001') -eq 'collected' -and (St 'TC-MAC-BRW-0001') -eq 'collected' -and (St 'TC-MAC-SYS-0001') -eq 'collected' -and (St 'TC-MAC-LIVE-0001') -eq 'collected') 'downloads, Safari, install.log and running state collected'
Check ((St 'TC-MAC-LOG-0001') -eq 'partial' -and [string]$cov['TC-MAC-LOG-0001'].Why -like '*not the whole log*') 'the system log is a filtered export and is marked partial, not complete'
Check ((St 'TC-MAC-MSG-0001') -eq 'skipped by scope' -and (St 'TC-MAC-RA-0001') -eq 'absent' -and [string]$cov['TC-MAC-RA-0001'].Why -eq 'not found on this Mac') 'not chosen is "skipped by scope"; not there is "absent" (not searched is never reported as not present)'
$fa=@($m.Coverage | Where-Object {-not [string]$_.Definition});Check ($fa.Count -eq 1 -and [string]$fa[0].Name -like '* ForensicArtifacts locations') 'location-only definitions are summarised in one coverage line'
$fl=@($m.Files);$paths=@($fl | ForEach-Object {[string]$_.Path})
Check (($paths -contains 'files/Users/sam/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2') -and ($paths -contains 'files/Users/sam/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2-wal')) 'a database is copied with its write-ahead file'
Check (-not ($paths | Where-Object {$_ -like '*linked.plist'}) -and [string]$cov['TC-MAC-PER-0001'].Why -like '*link, not followed*' -and -not ($paths | Where-Object {$_ -like '*passwd-of-the-mac*'})) 'a link is not followed and the reason is recorded'
Check (-not ($paths | Where-Object {$_ -like '*Messages*' -or $_ -like '*TCC.db*' -or $_ -like '*Shared*'})) 'nothing outside the plan is copied (no Messages, no refused TCC database, no Shared folder)'
$ok=$true;foreach($f in $fl){$o=[string]$f.Original;if($o.StartsWith('/') -and (Test-Path -LiteralPath (Join-Path $root $o.TrimStart('/')))){$h=(Get-FileHash -LiteralPath (Join-Path $root $o.TrimStart('/')) -Algorithm SHA256).Hash.ToLowerInvariant();if($h -ne [string]$f.Sha256){$ok=$false}}}
Check $ok 'every copied file has the same SHA-256 as the original (own SHA-256 in Swift agrees with .NET)'
$q=@($fl | Where-Object {[string]$_.Path -like '*QuarantineEventsV2'})[0];Check ([string]$q.OriginalTimes.ModifiedUtc -match '^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3} UTC$' -and [string]$q.OriginalTimes.Basis -like 'file system times*' -and [string]$q.Original -eq '/Users/sam/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2') 'original path and times are kept with their basis and precision'
$lg=Get-Content -LiteralPath (Join-Path $work 'args-log.txt') -Raw;Check ($lg -match '^show --style ndjson --info --start \d{4}-\d\d-\d\d \d\d:\d\d:\d\d[+-]\d{4} --predicate process IN' -and $lg -notmatch 'collect|erase|config') 'the log program gets fixed arguments only (show, never collect or change)'
Check ([string]$m.Acquisition.TargetChanges -like 'None made by traceCORE*' -and [string]$m.Producer.Note -like 'TEST RUN*') 'the manifest says what may have changed on the Mac, and marks a test run as not evidence'
$cu=@(Get-Content -LiteralPath (Join-Path $pk 'custody.jsonl') | ForEach-Object {$_ | ConvertFrom-Json});Check (@($cu | ForEach-Object {[string]$_.Action}) -join ',' -eq 'Collection started,Collection finished,Package created,Package sealed') 'custody: started, finished, created, sealed'
$after=(@(Get-ChildItem -LiteralPath $root -Recurse -Force | ForEach-Object {$_.FullName+'|'+$_.LastWriteTimeUtc.Ticks}) -join "`n");Check ($after -eq $before) 'nothing on the (made-up) Mac was created, removed or modified by preflight or collection'
$pk2=Join-Path $work 'pkg2';$r=Tc @('collect','--defs',$pack,'--root',$root,'--out',$pk2,'--examiner','tech1','--profile','remote-access') $T
$f2=@(([IO.File]::ReadAllText((Join-Path $pk2 'manifest.json')) | ConvertFrom-Json).Files | Where-Object {[string]$_.Original -like '*odd:name.ips'})
Check ($f2.Count -eq 1 -and [string]$f2[0].Path -like '*/odd_name.ips' -and (Last (& $env:TC_PYTHON -B -s -I (Join-Path $app 'exchange/tcx.py') verify $pk2)).Ok) 'a macOS name with a colon is stored under a safe name, with the original name kept'
$r=Tc @('collect','--defs',$pack,'--root',$root,'--out',$pk,'--examiner','x') $T;Check ($r.Code -eq 2 -and [string]$r.R.Refused -like '*already exists*') 'an existing package is never overwritten'

# into a Windows case
. (Join-Path $app 'V72-Diag.ps1');. (Join-Path $app 'V72-Mail.ps1');. (Join-Path $app 'V74-Custody.ps1');. (Join-Path $app 'V75-Exchange.ps1')
if(-not (Get-Command Get-TcPython -ErrorAction SilentlyContinue)){function Get-TcPython {$env:TC_PYTHON}};$env:RAR_ROOT=$app
$case=Join-Path $work 'case';[void](New-Item -ItemType Directory -Path $case)
$im=Import-TcPackage $case $pk;Check ($im.Imported -and (Split-Path $im.Folder -Leaf) -like '*_macos') 'the macOS package is added to a case by the same verified import'

# D2: the macOS package in the case timeline (case zone Eastern)
$pk3=Join-Path $work 'pkg3';$r=Tc @('collect','--defs',$pack,'--root',$root,'--out',$pk3,'--examiner','tech1 (made up)','--include','TC-MAC-USR-0001') $T
$env:RAR_DATA=Join-Path $work 'data';[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
function Get-UiProp {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N]){return $O.$N};return $D}
. (Join-Path $app 'V72-Cases.ps1');. (Join-Path $app 'V73-CsvSafe.ps1');$env:RAR_ROOT=$app
if(-not (Get-Command Get-TcPython -ErrorAction SilentlyContinue)){function Get-TcPython {$env:TC_PYTHON}}
$cfgp=Get-TcItConfigPath;$keep=$null;if(Test-Path -LiteralPath $cfgp){$keep=[IO.File]::ReadAllText($cfgp);Remove-Item -LiteralPath $cfgp}
try{
[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters'}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-11-01';PeriodEnd='2026-11-05';TimeZone='Eastern Standard Time';AuthBy='Owner';AuthHow='Signed engagement letter';Scope='Office computers'}))
$ms=(Get-TcMatterDirs)[0].Name
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='NORTHWIND-MBP';Kind='Computer';Computer='Northwind-MBP';Custodian='Sam Example';Owner='The client company';ConsentBasis='Custodian consented in writing'}))
$oc=Get-TcOpenCase;[void](Import-TcPackage $oc.CaseObj.Path $pk3)
$b=(Invoke-UiTimelineBuild ([pscustomobject]@{Matter=$ms;Case=$oc.Case})).Json | ConvertFrom-Json;$parts=@(@($b.Runs)[0].Parts)
function P([string]$n){$x=@($parts | Where-Object {[string]$_.Part -like $n});if($x.Count){return [string]$x[0].Records};return 'none'}
Check (@($b.Runs).Count -eq 1 -and (P 'macOS: Software installed*') -eq '1' -and (P 'macOS: Downloads*') -eq '1' -and (P 'macOS: Browser history*') -eq '2' -and (P 'macOS: Privacy permissions*') -eq '2' -and (P 'macOS: Terminal commands*') -eq '2' -and (P 'macOS: Launch agents*') -eq '2') ('the macOS package is read as one run with a part per source ('+(@($parts | Where-Object {[string]$_.Part -like 'macOS:*'} | ForEach-Object {[string]$_.Part+' '+[string]$_.Records}) -join '; ')+')')
Check ((P 'macOS: System log (sign-ins, SSH, screen sharing, sudo) (2 entries not understood)') -eq '5') 'system log: 5 records; 2 entries not understood are counted, not dropped silently'
$recs=@(Import-Csv -LiteralPath (Join-Path (Get-TcMatter $ms).Path 'records.csv'))
function RL([string]$like){return ,@($recs | Where-Object {$_.Action -like $like})}
$x=RL 'Installed: RemoteHelper*';Check ($x.Count -eq 1 -and $x[0].Start -eq '2026-11-02 16:05:11' -and $x[0].Kind -eq 'Program installed') 'install.log time (with its own UTC offset) lands in case time'
$x=RL 'Downloaded by Safari*';Check ($x.Count -eq 1 -and $x[0].Start -eq '2026-11-02 15:45:00' -and $x[0].Detail -like '*not proof the file was opened*' -and $x[0].Account -eq 'sam') 'download from the quarantine database (Mac absolute time) with its limit'
$x=RL 'SSH sign-in accepted*';Check ($x.Count -eq 1 -and $x[0].Start -eq '2026-11-02 16:20:40' -and $x[0].Address -eq '203.0.113.45' -and $x[0].Account -eq 'sam' -and $x[0].Kind -eq 'Remote session') 'SSH sign-in from the system log with account and address'
$x=RL 'Screen sharing sign-in succeeded';Check ($x.Count -eq 1 -and $x[0].Start -eq '2026-11-03 10:15:00') 'screen sharing sign-in (time with a -05:00 offset)'
$x=RL '*allowed screen recording';Check ($x.Count -eq 1 -and $x[0].Kind -eq 'Permission' -and $x[0].Start -eq '2026-11-02 16:05:00') 'screen recording granted to the remote helper (TCC)'
$x=RL 'Typed: sudo installer*';Check ($x.Count -eq 1 -and $x[0].Start -eq '2026-11-02 15:42:40') 'a zsh command with its time'
Check (@($recs | Where-Object {$_.Kind -eq 'Browser' -and $_.SourceCode -eq 'Mac package'}).Count -eq 2) 'two browser visits kept as two records (no false duplicates)'
$again=(Invoke-UiTimelineBuild ([pscustomobject]@{Matter=$ms;Case=$oc.Case})).Json | ConvertFrom-Json
Check ($again.Indexed -eq $b.Indexed) 'building the timeline again gives the same records (no duplicates)'
Check ((Test-TcPackage (@(Get-ChildItem -LiteralPath (Join-Path $oc.CaseObj.Path 'runs') -Directory)[0].FullName)).Ok) 'the package in the case still verifies after it was read (databases were read from copies)'
[void](Invoke-UiCaseClose)
}finally{if($null -ne $keep){[IO.File]::WriteAllText($cfgp,$keep)}else{Remove-Item -LiteralPath $cfgp -Force -ErrorAction SilentlyContinue}}
}finally{Get-ChildItem -LiteralPath $work -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {try{$_.IsReadOnly=$false}catch{}};Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue}
"$fail failure(s)";if($fail){exit 1}
