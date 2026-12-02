$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# 7.5 Phase E1: the collector's Linux mode (same tccollect as macOS) on a made-up Linux folder with stand-in programs,
# offline mode, never-collected secrets, and the static single-file builds. Not a test on real Linux distributions.
# Args: app folder, fixtures\northwind folder. Needs Swift (TC_SWIFT, PATH or /opt/swift-*) and Python 3.
$app=(Resolve-Path $(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})).Path
$fx=$(if($args.Count -ge 2){(Resolve-Path $args[1]).Path}else{(Resolve-Path (Join-Path $PSScriptRoot '../../fixtures/northwind')).Path})
$repo=Split-Path (Split-Path $fx -Parent) -Parent
$src=@((Join-Path $repo 'src/collectors/tccollect'),(Join-Path $repo 'collectors/tccollect')) | Where-Object {Test-Path -LiteralPath (Join-Path $_ 'Package.swift')} | Select-Object -First 1
if(-not $env:TC_PYTHON){$env:TC_PYTHON=$(if($IsWindows){'python'}else{'/usr/bin/python3'})}
$swift=$env:TC_SWIFT;if(-not $swift){$c=Get-Command swift -ErrorAction SilentlyContinue;if($c){$swift=$c.Source}};if(-not $swift){$swift=@(Get-ChildItem -Path '/opt' -Filter 'swift*' -Directory -ErrorAction SilentlyContinue | ForEach-Object {Join-Path $_.FullName 'usr/bin/swift'} | Where-Object {Test-Path $_} | Select-Object -First 1)[0]}
if($IsWindows -or -not $swift -or -not $src){"SKIP Swift on Linux or the collector source is not available here: nothing tested";"0 failure(s)";exit 0}
$work=Join-Path ([IO.Path]::GetTempPath()) ('tclnx-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $work)
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
function Last($o){$l=@($o | Where-Object {"$_".Trim().StartsWith('{')} | Select-Object -Last 1);if(-not $l.Count){return $null};return ("$($l[0])" | ConvertFrom-Json)}
try{
$scratch=$(if($env:TC_SWIFT_CACHE){$env:TC_SWIFT_CACHE}else{Join-Path $work 'build'})
$b=& $swift build -c release --package-path $src --scratch-path $scratch 2>&1;Check ($LASTEXITCODE -eq 0) 'the collector builds'
$tc=Join-Path $scratch 'release/tccollect';$pack=Join-Path $app 'artifacts/artifacts-pack.json'
& $env:TC_PYTHON (Join-Path $fx 'linux/make_linuxroot.py') $work | Out-Null
$root=Join-Path $work 'root';$bin=Join-Path $work 'bin'
function Tc([string[]]$a,[hashtable]$envs=@{}){
    foreach($k in @('TCCOLLECT_TEST','TCCOLLECT_FAKE_BIN','TCCOLLECT_TEST_DENY')){Remove-Item "env:$k" -ErrorAction SilentlyContinue}
    foreach($k in $envs.Keys){Set-Item "env:$k" $envs[$k]}
    $o=& $tc @a 2>$null;$c=$LASTEXITCODE
    if($c -eq 0 -and $a[0] -eq 'collect'){$ix=[Array]::IndexOf($a,'--out');if($ix -ge 0){& $env:TC_PYTHON (Join-Path $PSScriptRoot 'freeze_unix_fixture.py') $app $a[$ix+1] $work | Out-Null;if($LASTEXITCODE -ne 0){throw 'Synthetic package clock setup failed'}}}
    foreach($k in $envs.Keys){Remove-Item "env:$k" -ErrorAction SilentlyContinue}
    return [pscustomobject]@{Code=$c;R=(Last $o)}
}
$T=@{TCCOLLECT_TEST='1';TCCOLLECT_FAKE_BIN=$bin}
$snap={(@(Get-ChildItem -LiteralPath $root -Recurse -Force | ForEach-Object {$_.FullName+'|'+$_.LastWriteTimeUtc.Ticks}) -join "`n")};$before=& $snap

# plan and preflight
$r=Tc @('plan','--defs',$pack,'--root',$root,'--platform','linux') $T;$col=@($r.R.Collect | ForEach-Object {[string]$_.Id})
Check ($r.R.Ok -and $col -contains 'TC-LNX-AUTH-0001' -and $col -contains 'TC-LNX-LOGIN-0001' -and $col -contains 'TC-LNX-LOG-0003' -and $col -contains 'TC-LNX-PER-0004' -and $col -notcontains 'TC-LNX-LIVE-0001' -and $col -notcontains 'TC-LNX-SVC-0001' -and @($col | Where-Object {$_ -like 'TC-MAC-*' -or $_ -like 'TC-LNX-FA-*'}).Count -eq 0) ('Linux triage plan: '+$col.Count+' Linux sources; running state and server logs only when chosen')
$fa=@((Get-Content -LiteralPath $pack -Raw | ConvertFrom-Json).Definitions | Where-Object {$_.platform -eq 'linux' -and $_.id -like 'TC-LNX-FA-*' -and $_.sensitivity -eq 'normal'} | Select-Object -First 1)[0].id
$r=Tc @('plan','--defs',$pack,'--root',$root,'--platform','linux','--include',$fa) $T;Check (@($r.R.Collect | ForEach-Object {[string]$_.Id}) -contains $fa) ('a ForensicArtifacts location ('+$fa+') can be added by the examiner')
$sh=@((Get-Content -LiteralPath $pack -Raw | ConvertFrom-Json).Definitions | Where-Object {$_.platform -eq 'linux' -and $_.sensitivity -eq 'secret'} | Select-Object -First 1)
if($sh.Count){$r=Tc @('plan','--defs',$pack,'--root',$root,'--platform','linux','--include',[string]$sh[0].id) $T;Check (@($r.R.Collect | ForEach-Object {[string]$_.Id}) -notcontains [string]$sh[0].id) ('a secret location ('+[string]$sh[0].id+') is refused even when the examiner adds it')}
$r=Tc @('preflight','--defs',$pack,'--root',$root,'--platform','linux','--out',(Join-Path $work 'x')) $T;$p=$r.R.Preflight
Check ($r.R.Ok -and [string]$p.Version -eq 'Ubuntu 24.04.1 LTS' -and $p.Systemd -eq $true -and [string]$p.Journal -like 'kept on disk*' -and [string]$p.Platform -eq 'linux') 'preflight reads the distribution, systemd and whether the journal survives a reboot'

# live collection
$pk=Join-Path $work 'pkg'
$r=Tc @('collect','--defs',$pack,'--root',$root,'--platform','linux','--out',$pk,'--examiner','tech1 (made up)','--live','--include','TC-LNX-USR-0001','--include','TC-LNX-USR-0002') (@{TCCOLLECT_TEST='1';TCCOLLECT_FAKE_BIN=$bin;TCCOLLECT_TEST_DENY='/var/log/btmp'})
$v=Last (& $env:TC_PYTHON -B -s -I (Join-Path $app 'exchange/tcx.py') verify $pk)
Check ($r.Code -eq 0 -and $v.Ok -and $v.Source.Os -eq 'linux' -and $v.Checked -eq $v.Files) ('the Linux package verifies ('+$v.Checked+' files)')
$m=[IO.File]::ReadAllText((Join-Path $pk 'manifest.json')) | ConvertFrom-Json;$cov=@{};foreach($c in @($m.Coverage)){if([string]$c.Definition){$cov[[string]$c.Definition]=$c}}
function St([string]$id){if($cov.ContainsKey($id)){return [string]$cov[$id].Status};return 'none'}
$paths=@($m.Files | ForEach-Object {[string]$_.Path})
Check ((St 'TC-LNX-LOGIN-0001') -eq 'partial' -and [string]$cov['TC-LNX-LOGIN-0001'].Why -like '*Permission denied*not worked around*') 'a refused btmp makes sign-in records "partial" with the reason'
Check (($paths -contains 'files/var/log/auth.log') -and ($paths -contains 'files/var/log/auth.log.2.gz') -and ($paths -contains 'files/var/log/wtmp')) 'auth.log with its rotated, compressed copy (kept as it is) and wtmp'
Check (($paths -contains 'files/journal-export/signins-sudo-network.jsonl') -and ($paths -contains 'files/journal-export/boots.json') -and (St 'TC-LNX-LOG-0003') -eq 'partial') 'journal export with the list of boots, marked partial (filtered)'
$ja=Get-Content -LiteralPath (Join-Path $work 'args-journalctl.txt') -Raw
Check ($ja -match '--no-pager -o json --utc --since \d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC _COMM=sshd' -and $ja -match '--list-boots' -and $ja -notmatch 'vacuum|rotate|flush|--setup-keys') 'journalctl gets fixed read-only arguments (never vacuum, rotate or flush)'
Check (($paths -contains 'files/live/ss.txt') -and ($paths -contains 'files/live/ip-route.txt') -and ($paths -contains 'files/live/ip-neigh.txt') -and (St 'TC-LNX-LIVE-0001') -eq 'collected') 'running state with ss and ip (routes and neighbours)'
$bad=@($paths | Where-Object {$_ -match 'shadow|id_ed25519|cookies\.sqlite'})
Check ($bad.Count -eq 0 -and ($paths -contains 'files/home/svc-backup/.ssh/authorized_keys')) 'never collected: /etc/shadow, SSH private keys, browser cookies (authorised public keys are)'
$all=(@(Get-ChildItem -LiteralPath $pk -Recurse -File | ForEach-Object {[IO.File]::ReadAllText($_.FullName)}) -join "`n");Check ($all -notmatch 'MUST-NEVER-BE-COLLECTED|MUST NEVER BE COLLECTED') 'no secret text anywhere in the package'
Check ([string]$m.Source.Journal -like 'kept on disk*' -and [string]$m.Source.OsVersion -eq 'Ubuntu 24.04.1 LTS' -and [string]$m.Acquisition.TargetChanges -like '*journalctl, ps, ss, ip, who, last*') 'the manifest records the distribution, the journal kind and the programs that ran'
Check ((& $snap) -eq $before) 'nothing on the (made-up) computer changed'

# offline mode
$e=Tc @('collect','--defs',$pack,'--offline',$root,'--platform','linux','--out',(Join-Path $work 'off0'),'--examiner','tech1');Check ($e.Code -eq 2 -and [string]$e.R.Refused -like '*mounted writable*') 'offline: a writable mount is refused unless the examiner confirms it'
$e=Tc @('collect','--defs',$pack,'--offline','/','--platform','linux','--out',(Join-Path $work 'off1'),'--examiner','tech1');Check ($e.Code -eq 2 -and [string]$e.R.Refused -like '*not /*') 'offline: the running system root is refused'
$off=Join-Path $work 'offline-pkg';Remove-Item env:TCCOLLECT_FAKE_BIN -ErrorAction SilentlyContinue
$r=Tc @('collect','--defs',$pack,'--offline',$root,'--platform','linux','--allow-writable-mount','--allow-target-volume','--out',$off,'--examiner','tech1','--live')   # here the made-up disk and the output share one disk
$mo=[IO.File]::ReadAllText((Join-Path $off 'manifest.json')) | ConvertFrom-Json;$co=@{};foreach($c in @($mo.Coverage)){if([string]$c.Definition){$co[[string]$c.Definition]=$c}}
Check ($r.Code -eq 0 -and [string]$mo.Source.Device -eq 'nw-files' -and [string]$mo.Acquisition.Computer -ne 'nw-files' -and [string]$mo.Acquisition.Method -like 'offline: a disk mounted at*WRITABLE, confirmed*' -and [string]$co['TC-LNX-LIVE-0001'].Why -like 'offline disk: nothing is run*' -and [string]$co['TC-LNX-LOG-0003'].Status -eq 'skipped by scope') 'offline: the examined computer is named from its disk; nothing is run (running state and journal export skipped)'
Check ((Last (& $env:TC_PYTHON -B -s -I (Join-Path $app 'exchange/tcx.py') verify $off)).Ok -and @($mo.Files | Where-Object {[string]$_.Path -like 'files/var/log/journal/*'}).Count -eq 1) 'offline package verifies and holds the raw journal'
$foreignPlatform=$(if($IsMacOS){'linux'}else{'macos'})
$e=Tc @('collect','--defs',$pack,'--platform',$foreignPlatform,'--out',(Join-Path $work 'pm'),'--examiner','x');Check ($e.Code -eq 2 -and [string]$e.R.Refused -like '*only applies to an offline disk*') 'another platform can only be read from an offline disk'

# E2: the Linux package in the case timeline (case zone Eastern; the computer's own zone America/New_York)
$pk3=Join-Path $work 'pkg3';$r=Tc @('collect','--defs',$pack,'--root',$root,'--platform','linux','--out',$pk3,'--examiner','tech1 (made up)','--include','TC-LNX-USR-0001','--include','TC-LNX-USR-0002','--include','TC-LNX-LOG-0004') $T
Check ([string](([IO.File]::ReadAllText((Join-Path $pk3 'manifest.json')) | ConvertFrom-Json).Source.TimeZone) -eq 'America/New_York') 'the collector records the computer''s time zone (from /etc/localtime, link not followed)'
$env:RAR_DATA=Join-Path $work 'data';[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
function Get-UiProp {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N]){return $O.$N};return $D}
. (Join-Path $app 'V72-Diag.ps1');. (Join-Path $app 'V72-Mail.ps1');. (Join-Path $app 'V72-Cases.ps1');. (Join-Path $app 'V73-CsvSafe.ps1');$env:RAR_ROOT=$app
if(-not (Get-Command Get-TcPython -ErrorAction SilentlyContinue)){function Get-TcPython {$env:TC_PYTHON}}
$cfgp=Get-TcItConfigPath;$keep=$null;if(Test-Path -LiteralPath $cfgp){$keep=[IO.File]::ReadAllText($cfgp);Remove-Item -LiteralPath $cfgp}
try{
[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters'}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-10-15';PeriodEnd='2026-11-05';TimeZone='Eastern Standard Time';AuthBy='Owner';AuthHow='Signed engagement letter';Scope='Office computers'}))
$ms=(Get-TcMatterDirs)[0].Name
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='NW-FILES';Kind='Computer';Computer='nw-files';Custodian='IT';Owner='The client company';ConsentBasis='Custodian consented in writing'}))
$oc=Get-TcOpenCase;$knownImport=Import-TcPackage $oc.CaseObj.Path $pk3
$b=(Invoke-UiTimelineBuild ([pscustomobject]@{Matter=$ms;Case=$oc.Case})).Json | ConvertFrom-Json;$parts=@(@($b.Runs)[0].Parts)
function P([string]$n){$x=@($parts | Where-Object {[string]$_.Part -like $n});if($x.Count){return [string]$x[0].Records};return 'none'}
Check ((P 'Linux: Sign-in log*') -eq '6' -and (P 'Linux: Journal*') -eq '3' -and (P 'Linux: Sign-ins and sign-outs (wtmp)') -eq '2' -and (P 'Linux: Failed sign-ins (btmp)') -eq '1' -and (P 'Linux: Software installed*') -eq '1' -and (P 'Linux: Startup items*') -eq '4' -and (P 'Linux: Recent files and Trash') -eq '2' -and (P 'Linux: Audit log*') -eq '1') ('the Linux package is read as one run with a part per source ('+(@($parts | Where-Object {[string]$_.Part -like 'Linux:*'} | ForEach-Object {[string]$_.Part+' '+[string]$_.Records}) -join '; ')+')')
$recs=@(Import-Csv -LiteralPath (Join-Path (Get-TcMatter $ms).Path 'records.csv'))
function RL([string]$like){return ,@($recs | Where-Object {$_.Action -like $like -and $_.SourceCode -eq 'Linux package'})}
$x=RL 'SSH sign-in accepted (password)';Check ($x.Count -eq 2 -and @($x | Where-Object {$_.Start -eq '2026-11-02 16:20:40'}).Count -eq 2 -and @($x | Where-Object {$_.Address -eq '198.51.100.23' -and $_.Account -eq 'svc-backup'}).Count -eq 2) 'the same SSH sign-in from auth.log (local time, zone from the computer) and the journal (UTC) lands at the same case time'
$x=RL 'SSH sign-in accepted (publickey)';Check ($x.Count -eq 1 -and $x[0].Start -eq '2026-10-20 09:00:00') 'a rotated, compressed auth.log is read (the year is inferred from the collection date)'
$x=RL 'New user created: support2';Check ($x.Count -eq 1 -and $x[0].Kind -eq 'Account change' -and $x[0].Start -eq '2026-11-02 16:25:00') 'a new user created over SSH is in the timeline'
$x=RL 'Installed: rclone*';Check ($x.Count -eq 1 -and $x[0].Start -eq '2026-11-02 16:22:31' -and $x[0].Detail -like '*requested by svc-backup*') 'apt install with the command and who asked for it'
$x=RL 'Sent to Trash: /home/alex/Documents/payroll-2026.ods';Check ($x.Count -eq 1 -and $x[0].Start -eq '2026-11-02 16:40:00' -and $x[0].Kind -eq 'File deleted') 'a file sent to the Trash, at its local deletion time'
$x=RL 'Opened (recent files)*';Check ($x.Count -eq 1 -and $x[0].Start -eq '2026-11-02 16:10:00') 'a recently opened document (UTC in the desktop record)'
$x=RL 'Typed: scp*';Check ($x.Count -eq 1 -and $x[0].Start -eq '2026-11-02 16:21:40') 'a bash command with its HISTTIMEFORMAT time'
$x=RL 'Failed sign-in admin*';Check ($x.Count -eq 1 -and $x[0].Address -eq '198.51.100.77') 'a failed sign-in from btmp with its source address'
$x=RL 'SSH authorised keys*';Check ($x.Count -eq 1 -and $x[0].Start -eq '2026-11-02 16:24:00' -and $x[0].Detail -like '*1 key(s): drop@northwind.example*' -and $x[0].Detail -like '*not proof it ran*') 'authorised keys listed by comment, with the limit'
Check (@($recs | Where-Object {($_.Detail+$_.Action) -match 'MUST.NEVER'}).Count -eq 0) 'no secret text in any record'
# Keep the known-zone normalized collection first in a stable sort. The unknown-zone check
# must pass without depending on two imports overwriting the same device/minute folder.
# Force the empty, unrelated email collection ahead of the package on every host.
$emptyCollections=@(Get-ChildItem -LiteralPath (Join-Path (Get-TcMatter $ms).Path 'collected') -Directory | Where-Object {(Read-RcJson (Join-Path $_.FullName 'collection.json')).Run -eq 'email-checks'})
if($emptyCollections.Count -ne 1){throw 'Expected exactly one unrelated email collection in this fixture'}
Rename-Item -LiteralPath $emptyCollections[0].FullName -NewName '000-empty-email-collection'
Check (@(Get-ChildItem -LiteralPath (Join-Path (Get-TcMatter $ms).Path 'collected') -Directory | Sort-Object Name)[0].Name -eq '000-empty-email-collection') 'an unrelated empty collection sorts before the known package'
$knownCollections=@(Get-ChildItem -LiteralPath (Join-Path (Get-TcMatter $ms).Path 'collected') -Directory | Where-Object {
    $info=Read-RcJson (Join-Path $_.FullName 'collection.json')
    [string]::Equals([string]$info.Origin,[string]$knownImport.Folder,[StringComparison]::Ordinal)
})
if($knownCollections.Count -ne 1){throw 'Expected exactly one normalized collection for the known package origin'}
$knownDir=$knownCollections[0]
Check (@(Import-Csv -LiteralPath (Join-Path $knownDir.FullName 'records.csv')).Count -gt 0) 'the known package is selected by its origin, not folder order'

Rename-Item -LiteralPath $knownDir.FullName -NewName '000-known-collection'
# a computer whose time zone was not recorded: local times use the case zone, and say so
Remove-Item -LiteralPath (Join-Path $root 'etc/localtime') -Force
$pk4=Join-Path $work 'pkg4';$r=Tc @('collect','--defs',$pack,'--root',$root,'--platform','linux','--out',$pk4,'--examiner','tech1') $T
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='NW-FILES-2';Kind='Computer';Computer='nw-files';Custodian='IT';Owner='The client company';ConsentBasis='Custodian consented in writing'}))
$oc2=Get-TcOpenCase;[void](Import-TcPackage $oc2.CaseObj.Path $pk4);[void](Invoke-UiTimelineBuild ([pscustomobject]@{Matter=$ms;Case=$oc2.Case}))
$recs=@(Import-Csv -LiteralPath (Join-Path (Get-TcMatter $ms).Path 'records.csv'))
$x=@($recs | Where-Object {$_.Action -eq 'New user created: support2' -and $_.Detail -like '*computer time zone unknown: case zone assumed*'})
Check ($x.Count -eq 1) 'without the computer''s zone, local times use the case zone and the record says so'
# An old normalized collection keeps its IDs through the package namespace migration.
$m=Get-TcMatter $ms;$known=@(Get-ChildItem -LiteralPath (Join-Path $m.Path 'collected') -Directory | Where-Object {$_.Name -eq '000-known-collection'})[0]
$kr=Join-Path $known.FullName 'records.csv';$legacyRows=@(Import-Csv -LiteralPath $kr)
foreach($row in $legacyRows){$row.RecordId=Get-RcRecordId ([string]$row.SourceCode) ([string]$row.SourceRef)}
Save-RcCsv $legacyRows $kr $script:RcRecordColumns
$ci=Read-RcJson (Join-Path $known.FullName 'collection.json');$ci.Run='legacy-known';Write-RcJson $ci (Join-Path $known.FullName 'collection.json')
$legacyId=[string]$legacyRows[0].RecordId
[void](Update-RcRecords $m);[void](Update-TcTimelineIndex $m)
[void](Invoke-UiTimelineMark ([pscustomobject]@{Matter=$ms;Case=$oc.Case;RecordId=$legacyId;Pinned=$true}))
[void](Invoke-UiTimelineBuild ([pscustomobject]@{Matter=$ms;Case=$oc.Case}))
$after=@(Import-Csv -LiteralPath (Join-Path $m.Path 'records.csv'))
Check (@($after | Where-Object {$_.RecordId -eq $legacyId}).Count -eq 1 -and -not (Test-Path -LiteralPath $known.FullName)) 'legacy package IDs are preserved while the normalized cache moves to its package namespace'
$again=Invoke-UiTimelineBuild ([pscustomobject]@{Matter=$ms;Case=$oc.Case})
$after2=@(Import-Csv -LiteralPath (Join-Path $m.Path 'records.csv'))
Check ((@($after | ForEach-Object {$_.RecordId}) -join ',') -eq (@($after2 | ForEach-Object {$_.RecordId}) -join ',')) 'rebuilding a migrated package retains all record identities'
$marks=Read-TcTlMarks $oc.CaseObj
Check ($marks.Contains($legacyId) -and [bool]$marks[$legacyId].Pinned) 'a pin on a legacy package record stays attached after namespace migration and rebuild'
# Duplicate legacy identities from different source origins must stop normalization, without rewriting a cache.
$collision=Join-Path $m.Path 'collected/legacy-collision';[void](New-Item -ItemType Directory -Path $collision)
$current=@(Get-ChildItem -LiteralPath (Join-Path $m.Path 'collected') -Directory | Where-Object {Test-Path -LiteralPath (Join-Path $_.FullName 'records.csv')} | Where-Object {@(Import-Csv -LiteralPath (Join-Path $_.FullName 'records.csv') | Where-Object {$_.RecordId -eq $legacyId}).Count})[0]
$duplicate=Read-RcJson (Join-Path $current.FullName 'collection.json');$duplicate.Origin=Join-Path $work 'other-source';$duplicate.Run='legacy-other';Write-RcJson $duplicate (Join-Path $collision 'collection.json')
Copy-Item -LiteralPath (Join-Path $current.FullName 'records.csv') -Destination (Join-Path $collision 'records.csv')
# Make this a legacy cache too, so both ambiguous origins are explicitly considered.
$savedInfo=Read-RcJson (Join-Path $current.FullName 'collection.json');$legacyInfo=Read-RcJson (Join-Path $current.FullName 'collection.json');$legacyInfo.Run='legacy-current';Write-RcJson $legacyInfo (Join-Path $current.FullName 'collection.json')
$beforeCache=(Get-FileHash -LiteralPath (Join-Path $current.FullName 'records.csv')).Hash;$refused=$false
try{[void](ConvertFrom-TcUnixPackage $m ([string]$savedInfo.Origin) 'Linux package' 'tclinux.py' 'Linux')}catch{$refused=$_.Exception.Message -like 'TCIDENTITY:*'}
Check ($refused -and (Get-FileHash -LiteralPath (Join-Path $current.FullName 'records.csv')).Hash -eq $beforeCache) 'ambiguous legacy identities are refused before the retained cache is rewritten'
Write-RcJson $savedInfo (Join-Path $current.FullName 'collection.json');Remove-Item -LiteralPath $collision -Recurse -Force
# A different source manifest cannot reuse an existing PackageId and replace its normalized records.
$fork=Join-Path $work 'conflicting-package';Copy-Item -LiteralPath ([string]$savedInfo.Origin) -Destination $fork -Recurse
$forkPath=Join-Path $fork 'manifest.json';(Get-Item -LiteralPath $forkPath).IsReadOnly=$false
$forkManifest=Read-RcJson $forkPath;$forkManifest.Source.Device='conflicting synthetic device';Write-RcJson $forkManifest $forkPath
$retainedHash=(Get-FileHash -LiteralPath (Join-Path $current.FullName 'records.csv')).Hash;$refused=$false
try{[void](Import-RcCaseReviewRun $m $fork ([string]$savedInfo.Computer))}catch{$refused=$_.Exception.Message -like 'TCIDENTITY:*'}
Check ($refused -and (Get-FileHash -LiteralPath (Join-Path $current.FullName 'records.csv')).Hash -eq $retainedHash) 'a reused PackageId with different source metadata is refused without replacing retained records'
[void](Invoke-UiCaseClose)
}finally{if($null -ne $keep){[IO.File]::WriteAllText($cfgp,$keep)}else{Remove-Item -LiteralPath $cfgp -Force -ErrorAction SilentlyContinue}}

& $env:TC_PYTHON (Join-Path $PSScriptRoot 'linux_clock.py') $app | Out-Null
Check ($LASTEXITCODE -eq 0) 'yearless logs use the acquisition year, December rollover and explicit UTC offsets are deterministic'

# static single-file builds (Swift static Linux SDK), when installed here
$sdk=@(& $swift sdk list 2>$null | Where-Object {$_ -like '*static-linux*'})
if($sdk.Count){
    foreach($t in @('x86_64-swift-linux-musl','aarch64-swift-linux-musl')){
        $sb=& $swift build -c release --package-path $src --scratch-path ($scratch+'-'+$t) --swift-sdk $t 2>&1
        $exe=Join-Path ($scratch+'-'+$t) ($t+'/release/tccollect');$f=$(if(Test-Path $exe){(& file -b $exe)}else{''})
        Check ($LASTEXITCODE -eq 0 -and $f -match 'statically linked' -and $f -match $(if($t -like 'x86*'){'x86-64'}else{'ARM aarch64'})) ($t+': one self-contained file ('+(($f -split ',')[0..1] -join ',')+')')
        if($t -like 'x86*' -and (Test-Path $exe)){$r2=Last (& $exe plan --defs $pack 2>$null);Check ($r2.Ok -and @($r2.Collect).Count -gt 0) 'the static x86-64 file runs here with nothing installed'}
    }
}else{"note the static Linux SDK is not installed here: static builds not checked"}
}finally{Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue}
"$fail failure(s)";if($fail){exit 1}
