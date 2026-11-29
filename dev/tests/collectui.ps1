$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# 7.5 Phase F2: "Collect from this computer". The window's commands (collectSetup, collectStart, collectStatus,
# collectStop, collectResult) run the real tccollect on the made-up Linux folder, then the package is verified and
# added to the open case. The administrator prompt commands are checked by building them and, on Linux, by running the
# macOS shell string through sh. Not a test on a real Mac or Linux desktop.
# Args: app folder, fixtures\northwind folder. Needs Swift (TC_SWIFT, PATH or /opt/swift-*) and Python 3.
$app=(Resolve-Path $(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})).Path
$fx=$(if($args.Count -ge 2){(Resolve-Path $args[1]).Path}else{(Resolve-Path (Join-Path $PSScriptRoot '../../fixtures/northwind')).Path})
$repo=Split-Path (Split-Path $fx -Parent) -Parent
$src=@((Join-Path $repo 'src/collectors/tccollect'),(Join-Path $repo 'collectors/tccollect')) | Where-Object {Test-Path -LiteralPath (Join-Path $_ 'Package.swift')} | Select-Object -First 1
if(-not $env:TC_PYTHON){$env:TC_PYTHON=$(if($IsWindows){'python'}else{'/usr/bin/python3'})}
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
$work=Join-Path ([IO.Path]::GetTempPath()) ('tccol-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $work)
$env:RAR_DATA=Join-Path $work 'drive';[void](New-Item -ItemType Directory -Path $env:RAR_DATA);$env:RAR_ROOT=$app
try{
function Get-UiProp {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N]){return $O.$N};return $D}
. (Join-Path $app 'V72-Cases.ps1')
. (Join-Path $app 'V73-CsvSafe.ps1')
. (Join-Path $app 'V75-Collect.ps1')
. (Join-Path $app 'V75-Platform.ps1')
if(-not (Get-Command Get-TcPython -ErrorAction SilentlyContinue)){function Get-TcPython {$env:TC_PYTHON}}
function Get-UiCasesJson {return [pscustomobject]@{Json=(ConvertTo-Json -InputObject (Get-UiCasesTree) -Depth 12 -Compress)}}

# the administrator prompt commands (no shell except the one macOS needs, every word quoted)
$nasty="tech1 's ""quoted"" \ `$HOME; rm -rf /"
$c=Get-TcCollectCommand -Exe '/Volumes/TRACE CORE/platform/macos/tccollect' -Arguments @('collect','--examiner',$nasty) -Admin $true -Os 'macos'
Check ($c.File -eq '/usr/bin/osascript' -and @($c.Args).Count -eq 2 -and $c.Args[0] -eq '-e' -and $c.Args[1] -match 'with administrator privileges' -and $c.Args[1] -notmatch 'password') 'macOS: the system asks for the password (osascript), traceCORE passes none'
$c2=Get-TcCollectCommand -Exe '/x/tccollect' -Arguments @('collect','--examiner',$nasty) -Admin $true -Os 'linux'
Check ($c2.File -eq 'pkexec' -and $c2.Args[0] -eq '/x/tccollect' -and $c2.Args[3] -eq $nasty) 'Linux: pkexec runs tccollect with the arguments as they are (no shell)'
$c3=Get-TcCollectCommand -Exe '/x/tccollect' -Arguments @('collect') -Admin $false -Os 'linux'
Check ($c3.File -eq '/x/tccollect') 'without administrator rights tccollect runs directly'
if(-not $IsWindows -and (Test-Path /bin/sh)){
    $q=((@('printf','%s\n',$nasty,'two words')) | ForEach-Object {ConvertTo-TcPosixQuoted $_}) -join ' '
    $o=@(& /bin/sh -c $q)
    Check ($o.Count -eq 2 -and $o[0] -eq $nasty -and $o[1] -eq 'two words') 'every word of the macOS administrator command reaches tccollect exactly as typed (quotes, $, ;, \)'
    $m=[regex]::Match($c.Args[1],'^do shell script "(.*) >/dev/null 2>&1" with administrator').Groups[1].Value.Replace('\"','"').Replace('\\','\')
    Check ($m -eq (((@('/Volumes/TRACE CORE/platform/macos/tccollect','collect','--examiner',$nasty)) | ForEach-Object {ConvertTo-TcPosixQuoted $_}) -join ' ')) 'the AppleScript string carries that command unchanged'
}

# Windows refuses the collect commands; macOS and Linux offer them
function Get-UiHostOs {'windows'};Check ((Test-UiCommandAllowed 'collectStart') -match '^Not available on Windows: use Incident trace' -and -not (Get-UiCapabilities).Collect) 'on Windows, Incident trace collects; Collect from this computer is not offered'
function Get-UiHostOs {'macos'};Check ($null -eq (Test-UiCommandAllowed 'collectStart') -and (Get-UiCapabilities).Collect) 'on macOS and Linux it is offered'
Remove-Item function:Get-UiHostOs

$swift=$env:TC_SWIFT;if(-not $swift){$cm=Get-Command swift -ErrorAction SilentlyContinue;if($cm){$swift=$cm.Source}};if(-not $swift){$swift=@(Get-ChildItem -Path '/opt' -Filter 'swift*' -Directory -ErrorAction SilentlyContinue | ForEach-Object {Join-Path $_.FullName 'usr/bin/swift'} | Where-Object {Test-Path -LiteralPath $_} | Select-Object -First 1)[0]}
if($IsWindows -or -not $swift -or -not $src){"skip the collection run (needs Swift on Linux and the collector source)"}
else{
$scratch=$(if($env:TC_SWIFT_CACHE){$env:TC_SWIFT_CACHE}else{Join-Path $work 'build'})
$b=& $swift build -c release --package-path $src --scratch-path $scratch 2>&1;Check ($LASTEXITCODE -eq 0) 'the collector builds'
& $env:TC_PYTHON (Join-Path $fx 'linux/make_linuxroot.py') $work | Out-Null
$env:TC_TCCOLLECT=Join-Path $scratch 'release/tccollect';$env:TCCOLLECT_TEST='1';$env:TC_COLLECT_TESTROOT=Join-Path $work 'root';$env:TC_COLLECT_TESTPLATFORM='linux';$env:TCCOLLECT_FAKE_BIN=Join-Path $work 'bin';$env:TCCOLLECT_TEST_DENY='/var/log/btmp'
$env:USERNAME='alex'
New-Item -ItemType Directory -Force -Path (Join-Path $env:RAR_DATA 'artifacts') | Out-Null

# no case open
$s=Get-UiCollectSetup ([pscustomobject]@{})
Check (-not $s.HasCase -and $s.HasCollector -and @($s.Profiles).Count -eq 9) 'without an open case the screen asks for one first'
$threw='';try{[void](Invoke-UiCollectStart ([pscustomobject]@{Profile='triage'}))}catch{$threw=$_.Exception.Message};Check ($threw -like 'Open a case first*') 'starting without an open case is refused'

[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters'}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Server access';PeriodStart='2026-11-02';PeriodEnd='2026-11-05';TimeZone='Eastern Standard Time';AuthBy='Owner';AuthHow='Signed engagement letter';Scope='File server'}))
$ms=(Get-TcMatterDirs)[0].Name
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='NW-FILES';Kind='Computer';Computer='NW-FILES';Custodian='IT';Owner='The client company';ConsentBasis='Custodian consented in writing'}))
$oc=Get-TcOpenCase;Check ($null -ne $oc) 'a case is open'

$s=Get-UiCollectSetup ([pscustomobject]@{Profile='remote-access'})
$un=@($s.Users | ForEach-Object {$_.Name})
Check ($s.HasCase -and $s.Os -eq 'linux' -and $s.Profile -eq 'remote-access' -and $s.Sources -gt 5 -and [string]$s.OsVersion -eq 'Ubuntu 24.04.1 LTS' -and $s.TimeZone -eq 'America/New_York') ('setup reads this computer and plans '+$s.Sources+' sources for the profile')
Check (($un -contains 'alex') -and @($s.Users | Where-Object {$_.Me}).Name -eq 'alex' -and $s.Authority -match 'Owner') 'the accounts on this computer, the signed-in one marked, and the matter authority'
Check ($s.PSObject.Properties['Admin'] -and $s.PSObject.Properties['CanPrompt'] -and -not $s.OnTarget) 'whether administrator rights are available and that the drive is a separate disk'
$bad='';try{[void](Invoke-UiCollectStart ([pscustomobject]@{Profile='triage';Users=@('../etc')}))}catch{$bad=$_.Exception.Message};Check ($bad -like 'Not an account name*') 'account names are checked before anything runs'
$bad='';try{[void](Invoke-UiCollectStart ([pscustomobject]@{Profile='format-c'}))}catch{$bad=$_.Exception.Message};Check ($bad -eq 'Unknown profile.') 'only listed profiles run'

$r=Invoke-UiCollectStart ([pscustomobject]@{Profile='remote-access';Users=@('alex','svc-backup');LogDays=7;Live=$true;Private=$false;Admin=$false})
Check ($r.Run -match '^\d{8}-\d{6}-[a-f0-9]{6}$') 'a collection starts and gets a run name'
$st=$null;for($i=0;$i -lt 120;$i++){$st=Get-UiCollectStatus ([pscustomobject]@{Run=$r.Run});if($st.State -ne 'running'){break};Start-Sleep -Milliseconds 500}
Check ($st.State -eq 'done' -and $st.Count -gt 5 -and $st.Done -eq $st.Count -and @($st.Recent).Count -gt 0) ('progress reached every source ('+$st.Done+' of '+$st.Count+') and the collector finished')
$res=Get-UiCollectResult ([pscustomobject]@{Run=$r.Run})
$runs=@(Get-ChildItem -LiteralPath (Join-Path $oc.CaseObj.Path 'runs') -Directory)
Check ($runs.Count -eq 1 -and $res.Folder -eq $runs[0].FullName -and $runs[0].Name -like '*_linux' -and $res.Files -gt 5 -and $res.ManifestSha256 -match '^[0-9a-f]{64}$') 'the package was verified and added to the open case'
Check ([int]$res.Counts.collected -gt 3 -and [int]$res.Counts.denied + [int]$res.Counts.partial -ge 1 -and (@($res.Denied)+@($res.Partial) | Where-Object {[string]$_.Why -match 'btmp|denied'}).Count -ge 1) ('coverage comes back with what was refused ('+$res.Counts.collected+' collected, '+$res.Counts.partial+' partial, '+$res.Counts.denied+' denied)')
$cus=[IO.File]::ReadAllText((Join-Path $oc.CaseObj.Path 'custody.jsonl'))
Check ($cus -match 'Collection started' -and $cus -match 'Package verified' -and $cus -match 'Package imported') 'the case custody log records the start, the verification and the import'
$res2=Get-UiCollectResult ([pscustomobject]@{Run=$r.Run});Check (@(Get-ChildItem -LiteralPath (Join-Path $oc.CaseObj.Path 'runs') -Directory).Count -eq 1 -and $res2.Folder -eq $res.Folder) 'asking again does not add the package twice'
$ro=@(Get-ChildItem -LiteralPath $res.Folder -Recurse -File | Where-Object {($_.UnixFileMode -band [IO.UnixFileMode]::UserWrite)}).Count
Check ($ro -eq 0) 'the package in the case is read-only'

# stop
$r2=Invoke-UiCollectStart ([pscustomobject]@{Profile='triage';LogDays=3;Live=$true;Admin=$false})
[void](Invoke-UiCollectStop ([pscustomobject]@{Run=$r2.Run}))
for($i=0;$i -lt 120;$i++){$st2=Get-UiCollectStatus ([pscustomobject]@{Run=$r2.Run});if($st2.State -ne 'running'){break};Start-Sleep -Milliseconds 500}
Check ($st2.State -eq 'done' -and $st2.Stopping) 'Stop ends the collection through the stop file (works with administrator rights too)'
$res3=Get-UiCollectResult ([pscustomobject]@{Run=$r2.Run})
Check ($res3.Cancelled -and [int]$res3.Counts.skipped -ge 1) 'a stopped collection is still sealed, verified and added; the stop is recorded'

# a refused run is reported, not added
$env:TC_TCCOLLECT=Join-Path $work 'nothere/tccollect'
$s=Get-UiCollectSetup ([pscustomobject]@{});Check ($s.HasCase -and -not $s.HasCollector) 'a drive without the collector for this computer says so instead of failing'
$threw='';try{[void](Get-UiCollectStatus ([pscustomobject]@{Run='../../etc'}))}catch{$threw=$_.Exception.Message};Check ($threw -eq 'Unknown collection.') 'run names are checked (no paths)'
}

# wiring
$bs=[IO.File]::ReadAllText((Join-Path $app 'UI-Bridge.ps1'))
Check ($bs -match "V75-Collect\.ps1" -and $bs -match 'collectStart=\{param\(\$a\) Invoke-UiCollectStart \$a\}' -and $bs -match 'collectResult=\{param\(\$a\) Get-UiCollectResult \$a\}' -and $bs -match 'Privacy_AllFiles') 'the bridge lists the collect commands and opens Full Disk Access settings'
$ui=Join-Path $app 'ui';if(Test-Path -LiteralPath $ui){$aj=[IO.File]::ReadAllText((Join-Path $ui 'app.js'));$pj=[IO.File]::ReadAllText((Join-Path $ui 'proto.js'))
  Check ($aj -match "call\('collectStart'" -and $aj -match "call\('collectStatus'" -and $aj -match "call\('collectResult'" -and $pj -match "navItem\('Collect from this computer', 'collect', 'collect'\)" -and $pj -match 'capOs\.Collect') 'the screen is in the menu on macOS and Linux and calls traceCORE'}
}finally{
    foreach($k in 'TC_TCCOLLECT','TCCOLLECT_TEST','TC_COLLECT_TESTROOT','TC_COLLECT_TESTPLATFORM','TCCOLLECT_FAKE_BIN','TCCOLLECT_TEST_DENY'){Remove-Item "env:$k" -ErrorAction SilentlyContinue}
    Get-ChildItem -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {try{$_.Attributes='Normal'}catch{}}
    if(-not $IsWindows){& chmod -R u+w $work 2>$null}
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
"$fail failure(s)";if($fail){exit 1}
