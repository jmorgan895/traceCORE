$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# 7.5 Phase C1: exchange packages - write, verify, refuse damaged or hostile packages, import into a case, the case
# lock, a Windows run round trip and existing cases left unchanged. Args: app folder, fixtures\northwind folder.
$app=(Resolve-Path $(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})).Path
$fx=$(if($args.Count -ge 2){(Resolve-Path $args[1]).Path}elseif(Test-Path -LiteralPath (Join-Path $PSScriptRoot '../../fixtures/northwind')){Join-Path $PSScriptRoot '../../fixtures/northwind'}else{Join-Path $PSScriptRoot '../fixtures/northwind'})
if(-not $env:TC_PYTHON){$env:TC_PYTHON=$(if($IsWindows){'python'}else{'/usr/bin/python3'})}
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tcx-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
function Get-UiProp {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N]){return $O.$N};return $D}
. (Join-Path $app 'V72-Cases.ps1')
$cfgp=Get-TcItConfigPath;$keep=$null;if(Test-Path -LiteralPath $cfgp){$keep=[IO.File]::ReadAllText($cfgp);Remove-Item -LiteralPath $cfgp}
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
function Codes($r){return (@($r.Problems) | ForEach-Object {[string]$_.Code} | Sort-Object -Unique) -join ','}
try{
$env:RAR_ROOT=$app
. (Join-Path $app 'V73-CsvSafe.ps1')
if(-not (Get-Command Get-TcPython -ErrorAction SilentlyContinue)){function Get-TcPython {$env:TC_PYTHON}}
$w=Join-Path $env:RAR_DATA 'pk';[void](New-Item -ItemType Directory -Path $w)
& $env:TC_PYTHON (Join-Path $fx 'exchange/make_packages.py') $app $w | Out-Null
$mac=Join-Path $w 'mac-pkg';$lnx=Join-Path $w 'linux-pkg';$lzip=Join-Path $w 'linux-pkg.zip'

# good packages
$v=Test-TcPackage $mac;Check ($v.Ok -and $v.Kind -eq 'exchange package' -and $v.Checked -eq 4 -and $v.Source.Os -eq 'macos' -and $v.Signed -eq 'not signed' -and $v.CustodyEntries -eq 4) 'the made-up macOS package verifies (4 files, custody sealed, unsigned said plainly)'
$vz=Test-TcPackage $lzip;Check ($vz.Ok -and $vz.Source.Os -eq 'linux' -and $vz.ManifestSha256 -eq (Test-TcPackage $lnx).ManifestSha256) 'the Linux package verifies the same as a folder and as a zip'
$cu=Read-TcCustody $mac;Check ($cu.Ok -and $cu.Count -eq 4 -and [string]$cu.Entries[3].Action -eq 'Package sealed') 'the package custody log uses the same hash chain as case folders'

# damaged folders: copy the good one, change one thing, expect the named problem
function Bad([string]$what,[scriptblock]$do,[string]$code){
    $d=Join-Path $w ('bad-'+[guid]::NewGuid().ToString('N').Substring(0,8));Copy-Item -LiteralPath $mac -Destination $d -Recurse
    & $do $d;$r=Test-TcPackage $d;Check ((-not $r.Ok) -and (Codes $r) -match $code) ($what+' is refused ('+(Codes $r)+')')
}
$f1='files/var/log/install.log'
Bad 'one changed byte' {param($d) $p=Join-Path $d $f1;$b=[IO.File]::ReadAllBytes($p);$b[0]=$b[0] -bxor 1;[IO.File]::WriteAllBytes($p,$b)} 'changed'
Bad 'a missing file' {param($d) Remove-Item -LiteralPath (Join-Path $d $f1)} 'missing'
Bad 'an extra file' {param($d) [IO.File]::WriteAllText((Join-Path $d 'files/planted.exe'),'MZ')} 'extra'
Bad 'an extra file beside the manifest' {param($d) [IO.File]::WriteAllText((Join-Path $d 'readme.txt'),'x')} 'extra'
Bad 'a manifest edited to match a changed file' {param($d) $p=Join-Path $d $f1;[IO.File]::AppendAllText($p,'x');$m=[IO.File]::ReadAllText((Join-Path $d 'manifest.json')) | ConvertFrom-Json;$e=@($m.Files | Where-Object {$_.Path -eq $f1})[0];$e.Size=(Get-Item $p).Length;$e.Sha256=(Get-FileHash $p -Algorithm SHA256).Hash.ToLowerInvariant();[IO.File]::WriteAllText((Join-Path $d 'manifest.json'),(ConvertTo-Json $m -Depth 8))} 'custody'
Bad 'a custody entry edited' {param($d) $p=Join-Path $d 'custody.jsonl';[IO.File]::WriteAllText($p,([IO.File]::ReadAllText($p)).Replace('tech1 (made up)','someone else'))} 'custody'
Bad 'a manifest that is not JSON' {param($d) [IO.File]::WriteAllText((Join-Path $d 'manifest.json'),'{not json')} 'bad-manifest'
Bad 'a manifest of another format' {param($d) $m=[IO.File]::ReadAllText((Join-Path $d 'manifest.json')) | ConvertFrom-Json;$m.Format='something else';[IO.File]::WriteAllText((Join-Path $d 'manifest.json'),(ConvertTo-Json $m -Depth 8))} 'bad-manifest'
Bad 'a listed path that climbs out (files/../..)' {param($d) $m=[IO.File]::ReadAllText((Join-Path $d 'manifest.json')) | ConvertFrom-Json;@($m.Files)[0].Path='files/../../outside.txt';[IO.File]::WriteAllText((Join-Path $d 'manifest.json'),(ConvertTo-Json $m -Depth 8))} 'unsafe-name'
Bad 'a listed absolute path' {param($d) $m=[IO.File]::ReadAllText((Join-Path $d 'manifest.json')) | ConvertFrom-Json;@($m.Files)[0].Path='C:/Windows/System32/config/SAM';[IO.File]::WriteAllText((Join-Path $d 'manifest.json'),(ConvertTo-Json $m -Depth 8))} 'unsafe-name'
Bad 'a forged signature' {param($d) [IO.File]::WriteAllText((Join-Path $d 'manifest.sig'),'{"Alg":"Ed25519","PublicKey":"'+[Convert]::ToBase64String((New-Object byte[] 32))+'","Signature":"'+[Convert]::ToBase64String((New-Object byte[] 64))+'"}')} 'signature'
Bad 'an oversized manifest' {param($d) $fs=[IO.File]::Create((Join-Path $d 'manifest.json'));$fs.SetLength(33MB);$fs.Dispose()} 'too-big'
if(-not $IsWindows){Bad 'a symbolic link' {param($d) [void](New-Item -ItemType SymbolicLink -Path (Join-Path $d 'files/passwd') -Target '/etc/passwd')} 'unsafe'}

# hostile zips
$bz=Join-Path $w 'badzips';[void](New-Item -ItemType Directory -Path $bz);& $env:TC_PYTHON (Join-Path $fx 'exchange/make_bad.py') $lnx $bz
foreach($t in @(@('traversal.zip','unsafe-name','a zip entry that climbs out'),@('absolute.zip','unsafe-name','an absolute zip entry'),@('caseclash.zip','name-clash','names that differ only by case'),@('bomb.zip','unsafe','a zip bomb'),@('symlink.zip','unsafe','a link stored in a zip'),@('device.zip','unsafe-name','a Windows device name (CON)'),@('stream.zip','unsafe-name','an alternate data stream name'),@('notazip.zip','not-package|unreadable','a damaged zip'))){
    $r=Test-TcPackage (Join-Path $bz $t[0]);Check ((-not $r.Ok) -and (Codes $r) -match $t[1]) ($t[2]+' is refused ('+(Codes $r)+')')
}
Check (-not (Test-Path -LiteralPath (Join-Path $w 'escaped.txt')) -and -not (Test-Path -LiteralPath (Join-Path ([IO.Path]::GetTempPath()) 'escaped.txt'))) 'checking hostile zips writes nothing anywhere'
$un=Join-Path $w 'unpacked';$u=Invoke-TcxTool @('unpack',(Join-Path $bz 'traversal.zip'),$un);Check ((-not $u.Ok) -and -not (Test-Path -LiteralPath $un)) 'a hostile zip is never unpacked'

# a 7.4 evidence pack
$ep=Join-Path $w 'evidence-pack';[void](New-Item -ItemType Directory -Path $ep);[IO.File]::WriteAllText((Join-Path $ep 'timeline.csv'),"a,b`n1,2`n");[void](Add-TcCustody $ep 'Evidence pack exported' 'test' '')
$sums=@(Get-ChildItem -LiteralPath $ep -File | Sort-Object Name | ForEach-Object {(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()+'  '+$_.Name});[IO.File]::WriteAllLines((Join-Path $ep 'SHA256SUMS.txt'),$sums)
$r=Test-TcPackage $ep;Check ($r.Ok -and $r.Kind -eq 'evidence pack' -and $r.Checked -eq 2 -and $r.CustodyEntries -eq 1) 'a 7.4 evidence pack verifies (SHA256SUMS and custody)'
[IO.File]::AppendAllText((Join-Path $ep 'timeline.csv'),'3,4');$r=Test-TcPackage $ep;Check ((-not $r.Ok) -and (Codes $r) -match 'changed') 'a changed evidence pack file is found'

# import into a case
[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters'}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-11-02';PeriodEnd='2026-11-05';TimeZone='Eastern Standard Time';AuthBy='Owner';AuthHow='Signed engagement letter';Scope='Office computers'}))
$ms=(Get-TcMatterDirs)[0].Name
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='WORKSTATION-01';Kind='Computer';Computer='WORKSTATION-01';Custodian='Sam Example';Owner='The client company';ConsentBasis='Custodian consented in writing'}))
$oc=Get-TcOpenCase;$cd=$oc.CaseObj.Path
$run=Join-Path $cd 'runs/20261125-1349_WORKSTATION-01';Copy-Item -LiteralPath (Join-Path $fx 'trace-run') -Destination $run -Recurse
$hv=Join-Path $run 'forensic-v5/raw-ntfs/Amcache.hve';if(-not (Test-Path -LiteralPath $hv)){& $env:TC_PYTHON (Join-Path $fx 'make_amcache.py') $hv}
function TreeHash([string]$d){return ((@(Get-ChildItem -LiteralPath $d -Recurse -File | Sort-Object FullName | ForEach-Object {$_.FullName.Substring($d.Length)+'='+(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash}) -join "`n"))}
$before=TreeHash $cd
[void](Get-TcCaseRuns $oc.CaseObj);[void](Get-UiCasesTree);[void](Test-TcPackage $mac);[void](Test-TcPackage $run)
Check ((TreeHash $cd) -eq $before) 'listing, reading and verifying leave an existing case byte-for-byte unchanged'

$im=Import-TcPackage $cd $mac
$dest=[string]$im.Folder;$cu=Read-TcCustody $cd;$ents=@($cu.Entries)
Check ($im.Imported -and (Split-Path $dest -Leaf) -eq '20261125-1900_Northwind-MBP_macos' -and (Test-TcPackage $dest).Ok) 'the macOS package is in the case runs folder and still verifies there'
Check (@(Get-ChildItem -LiteralPath $dest -Recurse -File | Where-Object {-not $_.IsReadOnly}).Count -eq 0) 'the imported copy is read-only'
$pv=@($ents | Where-Object {$_.Action -eq 'Package verified'});Check ($cu.Ok -and $pv.Count -eq 1 -and [string]$pv[0].Item -like ('*manifest SHA-256 '+$v.ManifestSha256) -and @($ents | Where-Object {$_.Action -eq 'Package imported'}).Count -eq 1) 'the case custody log anchors the manifest SHA-256 (outside the package)'
$k=@(Get-TcCaseRuns $oc.CaseObj | Where-Object {$_.Path -eq $dest});Check ($k.Count -eq 1 -and $k[0].Kind -eq 'Exchange package') 'the case lists it as an exchange package'
$again=$null;try{[void](Import-TcPackage $cd $mac)}catch{$again=$_.Exception.Message};Check ($again -like '*already in the case*') 'the same package cannot be added twice'
$runsBefore=@(Get-ChildItem -LiteralPath (Join-Path $cd 'runs') -Directory).Count
$e=$null;try{[void](Import-TcPackage $cd (Join-Path $bz 'traversal.zip'))}catch{$e=$_.Exception.Message}
Check ($e -like '*did not verify*Nothing was copied*' -and @(Get-ChildItem -LiteralPath (Join-Path $cd 'runs') -Directory).Count -eq $runsBefore) 'a hostile package is refused before anything is copied'
$iz=Import-TcPackage $cd $lzip;Check ($iz.Imported -and (Test-TcPackage $iz.Folder).Ok -and @(Get-ChildItem -LiteralPath (Join-Path $cd 'runs') -Filter '*.importing').Count -eq 0) 'the Linux package imports from its zip (verified, unpacked, verified again; no staging left)'

# the case lock
$lp=Get-TcCaseLockPath $cd
[IO.File]::WriteAllText($lp,'{"Computer":"OTHER-PC","User":"tech2","Pid":1,"What":"building the timeline","SinceUtc":"2026-11-29 10:00:00 UTC","Token":"x"}')
$e=$null;try{[void](Enter-TcCaseLock $cd 'test')}catch{$e=$_.Exception.Message};Check ($e -like '*being changed by tech2 on OTHER-PC (building the timeline*') 'a case held by another computer is not changed, and the message says by whom'
[IO.File]::WriteAllText($lp,'{"Computer":"'+$env:COMPUTERNAME+'","User":"me","Pid":999999,"What":"an import that crashed","SinceUtc":"x","Token":"y"}')
$l=Enter-TcCaseLock $cd 'test';$rel=@((Read-TcCustody $cd).Entries | Where-Object {$_.Action -eq 'Stale case lock released'})
Check ($null -ne $l -and $rel.Count -eq 1 -and [string]$rel[0].Reason -like '*has ended*') 'a lock left by a session that ended is released and logged'
Exit-TcCaseLock $cd $l;Check (-not (Test-Path -LiteralPath $lp)) 'the lock is removed when the change is done'

# a Windows run, packaged here and reviewed in another case: same timeline records
$out=Join-Path $w 'export';[void](New-Item -ItemType Directory -Path $out)
$x=Export-TcRunPackage $oc.CaseObj $run $out -Zip
Check ($x.Ok -and (Test-Path -LiteralPath ([string]$x.Zip)) -and (Test-TcPackage ([string]$x.Zip)).Ok -and @((Read-TcCustody $cd).Entries | Where-Object {$_.Action -eq 'Run exported as package'}).Count -eq 1) 'a case run exports as a verified package (zip) and the export is in the custody log'
$b1=(Invoke-UiTimelineBuild ([pscustomobject]@{Matter=$ms;Case=$oc.Case})).Json | ConvertFrom-Json;$p1=@(@($b1.Runs | Where-Object {[string]$_.Run -like '*WORKSTATION-01'})[0].Parts)
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='REVIEW-COPY';Kind='Computer';Computer='WORKSTATION-01';Custodian='Sam Example';Owner='The client company';ConsentBasis='Custodian consented in writing'}))
$oc2=Get-TcOpenCase;$i2=Import-TcPackage $oc2.CaseObj.Path ([string]$x.Zip)
$b2=(Invoke-UiTimelineBuild ([pscustomobject]@{Matter=$ms;Case=$oc2.Case})).Json | ConvertFrom-Json;$p2=@(@($b2.Runs)[0].Parts)
function PC($ps,[string]$n){$y=@($ps | Where-Object {$_.Part -like $n});if($y.Count){return [string]$y[0].Records};return 'none'}
Check ((PC $p2 'Files created, renamed*') -eq (PC $p1 'Files created, renamed*') -and (PC $p2 'Programs Windows recorded*') -eq (PC $p1 'Programs Windows recorded*') -and (PC $p2 'Programs Windows recorded*') -eq '4') ('the packaged run gives the same timeline records after the round trip (USN '+(PC $p2 'Files created, renamed*')+', Amcache '+(PC $p2 'Programs Windows recorded*')+')')

# the window commands (C2)
function Get-UiCasesJson {return [pscustomobject]@{Json=(ConvertTo-Json -InputObject (Get-UiCasesTree) -Depth 12 -Compress)}}
$wv=Invoke-UiExVerify ([pscustomobject]@{Path=(Join-Path $lnx 'manifest.json')})
Check ($wv.Result.Ok -and $wv.Name -eq 'linux-pkg' -and $wv.OpenCase -eq 'REVIEW-COPY') 'Verify evidence accepts a package chosen by its manifest.json and names the open case'
$ms3=(Get-TcMatterDirs)[0].Name
$wa=Invoke-UiExAdd ([pscustomobject]@{Path=([string]$x.Zip);Matter=$ms3;Case='WORKSTATION-01'})
Check ($wa.Message -like 'Package added to WORKSTATION-01*' -and $wa.Tree -match 'Exchange package') 'Add exchange package adds to the case shown (not only the open one) and returns the refreshed cases'
$e=$null;try{[void](Invoke-UiExAdd ([pscustomobject]@{Path=([string]$x.Zip);Matter=$ms3;Case='WORKSTATION-01'}))}catch{$e=$_.Exception.Message};Check ($e -like '*already in the case*') 'adding it again from the window is refused'
$t=(Get-UiCasesTree);$k=@(@($t.Matters)[0].Cases | Where-Object {$_.Name -eq 'WORKSTATION-01'})[0];$pk=@($k.Runs | Where-Object {$null -ne $_.Package -and [string]$_.Package.Os -eq 'macos'})
Check ($pk.Count -eq 1 -and $pk[0].Package.Device -eq 'Northwind-MBP' -and $pk[0].Package.Files -eq 4 -and $pk[0].Package.NotCollected -eq 2 -and $pk[0].Status -eq 'Verified at import') 'the case list shows each package with its source computer, files and what was not collected'
$o2=Join-Path $w 'export2';[void](New-Item -ItemType Directory -Path $o2)
$e=$null;try{[void](Invoke-UiExExport ([pscustomobject]@{Matter=$ms3;Case='WORKSTATION-01';Run=$mac;Out=$o2}))}catch{$e=$_.Exception.Message};Check ($e -like 'Only runs in this case*') 'export refuses a folder that is not a run of the case'
$wx=Invoke-UiExExport ([pscustomobject]@{Matter=$ms3;Case='WORKSTATION-01';Run=$run;Out=$o2;Zip=$false});Check ($wx.Files -gt 0 -and -not $wx.Zip -and (Test-TcPackage $wx.Package).Ok) 'Export as package writes a verified package (zip off)'
$sz=Invoke-UiExRunSize ([pscustomobject]@{Run=$run});Check ($sz.Files -eq $wx.Files) 'the export dialog counts the same files the package holds'
$sr=Invoke-UiExSaveReport ([pscustomobject]@{Path=(Join-Path $bz 'traversal.zip');Out=$o2});$txt=[IO.File]::ReadAllText($sr.Report)
Check ($txt -match 'NOT VERIFIED' -and $txt -match 'escaped.txt' -and $txt -match 'does not show who sealed it') 'Save report writes the plain-language check'
$bs=[IO.File]::ReadAllText((Join-Path $app 'UI-Bridge.ps1'))
Check (@('exVerify','exAdd','exExport','exRunSize','exSaveReport' | Where-Object {$bs -notmatch ([regex]::Escape($_)+'=\{param\(\$a\) Invoke-UiEx')}).Count -eq 0) 'the window can verify, add, export, size and save reports'
$ui=Join-Path $app 'ui';if(Test-Path -LiteralPath $ui){$aj=[IO.File]::ReadAllText((Join-Path $ui 'app.js'));$pj=[IO.File]::ReadAllText((Join-Path $ui 'proto.js'));$ix=[IO.File]::ReadAllText((Join-Path $ui 'index.html'))
  Check ($aj -match "call\('exAdd'" -and $aj -match "call\('exExport'" -and $pj -match "navItem\('Verify evidence', 'verify', 'verify'\)" -and $ix -match 'Add exchange package' -and $ix -match 'Adding to a case is not offered|exV.foot') 'Verify evidence is in the menu; Cases has Add exchange package and Export as package'}
  [void](Invoke-UiCaseClose)
}finally{
  if($null -ne $keep){[IO.File]::WriteAllText($cfgp,$keep)}else{Remove-Item -LiteralPath $cfgp -Force -ErrorAction SilentlyContinue}
  if($env:TC_KEEP){"kept: $env:RAR_DATA"}else{Get-ChildItem -LiteralPath $env:RAR_DATA -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {try{$_.IsReadOnly=$false}catch{}};Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue}
}
"$fail failure(s)";if($fail){exit 1}
