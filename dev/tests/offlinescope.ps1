$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
# Standard offline collection, using harmless placeholder files only. No registry
# parsing, raw device, external provider, certificate or signing operation.
$app=(Resolve-Path $args[0]).Path
$work=Join-Path ([IO.Path]::GetTempPath()) ('tc-offscope-'+[guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $work)
$fail=0
function Check([bool]$ok,[string]$what){if($ok){"ok   $what"}else{"FAIL $what";$script:fail++}}
function Put([string]$rel,[string]$value='Synthetic harmless file'){$p=Join-Path $vol $rel;[void](New-Item -ItemType Directory -Force -Path (Split-Path $p -Parent));[IO.File]::WriteAllText($p,$value);return $p}
function Sha([string]$p){return (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash}
function Snapshot([string]$root){$h=@{};foreach($f in @(Get-ChildItem -LiteralPath $root -Recurse -File)){$h[$f.FullName.Substring($root.Length)]=Sha $f.FullName};return $h}
function Read-TcHcJson {param([string]$Path) if(Test-Path -LiteralPath $Path){return (Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json)};return $null}
function Get-TcHcP {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N]){return $O.$N};return $D}
function Get-HcProp {param($O,[string]$N,$D=$null) return (Get-TcHcP $O $N $D)}
function Write-HcLog {param([string]$Text) [IO.File]::AppendAllText($script:Hc.Log,$Text+"`n")}
function Set-HcProgress {param([double]$Percent,[string]$Text) [IO.File]::WriteAllText($script:Hc.Progress,(ConvertTo-Json ([pscustomobject]@{Percent=$Percent;Text=$Text;Done=$false;Error=''})))}
function Test-TcHcPidAlive {param([int]$Id) return $false}
$oldComputer=$env:COMPUTERNAME;$env:COMPUTERNAME='NORTHWIND-SCOPE-TEST'
try{
 . (Join-Path $app 'V7-Offline.ps1')
 . (Join-Path $app 'V74-OfflineUi.ps1')
 $vol=Join-Path $work 'source';[void](New-Item -ItemType Directory -Path (Join-Path $vol 'Users') -Force)
 $ordinary=@()
 foreach($h in @('SYSTEM','SOFTWARE','DEFAULT')){foreach($tail in @('','.LOG1','.LOG2')){$ordinary+=Put ('Windows/System32/config/'+$h+$tail)}}
 $ordinary+=Put 'Windows/System32/winevt/Logs/Security.evtx'
 $ordinary+=Put 'Windows/System32/winevt/Logs/System.evtx'
 $ordinary+=Put 'Windows/Prefetch/EXAMPLE.EXE-123.pf'
 $ordinary+=Put 'Windows/INF/setupapi.dev.log'
 $ordinary+=Put 'Users/SamExample/NTUSER.DAT'
 $ordinary+=Put 'Users/SamExample/ntuser.dat.LOG1'
 $ordinary+=Put 'Users/SamExample/AppData/Local/Microsoft/Windows/UsrClass.dat'
 $ordinary+=Put 'Users/SamExample/AppData/Local/Microsoft/Windows/UsrClass.dat.LOG2'
 $restricted=@()
 foreach($h in @('SAM','SECURITY')){foreach($tail in @('','.LOG1','.LOG2','.LOG','.sav','{11111111-1111-1111-1111-111111111111}.TM.blf')){$restricted+=Put ('Windows/System32/config/'+$h+$tail) ('RESTRICTED-CANARY-'+$h+$tail)}}
 $restricted+=Put 'Windows/System32/config/RegBack/SAM'
 $restricted+=Put 'Windows/System32/config/RegBack/SECURITY.LOG1'
 $lower=Put 'Windows/System32/config/sam.log2'
 $browser=Put 'Users/SamExample/AppData/Local/Google/Chrome/User Data/Default/History'
 $autofill=@();foreach($tail in @('','-journal','-wal','-shm')){$autofill+=Put ('Users/SamExample/AppData/Local/Google/Chrome/User Data/Default/Web Data'+$tail) 'RESTRICTED-AUTOFILL-CANARY'}
 $update=Put 'Windows/SoftwareDistribution/DataStore/DataStore.edb'
 $before=Snapshot $vol
 $selected=@(Get-OffSources $vol $false $false);$paths=@($selected | ForEach-Object {$_.Path})
 Check (@($paths | Where-Object {$_ -in $restricted -or $_ -eq $lower}).Count -eq 0) 'standard selection excludes SAM and SECURITY hives and their logs'
 Check (@($ordinary | Where-Object {$paths -notcontains $_}).Count -eq 0) 'SYSTEM, SOFTWARE, DEFAULT, user hives, event logs and ordinary evidence remain selected'
 Check ($paths -notcontains $browser -and $paths -notcontains $update) 'browser and update-database options stay off when not selected'
 $optional=@(Get-OffSources $vol $true $true | ForEach-Object {$_.Path})
 Check ($optional -contains $browser -and $optional -contains $update) 'existing browser-history and update-database options still work'
 Check (@($optional | Where-Object {$autofill -contains $_}).Count -eq 0) 'browser-history selection excludes the Web Data autofill database and supporting files'
 Check (@($optional | Where-Object {$_ -in $restricted -or $_ -eq $lower}).Count -eq 0) 'existing options cannot opt into restricted registry acquisition'
 $out=Join-Path $work 'copy';[void](New-Item -ItemType Directory -Path $out)
 $man=@(Invoke-OffCollect ($vol+[IO.Path]::DirectorySeparatorChar) $out $false $false)
 $saved=@(Get-ChildItem -LiteralPath (Join-Path $out 'evidence') -Recurse -File)
 $leaked=@($restricted)+@($lower) | Where-Object {Test-Path -LiteralPath (Join-Path (Join-Path $out 'evidence') $_.Substring($vol.Length).TrimStart([char]92,[char]47))}
 Check (@($leaked).Count -eq 0) 'actual standard copy writes no restricted hive or supporting file'
 Check (Test-Path -LiteralPath (Join-Path $out 'evidence/Windows/System32/winevt/Logs/Security.evtx')) 'Security.evtx event logs remain ordinary evidence, distinct from the SECURITY hive'
 Check ($man.Count -eq $ordinary.Count -and @($man | Where-Object {$_.CopyVerified -ne 'yes'}).Count -eq 0) 'all expected ordinary fixture files are copied and verified'
 $allHashes=$true;foreach($row in $man){if((Sha $row.Copy) -ne (Sha $row.Source) -or $row.SHA256 -ne (Sha $row.Source)){$allHashes=$false}}
 Check $allHashes 'independent source/copy SHA-256 matches every manifest row'
 $manifest=@(Import-Csv -LiteralPath (Join-Path $out 'evidence-manifest.csv'))
 Check ($manifest.Count -eq $man.Count -and @($manifest | Where-Object {$_.CopyVerified -ne 'yes'}).Count -eq 0) 'saved manifest agrees with actual copied files'
 $bypass=New-Object 'System.Collections.Generic.List[object]';$blocked=$true
 foreach($source in @($restricted)+@($lower)+@($autofill)){$dest=Join-Path $work ('blocked-'+[guid]::NewGuid().ToString('N'));$ok=Copy-OffFile $source $dest $bypass 'Registry';if($ok -or (Test-Path -LiteralPath $dest)){$blocked=$false}}
 Check $blocked 'direct copy guard refuses restricted paths, backups, case variants and supporting files'
 Check ($bypass.Count -eq $restricted.Count+1+$autofill.Count -and @($bypass | Where-Object {$_.CopyVerified -notlike 'Not copied: excluded by standard offline scope*'}).Count -eq 0) 'refused copies explicitly say excluded by scope, without reading contents'
 $aliases=New-Object 'System.Collections.Generic.List[object]';$dest=Join-Path $work 'alias-copy'
 $alias=Join-Path $vol 'Windows/System32/config/../config/SAM'
 Check (-not (Copy-OffFile $alias $dest $aliases 'Registry') -and -not (Test-Path -LiteralPath $dest)) 'dot segments cannot bypass the direct-copy scope guard'
 $missing=Join-Path $vol 'Windows/System32/config/SAM.nonexistent'
 Check (-not (Copy-OffFile $missing $dest $aliases 'Registry') -and $aliases[$aliases.Count-1].CopyVerified -like 'Not copied: excluded by standard offline scope*') 'excluded paths are refused before a source file is opened'
 Check (@($bypass | Where-Object {$_.SHA256 -or $_.Bytes -ne 0 -or $_.Copy}).Count -eq 0) 'restricted copy refusals contain no content hash, bytes or saved copy'
 $withBrowser=Join-Path $work 'with-browser';[void](New-Item -ItemType Directory -Path $withBrowser)
 $browserMan=@(Invoke-OffCollect ($vol+[IO.Path]::DirectorySeparatorChar) $withBrowser $true $false)
 Check ($browserMan.Count -eq $ordinary.Count+1 -and (Test-Path -LiteralPath (Join-Path $withBrowser 'evidence/Users/SamExample/AppData/Local/Google/Chrome/User Data/Default/History')) -and -not (Test-Path -LiteralPath (Join-Path $withBrowser 'evidence/Users/SamExample/AppData/Local/Google/Chrome/User Data/Default/Web Data'))) 'actual browser-history copy retains history while omitting saved form data'
 # Full existing worker orchestration: no health registry load or deleted-file/raw-device scan.
 $run=Join-Path $work 'worker';[void](New-Item -ItemType Directory -Path $run)
 $request=[pscustomobject]@{WindowsVolume=$vol;OutputDirectory=$run;Collect=$true;Health=$false;FindDeleted=$false;Browsers=$false;UpdateDb=$false;WasUnlocked=$false;CaseNumber='NORTHWIND-SCOPE';Examiner='Sam Example'}
 $req=Join-Path $run 'request.json';[IO.File]::WriteAllText($req,(ConvertTo-Json $request))
 Invoke-OfflineRun -RequestPath $req -Root $app
 $progress=Get-Content -Raw (Join-Path $run 'progress.json') | ConvertFrom-Json
 Check ($progress.Done -and -not $progress.Error -and $progress.Percent -eq 100) 'existing worker completes a standard synthetic examination'
 $coc=[IO.File]::ReadAllText((Join-Path $run 'Chain-of-Custody.txt'));$log=[IO.File]::ReadAllText((Join-Path $run 'run-log.txt'))
 Check ($coc -match 'Collection scope:.*SAM and SECURITY' -and $log -match 'SAM and SECURITY') 'custody text and run log disclose the standard exclusions'
 $res=Get-TcOffResultModel $run;$row=@($res.Rows | Where-Object {$_.K -eq 'Collection scope'})
 Check ($row.Count -eq 1 -and $row[0].V -match 'SAM and SECURITY' -and $row[0].V -match 'not available') 'existing result rows explain restricted acquisition is unavailable'
 $runFiles=@(Get-ChildItem -LiteralPath (Join-Path $run 'evidence') -Recurse -File)
 $workerLeak=@($restricted)+@($lower) | Where-Object {Test-Path -LiteralPath (Join-Path (Join-Path $run 'evidence') $_.Substring($vol.Length).TrimStart([char]92,[char]47))}
 Check ($runFiles.Count -eq $ordinary.Count -and @($workerLeak).Count -eq 0) 'worker cannot reintroduce restricted files through its ordinary options'
 # Do not make a scope claim about historical runs made before this correction.
 $legacy=Join-Path $work 'legacy';[void](New-Item -ItemType Directory -Path $legacy)
 [IO.File]::WriteAllText((Join-Path $legacy 'request.json'),'{"WindowsVolume":"D:\\","Collect":false,"Health":false,"FindDeleted":false}')
 [IO.File]::WriteAllText((Join-Path $legacy 'progress.json'),'{"Done":true,"Error":""}')
 [IO.File]::WriteAllText((Join-Path $legacy 'Chain-of-Custody.txt'),'CHAIN OF CUSTODY - historical run')
 $old=Get-TcOffResultModel $legacy
 Check (@($old.Rows | Where-Object {$_.K -eq 'Collection scope'}).Count -eq 0) 'historical runs are not relabeled as using the new scope'
 $after=Snapshot $vol;$unchanged=$before.Count -eq $after.Count;foreach($key in $before.Keys){if(-not $after.ContainsKey($key) -or $after[$key] -ne $before[$key]){$unchanged=$false}}
 Check $unchanged 'every synthetic source file remains byte-for-byte unchanged'
}finally{
 $env:COMPUTERNAME=$oldComputer
 if($env:TC_KEEP){"kept: $work"}else{Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue}
}
"$fail failure(s)";if($fail){exit 1}
