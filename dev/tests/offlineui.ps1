$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# Offline examination in the main window, on made-up drives (folders standing in for D:, F: and the tool drive). Args: app folder, fixtures\northwind folder.
$app=$(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tcoff-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
$env:RAR_ROOT=$app
if(-not $env:COMPUTERNAME){$env:COMPUTERNAME='WORKSTATION-01'}
. (Join-Path $app 'V72-Diag.ps1');$null=Start-RarLog 'OfflineUiTest'
. (Join-Path $app 'V74-HealthUi.ps1');. (Join-Path $app 'V74-OfflineUi.ps1')
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
# stand-in drives
$vol=Join-Path $env:RAR_DATA 'vol';$D=Join-Path $vol 'D';$F=Join-Path $vol 'F';$E=Join-Path $vol 'E'
foreach($x in $D,$F,$E){[void](New-Item -ItemType Directory -Force -Path $x)}
[void](New-Item -ItemType Directory -Force -Path (Join-Path $D 'Windows\System32\config'));[IO.File]::WriteAllText((Join-Path $D 'Windows\System32\config\SOFTWARE'),'hive')
[IO.File]::WriteAllText((Join-Path $E 'RAR-TOOLKIT.tag'),'tool')
$script:locked=$true
function Get-TcOffVolumes {return @([pscustomobject]@{Letter='D:';Root=$D;Label='OS';SizeGB=476;FileSystem='NTFS';BitLocker=$(if($script:locked){'LOCKED'}else{'On'})},[pscustomobject]@{Letter='F:';Root=$F;Label='Data';SizeGB=931;FileSystem='NTFS';BitLocker='Off'},[pscustomobject]@{Letter='E:';Root=$E;Label='IT-TOOLKIT';SizeGB=238;FileSystem='exFAT';BitLocker='Off'})}
$KEY='111111-222222-333333-444444-555555-666666-777777-888888';$PW='Northwind-Sample-Pass'
$script:cim=@()
function Invoke-TcOffUnlockCim {param([string]$Letter,[bool]$ByKey,[string]$Secret) $script:cim+=,@($Letter,$ByKey,$Secret);if($Secret -eq $KEY){$script:locked=$false;return 0};if($Secret -eq 'throw-me-12345678'){throw ('Access denied for '+$Secret)};return 2150694951}
$script:started=@();$script:procs=New-Object 'System.Collections.Generic.List[object]'
function global:Start-UiWorker {param([string]$Script,[string[]]$Arguments=@()) $script:started+=,@($Script,$Arguments);$psi=New-Object System.Diagnostics.ProcessStartInfo;$psi.FileName='sleep';$psi.Arguments='120';$psi.UseShellExecute=$false;$pr=[System.Diagnostics.Process]::Start($psi);$script:procs.Add($pr);return $pr}
$rep=Join-Path $env:RAR_DATA 'Reports';$errs=@()
try{
$s0=Get-UiOfflineSetup;$dr=@($s0.Drives)
Check ($dr.Count -eq 3 -and $dr[0].Locked -and -not $dr[0].Windows -and $dr[1].Windows -eq '' -and $dr[2].Tool -and -not $s0.InPE -and $s0.Running -eq '' -and $null -eq $s0.Last) 'drives: D: locked, F: no Windows, E: the tool drive'
Check ($dr[0].Sub -like '476 GB*NTFS*BitLocker' -and $dr[2].Sub -like '*this tool') ('each drive says its size, file system and BitLocker ('+$dr[0].Sub+')')
# refused starts
$bad=@(@{Letter='Q:'},@{Letter='E:'},@{Letter='D:'},@{Letter='F:'})
$want=@('Select a drive first.','That is the tool drive. Pick the computer''s own Windows drive.','No Windows installation found on D:. Unlock it if it is BitLocker-protected, or pick another drive.','No Windows installation found on F:. Unlock it if it is BitLocker-protected, or pick another drive.')
$got=@();foreach($b in $bad){try{[void](Invoke-UiOfflineStart ([pscustomobject]$b));$got+='(started)'}catch{$got+=$_.Exception.Message}}
Check (($got -join '|') -eq ($want -join '|')) ('the wrong drive is refused with what to do: '+($got -join ' / '))
# unlock: wrong input, wrong key, a Windows error that repeats the secret, then the right key
$u=@(@{Letter='D:';ByKey=$true;Secret=''},@{Letter='D:';ByKey=$true;Secret='1234-5678'},@{Letter='D:';ByKey=$false;Secret='short'},@{Letter='D:';ByKey=$true;Secret='999999-222222-333333-444444-555555-666666-777777-888888'},@{Letter='D:';ByKey=$false;Secret='throw-me-12345678'})
$uw=@('Type the 48-digit recovery key.','A recovery key has 48 digits; this has 8.','A BitLocker password has at least 8 characters.','Not unlocked (code 0x80310027). Check the key or password and try again.','Windows could not unlock the drive.')
$got=@();foreach($x in $u){try{[void](Invoke-UiOfflineUnlock ([pscustomobject]$x));$got+='(unlocked)'}catch{$got+=$_.Exception.Message;$errs+=$_.Exception.Message}}
Check (($got -join '|') -eq ($uw -join '|')) ('a wrong key or password is refused, and Windows'' own error never repeats it: '+($got -join ' / '))
Check ($script:cim.Count -eq 2) 'only well-formed keys and passwords reach Windows'
$a=[pscustomobject]@{Letter='d:';ByKey=$true;Secret=($KEY -replace '-',' ')}
$r=Invoke-UiOfflineUnlock $a
Check ($r.Letter -eq 'D:' -and $r.Message -eq 'D: is unlocked. The key was not saved or logged.' -and @($script:cim)[-1][2] -eq $KEY -and @($script:cim)[-1][1]) 'the recovery key is passed to Windows in its 6-digit groups, whatever spacing was typed'
Check ($null -eq $a.Secret -and -not ((ConvertTo-Json $r -Depth 5) -match '111111')) 'the key is cleared from the request and never returned'
$d0=@($r.Drives)[0];Check ($d0.Unlocked -and $d0.Windows -like 'Windows found, last changed *' -and $d0.Sub -like '*BitLocker*') 'once unlocked, Windows is found on D:'
# start
$st=Invoke-UiOfflineStart ([pscustomobject]@{Letter='D:';Evidence=$true;Browsers=$true;UpdateDb=$true;Deleted=$true;Health=$true;Days=30;CaseNumber=' NW-2026-14 ';Examiner='Example Tech'})
$od=Join-Path $rep $st.Run;$rq=[IO.File]::ReadAllText((Join-Path $od 'request.json')) | ConvertFrom-Json
Check ($st.Run -like 'Offline_D_*' -and $rq.WindowsVolume -eq 'D:\' -and $rq.Collect -and $rq.Browsers -and $rq.UpdateDb -and $rq.FindDeleted -and $rq.Health -and $rq.WasUnlocked -and $rq.CaseNumber -eq 'NW-2026-14' -and (@($rq.Areas) -join ',') -eq 'Security,Updates,Performance,Hardware' -and $rq.OutputDirectory -eq $od) 'start writes the request the offline worker reads, and records that the drive was unlocked'
$s1=[datetime]::ParseExact($rq.Start,'yyyy-MM-dd HH:mm',$null);Check ([int]((Get-Date).Date-$s1).TotalDays -eq 30) 'the look-back period starts 30 days ago'
Check ($script:started[0][0] -eq 'PE-Run.ps1' -and ($script:started[0][1] -join ' ') -eq ('-RequestPath '+(Join-Path $od 'request.json'))) 'the same worker as the classic window (PE-Run.ps1) runs, given only the request'
$err='';try{[void](Invoke-UiOfflineStart ([pscustomobject]@{Letter='D:'}))}catch{$err=$_.Exception.Message};Check ($err -like 'An offline examination is already running*') 'only one examination at a time'
$err='';try{[void](Invoke-UiOfflineStart ([pscustomobject]@{Letter='D:';Evidence=$false;Health=$false;Deleted=$false}))}catch{$err=$_.Exception.Message};Check ($err -eq 'Tick at least one thing to do.') 'at least one thing to do'
Check ((Get-UiOfflineSetup).Running -eq $st.Run) 'a running examination is picked up again when the screen opens'
[IO.File]::WriteAllText((Join-Path $od 'progress.json'),'{"Percent":40,"Text":"Searching the examined disk for files deleted in the period (read-only)","Done":false,"Report":"","Error":""}')
$w=[IO.File]::ReadAllText((Join-Path $od 'worker.json')) | ConvertFrom-Json;$w.Started=(Get-Date).AddMinutes(-4).ToString('yyyy-MM-dd HH:mm:ss');[IO.File]::WriteAllText((Join-Path $od 'worker.json'),(ConvertTo-Json $w))
$x=Get-UiOfflineStatus ([pscustomobject]@{Run=$st.Run})
Check ($x.State -eq 'running' -and $x.Percent -eq 40 -and $x.Text -like 'Searching*' -and $x.Letter -eq 'D:' -and $x.Left -like 'about * left') ('progress with the current step and time left ('+$x.Left+')')
[void](Invoke-UiOfflineStop ([pscustomobject]@{Run=$st.Run}));$x=Get-UiOfflineStatus ([pscustomobject]@{Run=$st.Run})
Check ($x.State -eq 'stopped' -and $x.Error -like 'Stopped by * The examined drive was only read*' -and $x.Text -like 'Searching*' -and -not (Test-TcHcPidAlive ([int]$w.Pid))) 'stop ends the worker, keeps the last step and says the drive was only read'
$err='';try{[void](Get-UiOfflineStatus ([pscustomobject]@{Run='..\Usage_x'}))}catch{$err=$_.Exception.Message};Check ($err -eq 'Not an offline examination.') 'only offline examination folders in Reports can be read'
# finished results (made up, in the layout the worker writes)
$fd=Join-Path $rep 'Offline_D_20261123_214800';[void](New-Item -ItemType Directory -Force -Path (Join-Path $fd 'deleted-files\recovered'))
[IO.File]::WriteAllText((Join-Path $fd 'request.json'),(ConvertTo-Json ([pscustomobject]@{WindowsVolume='D:\';Collect=$true;Health=$true;FindDeleted=$true})))
[IO.File]::WriteAllText((Join-Path $fd 'progress.json'),'{"Percent":100,"Text":"Finished","Done":true,"Report":"","Error":""}')
@([pscustomobject]@{Category='Event logs';Source='D:\Windows\System32\winevt\Logs\System.evtx';Bytes=2097152;CopyVerified='yes'},[pscustomobject]@{Category='Registry';Source='D:\Windows\System32\config\SAM';Bytes=1048576;CopyVerified='yes'},[pscustomobject]@{Category='Browsers';Source='D:\Users\sam\History';Bytes=0;CopyVerified='Not copied: in use'}) | Export-Csv -LiteralPath (Join-Path $fd 'evidence-manifest.csv') -NoTypeInformation
@([pscustomobject]@{Severity='High';Title='Microsoft Defender real-time protection was turned off'},[pscustomobject]@{Severity='Critical';Title='Malware was found'},[pscustomobject]@{Severity='Low';Title='Old drivers'}) | Export-Csv -LiteralPath (Join-Path $fd 'findings.csv') -NoTypeInformation
@([pscustomobject]@{Name='invoice.pdf'},[pscustomobject]@{Name='setup.exe'}) | Export-Csv -LiteralPath (Join-Path $fd 'deleted-files\deleted-files.csv') -NoTypeInformation
[IO.File]::WriteAllText((Join-Path $fd 'deleted-files\recovered\setup.exe'),'x');[IO.File]::WriteAllText((Join-Path $fd 'Health-Check_WORKSTATION-01.html'),'<html></html>');[IO.File]::WriteAllText((Join-Path $fd 'Chain-of-Custody.txt'),'CHAIN OF CUSTODY');[IO.File]::WriteAllText((Join-Path $fd 'run-log.txt'),'log')
$res=Get-UiOfflineResult ([pscustomobject]@{Run='Offline_D_20261123_214800'});$rw=@($res.Rows);$v=@{};foreach($y in $rw){$v[$y.K]=$y.V}
Check ($res.State -eq 'done' -and $rw[0].K -eq 'Saved on the tool USB' -and $v['Evidence copy'] -eq '2 files copied and verified (SHA-256 before and after), 3 MB; 1 could not be copied (see evidence-manifest.csv)') ('evidence copy: '+$v['Evidence copy'])
Check ($v['Health check'] -eq '1 act now, 1 fix soon, 1 worth a look' -and @($res.Findings).Count -eq 2 -and @($res.Findings)[0].P -eq 'Act now' -and @($res.Findings)[0].Title -eq 'Malware was found') 'health check counts and the most important findings first'
Check ($v['Deleted files'] -eq '2 deleted in the period, 1 recovered (deleted-files.csv)' -and $v['Chain of custody'] -eq 'Chain-of-Custody.txt' -and $res.Html -like '*Health-Check_WORKSTATION-01.html' -and $res.Folder -eq $fd) 'deleted files, chain of custody and the report to open'
$sr=Get-UiOfflineResult ([pscustomobject]@{Run=$st.Run});Check ($sr.State -eq 'stopped' -and $sr.Error -like 'Stopped by*' -and @($sr.Rows | Where-Object {$_.K -eq 'Evidence copy'})[0].V -like 'Not finished*') 'a stopped examination shows what is missing'
# the key and password are nowhere on the drive or in the log
$hits=@();foreach($f in @(Get-ChildItem -LiteralPath $env:RAR_DATA -Recurse -File)){$t=[IO.File]::ReadAllText($f.FullName);if($t.Contains('111111') -or $t.Contains('999999') -or $t.Contains('throw-me') -or $t.Contains($PW)){$hits+=$f.Name}}
$logs=@(Get-ChildItem -LiteralPath (Join-Path $rep '_logs') -File -Recurse -ErrorAction SilentlyContinue).Count
Check ($hits.Count -eq 0 -and $logs -ge 1 -and -not (($errs -join ' ') -match '111111|999999|throw-me')) ('no key or password in any file the tool wrote ('+$logs+' log file(s) searched) or in any error message')
$src=[IO.File]::ReadAllText((Join-Path $app 'UI-Bridge.ps1'));Check ($src -match "offUnlock=\{param\(\`$a\) Invoke-UiOfflineUnlock \`$a\}" -and $src -notmatch 'Write-RarLog[^\r\n]*ArgsJson') 'the window''s commands are not logged with their arguments'
}finally{
  foreach($p in $script:procs){try{if(-not $p.HasExited){$p.Kill()}}catch{}}
  if($env:TC_KEEP){"kept: $env:RAR_DATA"}else{Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue}
}
"$fail failure(s)";if($fail){exit 1}
