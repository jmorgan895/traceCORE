# traceCORE 7.4 - Offline examination in the main window.
#
# The examination itself is unchanged: PE-Run.ps1 runs Invoke-OfflineRun (V7-Offline.ps1) in a hidden worker and
# writes Reports\Offline_<drive>_<time>\ (request.json, progress.json, run-log.txt, evidence\ with
# evidence-manifest.csv, deleted-files\, the offline health check and Chain-of-Custody.txt). This file lists the
# drives, unlocks BitLocker, starts and stops that worker and reads what it writes, for the screen.
# PE-Start.ps1 stays as the window used when the computer is booted from the tool USB (Windows PE has no WebView2).
#
# BitLocker keys and passwords: passed straight to Windows' unlock call and dropped. They are never put in a
# request, progress or log file, never logged, never returned and never part of an error message.
# Needs V74-HealthUi.ps1 (shared helpers).

$script:TcOffUnlocked=@{}

function Get-TcOffDir {
    param([string]$Run)
    if(-not $Run -or $Run -match '[\\/]|\.\.' -or $Run -notlike 'Offline_*'){throw 'Not an offline examination.'}
    $d=Join-Path (Get-TcHcReports) $Run
    if(-not (Test-Path -LiteralPath (Join-Path $d 'request.json'))){throw ('Offline examination not found: '+$Run)}
    return $d
}
function Get-TcOffVolumes {
    # The drives of this computer: Letter (D:), Root (D:\), Label, SizeGB, FileSystem, BitLocker (Off, LOCKED, On, Unlocked). Windows only.
    if($env:OS -ne 'Windows_NT'){return @()}
    $enc=@{}
    try{foreach($v in @(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction Stop)){
        $st='Off';$ls=$null;try{$ls=(Invoke-CimMethod -InputObject $v -MethodName GetLockStatus).LockStatus}catch{}
        if($ls -eq 1){$st='LOCKED'}elseif($v.ProtectionStatus -eq 1){$st='On'};$enc[[string]$v.DriveLetter]=$st}}catch{}
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($d in @(Get-CimInstance Win32_LogicalDisk -ErrorAction SilentlyContinue | Where-Object {$_.DriveType -in 2,3})){
        $l=[string]$d.DeviceID;if($l -eq 'X:' -and $env:SystemDrive -eq 'X:'){continue}
        $out.Add([pscustomobject]@{Letter=$l;Root=($l+'\');Label=[string]$d.VolumeName;SizeGB=$(if($d.Size){[int][Math]::Round($d.Size/1GB)}else{0});FileSystem=[string]$d.FileSystem;BitLocker=$(if($enc.ContainsKey($l)){$enc[$l]}else{'Off'})})}
    foreach($k in $enc.Keys){if($enc[$k] -eq 'LOCKED' -and -not @($out | Where-Object {$_.Letter -eq $k}).Count){$out.Add([pscustomobject]@{Letter=$k;Root=($k+'\');Label='';SizeGB=0;FileSystem='';BitLocker='LOCKED'})}}
    return $out.ToArray()
}
function Invoke-TcOffUnlockCim {
    # Windows' own unlock call. Returns its code (0 = unlocked).
    param([string]$Letter,[bool]$ByKey,[string]$Secret)
    $v=@(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter ("DriveLetter='"+$Letter+"'") -ErrorAction Stop)
    if(-not $v.Count){throw 'This drive is not a BitLocker drive.'}
    $r=$(if($ByKey){Invoke-CimMethod -InputObject $v[0] -MethodName UnlockWithNumericalPassword -Arguments @{NumericalPassword=$Secret}}else{Invoke-CimMethod -InputObject $v[0] -MethodName UnlockWithPassphrase -Arguments @{Passphrase=$Secret}})
    return [uint32]$r.ReturnValue
}
function Get-TcOffDrives {
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($v in @(Get-TcOffVolumes)){
        $root=[string]$v.Root;$tool=Test-Path -LiteralPath (Join-Path $root 'RAR-TOOLKIT.tag')
        $win='';$sw=Join-Path $root 'Windows\System32\config\SOFTWARE'
        if([string]$v.BitLocker -ne 'LOCKED' -and (Test-Path -LiteralPath $sw)){$win='Windows found, last changed '+(Get-Item -LiteralPath $sw -Force).LastWriteTime.ToString('MMM d, yyyy',[Globalization.CultureInfo]::InvariantCulture)}
        $bl=[string]$v.BitLocker;if($bl -ne 'LOCKED' -and $script:TcOffUnlocked.ContainsKey([string]$v.Letter)){$bl='Unlocked'}
        $sub=@();if([int]$v.SizeGB){$sub+=([string]$v.SizeGB+' GB')};if($v.FileSystem){$sub+=[string]$v.FileSystem};if($bl -ne 'Off'){$sub+='BitLocker'};if($tool){$sub+='this tool'}
        $out.Add([pscustomobject]@{Id=([string]$v.Letter).TrimEnd(':');Letter=[string]$v.Letter;Name=$(if($v.Label){[string]$v.Label}else{'Local disk'});Sub=($sub -join (' '+[char]0x00B7+' '));BitLocker=$bl;Locked=($bl -eq 'LOCKED');Unlocked=($bl -eq 'Unlocked');Windows=$win;Tool=[bool]$tool})}
    return $out.ToArray()
}
function Get-TcOffRuns {
    $rep=Get-TcHcReports;if(-not (Test-Path -LiteralPath $rep)){return @()}
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($d in @(Get-ChildItem -LiteralPath $rep -Directory -Filter 'Offline_*' -ErrorAction SilentlyContinue | Sort-Object CreationTime,Name -Descending)){
        if(-not (Test-Path -LiteralPath (Join-Path $d.FullName 'request.json'))){continue}
        $out.Add([pscustomobject]@{Run=$d.Name;State=(Get-TcOffState $d.FullName);When=$d.CreationTime.ToString('MMM d',[Globalization.CultureInfo]::InvariantCulture)})}
    return $out.ToArray()
}
function Get-TcOffState {
    param([string]$Dir)
    $pr=Read-TcHcJson (Join-Path $Dir 'progress.json');$w=Read-TcHcJson (Join-Path $Dir 'worker.json');$alive=Test-TcHcPidAlive ([int](Get-TcHcP $w 'Pid' 0))
    if($null -ne $pr -and [bool](Get-TcHcP $pr 'Done' $false)){if([string](Get-TcHcP $pr 'Error' '')){return 'stopped'};return 'done'}
    if($null -ne $w -and -not $alive){return 'failed'}
    return 'running'
}
function Get-UiOfflineSetup {
    $runs=@(Get-TcOffRuns);$run=@($runs | Where-Object {$_.State -eq 'running'} | Select-Object -First 1);$last=@($runs | Where-Object {$_.State -ne 'running'} | Select-Object -First 1)
    return [pscustomobject]@{InPE=($env:SystemDrive -eq 'X:');Drives=@(Get-TcOffDrives);Running=$(if($run.Count){$run[0].Run}else{''});Last=$(if($last.Count){[pscustomobject]@{Run=$last[0].Run;State=$last[0].State;When=$last[0].When}}else{$null})}
}
function Invoke-UiOfflineUnlock {
    # A: Letter (D:), ByKey (true: 48-digit recovery key; false: BitLocker password), Secret. The secret goes to Windows and is dropped.
    param($A)
    $l=([string](Get-TcHcP $A 'Letter' '')).Trim().ToUpperInvariant();if($l -notmatch '^[A-Z]:$'){throw 'Choose a drive first.'}
    $byKey=[bool](Get-TcHcP $A 'ByKey' $true);$sec=[string](Get-TcHcP $A 'Secret' '')
    if($A -and $A.PSObject.Properties['Secret']){$A.Secret=$null}
    try{
        if($byKey){$dg=$sec -replace '[^0-9]','';if(-not $dg){throw 'Type the 48-digit recovery key.'};if($dg.Length -ne 48){throw ('A recovery key has 48 digits; this has '+$dg.Length+'.')};$sec=($dg -replace '(\d{6})(?=\d)','$1-');$dg=$null}
        else{if(-not $sec){throw 'Type the BitLocker password.'};if($sec.Length -lt 8){throw 'A BitLocker password has at least 8 characters.'}}
        $code=0;$why=''
        try{$code=Invoke-TcOffUnlockCim $l $byKey $sec}catch{$why=[string]$_.Exception.Message}
        if($why){if($sec -and $why.Contains($sec)){$why='Windows could not unlock the drive.'};throw $why}
        if($code -ne 0){throw ('Not unlocked (code 0x{0:X}). Check the key or password and try again.' -f $code)}
    }finally{$sec=$null}
    $script:TcOffUnlocked[$l]=$true
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Offline' ('BitLocker drive unlocked: '+$l+' (with a '+$(if($byKey){'recovery key'}else{'password'})+'; not saved)')}
    return [pscustomobject]@{Letter=$l;Message=($l+' is unlocked. The key was not saved or logged.');Drives=@(Get-TcOffDrives)}
}
function Invoke-UiOfflineStart {
    # A: Letter, Evidence, Browsers, UpdateDb, Deleted, Health, Days, CaseNumber, Examiner. Reads the drive only.
    param($A)
    $l=([string](Get-TcHcP $A 'Letter' '')).Trim().ToUpperInvariant()
    $d=@(Get-TcOffDrives | Where-Object {$_.Letter -eq $l});if(-not $d.Count){throw 'Select a drive first.'}
    if($d[0].Tool){throw 'That is the tool drive. Pick the computer''s own Windows drive.'}
    if($d[0].Locked -or -not $d[0].Windows){throw ('No Windows installation found on '+$l+'. Unlock it if it is BitLocker-protected, or pick another drive.')}
    $ev=[bool](Get-TcHcP $A 'Evidence' $true);$hc=[bool](Get-TcHcP $A 'Health' $true);$del=[bool](Get-TcHcP $A 'Deleted' $true)
    if(-not $ev -and -not $hc -and -not $del){throw 'Tick at least one thing to do.'}
    $days=[int](Get-TcHcP $A 'Days' 30);if($days -notin 7,30,90,180,365){throw 'Choose how far back to look.'}
    if(@(Get-TcOffRuns | Where-Object {$_.State -eq 'running'}).Count){throw 'An offline examination is already running. Wait for it, or stop it first.'}
    $name='Offline_'+$l.TrimEnd(':')+'_'+(Get-Date).ToString('yyyyMMdd_HHmmss');$out=Join-Path (Get-TcHcReports) $name
    [void](New-Item -ItemType Directory -Force -Path $out)
    $inv=[Globalization.CultureInfo]::InvariantCulture
    $req=[pscustomobject]@{WindowsVolume=($l+'\');Areas=@('Security','Updates','Performance','Hardware');Start=(Get-Date).Date.AddDays(-$days).ToString('yyyy-MM-dd HH:mm',$inv);End=(Get-Date).Date.AddDays(1).ToString('yyyy-MM-dd HH:mm',$inv)
        Collect=$ev;Browsers=($ev -and [bool](Get-TcHcP $A 'Browsers' $true));UpdateDb=($ev -and [bool](Get-TcHcP $A 'UpdateDb' $false));FindDeleted=$del;Health=$hc
        CaseNumber=([string](Get-TcHcP $A 'CaseNumber' '')).Trim();Examiner=([string](Get-TcHcP $A 'Examiner' '')).Trim();OutputDirectory=$out;WasUnlocked=[bool]$d[0].Unlocked;Days=$days;Drive=$d[0].Name}
    $rp=Join-Path $out 'request.json';[IO.File]::WriteAllText($rp,(ConvertTo-Json -InputObject $req -Depth 4),(New-Object Text.UTF8Encoding $false))
    $p=Start-UiWorker 'PE-Run.ps1' @('-RequestPath',$rp)
    [IO.File]::WriteAllText((Join-Path $out 'worker.json'),(ConvertTo-Json -InputObject ([pscustomobject]@{Pid=[int]$p.Id;Started=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');By=[Environment]::UserName})),(New-Object Text.UTF8Encoding $false))
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Offline' ('Offline examination started: '+$out) @{Pid=[int]$p.Id}}
    return [pscustomobject]@{Run=$name}
}
function Invoke-UiOfflineStop {
    param($A)
    $d=Get-TcOffDir ([string](Get-TcHcP $A 'Run' ''));$w=Read-TcHcJson (Join-Path $d 'worker.json');$id=[int](Get-TcHcP $w 'Pid' 0)
    if($id){if(Get-Command Get-UiChildTree -ErrorAction SilentlyContinue){foreach($k in @(Get-UiChildTree $id | Sort-Object ProcessId -Descending)){try{Stop-Process -Id $k.ProcessId -Force -ErrorAction Stop}catch{}}}
        try{$wp=Get-Process -Id $id -ErrorAction Stop;Stop-Process -Id $id -Force -ErrorAction Stop;[void]$wp.WaitForExit(5000)}catch{}}
    $who=[Environment]::UserName;$when=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');$pr=Read-TcHcJson (Join-Path $d 'progress.json')
    if($null -eq $pr -or -not [bool](Get-TcHcP $pr 'Done' $false)){
        $f=[pscustomobject]@{Percent=[double](Get-TcHcP $pr 'Percent' 0);Text=[string](Get-TcHcP $pr 'Text' 'Stopped');Time=$when;Done=$true;Report='';Error=('Stopped by '+$who+' at '+$when+'. The examined drive was only read; what was copied so far stays in the folder.')}
        [IO.File]::WriteAllText((Join-Path $d 'progress.json'),(ConvertTo-Json -InputObject $f),(New-Object Text.UTF8Encoding $false))}
    return [pscustomobject]@{Run=(Split-Path -Leaf $d);State='stopped'}
}
function Get-UiOfflineStatus {
    param($A)
    $d=Get-TcOffDir ([string](Get-TcHcP $A 'Run' ''));$rq=Read-TcHcJson (Join-Path $d 'request.json');$pr=Read-TcHcJson (Join-Path $d 'progress.json');$w=Read-TcHcJson (Join-Path $d 'worker.json')
    $state=Get-TcOffState $d;$pct=[double](Get-TcHcP $pr 'Percent' 0);$err=[string](Get-TcHcP $pr 'Error' '')
    if($state -eq 'failed'){$err='The examination stopped unexpectedly. See run-log.txt in its folder, or save Diagnostics for support.'}
    $left='';$t0=[datetime]::MinValue
    if($state -eq 'running' -and $pct -ge 5 -and [datetime]::TryParse([string](Get-TcHcP $w 'Started' ''),[ref]$t0)){$el=((Get-Date)-$t0).TotalSeconds;$m=[int][Math]::Ceiling(($el*(100-$pct)/$pct)/60);$left=$(if($m -le 1){'about a minute left'}else{'about '+$m+' min left'})}
    return [pscustomobject]@{Run=(Split-Path -Leaf $d);State=$state;Percent=[Math]::Round($pct);Text=[string](Get-TcHcP $pr 'Text' 'Starting');Error=$err;Left=$left;Letter=([string](Get-TcHcP $rq 'WindowsVolume' '')).TrimEnd('\')}
}
function Get-TcOffResultModel {
    param([string]$Dir)
    $rq=Read-TcHcJson (Join-Path $Dir 'request.json');$pr=Read-TcHcJson (Join-Path $Dir 'progress.json')
    $rows=New-Object 'System.Collections.Generic.List[object]';$add={param($k,$v) $rows.Add([pscustomobject]@{K=$k;V=$v})}
    & $add 'Saved on the tool USB' $Dir
    $man=Join-Path $Dir 'evidence-manifest.csv'
    if(Test-Path -LiteralPath $man){$m=@(Import-Csv -LiteralPath $man);$ok=@($m | Where-Object {$_.CopyVerified -eq 'yes'}).Count;$by=0.0;foreach($x in $m){$n=0.0;if([double]::TryParse([string]$x.Bytes,[ref]$n)){$by+=$n}}
        & $add 'Evidence copy' ([string]$ok+' files copied and verified (SHA-256 before and after), '+[Math]::Round($by/1MB)+' MB'+$(if($m.Count -gt $ok){'; '+($m.Count-$ok)+' could not be copied (see evidence-manifest.csv)'}else{''}))}
    elseif([bool](Get-TcHcP $rq 'Collect' $false)){& $add 'Evidence copy' 'Not finished: no evidence-manifest.csv was written.'}
    # Reuse the existing result rows. Only runs that recorded the correction get
    # this note; historical runs must not acquire a new collection-scope claim.
    $coc=Join-Path $Dir 'Chain-of-Custody.txt'
    if(Test-Path -LiteralPath $coc){
        $scope=@([IO.File]::ReadAllLines($coc) | Where-Object {$_.StartsWith('Collection scope: ')} | Select-Object -Last 1)
        if($scope.Count){& $add 'Collection scope' $scope[0].Substring('Collection scope: '.Length)}
    }
    $find=@();$fp=Join-Path $Dir 'findings.csv'
    if(Test-Path -LiteralPath $fp){$F=@(Import-Csv -LiteralPath $fp);$n=@{};foreach($s in 'Critical','High','Medium','Low'){$n[$s]=@($F | Where-Object {$_.Severity -eq $s}).Count}
        $c=@();if($n.Critical){$c+=([string]$n.Critical+' act now')};if($n.High){$c+=([string]$n.High+' fix soon')};if($n.Medium){$c+=([string]$n.Medium+' plan to fix')};if($n.Low){$c+=([string]$n.Low+' worth a look')}
        & $add 'Health check' $(if($c.Count){$c -join ', '}else{'no problems found'})
        $rank=@{Critical=0;High=1;Medium=2;Low=3};$pri=@{Critical='Act now';High='Fix soon';Medium='Plan to fix';Low='Worth a look'}
        $find=@($F | Where-Object {$_.Severity -ne 'Low'} | Sort-Object @{e={$rank[[string]$_.Severity]}} | Select-Object -First 8 | ForEach-Object {[pscustomobject]@{P=$pri[[string]$_.Severity];Title=[string]$_.Title}})}
    elseif([bool](Get-TcHcP $rq 'Health' $false)){& $add 'Health check' 'Not finished.'}
    $dd=Join-Path $Dir 'deleted-files\deleted-files.csv'
    if(Test-Path -LiteralPath $dd){$df=@(Import-Csv -LiteralPath $dd);$rc=@(Get-ChildItem -LiteralPath (Join-Path $Dir 'deleted-files\recovered') -File -Recurse -ErrorAction SilentlyContinue).Count
        & $add 'Deleted files' ([string]$df.Count+' deleted in the period'+$(if($rc){', '+$rc+' recovered'}else{''})+' (deleted-files.csv)')}
    elseif([bool](Get-TcHcP $rq 'FindDeleted' $false)){& $add 'Deleted files' 'Not found or not finished: see run-log.txt.'}
    if(Test-Path -LiteralPath (Join-Path $Dir 'Chain-of-Custody.txt')){& $add 'Chain of custody' 'Chain-of-Custody.txt'}
    & $add 'Run log' 'run-log.txt'
    $html=@(Get-ChildItem -LiteralPath $Dir -Filter 'Health-Check_*.html' -File -ErrorAction SilentlyContinue | Select-Object -First 1);$pdf=@(Get-ChildItem -LiteralPath $Dir -Filter 'Health-Check_*.pdf' -File -ErrorAction SilentlyContinue | Select-Object -First 1)
    return [pscustomobject]@{Run=(Split-Path -Leaf $Dir);State=(Get-TcOffState $Dir);Error=[string](Get-TcHcP $pr 'Error' '');Text=[string](Get-TcHcP $pr 'Text' '');Letter=([string](Get-TcHcP $rq 'WindowsVolume' '')).TrimEnd('\')
        Rows=$rows.ToArray();Findings=$find;Html=$(if($html.Count){$html[0].FullName}else{''});Pdf=$(if($pdf.Count){$pdf[0].FullName}else{''});Folder=$Dir}
}
function Get-UiOfflineResult {
    param($A)
    $run=[string](Get-TcHcP $A 'Run' '')
    if(-not $run){$l=@(Get-TcOffRuns | Where-Object {$_.State -ne 'running'} | Select-Object -First 1);if(-not $l.Count){throw 'No offline examination on this drive yet.'};$run=$l[0].Run}
    return (Get-TcOffResultModel (Get-TcOffDir $run))
}
