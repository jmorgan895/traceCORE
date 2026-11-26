# v5: shared step-progress file (progress.json in the case folder) read by the Case Wizard window.
# Path comes from $env:RAR_PROGRESS (set by Run-Collection.ps1). Without it every call is a no-op,
# so the command-line collector behaves exactly as before.
function Get-CaseProgressPlan {
    param($V5Modules=@(),[bool]$Scans=$false,[bool]$Addons=$true,[bool]$Bank=$false)
    $plan=New-Object 'System.Collections.Generic.List[string]'
    foreach($n in @('Event logs and core evidence','Additional Windows probes','Third-party antivirus reports','Historical evidence model','Retained Defender detections','Current artifact hashing')){$plan.Add($n)}
    if($Addons){$plan.Add('Banking-compromise checks')}
    $plan.Add('Bank-session correlation')
    if($Addons){$plan.Add('RSA authenticator review')}
    $plan.Add('Tamper and missing-log review')
    $plan.Add('Malwarebytes logs and scan history')
    $plan.Add('Security software (Windows Security Center)')
    $plan.Add('Deleted files (case period)')
    if(@($V5Modules).Count){
        $plan.Add('Forensic toolkit integrity check')
        foreach($m in (Get-V5ModuleCatalog)){if(@($V5Modules) -contains $m.Id){$plan.Add($m.Step)}}
    }
    # 7.2.1: packing the raw copies (file table, page file, hive) takes minutes on a flash drive; it is its own visible step,
    # because on the first real run it looked like the master PDF had frozen.
    if(@($V5Modules | Where-Object {$_ -in @('RawNtfs','MftTimeline','SrumCheck','MemoryRemnants')}).Count){$plan.Add('Compress raw copies')}
    if($Scans){$plan.Add('Optional current scans')}
    $plan.Add('Master PDF report');$plan.Add('Evidence package and chain of custody')
    return $plan.ToArray()
}
function Get-V5ModuleCatalog {
    # Single list used by the wizard, the planner and the worker. Step = progress line text.
    @(
        [pscustomobject]@{Id='RawNtfs';Step='Raw NTFS copy and USN journal';Plain='Copy the file-system master table and change journal (shows when files such as the Edge history were changed or deleted)';NeedsAdmin=$true;Tool='Velociraptor'}
        [pscustomobject]@{Id='MftTimeline';Step='File-system timeline (MFTECmd)';Plain='Build a file-system timeline from the master table copy';NeedsAdmin=$true;Tool='MFTECmd'}
        [pscustomobject]@{Id='SrumCheck';Step='SRUM cross-check (SrumECmd)';Plain='Second, independent read of the app-usage database (SRUM)';NeedsAdmin=$true;Tool='SrumECmd'}
        [pscustomobject]@{Id='Hindsight';Step='Browser history deep parse (Hindsight)';Plain='Full browser history, downloads and preferences (password and cookie stores excluded)';NeedsAdmin=$false;Tool='Hindsight'}
        [pscustomobject]@{Id='SqliteCarve';Step='Deleted browser record carving (SQLite Dissect)';Plain='Recover deleted browser history records from the database free space';NeedsAdmin=$false;Tool='SQLiteDissect'}
        [pscustomobject]@{Id='SqleParse';Step='Browser database parse (SQLECmd)';Plain='Standard parse of browser databases (cross-check)';NeedsAdmin=$false;Tool='SQLECmd'}
        [pscustomobject]@{Id='CacheDecode';Step='Browser cache decode (CCL)';Plain='Decode the browser cache: pages that were loaded even if history was cleared';NeedsAdmin=$false;Tool='CCL'}
        [pscustomobject]@{Id='Communications';Step='Outlook and Teams (offline)';Plain='Reads Outlook mailboxes and Teams chats in place (offline, no sign-in); exports only messages matching the incident rules';NeedsAdmin=$false;Tool='Communications'}
        [pscustomobject]@{Id='MemoryRemnants';Step='Pagefile memory-remnant search (bulk_extractor)';Plain='Search the Windows page file for web addresses and email addresses left in memory (large, slow; needs bulk_extractor linked in Settings > Components)';NeedsAdmin=$true;Tool='BulkExtractor'}
    )
}
function Set-CaseProgress {
    param([string]$Step,[ValidateSet('Waiting','Running','Done','Partial','Failed','Skipped','Unavailable')][string]$Status,[string]$Detail='')
    $path=$env:RAR_PROGRESS
    if([string]::IsNullOrWhiteSpace($path)){return}
    for($i=0;$i -lt 15;$i++){
        try{
            $rows=New-Object 'System.Collections.Generic.List[object]'
            if(Test-Path -LiteralPath $path){$parsed=Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json;foreach($r in @($parsed)){if($null -ne $r){$rows.Add($r)}}}
            $hit=$null;foreach($r in $rows){if([string]$r.Step -eq $Step){$hit=$r;break}}
            $now=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
            if($null -eq $hit){$hit=[pscustomobject]@{Step=$Step;Status='Waiting';Started='';Ended='';Detail=''};$rows.Add($hit)}
            $hit.Status=$Status
            if($Status -eq 'Running'){$hit.Started=$now;$hit.Ended=''}
            elseif($Status -ne 'Waiting'){$hit.Ended=$now;if(-not $hit.Started){$hit.Started=$now}}
            if($Detail){$d=($Detail -replace '[\r\n]+',' ');if($d.Length -gt 2000){$d=$d.Substring(0,2000)+' ...'};$hit.Detail=$d}
            $tmp=$path+'.tmp'
            [IO.File]::WriteAllText($tmp,(ConvertTo-Json -InputObject $rows.ToArray() -Depth 4),[Text.Encoding]::UTF8)
            Move-Item -LiteralPath $tmp -Destination $path -Force
            return
        }catch{Start-Sleep -Milliseconds 200}
    }
}
function Initialize-CaseProgress {
    param([string[]]$Plan)
    $path=$env:RAR_PROGRESS;if([string]::IsNullOrWhiteSpace($path)){return}
    $rows=@($Plan | ForEach-Object {[pscustomobject]@{Step=$_;Status='Waiting';Started='';Ended='';Detail='';Weight=(Get-CaseStepWeight $_)}})
    try{if(Test-Path -LiteralPath ($path+'.sub')){Remove-Item -LiteralPath ($path+'.sub') -Force}}catch{}
    [IO.File]::WriteAllText($path,(ConvertTo-Json -InputObject $rows -Depth 4),[Text.Encoding]::UTF8)
}
function Stop-CaseProgress {
    # On a fatal error: anything still "Running" becomes "Failed" so the window does not spin forever.
    param([string]$Detail='Stopped by an error; see collection.log')
    $path=$env:RAR_PROGRESS;if([string]::IsNullOrWhiteSpace($path) -or -not(Test-Path -LiteralPath $path)){return}
    try{$parsed=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json;foreach($r in @($parsed)){if($r.Status -eq 'Running'){Set-CaseProgress ([string]$r.Step) 'Failed' $Detail}}}catch{}
}

# ---------------- v5.2: progress inside a stage, stage weights, overall estimate ----------------
function Get-CaseStepWeight {
    # Typical seconds for each stage on a normal laptop. Used only to weight the overall bar and to
    # estimate progress for stages that cannot report their own (one long external program).
    param([string]$Step)
    $w=@{
        'Event logs and core evidence'=240;'Additional Windows probes'=60;'Third-party antivirus reports'=20;'Historical evidence model'=15
        'Retained Defender detections'=15;'Current artifact hashing'=40;'Banking-compromise checks'=600;'Bank-session correlation'=180
        'RSA authenticator review'=300;'Tamper and missing-log review'=120;'Malwarebytes logs and scan history'=45;'Security software (Windows Security Center)'=30;'Deleted files (case period)'=420;'Forensic toolkit integrity check'=60
        'Raw NTFS copy and USN journal'=600;'File-system timeline (MFTECmd)'=600;'SRUM cross-check (SrumECmd)'=120
        'Browser history deep parse (Hindsight)'=300;'Deleted browser record carving (SQLite Dissect)'=300;'Browser database parse (SQLECmd)'=120
        'Browser cache decode (CCL)'=300;'Outlook and Teams (offline)'=900;'Pagefile memory-remnant search (bulk_extractor)'=2400
        'Optional current scans'=900;'Compress raw copies'=600;'Master PDF report'=240;'Evidence package and chain of custody'=300
    }
    if($w.ContainsKey($Step)){return [int]$w[$Step]};return 60
}
function Set-CaseStepPercent {
    # Fine-grained progress for the running stage: progress.json.sub = {Step, Percent, Note}. Never throws.
    param([string]$Step,[double]$Percent,[string]$Note='')
    $path=$env:RAR_PROGRESS;if([string]::IsNullOrWhiteSpace($path)){return}
    try{
        $p=[Math]::Max(0,[Math]::Min(99,$Percent))
        $o=[pscustomobject]@{Step=$Step;Percent=[Math]::Round($p,1);Note=$(if($Note.Length -gt 160){$Note.Substring(0,160)}else{$Note});Updated=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')}
        [IO.File]::WriteAllText($path+'.sub',(ConvertTo-Json -InputObject $o -Compress),[Text.Encoding]::UTF8)
    }catch{}
}
function Get-CaseProgressSummary {
    # Turns progress.json rows (+ optional .sub record) into what the window shows: per-stage percent,
    # whether it is measured or estimated, time used, and the overall percent and time left.
    param([object[]]$Rows,$Sub,[datetime]$Now)
    $fmt='yyyy-MM-dd HH:mm:ss';$inv=[Globalization.CultureInfo]::InvariantCulture
    $parse={param($s) $v=[datetime]::MinValue;if($s -and [datetime]::TryParseExact([string]$s,$fmt,$inv,[Globalization.DateTimeStyles]::None,[ref]$v)){return $v};return $null}
    $finished=@('Done','Partial','Failed','Skipped','Unavailable')
    $out=New-Object 'System.Collections.Generic.List[object]'
    $sumW=0.0;$sumDone=0.0;$actualFin=0.0;$weightFin=0.0;$runIdx=-1;$i=0
    foreach($r in @($Rows)){
        if($null -eq $r){continue}
        $w=60.0;if($r.PSObject.Properties['Weight'] -and $r.Weight){$w=[double]$r.Weight}else{$w=[double](Get-CaseStepWeight ([string]$r.Step))}
        $st=& $parse $r.Started;$en=& $parse $r.Ended
        $status=[string]$r.Status;$pct=0.0;$measured=$false;$note='';$secs=0.0
        if($st){$secs=$(if($en){($en-$st).TotalSeconds}else{($Now-$st).TotalSeconds});if($secs -lt 0){$secs=0}}
        if($finished -contains $status){$pct=100.0;if($status -notin @('Skipped','Unavailable') -and $secs -ge 1){$actualFin+=$secs;$weightFin+=$w}}
        elseif($status -eq 'Running'){
            $runIdx=$i
            if($Sub -and [string]$Sub.Step -eq [string]$r.Step){$pct=[double]$Sub.Percent;$measured=$true;$note=[string]$Sub.Note}
            else{$pct=[Math]::Min(95.0,100.0*$secs/[Math]::Max(1.0,$w))}
        }
        $sumW+=$w;$sumDone+=$w*$pct/100.0
        $out.Add([pscustomobject]@{Step=[string]$r.Step;Status=$status;Percent=[Math]::Round($pct,0);Measured=$measured;Note=$note;Seconds=[int]$secs;Weight=$w;Detail=[string]$r.Detail})
        $i++
    }
    $overall=$(if($sumW -gt 0){100.0*$sumDone/$sumW}else{0})
    # Speed factor: how much slower/faster this computer is than the typical stage times so far.
    $f=1.0;if($weightFin -ge 60){$f=[Math]::Max(0.25,[Math]::Min(4.0,$actualFin/$weightFin))}
    $left=0.0
    foreach($x in $out){
        if($finished -contains $x.Status){continue}
        if($x.Status -eq 'Running' -and $x.Measured -and $x.Percent -ge 5 -and $x.Seconds -ge 10){$left+=$x.Seconds*(100-$x.Percent)/$x.Percent}
        elseif($x.Status -eq 'Running'){$left+=[Math]::Max($x.Weight*$f-$x.Seconds,$x.Weight*$f*0.1)}
        else{$left+=$x.Weight*$f}
    }
    $done=@($out | Where-Object {$finished -contains $_.Status}).Count
    [pscustomobject]@{Stages=$out.ToArray();Overall=[Math]::Round($overall,0);StagesDone=$done;StageCount=$out.Count;RunningIndex=$runIdx;SecondsLeft=[int]$left;SpeedFactor=[Math]::Round($f,2)}
}
function Format-CaseDuration {
    param([double]$Seconds)
    if($Seconds -lt 60){return ([string][int]$Seconds+' s')}
    $m=[int][Math]::Floor($Seconds/60);if($m -lt 60){return ([string]$m+' min '+([string]([int]$Seconds%60)).PadLeft(2,'0')+' s')}
    return ([string][int][Math]::Floor($m/60)+' h '+([string]($m%60)).PadLeft(2,'0')+' min')
}
