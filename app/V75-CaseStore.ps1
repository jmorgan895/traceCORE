# traceCORE 7.5 Phase H2a - portable case storage: one writer per case, safe writes, check after a pulled-out drive,
# names that survive exFAT and every computer. Design: docs/7.5/CASE-STORAGE.md (owner-approved 30 Nov 2026).
#
# case-writer.lock in the case folder says which traceCORE window writes the case (computer, user, window process and its
# start time, heartbeat every minute). A lock whose window has ended on this computer is cleared after the case is
# checked; a lock from another window or another computer is only taken over on purpose (a reason is required, and
# it goes in the custody log); otherwise the case opens read-only.
# Writes: temporary file, flush to the device, then rename into place. The check after a pulled-out drive repairs or
# reports what was cut off: a half-written last custody entry, temporary files, imports that never got their record,
# runs that never finished, case records that no longer read.

$script:TcStoreHere=$PSScriptRoot
function Get-TcStoreP {param($O,[string]$N,$D) if($null -eq $O){return $D};if($O -is [hashtable]){if($O.ContainsKey($N)){return $O[$N]};return $D};$p=$O.PSObject.Properties[$N];if($null -eq $p -or $null -eq $p.Value){return $D};return $p.Value}
function Read-TcStoreJson {param([string]$Path) if(-not (Test-Path -LiteralPath $Path)){return $null};try{$t=[IO.File]::ReadAllText($Path,[Text.Encoding]::UTF8);if(-not $t.Trim()){return $null};if($PSVersionTable.PSVersion.Major -ge 7 -and $PSVersionTable.PSVersion.Minor -ge 5){return (Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $t -DateKind String)};return ($t | Microsoft.PowerShell.Utility\ConvertFrom-Json)}catch{return $null}}

# ---------------------------------------------------------------- safe writes
function Move-TcStoreReplace {
    # replaces Dest with Src in one step where the system allows it; otherwise keeps Dest as Dest.tcold until Src is in place
    param([string]$Src,[string]$Dest)
    if(-not (Test-Path -LiteralPath $Dest)){[IO.File]::Move($Src,$Dest);return}
    $m=[IO.File].GetMethod('Move',[Type[]]@([string],[string],[bool]))
    if($null -ne $m){[void]$m.Invoke($null,@($Src,$Dest,$true));return}
    try{[IO.File]::Replace($Src,$Dest,$null,$true);return}catch{}
    $old=$Dest+'.tcold';if(Test-Path -LiteralPath $old){Remove-Item -LiteralPath $old -Force}
    [IO.File]::Move($Dest,$old);[IO.File]::Move($Src,$Dest);Remove-Item -LiteralPath $old -Force
}
function Write-TcStoreText {
    # write -> flush to the device -> rename; a pulled-out drive leaves the old file or the new one, never half of one
    param([string]$Path,[string]$Text)
    $d=Split-Path -Parent $Path;if($d -and -not (Test-Path -LiteralPath $d)){[void](New-Item -ItemType Directory -Path $d -Force)}
    $tmp=$Path+'.'+[guid]::NewGuid().ToString('N').Substring(0,8)+'.tctmp'
    $b=(New-Object Text.UTF8Encoding $false).GetBytes($Text)
    $fs=New-Object IO.FileStream($tmp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$fs.Write($b,0,$b.Length);$fs.Flush($true)}finally{$fs.Dispose()}
    try{Move-TcStoreReplace $tmp $Path}catch{Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue;throw}
}
function Add-TcStoreLine {
    # appends one line and flushes it to the device (custody log)
    param([string]$Path,[string]$Line)
    $b=(New-Object Text.UTF8Encoding $false).GetBytes($Line+"`n")
    $fs=New-Object IO.FileStream($Path,[IO.FileMode]::Append,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    try{$fs.Write($b,0,$b.Length);$fs.Flush($true)}finally{$fs.Dispose()}
}

# ---------------------------------------------------------------- names that work on exFAT, Windows, macOS and Linux
$script:TcStoreReserved=@('CON','PRN','AUX','NUL','COM1','COM2','COM3','COM4','COM5','COM6','COM7','COM8','COM9','LPT1','LPT2','LPT3','LPT4','LPT5','LPT6','LPT7','LPT8','LPT9')
function Test-TcPortableName {
    # '' when the name is fine everywhere, otherwise why not
    param([string]$Name)
    if(-not $Name){return 'empty name'}
    if(-not [string]::Equals($Name,$Name.Normalize([Text.NormalizationForm]::FormC),[StringComparison]::Ordinal)){return 'letters with accents written in the macOS way (not NFC)'}
    foreach($c in [char[]]'"*:<>?|\/'){if($Name.IndexOf($c) -ge 0){return ('the character '+$c+' is not allowed on exFAT or Windows')}}
    foreach($ch in $Name.ToCharArray()){if([int]$ch -lt 32){return 'a control character'}}
    if($Name.EndsWith('.') -or $Name.EndsWith(' ')){return 'ends with a dot or a space (Windows drops it)'}
    $stem=($Name.Split('.')[0]).Trim().ToUpperInvariant();if($script:TcStoreReserved -contains $stem){return ($stem+' is a name Windows reserves')}
    if([Text.Encoding]::UTF8.GetByteCount($Name) -gt 255 -or $Name.Length -gt 255){return 'longer than 255 characters'}
    return ''
}
function Get-TcPortableName {
    # the same name made safe: NFC, forbidden characters replaced, reserved names and trailing dots fixed, length capped
    param([string]$Name)
    $n=([string]$Name).Normalize([Text.NormalizationForm]::FormC)
    $sb=New-Object Text.StringBuilder;foreach($ch in $n.ToCharArray()){if([int]$ch -lt 32 -or '"*:<>?|\/'.IndexOf($ch) -ge 0){[void]$sb.Append('_')}else{[void]$sb.Append($ch)}};$n=$sb.ToString().TrimEnd('.',' ')
    if(-not $n){$n='file'}
    $stem=($n.Split('.')[0]).Trim().ToUpperInvariant();if($script:TcStoreReserved -contains $stem){$n='_'+$n}
    if($n.Length -gt 180){$ext=[IO.Path]::GetExtension($n);if($ext.Length -gt 20){$ext=''};$n=$n.Substring(0,180-$ext.Length)+$ext}
    return $n
}
function Test-TcPortableNames {
    # names in a list that clash on exFAT (same apart from upper/lower case or accent form)
    param([string[]]$Names)
    $seen=@{};$clash=@()
    foreach($x in @($Names)){$k=([string]$x).Normalize([Text.NormalizationForm]::FormC).ToUpperInvariant();if($seen.ContainsKey($k)){$clash+=($seen[$k]+' / '+$x)}else{$seen[$k]=$x}}
    return $clash
}

# ---------------------------------------------------------------- who writes the case
function Get-TcStoreHostPid {
    if($env:TC_HOST_PID){return [int]$env:TC_HOST_PID}
    if(Get-Command Get-TcDrvHostPid -ErrorAction SilentlyContinue){$p=Get-TcDrvHostPid;if($p -gt 0){return $p}}
    return $PID
}
function Get-TcStoreProcStart {param([int]$ProcId) try{return (Get-Process -Id $ProcId -ErrorAction Stop).StartTime.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')}catch{return ''}}
function Get-TcStoreMe {
    $hp=Get-TcStoreHostPid
    $who=$(if(Get-Command Get-TcCustodyWho -ErrorAction SilentlyContinue){Get-TcCustodyWho}else{[Environment]::UserName})
    return [pscustomobject]@{Computer=([string]$env:COMPUTERNAME).ToUpperInvariant();User=[string]$who;Pid=$hp;PidStart=(Get-TcStoreProcStart $hp)}
}
function Get-TcWriterLockPath {param([string]$CaseDir) return (Join-Path $CaseDir 'case-writer.lock')}
function Get-TcCaseLock {
    # -> State: None | Mine | Ended (this computer, its window has closed) | OtherWindow (this computer) | OtherComputer ; Lock
    param([string]$CaseDir)
    $p=Get-TcWriterLockPath $CaseDir;if(-not (Test-Path -LiteralPath $p)){return [pscustomobject]@{State='None';Lock=$null}}
    $l=Read-TcStoreJson $p
    if($null -eq $l){return [pscustomobject]@{State='Ended';Lock=[pscustomobject]@{Computer='';User='';Pid=0;PidStart='';Opened='';Heartbeat='';Damaged=$true}}}
    $me=Get-TcStoreMe
    if(([string]$l.Computer).ToUpperInvariant() -ne $me.Computer){return [pscustomobject]@{State='OtherComputer';Lock=$l}}
    if([int]$l.Pid -eq $me.Pid -and [string]$l.PidStart -eq $me.PidStart){return [pscustomobject]@{State='Mine';Lock=$l}}
    $ps=Get-TcStoreProcStart ([int]$l.Pid)
    if($ps -and $ps -eq [string]$l.PidStart){return [pscustomobject]@{State='OtherWindow';Lock=$l}}
    return [pscustomobject]@{State='Ended';Lock=$l}
}
function New-TcCaseLockObj {
    $me=Get-TcStoreMe;$now=Get-Date
    $app='';try{$e=Read-TcStoreJson (Join-Path $script:TcStoreHere 'edition.json');$app=[string]$e.Version}catch{}
    return [pscustomobject]@{Kind='traceCORE case lock';Computer=$me.Computer;User=$me.User;Pid=$me.Pid;PidStart=$me.PidStart;App=$app;Opened=$now.ToString('yyyy-MM-dd HH:mm:ss');OpenedUtc=$now.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss');Heartbeat=$now.ToString('yyyy-MM-dd HH:mm:ss');HeartbeatUtc=$now.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')}
}
function Set-TcCaseLock {
    # takes the lock; with -Replace an existing (checked, ended or taken-over) lock is replaced. Two windows racing: one wins.
    param([string]$CaseDir,[switch]$Replace)
    $p=Get-TcWriterLockPath $CaseDir;$o=New-TcCaseLockObj;$txt=ConvertTo-Json $o
    if($Replace){Write-TcStoreText $p $txt;return $o}
    $b=(New-Object Text.UTF8Encoding $false).GetBytes($txt)
    try{$fs=New-Object IO.FileStream($p,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)}catch [IO.IOException]{throw 'TCLOCKRACE'}
    try{$fs.Write($b,0,$b.Length);$fs.Flush($true)}finally{$fs.Dispose()}
    return $o
}
function Update-TcCaseLockBeat {
    param([string]$CaseDir)
    $s=Get-TcCaseLock $CaseDir;if($s.State -ne 'Mine'){return $false}
    $l=$s.Lock;$now=Get-Date;$l.Heartbeat=$now.ToString('yyyy-MM-dd HH:mm:ss');$l.HeartbeatUtc=$now.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
    Write-TcStoreText (Get-TcWriterLockPath $CaseDir) (ConvertTo-Json $l);return $true
}
function Remove-TcCaseLock {param([string]$CaseDir) $s=Get-TcCaseLock $CaseDir;if($s.State -eq 'Mine'){Remove-Item -LiteralPath (Get-TcWriterLockPath $CaseDir) -Force -ErrorAction SilentlyContinue;return $true};return $false}
function ConvertTo-TcLockView {param($S) $l=$S.Lock;return [pscustomobject]@{State=$S.State;Computer=[string](Get-TcStoreP $l 'Computer' '');User=[string](Get-TcStoreP $l 'User' '');Opened=[string](Get-TcStoreP $l 'Opened' '');Heartbeat=[string](Get-TcStoreP $l 'Heartbeat' '')}}

# ---------------------------------------------------------------- the check after a pulled-out drive
function Test-TcCaseStore {
    # repairs what can be repaired, reports the rest; -Report only lists (no changes)
    param([string]$CaseDir,[switch]$Report)
    $items=New-Object 'System.Collections.Generic.List[object]';$add={param($k,$t) $items.Add([pscustomobject]@{Kind=$k;Text=$t})}
    # 1 custody log: a last entry cut off half way is set aside (kept in a file next to it)
    $cf=Join-Path $CaseDir 'custody.jsonl'
    if(Test-Path -LiteralPath $cf){
        $raw=[IO.File]::ReadAllText($cf,[Text.Encoding]::UTF8)
        $lines=@($raw -split "`n");$bad=$false
        if($raw.Length -and -not $raw.EndsWith("`n")){$bad=$true}
        $last=@($lines | Where-Object {$_.Trim()}) | Select-Object -Last 1
        if($last){try{[void]($last | Microsoft.PowerShell.Utility\ConvertFrom-Json)}catch{$bad=$true}}
        if($bad -and -not $Report){
            $body=$(if($raw.EndsWith("`n")){$raw.Substring(0,$raw.Length-1)}else{$raw});$cut=$body.LastIndexOf("`n");$keep=$(if($cut -ge 0){$body.Substring(0,$cut+1)}else{''})
            $part=$raw.Substring($keep.Length)
            $side=Join-Path $CaseDir ('custody-cut-off-'+(Get-Date).ToString('yyyyMMdd-HHmmss')+'.txt');[IO.File]::WriteAllText($side,$part)
            Write-TcStoreText $cf $keep
            & $add 'fixed' ('The last custody entry was cut off when the drive was removed: set aside in '+(Split-Path $side -Leaf)+'.')
        }elseif($bad){& $add 'problem' 'The last custody entry was cut off.'}
        if(Get-Command Read-TcCustody -ErrorAction SilentlyContinue){$cu=Read-TcCustody $CaseDir;if($cu.Ok){& $add 'ok' ('Custody log intact: '+$cu.Count+' entries, chain verified')}else{& $add 'problem' ('Custody log: '+[string]$cu.Problem)}}
    }
    # 2 temporary files from a write that was cut off; a .tcold left with no file in its place is put back
    $tmps=@(Get-ChildItem -LiteralPath $CaseDir -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object {$_.Name -like '*.tctmp' -or $_.Name -like '*.tcold'})
    $restored=0;$removed=0
    foreach($t in $tmps){
        if($t.Name -like '*.tcold'){$orig=$t.FullName.Substring(0,$t.FullName.Length-6);if(-not (Test-Path -LiteralPath $orig)){if(-not $Report){Move-Item -LiteralPath $t.FullName -Destination $orig};$restored++}elseif(-not $Report){Remove-Item -LiteralPath $t.FullName -Force;$removed++}}
        else{if(-not $Report){Remove-Item -LiteralPath $t.FullName -Force};$removed++}
    }
    if($restored){& $add 'fixed' ([string]$restored+' file(s) put back to their last complete version')}
    if($removed){& $add 'fixed' ([string]$removed+' half-written file(s) removed; the complete versions were kept')}
    # 3 imports: a folder without its record never finished; a record without its custody entry is recorded now
    $id=Join-Path $CaseDir 'imports'
    if(Test-Path -LiteralPath $id){
        $cust=$(if(Test-Path -LiteralPath $cf){[IO.File]::ReadAllText($cf,[Text.Encoding]::UTF8)}else{''})
        foreach($d in @(Get-ChildItem -LiteralPath $id -Directory -ErrorAction SilentlyContinue | Where-Object {$_.Name -notlike '*.unfinished'})){
            $rec=Join-Path $d.FullName 'import.json'
            if(-not (Test-Path -LiteralPath $rec)){
                $names=@(Get-ChildItem -LiteralPath (Join-Path $d.FullName 'files') -File -ErrorAction SilentlyContinue | ForEach-Object {$_.Name -replace '^\d{3}_',''})
                if(-not $Report){Move-Item -LiteralPath $d.FullName -Destination ($d.FullName+'.unfinished')}
                & $add 'warn' ('Import '+$d.Name+$(if($names.Count){' ('+(($names | Select-Object -First 3) -join ', ')+')'}else{''})+' did not finish: set aside as '+$d.Name+'.unfinished. Import it again.')
            }elseif($cust -notmatch [regex]::Escape('"Item":"'+$d.Name+' ')){
                $r=Read-TcStoreJson $rec
                if($null -eq $r){& $add 'problem' ('Import '+$d.Name+': its record does not read.')}
                else{$fl=@($r.Files);if(-not $Report -and (Get-Command Add-TcCustody -ErrorAction SilentlyContinue)){[void](Add-TcCustody $CaseDir 'Tool output imported' ($d.Name+' '+$fl.Count+' file(s), list SHA-256 '+([string]$r.ListSha256).Substring(0,[math]::Min(16,([string]$r.ListSha256).Length))) 'recorded after the drive was removed: the import had finished but was not in the custody log')}
                    & $add 'fixed' ('Import of '+(($fl | ForEach-Object {[string]$_.Name} | Select-Object -First 3) -join ', ')+' had finished; now recorded in the custody log')}
            }
        }
    }
    # 4 runs and Microsoft 365 collections without a result never finished
    foreach($sub in @('runs','m365')){
        $rd=Join-Path $CaseDir $sub;if(-not (Test-Path -LiteralPath $rd)){continue}
        foreach($d in @(Get-ChildItem -LiteralPath $rd -Directory -ErrorAction SilentlyContinue | Where-Object {$_.Name -notlike '*.importing'})){
            if(Test-Path -LiteralPath (Join-Path $d.FullName 'manifest.json')){continue}
            $res=Join-Path $d.FullName 'result.json'
            if(-not (Test-Path -LiteralPath $res) -and ((Test-Path -LiteralPath (Join-Path $d.FullName 'request.json')) -or (Test-Path -LiteralPath (Join-Path $d.FullName 'progress.json')) -or $sub -eq 'm365')){
                if(-not $Report){Write-TcStoreText $res (ConvertTo-Json ([pscustomobject]@{Status='Unfinished';Reason='The drive was removed (or traceCORE ended) before it finished. Its files are kept as they were.';Found=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Computer=$env:COMPUTERNAME}))}
                & $add 'warn' ($(if($sub -eq 'm365'){'Microsoft 365 collection '}else{'Run '})+$d.Name+' did not finish: marked unfinished, its partial files kept as they are. Run it again to complete it.')
            }
        }
        foreach($s in @(Get-ChildItem -LiteralPath $rd -Directory -Filter '*.importing' -ErrorAction SilentlyContinue)){if(-not $Report){Remove-Item -LiteralPath $s.FullName -Recurse -Force};& $add 'fixed' ('A package that was still being copied in ('+$s.Name+') was removed; add it again.')}
    }
    # 5 every case record still reads
    $jn=0;$jbad=@()
    foreach($f in @(Get-ChildItem -LiteralPath $CaseDir -Recurse -File -Filter '*.json' -ErrorAction SilentlyContinue | Where-Object {$_.Length -lt 20MB -and $_.FullName -notlike '*.unfinished*'})){$jn++;try{$t=[IO.File]::ReadAllText($f.FullName);if($t.Trim()){[void]($t | Microsoft.PowerShell.Utility\ConvertFrom-Json)}}catch{$jbad+=$f.FullName.Substring($CaseDir.Length).TrimStart('\','/')}}
    if($jbad.Count){& $add 'problem' ([string]$jbad.Count+' case record(s) do not read: '+(($jbad | Select-Object -First 4) -join ', '))}else{& $add 'ok' ('Case records: '+$jn+' read correctly; no half-written files')}
    $n=@($items | Where-Object {$_.Kind -in @('fixed','warn','problem')}).Count
    return [pscustomobject]@{When=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Computer=$env:COMPUTERNAME;Items=$items.ToArray();Changes=$n;Problems=@($items | Where-Object {$_.Kind -eq 'problem'}).Count;Unfinished=@($items | Where-Object {$_.Kind -eq 'warn'}).Count}
}

# ---------------------------------------------------------------- opening and closing a case
function Get-TcStoreOpenPath {if(Get-Command Get-TcOpenPath -ErrorAction SilentlyContinue){return (Get-TcOpenPath)};return (Join-Path (Join-Path $script:TcStoreHere 'config') 'open-case.json')}
function Get-TcStoreCheckPath {return (Join-Path (Join-Path $script:TcStoreHere 'config') 'case-check.json')}
function Save-TcStoreCheck {param([string]$Matter,[string]$Case,$Check,$From) $o=[pscustomobject]@{Matter=$Matter;Case=$Case;From=$From;Check=$Check};Write-TcStoreText (Get-TcStoreCheckPath) (ConvertTo-Json $o -Depth 6)}
function Open-TcCaseStore {
    # Mode: write (default) | readonly | takeover (Reason required). -> Opened, ReadOnly, Lock (when the examiner must choose), Check
    param([string]$Matter,[string]$Case,[string]$CaseDir,[string]$Mode='write',[string]$Reason='')
    $s=Get-TcCaseLock $CaseDir;$view=ConvertTo-TcLockView $s
    if($Mode -eq 'readonly'){return [pscustomobject]@{Opened=$true;ReadOnly=$true;Lock=$view;Check=$null}}
    switch($s.State){
        'None' {try{[void](Set-TcCaseLock $CaseDir)}catch{if($_.Exception.Message -eq 'TCLOCKRACE'){return (Open-TcCaseStore $Matter $Case $CaseDir $Mode $Reason)};throw};return [pscustomobject]@{Opened=$true;ReadOnly=$false;Lock=$null;Check=$null}}
        'Mine' {[void](Update-TcCaseLockBeat $CaseDir);return [pscustomobject]@{Opened=$true;ReadOnly=$false;Lock=$null;Check=$null}}
        'Ended' {
            $chk=Test-TcCaseStore $CaseDir;[void](Set-TcCaseLock $CaseDir -Replace)
            if(Get-Command Add-TcCustody -ErrorAction SilentlyContinue){[void](Add-TcCustody $CaseDir 'Case lock cleared' ('left by traceCORE on this computer, opened '+$view.Opened+', last sign '+$view.Heartbeat) 'that traceCORE window had ended without closing the case; the case was checked first')}
            if($chk.Changes){Save-TcStoreCheck $Matter $Case $chk $view}
            return [pscustomobject]@{Opened=$true;ReadOnly=$false;Lock=$null;Check=$(if($chk.Changes){$chk}else{$null})}
        }
        default {
            if($Mode -ne 'takeover'){return [pscustomobject]@{Opened=$false;ReadOnly=$false;Lock=$view;Check=$null}}
            if($s.State -eq 'OtherWindow'){throw 'This case is open in another traceCORE window on this computer. Switch to that window, or open it read-only.'}
            if(-not ([string]$Reason).Trim()){throw 'Say why you are taking over: it goes in the custody log.'}
            $chk=Test-TcCaseStore $CaseDir;[void](Set-TcCaseLock $CaseDir -Replace)
            if(Get-Command Add-TcCustody -ErrorAction SilentlyContinue){[void](Add-TcCustody $CaseDir 'Case taken over' ('from '+$view.Computer+' ('+$view.User+'), opened there '+$view.Opened+', last sign '+$view.Heartbeat+' (its clock)') $Reason.Trim())}
            $chk.Items=@($chk.Items)+@([pscustomobject]@{Kind='ok';Text=('Lock from '+$view.Computer+' released; this computer now writes the case. Logged in the custody log.')})
            Save-TcStoreCheck $Matter $Case $chk $view
            return [pscustomobject]@{Opened=$true;ReadOnly=$false;Lock=$null;Check=$chk}
        }
    }
}
function Test-TcCaseWritable {
    # '' when this window may change the case, otherwise the reason (shown to the examiner)
    param([string]$CaseDir)
    if(-not $CaseDir -or -not (Test-Path -LiteralPath $CaseDir)){return ''}
    $s=Get-TcCaseLock $CaseDir
    switch($s.State){
        'OtherComputer' {return ('Read-only: this case is open on '+[string]$s.Lock.Computer+' ('+[string]$s.Lock.User+'). Take over the case to change it.')}
        'OtherWindow' {return 'Read-only: this case is open in another traceCORE window on this computer.'}
    }
    $o=Read-TcStoreJson (Get-TcStoreOpenPath)
    if($null -ne $o -and [bool](Get-TcStoreP $o 'ReadOnly' $false)){
        $oc=$null;try{$oc=Get-TcCaseObj ([string]$o.Matter) ([string]$o.Case)}catch{}
        if($null -ne $oc -and [string]$oc.Path -eq $CaseDir){return 'Read-only: this case was opened read-only. Close it and open it again to change it.'}
    }
    return ''
}
# Window commands that change a case. Each is checked against the case it names (Matter + Case) or the open case.
$script:TcStoreWriteCmds=@('leadFinding','reportMake','reportCopy','caseSetProfile','caseEncrypt','caseSet','caseLink','caseAddQuick','caseSetAuth','caseAttachAuth','caseSetConsent','findingSave','findingReview','timelineMark','compromiseTodo','compromiseFindings','importRun','m365Collect','expLookup','expFinding','expPolicy','expDomain','expCves','exAdd','collectResult')
function Test-UiCommandWritable {
    param([string]$Name,$A)
    if($script:TcStoreWriteCmds -notcontains $Name){return ''}
    $dir='';try{
        $mt=[string](Get-TcStoreP $A 'Matter' '');$ck=[string](Get-TcStoreP $A 'Case' '')
        if($mt -and $ck){$dir=[string](Get-TcCaseObj $mt $ck).Path}
        else{$o=Read-TcStoreJson (Get-TcStoreOpenPath);if($null -ne $o){$dir=[string](Get-TcCaseObj ([string]$o.Matter) ([string]$o.Case)).Path}}
    }catch{return ''}
    return (Test-TcCaseWritable $dir)
}
