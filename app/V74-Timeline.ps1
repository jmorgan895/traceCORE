# traceCORE 7.4 - unified timeline engine
#
# One sorted timeline per matter (records.csv, built by V72-Case.ps1) now also takes:
#   USN change journal (files created, renamed, deleted; repeated writes merged per file per minute)
#   $MFT file creation times from MFTECmd output (with a timestomp check), when the forensic toolkit ran
#   Amcache.hve (program files Windows has seen), copied raw by the NTFS reader, read by addons\TcTimeline.cs
#   startup items (persistence.json, Phase 6), AnyDesk and TeamViewer connection logs, email checks of the case
#   clock changes on the PC (Security 4616, Kernel-General 1) and the internet-time check taken at collection
# Records are never corrected: a record that may carry a wrong PC time keeps its time and says why in Approximate.
# The index (<matter>\timeline\timeline.tsv + timeline.hours) is rebuilt after every merge; queries read it in place.

if(-not (Get-Variable -Name TcTlLoaded -Scope Script -ErrorAction SilentlyContinue)){$script:TcTlLoaded=$false}
function Import-TcTimelineLib {
    # The signed TcTimeline.dll of a release build if present, otherwise compiled from TcTimeline.cs.
    if($script:TcTlLoaded -or ('TraceCore.TimelineIndex' -as [type])){$script:TcTlLoaded=$true;return}
    if($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage'){throw ('PowerShell is in '+$ExecutionContext.SessionState.LanguageMode+' mode (an application control policy), so the timeline reader cannot load.')}
    $root=if($env:RAR_ROOT){$env:RAR_ROOT}else{$PSScriptRoot}
    $dll=Join-Path $root 'addons\TcTimeline.dll';$cs=Join-Path $root 'addons\TcTimeline.cs'
    if(Test-Path -LiteralPath $dll){Add-Type -LiteralPath $dll}
    elseif(Test-Path -LiteralPath $cs){Add-Type -TypeDefinition ([IO.File]::ReadAllText($cs)) -Language CSharp}
    else{throw 'addons\TcTimeline.cs is missing.'}
    $script:TcTlLoaded=$true
}
function Get-TcTlP {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N] -and $null -ne $O.$N){return $O.$N};return $D}
function Find-TcTlFile {
    param([string]$Run,[string]$Filter,[int]$Depth=4)
    return @(Get-ChildItem -LiteralPath $Run -Filter $Filter -File -Recurse -Depth $Depth -ErrorAction SilentlyContinue | Sort-Object FullName)
}
function ConvertFrom-TcTlUtc {
    # ISO or 'yyyy-MM-dd HH:mm:ss[.fffffff]' (UTC) -> DateTime UTC, or $null
    param($T)
    if($null -eq $T){return $null}
    if($T -is [datetime]){if($T.Kind -eq 'Unspecified'){return [datetime]::SpecifyKind($T,'Utc')};return $T.ToUniversalTime()}
    $s=([string]$T).Trim();if(-not $s){return $null}
    $o=[DateTimeOffset]::MinValue
    if($s -match '^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(\.\d+)?$'){$s=$s.Replace(' ','T')+'Z'}
    if([DateTimeOffset]::TryParse($s,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal,[ref]$o)){return $o.UtcDateTime}
    return $null
}
function New-TcTlRec {
    param($Case,$Utc,[string]$Kind,[string]$Action,[string]$Detail,[string]$Code,[string]$Ref,[string]$Precision='second',[string]$Account='',[string]$Address='')
    $r=New-RcRecord;$r.Side='Computer';$r.Kind=$Kind;$r.RecordLabel='Laptop';$r.Start=Format-RcTime (ConvertTo-RcCaseTime $Utc (Get-RcTz $Case));$r.Precision=$Precision
    $r.Account=$Account;$r.Address=$Address;$r.Action=$Action;$d=[string]$Detail;if($d.Length -gt 300){$d=$d.Substring(0,300)};$r.Detail=$d
    $r.SourceCode=$Code;$r.SourceRef=$Ref;$r.RecordId=Get-RcRecordId $Code $Ref
    return $r
}

# ---------------------------------------------------------------- USN change journal
function ConvertFrom-TcUsn {
    # usn-journal-case-window.jsonl (Timestamp, OSPath, Filename, Reason ...). One record per file per minute.
    param($Case,[string]$Jsonl,[string]$Code)
    $groups=[ordered]@{};$n=0
    foreach($line in [IO.File]::ReadLines($Jsonl)){
        $n++;if(-not $line.Trim()){continue};$x=$null;try{$x=$line | ConvertFrom-Json}catch{continue}
        $u=ConvertFrom-TcTlUtc (Get-TcTlP $x 'Timestamp' '');if($null -eq $u){continue}
        $path=[string](Get-TcTlP $x 'OSPath' (Get-TcTlP $x 'Filename' ''))
        if($path -match '(?i)^\\?\$Extend\\|\\Windows\\Prefetch\\|\\System Volume Information\\|\.(etl|evtx|tmp|log\d*)$'){continue}
        $k=$path.ToLowerInvariant()+'|'+$u.ToString('yyyy-MM-dd HH:mm')
        if(-not $groups.Contains($k)){$groups[$k]=[pscustomobject]@{Utc=$u;Path=$path;Reasons=New-Object 'System.Collections.Generic.List[string]';Line=$n;Usn=[string](Get-TcTlP $x 'Usn' '');Count=0}}
        $g=$groups[$k];$g.Count++;foreach($rs in (([string](Get-TcTlP $x 'Reason' '')) -split '[,|]')){$t=$rs.Trim();if($t -and -not $g.Reasons.Contains($t)){$g.Reasons.Add($t)}}
    }
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($g in $groups.Values){
        $rs=($g.Reasons -join ' ')
        $what=$(if($rs -match 'FileCreate|FILE_CREATE'){'File created'}elseif($rs -match 'FileDelete|FILE_DELETE'){'File deleted'}elseif($rs -match 'RenameNewName|RENAME_NEW_NAME'){'File renamed to'}elseif($rs -match 'RenameOldName|RENAME_OLD_NAME'){'File renamed from'}elseif($rs -match 'SecurityChange|SECURITY_CHANGE'){'File permissions changed'}else{'File changed'})
        $out.Add((New-TcTlRec $Case $g.Utc 'File change' ($what+': '+$g.Path) ($rs+$(if($g.Count -gt 1){' ('+$g.Count+' journal entries in this minute)'}else{''})) $Code ('USN journal line '+$g.Line+$(if($g.Usn){' usn '+$g.Usn}else{''})) 'minute'))
    }
    return $out.ToArray()
}

# ---------------------------------------------------------------- $MFT (MFTECmd output)
function ConvertFrom-TcMftecmd {
    # MFTECmd CSV: ParentPath, FileName, Created0x10, Created0x30, LastModified0x10, IsDirectory, InUse ...
    # One record per file created in the matter period (by $STANDARD_INFORMATION). A file whose $STANDARD_INFORMATION
    # creation time is earlier than its $FILE_NAME one is flagged: the usual sign of a back-dated (timestomped) file.
    param($Case,[string]$Csv,[string]$Code)
    $ps=[string](Get-RcProp $Case 'PeriodStart' '');$pe=[string](Get-RcProp $Case 'PeriodEnd' '')
    $tz=Get-RcTz $Case
    $from=$(if($ps){[TimeZoneInfo]::ConvertTimeToUtc([datetime]::ParseExact($ps,'yyyy-MM-dd',$null),$tz).ToString('yyyy-MM-dd HH:mm:ss')}else{''})
    $to=$(if($pe){[TimeZoneInfo]::ConvertTimeToUtc([datetime]::ParseExact($pe,'yyyy-MM-dd',$null).AddDays(2),$tz).ToString('yyyy-MM-dd HH:mm:ss')}else{''})
    $out=New-Object 'System.Collections.Generic.List[object]';$n=1
    foreach($m in (Import-Csv -LiteralPath $Csv)){
        $n++;$c10=[string](Get-TcTlP $m 'Created0x10' '');if(-not $c10){continue}
        $inP={param([string]$v) if(-not $v){return $false};$k=$v.Replace('T',' ');if($k.Length -gt 19){$k=$k.Substring(0,19)};return (-not ($from -and $k -lt $from) -and -not ($to -and $k -ge $to))}
        $c30=[string](Get-TcTlP $m 'Created0x30' '')
        if(-not ((& $inP $c10) -or (& $inP $c30))){continue}
        if([string](Get-TcTlP $m 'IsDirectory' '') -eq 'True'){continue}
        $u=ConvertFrom-TcTlUtc $c10;if($null -eq $u){continue}
        $path=(([string](Get-TcTlP $m 'ParentPath' '')).TrimEnd('\')+'\'+[string](Get-TcTlP $m 'FileName' '')).TrimStart('.')
        $u30=ConvertFrom-TcTlUtc $c30;$stomp=($null -ne $u30 -and $u -lt $u30.AddSeconds(-1))
        if(-not $stomp -and -not (& $inP $c10)){continue}
        $d=('Created (standard information) '+$u.ToString('yyyy-MM-dd HH:mm:ss')+' UTC'+$(if($null -ne $u30){'; file-name record '+$u30.ToString('yyyy-MM-dd HH:mm:ss')+' UTC'}else{''})+$(if([string](Get-TcTlP $m 'InUse' '') -eq 'False'){'; deleted (record not in use)'}else{''}))
        $r=New-TcTlRec $Case $(if($stomp){$u30}else{$u}) 'File created' ('File created: '+$path) $d $Code ('MFTECmd row '+$n+' entry '+[string](Get-TcTlP $m 'EntryNumber' ''))
        if($stomp){$r.Kind='File created (back-dated?)';$r.Approximate='possibly back-dated: shown at its file-name record time; the standard-information creation time ('+$u.ToString('yyyy-MM-dd HH:mm:ss')+' UTC) is earlier, the usual sign of timestomping'}
        $out.Add($r)
    }
    return $out.ToArray()
}

# ---------------------------------------------------------------- Amcache.hve
function ConvertFrom-TcAmcache {
    # InventoryApplicationFile entries. The key's last-write time is when Windows last recorded the file, usually
    # its first run or install; it is shown as "first recorded", not as a run time.
    param($Case,[string]$Hive,[string]$Code)
    Import-TcTimelineLib
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($e in [TraceCore.Hive]::AmcacheFiles($Hive)){
        $u=ConvertFrom-TcTlUtc $e[1];if($null -eq $u){continue}
        $d=(@(@('SHA-1',$e[3]),@('publisher',$e[4]),@('product',$e[5]),@('version',$e[6])) | Where-Object {$_[1]} | ForEach-Object {$_[0]+' '+$_[1]}) -join '; '
        $out.Add((New-TcTlRec $Case $u 'Program first seen' ('Program recorded by Windows: '+$e[2]) ($d+'; time = Amcache key last written (first run or install, not every run)') $Code ('Amcache InventoryApplicationFile\'+$e[0])))
    }
    return $out.ToArray()
}

# ---------------------------------------------------------------- startup items, remote tools, clock changes
function ConvertFrom-TcPersistTimeline {
    param($Case,[string]$Json,[string]$Code)
    $doc=Read-TcRaJson $Json;$out=New-Object 'System.Collections.Generic.List[object]';$n=0
    foreach($it in @(Get-TcPeList (Get-TcPeP $doc 'Items' $null))){$n++
        if(([string]$it.SignStatus -eq 'Valid' -and $script:TcPeMsSigners -contains [string]$it.Signer) -and -not @((Get-TcPeReasons $it).Strong).Count){continue}
        $u=ConvertFrom-TcTlUtc ([string]$it.FirstSeenUtc);if($null -eq $u){continue}
        $rs=Get-TcPeReasons $it;$why=@(@($rs.Strong)+@($rs.Weak))
        $out.Add((New-TcTlRec $Case $u 'Startup item' ($script:TcPeCats[[string]$it.Cat]+': '+[string]$it.Name+' set to start automatically') ((@('Runs '+[string]$it.Cmd)+$why+@('time = '+[string]$it.Basis)) -join '; ') $Code ('persistence.json item '+$n) 'second' ([string]$it.User)))
    }
    return $out.ToArray()
}
function ConvertFrom-TcRemoteLogs {
    # AnyDesk connection_trace.txt and TeamViewer Connections_incoming.txt copies (vendor-logs). Times as the logs write them (UTC).
    param($Case,[string]$Run,[string]$Code)
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($f in (Find-TcTlFile $Run '*connection_trace*.txt')){
        foreach($s in @(ConvertFrom-TcAnyDeskTrace @([IO.File]::ReadAllLines($f.FullName)) $f.Name)){if($null -eq $s.Utc){continue}
            $out.Add((New-TcTlRec $Case $s.Utc 'Remote session' ('AnyDesk: '+[string]$s.Direction+' connection, AnyDesk ID '+[string]$s.RemoteId) ('As written: '+[string]$s.Text+'; log time taken as UTC') $Code ('AnyDesk '+$f.Name+' line '+[string]$s.Line) 'minute'))}}
    foreach($f in (Find-TcTlFile $Run '*Connections_incoming*.txt')){
        foreach($s in @(ConvertFrom-TcTeamViewerIncoming @([IO.File]::ReadAllLines($f.FullName)) $f.Name)){if($null -eq $s.Utc){continue}
            $r=New-TcTlRec $Case $s.Utc 'Remote session' ('TeamViewer: incoming session from '+[string]$s.RemoteId+$(if([string]$s.Name){' ('+[string]$s.Name+')'}else{''})) ('Type '+[string]$s.Type+'; log time taken as UTC') $Code ('TeamViewer '+$f.Name+' line '+[string]$s.Line) 'second' ([string]$s.WinUser)
            if($null -ne $s.EndUtc){$r.End=Format-RcTime (ConvertTo-RcCaseTime $s.EndUtc (Get-RcTz $Case))};$out.Add($r)}}
    return $out.ToArray()
}
function Get-TcClockChanges {
    # events.csv -> clock changes of a minute or more: @{AtUtc (new reading); OldUtc; NewUtc; Shift (seconds, + = set ahead); Ref}
    param([string]$EventsCsv)
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($e in (Import-Csv -LiteralPath $EventsCsv)){
        $id=[string]$e.EventId;$isSec=($id -eq '4616');$isKg=($id -eq '1' -and [string]$e.Provider -like '*Kernel-General*')
        if(-not ($isSec -or $isKg)){continue}
        $d=$null;try{$d=([string]$e.Data) | ConvertFrom-Json}catch{continue}
        $old=ConvertFrom-TcTlUtc $(if($isSec){Get-TcTlP $d 'PreviousTime' ''}else{Get-TcTlP $d 'OldTime' ''});$new=ConvertFrom-TcTlUtc (Get-TcTlP $d 'NewTime' '')
        if($null -eq $old -or $null -eq $new){continue};$sh=($new-$old).TotalSeconds;if([Math]::Abs($sh) -lt 60){continue}
        $out.Add([pscustomobject]@{AtUtc=$new;OldUtc=$old;NewUtc=$new;Shift=$sh;Ref=([string]$e.Log+' '+$id+' #'+[string]$e.RecordId);Account=[string]$e.User;Process=[string](Get-TcTlP $d 'ProcessName' '')})
    }
    return @($out | Sort-Object OldUtc)  # the PC reading when each change happened: the order they happened in
}
function Format-TcTlShift {param([double]$S) $a=[Math]::Abs($S);$t=$(if($a -ge 5400){[string][Math]::Round($a/3600,1)+' h'}else{[string][Math]::Round($a/60)+' min'});return ($t+' '+$(if($S -gt 0){'ahead'}else{'back'}))}
function Add-TcClockNotes {
    # Marks records whose PC-clock time falls while the clock was off. Each change opens a period that the next change
    # closes; inside it a record's real time is about (its time - the running offset). The record keeps its time.
    param($Case,$Records,$Changes,$Check)
    $tz=Get-RcTz $Case;$out=New-Object 'System.Collections.Generic.List[object]'
    $Changes=@($Changes);$running=0.0;$periods=New-Object 'System.Collections.Generic.List[object]'
    for($i=0;$i -lt $Changes.Count;$i++){
        $running+=$Changes[$i].Shift
        $end=$(if($i+1 -lt $Changes.Count){$Changes[$i+1].OldUtc}else{$null})
        if([Math]::Abs($running) -ge 60){$periods.Add([pscustomobject]@{From=(Format-RcTime (ConvertTo-RcCaseTime $Changes[$i].NewUtc $tz));To=$(if($null -ne $end){Format-RcTime (ConvertTo-RcCaseTime $end $tz)}else{''});Off=$running;Ref=$Changes[$i].Ref})}
        $c=$Changes[$i]
        $out.Add((New-TcTlRec $Case $c.OldUtc 'Clock change' ('PC clock changed by '+(Format-TcTlShift $c.Shift)+': '+(Format-RcTime (ConvertTo-RcCaseTime $c.OldUtc $tz))+' became '+(Format-RcTime (ConvertTo-RcCaseTime $c.NewUtc $tz))) ($(if($c.Process){'By '+$c.Process+'; '}else{''})+'times the PC recorded after this may be off until the clock is put right') 'Clock changes' $c.Ref 'second' $c.Account))
    }
    foreach($r in @($Records)){
        $notes=New-Object 'System.Collections.Generic.List[string]'
        foreach($p in $periods){if([string]$r.Start -ge $p.From -and (-not $p.To -or [string]$r.Start -lt $p.To)){
            $real=Format-RcTime ([datetime]::ParseExact([string]$r.Start,'yyyy-MM-dd HH:mm:ss',$null).AddSeconds(-$p.Off))
            $notes.Add('PC clock was '+(Format-TcTlShift $p.Off)+' here ('+$p.Ref+'); real time about '+$real)}}
        if($null -ne $Check -and [Math]::Abs([double]$Check.OffsetSeconds) -ge 120){$notes.Add('PC clock was '+(Format-TcTlShift ([double]$Check.OffsetSeconds))+' at collection ('+[string]$Check.Source+')')}
        if($notes.Count){$r.Approximate=((@([string]$r.Approximate)+$notes.ToArray()) | Where-Object {$_}) -join '; '}
    }
    if($null -ne $Check -and $null -ne (ConvertFrom-TcTlUtc $Check.LocalUtc)){
        $off=[double]$Check.OffsetSeconds
        $out.Add((New-TcTlRec $Case (ConvertFrom-TcTlUtc $Check.LocalUtc) 'Clock check' ('PC clock checked against internet time: '+$(if([Math]::Abs($off) -lt 2){'correct'}else{Format-TcTlShift $off})) ('PC said '+[string]$Check.LocalUtc+' UTC; '+[string]$Check.Source+' said '+[string]$Check.ReferenceUtc+' UTC') 'Clock changes' ('metadata.json ClockCheck')))
    }
    return $out.ToArray()
}
function Get-TcInternetClock {
    # At collection (read only): the Date header of one HTTPS request, compared with this PC's clock. $null when offline.
    param([string[]]$Urls=@('https://www.microsoft.com/','https://www.google.com/'),[int]$TimeoutSec=5)
    foreach($u in $Urls){
        try{
            $req=[Net.HttpWebRequest]::Create($u);$req.Method='HEAD';$req.Timeout=$TimeoutSec*1000;$req.AllowAutoRedirect=$false
            $t0=[DateTime]::UtcNow;$resp=$req.GetResponse();$t1=[DateTime]::UtcNow;$date=$resp.Headers['Date'];$resp.Close()
            if(-not $date){continue}
            $ref=[DateTime]::ParseExact($date,'r',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AdjustToUniversal)
            $mid=$t0.AddTicks([long](($t1-$t0).Ticks/2))
            return [pscustomobject]@{LocalUtc=$mid.ToString('yyyy-MM-dd HH:mm:ss');ReferenceUtc=$ref.ToString('yyyy-MM-dd HH:mm:ss');OffsetSeconds=[Math]::Round(($mid-$ref).TotalSeconds);Source=('Date header from '+([Uri]$u).Host);RoundTripMs=[Math]::Round(($t1-$t0).TotalMilliseconds)}
        }catch{}
    }
    return $null
}

# ---------------------------------------------------------------- run import hook (called by Import-RcCaseReviewRun)
function Add-TcTimelineRunParts {
    # Adds the 7.4 sources of one run to $Recs (a List) and $Parts; applies the clock notes to everything from the run.
    param($Case,[string]$Run,$Recs,$Parts)
    $add={param([string]$What,[scriptblock]$Do) try{$x=@(& $Do);foreach($y in $x){$Recs.Add($y)};$Parts.Add([pscustomobject]@{Part=$What;Records=$x.Count})}catch{$Parts.Add([pscustomobject]@{Part=$What;Records=('failed: '+$_.Exception.Message)})}}
    $usn=@(Find-TcTlFile $Run 'usn-journal-case-window.jsonl');if($usn.Count){& $add 'Files created, renamed and deleted (USN journal)' {ConvertFrom-TcUsn $Case $usn[0].FullName 'Laptop USN journal'}}
    $mft=@(Find-TcTlFile $Run '*MFTECmd*Output*.csv');if($mft.Count){& $add 'Files created ($MFT, MFTECmd)' {ConvertFrom-TcMftecmd $Case $mft[0].FullName 'Laptop $MFT'}}else{$Parts.Add([pscustomobject]@{Part='Files created ($MFT, MFTECmd)';Records='not read: the forensic toolkit did not run MFTECmd'})}
    $am=@(Find-TcTlFile $Run 'Amcache.hve');if($am.Count){& $add 'Programs Windows recorded (Amcache)' {ConvertFrom-TcAmcache $Case $am[0].FullName 'Laptop Amcache'}}
    $pj=@(Find-TcTlFile $Run 'persistence.json' 1);if($pj.Count){& $add 'Startup items first seen' {ConvertFrom-TcPersistTimeline $Case $pj[0].FullName 'Laptop startup items'}}
    if(Get-Command ConvertFrom-TcLiveTimeline -ErrorAction SilentlyContinue){if(Test-Path -LiteralPath (Join-Path $Run 'live-response')){& $add 'Live response: running, connected and signed in at collection' {ConvertFrom-TcLiveTimeline $Case $Run 'Laptop live response'}}}
    $have=@($Recs | Where-Object {[string]$_.Kind -eq 'Remote session' -and [string]$_.Action -match '^(AnyDesk|TeamViewer)'})
    if(-not $have.Count){& $add 'AnyDesk and TeamViewer connection logs' {ConvertFrom-TcRemoteLogs $Case $Run 'Laptop remote-tool logs'}}
    if(Get-Command Add-TcWinArtifactParts -ErrorAction SilentlyContinue){Add-TcWinArtifactParts $Case $Run $add}   # 7.5: USB, networks, Remote Desktop client
    if(Get-Command Add-TcMacParts -ErrorAction SilentlyContinue){Add-TcMacParts $Case $Run $add}   # 7.5 D2: macOS exchange packages
    if(Get-Command Add-TcLinuxParts -ErrorAction SilentlyContinue){Add-TcLinuxParts $Case $Run $add}   # 7.5 E2: Linux exchange packages
    $ev=Join-Path $Run 'events.csv';$changes=@();if(Test-Path -LiteralPath $ev){$changes=@(Get-TcClockChanges $ev)}
    $check=$null;$meta=Join-Path $Run 'metadata.json';if(Test-Path -LiteralPath $meta){$check=Get-TcTlP (Read-RcJson $meta) 'ClockCheck' $null}
    & $add 'Clock changes and clock check' {Add-TcClockNotes $Case $Recs.ToArray() $changes $check}
}

# ---------------------------------------------------------------- case-level parts: email checks
function Add-TcCaseEmailTimeline {
    param($M,$C)
    $ed=Join-Path $C.Path 'email';$recs=New-Object 'System.Collections.Generic.List[object]'
    if(Test-Path -LiteralPath $ed){foreach($d in @(Get-ChildItem -LiteralPath $ed -Directory)){
        $rj=Join-Path $d.FullName 'report.json';if(-not (Test-Path -LiteralPath $rj)){continue};$rep=Read-TcJsonFile $rj
        $msg=Get-TcCaseProp $rep 'Message' $null;$ver=Get-TcCaseProp $rep 'Verdict' $null
        $o=[DateTimeOffset]::MinValue;if(-not [DateTimeOffset]::TryParse([string](Get-TcCaseProp $msg 'Date' ''),[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$o)){continue}
        $r=New-TcTlRec $M $o.UtcDateTime 'Email' ('Email sent: '+[string](Get-TcCaseProp $msg 'Subject' '')) ('From '+[string](Get-TcCaseProp $msg 'From' '')+'; email check verdict: '+[string](Get-TcCaseProp $ver 'Label' '')+'; time = the message''s Date header') 'Email checks' ('email\'+$d.Name+'\report.json') 'second' ([string](Get-TcCaseProp $msg 'From' ''))
        $r.Side='Outside';$recs.Add($r)}}
    $comp=[string](Get-TcCaseProp $C 'Computer' '');if(-not $comp){$comp=[string]$C.Name}
    return @(Add-RcCollected $M $comp 'email-checks' ('Email checks in case '+[string]$C.Name) $recs.ToArray())
}

# ---------------------------------------------------------------- build and query
function Invoke-TcFastMerge {
    # Update-RcRecords in compiled code (same rules, see TcTimeline.cs RecordMerge). Returns the counts it returns.
    param($Case)
    Import-TcTimelineLib
    $files=New-Object 'System.Collections.Generic.List[string]';$labels=New-Object 'System.Collections.Generic.List[string]'
    foreach($f in @(Get-ChildItem -LiteralPath (Join-Path $Case.Path 'sources') -Filter '*.records.csv' -File -ErrorAction SilentlyContinue | Sort-Object Name)){$files.Add($f.FullName);$labels.Add('source '+$f.Name.Replace('.records.csv',''))}
    foreach($d in @(Get-ChildItem -LiteralPath (Join-Path $Case.Path 'collected') -Directory -ErrorAction SilentlyContinue | Sort-Object Name)){$p=Join-Path $d.FullName 'records.csv';if(Test-Path -LiteralPath $p){$files.Add($p);$labels.Add('collected '+$d.Name)}}
    $ctz=Get-RcTz $Case;$zones=New-Object 'System.Collections.Generic.Dictionary[string,System.TimeZoneInfo]';$words=New-Object 'System.Collections.Generic.Dictionary[string,string]'
    foreach($s in (Get-RcSources $Case)){$z=Resolve-RcZone $Case ([string](Get-RcProp $s 'Zone' ''));$zones[[string]$s.Code]=$z;$words[[string]$s.Code]=$(if($null -ne $z){Get-RcZoneWord $z}else{'not known'})}
    $res=[TraceCore.RecordMerge]::Merge($files.ToArray(),(Join-Path $Case.Path 'records.csv'),[string[]]$script:RcRecordColumns,$ctz,(Get-RcZoneWord $ctz),$zones,$words)
    if($res.Duplicates){Add-RcLog $Case.Path 'merge' ([string]$res.Duplicates+' duplicate record IDs; first kept')}
    if($res.Held){Add-RcLog $Case.Path 'merge' ([string]$res.Held+' records held: their source has no time zone set')}
    Add-RcLog $Case.Path 'merge' ('records.csv rebuilt: '+$res.Records+' records')
    $out=New-Object 'System.Collections.Generic.List[object]'
    for($i=0;$i -lt $files.Count;$i++){$out.Add([pscustomobject]@{From=$labels[$i];Records=$res.PerFile[$i];NeedsChecking=0})}
    return $out.ToArray()
}
function Get-TcTimelineDir {param($M) return (Join-Path $M.Path 'timeline')}
function Update-TcTimelineIndex {
    param($M)
    Import-TcTimelineLib
    $rp=Join-Path $M.Path 'records.csv';if(-not (Test-Path -LiteralPath $rp)){return 0}
    return [TraceCore.TimelineIndex]::Build($rp,(Get-TcTimelineDir $M))
}
function Get-TcCaseRunFolders {
    # Every folder of a linked run that holds an incident trace (events.csv or events.json), oldest first.
    param($C)
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($r in @(Get-TcCaseRuns $C)){$p=[string]$r.Path;if(-not $p -or -not (Test-Path -LiteralPath $p)){continue}
        foreach($d in @(@(Get-Item -LiteralPath $p)+@(Get-ChildItem -LiteralPath $p -Directory -ErrorAction SilentlyContinue))){
            $isPkg=(Get-Command Get-TcPackageOs -ErrorAction SilentlyContinue) -and @('macos','linux') -contains (Get-TcPackageOs $d.FullName)   # 7.5: macOS/Linux packages have no events.csv
            if($isPkg -or (Test-Path -LiteralPath (Join-Path $d.FullName 'events.csv')) -or (Test-Path -LiteralPath (Join-Path $d.FullName 'events.json'))){if(-not ($out | Where-Object {$_.FullName -eq $d.FullName})){$out.Add($d)}}}}
    return @($out | Sort-Object LastWriteTime)
}
function Invoke-UiTimelineBuild {
    # Reads every run of the case into the matter timeline, adds the case's email checks, merges and re-indexes.
    param($A)
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case);$m=Get-TcMatter ([string]$A.Matter)
    $runs=New-Object 'System.Collections.Generic.List[object]'
    foreach($d in (Get-TcCaseRunFolders $c)){
        $cmp=[string](Get-TcCaseProp $c 'Computer' '');if((Get-Command Get-TcPackageOs -ErrorAction SilentlyContinue) -and @('macos','linux') -contains (Get-TcPackageOs $d.FullName)){$dv=Get-TcPackageDevice $d.FullName;if($dv){$cmp=$dv}}
        try{$x=Import-RcCaseReviewRun $m $d.FullName $cmp;$runs.Add([pscustomobject]@{Run=$d.Name;Records=$x.Records;Parts=@($x.Parts)})}
        catch{$runs.Add([pscustomobject]@{Run=$d.Name;Records=0;Parts=@([pscustomobject]@{Part='Run';Records=('failed: '+$_.Exception.Message)})})}
    }
    $em=@(Add-TcCaseEmailTimeline $m $c)
    $m3=@();if(Get-Command Add-TcCaseM365 -ErrorAction SilentlyContinue){try{$m3=@(Add-TcCaseM365 $m $c)}catch{$m3=@([pscustomobject]@{Collection='all';Records=('failed: '+$_.Exception.Message)})}}
    $imp=@();if(Get-Command Add-TcCaseImports -ErrorAction SilentlyContinue){try{$imp=@(Add-TcCaseImports $m $c)}catch{$imp=@([pscustomobject]@{Import='all';Records=('failed: '+$_.Exception.Message)})}}
    if(Get-Command Sync-TcAcquisitions -ErrorAction SilentlyContinue){try{[void](Sync-TcAcquisitions $c)}catch{}}
    $counts=@(Update-RcRecords $m)
    $n=Update-TcTimelineIndex $m
    try{[void](Add-TcCustody $c.Path 'Timeline built' ([string]$runs.Count+' run(s), '+[string]$n+' records indexed') '')}catch{}
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject ([pscustomobject]@{Runs=$runs.ToArray();Email=$em.Count;Imports=$imp;M365=$m3;Indexed=$n;Sources=$counts;Window=@([string](Get-TcTlP $m 'PeriodStart' ''),[string](Get-TcTlP $m 'PeriodEnd' ''))}) -Depth 6)}
}
function Get-TcTimelineQuery {
    param($M,$A)
    Import-TcTimelineLib
    $tz=Get-RcTz $M
    $toUtc={param([string]$s) if(-not $s){return ''};$d=[datetime]::ParseExact($s.Replace('T',' '),'yyyy-MM-dd HH:mm:ss',$null);if($tz.IsInvalidTime($d)){$d=$d.AddHours(1)};return ([TimeZoneInfo]::ConvertTimeToUtc($d,$tz)).ToString('yyyy-MM-dd HH:mm:ss')}
    $f=[string](Get-TcTlP $A 'From' '');$t=[string](Get-TcTlP $A 'To' '')
    if($f.Length -eq 10){$f+=' 00:00:00'};if($t.Length -eq 10){$t+=' 23:59:59'};if($f.Length -eq 16){$f+=':00'};if($t.Length -eq 16){$t+=':59'}
    $arr={param($v) @(@($v) | Where-Object {$_} | ForEach-Object {[string]$_})}
    $page=[int](Get-TcTlP $A 'Page' 1);$size=[int](Get-TcTlP $A 'PageSize' 200);if($page -lt 1){$page=1};if($size -lt 1 -or $size -gt 2000){$size=200}
    $bucket=@{hour=13;day=10;minute=16}[[string](Get-TcTlP $A 'Bucket' 'hour')];if(-not $bucket){$bucket=13}
    $sw=[Diagnostics.Stopwatch]::StartNew()
    $q=[TraceCore.TimelineIndex]::Query((Get-TcTimelineDir $M),(& $toUtc $f),(& $toUtc $t),[string[]](& $arr (Get-TcTlP $A 'Kinds' $null)),[string[]](& $arr (Get-TcTlP $A 'Sources' $null)),[string[]](& $arr (Get-TcTlP $A 'Accounts' $null)),[string[]](& $arr (Get-TcTlP $A 'Computers' $null)),[string](Get-TcTlP $A 'Program' ''),[string](Get-TcTlP $A 'Text' ''),[bool](Get-TcTlP $A 'IncludeHeld' $false),($page-1)*$size,$size,$bucket)
    $cols=[TraceCore.TimelineIndex]::Columns
    $rows=New-Object 'System.Collections.Generic.List[object]'
    foreach($o in $q.Rows){$h=[ordered]@{};for($i=1;$i -lt $cols.Count;$i++){$h[$cols[$i]]=$o[$i]};$rows.Add([pscustomobject]$h)}
    $buckets=New-Object 'System.Collections.Generic.List[object]'
    foreach($k in $q.Buckets.Keys){if($k -eq 'held'){$buckets.Add(@('held',$q.Buckets[$k]));continue}
        $ks=$(if($k.Length -eq 10){$k+' 00:00'}elseif($k.Length -eq 13){$k+':00'}else{$k.Substring(0,16)});$u=[datetime]::ParseExact($ks,'yyyy-MM-dd HH:mm',$null)
        $buckets.Add(@((Format-RcTime ([TimeZoneInfo]::ConvertTimeFromUtc([datetime]::SpecifyKind($u,'Utc'),$tz))).Substring(0,16),$q.Buckets[$k]))}
    $facet={param($d) @($d.Keys | Where-Object {$_} | Sort-Object @{e={$d[$_]};Descending=$true},@{e={$_}} | Select-Object -First 50 | ForEach-Object {,@($_,$d[$_])})}
    return [pscustomobject]@{Total=$q.Total;Page=$page;PageSize=$size;Rows=$rows.ToArray();Buckets=$buckets.ToArray();Kinds=@(& $facet $q.Kinds);Sources=@(& $facet $q.Sources);Accounts=@(& $facet $q.Accounts);Computers=@(& $facet $q.Computers);Scanned=$q.Scanned;Ms=$sw.ElapsedMilliseconds;Zone=(Get-RcZoneWord $tz)}
}
function Get-UiTimelineQuery {
    param($A)
    $m=Get-TcMatter ([string]$A.Matter)
    $q=Get-TcTimelineQuery $m $A
    if([string](Get-TcTlP $A 'Case' '')){$c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case);$q | Add-Member -NotePropertyName Marks -NotePropertyValue ([pscustomobject](Read-TcTlMarks $c));$q | Add-Member -NotePropertyName CaseName -NotePropertyValue ([string]$c.Name)
        $q | Add-Member -NotePropertyName Built -NotePropertyValue (Test-Path -LiteralPath (Join-Path (Get-TcTimelineDir $m) 'timeline.tsv'))}
    $q | Add-Member -NotePropertyName MatterName -NotePropertyValue ([string]$m.Name);$q | Add-Member -NotePropertyName Window -NotePropertyValue @([string](Get-TcTlP $m 'PeriodStart' ''),[string](Get-TcTlP $m 'PeriodEnd' ''))
    $q | Add-Member -NotePropertyName Tags -NotePropertyValue $script:TcTlTags
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject $q -Depth 6)}
}

# ---------------------------------------------------------------- the examiner's marks: pins, tags, notes (per case)
# case\timeline-marks.json: { "<RecordId>": { Pinned, Tags[], Note, When, Who } }. Marks never change a record.
$script:TcTlTags=@('Key event','Attacker','User','Our IT','Follow up')
function Read-TcTlMarks {
    param($C)
    $p=Join-Path $C.Path 'timeline-marks.json';$h=[ordered]@{}
    if(Test-Path -LiteralPath $p){$j=[IO.File]::ReadAllText($p) | ConvertFrom-Json;if($null -ne $j){foreach($pp in $j.PSObject.Properties){$h[$pp.Name]=$pp.Value}}}
    return $h
}
function Save-TcTlMarks {param($C,$H) [IO.File]::WriteAllText((Join-Path $C.Path 'timeline-marks.json'),(ConvertTo-Json -InputObject ([pscustomobject]$H) -Depth 5),(New-Object Text.UTF8Encoding $false))}
function Invoke-UiTimelineMark {
    param($A)
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case);$id=[string]$A.RecordId;if(-not $id){throw 'No record given.'}
    $h=Read-TcTlMarks $c;$old=$(if($h.Contains($id)){$h[$id]}else{$null})
    $pin=[bool](Get-TcTlP $old 'Pinned' $false);$tags=@(Get-TcTlP $old 'Tags' @());$note=[string](Get-TcTlP $old 'Note' '')
    if($A.PSObject.Properties['Pinned']){$pin=[bool]$A.Pinned}
    if($A.PSObject.Properties['Tags']){$tags=@(@($A.Tags) | Where-Object {$script:TcTlTags -contains [string]$_} | ForEach-Object {[string]$_} | Select-Object -Unique)}
    if($A.PSObject.Properties['Note']){$note=([string]$A.Note);if($note.Length -gt 4000){$note=$note.Substring(0,4000)}}
    $was=[bool](Get-TcTlP $old 'Pinned' $false)
    if(-not $pin -and -not $tags.Count -and -not $note){if($h.Contains($id)){$h.Remove($id)}}
    else{$h[$id]=[pscustomobject]@{Pinned=$pin;Tags=@($tags);Note=$note;When=(Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss');Who=(Get-TcCustodyWho)}}
    Save-TcTlMarks $c $h
    if($pin -ne $was){try{[void](Add-TcCustody $c.Path $(if($pin){'Record pinned'}else{'Record unpinned'}) $id '')}catch{}}
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject ([pscustomobject]$h) -Depth 5)}
}

# ---------------------------------------------------------------- evidence pack for police and insurers
function Invoke-UiTimelineExport {
    # Reports\<matter>\evidence-pack_<case>_<time>\ : README.txt, timeline.csv (every record), key-records.pdf (pinned and
    # flagged records with notes), sources-sha256.csv, custody.jsonl (+ its check), SHA256SUMS.txt over the pack.
    param($A)
    Import-TcTimelineLib
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case);$m=Get-TcMatter ([string]$A.Matter);$tz=Get-RcTz $m;$zw=Get-RcZoneWord $tz
    $tl=Get-TcTimelineDir $m;if(-not (Test-Path -LiteralPath (Join-Path $tl 'timeline.tsv'))){throw 'Build the timeline first.'}
    $root=$(if($env:RAR_DATA -and (Test-Path -LiteralPath $env:RAR_DATA)){$env:RAR_DATA}else{Split-Path (Get-TcCasesRoot) -Parent})
    $stamp=(Get-Date).ToString('yyyyMMdd-HHmmss');$dir=Join-Path $root ('Reports\'+(Split-Path $m.Path -Leaf)+'\evidence-pack_'+(Get-RcSlug ([string]$c.Name))+'_'+$stamp)
    [void](New-Item -ItemType Directory -Force -Path $dir)
    $marks=Read-TcTlMarks $c;$md=New-Object 'System.Collections.Generic.Dictionary[string,string[]]'
    foreach($k in $marks.Keys){$x=$marks[$k];$md[$k]=[string[]]@($(if([bool](Get-TcTlP $x 'Pinned' $false)){'yes'}else{''}),((@(Get-TcTlP $x 'Tags' @())) -join '; '),[string](Get-TcTlP $x 'Note' ''))}
    $n=[TraceCore.TimelineIndex]::ExportCsv($tl,(Join-Path $dir 'timeline.csv'),$zw,$md)
    # sources and their hashes: every file of every linked run, the matter's own source files
    $src=New-Object 'System.Collections.Generic.List[object]'
    $hashOne={param([string]$what,[IO.FileInfo]$f,[string]$base) $h='';$note=''
        try{if($f.Length -le 4GB){$h=(Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}else{$note='over 4 GB: hash it separately'}}catch{$note=('not readable: '+$_.Exception.Message)}
        $src.Add([pscustomobject]@{Group=$what;File=$f.FullName.Substring($base.Length).TrimStart('\','/');Bytes=$f.Length;Modified=$f.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm:ss');SHA256=$h;Note=$note})}
    foreach($d in (Get-TcCaseRunFolders $c)){foreach($f in @(Get-ChildItem -LiteralPath $d.FullName -File -Recurse -ErrorAction SilentlyContinue | Sort-Object FullName)){& $hashOne ('Run '+$d.Name) $f $d.FullName}}
    $sd=Join-Path $m.Path 'sources';if(Test-Path -LiteralPath $sd){foreach($f in @(Get-ChildItem -LiteralPath $sd -File | Where-Object {$_.Name -notlike '*.records.csv'} | Sort-Object Name)){& $hashOne 'Matter source' $f $sd}}
    $src | Export-Csv -LiteralPath (Join-Path $dir 'sources-sha256.csv') -NoTypeInformation -Encoding UTF8
    $cvm=$null;if(Get-Command Get-TcCoverageModel -ErrorAction SilentlyContinue){try{$cvm=Get-TcCoverageModel $c $m}catch{$cvm=$null}}
    if($null -ne $cvm -and -not $cvm.NoRun){
        $cr=New-Object 'System.Collections.Generic.List[object]'
        foreach($x in @($cvm.Sources)){$cr.Add([pscustomobject]@{Area='Source';Item=$x.Name;Status=$x.Status;Result=$x.Text;From=$x.From;To=$x.To;Detail=((@($x.Rows) | ForEach-Object {$_[0]+': '+$_[1]}) -join '; ');Advice=$x.Advice})}
        foreach($x in @($cvm.Settings)){$cr.Add([pscustomobject]@{Area='Logging setting';Item=$x.Name;Status=$(if($x.Bad){'off'}else{'ok'});Result=$x.State;From='';To='';Detail=$x.Meaning;Advice=$x.Advice})}
        foreach($x in @($cvm.Av)){$cr.Add([pscustomobject]@{Area='Security software';Item=$x.Tool;Status=$x.State;Result=$x.Result;From=$x.When;To='';Detail=((@($x.Rows) | ForEach-Object {$_[0]+': '+$_[1]}) -join '; ');Advice=$x.Product})}
        $cr | Export-Csv -LiteralPath (Join-Path $dir 'coverage.csv') -NoTypeInformation -Encoding UTF8
    }
    $acqs=New-Object 'System.Collections.Generic.List[object]'
    if(Get-Command Read-TcAcquisitions -ErrorAction SilentlyContinue){try{[void](Sync-TcAcquisitions $c)}catch{}
        $adirs=@(Get-TcCaseRunFolders $c);if(Get-Command Get-TcM365Runs -ErrorAction SilentlyContinue){$adirs+=@(Get-TcM365Runs $c)}
        foreach($d in $adirs){foreach($a in (Read-TcAcquisitions $d.FullName)){
            $fl=@(@(Get-TcTlP $a 'Files' @()) | ForEach-Object {$_});if(-not $fl.Count){$fl=@([pscustomobject]@{File='';Sha256=''})}
            foreach($f in $fl){$acqs.Add([pscustomobject]@{Acquisition=[string]$a.Id;Kind=[string]$a.Kind;Computer=[string]$a.Computer;Operator=[string]$a.Operator;StartUtc=[string]$a.StartUtc;EndUtc=[string]$a.EndUtc;Method=[string]$a.Method;Tool=[string](Get-TcTlP $a 'Tool' '');ChangedThePc=[string](Get-TcTlP $a 'ChangedThePc' '');File=$(if([string]$f.File){'runs\'+$d.Name+'\'+[string]$f.File}else{''});Sha256=[string]$f.Sha256;Notes=((@(Get-TcTlP $a 'Notes' @())) -join '; ')})}}}}
    if($acqs.Count){$acqs | Export-Csv -LiteralPath (Join-Path $dir 'acquisitions.csv') -NoTypeInformation -Encoding UTF8}
    if(Get-Command Get-TcImports -ErrorAction SilentlyContinue){$imr=@(foreach($im in (Get-TcImports $c)){foreach($f in @($im.Files)){[pscustomobject]@{Import=[string]$im.Id;Imported=[string]$im.When;ImportedBy=[string]$im.ImportedBy;RanBy=[string]$im.RanBy;On=[string]$im.On;File=[string]$f.Name;Original=[string]$f.Original;Format=[string]$f.FormatName;Records=[string]$f.Rows;Size=[string]$f.Size;Sha256=[string]$f.Sha256}}})
        if($imr.Count){$imr | Export-Csv -LiteralPath (Join-Path $dir 'imports.csv') -NoTypeInformation -Encoding UTF8}}
    $m3r=@();if(Get-Command Get-TcM365PackRows -ErrorAction SilentlyContinue){try{$m3r=@(Get-TcM365PackRows $c)}catch{$m3r=@()}}
    if($m3r.Count){$m3r | Export-Csv -LiteralPath (Join-Path $dir 'm365-collections.csv') -NoTypeInformation -Encoding UTF8}
    $cx=$null;if(Get-Command Get-TcCompromiseModel -ErrorAction SilentlyContinue){try{$cx=Get-TcCompromiseModel $c $m}catch{$cx=$null}}
    if($null -ne $cx -and -not $cx.NoRun){$cxe=@{};foreach($e in @($cx.Evidence)){$cxe[[string]$e.Id]=$e}
        $cxr=New-Object 'System.Collections.Generic.List[object]'
        foreach($p in @($cx.Parts)){$ids=@($p.Ev);if(-not $ids.Count){$ids=@('')}
            foreach($i in $ids){$e=$cxe[$i];$cxr.Add([pscustomobject]@{Question=[string]$p.Q;Confidence=[string]$p.V;Answer=[string]$p.Answer;WhyNotHigher=[string]$p.Limit;Techniques=((@($p.Tech) | ForEach-Object {[string]$_[0]}) -join ' ');When=$(if($e){[string]$e.When}else{''});Evidence=$(if($e){[string]$e.What}else{''});Detail=$(if($e){[string]$e.Detail}else{''});Source=$(if($e){[string]$e.Src}else{''});WhyItCounts=$(if($e){[string]$e.Why}else{''});FalseAlarm=$(if($e){[string]$e.False}else{''});Record=$(if($e){[string]$e.Ref}else{''})})}}
        $cxr | Export-Csv -LiteralPath (Join-Path $dir 'compromise-check.csv') -NoTypeInformation -Encoding UTF8}
    $cu=Read-TcCustody $c.Path;if(Test-Path -LiteralPath (Join-Path $c.Path 'custody.jsonl')){Copy-Item -LiteralPath (Join-Path $c.Path 'custody.jsonl') -Destination (Join-Path $dir 'custody.jsonl')}
    # key records: pinned first, then records the timeline flagged (clock, back-dated, held), at most 400
    $pinned=@($marks.Keys | Where-Object {[bool](Get-TcTlP $marks[$_] 'Pinned' $false)})
    $rows=@([TraceCore.TimelineIndex]::Pick($tl,[string[]]$pinned))
    $flag=[TraceCore.TimelineIndex]::Query($tl,'','',$null,$null,$null,$null,'','',$false,0,400,13)
    $flagged=@($flag.Rows | Where-Object {$_[13] -match 'here \(|back-dated|clock-change hour' -or $_[4] -eq 'Clock change'} | Where-Object {$pinned -notcontains $_[12]})
    $auth=Get-TcAuthority $m;$cons=Get-TcConsent $c
    $pdf=Join-Path $dir 'key-records.pdf'
    if(-not (Get-Command New-ReviewPdf -ErrorAction SilentlyContinue)){. (Join-Path $(if($env:RAR_ROOT){$env:RAR_ROOT}else{$PSScriptRoot}) 'Pdf-Writer.ps1')}
    try{
        $D=New-ReviewPdf $pdf ('Evidence pack: '+[string]$c.Name) (Join-Path $(if($env:RAR_ROOT){$env:RAR_ROOT}else{$PSScriptRoot}) 'pdf-font-widths.json');$D.Brand='TRACECORE / EVIDENCE PACK';$D.Continued='Evidence pack (continued)'
        Add-ReviewPdfPage $D ('Evidence pack: '+[string]$c.Name) ([string]$m.Name+' - exported '+(Get-Date).ToString('d MMM yyyy HH:mm')+' '+$zw+' time')
        Add-PdfHeading $D 'What this pack is'
        Add-PdfParagraph $D ('A timeline of '+$n+' records gathered by traceCORE from '+@(Get-TcCaseRunFolders $c).Count+' collection run(s) and the matter''s outside sources, for '+[string]$c.Name+'. Times are shown in '+$zw+' time; every record also keeps its UTC time and the time exactly as its source showed it. Nothing in the evidence was changed: notes and pins are the examiner''s, kept beside the records.')
        Add-PdfParagraph $D ('Matter period: '+[string](Get-TcTlP $m 'PeriodStart' '')+' to '+[string](Get-TcTlP $m 'PeriodEnd' '')+'. Authority: '+(Format-TcAuthorityText $auth)+'. Consent: '+(Format-TcConsentText $cons)+'.')
        Add-PdfParagraph $D ('Custody log: '+$cu.Count+' entries, '+$(if($cu.Ok){'hash chain checks out'}else{'CHAIN BROKEN at entry '+$cu.BrokenAt+': '+$cu.Problem})+'. Source files hashed: '+$src.Count+'. Every file in this pack is listed with its SHA-256 in SHA256SUMS.txt.')
        if($acqs.Count){Add-PdfHeading $D 'How the evidence was collected'
            foreach($g in @($acqs | Group-Object Acquisition)){$a=$g.Group[0];Add-PdfParagraph $D ($a.Kind+' on '+$a.Computer+', '+$a.StartUtc+' to '+$a.EndUtc+' UTC, by '+$a.Operator) 9.5 '#123047' $true 0 2
                Add-PdfParagraph $D ($a.Method+'. Tool: '+$a.Tool+'. '+@($g.Group | Where-Object {$_.File}).Count+' file(s), each listed with its SHA-256 in acquisitions.csv.'+$(if($a.Notes){' '+$a.Notes}else{''})) 8.5 '#536677' $false 10 6}}
        if($m3r.Count){Add-PdfHeading $D 'Microsoft 365'
            Add-PdfParagraph $D 'Collected read only through Microsoft Graph after the client''s administrator signed in; nothing in the tenant was changed. An item that could not be collected is listed with Microsoft''s reason: where an item is missing, finding nothing in it does not show that nothing happened.' 9 '#536677'
            foreach($g in @($m3r | Group-Object Collection)){$a=$g.Group[0];Add-PdfParagraph $D ('Collection '+$a.Collection+' ('+$a.Acquisition+'): '+$a.Tenant+', '+$a.From+' to '+$a.To+', signed in as '+$a.SignedInAs+', by '+$a.Examiner) 9.5 '#123047' $true 0 2
                foreach($x in $g.Group){Add-PdfParagraph $D ($x.Item+': '+$(if($x.State -eq 'ok'){$x.Count+' collected'}else{'not collected'+$(if($x.Note){' - '+$x.Note}else{''})})+$(if($x.State -eq 'ok' -and $x.Note){' ('+$x.Note+')'}else{''})) 8.5 $(if($x.State -eq 'ok'){'#333333'}else{'#8a1a10'}) $false 10 1}
                $D.Y+=4}}
        if($null -ne $cx -and -not $cx.NoRun){Add-PdfHeading $D 'Compromise check'
            $cxw=@{confirmed='CONFIRMED';likely='LIKELY';possible='POSSIBLE';clear='CLEAR';unknown='CAN''T TELL'}
            Add-PdfParagraph $D ($cxw[[string]$cx.Overall]+': '+[string]$cx.Headline) 10 '#7a140c' $true 0 4
            Add-PdfParagraph $D ([string]$cx.Basis+' '+[string]$cx.Gaps+'.') 8.5 '#536677'
            foreach($p in @($cx.Parts)){Add-PdfParagraph $D ([string]$p.Q+' '+$cxw[[string]$p.V]) 9.5 '#123047' $true 0 2
                Add-PdfParagraph $D ([string]$p.Answer+$(if([string]$p.Limit){' Why not higher: '+[string]$p.Limit}else{''})+$(if(@($p.Tech).Count){' ATT&CK: '+((@($p.Tech) | ForEach-Object {[string]$_[0]+' '+[string]$_[1]}) -join '; ')+'.'}else{''})) 8.5 '#333333' $false 10 2
                foreach($i in @($p.Ev | Select-Object -First 8)){$e=$cxe[$i];Add-PdfParagraph $D ($(if($e.When){$e.When+'  '}else{''})+$e.What+' - '+$e.Detail+' ('+$e.Src+')') 8 '#536677' $false 20 1}}
            Add-PdfParagraph $D 'Every answer, with each piece of evidence, why it counts and what a false alarm would look like, is in compromise-check.csv.' 8 '#536677' $false 0 8}
        Add-PdfHeading $D ('Records the examiner pinned ('+$rows.Count+')')
        if(-not $rows.Count){Add-PdfParagraph $D 'None pinned.'}
        foreach($r in $rows){$mk=$marks[$r[12]]
            Add-PdfParagraph $D ($r[2]+' - '+$r[4]+' - '+$r[9]) 9.5 '#123047' $true 0 2
            Add-PdfParagraph $D ((@('UTC '+$r[1],$(if($r[7]){'account '+$r[7]}else{''}),'source '+$r[11]+' / '+$r[16],'record '+$r[12]) | Where-Object {$_}) -join ' - ') 8 '#536677' $false 10 2
            if($r[13]){Add-PdfParagraph $D ('Time note: '+$r[13]) 8 '#8a5a00' $false 10 2}
            $tg=(@(Get-TcTlP $mk 'Tags' @())) -join ', ';$nt=[string](Get-TcTlP $mk 'Note' '')
            if($tg -or $nt){Add-PdfParagraph $D ('Examiner: '+$(if($tg){'['+$tg+'] '}else{''})+$nt) 8.5 '#123047' $false 10 6}else{$D.Y+=4}}
        Add-PdfHeading $D ('Records with a time warning ('+$flagged.Count+')')
        Add-PdfParagraph $D 'Clock changes, back-dated files and records written while the computer''s clock was wrong. Each keeps the time its source wrote; the note says what the real time was likely to be.' 9 '#536677'
        foreach($r in @($flagged | Select-Object -First 200)){Add-PdfParagraph $D ($r[2]+' - '+$r[4]+' - '+$r[9]) 9 '#123047' $false 0 1;if($r[13]){Add-PdfParagraph $D $r[13] 8 '#8a5a00' $false 10 5}}
        if($null -ne $cvm -and -not $cvm.NoRun){
            Add-PdfHeading $D 'What the evidence covers'
            Add-PdfParagraph $D 'How far back each source reached when it was collected, which logging was switched off, and what the security software did during collection. Where a source starts after the incident window opened or was switched off, finding nothing there does not show that nothing happened.' 9 '#536677'
            foreach($x in @($cvm.Sources)){Add-PdfParagraph $D ($x.Name+' - '+$x.Text+$(if($x.From){' (records '+$x.From+' to '+$x.To+')'}else{''})) 9 $(if($x.Status -eq 'ok'){'#123047'}else{'#8a1a10'}) ($x.Status -ne 'ok') 0 2}
            $D.Y+=4
            foreach($x in @($cvm.Settings)){Add-PdfParagraph $D ($x.Name+': '+$x.State+' - '+$x.Meaning) 8.5 $(if($x.Bad){'#8a5a00'}else{'#123047'}) $false 0 2}
            $D.Y+=4;Add-PdfParagraph $D $cvm.AvNote 8.5 '#123047' $false 0 2
            foreach($x in @($cvm.Av)){Add-PdfParagraph $D ($x.Tool+': '+$x.Result+$(if($x.When){' ('+$x.When+')'}else{''})) 8.5 '#536677' $false 10 2}
        }
        Add-PdfHeading $D 'How to check this pack'
        Add-PdfParagraph $D 'Run "Get-FileHash -Algorithm SHA256" (Windows) or "sha256sum -c SHA256SUMS.txt" on each file and compare with SHA256SUMS.txt. The SHA-256 of SHA256SUMS.txt itself is recorded in the case custody log as "Evidence pack exported". timeline.csv opens in Excel; cells that start with = + - @ have a leading apostrophe so they cannot run as formulas.'
        Save-ReviewPdf $D | Out-Null
    }catch{[IO.File]::WriteAllText((Join-Path $dir 'key-records-PDF-FAILED.txt'),('The PDF could not be written: '+$_.Exception.Message))}
    $dpin=$null;if(Get-Command Add-TcDefinitionPin -ErrorAction SilentlyContinue){try{$dpin=Add-TcDefinitionPin $c.Path 'Evidence pack exported'}catch{}}
    $readme=@(
        'traceCORE evidence pack','',
        ('Case:      '+[string]$c.Name),('Matter:    '+[string]$m.Name),('Exported:  '+(Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')+' UTC by '+(Get-TcCustodyWho)),
        ('Time zone: times are shown in '+$zw+' time ('+$tz.Id+'); every record also carries UTC.'),
        $(if($null -ne $dpin){'Definitions: artifact definitions '+[string]$dpin.Version+' (content SHA-256 '+[string]$dpin.ContentSha256+'), pinned to this case '+[string]$dpin.PinnedUtc}else{'Definitions: none pinned'}),'',
        'Files',
        '  key-records.pdf      summary, the records the examiner pinned (with notes) and every record with a time warning',
        ('  timeline.csv         all '+$n+' records, oldest first: time, UTC, what happened, account, source and where in it, record ID'),
        '  sources-sha256.csv   every source file the timeline was built from, with size and SHA-256',
        '  coverage.csv         how far back each source reached, which logging was off, what the security software did',
        '  acquisitions.csv     each collection (live response, memory capture): method, tool, operator, times, files and SHA-256',
        '  compromise-check.csv the three questions (accessed? how? still here?) with confidence, ATT&CK techniques and the evidence',
        '  m365-collections.csv each Microsoft 365 collection: tenant, who signed in, range, and every item with its count or why it is missing',
        '  imports.csv          tool output imported into the case (Hayabusa, Chainsaw, Plaso, KAPE): who ran it, on what, SHA-256',
        '  custody.jsonl        the case custody log (hash-chained: each entry includes the hash of the one before)',
        '  SHA256SUMS.txt       SHA-256 of every file in this folder','',
        'Notes',
        '  Records are never edited. A record written while the computer clock was wrong keeps that time; its "Time note"',
        '  gives the likely real time and the event that shows the clock change.',
        '  "Held" records come from a source whose time zone is not known yet; they are listed but not placed against others.',
        '  traceCORE shows what accounts and programs did; it does not prove who sat at the keyboard.')
    [IO.File]::WriteAllLines((Join-Path $dir 'README.txt'),[string[]]$readme,(New-Object Text.UTF8Encoding $false))
    $sums=@(Get-ChildItem -LiteralPath $dir -File | Where-Object {$_.Name -ne 'SHA256SUMS.txt'} | Sort-Object Name | ForEach-Object {(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()+'  '+$_.Name})
    [IO.File]::WriteAllLines((Join-Path $dir 'SHA256SUMS.txt'),[string[]]$sums,(New-Object Text.UTF8Encoding $false))
    $sumHash=(Get-FileHash -LiteralPath (Join-Path $dir 'SHA256SUMS.txt') -Algorithm SHA256).Hash.ToLowerInvariant()
    [void](Add-TcCustody $c.Path 'Evidence pack exported' ($dir+' (SHA256SUMS.txt '+$sumHash+')') ([string]$n+' records, '+$rows.Count+' pinned'))
    return [pscustomobject]@{Path=$dir;Records=$n;Pinned=$rows.Count;Flagged=$flagged.Count;Sources=$src.Count;SumsSha256=$sumHash;CustodyOk=$cu.Ok}
}
