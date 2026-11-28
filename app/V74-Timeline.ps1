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
    $have=@($Recs | Where-Object {[string]$_.Kind -eq 'Remote session' -and [string]$_.Action -match '^(AnyDesk|TeamViewer)'})
    if(-not $have.Count){& $add 'AnyDesk and TeamViewer connection logs' {ConvertFrom-TcRemoteLogs $Case $Run 'Laptop remote-tool logs'}}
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
            if((Test-Path -LiteralPath (Join-Path $d.FullName 'events.csv')) -or (Test-Path -LiteralPath (Join-Path $d.FullName 'events.json'))){if(-not ($out | Where-Object {$_.FullName -eq $d.FullName})){$out.Add($d)}}}}
    return @($out | Sort-Object LastWriteTime)
}
function Invoke-UiTimelineBuild {
    # Reads every run of the case into the matter timeline, adds the case's email checks, merges and re-indexes.
    param($A)
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case);$m=Get-TcMatter ([string]$A.Matter)
    $runs=New-Object 'System.Collections.Generic.List[object]'
    foreach($d in (Get-TcCaseRunFolders $c)){
        try{$x=Import-RcCaseReviewRun $m $d.FullName ([string](Get-TcCaseProp $c 'Computer' ''));$runs.Add([pscustomobject]@{Run=$d.Name;Records=$x.Records;Parts=@($x.Parts)})}
        catch{$runs.Add([pscustomobject]@{Run=$d.Name;Records=0;Parts=@([pscustomobject]@{Part='Run';Records=('failed: '+$_.Exception.Message)})})}
    }
    $em=@(Add-TcCaseEmailTimeline $m $c)
    $counts=@(Update-RcRecords $m)
    $n=Update-TcTimelineIndex $m
    try{[void](Add-TcCustody $c.Path 'Timeline built' ([string]$runs.Count+' run(s), '+[string]$n+' records indexed') '')}catch{}
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject ([pscustomobject]@{Runs=$runs.ToArray();Email=$em.Count;Indexed=$n;Sources=$counts}) -Depth 6)}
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
    $facet={param($d) @($d.Keys | Sort-Object @{e={$d[$_]};Descending=$true},@{e={$_}} | Select-Object -First 50 | ForEach-Object {,@($_,$d[$_])})}
    return [pscustomobject]@{Total=$q.Total;Page=$page;PageSize=$size;Rows=$rows.ToArray();Buckets=$buckets.ToArray();Kinds=@(& $facet $q.Kinds);Sources=@(& $facet $q.Sources);Accounts=@(& $facet $q.Accounts);Computers=@(& $facet $q.Computers);Scanned=$q.Scanned;Ms=$sw.ElapsedMilliseconds;Zone=(Get-RcZoneWord $tz)}
}
function Get-UiTimelineQuery {
    param($A)
    $m=Get-TcMatter ([string]$A.Matter)
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject (Get-TcTimelineQuery $m $A) -Depth 6)}
}
