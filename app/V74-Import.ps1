# traceCORE 7.4 - Import tool output (Hayabusa, Chainsaw, Plaso, KAPE / Eric Zimmerman tools).
#
# Reads the OUTPUT of other tools into a case; it never runs them. Every file is recognised by its columns, not by its
# name. Before anything is read for the case, the originals are copied into <case>\imports\<id>\files\, made read-only
# and hashed; import.json records who ran the tool, on what, who imported it and every file's SHA-256, and the import
# goes into the custody log. The timeline build reads the copies (Add-TcCaseImports), never the originals.
# Rule hits (Hayabusa, Chainsaw) become "Detection" records: leads, not proof. The compromise check counts them as
# "possible" at most on their own.
# Times: Hayabusa keeps its offset; Chainsaw, Plaso (UTC only) and the Eric Zimmerman tools write UTC.

$script:TcImNames=@{'hayabusa-csv'='Hayabusa timeline';'hayabusa-jsonl'='Hayabusa timeline (JSONL)';'chainsaw-csv'='Chainsaw hunt';'chainsaw-json'='Chainsaw hunt (JSON)';'plaso-l2tcsv'='Plaso psort (l2tcsv)';'plaso-dynamic'='Plaso psort (dynamic)';'evtxecmd'='KAPE - EvtxECmd';'pecmd'='KAPE - PECmd';'amcache'='KAPE - AmcacheParser';'appcompat'='KAPE - AppCompatCacheParser';'lecmd'='KAPE - LECmd';'jlecmd'='KAPE - JLECmd';'mftecmd'='KAPE - MFTECmd'}
$script:TcImTool=@{'hayabusa-csv'='Hayabusa';'hayabusa-jsonl'='Hayabusa';'chainsaw-csv'='Chainsaw';'chainsaw-json'='Chainsaw';'plaso-l2tcsv'='Plaso';'plaso-dynamic'='Plaso';'evtxecmd'='EvtxECmd';'pecmd'='PECmd';'amcache'='AmcacheParser';'appcompat'='AppCompatCacheParser';'lecmd'='LECmd';'jlecmd'='JLECmd';'mftecmd'='MFTECmd'}
$script:TcImLevel=@{crit='critical';critical='critical';high='high';med='medium';medium='medium';low='low';info='informational';informational='informational'}
$script:TcImMaxFiles=200
. (Join-Path $PSScriptRoot 'V75-CloudImport.ps1')

function Get-TcImP {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N] -and $null -ne $O.$N){return $O.$N};return $D}
function Read-TcImFirstLine {
    param([string]$Path)
    $sr=New-Object IO.StreamReader($Path,[Text.Encoding]::UTF8,$true)
    try{while(-not $sr.EndOfStream){$l=$sr.ReadLine();if($l.Trim()){return $l}};return ''}finally{$sr.Dispose()}
}
function Read-TcImCsv {param([string]$Path) return @(Microsoft.PowerShell.Utility\Import-Csv -LiteralPath $Path -Encoding UTF8)}
function ConvertFrom-TcImTime {
    # Tool time text -> UTC DateTime, or $null. Text without an offset is taken as UTC (what these tools write).
    param([string]$T)
    $T=$T.Trim();if(-not $T){return $null};$T=$T -replace ' Z$','Z'
    $o=[DateTimeOffset]::MinValue
    if([DateTimeOffset]::TryParse($T,[Globalization.CultureInfo]::InvariantCulture,([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AllowWhiteSpaces),[ref]$o)){return $o.UtcDateTime}
    return $null
}
function Get-TcImFormat {
    # -> Format ('' when not readable), Why.
    param([string]$Path)
    $leaf=Split-Path -Leaf $Path;$ext=[IO.Path]::GetExtension($Path).ToLowerInvariant()
    $no={param([string]$w) return [pscustomobject]@{Format='';Why=$w}}
    if($leaf -match '(?i)SrumECmd'){return (& $no 'SRUM from KAPE is not read yet; traceCORE reads SRUM from its own collection.')}
    if(@('.csv','.json','.jsonl') -notcontains $ext){return (& $no 'Not a file type traceCORE reads (CSV, JSON or JSONL).')}
    $first='';try{$first=Read-TcImFirstLine $Path}catch{return (& $no ('Could not be read: '+$_.Exception.Message))}
    if(-not $first){return (& $no 'The file is empty.')}
    $cf='';try{$cf=Get-TcImCloudFormat $Path $ext $first}catch{};if($cf){return [pscustomobject]@{Format=$cf;Why=''}}
    if($ext -eq '.jsonl'){try{$j=$first | ConvertFrom-Json;if((Get-TcImP $j 'Timestamp' $null) -and (Get-TcImP $j 'RuleTitle' $null)){return [pscustomobject]@{Format='hayabusa-jsonl';Why=''}}}catch{};return (& $no 'A JSONL file, but not a Hayabusa timeline.')}
    if($ext -eq '.json'){
        try{$j=@([IO.File]::ReadAllText($Path) | ConvertFrom-Json | ForEach-Object {$_});if($j.Count -and (Get-TcImP $j[0] 'name' $null) -and (Get-TcImP $j[0] 'timestamp' $null) -and ((Get-TcImP $j[0] 'document' $null) -or (Get-TcImP $j[0] 'level' $null))){return [pscustomobject]@{Format='chainsaw-json';Why=''}}
            if($j.Count -and (Get-TcImP $j[0] 'RuleTitle' $null)){return (& $no 'A Hayabusa JSON timeline: export it again with -L (JSONL), which traceCORE reads.')}}catch{return (& $no 'Not valid JSON.')}
        return (& $no 'A JSON file, but not Chainsaw hunt output.')}
    $h=@($first.Split(',') | ForEach-Object {$_.Trim().Trim('"')})
    $has={param([string[]]$n) foreach($x in $n){if($h -notcontains $x){return $false}};return $true}
    $fmt=$(if(& $has @('Timestamp','RuleTitle','Level')){'hayabusa-csv'}
        elseif(& $has @('timestamp','detections')){'chainsaw-csv'}
        elseif(& $has @('date','time','timezone','MACB','short','desc')){'plaso-l2tcsv'}
        elseif(& $has @('datetime','timestamp_desc','message')){'plaso-dynamic'}
        elseif(& $has @('TimeCreated','EventId','Channel','MapDescription')){'evtxecmd'}
        elseif(& $has @('RunTime','ExecutableName') -and $h.Count -le 3){'pecmd'}
        elseif(& $has @('FileKeyLastWriteTimestamp','FullPath','SHA1')){'amcache'}
        elseif(& $has @('CacheEntryPosition','Path','LastModifiedTimeUTC')){'appcompat'}
        elseif(& $has @('SourceFile','AppIdDescription','LocalPath','LastModified')){'jlecmd'}
        elseif(& $has @('SourceFile','SourceModified','TargetCreated','LocalPath')){'lecmd'}
        elseif(& $has @('EntryNumber','ParentPath','FileName','Created0x10')){'mftecmd'}
        else{''})
    if(-not $fmt){return (& $no 'Not a format traceCORE reads: the columns do not match Hayabusa, Chainsaw, Plaso or an Eric Zimmerman tool.')}
    return [pscustomobject]@{Format=$fmt;Why=''}
}
function Get-TcImMap {
    param([string]$F)
    if($script:TcImCloudNames.ContainsKey($F)){return @(Get-TcImCloudMap $F)}
    $m=@{'hayabusa-csv'=@(@('Timestamp','Time (with its offset)'),@('RuleTitle','What happened'),@('Level','Level'),@('Computer','Computer'),@('Channel, EventID, RecordID','Where in the source'),@('Details','Detail'),@('MitreTags (when present)','ATT&CK techniques'))
        'hayabusa-jsonl'=@(@('Timestamp','Time (with its offset)'),@('RuleTitle','What happened'),@('Level','Level'),@('Computer','Computer'),@('Details','Detail'),@('MitreTags','ATT&CK techniques'))
        'chainsaw-csv'=@(@('timestamp','Time (UTC)'),@('detections','What happened (one record per rule)'),@('Computer','Computer'),@('path, Record ID','Where in the source'),@('Event Data','Detail'))
        'chainsaw-json'=@(@('timestamp','Time (UTC)'),@('name','What happened'),@('level','Level'),@('tags','ATT&CK techniques'),@('document.data.Event.System','Computer and where in the source'))
        'plaso-l2tcsv'=@(@('date, time, timezone','Time (UTC only)'),@('desc','What happened'),@('user, host','Account and computer'),@('source, sourcetype, format','Kind and where it came from'))
        'plaso-dynamic'=@(@('datetime','Time (with its offset)'),@('message','What happened'),@('timestamp_desc, parser','Kind'),@('display_name','Where in the source'))
        'evtxecmd'=@(@('TimeCreated','Time (UTC)'),@('EventId, Channel','What happened'),@('UserName, RemoteHost','Account and address'),@('PayloadData1..6','Detail'),@('Computer','Computer'))
        'pecmd'=@(@('RunTime','Time (UTC)'),@('ExecutableName','Program run'))
        'amcache'=@(@('FileKeyLastWriteTimestamp','Time (UTC; first run or install)'),@('FullPath','Program first seen'),@('SHA1','Detail'))
        'appcompat'=@(@('LastModifiedTimeUTC','Time (UTC; the file''s own time, not a run)'),@('Path','Program seen (ShimCache)'))
        'lecmd'=@(@('SourceModified','Time (UTC; last opened)'),@('LocalPath','File opened (shortcut)'))
        'jlecmd'=@(@('LastModified','Time (UTC; last used)'),@('AppIdDescription, Path','File opened (jump list)'))
        'mftecmd'=@(@('Created0x10, Created0x30','Time (UTC)'),@('ParentPath, FileName','File created'))}
    return @($m[$F])
}
function Get-TcImShortHost {param([string]$H) return ([string]$H).Split('.')[0].Trim().ToUpperInvariant()}
function Get-TcImTags {
    param($V)
    return @(@($V) | ForEach-Object {[string]$_} | ForEach-Object {$_ -split '[,; ]'} | Where-Object {$_ -match '(?i)^(attack\.)?t\d{4}(\.\d{3})?$'} | ForEach-Object {($_ -replace '(?i)^attack\.','').ToUpperInvariant()} | Select-Object -Unique)
}
function ConvertFrom-TcImFile {
    # One tool file -> rows {Utc, Kind, Action, Detail, Account, Address, Level, Tags, Ref, Host}; Bad = rows without a readable time.
    param([string]$Path,[string]$Format,$ExportedUtc=$null,[string[]]$Tenants=@())
    if($script:TcImCloudNames.ContainsKey($Format)){return (ConvertFrom-TcImCloudFile $Path $Format $ExportedUtc $Tenants)}
    $out=New-Object 'System.Collections.Generic.List[object]';$bad=0;$firstBad='';$leaf=Split-Path -Leaf $Path
    $emit={param($Utc,[string]$Kind,[string]$Action,[string]$Detail,[string]$Account,[string]$Address,[string]$Level,$Tags,[string]$Ref,[string]$Hst,[string]$Raw)
        if($null -eq $Utc){$script:TcImBad++;if(-not $script:TcImFirstBad){$script:TcImFirstBad=$Raw};return}
        $out.Add([pscustomobject]@{Utc=$Utc;Kind=$Kind;Action=$Action;Detail=$Detail;Account=$Account;Address=$Address;Level=$Level;Tags=@($Tags);Ref=$Ref;Host=$Hst})}
    $script:TcImBad=0;$script:TcImFirstBad=''
    $ipOf={param([string]$t) $m=[regex]::Match($t,'\b(\d{1,3}(\.\d{1,3}){3})\b');if($m.Success){return $m.Groups[1].Value};return ''}
    $userOf={param([string]$t) $m=[regex]::Match($t,'(?i)\b(TgtUser|TargetUserName|User)\s*:\s*([^\s|\u00A6;]+)');if($m.Success){return $m.Groups[2].Value};return ''}
    $det={param($Utc,[string]$Rule,[string]$Lv,$Tags,[string]$Details,[string]$Ref,[string]$Hst,[string]$Raw)
        $lv=$(if($script:TcImLevel.ContainsKey($Lv.ToLowerInvariant())){$script:TcImLevel[$Lv.ToLowerInvariant()]}else{''})
        $d=(@($(if($lv){'Level: '+$lv}else{''}),$(if(@($Tags).Count){'ATT&CK: '+(@($Tags) -join ' ')}else{''}),$Details) | Where-Object {$_}) -join '; '
        & $emit $Utc 'Detection' ('Rule hit: '+$Rule) $d (& $userOf $Details) (& $ipOf $Details) $lv $Tags $Ref $Hst $Raw}
    $n=0
    switch($Format){
        'hayabusa-csv'{foreach($r in (Read-TcImCsv $Path)){$n++;$det2=[string](Get-TcImP $r 'Details' '');$ex=[string](Get-TcImP $r 'ExtraFieldInfo' '')
            & $det (ConvertFrom-TcImTime ([string]$r.Timestamp)) ([string]$r.RuleTitle) ([string]$r.Level) (Get-TcImTags (Get-TcImP $r 'MitreTags' '')) ((@($det2,$ex) | Where-Object {$_}) -join ' | ') ($leaf+' row '+$n+$(if((Get-TcImP $r 'RecordID' '')){' (record '+[string]$r.RecordID+')'}else{''})) ([string](Get-TcImP $r 'Computer' '')) ([string]$r.Timestamp)}}
        'hayabusa-jsonl'{foreach($l in [IO.File]::ReadLines($Path)){if(-not $l.Trim()){continue};$n++;$r=$l | ConvertFrom-Json
            $dd=Get-TcImP $r 'Details' '';$dt=$(if($dd -is [string]){$dd}else{(@($dd.PSObject.Properties) | ForEach-Object {$_.Name+': '+[string]$_.Value}) -join ' | '})
            & $det (ConvertFrom-TcImTime ([string]$r.Timestamp)) ([string]$r.RuleTitle) ([string]$r.Level) (Get-TcImTags (Get-TcImP $r 'MitreTags' @())) $dt ($leaf+' line '+$n) ([string](Get-TcImP $r 'Computer' '')) ([string]$r.Timestamp)}}
        'chainsaw-csv'{foreach($r in (Read-TcImCsv $Path)){$n++;$k=0
            foreach($rule in @(([string]$r.detections) -split "`n" | ForEach-Object {($_ -replace '^\s*[^\w\(]*','').Trim()} | Where-Object {$_})){
                & $det (ConvertFrom-TcImTime ([string]$r.timestamp)) $rule '' @() ([string](Get-TcImP $r 'Event Data' '')) ($leaf+' row '+$n+' rule '+(++$k)+' ('+[string](Get-TcImP $r 'path' '')+' record '+[string](Get-TcImP $r 'Record ID' '')+')') ([string](Get-TcImP $r 'Computer' '')) ([string]$r.timestamp)}}}
        'chainsaw-json'{foreach($r in @([IO.File]::ReadAllText($Path) | ConvertFrom-Json | ForEach-Object {$_})){$n++
            $sys=$null;$ed=$null;$doc=Get-TcImP $r 'document' $null;$dat=Get-TcImP $doc 'data' $null;$evt=Get-TcImP $dat 'Event' $null;$sys=Get-TcImP $evt 'System' $null;$ed=Get-TcImP $evt 'EventData' $null
            $dt=$(if($null -ne $ed){(@($ed.PSObject.Properties) | ForEach-Object {$_.Name+': '+[string]$_.Value}) -join ' | '}else{''})
            & $det (ConvertFrom-TcImTime ([string]$r.timestamp)) ([string]$r.name) ([string](Get-TcImP $r 'level' '')) (Get-TcImTags (Get-TcImP $r 'tags' @())) $dt ($leaf+' item '+$n+' ('+[string](Get-TcImP $doc 'path' '')+' record '+[string](Get-TcImP $sys 'EventRecordID' '')+')') ([string](Get-TcImP $sys 'Computer' '')) ([string]$r.timestamp)}}
        'plaso-l2tcsv'{foreach($r in (Read-TcImCsv $Path)){$n++
            if([string]$r.timezone -notmatch '^(UTC|GMT|Etc/UTC)$'){$script:TcImBad++;if(-not $script:TcImFirstBad){$script:TcImFirstBad=('time zone '+[string]$r.timezone+' (export with UTC)')};continue}
            $u=$null;$d=[datetime]::MinValue;if([datetime]::TryParseExact(([string]$r.date+' '+[string]$r.time),'MM/dd/yyyy HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$d)){$u=[datetime]::SpecifyKind($d,'Utc')}
            $kind=$(switch -regex ([string]$r.format){'winevtx'{'Event log'}'prefetch'{'Program run'}'usnjrnl|mft'{'File change'}'chrome|firefox|msiecf|edge'{'Web history'}default{'Plaso: '+[string]$r.sourcetype}})
            & $emit $u $kind ([string]$r.desc) ([string]$r.sourcetype+'; '+[string]$r.type+'; '+[string]$r.filename) $(if([string]$r.user -ne '-'){[string]$r.user}else{''}) '' '' @() ($leaf+' row '+$n) ([string]$r.host) ([string]$r.date+' '+[string]$r.time)}}
        'plaso-dynamic'{foreach($r in (Read-TcImCsv $Path)){$n++
            $kind=$(switch -regex ([string]$r.parser){'winevtx'{'Event log'}'prefetch'{'Program run'}'usnjrnl|mft'{'File change'}'chrome|firefox|msiecf|edge'{'Web history'}default{'Plaso: '+[string]$r.source_long}})
            & $emit (ConvertFrom-TcImTime ([string]$r.datetime)) $kind ([string]$r.message) ([string]$r.timestamp_desc+'; '+[string]$r.display_name) '' '' '' @() ($leaf+' row '+$n) '' ([string]$r.datetime)}}
        'evtxecmd'{foreach($r in (Read-TcImCsv $Path)){$n++;$id=[string]$r.EventId;$pd=(@(1..6 | ForEach-Object {[string](Get-TcImP $r ('PayloadData'+$_) '')}) | Where-Object {$_}) -join '; '
            $kind=$(switch($id){'4624'{$(if($pd -match 'LogonType 10'){'Remote sign-in'}else{'Sign-in'})}'4625'{'Failed sign-in'}'7045'{'Service install'}'4697'{'Service install'}'4688'{'Program run'}'1149'{'Remote sign-in'}'4720'{'Account created'}'4732'{'Group membership'}'1102'{'Log cleared'}'104'{'Log cleared'}'4698'{'Scheduled task created'}default{'Event log'}})
            $acct=([string]$r.UserName) -replace '^-\\','';$act=([string]$r.MapDescription+' ('+[string]$r.Channel+' '+$id+')')
            & $emit (ConvertFrom-TcImTime ([string]$r.TimeCreated)) $kind $act $pd $acct (& $ipOf ([string]$r.RemoteHost)) '' @() ($leaf+' record '+[string]$r.EventRecordId) ([string]$r.Computer) ([string]$r.TimeCreated)}}
        'pecmd'{foreach($r in (Read-TcImCsv $Path)){$n++;$exe=[string]$r.ExecutableName;$exe=$exe -replace '^\\VOLUME\{[^}]*\}','C:'
            & $emit (ConvertFrom-TcImTime ([string]$r.RunTime)) 'Program run' ((Split-Path -Leaf $exe)+' started') $exe '' '' '' @() ($leaf+' row '+$n) '' ([string]$r.RunTime)}}
        'amcache'{foreach($r in (Read-TcImCsv $Path)){$n++
            & $emit (ConvertFrom-TcImTime ([string]$r.FileKeyLastWriteTimestamp)) 'Program first seen' ('Program recorded by Windows: '+[string]$r.FullPath) ('SHA-1 '+[string]$r.SHA1+'; time = Amcache key last written (first run or install)') '' '' '' @() ($leaf+' row '+$n) '' ([string]$r.FileKeyLastWriteTimestamp)}}
        'appcompat'{foreach($r in (Read-TcImCsv $Path)){$n++
            & $emit (ConvertFrom-TcImTime ([string]$r.LastModifiedTimeUTC)) 'Program seen (ShimCache)' ('ShimCache lists '+[string]$r.Path) 'time = the file''s own last-modified time, not when it ran' '' '' '' @() ($leaf+' row '+$n) '' ([string]$r.LastModifiedTimeUTC)}}
        'lecmd'{foreach($r in (Read-TcImCsv $Path)){$n++
            & $emit (ConvertFrom-TcImTime ([string]$r.SourceModified)) 'File opened' ('Opened: '+[string]$r.LocalPath) ('Shortcut '+[string]$r.SourceFile+'; time = shortcut last written (last opened)') '' '' '' @() ($leaf+' row '+$n) '' ([string]$r.SourceModified)}}
        'jlecmd'{foreach($r in (Read-TcImCsv $Path)){$n++;$p=$(if([string]$r.Path){[string]$r.Path}else{[string]$r.LocalPath})
            & $emit (ConvertFrom-TcImTime ([string]$r.LastModified)) 'File opened' ('Opened in '+[string]$r.AppIdDescription+': '+$p) ('Jump list '+(Split-Path -Leaf ([string]$r.SourceFile))+'; time = entry last used') '' '' '' @() ($leaf+' row '+$n) ([string](Get-TcImP $r 'Hostname' '')) ([string]$r.LastModified)}}
        'mftecmd'{foreach($r in (Read-TcImCsv $Path)){$n++;$p=([string]$r.ParentPath).TrimStart('.')+'\'+[string]$r.FileName
            & $emit (ConvertFrom-TcImTime ([string]$(if([string](Get-TcImP $r 'Created0x30' '')){$r.Created0x30}else{$r.Created0x10}))) 'File created' ('File created: '+$p) ('Created (standard information) '+[string]$r.Created0x10) '' '' '' @() ($leaf+' entry '+[string]$r.EntryNumber) '' ([string]$r.Created0x10)}}
    }
    return [pscustomobject]@{Rows=$out.ToArray();Bad=$script:TcImBad;FirstBad=$script:TcImFirstBad;Total=$n}
}
function Get-TcImFiles {
    # A file, or every file under a folder (up to $script:TcImMaxFiles).
    param([string]$Path)
    if(Test-Path -LiteralPath $Path -PathType Leaf){return @(Get-Item -LiteralPath $Path)}
    if(Test-Path -LiteralPath $Path -PathType Container){return @(Get-ChildItem -LiteralPath $Path -File -Recurse -ErrorAction SilentlyContinue | Sort-Object FullName | Select-Object -First $script:TcImMaxFiles)}
    throw ('Not found: '+$Path)
}
function Get-TcImScanOne {
    param($M,[string]$Computer,$File,[int]$Ix,[string[]]$Tenants=@())
    $tz=Get-RcTz $M;$loc={param($u) return (Format-RcTime (ConvertTo-RcCaseTime $u $tz))}
    $f=Get-TcImFormat $File.FullName
    $o=[ordered]@{Id=('f'+$Ix);Path=$File.FullName;Name=$File.Name;Size=$File.Length;Format=$f.Format;FormatName=$(if($f.Format){$script:TcImNames[$f.Format]}else{'Not read'});Kind='no';Why=$f.Why;Zone='';Rows=0;Other=0;Bad=0;From='';To='';Levels=@();Prev=@();Map=@()}
    $o.Cloud=$false;$o.NoTimes=$false;$o.Exported='';$o.OtherOrgs=@()
    if(-not $f.Format){return [pscustomobject]$o}
    $cloud=$script:TcImCloudNames.ContainsKey($f.Format);$o.Cloud=$cloud;$o.NoTimes=($f.Format -eq 'exo-rules')
    $exp=$null;if($o.NoTimes){$exp=$File.LastWriteTimeUtc;$o.Exported=(ConvertTo-RcCaseTime $exp $tz).ToString('yyyy-MM-dd HH:mm')}
    if($cloud -and -not @($Tenants).Count){$o.Why='A cloud export: say which organisation (tenant domain) this case is for first.';return [pscustomobject]$o}
    try{$x=ConvertFrom-TcImFile $File.FullName $f.Format $exp $Tenants}catch{$o.Why=('Could not be read: '+$_.Exception.Message);return [pscustomobject]$o}
    $me=Get-TcImShortHost $Computer
    $mine=@(Select-TcImMine $x.Rows $me $Tenants)
    if($cloud){$o.OtherOrgs=@(@($x.Rows | Where-Object {@($mine) -notcontains $_} | ForEach-Object {@($_.Org)} | Where-Object {$_ -and @($Tenants) -notcontains $_}) | Group-Object | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object {,@($_.Name,$_.Count)})}
    $o.Other=@($x.Rows).Count-$mine.Count;$o.Bad=$x.Bad;$o.Rows=$mine.Count
    $o.Zone=$(switch -regex ($f.Format){'^exo-rules$'{'No times: placed at the time the file was exported'}'^(okta-json|google-reports-json|exo-trace-csv)$'{'UTC (the service writes UTC)'}'^google-console-csv$'{'Times with their own offset'}'^hayabusa'{'Times with their own offset'}'plaso-dynamic'{'Times with their own offset'}'plaso-l2tcsv'{'UTC (Plaso, UTC only)'}'^chainsaw'{'UTC (Chainsaw writes UTC)'}default{'UTC (Eric Zimmerman tools write UTC)'}})
    if(-not $mine.Count){$o.Why=$(if($x.Bad){'No row has a time traceCORE can read (first: "'+$x.FirstBad+'").'}elseif($o.Other -and $cloud){'No row for '+(@($Tenants) -join ', ')+': every row is for '+((@($o.OtherOrgs | ForEach-Object {$_[0]})) -join ', ')+'. Not offered for this case.'}elseif($o.Other){'Every row is for another computer, not '+$Computer+'.'}else{'The file has no rows.'});return [pscustomobject]$o}
    $o.Kind=$(if(@($mine | Where-Object {$_.Kind -eq 'Detection'}).Count){'det'}else{'rec'})
    $s=@($mine | Sort-Object Utc);$o.From=& $loc $s[0].Utc;$o.To=& $loc $s[-1].Utc
    $o.Levels=@(@('critical','high','medium','low','informational') | ForEach-Object {$lv=$_;$c=@($mine | Where-Object {$_.Level -eq $lv}).Count;if($c){,@($lv,$c)}})
    $o.Prev=@($s | Select-Object -First 5 | ForEach-Object {,@((& $loc $_.Utc),[string]$_.Kind,[string]$_.Level,[string]$_.Action)})
    $o.Map=@(Get-TcImMap $f.Format)
    $notes=@();if($o.Other -and $cloud){$notes+=([string]$o.Other+' row(s) for other organisations ('+((@($o.OtherOrgs | ForEach-Object {$_[0]})) -join ', ')+') left out, not this case''s tenant')}elseif($o.Other){$notes+=([string]$o.Other+' row(s) for other computers left out')};if($o.Bad){$notes+=([string]$o.Bad+' row(s) without a readable time left out')};$o.Why=($notes -join '; ')
    return [pscustomobject]$o
}
function Get-UiImportScan {
    param($A)
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case);$m=Get-TcMatter ([string]$A.Matter)
    $p=[string]$A.Path;if(-not $p){throw 'Choose a file or folder.'}
    $files=@(Get-TcImFiles $p);$i=0
    $ten=Get-TcImTenantsFor $c ([string](Get-TcImP $A 'Tenants' ''))
    $list=@($files | ForEach-Object {$i++;Get-TcImScanOne $m ([string](Get-TcCaseProp $c 'Computer' $c.Name)) $_ $i $ten.Domains})
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject ([pscustomobject]@{Path=$p;IsFolder=(Test-Path -LiteralPath $p -PathType Container);Files=$list;Zone=(Get-RcZoneWord (Get-RcTz $m));Tenants=@($ten.Domains);TenantsFrom=$ten.From}) -Depth 8)}
}
function Get-TcImports {
    param($C)
    $d=Join-Path $C.Path 'imports';if(-not (Test-Path -LiteralPath $d)){return @()}
    return @(Get-ChildItem -LiteralPath $d -Directory | Sort-Object Name | ForEach-Object {$j=Join-Path $_.FullName 'import.json';if(Test-Path -LiteralPath $j){$x=Read-TcJsonFile $j;$x | Add-Member -NotePropertyName Dir -NotePropertyValue $_.FullName -Force;$x}})
}
function Get-UiImportList {
    param($A)
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case)
    $l=@(Get-TcImports $c | ForEach-Object {[pscustomobject]@{Id=$_.Id;When=$_.When;Who=$_.ImportedBy;RanBy=$_.RanBy;On=$_.On;Files=@($_.Files | ForEach-Object {[pscustomobject]@{Name=$_.Name;Format=$_.FormatName;Rows=$_.Rows;Sha256=$_.Sha256}});ListSha256=$_.ListSha256}})
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject ([pscustomobject]@{CaseName=[string]$c.Name;Items=$l}) -Depth 6)}
}
function Invoke-UiImportRun {
    # Copies the chosen files into the case (read-only, hashed), records the import, rebuilds the timeline.
    param($A)
    $mat=[string]$A.Matter;$c=Get-TcCaseObj $mat ([string]$A.Case);$m=Get-TcMatter $mat
    $ranBy=([string](Get-TcImP $A 'RanBy' '')).Trim();$on=([string](Get-TcImP $A 'On' '')).Trim()
    if(-not $ranBy){throw 'Say who ran the tool: it is kept with the import.'}
    $paths=@(@(Get-TcImP $A 'Paths' @()) | ForEach-Object {[string]$_} | Where-Object {$_})
    if(-not $paths.Count){throw 'Choose at least one file to import.'}
    $comp=[string](Get-TcCaseProp $c 'Computer' $c.Name)
    $ten=Get-TcImTenantsFor $c ([string](Get-TcImP $A 'Tenants' ''))
    $expMap=Get-TcImP $A 'Exported' $null;$tz=Get-RcTz $m
    $id=(Get-Date).ToString('yyyyMMdd-HHmmss');$dir=Join-Path (Join-Path $c.Path 'imports') $id;$k=1;while(Test-Path -LiteralPath $dir){$k++;$dir=Join-Path (Join-Path $c.Path 'imports') ($id+'-'+$k)};$id=Split-Path -Leaf $dir
    $fd=Join-Path $dir 'files';[void](New-Item -ItemType Directory -Force -Path $fd)
    $files=New-Object 'System.Collections.Generic.List[object]';$n=0
    foreach($p in $paths){
        if(-not (Test-Path -LiteralPath $p -PathType Leaf)){throw ('Not found: '+$p)}
        $fmt=Get-TcImFormat $p;if(-not $fmt.Format){throw ((Split-Path -Leaf $p)+': '+$fmt.Why)}
        $n++;$lf=Split-Path -Leaf $p;if(Get-Command Get-TcPortableName -ErrorAction SilentlyContinue){$lf=Get-TcPortableName $lf};$dst=Join-Path $fd (('{0:D3}_' -f $n)+$lf)
        $h0=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()
        Copy-Item -LiteralPath $p -Destination $dst
        $h1=(Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash.ToLowerInvariant();if($h0 -ne $h1){throw ('The copy of '+(Split-Path -Leaf $p)+' does not match the original; nothing was imported.')}
        (Get-Item -LiteralPath $dst).IsReadOnly=$true
        $cloud=$script:TcImCloudNames.ContainsKey($fmt.Format)
        if($cloud -and -not @($ten.Domains).Count){throw ((Split-Path -Leaf $p)+': a cloud export: say which organisation (tenant domain) this case is for first.')}
        $exp=$null;$expText=''
        if($fmt.Format -eq 'exo-rules'){
            $given=$(if($null -ne $expMap){[string](Get-TcImP $expMap $p '')}else{''})
            if($given){$dt=[datetime]::MinValue;if(-not [datetime]::TryParseExact($given,'yyyy-MM-dd HH:mm',[Globalization.CultureInfo]::InvariantCulture,'None',[ref]$dt)){throw ((Split-Path -Leaf $p)+': the export time must look like 2026-11-25 15:40.')};$exp=[TimeZoneInfo]::ConvertTimeToUtc([datetime]::SpecifyKind($dt,"Unspecified"),$tz);$expText=$given+' (entered)'}
            else{$exp=(Get-Item -LiteralPath $p).LastWriteTimeUtc;$expText=(ConvertTo-RcCaseTime $exp $tz).ToString('yyyy-MM-dd HH:mm')+' (the file''s own time)'}}
        $x=ConvertFrom-TcImFile $dst $fmt.Format $exp $ten.Domains;$me=Get-TcImShortHost $comp
        $mineRows=@(Select-TcImMine $x.Rows $me $ten.Domains);$rows=$mineRows.Count
        if($cloud -and -not $rows){throw ((Split-Path -Leaf $p)+': no row for '+(@($ten.Domains) -join ', ')+'; it is not for this case.')}
        $fe=[pscustomobject]@{Name=(Split-Path -Leaf $p);Original=$p;Copy=('files\'+(Split-Path -Leaf $dst));Format=$fmt.Format;FormatName=$script:TcImNames[$fmt.Format];Rows=$rows;Size=(Get-Item -LiteralPath $dst).Length;Sha256=$h1}
        if($cloud){$fe | Add-Member -NotePropertyName LeftOut -NotePropertyValue (@($x.Rows).Count-$rows) -Force}
        if($null -ne $exp){$fe | Add-Member -NotePropertyName ExportedUtc -NotePropertyValue ($exp.ToString('yyyy-MM-dd HH:mm:ss')) -Force;$fe | Add-Member -NotePropertyName Exported -NotePropertyValue $expText -Force}
        $files.Add($fe)
    }
    $listSha=Get-TcSha256Text ((@($files | ForEach-Object {$_.Sha256+'  '+$_.Copy}) -join "`n"))
    $rec=[pscustomobject]@{Id=$id;When=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');ImportedBy=(Get-TcCustodyWho);RanBy=$ranBy;On=$on;Computer=$comp;Files=$files.ToArray();ListSha256=$listSha}
    if(@($files | Where-Object {$script:TcImCloudNames.ContainsKey([string]$_.Format)}).Count){$rec | Add-Member -NotePropertyName Tenants -NotePropertyValue @($ten.Domains) -Force;$rec | Add-Member -NotePropertyName TenantsFrom -NotePropertyValue $ten.From -Force}
    Write-TcJsonFile $rec (Join-Path $dir 'import.json')
    $tools=(@($files | ForEach-Object {$script:TcImTool[$_.Format]} | Select-Object -Unique) -join ', ')
    $lo=0;foreach($x in $files){if($x.PSObject.Properties['LeftOut']){$lo+=[int]$x.LeftOut}}
    [void](Add-TcCustody $c.Path 'Tool output imported' ($id+' '+$tools+' output run by '+$ranBy+$(if($on){' on '+$on}else{''})+': '+$files.Count+' file(s), '+(@($files | Measure-Object Rows -Sum).Sum)+' records, list SHA-256 '+$listSha.Substring(0,16)+$(if($rec.PSObject.Properties['Tenants']){'; tenant '+(@($ten.Domains) -join ', ')+$(if($lo){', '+$lo+' row(s) for other organisations left out'}else{''})}else{''})) 'Copied into the case read-only before reading')
    $b=$null;try{$b=Invoke-UiTimelineBuild ([pscustomobject]@{Matter=$mat;Case=[string]$A.Case})}catch{}
    return [pscustomobject]@{Id=$id;Files=$files.Count;Records=(@($files | Measure-Object Rows -Sum).Sum);ListSha256=$listSha;Built=($null -ne $b)}
}
function Add-TcCaseImports {
    # Timeline build: every import of the case (its read-only copies) -> collected\<computer>_import-<id>\records.csv.
    param($M,$C)
    $res=New-Object 'System.Collections.Generic.List[object]'
    $comp=[string](Get-TcCaseProp $C 'Computer' '');if(-not $comp){$comp=[string]$C.Name};$me=Get-TcImShortHost $comp
    foreach($im in (Get-TcImports $C)){
        $recs=New-Object 'System.Collections.Generic.List[object]'
        foreach($f in @($im.Files)){$p=Join-Path ([string]$im.Dir) ([string]$f.Copy);if(-not (Test-Path -LiteralPath $p)){continue}
            $code=($script:TcImTool[[string]$f.Format]+' import '+[string]$im.Id)
            $tn=@();if($im.PSObject.Properties['Tenants']){$tn=@($im.Tenants | ForEach-Object {[string]$_})}
            $ex=$null;if($f.PSObject.Properties['ExportedUtc'] -and [string]$f.ExportedUtc){$ex=[datetime]::SpecifyKind([datetime]::ParseExact([string]$f.ExportedUtc,'yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture),'Utc')}
            $x=ConvertFrom-TcImFile $p ([string]$f.Format) $ex $tn
            foreach($r in @(Select-TcImMine $x.Rows $me $tn)){
                $recs.Add((New-TcTlRec $M $r.Utc ([string]$r.Kind) ([string]$r.Action) ([string]$r.Detail) $code ([string]$r.Ref) 'second' ([string]$r.Account) ([string]$r.Address)))}}
        $res.Add([pscustomobject]@{Import=[string]$im.Id;Records=@(Add-RcCollected $M $comp ('import-'+[string]$im.Id) ('Imported tool output '+[string]$im.Id+' (run by '+[string]$im.RanBy+')') $recs.ToArray()).Count})
    }
    return $res.ToArray()
}
