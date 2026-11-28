#requires -Version 5.1
# traceCORE 7.4 - remote access audit for one case.
# Reads what the incident trace already preserved in the case's newest run (nothing is collected here):
#   inventory.json                 services, installed apps, running processes, Remote Desktop setting (current state)
#   events.json                    Security 4624 type 10, RemoteConnectionManager 1149, LocalSessionManager 21-25
#   screenconnect-sessions.json    ScreenConnect host sessions as paired by the trace (with its own honest statuses)
#   vendor-log-coverage.json       AnyDesk and TeamViewer connection logs copied into vendor-logs\
#   **\prefetch-all-program-runs.csv   program runs from Prefetch (catches portable and deleted tools)
# Every tool is checked against the client's IT profiles (Get-TcItVerdict). Every session and source keeps a pointer
# to its raw record. Vendor log times are taken as UTC, which is what current AnyDesk and TeamViewer versions write;
# each record says so, so it can be checked against the version on the computer.

Set-StrictMode -Version 2.0

function Get-TcRaList {param($V) if($null -eq $V){return @()};return @($V | ForEach-Object {$_})}
function Get-TcRaP {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N] -and $null -ne $O.$N){return $O.$N};return $D}
function Read-TcRaJson {param([string]$Path) if(-not (Test-Path -LiteralPath $Path)){return $null};$t=[IO.File]::ReadAllText($Path,[Text.Encoding]::UTF8);if(-not $t.Trim()){return $null};return ($t | ConvertFrom-Json)}
function ConvertTo-TcRaUtc {
    param($Text)
    if($Text -is [datetime]){if($Text.Kind -eq 'Unspecified'){return [datetime]::SpecifyKind($Text,'Utc')};return $Text.ToUniversalTime()}
    if($Text -is [DateTimeOffset]){return $Text.UtcDateTime}
    $Text=[string]$Text;if(-not $Text){return $null}
    $styles=[Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal
    foreach($f in @('o','yyyy-MM-ddTHH:mm:ss.fffffffK','yyyy-MM-ddTHH:mm:ssK','yyyy-MM-dd HH:mm:ss','yyyy-MM-dd, HH:mm','dd-MM-yyyy HH:mm:ss','yyyy-MM-dd HH:mm')){
        $d=[datetime]::MinValue;if([datetime]::TryParseExact($Text.Trim(),$f,[Globalization.CultureInfo]::InvariantCulture,$styles,[ref]$d)){return [datetime]::SpecifyKind($d,'Utc')}
    }
    $d=[datetime]::MinValue;if([datetime]::TryParse($Text,[Globalization.CultureInfo]::InvariantCulture,$styles,[ref]$d)){return [datetime]::SpecifyKind($d,'Utc')}
    return $null
}
function Format-TcRaLocal {param($Utc,$Tz) if($null -eq $Utc){return ''};return ([TimeZoneInfo]::ConvertTimeFromUtc([datetime]$Utc,$Tz)).ToString('yyyy-MM-ddTHH:mm')}
function New-TcRaRec {param([string]$Title,[object[]]$Rows) return [pscustomobject]@{Title=$Title;Rows=@($Rows | Where-Object {$null -ne $_ -and [string]$_[1]} | ForEach-Object {,@([string]$_[0],[string]$_[1])})}}

# ---------------------------------------------------------------- vendor log parsers (tested with sample lines)
function ConvertFrom-TcAnyDeskTrace {
    # connection_trace.txt: "Incoming   2026-11-01, 19:55   User   123456789   123456789" (direction, UTC time, how, remote ID, remote ID)
    param([string[]]$Lines,[string]$File)
    $n=0;foreach($l in $Lines){$n++
        if($l -match '^\s*(Incoming|Outgoing)\s+(\d{4}-\d{2}-\d{2}),?\s+(\d{1,2}:\d{2}(?::\d{2})?)\s+(\S+)\s+(\d+)(?:\s+(\d+))?'){
            [pscustomobject]@{Direction=$Matches[1];Utc=(ConvertTo-TcRaUtc ($Matches[2]+' '+$Matches[3].PadLeft(5,'0').Substring(0,5)));How=$Matches[4];RemoteId=$Matches[5];Line=$n;Text=$l.Trim();File=$File}
        }
    }
}
function ConvertFrom-TcTeamViewerIncoming {
    # Connections_incoming.txt: ID <tab> name <tab> start dd-MM-yyyy HH:mm:ss <tab> end <tab> Windows user <tab> type <tab> {connection id}
    param([string[]]$Lines,[string]$File)
    $n=0;foreach($l in $Lines){$n++
        $p=$l -split "`t";if($p.Count -lt 6){continue}
        $s=ConvertTo-TcRaUtc $p[2];if($null -eq $s){continue};$e=ConvertTo-TcRaUtc $p[3]
        [pscustomobject]@{RemoteId=$p[0].Trim();Name=$p[1].Trim();Utc=$s;EndUtc=$e;WinUser=$p[4].Trim();Type=$p[5].Trim();ConnectionId=$(if($p.Count -ge 7){$p[6].Trim()}else{''});Line=$n;Text=$l.Trim();File=$File}
    }
}
function Get-TcRaRdpSessions {
    # Remote Desktop from the trace's events: LocalSessionManager 21/25 (start) paired with 23/24 (end) on the same
    # session id; 1149 and Security 4624 type 10 kept as sign-ins (no length). Nothing is guessed when a pair is missing.
    param([object[]]$Events)
    $out=New-Object 'System.Collections.Generic.List[object]';$open=@{}
    foreach($e in @($Events | Sort-Object {ConvertTo-TcRaUtc (Get-TcRaP $_ 'TimeUtc' '')},{[long](Get-TcRaP $_ 'RecordId' 0)})){
        $log=[string](Get-TcRaP $e 'Log' '');$id=[int](Get-TcRaP $e 'EventId' 0);$t=ConvertTo-TcRaUtc (Get-TcRaP $e 'TimeUtc' '')
        $sid=[string](Get-TcRaP $e 'SessionOrLogonId' '');$who=[string](Get-TcRaP $e 'User' '');$from=[string](Get-TcRaP $e 'Address' '');$ref=($log+' #'+[string](Get-TcRaP $e 'RecordId' ''))
        if($log -like '*LocalSessionManager*' -and ($id -eq 21 -or $id -eq 25)){$s=[pscustomobject]@{Utc=$t;EndUtc=$null;Who=$who;From=$from;Ref=$ref;Ev=$e;Kind=$(if($id -eq 21){'Signed in over Remote Desktop'}else{'Reconnected over Remote Desktop'})};$out.Add($s);if($sid){$open[$sid]=$s}}
        elseif($log -like '*LocalSessionManager*' -and ($id -eq 23 -or $id -eq 24)){if($sid -and $open.ContainsKey($sid)){$open[$sid].EndUtc=$t;$open.Remove($sid)}}
        elseif($log -like '*RemoteConnectionManager*' -and $id -eq 1149){$out.Add([pscustomobject]@{Utc=$t;EndUtc=$null;Who=$who;From=$from;Ref=$ref;Ev=$e;Kind='Remote Desktop sign-in accepted (1149)'})}
        elseif($log -eq 'Security' -and $id -eq 4624 -and [string](Get-TcRaP $e 'LogonType' '') -eq '10'){$out.Add([pscustomobject]@{Utc=$t;EndUtc=$null;Who=$who;From=$from;Ref=$ref;Ev=$e;Kind='Signed in remotely (4624 type 10)'})}
    }
    # One Remote Desktop sign-in is written to several logs: a 1149 or 4624 within 2 minutes of a session start from the
    # same address is the same sign-in. It is kept as corroboration on that session, not counted again.
    $starts=@($out | Where-Object {$_.Kind -like '*over Remote Desktop'})
    foreach($x in $starts){$x | Add-Member -NotePropertyName Also -NotePropertyValue (New-Object 'System.Collections.Generic.List[string]') -Force}
    $final=New-Object 'System.Collections.Generic.List[object]'
    foreach($x in $out){
        if($x.Kind -like '*over Remote Desktop'){$final.Add($x);continue}
        $match=@($starts | Where-Object {$null -ne $_.Utc -and $null -ne $x.Utc -and [math]::Abs(($_.Utc-$x.Utc).TotalMinutes) -le 2 -and ((-not $_.From) -or (-not $x.From) -or $_.From -eq $x.From)})
        if($match.Count){$match[0].Also.Add($x.Kind+' '+$x.Ref)}else{$x | Add-Member -NotePropertyName Also -NotePropertyValue (New-Object 'System.Collections.Generic.List[string]') -Force;$final.Add($x)}
    }
    return $final.ToArray()
}

# ---------------------------------------------------------------- the newest trace run of a case
function Get-TcRaRun {
    param($C)
    $cands=New-Object 'System.Collections.Generic.List[object]'
    foreach($r in @(Get-TcCaseRuns $C)){$p=[string]$r.Path;if(-not $p -or -not (Test-Path -LiteralPath $p)){continue}
        foreach($d in @(@(Get-Item -LiteralPath $p)+@(Get-ChildItem -LiteralPath $p -Directory -ErrorAction SilentlyContinue))){if(Test-Path -LiteralPath (Join-Path $d.FullName 'events.json')){$cands.Add($d)}}}
    return @($cands | Sort-Object LastWriteTime -Descending | Select-Object -First 1)
}

# ---------------------------------------------------------------- the model for the Remote access screen
function Get-TcRaLiveMatch {
    # The trace tools a running program belongs to. When the same product is there twice (your IT and someone else's),
    # the instance ID in the program's folder decides; if nothing decides, both are returned and the screen says so.
    param($Hit,$Tools)
    $c=@($Tools | Where-Object {($_.App -and [string]$Hit.AppId -eq [string]$_.App) -or [string]$Hit.App -eq [string]$_.Name})
    if($c.Count -le 1){return $c}
    $byPath=@($c | Where-Object {$tl=$_;@(@($tl.Values.Values) | Where-Object {([string]$_).Length -ge 6 -and ([string]$Hit.Path).IndexOf([string]$_,[StringComparison]::OrdinalIgnoreCase) -ge 0}).Count})
    if($byPath.Count -eq 1){return $byPath};return $c
}
function Get-TcRemoteAuditModel {
    param($C,$M)
    $tz=Get-RcTz $M;$clientId=[string](Get-TcRaP $M 'ClientId' '')
    $from=[string](Get-TcRaP $M 'PeriodStart' '');$to=[string](Get-TcRaP $M 'PeriodEnd' '')
    $profiles=@(Get-TcClientItProfiles $clientId)
    $model=[ordered]@{CaseName=[string]$C.Name;Run='';NoRun=$false;Window=@();Axis=@();WindowLabel='';Scope='';Profiles=('Compared with: '+$(if($profiles.Count){(@($profiles | ForEach-Object {$_.Name}) -join ', ')}else{'no IT profile yet'})+'. Change in the client''s IT profiles.');Tools=@();Recs=[ordered]@{}}
    $run=@(Get-TcRaRun $C)
    if(-not $run.Count){$model.NoRun=$true;$model.Scope='No incident trace in this case yet. Run one with the case open; the audit reads what it preserves.';return [pscustomobject]$model}
    $dir=$run[0].FullName;$model.Run=(Split-Path -Leaf $dir)
    $cat=Get-TcItCatalog;$remoteApps=@($cat.Apps | Where-Object {[string]$_.Group -eq 'Remote support'})
    $recs=$model.Recs;$rn=0
    $addRec={param($rec) $script:rn++;$k='r'+$script:rn;$recs[$k]=$rec;return $k}
    $script:rn=0
    $tools=[ordered]@{}
    $getTool={param([string]$key,$app,[string]$name)
        if(-not $tools.Contains($key)){$tools[$key]=[pscustomobject]@{Id=$key;App=$(if($null -ne $app){[string]$app.Id}else{''});Name=$name;Group=$(if($null -ne $app -and [string]$app.Match -eq 'never'){'Built into Windows'}else{'Remote tools'});Values=[ordered]@{};Publisher='';PublisherBasis='';State=New-Object 'System.Collections.Generic.List[string]';How='';Sessions=New-Object 'System.Collections.Generic.List[object]';Sources=New-Object 'System.Collections.Generic.List[object]';Runs=New-Object 'System.Collections.Generic.List[object]'}}
        return $tools[$key]}
    $inv=Read-TcRaJson (Join-Path $dir 'inventory.json');$items=@(Get-TcRaList (Get-TcRaP $inv 'Items' $inv))
    $invSha=$(if(Test-Path -LiteralPath (Join-Path $dir 'inventory.json')){(Get-FileHash -LiteralPath (Join-Path $dir 'inventory.json') -Algorithm SHA256).Hash.Substring(0,16).ToLowerInvariant()}else{''})
    # services
    foreach($it in @($items | Where-Object {[string]$_.Source -eq 'Services'})){
        $nm=[string]$it.Name;$det=$null;try{$det=([string]$it.Detail) | ConvertFrom-Json}catch{}
        foreach($a in $remoteApps){$hit=$false;foreach($pat in (Get-TcRaList $a.Services)){if($nm -like [string]$pat){$hit=$true}};if(-not $hit){continue}
            $key=[string]$a.Id;$vals=[ordered]@{}
            if([string]$a.Id -eq 'screenconnect'){if($nm -match '\(([0-9a-fA-F]{8,})\)'){$vals['Thumbprint']=$Matches[1].ToLowerInvariant();$key='screenconnect-'+$vals['Thumbprint']};if([string](Get-TcRaP $det 'PathName' '') -match '[?&]h=([^&"\s]+)'){$vals['RelayHost']=$Matches[1].ToLowerInvariant()}}
            $t=& $getTool $key $a ([string]$a.Name);foreach($k in $vals.Keys){$t.Values[$k]=$vals[$k]}
            $t.State.Add(('service '+[string](Get-TcRaP $det 'State' '')+', start '+[string](Get-TcRaP $det 'StartMode' '')).Trim())
            $rk=& $addRec (New-TcRaRec 'Services' @(@('Source',('inventory.json (SHA-256 '+$invSha+'...) - Services, current state at collection')),@('Service',$nm),@('ImagePath',[string](Get-TcRaP $det 'PathName' '')),@('Start',[string](Get-TcRaP $det 'StartMode' '')),@('State',[string](Get-TcRaP $det 'State' '')),@('Runs as',[string](Get-TcRaP $det 'StartName' ''))))
            $t.Sources.Add(@('ok','Services',($nm+$(if($vals.Contains('RelayHost')){' - relay '+$vals['RelayHost']}else{''})),$rk))
        }
    }
    # installed apps (publisher from the uninstall entry) and running processes
    foreach($it in @($items | Where-Object {[string]$_.Source -eq 'Installed apps' -or [string]$_.Source -eq 'Processes'})){
        $nm=[string]$it.Name;$det=$null;try{$det=([string]$it.Detail) | ConvertFrom-Json}catch{}
        foreach($a in $remoteApps){
            $hit=$false;if([string]$it.Source -eq 'Installed apps'){$hit=($nm -match ('(?i)\b'+[regex]::Escape(([string]$a.Name -split ' ')[0])))}else{foreach($pg in (Get-TcRaList $a.Programs)){if($nm -ieq [string]$pg){$hit=$true}}}
            if(-not $hit){continue}
            $keys=@($tools.Keys | Where-Object {$tools[$_].App -eq [string]$a.Id});$t=$(if($keys.Count){$tools[$keys[0]]}else{& $getTool ([string]$a.Id) $a ([string]$a.Name)})
            if([string]$it.Source -eq 'Installed apps'){
                $pub=[string](Get-TcRaP $det 'Publisher' '');if($pub -and -not $t.Publisher){$t.Publisher=$pub;$t.PublisherBasis='publisher named in the uninstall entry (signature not checked)'}
                $idate=[string](Get-TcRaP $det 'InstallDate' '');$t.State.Add(('installed'+$(if($idate -match '^(\d{4})(\d{2})(\d{2})$'){' '+$Matches[1]+'-'+$Matches[2]+'-'+$Matches[3]}else{''})))
                $rk=& $addRec (New-TcRaRec 'Installed apps' @(@('Source',('inventory.json (SHA-256 '+$invSha+'...) - Installed apps')),@('Name',$nm),@('Version',[string](Get-TcRaP $det 'DisplayVersion' '')),@('Publisher',$pub),@('Install date',$idate),@('Location',[string](Get-TcRaP $det 'InstallLocation' ''))))
                $t.Sources.Add(@('ok','Installed apps',($nm+$(if($pub){' - '+$pub}else{''})),$rk))
            }else{
                $t.State.Add('running at collection')
                $rk=& $addRec (New-TcRaRec 'Running processes' @(@('Source',('inventory.json (SHA-256 '+$invSha+'...) - Processes, at collection')),@('Program',$nm),@('Path',[string](Get-TcRaP $det 'ExecutablePath' '')),@('Command line',[string](Get-TcRaP $det 'CommandLine' '')),@('Started',[string](Get-TcRaP $det 'CreationDate' ''))))
                $t.Sources.Add(@('ok','Running now',$nm,$rk))
            }
        }
    }
    # Prefetch (portable and deleted tools, and Quick Assist)
    $pfFiles=@(Get-ChildItem -LiteralPath $dir -Filter 'prefetch-all-program-runs.csv' -File -Recurse -Depth 3 -ErrorAction SilentlyContinue)
    $neverApps=@($cat.Apps | Where-Object {[string]$_.Match -eq 'never' -and [string]$_.Group -ne 'Remote support'})
    foreach($pf in $pfFiles){foreach($r in @(Import-Csv -LiteralPath $pf.FullName)){
        $exe=[string]$r.Executable
        foreach($a in @($remoteApps+$neverApps)){$hit=$false;foreach($pg in (Get-TcRaList $a.Programs)){if($exe -ieq [string]$pg){$hit=$true}};if(-not $hit){continue}
            $keys=@($tools.Keys | Where-Object {$tools[$_].App -eq [string]$a.Id});$t=$(if($keys.Count){$tools[$keys[0]]}else{& $getTool ([string]$a.Id) $a ([string]$a.Name)})
            $u=ConvertTo-TcRaUtc ([string]$r.RunTimeUtc)
            $rk=& $addRec (New-TcRaRec 'Prefetch' @(@('Source',($pf.FullName.Substring($dir.Length).TrimStart('\','/')+' (parsed from the computer''s Prefetch)')),@('Prefetch file',[string]$r.PrefetchFile),@('Program',$exe),@('Ran (UTC)',[string]$r.RunTimeUtc),@('Total runs',[string]$r.TotalRunCount)))
            $t.Runs.Add([pscustomobject]@{Utc=$u;Ref=$rk})
        }
    }}
    # ScreenConnect sessions as paired by the trace
    $scs=@(Get-TcRaList (Read-TcRaJson (Join-Path $dir 'screenconnect-sessions.json')))
    foreach($s in $scs){
        $prov=[string]$s.Provider;$key='screenconnect';if($prov -match '\(([0-9a-fA-F]{8,})\)'){$key='screenconnect-'+$Matches[1].ToLowerInvariant()}
        $app=$cat.ById['screenconnect'];$t=& $getTool $key $app 'ScreenConnect';if($key -match '^screenconnect-(.+)$' -and -not $t.Values.Contains('Thumbprint')){$t.Values['Thumbprint']=$Matches[1]}
        $su=ConvertTo-TcRaUtc (Get-TcRaP $s 'StartUtc' '');$eu=ConvertTo-TcRaUtc (Get-TcRaP $s 'EndUtc' '')
        $rk=& $addRec (New-TcRaRec 'ScreenConnect session' @(@('Source','screenconnect-sessions.json (paired by the incident trace)'),@('Client service',$prov),@('Operator',[string]$s.Operator),@('Started (UTC)',$(if($su){$su.ToString('yyyy-MM-dd HH:mm:ss')}else{'not recorded'})),@('Ended (UTC)',$(if($eu){$eu.ToString('yyyy-MM-dd HH:mm:ss')}else{'not recorded'})),@('Length',$(if([string]$s.DurationMinutes){[string]$s.DurationMinutes+' min'}else{'not known'})),@('How it was paired',[string]$s.Status),@('Event records',[string]$s.Evidence)))
        $t.Sessions.Add([pscustomobject]@{Utc=$(if($su){$su}else{$eu});Minutes=$(if([string]$s.DurationMinutes){[double]$s.DurationMinutes}else{$null});Who=$(if([string]$s.Operator){[string]$s.Operator}else{'operator not recorded'});From='not in the event';Ref=$rk})
    }
    foreach($k in @($tools.Keys | Where-Object {$_ -like 'screenconnect*'})){$t=$tools[$k];$t.Sources.Add(@($(if($t.Sessions.Count){'ok'}else{'none'}),'Application log',$(if($t.Sessions.Count){[string]$t.Sessions.Count+' session(s) paired by the trace'}else{'No session events for this instance'}),$(if($t.Sessions.Count){$t.Sessions[0].Ref}else{''})))}
    # AnyDesk and TeamViewer logs copied by the trace
    $cov=@(Get-TcRaList (Read-TcRaJson (Join-Path $dir 'vendor-log-coverage.json')))
    foreach($pair in @(@('anydesk','connection_trace.txt'),@('teamviewer','Connections_incoming.txt'))){
        $app=$cat.ById[$pair[0]];$rows=@($cov | Where-Object {[string]$_.Source -like ('*'+$pair[1]) -or ([string]$_.Tool -like ('*'+([string]$app.Name -split ' ')[0]+'*') -and [string]$_.Detail -like ('*'+$pair[1]+'*'))})
        $copied=@($rows | Where-Object {[string]$_.Copy})
        $keys=@($tools.Keys | Where-Object {$tools[$_].App -eq $pair[0]})
        if(-not $copied.Count){if($keys.Count){$tools[$keys[0]].Sources.Add(@('none',([string]$app.Name+' connection log'),$(if($rows.Count){[string]$rows[0].Status}else{'Not present on this computer'}),''))};continue}
        $t=$(if($keys.Count){$tools[$keys[0]]}else{& $getTool $pair[0] $app ([string]$app.Name)})
        foreach($c in $copied){$fp=Join-Path $dir ([string]$c.Copy);if(-not (Test-Path -LiteralPath $fp)){continue}
            $sha=(Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash.Substring(0,16).ToLowerInvariant();$lines=[IO.File]::ReadAllLines($fp)
            $parsed=@($(if($pair[0] -eq 'anydesk'){ConvertFrom-TcAnyDeskTrace $lines ([string]$c.Copy) | Where-Object {$_.Direction -eq 'Incoming'}}else{ConvertFrom-TcTeamViewerIncoming $lines ([string]$c.Copy)}))
            foreach($x in $parsed){
                $rk=& $addRec (New-TcRaRec ([string]$app.Name+' connection log') @(@('Source file',([string]$c.Copy+' (copied from '+[string]$c.Source+'; SHA-256 '+$sha+'...)')),@('Line',[string]$x.Line),@('As written',[string]$x.Text),@('Time basis','UTC, as current versions write it; check against the version on the computer')))
                $mins=$null;if($pair[0] -eq 'teamviewer' -and $null -ne $x.EndUtc){$mins=[math]::Round(($x.EndUtc-$x.Utc).TotalMinutes,1)}
                $who=$(if($pair[0] -eq 'teamviewer'){'TeamViewer ID '+[string]$x.RemoteId+$(if([string]$x.Name){' ('+[string]$x.Name+')'}else{''})}else{'AnyDesk ID '+[string]$x.RemoteId})
                $t.Sessions.Add([pscustomobject]@{Utc=$x.Utc;Minutes=$mins;Who=$who;From='not recorded in this log';Ref=$rk})
            }
            $t.Sources.Add(@('ok',([string]$app.Name+' connection log'),([string]$parsed.Count+' incoming connection(s) in '+[string]$c.Copy),$(if($parsed.Count){$t.Sessions[$t.Sessions.Count-1].Ref}else{''})))
        }
    }
    # Remote Desktop
    $evs=@(Get-TcRaList (Read-TcRaJson (Join-Path $dir 'events.json')))
    $rdp=@(Get-TcRaRdpSessions $evs);$t=& $getTool 'rdp' $null 'Remote Desktop (RDP)';$t.Group='Built into Windows'
    $deny=@($items | Where-Object {[string]$_.Source -eq 'Remote Desktop settings'});$t.How='Security 4624 type 10, RemoteConnectionManager 1149, LocalSessionManager 21-25'
    foreach($x in $rdp){$rk=& $addRec (New-TcRaRec ([string]$x.Kind) @(@('Source','events.json (copied from the computer''s event logs by the incident trace)'),@('Record',[string]$x.Ref),@('Time (UTC)',$(if($null -ne $x.Utc){$x.Utc.ToString('yyyy-MM-dd HH:mm:ss')}else{''})),@('Ended (UTC)',$(if($null -ne $x.EndUtc){$x.EndUtc.ToString('yyyy-MM-dd HH:mm:ss')}else{''})),@('Same sign-in also in',(@($x.Also) -join '; ')),@('Account',[string]$x.Who),@('From',[string]$x.From),@('Message',([string](Get-TcRaP $x.Ev 'Message' '')).Split("`n")[0])))
        $t.Sessions.Add([pscustomobject]@{Utc=$x.Utc;Minutes=$(if($null -ne $x.EndUtc){[math]::Round(($x.EndUtc-$x.Utc).TotalMinutes,1)}else{$null});Who=$(if($x.Who){$x.Who}else{'account not recorded'});From=$(if($x.From){$x.From}else{'not recorded'});Ref=$rk})}
    $cnt=@{};foreach($x in $rdp){$cnt[[string]$x.Kind]=1+[int]$cnt[[string]$x.Kind]}
    $t.Sources.Add(@($(if($rdp.Count){'ok'}else{'ok'}),'Event logs',$(if($rdp.Count){(@($cnt.Keys | ForEach-Object {[string]$cnt[$_]+' x '+$_}) -join '; ')}else{'No Remote Desktop sign-ins in the copied logs'}),$(if($t.Sessions.Count){$t.Sessions[0].Ref}else{''})))
    if($deny.Count){$t.Sources.Add(@('ok','Settings',[string]$deny[0].Detail,''));$t.State.Add($(if([string]$deny[0].Detail -like '1*'){'Remote Desktop is turned off now'}else{'Remote Desktop is allowed now'}))}
    # window and axis in the case time zone
    $w0=$null;$w1=$null;if($from){$w0=[TimeZoneInfo]::ConvertTimeToUtc([datetime]::ParseExact($from,'yyyy-MM-dd',$null),$tz)};if($to){$w1=[TimeZoneInfo]::ConvertTimeToUtc([datetime]::ParseExact($to,'yyyy-MM-dd',$null).AddDays(1).AddMinutes(-1),$tz)}
    $all=@($tools.Values | ForEach-Object {@($_.Sessions | ForEach-Object {$_.Utc})+@($_.Runs | ForEach-Object {$_.Utc})} | Where-Object {$null -ne $_} | Sort-Object)
    if($null -eq $w0){$w0=$(if($all.Count){$all[0]}else{(Get-Date).ToUniversalTime().AddDays(-7)})};if($null -eq $w1){$w1=$(if($all.Count){$all[-1]}else{(Get-Date).ToUniversalTime()})}
    $a0=$w0.AddDays(-5);$a1=$w1.AddDays(3);if($all.Count){if($all[0] -lt $a0){$a0=$all[0].AddDays(-1)};if($all[-1] -gt $a1){$a1=$all[-1].AddDays(1)}}
    $model.Window=@((Format-TcRaLocal $w0 $tz),(Format-TcRaLocal $w1 $tz));$model.Axis=@((Format-TcRaLocal $a0 $tz),(Format-TcRaLocal $a1 $tz))
    $model.WindowLabel=$(if($from){'Incident window '+$from+$(if($to -and $to -ne $from){' to '+$to}else{''})}else{'No matter period set: the window spans what was found'})
    $model.Scope=('Run '+$model.Run+' - '+(Get-RcZoneWord $tz)+' time - remote-support tools in the catalog, Remote Desktop and Quick Assist')
    # verdicts and the screen's shape
    $liveRun=@();if(Get-Command Get-TcRunningRemote -ErrorAction SilentlyContinue){try{$liveRun=@(Get-TcRunningRemote $dir (Get-TcItCatalog))}catch{}}
    $list=New-Object 'System.Collections.Generic.List[object]'
    foreach($t in $tools.Values){
        $isNever=($t.App -and $null -ne $cat.ById[$t.App] -and [string]$cat.ById[$t.App].Match -eq 'never')
        if($t.Id -eq 'rdp'){$verdict=$(if($t.Sessions.Count){'never'}else{'none'});$vt='Built into Windows'}
        elseif($isNever){$verdict='never';$vt=([string]$t.Name+' is built into Windows and is never marked as your IT.')}
        else{$v=Get-TcItVerdict $clientId ([pscustomobject]@{App=$t.App;Publisher=$t.Publisher;Values=[pscustomobject]$t.Values});$verdict=$v.Status;if($verdict -eq 'unknown' -and $v.Text -like '*not recorded yet*'){$verdict='unknown'};$vt=$v.Text;$t | Add-Member -NotePropertyName Profile -NotePropertyValue $v.Profile -Force}
        $sess=@($t.Sessions | Where-Object {$null -ne $_.Utc} | Sort-Object Utc | ForEach-Object {,@((Format-TcRaLocal $_.Utc $tz),$_.Minutes,[string]$_.Who,[string]$_.From,[string]$_.Ref)})
        if(-not $t.Sessions.Count -and $t.Runs.Count -and $t.App -eq 'quickassist'){$sess=@($t.Runs | Where-Object {$null -ne $_.Utc} | Sort-Object Utc | ForEach-Object {,@((Format-TcRaLocal $_.Utc $tz),$null,'helper not recorded','not recorded',[string]$_.Ref)})}
        $runs=@($t.Runs | Where-Object {$null -ne $_.Utc} | Sort-Object Utc)
        if($runs.Count){$t.Sources.Add(@('ok','Prefetch',($t.Name+' ran '+$runs.Count+' time(s), first '+(Format-TcRaLocal $runs[0].Utc $tz).Replace('T',' ')+', last '+(Format-TcRaLocal $runs[-1].Utc $tz).Replace('T',' ')),$runs[-1].Ref))}
        $builtin=($t.App -and $null -ne $cat.ById[$t.App] -and [string]$cat.ById[$t.App].Match -eq 'never')
        if($builtin){$t.Group='Built into Windows';$t.How='Part of Windows'}
        $state=(@($t.State | Select-Object -Unique) -join ' - ');if(-not $state -and $runs.Count -and $builtin){$state=('opened '+(Format-TcRaLocal $runs[-1].Utc $tz).Replace('T',' '))}elseif(-not $state -and $runs.Count){$state=('ran '+(Format-TcRaLocal $runs[-1].Utc $tz).Replace('T',' ')+'; not installed or running now (portable or removed)')}
        $lrHit=@($liveRun | Where-Object {$m=@(Get-TcRaLiveMatch $_ @($tools.Values));$m.Count -eq 1 -and [object]::ReferenceEquals($m[0],$t)})
        if($lrHit.Count){$lrw='live response: PID '+$lrHit[0].Pid+$(if(@($lrHit[0].Connections).Count){', connected to '+(@($lrHit[0].Connections) -join ', ')}else{', no open connection'})
            $state=$(if($state -like '*; not installed or running now (portable or removed)'){$state.Replace('; not installed or running now (portable or removed)','; not installed (portable) - running at collection ('+$lrw+')')}elseif($state){$state+' ('+$lrw+')'}else{'running at collection ('+$lrw+')'})}
        $inst=$(if($t.Values.Count){(@($t.Values.Keys | ForEach-Object {$_+' '+$t.Values[$_]}) -join ' - ')}elseif($t.Id -eq 'rdp' -or $builtin){'Windows, built in'}else{'no instance details found'})
        $list.Add([pscustomobject]@{Id=$t.Id;Group=$t.Group;Name=$t.Name;Verdict=$verdict;VerdictText=$vt;Profile=[string](Get-TcRaP $t 'Profile' '');Instance=$inst;Signer=$(if($t.Publisher){$t.Publisher+' ('+$t.PublisherBasis+')'}elseif($t.Id -eq 'rdp'){'Windows'}else{'not checked'});State=$(if($state){$state}else{'seen in the trace'});How=$(if($t.How){$t.How}elseif($t.Runs.Count -and -not $t.State.Count){'Portable: never installed'}else{'Found in the trace'});Sessions=@($sess);Sources=@($t.Sources | ForEach-Object {,@($_)})})
    }
    $model.Tools=@($list | Sort-Object @{e={if($_.Group -eq 'Remote tools'){0}else{1}}},@{e={@{'not-yours'=0;'unknown'=1;'never'=2;'yours'=3;'none'=4}[[string]$_.Verdict]}},Name)
    $model['RunningNow']=@()
    if(Get-Command Get-TcRunningRemote -ErrorAction SilentlyContinue){try{$model['RunningNow']=@($liveRun | ForEach-Object {$x=$_;$v=@(Get-TcRaLiveMatch $x @($tools.Values) | ForEach-Object {$tid=[string]$_.Id;$model.Tools | Where-Object {[string]$_.Id -eq $tid}})
        [pscustomobject]@{App=$x.App;Process=$x.Process;Pid=$x.Pid;Path=[string]$x.Path;Connections=@($x.Connections);Started=(Format-TcRaLocal (ConvertTo-TcRaUtc ([string]$x.Started)) $tz);Taken=(Format-TcRaLocal (ConvertTo-TcRaUtc ([string]$x.Taken)) $tz);Verdict=$(if(@($v | ForEach-Object {[string]$_.Verdict} | Select-Object -Unique).Count -eq 1){[string]$v[0].Verdict}else{''})}})}catch{}}
    return [pscustomobject]$model
}
function Get-UiRemoteAudit {
    param($A)
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case);$m=Get-TcMatter ([string]$A.Matter)
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject (Get-TcRemoteAuditModel $c $m) -Depth 12)}
}
