# traceCORE 7.4 - Compromise check.
#
# Answers three questions for one case from records already in it (nothing is collected again, nothing on the computer
# is changed): Was this computer accessed by someone else? How did they get in? Are they still here?
# Each answer has a confidence (confirmed, likely, possible, clear, unknown = "can't tell"), the ATT&CK techniques it
# involves and the evidence behind it, each item with why it counts and what a false alarm looks like.
# "Clear" is only given when the sources that would show it reach back over the incident window.
#
# Reads: the remote access model (V74-RemoteAudit), startup items (V74-Persistence), coverage (V74-Coverage), the
# matter's records.csv (timeline), live response acquisitions (V74-LiveResponse), and from each trace run
# addons-v3.5\07_Downloads\MarkOfTheWeb.csv and addons-v3.5\03_UserRegistry\RunMRU.csv when present.
# Writes only: <case>\compromise-todo.json (which "what to do now" steps were ticked, by whom, when) and custody entries.

$script:TcCxRank=@{confirmed=4;likely=3;possible=2;unknown=1;clear=0}
$script:TcCxTech=[ordered]@{
    'T1219'='Remote Access Software: legitimate remote support tools used to control the computer.'
    'T1021.001'='Remote Desktop Protocol: signing in over Remote Desktop.'
    'T1078'='Valid Accounts: using a real account''s password instead of malware.'
    'T1110'='Brute Force: guessing passwords until one works.'
    'T1566'='Phishing: an email that leads the user to the attacker''s file or page.'
    'T1566.004'='Phishing: voice. A phone call, often a fake support call, that talks the user into letting someone in.'
    'T1204.002'='User Execution, malicious file: the user runs a file they were tricked into downloading.'
    'T1204.004'='User Execution, malicious copy and paste ("ClickFix"): the user is told to paste a command into the Run box.'
    'T1543.003'='Windows Service: a service so the tool starts with Windows.'
    'T1547.001'='Registry Run keys / Startup folder: a program that starts at every sign-in.'
    'T1053.005'='Scheduled Task: a task that starts a program on a schedule or at sign-in.'
    'T1546.012'='Image File Execution Options: Windows starts another program instead of the one asked for.'
    'T1546.003'='WMI event subscription: Windows runs a command when something happens.'
    'T1546.015'='COM hijacking: a per-user override that loads the attacker''s file.'
    'T1547.004'='Winlogon helper: a program started by the Windows sign-in process.'
    'T1547.005'='Security support provider: code loaded into the Windows security process.'
    'T1546.010'='AppInit DLLs: a file loaded into most programs.'
    'T1547.010'='Port monitor: a file loaded by the print spooler as SYSTEM.'
    'T1197'='BITS jobs: Windows downloads or runs something in the background.'
    'T1137.006'='Office add-in: code that starts with Word, Excel or Outlook.'
    'T1176'='Browser extension: an add-on that can read and change the websites the user visits.'
    'T1036.005'='Masquerading: a program named like a Windows file to hide it.'
    'T1059.001'='PowerShell: commands run through PowerShell.'
    'T1068'='Exploitation for Privilege Escalation: loading a vulnerable driver to get full control of Windows or switch off security software.'
    'T1105'='Ingress Tool Transfer: bringing tools onto the computer, often with built-in Windows programs.'
    'T1218'='System Binary Proxy Execution: running the attacker''s code through a signed Windows program.'
    'T1078.004'='Valid Accounts, cloud accounts: signing in to Microsoft 365 with a real user''s sign-in.'
    'T1110.003'='Password spraying and guessing: trying passwords until one works.'
    'T1557'='Adversary in the middle: a fake sign-in page that passes the password and multi-factor code on to Microsoft and keeps the session.'
    'T1098.005'='Device registration: adding the attacker''s own phone or key as a sign-in method.'
    'T1528'='Steal application access token: an app the user consented to that can read or send their mail.'
    'T1114.003'='Email forwarding rule: mail copied or forwarded to the attacker, often hidden from the user.'
    'T1098.002'='Additional email delegate permissions: access to more mailboxes.'
}
$script:TcCxTechName=@{'T1078.004'='Valid Accounts: cloud accounts';'T1110.003'='Brute Force: password spraying';'T1557'='Adversary-in-the-Middle (fake sign-in page)';'T1098.005'='Account Manipulation: device registration';'T1528'='Steal Application Access Token';'T1114.003'='Email Forwarding Rule';'T1098.002'='Additional email delegate permissions';'T1219'='Remote Access Software';'T1021.001'='Remote Desktop Protocol';'T1078'='Valid Accounts';'T1110'='Brute Force';'T1566'='Phishing';'T1566.004'='Phishing: voice';'T1204.002'='User Execution: malicious file';'T1204.004'='User Execution: copy and paste';'T1543.003'='Windows Service';'T1547.001'='Run keys';'T1053.005'='Scheduled Task';'T1546.012'='Image File Execution Options';'T1546.003'='WMI subscription';'T1546.015'='COM hijacking';'T1547.004'='Winlogon helper';'T1547.005'='Security support provider';'T1546.010'='AppInit DLLs';'T1547.010'='Port monitor';'T1197'='BITS jobs';'T1137.006'='Office add-in';'T1176'='Browser extension';'T1036.005'='Masquerading: Windows name';'T1059.001'='PowerShell';'T1068'='Exploitation for Privilege Escalation';'T1105'='Ingress Tool Transfer';'T1218'='System Binary Proxy Execution';'T1140'='Deobfuscate/Decode Files';'T1027'='Obfuscated Files';'T1564.004'='NTFS Alternate Data Streams';'T1127'='Trusted Developer Utilities';'T1003'='OS Credential Dumping'}
$script:TcCxPeTech=@{run='T1547.001';startup='T1547.001';svc='T1543.003';task='T1053.005';ifeo='T1546.012';wmi='T1546.003';com='T1546.015';winlogon='T1547.004';lsa='T1547.005';appinit='T1546.010';print='T1547.010';bits='T1197';office='T1137.006';ext='T1176'}

function Get-TcCxP {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N] -and $null -ne $O.$N){return $O.$N};return $D}
function Get-TcCxT {
    # Any local time text -> 'yyyy-MM-dd HH:mm:ss' (sortable), or '' when it is not a time.
    param([string]$T)
    $T=$T.Trim().Replace('T',' ');if(-not $T){return ''}
    if($T -match '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$'){return $T+':00'}
    if($T -match '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}'){return $T.Substring(0,19)}
    foreach($f in @('M/d/yyyy h:mm:ss tt','M/d/yyyy H:mm:ss','d/M/yyyy H:mm:ss','dd.MM.yyyy HH:mm:ss','yyyy-MM-dd')){
        $d=[datetime]::MinValue;if([datetime]::TryParseExact($T,$f,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$d)){return $d.ToString('yyyy-MM-dd HH:mm:ss')}}
    return ''
}
function Test-TcCxPublicIp {
    param([string]$A)
    $A=$A.Trim();if(-not $A -or $A -eq '-'){return $false}
    $ip=$null;if(-not [Net.IPAddress]::TryParse($A,[ref]$ip)){return $false}
    if($ip.AddressFamily -eq 'InterNetworkV6'){return -not ($ip.IsIPv6LinkLocal -or $ip.IsIPv6SiteLocal -or [Net.IPAddress]::IsLoopback($ip) -or $A -match '^(?i)f[cd]')}
    $b=$ip.GetAddressBytes()
    if($b[0] -eq 10 -or $b[0] -eq 127 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254) -or $b[0] -eq 0){return $false}
    return $true
}
function Get-TcCxTokens {
    # Words that identify one remote tool's instance in other records: instance IDs, relay hosts, the product name.
    param($Tool)
    $t=New-Object 'System.Collections.Generic.List[string]'
    foreach($m in [regex]::Matches([string](Get-TcCxP $Tool 'Instance' ''),'(?i)\b[0-9a-f]{12,}\b|\b[a-z0-9-]+(\.[a-z0-9-]+){1,}\.[a-z]{2,}\b')){$t.Add($m.Value.ToLowerInvariant())}
    $n=([string](Get-TcCxP $Tool 'Name' '')).ToLowerInvariant() -replace '[^a-z0-9]',''
    if($t.Count -eq 0 -and $n.Length -ge 5){$t.Add($n)}
    return @($t | Select-Object -Unique)
}
function Read-TcCxTodo {param($C) $p=Join-Path $C.Path 'compromise-todo.json';if(-not (Test-Path -LiteralPath $p)){return @{}};$h=@{};try{$j=[IO.File]::ReadAllText($p) | ConvertFrom-Json;foreach($x in @($j.PSObject.Properties)){$h[$x.Name]=[string]$x.Value}}catch{};return $h}

function Get-TcCompromiseModel {
    param($C,$M)
    if(@('M365','Microsoft 365') -contains [string](Get-TcCxP $C 'Kind' '') -and (Get-Command Get-TcM365CompromiseModel -ErrorAction SilentlyContinue)){return (Get-TcM365CompromiseModel $C $M)}
    $tz=Get-RcTz $M;$zw=Get-RcZoneWord $tz
    $from=[string](Get-TcCxP $M 'PeriodStart' '');$to=[string](Get-TcCxP $M 'PeriodEnd' '')
    $w0=$(if($from){$from+' 00:00:00'}else{'0000'});$w1=$(if($to){$to+' 23:59:59'}else{'9999'})
    $inWin={param([string]$t) $t -and $t -ge $w0 -and $t -le $w1}
    $computer=[string](Get-TcCxP $C 'Computer' '')
    $ra=$null;try{$ra=Get-TcRemoteAuditModel $C $M}catch{}
    $pe=$null;try{$pe=Get-TcPersistModel $C $M}catch{}
    $cv=$null;try{$cv=Get-TcCoverageModel $C $M}catch{}
    $noRun=($null -eq $ra -or [bool]$ra.NoRun)
    # records of this computer from the matter timeline
    $recs=@();$rp=Join-Path $M.Path 'records.csv'
    if(Test-Path -LiteralPath $rp){$recs=@(Import-Csv -LiteralPath $rp | Where-Object {-not $computer -or -not [string]$_.Computer -or [string]$_.Computer -eq $computer})}
    $runs=@(Get-TcCaseRuns $C | Where-Object {[string]$_.Path -and (Test-Path -LiteralPath ([string]$_.Path))})
    # evidence store
    $ev=@{};$n=[ref]0
    $add={param([string]$When,[string]$What,[string]$Detail,[string]$Src,[string]$Title,[string]$Why,$Rows,[string]$FalseAlarm,[string]$Open,[string]$Ref)
        $n.Value++;$id='e'+$n.Value
        $ev[$id]=[pscustomobject]@{Id=$id;When=$When;What=$What;Detail=$Detail;Src=$Src;Title=$Title;Why=$Why;Rows=@($Rows);False=$FalseAlarm;Open=$Open;Ref=$Ref};return $id}
    $raRows={param([string]$k) if($null -eq $ra -or -not $ra.Recs -or -not $ra.Recs.PSObject.Properties[$k]){return @()};return @(@($ra.Recs.$k.Rows) | ForEach-Object {,@([string]$_[0],[string]$_[1])})}
    $recRows={param($r) return @(@('When ('+$zw+')',[string]$r.Start),@('What',[string]$r.Action),@('Account',[string]$r.Account),@('Address',[string]$r.Address),@('Detail',[string]$r.Detail),@('Source',([string]$r.SourceCode+' '+[string]$r.SourceRef).Trim()) | Where-Object {$_[1]})}
    $tools=@();$running=@();if($null -ne $ra -and -not $noRun){$tools=@($ra.Tools);$running=@(Get-TcCxP $ra 'RunningNow' @())}
    $notMine=@($tools | Where-Object {@('not-yours','unknown') -contains [string]$_.Verdict -and @('rdp','quickassist') -notcontains [string]$_.Id})
    foreach($t in $tools){$same=@($tools | Where-Object {[string]$_.Name -eq [string]$t.Name}).Count;$hx=@([regex]::Matches([string](Get-TcCxP $t 'Instance' ''),'(?i)\b[0-9a-f]{12,}\b') | ForEach-Object {$_.Value})
        $t | Add-Member -NotePropertyName Label -NotePropertyValue $(if($same -gt 1 -and $hx.Count){[string]$t.Name+' ('+$hx[0].Substring(0,8)+'...)'}else{[string]$t.Name}) -Force}
    $isRunning={param($t) $tok=@(Get-TcCxTokens $t);return [bool]@($running | Where-Object {$rp=([string](Get-TcCxP $_ 'Path' '')).ToLowerInvariant();@($tok | Where-Object {$rp.Contains($_)}).Count -or ([string]$_.App -eq [string]$t.Name -and @($tools | Where-Object {[string]$_.Name -eq [string]$t.Name}).Count -eq 1)}).Count}
    $verdictWord=@{'not-yours'='same product as your IT, but not your instance';'unknown'='not in this client''s IT profiles'}
    $falseTool='The client uses a second support company or a vendor that uses this tool. Ask the client; if so, add it to their IT profiles and check again.'
    $covOf={param([string]$id) if($null -eq $cv){return $null};return @(@($cv.Sources) | Where-Object {[string]$_.Id -eq $id})[0]}
    $sec=& $covOf 'Security'
    $secOk=($null -ne $sec -and [string]$sec.Status -eq 'ok')
    $gaps=@();if($null -ne $cv){$gaps=@(@($cv.Sources) | Where-Object {@('gap','off') -contains [string]$_.Status})}
    $acq=@();foreach($r in $runs){try{$acq+=@(Read-TcAcquisitions ([string]$r.Path))}catch{}}
    $live=@($acq | Where-Object {[string]$_.Kind -eq 'Live response'})
    $mem=@($acq | Where-Object {[string]$_.Kind -eq 'Memory capture'})
    # rule hits from imported tool output (Hayabusa, Chainsaw): leads, never more than "possible" on their own
    $detAll=@($recs | Where-Object {[string]$_.Kind -eq 'Detection' -and (& $inWin (Get-TcCxT ([string]$_.Start))) -and [string]$_.Detail -match '(?i)Level: (critical|high)'})
    $detPart={param($r) $tg=@([regex]::Matches([string]$r.Detail,'\bT\d{4}(\.\d{3})?\b') | ForEach-Object {$_.Value});$ti=[string]$r.Action
        if(@($tg | Where-Object {$_ -match '^T(1543|1547|1053|1546|1136|1098|1505|1197|1037)'}).Count -or $ti -match '(?i)service|scheduled task|run key|persist|backdoor|startup|debugger|autorun'){return 'q3'}
        if(@($tg | Where-Object {$_ -match '^T(1566|1204|1110|1190|1189|1059)'}).Count -or $ti -match '(?i)brute|failed logon|phish|macro|download|clickfix|encoded'){return 'q2'}
        if(@($tg | Where-Object {$_ -match '^T(1219|1021|1078|1133)'}).Count -or $ti -match '(?i)logon|rdp|remote|lateral'){return 'q1'}
        return ''}
    $detBy=@{q1=@();q2=@();q3=@()};foreach($r in $detAll){$k=& $detPart $r;if($k){$detBy[$k]+=$r}}
    $rpHits=@();if(Get-Command Get-TcRulePackHits -ErrorAction SilentlyContinue){try{$rpHits=@(Get-TcRulePackHits $C $recs $pe $runs)}catch{}}
    $addRp={param($List,$TechList,[string]$Part)
        $hs=@($rpHits | Where-Object {$_.Part -eq $Part} | Sort-Object @{e={$script:TcCxRank[[string]$_.Level]};Descending=$true} | Select-Object -First 8)
        foreach($h in $hs){$mt=([string]$h.Mitre).Split('.')[0];foreach($x in @([string]$h.Mitre,$mt)){if($x -and $script:TcCxTechName.ContainsKey($x)){$TechList.Add($x);break}}
            $List.Add((& $add (Get-TcCxT ([string]$h.When)) ([string]$h.What) ([string]$h.Detail) ([string]$h.Src) ([string]$h.Title) ([string]$h.Why) @($h.Rows) ([string]$h.False) ([string]$h.Open) ([string]$h.Ref)))}
        return $hs}
    $addDet={param($List,$TechList,[string]$Part)
        $sorted=@($detBy[$Part] | Sort-Object @{e={if([string]$_.Detail -match '(?i)Level: critical'){0}else{1}}},@{e={[string]$_.Start}} | Select-Object -First 5)
        foreach($r in $sorted){$tg=@([regex]::Matches([string]$r.Detail,'\bT\d{4}(\.\d{3})?\b') | ForEach-Object {$_.Value});foreach($x in $tg){if($script:TcCxTechName.ContainsKey($x)){$TechList.Add($x)}}
            $List.Add((& $add (Get-TcCxT ([string]$r.Start)) ([string]$r.Action) ([string]$r.Detail) ([string]$r.SourceCode) 'Rule hit in imported tool output' ('A detection rule in '+(([string]$r.SourceCode) -replace ' import .*$','')+' matched this event. On its own a rule hit is a lead, not proof.') (& $recRows $r) 'Rules also match some normal activity. Open the event in the timeline and check what it says.' 'timeline' ('timeline:'+[string]$r.RecordId)))}
        return $sorted.Count}

    # ------------------------------------------------------------------ 1. accessed by someone else?
    $q1=New-Object 'System.Collections.Generic.List[string]';$q1Tech=New-Object 'System.Collections.Generic.List[string]';$q1V='clear';$q1Bits=New-Object 'System.Collections.Generic.List[string]'
    $accessIps=New-Object 'System.Collections.Generic.List[string]';$firstAccess=''
    foreach($t in $notMine){
        $s=@(@($t.Sessions) | Where-Object {& $inWin (Get-TcCxT ([string]$_[0]))})
        foreach($x in $s){$w=Get-TcCxT ([string]$x[0]);if(-not $firstAccess -or $w -lt $firstAccess){$firstAccess=$w}
            $len=$(if([string]$x[1]){[string][Math]::Round([double]$x[1])+' min'}else{'length not recorded'})
            $q1.Add((& $add $w ([string]$t.Label+' session, '+$len) ('By "'+[string]$x[2]+'"'+$(if([string]$x[3] -and [string]$x[3] -ne 'not in the event'){' from '+[string]$x[3]}else{''})+' - '+$verdictWord[[string]$t.Verdict]) 'Remote access' ([string]$t.Label+' session') ('A remote tool ('+$verdictWord[[string]$t.Verdict]+') connected inside the incident window.') (@(@('Tool',[string]$t.Label),@('Instance',[string]$t.Instance))+@(& $raRows ([string]$x[4]))) $falseTool 'remote' ('remote:'+[string]$ra.Run+'#'+[string]$x[4])))
            if([string]$x[3] -and (Test-TcCxPublicIp ([string]$x[3]))){$accessIps.Add([string]$x[3])}}
        if($s.Count){$q1V='confirmed';$q1Tech.Add('T1219');$q1Bits.Add(([string]$t.Label+' ('+$verdictWord[[string]$t.Verdict]+') connected '+$s.Count+' time'+$(if($s.Count -eq 1){''}else{'s'})+' in the incident window'))}
    }
    foreach($r in @($recs | Where-Object {[string]$_.Kind -eq 'Remote sign-in' -and (& $inWin (Get-TcCxT ([string]$_.Start)))})){
        $w=Get-TcCxT ([string]$r.Start);$pub=Test-TcCxPublicIp ([string]$r.Address)
        $q1.Add((& $add $w ('Remote Desktop sign-in as '+[string]$r.Account) ($(if([string]$r.Address){'From '+[string]$r.Address+$(if($pub){' (outside the office)'}else{' (local network)'})}else{'Address not recorded'})+'; logon type 10') ([string]$r.SourceCode) 'Remote Desktop sign-in' $(if($pub){'A Remote Desktop sign-in from an address outside the office, in the incident window, with the account''s own password.'}else{'A Remote Desktop sign-in inside the incident window from the local network.'}) (& $recRows $r) ('The user or IT signed in from home or another office. Ask whether '+$(if([string]$r.Address){[string]$r.Address}else{'that address'})+' is theirs.') 'timeline' ('timeline:'+[string]$r.RecordId)))
        if($pub){$q1V='confirmed';$accessIps.Add([string]$r.Address);if(-not $firstAccess -or $w -lt $firstAccess){$firstAccess=$w};$q1Tech.Add('T1021.001');$q1Tech.Add('T1078');$q1Bits.Add(('Remote Desktop was signed into from '+[string]$r.Address))}
        elseif($script:TcCxRank[$q1V] -lt 2){$q1V='possible';$q1Tech.Add('T1021.001');$q1Bits.Add('Remote Desktop was used from the local network')}
    }
    if($q1V -ne 'confirmed'){
        foreach($rn in @($running | Where-Object {[string]$_.Verdict -ne 'yours' -and @($_.Connections).Count})){
            $w=Get-TcCxT ([string]$rn.Taken)
            $q1.Add((& $add $w ([string]$rn.App+' connected at collection') ([string]$rn.Process+' to '+(@($rn.Connections) -join ', ')) 'Live response' ([string]$rn.App+' connected') 'A remote tool that is not your IT was connected when traceCORE arrived.' @(@('Program',[string](Get-TcCxP $rn 'Path' $rn.Process)),@('PID',[string]$rn.Pid),@('Connections',(@($rn.Connections) -join ', '))) $falseTool 'remote' ''))
            $q1V='confirmed';$q1Tech.Add('T1219');$q1Bits.Add(([string]$rn.App+' was connected when traceCORE arrived'))}
    }
    if($script:TcCxRank[$q1V] -lt 3){
        foreach($t in $notMine){$s=@(@($t.Sessions) | Where-Object {-not (& $inWin (Get-TcCxT ([string]$_[0])))})
            if($s.Count){$x=$s[-1];$w=Get-TcCxT ([string]$x[0])
                $q1.Add((& $add $w ([string]$t.Label+' session outside the window') ('By "'+[string]$x[2]+'"; '+$s.Count+' session'+$(if($s.Count -eq 1){''}else{'s'})+' outside the incident window') 'Remote access' ([string]$t.Label+' session') ('A remote tool ('+$verdictWord[[string]$t.Verdict]+') connected, but outside the incident window.') (& $raRows ([string]$x[4])) $falseTool 'remote' ('remote:'+[string]$ra.Run+'#'+[string]$x[4])))
                $q1V='likely';$q1Tech.Add('T1219');$q1Bits.Add(([string]$t.Label+' ('+$verdictWord[[string]$t.Verdict]+') connected outside the incident window'))}}
    }
    if($script:TcCxRank[$q1V] -lt 2){
        foreach($t in @($notMine | Where-Object {-not @($_.Sessions).Count})){
            $q1.Add((& $add '' ([string]$t.Label+' is on this computer') ([string]$t.State) 'Remote access' ([string]$t.Label) ('A remote tool ('+$verdictWord[[string]$t.Verdict]+') is present, but no session was recorded.') @(@('Tool',[string]$t.Label),@('State',[string]$t.State),@('How it got there',[string]$t.How)) $falseTool 'remote' ''))
            $q1V='possible';$q1Tech.Add('T1219');$q1Bits.Add(([string]$t.Label+' is present without a recorded session'))}
        foreach($t in @($tools | Where-Object {[string]$_.Id -eq 'quickassist'})){foreach($x in @(@($t.Sessions) | Where-Object {& $inWin (Get-TcCxT ([string]$_[0]))})){
            $q1.Add((& $add (Get-TcCxT ([string]$x[0])) 'Quick Assist opened' 'Built into Windows; Windows keeps no record of who connected' 'Remote access' 'Quick Assist opened' 'Quick Assist lets someone else see and control the computer; it was opened in the incident window.' (& $raRows ([string]$x[4])) 'Help from family or IT. On its own it proves nothing.' 'remote' ('remote:'+[string]$ra.Run+'#'+[string]$x[4])))
            $q1V='possible';$q1Tech.Add('T1219');$q1Bits.Add('Quick Assist was opened in the incident window')}}
    }
    $nd1=& $addDet $q1 $q1Tech 'q1';if($nd1 -and $script:TcCxRank[$q1V] -lt 2){$q1V='possible';$q1Bits.Add(([string]$nd1+' rule hit'+$(if($nd1 -eq 1){''}else{'s'})+' in imported tool output point to remote access'))}
    $q1Limit=''
    if($noRun -and $script:TcCxRank[$q1V] -lt 2){$q1V='unknown';$q1Limit='there is no incident trace in this case yet.'}
    elseif($q1V -eq 'clear' -and -not $secOk){$q1V='unknown';$q1Limit=('the Security log does not cover the incident window ('+$(if($null -ne $sec){[string]$sec.Text}else{'not read'})+'), so a sign-in could be missing.')}
    elseif(@('confirmed','likely') -notcontains $q1V -and $gaps.Count){$q1Limit=(([string]$gaps.Count)+' source'+$(if($gaps.Count -eq 1){''}else{'s'})+' did not cover the window: '+((@($gaps | ForEach-Object {[string]$_.Name}) | Select-Object -First 4) -join ', ')+'.')}
    $q1Answer=$(switch($q1V){
        'confirmed'{'Yes. '+(($q1Bits | Select-Object -Unique) -join '; ')+'.'}
        'likely'{'Probably. '+(($q1Bits | Select-Object -Unique) -join '; ')+'.'}
        'possible'{'Maybe. '+(($q1Bits | Select-Object -Unique) -join '; ')+'. None of this shows a connection by itself.'}
        'clear'{'No sign of it. No remote tool outside your IT connected and nobody signed in over Remote Desktop from outside, and the logs that would show it cover the incident window.'}
        default{'Can''t tell. No sign of access was found, but '+$q1Limit}})
    if($q1V -eq 'unknown'){$q1Limit=''}

    # ------------------------------------------------------------------ 2. how did they get in?
    $q2=New-Object 'System.Collections.Generic.List[string]';$q2Tech=New-Object 'System.Collections.Generic.List[string]';$q2V='clear';$q2Steps=New-Object 'System.Collections.Generic.List[string]';$q2Limit=''
    $anchor=$firstAccess
    $install=$null
    foreach($t in @($notMine)){$tok=@(Get-TcCxTokens $t);if(-not $tok.Count){continue}
        foreach($r in @($recs | Where-Object {@('Startup item','Service install','Install','Program first seen') -contains [string]$_.Kind})){
            $txt=([string]$r.Action+' '+[string]$r.Detail).ToLowerInvariant()
            if(@($tok | Where-Object {$txt.Contains($_)}).Count){$w=Get-TcCxT ([string]$r.Start);if($null -eq $install -or $w -lt $install.When){$install=[pscustomobject]@{When=$w;Rec=$r;Tool=$t;Tok=$tok}}}}}
    if($null -ne $install){$a2=$install.When;if(-not $anchor -or $a2 -lt $anchor){$anchor=$a2}}
    $hasSomething=($script:TcCxRank[$q1V] -ge 2)
    if($hasSomething -and $anchor){
        $back=([datetime]::ParseExact($anchor,'yyyy-MM-dd HH:mm:ss',$null)).AddDays(-3).ToString('yyyy-MM-dd HH:mm:ss')
        $back7=([datetime]::ParseExact($anchor,'yyyy-MM-dd HH:mm:ss',$null)).AddDays(-7).ToString('yyyy-MM-dd HH:mm:ss')
        $near={param([string]$w,[string]$b) $w -and $w -ge $b -and $w -le $anchor}
        # email the email check called phishing
        foreach($r in @($recs | Where-Object {[string]$_.Kind -eq 'Email' -and [string]$_.Detail -match '(?i)phishing|scam|fraud' -and (& $near (Get-TcCxT ([string]$_.Start)) $back7)})){
            $q2.Add((& $add (Get-TcCxT ([string]$r.Start)) ('Email: '+([string]$r.Action -replace '^Email sent: ','')) ([string]$r.Detail) 'Email check' 'Email the email check flagged' 'An email the email check called phishing arrived shortly before the attacker got in.' (& $recRows $r) 'A phishing email that the user ignored. It counts only together with what came next.' 'timeline' ('timeline:'+[string]$r.RecordId)))
            $q2Tech.Add('T1566');$q2Steps.Add('email')}
        # downloads with Mark of the Web
        foreach($run in $runs){$mf=Join-Path ([string]$run.Path) 'addons-v3.5\07_Downloads\MarkOfTheWeb.csv';if(-not (Test-Path -LiteralPath $mf)){continue}
            foreach($d in @(Import-Csv -LiteralPath $mf)){$w=Get-TcCxT ([string]$d.Created);$f=[string]$d.File;$hu=[string]$d.HostUrl
                if($f -notmatch '(?i)\.(exe|msi|js|vbs|hta|ps1|bat|cmd|scr|lnk|iso|img|zip)$'){continue}
                $toolHit=($null -ne $install -and @($install.Tok | Where-Object {($hu+' '+$f).ToLowerInvariant().Contains($_)}).Count)
                if(-not ($toolHit -or (& $near $w $back))){continue}
                $q2.Add((& $add $w ('Downloaded '+(Split-Path -Leaf $f)) ($(if($hu){'From '+$hu}else{'Internet download (Mark of the Web)'})) 'Downloads' 'Download' $(if($toolHit){'The installer of the attacker''s remote tool came from the internet, from the address shown.'}else{'A program was downloaded from the internet shortly before the attacker got in.'}) @(@('File',$f),@('Created (PC time)',[string]$d.Created),@('HostUrl',$hu),@('ReferrerUrl',[string]$d.ReferrerUrl),@('Source',([string]$run.Name+'\addons-v3.5\07_Downloads\MarkOfTheWeb.csv'))) 'A download from the client''s own IT or a known vendor; check the address.' 'timeline' ''))
                $q2Tech.Add('T1204.002');$q2Steps.Add($(if($toolHit){'download-tool'}else{'download'}))}}
        # ClickFix: Run box history
        foreach($run in $runs){$rf=Join-Path ([string]$run.Path) 'addons-v3.5\03_UserRegistry\RunMRU.csv';if(-not (Test-Path -LiteralPath $rf)){continue}
            foreach($x in @(Import-Csv -LiteralPath $rf | Where-Object {[string]$_.Command -match '(?i)powershell|pwsh|mshta|curl|wget|bitsadmin|certutil|iex|invoke-webrequest|https?://|cmd(\.exe)?\s*/c'})){
                $q2.Add((& $add '' 'Command pasted into the Run box' ([string]$x.Command) 'Run box history' 'Run box history (ClickFix)' 'Fake "verify you are human" pages tell the user to press Windows+R and paste a command; this one downloads or runs code. Windows keeps no time for it.' @(@('User',[string]$x.User),@('Command',[string]$x.Command),@('Source',([string]$run.Name+'\addons-v3.5\03_UserRegistry\RunMRU.csv'))) 'An IT person typed it while fixing something. Ask who uses the Run box on this computer.' 'timeline' ''))
                $q2Tech.Add('T1204.004');$q2Steps.Add('clickfix')}}
        # Quick Assist before the remote tool (fake support call)
        foreach($t in @($tools | Where-Object {[string]$_.Id -eq 'quickassist'})){foreach($x in @(@($t.Sessions) | Where-Object {& $near (Get-TcCxT ([string]$_[0])) $back7})){
            $q2.Add((& $add (Get-TcCxT ([string]$x[0])) 'Quick Assist opened' 'Built into Windows; no record of who connected' 'Remote access' 'Quick Assist opened' 'Fake support calls often start with Quick Assist and then install a lasting tool.' (& $raRows ([string]$x[4])) 'Real help from family or IT. On its own it proves nothing.' 'remote' ('remote:'+[string]$ra.Run+'#'+[string]$x[4])))
            $q2Tech.Add('T1566.004');$q2Steps.Add('quickassist')}}
        # the install of the attacker's tool
        if($null -ne $install){$r=$install.Rec
            $q2.Add((& $add $install.When ('Installed: '+[string]$install.Tool.Label) ([string]$r.Action) ([string]$r.SourceCode) ([string]$install.Tool.Label+' installed') 'The remote tool that is not your IT was installed here before it connected.' (& $recRows $r) 'An install by the client''s IT; check the instance against the IT profile.' 'remote' ('timeline:'+[string]$r.RecordId)))
            $q2Tech.Add('T1219');$q2Steps.Add('install')}
        # password guessing before a Remote Desktop sign-in from the same address
        foreach($ip in @($accessIps | Select-Object -Unique)){
            $fails=@($recs | Where-Object {[string]$_.Kind -eq 'Failed sign-in' -and [string]$_.Address -eq $ip -and (& $near (Get-TcCxT ([string]$_.Start)) $back)})
            if($fails.Count -ge 10){$f0=$fails[0]
                $q2.Add((& $add (Get-TcCxT ([string]$f0.Start)) ([string]$fails.Count+' failed sign-ins from '+$ip) ('Before the successful Remote Desktop sign-in from the same address; accounts tried: '+((@($fails | ForEach-Object {[string]$_.Account} | Select-Object -Unique) | Select-Object -First 5) -join ', ')) 'Security 4625' 'Password guessing' 'Many failed sign-ins from one outside address, then a success from it: the password was guessed.' (& $recRows $f0) 'A user who forgot a changed password. That gives a handful of failures, not dozens.' 'timeline' ('timeline:'+[string]$f0.RecordId)))
                $q2Tech.Add('T1110');$q2Steps.Add('bruteforce')}}
        $st=@($q2Steps | Select-Object -Unique)
        $chain=@($st | Where-Object {@('email','download','download-tool','clickfix','quickassist','bruteforce') -contains $_}).Count
        if(($st -contains 'install' -and $chain) -or $st -contains 'bruteforce' -or $st -contains 'download-tool'){$q2V='likely'}elseif($st.Count){$q2V='possible'}else{$q2V='unknown'}
        $fmt={param([string]$w) if(-not $w){return ''};$d=[datetime]::ParseExact($w,'yyyy-MM-dd HH:mm:ss',$null);return (' on '+$d.ToString('d MMM h:mm tt',[Globalization.CultureInfo]::InvariantCulture))}
        $phr=New-Object 'System.Collections.Generic.List[string]'
        $undated=New-Object 'System.Collections.Generic.List[string]'
        foreach($e in @(@($q2) | ForEach-Object {$ev[$_]} | Sort-Object @{e={if($_.When){$_.When}else{'9999'}}})){$wt=& $fmt $e.When
            $s=$(if($e.What -like 'Email:*'){'an email the email check called phishing arrived'+$wt}
                elseif($e.What -like 'Downloaded *'){$e.What.Substring(11)+' was downloaded'+$(if($e.Detail -like 'From *'){$u=$null;if([Uri]::TryCreate($e.Detail.Substring(5),'Absolute',[ref]$u)){' from '+$u.Host}else{''}}else{''})+$wt}
                elseif($e.What -like 'Command pasted*'){'a command was pasted into the Run box (Windows keeps no time for it)'}
                elseif($e.What -like 'Quick Assist*'){'Quick Assist was opened'+$wt}
                elseif($e.What -like 'Installed: *'){$e.What.Substring(11)+' was installed'+$wt}
                else{$e.What+$wt})
            if($e.When){$phr.Add($s)}else{$undated.Add($s)}}
        if($firstAccess -and $phr.Count){$phr.Add(('the first connection followed'+(& $fmt $firstAccess)))}
        $lead=$(if($st -contains 'bruteforce'){' by guessing the password'}elseif($st -contains 'clickfix'){' through a pasted command (the "ClickFix" fake check)'}elseif($st -contains 'email'){' through an email'}elseif($st -contains 'quickassist'){' through a fake support call'}elseif($st -contains 'download-tool' -or $st -contains 'download'){' through a download'}else{''})
        $story=($phr -join ', then ');if($undated.Count){$story=$(if($story){$story+'; also, '}else{''})+($undated -join '; ')}
        $q2Answer=$(switch($q2V){'likely'{'Probably'+$lead+': '+$story+'.'}'possible'{'Possibly'+$lead+': '+$story+'.'}default{'Can''t tell. Nothing in the case shows how they got in: no flagged email, download, Run box command, install or password guessing before the first access.'}})
        if($q2V -ne 'unknown'){
            $miss=New-Object 'System.Collections.Generic.List[string]'
            if($st -notcontains 'email' -and $st -notcontains 'clickfix' -and $st -notcontains 'bruteforce'){$miss.Add('how the user was led to it (email, call or web page) is not in the case')}
            if(@($runs | Where-Object {Test-Path -LiteralPath (Join-Path ([string]$_.Path) 'addons-v3.5\07_Downloads\MarkOfTheWeb.csv')}).Count -eq 0){$miss.Add('downloads were not collected (banking-compromise checks were off)')}
            if($st -contains 'bruteforce' -and @($recs | Where-Object {[string]$_.Kind -eq 'Remote sign-in'}).Count){$miss.Add('a guessed password is likely, not seen')}
            $q2Limit=$(if($miss.Count){($miss -join '; ')+'.'}else{'no record shows the first step directly.'})}
    }elseif($hasSomething){$q2V='unknown';$q2Answer='Can''t tell. The first access has no time, so there is nothing to work back from.'}
    elseif($q1V -eq 'unknown'){$q2V='unknown';$q2Answer='Can''t tell, because whether anyone got in is not known.'}
    else{$q2V='clear';$q2Answer='Nothing to explain: no access by anyone else was found.'}

    $nd2=& $addDet $q2 $q2Tech 'q2'
    $rp2=@(& $addRp $q2 $q2Tech 'q2')
    if($rp2.Count -and $script:TcCxRank[$q2V] -lt 2){$q2V='possible';$q2Limit='only rule packs point to it, not a full chain of events.';$q2Answer=('Possibly through Windows programs misused the way LOLBAS describes: '+((@($rp2 | Select-Object -First 3 | ForEach-Object {([string]$_.What) -replace '^[^:]*: ',''})) -join '; ')+'.')}
    if($nd2 -and $script:TcCxRank[$q2V] -lt 2){$q2V='possible';$q2Limit='only rule hits in imported tool output point to it.';$q2Answer=('Possibly, going by rule hits in imported tool output: '+((@($detBy['q2'] | Select-Object -First 3 | ForEach-Object {([string]$_.Action) -replace '^Rule hit: ',''})) -join '; ')+'.')}
    # ------------------------------------------------------------------ 3. are they still here?
    $q3=New-Object 'System.Collections.Generic.List[string]';$q3Tech=New-Object 'System.Collections.Generic.List[string]';$q3V='clear';$q3Bits=New-Object 'System.Collections.Generic.List[string]';$q3Limit=''
    foreach($rn in @($running | Where-Object {[string]$_.Verdict -ne 'yours'})){
        $con=@($rn.Connections);$w=Get-TcCxT ([string]$rn.Taken)
        $rp=([string](Get-TcCxP $rn 'Path' '')).ToLowerInvariant();$tl=@($tools | Where-Object {$tk=@(Get-TcCxTokens $_);@($tk | Where-Object {$rp.Contains($_)}).Count});if($tl.Count -eq 1){$rn | Add-Member -NotePropertyName App -NotePropertyValue ([string]$tl[0].Label) -Force}
        $lr=@($recs | Where-Object {@('Connection open','Program running') -contains [string]$_.Kind -and ([string]$_.Detail+' '+[string]$_.Action) -match ('PID '+[string]$rn.Pid+'\b')} | Sort-Object @{e={if([string]$_.Kind -eq 'Connection open'){0}else{1}}})
        $lrRef=$(if($lr.Count){'timeline:'+[string]$lr[0].RecordId}else{''})
        $q3.Add((& $add $w ([string]$rn.App+$(if($con.Count){' running and connected'}else{' running'})) ((([string](Get-TcCxP $rn 'Path' $rn.Process))+', PID '+[string]$rn.Pid+$(if($con.Count){', to '+($con -join ', ')}else{', no open connection'}))) 'Live response' ([string]$rn.App+$(if($con.Count){' running and connected'}else{' running'})) $(if($con.Count){'A remote tool that is not your IT was connected when traceCORE arrived'+$(if(@($con | Where-Object {$ip=($_ -split ':')[0];$accessIps -contains $ip}).Count){', to the same address that signed in earlier.'}else{'.'})}else{'A remote tool that is not your IT was running when traceCORE arrived.'}) @(@('Seen ('+$zw+')',($w+' (live response)')),@('Program',[string](Get-TcCxP $rn 'Path' $rn.Process)),@('PID',[string]$rn.Pid),@('Running since',[string](Get-TcCxT ([string]$rn.Started))),@('Connections',$(if($con.Count){$con -join ', '}else{'none'}))) 'The user started it for someone they know. Ask; a match with an address seen earlier makes that unlikely.' 'remote' $lrRef))
        $q3Tech.Add('T1219')
        if($con.Count){$q3V='confirmed';$q3Bits.Add(([string]$rn.App+' was connected to '+($con -join ', ')+' when traceCORE arrived'))}elseif($script:TcCxRank[$q3V] -lt 3){$q3V='likely';$q3Bits.Add(([string]$rn.App+' was running when traceCORE arrived'))}
    }
    foreach($t in $notMine){if(& $isRunning $t){continue}
        if([string]$t.State -match '(?i)start Auto|running at collection'){
            $q3.Add((& $add '' ([string]$t.Label+' starts with Windows') ([string]$t.State) 'Remote access' ([string]$t.Label) 'A remote tool that is not your IT is set to start by itself: a way back in.' @(@('Tool',[string]$t.Label),@('Instance',[string]$t.Instance),@('State',[string]$t.State)) $falseTool 'remote' ''))
            $q3Tech.Add('T1543.003');if($script:TcCxRank[$q3V] -lt 3){$q3V='likely'};$q3Bits.Add(([string]$t.Label+' starts with Windows'))}
        elseif([string]$t.State -match '(?i)installed|Stopped|Manual'){
            $q3.Add((& $add '' ([string]$t.Label+' still installed') ([string]$t.State) 'Remote access' ([string]$t.Label) 'A remote tool that is not your IT is still installed, though not set to start by itself.' @(@('Tool',[string]$t.Label),@('State',[string]$t.State)) $falseTool 'remote' ''))
            $q3Tech.Add('T1219');if($script:TcCxRank[$q3V] -lt 2){$q3V='possible'};$q3Bits.Add(([string]$t.Label+' is still installed'))}
    }
    if($null -ne $pe -and -not [bool]$pe.NoRun){
        foreach($x in @(@($pe.Items) | Where-Object {@('review','notyours','bad') -contains [string]$_.Status} | Sort-Object When)){
            if([string]$x.Status -eq 'notyours' -and [string]$x.Cat -eq 'svc'){continue}
            $w=Get-TcCxT ([string]$x.When);$why=@($x.Why)
            $rr=@();if($pe.Recs -and $pe.Recs.PSObject.Properties[[string]$x.Rec]){$rr=@(@($pe.Recs.([string]$x.Rec).Rows) | ForEach-Object {,@([string]$_[0],[string]$_[1])})}
            $q3.Add((& $add $w ('Startup item: '+[string]$x.Name) ((@([string]$x.Cmd)+@($why | Select-Object -First 1)) -join '; ') 'Startup items' 'Startup item' (($why -join '. ')+'.') $rr 'Some legitimate software does this; check the program and its signer before removing it.' 'persist' ('persist:'+[string]$pe.Run+'#'+[string]$x.Id)))
            $tk=$script:TcCxPeTech[[string]$x.Cat];if($tk){$q3Tech.Add($tk)}
            if(($why -join ' ') -match '(?i)named like a Windows'){$q3Tech.Add('T1036.005')}
            if(($why -join ' ') -match '(?i)powershell'){$q3Tech.Add('T1059.001')}
            if($script:TcCxRank[$q3V] -lt 3){$q3V='likely'};$q3Bits.Add(('startup item "'+[string]$x.Name+'"'))
        }
    }
    $rp3=@(& $addRp $q3 $q3Tech 'q3');foreach($h in $rp3){if($script:TcCxRank[[string]$h.Level] -gt $script:TcCxRank[$q3V]){$q3V=[string]$h.Level};$q3Bits.Add(([string]$h.What).Substring(0,1).ToLowerInvariant()+([string]$h.What).Substring(1))}
    $nd3=& $addDet $q3 $q3Tech 'q3';if($nd3 -and $script:TcCxRank[$q3V] -lt 2){$q3V='possible';$q3Bits.Add(([string]$nd3+' rule hit'+$(if($nd3 -eq 1){''}else{'s'})+' in imported tool output point to something set to start by itself'))}
    if(-not $live.Count -and -not $running.Count){
        if($q3V -eq 'clear'){$q3V='unknown'};$q3Limit='there was no live response in this case, so whether anyone was connected at collection is not known.'}
    elseif($null -eq $pe -or [bool]$pe.NoRun){if($q3V -eq 'clear'){$q3V='unknown'};$q3Limit='startup items were not collected.'}
    $bitsOut=@($q3Bits | Select-Object -Unique);if($bitsOut.Count -gt 3){$bitsOut=@($bitsOut[0..2])+@(('and '+($bitsOut.Count-3)+' more below'))}
    $q3Answer=$(switch($q3V){
        'confirmed'{'Yes, at collection. '+($bitsOut -join '; ')+'.'}
        'likely'{'Probably: they left a way back in. '+($bitsOut -join '; ')+'.'}
        'possible'{'Maybe. '+($bitsOut -join '; ')+'.'}
        'clear'{'No sign of it. Live response found no remote tool outside your IT running, and no startup item needs review.'}
        default{'Can''t tell: '+$q3Limit}})
    if($q3V -eq 'unknown'){$q3Limit=''}
    if($q3V -ne 'unknown' -and -not $live.Count -and $running.Count -eq 0){$q3Limit='there was no live response, so a live connection could be missing.'}

    # ------------------------------------------------------------------ overall and what to do now
    $r1=$script:TcCxRank[$q1V];$r3=$script:TcCxRank[$q3V]
    $overall=$(if($r1 -ge $r3){$q1V}else{$q3V});if($q1V -eq 'clear' -and $q3V -eq 'clear'){$overall='clear'}elseif($r1 -le 1 -and $r3 -le 1 -and ($q1V -eq 'unknown' -or $q3V -eq 'unknown')){$overall='unknown'}
    $headline=$(if($q1V -eq 'confirmed' -and $q3V -eq 'confirmed'){'Someone else accessed this computer, and was still connected when traceCORE arrived.'}
        elseif($q1V -eq 'confirmed' -and $q3V -eq 'likely'){'Someone else accessed this computer, and left a way back in.'}
        elseif($q1V -eq 'confirmed'){'Someone else accessed this computer'+$(if($q3V -eq 'clear'){'; no sign they are still here.'}else{'.'})}
        elseif($q3V -eq 'confirmed'){'Someone else was connected to this computer when traceCORE arrived.'}
        elseif($q1V -eq 'likely' -or $q3V -eq 'likely'){'Someone else probably accessed this computer.'}
        elseif($q1V -eq 'possible' -or $q3V -eq 'possible'){'There are signs someone else may have accessed this computer; check the evidence.'}
        elseif($overall -eq 'clear'){'No sign that anyone else accessed this computer in the incident window.'}
        else{'traceCORE can''t tell whether anyone else accessed this computer: the records needed are missing.'})
    $used=New-Object 'System.Collections.Generic.List[string]'
    if($live.Count){$used.Add('live response')};if(-not $noRun){$used.Add('remote access')};if($null -ne $pe -and -not [bool]$pe.NoRun){$used.Add('startup items')};if($recs.Count){$used.Add('the timeline ('+$recs.Count+' records)')};if($null -ne $cv -and -not [bool]$cv.NoRun){$used.Add('coverage')}
    if(Get-Command Get-TcRulePackInfo -ErrorAction SilentlyContinue){$pi=@(Get-TcRulePackInfo);$used.Add(('rule packs: '+((@($pi | ForEach-Object {[string]$_.Name+$(if($_.Present){' ('+([string]$_.Fetched).Substring(0,10)+')'}else{' not on this drive'})})) -join ', ')))}
    $todo=New-Object 'System.Collections.Generic.List[object]'
    $addTodo={param([string]$Id,[string]$Title,[string]$Why,[string]$Part) $todo.Add(@($Id,$Title,$Why,$Part))}
    $bad=($r1 -ge 2 -or $r3 -ge 2)
    $connected=@($running | Where-Object {[string]$_.Verdict -ne 'yours' -and @($_.Connections).Count})
    if($connected.Count){& $addTodo 'net' 'Disconnect it from the network, but leave it on' (((@($connected | ForEach-Object {[string]$_.App}) | Select-Object -Unique) -join ' and ')+' '+$(if($connected.Count -eq 1){'was'}else{'were'})+' connected at collection. Unplug the network cable and turn off Wi-Fi. Do not shut down'+$(if($mem.Count){'.'}else{': memory was not captured, and what is in memory is lost at power off.'})) 'q3'}
    if($bad -and -not $mem.Count -and $r3 -ge 3){& $addTodo 'mem' 'Capture memory now, if you can' 'Incident trace > Memory capture (RAM). It is the one step that changes the computer, so it is your choice; it is recorded either way.' 'q3'}
    $accts=@($q1 | ForEach-Object {$ev[$_]} | Where-Object {$_.What -like 'Remote Desktop sign-in as *'} | ForEach-Object {$_.What.Substring(26)} | Select-Object -Unique)
    if($r1 -ge 3){& $addTodo 'pw' 'Change passwords from a different, clean device' ($(if($accts.Count){($accts -join ', ')+': the password was used to sign in remotely. '}else{''})+'Change the Windows, email and bank passwords of everyone who uses this computer, sign out every session, and turn on two-step sign-in.') 'q1'}
    if($bad -and ([string]$M.Name+' '+[string](Get-TcCxP $M 'Kind' '')) -match '(?i)fraud|wire|bank|ach|payment|invoice'){& $addTodo 'bank' 'Call the bank''s fraud line' 'Ask for a recall of the payment and give the case number. Do it today: recalls get harder by the hour.' 'q1'}
    $hosts=@();foreach($t in $notMine){$hosts+=@(Get-TcCxTokens $t | Where-Object {$_ -match '\.'})}
    $ips=@(@($accessIps)+@($connected | ForEach-Object {@($_.Connections) | ForEach-Object {($_ -split ':')[0]}}) | Where-Object {Test-TcCxPublicIp $_} | Select-Object -Unique)
    if($bad -and ($ips.Count -or $hosts.Count)){& $addTodo 'block' 'Ask the client''s IT to block the attacker' ('Block '+((@($ips)+@($hosts | Select-Object -Unique)) -join ', ')+' at the firewall'+$(if($notMine.Count){'; confirm the remote tools listed here are not theirs.'}else{'.'})) 'q3'}
    if($bad){$rm=@(@($notMine | ForEach-Object {[string]$_.Label})+@($q3 | ForEach-Object {$ev[$_]} | Where-Object {$_.What -like 'Startup item: *'} | ForEach-Object {'the startup item '+$_.What.Substring(14)}) | Select-Object -Unique)
        & $addTodo 'pack' 'Export the evidence pack, then clean up' ('Only after the pack is exported'+$(if($rm.Count){': remove '+($rm -join ', ')}else{''})+', or reinstall Windows.') 'q3'}
    $offSet=@();if($null -ne $cv){$offSet=@(@($cv.Settings) | Where-Object {[bool](Get-TcCxP $_ 'Bad' $false) -and [string]$_.Name -notmatch '(?i)clock'} | ForEach-Object {[string]$_.Name})}
    if($gaps.Count -or $offSet.Count){& $addTodo 'log' 'Turn on the logging that was off' (((@($offSet)+@($gaps | Where-Object {[string]$_.Status -eq 'off'} | ForEach-Object {[string]$_.Name}) | Select-Object -Unique -First 5) -join ', ')+$(if(@($gaps | Where-Object {[string]$_.Status -eq 'gap'}).Count){'; make logs that ran out bigger (see Coverage).'}else{' (see Coverage).'})) 'q2'}
    $m3c=@();try{$m3c=@(Get-ChildItem -LiteralPath (Join-Path $M.Path 'cases') -Directory -ErrorAction SilentlyContinue | ForEach-Object {Read-TcJsonFile (Join-Path $_.FullName 'case.json')} | Where-Object {@('M365','Microsoft 365') -contains [string](Get-TcCxP $_ 'Kind' '')})}catch{}
    if(-not $bad){& $addTodo 'keep' 'Keep the evidence pack with the case' 'Export it from the Timeline so the result can be shown later, with what was and was not covered.' 'q1'
        & $addTodo 'cloud' 'Check the accounts, not just this computer' ('If money moved or email was read, the attacker may have used the accounts from elsewhere: '+$(if($m3c.Count){'see the compromise check of '+(($m3c | ForEach-Object {'"'+[string]$_.Name+'"'}) -join ', ')+' in this matter, and the bank sign-in history.'}else{'check the email and bank sign-in history (add a Microsoft 365 case to this matter to collect it).'})) 'q1'}
    elseif($m3c.Count){& $addTodo 'cloud' 'Check the Microsoft 365 accounts too' ('See the compromise check of '+(($m3c | ForEach-Object {'"'+[string]$_.Name+'"'}) -join ', ')+' in this matter: an attacker on this computer may also have the user''s email sign-in.') 'q1'}
    $done=Read-TcCxTodo $C
    $tech=@{};foreach($k in $script:TcCxTech.Keys){$tech[$k]=$script:TcCxTech[$k]}
    $part={param([string]$Id,[string]$Q,[string]$V,[string]$Ans,[string]$Lim,$Tech,$Ids,[bool]$Keep=$false)
        [pscustomobject]@{Id=$Id;Q=$Q;V=$V;Answer=$Ans;Limit=$Lim;Tech=@(@($Tech | Select-Object -Unique) | ForEach-Object {,@($_,$script:TcCxTechName[$_])});Ev=$(if($Keep){@($Ids)}else{@(@($Ids) | ForEach-Object {$ev[$_]} | Sort-Object @{e={if($_.When){$_.When}else{'9999'}}} | ForEach-Object {$_.Id})})}}
    $parts=@((& $part 'q1' 'Was this computer accessed by someone else?' $q1V $q1Answer $q1Limit $q1Tech $q1),(& $part 'q2' 'How did they get in?' $q2V $q2Answer $q2Limit $q2Tech $q2),(& $part 'q3' 'Are they still here?' $q3V $q3Answer $q3Limit $q3Tech $q3 $true))
    $runName=$(if($null -ne $ra){[string]$ra.Run}else{''})
    return [pscustomobject]@{CaseName=[string]$C.Name;NoRun=$noRun;Run=$runName;Zone=$zw
        Scope=(@([string]$M.Name,$(if($from){'incident window '+$from+' to '+$to}else{'no incident window set'}),$(if($runName){'from run '+$runName}else{''}),$(if($live.Count){'live response '+[string]$live[-1].StartUtc+' UTC'}else{'no live response'}),('times in '+$zw+' time')) | Where-Object {$_}) -join ' - '
        Overall=$overall;Headline=$headline;Basis=('Worked out from '+$(if($used.Count){$used -join ', '}else{'nothing yet'})+'.')
        Gaps=$(if($gaps.Count){([string]$gaps.Count)+' gap'+$(if($gaps.Count -eq 1){''}else{'s'})+' lower the confidence: see Coverage'}else{'Every source covers the incident window: see Coverage'})
        Parts=$parts;Evidence=@($ev.Values | Sort-Object {[int]($_.Id.Substring(1))});Techs=$tech;Todo=$todo.ToArray();Done=$done}
}
function Get-UiCompromise {
    param($A)
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case);$m=Get-TcMatter ([string]$A.Matter)
    if([bool](Get-TcCxP $A 'Rebuild' $false) -or -not (Test-Path -LiteralPath (Join-Path (Join-Path $m.Path 'timeline') 'timeline.tsv'))){try{[void](Invoke-UiTimelineBuild ([pscustomobject]@{Matter=[string]$A.Matter;Case=[string]$A.Case}))}catch{}}
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject (Get-TcCompromiseModel $c $m) -Depth 12)}
}
function Invoke-UiCompromiseTodo {
    # Ticks or unticks one "what to do now" step; each change goes into the custody log.
    param($A)
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case)
    $id=[string]$A.Id;$title=[string](Get-TcCxP $A 'Title' $id);$on=[bool](Get-TcCxP $A 'Done' $true)
    $h=Read-TcCxTodo $c;$who=Get-TcCustodyWho
    if($on){$h[$id]=((Get-Date).ToString('yyyy-MM-dd HH:mm')+' - '+$who)}else{[void]$h.Remove($id)}
    $o=[ordered]@{};foreach($k in @($h.Keys | Sort-Object)){$o[$k]=$h[$k]}
    [IO.File]::WriteAllText((Join-Path $c.Path 'compromise-todo.json'),(ConvertTo-Json -InputObject ([pscustomobject]$o)),(New-Object Text.UTF8Encoding $false))
    [void](Add-TcCustody $c.Path $(if($on){'Step done'}else{'Step undone'}) ('Compromise check: '+$title) '')
    return [pscustomobject]@{Done=$h}
}
function Invoke-UiCompromiseFindings {
    # One hypothesis per question that found something, linked to the evidence records that a finding can cite.
    param($A)
    $mat=[string]$A.Matter;$c=Get-TcCaseObj $mat ([string]$A.Case);$m=Get-TcMatter $mat
    $x=Get-TcCompromiseModel $c $m
    $have=@{};foreach($f in (Read-TcFindings $c)){$k=[string](Get-TcCaseProp $f 'SuggestKey' '');if($k){$have[$k]=$true}}
    $cands=@{};foreach($k in (Get-TcCaseRecordCandidates $c $mat '' 100000)){$cands[[string]$k.Ref]=$k}
    $evById=@{};foreach($e in @($x.Evidence)){$evById[[string]$e.Id]=$e}
    $added=0
    foreach($p in @($x.Parts | Where-Object {@('confirmed','likely','possible') -contains [string]$_.V})){
        $key=Get-TcSha256Text ('compromise|'+[string]$p.Id+'|'+[string]$p.Answer);if($have.ContainsKey($key)){continue}
        $refs=@(@($p.Ev) | ForEach-Object {[string]$evById[$_].Ref} | Where-Object {$_ -and $cands.ContainsKey($_)} | Select-Object -Unique)
        $snaps=@($refs | ForEach-Object {New-TcRecSnapshot $cands[$_]})
        $id=Get-TcNextFindingId $c
        $why=('Compromise check, '+[string]$p.Q+' '+((Get-Culture).TextInfo.ToTitleCase([string]$p.V))+'. Not checked yet: decide whether the records support it.')
        $v=[pscustomobject]@{V=1;When=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Who='traceCORE';Status='Hypothesis';Statement=[string]$p.Answer;Why=$why;Alt='';For=@($refs);Against=@();Change='Made from the compromise check'}
        $f=[pscustomobject]@{Id=$id;Origin='tool';Rule=('Compromise check: '+[string]$p.Q);SuggestKey=$key;Statement=[string]$p.Answer;Status='Hypothesis';Why=$why;Alt='';For=@($refs);Against=@();Records=@($snaps);Versions=@($v);Review=$null}
        Save-TcFinding $c $f;$added++
    }
    if($added){[void](Add-TcCustody $c.Path 'Findings suggested' ([string]$added+' hypotheses from the compromise check') 'Made by the examiner from the compromise check')}
    return [pscustomobject]@{Added=$added}
}
