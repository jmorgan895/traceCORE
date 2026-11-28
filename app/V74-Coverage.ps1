# traceCORE 7.4 - what the evidence covers: logging readiness, retention and the antivirus compatibility record
#
# Collection (Save-TcReadinessCollect) runs inside an incident trace and only reads: event log properties and their
# oldest record, audit policy (auditpol /r), logging policies in the registry, firewall logging, Sysmon presence,
# the USN journal size (fsutil usn queryjournal), the Remote Desktop setting. Result: <run>\logging-readiness.json.
#
# The model (Get-TcCoverageModel) compares every source of the newest run with the matter's incident window:
#   ok    the oldest record held is at or before the window start
#   gap   the source starts after the window opened (N days late)
#   off   the log or the logging was switched off
#   none  not on this computer (Sysmon not installed) or not collected
# and lists the security software, every block of a traceCORE part and every drive exclusion with its times.
# Each run's results are also kept across the drive in Reports\_compatibility\compatibility.csv.

$script:TcCvLogs=[ordered]@{
    Security=@('Security log','Sign-ins, accounts, services',@('Security'))
    System=@('System log','Start-up, sleep, services installed',@('System'))
    PowerShell=@('PowerShell Operational','Script blocks run',@('Microsoft-Windows-PowerShell/Operational'))
    RDP=@('Remote Desktop logs','Remote sign-ins and sessions',@('Microsoft-Windows-TerminalServices-LocalSessionManager/Operational','Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'))
    Tasks=@('Task Scheduler log','Tasks created and run',@('Microsoft-Windows-TaskScheduler/Operational'))
    Defender=@('Defender log','Detections and protection changes',@('Microsoft-Windows-Windows Defender/Operational'))
    Dns=@('DNS Client log','Names the computer looked up',@('Microsoft-Windows-DNS-Client/Operational'))
    Sysmon=@('Sysmon','Process and network detail',@('Microsoft-Windows-Sysmon/Operational'))
}
$script:TcCvAdvice=@{
    Security='Raise the Security log to at least 1 GB (Group Policy: Event Log > Maximum security log size) so it holds months, not days.'
    System='Raise the System log size so start-up, sleep and service records reach further back.'
    PowerShell='Raise the PowerShell Operational log size and turn on script block logging.'
    RDP='Raise the Remote Desktop log sizes so remote sign-ins are kept longer.'
    Tasks='Turn on Microsoft-Windows-TaskScheduler/Operational so new scheduled tasks are recorded.'
    Defender='Raise the Defender Operational log size so detections are kept longer.'
    Dns='Turn on Microsoft-Windows-DNS-Client/Operational so the names the computer looked up are recorded.'
    Sysmon='Install Sysmon with a maintained configuration on managed computers; it records every program start and connection.'
    USN='A larger change journal (fsutil usn createjournal m=...) keeps weeks instead of days on a busy computer.'
    Firewall='Turn on firewall logging of dropped and successful connections (Windows Defender Firewall > Properties > Logging).'
    cmdline='Group Policy: Include command line in process creation events = Enabled, with Audit Process Creation on.'
    sbl='Group Policy: Turn on PowerShell Script Block Logging.'
    proc='Group Policy: Advanced Audit Policy > Detailed Tracking > Audit Process Creation = Success.'
    logon='Group Policy: Advanced Audit Policy > Logon/Logoff > Audit Logon = Success and Failure.'
    acct='Group Policy: Advanced Audit Policy > Account Management > Audit User Account Management = Success and Failure.'
    seclog='Raise the Security log to 1 GB or more.'
}
function Get-TcCvP {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N] -and $null -ne $O.$N){return $O.$N};return $D}
function Get-TcCvList {param($V) if($null -eq $V){return @()};return @($V | ForEach-Object {$_})}

# ---------------------------------------------------------------- collection on the examined PC (read only)
function Save-TcReadinessCollect {
    param([string]$Folder)
    $doc=[ordered]@{Kind='traceCORE logging readiness';Version=1;CollectedUtc=(Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss');Logs=@();Audit=[ordered]@{};Policies=[ordered]@{};Firewall=@();Sysmon=$false;Usn=$null;Rdp='';Errors=@()}
    $err=New-Object 'System.Collections.Generic.List[string]'
    $logs=New-Object 'System.Collections.Generic.List[object]'
    foreach($k in $script:TcCvLogs.Keys){foreach($name in $script:TcCvLogs[$k][2]){
        try{$l=Get-WinEvent -ListLog $name -ErrorAction Stop
            $old='';try{$e=Get-WinEvent -LogName $name -Oldest -MaxEvents 1 -ErrorAction Stop;$old=$e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')}catch{}
            $logs.Add([pscustomobject]@{Key=$k;Log=$name;Present=$true;Enabled=[bool]$l.IsEnabled;MaxBytes=[long]$l.MaximumSizeInBytes;FileBytes=[long]$(if($null -ne $l.FileSize){$l.FileSize}else{0});Records=[long]$(if($null -ne $l.RecordCount){$l.RecordCount}else{0});Mode=[string]$l.LogMode;OldestUtc=$old})}
        catch{$logs.Add([pscustomobject]@{Key=$k;Log=$name;Present=$false;Enabled=$false;MaxBytes=0;FileBytes=0;Records=0;Mode='';OldestUtc='';Note=$_.Exception.Message})}}}
    $doc.Logs=$logs.ToArray()
    try{$csv=@(& auditpol.exe /get /category:* /r 2>$null | Where-Object {$_ -and $_ -notmatch '^\s*$'});if($csv.Count -gt 1){foreach($r in @($csv | ConvertFrom-Csv)){$doc.Audit[[string]$r.Subcategory]=[string]$r.'Inclusion Setting'}}}catch{$err.Add('auditpol: '+$_.Exception.Message)}
    $reg={param([string]$p,[string]$n) try{$v=Get-ItemProperty -LiteralPath $p -Name $n -ErrorAction Stop;return [string]$v.$n}catch{return ''}}
    $doc.Policies['ProcessCreationIncludeCmdLine']=& $reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'
    $doc.Policies['ScriptBlockLogging']=& $reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
    $doc.Policies['ModuleLogging']=& $reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' 'EnableModuleLogging'
    $doc.Policies['Transcription']=& $reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' 'EnableTranscripting'
    $doc.Rdp=& $reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
    try{$doc.Firewall=@(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {[pscustomobject]@{Profile=[string]$_.Name;LogAllowed=[string]$_.LogAllowed;LogBlocked=[string]$_.LogBlocked;File=[string]$_.LogFileName;MaxKB=[long]$_.LogMaxSizeKilobytes}})}catch{$err.Add('firewall: '+$_.Exception.Message)}
    try{$doc.Sysmon=[bool](@(Get-Service -Name 'Sysmon','Sysmon64' -ErrorAction SilentlyContinue).Count)}catch{}
    try{$q=@(& fsutil.exe usn queryjournal ($env:SystemDrive) 2>$null);$u=[ordered]@{}
        foreach($l in $q){if($l -match '^\s*([^:]+?)\s*:\s*(.+)$'){$u[$Matches[1].Trim()]=$Matches[2].Trim()}}
        if($u.Count){$doc.Usn=[pscustomobject]@{MaxBytes=[string]$u['Maximum Size'];FirstUsn=[string]$u['First Usn'];NextUsn=[string]$u['Next Usn']}}}catch{$err.Add('fsutil: '+$_.Exception.Message)}
    $doc.Errors=$err.ToArray()
    ConvertTo-Json -InputObject ([pscustomobject]$doc) -Depth 6 | Set-Content -LiteralPath (Join-Path $Folder 'logging-readiness.json') -Encoding UTF8
    return [pscustomobject]@{Logs=$logs.Count;Errors=$err.Count}
}

# ---------------------------------------------------------------- the model
function ConvertFrom-TcCvUtc {param($T) if($null -eq $T -or -not [string]$T){return $null};if($T -is [datetime]){return $T.ToUniversalTime()};$o=[DateTimeOffset]::MinValue;$s=[string]$T;if($s -match '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$'){$s=$s.Replace(' ','T')+'Z'};if([DateTimeOffset]::TryParse($s,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal,[ref]$o)){return $o.UtcDateTime};return $null}
function Format-TcCvBytes {param([double]$B) if($B -ge 1GB){return ([string][Math]::Round($B/1GB,1)+' GB')};if($B -ge 1MB){return ([string][Math]::Round($B/1MB)+' MB')};return ([string][Math]::Round($B/1KB)+' KB')}
function Get-TcCoverageModel {
    param($C,$M)
    $tz=Get-RcTz $M;$zw=Get-RcZoneWord $tz
    $from=[string](Get-TcCvP $M 'PeriodStart' '');$to=[string](Get-TcCvP $M 'PeriodEnd' '')
    $loc={param($u) if($null -eq $u){return ''};return ([TimeZoneInfo]::ConvertTimeFromUtc($u,$tz)).ToString('yyyy-MM-dd HH:mm:ss')}
    $day={param($u) if($null -eq $u){return ''};return ([TimeZoneInfo]::ConvertTimeFromUtc($u,$tz)).ToString('yyyy-MM-dd')}
    $nice={param([string]$d) if(-not $d){return ''};$x=[datetime]::ParseExact($d,'yyyy-MM-dd',$null);return ([string]$x.Day+' '+$x.ToString('MMM',[Globalization.CultureInfo]::InvariantCulture))}
    $model=[ordered]@{CaseName=[string]$C.Name;Run='';NoRun=$false;Scope='';Zone=$zw;Window=@($from,$to);Axis=@('','');Sources=@();Settings=@();Av=@();AvNote=''}
    $run=@(Get-TcRaRun $C)
    if(-not $run.Count){$model.NoRun=$true;$model.Scope='No incident trace in this case yet. Run one with the case open; this page reads what it records.';return [pscustomobject]$model}
    $dir=$run[0].FullName;$model.Run=(Split-Path -Leaf $dir)
    $meta=Read-TcRaJson (Join-Path $dir 'metadata.json');$rd=Read-TcRaJson (Join-Path $dir 'logging-readiness.json')
    $cov=@(Get-TcCvList (Read-TcRaJson (Join-Path $dir 'coverage.json')))
    $pcTz=[TimeZoneInfo]::Local;$pz=[string](Get-TcCvP $meta 'TimeZone' '');if($pz){try{$pcTz=[TimeZoneInfo]::FindSystemTimeZoneById($pz)}catch{try{$pcTz=Get-RcTz ([pscustomobject]@{TimeZone=$pz})}catch{}}}
    $collected=ConvertFrom-TcCvUtc (Get-TcCvP $meta 'CollectionStartUtc' '');if($null -eq $collected -and $null -ne $rd){$collected=ConvertFrom-TcCvUtc $rd.CollectedUtc}
    $w0=$(if($from){[TimeZoneInfo]::ConvertTimeToUtc([datetime]::ParseExact($from,'yyyy-MM-dd',$null),$tz)}else{$null})
    $sources=New-Object 'System.Collections.Generic.List[object]'
    $addSrc={param([string]$id,[string]$name,[string]$sub,[string]$st,$oldUtc,$newUtc,[object[]]$rows,[string]$text='')
        $txt=$text
        if(-not $txt){$txt=switch($st){'ok'{'Covers the window'}'off'{'Switched off'}'none'{'Not on this computer'}'unknown'{'Not checked'}default{''}}}
        if($st -eq 'gap' -and -not $text){$late=[int](([datetime]::ParseExact((& $day $oldUtc),'yyyy-MM-dd',$null))-([datetime]::ParseExact($from,'yyyy-MM-dd',$null))).TotalDays;$txt=('Starts '+(& $nice (& $day $oldUtc))+': '+$late+' day'+$(if($late -eq 1){''}else{'s'})+' after the window opened')}
        $sources.Add([pscustomobject]@{Id=$id;Name=$name;Sub=$sub;Status=$st;Text=$txt;From=(& $day $oldUtc);To=(& $day $newUtc);Rows=@($rows | Where-Object {$_ -and [string]$_[1]} | ForEach-Object {,@([string]$_[0],[string]$_[1])});Advice=$(if($st -ne 'ok' -and $script:TcCvAdvice.ContainsKey($id)){$script:TcCvAdvice[$id]}else{''})})}
    $judge={param($old) if($null -eq $old){return 'unknown'};if($null -ne $w0 -and $old -gt $w0){return 'gap'};return 'ok'}
    # event logs: readiness (newer runs) or coverage.json (every run)
    foreach($k in $script:TcCvLogs.Keys){$def=$script:TcCvLogs[$k]
        $rl=@(Get-TcCvList (Get-TcCvP $rd 'Logs' $null) | Where-Object {[string]$_.Key -eq $k})
        $cv=@($cov | Where-Object {$def[2] -contains [string](Get-TcCvP $_ 'Log' '')})
        $olds=@(@($rl | ForEach-Object {ConvertFrom-TcCvUtc $_.OldestUtc})+@($cv | ForEach-Object {ConvertFrom-TcCvUtc (Get-TcCvP $_ 'OldestRetainedUtc' '')}) | Where-Object {$null -ne $_} | Sort-Object)
        $news=@($cv | ForEach-Object {ConvertFrom-TcCvUtc (Get-TcCvP $_ 'NewestRetainedUtc' '')} | Where-Object {$null -ne $_} | Sort-Object)
        $old=$(if($olds.Count){$olds[-1]}else{$null})   # the log that reaches back least decides (each must cover the window)
        if($k -eq 'RDP' -and $olds.Count){$old=$olds[0]}  # either Remote Desktop log is enough to see a sign-in
        $new=$(if($news.Count){$news[-1]}else{$collected})
        $present=@($rl | Where-Object {$_.Present}).Count -gt 0 -or $cv.Count -gt 0
        $enabled=$(if($rl.Count){@($rl | Where-Object {$_.Enabled}).Count -gt 0}else{@($cv | Where-Object {[string](Get-TcCvP $_ 'Enabled' '') -eq 'True'}).Count -gt 0})
        $rows=@(@('Oldest record',$(if($null -ne $old){(& $loc $old)+' '+$zw}else{''})),@('Newest record',$(if($null -ne $new -and $news.Count){(& $loc $new)+' '+$zw}else{''})))
        foreach($x in $rl){$rows+=,@(([string]$x.Log),($(if(-not $x.Present){'not on this computer'}elseif(-not $x.Enabled){'switched off'}else{'on'})+$(if($x.MaxBytes){', maximum '+(Format-TcCvBytes $x.MaxBytes)}else{''})+$(if($x.Records){', '+('{0:N0}' -f $x.Records)+' records'}else{''})+$(if([string]$x.Mode -eq 'Circular'){', oldest overwritten when full'}else{''})))}
        $rows+=,@('Source',('runs\'+$model.Run+'\'+$(if($rl.Count){'logging-readiness.json'}else{''})+$(if($rl.Count -and $cv.Count){' and '}else{''})+$(if($cv.Count){'coverage.json'}else{''})))
        if($k -eq 'Sysmon' -and -not $present -and -not [bool](Get-TcCvP $rd 'Sysmon' $false)){& $addSrc $k $def[0] $def[1] 'none' $null $null $rows 'Not installed';continue}
        if(-not $rl.Count -and -not $cv.Count){& $addSrc $k $def[0] $def[1] 'unknown' $null $null @(,@('State','Not read by this trace (older trace or the log is not collected)'));continue}
        if(-not $enabled -and $null -eq $old){& $addSrc $k $def[0] $def[1] 'off' $null $null $rows 'Log switched off';continue}
        & $addSrc $k $def[0] $def[1] (& $judge $old) $old $new $rows
    }
    # file change journal
    $uc=@(Find-TcTlFile $dir 'usn-coverage.json');$uf=$(if($uc.Count){ConvertFrom-TcCvUtc (Get-TcCvP (Read-TcRaJson $uc[0].FullName) 'FirstUtc' '')}else{$null})
    $usnSize=[string](Get-TcCvP (Get-TcCvP $rd 'Usn' $null) 'MaxBytes' '')
    if($null -ne $uf){& $addSrc 'USN' 'File change journal (USN)' 'Files created, renamed, deleted' (& $judge $uf) $uf $collected @(@('Reaches back to',((& $loc $uf)+' '+$zw+' (older changes overwritten by Windows)')),@('Journal size',$usnSize),@('Source',('runs\'+$model.Run+'\...\usn-coverage.json')))}
    else{& $addSrc 'USN' 'File change journal (USN)' 'Files created, renamed, deleted' 'unknown' $null $null @(@('State','Not read: the raw NTFS step did not run'),@('Journal size',$usnSize))}
    # SRUM and Prefetch from what the trace saved
    $sr=@(Find-TcTlFile $dir 'srum-app-activity-all-apps.csv')
    if($sr.Count){$min=$null;foreach($r in (Import-Csv -LiteralPath $sr[0].FullName)){$v=[string](Get-TcCvP $r 'SlotStartLocal' '');if($v -and ($null -eq $min -or $v -lt $min)){$min=$v}}
        $mu=$(if($min){[TimeZoneInfo]::ConvertTimeToUtc([datetime]::ParseExact($min,'yyyy-MM-dd HH:mm:ss',$null),$pcTz)}else{$null})
        & $addSrc 'SRUM' 'App usage (SRUM)' 'Programs in use, data used' (& $judge $mu) $mu $collected @(@('Oldest slot',$(if($min){$min+' (as the computer recorded it; about 30 to 60 days are kept)'}else{''})))}
    $pf=@(Find-TcTlFile $dir 'prefetch-all-program-runs.csv')
    if($pf.Count){$rows=@(Import-Csv -LiteralPath $pf[0].FullName);$min=@($rows | ForEach-Object {[string]$_.RunTimeUTC} | Where-Object {$_} | Sort-Object | Select-Object -First 1)
        $mu=$(if($min.Count){ConvertFrom-TcCvUtc $min[0]}else{$null});$progs=@($rows | ForEach-Object {[string]$_.Executable} | Select-Object -Unique).Count
        & $addSrc 'Prefetch' 'Programs started (Prefetch)' 'Last 8 runs of each program' (& $judge $mu) $mu $collected @(@('Oldest run',$(if($null -ne $mu){(& $loc $mu)+' '+$zw}else{''})),@('Programs listed',([string]$progs+' (Windows keeps at most 1,024)')),@('Note','A program run more than 8 times since keeps only its last 8 run times'))}
    # firewall log
    $fw=@(Get-TcCvList (Get-TcCvP $rd 'Firewall' $null))
    if($fw.Count){$on=@($fw | Where-Object {[string]$_.LogAllowed -eq 'True' -or [string]$_.LogBlocked -eq 'True'})
        & $addSrc 'Firewall' 'Firewall log' 'Connections allowed and blocked' $(if($on.Count){'ok'}else{'off'}) $null $null @(@('Profiles',((@($fw | ForEach-Object {[string]$_.Profile+': '+$(if([string]$_.LogAllowed -eq 'True' -or [string]$_.LogBlocked -eq 'True'){'on'+$(if([string]$_.LogBlocked -eq 'True' -and [string]$_.LogAllowed -ne 'True'){' (blocked only)'}else{''})}else{'off'})})) -join ' / ')),@('Log file',[string]$fw[0].File)) $(if($on.Count){'Logging on (retention not measured)'}else{'Logging switched off'})}
    if(Get-Command Read-TcAcquisitions -ErrorAction SilentlyContinue){
        $aq=@(Read-TcAcquisitions $dir);$lr=@($aq | Where-Object {[string]$_.Kind -eq 'Live response'});$mc=@($aq | Where-Object {[string]$_.Kind -like 'Memory capture*'})
        if($lr.Count){$x=$lr[-1];$cn=$x.Counts
            & $addSrc 'Live' 'Live response' 'Running programs, connections, sessions at collection' 'ok' $null $null @(@('Taken',([string]$x.StartUtc+' to '+[string]$x.EndUtc+' UTC by '+[string]$x.Operator)),@('Captured',('{0} programs, {1} connections, {2} DNS entries, {3} sessions, {4} drivers' -f [int](Get-TcCvP $cn 'Processes' 0),[int](Get-TcCvP $cn 'Connections' 0),[int](Get-TcCvP $cn 'DnsCache' 0),[int](Get-TcCvP $cn 'Sessions' 0),[int](Get-TcCvP $cn 'Drivers' 0))),@('Not read',((@(Get-TcCvList (Get-TcCvP $x 'Notes' $null))) -join '; ')),@('Method',[string]$x.Method)) 'Taken first, at collection'}
        else{& $addSrc 'Live' 'Live response' 'Running programs, connections, sessions at collection' 'unknown' $null $null @(,@('State','This trace was made before 7.4 and did not take a live response')) 'Not taken (older trace)'}
        if($mc.Count){$x=$mc[-1];$ok=([string]$x.Kind -eq 'Memory capture' -and @(Get-TcCvList $x.Files | Where-Object {[string]$_.File -like '*memory.raw'}).Count)
            & $addSrc 'Memory' 'Memory (RAM)' 'Everything in memory at collection' $(if($ok){'ok'}else{'none'}) $null $null @(@('Result',((@(Get-TcCvList (Get-TcCvP $x 'Notes' $null))) -join '; ')),@('Tool',[string](Get-TcCvP $x 'Tool' '')),@('Taken',([string]$x.StartUtc+' to '+[string]$x.EndUtc+' UTC'))) $(if($ok){'Captured'}else{'Skipped: '+((@(Get-TcCvList (Get-TcCvP $x 'Notes' $null))) -join '; ')})}
        else{& $addSrc 'Memory' 'Memory (RAM)' 'Everything in memory at collection' 'none' $null $null @(,@('State','Memory capture was not chosen for this trace')) 'Not captured (not chosen)'}
    }
    if(Get-Command Get-TcRulePackInfo -ErrorAction SilentlyContinue){
        $yj=Join-Path $dir 'yara-unsigned.json'
        if(Test-Path -LiteralPath $yj){$y=$null;try{$y=[IO.File]::ReadAllText($yj) | ConvertFrom-Json}catch{}
            if($null -ne $y){& $addSrc 'YaraUnsigned' 'YARA on unsigned programs' 'Unsigned programs running, loaded or set to start' $(if([bool]$y.Ran -and -not [string]$y.Why){'ok'}elseif([bool]$y.Ran){'review'}else{'none'}) $null $null @(@('Checked',([string]@($y.Files).Count+' unsigned program(s)')),@('Matches',[string]@($y.Matches).Count),@('Result',$(if([string]$y.Why){[string]$y.Why}else{'Every selected file was checked'})),@('Rules',[string]$y.Rules)) $(if([bool]$y.Ran){[string]@($y.Files).Count+' checked, '+@($y.Matches).Count+' match(es)'}else{'Not run: '+[string]$y.Why})}}
        else{& $addSrc 'YaraUnsigned' 'YARA on unsigned programs' 'Unsigned programs running, loaded or set to start' 'none' $null $null @(,@('State','This trace was made before YARA on unsigned programs, or YARA was not on the drive')) 'Not run'}
        foreach($pk in @(Get-TcRulePackInfo)){
            & $addSrc ('Pack-'+$pk.Id) ($pk.Name+' rule pack') $(if($pk.Id -eq 'loldrivers'){'Known vulnerable and malicious drivers'}else{'Windows programs attackers misuse'}) $(if($pk.Present){'ok'}else{'none'}) $null $null @(@('Version',$(if($pk.Present){'Downloaded '+$pk.Fetched+' UTC from '+$pk.Source}else{'Not on this drive'})),@('Entries',[string]$pk.Entries),@('Feed SHA-256',$pk.SourceSha256),@('Licence',$pk.Licence)) $(if($pk.Present){[string]$pk.Entries+' entries, '+([string]$pk.Fetched).Substring(0,10)}else{'Not on this drive: Updates > '+$pk.Name})}
    }
    $model.Sources=$sources.ToArray()
    # axis: 30 days before the window to the collection day
    $ax0=$(if($null -ne $w0){$w0.AddDays(-30)}else{$(if($null -ne $collected){$collected.AddDays(-60)}else{(Get-Date).ToUniversalTime().AddDays(-60)})})
    $ax1=$(if($null -ne $collected){$collected.AddDays(1)}else{(Get-Date).ToUniversalTime()})
    foreach($s in $sources){if($s.From){$f=[TimeZoneInfo]::ConvertTimeToUtc([datetime]::ParseExact($s.From,'yyyy-MM-dd',$null),$tz);if($f -lt $ax0){$ax0=$f}}}
    $model.Axis=@((& $day $ax0),(& $day $ax1))
    # settings
    $set=New-Object 'System.Collections.Generic.List[object]'
    $pol=Get-TcCvP $rd 'Policies' $null;$aud=Get-TcCvP $rd 'Audit' $null
    $addSet={param([string]$id,[string]$name,[string]$state,[bool]$bad,[string]$meaning) $set.Add([pscustomobject]@{Id=$id;Name=$name;State=$state;Bad=$bad;Meaning=$meaning;Advice=$(if($bad -and $script:TcCvAdvice.ContainsKey($id)){$script:TcCvAdvice[$id]}else{''})})}
    if($null -ne $rd){
        $cl=([string](Get-TcCvP $pol 'ProcessCreationIncludeCmdLine' '') -eq '1');& $addSet 'cmdline' 'Command lines of new processes (Security 4688)' $(if($cl){'On'}else{'Off'}) (-not $cl) $(if($cl){'What each program was told to do is recorded with its start.'}else{'Program starts are recorded without what they were told to do, so an encoded PowerShell command cannot be read from the log.'})
        $sb=([string](Get-TcCvP $pol 'ScriptBlockLogging' '') -eq '1');& $addSet 'sbl' 'PowerShell script block logging' $(if($sb){'On'}else{'Off'}) (-not $sb) $(if($sb){'Every script block that ran is kept in the PowerShell log.'}else{'Scripts that ran are not kept in full; only blocks Windows marks as suspicious are logged.'})
        $aget={param([string]$n) if($null -eq $aud){return ''};$p=$aud.PSObject.Properties[$n];if($p){return [string]$p.Value};return ''}
        foreach($a in @(@('proc','Audit process creation','Process Creation','Every program start is recorded (Security 4688).','Program starts are not recorded in the Security log.'),@('logon','Audit sign-ins','Logon','Sign-ins and failed attempts are recorded.','Sign-ins are not fully recorded.'),@('acct','Audit account changes','User Account Management','New accounts and group changes are recorded.','New accounts and group changes are not recorded.'))){
            $v=& $aget $a[2];if(-not $v){continue};$ok=($v -match 'Success')
            & $addSet $a[0] $a[1] $v (-not $ok) $(if($ok){$a[3]}else{$a[4]})}
        $sec=@(Get-TcCvList $rd.Logs | Where-Object {[string]$_.Log -eq 'Security'})
        if($sec.Count -and $sec[0].MaxBytes){$mb=[double]$sec[0].MaxBytes;$small=($mb -lt 256MB);& $addSet 'seclog' 'Security log size' (Format-TcCvBytes $mb) $small $(if($small){'At this size a busy computer keeps only days of sign-ins.'}else{'Large enough to keep weeks or months of sign-ins on most computers.'})}
        $rdp=[string](Get-TcCvP $rd 'Rdp' '');if($rdp -ne ''){& $addSet 'rdp' 'Remote Desktop' $(if($rdp -eq '1'){'Off now'}else{'Allowed now'}) $false $(if($rdp -eq '1'){'Remote Desktop was switched off at collection. Earlier use, if any, shows in the Remote Desktop logs.'}else{'Remote Desktop connections were allowed at collection.'})}
    }else{& $addSet 'none' 'Logging settings' 'Not read' $true 'This trace was made before 7.4 and did not record the logging settings. Run a new incident trace to check them.'}
    $ck=Get-TcCvP $meta 'ClockCheck' $null
    if($null -ne $ck){$off=[double]$ck.OffsetSeconds;& $addSet 'time' 'Clock compared with internet time' $(if([Math]::Abs($off) -lt 60){'Correct'}else{Format-TcTlShift $off}) ([Math]::Abs($off) -ge 120) $(if([Math]::Abs($off) -lt 60){'The computer clock matched internet time when the trace ran.'}else{'The computer clock was off when the trace ran; earlier times may differ too. Each record says so.'})}
    $model.Settings=$set.ToArray()
    # antivirus compatibility record
    $av=New-Object 'System.Collections.Generic.List[object]';$n=0
    $prods=@(Get-TcCvList (Read-TcRaJson (Join-Path $dir 'additional-evidence\antivirus-products.json')) | ForEach-Object {[string]$_.displayName} | Where-Object {$_})
    $prod=$(if($prods.Count){$prods -join ', '}else{'not recorded'})
    $whenOf={param($u) if($null -eq $u){return ''};$l=[TimeZoneInfo]::ConvertTimeFromUtc($u,$tz);return ([string]$l.Day+' '+$l.ToString('MMM h:mm tt',[Globalization.CultureInfo]::InvariantCulture))}
    foreach($f in (Find-TcTlFile $dir 'toolkit-antivirus-detections.csv')){$i=1;foreach($r in (Import-Csv -LiteralPath $f.FullName)){$i++;$n++
        $file=[string](Get-TcCvP $r 'File' '');$part=$(if($file -match '(?i)Forensic-Bundle\\(?:tools\\)?([^\\]+)'){'Forensic toolkit: '+$Matches[1]}else{'traceCORE file'})
        $t=[string](Get-TcCvP $r 'TimeLocal' '');$tu=$(if($t){[TimeZoneInfo]::ConvertTimeToUtc([datetime]::ParseExact($t,'yyyy-MM-dd HH:mm:ss',$null),$pcTz)}else{$null})
        $av.Add([pscustomobject]@{Id=('a'+$n);Product=$prod;Tool=$part;Result='Blocked';State='blocked';When=(& $whenOf $tu);Rows=@(@('Detection',[string](Get-TcCvP $r 'Threat' '')),@('File',$file),@('Action',[string](Get-TcCvP $r 'Action' '')),@('Source',('runs\'+$model.Run+'\'+$f.FullName.Substring($dir.Length).TrimStart('\','/')+' line '+$i)))})}}
    $ex=@(Find-TcTlFile $dir 'antivirus-exceptions-log.csv' 1)
    if($ex.Count){$rows=@(Import-Csv -LiteralPath $ex[0].FullName);$i=1;$adds=@{}
        foreach($r in $rows){$i++;$act=[string]$r.Action;$key=[string]$r.Product+'|'+[string]$r.Item;$tu=ConvertFrom-TcCvUtc ([string]$r.TimeUtc)
            if($act -match '(?i)add'){$adds[$key]=@($tu,$i,$r)}
            elseif($act -match '(?i)remov' -and $adds.ContainsKey($key)){$a=$adds[$key];$adds.Remove($key);$n++
                $av.Add([pscustomobject]@{Id=('a'+$n);Product=[string]$r.Product;Tool=('Exclusion '+[string]$r.Item);Result='Added, then removed';State='review';When=((& $whenOf $a[0])+' - '+((& $whenOf $tu) -replace '^\d+ \w+ ',''));Rows=@(@('Approved by',[string]$a[2].WindowsUser),@('Added',([string]$a[2].TimeLocal+' - '+[string]$a[2].Result)),@('Removed',([string]$r.TimeLocal+' - '+[string]$r.Result)),@('Source',('runs\'+$model.Run+'\antivirus-exceptions-log.csv lines '+$a[1]+' and '+$i)))})}}
        foreach($k in $adds.Keys){$a=$adds[$k];$n++;$av.Add([pscustomobject]@{Id=('a'+$n);Product=[string]$a[2].Product;Tool=('Exclusion '+[string]$a[2].Item);Result='Added, not removed';State='blocked';When=(& $whenOf $a[0]);Rows=@(@('Approved by',[string]$a[2].WindowsUser),@('Added',[string]$a[2].TimeLocal),@('Note','No removal recorded in this run. Check Defender settings on the computer.'),@('Source',('runs\'+$model.Run+'\antivirus-exceptions-log.csv line '+$a[1])))})}}
    $blockedParts=@($av | Where-Object {$_.State -eq 'blocked' -and $_.Tool -notlike 'Exclusion*'})
    $n++;$av.Add([pscustomobject]@{Id=('a'+$n);Product=$prod;Tool='Incident trace scripts and NTFS reader';Result=$(if(Test-Path -LiteralPath (Join-Path $dir 'events.json')){'Passed'}else{'Needs a check'});State=$(if(Test-Path -LiteralPath (Join-Path $dir 'events.json')){'ok'}else{'review'});When=(& $whenOf $collected);Rows=@(,@('Result','Ran and wrote their results'))})
    if(-not @(Find-TcTlFile $dir 'toolkit-antivirus-detections.csv').Count -and -not @(Find-TcTlFile $dir 'toolkit-integrity-problems.csv').Count){$n++;$av.Add([pscustomobject]@{Id=('a'+$n);Product=$prod;Tool='Forensic toolkit';Result='Not tested';State='none';When='';Rows=@(,@('Why','The toolkit did not run in this trace'))})}
    $model.Av=$av.ToArray()
    $exc=@($av | Where-Object {$_.Tool -like 'Exclusion*'})
    $model.AvNote=($(if($prods.Count){$prod+' was the antivirus Windows reported.'}else{'The antivirus in use was not recorded by this trace.'})+$(if($exc.Count){' '+$exc.Count+' drive exclusion'+$(if($exc.Count -eq 1){' was'}else{'s were'})+' added with the technician''s approval'+$(if(@($exc | Where-Object {$_.Result -like '*not removed'}).Count){'; at least one was not removed'}else{' and removed again'})+'.'}else{' No exclusions were added.'})+$(if($blockedParts.Count){' '+$blockedParts.Count+' traceCORE part'+$(if($blockedParts.Count -eq 1){' was'}else{'s were'})+' blocked.'}else{''}))
    $model.Scope=([string]$M.Name+$(if($from){' - incident window '+(& $nice $from)+' to '+(& $nice $to)+' '+([datetime]::ParseExact($to,'yyyy-MM-dd',$null).Year)}else{' - no incident window set'})+' - run '+$model.Run+$(if($null -ne $collected){' collected '+(& $loc $collected)+' '+$zw}else{''}))
    return [pscustomobject]$model
}
function Update-TcCompatibilityRecord {
    # Keeps every run's antivirus results across the drive: Reports\_compatibility\compatibility.csv (one row per run and part).
    param($Model)
    if($null -eq $Model -or $Model.NoRun){return}
    $root=$(if($env:RAR_DATA -and (Test-Path -LiteralPath $env:RAR_DATA)){$env:RAR_DATA}else{Split-Path (Get-TcCasesRoot) -Parent})
    $d=Join-Path $root 'Reports\_compatibility';[void](New-Item -ItemType Directory -Force -Path $d);$f=Join-Path $d 'compatibility.csv'
    $old=@();if(Test-Path -LiteralPath $f){$old=@(Import-Csv -LiteralPath $f | Where-Object {[string]$_.Run -ne [string]$Model.Run})}
    $new=@($Model.Av | ForEach-Object {[pscustomobject]@{Run=[string]$Model.Run;Product=[string]$_.Product;Part=[string]$_.Tool;Result=[string]$_.Result;When=[string]$_.When;Recorded=(Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')}})
    @($old+$new) | Export-Csv -LiteralPath $f -NoTypeInformation -Encoding UTF8
}
function Get-UiCoverage {
    param($A)
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case);$m=Get-TcMatter ([string]$A.Matter)
    if(Get-Command Sync-TcAcquisitions -ErrorAction SilentlyContinue){try{[void](Sync-TcAcquisitions $c)}catch{}}
    $x=Get-TcCoverageModel $c $m
    try{Update-TcCompatibilityRecord $x}catch{}
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject $x -Depth 8)}
}
