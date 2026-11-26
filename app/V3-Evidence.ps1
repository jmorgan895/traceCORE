# v3 evidence model. Event content is data, never executable instructions.
function Read-V3JsonArray {
    # Windows PowerShell 5.1 emits a whole JSON array as ONE pipeline object (PowerShell 7
    # enumerates it). Assign first, then enumerate, so both versions yield the items.
    param([string]$Path)
    $value=Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    foreach($item in @($value)){if($null -ne $item){$item}}
}
function Get-V3Data {param($Event) $d=@{};if($Event.Data){($Event.Data | ConvertFrom-Json).PSObject.Properties | ForEach-Object {$d[$_.Name]=$_.Value}};return $d}
function New-V3Finding {
    param([string]$Type,[string]$Title,[string]$Detail,[string]$Evidence,[string]$Time,[string]$Scope='Selected period',[string]$Confidence='Recorded fact')
    [pscustomobject]@{Type=$Type;Title=$Title;Detail=$Detail;Evidence=$Evidence;Time=$Time;Scope=$Scope;Confidence=$Confidence}
}
function Get-V3ApprovedState {
    param($Event,$Baseline)
    $d=Get-V3Data $Event;$text=$Event.Provider+"`n"+$Event.Message+"`n"+(@($d.Values)-join "`n")
    $id=Get-ScreenConnectIdentity $text $d
    $hosts=@($Baseline.ApprovedServerHosts | ForEach-Object {$_.TrimEnd('.').ToLowerInvariant()})
    $known=($id.ServerHost -and $id.ServerHost -in $hosts)
    if(@($Baseline.ApprovedInstanceIds).Count -gt 0 -and $id.InstanceId -and $id.InstanceId -notin $Baseline.ApprovedInstanceIds){$known=$false}
    [pscustomobject]@{Known=[bool]$known;Host=$id.ServerHost;Instance=$id.InstanceId;Observed=([bool]$id.ServerHost)}
}
function Get-V3HistoricalModel {
    param([object[]]$Events,$Baseline,[object[]]$Coverage=@())
    $findings=New-Object 'System.Collections.Generic.List[object]';$detections=New-Object 'System.Collections.Generic.List[object]';$actions=New-Object 'System.Collections.Generic.List[object]';$access=New-Object 'System.Collections.Generic.List[object]';$known=New-Object 'System.Collections.Generic.List[object]'
    foreach($e in $Events){
        $d=Get-V3Data $e;$ref=$e.Log+'#'+$e.RecordId;$text=(@($d.Values)-join "`n")+"`n"+$e.Message
        if($e.Provider -eq 'Microsoft-Windows-Windows Defender' -and $e.EventId -in @(1006,1116,1007,1117,1008,1118,1119)){
            $kind=if($e.EventId -in @(1006,1116)){'Detection'}else{'Action'}
            $name=Get-Field $d @('Threat Name','ThreatName','Name');if(-not $name){$name='Name unavailable in structured event'}
            $row=[pscustomobject]@{Time=$e.TimeLocal;TimeUtc=$e.TimeUtc;Source='Defender event';Kind=$kind;Threat=$name;ThreatId=(Get-Field $d @('Threat ID','ThreatId'));DetectionId=(Get-Field $d @('Detection ID','DetectionId'));Severity=(Get-Field $d @('Severity Name','SeverityName'));Resource=(Get-Field $d @('Path','Resources','Resource'));Action=(Get-Field $d @('Action Name','ActionName'));Status=(Get-Field $d @('Status Description','StatusDescription','Error Description','ErrorDescription'));EventId=$e.EventId;Evidence=$ref;Scope='Selected period'}
            if($kind -eq 'Detection'){$detections.Add($row);$findings.Add((New-V3Finding 'Detection' 'Malware/unwanted-software detection recorded' ($name+'; '+$row.Resource+'. Remediation and execution are not established by detection alone.') $ref $e.TimeLocal))}
            else {$actions.Add($row);if($e.EventId -in @(1008,1118,1119)){$findings.Add((New-V3Finding 'Security' 'Antimalware action error recorded' ($name+'; review original action/error result.') $ref $e.TimeLocal))}}
            continue
        }
        if($e.Log -eq 'Application' -and $e.Provider -match '(?i)malwarebytes|mbam|clamav|clamwin|sophos|eset|avast|symantec|norton|trend.?micro'){
            $name=Get-Field $d @('ThreatName','Threat Name','DetectionName','MalwareName')
            $action=Get-Field $d @('EventType','Action')
            $positive=($action -match '^(?i:Detection|ThreatDetected|MalwareDetected|BlockedThreat)$' -or ($text -match '(?i)\bdetected\b|\bblocked threat\b' -and $text -notmatch '(?i)\bno\s+(?:threats?|malware|infections?)\b'))
            if($name -and $positive){
                $detections.Add([pscustomobject]@{Time=$e.TimeLocal;TimeUtc=$e.TimeUtc;Source=($e.Provider+' event');Kind='Vendor detection event';Threat=$name;ThreatId=(Get-Field $d @('ThreatID'));DetectionId='';Severity=(Get-Field $d @('Severity'));Resource=(Get-Field $d @('Path','Resource','File'));Action=$action;Status='Vendor action/result requires original-event review';EventId=$e.EventId;Evidence=$ref;Scope='Selected period'})
            }
        }
        if($e.Provider -match (Get-ScreenConnectPattern)){
            $state=Get-V3ApprovedState $e $Baseline
            $isError=($text -match '(?i)\b(?:Exception|failed|unable to|unreachable|timed out|aborted|forcibly closed)\b')
            $transport=(-not $isError -and $text -match '(?i)network connection to host created successfully|\bconnected to (?:the )?(?:relay|server)\b')
            if($state.Known){
                $known.Add([pscustomobject]@{Time=$e.TimeLocal;Evidence=$ref;Host=$state.Host;Instance=$state.Instance;Connected=$transport;Error=$isError})
                # Approved-instance communications/actions are informational. Separate
                # malware, process or security evidence is still independently evaluated.
                continue
            }
            if($state.Observed){$findings.Add((New-V3Finding 'Access' 'ScreenConnect instance outside approved baseline' ('Observed host: '+$state.Host+'. This identifies an unapproved agent endpoint, not the human operator or confirmed compromise.') $ref $e.TimeLocal))}
            if(-not $isError -and $e.Activity -eq 'Connect' -and $e.Role -eq 'Host'){
                $access.Add((New-V3Finding 'Access' 'Remote operator join recorded' ('ScreenConnect host-role join. Recorded operator: '+$e.Operator+'. Authorization must be checked.') $ref $e.TimeLocal))
            }
            continue
        }
        if($e.Provider -eq 'Microsoft-Windows-Security-Auditing' -and $e.EventId -eq 4624 -and (Get-Field $d @('LogonType')) -eq '10'){
            $access.Add((New-V3Finding 'Access' 'RemoteInteractive logon recorded' ('Account: '+(Get-Field $d @('TargetUserName'))+'; source '+(Get-Field $d @('IpAddress'))+'. This can include RDP or virtualization; authorization is not established.') $ref $e.TimeLocal))
        }
        if(($e.Provider -eq 'Microsoft-Windows-Eventlog' -and $e.EventId -in @(104,1102)) -or ($e.Provider -eq 'Microsoft-Windows-Security-Auditing' -and $e.EventId -eq 4719)){
            $findings.Add((New-V3Finding 'Security' 'Log clearing or audit-policy change' 'Confirm the actor and approved reason. A cleared log or policy change is evidence to review, not proof of an attacker.' $ref $e.TimeLocal))
        }
        if($e.Provider -eq 'Microsoft-Windows-Windows Defender' -and ($e.EventId -eq 5001 -or $e.EventId -in @(5010,5012,5013))){
            $findings.Add((New-V3Finding 'Security' 'Defender protection/tamper-related event' ('Event '+$e.EventId+'. Review original fields, current health and approved maintenance; event presence alone is not a compromise verdict.') $ref $e.TimeLocal))
        }
        if($e.EventId -eq 5007 -and $e.Provider -eq 'Microsoft-Windows-Windows Defender'){
            $new=Get-Field $d @('New Value','NewValue')
            if($new -match '(?i)Disable(?:RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning)\s*=\s*(?:0x0*1|true)\b|\\Exclusions\\'){
                $findings.Add((New-V3Finding 'Security' 'Potentially weakening Defender configuration change' 'A disabling flag or exclusion change is recorded. Confirm effective policy, old/new values and authorization.' $ref $e.TimeLocal))
            }
        }
        if($e.EventId -in @(7045,4697,4698,4702,5861)){
            if($text -match '(?i)\\Users\\[^\r\n]*\\(?:AppData|Downloads|Temp)\\|\\Windows\\Temp\\|-(?:enc|encodedcommand)\b' -or $text -match (Get-OtherToolPattern)){
                $findings.Add((New-V3Finding 'Persistence' 'Reviewable persistence/installation event' 'An install/task/WMI record references another remote tool, an encoded command, or a user-writable/temporary path. Confirm the actual payload and authorization.' $ref $e.TimeLocal 'Selected period' 'Rule-based indicator'))
            }
        }
        if($e.Provider -eq 'Microsoft-Windows-PowerShell' -and $e.EventId -eq 4104){
            $scriptText=Get-Field $d @('ScriptBlockText')
            if(($scriptText -match '(?i)FromBase64String|-(?:enc|encodedcommand)\b') -and ($scriptText -match '(?i)\bIEX\b|Invoke-Expression|DownloadString|DownloadData')){
                $findings.Add((New-V3Finding 'Script' 'Encoded/download-and-execute script pattern' 'Recorded script text contains a combination requiring review. Script-block content does not by itself prove the final payload executed or was malicious.' $ref $e.TimeLocal 'Selected period' 'Rule-based indicator'))
            }
        }
    }
    [pscustomobject]@{Findings=$findings.ToArray();Detections=$detections.ToArray();Actions=$actions.ToArray();Access=$access.ToArray();KnownScreenConnect=$known.ToArray();Coverage=$Coverage}
}
function Save-V3Json {param($Value,[string]$Path) ConvertTo-Json -InputObject $Value -Depth 24 | Set-Content -LiteralPath $Path -Encoding UTF8}
function Invoke-V3Probe {
    param([string]$Name,[scriptblock]$Read,[string]$Folder)
    try {$rows=@(& $Read);Save-V3Json $rows (Join-Path $Folder ($Name+'.json'));[pscustomobject]@{Source=$Name;Status='Collected';Count=$rows.Count;Detail='Current/retained snapshot, not automatically historical.';File=($Name+'.json')}}
    catch {[pscustomobject]@{Source=$Name;Status='Unavailable or failed';Count=0;Detail=$_.Exception.Message;File=''}}
}
function Get-V3CurrentEvidence {
    param([string]$Folder)
    $root=Join-Path $Folder 'additional-evidence';[void](New-Item -Path $root -ItemType Directory)
    $probes=[ordered]@{
        'defender-detections'={Get-MpThreatDetection -ErrorAction Stop | Select-Object DetectionID,ThreatID,InitialDetectionTime,LastThreatStatusChangeTime,RemediationTime,ActionSuccess,ThreatStatusID,CurrentThreatExecutionStatusID,Resources,ProcessName,DetectionSourceTypeID,CleaningActionID,ThreatStatusErrorCode,AMProductVersion,DomainUser}
        'defender-threat-catalog'={Get-MpThreat -ErrorAction Stop | Select-Object ThreatID,ThreatName,IsActive,DidThreatExecute,SeverityID,CategoryID,Resources,RollupStatus,TypeID}
        'defender-health'={Get-MpComputerStatus -ErrorAction Stop | Select-Object AMServiceEnabled,AntivirusEnabled,AntispywareEnabled,RealTimeProtectionEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,NISEnabled,AntivirusSignatureVersion,AntivirusSignatureLastUpdated,QuickScanStartTime,QuickScanEndTime,FullScanStartTime,FullScanEndTime}
        'antivirus-products'={Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | Select-Object displayName,instanceGuid,productState,timestamp}
        'local-users'={Get-LocalUser -ErrorAction Stop | Select-Object Name,Enabled,LastLogon,PasswordLastSet,PasswordRequired,SID}
        'local-administrators'={Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | Select-Object Name,ObjectClass,PrincipalSource,SID}
        'wmi-filters'={Get-CimInstance -Namespace 'root/subscription' -ClassName __EventFilter -ErrorAction Stop | Select-Object Name,EventNamespace,QueryLanguage,Query}
        'wmi-command-consumers'={Get-CimInstance -Namespace 'root/subscription' -ClassName CommandLineEventConsumer -ErrorAction Stop | Select-Object Name,ExecutablePath,CommandLineTemplate,WorkingDirectory}
        'wmi-script-consumers'={Get-CimInstance -Namespace 'root/subscription' -ClassName ActiveScriptEventConsumer -ErrorAction Stop | Select-Object Name,ScriptingEngine,ScriptText}
        'wmi-bindings'={Get-CimInstance -Namespace 'root/subscription' -ClassName __FilterToConsumerBinding -ErrorAction Stop | Select-Object Filter,Consumer}
        'dns-cache'={Get-DnsClientCache -ErrorAction Stop | Select-Object Entry,RecordName,RecordType,Data,TimeToLive,Status}
        'run-keys'={
            foreach($key in @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce','HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')){
                if(Test-Path -LiteralPath $key){$v=Get-ItemProperty -LiteralPath $key -ErrorAction Stop;foreach($p in $v.PSObject.Properties){if($p.Name -notmatch '^PS') {[pscustomobject]@{Key=$key;Name=$p.Name;Value=[string]$p.Value}}}}
            }
        }
    }
    $coverage=New-Object 'System.Collections.Generic.List[object]'
    foreach($name in $probes.Keys){$coverage.Add((Invoke-V3Probe $name $probes[$name] $root))}
    try {
        $hosts=Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
        if(-not(Test-ReviewLocalPath $hosts)){throw 'Hosts path is not local.'}
        $h=Get-Item -LiteralPath $hosts -ErrorAction Stop;if($h.Length -gt 1MB){throw 'Hosts file exceeds 1 MiB copy cap.'}
        Copy-Item -LiteralPath $hosts -Destination (Join-Path $root 'hosts.txt') -ErrorAction Stop
        $coverage.Add([pscustomobject]@{Source='hosts-file';Status='Copied';Count=1;Detail='Current snapshot only.';File='hosts.txt'})
    }catch{$coverage.Add([pscustomobject]@{Source='hosts-file';Status='Unavailable or failed';Count=0;Detail=$_.Exception.Message;File=''})}
    try {
        $out=& "$env:SystemRoot\System32\auditpol.exe" /get '/category:*' 2>&1
        if($LASTEXITCODE -ne 0){throw ('auditpol exit '+$LASTEXITCODE)}
        $out | Out-File -LiteralPath (Join-Path $root 'audit-policy.txt') -Encoding UTF8
        $coverage.Add([pscustomobject]@{Source='audit-policy';Status='Collected';Count=1;Detail='Current policy only; no settings changed.';File='audit-policy.txt'})
    }catch{$coverage.Add([pscustomobject]@{Source='audit-policy';Status='Unavailable or failed';Count=0;Detail=$_.Exception.Message;File=''})}
    Save-V3Json $coverage.ToArray() (Join-Path $root 'coverage.json')
    [pscustomobject]@{Folder=$root;Coverage=$coverage.ToArray()}
}
function Convert-V3Date {
    param($Value)
    if($null -eq $Value){return $null}
    if($Value -is [datetime]){return $Value.ToUniversalTime()}
    $s=[string]$Value
    if($s -match '^/Date\((-?\d+)(?:[+-]\d+)?\)/$'){return ([datetime]'1970-01-01T00:00:00Z').ToUniversalTime().AddMilliseconds([double]$Matches[1])}
    if($s -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$'){return $null}
    try{return [datetimeoffset]::Parse($s,[Globalization.CultureInfo]::InvariantCulture).UtcDateTime}catch{return $null}
}
function Get-V3ApiDetections {
    param([string]$Folder,[datetime]$StartUtc,[datetime]$EndUtc)
    $path=Join-Path $Folder 'defender-detections.json';$catalogPath=Join-Path $Folder 'defender-threat-catalog.json';$rows=@();$names=@{}
    if(Test-Path -LiteralPath $catalogPath){foreach($x in @(Read-V3JsonArray $catalogPath)){if($null -ne $x -and $x.PSObject.Properties['ThreatID']){$names[[string]$x.ThreatID]=$x}}}
    if(-not(Test-Path -LiteralPath $path)){return @()}
    foreach($x in @(Read-V3JsonArray $path)){
        if($null -eq $x -or -not $x.PSObject.Properties['InitialDetectionTime']){continue}
        $initial=Convert-V3Date $x.InitialDetectionTime;$last=Convert-V3Date $x.LastThreatStatusChangeTime
        $kind='';$time=$null
        if($null -ne $initial -and $initial -ge $StartUtc -and $initial -lt $EndUtc){$kind='Retained detection';$time=$initial}
        elseif($null -ne $last -and $last -ge $StartUtc -and $last -lt $EndUtc){$kind='Earlier detection updated in window';$time=$last}
        if(-not $kind){continue}
        $props=$x.PSObject.Properties;$id=if($props['ThreatID']){[string]$x.ThreatID}else{''};$name='Threat ID '+$id;$active='Unknown';$severity=''
        if($names.ContainsKey($id)){$cat=$names[$id];$name=[string]$cat.ThreatName;if($cat.PSObject.Properties['IsActive']){$active=[string]$cat.IsActive};if($cat.PSObject.Properties['SeverityID']){$severity=[string]$cat.SeverityID}}
        $resources=if($props['Resources']){@($x.Resources)-join '; '}else{''};$detection=if($props['DetectionID']){[string]$x.DetectionID}else{''}
        $rows += [pscustomobject]@{Time=$time.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss zzz');TimeUtc=$time.ToString('o');Source='Retained Defender API';Kind=$kind;Threat=$name;ThreatId=$id;DetectionId=$detection;Severity=$severity;Resource=$resources;Action='See retained record';Status=('Current IsActive: '+$active+'; not historical active-state proof');EventId=0;Evidence=('additional-evidence/defender-detections.json / '+$detection);Scope='Selected period'}
    }
    return $rows
}
function Get-V3CurrentIndicators {
    param($Extra,$Inventory)
    $f=New-Object 'System.Collections.Generic.List[object]'
    foreach($name in @('wmi-command-consumers','wmi-script-consumers','run-keys')){
        $path=Join-Path $Extra.Folder ($name+'.json');if(-not(Test-Path -LiteralPath $path)){continue}
        foreach($x in @(Read-V3JsonArray $path)){
            if($null -eq $x){continue};$s=$x | ConvertTo-Json -Compress -Depth 8
            if($s -match '(?i)\\(?:Temp|Downloads)\\|-(?:enc|encodedcommand)\b|FromBase64String|\bIEX\b'){
                $f.Add((New-V3Finding 'Persistence' 'Current persistence entry requires review' ('A '+$name+' entry references a temporary/download path or encoded/execution pattern. Current-state evidence does not date when it was created.') ('additional-evidence/'+$name+'.json') '' 'Current snapshot' 'Rule-based indicator'))
            }
        }
    }
    $healthPath=Join-Path $Extra.Folder 'defender-health.json'
    if(Test-Path -LiteralPath $healthPath){
        foreach($health in @(Read-V3JsonArray $healthPath)){
            if($null -eq $health){continue}
            if(($health.PSObject.Properties['AntivirusEnabled'] -and $health.AntivirusEnabled -eq $false) -or ($health.PSObject.Properties['RealTimeProtectionEnabled'] -and $health.RealTimeProtectionEnabled -eq $false)){
                $f.Add((New-V3Finding 'Protection health' 'Current Defender protection is disabled or passive' 'The pre-scan snapshot reports AntivirusEnabled or RealTimeProtectionEnabled false. Another installed antivirus may intentionally own protection; verify effective product health rather than declaring compromise.' 'additional-evidence/defender-health.json' '' 'Current snapshot' 'Recorded fact'))
            }
        }
    }
    $bindings=Join-Path $Extra.Folder 'wmi-bindings.json'
    if(Test-Path -LiteralPath $bindings){$b=@(Read-V3JsonArray $bindings);if($b.Count){$f.Add((New-V3Finding 'Persistence' 'Permanent WMI subscription bindings present' ('Observed '+$b.Count+' bindings. Many are legitimate; validate the consumer/filter combination. No installation date inferred.') 'additional-evidence/wmi-bindings.json' '' 'Current snapshot' 'Recorded fact'))}}
    foreach($item in $Inventory.Items){
        if($item.Expectation -like 'Review current*'){$f.Add((New-V3Finding 'Current configuration' $item.Expectation ($item.Name+': '+$item.Reason) 'inventory.json' '' 'Current snapshot' 'Rule-based indicator'))}
    }
    $f.ToArray()
}
function Get-V3ArtifactHashes {
    param($Inventory,[string]$Folder,[int]$Limit=100)
    $rows=New-Object 'System.Collections.Generic.List[object]';$seen=@{};$candidates=0
    foreach($item in $Inventory.Items){
        if($item.Source -notin @('Processes','Services','Startup entries')){continue}
        $detail=$null;try{$detail=$item.Detail | ConvertFrom-Json}catch{continue}
        $p=$detail.PSObject.Properties;$path=''
        if($p['ExecutablePath']){$path=[string]$detail.ExecutablePath}
        elseif($p['PathName']){$value=[string]$detail.PathName;if($value -match '^"([^"]+)"'){$path=$Matches[1]}elseif($value -match '^(.+?\.exe)(?:\s|$)'){$path=$Matches[1]}}
        if((-not $path) -or (($path -notmatch '(?i)\\Users\\|\\Windows\\Temp\\') -and (-not $item.ToolNameMatch))){continue}
        $candidates++;if($rows.Count -ge $Limit){continue};if($seen.ContainsKey($path.ToLowerInvariant())){continue};$seen[$path.ToLowerInvariant()]=$true
        try {
            if(-not(Test-ReviewLocalPath $path)){throw 'Nonlocal or linked path skipped.'}
            $file=Get-Item -LiteralPath $path -ErrorAction Stop;if($file.Length -gt 50MB){throw 'File exceeds 50 MiB hash cap.'}
            $hash=(Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash
            $rows.Add([pscustomobject]@{Path=$path;SHA256=$hash;Bytes=$file.Length;LastWriteUtc=$file.LastWriteTimeUtc.ToString('o');Status='Hashed';Detail='Current file only; no reputation lookup, signature validation or execution-time inference.'})
        }catch{$rows.Add([pscustomobject]@{Path=$path;SHA256='';Bytes=0;LastWriteUtc='';Status='Skipped or failed';Detail=$_.Exception.Message})}
    }
    Save-V3Json $rows.ToArray() (Join-Path $Folder 'artifact-hashes.json')
    [pscustomobject]@{Rows=$rows.ToArray();CandidateRows=$candidates;Limited=($candidates -gt $Limit);Limit=$Limit}
}
function Write-V3Manifest {
    param([string]$Folder,[string]$Name='SHA256.csv')
    $rows=@(Get-ChildItem -LiteralPath $Folder -File -Recurse | Where-Object {$_.Name -ne 'SHA256.csv' -and ($Name -ne 'PreScan-SHA256.csv' -or $_.Name -ne 'PreScan-SHA256.csv')} | ForEach-Object {
        # v4.5: a file another process holds open is recorded as LOCKED instead of stopping the whole run.
        $h='';try{$h=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 -ErrorAction Stop).Hash}catch{$h='LOCKED: '+$_.Exception.Message}
        [pscustomobject]@{RelativePath=$_.FullName.Substring($Folder.Length+1);SHA256=$h;Bytes=$_.Length}
    })
    $rows | Export-Csv -LiteralPath (Join-Path $Folder $Name) -NoTypeInformation -Encoding UTF8
    return $rows.Count
}
function Find-V3VendorThreatObjects {
    param($Node,$InheritedTime=$null,[int]$Depth=0)
    if($null -eq $Node -or $Depth -gt 16){return}
    if($Node -is [string] -or $Node -is [ValueType]){return}
    if($Node -is [array]){foreach($x in $Node){Find-V3VendorThreatObjects $x $InheritedTime ($Depth+1)};return}
    $time=$InheritedTime;$props=$Node.PSObject.Properties
    foreach($key in @('detectionTime','DetectionTime','detectionDateTime','scanStartTime','startTime','scanDate','timestamp','date')){
        if($props[$key]){$candidate=Convert-V3Date $props[$key].Value;if($null -ne $candidate){$time=$candidate;break}}
    }
    $name='';foreach($key in @('threatName','detectionName','malwareName')){if($props[$key] -and $props[$key].Value -is [string]){$name=[string]$props[$key].Value;break}}
    if($name -and $name -notmatch '^(?i:none|clean|no threats?)$'){
        $resource='';foreach($key in @('path','resource','objectName','file')){if($props[$key] -and $props[$key].Value -is [string]){$resource=[string]$props[$key].Value;break}}
        if(-not $resource -and $props['mainTrace'] -and $props['mainTrace'].Value -and $props['mainTrace'].Value.PSObject.Properties['objectPath']){$resource=[string]$props['mainTrace'].Value.objectPath+' (action: '+[string]$props['mainTrace'].Value.cleanAction+'/'+[string]$props['mainTrace'].Value.cleanResult+')'}
        [pscustomobject]@{Threat=$name;Time=$time;Resource=$resource}
    }
    foreach($p in $props){if($null -ne $p.Value -and $p.Value -isnot [string] -and $p.Value -isnot [ValueType]){Find-V3VendorThreatObjects $p.Value $time ($Depth+1)}}
}
function Get-V3VendorReports {
    param([string]$Folder,[datetime]$StartUtc,[datetime]$EndUtc)
    $out=Join-Path $Folder 'vendor-antimalware';[void](New-Item -Path $out -ItemType Directory)
    $rows=New-Object 'System.Collections.Generic.List[object]';$coverage=New-Object 'System.Collections.Generic.List[object]';$total=0L;$i=0
    foreach($relative in @('Malwarebytes\MBAMService\ScanResults','Malwarebytes\MBAMService\RtpDetections')){
        $root=Join-Path $env:ProgramData $relative
        try {
            if(-not(Test-ReviewLocalPath $root)){throw 'Nonlocal or linked vendor-report location.'}
            if(-not(Test-Path -LiteralPath $root)){$coverage.Add([pscustomobject]@{Source=$root;Status='Not found';Detail='Other vendors/locations or deleted history may exist.'});continue}
            $files=@(Get-ChildItem -LiteralPath $root -Filter '*.json' -File -ErrorAction Stop | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 201)
            if($files.Count -gt 200){$coverage.Add([pscustomobject]@{Source=$root;Status='Partial - 200-file cap';Detail='Newest modified report files selected; modification time is not used as detection time.'})}
            foreach($file in @($files | Select-Object -First 200)){
                if(-not(Test-ReviewLocalPath $file.FullName) -or $file.Length -gt 5MB -or ($total+$file.Length) -gt 50MB){$coverage.Add([pscustomobject]@{Source=$file.FullName;Status='Skipped - link/size cap';Detail='5 MiB/file, 50 MiB total.'});continue}
                $i++;$name=('{0:D3}_' -f $i)+$file.Name;$dest=Join-Path $out $name
                try {
                    $copy=Copy-BoundedSnapshot $file.FullName $dest ([math]::Min(5MB,50MB-$total));$total+=$copy.Bytes
                    $rawText=Get-Content -LiteralPath $dest -Raw;$j=$rawText.IndexOf('{');if($j -lt 0){throw 'No JSON object in file.'}
                    $content=$rawText.Substring($j) | ConvertFrom-Json  # v5.2: Malwarebytes files start with a signature line
                    $found=@(Find-V3VendorThreatObjects $content);$dated=0;$unresolved=0
                    foreach($x in $found){
                        if($null -eq $x.Time){$unresolved++;$scope='Time unresolved';$stamp='';$local='Not established'}
                        elseif($x.Time -ge $StartUtc -and $x.Time -lt $EndUtc){$dated++;$scope='Selected period';$stamp=$x.Time.ToString('o');$local=$x.Time.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss zzz')}
                        else{continue}
                        $rows.Add([pscustomobject]@{Time=$local;TimeUtc=$stamp;Source='Local vendor report';Kind='Vendor detection field';Threat=$x.Threat;ThreatId='';DetectionId='';Severity='';Resource=$x.Resource;Action='See raw vendor report';Status='Schema-limited parsing; validate vendor action/result';EventId=0;Evidence=('vendor-antimalware/'+$name);Scope=$scope})
                    }
                    $status=if($copy.Limited){'Partial snapshot'}elseif($found.Count -eq 0){'Copied; schema/negative result not interpreted'}else{'Copied; detection fields parsed'}
                    $coverage.Add([pscustomobject]@{Source=$file.FullName;Status=$status;Detail=('Saved vendor-antimalware/'+$name+'; selected-window records '+$dated+'; unresolved-time records '+$unresolved+'. Explicit ISO dates only; no clean verdict inferred from unsupported schema.')})
                }catch{$coverage.Add([pscustomobject]@{Source=$file.FullName;Status='Copied or attempted; parse failed';Detail=$_.Exception.Message})}
            }
        }catch{$coverage.Add([pscustomobject]@{Source=$root;Status='Unavailable or failed';Detail=$_.Exception.Message})}
    }
    Save-V3Json $coverage.ToArray() (Join-Path $Folder 'vendor-antimalware-coverage.json')
    [pscustomobject]@{Detections=$rows.ToArray();Coverage=$coverage.ToArray()}
}
function Get-V3AVSpecs {
    $specs=New-Object 'System.Collections.Generic.List[object]';$notes=New-Object 'System.Collections.Generic.List[string]';$i=0
    try {
        $info=Get-WinEvent -ListLog 'Application' -ErrorAction Stop
        foreach($name in @($info.ProviderNames | Where-Object {$_ -match '(?i)malwarebytes|mbam|clamav|clamwin|sophos|eset|avast|symantec|norton|trend.?micro'} | Sort-Object -Unique)){
            if($name -match "['\""<>&]"){$notes.Add('Skipped AV provider with unsupported XPath characters.');continue}
            $i++;$specs.Add([pscustomobject]@{Name=('Vendor-AV-{0:D3}' -f $i);Log='Application';Provider=[string]$name;Ids=@()})
        }
    }catch{$notes.Add('Application AV-source discovery unavailable: '+$_.Exception.Message)}
    [pscustomobject]@{Specs=$specs.ToArray();Notes=$notes.ToArray()}
}
