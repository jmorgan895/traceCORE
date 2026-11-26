# traceCORE - IT health check collectors.
# Four reviews: Performance & reliability, Security health, Updates & software, Hardware & network.
# Everything is read with built-in Windows tools (event logs, CIM/WMI, registry, built-in commands) plus
# Microsoft Sysinternals programs bundled on the drive (hash- and signature-checked before use).
# Read-only: nothing is installed, enabled, repaired or uploaded. Secrets are never read: BitLocker
# recovery keys, saved passwords and the auto-logon password are not opened (only whether they exist).
# All collected data goes to collected.json so the report can be rebuilt without the computer.

$script:Hc=$null
# 7.2: security software inventory and history shared with the offline check and the incident trace.
. (Join-Path $PSScriptRoot 'V72-Security.ps1')

function Get-HcProp {param($Obj,[string]$Name,$Default=$null) if($null -ne $Obj -and $Obj.PSObject.Properties[$Name] -and $null -ne $Obj.$Name){$Obj.$Name}else{$Default}}
function Format-HcTime {param($T) if($null -eq $T -or [string]$T -eq ''){''}else{([datetime]$T).ToString('yyyy-MM-dd HH:mm:ss')}}
function Write-HcLog {param([string]$Text) if((Get-Variable -Name RarLog -Scope Global -ErrorAction SilentlyContinue) -and $global:RarLog){Write-RarLog 'Info' 'Detail' $Text};if($script:Hc -and $script:Hc.Log){try{[IO.File]::AppendAllText($script:Hc.Log,((Get-Date).ToString('yyyy-MM-dd HH:mm:ss')+' '+$Text+[Environment]::NewLine),[Text.Encoding]::UTF8)}catch{}}}
function Set-HcProgress {
    param([double]$Pct,[string]$Text)
    if(-not $script:Hc -or -not $script:Hc.Progress){return}
    $o=[pscustomobject]@{Percent=[Math]::Round($Pct,1);Text=$Text;Time=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Done=$false;Report='';Error=''}
    try{[IO.File]::WriteAllText($script:Hc.Progress+'.tmp',($o|ConvertTo-Json),[Text.Encoding]::UTF8);Move-Item -LiteralPath ($script:Hc.Progress+'.tmp') -Destination $script:Hc.Progress -Force}catch{}
    Write-HcLog ('['+[Math]::Round($Pct)+'%] '+$Text)
}
function Invoke-HcExe {
    # Runs a program with a time limit; output decoded with the console (OEM) code page unless told otherwise.
    param([string]$Exe,[string[]]$ArgList=@(),[int]$TimeoutSec=120,[string]$Encoding='oem')
    $psi=New-Object Diagnostics.ProcessStartInfo
    $psi.FileName=$Exe
    $psi.Arguments=(@($ArgList | ForEach-Object {if($_ -match '[\s"]'){'"'+($_ -replace '"','\"')+'"'}else{$_}}) -join ' ')
    $psi.UseShellExecute=$false;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true;$psi.CreateNoWindow=$true
    if($Encoding -eq 'unicode'){$psi.StandardOutputEncoding=[Text.Encoding]::Unicode}
    elseif($Encoding -eq 'utf8'){$psi.StandardOutputEncoding=[Text.Encoding]::UTF8}
    else{try{$psi.StandardOutputEncoding=[Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)}catch{}}
    $swx=[Diagnostics.Stopwatch]::StartNew()
    $p=[Diagnostics.Process]::Start($psi)
    $so=$p.StandardOutput.ReadToEndAsync();$se=$p.StandardError.ReadToEndAsync()
    $timedOut=$false
    if(-not $p.WaitForExit($TimeoutSec*1000)){$timedOut=$true;try{$p.Kill()}catch{}}
    $out='';$err=''
    try{if($so.Wait(5000)){$out=$so.Result}}catch{}
    try{if($se.Wait(2000)){$err=$se.Result}}catch{}
    $code=-1;if(-not $timedOut){try{$code=$p.ExitCode}catch{}}
    if((Get-Variable -Name RarLog -Scope Global -ErrorAction SilentlyContinue) -and $global:RarLog){Write-RarProcess $Exe $psi.Arguments $code $swx.Elapsed.TotalSeconds $(if($timedOut){'timed out after '+$TimeoutSec+' s. '+$err}else{$err})}
    [pscustomobject]@{Code=$code;Output=[string]$out;Error=[string]$err;TimedOut=$timedOut}
}
function Get-HcTool {
    # Bundled Microsoft programs are used only when the SHA-256 matches addons\tools.manifest.json and
    # Windows reports a valid Microsoft signature.
    param([string]$Name)
    $rel='Tools\Sysinternals\'+$Name
    if($script:Hc.ToolCache.ContainsKey($rel)){return $script:Hc.ToolCache[$rel]}
    $result=$null
    try{
        $p=Join-Path $script:Hc.Root ('addons\'+$rel);$man=Join-Path $script:Hc.Root 'addons\tools.manifest.json'
        if((Test-Path -LiteralPath $p) -and (Test-Path -LiteralPath $man)){
            $entry=@(@((Get-Content -LiteralPath $man -Raw | ConvertFrom-Json).files) | Where-Object {$_.path -eq $rel} | Select-Object -First 1)
            # 7.2: Sysinternals programs are no longer shipped (Microsoft does not allow it); the person links them in
            # Settings > Components, which records each file's SHA-256 in addons\tools.local.json.
            $loc=Join-Path $script:Hc.Root 'addons\tools.local.json'
            if(-not $entry.Count -and (Test-Path -LiteralPath $loc)){$entry=@(@((Get-Content -LiteralPath $loc -Raw | ConvertFrom-Json).files) | Where-Object {$_.path -eq $rel} | Select-Object -First 1)}
            if(-not $entry.Count){Write-HcLog ('Not linked, not used: '+$rel+' (Settings > Components)')}
            elseif((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -ne ([string]$entry[0].sha256).ToUpperInvariant()){Write-HcLog ('HASH MISMATCH, not used: '+$rel)}
            else{
                $sig=Get-AuthenticodeSignature -LiteralPath $p
                if($sig.Status -ne 'Valid' -or -not $sig.SignerCertificate -or $sig.SignerCertificate.Subject -notmatch 'Microsoft'){Write-HcLog ('Signature not valid, not used: '+$rel+' ('+$sig.Status+')')}
                else{$result=$p}
            }
        }else{Write-HcLog ('Not on the drive: '+$rel+' (get it in Settings > Components)')}
    }catch{Write-HcLog ('Tool check failed for '+$rel+': '+$_.Exception.Message)}
    $script:Hc.ToolCache[$rel]=$result
    if($result){$script:Hc.HostChanges.Add('Sysinternals '+$Name+' -accepteula writes HKCU\Software\Sysinternals\'+[IO.Path]::GetFileNameWithoutExtension($Name))}
    return $result
}

function Test-HcOption {param([string]$Name,[bool]$Default=$true) [bool](Get-HcProp (Get-HcProp $script:Hc 'Options' $null) $Name $Default)}
function Skip-HcStep {param([string]$Area,[string]$Name) Add-HcCoverage $Area $Name 'Skipped (turned off in Advanced options)' 0 ''}

# ---------- data model ----------
function Add-HcRow {param([string]$Table,$Row) if(-not $script:Hc.Tables.Contains($Table)){$script:Hc.Tables[$Table]=New-Object 'System.Collections.Generic.List[object]'};$script:Hc.Tables[$Table].Add($Row)}
function Add-HcCheck {
    # One line of the checklist. Status: Good | Warning | Problem | Info | Unknown
    param([string]$Area,[string]$Check,$Value,[string]$Status='Info',[string]$Note='',[string]$Key='')
    $script:Hc.Checks.Add([pscustomobject]@{Area=$Area;Key=$(if($Key){$Key}else{$Check});Check=$Check;Value=[string]$Value;Status=$Status;Note=$Note})
}
function Add-HcCoverage {param([string]$Area,[string]$Source,[string]$Status,[int]$Count=0,[string]$Note='') $script:Hc.Coverage.Add([pscustomobject]@{Area=$Area;Source=$Source;Status=$Status;Count=$Count;Note=$Note})}
function Invoke-HcStep {
    param([string]$Area,[string]$Name,[scriptblock]$Body)
    $t0=Get-Date
    try{
        $n=& $Body
        $c=0;if($null -ne $n){try{$c=[int]@($n)[-1]}catch{$c=0}}
        Add-HcCoverage $Area $Name 'Collected' $c ('{0:0.0} s' -f ((Get-Date)-$t0).TotalSeconds)
    }catch{
        Add-HcCoverage $Area $Name 'Not available' 0 $_.Exception.Message
        Write-HcLog ('['+$Area+'] '+$Name+' failed: '+$_.Exception.Message)
    }
}

# ---------- event logs ----------
function Get-HcTargetTz {if($script:Hc -and $script:Hc.PSObject.Properties['TargetTz'] -and $script:Hc.TargetTz){$script:Hc.TargetTz}else{[TimeZoneInfo]::Local}}
function ConvertTo-HcXPathTime {param([datetime]$T) ([TimeZoneInfo]::ConvertTimeToUtc([datetime]::SpecifyKind($T,'Unspecified'),(Get-HcTargetTz))).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')}
function ConvertTo-HcTargetTime {param([datetime]$T) [TimeZoneInfo]::ConvertTimeFromUtc($T.ToUniversalTime(),(Get-HcTargetTz))}
function Test-HcOffline {[bool]($script:Hc -and $script:Hc.PSObject.Properties['EvtxDir'] -and $script:Hc.EvtxDir)}
function Read-HcEvents {
    param([string]$Log,[int[]]$Ids=@(),[string]$Provider='',[int]$Max=3000,[int]$MaxLevel=0,[hashtable]$DataEquals=$null)
    $sys=New-Object 'System.Collections.Generic.List[string]'
    if($Provider){$sys.Add("Provider[@Name='"+$Provider+"']")}
    if($Ids.Count){$sys.Add('('+((@($Ids | ForEach-Object {'EventID='+$_})) -join ' or ')+')')}
    if($MaxLevel -gt 0){$sys.Add('('+((@(1..$MaxLevel | ForEach-Object {'Level='+$_})) -join ' or ')+')')}
    $sys.Add("TimeCreated[@SystemTime>='"+(ConvertTo-HcXPathTime $script:Hc.Start)+"' and @SystemTime<'"+(ConvertTo-HcXPathTime $script:Hc.End)+"']")
    $xp='*[System['+($sys.ToArray() -join ' and ')+']]'
    if($DataEquals){foreach($k in $DataEquals.Keys){$xp+=" and *[EventData[Data[@Name='"+$k+"']='"+$DataEquals[$k]+"']]"}}
    try{
        if(Test-HcOffline){
            $file=Join-Path $script:Hc.EvtxDir (($Log -replace '/','%4')+'.evtx')
            if(-not (Test-Path -LiteralPath $file)){throw ('There is not an event log file for '+$Log+' in the copied logs')}
            $ev=@(Get-WinEvent -Path $file -FilterXPath $xp -MaxEvents $Max -ErrorAction Stop)
        }else{$ev=@(Get-WinEvent -LogName $Log -FilterXPath $xp -MaxEvents $Max -ErrorAction Stop)}
    }
    catch{
        if($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound'){return @()}
        throw
    }
    if($ev.Count -ge $Max){Write-HcLog ('Limit of '+$Max+' reached for '+$Log+' '+($Ids -join ',')+' - newest kept')}
    $rows=New-Object 'System.Collections.Generic.List[object]'
    foreach($e in $ev){
        $d=[ordered]@{}
        try{
            [xml]$x=$e.ToXml();$i=0
            foreach($n in @($x.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']"))){
                $nm=$n.GetAttribute('Name');if(-not $nm){$nm='Data'+$i};$d[$nm]=[string]$n.InnerText;$i++
            }
            foreach($n in @($x.SelectNodes("//*[local-name()='UserData']//*[not(*)]"))){if(-not $d.Contains($n.LocalName)){$d[$n.LocalName]=[string]$n.InnerText}}
        }catch{}
        $msg='';try{$msg=[string]$e.Message}catch{}
        if($msg){$msg=($msg -split "`r?`n")[0];if($msg.Length -gt 300){$msg=$msg.Substring(0,300)}}
        $rows.Add([pscustomobject]@{Time=(ConvertTo-HcTargetTime $e.TimeCreated);Id=$e.Id;Provider=[string]$e.ProviderName;Level=[int]$e.Level;Log=$Log;Record=$e.RecordId;Message=$msg;Data=[pscustomobject]$d})
    }
    return $rows.ToArray()
}
function Get-HcEventSpecs {
    # Area, Kind (rules key), Log, Provider, Ids, Severity on the timeline, plain label.
    $s=@(
        ,@('Performance','Boot','Microsoft-Windows-Diagnostics-Performance/Operational','',@(100),'Info','Windows start-up timed')
        ,@('Performance','BootSlowItem','Microsoft-Windows-Diagnostics-Performance/Operational','',@(101,102,103,104,105,106,107,108,109,110),'Warning','Something slowed down start-up')
        ,@('Performance','Shutdown','Microsoft-Windows-Diagnostics-Performance/Operational','',@(200),'Info','Windows shut-down timed')
        ,@('Performance','ShutdownSlowItem','Microsoft-Windows-Diagnostics-Performance/Operational','',@(201,202,203,204,205,206,207,208,209,210,211,212,213,214),'Warning','Something slowed down shut-down')
        ,@('Performance','BlueScreen','System','Microsoft-Windows-WER-SystemErrorReporting',@(1001),'Critical','Blue screen (Windows crashed)')
        ,@('Performance','UnexpectedRestart','System','Microsoft-Windows-Kernel-Power',@(41),'Problem','Restarted without shutting down cleanly')
        ,@('Performance','UnexpectedShutdown','System','EventLog',@(6008),'Problem','Previous shut-down was unexpected')
        ,@('Performance','Startup','System','EventLog',@(6005),'Info','Windows started')
        ,@('Performance','PlannedRestart','System','User32',@(1074),'Info','Restart or shut-down requested')
        ,@('Performance','Sleep','System','Microsoft-Windows-Kernel-Power',@(42),'Info','Went to sleep')
        ,@('Performance','Wake','System','Microsoft-Windows-Power-Troubleshooter',@(1),'Info','Woke from sleep')
        ,@('Performance','AppCrash','Application','Application Error',@(1000),'Problem','Program crashed')
        ,@('Performance','AppCrash','Application','.NET Runtime',@(1026),'Problem','Program crashed (.NET)')
        ,@('Performance','AppHang','Application','Application Hang',@(1002),'Warning','Program stopped responding')
        ,@('Performance','LowMemory','System','Microsoft-Windows-Resource-Exhaustion-Detector',@(2004),'Problem','Windows ran low on memory')
        ,@('Performance','ServiceCrash','System','Service Control Manager',@(7031,7034),'Warning','Background service stopped unexpectedly')
        ,@('Performance','ServiceFail','System','Service Control Manager',@(7000,7009,7011,7023),'Warning','Background service failed to start or respond')
        ,@('Hardware','DiskError','System','disk',@(7,11,51,153),'Problem','Disk read/write error')
        ,@('Hardware','DiskReset','System','storahci',@(129),'Warning','Disk controller reset')
        ,@('Hardware','DiskReset','System','stornvme',@(11,129),'Warning','NVMe disk error or reset')
        ,@('Hardware','FileSystem','System','Ntfs',@(55,98,130,140),'Warning','File system problem found')
        ,@('Hardware','Whea','System','Microsoft-Windows-WHEA-Logger',@(1,17,18,19,20,46,47),'Problem','Hardware error reported by the processor or chipset')
        ,@('Hardware','Thermal','System','Microsoft-Windows-Kernel-Processor-Power',@(37),'Warning','Processor slowed by firmware (heat or power limit)')
        ,@('Hardware','DisplayReset','System','Display',@(4101),'Warning','Display driver stopped responding and recovered')
        ,@('Hardware','DriverLoad','System','Microsoft-Windows-Kernel-PnP',@(219),'Warning','A device driver failed to load')
        ,@('Hardware','MemoryTest','System','Microsoft-Windows-MemoryDiagnostics-Results',@(1101,1102),'Info','Windows Memory Diagnostic result')
        ,@('Network','WifiConnect','Microsoft-Windows-WLAN-AutoConfig/Operational','',@(8001),'Info','Wi-Fi connected')
        ,@('Network','WifiFail','Microsoft-Windows-WLAN-AutoConfig/Operational','',@(8002),'Warning','Wi-Fi connection failed')
        ,@('Network','WifiDrop','Microsoft-Windows-WLAN-AutoConfig/Operational','',@(8003),'Warning','Wi-Fi disconnected')
        ,@('Network','DnsTimeout','System','Microsoft-Windows-DNS-Client',@(1014),'Warning','Name lookup (DNS) timed out')
        ,@('Network','Dhcp','System','Microsoft-Windows-Dhcp-Client',@(1001,1002,1003,1005),'Warning','Could not get or renew a network address (DHCP)')
        ,@('Network','IpConflict','System','Tcpip',@(4199),'Problem','Another device is using this computer''s IP address')
        ,@('Network','TimeSync','System','Microsoft-Windows-Time-Service',@(36,47,129,134),'Warning','Clock could not synchronize')
        ,@('Network','GroupPolicy','System','Microsoft-Windows-GroupPolicy',@(1053,1054,1055,1058,1096,1125,1129),'Problem','Group Policy could not be applied')
        ,@('Network','Vpn','Application','RasClient',@(20225,20226,20227),'Info','VPN connection event')
        ,@('Network','PrintError','Microsoft-Windows-PrintService/Admin','',@(),'Warning','Printing error')
        ,@('Network','EntraError','Microsoft-Windows-AAD/Operational','',@(1098,1097,1104),'Warning','Microsoft 365 / Entra ID sign-in token error')
        ,@('Security','FailedSignIn','Security','Microsoft-Windows-Security-Auditing',@(4625),'Warning','Failed sign-in')
        ,@('Security','Lockout','Security','Microsoft-Windows-Security-Auditing',@(4740),'Problem','Account locked out')
        ,@('Security','AccountChange','Security','Microsoft-Windows-Security-Auditing',@(4720,4722,4724,4726,4738),'Warning','User account created, enabled, reset, deleted or changed')
        ,@('Security','GroupChange','Security','Microsoft-Windows-Security-Auditing',@(4728,4732,4756),'Problem','Account added to a security group')
        ,@('Security','LogCleared','Security','Microsoft-Windows-Eventlog',@(1102),'Critical','Security log was cleared')
        ,@('Security','LogCleared','System','Microsoft-Windows-Eventlog',@(104),'Critical','A Windows log was cleared')
        ,@('Security','AuditChange','Security','Microsoft-Windows-Security-Auditing',@(4719),'Problem','Audit policy changed')
        ,@('Security','NewService','System','Service Control Manager',@(7045),'Warning','New service installed')
        ,@('Security','NewTask','Microsoft-Windows-TaskScheduler/Operational','',@(106),'Info','Scheduled task created')
        ,@('Security','RemoteSignIn','Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational','',@(1149),'Info','Remote Desktop sign-in')
        ,@('Security','Malware','Microsoft-Windows-Windows Defender/Operational','',@(1006,1116),'Critical','Malware or unwanted program detected')
        ,@('Security','MalwareAction','Microsoft-Windows-Windows Defender/Operational','',@(1007,1008,1117,1118,1119),'Problem','Antivirus action on a detection')
        ,@('Security','AvOff','Microsoft-Windows-Windows Defender/Operational','',@(5001,5010,5012),'Critical','Antivirus protection turned off')
        ,@('Security','AvConfig','Microsoft-Windows-Windows Defender/Operational','',@(5007),'Warning','Antivirus settings changed')
        ,@('Security','AvUpdateFail','Microsoft-Windows-Windows Defender/Operational','',@(2001,2003,2006),'Problem','Antivirus update failed')
        ,@('Security','FirewallChange','Microsoft-Windows-Windows Firewall With Advanced Security/Firewall','',@(2003,2004,2005,2006,2097,2099,2052,2053),'Info','Firewall setting or rule changed')
        ,@('Security','CodeIntegrity','Microsoft-Windows-CodeIntegrity/Operational','',@(3033,3063,3077),'Warning','Windows blocked a driver or program file that was not properly signed')
        ,@('Updates','UpdateInstalled','Microsoft-Windows-WindowsUpdateClient/Operational','',@(19),'Info','Update installed')
        ,@('Updates','UpdateFailed','Microsoft-Windows-WindowsUpdateClient/Operational','',@(20,31),'Problem','Update failed')
        ,@('Updates','SoftwareInstalled','Application','MsiInstaller',@(11707,1033),'Info','Software installed')
        ,@('Updates','SoftwareRemoved','Application','MsiInstaller',@(11724,1034),'Info','Software removed')
        ,@('Updates','SoftwareFailed','Application','MsiInstaller',@(11708),'Warning','Software install failed')
    )
    foreach($r in $s){[pscustomobject]@{Area=$r[0];Kind=$r[1];Log=$r[2];Provider=$r[3];Ids=[int[]]$r[4];Severity=$r[5];Label=$r[6]}}
}
function Get-HcEventDetail {
    # A short plain-English detail line for the timeline.
    param($Spec,$E)
    $d=$E.Data
    $g={param([string]$n) $v=Get-HcProp $d $n '';[string]$v}
    switch($Spec.Kind){
        'Boot'          {$ms=0.0;[void][double]::TryParse((& $g 'BootTime'),[ref]$ms);return ('Start-up took {0:0} seconds (to desktop {1:0} s, then {2:0} s more until idle)' -f ($ms/1000),([double](& $g 'MainPathBootTime')/1000),([double](& $g 'BootPostBootTime')/1000))}
        'Shutdown'      {$ms=0.0;[void][double]::TryParse((& $g 'ShutdownTime'),[ref]$ms);return ('Shut-down took {0:0} seconds' -f ($ms/1000))}
        {$_ -in 'BootSlowItem','ShutdownSlowItem'} {$n=& $g 'FriendlyName';if(-not $n){$n=& $g 'Name'};$t=& $g 'DegradationTime';if(-not $t){$t=& $g 'TotalTime'};return ($n+' added '+([math]::Round([double]('0'+$t)/1000,1))+' s')}
        'BlueScreen'    {$p=& $g 'param1';if(-not $p){$p=& $g 'Data0'};return ('Stop code '+$p)}
        'UnexpectedRestart' {$c=& $g 'BugcheckCode';if($c -and $c -ne '0'){return ('Bug check code '+('0x{0:X}' -f [int64]$c))};return 'Power was cut, the computer froze, or it was held off with the power button'}
        'AppCrash'      {$a=& $g 'Data0';$m=& $g 'Data3';if($a){return ($a+$(if($m){' (failing part: '+$m+')'}else{''}))}}
        'AppHang'       {$a=& $g 'Data0';if($a){return $a}}
        {$_ -in 'ServiceCrash','ServiceFail'} {$n=& $g 'param1';if($n){return $n}}
        'FailedSignIn'  {return ('Account '+(& $g 'TargetUserName')+', sign-in type '+(& $g 'LogonType')+$(if((& $g 'IpAddress') -and (& $g 'IpAddress') -ne '-'){', from '+(& $g 'IpAddress')}else{''}))}
        'Lockout'       {return ('Account '+(& $g 'TargetUserName')+' locked; caller '+(& $g 'TargetDomainName'))}
        'GroupChange'   {return ((& $g 'MemberName')+' added to '+(& $g 'TargetUserName')+' by '+(& $g 'SubjectUserName'))}
        'AccountChange' {return ('Account '+(& $g 'TargetUserName')+' (event '+$E.Id+') by '+(& $g 'SubjectUserName'))}
        'NewService'    {return ((& $g 'ServiceName')+' -> '+(& $g 'ImagePath'))}
        'NewTask'       {return (& $g 'TaskName')}
        'RemoteSignIn'  {return ((& $g 'Param1')+' from '+(& $g 'Param3'))}
        {$_ -in 'Malware','MalwareAction'} {$t=& $g 'Threat Name';$p=& $g 'Path';$a=& $g 'Action Name';return (($t+' '+$a+' '+$p).Trim())}
        {$_ -in 'UpdateInstalled','UpdateFailed'} {$u=& $g 'updateTitle';if($u){return $u}}
        'WifiConnect'   {return ('Network '+(& $g 'SSID'))}
        'WifiDrop'      {return ('Network '+(& $g 'SSID')+', reason '+(& $g 'Reason'))}
        'DnsTimeout'    {$q=& $g 'QueryName';if($q){return ('Looking up '+$q)}}
    }
    return $E.Message
}
function Get-HcAllEvents {
    param([string[]]$Areas)
    $specs=@(Get-HcEventSpecs | Where-Object {$Areas -contains $_.Area -or ($_.Area -eq 'Hardware' -and $Areas -contains 'Hardware') -or ($_.Area -eq 'Network' -and $Areas -contains 'Hardware')})
    $i=0
    foreach($sp in $specs){
        $i++
        $label=$sp.Log+$(if($sp.Provider){' / '+$sp.Provider}else{''})+$(if($sp.Ids.Count){' '+($sp.Ids -join ',')}else{' (all errors)'})
        try{
            $lvl=0;if($sp.Kind -eq 'PrintError'){$lvl=3}
            $max=3000;if($sp.Kind -in 'FailedSignIn','WifiConnect','Sleep','Wake'){$max=10000}
            $rows=@(Read-HcEvents -Log $sp.Log -Ids $sp.Ids -Provider $sp.Provider -Max $max -MaxLevel $lvl)
            foreach($r in $rows){
                $det='';try{$det=[string](Get-HcEventDetail $sp $r)}catch{$det=$r.Message}
                $script:Hc.Events.Add([pscustomobject]@{Time=$r.Time;Area=$sp.Area;Kind=$sp.Kind;Severity=$sp.Severity;What=$sp.Label;Detail=$det;Source=($sp.Log+' #'+$r.Id);Record=$r.Record;Data=$r.Data})
            }
            Add-HcCoverage $sp.Area ('Event log: '+$label) 'Collected' $rows.Count
        }catch{
            $m=$_.Exception.Message
            $st=if($m -match 'There is not an event log|could not be found|not found'){'Log not present on this computer'}else{'Not available'}
            Add-HcCoverage $sp.Area ('Event log: '+$label) $st 0 $m
        }
        if($i % 6 -eq 0){Set-HcProgress (8+30*$i/[double]$specs.Count) ('Reading Windows event logs ('+$i+' of '+$specs.Count+')')}
    }
}

# ---------- Performance & reliability ----------
function Get-HcPerformance {
    $A='Performance'
    Invoke-HcStep $A 'Operating system and uptime' {
        $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $up=(Get-Date)-$os.LastBootUpTime
        Add-HcCheck $A 'Last restart' (Format-HcTime $os.LastBootUpTime) $(if($up.TotalDays -gt 14){'Warning'}else{'Good'}) ('Up for {0:0.0} days' -f $up.TotalDays) 'Uptime'
        $script:Hc.Facts['UptimeDays']=[math]::Round($up.TotalDays,1)
        $script:Hc.Facts['RamGB']=[math]::Round($os.TotalVisibleMemorySize/1MB,1)
        $script:Hc.Facts['RamFreePct']=[math]::Round(100*$os.FreePhysicalMemory/[double]$os.TotalVisibleMemorySize,0)
        $script:Hc.Facts['CommitPct']=[math]::Round(100*(1-$os.FreeVirtualMemory/[double]$os.TotalVirtualMemorySize),0)
        Add-HcCheck $A 'Memory installed' ($script:Hc.Facts['RamGB'].ToString()+' GB') $(if($script:Hc.Facts['RamGB'] -lt 7.5){'Warning'}else{'Good'}) ('Free now: '+$script:Hc.Facts['RamFreePct']+'%') 'RamGB'
        1
    }
    Invoke-HcStep $A 'Live load sample (10 seconds)' {
        $rows=New-Object 'System.Collections.Generic.List[object]'
        for($k=0;$k -lt 10;$k++){
            $cpu=(Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -ErrorAction Stop).PercentProcessorTime
            $mem=Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory -ErrorAction Stop
            $dsk=Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter "Name='_Total'" -ErrorAction SilentlyContinue
            $rows.Add([pscustomobject]@{Time=(Get-Date);CpuPct=[double]$cpu;AvailableMB=[double]$mem.AvailableMBytes;CommittedPct=[double]$mem.PercentCommittedBytesInUse;PagesPerSec=[double]$mem.PagesPersec;DiskBusyPct=$(if($dsk){100-[double]$dsk.PercentIdleTime}else{$null});DiskQueue=$(if($dsk){[double]$dsk.AvgDiskQueueLength}else{$null})})
            Start-Sleep -Milliseconds 900
        }
        foreach($r in $rows){Add-HcRow 'perf-samples' $r}
        $cpuAvg=($rows | Measure-Object CpuPct -Average).Average
        $busy=@($rows | Where-Object {$null -ne $_.DiskBusyPct});$dAvg=if($busy.Count){($busy | Measure-Object DiskBusyPct -Average).Average}else{$null}
        $script:Hc.Facts['CpuAvgPct']=[math]::Round($cpuAvg,0)
        $script:Hc.Facts['DiskBusyPct']=$(if($null -ne $dAvg){[math]::Round($dAvg,0)}else{$null})
        $script:Hc.Facts['CommitPct']=[math]::Round((($rows | Measure-Object CommittedPct -Average).Average),0)
        Add-HcCheck $A 'Processor load now (10 s average)' ([string]$script:Hc.Facts['CpuAvgPct']+'%') $(if($cpuAvg -gt 80){'Problem'}elseif($cpuAvg -gt 50){'Warning'}else{'Good'}) 'A snapshot only; see the busiest programs list' 'CpuNow'
        if($null -ne $dAvg){Add-HcCheck $A 'Disk busy now (10 s average)' ([string]$script:Hc.Facts['DiskBusyPct']+'%') $(if($dAvg -gt 80){'Problem'}elseif($dAvg -gt 50){'Warning'}else{'Good'}) '' 'DiskNow'}
        Add-HcCheck $A 'Memory in use (committed)' ([string]$script:Hc.Facts['CommitPct']+'%') $(if($script:Hc.Facts['CommitPct'] -gt 90){'Problem'}elseif($script:Hc.Facts['CommitPct'] -gt 80){'Warning'}else{'Good'}) '' 'CommitNow'
        $rows.Count
    }
    Invoke-HcStep $A 'Busiest programs now' {
        $procs=@(Get-Process -ErrorAction Stop)
        $byMem=@($procs | Sort-Object WorkingSet64 -Descending | Select-Object -First 15)
        $byCpu=@($procs | Where-Object {$null -ne $_.CPU} | Sort-Object CPU -Descending | Select-Object -First 15)
        foreach($p in $byMem){Add-HcRow 'top-memory' ([pscustomobject]@{Program=$p.ProcessName;Id=$p.Id;MemoryMB=[math]::Round($p.WorkingSet64/1MB,0);CpuSeconds=[math]::Round([double]$p.CPU,0)})}
        foreach($p in $byCpu){$st='';try{$st=Format-HcTime $p.StartTime}catch{};Add-HcRow 'top-cpu' ([pscustomobject]@{Program=$p.ProcessName;Id=$p.Id;CpuSeconds=[math]::Round([double]$p.CPU,0);Started=$st;MemoryMB=[math]::Round($p.WorkingSet64/1MB,0)})}
        Add-HcCheck $A 'Programs running' $procs.Count 'Info' '' 'ProcCount'
        $procs.Count
    }
    Invoke-HcStep $A 'Start-up programs' {
        $items=@(Get-CimInstance Win32_StartupCommand -ErrorAction Stop)
        foreach($s in $items){Add-HcRow 'startup-programs' ([pscustomobject]@{Name=$s.Name;Command=$s.Command;Location=$s.Location;User=$s.User})}
        $script:Hc.Facts['StartupCount']=$items.Count
        Add-HcCheck $A 'Programs that start with Windows' $items.Count $(if($items.Count -gt 20){'Warning'}else{'Good'}) 'Run keys and Startup folders' 'StartupCount'
        $items.Count
    }
    Invoke-HcStep $A 'Stability index (Reliability Monitor)' {
        $since=[Management.ManagementDateTimeConverter]::ToDmtfDateTime($script:Hc.Start)
        $m=@(Get-CimInstance Win32_ReliabilityStabilityMetrics -Filter ("TimeGenerated >= '"+$since+"'") -ErrorAction Stop | Sort-Object TimeGenerated)
        foreach($r in $m){Add-HcRow 'stability-index' ([pscustomobject]@{Time=$r.TimeGenerated;Index=[math]::Round([double]$r.SystemStabilityIndex,2)})}
        if($m.Count){$last=[double]$m[-1].SystemStabilityIndex;$script:Hc.Facts['StabilityIndex']=[math]::Round($last,1);Add-HcCheck $A 'Reliability Monitor stability index (1-10)' ([math]::Round($last,1)) $(if($last -lt 3){'Problem'}elseif($last -lt 6){'Warning'}else{'Good'}) ('Lowest in period: '+[math]::Round((($m | Measure-Object SystemStabilityIndex -Minimum).Minimum),1)) 'Stability'}
        else{Add-HcCheck $A 'Reliability Monitor stability index' 'Not recorded' 'Unknown' 'The Reliability Monitor task (RacTask) may be turned off' 'Stability'}
        $m.Count
    }
    Invoke-HcStep $A 'Page file' {
        $pf=@(Get-CimInstance Win32_PageFileUsage -ErrorAction Stop)
        foreach($p in $pf){Add-HcRow 'page-file' ([pscustomobject]@{File=$p.Name;SizeMB=$p.AllocatedBaseSize;InUseMB=$p.CurrentUsage;PeakMB=$p.PeakUsage})}
        if(-not $pf.Count){Add-HcCheck $A 'Page file' 'None' 'Warning' 'Without a page file, programs can fail when memory runs short' 'PageFile'}
        $pf.Count
    }
}

# ---------- Security health ----------
function Get-HcRegValue {param([string]$Path,[string]$Name) try{$v=Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop;return $v.$Name}catch{return $null}}
function Test-HcRegValueName {param([string]$Path,[string]$Name) try{return (@((Get-Item -LiteralPath $Path -ErrorAction Stop).GetValueNames()) -contains $Name)}catch{return $false}}
function Get-HcSecurity {
    $A='Security'
    Invoke-HcStep $A 'Security software (Windows Security Center)' {
        # 7.2: antivirus, anti-spyware and firewall products Windows has registered, plus installed security
        # software that is not registered; each program's signature; then what changed during the period.
        $inv=Get-TcSecurityProducts
        $passive=$false;try{$passive=([string](Get-MpComputerStatus -ErrorAction Stop).AMRunningMode -match 'Passive')}catch{}
        foreach($p in @($inv.Products)){
            Add-HcRow 'security-products' $p
            if($p.Type -eq 'Antivirus'){
                Add-HcRow 'antivirus-products' ([pscustomobject]@{Product=$p.Name;On=$p.On;UpToDate=$p.UpToDate;State=$p.State;Path=$p.Program})
                if($p.On){$script:Hc.Facts['AvOnCount']=1+[int](Get-HcProp ([pscustomobject]$script:Hc.Facts) 'AvOnCount' 0)}
                Add-HcCheck $A ('Antivirus: '+$p.Name) $p.Mode $(if($p.On -and $p.UpToDate){'Good'}elseif($p.On){'Warning'}else{'Info'}) $(if($p.On -and -not $p.UpToDate){'Definitions out of date'}else{''}) ('Av:'+$p.Name)
            }elseif($p.Type -eq 'Anti-spyware'){
                Add-HcCheck $A ('Anti-spyware: '+$p.Name) $p.Mode $(if($p.On){'Good'}else{'Info'}) '' ('As:'+$p.Name)
            }elseif($p.Type -eq 'Firewall'){
                Add-HcCheck $A ('Firewall product: '+$p.Name) $p.Mode $(if($p.On){'Good'}else{'Info'}) '' ('Fw3:'+$p.Name)
            }
        }
        foreach($c in @(Get-TcSecurityAssessment $inv $passive)){
            if($c.Key -like 'Av:*'){continue}
            Add-HcCheck $A $c.Title $c.Value $c.Status $c.Detail $c.Key
        }
        $h=Get-TcSecurityHistory $script:Hc.Start $script:Hc.End
        foreach($r in @($h.Rows)){
            Add-HcRow 'security-history' $r
            $script:Hc.Events.Add([pscustomobject]@{Time=[datetime]$r.TimeLocal;Area='Security';Kind=('Sec'+$r.Kind);Severity=$(if($r.Kind -eq 'Off'){'Warning'}else{'Info'});What=($r.Product+' '+$r.Change);Detail=$r.Detail;Source=$r.Source;Record='';Data=$null})
        }
        foreach($g in @($h.Gaps)){Add-HcCoverage $A 'Security software history' 'Partial' 0 $g}
        $off=@(Get-TcSecHistoryNotes $h.Rows)
        Add-HcCheck $A 'Security software switched off, paused or changed (period)' $off.Count $(if($off.Count){'Warning'}else{'Good'}) $(if($off.Count){'Last: '+$off[-1].TimeLocal+' '+$off[-1].Product+' '+$off[-1].Change}else{''}) 'SecOffHist'
        @($inv.Products).Count
    }
    Invoke-HcStep $A 'Microsoft Defender status and settings' {
        $s=Get-MpComputerStatus -ErrorAction Stop
        $mode=[string](Get-HcProp $s 'AMRunningMode' '')
        $script:Hc.Facts['DefenderMode']=$mode
        Add-HcCheck $A 'Defender running mode' $mode $(if($mode -match 'Normal|EDR'){'Good'}else{'Info'}) $(if($mode -match 'Passive'){'Another antivirus is the main protection'}else{''}) 'DefMode'
        $active=($mode -match 'Normal|EDR Block')
        Add-HcCheck $A 'Defender real-time protection' $(if($s.RealTimeProtectionEnabled){'On'}else{'Off'}) $(if($s.RealTimeProtectionEnabled){'Good'}elseif($active){'Problem'}else{'Info'}) '' 'DefRtp'
        Add-HcCheck $A 'Defender tamper protection' $(if(Get-HcProp $s 'IsTamperProtected' $false){'On'}else{'Off'}) $(if(Get-HcProp $s 'IsTamperProtected' $false){'Good'}elseif($active){'Warning'}else{'Info'}) 'Stops malware and users from switching protection off' 'DefTamper'
        $age=[int](Get-HcProp $s 'AntivirusSignatureAge' 0);$script:Hc.Facts['DefSigAgeDays']=$age
        Add-HcCheck $A 'Defender definitions age' ([string]$age+' days') $(if(-not $active){'Info'}elseif($age -gt 7){'Problem'}elseif($age -gt 2){'Warning'}else{'Good'}) ('Version '+$s.AntivirusSignatureVersion) 'DefSigAge'
        $qs=Get-HcProp $s 'QuickScanEndTime' $null
        Add-HcCheck $A 'Last Defender quick scan' $(if($qs){Format-HcTime $qs}else{'Never'}) $(if(-not $active){'Info'}elseif(-not $qs -or ((Get-Date)-[datetime]$qs).TotalDays -gt 14){'Warning'}else{'Good'}) '' 'DefScan'
        try{
            $p=Get-MpPreference -ErrorAction Stop
            $ex=@();foreach($kind in @('ExclusionPath','ExclusionProcess','ExclusionExtension','ExclusionIpAddress')){foreach($v in @(Get-HcProp $p $kind @())){if($v -and $v -notmatch 'N/A: Must be an administrator'){$ex+=[pscustomobject]@{Type=$kind.Replace('Exclusion','');Value=[string]$v}}}}
            foreach($e in $ex){Add-HcRow 'defender-exclusions' $e}
            $script:Hc.Facts['DefExclusions']=$ex.Count
            $risky=@($ex | Where-Object {$_.Value -match '^[A-Za-z]:\\?$|\\Users\\?$|\\Temp|\\Downloads|\\AppData\\?$|^\*?\.?(exe|dll|ps1|bat|cmd|vbs|js)$|powershell|cmd\.exe|rundll32|mshta'})
            $script:Hc.Facts['DefExclusionsRisky']=$risky.Count
            Add-HcCheck $A 'Defender exclusions (items not scanned)' $ex.Count $(if($risky.Count){'Problem'}elseif($ex.Count){'Warning'}else{'Good'}) $(if($risky.Count){'Includes broad or risky exclusions: '+(@($risky | ForEach-Object {$_.Value}) -join '; ')}else{''}) 'DefExcl'
            $asr=@(Get-HcProp $p 'AttackSurfaceReductionRules_Ids' @()).Count
            Add-HcCheck $A 'Attack surface reduction rules' $asr $(if($asr -gt 0){'Good'}else{'Info'}) 'Optional hardening (Defender for Business / Intune)' 'Asr'
            Add-HcCheck $A 'Potentially unwanted app blocking' $(if([int](Get-HcProp $p 'PUAProtection' 0) -eq 1){'On'}else{'Off'}) $(if([int](Get-HcProp $p 'PUAProtection' 0) -eq 1){'Good'}else{'Warning'}) '' 'Pua'
        }catch{Add-HcCoverage $A 'Defender preferences' 'Not available' 0 $_.Exception.Message}
        1
    }
    Invoke-HcStep $A 'Firewall' {
        $n=0
        foreach($fp in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)){
            $on=[string]$fp.Enabled -eq 'True'
            Add-HcCheck $A ('Firewall: '+$fp.Name+' networks') $(if($on){'On'}else{'Off'}) $(if($on){'Good'}else{'Problem'}) ('Inbound default: '+$fp.DefaultInboundAction+'; logging blocked: '+$fp.LogBlocked) ('Fw:'+$fp.Name)
            $n++
        }
        $n
    }
    Invoke-HcStep $A 'Drive encryption (BitLocker)' {
        $cs=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop;$mobile=([int]$cs.PCSystemType -eq 2)
        $script:Hc.Facts['IsLaptop']=$mobile
        $vols=@()
        try{$vols=@(Get-BitLockerVolume -ErrorAction Stop)}catch{
            $vols=@(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction Stop | ForEach-Object {[pscustomobject]@{MountPoint=$_.DriveLetter;VolumeType=$(if($_.DriveLetter -eq $env:SystemDrive){'OperatingSystem'}else{'Data'});ProtectionStatus=$(if($_.ProtectionStatus -eq 1){'On'}else{'Off'});VolumeStatus='';EncryptionPercentage=$null;KeyProtector=@()}})
        }
        foreach($v in $vols){
            $types=@(@(Get-HcProp $v 'KeyProtector' @()) | ForEach-Object {[string](Get-HcProp $_ 'KeyProtectorType' '')}) -join ', '
            Add-HcRow 'bitlocker' ([pscustomobject]@{Drive=$v.MountPoint;Type=[string]$v.VolumeType;Protection=[string]$v.ProtectionStatus;Status=[string]$v.VolumeStatus;EncryptedPct=$v.EncryptionPercentage;Protectors=$types})
            $os=([string]$v.VolumeType -eq 'OperatingSystem' -or [string]$v.MountPoint -eq $env:SystemDrive)
            $on=([string]$v.ProtectionStatus -eq 'On')
            Add-HcCheck $A ('BitLocker '+$v.MountPoint) $(if($on){'Protected'}else{'Not protected'}) $(if($on){'Good'}elseif($os -and $mobile){'Problem'}elseif($os){'Warning'}else{'Info'}) ('Protectors: '+$(if($types){$types}else{'none'})+'. Recovery keys are not read.') ('Bl:'+$v.MountPoint)
        }
        $vols.Count
    }
    Invoke-HcStep $A 'Secure Boot and TPM' {
        $sb=$null;try{$sb=Confirm-SecureBootUEFI -ErrorAction Stop}catch{}
        Add-HcCheck $A 'Secure Boot' $(if($sb -eq $true){'On'}elseif($sb -eq $false){'Off'}else{'Not supported (legacy BIOS mode)'}) $(if($sb -eq $true){'Good'}else{'Warning'}) 'Stops boot-level malware' 'SecureBoot'
        try{$t=Get-Tpm -ErrorAction Stop;Add-HcCheck $A 'TPM security chip' $(if($t.TpmPresent -and $t.TpmReady){'Present and ready'}elseif($t.TpmPresent){'Present, not ready'}else{'Not found'}) $(if($t.TpmPresent -and $t.TpmReady){'Good'}else{'Warning'}) '' 'Tpm'}catch{Add-HcCheck $A 'TPM security chip' 'Could not be read' 'Unknown' $_.Exception.Message 'Tpm'}
        try{$dg=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop;$cg=(@($dg.SecurityServicesRunning) -contains 1);Add-HcCheck $A 'Credential Guard' $(if($cg){'Running'}else{'Not running'}) $(if($cg){'Good'}else{'Info'}) 'Protects saved sign-in secrets in memory' 'CredGuard'}catch{}
        2
    }
    Invoke-HcStep $A 'Windows hardening settings' {
        $sys='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        $lua=Get-HcRegValue $sys 'EnableLUA';$cpb=Get-HcRegValue $sys 'ConsentPromptBehaviorAdmin'
        Add-HcCheck $A 'User Account Control' $(if($lua -eq 0){'Off'}else{'On'}) $(if($lua -eq 0){'Problem'}elseif($cpb -eq 0){'Warning'}else{'Good'}) $(if($cpb -eq 0){'Administrators are never asked before changes'}else{''}) 'Uac'
        $ts='HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server';$deny=Get-HcRegValue $ts 'fDenyTSConnections';$nla=Get-HcRegValue ($ts+'\WinStations\RDP-Tcp') 'UserAuthentication'
        $rdpOn=($deny -eq 0);$script:Hc.Facts['RdpOn']=$rdpOn
        Add-HcCheck $A 'Remote Desktop' $(if($rdpOn){'Allowed'}else{'Off'}) $(if($rdpOn -and $nla -ne 1){'Problem'}elseif($rdpOn){'Warning'}else{'Good'}) $(if($rdpOn -and $nla -ne 1){'Network Level Authentication is off'}elseif($rdpOn){'Make sure it is needed and only reachable through VPN'}else{''}) 'Rdp'
        $smb1=$null;try{$smb1=(Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol}catch{}
        $smb1c=Get-HcRegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start'
        $smbOn=($smb1 -eq $true -or ($null -ne $smb1c -and [int]$smb1c -ne 4))
        Add-HcCheck $A 'SMB version 1 (old file sharing)' $(if($smbOn){'Enabled'}else{'Disabled'}) $(if($smbOn){'Problem'}else{'Good'}) 'Used by WannaCry-type attacks' 'Smb1'
        try{$sig=(Get-SmbServerConfiguration -ErrorAction Stop).RequireSecuritySignature;Add-HcCheck $A 'SMB signing required' $(if($sig){'Yes'}else{'No'}) $(if($sig){'Good'}else{'Info'}) '' 'SmbSign'}catch{}
        $lsa='HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        $ppl=Get-HcRegValue $lsa 'RunAsPPL';Add-HcCheck $A 'LSA protection' $(if($ppl -ge 1){'On'}else{'Off'}) $(if($ppl -ge 1){'Good'}else{'Info'}) 'Makes password theft from memory harder' 'LsaPpl'
        $wd=Get-HcRegValue ($lsa+'\..\SecurityProviders\WDigest') 'UseLogonCredential'
        if($null -eq $wd){$wd=Get-HcRegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'}
        Add-HcCheck $A 'WDigest plain-text passwords in memory' $(if($wd -eq 1){'Enabled'}else{'Disabled'}) $(if($wd -eq 1){'Problem'}else{'Good'}) $(if($wd -eq 1){'Often switched on by attackers to harvest passwords'}else{''}) 'WDigest'
        $lm=Get-HcRegValue $lsa 'LmCompatibilityLevel';if($null -ne $lm){Add-HcCheck $A 'NTLM level' $lm $(if([int]$lm -lt 3){'Warning'}else{'Good'}) 'Below 3 allows old, weak sign-in protocols' 'LmLevel'}
        $wl='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        $auto=[string](Get-HcRegValue $wl 'AutoAdminLogon');$hasPw=Test-HcRegValueName $wl 'DefaultPassword'
        Add-HcCheck $A 'Automatic sign-in' $(if($auto -eq '1'){'On'+$(if($hasPw){' with a saved password'}else{''})}else{'Off'}) $(if($auto -eq '1' -and $hasPw){'Problem'}elseif($auto -eq '1'){'Warning'}else{'Good'}) $(if($hasPw){'The password is stored readable in the registry (it was not read)'}else{''}) 'AutoLogon'
        $sbl=Get-HcRegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
        Add-HcCheck $A 'PowerShell script logging' $(if($sbl -eq 1){'On'}else{'Off'}) $(if($sbl -eq 1){'Good'}else{'Info'}) 'Records the commands attackers run' 'PsLogging'
        $laps=(Test-Path 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS') -or ((Get-HcRegValue 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' 'AdmPwdEnabled') -eq 1)
        $script:Hc.Facts['Laps']=$laps
        Add-HcCheck $A 'LAPS (unique local admin password)' $(if($laps){'Configured'}else{'Not configured'}) $(if($laps){'Good'}else{'Info'}) '' 'Laps'
        $sm=Get-HcRegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled';$sp=Get-HcRegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen'
        Add-HcCheck $A 'SmartScreen for downloaded programs' $(if($sp -eq 0 -or $sm -eq 'Off'){'Off'}else{'On'}) $(if($sp -eq 0 -or $sm -eq 'Off'){'Warning'}else{'Good'}) '' 'SmartScreen'
        10
    }
    Invoke-HcStep $A 'Local accounts and administrators' {
        $users=@(Get-LocalUser -ErrorAction Stop)
        foreach($u in $users){
            $sid=[string]$u.SID
            Add-HcRow 'local-accounts' ([pscustomobject]@{Name=$u.Name;Enabled=$u.Enabled;BuiltIn=$(if($sid -match '-500$'){'Administrator'}elseif($sid -match '-501$'){'Guest'}elseif($sid -match '-50[34]$'){'System'}else{''});PasswordRequired=$u.PasswordRequired;PasswordExpires=(Format-HcTime $u.PasswordExpires);PasswordLastSet=(Format-HcTime $u.PasswordLastSet);LastSignIn=(Format-HcTime $u.LastLogon)})
            if($u.Enabled -and $sid -match '-500$'){Add-HcCheck $A 'Built-in Administrator account' 'Enabled' 'Warning' 'Commonly targeted; use named admin accounts instead' 'BuiltinAdmin'}
            if($u.Enabled -and $sid -match '-501$'){Add-HcCheck $A 'Guest account' 'Enabled' 'Problem' '' 'Guest'}
            if($u.Enabled -and -not $u.PasswordRequired){Add-HcCheck $A ('Account '+$u.Name) 'No password required' 'Problem' '' ('NoPw:'+$u.Name)}
        }
        $members=@()
        try{$members=@(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object {[pscustomobject]@{Name=[string]$_.Name;Type=[string]$_.ObjectClass;Source=[string]$_.PrincipalSource}})}
        catch{
            $g=([Security.Principal.SecurityIdentifier]'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
            $grp=[ADSI]('WinNT://./'+$g+',group')
            $members=@(@($grp.psbase.Invoke('Members')) | ForEach-Object {$ad=[ADSI]$_;[pscustomobject]@{Name=[string]$ad.Path.Replace('WinNT://','');Type=[string]$ad.SchemaClassName;Source='ADSI'}})
        }
        foreach($m in $members){Add-HcRow 'local-administrators' $m}
        $people=@($members | Where-Object {$_.Type -match 'User' -and $_.Name -notmatch '\\Administrator$|/Administrator$'})
        $script:Hc.Facts['AdminCount']=$people.Count
        Add-HcCheck $A 'People with administrator rights' $people.Count $(if($people.Count -gt 2){'Warning'}else{'Good'}) ((@($members | ForEach-Object {$_.Name}) -join '; ')) 'Admins'
        $users.Count
    }
    Invoke-HcStep $A 'Password and lock-out policy (net accounts)' {
        $r=Invoke-HcExe (Join-Path $env:SystemRoot 'System32\net.exe') @('accounts') 30
        $vals=@($r.Output -split "`r?`n" | Where-Object {$_ -match ':\s*\S'} | ForEach-Object {($_ -split ':',2)[1].Trim()})
        if($vals.Count -lt 8){throw 'Unexpected output from net accounts'}
        $minLen=0;[void][int]::TryParse($vals[3],[ref]$minLen)
        $thr=0;$thrText=$vals[5];if(-not [int]::TryParse($thrText,[ref]$thr)){$thr=0}
        $maxAge=$vals[2]
        Add-HcRow 'password-policy' ([pscustomobject]@{MinimumLength=$vals[3];MaximumAgeDays=$maxAge;History=$vals[4];LockoutThreshold=$thrText;LockoutMinutes=$vals[6];Role=$(if($vals.Count -gt 8){$vals[8]}else{''})})
        Add-HcCheck $A 'Minimum password length (local accounts)' $minLen $(if($minLen -lt 8){'Warning'}else{'Good'}) 'Domain and Microsoft 365 accounts follow their own policy' 'PwLen'
        Add-HcCheck $A 'Lock-out after failed passwords (local accounts)' $(if($thr -eq 0){'Never'}else{[string]$thr+' attempts'}) $(if($thr -eq 0){'Warning'}else{'Good'}) '' 'Lockout'
        1
    }
    Invoke-HcStep $A 'Audit policy' {
        $r=Invoke-HcExe (Join-Path $env:SystemRoot 'System32\auditpol.exe') @('/get','/category:*','/r') 30
        $rows=@($r.Output -split "`r?`n" | Where-Object {$_ -match '\{[0-9A-Fa-f-]{36}\}'} | ConvertFrom-Csv -Header 'Machine','Target','Subcategory','Guid','Setting','Exclusion')
        foreach($x in $rows){Add-HcRow 'audit-policy' ([pscustomobject]@{Subcategory=$x.Subcategory;Setting=$x.Setting;Guid=$x.Guid})}
        $logon=@($rows | Where-Object {$_.Guid -match '0CCE9215'});$proc=@($rows | Where-Object {$_.Guid -match '0CCE922B'})
        if($logon.Count){$off=($logon[0].Setting -match 'No Auditing|^$');Add-HcCheck $A 'Sign-in auditing' $logon[0].Setting $(if($off){'Problem'}else{'Good'}) 'Needed to see who signed in and failed attempts' 'AuditLogon'}
        if($proc.Count){$off=($proc[0].Setting -match 'No Auditing|^$');Add-HcCheck $A 'Program-start auditing' $proc[0].Setting $(if($off){'Info'}else{'Good'}) 'Records every program that runs (event 4688)' 'AuditProc'}
        $rows.Count
    }
    Invoke-HcStep $A 'Open network ports' {
        $names=@{};foreach($p in @(Get-Process -ErrorAction SilentlyContinue)){$names[[int]$p.Id]=$p.ProcessName}
        $l=@(Get-NetTCPConnection -State Listen -ErrorAction Stop)
        $risky=@{21='FTP';22='SSH';23='Telnet';3389='Remote Desktop';5900='VNC';5985='WinRM (PowerShell remoting)';5986='WinRM over HTTPS';1433='SQL Server';3306='MySQL';8080='Web server'}
        $seen=@{}
        foreach($c in $l){
            $k=[string]$c.LocalAddress+':'+$c.LocalPort;if($seen.ContainsKey($k)){continue};$seen[$k]=1
            $all=($c.LocalAddress -in @('0.0.0.0','::'))
            $why='';if($risky.ContainsKey([int]$c.LocalPort)){$why=$risky[[int]$c.LocalPort]}
            Add-HcRow 'listening-ports' ([pscustomobject]@{Address=$c.LocalAddress;Port=$c.LocalPort;Program=[string]$names[[int]$c.OwningProcess];AllNetworks=$all;Note=$why})
        }
        $hot=@(Get-HcProp ([pscustomobject]$script:Hc.Tables) 'listening-ports' @() | Where-Object {$_.Note -and $_.AllNetworks})
        Add-HcCheck $A 'Remote-access ports open to the network' $(if($hot.Count){(@($hot | ForEach-Object {[string]$_.Port+' '+$_.Note}) | Sort-Object -Unique) -join '; '}else{'None'}) $(if($hot.Count){'Warning'}else{'Good'}) 'Open ports are fine when expected; confirm each one' 'Ports'
        $seen.Count
    }
    Invoke-HcStep $A 'Shared folders' {
        $n=0
        foreach($s in @(Get-SmbShare -ErrorAction Stop | Where-Object {$_.Name -notmatch '^(ADMIN|IPC|print)\$$|^[A-Z]\$$'})){
            $acc=@(Get-SmbShareAccess -Name $s.Name -ErrorAction SilentlyContinue | ForEach-Object {$_.AccountName+' '+$_.AccessRight})
            $open=@($acc | Where-Object {$_ -match '^(Everyone|NT AUTHORITY\\Authenticated Users|BUILTIN\\Users) (Full|Change)'})
            Add-HcRow 'shared-folders' ([pscustomobject]@{Share=$s.Name;Path=$s.Path;Access=($acc -join '; ');OpenToEveryone=[bool]$open.Count})
            if($open.Count){Add-HcCheck $A ('Shared folder '+$s.Name) 'Everyone can change files' 'Warning' $s.Path ('Share:'+$s.Name)}
            $n++
        }
        $n
    }
    Invoke-HcStep $A 'Remote-access programs installed' {
        $pat='(?i)(?<![a-z0-9])(screenconnect|connectwise control|anydesk|teamviewer|splashtop|rustdesk|logmein|gotoassist|goto resolve|bomgar|beyondtrust|netsupport|supremo|ultraviewer|tightvnc|ultravnc|realvnc|meshagent|dwagent|atera|ninjarmm|ninjaone|remotepc|chrome remote desktop|parsec|zoho assist|n-able|take control|kaseya|datto rmm|syncro|level\.io|tactical rmm)'
        $n=0
        foreach($root in @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')){
            foreach($i in @(Get-ItemProperty $root -ErrorAction SilentlyContinue)){$dn=[string](Get-HcProp $i 'DisplayName' '');if($dn -match $pat){Add-HcRow 'remote-access-tools' ([pscustomobject]@{Program=$dn;Version=[string](Get-HcProp $i 'DisplayVersion' '');Source='Installed programs'});$n++}}
        }
        foreach($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)){if(([string]$s.Name+' '+$s.DisplayName+' '+$s.PathName) -match $pat){Add-HcRow 'remote-access-tools' ([pscustomobject]@{Program=$s.DisplayName;Version=$s.State;Source='Service: '+$s.PathName});$n++}}
        $script:Hc.Facts['RemoteTools']=$n
        Add-HcCheck $A 'Remote-access programs found' $n $(if($n){'Warning'}else{'Good'}) 'Each one should be approved and needed' 'RemoteTools'
        $n
    }
    Invoke-HcStep $A 'Scheduled tasks (not from Microsoft)' {
        $n=0
        foreach($t in @(Get-ScheduledTask -ErrorAction Stop | Where-Object {$_.TaskPath -notlike '\Microsoft\*'})){
            $act=@(@($t.Actions) | ForEach-Object {([string](Get-HcProp $_ 'Execute' '')+' '+[string](Get-HcProp $_ 'Arguments' '')).Trim()}) -join ' | '
            $sus=($act -match '(?i)powershell.*(-enc|-e |downloadstring|iex|hidden)|mshta|rundll32.*,|regsvr32.*/i:http|\\AppData\\|\\Temp\\|\\Users\\Public\\')
            Add-HcRow 'scheduled-tasks' ([pscustomobject]@{Task=($t.TaskPath+$t.TaskName);State=[string]$t.State;RunsAs=[string]$t.Principal.UserId;Action=$act;LooksUnusual=$sus})
            $n++
        }
        $odd=@(Get-HcProp ([pscustomobject]$script:Hc.Tables) 'scheduled-tasks' @() | Where-Object {$_.LooksUnusual})
        Add-HcCheck $A 'Scheduled tasks that look unusual' $odd.Count $(if($odd.Count){'Warning'}else{'Good'}) 'Encoded PowerShell, scripts in user or temp folders' 'OddTasks'
        $n
    }
    if(Test-HcOption 'Autoruns'){
    Invoke-HcStep $A 'Start-up entries with signatures (Sysinternals Autoruns)' {
        $t=Get-HcTool 'autorunsc64.exe';if(-not $t){throw 'autorunsc64.exe not available'}
        $out=Join-Path $script:Hc.Work 'autoruns.csv'
        $r=Invoke-HcExe $t @('-accepteula','-nobanner','-a','*','-c','-h','-s','-m','-o',$out) 600
        if(-not(Test-Path -LiteralPath $out)){throw ('autorunsc produced no file (exit '+$r.Code+')')}
        $raw=[IO.File]::ReadAllText($out);$rows=@($raw | ConvertFrom-Csv)
        $n=0
        foreach($x in $rows){
            $sig=[string](Get-HcProp $x 'Signer' '');$img=[string](Get-HcProp $x 'Image Path' '')
            if(-not $img){continue}
            $ok=($sig -match '^\(Verified\)')
            Add-HcRow 'autoruns-non-microsoft' ([pscustomobject]@{Entry=[string](Get-HcProp $x 'Entry' '');Location=[string](Get-HcProp $x 'Entry Location' '');Program=$img;Signer=$sig;Verified=$ok;Company=[string](Get-HcProp $x 'Company' '');SHA256=[string](Get-HcProp $x 'SHA-256' '')})
            $n++
        }
        $bad=@(Get-HcProp ([pscustomobject]$script:Hc.Tables) 'autoruns-non-microsoft' @() | Where-Object {-not $_.Verified})
        $script:Hc.Facts['UnsignedAutoruns']=$bad.Count
        Add-HcCheck $A 'Start-up items without a verified signature' $bad.Count $(if($bad.Count -gt 3){'Warning'}elseif($bad.Count){'Info'}else{'Good'}) 'Not proof of malware; check each one' 'UnsignedAutoruns'
        Remove-Item -LiteralPath $out -Force -ErrorAction SilentlyContinue
        $n
    }
    }else{Skip-HcStep $A 'Start-up entries with signatures (Sysinternals Autoruns)'}
    if(Test-HcOption 'AccessChk'){
    Invoke-HcStep $A 'Service permissions (Sysinternals AccessChk)' {
        $t=Get-HcTool 'accesschk64.exe';if(-not $t){throw 'accesschk64.exe not available'}
        $weak=New-Object 'System.Collections.Generic.List[object]'
        foreach($who in @('Everyone','Authenticated Users','Users')){
            $r=Invoke-HcExe $t @('-accepteula','-nobanner','-uwcqv',$who,'*') 180
            foreach($line in @($r.Output -split "`r?`n")){if($line -match '^RW\s+(\S.*)$'){$weak.Add([pscustomobject]@{Service=$Matches[1].Trim();Group=$who})}}
        }
        foreach($w in $weak){Add-HcRow 'weak-service-permissions' $w}
        Add-HcCheck $A 'Services ordinary users can reconfigure' $weak.Count $(if($weak.Count){'Problem'}else{'Good'}) 'A standard user could use these to become administrator' 'WeakServices'
        $weak.Count
    }
    }else{Skip-HcStep $A 'Service permissions (Sysinternals AccessChk)'}
    Invoke-HcStep $A 'Recently added root certificates' {
        $n=0
        foreach($c in @(Get-ChildItem Cert:\LocalMachine\Root -ErrorAction Stop)){
            if($c.NotBefore -ge $script:Hc.Start.AddDays(-30)){Add-HcRow 'new-root-certificates' ([pscustomobject]@{Subject=$c.Subject;Issued=(Format-HcTime $c.NotBefore);Expires=(Format-HcTime $c.NotAfter);Thumbprint=$c.Thumbprint});$n++}
        }
        Add-HcCheck $A 'Root certificates issued in or just before the period' $n $(if($n){'Warning'}else{'Good'}) 'A new root can let someone read encrypted web traffic' 'NewRoots'
        $n
    }
}

# ---------- Updates & software ----------
function Get-HcUpdates {
    param([bool]$OnlineSearch=$false)
    $A='Updates'
    Invoke-HcStep $A 'Windows version and support status' {
        $cv='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $disp=[string](Get-HcRegValue $cv 'DisplayVersion');if(-not $disp){$disp=[string](Get-HcRegValue $cv 'ReleaseId')}
        $ubr=Get-HcRegValue $cv 'UBR';$build=[string]$os.BuildNumber
        $ed=[string](Get-HcRegValue $cv 'EditionID')
        $name=[string]$os.Caption
        $script:Hc.Facts['OsName']=$name;$script:Hc.Facts['OsVersion']=$disp;$script:Hc.Facts['OsBuild']=($build+$(if($null -ne $ubr){'.'+$ubr}else{''}));$script:Hc.Facts['OsEdition']=$ed
        $script:Hc.Facts['OsInstalled']=Format-HcTime $os.InstallDate
        $fam=if([int]$build -ge 22000){'Windows 11'}else{'Windows 10'}
        $grp=if($ed -match 'Enterprise|Education|IoT'){'Enterprise'}else{'Home/Pro'}
        $end=$null;$src=''
        foreach($s in @(Read-HcSupportTable)){if($s.Type -eq 'Windows' -and $s.Product -eq $fam -and $s.Version -eq $disp -and ($s.Editions -eq 'All' -or $s.Editions -eq $grp)){$end=[datetime]$s.LastDay;$src=$s.Source}}
        $script:Hc.Facts['OsSupportEnds']=$(if($end){$end.ToString('yyyy-MM-dd')}else{''})
        $status='Unknown';$note='Version not in case\v7-support-dates.csv; check Microsoft lifecycle'
        if($end){$days=($end-(Get-Date).Date).TotalDays;if($days -lt 0){$status='Problem';$note=('Security updates ended '+$end.ToString('MM/dd/yyyy')+$(if($fam -eq 'Windows 10'){' (unless enrolled in Extended Security Updates)'}else{''}))}elseif($days -lt 120){$status='Warning';$note=('Support ends '+$end.ToString('MM/dd/yyyy'))}else{$status='Good';$note=('Supported until '+$end.ToString('MM/dd/yyyy'))}}
        Add-HcCheck $A 'Windows version' ($name+' '+$disp+' (build '+$script:Hc.Facts['OsBuild']+')') $status $note 'OsSupport'
        1
    }
    Invoke-HcStep $A 'Windows Update history' {
        $sess=New-Object -ComObject Microsoft.Update.Session
        $se=$sess.CreateUpdateSearcher();$count=$se.GetTotalHistoryCount()
        $hist=@();if($count -gt 0){$hist=@($se.QueryHistory(0,[Math]::Min($count,500)))}
        $rc=@{0='Not started';1='In progress';2='Succeeded';3='Succeeded with errors';4='Failed';5='Aborted'}
        $lastOk=$null;$n=0
        foreach($h in $hist){
            if(-not $h.Title){continue}
            $res=[string]$rc[[int]$h.ResultCode]
            $kb='';if($h.Title -match '(KB\d{6,8})'){$kb=$Matches[1]}
            Add-HcRow 'update-history' ([pscustomobject]@{Date=$h.Date.ToLocalTime();Title=$h.Title;KB=$kb;Result=$res;ErrorCode=('0x{0:X8}' -f ([int64]$h.HResult -band 0xFFFFFFFFL))})
            if($res -like 'Succeeded*' -and $h.Title -notmatch 'Defender|Security Intelligence|Malicious Software Removal' -and (-not $lastOk -or $h.Date -gt $lastOk)){$lastOk=$h.Date}
            if($h.Date.ToLocalTime() -ge $script:Hc.Start -and $h.Date.ToLocalTime() -lt $script:Hc.End){
                $sev=if($res -match 'Failed|Aborted'){'Problem'}else{'Info'}
                $script:Hc.Events.Add([pscustomobject]@{Time=$h.Date.ToLocalTime();Area='Updates';Kind=$(if($sev -eq 'Problem'){'UpdateFailed'}else{'UpdateHistory'});Severity=$sev;What=('Windows Update: '+$res);Detail=$h.Title;Source='Windows Update history';Record='';Data=$null})
            }
            $n++
        }
        if($lastOk){$lastOk=$lastOk.ToLocalTime()}
        $script:Hc.Facts['LastUpdateOk']=Format-HcTime $lastOk
        $age=if($lastOk){((Get-Date)-$lastOk).TotalDays}else{999}
        $script:Hc.Facts['LastUpdateDays']=[math]::Round($age,0)
        Add-HcCheck $A 'Last successful Windows update (not counting antivirus definitions)' $(if($lastOk){Format-HcTime $lastOk}else{'None found'}) $(if($age -gt 45){'Problem'}elseif($age -gt 35){'Warning'}else{'Good'}) $(if($lastOk){'{0:0} days ago' -f $age}else{''}) 'LastUpdate'
        $n
    }
    Invoke-HcStep $A 'Installed Windows patches (hotfix list)' {
        $q=@(Get-CimInstance Win32_QuickFixEngineering -ErrorAction Stop)
        foreach($h in $q){Add-HcRow 'hotfixes' ([pscustomobject]@{KB=$h.HotFixID;Type=$h.Description;InstalledOn=(Format-HcTime $h.InstalledOn);By=$h.InstalledBy})}
        $q.Count
    }
    Invoke-HcStep $A 'Windows Update settings and pending restart' {
        $wu=Get-CimInstance Win32_Service -Filter "Name='wuauserv'" -ErrorAction Stop
        Add-HcCheck $A 'Windows Update service' ([string]$wu.StartMode) $(if($wu.StartMode -eq 'Disabled'){'Problem'}else{'Good'}) '' 'WuService'
        $pol='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
        $wsus=[string](Get-HcRegValue $pol 'WUServer');$noAuto=Get-HcRegValue ($pol+'\AU') 'NoAutoUpdate'
        if($wsus){Add-HcCheck $A 'Updates come from' $wsus 'Info' 'Company update server (WSUS)' 'Wsus'}
        if($noAuto -eq 1){Add-HcCheck $A 'Automatic updates' 'Turned off by policy' 'Warning' '' 'NoAuto'}
        $pend=@()
        if(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'){$pend+='Windows components'}
        if(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'){$pend+='Windows Update'}
        if(Test-HcRegValueName 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'PendingFileRenameOperations'){$pend+='file replacements'}
        $script:Hc.Facts['RebootPending']=[bool]$pend.Count
        Add-HcCheck $A 'Restart needed to finish updates' $(if($pend.Count){'Yes ('+($pend -join ', ')+')'}else{'No'}) $(if($pend.Count -and $script:Hc.Facts['UptimeDays'] -gt 7){'Warning'}elseif($pend.Count){'Info'}else{'Good'}) '' 'RebootPending'
        1
    }
    Invoke-HcStep $A 'Microsoft 365 Apps (Office) update channel' {
        $c='HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration'
        if(-not(Test-Path $c)){Add-HcCheck $A 'Microsoft 365 Apps' 'Not installed (click-to-run)' 'Info' '' 'C2R';return 0}
        $ver=[string](Get-HcRegValue $c 'VersionToReport');$ch=[string](Get-HcRegValue $c 'CDNBaseUrl');$upd=[string](Get-HcRegValue $c 'UpdatesEnabled');$prod=[string](Get-HcRegValue $c 'ProductReleaseIds')
        $chName=switch -Regex ($ch){'492350f6-3a01-4f97-b9c0-c7c6ddf67d60'{'Current Channel'}'55336b82-a18d-4dd6-b5f6-9e5095c314a6'{'Monthly Enterprise'}'7ffbc6bf-bc32-4f92-8982-f9dd17fd3114'{'Semi-Annual Enterprise'}'64256afe-f5d9-4f86-8936-8840a6a4f5be'{'Current Channel (Preview)'}'5440fd1f-7ecb-4221-8110-145efaa6372f'{'Beta'}default{'Other'}}
        Add-HcRow 'office' ([pscustomobject]@{Products=$prod;Version=$ver;Channel=$chName;UpdatesEnabled=$upd})
        Add-HcCheck $A 'Microsoft 365 Apps' ($prod+' '+$ver+' - '+$chName) $(if($upd -eq 'False'){'Warning'}else{'Good'}) $(if($upd -eq 'False'){'Office updates are turned off'}else{''}) 'C2R'
        1
    }
    Invoke-HcStep $A 'Installed programs' {
        $roots=@(@('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','All users'),@('HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','All users (32-bit)'))
        foreach($k in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object {$_.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$'})){
            $nm=$k.PSChildName;try{$nm=([Security.Principal.SecurityIdentifier]$k.PSChildName).Translate([Security.Principal.NTAccount]).Value}catch{}
            $roots+=,@(('Registry::HKEY_USERS\'+$k.PSChildName+'\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'),('User '+$nm))
        }
        $sup=@(Read-HcSupportTable | Where-Object {$_.Type -eq 'Software'})
        $n=0;$seen=@{}
        foreach($r in $roots){
            foreach($i in @(Get-ItemProperty $r[0] -ErrorAction SilentlyContinue)){
                $dn=[string](Get-HcProp $i 'DisplayName' '');if(-not $dn){continue}
                if([int](Get-HcProp $i 'SystemComponent' 0) -eq 1){continue}
                $ver=[string](Get-HcProp $i 'DisplayVersion' '');$key=$dn+'|'+$ver;if($seen.ContainsKey($key)){continue};$seen[$key]=1
                $inst=[string](Get-HcProp $i 'InstallDate' '');$instD=$null;if($inst -match '^\d{8}$'){try{$instD=[datetime]::ParseExact($inst,'yyyyMMdd',$null)}catch{}}
                $eos='';$eosDay='';foreach($s in $sup){if($dn -match $s.Match){$eos=$s.Product;$eosDay=$s.LastDay}}
                Add-HcRow 'installed-programs' ([pscustomobject]@{Program=$dn;Version=$ver;Publisher=[string](Get-HcProp $i 'Publisher' '');Installed=$(if($instD){$instD.ToString('yyyy-MM-dd')}else{''});For=$r[1];SupportEnded=$(if($eosDay -and [datetime]$eosDay -lt (Get-Date).Date){$eosDay}else{''});SupportEnds=$eosDay;Product=$eos})
                if($instD -and $instD -ge $script:Hc.Start.Date -and $instD -lt $script:Hc.End){$script:Hc.Events.Add([pscustomobject]@{Time=$instD;Area='Updates';Kind='SoftwareInstalledDate';Severity='Info';What='Program installed (date only)';Detail=($dn+' '+$ver);Source='Installed programs list';Record='';Data=$null})}
                $n++
            }
        }
        $old=@(Get-HcProp ([pscustomobject]$script:Hc.Tables) 'installed-programs' @() | Where-Object {$_.SupportEnded})
        $script:Hc.Facts['EosPrograms']=$old.Count
        Add-HcCheck $A 'Programs past end of support' $old.Count $(if($old.Count){'Problem'}else{'Good'}) ((@($old | ForEach-Object {$_.Program}) | Select-Object -First 8) -join '; ') 'EosSoftware'
        Add-HcCheck $A 'Programs installed' $n 'Info' '' 'ProgramCount'
        $n
    }
    Invoke-HcStep $A 'Drivers' {
        $d=@(Get-CimInstance Win32_PnPSignedDriver -ErrorAction Stop | Where-Object {$_.DeviceName -and $_.DriverProviderName -ne 'Microsoft'})
        foreach($x in $d){Add-HcRow 'drivers' ([pscustomobject]@{Device=$x.DeviceName;Provider=$x.DriverProviderName;Version=$x.DriverVersion;Date=$(if($x.DriverDate){([datetime]$x.DriverDate).ToString('yyyy-MM-dd')}else{''});Signed=$x.IsSigned;Class=$x.DeviceClass})}
        $uns=@($d | Where-Object {$_.IsSigned -eq $false})
        Add-HcCheck $A 'Unsigned drivers' $uns.Count $(if($uns.Count){'Warning'}else{'Good'}) ((@($uns | ForEach-Object {$_.DeviceName}) | Select-Object -First 5) -join '; ') 'UnsignedDrivers'
        $d.Count
    }
    if(Test-HcOption 'WingetCheck' $false){
        Invoke-HcStep $A 'Program updates published by the makers (winget)' {
            $wg=$null
            try{$pk=@(Get-AppxPackage -AllUsers -Name Microsoft.DesktopAppInstaller -ErrorAction Stop | Sort-Object Version -Descending);foreach($x in $pk){$c=Join-Path $x.InstallLocation 'winget.exe';if(Test-Path -LiteralPath $c){$wg=$c;break}}}catch{}
            if(-not $wg){$c=Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\winget.exe';if(Test-Path -LiteralPath $c){$wg=$c}}
            if(-not $wg){throw 'winget (App Installer) is not available on this computer.'}
            $r=Invoke-HcExe $wg @('upgrade','--include-unknown','--accept-source-agreements','--disable-interactivity') 300 'utf8'
            [IO.File]::WriteAllText((Join-Path $script:Hc.Out 'winget-upgrade.txt'),$r.Output,[Text.Encoding]::UTF8)
            $lines=@($r.Output -split "`r?`n" | ForEach-Object {($_ -split "`r")[-1]})
            $h=-1;for($i=0;$i -lt $lines.Count;$i++){if($lines[$i] -match '^Name\s+Id\s+Version\s+Available'){$h=$i;break}}
            $n=0
            if($h -ge 0){
                $hdr=$lines[$h];$pos=@(([regex]::Matches($hdr,'(Name|Id|Version|Available|Source)')) | ForEach-Object {$_.Index})
                for($i=$h+2;$i -lt $lines.Count;$i++){
                    $l=$lines[$i];if(-not $l.Trim() -or $l -match '^\d+ upgrades? available|^The following|^\S+ package\(s\)'){if(-not $l.Trim()){continue}else{break}}
                    if($l.Length -lt $pos[3]){continue}
                    $cut={param($a,$b) if($a -ge $l.Length){''}elseif($b -lt 0 -or $b -gt $l.Length){$l.Substring($a).Trim()}else{$l.Substring($a,$b-$a).Trim()}}
                    $row=[pscustomobject]@{Name=(& $cut $pos[0] $pos[1]);Id=(& $cut $pos[1] $pos[2]);Version=(& $cut $pos[2] $pos[3]);Available=(& $cut $pos[3] $(if($pos.Count -gt 4){$pos[4]}else{-1}));Source=$(if($pos.Count -gt 4){& $cut $pos[4] -1}else{''})}
                    if($row.Id -and $row.Id -notmatch '\s'){Add-HcRow 'winget-upgrades' $row;$n++}
                }
            }
            Add-HcCheck $A 'Program updates available from the makers (winget)' $n $(if($n){'Warning'}else{'Good'}) $(if($n){(@(Get-HcProp ([pscustomobject]$script:Hc.Tables) 'winget-upgrades' @() | Select-Object -First 6 | ForEach-Object {$_.Name}) -join '; ')}else{''}) 'WingetUpgrades'
            $n
        }
    }else{Skip-HcStep $A 'Program updates published by the makers (winget)'}
    if($OnlineSearch){
        Invoke-HcStep $A 'Missing updates (asks Windows Update or your WSUS server)' {
            $sess=New-Object -ComObject Microsoft.Update.Session;$se=$sess.CreateUpdateSearcher();$se.Online=$true
            $res=$se.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
            $n=0
            foreach($u in @($res.Updates)){
                $kb=@($u.KBArticleIDs) -join ',';$sev=[string]$u.MsrcSeverity
                Add-HcRow 'missing-updates' ([pscustomobject]@{Title=$u.Title;KB=$(if($kb){'KB'+$kb}else{''});Severity=$sev;Released=(Format-HcTime $u.LastDeploymentChangeTime);Category=(@(@($u.Categories) | ForEach-Object {$_.Name}) -join ', ')})
                $n++
            }
            $crit=@(Get-HcProp ([pscustomobject]$script:Hc.Tables) 'missing-updates' @() | Where-Object {$_.Severity -in 'Critical','Important' -or $_.Category -match 'Security'})
            Add-HcCheck $A 'Updates available but not installed' $n $(if($crit.Count){'Problem'}elseif($n){'Warning'}else{'Good'}) $(if($crit.Count){[string]$crit.Count+' are security updates'}else{''}) 'Missing'
            $n
        }
    }
}
function Read-HcSupportTable {
    if($script:Hc.Support){return $script:Hc.Support}
    $p=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$script:Hc.Root}) 'case\v7-support-dates.csv'
    $script:Hc.Support=@();if(Test-Path -LiteralPath $p){$script:Hc.Support=@(Import-Csv -LiteralPath $p)}
    return $script:Hc.Support
}

# ---------- Hardware & network ----------
function Get-HcHardware {
    $A='Hardware'
    Invoke-HcStep $A 'Computer, processor, memory, firmware' {
        $cs=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop;$bios=Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue;$cpu=@(Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue)
        $script:Hc.Facts['Maker']=[string]$cs.Manufacturer;$script:Hc.Facts['Model']=[string]$cs.Model
        if(-not (Test-HcOffline)){$script:Hc.Facts['Domain']=$(if($cs.PartOfDomain){[string]$cs.Domain}else{'Not joined to a domain (workgroup)'})}
        $script:Hc.Facts['Cpu']=$(if($cpu.Count){[string]$cpu[0].Name}else{''})
        $script:Hc.Facts['Serial']=$(if($bios){[string]$bios.SerialNumber}else{''})
        $biosDate=$null;if($bios -and $bios.ReleaseDate){$biosDate=[datetime]$bios.ReleaseDate}
        Add-HcRow 'system' ([pscustomobject]@{Maker=$cs.Manufacturer;Model=$cs.Model;Serial=$script:Hc.Facts['Serial'];Processor=$script:Hc.Facts['Cpu'];Cores=$(if($cpu.Count){$cpu[0].NumberOfCores}else{''});MemoryGB=[math]::Round($cs.TotalPhysicalMemory/1GB,1);Firmware=$(if($bios){[string]$bios.SMBIOSBIOSVersion}else{''});FirmwareDate=$(if($biosDate){$biosDate.ToString('yyyy-MM-dd')}else{''});Domain=$script:Hc.Facts['Domain']})
        if($biosDate){$y=((Get-Date)-$biosDate).TotalDays/365.25;Add-HcCheck $A 'Firmware (BIOS/UEFI) date' $biosDate.ToString('yyyy-MM-dd') $(if($y -gt 3){'Warning'}else{'Good'}) $(if($y -gt 3){'Check the maker''s site for firmware security updates'}else{''}) 'Bios'}
        $mem=@(Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue)
        foreach($m in $mem){Add-HcRow 'memory-modules' ([pscustomobject]@{Slot=$m.DeviceLocator;SizeGB=[math]::Round($m.Capacity/1GB,0);SpeedMHz=$m.Speed;Maker=$m.Manufacturer;Part=([string]$m.PartNumber).Trim()})}
        1
    }
    Invoke-HcStep $A 'Disk health' {
        $n=0
        foreach($d in @(Get-PhysicalDisk -ErrorAction Stop)){
            $rc=$null;try{$rc=$d | Get-StorageReliabilityCounter -ErrorAction Stop}catch{}
            $wear=if($rc){Get-HcProp $rc 'Wear' $null}else{$null};$temp=if($rc){Get-HcProp $rc 'Temperature' $null}else{$null};$hours=if($rc){Get-HcProp $rc 'PowerOnHours' $null}else{$null}
            $rerr=if($rc){Get-HcProp $rc 'ReadErrorsUncorrected' $null}else{$null};$werr=if($rc){Get-HcProp $rc 'WriteErrorsUncorrected' $null}else{$null}
            Add-HcRow 'disks' ([pscustomobject]@{Disk=$d.FriendlyName;Type=[string]$d.MediaType;Bus=[string]$d.BusType;SizeGB=[math]::Round($d.Size/1GB,0);Health=[string]$d.HealthStatus;Status=([string]@($d.OperationalStatus) -join ',');WearPct=$wear;TemperatureC=$temp;PowerOnHours=$hours;UncorrectedReadErrors=$rerr;UncorrectedWriteErrors=$werr})
            $st=if([string]$d.HealthStatus -ne 'Healthy'){'Problem'}elseif($null -ne $wear -and [int]$wear -ge 80){'Problem'}elseif(($null -ne $wear -and [int]$wear -ge 50) -or ([int64]('0'+$rerr) -gt 0)){'Warning'}else{'Good'}
            Add-HcCheck $A ('Disk: '+$d.FriendlyName) ([string]$d.HealthStatus+$(if($null -ne $wear){', '+$wear+'% worn'}else{''})+$(if($null -ne $temp -and [int]$temp -gt 0){', '+$temp+' C'}else{''})) $st $(if($null -ne $hours){[string]$hours+' hours powered on'}else{''}) ('Disk:'+$d.FriendlyName)
            $n++
        }
        try{foreach($p in @(Get-CimInstance -Namespace root\wmi -ClassName MSStorageDriver_FailurePredictStatus -ErrorAction Stop)){if($p.PredictFailure){Add-HcCheck $A 'Disk failure warning (SMART)' ([string]$p.InstanceName) 'Problem' 'The disk itself predicts it will fail. Back up now.' ('Smart:'+$p.InstanceName)}}}catch{}
        $n
    }
    Invoke-HcStep $A 'Free space' {
        $n=0
        foreach($v in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop)){
            if(-not $v.Size){continue}
            if(($env:SystemDrive -eq 'X:' -and $v.DeviceID -eq 'X:') -or (Test-Path -LiteralPath ($v.DeviceID+'\RAR-TOOLKIT.tag'))){continue}
            $pct=[math]::Round(100*$v.FreeSpace/[double]$v.Size,0);$gb=[math]::Round($v.FreeSpace/1GB,1)
            Add-HcRow 'drives' ([pscustomobject]@{Drive=$v.DeviceID;Label=$v.VolumeName;SizeGB=[math]::Round($v.Size/1GB,0);FreeGB=$gb;FreePct=$pct;FileSystem=$v.FileSystem})
            Add-HcCheck $A ('Free space on '+$v.DeviceID) ([string]$gb+' GB ('+$pct+'%)') $(if($pct -lt 10 -or $gb -lt 10){'Problem'}elseif($pct -lt 20){'Warning'}else{'Good'}) '' ('Free:'+$v.DeviceID)
            if($v.DeviceID -eq $env:SystemDrive){$script:Hc.Facts['SystemFreePct']=$pct}
            $n++
        }
        if([int](Get-HcProp ([pscustomobject]$script:Hc.Facts) 'SystemFreePct' 100) -lt 20){
            $t=$null;if(Test-HcOption 'Du'){$t=Get-HcTool 'du64.exe'}
            if($t){
                foreach($dir in @((Join-Path $env:SystemDrive 'Users'),(Join-Path $env:SystemDrive 'ProgramData'),(Join-Path $env:SystemRoot 'SoftwareDistribution'))){
                    $r=Invoke-HcExe $t @('-accepteula','-nobanner','-c','-l','1',$dir) 240
                    foreach($row in @($r.Output | ConvertFrom-Csv -ErrorAction SilentlyContinue)){$sz=[double]('0'+(Get-HcProp $row 'DirectorySizeOnDisk' (Get-HcProp $row 'DirectorySize' 0)));if($sz -gt 1GB){Add-HcRow 'largest-folders' ([pscustomobject]@{Folder=[string](Get-HcProp $row 'Path' '');SizeGB=[math]::Round($sz/1GB,1)})}}
                }
            }
        }
        $n
    }
    Invoke-HcStep $A 'Battery' {
        $b=@(Get-CimInstance Win32_Battery -ErrorAction Stop)
        if(-not $b.Count){Add-HcCheck $A 'Battery' 'None (desktop)' 'Info' '' 'Battery';return 0}
        $design=@(Get-CimInstance -Namespace root\wmi -ClassName BatteryStaticData -ErrorAction SilentlyContinue)
        $full=@(Get-CimInstance -Namespace root\wmi -ClassName BatteryFullChargedCapacity -ErrorAction SilentlyContinue)
        $cyc=@(Get-CimInstance -Namespace root\wmi -ClassName BatteryCycleCount -ErrorAction SilentlyContinue)
        for($i=0;$i -lt $b.Count;$i++){
            $dc=if($design.Count -gt $i){[double]$design[$i].DesignedCapacity}else{0};$fc=if($full.Count -gt $i){[double]$full[$i].FullChargedCapacity}else{0}
            $health=if($dc -gt 0 -and $fc -gt 0){[math]::Round(100*$fc/$dc,0)}else{$null}
            Add-HcRow 'battery' ([pscustomobject]@{Battery=$b[$i].Name;ChargeNowPct=$b[$i].EstimatedChargeRemaining;DesignmWh=$dc;FullChargemWh=$fc;HealthPct=$health;Cycles=$(if($cyc.Count -gt $i){$cyc[$i].CycleCount}else{''})})
            if($null -ne $health){$script:Hc.Facts['BatteryHealthPct']=$health;Add-HcCheck $A 'Battery capacity left' ([string]$health+'% of new') $(if($health -lt 40){'Problem'}elseif($health -lt 60){'Warning'}else{'Good'}) 'Below 60% usually means short battery life' 'Battery'}
        }
        if(Test-HcOption 'BatteryReport'){try{$rep=Join-Path $script:Hc.Out 'battery-report.html';[void](Invoke-HcExe (Join-Path $env:SystemRoot 'System32\powercfg.exe') @('/batteryreport','/output',$rep,'/duration','14') 60)}catch{}}
        $b.Count
    }
    Invoke-HcStep $A 'Temperature sensors (if the computer reports them)' {
        $z=@(Get-CimInstance -Namespace root\wmi -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction Stop)
        foreach($t in $z){$c=[math]::Round([double]$t.CurrentTemperature/10-273.15,0);if($c -gt 0 -and $c -lt 120){Add-HcRow 'temperatures' ([pscustomobject]@{Sensor=$t.InstanceName;Celsius=$c});if($c -ge 90){Add-HcCheck $A 'Temperature' ([string]$c+' C') 'Problem' $t.InstanceName ('Temp:'+$t.InstanceName)}}}
        $z.Count
    }
    Invoke-HcStep $A 'Devices with problems (Device Manager)' {
        $codes=@{1='Not configured';3='Driver may be corrupted';10='Cannot start';12='Not enough resources';14='Restart needed';18='Reinstall the driver';19='Registry problem';21='Being removed';22='Disabled';24='Not present or not working';28='No driver installed';31='Driver could not be loaded';32='Driver service disabled';39='Driver missing or corrupted';43='Stopped after reporting problems';45='Not connected';52='Driver not signed'}
        $bad=@(Get-CimInstance Win32_PnPEntity -ErrorAction Stop | Where-Object {$_.ConfigManagerErrorCode -ne 0 -and $_.ConfigManagerErrorCode -notin 22,45})
        foreach($d in $bad){Add-HcRow 'problem-devices' ([pscustomobject]@{Device=$d.Name;Code=$d.ConfigManagerErrorCode;Meaning=[string]$codes[[int]$d.ConfigManagerErrorCode];Class=$d.PNPClass})}
        Add-HcCheck $A 'Devices not working' $bad.Count $(if($bad.Count){'Warning'}else{'Good'}) ((@($bad | ForEach-Object {$_.Name}) | Select-Object -First 5) -join '; ') 'BadDevices'
        $bad.Count
    }
    if(Test-HcOption 'SystemSummary'){
    Invoke-HcStep $A 'Processor features (Sysinternals Coreinfo)' {
        $t=Get-HcTool 'Coreinfo64.exe';if(-not $t){throw 'Coreinfo64.exe not available'}
        $r=Invoke-HcExe $t @('-accepteula','-nobanner','-v') 60
        [IO.File]::WriteAllText((Join-Path $script:Hc.Out 'coreinfo-virtualization.txt'),$r.Output,[Text.Encoding]::UTF8)
        1
    }
    }else{Skip-HcStep $A 'Processor features (Sysinternals Coreinfo)'}
    if(Test-HcOption 'SystemSummary'){
    Invoke-HcStep $A 'System summary (Sysinternals PsInfo)' {
        $t=Get-HcTool 'PsInfo64.exe';if(-not $t){throw 'PsInfo64.exe not available'}
        $r=Invoke-HcExe $t @('-accepteula','-nobanner','-d') 120
        [IO.File]::WriteAllText((Join-Path $script:Hc.Out 'psinfo.txt'),$r.Output,[Text.Encoding]::UTF8)
        1
    }
    }else{Skip-HcStep $A 'System summary (Sysinternals PsInfo)'}
}
function Get-HcNetwork {
    param([bool]$QuickTest=$true)
    $A='Network'
    Invoke-HcStep $A 'Network adapters and addresses' {
        $n=0
        foreach($a in @(Get-NetAdapter -ErrorAction Stop | Where-Object {$_.HardwareInterface})){
            $ip=@(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object {$_.IPAddress+'/'+$_.PrefixLength}) -join ', '
            $cfg=Get-NetIPConfiguration -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue
            $gw='';$dns='';if($cfg){$gw=@(@($cfg.IPv4DefaultGateway) | Where-Object {$_} | ForEach-Object {$_.NextHop}) -join ', ';$dns=@(@($cfg.DNSServer) | Where-Object {$_.AddressFamily -eq 2} | ForEach-Object {$_.ServerAddresses}) -join ', '}
            Add-HcRow 'network-adapters' ([pscustomobject]@{Adapter=$a.Name;Description=$a.InterfaceDescription;Status=[string]$a.Status;Speed=[string]$a.LinkSpeed;IPv4=$ip;Gateway=$gw;DnsServers=$dns;DriverDate=[string]$a.DriverDate})
            if($a.Status -eq 'Up' -and $gw -and -not $script:Hc.Facts.Contains('Gateway')){$script:Hc.Facts['Gateway']=@($gw -split ', ')[0]}
            $n++
        }
        $n
    }
    Invoke-HcStep $A 'Wi-Fi signal' {
        $r=Invoke-HcExe (Join-Path $env:SystemRoot 'System32\netsh.exe') @('wlan','show','interfaces') 30
        $sig=$null;$ssid=''
        foreach($line in @($r.Output -split "`r?`n")){if($line -match '^\s*SSID\s*:\s*(.+)$'){$ssid=$Matches[1].Trim()};if($line -match ':\s*(\d{1,3})\s*%\s*$'){$sig=[int]$Matches[1]}}
        if($null -ne $sig){$script:Hc.Facts['WifiSignal']=$sig;Add-HcCheck $A 'Wi-Fi signal now' ([string]$sig+'% on '+$ssid) $(if($sig -lt 40){'Warning'}else{'Good'}) 'Below 40% causes slow and dropped connections' 'WifiSignal'}
        [IO.File]::WriteAllText((Join-Path $script:Hc.Out 'wifi-interfaces.txt'),$r.Output,[Text.Encoding]::UTF8)
        1
    }
    if($QuickTest){
        Invoke-HcStep $A 'Quick network test (router and name lookup)' {
            $gw=[string](Get-HcProp ([pscustomobject]$script:Hc.Facts) 'Gateway' '')
            if($gw){
                $p=New-Object Net.NetworkInformation.Ping;$ok=0;$ms=@()
                for($k=0;$k -lt 10;$k++){try{$re=$p.Send($gw,1000);if($re.Status -eq 'Success'){$ok++;$ms+=$re.RoundtripTime}}catch{};Start-Sleep -Milliseconds 200}
                $loss=100-10*$ok;$avg=if($ms.Count){[math]::Round(($ms | Measure-Object -Average).Average,0)}else{$null}
                $script:Hc.Facts['GatewayLossPct']=$loss;$script:Hc.Facts['GatewayMs']=$avg
                Add-HcCheck $A ('Router '+$gw+' reachable') ([string]$ok+' of 10 replies'+$(if($null -ne $avg){', average '+$avg+' ms'}else{''})) $(if($loss -ge 30){'Problem'}elseif($loss -gt 0 -or $avg -gt 20){'Warning'}else{'Good'}) 'Some routers ignore ping; a full miss is not always a fault' 'Gateway'
            }
            $sw=[Diagnostics.Stopwatch]::StartNew();$okDns=$true;try{[void](Resolve-DnsName 'www.microsoft.com' -QuickTimeout -ErrorAction Stop)}catch{$okDns=$false};$sw.Stop()
            Add-HcCheck $A 'Name lookup (DNS) test' $(if($okDns){[string]$sw.ElapsedMilliseconds+' ms'}else{'Failed'}) $(if(-not $okDns){'Problem'}elseif($sw.ElapsedMilliseconds -gt 300){'Warning'}else{'Good'}) 'Looked up www.microsoft.com' 'DnsTest'
            2
        }
    }
    Invoke-HcStep $A 'Clock synchronization' {
        $r=Invoke-HcExe (Join-Path $env:SystemRoot 'System32\w32tm.exe') @('/query','/status') 30
        [IO.File]::WriteAllText((Join-Path $script:Hc.Out 'time-status.txt'),$r.Output,[Text.Encoding]::UTF8)
        $src='';foreach($line in @($r.Output -split "`r?`n")){if($line -match '^\s*Source\s*:\s*(.+)$'){$src=$Matches[1].Trim()}}
        if($src){Add-HcCheck $A 'Time source' $src $(if($src -match 'Local CMOS|Free-running'){'Warning'}else{'Good'}) $(if($src -match 'Local CMOS|Free-running'){'Clock is not syncing; sign-ins and logs can be off'}else{''}) 'TimeSource'}
        1
    }
    Invoke-HcStep $A 'Domain / Microsoft Entra join (dsregcmd)' {
        $r=Invoke-HcExe (Join-Path $env:SystemRoot 'System32\dsregcmd.exe') @('/status') 60
        $v=@{};foreach($line in @($r.Output -split "`r?`n")){if($line -match '^\s*([A-Za-z]+)\s*:\s*(.+?)\s*$'){if(-not $v.ContainsKey($Matches[1])){$v[$Matches[1]]=$Matches[2]}}}
        $keep=@('AzureAdJoined','DomainJoined','WorkplaceJoined','EnterpriseJoined','TenantName','DomainName','AzureAdPrt','AzureAdPrtUpdateTime','DeviceAuthStatus')
        foreach($k in $keep){if($v.ContainsKey($k)){Add-HcRow 'device-join' ([pscustomobject]@{Item=$k;Value=$v[$k]})}}
        if($v.ContainsKey('AzureAdJoined')){$script:Hc.Facts['EntraJoined']=($v['AzureAdJoined'] -eq 'YES')}
        if($v.ContainsKey('AzureAdJoined') -and $v['AzureAdJoined'] -eq 'YES'){
            $prt=($v.ContainsKey('AzureAdPrt') -and $v['AzureAdPrt'] -eq 'YES')
            Add-HcCheck $A 'Microsoft 365 single sign-on token (PRT)' $(if($prt){'Present'}else{'Missing'}) $(if($prt){'Good'}else{'Warning'}) $(if(-not $prt){'Users get extra sign-in prompts; check from the user''s own session'}else{''}) 'Prt'
        }
        $v.Count
    }
    Invoke-HcStep $A 'VPN connections' {
        $n=0
        foreach($c in @(Get-VpnConnection -AllUserConnection -ErrorAction SilentlyContinue)+@(Get-VpnConnection -ErrorAction SilentlyContinue)){if($c){Add-HcRow 'vpn' ([pscustomobject]@{Name=$c.Name;Server=$c.ServerAddress;Type=[string]$c.TunnelType;Status=[string]$c.ConnectionStatus});$n++}}
        $n
    }
    Invoke-HcStep $A 'Mapped network drives (each user)' {
        $n=0
        foreach($k in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object {$_.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$'})){
            $nm=$k.PSChildName;try{$nm=([Security.Principal.SecurityIdentifier]$k.PSChildName).Translate([Security.Principal.NTAccount]).Value}catch{}
            foreach($d in @(Get-ChildItem ('Registry::HKEY_USERS\'+$k.PSChildName+'\Network') -ErrorAction SilentlyContinue)){
                Add-HcRow 'mapped-drives' ([pscustomobject]@{User=$nm;Drive=($d.PSChildName+':');Path=[string](Get-HcRegValue $d.PSPath 'RemotePath')});$n++
            }
        }
        $n
    }
    Invoke-HcStep $A 'Printers' {
        $n=0
        foreach($p in @(Get-Printer -ErrorAction Stop)){Add-HcRow 'printers' ([pscustomobject]@{Printer=$p.Name;Driver=$p.DriverName;Port=$p.PortName;Status=[string]$p.PrinterStatus;Shared=$p.Shared;Default=''});$n++}
        $n
    }
}

# ---------- run ----------
function Invoke-HcCollect {
    param($Request,[string]$Root)
    $areas=@($Request.Areas)
    Set-HcProgress 3 'Checking this computer'
    Get-HcAllEvents $areas
    $plan=@()
    if($areas -contains 'Performance'){$plan+='Performance'}
    if($areas -contains 'Security'){$plan+='Security'}
    if($areas -contains 'Updates'){$plan+='Updates'}
    if($areas -contains 'Hardware'){$plan+='Hardware';$plan+='Network'}
    if(Test-HcOffline){Invoke-HcOfflineChecks $areas;return}
    $i=0
    foreach($p in $plan){
        $pct=40+45*$i/[double][Math]::Max(1,$plan.Count);$i++
        switch($p){
            'Performance' {Set-HcProgress $pct 'Performance and reliability: start-up times, load, stability';Get-HcPerformance}
            'Security'    {Set-HcProgress $pct 'Security health: antivirus, firewall, encryption, accounts, start-up items';Get-HcSecurity}
            'Updates'     {Set-HcProgress $pct 'Updates and software: Windows version, update history, programs, drivers';Get-HcUpdates (Test-HcOption 'OnlineUpdateSearch' $false)}
            'Hardware'    {Set-HcProgress $pct 'Hardware: disks, battery, devices, firmware';Get-HcHardware}
            'Network'     {Set-HcProgress $pct 'Network: adapters, Wi-Fi, router test, sign-in token, printers';Get-HcNetwork (Test-HcOption 'QuickNetworkTest' $true)}
        }
    }
}
