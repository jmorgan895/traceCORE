# traceCORE - run log for diagnosing problems (every window and every worker writes one).
# Reports\_logs\<time>_<tool>_<computer>_<pid>.jsonl : one JSON object per line (machine-readable)
# Reports\_logs\<time>_<tool>_<computer>_<pid>.log   : the same, readable
# What is logged: the environment the run started in (Windows build, PowerShell, admin or not, language mode,
# execution policy, Defender / Smart App Control / AppLocker hints, drive and free space), every step with its
# duration, every external program with its exit code, and every error - including errors that the tool caught
# and carried on from - sorted into: AccessDenied, Blocked (policy, antivirus, Smart App Control, execution
# policy), NotFound, InUse, Timeout, Network, Data, MissingTool, Unknown, with the script file and line.
# Never logged: passwords, BitLocker recovery keys, key protectors, token secrets (redacted if they ever appear).

# 7.5: one version for the whole app, read from edition.json beside the scripts (the build writes it).
function Get-TcAppVersion {
    param([switch]$Short)
    if(-not (Get-Variable -Name TcAppVersionCache -Scope Script -ErrorAction SilentlyContinue) -or -not $script:TcAppVersionCache){
        $v='7.5.0'
        try{$p=Join-Path $PSScriptRoot 'edition.json';if(Test-Path -LiteralPath $p){$j=[IO.File]::ReadAllText($p) | ConvertFrom-Json;if($j.PSObject.Properties['Version'] -and [string]$j.Version){$v=[string]$j.Version}}}catch{}
        $script:TcAppVersionCache=$v
    }
    if($Short){$m=[regex]::Match($script:TcAppVersionCache,'^\d+\.\d+');if($m.Success){return $m.Value}}
    return $script:TcAppVersionCache
}
$script:RarLogVersion=(Get-TcAppVersion)
# 7.4: every CSV the tool writes is spreadsheet-safe (see V73-CsvSafe.ps1).
if($PSScriptRoot -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'V73-CsvSafe.ps1'))){. (Join-Path $PSScriptRoot 'V73-CsvSafe.ps1')}
if(-not (Get-Variable -Name RarLog -Scope Global -ErrorAction SilentlyContinue)){$global:RarLog=$null}

function Protect-RarText {
    # Redaction is applied to every message and data value before it is written.
    param([string]$T)
    if(-not $T){return $T}
    $t=[regex]::Replace($T,'\b\d{6}(-\d{6}){7}\b','[recovery key removed]')
    $t=[regex]::Replace($t,'AGE-SECRET-KEY-1[0-9A-Za-z]+','[age key removed]')
    $t=[regex]::Replace($t,'(?i)(password|passwd|pwd|passphrase|secret|token|apikey|api_key|recoverypassword)(\s*[=:]\s*)("[^"]*"|''[^'']*''|\S+)','$1$2[removed]')
    $t=[regex]::Replace($t,'(?i)(-(Password|Passphrase|RecoveryPassword|Key)\s+)(\S+)','$1[removed]')
    $t
}
function Get-RarRoot {
    if($env:RAR_ROOT -and (Test-Path -LiteralPath $env:RAR_ROOT)){return $env:RAR_ROOT.TrimEnd('\','/')}
    return (Split-Path -Parent $PSCommandPath)
}
function Get-RarErrorCategory {
    # Sorts an error into a category a person can act on, with a plain hint.
    param($Err)
    $ex=$null;$msg='';$hr=0;$fq=''
    if($Err -is [System.Management.Automation.ErrorRecord]){$ex=$Err.Exception;$fq=[string]$Err.FullyQualifiedErrorId;$msg=[string]$Err}
    elseif($Err -is [Exception]){$ex=$Err;$msg=$Err.Message}else{$msg=[string]$Err}
    $types=@();$e=$ex;while($e){$types+=$e.GetType().FullName;if($e.HResult){$hr=$e.HResult};$msg+=(' '+$e.Message);$e=$e.InnerException}
    $hx=('0x{0:X8}' -f $hr)
    $all=($msg+' '+$fq+' '+($types -join ' '))
    $r={param($c,$h) [pscustomobject]@{Category=$c;Hint=$h;HResult=$hx}}
    if($all -match '(?i)virus|potentially unwanted|0x800700E1|threat|quarantin'){return (& $r 'Blocked' 'Antivirus blocked or removed a file. Check Windows Security > Protection history; do not add exclusions without approval.')}
    if($all -match '(?i)Smart App Control|blocked by your (system )?administrator|blocked by group policy|AppLocker|Device Guard|code integrity|0x800711C7|0x800704EC|WDAC'){return (& $r 'Blocked' 'An application-control policy (AppLocker, WDAC or Smart App Control) blocked a program or script.')}
    if($all -match '(?i)running scripts is disabled|execution polic|not digitally signed|PSSecurityException|UnauthorizedAccess,.*Command'){return (& $r 'Blocked' 'PowerShell execution policy or script signing blocked the script. Start from START-HERE.cmd.')}
    if($all -match '(?i)ConstrainedLanguage|language mode|cannot invoke method\. Method invocation is supported only on core types'){return (& $r 'Blocked' 'PowerShell is in Constrained Language mode on this computer (WDAC/AppLocker); .NET calls are refused.')}
    if($all -match '(?i)UnauthorizedAccessException|Access (to the path .* )?is denied|0x80070005|PrivilegeNotHeld|SeBackupPrivilege|requires elevation|administrator rights|SecurityException|0x80041003'){return (& $r 'AccessDenied' 'No permission. Run as administrator, or the item is protected by Windows.')}
    if($all -match '(?i)being used by another process|sharing violation|0x80070020|0x80070021|locked'){return (& $r 'InUse' 'The file is open in another program; the tool copies it with Volume Shadow Copy where it can.')}
    if($all -match '(?i)timed? ?out|TimeoutException|did not finish|0x800705B4'){return (& $r 'Timeout' 'A step took too long and was stopped.')}
    if($all -match '(?i)No events were found|ItemNotFoundException|FileNotFoundException|DirectoryNotFoundException|Cannot find path|does not exist|not found|0x80070002|0x80070003'){return (& $r 'NotFound' 'Something the step looks for is not on this computer (often normal).')}
    if($all -match '(?i)WebException|HttpRequestException|SocketException|name could not be resolved|proxy|0x80072EE7|0x80072EFD|network path'){return (& $r 'Network' 'No network, or the address is blocked.')}
    if($all -match '(?i)is not recognized as the name of a cmdlet|CommandNotFoundException|could not load file or assembly|Unable to load DLL|BadImageFormat|DllNotFound|missing or failed its hash'){return (& $r 'MissingTool' 'A program, module or DLL the step needs is missing, blocked or the wrong version.')}
    if($all -match '(?i)FormatException|InvalidCastException|cannot convert|was not recognized as a valid DateTime|parse|ArgumentException|PropertyNotFound|cannot be found on this object|IndexOutOfRange|NullReference|null-valued'){return (& $r 'Data' 'Unexpected data or a program error (see the script line).')}
    return (& $r 'Unknown' '')
}
function Get-RarEnvironment {
    $o=[ordered]@{}
    $try={param([string]$n,[scriptblock]$b) try{$o[$n]=& $b}catch{$o[$n]=('(could not read: '+$_.Exception.Message+')')}}
    & $try 'ToolVersion' {$script:RarLogVersion}
    & $try 'Edition' {$e=Join-Path (Get-RarRoot) 'edition.json';if(Test-Path -LiteralPath $e){[string](Get-Content -LiteralPath $e -Raw | ConvertFrom-Json).Edition}else{'Development copy'}}
    & $try 'ToolRoot' {Get-RarRoot}
    & $try 'ToolDrive' {$d=[IO.DriveInfo]::new((Get-RarRoot));[string]$d.Name+' '+$d.DriveType+' '+$d.DriveFormat+', free '+[Math]::Round($d.AvailableFreeSpace/1GB,1)+' GB of '+[Math]::Round($d.TotalSize/1GB,1)+' GB'}
    & $try 'Computer' {$env:COMPUTERNAME}
    & $try 'User' {[Security.Principal.WindowsIdentity]::GetCurrent().Name}
    & $try 'IsAdmin' {([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)}
    $nonWin=$false;try{$nonWin=-not [Runtime.InteropServices.RuntimeInformation]::IsOSPlatform([Runtime.InteropServices.OSPlatform]::Windows)}catch{}
    if($nonWin){& $try 'OperatingSystem' {[string][Runtime.InteropServices.RuntimeInformation]::OSDescription+' '+[string][Runtime.InteropServices.RuntimeInformation]::OSArchitecture}}
    if(-not $nonWin){& $try 'Windows' {$k=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion';[string]$k.ProductName+' '+[string]$k.DisplayVersion+' build '+[string]$k.CurrentBuild+'.'+[string]$k.UBR+' '+[string]$k.EditionID}
    & $try 'WindowsPE' {Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Control\MiniNT'}}
    & $try 'Architecture' {$env:PROCESSOR_ARCHITECTURE+$(if([Environment]::Is64BitProcess){' (64-bit process)'}else{' (32-bit process)'})}
    & $try 'PowerShell' {[string]$PSVersionTable.PSVersion+' '+[string]$PSVersionTable.PSEdition+', CLR '+[string]$PSVersionTable.CLRVersion}
    & $try 'CodeSignature' {$g=Get-AuthenticodeSignature -LiteralPath (Join-Path (Get-RarRoot) 'Start-Menu.ps1');[string]$g.Status+$(if($g.SignerCertificate){' - '+$g.SignerCertificate.Subject}else{''})}
    & $try 'LanguageMode' {[string]$ExecutionContext.SessionState.LanguageMode}
    & $try 'ExecutionPolicy' {(@(Get-ExecutionPolicy -List | ForEach-Object {[string]$_.Scope+'='+[string]$_.ExecutionPolicy})) -join ', '}
    & $try 'ScriptBlockedFromInternet' {Test-Path -LiteralPath ((Join-Path (Get-RarRoot) 'Start-Menu.ps1')+':Zone.Identifier')}
    & $try 'Defender' {$m=Get-MpComputerStatus -ErrorAction Stop;'real-time '+$m.RealTimeProtectionEnabled+', engine '+$m.AMEngineVersion+', signatures '+$m.AntivirusSignatureLastUpdated}
    & $try 'SmartAppControl' {$v=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -ErrorAction Stop).VerifiedAndReputablePolicyState;switch([int]$v){0{'off'}1{'on (enforced)'}2{'evaluation'}default{[string]$v}}}
    & $try 'AppLockerService' {(Get-Service AppIDSvc -ErrorAction Stop).Status.ToString()}
    & $try 'Culture' {[Globalization.CultureInfo]::CurrentCulture.Name+' / UI '+[Globalization.CultureInfo]::CurrentUICulture.Name}
    & $try 'TimeZone' {[TimeZoneInfo]::Local.Id}
    & $try 'Temp' {$env:TEMP}
    & $try 'Process' {[string]$PID+' '+[Diagnostics.Process]::GetCurrentProcess().ProcessName+' started '+[Diagnostics.Process]::GetCurrentProcess().StartTime.ToString('yyyy-MM-dd HH:mm:ss')}
    & $try 'CommandLine' {Protect-RarText ([Environment]::CommandLine)}
    $o
}
function Start-RarLog {
    # Call once at the start of every window or worker. Safe to call twice (second call is ignored).
    param([Parameter(Mandatory=$true)][string]$Tool,[string]$Parent='')
    if((Get-Variable -Name RarLog -Scope Global -ErrorAction SilentlyContinue) -and $global:RarLog){return $global:RarLog}
    try{
        try{$global:MaximumErrorCount=8192}catch{}
        $dir=Join-Path (Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{(Get-RarRoot)}) 'Reports') '_logs'
        [void](New-Item -ItemType Directory -Force -Path $dir)
        $keep=60;try{$sp=Join-Path (Get-RarRoot) 'settings.json';if(Test-Path -LiteralPath $sp){$v=(Get-Content -LiteralPath $sp -Raw | ConvertFrom-Json).LogDays;if($v){$keep=[int]$v}}}catch{}
        try{Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue | Where-Object {$_.LastWriteTime -lt (Get-Date).AddDays(-$keep)} | Remove-Item -Force -ErrorAction SilentlyContinue}catch{}
        $stamp=(Get-Date).ToString('yyyyMMdd-HHmmss')
        $base=Join-Path $dir ($stamp+'_'+$Tool+'_'+$env:COMPUTERNAME+'_'+$PID)
        $global:RarLog=[pscustomobject]@{Tool=$Tool;Json=($base+'.jsonl');Text=($base+'.log');Started=(Get-Date);ErrorStart=$global:Error.Count;Counts=@{};Steps=(New-Object 'System.Collections.Generic.List[object]');Closed=$false;Copies=(New-Object 'System.Collections.Generic.List[string]');Seen=@{}}
        if(-not $Parent -and $env:RAR_LOG_PARENT){$Parent=$env:RAR_LOG_PARENT}
        $env:RAR_LOG_PARENT=[IO.Path]::GetFileName($global:RarLog.Json)
        Write-RarLog 'Start' 'Run' ('Started '+$Tool) @{Parent=$Parent;Environment=(Get-RarEnvironment)}
        $global:RarLog.ErrorStart=$global:Error.Count   # problems reading the environment are shown in the header, not again as errors
        try{$null=Register-EngineEvent -SourceIdentifier PowerShell.Exiting -Action {try{Close-RarLog}catch{}} -ErrorAction Stop}catch{}
    }catch{$global:RarLog=$null}
    return $global:RarLog
}
function Write-RarLog {
    # Level: Start, Info, Step, Warn, Error, End.  Data: hashtable of extra values (redacted).
    param([string]$Level='Info',[string]$Category='',[string]$Message='',$Data=$null)
    $L=$global:RarLog;if(-not $L){return}
    try{
        $now=Get-Date
        $rec=[ordered]@{t=$now.ToString('yyyy-MM-ddTHH:mm:ss.fffzzz');ms=[int]($now-$L.Started).TotalMilliseconds;lvl=$Level;cat=$Category;tool=$L.Tool;msg=(Protect-RarText $Message)}
        if($null -ne $Data){
            $d=[ordered]@{};foreach($k in @($Data.Keys)){$v=$Data[$k];if($v -is [string]){$v=Protect-RarText $v};$d[[string]$k]=$v}
            $rec.data=$d
        }
        $json=($rec | ConvertTo-Json -Compress -Depth 6)
        [IO.File]::AppendAllText($L.Json,$json+[Environment]::NewLine,(New-Object Text.UTF8Encoding $false))
        $line=($now.ToString('HH:mm:ss.fff')+'  '+$Level.ToUpperInvariant().PadRight(5)+'  '+$(if($Category){'['+$Category+'] '}else{''})+$rec.msg)
        if($null -ne $Data -and $Level -in 'Error','Warn','Start'){foreach($k in @($rec.data.Keys)){$v=$rec.data[$k];if($v -is [System.Collections.IDictionary]){foreach($k2 in $v.Keys){$line+=([Environment]::NewLine+'           '+$k2+': '+[string]$v[$k2])}}else{$line+=([Environment]::NewLine+'           '+$k+': '+[string]$v)}}}
        [IO.File]::AppendAllText($L.Text,$line+[Environment]::NewLine,(New-Object Text.UTF8Encoding $false))
        if($Level -in 'Error','Warn'){$key=$Level+':'+$Category;if(-not $L.Counts.ContainsKey($key)){$L.Counts[$key]=0};$L.Counts[$key]++}
    }catch{}
}
function Write-RarError {
    # Logs one error with its category, hint, exception chain and where it happened. Caught=$true for errors the tool carried on from.
    param($Err,[string]$Context='',[bool]$Caught=$false)
    $L=$global:RarLog;if(-not $L -or $null -eq $Err){return}
    try{
        $c=Get-RarErrorCategory $Err
        $where='';$cmd='';$stack=''
        if($Err -is [System.Management.Automation.ErrorRecord]){
            $ii=$Err.InvocationInfo
            if($ii){$where=([IO.Path]::GetFileName([string]$ii.ScriptName)+':'+$ii.ScriptLineNumber);$cmd=([string]$ii.Line).Trim();if($cmd.Length -gt 240){$cmd=$cmd.Substring(0,240)+'...'}}
            $stack=[string]$Err.ScriptStackTrace
            $key=$where+'|'+[string]$Err.Exception.Message;if($L.Seen.ContainsKey($key)){$L.Seen[$key]++;return};$L.Seen[$key]=1
        }
        $ex=if($Err -is [System.Management.Automation.ErrorRecord]){$Err.Exception}elseif($Err -is [Exception]){$Err}else{$null}
        $chain=@();$e=$ex;while($e){$chain+=($e.GetType().FullName+': '+$e.Message);$e=$e.InnerException}
        $lvl=if($c.Category -eq 'NotFound' -and $Caught){'Info'}elseif($Caught){'Warn'}else{'Error'}
        Write-RarLog $lvl $c.Category ($(if($Context){$Context+': '}else{''})+$(if($ex){$ex.Message}else{[string]$Err})) @{Where=$where;Line=$cmd;HResult=$c.HResult;Hint=$c.Hint;Caught=$Caught;Exceptions=($chain -join ' <- ');Stack=$stack}
    }catch{}
}
function Invoke-RarStep {
    # Runs one named step: logs start, duration and result; on failure logs the error and re-throws.
    param([Parameter(Mandatory=$true)][string]$Name,[Parameter(Mandatory=$true)][scriptblock]$Do)
    $sw=[Diagnostics.Stopwatch]::StartNew();Write-RarLog 'Step' 'Begin' $Name
    try{$r=& $Do;$sw.Stop();Write-RarLog 'Step' 'End' ($Name+' ('+[Math]::Round($sw.Elapsed.TotalSeconds,2)+' s)') @{Seconds=[Math]::Round($sw.Elapsed.TotalSeconds,3);Ok=$true};if((Get-Variable -Name RarLog -Scope Global -ErrorAction SilentlyContinue) -and $global:RarLog){$global:RarLog.Steps.Add([pscustomobject]@{Name=$Name;Seconds=$sw.Elapsed.TotalSeconds;Ok=$true})};return $r}
    catch{$sw.Stop();Write-RarError $_ $Name $false;if((Get-Variable -Name RarLog -Scope Global -ErrorAction SilentlyContinue) -and $global:RarLog){$global:RarLog.Steps.Add([pscustomobject]@{Name=$Name;Seconds=$sw.Elapsed.TotalSeconds;Ok=$false})};throw}
}
function Write-RarProcess {
    # Call after running an external program (exit code, time, and the first lines of its error output).
    param([string]$Program,[string]$Arguments='',[int]$ExitCode=0,[double]$Seconds=0,[string]$ErrorText='')
    $lvl=if($ExitCode -ne 0){'Warn'}else{'Info'}
    $cat=if($ExitCode -in -1073741790,5){'AccessDenied'}elseif($ExitCode -in 1260,-2147024637){'Blocked'}elseif($ExitCode -ne 0){'ExitCode'}else{'Process'}
    $e=$ErrorText;if($e.Length -gt 600){$e=$e.Substring(0,600)+'...'}
    Write-RarLog $lvl $cat ([IO.Path]::GetFileName($Program)+' exited '+$ExitCode+' after '+[Math]::Round($Seconds,1)+' s') @{Program=$Program;Arguments=$Arguments;ExitCode=$ExitCode;ErrorOutput=$e}
}
function Register-RarWindowErrors {
    # 7.2: a failure inside a button or list event is logged (with file and line) and shown once, instead of being lost.
    param([string]$What='This window')
    try{
        Add-Type -AssemblyName System.Windows.Forms
        try{[System.Windows.Forms.Application]::SetUnhandledExceptionMode([System.Windows.Forms.UnhandledExceptionMode]::CatchException)}catch{}
        [System.Windows.Forms.Application]::add_ThreadException({param($snd,$ev)
            try{Write-RarError $ev.Exception 'Window event' $false}catch{}
            try{[void][System.Windows.Forms.MessageBox]::Show(('Something in the window failed: '+$ev.Exception.Message+[Environment]::NewLine+[Environment]::NewLine+'It has been written to the run log. Use "Diagnostics" on the start window to send it.'),'traceCORE 7.2','OK','Warning')}catch{}
        })
        [AppDomain]::CurrentDomain.add_UnhandledException({param($snd,$ev) try{Write-RarError ([Exception]$ev.ExceptionObject) 'Unhandled' $false;Close-RarLog 'crashed'}catch{}})
    }catch{}
}
function Add-RarLogCopy {param([string]$Folder) if($global:RarLog -and $Folder){$global:RarLog.Copies.Add($Folder)}}
function Close-RarLog {
    # Writes every error the run caught and carried on from (from $Error), a summary, and copies the log into report folders.
    param([string]$Outcome='')
    $L=$global:RarLog;if(-not $L -or $L.Closed){return};$L.Closed=$true
    try{
        $errs=@($global:Error | Select-Object -First ([Math]::Max(0,$global:Error.Count-$L.ErrorStart)))
        [array]::Reverse($errs)
        foreach($e in $errs){Write-RarError $e '' $true}
        $sum=[ordered]@{}
        foreach($k in @($L.Counts.Keys | Sort-Object)){$sum[$k]=$L.Counts[$k]}
        $slow=@($L.Steps | Sort-Object Seconds -Descending | Select-Object -First 5 | ForEach-Object {$_.Name+' '+[Math]::Round($_.Seconds,1)+' s'+$(if(-not $_.Ok){' (failed)'}else{''})})
        Write-RarLog 'End' 'Run' ('Finished '+$L.Tool+' after '+[Math]::Round(((Get-Date)-$L.Started).TotalSeconds,1)+' s'+$(if($Outcome){' - '+$Outcome}else{''})) @{Counts=$sum;SlowestSteps=($slow -join '; ');CaughtErrorsReviewed=$errs.Count}
        foreach($f in @($L.Copies | Select-Object -Unique)){try{if(Test-Path -LiteralPath $f){Copy-Item -LiteralPath $L.Text -Destination (Join-Path $f 'run-log.txt') -Force;Copy-Item -LiteralPath $L.Json -Destination (Join-Path $f 'run-log.jsonl') -Force}}catch{}}
    }catch{}
}
function Get-RarDiagSummary {
    # Reads all run logs (or those since a date) and summarizes problems: what kind, where in the code, how often.
    param([datetime]$Since=(Get-Date).AddDays(-14))
    $dir=Join-Path (Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{(Get-RarRoot)}) 'Reports') '_logs'
    $rows=New-Object 'System.Collections.Generic.List[object]';$runs=0
    foreach($f in @(Get-ChildItem -LiteralPath $dir -Filter '*.jsonl' -File -ErrorAction SilentlyContinue | Where-Object {$_.LastWriteTime -ge $Since})){
        $runs++
        foreach($line in [IO.File]::ReadLines($f.FullName)){try{$o=$line | ConvertFrom-Json;if($o.lvl -in 'Error','Warn'){$rows.Add([pscustomobject]@{Run=$f.Name;Level=$o.lvl;Category=$o.cat;Tool=$o.tool;Message=$o.msg;Where=$(if($o.PSObject.Properties['data'] -and $o.data -and $o.data.PSObject.Properties['Where']){[string]$o.data.Where}else{''});Hint=$(if($o.PSObject.Properties['data'] -and $o.data -and $o.data.PSObject.Properties['Hint']){[string]$o.data.Hint}else{''})})}}catch{}}
    }
    $groups=@($rows | Group-Object Category,Where,Message | Sort-Object Count -Descending | ForEach-Object {$g=$_.Group[0];[pscustomobject]@{Times=$_.Count;Level=$g.Level;Category=$g.Category;Tool=$g.Tool;Where=$g.Where;Message=$g.Message;Hint=$g.Hint;Runs=(@($_.Group | ForEach-Object {$_.Run} | Select-Object -Unique)).Count}})
    [pscustomobject]@{Runs=$runs;Problems=$groups;ByCategory=@($rows | Group-Object Category | Sort-Object Count -Descending | ForEach-Object {$_.Name+'='+$_.Count})}
}
function Save-RarDiagnostics {
    # One zip to send for troubleshooting: run logs, worker logs and a summary. No evidence, no reports.
    param([int]$Days=14)
    $root=Get-RarRoot;$out=Join-Path (Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$root}) 'Reports') ('Diagnostics_'+$env:COMPUTERNAME+'_'+(Get-Date).ToString('yyyyMMdd-HHmmss'))
    [void](New-Item -ItemType Directory -Force -Path $out)
    $since=(Get-Date).AddDays(-$Days)
    $s=Get-RarDiagSummary $since
    $txt=New-Object Text.StringBuilder
    [void]$txt.AppendLine('traceCORE '+$script:RarLogVersion+' - diagnostics from '+$env:COMPUTERNAME+', '+(Get-Date).ToString('yyyy-MM-dd HH:mm'))
    [void]$txt.AppendLine('Runs in the last '+$Days+' days: '+$s.Runs+'.  Problems by kind: '+($s.ByCategory -join ', '))
    [void]$txt.AppendLine('')
    foreach($p in @($s.Problems | Select-Object -First 60)){[void]$txt.AppendLine(('{0,4}x  {1,-5} {2,-12} {3}  {4}' -f $p.Times,$p.Level,$p.Category,$p.Where,$p.Message));if($p.Hint){[void]$txt.AppendLine('        '+$p.Hint)}}
    [void]$txt.AppendLine('');[void]$txt.AppendLine('Environment now:')
    $envNow=Get-RarEnvironment;foreach($k in $envNow.Keys){[void]$txt.AppendLine('  '+$k+': '+[string]$envNow[$k])}
    [IO.File]::WriteAllText((Join-Path $out 'SUMMARY.txt'),$txt.ToString(),(New-Object Text.UTF8Encoding $false))
    $s.Problems | Export-Csv -LiteralPath (Join-Path $out 'problems.csv') -NoTypeInformation -Encoding UTF8
    $logs=Join-Path $out 'logs';[void](New-Item -ItemType Directory -Force -Path $logs)
    foreach($f in @(Get-ChildItem -LiteralPath (Join-Path (Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$root}) 'Reports') '_logs') -File -ErrorAction SilentlyContinue | Where-Object {$_.LastWriteTime -ge $since})){Copy-Item -LiteralPath $f.FullName -Destination $logs}
    foreach($f in @(Get-ChildItem -LiteralPath (Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$root}) 'Reports') -Recurse -File -Include 'collection.log','run.log','*-run.log','case-import.log','case-log.csv','packing-log.txt','run-log.txt','stage-errors.json','module-status.csv','*RunLog.txt','*stage-errors.json','*module-status.csv','result.json','power-during-run.csv','progress.json' -ErrorAction SilentlyContinue | Where-Object {$_.LastWriteTime -ge $since -and $_.FullName -notlike '*Diagnostics_*'})){
        $rel=$f.FullName.Substring((Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$root}) 'Reports').Length+1) -replace '[\\/:]','_';Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $logs $rel)
    }
    # 7.2: the newest Preflight and toolkit-check results
    foreach($pd in @('Preflight','Toolkit-Check')){$d=Join-Path (Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$root}) 'Reports') $pd;if(Test-Path -LiteralPath $d){$new=@(Get-ChildItem -LiteralPath $d -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 2);foreach($n in $new){foreach($f in @(Get-ChildItem -LiteralPath $n.FullName -File -ErrorAction SilentlyContinue | Where-Object {$_.Length -lt 20MB})){Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $logs ($pd+'_'+$n.Name+'_'+$f.Name))}};foreach($f in @(Get-ChildItem -LiteralPath $d -File -ErrorAction SilentlyContinue | Where-Object {$_.LastWriteTime -ge $since -and $_.Length -lt 20MB})){Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $logs ($pd+'_'+$f.Name))}}}
    $zip=$out+'.zip'
    try{Add-Type -AssemblyName System.IO.Compression.FileSystem;[IO.Compression.ZipFile]::CreateFromDirectory($out,$zip);Remove-Item -LiteralPath $out -Recurse -Force}catch{$zip=$out}
    return $zip
}

function Test-RarSignatures {
    # Signed builds carry SIGNED.json (written by build\Build-Release.ps1). Every listed file must still carry a valid
    # signature from the same certificate; a changed, unsigned or differently signed file is reported.
    $root=Get-RarRoot;$sj=Join-Path $root 'SIGNED.json'
    if(-not (Test-Path -LiteralPath $sj)){return [pscustomobject]@{Signed=$false;Publisher='';Checked=0;Problems=@();Text='Unsigned build'}}
    $info=Get-Content -LiteralPath $sj -Raw | ConvertFrom-Json
    $bad=New-Object 'System.Collections.Generic.List[object]';$n=0
    foreach($rel in @($info.Files)){
        $f=Join-Path $root ([string]$rel);$n++
        if(-not (Test-Path -LiteralPath $f)){$bad.Add([pscustomobject]@{File=$rel;Status='Missing'});continue}
        try{$g=Get-AuthenticodeSignature -LiteralPath $f
            if($g.Status -ne 'Valid'){$bad.Add([pscustomobject]@{File=$rel;Status=[string]$g.Status})}
            elseif($info.Thumbprint -and $g.SignerCertificate -and $g.SignerCertificate.Thumbprint -ne $info.Thumbprint -and -not ($info.PSObject.Properties['Subject'] -and $g.SignerCertificate.Subject -eq $info.Subject)){$bad.Add([pscustomobject]@{File=$rel;Status='Signed by someone else'})}
        }catch{$bad.Add([pscustomobject]@{File=$rel;Status=('Could not check: '+$_.Exception.Message)})}
    }
    foreach($b in $bad){Write-RarLog 'Warn' 'Integrity' ('Signature problem: '+$b.File+' - '+$b.Status) @{File=$b.File;Status=$b.Status;Hint='The file changed after the package was signed. Extract a fresh copy of the package.'}}
    $txt=if($bad.Count){[string]$bad.Count+' of '+$n+' files changed since signing - extract a fresh copy'}else{'Signed by '+[string]$info.Publisher+' ('+$n+' files verified)'}
    Write-RarLog 'Info' 'Integrity' $txt
    [pscustomobject]@{Signed=$true;Publisher=[string]$info.Publisher;Checked=$n;Problems=$bad.ToArray();Text=$txt}
}

# ---------- 7.2.1: keep the computer awake during a run, and record any sleep that still happened ----------
# The first real run sat for 17 hours in the packing step overnight: Windows put the computer to sleep because a
# background PowerShell job does not count as activity. A run now tells Windows the system is in use until it ends
# (the screen may still turn off). Closing a laptop lid or pressing the power button still sleeps it; that is logged.
function Enable-TcStayAwake {
    try{
        if(-not ('TraceCore.Power' -as [type])){Add-Type -Namespace TraceCore -Name Power -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint esFlags);'}
        # ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_AWAYMODE_REQUIRED
        $r=[TraceCore.Power]::SetThreadExecutionState([uint32]2147483713)
        if($r -eq 0){$r=[TraceCore.Power]::SetThreadExecutionState([uint32]2147483649)}
        if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Power' $(if($r -ne 0){'Sleep is held off until this run ends (the screen may still turn off).'}else{'Could not hold off sleep; keep the computer awake by hand.'})}
        return ($r -ne 0)
    }catch{return $false}
}
function Disable-TcStayAwake {
    try{if('TraceCore.Power' -as [type]){[void][TraceCore.Power]::SetThreadExecutionState([uint32]2147483648)}}catch{}
}
function Get-TcSleepEvents {
    # Sleep / wake / power-loss records in the System log since a time (Kernel-Power 42 and 506/507, Power-Troubleshooter 1, Kernel-Power 41).
    param([datetime]$Since)
    $out=@()
    try{
        $ev=@(Get-WinEvent -FilterHashtable @{LogName='System';StartTime=$Since;Id=@(1,41,42,506,507)} -ErrorAction Stop | Where-Object {$_.ProviderName -match 'Kernel-Power|Power-Troubleshooter'} | Sort-Object TimeCreated)
        foreach($e in $ev){
            $what=switch($e.Id){42{'went to sleep'}506{'entered modern standby'}507{'left modern standby'}1{'woke up'}41{'restarted without a clean shutdown'}default{'power event '+$e.Id}}
            $out+=[pscustomobject]@{Time=$e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss');Event=$e.Id;What=('The computer '+$what)}
        }
    }catch{}
    return $out
}
