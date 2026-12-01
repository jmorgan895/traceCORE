#requires -Version 5.1
# traceCORE 7.2 - bridge between the app window (traceCORE.exe, the mockup screens in WebView2) and the engine.
# The window sends {cmd, args}; Invoke-UiCommand runs one of the commands below and returns JSON.
# Only the commands listed in $script:UiCommands can be called. Long work (an incident trace, the preflight)
# runs in its own traceCORE.exe worker process, exactly as the wizard starts it, so closing the window never stops it.

Set-StrictMode -Version 2.0
$script:UiHere=[IO.Path]::GetDirectoryName($PSCommandPath)
. (Join-Path $script:UiHere 'V72-Diag.ps1')
. (Join-Path $script:UiHere 'V75-Platform.ps1')
. (Join-Path $script:UiHere 'V75-Collect.ps1')
. (Join-Path $script:UiHere 'V75-Exposure.ps1')
. (Join-Path $script:UiHere 'V75-Drive.ps1')
. (Join-Path $script:UiHere 'V75-CaseStore.ps1')
. (Join-Path $script:UiHere 'V75-CaseCrypt.ps1')
. (Join-Path $script:UiHere 'V75-Leads.ps1')
. (Join-Path $script:UiHere 'V75-Investigate.ps1')
. (Join-Path $script:UiHere 'V75-Reports.ps1')
. (Join-Path $script:UiHere 'GUI-Helpers.ps1')
. (Join-Path $script:UiHere 'Case-Progress.ps1')
. (Join-Path $script:UiHere 'V5-Forensic.ps1')
. (Join-Path $script:UiHere 'V72-Components.ps1')
. (Join-Path $script:UiHere 'V72-Pack.ps1')
. (Join-Path $script:UiHere 'V72-Exceptions.ps1')
. (Join-Path $script:UiHere 'V72-Mail.ps1')
. (Join-Path $script:UiHere 'V72-Cases.ps1')
. (Join-Path $script:UiHere 'V72-Updates.ps1')
. (Join-Path $script:UiHere 'V74-Trust.ps1')
. (Join-Path $script:UiHere 'V74-HealthUi.ps1')
. (Join-Path $script:UiHere 'V74-UsageUi.ps1')
. (Join-Path $script:UiHere 'V74-EvidenceUi.ps1')
. (Join-Path $script:UiHere 'V74-OfflineUi.ps1')
. (Join-Path $script:UiHere 'V74-CaseTimelineUi.ps1')
. (Join-Path $script:UiHere 'V75-Definitions.ps1')

function Get-UiDataRoot {
    # Where Reports, Cases and the case inputs live: the drive root next to traceCORE.exe (RAR_DATA), or the app folder.
    if($env:RAR_DATA -and (Test-Path -LiteralPath $env:RAR_DATA)){return $env:RAR_DATA.TrimEnd('\','/')}
    return $script:UiHere
}
function Test-UiAdmin {if((Get-UiHostOs) -ne 'windows'){try{return ([string](& id -u 2>$null)).Trim() -eq '0'}catch{return $false}};try{return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)}catch{return $false}}
function Get-UiProp {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N]){return $O.$N};return $D}

function Start-UiWorker {
    # Runs a script hidden: through traceCORE.exe --worker when the app started us (Task Manager shows traceCORE),
    # otherwise through Windows PowerShell. Returns the process.
    param([string]$Script,[string[]]$Arguments=@())
    $path=Join-Path $script:UiHere $Script
    $info=New-Object System.Diagnostics.ProcessStartInfo
    if($env:RAR_HOST_EXE -and (Test-Path -LiteralPath $env:RAR_HOST_EXE)){
        $info.FileName=$env:RAR_HOST_EXE;$info.Arguments='--worker '+(Quote-GuiArgument $path)+' '+(($Arguments | ForEach-Object {Quote-GuiArgument $_}) -join ' ')
    }elseif((Get-UiHostOs) -ne 'windows'){
        # macOS and Linux (7.5): the same PowerShell 7 that runs this bridge (the drive's own copy when the native host found one).
        $ps=$env:TC_PWSH;if(-not $ps){try{$ps=[Diagnostics.Process]::GetCurrentProcess().MainModule.FileName}catch{$ps='pwsh'}}
        $info.FileName=$ps;$info.Arguments='-NoProfile -NonInteractive -File '+(Quote-GuiArgument $path)+' '+(($Arguments | ForEach-Object {Quote-GuiArgument $_}) -join ' ')
    }else{
        $info.FileName=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $info.Arguments='-NoProfile -ExecutionPolicy Bypass -File '+(Quote-GuiArgument $path)+' '+(($Arguments | ForEach-Object {Quote-GuiArgument $_}) -join ' ')
    }
    $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.WorkingDirectory=$script:UiHere
    Write-RarLog 'Info' 'Worker' ('Starting '+$Script) @{Arguments=$info.Arguments}
    return [System.Diagnostics.Process]::Start($info)
}

# ---------------------------------------------------------------- home
function Get-UiInfo {
    $root=Get-UiDataRoot
    $di=$null;try{$di=New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($root))}catch{}
    $ed='Public';$edPath=Join-Path $script:UiHere 'edition.json';if(Test-Path -LiteralPath $edPath){try{$e=Get-Content -LiteralPath $edPath -Raw | ConvertFrom-Json;if([string](Get-UiProp $e 'Edition' '') -like 'Internal*'){$ed='Internal'}}catch{}}
    $sys='Not linked';try{$s=@(Get-TcComponentStatus | Where-Object {$_.Id -eq 'sysinternals'});if($s.Count){$sys=[string]$s[0].Status}}catch{}
    $recent=@(Get-UiReports | Select-Object -First 4);if($recent.Count -eq 1){$recent=,$recent[0]}
    [pscustomobject]@{
        Computer=$env:COMPUTERNAME;User=($env:USERDOMAIN+'\'+$env:USERNAME);Admin=(Test-UiAdmin);Edition=$ed;Version=(Get-TcAppVersion -Short)
        DriveFormat=$(if($di){[string]$di.DriveFormat}else{''});FreeGB=$(if($di){[math]::Round($di.AvailableFreeSpace/1GB,1)}else{0});SizeGB=$(if($di){[math]::Round($di.TotalSize/1GB,1)}else{0})
        DataRoot=$root;AppRoot=$script:UiHere;Sysinternals=$sys;Verified=[string]$env:RAR_VERIFIED;Recent=$recent;Host=[bool]$env:RAR_HOST_EXE
    }
}
function Get-UiReports {
    # Case, health, usage, evidence and offline results in Reports, newest first (folders only; nothing is opened).
    $rep=Join-Path (Get-UiDataRoot) 'Reports'
    if(-not (Test-Path -LiteralPath $rep)){return @()}
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($d in @(Get-ChildItem -LiteralPath $rep -Directory -ErrorAction SilentlyContinue | Where-Object {$_.Name -notlike '_*' -and $_.Name -notin 'Preflight','Toolkit-Check'} | Sort-Object LastWriteTime -Descending | Select-Object -First 60)){
        $kind=switch -Regex ($d.Name){'^Case_'{'INCIDENT TRACE'}'^Health'{'HEALTH'}'^Usage'{'USAGE'}'^Evidence'{'EVIDENCE'}'^Offline'{'OFFLINE'}'^Diagnostics'{'DIAGNOSTICS'}default{'FOLDER'}}
        $pdf=@(Get-ChildItem -LiteralPath $d.FullName -File -Filter '*.pdf' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1)
        $zips=@(Get-ChildItem -LiteralPath $d.FullName -File -Filter 'Evidence-*.zip' -ErrorAction SilentlyContinue);$zb=0L;foreach($z in $zips){$zb+=$z.Length}
        $res=$null;$rp=Join-Path $d.FullName 'result.json';if(Test-Path -LiteralPath $rp){try{$res=Get-Content -LiteralPath $rp -Raw | ConvertFrom-Json}catch{}}
        $out.Add([pscustomobject]@{Kind=$kind;Name=$d.Name;Path=$d.FullName;When=$d.LastWriteTime.ToString('MMM d, h:mm tt',[Globalization.CultureInfo]::InvariantCulture);Pdf=$(if($pdf.Count){$pdf[0].FullName}else{''})
            Zips=$zips.Count;ZipMB=[math]::Round($zb/1MB);Status=[string](Get-UiProp $res 'Status' '')})
    }
    return $out.ToArray()
}

# ---------------------------------------------------------------- incident trace
function Get-UiProfiles {
    $profiles=@()
    try{
        foreach($d in @(Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive 'Users') -Directory -Force -ErrorAction Stop | Where-Object {$_.Name -notin @('Public','Default','Default User','All Users','defaultuser0','WDAGUtilityAccount') -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -and (Test-Path -LiteralPath (Join-Path $_.FullName 'NTUSER.DAT'))})){
            $last=$d.LastWriteTime;try{$last=(Get-Item -LiteralPath (Join-Path $d.FullName 'NTUSER.DAT') -Force -ErrorAction Stop).LastWriteTime}catch{}
            $profiles+=[pscustomobject]@{Name=$d.Name;Path=$d.FullName;Last=$last.ToString('yyyy-MM-dd')}
        }
    }catch{}
    return @($profiles | Sort-Object Last -Descending)
}
function Get-UiTraceChecks {
    # The wizard's check list (same keys), with whether each one can run on this computer and why not.
    param([bool]$HasBank=$false,[int]$UserCount=1)
    $bundle=Join-Path $script:UiHere 'tools\Forensic-Bundle';$kit=Test-Path -LiteralPath (Join-Path $bundle 'Payload-SHA256.json')
    $zip=$null;foreach($z in @((Join-Path $script:UiHere 'tools\Windows-Forensic-Tools-Bundle.zip'))){if(Test-Path -LiteralPath $z){$zip=$z}}
    $admin=Test-UiAdmin
    $free=Get-TcFreeBytes (Get-UiDataRoot);$pf=0L;try{$pf=(Get-Item -LiteralPath (Join-Path $env:SystemDrive 'pagefile.sys') -Force -ErrorAction Stop).Length}catch{}
    $blocked=@{};if($kit){try{$blocked=Test-V5ToolReadable $bundle}catch{}}
    $list=New-Object 'System.Collections.Generic.List[object]'
    $add={param($Id,$Name,$Plain,$Ready,$Why) $list.Add([pscustomobject]@{Id=$Id;Name=$Name;Plain=$Plain;Ready=$Ready;Why=$Why})}
    & $add 'Addons' 'Banking-compromise checks' 'Browsers, all users, remote tools, ClickFix, proxies, known-bad files, RSA app (needed by most checks below)' $true $(if($HasBank){''}else{'No bank log: RSA review off'})
    & $add 'Deep' 'Deep collection' 'Shadow copies for locked files, logged-off users, Sysinternals (all logged)' $admin $(if($admin){''}else{'Needs administrator'})
    $mcr=$null;try{$mcr=Test-TcMemoryCapture (Get-UiDataRoot) $admin}catch{}
    & $add 'MemoryCapture' 'Memory capture (RAM)' 'Copies all of memory to the drive with WinPmem, after live response. Loads a signed driver for the capture and removes it after; Windows records that (System 7045). Off unless you choose it.' $(if($null -ne $mcr){[bool]$mcr.Ready}else{$false}) $(if($null -ne $mcr){[string]$mcr.Why}else{'Not available'})
    foreach($m in (Get-V5ModuleCatalog)){
        $ok=$true;$why=''
        if(-not $kit){$ok=$false;$why=$(if($zip){'Toolkit not set up'}else{'Toolkit missing'})}
        elseif($blocked.ContainsKey($m.Id) -and $blocked[$m.Id]){$ok=$false;$why=[string]$blocked[$m.Id]}
        elseif($m.NeedsAdmin -and -not $admin){$ok=$false;$why='Needs administrator'}
        elseif($m.Id -eq 'MemoryRemnants' -and $pf -gt 0 -and $free -ge 0 -and $free -lt ($pf*1.3+3GB)){$ok=$false;$why=('Needs '+[math]::Round(($pf*1.3+3GB)/1GB)+' GB free')}
        elseif($m.Id -eq 'Communications' -and $UserCount -lt 1){$why='Pick a user (step 1)'}
        & $add $m.Id ($m.Step -replace '\s*\(.*\)$','') $m.Plain $ok $why
    }
    & $add 'Defender' 'Current Defender scan' 'Built-in Microsoft Defender custom scan of the folder below (no clean-up requested)' $true ''
    & $add 'Yara' 'Current YARA scan' 'Bundled YARA rules (about 1,800 malware rules) on the folder below' $true ''
    & $add 'Evtx' 'Save original event logs (.evtx)' 'Original Windows log files for authorities' $true ''
    & $add 'Package' 'Compress and seal evidence' 'Packed into ZIPs as the run goes (about 85% smaller); SHA-256 for every file; chain of custody' $true ''
    return $list.ToArray()
}
function Get-UiTraceSetup {
    $admin=Test-UiAdmin;$free=Get-TcFreeBytes (Get-UiDataRoot)
    # 7.3: inputs come from the open case's matter, never from a shared folder; no case = nothing pre-filled.
    $oc=$null;try{$oc=Get-TcOpenCase}catch{}
    $bank='';$stm='';$terms='';$saveTo=Join-Path (Get-UiDataRoot) 'Reports';$caseName='';$mismatch=''
    if($null -ne $oc){
        $saveTo=Join-Path $oc.CaseObj.Path 'runs';$caseName=[string]$oc.CaseObj.Name;$mismatch=Test-TcRunMatchesCase $oc
        $uses=@(Get-TcCaseProp $oc.CaseObj 'Uses' @())
        foreach($src in @(Get-TcSources $oc.MatterObj.Path)){
            if($uses -notcontains [string]$src.Code){continue}
            $f=Join-Path (Join-Path $oc.MatterObj.Path 'sources') ([string]$src.File)
            if(-not $bank -and [string]$src.Type -eq 'SignIn' -and $f -like '*.csv'){$bank=$f}
            if(-not $stm -and [string]$src.Type -eq 'Statement' -and $f -like '*.csv'){$stm=$f}
        }
        if($null -ne $oc.Client){$p=$oc.Client.Profile;$terms=(@($p.Banks)+@($p.BankDomains)+@($p.Vendors)+@($p.VendorDomains)+@($p.Approvers) | Where-Object {$_}) -join '; '}
    }
    [pscustomobject]@{
        Case=$caseName;CaseMismatch=$mismatch;Terms=$terms
        Users=@(Get-UiProfiles);Checks=@(Get-UiTraceChecks);Admin=$admin;FreeGB=[math]::Round($free/1GB,1)
        SaveTo=$saveTo;ScanFolder=$(if($env:USERPROFILE){Join-Path $env:USERPROFILE 'Downloads'}else{''})
        BankDefault=$bank;StatementsDefault=$stm
        Kit=(Test-Path -LiteralPath (Join-Path $script:UiHere 'tools\Forensic-Bundle\Payload-SHA256.json'))
        Presets=@{Quick=@('Addons','Evtx','Package');Bank=@('Addons','Deep','RawNtfs','MftTimeline','SrumCheck','Hindsight','SqliteCarve','SqleParse','CacheDecode','Communications','Evtx','Package');Full=@('Addons','Deep','RawNtfs','MftTimeline','SrumCheck','Hindsight','SqliteCarve','SqleParse','CacheDecode','Communications','MemoryRemnants','Defender','Yara','Evtx','Package')}
    }
}
function Resolve-UiTraceOptions {
    # Same rules as the wizard: dependencies added, period checked, paths checked.
    param($A)
    $on=New-Object 'System.Collections.Generic.HashSet[string]';foreach($k in @(Get-UiProp $A 'Checks' @())){[void]$on.Add([string]$k)}
    $need=@{MftTimeline=@('RawNtfs');MemoryRemnants=@('RawNtfs');SqliteCarve=@('SqleParse','Addons');Hindsight=@('Addons');SqleParse=@('Addons');CacheDecode=@('Addons');Deep=@('Addons')}
    $added=@();for($pass=0;$pass -lt 2;$pass++){foreach($k in @($need.Keys)){if($on.Contains($k)){foreach($d in $need[$k]){if(-not $on.Contains($d)){[void]$on.Add($d);$added+=$d}}}}}
    $whole=[bool](Get-UiProp $A 'Whole' $true);$inv=[Globalization.CultureInfo]::InvariantCulture
    $sd=[datetime]::ParseExact([string]$A.From,'yyyy-MM-dd',$inv);$ed=[datetime]::ParseExact([string]$A.To,'yyyy-MM-dd',$inv)
    $tf=[string](Get-UiProp $A 'FromTime' '00:00');$tt=[string](Get-UiProp $A 'ToTime' '00:00')
    $st=[datetime]::ParseExact($(if($tf -match '^\d{1,2}:\d\d$'){$tf.PadLeft(5,'0')}else{'00:00'}),'HH:mm',$inv);$et=[datetime]::ParseExact($(if($tt -match '^\d{1,2}:\d\d$'){$tt.PadLeft(5,'0')}else{'00:00'}),'HH:mm',$inv)
    $w=Get-GuiWindow $sd $ed $st $et $whole
    $mods=@(Get-V5ModuleCatalog | ForEach-Object {$_.Id} | Where-Object {$on.Contains($_)})
    $bank=([string](Get-UiProp $A 'Bank' '')).Trim();$stm=([string](Get-UiProp $A 'Statements' '')).Trim()
    if($bank -and -not (Test-Path -LiteralPath $bank)){throw 'The bank login log file was not found. Fix the path or clear the box.'}
    if($stm -and -not (Test-Path -LiteralPath $stm)){throw 'The statements file was not found. Fix the path or clear the box.'}
    $scan=([string](Get-UiProp $A 'ScanFolder' '')).Trim()
    if(($on.Contains('Defender') -or $on.Contains('Yara')) -and -not (Test-Path -LiteralPath $scan -PathType Container)){throw 'Choose an existing scan folder for the current scans, or untick them.'}
    [pscustomobject]@{On=$on;Added=$added;Window=$w;Mods=$mods;Bank=$bank;Statements=$stm;Scan=$scan;Users=@(Get-UiProp $A 'Users' @())}
}
function Start-UiPreflight {
    param($A)
    # 7.2.1: one preflight at a time. Repeated clicks used to start one each (8 in 10 seconds on the first test); they
    # fought over the same files and their results replaced each other on screen. A running one is returned instead.
    $pre=Join-Path (Get-UiDataRoot) 'Reports\Preflight'
    if(Test-Path -LiteralPath $pre){
        foreach($d in @(Get-ChildItem -LiteralPath $pre -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 3)){
            $rp=Join-Path $d.FullName 'result.json';$lk=Join-Path $d.FullName 'running.pid'
            if(-not (Test-Path -LiteralPath $rp) -and (Test-Path -LiteralPath $lk) -and $d.CreationTime -gt (Get-Date).AddMinutes(-15)){
                $alive=$false;try{$null=Get-Process -Id ([int](Get-Content -LiteralPath $lk -Raw)) -ErrorAction Stop;$alive=$true}catch{}
                if($alive){Write-RarLog 'Info' 'Preflight' ('Already running: '+$d.Name);return [pscustomobject]@{Result=$rp;Added=@();Reused=$true}}
            }
        }
    }
    $o=Resolve-UiTraceOptions $A
    $sel=[pscustomobject]@{MailTempCopy=[bool](Get-UiProp $A 'MailCopy' $true);Modules=@($o.Mods);Profiles=@($o.Users);BankPath=$o.Bank;StatementsPath=$o.Statements;OutputFolder=[string](Get-UiProp $A 'SaveTo' (Join-Path (Get-UiDataRoot) 'Reports'));Addons=$o.On.Contains('Addons');Deep=($o.On.Contains('Addons') -and $o.On.Contains('Deep'));Defender=$o.On.Contains('Defender');Yara=$o.On.Contains('Yara');ScanFolder=$o.Scan;Package=$o.On.Contains('Package')}
    $dir=Join-Path (Join-Path (Get-UiDataRoot) 'Reports\Preflight') ('Preflight_'+(Get-Date -Format 'yyyyMMdd_HHmmss'));[void](New-Item $dir -ItemType Directory -Force)
    $selPath=Join-Path $dir 'selection.json';$resPath=Join-Path $dir 'result.json'
    ConvertTo-Json -InputObject $sel -Depth 4 | Set-Content -LiteralPath $selPath -Encoding UTF8
    $wp=Start-UiWorker 'Preflight.ps1' @('-RequestPath',$selPath,'-ResultPath',$resPath)
    try{Set-Content -LiteralPath (Join-Path $dir 'running.pid') -Value ([string]$wp.Id) -Encoding ASCII}catch{}
    [pscustomobject]@{Result=$resPath;Added=@($o.Added);Reused=$false}
}
function Get-UiPreflight {
    param($A)
    $p=[string]$A.Result
    if(Test-Path -LiteralPath $p){try{$r=Get-Content -LiteralPath $p -Raw | ConvertFrom-Json;return [pscustomobject]@{Done=$true;Result=$r}}catch{}}
    $pg=$null;if(Test-Path -LiteralPath ($p+'.progress')){try{$pg=Get-Content -LiteralPath ($p+'.progress') -Raw | ConvertFrom-Json}catch{}}
    [pscustomobject]@{Done=$false;Percent=[int](Get-UiProp $pg 'Percent' 0);Note=[string](Get-UiProp $pg 'Note' '')}
}
function Start-UiTrace {
    # Builds the same request as the wizard (New-GuiJob) and starts Run-Collection.ps1 as a hidden worker.
    param($A)
    $o=Resolve-UiTraceOptions $A
    $v5=[pscustomobject]@{Modules=@($o.Mods);Profiles=@($o.Users);StatementsPath=$o.Statements;FocusTimes=([string](Get-UiProp $A 'Times' '')).Trim();ToolTimeoutMinutes=[int](Get-UiProp $A 'Limit' 30);KeepPagefileCopy=[bool](Get-UiProp $A 'KeepPage' $false);MailTerms=([string](Get-UiProp $A 'Terms' '')).Trim();MailTempCopy=[bool](Get-UiProp $A 'MailCopy' $true)}
    $case=[pscustomobject]@{CaseNumber=[string](Get-UiProp $A 'Case' '');Examiner=[string](Get-UiProp $A 'Examiner' '');Notes=[string](Get-UiProp $A 'Notes' '');RunAddons=$o.On.Contains('Addons');DeepCollection=($o.On.Contains('Addons') -and $o.On.Contains('Deep'));CreatePackage=$o.On.Contains('Package');BankSessionsPath=$o.Bank;V5=$v5;Preset=[string](Get-UiProp $A 'Preset' 'Custom')}
    $case | Add-Member -NotePropertyName MemoryCapture -NotePropertyValue ([bool]$o.On.Contains('MemoryCapture')) -Force
    # 7.3: a run that does not fit the open case is stopped until the examiner confirms it.
    $oc=$null;try{$oc=Get-TcOpenCase}catch{}
    Assert-TcCollectAllowed $oc
    $mismatchOk=$false
    if($null -ne $oc -and -not [bool](Get-UiProp $A 'ConfirmMismatch' $false)){$why=Test-TcRunMatchesCase $oc;if($why){throw ('CASE MISMATCH: '+$why+' Open the right case, or confirm that this run belongs to it.')}}
    elseif($null -ne $oc){$mismatchOk=[bool](Test-TcRunMatchesCase $oc)}
    $saveTo=[string](Get-UiProp $A 'SaveTo' '');if(-not $saveTo){$saveTo=$(if($null -ne $oc){Join-Path $oc.CaseObj.Path 'runs'}else{Join-Path (Get-UiDataRoot) 'Reports'})};[void](New-Item -ItemType Directory -Force -Path $saveTo)
    $job=New-GuiJob $o.Window $saveTo $o.On.Contains('Evtx') 10000 1500 $o.On.Contains('Defender') $o.On.Contains('Yara') $o.Scan 15 $case
    $pre=[string](Get-UiProp $A 'PreflightResult' '');if($pre -and (Test-Path -LiteralPath $pre)){try{Copy-Item -LiteralPath $pre -Destination (Join-Path $job.Folder 'preflight.json') -Force}catch{}}
    $p=Start-UiWorker 'Run-Collection.ps1' @('-RequestPath',$job.RequestPath)
    Write-RarLog 'Info' 'Trace' ('Incident trace started: '+$job.Folder) @{Pid=$p.Id;Checks=(@($o.On) -join ',')}
    if($null -ne $oc){$itp=@(Get-TcClientItProfiles ([string](Get-TcCaseProp $oc.MatterObj 'ClientId' '')));$itc=Get-TcItCatalog;[void](Add-TcCustody $oc.CaseObj.Path 'IT profiles applied' ($(if($itp.Count){(@($itp | ForEach-Object {$_.Name+' ('+$_.Source+' '+$_.Version+')'}) -join '; ')}else{'none'})+'; app catalog '+$itc.Version+$(if($itc.ElementalVersion){' + Elemental '+$itc.ElementalVersion}else{''})) 'Tools in these profiles are marked Your IT only when their instance or publisher matches')}
    if($null -ne $oc){[void](Add-TcCustody $oc.CaseObj.Path 'Collection started' ('Incident trace on '+$env:COMPUTERNAME+' into '+$job.Folder+'; checks: '+(@($o.On) -join ', ')) $(if($mismatchOk){'Examiner confirmed this computer belongs to the case although its name differs'}else{''}))}
    if($null -ne $oc){try{[void](Add-TcDefinitionPin $oc.CaseObj.Path 'Incident trace started')}catch{}}
    [pscustomobject]@{Folder=$job.Folder;Pid=$p.Id;Added=@($o.Added);Window=$o.Window.Preview}
}
function Get-UiTraceProgress {
    # 7.2.1: Windows PowerShell 5.1 hands back a JSON array as ONE object when piped straight into @(); reading it that way
    # made the progress page show nothing. The file is read into a variable first and unrolled (one extra level too).
    param($A)
    $folder=[string]$A.Folder
    $pp=Join-Path $folder 'progress.json';$rows=@();$sub=$null
    if(Test-Path -LiteralPath $pp){try{$parsed=Get-Content -LiteralPath $pp -Raw -ErrorAction Stop | ConvertFrom-Json;$rows=@($parsed | ForEach-Object {$_} | Where-Object {$null -ne $_ -and $_.PSObject.Properties['Step']})}catch{}}
    if(Test-Path -LiteralPath ($pp+'.sub')){try{$sub=Get-Content -LiteralPath ($pp+'.sub') -Raw -ErrorAction Stop | ConvertFrom-Json}catch{}}
    $sum=if($rows.Count){Get-CaseProgressSummary $rows $sub (Get-Date)}else{$null}
    $res=$null;$rp=Join-Path $folder 'result.json';if(Test-Path -LiteralPath $rp){try{$res=Get-Content -LiteralPath $rp -Raw | ConvertFrom-Json}catch{}}
    $alive=$true;$pid0=[int](Get-UiProp $A 'Pid' 0);if($pid0){try{$null=Get-Process -Id $pid0 -ErrorAction Stop}catch{$alive=$false}}
    $tail='';$lp=Join-Path $folder 'collection.log';if(Test-Path -LiteralPath $lp){try{$tail=((Get-Content -LiteralPath $lp -Tail 10 -ErrorAction Stop | Where-Object {$_.Trim()}) -join "`n")}catch{}}
    [pscustomobject]@{Summary=$sum;Result=$res;Alive=$alive;Log=$tail
        Left=$(if($sum){Format-CaseDuration $sum.SecondsLeft}else{''});Report=[string](Get-UiProp $res 'ReportPath' '')}
}

# ---------------------------------------------------------------- components (7.2.2: in the app's own Settings)
function Get-UiComponents {
    $edf=Join-Path (Get-TcRoot) 'edition.json';$edition='Public';try{$edition=[string](Get-Content -LiteralPath $edf -Raw | ConvertFrom-Json).Edition}catch{}
    $items=@(Get-TcComponentStatus | ForEach-Object {
        $c=$_.Item
        [pscustomobject]@{Id=$_.Id;Name=$_.Name;Maker=$_.Maker;Policy=$_.Policy;Status=$_.Status;Detail=$_.Detail;Licence=$_.Licence;Page=$_.Page;UsedBy=$_.UsedBy;Purpose=$_.Purpose
            Why=[string](Get-UiProp $c 'why' '');Terms=[string](Get-UiProp $c 'terms' '');Signer=[string](Get-UiProp $c 'signer' '')
            Host=$(try{([Uri][string]@($c.files)[0].url).Host}catch{''});Files=@(@(Get-UiProp $c 'files' @()) | ForEach-Object {[string]$_.name})
            Parts=@(@(Get-UiProp $c 'parts' @()) | ForEach-Object {[pscustomobject]@{part=[string]$_.part;step=[string]$_.step;reads=[string]$_.reads;gives=[string]$_.gives}})}
    })
    [pscustomobject]@{Edition=$edition;Items=$items;AllowDownload=[bool](Get-UiProp (Get-TcSettings) 'AllowDownloads' $true)}
}
function Invoke-UiComponentDownload {
    param($A)
    if(-not [bool](Get-UiProp $A 'Accept' $false)){throw 'Tick "I accept the maker''s licence terms" first.'}
    $r=Invoke-TcComponentDownload -Id ([string]$A.Id) -TermsAccepted
    Write-RarLog 'Info' 'Components' ('Downloaded and linked '+[string]$A.Id)
    [pscustomobject]@{Result=$r;List=(Get-UiComponents)}
}
function Invoke-UiComponentLink {
    # Link files: a Windows file picker for the programs, a folder holding them or the maker's ZIP.
    param($A)
    if(-not [bool](Get-UiProp $A 'Accept' $false)){throw 'Tick "I accept the maker''s licence terms" first.'}
    Add-Type -AssemblyName System.Windows.Forms
    $paths=@()
    if([bool](Get-UiProp $A 'Folder' $false)){$d=New-Object System.Windows.Forms.FolderBrowserDialog;$d.Description='Choose the folder that holds the programs';if($d.ShowDialog() -eq 'OK'){$paths=@($d.SelectedPath)}}
    else{$d=New-Object System.Windows.Forms.OpenFileDialog;$d.Multiselect=$true;$d.Title='Choose the programs, or the ZIP from the maker';$d.Filter='Programs and archives|*.exe;*.dll;*.pyd;*.zip;*.gz;*.whl|All files|*.*';if($d.ShowDialog() -eq 'OK'){$paths=@($d.FileNames)}}
    if(-not $paths.Count){return [pscustomobject]@{Cancelled=$true;List=(Get-UiComponents)}}
    $r=Add-TcComponentFiles -Id ([string]$A.Id) -Paths $paths -TermsAccepted
    [pscustomobject]@{Result=$r;List=(Get-UiComponents)}
}

function Get-UiActiveTrace {
    # 7.2.1: a run keeps going when the window closes. When the app opens again it finds that run (its collector
    # process and case folder) so the progress page and the Stop run button are back.
    $out=@()
    try{
        $procs=@(Get-CimInstance Win32_Process -Filter "Name='traceCORE.exe' OR Name='powershell.exe'" -ErrorAction Stop | Where-Object {$_.CommandLine -and $_.CommandLine -match 'Run-Collection\.ps1'})
        foreach($p in $procs){
            if($p.CommandLine -match '-RequestPath"?\s+"?([^"]+request\.json)'){
                $req=$Matches[1];$folder=Split-Path $req -Parent
                if(-not (Test-Path -LiteralPath $folder) -or (Test-Path -LiteralPath (Join-Path $folder 'result.json'))){continue}
                $case='';try{$q=Get-Content -LiteralPath $req -Raw | ConvertFrom-Json;$case=[string](Get-UiProp $q 'CaseNumber' '')}catch{}
                $started='';try{$started=$p.CreationDate.ToString('yyyy-MM-ddTHH:mm:ss')}catch{}
                $out+=[pscustomobject]@{Folder=$folder;Pid=[int]$p.ProcessId;Case=$case;Started=$started}
            }
        }
    }catch{Write-RarError $_ 'Finding a running incident trace' $true}
    return [pscustomobject]@{Items=@($out)}
}
function Get-UiChildTree {
    param([int]$Id)
    $all=@(Get-CimInstance Win32_Process -Property ProcessId,ParentProcessId,Name -ErrorAction SilentlyContinue)
    $out=New-Object 'System.Collections.Generic.List[object]';$queue=New-Object 'System.Collections.Generic.Queue[int]';$queue.Enqueue($Id)
    while($queue.Count){$p=$queue.Dequeue();foreach($c in @($all | Where-Object {$_.ParentProcessId -eq $p})){if($c.ProcessId -ne $PID){$out.Add($c);$queue.Enqueue([int]$c.ProcessId)}}}
    return $out.ToArray()
}
function Stop-UiTrace {
    # 7.2.1: the Stop run button. Ends the collector and every tool it started (MFTECmd, Hindsight, Python ...),
    # marks the steps (the running one "Stopped", the rest "Not run"), writes result.json as Stopped, moves any
    # unfinished tool working folder into the case, and records who stopped it and when. Evidence already
    # collected stays in the case folder exactly as it is; nothing is deleted.
    param($A)
    $folder=[IO.Path]::GetFullPath([string]$A.Folder);$id=[int](Get-UiProp $A 'Pid' 0)
    if(-not $folder.StartsWith([IO.Path]::GetFullPath((Join-Path (Get-UiDataRoot) 'Reports')),[StringComparison]::OrdinalIgnoreCase) -and -not (Test-Path -LiteralPath (Join-Path $folder 'request.json'))){throw 'Not an incident trace folder.'}
    $when=Get-Date;$by=[Environment]::UserName
    try{Set-Content -LiteralPath (Join-Path $folder 'stop.request') -Value ($when.ToString('yyyy-MM-dd HH:mm:ss')+' '+$by) -Encoding UTF8}catch{}
    $killed=@()
    if($id){
        $kids=@(Get-UiChildTree $id)
        foreach($k in @($kids | Sort-Object ProcessId -Descending)){try{Stop-Process -Id $k.ProcessId -Force -ErrorAction Stop;$killed+=($k.Name+' '+$k.ProcessId)}catch{}}
        try{Stop-Process -Id $id -Force -ErrorAction Stop;$killed+=('collector '+$id)}catch{}
        for($i=0;$i -lt 20;$i++){try{$null=Get-Process -Id $id -ErrorAction Stop;Start-Sleep -Milliseconds 250}catch{break}}
    }
    $pp=Join-Path $folder 'progress.json';$stopped=''
    if(Test-Path -LiteralPath $pp){
        try{
            $parsed=Get-Content -LiteralPath $pp -Raw | ConvertFrom-Json;$rows=@($parsed | ForEach-Object {$_} | Where-Object {$null -ne $_ -and $_.PSObject.Properties['Step']});$now=$when.ToString('yyyy-MM-dd HH:mm:ss')
            foreach($r in $rows){
                if($r.Status -eq 'Running'){foreach($kv in @(@('Status','Failed'),@('Ended',$now),@('Detail',('Stopped by '+$by+' at '+$when.ToString('HH:mm')+'. What this step had collected is kept.')))){$r | Add-Member -NotePropertyName $kv[0] -NotePropertyValue $kv[1] -Force};$stopped=[string]$r.Step}
                elseif($r.Status -eq 'Waiting'){foreach($kv in @(@('Status','Skipped'),@('Detail','Not run: the incident trace was stopped.'))){$r | Add-Member -NotePropertyName $kv[0] -NotePropertyValue $kv[1] -Force}}
            }
            [IO.File]::WriteAllText($pp,(ConvertTo-Json -InputObject $rows -Depth 4),[Text.Encoding]::UTF8)
            Remove-Item -LiteralPath ($pp+'.sub') -Force -ErrorAction SilentlyContinue
        }catch{Write-RarError $_ 'Stop: progress' $true}
    }
    # Unfinished browser-tool runs work in Reports\_w (short paths); keep them with the case.
    $w=Join-Path (Get-UiDataRoot) 'Reports\_w';$moved=0
    if(Test-Path -LiteralPath $w){
        $runDir=@(Get-ChildItem -LiteralPath $folder -Directory -ErrorAction SilentlyContinue | Where-Object {$_.Name -match '^(IncidentTrace|RemoteAccess)_'} | Select-Object -First 1)
        if($runDir.Count){$dest=Join-Path $runDir[0].FullName 'forensic-v5\unfinished-tool-runs';[void](New-Item -ItemType Directory -Force -Path $dest)
            foreach($d in @(Get-ChildItem -LiteralPath $w -Directory -ErrorAction SilentlyContinue)){try{Move-Item -LiteralPath $d.FullName -Destination $dest -Force -ErrorAction Stop;$moved++}catch{}}}
    }
    $text=('Stopped by '+$by+' at '+$when.ToString('yyyy-MM-dd HH:mm:ss')+$(if($stopped){' during "'+$stopped+'"'}else{''})+'. The evidence collected up to then is kept in this folder; no master PDF was made.')
    try{Add-Content -LiteralPath (Join-Path $folder 'collection.log') -Value ('STOPPED: '+$text+' Processes ended: '+($killed -join ', ')) -Encoding UTF8}catch{}
    try{Write-GuiResult $folder 'Stopped' '' $text}catch{}
    try{Copy-TcExceptionsToCase $folder 'end'}catch{}
    Write-RarLog 'Warn' 'Trace' ('Incident trace stopped: '+$folder) @{Step=$stopped;Ended=$killed;MovedToolRuns=$moved}
    [pscustomobject]@{Stopped=$true;Step=$stopped;Text=$text;Ended=$killed.Count}
}

# ---------------------------------------------------------------- shell actions
function Open-UiPath {
    # Opens a file or folder in Explorer or its own app - only inside this drive's data or app folders.
    param($A)
    $p=[IO.Path]::GetFullPath([string]$A.Path)
    $ok=$false;foreach($r in @((Get-UiDataRoot),$script:UiHere)){if($p.StartsWith([IO.Path]::GetFullPath($r),[StringComparison]::OrdinalIgnoreCase)){$ok=$true}}
    if(-not $ok){throw 'Only files on this drive can be opened from here.'}
    if(-not (Test-Path -LiteralPath $p)){throw ('Not found: '+$p)}
    $hos=Get-UiHostOs
    if($hos -ne 'windows'){
        # macOS and Linux: the system opens it (Finder / the file manager); a selected item opens its folder.
        $t=$(if([bool](Get-UiProp $A 'Select' $false) -and -not (Test-Path -LiteralPath $p -PathType Container)){Split-Path $p -Parent}else{$p})
        $psi=New-Object Diagnostics.ProcessStartInfo $(if($hos -eq 'macos'){'/usr/bin/open'}else{'xdg-open'});$psi.ArgumentList.Add($t);$psi.UseShellExecute=$false
        [void][Diagnostics.Process]::Start($psi);return $true
    }
    if([bool](Get-UiProp $A 'Select' $false)){Start-Process -FilePath explorer.exe -ArgumentList ('/select,"'+$p+'"')}else{Start-Process -FilePath $p}
    return $true
}
function Open-UiPrivacySettings {
    # macOS: System Settings at Privacy & Security > Full Disk Access, so the examiner can add traceCORE. Nothing else.
    if((Get-UiHostOs) -ne 'macos'){throw 'Full Disk Access is a macOS setting.'}
    $psi=New-Object Diagnostics.ProcessStartInfo '/usr/bin/open';$psi.ArgumentList.Add('x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles');$psi.UseShellExecute=$false
    [void][Diagnostics.Process]::Start($psi);return $true
}
function Open-UiClassic {
    # Screens not yet moved into the new window open their current window (same engine).
    param($A)
    $allowed=@('Health-Wizard.ps1','Usage-Wizard.ps1','Evidence-Wizard.ps1','Case-Timeline.ps1','PE-Start.ps1','Settings.ps1','Case-Wizard.ps1')
    $s=[string]$A.Script;if($allowed -notcontains $s){throw 'Not an app window.'}
    $path=Join-Path $script:UiHere $s
    if($env:RAR_HOST_EXE -and (Test-Path -LiteralPath $env:RAR_HOST_EXE)){Start-Process -FilePath $env:RAR_HOST_EXE -ArgumentList @('--window',('"'+$path+'"'))}
    else{Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -ArgumentList @('-NoProfile','-STA','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File',('"'+$path+'"'))}
    return $true
}

$script:UiCommands=@{
    capabilities={param($a) Get-UiCapabilities}
    expGet={param($a) Get-UiExposure $a};expCatalog={param($a) Invoke-UiExpCatalog $a};expDomain={param($a) Invoke-UiExpDomain $a};expCves={param($a) Invoke-UiExpCves $a};expPolicy={param($a) Invoke-UiExpPolicy $a};expPreview={param($a) Get-UiExpPreview $a};expLookup={param($a) Invoke-UiExpLookup $a};expFinding={param($a) Invoke-UiExpFinding $a}
    collectSetup={param($a) Get-UiCollectSetup $a};collectStart={param($a) Invoke-UiCollectStart $a};collectStatus={param($a) Get-UiCollectStatus $a};collectStop={param($a) Invoke-UiCollectStop $a};collectResult={param($a) Get-UiCollectResult $a};collectPrivacy={Open-UiPrivacySettings}
    casePlan={param($a) Get-UiCasePlan $a};caseSetProfile={param($a) [void](Invoke-UiCaseSetProfile $a);Get-UiCasesJson};invChoices={Get-UiInvChoices}
    caseEncryptPlan={param($a) Invoke-UiCaseEncryptPlan $a};caseEncrypt={param($a) [void](Invoke-UiCaseEncrypt $a);Get-UiCasesJson};caseExpand={param($a) [void](Invoke-UiCaseExpand $a);Get-UiCasesJson}
    cryptStatus={Get-UiCryptStatus};cryptSetup={param($a) Invoke-UiCryptSetup $a};cryptConfirm={param($a) Invoke-UiCryptConfirm $a};cryptSaveRecovery={param($a) Invoke-UiCryptSaveRecovery $a};cryptRecover={param($a) Invoke-UiCryptRecover $a};cryptProgress={Get-UiCryptProgress}
    leads={param($a) Get-UiLeads $a};lead={param($a) Get-UiLead $a};leadMark={param($a) Invoke-UiLeadMark $a};leadFinding={param($a) Invoke-UiLeadFinding $a};leadSearch={param($a) Get-UiLeadSearch $a};matterInput={param($a) Invoke-UiMatterInput $a}
    reportPlan={param($a) Get-UiReportPlan $a};reportMake={param($a) Invoke-UiReportMake $a};caseReports={param($a) Get-UiCaseReports $a};reportVerify={param($a) Invoke-UiReportVerify $a};reportCopy={param($a) Invoke-UiReportCopy $a}
    caseHeartbeat={$o=Get-TcOpenCase;if($null -ne $o){[pscustomobject]@{Beat=(Update-TcCaseLockBeat $o.CaseObj.Path)}}else{[pscustomobject]@{Beat=$false}}};caseCheckDismiss={$p=Get-TcStoreCheckPath;if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Force};Get-UiCasesJson}
    driveSetup={Get-UiDriveSetup};driveZip={param($a) Invoke-UiDriveZip $a};drivePlan={param($a) Invoke-UiDrivePlan $a};driveCopy={param($a) Invoke-UiDriveCopyStart $a};driveJob={param($a) Get-UiDriveJob $a};driveJobStop={param($a) Invoke-UiDriveJobStop $a};driveRollback={param($a) Invoke-UiDriveRollback $a};driveRollbackCancel={Invoke-UiDriveRollbackCancel};driveTidy={param($a) Invoke-UiDriveTidy $a};drivePrepare={param($a) Invoke-UiDrivePrepareStart $a};driveEject={param($a) Invoke-UiDriveEject $a}
    info={Get-UiInfo};reports={[pscustomobject]@{Items=@(Get-UiReports)}};traceSetup={Get-UiTraceSetup}
    traceChecks={param($a) [pscustomobject]@{Items=@(Get-UiTraceChecks ([bool](Get-UiProp $a 'HasBank' $false)) ([int](Get-UiProp $a 'UserCount' 1)))}}
    preflightStart={param($a) Start-UiPreflight $a};preflightGet={param($a) Get-UiPreflight $a}
    traceStart={param($a) Start-UiTrace $a};traceProgress={param($a) Get-UiTraceProgress $a};traceStop={param($a) Stop-UiTrace $a};traceActive={Get-UiActiveTrace}
    open={param($a) Open-UiPath $a};classic={param($a) Open-UiClassic $a};diagnostics={Save-UiDiagnostics};diagSummary={Get-UiDiagnostics}
    healthSetup={Get-UiHealthSetup};healthStart={param($a) Invoke-UiHealthStart $a};healthStatus={param($a) Get-UiHealthStatus $a};healthStop={param($a) Invoke-UiHealthStop $a};healthResult={param($a) Get-UiHealthResult $a};healthRebuild={param($a) Invoke-UiHealthRebuild $a}
    usageSetup={Get-UiUsageSetup};usageStart={param($a) Invoke-UiUsageStart $a};usageStatus={param($a) Get-UiUsageStatus $a};usageStop={param($a) Invoke-UiUsageStop $a};usageResult={param($a) Get-UiUsageResult $a};usageTemplate={Invoke-UiUsageTemplate}
    artifactsInfo={Get-UiArtifactsInfo};artifactsList={Get-UiArtifactsList};exVerify={param($a) Invoke-UiExVerify $a};exAdd={param($a) Invoke-UiExAdd $a};exExport={param($a) Invoke-UiExExport $a};exRunSize={param($a) Invoke-UiExRunSize $a};exSaveReport={param($a) Invoke-UiExSaveReport $a};artifactsDef={param($a) Get-UiArtifactsDef $a};artifactsUpdate={Invoke-UiArtifactsUpdate};ctList={Get-UiCtList};ctNew={param($a) Invoke-UiCtNew $a};ctCase={param($a) Get-UiCtCase $a};ctSettings={param($a) Invoke-UiCtSettings $a};ctAddSource={param($a) Invoke-UiCtAddSource $a};ctReread={param($a) Invoke-UiCtReread $a};ctZone={param($a) Invoke-UiCtSourceZone $a};ctRuns={Get-UiCtRuns};ctAddRun={param($a) Invoke-UiCtAddRun $a};ctLabels={param($a) Invoke-UiCtLabels $a};ctDraft={param($a) Invoke-UiCtDraft $a};ctRow={param($a) Get-UiCtRow $a};ctSaveRow={param($a) Invoke-UiCtRow $a};ctLink={param($a) Invoke-UiCtLink $a};ctPublish={param($a) Invoke-UiCtPublish $a}
    offSetup={Get-UiOfflineSetup};offUnlock={param($a) Invoke-UiOfflineUnlock $a};offStart={param($a) Invoke-UiOfflineStart $a};offStatus={param($a) Get-UiOfflineStatus $a};offStop={param($a) Invoke-UiOfflineStop $a};offResult={param($a) Get-UiOfflineResult $a}
    evSetup={Get-UiEvidenceSetup};evGuess={param($a) Get-UiEvidenceGuess $a};evRead={param($a) Invoke-UiEvidenceRead $a};evStatus={param($a) Get-UiEvidenceStatus $a};evStop={param($a) Invoke-UiEvidenceStop $a};evRecords={param($a) Get-UiEvidenceRecords $a}
    evSave={param($a) Invoke-UiEvidenceSave $a};evPicture={param($a) Get-UiEvidencePicture $a};evKnown={param($a) Invoke-UiEvidenceKnown $a};evUnlisted={param($a) Get-UiEvidenceUnlisted $a};evBuild={param($a) Invoke-UiEvidenceBuild $a};evResult={param($a) Get-UiEvidenceResult $a};evToCase={param($a) Invoke-UiEvidenceToCase $a}
    components={Get-UiComponents};componentDownload={param($a) Invoke-UiComponentDownload $a};componentLink={param($a) Invoke-UiComponentLink $a};componentUnlink={param($a) Remove-TcComponent -Id ([string]$a.Id);Get-UiComponents}
    emailCheck={param($a) Invoke-UiEmailCheck $a};emailOnline={param($a) Invoke-UiEmailOnline $a};emailReport={param($a) Get-UiEmailReport $a};emailList={Get-UiEmailList};netCheck={Test-UiInternet}
    casesTree={Get-UiCasesJson};caseNewClient={param($a) [void](Invoke-UiCaseNewClient $a);Get-UiCasesJson};caseSaveProfile={param($a) [void](Invoke-UiCaseSaveProfile $a);Get-UiCasesJson};caseNewMatter={param($a) [void](Invoke-UiCaseNewMatter $a);Get-UiCasesJson}
    caseAssign={param($a) [void](Invoke-UiCaseAssign $a);Get-UiCasesJson};caseImport={param($a) [void](Invoke-UiCaseImport $a);Get-UiCasesJson};caseNewCase={param($a) [void](Invoke-UiCaseNewCase $a);Get-UiCasesJson};caseSet={param($a) [void](Invoke-UiCaseSet $a);Get-UiCasesJson}
    caseOpen={param($a) [void](Invoke-UiCaseOpen $a);Get-UiCasesJson};caseClose={[void](Invoke-UiCaseClose);Get-UiCasesJson};caseLink={param($a) [void](Invoke-UiCaseLink $a);Get-UiCasesJson};caseAddQuick={param($a) [void](Invoke-UiCaseAddQuick $a);Get-UiCasesJson};caseLegacy={Get-UiCaseLegacy};caseSetAuth={param($a) [void](Invoke-UiCaseSetAuth $a);Get-UiCasesJson};caseAttachAuth={param($a) [void](Invoke-UiCaseAttachAuth $a);Get-UiCasesJson};caseSetConsent={param($a) [void](Invoke-UiCaseSetConsent $a);Get-UiCasesJson};caseCustody={param($a) Get-UiCaseCustody $a};findings={param($a) Get-UiFindings $a};findingRecords={param($a) Get-UiFindingRecords $a};findingSave={param($a) Invoke-UiFindingSave $a};findingReview={param($a) Invoke-UiFindingReview $a};itProfiles={Get-UiItProfiles};itDetect={param($a) Invoke-UiItDetect $a};itSave={param($a) Invoke-UiItSave $a};itDismiss={Invoke-UiItDismiss};itSetDefault={param($a) Invoke-UiItSetDefault $a};itAssign={param($a) Invoke-UiItAssign $a};itExport={param($a) Invoke-UiItExport $a};itCatalogUpdate={Invoke-UiItCatalogUpdate};remoteAudit={param($a) Get-UiRemoteAudit $a};persistence={param($a) Get-UiPersistence $a};timelineBuild={param($a) Invoke-UiTimelineBuild $a};timelineQuery={param($a) Get-UiTimelineQuery $a};timelineMark={param($a) Invoke-UiTimelineMark $a};timelineExport={param($a) Invoke-UiTimelineExport $a};coverage={param($a) Get-UiCoverage $a};compromise={param($a) Get-UiCompromise $a};compromiseTodo={param($a) Invoke-UiCompromiseTodo $a};compromiseFindings={param($a) Invoke-UiCompromiseFindings $a};importScan={param($a) Get-UiImportScan $a};importRun={param($a) Invoke-UiImportRun $a};importList={param($a) Get-UiImportList $a};rulePackUpdate={param($a) Invoke-UiRulePackUpdate $a};m365Start={param($a) Invoke-UiM365Start $a};m365Poll={param($a) Invoke-UiM365Poll $a};m365SignOut={param($a) Invoke-UiM365SignOut $a};m365Collect={param($a) Invoke-UiM365Collect $a};m365Status={param($a) Get-UiM365Status $a};trustStatus={Get-UiTrustStatus};ghStatus={Get-UiGhStatus};ghStart={param($a) Invoke-UiGhStart $a};ghPoll={param($a) Invoke-UiGhPoll $a};ghDisconnect={param($a) Invoke-UiGhDisconnect $a};ghFetchPack={param($a) Invoke-UiGhFetchPack $a}
    defsStatus={Get-UiDefsStatus};defsUpdate={Invoke-UiDefsUpdate};updStatus={Get-UiUpdStatus};updCheck={Invoke-UiUpdCheck}
    keysStatus={Get-UiKeysStatus};keysCreate={param($a) Invoke-UiKeysCreate $a};keysUnlock={param($a) Invoke-UiKeysUnlock $a};keysSave={param($a) Invoke-UiKeysSave $a};keysTest={param($a) Invoke-UiKeysTest $a};keysRemove={param($a) Invoke-UiKeysRemove $a};keysForget={Invoke-UiKeysForget}
    openUrl={param($a) $u=[string]$a.Url;if($u -notmatch '^https://[A-Za-z0-9.-]+(/|$)'){throw 'Only https web addresses can be opened.'};Start-Process $u;$true};settingsGet={Get-TcSettings};settingsSave={param($a) $cur=Get-TcSettings;foreach($k in @('Organization','Examiner','CaseTimeZone','HealthDays','LogDays','OpenReportWhenDone','AllowDownloads')){if($a.PSObject.Properties[$k]){$cur.$k=$a.$k}};Save-TcSettings $cur;$cur}
}
function Get-UiCasesJson {return [pscustomobject]@{Json=(ConvertTo-Json -InputObject (Get-UiCasesTree) -Depth 12 -Compress)}}
function Invoke-UiCommand {
    # Called by traceCORE.exe for every message from the window. Always returns JSON: {ok, value} or {ok:false, error}.
    param([string]$Name,[string]$ArgsJson='{}')
    try{
        if(-not $script:UiCommands.ContainsKey($Name)){throw ('Unknown command: '+$Name)}
        $na=Test-UiCommandAllowed $Name;if($na){return (ConvertTo-Json -InputObject ([pscustomobject]@{ok=$false;error=$na;unavailable=$true}) -Compress)}
        $a=$null;if($ArgsJson){$a=$ArgsJson | ConvertFrom-Json}
        $ro=Test-UiCommandWritable $Name $a;if($ro){return (ConvertTo-Json -InputObject ([pscustomobject]@{ok=$false;error=$ro;readOnly=$true}) -Compress)}
        $v=& $script:UiCommands[$Name] $a
        return (ConvertTo-Json -InputObject ([pscustomobject]@{ok=$true;value=$v}) -Depth 8 -Compress)
    }catch{
        Write-RarError $_ ('Window command '+$Name) $true
        return (ConvertTo-Json -InputObject ([pscustomobject]@{ok=$false;error=$_.Exception.Message}) -Compress)
    }
}
