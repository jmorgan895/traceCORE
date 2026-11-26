#requires -Version 5.1
# v5.4 preflight: confirms every script, module, bundled program and input is ready BEFORE a case run.
# Read-only: it creates nothing outside Reports\Preflight\ (plus one temporary write test in the output
# folder that it deletes). Runs in Windows PowerShell 5.1 - the same engine as the real run.
#   powershell -File Preflight.ps1 -RequestPath <selection.json> -ResultPath <result.json>
[CmdletBinding()]
param([string]$RequestPath='',[string]$ResultPath='')
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0

function Invoke-CasePreflight {
    param([string]$Root,$Sel,[string]$WorkDir,[string]$ProgressPath='')
    $rows=New-Object 'System.Collections.Generic.List[object]'
    $add={param([string]$Area,[string]$Check,[ValidateSet('PASS','WARN','FAIL','INFO')][string]$Result,[string]$Detail,[string[]]$Affects=@())
        $rows.Add([pscustomobject]@{Area=$Area;Check=$Check;Result=$Result;Detail=$Detail;Affects=@($Affects | Where-Object {$_})})}
    $prog={param([double]$Pct,[string]$Note) if($ProgressPath){try{[IO.File]::WriteAllText($ProgressPath,(ConvertTo-Json -Compress -InputObject ([pscustomobject]@{Percent=[int]$Pct;Note=$Note})))}catch{}}}
    $p=$null;$get={param($Name,$Default) if($null -ne $Sel -and $Sel.PSObject.Properties[$Name] -and $null -ne $Sel.$Name){$Sel.$Name}else{$Default}}
    $mods=@(& $get 'Modules' @());$catalog=@(Get-V5ModuleCatalog)
    $modName={param($Id) $c=@($catalog | Where-Object {$_.Id -eq $Id});if($c.Count){$c[0].Step}else{$Id}}
    $isAdmin=$false;try{$isAdmin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)}catch{}

    # ---------------- 1. This computer and PowerShell ----------------
    & $prog 3 'Checking Windows and PowerShell'
    $v=$PSVersionTable.PSVersion
    if($v.Major -eq 5 -and $v.Minor -ge 1){& $add 'Windows' 'Windows PowerShell 5.1' 'PASS' ('Version '+$v)}else{& $add 'Windows' 'Windows PowerShell 5.1' 'WARN' ('Running under PowerShell '+$v+'; the case run uses Windows PowerShell 5.1.')}
    if([Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem){& $add 'Windows' '64-bit' 'PASS' ([Environment]::OSVersion.VersionString)}else{& $add 'Windows' '64-bit' 'FAIL' 'A 64-bit Windows and 64-bit PowerShell are required.' @('core')}
    $lm=[string]$ExecutionContext.SessionState.LanguageMode
    if($lm -eq 'FullLanguage'){& $add 'Windows' 'PowerShell language mode' 'PASS' $lm}else{& $add 'Windows' 'PowerShell language mode' 'FAIL' ($lm+' (set by a security policy such as AppLocker/WDAC). The tool cannot run in this mode.') @('core')}
    try{
        $gpo=@(Get-ExecutionPolicy -List | Where-Object {$_.Scope -in @('MachinePolicy','UserPolicy') -and [string]$_.ExecutionPolicy -in @('AllSigned','Restricted')})
        if($gpo.Count){& $add 'Windows' 'Script policy' 'FAIL' ('Group Policy sets '+((@($gpo | ForEach-Object {$_.Scope+'='+$_.ExecutionPolicy})) -join ', ')+'; START-HERE cannot bypass that.') @('core')}else{& $add 'Windows' 'Script policy' 'PASS' 'Scripts may run from this folder (Bypass for this process).'}
    }catch{& $add 'Windows' 'Script policy' 'WARN' $_.Exception.Message}
    if($isAdmin){& $add 'Windows' 'Administrator rights' 'PASS' 'Yes'}else{& $add 'Windows' 'Administrator rights' 'WARN' 'No. Security log, deep collection, raw NTFS copy and page-file search need administrator rights; reopen START-HERE.cmd and accept the prompt.' @('Deep','RawNtfs','MftTimeline','MemoryRemnants')}
    try{$rel=[int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop).Release;if($rel -ge 461808){& $add 'Windows' '.NET Framework 4.7.2+' 'PASS' ('Release '+$rel)}else{& $add 'Windows' '.NET Framework 4.7.2+' 'WARN' ('Release '+$rel+' (older .NET; PDF and ZIP steps may fail).')}}catch{& $add 'Windows' '.NET Framework 4.7.2+' 'WARN' 'Version not readable.'}
    & $add 'Windows' 'Time zone' 'INFO' ([TimeZoneInfo]::Local.Id+' (all report times use this zone)')
    try{$s=Get-Service -Name EventLog -ErrorAction Stop;if($s.Status -eq 'Running'){& $add 'Windows' 'Windows Event Log service' 'PASS' 'Running'}else{& $add 'Windows' 'Windows Event Log service' 'FAIL' ('Status: '+$s.Status+' - event logs cannot be read.') @('core')}}catch{& $add 'Windows' 'Windows Event Log service' 'WARN' $_.Exception.Message}
    try{[void](Get-WinEvent -ListLog Security -ErrorAction Stop);& $add 'Windows' 'Security log readable' 'PASS' 'Yes'}catch{& $add 'Windows' 'Security log readable' 'WARN' ('Not readable: '+$_.Exception.Message+' (sign-in, lock and unlock evidence will be missing).')}

    # ---------------- 1b. Portable: everything relative to START-HERE.cmd ----------------
    & $prog 7 'Checking that everything needed is inside the tool folder'
    if($Root.Length -gt 60){& $add 'Portable' 'Short folder path' 'WARN' ('The tool folder path is '+$Root.Length+' characters long. Case folders are several levels deeper and Windows limits paths to 260 characters; a shorter location such as C:\RAR57 or D:\RAR57 is safer.')}else{& $add 'Portable' 'Short folder path' 'PASS' ([string]$Root.Length+' characters')}
    if((Test-Path -LiteralPath (Join-Path $Root 'START-HERE.cmd')) -or ($env:RAR_DATA -and (Test-Path -LiteralPath (Join-Path $env:RAR_DATA 'traceCORE.exe'))) -or (Test-Path -LiteralPath (Join-Path (Split-Path $Root -Parent) 'traceCORE.exe'))){& $add 'Portable' 'Running from the tool folder' 'PASS' $Root}else{& $add 'Portable' 'Running from the tool folder' 'FAIL' ('START-HERE.cmd was not found next to the scripts in '+$Root+'. Extract the whole ZIP into one folder.') @('core')}
    # 7.2: the tool drive holds every case (evidence is compressed as it is collected). FAT32 cannot hold files over 4 GB.
    try{
        $di=New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($Root));$fmt=[string]$di.DriveFormat;$freeGB=[math]::Round($di.AvailableFreeSpace/1GB,1);$sizeGB=[math]::Round($di.TotalSize/1GB,1)
        if($fmt -eq 'FAT32'){& $add 'Portable' 'Tool drive format' 'WARN' ('The tool drive is FAT32, which cannot hold files over 4 GB (the page file copy and large evidence ZIPs). Copy the tool off, reformat the drive as exFAT or NTFS, and copy it back.') @()}
        else{& $add 'Portable' 'Tool drive format' 'PASS' ($fmt+', '+$sizeGB+' GB')}
        if($di.AvailableFreeSpace -lt 10GB){& $add 'Portable' 'Free space for evidence' 'WARN' ($freeGB.ToString()+' GB free on the tool drive. A full incident trace with the page file can need 5-20 GB while it runs (the evidence is compressed to about 15-40% when it finishes). Move older cases off the drive first.') @()}
        else{& $add 'Portable' 'Free space for evidence' 'PASS' ($freeGB.ToString()+' GB free of '+$sizeGB+' GB. Evidence is compressed as it is collected.')}
    }catch{}
    # 7.2.1: a full run takes hours. traceCORE holds off sleep while it runs, but a laptop on battery, a closed lid or the
    # power button still stop it (the first real run sat overnight in one step).
    try{
        $bat=@(Get-CimInstance Win32_Battery -ErrorAction Stop)
        if($bat.Count -and @($bat | Where-Object {$_.BatteryStatus -eq 1}).Count){& $add 'Portable' 'Power' 'WARN' 'This laptop is running on battery. Plug it in before a full run (several hours), and keep the lid open: traceCORE stops Windows from sleeping, but closing the lid still does.' @()}
        elseif($bat.Count){& $add 'Portable' 'Power' 'PASS' 'Plugged in. traceCORE keeps the computer awake during the run; keep the lid open.'}
        else{& $add 'Portable' 'Power' 'PASS' 'Desktop power. traceCORE keeps the computer awake during the run.'}
    }catch{}
    $tmpNow=[IO.Path]::GetTempPath()
    $dataRoot=$(if($env:RAR_DATA){$env:RAR_DATA}else{$Root})
    if($tmpNow.StartsWith($dataRoot.TrimEnd('\'),[StringComparison]::OrdinalIgnoreCase) -or $tmpNow.StartsWith($Root,[StringComparison]::OrdinalIgnoreCase)){& $add 'Portable' 'Temporary files stay on the tool drive' 'PASS' $tmpNow}else{& $add 'Portable' 'Temporary files stay on the tool drive' 'WARN' ('Temporary files go to '+$tmpNow+' on the examined computer. Start the tool with traceCORE.exe so they stay in Reports\_temp.')}
    $req=@('tools\yara\yara64.exe','rules\triage.yar','rules\signature-base-curated.yar','addons\Tools\SQLite\sqlite3.exe','addons\Tools\ManagedEsent\Esent.Interop.dll','pdf-font-widths.json','ScreenConnect-baseline.json','tools\Forensic-Bundle\Payload-SHA256.json','tools\Forensic-Bundle\runtimes\python\python.exe','tools\Forensic-Bundle\runtimes\dotnet\dotnet.exe','tools\Forensic-Bundle\tools\hindsight\hindsight.exe','tools\Forensic-Bundle\adapters\read_pst.py')
    $gone=@($req | Where-Object {-not(Test-Path -LiteralPath (Join-Path $Root $_))})
    if($gone.Count){& $add 'Portable' 'All bundled programs are in the folder' 'WARN' ('Missing (quarantined by antivirus or not extracted): '+($gone -join ', ')+'. The checks that need them are listed under Forensic toolkit / Helper programs.') @()}else{& $add 'Portable' 'All bundled programs are in the folder' 'PASS' ([string]$req.Count+' programs, runtimes and rule files found relative to START-HERE.cmd')}
    if(Test-Path -LiteralPath (Join-Path $Root 'tools\Windows-Forensic-Tools-Bundle.zip')){& $add 'Portable' 'Spare copy of the toolkit' 'PASS' 'tools\Windows-Forensic-Tools-Bundle.zip (used to put back toolkit files that go missing)'}else{& $add 'Portable' 'Spare copy of the toolkit' 'WARN' 'tools\Windows-Forensic-Tools-Bundle.zip is missing; removed toolkit files cannot be put back automatically.'}
    & $add 'Portable' 'Nothing to install' 'INFO' 'Uses only what Windows already has (Windows PowerShell 5.1, .NET Framework 4.7.2+). Python 3.13 and .NET 10 run privately from the toolkit folder; nothing is installed, registered or downloaded.'

    # ---------------- 2. This tool's own files ----------------
    & $prog 10 'Checking this tool''s scripts and modules'
    $pkg=Join-Path $Root 'PACKAGE-SHA256.json'
    if(Test-Path -LiteralPath $pkg){
        $man=Get-Content -LiteralPath $pkg -Raw | ConvertFrom-Json;$bad=@();$miss=@();$n=0
        foreach($pr in $man.PSObject.Properties){
            # 7.2.1: the linked-tools list and settings change on every drive by design (traceCORE.exe skips them too).
            if($pr.Name -match '^(case/|Reports/|READ-ME|README)' -or $pr.Name -in @('settings.json','addons/tools.local.json') -or $pr.Name -like 'addons/Tools/*'){continue}
            $f=Join-Path $Root $pr.Name;$n++
            if(-not(Test-Path -LiteralPath $f)){$miss+=$pr.Name;continue}
            try{if((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash -ne ([string]$pr.Value).ToUpperInvariant()){$bad+=$pr.Name}}catch{$bad+=($pr.Name+' (unreadable: '+$_.Exception.Message+')')}
        }
        if($miss.Count -or $bad.Count){
            $parts=@();if($miss.Count){$parts+=('Missing: '+($miss -join ', '))};if($bad.Count){$parts+=('Changed or unreadable: '+($bad -join ', '))}
            & $add 'Tool files' 'Package files match the release' 'FAIL' (($parts -join ' | ')+'. Re-extract the release ZIP.') @('core')
        }
        else{& $add 'Tool files' 'Package files match the release' 'PASS' ([string]$n+' files checked against PACKAGE-SHA256.json')}
    }else{& $add 'Tool files' 'Package files match the release' 'FAIL' 'PACKAGE-SHA256.json is missing; re-extract the release ZIP.' @('core')}
    $scripts=@(Get-ChildItem -LiteralPath $Root -File | Where-Object {$_.Extension -in @('.ps1','.psm1')})+@(Get-ChildItem -LiteralPath (Join-Path $Root 'addons\Modules') -File -Filter '*.psm1' -ErrorAction SilentlyContinue)
    $perr=@()
    foreach($s in $scripts){$e=$null;$t=$null;[void][System.Management.Automation.Language.Parser]::ParseFile($s.FullName,[ref]$t,[ref]$e);if($e -and @($e).Count){$perr+=($s.Name+' line '+$e[0].Extent.StartLineNumber+': '+$e[0].Message)}}
    if($perr.Count){& $add 'Tool files' 'Scripts are valid PowerShell' 'FAIL' ($perr -join ' | ') @('core')}else{& $add 'Tool files' 'Scripts are valid PowerShell' 'PASS' ([string]$scripts.Count+' scripts and modules parse without errors')}
    # Load test: the dot-sourced report/collector pieces and the four evidence modules.
    $need=@{'V72-Pack.ps1'=@('Add-TcEvidencePart','Open-TcRunForReading');'V72-Security.ps1'=@('Invoke-V72Security','Get-TcSecurityProducts');'V72-Deleted.ps1'=@('Invoke-V72Deleted','Import-TcNtfs');'Pdf-Writer.ps1'=@('New-ReviewPdf','Save-ReviewPdf');'V3-Evidence.ps1'=@();'V3-Scans.ps1'=@('Invoke-V3OptionalScans');'V3-Report.ps1'=@('Invoke-V3Finalize','Write-V3ExecutivePdf');'V35-Addons.ps1'=@('Invoke-V35Addons');'V4-Correlation.ps1'=@();'V45-Rsa.ps1'=@('Invoke-V45Rsa');'V46-Tamper.ps1'=@('Invoke-V46Tamper');'V52-Malwarebytes.ps1'=@('Invoke-V52Malwarebytes');'V5-Report.ps1'=@('Add-V5ToModel');'GUI-Helpers.ps1'=@('New-GuiEvidenceBundle')}
    $lerr=@()
    foreach($k in $need.Keys){
        try{. (Join-Path $Root $k);foreach($fn in $need[$k]){if(-not(Get-Command $fn -CommandType Function -ErrorAction SilentlyContinue)){$lerr+=($k+': function '+$fn+' not found')}}}catch{$lerr+=($k+': '+$_.Exception.Message)}
    }
    foreach($m in @(@{F='EvidenceAddons.psm1';Fn='Invoke-EvidenceAddons';A='Addons'},@{F='BankCorrelation.psm1';Fn='Invoke-BankCorrelation';A='Bank'},@{F='RsaEvidence.psm1';Fn='Invoke-RsaEvidence';A='Rsa'},@{F='TamperEvidence.psm1';Fn='Invoke-TamperEvidence';A='core'})){
        try{$mod=Import-Module (Join-Path $Root ('addons\Modules\'+$m.F)) -Force -DisableNameChecking -PassThru -ErrorAction Stop;if(-not $mod.ExportedFunctions.ContainsKey($m.Fn)){$lerr+=($m.F+': '+$m.Fn+' not exported')};Remove-Module $mod -Force -ErrorAction SilentlyContinue}catch{$lerr+=($m.F+': '+$_.Exception.Message)}
    }
    if($lerr.Count){& $add 'Tool files' 'Scripts and modules load' 'FAIL' ($lerr -join ' | ') @('core')}else{& $add 'Tool files' 'Scripts and modules load' 'PASS' 'All report pieces and the four evidence modules load and expose their functions'}

    # ---------------- 3. Bundled helper programs ----------------
    & $prog 22 'Testing bundled helper programs'
    $probe={param([string]$Name,[string]$Exe,[string[]]$ArgList,[string]$Pattern,[string[]]$Affects,[string]$Why)
        if(-not(Test-Path -LiteralPath $Exe)){& $add 'Helper programs' $Name 'FAIL' ('Missing: '+$Exe+' (quarantined by antivirus or not extracted).') $Affects;return}
        try{
            $out=Join-Path $WorkDir ('probe-'+($Name -replace '[^A-Za-z0-9]','')+'.txt')
            $pi=New-Object Diagnostics.ProcessStartInfo;$pi.FileName=$Exe;$pi.Arguments=($ArgList -join ' ');$pi.UseShellExecute=$false;$pi.CreateNoWindow=$true;$pi.RedirectStandardOutput=$true;$pi.RedirectStandardError=$true
            $pr=[Diagnostics.Process]::Start($pi);$o=$pr.StandardOutput.ReadToEndAsync();$er=$pr.StandardError.ReadToEndAsync()
            if(-not $pr.WaitForExit(30000)){try{$pr.Kill()}catch{};throw 'did not answer within 30 seconds'}
            $text=$o.Result+' '+$er.Result;Set-Content -LiteralPath $out -Value $text -Encoding UTF8
            if($Pattern -and $text -notmatch $Pattern){throw ('unexpected answer (exit '+$pr.ExitCode+'): '+$(if($text.Length -gt 120){$text.Substring(0,120)}else{$text}))}
            & $add 'Helper programs' $Name 'PASS' ('Starts and answers ('+$Why+')')
        }catch{
            $m=$_.Exception.Message;if($_.Exception.InnerException){$m+=' '+$_.Exception.InnerException.Message}
            & $add 'Helper programs' $Name 'FAIL' ($(if($m -match '(?i)virus|potentially unwanted|malware'){'Blocked by antivirus: '}else{''})+$m) $Affects
        }
    }
    & $probe 'SQLite (browser history reader)' (Join-Path $Root 'addons\Tools\SQLite\sqlite3.exe') @('-version') '\d+\.\d+' @('Bank') 'reads browser history for the bank comparison'
    try{[void][Reflection.Assembly]::LoadFrom((Join-Path $Root 'addons\Tools\ManagedEsent\Esent.Interop.dll'));& $add 'Helper programs' 'ManagedEsent (app-usage database reader)' 'PASS' 'Loads (needed for the RSA minute-by-minute review)'}catch{& $add 'Helper programs' 'ManagedEsent (app-usage database reader)' 'FAIL' $_.Exception.Message @('Rsa')}
    if(& $get 'Deep' $false){
        foreach($t in @('autorunsc64.exe','sigcheck64.exe','tcpvcon64.exe','PsLoggedon64.exe')){
            $f=Join-Path $Root ('addons\Tools\Sysinternals\'+$t);if(Test-Path -LiteralPath $f){& $add 'Helper programs' ('Sysinternals '+$t) 'PASS' 'Linked (not started during preflight: it would accept its licence on this computer)'}else{& $add 'Helper programs' ('Sysinternals '+$t) 'INFO' 'Not linked on this drive; that snapshot is skipped. Microsoft does not allow these programs to be shipped with other tools: get them in Settings > Components.'}
        }
        try{$vss=Get-Service -Name VSS -ErrorAction Stop;& $add 'Windows' 'Volume Shadow Copy service' $(if($vss.StartType -ne 'Disabled'){'PASS'}else{'WARN'}) ('Start type '+$vss.StartType+$(if($vss.StartType -eq 'Disabled'){' - locked files cannot be copied through a shadow copy.'}else{''}))}catch{& $add 'Windows' 'Volume Shadow Copy service' 'WARN' $_.Exception.Message}
    }
    if(& $get 'Yara' $false){& $probe 'YARA scanner' (Join-Path $Root 'tools\yara\yara64.exe') @('--version') '\d+\.\d+' @('Yara') 'current YARA scan'
        foreach($r in @('rules\triage.yar','rules\signature-base-curated.yar')){if(-not(Test-Path -LiteralPath (Join-Path $Root $r))){& $add 'Helper programs' ('YARA rules '+$r) 'FAIL' 'Missing' @('Yara')}}}
    if(& $get 'Defender' $false){try{$mp=Get-MpComputerStatus -ErrorAction Stop;& $add 'Windows' 'Microsoft Defender available' $(if($mp.AntivirusEnabled){'PASS'}else{'WARN'}) ('Antivirus enabled: '+$mp.AntivirusEnabled+'; signatures '+$mp.AntivirusSignatureVersion)}catch{& $add 'Windows' 'Microsoft Defender available' 'FAIL' ('Defender cannot be used: '+$_.Exception.Message) @('Defender')}}

    # ---------------- 4. Where the case is saved, and the inputs ----------------
    & $prog 32 'Checking the output folder and input files'
    $outDir=[string](& $get 'OutputFolder' (Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$Root}) 'Reports'))
    try{
        if($outDir.StartsWith('\\')){throw 'Network paths are not allowed for evidence.'}
        [void](New-Item -Path $outDir -ItemType Directory -Force)
        $tf=Join-Path $outDir ('.preflight-write-test-'+[guid]::NewGuid().ToString('N')+'.tmp');[IO.File]::WriteAllText($tf,'test');Remove-Item -LiteralPath $tf -Force
        & $add 'Inputs' 'Output folder is writable' 'PASS' $outDir
    }catch{& $add 'Inputs' 'Output folder is writable' 'FAIL' ($outDir+': '+$_.Exception.Message) @('core')}
    $free=0L;try{$free=(New-Object IO.DriveInfo ([IO.Path]::GetPathRoot([IO.Path]::GetFullPath($outDir)))).AvailableFreeSpace}catch{}
    $needGb=3.0;$why=@('core evidence ~2-3 GB')
    if($mods -contains 'RawNtfs'){$mft=0L;try{$fi=& fsutil.exe fsinfo ntfsinfo $env:SystemDrive 2>$null;$l=@($fi | Where-Object {$_ -match 'Mft Valid Data Length'});if($l.Count -and $l[0] -match ':\s*(0x[0-9A-Fa-f]+|[\d,\.]+)'){$val=$Matches[1];$mft=$(if($val -like '0x*'){[Convert]::ToInt64($val,16)}else{[long]($val -replace '[,\.]','')})}}catch{};$g=[Math]::Max(4.0,($mft*3)/1GB+1);$needGb+=$g;$why+=('raw NTFS copy and file timeline ~'+[math]::Round($g,1)+' GB')}
    if($mods -contains 'MemoryRemnants'){$pf=0L;try{$pf=(Get-Item -LiteralPath (Join-Path $env:SystemDrive 'pagefile.sys') -Force -ErrorAction Stop).Length}catch{};$g=($pf*1.3)/1GB+3;$needGb+=$g;$why+=('page-file search ~'+[math]::Round($g,1)+' GB')}
    if($mods -contains 'CacheDecode'){$needGb+=2;$why+='browser cache copies up to ~2 GB'}
    if($mods -contains 'Communications'){$needGb+=2;$why+='selected email/Teams messages plus a temporary Teams working copy (deleted after; a locked mailbox may need its size again while it is read)'}
    if(& $get 'Package' $true){$needGb*=1.6;$why+='sealed ZIP copy'}
    $freeGb=[math]::Round($free/1GB,1)
    & $add 'Inputs' 'Free space for evidence' $(if($free -eq 0){'WARN'}elseif($freeGb -ge $needGb){'PASS'}elseif($freeGb -ge 4){'WARN'}else{'FAIL'}) ([string]$freeGb+' GB free; this selection needs about '+[math]::Round($needGb,1)+' GB ('+($why -join ', ')+').') $(if($freeGb -lt 4){@('core')}else{@()})
    $bank=[string](& $get 'BankPath' '')
    if($bank){
        try{$b=@(Import-Csv -LiteralPath $bank -ErrorAction Stop);$cols=@($(if($b.Count){$b[0].PSObject.Properties.Name}else{@()}))
            $missing=@(@('TimestampLocal','IP','Function') | Where-Object {$cols -notcontains $_})
            if(-not $b.Count){& $add 'Inputs' 'Bank login log' 'FAIL' 'The file has no rows.' @('Bank','Rsa')}
            elseif($missing.Count){& $add 'Inputs' 'Bank login log' 'FAIL' ('Missing column(s): '+($missing -join ', ')+'. Expected TimestampLocal, IP, Function[, Label]. Found: '+($cols -join ', ')) @('Bank','Rsa')}
            else{$badT=@($b | Where-Object {$v=[datetime]::MinValue;-not [datetime]::TryParse([string]$_.TimestampLocal,[ref]$v)}).Count
                & $add 'Inputs' 'Bank login log' $(if($badT){'WARN'}else{'PASS'}) ([string]$b.Count+' bank log entries'+$(if($badT){'; '+$badT+' have a time that cannot be read and will be skipped'}else{''}))}
        }catch{& $add 'Inputs' 'Bank login log' 'FAIL' $_.Exception.Message @('Bank','Rsa')}
    }else{& $add 'Inputs' 'Bank login log' 'INFO' 'None selected: the bank comparison and RSA sign-in ratings are skipped.'}
    $stm=[string](& $get 'StatementsPath' '')
    if($stm){
        try{$all=@(Import-Csv -LiteralPath $stm -ErrorAction Stop);$ok=@(Read-V5Statements $stm)
            & $add 'Inputs' 'Statements file' $(if($all.Count -and $ok.Count -eq $all.Count){'PASS'}elseif($ok.Count){'WARN'}else{'FAIL'}) ([string]$ok.Count+' of '+$all.Count+' rows will appear on the timeline'+$(if($ok.Count -lt $all.Count){' ('+($all.Count-$ok.Count)+' rows have a date/time that cannot be read: use yyyy-MM-dd and H:mm)'}else{''})) $(if(-not $ok.Count){@('Statements')}else{@()})
        }catch{& $add 'Inputs' 'Statements file' 'FAIL' $_.Exception.Message @('Statements')}
    }
    $profs=@(& $get 'Profiles' @())
    foreach($pp in $profs){if(-not(Test-Path -LiteralPath ([string]$pp))){& $add 'Inputs' ('User profile '+(Split-Path ([string]$pp) -Leaf)) 'FAIL' 'Folder not found.' @('Communications','CacheDecode')}}
    if($mods -contains 'Communications'){
        if(-not $profs.Count){& $add 'Inputs' 'Users for Outlook/Teams' 'FAIL' 'No Windows user ticked in step 1.' @('Communications')}
        else{foreach($pp in $profs){$c=0;foreach($rel in @('AppData\Local\Microsoft\Outlook','Documents\Outlook Files','AppData\Local\Microsoft\olk','AppData\Local\Packages\MSTeams_8wekyb3d8bbwe','AppData\Roaming\Microsoft\Teams')){if(Test-Path -LiteralPath (Join-Path ([string]$pp) $rel)){$c++}};& $add 'Inputs' ('Outlook/Teams data for '+(Split-Path ([string]$pp) -Leaf)) $(if($c){'PASS'}else{'WARN'}) $(if($c){[string]$c+' Outlook/Teams data location(s) found'}else{'No Outlook or Teams data folders found for this user.'})}}
        if($profs.Count){
            # v5.9: mailboxes are read in place. Classic Outlook keeps its PST/OST locked while it runs.
            $olRun=@(Get-Process -Name 'OUTLOOK','olk' -ErrorAction SilentlyContinue)
            $tempOk=[bool](& $get 'MailTempCopy' $true)
            if($olRun.Count){& $add 'Inputs' 'Outlook is running' 'WARN' ('Outlook ('+((@($olRun | ForEach-Object {$_.ProcessName} | Sort-Object -Unique)) -join ', ')+') is open. Close it before starting so its mailbox files can be read in place. '+$(if($tempOk){'If it stays open, a locked mailbox is read from a temporary copy on this tool drive that is deleted afterwards.'}else{'If it stays open, locked mailbox files are skipped (temporary copy is turned off in step 2).'})) @()}
            else{& $add 'Inputs' 'Outlook is closed' 'PASS' 'Mailbox files can be read in place. Only matching messages are exported.'}
        }
    }
    $scan=[string](& $get 'ScanFolder' '')
    if((& $get 'Defender' $false) -or (& $get 'Yara' $false)){if($scan -and (Test-Path -LiteralPath $scan)){& $add 'Inputs' 'Scan folder' 'PASS' $scan}else{& $add 'Inputs' 'Scan folder' 'FAIL' ('Not found: '+$scan) @('Defender','Yara')}}

    # ---------------- 5. Forensic toolkit ----------------
    if($mods.Count){
        $bundle=Join-Path $Root 'tools\Forensic-Bundle'
        # 7.2: macOS metadata files removed from the tool folders before checking, and antivirus exceptions in effect.
        if((Get-Variable -Name PfMac -Scope Script -ErrorAction SilentlyContinue) -and $script:PfMac -and $script:PfMac.Removed){& $add 'Portable' 'macOS metadata files removed' 'INFO' ([string]$script:PfMac.Removed+' hidden ._ / .DS_Store files from copying on a Mac were removed from the tool folders (not evidence). Logged in Reports\_logs\mac-metadata-removed.txt.')}
        if(Get-Command Get-TcExceptionSummary -ErrorAction SilentlyContinue){$exs=Get-TcExceptionSummary;if($exs -ne 'None.'){& $add 'Portable' 'Antivirus exceptions in effect' 'INFO' ($exs+' They are recorded in the case and can be removed after the run.')}}
        if(-not(Test-Path -LiteralPath (Join-Path $bundle 'Payload-SHA256.json'))){& $add 'Forensic toolkit' 'Toolkit present' 'FAIL' 'tools\Forensic-Bundle is missing.' $mods}
        else{
            & $prog 40 'Checking all 464 toolkit files (fingerprints)'
            try{
                . (Join-Path $bundle 'Bundle-Common.ps1')
                $chk=Test-V5BundleFiles $bundle
                $probs=@($chk.Problems);$dirs=Get-V5ModuleToolDirs
                if(-not $probs.Count){& $add 'Forensic toolkit' 'Toolkit files intact' 'PASS' ([string]$chk.Checked+' files match their pinned fingerprints')}
                else{
                    $shared=@($probs | Where-Object {$_.Group -eq 'shared'})
                    foreach($pb in @($probs | Select-Object -First 12)){
                        $aff=$(if($pb.Group -eq 'shared'){$mods}else{@($dirs.Keys | Where-Object {@($dirs[$_]) -contains $pb.Group -and $mods -contains $_})})
                        if($pb.Group -eq 'tools/pypff'){& $add 'Forensic toolkit' ('File '+$pb.File) 'WARN' ($pb.Problem+': '+$pb.Detail+' Only classic Outlook PST/OST reading is affected; new Outlook and Teams still run.') @();continue}
                        & $add 'Forensic toolkit' ('File '+$pb.File) 'FAIL' ($pb.Problem+': '+$pb.Detail) $aff
                    }
                    if($probs.Count -gt 12){& $add 'Forensic toolkit' 'More file problems' 'FAIL' ([string]($probs.Count-12)+' more; see the preflight file list.') @()}
                }
                $av=@(Get-V5AvBlocks $bundle)
                if($av.Count){& $add 'Forensic toolkit' 'Antivirus detections in the toolkit folder' 'WARN' (((@($av | Select-Object -First 5 | ForEach-Object {(Split-Path $_.File -Leaf)+' = '+$_.Threat})) -join '; ')+'. Allow these in Windows Security > Protection history or exclude '+$bundle+'.')}
                else{& $add 'Forensic toolkit' 'Antivirus detections in the toolkit folder' 'PASS' 'None for the programs in this copy of the toolkit'}
                $old=@(Get-V5AvBlocks $bundle -History)
                if($old.Count){& $add 'Forensic toolkit' 'Older antivirus history (not a problem)' 'INFO' ('Defender''s Protection history still lists '+$old.Count+' detection(s) from older copies of this tool or programs this version no longer uses: '+((@($old | Select-Object -First 3 | ForEach-Object {(Split-Path $_.File -Leaf)+' = '+$_.Threat+' ('+(Split-Path $_.File -Parent)+')'})) -join '; ')+'. Version 5.8 does not include XstExport.exe; nothing here uses those files. You can delete the old tool folders and clear the entries in Windows Security if you want.')}
                # Start each selected tool once (help/version only), exactly as the toolkit's own startup check does.
                $cfg=Get-Content -LiteralPath (Join-Path $bundle 'tools.json') -Raw | ConvertFrom-Json
                $toolFor=@{RawNtfs=@();MftTimeline=@('MFTECmd');SrumCheck=@('SrumECmd');Hindsight=@('Hindsight');SqliteCarve=@('SQLiteDissect');SqleParse=@('SQLECmd');CacheDecode=@('CCL');Communications=@('PstReader','CCL');MemoryRemnants=@()}
                $optional=@{PstReader='Only classic Outlook PST/OST reading is affected; new Outlook and Teams still run.'}
                $ids=@($mods | ForEach-Object {if($toolFor.ContainsKey($_)){$toolFor[$_]}} | Sort-Object -Unique);$i=0
                foreach($id in $ids){
                    $i++;& $prog (60+35.0*$i/[Math]::Max(1,$ids.Count)) ('Starting '+$id+' (help/version only) - '+$i+' of '+$ids.Count)
                    $tool=@($cfg.Tools | Where-Object {$_.Id -eq $id})[0]
                    $aff=@($mods | Where-Object {$toolFor.ContainsKey($_) -and @($toolFor[$_]) -contains $id})
                    $failLevel='FAIL';$extra='';if($optional.ContainsKey($id)){$failLevel='WARN';$extra=' '+$optional[$id];$aff=@()}
                    $tg=@(@($tool.Executable)+@($tool.PrefixArguments) | ForEach-Object {Get-V5FileGroup ([string]$_)} | Sort-Object -Unique)
                    if(@($probs | Where-Object {$_.Group -eq 'shared' -or $tg -contains $_.Group}).Count){& $add 'Forensic toolkit' ('Start '+$tool.Name) $failLevel ('Not started: its files failed the fingerprint check (see above).'+$extra) $aff;continue}
                    try{
                        $plan=Get-BundleSmokePlan $bundle $tool;$wd=Join-Path $WorkDir ('smoke-'+$id);[void](New-Item $wd -ItemType Directory -Force)
                        # 7.2.1: 180 s - the Python tools are slow to start the first time on a freshly copied drive.
                        $nat=Invoke-BundleProcess $plan.Executable $plan.Arguments $wd (Join-Path $wd 'stdout.txt') (Join-Path $wd 'stderr.txt') 180 $bundle
                        $text=''
                        foreach($f in @($nat.Stdout,$nat.Stderr)){if($f -and (Test-Path -LiteralPath $f)){$text+=[IO.File]::ReadAllText($f)+' '}}
                        if($nat.TimedOut){& $add 'Forensic toolkit' ('Start '+$tool.Name) 'WARN' ('Slow to start: no answer within 3 minutes (usually the first start on a freshly copied drive, or a busy computer). The run itself gives each tool up to its time limit; check this tool''s step afterwards.'+$extra) @();continue}
                        if($nat.ExitCode -notin @($tool.SmokeExitCodes)){throw ('exit code '+$nat.ExitCode+$(if($text.Trim()){': '+($text.Trim() -replace '\s+',' ').Substring(0,[Math]::Min(160,($text.Trim() -replace '\s+',' ').Length))}else{''}))}
                        if($text -notmatch $tool.SmokePattern){throw 'started, but its answer was not the expected help/version text'}
                        & $add 'Forensic toolkit' ('Start '+$tool.Name+' '+$tool.Version) 'PASS' 'Starts and answers (help/version only; no evidence touched)'
                    }catch{
                        $m=$_.Exception.Message;if($_.Exception.InnerException){$m+=' '+$_.Exception.InnerException.Message}
                        & $add 'Forensic toolkit' ('Start '+$tool.Name) $failLevel ($(if($m -match '(?i)virus|potentially unwanted|malware|0x800700E1'){'Blocked by antivirus: '}else{''})+$m+$extra) $aff
                    }
                }
            }catch{& $add 'Forensic toolkit' 'Toolkit check' 'FAIL' $_.Exception.Message $mods}
        }
    }
    & $prog 100 'Done'
    # ---------------- Summary ----------------
    $fails=@($rows | Where-Object {$_.Result -eq 'FAIL'})
    $core=@($fails | Where-Object {@($_.Affects) -contains 'core'})
    $off=@($fails | ForEach-Object {@($_.Affects)} | Where-Object {$_ -and $_ -ne 'core'} | Sort-Object -Unique)
    $warn=@($rows | Where-Object {$_.Result -eq 'WARN'}).Count
    $verdict=$(if($core.Count){'NOT READY'}elseif($off.Count){'READY - SOME CHECKS WILL BE SKIPPED'}elseif($warn){'READY WITH WARNINGS'}else{'READY'})
    [pscustomobject]@{Verdict=$verdict;Computer=$env:COMPUTERNAME;CheckedLocal=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Pass=@($rows | Where-Object {$_.Result -eq 'PASS'}).Count;Warn=$warn;Fail=$fails.Count;CoreBlocked=($core.Count -gt 0);SwitchOff=@($off);Rows=$rows.ToArray();Selection=$Sel}
}

if($RequestPath -and $ResultPath){
    $root=[IO.Path]::GetDirectoryName($PSCommandPath)
    try{
        . (Join-Path $root 'Case-Progress.ps1');. (Join-Path $root 'V5-Forensic.ps1');. (Join-Path $root 'V72-Exceptions.ps1')
        try{$script:PfMac=Clear-TcMacMetadata $root}catch{$script:PfMac=$null}
        $sel=Get-Content -LiteralPath $RequestPath -Raw | ConvertFrom-Json
        $work=Join-Path (Split-Path $ResultPath -Parent) 'probes';[void](New-Item $work -ItemType Directory -Force)
        $r=Invoke-CasePreflight $root $sel $work ($ResultPath+'.progress')
        ConvertTo-Json -InputObject $r -Depth 6 | Set-Content -LiteralPath $ResultPath -Encoding UTF8
        exit 0
    }catch{
        ConvertTo-Json -InputObject ([pscustomobject]@{Verdict='PREFLIGHT ERROR';Error=$_.Exception.Message;Rows=@();SwitchOff=@();CoreBlocked=$true;Pass=0;Warn=0;Fail=1}) -Depth 4 | Set-Content -LiteralPath $ResultPath -Encoding UTF8
        exit 1
    }
}
