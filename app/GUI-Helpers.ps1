# Shared non-visual helpers; Windows PowerShell 5.1 compatible, no downloads.
function Get-GuiWindow {
    param([datetime]$StartDate,[datetime]$EndDate,[datetime]$StartTime,[datetime]$EndTime,[bool]$WholeDays)
    if ($WholeDays) {$start=$StartDate.Date;$end=$EndDate.Date.AddDays(1)}
    else {
        $start=$StartDate.Date.AddHours($StartTime.Hour).AddMinutes($StartTime.Minute)
        $end=$EndDate.Date.AddHours($EndTime.Hour).AddMinutes($EndTime.Minute)
    }
    $start=[datetime]::SpecifyKind($start,[DateTimeKind]::Unspecified)
    $end=[datetime]::SpecifyKind($end,[DateTimeKind]::Unspecified)
    if ($end -le $start) {throw 'Choose an end date/time after the start. In whole-day mode, the same start and end date includes that entire day.'}
    foreach ($t in @($start,$end)) {
        if ([TimeZoneInfo]::Local.IsInvalidTime($t) -or [TimeZoneInfo]::Local.IsAmbiguousTime($t)) {throw 'A selected time falls in a daylight-saving clock change. Use whole days or choose an unambiguous time outside the clock change.'}
    }
    $culture=[Globalization.CultureInfo]::InvariantCulture
    $preview=if ($WholeDays) {'Includes every selected day, through '+$EndDate.ToString('MMMM d, yyyy',$culture)+'.'} else {'Exact times; the end instant is excluded.'}
    [pscustomobject]@{
        Start=$start.ToString('yyyy-MM-dd HH:mm',$culture);End=$end.ToString('yyyy-MM-dd HH:mm',$culture)
        StartUtc=[TimeZoneInfo]::ConvertTimeToUtc($start,[TimeZoneInfo]::Local).ToString('o')
        EndUtc=[TimeZoneInfo]::ConvertTimeToUtc($end,[TimeZoneInfo]::Local).ToString('o')
        Preview=$preview+' Collection window: '+$start.ToString('MMM d, yyyy HH:mm',$culture)+' to '+$end.ToString('MMM d, yyyy HH:mm',$culture)+' (end excluded).'
    }
}
function Test-GuiLocalPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path.StartsWith('\\')) {return $false}
    $full=[IO.Path]::GetFullPath($Path)
    $drive=New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($full))
    if ($drive.DriveType -eq [IO.DriveType]::Network) {return $false}
    $cursor=$full
    while ($cursor) {
        if (Test-Path -LiteralPath $cursor -ErrorAction Stop) {
            $entry=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
            if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {return $false}
        }
        $parent=Split-Path -Path $cursor -Parent
        if ($parent -eq $cursor) {break};$cursor=$parent
    }
    return $true
}
function Quote-GuiArgument {
    param([string]$Value)
    # Windows CommandLineToArgvW quoting: double backslashes before embedded quotes
    # and before the final quote. No shell or Invoke-Expression is involved.
    '"'+([regex]::Replace([regex]::Replace($Value,'(\\*)"','$1$1\"'),'(\\+)$','$1$1'))+'"'
}
function ConvertTo-GuiSafeText {
    param([string]$Value,[int]$Max=120)
    # Case fields go into file names and the report; strip control characters and limit length.
    $v=([string]$Value -replace '[\x00-\x1F\x7F]',' ').Trim()
    if($v.Length -gt $Max){$v=$v.Substring(0,$Max)}
    return $v
}
function New-GuiJob {
    param($Window,[string]$OutputFolder,[bool]$ExportEvtx,[int]$Limit,[int]$DisplayLimit,[bool]$RunDefender=$false,[bool]$RunYara=$false,[string]$ScanFolder='',[int]$MaxMinutes=15,$Case=$null)
    if (-not (Test-GuiLocalPath $OutputFolder)) {throw 'Choose a local output folder without network drives, links or junctions.'}
    if($MaxMinutes -lt 1 -or $MaxMinutes -gt 60){throw 'Scan timeout must be 1-60 minutes.'}
    if(($RunDefender -or $RunYara) -and (-not(Test-GuiLocalPath $ScanFolder) -or -not(Test-Path -LiteralPath $ScanFolder -PathType Container))){throw 'Choose an existing local scan folder for optional scans.'}
    $from=[datetimeoffset]::MinValue;$to=[datetimeoffset]::MinValue
    if(-not [datetimeoffset]::TryParse([string]$Window.Start,[ref]$from) -or -not [datetimeoffset]::TryParse([string]$Window.End,[ref]$to) -or $to -le $from){throw 'Choose valid start and end times; the end must be later than the start (end excluded).'}
    $parent=[IO.Path]::GetFullPath($OutputFolder)
    $caseTag=''
    if($null -ne $Case -and $Case.CaseNumber){$caseTag=((ConvertTo-GuiSafeText $Case.CaseNumber 40) -replace '[^A-Za-z0-9._-]','-')+'_'}
    $run=Join-Path $parent ('Case_'+$caseTag+$env:COMPUTERNAME+'_'+(Get-Date -Format 'yyyyMMdd_HHmmss'))
    if(Test-Path -LiteralPath $run){$run+='_'+[guid]::NewGuid().ToString('N').Substring(0,4)}
    [void](New-Item -Path $run -ItemType Directory -Force)
    $request=[pscustomobject]@{Start=[string]$Window.Start;End=[string]$Window.End;OutputDirectory=$run;ExportEvtx=$ExportEvtx;MaxEventsPerQuery=$Limit;MaxReportEvents=$DisplayLimit;RunDefenderScan=$RunDefender;RunYaraScan=$RunYara;ScanFolder=$ScanFolder;MaxScanMinutes=$MaxMinutes}
    if($null -ne $Case){
        $request | Add-Member NoteProperty CaseNumber (ConvertTo-GuiSafeText $Case.CaseNumber 60)
        $request | Add-Member NoteProperty Examiner (ConvertTo-GuiSafeText $Case.Examiner 80)
        $request | Add-Member NoteProperty CaseNotes (ConvertTo-GuiSafeText $Case.Notes 500)
        $request | Add-Member NoteProperty SkipAddons (-not [bool]$Case.RunAddons)
        $request | Add-Member NoteProperty NoHostChanges (-not [bool]$Case.DeepCollection)
        $request | Add-Member NoteProperty CreatePackage ([bool]$Case.CreatePackage)
        if($Case.PSObject.Properties['MemoryCapture']){$request | Add-Member NoteProperty MemoryCapture ([bool]$Case.MemoryCapture)}
        if($Case.PSObject.Properties['BankSessionsPath'] -and $Case.BankSessionsPath){$request | Add-Member NoteProperty BankSessionsPath ([string]$Case.BankSessionsPath)}
        if($Case.PSObject.Properties['V5'] -and $Case.V5){$request | Add-Member NoteProperty V5 $Case.V5}
        if($Case.PSObject.Properties['Preset'] -and $Case.Preset){$request | Add-Member NoteProperty Preset ([string]$Case.Preset)}
    }
    $path=Join-Path $run 'request.json';$request | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $path -Encoding UTF8
    [pscustomobject]@{Folder=$run;RequestPath=$path;LogPath=(Join-Path $run 'collection.log');ResultPath=(Join-Path $run 'result.json')}
}
function Write-GuiResult {
    param([string]$Folder,[string]$Status,[string]$Report,[string]$ErrorText)
    $tmp=Join-Path $Folder 'result.tmp.json';$final=Join-Path $Folder 'result.json'
    [pscustomobject]@{Status=$Status;ReportPath=$Report;Error=$ErrorText;CompletedUtc=[datetime]::UtcNow.ToString('o')} | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $tmp -Encoding UTF8
    Move-Item -LiteralPath $tmp -Destination $final -Force
}

function Get-GuiRetainedReportPath {
    # The readable copy is outside the evidence tree, which may already be packed.
    param([string]$RunFolder,[string]$Preferred='')
    $copies=@(Get-ChildItem -LiteralPath $RunFolder -File -Filter 'Incident-Trace-Report_*.pdf' -ErrorAction SilentlyContinue |
        Where-Object {($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0} | Sort-Object LastWriteTimeUtc,Name)
    if($copies.Count){return [string]$copies[-1].FullName}
    if($Preferred -and (Test-Path -LiteralPath $Preferred -PathType Leaf)){return [IO.Path]::GetFullPath($Preferred)}
    return ''
}

function New-GuiEvidenceBundle {
    <# Puts one clearly named PDF at the top of the case folder, writes a chain-of-custody record and,
       if requested, seals the evidence folder into a ZIP with a SHA-256 file. Original files are kept. #>
    param([string]$RunFolder,[string]$ReportPath,$Request)
    $evidence=Split-Path -Path $ReportPath -Parent
    $stamp=Get-Date -Format 'yyyyMMdd_HHmmss'
    # v5: one master PDF at the top of the case folder; the other reports go to Appendices\.
    $pdf=Join-Path $RunFolder ('Incident-Trace-Report_'+$env:COMPUTERNAME+'_'+$stamp+'.pdf')
    Copy-Item -LiteralPath $ReportPath -Destination $pdf -ErrorAction Stop
    $app=Join-Path $RunFolder 'Appendices';[void](New-Item -Path $app -ItemType Directory -Force)
    $rsaPdf=Join-Path $evidence 'RSA-Bank-Assessment.pdf'
    if(Test-Path -LiteralPath $rsaPdf){Copy-Item -LiteralPath $rsaPdf -Destination (Join-Path $app ('Appendix-A_RSA-Bank-Assessment_'+$env:COMPUTERNAME+'.pdf')) -ErrorAction SilentlyContinue}
    # v5.9: no whole-mailbox Outlook/Teams appendix; selected messages are in evidence\forensic-v5\email-selected.
    $tech=Join-Path $evidence 'Technical-Report.html';if(Test-Path -LiteralPath $tech){Copy-Item -LiteralPath $tech -Destination (Join-Path $app 'Appendix-C_Technical-Report.html') -ErrorAction SilentlyContinue}
    $tl=Join-Path $evidence 'combined-timeline.csv';if(Test-Path -LiteralPath $tl){Copy-Item -LiteralPath $tl -Destination (Join-Path $RunFolder ('Case-Timeline_'+$env:COMPUTERNAME+'_'+$stamp+'.csv')) -ErrorAction SilentlyContinue}
    $field={param($n) if($Request.PSObject.Properties[$n]){[string]$Request.$n}else{''}}
    $files=@(Get-ChildItem -LiteralPath $evidence -Recurse -File -Force)
    $bytes=0L;foreach($f in $files){$bytes+=$f.Length}
    # 7.2: compress as the run goes. Raw copies and recovered files were packed by their stages; everything still loose
    # in the evidence folder is packed now. Each ZIP is checked file by file before the loose copies are removed.
    if(-not (Get-Command Add-TcEvidencePart -ErrorAction SilentlyContinue)){. (Join-Path $PSScriptRoot 'V72-Pack.ps1')}
    $zipLine='Not packed (option turned off); the evidence folder is loose.';$packingError=''
    $free=Get-TcFreeBytes $RunFolder
    if($Request.PSObject.Properties['CreatePackage'] -and $Request.CreatePackage -and $free -gt 0 -and $free -lt ([long]($bytes*0.5)+256MB)){
        $packingError='Not enough free space to make the requested evidence package.'
        $zipLine='Not packed: only '+[math]::Round($free/1GB,1)+' GB free for '+[math]::Round($bytes/1GB,1)+' GB of evidence. Retained files stay loose; check their manifests and any earlier verified ZIPs.'
    }
    elseif($Request.PSObject.Properties['CreatePackage'] -and $Request.CreatePackage){
        $step='Evidence package and chain of custody'
        $pk=Add-TcEvidencePart -CaseFolder $RunFolder -EvidenceRoot $evidence -Part 'collection' -Paths @($evidence) -Step $step
        try{Add-Content -LiteralPath (Join-Path $RunFolder 'packing-log.txt') -Value ((Get-Date).ToString('yyyy-MM-dd HH:mm:ss')+'  PACK collection: '+$pk.Files+' files, '+[math]::Round($pk.Bytes/1MB,1)+' MB -> '+$pk.Zip+' '+[math]::Round($pk.ZipBytes/1MB,1)+' MB; verified '+$pk.Verified+$(if($pk.Error){'; ERROR '+$pk.Error}else{''})) -Encoding UTF8}catch{}
        if($pk.Error){$packingError=[string]$pk.Error;$zipLine='Packing failed ('+$pk.Error+'). Retained loose files and any earlier verified ZIPs are preserved; completeness has not been established.'}
        elseif(($files.Count -gt 0 -and $pk.Files -eq 0) -or ($pk.Files -gt 0 -and -not $pk.Verified)){$packingError='The evidence package was not verified.';$zipLine=$packingError}
        if(Test-Path -LiteralPath $evidence){if(-not @(Get-ChildItem -LiteralPath $evidence -Recurse -File -Force -ErrorAction SilentlyContinue).Count){Remove-Item -LiteralPath $evidence -Recurse -Force -ErrorAction SilentlyContinue}}
        $man=Join-Path $RunFolder 'evidence-SHA256.csv'
        if(-not $pk.Error -and (Test-Path -LiteralPath $man)){
            $m=@(Import-Csv -LiteralPath $man);$raw=0L;foreach($x in $m){$raw+=[long]$x.Bytes}
            $zips=@(Get-ChildItem -LiteralPath $RunFolder -File -Filter 'Evidence-*.zip');$zb=0L;foreach($z in $zips){$zb+=$z.Length}
            $zipLine=$zips.Count.ToString()+' ZIP file(s), '+$m.Count+' files, '+[math]::Round($raw/1MB,1)+' MB packed into '+[math]::Round($zb/1MB,1)+' MB ('+[math]::Round(100.0*$zb/[Math]::Max([long]1,$raw))+'%). Every file was checked inside its ZIP before the loose copy was removed.'
            foreach($z in $zips){
                $sc=$z.FullName+'.sha256'
                if(-not (Test-Path -LiteralPath $sc)){throw ('The package hash file is missing: '+$z.Name)}
                $expected=((Get-Content -LiteralPath $sc -TotalCount 1) -split '\s+')[0]
                $h=(Get-FileHash -LiteralPath $z.FullName -Algorithm SHA256).Hash
                if($expected -notmatch '^[0-9a-fA-F]{64}$' -or $expected -ne $h){throw ('The evidence ZIP changed after verification: '+$z.Name)}
                $zipLine+=([Environment]::NewLine+'                          '+$z.Name+'  SHA-256: '+$h)
            }
        }
    }
    $evFiles=$files.Count;$evBytes=$bytes
    $man2=Join-Path $RunFolder 'evidence-SHA256.csv';if(Test-Path -LiteralPath $man2){$mm=@(Import-Csv -LiteralPath $man2);$evFiles=$mm.Count+@(Get-ChildItem -LiteralPath $evidence -Recurse -File -Force -ErrorAction SilentlyContinue).Count;$evBytes=0L;foreach($x in $mm){$evBytes+=[long]$x.Bytes}}
    $pdfHash=(Get-FileHash -LiteralPath $pdf -Algorithm SHA256).Hash
    $toolVersion='version not recorded'
    try{$edition=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'edition.json') -Raw -ErrorAction Stop | ConvertFrom-Json;if($edition.Version){$toolVersion=[string]$edition.Version}}catch{}
    $admin='Unknown';try{$admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)}catch{}
    $lines=@(
        'EVIDENCE COLLECTION RECORD / CHAIN OF CUSTODY'
        '=============================================='
        ('Case / reference number : '+(& $field 'CaseNumber'))
        ('Collected by            : '+(& $field 'Examiner'))
        ('Notes                   : '+(& $field 'CaseNotes'))
        ''
        ('Computer name           : '+$env:COMPUTERNAME)
        ('Windows account used    : '+$env:USERDOMAIN+'\'+$env:USERNAME+'  (Administrator: '+$admin+')')
        ('Operating system        : '+[Environment]::OSVersion.VersionString)
        ('Time zone               : '+[TimeZoneInfo]::Local.Id)
        ('Collection finished     : '+(Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz')+'  ('+[datetime]::UtcNow.ToString('u')+')')
        ('Review period (local)   : '+(& $field 'Start')+' to '+(& $field 'End')+' (end excluded)')
        ('Tool                    : traceCORE '+$toolVersion+' incident trace (offline, portable)')
        ('Banking add-on checks   : '+$(if($Request.PSObject.Properties['SkipAddons'] -and $Request.SkipAddons){'Off'}else{'On'}))
        ('Deep collection         : '+$(if($Request.PSObject.Properties['NoHostChanges'] -and $Request.NoHostChanges){'Off (no shadow copy / hive loading / Sysinternals)'}else{'On (see addons-v3.5\RunLog.txt HOSTCHANGE lines)'}))
        ('Bank log comparison     : '+$(if($Request.PSObject.Properties['BankSessionsPath'] -and $Request.BankSessionsPath){[string]$Request.BankSessionsPath}else{'Off'}))
        ('Antivirus exceptions    : '+$(if(Get-Command Get-TcExceptionSummary -ErrorAction SilentlyContinue){Get-TcExceptionSummary}else{'None.'})+' (see antivirus-exceptions.txt)')
        ('Forensic toolkit modules: '+$(if($Request.PSObject.Properties['V5'] -and $Request.V5 -and @($Request.V5.Modules).Count){(@($Request.V5.Modules) -join ', ')}else{'None selected'}))
        ('Statements file         : '+$(if($Request.PSObject.Properties['V5'] -and $Request.V5 -and $Request.V5.StatementsPath){[string]$Request.V5.StatementsPath}else{'None'}))
        ''
        'CONTENTS'
        ('Report                  : '+(Split-Path $pdf -Leaf)+'  SHA-256: '+$pdfHash)
        ('Appendices              : Appendices\ ('+@(Get-ChildItem -LiteralPath $app -File -ErrorAction SilentlyContinue).Count+' files; see the retained directory for exact contents)')
        ('Evidence                : '+(Split-Path $evidence -Leaf)+'  ('+$evFiles+' files, '+[math]::Round($evBytes/1MB,1)+' MB before packing)')
        ('Per-file hashes         : evidence-SHA256.csv (every file, taken while it was packed), plus SHA256.csv and PreScan-SHA256.csv inside the evidence')
        ('Evidence ZIPs           : '+$zipLine)
        ''
        'HANDLING NOTES'
        '- The evidence may contain usernames, IP addresses, command lines and browser history. Reusable browser'
        '  credential, cookie and autofill stores are excluded by default. Store and share as sensitive evidence.'
        '- forensic-v5\ may contain full email/Teams content, a copy of the file-system table ($MFT) and'
        '  registry/app-usage databases. RSA token files are listed with hashes but never copied.'
        '- This is a live triage collection, not a full disk or memory image. Hashes show the files have not'
        '  changed since collection; they do not by themselves establish chain of custody.'
        '- Keep this whole folder together. Verify each ZIP with: Get-FileHash <zip> -Algorithm SHA256 (compare with its .sha256 file).'
        '- The ZIPs open in Windows Explorer or any ZIP tool. Unpacking all of them rebuilds the original evidence folder.'
        ''
        'TRANSFER LOG'
        'Date/time            Released by (name/sign)        Received by (name/sign)        Purpose'
        '-------------------  -----------------------------  -----------------------------  ------------------'
        ''
        ''
        ''
    )
    Set-Content -LiteralPath (Join-Path $RunFolder 'Chain-of-Custody.txt') -Value $lines -Encoding UTF8 -ErrorAction Stop
    if($packingError){throw ('Evidence packaging failed: '+$packingError+' The readable report and retained evidence are preserved.')}
    return $pdf
}

function Read-GuiResult {
    param([string]$Path)
    try {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {throw 'Collector exited without a result. Check collection.log, file permissions and organization policy.'}
        $value=Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        foreach ($name in @('Status','ReportPath','Error')) {if (-not $value.PSObject.Properties[$name]) {throw "Result is missing $name."}}
        if ($value.Status -notin @('Complete','Failed')) {throw 'Result contains an unsupported status.'}
        return $value
    } catch {
        return [pscustomobject]@{Status='Failed';ReportPath='';Error=('Could not read collection result: '+$_.Exception.Message)}
    }
}
