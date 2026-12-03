#requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$RequestPath)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
$here=[IO.Path]::GetDirectoryName($PSCommandPath)
. (Join-Path $here 'V72-Diag.ps1');$null=Start-RarLog 'IncidentTraceWorker';Add-RarLogCopy (Split-Path -Parent $RequestPath)
. (Join-Path $here 'GUI-Helpers.ps1')
. (Join-Path $here 'Case-Progress.ps1')
. (Join-Path $here 'V72-Exceptions.ps1')
try{[void](Clear-TcMacMetadata $here)}catch{}
try{Copy-TcExceptionsToCase (Split-Path -Parent $RequestPath) 'start'}catch{}
$folder=Split-Path -Path $RequestPath -Parent
$runStarted=Get-Date
$null=Enable-TcStayAwake
# v5: step-by-step progress for the Case Wizard window.
$env:RAR_PROGRESS=Join-Path $folder 'progress.json'
function Save-TcPowerRecord {
    # power-during-run.csv in the case folder: any sleep, wake or power loss while the run was going (diagnostics only).
    param([string]$Folder,[datetime]$Since)
    $ev=@(Get-TcSleepEvents $Since)
    if($ev.Count){
        $ev | Export-Csv -LiteralPath (Join-Path $Folder 'power-during-run.csv') -NoTypeInformation -Encoding UTF8
        Write-RarLog 'Warn' 'Power' ('The computer slept or lost power during this run: '+(($ev | ForEach-Object {$_.Time+' '+$_.What}) -join '; ')) @{Events=$ev}
    }else{Write-RarLog 'Info' 'Power' 'No sleep or power loss during this run.'}
}
function Write-RunLog {
    # v4.6: antivirus or a scan can hold collection.log open for a moment; retry instead of stopping the run.
    param([string]$Text)
    if((Get-Variable -Name RarLog -Scope Global -ErrorAction SilentlyContinue) -and $global:RarLog){Write-RarLog 'Info' 'Detail' $Text}
    for($i=0;$i -lt 20;$i++){
        try{[IO.File]::AppendAllText((Join-Path $folder 'collection.log'),$Text+[Environment]::NewLine,[Text.Encoding]::UTF8);return}
        catch{Start-Sleep -Milliseconds 250}
    }
}
try {
    if (-not (Test-GuiLocalPath $RequestPath)) {throw 'The request must be a local file.'}
    $q=Get-Content -LiteralPath $RequestPath -Raw | ConvertFrom-Json
    foreach ($key in @('Start','End','OutputDirectory','ExportEvtx','MaxEventsPerQuery','MaxReportEvents')) {
        if (-not $q.PSObject.Properties[$key]) {throw "Missing request field: $key"}
    }
    if ($q.ExportEvtx -isnot [bool]) {throw 'ExportEvtx must be true or false.'}
    if ([IO.Path]::GetFullPath([string]$q.OutputDirectory) -ne [IO.Path]::GetFullPath($folder)) {throw 'Output directory must match the local request folder.'}
    if (-not (Test-GuiLocalPath $folder)) {throw 'The output folder must be local.'}
    $argsForCollector=@{
        Start=[string]$q.Start;End=[string]$q.End;OutputDirectory=$folder
        MaxEventsPerQuery=[int]$q.MaxEventsPerQuery;MaxReportEvents=[int]$q.MaxReportEvents
        BaselinePath=(Join-Path $here 'ScreenConnect-baseline.json');SkipEvtx=(-not $q.ExportEvtx)
    }
    foreach($key in @('RunDefenderScan','RunYaraScan','SkipAddons','NoHostChanges')) {
        if($q.PSObject.Properties[$key]) {
            if($q.$key -isnot [bool]){throw "$key must be true or false."}
            $argsForCollector[$key]=[bool]$q.$key
        }
    }
    if($q.PSObject.Properties['ScanFolder']){$argsForCollector['ScanFolder']=[string]$q.ScanFolder}
    if($q.PSObject.Properties['BankSessionsPath'] -and $q.BankSessionsPath){
        if(-not (Test-GuiLocalPath ([string]$q.BankSessionsPath))){throw 'Bank login log must be a local file.'}
        $argsForCollector['BankSessionsPath']=[string]$q.BankSessionsPath
    }
    foreach($key in @('CaseNumber','Examiner')){if($q.PSObject.Properties[$key]){$argsForCollector[$key]=(ConvertTo-GuiSafeText ([string]$q.$key) 80)}}
    if($q.PSObject.Properties['MaxScanMinutes']){
        $limit=[int]$q.MaxScanMinutes;if($limit -lt 1 -or $limit -gt 60){throw 'Invalid scan timeout.'}
        $argsForCollector['MaxScanMinutes']=$limit
    }

    $argsForCollector['CaseRequestPath']=$RequestPath
    $v5mods=@();if($q.PSObject.Properties['V5'] -and $q.V5 -and $q.V5.PSObject.Properties['Modules']){$v5mods=@($q.V5.Modules)}
    $scans=(($q.PSObject.Properties['RunDefenderScan'] -and $q.RunDefenderScan) -or ($q.PSObject.Properties['RunYaraScan'] -and $q.RunYaraScan))
    $addonsOn=-not($q.PSObject.Properties['SkipAddons'] -and $q.SkipAddons)
    Initialize-CaseProgress (Get-CaseProgressPlan $v5mods $scans $addonsOn ($q.PSObject.Properties['BankSessionsPath'] -and $q.BankSessionsPath))
    Set-CaseProgress 'Event logs and core evidence' 'Running'
    # Run in this worker process, with all diagnostic streams preserved on disk.
    $paths=@(& (Join-Path $here 'Review-RemoteAccess.ps1') @argsForCollector 2>&1 3>&1 4>&1 5>&1 6>&1 | ForEach-Object {
        if ($_ -is [string] -and $_.EndsWith('Report.pdf') -and (Test-Path -LiteralPath $_ -PathType Leaf)) {$_}
        elseif($_ -is [Management.Automation.ErrorRecord]){
            # Formatting an ErrorRecord alone can collapse it to just "Export-Csv :".
            if(Get-Command Write-RarError -ErrorAction SilentlyContinue){Write-RarError $_ 'Collector diagnostic stream' $true}
            Write-RunLog ($_.Exception.Message+"`r`n"+$_.ScriptStackTrace)
        }
        else {Write-RunLog (($_ | Out-String -Width 180).TrimEnd())}
    })
    $paths=@($paths | Select-Object -Unique)
    if ($paths.Count -lt 1) {
        # v4.5 fallback: the collector finished but did not pass its path back; find the newest Report.pdf in this run.
        $found=@(Get-ChildItem -LiteralPath $folder -Recurse -Filter 'Report.pdf' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime)
        if ($found.Count) {$paths=@($found[-1].FullName);Write-RunLog ('Report path recovered from folder: '+$paths[0])}
    }
    if ($paths.Count -lt 1) {throw 'Collection ended without a report path. Check collection.log for details.'}
    $final=[string]$paths[-1]
    try {
        Write-RunLog 'Bundling: copying master PDF and appendices, writing chain-of-custody record and sealing evidence package ...'
        Set-CaseProgress 'Evidence package and chain of custody' 'Running'
        $final=New-GuiEvidenceBundle $folder $final $q
        Set-CaseProgress 'Evidence package and chain of custody' 'Done'
        Write-RunLog ('Bundle complete: '+$folder)
    } catch {
        Set-CaseProgress 'Evidence package and chain of custody' 'Failed' $_.Exception.Message
        Write-RunLog ('Bundling failed; retained evidence must be reviewed: '+$_.Exception.Message)
        throw
    }
    if(-not $final -or -not (Test-Path -LiteralPath $final -PathType Leaf)){throw 'The final readable report is missing. Check the retained evidence and collection.log.'}
    try{Copy-TcExceptionsToCase $folder 'end'}catch{}
    try{Save-TcPowerRecord $folder $runStarted}catch{}
    Disable-TcStayAwake
    Write-GuiResult $folder 'Complete' $final ''
    exit 0
} catch {
    $text=$_.Exception.Message+"`r`n"+$_.ScriptStackTrace
    try {Stop-CaseProgress $_.Exception.Message} catch {}
    try{Save-TcPowerRecord $folder $runStarted}catch{}
    Disable-TcStayAwake
    try {
        Write-RunLog $text
        $retained=Get-GuiRetainedReportPath $folder $(if(Get-Variable -Name final -ErrorAction SilentlyContinue){[string]$final}else{''})
        Write-GuiResult $folder 'Failed' $retained $text
    } catch {Write-Error 'Could not save collection error details.' -ErrorAction Continue}
    exit 1
}
