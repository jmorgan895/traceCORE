#requires -Version 5.1
[CmdletBinding()]
param([string]$UserProfilePath,[string[]]$AdditionalMailbox=@(),[string]$OutputDirectory,[string]$AnalyzeCase,[string]$Start,[string]$End,[string]$TimeZoneId=[TimeZoneInfo]::Local.Id,[ValidateRange(1,120)][int]$MailboxTimeoutMinutes=30)
$ErrorActionPreference='Stop';$root=[IO.Path]::GetDirectoryName($PSCommandPath)
. (Join-Path $root 'Bundle-Common.ps1')
. (Join-Path $root 'Communications-Helpers.ps1')
$caseDir=$null
function Convert-CommunicationBoundary([string]$Value,[string]$ZoneId){
    $zone=[TimeZoneInfo]::FindSystemTimeZoneById($ZoneId);$value=$Value.Trim()
    if($value -match '(?:Z|[+-]\d{2}:\d{2})$'){return [datetimeoffset]::Parse($value,[Globalization.CultureInfo]::InvariantCulture).UtcDateTime}
    $d=[datetime]::ParseExact($value,[string[]]@('yyyy-MM-dd HH:mm','yyyy-M-d H:mm'),[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None)
    $d=[datetime]::SpecifyKind($d,[DateTimeKind]::Unspecified)
    if($zone.IsAmbiguousTime($d) -or $zone.IsInvalidTime($d)){throw 'Boundary falls in an ambiguous/invalid clock-change interval. Use an explicit UTC offset.'}
    [TimeZoneInfo]::ConvertTimeToUtc($d,$zone)
}
try{
    Assert-BundleWindows
    [void](Test-BundleIntegrity $root)
    if(-not $Start){$Start=Read-Host 'Start local date/time (yyyy-MM-dd HH:mm)'}
    if(-not $End){$End=Read-Host 'End excluded local date/time (yyyy-MM-dd HH:mm)'}
    $a=Convert-CommunicationBoundary $Start $TimeZoneId;$b=Convert-CommunicationBoundary $End $TimeZoneId
    if($b -le $a){throw 'End must follow start.'}
    if($AnalyzeCase){
        if($UserProfilePath -or $AdditionalMailbox.Count){throw 'AnalyzeCase cannot be combined with live/local profile discovery.'}
        if(-not(Test-BundleLocalPath $AnalyzeCase)){throw 'Case must be local without redirected links.'}
        $caseDir=(Get-Item -LiteralPath $AnalyzeCase -ErrorAction Stop).FullName
        if(-not(Test-Path (Join-Path $caseDir 'collection.json'))){throw 'Choose a communications case produced by this utility.'}
        if(Test-Path (Join-Path $caseDir 'communications')){throw 'Analysis output already exists. Preserve it and use a copied case with its communications output moved aside for a new analysis.'}
    }else{
        if(-not $UserProfilePath){$UserProfilePath=Read-Host 'Windows user profile path to preserve (for example C:\Users\name)'}
        if(-not $OutputDirectory){$OutputDirectory=Read-Host 'Separate local/removable evidence output folder'}
        if(-not(Test-BundleLocalPath $UserProfilePath) -or -not(Test-BundleLocalPath $OutputDirectory)){throw 'Use local paths without redirected links.'}
        $profile=(Get-Item -LiteralPath $UserProfilePath -ErrorAction Stop).FullName;$out=[IO.Path]::GetFullPath($OutputDirectory)
        if((Test-BundleWithin $out $profile) -or (Test-BundleWithin $profile $out) -or (Test-BundleWithin $out $root) -or (Test-BundleWithin $profile $root)){throw 'Use separate profile, bundle, and output roots; they must not be nested.'}
        foreach($mail in $AdditionalMailbox){if(-not(Test-BundleLocalPath $mail) -or [IO.Path]::GetExtension($mail) -notin @('.pst','.ost')){throw 'Additional mailbox paths must be local PST/OST files.'}}
        $caseDir=Join-Path $out ('Communications_'+(Get-Date -Format 'yyyyMMdd_HHmmss')+'_'+[guid]::NewGuid().ToString('N').Substring(0,6));[void](New-Item $caseDir -ItemType Directory -Force)
        Write-Host 'Preserving local Outlook and Teams artifacts before parsing. No apps are launched or closed.'
        $sources=@(Find-CommunicationSources $profile $AdditionalMailbox)
        $copied=@(Copy-CommunicationSources $sources $caseDir)
        $manifest=[pscustomobject]@{CollectedUtc=[datetime]::UtcNow.ToString('o');Computer=$env:COMPUTERNAME;Profile=$profile;TimeZone=$TimeZoneId;StartUtc=$a.ToString('o');EndUtcExcluded=$b.ToString('o');Sources=$copied;Limits='100000 acquisition entries, 100 GiB attempted byte copies, 50 GiB per file. Non-atomic live/local acquisition; locks/changes may prevent complete capture.'}
        ConvertTo-Json -InputObject $manifest -Depth 9 | Set-Content (Join-Path $caseDir 'collection.json') -Encoding UTF8
    }
    Test-CommunicationAcquisition $caseDir
    $m=Get-Content (Join-Path $caseDir 'collection.json') -Raw | ConvertFrom-Json
    $mailRoot=Join-Path $caseDir 'mail-exports';[void](New-Item $mailRoot -ItemType Directory -Force)
    foreach($s in @($m.Sources | Where-Object {$_.Kind -eq 'ClassicOutlook' -and $_.Status -in @('Copied','Partial')})){
        $mailOut=Join-Path $mailRoot $s.Id
        if(Test-Path (Join-Path $mailOut 'coverage.json')){continue}
        [void](New-Item $mailOut -ItemType Directory -Force)
        try{
            Write-Host ('Parsing allocated local mailbox records: '+$s.Id)
            $exe=Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
            $argsList=@('-NoProfile','-ExecutionPolicy','Bypass','-File',(Join-Path $root 'Export-OutlookFile.ps1'),'-Mailbox',(Join-Path $caseDir $s.Path),'-OutputDirectory',$mailOut)
            $native=Invoke-BundleProcess $exe $argsList $mailOut (Join-Path $mailOut 'stdout.txt') (Join-Path $mailOut 'stderr.txt') ($MailboxTimeoutMinutes*60) $root
            $native | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $mailOut 'worker.json') -Encoding UTF8
            if($native.TimedOut -or $native.ExitCode -ne 0 -or -not(Test-Path (Join-Path $mailOut 'coverage.json'))){
                [pscustomobject]@{Status='Mailbox worker incomplete or failed';Detail=('Exit '+$native.ExitCode+'; timeout '+$native.TimedOut+'. Partial JSONL retained.');Native=$native} | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $mailOut 'coverage.json') -Encoding UTF8
            }
        }catch{[pscustomobject]@{Status='Mailbox worker unavailable';Detail=$_.Exception.Message} | ConvertTo-Json | Set-Content (Join-Path $mailOut 'coverage.json') -Encoding UTF8}
    }
    Write-Host 'Analyzing cached Outlook/Teams stores and local messages. No sign-in or network requests.'
    $python=Join-Path $root 'runtimes/python/python.exe'
    $argsList=@('-I','-B',(Join-Path $root 'adapters/communications.py'),'--case',$caseDir,'--start',$a.ToString('o'),'--end',$b.ToString('o'))
    $native=Invoke-BundleProcess $python $argsList $caseDir (Join-Path $caseDir 'analysis-stdout.txt') (Join-Path $caseDir 'analysis-stderr.txt') 1800 $root
    $native | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $caseDir 'analysis-worker.json') -Encoding UTF8
    if($native.TimedOut -or $native.ExitCode -ne 0){throw 'Communications analysis was incomplete. Preserve the case and inspect analysis-stdout/stderr and worker status.'}
    & (Join-Path $root 'Write-CommunicationsReport.ps1') -CaseDirectory $caseDir
    Write-Host ('Saved PDF, HTML and structured evidence: '+(Join-Path $caseDir 'communications')) -ForegroundColor Green
    Write-Host 'Local caches are incomplete. Read coverage; no findings is not a clean bill of health.'
}catch{if($caseDir -and (Test-Path $caseDir)){($_.Exception.ToString()+"`r`n"+$_.ScriptStackTrace) | Set-Content (Join-Path $caseDir 'collection-error.txt') -Encoding UTF8};Write-Error $_ -ErrorAction Continue;exit 1}

finally{
    if($caseDir -and (Test-Path $caseDir)){
        try{
            $hashes=@(Get-ChildItem $caseDir -File -Recurse | Where-Object {$_.Name -ne 'Final-SHA256.csv'} | ForEach-Object {[pscustomobject]@{Path=$_.FullName.Substring($caseDir.Length+1);Bytes=$_.Length;SHA256=(Get-FileHash -LiteralPath $_.FullName -ErrorAction Stop).Hash}})
            $hashes | Export-Csv (Join-Path $caseDir 'Final-SHA256.csv') -NoTypeInformation -Encoding UTF8
        }catch{Write-Warning ('Final hashing was incomplete: '+$_.Exception.Message)}
    }
}
