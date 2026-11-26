#requires -Version 5.1
[CmdletBinding()]
param([switch]$SmokeTest,[string]$OutputDirectory=(Join-Path (Get-Location) 'Bundle-Readiness-Results'))
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetDirectoryName($PSCommandPath)
. (Join-Path $root 'Bundle-Common.ps1')
try {
    Write-Host 'Checking bundled files. No evidence collection or scanning is performed.'
    $integrity=Test-BundleIntegrity $root
    Write-Host ('Integrity verified: '+$integrity.Files+' files.') -ForegroundColor Green
    if(-not $SmokeTest){Write-Host 'Windows tool execution has NOT been tested. Run with -SmokeTest on a test Windows x64 computer.';return}
    Assert-BundleWindows
    if(-not(Test-BundleLocalPath $OutputDirectory) -or (Test-BundleWithin $OutputDirectory $root)){throw 'Choose a separate local readiness-output folder outside the bundle.'}
    $out=Join-Path ([IO.Path]::GetFullPath($OutputDirectory)) ('Readiness_'+(Get-Date -Format 'yyyyMMdd_HHmmss')+'_'+[guid]::NewGuid().ToString('N').Substring(0,6))
    [void](New-Item -Path $out -ItemType Directory -Force)
    $results=New-Object 'System.Collections.Generic.List[object]'
    $config=Get-Content (Join-Path $root 'tools.json') -Raw | ConvertFrom-Json
    foreach($tool in $config.Tools){
        Write-Host ('Testing '+$tool.Name+' startup/help only ...')
        $folder=Join-Path $out $tool.Id;[void](New-Item $folder -ItemType Directory)
        $row=[pscustomobject]@{Tool=$tool.Id;Status='Failed';Detail='';Native=$null}
        try {
            $plan=Get-BundleSmokePlan $root $tool
            $native=Invoke-BundleProcess $plan.Executable $plan.Arguments $folder (Join-Path $folder 'stdout.txt') (Join-Path $folder 'stderr.txt') 120 $root
            $row.Native=$native
            $text=(Get-Content $native.Stdout -Raw)+' '+(Get-Content $native.Stderr -Raw)
            if($native.TimedOut){throw 'Startup/help test timed out.'}
            if($native.ExitCode -notin @($tool.SmokeExitCodes)){throw ('Unexpected help exit code: '+$native.ExitCode)}
            if($text -notmatch $tool.SmokePattern){throw 'Expected help/version/import marker not found. Review original output.'}
            $row.Status='Startup check passed';$row.Detail='Help/version/import check only; not forensic accuracy or evidence acquisition validation.'
        }catch{$row.Detail=$_.Exception.Message}
        $results.Add($row);Write-Host ($tool.Id+': '+$row.Status)
    }
    $report=[pscustomobject]@{CreatedUtc=[datetime]::UtcNow.ToString('o');Computer=$env:COMPUTERNAME;PowerShell=[string]$PSVersionTable.PSVersion;OS=[Environment]::OSVersion.VersionString;Integrity=$integrity;Results=$results.ToArray();Meaning='Startup tests only. No evidence files or live scans were processed.'}
    ConvertTo-Json -InputObject $report -Depth 12 | Set-Content (Join-Path $out 'readiness.json') -Encoding UTF8
    Write-Host ('Readiness output: '+$out)
    if(@($results | Where-Object {$_.Status -ne 'Startup check passed'}).Count){throw 'Some startup tests failed. Preserve readiness output and resolve them before using those tools.'}
    Write-Host 'All startup checks passed. Forensic fixture validation remains required before operational use.' -ForegroundColor Green
}catch{Write-Error $_ -ErrorAction Continue;exit 1}
