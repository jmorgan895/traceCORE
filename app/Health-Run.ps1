#requires -Version 5.1
# traceCORE - IT health check worker. Started by Health-Wizard.ps1.
#   -RequestPath <request.json>        run a check
#   -RebuildFrom <collected.json>      rebuild the reports from saved data (no access to the computer needed)
#   -OutDir <folder>                   where the rebuilt reports go (default: a new folder beside the saved data)
[CmdletBinding()]
param([string]$RequestPath='',[string]$RebuildFrom='',[string]$OutDir='',[switch]$Open)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
$here=[IO.Path]::GetDirectoryName($PSCommandPath)
. (Join-Path $here 'V72-Diag.ps1');$null=Start-RarLog 'HealthWorker';Add-RarLogCopy $(if($RequestPath){Split-Path -Parent $RequestPath}elseif($RebuildFrom){Split-Path -Parent $RebuildFrom}else{''})
. (Join-Path $here 'Pdf-Writer.ps1')
. (Join-Path $here 'V7-Health.ps1')
. (Join-Path $here 'V7-Health-Report.ps1')
. (Join-Path $here 'V7-FixScript.ps1')
. (Join-Path $here 'V7-Offline.ps1')
. (Join-Path $here 'V75-WinArtifacts.ps1')
try{
if($RebuildFrom){
    $r=Invoke-HealthRebuild -CollectedPath $RebuildFrom -Root $here -OutDir $OutDir
    if($Open -and $r.Html){try{Start-Process -FilePath $r.Html}catch{}}
}else{
    Invoke-HealthCheck -RequestPath $RequestPath -Root $here
}
    Close-RarLog 'completed'
}catch{Write-RarError $_ 'The run stopped';Close-RarLog 'stopped with an error';throw}
