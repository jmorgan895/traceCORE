#requires -Version 5.1
# traceCORE - offline examination worker. Started by PE-Start.ps1.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$RequestPath)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
$here=[IO.Path]::GetDirectoryName($PSCommandPath)
. (Join-Path $here 'V72-Diag.ps1');$null=Start-RarLog 'OfflineWorker';Add-RarLogCopy (Split-Path -Parent $RequestPath)
. (Join-Path $here 'Pdf-Writer.ps1')
. (Join-Path $here 'V7-Health.ps1')
. (Join-Path $here 'V7-Health-Report.ps1')
. (Join-Path $here 'V7-FixScript.ps1')
. (Join-Path $here 'V7-Offline.ps1')
. (Join-Path $here 'V75-WinArtifacts.ps1')
try{
Invoke-OfflineRun -RequestPath $RequestPath -Root $here
    Close-RarLog 'completed'
}catch{Write-RarError $_ 'The run stopped';Close-RarLog 'stopped with an error';throw}
