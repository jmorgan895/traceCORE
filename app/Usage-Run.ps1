#requires -Version 5.1
# traceCORE - computer usage timeline worker. Started by Usage-Wizard.ps1.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$RequestPath)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
$here=[IO.Path]::GetDirectoryName($PSCommandPath)
. (Join-Path $here 'V72-Diag.ps1');$null=Start-RarLog 'UsageWorker';Add-RarLogCopy (Split-Path -Parent $RequestPath)
. (Join-Path $here 'Pdf-Writer.ps1')
. (Join-Path $here 'V6-Usage.ps1')
. (Join-Path $here 'V6-Usage-Report.ps1')
. (Join-Path $here 'V7-Usage-Summary.ps1')
try{
Invoke-UsageTimeline -RequestPath $RequestPath -Root $here
    Close-RarLog 'completed'
}catch{Write-RarError $_ 'The run stopped';Close-RarLog 'stopped with an error';throw}
