#requires -Version 5.1
# traceCORE - evidence timeline worker. Started by Evidence-Wizard.ps1.
#   -Extract   read the files listed in session.json (CSV, Excel, PDF, pictures with OCR) -> extracted.csv
#   -Build     build the evidence timeline from reviewed.csv (or extracted.csv) and known-values.csv
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$SessionDir,[switch]$Extract,[switch]$Build)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
$here=[IO.Path]::GetDirectoryName($PSCommandPath)
. (Join-Path $here 'V72-Diag.ps1');$null=Start-RarLog 'EvidenceWorker';Add-RarLogCopy $SessionDir
. (Join-Path $here 'Pdf-Writer.ps1')
. (Join-Path $here 'V7-Evidence.ps1')
. (Join-Path $here 'V7-Evidence-Report.ps1')
try{
if($Extract){Invoke-EvExtract $SessionDir $here}
if($Build){[void](Invoke-EvBuild $SessionDir $here)}
    Close-RarLog 'completed'
}catch{Write-RarError $_ 'The run stopped';Close-RarLog 'stopped with an error';throw}
