#requires -Version 5.1
<#
  Makes a traceCORE build fully self-contained by adding Microsoft's Fixed Version WebView2 Runtime (the display
  engine the app window uses). Without it traceCORE uses the WebView2 Runtime that ships with Windows 10/11, and
  falls back to the classic windows where there is none (Windows PE).

  1. Download "Fixed Version" x64 from https://developer.microsoft.com/microsoft-edge/webview2/ (a .cab file).
  2. Run:  powershell -ExecutionPolicy Bypass -File build\Add-WebView2Runtime.ps1 -Cab <path to the .cab> [-AppRoot <traceCORE folder>]
  The runtime goes to traceCORE\runtime\webview2 (about 180 MB). traceCORE.exe uses it automatically.
  Microsoft permits redistributing the Fixed Version runtime with an app; its licence is in the runtime folder.
#>
param([Parameter(Mandatory=$true)][string]$Cab,[string]$AppRoot=(Split-Path -Parent $PSScriptRoot))
$ErrorActionPreference='Stop'
if(-not (Test-Path -LiteralPath $Cab)){throw "Not found: $Cab"}
$sig=Get-AuthenticodeSignature -LiteralPath $Cab
if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation'){throw 'The .cab does not carry a valid Microsoft signature.'}
$work=Join-Path ([IO.Path]::GetTempPath()) ('wv2-'+[guid]::NewGuid().ToString('N'));[void](New-Item -ItemType Directory -Path $work)
try{
    & "$env:SystemRoot\System32\expand.exe" -F:* $Cab $work | Out-Null
    $exe=@(Get-ChildItem -LiteralPath $work -Recurse -Filter msedgewebview2.exe | Select-Object -First 1)
    if(-not $exe.Count){throw 'msedgewebview2.exe was not found in the .cab.'}
    $dest=Join-Path $AppRoot 'runtime\webview2'
    if(Test-Path -LiteralPath $dest){Remove-Item -LiteralPath $dest -Recurse -Force}
    [void](New-Item -ItemType Directory -Force -Path $dest)
    Copy-Item -Path (Join-Path $exe[0].DirectoryName '*') -Destination $dest -Recurse -Force
    $v=(Get-Item -LiteralPath (Join-Path $dest 'msedgewebview2.exe')).VersionInfo.ProductVersion
    "WebView2 Fixed Version Runtime $v added to $dest"
}finally{Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue}
