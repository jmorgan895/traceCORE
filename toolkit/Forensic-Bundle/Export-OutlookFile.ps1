#requires -Version 5.1
# Remote Access Review 5.8: classic Outlook PST/OST export with libpff (adapters/read_pst.py + tools/pypff),
# replacing XstReader/XstExport. Same parameters and the same messages.jsonl / coverage.json layout, so the
# rest of the Outlook/Teams analysis is unchanged. Runs on the acquired COPY only; nothing is decrypted.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Mailbox,[Parameter(Mandatory=$true)][string]$OutputDirectory,[ValidateRange(1,1000000)][int]$MaxMessages=100000)
$ErrorActionPreference='Stop';$root=[IO.Path]::GetDirectoryName($PSCommandPath)
. (Join-Path $root 'Bundle-Common.ps1')
Assert-BundleWindows
[void](Test-BundleIntegrity $root)
if(-not(Test-BundleLocalPath $Mailbox) -or -not(Test-BundleLocalPath $OutputDirectory)){throw 'Use local acquired evidence and output paths.'}
if(Test-BundleWithin $OutputDirectory $Mailbox){throw 'Separate mailbox and output paths are required.'}
[void](New-Item $OutputDirectory -ItemType Directory -Force)
$python=Join-Path $root 'runtimes/python/python.exe'
$reader=Join-Path $root 'adapters/read_pst.py'
$work=Join-Path $OutputDirectory 'reader';[void](New-Item $work -ItemType Directory -Force)
$native=Invoke-BundleProcess $python @('-I','-B',$reader,'--input',$Mailbox,'--output',$OutputDirectory,'--format','bundle','--max-messages',[string]$MaxMessages) $work (Join-Path $work 'stdout.txt') (Join-Path $work 'stderr.txt') 7200 $root
$cov=Join-Path $OutputDirectory 'coverage.json'
if($native.TimedOut -or -not(Test-Path -LiteralPath $cov)){
    $err='';try{$err=[IO.File]::ReadAllText($native.Stderr)}catch{}
    [pscustomobject]@{Status='Mailbox parser failed or unsupported';Messages=0;Folders=0;Limited=$false;Errors=@(('Exit '+$native.ExitCode+'; timeout '+$native.TimedOut+'. '+$err).Trim());Meaning='libpff reader did not finish; the acquired mailbox copy is preserved.'} | ConvertTo-Json -Depth 6 | Set-Content $cov -Encoding UTF8
    exit 2
}
if($native.ExitCode -ne 0){exit 2}
