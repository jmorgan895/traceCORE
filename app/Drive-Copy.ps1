# traceCORE 7.5 - Copy traceCORE to a drive / Prepare a new drive (worker). Started by the Updates screen.
#   Drive-Copy.ps1 -Job <folder with request.json>     progress.json is written as it goes; a file named stop cancels.
# Command line (no window): Drive-Copy.ps1 -To <mounted drive> [-Platforms windows-x64,macos-arm64,...] [-Zip <release ZIP>]
param([string]$Job='',[string]$To='',[string]$Platforms='',[string]$Zip='')
$ErrorActionPreference='Stop'
$here=$PSScriptRoot
. (Join-Path $here 'V72-Diag.ps1');$null=Start-RarLog 'DriveCopy'
. (Join-Path $here 'V75-Platform.ps1');Initialize-TcPlatformEnv
. (Join-Path $here 'V72-Mail.ps1')
. (Join-Path $here 'V75-Drive.ps1')
if(-not $Job){
    if(-not $To){Write-Host 'Usage: Drive-Copy.ps1 -To <mounted drive, e.g. F:\ or /Volumes/TRACECORE> [-Platforms windows-x64,macos-arm64,macos-x64,linux-x64] [-Zip release.zip]';exit 2}
    $kind=$(if($Zip){'zip'}else{'drive'});$sp=$(if($Zip){(Resolve-Path -LiteralPath $Zip).Path}else{Get-TcDrvDataRoot})
    $src=$(if($Zip){Get-TcDrvSourceFromZip $sp -NoHash}else{Get-TcDrvSourceFromDrive $sp})
    $pl=$(if($Platforms){@($Platforms -split ',' | ForEach-Object {$_.Trim()})}else{@($src.Platforms | ForEach-Object {$_.Id})})
    $t=Get-TcDrvTargetFor $To;$p=Get-TcDrvPlan $src $To $pl $t.C
    Write-Host ('From: '+$src.Kind+' '+$src.Version+' '+$src.Edition+'   To: '+$To+' ('+$p.Action+$(if($p.From){' from '+$p.From}else{''})+')   Needs '+(Format-TcDrvSize $p.NeededBytes)+', free '+(Format-TcDrvSize $p.FreeBytes))
    foreach($w in $p.Warnings){Write-Host ('  note: '+$w)};if(-not $p.Ok){foreach($x in $p.Problems){Write-Host ('  not copied: '+$x)};exit 1}
    $Job=Join-Path (Get-TcDrvJobRoot) ((Get-Date).ToString('yyyyMMdd-HHmmss')+'-cli');[void](New-Item -ItemType Directory -Force -Path $Job)
    Write-TcDrvJson ([pscustomobject]@{Kind='copy';Source=$kind;SourcePath=$sp;Mount=$To;Platforms=$p.Platforms;Identity=[pscustomobject]@{Id=[string]$t.T.Disk.Id;Serial=[string]$t.T.Disk.Serial;SizeBytes=[double]$t.T.Disk.SizeBytes}}) (Join-Path $Job 'request.json')
    $cli=$true
}else{$cli=$false}
$req=Read-TcDrvJson (Join-Path $Job 'request.json')
try{
    if([string]$req.Kind -eq 'prepare'){
        Write-TcDrvJson ([pscustomobject]@{Step='erase';Pct=1;Text='Erasing and setting up the drive (approve the system prompt)';Steps=@();Done=$false}) (Join-Path $Job 'progress.json')
        Write-RarLog 'Info' 'Drive' 'Preparing a drive' @{Disk=[string]$req.Disk.Id;Model=[string]$req.Disk.Model;Size=[string]$req.Disk.SizeBytes}
        $m=Invoke-TcDrvFormat $req.Disk (Get-TcDrvOs)
        $req | Add-Member -NotePropertyName Mount -NotePropertyValue $m -Force
        $req | Add-Member -NotePropertyName Identity -NotePropertyValue ([pscustomobject]@{Id=[string]$req.Disk.Id;Serial=[string]$req.Disk.Serial;SizeBytes=[double]$req.Disk.SizeBytes}) -Force
        $log=Join-TcDrvPath $m 'Reports/_drive/prepare-log.json';Write-TcDrvJson ([pscustomobject]@{When=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Computer=$env:COMPUTERNAME;Disk=$req.Disk;FileSystem='exFAT';Label='TRACECORE'}) $log
    }
    $r=Invoke-TcDrvCopy $req $Job
    Write-RarLog 'Info' 'Drive' 'Copied traceCORE to a drive' @{Mount=$r.Mount;Version=$r.Version;From=$r.From;Files=$r.Files;Ok=$r.Ok}
    if($cli){Write-Host ('Done: '+$r.Mount+' has traceCORE '+$r.Version+' ('+$r.Files+' files checked'+$(if($r.From){', '+$r.From+' kept for going back'}else{''})+').');if(-not $r.Ok){Write-Host ('WARNING, changed: '+($r.Changed -join '; '));exit 1}}
}catch{
    $msg=$_.Exception.Message;$p=Read-TcDrvJson (Join-Path $Job 'progress.json')
    Write-TcDrvJson ([pscustomobject]@{Step='error';Pct=[double](Get-TcDrvP $p 'Pct' 0);Text=$msg;Steps=@(Get-TcDrvP $p 'Steps' @());Done=$true;Error=$msg}) (Join-Path $Job 'progress.json')
    Write-RarLog 'Error' 'Drive' $msg
    if($cli){Write-Host ('Not finished: '+$msg);exit 1}
}
