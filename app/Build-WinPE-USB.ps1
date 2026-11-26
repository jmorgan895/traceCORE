#requires -Version 5.1
#requires -RunAsAdministrator
<#
.SYNOPSIS
  Makes the dedicated tool USB: a Secure Boot-ready Windows PE boot partition plus an NTFS partition with this tool.
  Run once on YOUR OWN Windows 10/11 PC (not on a computer being examined), as administrator.

.REQUIREMENTS (free from Microsoft, install once on your PC)
  - Windows ADK (Deployment Tools)            https://learn.microsoft.com/windows-hardware/get-started/adk-install
  - Windows PE add-on for the ADK             (same page)
  ADK 10.1.26100.2454 (December 2024) or later is needed for -UseUefiCa2023.

.WHAT IT DOES
  1. Builds a Windows PE image (copype) and adds Microsoft's optional components: WMI, .NET, scripting, PowerShell,
     storage cmdlets, DISM cmdlets, BitLocker (SecureStartup), Enhanced Storage, FMAPI, Secure Boot cmdlets.
  2. Adds the launcher: at boot it finds the tool partition (unlocking it if it is BitLocker-protected) and opens
     the Offline examination window.
  3. ERASES the USB drive you choose and makes two partitions:
        WINPE       2 GB FAT32  - boot files (Microsoft-signed; boots with Secure Boot on)
        IT-TOOLKIT  rest, NTFS  - this tool and the Reports folder
  4. Writes the boot partition with Microsoft's MakeWinPEMedia, copies this tool to IT-TOOLKIT.
  5. Optionally turns on BitLocker To Go for IT-TOOLKIT (-EncryptToolPartition).

.PARAMETER UseUefiCa2023
  Use boot files signed with the "Windows UEFI CA 2023" certificate. Use this if computers refuse the USB with
  Secure Boot on because the 2011 certificate is revoked on them. Computers that do not yet trust the 2023
  certificate will not boot such a USB; for them build without this switch.
.PARAMETER DriverFolder
  Folder of extra drivers (.inf) to add, for example Intel RST/VMD storage drivers when WinPE does not see the
  computer's internal disk, or network drivers.
.PARAMETER UpdateToolOnly
  Only copy a newer version of this tool to an existing tool USB (-ToolDrive E:). Nothing is erased.

.EXAMPLES
  .\Build-WinPE-USB.ps1
  .\Build-WinPE-USB.ps1 -UseUefiCa2023 -EncryptToolPartition
  .\Build-WinPE-USB.ps1 -DriverFolder D:\Drivers\IntelRST
  .\Build-WinPE-USB.ps1 -UpdateToolOnly -ToolDrive E:
#>
[CmdletBinding()]
param([switch]$UseUefiCa2023,[string]$DriverFolder='',[string]$WorkDir='C:\WinPE_RAR',[int]$BootSizeGB=2,[switch]$EncryptToolPartition,[switch]$UpdateToolOnly,[string]$ToolDrive='')
$ErrorActionPreference='Stop'
$toolRoot=[IO.Path]::GetDirectoryName($PSCommandPath)
# 7.2: copy the whole drive layout (traceCORE.exe + traceCORE\) when the app sits in a traceCORE folder.
$appRoot=$toolRoot;if(Test-Path -LiteralPath (Join-Path (Split-Path $toolRoot -Parent) 'traceCORE.exe')){$toolRoot=Split-Path $toolRoot -Parent}
function Say([string]$t,[string]$c='Gray'){Write-Host $t -ForegroundColor $c}
function Copy-Tool([string]$Dest){
    Say ('Copying the tool to '+$Dest+' ...') Cyan
    & robocopy.exe $toolRoot ($Dest.TrimEnd('\')+'\') /E /XD (Join-Path $toolRoot 'Reports') (Join-Path $toolRoot 'Cases') (Join-Path $toolRoot 'System Volume Information') /XF 'RAR-TOOLKIT.tag' /R:1 /W:1 /NFL /NDL /NJH /NP | Out-Null
    if($LASTEXITCODE -ge 8){throw ('robocopy failed with code '+$LASTEXITCODE)}
    Set-Content -LiteralPath (Join-Path $Dest 'RAR-TOOLKIT.tag') -Value ('traceCORE tool partition. Written '+(Get-Date).ToString('u')) -Encoding ASCII
    [void](New-Item -ItemType Directory -Force -Path (Join-Path $Dest 'Reports'))
}
if($UpdateToolOnly){
    if(-not $ToolDrive -or -not (Test-Path -LiteralPath (Join-Path ($ToolDrive.TrimEnd('\')+'\') 'RAR-TOOLKIT.tag'))){throw 'Give -ToolDrive with the letter of an existing IT-TOOLKIT partition (it has RAR-TOOLKIT.tag at its root).'}
    Copy-Tool ($ToolDrive.TrimEnd('\')+'\');Say 'Tool updated. Reports on the drive were left alone.' Green;return
}
# --- ADK ---
$kits=$null;try{$kits=(Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows Kits\Installed Roots' -ErrorAction Stop).KitsRoot10}catch{}
if(-not $kits){$kits='C:\Program Files (x86)\Windows Kits\10\'}
$adk=Join-Path $kits 'Assessment and Deployment Kit';$dandi=Join-Path $adk 'Deployment Tools\DandISetEnv.bat';$pe=Join-Path $adk 'Windows Preinstallation Environment'
if(-not (Test-Path -LiteralPath $dandi)){throw 'The Windows ADK (Deployment Tools) is not installed. Install it from https://learn.microsoft.com/windows-hardware/get-started/adk-install and run this again.'}
if(-not (Test-Path -LiteralPath (Join-Path $pe 'amd64\en-us\winpe.wim'))){throw 'The Windows PE add-on for the ADK is not installed. Install it from the same page and run this again.'}
$mk=Join-Path $pe 'MakeWinPEMedia.cmd'
if($UseUefiCa2023 -and -not ((Get-Content -LiteralPath $mk -Raw) -match '(?i)bootex')){throw 'This ADK is too old for -UseUefiCa2023. Install ADK 10.1.26100.2454 or later, or build without the switch.'}
# --- choose the USB disk first, so nothing is built for nothing ---
$usb=@(Get-Disk | Where-Object {$_.BusType -eq 'USB' -and -not $_.IsBoot -and -not $_.IsSystem})
if(-not $usb.Count){throw 'No USB disk found. Plug in the flash drive (64 GB or larger recommended).'}
Say 'USB disks found:' Cyan
foreach($d in $usb){Say ('  Disk {0}: {1}  {2:0} GB' -f $d.Number,$d.FriendlyName,($d.Size/1GB))}
$num=Read-Host 'Type the disk number to ERASE and use'
$disk=@($usb | Where-Object {[string]$_.Number -eq $num.Trim()})
if(-not $disk.Count){throw 'That is not one of the USB disks listed.'}
$disk=$disk[0];if($disk.Size -lt 16GB){throw 'The drive is smaller than 16 GB. Use a 64 GB or larger drive.'}
$confirm=Read-Host ('Everything on disk '+$disk.Number+' ('+$disk.FriendlyName+') will be erased. Type ERASE to continue')
if($confirm -cne 'ERASE'){Say 'Cancelled. Nothing was changed.' Yellow;return}
# --- WinPE image ---
if(Test-Path -LiteralPath $WorkDir){Say ('Removing the old work folder '+$WorkDir) Yellow;try{Dismount-WindowsImage -Path (Join-Path $WorkDir 'mount') -Discard -ErrorAction SilentlyContinue | Out-Null}catch{};Remove-Item -LiteralPath $WorkDir -Recurse -Force}
Say 'Creating the Windows PE files (copype)...' Cyan
& cmd.exe /c ('call "'+$dandi+'" >nul && copype amd64 "'+$WorkDir+'"') | Out-Null
if(-not (Test-Path -LiteralPath (Join-Path $WorkDir 'media\sources\boot.wim'))){throw 'copype did not create the Windows PE files.'}
$mount=Join-Path $WorkDir 'mount'
Say 'Opening the Windows PE image...' Cyan
Mount-WindowsImage -ImagePath (Join-Path $WorkDir 'media\sources\boot.wim') -Index 1 -Path $mount | Out-Null
try{
    $ocs=Join-Path $pe 'amd64\WinPE_OCs'
    foreach($oc in @('WinPE-WMI','WinPE-NetFx','WinPE-Scripting','WinPE-PowerShell','WinPE-StorageWMI','WinPE-DismCmdlets','WinPE-SecureStartup','WinPE-EnhancedStorage','WinPE-FMAPI','WinPE-SecureBootCmdlets','WinPE-PlatformId')){
        $cab=Join-Path $ocs ($oc+'.cab');if(-not (Test-Path -LiteralPath $cab)){Say ('  (not in this ADK, skipped) '+$oc) Yellow;continue}
        Say ('  adding '+$oc)
        Add-WindowsPackage -Path $mount -PackagePath $cab | Out-Null
        $lang=Join-Path $ocs ('en-us\'+$oc+'_en-us.cab');if(Test-Path -LiteralPath $lang){Add-WindowsPackage -Path $mount -PackagePath $lang | Out-Null}
    }
    if($DriverFolder){Say ('Adding drivers from '+$DriverFolder) Cyan;Add-WindowsDriver -Path $mount -Driver $DriverFolder -Recurse | Out-Null}
    $rar=Join-Path $mount 'RAR';[void](New-Item -ItemType Directory -Force -Path $rar)
    Copy-Item -LiteralPath (Join-Path $appRoot 'WinPE\PE-Launcher.ps1') -Destination $rar
    $startnet="@echo off`r`nwpeinit`r`npowercfg /s 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c >nul 2>&1`r`necho Starting traceCORE (offline examination)...`r`npowershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File X:\RAR\PE-Launcher.ps1`r`n"
    [IO.File]::WriteAllText((Join-Path $mount 'Windows\System32\startnet.cmd'),$startnet,[Text.Encoding]::ASCII)
    & dism.exe /Image:$mount /Set-ScratchSpace:512 | Out-Null
    Say 'Saving the Windows PE image...' Cyan
    Dismount-WindowsImage -Path $mount -Save | Out-Null
}catch{
    Say ('Building the image failed: '+$_.Exception.Message) Red
    try{Dismount-WindowsImage -Path $mount -Discard | Out-Null}catch{}
    throw
}
# --- partition the USB ---
Say ('Erasing and partitioning disk '+$disk.Number+'...') Cyan
Clear-Disk -Number $disk.Number -RemoveData -RemoveOEM -Confirm:$false
if((Get-Disk -Number $disk.Number).PartitionStyle -eq 'RAW'){Initialize-Disk -Number $disk.Number -PartitionStyle MBR}
$p1=New-Partition -DiskNumber $disk.Number -Size ($BootSizeGB*1GB) -IsActive -AssignDriveLetter
Format-Volume -Partition $p1 -FileSystem FAT32 -NewFileSystemLabel 'WINPE' -Confirm:$false | Out-Null
$p2=New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
Format-Volume -Partition $p2 -FileSystem NTFS -NewFileSystemLabel 'IT-TOOLKIT' -Confirm:$false | Out-Null
$bootL=((Get-Partition -DiskNumber $disk.Number -PartitionNumber $p1.PartitionNumber).DriveLetter+':');$toolL=((Get-Partition -DiskNumber $disk.Number -PartitionNumber $p2.PartitionNumber).DriveLetter+':')
# --- boot files with Microsoft's own tool ---
Say ('Writing the boot partition '+$bootL+' (MakeWinPEMedia'+$(if($UseUefiCa2023){' /bootex, Windows UEFI CA 2023'}else{', Microsoft Windows Production PCA 2011'})+')...') Cyan
$args2='/ufd /f "'+$WorkDir+'" '+$bootL+$(if($UseUefiCa2023){' /bootex'}else{''})
& cmd.exe /c ('call "'+$dandi+'" >nul && MakeWinPEMedia '+$args2)
if($LASTEXITCODE -ne 0){throw ('MakeWinPEMedia failed with code '+$LASTEXITCODE)}
Copy-Tool ($toolL+'\')
if($EncryptToolPartition){
    Say 'Turning on BitLocker To Go for the IT-TOOLKIT partition.' Cyan
    $pw=Read-Host 'Choose a BitLocker password for the tool partition (at least 8 characters)' -AsSecureString
    Enable-BitLocker -MountPoint $toolL -EncryptionMethod XtsAes256 -UsedSpaceOnly -PasswordProtector -Password $pw | Out-Null
    $rk=Add-BitLockerKeyProtector -MountPoint $toolL -RecoveryPasswordProtector
    $key=@((Get-BitLockerVolume -MountPoint $toolL).KeyProtector | Where-Object {$_.KeyProtectorType -eq 'RecoveryPassword'})[-1].RecoveryPassword
    Say 'RECOVERY KEY for the tool partition - store it in your password manager now (it is not saved anywhere):' Yellow
    Say ('   '+$key) Yellow
}
Say '' ;Say ('Done. Boot partition '+$bootL+' (WINPE), tool partition '+$toolL+' (IT-TOOLKIT).') Green
Say 'To use: plug in, start the computer''s boot menu (often F12, F11, Esc or F9), choose the USB (UEFI). Secure Boot can stay on.' Green
Say 'In Windows, open START-HERE.cmd on the IT-TOOLKIT drive as usual.' Green
