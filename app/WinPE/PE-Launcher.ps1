#requires -Version 5.1
# Runs inside the USB's Windows PE (X:\RAR\PE-Launcher.ps1, started by startnet.cmd).
# Finds the tool partition (the one with RAR-TOOLKIT.tag), unlocking it first if it is BitLocker-protected,
# then opens the Offline examination window from it.
$ErrorActionPreference='Continue'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
function Find-Tool {foreach($l in [char[]]'CDEFGHIJKLMNOPQRSTUVWYZ'){$p=[string]$l+':\RAR-TOOLKIT.tag';if(Test-Path -LiteralPath $p){return ([string]$l+':')}};return $null}
$tool=$null
for($i=0;$i -lt 10 -and -not $tool;$i++){$tool=Find-Tool;if(-not $tool){Start-Sleep -Seconds 2}}
while(-not $tool){
    $locked=@();try{foreach($v in @(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction Stop)){try{if((Invoke-CimMethod -InputObject $v -MethodName GetLockStatus).LockStatus -eq 1){$locked+=$v}}catch{}}}catch{}
    if(-not $locked.Count){[void][System.Windows.Forms.MessageBox]::Show('The tool partition (IT-TOOLKIT) was not found. Check the USB drive is plugged in. A command prompt will open.','traceCORE','OK','Warning');Start-Process cmd.exe;return}
    $f=New-Object System.Windows.Forms.Form;$f.Text='Unlock the tool drive';$f.Font=New-Object System.Drawing.Font 'Segoe UI',10;$f.StartPosition='CenterScreen';$f.ClientSize=New-Object System.Drawing.Size 560,230;$f.FormBorderStyle='FixedDialog';$f.TopMost=$true
    $l1=New-Object System.Windows.Forms.Label;$l1.Text='A BitLocker-protected drive was found. If it is the IT-TOOLKIT drive, enter its password (or 48-digit recovery key):';$l1.Location=New-Object System.Drawing.Point 16,14;$l1.Size=New-Object System.Drawing.Size 530,44;$f.Controls.Add($l1)
    $cb=New-Object System.Windows.Forms.ComboBox;$cb.DropDownStyle='DropDownList';$cb.Location=New-Object System.Drawing.Point 16,62;$cb.Width=120;foreach($v in $locked){[void]$cb.Items.Add([string]$v.DriveLetter)};$cb.SelectedIndex=0;$f.Controls.Add($cb)
    $tb=New-Object System.Windows.Forms.TextBox;$tb.Location=New-Object System.Drawing.Point 146,62;$tb.Width=398;$tb.UseSystemPasswordChar=$true;$f.Controls.Add($tb)
    $msg=New-Object System.Windows.Forms.Label;$msg.Location=New-Object System.Drawing.Point 16,100;$msg.Size=New-Object System.Drawing.Size 530,60;$msg.ForeColor=[System.Drawing.Color]::DarkRed;$f.Controls.Add($msg)
    $ok=New-Object System.Windows.Forms.Button;$ok.Text='Unlock';$ok.Location=New-Object System.Drawing.Point 330,176;$ok.Size=New-Object System.Drawing.Size 100,32;$f.Controls.Add($ok);$f.AcceptButton=$ok
    $sk=New-Object System.Windows.Forms.Button;$sk.Text='Skip';$sk.Location=New-Object System.Drawing.Point 440,176;$sk.Size=New-Object System.Drawing.Size 100,32;$f.Controls.Add($sk)
    $state=@{Skip=$false}
    $sk.add_Click({$state.Skip=$true;$f.Close()})
    $ok.add_Click({
        $v=@($locked | Where-Object {[string]$_.DriveLetter -eq [string]$cb.SelectedItem})[0];$t=$tb.Text;$tb.Text=''
        $digits=$t -replace '[^0-9]',''
        $r=if($digits.Length -eq 48){Invoke-CimMethod -InputObject $v -MethodName UnlockWithNumericalPassword -Arguments @{NumericalPassword=($digits -replace '(\d{6})(?=\d)','$1-')}}else{Invoke-CimMethod -InputObject $v -MethodName UnlockWithPassphrase -Arguments @{Passphrase=$t}}
        if($r.ReturnValue -eq 0){$f.Close()}else{$msg.Text=('Not unlocked (code 0x{0:X}). Try again.' -f $r.ReturnValue)}
    })
    [void]$f.ShowDialog();$f.Dispose()
    $tool=Find-Tool
    if(-not $tool -and $state.Skip){Start-Process cmd.exe;return}
}
Set-Location -LiteralPath ($tool+'\')
# 7.2: the app lives in <drive>\traceCORE\ (older drives: at the root); Reports, Cases and case stay at the root.
$app=if(Test-Path -LiteralPath ($tool+'\traceCORE\PE-Start.ps1')){$tool+'\traceCORE'}else{$tool}
$env:RAR_DATA=$tool+'\';$env:RAR_ROOT=$app+'\'
$env:RAR_PORTABLE='1';$tmp=$tool+'\Reports\_temp\pe';[void](New-Item -ItemType Directory -Force -Path $tmp);$env:TEMP=$tmp;$env:TMP=$tmp
Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -ArgumentList @('-NoProfile','-STA','-ExecutionPolicy','Bypass','-File',('"'+$app+'\PE-Start.ps1"')) -Wait
