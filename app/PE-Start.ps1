#requires -Version 5.1
# traceCORE - Offline examination window.
# Started automatically when the computer boots from the tool USB (WinPE), or from the start window in Windows to
# examine a disk taken from another computer. Unlock BitLocker drives, choose the Windows to examine, copy evidence
# and run the offline IT health check.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
try{
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()
    $here=[IO.Path]::GetDirectoryName($PSCommandPath)
    . (Join-Path $here 'V72-Diag.ps1');$null=Start-RarLog 'OfflineWindow';Register-RarWindowErrors
    $inPE=($env:SystemDrive -eq 'X:')
    $Pal=@{Navy=[System.Drawing.ColorTranslator]::FromHtml('#142D40');Teal=[System.Drawing.ColorTranslator]::FromHtml('#006F73');Muted=[System.Drawing.ColorTranslator]::FromHtml('#536779');Red=[System.Drawing.ColorTranslator]::FromHtml('#A12C32');Line=[System.Drawing.ColorTranslator]::FromHtml('#C9D3DB')}
    $ui=@{Out='';Process=$null;Unlocked=@{}}
    function New-L([string]$Text,[int]$X,[int]$Y,[int]$W=300,[int]$H=22,[double]$Size=10,[bool]$Bold=$false,$Color=$null){$l=New-Object System.Windows.Forms.Label;$l.Text=$Text;$l.Location=New-Object System.Drawing.Point $X,$Y;$l.Size=New-Object System.Drawing.Size $W,$H;$l.Font=New-Object System.Drawing.Font 'Segoe UI',$Size,$(if($Bold){[System.Drawing.FontStyle]::Bold}else{[System.Drawing.FontStyle]::Regular});$l.ForeColor=$(if($Color){$Color}else{$Pal.Navy});$l}
    function New-B([string]$Text,[int]$X,[int]$Y,[int]$W=130,[bool]$Primary=$false){$b=New-Object System.Windows.Forms.Button;$b.Text=$Text;$b.Location=New-Object System.Drawing.Point $X,$Y;$b.Size=New-Object System.Drawing.Size $W,32;$b.FlatStyle='Flat';if($Primary){$b.BackColor=$Pal.Teal;$b.ForeColor=[System.Drawing.Color]::White;$b.FlatAppearance.BorderSize=0}else{$b.BackColor=[System.Drawing.Color]::White;$b.FlatAppearance.BorderColor=$Pal.Line};$b}
    function New-K([string]$Text,[int]$X,[int]$Y,[bool]$Checked=$true,[int]$W=360){$k=New-Object System.Windows.Forms.CheckBox;$k.Text=$Text;$k.Location=New-Object System.Drawing.Point $X,$Y;$k.Size=New-Object System.Drawing.Size $W,24;$k.Checked=$Checked;$k}

    $form=New-Object System.Windows.Forms.Form;$form.Text='Offline examination - traceCORE 7.2';$form.Font=New-Object System.Drawing.Font 'Segoe UI',10;$form.BackColor=[System.Drawing.Color]::White;$form.StartPosition='CenterScreen';$form.ClientSize=New-Object System.Drawing.Size 1000,720;$form.FormBorderStyle='FixedSingle';$form.MaximizeBox=$false
    $hdr=New-Object System.Windows.Forms.Panel;$hdr.Dock='Top';$hdr.Height=74;$hdr.BackColor=$Pal.Navy;$form.Controls.Add($hdr)
    $hdr.Controls.Add((New-L 'Offline examination' 22 8 600 32 16 $true ([System.Drawing.Color]::White)))
    $hdr.Controls.Add((New-L $(if($inPE){'Started from the tool USB (Windows PE). The computer''s own Windows is not running, so its files can be read without it changing them.'}else{'Examine a Windows disk from another computer that is connected to this one (USB dock or second drive).'}) 24 42 950 22 9.5 $false ([System.Drawing.ColorTranslator]::FromHtml('#CFE0EA'))))

    $form.Controls.Add((New-L '1. Drives on this computer' 20 86 400 24 11 $true))
    $grid=New-Object System.Windows.Forms.DataGridView;$grid.Location=New-Object System.Drawing.Point 20,114;$grid.Size=New-Object System.Drawing.Size 960,190;$grid.ReadOnly=$true;$grid.AllowUserToAddRows=$false;$grid.SelectionMode='FullRowSelect';$grid.MultiSelect=$false;$grid.RowHeadersVisible=$false;$grid.BackgroundColor=[System.Drawing.Color]::White;$grid.AutoSizeColumnsMode='Fill';$form.Controls.Add($grid)
    foreach($c in @('Drive','Label','Size (GB)','File system','BitLocker','Windows found')){[void]$grid.Columns.Add($c,$c)}
    $bRef=New-B 'Refresh' 20 312 110;$form.Controls.Add($bRef)
    $bUnl=New-B 'Unlock BitLocker drive...' 138 312 210;$form.Controls.Add($bUnl)
    $form.Controls.Add((New-L 'A locked drive needs its 48-digit recovery key (from the Microsoft account, Entra ID / Intune, Active Directory or a printout) or its BitLocker password. Keys are never saved or logged.' 358 310 620 40 8.5 $false $Pal.Muted))
    $refresh={
        $grid.Rows.Clear()
        $enc=@{};try{foreach($v in @(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction Stop)){$st='Off';$ls=$null;try{$ls=(Invoke-CimMethod -InputObject $v -MethodName GetLockStatus).LockStatus}catch{};if($ls -eq 1){$st='LOCKED'}elseif($v.ProtectionStatus -eq 1){$st='On (unlocked)'}elseif($ui.Unlocked.ContainsKey([string]$v.DriveLetter)){$st='Unlocked'};$enc[[string]$v.DriveLetter]=$st}}catch{}
        foreach($d in @(Get-CimInstance Win32_LogicalDisk -ErrorAction SilentlyContinue | Where-Object {$_.DriveType -in 2,3})){
            $l=[string]$d.DeviceID;if($l -eq 'X:' -and $inPE){continue}
            $win='';$wp=$l+'\Windows\System32\config\SOFTWARE';if(Test-Path -LiteralPath $wp){$win='Yes (last changed '+(Get-Item -LiteralPath $wp -Force).LastWriteTime.ToString('MM/dd/yyyy')+')'}
            if(Test-Path -LiteralPath ($l+'\RAR-TOOLKIT.tag')){$win='(this tool''s drive)'}
            [void]$grid.Rows.Add($l,[string]$d.VolumeName,$(if($d.Size){[Math]::Round($d.Size/1GB,0)}else{''}),[string]$d.FileSystem,$(if($enc.ContainsKey($l)){$enc[$l]}else{''}),$win)
        }
        foreach($k in $enc.Keys){if($enc[$k] -eq 'LOCKED' -and -not @($grid.Rows | Where-Object {$_.Cells[0].Value -eq $k}).Count){[void]$grid.Rows.Add($k,'','','','LOCKED','(unlock to see)')}}
    }
    $bRef.add_Click($refresh)
    $bUnl.add_Click({
        $row=$grid.CurrentRow;if(-not $row){return};$dl=[string]$row.Cells[0].Value
        $dlg=New-Object System.Windows.Forms.Form;$dlg.Text=('Unlock '+$dl);$dlg.Font=$form.Font;$dlg.StartPosition='CenterParent';$dlg.ClientSize=New-Object System.Drawing.Size 560,230;$dlg.FormBorderStyle='FixedDialog';$dlg.MaximizeBox=$false;$dlg.MinimizeBox=$false
        $r1=New-Object System.Windows.Forms.RadioButton;$r1.Text='Recovery key (48 digits)';$r1.Location=New-Object System.Drawing.Point 20,16;$r1.Width=260;$r1.Checked=$true;$dlg.Controls.Add($r1)
        $r2=New-Object System.Windows.Forms.RadioButton;$r2.Text='BitLocker password';$r2.Location=New-Object System.Drawing.Point 290,16;$r2.Width=240;$dlg.Controls.Add($r2)
        $tb=New-Object System.Windows.Forms.TextBox;$tb.Location=New-Object System.Drawing.Point 20,56;$tb.Width=520;$tb.UseSystemPasswordChar=$true;$tb.AccessibleName='Key or password';$dlg.Controls.Add($tb)
        $sh=New-Object System.Windows.Forms.CheckBox;$sh.Text='Show what I type';$sh.Location=New-Object System.Drawing.Point 20,88;$sh.Width=200;$sh.add_CheckedChanged({$tb.UseSystemPasswordChar=-not $sh.Checked});$dlg.Controls.Add($sh)
        $msg=New-L '' 20 120 520 44 9 $false $Pal.Red;$dlg.Controls.Add($msg)
        $ok=New-B 'Unlock' 300 176 110 $true;$dlg.Controls.Add($ok);$cn=New-B 'Cancel' 420 176 110;$dlg.Controls.Add($cn);$cn.add_Click({$dlg.Close()})
        $ok.add_Click({
            try{
                $v=@(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter ("DriveLetter='"+$dl+"'") -ErrorAction Stop)
                if(-not $v.Count){$msg.Text='This drive is not a BitLocker drive.';return}
                $res=if($r1.Checked){Invoke-CimMethod -InputObject $v[0] -MethodName UnlockWithNumericalPassword -Arguments @{NumericalPassword=(($tb.Text -replace '[^0-9]','') -replace '(\d{6})(?=\d)','$1-')}}else{Invoke-CimMethod -InputObject $v[0] -MethodName UnlockWithPassphrase -Arguments @{Passphrase=$tb.Text}}
                $tb.Text=''
                if($res.ReturnValue -eq 0){$ui.Unlocked[$dl]=$true;$dlg.Close();& $refresh}else{$msg.Text=('Not unlocked (code 0x{0:X}). Check the key or password and try again.' -f $res.ReturnValue)}
            }catch{$tb.Text='';$msg.Text=$_.Exception.Message}
        })
        $dlg.AcceptButton=$ok;[void]$dlg.ShowDialog($form);$dlg.Dispose()
    })

    $form.Controls.Add((New-L '2. What to do' 20 360 400 24 11 $true))
    $kCol=New-K 'Save an evidence copy (event logs, registry, app usage, Prefetch, tasks, user registry, PowerShell history)' 24 388 $true 900;$form.Controls.Add($kCol)
    $kBr=New-K 'Include browser history files' 44 412 $true 400;$form.Controls.Add($kBr)
    $kWu=New-K 'Include the Windows Update database (can be several hundred MB)' 44 436 $false 600;$form.Controls.Add($kWu)
    $kDel=New-K 'Find files deleted in the look-back period (recover history, user files, temp files, programs)' 470 412 $true 560;$form.Controls.Add($kDel)
    $kHc=New-K 'Run the offline IT health check:' 24 464 $true 270;$form.Controls.Add($kHc)
    $aS=New-K 'Security' 300 464 $true 100;$form.Controls.Add($aS);$aU=New-K 'Updates & software' 404 464 $true 170;$form.Controls.Add($aU);$aP=New-K 'Performance (logs)' 578 464 $true 170;$form.Controls.Add($aP);$aH=New-K 'Hardware' 752 464 $true 120;$form.Controls.Add($aH)
    $form.Controls.Add((New-L 'Look back' 24 498 80 22 9.5));$per=New-Object System.Windows.Forms.ComboBox;$per.DropDownStyle='DropDownList';$per.Location=New-Object System.Drawing.Point 104,496;$per.Width=140;foreach($t in @('30 days','90 days','180 days','365 days')){[void]$per.Items.Add($t)};$per.SelectedIndex=1;$form.Controls.Add($per)
    $form.Controls.Add((New-L 'Case / ticket' 264 498 100 22 9.5));$tCase=New-Object System.Windows.Forms.TextBox;$tCase.Location=New-Object System.Drawing.Point 364,496;$tCase.Width=180;$form.Controls.Add($tCase)
    $form.Controls.Add((New-L 'Examiner' 560 498 70 22 9.5));$tEx=New-Object System.Windows.Forms.TextBox;$tEx.Location=New-Object System.Drawing.Point 632,496;$tEx.Width=200;$form.Controls.Add($tEx)
    $go=New-B 'Start' 20 540 160 $true;$form.Controls.Add($go)
    $bar=New-Object System.Windows.Forms.ProgressBar;$bar.Location=New-Object System.Drawing.Point 192,546;$bar.Size=New-Object System.Drawing.Size 788,20;$form.Controls.Add($bar)
    $status=New-Object System.Windows.Forms.TextBox;$status.Multiline=$true;$status.ReadOnly=$true;$status.ScrollBars='Vertical';$status.Location=New-Object System.Drawing.Point 20,578;$status.Size=New-Object System.Drawing.Size 960,90;$status.BackColor=[System.Drawing.Color]::White;$status.Text='Select the drive that has Windows on it (unlock it first if it says LOCKED), then Start. Results are saved on the tool USB in Reports.';$form.Controls.Add($status)
    if($inPE){
        $bCmd=New-B 'Command prompt' 20 676 150;$bCmd.add_Click({Start-Process cmd.exe});$form.Controls.Add($bCmd)
        $bRe=New-B 'Restart' 720 676 120;$bRe.add_Click({& wpeutil.exe reboot});$form.Controls.Add($bRe)
        $bOff=New-B 'Shut down' 850 676 130;$bOff.add_Click({& wpeutil.exe shutdown});$form.Controls.Add($bOff)
    }
    $go.add_Click({
        $row=$grid.CurrentRow;if(-not $row){$status.Text='Select a drive first.';return}
        $dl=[string]$row.Cells[0].Value
        if(-not (Test-Path -LiteralPath ($dl+'\Windows\System32\config\SOFTWARE'))){$status.Text=('No Windows installation found on '+$dl+'. Unlock it if it is BitLocker-protected, or pick another drive.');return}
        if(Test-Path -LiteralPath ($dl+'\RAR-TOOLKIT.tag')){$status.Text='That is the tool drive. Pick the computer''s own Windows drive.';return}
        $areas=@();if($aS.Checked){$areas+='Security'};if($aU.Checked){$areas+='Updates'};if($aP.Checked){$areas+='Performance'};if($aH.Checked){$areas+='Hardware'}
        $days=[int](($per.SelectedItem -split ' ')[0])
        $ui.Out=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) ('Reports\Offline_'+($dl.TrimEnd(':'))+'_'+(Get-Date).ToString('yyyyMMdd_HHmmss'));[void](New-Item -ItemType Directory -Force -Path $ui.Out)
        $req=[pscustomobject]@{WindowsVolume=($dl+'\');Areas=$areas;Start=(Get-Date).Date.AddDays(-$days).ToString('yyyy-MM-dd HH:mm');End=(Get-Date).AddDays(1).ToString('yyyy-MM-dd HH:mm');Collect=$kCol.Checked;Browsers=$kBr.Checked;UpdateDb=$kWu.Checked;FindDeleted=$kDel.Checked;Health=($kHc.Checked -and $areas.Count -gt 0);CaseNumber=$tCase.Text;Examiner=$tEx.Text;OutputDirectory=$ui.Out;WasUnlocked=$ui.Unlocked.ContainsKey($dl)}
        $rp=Join-Path $ui.Out 'request.json';[IO.File]::WriteAllText($rp,($req|ConvertTo-Json -Depth 4),(New-Object Text.UTF8Encoding $false))
        $ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $ui.Process=Start-Process -FilePath $ps -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File',('"'+(Join-Path $here 'PE-Run.ps1')+'"'),'-RequestPath',('"'+$rp+'"')) -WindowStyle Hidden -PassThru
        $go.Enabled=$false;$bar.Value=0;$status.Text='Starting...';$timer.Start()
    })
    $timer=New-Object System.Windows.Forms.Timer;$timer.Interval=1000
    $timer.add_Tick({
        $pf=Join-Path $ui.Out 'progress.json'
        if(Test-Path -LiteralPath $pf){
            try{
                $pr=Get-Content -LiteralPath $pf -Raw | ConvertFrom-Json;$bar.Value=[int][Math]::Min(100,[Math]::Max(0,[double]$pr.Percent));$status.Text=[string]$pr.Text
                if($pr.Done){
                    $timer.Stop();$go.Enabled=$true
                    if($pr.Error){$bar.Value=0;$status.Text='Stopped: '+$pr.Error+'  (run-log.txt in '+$ui.Out+')';return}
                    $txt=@([string]$pr.Text,'','Saved on the tool USB: '+$ui.Out)
                    $fc=Join-Path $ui.Out 'findings.csv'
                    if(Test-Path -LiteralPath $fc){$txt+='';$txt+='Most important findings:';foreach($f in @(Import-Csv -LiteralPath $fc | Select-Object -First 8)){if($f.PSObject.Properties['Priority']){$txt+=('  ['+$f.Priority+'] '+$f.Title)}}}
                    $txt+='';$txt+=$(if($inPE){'Open the HTML and PDF report on any computer after restarting.'}else{''})
                    $status.Text=($txt -join [Environment]::NewLine)
                    if(-not $inPE){$h=@(Get-ChildItem -LiteralPath $ui.Out -Filter 'Health-Check_*.html' -ErrorAction SilentlyContinue | Select-Object -First 1);if($h.Count){try{Start-Process -FilePath $h[0].FullName}catch{}}}
                }
            }catch{}
        }
        if($ui.Process -and $ui.Process.HasExited -and -not (Test-Path -LiteralPath $pf)){$timer.Stop();$go.Enabled=$true;$status.Text='The worker stopped before it started. See run-log.txt in '+$ui.Out}
    })
    & $refresh
    [void]$form.ShowDialog()
}catch{
    try{Add-Type -AssemblyName System.Windows.Forms;[void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message,'Offline examination','OK','Error')}catch{Write-Error $_}
}
