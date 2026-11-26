#requires -Version 5.1
# traceCORE - first window opened by START-HERE.cmd: choose what to do.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
try{
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()
    $here=[IO.Path]::GetDirectoryName($PSCommandPath)
    . (Join-Path $here 'V72-Diag.ps1');$null=Start-RarLog 'StartMenu';Register-RarWindowErrors
    $navy=[System.Drawing.ColorTranslator]::FromHtml('#142D40');$teal=[System.Drawing.ColorTranslator]::FromHtml('#006F73');$muted=[System.Drawing.ColorTranslator]::FromHtml('#536779')
    $form=New-Object System.Windows.Forms.Form;$form.Text='traceCORE 7.2';$form.Font=New-Object System.Drawing.Font 'Segoe UI',10;$form.BackColor=[System.Drawing.Color]::White
    $form.AutoScaleMode='Dpi';$form.StartPosition='CenterScreen';$form.ClientSize=New-Object System.Drawing.Size 760,760;$form.FormBorderStyle='FixedDialog';$form.MaximizeBox=$false
    $hdr=New-Object System.Windows.Forms.Panel;$hdr.Dock='Top';$hdr.Height=64;$hdr.BackColor=$navy;$form.Controls.Add($hdr)
    $t=New-Object System.Windows.Forms.Label;$t.Text='What do you want to do?';$t.Font=New-Object System.Drawing.Font 'Segoe UI',15,([System.Drawing.FontStyle]::Bold);$t.ForeColor=[System.Drawing.Color]::White;$t.Location=New-Object System.Drawing.Point 24,8;$t.Size=New-Object System.Drawing.Size 600,30;$hdr.Controls.Add($t)
    $s=New-Object System.Windows.Forms.Label;$s.Text=($env:COMPUTERNAME+'  |  everything runs from this drive; results are saved in its Reports folder');$s.ForeColor=[System.Drawing.ColorTranslator]::FromHtml('#CFE0EA');$s.Location=New-Object System.Drawing.Point 26,38;$s.Size=New-Object System.Drawing.Size 700,20;$s.Font=New-Object System.Drawing.Font 'Segoe UI',9;$hdr.Controls.Add($s)
    $script:choice=$null
    $mk={param([string]$Title,[string]$Text,[int]$Y,[string]$Script)
        $b=New-Object System.Windows.Forms.Button;$b.Location=New-Object System.Drawing.Point 24,$Y;$b.Size=New-Object System.Drawing.Size 712,84;$b.FlatStyle='Flat';$b.BackColor=[System.Drawing.Color]::White;$b.FlatAppearance.BorderColor=$teal;$b.Cursor='Hand';$b.TextAlign='MiddleLeft';$b.Padding=New-Object System.Windows.Forms.Padding 14,0,14,0
        $b.Text=$Title+[Environment]::NewLine+$Text;$b.Tag=$Script
        $b.add_Click({param($snd,$e) $script:choice=[string]$snd.Tag;$form.Close()})
        $form.Controls.Add($b)}
    & $mk 'IT health check' 'Performance, security, updates and software, hardware and network. Findings with what to do, a timeline, a PDF, and (Advanced) a Fix-it script.' 78 'Health-Wizard.ps1'
    & $mk 'Computer usage timeline' 'One user and a period: when the computer was used, programs and websites, what was clicked, an executive summary and a claimed-schedule check.' 170 'Usage-Wizard.ps1'
    & $mk 'Evidence timeline' 'Bring in sign-in logs, phone records, known IPs/numbers and statements (files or screenshots); check them; build one timeline that compares them.' 262 'Evidence-Wizard.ps1'
    & $mk 'Case timeline (review and publish)' 'One case folder: add evidence and collection runs, let the tool compare them and draft the timeline, then review every row.' 354 'Case-Timeline.ps1'
    & $mk 'Incident trace' 'Trace what happened on one computer in a set period: remote-access tools, sign-ins, browser and email traces, deleted files, security software and malware, compared with bank or provider records. Sealed with chain of custody.' 446 'Case-Wizard.ps1'
    & $mk 'Offline examination (disk from another computer)' 'Unlock BitLocker, copy evidence and run the offline health check on a Windows drive that is not running. Booting from this USB opens this automatically.' 538 'PE-Start.ps1'
    $lk={param([string]$Text,[int]$X,[scriptblock]$Do)
        $l=New-Object System.Windows.Forms.LinkLabel;$l.Text=$Text;$l.Location=New-Object System.Drawing.Point $X,648;$l.AutoSize=$true;$l.LinkColor=$teal;$l.add_LinkClicked($Do);$form.Controls.Add($l)}
    & $lk 'What this tool checks (for staff, leadership, insurers, police)' 24 {try{Start-Process -FilePath (Join-Path $here 'WHAT-IT-CHECKS.html')}catch{}}
    & $lk 'Open the Reports folder' 452 {$r=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) 'Reports';[void](New-Item -ItemType Directory -Force -Path $r);Start-Process -FilePath explorer.exe -ArgumentList ('"'+$r+'"')}
    & $lk 'Read me' 640 {try{Start-Process notepad.exe -ArgumentList ('"'+(Join-Path $here 'READ-ME.txt')+'"')}catch{}}
    $n=New-Object System.Windows.Forms.LinkLabel;$n.Text='Make this a bootable tool USB (Windows PE, BitLocker unlock, Secure Boot) - how to';$n.Location=New-Object System.Drawing.Point 24,678;$n.AutoSize=$true;$n.LinkColor=$teal
    $n.add_LinkClicked({try{Start-Process -FilePath ((Join-Path $here 'WHAT-IT-CHECKS.html')+'#fd')}catch{try{Start-Process -FilePath (Join-Path $here 'WHAT-IT-CHECKS.html')}catch{}}})
    $form.Controls.Add($n)
    $st=New-Object System.Windows.Forms.LinkLabel;$st.Text='Settings and third-party components';$st.Location=New-Object System.Drawing.Point 452,708;$st.AutoSize=$true;$st.LinkColor=$teal
    $st.add_LinkClicked({$ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe';Start-Process -FilePath $ps -ArgumentList @('-NoProfile','-STA','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File',('"'+(Join-Path $here 'Settings.ps1')+'"')) -WindowStyle Hidden})
    $form.Controls.Add($st)
    $dg=New-Object System.Windows.Forms.LinkLabel;$dg.Text='Save diagnostics for support';$dg.Location=New-Object System.Drawing.Point 24,708;$dg.AutoSize=$true;$dg.LinkColor=$teal
    $dg.add_LinkClicked({try{$z=Save-RarDiagnostics;Start-Process -FilePath explorer.exe -ArgumentList ('/select,"'+$z+'"')}catch{[void][System.Windows.Forms.MessageBox]::Show(('Diagnostics could not be saved: '+$_.Exception.Message),'traceCORE','OK','Warning')}})
    $form.Controls.Add($dg)
    # 7.2: macOS metadata cleaned from the tool folders; antivirus exceptions still in place are shown with a way to remove them.
    try{. (Join-Path $here 'V72-Exceptions.ps1');[void](Clear-TcMacMetadata $here)}catch{}
    try{
        $exAct=@(Get-TcActiveExceptions)
        if($exAct.Count){
            $ex=New-Object System.Windows.Forms.LinkLabel;$ex.Text=('Antivirus exceptions added by traceCORE are still in place ('+$exAct.Count+') - review and remove');$ex.Location=New-Object System.Drawing.Point 24,736;$ex.AutoSize=$true;$ex.LinkColor=[System.Drawing.ColorTranslator]::FromHtml('#A3221B')
            $ex.add_LinkClicked({
                $nl=[Environment]::NewLine;$act=@(Get-TcActiveExceptions)
                $a=[System.Windows.Forms.MessageBox]::Show($form,('Added by traceCORE and still in place:'+$nl+((@($act | ForEach-Object {'  '+$_.Product+': '+$_.Item+' (added '+$_.Added+')'})) -join $nl)+$nl+$nl+'Remove them now? The removal is recorded in Reports\_exceptions\exceptions-log.csv.'),'Antivirus exceptions','YesNo','Question')
                if($a -ne 'Yes'){return}
                $r=Remove-TcExceptions
                if(@($r.ManualToRemove).Count){$q=[System.Windows.Forms.MessageBox]::Show($form,('Remove these by hand in the product, then click Yes to record it:'+$nl+((@($r.ManualToRemove | ForEach-Object {'  '+$_.Product+': '+$_.Item})) -join $nl)),'Antivirus exceptions','YesNo','Information');if($q -eq 'Yes'){$r=Remove-TcExceptions -ManualConfirmed}}
                [void][System.Windows.Forms.MessageBox]::Show($form,('Removed: '+@($r.Removed).Count+'. Still in place: '+@($r.StillActive).Count+'.'),'Antivirus exceptions','OK','Information')
                if(-not @($r.StillActive).Count){$ex.Visible=$false}
            })
            $form.ClientSize=New-Object System.Drawing.Size 760,770;$form.Controls.Add($ex)
        }
    }catch{}
    $edPath=Join-Path $here 'edition.json'
    if(Test-Path -LiteralPath $edPath){try{$edi=Get-Content -LiteralPath $edPath -Raw | ConvertFrom-Json;if($edi.Edition -eq 'Internal'){$form.Text+=' - Internal edition';$t.Text='What do you want to do?   (internal edition - not for distribution)'}}catch{}}
    $form.add_Shown({
        try{$sig=Test-RarSignatures
            if($sig.Signed){$s.Text=($env:COMPUTERNAME+'  |  '+$sig.Text);if(@($sig.Problems).Count){$s.ForeColor=[System.Drawing.ColorTranslator]::FromHtml('#FFB4A8')}}
        }catch{}
    })
    [void]$form.ShowDialog()
    if($script:choice){
        $ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        Write-RarLog 'Info' 'Launch' ('Opening '+$script:choice);Start-Process -FilePath $ps -ArgumentList @('-NoProfile','-STA','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File',('"'+(Join-Path $here $script:choice)+'"')) -WindowStyle Hidden
    }
}catch{
    try{Write-RarError $_ 'Start window'}catch{}
    try{[void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message,'traceCORE','OK','Error')}catch{Write-Error $_}
}
