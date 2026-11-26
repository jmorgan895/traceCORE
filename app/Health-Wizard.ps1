#requires -Version 5.1
# traceCORE - IT health check window. Simple main screen; extra tools and report details in Advanced options.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
try{
    if($env:OS -ne 'Windows_NT'){throw 'This window requires Windows.'}
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()
    $here=[IO.Path]::GetDirectoryName($PSCommandPath)
    . (Join-Path $here 'V72-Diag.ps1');$null=Start-RarLog 'HealthWindow'
    foreach($f in @('Health-Run.ps1','V7-Health.ps1','V72-Security.ps1','addons\security-products.json','V7-Health-Report.ps1','Pdf-Writer.ps1','pdf-font-widths.json','case\v7-support-dates.csv','addons\tools.manifest.json')){
        if(-not(Test-Path -LiteralPath (Join-Path $here $f))){throw ('Missing '+$f+'. Extract the entire ZIP into one folder before opening START-HERE.cmd.')}
    }
    $Pal=@{Navy=[System.Drawing.ColorTranslator]::FromHtml('#142D40');Teal=[System.Drawing.ColorTranslator]::FromHtml('#006F73');Muted=[System.Drawing.ColorTranslator]::FromHtml('#536779');Red=[System.Drawing.ColorTranslator]::FromHtml('#A12C32');Back=[System.Drawing.ColorTranslator]::FromHtml('#F4F7F9');Line=[System.Drawing.ColorTranslator]::FromHtml('#C9D3DB');Sel=[System.Drawing.ColorTranslator]::FromHtml('#E3F2F1')}
    $isAdmin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $ui=@{Process=$null;Out='';Report='';Running=$false}
    # Advanced options (defaults). Changed only through the Advanced options dialog.
    $opt=[ordered]@{Autoruns=$true;AccessChk=$true;SystemSummary=$true;Du=$true;BatteryReport=$true;QuickNetworkTest=$true;OnlineUpdateSearch=$false;WingetCheck=$false;FixScript=$false;CaseNumber='';Examiner='';Purpose=''}
    function New-L([string]$Text,[int]$X,[int]$Y,[int]$W=300,[int]$H=22,[double]$Size=10,[bool]$Bold=$false,$Color=$null){
        $l=New-Object System.Windows.Forms.Label;$l.Text=$Text;$l.Location=New-Object System.Drawing.Point $X,$Y;$l.Size=New-Object System.Drawing.Size $W,$H
        $l.Font=New-Object System.Drawing.Font 'Segoe UI',$Size,$(if($Bold){[System.Drawing.FontStyle]::Bold}else{[System.Drawing.FontStyle]::Regular});$l.ForeColor=$(if($Color){$Color}else{$Pal.Navy});$l.BackColor=[System.Drawing.Color]::Transparent;$l}
    function New-B([string]$Text,[int]$X,[int]$Y,[int]$W=110,[bool]$Primary=$false,[int]$H=32){
        $b=New-Object System.Windows.Forms.Button;$b.Text=$Text;$b.Location=New-Object System.Drawing.Point $X,$Y;$b.Size=New-Object System.Drawing.Size $W,$H;$b.FlatStyle='Flat';$b.Cursor='Hand'
        if($Primary){$b.BackColor=$Pal.Teal;$b.ForeColor=[System.Drawing.Color]::White;$b.FlatAppearance.BorderSize=0;$b.Font=New-Object System.Drawing.Font 'Segoe UI',11,([System.Drawing.FontStyle]::Bold)}else{$b.BackColor=[System.Drawing.Color]::White;$b.FlatAppearance.BorderColor=$Pal.Line};$b}
    function New-K([string]$Text,[int]$X,[int]$Y,[bool]$Checked=$true,[int]$W=560){$k=New-Object System.Windows.Forms.CheckBox;$k.Text=$Text;$k.Location=New-Object System.Drawing.Point $X,$Y;$k.Size=New-Object System.Drawing.Size $W,24;$k.Checked=$Checked;$k}
    [System.Windows.Forms.Application]::SetUnhandledExceptionMode([System.Windows.Forms.UnhandledExceptionMode]::CatchException)
    [System.Windows.Forms.Application]::add_ThreadException({param($snd,$ev) try{if(Get-Command Write-RarError -ErrorAction SilentlyContinue){Write-RarError $ev.Exception 'Window event' $false}}catch{};try{[void][System.Windows.Forms.MessageBox]::Show(('Something in the window failed:'+[Environment]::NewLine+$ev.Exception.Message),'IT health check','OK','Warning')}catch{}})

    $form=New-Object System.Windows.Forms.Form;$form.Text='IT health check - traceCORE 7.2';$form.Font=New-Object System.Drawing.Font 'Segoe UI',10;$form.BackColor=[System.Drawing.Color]::White
    $form.AutoScaleMode='Dpi';$form.StartPosition='CenterScreen';$form.ClientSize=New-Object System.Drawing.Size 820,640;$form.FormBorderStyle='FixedSingle';$form.MaximizeBox=$false
    $hdr=New-Object System.Windows.Forms.Panel;$hdr.Location=New-Object System.Drawing.Point 0,0;$hdr.Size=New-Object System.Drawing.Size 820,78;$hdr.BackColor=$Pal.Navy;$form.Controls.Add($hdr)
    $hdr.Controls.Add((New-L 'IT health check' 24 10 500 32 17 $true ([System.Drawing.Color]::White)))
    $hdr.Controls.Add((New-L ($env:COMPUTERNAME+'  |  read-only check  |  report written to the tool drive') 26 46 760 22 9.5 $false ([System.Drawing.ColorTranslator]::FromHtml('#CFE0EA'))))

    # What to check: four cards
    $form.Controls.Add((New-L 'What do you want to check?' 24 94 500 24 11.5 $true))
    $cards=@{}
    $defs=@(
        @('Performance','Performance & reliability','Slow start-up, crashes, freezes, blue screens, memory and disk load'),
        @('Security','Security health','Antivirus, firewall, encryption, admins, sign-in failures, risky settings'),
        @('Updates','Updates & software','Windows version support, update history and failures, old programs, drivers'),
        @('Hardware','Hardware & network','Disk health and space, battery, devices, Wi-Fi drops, router and DNS test')
    )
    $i=0
    foreach($d in $defs){
        $x=24+($i%2)*390;$y=126+[Math]::Floor($i/2)*96
        $p=New-Object System.Windows.Forms.Panel;$p.Location=New-Object System.Drawing.Point $x,$y;$p.Size=New-Object System.Drawing.Size 380,86;$p.BackColor=$Pal.Sel;$p.Cursor='Hand';$p.Tag=$d[0]
        $k=New-Object System.Windows.Forms.CheckBox;$k.Text=$d[1];$k.Font=New-Object System.Drawing.Font 'Segoe UI',11,([System.Drawing.FontStyle]::Bold);$k.ForeColor=$Pal.Navy;$k.Location=New-Object System.Drawing.Point 12,10;$k.Size=New-Object System.Drawing.Size 350,26;$k.Checked=$true;$k.BackColor=[System.Drawing.Color]::Transparent;$k.AccessibleName=$d[1]
        $desc=New-L $d[2] 32 40 336 40 9 $false $Pal.Muted
        $p.Controls.Add($k);$p.Controls.Add($desc)
        $k.add_CheckedChanged({param($s,$e) $s.Parent.BackColor=$(if($s.Checked){$Pal.Sel}else{$Pal.Back})})
        $toggle={param($s,$e) $c=$s;if($c -isnot [System.Windows.Forms.Panel]){$c=$c.Parent};foreach($ctl in $c.Controls){if($ctl -is [System.Windows.Forms.CheckBox]){$ctl.Checked=-not $ctl.Checked}}}
        $p.add_Click($toggle);$desc.add_Click($toggle)
        $cards[$d[0]]=$k;$form.Controls.Add($p);$i++
    }

    # Period
    $form.Controls.Add((New-L 'Look back over' 24 330 140 24 11 $true))
    $period=New-Object System.Windows.Forms.ComboBox;$period.DropDownStyle='DropDownList';$period.Location=New-Object System.Drawing.Point 164,328;$period.Width=180;$period.AccessibleName='Period'
    foreach($t in @('Last 7 days','Last 30 days','Last 90 days','Choose dates...')){[void]$period.Items.Add($t)};$period.SelectedIndex=1;$form.Controls.Add($period)
    $mkp={param($x,$v) $d=New-Object System.Windows.Forms.DateTimePicker;$d.Format='Short';$d.Location=New-Object System.Drawing.Point $x,328;$d.Width=130;$d.Value=$v;$d.Visible=$false;$d}
    $fromP=& $mkp 360 ((Get-Date).Date.AddDays(-30));$fromP.AccessibleName='From';$form.Controls.Add($fromP)
    $toL=New-L 'to' 496 331 24 22 10;$toL.Visible=$false;$form.Controls.Add($toL)
    $toP=& $mkp 522 ((Get-Date).Date);$toP.AccessibleName='To';$form.Controls.Add($toP)
    $period.add_SelectedIndexChanged({$c=($period.SelectedIndex -eq 3);$fromP.Visible=$c;$toP.Visible=$c;$toL.Visible=$c})
    $form.Controls.Add((New-L 'Windows keeps most logs for weeks to a few months; older problems may not show.' 24 360 760 20 9 $false $Pal.Muted))

    # Admin note
    $adm=New-L $(if($isAdmin){'Running as administrator: full check.'}else{'Not running as administrator: the Security log, disk health, BitLocker and several settings cannot be read. Close and open START-HERE.cmd again, then accept the administrator prompt.'}) 24 388 770 40 9 $false $(if($isAdmin){$Pal.Teal}else{$Pal.Red})
    $form.Controls.Add($adm)

    # Actions
    $run=New-B 'Start check' 24 440 200 $true 44;$form.Controls.Add($run)
    $adv=New-B 'Advanced options...' 236 446 170;$form.Controls.Add($adv)
    $advNote=New-L '' 418 451 380 22 9 $false $Pal.Muted;$form.Controls.Add($advNote)
    $bar=New-Object System.Windows.Forms.ProgressBar;$bar.Location=New-Object System.Drawing.Point 24,500;$bar.Size=New-Object System.Drawing.Size 770,20;$bar.Maximum=100;$form.Controls.Add($bar)
    $status=New-L 'Choose what to check and select Start check. A typical check takes 2 to 8 minutes.' 24 526 770 44 9.5 $false $Pal.Muted;$form.Controls.Add($status)
    $openR=New-B 'Open report' 24 580 150;$openR.Enabled=$false;$form.Controls.Add($openR)
    $openP=New-B 'Open PDF' 184 580 120;$openP.Enabled=$false;$form.Controls.Add($openP)
    $openF=New-B 'Open folder' 314 580 130;$openX=New-B 'Open Fix-it script' 454 580 170;$openX.Enabled=$false;$form.Controls.Add($openX);$openF.Enabled=$false;$form.Controls.Add($openF)
    $closeB=New-B 'Close' 674 580 120;$closeB.add_Click({$form.Close()});$form.Controls.Add($closeB)

    $updateAdvNote={
        $extra=@();if($opt.OnlineUpdateSearch){$extra+='missing-updates search'};if($opt.WingetCheck){$extra+='winget check'};if($opt.FixScript){$extra+='Fix-it script'};if(-not $opt.Autoruns){$extra+='no Autoruns'};if(-not $opt.QuickNetworkTest){$extra+='no network test'}
        $advNote.Text=$(if($opt.CaseNumber){'Ticket '+$opt.CaseNumber+'. '}else{''})+$(if($extra.Count){'Options: '+($extra -join ', ')}else{''})
    }

    # Advanced options dialog
    $adv.add_Click({
        $dlg=New-Object System.Windows.Forms.Form;$dlg.Text='Advanced options';$dlg.Font=$form.Font;$dlg.BackColor=[System.Drawing.Color]::White;$dlg.AutoScaleMode='Dpi';$dlg.StartPosition='CenterParent';$dlg.ClientSize=New-Object System.Drawing.Size 700,720;$dlg.FormBorderStyle='FixedDialog';$dlg.MaximizeBox=$false;$dlg.MinimizeBox=$false
        $dlg.Controls.Add((New-L 'Extra tools' 20 14 400 24 11.5 $true))
        $dlg.Controls.Add((New-L 'Microsoft Sysinternals programs you linked in Settings > Components (Microsoft does not allow them to be shipped). Each one is checked against its fingerprint and Microsoft signature before it runs.' 20 40 660 36 9 $false $Pal.Muted))
        $kA=New-K 'Autoruns - every start-up item with its digital signature (adds 1 to 5 minutes)' 24 80 $opt.Autoruns 650;$dlg.Controls.Add($kA)
        $kC=New-K 'AccessChk - services an ordinary user could reconfigure (privilege-escalation check)' 24 106 $opt.AccessChk 650;$dlg.Controls.Add($kC)
        $kS=New-K 'PsInfo and Coreinfo - system summary and processor security features' 24 132 $opt.SystemSummary 650;$dlg.Controls.Add($kS)
        $kD=New-K 'Du - largest folders, only when the system drive is low on space' 24 158 $opt.Du 650;$dlg.Controls.Add($kD)
        $dlg.Controls.Add((New-L 'Windows tools' 20 196 400 24 11.5 $true))
        $kB=New-K 'Battery report (powercfg) - saved as battery-report.html with the results' 24 224 $opt.BatteryReport 650;$dlg.Controls.Add($kB)
        $kN=New-K 'Quick network test - ping the router 10 times and look up www.microsoft.com' 24 250 $opt.QuickNetworkTest 650;$dlg.Controls.Add($kN)
        $kU=New-K 'Ask Windows Update which updates are missing (contacts Microsoft or your WSUS server; 1 to 5 minutes)' 24 276 $opt.OnlineUpdateSearch 650;$dlg.Controls.Add($kU)
        $kW=New-K 'Check winget for program updates published by the makers (contacts the winget source)' 24 302 $opt.WingetCheck 650;$dlg.Controls.Add($kW)
        $dlg.Controls.Add((New-L 'Fix-it script' 20 336 400 24 11.5 $true))
        $kF=New-K 'Write a Fix-it script for this computer (updates from the makers and easy security fixes)' 24 362 $opt.FixScript 650;$dlg.Controls.Add($kF)
        $dlg.Controls.Add((New-L 'The check itself changes nothing. The script is saved with the report; it only previews until you run it with -Apply, asks before each item, logs every step and makes a restore point first.' 44 388 630 36 8.5 $false $Pal.Muted))
        $dlg.Controls.Add((New-L 'Report details (optional)' 20 426 400 24 11.5 $true))
        $dlg.Controls.Add((New-L 'Ticket / case' 24 458 110 22 9.5));$tC=New-Object System.Windows.Forms.TextBox;$tC.Location=New-Object System.Drawing.Point 140,456;$tC.Width=180;$tC.Text=$opt.CaseNumber;$tC.AccessibleName='Ticket or case';$dlg.Controls.Add($tC)
        $dlg.Controls.Add((New-L 'Technician' 340 458 90 22 9.5));$tE=New-Object System.Windows.Forms.TextBox;$tE.Location=New-Object System.Drawing.Point 432,456;$tE.Width=240;$tE.Text=$opt.Examiner;$tE.AccessibleName='Technician';$dlg.Controls.Add($tE)
        $dlg.Controls.Add((New-L 'Reason' 24 492 110 22 9.5));$tP=New-Object System.Windows.Forms.TextBox;$tP.Location=New-Object System.Drawing.Point 140,490;$tP.Width=532;$tP.Text=$opt.Purpose;$tP.AccessibleName='Reason for the check';$dlg.Controls.Add($tP)
        $dlg.Controls.Add((New-L 'Other tools' 20 532 400 24 11.5 $true))
        $rb=New-B 'Rebuild a report from saved data...' 24 562 290;$dlg.Controls.Add($rb)
        $dlg.Controls.Add((New-L 'Re-creates the HTML/PDF from a collected.json (for example after editing the support-dates list).' 326 562 350 40 8.5 $false $Pal.Muted))
        $ep=New-B 'Edit end-of-support list' 24 604 290;$dlg.Controls.Add($ep)
        $ep.add_Click({try{Start-Process notepad.exe -ArgumentList ('"'+(Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) 'case\v7-support-dates.csv')+'"')}catch{}})
        $rb.add_Click({
            $od=New-Object System.Windows.Forms.OpenFileDialog;$od.Filter='Collected data (collected.json)|collected.json|JSON files (*.json)|*.json';$od.InitialDirectory=(Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) 'Reports')
            if($od.ShowDialog($dlg) -ne 'OK'){return}
            $ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
            Start-Process -FilePath $ps -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File',('"'+(Join-Path $here 'Health-Run.ps1')+'"'),'-RebuildFrom',('"'+$od.FileName+'"'),'-Open') -WindowStyle Hidden
            [void][System.Windows.Forms.MessageBox]::Show('The report is being rebuilt in a new folder next to the saved data. It opens when ready.','Rebuild','OK','Information')
        })
        $ok=New-B 'OK' 452 670 110 $true 34;$ok.Font=$form.Font;$dlg.Controls.Add($ok);$cancel=New-B 'Cancel' 572 670 110 $false 34;$dlg.Controls.Add($cancel)
        $ok.add_Click({$dlg.DialogResult='OK';$dlg.Close()});$cancel.add_Click({$dlg.DialogResult='Cancel';$dlg.Close()})
        $dlg.AcceptButton=$ok;$dlg.CancelButton=$cancel
        if($dlg.ShowDialog($form) -eq 'OK'){
            $opt.Autoruns=$kA.Checked;$opt.AccessChk=$kC.Checked;$opt.SystemSummary=$kS.Checked;$opt.Du=$kD.Checked;$opt.BatteryReport=$kB.Checked;$opt.QuickNetworkTest=$kN.Checked;$opt.OnlineUpdateSearch=$kU.Checked;$opt.WingetCheck=$kW.Checked;$opt.FixScript=$kF.Checked
            $opt.CaseNumber=$tC.Text.Trim();$opt.Examiner=$tE.Text.Trim();$opt.Purpose=$tP.Text.Trim()
            & $updateAdvNote
        }
        $dlg.Dispose()
    })

    $run.add_Click({
        if($ui.Running){return}
        $areas=@($cards.Keys | Where-Object {$cards[$_].Checked} | Sort-Object {@('Performance','Security','Updates','Hardware').IndexOf($_)})
        if(-not $areas.Count){$status.ForeColor=$Pal.Red;$status.Text='Choose at least one thing to check.';return}
        $end=(Get-Date).AddMinutes(1);$start=switch($period.SelectedIndex){0{(Get-Date).Date.AddDays(-7)}1{(Get-Date).Date.AddDays(-30)}2{(Get-Date).Date.AddDays(-90)}default{$fromP.Value.Date}}
        if($period.SelectedIndex -eq 3){$end=$toP.Value.Date.AddDays(1)}
        if($end -le $start){$status.ForeColor=$Pal.Red;$status.Text='The end date must be after the start date.';return}
        $out=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) ('Reports\Health_'+$env:COMPUTERNAME+'_'+(Get-Date).ToString('yyyyMMdd_HHmmss'))
        [void](New-Item -ItemType Directory -Force -Path $out)
        $req=[pscustomobject]@{Areas=$areas;Start=$start.ToString('yyyy-MM-dd HH:mm',[Globalization.CultureInfo]::InvariantCulture);End=$end.ToString('yyyy-MM-dd HH:mm',[Globalization.CultureInfo]::InvariantCulture);Options=[pscustomobject]@{Autoruns=$opt.Autoruns;AccessChk=$opt.AccessChk;SystemSummary=$opt.SystemSummary;Du=$opt.Du;BatteryReport=$opt.BatteryReport;QuickNetworkTest=$opt.QuickNetworkTest;OnlineUpdateSearch=$opt.OnlineUpdateSearch;WingetCheck=$opt.WingetCheck;FixScript=$opt.FixScript};CaseNumber=$opt.CaseNumber;Examiner=$opt.Examiner;Purpose=$opt.Purpose;OutputDirectory=$out}
        $rp=Join-Path $out 'request.json';[IO.File]::WriteAllText($rp,($req|ConvertTo-Json -Depth 4),(New-Object Text.UTF8Encoding $false))
        $ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $ui.Process=Start-Process -FilePath $ps -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File',('"'+(Join-Path $here 'Health-Run.ps1')+'"'),'-RequestPath',('"'+$rp+'"')) -WindowStyle Hidden -PassThru
        $ui.Out=$out;$ui.Report='';$ui.Running=$true;$run.Enabled=$false;$adv.Enabled=$false;$openR.Enabled=$false;$openP.Enabled=$false;$openF.Enabled=$true;$bar.Value=0
        $status.ForeColor=$Pal.Muted;$status.Text='Starting...';$timer.Start()
    })
    $timer=New-Object System.Windows.Forms.Timer;$timer.Interval=1000
    $timer.add_Tick({
        $pf=Join-Path $ui.Out 'progress.json'
        if(Test-Path -LiteralPath $pf){
            try{
                $pr=Get-Content -LiteralPath $pf -Raw | ConvertFrom-Json
                $bar.Value=[int][Math]::Min(100,[Math]::Max(0,[double]$pr.Percent));$status.Text=[string]$pr.Text
                if($pr.Done){
                    $timer.Stop();$ui.Running=$false;$run.Enabled=$true;$adv.Enabled=$true
                    if($pr.Error){$bar.Value=0;$status.ForeColor=$Pal.Red;$status.Text='Stopped: '+$pr.Error+'  (details in run-log.txt in the results folder)'}
                    else{$ui.Report=[string]$pr.Report;$openR.Enabled=$true;$openP.Enabled=$true;$openX.Enabled=[bool](@(Get-ChildItem -LiteralPath $ui.Out -Filter 'Fix-It_*.ps1' -ErrorAction SilentlyContinue).Count);$status.ForeColor=$Pal.Teal;$status.Text=[string]$pr.Text;try{Start-Process -FilePath $ui.Report}catch{}}
                }
            }catch{}
        }
        if($ui.Running -and $ui.Process -and $ui.Process.HasExited -and -not(Test-Path -LiteralPath $pf)){$timer.Stop();$ui.Running=$false;$run.Enabled=$true;$adv.Enabled=$true;$status.ForeColor=$Pal.Red;$status.Text='The check stopped before it started. See run-log.txt in '+$ui.Out}
    })
    $openR.add_Click({if($ui.Report -and (Test-Path -LiteralPath $ui.Report)){Start-Process -FilePath $ui.Report}})
    $openP.add_Click({$pdf=[IO.Path]::ChangeExtension($ui.Report,'.pdf');if(Test-Path -LiteralPath $pdf){Start-Process -FilePath $pdf}})
    $openX.add_Click({$fx=@(Get-ChildItem -LiteralPath $ui.Out -Filter 'Fix-It_*.ps1' -ErrorAction SilentlyContinue | Select-Object -First 1);if($fx.Count){Start-Process notepad.exe -ArgumentList ('"'+$fx[0].FullName+'"')}})
    $openF.add_Click({if($ui.Out -and (Test-Path -LiteralPath $ui.Out)){Start-Process -FilePath explorer.exe -ArgumentList ('"'+$ui.Out+'"')}})
    $form.AcceptButton=$run
    [void]$form.ShowDialog()
}catch{
    try{Add-Type -AssemblyName System.Windows.Forms;[void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message,'IT health check','OK','Error')}catch{Write-Error $_}
}
