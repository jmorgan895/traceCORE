#requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
try {
    if ($env:OS -ne 'Windows_NT') {throw 'This interface requires Windows.'}
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()
    if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') {throw 'Launch with START-HERE.cmd, which starts Windows PowerShell in STA mode.'}
    $here=[IO.Path]::GetDirectoryName($PSCommandPath)
    . (Join-Path $here 'GUI-Helpers.ps1')
    foreach ($file in @('Run-Collection.ps1','Review-RemoteAccess.ps1','ScreenConnect-baseline.json','Pdf-Writer.ps1','V3-Evidence.ps1','V3-Scans.ps1','V3-Report.ps1','V35-Addons.ps1','V4-Correlation.ps1','V45-Rsa.ps1','V46-Tamper.ps1','addons\Modules\EvidenceAddons.psm1','addons\Modules\BankCorrelation.psm1','addons\Modules\RsaEvidence.psm1','addons\Modules\TamperEvidence.psm1','addons\Tools\ManagedEsent\Esent.Interop.dll','pdf-font-widths.json')) {
        if (-not (Test-Path -LiteralPath (Join-Path $here $file))) {throw "Missing $file. Extract the entire ZIP into one folder before opening the launcher."}
    }
    $navy=[System.Drawing.ColorTranslator]::FromHtml('#142D40')
    $teal=[System.Drawing.ColorTranslator]::FromHtml('#006F73')
    $muted=[System.Drawing.ColorTranslator]::FromHtml('#536779')
    $red=[System.Drawing.ColorTranslator]::FromHtml('#A12C32')
    $ui=@{Process=$null;Job=$null;Report='';Running=$false;Opened=$false;Started=$null;LastLog=''}
    function New-UiLabel([string]$Text,[int]$Size=10,[bool]$Bold=$false) {
        $l=New-Object System.Windows.Forms.Label;$l.Text=$Text;$l.Dock='Fill';$l.AutoSize=$false
        $style=if ($Bold) {[System.Drawing.FontStyle]::Bold}else{[System.Drawing.FontStyle]::Regular}
        $l.Font=New-Object System.Drawing.Font 'Segoe UI',$Size,$style;$l.ForeColor=$navy;$l.TextAlign='MiddleLeft';$l.Margin=New-Object System.Windows.Forms.Padding 3
        $l
    }
    function New-UiButton([string]$Text) {
        $b=New-Object System.Windows.Forms.Button;$b.Text=$Text;$b.AutoSize=$true;$b.MinimumSize=New-Object System.Drawing.Size 105,34
        $b.FlatStyle='Flat';$b.FlatAppearance.BorderColor=[System.Drawing.ColorTranslator]::FromHtml('#C3CFD8');$b.BackColor=[System.Drawing.Color]::White
        $b.Cursor='Hand';$b.Margin=New-Object System.Windows.Forms.Padding 4;$b
    }
    function New-UiGrid([int]$Columns,[int]$Rows) {
        $t=New-Object System.Windows.Forms.TableLayoutPanel;$t.ColumnCount=$Columns;$t.RowCount=$Rows;$t.Dock='Fill';$t.Margin=New-Object System.Windows.Forms.Padding 0
        $t
    }
    function New-DatePicker {
        $p=New-Object System.Windows.Forms.DateTimePicker;$p.Format='Custom';$p.CustomFormat='ddd, MMM d, yyyy';$p.Dock='Fill';$p.Margin=New-Object System.Windows.Forms.Padding 3,6,10,3;$p
    }
    function New-TimePicker {
        $p=New-Object System.Windows.Forms.DateTimePicker;$p.Format='Custom';$p.CustomFormat='HH:mm';$p.ShowUpDown=$true;$p.Dock='Fill';$p.Margin=New-Object System.Windows.Forms.Padding 3,6,10,3;$p
    }
    $form=New-Object System.Windows.Forms.Form;$form.Text='traceCORE 7.2 | Evidence, bank comparison, RSA authenticator review and executive PDF'
    $form.Font=New-Object System.Drawing.Font 'Segoe UI',10;$form.BackColor=[System.Drawing.ColorTranslator]::FromHtml('#F1F5F8')
    $form.AutoScaleMode='Dpi';$form.StartPosition='CenterScreen';$form.MinimumSize=New-Object System.Drawing.Size 780,600
    $area=[System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    $form.Size=New-Object System.Drawing.Size ([math]::Min(1040,$area.Width-30)),([math]::Min(850,$area.Height-40))
    $form.AutoScroll=$true
    $root=New-UiGrid 1 5;$root.Dock='Top';$root.Height=900;$root.Padding=New-Object System.Windows.Forms.Padding 20
    foreach ($height in @(82,205,317)) {[void]$root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle 'Absolute',$height))}
    [void]$root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle 'Percent',100));[void]$root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle 'Absolute',60))
    $form.Controls.Add($root)
    $head=New-UiGrid 1 2;$head.BackColor=$navy;$head.Padding=New-Object System.Windows.Forms.Padding 16,6,16,6
    [void]$head.RowStyles.Add((New-Object System.Windows.Forms.RowStyle 'Percent',62));[void]$head.RowStyles.Add((New-Object System.Windows.Forms.RowStyle 'Percent',38))
    $title=New-UiLabel 'traceCORE - incident trace' 20 $true;$title.ForeColor=[System.Drawing.Color]::White;$head.Controls.Add($title,0,0)
    $subtitle=New-UiLabel 'ONE CLICK  /  EVIDENCE FOR AUTHORITIES  /  EXECUTIVE PDF  /  BANKING-COMPROMISE CHECKS' 9;$subtitle.ForeColor=[System.Drawing.ColorTranslator]::FromHtml('#C4DDE1');$head.Controls.Add($subtitle,0,1);$root.Controls.Add($head,0,0)

    $period=New-UiGrid 1 4;$period.BackColor=[System.Drawing.Color]::White;$period.Padding=New-Object System.Windows.Forms.Padding 14,8,14,8;$period.Margin=New-Object System.Windows.Forms.Padding 0,10,0,0
    foreach ($height in @(30,42,72)) {[void]$period.RowStyles.Add((New-Object System.Windows.Forms.RowStyle 'Absolute',$height))};[void]$period.RowStyles.Add((New-Object System.Windows.Forms.RowStyle 'Percent',100))
    $period.Controls.Add((New-UiLabel '1   Choose the period' 12 $true),0,0)
    $presets=New-Object System.Windows.Forms.FlowLayoutPanel;$presets.Dock='Fill';$presets.WrapContents=$false
    $yesterday=New-UiButton 'Yesterday';$week=New-UiButton 'Previous 7 days';$month=New-UiButton 'Previous 30 days';$last24=New-UiButton 'Last 24 hours'
    $whole=New-Object System.Windows.Forms.CheckBox;$whole.Text='Whole days (includes end date)';$whole.Checked=$true;$whole.AutoSize=$true;$whole.Margin=New-Object System.Windows.Forms.Padding 14,12,0,0
    foreach ($c in @($yesterday,$week,$month,$last24,$whole)) {$presets.Controls.Add($c)};$period.Controls.Add($presets,0,1)
    $dates=New-UiGrid 4 2
    foreach ($width in @(34,16,34,16)) {[void]$dates.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle 'Percent',$width))}
    [void]$dates.RowStyles.Add((New-Object System.Windows.Forms.RowStyle 'Absolute',25));[void]$dates.RowStyles.Add((New-Object System.Windows.Forms.RowStyle 'Percent',100))
    $dates.Controls.Add((New-UiLabel 'Start date'),0,0);$dates.Controls.Add((New-UiLabel 'Time'),1,0)
    $endLabel=New-UiLabel 'Through date';$dates.Controls.Add($endLabel,2,0);$dates.Controls.Add((New-UiLabel 'Time'),3,0)
    $startDate=New-DatePicker;$endDate=New-DatePicker;$startTime=New-TimePicker;$endTime=New-TimePicker
    $startDate.Value=[datetime]::Today.AddDays(-30);$endDate.Value=[datetime]::Today
    $startTime.Value=[datetime]::Today;$endTime.Value=[datetime]::Today
    $startDate.AccessibleName='Start date';$endDate.AccessibleName='End date';$startTime.AccessibleName='Start time';$endTime.AccessibleName='End time'
    $dates.Controls.Add($startDate,0,1);$dates.Controls.Add($startTime,1,1);$dates.Controls.Add($endDate,2,1);$dates.Controls.Add($endTime,3,1);$period.Controls.Add($dates,0,2)
    $range=New-UiLabel '' 9;$range.ForeColor=$muted;$period.Controls.Add($range,0,3);$root.Controls.Add($period,0,1)

    $settings=New-UiGrid 1 4;$settings.BackColor=[System.Drawing.Color]::White;$settings.Padding=New-Object System.Windows.Forms.Padding 14,7,14,7;$settings.Margin=New-Object System.Windows.Forms.Padding 0,10,0,0
    foreach ($height in @(28,46,37)) {[void]$settings.RowStyles.Add((New-Object System.Windows.Forms.RowStyle 'Absolute',$height))};[void]$settings.RowStyles.Add((New-Object System.Windows.Forms.RowStyle 'Percent',100))
    $settings.Controls.Add((New-UiLabel '2   Save the evidence' 12 $true),0,0)
    $folderRow=New-UiGrid 3 1;[void]$folderRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle 'Absolute',95));[void]$folderRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle 'Percent',100));[void]$folderRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle 'Absolute',112))
    $folderRow.Controls.Add((New-UiLabel 'Local folder'),0,0)
    $output=New-Object System.Windows.Forms.TextBox;$output.AccessibleName='Local output folder';$output.Text=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) 'Reports';$output.Dock='Fill';$output.Margin=New-Object System.Windows.Forms.Padding 3,7,5,3;$folderRow.Controls.Add($output,1,0)
    $browse=New-UiButton 'Browse...';$browse.Dock='Fill';$folderRow.Controls.Add($browse,2,0);$settings.Controls.Add($folderRow,0,1)
    $options=New-Object System.Windows.Forms.FlowLayoutPanel;$options.Dock='Fill';$options.WrapContents=$false
    $evtx=New-Object System.Windows.Forms.CheckBox;$evtx.Text='Save original event logs (.evtx)';$evtx.AutoSize=$true;$evtx.Checked=$true;$evtx.Margin=New-Object System.Windows.Forms.Padding 3,9,18,3
    $autoOpen=New-Object System.Windows.Forms.CheckBox;$autoOpen.Text='Open executive PDF when finished';$autoOpen.AutoSize=$true;$autoOpen.Checked=$true;$autoOpen.Margin=New-Object System.Windows.Forms.Padding 3,9,3,3
    $options.Controls.Add($evtx);$options.Controls.Add($autoOpen);$settings.Controls.Add($options,0,2)
    $approved=Get-Content -LiteralPath (Join-Path $here 'ScreenConnect-baseline.json') -Raw | ConvertFrom-Json
    $approvedLabel=New-UiLabel ('Approved ScreenConnect hosts: '+(@($approved.ApprovedServerHosts) -join '  |  ')) 9;$approvedLabel.ForeColor=$muted;$settings.Controls.Add($approvedLabel,0,3);$settingsTabs=New-Object System.Windows.Forms.TabControl;$settingsTabs.Dock='Fill';$settingsTabs.Margin=New-Object System.Windows.Forms.Padding 0,10,0,0
    # v3.5: case details and investigation options (first tab, shown by default)
    $caseTab=New-Object System.Windows.Forms.TabPage;$caseTab.Text='Case and investigation';$settingsTabs.TabPages.Add($caseTab)
    $caseGrid=New-UiGrid 1 8;$caseGrid.Padding=New-Object System.Windows.Forms.Padding 12,6,12,6;$caseGrid.BackColor=[System.Drawing.Color]::White
    foreach($h in @(36,36,27,27,27,40,27)){[void]$caseGrid.RowStyles.Add((New-Object System.Windows.Forms.RowStyle 'Absolute',$h))};[void]$caseGrid.RowStyles.Add((New-Object System.Windows.Forms.RowStyle 'Percent',100))
    function New-CaseRow([string]$Label,[string]$Name){
        $row=New-UiGrid 2 1;[void]$row.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle 'Absolute',150));[void]$row.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle 'Percent',100))
        $row.Controls.Add((New-UiLabel $Label),0,0);$tb=New-Object System.Windows.Forms.TextBox;$tb.Dock='Fill';$tb.MaxLength=60;$tb.AccessibleName=$Name;$tb.Margin=New-Object System.Windows.Forms.Padding 3,6,5,3;$row.Controls.Add($tb,1,0)
        [pscustomobject]@{Row=$row;Box=$tb}
    }
    $caseRow=New-CaseRow 'Case / reference #' 'Case or reference number';$caseGrid.Controls.Add($caseRow.Row,0,0)
    $examRow=New-CaseRow 'Collected by' 'Name of person collecting';$examRow.Box.Text=$env:USERNAME;$caseGrid.Controls.Add($examRow.Row,0,1)
    $addonsBox=New-Object System.Windows.Forms.CheckBox;$addonsBox.Text='Banking-compromise checks: browsers, all users, remote tools, ClickFix, proxies, known-bad files';$addonsBox.Checked=$true;$addonsBox.AutoSize=$true;$addonsBox.Dock='Fill';$caseGrid.Controls.Add($addonsBox,0,2)
    $deepBox=New-Object System.Windows.Forms.CheckBox;$deepBox.Text='Deep collection: copy locked files via shadow copy, read logged-off users, run Sysinternals (logged)';$deepBox.Checked=$true;$deepBox.AutoSize=$true;$deepBox.Dock='Fill';$caseGrid.Controls.Add($deepBox,0,3)
    $packageBox=New-Object System.Windows.Forms.CheckBox;$packageBox.Text='Compress and seal evidence (ZIPs as the run goes, SHA-256 for every file, chain of custody)';$packageBox.Checked=$true;$packageBox.AutoSize=$true;$packageBox.Dock='Fill';$caseGrid.Controls.Add($packageBox,0,4)
    $bankRow=New-UiGrid 3 1;[void]$bankRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle 'Absolute',150));[void]$bankRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle 'Percent',100));[void]$bankRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle 'Absolute',112))
    $bankRow.Controls.Add((New-UiLabel 'Bank login log (CSV)'),0,0);$bankBox=New-Object System.Windows.Forms.TextBox;$bankBox.Dock='Fill';$bankBox.AccessibleName='Bank login log CSV';$bankBox.Margin=New-Object System.Windows.Forms.Padding 3,8,5,3
    $defaultBank=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) 'case\bank-sessions.csv';if(Test-Path -LiteralPath $defaultBank){$bankBox.Text=$defaultBank}
    $bankRow.Controls.Add($bankBox,1,0);$bankBrowse=New-UiButton 'Browse...';$bankBrowse.Dock='Fill';$bankRow.Controls.Add($bankBrowse,2,0);$caseGrid.Controls.Add($bankRow,0,5)
    $bankBrowse.add_Click({$dialog=New-Object System.Windows.Forms.OpenFileDialog;$dialog.Filter='CSV files (*.csv)|*.csv';$dialog.InitialDirectory=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) 'case';try{if($dialog.ShowDialog($form) -eq 'OK'){$bankBox.Text=$dialog.FileName}}finally{$dialog.Dispose()}})
    $notesRow=New-CaseRow 'Notes (optional)' 'Case notes';$notesRow.Box.MaxLength=300;$caseGrid.Controls.Add($notesRow.Row,0,6)
    $caseNote=New-UiLabel 'Everything is saved under the Reports folder on this drive: one executive PDF, the full evidence folder, a sealed ZIP and a chain-of-custody record. Nothing is uploaded.' 9;$caseNote.ForeColor=$muted;$caseGrid.Controls.Add($caseNote,0,7)
    $addonsBox.add_CheckedChanged({$deepBox.Enabled=$addonsBox.Checked})
    $caseTab.Controls.Add($caseGrid)
    $generalTab=New-Object System.Windows.Forms.TabPage;$generalTab.Text='Evidence and output';$generalTab.Controls.Add($settings);$settingsTabs.TabPages.Add($generalTab)
    $scanTab=New-Object System.Windows.Forms.TabPage;$scanTab.Text='Optional current scans';$settingsTabs.TabPages.Add($scanTab)
    $scanGrid=New-UiGrid 1 5;$scanGrid.Padding=New-Object System.Windows.Forms.Padding 12
    foreach($h in @(32,32,40,40)){[void]$scanGrid.RowStyles.Add((New-Object System.Windows.Forms.RowStyle 'Absolute',$h))};[void]$scanGrid.RowStyles.Add((New-Object System.Windows.Forms.RowStyle 'Percent',100))
    $defenderScan=New-Object System.Windows.Forms.CheckBox;$defenderScan.Text='Run built-in Defender custom scan (no remediation requested)';$defenderScan.AutoSize=$true;$defenderScan.Dock='Fill';$scanGrid.Controls.Add($defenderScan,0,0)
    $yaraScan=New-Object System.Windows.Forms.CheckBox;$yaraScan.Text='Run bundled YARA file scan (triage rules + about 1,800 signature-base malware rules)';$yaraScan.AutoSize=$true;$yaraScan.Dock='Fill';$scanGrid.Controls.Add($yaraScan,0,1)
    $scanRow=New-UiGrid 3 1;[void]$scanRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle 'Absolute',95));[void]$scanRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle 'Percent',100));[void]$scanRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle 'Absolute',112))
    $scanRow.Controls.Add((New-UiLabel 'Scan folder'),0,0);$scanFolder=New-Object System.Windows.Forms.TextBox;$scanFolder.Dock='Fill';$scanFolder.Margin=New-Object System.Windows.Forms.Padding 3,8,5,3;$scanFolder.AccessibleName='Optional current scan folder'
    $scanFolder.Text=Join-Path $env:USERPROFILE 'Downloads';$scanRow.Controls.Add($scanFolder,1,0);$scanBrowse=New-UiButton 'Browse...';$scanBrowse.Dock='Fill';$scanRow.Controls.Add($scanBrowse,2,0);$scanGrid.Controls.Add($scanRow,0,2)
    $scanLimitRow=New-Object System.Windows.Forms.FlowLayoutPanel;$scanLimitRow.Dock='Fill';$scanLimitRow.WrapContents=$false
    $scanLimitLabel=New-UiLabel 'Timeout per engine (minutes)' 9;$scanLimitLabel.Width=210;$scanLimitLabel.Dock='None';$scanLimitLabel.Height=28;$scanLimitRow.Controls.Add($scanLimitLabel)
    $scanMinutes=New-Object System.Windows.Forms.NumericUpDown;$scanMinutes.Minimum=1;$scanMinutes.Maximum=60;$scanMinutes.Value=15;$scanMinutes.Width=65;$scanMinutes.AccessibleName='Scan timeout minutes';$scanLimitRow.Controls.Add($scanMinutes)
    $scanGrid.Controls.Add($scanLimitRow,0,3)
    $scanNote=New-UiLabel 'Opt-in scans run AFTER evidence is saved and describe current files, not the selected historical dates. YARA: 500 files / 500 MiB total / 25 MiB per file. Existing real-time AV policy still applies.' 9;$scanNote.ForeColor=$muted;$scanGrid.Controls.Add($scanNote,0,4)
    $scanTab.Controls.Add($scanGrid);$root.Controls.Add($settingsTabs,0,2)

    $progress=New-UiGrid 1 4;$progress.Margin=New-Object System.Windows.Forms.Padding 0,10,0,0
    foreach ($height in @(30,12,26)) {[void]$progress.RowStyles.Add((New-Object System.Windows.Forms.RowStyle 'Absolute',$height))};[void]$progress.RowStyles.Add((New-Object System.Windows.Forms.RowStyle 'Percent',100))
    $state=New-UiLabel 'Ready to collect local evidence' 12 $true;$progress.Controls.Add($state,0,0)
    $bar=New-Object System.Windows.Forms.ProgressBar;$bar.Dock='Fill';$bar.Style='Blocks';$progress.Controls.Add($bar,0,1)
    $isAdmin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $context=if ($isAdmin) {'Administrator access available.'} else {'Limited access: reopen START-HERE.cmd and accept the administrator prompt for better log coverage.'}
    $status=New-UiLabel ($context+' Time zone: '+[TimeZoneInfo]::Local.DisplayName) 9;$status.ForeColor=$muted;$progress.Controls.Add($status,0,2)
    $log=New-Object System.Windows.Forms.TextBox;$log.AccessibleName='Collection progress and errors';$log.Multiline=$true;$log.ReadOnly=$true;$log.ScrollBars='Vertical';$log.Dock='Fill';$log.BackColor=[System.Drawing.Color]::White;$log.Font=New-Object System.Drawing.Font 'Consolas',9
    $log.Text='1) Enter a case number and check the period (default: last 30 days).  2) Leave the investigation options on.  3) Click Collect evidence.  The result is one executive PDF plus a sealed evidence package in the Reports folder. Approved ScreenConnect stays informational. No logging or firewall policy is changed and nothing leaves this computer.';$progress.Controls.Add($log,0,3);$root.Controls.Add($progress,0,3)
    $actions=New-Object System.Windows.Forms.FlowLayoutPanel;$actions.Dock='Fill';$actions.FlowDirection='RightToLeft';$actions.WrapContents=$false;$actions.Padding=New-Object System.Windows.Forms.Padding 0,10,0,0
    $start=New-UiButton 'Collect evidence';$start.MinimumSize=New-Object System.Drawing.Size 175,38;$start.BackColor=$teal;$start.ForeColor=[System.Drawing.Color]::White;$start.FlatAppearance.BorderSize=0
    $openReport=New-UiButton 'Open report';$openReport.Enabled=$false;$openFolder=New-UiButton 'Open output folder';$openFolder.Enabled=$false
    foreach ($c in @($start,$openReport,$openFolder)) {$actions.Controls.Add($c)};$root.Controls.Add($actions,0,4);$form.AcceptButton=$start
    function Update-UiRange {
        $startTime.Enabled=-not $whole.Checked;$endTime.Enabled=-not $whole.Checked
        $endLabel.Text=if ($whole.Checked) {'Through date'} else {'End date (excluded)'}
        try {
            $w=Get-GuiWindow $startDate.Value $endDate.Value $startTime.Value $endTime.Value $whole.Checked
            $range.Text=$w.Preview;$range.ForeColor=$muted;if (-not $ui.Running) {$start.Enabled=$true}
        } catch {$range.Text=$_.Exception.Message;$range.ForeColor=$red;if (-not $ui.Running) {$start.Enabled=$false}}
    }
    foreach ($c in @($startDate,$endDate,$startTime,$endTime)) {$c.add_ValueChanged({Update-UiRange})};$whole.add_CheckedChanged({Update-UiRange})
    $yesterday.add_Click({$whole.Checked=$true;$startDate.Value=[datetime]::Today.AddDays(-1);$endDate.Value=$startDate.Value;Update-UiRange})
    $month.add_Click({$whole.Checked=$true;$startDate.Value=[datetime]::Today.AddDays(-30);$endDate.Value=[datetime]::Today;Update-UiRange})
    $week.add_Click({$whole.Checked=$true;$startDate.Value=[datetime]::Today.AddDays(-7);$endDate.Value=[datetime]::Today.AddDays(-1);Update-UiRange})
    $last24.add_Click({$now=Get-Date;$whole.Checked=$false;$startDate.Value=$now.AddHours(-24);$endDate.Value=$now;$startTime.Value=$now.AddHours(-24);$endTime.Value=$now;Update-UiRange})
    $browse.add_Click({$dialog=New-Object System.Windows.Forms.FolderBrowserDialog;$dialog.Description='Choose a local folder for the evidence';$dialog.ShowNewFolderButton=$true;try {if ($dialog.ShowDialog($form) -eq 'OK') {$output.Text=$dialog.SelectedPath}}finally{$dialog.Dispose()}})
    $scanBrowse.add_Click({$dialog=New-Object System.Windows.Forms.FolderBrowserDialog;$dialog.Description='Choose a local folder for optional current scans';try {if($dialog.ShowDialog($form) -eq 'OK'){$scanFolder.Text=$dialog.SelectedPath}}finally{$dialog.Dispose()}})
    $openReport.add_Click({try {Start-Process -FilePath $ui.Report}catch{$status.Text='Could not open the PDF viewer: '+$_.Exception.Message}})
    $openFolder.add_Click({try {Start-Process -FilePath $ui.Job.Folder}catch{$status.Text='Could not open folder: '+$_.Exception.Message}})
    $timer=New-Object System.Windows.Forms.Timer;$timer.Interval=600
    $start.add_Click({
        if ($ui.Running) {return}
        try {
            $w=Get-GuiWindow $startDate.Value $endDate.Value $startTime.Value $endTime.Value $whole.Checked
            $case=[pscustomobject]@{CaseNumber=$caseRow.Box.Text;Examiner=$examRow.Box.Text;Notes=$notesRow.Box.Text;RunAddons=$addonsBox.Checked;DeepCollection=($addonsBox.Checked -and $deepBox.Checked);CreatePackage=$packageBox.Checked;BankSessionsPath=$bankBox.Text.Trim()}
            $ui.Job=New-GuiJob $w $output.Text $evtx.Checked 10000 1500 $defenderScan.Checked $yaraScan.Checked $scanFolder.Text ([int]$scanMinutes.Value) $case
            $worker=Join-Path $here 'Run-Collection.ps1';$exe=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $info=New-Object System.Diagnostics.ProcessStartInfo;$info.FileName=$exe;$info.UseShellExecute=$false;$info.CreateNoWindow=$true
            $info.Arguments='-NoProfile -ExecutionPolicy Bypass -File '+(Quote-GuiArgument $worker)+' -RequestPath '+(Quote-GuiArgument $ui.Job.RequestPath)
            $p=New-Object System.Diagnostics.Process;$p.StartInfo=$info
            if (-not $p.Start()) {throw 'Windows could not start the collector.'}
            $ui.Process=$p;$ui.Running=$true;$ui.Report='';$ui.Opened=$false;$ui.Started=Get-Date;$ui.LastLog=''
            $period.Enabled=$false;$settingsTabs.Enabled=$false;$start.Enabled=$false;$openReport.Enabled=$false;$openFolder.Enabled=$true
            $state.Text='Collecting evidence...';$state.ForeColor=$navy;$bar.Style='Marquee';$bar.MarqueeAnimationSpeed=25
            $status.Text='Reading existing local logs. Large date ranges can take several minutes.';$log.Text='Starting collection...';$timer.Start()
        } catch {$state.Text='Please check your settings';$state.ForeColor=$red;$status.Text=$_.Exception.Message;$log.Text=$_.Exception.ToString()}
    })
    $timer.add_Tick({
        if (-not $ui.Running -or $null -eq $ui.Process) {return}
        try {
            if (Test-Path -LiteralPath $ui.Job.LogPath) {
                $text=(Get-Content -LiteralPath $ui.Job.LogPath -Tail 70 -ErrorAction Stop) -join "`r`n"
                if ($text -ne $ui.LastLog) {$ui.LastLog=$text;$log.Text=$text;$log.SelectionStart=$log.TextLength;$log.ScrollToCaret()}
            }
            $elapsed=[int]((Get-Date)-$ui.Started).TotalSeconds;$status.Text='Collecting locally - '+$elapsed+' seconds elapsed. '+$ui.Job.Folder
            if ($ui.Process.HasExited) {
                $timer.Stop();$ui.Running=$false;$bar.Style='Blocks';$bar.Value=100;$period.Enabled=$true;$settingsTabs.Enabled=$true
                $result=Read-GuiResult $ui.Job.ResultPath
                if ($null -ne $result -and $result.Status -eq 'Complete' -and (Test-Path -LiteralPath $result.ReportPath)) {
                    $ui.Report=[string]$result.ReportPath;$openReport.Enabled=$true;$state.Text='Report and evidence package ready';$state.ForeColor=$teal
                    $status.Text='Finished. Evidence for authorities: '+$ui.Job.Folder+'  (read the coverage warnings in the report before interpreting findings)'
                    if ($autoOpen.Checked -and -not $ui.Opened) {try {Start-Process -FilePath $ui.Report;$ui.Opened=$true}catch{$status.Text='Report saved. Use Open report or Open output folder to view it.'}}
                } else {
                    $state.Text='Collection could not finish';$state.ForeColor=$red;$bar.Value=0
                    $message=if ($null -ne $result) {$result.Error} else {'Collector exited without a result. Check collection.log, organization policy and file permissions.'}
                    $status.Text='Error details are below. Partial evidence is kept in the output folder.';$log.Text=$message+"`r`n`r`n"+$log.Text
                }
                $ui.Process.Dispose();$ui.Process=$null;Update-UiRange
            }
        } catch {$status.Text='Progress display temporarily unavailable: '+$_.Exception.Message+' The collector may still be running.'}
    })
    $form.add_FormClosing({param($sender,$event)
        if ($ui.Running) {
            $answer=[System.Windows.Forms.MessageBox]::Show($form,'Collection is still running. Closing this window will leave it running in the background. Evidence will be saved in:'+"`r`n"+$ui.Job.Folder+"`r`n`r`nClose this window?",'Collection still running','YesNo','Question')
            if ($answer -ne 'Yes') {$event.Cancel=$true}
        }
    })
    Update-UiRange
    [void]$form.ShowDialog()
    $timer.Stop();$timer.Dispose();$form.Dispose()
} catch {
    try {[void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message,'traceCORE - startup error','OK','Error')}
    catch {Write-Error $_ -ErrorAction Continue}
    exit 1
}
