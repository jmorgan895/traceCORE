#requires -Version 5.1
# traceCORE - computer usage timeline window. Started from START-HERE.cmd (STA, hidden console).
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
    . (Join-Path $here 'V72-Diag.ps1');$null=Start-RarLog 'UsageWindow'
    foreach($f in @('Usage-Run.ps1','V6-Usage.ps1','V6-Usage-Report.ps1','V7-Usage-Summary.ps1','Pdf-Writer.ps1','pdf-font-widths.json','case\usage-site-categories.csv','addons\tools.manifest.json','addons\Tools\SQLite\sqlite3.exe','addons\Tools\ManagedEsent\Esent.Interop.dll')){
        if(-not(Test-Path -LiteralPath (Join-Path $here $f))){throw ('Missing '+$f+'. Extract the entire ZIP into one folder before opening START-HERE.cmd.')}
    }
    $Pal=@{Navy=[System.Drawing.ColorTranslator]::FromHtml('#142D40');Teal=[System.Drawing.ColorTranslator]::FromHtml('#006F73');Muted=[System.Drawing.ColorTranslator]::FromHtml('#536779');Red=[System.Drawing.ColorTranslator]::FromHtml('#A12C32');Back=[System.Drawing.ColorTranslator]::FromHtml('#F4F7F9');Line=[System.Drawing.ColorTranslator]::FromHtml('#C9D3DB')}
    $isAdmin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $ui=@{Process=$null;Out='';Report='';Running=$false}
    function New-L([string]$Text,[int]$X,[int]$Y,[int]$W=300,[int]$H=22,[double]$Size=10,[bool]$Bold=$false,$Color=$null){
        $l=New-Object System.Windows.Forms.Label;$l.Text=$Text;$l.Location=New-Object System.Drawing.Point $X,$Y;$l.Size=New-Object System.Drawing.Size $W,$H
        $l.Font=New-Object System.Drawing.Font 'Segoe UI',$Size,$(if($Bold){[System.Drawing.FontStyle]::Bold}else{[System.Drawing.FontStyle]::Regular});$l.ForeColor=$(if($Color){$Color}else{$Pal.Navy});$l}
    function New-T([int]$X,[int]$Y,[int]$W,[string]$Text='',[string]$Name=''){$t=New-Object System.Windows.Forms.TextBox;$t.Location=New-Object System.Drawing.Point $X,$Y;$t.Width=$W;$t.Text=$Text;$t.AccessibleName=$Name;$t}
    function New-B([string]$Text,[int]$X,[int]$Y,[int]$W=110,[bool]$Primary=$false){
        $b=New-Object System.Windows.Forms.Button;$b.Text=$Text;$b.Location=New-Object System.Drawing.Point $X,$Y;$b.Size=New-Object System.Drawing.Size $W,30;$b.FlatStyle='Flat';$b.Cursor='Hand'
        if($Primary){$b.BackColor=$Pal.Teal;$b.ForeColor=[System.Drawing.Color]::White;$b.FlatAppearance.BorderSize=0}else{$b.BackColor=[System.Drawing.Color]::White;$b.FlatAppearance.BorderColor=$Pal.Line};$b}
    function New-K([string]$Text,[int]$X,[int]$Y,[bool]$Checked=$true,[int]$W=420){$k=New-Object System.Windows.Forms.CheckBox;$k.Text=$Text;$k.Location=New-Object System.Drawing.Point $X,$Y;$k.Size=New-Object System.Drawing.Size $W,24;$k.Checked=$Checked;$k}
    [System.Windows.Forms.Application]::SetUnhandledExceptionMode([System.Windows.Forms.UnhandledExceptionMode]::CatchException)
    [System.Windows.Forms.Application]::add_ThreadException({param($snd,$ev) try{if(Get-Command Write-RarError -ErrorAction SilentlyContinue){Write-RarError $ev.Exception 'Window event' $false}}catch{};try{[void][System.Windows.Forms.MessageBox]::Show(('Something in the window failed:'+[Environment]::NewLine+$ev.Exception.Message),'Computer usage timeline','OK','Warning')}catch{}})

    $form=New-Object System.Windows.Forms.Form;$form.Text='traceCORE 7.2 | Computer usage timeline';$form.Font=New-Object System.Drawing.Font 'Segoe UI',10;$form.BackColor=[System.Drawing.Color]::White
    $form.AutoScaleMode='Dpi';$form.StartPosition='CenterScreen';$form.ClientSize=New-Object System.Drawing.Size 960,800;$form.AutoScroll=$true
    $hdr=New-Object System.Windows.Forms.Panel;$hdr.Location=New-Object System.Drawing.Point 0,0;$hdr.Size=New-Object System.Drawing.Size 960,74;$hdr.BackColor=$Pal.Navy;$hdr.Anchor='Top,Left,Right';$form.Controls.Add($hdr)
    $hdr.Controls.Add((New-L 'Computer usage timeline' 22 10 600 30 16 $true ([System.Drawing.Color]::White)))
    $hdr.Controls.Add((New-L 'When this computer was in use, which programs and websites, how each page was opened, and a check against a claimed schedule.' 22 42 900 22 9.5 $false ([System.Drawing.ColorTranslator]::FromHtml('#CFE0EA'))))

    # User
    $form.Controls.Add((New-L 'Windows user to review' 24 90 300 22 10 $true))
    $userBox=New-Object System.Windows.Forms.ComboBox;$userBox.DropDownStyle='DropDownList';$userBox.Location=New-Object System.Drawing.Point 24,114;$userBox.Width=300;$userBox.AccessibleName='Windows user';$form.Controls.Add($userBox)
    $profiles=@()
    foreach($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue)){
        if($k.PSChildName -notmatch '^S-1-(5-21|12-1)-'){continue}
        $pp=(Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).ProfileImagePath;if(-not $pp){continue};$pp=[Environment]::ExpandEnvironmentVariables([string]$pp)
        if(-not(Test-Path -LiteralPath $pp)){continue}
        $last=$null;try{$last=(Get-Item -LiteralPath (Join-Path $pp 'NTUSER.DAT') -Force -ErrorAction Stop).LastWriteTime}catch{}
        $profiles+=[pscustomobject]@{Name=(Split-Path $pp -Leaf);Last=$last;Sid=$k.PSChildName}
    }
    foreach($p in @($profiles | Sort-Object Last -Descending)){[void]$userBox.Items.Add($p.Name)}
    if($userBox.Items.Count){$userBox.SelectedIndex=0}
    # Default to the person signed in at the screen (owner of explorer.exe), not the administrator account used to start the tool.
    $consoleUsers=@()
    try{foreach($pr in @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction Stop)){try{$o=Invoke-CimMethod -InputObject $pr -MethodName GetOwnerSid -ErrorAction Stop;if($o.Sid){$consoleUsers+=[string]$o.Sid}}catch{}}}catch{}
    $consoleNames=@($profiles | Where-Object {$consoleUsers -contains $_.Sid} | ForEach-Object {$_.Name} | Sort-Object -Unique)
    if($consoleNames.Count){$idx=$userBox.Items.IndexOf($consoleNames[0]);if($idx -ge 0){$userBox.SelectedIndex=$idx}}
    $form.Controls.Add((New-L ('This computer: '+$env:COMPUTERNAME+$(if($consoleNames.Count){'   |   signed in at the screen: '+($consoleNames -join ', ')}else{''})+$(if($isAdmin){''}else{'   (not running as administrator: program usage cannot be read)'})) 340 116 600 22 9 $false $(if($isAdmin){$Pal.Muted}else{$Pal.Red})))
    $userBox.add_SelectedIndexChanged({
        $pp=@($profiles | Where-Object {$_.Name -eq [string]$userBox.SelectedItem})
        if($pp.Count -and $pp[0].Last){$userNote.Text='Last signed in to this computer about '+$pp[0].Last.ToString('MM/dd/yyyy')}else{$userNote.Text=''}
    })
    $userNote=New-L '' 340 92 600 22 9 $false $Pal.Muted;$form.Controls.Add($userNote)
    $pp0=@($profiles | Where-Object {$_.Name -eq [string]$userBox.SelectedItem});if($pp0.Count -and $pp0[0].Last){$userNote.Text='Last signed in to this computer about '+$pp0[0].Last.ToString('MM/dd/yyyy')}

    # Period
    $form.Controls.Add((New-L 'Period to review' 24 152 300 22 10 $true))
    $mk={param($x,$v) $d=New-Object System.Windows.Forms.DateTimePicker;$d.Format='Custom';$d.CustomFormat='ddd MM/dd/yyyy  h:mm tt';$d.Location=New-Object System.Drawing.Point $x,176;$d.Width=240;$d.Value=$v;$d}
    $form.Controls.Add((New-L 'From' 24 178 46 22 9.5));$fromP=& $mk 72 ((Get-Date).Date.AddDays(-7));$fromP.AccessibleName='From';$form.Controls.Add($fromP)
    $form.Controls.Add((New-L 'To' 326 178 30 22 9.5));$toP=& $mk 356 ((Get-Date).Date.AddDays(1));$toP.AccessibleName='To';$form.Controls.Add($toP)
    $quick=New-Object System.Windows.Forms.FlowLayoutPanel;$quick.Location=New-Object System.Drawing.Point 24,210;$quick.Size=New-Object System.Drawing.Size 900,38;$form.Controls.Add($quick)
    $setRange={param($a,$b) $fromP.Value=$a;$toP.Value=$b}
    foreach($q in @(@('Today',{& $setRange (Get-Date).Date (Get-Date).Date.AddDays(1)}),@('Yesterday',{& $setRange (Get-Date).Date.AddDays(-1) (Get-Date).Date}),@('Last 7 days',{& $setRange (Get-Date).Date.AddDays(-7) (Get-Date).Date.AddDays(1)}),@('Last 30 days',{& $setRange (Get-Date).Date.AddDays(-30) (Get-Date).Date.AddDays(1)}))){$b=New-B $q[0] 0 0 110;$b.add_Click($q[1]);$quick.Controls.Add($b)}
    if($here -match '(?i)\\(OneDrive|Dropbox|Google Drive|iCloudDrive|Box)( |\\|-)'){
        $form.Controls.Add((New-L 'Warning: the tool is running from a cloud-synced folder. Temporary copies of the browser and usage databases, and the results, would be uploaded while it runs. Copy the tool folder to a USB drive or C:\RAR71 and run it from there.' 24 752 900 40 9 $true $Pal.Red))
    }
    $retention=New-L 'Windows keeps minute-by-minute program usage for about 30 to 60 days; browser history usually goes back further.' 24 250 900 20 9 $false $Pal.Muted;$form.Controls.Add($retention)

    # Work hours
    $form.Controls.Add((New-L 'Work hours' 24 284 300 22 10 $true))
    $form.Controls.Add((New-L 'Start' 24 310 40 22 9.5));$ws=New-T 66 308 90 '8:00 AM' 'Work start';$form.Controls.Add($ws)
    $form.Controls.Add((New-L 'End' 170 310 34 22 9.5));$we=New-T 206 308 90 '4:30 PM' 'Work end';$form.Controls.Add($we)
    $dayBoxes=@{};$x=312;$dn=@('Sun','Mon','Tue','Wed','Thu','Fri','Sat')
    for($i=0;$i -lt 7;$i++){$k=New-K $dn[$i] $x 308 ($i -ge 1 -and $i -le 5) 62;$dayBoxes[$i]=$k;$form.Controls.Add($k);$x+=64}

    # Work sites
    $form.Controls.Add((New-L 'Work websites (counted as work; separate with ; or new lines)' 24 344 600 22 10 $true))
    $sites=New-Object System.Windows.Forms.TextBox;$sites.Multiline=$true;$sites.ScrollBars='Vertical';$sites.Location=New-Object System.Drawing.Point 24,368;$sites.Size=New-Object System.Drawing.Size 520,58;$sites.AccessibleName='Work websites'
    $sites.Text='example.com; accounting.example; examplebank.com; payroll.example';$form.Controls.Add($sites)
    $form.Controls.Add((New-L 'Microsoft 365 (Outlook, Teams, SharePoint, OneDrive) and QuickBooks Online also count as work. Other sites are grouped by the category list in case\usage-site-categories.csv (social media, video, shopping, news, personal email, games ...).' 556 364 380 70 8.5 $false $Pal.Muted))

    # Claimed schedule
    $form.Controls.Add((New-L 'Claimed schedule to check (optional CSV: Date, Start, End, Activity, Expected)' 24 438 700 22 10 $true))
    $claims=New-T 24 462 520 '' 'Claimed schedule file';$form.Controls.Add($claims)
    $browse=New-B 'Browse...' 552 460 100;$form.Controls.Add($browse)
    $tmplB=New-B 'Make a template' 660 460 140;$form.Controls.Add($tmplB)
    $form.Controls.Add((New-L '"Expected" lists the programs or websites that activity should show (for example: excel; quickbooks; accounting). The report shows how much of that time they were actually on screen.' 24 494 900 36 8.5 $false $Pal.Muted))

    # Case and options
    $form.Controls.Add((New-L 'Case number' 24 538 120 22 9.5));$caseNo=New-T 130 536 160 '' 'Case number';$form.Controls.Add($caseNo)
    $form.Controls.Add((New-L 'Examiner' 310 538 80 22 9.5));$exam=New-T 390 536 200 '' 'Examiner';$form.Controls.Add($exam)
    $keepFull=New-K 'Keep full web addresses (the part after "?" can contain sign-in tokens and personal data)' 24 568 $false 900;$form.Controls.Add($keepFull)
    $vss=New-K 'If the usage database is locked, read it from a shadow copy (Windows creates a temporary snapshot)' 24 592 $true 900;$form.Controls.Add($vss)
    $form.Controls.Add((New-L 'Use only on a company computer you are authorized to review, under your company''s policy. Only the selected user and period are read; page content, passwords, cookies and form data are not.' 24 620 900 36 8.5 $false $Pal.Muted))

    # Run
    $run=New-B 'Build the timeline' 24 664 180 $true;$form.Controls.Add($run)
    $bar=New-Object System.Windows.Forms.ProgressBar;$bar.Location=New-Object System.Drawing.Point 216,668;$bar.Size=New-Object System.Drawing.Size 420,22;$bar.Maximum=100;$form.Controls.Add($bar)
    $openR=New-B 'Open report' 648 664 130;$openR.Enabled=$false;$form.Controls.Add($openR)
    $openF=New-B 'Open folder' 786 664 130;$openF.Enabled=$false;$form.Controls.Add($openF)
    $status=New-L 'Choose the user and period, then select Build the timeline.' 24 702 900 44 9.5 $false $Pal.Muted;$form.Controls.Add($status)

    $browse.add_Click({$d=New-Object System.Windows.Forms.OpenFileDialog;$d.Filter='CSV files (*.csv)|*.csv|All files (*.*)|*.*';if($d.ShowDialog($form) -eq 'OK'){$claims.Text=$d.FileName}})
    $tmplB.add_Click({
        $dir=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) 'Reports';[void](New-Item -ItemType Directory -Force -Path $dir)
        $p=Join-Path $dir ('Claimed-schedule_'+(Get-Date).ToString('yyyyMMdd_HHmmss')+'.csv')
        Copy-Item -LiteralPath (Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) 'case\usage-claimed-schedule-TEMPLATE.csv') -Destination $p
        $claims.Text=$p;try{Start-Process notepad.exe -ArgumentList ('"'+$p+'"')}catch{}
        $status.Text='Template created and selected. Replace the example rows with the schedule you were given, save, then build the timeline.'
    })
    $parseTime={param([string]$t) $v=[datetime]::MinValue;foreach($f in @('h:mm tt','h:mmtt','H:mm','h tt','htt')){if([datetime]::TryParseExact($t.Trim().ToUpperInvariant(),$f,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AllowWhiteSpaces,[ref]$v)){return $v.ToString('HH:mm')}};return $null}
    $run.add_Click({
        if($ui.Running){return}
        if(-not $userBox.SelectedItem){$status.Text='Choose a Windows user.';$status.ForeColor=$Pal.Red;return}
        if($toP.Value -le $fromP.Value){$status.Text='The end of the period must be after the start.';$status.ForeColor=$Pal.Red;return}
        $s=& $parseTime $ws.Text;$e=& $parseTime $we.Text
        if(-not $s -or -not $e){$status.Text='Work hours must look like 8:00 AM and 4:30 PM.';$status.ForeColor=$Pal.Red;return}
        if($claims.Text -and -not(Test-Path -LiteralPath $claims.Text)){$status.Text='The claimed schedule file was not found.';$status.ForeColor=$Pal.Red;return}
        $user=[string]$userBox.SelectedItem
        $out=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) ('Reports\Usage_'+$env:COMPUTERNAME+'_'+($user -replace '[^A-Za-z0-9]+','_')+'_'+(Get-Date).ToString('yyyyMMdd_HHmmss'))
        [void](New-Item -ItemType Directory -Force -Path $out)
        $claimCopy='';if($claims.Text){$claimCopy=Join-Path $out ('claimed-schedule-provided'+[IO.Path]::GetExtension($claims.Text));Copy-Item -LiteralPath $claims.Text -Destination $claimCopy}
        $days=@();foreach($i in 0..6){if($dayBoxes[$i].Checked){$days+=$i}}
        $req=[pscustomobject]@{Profiles=@($user);Start=$fromP.Value.ToString('yyyy-MM-dd HH:mm',[Globalization.CultureInfo]::InvariantCulture);End=$toP.Value.ToString('yyyy-MM-dd HH:mm',[Globalization.CultureInfo]::InvariantCulture);WorkStart=$s;WorkEnd=$e;WorkDays=$days;WorkSites=$sites.Text;ClaimsPath=$claimCopy;KeepFullAddresses=$keepFull.Checked;AllowShadowCopy=$vss.Checked;CaseNumber=$caseNo.Text;Examiner=$exam.Text;OutputDirectory=$out}
        $rp=Join-Path $out 'request.json';[IO.File]::WriteAllText($rp,($req|ConvertTo-Json -Depth 4),(New-Object Text.UTF8Encoding $false))
        $ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $ui.Process=Start-Process -FilePath $ps -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File',('"'+(Join-Path $here 'Usage-Run.ps1')+'"'),'-RequestPath',('"'+$rp+'"')) -WindowStyle Hidden -PassThru
        $ui.Out=$out;$ui.Report='';$ui.Running=$true;$run.Enabled=$false;$openR.Enabled=$false;$openF.Enabled=$true;$bar.Value=0
        $status.ForeColor=$Pal.Muted;$status.Text='Starting...';$timer.Start()
    })
    $timer=New-Object System.Windows.Forms.Timer;$timer.Interval=1000
    $timer.add_Tick({
        $pf=Join-Path $ui.Out 'progress.json'
        if(Test-Path -LiteralPath $pf){
            try{
                $p=Get-Content -LiteralPath $pf -Raw | ConvertFrom-Json
                $bar.Value=[int][Math]::Min(100,[Math]::Max(0,[double]$p.Percent));$status.Text=[string]$p.Text
                if($p.Done){
                    $timer.Stop();$ui.Running=$false;$run.Enabled=$true
                    if($p.Error){$bar.Value=0;$status.ForeColor=$Pal.Red;$status.Text='Stopped: '+$p.Error+'  (details in run-log.txt in the results folder)'}
                    else{$ui.Report=[string]$p.Report;$openR.Enabled=$true;$status.ForeColor=$Pal.Teal;$status.Text=[string]$p.Text+'. Results: '+$ui.Out;try{Start-Process -FilePath $ui.Report}catch{}}
                }
            }catch{}
        }
        if($ui.Running -and $ui.Process -and $ui.Process.HasExited -and -not(Test-Path -LiteralPath $pf)){$timer.Stop();$ui.Running=$false;$run.Enabled=$true;$status.ForeColor=$Pal.Red;$status.Text='The worker stopped before it started. See run-log.txt in '+$ui.Out}
    })
    $openR.add_Click({if($ui.Report -and (Test-Path -LiteralPath $ui.Report)){Start-Process -FilePath $ui.Report}})
    $openF.add_Click({if($ui.Out -and (Test-Path -LiteralPath $ui.Out)){Start-Process -FilePath explorer.exe -ArgumentList ('"'+$ui.Out+'"')}})
    [void]$form.ShowDialog()
}catch{
    try{Add-Type -AssemblyName System.Windows.Forms;[void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message,'Computer usage timeline','OK','Error')}catch{Write-Error $_}
}
