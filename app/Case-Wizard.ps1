#requires -Version 5.1
# traceCORE - guided case wizard. Started by START-HERE.cmd (STA, hidden console).
# Steps: 1 Case and people / 2 Period / 3 Checks / 4 Review and run / 5 Progress.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
try {
    if ($env:OS -ne 'Windows_NT') {throw 'This window requires Windows.'}
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()
    if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') {throw 'Launch with START-HERE.cmd.'}
    $here=[IO.Path]::GetDirectoryName($PSCommandPath)
    . (Join-Path $here 'V72-Diag.ps1');$null=Start-RarLog 'CaseReviewWindow'
    . (Join-Path $here 'GUI-Helpers.ps1')
    . (Join-Path $here 'Case-Progress.ps1')
    . (Join-Path $here 'V5-Forensic.ps1')
    . (Join-Path $here 'V55-Toolkit.ps1')
    . (Join-Path $here 'V72-Exceptions.ps1')
    try{[void](Clear-TcMacMetadata $here)}catch{}
    foreach ($file in @('Run-Collection.ps1','Review-RemoteAccess.ps1','V72-Pack.ps1','V72-Exceptions.ps1','ScreenConnect-baseline.json','Pdf-Writer.ps1','Case-Progress.ps1','V3-Evidence.ps1','V3-Scans.ps1','V3-Report.ps1','V35-Addons.ps1','V4-Correlation.ps1','V45-Rsa.ps1','V46-Tamper.ps1','V52-Malwarebytes.ps1','V72-Security.ps1','V72-Deleted.ps1','addons\TcNtfs.cs','V5-Forensic.ps1','V5-Report.ps1','Preflight.ps1','V55-Toolkit.ps1','addons\Modules\EvidenceAddons.psm1','addons\Modules\BankCorrelation.psm1','addons\Modules\RsaEvidence.psm1','addons\Modules\TamperEvidence.psm1','addons\Tools\ManagedEsent\Esent.Interop.dll','pdf-font-widths.json')) {
        if (-not (Test-Path -LiteralPath (Join-Path $here $file))) {throw "Missing $file. Extract the entire ZIP into one folder before opening START-HERE.cmd."}
    }
    $Pal=@{Navy=[System.Drawing.ColorTranslator]::FromHtml('#142D40');Teal=[System.Drawing.ColorTranslator]::FromHtml('#006F73');Muted=[System.Drawing.ColorTranslator]::FromHtml('#536779');Red=[System.Drawing.ColorTranslator]::FromHtml('#A12C32');Amber=[System.Drawing.ColorTranslator]::FromHtml('#9A6408');Back=[System.Drawing.ColorTranslator]::FromHtml('#F1F5F8');Line=[System.Drawing.ColorTranslator]::FromHtml('#C3CFD8');Pale=[System.Drawing.ColorTranslator]::FromHtml('#C4DDE1')}
    $bundleDir=Join-Path $here 'tools\Forensic-Bundle'
    $isAdmin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $ui=@{Step=0;Process=$null;Job=$null;Running=$false;Started=$null;LastLog='';LastProg='';Report='';Setup=$null;Opened=$false}
    $font=New-Object System.Drawing.Font 'Segoe UI',10
    function New-L([string]$Text,[int]$X,[int]$Y,[int]$W=300,[int]$H=22,[double]$Size=10,[bool]$Bold=$false,$Color=$null){
        $l=New-Object System.Windows.Forms.Label;$l.Text=$Text;$l.Location=New-Object System.Drawing.Point $X,$Y;$l.Size=New-Object System.Drawing.Size $W,$H
        $l.Font=New-Object System.Drawing.Font 'Segoe UI',$Size,$(if($Bold){[System.Drawing.FontStyle]::Bold}else{[System.Drawing.FontStyle]::Regular});$l.ForeColor=$(if($Color){$Color}else{$Pal.Navy});$l}
    function New-T([int]$X,[int]$Y,[int]$W,[string]$Text='',[string]$Name=''){$t=New-Object System.Windows.Forms.TextBox;$t.Location=New-Object System.Drawing.Point $X,$Y;$t.Width=$W;$t.Text=$Text;$t.AccessibleName=$Name;$t}
    function New-B([string]$Text,[int]$X,[int]$Y,[int]$W=110,[bool]$Primary=$false){
        $b=New-Object System.Windows.Forms.Button;$b.Text=$Text;$b.Location=New-Object System.Drawing.Point $X,$Y;$b.Size=New-Object System.Drawing.Size $W,32;$b.FlatStyle='Flat';$b.Cursor='Hand'
        if($Primary){$b.BackColor=$Pal.Teal;$b.ForeColor=[System.Drawing.Color]::White;$b.FlatAppearance.BorderSize=0}else{$b.BackColor=[System.Drawing.Color]::White;$b.FlatAppearance.BorderColor=$Pal.Line};$b}
    function New-K([string]$Text,[int]$X,[int]$Y,[bool]$Checked=$true,[int]$W=700){$k=New-Object System.Windows.Forms.CheckBox;$k.Text=$Text;$k.Location=New-Object System.Drawing.Point $X,$Y;$k.Size=New-Object System.Drawing.Size $W,24;$k.Checked=$Checked;$k}
    function New-Page{$p=New-Object System.Windows.Forms.Panel;$p.Location=New-Object System.Drawing.Point 0,112;$p.Size=New-Object System.Drawing.Size 1000,520;$p.BackColor=[System.Drawing.Color]::White;$p.Visible=$false;$p.AutoScroll=$true;$p.Anchor='Top,Left,Right,Bottom';$p}

    [System.Windows.Forms.Application]::SetUnhandledExceptionMode([System.Windows.Forms.UnhandledExceptionMode]::CatchException)
    [System.Windows.Forms.Application]::add_ThreadException({param($snd,$ev) try{if(Get-Command Write-RarError -ErrorAction SilentlyContinue){Write-RarError $ev.Exception 'Window event' $false}}catch{};try{[void][System.Windows.Forms.MessageBox]::Show(('Something in the window failed, but the case settings are kept.'+[Environment]::NewLine+[Environment]::NewLine+$ev.Exception.Message+[Environment]::NewLine+[Environment]::NewLine+'Send a screenshot of this message if it happens again.'),'traceCORE 7.2','OK','Warning')}catch{}})
    $form=New-Object System.Windows.Forms.Form;$form.Text='traceCORE 7.2 | Incident trace';$form.Font=$font;$form.BackColor=$Pal.Back
    $form.AutoScaleMode='Dpi';$form.StartPosition='CenterScreen';$form.ClientSize=New-Object System.Drawing.Size 1000,700;$form.MinimumSize=New-Object System.Drawing.Size 900,640
    $head=New-Object System.Windows.Forms.Panel;$head.Dock='Top';$head.Height=112;$head.BackColor=$Pal.Navy;$form.Controls.Add($head)
    $head.Controls.Add((New-L 'traceCORE 7.2' 24 10 600 36 19 $true ([System.Drawing.Color]::White)))
    $head.Controls.Add((New-L 'GUIDED CASE WIZARD  /  ONE MASTER PDF  /  SEALED EVIDENCE FOR AUTHORITIES  /  NOTHING LEAVES THIS COMPUTER' 26 46 900 20 8.5 $false $Pal.Pale))
    $stepNames=@('1  Case and people','2  Period','3  Checks','4  Review and run','5  Progress')
    $stepLabels=@();for($i=0;$i -lt 5;$i++){$l=New-L $stepNames[$i] (24+$i*190) 76 180 26 10 $true $Pal.Pale;$head.Controls.Add($l);$stepLabels+=$l}
    $foot=New-Object System.Windows.Forms.Panel;$foot.Dock='Bottom';$foot.Height=64;$foot.BackColor=$Pal.Back;$form.Controls.Add($foot)
    $toolkitLine=New-L '' 20 8 560 48 8.5 $false $Pal.Muted;$foot.Controls.Add($toolkitLine)
    $back=New-B 'Back' 640 16 100;$next=New-B 'Next' 750 16 110 $true;$run=New-B 'Run incident trace' 750 16 200 $true;$run.Visible=$false
    foreach($b in @($back,$next,$run)){$b.Anchor='Right,Bottom';$foot.Controls.Add($b)}
    $pages=@();for($i=0;$i -lt 5;$i++){$p=New-Page;$form.Controls.Add($p);$pages+=$p}

    # ---------------- Step 1: case and people ----------------
    $p=$pages[0]
    $p.Controls.Add((New-L 'Who and what is this case about?' 24 14 700 28 13 $true))
    $p.Controls.Add((New-L 'Case / reference number' 24 54 200));$caseBox=New-T 230 52 300 '' 'Case number';$caseBox.MaxLength=60;$p.Controls.Add($caseBox)
    $p.Controls.Add((New-L 'Collected by' 24 88 200));$examBox=New-T 230 86 300 $env:USERNAME 'Collected by';$examBox.MaxLength=80;$p.Controls.Add($examBox)
    $p.Controls.Add((New-L 'Notes (optional)' 24 122 200));$notesBox=New-T 230 120 720 '' 'Case notes';$notesBox.MaxLength=500;$p.Controls.Add($notesBox)
    $p.Controls.Add((New-L 'Windows users to examine (email/Teams, browser cache, history):' 24 160 700 22 10 $true))
    $users=New-Object System.Windows.Forms.CheckedListBox;$users.Location=New-Object System.Drawing.Point 24,186;$users.Size=New-Object System.Drawing.Size 440,110;$users.CheckOnClick=$true;$p.Controls.Add($users)
    $profiles=@()
    try{
        $profRoot=Join-Path $env:SystemDrive 'Users'
        foreach($d in @(Get-ChildItem -LiteralPath $profRoot -Directory -Force -ErrorAction Stop | Where-Object {$_.Name -notin @('Public','Default','Default User','All Users','defaultuser0','WDAGUtilityAccount') -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -and (Test-Path -LiteralPath (Join-Path $_.FullName 'NTUSER.DAT'))})){
            $last=$d.LastWriteTime;try{$last=(Get-Item -LiteralPath (Join-Path $d.FullName 'NTUSER.DAT') -Force -ErrorAction Stop).LastWriteTime}catch{}
            $profiles+=[pscustomobject]@{Name=$d.Name;Path=$d.FullName;Last=$last}
        }
    }catch{}
    foreach($pr in @($profiles | Sort-Object Last -Descending)){[void]$users.Items.Add(($pr.Name+'   (last used '+$pr.Last.ToString('MM/dd/yyyy')+')'),$true)}
    $p.Controls.Add((New-L 'All accounts are ticked. Untick accounts that are not part of the case to save time.' 480 190 480 44 9 $false $Pal.Muted))
    $p.Controls.Add((New-L 'Bank login log (CSV)' 24 312 200));$bankBox=New-T 230 310 600 '' 'Bank login log';$p.Controls.Add($bankBox);$bankBrowse=New-B 'Browse...' 840 306 110;$p.Controls.Add($bankBrowse)
    $defBank=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) 'case\bank-sessions.csv';if(Test-Path -LiteralPath $defBank){$bankBox.Text=$defBank}
    $p.Controls.Add((New-L 'Statements and outside records (CSV)' 24 352 205 40));$stmBox=New-T 230 350 600 '' 'Statements file';$p.Controls.Add($stmBox);$stmBrowse=New-B 'Browse...' 840 346 110;$p.Controls.Add($stmBrowse)
    $defStm=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) 'case\statements.csv';if(Test-Path -LiteralPath $defStm){$stmBox.Text=$defStm}
    $stmEdit=New-B 'Open / edit statements' 230 384 200;$p.Controls.Add($stmEdit)
    $p.Controls.Add((New-L 'One row per thing a person said or wrote (daily log, emails, calls): Date, Time, Source, Person, Statement, Approximate. They are placed on the combined timeline exactly as entered, next to the computer and bank records.' 440 386 520 60 8.5 $false $Pal.Muted))
    $bankBrowse.add_Click({$d=New-Object System.Windows.Forms.OpenFileDialog;$d.Filter='CSV files (*.csv)|*.csv';$d.InitialDirectory=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) 'case';try{if($d.ShowDialog($form) -eq 'OK'){$bankBox.Text=$d.FileName}}finally{$d.Dispose()}})
    $stmBrowse.add_Click({$d=New-Object System.Windows.Forms.OpenFileDialog;$d.Filter='CSV files (*.csv)|*.csv';$d.InitialDirectory=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) 'case';try{if($d.ShowDialog($form) -eq 'OK'){$stmBox.Text=$d.FileName}}finally{$d.Dispose()}})
    $stmEdit.add_Click({
        $f=$stmBox.Text.Trim();if(-not $f){$f=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) 'case\statements.csv';$stmBox.Text=$f}
        if(-not(Test-Path -LiteralPath $f)){Set-Content -LiteralPath $f -Value '"Date","Time","Source","Person","Statement","Approximate"' -Encoding UTF8}
        try{Start-Process -FilePath $f}catch{try{Start-Process notepad.exe -ArgumentList ('"'+$f+'"')}catch{}}
    })

    # ---------------- Step 2: period ----------------
    $p=$pages[1]
    $p.Controls.Add((New-L 'Which dates should be reviewed?' 24 14 700 28 13 $true))
    $presetRow=New-Object System.Windows.Forms.FlowLayoutPanel;$presetRow.Location=New-Object System.Drawing.Point 20,50;$presetRow.Size=New-Object System.Drawing.Size 940,44;$p.Controls.Add($presetRow)
    $pY=New-B 'Yesterday' 0 0 110;$pW=New-B 'Previous 7 days' 0 0 140;$pM=New-B 'Previous 30 days' 0 0 150;$pS=New-B 'Previous 60 days' 0 0 150
    $whole=New-K 'Whole days (includes end date)' 0 0 $true 260;$whole.Margin=New-Object System.Windows.Forms.Padding 14,8,0,0
    foreach($c in @($pY,$pW,$pM,$pS,$whole)){$presetRow.Controls.Add($c)}
    $p.Controls.Add((New-L 'Start date' 24 106 200));$p.Controls.Add((New-L 'Time' 260 106 80));$endLabel=New-L 'Through date' 400 106 200;$p.Controls.Add($endLabel);$p.Controls.Add((New-L 'Time' 636 106 80))
    function New-DP([int]$X,[bool]$Time){$d=New-Object System.Windows.Forms.DateTimePicker;$d.Location=New-Object System.Drawing.Point $X,132;$d.Format='Custom';if($Time){$d.CustomFormat='HH:mm';$d.ShowUpDown=$true;$d.Width=100}else{$d.CustomFormat='ddd, MMM d, yyyy';$d.Width=220};$d}
    $sd=New-DP 24 $false;$st=New-DP 260 $true;$ed=New-DP 400 $false;$et=New-DP 636 $true
    $sd.Value=[datetime]::Today.AddDays(-7);$ed.Value=[datetime]::Today;$st.Value=[datetime]::Today;$et.Value=[datetime]::Today
    foreach($c in @($sd,$st,$ed,$et)){$p.Controls.Add($c)}
    $range=New-L '' 24 170 940 40 9 $false $Pal.Muted;$p.Controls.Add($range)
    $p.Controls.Add((New-L 'Times of interest (optional, one per line)' 24 222 600 22 10 $true))
    $focus=New-Object System.Windows.Forms.TextBox;$focus.Multiline=$true;$focus.ScrollBars='Vertical';$focus.Location=New-Object System.Drawing.Point 24,248;$focus.Size=New-Object System.Drawing.Size 440,110;$focus.AccessibleName='Times of interest';$p.Controls.Add($focus)
    $p.Controls.Add((New-L ('Format: yyyy-MM-dd HH:mm-HH:mm, for example'+[Environment]::NewLine+'2026-11-02 10:30-10:40'+[Environment]::NewLine+'2026-11-02 15:00-15:10'+[Environment]::NewLine+[Environment]::NewLine+'Used to focus the app-usage cross-check and to highlight the timeline. Left empty, the report uses 10 minutes either side of every bank log entry marked ATTACKER or SUSPECT.') 484 248 470 130 9 $false $Pal.Muted))
    # v5.9: mail is read in place; only messages matching these terms or the built-in incident rules are exported.
    $p.Controls.Add((New-L 'Email and Teams search terms (optional, separated by ;)' 24 372 600 22 10 $true))
    $mailTerms=New-Object System.Windows.Forms.TextBox;$mailTerms.Multiline=$true;$mailTerms.ScrollBars='Vertical';$mailTerms.Location=New-Object System.Drawing.Point 24,396;$mailTerms.Size=New-Object System.Drawing.Size 520,56;$mailTerms.AccessibleName='Email search terms'
    $mailTerms.Text='officer2@examplebank.com; officer1@examplebank.com; examplebank.com; examplebank.com; donotreply@examplebank.com; Ashley Hernandez; 203.0.113.248; 412-555-0142';$p.Controls.Add($mailTerms)
    $p.Controls.Add((New-L 'Mailboxes are read where they are and are not changed. Only messages that match these terms or the built-in incident rules (bank, codes and sign-in, remote support, payment changes, share/sign lures, IP-address links, risky attachments) are exported, as .eml files, to the evidence folder. Everything else is counted, not copied.' 556 368 400 92 8.5 $false $Pal.Muted))
    $mailTemp=New-K 'If Outlook has a mailbox file locked, read a temporary copy on this tool drive and delete it afterwards' 24 462 $true 900;$p.Controls.Add($mailTemp)
    function Update-Range {
        $st.Enabled=-not $whole.Checked;$et.Enabled=-not $whole.Checked;$endLabel.Text=$(if($whole.Checked){'Through date'}else{'End date (excluded)'})
        try{$w=Get-GuiWindow $sd.Value $ed.Value $st.Value $et.Value $whole.Checked;$range.Text=$w.Preview;$range.ForeColor=$Pal.Muted;return $true}catch{$range.Text=$_.Exception.Message;$range.ForeColor=$Pal.Red;return $false}
    }
    foreach($c in @($sd,$ed,$st,$et)){$c.add_ValueChanged({[void](Update-Range)})};$whole.add_CheckedChanged({[void](Update-Range)})
    $pY.add_Click({$whole.Checked=$true;$sd.Value=[datetime]::Today.AddDays(-1);$ed.Value=$sd.Value;[void](Update-Range)})
    $pW.add_Click({$whole.Checked=$true;$sd.Value=[datetime]::Today.AddDays(-7);$ed.Value=[datetime]::Today.AddDays(-1);[void](Update-Range)})
    $pM.add_Click({$whole.Checked=$true;$sd.Value=[datetime]::Today.AddDays(-30);$ed.Value=[datetime]::Today;[void](Update-Range)})
    $pS.add_Click({$whole.Checked=$true;$sd.Value=[datetime]::Today.AddDays(-60);$ed.Value=[datetime]::Today;[void](Update-Range)})

    # ---------------- Step 3: checks ----------------
    $p=$pages[2]
    $p.Controls.Add((New-L 'What should be checked?' 24 14 400 28 13 $true))
    $qBtn=New-B 'Quick triage' 430 12 130;$bBtn=New-B 'Bank fraud (recommended)' 566 12 210 $true;$fBtn=New-B 'Full forensic' 782 12 140
    foreach($b in @($qBtn,$bBtn,$fBtn)){$p.Controls.Add($b)}
    $list=New-Object System.Windows.Forms.ListView;$list.View='Details';$list.CheckBoxes=$true;$list.FullRowSelect=$true;$list.Location=New-Object System.Drawing.Point 24,54;$list.Size=New-Object System.Drawing.Size 940,300;$list.HeaderStyle='Nonclickable';$list.Anchor='Top,Left,Right'
    [void]$list.Columns.Add('Check',330);[void]$list.Columns.Add('Ready?',150);[void]$list.Columns.Add('What it looks for',440)
    $p.Controls.Add($list)
    $items=[ordered]@{}
    function Add-Item([string]$Key,[string]$Name,[string]$What){$it=New-Object System.Windows.Forms.ListViewItem $Name;[void]$it.SubItems.Add('');[void]$it.SubItems.Add($What);$it.Tag=$Key;[void]$list.Items.Add($it);$items[$Key]=$it}
    Add-Item 'Addons' 'Banking-compromise checks' 'Browsers, all users, remote tools, ClickFix, proxies, known-bad files, RSA app (needed by most checks below)'
    Add-Item 'Deep' 'Deep collection' 'Shadow copies for locked files, logged-off users, Sysinternals (all logged)'
    foreach($m in (Get-V5ModuleCatalog)){Add-Item $m.Id ($m.Step -replace '\s*\(.*\)$','') $m.Plain}
    Add-Item 'Defender' 'Current Defender scan' 'Built-in Microsoft Defender custom scan of the folder below (no clean-up requested)'
    Add-Item 'Yara' 'Current YARA scan' 'Bundled YARA rules (about 1,800 malware rules) on the folder below'
    Add-Item 'Evtx' 'Save original event logs (.evtx)' 'Original Windows log files for authorities'
    Add-Item 'Package' 'Compress and seal evidence' 'Packed into ZIPs as the run goes (about 85% smaller); SHA-256 for every file; chain of custody'
    $p.Controls.Add((New-L 'Scan folder (current scans)' 24 366 190));$scanBox=New-T 220 364 520 (Join-Path $env:USERPROFILE 'Downloads') 'Scan folder';$p.Controls.Add($scanBox);$scanBrowse=New-B 'Browse...' 750 360 110;$p.Controls.Add($scanBrowse)
    $p.Controls.Add((New-L 'Time limit per tool (minutes)' 24 402 190));$limit=New-Object System.Windows.Forms.NumericUpDown;$limit.Location=New-Object System.Drawing.Point 220,400;$limit.Minimum=5;$limit.Maximum=120;$limit.Value=30;$limit.Width=70;$p.Controls.Add($limit)
    $keepPf=New-K 'Keep the page-file copy in the evidence (large; normally deleted after the search, its hash is kept)' 310 400 $false 650;$p.Controls.Add($keepPf)
    $setupBtn=New-B 'Set up forensic toolkit' 24 440 200;$testBtn=New-B 'Test toolkit (startup check)' 232 440 220;$p.Controls.Add($setupBtn);$p.Controls.Add($testBtn)
    $kitNote=New-L '' 464 438 500 44 8.5 $false $Pal.Muted;$p.Controls.Add($kitNote)
    $scanBrowse.add_Click({$d=New-Object System.Windows.Forms.FolderBrowserDialog;try{if($d.ShowDialog($form) -eq 'OK'){$scanBox.Text=$d.SelectedPath}}finally{$d.Dispose()}})
    function Get-BundleZip {foreach($z in @((Join-Path $here 'tools\Windows-Forensic-Tools-Bundle.zip'),(Join-Path $here 'Windows-Forensic-Tools-Bundle.zip'))){if(Test-Path -LiteralPath $z){return $z}};return $null}
    function Test-Kit {Test-Path -LiteralPath (Join-Path $bundleDir 'Payload-SHA256.json')}
    function Update-Availability {
        $kit=Test-Kit;$zip=Get-BundleZip
        $free=0L;try{$free=(New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($here))).AvailableFreeSpace}catch{}
        $pf=0L;try{$pf=(Get-Item -LiteralPath (Join-Path $env:SystemDrive 'pagefile.sys') -Force -ErrorAction Stop).Length}catch{}
        $hasBank=($bankBox.Text.Trim() -and (Test-Path -LiteralPath $bankBox.Text.Trim()))
        $blocked=@{};if($kit){try{$blocked=Test-V5ToolReadable $bundleDir}catch{}}
        foreach($k in @($items.Keys)){
            $txt='Ready';$col=$Pal.Teal
            $mod=@(Get-V5ModuleCatalog | Where-Object {$_.Id -eq $k})
            if($mod.Count){
                if(-not $kit){$txt=$(if($zip){'Toolkit not set up'}else{'Toolkit missing'});$col=$Pal.Red}
                elseif($blocked.ContainsKey($k)){$txt=$blocked[$k];$col=$Pal.Red}
                elseif($mod[0].NeedsAdmin -and -not $isAdmin){$txt='Needs administrator';$col=$Pal.Amber}
                elseif($k -eq 'MemoryRemnants' -and $pf -gt 0 -and $free -lt ($pf*1.3+3GB)){$txt=('Needs '+[math]::Round(($pf*1.3+3GB)/1GB)+' GB free');$col=$Pal.Amber}
                elseif($k -eq 'Communications' -and $users.CheckedItems.Count -eq 0){$txt='Pick a user (step 1)';$col=$Pal.Amber}
            }elseif($k -eq 'Deep' -and -not $isAdmin){$txt='Needs administrator';$col=$Pal.Amber}
            elseif($k -eq 'Addons' -and -not $hasBank){$txt='Ready (no bank log: RSA review off)';$col=$Pal.Amber}
            $items[$k].SubItems[1].Text=$txt;$items[$k].SubItems[1].ForeColor=$col;$items[$k].UseItemStyleForSubItems=$false
        }
        $setupBtn.Enabled=(-not $kit) -and [bool]$zip;$testBtn.Enabled=$kit
        $kitNote.Text=$(if($kit -and $blocked.Count){'Antivirus is blocking '+$blocked.Count+' toolkit program(s) (red above). Allow them in Windows Security > Protection history or exclude '+$bundleDir+'. Other checks still run.'}elseif($kit){'Forensic toolkit found in tools\Forensic-Bundle. Its files are integrity-checked at the start of every run.'}elseif($zip){'Toolkit ZIP found: '+(Split-Path $zip -Leaf)+'. Click "Set up forensic toolkit" once (about 1-3 minutes).'}else{'Copy Windows-Forensic-Tools-Bundle.zip into this folder, then reopen this step. Without it the toolkit checks are skipped and the rest still runs.'})
        $toolkitLine.Text=('Free space on this drive: '+[math]::Round($free/1GB,1)+' GB.  '+$(if($isAdmin){'Administrator rights: yes.'}else{'Administrator rights: NO - reopen START-HERE.cmd and accept the prompt for full coverage.'}))
    }
    function Set-Preset([string]$Name){
        $on=switch($Name){
            'Quick'{@('Addons','Evtx','Package')}
            'Bank'{@('Addons','Deep','RawNtfs','MftTimeline','SrumCheck','Hindsight','SqliteCarve','SqleParse','CacheDecode','Communications','Evtx','Package')}
            'Full'{@('Addons','Deep','RawNtfs','MftTimeline','SrumCheck','Hindsight','SqliteCarve','SqleParse','CacheDecode','Communications','MemoryRemnants','Defender','Yara','Evtx','Package')}
        }
        foreach($k in @($items.Keys)){try{$items[$k].Checked=($on -contains $k)}catch{}}
        $ui.Preset=$Name
    }
    function Resolve-Dependencies {
        # 5.1: dependencies are applied when moving between steps (never inside a checkbox event).
        $added=@()
        $need=@{MftTimeline=@('RawNtfs');MemoryRemnants=@('RawNtfs');SqliteCarve=@('SqleParse','Addons');Hindsight=@('Addons');SqleParse=@('Addons');CacheDecode=@('Addons');Deep=@('Addons')}
        for($pass=0;$pass -lt 2;$pass++){foreach($k in @($need.Keys)){if($items[$k].Checked){foreach($dep in $need[$k]){if(-not $items[$dep].Checked){try{$items[$dep].Checked=$true;$added+=$items[$dep].Text}catch{}}}}}}
        return $added
    }
    $qBtn.add_Click({Set-Preset 'Quick'});$bBtn.add_Click({Set-Preset 'Bank'});$fBtn.add_Click({Set-Preset 'Full'})
    $setupBtn.add_Click({
        $zip=Get-BundleZip;if(-not $zip){return}
        $tmp=$bundleDir+'.extracting'
        $cmd='$ErrorActionPreference=''Stop'';Add-Type -AssemblyName System.IO.Compression.FileSystem;if(Test-Path -LiteralPath $env:V5_TMP){Remove-Item -LiteralPath $env:V5_TMP -Recurse -Force};[IO.Compression.ZipFile]::ExtractToDirectory($env:V5_ZIP,$env:V5_TMP);Get-ChildItem -LiteralPath $env:V5_TMP -Recurse -File | Unblock-File -ErrorAction SilentlyContinue;Rename-Item -LiteralPath $env:V5_TMP -NewName (Split-Path $env:V5_DST -Leaf)'
        $env:V5_ZIP=$zip;$env:V5_TMP=$tmp;$env:V5_DST=$bundleDir
        $info=New-Object System.Diagnostics.ProcessStartInfo;$info.FileName=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe';$info.Arguments='-NoProfile -ExecutionPolicy Bypass -Command "'+$cmd.Replace('"','\"')+'"';$info.UseShellExecute=$false;$info.CreateNoWindow=$true
        $ui.Setup=[System.Diagnostics.Process]::Start($info);$setupBtn.Enabled=$false;$kitNote.Text='Unpacking the forensic toolkit ... (this window stays usable)';$kitNote.ForeColor=$Pal.Amber
    })
    $testBtn.add_Click({
        $outDir=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) 'Reports\Toolkit-Check';[void](New-Item $outDir -ItemType Directory -Force)
        Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -ArgumentList @('-NoProfile','-NoExit','-ExecutionPolicy','Bypass','-File',('"'+(Join-Path $bundleDir 'Check-Bundle.ps1')+'"'),'-SmokeTest','-OutputDirectory',('"'+$outDir+'"'))
    })

    # ---------------- Step 4: review and run ----------------
    $p=$pages[3]
    $p.Controls.Add((New-L 'Review and run' 24 14 400 28 13 $true))
    $p.Controls.Add((New-L 'Save the case to' 24 54 140));$outBox=New-T 170 52 660 (Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) 'Reports') 'Output folder';$p.Controls.Add($outBox);$outBrowse=New-B 'Browse...' 840 48 110;$p.Controls.Add($outBrowse)
    $summary=New-Object System.Windows.Forms.TextBox;$summary.Multiline=$true;$summary.ReadOnly=$true;$summary.ScrollBars='Vertical';$summary.Location=New-Object System.Drawing.Point 24,92;$summary.Size=New-Object System.Drawing.Size 926,150;$summary.BackColor=[System.Drawing.Color]::White;$summary.Font=New-Object System.Drawing.Font 'Consolas',9.5;$summary.Anchor='Top,Left,Right';$p.Controls.Add($summary)
    $preBtn=New-B 'Run preflight check' 24 250 190 $true;$p.Controls.Add($preBtn)
    $preLbl=New-L 'Preflight: not run yet. It also runs automatically when you click "Run incident trace".' 224 254 520 24 10 $true $Pal.Muted;$p.Controls.Add($preLbl)
    $fixBtn=New-B 'Fix blocked toolkit files...' 750 250 200;$fixBtn.Visible=$false;$fixBtn.BackColor=$Pal.Amber;$fixBtn.ForeColor=[System.Drawing.Color]::White;$fixBtn.FlatAppearance.BorderSize=0;$p.Controls.Add($fixBtn)
    $preList=New-Object System.Windows.Forms.ListView;$preList.View='Details';$preList.FullRowSelect=$true;$preList.Location=New-Object System.Drawing.Point 24,288;$preList.Size=New-Object System.Drawing.Size 926,140;$preList.HeaderStyle='Nonclickable';$preList.Anchor='Top,Left,Right,Bottom'
    foreach($c in @(@('Result',62),@('Area',110),@('Check',250),@('Details (double-click a row to read it all)',490))){[void]$preList.Columns.Add($c[0],$c[1])};$p.Controls.Add($preList)
    $preList.add_DoubleClick({if($preList.SelectedItems.Count){$it=$preList.SelectedItems[0];[void][System.Windows.Forms.MessageBox]::Show($form,($it.SubItems[2].Text+[Environment]::NewLine+'Result: '+$it.Text+[Environment]::NewLine+[Environment]::NewLine+[string]$it.Tag),'Preflight detail','OK','Information')}})
    $openWhenDone=New-K 'Open the master PDF when finished' 24 432 $true 400;$p.Controls.Add($openWhenDone)
    $outBrowse.add_Click({$d=New-Object System.Windows.Forms.FolderBrowserDialog;$d.ShowNewFolderButton=$true;try{if($d.ShowDialog($form) -eq 'OK'){$outBox.Text=$d.SelectedPath}}finally{$d.Dispose()}})
    function Get-Selection {
        $sel=@($items.Keys | Where-Object {$items[$_].Checked})
        $mods=@($sel | Where-Object {@(Get-V5ModuleCatalog | ForEach-Object {$_.Id}) -contains $_})
        $chosenUsers=@();for($i=0;$i -lt $users.Items.Count;$i++){if($users.GetItemChecked($i)){$chosenUsers+=@($profiles | Sort-Object Last -Descending)[$i].Path}}
        [pscustomobject]@{Sel=$sel;Mods=$mods;Users=$chosenUsers}
    }
    function Get-PreflightSelection {
        [void](Resolve-Dependencies);$s=Get-Selection
        [pscustomobject]@{MailTempCopy=$mailTemp.Checked;Modules=@($s.Mods);Profiles=@($s.Users);BankPath=$bankBox.Text.Trim();StatementsPath=$stmBox.Text.Trim();OutputFolder=$outBox.Text.Trim();Addons=$items['Addons'].Checked;Deep=($items['Addons'].Checked -and $items['Deep'].Checked);Defender=$items['Defender'].Checked;Yara=$items['Yara'].Checked;ScanFolder=$scanBox.Text.Trim();Package=$items['Package'].Checked}
    }
    function Start-Preflight([string]$Then){
        if($ui.ContainsKey('Pre') -and $ui.Pre -and -not $ui.Pre.Proc.HasExited){return}
        $sel=Get-PreflightSelection
        $dir=Join-Path (Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) 'Reports\Preflight') ('Preflight_'+(Get-Date -Format 'yyyyMMdd_HHmmss'));[void](New-Item $dir -ItemType Directory -Force)
        $selPath=Join-Path $dir 'selection.json';$resPath=Join-Path $dir 'result.json'
        ConvertTo-Json -InputObject $sel -Depth 4 | Set-Content -LiteralPath $selPath -Encoding UTF8
        $info=New-Object System.Diagnostics.ProcessStartInfo;$info.FileName=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe';$info.UseShellExecute=$false;$info.CreateNoWindow=$true
        $info.Arguments='-NoProfile -ExecutionPolicy Bypass -File '+(Quote-GuiArgument (Join-Path $here 'Preflight.ps1'))+' -RequestPath '+(Quote-GuiArgument $selPath)+' -ResultPath '+(Quote-GuiArgument $resPath)
        $proc=[System.Diagnostics.Process]::Start($info)
        $ui.Pre=@{Proc=$proc;Result=$resPath;Then=$Then;Sig=(ConvertTo-Json -InputObject $sel -Depth 4 -Compress);Started=(Get-Date)}
        $preBtn.Enabled=$false;$run.Enabled=$false;$back.Enabled=$false;$preList.Items.Clear()
        $preLbl.Text='Preflight running ...';$preLbl.ForeColor=$Pal.Navy
    }
    function Show-PreflightResult($R){
        $preList.BeginUpdate();$preList.Items.Clear()
        $order=@{FAIL=0;WARN=1;INFO=2;PASS=3}
        foreach($x in @(@($R.Rows) | Sort-Object @{e={$order[[string]$_.Result]}},Area)){
            $it=New-Object System.Windows.Forms.ListViewItem ([string]$x.Result)
            foreach($v in @([string]$x.Area,[string]$x.Check,[string]$x.Detail)){[void]$it.SubItems.Add($v)}
            $it.Tag=[string]$x.Detail+$(if(@($x.Affects).Count){[Environment]::NewLine+[Environment]::NewLine+'Affects: '+((@($x.Affects)) -join ', ')}else{''})
            $it.ForeColor=$(switch([string]$x.Result){'FAIL'{$Pal.Red}'WARN'{$Pal.Amber}'PASS'{$Pal.Teal}default{$Pal.Muted}})
            [void]$preList.Items.Add($it)
        }
        $preList.EndUpdate()
        $preLbl.Text='Preflight: '+[string]$R.Verdict+'   ('+$R.Pass+' passed, '+$R.Warn+' warnings, '+$R.Fail+' failed)'+$(if($R.PSObject.Properties['Error'] -and $R.Error){' - '+$R.Error}else{''})
        $preLbl.ForeColor=$(if($R.CoreBlocked){$Pal.Red}elseif(@($R.SwitchOff).Count -or $R.Warn){$Pal.Amber}else{$Pal.Teal})
        $fixBtn.Visible=(@(@($R.Rows) | Where-Object {$_.Area -eq 'Forensic toolkit' -and ($_.Result -eq 'FAIL' -or ($_.Result -eq 'WARN' -and $_.Check -like 'Antivirus detections*'))}).Count -gt 0)
    }
    function Complete-Preflight {
        $pre=$ui.Pre;$r=$null
        try{$r=Get-Content -LiteralPath $pre.Result -Raw -ErrorAction Stop | ConvertFrom-Json}catch{$r=[pscustomobject]@{Verdict='PREFLIGHT ERROR';Error=('No result ('+$_.Exception.Message+')');Rows=@();SwitchOff=@();CoreBlocked=$true;Pass=0;Warn=0;Fail=1}}
        $pre.Proc.Dispose();$ui.Pre=$null;$ui.PreResult=$r;$ui.PreSig=$pre.Sig;$ui.PrePath=$pre.Result
        $preBtn.Enabled=$true;$run.Enabled=$true;$back.Enabled=$true
        Show-PreflightResult $r
        if($pre.Then -eq 'run'){Invoke-AfterPreflight}
    }
    function Invoke-AfterPreflight {
        $r=$ui.PreResult
        if($r.CoreBlocked){
            $why=(@(@($r.Rows) | Where-Object {$_.Result -eq 'FAIL' -and @($_.Affects) -contains 'core'} | ForEach-Object {'- '+$_.Check+': '+$_.Detail}) -join [Environment]::NewLine)
            [void][System.Windows.Forms.MessageBox]::Show($form,('The incident trace cannot start until these are fixed:'+[Environment]::NewLine+[Environment]::NewLine+$(if($why){$why}else{[string]$r.Error})),'Preflight: not ready','OK','Error');return
        }
        $offIds=@(@($r.SwitchOff) | Where-Object {$items.Contains([string]$_) -and $items[[string]$_].Checked})
        $inputs=@(@($r.SwitchOff) | Where-Object {$_ -in @('Bank','Rsa','Statements')})
        if($offIds.Count -or $inputs.Count){
            $names=@($offIds | ForEach-Object {'- '+$items[$_].Text});if($inputs -contains 'Bank' -or $inputs -contains 'Rsa'){$names+='- Bank login comparison / RSA ratings may be incomplete (see the bank log row)'};if($inputs -contains 'Statements'){$names+='- Statements will not appear on the timeline'}
            $a=[System.Windows.Forms.MessageBox]::Show($form,('Preflight found problems. These checks would not work and will be left out:'+[Environment]::NewLine+[Environment]::NewLine+($names -join [Environment]::NewLine)+[Environment]::NewLine+[Environment]::NewLine+'Run the incident trace without them?  (No = go back and fix them; double-click a red row for details.)'),'Preflight: some checks will be skipped','YesNo','Warning')
            if($a -ne 'Yes'){return}
            foreach($k in $offIds){try{$items[$k].Checked=$false}catch{}}
            $ui.PreSig=(ConvertTo-Json -InputObject (Get-PreflightSelection) -Depth 4 -Compress)
        }
        Start-CaseRun
    }
    function Update-Summary {
        $s=Get-Selection;$w=$null;try{$w=Get-GuiWindow $sd.Value $ed.Value $st.Value $et.Value $whole.Checked}catch{}
        $nl=[Environment]::NewLine;$t=''
        $t+='CASE        : '+$caseBox.Text+'   collected by '+$examBox.Text+$nl
        $t+='COMPUTER    : '+$env:COMPUTERNAME+'   time zone '+[TimeZoneInfo]::Local.Id+$nl
        $t+='PERIOD      : '+$(if($w){$w.Start+' to '+$w.End+' (end excluded)'}else{'INVALID - go back to step 2'})+$nl
        $t+='USERS       : '+$(if($s.Users.Count){(@($s.Users | ForEach-Object {Split-Path $_ -Leaf}) -join ', ')}else{'(none ticked)'})+$nl
        $t+='BANK LOG    : '+$(if($bankBox.Text.Trim()){$bankBox.Text.Trim()}else{'(none - bank comparison and RSA review are skipped)'})+$nl
        $t+='STATEMENTS  : '+$(if($stmBox.Text.Trim()){$stmBox.Text.Trim()}else{'(none)'})+$nl
        $t+='MAIL TERMS  : '+$(if($mailTerms.Text.Trim()){($mailTerms.Text.Trim() -replace '\s*[\r\n]+\s*','; ')}else{'(built-in incident rules only)'})+$nl+'MAIL EXPORT : only matching messages, read in place (mailbox not changed)'+$(if($mailTemp.Checked){'; locked file -> temporary copy on tool drive, deleted after'}else{'; locked file -> skipped'})+$nl
        $t+='FOCUS TIMES : '+$(if($focus.Text.Trim()){($focus.Text.Trim() -replace '\s*[\r\n]+\s*','; ')}else{'(automatic: around attacker/suspect bank entries)'})+$nl+$nl
        $t+='CHECKS'+$nl+'  - Windows event logs, antivirus history, ScreenConnect and remote-access records (always)'+$nl
        $t+='  - Malwarebytes: every scan, what it found, real-time/web blocks, logs, settings (always, if installed)'+$nl+'  - Security software Windows lists (antivirus, anti-spyware, firewall) and when it was switched on, off or paused (always)'+$nl+'  - Files deleted in the case period; history, user files, temp files and programs recovered where possible (always)'+$nl+'  - Tamper and missing-log review (always)'+$nl
        foreach($k in $s.Sel){$t+='  - '+$items[$k].Text+'   ['+$items[$k].SubItems[1].Text+']'+$nl}
        if($ui.ContainsKey('AutoAdded') -and @($ui.AutoAdded).Count){$t+='  (ticked automatically because other checks need them: '+((@($ui.AutoAdded) | Sort-Object -Unique) -join ', ')+')'+$nl}
        $t+=$nl+'RESULT: one master PDF (plain-English findings, combined timeline, technical detail), appendices, a Case-Timeline CSV, and the full evidence folder + sealed ZIP + chain-of-custody record in:'+$nl+'  '+$outBox.Text+$nl
        $t+=$nl+'Nothing is installed, uploaded or changed in Windows settings. Tools run from this drive on copies of the evidence.'
        $summary.Text=$t
    }

    # ---------------- Step 5: progress (v5.2: overall + every stage, done and left) ----------------
    $p=$pages[4]
    try{Add-Type -Namespace RarUi -Name Native -MemberDefinition '[DllImport("user32.dll")] public static extern System.IntPtr SendMessage(System.IntPtr h, int m, System.IntPtr w, System.IntPtr l);' -ErrorAction Stop}catch{}
    function Set-BarState($Target,[int]$Mode){try{[void][RarUi.Native]::SendMessage($Target.Handle,0x410,[IntPtr]$Mode,[IntPtr]::Zero)}catch{}}  # 1 normal (green), 2 error (red), 3 paused (yellow)
    $state=New-L 'Ready' 24 6 926 28 13 $true;$p.Controls.Add($state)
    $overallLbl=New-L 'Overall progress' 24 38 926 22 10.5 $true;$p.Controls.Add($overallLbl)
    $bar=New-Object System.Windows.Forms.ProgressBar;$bar.Location=New-Object System.Drawing.Point 24,62;$bar.Size=New-Object System.Drawing.Size 926,20;$bar.Style='Continuous';$bar.Minimum=0;$bar.Maximum=100;$bar.Anchor='Top,Left,Right';$p.Controls.Add($bar)
    $etaLbl=New-L '' 24 86 926 20 9.5 $false $Pal.Muted;$p.Controls.Add($etaLbl)
    $nowLbl=New-L '' 24 106 926 22 10 $true $Pal.Teal;$p.Controls.Add($nowLbl)
    $hdr=New-Object System.Windows.Forms.Panel;$hdr.Location=New-Object System.Drawing.Point 24,132;$hdr.Size=New-Object System.Drawing.Size 926,20;$hdr.BackColor=$Pal.Navy;$hdr.Anchor='Top,Left,Right';$p.Controls.Add($hdr)
    foreach($h in @(@('Status',4,90),@('Stage',96,300),@('Progress',400,180),@('Done',586,56),@('Time',646,78),@('What it is doing / result',728,190))){$hdr.Controls.Add((New-L $h[0] $h[1] 2 $h[2] 16 8.5 $true ([System.Drawing.Color]::White)))}
    $rowsPanel=New-Object System.Windows.Forms.Panel;$rowsPanel.Location=New-Object System.Drawing.Point 24,152;$rowsPanel.Size=New-Object System.Drawing.Size 926,206;$rowsPanel.AutoScroll=$true;$rowsPanel.BackColor=[System.Drawing.Color]::White;$rowsPanel.BorderStyle='FixedSingle';$rowsPanel.Anchor='Top,Left,Right,Bottom';$p.Controls.Add($rowsPanel)
    $p.Controls.Add((New-L 'Click any stage to see its full details.' 600 106 350 20 8.5 $false $Pal.Muted))
    $log=New-Object System.Windows.Forms.TextBox;$log.Multiline=$true;$log.ReadOnly=$true;$log.ScrollBars='Vertical';$log.Location=New-Object System.Drawing.Point 24,364;$log.Size=New-Object System.Drawing.Size 926,70;$log.BackColor=[System.Drawing.Color]::White;$log.Font=New-Object System.Drawing.Font 'Consolas',8.5;$log.Anchor='Left,Right,Bottom';$p.Controls.Add($log)
    $openRep=New-B 'Open master report' 24 442 170 $true;$openDir=New-B 'Open case folder' 200 442 150;$newCase=New-B 'Start another case' 356 442 160
    foreach($b in @($openRep,$openDir,$newCase)){$b.Enabled=$false;$b.Anchor='Left,Bottom';$p.Controls.Add($b)}
    $ui.Rows=@{}
    function Reset-ProgressView {
        $rowsPanel.Controls.Clear();$ui.Rows=@{};$bar.Value=0;Set-BarState $bar 1
        $overallLbl.Text='Overall progress: starting ...';$etaLbl.Text='';$nowLbl.Text=''
    }
    function Get-ProgressRow([string]$Step){
        if($ui.Rows.ContainsKey($Step)){return $ui.Rows[$Step]}
        $y=$ui.Rows.Count*24+2-$rowsPanel.VerticalScroll.Value
        $r=@{}
        $r.Status=New-L 'Waiting' 4 ($y+2) 90 18 8.5 $true $Pal.Muted
        $r.Name=New-L $Step 96 ($y+2) 300 18 8.5 $false
        $r.Bar=New-Object System.Windows.Forms.ProgressBar;$r.Bar.Location=New-Object System.Drawing.Point 400,($y+3);$r.Bar.Size=New-Object System.Drawing.Size 180,14;$r.Bar.Style='Continuous';$r.Bar.Minimum=0;$r.Bar.Maximum=100
        $r.Pct=New-L '' 586 ($y+2) 56 18 8.5 $true
        $r.Time=New-L '' 646 ($y+2) 78 18 8.5 $false $Pal.Muted
        $r.Note=New-L '' 728 ($y+2) 190 18 8 $false $Pal.Muted;$r.Note.AutoEllipsis=$true
        $r.Tip=New-Object System.Windows.Forms.ToolTip
        foreach($c in @($r.Status,$r.Name,$r.Bar,$r.Pct,$r.Time,$r.Note)){$rowsPanel.Controls.Add($c);$c.Cursor='Hand';$c.Tag=$Step;$c.add_Click({param($snd,$ev) $k=[string]$snd.Tag;if($ui.Rows.ContainsKey($k)){$x=$ui.Rows[$k];[void][System.Windows.Forms.MessageBox]::Show($form,($k+[Environment]::NewLine+'Status: '+$x.StatusText+[Environment]::NewLine+[Environment]::NewLine+$(if($x.Full){$x.Full}else{'(no details yet)'})),'Stage details','OK','Information')}})}
        $r.Last=''
        $ui.Rows[$Step]=$r;return $r
    }
    function Update-ProgressView([bool]$Final=$false){
        $pp=Join-Path $ui.Job.Folder 'progress.json'
        if(-not(Test-Path -LiteralPath $pp)){return}
        $parsed=Get-Content -LiteralPath $pp -Raw -ErrorAction Stop | ConvertFrom-Json;$rows=@($parsed)
        $sub=$null;$sp=$pp+'.sub';if(Test-Path -LiteralPath $sp){try{$sub=Get-Content -LiteralPath $sp -Raw -ErrorAction Stop | ConvertFrom-Json}catch{}}
        $sum=Get-CaseProgressSummary $rows $sub (Get-Date)
        $runName=''
        foreach($x in $sum.Stages){
            $r=Get-ProgressRow $x.Step
            $txt=switch($x.Status){'Done'{'Done'}'Running'{'> Running'}'Partial'{'Partial'}'Failed'{'Failed'}'Skipped'{'Skipped'}'Unavailable'{'Not available'}default{'Waiting'}}
            $col=switch($x.Status){'Done'{$Pal.Teal}'Running'{$Pal.Navy}'Partial'{$Pal.Amber}'Failed'{$Pal.Red}default{$Pal.Muted}}
            $val=[int][Math]::Min(100,[Math]::Max(0,$x.Percent));if($x.Status -in @('Skipped','Unavailable')){$val=0}
            $pct=$(if($x.Status -in @('Skipped','Unavailable')){'-'}elseif($x.Status -eq 'Waiting'){'0%'}elseif($x.Status -eq 'Running' -and -not $x.Measured){'~'+$val+'%'}else{[string]$val+'%'})
            $tm=$(if($x.Status -eq 'Waiting'){'~'+(Format-CaseDuration ($x.Weight*$sum.SpeedFactor))}elseif($x.Seconds -gt 0 -or $x.Status -eq 'Running'){Format-CaseDuration $x.Seconds}else{''})
            $note=$(if($x.Status -eq 'Running'){if($x.Note){$x.Note}elseif($x.Detail){$x.Detail}else{'Working (this stage cannot report its own progress; the bar is estimated from typical time)'}}else{$x.Detail})
            $key=$txt+'|'+$val+'|'+$pct+'|'+$tm+'|'+$note
            if($r.Last -ne $key){
                $r.Full=$note;$r.StatusText=$txt
                $r.Status.Text=$txt;$r.Status.ForeColor=$col;$r.Bar.Value=$val;$r.Pct.Text=$pct;$r.Time.Text=$tm;$r.Note.Text=$note;$r.Tip.SetToolTip($r.Note,$note);$r.Tip.SetToolTip($r.Name,$x.Step)
                $r.Name.Font=New-Object System.Drawing.Font 'Segoe UI',8.5,$(if($x.Status -eq 'Running'){[System.Drawing.FontStyle]::Bold}else{[System.Drawing.FontStyle]::Regular})
                Set-BarState $r.Bar $(if($x.Status -eq 'Failed'){2}elseif($x.Status -in @('Partial','Skipped','Unavailable')){3}else{1})
                $r.Last=$key
            }
            if($x.Status -eq 'Running'){$runName=$x.Step;$nowLbl.Text='Now: '+$x.Step+$(if($note){'  -  '+$note}else{''});try{$rowsPanel.ScrollControlIntoView($r.Name)}catch{}}
        }
        $ov=[int][Math]::Min(100,[Math]::Max(0,$sum.Overall));if($Final){$ov=100}
        $bar.Value=$ov
        $elapsed=((Get-Date)-$ui.Started).TotalSeconds
        $overallLbl.Text='Overall progress: '+$ov+'% complete  -  '+$sum.StagesDone+' of '+$sum.StageCount+' stages finished, '+($sum.StageCount-$sum.StagesDone)+' left'
        if($Final){$etaLbl.Text='Total time: '+(Format-CaseDuration $elapsed)+'.';$nowLbl.Text=''}
        else{$etaLbl.Text=$(if($sum.RunningIndex -ge 0){'Stage '+($sum.RunningIndex+1)+' of '+$sum.StageCount+'   |   '}else{''})+'Elapsed '+(Format-CaseDuration $elapsed)+'   |   About '+(Format-CaseDuration $sum.SecondsLeft)+' left (estimate; it gets more accurate as stages finish)'}
        if(-not $runName -and -not $Final){$nowLbl.Text='Between stages ...'}
    }
    $openRep.add_Click({try{Start-Process -FilePath $ui.Report}catch{}})
    $openDir.add_Click({try{Start-Process -FilePath $ui.Job.Folder}catch{}})
    $newCase.add_Click({Show-Step 0})

    function Show-Step([int]$N){
        for($i=0;$i -lt 5;$i++){$pages[$i].Visible=($i -eq $N);$stepLabels[$i].ForeColor=$(if($i -eq $N){[System.Drawing.Color]::White}elseif($i -lt $N){$Pal.Pale}else{[System.Drawing.ColorTranslator]::FromHtml('#7E97A8')})}
        if($N -lt 3){$ui.PreResult=$null};$ui.Step=$N;$back.Visible=($N -gt 0 -and $N -lt 4);$next.Visible=($N -lt 3);$run.Visible=($N -eq 3)
        if($N -eq 2){Update-Availability};if($N -eq 3){$ui.AutoAdded=@(Resolve-Dependencies);Update-Availability;Update-Summary}
    }
    $back.add_Click({if($ui.Step -gt 0){Show-Step ($ui.Step-1)}})
    $next.add_Click({
        if($ui.Step -eq 1 -and -not (Update-Range)){return}
        if($ui.Step -eq 0 -and $bankBox.Text.Trim() -and -not (Test-Path -LiteralPath $bankBox.Text.Trim())){[void][System.Windows.Forms.MessageBox]::Show($form,'The bank login log file was not found. Fix the path or clear the box.','Check the file','OK','Warning');return}
        if($ui.Step -eq 0 -and $stmBox.Text.Trim() -and -not (Test-Path -LiteralPath $stmBox.Text.Trim())){[void][System.Windows.Forms.MessageBox]::Show($form,'The statements file was not found. Fix the path, clear the box, or use "Open / edit statements" to create it.','Check the file','OK','Warning');return}
        Show-Step ($ui.Step+1)
    })
    $timer=New-Object System.Windows.Forms.Timer;$timer.Interval=800
    function Start-CaseRun {
        if($ui.Running){return}
        try{
            $w=Get-GuiWindow $sd.Value $ed.Value $st.Value $et.Value $whole.Checked
            [void](Resolve-Dependencies)
            $s=Get-Selection
            if(($items['Defender'].Checked -or $items['Yara'].Checked) -and -not (Test-Path -LiteralPath $scanBox.Text.Trim())){throw 'Choose an existing scan folder for the current scans, or untick them.'}
            $v5=[pscustomobject]@{Modules=@($s.Mods);Profiles=@($s.Users);StatementsPath=$stmBox.Text.Trim();FocusTimes=$focus.Text.Trim();ToolTimeoutMinutes=[int]$limit.Value;KeepPagefileCopy=$keepPf.Checked;MailTerms=$mailTerms.Text.Trim();MailTempCopy=$mailTemp.Checked}
            $case=[pscustomobject]@{CaseNumber=$caseBox.Text;Examiner=$examBox.Text;Notes=$notesBox.Text;RunAddons=$items['Addons'].Checked;DeepCollection=($items['Addons'].Checked -and $items['Deep'].Checked);CreatePackage=$items['Package'].Checked;BankSessionsPath=$bankBox.Text.Trim();V5=$v5;Preset=[string]$(if($ui.ContainsKey('Preset')){$ui.Preset}else{'Custom'})}
            $ui.Job=New-GuiJob $w $outBox.Text $items['Evtx'].Checked 10000 1500 $items['Defender'].Checked $items['Yara'].Checked $scanBox.Text.Trim() 15 $case
            $worker=Join-Path $here 'Run-Collection.ps1';$exe=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $info=New-Object System.Diagnostics.ProcessStartInfo;$info.FileName=$exe;$info.UseShellExecute=$false;$info.CreateNoWindow=$true
            $info.Arguments='-NoProfile -ExecutionPolicy Bypass -File '+(Quote-GuiArgument $worker)+' -RequestPath '+(Quote-GuiArgument $ui.Job.RequestPath)
            $proc=New-Object System.Diagnostics.Process;$proc.StartInfo=$info
            if(-not $proc.Start()){throw 'Windows could not start the collector.'}
            $ui.Process=$proc;$ui.Running=$true;$ui.Started=Get-Date;$ui.Report='';$ui.Opened=$false;$ui.LastLog='';$ui.LastProg=''
            Reset-ProgressView;$log.Text='Starting ...';$state.Text='Collecting evidence and running checks ...';$state.ForeColor=$Pal.Navy
            foreach($b in @($openRep,$newCase)){$b.Enabled=$false};$openDir.Enabled=$true
            if($ui.ContainsKey('PrePath') -and $ui.PrePath -and (Test-Path -LiteralPath $ui.PrePath)){try{Copy-Item -LiteralPath $ui.PrePath -Destination (Join-Path $ui.Job.Folder 'preflight.json') -Force}catch{}}
            Show-Step 4;$timer.Start()
        }catch{[void][System.Windows.Forms.MessageBox]::Show($form,$_.Exception.Message,'Please check the settings','OK','Warning')}
    }
    $run.add_Click({
        if($ui.Running){return}
        $sig=ConvertTo-Json -InputObject (Get-PreflightSelection) -Depth 4 -Compress
        if($ui.ContainsKey('PreResult') -and $ui.PreResult -and $ui.PreSig -eq $sig){Invoke-AfterPreflight}else{Start-Preflight 'run'}
    })
    $preBtn.add_Click({Start-Preflight 'show'})
    $fixBtn.add_Click({
        # 7.2: real antivirus blocks only (macOS metadata files are cleaned, never reported as blocked). The examiner
        # approves each exception; it is recorded (Reports\_exceptions and the case) and removed after the run.
        try{[void](Clear-TcMacMetadata $here)}catch{}
        $bad=@(@($ui.PreResult.Rows) | Where-Object {$_.Area -eq 'Forensic toolkit' -and $_.Result -ne 'PASS' -and [string]$_.Detail -notlike 'Unexpected file*' -and [string]$_.Check -notmatch '/\._'} | Select-Object -First 6 | ForEach-Object {'- '+$_.Check+': '+([string]$_.Detail).Substring(0,[Math]::Min(120,([string]$_.Detail).Length))})
        if(-not $bad.Count){[void][System.Windows.Forms.MessageBox]::Show($form,'Nothing is blocked by antivirus. Files left by copying the tool on a Mac were removed. The preflight check will run again.','Toolkit files','OK','Information');Start-Preflight 'show';return}
        $plan=@(Get-TcExceptionPlan);$st=Get-V55DefenderState;$other=@(Get-TcThirdPartyAv)
        $nl=[Environment]::NewLine
        $msg='These toolkit programs are being blocked or are missing:'+$nl+($bad -join $nl)+$nl+$nl+$st.Detail+'.'+$nl+$nl+'traceCORE can add these Microsoft Defender exclusions for you (this tool''s folders on the USB drive only):'+$nl+((@($plan | ForEach-Object {'  '+$_.Path})) -join $nl)+$nl+$nl+'Each change is recorded with the time and your Windows account in Reports\_exceptions and in the case''s chain of custody, and you can remove them after the run (you will be asked).'+$nl+$nl+'Yes = add them now    No = I will allow them myself    Cancel = do nothing'
        $a=[System.Windows.Forms.MessageBox]::Show($form,$msg,'Blocked toolkit files','YesNoCancel','Warning')
        if($a -eq 'Cancel'){return}
        try{
            $form.Cursor='WaitCursor'
            if($a -eq 'Yes'){
                if(-not $isAdmin){throw 'Administrator rights are needed. Close traceCORE, start it again and accept the administrator prompt.'}
                $added=@(Add-TcDefenderExceptions -Case $caseBox.Text -Reason ('Preflight: '+$bad.Count+' toolkit program(s) blocked'))
                $note='Microsoft Defender exclusions added and recorded: '+$added.Count+'.'+$nl+(Get-TcExceptionSummary)
                [void][System.Windows.Forms.MessageBox]::Show($form,$note,'Exceptions added','OK','Information')
            }else{
                try{Start-Process 'windowsdefender://threat'}catch{}
                [void][System.Windows.Forms.MessageBox]::Show($form,('In Windows Security > Protection history, open each item for a file in'+$nl+'    '+$bundleDir+$nl+'and choose Actions > Allow on device (or Restore). Click OK when finished.'),'Blocked toolkit files','OK','Information')
            }
            foreach($o in $other){
                $q=[System.Windows.Forms.MessageBox]::Show($form,($o+' is also installed and has no command traceCORE can use. In '+$o+', add these folders to its allow list (exclusions):'+$nl+((@($plan | ForEach-Object {'  '+$_.Path})) -join $nl)+$nl+$nl+'Click Yes once you have added them (it is recorded so you can remove them after the run), or No to skip.'),('Allow traceCORE in '+$o),'YesNo','Information')
                if($q -eq 'Yes'){foreach($pp in $plan){Add-TcManualException $o $pp.Path $caseBox.Text}}
            }
            $fix=Repair-V55ToolkitFiles $here $bundleDir
            $note='Put back from the toolkit ZIP: '+@($fix.Repaired).Count+$(if($fix.Zip){''}else{' (the spare copy tools\Windows-Forensic-Tools-Bundle.zip is missing)'})+'.'
            if(@($fix.NotRepaired).Count){$note+=$nl+$nl+'Not put back:'+$nl+((@($fix.NotRepaired | Select-Object -First 6)) -join $nl)}
            [void][System.Windows.Forms.MessageBox]::Show($form,($note+$nl+$nl+'The preflight check will now run again.'),'Blocked toolkit files','OK','Information')
            Start-Preflight 'show'
        }catch{[void][System.Windows.Forms.MessageBox]::Show($form,$_.Exception.Message,'Blocked toolkit files','OK','Error')}
        finally{$form.Cursor='Default'}
    })
    function Invoke-ExceptionCleanup {
        # After a run: offer to remove every exception traceCORE recorded (Defender ones automatically, others by hand).
        $act=@(Get-TcActiveExceptions);if(-not $act.Count){return}
        $nl=[Environment]::NewLine
        $a=[System.Windows.Forms.MessageBox]::Show($form,('The incident trace has finished. These antivirus exceptions were added for it:'+$nl+((@($act | ForEach-Object {'  '+$_.Product+': '+$_.Item})) -join $nl)+$nl+$nl+'Remove them now? (Recommended. The removal is recorded too.)'),'Remove antivirus exceptions','YesNo','Question')
        if($a -ne 'Yes'){return}
        $r=Remove-TcExceptions -Case $caseBox.Text
        if(@($r.ManualToRemove).Count){
            $q=[System.Windows.Forms.MessageBox]::Show($form,('Remove these by hand in the product, then click Yes to record it:'+$nl+((@($r.ManualToRemove | ForEach-Object {'  '+$_.Product+': '+$_.Item})) -join $nl)),'Remove antivirus exceptions','YesNo','Information')
            if($q -eq 'Yes'){$r=Remove-TcExceptions -ManualConfirmed -Case $caseBox.Text}
        }
        [void][System.Windows.Forms.MessageBox]::Show($form,('Removed: '+@($r.Removed).Count+'. Still in place: '+@($r.StillActive).Count+'.'+$nl+'Recorded in Reports\_exceptions\exceptions-log.csv.'),'Remove antivirus exceptions','OK','Information')
    }
    $timer.add_Tick({
        try{
            if($ui.ContainsKey('Pre') -and $ui.Pre){
                $pp=$ui.Pre.Result+'.progress'
                if(Test-Path -LiteralPath $pp){try{$pg=Get-Content -LiteralPath $pp -Raw | ConvertFrom-Json;$preLbl.Text='Preflight running: '+$pg.Percent+'%  -  '+$pg.Note+'   ('+[int]((Get-Date)-$ui.Pre.Started).TotalSeconds+' s)'}catch{}}
                if($ui.Pre.Proc.HasExited){Complete-Preflight}
                return
            }
            if($ui.Setup){
                if($ui.Setup.HasExited){$code=$ui.Setup.ExitCode;$ui.Setup.Dispose();$ui.Setup=$null;Update-Availability;if(Test-Kit){$kitNote.Text='Forensic toolkit unpacked. Use "Test toolkit" once on this computer if you want a startup check.';$kitNote.ForeColor=$Pal.Teal}else{$kitNote.Text='Unpacking failed (exit '+$code+'). Check free space, then try again.';$kitNote.ForeColor=$Pal.Red}}
                if(-not $ui.Running){return}
            }
            if(-not $ui.Running -or $null -eq $ui.Process){return}
            Update-ProgressView $false
            if(Test-Path -LiteralPath $ui.Job.LogPath){$text=(Get-Content -LiteralPath $ui.Job.LogPath -Tail 40 -ErrorAction SilentlyContinue) -join "`r`n";if($text -ne $ui.LastLog){$ui.LastLog=$text;$log.Text=$text;$log.SelectionStart=$log.TextLength;$log.ScrollToCaret()}}
            $state.Text='Incident trace running. You can leave this window open; closing it does not stop the run.'
            if($ui.Process.HasExited){
                $timer.Stop();$ui.Running=$false
                $result=Read-GuiResult $ui.Job.ResultPath
                try{Update-ProgressView ($null -ne $result -and $result.Status -eq 'Complete')}catch{}
                if($null -ne $result -and $result.Status -eq 'Complete' -and (Test-Path -LiteralPath $result.ReportPath)){
                    $ui.Report=[string]$result.ReportPath;$openRep.Enabled=$true
                    $state.Text='Finished. The report and the compressed evidence are in the case folder.';$state.ForeColor=$Pal.Teal
                    if($openWhenDone.Checked -and -not $ui.Opened){try{Start-Process -FilePath $ui.Report;$ui.Opened=$true}catch{}}
                }else{
                    $state.Text='The run could not finish. Partial evidence is kept in the case folder.';$state.ForeColor=$Pal.Red
                    $msg=$(if($null -ne $result){[string]$result.Error}else{'No result file.'});$log.Text=$msg+"`r`n`r`n"+$log.Text
                }
                $newCase.Enabled=$true;$ui.Process.Dispose();$ui.Process=$null
                try{Invoke-ExceptionCleanup}catch{}
            }
        }catch{$state.Text='Progress display paused: '+$_.Exception.Message}
    })
    $form.add_FormClosing({param($s,$e)
        if($ui.Running){$a=[System.Windows.Forms.MessageBox]::Show($form,'The incident trace is still running and will continue in the background. Evidence is being saved in:'+"`r`n"+$ui.Job.Folder+"`r`n`r`nClose this window?",'Still running','YesNo','Question');if($a -ne 'Yes'){$e.Cancel=$true}}
    })
    Set-Preset 'Bank';[void](Update-Range);Show-Step 0
    $timer.Start()
    [void]$form.ShowDialog()
    $timer.Stop();$timer.Dispose();$form.Dispose()
} catch {
    try {[void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message,'traceCORE 7.2 - startup error','OK','Error')} catch {Write-Error $_ -ErrorAction Continue}
    exit 1
}
