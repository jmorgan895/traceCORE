#requires -Version 5.1
# traceCORE - case timeline window: the case, its sources and collections, known numbers and IPs,
# and the Review tab where the examiner checks every drafted row. Nothing is installed; everything is kept in
# the case folder on this drive.
[CmdletBinding()]
param([string]$CasePath='')
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
$here=[IO.Path]::GetDirectoryName($PSCommandPath)
. (Join-Path $here 'V72-Diag.ps1');$null=Start-RarLog 'CaseTimeline';Register-RarWindowErrors
try{
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()
    . (Join-Path $here 'V7-Evidence.ps1')
    . (Join-Path $here 'V72-Case.ps1')
    . (Join-Path $here 'V72-Pack.ps1')
    . (Join-Path $here 'V72-Draft.ps1')
    . (Join-Path $here 'V72-Review.ps1')
    . (Join-Path $here 'Pdf-Writer.ps1')
    . (Join-Path $here 'V72-Publish.ps1')

    $navy=[System.Drawing.ColorTranslator]::FromHtml('#142D40');$teal=[System.Drawing.ColorTranslator]::FromHtml('#006F73');$muted=[System.Drawing.ColorTranslator]::FromHtml('#536779')
    $hot=[System.Drawing.ColorTranslator]::FromHtml('#FBEFE0');$grey=[System.Drawing.ColorTranslator]::FromHtml('#9AA5AE');$soft=[System.Drawing.ColorTranslator]::FromHtml('#F4F7F9')
    $font=New-Object System.Drawing.Font 'Segoe UI',9;$bold=New-Object System.Drawing.Font 'Segoe UI',9,([System.Drawing.FontStyle]::Bold)
    $script:case=$null;$script:rows=@();$script:records=$null;$script:current=$null;$script:loading=$false

    function New-Label([string]$Text,[int]$X,[int]$Y,[int]$W=140,[int]$H=20){$l=New-Object System.Windows.Forms.Label;$l.Text=$Text;$l.Location=New-Object System.Drawing.Point $X,$Y;$l.Size=New-Object System.Drawing.Size $W,$H;$l.ForeColor=$muted;$l}
    function New-Box([int]$X,[int]$Y,[int]$W,[int]$H=24,[bool]$Multi=$false,[bool]$ReadOnly=$false){$b=New-Object System.Windows.Forms.TextBox;$b.Location=New-Object System.Drawing.Point $X,$Y;$b.Size=New-Object System.Drawing.Size $W,$H;$b.Multiline=$Multi;$b.ReadOnly=$ReadOnly;if($Multi){$b.ScrollBars='Vertical'};if($ReadOnly){$b.BackColor=$soft};$b}
    function New-Button([string]$Text,[int]$X,[int]$Y,[int]$W=150){$b=New-Object System.Windows.Forms.Button;$b.Text=$Text;$b.Location=New-Object System.Drawing.Point $X,$Y;$b.Size=New-Object System.Drawing.Size $W,30;$b.FlatStyle='Flat';$b.FlatAppearance.BorderColor=$teal;$b.BackColor=[System.Drawing.Color]::White;$b}
    function New-Grid([int]$X,[int]$Y,[int]$W,[int]$H){$g=New-Object System.Windows.Forms.DataGridView;$g.Location=New-Object System.Drawing.Point $X,$Y;$g.Size=New-Object System.Drawing.Size $W,$H;$g.BackgroundColor=[System.Drawing.Color]::White;$g.BorderStyle='FixedSingle';$g.RowHeadersVisible=$false;$g.AllowUserToResizeRows=$false;$g.ColumnHeadersHeightSizeMode='AutoSize';$g.EnableHeadersVisualStyles=$false;$g.ColumnHeadersDefaultCellStyle.BackColor=$soft;$g.ColumnHeadersDefaultCellStyle.Font=$bold;$g.DefaultCellStyle.Font=$font;$g}
    function Add-Col($Grid,[string]$Name,[string]$Header,[int]$Width,[bool]$ReadOnly=$true){$c=New-Object System.Windows.Forms.DataGridViewTextBoxColumn;$c.Name=$Name;$c.HeaderText=$Header;$c.Width=$Width;$c.ReadOnly=$ReadOnly;[void]$Grid.Columns.Add($c);$c}
    function Show-Error([string]$Text){[void][System.Windows.Forms.MessageBox]::Show($Text,'Case timeline','OK','Warning')}
    function Get-CasesRoot {Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) 'Cases'}

    $form=New-Object System.Windows.Forms.Form;$form.Text='traceCORE 7.2 - Case timeline';$form.Font=New-Object System.Drawing.Font 'Segoe UI',9.5;$form.BackColor=[System.Drawing.Color]::White
    $form.AutoScaleMode='Dpi';$form.StartPosition='CenterScreen';$form.ClientSize=New-Object System.Drawing.Size 1280,800;$form.MinimumSize=New-Object System.Drawing.Size 1100,700
    $hdr=New-Object System.Windows.Forms.Panel;$hdr.Dock='Top';$hdr.Height=56;$hdr.BackColor=$navy
    $title=New-Object System.Windows.Forms.Label;$title.Text='Case timeline';$title.Font=New-Object System.Drawing.Font 'Segoe UI',14,([System.Drawing.FontStyle]::Bold);$title.ForeColor=[System.Drawing.Color]::White;$title.Location=New-Object System.Drawing.Point 20,6;$title.Size=New-Object System.Drawing.Size 900,28;$hdr.Controls.Add($title)
    $sub=New-Object System.Windows.Forms.Label;$sub.Text='Open or create a case, add its evidence, then review every drafted row before publishing.';$sub.ForeColor=[System.Drawing.ColorTranslator]::FromHtml('#CFE0EA');$sub.Location=New-Object System.Drawing.Point 22,34;$sub.Size=New-Object System.Drawing.Size 1100,18;$hdr.Controls.Add($sub)
    $status=New-Object System.Windows.Forms.StatusStrip;$stText=New-Object System.Windows.Forms.ToolStripStatusLabel;$stText.Text='No case open';[void]$status.Items.Add($stText)
    $tabs=New-Object System.Windows.Forms.TabControl;$tabs.Dock='Fill';$tabs.Padding=New-Object System.Drawing.Point 14,6
    $tCase=New-Object System.Windows.Forms.TabPage '1  Case and evidence';$tLab=New-Object System.Windows.Forms.TabPage '2  Known numbers and IPs';$tRev=New-Object System.Windows.Forms.TabPage '3  Review the timeline';$tPub=New-Object System.Windows.Forms.TabPage '4  Publish'
    foreach($t in @($tCase,$tLab,$tRev,$tPub)){$t.BackColor=[System.Drawing.Color]::White;$tabs.TabPages.Add($t)}
    $form.Controls.Add($tabs);$form.Controls.Add($hdr);$form.Controls.Add($status)

    # ================= 1 Case and evidence =================
    $tCase.Controls.Add((New-Label 'Case' 16 16 60))
    $caseList=New-Object System.Windows.Forms.ComboBox;$caseList.DropDownStyle='DropDownList';$caseList.Location=New-Object System.Drawing.Point 80,12;$caseList.Size=New-Object System.Drawing.Size 360,24;$tCase.Controls.Add($caseList)
    $bNew=New-Button 'New case...' 450 10 120;$tCase.Controls.Add($bNew)
    $bFolder=New-Button 'Open case folder' 580 10 140;$tCase.Controls.Add($bFolder)
    $fields=[ordered]@{Matter='Matter title (timeline heading)';Organization='Organization';Accounts='User accounts (comma separated)';Computers='Computers';People='People';TimeZone='Case time zone';Status='Status';StillToObtain='Still to obtain (one per line)'}
    $boxes=@{};$y=52
    foreach($k in $fields.Keys){
        $tCase.Controls.Add((New-Label $fields[$k] 16 ($y+3) 200))
        if($k -eq 'TimeZone'){$b=New-Object System.Windows.Forms.ComboBox;$b.DropDownStyle='DropDownList';$b.Location=New-Object System.Drawing.Point 220,$y;$b.Size=New-Object System.Drawing.Size 360,24;foreach($z in [TimeZoneInfo]::GetSystemTimeZones()){[void]$b.Items.Add($z.Id)}}
        elseif($k -eq 'Status'){$b=New-Object System.Windows.Forms.ComboBox;$b.DropDownStyle='DropDown';$b.Location=New-Object System.Drawing.Point 220,$y;$b.Size=New-Object System.Drawing.Size 360,24;foreach($v in 'Draft for internal review','Final for internal review','Final'){[void]$b.Items.Add($v)}}
        elseif($k -eq 'StillToObtain'){$b=New-Box 220 $y 360 70 $true}
        else{$b=New-Box 220 $y 360}
        $boxes[$k]=$b;$tCase.Controls.Add($b);$y+=$(if($k -eq 'StillToObtain'){78}else{32})
    }
    $dates=@{};$labels=[ordered]@{PeriodStart='Collection period from';PeriodEnd='to';MainStart='Main period (timeline days) from';MainEnd='to '}
    $dy=$y
    foreach($k in $labels.Keys){
        $isEnd=$k -like '*End';$x=if($isEnd){420}else{220}
        if(-not $isEnd){$tCase.Controls.Add((New-Label $labels[$k] 16 ($dy+3) 200))}else{$tCase.Controls.Add((New-Label 'to' 392 ($dy+3) 24))}
        $d=New-Object System.Windows.Forms.DateTimePicker;$d.Format='Short';$d.Location=New-Object System.Drawing.Point $x,$dy;$d.Size=New-Object System.Drawing.Size 160,24;$dates[$k]=$d;$tCase.Controls.Add($d)
        if($isEnd){$dy+=32}
    }
    $bSave=New-Button 'Save case settings' 220 ($dy+6) 180;$tCase.Controls.Add($bSave)
    $note=New-Label 'Collection on each computer always covers the whole collection period. The timeline shows the main period day by day, with one summary row per source before it.' 16 ($dy+44) 570 48;$tCase.Controls.Add($note)

    $tCase.Controls.Add((New-Label 'Evidence in this case' 620 52 300))
    $srcGrid=New-Grid 620 74 630 250;$srcGrid.Anchor='Top,Left,Right';$srcGrid.ReadOnly=$true;$srcGrid.SelectionMode='FullRowSelect';$srcGrid.MultiSelect=$false
    foreach($c in @(@('Code','Code',70),@('Type','Type',80),@('Zone','Times in file',110),@('Description','Description',210),@('Records','Records',60),@('NeedsChecking','To check',64),@('Person','Person',100),@('Written','Written',150),@('SHA256','SHA-256 (start)',110))){[void](Add-Col $srcGrid $c[0] $c[1] $c[2])}
    $tCase.Controls.Add($srcGrid)
    $bAdd=New-Button 'Add a file...' 620 332 120;$bRe=New-Button 'Re-import selected' 746 332 140;$bOpenSrc=New-Button 'Open selected file' 892 332 140;$bZone=New-Button 'Set time zone...' 1038 332 130
    foreach($b in @($bAdd,$bRe,$bOpenSrc,$bZone)){$tCase.Controls.Add($b)}
    $tCase.Controls.Add((New-Label 'Collections from computers (this tool''s incident trace runs)' 620 376 400))
    $colGrid=New-Grid 620 398 630 170;$colGrid.Anchor='Top,Left,Right';$colGrid.ReadOnly=$true;$colGrid.SelectionMode='FullRowSelect'
    foreach($c in @(@('Computer','Computer',130),@('Run','Run',170),@('Records','Records',70),@('Added','Added',140),@('Origin','From folder',300))){[void](Add-Col $colGrid $c[0] $c[1] $c[2])}
    $tCase.Controls.Add($colGrid)
    $bAddRun=New-Button 'Add a collection run...' 620 576 180;$tCase.Controls.Add($bAddRun)
    $bDraft=New-Button 'Compare and draft the timeline' 808 576 230;$bDraft.BackColor=$teal;$bDraft.ForeColor=[System.Drawing.Color]::White;$tCase.Controls.Add($bDraft)
    $draftInfo=New-Label '' 620 614 630 60;$tCase.Controls.Add($draftInfo)

    # ================= 2 Known numbers and IPs =================
    $tLab.Controls.Add((New-Label 'Every IP address, phone number or account you know. Trust decides the highlight; the definition is printed in "How to read this timeline".' 16 14 1100 20))
    $labGrid=New-Grid 16 40 1230 600;$labGrid.Anchor='Top,Left,Right,Bottom';$labGrid.AllowUserToAddRows=$true;$labGrid.AllowUserToDeleteRows=$true
    foreach($n in $script:RcLabelColumns){
        if($n -in 'Type','Trust'){$c=New-Object System.Windows.Forms.DataGridViewComboBoxColumn;$c.Name=$n;$c.HeaderText=$n;$c.FlatStyle='Flat';$c.Width=110;foreach($v in $(if($n -eq 'Type'){@('IP','Phone','Email','Other')}else{@('Trusted','Ours','Attacker','Suspicious','Unknown')})){[void]$c.Items.Add($v)};[void]$labGrid.Columns.Add($c)}
        else{[void](Add-Col $labGrid $n $n $(switch($n){'Value'{150}'Label'{230}'Definition'{430}default{180}}) $false)}
    }
    $tLab.Controls.Add($labGrid)
    $bLabSave=New-Button 'Save known numbers and IPs' 16 650 230;$bLabSave.Anchor='Bottom,Left';$tLab.Controls.Add($bLabSave)
    $labInfo=New-Label 'Saving re-runs the comparison so highlights and wording follow the new labels.' 256 656 700;$labInfo.Anchor='Bottom,Left';$tLab.Controls.Add($labInfo)

    # ================= 3 Review =================
    $split=New-Object System.Windows.Forms.SplitContainer;$split.Dock='Fill';$split.SplitterDistance=700;$split.FixedPanel='None';$tRev.Controls.Add($split)
    $left=$split.Panel1;$right=$split.Panel2;$right.AutoScroll=$true
    $filter=New-Object System.Windows.Forms.ComboBox;$filter.DropDownStyle='DropDownList';$filter.Location=New-Object System.Drawing.Point 8,8;$filter.Size=New-Object System.Drawing.Size 210,24
    foreach($v in 'All rows','Needs review','Highlighted','Changed since last run','Edited by examiner','Left out','Account notes'){[void]$filter.Items.Add($v)};$filter.SelectedIndex=0;$left.Controls.Add($filter)
    $dayList=New-Object System.Windows.Forms.ComboBox;$dayList.DropDownStyle='DropDownList';$dayList.Location=New-Object System.Drawing.Point 226,8;$dayList.Size=New-Object System.Drawing.Size 170,24;$left.Controls.Add($dayList)
    $search=New-Box 404 8 200;$search.Anchor='Top,Left';$left.Controls.Add($search)
    $revSum=New-Label '' 8 36 680 20;$left.Controls.Add($revSum)
    $rowGrid=New-Grid 8 58 684 640;$rowGrid.Anchor='Top,Left,Right,Bottom';$rowGrid.ReadOnly=$true;$rowGrid.SelectionMode='FullRowSelect';$rowGrid.MultiSelect=$false;$rowGrid.AutoSizeRowsMode='None';$rowGrid.RowTemplate.Height=40;$rowGrid.DefaultCellStyle.WrapMode='True'
    foreach($c in @(@('Order','#',38),@('Time','Time',110),@('Record','Record',110),@('Shows','What the record shows',300),@('State','Review',96),@('RowId','RowId',0))){$cc=Add-Col $rowGrid $c[0] $c[1] $c[2];if($c[0] -eq 'RowId'){$cc.Visible=$false}}
    $left.Controls.Add($rowGrid)

    $rp=8;$W=540
    $rSec=New-Label '' 8 $rp $W 20;$rSec.Font=$bold;$rSec.ForeColor=$navy;$right.Controls.Add($rSec);$rp+=24
    $right.Controls.Add((New-Label 'Tool''s draft' 8 $rp 200));$rp+=20
    $rDraft=New-Box 8 $rp $W 70 $true $true;$right.Controls.Add($rDraft);$rp+=76
    $rPrevLbl=New-Label 'Previous draft (before the last import)' 8 $rp 300;$right.Controls.Add($rPrevLbl);$rp+=20
    $rPrev=New-Box 8 $rp $W 44 $true $true;$right.Controls.Add($rPrev);$rp+=50
    $right.Controls.Add((New-Label 'Your wording (leave empty to use the draft)' 8 $rp 320));$rp+=20
    $rEdit=New-Box 8 $rp $W 70 $true;$right.Controls.Add($rEdit);$rp+=76
    $right.Controls.Add((New-Label 'Record column' 8 ($rp+3) 100));$rRec=New-Box 110 $rp 160;$right.Controls.Add($rRec)
    $right.Controls.Add((New-Label 'Address / number' 280 ($rp+3) 110));$rAddr=New-Box 390 $rp 158;$right.Controls.Add($rAddr);$rp+=32
    $rKeep=New-Object System.Windows.Forms.RadioButton;$rKeep.Text='Keep in the timeline';$rKeep.Location=New-Object System.Drawing.Point 8,$rp;$rKeep.Size=New-Object System.Drawing.Size 170,22;$right.Controls.Add($rKeep)
    $rOut=New-Object System.Windows.Forms.RadioButton;$rOut.Text='Leave out (stays in the case)';$rOut.Location=New-Object System.Drawing.Point 180,$rp;$rOut.Size=New-Object System.Drawing.Size 220,22;$right.Controls.Add($rOut);$rp+=28
    $right.Controls.Add((New-Label 'Account notes' 8 $rp 200));$rp+=20
    $rNotes=New-Box 8 $rp $W 64 $true $true;$right.Controls.Add($rNotes);$rp+=70
    $right.Controls.Add((New-Label 'Examiner note (not printed)' 8 $rp 220));$rp+=20
    $rNote=New-Box 8 $rp $W 40 $true;$right.Controls.Add($rNote);$rp+=46
    $bRowSave=New-Button 'Save row' 8 $rp 110;$bRowSave.BackColor=$teal;$bRowSave.ForeColor=[System.Drawing.Color]::White
    $bUseDraft=New-Button 'Use the draft' 124 $rp 110;$bApprove=New-Button 'Approve the proposed link' 240 $rp 190;$bNext=New-Button 'Next to review' 436 $rp 112
    foreach($b in @($bRowSave,$bUseDraft,$bApprove,$bNext)){$right.Controls.Add($b)};$rp+=38
    $right.Controls.Add((New-Label 'Records behind this row' 8 $rp 240));$rp+=20
    $recGrid=New-Grid 8 $rp $W 140;$recGrid.ReadOnly=$true;$recGrid.SelectionMode='FullRowSelect';$recGrid.MultiSelect=$false
    foreach($c in @(@('Start','Time',120),@('SourceCode','Source',90),@('Kind','Kind',80),@('Action','Says',150),@('Address','Address',100),@('SourceRef','Where in the original',160),@('RecordId','RecordId',0))){$cc=Add-Col $recGrid $c[0] $c[1] $c[2];if($c[0] -eq 'RecordId'){$cc.Visible=$false}}
    $right.Controls.Add($recGrid);$rp+=146
    $bOpenOrig=New-Button 'Open the original file' 8 $rp 170;$right.Controls.Add($bOpenOrig);$rp+=36
    $pic=New-Object System.Windows.Forms.PictureBox;$pic.Location=New-Object System.Drawing.Point 8,$rp;$pic.Size=New-Object System.Drawing.Size $W,220;$pic.SizeMode='Zoom';$pic.BorderStyle='FixedSingle';$right.Controls.Add($pic)

    # ================= 4 Publish =================
    $pubInfo=New-Label '' 16 14 1200 60;$pubInfo.ForeColor=$navy;$tPub.Controls.Add($pubInfo)
    $bPub=New-Button 'Publish a new version' 16 80 200;$bPub.BackColor=$teal;$bPub.ForeColor=[System.Drawing.Color]::White
    $bPubDraft=New-Button 'Publish as a draft' 224 80 170;$bFinal=New-Button 'Finalize (publish as Final)' 402 80 220
    foreach($b in @($bPub,$bPubDraft,$bFinal)){$tPub.Controls.Add($b)}
    $tPub.Controls.Add((New-Label 'Show times in' 640 86 100))
    $pubZone=New-Object System.Windows.Forms.ComboBox;$pubZone.DropDownStyle='DropDownList';$pubZone.Location=New-Object System.Drawing.Point 744,82;$pubZone.Size=New-Object System.Drawing.Size 260,24
    foreach($z in 'Case zone','Eastern','Central','Mountain','Arizona','Pacific','Alaska','Hawaii','UTC',('This computer ('+[TimeZoneInfo]::Local.Id+')')){[void]$pubZone.Items.Add($z)};$pubZone.SelectedIndex=0;$tPub.Controls.Add($pubZone)
    $tPub.Controls.Add((New-Label 'Only the printed times change. The evidence, your reviews, edits and row numbers stay as they are.' 1012 80 240 40))
    $tPub.Controls.Add((New-Label 'Every version is kept: PDF in the style of the final timeline, HTML, the rows as published, and an evidence index with SHA-256 for every file. Row numbers (T01...) never change once published; rows added later get letters (T63a).' 16 120 1200 40))
    $verGrid=New-Grid 16 166 1230 420;$verGrid.Anchor='Top,Left,Right,Bottom';$verGrid.ReadOnly=$true;$verGrid.SelectionMode='FullRowSelect';$verGrid.MultiSelect=$false
    foreach($c in @(@('Version','Version',70),@('Status','Status',180),@('Zone','Times in',90),@('Published','Published',150),@('By','By',200),@('Rows','Rows',60),@('Pdf','PDF',300),@('Folder','Folder',0))){$cc=Add-Col $verGrid $c[0] $c[1] $c[2];if($c[0] -eq 'Folder'){$cc.Visible=$false}}
    $tPub.Controls.Add($verGrid)
    $bOpenPdf=New-Button 'Open the PDF' 16 596 150;$bOpenPdf.Anchor='Bottom,Left';$bOpenVer=New-Button 'Open the version folder' 174 596 200;$bOpenVer.Anchor='Bottom,Left'
    $tPub.Controls.Add($bOpenPdf);$tPub.Controls.Add($bOpenVer)

    # ================= behaviour =================
    function Show-Publish {
        $c=$script:case;$verGrid.Rows.Clear();if(-not $c){return}
        $s=Get-RcReviewSummary $c
        $pubInfo.Text=('Status: '+[string]$c.Status+'.  '+$s.Kept+' rows will be printed ('+$s.Highlighted+' highlighted, '+$s.Edited+' edited by you, '+$s.Out+' left out).  '+$(if($s.NeedsReview){[string]$s.NeedsReview+' rows still need review: publishing is blocked until they are reviewed, or choose "Publish as a draft" (marked DRAFT).'}else{'Every row has been reviewed.'}))
        $bPub.Enabled=($s.NeedsReview -eq 0);$bFinal.Enabled=($s.NeedsReview -eq 0)
        $pr=Join-Path $c.Path 'published'
        foreach($d in @(Get-ChildItem -LiteralPath $pr -Directory -ErrorAction SilentlyContinue | Sort-Object {[int](($_.Name -replace '^v(\d+)_.*$','$1'))} -Descending)){
            $j=Join-Path $d.FullName 'publish.json';if(-not (Test-Path -LiteralPath $j)){continue};$x=Read-RcJson $j
            [void]$verGrid.Rows.Add(('v'+$x.Version),[string]$x.Status,[string](Get-RcProp $x 'Zone' (Get-RcTzWord $c)),[string]$x.Published,[string]$x.PublishedBy,[string]$x.Rows,[string]$x.Pdf,$d.FullName)
        }
    }
    function Invoke-Publish([string]$Mode){
        $c=$script:case;if(-not $c){return}
        if($Mode -eq 'Final'){$a=[System.Windows.Forms.MessageBox]::Show('Publish this timeline as Final? Your Windows user name is recorded with the version. Earlier versions are kept.','Finalize','YesNo','Question');if($a -ne 'Yes'){return}}
        $form.Cursor='WaitCursor'
        try{
            Save-CaseSettings;$script:case=Get-RcCase $c.Path;$c=$script:case
            $zsel=[string]$pubZone.SelectedItem;$zarg=if($zsel -eq 'Case zone'){''}elseif($zsel -like 'This computer*'){'This computer'}else{$zsel}
            $pubArgs=@{Root=$here;Zone=$zarg};if($Mode -eq 'Draft'){$pubArgs['AsDraft']=$true};if($Mode -eq 'Final'){$pubArgs['Final']=$true}
            $r=$null
            try{$r=Publish-RcTimeline $c @pubArgs}
            catch{
                $msg=[string]$_.Exception.Message
                if($msg -notlike 'ZONECHECK:*'){throw}
                $parts=($msg -replace '^ZONECHECK:\s*','') -split ': ',2
                $list=(@($parts[1] -split ' \|\| ' | Select-Object -First 12) -join [Environment]::NewLine)
                $a=[System.Windows.Forms.MessageBox]::Show(($parts[0]+[Environment]::NewLine+[Environment]::NewLine+$list+[Environment]::NewLine+[Environment]::NewLine+'Are the converted times in your wording right? Yes records that you checked them for this zone and publishes. No: change the wording on the Review tab first.'),'Check converted times','YesNo','Question')
                if($a -ne 'Yes'){return}
                $pubArgs['ZoneChecked']=$true;$r=Publish-RcTimeline $c @pubArgs
            }
            Write-RarLog 'Info' 'Publish' ('v'+$r.Version+' '+$Mode+' times '+$(if($zarg){$zarg}else{'case zone'}))
            $stText.Text=('Published v'+$r.Version+': '+$r.Rows+' rows ('+$r.How+').');Show-Case;Show-Publish
            if($r.Pdf){try{Start-Process -FilePath $r.Pdf}catch{}}
        }catch{Write-RarError $_ 'Publish';Show-Error ('Not published: '+$_.Exception.Message)}
        finally{$form.Cursor='Default'}
    }
    function Update-CaseList([string]$Select=''){
        $caseList.Items.Clear();$root=Get-CasesRoot
        if(Test-Path -LiteralPath $root){foreach($d in @(Get-ChildItem -LiteralPath $root -Directory | Where-Object {Test-Path -LiteralPath (Join-Path $_.FullName 'case.json')} | Sort-Object Name)){[void]$caseList.Items.Add($d.Name)}}
        if($Select -and $caseList.Items.Contains($Select)){$caseList.SelectedItem=$Select}
    }
    function Set-Date($Picker,[string]$Value){if($Value){try{$Picker.Value=[datetime]::ParseExact($Value,'yyyy-MM-dd',$null)}catch{}}}
    function Show-Case {
        $c=$script:case;if(-not $c){return}
        $script:loading=$true
        $title.Text=[string]$c.Matter;$stText.Text=('Case folder: '+$c.Path)
        $boxes.Matter.Text=[string]$c.Matter;$boxes.Organization.Text=[string]$c.Organization
        $boxes.Accounts.Text=(@($c.Subject.Accounts) -join ', ');$boxes.Computers.Text=(@($c.Subject.Computers) -join ', ');$boxes.People.Text=(@($c.Subject.People) -join ', ')
        $boxes.TimeZone.SelectedItem=[string]$c.TimeZone;$boxes.Status.Text=[string]$c.Status;$boxes.StillToObtain.Text=(@($c.StillToObtain) -join [Environment]::NewLine)
        Set-Date $dates.PeriodStart ([string](Get-RcProp $c 'PeriodStart' ''));Set-Date $dates.PeriodEnd ([string](Get-RcProp $c 'PeriodEnd' ''))
        Set-Date $dates.MainStart ([string](Get-RcProp $c 'MainStart' (Get-RcProp $c 'PeriodStart' '')));Set-Date $dates.MainEnd ([string](Get-RcProp $c 'MainEnd' (Get-RcProp $c 'PeriodEnd' '')))
        $srcGrid.Rows.Clear()
        foreach($s in (Get-RcSources $c)){$zn=[string](Get-RcProp $s 'Zone' '');$zt=if($null -eq (Resolve-RcZone $c $zn)){'NOT SET - held'}elseif($zn -match '^(?i)(case|local)?$'){'Case zone'}else{$zn};$gi=$srcGrid.Rows.Add([string]$s.Code,[string]$s.Type,$zt,[string]$s.Description,[string]$s.Records,[string]$s.NeedsChecking,[string]$s.Person,[string]$s.Written,([string]$s.SHA256).Substring(0,[Math]::Min(12,([string]$s.SHA256).Length)));if($zt -like 'NOT SET*'){$srcGrid.Rows[$gi].DefaultCellStyle.ForeColor=[System.Drawing.Color]::FromArgb(161,27,18)}}
        $colGrid.Rows.Clear()
        foreach($d in @(Get-ChildItem -LiteralPath (Join-Path $c.Path 'collected') -Directory -ErrorAction SilentlyContinue)){$j=Join-Path $d.FullName 'collection.json';if(Test-Path -LiteralPath $j){$x=Read-RcJson $j;[void]$colGrid.Rows.Add([string]$x.Computer,[string]$x.Run,[string]$x.Records,[string]$x.Added,[string]$x.Origin)}}
        $labGrid.Rows.Clear()
        foreach($l in (Get-RcLabels $c)){$i=$labGrid.Rows.Add();foreach($n in $script:RcLabelColumns){$v=[string]$l.$n;$col=$labGrid.Columns[$n];if($col -is [System.Windows.Forms.DataGridViewComboBoxColumn] -and $v -and -not $col.Items.Contains($v)){[void]$col.Items.Add($v)};$labGrid.Rows[$i].Cells[$n].Value=$v}}
        $script:loading=$false
        Show-Rows;Show-Publish
    }
    function Open-Case([string]$Path){
        try{$script:case=Get-RcCase $Path;$script:records=$null;Show-Case}catch{Show-Error ('This case could not be opened: '+$_.Exception.Message)}
    }
    function Save-CaseSettings {
        $c=$script:case;if(-not $c){return}
        $split2={param([string]$T) @($T -split '\s*,\s*' | Where-Object {$_})}
        $c.Matter=$boxes.Matter.Text.Trim();$c.Organization=$boxes.Organization.Text.Trim();$c.Status=$boxes.Status.Text.Trim()
        $c.Subject=[pscustomobject]@{Accounts=@(& $split2 $boxes.Accounts.Text);Computers=@(& $split2 $boxes.Computers.Text);People=@(& $split2 $boxes.People.Text)}
        if($boxes.TimeZone.SelectedItem){$c.TimeZone=[string]$boxes.TimeZone.SelectedItem}
        $c.StillToObtain=@($boxes.StillToObtain.Text -split "`r?`n" | ForEach-Object {$_.Trim()} | Where-Object {$_})
        foreach($k in 'PeriodStart','PeriodEnd','MainStart','MainEnd'){$c | Add-Member -NotePropertyName $k -NotePropertyValue $dates[$k].Value.ToString('yyyy-MM-dd') -Force}
        if($dates.MainStart.Value -gt $dates.MainEnd.Value){Show-Error 'The main period ends before it starts.';return}
        Save-RcCase $c;Add-RcLog $c.Path 'case' 'Case settings saved';$stText.Text='Case settings saved.'
    }
    function Invoke-Draft {
        $c=$script:case;if(-not $c){return}
        $form.Cursor='WaitCursor'
        try{
            $counts=@(Invoke-RarStep 'Merge records' {Update-RcRecords $c});$r=@(Invoke-RarStep 'Compare and draft' {Invoke-RcDraft $c});$script:records=$null
            $s=Get-RcReviewSummary $c
            $draftInfo.Text=('Compared '+(@($counts | ForEach-Object {[int]$_.Records} | Measure-Object -Sum).Sum)+' records. Draft: '+$s.Rows+' rows, '+$s.Highlighted+' highlighted, '+$s.NeedsReview+' need review. Open "Review the timeline" to check them.')
            Show-Rows
        }catch{Write-RarError $_ 'Compare and draft';Show-Error ('The comparison stopped: '+$_.Exception.Message)}
        finally{$form.Cursor='Default'}
    }
    function Get-RowState($r){
        if($r.Decision -eq 'Out'){return 'Left out'}
        if(Test-RcNeedsReview $r){return $(switch([string]$r.Status){'new'{'New - review'}'changed'{'Changed - review'}'no longer supported'{'No longer supported'}default{'Proposed link'}})}
        if($r.Status -eq 'reviewed'){return $(if($r.EditedShows -or $r.EditedRecord -or $r.EditedAddress){'Reviewed, edited'}else{'Reviewed'})}
        return 'Draft'
    }
    function Show-Rows {
        $c=$script:case;$rowGrid.Rows.Clear();if(-not $c){return}
        $script:rows=@(Get-RcRows $c)
        $keepDay=[string]$dayList.SelectedItem;$dayList.Items.Clear();[void]$dayList.Items.Add('All days')
        foreach($d in @($script:rows | ForEach-Object {$_.Section -replace ' \u2013 (morning|afternoon|evening)$',''} | Select-Object -Unique)){[void]$dayList.Items.Add($d)}
        if($keepDay -and $dayList.Items.Contains($keepDay)){$dayList.SelectedItem=$keepDay}else{$dayList.SelectedIndex=0}
        $f=[string]$filter.SelectedItem;$q=$search.Text.Trim();$day=[string]$dayList.SelectedItem
        foreach($r in $script:rows){
            $show=switch($f){'Needs review'{Test-RcNeedsReview $r}'Highlighted'{$r.Highlight -eq 'yes'}'Changed since last run'{$r.Status -eq 'changed'}'Edited by examiner'{[bool]($r.EditedShows -or $r.EditedRecord -or $r.EditedAddress)}'Left out'{$r.Decision -eq 'Out'}'Account notes'{[bool]$r.Notes}default{$true}}
            if(-not $show){continue}
            if($day -and $day -ne 'All days' -and -not ([string]$r.Section).StartsWith($day)){continue}
            $shows=if($r.EditedShows){[string]$r.EditedShows}else{[string]$r.Shows}
            if($q -and ($shows+' '+$r.Record+' '+$r.Address+' '+$r.Notes) -notlike ('*'+$q+'*')){continue}
            $i=$rowGrid.Rows.Add([string]$r.Order,[string]$r.TimeText,$(if($r.EditedRecord){[string]$r.EditedRecord}else{[string]$r.Record}),$shows,(Get-RowState $r),[string]$r.RowId)
            $g=$rowGrid.Rows[$i]
            if($r.Highlight -eq 'yes'){$g.DefaultCellStyle.BackColor=$hot}
            if($r.Decision -eq 'Out'){$g.DefaultCellStyle.ForeColor=$grey}
            if(Test-RcNeedsReview $r){$g.Cells['State'].Style.Font=$bold}
        }
        $s=Get-RcReviewSummary $c
        $revSum.Text=($s.Rows.ToString()+' rows: '+$s.Kept+' kept, '+$s.Out+' left out, '+$s.Edited+' edited, '+$s.NeedsReview+' need review. Highlighted rows have an attacker or fake address or number.')
    }
    function Show-Row([string]$RowId){
        $r=@($script:rows | Where-Object {$_.RowId -eq $RowId});if(-not $r.Count){return};$r=$r[0];$script:current=$r
        $rSec.Text=([string]$r.Section+'  |  '+[string]$r.TimeText)
        $rDraft.Text=[string]$r.Shows;$rEdit.Text=[string]$r.EditedShows
        $prevS=[string](Get-RcProp $r 'PreviousShows' '');$prevN=[string](Get-RcProp $r 'PreviousNotes' '')
        $rPrev.Text=$prevS;$rPrev.Visible=[bool]$prevS;$rPrevLbl.Visible=[bool]$prevS
        $rRec.Text=$(if($r.EditedRecord){[string]$r.EditedRecord}else{[string]$r.Record});$rAddr.Text=$(if($r.EditedAddress){[string]$r.EditedAddress}else{[string]$r.Address})
        $rKeep.Checked=($r.Decision -ne 'Out');$rOut.Checked=($r.Decision -eq 'Out')
        $rNotes.Text=(([string]$r.Notes) -replace ' \|\| ',([Environment]::NewLine+[Environment]::NewLine))
        if($prevN -and $prevN -ne $r.Notes){$rNotes.Text+=([Environment]::NewLine+[Environment]::NewLine+'Before the last import: '+$prevN)}
        $rNote.Text=[string]$r.ExaminerNote
        $bApprove.Enabled=([string]$r.Notes -match 'Proposed link')
        if($null -eq $script:records){$script:records=@(Import-Csv -LiteralPath (Join-Path $script:case.Path 'records.csv'))}
        $recGrid.Rows.Clear()
        foreach($x in (Get-RcRowRecords $script:case $r $script:records)){[void]$recGrid.Rows.Add([string]$x.Start,[string]$x.SourceCode,[string]$x.Kind,[string]$x.Action,[string]$x.Address,[string]$x.SourceRef,[string]$x.RecordId)}
        Show-Picture
    }
    function Get-SelectedRecord {
        if(-not $recGrid.SelectedRows.Count -and $recGrid.Rows.Count){$recGrid.Rows[0].Selected=$true}
        if(-not $recGrid.SelectedRows.Count){return $null}
        $id=[string]$recGrid.SelectedRows[0].Cells['RecordId'].Value;$x=@($script:records | Where-Object {$_.RecordId -eq $id});if($x.Count){$x[0]}else{$null}
    }
    function Show-Picture {
        if($pic.Image){$old=$pic.Image;$pic.Image=$null;$old.Dispose()}
        $x=Get-SelectedRecord;if(-not $x){return}
        $f=Get-RcSourceFileFor $script:case $x
        if($f -and (Test-Path -LiteralPath $f) -and [IO.Path]::GetExtension($f) -match '(?i)^\.(png|jpe?g|bmp|gif|tiff?)$'){
            try{$bytes=[IO.File]::ReadAllBytes($f);$ms=New-Object IO.MemoryStream (,$bytes);$pic.Image=[System.Drawing.Image]::FromStream($ms)}catch{}
        }
    }
    function Save-Row {
        $r=$script:current;if(-not $r){return}
        $ch=@{Decision=$(if($rOut.Checked){'Out'}else{'Keep'});EditedShows=$rEdit.Text.Trim();EditedRecord=$rRec.Text.Trim();EditedAddress=$rAddr.Text.Trim();ExaminerNote=$rNote.Text.Trim()}
        try{
            $null=Set-RcRow $script:case $r.RowId $ch
            $now=@(Get-RcRows $script:case | Where-Object {$_.RowId -eq $r.RowId})
            if($now.Count -and $now[0].Status -in 'new','changed','no longer supported','draft'){$null=Set-RcRow $script:case $r.RowId @{Status='reviewed'}}
            $id=$r.RowId;Show-Rows;Select-RowId $id;$stText.Text='Row saved.'
        }catch{Show-Error ('The row was not saved: '+$_.Exception.Message)}
    }
    function Select-RowId([string]$Id){foreach($g in $rowGrid.Rows){if([string]$g.Cells['RowId'].Value -eq $Id){$g.Selected=$true;try{$rowGrid.FirstDisplayedScrollingRowIndex=[Math]::Max(0,$g.Index-3)}catch{};Show-Row $Id;return}}}

    $caseList.add_SelectedIndexChanged({if($caseList.SelectedItem){Open-Case (Join-Path (Get-CasesRoot) ([string]$caseList.SelectedItem))}})
    $bFolder.add_Click({if($script:case){Start-Process -FilePath explorer.exe -ArgumentList ('"'+$script:case.Path+'"')}})
    $bSave.add_Click({Save-CaseSettings})
    $bNew.add_Click({
        $d=New-Object System.Windows.Forms.Form;$d.Text='New case';$d.ClientSize=New-Object System.Drawing.Size 460,190;$d.StartPosition='CenterParent';$d.FormBorderStyle='FixedDialog';$d.MaximizeBox=$false;$d.MinimizeBox=$false;$d.Font=$form.Font
        $d.Controls.Add((New-Label 'Case name' 16 20 120));$n=New-Box 140 16 300;$d.Controls.Add($n)
        $d.Controls.Add((New-Label 'Matter title' 16 56 120));$m=New-Box 140 52 300;$d.Controls.Add($m)
        $d.Controls.Add((New-Label 'Organization' 16 92 120));$o=New-Box 140 88 300;$d.Controls.Add($o)
        try{$o.Text=[string](Get-Content -LiteralPath (Join-Path $here 'settings.json') -Raw -ErrorAction Stop | ConvertFrom-Json).Organization}catch{}
        $ok=New-Button 'Create' 250 136 90;$ok.DialogResult='OK';$cn=New-Button 'Cancel' 350 136 90;$cn.DialogResult='Cancel';$d.Controls.Add($ok);$d.Controls.Add($cn);$d.AcceptButton=$ok;$d.CancelButton=$cn
        if($d.ShowDialog($form) -eq 'OK' -and $n.Text.Trim()){
            try{$c=New-RcCase -Root $here -Name $n.Text.Trim() -Matter $m.Text.Trim() -Organization $o.Text.Trim() -TimeZone $(try{[string](Get-Content -LiteralPath (Join-Path $here 'settings.json') -Raw | ConvertFrom-Json).CaseTimeZone}catch{''}) -PeriodStart ((Get-Date).AddDays(-60).ToString('yyyy-MM-dd')) -PeriodEnd ((Get-Date).ToString('yyyy-MM-dd'));Update-CaseList (Split-Path $c.Path -Leaf);$stText.Text='Case created. Set its periods and time zone, then add evidence.'}
            catch{Show-Error $_.Exception.Message}
        }
    })
    $bAdd.add_Click({
        if(-not $script:case){Show-Error 'Open or create a case first.';return}
        $ofd=New-Object System.Windows.Forms.OpenFileDialog;$ofd.Title='Evidence file';$ofd.Filter='Evidence (csv, xlsx, pdf, pictures)|*.csv;*.tsv;*.txt;*.xlsx;*.pdf;*.png;*.jpg;*.jpeg;*.bmp;*.tif;*.tiff;*.gif|All files|*.*'
        if($ofd.ShowDialog($form) -ne 'OK'){return}
        $d=New-Object System.Windows.Forms.Form;$d.Text=('Add '+[IO.Path]::GetFileName($ofd.FileName));$d.ClientSize=New-Object System.Drawing.Size 560,420;$d.StartPosition='CenterParent';$d.FormBorderStyle='FixedDialog';$d.MaximizeBox=$false;$d.MinimizeBox=$false;$d.Font=$form.Font
        $y=16;$ctl=@{}
        $add={param([string]$K,[string]$L,$C) $d.Controls.Add((New-Label $L 16 ($y+3) 170));$C.Location=New-Object System.Drawing.Point 190,$y;$d.Controls.Add($C);$ctl[$K]=$C}
        & $add 'Code' 'Source code (B02, C01...)' (New-Box 0 0 120);$y+=32
        $ty=New-Object System.Windows.Forms.ComboBox;$ty.DropDownStyle='DropDownList';$ty.Size=New-Object System.Drawing.Size 350,24;foreach($k in $script:RcSourceTypes.Keys){[void]$ty.Items.Add($k+' - '+$script:RcSourceTypes[$k].Help)};$ty.SelectedIndex=0
        & $add 'Type' 'What is it?' $ty;$y+=32
        & $add 'Description' 'Description (Sources box)' (New-Box 0 0 350);$y+=32
        $zo=New-Object System.Windows.Forms.ComboBox;$zo.DropDownStyle='DropDownList';$zo.Size=New-Object System.Drawing.Size 200,24;foreach($z in 'Not known yet','Case','Eastern','Central','Mountain','Arizona','Pacific','Alaska','Hawaii','UTC'){[void]$zo.Items.Add($z)};$zo.SelectedIndex=0
        & $add 'Zone' 'Times in this file are' $zo;$y+=32
        & $add 'RecordLabel' 'Record column word (Bank, Phone...)' (New-Box 0 0 200);$y+=32
        & $add 'Account' 'Account (if the file has none)' (New-Box 0 0 200);$y+=32
        & $add 'Person' 'Whose words / who sent it' (New-Box 0 0 250);$y+=32
        & $add 'Written' 'When written (email 11/05/2026 4:22 PM)' (New-Box 0 0 250);$y+=32
        & $add 'ProvidedBy' 'Provided by' (New-Box 0 0 250);$y+=32
        $en=New-Object System.Windows.Forms.ComboBox;$en.DropDownStyle='DropDownList';$en.Size=New-Object System.Drawing.Size 140,24;foreach($z in 'Auto','Windows','Tesseract'){[void]$en.Items.Add($z)};$en.SelectedIndex=0
        & $add 'Engine' 'Read pictures with' $en;$y+=40
        $ok=New-Button 'Add and read it' 300 $y 130;$ok.DialogResult='OK';$cn=New-Button 'Cancel' 440 $y 100;$cn.DialogResult='Cancel';$d.Controls.Add($ok);$d.Controls.Add($cn);$d.AcceptButton=$ok;$d.CancelButton=$cn
        if($d.ShowDialog($form) -ne 'OK'){return}
        $type=([string]$ctl.Type.SelectedItem -split ' - ')[0]
        $form.Cursor='WaitCursor'
        try{
            $s=Invoke-RarStep ('Add source '+$ctl.Code.Text.Trim()) {Add-RcSource $script:case $ofd.FileName $ctl.Code.Text.Trim() $type $ctl.Description.Text.Trim() -Zone $(if([string]$ctl.Zone.SelectedItem -eq 'Not known yet'){'Unknown'}else{[string]$ctl.Zone.SelectedItem}) -RecordLabel $ctl.RecordLabel.Text.Trim() -Person $ctl.Person.Text.Trim() -Written $ctl.Written.Text.Trim() -ProvidedBy $ctl.ProvidedBy.Text.Trim() -Engine ([string]$ctl.Engine.SelectedItem) -Account $ctl.Account.Text.Trim()}
            $r=@(Invoke-RarStep ('Read source '+$s.Code) {Import-RcSource $script:case $s.Code})
            $stText.Text=($s.Code+': '+$r.Count+' records read, '+@($r | Where-Object {$_.Checked -ne 'yes'}).Count+' to check against the picture. Run "Compare and draft" when ready.')
            Show-Case
        }catch{Write-RarError $_ 'Add a file';Show-Error ('The file was not added: '+$_.Exception.Message)}
        finally{$form.Cursor='Default'}
    })
    $bRe.add_Click({
        if(-not $script:case -or -not $srcGrid.SelectedRows.Count){return}
        $code=[string]$srcGrid.SelectedRows[0].Cells['Code'].Value;$form.Cursor='WaitCursor'
        try{$r=@(Import-RcSource $script:case $code);$stText.Text=($code+' re-read: '+$r.Count+' records.');Show-Case}catch{Show-Error $_.Exception.Message}finally{$form.Cursor='Default'}
    })
    $bOpenSrc.add_Click({
        if(-not $script:case -or -not $srcGrid.SelectedRows.Count){return}
        $code=[string]$srcGrid.SelectedRows[0].Cells['Code'].Value;$s=@(Get-RcSources $script:case | Where-Object {$_.Code -eq $code})
        if($s.Count){try{Start-Process -FilePath (Join-Path (Join-Path $script:case.Path 'sources') $s[0].File)}catch{Show-Error $_.Exception.Message}}
    })
    $bZone.add_Click({
        if(-not $script:case -or -not $srcGrid.SelectedRows.Count){Show-Error 'Select a source first.';return}
        $code=[string]$srcGrid.SelectedRows[0].Cells['Code'].Value
        $d=New-Object System.Windows.Forms.Form;$d.Text=('Time zone of '+$code);$d.ClientSize=New-Object System.Drawing.Size 460,170;$d.StartPosition='CenterParent';$d.FormBorderStyle='FixedDialog';$d.MaximizeBox=$false;$d.MinimizeBox=$false;$d.Font=$form.Font
        $d.Controls.Add((New-Label 'Times in this file are (the zone the source itself used; the file is not changed):' 16 14 430 40))
        $zc=New-Object System.Windows.Forms.ComboBox;$zc.DropDownStyle='DropDownList';$zc.Location=New-Object System.Drawing.Point 16,60;$zc.Size=New-Object System.Drawing.Size 260,24
        foreach($z in 'Not known yet','Case','Eastern','Central','Mountain','Arizona','Pacific','Alaska','Hawaii','UTC'){[void]$zc.Items.Add($z)};$zc.SelectedIndex=0;$d.Controls.Add($zc)
        $ok=New-Button 'Set and re-read' 16 112 160;$ok.DialogResult='OK';$d.Controls.Add($ok);$d.AcceptButton=$ok
        $cx=New-Button 'Cancel' 184 112 100;$cx.DialogResult='Cancel';$d.Controls.Add($cx);$d.CancelButton=$cx
        if($d.ShowDialog($form) -ne 'OK'){return}
        $form.Cursor='WaitCursor'
        try{$n=Invoke-RarStep ('Set time zone '+$code) {Set-RcSourceZone $script:case $code ([string]$zc.SelectedItem)};$stText.Text=($code+': times in the file are '+[string]$zc.SelectedItem+'; '+$n+' records re-read. Run the draft again to update the rows.');Show-Case}
        catch{Write-RarError $_ 'Set time zone';Show-Error $_.Exception.Message}finally{$form.Cursor='Default'}
    })
    $bAddRun.add_Click({
        if(-not $script:case){Show-Error 'Open or create a case first.';return}
        $fb=New-Object System.Windows.Forms.FolderBrowserDialog;$fb.Description='Choose an IncidentTrace_<computer>_<time> folder (or an older RemoteAccess_ one) from Reports';$rep=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) 'Reports';if(Test-Path -LiteralPath $rep){$fb.SelectedPath=$rep}
        if($fb.ShowDialog($form) -ne 'OK'){return}
        $run=$fb.SelectedPath
        if(-not (Test-Path -LiteralPath (Join-Path $run 'events.csv'))){$inner=@(Get-ChildItem -LiteralPath $run -Directory -ErrorAction SilentlyContinue | Where-Object {$_.Name -like 'IncidentTrace_*' -or $_.Name -like 'RemoteAccess_*'});if($inner.Count){$run=$inner[0].FullName}}
        # 7.2: a packed run keeps its evidence in Evidence-*.zip in the case folder; the case timeline reads it from there.
        if(-not (Test-TcRunFolder $run)){Show-Error 'That folder is not an incident trace run (no events.csv, loose or in Evidence-*.zip).';return}
        $form.Cursor='WaitCursor'
        try{$x=Invoke-RarStep 'Add collection run' {Import-RcCaseReviewRun $script:case $run};Write-RarLog 'Info' 'Collection' ('Run parts: '+((@($x.Parts | ForEach-Object {$_.Part+'='+$_.Records})) -join '; '));$stText.Text=($x.Computer+': '+$x.Records+' records in the case period, '+$x.Key+' key events.');Show-Case}catch{Write-RarError $_ 'Add a collection run';Show-Error ('The run was not added: '+$_.Exception.Message)}finally{$form.Cursor='Default'}
    })
    $bDraft.add_Click({Save-CaseSettings;Invoke-Draft})
    $bLabSave.add_Click({
        if(-not $script:case){return}
        $rows=New-Object 'System.Collections.Generic.List[object]'
        foreach($g in $labGrid.Rows){if($g.IsNewRow){continue};$o=[ordered]@{};foreach($n in $script:RcLabelColumns){$o[$n]=[string]$g.Cells[$n].Value};if($o.Value){$rows.Add([pscustomobject]$o)}}
        Save-RcCsv $rows.ToArray() (Join-Path $script:case.Path 'labels.csv') $script:RcLabelColumns
        Add-RcLog $script:case.Path 'labels' ([string]$rows.Count+' labels saved');Invoke-Draft;$stText.Text='Known numbers and IPs saved; the timeline was compared again.'
    })
    $filter.add_SelectedIndexChanged({if(-not $script:loading){Show-Rows}})
    $dayList.add_SelectionChangeCommitted({Show-Rows})
    $search.add_TextChanged({Show-Rows})
    $rowGrid.add_SelectionChanged({if($rowGrid.SelectedRows.Count){Show-Row ([string]$rowGrid.SelectedRows[0].Cells['RowId'].Value)}})
    $recGrid.add_SelectionChanged({Show-Picture})
    $bRowSave.add_Click({Save-Row})
    $bUseDraft.add_Click({$rEdit.Text='';if($script:current){$rRec.Text=[string]$script:current.Record;$rAddr.Text=[string]$script:current.Address}})
    $bApprove.add_Click({
        $r=$script:current;if(-not $r){return}
        $sid=@(([string]$r.RecordIds) -split ' ' | Where-Object {$_} | Where-Object {@(Get-RcProposedLink $script:case $_).Count})
        if(-not $sid.Count){Show-Error 'This row has no proposed link waiting.';return}
        $l=@(Get-RcProposedLink $script:case $sid[0])[0]
        $ans=[System.Windows.Forms.MessageBox]::Show(('Link this statement to the record '+$l.Minutes+' minutes away? The note will say the time was corrected from the record.'),'Approve the link','YesNo','Question')
        if($ans -eq 'Yes'){Approve-RcLink $script:case $sid[0];$null=Set-RcRow $script:case $r.RowId @{Status='reviewed'};Invoke-Draft}
    })
    $bNext.add_Click({
        $start=if($rowGrid.SelectedRows.Count){$rowGrid.SelectedRows[0].Index+1}else{0}
        for($i=0;$i -lt $rowGrid.Rows.Count;$i++){$g=$rowGrid.Rows[($start+$i) % [Math]::Max(1,$rowGrid.Rows.Count)];$r=@($script:rows | Where-Object {$_.RowId -eq [string]$g.Cells['RowId'].Value});if($r.Count -and (Test-RcNeedsReview $r[0])){$rowGrid.ClearSelection();$g.Selected=$true;try{$rowGrid.FirstDisplayedScrollingRowIndex=[Math]::Max(0,$g.Index-3)}catch{};return}}
        $stText.Text='Nothing left to review in this view.'
    })
    $bPub.add_Click({Invoke-Publish 'Normal'})
    $bPubDraft.add_Click({Invoke-Publish 'Draft'})
    $bFinal.add_Click({Invoke-Publish 'Final'})
    $tabs.add_SelectedIndexChanged({if($tabs.SelectedTab -eq $tPub){Show-Publish}})
    $bOpenPdf.add_Click({if($verGrid.SelectedRows.Count){$f=@(Get-ChildItem -LiteralPath ([string]$verGrid.SelectedRows[0].Cells['Folder'].Value) -Filter '*.pdf' -File);if($f.Count){Start-Process -FilePath $f[0].FullName}}})
    $bOpenVer.add_Click({if($verGrid.SelectedRows.Count){Start-Process -FilePath explorer.exe -ArgumentList ('"'+[string]$verGrid.SelectedRows[0].Cells['Folder'].Value+'"')}})
    $bOpenOrig.add_Click({$x=Get-SelectedRecord;if($x){$f=Get-RcSourceFileFor $script:case $x;if($f -and (Test-Path -LiteralPath $f)){Start-Process -FilePath $f}else{$stText.Text='This record was collected from the computer; its files are in the case''s collected folder.'}}})

    Update-CaseList
    if($CasePath){Open-Case $CasePath;Update-CaseList (Split-Path $script:case.Path -Leaf)}
    elseif($caseList.Items.Count -eq 1){$caseList.SelectedIndex=0}
    [void]$form.ShowDialog()
}catch{
    try{[void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message,'Case timeline','OK','Error')}catch{Write-Error $_}
}
