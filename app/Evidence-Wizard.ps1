#requires -Version 5.1
# traceCORE - Evidence timeline window.
# 1 Add evidence  2 Check what was read  3 Known numbers & IPs  4 Build the timeline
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
    . (Join-Path $here 'V72-Diag.ps1');$null=Start-RarLog 'EvidenceWindow'
    foreach($f in @('Evidence-Run.ps1','V7-Evidence.ps1','V7-Evidence-Report.ps1','Pdf-Writer.ps1','pdf-font-widths.json')){if(-not(Test-Path -LiteralPath (Join-Path $here $f))){throw ('Missing '+$f+'. Extract the entire ZIP before opening START-HERE.cmd.')}}
    . (Join-Path $here 'V7-Evidence.ps1')
    . (Join-Path $here 'V7-Evidence-Report.ps1')
    $Pal=@{Navy=[System.Drawing.ColorTranslator]::FromHtml('#142D40');Teal=[System.Drawing.ColorTranslator]::FromHtml('#006F73');Muted=[System.Drawing.ColorTranslator]::FromHtml('#536779');Red=[System.Drawing.ColorTranslator]::FromHtml('#A12C32');Amber=[System.Drawing.ColorTranslator]::FromHtml('#FFF4DE');Line=[System.Drawing.ColorTranslator]::FromHtml('#C9D3DB')}
    $ui=@{Session='';Process=$null;Mode='';Records=$null;Known=$null;Img=$null;ImgPath='';Box=$null;Report=''}
    $kindNames=[ordered]@{'Sign-in log (bank, vendor, Microsoft 365)'='SignIn';'Calls and texts (phone carrier)'='Call';'Known IP addresses and phone numbers'='Known';'Statements (what people said or wrote)'='Statement';'Other dated records'='Event';'Let the tool decide'='Auto'}
    $zoneNames=@('Eastern','Central','Mountain','Arizona','Pacific','UTC','Local')
    function New-L([string]$Text,[int]$X,[int]$Y,[int]$W=300,[int]$H=22,[double]$Size=10,[bool]$Bold=$false,$Color=$null){$l=New-Object System.Windows.Forms.Label;$l.Text=$Text;$l.Location=New-Object System.Drawing.Point $X,$Y;$l.Size=New-Object System.Drawing.Size $W,$H;$l.Font=New-Object System.Drawing.Font 'Segoe UI',$Size,$(if($Bold){[System.Drawing.FontStyle]::Bold}else{[System.Drawing.FontStyle]::Regular});$l.ForeColor=$(if($Color){$Color}else{$Pal.Navy});$l}
    function New-B([string]$Text,[int]$X,[int]$Y,[int]$W=130,[bool]$Primary=$false){$b=New-Object System.Windows.Forms.Button;$b.Text=$Text;$b.Location=New-Object System.Drawing.Point $X,$Y;$b.Size=New-Object System.Drawing.Size $W,32;$b.FlatStyle='Flat';$b.Cursor='Hand';if($Primary){$b.BackColor=$Pal.Teal;$b.ForeColor=[System.Drawing.Color]::White;$b.FlatAppearance.BorderSize=0}else{$b.BackColor=[System.Drawing.Color]::White;$b.FlatAppearance.BorderColor=$Pal.Line};$b}
    function New-Grid([int]$X,[int]$Y,[int]$W,[int]$H){$g=New-Object System.Windows.Forms.DataGridView;$g.Location=New-Object System.Drawing.Point $X,$Y;$g.Size=New-Object System.Drawing.Size $W,$H;$g.Anchor='Top,Left,Right,Bottom';$g.BackgroundColor=[System.Drawing.Color]::White;$g.BorderStyle='FixedSingle';$g.RowHeadersWidth=24;$g.AllowUserToResizeRows=$false;$g.ColumnHeadersHeightSizeMode='AutoSize';$g.EnableHeadersVisualStyles=$false;$g.ColumnHeadersDefaultCellStyle.BackColor=[System.Drawing.ColorTranslator]::FromHtml('#F4F7F9');$g.ColumnHeadersDefaultCellStyle.Font=New-Object System.Drawing.Font 'Segoe UI',9,([System.Drawing.FontStyle]::Bold);$g.DefaultCellStyle.Font=New-Object System.Drawing.Font 'Segoe UI',9;$g}
    function ConvertTo-Table($Rows,[string[]]$Cols){$t=New-Object System.Data.DataTable;foreach($c in $Cols){[void]$t.Columns.Add($c,[string])};foreach($r in @($Rows)){$dr=$t.NewRow();foreach($c in $Cols){$v=Get-EvProp $r $c '';$dr[$c]=[string]$v};$t.Rows.Add($dr)};$t}
    function Save-Table($Table,[string]$Path){$cols=@($Table.Columns | ForEach-Object {$_.ColumnName});$rows=@(foreach($dr in $Table.Rows){if($dr.RowState -eq 'Deleted'){continue};$o=[ordered]@{};foreach($c in $cols){$o[$c]=[string]$dr[$c]};[pscustomobject]$o});if($rows.Count){$rows | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8}else{[IO.File]::WriteAllText($Path,('"'+($cols -join '","')+'"'+"`r`n"),(New-Object Text.UTF8Encoding $true))}}
    [System.Windows.Forms.Application]::SetUnhandledExceptionMode([System.Windows.Forms.UnhandledExceptionMode]::CatchException)
    [System.Windows.Forms.Application]::add_ThreadException({param($snd,$ev) try{if(Get-Command Write-RarError -ErrorAction SilentlyContinue){Write-RarError $ev.Exception 'Window event' $false}}catch{};try{[void][System.Windows.Forms.MessageBox]::Show(('Something in the window failed:'+[Environment]::NewLine+$ev.Exception.Message),'Evidence timeline','OK','Warning')}catch{}})

    $form=New-Object System.Windows.Forms.Form;$form.Text='Evidence timeline - traceCORE 7.2';$form.Font=New-Object System.Drawing.Font 'Segoe UI',10;$form.BackColor=[System.Drawing.Color]::White
    $form.AutoScaleMode='Dpi';$form.StartPosition='CenterScreen';$form.ClientSize=New-Object System.Drawing.Size 1180,760;$form.MinimumSize=New-Object System.Drawing.Size 1000,640
    $hdr=New-Object System.Windows.Forms.Panel;$hdr.Dock='Top';$hdr.Height=70;$hdr.BackColor=$Pal.Navy;$form.Controls.Add($hdr)
    $hdr.Controls.Add((New-L 'Evidence timeline' 22 8 600 30 16 $true ([System.Drawing.Color]::White)))
    $hdr.Controls.Add((New-L 'Bring in sign-in logs, phone records, known IPs and numbers, and statements (files or screenshots), check them, and build one timeline that compares them.' 24 40 1100 22 9.5 $false ([System.Drawing.ColorTranslator]::FromHtml('#CFE0EA'))))
    $tabs=New-Object System.Windows.Forms.TabControl;$tabs.Location=New-Object System.Drawing.Point 10,80;$tabs.Size=New-Object System.Drawing.Size 1160,620;$tabs.Anchor='Top,Left,Right,Bottom';$tabs.Padding=New-Object System.Drawing.Point 14,6;$form.Controls.Add($tabs)
    $t1=New-Object System.Windows.Forms.TabPage '1  Add evidence';$t2=New-Object System.Windows.Forms.TabPage '2  Check what was read';$t3=New-Object System.Windows.Forms.TabPage '3  Known numbers and IPs';$t4=New-Object System.Windows.Forms.TabPage '4  Build the timeline'
    foreach($t in @($t1,$t2,$t3,$t4)){$t.BackColor=[System.Drawing.Color]::White;$tabs.TabPages.Add($t)}
    $bar=New-Object System.Windows.Forms.ProgressBar;$bar.Location=New-Object System.Drawing.Point 10,708;$bar.Size=New-Object System.Drawing.Size 300,20;$bar.Anchor='Bottom,Left';$form.Controls.Add($bar)
    $status=New-L 'Add the files you were given, say what each one is, then select Read the files.' 320 706 850 44 9.5 $false $Pal.Muted;$status.Anchor='Bottom,Left,Right';$form.Controls.Add($status)

    # ---- Tab 1 ----
    $t1.Controls.Add((New-L 'Case or ticket name' 14 14 150 22 9.5));$caseBox=New-Object System.Windows.Forms.TextBox;$caseBox.Location=New-Object System.Drawing.Point 166,12;$caseBox.Width=300;$caseBox.AccessibleName='Case name';$t1.Controls.Add($caseBox)
    $t1.Controls.Add((New-L 'Examiner' 486 14 80 22 9.5));$examBox=New-Object System.Windows.Forms.TextBox;$examBox.Location=New-Object System.Drawing.Point 566,12;$examBox.Width=240;$examBox.AccessibleName='Examiner';$t1.Controls.Add($examBox)
    $t1.Controls.Add((New-L 'Files: CSV, Excel (.xlsx), text, PDF, or screenshots/photos (PNG, JPG, BMP, TIF, GIF). Drag files here or use Add files. Pictures and PDFs are read with OCR; you check every row on the next tab.' 14 46 1120 36 9 $false $Pal.Muted))
    $fg=New-Grid 14 84 1120 420;$fg.AllowUserToAddRows=$false;$fg.AllowDrop=$true;$t1.Controls.Add($fg)
    $c=New-Object System.Windows.Forms.DataGridViewTextBoxColumn;$c.Name='File';$c.HeaderText='File';$c.ReadOnly=$true;$c.Width=300;[void]$fg.Columns.Add($c)
    $c=New-Object System.Windows.Forms.DataGridViewComboBoxColumn;$c.Name='Kind';$c.HeaderText='What is it?';$c.Width=300;foreach($k in $kindNames.Keys){[void]$c.Items.Add($k)};$c.FlatStyle='Flat';[void]$fg.Columns.Add($c)
    $c=New-Object System.Windows.Forms.DataGridViewComboBoxColumn;$c.Name='Zone';$c.HeaderText='Times in this file are';$c.Width=150;foreach($z in $zoneNames){[void]$c.Items.Add($z)};$c.FlatStyle='Flat';[void]$fg.Columns.Add($c)
    $c=New-Object System.Windows.Forms.DataGridViewComboBoxColumn;$c.Name='Engine';$c.HeaderText='Read pictures with';$c.Width=140;foreach($z in @('Auto','Windows','Tesseract')){[void]$c.Items.Add($z)};$c.FlatStyle='Flat';[void]$fg.Columns.Add($c)
    $c=New-Object System.Windows.Forms.DataGridViewTextBoxColumn;$c.Name='Person';$c.HeaderText='Whose statement (optional)';$c.Width=180;[void]$fg.Columns.Add($c)
    $c=New-Object System.Windows.Forms.DataGridViewTextBoxColumn;$c.Name='Path';$c.Visible=$false;[void]$fg.Columns.Add($c)
    $addFile={param([string]$p)
        if(-not (Test-Path -LiteralPath $p -PathType Leaf)){return}
        $n=[IO.Path]::GetFileName($p).ToLowerInvariant()
        $k=if($n -match 'call|att|verizon|t-?mobile|sprint|carrier|usage|phone'){'Calls and texts (phone carrier)'}elseif($n -match 'login|log-?in|sign-?in|session|audit|access|bank'){'Sign-in log (bank, vendor, Microsoft 365)'}elseif($n -match 'statement|notes|account|interview|daily'){'Statements (what people said or wrote)'}elseif($n -match '\bips?\b|known|allow|block|number'){'Known IP addresses and phone numbers'}else{'Let the tool decide'}
        $zl=if([TimeZoneInfo]::Local.Id -match 'Eastern'){'Eastern'}elseif([TimeZoneInfo]::Local.Id -match 'Central'){'Central'}elseif([TimeZoneInfo]::Local.Id -match 'Pacific'){'Pacific'}elseif([TimeZoneInfo]::Local.Id -match 'Mountain'){'Mountain'}else{'Local'}
        [void]$fg.Rows.Add([IO.Path]::GetFileName($p),$k,$zl,'Auto','',$p)}
    $fg.add_DragEnter({param($s,$e) if($e.Data.GetDataPresent([System.Windows.Forms.DataFormats]::FileDrop)){$e.Effect='Copy'}})
    $fg.add_DragDrop({param($s,$e) foreach($p in @($e.Data.GetData([System.Windows.Forms.DataFormats]::FileDrop))){& $addFile $p}})
    $bAdd=New-B 'Add files...' 14 516 140;$t1.Controls.Add($bAdd);$bAdd.Anchor='Bottom,Left'
    $bRem=New-B 'Remove selected' 162 516 150;$t1.Controls.Add($bRem);$bRem.Anchor='Bottom,Left'
    $bRead=New-B 'Read the files' 994 516 140 $true;$t1.Controls.Add($bRead);$bRead.Anchor='Bottom,Right'
    $t1.Controls.Add(($h1=New-L 'Time zones: bank and vendor portals usually show the bank''s local time; phone carrier records are usually local to the account; Microsoft 365 exports are usually UTC. Check the file''s header or ask the provider if unsure.' 14 556 1120 36 8.5 $false $Pal.Muted));$h1.Anchor='Bottom,Left,Right'
    $bAdd.add_Click({$d=New-Object System.Windows.Forms.OpenFileDialog;$d.Multiselect=$true;$d.Filter='Evidence files|*.csv;*.tsv;*.txt;*.xlsx;*.pdf;*.png;*.jpg;*.jpeg;*.bmp;*.tif;*.tiff;*.gif|All files|*.*';if($d.ShowDialog($form) -eq 'OK'){foreach($p in $d.FileNames){& $addFile $p}}})
    $bRem.add_Click({foreach($r in @($fg.SelectedRows)){$fg.Rows.Remove($r)}})

    # ---- Tab 2 ----
    $split=New-Object System.Windows.Forms.SplitContainer;$split.Location=New-Object System.Drawing.Point 8,46;$split.Size=New-Object System.Drawing.Size 1134,500;$split.Anchor='Top,Left,Right,Bottom';$split.SplitterDistance=740;$t2.Controls.Add($split)
    $only=New-Object System.Windows.Forms.CheckBox;$only.Text='Show only rows that need checking';$only.Location=New-Object System.Drawing.Point 12,12;$only.Width=300;$t2.Controls.Add($only)
    $t2.Controls.Add(($h2=New-L 'Compare each row with the picture on the right and correct any cell. Untick Include to leave a row out. Times are already converted to this computer''s local time.' 320 12 820 30 8.5 $false $Pal.Muted))
    $rg=New-Grid 0 0 740 500;$rg.Dock='Fill';$rg.AutoGenerateColumns=$false;$rg.AllowUserToAddRows=$false;$split.Panel1.Controls.Add($rg)
    $pic=New-Object System.Windows.Forms.PictureBox;$pic.Dock='Fill';$pic.SizeMode='Zoom';$pic.BackColor=[System.Drawing.ColorTranslator]::FromHtml('#F4F7F9');$split.Panel2.Controls.Add($pic)
    $readAs=New-L '' 0 0 380 40 8.5 $false $Pal.Muted;$readAs.Dock='Bottom';$split.Panel2.Controls.Add($readAs)
    $recCols=@('Include','Kind','Time','Direction','Number','IP','User','Action','Location','Duration','Person','Detail','Approximate','Check','SourceFile','SourceRef')
    foreach($n in $recCols){
        if($n -eq 'Include'){$c=New-Object System.Windows.Forms.DataGridViewCheckBoxColumn;$c.TrueValue='yes';$c.FalseValue='no';$c.Width=56}
        elseif($n -eq 'Kind'){$c=New-Object System.Windows.Forms.DataGridViewComboBoxColumn;foreach($k in @('SignIn','Call','Text','Data','Statement','Known','Event')){[void]$c.Items.Add($k)};$c.FlatStyle='Flat';$c.Width=84}
        else{$c=New-Object System.Windows.Forms.DataGridViewTextBoxColumn;$c.Width=$(switch($n){'Time'{130}'Detail'{220}'Action'{170}'Check'{170}'Number'{100}'IP'{110}default{90}})}
        $c.Name=$n;$c.DataPropertyName=$n;$c.HeaderText=$(switch($n){'SourceFile'{'File'}'SourceRef'{'Where in file'}'Check'{'Needs checking'}default{$n}});[void]$rg.Columns.Add($c)
    }
    $rg.Columns['Check'].ReadOnly=$true;$rg.Columns['SourceFile'].ReadOnly=$true;$rg.Columns['SourceRef'].ReadOnly=$true
    $bRowAdd=New-B 'Add a row' 8 556 110;$bRowAdd.Anchor='Bottom,Left';$t2.Controls.Add($bRowAdd)
    $bRowDel=New-B 'Delete selected' 124 556 140;$bRowDel.Anchor='Bottom,Left';$t2.Controls.Add($bRowDel)
    $bOk=New-B 'Mark selected as checked' 270 556 200;$bOk.Anchor='Bottom,Left';$t2.Controls.Add($bOk)
    $bSave2=New-B 'Save' 1012 556 130 $true;$bSave2.Anchor='Bottom,Right';$t2.Controls.Add($bSave2)
    $rg.add_RowPrePaint({param($s,$e) try{$v=[string]$rg.Rows[$e.RowIndex].Cells['Check'].Value;if($v -and $v -ne 'Read by OCR - compare with the picture'){$rg.Rows[$e.RowIndex].DefaultCellStyle.BackColor=$Pal.Amber}else{$rg.Rows[$e.RowIndex].DefaultCellStyle.BackColor=[System.Drawing.Color]::White}}catch{}})
    $rg.add_SelectionChanged({
        try{
            if(-not $rg.CurrentRow -or -not $rg.CurrentRow.DataBoundItem){return}
            $drv=$rg.CurrentRow.DataBoundItem;$img=[string]$drv.Row['Image'];$box=[string]$drv.Row['Box']
            $readAs.Text=$(if([string]$drv.Row['TimeAsRead']){'Time as written: '+$drv.Row['TimeAsRead']+' ('+$drv.Row['SourceTimeZone']+')'}else{''})+$(if([string]$drv.Row['Engine']){'   |   read with '+$drv.Row['Engine']+', confidence '+$drv.Row['Confidence']}else{''})
            if($img -and $img -ne $ui.ImgPath -and (Test-Path -LiteralPath $img)){
                if($ui.Img){$ui.Img.Dispose()}
                $bytes=[IO.File]::ReadAllBytes($img);$ms=New-Object IO.MemoryStream(,$bytes);$ui.Img=[System.Drawing.Image]::FromStream($ms);$ui.ImgPath=$img;$pic.Image=$ui.Img
            }elseif(-not $img){$pic.Image=$null;$ui.ImgPath=''}
            $ui.Box=$null;if($box -match '^(\d+),(\d+),(\d+),(\d+)$'){$ui.Box=@([int]$Matches[1],[int]$Matches[2],[int]$Matches[3],[int]$Matches[4])}
            $pic.Invalidate()
        }catch{}
    })
    $pic.add_Paint({param($s,$e)
        if(-not $pic.Image -or -not $ui.Box){return}
        $iw=[double]$pic.Image.Width;$ih=[double]$pic.Image.Height;$cw=[double]$pic.ClientSize.Width;$ch=[double]$pic.ClientSize.Height
        $sc=[Math]::Min($cw/$iw,$ch/$ih);$ox=($cw-$iw*$sc)/2;$oy=($ch-$ih*$sc)/2
        $pen=New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(220,200,30,40)),2
        $e.Graphics.DrawRectangle($pen,[float]($ox+$ui.Box[0]*$sc-3),[float]($oy+$ui.Box[1]*$sc-3),[float]($ui.Box[2]*$sc+6),[float]($ui.Box[3]*$sc+6));$pen.Dispose()})
    $only.add_CheckedChanged({if($ui.Records){$ui.Records.DefaultView.RowFilter=$(if($only.Checked){"Check <> '' AND Check <> 'Read by OCR - compare with the picture'"}else{''})}})
    $bRowAdd.add_Click({if($ui.Records){$dr=$ui.Records.NewRow();foreach($col in $ui.Records.Columns){$dr[$col.ColumnName]=''};$dr['Include']='yes';$dr['Kind']='Event';$dr['Engine']='manual';$dr['SourceFile']='(typed by examiner)';$dr['Time']=(Get-Date).ToString('yyyy-MM-dd HH:mm:00');$ui.Records.Rows.Add($dr)}})
    $bRowDel.add_Click({foreach($r in @($rg.SelectedRows)){if($r.DataBoundItem){$r.DataBoundItem.Row.Delete()}}})
    $bOk.add_Click({foreach($r in @($rg.SelectedRows)){if($r.DataBoundItem){$r.DataBoundItem.Row['Check']=''}};$rg.Invalidate()})
    $rg.add_CellValidating({param($s,$e)
        if($rg.Columns[$e.ColumnIndex].Name -ne 'Time'){return}
        $v=[string]$e.FormattedValue;if(-not $v){return}
        $d=[datetime]::MinValue
        if(-not [datetime]::TryParse($v,[ref]$d)){$e.Cancel=$true;$status.ForeColor=$Pal.Red;$status.Text='Time must be a date and time, for example 2026-11-02 16:19:00'}
        else{$status.ForeColor=$Pal.Muted}})
    $rg.add_CellEndEdit({param($s,$e) try{if($rg.Columns[$e.ColumnIndex].Name -eq 'Time'){$cell=$rg.Rows[$e.RowIndex].Cells[$e.ColumnIndex];$d=[datetime]::Parse([string]$cell.Value);$cell.Value=$d.ToString('yyyy-MM-dd HH:mm:ss')}}catch{}})
    $saveRecords={if($ui.Records -and $ui.Session){$rg.EndEdit();Save-Table $ui.Records (Join-Path $ui.Session 'reviewed.csv');$status.ForeColor=$Pal.Teal;$status.Text='Saved the checked records.'}}
    $bSave2.add_Click($saveRecords)

    # ---- Tab 3 ----
    $t3.Controls.Add((New-L 'List the IP addresses, phone numbers and email addresses you already know, so the timeline can label them. Trust: Trusted = the real organization; Ours = our staff, office or home; Attacker = attacker or fake caller; Suspicious; Unknown. Ranges like 203.0.113.0/16 work for IPs.' 14 10 1120 40 9 $false $Pal.Muted))
    $kg=New-Grid 14 54 1120 460;$kg.AutoGenerateColumns=$false;$kg.AllowUserToAddRows=$true;$t3.Controls.Add($kg)
    foreach($n in @('Value','Type','Label','Trust','Note')){
        if($n -in 'Type','Trust'){$c=New-Object System.Windows.Forms.DataGridViewComboBoxColumn;foreach($v in $(if($n -eq 'Type'){@('IP','Phone','Email','Domain','Other')}else{@('Trusted','Ours','Attacker','Suspicious','Unknown')})){[void]$c.Items.Add($v)};$c.FlatStyle='Flat';$c.Width=120}
        else{$c=New-Object System.Windows.Forms.DataGridViewTextBoxColumn;$c.Width=$(if($n -eq 'Note'){380}elseif($n -eq 'Label'){300}else{180})}
        $c.Name=$n;$c.DataPropertyName=$n;$c.HeaderText=$n;[void]$kg.Columns.Add($c)
    }
    $kp=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) 'case\known-values.csv'
    $ui.Known=ConvertTo-Table @(if(Test-Path -LiteralPath $kp){Import-Csv -LiteralPath $kp | Where-Object {$_.Value -and ([string]$_.Value) -notmatch '^\s*#'}}) @('Value','Type','Label','Trust','Note')
    $kg.DataSource=$ui.Known
    $kg.add_DataError({param($s,$e) $e.ThrowException=$false})
    $bUnk=New-B 'Add values from the records that are not listed' 14 526 360;$bUnk.Anchor='Bottom,Left';$t3.Controls.Add($bUnk)
    $bLoadK=New-B 'Load a list...' 382 526 140;$bLoadK.Anchor='Bottom,Left';$t3.Controls.Add($bLoadK)
    $bSaveDef=New-B 'Save as this drive''s default list' 774 526 230;$bSaveDef.Anchor='Bottom,Right';$t3.Controls.Add($bSaveDef)
    $bSaveK=New-B 'Save' 1012 526 122 $true;$bSaveK.Anchor='Bottom,Right';$t3.Controls.Add($bSaveK)
    $bUnk.add_Click({
        if(-not $ui.Records){$status.Text='Read the files first.';return}
        $have=@{};foreach($dr in $ui.Known.Rows){if($dr.RowState -ne 'Deleted'){$v=[string]$dr['Value'];$have[$v.ToLowerInvariant()]=1;$p=Get-EvPhone $v;if($p){$have[$p]=1}}}
        $n=0
        foreach($dr in $ui.Records.Rows){
            if($dr.RowState -eq 'Deleted'){continue}
            foreach($pair in @(@([string]$dr['IP'],'IP'),@([string]$dr['Number'],'Phone'))){
                $v=$pair[0];if(-not $v){continue};$key=if($pair[1] -eq 'Phone'){Get-EvPhone $v}else{$v.ToLowerInvariant()}
                if(-not $key -or $have.ContainsKey($key)){continue};$have[$key]=1
                $nr=$ui.Known.NewRow();$nr['Value']=$v;$nr['Type']=$pair[1];$nr['Label']='';$nr['Trust']='Unknown';$nr['Note']=('first seen '+[string]$dr['Time']+' in '+[string]$dr['SourceFile']);$ui.Known.Rows.Add($nr);$n++
            }
        }
        $status.ForeColor=$Pal.Muted;$status.Text=[string]$n+' values added. Give each a label and trust level, then Save.'})
    $bLoadK.add_Click({$d=New-Object System.Windows.Forms.OpenFileDialog;$d.Filter='CSV (Value,Type,Label,Trust,Note)|*.csv';if($d.ShowDialog($form) -eq 'OK'){foreach($r in @(Import-Csv -LiteralPath $d.FileName)){$nr=$ui.Known.NewRow();foreach($c2 in @('Value','Type','Label','Trust','Note')){$nr[$c2]=[string](Get-EvProp $r $c2 '')};if(-not $nr['Trust']){$nr['Trust']='Unknown'};$ui.Known.Rows.Add($nr)}}})
    $saveKnown={$kg.EndEdit();if($ui.Session){Save-Table $ui.Known (Join-Path $ui.Session 'known-values.csv')};$status.ForeColor=$Pal.Teal;$status.Text='Known values saved for this review.'}
    $bSaveK.add_Click($saveKnown)
    $bSaveDef.add_Click({$kg.EndEdit();Save-Table $ui.Known $kp;& $saveKnown;$status.Text='Saved as the default list on this drive (case\known-values.csv) and for this review.'})

    # ---- Tab 4 ----
    $t4.Controls.Add((New-L 'Add this tool''s own records from the computer (optional). Pick earlier IT health checks, usage timelines or incident traces from the Reports folder:' 14 12 1100 22 9.5))
    $runs=New-Object System.Windows.Forms.CheckedListBox;$runs.Location=New-Object System.Drawing.Point 14,40;$runs.Size=New-Object System.Drawing.Size 760,300;$runs.CheckOnClick=$true;$t4.Controls.Add($runs)
    $rep=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) 'Reports'
    foreach($d in @(Get-ChildItem -LiteralPath $rep -Directory -ErrorAction SilentlyContinue | Where-Object {$_.Name -match '^(Health|Usage|Case)_'} | Sort-Object LastWriteTime -Descending)){[void]$runs.Items.Add($d.FullName)}
    $bBrowse=New-B 'Add another folder...' 784 40 200;$t4.Controls.Add($bBrowse)
    $bBrowse.add_Click({$d=New-Object System.Windows.Forms.FolderBrowserDialog;if($d.ShowDialog($form) -eq 'OK'){$i=$runs.Items.Add($d.SelectedPath);$runs.SetItemChecked($i,$true)}})
    $t4.Controls.Add((New-L 'Match records within' 14 356 160 22 9.5));$win=New-Object System.Windows.Forms.NumericUpDown;$win.Location=New-Object System.Drawing.Point 176,354;$win.Width=70;$win.Minimum=1;$win.Maximum=240;$win.Value=15;$t4.Controls.Add($win);$t4.Controls.Add((New-L 'minutes (statements marked approximate get twice this)' 252 356 500 22 9.5 $false $Pal.Muted))
    $bBuild=New-B 'Build the timeline' 14 400 200 $true;$t4.Controls.Add($bBuild)
    $bOpen=New-B 'Open report' 224 400 140;$bOpen.Enabled=$false;$t4.Controls.Add($bOpen)
    $bFolder=New-B 'Open folder' 372 400 140;$bFolder.Enabled=$false;$t4.Controls.Add($bFolder)
    $bCase=New-B 'Use these records in the incident trace' 14 450 340;$t4.Controls.Add($bCase)
    $t4.Controls.Add((New-L 'Writes the checked sign-ins to case\bank-sessions.csv, statements to case\statements.csv and "Ours" IPs to case\known-locations.csv (the old files are kept as .bak).' 362 452 760 40 8.5 $false $Pal.Muted))

    # ---- running the worker ----
    $start={param([string]$Mode)
        $ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        Remove-Item -LiteralPath (Join-Path $ui.Session 'progress.json') -ErrorAction SilentlyContinue
        $ui.Mode=$Mode;$ui.Process=Start-Process -FilePath $ps -ArgumentList @('-NoProfile','-STA','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File',('"'+(Join-Path $here 'Evidence-Run.ps1')+'"'),'-SessionDir',('"'+$ui.Session+'"'),('-'+$Mode)) -WindowStyle Hidden -PassThru
        $bRead.Enabled=$false;$bBuild.Enabled=$false;$bar.Value=0;$status.ForeColor=$Pal.Muted;$status.Text='Starting...';$timer.Start()}
    $bRead.add_Click({
        $fg.EndEdit()
        if($fg.Rows.Count -eq 0){$status.ForeColor=$Pal.Red;$status.Text='Add at least one file.';return}
        $case=$caseBox.Text.Trim();if(-not $case){$case='Evidence'}
        $ui.Session=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$here}) ('Reports\Evidence_'+($case -replace '[^A-Za-z0-9]+','_').Trim('_')+'_'+(Get-Date).ToString('yyyyMMdd_HHmmss'))
        $srcDir=Join-Path $ui.Session 'sources';[void](New-Item -ItemType Directory -Force -Path $srcDir)
        $files=@();$used=@{}
        foreach($r in $fg.Rows){
            $p=[string]$r.Cells['Path'].Value;$name=[IO.Path]::GetFileName($p);$base=[IO.Path]::GetFileNameWithoutExtension($name);$ext=[IO.Path]::GetExtension($name);$i=1
            while($used.ContainsKey($name.ToLowerInvariant())){$i++;$name=$base+'_'+$i+$ext};$used[$name.ToLowerInvariant()]=1
            Copy-Item -LiteralPath $p -Destination (Join-Path $srcDir $name)
            $files+=[pscustomobject]@{Name=$name;Original=$p;Kind=$kindNames[[string]$r.Cells['Kind'].Value];Zone=[string]$r.Cells['Zone'].Value;Engine=[string]$r.Cells['Engine'].Value;Person=[string]$r.Cells['Person'].Value}
        }
        $sess=[pscustomobject]@{Case=$case;Examiner=$examBox.Text.Trim();Files=$files;WindowMinutes=[int]$win.Value;ComputerFolders=@()}
        [IO.File]::WriteAllText((Join-Path $ui.Session 'session.json'),($sess|ConvertTo-Json -Depth 4),(New-Object Text.UTF8Encoding $false))
        Save-Table $ui.Known (Join-Path $ui.Session 'known-values.csv')
        & $start 'Extract'})
    $bBuild.add_Click({
        if(-not $ui.Session){$status.ForeColor=$Pal.Red;$status.Text='Read the files first (tab 1).';return}
        & $saveRecords;& $saveKnown
        $sp=Join-Path $ui.Session 'session.json';$sess=Get-Content -LiteralPath $sp -Raw | ConvertFrom-Json
        $sess.WindowMinutes=[int]$win.Value;$sess.ComputerFolders=@($runs.CheckedItems | ForEach-Object {[string]$_});$sess.Case=$(if($caseBox.Text.Trim()){$caseBox.Text.Trim()}else{$sess.Case});$sess.Examiner=$examBox.Text.Trim()
        [IO.File]::WriteAllText($sp,($sess|ConvertTo-Json -Depth 4),(New-Object Text.UTF8Encoding $false))
        & $start 'Build'})
    $bCase.add_Click({
        if(-not $ui.Records){$status.ForeColor=$Pal.Red;$status.Text='Read and check the files first.';return}
        & $saveRecords;& $saveKnown
        $recs=@(Read-EvRecordsCsv (Join-Path $ui.Session 'reviewed.csv'));$known=@(Read-EvKnown (Join-Path $ui.Session 'known-values.csv'))
        $done=@(Export-EvToCase $recs $known $here)
        $status.ForeColor=$Pal.Teal;$status.Text=$(if($done.Count){'Written for the incident trace: '+($done -join ', ')}else{'Nothing to write: no checked sign-ins or statements with times.'})})
    $bOpen.add_Click({if($ui.Report -and (Test-Path -LiteralPath $ui.Report)){Start-Process -FilePath $ui.Report}})
    $bFolder.add_Click({if($ui.Report){Start-Process -FilePath explorer.exe -ArgumentList ('"'+(Split-Path $ui.Report -Parent)+'"')}elseif($ui.Session){Start-Process -FilePath explorer.exe -ArgumentList ('"'+$ui.Session+'"')}})
    $timer=New-Object System.Windows.Forms.Timer;$timer.Interval=800
    $timer.add_Tick({
        $pf=Join-Path $ui.Session 'progress.json'
        if(Test-Path -LiteralPath $pf){
            try{
                $pr=Get-Content -LiteralPath $pf -Raw | ConvertFrom-Json
                $bar.Value=[int][Math]::Min(100,[Math]::Max(0,[double]$pr.Percent));$status.Text=[string]$pr.Text
                if($pr.Done){
                    $timer.Stop();$bRead.Enabled=$true;$bBuild.Enabled=$true
                    if($pr.Error){$bar.Value=0;$status.ForeColor=$Pal.Red;$status.Text='Stopped: '+$pr.Error+' (see run-log.txt)';return}
                    $status.ForeColor=$Pal.Teal
                    if($ui.Mode -eq 'Extract'){
                        $rows=@(Import-Csv -LiteralPath (Join-Path $ui.Session 'extracted.csv'))
                        $ui.Records=ConvertTo-Table $rows @($script:EvColumns.Keys)
                        $rg.DataSource=$ui.Records;$tabs.SelectedTab=$t2
                    }else{$ui.Report=[string]$pr.Report;$bOpen.Enabled=$true;$bFolder.Enabled=$true;try{Start-Process -FilePath $ui.Report}catch{}}
                }
            }catch{}
        }
        if($ui.Process -and $ui.Process.HasExited -and -not (Test-Path -LiteralPath $pf)){$timer.Stop();$bRead.Enabled=$true;$bBuild.Enabled=$true;$status.ForeColor=$Pal.Red;$status.Text='The worker stopped before it started. See run-log.txt in '+$ui.Session}
    })
    $rg.add_DataError({param($s,$e) $e.ThrowException=$false})
    [void]$form.ShowDialog()
}catch{
    try{Add-Type -AssemblyName System.Windows.Forms;[void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message,'Evidence timeline','OK','Error')}catch{Write-Error $_}
}
