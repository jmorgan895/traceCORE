#requires -Version 5.1
# traceCORE 7.2 - Settings: third-party components (included, from Windows, or get-and-link), general settings,
# and licences. Opened from the start window.
[CmdletBinding()]
param([string]$Tab='Components')
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
$here=[IO.Path]::GetDirectoryName($PSCommandPath)
. (Join-Path $here 'V72-Diag.ps1');$null=Start-RarLog 'SettingsWindow';Register-RarWindowErrors
try{
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()
    . (Join-Path $here 'V72-Components.ps1')

    $ink=[System.Drawing.Color]::Black;$muted=[System.Drawing.ColorTranslator]::FromHtml('#3C3C43');$accent=[System.Drawing.ColorTranslator]::FromHtml('#0A6CDB')
    $ground=[System.Drawing.ColorTranslator]::FromHtml('#F2F2F7');$white=[System.Drawing.Color]::White;$sep=[System.Drawing.ColorTranslator]::FromHtml('#C6C6C8')
    $green=[System.Drawing.ColorTranslator]::FromHtml('#248A3D');$amber=[System.Drawing.ColorTranslator]::FromHtml('#8A4B00')
    $ui='Segoe UI';$font=New-Object System.Drawing.Font $ui,10;$bold=New-Object System.Drawing.Font $ui,10,([System.Drawing.FontStyle]::Bold)
    function New-Label([string]$Text,[int]$X,[int]$Y,[int]$W,[int]$H=22,$Font=$null,$Color=$null){$l=New-Object System.Windows.Forms.Label;$l.Text=$Text;$l.Location=New-Object System.Drawing.Point $X,$Y;$l.Size=New-Object System.Drawing.Size $W,$H;if($Font){$l.Font=$Font};if($Color){$l.ForeColor=$Color};$l.BackColor=[System.Drawing.Color]::Transparent;$l}
    function New-Button([string]$Text,[int]$X,[int]$Y,[int]$W,[bool]$Primary=$false){$b=New-Object System.Windows.Forms.Button;$b.Text=$Text;$b.Location=New-Object System.Drawing.Point $X,$Y;$b.Size=New-Object System.Drawing.Size $W,36;$b.FlatStyle='Flat';$b.FlatAppearance.BorderSize=$(if($Primary){0}else{1});$b.FlatAppearance.BorderColor=$sep;$b.BackColor=$(if($Primary){$accent}else{$white});$b.ForeColor=$(if($Primary){$white}else{$ink});if($Primary){$b.Font=$bold};$b.Cursor='Hand';$b}
    function Show-Message([string]$Text,[string]$Icon='Information'){[void][System.Windows.Forms.MessageBox]::Show($Text,'traceCORE settings','OK',$Icon)}

    $form=New-Object System.Windows.Forms.Form;$form.Text='traceCORE 7.2 - Settings';$form.Font=$font;$form.BackColor=$ground
    $form.AutoScaleMode='Dpi';$form.StartPosition='CenterScreen';$form.ClientSize=New-Object System.Drawing.Size 1120,720;$form.MinimumSize=New-Object System.Drawing.Size 980,640
    $ico=Join-Path $here 'build\traceCORE.ico';if(Test-Path -LiteralPath $ico){try{$form.Icon=New-Object System.Drawing.Icon $ico}catch{}}
    $tabs=New-Object System.Windows.Forms.TabControl;$tabs.Dock='Fill';$tabs.Padding=New-Object System.Drawing.Point 16,6
    $tComp=New-Object System.Windows.Forms.TabPage 'Components';$tGen=New-Object System.Windows.Forms.TabPage 'General';$tLic=New-Object System.Windows.Forms.TabPage 'Licences'
    foreach($t in @($tComp,$tGen,$tLic)){$t.BackColor=$ground;[void]$tabs.TabPages.Add($t)}
    $form.Controls.Add($tabs)

    # ================= Components =================
    $tComp.Controls.Add((New-Label 'Third-party components' 20 16 600 30 (New-Object System.Drawing.Font $ui,15,([System.Drawing.FontStyle]::Bold))))
    $tComp.Controls.Add((New-Label 'Some makers do not allow their programs to be shipped with other tools. Get those from the maker and link them here; traceCORE checks the maker''s signature every time before it runs one.' 20 50 1060 40 $null $muted))
    $list=New-Object System.Windows.Forms.ListView;$list.View='Details';$list.FullRowSelect=$true;$list.HideSelection=$false;$list.MultiSelect=$false;$list.HeaderStyle='Nonclickable'
    $list.Location=New-Object System.Drawing.Point 20,96;$list.Size=New-Object System.Drawing.Size 640,560;$list.Anchor='Top,Left,Bottom';$list.BorderStyle='None';$list.BackColor=$white
    foreach($c in @(@('Component',300),@('Status',130),@('Licence',190))){[void]$list.Columns.Add($c[0],$c[1])}
    $grpNames=[ordered]@{GetAndLink='Get from the maker and link';Included='Included with traceCORE';Windows='Provided by Windows';BuildTools='Only on the PC where you build'}
    $groups=@{};foreach($k in $grpNames.Keys){$g=New-Object System.Windows.Forms.ListViewGroup $k,$grpNames[$k];[void]$list.Groups.Add($g);$groups[$k]=$g}
    $tComp.Controls.Add($list)

    $panel=New-Object System.Windows.Forms.Panel;$panel.Location=New-Object System.Drawing.Point 676,96;$panel.Size=New-Object System.Drawing.Size 424,560;$panel.Anchor='Top,Left,Right,Bottom';$panel.BackColor=$white;$panel.AutoScroll=$true
    $tComp.Controls.Add($panel)
    $pName=New-Label '' 18 16 390 48 (New-Object System.Drawing.Font $ui,12,([System.Drawing.FontStyle]::Bold));$panel.Controls.Add($pName)
    $pStatus=New-Label '' 18 66 390 22 $bold;$panel.Controls.Add($pStatus)
    $pDetail=New-Label '' 18 90 390 44 $null $muted;$panel.Controls.Add($pDetail)
    # 7.2: a scrolling box, because each tool now lists every program in it, the step that uses it, what it reads and what you get.
    $pBody=New-Object System.Windows.Forms.TextBox;$pBody.Multiline=$true;$pBody.ReadOnly=$true;$pBody.ScrollBars='Vertical';$pBody.BorderStyle='None';$pBody.BackColor=$white;$pBody.Location=New-Object System.Drawing.Point 18,140;$pBody.Size=New-Object System.Drawing.Size 390,190;$pBody.TabStop=$false;$panel.Controls.Add($pBody)
    $bGet=New-Button 'Get it from the maker' 18 340 186;$bDown=New-Button 'Download for me' 212 340 192 $true
    $bLink=New-Button 'Link files...' 18 384 186;$bFolder=New-Button 'Link a folder...' 212 384 192
    $bUnlink=New-Button 'Unlink' 18 428 186;$bLicence=New-Button 'Open licence' 212 428 192
    foreach($b in @($bGet,$bDown,$bLink,$bFolder,$bUnlink,$bLicence)){$panel.Controls.Add($b)}
    $pNote=New-Label '' 18 474 390 70 $null $muted;$panel.Controls.Add($pNote)
    $script:rows=@();$script:sel=$null

    function Show-Components([string]$KeepId=''){
        $list.BeginUpdate();$list.Items.Clear()
        $script:rows=@(Get-TcComponentStatus)
        foreach($r in $script:rows){
            $it=New-Object System.Windows.Forms.ListViewItem $r.Name;[void]$it.SubItems.Add($r.Status);[void]$it.SubItems.Add($r.Licence);$it.Tag=$r.Id;$it.Group=$groups[$r.Policy];$it.UseItemStyleForSubItems=$false
            $it.SubItems[1].ForeColor=$(switch($r.Status){'Ready'{$green}'Included'{$green}'On this PC'{$green}'Not linked'{$amber}'Partly linked'{$amber}'Changed'{[System.Drawing.Color]::Firebrick}'Missing'{[System.Drawing.Color]::Firebrick}default{$muted}})
            [void]$list.Items.Add($it)
            if($KeepId -and $r.Id -eq $KeepId){$it.Selected=$true}
        }
        $list.EndUpdate()
        if(-not $list.SelectedItems.Count -and $list.Items.Count){$first=@($list.Items | Where-Object {$_.Group -eq $groups['GetAndLink']});if($first.Count){$first[0].Selected=$true}else{$list.Items[0].Selected=$true}}
    }
    function Show-Detail {
        if(-not $list.SelectedItems.Count){return}
        $id=[string]$list.SelectedItems[0].Tag;$r=@($script:rows | Where-Object {$_.Id -eq $id})[0];$script:sel=$r;$c=$r.Item
        $pName.Text=$r.Name;$pStatus.Text=$r.Status;$pStatus.ForeColor=$list.SelectedItems[0].SubItems[1].ForeColor;$pDetail.Text=$r.Detail
        $nl=[Environment]::NewLine
        $body=$r.Purpose+$nl+'Used by: '+$r.UsedBy
        if($c.PSObject.Properties['parts'] -and @($c.parts).Count){
            $body+=($nl+$nl+'WHAT EACH PART DOES')
            foreach($pt in @($c.parts)){$body+=($nl+$nl+[string]$pt.part+$nl+'  Step: '+[string]$pt.step+$nl+'  Reads: '+[string]$pt.reads+$nl+'  You get: '+[string]$pt.gives)}
        }
        $body+=($nl+$nl+'Made by '+$r.Maker+$nl+'Licence: '+$r.Licence)
        if($c.PSObject.Properties['why'] -and $c.why){$body+=($nl+$nl+[string]$c.why)}
        $pBody.Text=$body;$pBody.SelectionStart=0;$pBody.ScrollToCaret()
        $link=($r.Policy -eq 'GetAndLink');$set=Get-TcSettings
        $bGet.Visible=[bool]$r.Page;$bGet.Text=$(if($link){'Get it from '+(($r.Maker -split ' ')[0])}else{'Maker''s page'})
        $bDown.Visible=($link -and [bool]$set.AllowDownloads);$bLink.Visible=$link;$bFolder.Visible=$link;$bUnlink.Visible=($link -and $r.Status -ne 'Not linked')
        $bLicence.Visible=[bool](($c.PSObject.Properties['notice'] -and $c.notice) -or ($c.PSObject.Properties['terms'] -and $c.terms))
        $pNote.Text=$(if($link){'Download for me fetches each program straight from '+(($r.Maker -split ' ')[0])+' after you accept its terms. On a PC without internet, download the ZIP on another computer and use Link files.'}elseif($r.Policy -eq 'BuildTools'){'Not needed on the computers you examine.'}else{''})
    }
    function Confirm-Terms($C){
        $d=New-Object System.Windows.Forms.Form;$d.Text=('Licence terms - '+$C.name);$d.Font=$font;$d.ClientSize=New-Object System.Drawing.Size 560,250;$d.StartPosition='CenterParent';$d.FormBorderStyle='FixedDialog';$d.MaximizeBox=$false;$d.MinimizeBox=$false;$d.BackColor=$white
        $d.Controls.Add((New-Label ($C.name+' is made by '+$C.maker+' and is not part of traceCORE. To use it you accept the maker''s own licence terms. traceCORE only checks each program''s signature and records where it came from; it does not change the programs.') 20 18 520 80))
        $ll=New-Object System.Windows.Forms.LinkLabel;$ll.Text='Read the licence terms';$ll.Location=New-Object System.Drawing.Point 20,104;$ll.AutoSize=$true;$ll.LinkColor=$accent;$ll.add_LinkClicked({try{Start-Process ([string]$C.terms)}catch{}});$d.Controls.Add($ll)
        $cb=New-Object System.Windows.Forms.CheckBox;$cb.Text=('I accept the '+$C.maker+' licence terms');$cb.Location=New-Object System.Drawing.Point 20,140;$cb.Size=New-Object System.Drawing.Size 500,26;$d.Controls.Add($cb)
        $ok=New-Button 'Continue' 300 190 120 $true;$ok.Enabled=$false;$ok.DialogResult='OK';$cn=New-Button 'Cancel' 430 190 110;$cn.DialogResult='Cancel'
        $cb.add_CheckedChanged({$ok.Enabled=$cb.Checked});$d.Controls.Add($ok);$d.Controls.Add($cn);$d.AcceptButton=$ok;$d.CancelButton=$cn
        $res=$d.ShowDialog($form);if($res -eq 'OK'){Write-RarLog 'Info' 'Components' ('Licence terms accepted for '+$C.name+': '+$C.terms)};return ($res -eq 'OK')
    }
    function Show-LinkResult($R){
        $t='Linked: '+$(if(@($R.Linked).Count){@($R.Linked) -join ', '}else{'nothing'})
        if(@($R.Refused).Count){$t+=([Environment]::NewLine+'Refused (signature): '+(@($R.Refused) -join ', '))}
        if($R.PSObject.Properties['DownloadFailed'] -and @($R.DownloadFailed).Count){$t+=([Environment]::NewLine+'Could not download: '+(@($R.DownloadFailed) -join '; '))}
        if(@($R.Missing).Count){$t+=([Environment]::NewLine+'Still missing: '+(@($R.Missing) -join ', '))}
        Show-Message $t $(if(@($R.Refused).Count){'Warning'}else{'Information'})
    }
    $list.add_SelectedIndexChanged({Show-Detail})
    $bGet.add_Click({if($script:sel){try{Start-Process ([string]$script:sel.Page)}catch{Show-Message $_.Exception.Message 'Warning'}}})
    $bLicence.add_Click({if(-not $script:sel){return};$c=$script:sel.Item;if($c.PSObject.Properties['notice'] -and $c.notice){$p=Join-Path $here ([string]$c.notice);if(Test-Path -LiteralPath $p){Start-Process -FilePath $p;return}};if($c.PSObject.Properties['terms'] -and $c.terms){Start-Process ([string]$c.terms)}})
    $bDown.add_Click({
        if(-not $script:sel){return};$c=$script:sel.Item;if(-not (Confirm-Terms $c)){return}
        $form.Cursor='WaitCursor'
        try{$r=Invoke-RarStep ('Download '+$c.name) {Invoke-TcComponentDownload -Id $c.id -TermsAccepted};Show-LinkResult $r}catch{Write-RarError $_ 'Download component';Show-Message ('Download did not finish: '+$_.Exception.Message) 'Warning'}finally{$form.Cursor='Default'}
        Show-Components $c.id
    })
    $bLink.add_Click({
        if(-not $script:sel){return};$c=$script:sel.Item
        $ofd=New-Object System.Windows.Forms.OpenFileDialog;$ofd.Title=('Choose the '+$c.name+' you downloaded (the ZIP or the programs)');$ofd.Filter='The maker''s ZIP or programs|*.zip;*.exe|All files|*.*';$ofd.Multiselect=$true
        if($ofd.ShowDialog($form) -ne 'OK'){return};if(-not (Confirm-Terms $c)){return}
        try{$r=Invoke-RarStep ('Link '+$c.name) {Add-TcComponentFiles -Id $c.id -Paths $ofd.FileNames -Source ('Files chosen: '+(@($ofd.FileNames | ForEach-Object {[IO.Path]::GetFileName($_)}) -join ', ')) -TermsAccepted};Show-LinkResult $r}catch{Write-RarError $_ 'Link component';Show-Message $_.Exception.Message 'Warning'}
        Show-Components $c.id
    })
    $bFolder.add_Click({
        if(-not $script:sel){return};$c=$script:sel.Item
        $fb=New-Object System.Windows.Forms.FolderBrowserDialog;$fb.Description=('Choose the folder that holds the '+$c.name)
        if($fb.ShowDialog($form) -ne 'OK'){return};if(-not (Confirm-Terms $c)){return}
        try{$r=Add-TcComponentFiles -Id $c.id -Paths @($fb.SelectedPath) -Source ('Folder: '+$fb.SelectedPath) -TermsAccepted;Show-LinkResult $r}catch{Write-RarError $_ 'Link component';Show-Message $_.Exception.Message 'Warning'}
        Show-Components $c.id
    })
    $bUnlink.add_Click({
        if(-not $script:sel){return};$c=$script:sel.Item
        if([System.Windows.Forms.MessageBox]::Show(('Remove the linked '+$c.name+' from this drive? The checks that need it will be skipped.'),'Unlink','YesNo','Question') -ne 'Yes'){return}
        try{Remove-TcComponent -Id $c.id}catch{Show-Message $_.Exception.Message 'Warning'};Show-Components $c.id
    })

    # ================= General =================
    $tGen.Controls.Add((New-Label 'General' 20 16 600 30 (New-Object System.Drawing.Font $ui,15,([System.Drawing.FontStyle]::Bold))))
    $tGen.Controls.Add((New-Label 'Saved in settings.json next to traceCORE.exe, so they travel with this drive.' 20 50 900 24 $null $muted))
    $card=New-Object System.Windows.Forms.Panel;$card.Location=New-Object System.Drawing.Point 20,86;$card.Size=New-Object System.Drawing.Size 760,470;$card.BackColor=$white;$tGen.Controls.Add($card)
    $set=Get-TcSettings;$ctl=@{};$y=20
    $row={param([string]$Key,[string]$Label,$Control) $card.Controls.Add((New-Label $Label 20 ($y+4) 260));$Control.Location=New-Object System.Drawing.Point 290,$y;$card.Controls.Add($Control);$ctl[$Key]=$Control}
    $tb=New-Object System.Windows.Forms.TextBox;$tb.Size=New-Object System.Drawing.Size 440,26;$tb.Text=[string]$set.Organization;& $row 'Organization' 'Organization (reports and new cases)' $tb;$y+=44
    $tb=New-Object System.Windows.Forms.TextBox;$tb.Size=New-Object System.Drawing.Size 440,26;$tb.Text=[string]$set.Examiner;& $row 'Examiner' 'Examiner name' $tb;$y+=44
    $cz=New-Object System.Windows.Forms.ComboBox;$cz.DropDownStyle='DropDownList';$cz.Size=New-Object System.Drawing.Size 440,26;[void]$cz.Items.Add('This computer''s time zone');foreach($z in [TimeZoneInfo]::GetSystemTimeZones()){[void]$cz.Items.Add($z.Id)};if($set.CaseTimeZone -and $cz.Items.Contains([string]$set.CaseTimeZone)){$cz.SelectedItem=[string]$set.CaseTimeZone}else{$cz.SelectedIndex=0};& $row 'CaseTimeZone' 'Time zone for new cases' $cz;$y+=44
    $nd=New-Object System.Windows.Forms.NumericUpDown;$nd.Minimum=1;$nd.Maximum=365;$nd.Value=[decimal][int]$set.HealthDays;$nd.Size=New-Object System.Drawing.Size 100,26;& $row 'HealthDays' 'IT health check looks back (days)' $nd;$y+=44
    $nl=New-Object System.Windows.Forms.NumericUpDown;$nl.Minimum=7;$nl.Maximum=3650;$nl.Value=[decimal][int]$set.LogDays;$nl.Size=New-Object System.Drawing.Size 100,26;& $row 'LogDays' 'Keep run logs for (days)' $nl;$y+=44
    $c1=New-Object System.Windows.Forms.CheckBox;$c1.Text='Open the report when a run finishes';$c1.Size=New-Object System.Drawing.Size 440,26;$c1.Checked=[bool]$set.OpenReportWhenDone;& $row 'OpenReportWhenDone' 'Reports' $c1;$y+=44
    $c2=New-Object System.Windows.Forms.CheckBox;$c2.Text='Allow "Download for me" for third-party components';$c2.Size=New-Object System.Drawing.Size 440,26;$c2.Checked=[bool]$set.AllowDownloads;& $row 'AllowDownloads' 'Internet' $c2;$y+=36
    $card.Controls.Add((New-Label 'Turn this off for drives that must never reach the internet; Link files still works.' 290 $y 440 40 $null $muted));$y+=56
    $bSaveGen=New-Button 'Save' 290 $y 140 $true;$card.Controls.Add($bSaveGen)
    $bSaveGen.add_Click({
        $s=Get-TcSettings
        $s.Organization=$ctl.Organization.Text.Trim();$s.Examiner=$ctl.Examiner.Text.Trim()
        $s.CaseTimeZone=$(if($ctl.CaseTimeZone.SelectedIndex -le 0){''}else{[string]$ctl.CaseTimeZone.SelectedItem})
        $s.HealthDays=[int]$ctl.HealthDays.Value;$s.LogDays=[int]$ctl.LogDays.Value;$s.OpenReportWhenDone=$ctl.OpenReportWhenDone.Checked;$s.AllowDownloads=$ctl.AllowDownloads.Checked
        try{Save-TcSettings $s;Show-Message 'Settings saved.';Show-Detail}catch{Show-Message ('Not saved: '+$_.Exception.Message) 'Warning'}
    })

    # ================= Licences =================
    $tLic.Controls.Add((New-Label 'Licences' 20 16 600 30 (New-Object System.Drawing.Font $ui,15,([System.Drawing.FontStyle]::Bold))))
    $tLic.Controls.Add((New-Label 'traceCORE is (c) 2026 Elemental Enterprise. The parts below belong to their makers and are used under their own licences.' 20 50 1000 24 $null $muted))
    try{$edi=Get-Content -LiteralPath (Join-Path $here 'edition.json') -Raw -ErrorAction Stop | ConvertFrom-Json;if($edi.Edition -eq 'Internal'){$nl=New-Label ([string]$edi.Notice) 300 612 780 44 $bold ([System.Drawing.Color]::Firebrick);$nl.Anchor='Bottom,Left,Right';$tLic.Controls.Add($nl)}}catch{}
    $txt=New-Object System.Windows.Forms.TextBox;$txt.Multiline=$true;$txt.ReadOnly=$true;$txt.ScrollBars='Vertical';$txt.Font=New-Object System.Drawing.Font 'Consolas',9.5;$txt.BackColor=$white;$txt.BorderStyle='None'
    $txt.Location=New-Object System.Drawing.Point 20,86;$txt.Size=New-Object System.Drawing.Size 1060,520;$txt.Anchor='Top,Left,Right,Bottom';$tLic.Controls.Add($txt)
    $bOpenNotices=New-Button 'Open THIRD-PARTY-NOTICES.txt' 20 616 260;$bOpenNotices.Anchor='Bottom,Left';$tLic.Controls.Add($bOpenNotices)
    $notices=Join-Path $here 'THIRD-PARTY-NOTICES.txt'
    $loadNotices={try{if(-not (Test-Path -LiteralPath $notices)){Write-TcThirdPartyNotices $notices};$txt.Text=(Get-Content -LiteralPath $notices -Raw) -replace "(?<!`r)`n","`r`n"}catch{$txt.Text=('Could not read the notices: '+$_.Exception.Message)}}
    $bOpenNotices.add_Click({try{Start-Process -FilePath $notices}catch{}})

    $tabs.add_SelectedIndexChanged({if($tabs.SelectedTab -eq $tLic){& $loadNotices}})
    $form.add_Shown({Show-Components;switch($Tab){'General'{$tabs.SelectedTab=$tGen}'Licences'{$tabs.SelectedTab=$tLic}default{}}})
    [void]$form.ShowDialog()
    Close-RarLog 'closed'
}catch{
    Write-RarError $_ 'Settings window'
    try{[void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message,'traceCORE settings','OK','Error')}catch{Write-Error $_}
}
