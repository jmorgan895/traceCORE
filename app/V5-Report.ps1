# v5: master report pieces (what was checked, enhanced findings, combined timeline, appendices). Dot-sourced.

function Add-V5ToModel {
    param($Model,$F)
    $Model.Version='5.0'
    $Model | Add-Member NoteProperty Forensic $F -Force
    foreach($m in @($F.Modules | Where-Object {$_.Status -notin @('Done')})){$Model.Gaps=@(@('v5 '+$m.Name+': '+$m.Status+'. '+$m.Detail)+@($Model.Gaps))}
    if($F.Status -ne 'Collected' -and $F.Detail){$Model.Gaps=@(@('v5 forensic modules: '+$F.Detail)+@($Model.Gaps))}
    $Model | Add-Member NoteProperty CombinedTimeline @(Get-V5CombinedTimeline $Model) -Force
    return $Model
}

function Get-V5CombinedTimeline {
    # One row per date and time from every source. Bank/laptop/RSA rows come from the v4.5 key timeline.
    param($Model)
    $rows=New-Object 'System.Collections.Generic.List[object]'
    $start=$null;$end=$null
    try{$start=[datetime]::Parse($Model.Meta.StartUtc).ToLocalTime();$end=[datetime]::Parse($Model.Meta.EndUtc).ToLocalTime()}catch{}
    $parse={param($s) $v=[datetime]::MinValue;foreach($f in @('yyyy-MM-dd HH:mm:ss','yyyy-MM-dd HH:mm')){if([datetime]::TryParseExact([string]$s,$f,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$v)){return $v}};return $null}
    if($Model.PSObject.Properties['RsaReview'] -and $Model.RsaReview -and $Model.RsaReview.PSObject.Properties['KeyTimeline']){
        foreach($k in @($Model.RsaReview.KeyTimeline)){
            $t=& $parse $k.TimeLocal;if(-not $t){continue}
            $what=[string]$k.What;$det=[string]$k.Detail
            $src=$(if($what -like 'BANK*'){'BANK LOG'}elseif($what -match '(?i)\bRSA\b'){'RSA APP'}elseif($what -match '(?i)REMOTE'){'REMOTE ACCESS'}elseif($what -match '(?i)BROWSER'){'BROWSER'}else{'LAPTOP'})
            $flag=$(if($det -match 'ATTACKER'){'ATTACKER'}elseif($det -match 'SUSPECT'){'SUSPECT'}elseif($what -match 'CLEARED|REMOTE'){'REVIEW'}else{''})
            $rows.Add([pscustomobject]@{Time=$t;HasTime=$true;Source=$src;What=($what -replace '^BANK:\s*','');Detail=$det;Note=[string]$k.Rating;Flag=$flag})
        }
    }
    if($Model.PSObject.Properties['TamperReview'] -and $Model.TamperReview){
        foreach($x in @($Model.TamperReview.Findings | Where-Object {$_.Rating -in @('LIKELY','POSSIBLE')})){
            $t=& $parse ([string]$x.TimeLocal);if(-not $t){continue}
            $rows.Add([pscustomobject]@{Time=$t;HasTime=$true;Source='TAMPER CHECK';What=[string]$x.What;Detail='';Note=[string]$x.Rating;Flag='REVIEW'})
        }
    }
    if($Model.PSObject.Properties['Malwarebytes'] -and $Model.Malwarebytes){
        foreach($x in @($Model.Malwarebytes.Timeline)){$rows.Add([pscustomobject]@{Time=$x.Time;HasTime=$true;Source=[string]$x.Source;What=[string]$x.What;Detail=[string]$x.Detail;Note='';Flag=[string]$x.Flag})}
    }
    if($Model.PSObject.Properties['Deleted'] -and $Model.Deleted -and $Model.Deleted.PSObject.Properties['Timeline']){
        foreach($x in @($Model.Deleted.Timeline)){$rows.Add([pscustomobject]@{Time=$x.Time;HasTime=$true;Source=[string]$x.Source;What=[string]$x.What;Detail=[string]$x.Detail;Note='';Flag=[string]$x.Flag})}
    }
    if($Model.PSObject.Properties['Security'] -and $Model.Security){
        foreach($x in @($Model.Security.Timeline)){$rows.Add([pscustomobject]@{Time=$x.Time;HasTime=$true;Source=[string]$x.Source;What=[string]$x.What;Detail=[string]$x.Detail;Note='';Flag=[string]$x.Flag})}
    }
    if($Model.PSObject.Properties['Forensic'] -and $Model.Forensic){
        foreach($x in @($Model.Forensic.Timeline)){
            $ht=$true;if($x.PSObject.Properties['HasTime']){$ht=[bool]$x.HasTime}
            $rows.Add([pscustomobject]@{Time=$x.Time;HasTime=$ht;Source=[string]$x.Source;What=[string]$x.What;Detail=[string]$x.Detail;Note='';Flag=[string]$x.Flag})
        }
    }
    # Respect the exact half-open selection. Raw context remains in the source module outputs.
    $keep=@($rows | Where-Object {$null -eq $start -or (($_.Time -ge $start) -and ($_.Time -lt $end))})
    return @($keep | Sort-Object Time,@{e={switch -Wildcard ($_.Source){'STATEMENT*'{0}'BANK*'{1}default{2}}}})
}

function Save-V5Timeline {
    param($Model,[string]$Folder)
    $path=Join-Path $Folder 'combined-timeline.csv'
    $rows=@($Model.CombinedTimeline | ForEach-Object {[pscustomobject]@{Date=$_.Time.ToString('ddd MM/dd/yyyy');Time=$(if($_.HasTime){$_.Time.ToString('h:mm:ss tt')}else{'(no time)'});Source=$_.Source;WhatHappened=$_.What;Detail=$_.Detail;Rating=$_.Note;Flag=$_.Flag}})
    if($rows.Count){$rows | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8}else{Set-Content -LiteralPath $path -Value '"(no rows)"' -Encoding UTF8}
    return $path
}

function Add-V5ExecutivePdfSection {
    param($D,$M,[string]$Subtitle)
    Add-ReviewPdfPage $D 'What this incident trace checked' $Subtitle
    Add-PdfParagraph $D 'Each line is one check. "Done" means the check ran; it does not mean something bad was found. "Skipped" or "Unavailable" checks leave a gap that is listed in the technical part.' 9 '#536677'
    $rows=New-Object 'System.Collections.Generic.List[object]'
    $st={param($o) if($null -eq $o){'Not run'}elseif($o.PSObject.Properties['Status']){[string]$o.Status}else{'Collected'}}
    $rows.Add(@('Windows event logs, antivirus history, remote-access records','Done','Core evidence for authorities (event logs, ScreenConnect, Defender and other antivirus logs)'))
    if($M.PSObject.Properties['Addons'] -and $M.Addons){$rows.Add(@('Banking-compromise checks',(& $st $M.Addons),'Browsers, all user accounts, remote tools, ClickFix, proxies, known-bad files'))}
    if($M.PSObject.Properties['BankCorrelation'] -and $M.BankCorrelation){$rows.Add(@('Bank login log comparison',(& $st $M.BankCorrelation),'Each bank log entry checked against this computer (power, network, browser)'))}
    if($M.PSObject.Properties['RsaReview'] -and $M.RsaReview){$rows.Add(@('RSA authenticator review',(& $st $M.RsaReview),'Whether codes came from this computer''s RSA app'))}
    if($M.PSObject.Properties['TamperReview'] -and $M.TamperReview){$rows.Add(@('Tamper and missing-log review',(& $st $M.TamperReview),'Cleared or missing logs, clean-up tools, disabled security software'))}
    if($M.PSObject.Properties['Malwarebytes'] -and $M.Malwarebytes){$rows.Add(@('Malwarebytes logs and scan history',$(if($M.Malwarebytes.Status -eq 'Not installed'){'Not installed'}else{[string]$M.Malwarebytes.Status}),'Every scan (when, who started it, what it found), real-time/web blocks, service logs, settings, licence'))}
    if($M.PSObject.Properties['Deleted'] -and $M.Deleted){$rows.Add(@('Deleted files (case period)',[string]$M.Deleted.Status,'Files deleted in the period (change journal, file table, Recycle Bin); context files recovered; routine updates summarized'))}
    if($M.PSObject.Properties['Security'] -and $M.Security){$rows.Add(@('Security software (Windows Security Center)',[string]$M.Security.Status,'Antivirus, anti-spyware and firewall products Windows lists, their signatures, and when they were switched on, off or paused'))}
    if($M.PSObject.Properties['Forensic'] -and $M.Forensic){foreach($x in @($M.Forensic.Modules)){$rows.Add(@($x.Name,$x.Status,$x.Plain))}}
    $cols=@(@('Check',42,190),@('Result',232,80),@('What it looks at',312,258))
    $head={Draw-PdfRectangle $D 42 $D.Y 528 18 '#123047';foreach($c in $cols){Draw-PdfText $D $c[0] ($c[1]+4) ($D.Y+5) 7.6 '#FFFFFF' 'Helvetica-Bold'};$D.Y+=18}
    & $head;$i=0
    foreach($r in $rows){
        $l1=@(Get-PdfLines $D ([string]$r[0]) 180 7.6 'Helvetica-Bold');$l3=@(Get-PdfLines $D ([string]$r[2]) 250 7.4)
        $h=[Math]::Max(18,6+[Math]::Max($l1.Count,$l3.Count)*10)
        if($D.Y+$h -gt 738){Add-ReviewPdfPage $D 'What this incident trace checked (continued)' $Subtitle;& $head}
        Draw-PdfRectangle $D 42 $D.Y 528 $h $(if($i%2){'#F4F7FA'}else{'#FFFFFF'});$i++
        $t=$D.Y+5;foreach($l in $l1){Draw-PdfText $D $l 46 $t 7.6 '#123047' 'Helvetica-Bold';$t+=10}
        $s=[string]$r[1];$col=$(if($s -match '^(Done|Collected)'){'#007F83'}elseif($s -match '^Partial'){'#C27C0E'}elseif($s -match '^(Skipped|Not run|Unavailable)'){'#6B7B8A'}else{'#B94D4D'})
        Draw-PdfRectangle $D 236 ($D.Y+3) 72 12 $col;Draw-PdfText $D $(if($s.Length -gt 16){$s.Substring(0,16)}else{$s}) 240 ($D.Y+5) 7 '#FFFFFF' 'Helvetica-Bold'
        $t=$D.Y+5;foreach($l in $l3){Draw-PdfText $D $l 316 $t 7.4;$t+=10}
        $D.Y+=$h
    }
    $D.Y+=12
    if($M.PSObject.Properties['Forensic'] -and $M.Forensic -and @($M.Forensic.Findings).Count){
        Add-PdfHeading $D 'Enhanced forensic findings (version 5 toolkit)'
        Add-PdfParagraph $D 'Ratings use the same scale as the rest of this report: LIKELY, POSSIBLE, UNLIKELY, NOT POSSIBLE, IMPOSSIBLE or UNDETERMINED (not enough evidence either way).' 8.5 '#536677'
        foreach($q in @($M.Forensic.Findings)){Add-V45Rating $D ([string]$q.Rating) ([string]$q.Question) ([string]$q.Answer)}
        if($M.Forensic.UsnCoverage){Add-PdfParagraph $D $M.Forensic.UsnCoverage 8.5 '#536677'}
    }
    if($M.PSObject.Properties['Forensic'] -and $M.Forensic -and @($M.Forensic.Statements).Count){
        Add-PdfParagraph $D ('Statements entered for this case: '+@($M.Forensic.Statements).Count+' entries from '+((@($M.Forensic.Statements | ForEach-Object {$_.Source} | Sort-Object -Unique)) -join ', ')+'. They appear on the combined timeline exactly as entered; times marked as estimates are the person''s own estimate.') 9 '#123047'
    }
}

function Add-V5TimelinePdfSection {
    param($D,$M,[string]$Subtitle)
    if(-not $M.PSObject.Properties['CombinedTimeline']){return}
    $rows=@($M.CombinedTimeline)
    Add-ReviewPdfPage $D 'Combined timeline: bank, laptop, RSA app, files, messages and statements' $Subtitle
    if(-not $rows.Count){Add-PdfParagraph $D 'No timeline rows were available. The bank login log and the statements file feed most of this page.';return}
    Add-PdfParagraph $D 'One row per date and time. Red rows are bank entries marked ATTACKER or SUSPECT. Blue rows are what a person wrote or said (their time may be an estimate). Amber rows need review. Full list: combined-timeline.csv (opens in Excel).' 8.5 '#536677'
    $cols=@(@('Time',42,58),@('Source',100,82),@('What happened',182,226),@('Detail / rating',408,162))
    $head={Draw-PdfRectangle $D 42 $D.Y 528 16 '#123047';foreach($c in $cols){Draw-PdfText $D $c[0] ($c[1]+4) ($D.Y+4) 7.4 '#FFFFFF' 'Helvetica-Bold'};$D.Y+=16}
    $day='';$i=0;$shown=0
    foreach($r in $rows){
        if($shown -ge 600){Add-PdfParagraph $D 'Timeline display stops at 600 rows; the CSV has every row.' 8.5 '#A46A12';break}
        if($shown -gt 0 -and $shown % 50 -eq 0 -and (Get-Command Set-CaseStepPercent -ErrorAction SilentlyContinue)){try{Set-CaseStepPercent 'Master PDF report' (40+[int](35*$shown/[Math]::Min(600,$rows.Count))) ('Combined timeline: row '+$shown+' of '+[Math]::Min(600,$rows.Count))}catch{}}
        $dayText=$r.Time.ToString('dddd MM/dd/yyyy')
        if($dayText -ne $day){
            if($D.Y+40 -gt 738){Add-ReviewPdfPage $D 'Combined timeline (continued)' $Subtitle}
            $D.Y+=4;Draw-PdfText $D $dayText 42 $D.Y 10.5 '#123047' 'Helvetica-Bold';$D.Y+=16;& $head;$day=$dayText
        }
        $w=@(Get-PdfLines $D ([string]$r.What) 218 7.3);if($w.Count -gt 3){$w=@($w[0..2]);$w[2]+=' ...'}
        $detail=[string]$r.Detail;if($r.Note){$detail=($detail+' | '+$r.Note).Trim(' |')}
        $x=@(Get-PdfLines $D $detail 154 6.9);if($x.Count -gt 3){$x=@($x[0..2]);$x[2]+=' ...'}
        $h=[Math]::Max(15,5+[Math]::Max($w.Count,$x.Count)*9)
        if($D.Y+$h -gt 738){Add-ReviewPdfPage $D 'Combined timeline (continued)' $Subtitle;Draw-PdfText $D ($dayText+' (continued)') 42 $D.Y 9.5 '#123047' 'Helvetica-Bold';$D.Y+=14;& $head}
        $fill=$(if($r.Flag -in @('ATTACKER','SUSPECT')){'#FDE8E6'}elseif($r.Flag -eq 'STATEMENT'){'#EAF2FB'}elseif($r.Flag -eq 'REVIEW'){'#FFF4DE'}elseif($i%2){'#F6F8FA'}else{'#FFFFFF'});$i++
        Draw-PdfRectangle $D 42 $D.Y 528 $h $fill
        $tt=$(if($r.HasTime){$r.Time.ToString('h:mm:ss tt')}else{'(no time)'});if($r.Flag -eq 'STATEMENT' -and $detail -match 'estimate'){$tt='~'+$r.Time.ToString('h:mm tt')}
        Draw-PdfText $D $tt 46 ($D.Y+4) 7.3 '#123047' 'Helvetica-Bold'
        $sc=$(switch -Wildcard ($r.Source){'BANK*'{'#7A2E2E'}'STATEMENT*'{'#326EB8'}'RSA*'{'#6A3D9A'}'FILE*'{'#5B6770'}'BROWSER*'{'#007F83'}'EMAIL'{'#2F6F4F'}'TEAMS'{'#2F6F4F'}'TAMPER*'{'#B94D4D'}'MALWAREBYTES*'{'#5A3E99'}default{'#536677'}})
        $src=[string]$r.Source;if($src.Length -gt 22){$src=$src.Substring(0,22)}
        Draw-PdfText $D $src 104 ($D.Y+4) 6.6 $sc 'Helvetica-Bold'
        $t=$D.Y+4;foreach($l in $w){Draw-PdfText $D $l 186 $t 7.3;$t+=9}
        $t=$D.Y+4;foreach($l in $x){Draw-PdfText $D $l 412 $t 6.9 '#3D4F60';$t+=9}
        $D.Y+=$h;$shown++
    }
    $D.Y+=10
}

function Add-V5TechPdfSection {
    param($D,$M,[string]$Subtitle)
    if(-not $M.PSObject.Properties['Forensic'] -or -not $M.Forensic){return}
    $f=$M.Forensic
    Add-ReviewPdfPage $D 'Enhanced forensic modules: technical detail' $Subtitle
    if($f.Bundle){
        $tj=Join-Path $f.Bundle 'tools.json'
        if(Test-Path -LiteralPath $tj){try{$c=Get-Content -LiteralPath $tj -Raw | ConvertFrom-Json;Add-PdfParagraph $D ('Toolkit versions (pinned, integrity-checked before use): '+((@($c.Tools | ForEach-Object {$_.Name+' '+$_.Version})) -join '; ')+'. Private runtimes: Python '+$c.Runtimes.Python+', .NET '+$c.Runtimes.Dotnet+'.') 8.5 '#536677'}catch{}}
    }
    foreach($x in @($f.Modules)){Add-PdfParagraph $D ($x.Name+': '+$x.Status+'. '+$x.Detail+$(if($x.Output){' Output: '+$x.Output}else{''})) 8.5 '#123047' $false 0 5}
    if(@($f.Focus).Count){Add-PdfParagraph $D ('Times of interest used: '+((@($f.Focus | ForEach-Object {$_.Label})) -join '; ')) 8.5 '#536677'}
    if($f.UsnCoverage){Add-PdfParagraph $D $f.UsnCoverage 8.5 '#536677'}
    if(@($f.Recovered).Count){
        Add-PdfHeading $D 'Recovered or no-longer-listed browser addresses (first 30 with a time)'
        foreach($r in @($f.Recovered | Where-Object {$_.Time} | Sort-Object Time | Select-Object -First 30)){Add-PdfParagraph $D ($r.Time.ToString('MM/dd/yy h:mm:ss tt')+'  '+$r.Url+'  ('+$r.Profile+')') 7.8 '#123047' $false 0 2}
        Add-PdfParagraph $D 'Times come from the recovered record itself and are candidates until checked against the original output. File: forensic-v5\recovered-browser-records.csv.' 8 '#536677'
    }
    if(@($f.Comms).Count){
        Add-PdfHeading $D 'Email and Teams: selected messages'
        Add-PdfParagraph $D 'Only messages that met the incident rules or the examiner''s search terms were exported; mailboxes were read in place and not changed, and nothing else was copied. Time, app, sender, subject and why each was selected. The messages themselves (.eml) and the selection lists are in forensic-v5\email-selected.' 8.5 '#536677'
        foreach($r in @($f.Comms | Sort-Object @{e={if($_.Hot){0}else{1}}},Time | Select-Object -First 60)){Add-PdfParagraph $D ($r.Time.ToString('MM/dd h:mm tt')+'  '+$r.App+'  '+$r.Sender+'  "'+$r.Subject+'"'+$(if($r.Hint){'  ['+$r.Hint+']'}else{''})) 7.8 $(if($r.Hot){'#7A2E2E'}else{'#123047'}) $false 0 2}
    }
    if(@($f.Remnants).Count){
        Add-PdfHeading $D 'Page-file remnants of interest (no dates available)'
        foreach($r in @($f.Remnants | Select-Object -First 25)){Add-PdfParagraph $D ($r.Kind+': '+$r.Value+'  (seen '+$r.Times+' times)') 7.8 '#123047' $false 0 2}
    }
    Add-PdfParagraph $D 'Validation status: the toolkit''s Windows execution has not been validated on this computer by its publisher; tool output is preserved unchanged and should be reviewed before conclusions are drawn. A zero exit code is not a finding; empty results are not a clean bill of health.' 8.5 '#A46A12'
}

function Add-V5AppendixPdfSection {
    param($D,$M,[string]$Subtitle)
    Add-ReviewPdfPage $D 'Appendices and evidence for authorities' $Subtitle
    Add-PdfParagraph $D 'This master report is the one document to read first. The files below sit next to it in the case folder; each is a complete report or data set from one part of the review.' 9.5
    $list=@(
        @('Appendix A','RSA-Bank-Assessment PDF','The RSA authenticator and bank sign-in assessment on its own (executive part and technical backup).'),
        @('Email','forensic-v5\email-selected','Only the email and Teams messages that met the incident rules (.eml files plus why each was selected); mailboxes themselves are not copied.'),
        @('Appendix C','Technical-Report.html','Full event-by-event collector view (opens in a browser).'),
        @('Timeline','Case-Timeline CSV','Every combined-timeline row; opens in Excel.'),
        @('Evidence','Evidence folder + Evidence-Package ZIP','All original copies, tool outputs and SHA-256 hash lists. forensic-v5\ holds the version 5 toolkit output; malwarebytes-v5.2\ the Malwarebytes logs, scan history and detections.'),
        @('Custody','Chain-of-Custody.txt','Written during finalization if successful: who collected what, when, report and package hashes, and a transfer log. Check result.json and packing-log.txt; this PDF is made before finalization and does not certify it succeeded.')
    )
    foreach($a in $list){Add-PdfParagraph $D ($a[0]+'  -  '+$a[1]) 10 '#123047' $true 0 2;Add-PdfParagraph $D $a[2] 9 '#536677' $false 14 8}
}
