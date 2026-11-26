# traceCORE - stage 5: publish the reviewed timeline in the style of the 11/10 final timeline.
# Each publish is a new version in published\v<n>_<date>\ (never overwritten): PDF, HTML, rows.csv, evidence
# index and publish.json. T-numbers are kept across versions; rows added later get letters (T63a).
# Needs V72-Case.ps1, V72-Draft.ps1 and V72-Review.ps1 (and Pdf-Writer.ps1 for the plain fallback PDF).

$script:RcMid=[string][char]0xB7;$script:RcEm=[string][char]0x2014
$script:RcCss=@'
@page{size:Letter landscape;margin:0.45in 0.4in 0.55in;
 @bottom-left{content:FOOTLEFT;font-family:"Segoe UI",Arial,sans-serif;font-size:7pt;color:#777}
 @bottom-right{content:"Page " counter(page) " of " counter(pages);font-family:"Segoe UI",Arial,sans-serif;font-size:7pt;color:#777}}
body{font-family:"Segoe UI","Helvetica Neue",Arial,sans-serif;font-size:8.3pt;color:#1b2228;line-height:1.38;margin:0;background:#fff}
h1{font-size:18pt;color:#14324f;margin:0 0 3pt;letter-spacing:-.01em}
.sub{color:#5d6872;font-size:9pt;margin:0 0 10pt}
.box{border:1px solid #d9dee3;border-left:3px solid #1f3a5a;border-radius:3pt;padding:6pt 9pt;margin:0 0 8pt;font-size:8.2pt;background:#fbfcfd}
.box b.h{display:block;color:#1f3a5a;font-size:9pt;margin-bottom:2pt}
.box ul{margin:2pt 0 0;padding-left:14pt}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:8pt}
.legend{display:flex;flex-wrap:wrap;gap:6pt 14pt;align-items:center;margin:2pt 0 4pt;font-size:7.8pt;color:#4a5560}
.legend .sw{display:inline-block;width:10pt;height:8pt;border-radius:2pt;vertical-align:-1pt;margin-right:3pt}
.chip{display:inline-block;margin-top:2pt;padding:1pt 5pt;border-radius:7pt;font-size:7pt;font-weight:600;letter-spacing:.02em;white-space:nowrap}
.chip.bad{background:#fde3e1;color:#a3221b;border:1px solid #f1b1aa}
.chip.ok{background:#e4f1ea;color:#1d6b45;border:1px solid #b7dcc6}
.chip.person{background:#e7eef7;color:#1f3a5a;border:1px solid #c3d3e6}
h2.day{font-size:10.5pt;color:#fff;background:#1f3a5a;padding:4pt 8pt;margin:14pt 0 0;border-radius:3pt 3pt 0 0;break-after:avoid}
.tw{width:100%}
table{border-collapse:collapse;width:100%;table-layout:fixed;margin-bottom:4pt}
thead{display:table-header-group}
th{background:#e9eef3;text-align:left;font-size:7pt;text-transform:uppercase;letter-spacing:.05em;color:#4f5b66;padding:4pt 5pt;border-bottom:1px solid #c9d0d6}
td{padding:4pt 5pt;border-bottom:1px solid #e3e7eb;vertical-align:top;word-wrap:break-word;overflow-wrap:anywhere}
tbody tr:nth-child(even) td{background:#fafbfc}
tr{break-inside:avoid}
tr.hot td{background:#fff3ec}
tbody tr.hot:nth-child(even) td{background:#ffefe6}
tr.hot td.id{box-shadow:inset 3pt 0 0 #c8471f}
td.id{font-family:Consolas,monospace;color:#5d6872;font-size:7.4pt}
td.t{font-weight:600;font-variant-numeric:tabular-nums;color:#14324f}
td.t .orig{display:block;font-weight:400;color:#5d6872;font-size:7pt;margin-top:2pt}
td.ip{font-size:7.8pt;font-variant-numeric:tabular-nums;overflow-wrap:break-word;word-break:normal}
.kind{display:block;color:#3d4851}
.none{color:#aab3bb}
.call{display:block;margin-top:3pt;font-size:7.6pt;color:#a3221b}
td.src{font-size:7.4pt;color:#3d4851}
.acct{margin-top:3pt;padding:2pt 5pt;border-left:2px solid #c9d0d6;background:#f4f6f8;font-size:7.6pt}
td.ac>.acct:first-child{margin-top:0}
.acct.corrected{border-left-color:#d98a2b}.acct.confirmed{border-left-color:#1d7a4f}
.said{font-style:italic}
.foot{margin-top:12pt;color:#5d6872;font-size:7.8pt}
.draftmark{color:#a12c32;font-weight:600}
@media screen{body{max-width:11in;margin:24px auto;padding:0 16px}.tw{overflow-x:auto}.tw table{min-width:900px}}
'@

function ConvertTo-RcHtml {param([string]$T) [Net.WebUtility]::HtmlEncode($T)}
function Get-RcTzWord {
    param($Case)
    $id=[string](Get-RcProp $Case 'TimeZone' '')
    switch -Regex ($id){'Eastern|New_York|Detroit|Indiana'{'Eastern'}'Central|Chicago'{'Central'}'Mountain|Denver|Phoenix'{'Mountain'}'Pacific|Los_Angeles'{'Pacific'}'^UTC$|Etc/UTC'{'UTC'}default{$id}}
}
function Format-RcDaySection {
    # "Monday, November 2, 2026 - morning" -> "Monday 11/02, morning"; "Before 11/02/2026" -> "Before Monday 11/02"
    param([string]$Section,$Main)
    if($Section -like 'Before *'){return ('Before '+$Main.Start.ToString('dddd MM/dd',[Globalization.CultureInfo]::InvariantCulture))}
    $m=[regex]::Match($Section,'^(\w+), (\w+ \d+, \d{4})(?: \u2013 (\w+))?$')
    if(-not $m.Success){return $Section}
    $d=[datetime]::ParseExact($m.Groups[2].Value,'MMMM d, yyyy',[Globalization.CultureInfo]::InvariantCulture)
    ($m.Groups[1].Value+' '+$d.ToString('MM/dd')+$(if($m.Groups[3].Success){', '+$m.Groups[3].Value}else{''}))
}
function Set-RcTNumbers {
    # RowId -> T-number. Published numbers never change; new rows take the next letter after the row before them,
    # or the next whole number when they come after the last numbered row.
    param($Case,$Rows)
    $p=Join-Path $Case.Path 'numbers.csv';$map=@{};$order=New-Object 'System.Collections.Generic.List[object]'
    if(Test-Path -LiteralPath $p){foreach($n in @(Import-Csv -LiteralPath $p)){$map[[string]$n.RowId]=[string]$n.TNumber}}
    $used=@{};foreach($v in $map.Values){$used[$v]=1}
    $num={param([string]$T) if($T -match '^T(\d+)'){[int]$Matches[1]}else{0}}
    $maxNum=0;foreach($v in $map.Values){$x=& $num $v;if($x -gt $maxNum){$maxNum=$x}}
    $fresh=($map.Count -eq 0);$i=0;$prev='';$new=New-Object 'System.Collections.Generic.List[object]'
    $width=[Math]::Max(2,([string]@($Rows).Count).Length)
    foreach($r in $Rows){
        $id=[string]$r.RowId
        if($map.ContainsKey($id)){$prev=$map[$id];continue}
        if($fresh){$i++;$t='T'+([string]$i).PadLeft($width,'0')}
        else{
            $base=& $num $prev
            $later=@($Rows | Where-Object {$map.ContainsKey([string]$_.RowId) -and (& $num $map[[string]$_.RowId]) -gt $base}).Count
            if($base -ge $maxNum -and -not $later){$maxNum++;$t='T'+([string]$maxNum).PadLeft($width,'0')}
            else{$stem=if($prev){$prev -replace '[a-z]+$',''}else{'T00'};$t=$null;foreach($l in [char[]]'abcdefghijklmnopqrstuvwxyz'){if(-not $used.ContainsKey($stem+$l)){$t=$stem+$l;break}};if(-not $t){$t=$stem+'z'+$i}}
        }
        $map[$id]=$t;$used[$t]=1;$prev=$t;$new.Add([pscustomobject]@{RowId=$id;TNumber=$t;FirstPublished=(Get-Date).ToString('yyyy-MM-dd HH:mm')})
    }
    if($new.Count){$all=@();if(Test-Path -LiteralPath $p){$all=@(Import-Csv -LiteralPath $p)};Save-RcCsv (@($all)+@($new.ToArray())) $p @('RowId','TNumber','FirstPublished')}
    return $map
}
function Get-RcNoteHtml {
    param([string]$Notes)
    $out=New-Object Text.StringBuilder
    foreach($n in @($Notes -split ' \|\| ' | Where-Object {$_})){
        $m=[regex]::Match($n,'^([^:]+):\s*(.*)$');if(-not $m.Success){continue}
        $type=$m.Groups[1].Value;$text=$m.Groups[2].Value
        switch($type){
            'Matches the account' {$cls='acct confirmed';$lab='Matches the account:'}
            'Time corrected from the record' {$cls='acct corrected';$lab='Time corrected from the record:'}
            'Proposed link' {$cls='acct';$lab='Not yet confirmed:';$text=($text -replace '\. Nearest record:.*$','.')+' No record within the matching window.'}
            'Date only' {$cls='acct';$lab='No time given:'}
            default {$cls='acct';$lab=($type+':')}
        }
        [void]$out.Append('<div class="'+$cls+'"><b>'+(ConvertTo-RcHtml $lab)+'</b> '+(ConvertTo-RcHtml $text)+'</div>')
    }
    $out.ToString()
}
function Get-RcSourceLines {
    param($Case)
    $lines=New-Object 'System.Collections.Generic.List[string]'
    foreach($s in (Get-RcSources $Case)){
        if($s.Type -eq 'Known'){continue}
        $prec=switch($s.Type){'SignIn'{'Times to the minute.'}'Call'{'Start times to the minute; lengths in whole minutes, so end times are approximate.'}'Document'{'Times as stated in the document.'}'Statement'{'What '+$(if($s.Person){$s.Person}else{'the person'})+' wrote'+$(if($s.Written){' ('+$s.Written+')'}else{''})+'; checked against the records.'}default{''}}
        if([string]$s.Precision -eq 'second' -and $s.Type -ne 'Statement'){$prec='Times to the second.'}
        $lines.Add('<li><b>'+(ConvertTo-RcHtml $s.Code)+'</b>: '+(ConvertTo-RcHtml ([string]$s.Description))+'. '+(ConvertTo-RcHtml $prec)+'</li>')
    }
    $col=@(Get-ChildItem -LiteralPath (Join-Path $Case.Path 'collected') -Directory -ErrorAction SilentlyContinue | ForEach-Object {$j=Join-Path $_.FullName 'collection.json';if(Test-Path -LiteralPath $j){Read-RcJson $j}})
    if($col.Count){
        $comps=@($col | ForEach-Object {[string]$_.Computer} | Select-Object -Unique)
        $lines.Add('<li><b>Laptop records</b>: Windows System and Security logs, SRUM (app use, with the margin shown '+[char]0xB1+'), RSA app log, browser history, Prefetch and the incident trace, collected by this tool from '+(ConvertTo-RcHtml ($comps -join ', '))+'. Times to the second.</li>')
    }
    $lines.ToArray()
}
function Get-RcHowToRead {
    param($Case,[bool]$HasHot,[string]$ZoneWord='')
    $tz=if($ZoneWord){$ZoneWord}else{Get-RcTzWord $Case}
    $t=New-Object Text.StringBuilder
    [void]$t.Append('Each row states what one record shows, with its source. No ratings or conclusions. Times are '+(ConvertTo-RcHtml $tz)+', converted from the moment each source recorded; where a source used a different time zone, its own time is shown under the row time.')
    foreach($g in @(Get-RcLabels $Case | Where-Object {$_.Definition} | Group-Object Label)){
        $vals=@($g.Group | ForEach-Object {$_.Value});$def=[string]$g.Group[0].Definition
        [void]$t.Append(' "'+(ConvertTo-RcHtml ($g.Name -replace '"',''))+'" ('+(ConvertTo-RcHtml ($vals -join ', '))+'): '+(ConvertTo-RcHtml $def))
    }
    if($HasHot){[void]$t.Append(' Highlighted rows are the activity from addresses and numbers labelled attacker or fake, and the laptop activity in the same minutes.')}
    foreach($s in @(Get-RcSources $Case | Where-Object {$_.Type -eq 'Statement'})){
        $who=if($s.Person){[string]$s.Person}else{'the person'};$first=($who -split ' ')[0]
        [void]$t.Append(' Where '+(ConvertTo-RcHtml $who)+'''s written account'+$(if($s.Written){' ('+(ConvertTo-RcHtml $s.Written)+')'}else{''})+' gives a different time from the records, the row uses the recorded time and notes what '+(ConvertTo-RcHtml $first)+' wrote.')
    }
    $t.ToString()
}
function Convert-RcClockText {
    # 7.2: converts clock times written in text ("10:23", "10:23:41 AM", "11:47 AM-12:11 PM", "15:03") from one zone to
    # another. Ref = the row's own date and time: gives the day, and AM/PM for a time written without it.
    param([string]$Text,[datetime]$Ref,$From,$To)
    if(-not $Text -or $null -eq $From -or $null -eq $To -or $From.Id -eq $To.Id){return $Text}
    $ci=[Globalization.CultureInfo]::InvariantCulture
    $rx=[regex]'(?<![\d:/.])(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\s?([AaPp])\.?[Mm]\.?)?(?![\d:])'
    $ms=@($rx.Matches($Text));if(-not $ms.Count){return $Text}
    $sb=New-Object Text.StringBuilder;$pos=0
    for($i=0;$i -lt $ms.Count;$i++){
        $m=$ms[$i];$hs=$m.Groups[1].Value;$h=[int]$hs;$mi=[int]$m.Groups[2].Value
        if($h -gt 23 -or $mi -gt 59){continue}
        $mer=$m.Groups[4].Value;$has=[bool]$mer;$twentyFour=($h -gt 12 -or ($hs.Length -eq 2 -and $hs.StartsWith('0')))
        if(-not $mer -and -not $twentyFour -and $i+1 -lt $ms.Count -and $ms[$i+1].Groups[4].Value -and ($ms[$i+1].Index-($m.Index+$m.Length)) -le 16){$mer=$ms[$i+1].Groups[4].Value}
        $h24=if($twentyFour){$h}elseif($mer){($h%12)+$(if($mer -match '^[Pp]'){12}else{0})}else{$a=$h%12;$b=$a+12;if([Math]::Abs($Ref.Hour-$a) -le [Math]::Abs($Ref.Hour-$b)){$a}else{$b}}
        $t=$Ref.Date.AddHours($h24).AddMinutes($mi);if($m.Groups[3].Success){$t=$t.AddSeconds([int]$m.Groups[3].Value)}
        try{$n=[TimeZoneInfo]::ConvertTime([datetime]::SpecifyKind($t,'Unspecified'),$From,$To)}catch{continue}
        $sec=if($m.Groups[3].Success){':ss'}else{''}
        $out=if($has){$n.ToString('h:mm'+$sec+' tt',$ci)}elseif($twentyFour){$n.ToString('HH:mm'+$sec,$ci)}else{$n.ToString('h:mm'+$sec,$ci)}
        if($n.Date -ne $t.Date){$out+=' ('+$n.ToString('MM/dd',$ci)+')'}
        [void]$sb.Append($Text.Substring($pos,$m.Index-$pos));[void]$sb.Append($out);$pos=$m.Index+$m.Length
    }
    [void]$sb.Append($Text.Substring($pos));return $sb.ToString()
}
function Get-RcZoneChecks {
    # Rows you edited whose times were converted for this report zone and have not been checked for it yet.
    param($Case,$Items,[string]$ZoneWord)
    $f=Join-Path $Case.Path 'zone-checks.csv';$ok=@{}
    if(Test-Path -LiteralPath $f){foreach($c in @(Import-Csv -LiteralPath $f)){$ok[[string]$c.RowId+'|'+[string]$c.Zone+'|'+[string]$c.EditedHash]=1}}
    @(@($Items) | Where-Object {$_.TimesConverted -and -not $ok.ContainsKey([string]$_.Row.RowId+'|'+$ZoneWord+'|'+(Get-RcHash ([string]$_.Row.EditedShows)).Substring(0,12))})
}
function Confirm-RcZoneChecks {
    param($Case,$Items,[string]$ZoneWord)
    $f=Join-Path $Case.Path 'zone-checks.csv';$who=Get-RcUser;$now=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $rows=@(@($Items) | ForEach-Object {[pscustomobject]@{RowId=[string]$_.Row.RowId;Zone=$ZoneWord;EditedHash=(Get-RcHash ([string]$_.Row.EditedShows)).Substring(0,12);ConvertedText=[string]$_.Shows;CheckedBy=$who;Checked=$now}})
    if($rows.Count){if(Test-Path -LiteralPath $f){$rows | Export-Csv -LiteralPath $f -NoTypeInformation -Encoding UTF8 -Append}else{$rows | Export-Csv -LiteralPath $f -NoTypeInformation -Encoding UTF8}}
    foreach($r in $rows){Add-RcReviewLog $Case $r.RowId 'Times converted checked' '' ($ZoneWord+': '+$r.ConvertedText)}
}
function Get-RcPublishRows {
    # Kept rows in print order, with the examiner's wording where given; rows before the main period go in "Before".
    # 7.2: Alt = the same rows drafted in the report zone (RowId -> row); From/To = case zone and report zone. The tool's
    # wording comes from Alt; your wording has its clock times converted and is marked TimesConverted for checking.
    # RecIdx = records by RecordId: a source's own time is added (Orig) when it recorded in a different zone.
    param($Case,$Alt=$null,$From=$null,$To=$null,$RecIdx=$null)
    $main=Get-RcCaseMain $Case;$ci=[Globalization.CultureInfo]::InvariantCulture
    $zoneOn=($null -ne $From -and $null -ne $To -and $From.Id -ne $To.Id)
    $mainZ=if($zoneOn){[pscustomobject]@{Start=[TimeZoneInfo]::ConvertTime($main.Start,$From,$To);End=[TimeZoneInfo]::ConvertTime($main.End,$From,$To)}}else{$main}
    $word=if($To){Get-RcZoneWord $To}else{Get-RcTzWord $Case}
    $rows=@(Get-RcRows $Case | Where-Object {$_.Decision -ne 'Out' -and $_.Status -ne 'no longer supported'} | Sort-Object {[int]$_.Order})
    foreach($r in $rows){
        $start=ConvertTo-RcDate $r.Start
        $sec=[string]$r.Section;$tt=[string]$r.TimeText;$shows=[string]$r.Shows;$notes=[string]$r.Notes;$edited=[string]$r.EditedShows;$conv=$false
        if($zoneOn){
            $a=if($Alt -and $Alt.ContainsKey([string]$r.RowId)){$Alt[[string]$r.RowId]}else{$null}
            if($a){$sec=[string]$a.Section;$tt=[string]$a.TimeText;$shows=[string]$a.Shows;$notes=[string]$a.Notes;$start2=ConvertTo-RcDate $a.Start}
            else{
                $start2=[TimeZoneInfo]::ConvertTime($start,$From,$To)
                $tt=Convert-RcClockText $tt $start $From $To;$shows=Convert-RcClockText $shows $start $From $To;$notes=Convert-RcClockText $notes $start $From $To
                if($sec -notlike 'Before *'){$sec=$start2.ToString('dddd, MMMM d, yyyy',$ci)}
            }
            if($edited){$e2=Convert-RcClockText $edited $start $From $To;$conv=($e2 -ne $edited);$edited=$e2}
            $start=$start2
        }
        $before=($sec -like 'Before *') -or ($start -lt $mainZ.Start)
        $time=$tt
        if($before -and $sec -notlike 'Before *'){$time=$start.ToString('MM/dd')+' '+(Format-RcClock $start)}
        $orig=New-Object 'System.Collections.Generic.List[string]'
        if($RecIdx){
            $seen=@{}
            foreach($id in @(([string]$r.RecordIds) -split '\s+' | Where-Object {$_})){
                if(-not $RecIdx.ContainsKey($id)){continue};$x=$RecIdx[$id]
                $z=[string](Get-RcProp $x 'RecordedZone' '');$rt=[string](Get-RcProp $x 'RecordedTime' '')
                if(-not $z -or -not $rt -or $z -eq $word -or $z -eq 'not known' -or [string]$x.Precision -eq 'date only' -or $seen.ContainsKey($z)){continue}
                $seen[$z]=1;$d=ConvertTo-RcDate $rt
                $orig.Add(($(if($z -eq 'UTC'){$d.ToString('HH:mm',$ci)}else{Format-RcClock $d})+' '+$z+$(if($d.Date -ne $start.Date){' '+$d.ToString('MM/dd',$ci)}else{''})))
                if($orig.Count -ge 2){break}
            }
        }
        [pscustomobject]@{Row=$r;Section=$(if($before){Format-RcDaySection 'Before x' $mainZ}else{Format-RcDaySection $sec $mainZ});Time=$time
            Orig=$(if($orig.Count){'('+($orig.ToArray() -join '; ')+' as recorded)'}else{''})
            Record=$(if($r.EditedRecord){[string]$r.EditedRecord}else{[string]$r.Record});Address=$(if($r.EditedAddress){[string]$r.EditedAddress}else{[string]$r.Address})
            Shows=$(if($edited){$edited}else{$shows});Notes=$notes;Sources=[string]$r.Sources;Hot=($r.Highlight -eq 'yes');TimesConverted=$conv}
    }
}
function Get-RcWho {
    # Record label -> the kind of record and who it is, from the case labels only (nothing is inferred).
    param([string]$Record)
    $kind=($Record -replace '\s*\([^)]*\)\s*$','').Trim()
    $m=[regex]::Match($Record,'\(([^)]+)\)\s*$');$who='';$cls=''
    if($m.Success){
        $who=$m.Groups[1].Value
        if($who -match '(?i)^attacker$'){$who='Attacker';$cls='bad'}
        elseif($who -match '(?i)fake'){$who=$who.Substring(0,1).ToUpperInvariant()+$who.Substring(1);$cls='bad'}
        elseif($kind -like 'Account*'){$cls='person'}else{$cls='ok'}
    }
    [pscustomobject]@{Kind=$kind;Who=$who;Class=$cls}
}
function Split-RcRowColumns {
    # 7.2: one row -> the printed table's columns: the outside record (bank, phone, email), the computer, the person's
    # written account and any call in progress. Only the printed layout changes; the row is kept exactly as reviewed.
    param($It)
    $rec=[string]$It.Record;$text=([string]$It.Shows).Trim()
    $calls=New-Object 'System.Collections.Generic.List[string]'
    $rx='\s*The ([^.]{0,40}?call from [^.]+?) is in progress\.'
    foreach($m in [regex]::Matches($text,$rx)){$calls.Add($m.Groups[1].Value+' in progress')}
    $text=([regex]::Replace($text,$rx,'')).Trim()
    $out='';$comp='';$acct=''
    if($rec -like 'Account*'){$acct=($text -replace '^Statement:\s*','')}
    elseif($rec -like 'Laptop*'){$comp=$text}
    else{
        $i=$text.IndexOf('Laptop: ')
        if($i -ge 0){$out=$text.Substring(0,$i).Trim();$comp=$text.Substring($i+8).Trim()}else{$out=$text}
        $kind=(($rec -replace '\s*\([^)]*\)\s*$','') -replace ' \+ laptop$','').Trim()
        if($kind -and $out.StartsWith($kind+': ')){$out=$out.Substring($kind.Length+2)}
    }
    [pscustomobject]@{Outside=$out;Computer=$comp;Account=$acct;Calls=$calls.ToArray()}
}
function Get-RcTableLayout {
    # Which columns this case needs and what to call them, taken from the case itself.
    param($Case,$Items)
    $kinds=New-Object 'System.Collections.Generic.List[string]';$hasComp=$false;$hasAcct=$false
    foreach($it in $Items){
        $c=Split-RcRowColumns $it
        if($c.Outside -or @($c.Calls).Count){$k=(((Get-RcWho ([string]$it.Record)).Kind) -replace ' \+ laptop$','').Trim();if($k -and $k -notlike 'Laptop*' -and $k -notlike 'Account*' -and -not $kinds.Contains($k)){$kinds.Add($k)}}
        if($c.Computer){$hasComp=$true}
        if($c.Account -or [string]$it.Notes){$hasAcct=$true}
    }
    $outLabel='Outside records'
    if($kinds.Count -ge 1 -and $kinds.Count -le 3){
        $w=@($kinds.ToArray() | ForEach-Object {$_.ToLowerInvariant()})
        $first=$w[0].Substring(0,1).ToUpperInvariant()+$w[0].Substring(1)
        $outLabel=$(if($w.Count -eq 1){$first}elseif($w.Count -eq 2){$first+' and '+$w[1]}else{$first+', '+$w[1]+' and '+$w[2]})+' records'
    }
    $cmp=@(@($Case.Subject.Computers) | Where-Object {$_})
    $compLabel='Laptop'+$(if($cmp.Count){' ('+($cmp -join ', ')+')'}else{''})
    $people=@(Get-RcSources $Case | Where-Object {$_.Type -eq 'Statement' -and $_.Person} | ForEach-Object {(([string]$_.Person) -split '[ ,]')[0]} | Select-Object -Unique)
    $acctLabel=if($people.Count -eq 1){$people[0]+[char]0x2019+'s account'}else{'Written accounts'}
    [pscustomobject]@{Outside=$outLabel;Computer=$compLabel;Account=$acctLabel;HasComputer=$hasComp;HasAccount=$hasAcct}
}
function Get-RcColumns {
    # Column keys, headings and relative widths; the computer and account columns appear only when the case has them.
    param($L)
    $c=New-Object 'System.Collections.Generic.List[object]'
    $c.Add([pscustomobject]@{Key='id';Head='ID';W=4.2});$c.Add([pscustomobject]@{Key='t';Head='Time';W=8});$c.Add([pscustomobject]@{Key='who';Head='Who';W=8})
    $c.Add([pscustomobject]@{Key='ip';Head='Where';W=10});$c.Add([pscustomobject]@{Key='out';Head=$L.Outside;W=20})
    if($L.HasComputer){$c.Add([pscustomobject]@{Key='comp';Head=$L.Computer;W=21})}
    if($L.HasAccount){$c.Add([pscustomobject]@{Key='ac';Head=$L.Account;W=22})}
    $c.Add([pscustomobject]@{Key='src';Head='Source';W=6.6})
    $sum=0.0;foreach($x in $c){$sum+=$x.W};foreach($x in $c){$x.W=$x.W*100.0/$sum}
    $c.ToArray()
}
function Write-RcTimelineHtml {
    param($Case,$Items,$Numbers,[string]$Path,[string]$StatusText,[bool]$Draft,[string]$ZoneWord='')
    $main=Get-RcCaseMain $Case;$last=$main.End.AddDays(-1)
    $range=if($main.Start.Year -eq $last.Year){$main.Start.ToString('MM/dd')+[char]0x2013+$last.ToString('MM/dd/yyyy')}else{$main.Start.ToString('MM/dd/yyyy')+[char]0x2013+$last.ToString('MM/dd/yyyy')}
    $title=([string]$Case.Matter+': Timeline of Events, '+$range)
    $subParts=@([string]$Case.Organization)
    $acc=@($Case.Subject.Accounts);$cmp=@($Case.Subject.Computers)
    if($acc.Count){$subParts+=('User account'+$(if($acc.Count -gt 1){'s'}else{''})+' '+($acc -join ', '))}
    if($cmp.Count){$subParts+=('Computer'+$(if($cmp.Count -gt 1){'s'}else{''})+' '+($cmp -join ', '))}
    $subParts+=($StatusText+', '+(Get-Date).ToString('MM/dd/yyyy'))
    $foot=([string]$Case.Matter+' '+$script:RcMid+' Timeline '+$script:RcMid+' '+$StatusText+$(if($ZoneWord){' '+$script:RcMid+' times '+$ZoneWord}else{''}))
    $h=New-Object Text.StringBuilder
    [void]$h.Append('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>'+(ConvertTo-RcHtml $title)+'</title><style>'+$script:RcCss.Replace('FOOTLEFT',('"'+($foot -replace '\\','\\' -replace '"','\"')+'"'))+'</style></head><body>')
    [void]$h.Append('<h1>'+(ConvertTo-RcHtml $title)+'</h1><p class="sub">'+(ConvertTo-RcHtml ((@($subParts | Where-Object {$_})) -join (' '+$script:RcMid+' ')))+$(if($Draft){' '+$script:RcMid+' <span class="draftmark">DRAFT '+$script:RcEm+' rows still need review</span>'}else{''})+'</p>')
    [void]$h.Append('<div class="grid"><div class="box"><b class="h">How to read this timeline</b>'+(Get-RcHowToRead $Case (@($Items | Where-Object {$_.Hot}).Count -gt 0) $ZoneWord)+'</div>')
    [void]$h.Append('<div class="box"><b class="h">Sources</b><ul>'+((Get-RcSourceLines $Case) -join '')+'</ul></div></div>')
    # 7.2: one table per day, laid out like the Evidence-Based Analysis: who, where, the outside record, the computer and
    # the person's account side by side, so each moment reads across one row.
    $L=Get-RcTableLayout $Case $Items;$cols=@(Get-RcColumns $L)
    $colgroup='<colgroup>'+((@($cols | ForEach-Object {'<col style="width:'+$_.W.ToString('0.##',[Globalization.CultureInfo]::InvariantCulture)+'%">'})) -join '')+'</colgroup><thead><tr>'+((@($cols | ForEach-Object {'<th>'+(ConvertTo-RcHtml $_.Head)+'</th>'})) -join '')+'</tr></thead><tbody>'
    $hasBad=@($Items | Where-Object {(Get-RcWho ([string]$_.Record)).Class -eq 'bad'}).Count -gt 0
    [void]$h.Append('<div class="legend"><span><span class="sw" style="background:#fff3ec;box-shadow:inset 3px 0 0 #c8471f"></span>Activity from addresses or numbers labelled attacker or fake, and the laptop in the same minutes</span>'+$(if($hasBad){'<span><span class="chip bad">Attacker</span> labelled in the case</span>'}else{''})+'<span><span class="chip person">Name</span> written account</span><span style="color:#5d6872">'+$script:RcEm+' nothing recorded in that column</span></div>')
    $cur=$null
    foreach($it in $Items){
        if($it.Section -ne $cur){if($cur){[void]$h.Append('</tbody></table></div>')};$cur=$it.Section;[void]$h.Append('<h2 class="day">'+(ConvertTo-RcHtml $cur)+'</h2><div class="tw"><table>'+$colgroup)}
        $c=Split-RcRowColumns $it;$w=Get-RcWho ([string]$it.Record)
        $addr=if($it.Address){[string]$it.Address}else{$script:RcEm};if($addr -eq [string][char]0x2013 -or $addr -eq '-'){$addr=$script:RcEm}
        $none='<span class="none">'+$script:RcEm+'</span>'
        $cell=@{}
        $cell['id']='<td class="id">'+(ConvertTo-RcHtml $Numbers[[string]$it.Row.RowId])+'</td>'
        $cell['t']='<td class="t">'+(ConvertTo-RcHtml $it.Time)+$(if($it.Orig){'<span class="orig">'+(ConvertTo-RcHtml $it.Orig)+'</span>'}else{''})+'</td>'
        $cell['who']='<td><span class="kind">'+(ConvertTo-RcHtml $w.Kind)+'</span>'+$(if($w.Who){'<span class="chip '+$w.Class+'">'+(ConvertTo-RcHtml $w.Who)+'</span>'}else{''})+'</td>'
        $cell['ip']='<td class="ip">'+$(if($addr -eq $script:RcEm){$none}else{ConvertTo-RcHtml $addr})+'</td>'
        $cell['out']='<td>'+$(if($c.Outside){ConvertTo-RcHtml $c.Outside}elseif(-not @($c.Calls).Count){$none}else{''})+((@($c.Calls | ForEach-Object {'<span class="call">Call: '+(ConvertTo-RcHtml $_)+'</span>'})) -join '')+'</td>'
        $cell['comp']='<td>'+$(if($c.Computer){ConvertTo-RcHtml $c.Computer}else{$none})+'</td>'
        $notes=Get-RcNoteHtml $it.Notes
        $cell['ac']='<td class="ac">'+$(if($c.Account){'<span class="said">'+(ConvertTo-RcHtml $c.Account)+'</span>'}else{''})+$notes+$(if(-not $c.Account -and -not $notes){$none}else{''})+'</td>'
        $cell['src']='<td class="src">'+((@(([string]$it.Sources) -split ';\s*' | Where-Object {$_} | ForEach-Object {ConvertTo-RcHtml $_})) -join '<br>')+'</td>'
        [void]$h.Append('<tr class="'+$(if($it.Hot){'hot'}else{''})+'">'+((@($cols | ForEach-Object {$cell[$_.Key]})) -join '')+'</tr>')
    }
    if($cur){[void]$h.Append('</tbody></table></div>')}
    $still=@(@($Case.StillToObtain) | Where-Object {$_})
    if($still.Count){[void]$h.Append('<p class="foot">Still to obtain: '+(ConvertTo-RcHtml ($still -join '; '))+'.</p>')}
    [void]$h.Append('</body></html>')
    [IO.File]::WriteAllText($Path,$h.ToString(),(New-Object Text.UTF8Encoding $false))
    return $title
}
function Find-RcBrowser {
    # Edge is on every Windows 10/11 PC; Chrome or Chromium also works. RAR_PDF_BROWSER overrides (testing).
    $c=@()
    if($env:RAR_PDF_BROWSER){$c+=$env:RAR_PDF_BROWSER}
    foreach($pf in @(${env:ProgramFiles(x86)},$env:ProgramFiles,$env:LOCALAPPDATA) | Where-Object {$_}){$c+=@((Join-Path $pf 'Microsoft\Edge\Application\msedge.exe'),(Join-Path $pf 'Google\Chrome\Application\chrome.exe'))}
    foreach($x in $c){if($x -and (Test-Path -LiteralPath $x)){return $x}}
    return ''
}
function Convert-RcHtmlToPdf {
    param([string]$Html,[string]$Pdf,[string]$Browser)
    $prof=Join-Path ([IO.Path]::GetTempPath()) ('rar-pdf-'+[guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Force -Path $prof)
    try{
        $uri=([Uri]::new((Resolve-Path -LiteralPath $Html).Path)).AbsoluteUri
        $argv=@('--headless=new','--disable-gpu','--no-first-run','--no-default-browser-check','--no-pdf-header-footer','--run-all-compositor-stages-before-draw',('--user-data-dir='+$prof),('--print-to-pdf='+$Pdf),$uri)
        if($env:OS -ne 'Windows_NT'){$argv=@('--no-sandbox')+$argv}
        $sp=@{FilePath=$Browser;ArgumentList=@($argv | ForEach-Object {if($_ -match '\s'){'"'+$_+'"'}else{$_}});PassThru=$true;RedirectStandardError=(Join-Path $prof 'stderr.txt');RedirectStandardOutput=(Join-Path $prof 'stdout.txt')}
        if($env:OS -eq 'Windows_NT'){$sp.WindowStyle='Hidden'}
        $p=Start-Process @sp
        $swx=[Diagnostics.Stopwatch]::StartNew()
        if(-not $p.WaitForExit(120000)){try{$p.Kill()}catch{};throw 'The browser did not finish the PDF within 2 minutes.'}
        if((Get-Variable -Name RarLog -Scope Global -ErrorAction SilentlyContinue) -and $global:RarLog){Write-RarProcess $Browser (($argv | Where-Object {$_ -notlike '--user-data-dir=*'}) -join ' ') ([int]$p.ExitCode) $swx.Elapsed.TotalSeconds ''}
        if(-not (Test-Path -LiteralPath $Pdf) -or (Get-Item -LiteralPath $Pdf).Length -lt 1000){throw ('The browser did not write the PDF: '+((Get-Content -LiteralPath (Join-Path $prof 'stderr.txt') -Raw -ErrorAction SilentlyContinue) -replace '\s+',' ').Trim())}
    } finally {Remove-Item -LiteralPath $prof -Recurse -Force -ErrorAction SilentlyContinue}
}
function Write-RcPlainPdf {
    # Where no browser exists (Windows PE): the built-in writer draws the same day-by-day table, landscape.
    param($Case,$Items,$Numbers,[string]$Path,[string]$Title,[string]$StatusText,[string]$Root,[string]$ZoneWord='')
    $D=New-ReviewPdf $Path $Title (Join-Path $Root 'pdf-font-widths.json');$D.Brand='CASE TIMELINE / V'+$script:RcVersion;$D.Continued=$Title
    $D | Add-Member NoteProperty PageW 792.0 -Force;$D | Add-Member NoteProperty PageH 612.0 -Force
    $X0=28.0;$TW=736.0;$Bottom=578.0;$fs=6.8;$lh=8.4
    $plain={param([string]$s) [regex]::Replace([Net.WebUtility]::HtmlDecode(($s -replace '<[^>]+>',' ')),'\s+',' ').Trim()}
    $sub=([string]$Case.Organization+' | '+$StatusText+' | '+(Get-Date).ToString('MM/dd/yyyy')+$(if($ZoneWord){' | times '+$ZoneWord}else{''}))
    $page={
        $D.Commands=New-Object Text.StringBuilder;$D.Pages.Add($D.Commands);$D.PageNumber++
        Draw-PdfRectangle $D 0 0 792 50 '#123047'
        Draw-PdfText $D ([string]$D.Brand) $X0 10 7 '#72D6CE' 'Helvetica-Bold'
        $t=Convert-PdfText $Title;$z=15.0;while((Get-PdfWidth $D $t $z 'Helvetica-Bold') -gt $TW -and $z -gt 10){$z--}
        Draw-PdfText $D $t $X0 21 $z '#FFFFFF' 'Helvetica-Bold'
        Draw-PdfText $D $sub $X0 (24+$z) 6.8 '#D8E5EE'
        Draw-PdfText $D ('CONFIDENTIAL | '+[string]$Case.Matter+' | Timeline') $X0 592 6.5 '#536677'
        Draw-PdfText $D ('Page '+$D.PageNumber) 730 592 6.5 '#536677'
        $D.Y=62.0
    }
    $para={param([string]$Head,[string]$Text)
        $ls=@(Get-PdfLines $D $Text ($TW-16) 7.2);$hh=14+$ls.Count*9+6
        if($D.Y+$hh -gt $Bottom){& $page}
        Draw-PdfRectangle $D $X0 $D.Y $TW $hh '#F2F6F9';Draw-PdfRectangle $D $X0 $D.Y 3 $hh '#1F3A5A'
        Draw-PdfText $D $Head ($X0+10) ($D.Y+5) 8 '#1F3A5A' 'Helvetica-Bold';$ty=$D.Y+16
        foreach($l in $ls){Draw-PdfText $D $l ($X0+10) $ty 7.2 '#123047';$ty+=9}
        $D.Y+=$hh+6}
    & $page
    & $para 'How to read this timeline' (& $plain (Get-RcHowToRead $Case $true $ZoneWord))
    & $para 'Sources' ((@(Get-RcSourceLines $Case | ForEach-Object {& $plain $_})) -join '   ')
    $L=Get-RcTableLayout $Case $Items;$cols=@(Get-RcColumns $L)
    $xs=@{};$ws=@{};$x=$X0;foreach($c in $cols){$xs[$c.Key]=$x;$ws[$c.Key]=$TW*$c.W/100.0;$x+=$ws[$c.Key]}
    $header={
        Draw-PdfRectangle $D $X0 $D.Y $TW 13 '#E9EEF3'
        foreach($c in $cols){Draw-PdfText $D ((Convert-PdfText $c.Head).ToUpperInvariant()) ($xs[$c.Key]+3) ($D.Y+3.5) 6 '#4F5B66' 'Helvetica-Bold'}
        $D.Y+=13}
    $day={param([string]$Text)
        if($D.Y+40 -gt $Bottom){& $page}
        $D.Y+=6;Draw-PdfRectangle $D $X0 $D.Y $TW 15 '#1F3A5A';Draw-PdfText $D $Text ($X0+6) ($D.Y+3.5) 8.5 '#FFFFFF' 'Helvetica-Bold';$D.Y+=15;& $header}
    $cur=$null;$n=0
    foreach($it in $Items){
        if($it.Section -ne $cur){$cur=$it.Section;$n=0;& $day $cur}
        $c=Split-RcRowColumns $it;$w=Get-RcWho ([string]$it.Record);$n++
        $addr=[string]$it.Address;if(-not $addr -or $addr -in '-',[string][char]0x2013){$addr=[string][char]0x2014}
        $txt=@{}
        $txt['id']=@(@{T=[string]$Numbers[[string]$it.Row.RowId];F='Courier';C='#5D6872'})
        $txt['t']=@(@{T=(([string]$it.Time) -replace ([string][char]0x2013),(' '+[char]0x2013+' '));F='Helvetica-Bold';C='#14324F'});if($it.Orig){$txt['t']+=@{T=[string]$it.Orig;F='Helvetica';C='#5D6872'}}
        $txt['who']=@(@{T=$w.Kind;F='Helvetica';C='#3D4851'});if($w.Who){$txt['who']+=@{T=$w.Who;F='Helvetica-Bold';C=$(if($w.Class -eq 'bad'){'#A3221B'}elseif($w.Class -eq 'person'){'#1F3A5A'}else{'#1D6B45'})}}
        $txt['ip']=@(@{T=$addr;F='Helvetica';C='#123047'})
        $txt['out']=@();if($c.Outside){$txt['out']+=@{T=$c.Outside;F='Helvetica';C='#123047'}};foreach($k in @($c.Calls)){$txt['out']+=@{T=('Call: '+$k);F='Helvetica';C='#A3221B'}};if(-not $txt['out'].Count){$txt['out']=@(@{T=[string][char]0x2014;F='Helvetica';C='#AAB3BB'})}
        $txt['comp']=@(@{T=$(if($c.Computer){$c.Computer}else{[string][char]0x2014});F='Helvetica';C=$(if($c.Computer){'#123047'}else{'#AAB3BB'})})
        $txt['ac']=@();if($c.Account){$txt['ac']+=@{T=('"'+$c.Account+'"');F='Helvetica';C='#123047'}}
        foreach($nt in @(([string]$it.Notes) -split ' \|\| ' | Where-Object {$_})){$mm=[regex]::Match(($nt -replace '^Proposed link:','Not yet confirmed:'),'^([^:]+):\s*(.*)$');if($mm.Success){$txt['ac']+=@{T=($mm.Groups[1].Value+':');F='Helvetica-Bold';C=$(if($mm.Groups[1].Value -like 'Matches*'){'#1D7A4F'}elseif($mm.Groups[1].Value -like 'Time corrected*'){'#B5651D'}else{'#536779'})};$txt['ac']+=@{T=$mm.Groups[2].Value;F='Helvetica';C='#536779'}}else{$txt['ac']+=@{T=$nt;F='Helvetica';C='#536779'}}}
        if(-not $txt['ac'].Count){$txt['ac']=@(@{T=[string][char]0x2014;F='Helvetica';C='#AAB3BB'})}
        $txt['src']=@(@{T=([string]$it.Sources);F='Helvetica';C='#3D4851'})
        $lines=@{};$max=1
        foreach($cc in $cols){$all=@();foreach($piece in $txt[$cc.Key]){foreach($l in @(Get-PdfLines $D $piece.T ($ws[$cc.Key]-6) $fs $piece.F)){$all+=,@($l,$piece.F,$piece.C)}};$lines[$cc.Key]=$all;if($all.Count -gt $max){$max=$all.Count}}
        $hgt=$max*$lh+6
        if($D.Y+$hgt -gt $Bottom){& $page;Draw-PdfText $D ($cur+' (continued)') $X0 $D.Y 8 '#1F3A5A' 'Helvetica-Bold';$D.Y+=12;& $header}
        $fill=if($it.Hot){'#FFF3EC'}elseif($n % 2 -eq 0){'#FAFBFC'}else{'#FFFFFF'}
        Draw-PdfRectangle $D $X0 $D.Y $TW $hgt $fill
        if($it.Hot){Draw-PdfRectangle $D $X0 $D.Y 2.5 $hgt '#C8471F'}
        Draw-PdfRectangle $D $X0 ($D.Y+$hgt-0.5) $TW 0.5 '#E3E7EB'
        foreach($cc in $cols){$ty=$D.Y+3;foreach($l in $lines[$cc.Key]){Draw-PdfText $D $l[0] ($xs[$cc.Key]+3) $ty $fs $l[2] $l[1];$ty+=$lh}}
        $D.Y+=$hgt
    }
    [void](Save-ReviewPdf $D)
}
function Publish-RcTimeline {
    # Publishes a new version. Blocked while rows need review, unless -AsDraft ("Draft" in the footer and subtitle).
    # -Final publishes it as Final (anyone may; the user name is recorded).
    # 7.2: -Zone prints every time in another zone (Eastern, Pacific, UTC, This computer ...); empty = the case zone.
    # The evidence, reviews, edits and T-numbers do not change. Rows you edited whose times were converted must be
    # checked once per zone before a non-draft version (-ZoneChecked records that you checked them).
    param($Case,[switch]$AsDraft,[switch]$Final,[string]$Root='',[string]$Zone='',[switch]$ZoneChecked)
    $sum=Get-RcReviewSummary $Case
    if($sum.NeedsReview -gt 0 -and -not $AsDraft){throw ([string]$sum.NeedsReview+' rows still need review. Review them, or publish as a draft.')}
    if($Final -and $AsDraft){throw 'A version cannot be both Final and a draft.'}
    $held=@(Get-RcHeldSources $Case)
    if($held.Count -and -not $AsDraft){throw ('Set the time zone for '+(@($held | ForEach-Object {$_.Code}) -join ', ')+' first: its records are held out of the timeline. Or publish as a draft.')}
    $ctz=Get-RcTz $Case;$rtz=if($Zone){Resolve-RcZone $Case $Zone}else{$ctz}
    if($null -eq $rtz){throw ('Unknown time zone for the report: '+$Zone)}
    $zoneWord=Get-RcZoneWord $rtz
    $alt=$null
    if($rtz.Id -ne $ctz.Id){$alt=@{};foreach($a in @(Invoke-RcDraft $Case -InZone $rtz -NoSave)){$alt[[string]$a.RowId]=$a}}
    $recIdx=@{};$rp0=Join-Path $Case.Path 'records.csv';if(Test-Path -LiteralPath $rp0){foreach($x in @(Import-Csv -LiteralPath $rp0)){$recIdx[[string]$x.RecordId]=$x}}
    $items=@(Get-RcPublishRows $Case $alt $ctz $rtz $recIdx)
    $pendingZone=@(Get-RcZoneChecks $Case $items $zoneWord)
    if($pendingZone.Count -and -not $AsDraft){
        if($ZoneChecked){Confirm-RcZoneChecks $Case $pendingZone $zoneWord}
        else{throw ('ZONECHECK: '+$pendingZone.Count+' rows you edited had their times converted to '+$zoneWord+'. Check them, then publish again: '+((@($pendingZone | ForEach-Object {[string]$_.Row.RowId+' "'+$_.Shows+'"'})) -join ' || '))}
    }
    if(-not $items.Count){throw 'There are no kept rows to publish.'}
    $numbers=Set-RcTNumbers $Case @($items | ForEach-Object {$_.Row})
    $pubRoot=Join-Path $Case.Path 'published';[void](New-Item -ItemType Directory -Force -Path $pubRoot)
    $n=1+@(Get-ChildItem -LiteralPath $pubRoot -Directory | Where-Object {$_.Name -match '^v\d+_'}).Count
    $dir=Join-Path $pubRoot ('v'+$n+'_'+(Get-Date).ToString('yyyyMMdd-HHmm'));[void](New-Item -ItemType Directory -Force -Path $dir)
    $statusText=if($Final){'Final'}elseif($AsDraft){'Draft'}else{[string](Get-RcProp $Case 'Status' 'Draft for internal review')}
    $base=(Get-RcSlug ([string]$Case.Matter))+'-Timeline-v'+$n
    $html=Join-Path $dir ($base+'.html');$pdf=Join-Path $dir ($base+'.pdf')
    $title=Write-RcTimelineHtml $Case $items $numbers $html $statusText ([bool]$AsDraft) $zoneWord
    $how='';$browser=Find-RcBrowser
    if($browser){try{Convert-RcHtmlToPdf $html $pdf $browser;$how=('printed by '+[IO.Path]::GetFileNameWithoutExtension($browser))}catch{$how=('browser failed: '+$_.Exception.Message)}}
    if((Test-Path -LiteralPath $pdf) -and (Get-Item -LiteralPath $pdf).Length -lt 1000){Remove-Item -LiteralPath $pdf -Force}
    if(-not (Test-Path -LiteralPath $pdf)){
        if(-not $Root){$Root=Split-Path (Split-Path $Case.Path -Parent) -Parent}
        if((Get-Command Save-ReviewPdf -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $Root 'pdf-font-widths.json'))){Write-RcPlainPdf $Case $items $numbers $pdf $title $statusText $Root $zoneWord;$how=($how+$(if($how){'; '}else{''})+'plain PDF from the built-in writer').Trim()}
    }
    # rows as published
    $pr=@($items | ForEach-Object {[pscustomobject]@{ID=$numbers[[string]$_.Row.RowId];Section=$_.Section;Time=$_.Time;Record=$_.Record;Address=$_.Address;Shows=$_.Shows;Notes=$_.Notes;Sources=$_.Sources;Highlighted=$(if($_.Hot){'yes'}else{''});RowId=$_.Row.RowId;RecordIds=$_.Row.RecordIds;EditedByExaminer=$(if($_.Row.EditedShows -or $_.Row.EditedRecord -or $_.Row.EditedAddress){'yes'}else{''});AsRecorded=$_.Orig;TimesConverted=$(if($_.TimesConverted){'yes'}else{''});Zone=$zoneWord}})
    $pr | Export-Csv -LiteralPath (Join-Path $dir ($base+'-rows.csv')) -NoTypeInformation -Encoding UTF8
    # evidence index: every imported file and collected record file, with SHA-256
    $idx=New-Object 'System.Collections.Generic.List[object]'
    foreach($s in (Get-RcSources $Case)){$f=Join-Path (Join-Path $Case.Path 'sources') $s.File;$idx.Add([pscustomobject]@{Kind='Imported source';Code=$s.Code;File=('sources\'+$s.File);OriginalPath=$s.OriginalPath;SHA256=$(if(Test-Path -LiteralPath $f){(Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash}else{'missing'});RecordedAtImport=$s.SHA256;Bytes=$s.Bytes;ProvidedBy=$s.ProvidedBy;TimesInFile=$(if([string](Get-RcProp $s 'Zone' '') -match '^(?i)(case|local)?$'){'Case zone ('+(Get-RcTzWord $Case)+')'}else{[string]$s.Zone})})}
    foreach($f in @(Get-ChildItem -LiteralPath (Join-Path $Case.Path 'collected') -Recurse -File -ErrorAction SilentlyContinue)){$idx.Add([pscustomobject]@{Kind='Collected';Code=(Split-Path $f.DirectoryName -Leaf);File=$f.FullName.Substring($Case.Path.Length+1);OriginalPath='';SHA256=(Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash;RecordedAtImport='';Bytes=$f.Length;ProvidedBy=''})}
    foreach($k in 'records.csv','labels.csv','rows.csv','review-log.csv','review-links.csv','numbers.csv','case.json','sources.json'){$f=Join-Path $Case.Path $k;if(Test-Path -LiteralPath $f){$idx.Add([pscustomobject]@{Kind='Case file';Code='';File=$k;OriginalPath='';SHA256=(Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash;RecordedAtImport='';Bytes=(Get-Item -LiteralPath $f).Length;ProvidedBy=''})}}
    $idx | Export-Csv -LiteralPath (Join-Path $dir ($base+'-evidence-index.csv')) -NoTypeInformation -Encoding UTF8
    foreach($k in @($html,$pdf)){if(Test-Path -LiteralPath $k){$idx.Add([pscustomobject]@{Kind='Published';Code=('v'+$n);File=$k.Substring($Case.Path.Length+1);OriginalPath='';SHA256=(Get-FileHash -LiteralPath $k -Algorithm SHA256).Hash;RecordedAtImport='';Bytes=(Get-Item -LiteralPath $k).Length;ProvidedBy=''})}}
    $info=[pscustomobject]@{Version=$n;Status=$statusText;Zone=$zoneWord;CaseZone=(Get-RcZoneWord $ctz);TimesConvertedRows=@($items | Where-Object {$_.TimesConverted} | ForEach-Object {[string]$_.Row.RowId});Draft=[bool]$AsDraft;Final=[bool]$Final;PublishedBy=(Get-RcUser);Published=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Rows=$items.Count;Highlighted=@($items | Where-Object {$_.Hot}).Count;NeedsReviewAtPublish=$sum.NeedsReview;Pdf=$how;Title=$title
        Files=@($idx | Where-Object {$_.Kind -eq 'Published'} | ForEach-Object {[pscustomobject]@{File=$_.File;SHA256=$_.SHA256}})}
    Write-RcJson $info (Join-Path $dir 'publish.json')
    if($Final){$Case.Status='Final';Save-RcCase $Case}
    Add-RcLog $Case.Path 'publish' ('v'+$n+' '+$statusText+': '+$items.Count+' rows; '+$how)
    Add-RcReviewLog $Case ('v'+$n) 'Published' '' $statusText
    return [pscustomobject]@{Version=$n;Folder=$dir;Html=$html;Pdf=$(if(Test-Path -LiteralPath $pdf){$pdf}else{''});How=$how;Rows=$items.Count}
}
