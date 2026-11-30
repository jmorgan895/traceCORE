# traceCORE - evidence timeline: imported third-party records + this tool's own computer records.
# Comparisons: each sign-in against known IPs, phone calls near it and what the computer was doing; each call
# against known numbers and sign-ins near it; each statement against the objective records nearest to it.
# Statements are checked, never assumed: the report says which record supports a statement, or how far the
# nearest record is. Labels (real company, staff, attacker, fake caller) come only from the known-values list.

function Read-EvRecordsCsv {
    param([string]$Path)
    if(-not (Test-Path -LiteralPath $Path)){return @()}
    @(Import-Csv -LiteralPath $Path | Where-Object {$_.Include -ne 'no'})
}
function Get-EvTrustText {param([string]$Trust) switch -Regex ($Trust){'(?i)attack|fraud|fake'{'Attacker / fake'}'(?i)trust|real|bank|vendor'{'Trusted organization'}'(?i)ours|staff|office|home|employee'{'Our people / places'}'(?i)susp'{'Suspicious'}default{'Unknown'}}}
function Get-EvLabelFor {
    param($Known,$Rec)
    $hit=$null
    if($Rec.IP){$hit=Find-EvKnown $Known $Rec.IP 'IP'}
    if(-not $hit -and $Rec.Number){$hit=Find-EvKnown $Known $Rec.Number 'Phone'}
    if(-not $hit -and $Rec.User){$hit=Find-EvKnown $Known $Rec.User 'Email'}
    $hit
}
function Read-EvComputerRecords {
    # Records this tool produced earlier: IT health check (collected.json), usage timeline (timeline.csv), incident trace (Case-Timeline*.csv),
    # or any CSV with a time column. Returns Events (points) and Intervals (program on screen, asleep, locked).
    param([string[]]$Folders)
    $ev=New-Object 'System.Collections.Generic.List[object]';$iv=New-Object 'System.Collections.Generic.List[object]';$src=New-Object 'System.Collections.Generic.List[object]'
    $pt={param($s) $v=[datetime]::MinValue;if([datetime]::TryParse([string]$s,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$v)){$v}else{$null}}
    foreach($f in @($Folders | Where-Object {$_})){
        if(-not (Test-Path -LiteralPath $f)){continue}
        $name=Split-Path $f -Leaf
        $cj=Join-Path $f 'collected.json'
        if(Test-Path -LiteralPath $cj){
            $hm=Get-Content -LiteralPath $cj -Raw -Encoding UTF8 | ConvertFrom-Json;$n=0
            foreach($e in @($hm.Events)){
                if($e.Severity -eq 'Info' -and $e.Kind -notin 'Startup','PlannedRestart','Sleep','Wake','RemoteSignIn','UpdateInstalled','SoftwareInstalled','NewTask'){continue}
                $t=& $pt $e.Time;if(-not $t){continue}
                $ev.Add([pscustomobject]@{Time=$t;Category='Computer';What=$e.What;Detail=$e.Detail;Value='';Source=('IT health check '+$name);Ref=$e.Source});$n++
            }
            $src.Add([pscustomobject]@{Source=$name;Type='IT health check';Records=$n});continue
        }
        $tl=Join-Path $f 'timeline.csv'
        if((Test-Path -LiteralPath $tl) -and (Test-Path -LiteralPath (Join-Path $f 'pages-opened.csv'))){
            $n=0
            foreach($r in @(Import-Csv -LiteralPath $tl)){
                $t=& $pt $r.TimeLocal;if(-not $t){continue};$u=& $pt $r.UntilLocal
                if($r.Type -eq 'Program on screen' -and $u){$iv.Add([pscustomobject]@{Start=$t;End=$u;State='In use';What=$r.What});continue}
                if($r.Type -eq 'Computer'){$ev.Add([pscustomobject]@{Time=$t;Category='Computer';What=$r.What;Detail=$r.Detail;Value='';Source=('Usage timeline '+$name);Ref=$r.Source});$n++}
                elseif($r.Type -eq 'Web page'){$ev.Add([pscustomobject]@{Time=$t;Category='Web page';What=$r.What;Detail=$r.Detail;Value=$r.What;Source=('Usage timeline '+$name);Ref=$r.Source});$n++}
            }
            $src.Add([pscustomobject]@{Source=$name;Type='Usage timeline';Records=$n});continue
        }
        foreach($csv in @(Get-ChildItem -LiteralPath $f -Filter '*.csv' -File | Where-Object {$_.Name -like 'Case-Timeline*' -or $_.Name -like '*timeline*'} | Select-Object -First 2)){
            $rows=@(Import-Csv -LiteralPath $csv.FullName);if(-not $rows.Count){continue}
            $cols=@($rows[0].PSObject.Properties | ForEach-Object {$_.Name})
            $tc=@($cols | Where-Object {$_ -match '(?i)^(time|timelocal|timestamp|local ?time|time ?\(local\)|datetime)$'} | Select-Object -First 1)
            if(-not $tc.Count){continue};$n=0
            foreach($r in $rows){$t=& $pt $r.($tc[0]);if(-not $t){continue};$desc=(@($cols | Where-Object {$_ -ne $tc[0]} | ForEach-Object {[string]$r.$_} | Where-Object {$_}) | Select-Object -First 4) -join ' | ';$ev.Add([pscustomobject]@{Time=$t;Category='Computer';What='Incident trace record';Detail=$desc;Value='';Source=($csv.Name);Ref=''});$n++}
            $src.Add([pscustomobject]@{Source=$csv.Name;Type='Timeline CSV';Records=$n})
        }
    }
    [pscustomobject]@{Events=$ev.ToArray();Intervals=$iv.ToArray();Sources=$src.ToArray()}
}
function Get-EvComputerState {
    param($Computer,[datetime]$T)
    if(-not $Computer -or -not (@($Computer.Intervals).Count -or @($Computer.Events).Count)){return 'No computer records loaded'}
    $in=@($Computer.Intervals | Where-Object {$_.Start -le $T.AddMinutes(1) -and $_.End -ge $T.AddMinutes(-1)})
    if($in.Count){return ('In use: '+$in[0].What)}
    $prev=@($Computer.Events | Where-Object {$_.Category -eq 'Computer' -and $_.Time -le $T} | Sort-Object Time | Select-Object -Last 1)
    if($prev.Count){return ('No program activity recorded; last computer event '+$prev[0].Time.ToString('h:mm tt')+': '+$prev[0].What)}
    return 'No program activity recorded'
}
function Get-EvNearest {
    param($Items,[datetime]$T,[int]$WindowMin)
    $best=$null;$bd=[double]::MaxValue
    foreach($x in $Items){$d=[Math]::Abs(($x.Time-$T).TotalMinutes);if($d -lt $bd){$bd=$d;$best=$x}}
    if($best -and $bd -le $WindowMin){return [pscustomobject]@{Item=$best;Minutes=[Math]::Round(($best.Time-$T).TotalMinutes,0)}}
    if($best){return [pscustomobject]@{Item=$best;Minutes=[Math]::Round(($best.Time-$T).TotalMinutes,0);Outside=$true}}
    return $null
}
function Format-EvDelta {
    param([double]$M)
    if($M -eq 0){return 'same minute'}
    $a=[Math]::Abs($M);$w=if($M -gt 0){'later'}else{'earlier'}
    if($a -ge 1440){return ([string][Math]::Round($a/1440,1)+' days '+$w)}
    if($a -ge 120){return ([string][Math]::Round($a/60,1)+' hours '+$w)}
    return ([string]$a+' min '+$w)
}
function Build-EvTimeline {
    param($Records,$Known,$Computer,[int]$WindowMin=15)
    $pt={param($s) $v=[datetime]::MinValue;if([datetime]::TryParseExact([string]$s,'yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$v)){$v}else{$null}}
    $items=New-Object 'System.Collections.Generic.List[object]'
    foreach($r in $Records){
        if($r.Kind -eq 'Known'){continue}
        $t=& $pt $r.Time;if(-not $t){continue}
        $k=Get-EvLabelFor $Known $r
        $label=if($k){$k.Label}else{''};$trust=if($k){Get-EvTrustText $k.Trust}else{'Unknown'}
        $cat=switch($r.Kind){'SignIn'{'Sign-in log'}'Call'{'Phone call'}'Text'{'Text message'}'Data'{'Phone data'}'Statement'{'Statement'}default{'Other record'}}
        $value=switch($r.Kind){'SignIn'{$r.IP}{$_ -in 'Call','Text'}{$r.Number}default{(@($r.IP,$r.Number,$r.User) | Where-Object {$_}) -join ' '}}
        $what=switch($r.Kind){
            'SignIn'{(@($r.Action,$(if($r.User){'user '+$r.User}else{''})) | Where-Object {$_}) -join ' - '}
            {$_ -in 'Call','Text'}{(@($r.Direction,$(if($r.Kind -eq 'Text'){'text'}else{'call'}),$(if($r.Direction -eq 'Outgoing'){'to'}else{'from'}),$r.Number) | Where-Object {$_}) -join ' '}
            'Statement'{$r.Person+' said'}
            default{$r.Action}
        }
        $detail=switch($r.Kind){'Statement'{$r.Detail}{$_ -in 'Call','Text'}{(@($(if($r.Duration){$r.Duration+' min'}else{''}),$r.Location) | Where-Object {$_}) -join '; '}default{(@($r.Location,$r.Detail) | Where-Object {$_}) -join '; '}}
        $items.Add([pscustomobject]@{Time=$t;Category=$cat;What=$what;Detail=$detail;Value=$value;Label=$label;Trust=$trust;Source=$r.SourceFile;Ref=$r.SourceRef;Kind=$r.Kind;Approximate=$r.Approximate;Rec=$r})
    }
    foreach($e in @($Computer.Events)){$items.Add([pscustomobject]@{Time=$e.Time;Category=$e.Category;What=$e.What;Detail=$e.Detail;Value=$e.Value;Label='';Trust='';Source=$e.Source;Ref=$e.Ref;Kind='Computer';Approximate='';Rec=$null})}
    $all=@($items.ToArray() | Sort-Object Time)
    $signins=@($all | Where-Object {$_.Kind -eq 'SignIn'});$calls=@($all | Where-Object {$_.Kind -in 'Call','Text'});$stmts=@($all | Where-Object {$_.Kind -eq 'Statement'})
    $objective=@($all | Where-Object {$_.Kind -ne 'Statement'})
    # Sign-ins
    $siRows=foreach($s in $signins){
        $nc=Get-EvNearest $calls $s.Time $WindowMin
        [pscustomobject]@{Time=$s.Time.ToString('yyyy-MM-dd HH:mm:ss');IP=$s.Value;IPIs=$(if($s.Label){$s.Label+' ('+$s.Trust+')'}else{'Not in the known list'});Activity=$s.What
            NearestCall=$(if($nc -and -not (Get-EvProp $nc 'Outside' $false)){$nc.Item.What+$(if($nc.Item.Label){' ['+$nc.Item.Label+']'}else{''})+', '+(Format-EvDelta $nc.Minutes)}else{'None within '+$WindowMin+' min'})
            Computer=(Get-EvComputerState $Computer $s.Time);Source=($s.Source+' '+$s.Ref).Trim()}
    }
    # Calls
    $caRows=foreach($c in $calls){
        $ns=Get-EvNearest $signins $c.Time $WindowMin
        [pscustomobject]@{Time=$c.Time.ToString('yyyy-MM-dd HH:mm:ss');Call=$c.What;NumberIs=$(if($c.Label){$c.Label+' ('+$c.Trust+')'}else{'Not in the known list'});Detail=$c.Detail
            NearestSignIn=$(if($ns -and -not (Get-EvProp $ns 'Outside' $false)){$ns.Item.What+' from '+$ns.Item.Value+$(if($ns.Item.Label){' ['+$ns.Item.Label+']'}else{''})+', '+(Format-EvDelta $ns.Minutes)}else{'None within '+$WindowMin+' min'});Source=($c.Source+' '+$c.Ref).Trim()}
    }
    # Statements
    $stRows=foreach($s in $stmts){
        $txt=[string]$s.Detail
        $want=@()
        if($txt -match '(?i)\b(call|called|calling|phone|rang|voicemail|spoke|talked|text(ed)?)\b'){$want+='Phone call','Text message'}
        if($txt -match '(?i)\b(log ?in|logged|sign(ed)? ?in|password|token|code|online banking|portal|website)\b'){$want+='Sign-in log','Web page'}
        if($txt -match '(?i)\b(computer|laptop|pc|screen|remote|teamviewer|anydesk|screenconnect|desktop)\b'){$want+='Computer','Web page'}
        $pool=if($want.Count){@($objective | Where-Object {$want -contains $_.Category})}else{$objective}
        $wm=$WindowMin;if($s.Approximate -match '(?i)^(yes|true|approx)'){$wm=2*$WindowMin}
        $dateOnly=($s.Time.TimeOfDay.TotalSeconds -eq 0 -and $s.Rec -and ([string]$s.Rec.Check) -match 'date only')
        $nr=if($dateOnly){$null}else{Get-EvNearest $pool $s.Time $wm}
        $verdict=if($dateOnly){'Date only - no time given, not compared'}elseif(-not $nr){'No matching record in the evidence loaded'}elseif(Get-EvProp $nr 'Outside' $false){'Not supported within '+$wm+' min - nearest matching record is '+(Format-EvDelta $nr.Minutes)}else{'Supported - matching record '+(Format-EvDelta $nr.Minutes)+$(if($wm -ne $WindowMin){' (approximate time, '+$wm+'-minute window)'}else{''})}
        [pscustomobject]@{'Stated time'=$s.Time.ToString('yyyy-MM-dd HH:mm');Approximate=$s.Approximate;Person=($s.What -replace ' said$','');Statement=$txt;'Looked for'=$(if($want.Count){(@($want | Sort-Object -Unique)) -join ', '}else{'any record'});Result=$verdict
            'Nearest record'=$(if($nr){$nr.Item.Time.ToString('yyyy-MM-dd HH:mm:ss')+'  '+$nr.Item.Category+': '+$nr.Item.What+$(if($nr.Item.Label){' ['+$nr.Item.Label+']'}else{''})}else{''});Source=($s.Source+' '+$s.Ref).Trim()}
    }
    # Values not in the known list
    $unk=@($all | Where-Object {$_.Kind -in 'SignIn','Call','Text' -and $_.Value -and -not $_.Label} | Group-Object Value | ForEach-Object {$g=@($_.Group | Sort-Object Time);[pscustomobject]@{Value=$_.Name;Type=$(if($g[0].Kind -eq 'SignIn'){'IP'}else{'Phone'});Times=$_.Count;First=$g[0].Time.ToString('yyyy-MM-dd HH:mm');Last=$g[-1].Time.ToString('yyyy-MM-dd HH:mm');Seen=(@($g | ForEach-Object {$_.Category} | Sort-Object -Unique) -join ', ')}} | Sort-Object Times -Descending)
    [pscustomobject]@{All=$all;SignIns=@($siRows);Calls=@($caRows);Statements=@($stRows);Unknown=$unk}
}
function Get-EvSummary {
    param($TL,$Known,[int]$WindowMin)
    $L=New-Object 'System.Collections.Generic.List[string]'
    $all=@($TL.All);if(-not $all.Count){return @('No dated records were loaded.')}
    $L.Add('Records from '+$all[0].Time.ToString('MMMM d, yyyy h:mm tt')+' to '+$all[-1].Time.ToString('MMMM d, yyyy h:mm tt')+': '+@($TL.SignIns).Count+' sign-ins, '+@($TL.Calls).Count+' calls and texts, '+@($TL.Statements).Count+' statements and '+@($all | Where-Object {$_.Kind -eq 'Computer'}).Count+' computer records.')
    $att=@($all | Where-Object {$_.Trust -eq 'Attacker / fake'})
    if($att.Count){
        $si=@($att | Where-Object {$_.Kind -eq 'SignIn'});$ph=@($att | Where-Object {$_.Kind -in 'Call','Text'})
        if($si.Count){$L.Add('Sign-ins from addresses labelled attacker: '+$si.Count+', first '+$si[0].Time.ToString('MM/dd h:mm tt')+', last '+$si[-1].Time.ToString('MM/dd h:mm tt')+' ('+((@($si | ForEach-Object {$_.Value} | Sort-Object -Unique)) -join ', ')+').')}
        if($ph.Count){$L.Add('Calls or texts with numbers labelled fake or attacker: '+$ph.Count+' ('+((@($ph | ForEach-Object {$_.Value+' '+$_.Label} | Sort-Object -Unique)) -join '; ')+').')}
    }
    $paired=@($TL.SignIns | Where-Object {$_.NearestCall -notlike 'None within*'})
    if($paired.Count){$L.Add([string]$paired.Count+' sign-in(s) happened within '+$WindowMin+' minutes of a phone call.')}
    $unk=@($TL.Unknown);if($unk.Count){$L.Add([string]$unk.Count+' IP address(es) or phone number(s) are not in the known list; label them to complete the picture (most frequent: '+((@($unk | Select-Object -First 3 | ForEach-Object {$_.Value+' x'+$_.Times})) -join ', ')+').')}
    $st=@($TL.Statements);if($st.Count){$sup=@($st | Where-Object {$_.Result -like 'Supported*'}).Count;$L.Add('Statements checked against the records: '+$sup+' of '+$st.Count+' have a matching record within '+$WindowMin+' minutes. The others are listed with the nearest record so the time can be corrected from the record.')}
    return $L.ToArray()
}
function Write-EvHtml {
    param($TL,$Summary,$Meta,$Sources,$Known,[string]$Path)
    $enc={param($t) [System.Net.WebUtility]::HtmlEncode([string]$t)}
    $sb=New-Object Text.StringBuilder;$w={param($s) [void]$sb.Append($s)}
    $tbl={param($rows,[string]$id)
        $rows=@(@($rows) | Where-Object {$_});if(-not $rows.Count){return '<p class="note">None.</p>'}
        $cols=@($rows[0].PSObject.Properties | ForEach-Object {$_.Name})
        $h='<div class="scroll"><table id="'+$id+'"><thead><tr>'+((@($cols | ForEach-Object {'<th>'+(& $enc $_)+'</th>'})) -join '')+'</tr></thead><tbody>'
        foreach($r in $rows){$cls='';$txt=((@($cols | ForEach-Object {[string]$r.$_})) -join ' ');if($txt -match 'Attacker / fake'){$cls=' class="bad"'}elseif($txt -match 'Not supported|Not in the known list'){$cls=' class="warn"'};$h+='<tr'+$cls+'>'+((@($cols | ForEach-Object {'<td>'+(& $enc $r.$_)+'</td>'})) -join '')+'</tr>'}
        $h+'</tbody></table></div>'}
    & $w @"
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Evidence timeline - $(& $enc $Meta.Case)</title>
<style>
:root{--ink:#14232f;--muted:#5a6a77;--line:#d8dfe5;--panel:#f4f7f9}*{box-sizing:border-box}body{margin:0;font:14px/1.45 "Segoe UI",Arial,sans-serif;color:var(--ink)}
.wrap{max-width:1250px;margin:0 auto;padding:22px 20px 60px}header{background:#142d40;color:#fff;padding:20px 24px;border-radius:8px}header h1{margin:0 0 4px;font-size:24px}header p{margin:2px 0;color:#cfe0ea}
nav{position:sticky;top:0;background:#fff;padding:8px 0;border-bottom:1px solid var(--line);display:flex;gap:6px;flex-wrap:wrap;z-index:3}nav a{font-size:13px;color:#142d40;text-decoration:none;padding:4px 10px;border:1px solid var(--line);border-radius:14px}
h2{font-size:18px;margin:28px 0 8px;border-bottom:2px solid var(--line);padding-bottom:4px}.note{color:var(--muted);font-size:12.5px}
table{border-collapse:collapse;width:100%;font-size:12.5px}th{background:var(--panel);text-align:left;padding:6px 7px;position:sticky;top:0}td{padding:5px 7px;border-bottom:1px solid #edf1f4;vertical-align:top}
.scroll{max-height:640px;overflow:auto;border:1px solid var(--line);border-radius:6px}tr.bad td{background:#fbeaea}tr.warn td{background:#fff7e6}
.cat{font-size:11px;padding:1px 7px;border-radius:9px;background:var(--panel);white-space:nowrap}input,select{font:inherit;padding:5px 8px;border:1px solid var(--line);border-radius:5px}
ul.sum li{margin:5px 0;font-size:14.5px}
</style></head><body><div class="wrap">
<header><h1>Evidence timeline</h1><p>$(& $enc $Meta.Case) &middot; produced $(& $enc $Meta.Produced) by traceCORE $(& $enc $Meta.Version)$(if($Meta.Examiner){' &middot; '+(& $enc $Meta.Examiner)})</p></header>
<nav><a href="#sum">Summary</a><a href="#tl">Timeline</a><a href="#si">Sign-ins</a><a href="#ca">Calls</a><a href="#st">Statements check</a><a href="#un">Not in known list</a><a href="#kn">Known values</a><a href="#src">Sources</a></nav>
<h2 id="sum">Summary</h2><ul class="sum">
"@
    foreach($s in $Summary){& $w ('<li>'+(& $enc $s)+'</li>')}
    & $w ('</ul><p class="note">Times are this computer''s local time ('+(& $enc ([TimeZoneInfo]::Local.DisplayName))+'). Each imported file was converted from the time zone chosen for it. Labels such as "attacker" or "real bank" come only from the known-values list entered for this case. Records read from pictures (OCR) were checked by the examiner before use; the original files and the text read from them are kept in the sources folder. Matching window: '+$Meta.Window+' minutes.</p>')
    & $w ('<h2 id="tl">Combined timeline ('+@($TL.All).Count+')</h2><p><select id="fc"><option value="">All records</option>'+((@($TL.All | ForEach-Object {$_.Category} | Sort-Object -Unique | ForEach-Object {'<option>'+(& $enc $_)+'</option>'})) -join '')+'</select> <input type="search" id="fq" placeholder="Filter" aria-label="Filter"></p><div class="scroll"><table id="tt"><thead><tr><th>Time</th><th>Record</th><th>What</th><th>Value</th><th>Label</th><th>Detail</th><th>Source</th></tr></thead><tbody>')
    foreach($x in $TL.All){
        $cls=if($x.Trust -eq 'Attacker / fake'){' class="bad"'}elseif($x.Kind -eq 'Statement'){' style="background:#eef4fb"'}else{''}
        & $w ('<tr data-c="'+(& $enc $x.Category)+'"'+$cls+'><td style="white-space:nowrap">'+$x.Time.ToString('MM/dd/yyyy h:mm:ss tt')+$(if($x.Approximate -match '(?i)yes|true|approx'){'<br><span class="note">approximate</span>'}else{''})+'</td><td><span class="cat">'+(& $enc $x.Category)+'</span></td><td>'+(& $enc $x.What)+'</td><td>'+(& $enc $x.Value)+'</td><td>'+(& $enc $(if($x.Label){$x.Label+' ('+$x.Trust+')'}else{''}))+'</td><td>'+(& $enc $x.Detail)+'</td><td class="note">'+(& $enc ($x.Source+' '+$x.Ref))+'</td></tr>')
    }
    & $w '</tbody></table></div>'
    & $w ('<h2 id="si">Sign-ins compared</h2>'+(& $tbl $TL.SignIns 'tsi'))
    & $w ('<h2 id="ca">Calls and texts compared</h2>'+(& $tbl $TL.Calls 'tca'))
    & $w ('<h2 id="st">Statements checked against the records</h2><p class="note">For each statement the tool looks for the nearest objective record of the kind the statement talks about (calls, sign-ins, computer use). "Supported" means a matching record within the window; otherwise the nearest record is shown so the statement time can be corrected from it. The tool does not judge what a person meant.</p>'+(& $tbl $TL.Statements 'tst'))
    & $w ('<h2 id="un">IP addresses and phone numbers not in the known list</h2>'+(& $tbl $TL.Unknown 'tun'))
    & $w ('<h2 id="kn">Known values used</h2>'+(& $tbl @($Known | Select-Object Value,Type,Label,Trust,Note) 'tkn'))
    & $w ('<h2 id="src">Sources</h2><p class="note">Every file imported, with its SHA-256 fingerprint and how it was read. Copies are in the sources folder; text read by OCR is in the ocr folder.</p>'+(& $tbl $Sources 'tsrc'))
    & $w @'
<script>(function(){var c=document.getElementById('fc'),q=document.getElementById('fq'),t=document.getElementById('tt');function f(){var cv=c.value,qv=q.value.toLowerCase();for(var i=1;i<t.rows.length;i++){var r=t.rows[i];r.style.display=((!cv||r.getAttribute('data-c')==cv)&&(!qv||r.textContent.toLowerCase().indexOf(qv)>=0))?'':'none'}}c.onchange=f;q.oninput=f})();</script></div></body></html>
'@
    [IO.File]::WriteAllText($Path,$sb.ToString(),(New-Object Text.UTF8Encoding $true))
}
function Write-EvPdf {
    param($TL,$Summary,$Meta,[string]$Path,[string]$Root)
    $D=New-ReviewPdf $Path ('Evidence timeline - '+$Meta.Case) (Join-Path $Root 'pdf-font-widths.json')
    $D.Brand='EVIDENCE TIMELINE / V'+$Meta.Version;$D.Continued='Evidence timeline (continued)'
    $sub=$Meta.Case+' | produced '+$Meta.Produced
    Add-ReviewPdfPage $D 'Evidence timeline' $sub
    Add-PdfHeading $D 'Summary'
    foreach($s in $Summary){Add-PdfParagraph $D ('-  '+$s) 10 '#123047' $false 0 5}
    Add-PdfParagraph $D ('Local time of this computer. Labels come only from the known-values list for this case. OCR-read records were checked by the examiner; originals and OCR text are kept with the report. Matching window '+$Meta.Window+' minutes.') 8.5 '#536677'
    if(@($TL.Statements).Count){
        Add-ReviewPdfPage $D 'Statements checked against the records' $sub
        foreach($s in $TL.Statements){$ok=$s.Result -like 'Supported*';Add-PdfCallout $D ($s.'Stated time'+$(if($s.Approximate -match '(?i)yes|true'){' (approx.)'}else{''})+'  '+$s.Person+': '+$s.Statement) ($s.Result+'. '+$(if($s.'Nearest record'){'Nearest record: '+$s.'Nearest record'+'.'}else{''})) $(if($ok){'#1B8A6F'}else{'#9A6408'}) '#F4F7F9'}
    }
    Add-ReviewPdfPage $D 'Combined timeline' $sub
    foreach($x in @($TL.All | Where-Object {$_.Kind -ne 'Computer' -or $_.Category -eq 'Computer'} | Select-Object -First 600)){
        $col=if($x.Trust -eq 'Attacker / fake'){'#A12C32'}elseif($x.Kind -eq 'Statement'){'#2F6AA3'}else{'#123047'}
        Add-PdfParagraph $D ($x.Time.ToString('MM/dd h:mm:ss tt')+'  ['+$x.Category+']  '+$x.What+$(if($x.Value -and $x.What -notlike ('*'+$x.Value+'*')){'  '+$x.Value}else{''})+$(if($x.Label){'  ('+$x.Label+')'}else{''})+$(if($x.Detail){'  - '+$x.Detail}else{''})) 8.5 $col $false 0 2
    }
    [void](Save-ReviewPdf $D)
}
function Export-EvToCase {
    # Writes the reviewed sign-ins and statements into the incident trace's own files (backups kept).
    param($Records,$Known,[string]$Root)
    $case=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$Root}) 'case';$stamp=(Get-Date).ToString('yyyyMMdd_HHmmss');$done=@()
    $bs=Join-Path $case 'bank-sessions.csv';$si=@($Records | Where-Object {$_.Kind -eq 'SignIn' -and $_.Time})
    if($si.Count){
        if(Test-Path -LiteralPath $bs){Copy-Item -LiteralPath $bs -Destination ($bs+'.'+$stamp+'.bak')}
        @($si | ForEach-Object {$k=Get-EvLabelFor $Known $_;[pscustomobject]@{TimestampLocal=([datetime]::ParseExact($_.Time,'yyyy-MM-dd HH:mm:ss',$null)).ToString('yyyy-MM-dd HH:mm');IP=$_.IP;Function=$_.Action;Network=$_.Location;Label=$(if($k){$k.Label}else{'REVIEW'});SourceScreenshot=($_.SourceFile+' '+$_.SourceRef).Trim()}}) | Export-Csv -LiteralPath $bs -NoTypeInformation -Encoding UTF8
        $done+=('bank-sessions.csv ('+$si.Count+' sign-ins)')
    }
    $sp=Join-Path $case 'statements.csv';$st=@($Records | Where-Object {$_.Kind -eq 'Statement' -and $_.Time})
    if($st.Count){
        if(Test-Path -LiteralPath $sp){Copy-Item -LiteralPath $sp -Destination ($sp+'.'+$stamp+'.bak')}
        @($st | ForEach-Object {$t=[datetime]::ParseExact($_.Time,'yyyy-MM-dd HH:mm:ss',$null);[pscustomobject]@{Date=$t.ToString('yyyy-MM-dd');Time=$t.ToString('H:mm');Source=$_.SourceFile;Person=$_.Person;Statement=$_.Detail;Approximate=$(if($_.Approximate){$_.Approximate}else{'yes'})}}) | Export-Csv -LiteralPath $sp -NoTypeInformation -Encoding UTF8
        $done+=('statements.csv ('+$st.Count+' statements)')
    }
    $kl=Join-Path $case 'known-locations.csv';$ours=@($Known | Where-Object {$_.Type -eq 'IP' -and (Get-EvTrustText $_.Trust) -eq 'Our people / places'})
    if($ours.Count){
        if(Test-Path -LiteralPath $kl){Copy-Item -LiteralPath $kl -Destination ($kl+'.'+$stamp+'.bak')}
        $old=@();if(Test-Path -LiteralPath $kl){$old=@(Import-Csv -LiteralPath $kl)}
        $have=@{};foreach($o in $old){$have[[string]$o.PublicIP]=1}
        $new=@($old)+@($ours | Where-Object {-not $have.ContainsKey($_.Value)} | ForEach-Object {[pscustomobject]@{NetworkName='';PublicIP=$_.Value;Location=$_.Label}})
        $new | Export-Csv -LiteralPath $kl -NoTypeInformation -Encoding UTF8
        $done+=('known-locations.csv ('+$ours.Count+' of our addresses)')
    }
    return $done
}

# ---------- worker entry points ----------
function Invoke-EvExtract {
    # Reads every source file listed in the session and writes extracted.csv for checking.
    param([string]$SessionDir,[string]$Root)
    $req=Get-Content -LiteralPath (Join-Path $SessionDir 'session.json') -Raw | ConvertFrom-Json
    $script:Ev=[pscustomobject]@{Root=$Root;Log=(Join-Path $SessionDir 'run-log.txt');Progress=(Join-Path $SessionDir 'progress.json');OcrDir=(Join-Path $SessionDir 'ocr');PageDir=(Join-Path $SessionDir 'pages');WinRtReady=$false;AsTaskOp=$null;AsTaskAct=$null;TessReady=$false;TessFailed=$false;Tess=$null}
    foreach($d in @($script:Ev.OcrDir,$script:Ev.PageDir,(Join-Path $SessionDir 'sources'))){[void](New-Item -ItemType Directory -Force -Path $d)}
    try{
        $all=New-Object 'System.Collections.Generic.List[object]';$srcRows=New-Object 'System.Collections.Generic.List[object]';$i=0
        $files=@($req.Files)
        foreach($f in $files){
            $i++;Set-EvProgress (5+85*($i-1)/[Math]::Max(1,$files.Count)) ('Reading '+$f.Name+' ('+$i+' of '+$files.Count+')')
            $src=Join-Path (Join-Path $SessionDir 'sources') $f.Name
            $rows=@();$engine='';$note=''
            try{
                $ext=[IO.Path]::GetExtension($src).ToLowerInvariant()
                switch -Regex ($ext){
                    '^\.xlsx$'      {$rows=@(Read-EvXlsx $src);$engine='xlsx'}
                    '^\.(csv|tsv|txt)$' {$rows=@(Read-EvDelimited $src);$engine='text'}
                    '^\.pdf$'       {foreach($pg in @(Convert-EvPdfToImages $src $script:Ev.PageDir)){$rows+=@(Read-EvImageRows $pg.Png ([string]$f.Engine) ('page '+$pg.Page))};$engine='ocr'}
                    '^\.(png|jpe?g|bmp|tiff?|gif)$' {$p=Get-EvPreparedImage $src $script:Ev.PageDir;$rows=@(Read-EvImageRows $p ([string]$f.Engine));$engine='ocr'}
                    default {throw ('File type '+$ext+' is not supported. Save it as CSV, Excel, PDF or a picture.')}
                }
                $recs=@(ConvertTo-EvRecords $rows ([string]$f.Kind) ([string]$f.Zone) $f.Name $engine ([string](Get-EvProp $f 'Person' '')))
                foreach($r in $recs){$r.Id=[string]($all.Count+1);$all.Add($r)}
                $note=[string]$recs.Count+' records'
                $used=@($recs | ForEach-Object {$_.Engine} | Sort-Object -Unique) -join ', '
            }catch{$note='Could not read: '+$_.Exception.Message;$used='';Write-EvLog ($f.Name+': '+$_.Exception.Message)}
            $srcRows.Add([pscustomobject]@{File=$f.Name;WhatItIs=$f.Kind;TimesIn=$f.Zone;ReadWith=$used;Result=$note;SHA256=(Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash;Bytes=(Get-Item -LiteralPath $src).Length;OriginalPath=$f.Original})
        }
        $cols=@($script:EvColumns.Keys)
        if($all.Count){$all.ToArray() | Select-Object $cols | Export-Csv -LiteralPath (Join-Path $SessionDir 'extracted.csv') -NoTypeInformation -Encoding UTF8}
        else{[IO.File]::WriteAllText((Join-Path $SessionDir 'extracted.csv'),('"'+($cols -join '","')+'"'+"`r`n"),(New-Object Text.UTF8Encoding $true))}
        $srcRows.ToArray() | Export-Csv -LiteralPath (Join-Path $SessionDir 'sources.csv') -NoTypeInformation -Encoding UTF8
        $need=@($all | Where-Object {$_.Check -and $_.Check -ne 'Read by OCR - compare with the picture'}).Count
        $done=[pscustomobject]@{Percent=100;Text=('Read '+$files.Count+' file(s): '+$all.Count+' records, '+$need+' need checking. Check them on the next tab.');Time=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Done=$true;Report='';Error=''}
        [IO.File]::WriteAllText($script:Ev.Progress,($done|ConvertTo-Json),[Text.Encoding]::UTF8)
    }catch{
        Write-EvLog ('FAILED: '+$_.Exception.Message+' '+$_.ScriptStackTrace)
        [IO.File]::WriteAllText($script:Ev.Progress,([pscustomobject]@{Percent=100;Text='Stopped';Done=$true;Report='';Error=$_.Exception.Message}|ConvertTo-Json),[Text.Encoding]::UTF8)
    }
}
function Invoke-EvBuild {
    param([string]$SessionDir,[string]$Root)
    $req=Get-Content -LiteralPath (Join-Path $SessionDir 'session.json') -Raw | ConvertFrom-Json
    $script:Ev=[pscustomobject]@{Root=$Root;Log=(Join-Path $SessionDir 'run-log.txt');Progress=(Join-Path $SessionDir 'progress.json')}
    try{
        Set-EvProgress 10 'Loading the checked records'
        $recPath=Join-Path $SessionDir 'reviewed.csv';if(-not (Test-Path -LiteralPath $recPath)){$recPath=Join-Path $SessionDir 'extracted.csv'}
        $recs=@(Read-EvRecordsCsv $recPath)
        $known=@(Read-EvKnown (Join-Path $SessionDir 'known-values.csv'))
        $known=@($known)+@($recs | Where-Object {$_.Kind -eq 'Known'} | ForEach-Object {$v=if($_.IP){$_.IP}elseif($_.Number){$_.Number}else{$_.User};$t=if($_.IP){'IP'}elseif($_.Number){'Phone'}else{'Email'};[pscustomobject]@{Value=$v;Type=$t;Label=$(if($_.Action){$_.Action}else{$_.Detail});Trust='Unknown';Note=('from '+$_.SourceFile);Norm=$(if($t -eq 'Phone'){Get-EvPhone $v}else{([string]$v).ToLowerInvariant()})}} | Where-Object {$v=$_.Norm;-not @($known | Where-Object {$_.Norm -eq $v}).Count})
        Set-EvProgress 30 'Loading the computer records'
        $comp=Read-EvComputerRecords @($req.ComputerFolders)
        $win=[int](Get-EvProp $req 'WindowMinutes' 15)
        Set-EvProgress 50 'Comparing sign-ins, calls and statements'
        $TL=Build-EvTimeline $recs $known $comp $win
        $sum=Get-EvSummary $TL $known $win
        $meta=[pscustomobject]@{Case=$(if($req.Case){[string]$req.Case}else{'Evidence review'});Examiner=[string](Get-EvProp $req 'Examiner' '');Produced=(Get-Date).ToString('yyyy-MM-dd HH:mm');Version=$(if(Get-Command Get-TcAppVersion -ErrorAction SilentlyContinue){Get-TcAppVersion -Short}else{'7.5'});Window=$win}
        $out=Join-Path $SessionDir ('timeline_'+(Get-Date).ToString('yyyyMMdd_HHmmss'));[void](New-Item -ItemType Directory -Force -Path $out)
        Set-EvProgress 70 'Writing the report'
        $sources=@();if(Test-Path -LiteralPath (Join-Path $SessionDir 'sources.csv')){$sources=@(Import-Csv -LiteralPath (Join-Path $SessionDir 'sources.csv'))}
        $sources=@($sources)+@($comp.Sources | ForEach-Object {[pscustomobject]@{File=$_.Source;WhatItIs=$_.Type;TimesIn='this computer';ReadWith='tool output';Result=([string]$_.Records+' records');SHA256='';Bytes='';OriginalPath=''}})
        @($TL.All | ForEach-Object {[pscustomobject]@{TimeLocal=$_.Time.ToString('yyyy-MM-dd HH:mm:ss');Record=$_.Category;What=$_.What;Value=$_.Value;Label=$_.Label;Trust=$_.Trust;Detail=$_.Detail;Approximate=$_.Approximate;Source=$_.Source;SourceRef=$_.Ref}}) | Export-Csv -LiteralPath (Join-Path $out 'combined-timeline.csv') -NoTypeInformation -Encoding UTF8
        foreach($p in @(@('signins-compared.csv',$TL.SignIns),@('calls-compared.csv',$TL.Calls),@('statements-checked.csv',$TL.Statements),@('not-in-known-list.csv',$TL.Unknown))){$rows=@(@($p[1]) | Where-Object {$_});if($rows.Count){$rows | Export-Csv -LiteralPath (Join-Path $out $p[0]) -NoTypeInformation -Encoding UTF8}}
        $tag=($meta.Case -replace '[^A-Za-z0-9]+','_').Trim('_')
        $html=Join-Path $out ('Evidence-Timeline_'+$tag+'.html');$pdf=Join-Path $out ('Evidence-Timeline_'+$tag+'.pdf')
        Write-EvHtml $TL $sum $meta $sources $known $html
        try{Write-EvPdf $TL $sum $meta $pdf $Root}catch{Write-EvLog ('PDF: '+$_.Exception.Message)}
        Set-EvProgress 95 'Fingerprinting the results'
        @(Get-ChildItem -LiteralPath $out -File | ForEach-Object {[pscustomobject]@{File=$_.Name;Bytes=$_.Length;SHA256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash}}) | Export-Csv -LiteralPath (Join-Path $out 'SHA256-results.csv') -NoTypeInformation -Encoding UTF8
        $done=[pscustomobject]@{Percent=100;Text=('Timeline built: '+@($TL.All).Count+' records. '+$sum[0]);Time=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Done=$true;Report=$html;Error=''}
        [IO.File]::WriteAllText($script:Ev.Progress,($done|ConvertTo-Json),[Text.Encoding]::UTF8)
        return $html
    }catch{
        Write-EvLog ('FAILED: '+$_.Exception.Message+' '+$_.ScriptStackTrace)
        [IO.File]::WriteAllText($script:Ev.Progress,([pscustomobject]@{Percent=100;Text='Stopped';Done=$true;Report='';Error=$_.Exception.Message}|ConvertTo-Json),[Text.Encoding]::UTF8)
    }
}
