# traceCORE - computer usage timeline: inputs, CSV/HTML/PDF output and the run itself.

function Read-UsClaims {
    # Claimed schedule CSV: Date,Start,End,Activity,Expected   (Expected = optional programs or websites, separated by ;)
    param([string]$Path)
    $out=New-Object 'System.Collections.Generic.List[object]'
    if(-not $Path -or -not(Test-Path -LiteralPath $Path)){return $out.ToArray()}
    $fmts=@('yyyy-MM-dd H:mm','yyyy-MM-dd h:mm tt','yyyy-MM-dd h:mmtt','yyyy-MM-dd H:mm:ss','M/d/yyyy H:mm','M/d/yyyy h:mm tt','M/d/yyyy h:mmtt','M/d/yy h:mm tt','M/d/yy H:mm')
    $parse={param($d,$t) $v=[datetime]::MinValue;foreach($f in $fmts){if([datetime]::TryParseExact(($d+' '+$t).Trim().ToUpperInvariant(),$f,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AllowWhiteSpaces,[ref]$v)){return $v}};return $null}
    foreach($r in @(Import-Csv -LiteralPath $Path)){
        $d=[string](Get-UsProp $r 'Date' '');$a=[string](Get-UsProp $r 'Start' '');$b=[string](Get-UsProp $r 'End' '')
        if(-not $d -or -not $a -or -not $b){continue}
        $s=& $parse $d $a;$e=& $parse $d $b
        if($null -eq $s -or $null -eq $e){Write-UsLog ('Claimed schedule row not understood: '+$d+' '+$a+'-'+$b);continue}
        if($e -le $s){$e=$e.AddDays(1)}
        $out.Add([pscustomobject]@{Start=$s;End=$e;Activity=[string](Get-UsProp $r 'Activity' '');Expected=[string](Get-UsProp $r 'Expected' '')})
    }
    return $out.ToArray()
}
function Read-UsRules {
    param([string]$Path)
    if(-not $Path -or -not(Test-Path -LiteralPath $Path)){return @()}
    return @(Import-Csv -LiteralPath $Path | Where-Object {$_.Domain -and $_.Category -and ([string]$_.Domain) -notmatch '^\s*#'})
}
function Save-UsCsv {
    param($Rows,[string]$Path)
    $rows=@(@($Rows) | Where-Object {$null -ne $_})
    if(-not $rows.Count){[IO.File]::WriteAllText($Path,'"(no rows)"'+"`r`n",(New-Object Text.UTF8Encoding $true));return}
    $rows | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
}
function Get-UsAllSearches {
    # Searches seen in visited addresses (exact time) plus the browser's search list (time of last results visit); one row per search per day.
    param($Visits,$Searches)
    $Visits=@(@($Visits) | Where-Object {$null -ne $_});$Searches=@(@($Searches) | Where-Object {$null -ne $_})
    $a=@(@($Visits | Where-Object {$_.UserAction -and $_.Search} | ForEach-Object {[pscustomobject]@{Time=$_.Time;Term=$_.Search;Engine=$_.Site;Browser=$_.Browser;User=$_.User;Source='Address of the results page'}}))
    $seen=@{};foreach($x in $a){$seen[($x.Term.ToLowerInvariant()+'|'+$x.Time.ToString('yyyyMMdd'))]=1}
    $b=@(@($Searches) | Where-Object {$_ -and -not $seen.ContainsKey(([string]$_.Term).ToLowerInvariant()+'|'+$_.Time.ToString('yyyyMMdd'))} | ForEach-Object {[pscustomobject]@{Time=$_.Time;Term=$_.Term;Engine=$_.Engine;Browser=$_.Browser;User=$_.User;Source=$_.Source}})
    return @(@($a)+@($b) | Sort-Object Time)
}
function ConvertTo-UsHtml {param($Text) [System.Net.WebUtility]::HtmlEncode([string]$Text)}

function Write-UsHtml {
    param($M,$Meta,$Visits,$Searches,$Downloads,$Coverage,$Sources,[string]$Path)
    $Visits=@(@($Visits) | Where-Object {$null -ne $_});$Searches=@(@($Searches) | Where-Object {$null -ne $_});$Downloads=@(@($Downloads) | Where-Object {$null -ne $_});$Coverage=@(@($Coverage) | Where-Object {$null -ne $_});$Sources=@(@($Sources) | Where-Object {$null -ne $_})
    $enc={param($t) ConvertTo-UsHtml $t}
    $sb=New-Object Text.StringBuilder
    $add={param($s) [void]$sb.Append($s)}
    $T=$M.Totals
    $pct={param($a,$b) if($b -gt 0){[string][Math]::Round(100*$a/$b)+'%'}else{'-'}}
    & $add @"
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Computer usage timeline - $(& $enc $Meta.User)</title>
<style>
:root{--ink:#14232f;--muted:#5a6a77;--line:#d8dfe5;--panel:#f4f7f9;--use:#2f6aa3;--web:#e2a43b;--non:#d0622c;--work:#1b8a6f;--sleep:#c9d1d8;--lock:#e9e1c9;--input:#14232f}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 "Segoe UI",Arial,sans-serif;color:var(--ink);background:#fff}
.wrap{max-width:1200px;margin:0 auto;padding:22px 20px 60px}
header{background:#142d40;color:#fff;padding:20px 24px;border-radius:8px}header h1{margin:0 0 4px;font-size:24px}header p{margin:2px 0;color:#cfe0ea}
h2{font-size:18px;margin:30px 0 8px;color:#142d40;border-bottom:2px solid var(--line);padding-bottom:4px}
.note{color:var(--muted);font-size:12.5px;max-width:95ch}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin-top:14px}
.tile{background:var(--panel);border-radius:6px;padding:10px 12px}.tile b{display:block;font-size:22px}.tile span{color:var(--muted);font-size:12.5px}
table{border-collapse:collapse;width:100%;font-size:12.5px}th{background:var(--panel);text-align:left;padding:6px 7px;border-bottom:1px solid var(--line);position:sticky;top:0}
td{padding:5px 7px;border-bottom:1px solid #edf1f4;vertical-align:top}td.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}.scroll{max-height:560px;overflow:auto;border:1px solid var(--line);border-radius:6px}
.lane{position:relative;height:22px;background:#fafbfc;border:1px solid var(--line);border-radius:3px;margin:2px 0 0}
.lane i{position:absolute;top:0;bottom:0;display:block}.inp{position:relative;height:5px;margin-bottom:8px}.inp i{position:absolute;top:0;bottom:0;background:var(--input)}
.day{display:grid;grid-template-columns:110px 1fr;gap:10px;align-items:center}.day .lbl{font-size:12.5px}
.axis{display:grid;grid-template-columns:110px 1fr;gap:10px;font-size:11px;color:var(--muted)}.axis div:last-child{display:flex;justify-content:space-between}
.legend span{display:inline-flex;align-items:center;gap:5px;margin-right:14px;font-size:12px}.legend i{width:14px;height:10px;display:inline-block;border-radius:2px}
.heat td{padding:0;width:3.6%;height:20px;text-align:center;font-size:10px;border:1px solid #fff}
.bar{height:8px;background:var(--web);border-radius:2px}
.cat{font-size:11px;padding:1px 6px;border-radius:9px;background:var(--panel);white-space:nowrap}
input[type=search]{padding:6px 8px;width:320px;max-width:100%;border:1px solid var(--line);border-radius:5px}
@media print{.scroll{max-height:none;overflow:visible}th{position:static}}
</style></head><body><div class="wrap">
<header><h1>Computer usage timeline</h1><p>$(& $enc $Meta.Computer) &middot; user $(& $enc $Meta.User) &middot; $(& $enc (Format-UsTime $M.From)) to $(& $enc (Format-UsTime $M.To))</p><p>Case $(& $enc $Meta.CaseNumber) &middot; examiner $(& $enc $Meta.Examiner) &middot; produced $(& $enc $Meta.Produced) by traceCORE $(& $enc $Meta.Version)</p></header>
<p class="note">Built from records on this computer: Windows' app-usage database (SRUM), Windows event logs and the browser history files. Times are this computer's local time. "In use" means keyboard or mouse input was recorded; "on screen" means a program was in front. Website time is an estimate (see <a href="#method">How this was measured</a>).</p>
<div class="tiles">
<div class="tile"><b>$(Format-UsMin $T.InputSeconds)</b><span>in use (keyboard/mouse input)</span></div>
<div class="tile"><b>$(Format-UsMin $T.OnScreenSeconds)</b><span>a program on screen</span></div>
<div class="tile"><b>$(Format-UsMin $T.InternetSeconds)</b><span>web browser on screen ($(& $pct $T.InternetSeconds $T.OnScreenSeconds) of on-screen time)</span></div>
<div class="tile"><b>$(Format-UsMin $T.WorkSiteSeconds)</b><span>on work sites (examiner list and Microsoft 365)</span></div>
<div class="tile"><b>$(Format-UsMin $T.NonWorkSiteSeconds)</b><span>on social, video, shopping, news, personal email or games sites</span></div>
<div class="tile"><b>$($T.PagesOpened)</b><span>pages opened by the user ($($T.ClickedLinks) by clicking a link)</span></div>
</div>
"@
    if($Meta.PSObject.Properties['Exec'] -and $Meta.Exec){& $add (Get-UsExecHtml $Meta.Exec)}
    # Day table
    & $add '<h2>Each day</h2><div class="scroll"><table><tr><th>Date</th><th>First input</th><th>Last input</th><th>In use</th><th>On screen</th><th>Web browser</th><th>Work sites</th><th>Non-work sites</th><th>In use outside work hours</th><th>Locked</th><th>Asleep / off</th><th>Pages opened</th></tr>'
    foreach($d in $M.Days){& $add ('<tr><td>'+$d.Date.ToString('ddd MM/dd/yyyy')+'</td><td>'+$(if($d.FirstInput){$d.FirstInput.ToString('h:mm tt')}else{'-'})+'</td><td>'+$(if($d.LastInput){$d.LastInput.ToString('h:mm tt')}else{'-'})+'</td><td class="n">'+(Format-UsMin $d.InputSeconds)+'</td><td class="n">'+(Format-UsMin $d.OnScreenSeconds)+'</td><td class="n">'+(Format-UsMin $d.InternetSeconds)+'</td><td class="n">'+(Format-UsMin $d.WorkSiteSeconds)+'</td><td class="n">'+(Format-UsMin $d.NonWorkSiteSeconds)+'</td><td class="n">'+(Format-UsMin $d.InputOutsideWorkHoursSeconds)+'</td><td class="n">'+(Format-UsMin $d.LockedSeconds)+'</td><td class="n">'+(Format-UsMin $d.AsleepOffSeconds)+'</td><td class="n">'+$d.PagesOpened+'</td></tr>')}
    & $add '</table></div>'
    # Day lanes
    & $add '<h2>Day by day</h2><div class="legend"><span><i style="background:var(--sleep)"></i>Asleep / off</span><span><i style="background:var(--lock)"></i>Locked / signed out</span><span><i style="background:var(--use)"></i>Program on screen</span><span><i style="background:var(--web)"></i>Web browser</span><span><i style="background:var(--work)"></i>Work site</span><span><i style="background:var(--non)"></i>Non-work site</span><span><i style="background:var(--input)"></i>Keyboard/mouse input (thin line)</span></div>'
    & $add '<div class="axis"><div></div><div><span>12 AM</span><span>3</span><span>6</span><span>9</span><span>12 PM</span><span>3</span><span>6</span><span>9</span><span>12 AM</span></div></div>'
    $segs={param($merged,[datetime]$day,[string]$color)
        $o='';$a=$day.Ticks;$b=$day.AddDays(1).Ticks
        foreach($p in $merged){if($p[1] -le $a -or $p[0] -ge $b){continue};$s=[Math]::Max($p[0],$a);$e=[Math]::Min($p[1],$b);$l=100.0*($s-$a)/($b-$a);$w=[Math]::Max(0.08,100.0*($e-$s)/($b-$a));$o+=('<i style="left:'+$l.ToString('0.###',[Globalization.CultureInfo]::InvariantCulture)+'%;width:'+$w.ToString('0.###',[Globalization.CultureInfo]::InvariantCulture)+'%;background:'+$color+'"></i>')}
        $o}
    foreach($d in $M.Days){
        $work=''
        if($d.WorkDay -and $Meta.WorkStartMin -ne $null){$l=100.0*$Meta.WorkStartMin/1440;$w=100.0*($Meta.WorkEndMin-$Meta.WorkStartMin)/1440;$work='<i style="left:'+$l.ToString('0.##',[Globalization.CultureInfo]::InvariantCulture)+'%;width:'+$w.ToString('0.##',[Globalization.CultureInfo]::InvariantCulture)+'%;background:#eef4ee"></i>'}
        & $add ('<div class="day"><div class="lbl">'+$d.Date.ToString('ddd MM/dd')+'</div><div><div class="lane" title="'+(& $enc ('In use '+(Format-UsMin $d.InputSeconds)+', web '+(Format-UsMin $d.InternetSeconds)))+'">'+$work+(& $segs $M.Merged.Asleep $d.Date 'var(--sleep)')+(& $segs $M.Merged.Locked $d.Date 'var(--lock)')+(& $segs $M.Merged.Focus $d.Date 'var(--use)')+(& $segs $M.Merged.Web $d.Date 'var(--web)')+(& $segs $M.Merged.WorkSite $d.Date 'var(--work)')+(& $segs $M.Merged.NonWork $d.Date 'var(--non)')+'</div><div class="inp">'+(& $segs $M.Merged.Input $d.Date 'var(--input)')+'</div></div></div>')
    }
    & $add '<p class="note">Pale green band: work hours set for this review. Gaps with no colour: the computer was on and unlocked but no program usage was recorded for this user (for example another user, or the screen off).</p>'
    # Heat map
    & $add '<h2>Hour by hour</h2><p class="note">Minutes of keyboard/mouse input in each hour. The number is minutes with the web browser on screen; orange text means more than half of that was non-work sites.</p><div class="scroll"><table class="heat"><tr><th style="width:90px">Date</th>'
    for($h=0;$h -lt 24;$h++){& $add ('<th style="font-size:10px;text-align:center">'+$(if($h -eq 0){'12a'}elseif($h -lt 12){[string]$h+'a'}elseif($h -eq 12){'12p'}else{[string]($h-12)+'p'})+'</th>')}
    & $add '</tr>'
    foreach($d in $M.Days){
        & $add ('<tr><td style="padding:2px 6px;font-size:12px;width:90px;text-align:left">'+$d.Date.ToString('ddd MM/dd')+'</td>')
        for($h=0;$h -lt 24;$h++){
            $c=@($M.Hours | Where-Object {$_.Date -eq $d.Date -and $_.Hour -eq $h} | Select-Object -First 1)
            if(-not $c.Count){& $add '<td></td>';continue}
            $c=$c[0];$im=$c.InputSeconds/60;$wm=[Math]::Round($c.InternetSeconds/60)
            $alpha=[Math]::Min(1.0,$im/45.0);$bg='rgba(47,106,163,'+$alpha.ToString('0.##',[Globalization.CultureInfo]::InvariantCulture)+')'
            if($c.AsleepOffSeconds -ge 3000){$bg='#e3e8ec'}
            $fg=if($c.NonWorkSeconds -gt $c.InternetSeconds/2 -and $c.NonWorkSeconds -gt 60){'#c4521c;font-weight:700'}elseif($alpha -gt 0.55){'#fff'}else{'#14232f'}
            & $add ('<td style="background:'+$bg+';color:'+$fg+'" title="'+(& $enc ($d.Date.ToString('MM/dd')+' '+$h+':00  in use '+[Math]::Round($im)+' min, web '+$wm+' min, non-work '+[Math]::Round($c.NonWorkSeconds/60)+' min'))+'">'+$(if($wm -gt 0){$wm}else{''})+'</td>')
        }
        & $add '</tr>'
    }
    & $add '</table></div>'
    # Claims
    if(@($M.Claims).Count){
        & $add '<h2>Claimed schedule compared with the computer</h2><p class="note">Each row is one entry from the schedule provided. The computer columns show what was recorded in that time span. "Expected activity found" is the share of on-screen time in programs or websites matching the expected list for that row.</p><div class="scroll"><table><tr><th>When</th><th>Claimed</th><th>In use</th><th>Web</th><th>Non-work sites</th><th>Asleep/off</th><th>Locked</th><th>Programs on screen</th><th>Websites</th><th>Expected activity found</th></tr>'
        foreach($c in $M.Claims){
            $ex=if($null -ne $c.ExpectedMatchPercent){[string]$c.ExpectedMatchPercent+'% ('+(Format-UsMin $c.ExpectedMatchSeconds)+')'}else{'(no expected list)'}
            & $add ('<tr><td>'+$c.Start.ToString('ddd MM/dd h:mm tt')+' - '+$c.End.ToString('h:mm tt')+'</td><td>'+(& $enc $c.Claim)+$(if($c.Expected){'<br><span class="note">expected: '+(& $enc $c.Expected)+'</span>'}else{''})+'</td><td class="n">'+(Format-UsMin $c.InputSeconds)+' of '+$c.Minutes+' min</td><td class="n">'+(Format-UsMin $c.InternetSeconds)+'</td><td class="n">'+(Format-UsMin $c.NonWorkSiteSeconds)+'</td><td class="n">'+(Format-UsMin $c.AsleepOffSeconds)+'</td><td class="n">'+(Format-UsMin $c.LockedSeconds)+'</td><td>'+(& $enc $c.TopPrograms)+'</td><td>'+(& $enc $c.TopSites)+'</td><td class="n">'+$ex+'</td></tr>')
        }
        & $add '</table></div>'
    }
    # Apps
    $maxA=1.0;if(@($M.Apps).Count){$maxA=[double]([Math]::Max(1,($M.Apps | Measure-Object OnScreenSeconds -Maximum).Maximum))}
    & $add '<h2>Programs</h2><div class="scroll"><table><tr><th>Program</th><th>On screen</th><th></th><th>With keyboard/mouse input</th></tr>'
    foreach($a in @($M.Apps | Select-Object -First 60)){& $add ('<tr><td>'+(& $enc $a.App)+$(if($a.IsBrowser){' <span class="cat">web browser</span>'}else{''})+'</td><td class="n">'+(Format-UsMin $a.OnScreenSeconds)+'</td><td style="width:35%"><div class="bar" style="background:var(--use);width:'+[Math]::Round(100*$a.OnScreenSeconds/$maxA)+'%"></div></td><td class="n">'+(Format-UsMin $a.InputSeconds)+'</td></tr>')}
    & $add '</table></div>'
    # Categories + sites
    & $add '<h2>Websites</h2><p class="note">Time is the estimated time each site was in front (see the method notes). Visits count pages opened by the user; automatic redirects and page parts are not counted.</p><table style="width:auto;margin-bottom:10px"><tr><th>Category</th><th>Estimated time</th></tr>'
    foreach($k in @($M.Categories.GetEnumerator() | Sort-Object Value -Descending)){& $add ('<tr><td>'+(& $enc $k.Key)+'</td><td class="n">'+(Format-UsMin $k.Value)+'</td></tr>')}
    & $add '</table><div class="scroll"><table><tr><th>Site</th><th>Category</th><th>Estimated time</th><th>Pages opened</th><th>Clicked links</th><th>Typed</th><th>From other programs</th><th>Searches</th><th>First</th><th>Last</th></tr>'
    foreach($s in @($M.Sites | Where-Object {$_.OnScreenSeconds -gt 0 -or $_.Visits -gt 0} | Select-Object -First 400)){& $add ('<tr><td>'+(& $enc $s.Site)+'</td><td><span class="cat">'+(& $enc $s.Category)+'</span></td><td class="n">'+(Format-UsMin $s.OnScreenSeconds)+'</td><td class="n">'+$s.Visits+'</td><td class="n">'+$s.ClickedLinks+'</td><td class="n">'+$s.Typed+'</td><td class="n">'+$s.FromOtherPrograms+'</td><td class="n">'+$s.Searches+'</td><td>'+$(if($s.FirstVisit){$s.FirstVisit.ToString('MM/dd h:mm tt')}else{''})+'</td><td>'+$(if($s.LastVisit){$s.LastVisit.ToString('MM/dd h:mm tt')}else{''})+'</td></tr>')}
    & $add '</table></div>'
    # Searches
    $allSearch=@(Get-UsAllSearches $Visits $Searches)
    & $add ('<h2>Searches ('+$allSearch.Count+')</h2><div class="scroll"><table><tr><th>Time</th><th>Search</th><th>Where</th><th>Browser</th></tr>')
    foreach($s in $allSearch){& $add ('<tr><td>'+$s.Time.ToString('ddd MM/dd h:mm:ss tt')+'</td><td>'+(& $enc $s.Term)+'</td><td>'+(& $enc $s.Engine)+'</td><td>'+(& $enc $s.Browser)+'</td></tr>')}
    & $add '</table></div>'
    # Downloads
    if(@($Downloads).Count){
        & $add ('<h2>Downloads ('+@($Downloads).Count+')</h2><div class="scroll"><table><tr><th>Time</th><th>File</th><th>From site</th><th>Size (bytes)</th><th>Opened from browser</th></tr>')
        foreach($d in $Downloads){& $add ('<tr><td>'+$d.Time.ToString('ddd MM/dd h:mm:ss tt')+'</td><td>'+(& $enc $d.File)+'</td><td>'+(& $enc $d.FromSite)+'</td><td class="n">'+(& $enc $d.Bytes)+'</td><td>'+$(if($d.OpenedFromBrowser){'yes'}else{''})+'</td></tr>')}
        & $add '</table></div>'
    }
    # Pages opened (clicks)
    $uv=@($Visits | Where-Object {$_.UserAction -and $_.Time -ge $M.From -and $_.Time -lt $M.To})
    & $add ('<h2>Every page opened ('+$uv.Count+')</h2><p class="note">How each page was reached, as recorded by the browser. "Clicked a link" pages show the page the link was on. Type in the box to filter.</p><input type="search" id="f1" placeholder="Filter pages (site, title, how...)" aria-label="Filter pages"><div class="scroll" style="margin-top:8px"><table id="t1"><tr><th>Time</th><th>Site</th><th>Page title</th><th>How it was opened</th><th>Clicked from</th><th>Address</th><th>Browser</th></tr>')
    foreach($v in $uv){& $add ('<tr><td style="white-space:nowrap">'+$v.Time.ToString('MM/dd h:mm:ss tt')+'</td><td>'+(& $enc $v.Site)+'</td><td>'+(& $enc $v.Title)+'</td><td>'+(& $enc $v.How)+$(if($v.Search){'<br><span class="note">search: '+(& $enc $v.Search)+'</span>'}else{''})+'</td><td>'+$(if($v.Clicked){& $enc $v.FromSite}else{''})+'</td><td style="word-break:break-all;font-size:11.5px">'+(& $enc $v.Url)+'</td><td>'+(& $enc $v.Browser)+'</td></tr>')}
    & $add '</table></div>'
    # Timeline
    & $add ('<h2>Full timeline ('+@($M.Timeline).Count+' entries)</h2><input type="search" id="f2" placeholder="Filter timeline" aria-label="Filter timeline"><div class="scroll" style="margin-top:8px"><table id="t2"><tr><th>Time</th><th>Until</th><th>Type</th><th>What</th><th>Detail</th><th>Source</th></tr>')
    foreach($e in $M.Timeline){& $add ('<tr><td style="white-space:nowrap">'+$e.Time.ToString('MM/dd h:mm:ss tt')+'</td><td style="white-space:nowrap">'+$(if($e.End){$e.End.ToString('h:mm:ss tt')}else{''})+'</td><td>'+(& $enc $e.Type)+'</td><td>'+(& $enc $e.What)+'</td><td>'+(& $enc $e.Detail)+'</td><td class="note">'+(& $enc $e.Source)+'</td></tr>')}
    & $add '</table></div>'
    # Method, coverage, sources
    & $add @"
<h2 id="method">How this was measured, and limits</h2><ul class="note" style="font-size:13px">
<li><b>In use / on screen</b> come from Windows' app-usage database (SRUM, Application Timeline). Windows records, in slots of about one minute, which program was in front and whether keyboard or mouse input happened. Slot times can be off by up to about a minute. Windows keeps this detail for roughly 30 to 60 days; periods older than that show no program activity.</li>
<li><b>Web browser time</b> is the time a browser program (Edge, Chrome, Firefox, Brave, Opera) was in front.</li>
<li><b>Embedded web view</b> (msedgewebview2.exe) is web content shown inside other programs, such as the new Outlook, Teams and Widgets. It is listed under programs and is not counted as web browsing.</li>
<li><b>Website time is an estimate</b>: each minute the browser was in front is given to the last page the user opened in that browser before that minute. Switching between already-open tabs is not recorded by the browser, so time can be credited to the previous page. Treat site times as approximate; page counts and times opened are exact.</li>
<li><b>How a page was opened</b> is the browser's own record (clicked link, typed address, bookmark, form, back/forward, opened from another program such as an email link). Automatic redirects and page parts are recorded but not counted as the user's actions.</li>
<li><b>Not covered</b>: private/InPrivate windows, browsing on phones or other devices, cleared history, other browsers not listed above, and anything a program does without a web browser. A gap in the browser history is not proof nothing was viewed.</li>
<li><b>Locked / asleep / off</b> come from the Windows Security and System event logs. If auditing of lock/unlock is not enabled, locked time shows as zero.</li>
<li><b>Website categories</b> come from the category list shipped with the tool and the work sites entered for this review; uncategorized sites show as "Other".</li>
<li>Web addresses are shortened (the part after "?" removed) unless full addresses were requested, because it can contain sign-in tokens and personal data. Page content, passwords, cookies and form data were not read.</li>
</ul>
<h2>Browser history coverage</h2><table><tr><th>User</th><th>Browser</th><th>Oldest visit kept</th><th>Newest visit</th><th>Visits in database</th></tr>
"@
    foreach($c in @($Coverage)){& $add ('<tr><td>'+(& $enc $c.User)+'</td><td>'+(& $enc $c.Browser)+'</td><td>'+(& $enc $c.OldestVisitKept)+'</td><td>'+(& $enc $c.NewestVisit)+'</td><td class="n">'+(& $enc $c.VisitsInDatabase)+'</td></tr>')}
    & $add '</table><h2>Records read</h2><table><tr><th>Record</th><th>Original location</th><th>SHA-256 of the copy read</th><th>Bytes</th></tr>'
    foreach($s in @($Sources)){& $add ('<tr><td>'+(& $enc $s.Source)+'</td><td style="word-break:break-all">'+(& $enc $s.OriginalPath)+'</td><td style="font-family:Consolas,monospace;font-size:11px;word-break:break-all">'+(& $enc $s.CopySHA256)+'</td><td class="n">'+$s.Bytes+'</td></tr>')}
    & $add @'
</table><p class="note">The copies were read on the tool drive and deleted afterwards; only the results in this folder were kept.</p>
<script>
function filt(inp,tab){var i=document.getElementById(inp),t=document.getElementById(tab);if(!i||!t)return;i.addEventListener('input',function(){var q=i.value.toLowerCase();var r=t.rows;for(var k=1;k<r.length;k++){r[k].style.display=!q||r[k].textContent.toLowerCase().indexOf(q)>=0?'':'none'}})}
filt('f1','t1');filt('f2','t2');
</script></div></body></html>
'@
    [IO.File]::WriteAllText($Path,$sb.ToString(),(New-Object Text.UTF8Encoding $true))
}

function Write-UsPdf {
    param($M,$Meta,[string]$Path,[string]$Root)
    $D=New-ReviewPdf $Path ('Computer usage timeline - '+$Meta.User) (Join-Path $Root 'pdf-font-widths.json')
    $D.Brand='USAGE TIMELINE / V7.1';$D.Continued='Computer usage timeline (continued)'
    $sub=$Meta.Computer+' | user '+$Meta.User+' | '+(Format-UsTime $M.From)+' to '+(Format-UsTime $M.To)
    Add-ReviewPdfPage $D 'Computer usage timeline' $sub
    $T=$M.Totals
    Add-PdfMetrics $D @([pscustomobject]@{Value=(Format-UsMin $T.InputSeconds);Label='in use (keyboard / mouse input)';Color='#123047'},[pscustomobject]@{Value=(Format-UsMin $T.InternetSeconds);Label='web browser on screen';Color='#9A6408'},[pscustomobject]@{Value=(Format-UsMin $T.NonWorkSiteSeconds);Label='on non-work sites (social, video, shopping, news, personal email, games)';Color='#A12C32'},[pscustomobject]@{Value=[string]$T.PagesOpened;Label=('pages opened ('+$T.ClickedLinks+' by clicking a link)');Color='#006F73'})
    Add-PdfParagraph $D ('Case '+$Meta.CaseNumber+'. Examiner '+$Meta.Examiner+'. Produced '+$Meta.Produced+'. Work hours used: '+$Meta.WorkText+'. Work sites: '+$(if($Meta.WorkSites){$Meta.WorkSites}else{'(none entered)'})+'.') 9 '#536677'
    Add-PdfParagraph $D 'Built from this computer''s own records: the Windows app-usage database (SRUM), Windows event logs and browser history. "In use" means keyboard or mouse input was recorded. Website time is an estimate: each minute a browser was in front is credited to the last page opened in that browser. Full details, every page opened and the full timeline are in the HTML report and CSV files in the same folder.' 9 '#536677'
    if($Meta.PSObject.Properties['Exec'] -and $Meta.Exec){Add-UsExecPdf $D $Meta.Exec;Add-ReviewPdfPage $D 'Day by day' $sub}
    Add-PdfHeading $D 'Each day'
    foreach($dy in $M.Days){
        $line=$dy.Date.ToString('ddd MM/dd')+':  in use '+(Format-UsMin $dy.InputSeconds)+$(if($dy.FirstInput){' ('+$dy.FirstInput.ToString('h:mm tt')+' to '+$dy.LastInput.ToString('h:mm tt')+')'}else{''})+';  web '+(Format-UsMin $dy.InternetSeconds)+';  work sites '+(Format-UsMin $dy.WorkSiteSeconds)+';  non-work sites '+(Format-UsMin $dy.NonWorkSiteSeconds)+';  outside work hours '+(Format-UsMin $dy.InputOutsideWorkHoursSeconds)+';  pages '+$dy.PagesOpened
        Add-PdfParagraph $D $line 9 '#123047' $false 0 3
    }
    if(@($M.Claims).Count){
        Add-ReviewPdfPage $D 'Claimed schedule compared with the computer' $sub
        foreach($c in $M.Claims){
            $txt='Computer: in use '+(Format-UsMin $c.InputSeconds)+' of '+$c.Minutes+' min; web '+(Format-UsMin $c.InternetSeconds)+'; non-work sites '+(Format-UsMin $c.NonWorkSiteSeconds)+'; asleep/off '+(Format-UsMin $c.AsleepOffSeconds)+'; locked '+(Format-UsMin $c.LockedSeconds)+'. Programs: '+$(if($c.TopPrograms){$c.TopPrograms}else{'none recorded'})+'. Sites: '+$(if($c.TopSites){$c.TopSites}else{'none'})+'.'+$(if($null -ne $c.ExpectedMatchPercent){' Expected activity ('+$c.Expected+') found in '+$c.ExpectedMatchPercent+'% of on-screen time.'}else{''})
            $acc=if(($null -ne $c.ExpectedMatchPercent -and $c.ExpectedMatchPercent -lt 25) -or ($c.OnScreenSeconds -gt 0 -and $c.NonWorkSiteSeconds -gt $c.OnScreenSeconds/3)){'#A12C32'}elseif($c.InputSeconds -lt 60*$c.Minutes*0.1){'#9A6408'}else{'#006F73'}
            Add-PdfCallout $D ($c.Start.ToString('ddd MM/dd h:mm tt')+' - '+$c.End.ToString('h:mm tt')+':  '+$c.Claim) $txt $acc '#F2F6F9'
        }
    }
    Add-ReviewPdfPage $D 'Programs and websites' $sub
    Add-PdfHeading $D 'Programs on screen (top 20)'
    $mx=1;if(@($M.Apps).Count){$mx=[int][Math]::Max(1,[Math]::Round(($M.Apps | Measure-Object OnScreenSeconds -Maximum).Maximum/60))}
    foreach($a in @($M.Apps | Select-Object -First 20)){Add-PdfBar $D ($a.App+' ('+(Format-UsMin $a.OnScreenSeconds)+')') ([int][Math]::Round($a.OnScreenSeconds/60)) $mx '#2F6AA3'}
    Add-PdfHeading $D 'Website categories (estimated time, minutes)'
    $mc=1;if($M.Categories.Count){$mc=[int][Math]::Max(1,[Math]::Round((@($M.Categories.Values) | Measure-Object -Maximum).Maximum/60))}
    foreach($k in @($M.Categories.GetEnumerator() | Sort-Object Value -Descending)){Add-PdfBar $D $k.Key ([int][Math]::Round($k.Value/60)) $mc '#9A6408'}
    Add-PdfHeading $D 'Websites (top 30 by estimated time)'
    foreach($s in @($M.Sites | Where-Object {$_.OnScreenSeconds -gt 0 -or $_.Visits -gt 0} | Select-Object -First 30)){Add-PdfParagraph $D ($s.Site+'  ['+$s.Category+']  ~'+(Format-UsMin $s.OnScreenSeconds)+';  pages '+$s.Visits+';  clicked links '+$s.ClickedLinks+';  typed '+$s.Typed+';  from other programs '+$s.FromOtherPrograms) 8.5 '#123047' $false 0 2}
    Add-PdfHeading $D 'Limits'
    Add-PdfParagraph $D 'Windows keeps the minute-level app record for about 30 to 60 days. Private/InPrivate browsing, other devices, cleared history and tab switching without opening a new page are not recorded. Site times are estimates; page counts and times are exact. Locked time needs Windows lock/unlock auditing.' 9 '#536677'
    Save-ReviewPdf $D
}

function Invoke-UsageTimeline {
    param([string]$RequestPath,[string]$Root)
    $q=Get-Content -LiteralPath $RequestPath -Raw | ConvertFrom-Json
    $out=[string]$q.OutputDirectory;[void](New-Item -ItemType Directory -Force -Path $out)
    $tempBase=$env:TEMP;if(-not $tempBase){$tempBase=Join-Path $out '_work'}
    $script:Us=[pscustomobject]@{Root=$Root;Log=(Join-Path $out 'run-log.txt');Progress=(Join-Path $out 'progress.json');Work=(Join-Path $tempBase ('usage-'+[guid]::NewGuid().ToString('N').Substring(0,8)));Sqlite=$null;AllowVss=[bool](Get-UsProp $q 'AllowShadowCopy' $true);Sources=(New-Object 'System.Collections.Generic.List[object]')}
    [void](New-Item -ItemType Directory -Force -Path $script:Us.Work)
    try{
        $from=[datetime]::ParseExact([string]$q.Start,'yyyy-MM-dd HH:mm',[Globalization.CultureInfo]::InvariantCulture)
        $to=[datetime]::ParseExact([string]$q.End,'yyyy-MM-dd HH:mm',[Globalization.CultureInfo]::InvariantCulture)
        if($to -le $from){throw 'The end of the period must be after the start.'}
        Write-UsLog ('Usage timeline '+$q.Start+' to '+$q.End+' for '+(@($q.Profiles) -join ', '))
        Set-UsProgress 2 'Checking helper programs'
        $script:Us.Sqlite=Test-UsTool $Root 'Tools\SQLite\sqlite3.exe'
        if(-not $script:Us.Sqlite){Write-UsLog 'sqlite3.exe missing or failed its hash check: browser history cannot be read.'}
        $profiles=@(Get-UsProfiles | Where-Object {@($q.Profiles) -contains $_.Name})
        if(-not $profiles.Count){throw 'None of the selected Windows users were found on this computer.'}
        $sidMap=@{};foreach($p in $profiles){$sidMap[$p.Sid]=$p.Name}
        $ws=@(([string](Get-UsProp $q 'WorkSites' '')) -split '[;,\r\n\s]+' | Where-Object {$_})
        $wd=@(Get-UsProp $q 'WorkDays' @(1,2,3,4,5) | ForEach-Object {[int]$_})
        $sm=([timespan]::Parse([string](Get-UsProp $q 'WorkStart' '08:00'))).TotalMinutes;$em=([timespan]::Parse([string](Get-UsProp $q 'WorkEnd' '17:00'))).TotalMinutes
        $work=[pscustomobject]@{Days=$wd;StartMin=$sm;EndMin=$em}
        $names=@('Sun','Mon','Tue','Wed','Thu','Fri','Sat')
        $workText=((@($wd | Sort-Object | ForEach-Object {$names[$_]}) -join ', ')+' '+[string](Get-UsProp $q 'WorkStart' '08:00')+'-'+[string](Get-UsProp $q 'WorkEnd' '17:00'))
        Set-UsProgress 8 'Reading sign-in, lock and sleep records'
        $session=Get-UsSessionData $from $to @($sidMap.Keys)
        Set-UsProgress 25 'Reading the Windows app-usage database (SRUM)'
        $slots=@();try{$slots=@(Get-UsSrumSlots $from $to $sidMap)}catch{Write-UsLog ('SRUM: '+$_.Exception.Message)}
        Set-UsProgress 55 'Reading browser history'
        $br=Get-UsBrowserData $profiles $from $to ([bool](Get-UsProp $q 'KeepFullAddresses' $false))
        Set-UsProgress 70 'Working out time per program and website'
        $rules=Read-UsRules (Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$Root}) 'case\usage-site-categories.csv')
        $claims=Read-UsClaims ([string](Get-UsProp $q 'ClaimsPath' ''))
        $M=Measure-UsUsage $slots $br.Visits $session $from $to $work $rules $ws $claims
        Set-UsProgress 82 'Writing the report'
        $meta=[pscustomobject]@{Computer=$env:COMPUTERNAME;User=(@($q.Profiles) -join ', ');CaseNumber=[string](Get-UsProp $q 'CaseNumber' '');Examiner=[string](Get-UsProp $q 'Examiner' '');Produced=(Get-Date).ToString('yyyy-MM-dd HH:mm');Version=$(if(Get-Command Get-TcAppVersion -ErrorAction SilentlyContinue){Get-TcAppVersion -Short}else{'7.5'});WorkStartMin=$sm;WorkEndMin=$em;WorkText=$workText;WorkSites=($ws -join ', ')}
        try{$meta | Add-Member -NotePropertyName Exec -NotePropertyValue (Get-UsExecSummary $M $br.Visits $meta $work)}catch{Write-UsLog ('Executive summary: '+$_.Exception.Message)}
        $tag=($meta.User -replace '[^A-Za-z0-9]+','_')+'_'+$from.ToString('yyyyMMdd')+'-'+$to.ToString('yyyyMMdd')
        Save-UsCsv ($M.Days | Select-Object @{n='Date';e={$_.Date.ToString('yyyy-MM-dd')}},Day,@{n='FirstInput';e={Format-UsTime $_.FirstInput}},@{n='LastInput';e={Format-UsTime $_.LastInput}},@{n='InUseMinutes';e={[Math]::Round($_.InputSeconds/60,1)}},@{n='OnScreenMinutes';e={[Math]::Round($_.OnScreenSeconds/60,1)}},@{n='WebBrowserMinutes';e={[Math]::Round($_.InternetSeconds/60,1)}},@{n='WebInWorkHoursMinutes';e={[Math]::Round($_.InternetInWorkHoursSeconds/60,1)}},@{n='WorkSiteMinutes';e={[Math]::Round($_.WorkSiteSeconds/60,1)}},@{n='NonWorkSiteMinutes';e={[Math]::Round($_.NonWorkSiteSeconds/60,1)}},@{n='InUseOutsideWorkHoursMinutes';e={[Math]::Round($_.InputOutsideWorkHoursSeconds/60,1)}},@{n='LockedMinutes';e={[Math]::Round($_.LockedSeconds/60,1)}},@{n='AsleepOffMinutes';e={[Math]::Round($_.AsleepOffSeconds/60,1)}},PagesOpened) (Join-Path $out 'days.csv')
        Save-UsCsv ($M.Hours | Select-Object @{n='Date';e={$_.Date.ToString('yyyy-MM-dd')}},Hour,@{n='InUseMinutes';e={[Math]::Round($_.InputSeconds/60,1)}},@{n='WebBrowserMinutes';e={[Math]::Round($_.InternetSeconds/60,1)}},@{n='NonWorkSiteMinutes';e={[Math]::Round($_.NonWorkSeconds/60,1)}},@{n='LockedMinutes';e={[Math]::Round($_.LockedSeconds/60,1)}},@{n='AsleepOffMinutes';e={[Math]::Round($_.AsleepOffSeconds/60,1)}}) (Join-Path $out 'hours.csv')
        Save-UsCsv ($M.Apps | Select-Object App,IsBrowser,@{n='OnScreenMinutes';e={[Math]::Round($_.OnScreenSeconds/60,1)}},@{n='InputMinutes';e={[Math]::Round($_.InputSeconds/60,1)}}) (Join-Path $out 'programs.csv')
        Save-UsCsv ($M.Sites | Select-Object Site,Category,@{n='EstimatedMinutes';e={[Math]::Round($_.OnScreenSeconds/60,1)}},Visits,ClickedLinks,Typed,FromOtherPrograms,Searches,@{n='FirstVisit';e={Format-UsTime $_.FirstVisit}},@{n='LastVisit';e={Format-UsTime $_.LastVisit}}) (Join-Path $out 'websites.csv')
        Save-UsCsv ($br.Visits | Where-Object {$_.Time -ge $from -and $_.Time -lt $to} | Select-Object @{n='TimeLocal';e={Format-UsTime $_.Time}},User,Browser,Site,Title,How,UserAction,Clicked,FromSite,FromUrl,Url,OpenSeconds,Search) (Join-Path $out 'pages-opened.csv')
        Save-UsCsv (Get-UsAllSearches @($br.Visits | Where-Object {$_.Time -ge $from -and $_.Time -lt $to}) $br.Searches | Select-Object @{n='TimeLocal';e={Format-UsTime $_.Time}},User,Browser,Term,Engine,Source) (Join-Path $out 'searches.csv')
        Save-UsCsv ($br.Downloads | Select-Object @{n='TimeLocal';e={Format-UsTime $_.Time}},User,Browser,File,SavedTo,FromSite,FromPage,Bytes,OpenedFromBrowser) (Join-Path $out 'downloads.csv')
        Save-UsCsv ($M.Timeline | Select-Object @{n='TimeLocal';e={Format-UsTime $_.Time}},@{n='UntilLocal';e={Format-UsTime $_.End}},Type,What,Detail,Source) (Join-Path $out 'timeline.csv')
        Save-UsCsv ($session.Events | Select-Object @{n='TimeLocal';e={Format-UsTime $_.Time}},State,Detail,Source) (Join-Path $out 'computer-events.csv')
        if(@($M.Claims).Count){Save-UsCsv ($M.Claims | Select-Object @{n='StartLocal';e={Format-UsTime $_.Start}},@{n='EndLocal';e={Format-UsTime $_.End}},Claim,Expected,Minutes,@{n='InUseMinutes';e={[Math]::Round($_.InputSeconds/60,1)}},@{n='OnScreenMinutes';e={[Math]::Round($_.OnScreenSeconds/60,1)}},@{n='WebMinutes';e={[Math]::Round($_.InternetSeconds/60,1)}},@{n='NonWorkSiteMinutes';e={[Math]::Round($_.NonWorkSiteSeconds/60,1)}},@{n='AsleepOffMinutes';e={[Math]::Round($_.AsleepOffSeconds/60,1)}},@{n='LockedMinutes';e={[Math]::Round($_.LockedSeconds/60,1)}},TopPrograms,TopSites,PagesOpened,ExpectedMatchPercent) (Join-Path $out 'claimed-schedule-compared.csv')}
        Save-UsCsv $br.Coverage (Join-Path $out 'browser-history-coverage.csv')
        Save-UsCsv $script:Us.Sources.ToArray() (Join-Path $out 'records-read.csv')
        $html=Join-Path $out ('Usage-Timeline_'+$tag+'.html');$pdf=Join-Path $out ('Usage-Timeline_'+$tag+'.pdf')
        Write-UsHtml $M $meta $br.Visits $br.Searches $br.Downloads $br.Coverage $script:Us.Sources.ToArray() $html
        Set-UsProgress 92 'Writing the PDF summary'
        try{Write-UsPdf $M $meta $pdf $Root}catch{Write-UsLog ('PDF: '+$_.Exception.Message)}
        # 7.4: the executive summary and totals for the screen (the same figures the PDF shows)
        try{$ex=Get-UsProp $meta 'Exec' $null;$sum=[pscustomobject]@{Computer=$meta.Computer;User=$meta.User;From=$from.ToString('yyyy-MM-dd HH:mm');To=$to.ToString('yyyy-MM-dd HH:mm');WorkText=$workText;WorkSites=$meta.WorkSites;CaseNumber=$meta.CaseNumber;Examiner=$meta.Examiner;Produced=$meta.Produced
            KeepFullAddresses=[bool](Get-UsProp $q 'KeepFullAddresses' $false);Lead=[string](Get-UsProp $ex 'Lead' '');NonWorkPct=[int](Get-UsProp $ex 'NonWorkPct' 0)
            Concerns=@(@(Get-UsProp $ex 'Concerns' @()) | ForEach-Object {[pscustomobject]@{Level=[string]$_.Level;Title=[string]$_.Title;Detail=[string]$_.Detail}});Normal=@(Get-UsProp $ex 'Normal' @());Notes=@(Get-UsProp $ex 'Notes' @())
            Totals=[pscustomobject]@{InUseMinutes=[Math]::Round($M.Totals.InputSeconds/60);OnScreenMinutes=[Math]::Round($M.Totals.OnScreenSeconds/60);WebMinutes=[Math]::Round($M.Totals.InternetSeconds/60);NonWorkSiteMinutes=[Math]::Round($M.Totals.NonWorkSiteSeconds/60);PagesOpened=[int]$M.Totals.PagesOpened}
            Categories=@(@($M.Categories.GetEnumerator()) | Sort-Object Value -Descending | ForEach-Object {[pscustomobject]@{Name=[string]$_.Key;Minutes=[Math]::Round([double]$_.Value/60,1)}})
            NoProgramRecords=(-not @($slots).Count);NoBrowserHistory=(-not @($br.Visits).Count)}
            [IO.File]::WriteAllText((Join-Path $out 'summary.json'),(ConvertTo-Json -InputObject $sum -Depth 5),(New-Object Text.UTF8Encoding $false))}catch{Write-UsLog ('summary.json: '+$_.Exception.Message)}
        Copy-Item -LiteralPath $RequestPath -Destination (Join-Path $out 'request.json') -Force -ErrorAction SilentlyContinue
        Set-UsProgress 97 'Fingerprinting the results'
        $hashes=@(Get-ChildItem -LiteralPath $out -File | Where-Object {$_.Name -notin @('progress.json','SHA256-results.csv')} | ForEach-Object {[pscustomobject]@{File=$_.Name;Bytes=$_.Length;SHA256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash}})
        Save-UsCsv $hashes (Join-Path $out 'SHA256-results.csv')
        $warn=''
        if(-not @($slots).Count){$warn+=' | No program-usage records were found for this user in this period (see run-log.txt)'}
        if(-not @($br.Visits).Count){$newest=@(@($br.Coverage) | Where-Object {$_ -and $_.NewestVisit} | Sort-Object NewestVisit -Descending | Select-Object -First 1);$warn+=(' | No browser history for this user in this period'+$(if($newest.Count){' (their newest saved visit is '+$newest[0].NewestVisit+'; check the right user was chosen)'}else{''}))}
        $done=[pscustomobject]@{Percent=100;Text=('Finished: '+(Format-UsMin $M.Totals.InputSeconds)+' in use, '+(Format-UsMin $M.Totals.InternetSeconds)+' web, '+$M.Totals.PagesOpened+' pages opened'+$warn);Time=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Done=$true;Report=$html;Error=''}
        [IO.File]::WriteAllText($script:Us.Progress,($done|ConvertTo-Json),[Text.Encoding]::UTF8)
        Write-UsLog $done.Text
    }catch{
        Write-UsLog ('FAILED: '+$_.Exception.Message+' '+$_.ScriptStackTrace)
        $f=[pscustomobject]@{Percent=100;Text='Stopped';Time=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Done=$true;Report='';Error=$_.Exception.Message}
        try{[IO.File]::WriteAllText($script:Us.Progress,($f|ConvertTo-Json),[Text.Encoding]::UTF8)}catch{}
    }finally{
        Remove-Item -LiteralPath $script:Us.Work -Recurse -Force -ErrorAction SilentlyContinue
    }
}
