# traceCORE - executive summary for the computer usage timeline.
# Turns the measured usage into a short management view: how much the computer was used, how much of it was
# non-work browsing, news/article clicking, sponsored-ad click-throughs, personal sites, after-hours use and
# gaps in the records. Fixed rules and thresholds; the numbers behind every line are in the report and CSVs.

$script:UsAdHosts=@('googleadservices.com','doubleclick.net','googlesyndication.com','clickserve.dartsearch.net','taboola.com','outbrain.com','adsrvr.org','criteo.com','criteo.net','amazon-adsystem.com','adnxs.com','bat.bing.com','r.msn.com','clk.tradedoubler.com','go.redirectingat.com','shareasale.com','awin1.com','click.linksynergy.com','pubmatic.com','revcontent.com','mgid.com','zemanta.com','yahoo-ads.com','adclick.g.doubleclick.net')

function Test-UsAdHop {
    param($V)
    $site=[string]$V.Site;$url=[string]$V.Url
    foreach($h in $script:UsAdHosts){if($site -eq $h -or $site.EndsWith('.'+$h)){return $true}}
    if($url -match '(?i)bing\.com/aclick|google\.[a-z.]+/aclk|/pagead/|/adclick|[?&](msclkid|gclid)='){return $true}
    return $false
}
function Get-UsExecSummary {
    param($M,$Visits,$Meta,$Work)
    $Visits=@(@($Visits) | Where-Object {$null -ne $_ -and $_.Time -ge $M.From -and $_.Time -lt $M.To})
    $T=$M.Totals;$concerns=New-Object 'System.Collections.Generic.List[object]';$normal=New-Object 'System.Collections.Generic.List[string]';$notes=New-Object 'System.Collections.Generic.List[string]'
    $hrs={param([double]$s) [Math]::Round($s/3600.0,1)}
    $pc={param([double]$a,[double]$b) if($b -gt 0){[int][Math]::Round(100*$a/$b)}else{0}}
    $days=@($M.Days);$active=@($days | Where-Object {$_.InputSeconds -ge 300});$workDays=@($active | Where-Object {$_.WorkDay})
    $avgIn=if($active.Count){(($active | Measure-Object InputSeconds -Sum).Sum)/$active.Count}else{0}
    $avgWorkIn=if($workDays.Count){(($workDays | Measure-Object InputSeconds -Sum).Sum)/$workDays.Count}else{0}
    $med={param($list) $l=@($list | Sort-Object);if(-not $l.Count){return $null};$l[[int][Math]::Floor(($l.Count-1)/2)]}
    $firstMed=& $med @($workDays | Where-Object {$_.FirstInput} | ForEach-Object {$_.FirstInput.TimeOfDay.TotalMinutes})
    $lastMed=& $med @($workDays | Where-Object {$_.LastInput} | ForEach-Object {$_.LastInput.TimeOfDay.TotalMinutes})
    $fmtMin={param($m) if($null -eq $m){''}else{(Get-Date).Date.AddMinutes($m).ToString('h:mm tt')}}
    $browserPct=& $pc $T.InternetSeconds $T.OnScreenSeconds;$nonPct=& $pc $T.NonWorkSiteSeconds $T.OnScreenSeconds
    $lead=$Meta.User+' used '+$Meta.Computer+' on '+$active.Count+' day(s) between '+$M.From.ToString('MMMM d')+' and '+$M.To.AddSeconds(-1).ToString('MMMM d, yyyy')
    if($null -ne $firstMed){$lead+=', typically from '+(& $fmtMin $firstMed)+' to '+(& $fmtMin $lastMed)+' on work days'}
    $lead+=', with about '+(& $hrs $avgIn)+' hours of keyboard/mouse activity per day of use. A web browser was in front for '+$browserPct+'% of screen time, and about '+$nonPct+'% of screen time ('+(& $hrs $T.NonWorkSiteSeconds)+' h) was on non-work websites.'

    # Non-work share
    $catList=@($M.Categories.GetEnumerator() | Where-Object {$_.Key -notmatch '^Work|Microsoft 365|Search|Browser|Unknown|Other' -and $_.Value -ge 60} | Sort-Object Value -Descending)
    $topCats=(@($catList | Select-Object -First 4 | ForEach-Object {$_.Key+' '+(Format-UsMin $_.Value)})) -join ', '
    if($nonPct -ge 20){$concerns.Add([pscustomobject]@{Level='High';Title=('Non-work browsing: about '+$nonPct+'% of screen time ('+(& $hrs $T.NonWorkSiteSeconds)+' h)');Detail=('Largest categories: '+$topCats+'. Top sites: '+((@($M.Sites | Where-Object {$_.Category -in @($catList | ForEach-Object {$_.Key}) -and $_.OnScreenSeconds -ge 60} | Select-Object -First 5 | ForEach-Object {$_.Site+' '+(Format-UsMin $_.OnScreenSeconds)})) -join ', ')+'.')})}
    elseif($nonPct -ge 10){$concerns.Add([pscustomobject]@{Level='Medium';Title=('Some non-work browsing: about '+$nonPct+'% of screen time');Detail=('Largest categories: '+$topCats+'.')})}
    else{$normal.Add('Non-work browsing was low: about '+$nonPct+'% of screen time.')}

    # News / article clicking
    $user=@($Visits | Where-Object {$_.UserAction})
    $newsSites=@{};foreach($r in @($M.Sites | Where-Object {$_.Category -eq 'News / entertainment'})){$newsSites[[string]$r.Site]=1}
    $news=@($user | Where-Object {$newsSites.ContainsKey([string]$_.Site)})
    if($news.Count){
        $art=@($news | Where-Object {$_.Url -match '/ar-'}).Count;$ss=@($news | Where-Object {$_.Url -match '/ss-'}).Count;$vi=@($news | Where-Object {$_.Url -match '/vi-'}).Count
        $inWork=@($news | Where-Object {Test-UsWorkTime $_.Time $Work});$lunch=@($inWork | Where-Object {$_.Time.Hour -eq 12})
        $perDay=[Math]::Round($news.Count/[double][Math]::Max(1,$active.Count),0)
        $det='Sites: '+(Format-UsTopList @($news | ForEach-Object {$_.Site}))+'.'
        if($art+$ss+$vi){$det+=' Of these, '+$art+' were articles, '+$ss+' slideshow pages and '+$vi+' videos.'}
        if($inWork.Count){$det+=' '+(& $pc ($inWork.Count-$lunch.Count) $news.Count)+'% were opened during work hours outside the noon hour.'}
        if($news.Count -ge 100 -or $perDay -ge 20){$concerns.Add([pscustomobject]@{Level='High';Title=('Heavy news and article clicking: '+$news.Count+' pages (about '+$perDay+' per day of use)');Detail=$det})}
        elseif($news.Count -ge 30){$concerns.Add([pscustomobject]@{Level='Medium';Title=('News and article browsing: '+$news.Count+' pages');Detail=$det})}
    }
    # Sponsored ads
    $ads=@($Visits | Where-Object {Test-UsAdHop $_})
    $adEvents=@($ads | Group-Object {$_.Time.ToString('yyyyMMddHHmm')})
    if($adEvents.Count){
        $dest=New-Object 'System.Collections.Generic.List[string]'
        foreach($g in $adEvents){$t0=$g.Group[0].Time;$n=@($user | Where-Object {$_.Time -ge $t0 -and $_.Time -le $t0.AddSeconds(45) -and -not (Test-UsAdHop $_)} | Sort-Object Time | Select-Object -First 1);if($n.Count){$dest.Add([string]$n[0].Site)}}
        $lvl=if($adEvents.Count -ge 5){'High'}else{'Medium'}
        $concerns.Add([pscustomobject]@{Level=$lvl;Title=('Clicked sponsored ads '+$adEvents.Count+' time(s)');Detail=('Ads led to: '+$(if($dest.Count){Format-UsTopList $dest.ToArray() 8}else{'(destination not recorded)'})+'. Ad links often lead to unknown stores and are a common way malware and scams reach a computer; this matters more on a computer used for banking.')})
    }
    # Personal categories
    foreach($cat in @('Job search','Games','Video / streaming','Social media','Shopping','Banking / finance','Personal email','Travel')){
        $sec=0.0;if($M.Categories.ContainsKey($cat)){$sec=[double]$M.Categories[$cat]}
        $siteRows=@($M.Sites | Where-Object {$_.Category -eq $cat -and ($_.Visits -gt 0 -or $_.OnScreenSeconds -gt 0)})
        if(-not $siteRows.Count){continue}
        $pv=($siteRows | Measure-Object Visits -Sum).Sum
        $names=(@($siteRows | Select-Object -First 4 | ForEach-Object {$_.Site})) -join ', '
        switch($cat){
            'Job search' {$concerns.Add([pscustomobject]@{Level='Medium';Title=('Job search sites visited ('+$pv+' pages)');Detail=('Sites: '+$names+'.')})}
            {$_ -in 'Games','Video / streaming','Social media','Shopping'} {if($sec -ge 3600){$concerns.Add([pscustomobject]@{Level='Medium';Title=($cat+': about '+(& $hrs $sec)+' h');Detail=('Sites: '+$names+'; '+$pv+' pages.')})}elseif($sec -ge 600){$notes.Add($cat+': '+(Format-UsMin $sec)+' ('+$names+').')}}
            'Banking / finance' {$concerns.Add([pscustomobject]@{Level='Low';Title=('Personal banking or finance sites ('+$pv+' pages)');Detail=('Sites: '+$names+'. Personal banking on a company computer mixes personal and company risk; this matters most on a computer used for the company''s own bank.')})}
            default {if($pv -ge 5){$notes.Add($cat+': '+$pv+' pages ('+$names+').')}}
        }
    }
    # Activity level and hours
    if($workDays.Count){
        if($avgWorkIn -lt 4*3600){$concerns.Add([pscustomobject]@{Level='Medium';Title=('Low computer activity on work days: about '+(& $hrs $avgWorkIn)+' h of keyboard/mouse use per day');Detail='Not proof of idle time: phone calls, meetings, paperwork and work on other devices do not show here. Compare with the claimed schedule.'})}
        else{$normal.Add('Computer activity on work days: about '+(& $hrs $avgWorkIn)+' h of keyboard/mouse use per day.')}
    }
    $after=($days | Measure-Object InputOutsideWorkHoursSeconds -Sum).Sum
    $wkend=@($active | Where-Object {-not $_.WorkDay})
    if($after -ge 7200 -or $wkend.Count){$notes.Add('Use outside work hours: '+(Format-UsMin $after)+$(if($wkend.Count){' including '+$wkend.Count+' non-work day(s) ('+((@($wkend | ForEach-Object {$_.Date.ToString('ddd MM/dd')+' '+(Format-UsMin $_.InputSeconds)})) -join ', ')+')'}else{''})+'.')}
    # Gaps in the record
    $gap=@($days | Where-Object {$_.OnScreenSeconds -eq 0 -and $_.PagesOpened -gt 0})
    if($gap.Count){$notes.Add('No program-usage record for '+((@($gap | ForEach-Object {$_.Date.ToString('MM/dd')})) -join ', ')+' although web pages were opened; time on those days is undercounted.')}
    # Claimed schedule
    $cl=@($M.Claims | Where-Object {$null -ne $_.ExpectedMatchPercent})
    if($cl.Count){
        $low=@($cl | Where-Object {$_.ExpectedMatchPercent -lt 25})
        if($low.Count){$concerns.Add([pscustomobject]@{Level='High';Title=([string]$low.Count+' of '+$cl.Count+' claimed activities not supported by the computer record');Detail=('Less than 25% of on-screen time matched the expected programs or sites for: '+((@($low | Select-Object -First 6 | ForEach-Object {$_.Start.ToString('MM/dd h:mm tt')+' '+$_.Claim+' ('+$_.ExpectedMatchPercent+'%)'})) -join '; ')+'.')})}
        else{$normal.Add('Every claimed activity with an expected list showed matching programs or sites on screen.')}
    }
    $order=@{High=0;Medium=1;Low=2}
    [pscustomobject]@{Lead=$lead;Concerns=@($concerns.ToArray() | Sort-Object {$order[$_.Level]});Normal=$normal.ToArray();Notes=$notes.ToArray();AdClicks=$adEvents.Count;NewsPages=$news.Count;NonWorkPct=$nonPct}
}
function Format-UsTopList {param($Items,[int]$Top=5) (@(@($Items) | Where-Object {$_} | Group-Object | Sort-Object Count -Descending | Select-Object -First $Top | ForEach-Object {$_.Name+' ('+$_.Count+')'})) -join ', '}
function Get-UsExecHtml {
    param($X)
    $enc={param($t) [System.Net.WebUtility]::HtmlEncode([string]$t)}
    $col=@{High='#A12C32';Medium='#9A6408';Low='#2F6AA3'};$lab=@{High='Concern';Medium='Worth discussing';Low='Note'}
    $h='<h2>Executive summary</h2><p style="font-size:15px;max-width:95ch">'+(& $enc $X.Lead)+'</p>'
    if(@($X.Concerns).Count){$h+='<h3 style="margin:14px 0 6px">Areas of concern</h3><ul style="padding-left:20px">';foreach($c in $X.Concerns){$h+='<li style="margin:6px 0"><span style="background:'+$col[$c.Level]+';color:#fff;font-size:11px;padding:1px 7px;border-radius:9px">'+$lab[$c.Level]+'</span> <b>'+(& $enc $c.Title)+'</b><br><span class="note">'+(& $enc $c.Detail)+'</span></li>'};$h+='</ul>'}
    if(@($X.Normal).Count -or @($X.Notes).Count){$h+='<h3 style="margin:14px 0 6px">Other observations</h3><ul style="padding-left:20px">';foreach($n in @($X.Normal)+@($X.Notes)){$h+='<li>'+(& $enc $n)+'</li>'};$h+='</ul>'}
    $h+='<p class="note">Written by the tool from fixed rules. Website time is an estimate; page counts are exact. Activity outside this computer (phone, meetings, paper, other devices) is not visible here. Discuss findings with the person before drawing conclusions.</p>'
    $h
}
function Add-UsExecPdf {
    param($D,$X)
    Add-PdfHeading $D 'Executive summary'
    Add-PdfParagraph $D $X.Lead 10.5
    $col=@{High='#A12C32';Medium='#9A6408';Low='#2F6AA3'};$lab=@{High='Concern';Medium='Worth discussing';Low='Note'}
    foreach($c in @($X.Concerns)){Add-PdfCallout $D ('['+$lab[$c.Level]+'] '+$c.Title) $c.Detail $col[$c.Level] '#F7F3EE'}
    foreach($n in @(@($X.Normal)+@($X.Notes))){Add-PdfParagraph $D ('-  '+$n) 9.5 '#123047' $false 0 3}
    Add-PdfParagraph $D 'Written by the tool from fixed rules. Website time is an estimate; page counts are exact. Activity outside this computer (phone, meetings, paper, other devices) is not visible here. Discuss findings with the person before drawing conclusions.' 8.5 '#536677'
}
