# traceCORE - stage 3: compare every record in the case and draft the timeline rows.
# Reads records.csv + labels.csv + case.json, writes rows.csv. The rules only line records up and say what
# each one shows; they never rate or conclude. Needs V7-Evidence.ps1 and V72-Case.ps1 dot-sourced first.

$script:RcDash=[string][char]0x2013
$script:RcRowColumns=@('RowId','Order','Day','Section','Start','End','TimeText','Record','Address','Shows','Notes','Sources','RecordIds','Highlight','Status','DraftHash','Decision','EditedShows','EditedRecord','EditedAddress','ExaminerNote','PreviousShows','PreviousNotes')
# Programs worth a row when they start near an outside record; routine Windows processes are left out of the draft (they stay in the case).
$script:RcNotablePrograms='(?i)^(setup|.*install.*|msiexec|snippingtool|screensketch|screenconnect.*|anydesk|teamviewer.*|quickassist|mstsc|msra|powershell|pwsh|cmd|wscript|cscript|mshta|regsvr32|.*rsa.*|securid.*|rustdesk|splashtop.*|logmein.*|ammyy.*|ultraviewer.*)\.exe$'
$script:RcQuietApps='(?i)^(explorer\.exe|ShellHost\.exe|ShellExperienceHost\.exe|SearchHost\.exe|SearchApp\.exe|StartMenuExperienceHost\.exe|LockApp\.exe|TextInputHost\.exe|ApplicationFrameHost\.exe|System|svchost\.exe|dwm\.exe|ctfmon\.exe|SystemSettings\.exe|LogonUI\.exe|csrss\.exe|Widgets\.exe|taskhostw\.exe|CredentialUIBroker\.exe|msedgewebview2\.exe|RuntimeBroker\.exe|backgroundTaskHost\.exe)$'
$script:RcCommonApps='(?i)^(msedge|chrome|firefox|OUTLOOK|olk|ms-teams|teams|EXCEL|WINWORD|POWERPNT|Acrobat|AcroRd32|explorer|ONENOTE)\.exe$'
$script:RcAppNames=@{'msedge.exe'='Edge';'chrome.exe'='Chrome';'firefox.exe'='Firefox';'ms-teams.exe'='Teams';'teams.exe'='Teams';'OUTLOOK.EXE'='Outlook';'olk.exe'='Outlook';'EXCEL.EXE'='Excel';'WINWORD.EXE'='Word';'mbam.exe'='Malwarebytes';'MBAMService.exe'='Malwarebytes';'SnippingTool.exe'='Snipping Tool';'Acrobat.exe'='Acrobat'}
$script:RcBankActions=[ordered]@{
    '^Password Login Successful$'='password accepted'
    '^Token Login Successful$'='token code accepted'
    '^Adaptive Authentication Login$'='"Adaptive Authentication Login"'
    '^Adaptive Authentication Success Attempt$'='"Adaptive Authentication Success Attempt"'
    '^Logoff$'='logoff'
    '^Login Fail'='failed login'
    '^Token Failed'='token code failed'
}

# ---------- small helpers ----------
function ConvertTo-RcDate {param([string]$S) if(-not $S){return $null};[datetime]::ParseExact($S,'yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)}
function Format-RcClock {
    # 10:23:35 AM / 10:23 AM; Seconds=$false drops seconds.
    param($T,[bool]$Seconds=$false,[bool]$AmPm=$true)
    $d=[datetime]$T;$f=if($Seconds){'h:mm:ss'}else{'h:mm'};$s=$d.ToString($f,[Globalization.CultureInfo]::InvariantCulture)
    if($AmPm){$s+=' '+$d.ToString('tt',[Globalization.CultureInfo]::InvariantCulture)};$s
}
function Format-RcSpan {
    # "10:23:41-10:23:50 AM", "11:47 AM-12:11 PM", "10:03-about 11:42 AM"
    param($A,$B,[bool]$Seconds=$false,[bool]$About=$false)
    if($null -eq $B -or ([datetime]$B -le [datetime]$A) -or ((-not $Seconds) -and ([datetime]$A).ToString('HHmm') -eq ([datetime]$B).ToString('HHmm'))){return Format-RcClock $A $Seconds}
    $same=([datetime]$A).ToString('tt',[Globalization.CultureInfo]::InvariantCulture) -eq ([datetime]$B).ToString('tt',[Globalization.CultureInfo]::InvariantCulture)
    (Format-RcClock $A $Seconds (-not $same))+$script:RcDash+$(if($About){'about '}else{''})+(Format-RcClock $B $Seconds)
}
function Get-RcSourceShort {param([string]$Code) $c=$Code -replace '^Laptop ','';$c}
function Get-RcAppName {param([string]$App) if($script:RcAppNames.ContainsKey($App)){return $script:RcAppNames[$App]};if($App -match '(?i)^RSA|SecurID'){return 'RSA app'};($App -replace '(?i)\.exe$','')}
function Get-RcCaseMain {
    param($Case)
    $ms=[string](Get-RcProp $Case 'MainStart' '');$me=[string](Get-RcProp $Case 'MainEnd' '')
    if(-not $ms){$ms=[string](Get-RcProp $Case 'PeriodStart' '')};if(-not $me){$me=[string](Get-RcProp $Case 'PeriodEnd' '')}
    [pscustomobject]@{Start=[datetime]::ParseExact($ms,'yyyy-MM-dd',$null);End=([datetime]::ParseExact($me,'yyyy-MM-dd',$null)).AddDays(1)}
}

# ---------- labels ----------
function New-RcLabelIndex {
    param($Case)
    $ix=@{};$cidr=New-Object 'System.Collections.Generic.List[object]'
    foreach($l in (Get-RcLabels $Case)){
        $v=([string]$l.Value).Trim()
        if($v -match '/\d+$'){$cidr.Add($l);continue}
        $k=if($l.Type -eq 'Phone'){Format-EvPhone (Get-EvPhone $v)}else{$v.ToLowerInvariant()}
        $ix[$k]=$l
    }
    [pscustomobject]@{Exact=$ix;Cidr=$cidr.ToArray()}
}
function Find-RcLabel {
    param($Index,[string]$Value)
    if(-not $Value){return $null}
    $p=Get-EvPhone $Value;$k=if($p){Format-EvPhone $p}else{$Value.Trim().ToLowerInvariant()}
    if($Index.Exact.ContainsKey($k)){return $Index.Exact[$k]}
    if(Get-EvIP $Value){foreach($c in $Index.Cidr){try{if(Test-EvIpInCidr $Value ([string]$c.Value)){return $c}}catch{}}}
    return $null
}
function Get-RcLabelPhrase {
    # 'Fake "Example Bank" caller' -> 'the fake Example Bank caller'; 'Example Bank (real number)' -> 'Example Bank'
    param($L)
    $t=([string]$L.Label -replace '"','' -replace '\s*\(real number\)','').Trim()
    if($t -match '^(Fake|Attacker|Suspicious|Unknown)\b'){return ('the '+$t.Substring(0,1).ToLowerInvariant()+$t.Substring(1))}
    return $t
}
function Test-RcBad {param($L) $null -ne $L -and [string]$L.Trust -in 'Attacker','Suspicious'}
function Format-RcAddress {
    # "Attacker: 203.0.113.248 (T-Mobile USA)" / "203.0.113.30 (office)" / "198.51.100.98 (AT&T Mobility)"
    param([string]$Value,$Label,[string]$Network='')
    if(-not $Value){return $script:RcDash}
    $net=($Network -replace '\s+(mobile|residential.*|static.*)$','').Trim()
    if($Label -and (Test-RcBad $Label)){return ([string]$Label.Label+': '+$Value+$(if($net){' ('+$net+')'}else{''}))}
    if($Label -and [string]$Label.Trust -eq 'Ours'){return ($Value+' ('+((([string]$Label.Label) -replace '(?i)\s+(internet|connection|network)$','').ToLowerInvariant())+')')}
    if($Label){return ($Value+' ('+(Get-RcLabelPhrase $Label)+')')}
    if($net){return ($Value+' ('+$net+')')}
    return $Value
}

# ---------- units: records grouped into the smallest things a row can say ----------
function New-RcUnit {
    param([string]$Type,$Recs,[datetime]$Start,$End,[string]$Text,[string]$Address='',$Label=$null,[string]$Record='',[string]$Network='')
    [pscustomobject]@{Type=$Type;Recs=@($Recs);Start=$Start;End=$End;Text=$Text;Address=$Address;Label=$Label;Record=$Record;Network=$Network
        Bad=(Test-RcBad $Label);Sources=@(@($Recs) | ForEach-Object {Get-RcSourceShort $_.SourceCode} | Select-Object -Unique);Extra=(New-Object 'System.Collections.Generic.List[string]');Notes=(New-Object 'System.Collections.Generic.List[string]');Used=$false}
}
function Get-RcSignInUnits {
    # Same source, same address, same minute = one unit. Our own addresses: consecutive minutes (gap <= 2 min) merge.
    param($Recs,$Lx)
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($g in @($Recs | Group-Object {[string]$_.SourceCode+'|'+[string]$_.Address})){
        $list=@($g.Group | Sort-Object Start);$cur=$null
        $flush={param($c)
            $acts=New-Object 'System.Collections.Generic.List[string]'
            $rank=@{'failed login'=0;'token code failed'=1;'password accepted'=2;'token code accepted'=3;'"Adaptive Authentication Login"'=4;'"Adaptive Authentication Success Attempt"'=5;'logoff'=9}
            foreach($r in @($c | Sort-Object Start,@{e={$a=[string]$_.Action;$w=$a;foreach($k in $script:RcBankActions.Keys){if($a -match $k){$w=$script:RcBankActions[$k];break}};if($rank.ContainsKey($w)){$rank[$w]}else{6}}})){$a=[string]$r.Action;$w=$a;foreach($k in $script:RcBankActions.Keys){if($a -match $k){$w=$script:RcBankActions[$k];break}};$n=@($c | Where-Object {[string]$_.Action -eq $a}).Count;if($w -eq 'failed login' -and $n -gt 1){$w=([string]$n+' failed logins')};if(-not $acts.Contains($w)){$acts.Add($w)}}
            $lab=Find-RcLabel $Lx $c[0].Address;$s=ConvertTo-RcDate $c[0].Start;$e=ConvertTo-RcDate $c[-1].Start
            $txt=($acts.ToArray() -join '; ');$txt=$txt.Substring(0,1).ToUpperInvariant()+$txt.Substring(1)+'.'
            $net=([string]$c[0].Detail -split ';')[0]
            $out.Add((New-RcUnit 'SignIn' $c $s $(if($e -gt $s){$e}else{$null}) $txt ([string]$c[0].Address) $lab ([string]$c[0].RecordLabel) $net))}
        foreach($r in $list){
            $t=ConvertTo-RcDate $r.Start
            $lab=Find-RcLabel $Lx $r.Address
            $gap=if(Test-RcBad $lab){0}else{2}
            if($cur -and (($t-(ConvertTo-RcDate $cur[-1].Start)).TotalMinutes -le $gap)){$cur+=$r}else{if($cur){& $flush $cur};$cur=@($r)}
        }
        if($cur){& $flush $cur}
    }
    return $out.ToArray()
}
function Get-RcCallUnits {
    param($Recs,$Lx)
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($g in @($Recs | Group-Object {[string]$_.Address+'|'+([string]$_.Start).Substring(0,16)+'|'+[string]$_.Kind})){
        $c=@($g.Group | Sort-Object End -Descending);$r0=$c[0];$lab=Find-RcLabel $Lx $r0.Address
        $s=ConvertTo-RcDate $r0.Start;$e=if($r0.End){ConvertTo-RcDate $r0.End}else{$null}
        $who=if($lab){Get-RcLabelPhrase $lab}elseif([string]$r0.Address -match '^\d{3,6}$'){'short code '+$r0.Address+' (sender not identified)'}else{$r0.Address}
        $dir=([string]$r0.Action -split ' ')[0]
        if($r0.Kind -eq 'Text'){$txt=($(if($dir -match '^Out'){'Text message sent to '}else{'Text message received from '})+$who+'.')}
        else{
            $mins=@($c | ForEach-Object {if([string]$_.Detail -match '^(\d+) min'){[int]$Matches[1]}else{0}})
            $len=if($c.Count -gt 1){(@($mins | Sort-Object | ForEach-Object {[string]$_+' minute'+$(if($_ -ne 1){'s'}else{''})}) -join ' and ')}else{[string]$mins[0]+' minute'+$(if($mins[0] -ne 1){'s'}else{''})}
            $lead=if($c.Count -gt 1){([string]$c.Count+' '+$dir.ToLowerInvariant()+' calls')}else{($dir+' call')}
            $txt=($lead+$(if($dir -match '^Out'){' from her mobile to '}else{' to her mobile from '})+$who+$(if($lab){' ('+$r0.Address+')'}else{''})+', '+$len+$(if($e){' (until about '+(Format-RcClock $e)+')'}else{''})+'.')
            $txt=$txt -replace 'her mobile',('the mobile on '+(([string]$r0.Detail -split 'line ')[-1]).Trim())
        }
        $out.Add((New-RcUnit $(if($r0.Kind -eq 'Text'){'Text'}else{'Call'}) $c $s $e $txt ([string]$r0.Address) $lab ([string]$r0.RecordLabel)))
    }
    return $out.ToArray()
}
function Get-RcDocumentUnits {
    # Same source, same time = one unit. ACH-style entries are totalled ("10 entries; debits $..., credits $...").
    param($Recs)
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($g in @($Recs | Group-Object {[string]$_.SourceCode+'|'+[string]$_.Start})){
        $c=@($g.Group);$s=ConvertTo-RcDate $c[0].Start
        if($c.Count -eq 1){$txt=[string]$c[0].Action;if(-not $txt.EndsWith('.')){$txt+='.'}}
        else{
            $deb=0.0;$cred=0.0;$nd=0;$nc=0
            foreach($r in $c){if([string]$r.Action -match '(?i)\b(Debit|Credit)\b\s+\$?([\d,]+\.\d\d)'){$v=[double]($Matches[2] -replace ',','');if($Matches[1] -match '(?i)debit'){$deb+=$v;$nd++}else{$cred+=$v;$nc++}}}
            $head=([string]$c[0].Action -split ':')[0]
            $txt=($head+': '+$c.Count+' items')
            $us=[Globalization.CultureInfo]::GetCultureInfo('en-US')
            if($nd -or $nc){$txt+=('; debits $'+$deb.ToString('N2',$us)+', credits $'+$cred.ToString('N2',$us))}
            $txt+='.'
        }
        $addr=[string]$c[0].Address
        $out.Add((New-RcUnit 'Document' $c $s $null $txt $addr $null ([string]$c[0].RecordLabel)))
    }
    return $out.ToArray()
}
function Get-RcComputerKeyUnits {
    # Key computer events within 60 s of each other become one unit ("Lid opened; Windows unlocked; joins the office network").
    param($Recs,$Lx)
    $out=New-Object 'System.Collections.Generic.List[object]';$cur=@()
    $order=@{'Lid open'=1;'Start-up'=1;'Unlock'=2;'Sign-in'=2;'Remote sign-in'=2;'Network join'=3;'RSA app log'=4;'Remote session'=5;'Install'=6;'Service install'=6;'Lock'=7;'Sign-out'=7;'Lid closed'=8;'Shut down'=8;'Asleep'=9;'Browser history cleared'=4;'Security software'=6;'File deleted'=7;'System update'=8}
    $flush={param($c)
        $parts=New-Object 'System.Collections.Generic.List[string]';$addr='';$lab=$null
        $s=ConvertTo-RcDate $c[0].Start;$e=ConvertTo-RcDate (@($c | Sort-Object Start)[-1].Start)
        foreach($k in @($c | Group-Object Kind | Sort-Object {if($order.ContainsKey($_.Name)){$order[$_.Name]}else{5}})){
            $r=$k.Group[0];$t=ConvertTo-RcDate $r.Start
            switch($k.Name){
                'Lid open' {$parts.Add('Lid opened; Windows resumes')}
                'Lid closed' {$parts.Add('Lid closed'+$(if($c.Count -gt 1){' '+(Format-RcClock $t $true $false)}else{''}))}
                'Unlock' {$parts.Add('Windows unlocked as '+$r.Account+$(if($c.Count -gt 1){' '+(Format-RcClock $t $true $false)}else{''}))}
                'Sign-in' {$parts.Add([string]$r.Action+' as '+$r.Account)}
                'Network join' {$j=@($k.Group | Where-Object {$_.Address});if($j.Count){$j=$j[-1];$addr=[string]$j.Address;$lab=Find-RcLabel $Lx $addr;$parts.Add('joins '+$(if($lab -and $lab.Trust -eq 'Ours'){'the '+((([string]$lab.Label) -replace '(?i)\s+(internet|connection|network)$','').ToLowerInvariant())+' network'}else{'network "'+(([string]$j.Action) -replace '^Joined network "|"$','')+'"'}))}}
                'RSA app log' {$parts.Add('RSA app log entr'+$(if($k.Count -gt 1){'ies '}else{'y '})+((@($k.Group | ForEach-Object {Format-RcClock (ConvertTo-RcDate $_.Start) $true $false})) -join ', '))}
                'Asleep' {$parts.Add('Asleep or hibernating until '+(Format-RcClock (ConvertTo-RcDate $r.End) $false)+' '+(ConvertTo-RcDate $r.End).ToString('MM/dd'))}
                {$_ -in @('Browser history boundary','Browser history cleared')} {$parts.Add('Earliest retained browser entry; this does not establish deletion or uninterrupted coverage')}
                'File deleted' {$g=@($k.Group | Sort-Object Start);$names=@($g | Select-Object -First 4 | ForEach-Object {([string]$_.Action)+' ('+(([string]$_.Detail) -split '; ',2)[-1]+')'});$parts.Add(('File'+$(if($g.Count -gt 1){'s'}else{''})+' deleted: '+($names -join '; ')+$(if($g.Count -gt 4){'; and '+($g.Count-4)+' more'}else{''})))}
                'System update' {$parts.Add((@($k.Group | ForEach-Object {[string]$_.Action+$(if($_.End){' until '+(Format-RcClock (ConvertTo-RcDate $_.End))}else{''})}) -join '; '))}
                'Security software' {$parts.Add((@($k.Group | Sort-Object Start | ForEach-Object {[string]$_.Action+$(if($k.Count -gt 1){' '+(Format-RcClock (ConvertTo-RcDate $_.Start) $true $false)}else{''})})) -join '; ')}
                'Service install' {$names=@($k.Group | ForEach-Object {$d=[string]$_.Detail+' '+[string]$_.Action;if($d -match '(?i)Service Name:\s*([^\r\n]+?)\s*(Service File Name|$)'){$Matches[1].Trim()}elseif($_.Detail){(([string]$_.Detail) -replace '\s+',' ').Trim()}} | Where-Object {$_} | Select-Object -Unique);$parts.Add('New service installed'+$(if($names.Count){': '+($names -join ', ')}else{''}))}
                default {$parts.Add([string]$r.Action+$(if($r.Detail){' ('+([string]$r.Detail).Substring(0,[Math]::Min(80,([string]$r.Detail).Length))+')'}else{''}))}
            }
        }
        $txt=($parts.ToArray() -join '; ');if($txt){$txt=$txt.Substring(0,1).ToUpperInvariant()+$txt.Substring(1)+'.'}
        $end=if($c[0].Kind -eq 'Asleep' -and $c[0].End){ConvertTo-RcDate $c[0].End}elseif($e -gt $s){$e}else{$null}
        $out.Add((New-RcUnit 'ComputerKey' $c $s $end $txt $addr $lab 'Laptop'))}
    foreach($r in @($Recs | Sort-Object Start)){
        if($r.Kind -eq 'Asleep'){if($cur.Count){& $flush $cur;$cur=@()};& $flush @($r);continue}
        $t=ConvertTo-RcDate $r.Start
        if($cur.Count -and ($t-(ConvertTo-RcDate $cur[-1].Start)).TotalSeconds -le 60){$cur+=$r}else{if($cur.Count){& $flush $cur};$cur=@($r)}
    }
    if($cur.Count){& $flush $cur}
    return $out.ToArray()
}
function Get-RcActivityUnits {
    # Non-key computer activity: one unit per app and kind of use (typing beats clicking for the same app), per browser
    # search, per notable program start. Each unit says how it may be used: Alone = may stand as its own row;
    # otherwise it only appears inside a "Bank + laptop" row.
    param($Recs)
    $out=New-Object 'System.Collections.Generic.List[object]'
    $apps=@($Recs | Where-Object {$_.Kind -eq 'App use' -and $_.Detail -ne 'InFocus'})
    foreach($r in $apps){
        $app=([string]$r.Action -replace '\s+(on screen|clicked or typed in|typing in|playing sound|using the microphone)$','')
        if($app -match $script:RcQuietApps){continue}
        $s=ConvertTo-RcDate $r.Start;$e=if($r.End){ConvertTo-RcDate $r.End}else{$s}
        $isRsa=$app -match '(?i)\bRSA\b|SecurID';$common=$app -match $script:RcCommonApps
        if($r.Detail -eq 'UserInput' -and -not $isRsa){
            # a click span already covered by typing in the same app says nothing more
            $cov=@($apps | Where-Object {$_.Detail -eq 'KeyboardInput' -and $_.Action -like ($app+' *') -and (ConvertTo-RcDate $_.Start) -le $s -and (ConvertTo-RcDate $_.End) -ge $e})
            if($cov.Count -or $common){continue}
        }
        $nm=Get-RcAppName $app
        $w=switch([string]$r.Detail){'KeyboardInput'{'Typing in '+$nm}'UserInput'{$(if($isRsa){'RSA app clicked'}else{$nm+' window in use'})}'AudioIn'{$nm+' using the microphone'}'AudioOut'{$nm+' playing sound'}default{$nm+' in use'}}
        $m=if([string]$r.Precision -like '+/-*'){' ('+([string]$r.Precision -replace '\+/- ',[string][char]0xB1)+')'}else{''}
        $txt=($w+' '+(Format-RcSpan $s $(if($e -gt $s){$e}else{$null}) $true)+$m)
        $u=New-RcUnit 'Activity' @($r) $s $(if($e -gt $s){$e}else{$null}) $txt '' $null 'Laptop'
        $u | Add-Member -NotePropertyName Alone -NotePropertyValue ($isRsa -or $r.Detail -eq 'AudioIn')
        $u | Add-Member -NotePropertyName What -NotePropertyValue $w
        $out.Add($u)
    }
    foreach($r in @($Recs | Where-Object {$_.Kind -eq 'Browser'})){
        $url=[string]$r.Detail;$term=''
        if($url -match '(?i)[?&](q|query|p|search_query)=([^&#]+)'){try{$term=[Uri]::UnescapeDataString(($Matches[2] -replace '\+',' '))}catch{$term=$Matches[2]}}
        $s=ConvertTo-RcDate $r.Start
        if($term){$site=if($url -match '^[a-z]+://(?:www\.)?([^/:?#]+)'){$Matches[1]}else{''};$nm=if($site -match '(?i)bing'){'Bing'}elseif($site -match '(?i)google'){'Google'}else{$site}
            $u=New-RcUnit 'Activity' @($r) $s $null ($nm+' search: "'+$term+'"') '' $null 'Laptop';$u | Add-Member -NotePropertyName Alone -NotePropertyValue $true;$u | Add-Member -NotePropertyName What -NotePropertyValue ('search '+$term);$out.Add($u)}
        else{$t=[string]$r.Action;if($t.Length -gt 60){$t=$t.Substring(0,60)+'...'};$u=New-RcUnit 'Activity' @($r) $s $null ('"'+$t+'" page '+(Format-RcClock $s $true $false)) '' $null 'Laptop';$u | Add-Member -NotePropertyName Alone -NotePropertyValue $false;$u | Add-Member -NotePropertyName What -NotePropertyValue 'page';$out.Add($u)}
    }
    foreach($r in @($Recs | Where-Object {$_.Kind -eq 'Program run'})){
        $s=ConvertTo-RcDate $r.Start;$x=([string]$r.Action -replace ' started$','')
        $u=New-RcUnit 'Activity' @($r) $s $null ($x+' started '+(Format-RcClock $s $true)) '' $null 'Laptop';$u | Add-Member -NotePropertyName Alone -NotePropertyValue $true;$u | Add-Member -NotePropertyName What -NotePropertyValue $x;$out.Add($u)
    }
    # same program started several times within a minute -> one unit
    $merged=New-Object 'System.Collections.Generic.List[object]'
    foreach($g in @($out.ToArray() | Group-Object What)){
        $cur=$null
        foreach($u in @($g.Group | Sort-Object Start)){
            $ue=if($u.End){$u.End}else{$u.Start}
            if($cur -and @($u.Recs)[0].Kind -eq 'Program run' -and $u.Start -le $(if($cur.End){$cur.End}else{$cur.Start}).AddSeconds(60)){$cur.Recs=@($cur.Recs)+@($u.Recs);if(-not $cur.End -or $ue -gt $cur.End){$cur.End=$ue};$cur.Text=($cur.What+' started '+(Format-RcSpan $cur.Start $cur.End $true))}
            else{if($cur){$merged.Add($cur)};$cur=$u}
        }
        if($cur){$merged.Add($cur)}
    }
    return $merged.ToArray()
}

# ---------- what the computer was (not) doing during attacker minutes ----------
function Get-RcAbsence {
    # Lines for a row with an attacker or fake address/number, only from record types collected for those minutes.
    param([datetime]$S,[datetime]$E,$Comp,$Coverage)
    $lines=New-Object 'System.Collections.Generic.List[string]'
    $E2=if($E -gt $S){$E}else{$S.AddMinutes(1)}
    $over={param($r) $a=ConvertTo-RcDate $r.Start;$b=if($r.End){ConvertTo-RcDate $r.End}else{$a};($a -lt $E2) -and ($b -ge $S)}
    $asleep=@($Comp | Where-Object {$_.Kind -eq 'Asleep' -and (& $over $_)})
    $closed=$null;$lastLid=@($Comp | Where-Object {$_.Kind -in 'Lid open','Lid closed' -and (ConvertTo-RcDate $_.Start) -le $S} | Sort-Object Start | Select-Object -Last 1)
    if($asleep.Count){$lines.Add('asleep or hibernating (System log)');return $lines.ToArray()}
    if($lastLid.Count -and $lastLid[0].Kind -eq 'Lid closed' -and (ConvertTo-RcDate $lastLid[0].Start).Date -eq $S.Date){$lines.Add('lid closed since '+(Format-RcClock (ConvertTo-RcDate $lastLid[0].Start) $true)+' (System log)')}
    if($Coverage.Srum -and $S -ge $Coverage.SrumFrom -and $S -le $Coverage.SrumTo){
        $kb=@($Comp | Where-Object {$_.Kind -eq 'App use' -and $_.Detail -eq 'KeyboardInput'} | Sort-Object Start)
        $hit=@($kb | Where-Object {& $over $_})
        if(-not $hit.Count){
            $prev=@($kb | Where-Object {(ConvertTo-RcDate $_.End) -le $S -and (ConvertTo-RcDate $_.End).Date -eq $S.Date} | Select-Object -Last 1)
            $next=@($kb | Where-Object {(ConvertTo-RcDate $_.Start) -ge $E2 -and (ConvertTo-RcDate $_.Start).Date -eq $S.Date} | Select-Object -First 1)
            $from=if($prev.Count){ConvertTo-RcDate $prev[0].End}else{$S};$to=if($next.Count){ConvertTo-RcDate $next[0].Start}else{$E2}
            $lines.Add('No keyboard input recorded in any app '+(Format-RcSpan $from $to $true)+' (SRUM)')
        }
        $au=@($Comp | Where-Object {$_.Kind -eq 'App use' -and $_.Detail -in 'AudioIn','AudioOut' -and (& $over $_)})
        if(-not $au.Count){$lines.Add('no microphone or speaker use recorded (SRUM)')}
    }
    if($Coverage.Remote){$rs=@($Comp | Where-Object {$_.Kind -in 'Remote session','Remote sign-in' -and (ConvertTo-RcDate $_.Start) -ge $S.AddMinutes(-30) -and (ConvertTo-RcDate $_.Start) -le $E2.AddMinutes(30)});if(-not $rs.Count){$lines.Add('no remote-control session recorded ('+$(if($Coverage.PSObject.Properties['RemoteName']){$Coverage.RemoteName}else{'incident trace'})+')')}}
    return $lines.ToArray()
}

# ---------- account notes ----------
function Get-RcStatementKinds {
    param([string]$Text)
    $k=New-Object 'System.Collections.Generic.List[string]'
    if($Text -match '(?i)\b(call(ed|s)?|phone call|spoke|on the phone|rang)\b'){$k.Add('Call')}
    if($Text -match '(?i)\b(log(ged|s)? ?(in|on|back)|login|logon|bank app|online banking|checked the account|account)\b'){$k.Add('SignIn')}
    if($Text -match '(?i)\b(laptop|computer|lid|clock(ed)? (in|out|back)|time clock|emails?|bills|worked|logged in)\b'){$k.Add('Computer')}
    if($Text -match '(?i)\b(ACH|batch|wire|payments?|transfer|notice|returned?)\b'){$k.Add('Document')}
    if(-not $k.Count){$k.Add('Any')}
    $k.ToArray()
}
function Add-RcAccountNotes {
    # Each statement -> the nearest unit of the kind it talks about. <= 30 min (60 when "about"): matches; <= 75: time corrected;
    # further on the same day: proposed only (examiner approves). Approved links come from review-links.csv (stage 4).
    param($Case,$Statements,$Units,$Rows)
    $win=[int](Get-RcProp $Case 'MatchMinutes' 30);$winA=[int](Get-RcProp $Case 'MatchMinutesApprox' 60);$max=[int](Get-RcProp $Case 'AutoCorrectMaxMinutes' 75)
    $approved=@{};$lp=Join-Path $Case.Path 'review-links.csv';if(Test-Path -LiteralPath $lp){foreach($l in @(Import-Csv -LiteralPath $lp)){if($l.Approved -eq 'yes'){$approved[[string]$l.StatementId]=[string]$l.RecordId}}}
    $results=New-Object 'System.Collections.Generic.List[object]'
    foreach($st in $Statements){
        $t=ConvertTo-RcDate $st.Start;$text=[string]$st.Detail
        $first=(([string]$st.Person) -split '[ ,]')[0]
        if($st.Precision -eq 'date only'){$results.Add([pscustomobject]@{Statement=$st;Unit=$null;Type='Date only';Minutes=$null;Text=($first+' wrote ('+$st.Written+'): "'+$text+'" '+$script:RcDash+' no time given; matched by date and wording only.')});continue}
        $kinds=Get-RcStatementKinds $text
        $who=[string]$st.Person
        $cand=@($Units | Where-Object {$_.Start.Date -eq $t.Date -and $_.Type -ne 'Statement' -and (
            ($who -and @($_.Recs | Where-Object {$_.Person -and $who -like ($_.Person+'*')}).Count) -or
            ($kinds -contains 'Any') -or
            ($kinds -contains 'Call' -and $_.Type -eq 'Call') -or
            ($kinds -contains 'SignIn' -and $_.Type -eq 'SignIn') -or
            ($kinds -contains 'Document' -and $_.Type -eq 'Document') -or
            ($kinds -contains 'Computer' -and $_.Type -in 'ComputerKey','Activity' -and @($_.Recs)[0].Kind -ne 'Program run'))})
        $forced=$null;if($approved.ContainsKey([string]$st.RecordId)){$forced=@($Units | Where-Object {@($_.Recs | ForEach-Object {$_.RecordId}) -contains $approved[[string]$st.RecordId]})}
        $best=$null;$bd=[double]::MaxValue
        foreach($u in $cand){$d=[Math]::Abs(($u.Start-$t).TotalMinutes);if($u.End -and $t -ge $u.Start -and $t -le $u.End){$d=0};if($d -lt $bd){$bd=$d;$best=$u}}
        if($forced -and $forced.Count){$best=$forced[0];$bd=[Math]::Abs(($best.Start-$t).TotalMinutes)}
        $w=if($st.Approximate -match '^(yes|y|true|1)$' -or $st.Precision -eq 'about'){$winA}else{$win}
        $said=($first+' wrote '+$(if($w -eq $winA){'about '}else{''})+(Format-RcClock $t)+': "'+$text+'"')
        if($best -and $bd -le $w){$results.Add([pscustomobject]@{Statement=$st;Unit=$best;Type='Matches the account';Minutes=[int]$bd;Text=($said+'. The record shows '+(Format-RcClock $best.Start $false)+'.')})}
        elseif($best -and ($bd -le $max -or $forced)){$results.Add([pscustomobject]@{Statement=$st;Unit=$best;Type='Time corrected from the record';Minutes=[int]$bd;Text=($said+'. The record shows '+(Format-RcClock $best.Start $false)+'.')})}
        elseif($best -and -not ($kinds -contains 'Any')){$results.Add([pscustomobject]@{Statement=$st;Unit=$best;Type='Proposed link';Minutes=[int]$bd;Text=($said+'. Nearest record: '+(Format-RcClock $best.Start $false)+' ('+[int]$bd+' minutes away) '+$script:RcDash+' needs the examiner''s approval.')})}
        else{$results.Add([pscustomobject]@{Statement=$st;Unit=$null;Type='Not yet confirmed';Minutes=$null;Text=($said+'. No matching record in the case yet.')})}
    }
    return $results.ToArray()
}

# ---------- the draft ----------
function Invoke-RcDraft {
    # Builds rows.csv. Keeps the examiner's decisions and edits for rows whose ID is unchanged; marks changed and new rows.
    # 7.2: -InZone drafts the same rows with every time in another zone (for printing); -NoSave returns them without
    # touching rows.csv. Records held because their source has no time zone are left out.
    param($Case,$InZone=$null,[switch]$NoSave)
    $tz=Get-RcTz $Case;$main=Get-RcCaseMain $Case;$Lx=New-RcLabelIndex $Case
    $all=@(Import-Csv -LiteralPath (Join-Path $Case.Path 'records.csv') | Where-Object {-not [string](Get-RcProp $_ 'Hold' '')})
    if($InZone -and $InZone.Id -ne $tz.Id){
        $ci=[Globalization.CultureInfo]::InvariantCulture
        foreach($r in $all){
            if([string]$r.Precision -eq 'date only'){continue}
            foreach($p in @(@('Start','Utc'),@('End','UtcEnd'))){
                $v=[string]$r.($p[0]);if(-not $v){continue}
                $u=[string](Get-RcProp $r $p[1] '')
                try{$r.($p[0])=$(if($u){[TimeZoneInfo]::ConvertTimeFromUtc([datetime]::SpecifyKind([datetime]::ParseExact($u,'yyyy-MM-dd HH:mm:ss',$ci),'Utc'),$InZone)}else{[TimeZoneInfo]::ConvertTime([datetime]::ParseExact($v,'yyyy-MM-dd HH:mm:ss',$ci),$tz,$InZone)}).ToString('yyyy-MM-dd HH:mm:ss')}catch{}
            }
        }
        $main=[pscustomobject]@{Start=[TimeZoneInfo]::ConvertTime($main.Start,$tz,$InZone);End=[TimeZoneInfo]::ConvertTime($main.End,$tz,$InZone)}
        $tz=$InZone
    }
    $ok={param($r) $r.Start -and $r.Checked -eq 'yes' -or ($r.Checked -ne 'yes' -and $r.Side -eq 'Statement' -and $r.Precision -eq 'date only')}
    $inMain={param($r) $t=ConvertTo-RcDate $r.Start;$t -ge $main.Start -and $t -lt $main.End}
    $out=@($all | Where-Object {$_.Side -eq 'Outside' -and $_.Kind -ne 'Data' -and $_.Start -and (& $inMain $_)})
    $stm=@($all | Where-Object {$_.Side -eq 'Statement' -and $_.Start -and (& $inMain $_)})
    $comp=@($all | Where-Object {$_.Side -eq 'Computer' -and $_.Start})
    $compMain=@($comp | Where-Object {(& $inMain $_) -or ($_.Kind -eq 'Asleep' -and $_.End -and (ConvertTo-RcDate $_.End) -ge $main.Start -and (ConvertTo-RcDate $_.Start) -lt $main.End)})
    $srum=@($comp | Where-Object {$_.Kind -eq 'App use'})
    $cov=[pscustomobject]@{Srum=($srum.Count -gt 0);SrumFrom=$(if($srum.Count){ConvertTo-RcDate (@($srum | Sort-Object Start)[0].Start)}else{[datetime]::MaxValue});SrumTo=$(if($srum.Count){ConvertTo-RcDate (@($srum | Sort-Object End)[-1].End)}else{[datetime]::MinValue});Remote=(@($comp | Where-Object {$_.SourceCode -like '*remote-access review' -or $_.SourceCode -like '*incident trace' -or $_.SourceCode -like '*event logs'}).Count -gt 0);RemoteName=$(if(@($comp | Where-Object {$_.SourceCode -like '*remote-access review'}).Count){'remote-access review'}else{'incident trace'})}

    # outside units
    $units=New-Object 'System.Collections.Generic.List[object]'
    foreach($u in (Get-RcSignInUnits @($out | Where-Object {$_.Kind -eq 'Sign-in'}) $Lx)){$units.Add($u)}
    foreach($u in (Get-RcCallUnits @($out | Where-Object {$_.Kind -in 'Call','Text'}) $Lx)){$units.Add($u)}
    foreach($u in (Get-RcDocumentUnits @($out | Where-Object {$_.Kind -in 'Document','Event','Notice','Email'}))){$units.Add($u);if($u.Address){$u.Label=Find-RcLabel $Lx $u.Address;$u.Bad=Test-RcBad $u.Label}}
    $outsideUnits=@($units.ToArray())

    # routine days per source: a sign-in source with no attacker activity that day gets one summary row
    $badDays=@{};foreach($u in $outsideUnits){if($u.Bad -and $u.Type -eq 'SignIn'){$badDays[$u.Start.Date.ToString('yyyy-MM-dd')+'|'+$u.Sources[0]]=1}}

    # computer: key units always; other activity within 30 min of an outside or statement row
    $key=@($compMain | Where-Object {(Test-RcKeyRecord $_) -and $_.Kind -ne 'App use'})
    foreach($u in (Get-RcComputerKeyUnits $key $Lx)){$units.Add($u)}
    $anchors=@($outsideUnits | ForEach-Object {$_.Start}) + @($stm | Where-Object {$_.Precision -ne 'date only'} | ForEach-Object {ConvertTo-RcDate $_.Start})
    $near={param($r) $t=ConvertTo-RcDate $r.Start;foreach($a in $anchors){if([Math]::Abs(($t-$a).TotalMinutes) -le 30){return $true}};return $false}
    $act=@($compMain | Where-Object {($_.Kind -in 'App use','Browser' -or ($_.Kind -eq 'Program run' -and (([string]$_.Action -replace ' started$','') -match $script:RcNotablePrograms))) -and ((Test-RcKeyRecord $_) -or (& $near $_))})
    foreach($u in (Get-RcActivityUnits $act)){$units.Add($u)}
    $allUnits=@($units.ToArray() | Sort-Object Start)
    $badSign=@($outsideUnits | Where-Object {$_.Bad -and $_.Type -eq 'SignIn'})
    $inBad={param($v) $vs=$v.Start;$ve=if($v.End){$v.End}else{$v.Start};foreach($b in $badSign){$bs=$b.Start.AddMinutes(-1);$be=$(if($b.End){$b.End}else{$b.Start}).AddMinutes(2);if($vs -lt $be -and $ve -ge $bs){return $true}};return $false}

    # Our own sign-ins first claim the computer units in the same minutes (+/- 2 min) -> "Bank + laptop".
    $rows=New-Object 'System.Collections.Generic.List[object]'
    foreach($u in @($allUnits | Where-Object {$_.Type -eq 'SignIn' -and -not $_.Bad})){
        $members=@($u);$a=$u.Start.AddMinutes(-2);$b=$(if($u.End){$u.End}else{$u.Start}).AddMinutes(2)
        foreach($v in $allUnits){if(-not $v.Used -and $v.Type -in 'ComputerKey','Activity' -and @($v.Recs)[0].Kind -ne 'Asleep' -and $v.Start -le $b -and $(if($v.End){$v.End}else{$v.Start}) -ge $a){$members+=$v}}
        foreach($m in $members){$m.Used=$true}
        $rows.Add([pscustomobject]@{Members=$members;Main=$u})
    }
    # Then everything else. Loose activity stands alone only when it may (RSA, microphone, searches, notable programs)
    # or when it falls in attacker minutes; activity inside attacker minutes on the same app joins one row.
    $pend=$null
    foreach($u in $allUnits){
        if($u.Used){continue}
        if($u.Type -eq 'Activity' -and -not ((Get-RcProp $u 'Alone' $false) -or (& $inBad $u))){continue}
        $u.Used=$true
        $lap={param($x) $x.Type -in 'ComputerKey','Activity' -and @($x.Recs)[0].Kind -ne 'Asleep'}
        if((& $lap $u) -and $pend -and (& $lap $pend.Main)){$pe=@($pend.Members | ForEach-Object {if($_.End){$_.End}else{$_.Start}} | Sort-Object)[-1];if($u.Start -le $pe.AddSeconds(30)){$pend.Members=@($pend.Members)+@($u);continue}}
        $pend=[pscustomobject]@{Members=@($u);Main=$u};$rows.Add($pend)
    }
    $Rows2=@($rows.ToArray() | Sort-Object {$_.Main.Start})
    $notes=Add-RcAccountNotes $Case $stm @($Rows2 | ForEach-Object {$_.Members}) $null

    # draft each row
    $drafts=New-Object 'System.Collections.Generic.List[object]'
    $attCalls=@($outsideUnits | Where-Object {$_.Type -eq 'Call' -and $_.Bad -and $_.End})
    $signAll=@($all | Where-Object {$_.Kind -eq 'Sign-in' -and $_.Address})
    foreach($row in $Rows2){
        $u=$row.Main;$ms=@($row.Members);$s=@($ms | ForEach-Object {$_.Start} | Sort-Object)[0];$e=@($ms | ForEach-Object {if($_.End){$_.End}else{$_.Start}} | Sort-Object)[-1]
        $comp1=@($ms | Where-Object {$_.Type -in 'ComputerKey','Activity'});$outs=@($ms | Where-Object {$_.Type -notin 'ComputerKey','Activity'})
        $secs=($u.Type -in 'ComputerKey','Activity')
        $record=if($outs.Count -and $comp1.Count){[string]$u.Record+' + laptop'}else{[string]$u.Record}
        if($u.Bad -and $u.Type -in 'SignIn','Document'){$record+=' (attacker)'}elseif($u.Bad -and $u.Type -in 'Call','Text'){$record+=' (fake caller)'}
        elseif($u.Label -and $u.Type -in 'Call','Text' -and $u.Label.Trust -eq 'Trusted'){$record+=' ('+(Get-RcLabelPhrase $u.Label)+')'}
        $seenT=@{};$parts=New-Object 'System.Collections.Generic.List[string]'
        foreach($x in @($comp1 | Sort-Object Start)){$t0=$x.Text.TrimEnd('.');$k0=$t0 -replace '\s+\d{1,2}:\d\d(:\d\d)?( [AP]M)?.*$','';if($seenT.ContainsKey($k0)){continue};$seenT[$k0]=1;$parts.Add($t0)}
        $ctext=($parts.ToArray() -join '; ')
        $shows=if($outs.Count -and $comp1.Count){([string]$u.Record+': '+$u.Text.TrimEnd('.')+'. Laptop: '+$ctext+'.')}elseif($comp1.Count -gt 1){$ctext.Substring(0,1).ToUpperInvariant()+$ctext.Substring(1)+'.'}else{$u.Text}
        if($shows -and -not $shows.EndsWith('.')){$shows+='.'}
        $hl=[bool]$u.Bad
        # an organization's document that gives an address: compare with the sign-in records for that address that day
        if($u.Type -eq 'Document' -and $u.Address){
            $same=@($signAll | Where-Object {$_.Address -eq $u.Address -and $_.SourceCode -ne @($u.Recs)[0].SourceCode -and ([string]$_.Start).Substring(0,10) -eq $u.Start.ToString('yyyy-MM-dd')} | Sort-Object Start)
            if($same.Count){$f=ConvertTo-RcDate $same[0].Start;if([Math]::Abs(($f-$u.Start).TotalMinutes) -ge 1 -and $f -gt $u.Start.AddMinutes(-60) -and $f -lt $u.Start.AddMinutes(60)){$shows+=(' The '+$same[0].SourceCode+' records show the first entry from '+$u.Address+' at '+(Format-RcClock $f)+'.')}}
        }
        # attacker / fake rows: calls from a fake caller in progress, and what the laptop was (not) doing
        if(@($comp1 | Where-Object {& $inBad $_}).Count){$hl=$true}
        if($u.Bad -or ($u.Type -eq 'Activity' -and (& $inBad $u))){
            $hl=$true
            if($u.Type -ne 'Call'){foreach($c in $attCalls){if($s -gt $c.Start -and $s -le $c.End){$shows+=(' The '+(Format-RcClock $c.Start)+' call from '+(Get-RcLabelPhrase $c.Label)+' is in progress.')}}}
        }
        if($u.Bad -and $u.Type -in 'SignIn','Document'){
            $abs=@(Get-RcAbsence $s $e $comp $cov)
            if($abs.Count){$t=((@($abs | ForEach-Object {$_.Substring(0,1).ToLowerInvariant()+$_.Substring(1)})) -join '; ');$shows+=(' Laptop: '+$t+'.')}
        }
        $rn=@($notes | Where-Object {$_.Unit -and @($ms) -contains $_.Unit -and $_.Type -ne 'Proposed link'})
        $ids=@($ms | ForEach-Object {$_.Recs} | ForEach-Object {$_.RecordId} | Sort-Object -Unique)
        $drafts.Add([pscustomobject]@{Start=$s;End=$(if($e -gt $s){$e}else{$null});Secs=$secs;Record=$record;Address=(Format-RcAddress $u.Address $u.Label $u.Network);Shows=$shows
            Notes=@($rn | ForEach-Object {$_.Type+': '+$_.Text});Sources=@($ms | ForEach-Object {$_.Sources} | Select-Object -Unique);RecordIds=$ids;Highlight=$hl;Bad=[bool]$u.Bad;Type=$u.Type;Day=$s.Date;KeyUnits=@($comp1 | Where-Object {$_.Type -eq 'ComputerKey'});Personal=($u.Type -in 'Call','Text' -and -not $u.Label -and -not ([string]$u.Address -match '^\d{3,6}$'))})
    }
    # calls and texts with numbers nobody labelled stay in the case but out of the draft, unless a statement points at them
    $drafts=New-Object 'System.Collections.Generic.List[object]' -ArgumentList (,[object[]]@($drafts.ToArray() | Where-Object {-not ((Get-RcProp $_ 'Personal' $false) -and -not @($_.Notes).Count)}))
    # statements with no record: own row; proposed links: own row flagged for review
    foreach($n in @($notes | Where-Object {$_.Type -in 'Not yet confirmed','Proposed link','Date only'})){
        $t=ConvertTo-RcDate $n.Statement.Start
        $drafts.Add([pscustomobject]@{Start=$t;End=$null;Secs=$false;Record=('Account ('+(([string]$n.Statement.Person) -split ',')[0]+')');Address=$script:RcDash;Shows=('Statement: "'+$n.Statement.Detail+'"')
            Notes=@($n.Type+': '+$n.Text);Sources=@($n.Statement.SourceCode);RecordIds=@($n.Statement.RecordId);Highlight=$false;Bad=$false;Type='Statement';Day=$t.Date})
    }

    # routine days: replace sign-in rows with one summary row per source unless a note points at them
    $final=New-Object 'System.Collections.Generic.List[object]'
    foreach($dg in @($drafts | Group-Object {$_.Day.ToString('yyyy-MM-dd')})){
        $si=@($dg.Group | Where-Object {$_.Type -eq 'SignIn' -and -not $_.Notes.Count -and -not $_.Highlight -and -not $badDays.ContainsKey($dg.Name+'|'+$_.Sources[0])})
        if($si.Count){
            foreach($sg in @($si | Group-Object {$_.Sources[0]})){
                $addrs=@($sg.Group | ForEach-Object {$_.Address} | Select-Object -Unique)
                $bad=@(Get-RcLabels $Case | Where-Object {$_.Trust -eq 'Attacker' -and $_.Type -eq 'IP'} | ForEach-Object {$_.Value})
                $d=$dg.Group[0].Day
                $final.Add([pscustomobject]@{Start=$d.AddHours(23).AddMinutes(59);End=$null;Secs=$false;WholeDay=$true;Record=($sg.Group[0].Record -replace ' \+ laptop$','');Address=($addrs -join '; ');Shows=('All other online-banking activity on '+$d.ToString('MM/dd')+' is from '+($addrs -join ', ')+'.'+$(if($bad.Count){' No activity from the attacker''s address ('+($bad -join ', ')+').'}else{''}))
                    Notes=@();Sources=@($sg.Name);RecordIds=@($sg.Group | ForEach-Object {$_.RecordIds} | Sort-Object -Unique);Highlight=$false;Bad=$false;Type='Summary';Day=$d})
            }
            foreach($x in @($dg.Group | Where-Object {@($si) -notcontains $_})){$final.Add($x)}
            # the laptop key events that were inside summarized "Bank + laptop" rows keep a row of their own
            foreach($x in @($si | Where-Object {@($_.KeyUnits).Count})){foreach($ku in $x.KeyUnits){
                $final.Add([pscustomobject]@{Start=$ku.Start;End=$ku.End;Secs=$true;Record='Laptop';Address=(Format-RcAddress $ku.Address $ku.Label);Shows=$ku.Text;Notes=@();Sources=@($ku.Sources);RecordIds=@($ku.Recs | ForEach-Object {$_.RecordId});Highlight=$false;Bad=$false;Type='ComputerKey';Day=$ku.Start.Date;KeyUnits=@()})}}
        } else {foreach($x in $dg.Group){$final.Add($x)}}
    }

    # before the main period: one summary row per sign-in source
    $pre=@($all | Where-Object {$_.Side -eq 'Outside' -and $_.Kind -eq 'Sign-in' -and $_.Start -and (ConvertTo-RcDate $_.Start) -lt $main.Start})
    foreach($pg in @($pre | Group-Object SourceCode)){
        $ad=@($pg.Group | Where-Object {$_.Address} | Group-Object Address | Sort-Object Count -Descending | ForEach-Object {Format-RcAddress $_.Name (Find-RcLabel $Lx $_.Name) ((([string]$_.Group[0].Detail) -split ';')[0])})
        $first=ConvertTo-RcDate (@($pg.Group | Sort-Object Start)[0].Start);$last=ConvertTo-RcDate (@($pg.Group | Sort-Object Start)[-1].Start)
        $bad=@(Get-RcLabels $Case | Where-Object {$_.Trust -eq 'Attacker' -and $_.Type -eq 'IP'} | ForEach-Object {$_.Value});$seen=@($bad | Where-Object {@($pg.Group | ForEach-Object {$_.Address}) -contains $_})
        $acct=@($pg.Group | Where-Object {$_.Account} | ForEach-Object {$_.Account} | Select-Object -Unique)
        $txt=('Login history'+$(if($acct.Count){' for user '+($acct -join ', ')}else{''})+' from '+$first.ToString('MM/dd')+' to '+$last.ToString('MM/dd')+' shows logins from '+(@($ad | Select-Object -First 6) -join '; ')+$(if($ad.Count -gt 6){' and '+($ad.Count-6)+' other addresses'}else{''})+'.')
        if($bad.Count){$txt+=$(if($seen.Count){' Entries from '+($seen -join ', ')+' appear before '+$main.Start.ToString('MM/dd')+'.'}else{' No login from the attacker''s address, '+($bad -join ', ')+', appears before '+$main.Start.ToString('MM/dd')+'.'})}
        $final.Add([pscustomobject]@{Start=$first;End=$last;Secs=$false;WholeDay=$false;PrePeriod=$true;Record=([string]$pg.Group[0].RecordLabel+' login history');Address=$script:RcDash;Shows=$txt;Notes=@();Sources=@($pg.Name);RecordIds=@();Highlight=$false;Bad=$false;Type='Summary';Day=$first.Date})
    }

    # order, sections, IDs, keep examiner decisions
    $old=@{};$rp=Join-Path $Case.Path 'rows.csv';if(Test-Path -LiteralPath $rp){foreach($o in @(Import-Csv -LiteralPath $rp)){$old[$o.RowId]=$o}}
    $sorted=@($final.ToArray() | Sort-Object @{e={if(Get-RcProp $_ 'PrePeriod' $false){0}else{1}}},Start,@{e={if(Get-RcProp $_ 'WholeDay' $false){1}else{0}}})
    $perDay=@{};foreach($r in $sorted){$k=$r.Day.ToString('yyyy-MM-dd');if(-not $perDay.ContainsKey($k)){$perDay[$k]=0};$perDay[$k]++}
    $outRows=New-Object 'System.Collections.Generic.List[object]';$i=0
    foreach($r in $sorted){
        $i++
        $pp=[bool](Get-RcProp $r 'PrePeriod' $false);$wd=[bool](Get-RcProp $r 'WholeDay' $false)
        $section=if($pp){'Before '+$main.Start.ToString('MM/dd/yyyy')}else{$r.Day.ToString('dddd, MMMM d, yyyy',[Globalization.CultureInfo]::InvariantCulture)}
        if(-not $pp -and -not $wd -and $perDay[$r.Day.ToString('yyyy-MM-dd')] -gt 14){$h=$r.Start.Hour;$section+=$(if($h -lt 12){' '+$script:RcDash+' morning'}elseif($h -lt 17){' '+$script:RcDash+' afternoon'}else{' '+$script:RcDash+' evening'})}
        $dateOnly=($r.Type -eq 'Statement' -and @($r.Notes | Where-Object {$_ -like 'Date only*'}).Count)
        $tt=if($dateOnly){$r.Day.ToString('MM/dd')+' (no time given)'}elseif($pp){$r.Start.ToString('MM/dd')+$script:RcDash+([datetime]$r.End).ToString('MM/dd')}elseif($wd){$r.Day.ToString('MM/dd')+', whole day'}else{Format-RcSpan $r.Start $r.End ([bool]$r.Secs) ($r.Type -eq 'Call')}
        $idSeed=if(@($r.RecordIds).Count){@($r.RecordIds)[0]}else{[string]$r.Type+'|'+$r.Start.ToString('s')+'|'+(@($r.Sources) -join ',')}
        $rid='R'+(Get-RcHash $idSeed).Substring(0,8).ToLowerInvariant()
        $dh=(Get-RcHash ((@($r.Record,$r.Address,$r.Shows,(@($r.Notes) -join '|'),(@($r.RecordIds) -join ',')) -join '#'))).Substring(0,12).ToLowerInvariant()
        $o=if($old.ContainsKey($rid)){$old[$rid]}else{$null}
        $status=if(-not $o){'new'}elseif($o.DraftHash -ne $dh){'changed'}else{[string]$o.Status}
        $prevS='';$prevN=''
        if($o -and $o.DraftHash -ne $dh){$prevS=[string]$o.Shows;$prevN=[string]$o.Notes}elseif($o -and $status -eq 'changed'){$prevS=[string](Get-RcProp $o 'PreviousShows' '');$prevN=[string](Get-RcProp $o 'PreviousNotes' '')}
        if($status -eq 'new' -and -not $old.Count){$status='draft'}
        $outRows.Add([pscustomobject]@{RowId=$rid;Order=$i;Day=$r.Day.ToString('yyyy-MM-dd');Section=$section;Start=$r.Start.ToString('yyyy-MM-dd HH:mm:ss');End=$(if($r.End){([datetime]$r.End).ToString('yyyy-MM-dd HH:mm:ss')}else{''})
            TimeText=$tt;Record=$r.Record;Address=$r.Address;Shows=$r.Shows;Notes=(@($r.Notes) -join ' || ');Sources=(@($r.Sources) -join '; ');RecordIds=(@($r.RecordIds) -join ' ');Highlight=$(if($r.Highlight){'yes'}else{''})
            Status=$status;DraftHash=$dh;Decision=$(if($o){[string]$o.Decision}else{'Keep'});EditedShows=$(if($o){[string]$o.EditedShows}else{''});EditedRecord=$(if($o){[string]$o.EditedRecord}else{''});EditedAddress=$(if($o){[string]$o.EditedAddress}else{''});ExaminerNote=$(if($o){[string]$o.ExaminerNote}else{''});PreviousShows=$prevS;PreviousNotes=$prevN})
    }
    foreach($k in $old.Keys){if(-not @($outRows | Where-Object {$_.RowId -eq $k}).Count){$o=$old[$k];if($o.Status -ne 'no longer supported'){$o.Status='no longer supported'};$outRows.Add(($o | Select-Object $script:RcRowColumns))}}
    if($NoSave){return $outRows.ToArray()}
    Save-RcCsv $outRows.ToArray() $rp $script:RcRowColumns
    $prop=@($notes | Where-Object {$_.Type -eq 'Proposed link'} | ForEach-Object {[pscustomobject]@{StatementId=$_.Statement.RecordId;RecordId=@($_.Unit.Recs)[0].RecordId;Minutes=$_.Minutes;Statement=$_.Statement.Detail;Approved=''}})
    $lp=Join-Path $Case.Path 'review-links.csv'
    if($prop.Count){$have=@{};if(Test-Path -LiteralPath $lp){foreach($l in @(Import-Csv -LiteralPath $lp)){$have[[string]$l.StatementId]=$l}};foreach($p in $prop){if(-not $have.ContainsKey([string]$p.StatementId)){$have[[string]$p.StatementId]=$p}};Save-RcCsv @($have.Values) $lp @('StatementId','RecordId','Minutes','Statement','Approved')}
    Add-RcLog $Case.Path 'draft' ('rows.csv: '+$outRows.Count+' rows; '+@($outRows | Where-Object {$_.Highlight -eq 'yes'}).Count+' highlighted; '+@($notes).Count+' statements checked')
    return $outRows.ToArray()
}
