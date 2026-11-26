# v4.5 RSA authenticator review glue. Dot-sourced by Review-RemoteAccess.ps1 (same pattern as V3-*.ps1 / V4-*.ps1).
# Uses the v4 bank comparison (power, network, sign-ins) plus RSA-specific evidence (SRUM minute-level app use,
# Prefetch, app logs, notifications) to rate how this computer's RSA SecurID app was used for each bank sign-in.

$script:V45Colors = @{ 'LIKELY' = '#B94D4D'; 'POSSIBLE' = '#C27C0E'; 'UNLIKELY' = '#326EB8'; 'NOT POSSIBLE' = '#007F83'; 'IMPOSSIBLE' = '#1E6B3A'; 'UNDETERMINED' = '#6B7B8A'; 'YES' = '#123047'; 'NO' = '#6B7B8A' }

function Invoke-V45Rsa {
    param([string]$Folder,[string]$ToolRoot,$Options,$Corr)
    $result=[pscustomobject]@{Status='Not run';Detail='';Summary=$null;Ratings=@();Questions=@();Bursts=@();Installs=@();Validation=$null;RsaRuns=@();KeyTimeline=@();BottomLine='';Folder='rsa-authenticator-v4.5'}
    if(-not $Corr -or $Corr.Status -ne 'Collected' -or -not $Corr.PSObject.Properties['Raw'] -or -not $Corr.Raw){$result.Detail='Needs the bank login log comparison (case\bank-sessions.csv).';return $result}
    try {
        $mod=Join-Path $ToolRoot 'addons\Modules\RsaEvidence.psm1'
        $pkg=Join-Path $ToolRoot 'PACKAGE-SHA256.json'
        if(Test-Path -LiteralPath $pkg){
            $expected=(Get-Content -LiteralPath $pkg -Raw | ConvertFrom-Json).PSObject.Properties['addons/Modules/RsaEvidence.psm1']
            if($expected -and (Get-FileHash -LiteralPath $mod -Algorithm SHA256).Hash -ne ([string]$expected.Value).ToUpperInvariant()){throw 'RsaEvidence module hash does not match PACKAGE-SHA256.json; not loaded.'}
        }
        Write-Host 'V4.5: reviewing the RSA SecurID authenticator (installs, Prefetch, SRUM minute-level app use, notifications) ...'
        Import-Module $mod -Force -DisableNameChecking
        $raw=$Corr.Raw
        $noHost=$false;if($Options.PSObject.Properties['NoHostChanges']){$noHost=[bool]$Options.NoHostChanges}
        $r=Invoke-RsaEvidence -KitRoot (Join-Path $ToolRoot 'addons') -OutputRoot $Folder -Bank @($raw.Bank) -CorrelationRows @($raw.Results) -Timeline @($raw.Timeline) -Start ([datetime]$raw.WindowStart) -End ([datetime]$raw.WindowEnd) -NoHostChanges:$noHost
        $result | Add-Member NoteProperty Prefetch @($r.Prefetch) -Force; $result | Add-Member NoteProperty UserAssist @($r.UserAssist) -Force
        $result.Status='Collected';$result.Summary=$r.Summary;$result.Ratings=@($r.Ratings);$result.Questions=@($r.Questions);$result.Bursts=@($r.Bursts);$result.Installs=@($r.Installs);$result.Validation=$r.Validation;$result.RsaRuns=@($r.RsaRuns)
        # Browser history coverage (cleared history is itself evidence).
        $hc=@($raw.HistoryCoverage | Where-Object {$_.Assessment -like 'HISTORY CLEARED*'})
        if(@($raw.HistoryCoverage).Count){
            $result.Questions=@($result.Questions)+@([pscustomobject]@{Id='Q9';Question='Was this computer''s web-browser history deleted during the review period?'
                Rating=$(if($hc.Count){'LIKELY'}else{'UNLIKELY'})
                Answer=$(if($hc.Count){(@($hc | ForEach-Object {$_.Browser+' ('+$_.User+'): history starts '+$_.FirstVisitLocal+'; everything before was deleted'}) -join '. ')+'.'+$(if(@($raw.ClearDialog | Where-Object {$_.TimeRangeLastChosen -eq 'ALL TIME'}).Count){' The "Clear browsing data" window was last used with time range ALL TIME.'}else{''})+$(if(@($raw.Recovered).Count){' An older copy of the history was RECOVERED from a Windows shadow copy (see recovered-history-from-shadow-copies.csv).'}else{' No older copy was found in Windows shadow copies.'})+' Pages recovered from other browser files: pages-from-other-browser-files.csv.'}else{'Each browser''s history reaches back to the start of the review period.'});Label=''})
        }
        $result.KeyTimeline=@(Get-V45KeyTimeline $raw $r)
        Save-ReviewCsv @($result.KeyTimeline) (Join-Path $Folder 'rsa-authenticator-v4.5\key-timeline-flagged-days.csv') @('TimeLocal','What','Detail','Rating')
        $result.BottomLine=Get-V45BottomLine $result
        $result.Detail=$(if(@($r.StepErrors).Count){'Partial: '+(@($r.StepErrors) -join ' | ')}else{'See rsa-authenticator-v4.5\bank-signin-ratings.csv and executive-questions.csv.'})
    } catch {
        $result.Status='Unavailable or failed';$result.Detail=$_.Exception.Message
    } finally { Remove-Module RsaEvidence -ErrorAction SilentlyContinue }
    return $result
}

function Get-V45KeyTimeline {
    param($Raw,$Rsa)
    $bank=@($Raw.Bank);$tl=@($Raw.Timeline);$netLoc=@($Raw.NetLoc)
    # Attacker/suspect days first; REVIEW-only days are used when nothing is labelled ATTACKER/SUSPECT (all days stay in the CSVs).
    $days=@($bank | Where-Object {[string]$_.Label -match '^(ATTACKER|SUSPECT)'} | ForEach-Object {$_.Time.Date} | Sort-Object -Unique)
    if(-not $days.Count){$days=@($bank | Where-Object {[string]$_.Label -match '^REVIEW'} | ForEach-Object {$_.Time.Date} | Sort-Object -Unique)}
    $rows=New-Object 'System.Collections.Generic.List[object]'
    $ratings=@($Rsa.Ratings)
    foreach($d in $days){
        $e=$d.AddDays(1);$last=@{}
        $dayEv=@($tl | Where-Object {$_.Time -ge $d -and $_.Time -lt $e})
        # Hide network-profile flapping (same network up and down within 5 seconds).
        $flap=@{}
        foreach($a in @($dayEv | Where-Object {$_.Category -eq 'NETWORK' -and $_.Source -like 'NetworkProfile*'})){
            foreach($b2 in @($dayEv | Where-Object {$_.Category -eq 'NETWORK' -and $_.Source -like 'NetworkProfile*' -and $_.Detail -eq $a.Detail -and $_.State -ne $a.State -and [Math]::Abs(($_.Time-$a.Time).TotalSeconds) -le 5})){$flap[$a.Time.Ticks.ToString()+$a.Detail]=1;$flap[$b2.Time.Ticks.ToString()+$b2.Detail]=1}
        }
        foreach($x in $dayEv){
            if($flap.ContainsKey($x.Time.Ticks.ToString()+[string]$x.Detail)){continue}
            $what='';$det=''
            if($x.Category -eq 'POWER' -and $x.State -in @('SLEEP','WAKE','BOOT','SHUTDOWN','POWER-LOSS')){
                if([string]$x.Detail -match 'Display Burst|Austerity|Sleep start reported|Reason: Sleep, Hibernate, or Shutdown|^Slept |boot type was 0x2'){continue}
                $what=$(switch($x.State){'SLEEP'{'Computer went to sleep / lid closed'}'WAKE'{'Computer woke / lid opened'}'BOOT'{'Computer started / resumed'}'SHUTDOWN'{'Computer shut down / restarted'}default{'Unexpected power loss'}})
                $det=[string]$x.Detail;if($det.Length -gt 110){$det=$det.Substring(0,110)}
            } elseif($x.Category -eq 'NETWORK' -and $x.State -in @('NET-UP','NET-DOWN') -and $x.Source -like 'NetworkProfile*'){
                $n=([string]$x.Detail).Trim();if(-not $n -or $n -match '^(Identifying\.\.\.|Unidentified network)$'){continue}
                $m=@($netLoc | Where-Object {$_.NetworkName -eq $n} | Select-Object -First 1)
                $what=$(if($x.State -eq 'NET-UP'){'Connected to network'}else{'Disconnected from network'});$det=$n+$(if($m.Count){' = '+$m[0].Location+' ('+$m[0].PublicIP+')'}else{''})
            } elseif($x.Category -eq 'USER' -and $x.State -eq 'USER-ACTIVE'){ $what='Windows sign-in / unlock';$det=[string]$x.Detail }
            elseif($x.Category -eq 'REMOTE'){ $what='REMOTE ACCESS RECORD';$det=([string]$x.State+' '+[string]$x.Detail);if($det.Length -gt 120){$det=$det.Substring(0,120)} }
            elseif($x.Category -eq 'BROWSER' -and $x.State -eq 'HISTORY-CLEARED'){ $what='BROWSER HISTORY CLEARED (first entry kept)';$det=[string]$x.Detail }
            elseif($x.Category -eq 'EXTIP'){ $what='Computer''s own internet address recorded';$det=[string]$x.Detail }
            else{continue}
            $k=$what+'|'+$det
            if($last.ContainsKey($k) -and ($x.Time-$last[$k]).TotalMinutes -lt 3){continue}
            $last[$k]=$x.Time
            $rows.Add([pscustomobject]@{Time=$x.Time;TimeLocal=$x.Time.ToString('yyyy-MM-dd HH:mm:ss');What=$what;Detail=$det;Rating='';Kind='computer'})
        }
        foreach($g in @($bank | Where-Object {$_.Time -ge $d -and $_.Time -lt $e} | Group-Object {$_.Time.ToString('yyyy-MM-dd HH:mm')+'|'+$_.IP})){
            $f=$g.Group[0];$fn=@($g.Group | ForEach-Object {([string]$_.Function) -replace ' Successful','' -replace 'Adaptive Authentication','Adaptive' } | Select-Object -Unique) -join ', '
            $who=$(if([string]$f.Label){([string]$f.Label -split ' - ')[0]}else{''})
            $rt=@($ratings | Where-Object {$_.BankTimeLocal -eq $f.Time.ToString('yyyy-MM-dd HH:mm') -and $_.BankIP -eq $f.IP})
            $rating='';if($rt.Count){$dev=($rt | Select-Object -First 1).ThisComputerWasTheDevice;$code=@($rt | Where-Object {$_.RsaOnThisComputerSuppliedCode} | Select-Object -First 1);$rating='This computer the device: '+$dev+$(if($code.Count){'; code from this RSA app: '+$code[0].RsaOnThisComputerSuppliedCode}else{''})}
            $rows.Add([pscustomobject]@{Time=$f.Time;TimeLocal=$f.Time.ToString('yyyy-MM-dd HH:mm');What=('BANK: '+$fn);Detail=($f.IP+' '+$who);Rating=$rating;Kind='bank'})
        }
        foreach($u in @($Rsa.Bursts | Where-Object {([datetime]$_.StartLocal) -ge $d -and ([datetime]$_.StartLocal) -lt $e})){
            $rows.Add([pscustomobject]@{Time=[datetime]$u.StartLocal;TimeLocal=$u.StartLocal;What=$(if($u.Clicked){'RSA app on screen and CLICKED on this computer'}else{'RSA app on screen on this computer'});Detail=('until '+([string]$u.EndLocal).Substring(11)+$(if($u.MatchingBankTokenLogins){' | bank token sign-ins: '+$u.MatchingBankTokenLogins}else{' | no bank token sign-in'}));Rating='';Kind='rsa'})
        }
    }
    return @($rows.ToArray() | Sort-Object Time,Kind)
}

function Get-V45BottomLine {
    param($R)
    $q=@{};foreach($x in @($R.Questions)){$q[$x.Id]=$x}
    if(-not $q.ContainsKey('Q2') -and -not $q.ContainsKey('Q3')){return 'No sessions in the bank log are labelled ATTACKER or SUSPECT, so no attacker-specific rating was made. Each sign-in is still rated in the technical section.'}
    $dev=$(if($q.ContainsKey('Q2')){$q['Q2'].Rating}else{'UNDETERMINED'});$code=$(if($q.ContainsKey('Q3')){$q['Q3'].Rating}else{'UNDETERMINED'})
    $remote=$(if($q.ContainsKey('Q4')){$q['Q4'].Rating}else{'UNDETERMINED'})
    $s=''
    if($dev -in @('NOT POSSIBLE','IMPOSSIBLE')){$s='This computer was NOT the device the attacker used to sign in to the bank (its own records show it was asleep or on a different internet connection at those minutes). '}
    elseif($dev -eq 'LIKELY'){$s='This computer''s records are consistent with it being used for at least one attacker sign-in. '}
    else{$s='Whether this computer was the attacker''s device could not be settled from its records. '}
    if($code -eq 'LIKELY'){$s+='However, the security codes the attacker needed most likely came from the RSA app on this computer: the app was opened and clicked on this computer in the same minutes the attacker''s code was accepted. '}
    elseif($code -eq 'POSSIBLE'){$s+='The RSA app on this computer was on screen around the attacker''s code sign-ins, so it is possible the codes came from it. '}
    elseif($code -in @('UNLIKELY','NOT POSSIBLE','IMPOSSIBLE')){$s+='The records do not show the RSA app on this computer being used when the attacker''s codes were accepted ('+$code+'). '}
    if($code -eq 'LIKELY' -and $remote -eq 'UNLIKELY'){$s+='No remote control of the computer was recorded at those times, which points to the code being read, copied or passed on by someone at the computer (for example during a phone call or into a fake page or message) rather than taken by malware or remote access.'}
    return $s.Trim()
}

function Add-V45ToModel {
    param($Model,$Rsa)
    $Model.Version='4.5'
    $Model | Add-Member NoteProperty RsaReview $Rsa -Force
    if($Rsa.Status -ne 'Collected' -and $Rsa.Status -ne 'Not run'){$Model.Gaps=@(@('v4.5 RSA review: '+$Rsa.Status+'. '+$Rsa.Detail)+@($Model.Gaps))}
    elseif($Rsa.Status -eq 'Collected' -and $Rsa.Detail -like 'Partial*'){$Model.Gaps=@(@('v4.5 RSA review: '+$Rsa.Detail)+@($Model.Gaps))}
    return $Model
}

# ---------------------------------------------------------------------------------- PDF
function Add-V45Rating {
    param($D,[string]$Rating,[string]$Question,[string]$Answer)
    $qLines=@(Get-PdfLines $D $Question 404 10.2 'Helvetica-Bold');$aLines=@(Get-PdfLines $D $Answer 404 8.8)
    if($aLines.Count -gt 9){$aLines=@($aLines[0..8]);$aLines[8]=$aLines[8]+' ...'}
    $h=[Math]::Max(30,8+$qLines.Count*14+$aLines.Count*12+6)
    if($D.Y+$h -gt 738){Add-ReviewPdfPage $D 'Plain-English answers (continued)' $D.Title}
    $col=$script:V45Colors[$Rating];if(-not $col){$col='#6B7B8A'}
    Draw-PdfRectangle $D 42 $D.Y 528 $h '#F4F7FA';Draw-PdfRectangle $D 42 $D.Y 104 $h $col
    $size=10.0;while((Get-PdfWidth $D $Rating $size 'Helvetica-Bold') -gt 94 -and $size -gt 6.5){$size-=0.5}
    Draw-PdfText $D $Rating 49 ($D.Y+[Math]::Max(6,($h/2)-6)) $size '#FFFFFF' 'Helvetica-Bold'
    $t=$D.Y+6;foreach($l in $qLines){Draw-PdfText $D $l 156 $t 10.2 '#123047' 'Helvetica-Bold';$t+=14}
    foreach($l in $aLines){Draw-PdfText $D $l 156 $t 8.8 '#3D4F60';$t+=12}
    $D.Y+=$h+8
}

function Add-V45SignInTable {
    # One row per date and time: what the bank saw and the two ratings for this computer.
    param($D,$R)
    $days=@($R.Ratings | Where-Object {$_.BankLabel -match '^(ATTACKER|SUSPECT)'} | ForEach-Object {$_.BankTimeLocal.Substring(0,10)} | Sort-Object -Unique)
    if(-not $days.Count){return}
    Add-PdfHeading $D 'Each sign-in, by date and time'
    $cols=@(@('Date',42,62),@('Time',104,44),@('Bank saw',148,150),@('Was this computer the device?',298,136),@('Code from its RSA app?',434,136))
    $head={ Draw-PdfRectangle $D 42 $D.Y 528 18 '#123047'; foreach($c in $cols){Draw-PdfText $D $c[0] ($c[1]+4) ($D.Y+5) 7.6 '#FFFFFF' 'Helvetica-Bold'}; $D.Y+=18 }
    if($D.Y+40 -gt 738){Add-ReviewPdfPage $D 'Each sign-in, by date and time' $D.Title}
    & $head
    $seen=@{};$i=0
    foreach($x in @($R.Ratings | Where-Object {$days -contains $_.BankTimeLocal.Substring(0,10) -and $_.BankFunction -match 'Password Login|Token Login'} | Sort-Object BankTimeLocal)){
        $k=$x.BankTimeLocal+'|'+$x.BankIP+'|'+$x.BankFunction;if($seen.ContainsKey($k)){continue};$seen[$k]=1
        if($D.Y+20 -gt 738){Add-ReviewPdfPage $D 'Each sign-in, by date and time (continued)' $D.Title;& $head}
        $t=[datetime]::ParseExact($x.BankTimeLocal,'yyyy-MM-dd HH:mm',[Globalization.CultureInfo]::InvariantCulture)
        $who=([string]$x.BankLabel -split ' ')[0]
        $step=$(if($x.BankFunction -match 'Token'){'code'}else{'password'})
        $fill=$(if($who -match 'ATTACKER|SUSPECT'){'#FDF1F0'}elseif($i%2){'#F4F7FA'}else{'#FFFFFF'});$i++
        Draw-PdfRectangle $D 42 $D.Y 528 18 $fill
        Draw-PdfText $D $t.ToString('ddd MM/dd/yyyy') 46 ($D.Y+5) 7.6
        Draw-PdfText $D $t.ToString('h:mm tt') 108 ($D.Y+5) 7.6 '#123047' 'Helvetica-Bold'
        Draw-PdfText $D ($x.BankIP+' '+$who+' - '+$step) 152 ($D.Y+5) 7.2 $(if($who -match 'ATTACKER|SUSPECT'){'#B94D4D'}else{'#123047'})
        foreach($pair in @(@($x.ThisComputerWasTheDevice,298),@($x.RsaOnThisComputerSuppliedCode,434))){
            if(-not $pair[0]){Draw-PdfText $D '-' ($pair[1]+6) ($D.Y+5) 7.6 '#6B7B8A';continue}
            $c=$script:V45Colors[[string]$pair[0]];if(-not $c){$c='#6B7B8A'}
            Draw-PdfRectangle $D ($pair[1]+4) ($D.Y+3) 92 12 $c;Draw-PdfText $D ([string]$pair[0]) ($pair[1]+8) ($D.Y+5) 7 '#FFFFFF' 'Helvetica-Bold'
        }
        $D.Y+=18
    }
    $D.Y+=10
}

function Add-V45Scale {
    param($D)
    Add-PdfHeading $D 'How to read the ratings'
    foreach($p in @(@('LIKELY','The records point to it happening.'),@('POSSIBLE','The records allow it, but do not show it directly.'),@('UNLIKELY','The records cover the time and show nothing that supports it.'),@('NOT POSSIBLE','The computer was on, but its own records rule it out (for example, it was on a different internet connection).'),@('IMPOSSIBLE','The computer was asleep, hibernating, off or offline, so it could not have happened on this computer.'),@('UNDETERMINED','The records needed do not go back that far or could not be read.'))){
        if($D.Y+20 -gt 738){Add-ReviewPdfPage $D 'How to read the ratings' $D.Title}
        Draw-PdfRectangle $D 42 $D.Y 104 15 $script:V45Colors[$p[0]]
        Draw-PdfText $D $p[0] 48 ($D.Y+2.5) 8.5 '#FFFFFF' 'Helvetica-Bold'
        Draw-PdfText $D $p[1] 156 ($D.Y+2.5) 8.8 '#3D4F60'
        $D.Y+=20
    }
    $D.Y+=6
}

function Add-V45ExecutivePdfSection {
    param($D,$M,[string]$Subtitle)
    if(-not $M.PSObject.Properties['RsaReview'] -or $null -eq $M.RsaReview -or $M.RsaReview.Status -eq 'Not run'){return}
    $r=$M.RsaReview
    Add-ReviewPdfPage $D 'Plain-English answer: RSA authenticator and the bank sign-ins' $Subtitle
    if($r.Status -ne 'Collected'){Add-PdfCallout $D 'RSA REVIEW DID NOT RUN' ([string]$r.Detail) '#A46A12' '#FFF4DE';return}
    Add-PdfCallout $D 'BOTTOM LINE' ([string]$r.BottomLine) '#123047' '#EAF1F7'
    foreach($q in @($r.Questions)){
        $lbl=$(if($q.PSObject.Properties['Label'] -and $q.Label){[string]$q.Label}else{[string]$q.Rating})
        Add-V45Rating $D $lbl ([string]$q.Question) ([string]$q.Answer)
    }
    Add-V45SignInTable $D $r
    Add-V45Scale $D
    Add-PdfHeading $D 'Recommended next steps'
    foreach($t in @(
        '1. Ask the bank which token (serial number) and which device were used for each attacker sign-in, and whether any other token is assigned to this user.',
        '2. Ask the computer''s user, without blame, what was happening at the exact minutes listed on the key-timeline page (phone calls, texts, pop-ups, "bank" or "IT" callers, codes read aloud or typed anywhere).',
        '3. Preserve the user''s mobile phone call log and messages for those minutes; check the user''s sent email and Teams chats for the same minutes.',
        '4. Have the bank re-issue the RSA token and reset the online-banking password; move the token to a device only the authorized user controls.',
        '5. Keep this evidence package sealed for law enforcement; the technical pages and CSV files support every rating above.')){Add-PdfParagraph $D $t 9.2}
}

function Add-V45TechPdfSection {
    param($D,$M,[string]$Subtitle)
    if(-not $M.PSObject.Properties['RsaReview'] -or $null -eq $M.RsaReview -or $M.RsaReview.Status -ne 'Collected'){return}
    $r=$M.RsaReview;$s=$r.Summary
    Add-ReviewPdfPage $D 'Technical support: RSA authenticator evidence (v4.5)' $Subtitle
    Add-PdfHeading $D 'Sources and method'
    Add-PdfParagraph $D ('RSA software found: '+$(if(@($r.Installs).Count){(@($r.Installs | Select-Object -First 4 | ForEach-Object {$_.Kind+': '+$_.Name+' '+$_.Version}) -join ' | ')}else{'none'})+'.') 9
    Add-PdfParagraph $D ('Prefetch: '+$s.PrefetchRuns+' program start times read; RSA app starts: '+$s.RsaPrefetchRuns+'. Last RSA starts: '+((@($r.RsaRuns | Select-Object -Last 6 | ForEach-Object {$_.RunTimeLocal})) -join ', ')+'. A start is only recorded when the app is launched; an app left open (including across sleep/hibernate) is not re-recorded.') 9
    Add-PdfParagraph $D ('SRUM minute-level app activity: '+$s.SrumSlots+' activity slots from '+$s.SrumFrom+' to '+$s.SrumTo+' ('+$s.SrumRsaSlots+' for the RSA app). Each SRUM App Timeline record holds 64-slot bitmaps for "in focus", "user input" and "keyboard input"; one tick is 4.096 s and a slot is the smallest power-of-two number of ticks covering the record span (4 s to about 66 s). Older periods fall back to SRUM hourly on-screen minutes and Prefetch.') 9
    Add-PdfParagraph $D 'Also collected for every attacker minute (attacker-minute-evidence.csv): System log sleep/wake/hibernate (Kernel-Power 42, 107, 506, 507; Power-Troubleshooter 1), start-up/shut-down (6005, 6006, 6008, 1074), Security sign-in / lock / unlock (4624, 4800, 4801), the Wi-Fi network Windows recorded as connected (SRUM Network Connectivity, with hourly data use per app per network), Prefetch program starts and UserAssist "last opened" times from each user''s registry.' 9
    $v=$r.Validation
    if($v){Add-PdfParagraph $D ('Method check: '+$v.WithRsaClickOnThisComputer+' of '+$v.KnownGoodTokenLogins+' known-good token sign-ins inside the SRUM period show an RSA-app click on this computer within 3 minutes. '+$(if($v.Reliable){'The method reliably identifies this computer as the normal token source.'}else{'The method could not be confirmed as reliable for this computer; treat code ratings with caution.'})) 9.5 '#123047' $true}
    Add-PdfHeading $D 'Bank sign-ins on attacker / suspect days'
    $days=@($r.Ratings | Where-Object {$_.BankLabel -match '^(ATTACKER|SUSPECT)'} | ForEach-Object {$_.BankTimeLocal.Substring(0,10)} | Sort-Object -Unique)
    if(-not $days.Count){$days=@($r.Ratings | Where-Object {$_.BankLabel -match '^REVIEW'} | ForEach-Object {$_.BankTimeLocal.Substring(0,10)} | Sort-Object -Unique)}
    Add-PdfParagraph $D 'Every sign-in on every day is rated in rsa-authenticator-v4.5\bank-signin-ratings.csv; this page lists the days with attacker or suspect sessions.' 8.5 '#536677'
    foreach($x in @($r.Ratings | Where-Object {$days -contains $_.BankTimeLocal.Substring(0,10) -and $_.BankFunction -match 'Password Login|Token Login'})){
        $col=$(if($x.BankLabel -match '^(ATTACKER|SUSPECT)'){'#B94D4D'}else{'#123047'})
        Add-PdfParagraph $D ($x.BankTimeLocal+'  '+$x.BankIP+'  '+$x.BankFunction+'  ['+(([string]$x.BankLabel -split ' - ')[0])+']') 9 $col $true 0 2
        $line='Device: '+$x.ThisComputerWasTheDevice+$(if($x.RsaOnThisComputerSuppliedCode){'  |  Code from this RSA app: '+$x.RsaOnThisComputerSuppliedCode+' - '+$x.CodeReason}else{''})
        $line+='  |  Remote: '+$x.RemoteControlNearby+'  |  '+$x.WindowsUserState
        if($line.Length -gt 520){$line=$line.Substring(0,520)+' ...'}
        Add-PdfParagraph $D $line 8.2 '#3D4F60' $false 10 6
    }
    Add-PdfHeading $D 'Key timeline on flagged days (computer + bank + RSA app)'
    $prevDay=''
    foreach($k in @($r.KeyTimeline)){
        $day=$k.TimeLocal.Substring(0,10);if($day -ne $prevDay){Add-PdfParagraph $D $day 10.5 '#123047' $true 0 3;$prevDay=$day}
        $col=$(if($k.Kind -eq 'bank' -and $k.Detail -match 'ATTACKER|SUSPECT'){'#B94D4D'}elseif($k.Kind -eq 'rsa'){'#7A4E00'}elseif($k.What -like 'REMOTE*'){'#B94D4D'}else{'#3D4F60'})
        $txt=$k.TimeLocal.Substring(11)+'  '+$k.What+' - '+$k.Detail+$(if($k.Rating){'  ('+$k.Rating+')'}else{''})
        Add-PdfParagraph $D $txt 8.2 $col ($k.Kind -ne 'computer') 8 2
    }
    Add-PdfHeading $D 'Limits of this evidence'
    Add-PdfParagraph $D 'SRUM writes to disk about once an hour, so the last hour before collection may be missing; minute-level SRUM data is usually kept for days to weeks and hourly data for about 30-60 days. Slot times are accurate to the slot size shown in srum-rsa-activity.csv. "User input" means a local click, touch or key press reached that app; it does not say what was done. The ratings describe this computer only; codes can also be read aloud, photographed or typed on another device. Token files in the app folder are listed with SHA-256 but not copied, because they contain the token secret.' 8.8 '#536677'
    Add-PdfParagraph $D 'Files: rsa-authenticator-v4.5\attacker-minute-evidence.csv (everything recorded within 10 minutes of each attacker minute), srum-network-connections.csv (which Wi-Fi network, by time), srum-network-usage-per-app.csv, userassist-programs-opened.csv, prefetch-rsa-runs.csv, bank-signin-ratings.csv, executive-questions.csv, srum-rsa-activity.csv, srum-app-activity-all-apps.csv, srum-hourly-rsa-and-browsers.csv, rsa-use-sessions.csv, prefetch-all-program-runs.csv, rsa-installs.csv, rsa-package-files.csv, rsa-app-events.csv, rsa-and-bank-notifications.csv, windows-timeline-rsa-and-clipboard.csv, key-timeline-flagged-days.csv, RunLog.txt.' 8.5 '#536677'
}

function Write-V45StandalonePdf {
    # Separate two-part report: Part 1 executive (non-technical), Part 2 technical support.
    param($Model,[string]$Path,[string]$ToolRoot)
    $hasRsa=($Model.PSObject.Properties['RsaReview'] -and $Model.RsaReview -and $Model.RsaReview.Status -eq 'Collected')
    $hasT=($Model.PSObject.Properties['TamperReview'] -and $Model.TamperReview -and $Model.TamperReview.Status -eq 'Collected')
    if(-not $hasRsa -and -not $hasT){return $null}
    $meta=$Model.Meta;$subtitle=$meta.Computer+' | Case '+$meta.CaseNumber+' | Collected '+$meta.CollectedLocal+' | Collector 4.6'
    $d=New-ReviewPdf $Path $subtitle (Join-Path $ToolRoot 'pdf-font-widths.json')
    if($hasRsa){Add-V45ExecutivePdfSection $d $Model ('PART 1 - EXECUTIVE SUMMARY (non-technical) | '+$subtitle)}
    if(Get-Command Add-V46ExecutivePdfSection -ErrorAction SilentlyContinue){Add-V46ExecutivePdfSection $d $Model ('PART 1 - EXECUTIVE SUMMARY (non-technical) | '+$subtitle)}
    Add-V45TechPdfSection $d $Model ('PART 2 - TECHNICAL SUPPORT | '+$subtitle)
    Add-V4PdfSection $d $Model ('PART 2 - TECHNICAL SUPPORT | '+$subtitle)
    [void](Save-ReviewPdf $d)
    return $Path
}
