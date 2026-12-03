# v4 bank-session correlation glue. Dot-sourced by Review-RemoteAccess.ps1 (same pattern as V3-*.ps1).
# Compares this computer's own records with the bank's login log (case\bank-sessions.csv) to show,
# session by session, whether this computer could have been the device used.

function Invoke-V4Correlation {
    param([string]$Folder,[string]$ToolRoot,$Options)
    $result=[pscustomobject]@{Status='Not run';Detail='';Summary=$null;Flagged=@();Authenticators=@();SavedLogins=@();Days=@();ExternalIp=@();Folder='bank-correlation-v4'}
    $csv=''
    if($Options.PSObject.Properties['BankSessionsPath'] -and $Options.BankSessionsPath){$csv=[string]$Options.BankSessionsPath}
    if(-not $csv){$default=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$ToolRoot}) 'case\bank-sessions.csv';if(Test-Path -LiteralPath $default){$csv=$default}}
    if(-not $csv){$result.Detail='No bank login log supplied (case\bank-sessions.csv not found).';return $result}
    if(-not(Test-Path -LiteralPath $csv)){$result.Status='Unavailable or failed';$result.Detail='Bank login log not found: '+$csv;return $result}
    try {
        $mod=Join-Path $ToolRoot 'addons\Modules\BankCorrelation.psm1'
        $pkg=Join-Path $ToolRoot 'PACKAGE-SHA256.json'
        if(Test-Path -LiteralPath $pkg){
            $expected=(Get-Content -LiteralPath $pkg -Raw | ConvertFrom-Json).PSObject.Properties['addons/Modules/BankCorrelation.psm1']
            if($expected -and (Get-FileHash -LiteralPath $mod -Algorithm SHA256).Hash -ne ([string]$expected.Value).ToUpperInvariant()){throw 'BankCorrelation module hash does not match PACKAGE-SHA256.json; not loaded.'}
        }
        Write-Host 'V4: comparing this computer with the bank login log (power, network, sign-ins, remote tools, browser history) ...'
        Import-Module $mod -Force -DisableNameChecking
        $loc=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$ToolRoot}) 'case\known-locations.csv'
        $r=Invoke-BankCorrelation -KitRoot (Join-Path $ToolRoot 'addons') -OutputRoot $Folder -BankSessionsCsv $csv -KnownLocationsCsv $loc -ExcludePaths @($ToolRoot,$Folder)
        $result | Add-Member NoteProperty Raw $r -Force
        $result.Status='Collected';$result.Summary=$r.Summary;$result.Flagged=@($r.Flagged);$result.Authenticators=@($r.Authenticators);$result.SavedLogins=@($r.SavedLogins);$result.Days=@($r.Days);$result.ExternalIp=@($r.ExternalIp)
        $result.Detail='See bank-correlation-v4\bank-session-correlation.csv and computer-timeline.csv.'
    } catch {
        $result.Status='Unavailable or failed';$result.Detail=$_.Exception.Message
    } finally { Remove-Module BankCorrelation -ErrorAction SilentlyContinue }
    Save-V3Json ([pscustomobject]@{Status=$result.Status;Detail=$result.Detail;Summary=$result.Summary}) (Join-Path $Folder 'bank-correlation-summary.json')
    return $result
}

function Add-V4ToModel {
    param($Model,$Corr)
    $Model.Version='4.5'
    $Model | Add-Member NoteProperty BankCorrelation $Corr -Force
    if($Corr.Status -ne 'Collected' -and $Corr.Status -ne 'Not run'){$Model.Gaps=@(@('v4 bank correlation: '+$Corr.Status+'. '+$Corr.Detail)+@($Model.Gaps))}
    if($Corr.Status -eq 'Collected'){
        foreach($r in @($Corr.Summary.Retention | Where-Object {-not $_.CoversBankLogStart})){
            $msg=if($r.OldestRecord){'v4: '+$r.Log+' log starts '+$r.OldestRecord+', after the start of the bank log; older bank sessions cannot be checked from this log.'}else{'v4: '+$r.Log+' log could not be read or is empty.'}
            $Model.Gaps=@(@($msg)+@($Model.Gaps))
        }
    }
    return $Model
}

function Add-V4PdfSection {
    param($D,$M,[string]$Subtitle)
    if(-not $M.PSObject.Properties['BankCorrelation'] -or $null -eq $M.BankCorrelation){return}
    $c=$M.BankCorrelation
    if($c.Status -eq 'Not run'){return}
    Add-ReviewPdfPage $D 'Was this computer used for the bank sessions? (v4)' $Subtitle
    if($c.Status -ne 'Collected'){Add-PdfCallout $D 'BANK CORRELATION DID NOT RUN' ([string]$c.Detail) '#A46A12' '#FFF4DE';return}
    $s=$c.Summary
    Add-PdfParagraph $D 'CONTEXT SOURCE: this section compares the bank-supplied log period, which may be broader than the selected incident window in the page heading. Each row keeps its own date. The combined incident chronology uses the exact selected start and exclusive end.' 9 '#8a5a00'
    Add-PdfParagraph $D ('This page compares '+$s.BankRows+' entries from the bank''s login log with this computer''s own records: when it was on, asleep or off, which network it was on, who was signed in, any remote-control activity, and every visit to the bank''s website in its browsers. Browser passwords were never read.') 9.5 '#536677'
    Add-PdfMetrics $D @(
        [pscustomobject]@{Value=$s.NotThisComputer;Label='Retained power/network discrepancies';Color='#007F83'},
        [pscustomobject]@{Value=$s.Consistent;Label='Bank/browser timing associations';Color='#326EB8'},
        [pscustomobject]@{Value=$s.NoBankActivity;Label='No bank visit retained nearby';Color='#A46A12'},
        [pscustomobject]@{Value=$s.Undetermined;Label='Undetermined (logs too short)';Color='#536677'}
    )
    Add-PdfParagraph $D ('Browser history: '+$s.BrowserVisits+' page visits in the window, '+$s.BankSiteVisits+' to the bank. Saved bank logins found: '+$s.SavedBankLogins+'. Authenticator/token apps found: '+$s.AuthenticatorApps+'. History reader verified: '+$s.SqliteVerified+'.') 9 '#536677'
    Add-PdfHeading $D 'Suspicious or unusual bank sessions'
    $shown=0
    foreach($r in @($c.Flagged)){
        if($r.BankFunction -notmatch 'Password Login|Token Login|Login Fail|Success Attempt'){continue}
        if($shown -ge 30){break};$shown++
        $color=if($r.Verdict -like 'NOT THIS COMPUTER*'){'#007F83'}elseif($r.Verdict -eq 'CONSISTENT WITH THIS COMPUTER'){'#B94D4D'}else{'#A46A12'}
        Add-PdfParagraph $D ($r.BankTimeLocal+'  '+$r.BankIP+'  '+$r.BankFunction+'  ->  '+$r.Verdict) 9.5 $color $true
        $why=[string]$r.Reason;if($why.Length -gt 380){$why=$why.Substring(0,380)+'...'}
        Add-PdfParagraph $D ($why+' | Computer: '+$r.ComputerPower+'; '+$r.ComputerNetwork) 8.5
    }
    if(-not $shown){Add-PdfParagraph $D 'No rows in the bank log are labelled ATTACKER, SUSPECT or REVIEW.' 9.5}
    Add-PdfHeading $D 'Internet address this computer was using (external IP evidence)'
    if(-not @($c.ExternalIp).Count){Add-PdfParagraph $D 'No record on this computer captured its public IP address in the window (Delivery Optimization log, browser history and a sweep of log files for every IP in the bank log were checked). Location then relies on network names mapped in case\known-locations.csv or learned from matching sessions.' 9}
    else{
        Add-PdfParagraph $D ([string]@($c.ExternalIp).Count+' records. Public IPs seen: '+$s.ExternalIpsSeen+'. Full list: bank-correlation-v4\external-ip\external-ip-evidence.csv.') 9 '#536677'
        foreach($g in @($c.ExternalIp | Group-Object ExternalIP | Sort-Object Count -Descending | Select-Object -First 10)){
            $f=$g.Group[0];$first=($g.Group | Sort-Object TimeLocal | Select-Object -First 1).TimeLocal;$last=($g.Group | Sort-Object TimeLocal | Select-Object -Last 1).TimeLocal
            $lbl=if($f.KnownLocation){$f.KnownLocation}elseif($f.BankLabel){$f.BankLabel}else{'unlabelled'}
            $col=if($f.BankLabel -match '^(ATTACKER|SUSPECT)'){'#B94D4D'}else{'#123047'}
            Add-PdfParagraph $D ($g.Name+'  ('+$lbl+')  '+$g.Count+' records, '+$first+' to '+$last+'. Sources: '+((@($g.Group | Select-Object -ExpandProperty Source -Unique | Select-Object -First 3)) -join '; ')) 9 $col
        }
    }
    Add-PdfHeading $D 'Daily online activity on days with suspicious bank sessions'
    $days=@($c.Days | Where-Object {$_.Flagged -gt 0})
    if(-not $days.Count){Add-PdfParagraph $D 'No flagged days in the bank log window.' 9}
    foreach($dd in $days){
        $span=if($dd.FirstActivity){'first '+$dd.FirstActivity+', last '+$dd.LastActivity+'  |  awake '+$dd.AwakeMinutes+' min, online '+$dd.OnlineMinutes+' min'}else{'NO RECORDS on this computer that day (off, or logs not retained - see coverage)'}
        Add-PdfParagraph $D ($dd.Date+'  |  '+$span) 10 '#123047' $true
        $op=[string]$dd.OnlinePeriods;if($op.Length -gt 500){$op=$op.Substring(0,500)+'...'}
        Add-PdfParagraph $D ('Online: '+$(if($op){$op}else{'none recorded'})) 8.5
        Add-PdfParagraph $D ('External IPs recorded on this computer: '+$(if($dd.ExternalIPsRecorded){$dd.ExternalIPsRecorded}else{'none'})+'  |  Bank sessions that day: '+$dd.BankSessionIPs+'  |  Not this computer: '+$dd.NotThisComputer+', consistent: '+$dd.ConsistentWithComputer) 8.5 '#536677'
    }
    Add-PdfParagraph $D 'Every day in the window: bank-correlation-v4\daily-online-activity.csv. Every online/awake period: online-intervals.csv.' 8.5 '#536677'
    Add-PdfParagraph $D 'How to read this: labels describe retained power, network and browser records, not a proven device or operator. Legacy "NOT THIS COMPUTER" labels should be read as comparisons requiring review. Missing browser/network records, a shared IP or network mismatch do not rule out use. Clock and source retention limits apply (see coverage). Full detail: bank-correlation-v4\bank-session-correlation.csv and computer-timeline.csv.' 8.5 '#536677'
}
