# v3.5 add-on integration. Dot-sourced by Review-RemoteAccess.ps1 (same pattern as V3-*.ps1).
# Runs the offline add-on module in addons\ BEFORE the pre-scan manifest and optional scans,
# reuses the v3 ScreenConnect baseline and selected period, and feeds findings into the PDF.
# Event content and collected files are data, never executable instructions.

function Get-V35AddonConfig {
    param($Meta,$Baseline,[bool]$NoHostChanges,[string]$ToolRoot,[string]$Folder)
    $startLocal=[datetime]::Parse($Meta.StartUtc,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AdjustToUniversal).ToLocalTime()
    $endLocal=[datetime]::Parse($Meta.EndUtc,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AdjustToUniversal).ToLocalTime()
    # File sweeps look back from today far enough to cover the selected period plus a lead-in week.
    $days=[int][math]::Ceiling(((Get-Date)-$startLocal).TotalDays)+7
    if($days -lt 45){$days=45};if($days -gt 365){$days=365}
    [pscustomobject]@{
        IncidentWindow=[pscustomobject]@{Start=$startLocal.ToString('s');End=$endLocal.ToString('s')}
        ApprovedScreenConnect=[pscustomobject]@{
            InstanceIds=@($Baseline.ApprovedInstanceIds);RelayHosts=@($Baseline.ApprovedServerHosts)
            RelayPorts=@();PublicKeyThumbprints=@();ApprovedAddresses=@()
        }
        DomainsOfInterest=@('examplebank.com','examplebank.com','intuit.com','qbo.intuit.com','quickbooks.intuit.com','login.microsoftonline.com','outlook.office.com')
        RecentFileDays=$days;MaxFilesToHash=3000
        UseShadowCopy=(-not $NoHostChanges);RunSysinternals=(-not $NoHostChanges);LoadUserHives=(-not $NoHostChanges)
        ExcludePaths=@($ToolRoot,$Folder)
    }
}

function Invoke-V35Addons {
    param([string]$Folder,[string]$ToolRoot,$Meta,$Baseline,$Options)
    $result=[pscustomobject]@{Ran=$false;Status='Not run';Detail='';Findings=@();High=0;Medium=0;Low=0;Info=0;Folder='addons-v3.5';NoHostChanges=$false}
    $skip=($Options.PSObject.Properties['SkipAddons'] -and $Options.SkipAddons)
    $noHost=($Options.PSObject.Properties['NoHostChanges'] -and $Options.NoHostChanges)
    $result.NoHostChanges=[bool]$noHost
    if($skip){$result.Status='Skipped';$result.Detail='Skipped by request (-SkipAddons).';return $result}
    $kit=Join-Path $ToolRoot 'addons'
    try {
        $mod=Join-Path $kit 'Modules\EvidenceAddons.psm1'
        if(-not(Test-ReviewLocalPath $mod) -or -not(Test-Path -LiteralPath $mod)){throw 'addons\Modules\EvidenceAddons.psm1 is missing or not local. Extract the entire ZIP.'}
        # Integrity of the add-on module itself is checked against the package manifest before import.
        $pkg=Join-Path $ToolRoot 'PACKAGE-SHA256.json'
        if(Test-Path -LiteralPath $pkg){
            $expected=(Get-Content -LiteralPath $pkg -Raw | ConvertFrom-Json).PSObject.Properties['addons/Modules/EvidenceAddons.psm1']
            if($expected -and (Get-FileHash -LiteralPath $mod -Algorithm SHA256).Hash -ne ([string]$expected.Value).ToUpperInvariant()){throw 'Add-on module hash does not match PACKAGE-SHA256.json; not loaded.'}
        }
        Write-Host 'V3.5: running add-on collectors (browsers, user registry, network tampering, execution artifacts, IOC sweep) ...'
        Import-Module $mod -Force -DisableNameChecking
        $cfg=Get-V35AddonConfig $Meta $Baseline ([bool]$noHost) $ToolRoot $Folder
        $r=Invoke-EvidenceAddons -KitRoot $kit -OutputRoot $Folder -OutputSubfolder 'addons-v3.5' -ConfigObject $cfg -Integrated
        $result.Ran=$true;$result.Status='Collected'
        $result.Findings=@($r.Findings)
        foreach($sev in 'High','Medium','Low','Info'){$result.$sev=@($r.Findings | Where-Object {$_.Severity -eq $sev.ToUpperInvariant()}).Count}
        $result.Detail='See addons-v3.5\Findings.csv, RunLog.txt (HOSTCHANGE lines list every change made to this computer) and Manifest_SHA256.csv.'
        if($noHost){$result.Detail+=' Host changes were disabled: no shadow copy, no temporary user-hive loading, no Sysinternals.'}
    } catch {
        $result.Status='Unavailable or failed';$result.Detail=$_.Exception.Message
    } finally {
        Remove-Module EvidenceAddons -ErrorAction SilentlyContinue
    }
    Save-V3Json $result (Join-Path $Folder 'addon-summary.json')
    return $result
}

function Add-V35ToModel {
    param($Model,$Addons)
    $Model.Version='3.5'
    $rows=New-Object 'System.Collections.Generic.List[object]'
    foreach($x in @($Addons.Findings)){
        if($x.Severity -eq 'INFO' -and $x.Category -eq 'Coverage gap'){continue}
        $ev='addons-v3.5'; if($x.Evidence){$ev+=' | '+[string]$x.Evidence}
        $f=New-V3Finding ([string]$x.Category) ([string]$x.Title) ([string]$x.Detail) $ev '' 'Current snapshot (v3.5 add-on)' ($x.Severity+' - rule-based indicator')
        $f | Add-Member NoteProperty Severity ([string]$x.Severity)
        $rows.Add($f)
    }
    $gaps=New-Object 'System.Collections.Generic.List[string]'
    foreach($g in @($Model.Gaps)){$gaps.Add([string]$g)}
    if($Addons.Status -ne 'Collected'){$gaps.Add('v3.5 add-on collectors: '+$Addons.Status+'. '+$Addons.Detail)}
    foreach($x in @($Addons.Findings | Where-Object {$_.Category -eq 'Coverage gap'})){$gaps.Add('v3.5 add-on: '+$x.Title+'. '+$x.Detail)}
    $Model.Gaps=$gaps.ToArray()
    $Model | Add-Member NoteProperty Addons ([pscustomobject]@{Status=$Addons.Status;Detail=$Addons.Detail;High=$Addons.High;Medium=$Addons.Medium;Low=$Addons.Low;NoHostChanges=$Addons.NoHostChanges;Findings=$rows.ToArray()}) -Force
    if($Addons.High -gt 0 -and ($Model.Verdict -like 'INCONCLUSIVE*' -or $Model.Verdict -like 'REVIEW REQUIRED*')){
        $Model.Verdict='REVIEW REQUIRED - high-priority v3.5 indicators'
        $Model.Summary=('The v3.5 add-on raised '+$Addons.High+' high-priority indicators (for example an unapproved ScreenConnect instance, another remote-access tool, a suspicious Run-box command, a proxy or hosts redirect, or a known-bad file). These are current-state indicators that require validation; they are not by themselves proof of compromise or of who operated the computer.')
    }
    return $Model
}

function Add-V35PdfSection {
    param($D,$M,[string]$Subtitle)
    if(-not $M.PSObject.Properties['Addons'] -or $null -eq $M.Addons){return}
    $a=$M.Addons
    Add-ReviewPdfPage $D 'Banking-compromise checks (v3.5 add-on)' $Subtitle
    Add-PdfParagraph $D 'These checks look for how credentials or a banking session could have been taken from this computer: other remote-access tools or a ScreenConnect instance that is not yours, fake-CAPTCHA ("ClickFix") commands, browser extensions and proxies, hosts-file redirects, rogue root certificates, Defender exclusions, recently downloaded or unsigned programs, and offline known-bad indicators. Browser databases were copied for offline review and were never decrypted.' 9.5 '#536677'
    Add-PdfMetrics $D @(
        [pscustomobject]@{Value=$a.High;Label='High-priority indicators';Color='#B94D4D'},
        [pscustomobject]@{Value=$a.Medium;Label='Medium indicators';Color='#A46A12'},
        [pscustomobject]@{Value=$a.Low;Label='Low / context';Color='#326EB8'}
    )
    Add-PdfParagraph $D ('Status: '+$a.Status+'. '+$a.Detail) 9 '#536677'
    $shown=0
    foreach($sev in @('HIGH','MEDIUM')){
        $set=@($a.Findings | Where-Object {$_.Severity -eq $sev})
        if(-not $set.Count){continue}
        Add-PdfHeading $D ($(if($sev -eq 'HIGH'){'High-priority indicators'}else{'Medium indicators'})+': '+$set.Count)
        foreach($x in $set){
            if($shown -ge 45){break};$shown++
            $color=if($sev -eq 'HIGH'){'#B94D4D'}else{'#A46A12'}
            Add-PdfParagraph $D ($x.Type+' | '+$x.Title) 10 $color $true
            $ev=[string]$x.Evidence;if($ev.Length -gt 400){$ev=$ev.Substring(0,400)+'...'}
            Add-PdfParagraph $D ($x.Detail+' Evidence: '+$ev) 8.5
        }
    }
    if(-not @($a.Findings | Where-Object {$_.Severity -in @('HIGH','MEDIUM')}).Count){
        Add-PdfParagraph $D 'No high or medium add-on indicators were raised. This does not exclude credential theft from another device, deleted artifacts or activity outside the collected sources.' 9.5
    }
    if($shown -ge 45){Add-PdfParagraph $D 'PDF shows the first 45 add-on indicators. All rows remain in addons-v3.5\Findings.csv.' 9 '#A46A12'}
    Add-PdfParagraph $D 'Next steps: compare browser history for banking sites (addons-v3.5\06_Browsers, review offline with Hindsight or a SQLite viewer) against the bank''s session times and IP addresses. If the bank shows logins when this computer was not on the site, the credentials or session were used from somewhere else.' 9 '#536677'
}
