function Merge-V3Model {
    param($Historical,[object[]]$Api,$Vendor,$Extra,$Inventory,$Hashes,[object[]]$Network,$Meta)
    $detections=New-Object 'System.Collections.Generic.List[object]';$actions=New-Object 'System.Collections.Generic.List[object]'
    foreach($x in $Historical.Detections){$detections.Add($x)};foreach($x in $Historical.Actions){$actions.Add($x)}
    $ids=@{};foreach($x in $detections){if($x.DetectionId){$ids[$x.DetectionId.Trim('{}').ToLowerInvariant()]=$true}}
    foreach($x in $Api){
        if($x.Kind -eq 'Earlier detection updated in window'){$actions.Add($x);continue}
        if($x.DetectionId -and $ids.ContainsKey($x.DetectionId.Trim('{}').ToLowerInvariant())){continue}
        $detections.Add($x)
    }
    $undated=@();foreach($x in $Vendor.Detections){if($x.Scope -eq 'Selected period'){$detections.Add($x)}else{$undated+=,$x}}
    $current=@(Get-V3CurrentIndicators $Extra $Inventory)
    $active=@();$catalog=Join-Path $Extra.Folder 'defender-threat-catalog.json'
    if(Test-Path -LiteralPath $catalog){$active=@(Read-V3JsonArray $catalog | Where-Object {$_.PSObject.Properties['IsActive'] -and $_.IsActive -eq $true})}
    $noNetwork=($Network.Count -eq 0)
    $gaps=New-Object 'System.Collections.Generic.List[string]'
    if($Meta.PSObject.Properties['AdditionalAvDiscoveryNotes']){foreach($note in @($Meta.AdditionalAvDiscoveryNotes)){$gaps.Add([string]$note)}}
    if($noNetwork){$gaps.Add('No dedicated historical network rows were collected from WFP/Sysmon/firewall sources. Client transport logs can still contain limited clues.')}
    foreach($c in $Historical.Coverage){if($c.Limited -or $c.ParseErrors -gt 0 -or $c.Enabled -eq 'False' -or $c.Status -like '*failed*'){$gaps.Add($c.Source+': '+$c.Status+'; enabled '+$c.Enabled+'; limit '+$c.Limited+'.')}}
    foreach($c in $Extra.Coverage){if($c.Status -match 'failed|Not run'){$gaps.Add($c.Source+': '+$c.Detail)}}
    if($undated.Count){$gaps.Add([string]$undated.Count+' vendor detection records have unresolved times and are not counted as selected-window detections.')}
    if(@($Vendor.Coverage | Where-Object {$_.Status -match 'schema|failed|Partial|Skipped'}).Count){$gaps.Add('Some third-party AV reports were unavailable, limited or schema-unresolved. No all-vendor clean verdict can be inferred.')}
    if($Hashes.Limited){$gaps.Add('Current artifact hashing reached its candidate cap. Not all current files were hashed.')}
    $verdict='INCONCLUSIVE - no confirmed compromise established'
    $summary='No confirmed compromise is established by the automated evidence collected. Missing logs, deleted artifacts and authorized access can limit interpretation; absence of detections is not a clean bill of health.'
    if($detections.Count -gt 0){$verdict='MALWARE / UNWANTED-SOFTWARE DETECTIONS RECORDED';$summary='Antimalware evidence was recorded during the selected period. Review the named threats, resources, action results and current health. A detection alone does not establish execution, operator identity, successful remediation or that the system is compromised now.'}
    elseif($active.Count -gt 0){$verdict='CURRENT DEFENDER ACTIVE THREAT REPORTED';$summary='The retained Defender catalog reports an active threat at collection time. This is current-state evidence, not proof of its status during the selected dates. Review protection health and follow the incident-response process.'}
    elseif($actions.Count -gt 0){$verdict='ANTIMALWARE ACTIONS RECORDED - review outcome';$summary='Threat-related actions or earlier detections updated during the selected period are recorded. The first detection may predate the window. Review original action/error fields and current health; no remediation success or execution is assumed.'}
    elseif($Historical.Access.Count -gt 0){$verdict='REMOTE ACCESS RECORDED - authorization unresolved';$summary='RemoteInteractive or host-role access evidence is present. Validate the actor and approved support purpose. Access is not automatically unauthorized or proof of malware.'}
    elseif(@($Historical.Findings | Where-Object {$_.Type -eq 'Access'}).Count -gt 0){$verdict='UNAPPROVED REMOTE-AGENT ENDPOINT OBSERVED';$summary='A ScreenConnect endpoint outside the exact approved baseline was observed. Preserve and investigate it; a relay record alone does not identify a human operator or establish desktop control.'}
    elseif($Historical.Findings.Count -gt 0 -or $current.Count -gt 0){$verdict='REVIEW REQUIRED - indicators are not a compromise verdict';$summary='Selected evidence or current configuration requires review. Rule-based indicators and administrative changes may be legitimate. Use the original references before deciding that compromise occurred.'}
    [pscustomobject]@{Version='3.0';Meta=$Meta;Verdict=$verdict;Summary=$summary;HistoricalDetections=$detections.ToArray();HistoricalActions=$actions.ToArray();Access=$Historical.Access;KnownScreenConnect=$Historical.KnownScreenConnect;HistoricalFindings=$Historical.Findings;CurrentFindings=$current;CurrentActiveThreats=$active;UndatedVendorDetections=$undated;Gaps=$gaps.ToArray();Coverage=$Historical.Coverage;AdditionalCoverage=$Extra.Coverage;VendorCoverage=$Vendor.Coverage;Hashing=$Hashes;NetworkRows=$Network.Count;Scans=[pscustomobject]@{Runs=@();Matches=@();Requested=$false};PreScanFiles=0}
}
function Write-V3ExecutivePdf {
    param($Model,[string]$Path,[string]$ToolRoot)
    $m=$Model;$meta=$m.Meta;$subtitle=$meta.Computer+' | '+$meta.StartLocal+' to '+$meta.EndLocal+' (end excluded)'
    $d=New-ReviewPdf $Path $subtitle (Join-Path $ToolRoot 'pdf-font-widths.json')
    Add-ReviewPdfPage $d 'Incident trace report' ($meta.Computer+' | Selected period shown below | traceCORE 7.2')
    $accent=if($m.HistoricalDetections.Count -gt 0){'#B94D4D'}else{'#A46A12'}
    Add-PdfCallout $d $m.Verdict $m.Summary $accent '#FFF3DF'
    Add-PdfParagraph $d ('Period: '+$meta.StartLocal+' through '+$meta.EndLocal+' (end excluded). Local time zone: '+$meta.TimeZone+'.') 9 '#536677'
    if($meta.PSObject.Properties['CaseNumber'] -and ($meta.CaseNumber -or $meta.Examiner)){Add-PdfParagraph $d ('Case / reference: '+$meta.CaseNumber+'   |   Collected by: '+$meta.Examiner+'   |   Collected: '+$meta.CollectedLocal) 9 '#123047' $true}
    Add-PdfMetrics $d @(
        [pscustomobject]@{Value=$m.HistoricalDetections.Count;Label='Historical AV detection records';Color='#B94D4D'},
        [pscustomobject]@{Value=$m.Access.Count;Label='Access records to validate';Color='#326EB8'},
        [pscustomobject]@{Value=$m.HistoricalFindings.Count;Label='Historical review indicators';Color='#A46A12'},
        [pscustomobject]@{Value=$m.Scans.Matches.Count;Label='Current scan match records';Color='#007F83'})
    Add-PdfParagraph $d 'Counts are evidence records and may overlap; they are not unique incidents, files, sessions or people.' 8.5 '#536677'
    Add-PdfHeading $d 'What leadership should know'
    if($m.HistoricalDetections.Count){Add-PdfParagraph $d ('1. Antimalware recorded '+$m.HistoricalDetections.Count+' selected-window detection records. Counts may include multiple records for the same episode; see source/detection IDs and action results. No automatic current-compromise claim is made.')}
    else{Add-PdfParagraph $d '1. No selected-window antimalware detection records were identified in the collected, supported sources. This is not proof the computer was malware-free; other products, missing retention and unsupported schemas remain possible.'}
    if($m.Access.Count){Add-PdfParagraph $d ('2. '+$m.Access.Count+' non-whitelisted access records require authorization checks. Remote access can be legitimate; the report does not equate access with compromise.')}
    else{Add-PdfParagraph $d '2. No non-whitelisted RDP/host-role join records were established by the supported evidence rules. Existing approved-agent communication is reported separately, not treated as suspicious.'}
    $connected=@($m.KnownScreenConnect | Where-Object {$_.Connected}).Count
    if($connected){Add-PdfParagraph $d ('Known instance: approved ScreenConnect transport connected ('+$connected+' supporting records). Normal approved-instance communication is informational and excluded from suspicious-access findings.') 10 '#007F83' $true}
    elseif($m.KnownScreenConnect.Count){Add-PdfParagraph $d 'Known instance: approved ScreenConnect endpoint appears in the evidence, but these records do not independently establish a successful transport connection or technician session.' 10 '#007F83' $true}
    else{Add-PdfParagraph $d 'Known instance: no explicit approved ScreenConnect communications were established in the collected historical records. Current configuration alone is not assumed to prove historical communication.' 9.5 '#536677'}
    if($m.CurrentActiveThreats.Count){Add-PdfCallout $d 'CURRENT DEFENDER SNAPSHOT: ACTIVE THREAT REPORTED' ('The pre-scan retained catalog reports '+$m.CurrentActiveThreats.Count+' active threat entries. This is collection-time state, not a historical state reconstruction. Escalate to the endpoint security owner.') '#B94D4D' '#FFF0EE'}
    if($m.Scans.Requested){Add-PdfParagraph $d 'New scans were performed after the evidence snapshot. Their results describe the computer at scan time and are not backdated to the selected period.' 9 '#536677'}
    if($m.Scans.Matches.Count){Add-PdfParagraph $d ('Current scans: '+$m.Scans.Matches.Count+' match records require review. See named findings, scanner limitations and raw output on the current-checks pages.') 9.5 '#A46A12' $true}
    if($m.PSObject.Properties['Addons'] -and $m.Addons){
        if($m.Addons.High -gt 0){Add-PdfParagraph $d ('3. The v3.5 banking-compromise checks raised '+$m.Addons.High+' high-priority and '+$m.Addons.Medium+' medium indicators. See the Banking-compromise checks page.') 10 '#B94D4D' $true}
        elseif($m.Addons.Status -eq 'Collected'){Add-PdfParagraph $d ('3. The v3.5 banking-compromise checks raised no high-priority indicators ('+$m.Addons.Medium+' medium). This does not exclude credential theft from another device.')}
        else{Add-PdfParagraph $d ('3. The v3.5 banking-compromise checks did not run: '+$m.Addons.Status+'.') 10 '#A46A12'}
    }
    if($m.PSObject.Properties['BankCorrelation'] -and $m.BankCorrelation -and $m.BankCorrelation.Status -eq 'Collected'){
        $bs=$m.BankCorrelation.Summary
        Add-PdfParagraph $d ('4. Bank login log comparison: this computer could NOT have made '+$bs.NotThisComputer+' of '+$bs.BankRows+' bank log entries (asleep/off, offline or on another network); '+$bs.Consistent+' entries are consistent with it. See the "Was this computer used" page.') 10 '#007F83' $true
    }
    Add-PdfHeading $d 'Immediate next steps'
    Add-PdfParagraph $d 'Preserve the entire evidence folder and manifests. Validate named detections, action failures and unapproved-agent findings with IT/security. If ongoing unauthorized activity is independently indicated, follow your incident-response containment process. Do not remediate solely because a keyword or triage rule matched.' 9.5
    # v4.5: plain-English RSA / bank sign-in answers come right after the cover page.
    # v5 master report: what was checked + enhanced findings, then the v4.5/v4.6 plain-English answers, then the combined timeline.
    Add-V5ExecutivePdfSection $d $m $subtitle
    Add-V45ExecutivePdfSection $d $m $subtitle
    Add-V46ExecutivePdfSection $d $m $subtitle
    Add-V52MbPdfSection $d $m $subtitle
    $pp={param($pc,$n) if(Get-Command Set-CaseStepPercent -ErrorAction SilentlyContinue){try{Set-CaseStepPercent 'Master PDF report' $pc $n}catch{}};if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Report' ('Master PDF: '+$n+' ('+$pc+'%)')}}
    & $pp 20 'Security software section'
    Add-V72SecPdfSection $d $m $subtitle
    & $pp 30 'Deleted files section'
    Add-V72DelPdfSection $d $m $subtitle
    & $pp 40 'Combined timeline (up to 600 rows)'
    Add-V5TimelinePdfSection $d $m $subtitle
    & $pp 75 'Technical sections and appendix'

    Add-ReviewPdfPage $d 'Malware detections and actions' $subtitle
    Add-PdfParagraph $d 'Historical records are separated from current scan findings. Defender event and retained-API records are deduplicated only when a matching Detection ID is available. A retained threat status today does not prove its status during the selected dates.' 9.5 '#536677'
    if(-not $m.HistoricalDetections.Count){Add-PdfCallout $d 'NO SUPPORTED HISTORICAL DETECTIONS COLLECTED' 'Do not interpret this as a clean scan or absence of compromise. Review the coverage section, third-party product records and any unavailable history.'}
    $i=0;foreach($x in @($m.HistoricalDetections | Sort-Object TimeUtc)){
        if($i++ -ge 50){break};Add-PdfHeading $d $x.Threat
        Add-PdfParagraph $d ('Time: '+$x.Time+' | Source: '+$x.Source+' | Type: '+$x.Kind) 9 '#536677'
        Add-PdfParagraph $d ('Resource: '+$x.Resource+' | Severity: '+$x.Severity+' | Action: '+$x.Action+' | Status: '+$x.Status) 9.5
        Add-PdfParagraph $d ('Evidence: '+$x.Evidence+' | Threat ID: '+$x.ThreatId+' | Detection ID: '+$x.DetectionId) 8 '#536677'
    }
    if($m.HistoricalDetections.Count -gt 50){Add-PdfParagraph $d 'PDF displays the first 50 detection records. All normalized records remain in malware-detections.json/.csv.' 9 '#A46A12'}
    Add-PdfHeading $d ('Recorded antimalware actions / earlier detections updated: '+$m.HistoricalActions.Count)
    foreach($x in @($m.HistoricalActions | Select-Object -First 20)){
        Add-PdfParagraph $d ($x.Time+' | '+$x.Threat+' | '+$x.Kind+' | '+$x.Action+' | '+$x.Status+' | '+$x.Evidence) 9
    }
    if($m.UndatedVendorDetections.Count){Add-PdfParagraph $d ([string]$m.UndatedVendorDetections.Count+' vendor detection fields have unresolved timestamps. They are preserved in undated-vendor-detections.json, not counted as historical detections. Review the raw vendor reports.') 9 '#A46A12'}
    Add-PdfParagraph $d 'Action events are not automatically mapped to a detection by threat name alone. Verify matching Detection ID/resource and the original error/action fields. No remediation success is invented.' 9 '#536677'

    Add-ReviewPdfPage $d 'Access and compromise indicators' $subtitle
    if(-not $m.Access.Count){Add-PdfParagraph $d 'No supported non-whitelisted RemoteInteractive or host-role access record was established. This does not rule out other remote methods or unrecorded activity.'}
    foreach($x in @($m.Access | Select-Object -First 25)){
        Add-PdfHeading $d $x.Title;Add-PdfParagraph $d ($x.Time+' | '+$x.Detail) 9.5;Add-PdfParagraph $d $x.Evidence 8 '#536677'
    }
    Add-PdfHeading $d 'Evidence requiring investigation'
    if(-not $m.HistoricalFindings.Count){Add-PdfParagraph $d 'No selected-window records matched the targeted compromise-review rules. These are a bounded triage rule set, not an exhaustive attack detector.'}
    foreach($x in @($m.HistoricalFindings | Select-Object -First 40)){
        Add-PdfParagraph $d ($x.Title+' | '+$x.Time) 10 '#123047' $true
        Add-PdfParagraph $d ($x.Detail+' Evidence: '+$x.Evidence+' | '+$x.Confidence) 9
    }
    if($m.HistoricalFindings.Count -gt 40){Add-PdfParagraph $d 'More findings are available in compromise-findings.json/.csv; PDF shows the first 40.' 9 '#A46A12'}
    Add-PdfParagraph $d 'Approved ScreenConnect is not treated as suspicious solely because it communicated, launched a normal process or recorded an ordinary support action. An approved hostname does not suppress independent malware, log-clearing or other security evidence.' 9 '#536677'

    Add-ReviewPdfPage $d 'Current checks and optional scans' ('Collected '+$meta.CollectedLocal+' | Not historical reconstruction')
    Add-PdfHeading $d 'Current scan results'
    if(-not $m.Scans.Requested){Add-PdfParagraph $d 'No new file scan was requested. Evidence gathering and retained malware history were still collected. Optional scans are available in the GUI.'}
    foreach($r in $m.Scans.Runs){
        Add-PdfParagraph $d ($r.Scanner+': '+$r.Status) 11 '#007F83' $true
        Add-PdfParagraph $d ('Target: '+$r.Target+' | UTC: '+$r.StartedUtc+' to '+$r.EndedUtc+' | Exit: '+$r.ExitCode) 9
        Add-PdfParagraph $d ($r.Detail+' Output: '+$r.Stdout+'; '+$r.Stderr) 9 '#536677'
    }
    foreach($x in @($m.Scans.Matches | Select-Object -First 30)){
        Add-PdfParagraph $d ($x.Scanner+' | '+$x.Name+' | '+$x.Resource) 9.5 '#A46A12' $true
        Add-PdfParagraph $d ($x.Meaning+' '+$x.Evidence) 9 '#536677'
    }
    if($m.CurrentActiveThreats.Count){
        Add-PdfHeading $d 'Current active threat entries reported by Defender'
        foreach($x in @($m.CurrentActiveThreats | Select-Object -First 20)){
            $executed=if($x.PSObject.Properties['DidThreatExecute']){[string]$x.DidThreatExecute}else{'Unknown'}
            Add-PdfParagraph $d ([string]$x.ThreatName+' | Threat ID '+$x.ThreatID+' | Engine reports DidThreatExecute: '+$executed+'. Pre-scan snapshot; verify original retained record.') 9.5 '#B94D4D'
        }
    }
    Add-PdfHeading $d 'Current configuration / persistence indicators'
    if(-not $m.CurrentFindings.Count){Add-PdfParagraph $d 'No targeted current-state indicators were raised by the available probes. Current state cannot exclude earlier, removed or unrecorded artifacts.'}
    foreach($x in @($m.CurrentFindings | Select-Object -First 25)){Add-PdfParagraph $d ($x.Title+': '+$x.Detail+' | '+$x.Evidence) 9}
    Add-PdfParagraph $d ('Artifact hashes: '+@($m.Hashing.Rows | Where-Object {$_.Status -eq 'Hashed'}).Count+' current files hashed; candidate cap '+$m.Hashing.Limit+'. Hashes are not malware verdicts. No online reputation lookup or certificate trust validation was performed.') 9 '#536677'

    Add-V5TechPdfSection $d $m $subtitle
    Add-V45TechPdfSection $d $m $subtitle
    Add-V4PdfSection $d $m $subtitle
    Add-V35PdfSection $d $m $subtitle
    Add-ReviewPdfPage $d 'Visibility, scope and technical trail' $subtitle
    Add-PdfHeading $d 'Collection coverage'
    foreach($group in @($m.Coverage | Group-Object Status)){Add-PdfBar $d $group.Name $group.Count ([math]::Max(1,$m.Coverage.Count)) '#326EB8'}
    Add-PdfParagraph $d ('Dedicated historical network rows: '+$m.NetworkRows+'. These counts do not include every client transport message and are not unique connection or user counts.') 9 '#536677'
    foreach($gap in @($m.Gaps | Select-Object -First 25)){Add-PdfParagraph $d ('- '+$gap) 9 '#A46A12'}
    Add-PdfHeading $d 'Additional Windows probes'
    foreach($p in $m.AdditionalCoverage){Add-PdfParagraph $d ($p.Source+': '+$p.Status+'; '+$p.Count+' rows. '+$p.Detail) 8.5 '#536677' $false 0 5}
    Add-PdfHeading $d 'Original evidence and verification'
    if($meta.PSObject.Properties['Replay'] -and $meta.Replay){Add-PdfParagraph $d 'Sample replay of supplied artifacts: no new Windows probes, new scans or pre-scan manifest were created. Source timestamps remain those of the supplied run. This demonstrates the v3 PDF format, not a fresh collection.' 9}
    else{Add-PdfParagraph $d ('Pre-scan snapshot: '+$m.PreScanFiles+' files listed in PreScan-SHA256.csv before optional scans. Final SHA256.csv covers final files, including this PDF and scan outputs, and excludes itself. Hashes check file consistency, not source authenticity or chain of custody.') 9}
    Add-PdfParagraph $d 'Use assessment.json for the complete structured assessment; malware-detections.json/.csv, malware-actions.json, compromise-findings.json/.csv, access-evidence.json, known-screenconnect.json, current-scans/ and additional-evidence/ for supporting detail. Original events.json, selected evtx files, vendor copies and network exports are retained.' 9
    Add-PdfParagraph $d 'This is bounded endpoint triage, not an atomic disk/memory image, complete forensic investigation or guarantee of detecting every compromise. Windows auditing, product retention, privileges, scan limits and unsupported vendor schemas affect coverage. New scans cannot establish when a file first arrived or executed. Display-only PDF text replaces unsupported non-ASCII characters; original Unicode evidence stays in JSON/CSV.' 9 '#536677'
    Add-V5AppendixPdfSection $d $m $subtitle
    $bounds=@(Save-ReviewPdf $d);Save-V3Json $bounds (Join-Path (Split-Path -Path $Path -Parent) 'pdf-layout.json')
    return $d.PageNumber
}
function Write-V3ExecutiveHtml {
    param($M,[string]$Path)
    $encode={param($s)[Net.WebUtility]::HtmlEncode([string]$s)}
    $s='<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src ''none''; style-src ''unsafe-inline''"><title>Evidence review v3</title><style>body{font:16px/1.5 system-ui;margin:40px;color:#123047}h1{color:#007f83}.box{padding:20px;background:#fff4de;border-left:6px solid #a46a12}li{margin:12px 0}code{overflow-wrap:anywhere}</style></head><body><h1>Evidence review v3</h1><p>'+(& $encode $M.Meta.Computer)+' | '+(& $encode $M.Meta.StartLocal)+' to '+(& $encode $M.Meta.EndLocal)+'</p><div class="box"><b>'+(& $encode $M.Verdict)+'</b><p>'+(& $encode $M.Summary)+'</p></div><p>The primary report is <a href="Report.pdf">Report.pdf</a>. The original detailed collector view is <a href="Technical-Report.html">Technical-Report.html</a>.</p><ul>'
    foreach($item in @('Historical AV detection records: '+$M.HistoricalDetections.Count,'Access records to validate: '+$M.Access.Count,'Known approved ScreenConnect records (informational): '+$M.KnownScreenConnect.Count,'Current scan match records: '+$M.Scans.Matches.Count)){$s+='<li>'+(& $encode $item)+'</li>'}
    $s+='</ul><h2>Coverage gaps</h2><ul>';foreach($gap in $M.Gaps){$s+='<li>'+(& $encode $gap)+'</li>'};$s+='</ul><p>No automated clean-bill-of-health verdict is issued. Refer to the PDF and structured evidence for detail.</p></body></html>'
    Set-Content -LiteralPath $Path -Value $s -Encoding UTF8
}
function Invoke-V3Finalize {
    param([string]$Folder,[object[]]$Events,[object[]]$Coverage,$Inventory,[object[]]$Network,$Meta,$Baseline,$Options,[string]$ToolRoot)
    Write-Host 'V3: collecting retained detections and additional Windows evidence ...'
    # v3.5: each stage is isolated. A failure is recorded as a coverage gap in the report
    # instead of stopping the run, so the evidence collected so far always gets a PDF.
    $stepGaps=New-Object 'System.Collections.Generic.List[string]'
    Set-CaseProgress 'Event logs and core evidence' 'Done'
    $step={param([string]$Name,[scriptblock]$Work,$Fallback)
        Set-CaseProgress $Name 'Running'
        try {$r=& $Work;Set-CaseProgress $Name 'Done';$r}
        catch {
            $msg=$Name+' failed and was skipped: '+$_.Exception.Message
            $stepGaps.Add($msg);Write-Host ('WARNING: '+$msg)
            Set-CaseProgress $Name 'Failed' $_.Exception.Message
            $Fallback
        }
    }
    $start=[datetime]::Parse($Meta.StartUtc).ToUniversalTime();$end=[datetime]::Parse($Meta.EndUtc).ToUniversalTime()
    $extraFolder=Join-Path $Folder 'additional-evidence'
    $extra=& $step 'Additional Windows probes' {Get-V3CurrentEvidence $Folder} ([pscustomobject]@{Folder=$extraFolder;Coverage=@()})
    if(-not(Test-Path -LiteralPath $extraFolder)){[void](New-Item -Path $extraFolder -ItemType Directory -Force)}
    $vendor=& $step 'Third-party antivirus reports' {Get-V3VendorReports $Folder $start $end} ([pscustomobject]@{Detections=@();Coverage=@()})
    $historical=& $step 'Historical evidence model' {Get-V3HistoricalModel $Events $Baseline $Coverage} ([pscustomobject]@{Findings=@();Detections=@();Actions=@();Access=@();KnownScreenConnect=@();Coverage=$Coverage})
    $api=@(& $step 'Retained Defender detections' {Get-V3ApiDetections $extra.Folder $start $end} @())
    $hashes=& $step 'Current artifact hashing' {Get-V3ArtifactHashes $Inventory $Folder} ([pscustomobject]@{Rows=@();CandidateRows=0;Limited=$false;Limit=100})
    # v3.5: add-on collectors run here so their output is included in PreScan-SHA256.csv.
    if(-not $Options.SkipAddons){Set-CaseProgress 'Banking-compromise checks' 'Running'}
    $addons=Invoke-V35Addons $Folder $ToolRoot $Meta $Baseline $Options
    if(-not $Options.SkipAddons){Set-CaseProgress 'Banking-compromise checks' $(if($addons -and $addons.PSObject.Properties['Status'] -and [string]$addons.Status -notmatch 'fail'){'Done'}else{'Partial'}) $(if($addons -and $addons.PSObject.Properties['Status']){[string]$addons.Status}else{''})}
    $model=Merge-V3Model $historical $api $vendor $extra $Inventory $hashes $Network $Meta
    $model=Add-V35ToModel $model $addons
    # v4: compare this computer with the bank's login log (also before the pre-scan manifest).
    $corr=& $step 'Bank-session correlation' {Invoke-V4Correlation $Folder $ToolRoot $Options} ([pscustomobject]@{Status='Unavailable or failed';Detail='See stage-errors.json';Summary=$null;Flagged=@();Authenticators=@();SavedLogins=@();Folder=''})
    $model=Add-V4ToModel $model $corr
    if($corr.Status -ne 'Collected'){Set-CaseProgress 'Bank-session correlation' 'Skipped' ([string]$corr.Detail)}
    # v4.5: how the RSA SecurID app on this computer was used for each bank sign-in.
    $rsa=& $step 'RSA authenticator review' {Invoke-V45Rsa $Folder $ToolRoot $Options $corr} ([pscustomobject]@{Status='Unavailable or failed';Detail='See stage-errors.json';Summary=$null;Ratings=@();Questions=@();Bursts=@();Installs=@();Validation=$null;RsaRuns=@();KeyTimeline=@();BottomLine='';Folder=''})
    $model=Add-V45ToModel $model $rsa
    if($rsa.Status -ne 'Collected'){Set-CaseProgress 'RSA authenticator review' $(if($rsa.Status -eq 'Not run'){'Skipped'}else{'Failed'}) ([string]$rsa.Detail)}
    # v4.6: missing / cleared logs, anti-forensic tools and disabled or blocked security software (always runs).
    $tamper=& $step 'Tamper and missing-log review' {Invoke-V46Tamper $Folder $ToolRoot $Meta $rsa} ([pscustomobject]@{Status='Unavailable or failed';Detail='See stage-errors.json';Findings=@();Questions=@();Folder=''})
    $model=Add-V46ToModel $model $tamper
    if($tamper.Status -ne 'Collected'){Set-CaseProgress 'Tamper and missing-log review' 'Failed' ([string]$tamper.Detail)}
    # v5.2: Malwarebytes scans, detections, logs, settings (always runs; read-only).
    $mb=& $step 'Malwarebytes logs and scan history' {Invoke-V52Malwarebytes $Folder $Meta} ([pscustomobject]@{Status='Unavailable or failed';Detail='See stage-errors.json';Installed=$false;Version='';Licence=@();Scans=@();Threats=@();Rtp=@();LogLines=@();Events=@();Exclusions=@();Settings=@();Quarantine=@();BrowserGuard=@();Questions=@();Timeline=@();Folder=''})
    $model=Add-V52MbToModel $model $mb
    if($mb.Status -eq 'Not installed'){Set-CaseProgress 'Malwarebytes logs and scan history' 'Skipped' 'Malwarebytes is not installed on this computer.'}
    elseif($mb.Detail -like 'Partial*'){Set-CaseProgress 'Malwarebytes logs and scan history' 'Partial' ([string]$mb.Detail)}
    # 7.2: security software registered with Windows (antivirus, anti-spyware, firewall) and when it was switched on/off.
    $sec=& $step 'Security software (Windows Security Center)' {Invoke-V72Security $Folder $Meta} ([pscustomobject]@{Status='Unavailable or failed';Detail='See stage-errors.json';SecurityCenter=$false;Products=@();Checks=@();History=@();Timeline=@();Folder=''})
    $model=Add-V72SecToModel $model $sec
    if($sec.Detail -like 'Partial*'){Set-CaseProgress 'Security software (Windows Security Center)' 'Partial' ([string]$sec.Detail)}
    # 7.2: files deleted during the case period (change journal, file table, Recycle Bin), with the ones that give context
    # recovered from the Recycle Bin, shadow copies or free clusters; routine update activity summarized.
    if(-not ($Options -and $Options.PSObject.Properties['SkipDeleted'] -and $Options.SkipDeleted)){
        $del=& $step 'Deleted files (case period)' {Invoke-V72Deleted $Folder $Meta $Options} ([pscustomobject]@{Status='Unavailable or failed';Detail='See stage-errors.json';Files=@();Updates=@();Recovered=0;RecoveredBytes=0;Gaps=@();Timeline=@();Folder=''})
        $model=Add-V72DelToModel $model $del
        if($del.Detail -like 'Partial*'){Set-CaseProgress 'Deleted files (case period)' 'Partial' ([string]$del.Detail)}
        # 7.2: recovered files go straight into their own evidence ZIP (the report only needs the lists).
        if(Get-Command Invoke-TcPackDuringRun -ErrorAction SilentlyContinue){try{[void](Invoke-TcPackDuringRun $Folder $Options 'recovered-files' @('deleted-files-v7.2\recovered'))}catch{}}
    }else{Set-CaseProgress 'Deleted files (case period)' 'Skipped' 'Turned off for this case.'}
    # v5: Windows Forensic Tools Bundle modules + statements -> enhanced findings and the combined timeline.
    $forensic=$null
    try { $forensic=Invoke-V5Forensic $Folder $ToolRoot $Meta $Options $model }
    catch { $stepGaps.Add('Enhanced forensic modules failed: '+$_.Exception.Message);Write-Host ('WARNING: v5 modules failed: '+$_.Exception.Message);$forensic=[pscustomobject]@{Status='Unavailable or failed';Detail=$_.Exception.Message;Modules=@();Findings=@();Timeline=@();Comms=@();CommsReports=@();Recovered=@();Remnants=@();Statements=@();Focus=@();UsnCoverage='';Folder='forensic-v5';Bundle=''} }
    $model=Add-V5ToModel $model $forensic
    # 7.2: raw copies (file table, page file, SRUM, hive, change journal) and the bulky toolkit output are packed as soon as
    # the toolkit has read them; the findings CSVs stay for the report and are packed with the rest at the end.
    if(Get-Command Invoke-TcPackDuringRun -ErrorAction SilentlyContinue){try{[void](Invoke-TcPackDuringRun $Folder $Options 'raw-copies' @('forensic-v5\raw-ntfs','forensic-v5\mft','forensic-v5\pagefile-bulk_extractor','forensic-v5\pagefile-run') 'Compress raw copies')}catch{}}
    # 7.2.1: the findings files and the pre-scan fingerprints are written before the PDF; they are part of the report step
    # now, so the screen shows what is happening instead of a finished step followed by a waiting one.
    if(-not ($Options.RunDefender -or $Options.RunYara)){Set-CaseProgress 'Master PDF report' 'Running'}
    if(Get-Command Set-CaseStepPercent -ErrorAction SilentlyContinue){try{Set-CaseStepPercent 'Master PDF report' 1 'Saving the findings files'}catch{}}
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Report' 'Saving the findings files'}
    try { [void](Save-V5Timeline $model $Folder) } catch { Write-Host ('WARNING: timeline CSV failed: '+$_.Exception.Message) }
    foreach($n in 'Prefetch','UserAssist'){if($model.RsaReview -and $model.RsaReview.PSObject.Properties[$n]){$model.RsaReview.PSObject.Properties.Remove($n)}}
    if($model.PSObject.Properties['BankCorrelation'] -and $model.BankCorrelation -and $model.BankCorrelation.PSObject.Properties['Raw']){$model.BankCorrelation.PSObject.Properties.Remove('Raw')}
    if($stepGaps.Count){$model.Gaps=@(@($stepGaps.ToArray())+@($model.Gaps));Save-V3Json $stepGaps.ToArray() (Join-Path $Folder 'stage-errors.json')}
    Save-V3Json $model.Addons.Findings (Join-Path $Folder 'addon-findings.json')
    Save-ReviewCsv @($model.Addons.Findings) (Join-Path $Folder 'addon-findings.csv') @('Severity','Type','Title','Detail','Evidence','Scope','Confidence')
    Save-V3Json $model.HistoricalDetections (Join-Path $Folder 'malware-detections.json')
    Save-ReviewCsv @($model.HistoricalDetections) (Join-Path $Folder 'malware-detections.csv') @('Time','TimeUtc','Source','Kind','Threat','ThreatId','DetectionId','Severity','Resource','Action','Status','EventId','Evidence','Scope')
    Save-V3Json $model.HistoricalActions (Join-Path $Folder 'malware-actions.json')
    Save-V3Json $model.HistoricalFindings (Join-Path $Folder 'compromise-findings.json')
    Save-ReviewCsv @($model.HistoricalFindings) (Join-Path $Folder 'compromise-findings.csv') @('Type','Title','Detail','Evidence','Time','Scope','Confidence')
    Save-V3Json $model.Access (Join-Path $Folder 'access-evidence.json');Save-V3Json $model.KnownScreenConnect (Join-Path $Folder 'known-screenconnect.json')
    Save-V3Json $model.UndatedVendorDetections (Join-Path $Folder 'undated-vendor-detections.json')
    if(Get-Command Set-CaseStepPercent -ErrorAction SilentlyContinue){try{Set-CaseStepPercent 'Master PDF report' 2 'Fingerprinting the evidence files (PreScan-SHA256.csv)'}catch{}}
    $swm=[Diagnostics.Stopwatch]::StartNew()
    $model.PreScanFiles=Write-V3Manifest $Folder 'PreScan-SHA256.csv'
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Report' ('PreScan-SHA256.csv: '+$model.PreScanFiles+' files in '+[math]::Round($swm.Elapsed.TotalSeconds)+' s')}
    Write-Host 'V3: historical evidence preserved. Optional current scans follow only if selected.'
    if($Options.RunDefender -or $Options.RunYara){Set-CaseProgress 'Optional current scans' 'Running'}
    $model.Scans=Invoke-V3OptionalScans $Folder $ToolRoot $Options.RunDefender $Options.RunYara $Options.ScanFolder $Options.MaxMinutes
    if($Options.RunDefender -or $Options.RunYara){Set-CaseProgress 'Optional current scans' 'Done'}
    # 7.4: YARA on every unsigned program that was running, loaded as a driver or set to start (read only; automatic)
    if(Get-Command Save-TcYaraUnsigned -ErrorAction SilentlyContinue){try{$yu=Save-TcYaraUnsigned $Folder $ToolRoot;Write-Host ('YARA on unsigned programs: '+@($yu.Files).Count+' file(s), '+@($yu.Matches).Count+' match(es)'+$(if($yu.Why){' - '+$yu.Why}else{''}))}catch{Write-Host ('YARA on unsigned programs skipped: '+$_.Exception.Message)}}
    $currentDefender=@($model.Scans.Matches | Where-Object {$_.Scanner -eq 'Defender'})
    $currentYara=@($model.Scans.Matches | Where-Object {$_.Scanner -eq 'YARA'})
    if($currentDefender.Count -gt 0 -and $model.HistoricalDetections.Count -eq 0 -and $model.CurrentActiveThreats.Count -eq 0){
        $model.Verdict='CURRENT DEFENDER SCAN FINDINGS RECORDED'
        $model.Summary='The optional Defender scan reported named findings at scan time. These are current findings, not proof of infection or execution during the selected historical dates. Review raw scanner output and response actions with the security owner.'
    }elseif($currentYara.Count -gt 0 -and $model.Verdict -like 'INCONCLUSIVE*'){
        $model.Verdict='REVIEW REQUIRED - current YARA triage matches'
        $model.Summary='The optional YARA scan matched starter triage rules in current files. A content match is not a malware diagnosis or proof of execution. Validate the matched files and original output; no historical infection date is inferred.'
    }
    if(Get-Command Set-CaseStepPercent -ErrorAction SilentlyContinue){try{Set-CaseStepPercent 'Master PDF report' 4 'Saving the assessment (assessment.json)'}catch{}}
    $swm=[Diagnostics.Stopwatch]::StartNew()
    # 7.2.1: depth 12 (was 24) - nothing deeper is meaningful, and very deep objects make PowerShell 5.1's JSON writer crawl.
    try{ConvertTo-Json -InputObject $model -Depth 12 | Set-Content -LiteralPath (Join-Path $Folder 'assessment.json') -Encoding UTF8}catch{Write-Host ('WARNING: assessment.json failed: '+$_.Exception.Message)}
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){$aj=Join-Path $Folder 'assessment.json';Write-RarLog 'Info' 'Report' ('assessment.json: '+$(if(Test-Path -LiteralPath $aj){[math]::Round((Get-Item -LiteralPath $aj).Length/1MB,1)}else{0})+' MB in '+[math]::Round($swm.Elapsed.TotalSeconds)+' s')}
    Write-Host 'V5: generating master PDF ...'
    if($Options.RunDefender -or $Options.RunYara){Set-CaseProgress 'Master PDF report' 'Running'}
    if(Get-Command Set-CaseStepPercent -ErrorAction SilentlyContinue){try{Set-CaseStepPercent 'Master PDF report' 5 'Summary pages'}catch{}}
    [void](Write-V3ExecutivePdf $model (Join-Path $Folder 'Report.pdf') $ToolRoot)
    Set-CaseProgress 'Master PDF report' 'Done'
    try { [void](Write-V45StandalonePdf $model (Join-Path $Folder 'RSA-Bank-Assessment.pdf') $ToolRoot) } catch { Write-Host ('WARNING: RSA assessment PDF failed: '+$_.Exception.Message) }
    Write-V3ExecutiveHtml $model (Join-Path $Folder 'Report.html')
    return (Join-Path $Folder 'Report.pdf')
}
