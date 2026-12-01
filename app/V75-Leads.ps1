# traceCORE 7.5 Phase H3b - linked leads.
#
# Records from different sources of one matter (its inputs, and every case's runs, Microsoft 365 collections and
# imports, as merged into the matter's records.csv by the timeline build) that share a value:
#   IP address        a record's address (public addresses only; private, loopback and link-local are left out)
#   Account           a record's account (system and machine accounts left out), and a Reply-To address
#   Message-ID        <...@...> written in a record
#   Payment reference "Ref <value>" (matter inputs) or a wire / trace / confirmation number in the text
#   File fingerprint  a SHA-256 written in a record (an email attachment and a document version with the same bytes)
# A lead needs records from at least two sources. Leads are ordered by how many sources share the value, then by how
# close in time the records are. They are leads, not conclusions: each type carries its limits, which the window shows.
# The examiner can mark a record as contradicting a lead record (a statement against a log line); marks are kept in the
# matter's leads-marks.json and logged. A finding can be started from a lead (V74-Findings.ps1): a hypothesis with the
# lead's records for it; the examiner adds the records against and the other explanations.
# The values are found by mail\tcinputs.py (leads), which reads records.csv once (a million records in seconds).
# Needs V72-Cases.ps1 (Get-TcMatter, Get-TcSources), V72-Case.ps1, V75-Inputs.ps1 (the Python runner), V74-Findings.ps1.
Set-StrictMode -Version 2.0

$script:TcLeadMaxPerKey=5000      # a value in more records than this is too common to be a lead (a shared office IP all month)
$script:TcLeadShow=200            # records listed per lead
$script:TcLeadLimits=[ordered]@{
    ip='One IP address can be many people (office NAT, VPN, a mobile carrier) and one account can be shared. Where an IP address is on a map says nothing about who used it.'
    account='An account is not a person: someone using stolen or shared credentials looks the same in the records as the owner.'
    msgid='A Message-ID is written by the sending system and can be forged. The same ID in two places means the same message was handled, not who wrote it.'
    ref='The same reference ties records about one payment together. It says nothing about who authorised it or why.'
    sha='The same SHA-256 means the same bytes. It says nothing about who made, changed or sent the file.'
}
$script:TcLeadNames=@{ip='IP address';account='Account';msgid='Message-ID';ref='Payment reference';sha='File fingerprint'}

function Get-TcLeadP {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N] -and $null -ne $O.$N){return $O.$N};return $D}
function Get-TcLeadId {param([string]$Key) $sha=[Security.Cryptography.SHA256]::Create();try{return ('L-'+([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Key))).Replace('-','').Substring(0,12).ToLowerInvariant()))}finally{$sha.Dispose()}}
function Get-TcLeadMarksPath {param($M) return (Join-Path $M.Path 'leads-marks.json')}
function Read-TcLeadMarks {
    param($M)
    $p=Get-TcLeadMarksPath $M;if(-not (Test-Path -LiteralPath $p)){return @()}
    try{$j=[IO.File]::ReadAllText($p) | ConvertFrom-Json}catch{return @()}
    $out=@();foreach($x in @($j)){if($x -is [array]){$out+=$x}elseif($null -ne $x){$out+=$x}};return $out
}
function Get-TcLeadSourceNames {
    param($M)
    $h=@{};foreach($s in @(Get-TcSources $M.Path)){$h[[string]$s.Code]=([string]$s.Code+' - '+[string]$s.Description)};return $h
}
function Invoke-TcLeadScan {
    param($M,[string]$Key='',[string[]]$Ids=@(),[string]$Search=$null)
    $rp=Join-Path $M.Path 'records.csv';if(-not (Test-Path -LiteralPath $rp)){return $null}
    $py=Get-TcInPython;$script=Join-Path $script:TcInHere ('mail'+[IO.Path]::DirectorySeparatorChar+'tcinputs.py')
    $all=@('-I','-B',$script,'leads','--in',$rp);if($Search){$all+=@("--search",$Search)};if($Key){$all+=@('--key',$Key)};if(@($Ids).Count){$all+=@('--ids',(@($Ids) -join ','))}
    $info=New-Object Diagnostics.ProcessStartInfo;$info.FileName=$py;$info.Arguments=(($all | ForEach-Object {'"'+([string]$_).Replace('"','\"')+'"'}) -join ' ')
    $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $info.StandardOutputEncoding=[Text.Encoding]::UTF8;$info.EnvironmentVariables['PYTHONIOENCODING']='utf-8'
    $p=[Diagnostics.Process]::Start($info)
    try{$eT=$p.StandardError.ReadToEndAsync();$oT=$p.StandardOutput.ReadToEndAsync();if(-not $p.WaitForExit(600000)){try{$p.Kill()}catch{};throw 'Finding leads did not finish within 10 minutes.'};$out=$oT.Result;$err=$eT.Result}finally{$p.Dispose()}
    if(-not $out){throw ('Finding leads failed: '+((($err -split "`n") | Where-Object {$_.Trim()} | Select-Object -Last 2) -join ' '))}
    $o=$out | ConvertFrom-Json;if($o.PSObject.Properties['Error']){throw [string]$o.Error};return $o
}
function ConvertTo-TcLeadRec {
    param($R,$Names)
    $code=[string]$R.SourceCode
    return [pscustomobject]@{Id=[string]$R.RecordId;When=[string]$R.Start;Utc=[string](Get-TcLeadP $R 'Utc' '');Precision=[string]$R.Precision;Code=$code;Source=$(if($Names.ContainsKey($code)){$Names[$code]}else{$code})
        Side=[string]$R.Side;Kind=[string]$R.Kind;Label=[string]$R.RecordLabel;Account=[string]$R.Account;Address=[string]$R.Address;Action=[string]$R.Action
        Detail=$(if(([string]$R.Detail).Length -gt 400){([string]$R.Detail).Substring(0,400)+'...'}else{[string]$R.Detail});Computer=[string]$R.Computer;Person=[string]$R.Person}
}
function Get-TcLeads {
    # every lead of the matter (records from 2+ sources sharing a value), strongest first; records not included
    param($M)
    $o=Invoke-TcLeadScan $M;if($null -eq $o){return @()}
    $names=Get-TcLeadSourceNames $M
    return @(@($o.Leads) | ForEach-Object {$l=$_
        [pscustomobject]@{Id=(Get-TcLeadId ([string]$l.Key));Key=[string]$l.Key;Type=[string]$l.Type;TypeName=$script:TcLeadNames[[string]$l.Type];Value=[string]$l.Value;Sources=[int]$l.Sources;Records=[int]$l.Records;Sides=@($l.Sides)
            SourceList=@(@($l.Codes) | ForEach-Object {[pscustomobject]@{Code=[string]$_.Code;Name=$(if($names.ContainsKey([string]$_.Code)){$names[[string]$_.Code]}else{[string]$_.Code});Records=[int]$_.Records}})
            First=[string]$l.First;Last=[string]$l.Last;SpanMinutes=[double]$l.SpanMinutes}})
}
function Get-TcLead {
    # one lead with its records (in UTC order), the contradiction marks on it and its limits
    param($M,[string]$Id)
    $lead=@(Get-TcLeads $M | Where-Object {$_.Id -eq $Id});if(-not $lead.Count){throw 'That lead is no longer there (the timeline was rebuilt). Open Linked leads again.'};$lead=$lead[0]
    $names=Get-TcLeadSourceNames $M
    $marks=@(Read-TcLeadMarks $M | Where-Object {[string]$_.Lead -eq $Id})
    $ids=@();foreach($mk in $marks){$ids+=[string]$mk.Record;$ids+=[string]$mk.By}
    $o=Invoke-TcLeadScan $M ([string]$lead.Key) @($ids | Select-Object -Unique)
    $byId=@{};foreach($r in @($o.Records)){$byId[[string]$r.RecordId]=$r}
    $list=@(@($o.Records) | ForEach-Object {
        $x=ConvertTo-TcLeadRec $_ $names;$rid=$x.Id
        $x | Add-Member -NotePropertyName Marked -NotePropertyValue $(if(@($marks | Where-Object {[string]$_.Record -eq $rid}).Count){$true}else{$false})
        $x | Add-Member -NotePropertyName Contradicts -NotePropertyValue @($marks | Where-Object {[string]$_.By -eq $rid} | ForEach-Object {[string]$_.Record})
        $x | Add-Member -NotePropertyName ContradictedBy -NotePropertyValue @($marks | Where-Object {[string]$_.Record -eq $rid} | ForEach-Object {[pscustomobject]@{Record=[string]$_.By;When=$(if($byId.ContainsKey([string]$_.By)){[string]$byId[[string]$_.By].Start}else{''});Note=[string]$_.Note;Who=[string]$_.Who}})
        $x})
    $lim=@($script:TcLeadLimits[$lead.Type])
    if($lead.Type -ne 'ip' -and @($list | Where-Object {[string]$_.Address -match '^\d{1,3}(\.\d{1,3}){3}$|:'}).Count){$lim+=$script:TcLeadLimits['ip']}
    if(@($list | Where-Object {[string]$_.Precision -in @('date only','about')}).Count){$lim+='Some records here are only to the day or approximate: their order within the day is not known.'}
    $lim+='Records from different sources carry their own clocks: a computer''s clock can be wrong (see clock checks on the case), a bank or provider log uses its own.'
    $lead | Add-Member -NotePropertyName List -NotePropertyValue $list -Force
    $lead | Add-Member -NotePropertyName Shown -NotePropertyValue ([math]::Min([int]$o.Total,$script:TcLeadShow)) -Force
    $lead | Add-Member -NotePropertyName Limits -NotePropertyValue $lim -Force
    $lead | Add-Member -NotePropertyName Marks -NotePropertyValue $marks -Force
    return $lead
}

# ---------------------------------------------------------------- window commands
function Get-UiLeads {
    param($A)
    $m=Get-TcMatter ([string]$A.Matter)
    $built=Test-Path -LiteralPath (Join-Path $m.Path 'records.csv')
    $l=@();if($built){$l=@(Get-TcLeads $m)}
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject ([pscustomobject]@{Matter=[string]$m.Name;Built=$built;Leads=$l;Limits=$script:TcLeadLimits;Names=$script:TcLeadNames}) -Depth 6)}
}
function Get-UiLead {
    param($A)
    $m=Get-TcMatter ([string]$A.Matter)
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject (Get-TcLead $m ([string]$A.Lead)) -Depth 7)}
}
function Get-UiLeadSearch {
    # records of the matter to choose from (Mark a record as contradicting): every word must appear
    param($A)
    $m=Get-TcMatter ([string]$A.Matter);$q=([string](Get-TcLeadP $A 'Search' '')).Trim()
    if($q.Length -lt 2){return [pscustomobject]@{Json='{"Records":[]}'}}
    $o=Invoke-TcLeadScan $m '' @() $q;$names=Get-TcLeadSourceNames $m
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject ([pscustomobject]@{Records=@(@($o.Records) | ForEach-Object {ConvertTo-TcLeadRec $_ $names})}) -Depth 5)}
}
function Invoke-UiLeadMark {
    # A: Matter, Lead, Record (the record that is contradicted), By (the record that contradicts it), Note; Remove=true to take a mark back
    param($A)
    $m=Get-TcMatter ([string]$A.Matter);$lid=[string]$A.Lead;$rid=[string]$A.Record;$by=[string](Get-TcLeadP $A 'By' '')
    $recs=@{};$o=Invoke-TcLeadScan $m '' @(@($rid,$by) | Where-Object {$_});if($null -ne $o){foreach($r in @($o.Records)){$recs[[string]$r.RecordId]=$r}}
    if(-not $recs.ContainsKey($rid)){throw 'Record not found in this matter.'}
    $marks=New-Object 'System.Collections.Generic.List[object]';foreach($x in @(Read-TcLeadMarks $m)){$marks.Add($x)}
    $who=$(if(Get-Command Get-TcCustodyWho -ErrorAction SilentlyContinue){Get-TcCustodyWho}else{$env:USERNAME})
    if([bool](Get-TcLeadP $A 'Remove' $false)){
        $keep=@($marks | Where-Object {-not ([string]$_.Lead -eq $lid -and [string]$_.Record -eq $rid -and [string]$_.By -eq $by)})
        if($keep.Count -eq $marks.Count){throw 'No such mark.'}
        Write-RcJson @($keep) (Get-TcLeadMarksPath $m);Add-RcLog $m.Path 'lead' ('Mark removed by '+$who+': '+$rid+' contradicted by '+$by+' (lead '+$lid+')')
    }else{
        if(-not $recs.ContainsKey($by)){throw 'Choose the record that contradicts it.'}
        if($by -eq $rid){throw 'A record cannot contradict itself.'}
        if(@($marks | Where-Object {[string]$_.Lead -eq $lid -and [string]$_.Record -eq $rid -and [string]$_.By -eq $by}).Count){throw 'That mark is already there.'}
        $note=([string](Get-TcLeadP $A 'Note' '')).Trim()
        $marks.Add([pscustomobject]@{Lead=$lid;Record=$rid;By=$by;Note=$note;Who=$who;When=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')})
        Write-RcJson @($marks.ToArray()) (Get-TcLeadMarksPath $m)
        Add-RcLog $m.Path 'lead' ('Marked by '+$who+': '+$rid+' ('+[string]$recs[$rid].Action+') contradicted by '+$by+' ('+[string]$recs[$by].Action+')'+$(if($note){': '+$note}else{''}))
    }
    return (Get-UiLead ([pscustomobject]@{Matter=[string]$A.Matter;Lead=$lid}))
}
function Invoke-UiLeadFinding {
    # Make a finding from a lead, in one case of the matter: a hypothesis with the lead's records for it and the
    # contradiction marks' records against it. A: Matter, Case, Lead, Statement (optional), Alt (optional)
    param($A)
    $m=Get-TcMatter ([string]$A.Matter);$c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case)
    $lead=Get-TcLead $m ([string]$A.Lead)
    $cand=@{};foreach($x in (Get-TcCaseRecordCandidates $c ([string]$A.Matter) '' 100000)){$cand[[string]$x.Ref]=1}
    $for=@();$skip=0;foreach($r in @($lead.List)){$ref='timeline:'+[string]$r.Id;if(@($lead.Marks | Where-Object {[string]$_.By -eq [string]$r.Id}).Count){continue};if($cand.ContainsKey($ref)){$for+=$ref}else{$skip++}}
    $against=@();foreach($mk in @($lead.Marks)){$ref='timeline:'+[string]$mk.By;if($cand.ContainsKey($ref) -and $for -notcontains $ref -and $against -notcontains $ref){$against+=$ref}}
    if(-not $for.Count){throw 'None of this lead''s records are among the records this case uses. Add the sources to the case (Compared against > matter inputs), or make the finding in the case the records came from.'}
    $st=([string](Get-TcLeadP $A 'Statement' '')).Trim()
    if(-not $st){$st=([string]$lead.TypeName+' '+[string]$lead.Value+' appears in '+[string]$lead.Sources+' sources ('+(@($lead.SourceList | ForEach-Object {[string]$_.Code}) -join ', ')+') between '+[string]$lead.First+' and '+[string]$lead.Last+'.')}
    $alt=([string](Get-TcLeadP $A 'Alt' '')).Trim();if(-not $alt){$alt=(@($lead.Limits) -join ' ')}
    $r=Invoke-UiFindingSave ([pscustomobject]@{Matter=[string]$A.Matter;Case=[string]$A.Case;Statement=$st;Status='Hypothesis';Why='';Alt=$alt;For=$for;Against=$against})
    try{[void](Add-TcCustody $c.Path 'Finding from a linked lead' ([string]$lead.TypeName+' '+[string]$lead.Value+': '+$for.Count+' records for, '+$against.Count+' against'+$(if($skip){', '+$skip+' not used by this case'}else{''})) '')}catch{}
    $r | Add-Member -NotePropertyName Skipped -NotePropertyValue $skip -Force
    return $r
}
