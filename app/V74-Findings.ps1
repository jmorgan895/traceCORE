#requires -Version 5.1
# traceCORE 7.4 - findings: statements the examiner makes about the evidence.
#   <case>\findings\F-<n>.json   one finding with every version it has had (Versions, oldest first) and its review.
#   A finding has a status (Hypothesis, Supported, Contradicted, Inconclusive), why it has that status, other
#   explanations considered, and the records for and against it. Each linked record is a snapshot taken when it was
#   linked: where it came from (source, file, record number), its fields as the source has them, and a SHA-256.
#   Saving never removes a version; every save and review is also written to the case's custody log.
#   Findings the incident trace suggests (compromise-findings.json in the case's runs) are added as hypotheses
#   for the examiner to decide on; they are never marked supported by the program.
# Needs V72-Cases.ps1 and V74-Custody.ps1.

Set-StrictMode -Version 2.0

$script:TcFindingStatus=@('Hypothesis','Supported','Contradicted','Inconclusive')

function Get-TcFindingsDir {param($C) $d=Join-Path $C.Path 'findings';if(-not (Test-Path -LiteralPath $d)){[void](New-Item -ItemType Directory -Force -Path $d)};return $d}
function Read-TcFindings {
    param($C)
    $d=Join-Path $C.Path 'findings';$out=New-Object 'System.Collections.Generic.List[object]'
    if(Test-Path -LiteralPath $d){foreach($f in @(Get-ChildItem -LiteralPath $d -Filter 'F-*.json' -File)){$o=Read-TcJsonFile $f.FullName;if($null -ne $o){$out.Add($o)}}}
    return @($out | Sort-Object {[int](([string]$_.Id) -replace '\D','')})
}
function Save-TcFinding {param($C,$F) Write-TcJsonFile $F (Join-Path (Get-TcFindingsDir $C) ([string]$F.Id+'.json'))}
function Get-TcNextFindingId {param($C) $n=0;foreach($f in (Read-TcFindings $C)){$k=[int](([string]$f.Id) -replace '\D','');if($k -gt $n){$n=$k}};return ('F-'+($n+1))}
function Get-TcList {param($V) if($null -eq $V){return @()};return @($V | ForEach-Object {$_})}

# ---------------------------------------------------------------- records a finding can link to
function New-TcKV {param([string]$K,[string]$V) return [pscustomobject]@{K=$K;V=$V}}
function ConvertTo-TcRecRef {param([string]$Kind,[string]$Key) return ($Kind+':'+$Key)}
function Get-TcCaseRecordCandidates {
    # Every record this case can cite: rows of the matter timeline it uses, incident-trace findings in its runs, its email checks.
    param($C,[string]$Matter,[string]$Search='',[int]$Max=300)
    $m=Get-TcMatter $Matter;$out=New-Object 'System.Collections.Generic.List[object]'
    $uses=@(Get-TcList (Get-TcCaseProp $C 'Uses' @()) | ForEach-Object {[string]$_})
    $srcs=@{};foreach($s in @(Get-TcSources $m.Path)){$srcs[[string]$s.Code]=$s}
    $rp=Join-Path $m.Path 'records.csv'
    if(Test-Path -LiteralPath $rp){foreach($r in @(Import-Csv -LiteralPath $rp)){
        if($uses.Count -and $uses -notcontains [string]$r.SourceCode){continue}
        $s=$srcs[[string]$r.SourceCode]
        $raw=@((New-TcKV 'Source' ([string]$r.SourceCode+$(if($s){' - '+[string]$s.Description}else{''}))),(New-TcKV 'Where in the source' ([string]$r.SourceRef)),(New-TcKV 'Time as recorded' (([string]$r.RecordedTime+' '+[string]$r.RecordedZone).Trim())),(New-TcKV 'UTC' ([string]$r.Utc)),(New-TcKV 'Kind' ([string]$r.Kind)),(New-TcKV 'Account' ([string]$r.Account)),(New-TcKV 'Address' ([string]$r.Address)),(New-TcKV 'Action' ([string]$r.Action)),(New-TcKV 'Detail' ([string]$r.Detail)),(New-TcKV 'Person' ([string]$r.Person)),(New-TcKV 'Source file SHA-256' $(if($s){[string]$s.SHA256}else{''})),(New-TcKV 'Record hash' ([string]$r.Hash))) | Where-Object {$_.V}
        $out.Add([pscustomobject]@{Ref=(ConvertTo-TcRecRef 'timeline' ([string]$r.RecordId));Kind='Timeline';When=[string]$r.Start;Source=$(if($s){[string]$s.Description}else{[string]$r.SourceCode});What=((@([string]$r.Action,[string]$r.Address,[string]$r.Detail) | Where-Object {$_}) -join ' - ');Raw=@($raw)})
    }}
    foreach($run in @(Get-TcCaseRuns $C)){
        $p=[string](Get-TcCaseProp $run 'Path' '');if(-not $p){continue}
        if(-not (Test-Path -LiteralPath $p)){continue}
        $fj=@(Get-ChildItem -LiteralPath $p -Filter 'compromise-findings.json' -File -Recurse -Depth 2 -ErrorAction SilentlyContinue | Select-Object -First 1);if(-not $fj.Count){continue};$fj=$fj[0].FullName
        $sha=(Get-FileHash -LiteralPath $fj -Algorithm SHA256).Hash.ToLowerInvariant();$i=0
        foreach($x in @(Get-TcList (Read-TcJsonFile $fj))){$i++
            $key=(Split-Path -Leaf $p)+'#'+$i
            $raw=@((New-TcKV 'Run' (Split-Path -Leaf $p)),(New-TcKV 'Item' ('compromise-findings.json, item '+$i)),(New-TcKV 'File SHA-256' $sha),(New-TcKV 'Time' ([string](Get-TcCaseProp $x 'Time' ''))),(New-TcKV 'Detail' ([string](Get-TcCaseProp $x 'Detail' ''))),(New-TcKV 'Evidence' ([string](Get-TcCaseProp $x 'Evidence' ''))),(New-TcKV 'Scope' ([string](Get-TcCaseProp $x 'Scope' ''))),(New-TcKV 'Confidence' ([string](Get-TcCaseProp $x 'Confidence' '')))) | Where-Object {$_.V}
            $out.Add([pscustomobject]@{Ref=(ConvertTo-TcRecRef 'trace' $key);Kind='Incident trace';When=[string](Get-TcCaseProp $x 'Time' '');Source=('Incident trace - '+[string](Get-TcCaseProp $x 'Type' ''));What=[string](Get-TcCaseProp $x 'Title' '');Raw=@($raw)})
        }
    }
    if(Get-Command Get-TcRemoteAuditModel -ErrorAction SilentlyContinue){
        try{$ra=Get-TcRemoteAuditModel $C $m}catch{$ra=$null}
        if($null -ne $ra -and -not $ra.NoRun){
            $when=@{};foreach($t in @($ra.Tools)){foreach($x in @($t.Sessions)){$when[[string]$x[4]]=[string]$x[0]}}
            foreach($k in @($ra.Recs.Keys)){$rec=$ra.Recs[$k]
                $raw=@(@($rec.Rows) | ForEach-Object {New-TcKV ([string]$_[0]) ([string]$_[1])})
                $what=((@($rec.Rows) | Where-Object {@('Operator','Service','Program','As written','Account','Name') -contains [string]$_[0]} | Select-Object -First 1 | ForEach-Object {[string]$_[1]}) -join '')
                $out.Add([pscustomobject]@{Ref=(ConvertTo-TcRecRef 'remote' ($ra.Run+'#'+$k));Kind='Remote access';When=$(if($when.ContainsKey($k)){$when[$k].Replace('T',' ')}else{''});Source=('Remote access - '+[string]$rec.Title);What=$what;Raw=$raw})
            }
        }
    }
    if(Get-Command Get-TcPersistModel -ErrorAction SilentlyContinue){
        try{$pe=Get-TcPersistModel $C $m}catch{$pe=$null}
        if($null -ne $pe -and -not $pe.NoRun){
            foreach($x in @($pe.Items | Where-Object {@('review','notyours','unknown') -contains [string]$_.Status})){$rec=$pe.Recs[[string]$x.Rec]
                $raw=@(@($rec.Rows) | ForEach-Object {New-TcKV ([string]$_[0]) ([string]$_[1])})
                $out.Add([pscustomobject]@{Ref=(ConvertTo-TcRecRef 'persist' ($pe.Run+'#'+[string]$x.Id));Kind='Startup item';When=([string]$x.When).Replace('T',' ');Source=('Startup items - '+[string]$rec.Title);What=([string]$x.Name+' - '+[string]$x.Cmd);Raw=$raw})
            }
        }
    }
    $ed=Join-Path $C.Path 'email'
    if(Test-Path -LiteralPath $ed){foreach($d in @(Get-ChildItem -LiteralPath $ed -Directory)){
        $rj=Join-Path $d.FullName 'report.json';if(-not (Test-Path -LiteralPath $rj)){continue};$rep=Read-TcJsonFile $rj
        $msg=Get-TcCaseProp $rep 'Message' $null;$ver=Get-TcCaseProp $rep 'Verdict' $null;$file=Get-TcCaseProp $rep 'File' $null
        $out.Add([pscustomobject]@{Ref=(ConvertTo-TcRecRef 'email' $d.Name);Kind='Email check';When=[string](Get-TcCaseProp $msg 'Date' '');Source='Email check';What=([string](Get-TcCaseProp $msg 'Subject' '')+' - '+[string](Get-TcCaseProp $ver 'Label' ''))
            Raw=@(@((New-TcKV 'Report' $d.Name),(New-TcKV 'From' ([string](Get-TcCaseProp $msg 'From' ''))),(New-TcKV 'Subject' ([string](Get-TcCaseProp $msg 'Subject' ''))),(New-TcKV 'Sent' ([string](Get-TcCaseProp $msg 'Date' ''))),(New-TcKV 'Verdict' ([string](Get-TcCaseProp $ver 'Label' ''))),(New-TcKV 'Original SHA-256' ([string](Get-TcCaseProp $file 'SHA256' '')))) | Where-Object {$_.V})})
    }}
    $res=$out.ToArray()
    if($Search){$q=$Search.ToLowerInvariant();$res=@($res | Where-Object {(([string]$_.When+' '+[string]$_.Source+' '+[string]$_.What).ToLowerInvariant()).Contains($q)})}
    return @($res | Select-Object -First $Max)
}
function New-TcRecSnapshot {
    param($Cand)
    $txt=((@($Cand.Raw) | ForEach-Object {[string]$_.K+'='+[string]$_.V}) -join "`n")
    return [pscustomobject]@{Ref=[string]$Cand.Ref;Kind=[string]$Cand.Kind;When=[string]$Cand.When;Source=[string]$Cand.Source;What=[string]$Cand.What;Raw=@($Cand.Raw);Linked=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Hash=(Get-TcSha256Text $txt)}
}

# ---------------------------------------------------------------- suggestions from the incident trace
function Import-TcTraceSuggestions {
    param($C,[string]$Matter)
    $have=@{};foreach($f in (Read-TcFindings $C)){$k=[string](Get-TcCaseProp $f 'SuggestKey' '');if($k){$have[$k]=$true}}
    $added=0
    foreach($cand in @(Get-TcCaseRecordCandidates $C $Matter '' 100000 | Where-Object {$_.Kind -eq 'Incident trace'})){
        $key=Get-TcSha256Text ([string]$cand.What+'|'+[string]$cand.When+'|'+((@($cand.Raw) | Where-Object {$_.K -eq 'Evidence'} | ForEach-Object {[string]$_.V}) -join ''))
        if($have.ContainsKey($key)){continue};$have[$key]=$true
        $id=Get-TcNextFindingId $C;$snap=New-TcRecSnapshot $cand
        $v=[pscustomobject]@{V=1;When=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Who='traceCORE';Status='Hypothesis';Statement=[string]$cand.What;Why='Suggested by the incident trace. Not checked yet: decide whether the records support it.';Alt='';For=@($snap.Ref);Against=@();Change='Suggested by the incident trace'}
        $f=[pscustomobject]@{Id=$id;Origin='tool';Rule=[string]$cand.What;SuggestKey=$key;Statement=$v.Statement;Status='Hypothesis';Why=$v.Why;Alt='';For=@($snap.Ref);Against=@();Records=@($snap);Versions=@($v);Review=$null}
        Save-TcFinding $C $f;$added++
    }
    if($added){[void](Add-TcCustody $C.Path 'Findings suggested' ([string]$added+' hypotheses from the incident trace') 'Added for the examiner to decide on')}
    return $added
}

# ---------------------------------------------------------------- the commands
function Get-UiFindings {
    param($A)
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case)
    [void](Import-TcTraceSuggestions $c ([string]$A.Matter))
    $list=@(Read-TcFindings $c)
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject ([pscustomobject]@{CaseName=[string]$c.Name;Me=(Get-TcCustodyWho);Findings=$list}) -Depth 12)}
}
function Get-UiFindingRecords {
    param($A)
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case)
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject ([pscustomobject]@{Items=@(Get-TcCaseRecordCandidates $c ([string]$A.Matter) ([string](Get-TcCaseProp $A 'Search' '')) 300)}) -Depth 8)}
}
function Invoke-UiFindingSave {
    # New finding (no Id) or a new version of one. Records are given as refs; new refs are snapshotted now,
    # refs the finding already has keep their original snapshot.
    param($A)
    $mat=[string]$A.Matter;$c=Get-TcCaseObj $mat ([string]$A.Case)
    $id=[string](Get-TcCaseProp $A 'Id' '')
    $old=$null;if($id){$old=@(Read-TcFindings $c | Where-Object {[string]$_.Id -eq $id});if(-not $old.Count){throw ('No finding '+$id)};$old=$old[0]}
    $statement=([string](Get-TcCaseProp $A 'Statement' $(if($old){$old.Statement}else{''}))).Trim();if(-not $statement){throw 'Write the finding as one statement about the evidence.'}
    $status=[string](Get-TcCaseProp $A 'Status' $(if($old){$old.Status}else{'Hypothesis'}));if($script:TcFindingStatus -notcontains $status){throw ('Unknown status: '+$status)}
    $why=([string](Get-TcCaseProp $A 'Why' $(if($old){$old.Why}else{''}))).Trim();$alt=([string](Get-TcCaseProp $A 'Alt' $(if($old){$old.Alt}else{''}))).Trim()
    $for=@(Get-TcList (Get-TcCaseProp $A 'For' $(if($old){$old.For}else{@()})) | ForEach-Object {[string]$_} | Select-Object -Unique)
    $against=@(Get-TcList (Get-TcCaseProp $A 'Against' $(if($old){$old.Against}else{@()})) | ForEach-Object {[string]$_} | Select-Object -Unique)
    if(@($for | Where-Object {$against -contains $_}).Count){throw 'A record cannot both support and speak against the same finding.'}
    if($status -eq 'Supported' -and -not $for.Count){throw 'A supported finding needs at least one record that supports it.'}
    if($status -eq 'Contradicted' -and -not $against.Count){throw 'A contradicted finding needs at least one record that speaks against it.'}
    if($status -ne 'Hypothesis' -and -not $why){throw 'Say why the finding has this status.'}
    $reason=([string](Get-TcCaseProp $A 'Reason' '')).Trim()
    if($old -and -not $reason){throw 'Say what changed and why; it is kept with this version.'}
    # snapshots
    $snaps=@{};if($old){foreach($r in @(Get-TcList $old.Records)){$snaps[[string]$r.Ref]=$r}}
    $need=@(($for+$against) | Where-Object {-not $snaps.ContainsKey($_)})
    if($need.Count){$cands=@{};foreach($x in (Get-TcCaseRecordCandidates $c $mat '' 100000)){$cands[[string]$x.Ref]=$x};foreach($r in $need){if(-not $cands.ContainsKey($r)){throw ('Record not found in this case: '+$r)};$snaps[$r]=New-TcRecSnapshot $cands[$r]}}
    $vn=$(if($old){@(Get-TcList $old.Versions).Count+1}else{1})
    $v=[pscustomobject]@{V=$vn;When=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Who=(Get-TcCustodyWho);Status=$status;Statement=$statement;Why=$why;Alt=$alt;For=@($for);Against=@($against);Change=$(if($reason){$reason}else{'Created'})}
    if(-not $id){$id=Get-TcNextFindingId $c}
    $recs=@(($for+$against) | ForEach-Object {$snaps[$_]})
    $f=[pscustomobject]@{Id=$id;Origin=$(if($old){[string]$old.Origin}else{'examiner'});Rule=$(if($old){[string](Get-TcCaseProp $old 'Rule' '')}else{''});SuggestKey=$(if($old){[string](Get-TcCaseProp $old 'SuggestKey' '')}else{''})
        Statement=$statement;Status=$status;Why=$why;Alt=$alt;For=@($for);Against=@($against);Records=$recs;Versions=@(@(Get-TcList $(if($old){$old.Versions}else{@()}))+$v);Review=$null}
    Save-TcFinding $c $f
    $fh=(Get-FileHash -LiteralPath (Join-Path (Get-TcFindingsDir $c) ($id+'.json')) -Algorithm SHA256).Hash.ToLowerInvariant()
    [void](Add-TcCustody $c.Path $(if($old){'Finding changed'}else{'Finding written'}) ($id+' v'+$vn+' '+$status+': '+$statement+' ('+$for.Count+' for, '+$against.Count+' against; file SHA-256 '+$fh.Substring(0,16)+')') $(if($reason){$reason}else{''}))
    return (Get-UiFindings ([pscustomobject]@{Matter=$mat;Case=[string]$A.Case}))
}
function Invoke-UiFindingReview {
    # A reviewer signs off on the current version. Reviewing your own finding is allowed but recorded as a self-review.
    param($A)
    $mat=[string]$A.Matter;$c=Get-TcCaseObj $mat ([string]$A.Case)
    $f=@(Read-TcFindings $c | Where-Object {[string]$_.Id -eq [string]$A.Id});if(-not $f.Count){throw ('No finding '+[string]$A.Id)};$f=$f[0]
    $decision=[string](Get-TcCaseProp $A 'Decision' 'Agree');if(@('Agree','Disagree') -notcontains $decision){throw 'Decision must be Agree or Disagree.'}
    $comment=([string](Get-TcCaseProp $A 'Comment' '')).Trim();if($decision -eq 'Disagree' -and -not $comment){throw 'Say what you disagree with.'}
    $me=Get-TcCustodyWho;$last=@(Get-TcList $f.Versions)[-1]
    $self=([string]$last.Who -eq $me)
    $rv=[pscustomobject]@{By=$me;When=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');OfVersion=[int]$last.V;Decision=$decision;Comment=$comment;Self=$self}
    $f | Add-Member -NotePropertyName Review -NotePropertyValue $rv -Force
    Save-TcFinding $c $f
    [void](Add-TcCustody $c.Path 'Finding reviewed' ([string]$f.Id+' v'+$last.V+': '+$decision+$(if($self){' (self-review)'}else{''})) $comment)
    return (Get-UiFindings ([pscustomobject]@{Matter=$mat;Case=[string]$A.Case}))
}
