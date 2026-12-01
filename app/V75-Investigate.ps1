# traceCORE 7.5 Phase H3a - investigation profiles on a case and the investigation plan.
#
# A case records what it is investigating (case.json Investigation): a profile from the definitions pack, the
# questions asked, the target (windows, macos, linux, m365, records), the date range and the sensitive sources the
# examiner allowed. Setting or changing it is written to the custody log (a change needs a reason).
#
# The plan answers, per question: which sources would answer it and whether the case already has them.
#   artifact sources  the pack's definitions that traceCORE collects (origin traceCORE) for the target platform whose
#                     profile tags and questions match. Other (proposed) locations are only counted.
#   inputs            records that come from elsewhere (Microsoft 365 collection, bank logs, statements, payments...),
#                     each checked by a fixed check named in the pack (data, never code).
# A source's state: IN CASE (records here), IN MATTER (in another case or the matter), CAN COLLECT HERE, NEEDS ADMIN,
# OTHER COMPUTER (collect it on that computer), OPT-IN (sensitive, not allowed for this case), NOT ADDED (an input).
# "In case" for a computer means: a package whose manifest says it was collected, or an incident trace run that had
# the rights the source needs. It does not mean the source holds records for the whole period (see Coverage).
# Needs V72-Cases.ps1, V74-Custody.ps1, V75-Definitions.ps1.
Set-StrictMode -Version 2.0

$script:TcInvTargets=[ordered]@{windows='Windows computer';macos='Mac';linux='Linux computer';m365='Microsoft 365 tenant';records='Records only (bank, phone, email originals)'}
$script:TcInvWinNotTrace=@('tccollect','V7-Offline.ps1','V74-LiveResponse.ps1')

function Get-TcInvP {param($O,[string]$N,$D=$null) if($null -eq $O){return $D};if($O -is [hashtable]){if($O.ContainsKey($N)){return $O[$N]};return $D};$p=$O.PSObject.Properties[$N];if($null -eq $p -or $null -eq $p.Value){return $D};return $p.Value}
function Get-TcInvList {param($V) if($null -eq $V){return @()};return @($V | ForEach-Object {$_})}
function Get-TcInvOs {if((Get-Variable -Name IsMacOS -ErrorAction SilentlyContinue) -and $IsMacOS){return 'macos'};if((Get-Variable -Name IsLinux -ErrorAction SilentlyContinue) -and $IsLinux){return 'linux'};return 'windows'}
function Test-TcInvAdmin {if(Get-Command Test-UiAdmin -ErrorAction SilentlyContinue){try{return [bool](Test-UiAdmin)}catch{}};return $false}

function Get-TcInvData {
    # the pack's profiles, or an error the window can show
    $p=$null;if(Get-Command Get-TcArtifactProfiles -ErrorAction SilentlyContinue){$p=Get-TcArtifactProfiles}
    if($null -eq $p){throw 'The artifact definitions in use have no investigation profiles. Update the definitions (Updates).'}
    return $p
}
function Get-TcInvProfile {param($Data,[string]$Id) foreach($p in (Get-TcInvList $Data.Profiles)){if([string]$p.id -eq $Id){return $p}};return $null}
function Get-TcInvDefaultTarget {
    param($C)
    switch([string](Get-TcInvP $C 'Kind' '')){'M365'{return 'm365'};'Mailbox'{return 'm365'};'Phone'{return 'records'};'Other'{return 'records'}}
    return (Get-TcInvOs)
}
function ConvertTo-TcInvestigation {
    # window arguments -> the Investigation object kept in case.json (checked against the pack)
    param($A,$Matter,$Case=$null)
    $data=Get-TcInvData
    $pid0=[string](Get-TcInvP $A 'Profile' '');$pr=Get-TcInvProfile $data $pid0
    if($null -eq $pr){throw 'Choose a profile.'}
    $known=@(Get-TcInvList $data.Questions | ForEach-Object {[string]$_.id})
    $qs=@(Get-TcInvList (Get-TcInvP $A 'Questions' $null) | ForEach-Object {[string]$_} | Where-Object {$known -contains $_} | Select-Object -Unique)
    if(-not $qs.Count){$off=@(Get-TcInvList $pr.off);$qs=@(Get-TcInvList $pr.questions | Where-Object {$off -notcontains $_})}
    if(-not $qs.Count){throw 'Choose at least one question.'}
    $t=[string](Get-TcInvP $A 'Target' '');if(-not $script:TcInvTargets.Contains($t)){$t=$(if($null -ne $Case){Get-TcInvDefaultTarget $Case}else{Get-TcInvOs})}
    $from=[string](Get-TcInvP $A 'From' (Get-TcInvP $Matter 'PeriodStart' ''));$to=[string](Get-TcInvP $A 'To' (Get-TcInvP $Matter 'PeriodEnd' ''))
    foreach($d in @($from,$to)){if($d -and $d -notmatch '^\d{4}-\d{2}-\d{2}$'){throw 'Dates are written YYYY-MM-DD.'}}
    if($from -and $to -and $from -gt $to){throw 'The date range ends before it starts.'}
    $sens=[pscustomobject]@{Browser=[bool](Get-TcInvP (Get-TcInvP $A 'Sensitive' $null) 'Browser' $false);Messages=[bool](Get-TcInvP (Get-TcInvP $A 'Sensitive' $null) 'Messages' $false)}
    $ver='';try{$ver=[string](Get-TcArtifactPack).Version}catch{}
    return [pscustomobject]@{Profile=[string]$pr.id;ProfileName=[string]$pr.name;Questions=$qs;Target=$t;From=$from;To=$to;Sensitive=$sens;Network='offline';DefinitionsVersion=$ver;SetUtc=(Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')+' UTC';SetBy=(Get-TcWho)}
}
function Format-TcInvestigation {
    param($I)
    $s=@();if((Get-TcInvP $I 'Sensitive' $null)){if($I.Sensitive.Browser){$s+='browser history'};if($I.Sensitive.Messages){$s+='message databases'}}
    return ([string]$I.ProfileName+'; '+@($I.Questions).Count+' questions ('+(@($I.Questions) -join ', ')+'); target '+[string]$script:TcInvTargets[[string]$I.Target]+$(if($I.From){'; '+$I.From+' to '+$I.To}else{''})+'; sensitive sources: '+$(if($s.Count){$s -join ', '}else{'none'}))
}
function Invoke-UiCaseSetProfile {
    # sets the investigation of a case; changing one that was set needs a reason (both go in the custody log)
    param($A)
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case);$m=Get-TcMatter ([string]$A.Matter)
    $old=Get-TcInvP $c 'Investigation' $null
    $why=([string](Get-TcInvP $A 'Reason' '')).Trim()
    if($null -ne $old -and -not $why){throw 'Say why the profile or questions change: it goes in the custody log.'}
    $inv=ConvertTo-TcInvestigation (Get-TcInvP $A 'Investigation' $A) $m $c
    $c | Add-Member -NotePropertyName Investigation -NotePropertyValue $inv -Force;Save-TcCaseObj $c
    if($null -eq $old){[void](Add-TcCustody $c.Path 'Investigation set' (Format-TcInvestigation $inv) '')}
    else{[void](Add-TcCustody $c.Path 'Investigation changed' ('was: '+(Format-TcInvestigation $old)+'; now: '+(Format-TcInvestigation $inv)) $why)}
    return (Get-UiCasesTree)
}

# ---------------------------------------------------------------- what the case already has
function Get-TcInvPackageStates {
    # definition id -> status text from every exchange package in the case (collected, denied, skipped by scope...)
    param($C)
    $st=@{}
    foreach($r in @(Get-TcCaseRuns $C)){
        if([string]$r.Kind -ne 'Exchange package'){continue}
        try{$mj=[IO.File]::ReadAllText((Join-Path $r.Path 'manifest.json')) | ConvertFrom-Json}catch{continue}
        foreach($cv in (Get-TcInvList (Get-TcInvP $mj 'Coverage' $null))){$id=[string](Get-TcInvP $cv 'Definition' '');if(-not $id){continue};$s=[string](Get-TcInvP $cv 'Status' '')
            if(-not $st.ContainsKey($id) -or $s -eq 'collected'){$st[$id]=[pscustomobject]@{Status=$s;Why=[string](Get-TcInvP $cv 'Why' '');Run=[string]$r.Name}}}
    }
    return $st
}
function Get-TcInvTraceRuns {
    # incident trace runs of the case with whether they had administrator rights (metadata.json)
    param($C)
    $out=@()
    foreach($r in @(Get-TcCaseRuns $C)){
        if([string]$r.Kind -notlike 'Incident trace*' -or -not $r.Path -or -not (Test-Path -LiteralPath $r.Path)){continue}
        $adm=$null;foreach($f in @(Get-ChildItem -LiteralPath $r.Path -Filter 'metadata.json' -Recurse -File -Depth 3 -ErrorAction SilentlyContinue | Select-Object -First 1)){try{$adm=[bool](([IO.File]::ReadAllText($f.FullName) | ConvertFrom-Json).Administrator)}catch{}}
        $out+=[pscustomobject]@{Name=[string]$r.Name;When=[string]$r.When;Admin=$adm}
    }
    return $out
}
function Test-TcInvInput {
    # one input's state for this case: IN CASE, IN MATTER, NOT ADDED, or M365 CASE (collect it in a Microsoft 365 case)
    param([string]$Check,$C,$M,$Tree)
    $types=@(Get-TcSources $M.Path | ForEach-Object {[string]$_.Type})
    if($Check -like 'input:*'){$t=$Check.Substring(6);$n=@($types | Where-Object {$_ -eq $t}).Count;if($n){return [pscustomobject]@{State='IN MATTER';Note=([string]$n+' matter input'+$(if($n -gt 1){'s'}else{''}))}};return [pscustomobject]@{State='NOT ADDED';Note=''}}
    switch($Check){
        'm365' {
            foreach($k in (Get-TcInvList $Tree)){$n=@(Get-TcInvList $k.Runs | Where-Object {[string]$_.Kind -eq 'Microsoft 365 collection'}).Count;if($n){return [pscustomobject]@{State=$(if([string]$k.Id -eq [string]$C.Id){'IN CASE'}else{'IN MATTER'});Note=('Microsoft 365 collection in '+[string]$k.Name)}}}
            return [pscustomobject]@{State='M365 CASE';Note=''}
        }
        'emailcheck' {$n=@(Get-TcCaseRuns $C | Where-Object {[string]$_.Kind -eq 'Email check'}).Count;if($n){return [pscustomobject]@{State='IN CASE';Note=([string]$n+' email check'+$(if($n -gt 1){'s'}else{''}))}};return [pscustomobject]@{State='NOT ADDED';Note=''}}
        'imports' {$d=Join-Path $C.Path 'imports';$n=$(if(Test-Path -LiteralPath $d){@(Get-ChildItem -LiteralPath $d -Directory -ErrorAction SilentlyContinue).Count}else{0});if($n){return [pscustomobject]@{State='IN CASE';Note=([string]$n+' import'+$(if($n -gt 1){'s'}else{''}))}};return [pscustomobject]@{State='NOT ADDED';Note=''}}
        'exposure' {$d=Join-Path $C.Path 'exposure';$n=$(if(Test-Path -LiteralPath $d){@(Get-ChildItem -LiteralPath $d -File -Recurse -ErrorAction SilentlyContinue).Count}else{0});if($n){return [pscustomobject]@{State='IN CASE';Note='exposure lookups'}};return [pscustomobject]@{State='NOT ADDED';Note=''}}
    }
    return [pscustomobject]@{State='NOT ADDED';Note=''}
}

# ---------------------------------------------------------------- the plan
function Get-UiCasePlan {
    param($A)
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case);$m=Get-TcMatter ([string]$A.Matter)
    $data=Get-TcInvData;$inv=Get-TcInvP $c 'Investigation' $null
    if($null -eq $inv){
        $sug=$(if([string](Get-TcInvP $m 'Name' '') -match '(?i)wire|payment|ach'){'wire-fraud'}elseif([string](Get-TcInvP $c 'Kind' '') -in @('M365','Mailbox')){'bec'}else{'triage'})
        return [pscustomobject]@{Set=$false;Suggested=$sug;Profiles=@(Get-TcInvList $data.Profiles | ForEach-Object {[pscustomobject]@{Id=[string]$_.id;Name=[string]$_.name;Summary=[string]$_.summary;Questions=@(Get-TcInvList $_.questions);Off=@(Get-TcInvList $_.off)}});Questions=@(Get-TcInvList $data.Questions);Targets=$script:TcInvTargets;DefaultTarget=(Get-TcInvDefaultTarget $c)}
    }
    $pr=Get-TcInvProfile $data ([string]$inv.Profile);if($null -eq $pr){throw ('The profile of this case ('+[string]$inv.Profile+') is not in the definitions in use.')}
    $tags=@(Get-TcInvList $pr.tags);$target=[string]$inv.Target;$here=Get-TcInvOs;$admin=Test-TcInvAdmin
    $sensOk=@{};if($inv.Sensitive.Browser){$sensOk['browser']=1};if($inv.Sensitive.Messages){$sensOk['email-messaging']=1}
    $defs=@();if($target -in @('windows','macos','linux')){$defs=@(Get-TcArtifactDefs | Where-Object {[string]$_.platform -eq $target})}
    $pk=Get-TcInvPackageStates $c;$tr=@(Get-TcInvTraceRuns $c);$trAdmin=@($tr | Where-Object {$_.Admin -eq $true}).Count -gt 0
    $mt=$null;foreach($x in (Get-TcInvList (Get-UiCasesTree).Matters)){if([string]$x.Slug -eq [string]$A.Matter){$mt=$x}}
    $siblings=$(if($null -ne $mt){Get-TcInvList $mt.Cases}else{@()})
    $qText=@{};foreach($q in (Get-TcInvList $data.Questions)){$qText[[string]$q.id]=[string]$q.text}
    $inputs=@{};foreach($i in (Get-TcInvList $data.Inputs)){$inputs[[string]$i.id]=$i}
    $qs=New-Object 'System.Collections.Generic.List[object]';$nHas=0;$nPart=0;$nNot=0
    foreach($q in (Get-TcInvList $inv.Questions)){
        $rows=New-Object 'System.Collections.Generic.List[object]';$proposed=0
        foreach($d in $defs){
            if(@(Get-TcInvList $d.questions) -notcontains $q){continue}
            if(-not @(Get-TcInvList $d.profiles | Where-Object {$tags -contains $_}).Count){continue}
            if([string]$d.origin -ne 'traceCORE'){$proposed++;continue}
            $by=[string](Get-TcInvP $d 'collected_by' '');$priv=[string]$d.privilege;$needAdm=($priv -in @('admin','root'))
            $state='';$note=''
            $sens=[string]$d.sensitivity -eq 'private-content' -and -not @(Get-TcInvList $d.categories | Where-Object {$sensOk.ContainsKey($_)}).Count
            if($pk.ContainsKey([string]$d.id)){$x=$pk[[string]$d.id];if($x.Status -eq 'collected'){$state='IN CASE';$note='package '+$x.Run}else{$note=('package '+$x.Run+': '+$x.Status+$(if($x.Why){' ('+$x.Why+')'}else{''}))}}
            if(-not $state -and $target -eq 'windows' -and $tr.Count -and $script:TcInvWinNotTrace -notcontains $by -and $by -notlike 'V7-Offline*' -and $by -notlike 'tccollect*'){
                if(-not $needAdm -or $trAdmin){$state='IN CASE';$note='incident trace'}else{$note='the incident trace ran without administrator rights'}}
            if(-not $state){
                if($note -like '*without administrator*'){$state='NEEDS ADMIN'}
                elseif($sens){$state='OPT-IN';$note=$(if($note){$note}else{'sensitive: allow it in this case''s profile, if the authority covers it'})}
                elseif($target -ne $here){$state='OTHER COMPUTER'}
                elseif($needAdm -and -not $admin){$state='NEEDS ADMIN'}
                else{$state='CAN COLLECT HERE'}
            }
            $rows.Add([pscustomobject]@{Kind='artifact';Id=[string]$d.id;Name=[string]$d.name;State=$state;Note=$note;Establishes=[string]$d.establishes;Limitations=[string]$d.limitations;Privilege=$priv;Validation=[string]$d.validation})
        }
        foreach($iid in (Get-TcInvList $pr.inputs)){
            if(-not $inputs.ContainsKey([string]$iid)){continue};$i=$inputs[[string]$iid]
            if(@(Get-TcInvList $i.questions) -notcontains $q){continue}
            $t=Test-TcInvInput ([string]$i.check) $c $m $siblings
            $rows.Add([pscustomobject]@{Kind='input';Id=[string]$i.id;Name=[string]$i.name;State=$t.State;Note=$(if($t.Note){$t.Note}else{''});How=[string]$i.how})
        }
        $have=@($rows | Where-Object {$_.State -in @('IN CASE','IN MATTER')}).Count
        $open=@($rows | Where-Object {$_.State -in @('CAN COLLECT HERE','NEEDS ADMIN','OTHER COMPUTER','NOT ADDED','M365 CASE')}).Count
        $status=$(if($have -and -not $open){'HAS RECORDS'}elseif($have){'PARTLY'}else{'NOT YET'})
        switch($status){'HAS RECORDS'{$nHas++};'PARTLY'{$nPart++};default{$nNot++}}
        $order=@{'IN CASE'=0;'IN MATTER'=1;'CAN COLLECT HERE'=2;'NEEDS ADMIN'=3;'OTHER COMPUTER'=4;'M365 CASE'=5;'NOT ADDED'=6;'OPT-IN'=7}
        $qs.Add([pscustomobject]@{Id=$q;Text=$(if($qText.ContainsKey($q)){$qText[$q]}else{$q});Status=$status;Sources=@($rows | Sort-Object {$order[[string]$_.State]},Name);Proposed=$proposed})
    }
    $pin=$null;if(Get-Command Get-TcDefinitionPin -ErrorAction SilentlyContinue){$pin=Get-TcDefinitionPin $c.Path}
    return [pscustomobject]@{Set=$true;Investigation=$inv;ProfileName=[string]$pr.name;Summary=[string]$pr.summary;Collect=[string]$pr.collect;Target=$target;TargetName=[string]$script:TcInvTargets[$target];Here=$here;Admin=$admin
        Counts=[pscustomobject]@{Questions=$qs.Count;Has=$nHas;Partly=$nPart;Not=$nNot};Questions=$qs.ToArray();TraceRuns=$tr
        Definitions=$(try{[string](Get-TcArtifactPack).Version}catch{''});Pinned=$(if($null -ne $pin){[string]$pin.Version}else{''})
        Profiles=@(Get-TcInvList $data.Profiles | ForEach-Object {[pscustomobject]@{Id=[string]$_.id;Name=[string]$_.name;Summary=[string]$_.summary;Questions=@(Get-TcInvList $_.questions);Off=@(Get-TcInvList $_.off)}});AllQuestions=@(Get-TcInvList $data.Questions);Targets=$script:TcInvTargets}
}
function Get-UiInvChoices {
    # for the new-case dialog: profiles, questions and targets from the pack
    $data=Get-TcInvData
    return [pscustomobject]@{Profiles=@(Get-TcInvList $data.Profiles | ForEach-Object {[pscustomobject]@{Id=[string]$_.id;Name=[string]$_.name;Summary=[string]$_.summary;Questions=@(Get-TcInvList $_.questions);Off=@(Get-TcInvList $_.off)}});Questions=@(Get-TcInvList $data.Questions);Targets=$script:TcInvTargets;Here=(Get-TcInvOs)}
}
