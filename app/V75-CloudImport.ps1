# traceCORE 7.5 Phase G4: audit exports from Okta, Google Workspace and Exchange Online, read by the Import screen
# (V74-Import.ps1) like any other tool output: copied into the case read-only and hashed before reading.
#
# Tenant binding: every row says which organisation it belongs to (the domain of its account, or of the sender and
# recipients for message trace). Only rows for the case's tenant domains are used; the rest are counted and left out,
# never mixed into the case. A file with no row for the case's tenant is not offered.
# Times: Okta, the Google Reports API and Exchange message trace write UTC. Google console CSV times carry their own
# offset. Inbox rules (Get-InboxRule) have no times: they are placed at the time the file was exported and say so.
# Built against made-up samples only (fixtures/northwind/cloud): not yet validated against real exports.
Set-StrictMode -Version 2.0

$script:TcImCloudNames=@{'okta-json'='Okta System Log';'google-reports-json'='Google Workspace audit (Reports API)';'google-console-csv'='Google Workspace audit (console export)';'exo-trace-csv'='Exchange Online message trace';'exo-rules'='Exchange Online inbox rules'}
$script:TcImCloudTool=@{'okta-json'='Okta';'google-reports-json'='Google Workspace';'google-console-csv'='Google Workspace';'exo-trace-csv'='Exchange Online';'exo-rules'='Exchange Online'}
foreach($k in $script:TcImCloudNames.Keys){$script:TcImNames[$k]=$script:TcImCloudNames[$k];$script:TcImTool[$k]=$script:TcImCloudTool[$k]}

function ConvertFrom-TcImJsonText {
    # JSON with ISO dates kept as text (PowerShell 7 would turn them into local dates). PowerShell 5.1 keeps them as text.
    param([string]$Text)
    if($PSVersionTable.PSVersion.Major -gt 7 -or ($PSVersionTable.PSVersion.Major -eq 7 -and $PSVersionTable.PSVersion.Minor -ge 5)){return (Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $Text -DateKind String)}
    return (Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $Text)
}
function ConvertFrom-TcImAnyTime {
    # A time as text or as a date (older PowerShell 7 parses ISO text into a local date) -> UTC DateTime or $null.
    param($V)
    if($null -eq $V){return $null}
    if($V -is [datetime]){if($V.Kind -eq [DateTimeKind]::Unspecified){return [datetime]::SpecifyKind($V,'Utc')};return $V.ToUniversalTime()}
    $t=([string]$V).Trim();if(-not $t){return $null}
    $m=[regex]::Match($t,'\s*GMT([+-])(\d{1,2})(?::?(\d\d))?$')
    if($m.Success){$t=$t.Substring(0,$m.Index)+' '+$m.Groups[1].Value+$m.Groups[2].Value.PadLeft(2,'0')+':'+$(if($m.Groups[3].Success){$m.Groups[3].Value}else{'00'})}
    $t=$t -replace '\s*(GMT|UTC)$',' +00:00'
    return (ConvertFrom-TcImTime $t)
}
function Get-TcImDomain {param([string]$Address) $a=([string]$Address).Trim().Trim('<','>');if($a -match '@([A-Za-z0-9.-]+)$'){return $Matches[1].ToLowerInvariant().TrimEnd('.')};return ''}
function Read-TcImJsonItems {
    # The items of a JSON export: a list, {items:[...]} (Google Reports API), or a list of such pages.
    param([string]$Path)
    $j=ConvertFrom-TcImJsonText ([IO.File]::ReadAllText($Path))
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($x in @($j)){if($null -eq $x){continue}
        if($x.PSObject.Properties['items'] -and $x.PSObject.Properties['kind']){foreach($i in @($x.items)){if($null -ne $i){$out.Add($i)}}}
        else{$out.Add($x)}}
    return $out.ToArray()
}
function Get-TcImCloudFormat {
    # '' when not one of the cloud exports.
    param([string]$Path,[string]$Ext,[string]$First)
    if($Ext -eq '.json'){
        $it=@();try{$it=@(Read-TcImJsonItems $Path | Select-Object -First 3)}catch{return ''}
        if(-not $it.Count){return ''}
        $a=$it[0]
        if((Get-TcImP $a 'eventType' $null) -and (Get-TcImP $a 'published' $null) -and (Get-TcImP $a 'actor' $null)){return 'okta-json'}
        $id=Get-TcImP $a 'id' $null
        if($null -ne $id -and $id -isnot [string] -and (Get-TcImP $id 'applicationName' $null) -and (Get-TcImP $a 'events' $null)){return 'google-reports-json'}
        if((Get-TcImP $a 'MailboxOwnerId' $null) -and $a.PSObject.Properties['Name'] -and ($a.PSObject.Properties['ForwardTo'] -or $a.PSObject.Properties['MoveToFolder'] -or $a.PSObject.Properties['RedirectTo'])){return 'exo-rules'}
        return ''}
    if($Ext -eq '.csv'){
        $h=@($First.Split(',') | ForEach-Object {$_.Trim().Trim('"')})
        if($h -contains 'Received' -and $h -contains 'SenderAddress' -and $h -contains 'RecipientAddress' -and $h -contains 'Status'){return 'exo-trace-csv'}
        if($h -contains 'MailboxOwnerId' -and $h -contains 'Name' -and ($h -contains 'ForwardTo' -or $h -contains 'MoveToFolder')){return 'exo-rules'}
        if(($h -contains 'Date' -or $h -contains 'Time') -and ($h -contains 'Event' -or $h -contains 'Event name') -and ($h -contains 'Actor' -or $h -contains 'User')){return 'google-console-csv'}}
    return ''
}
function Get-TcImCloudMap {
    param([string]$F)
    $m=@{'okta-json'=@(@('published','Time (UTC)'),@('eventType, outcome, displayMessage','What happened'),@('actor.alternateId','Account (and its organisation)'),@('client.ipAddress, geographicalContext','Address and place'),@('uuid','Where in the source'))
        'google-reports-json'=@(@('id.time','Time (UTC)'),@('id.applicationName, events[].name','What happened'),@('actor.email','Account (and its organisation)'),@('ipAddress','Address'),@('events[].parameters','Detail'),@('id.uniqueQualifier','Where in the source'))
        'google-console-csv'=@(@('Date','Time (with its offset)'),@('Event, Description','What happened'),@('Actor','Account (and its organisation)'),@('IP address','Address'))
        'exo-trace-csv'=@(@('Received','Time (UTC)'),@('SenderAddress, RecipientAddress, Subject','What happened'),@('Status, FromIP, ToIP','Detail and address'),@('MessageTraceId, MessageId','Where in the source'))
        'exo-rules'=@(@('(none)','Time the file was exported (rules have no times)'),@('MailboxOwnerId, Name','Mailbox and rule'),@('ForwardTo, RedirectTo, MoveToFolder, DeleteMessage, From, SubjectContainsWords','What the rule does'))}
    return @($m[$F])
}
function ConvertFrom-TcImCloudFile {
    # -> same shape as ConvertFrom-TcImFile; rows also carry Org (one domain, or several for message trace).
    param([string]$Path,[string]$Format,$ExportedUtc=$null,[string[]]$Tenants=@())
    $out=New-Object 'System.Collections.Generic.List[object]';$leaf=Split-Path -Leaf $Path;$bad=0;$firstBad='';$n=0
    $emit={param($Utc,[string]$Kind,[string]$Action,[string]$Detail,[string]$Account,[string]$Address,$Org,[string]$Ref,[string]$Raw)
        if($null -eq $Utc){$script:TcImCBad++;if(-not $script:TcImCFirst){$script:TcImCFirst=$Raw};return}
        $out.Add([pscustomobject]@{Utc=$Utc;Kind=$Kind;Action=$Action;Detail=$Detail;Account=$Account;Address=$Address;Level='';Tags=@();Ref=$Ref;Host='';Org=@(@($Org) | Where-Object {$_} | Select-Object -Unique)})}
    $script:TcImCBad=0;$script:TcImCFirst=''
    $place={param($g) (@([string](Get-TcImP $g 'city' ''),[string](Get-TcImP $g 'country' (Get-TcImP $g 'countryOrRegion' ''))) | Where-Object {$_}) -join ', '}
    switch($Format){
        'okta-json'{foreach($e in @(Read-TcImJsonItems $Path)){$n++
            $et=[string](Get-TcImP $e 'eventType' '');$oc=Get-TcImP $e 'outcome' $null;$res=[string](Get-TcImP $oc 'result' '');$why=[string](Get-TcImP $oc 'reason' '')
            $act=Get-TcImP $e 'actor' $null;$acct=[string](Get-TcImP $act 'alternateId' '');$cl=Get-TcImP $e 'client' $null;$ip=[string](Get-TcImP $cl 'ipAddress' '')
            $where=& $place (Get-TcImP $cl 'geographicalContext' $null)
            $kind=$(switch -regex ($et){'^user\.session\.start$'{$(if($res -eq 'SUCCESS'){'Cloud sign-in'}else{'Cloud sign-in failed'})}'^user\.authentication\.'{$(if($res -eq 'FAILURE' -or $res -eq 'DENY'){'Cloud sign-in failed'}else{'Cloud sign-in'})}'^(security\.threat|user\.risk|security\.)'{'Cloud risk detection'}'^app\.oauth2\.'{'App sign-in'}'^(user\.mfa|user\.account|user\.lifecycle|group\.|policy\.|application\.user_membership|system\.)'{'Cloud account change'}default{'Okta event'}})
            $tg=(@(@(Get-TcImP $e 'target' @()) | ForEach-Object {[string](Get-TcImP $_ 'displayName' (Get-TcImP $_ 'alternateId' ''))} | Where-Object {$_}) -join ', ')
            $line=$et+': '+$res+$(if($why){' ('+$why+')'}else{''})+$(if($tg -and $kind -ne 'Cloud sign-in' -and $kind -ne 'Cloud sign-in failed'){' - '+$tg}else{''})+$(if($where){' from '+$where}else{''})
            & $emit (ConvertFrom-TcImAnyTime (Get-TcImP $e 'published' $null)) $kind $line ([string](Get-TcImP $e 'displayMessage' '')) $acct $ip (Get-TcImDomain $acct) ($leaf+' event '+[string](Get-TcImP $e 'uuid' $n)) ([string](Get-TcImP $e 'published' ''))}}
        'google-reports-json'{foreach($a in @(Read-TcImJsonItems $Path)){$n++
            $id=Get-TcImP $a 'id' $null;$app=[string](Get-TcImP $id 'applicationName' '');$acct=[string](Get-TcImP (Get-TcImP $a 'actor' $null) 'email' '');$ip=[string](Get-TcImP $a 'ipAddress' '')
            $k=0
            foreach($ev in @(Get-TcImP $a 'events' @())){$k++;$nm=[string](Get-TcImP $ev 'name' '')
                $pa=(@(@(Get-TcImP $ev 'parameters' @()) | ForEach-Object {$v=$(if($_.PSObject.Properties['value']){[string]$_.value}elseif($_.PSObject.Properties['boolValue']){[string]$_.boolValue}elseif($_.PSObject.Properties['multiValue']){(@($_.multiValue)) -join '/'}elseif($_.PSObject.Properties['intValue']){[string]$_.intValue}else{''});[string]$_.name+': '+$v}) -join '; ')
                $kind=$(if($app -eq 'login'){switch -regex ($nm){'^login_success$'{'Cloud sign-in'}'^login_failure$'{'Cloud sign-in failed'}'suspicious|attack|risky|account_disabled'{'Cloud risk detection'}'^logout$'{'Cloud sign-out'}default{'Cloud account change'}}}elseif($app -eq 'token'){$(if($nm -eq 'authorize'){'App consent'}else{'App sign-in'})}elseif($app -eq 'admin'){'Cloud account change'}else{'Google Workspace event'})
                $who=$acct;if(-not $who){foreach($p in @(Get-TcImP $ev 'parameters' @())){if([string]$p.name -in 'affected_email_address','USER_EMAIL'){$who=[string](Get-TcImP $p 'value' '')}}}
                & $emit (ConvertFrom-TcImAnyTime (Get-TcImP $id 'time' $null)) $kind ($app+': '+$nm+$(if([string](Get-TcImP $ev 'type' '')){' ('+[string]$ev.type+')'}else{''})) $pa $who $ip (Get-TcImDomain $who) ($leaf+' activity '+[string](Get-TcImP $id 'uniqueQualifier' $n)+' event '+$k) ([string](Get-TcImP $id 'time' ''))}}}
        'google-console-csv'{foreach($r in (Read-TcImCsv $Path)){$n++
            $tm=$(if($r.PSObject.Properties['Date']){[string]$r.Date}else{[string]$r.Time});$ev=$(if($r.PSObject.Properties['Event name']){[string]$r.'Event name'}else{[string]$r.Event})
            $acct=$(if($r.PSObject.Properties['Actor']){[string]$r.Actor}else{[string]$r.User});$ip=[string](Get-TcImP $r 'IP address' '');$ds=[string](Get-TcImP $r 'Description' '')
            $kind=$(switch -regex ($ev){'(?i)^(successful )?log ?in$|login success'{'Cloud sign-in'}'(?i)fail'{'Cloud sign-in failed'}'(?i)suspicious|attack|leaked|risky'{'Cloud risk detection'}'(?i)log ?out'{'Cloud sign-out'}default{'Cloud account change'}})
            & $emit (ConvertFrom-TcImAnyTime $tm) $kind ($ev+$(if($ds){': '+$ds}else{''})) '' $acct $ip (Get-TcImDomain $acct) ($leaf+' row '+$n) $tm}}
        'exo-trace-csv'{foreach($r in (Read-TcImCsv $Path)){$n++
            $from=[string]$r.SenderAddress;$to=@(([string]$r.RecipientAddress) -split '[;,]' | ForEach-Object {$_.Trim()} | Where-Object {$_})
            $orgs=@(@($from)+$to | ForEach-Object {Get-TcImDomain $_} | Where-Object {$_} | Select-Object -Unique)
            $out2=@($Tenants | Where-Object {$_ -eq (Get-TcImDomain $from)}).Count -gt 0
            $u=$null;$d=[datetime]::MinValue
            if([datetime]::TryParse([string]$r.Received,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal,[ref]$d)){$u=[datetime]::SpecifyKind($d,'Utc')}
            & $emit $u $(if($out2){'Mail sent'}else{'Mail received'}) ($(if($out2){'Sent to '+($to -join ', ')}else{'From '+$from+' to '+($to -join ', ')})+': "'+[string](Get-TcImP $r 'Subject' '')+'"') ((@(('Status: '+[string]$r.Status),$(if([string](Get-TcImP $r 'Size' '')){'Size: '+[string]$r.Size}else{''}),$(if([string](Get-TcImP $r 'MessageId' '')){'Message-ID: '+[string]$r.MessageId}else{''}),$(if([string](Get-TcImP $r 'ToIP' '')){'To IP: '+[string]$r.ToIP}else{''})) | Where-Object {$_}) -join '; ') $(if($out2){$from}else{($to | Select-Object -First 1)}) ([string](Get-TcImP $r 'FromIP' '')) $orgs ($leaf+' row '+$n+$(if([string](Get-TcImP $r 'MessageTraceId' '')){' (trace '+[string]$r.MessageTraceId+')'}else{''})) ([string]$r.Received)}}
        'exo-rules'{
            $rows=$(if([IO.Path]::GetExtension($Path).ToLowerInvariant() -eq '.json'){@(Read-TcImJsonItems $Path)}else{@(Read-TcImCsv $Path)})
            foreach($r in $rows){$n++
                $own=[string](Get-TcImP $r 'MailboxOwnerId' '');$nm=[string](Get-TcImP $r 'Name' '')
                $lst={param($v) (@(@($v) | ForEach-Object {[string]$_} | ForEach-Object {$_ -split ';'} | ForEach-Object {($_ -replace '^.*\[SMTP:([^\]]+)\].*$','$1' -replace '^(?i)smtp:','').Trim('"',' ')} | Where-Object {$_}))}
                $fw=@(& $lst (Get-TcImP $r 'ForwardTo' @()))+@(& $lst (Get-TcImP $r 'RedirectTo' @()))+@(& $lst (Get-TcImP $r 'ForwardAsAttachmentTo' @()))
                $outside=@($fw | Where-Object {$d=Get-TcImDomain $_;$d -and @($Tenants) -notcontains $d})
                $does=@()
                if(@(& $lst (Get-TcImP $r 'From' @())).Count){$does+=('from '+((& $lst $r.From) -join ', '))}
                if([string](Get-TcImP $r 'SubjectContainsWords' '')){$does+=('subject contains "'+((@($r.SubjectContainsWords)) -join '", "')+'"')}
                if($fw.Count){$does+=('forward to '+($fw -join ', '))}
                if([string](Get-TcImP $r 'MoveToFolder' '')){$does+=('move to '+(([string]$r.MoveToFolder) -replace '^.*:\\',''))}
                if([string](Get-TcImP $r 'DeleteMessage' '') -match '(?i)true'){$does+='delete'}
                if([string](Get-TcImP $r 'MarkAsRead' '') -match '(?i)true'){$does+='mark as read'}
                $en=[string](Get-TcImP $r 'Enabled' '')
                $det=(@($(if($outside.Count){'FORWARDS OUTSIDE THE ORGANISATION: '+($outside -join ', ')}else{''}),$(if($en){'Enabled: '+$en}else{''}),'As exported: rules have no times; this is when the file was exported, not when the rule was made (see the audit log)') | Where-Object {$_}) -join '; '
                & $emit $ExportedUtc 'Mailbox rule (as exported)' ('Rule "'+$nm+'" on '+$own+': '+$(if($does.Count){$does -join ', '}else{'no conditions or actions listed'})) $det $own '' (Get-TcImDomain $own) ($leaf+' rule '+$n+$(if([string](Get-TcImP $r 'Identity' '')){' ('+[string]$r.Identity+')'}else{''})) 'no export time'}}
    }
    return [pscustomobject]@{Rows=$out.ToArray();Bad=$script:TcImCBad;FirstBad=$script:TcImCFirst;Total=$n}
}
function Select-TcImMine {
    # Rows for this case: cloud rows by tenant domain (rows with no organisation stated are kept), others by computer.
    param($Rows,[string]$Me,[string[]]$Tenants)
    $t=@(@($Tenants) | ForEach-Object {([string]$_).ToLowerInvariant()} | Where-Object {$_})
    return @(@($Rows) | Where-Object {
        if($_.PSObject.Properties['Org']){$o=@($_.Org);if(-not $o.Count){$true}else{@($o | Where-Object {$t -contains $_}).Count -gt 0}}
        else{-not $_.Host -or -not $Me -or (Get-TcImShortHost $_.Host) -eq $Me}})
}
function Get-TcImTenantsFor {
    # The case's tenant domains: chosen on the Import screen, else the Microsoft 365 case's domain, else the mailbox's domain.
    param($C,[string]$Given='')
    $g=@(([string]$Given) -split '[\s,;]+' | ForEach-Object {$_.Trim().ToLowerInvariant().TrimEnd('.')} | Where-Object {$_})
    foreach($d in $g){if($d -notmatch '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'){throw ('Not a domain name: '+$d)}}
    if($g.Count){return [pscustomobject]@{Domains=$g;From='chosen on the Import screen'}}
    if([string](Get-TcCaseProp $C 'Kind' '') -in 'M365','Microsoft 365'){$d=([string](Get-TcCaseProp $C 'Computer' '')).ToLowerInvariant();if($d){return [pscustomobject]@{Domains=@($d);From='this case'}}}
    $mb=Get-TcImDomain ([string](Get-TcCaseProp $C 'Mailbox' ''));if($mb){return [pscustomobject]@{Domains=@($mb);From='this case''s mailbox'}}
    return [pscustomobject]@{Domains=@();From=''}
}
