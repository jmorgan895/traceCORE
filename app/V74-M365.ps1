# traceCORE 7.4 - Microsoft 365 collection for a "Microsoft 365 tenant" case. READ ONLY.
#
# The client's administrator signs in with a device code to the Elemental-owned "traceCORE Reader" app (public client,
# no secret; its client ID is in addons\update-sources.json, M365ClientId). The sign-in (access and refresh token) is
# held in this process's memory only: never written to disk, logs, cases or diagnostics, and forgotten on sign-out or
# when traceCORE closes. Collection runs mail\tcm365.py in the background into <case>\m365\<stamp>\ and writes
# progress.json; when it ends, every file is hashed into an acquisition record that is added to the custody log once.
# The timeline build turns the files into records (Add-TcCaseM365).

$script:TcM365=@{}
$script:TcM365Proc=@{}
$script:TcM365Items=[ordered]@{signins='Sign-ins';dir='Directory changes';ual='Audit log: mailboxes';methods='Sign-in methods';apps='App permissions';risk='Risky users and risk detections';ca='Conditional Access policies';nisi='Other sign-ins (non-interactive, apps)'}

function Get-TcM3P {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N] -and $null -ne $O.$N){return $O.$N};return $D}
function Get-TcM365Cfg {
    $s=Get-TcUpdSources
    return [pscustomobject]@{ClientId=[string](Get-TcM3P $s 'M365ClientId' '');Login=[string](Get-TcM3P $s 'M365Login' '');Graph=[string](Get-TcM3P $s 'M365Graph' '')}
}
function Get-TcM365Case {
    param($A)
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case)
    if(@('M365','Microsoft 365') -notcontains [string](Get-TcCaseProp $c 'Kind' '')){throw 'This case is not a Microsoft 365 tenant case. Make a new case and choose "A Microsoft 365 tenant".'}
    return $c
}
function Get-TcM365PyStart {
    param([string[]]$Arguments)
    $info=New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName=Get-TcPython
    $all=@('-B','-s',(Join-Path $script:TcMailHere 'mail\tcm365.py'))+$Arguments
    $info.Arguments=(($all | ForEach-Object {'"'+([string]$_).Replace('"','\"')+'"'}) -join ' ')
    $info.UseShellExecute=$false;$info.CreateNoWindow=$true
    $info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true;$info.RedirectStandardInput=$true
    $info.StandardOutputEncoding=[Text.Encoding]::UTF8
    $info.EnvironmentVariables['PYTHONIOENCODING']='utf-8';$info.EnvironmentVariables['PYTHONDONTWRITEBYTECODE']='1'
    $info.WorkingDirectory=Join-Path $script:TcMailHere 'mail'
    return $info
}
function Invoke-TcM365Py {
    # Runs tcm365.py and returns its JSON. Secrets (device code, tokens) go through standard input, never the command line.
    param([string[]]$Arguments,[string]$StdIn='',[int]$TimeoutSec=60)
    $p=[System.Diagnostics.Process]::Start((Get-TcM365PyStart $Arguments))
    try{
        $o=$p.StandardOutput.ReadToEndAsync();$e=$p.StandardError.ReadToEndAsync()
        if($StdIn){$p.StandardInput.Write($StdIn)};$p.StandardInput.Close()
        if(-not $p.WaitForExit($TimeoutSec*1000)){try{$p.Kill()}catch{};throw 'Microsoft 365 did not answer in time.'}
        $out=$o.Result;if(-not $out.Trim()){throw ('Microsoft 365 step failed: '+(([string]$e.Result) -split "`n" | Select-Object -Last 1))}
        return ($out | ConvertFrom-Json)
    }finally{$p.Dispose()}
}
function Get-TcM365Args {param([string[]]$More) $cfg=Get-TcM365Cfg;$a=@($More);if($cfg.Login){$a+=@('--login',$cfg.Login)};if($cfg.Graph){$a+=@('--graph',$cfg.Graph)};return $a}

# ---------------------------------------------------------------- sign-in (memory only)
function Invoke-UiM365Start {
    param($A)
    [void](Get-TcM365Case $A);$cfg=Get-TcM365Cfg
    if(-not $cfg.ClientId){throw 'Microsoft 365 sign-in is not set up in this build yet: the traceCORE Reader app has not been registered. See docs\M365.md, "Registering the traceCORE Reader app".'}
    $r=Invoke-TcM365Py (Get-TcM365Args @('start','--id',$cfg.ClientId)) '' 30
    if(-not [bool]$r.Ok){throw ('Microsoft did not start the sign-in: '+[string]$r.Message)}
    $script:TcM365=@{Device=[string]$r.DeviceCode}
    return [pscustomobject]@{UserCode=[string]$r.UserCode;Url=[string]$r.Url;Interval=[int]$r.Interval;ExpiresIn=[int]$r.ExpiresIn}
}
function Invoke-UiM365Poll {
    param($A)
    $cfg=Get-TcM365Cfg;$dev=[string]$script:TcM365['Device'];if(-not $dev){throw 'Start the sign-in first.'}
    $r=Invoke-TcM365Py (Get-TcM365Args @('poll','--id',$cfg.ClientId)) $dev 30
    if(-not [bool]$r.Ok){return [pscustomobject]@{Done=$false;State=[string]$r.State;Message=[string]$r.Message}}
    $script:TcM365=@{Token=[string]$r.Token;Refresh=[string]$r.Refresh;Expires=[datetime]::UtcNow.AddSeconds([int]$r.ExpiresIn-60);User=[string]$r.User;TenantId=[string]$r.TenantId;Scopes=@($r.Scopes);Since=[datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss')}
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Microsoft 365' ('Signed in as '+$r.User+' (tenant '+$r.TenantId+')')}
    return [pscustomobject]@{Done=$true;User=[string]$r.User;TenantId=[string]$r.TenantId;Scopes=@($r.Scopes)}
}
function Invoke-UiM365SignOut {param($A) $script:TcM365=@{};if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Microsoft 365' 'Signed out; the sign-in was forgotten'};return [pscustomobject]@{SignedIn=$false}}
function Get-TcM365Token {
    if(-not $script:TcM365['Token']){throw 'Sign in to the client''s tenant first.'}
    if([datetime]::UtcNow -ge [datetime]$script:TcM365['Expires']){
        $cfg=Get-TcM365Cfg;$r=Invoke-TcM365Py (Get-TcM365Args @('refresh','--id',$cfg.ClientId)) ([string]$script:TcM365['Refresh']) 30
        if(-not [bool]$r.Ok){$script:TcM365=@{};throw 'The sign-in has ended. Sign in again.'}
        $script:TcM365['Token']=[string]$r.Token;$script:TcM365['Refresh']=[string]$r.Refresh;$script:TcM365['Expires']=[datetime]::UtcNow.AddSeconds([int]$r.ExpiresIn-60)}
    return [string]$script:TcM365['Token']
}

# ---------------------------------------------------------------- collection (background)
function Get-TcM365Runs {param($C) $d=Join-Path $C.Path 'm365';if(-not (Test-Path -LiteralPath $d)){return @()};return @(Get-ChildItem -LiteralPath $d -Directory | Sort-Object Name -Descending)}
function Invoke-UiM365Collect {
    param($A)
    $c=Get-TcM365Case $A;$tok=Get-TcM365Token
    $items=@(@(Get-TcM3P $A 'Items' @()) | ForEach-Object {[string]$_} | Where-Object {$script:TcM365Items.Contains($_)})
    if(-not $items.Count){throw 'Choose at least one item to collect.'}
    $from=[string]$A.From;$to=[string]$A.To
    $d0=[datetime]::MinValue;$d1=[datetime]::MinValue
    if(-not [datetime]::TryParseExact($from,'yyyy-MM-dd',$null,'None',[ref]$d0) -or -not [datetime]::TryParseExact($to,'yyyy-MM-dd',$null,'None',[ref]$d1) -or $d1 -lt $d0){throw 'Choose a date range: From must be on or before To.'}
    if(@(Get-TcM365Runs $c | Where-Object {$p=Join-Path $_.FullName 'progress.json';(Test-Path -LiteralPath $p) -and [string](([IO.File]::ReadAllText($p) | ConvertFrom-Json).State) -eq 'running' -and $script:TcM365Proc.ContainsKey($_.FullName)}).Count){throw 'A collection is already running for this case.'}
    $domain=([string](Get-TcCaseProp $c 'Computer' '')).ToLowerInvariant()
    $confirm=[bool](Get-TcM3P $A 'OtherTenant' $false)
    $dir=Join-Path (Join-Path $c.Path 'm365') ((Get-Date).ToString('yyyyMMdd-HHmmss'));[void](New-Item -ItemType Directory -Force -Path $dir)
    $req=[pscustomobject]@{Items=$items;From=$from;To=$to;StartUtc=$d0.ToString('yyyy-MM-ddT00:00:00Z');EndUtc=$d1.ToString('yyyy-MM-ddT23:59:59Z');Domain=$domain;Examiner=(Get-TcCustodyWho);SignedInAs=[string]$script:TcM365['User'];TenantId=[string]$script:TcM365['TenantId'];Scopes=@($script:TcM365['Scopes']);StartedUtc=[datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss')}
    Write-TcJsonFile $req (Join-Path $dir 'request.json')
    $args2=Get-TcM365Args @('collect','--out',$dir,'--items',($items -join ','),'--start',$req.StartUtc,'--end',$req.EndUtc,'--domain',$(if($confirm){''}else{$domain}))
    $w=[string](Get-TcM3P $A 'UalWait' '');if($w){$args2+=@('--ual-wait',$w)};$pl=[string](Get-TcM3P $A 'UalPoll' '');if($pl){$args2+=@('--ual-poll',$pl)}
    $p=[System.Diagnostics.Process]::Start((Get-TcM365PyStart $args2))
    $p.StandardInput.Write($tok);$p.StandardInput.Close()
    $script:TcM365Proc[$dir]=$p
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Microsoft 365' ('Collection started: '+($items -join ', ')+', '+$from+' to '+$to)}
    return [pscustomobject]@{Run=(Split-Path -Leaf $dir);Items=$items}
}
function Complete-TcM365Run {
    # Once a collection has ended: hash every file into an acquisition record (once) and add it to the custody log.
    param($C,[string]$Dir)
    $pg=Join-Path $Dir 'progress.json';if(-not (Test-Path -LiteralPath $pg)){return}
    $p=[IO.File]::ReadAllText($pg) | ConvertFrom-Json;$st=[string]$p.State
    $proc=$script:TcM365Proc[$Dir]
    if($st -eq 'running'){if($null -ne $proc -and $proc.HasExited){$st='failed';$p.State='failed';$p | Add-Member -NotePropertyName Message -NotePropertyValue 'The collection stopped unexpectedly.' -Force;[IO.File]::WriteAllText($pg,(ConvertTo-Json -InputObject $p -Depth 6))}else{return}}
    if($null -ne $proc){try{$proc.Dispose()}catch{};[void]$script:TcM365Proc.Remove($Dir)}
    if(Test-Path -LiteralPath (Join-Path $Dir 'acquisitions.jsonl')){return}
    $req=$null;$rq=Join-Path $Dir 'request.json';if(Test-Path -LiteralPath $rq){$req=[IO.File]::ReadAllText($rq) | ConvertFrom-Json}
    $files=@(Get-ChildItem -LiteralPath $Dir -File | Where-Object {$_.Name -ne 'acquisitions.jsonl' -and $_.Name -notlike '*.tmp'} | Sort-Object Name | ForEach-Object {[pscustomobject]@{File=('m365\'+(Split-Path -Leaf $Dir)+'\'+$_.Name);Sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}})
    $counts=[ordered]@{};$notes=New-Object 'System.Collections.Generic.List[string]'
    foreach($k in @($script:TcM365Items.Keys)){$it=Get-TcM3P $p.Items $k $null;if($null -eq $it){continue};$counts[$k]=[int]$it.Count;if([string]$it.State -ne 'ok'){$notes.Add(($script:TcM365Items[$k]+': '+$(if([string]$it.Note){[string]$it.Note}else{[string]$it.State})))}}
    if([string](Get-TcM3P $p 'Message' '')){$notes.Add([string]$p.Message)}
    $ten=Get-TcM3P $p 'Tenant' $null
    $acq=[pscustomobject]@{Id=('M365-'+(Split-Path -Leaf $Dir).Replace('-',''));Kind='Microsoft 365 collection';Method=('Read only: Microsoft Graph, signed in as '+[string](Get-TcM3P $req 'SignedInAs' '')+' with '+((@(Get-TcM3P $req 'Scopes' @())) -join ', ')+'; nothing in the tenant was changed')
        Tool=('traceCORE tcm365.py (SHA-256 '+((Get-FileHash -LiteralPath (Join-Path $script:TcMailHere 'mail\tcm365.py') -Algorithm SHA256).Hash.Substring(0,16).ToLowerInvariant())+')')
        Computer=$(if($null -ne $ten){[string]$ten.Name+' ('+((@($ten.Domains)) -join ', ')+')'}else{[string](Get-TcM3P $req 'Domain' '')});Operator=[string](Get-TcM3P $req 'Examiner' '');StartUtc=[string](Get-TcM3P $p 'Started' '');EndUtc=[string](Get-TcM3P $p 'Ended' ([datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss')))
        Range=([string](Get-TcM3P $req 'From' '')+' to '+[string](Get-TcM3P $req 'To' ''));TenantId=[string](Get-TcM3P $ten 'TenantId' (Get-TcM3P $req 'TenantId' ''));Result=$st;Counts=[pscustomobject]$counts;Notes=$notes.ToArray();Files=$files;ChangedThePc=$false}
    Add-TcAcquisition $Dir $acq
    [void](Sync-TcAcquisitions $C)
}
function Get-UiM365Status {
    param($A)
    $c=Get-TcM365Case $A
    foreach($d in @(Get-TcM365Runs $c)){try{Complete-TcM365Run $c $d.FullName}catch{}}
    $runs=@(Get-TcM365Runs $c | ForEach-Object {$d=$_.FullName;$pg=Join-Path $d 'progress.json';$p=$null;if(Test-Path -LiteralPath $pg){try{$p=[IO.File]::ReadAllText($pg) | ConvertFrom-Json}catch{}}
        $rq=$null;$rf=Join-Path $d 'request.json';if(Test-Path -LiteralPath $rf){$rq=[IO.File]::ReadAllText($rf) | ConvertFrom-Json}
        $ac=@(Read-TcAcquisitions $d)
        [pscustomobject]@{Run=$_.Name;State=[string](Get-TcM3P $p 'State' 'starting');Message=[string](Get-TcM3P $p 'Message' '');From=[string](Get-TcM3P $rq 'From' '');To=[string](Get-TcM3P $rq 'To' '');Examiner=[string](Get-TcM3P $rq 'Examiner' '');Started=[string](Get-TcM3P $rq 'StartedUtc' '')
            Items=@(@(Get-TcM3P $rq 'Items' @()) | ForEach-Object {$k=[string]$_;$it=Get-TcM3P (Get-TcM3P $p 'Items' $null) $k $null;[pscustomobject]@{Id=$k;Name=$script:TcM365Items[$k];State=[string](Get-TcM3P $it 'State' 'waiting');Count=[int](Get-TcM3P $it 'Count' 0);Note=[string](Get-TcM3P $it 'Note' '')}})
            Acquisition=$(if($ac.Count){[string]$ac[-1].Id}else{''});ListSha256=$(if($ac.Count){Get-TcSha256Text ((@($ac[-1].Files | ForEach-Object {[string]$_.File+' '+[string]$_.Sha256})) -join "`n")}else{''})}})
    $in=[bool]$script:TcM365['Token']
    $m=Get-TcMatter ([string]$A.Matter)
    return [pscustomobject]@{Json=(ConvertTo-Json -Depth 8 -InputObject ([pscustomobject]@{CaseName=[string]$c.Name;Domain=([string](Get-TcCaseProp $c 'Computer' '')).ToLowerInvariant();PeriodStart=[string](Get-TcM3P $m 'PeriodStart' '');PeriodEnd=[string](Get-TcM3P $m 'PeriodEnd' '')
        SignedIn=$in;User=$(if($in){[string]$script:TcM365['User']}else{''});TenantId=$(if($in){[string]$script:TcM365['TenantId']}else{''});Scopes=$(if($in){@($script:TcM365['Scopes'])}else{@()});Ready=[bool](Get-TcM365Cfg).ClientId;Runs=$runs}))}
}

# ---------------------------------------------------------------- timeline
function Get-TcM365Utc {param([string]$T) $o=[DateTimeOffset]::MinValue;if([DateTimeOffset]::TryParse($T,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal,[ref]$o)){return $o.UtcDateTime};return $null}
function ConvertFrom-TcM365Run {
    # One collection folder -> timeline records.
    param($M,[string]$Dir)
    $out=New-Object 'System.Collections.Generic.List[object]';$run=Split-Path -Leaf $Dir;$code='Microsoft 365 '+$run
    $rd={param([string]$f) $p=Join-Path $Dir $f;if(Test-Path -LiteralPath $p){try{return ([IO.File]::ReadAllText($p) | ConvertFrom-Json)}catch{}};return $null}
    $add={param($u,[string]$k,[string]$a,[string]$d,[string]$ref,[string]$acct,[string]$addr) if($null -ne $u){$out.Add((New-TcTlRec $M $u $k $a $d $code $ref 'second' $acct $addr))}}
    foreach($s in @(& $rd 'signins.json')){if($null -eq $s){continue}
        $ok=([int](Get-TcM3P (Get-TcM3P $s 'status' $null) 'errorCode' 0) -eq 0);$loc=Get-TcM3P $s 'location' $null
        $where=(@([string](Get-TcM3P $loc 'city' ''),[string](Get-TcM3P $loc 'countryOrRegion' '')) | Where-Object {$_}) -join ', '
        $mfa=$(if([string](Get-TcM3P $s 'authenticationRequirement' '') -eq 'multiFactorAuthentication'){'multi-factor'}else{'password only'})
        $det=(@(('App: '+[string]$s.appDisplayName),('Client: '+[string](Get-TcM3P $s 'clientAppUsed' '')),('Sign-in: '+$mfa),('Risk: '+[string](Get-TcM3P $s 'riskLevelDuringSignIn' '')),$(if(-not $ok){'Failed: '+[string](Get-TcM3P (Get-TcM3P $s 'status' $null) 'failureReason' '')+' ('+[string]$s.status.errorCode+')'}else{''}),('Device: '+[string](Get-TcM3P (Get-TcM3P $s 'deviceDetail' $null) 'operatingSystem' '')+' '+[string](Get-TcM3P (Get-TcM3P $s 'deviceDetail' $null) 'browser' ''))) | Where-Object {$_}) -join '; '
        & $add (Get-TcM365Utc ([string]$s.createdDateTime)) $(if($ok){'Cloud sign-in'}else{'Cloud sign-in failed'}) ($(if($ok){'Signed in to '}else{'Failed sign-in to '})+[string]$s.appDisplayName+$(if($where){' from '+$where}else{''})) $det ('signins.json id '+[string]$s.id) ([string]$s.userPrincipalName) ([string](Get-TcM3P $s 'ipAddress' ''))}
    foreach($e in @(& $rd 'directory-audits.json')){if($null -eq $e){continue}
        $by=Get-TcM3P (Get-TcM3P $e 'initiatedBy' $null) 'user' $null;$byApp=Get-TcM3P (Get-TcM3P $e 'initiatedBy' $null) 'app' $null
        $tg=@(Get-TcM3P $e 'targetResources' @());$tn=(@($tg | ForEach-Object {$(if([string](Get-TcM3P $_ 'userPrincipalName' '')){[string]$_.userPrincipalName}else{[string](Get-TcM3P $_ 'displayName' '')})} | Where-Object {$_}) -join ', ')
        $mp=(@($tg | ForEach-Object {@(Get-TcM3P $_ 'modifiedProperties' @())} | ForEach-Object {[string]$_.displayName+': '+[string]$_.newValue}) -join '; ')
        $ad=(@(@(Get-TcM3P $e 'additionalDetails' @()) | ForEach-Object {[string]$_.key+': '+[string]$_.value}) -join '; ')
        $kind=$(if([string]$e.activityDisplayName -match '(?i)consent'){'App consent'}else{'Cloud account change'})
        & $add (Get-TcM365Utc ([string]$e.activityDateTime)) $kind ([string]$e.activityDisplayName+$(if($tn){': '+$tn}else{''})) ((@(('Result: '+[string](Get-TcM3P $e 'result' '')),$(if($byApp){'By app: '+[string](Get-TcM3P $byApp 'displayName' '')}else{''}),$ad,$mp) | Where-Object {$_}) -join '; ') ('directory-audits.json id '+[string]$e.id) ([string](Get-TcM3P $by 'userPrincipalName' '')) ([string](Get-TcM3P $by 'ipAddress' ''))}
    foreach($r in @(& $rd 'audit-log.json')){if($null -eq $r){continue}
        $op=[string]$r.operation;$pa=@{};foreach($x in @(Get-TcM3P (Get-TcM3P $r 'auditData' $null) 'Parameters' @())){$pa[[string]$x.Name]=[string]$x.Value}
        $kind=$(switch -regex ($op){'InboxRule'{'Mailbox rule changed'}'^Set-Mailbox$'{$(if($pa.ContainsKey('ForwardingSmtpAddress') -or $pa.ContainsKey('ForwardingAddress')){'Mailbox forwarding set'}else{'Mailbox changed'})}'Permission'{'Mailbox permission added'}default{'Mailbox audit'}})
        $act=$(switch($kind){'Mailbox rule changed'{$op+' "'+[string]$pa['Name']+'" on '+[string]$r.userPrincipalName}'Mailbox forwarding set'{'Forwarding set on '+[string]$pa['Identity']+' to '+(([string]$(if($pa.ContainsKey('ForwardingSmtpAddress')){$pa['ForwardingSmtpAddress']}else{$pa['ForwardingAddress']})) -replace '^(?i)smtp:','')}'Mailbox permission added'{[string]$pa['AccessRights']+' on '+[string]$pa['Identity']+' for '+$(if($pa.ContainsKey('User')){$pa['User']}else{$pa['Trustee']})}default{$op+' by '+[string]$r.userPrincipalName}})
        $det=(@($pa.Keys | Sort-Object | Where-Object {$_ -ne 'Name'} | ForEach-Object {$_+': '+$pa[$_]}) -join '; ')
        & $add (Get-TcM365Utc ([string]$r.createdDateTime)) $kind $act $det ('audit-log.json id '+[string]$r.id) ([string]$r.userPrincipalName) ([string](Get-TcM3P $r 'clientIp' ''))}
    # 7.5 G3: risk detections, the sign-ins people do not see (non-interactive, apps), and Conditional Access changes
    $rk=& $rd 'risk.json'
    foreach($x in @(Get-TcM3P $rk 'Detections' @())){if($null -eq $x){continue};$loc=Get-TcM3P $x 'location' $null
        $where=(@([string](Get-TcM3P $loc 'city' ''),[string](Get-TcM3P $loc 'countryOrRegion' '')) | Where-Object {$_}) -join ', '
        & $add (Get-TcM365Utc ([string]$x.detectedDateTime)) 'Cloud risk detection' ('Risk detected for '+[string]$x.userPrincipalName+': '+[string](Get-TcM3P $x 'riskEventType' '')+$(if($where){' from '+$where}else{''})) ((@(('Level: '+[string](Get-TcM3P $x 'riskLevel' '')),('State: '+[string](Get-TcM3P $x 'riskState' '')),('Timing: '+[string](Get-TcM3P $x 'detectionTimingType' '')),('Source: '+[string](Get-TcM3P $x 'source' ''))) | Where-Object {$_ -notmatch ': $'}) -join '; ') ('risk.json detection '+[string]$x.id) ([string]$x.userPrincipalName) ([string](Get-TcM3P $x 'ipAddress' ''))}
    $ot=& $rd 'signins-other.json'
    foreach($x in @(Get-TcM3P $ot 'NonInteractive' @())){if($null -eq $x){continue};$ok=([int](Get-TcM3P (Get-TcM3P $x 'status' $null) 'errorCode' 0) -eq 0)
        & $add (Get-TcM365Utc ([string]$x.createdDateTime)) $(if($ok){'Cloud sign-in (non-interactive)'}else{'Cloud sign-in failed (non-interactive)'}) ('Token used by '+[string](Get-TcM3P $x 'appDisplayName' '')+' for '+[string]$x.userPrincipalName) 'Non-interactive: an app signed in with a token it already had (Microsoft Graph beta)' ('signins-other.json non-interactive '+[string]$x.id) ([string]$x.userPrincipalName) ([string](Get-TcM3P $x 'ipAddress' ''))}
    foreach($k in 'ServicePrincipal','ManagedIdentity'){foreach($x in @(Get-TcM3P $ot $k @())){if($null -eq $x){continue}
        & $add (Get-TcM365Utc ([string]$x.createdDateTime)) 'App sign-in' ([string](Get-TcM3P $x 'servicePrincipalName' 'An app')+' signed in as itself'+$(if([string](Get-TcM3P $x 'resourceDisplayName' '')){' to '+[string]$x.resourceDisplayName}else{''})) ((@(('App id: '+[string](Get-TcM3P $x 'appId' '')),('Kind: '+$(if($k -eq 'ServicePrincipal'){'service principal'}else{'managed identity'})),'Microsoft Graph beta') | Where-Object {$_}) -join '; ') ('signins-other.json '+$k+' '+[string]$x.id) '' ([string](Get-TcM3P $x 'ipAddress' ''))}}
    $ca=& $rd 'conditional-access.json'
    foreach($x in @(Get-TcM3P $ca 'Policies' @())){if($null -eq $x){continue}
        $md=[string](Get-TcM3P $x 'modifiedDateTime' '');$cd2=[string](Get-TcM3P $x 'createdDateTime' '')
        if($cd2){& $add (Get-TcM365Utc $cd2) 'Conditional Access policy' ('Policy created: '+[string]$x.displayName) ('State now: '+[string](Get-TcM3P $x 'state' '')) ('conditional-access.json policy '+[string]$x.id+' created') '' ''}
        if($md -and $md -ne $cd2){& $add (Get-TcM365Utc $md) 'Conditional Access policy' ('Policy last changed: '+[string]$x.displayName) ('State now: '+[string](Get-TcM3P $x 'state' '')+'; the policy file shows it as it is now, not what changed (see Directory changes for the change itself)') ('conditional-access.json policy '+[string]$x.id+' modified') '' ''}}
    $am=& $rd 'auth-methods.json'
    foreach($u in @(Get-TcM3P $am 'Users' @())){foreach($x in @(Get-TcM3P $u 'Methods' @())){$cd=[string](Get-TcM3P $x 'createdDateTime' '');if(-not $cd){continue}
        $ty=([string](Get-TcM3P $x '@odata.type' '')) -replace '^#microsoft\.graph\.','' -replace 'AuthenticationMethod$',''
        & $add (Get-TcM365Utc $cd) 'Sign-in method registered' ($ty+' registered for '+[string]$u.UserPrincipalName+$(if([string](Get-TcM3P $x 'displayName' '')){': '+[string]$x.displayName}else{''})) ('Method id '+[string]$x.id) ('auth-methods.json '+[string]$u.UserPrincipalName+' '+[string]$x.id) ([string]$u.UserPrincipalName) ''}}
    return $out.ToArray()
}
function Add-TcCaseM365 {
    param($M,$C)
    if(@('M365','Microsoft 365') -notcontains [string](Get-TcCaseProp $C 'Kind' '')){return @()}
    $comp=[string](Get-TcCaseProp $C 'Computer' '')
    $res=New-Object 'System.Collections.Generic.List[object]'
    foreach($d in @(Get-TcM365Runs $C | Sort-Object Name)){$recs=@(ConvertFrom-TcM365Run $M $d.FullName)
        $res.Add([pscustomobject]@{Collection=$d.Name;Records=@(Add-RcCollected $M $comp ('m365-'+$d.Name) ('Microsoft 365 collection '+$d.Name) $recs).Count})}
    return $res.ToArray()
}

# ---------------------------------------------------------------------------------------------- compromise check
# A "Microsoft 365 tenant" case gets its own three questions, worked out from the collections already in the case
# (nothing is read from the tenant again): Was this account used by someone else? How did they get in? Do they still
# have access? Same model shape as the computer check (V74-Compromise), so the screen, findings and evidence pack work
# unchanged. Sign-in methods and app permissions are snapshots taken at collection, so "still registered" means
# "still there when collected".
function Read-TcM365Json {param([string]$Dir,[string]$F) $p=Join-Path $Dir $F;if(Test-Path -LiteralPath $p){try{$j=[IO.File]::ReadAllText($p) | ConvertFrom-Json;return $j}catch{}};return $null}
function Get-TcM365Data {
    # Every finished collection of the case merged: sign-ins, directory changes and audit records by id (newest run
    # wins), sign-in methods and app permissions from the newest run that collected them, and what each item covered.
    param($C)
    $si=[ordered]@{};$da=[ordered]@{};$ua=[ordered]@{};$am=$null;$ap=$null;$amRun='';$apRun='';$tn=$null
    $cov=@{signins=@();dir=@();ual=@();methods=@();apps=@();risk=@();ca=@();nisi=@()};$gaps=New-Object 'System.Collections.Generic.List[string]';$runs=New-Object 'System.Collections.Generic.List[string]'
    foreach($d in @(Get-TcM365Runs $C | Sort-Object Name)){
        $p=Read-TcM365Json $d.FullName 'progress.json';$rq=Read-TcM365Json $d.FullName 'request.json'
        if($null -eq $p -or @('done','stopped','failed') -notcontains [string](Get-TcM3P $p 'State' '')){continue}
        $runs.Add($d.Name);$t=Read-TcM365Json $d.FullName 'tenant.json';if($null -ne $t){$tn=$t}
        $its=Get-TcM3P $p 'Items' $null
        foreach($k in @($script:TcM365Items.Keys)){$x=Get-TcM3P $its $k $null;if($null -eq $x){continue}
            if([string](Get-TcM3P $x 'State' '') -eq 'ok'){$cov[$k]=@($cov[$k])+@(,@([string](Get-TcM3P $rq 'From' ''),[string](Get-TcM3P $rq 'To' ''),$d.Name))}
            elseif([string](Get-TcM3P $x 'Note' '')){$gaps.Add($script:TcM365Items[$k]+': '+[string]$x.Note)}}
        foreach($s in @(Read-TcM365Json $d.FullName 'signins.json')){if($null -ne $s -and [string](Get-TcM3P $s 'id' '')){$s | Add-Member -NotePropertyName TcRun -NotePropertyValue $d.Name -Force;$si[[string]$s.id]=$s}}
        foreach($s in @(Read-TcM365Json $d.FullName 'directory-audits.json')){if($null -ne $s -and [string](Get-TcM3P $s 'id' '')){$s | Add-Member -NotePropertyName TcRun -NotePropertyValue $d.Name -Force;$da[[string]$s.id]=$s}}
        foreach($s in @(Read-TcM365Json $d.FullName 'audit-log.json')){if($null -ne $s -and [string](Get-TcM3P $s 'id' '')){$s | Add-Member -NotePropertyName TcRun -NotePropertyValue $d.Name -Force;$ua[[string]$s.id]=$s}}
        $x=Read-TcM365Json $d.FullName 'auth-methods.json';if($null -ne $x){$am=$x;$amRun=$d.Name}
        $x=Read-TcM365Json $d.FullName 'app-permissions.json';if($null -ne $x){$ap=$x;$apRun=$d.Name}}
    return [pscustomobject]@{Runs=$runs.ToArray();SignIns=@($si.Values);Dir=@($da.Values);Ual=@($ua.Values);Methods=$am;MethodsRun=$amRun;Apps=$ap;AppsRun=$apRun;Tenant=$tn;Cover=$cov;Gaps=@($gaps | Select-Object -Unique)}
}
function Get-TcM365CompromiseModel {
    param($C,$M)
    $tz=Get-RcTz $M;$zw=Get-RcZoneWord $tz
    $from=[string](Get-TcM3P $M 'PeriodStart' '');$to=[string](Get-TcM3P $M 'PeriodEnd' '')
    $w0=$(if($from){$from+' 00:00:00'}else{'0000'});$w1=$(if($to){$to+' 23:59:59'}else{'9999'})
    $loc={param($u) if($null -eq $u){return ''};return [TimeZoneInfo]::ConvertTimeFromUtc([datetime]::SpecifyKind($u,[DateTimeKind]::Utc),$tz).ToString('yyyy-MM-dd HH:mm:ss')}
    $inWin={param([string]$t) $t -and $t -ge $w0 -and $t -le $w1}
    $D=Get-TcM365Data $C;$noRun=($D.Runs.Count -eq 0)
    $domains=@(@(Get-TcM3P $D.Tenant 'Domains' @()) | ForEach-Object {([string]$_).ToLowerInvariant()});$dom=([string](Get-TcCaseProp $C 'Computer' '')).ToLowerInvariant();if($dom -and $domains -notcontains $dom){$domains+=$dom}
    $isOutside={param([string]$a) $a=($a -replace '^(?i)smtp:','').Trim().ToLowerInvariant();if($a -notmatch '@(.+)$'){return $false};$h=$Matches[1];return -not @($domains | Where-Object {$h -eq $_ -or $h.EndsWith('.'+$_)}).Count}
    # timeline records of these collections, to link the evidence
    $recBy=@{};$rp=Join-Path $M.Path 'records.csv'
    if(Test-Path -LiteralPath $rp){foreach($r in @(Import-Csv -LiteralPath $rp | Where-Object {[string]$_.SourceCode -like 'Microsoft 365 *'})){$recBy[([string]$r.SourceCode).Substring(14)+'|'+[string]$r.SourceRef]=[string]$r.RecordId}}
    $refOf={param([string]$run,[string]$sref) $k=$run+'|'+$sref;if($recBy.ContainsKey($k)){return 'timeline:'+$recBy[$k]};return ''}
    $ev=@{};$n=[ref]0
    $add={param([string]$When,[string]$What,[string]$Detail,[string]$Src,[string]$Title,[string]$Why,$Rows,[string]$FalseAlarm,[string]$Open,[string]$Ref)
        $n.Value++;$id='e'+$n.Value
        $ev[$id]=[pscustomobject]@{Id=$id;When=$When;What=$What;Detail=$Detail;Src=$Src;Title=$Title;Why=$Why;Rows=@($Rows | Where-Object {$null -ne $_ -and [string]$_[1]});False=$FalseAlarm;Open=$(if($Ref){$Open}else{'m365'});Ref=$Ref};return $id}
    # client profile addresses
    $known=@();try{$cl=@(Get-TcClients | Where-Object {[string]$_.Id -eq [string](Get-TcM3P $M 'ClientId' '')})[0];if($null -ne $cl){$pf=Get-TcM3P $cl 'Profile' $null;$known=@(@(Get-TcM3P $pf 'OfficeIPs' @())+@(Get-TcM3P $pf 'HomeIPs' @()) | ForEach-Object {([string]$_).Trim()} | Where-Object {$_})}}catch{}
    $ipKnown={param([string]$ip) foreach($k in $known){if($ip -eq $k -or ($k.EndsWith('.') -and $ip.StartsWith($k)) -or ($k -match '^(.+)\.\*$' -and $ip.StartsWith($Matches[1]+'.'))){return $true}};return $false}
    # sign-ins, oldest first, with local time and country
    $SI=@($D.SignIns | ForEach-Object {$u=Get-TcM365Utc ([string]$_.createdDateTime);$lo=Get-TcM3P $_ 'location' $null
        [pscustomobject]@{Raw=$_;Utc=$u;Local=(& $loc $u);Acct=([string]$_.userPrincipalName).ToLowerInvariant();Ip=[string](Get-TcM3P $_ 'ipAddress' '');Country=[string](Get-TcM3P $lo 'countryOrRegion' '');City=[string](Get-TcM3P $lo 'city' '')
            Ok=([int](Get-TcM3P (Get-TcM3P $_ 'status' $null) 'errorCode' 0) -eq 0);Code=[string](Get-TcM3P (Get-TcM3P $_ 'status' $null) 'errorCode' '');Reason=[string](Get-TcM3P (Get-TcM3P $_ 'status' $null) 'failureReason' '')
            Mfa=([string](Get-TcM3P $_ 'authenticationRequirement' '') -eq 'multiFactorAuthentication');Risk=[string](Get-TcM3P $_ 'riskLevelDuringSignIn' '');App=[string](Get-TcM3P $_ 'appDisplayName' '');Run=[string]$_.TcRun;Id=[string]$_.id}} | Where-Object {$null -ne $_.Utc} | Sort-Object Utc)
    $okBefore=@($SI | Where-Object {$_.Ok -and $_.Local -lt $w0})
    $okAll=@($SI | Where-Object {$_.Ok})
    $tenantC=@(@($okBefore | ForEach-Object {$_.Country} | Where-Object {$_} | Group-Object | Sort-Object Count -Descending | ForEach-Object {$_.Name}) | Select-Object -First 3)
    if(-not $tenantC.Count){$tenantC=@(@($okAll | ForEach-Object {$_.Country} | Where-Object {$_} | Group-Object | Sort-Object Count -Descending | ForEach-Object {$_.Name}) | Select-Object -First 1)}
    $usual={param($s) $mine=@($okBefore | Where-Object {$_.Acct -eq $s.Acct});$cs=@($mine | ForEach-Object {$_.Country} | Where-Object {$_} | Select-Object -Unique);if(-not $cs.Count){$cs=$tenantC}
        $ips=@($mine | ForEach-Object {$_.Ip});return [pscustomobject]@{Country=($cs -contains $s.Country -or -not $s.Country);Ip=($ips -contains $s.Ip -or (& $ipKnown $s.Ip));Base=$mine.Count}}
    $place={param($s) (@($s.City,$s.Country) | Where-Object {$_}) -join ', '}
    $susp=New-Object 'System.Collections.Generic.List[object]'
    foreach($s in @($okAll | Where-Object {& $inWin $_.Local})){$k=& $usual $s
        if($k.Ip){continue}
        $lvl=$(if(-not $k.Country){'likely'}elseif($s.Risk -eq 'high'){'possible'}else{''});if(-not $lvl){continue}
        $s | Add-Member -NotePropertyName Lvl -NotePropertyValue $lvl -Force;$s | Add-Member -NotePropertyName NewCountry -NotePropertyValue (-not $k.Country) -Force;$s | Add-Member -NotePropertyName Base -NotePropertyValue $k.Base -Force;$susp.Add($s)}
    $badIps=@($susp | ForEach-Object {$_.Ip} | Select-Object -Unique);$badAccts=@($susp | ForEach-Object {$_.Acct} | Select-Object -Unique)
    $afterBad={param([string]$acct,$u) return @($susp | Where-Object {(-not $acct -or $_.Acct -eq $acct.ToLowerInvariant()) -and $_.Utc -le $u -and ($u - $_.Utc).TotalHours -le 24}).Count -gt 0}
    $sRows={param($s) @(@('When ('+$zw+')',$s.Local),@('Account',$s.Acct),@('Address',($s.Ip+$(if(& $place $s){' ('+(& $place $s)+')'}else{''}))),@('App',$s.App),@('Sign-in',$(if($s.Mfa){'password and multi-factor'}else{'password only'})),@('Microsoft risk',$s.Risk),@('Result',$(if($s.Ok){'success'}else{$s.Reason+' ('+$s.Code+')'})),@('Collection',$s.Run))}
    # ------------------------------------------------------------------ changes that give a way back in
    $chg=New-Object 'System.Collections.Generic.List[object]'
    foreach($r in $D.Ual){$u=Get-TcM365Utc ([string]$r.createdDateTime);if($null -eq $u){continue};$op=[string]$r.operation;$pa=@{};foreach($x in @(Get-TcM3P (Get-TcM3P $r 'auditData' $null) 'Parameters' @())){$pa[[string]$x.Name]=[string]$x.Value}
        $ip=([string](Get-TcM3P $r 'clientIp' '')) -replace ':\d+$','';$by=([string]$r.userPrincipalName).ToLowerInvariant();$lt=& $loc $u
        $fromBad=($badIps -contains $ip) -or (& $afterBad $by $u);$sref='audit-log.json id '+[string]$r.id
        if($op -match 'InboxRule$' -and $op -ne 'Remove-InboxRule'){$fw=@('ForwardTo','RedirectTo','ForwardAsAttachmentTo' | Where-Object {$pa.ContainsKey($_)} | ForEach-Object {$pa[$_] -split '[;,]'} | ForEach-Object {$_.Trim()} | Where-Object {$_})
            $out=@($fw | Where-Object {& $isOutside $_});$hide=($pa['MoveToFolder'] -match '(?i)RSS|Archive|Conversation History|Deleted|Junk' -or $pa['DeleteMessage'] -eq 'True' -or $pa['MarkAsRead'] -eq 'True')
            $removed=@($D.Ual | Where-Object {$ru=Get-TcM365Utc ([string]$_.createdDateTime);[string]$_.operation -eq 'Remove-InboxRule' -and $null -ne $ru -and $ru -gt $u -and [string]$_.objectId -eq [string](Get-TcM3P $r 'objectId' '')}).Count
            if(-not $out.Count -and -not ($hide -and $fromBad)){continue};if(-not $fromBad -and -not (& $inWin $lt)){continue}
            $lvl=$(if($fromBad -and ($out.Count -or $hide)){'likely'}elseif($out.Count -and $hide){'likely'}else{'possible'});if($removed){$lvl='possible'}
            $chg.Add([pscustomobject]@{Kind='rule';Lvl=$lvl;Tech='T1114.003';Local=$lt;Acct=$by;Ip=$ip;FromBad=$fromBad;Removed=[bool]$removed;Name=[string]$pa['Name'];To=($out -join ', ');Hide=$hide
                What=('Inbox rule "'+[string]$pa['Name']+'"'+$(if($out.Count){' forwards to '+($out -join ', ')}else{' hides mail'})+' ('+$by+')');Detail=($op+' from '+$(if($ip){$ip}else{'an unknown address'})+$(if($pa['MoveToFolder']){'; moves mail to '+$pa['MoveToFolder']}else{''})+$(if($pa['From']){'; mail from '+$pa['From']}else{''})+$(if($pa['MarkAsRead'] -eq 'True'){'; marks it read'}else{''}))
                Rows=@(@('When ('+$zw+')',$lt),@('Mailbox',$by),@('Rule name',[string]$pa['Name']),@('Forward to',($out -join ', ')),@('Move to',[string]$pa['MoveToFolder']),@('Only mail from',[string]$pa['From']),@('Set from address',$ip),@('Removed later',$(if($removed){'yes, a Remove-InboxRule follows'}else{'no removal in the audit log'})));Run=[string]$r.TcRun;SRef=$sref})}
        elseif($op -eq 'Set-Mailbox' -and ($pa.ContainsKey('ForwardingSmtpAddress') -or $pa.ContainsKey('ForwardingAddress'))){$fa=($(if($pa.ContainsKey('ForwardingSmtpAddress')){$pa['ForwardingSmtpAddress']}else{$pa['ForwardingAddress']})) -replace '^(?i)smtp:',''
            if(-not $fa -or -not (& $isOutside $fa)){continue};if(-not $fromBad -and -not (& $inWin $lt)){continue};$id=[string]$pa['Identity']
            $chg.Add([pscustomobject]@{Kind='fwd';Lvl=$(if($fromBad){'likely'}else{'possible'});Tech='T1114.003';Local=$lt;Acct=$by;Ip=$ip;FromBad=$fromBad;Removed=$false;Name=$id;To=$fa;Hide=$false
                What=('Mailbox forwarding of '+$id+' to '+$fa);Detail=('Set-Mailbox from '+$(if($ip){$ip}else{'an unknown address'})+' by '+$by+$(if($pa['DeliverToMailboxAndForward'] -eq 'True'){'; a copy stays in the mailbox'}else{'; no copy is kept'}))
                Rows=@(@('When ('+$zw+')',$lt),@('Mailbox',$id),@('Forward to',$fa),@('Set by',$by),@('Set from address',$ip));Run=[string]$r.TcRun;SRef=$sref})}
        elseif($op -match '^Add-(Mailbox|Recipient)Permission$'){$who=([string]$(if($pa.ContainsKey('User')){$pa['User']}else{$pa['Trustee']})).ToLowerInvariant();$id=[string]$pa['Identity']
            if(-not $fromBad -and -not @($susp | Where-Object {$_.Acct -eq $who -and $_.Utc -le $u}).Count){continue}
            $chg.Add([pscustomobject]@{Kind='perm';Lvl=$(if($fromBad){'likely'}else{'possible'});Tech='T1098.002';Local=$lt;Acct=$by;Ip=$ip;FromBad=$fromBad;Removed=$false;Name=$id;To=$who;Hide=$false
                What=([string]$pa['AccessRights']+' on '+$id+' given to '+$who);Detail=($op+' from '+$(if($ip){$ip}else{'an unknown address'})+' by '+$by)
                Rows=@(@('When ('+$zw+')',$lt),@('Mailbox',$id),@('Right',[string]$pa['AccessRights']),@('Given to',$who),@('Given by',$by),@('From address',$ip));Run=[string]$r.TcRun;SRef=$sref})}}
    # sign-in methods added after a suspicious sign-in, from the newest snapshot (still there when collected)
    foreach($u0 in @(Get-TcM3P $D.Methods 'Users' @())){$upn=([string]$u0.UserPrincipalName).ToLowerInvariant()
        foreach($x in @(Get-TcM3P $u0 'Methods' @())){$cd=Get-TcM365Utc ([string](Get-TcM3P $x 'createdDateTime' ''));if($null -eq $cd){continue};$lt=& $loc $cd
            $near=& $afterBad $upn $cd;if(-not $near -and -not ($badAccts -contains $upn -and (& $inWin $lt))){continue}
            $ty=([string](Get-TcM3P $x '@odata.type' '')) -replace '^#microsoft\.graph\.','' -replace 'AuthenticationMethod$','';$tyw=@{microsoftAuthenticator='Authenticator';phone='Phone number';fido2='Security key';email='Email';softwareOath='Authenticator code';windowsHelloForBusiness='Windows Hello'}[$ty];if(-not $tyw){$tyw=$ty}
            $dn=[string](Get-TcM3P $x 'displayName' '');if(-not $dn){$dn=[string](Get-TcM3P $x 'phoneNumber' '')}
            $first=@($susp | Where-Object {$_.Acct -eq $upn -and $_.Utc -le $cd} | Select-Object -Last 1)
            $mins=$(if($first.Count){[int][Math]::Floor(($cd-$first[0].Utc).TotalMinutes)}else{-1})
            $chg.Add([pscustomobject]@{Kind='mfa';Lvl=$(if($near){'confirmed'}else{'likely'});Tech='T1098.005';Local=$lt;Acct=$upn;Ip='';FromBad=$near;Removed=$false;Name=$dn;To=$tyw;Hide=$false
                What=($tyw+' added: '+$(if($dn){$dn}else{'(no name)'}));Detail=($tyw+' registered for '+$upn+$(if($mins -ge 0){', '+$mins+' min after the sign-in from '+(& $place $first[0])}else{''})+'; still registered when collected')
                Rows=@(@('When ('+$zw+')',$lt),@('Account',$upn),@('Method',$tyw),@('Device or number',$dn),@('After the suspicious sign-in',$(if($mins -ge 0){[string]$mins+' min'}else{''})),@('Still registered','yes, at collection '+$D.MethodsRun));Run=$D.MethodsRun;SRef=('auth-methods.json '+[string]$u0.UserPrincipalName+' '+[string]$x.id)})}}
    # app permissions still granted, given in the window or after a suspicious sign-in
    $apps=Get-TcM3P $D.Apps 'Apps' $null;$users=@{};foreach($u0 in @(Get-TcM3P $D.Methods 'Users' @())){$users[[string]$u0.Id]=[string]$u0.UserPrincipalName}
    foreach($g in @(Get-TcM3P $D.Apps 'Grants' @())){$sc=@(([string](Get-TcM3P $g 'scope' '')).Split(' ') | Where-Object {$_});$risky=@($sc | Where-Object {$_ -match '^(Mail\.|MailboxSettings\.ReadWrite|Files\.|Sites\.|Contacts\.ReadWrite|User\.ReadWrite|Directory\.ReadWrite|full_access_as_user|EWS\.|IMAP\.|SMTP\.)'})
        if(-not $risky.Count){continue};$spId=[string](Get-TcM3P $g 'clientId' '');$sp=Get-TcM3P $apps $spId $null;$an=[string](Get-TcM3P $sp 'displayName' $spId)
        $cons=@($D.Dir | Where-Object {[string]$_.activityDisplayName -match '(?i)consent' -and @(@(Get-TcM3P $_ 'targetResources' @()) | Where-Object {[string](Get-TcM3P $_ 'id' '') -eq $spId -or [string](Get-TcM3P $_ 'displayName' '') -eq $an}).Count} | Select-Object -First 1)
        $cu=$null;$cip='';$cby='';if($cons.Count){$cu=Get-TcM365Utc ([string]$cons[0].activityDateTime);$ib=Get-TcM3P (Get-TcM3P $cons[0] 'initiatedBy' $null) 'user' $null;$cip=[string](Get-TcM3P $ib 'ipAddress' '');$cby=([string](Get-TcM3P $ib 'userPrincipalName' '')).ToLowerInvariant()}
        if($null -eq $cu){$cu=Get-TcM365Utc ([string](Get-TcM3P $sp 'createdDateTime' ''))}
        $lt=& $loc $cu;$who=$(if([string]$g.consentType -eq 'AllPrincipals'){'everyone in the organisation (admin consent)'}else{[string]$users[[string](Get-TcM3P $g 'principalId' '')]})
        $fromBad=($cip -and $badIps -contains $cip) -or ($null -ne $cu -and (& $afterBad $cby $cu));if(-not $fromBad -and -not (& $inWin $lt)){continue}
        $ver=$null -ne (Get-TcM3P (Get-TcM3P $sp 'verifiedPublisher' $null) 'displayName' $null)
        $chg.Add([pscustomobject]@{Kind='app';Lvl=$(if($fromBad){'confirmed'}else{'possible'});Tech='T1528';Local=$lt;Acct=$cby;Ip=$cip;FromBad=$fromBad;Removed=$false;Name=$an;To=($risky -join ' ');Hide=$false
            What=('App "'+$an+'" can '+$(if(@($risky | Where-Object {$_ -match 'Send'}).Count){'read and send'}else{'read'})+' mail'+$(if($who){' for '+$who}else{''}));Detail=('Permissions: '+($sc -join ' ')+'; publisher '+$(if($ver){'verified'}else{'not verified'})+'; still granted when collected')
            Rows=@(@('When ('+$zw+')',$lt),@('App',$an),@('Publisher',([string](Get-TcM3P $sp 'publisherName' '')+$(if($ver){' (verified)'}else{' (not verified)'}))),@('Permissions',($sc -join ', ')),@('For',$who),@('Consented by',$cby),@('From address',$cip),@('Still granted','yes, at collection '+$D.AppsRun));Run=$(if($cons.Count){[string]$cons[0].TcRun}else{$D.AppsRun});SRef=$(if($cons.Count){'directory-audits.json id '+[string]$cons[0].id}else{''})})}
    # a suspicious sign-in followed by a change from the same address or account is confirmed
    foreach($s in $susp){if(@($chg | Where-Object {$_.FromBad -and ($_.Ip -eq $s.Ip -or $_.Acct -eq $s.Acct)}).Count){$s.Lvl='confirmed'}}
    # ------------------------------------------------------------------ 1. used by someone else?
    $cvS=@($D.Cover.signins);$sCover=@($cvS | Where-Object {$_[0] -and $_[0] -le $from -and $_[1] -ge $to}).Count -gt 0
    $q1=New-Object 'System.Collections.Generic.List[string]';$q1Tech=New-Object 'System.Collections.Generic.List[string]';$q1V='clear'
    foreach($s in @($susp | Sort-Object @{e={$script:TcCxRank[$_.Lvl]};Descending=$true},Utc | Select-Object -First 6)){$q1Tech.Add('T1078.004')
        $why=$(if($s.NewCountry){'The account had not signed in from '+$(if($s.Country){$s.Country}else{'this country'})+' before the incident window'+$(if($s.Base){' ('+$s.Base+' earlier sign-ins collected)'}else{''})+', and the address is not one of the client''s office or home addresses.'}else{'Microsoft rated this sign-in high risk, from an address the account had not used before.'})+$(if($s.Lvl -eq 'confirmed'){' The same address or account then changed the account or mailbox.'}else{''})
        $q1.Add((& $add $s.Local ('Signed in from '+$(if(& $place $s){& $place $s}else{$s.Ip})+' as '+$s.Acct) ($s.Ip+' - '+$s.App+' - '+$(if($s.Mfa){'password and multi-factor'}else{'password only'})+$(if($s.Risk -and $s.Risk -ne 'none'){' - Microsoft risk: '+$s.Risk}else{''})) 'Microsoft 365 sign-ins' $(if($s.NewCountry){'Sign-in from a new country'}else{'High-risk sign-in from a new address'}) $why (& $sRows $s) 'The user was travelling, or uses a VPN that exits there. Ask them; travel is easy to confirm from their calendar or expenses.' 'timeline' (& $refOf $s.Run ('signins.json id '+$s.Id))))
        if($script:TcCxRank[$s.Lvl] -gt $script:TcCxRank[$q1V]){$q1V=$s.Lvl}}
    # repeated failures from an outside address with no success: an attempt
    $fails=@($SI | Where-Object {-not $_.Ok -and (& $inWin $_.Local) -and $_.Code -match '^(50126|50053|50055|50057|50074|500121|50076)$' -and -not (& $ipKnown $_.Ip)})
    $fg=@($fails | Group-Object Ip | Where-Object {$_.Count -ge 3 -and $badIps -notcontains $_.Name})
    foreach($g in @($fg | Select-Object -First 3)){$f0=$g.Group[0]
        $q1.Add((& $add $f0.Local ([string]$g.Count+' failed sign-ins from '+$(if(& $place $f0){& $place $f0}else{$g.Name})) ('To '+((@($g.Group | ForEach-Object {$_.Acct}) | Select-Object -Unique) -join ', ')+' - '+$f0.Reason+' ('+$f0.Code+'), none succeeded') 'Microsoft 365 sign-ins' 'Repeated failed sign-ins' 'Someone tried passwords from this address. None worked, so this is an attempt, not access.' (& $sRows $f0) 'The user mistyped an old password on a phone or app that keeps retrying. That would come from their usual address.' 'timeline' (& $refOf $f0.Run ('signins.json id '+$f0.Id))))
        if($script:TcCxRank[$q1V] -lt 2){$q1V='possible'}}
    $q1Limit=''
    if(-not $cvS.Count){$q1V=$(if($q1.Count){$q1V}else{'unknown'});$q1Limit=$(if(@($D.Gaps | Where-Object {$_ -like 'Sign-ins:*'}).Count){'sign-ins were not collected ('+(@($D.Gaps | Where-Object {$_ -like 'Sign-ins:*'})[0] -replace '^Sign-ins: ','')+').'}else{'sign-ins were not collected.'})}
    elseif(-not $sCover -and $q1V -eq 'clear'){$q1V='unknown';$q1Limit='the sign-ins collected do not cover the whole incident window (Microsoft keeps them 7 days, 30 with Entra ID P1).'}
    $top=@($susp | Sort-Object @{e={$script:TcCxRank[$_.Lvl]};Descending=$true},Utc | Select-Object -First 1)
    $q1Answer=$(switch($q1V){
        'confirmed'{'Yes. '+$top[0].Acct+' was signed into from '+$(if(& $place $top[0]){(& $place $top[0])+' ('+$top[0].Ip+')'}else{$top[0].Ip})+', '+$(if($top[0].NewCountry){'a country it had not signed in from before'}else{'a new address'})+$(if($top[0].Risk -eq 'high'){', rated high risk by Microsoft'}else{''})+', and the same address or account then changed the account or mailbox.'+$(if($susp.Count -gt 1){' '+($susp.Count-1)+' more below.'}else{''})}
        'likely'{'Probably. '+$top[0].Acct+' was signed into from '+$(if(& $place $top[0]){(& $place $top[0])+' ('+$top[0].Ip+')'}else{$top[0].Ip})+', a country it had not signed in from before.'}
        'possible'{'Maybe. '+$(if($top.Count){'A high-risk sign-in to '+$top[0].Acct+' from a new address.'}else{'Repeated failed sign-ins from outside addresses, but none succeeded.'})}
        'clear'{'No sign of it. Every sign-in in the incident window came from a country and address the account already used.'}
        default{'Can''t tell: '+$q1Limit}})
    if($q1V -eq 'unknown'){$q1Limit=''}
    # ------------------------------------------------------------------ 2. how did they get in?
    $q2=New-Object 'System.Collections.Generic.List[string]';$q2Tech=New-Object 'System.Collections.Generic.List[string]';$q2V='clear';$q2Bits=New-Object 'System.Collections.Generic.List[string]'
    foreach($s in @($susp | Select-Object -First 3)){
        $pre=@($SI | Where-Object {-not $_.Ok -and $_.Utc -lt $s.Utc -and ($s.Utc-$_.Utc).TotalHours -le 24 -and ($_.Ip -eq $s.Ip -or $_.Acct -eq $s.Acct) -and $_.Code -match '^(50126|50053|50055)$'})
        if($pre.Count){$mn=[int][Math]::Ceiling(($s.Utc-$pre[0].Utc).TotalMinutes);$q2Tech.Add('T1110.003')
            $q2.Add((& $add $pre[0].Local ([string]$pre.Count+' failed sign-in'+$(if($pre.Count -eq 1){''}else{'s'})+', then one that worked') ($pre[0].Reason+' ('+$pre[0].Code+'), '+$mn+' min before the sign-in from '+$(if(& $place $s){& $place $s}else{$s.Ip})) 'Microsoft 365 sign-ins' 'Failed sign-ins before success' 'Wrong passwords from the same address or account and then a success is how password guessing looks.' @(@('Failures',([string]$pre.Count+' in '+$mn+' min')),@('Code',($pre[0].Code+' '+$pre[0].Reason)),@('Address',$pre[0].Ip),@('Account',$s.Acct)) 'The user mistyped an old password on a new phone. That would come from their usual address, not a new country.' 'timeline' (& $refOf $pre[0].Run ('signins.json id '+$pre[0].Id))))
            $lv=$(if($pre.Count -ge 3){'likely'}else{'possible'});if($script:TcCxRank[$lv] -gt $script:TcCxRank[$q2V]){$q2V=$lv};$q2Bits.Add($(if($pre.Count -ge 3){'by guessing or reusing the password: '+$pre.Count+' failed sign-ins in '+$mn+' minutes before it worked'}else{'with the password, after '+$pre.Count+' failed try'}))}
        if($s.Mfa -and $s.Risk -match 'high|medium'){$q2Tech.Add('T1557')
            if($script:TcCxRank[$q2V] -lt 2){$q2V='possible'};$q2Bits.Add('multi-factor sign-in was passed from a new country, which a fake sign-in page that relays the code (adversary in the middle) also does')}
        elseif(-not $s.Mfa){$q2Tech.Add('T1078.004');if($script:TcCxRank[$q2V] -lt 2){$q2V='possible'};$q2Bits.Add('only a password was asked for: multi-factor was not required for this sign-in')}}
    $appsBad=@($chg | Where-Object {$_.Kind -eq 'app'})
    if($appsBad.Count -and -not $susp.Count){$q2Tech.Add('T1528');if($script:TcCxRank[$q2V] -lt 2){$q2V='possible'};$q2Bits.Add('a user gave an app access to their mail (consent phishing needs no password)')}
    $q2Limit='Microsoft does not record the password tried, and the mailbox''s messages were not collected, so a phishing email cannot be checked from here.'
    if($q2V -eq 'clear' -and $script:TcCxRank[$q1V] -ge 2){$q2V='unknown'}
    if($q2V -eq 'clear' -and $q1V -eq 'unknown'){$q2V='unknown'}
    $q2Answer=$(switch($q2V){'likely'{'Probably '+(($q2Bits | Select-Object -Unique) -join '; ')+'.'}'possible'{'Possibly '+(($q2Bits | Select-Object -Unique) -join '; ')+'.'}'clear'{'Nothing to explain: no sign that someone else signed in.'}default{'Can''t tell: '+$(if($script:TcCxRank[$q1V] -ge 2){'the sign-ins do not show how the password or sign-in was obtained.'}else{'sign-ins for the incident window were not collected.'})}})
    if($q2V -eq 'clear'){$q2Limit=''}
    # ------------------------------------------------------------------ 3. do they still have access?
    $q3=New-Object 'System.Collections.Generic.List[string]';$q3Tech=New-Object 'System.Collections.Generic.List[string]';$q3V='clear';$q3Bits=New-Object 'System.Collections.Generic.List[string]'
    $kTitle=@{mfa='New sign-in method after the suspicious sign-in';app='App with access to mail';rule='Inbox rule that forwards or hides mail';fwd='Mailbox forwarding to outside';perm='Mailbox permission added'}
    $kWhy=@{mfa='An attacker who gets in adds their own phone or key so they can come back after the password is changed. It was still on the account when collected.';app='An app that can read or send mail keeps working after the password is changed, until the consent is removed. It was still granted when collected.';rule='Forwarding mail outside and moving it where nobody looks is the usual set-up for invoice fraud. Nothing in the audit log shows it removed.';fwd='Every message is copied to an address outside the organisation.';perm='More mailboxes to read and send from.'}
    $kFalse=@{mfa='The user got a new phone that week. Ask which phone they use; their own phone model is easy to check.';app='A mail app the user really uses. Check the publisher and when it was added; it is unlikely to be consented right after a sign-in from a new country.';rule='The user forwards mail to a personal address on purpose. Ask them; a rule with a blank or dotted name that hides mail rarely is.';fwd='IT set it for a leaver or a shared inbox. IT would know.';perm='IT gave access to a shared mailbox. IT would know, and would not do it from a new country.'}
    $kSrc=@{mfa='Microsoft 365 sign-in methods';app='Microsoft 365 app permissions';rule='Microsoft 365 audit log';fwd='Microsoft 365 audit log';perm='Microsoft 365 audit log'}
    $order=@{mfa=0;app=1;rule=2;fwd=3;perm=4}
    foreach($c0 in @($chg | Sort-Object @{e={$order[$_.Kind]}},Local)){$q3Tech.Add($c0.Tech)
        $q3.Add((& $add $c0.Local $c0.What $c0.Detail $kSrc[$c0.Kind] $kTitle[$c0.Kind] $kWhy[$c0.Kind] @($c0.Rows) $kFalse[$c0.Kind] 'timeline' (& $refOf $c0.Run $c0.SRef)))
        if($script:TcCxRank[$c0.Lvl] -gt $script:TcCxRank[$q3V]){$q3V=$c0.Lvl}
        $q3Bits.Add($(switch($c0.Kind){'mfa'{'their '+$c0.To.ToLowerInvariant()+' '+$c0.Name+' is still on '+$c0.Acct}'app'{$c0.Name+' can still '+$(if($c0.To -match 'Send'){'read and send'}else{'read'})+' mail'}'rule'{'the rule "'+$c0.Name+'"'+$(if($c0.To){' forwards to '+$c0.To}else{' hides mail'})}'fwd'{$c0.Name+' forwards to '+$c0.To}'perm'{$c0.To+' has '+$c0.What.Split(' ')[0]+' on '+$c0.Name}}))}
    $have=@{};foreach($k in @('methods','apps','ual')){$have[$k]=@($D.Cover[$k]).Count -gt 0}
    $q3Limit=''
    $miss=@(@('methods','apps','ual') | Where-Object {-not $have[$_]} | ForEach-Object {$script:TcM365Items[$_]})
    if($q3V -eq 'clear' -and $miss.Count){$q3V='unknown';$q3Limit=(($miss -join ', ')+' '+$(if($miss.Count -eq 1){'was'}else{'were'})+' not collected.')}
    elseif($q3V -ne 'clear' -and $miss.Count){$q3Limit=(($miss -join ', ')+' '+$(if($miss.Count -eq 1){'was'}else{'were'})+' not collected, so there may be more.')}
    if($q3Bits.Count){$q3Bits[0]=$q3Bits[0].Substring(0,1).ToUpperInvariant()+$q3Bits[0].Substring(1)}
    $q3Answer=$(switch($q3V){'confirmed'{'Yes, at collection. '+((@($q3Bits) | Select-Object -First 3) -join '; ')+$(if($q3Bits.Count -gt 3){'; and '+($q3Bits.Count-3)+' more below.'}else{'.'})}'likely'{'Probably. '+((@($q3Bits) | Select-Object -First 3) -join '; ')+', and nothing shows '+$(if($q3Bits.Count -eq 1){'it'}else{'them'})+' removed.'}'possible'{'Maybe. '+((@($q3Bits) | Select-Object -First 3) -join '; ')+'.'}'clear'{'No sign of it. No sign-in method, app, forwarding or mailbox permission was added in the incident window or after a suspicious sign-in.'}default{'Can''t tell: '+$q3Limit}})
    if($q3V -eq 'unknown'){$q3Limit=''}
    # ------------------------------------------------------------------ overall, headline, what to do now
    $r1=$script:TcCxRank[$q1V];$r3=$script:TcCxRank[$q3V]
    $overall=$(if($r1 -ge $r3){$q1V}else{$q3V});if($q1V -eq 'clear' -and $q3V -eq 'clear'){$overall='clear'}elseif($r1 -le 1 -and $r3 -le 1 -and ($q1V -eq 'unknown' -or $q3V -eq 'unknown')){$overall='unknown'}
    $acct=$(if($top.Count){$top[0].Acct}elseif($chg.Count){@($chg)[0].Acct}else{''});$where=$(if($top.Count -and (& $place $top[0])){' from '+$top[0].City}else{''})
    $fwdAny=@($chg | Where-Object {@('rule','fwd') -contains $_.Kind -and $_.To}).Count -gt 0
    $headline=$(if($noRun){'No Microsoft 365 collection in this case yet.'}
        elseif($r1 -ge 3 -and $r3 -ge 3){'Someone else signed into '+$acct+$where+$(if($fwdAny){', set up forwarding of mail'}else{''})+', and can still get back in.'}
        elseif($r1 -ge 3){'Someone else signed into '+$acct+$where+$(if($q3V -eq 'clear'){'; no sign they kept a way back in.'}else{'.'})}
        elseif($r3 -ge 3){'Something in this tenant gives an outsider access to mail: check the evidence.'}
        elseif($r1 -ge 2 -or $r3 -ge 2){'There are signs someone else may have used an account; check the evidence.'}
        elseif($overall -eq 'clear'){'No sign that anyone else used an account in the incident window.'}
        else{'traceCORE can''t tell whether anyone else used an account: the records needed were not collected.'})
    $todo=New-Object 'System.Collections.Generic.List[object]'
    $addTodo={param([string]$Id,[string]$Title,[string]$Why,[string]$Part) $todo.Add(@($Id,$Title,$Why,$Part))}
    $bad=($r1 -ge 2 -or $r3 -ge 2);$accts=@(@($susp | ForEach-Object {$_.Acct})+@($chg | Where-Object {$_.FromBad} | ForEach-Object {$_.Acct}) | Where-Object {$_} | Select-Object -Unique)
    if($noRun){& $addTodo 'collect' 'Collect from Microsoft 365' 'Open Microsoft 365... from the case and collect sign-ins and the audit log as early as possible: Microsoft keeps sign-ins only 7 days (30 with Entra ID P1).' 'q1'}
    if($bad -and $accts.Count){& $addTodo 'revoke' ('Sign '+($accts -join ', ')+' out everywhere and reset the password') ('In the Microsoft 365 admin center: the user > Sign out of all sessions, then reset the password from a clean device. Do this first: it ends the attacker''s current sign-in.') 'q3'}
    $mf=@($chg | Where-Object {$_.Kind -eq 'mfa'});if($mf.Count){& $addTodo 'mfa' ('Remove the sign-in method'+$(if($mf.Count -gt 1){'s'}else{''})+' they added ('+((@($mf | ForEach-Object {$_.Name}) | Select-Object -Unique) -join ', ')+')') 'Entra admin center > Users > the user > Authentication methods. Keep the user''s own phone. Until it is removed, the attacker can sign in again with the new password.' 'q3'}
    if($appsBad.Count){& $addTodo 'app' ('Remove the consent to '+((@($appsBad | ForEach-Object {$_.Name}) | Select-Object -Unique) -join ', ')) 'Entra admin center > Enterprise applications > the app > Permissions or Delete. It keeps working after a password reset.' 'q3'}
    $rf=@($chg | Where-Object {@('rule','fwd','perm') -contains $_.Kind});if($rf.Count){& $addTodo 'rules' 'Remove the forwarding, rules and permissions they added' (((@($rf | ForEach-Object {$z=$_;$(switch($z.Kind){'rule'{'the inbox rule "'+$z.Name+'" on '+$z.Acct}'fwd'{'forwarding on '+$z.Name}'perm'{$z.To+' on '+$z.Name}})}) | Select-Object -Unique) -join '; ')+'. Exchange admin center for forwarding and permissions; Outlook > Rules for the rule.') 'q3'}
    if($bad -and $badIps.Count){& $addTodo 'block' ('Block '+($badIps -join ', ')+' and sign-ins from countries the client never uses') 'Conditional Access named location, if the client has Entra ID P1; otherwise ask Microsoft support or the client''s IT.' 'q1'}
    if($bad -and ($fwdAny -or ([string]$M.Name+' '+[string](Get-TcM3P $M 'Kind' '')) -match '(?i)fraud|wire|bank|ach|payment|invoice')){& $addTodo 'bank' 'Call the bank''s fraud line, and warn who pays or is paid by this mailbox' 'Forwarded and hidden email is how payment details get changed. Ask for a recall of any payment made since the first suspicious sign-in, and tell customers and vendors not to act on new bank details by email.' 'q2'}
    if($bad){& $addTodo 'pack' 'Export the evidence pack before anything is removed' 'From the Timeline. Microsoft keeps sign-ins for 7 to 30 days: the pack keeps them, with their SHA-256, for the case.' 'q1'
        & $addTodo 'pc' 'Check the computers these accounts use' 'If a fake sign-in page was used, the computer may be clean; if the password was taken by malware, it is not. Run the incident trace on each user''s computer in this matter.' 'q2'}
    else{if(-not $noRun){& $addTodo 'keep' 'Keep the evidence pack with the case' 'Export it from the Timeline so the result can be shown later, with what was and was not collected.' 'q1'}}
    if(@($D.Gaps | Where-Object {$_ -like 'Sign-ins:*P1*'}).Count){& $addTodo 'p1' 'Ask the client about Entra ID P1' 'Without it Microsoft gives no sign-in history through Graph and keeps only 7 days. With it, collect again: the sign-ins answer the first question.' 'q1'}
    $part={param([string]$Id,[string]$Q,[string]$V,[string]$Ans,[string]$Lim,$Tech,$Ids)
        [pscustomobject]@{Id=$Id;Q=$Q;V=$V;Answer=$Ans;Limit=$Lim;Tech=@(@($Tech | Select-Object -Unique) | ForEach-Object {,@($_,$script:TcCxTechName[$_])});Ev=@(@($Ids) | ForEach-Object {$ev[$_]} | Sort-Object @{e={if($_.When){$_.When}else{'9999'}}} | ForEach-Object {$_.Id})}}
    $parts=@((& $part 'q1' 'Was this account used by someone else?' $q1V $q1Answer $q1Limit $q1Tech $q1),(& $part 'q2' 'How did they get in?' $q2V $q2Answer $q2Limit $q2Tech $q2),(& $part 'q3' 'Do they still have access?' $q3V $q3Answer $q3Limit $q3Tech $q3))
    $used=@(@($script:TcM365Items.Keys) | Where-Object {@($D.Cover[$_]).Count} | ForEach-Object {([string]$script:TcM365Items[$_]).ToLowerInvariant()})
    $lastRun=$(if($D.Runs.Count){$D.Runs[-1]}else{''});$rng=$(if(@($D.Cover.signins).Count){' ('+@($D.Cover.signins)[-1][0]+' to '+@($D.Cover.signins)[-1][1]+')'}else{''})
    $gapList=@($D.Gaps);if($cvS.Count -and -not $sCover){$gapList+=@('Sign-ins: the collection does not cover the whole incident window')}
    $tech=@{};foreach($k in $script:TcCxTech.Keys){$tech[$k]=$script:TcCxTech[$k]}
    return [pscustomobject]@{Kind='M365';CaseName=[string]$C.Name;NoRun=$noRun;Run=$lastRun;Zone=$zw
        Scope=(@([string]$M.Name,$(if($from){'incident window '+$from+' to '+$to}else{'no incident window set'}),$(if($lastRun){'from Microsoft 365 collection '+$lastRun+$rng}else{'no Microsoft 365 collection yet'}),('times in '+$zw+' time')) | Where-Object {$_}) -join ' - '
        Overall=$overall;Headline=$headline;Basis=('Worked out from the Microsoft 365 collection'+$(if($D.Runs.Count -gt 1){'s ('+$D.Runs.Count+')'}else{''})+': '+$(if($used.Count){$used -join ', '}else{'nothing collected yet'})+'.')
        Gaps=$(if($gapList.Count){([string]$gapList.Count)+' gap'+$(if($gapList.Count -eq 1){''}else{'s'})+' lower the confidence: '+($gapList -join '; ')}else{'Every item was collected: see Microsoft 365'})
        Parts=$parts;Evidence=@($ev.Values | Sort-Object {[int]($_.Id.Substring(1))});Techs=$tech;Todo=$todo.ToArray();Done=(Read-TcCxTodo $C)}
}
function Get-TcM365PackRows {
    # One row per item of every collection, for the evidence pack's m365-collections.csv.
    param($C)
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($d in @(Get-TcM365Runs $C | Sort-Object Name)){$p=Read-TcM365Json $d.FullName 'progress.json';$rq=Read-TcM365Json $d.FullName 'request.json';$t=Read-TcM365Json $d.FullName 'tenant.json'
        $aq=@();try{$aq=@(Read-TcAcquisitions $d.FullName)}catch{}
        foreach($k in @($script:TcM365Items.Keys)){$x=Get-TcM3P (Get-TcM3P $p 'Items' $null) $k $null;if($null -eq $x){continue}
            $out.Add([pscustomobject]@{Collection=$d.Name;Acquisition=$(if($aq.Count){[string]$aq[0].Id}else{''});Tenant=([string](Get-TcM3P $t 'Name' '')+' '+[string](Get-TcM3P $t 'TenantId' '')).Trim();SignedInAs=[string](Get-TcM3P $rq 'SignedInAs' '');Examiner=[string](Get-TcM3P $rq 'Examiner' '')
                From=[string](Get-TcM3P $rq 'From' '');To=[string](Get-TcM3P $rq 'To' '');Item=[string]$script:TcM365Items[$k];State=[string](Get-TcM3P $x 'State' '');Count=[string](Get-TcM3P $x 'Count' '');Note=[string](Get-TcM3P $x 'Note' '');Run=[string](Get-TcM3P $p 'State' '')})}}
    return $out.ToArray()
}
