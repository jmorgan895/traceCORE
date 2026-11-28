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
$script:TcM365Items=[ordered]@{signins='Sign-ins';dir='Directory changes';ual='Audit log: mailboxes';methods='Sign-in methods';apps='App permissions'}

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
