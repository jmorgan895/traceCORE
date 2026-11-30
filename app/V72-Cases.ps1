#requires -Version 5.1
# traceCORE 7.3 - clients, matters and cases.
#   Cases\clients.json                     the clients and their profiles (own IPs, banks, vendors, approvers, mail domains)
#   Cases\<matter>\case.json               a matter: the case-timeline folder of 7.2 (sources = matter inputs, with SHA-256)
#   Cases\<matter>\cases\<case>\case.json  one case inside the matter: a computer, a mailbox or a phone, and its runs
#   config\open-case.json                  the case that is open now (new runs and email checks are saved there)
# Data belongs to exactly one case or to its matter. Nothing here is shared between clients. Nothing is deleted.

Set-StrictMode -Version 2.0
$script:TcCasesHere=[IO.Path]::GetDirectoryName($PSCommandPath)
if(-not (Get-Command New-RcCase -ErrorAction SilentlyContinue)){. (Join-Path $script:TcCasesHere 'V72-Case.ps1')}
. (Join-Path $script:TcCasesHere 'V74-Custody.ps1')
. (Join-Path $script:TcCasesHere 'V74-Findings.ps1')
. (Join-Path $script:TcCasesHere 'V74-ItProfiles.ps1')
. (Join-Path $script:TcCasesHere 'V74-RemoteAudit.ps1')
. (Join-Path $script:TcCasesHere 'V74-Persistence.ps1')
. (Join-Path $script:TcCasesHere 'V74-Timeline.ps1')
. (Join-Path $script:TcCasesHere 'V75-WinArtifacts.ps1')
. (Join-Path $script:TcCasesHere 'V75-Exchange.ps1')
. (Join-Path $script:TcCasesHere 'V75-MacArtifacts.ps1')
. (Join-Path $script:TcCasesHere 'V74-Coverage.ps1')
. (Join-Path $script:TcCasesHere 'V74-LiveResponse.ps1')
. (Join-Path $script:TcCasesHere 'V74-Compromise.ps1')
. (Join-Path $script:TcCasesHere 'V74-Import.ps1')
. (Join-Path $script:TcCasesHere 'V74-RulePacks.ps1')
. (Join-Path $script:TcCasesHere 'V74-M365.ps1')

function Get-TcCasesRoot {
    $r=$(if($env:RAR_DATA -and (Test-Path -LiteralPath $env:RAR_DATA)){$env:RAR_DATA.TrimEnd('\','/')}else{$script:TcCasesHere})
    $c=Join-Path $r 'Cases';if(-not (Test-Path -LiteralPath $c)){[void](New-Item -ItemType Directory -Path $c -Force)};return $c
}
function Get-TcCaseProp {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N] -and $null -ne $O.$N){return $O.$N};return $D}
function Read-TcJsonFile {param([string]$Path) if(-not (Test-Path -LiteralPath $Path)){return $null};$t=[IO.File]::ReadAllText($Path,[Text.Encoding]::UTF8);if(-not $t.Trim()){return $null};return ($t | ConvertFrom-Json)}
function Write-TcJsonFile {param($Obj,[string]$Path) $t=(ConvertTo-Json -InputObject $Obj -Depth 8);if(Get-Command Write-TcStoreText -ErrorAction SilentlyContinue){Write-TcStoreText $Path $t;return};$d=Split-Path -Parent $Path;if(-not (Test-Path -LiteralPath $d)){[void](New-Item -ItemType Directory -Path $d -Force)};[IO.File]::WriteAllText($Path,$t,(New-Object Text.UTF8Encoding $false))}
function Get-TcWho {try{return [Security.Principal.WindowsIdentity]::GetCurrent().Name}catch{return [Environment]::UserName}}
function Get-TcSafeSlug {param([string]$Text) $s=($Text -replace '[^A-Za-z0-9]+','-').Trim('-');if(-not $s){$s='item'};if($s.Length -gt 50){$s=$s.Substring(0,50).Trim('-')};if(@('CON','PRN','AUX','NUL','COM1','COM2','COM3','COM4','COM5','COM6','COM7','COM8','COM9','LPT1','LPT2','LPT3','LPT4','LPT5','LPT6','LPT7','LPT8','LPT9') -contains $s.ToUpperInvariant()){$s=$s+'-item'};return $s}

# ---------------------------------------------------------------- clients
function Get-TcClients {
    $j=Read-TcJsonFile (Join-Path (Get-TcCasesRoot) 'clients.json')
    $out=New-Object 'System.Collections.Generic.List[object]'
    if($null -ne $j){foreach($c in $j){$out.Add($c)}}   # assigned first: PS 5.1 hands a JSON array back as one object
    return $out.ToArray()
}
function Save-TcClients {param([object[]]$Clients) Write-TcJsonFile @($Clients) (Join-Path (Get-TcCasesRoot) 'clients.json')}
function New-TcProfile {
    param($P)
    $f={param($n) $v=Get-TcCaseProp $P $n @();if($v -is [string]){$v=@($v -split '[;,\r\n]+' | ForEach-Object {$_.Trim()} | Where-Object {$_})};return @($v)}
    return [pscustomobject]@{OfficeIPs=@(& $f 'OfficeIPs');HomeIPs=@(& $f 'HomeIPs');Banks=@(& $f 'Banks');BankDomains=@(& $f 'BankDomains');Vendors=@(& $f 'Vendors');VendorDomains=@(& $f 'VendorDomains');Approvers=@(& $f 'Approvers');MailDomains=@(& $f 'MailDomains')}
}
function Invoke-UiCaseNewClient {
    param($A)
    $name=([string](Get-TcCaseProp $A 'Name' '')).Trim();if(-not $name){throw 'Enter the client''s name.'}
    $all=@(Get-TcClients);if(@($all | Where-Object {[string]$_.Name -eq $name}).Count){throw ('A client called '+$name+' already exists.')}
    $id=Get-TcSafeSlug $name;$i=1;$base=$id;while(@($all | Where-Object {[string]$_.Id -eq $id}).Count){$i++;$id=$base+'-'+$i}
    $c=[pscustomobject]@{Id=$id;Name=$name;Profile=(New-TcProfile (Get-TcCaseProp $A 'Profile' $null));Created=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');CreatedBy=(Get-TcWho)}
    Save-TcClients (@($all)+$c)
    return (Get-UiCasesTree)
}
function Invoke-UiCaseSaveProfile {
    param($A)
    $id=[string]$A.ClientId;$all=@(Get-TcClients);$found=$false
    foreach($c in $all){if([string]$c.Id -eq $id){$c.Profile=New-TcProfile $A.Profile;$found=$true}}
    if(-not $found){throw 'Client not found.'}
    Save-TcClients $all;return (Get-UiCasesTree)
}

# ---------------------------------------------------------------- matters (the 7.2 case-timeline folders)
function Get-TcSources {
    # The matter's inputs (sources.json). Safe on Windows PowerShell 5.1, which hands a JSON array back as one object.
    param([string]$MatterPath)
    $j=Read-TcJsonFile (Join-Path $MatterPath 'sources.json');$out=New-Object 'System.Collections.Generic.List[object]'
    foreach($x in @($j)){if($x -is [array]){foreach($y in $x){if($null -ne $y){$out.Add($y)}}}elseif($null -ne $x){$out.Add($x)}}
    return $out.ToArray()
}
function Invoke-UiCaseAssign {
    # Puts a matter made before 7.3 (no client) under a client.
    param($A)
    $m=Get-TcMatter ([string]$A.Matter);$cid=[string]$A.ClientId
    $client=@(Get-TcClients | Where-Object {[string]$_.Id -eq $cid});if(-not $client.Count){throw 'Client not found.'}
    $j=Read-TcJsonFile (Join-Path $m.Path 'case.json');$j | Add-Member -NotePropertyName ClientId -NotePropertyValue $cid -Force
    Write-TcJsonFile $j (Join-Path $m.Path 'case.json');Add-RcLog $m.Path 'case' ('Matter assigned to client '+[string]$client[0].Name)
    return (Get-UiCasesTree)
}
function Get-TcMatterDirs {
    $root=Get-TcCasesRoot
    return @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue | Where-Object {Test-Path -LiteralPath (Join-Path $_.FullName 'case.json')} | Sort-Object Name)
}
function Get-TcMatter {param([string]$Slug) $d=Join-Path (Get-TcCasesRoot) $Slug;if(-not (Test-Path -LiteralPath (Join-Path $d 'case.json'))){throw ('Matter not found: '+$Slug)};$m=Read-TcJsonFile (Join-Path $d 'case.json');$m | Add-Member -NotePropertyName Path -NotePropertyValue $d -Force;return $m}
function Invoke-UiCaseNewMatter {
    param($A)
    $cid=[string](Get-TcCaseProp $A 'ClientId' '');$client=@(Get-TcClients | Where-Object {[string]$_.Id -eq $cid});if(-not $client.Count){throw 'Choose the client first.'}
    $name=([string](Get-TcCaseProp $A 'Name' '')).Trim();if(-not $name){throw 'Enter a name for the matter.'}
    $from=[string](Get-TcCaseProp $A 'PeriodStart' '');$to=[string](Get-TcCaseProp $A 'PeriodEnd' '')
    if($from -and $to -and ($to -lt $from)){throw 'The end date is before the start date.'}
    $m=New-RcCase -Root (Get-TcCasesRoot) -Name $name -Organization ([string]$client[0].Name) -PeriodStart $from -PeriodEnd $to -TimeZone ([string](Get-TcCaseProp $A 'TimeZone' ''))
    $j=Read-TcJsonFile (Join-Path $m.Path 'case.json');$j | Add-Member -NotePropertyName ClientId -NotePropertyValue $cid -Force
    $auth=ConvertTo-TcAuthority $A $null
    if($auth.By -or $auth.How -or $auth.Scope){$j | Add-Member -NotePropertyName Authority -NotePropertyValue $auth -Force}
    Write-TcJsonFile $j (Join-Path $m.Path 'case.json')
    [void](Add-TcCustody $m.Path 'Matter created' ($name+' for '+[string]$client[0].Name) '')
    if($auth.By -or $auth.How -or $auth.Scope){[void](Add-TcCustody $m.Path 'Authority recorded' (Format-TcAuthorityText $auth) '')}
    $doc=[string](Get-TcCaseProp $A 'AuthDocPath' '');if($doc){[void](Invoke-UiCaseAttachAuth ([pscustomobject]@{Matter=(Split-Path -Leaf $m.Path);Path=$doc}))}
    return (Get-UiCasesTree)
}
function Invoke-UiCaseImport {
    # Matter input: copied into the matter with its fingerprint, original name, who and when (Add-RcSource of 7.2).
    param($A)
    $m=Get-TcMatter ([string]$A.Matter)
    $file=[string]$A.Path;if(-not $file){throw 'Choose a file.'}
    $type=[string](Get-TcCaseProp $A 'Type' 'Event')
    $existing=@(Get-TcSources $m.Path)
    $prefix=@{SignIn='B';Call='C';Document='D';Statement='S';Known='K';Event='E'}[$type];if(-not $prefix){$prefix='E'}
    $n=1;while(@($existing | Where-Object {[string]$_.Code -eq ($prefix+('{0:00}' -f $n))}).Count){$n++}
    $code=[string](Get-TcCaseProp $A 'Code' '');if(-not $code){$code=$prefix+('{0:00}' -f $n)}
    $desc=[string](Get-TcCaseProp $A 'Description' '');if(-not $desc){$desc=[IO.Path]::GetFileName($file)}
    [void](Add-RcSource -Case $m -File $file -Code $code -Type $type -Description $desc -ProvidedBy (Get-TcWho))
    return (Get-UiCasesTree)
}

# ---------------------------------------------------------------- cases inside a matter
function Get-TcCaseDir {param([string]$Matter,[string]$Case) return (Join-Path (Join-Path (Join-Path (Get-TcCasesRoot) $Matter) 'cases') $Case)}
function Get-TcCaseObj {param([string]$Matter,[string]$Case) $d=Get-TcCaseDir $Matter $Case;$c=Read-TcJsonFile (Join-Path $d 'case.json');if($null -eq $c){throw ('Case not found: '+$Case)};$c | Add-Member -NotePropertyName Path -NotePropertyValue $d -Force;return $c}
function Save-TcCaseObj {param($C) $copy=$C | Select-Object * -ExcludeProperty Path;Write-TcJsonFile $copy (Join-Path $C.Path 'case.json')}
function Invoke-UiCaseNewCase {
    param($A)
    $m=Get-TcMatter ([string]$A.Matter)
    $name=([string](Get-TcCaseProp $A 'Name' '')).Trim();if(-not $name){throw 'Enter a name for the case (for example the computer name).'}
    $kind=[string](Get-TcCaseProp $A 'Kind' 'Computer');if($kind -notin @('Computer','Mailbox','Phone','M365','Other')){$kind='Other'}
    $consent=ConvertTo-TcConsent $A   # checked before anything is created
    $mslug=Split-Path -Leaf $m.Path
    $slug=Get-TcSafeSlug $name;$base=$slug;$i=1;while(Test-Path -LiteralPath (Get-TcCaseDir $mslug $slug)){$i++;$slug=$base+'-'+$i}
    $d=Get-TcCaseDir $mslug $slug
    foreach($x in @('','runs','email','notes')){[void](New-Item -ItemType Directory -Force -Path (Join-Path $d $x))}
    $codes=@(Get-TcSources $m.Path | ForEach-Object {[string]$_.Code})
    $c=[pscustomobject]@{Id=$slug;Name=$name;Kind=$kind;Computer=([string](Get-TcCaseProp $A 'Computer' '')).Trim().ToUpperInvariant();WinUser=([string](Get-TcCaseProp $A 'WinUser' '')).Trim();Mailbox=([string](Get-TcCaseProp $A 'Mailbox' '')).Trim()
        Uses=@($codes);InMatterTimeline=$true;Runs=@();Created=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');CreatedBy=(Get-TcWho);Versions=(Get-TcVersions)}
    if($consent.Custodian -or $consent.Basis){$c | Add-Member -NotePropertyName Consent -NotePropertyValue $consent -Force}
    $c | Add-Member -NotePropertyName Path -NotePropertyValue $d -Force
    Save-TcCaseObj $c
    Add-RcLog $m.Path 'case' ('Case added: '+$name+' ('+$kind+')')
    [void](Add-TcCustody $d 'Case created' ($name+' ('+$kind+$(if($c.Computer){', computer '+$c.Computer}else{''})+$(if($c.Mailbox){', mailbox '+$c.Mailbox}else{''})+')') ('Matter authority: '+(Format-TcAuthorityText (Get-TcAuthority $m))))
    if($consent.Custodian -or $consent.Basis){[void](Add-TcCustody $d 'Consent recorded' (Format-TcConsentText $consent) '')}
    [void](Add-TcCustody $m.Path 'Case added' $name '')
    if([bool](Get-TcCaseProp $A 'Open' $true)){if(Get-Command Set-TcCaseLock -ErrorAction SilentlyContinue){$prev=Read-TcJsonFile (Get-TcOpenPath);if($null -ne $prev -and -not [bool](Get-TcCaseProp $prev 'ReadOnly' $false)){try{[void](Remove-TcCaseLock (Get-TcCaseObj ([string]$prev.Matter) ([string]$prev.Case)).Path)}catch{}};[void](Set-TcCaseLock $d -Replace)};Set-TcOpenCase $mslug $slug;[void](Add-TcCustody $d 'Case opened' ('on '+$env:COMPUTERNAME) '')}
    return (Get-UiCasesTree)
}
function Get-TcVersions {
    $app='7.3';$defs='base'
    try{$b=Read-TcJsonFile (Join-Path $script:TcCasesHere 'mail\mailintel-base.json');if($b){$defs=[string]$b.Version}}catch{}
    return [pscustomobject]@{App=$app;MailEngine='1.0.0';Definitions=$defs}
}
function Invoke-UiCaseSet {
    # Uses (which matter inputs the case is compared against) and InMatterTimeline.
    param($A)
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case)
    if($A.PSObject.Properties['Uses']){$c.Uses=@($A.Uses | ForEach-Object {[string]$_})}
    if($A.PSObject.Properties['InMatterTimeline']){$c.InMatterTimeline=[bool]$A.InMatterTimeline}
    Save-TcCaseObj $c;return (Get-UiCasesTree)
}

# ---------------------------------------------------------------- the open case
function Get-TcOpenPath {return (Join-Path $script:TcCasesHere 'config\open-case.json')}
function Set-TcOpenCase {param([string]$Matter,[string]$Case,[bool]$ReadOnly=$false,$LockedBy=$null) Write-TcJsonFile ([pscustomobject]@{Matter=$Matter;Case=$Case;Since=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');ReadOnly=$ReadOnly;LockedBy=$LockedBy}) (Get-TcOpenPath)}
function Get-TcOpenCase {
    $o=Read-TcJsonFile (Get-TcOpenPath);if($null -eq $o){return $null}
    # 7.5 H2a: a case opened read-only, or left open by another computer, takes no new runs
    if([bool](Get-TcCaseProp $o 'ReadOnly' $false) -or [bool](Get-TcCaseProp $o 'Blocked' $false)){return $null}
    try{$c=Get-TcCaseObj ([string]$o.Matter) ([string]$o.Case);$m=Get-TcMatter ([string]$o.Matter)}catch{return $null}
    $client=@(Get-TcClients | Where-Object {[string]$_.Id -eq [string](Get-TcCaseProp $m 'ClientId' '')})
    return [pscustomobject]@{Matter=[string]$o.Matter;Case=[string]$o.Case;CaseObj=$c;MatterObj=$m;Client=$(if($client.Count){$client[0]}else{$null})}
}
function Invoke-UiCaseOpen {
    # 7.5 H2a: Mode write (default) | readonly | takeover (Reason). When another window or computer has the case, nothing opens
    # and the tree carries Prompt for the examiner to choose.
    param($A)
    $script:TcStorePrompt=$null
    $mat=[string]$A.Matter;$cs=[string]$A.Case;$c=Get-TcCaseObj $mat $cs
    $mode=[string](Get-TcCaseProp $A 'Mode' 'write');$why=[string](Get-TcCaseProp $A 'Reason' '')
    if(Get-Command Open-TcCaseStore -ErrorAction SilentlyContinue){
        $prev=Read-TcJsonFile (Get-TcOpenPath)
        if($null -ne $prev -and -not ([string]$prev.Matter -eq $mat -and [string]$prev.Case -eq $cs) -and -not [bool](Get-TcCaseProp $prev 'ReadOnly' $false)){try{$pc=Get-TcCaseObj ([string]$prev.Matter) ([string]$prev.Case);[void](Remove-TcCaseLock $pc.Path)}catch{}}
        $r=Open-TcCaseStore $mat $cs $c.Path $mode $why
        if(-not $r.Opened){$script:TcStorePrompt=[pscustomobject]@{Matter=$mat;Case=$cs;Name=[string]$c.Name;State=$r.Lock.State;Computer=$r.Lock.Computer;User=$r.Lock.User;Opened=$r.Lock.Opened;Heartbeat=$r.Lock.Heartbeat};return (Get-UiCasesTree)}
        Set-TcOpenCase $mat $cs $r.ReadOnly $(if($r.ReadOnly){$r.Lock}else{$null})
        if($r.ReadOnly){if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Cases' ('Case opened read-only: '+$mat+'/'+$cs)};return (Get-UiCasesTree)}
    }else{Set-TcOpenCase $mat $cs}
    [void](Add-TcCustody $c.Path 'Case opened' ('on '+$env:COMPUTERNAME) '');Get-UiCasesTree
}
function Resume-TcOpenCase {
    # At start (the window asks for the cases): the case left open on this drive is checked against its lock.
    $script:TcStorePrompt=$null
    $o=Read-TcJsonFile (Get-TcOpenPath);if($null -eq $o -or [bool](Get-TcCaseProp $o 'ReadOnly' $false) -or -not (Get-Command Get-TcCaseLock -ErrorAction SilentlyContinue)){return}
    $c=$null;try{$c=Get-TcCaseObj ([string]$o.Matter) ([string]$o.Case)}catch{return}
    $s=Get-TcCaseLock $c.Path
    switch($s.State){
        'Mine' {if([bool](Get-TcCaseProp $o 'Blocked' $false)){Set-TcOpenCase ([string]$o.Matter) ([string]$o.Case)};[void](Update-TcCaseLockBeat $c.Path)}
        'Ended' {[void](Open-TcCaseStore ([string]$o.Matter) ([string]$o.Case) $c.Path 'write' '');Set-TcOpenCase ([string]$o.Matter) ([string]$o.Case)}
        'None' {[void](Open-TcCaseStore ([string]$o.Matter) ([string]$o.Case) $c.Path 'write' '');Set-TcOpenCase ([string]$o.Matter) ([string]$o.Case)}
        default {
            $v=ConvertTo-TcLockView $s
            if(-not [bool](Get-TcCaseProp $o 'Blocked' $false)){$o | Add-Member -NotePropertyName Blocked -NotePropertyValue $true -Force;Write-TcJsonFile $o (Get-TcOpenPath)}
            $script:TcStorePrompt=[pscustomobject]@{Matter=[string]$o.Matter;Case=[string]$o.Case;Name=[string]$c.Name;State=$v.State;Computer=$v.Computer;User=$v.User;Opened=$v.Opened;Heartbeat=$v.Heartbeat;AtStart=$true}
        }
    }
}
function Invoke-UiCaseClose {$script:TcStorePrompt=$null;if(Get-Command Get-TcStoreCheckPath -ErrorAction SilentlyContinue){$cp=Get-TcStoreCheckPath;if(Test-Path -LiteralPath $cp){Remove-Item -LiteralPath $cp -Force}};$oc=$null;try{$oc=Get-TcOpenCase}catch{};$p=Get-TcOpenPath;if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Force};if($null -ne $oc){[void](Add-TcCustody $oc.CaseObj.Path 'Case closed' ('on '+$env:COMPUTERNAME) '');if(Get-Command Remove-TcCaseLock -ErrorAction SilentlyContinue){[void](Remove-TcCaseLock $oc.CaseObj.Path)}};Get-UiCasesTree}

function Get-TcCaseProfileFile {
    # The open case's client profile as a file the email engine reads (written to the case's notes folder).
    $o=Get-TcOpenCase;if($null -eq $o -or $null -eq $o.Client){return ''}
    $p=Join-Path $o.CaseObj.Path 'notes\client-profile.json'
    Write-TcJsonFile $o.Client.Profile $p
    return $p
}
function Test-TcRunMatchesCase {
    # Returns '' when this computer and Windows user fit the open case, otherwise the reason (shown to the examiner).
    param($Open,[string]$Computer=$env:COMPUTERNAME)
    if($null -eq $Open){return ''}
    $want=[string]$Open.CaseObj.Computer
    if($want -and $Computer -and ($want -ne $Computer.ToUpperInvariant())){return ('The open case is for computer '+$want+', but this is '+$Computer+'.')}
    return ''
}

# ---------------------------------------------------------------- runs of a case
function Get-TcCaseRuns {
    param($C)
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($r in @(Get-TcCaseProp $C 'Runs' @())){$out.Add([pscustomobject]@{Kind=[string]$r.Kind;Name=[string]$r.Name;When=[string]$r.When;Status=[string]$r.Status;Path=[string]$r.Path;Linked=$true})}
    foreach($sub in @('runs','email','m365')){
        $d=Join-Path $C.Path $sub;if(-not (Test-Path -LiteralPath $d)){continue}
        foreach($f in @(Get-ChildItem -LiteralPath $d -Directory -ErrorAction SilentlyContinue | Where-Object {$_.Name -notlike '*.importing'} | Sort-Object Name -Descending)){
            $kind=$(if($sub -eq 'email'){'Email check'}elseif($sub -eq 'm365'){'Microsoft 365 collection'}elseif(Test-Path -LiteralPath (Join-Path $f.FullName 'manifest.json')){'Exchange package'}else{'Incident trace'});$status='';$name=$f.Name
            if($sub -eq 'email'){$rj=Join-Path $f.FullName 'report.json';if(Test-Path -LiteralPath $rj){try{$j=[IO.File]::ReadAllText($rj,[Text.Encoding]::UTF8) | ConvertFrom-Json;$name=[string]$j.Message.Subject;$status=[string]$j.Verdict.Label}catch{}}}
            else{$res=Join-Path $f.FullName 'result.json';if(Test-Path -LiteralPath $res){try{$status=[string](([IO.File]::ReadAllText($res) | ConvertFrom-Json).Status)}catch{}}}
            $pk=$null;if($kind -eq 'Exchange package'){try{$mj=[IO.File]::ReadAllText((Join-Path $f.FullName 'manifest.json')) | ConvertFrom-Json;$skip=@(@($mj.Coverage) | Where-Object {$null -ne $_ -and [string]$_.Status -ne 'collected'}).Count
                $pk=[pscustomobject]@{Os=[string]$mj.Source.Os;Device=[string]$mj.Source.Device;Account=[string]$mj.Source.Account;Examiner=[string]$mj.Acquisition.Examiner;Computer=[string]$mj.Acquisition.Computer;Files=@($mj.Files).Count;NotCollected=$skip}
                $status='Verified at import';$name=[string]$mj.Source.Device}catch{}}
            $out.Add([pscustomobject]@{Kind=$kind;Name=$name;When=$f.LastWriteTime.ToString('d MMM yyyy HH:mm');Status=$status;Path=$f.FullName;Linked=$false;Package=$pk})
        }
    }
    return $out.ToArray()
}
function Invoke-UiCaseLink {
    # Links an existing run folder (for example one made before 7.3 in Reports) to a case without moving it.
    param($A)
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case)
    $p=[string]$A.Path;if(-not (Test-Path -LiteralPath $p -PathType Container)){throw ('Folder not found: '+$p)}
    $runs=New-Object 'System.Collections.Generic.List[object]';foreach($r in @(Get-TcCaseProp $c 'Runs' @())){if([string]$r.Path -eq $p){throw 'That run is already linked to this case.'};$runs.Add($r)}
    $files=@(Get-ChildItem -LiteralPath $p -File -Recurse -ErrorAction SilentlyContinue | Where-Object {$_.Extension -in @('.zip','.pdf','.json')} | Sort-Object FullName | Select-Object -First 200)
    $sb=New-Object Text.StringBuilder;foreach($f in $files){[void]$sb.AppendLine($f.FullName.Substring($p.Length)+'|'+$f.Length)}
    $status='';$res=Join-Path $p 'result.json';if(Test-Path -LiteralPath $res){try{$status=[string](([IO.File]::ReadAllText($res) | ConvertFrom-Json).Status)}catch{}}
    $runs.Add([pscustomobject]@{Kind=[string](Get-TcCaseProp $A 'Kind' 'Incident trace');Name=(Split-Path -Leaf $p);When=(Get-Item -LiteralPath $p).LastWriteTime.ToString('d MMM yyyy HH:mm');Status=$status;Path=$p;Listing=(Get-RcHash $sb.ToString());LinkedBy=(Get-TcWho);LinkedOn=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')})
    $c.Runs=$runs.ToArray();Save-TcCaseObj $c
    [void](Add-TcCustody $c.Path 'Run linked' ($p+' (file listing '+(Get-RcHash $sb.ToString()).Substring(0,16).ToLowerInvariant()+')') 'Made before 7.3; linked, not moved')
    Add-RcLog (Split-Path (Split-Path $c.Path -Parent) -Parent) 'case' ('Run linked to '+$c.Name+': '+$p)
    return (Get-UiCasesTree)
}
function Invoke-UiCaseAddQuick {
    # A Quick check added to a case afterwards: copied in, marked as added later, fingerprints recorded.
    param($A)
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case)
    $src=[string]$A.Folder;if(-not (Test-Path -LiteralPath (Join-Path $src 'report.json'))){throw 'That is not an Email check report folder.'}
    $dest=Join-Path (Join-Path $c.Path 'email') (Split-Path -Leaf $src)
    if(Test-Path -LiteralPath $dest){throw 'This check is already in the case.'}
    Copy-Item -LiteralPath $src -Destination $dest -Recurse
    $note=[pscustomobject]@{AddedLater=$true;From=$src;AddedOn=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');AddedBy=(Get-TcWho)
        Files=@(Get-ChildItem -LiteralPath $dest -File | ForEach-Object {[pscustomobject]@{Name=$_.Name;SHA256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash}})}
    Write-TcJsonFile $note (Join-Path $dest 'added-later.json')
    [void](Add-TcCustody $c.Path 'Email check added later' ((Split-Path -Leaf $src)+'; '+(@($note.Files | ForEach-Object {$_.Name+' '+$_.SHA256.Substring(0,16).ToLowerInvariant()}) -join ', ')) 'Quick check added to the case')
    Add-RcLog (Split-Path (Split-Path $c.Path -Parent) -Parent) 'case' ('Quick check added to '+$c.Name+': '+(Split-Path -Leaf $src))
    return (Get-UiCasesTree)
}
function Get-UiCaseLegacy {
    # Run folders in Reports made before 7.3 that no case has linked yet (shown so they can be linked, never moved).
    $root=$(if($env:RAR_DATA -and (Test-Path -LiteralPath $env:RAR_DATA)){$env:RAR_DATA.TrimEnd('\','/')}else{$script:TcCasesHere})
    $rep=Join-Path $root 'Reports';$linked=@{}
    foreach($m in (Get-TcMatterDirs)){$cd=Join-Path $m.FullName 'cases';if(-not (Test-Path -LiteralPath $cd)){continue};foreach($k in @(Get-ChildItem -LiteralPath $cd -Directory)){$j=Read-TcJsonFile (Join-Path $k.FullName 'case.json');foreach($r in @(Get-TcCaseProp $j 'Runs' @())){$linked[[string]$r.Path]=$true}}}
    $out=New-Object 'System.Collections.Generic.List[object]'
    if(Test-Path -LiteralPath $rep){foreach($d in @(Get-ChildItem -LiteralPath $rep -Directory -ErrorAction SilentlyContinue | Where-Object {$_.Name -notlike '_*' -and $_.Name -notin @('Email','Preflight','Toolkit-Check')} | Sort-Object LastWriteTime -Descending)){if(-not $linked.ContainsKey($d.FullName)){$out.Add([pscustomobject]@{Name=$d.Name;Path=$d.FullName;When=$d.LastWriteTime.ToString('d MMM yyyy HH:mm')})}}}
    return [pscustomobject]@{Items=$out.ToArray()}
}

# ---------------------------------------------------------------- the tree for the Cases screen
function Get-UiCasesTree {
    if(-not (Get-Variable -Name TcStoreResumed -Scope Script -ErrorAction SilentlyContinue)){$script:TcStoreResumed=$true;try{Resume-TcOpenCase}catch{}}
    $clients=@(Get-TcClients);$open=Read-TcJsonFile (Get-TcOpenPath)
    $matters=New-Object 'System.Collections.Generic.List[object]'
    foreach($d in (Get-TcMatterDirs)){
        $m=Read-TcJsonFile (Join-Path $d.FullName 'case.json');$m | Add-Member -NotePropertyName Path -NotePropertyValue $d.FullName -Force
        $inputs=@(Get-TcSources $d.FullName | ForEach-Object {[pscustomobject]@{Code=[string]$_.Code;Description=[string]$_.Description;Type=[string]$_.Type;File=[string]$_.File;SHA256=[string]$_.SHA256;Added=[string]$_.Added;By=[string](Get-TcCaseProp $_ 'ProvidedBy' '');Records=[int](Get-TcCaseProp $_ 'Records' 0);Bytes=[long](Get-TcCaseProp $_ 'Bytes' 0)}})
        $cases=New-Object 'System.Collections.Generic.List[object]'
        $cd=Join-Path $d.FullName 'cases'
        if(Test-Path -LiteralPath $cd){foreach($k in @(Get-ChildItem -LiteralPath $cd -Directory | Sort-Object Name)){
            $c=Read-TcJsonFile (Join-Path $k.FullName 'case.json');if($null -eq $c){continue};$c | Add-Member -NotePropertyName Path -NotePropertyValue $k.FullName -Force
            $cu=Read-TcCustody $k.FullName;$tail=@($cu.Entries | Select-Object -Last 200)
            $cases.Add([pscustomobject]@{Id=[string]$c.Id;Name=[string]$c.Name;Kind=[string]$c.Kind;Computer=[string]$c.Computer;WinUser=[string]$c.WinUser;Mailbox=[string]$c.Mailbox;Uses=@(Get-TcCaseProp $c 'Uses' @());InMatterTimeline=[bool](Get-TcCaseProp $c 'InMatterTimeline' $true);Versions=(Get-TcCaseProp $c 'Versions' $null);Runs=@(Get-TcCaseRuns $c);Path=$k.FullName
                Consent=(Get-TcConsent $c);Block=(Get-TcCollectBlock $m $c);FindingsCount=@(Get-ChildItem -LiteralPath (Join-Path $k.FullName 'findings') -Filter 'F-*.json' -File -ErrorAction SilentlyContinue).Count;Custody=[pscustomobject]@{Ok=$cu.Ok;Count=$cu.Count;Problem=$cu.Problem;Entries=$tail}})
        }}
        $matters.Add([pscustomobject]@{Slug=$d.Name;Name=[string]$m.Name;ClientId=[string](Get-TcCaseProp $m 'ClientId' '');Organization=[string](Get-TcCaseProp $m 'Organization' '');PeriodStart=[string](Get-TcCaseProp $m 'PeriodStart' '');PeriodEnd=[string](Get-TcCaseProp $m 'PeriodEnd' '');TimeZone=[string](Get-TcCaseProp $m 'TimeZone' '');Inputs=$inputs;Cases=$cases.ToArray();Path=$d.FullName;Authority=(Get-TcAuthority $m);AuthOk=(Test-TcAuthorityComplete (Get-TcAuthority $m))})
    }
    $prompt=$null;if(Get-Variable -Name TcStorePrompt -Scope Script -ErrorAction SilentlyContinue){$prompt=$script:TcStorePrompt}
    $chk=$null;if($null -ne $open -and (Get-Command Get-TcStoreCheckPath -ErrorAction SilentlyContinue)){$x=Read-TcJsonFile (Get-TcStoreCheckPath);if($null -ne $x -and [string]$x.Matter -eq [string]$open.Matter -and [string]$x.Case -eq [string]$open.Case){$chk=$x}}
    return [pscustomobject]@{Clients=$clients;Matters=$matters.ToArray();Open=$open;Root=(Get-TcCasesRoot);Computer=$env:COMPUTERNAME;Prompt=$prompt;StoreCheck=$chk}
}
