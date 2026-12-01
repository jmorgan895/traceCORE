#requires -Version 5.1
# traceCORE - clients (7.3 and later), matters and cases.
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
    $prefix=@{SignIn='B';Call='C';Document='D';Statement='S';Known='K';Event='E';Payment='P';EmailOriginal='M';DocVersion='V'}[$type];if(-not $prefix){$prefix='E'}
    $n=1;while(@($existing | Where-Object {[string]$_.Code -eq ($prefix+('{0:00}' -f $n))}).Count){$n++}
    $code=[string](Get-TcCaseProp $A 'Code' '');if(-not $code){$code=$prefix+('{0:00}' -f $n)}
    $desc=[string](Get-TcCaseProp $A 'Description' '');if(-not $desc){$desc=[IO.Path]::GetFileName($file)}
    $by=([string](Get-TcCaseProp $A 'ProvidedBy' '')).Trim();$on=([string](Get-TcCaseProp $A 'ProvidedOn' '')).Trim()
    $zone=[string](Get-TcCaseProp $A 'Zone' 'Case')
    $src=Add-RcSource -Case $m -File $file -Code $code -Type $type -Description $desc -Zone $zone -ProvidedBy $(if($by){$by}else{Get-TcWho}) -ProvidedOn $on
    $script:TcLastInput=[pscustomobject]@{Code=$code;Type=$type;Records=0;Found='';Notes=@()}
    # 7.5 H3b: email originals, document versions and payment CSVs are read at once (Python, a few seconds)
    if((Get-Command Test-TcInReadable -ErrorAction SilentlyContinue) -and (Test-TcInReadable $type $file)){
        $recs=@(Import-RcSource $m $code);$fx=Get-TcInFacts $m.Path $code
        $script:TcLastInput=[pscustomobject]@{Code=$code;Type=$type;Records=$recs.Count;Found=(Format-TcInFound $type $fx $recs.Count);Notes=@($(if($null -ne $fx){@($fx.Notes)}else{@()}))}
    }elseif([IO.Path]::GetExtension($file).ToLowerInvariant() -in @('.csv','.tsv','.txt','.xlsx') -and $type -ne 'Known'){
        # sign-in logs, phone records, statements as spreadsheets are read at once too (pictures and PDFs wait for Case timeline, where OCR is checked)
        try{$recs=@(Import-RcSource $m $code);$nc=@($recs | Where-Object {[string]$_.Checked -ne 'yes'}).Count
            $script:TcLastInput=[pscustomobject]@{Code=$code;Type=$type;Records=$recs.Count;Found=([string]$recs.Count+' records read'+$(if($nc){', '+$nc+' to check in Case timeline'}else{''}));Notes=@()}}
        catch{$script:TcLastInput=[pscustomobject]@{Code=$code;Type=$type;Records=0;Found='';Notes=@('Copied and fingerprinted, but not read yet: '+$_.Exception.Message+' Set its columns in Case timeline.')}}
    }
    return (Get-UiCasesTree)
}
function Invoke-UiMatterInput {
    # Import... > a matter input, with what was found in it (the new kinds are read straight away)
    param($A)
    [void](Invoke-UiCaseImport $A)
    $r=$script:TcLastInput
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject ([pscustomobject]@{Input=$r;Tree=(Get-UiCasesTree)}) -Depth 12)}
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
    # 7.5 H3a: what the case investigates (profile, questions, target), checked before anything is written
    $inv=$null;if($A.PSObject.Properties['Investigation'] -and $null -ne $A.Investigation -and (Get-Command ConvertTo-TcInvestigation -ErrorAction SilentlyContinue)){$inv=ConvertTo-TcInvestigation $A.Investigation $m $c;$c | Add-Member -NotePropertyName Investigation -NotePropertyValue $inv -Force}
    $c | Add-Member -NotePropertyName Path -NotePropertyValue $d -Force
    Save-TcCaseObj $c
    Add-RcLog $m.Path 'case' ('Case added: '+$name+' ('+$kind+')')
    [void](Add-TcCustody $d 'Case created' ($name+' ('+$kind+$(if($c.Computer){', computer '+$c.Computer}else{''})+$(if($c.Mailbox){', mailbox '+$c.Mailbox}else{''})+')') ('Matter authority: '+(Format-TcAuthorityText (Get-TcAuthority $m))))
    if($consent.Custodian -or $consent.Basis){[void](Add-TcCustody $d 'Consent recorded' (Format-TcConsentText $consent) '')}
    if($null -ne $inv){[void](Add-TcCustody $d 'Investigation set' (Format-TcInvestigation $inv) '')}
    [void](Add-TcCustody $m.Path 'Case added' $name '')
    # 7.5 H2b-2: with case encryption on, a new case is encrypted (it is sealed when it closes; at once if not opened)
    $enc=((Get-Command Test-TcCryptOn -ErrorAction SilentlyContinue) -and (Test-TcCryptOn) -and -not [bool](Get-TcCaseProp $A 'Plain' $false))
    if([bool](Get-TcCaseProp $A 'Open' $true)){
        $prevOpen=Read-TcJsonFile (Get-TcOpenPath);if($null -ne $prevOpen){[void](Invoke-UiCaseClose)}   # the case open before is closed (and sealed) first
        if(Get-Command Set-TcCaseLock -ErrorAction SilentlyContinue){[void](Set-TcCaseLock $d -Replace)}
        if($enc){Start-TcCryptNewCase $d (Get-TcCaseLabel $c);[void](Add-TcCustody $d 'Case encrypted' 'new case; its files are encrypted when it closes' '')}
        Set-TcOpenCase $mslug $slug;[void](Add-TcCustody $d 'Case opened' ('on '+$env:COMPUTERNAME) '')
    }elseif($enc){
        [void](Add-TcCustody $d 'Case encrypted' 'new case, sealed at once' '')
        [void](Invoke-TcCaseSealUi $d $name (Get-TcCaseLabel $c))
    }
    return (Get-UiCasesTree)
}
function Get-TcVersions {
    $app=$(if(Get-Command Get-TcAppVersion -ErrorAction SilentlyContinue){Get-TcAppVersion -Short}else{'7.5'});$defs='base'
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
    $mat=[string]$A.Matter;$cs=[string]$A.Case
    $mode=[string](Get-TcCaseProp $A 'Mode' 'write');$why=[string](Get-TcCaseProp $A 'Reason' '')
    # 7.5 H2b-2: a sealed case needs the drive passphrase; without one the window asks for it
    $cdir=Get-TcCaseDir $mat $cs;$cst=$null;if(Get-Command Get-TcCaseCrypt -ErrorAction SilentlyContinue){$cst=Get-TcCaseCrypt $cdir}
    if($null -ne $cst -and [string]$cst.State -eq 'sealed'){
        $lbl=Get-TcCaseProp $cst 'Label' $null;$nm=[string](Get-TcCaseProp $lbl 'Name' $cs)
        $pass=[string](Get-TcCaseProp $A 'Passphrase' '')
        if(-not $pass){$u=Get-TcCaseUnlockFacts $cdir;$script:TcStorePrompt=[pscustomobject]@{Kind='unlock';Matter=$mat;Case=$cs;Name=$nm;Files=$u.Files;Bytes=$u.Bytes;LazyFrom=$u.LazyFrom};return (Get-UiCasesTree)}
        $prev=Read-TcJsonFile (Get-TcOpenPath);if($null -ne $prev){[void](Invoke-UiCaseClose)}
        $ro=($mode -eq 'readonly')
        if(-not $ro -and (Get-Command Set-TcCaseLock -ErrorAction SilentlyContinue)){$ls=Get-TcCaseLock $cdir;if($ls.State -in @('OtherComputer','OtherWindow')){throw 'This case is locked by another traceCORE. Open it there, or wait until it is closed.'};[void](Set-TcCaseLock $cdir -Replace)}
        try{$ur=Open-TcSealedCase $cdir $pass $nm}catch{if(-not $ro -and (Get-Command Remove-TcCaseLock -ErrorAction SilentlyContinue)){[void](Remove-TcCaseLock $cdir)};throw}
        Set-TcOpenCase $mat $cs $ro $null
        $o=Read-TcJsonFile (Get-TcOpenPath);$o | Add-Member -NotePropertyName Unsealed -NotePropertyValue $true -Force;Write-TcJsonFile $o (Get-TcOpenPath)
        [void](Add-TcCustody $cdir $(if($ro){'Case opened read-only'}else{'Case opened'}) ('on '+$env:COMPUTERNAME+'; decrypted '+$ur.Files+' files'+$(if(@($ur.Lazy).Count){', '+@($ur.Lazy).Count+' large files left encrypted until needed'}else{''})) '')
        return (Get-UiCasesTree)
    }
    $c=Get-TcCaseObj $mat $cs
    if(Get-Command Open-TcCaseStore -ErrorAction SilentlyContinue){
        $prev=Read-TcJsonFile (Get-TcOpenPath)
        if($null -ne $prev -and -not ([string]$prev.Matter -eq $mat -and [string]$prev.Case -eq $cs)){[void](Invoke-UiCaseClose)}   # 7.5 H2b-2: closing seals an encrypted case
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
    if((Get-Command Get-TcCaseCrypt -ErrorAction SilentlyContinue) -and $null -ne (Get-TcCaseCrypt $c.Path)){$s0=Get-TcCaseLock $c.Path;if($s0.State -in @('None','Ended')){return}}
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
function Invoke-UiCaseClose {
    $script:TcStorePrompt=$null;if(Get-Command Get-TcStoreCheckPath -ErrorAction SilentlyContinue){$cp=Get-TcStoreCheckPath;if(Test-Path -LiteralPath $cp){Remove-Item -LiteralPath $cp -Force}}
    $o=Read-TcJsonFile (Get-TcOpenPath);$oc=$null;try{$oc=Get-TcOpenCase}catch{}
    # 7.5 H2b-2: an encrypted case this window decrypted (or holds the writer lock of) is sealed before it counts as closed
    $dir='';if($null -ne $o){try{$dir=Get-TcCaseDir ([string]$o.Matter) ([string]$o.Case)}catch{}}
    $cst=$null;if($dir -and (Get-Command Get-TcCaseCrypt -ErrorAction SilentlyContinue)){$cst=Get-TcCaseCrypt $dir}
    if($null -ne $cst -and [string]$cst.State -ne 'sealed'){
        $mine=[bool](Get-TcCaseProp $o 'Unsealed' $false);if(-not $mine -and -not [bool](Get-TcCaseProp $o 'ReadOnly' $false) -and (Get-Command Get-TcCaseLock -ErrorAction SilentlyContinue)){$mine=((Get-TcCaseLock $dir).State -eq 'Mine')}
        if($mine){
            $nm=[string](Get-TcCaseProp (Get-TcCaseProp $cst 'Label' $null) 'Name' ([string]$o.Case));$lbl=$null;try{$lbl=Get-TcCaseLabel (Get-TcCaseObj ([string]$o.Matter) ([string]$o.Case));$nm=$lbl.Name}catch{}
            [void](Add-TcCustody $dir 'Case closed' ('on '+$env:COMPUTERNAME+'; encrypted and checked before the plain copies were removed') '')
            [void](Invoke-TcCaseSealUi $dir $nm $lbl)
            $p=Get-TcOpenPath;if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Force}
            if(-not [bool](Get-TcCaseProp $o 'ReadOnly' $false) -and (Get-Command Remove-TcCaseLock -ErrorAction SilentlyContinue)){[void](Remove-TcCaseLock $dir)}
            return (Get-UiCasesTree)
        }
    }
    $p=Get-TcOpenPath;if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Force};if($null -ne $oc){[void](Add-TcCustody $oc.CaseObj.Path 'Case closed' ('on '+$env:COMPUTERNAME) '');if(Get-Command Remove-TcCaseLock -ErrorAction SilentlyContinue){[void](Remove-TcCaseLock $oc.CaseObj.Path)}};Get-UiCasesTree
}
function Invoke-UiCaseEncryptPlan {
    param($A)
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case);if($null -ne (Get-TcCaseCrypt $c.Path)){throw 'This case is already encrypted.'}
    $p=Get-TcCaseEncryptPlan $c.Path;$p | Add-Member -NotePropertyName Name -NotePropertyValue ([string]$c.Name) -Force;return $p
}
function Invoke-UiCaseEncrypt {
    # Encrypt this case: an existing plain case, closed first; every file encrypted, checked, then the plain copy removed
    param($A)
    if(-not (Test-TcCryptOn)){throw 'Set up case encryption first (Settings > Case encryption).'}
    $mat=[string]$A.Matter;$cs=[string]$A.Case;$c=Get-TcCaseObj $mat $cs
    if($null -ne (Get-TcCaseCrypt $c.Path)){throw 'This case is already encrypted.'}
    $ls=Get-TcCaseLock $c.Path;if($ls.State -in @('OtherComputer','OtherWindow')){throw 'This case is open in another traceCORE. Close it there first.'}
    $plan=Get-TcCaseEncryptPlan $c.Path;if(-not $plan.Enough){throw 'Not enough free space on this drive for the largest file twice over.'}
    $o=Read-TcJsonFile (Get-TcOpenPath);if($null -ne $o -and [string]$o.Matter -eq $mat -and [string]$o.Case -eq $cs){[void](Invoke-UiCaseClose)}
    [void](Set-TcCaseLock $c.Path -Replace)
    try{
        [void](Add-TcCustody $c.Path 'Case encrypted' ([string]$plan.Files+' files; each encrypted copy checked against the original (SHA-256), then the plain copy overwritten and removed') '')
        $r=Invoke-TcCaseSealUi $c.Path ([string]$c.Name) (Get-TcCaseLabel $c)
    }finally{[void](Remove-TcCaseLock $c.Path)}
    return (Get-UiCasesTree)
}
function Invoke-UiCaseExpand {
    # a large file of the open case, left sealed at opening, decrypted now (the case key is in memory while the case is open)
    param($A)
    $o=Read-TcJsonFile (Get-TcOpenPath);if($null -eq $o){throw 'No case is open.'}
    $dir=Get-TcCaseDir ([string]$o.Matter) ([string]$o.Case);$id=Get-TcCaseKeyMem $dir
    if(-not $id){throw 'Close the case and open it again with the passphrase to decrypt this file.'}
    $p=Expand-TcSealedFile $dir ([string]$A.Rel) $id;$id=$null
    [void](Add-TcCustody $dir 'File decrypted' ([string]$A.Rel) 'needed by a step')
    return (Get-UiCasesTree)
}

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
    if(-not (Get-Variable -Name TcStoreResumed -Scope Script -ErrorAction SilentlyContinue)){$script:TcStoreResumed=$true;try{Resume-TcOpenCase}catch{}
        # 7.5 H2b-2: encrypted cases left decrypted are sealed again (needs no passphrase)
        if(Get-Command Invoke-TcCryptSweep -ErrorAction SilentlyContinue){try{
            $o0=Read-TcJsonFile (Get-TcOpenPath)
            $sw=@(Invoke-TcCryptSweep (Get-TcCasesRoot) $(if($o0){[string]$o0.Matter}else{''}) $(if($o0){[string]$o0.Case}else{''}))
            if(@($sw | Where-Object {$_.WasOpen -and $_.Ok}).Count){$p0=Get-TcOpenPath;if(Test-Path -LiteralPath $p0){Remove-Item -LiteralPath $p0 -Force}}
            if($sw.Count){$script:TcCryptSwept=$sw}
        }catch{}}
    }
    $clients=@(Get-TcClients);$open=Read-TcJsonFile (Get-TcOpenPath)
    $matters=New-Object 'System.Collections.Generic.List[object]'
    foreach($d in (Get-TcMatterDirs)){
        $m=Read-TcJsonFile (Join-Path $d.FullName 'case.json');$m | Add-Member -NotePropertyName Path -NotePropertyValue $d.FullName -Force
        $inputs=@(Get-TcSources $d.FullName | ForEach-Object {[pscustomobject]@{Code=[string]$_.Code;Description=[string]$_.Description;Type=[string]$_.Type;File=[string]$_.File;SHA256=[string]$_.SHA256;Added=[string]$_.Added;By=[string](Get-TcCaseProp $_ 'ProvidedBy' '');Records=[int](Get-TcCaseProp $_ 'Records' 0);Bytes=[long](Get-TcCaseProp $_ 'Bytes' 0)}})
        $cases=New-Object 'System.Collections.Generic.List[object]'
        $cd=Join-Path $d.FullName 'cases'
        if(Test-Path -LiteralPath $cd){foreach($k in @(Get-ChildItem -LiteralPath $cd -Directory | Sort-Object Name)){
            $cv=$null;if(Get-Command Get-TcCaseCryptView -ErrorAction SilentlyContinue){$cv=Get-TcCaseCryptView $k.FullName}
            $c=Read-TcJsonFile (Join-Path $k.FullName 'case.json')
            if($null -eq $c){
                if($null -ne $cv -and $cv.State -eq 'sealed'){$lb=Get-TcCaseProp (Get-TcCaseCrypt $k.FullName) 'Label' $null
                    $cases.Add([pscustomobject]@{Id=$k.Name;Name=[string](Get-TcCaseProp $lb 'Name' $k.Name);Kind=[string](Get-TcCaseProp $lb 'Kind' 'Other');Computer=[string](Get-TcCaseProp $lb 'Computer' '');WinUser='';Mailbox=[string](Get-TcCaseProp $lb 'Mailbox' '');Uses=@();InMatterTimeline=$false;Versions=$null;Runs=@();Path=$k.FullName;Consent=$null;Block='';FindingsCount=0;Custody=$null;Crypt=$cv;Sealed=$true})}
                continue}
            $c | Add-Member -NotePropertyName Path -NotePropertyValue $k.FullName -Force
            $cu=Read-TcCustody $k.FullName;$tail=@($cu.Entries | Select-Object -Last 200)
            $cases.Add([pscustomobject]@{Id=[string]$c.Id;Name=[string]$c.Name;Kind=[string]$c.Kind;Computer=[string]$c.Computer;WinUser=[string]$c.WinUser;Mailbox=[string]$c.Mailbox;Uses=@(Get-TcCaseProp $c 'Uses' @());InMatterTimeline=[bool](Get-TcCaseProp $c 'InMatterTimeline' $true);Versions=(Get-TcCaseProp $c 'Versions' $null);Runs=@(Get-TcCaseRuns $c);Path=$k.FullName
                Consent=(Get-TcConsent $c);Block=(Get-TcCollectBlock $m $c);FindingsCount=@(Get-ChildItem -LiteralPath (Join-Path $k.FullName 'findings') -Filter 'F-*.json' -File -ErrorAction SilentlyContinue).Count;Custody=[pscustomobject]@{Ok=$cu.Ok;Count=$cu.Count;Problem=$cu.Problem;Entries=$tail};Crypt=$cv;Sealed=$false;Investigation=(Get-TcCaseProp $c 'Investigation' $null)})
        }}
        $matters.Add([pscustomobject]@{Slug=$d.Name;Name=[string]$m.Name;ClientId=[string](Get-TcCaseProp $m 'ClientId' '');Organization=[string](Get-TcCaseProp $m 'Organization' '');PeriodStart=[string](Get-TcCaseProp $m 'PeriodStart' '');PeriodEnd=[string](Get-TcCaseProp $m 'PeriodEnd' '');TimeZone=[string](Get-TcCaseProp $m 'TimeZone' '');Inputs=$inputs;Cases=$cases.ToArray();Path=$d.FullName;Authority=(Get-TcAuthority $m);AuthOk=(Test-TcAuthorityComplete (Get-TcAuthority $m))})
    }
    $prompt=$null;if(Get-Variable -Name TcStorePrompt -Scope Script -ErrorAction SilentlyContinue){$prompt=$script:TcStorePrompt}
    $chk=$null;if($null -ne $open -and (Get-Command Get-TcStoreCheckPath -ErrorAction SilentlyContinue)){$x=Read-TcJsonFile (Get-TcStoreCheckPath);if($null -ne $x -and [string]$x.Matter -eq [string]$open.Matter -and [string]$x.Case -eq [string]$open.Case){$chk=$x}}
    $con=$false;if(Get-Command Test-TcCryptOn -ErrorAction SilentlyContinue){$con=Test-TcCryptOn}
    $swept=$null;if(Get-Variable -Name TcCryptSwept -Scope Script -ErrorAction SilentlyContinue){$swept=$script:TcCryptSwept}
    return [pscustomobject]@{Clients=$clients;Matters=$matters.ToArray();Open=$open;Root=(Get-TcCasesRoot);Computer=$env:COMPUTERNAME;Prompt=$prompt;StoreCheck=$chk;CryptOn=$con;Swept=$swept}
}
