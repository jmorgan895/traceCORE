#requires -Version 5.1
# traceCORE 7.4 - authority, consent and the custody log.
#   Matter case.json  Authority = who allowed the work, how, when, proof file (copied + SHA-256), in and out of scope
#   Case case.json    Consent   = custodian, who owns the device, basis for examining it, notes
#   custody.jsonl     in every matter and case folder: one JSON object per line, added to and never edited.
#                     Each entry carries the hash of the entry before it (Prev) and its own Hash over its fields,
#                     so a changed, removed or reordered entry breaks the chain from that point on.
#                     Times are written as 'yyyy-MM-dd HH:mm:ss UTC' (not ISO 8601) so no JSON reader turns them into dates.
# Collection (incident trace, email checks saved into a case) is refused until the matter's authority and the
# case's consent are recorded. Nothing here is ever deleted.

Set-StrictMode -Version 2.0

$script:TcAuthHow=@('Signed engagement letter','Written request by email','Verbal, confirmed in writing','Court order or subpoena','Law enforcement request')
$script:TcConsentBasis=@("Company-owned, covered by the client's IT policy",'Custodian consented in writing','Court order or subpoena','Other (explain in notes)')

function Get-TcSha256Text {param([string]$Text) $sha=[Security.Cryptography.SHA256]::Create();try{return (([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))) -replace '-','').ToLowerInvariant()}finally{$sha.Dispose()}}
function Get-TcCustodyWho {try{return [Security.Principal.WindowsIdentity]::GetCurrent().Name}catch{return [Environment]::UserName}}
function Get-TcCustodyEntryHash {param($E) return (Get-TcSha256Text ((@([string]$E.Seq,[string]$E.TimeUtc,[string]$E.Who,[string]$E.Computer,[string]$E.Action,[string]$E.Item,[string]$E.Reason,[string]$E.Prev)) -join "`n"))}

function Read-TcCustody {
    # -> Entries (oldest first), Ok, Count, BrokenAt (Seq of the first entry that does not check out, 0 = none), Problem
    param([string]$Dir)
    $f=Join-Path $Dir 'custody.jsonl';$list=New-Object 'System.Collections.Generic.List[object]'
    $res=[pscustomobject]@{Entries=@();Ok=$true;Count=0;BrokenAt=0;Problem=''}
    if(-not (Test-Path -LiteralPath $f)){return $res}
    $prev='';$n=0
    foreach($line in [IO.File]::ReadAllLines($f,[Text.Encoding]::UTF8)){
        if(-not $line.Trim()){continue};$n++
        $e=$null;try{$e=$line | ConvertFrom-Json}catch{}
        if($null -eq $e){if($res.Ok){$res.Ok=$false;$res.BrokenAt=$n;$res.Problem=('Entry '+$n+' is not readable.')};continue}
        $list.Add($e)
        if($res.Ok){
            if([int]$e.Seq -ne $n){$res.Ok=$false;$res.BrokenAt=$n;$res.Problem=('Entry '+$n+' is out of order or one before it is missing.')}
            elseif([string]$e.Prev -ne $prev){$res.Ok=$false;$res.BrokenAt=$n;$res.Problem=('Entry '+$n+' does not follow the entry before it.')}
            elseif((Get-TcCustodyEntryHash $e) -ne [string]$e.Hash){$res.Ok=$false;$res.BrokenAt=$n;$res.Problem=('Entry '+$n+' was changed after it was written.')}
        }
        $prev=[string]$e.Hash
    }
    $res.Entries=$list.ToArray();$res.Count=$list.Count
    return $res
}
function Add-TcCustody {
    param([string]$Dir,[string]$Action,[string]$Item='',[string]$Reason='')
    if(-not $Dir -or -not (Test-Path -LiteralPath $Dir)){return $null}
    $f=Join-Path $Dir 'custody.jsonl';$prev='';$seq=1
    if(Test-Path -LiteralPath $f){
        $lines=@([IO.File]::ReadAllLines($f,[Text.Encoding]::UTF8) | Where-Object {$_.Trim()})
        if($lines.Count){$last=$null;try{$last=$lines[$lines.Count-1] | ConvertFrom-Json}catch{};if($null -ne $last){$prev=[string]$last.Hash};$seq=$lines.Count+1}
    }
    $now=Get-Date
    $e=[pscustomobject][ordered]@{Seq=$seq;TimeUtc=($now.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')+' UTC');TimeLocal=($now.ToString('yyyy-MM-dd HH:mm:ss')+' (UTC'+$now.ToString('zzz')+')');Who=(Get-TcCustodyWho);Computer=[string]$env:COMPUTERNAME;Action=$Action;Item=$Item;Reason=$Reason;Prev=$prev;Hash=''}
    $e.Hash=Get-TcCustodyEntryHash $e
    $ln=(ConvertTo-Json -InputObject $e -Compress -Depth 3);if(Get-Command Add-TcStoreLine -ErrorAction SilentlyContinue){Add-TcStoreLine $f $ln}else{[IO.File]::AppendAllText($f,$ln+"`n",(New-Object Text.UTF8Encoding $false))}
    return $e
}
function Add-TcCustodyOpenCase {
    # Writes to the open case's custody log, when a case is open (used by runs, email checks, antivirus exceptions).
    param([string]$Action,[string]$Item='',[string]$Reason='')
    if(-not (Get-Command Get-TcOpenCase -ErrorAction SilentlyContinue)){return}
    try{$oc=Get-TcOpenCase;if($null -ne $oc){[void](Add-TcCustody $oc.CaseObj.Path $Action $Item $Reason)}}catch{}
}

# ---------------------------------------------------------------- authority (matter) and consent (case)
function Get-TcAuthority {param($M) $a=$null;if($null -ne $M -and $M.PSObject.Properties['Authority']){$a=$M.Authority};return $a}
function Get-TcConsent {param($C) $a=$null;if($null -ne $C -and $C.PSObject.Properties['Consent']){$a=$C.Consent};return $a}
function Test-TcAuthorityComplete {param($A) return ($null -ne $A -and [string]$A.By -and [string]$A.How -and [string]$A.Scope)}
function Test-TcConsentComplete {param($K) return ($null -ne $K -and [string]$K.Custodian -and [string]$K.Basis)}
function Get-TcCollectBlock {
    # '' when collection may start; otherwise the reason it may not.
    param($MatterObj,$CaseObj)
    if(-not (Test-TcAuthorityComplete (Get-TcAuthority $MatterObj))){return 'The matter has no record of who authorised the work, how, or its scope.'}
    if(-not (Test-TcConsentComplete (Get-TcConsent $CaseObj))){return 'This case has no custodian or basis for examining it.'}
    return ''
}
function Assert-TcCollectAllowed {
    param($Oc)
    if($null -eq $Oc){return}
    $why=Get-TcCollectBlock $Oc.MatterObj $Oc.CaseObj
    if($why){throw ('COLLECTION LOCKED: '+$why+' Fill it in on the Cases screen first.')}
}
function ConvertTo-TcAuthority {
    param($A,$Old)
    $how=([string](Get-TcCaseProp $A 'AuthHow' '')).Trim();if($how -and $script:TcAuthHow -notcontains $how){throw ('Unknown way of authorising: '+$how)}
    $date=([string](Get-TcCaseProp $A 'AuthDate' '')).Trim();if($date -and $date -notmatch '^\d{4}-\d{2}-\d{2}$'){throw 'The authorisation date must be a date.'}
    return [pscustomobject]@{By=([string](Get-TcCaseProp $A 'AuthBy' '')).Trim();Role=([string](Get-TcCaseProp $A 'AuthRole' '')).Trim();How=$how;Date=$date
        Doc=$(if($null -ne $Old){Get-TcCaseProp $Old 'Doc' $null}else{$null});Scope=([string](Get-TcCaseProp $A 'Scope' '')).Trim();NotScope=([string](Get-TcCaseProp $A 'NotScope' '')).Trim()
        RecordedBy=(Get-TcCustodyWho);RecordedOn=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')}
}
function ConvertTo-TcConsent {
    param($A)
    $basis=([string](Get-TcCaseProp $A 'ConsentBasis' '')).Trim();if($basis -and $script:TcConsentBasis -notcontains $basis){throw ('Unknown basis: '+$basis)}
    $owner=([string](Get-TcCaseProp $A 'Owner' '')).Trim()
    if($owner -eq 'The custodian personally' -and $basis -eq $script:TcConsentBasis[0]){throw "A personally owned device needs the owner's written consent or a court order. A company policy is not enough."}
    return [pscustomobject]@{Custodian=([string](Get-TcCaseProp $A 'Custodian' '')).Trim();Owner=$owner;Basis=$basis;Note=([string](Get-TcCaseProp $A 'ConsentNote' '')).Trim()
        RecordedBy=(Get-TcCustodyWho);RecordedOn=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')}
}
function Format-TcAuthorityText {param($A) if($null -eq $A){return '(none)'};return ('by '+$A.By+$(if($A.Role){' ('+$A.Role+')'}else{''})+'; '+$A.How+$(if($A.Date){' on '+$A.Date}else{''})+'; scope: '+$A.Scope+$(if($A.NotScope){'; not in scope: '+$A.NotScope}else{''}))}
function Format-TcConsentText {param($K) if($null -eq $K){return '(none)'};return ('custodian '+$K.Custodian+$(if($K.Owner){'; owned by '+$K.Owner.ToLowerInvariant()}else{''})+'; basis: '+$K.Basis+$(if($K.Note){'; '+$K.Note}else{''}))}

function Invoke-UiCaseSetAuth {
    # Records or changes the matter's authority. A change needs a reason; old and new go into the custody log.
    param($A)
    $m=Get-TcMatter ([string]$A.Matter);$j=Read-TcJsonFile (Join-Path $m.Path 'case.json')
    $old=Get-TcAuthority $j;$new=ConvertTo-TcAuthority $A $old
    $reason=([string](Get-TcCaseProp $A 'Reason' '')).Trim()
    if((Test-TcAuthorityComplete $old) -and -not $reason){throw 'Say why the authority or scope is changing.'}
    $j | Add-Member -NotePropertyName Authority -NotePropertyValue $new -Force;Write-TcJsonFile $j (Join-Path $m.Path 'case.json')
    $act=$(if($null -eq $old){'Authority recorded'}else{'Authority changed'})
    [void](Add-TcCustody $m.Path $act (Format-TcAuthorityText $new) $(if($reason){$reason}elseif($null -ne $old){'was: '+(Format-TcAuthorityText $old)}else{''}))
    $cd=Join-Path $m.Path 'cases';if(Test-Path -LiteralPath $cd){foreach($k in @(Get-ChildItem -LiteralPath $cd -Directory)){[void](Add-TcCustody $k.FullName ('Matter '+$act.ToLowerInvariant()) (Format-TcAuthorityText $new) $reason)}}
    return (Get-UiCasesTree)
}
function Invoke-UiCaseAttachAuth {
    # Copies the proof of authority (letter or email) into the matter, read-only, with its SHA-256.
    param($A)
    $m=Get-TcMatter ([string]$A.Matter)
    $src=[string](Get-TcCaseProp $A 'Path' '')
    if($src){if(-not (Test-Path -LiteralPath $src -PathType Leaf)){throw ('File not found: '+$src)};if((Get-Item -LiteralPath $src).Length -gt 50MB){throw 'The file is larger than 50 MB.'};$name=[IO.Path]::GetFileName($src);$bytes=[IO.File]::ReadAllBytes($src)}
    else{$name=[IO.Path]::GetFileName([string]$A.Name);if(-not $name){throw 'No file.'};$bytes=[Convert]::FromBase64String([string]$A.B64)}
    if($bytes.Length -gt 50MB){throw 'The file is larger than 50 MB.'}
    $d=Join-Path $m.Path 'authority';[void](New-Item -ItemType Directory -Force -Path $d)
    $dest=Join-Path $d $name;$i=1;while(Test-Path -LiteralPath $dest){$i++;$dest=Join-Path $d ([IO.Path]::GetFileNameWithoutExtension($name)+'-'+$i+[IO.Path]::GetExtension($name))}
    [IO.File]::WriteAllBytes($dest,$bytes);try{(Get-Item -LiteralPath $dest).IsReadOnly=$true}catch{}
    $sha=(Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash
    $j=Read-TcJsonFile (Join-Path $m.Path 'case.json');$a=Get-TcAuthority $j
    if($null -eq $a){$a=[pscustomobject]@{By='';Role='';How='';Date='';Doc=$null;Scope='';NotScope='';RecordedBy=(Get-TcCustodyWho);RecordedOn=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')}}
    $a | Add-Member -NotePropertyName Doc -NotePropertyValue ([pscustomobject]@{Name=(Split-Path -Leaf $dest);Bytes=$bytes.Length;SHA256=$sha}) -Force
    $j | Add-Member -NotePropertyName Authority -NotePropertyValue $a -Force;Write-TcJsonFile $j (Join-Path $m.Path 'case.json')
    [void](Add-TcCustody $m.Path 'Proof of authority added' ((Split-Path -Leaf $dest)+' SHA-256 '+$sha) '')
    return (Get-UiCasesTree)
}
function Invoke-UiCaseSetConsent {
    param($A)
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case)
    $old=Get-TcConsent $c;$new=ConvertTo-TcConsent $A
    $reason=([string](Get-TcCaseProp $A 'Reason' '')).Trim()
    if((Test-TcConsentComplete $old) -and -not $reason){throw 'Say why the custodian or consent is changing.'}
    $c | Add-Member -NotePropertyName Consent -NotePropertyValue $new -Force;Save-TcCaseObj $c
    [void](Add-TcCustody $c.Path $(if($null -eq $old){'Consent recorded'}else{'Consent changed'}) (Format-TcConsentText $new) $(if($reason){$reason}elseif($null -ne $old){'was: '+(Format-TcConsentText $old)}else{''}))
    return (Get-UiCasesTree)
}
function Get-UiCaseCustody {
    # The whole custody log of one case (or of a matter when Case is empty), checked.
    param($A)
    $d=$(if([string](Get-TcCaseProp $A 'Case' '')){Get-TcCaseDir ([string]$A.Matter) ([string]$A.Case)}else{(Get-TcMatter ([string]$A.Matter)).Path})
    $r=Read-TcCustody $d
    return [pscustomobject]@{Ok=$r.Ok;Count=$r.Count;BrokenAt=$r.BrokenAt;Problem=$r.Problem;Entries=@($r.Entries)}
}
function Test-TcCaseOpenOnDrive {
    # For separate processes (health check) that do not load the case code: is any case open on this drive?
    param([string]$AppRoot)
    if(-not $AppRoot){return $false}
    return (Test-Path -LiteralPath (Join-Path $AppRoot 'config\open-case.json'))
}
