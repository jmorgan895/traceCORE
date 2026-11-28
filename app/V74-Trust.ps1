# traceCORE 7.4 - signed updates and technician sign-in.
#
# addons\update-key.json      the public half of the Elemental update key (Ed25519). Releases carry update.json, which
#                             lists every part with its SHA-256, and update.json.sig. A manifest whose signature does
#                             not match is refused; so is a download whose SHA-256 is not the one in the manifest.
# addons\update-sources.json  the public and private repositories and the traceCORE Internal GitHub App's client ID.
# Sign-in (internal drives): GitHub device flow; the user token is kept encrypted with the drive passphrase in the
# same store as the online-lookup keys (entry "gh"), never in logs, reports, diagnostics or cases.

function Get-TcTrustHere {return $(if($env:RAR_ROOT){$env:RAR_ROOT}else{$PSScriptRoot})}
function Get-TcUpdSources {
    $f=Join-Path (Get-TcTrustHere) 'addons\update-sources.json'
    $d=[pscustomobject]@{PublicRepo='jmorgan895/traceCORE';InternalRepo='jmorgan895/tracecore-internal';GitHubAppClientId='';ElementalPackPath='app/itcatalog/elemental.json'}
    if(Test-Path -LiteralPath $f){try{$j=[IO.File]::ReadAllText($f) | ConvertFrom-Json;foreach($p in $j.PSObject.Properties){$d | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value -Force}}catch{}}
    return $d
}
function Get-TcUpdateKeyInfo {
    $f=Join-Path (Get-TcTrustHere) 'addons\update-key.json'
    if(-not (Test-Path -LiteralPath $f)){return [pscustomobject]@{Present=$false;KeyId='';Fingerprint=''}}
    $j=[IO.File]::ReadAllText($f) | ConvertFrom-Json;$b=[Convert]::FromBase64String([string]$j.PublicKey)
    $zero=-not @($b | Where-Object {$_ -ne 0}).Count
    $fp=$(if($zero){''}else{(([BitConverter]::ToString(([Security.Cryptography.SHA256]::Create()).ComputeHash($b))).Replace('-','').ToLowerInvariant()).Substring(0,16)})
    return [pscustomobject]@{Present=(-not $zero);KeyId=[string]$j.KeyId;Fingerprint=$fp}
}
function Test-TcSignedManifest {
    # A local update.json + update.json.sig (a .tcupdate carried over, or a release download) -> Ok, KeyId, Version, Parts | Message
    param([string]$Manifest,[string]$Signature)
    return (Invoke-TcMailEngine -Arguments @('verify-manifest','--in',$Manifest,'--out',$Signature) -TimeoutSec 60 | ConvertFrom-Json)
}
function Get-UiTrustStatus {
    $k=Get-TcUpdateKeyInfo;$s=Get-TcUpdSources
    return [pscustomobject]@{KeyPresent=$k.Present;KeyId=$k.KeyId;KeyFingerprint=$k.Fingerprint;SignInReady=[bool]([string]$s.GitHubAppClientId);InternalRepo=[string]$s.InternalRepo;SignedIn=(Test-Path -LiteralPath (Get-TcGhMarkPath))}
}

# ---------------------------------------------------------------- GitHub sign-in (device flow)
function Get-TcGhMarkPath {return (Join-Path $script:TcMailHere 'config\github-signin.json')}   # who is signed in (no secret)
function Get-TcGhClientId {$id=[string](Get-TcUpdSources).GitHubAppClientId;if(-not $id){throw 'GitHub sign-in is not set up in this build yet: the traceCORE Internal GitHub App has not been created. See docs\UPDATES.md, "Setting up the GitHub App".'};return $id}
function Invoke-UiGhStart {
    param($A)
    $pass=[string]$A.Passphrase
    if(Test-Path -LiteralPath (Get-TcKeyPath)){[void](Read-TcKeys -Passphrase $pass)}else{Test-TcPassphrase $pass}
    $r=Invoke-TcMailEngine -Arguments @('gh-start','--id',(Get-TcGhClientId)) -TimeoutSec 30 | ConvertFrom-Json
    if(-not $r.Ok){throw ('GitHub did not start the sign-in: '+[string]$r.Message)}
    return [pscustomobject]@{UserCode=[string]$r.UserCode;Url=[string]$r.Url;Handle=[string]$r.DeviceCode;Interval=[int]$r.Interval;ExpiresIn=[int]$r.ExpiresIn}
}
function Invoke-UiGhPoll {
    # Called every few seconds while the code is shown. On success saves the token (encrypted) and who signed in.
    param($A)
    $r=Invoke-TcMailEngine -Arguments @('gh-poll','--id',(Get-TcGhClientId)) -StdIn ([string]$A.Handle) -TimeoutSec 30 | ConvertFrom-Json
    if(-not $r.Ok){return [pscustomobject]@{Done=$false;State=[string]$r.State;Message=[string]$r.Message}}
    $tok=ConvertTo-Json -InputObject $r.Token -Compress
    $u=Invoke-TcMailEngine -Arguments @('gh-user') -StdIn ([string]$r.Token.Access) -TimeoutSec 30 | ConvertFrom-Json
    $pass=[string]$A.Passphrase;$keys=@{};if(Test-Path -LiteralPath (Get-TcKeyPath)){$keys=Read-TcKeys -Passphrase $pass}
    $keys['gh']=$tok;Protect-TcKeys -Keys $keys -Passphrase $pass
    $mark=[pscustomobject]@{Login=[string]$u.Login;Since=(Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss');Repo=[string](Get-TcUpdSources).InternalRepo}
    [IO.File]::WriteAllText((Get-TcGhMarkPath),(ConvertTo-Json -InputObject $mark),(New-Object Text.UTF8Encoding $false))
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'GitHub' ('Signed in as '+$mark.Login)}
    return [pscustomobject]@{Done=$true;Login=$mark.Login}
}
function Get-UiGhStatus {
    $p=Get-TcGhMarkPath;$s=Get-TcUpdSources
    if(-not (Test-Path -LiteralPath $p)){return [pscustomobject]@{SignedIn=$false;Ready=[bool]([string]$s.GitHubAppClientId);Repo=[string]$s.InternalRepo}}
    $m=[IO.File]::ReadAllText($p) | ConvertFrom-Json
    return [pscustomobject]@{SignedIn=$true;Ready=$true;Login=[string]$m.Login;Since=[string]$m.Since;Repo=[string]$m.Repo}
}
function Invoke-UiGhDisconnect {
    param($A)
    $keys=Read-TcKeys -Passphrase ([string]$A.Passphrase);if($keys.ContainsKey('gh')){$keys.Remove('gh')};Protect-TcKeys -Keys $keys -Passphrase ([string]$A.Passphrase)
    Remove-Item -LiteralPath (Get-TcGhMarkPath) -Force -ErrorAction SilentlyContinue
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'GitHub' 'Signed out; saved sign-in erased'}
    return (Get-UiGhStatus)
}
function Get-TcGhAccess {
    # The saved token, renewed when it has expired. Never returned to the window.
    param([string]$Passphrase)
    $keys=Read-TcKeys -Passphrase $Passphrase;if(-not $keys.ContainsKey('gh')){throw 'This drive is not signed in to GitHub. Sign in under Updates > Private repo access.'}
    $t=[string]$keys['gh'] | ConvertFrom-Json
    $now=[int][double]::Parse(((Get-Date).ToUniversalTime()-[datetime]'1970-01-01').TotalSeconds.ToString('0'))
    if([int64]$t.Expires -gt 0 -and [int64]$t.Expires -lt ($now+120)){
        if(-not [string]$t.Refresh){throw 'The saved sign-in has ended. Sign in again.'}
        $r=Invoke-TcMailEngine -Arguments @('gh-refresh','--id',(Get-TcGhClientId)) -StdIn ([string]$t.Refresh) -TimeoutSec 30 | ConvertFrom-Json
        if(-not $r.Ok){throw [string]$r.Message}
        $keys['gh']=(ConvertTo-Json -InputObject $r.Token -Compress);Protect-TcKeys -Keys $keys -Passphrase $Passphrase;$t=$r.Token
    }
    return [string]$t.Access
}
function Invoke-UiGhFetchPack {
    # Downloads the Elemental IT pack from the private repository into definitions\itcatalog\elemental.json.
    param($A)
    $s=Get-TcUpdSources;$acc=Get-TcGhAccess ([string]$A.Passphrase)
    $d=Join-Path (Get-TcTrustHere) 'definitions\itcatalog';[void](New-Item -ItemType Directory -Force -Path $d);$out=Join-Path $d 'elemental.json'
    $r=Invoke-TcMailEngine -Arguments @('gh-fetch','--repo',[string]$s.InternalRepo,'--name',[string]$s.ElementalPackPath,'--out',$out) -StdIn $acc -TimeoutSec 60 | ConvertFrom-Json
    if(-not $r.Ok){throw [string]$r.Message}
    try{$j=[IO.File]::ReadAllText($out) | ConvertFrom-Json;if([string]$j.Kind -notlike 'traceCORE IT*'){throw 'not an IT pack'}}catch{Remove-Item -LiteralPath $out -Force -ErrorAction SilentlyContinue;throw 'The downloaded file is not a traceCORE IT pack; nothing was changed.'}
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'GitHub' ('Elemental IT pack downloaded, SHA-256 '+[string]$r.Sha256)}
    return [pscustomobject]@{Ok=$true;Sha256=[string]$r.Sha256;Size=[int]$r.Size;Path=$out}
}
