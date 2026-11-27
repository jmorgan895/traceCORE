$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# Runs on a fresh temporary drive folder; the app's config\it-profiles.json is moved aside and restored.
$app=$(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})
if(-not $env:TC_PYTHON -and -not $IsWindows){$env:TC_PYTHON='/usr/bin/python3'}
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tcit-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
function Get-UiProp {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N]){return $O.$N};return $D}
. (Join-Path $app 'V72-Cases.ps1')
$cfgp=Get-TcItConfigPath;$keep=$null;if(Test-Path -LiteralPath $cfgp){$keep=[IO.File]::ReadAllText($cfgp);Remove-Item -LiteralPath $cfgp}
$dlp=Join-Path $app 'definitions\itcatalog\catalog.json';$dlkeep=$null;if(Test-Path -LiteralPath $dlp){$dlkeep=[IO.File]::ReadAllText($dlp);Remove-Item -LiteralPath $dlp}
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
function Throws([scriptblock]$b,[string]$like){ try{& $b;return $false}catch{return ($_.Exception.Message -like $like)} }
try{
$hasEl=Test-Path -LiteralPath (Join-Path $app 'itcatalog\elemental.json')
$elId=$(if($hasEl){[string]@((Get-TcItCatalog).ElementalProfiles)[0].Id}else{''})
$cat=Get-TcItCatalog
Check (@($cat.Apps).Count -ge 24 -and $cat.ById.ContainsKey('screenconnect')) ("catalog loads "+@($cat.Apps).Count+" apps, version "+$cat.Version)
$j=(Get-UiItProfiles).Json | ConvertFrom-Json
Check ([bool]$j.FirstRun) 'first run offered when the drive has no profile'
if($hasEl){Check (@($j.Profiles | Where-Object {$_.Source -eq 'elemental' -and $_.Default}).Count -eq 1) 'internal edition: Elemental profile present and default'}
else{Check (@($j.Profiles).Count -eq 0) 'public edition: no Elemental profile'}
# detection never throws (on Linux nothing is found)
$d=(Invoke-UiItDetect ([pscustomobject]@{Apps=@('screenconnect','chrome','mde','quickassist')})).Json | ConvertFrom-Json
Check (@($d.Items).Count -eq 4) 'detection answers for every app asked'
# save rules
Check (Throws {Invoke-UiItSave ([pscustomobject]@{Name='X';Tools=@([pscustomobject]@{App='quickassist'})})} '*never be marked*') 'Quick Assist can never be marked as yours'
Check (Throws {Invoke-UiItSave ([pscustomobject]@{Name='';Tools=@()})} '*name*') 'a profile needs a name'
if($hasEl){Check (Throws {Invoke-UiItSave ([pscustomobject]@{Id=$elId;Name='Changed';Tools=@()})} '*private repository*') 'the Elemental profile cannot be changed on a drive'}
$j=(Invoke-UiItSave ([pscustomobject]@{Name='Northwind MSP';Kind='MSP';MakeDefault=$true;Tools=@(
  [pscustomobject]@{App='screenconnect';Values=[pscustomobject]@{RelayHost='instance-example-relay.screenconnect.com';Thumbprint='5f2c0a1b9e8d7c6b'};Source='Detected on TECH-01'},
  [pscustomobject]@{App='chrome';Values=[pscustomobject]@{}},
  [pscustomobject]@{App='mde';Values=[pscustomobject]@{OrgId='b3e0aaaa-0000-4f12'}})})).Json | ConvertFrom-Json
$np=@($j.Profiles | Where-Object {$_.Name -eq 'Northwind MSP'})[0]
Check ($null -ne $np -and $np.Default -and @($np.Tools).Count -eq 3 -and -not $j.FirstRun) 'profile saved, made default, first run no longer offered'
# clients
[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Client A'}));[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Client B'}))
[void](Invoke-UiItSave ([pscustomobject]@{Name='Client B in-house';Kind='In-house IT';Tools=@([pscustomobject]@{App='screenconnect';Values=[pscustomobject]@{RelayHost='relay.clientb.example';Thumbprint='aa11bb22cc33dd44'}})}))
$bid=@((Get-UiItProfiles).Json | ConvertFrom-Json | ForEach-Object {$_.Profiles} | Where-Object {$_.Name -eq 'Client B in-house'})[0].Id
[void](Invoke-UiItAssign ([pscustomobject]@{ClientId='Client-B';Ids=@($bid)}))
Check ((@(Get-TcClientItProfiles 'Client-A') | ForEach-Object {$_.Name}) -contains 'Northwind MSP') 'client without a list uses the default'
Check ((@(Get-TcClientItProfiles 'Client-B') | ForEach-Object {$_.Name}) -join ',' -eq 'Client B in-house') 'client with a list uses only its profiles'
Check (Throws {Invoke-UiItAssign ([pscustomobject]@{ClientId='Client-B';Ids=@('nope')})} 'Unknown IT profile*') 'unknown profile id refused'
# matching
$ours=[pscustomobject]@{App='screenconnect';Publisher='ConnectWise, LLC';Values=[pscustomobject]@{RelayHost='INSTANCE-example-relay.screenconnect.com';Thumbprint='5f2c0a1b9e8d7c6b'}}
$theirs=[pscustomobject]@{App='screenconnect';Publisher='ConnectWise, LLC';Values=[pscustomobject]@{RelayHost='attacker-relay.screenconnect.com';Thumbprint='0000aaaa1111bbbb'}}
Check ((Get-TcItVerdict 'Client-A' $ours).Status -eq 'yours') 'our ScreenConnect instance is Your IT'
Check ((Get-TcItVerdict 'Client-A' $theirs).Status -eq 'not-yours') 'another ScreenConnect instance is flagged'
Check ((Get-TcItVerdict 'Client-B' $ours).Status -eq 'not-yours') "our instance on Client B (not our client) is flagged"
$fake=[pscustomobject]@{App='screenconnect';Publisher='Someone Else Ltd';Values=$ours.Values}
Check ((Get-TcItVerdict 'Client-A' $fake).Status -eq 'not-yours') 'right instance but wrong signer is flagged'
Check ((Get-TcItVerdict 'Client-A' ([pscustomobject]@{App='chrome';Publisher='Google LLC';Values=[pscustomobject]@{}})).Status -eq 'yours') 'Chrome signed by Google is Your IT'
Check ((Get-TcItVerdict 'Client-A' ([pscustomobject]@{App='chrome';Publisher='';Values=[pscustomobject]@{}})).Status -eq 'not-yours') 'unsigned Chrome is flagged'
Check ((Get-TcItVerdict 'Client-A' ([pscustomobject]@{App='quickassist';Publisher='Microsoft Corporation';Values=[pscustomobject]@{}})).Status -eq 'not-yours') 'Quick Assist is never yours'
Check ((Get-TcItVerdict 'Client-A' ([pscustomobject]@{App='anydesk';Publisher='AnyDesk Software GmbH';Values=[pscustomobject]@{}})).Status -eq 'unknown') 'a tool in no profile is unknown, not yours'
if($hasEl){[void](Invoke-UiItSetDefault ([pscustomobject]@{Id=$elId}));Check ((Get-TcItVerdict 'Client-A' $ours).Status -eq 'unknown' -and (Get-TcItVerdict 'Client-A' $ours).Text -like '*not recorded yet*') 'Elemental template without values never matches'}
# downloaded catalog wins only when newer
$dd=Split-Path -Parent $dlp;[void](New-Item -ItemType Directory -Force -Path $dd)
$newer=[IO.File]::ReadAllText((Join-Path $app 'itcatalog\catalog.json')) -replace '"Version":\s*"[^"]+"','"Version": "2099.01.01"';[IO.File]::WriteAllText($dlp,$newer)
Check ((Get-TcItCatalog).Version -eq '2099.01.01' -and (Get-TcItCatalog).Source -eq 'downloaded') 'newer downloaded catalog is used'
$older=$newer -replace '2099.01.01','2000.01.01';[IO.File]::WriteAllText($dlp,$older)
Check ((Get-TcItCatalog).Version -ne '2000.01.01') 'older downloaded catalog is ignored'
Remove-Item -LiteralPath $dlp -Force
$x=Invoke-UiItExport ([pscustomobject]@{Id=$np.Id})
Check ((Test-Path -LiteralPath $x.Path) -and ([IO.File]::ReadAllText($x.Path) -like '*instance-example-relay*')) 'profile exported for the Elemental pack'
}finally{
  if($null -ne $keep){[IO.File]::WriteAllText($cfgp,$keep)}else{Remove-Item -LiteralPath $cfgp -Force -ErrorAction SilentlyContinue}
  if($null -ne $dlkeep){[IO.File]::WriteAllText($dlp,$dlkeep)}
  Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue
}
if($fail){"itprofiles: $fail failures";exit 1}else{'itprofiles: all passed'}
