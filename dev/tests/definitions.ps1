$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# 7.5 artifact definitions: the shipped pack, the validator's refusals, tamper checks, pinning to a case and the
# signed-only update. Args: app folder, fixtures\northwind folder. Needs Python 3 (TC_PYTHON or python3).
$app=(Resolve-Path $(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})).Path
$fx=$(if($args.Count -ge 2){(Resolve-Path $args[1]).Path}else{(Resolve-Path (Join-Path $PSScriptRoot '../../fixtures/northwind')).Path})
$repo=Split-Path (Split-Path $fx -Parent) -Parent
$src=@((Join-Path $repo 'src/definitions'),(Join-Path $repo 'defs-src')) | Where-Object {Test-Path -LiteralPath $_} | Select-Object -First 1
if(-not $env:TC_PYTHON){$env:TC_PYTHON=(Get-Command python3 -ErrorAction SilentlyContinue).Source}
$py=$env:TC_PYTHON;$tool=Join-Path $app 'artifacts/tcdefs.py';$pack=Join-Path $app 'artifacts/artifacts-pack.json'
$work=Join-Path ([IO.Path]::GetTempPath()) ('tcdefs-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $work)
$env:RAR_ROOT=$work;$env:RAR_DATA=$work
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
function Tool([string[]]$a){$o=& $py -B -s -I $tool @a 2>&1;$c=$LASTEXITCODE;return [pscustomobject]@{Code=$c;Out=(@($o) -join "`n")}}
try{
# the shipped pack
$v=Tool @('verify',$pack);$j=@($v.Out -split "`n")[-1] | ConvertFrom-Json
Check ($v.Code -eq 0 -and $j.Ok -and $j.Count -ge 300) ('the shipped pack passes every check ('+$j.Count+' definitions, version '+$j.Version+')')
$p=[IO.File]::ReadAllText($pack) | ConvertFrom-Json;$d=@($p.Definitions)
Check ((@($d | ForEach-Object {$_.platform} | Sort-Object -Unique) -join ',') -eq 'linux,macos,windows') 'definitions for Windows, macOS and Linux'
Check (@($d | Where-Object {$_.sensitivity -eq 'secret' -and $_.default_collect}).Count -eq 0 -and @($d | Where-Object {$_.origin -like 'ForensicArtifacts:*' -and ($_.validation -ne 'proposed' -or $_.default_collect)}).Count -eq 0) 'imported definitions are proposed and never collected by default; secret sources never by default'
$ft=@($d | Where-Object {$_.validation -eq 'fixture-tested'});$missing=@()
foreach($x in $ft){foreach($f in @($x.fixtures)){$rel=([string]$f -split ' \(')[0];if(-not (Test-Path -LiteralPath (Join-Path $repo $rel))){$missing+=($x.id+': '+$rel)}}}
Check ($ft.Count -ge 5 -and $missing.Count -eq 0) ('every fixture-tested definition names fixtures that exist ('+$ft.Count+' definitions)'+$(if($missing.Count){': missing '+($missing -join '; ')}else{''}))
Check (@($d | Where-Object {-not $_.limitations -or -not $_.establishes}).Count -eq 0) 'every definition says what it can and cannot establish'
if($src){
    $rb=Join-Path $work 'rebuilt.json';$b=Tool @('build',$src,$rb,[string]$p.Version)
    $rj=[IO.File]::ReadAllText($rb) | ConvertFrom-Json
    Check ($b.Code -eq 0 -and $rj.ContentSha256 -eq $p.ContentSha256) 'the pack rebuilds from the definitions source with the same content hash'
}else{"skip rebuild check (no definitions source next to the fixtures)"}
# the validator refuses unsafe or wrong definitions
$good=@($d | Where-Object {$_.id -eq 'TC-WIN-EXE-0001'})[0]
function Bad($mutate){$x=$good | ConvertTo-Json -Depth 8 | ConvertFrom-Json;& $mutate $x;return $x}
$cases=[ordered]@{
  'a command'={param($x) $x | Add-Member -NotePropertyName command -NotePropertyValue 'cmd.exe /c del'};
  'a nested script'={param($x) $x.selectors=@([pscustomobject]@{path='%SystemRoot%/Prefetch/*.pf';script='Remove-Item x'})};
  '".." in a path'={param($x) $x.selectors=@([pscustomobject]@{path='%SystemRoot%/../Users/x'})};
  'a fixed drive letter'={param($x) $x.selectors=@([pscustomobject]@{path='C:/Windows/Prefetch'})};
  'an unknown path variable'={param($x) $x.selectors=@([pscustomobject]@{path='%Evil%/x'})};
  'shell characters'={param($x) $x.selectors=@([pscustomobject]@{path='%SystemRoot%/x;rm -rf'})};
  'an unknown parser'={param($x) $x.parser=[pscustomobject]@{id='runner';version='1.0.0'}};
  'a non-SELECT WMI query'={param($x) $x.source_type='wmi_query';$x.adapter='wmi_query';$x.selectors=@([pscustomobject]@{query='SELECT * FROM x; DELETE'})};
  'a registry key outside HKEY'={param($x) $x.source_type='registry_key';$x.adapter='registry_hive';$x.selectors=@([pscustomobject]@{key='\\server\share'})};
  'fixture-tested without fixtures'={param($x) $x.fixtures=@()};
  'a secret source collected by default'={param($x) $x.sensitivity='secret';$x.default_collect=$true};
  'an id that does not match the platform'={param($x) $x.platform='linux'};
  'a plain http citation'={param($x) $x.citations=@('http://example.com')};
  'a bad version'={param($x) $x.version='1.0'}
}
$wrong=@()
foreach($k in $cases.Keys){$x=Bad $cases[$k];$x.id='TC-'+$(if($x.platform -eq 'linux' -and $k -ne 'an id that does not match the platform'){'LNX'}else{'WIN'})+'-EXE-9001'
    $f=Join-Path $work 'bad.json';[IO.File]::WriteAllText($f,(ConvertTo-Json -InputObject ([pscustomobject]@{definitions=@($x)}) -Depth 8));$r=Tool @('validate',$f)
    if($r.Code -eq 0){$wrong+=$k}}
Check ($wrong.Count -eq 0) ('the validator refuses '+$cases.Count+' kinds of unsafe or wrong definition'+$(if($wrong.Count){'; accepted: '+($wrong -join ', ')}else{''}))
$dup=Join-Path $work 'dup.json';[IO.File]::WriteAllText($dup,(ConvertTo-Json -InputObject ([pscustomobject]@{definitions=@($good,$good)}) -Depth 8));$r=Tool @('validate',$dup)
Check ($r.Code -ne 0 -and $r.Out -match 'duplicate id') 'duplicate IDs are refused'
# tampering
$t=Join-Path $work 'tampered.json';$txt=[IO.File]::ReadAllText($pack).Replace('Prefetch may be off','Prefetch is always on');[IO.File]::WriteAllText($t,$txt);$r=Tool @('verify',$t)
Check ($r.Code -ne 0 -and $r.Out -match 'content hash does not match') 'a pack changed after it was built is refused'
$r=Tool @('verify',(Join-Path $fx 'expected.json'));Check ($r.Code -ne 0 -and $r.Out -match 'not a valid pack') 'a file that is not a pack is refused'
$s=Tool @('search',$pack,'--platform','macos','--text','quarantine');Check ($s.Code -eq 0 -and $s.Out -match 'TC-MAC-' -and $s.Out -notmatch 'TC-WIN-') 'search by platform and words'
# pinning to a case
. (Join-Path $app 'V72-Diag.ps1');. (Join-Path $app 'V72-Mail.ps1');. (Join-Path $app 'V74-Custody.ps1');. (Join-Path $app 'V75-Definitions.ps1')
Copy-Item -Recurse (Join-Path $app 'artifacts') (Join-Path $work 'artifacts')
$k=Get-TcArtifactPack;Check ($k.Source -eq 'bundled' -and $k.ContentSha256 -eq $p.ContentSha256 -and $k.Count -eq $p.Count) 'the pack in use is the one shipped with the build'
$case=Join-Path $work 'Cases/M1/cases/C1';[void](New-Item -ItemType Directory -Force -Path $case)
$pin=Add-TcDefinitionPin $case 'Incident trace started';$cu=@(Get-Content -LiteralPath (Join-Path $case 'custody.jsonl') | ForEach-Object {$_ | ConvertFrom-Json})
Check ($pin.ContentSha256 -eq $p.ContentSha256 -and (Test-Path -LiteralPath (Join-Path $case 'definitions-pin.json')) -and @($cu | Where-Object {$_.Action -eq 'Definitions pinned' -and $_.Item -like ('*'+$p.ContentSha256+'*')}).Count -eq 1) 'a case pins the definitions it uses, in its folder and its custody log'
# a newer signed pack arrives: new cases use it, the pinned case keeps its pin
$nd=Join-Path $work 'definitions/artifacts';[void](New-Item -ItemType Directory -Force -Path $nd)
if($src){$b=Tool @('build',$src,(Join-Path $nd 'artifacts-pack.json'),'2099.01.01')}
$k2=Get-TcArtifactPack;$pin2=Add-TcDefinitionPin $case 'again'
Check ($k2.Source -eq 'fetched' -and $k2.Version -eq '2099.01.01' -and $pin2.Version -eq $p.Version -and @(Get-Content -LiteralPath (Join-Path $case 'custody.jsonl')).Count -eq 1) 'a newer pack is used for new work; a pinned case keeps its pin (no second entry)'
[IO.File]::WriteAllText((Join-Path $nd 'artifacts-pack.json'),$txt.Replace('"Version": "'+$p.Version+'"','"Version": "2099.02.02"'))
$script:TcDefCache=$null;$k3=Get-TcArtifactPack;Check ($k3.Source -eq 'bundled') 'a fetched pack that fails the check is ignored'
# updates only from a signed release
function Get-TcUpdateKeyInfo {return [pscustomobject]@{Present=$false}}
$e='';try{[void](Invoke-UiArtifactsUpdate)}catch{$e=$_.Exception.Message};Check ($e -like 'This build has no update key*') 'no update key: definitions are not fetched'
function Get-TcUpdateKeyInfo {return [pscustomobject]@{Present=$true}}
function Invoke-TcMailEngine {param([string[]]$Arguments,[string]$StdIn='',[int]$TimeoutSec=90) $o=$Arguments[[array]::IndexOf($Arguments,'--out')+1];[IO.File]::WriteAllText($o,$script:fetchText);return '{"Ok":true,"KeyId":"test-key","Release":"v7.5.0","Signed":"ok"}'}
$script:fetchText=$txt;Remove-Item -LiteralPath (Join-Path $nd 'artifacts-pack.json');$script:TcDefCache=$null
$e='';try{[void](Invoke-UiArtifactsUpdate)}catch{$e=$_.Exception.Message}
Check ($e -eq 'The fetched definitions failed the check; nothing was changed.' -and -not (Test-Path -LiteralPath (Join-Path $nd 'artifacts-pack.json')) -and @(Get-ChildItem -LiteralPath $nd).Count -eq 0) 'a signed download that fails the definitions check is refused and removed'
if($src){$good2=Join-Path $work 'g.json';[void](Tool @('build',$src,$good2,'2099.03.03'));$script:fetchText=[IO.File]::ReadAllText($good2)
    $u=Invoke-UiArtifactsUpdate;Check ($u.Updated -and $u.Version -eq '2099.03.03' -and (Get-TcArtifactPack).Version -eq '2099.03.03' -and (Get-TcDefinitionPin $case).Version -eq $p.Version) 'a signed, valid newer pack is installed; pinned cases are unchanged'}
# the bridge
$bs=[IO.File]::ReadAllText((Join-Path $app 'UI-Bridge.ps1'))
Check ($bs -match 'artifactsInfo=\{Get-UiArtifactsInfo\}' -and ([regex]::Matches($bs,'(?m)\bdefsUpdate=')).Count -eq 1 -and $bs -match "Add-TcDefinitionPin \`$oc.CaseObj.Path 'Incident trace started'") 'the window can read the pack; the Mail Intel update command is unchanged; an incident trace pins the definitions'
}finally{
  if($env:TC_KEEP){"kept: $work"}else{Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue}
}
"$fail failure(s)";if($fail){exit 1}
