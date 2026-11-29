$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# 7.5 Phase B3: the artifact library screen's commands (artifactsList, artifactsDef), the case pin banner and the
# "new since this case" marks, and that the screen is wired. Args: app folder, fixtures\northwind folder. Needs Python 3.
$app=(Resolve-Path $(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})).Path
if(-not $env:TC_PYTHON){$env:TC_PYTHON=(Get-Command python3 -ErrorAction SilentlyContinue).Source}
$work=Join-Path ([IO.Path]::GetTempPath()) ('tclib-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $work)
$env:RAR_ROOT=$work;$env:RAR_DATA=$work
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
try{
. (Join-Path $app 'V72-Diag.ps1');. (Join-Path $app 'V72-Mail.ps1');. (Join-Path $app 'V74-Custody.ps1');. (Join-Path $app 'V75-Definitions.ps1')
Copy-Item -Recurse (Join-Path $app 'artifacts') (Join-Path $work 'artifacts')
$p=[IO.File]::ReadAllText((Join-Path $app 'artifacts/artifacts-pack.json')) | ConvertFrom-Json
$script:open=$null;function Get-TcOpenCase {$script:open}

# no open case
$l=Get-UiArtifactsList;$it=@($l.Items)
Check ($l.Info.Available -and $l.Info.Checked -eq 'ok' -and $it.Count -eq [int]$p.Count -and $null -eq $l.Pin) ('the library lists every definition of the pack in use ('+$it.Count+'), checked, no case banner without an open case')
$u=@($it | Where-Object {$_.id -eq 'TC-WIN-DEV-0001'})
Check ($u.Count -eq 1 -and $u[0].platform -eq 'windows' -and $u[0].validation -eq 'fixture-tested' -and $u[0].sel -like 'HKEY_LOCAL_MACHINE\System\CurrentControlSet\Enum\USBSTOR' -and $u[0].find -like '*MountPoints2*' -and @($u[0].questions) -contains 'external-storage' -and $u[0].default_collect) 'a row carries what the filters and search need (platform, validation, question, every location)'
$ev=@($it | Where-Object {$_.id -eq 'TC-WIN-EVT-0001'});Check ($ev.Count -eq 1 -and $ev[0].sel -match '^Security 4624, 4625') 'event log locations are shown as channel and event IDs'
Check (@($it | Where-Object {$_.isNew}).Count -eq 0) 'nothing is marked new without an open case'
Check (@($it | Where-Object {$_.origin -ne 'traceCORE' -and $_.default_collect}).Count -eq 0 -and @($p.Definitions | Where-Object {$_.origin -ne 'traceCORE' -and $_.establishes -match 'keeps a copy'}).Count -eq 0) 'imported locations are not collected by default and no longer claim "traceCORE keeps a copy"'

# the detail command
$d=Get-UiArtifactsDef ([pscustomobject]@{Id='TC-WIN-RA-0004'})
Check ($d.Def.name -eq 'Remote Desktop client history' -and $d.Def.limitations -like '*outgoing connections only*' -and @($d.Where).Count -eq 2) 'one definition in full, with what it can and cannot establish and where it is kept'
$bad=0;foreach($x in @('..\..\x','TC-WIN-DEV-0001; rm','','TC-WIN-ZZZ-9999')){try{[void](Get-UiArtifactsDef ([pscustomobject]@{Id=$x}));$bad++}catch{}}
Check ($bad -eq 0) 'malformed or unknown IDs are refused'

# an open case that has not used definitions yet, then one pinned to an older pack
$case=Join-Path $work 'Cases/M1/cases/C1';[void](New-Item -ItemType Directory -Force -Path $case)
$script:open=[pscustomobject]@{Case='WORKSTATION-01';CaseObj=[pscustomobject]@{Path=$case}}
$l=Get-UiArtifactsList;Check ($l.Pin.Case -eq 'WORKSTATION-01' -and -not $l.Pin.Version) 'open case without a pin: the banner says it pins at first use'
$pin=Add-TcDefinitionPin $case 'test';Check (@($pin.Ids).Count -eq [int]$p.Count) 'a new pin records the IDs it covered'
$l=Get-UiArtifactsList;Check ($l.Pin.Same -and @($l.Items | Where-Object {$_.isNew}).Count -eq 0) 'pinned to this pack: same, nothing new'
$old=[IO.File]::ReadAllText((Join-Path $case 'definitions-pin.json')) | ConvertFrom-Json
$old.Version='2026.11.28';$old.ContentSha256='0'*64;$old.Ids=@($old.Ids | Where-Object {$_ -notin 'TC-WIN-DEV-0001','TC-WIN-RA-0004'})
[IO.File]::WriteAllText((Join-Path $case 'definitions-pin.json'),(ConvertTo-Json -InputObject $old -Depth 4))
$l=Get-UiArtifactsList;$nw=@($l.Items | Where-Object {$_.isNew} | ForEach-Object {$_.id} | Sort-Object)
Check (-not $l.Pin.Same -and $l.Pin.Version -eq '2026.11.28' -and ($nw -join ',') -eq 'TC-WIN-DEV-0001,TC-WIN-RA-0004') ('pinned to an older pack: exactly the definitions added since are marked new ('+($nw -join ', ')+')')
$old.PSObject.Properties.Remove('Ids');[IO.File]::WriteAllText((Join-Path $case 'definitions-pin.json'),(ConvertTo-Json -InputObject $old -Depth 4))
$l=Get-UiArtifactsList;Check (@($l.Items | Where-Object {$_.isNew}).Count -eq 0 -and -not $l.Pin.Same) 'an older pin without IDs (Phase B1) marks nothing new rather than guessing'
Check ((Get-Content -LiteralPath (Join-Path $case 'definitions-pin.json') -Raw) -match '2026.11.28') 'reading the library never changes a case pin'

# wiring
$bs=[IO.File]::ReadAllText((Join-Path $app 'UI-Bridge.ps1'))
Check ($bs -match 'artifactsList=\{Get-UiArtifactsList\}' -and $bs -match 'artifactsDef=\{param\(\$a\) Get-UiArtifactsDef \$a\}') 'the window can list and open definitions'
$ui=Join-Path $app 'ui';if(Test-Path -LiteralPath $ui){$aj=[IO.File]::ReadAllText((Join-Path $ui 'app.js'));$pj=[IO.File]::ReadAllText((Join-Path $ui 'proto.js'));$ix=[IO.File]::ReadAllText((Join-Path $ui 'index.html'))
  Check ($aj -match "call\('artifactsList'\)" -and $aj -match "call\('artifactsDef'" -and $pj -match "navItem\('Artifact library', 'library', 'library'\)" -and $ix -match 'What it cannot establish') 'the Artifact library screen is in the menu and reads from traceCORE'}
}finally{Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue}
"$fail failure(s)";if($fail){exit 1}
