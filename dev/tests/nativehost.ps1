$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
# 7.5 Phase F1: the engine on macOS and Linux. What this computer can do (capabilities), Windows-only commands that
# answer with the reason, the engine loop behind the native window, the window's screens for an unavailable tool,
# and a parity sweep of the commands that must work the same everywhere. Args: app folder, fixtures\northwind folder.
$app=(Resolve-Path $(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})).Path
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
$work=Join-Path ([IO.Path]::GetTempPath()) ('tcnh-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $work)
$unix=((Get-Variable -Name IsLinux -ErrorAction SilentlyContinue) -and $IsLinux) -or ((Get-Variable -Name IsMacOS -ErrorAction SilentlyContinue) -and $IsMacOS)
try{
. (Join-Path $app 'V75-Platform.ps1')

# capabilities and the command guard, as Windows sees them
function Get-UiHostOs {'windows'}
$c=Get-UiCapabilities
Check ($c.Os -eq 'windows' -and @($c.Unavailable).Count -eq 0) 'on Windows nothing is switched off'
Check ($null -eq (Test-UiCommandAllowed 'healthStart') -and $null -eq (Test-UiCommandAllowed 'traceStart')) 'on Windows every command runs as before'

# as macOS sees them
function Get-UiHostOs {'macos'}
$c=Get-UiCapabilities;$u=@($c.Unavailable)
Check ($c.OsName -eq 'macOS' -and (($u | ForEach-Object {$_.Screen}) -join ',') -eq 'health,usage,fraud,offline') 'on macOS the IT health check, usage timeline, incident trace and offline examination are switched off'
Check (@($u | Where-Object {-not $_.Why -or -not $_.Instead -or -not $_.Here -or -not $_.Short}).Count -eq 0 -and $u[0].Why -match 'None of these exist on macOS') 'each says why, what to do instead and what to use on this computer'
$blocked='healthSetup','healthStart','healthRebuild','usageStart','usageTemplate','traceSetup','traceStart','traceActive','preflightStart','offSetup','offUnlock','offStart','classic'
$open='casesTree','caseOpen','exVerify','exAdd','exExport','timelineBuild','timelineQuery','evSetup','evRead','emailCheck','artifactsList','findings','persistence','remoteAudit','importRun','m365Collect','reports','info','capabilities','offlineSomething'
Check (@($blocked | Where-Object {-not (Test-UiCommandAllowed $_)}).Count -eq 0) ('the Windows-only commands are refused on macOS ('+$blocked.Count+')')
Check (@($open | Where-Object {Test-UiCommandAllowed $_}).Count -eq 0) 'cases, packages, timelines, findings, evidence, email and the library are not'
Check ((Test-UiCommandAllowed 'healthStart') -eq 'Not available on macOS: IT health check reads the Windows PC traceCORE runs on.') 'a refused command answers with the reason, not an empty result'
function Get-UiHostOs {'linux'}
Check ((Test-UiCommandAllowed 'offStart') -match '^Not available on Linux: Offline examination' -and (@(Get-UiCapabilities).Unavailable | Where-Object {$_.Screen -eq 'offline'}).Here -match 'tccollect --offline') 'on Linux the offline examination points to tccollect --offline'

# wiring: the bridge and the window
$bs=[IO.File]::ReadAllText((Join-Path $app 'UI-Bridge.ps1'))
Check ($bs -match "V75-Platform\.ps1" -and $bs -match 'capabilities=\{param\(\$a\) Get-UiCapabilities\}' -and $bs -match '\$na=Test-UiCommandAllowed \$Name;if\(\$na\)') 'the bridge loads the platform part, lists capabilities and refuses before running a command'
$ui=Join-Path $app 'ui';if(Test-Path -LiteralPath $ui){$aj=[IO.File]::ReadAllText((Join-Path $ui 'app.js'));$pj=[IO.File]::ReadAllText((Join-Path $ui 'proto.js'));$ix=[IO.File]::ReadAllText((Join-Path $ui 'index.html'))
  Check ($aj -match "call\('capabilities'\)" -and $aj -match "if \(this\.capOff\(screen\)\) \{ super\.go\('unavail'" -and $aj -match "c\.Os === 'windows'\) \{ self\.refreshWindows\(\)") 'the window asks what this computer can do and opens the explanation instead of a Windows-only screen'
  Check ($pj -match "isUnavail: s\.screen === 'unavail'" -and $ix -match '>WINDOWS<' -and $ix -match 'Windows only' -and $ix -match 'capBand' -and $pj -match 'capBand') 'greyed menu items with a WINDOWS tag, greyed Home tiles and the Home band are in the screens'}

if($unix){
    # the engine loop behind the native window: one request per line in, one reply per line out, in order
    $env:RAR_DATA=$work;$env:RAR_ROOT=$app
    $ps=[Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    $psi=New-Object Diagnostics.ProcessStartInfo $ps
    foreach($a in '-NoProfile','-NonInteractive','-File',(Join-Path $app 'Host-Loop.ps1'),$app){$psi.ArgumentList.Add($a)}
    $psi.RedirectStandardInput=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true;$psi.UseShellExecute=$false
    $p=[Diagnostics.Process]::Start($psi)
    $null=$p.StandardError.ReadToEndAsync()
    $req=@('{"id":1,"cmd":"capabilities","args":"{}"}','{"id":2,"cmd":"healthStart","args":"{}"}','{"id":3,"cmd":"casesTree","args":"{}"}','not json','{"id":5,"cmd":"Remove-Item","args":"{}"}','{"id":6,"cmd":"info","args":"{}"}')
    foreach($r in $req){$p.StandardInput.WriteLine($r)};$p.StandardInput.Close()
    $out=@();while($null -ne ($l=$p.StandardOutput.ReadLine())){if($l.StartsWith('{"id":')){$out+=$l}}
    [void]$p.WaitForExit(30000)
    $j=@($out | ForEach-Object {$_ | ConvertFrom-Json})
    Check ($j.Count -eq 6 -and (($j | ForEach-Object {$_.id}) -join ',') -eq '1,2,3,0,5,6') 'the engine loop answers every line, in order, with its id'
    Check ($j[0].ok -and $j[0].value.Os -ne 'windows' -and @($j[0].value.Unavailable).Count -eq 4) 'capabilities come back from the real engine on this computer'
    Check (-not $j[1].ok -and $j[1].unavailable -and $j[1].error -match '^Not available on (macOS|Linux): IT health check') 'a Windows-only command is refused with the reason'
    Check ($j[2].ok -and ($j[2].value.Json | ConvertFrom-Json).Root -like ($work.TrimEnd('/')+'*')) 'cases are read from the drive root the window gives the engine'
    Check (-not $j[3].ok -and $j[3].error -eq 'Bad request to the engine.' -and -not $j[4].ok -and $j[4].error -eq 'Unknown command: Remove-Item') 'malformed lines and unlisted commands are refused'
    Check ($j[5].ok -and $j[5].value.Computer -and $j[5].value.User -notmatch '^\\') 'the computer and examiner names are filled in from the system, as Windows sets them'

    # parity sweep: the commands that must work the same on every computer
    $env:TC_PYTHON=$(if($env:TC_PYTHON){$env:TC_PYTHON}else{(Get-Command python3 -ErrorAction SilentlyContinue).Source})
    $sweep=@('info','reports','capabilities','casesTree','artifactsInfo','artifactsList','defsStatus','updStatus','keysStatus','trustStatus','ghStatus','settingsGet','components','itProfiles','emailList','diagSummary','ctList','evSetup','itDetect')
    $sc=Join-Path $work 'sweep.ps1'
    Set-Content -LiteralPath $sc -Encoding UTF8 -Value ('. (Join-Path '''+$app+''' ''UI-Bridge.ps1'')'+"`n"+'foreach($c in '''+($sweep -join ''',''')+'''){$r=Invoke-UiCommand $c ''{}'';$o=$r | ConvertFrom-Json;if(-not $o.ok){''BAD ''+$c+'': ''+$o.error}else{''OK ''+$c}}')
    $res=@(& $ps -NoProfile -NonInteractive -File $sc 2>$null | Where-Object {$_ -match '^(OK|BAD) '})
    $bad=@($res | Where-Object {$_ -like 'BAD *'})
    Check ($res.Count -eq $sweep.Count -and $bad.Count -eq 0) ('the shared commands answer under PowerShell 7 here ('+@($res | Where-Object {$_ -like 'OK *'}).Count+' of '+$sweep.Count+')'+$(if($bad.Count){': '+($bad -join '; ')}else{''}))
    $dg=Join-Path $work 'dg.ps1';Set-Content -LiteralPath $dg -Value ('. (Join-Path '''+$app+''' ''V72-Diag.ps1'');(Get-RarEnvironment).Keys -join '',''')
    $keys=[string](& $ps -NoProfile -NonInteractive -File $dg 2>&1 | Select-Object -Last 1)
    Check ($keys -match 'OperatingSystem' -and $keys -notmatch '(^|,)Windows(,|$)') 'diagnostics name the operating system instead of reading the Windows registry'
}else{"skip the engine loop and parity sweep (they run on macOS and Linux)"}

# the native window's source: the same rules as traceCORE.exe
$hn=$null;foreach($cand in @((Join-Path $app '../src/host-native/Program.cs'),(Join-Path $PSScriptRoot '../../src/host-native/Program.cs'),(Join-Path $PSScriptRoot '../host-native/Program.cs'))){if(Test-Path -LiteralPath $cand){$hn=$cand;break}}
if($hn){$h=[IO.File]::ReadAllText($hn)
  Check ($h -match 'SetDevToolsEnabled\(dev\)' -and $h -match 'SetContextMenuEnabled\(dev\)' -and $h -match 'TC_DEV') 'developer tools and the context menu are off unless asked for'
  Check ($h -match 'RAR_HOST_EXE", null' -and $h -match 'ArgumentList\.Add' -and $h -notmatch 'UseShellExecute = true') 'the engine starts with fixed arguments, no shell, and workers run under PowerShell 7'
  Check ($h -match 'a\.ValueKind != JsonValueKind\.Object\) return false' -and $h -match '\^\[A-Za-z\]\[A-Za-z0-9\]\{0,40\}\$') 'only {id, cmd, args} messages with a plain command name reach the engine'
  Check ($h -match 'Directory\.GetParent\(appRoot' -and $h -match 'AppContext\.BaseDirectory' -and $h -notmatch 'GetCurrentDirectory') 'the drive is found from where the program is, never the current folder'
  Check ($h -match 'The traceCORE engine stopped while doing this\. It has been restarted' -and $h -match 'PoolSize = 3') 'a stopped engine fails its open request clearly and is restarted; three engines like Windows'
}else{"skip the native window source (not next to this app folder)"}
}finally{Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue}
"$fail failure(s)";if($fail){exit 1}
