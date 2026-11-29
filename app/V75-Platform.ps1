# traceCORE 7.5 Phase F1: what this computer can do. On macOS and Linux the screens that read the
# Windows PC traceCORE runs on are switched off with the reason, and their commands answer with it.
Set-StrictMode -Version 2.0
function Get-UiHostOs {
    # windows, macos or linux. PS 5.1 has no $IsMacOS/$IsLinux, so it is always Windows there.
    if((Get-Variable -Name IsMacOS -ErrorAction SilentlyContinue) -and $IsMacOS){return 'macos'}
    if((Get-Variable -Name IsLinux -ErrorAction SilentlyContinue) -and $IsLinux){return 'linux'}
    return 'windows'
}
function Get-UiCapabilities {
    # What this computer can do. Screens that read the Windows PC traceCORE runs on are listed as unavailable on macOS and Linux.
    $os=Get-UiHostOs
    $name=switch($os){'macos'{'macOS'}'linux'{'Linux'}default{'Windows'}}
    $ver='';$arch=''
    try{$arch=[string][Runtime.InteropServices.RuntimeInformation]::OSArchitecture}catch{}
    if($os -eq 'windows'){try{$ver=[string][Environment]::OSVersion.Version}catch{}}
    elseif($os -eq 'macos'){try{$pv=(& /usr/bin/sw_vers -productVersion 2>$null);$bv=(& /usr/bin/sw_vers -buildVersion 2>$null);$ver=[string]$pv;if($bv){$ver+=' ('+[string]$bv+')'}}catch{}}
    else{try{if(Test-Path -LiteralPath '/etc/os-release'){foreach($l in @(Get-Content -LiteralPath '/etc/os-release')){if($l -like 'PRETTY_NAME=*'){$ver=($l.Substring(12)).Trim('"')}}}}catch{}}
    $archText=switch($arch){'Arm64'{$(if($os -eq 'macos'){'Apple silicon'}else{'ARM64'})}'X64'{$(if($os -eq 'macos'){'Intel'}else{'x64'})}default{$arch}}
    $un=@()
    if($os -ne 'windows'){
        $col=$(if($os -eq 'macos'){'Collect from this computer, in the menu.'}else{'Collect from this computer, in the menu.'})
        $un=@(
            [pscustomobject]@{Screen='health';Name='IT health check';Short='Reads Windows settings, updates and event logs of the PC it runs on.';Why='It reads Windows Update, Defender, firewall, BitLocker, event logs and the registry of the computer traceCORE is running on. None of these exist on '+$name+', so it is switched off here rather than showing empty results.';Instead='Run traceCORE from the drive on the Windows PC. A health report made there opens here under Reports.';Here=$col}
            [pscustomobject]@{Screen='usage';Name='Usage timeline';Short='Reads Windows activity records of the PC it runs on.';Why='It reads Windows activity records (event logs, Prefetch, jump lists and the registry) of the computer traceCORE is running on. None of these exist on '+$name+', so it is switched off here rather than showing empty results.';Instead='Run traceCORE from the drive on the Windows PC. A usage report made there opens here under Reports.';Here=$col}
            [pscustomobject]@{Screen='fraud';Name='Incident trace';Short='Collects from the Windows PC it runs on. Here: Collect from this computer.';Why='It collects from the Windows PC traceCORE is running on: remote-access tools, sign-ins, browser and email traces, deleted files and security software. It does not collect from '+$name+'.';Instead='Run traceCORE from the drive on the Windows PC, then export the run as a package or open the case here.';Here=$col}
            [pscustomobject]@{Screen='offline';Name='Offline examination';Short='Unlocks and copies from a Windows drive using Windows tools.';Why='It unlocks BitLocker and copies evidence from a Windows drive using tools that only run on Windows. It is switched off on '+$name+'.';Instead='Connect the drive to a Windows PC and run traceCORE there, or boot the PC from the traceCORE drive.';Here=$(if($os -eq 'linux'){'For an unencrypted Linux disk mounted read-only: tccollect --offline.'}else{$col})}
        )
    }
    [pscustomobject]@{Os=$os;OsName=$name;OsVersion=$ver;Arch=$arch;ArchText=$archText;Unavailable=$un;Collect=($os -ne 'windows')}
}
function Test-UiCommandAllowed {
    # Windows-only command families answer with the reason instead of empty results on macOS and Linux.
    param([string]$Name)
    $os=Get-UiHostOs
    if($os -eq 'windows'){if($Name -match '^collect'){return 'Not available on Windows: use Incident trace to collect from a Windows PC.'};return $null}
    $map=[ordered]@{'^(traceSetup|traceChecks|traceStart|traceProgress|traceStop|traceActive|preflight)'='Incident trace';'^health'='IT health check';'^usage'='Usage timeline';'^off(Setup|Unlock|Start|Status|Stop|Result)$'='Offline examination';'^classic$'='The classic window'}
    foreach($k in $map.Keys){if($Name -match $k){$n=$(if($os -eq 'macos'){'macOS'}else{'Linux'});return ('Not available on '+$n+': '+$map[$k]+' reads the Windows PC traceCORE runs on.')}}
    return $null
}
function Initialize-TcPlatformEnv {
    # Parity on macOS and Linux: the engine names the computer and the examiner from COMPUTERNAME, USERNAME and
    # USERDOMAIN as Windows sets them. Fill the missing ones from .NET once, in this process only.
    if((Get-UiHostOs) -eq 'windows'){return}
    if(-not $env:COMPUTERNAME){$h=[Environment]::MachineName;if($h -like '*.local'){$h=$h.Substring(0,$h.Length-6)};$env:COMPUTERNAME=$h}
    if(-not $env:USERNAME){$env:USERNAME=[Environment]::UserName}
    if(-not $env:USERDOMAIN){$env:USERDOMAIN=$env:COMPUTERNAME}
}
Initialize-TcPlatformEnv
