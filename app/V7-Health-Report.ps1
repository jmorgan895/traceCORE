# traceCORE - IT health check: findings rules, executive summary, timeline, HTML/PDF/CSV, run.
# The rules below turn what the computer recorded into plain-English findings with "what it means" and
# "what to do", so the report stands on its own. They are fixed thresholds, not judgment: read the
# evidence tables before acting on anything serious.

$script:HcVersion=$(if(Get-Command Get-TcAppVersion -ErrorAction SilentlyContinue){Get-TcAppVersion -Short}else{'7.5'})
$script:HcAreaNames=[ordered]@{Performance='Performance & reliability';Security='Security health';Updates='Updates & software';Hardware='Hardware';Network='Network'}
$script:HcSevOrder=@{Critical=0;High=1;Medium=2;Low=3}
$script:HcSevLabel=@{Critical='Act now';High='Fix soon';Medium='Plan to fix';Low='Worth a look'}
$script:HcSevColor=@{Critical='#A12C32';High='#C4521C';Medium='#9A6408';Low='#2F6AA3'}

# ---------- model helpers ----------
function ConvertTo-HcPlain {
    param($Row)
    if($null -eq $Row){return $null}
    $o=[ordered]@{}
    foreach($p in $Row.PSObject.Properties){
        $v=$p.Value
        if($v -is [datetime]){$v=Format-HcTime $v}
        elseif($v -is [System.Collections.IDictionary]){$v=[pscustomobject]$v}
        elseif($v -is [array]){$v=(@($v) | ForEach-Object {[string]$_}) -join '; '}
        $o[$p.Name]=$v
    }
    [pscustomobject]$o
}
function ConvertTo-HcModel {
    # Plain, JSON-safe model: times are 'yyyy-MM-dd HH:mm:ss' local strings.
    param($Request)
    $tables=[ordered]@{}
    foreach($k in $script:Hc.Tables.Keys){$tables[$k]=@($script:Hc.Tables[$k] | ForEach-Object {ConvertTo-HcPlain $_})}
    $ev=@($script:Hc.Events | ForEach-Object {
        $d=[ordered]@{}
        if($_.Data){$n=0;foreach($p in $_.Data.PSObject.Properties){$v=[string]$p.Value;if($v.Length -le 300){$d[$p.Name]=$v;$n++};if($n -ge 20){break}}}
        [pscustomobject]@{Time=(Format-HcTime $_.Time);Area=$_.Area;Kind=$_.Kind;Severity=$_.Severity;What=$_.What;Detail=[string]$_.Detail;Source=$_.Source;Record=[string]$_.Record;Data=[pscustomobject]$d}
    } | Sort-Object Time)
    [pscustomobject]@{
        Tool='traceCORE';Version=$script:HcVersion
        Computer=$(if($script:Hc.Facts.Contains('ComputerName')){[string]$script:Hc.Facts['ComputerName']}else{$env:COMPUTERNAME});Offline=[bool]($script:Hc.PSObject.Properties['EvtxDir'] -and $script:Hc.EvtxDir);RunBy=$(try{[Security.Principal.WindowsIdentity]::GetCurrent().Name}catch{[Environment]::UserName})
        Produced=(ConvertTo-HcTargetTime (Get-Date)).ToString('yyyy-MM-dd HH:mm:ss')
        Start=(Format-HcTime $script:Hc.Start);End=(Format-HcTime $script:Hc.End)
        Areas=@($Request.Areas);CaseNumber=[string](Get-HcProp $Request 'CaseNumber' '');Examiner=[string](Get-HcProp $Request 'Examiner' '');Purpose=[string](Get-HcProp $Request 'Purpose' '')
        IsAdmin=$script:Hc.IsAdmin;Options=$script:Hc.Options
        Facts=[pscustomobject]$script:Hc.Facts
        Checks=@($script:Hc.Checks.ToArray());Coverage=@($script:Hc.Coverage.ToArray());HostChanges=@($script:Hc.HostChanges.ToArray() | Sort-Object -Unique)
        Events=$ev;Tables=[pscustomobject]$tables
    }
}
function Get-HcT {param([string]$S) if(-not $S){return $null};[datetime]::ParseExact($S,'yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)}
function Get-HcFact {param($HM,[string]$Name,$Default=$null) Get-HcProp $HM.Facts $Name $Default}
function Get-HcTable {param($HM,[string]$Name) @(@(Get-HcProp $HM.Tables $Name @()) | Where-Object {$null -ne $_})}
function Get-HcEv {param($HM,[string[]]$Kinds) @(@($HM.Events) | Where-Object {$Kinds -contains $_.Kind})}
function Get-HcData {param($E,[string]$Name) [string](Get-HcProp $E.Data $Name '')}
function Join-HcCheck {param($C) if(([string]$C.Check).EndsWith(':')){$C.Check+' '+$C.Value}else{$C.Check+': '+$C.Value}}
function Get-HcChecks {param($HM,[string]$KeyLike) @(@($HM.Checks) | Where-Object {$_.Key -like $KeyLike})}

# ---------- findings ----------
function New-HcFinding {
    param([string]$Area,[string]$Severity,[string]$Title,[string]$Found,[string]$Meaning,[string]$Action,[string]$Evidence='')
    [pscustomobject]@{Area=$Area;Severity=$Severity;Priority=$script:HcSevLabel[$Severity];Title=$Title;WhatWeFound=$Found;WhyItMatters=$Meaning;WhatToDo=$Action;Evidence=$Evidence}
}
function Format-HcTop {
    # "name (count), name (count)" for the most frequent values.
    param($Items,[int]$Top=5)
    (@(@($Items) | Where-Object {$_} | Group-Object | Sort-Object Count -Descending | Select-Object -First $Top | ForEach-Object {$_.Name+' ('+$_.Count+')'})) -join ', '
}
function Get-HcCheckRules {
    # Key pattern, severity when Problem, severity when Warning, title, why it matters, what to do.
    @(
        ,@('Uptime','', 'Low','Not restarted in a long time','Updates finish and memory leaks clear only after a restart.','Restart the computer at the end of the day, or set a maintenance restart.')
        ,@('RamGB','','Medium','Low memory for current Windows and Microsoft 365','Below 8 GB, Windows 11 with Outlook, Teams and a browser runs out of memory and slows down.','Add memory, or plan replacement at the next refresh.')
        ,@('CpuNow','Medium','Low','Processor busy during the scan','A busy processor makes everything feel slow.','See the busiest programs list; update or remove the program using the most.')
        ,@('DiskNow','Medium','Low','Disk busy during the scan','A disk that is always busy is the most common cause of a slow computer, especially older hard drives.','Check what is reading the disk; replace a spinning hard drive with an SSD.')
        ,@('CommitNow','Medium','Low','Memory almost full','When memory fills, Windows swaps to disk and programs freeze or crash.','Close or remove heavy programs; add memory.')
        ,@('StartupCount','','Low','Many programs start with Windows','Each one slows sign-in and uses memory all day.','Turn off start-up items that are not needed (Task Manager > Startup apps).')
        ,@('Stability','High','Medium','Reliability Monitor shows an unstable computer','The stability index drops each time Windows or a program fails.','Open Reliability Monitor (perfmon /rel) and fix the repeating failures listed below.')
        ,@('PageFile','','Low','No page file','Programs can crash with "out of memory" when the page file is turned off.','Let Windows manage the page file size.')
        ,@('AvNone','Critical','','No antivirus is registered','Without antivirus nothing stops known malware.','Turn Microsoft Defender back on or install the company antivirus today.')
        ,@('Av:*','','Medium','Antivirus definitions out of date','Out-of-date antivirus misses new malware.','Update the antivirus and find out why it stopped updating.')
        ,@('AvMulti','','Low','More than one antivirus is switched on','Two real-time antivirus products can slow the computer, block each other and leave gaps.','Keep one as the main protection; set the other to on-demand scanning or remove it.')
        ,@('SecUnsigned:*','High','','Security software program is not validly signed','A product registered in Windows Security Center normally carries a valid signature from its maker. Malware can register a fake antivirus so Windows switches Defender off.','Check the program path and who made it; remove it if it is not the company security software.')
        ,@('SecStale:*','','Low','Windows lists security software whose program is missing','Usually left over from an uninstall. Windows may think the computer is protected when it is not.','Reinstall it, or remove it with the maker removal tool so Windows Security shows the real protection.')
        ,@('SecNotRegistered:*','','Low','Security software installed but not registered with Windows','Windows does not count it as protection; it may be switched off, expired or not fully installed.','Open the product and check that its protection is on and licensed.')
        ,@('SecOffHist','','High','Security software was switched off, paused or changed during the period','While protection is off or an exclusion is added, malware can run undetected. Malware and scammers often do this first.','Find out who did it and why; check the timeline around that time.')
        ,@('FwProducts','','Low','A firewall product is registered but switched off','Windows may rely on that product instead of Windows Firewall.','Switch it on, or remove it so Windows Firewall takes over.')
        ,@('DefRtp','Critical','','Antivirus real-time protection is off','Files are not checked when opened or downloaded.','Turn real-time protection on and find out who turned it off and why.')
        ,@('DefTamper','','Medium','Defender tamper protection is off','Malware and users can switch protection off.','Turn on tamper protection (Windows Security or Intune / Defender portal).')
        ,@('DefSigAge','High','Medium','Defender definitions are old','Defender cannot recognize recent malware.','Run Windows Update and check the computer can reach Microsoft update servers.')
        ,@('DefScan','','Low','No recent antivirus scan','Real-time protection still runs, but no full check has been done lately.','Run a quick scan and check the scan schedule.')
        ,@('DefExcl','High','Medium','Antivirus exclusions found','Excluded folders, files or programs are never scanned. Attackers add exclusions to hide malware.','Confirm each exclusion is needed and approved; remove the rest (Windows Security > Exclusions).')
        ,@('Pua','','Low','Unwanted-app blocking is off','Adware and bundled junk installers get through.','Turn on "Potentially unwanted app blocking" in Windows Security.')
        ,@('Fw:*','High','','Firewall is off','The computer accepts connections it should refuse.','Turn the firewall back on for all network types.')
        ,@('Bl:*','High','Medium','Drive is not encrypted','If the computer is lost or stolen, everything on the drive can be read.','Turn on BitLocker and store the recovery key in Entra ID / Active Directory.')
        ,@('SecureBoot','','Medium','Secure Boot is off','Boot-level malware can load before Windows and antivirus.','Turn on Secure Boot in the firmware (UEFI) settings.')
        ,@('Tpm','','Low','TPM security chip not ready','BitLocker, Windows Hello and Windows 11 need it.','Turn on the TPM (fTPM / PTT) in the firmware settings.')
        ,@('Uac','High','Medium','User Account Control weakened','Programs can make system changes without asking.','Turn User Account Control back to the default level.')
        ,@('Rdp','High','Low','Remote Desktop is turned on','Remote Desktop is one of the most attacked services. Without Network Level Authentication anyone can reach the sign-in screen.','Turn it off if not needed; otherwise require Network Level Authentication and allow it only over VPN.')
        ,@('Smb1','High','','Old file-sharing protocol SMBv1 is on','SMBv1 is used by ransomware such as WannaCry to spread.','Turn off SMB 1.0 in Windows Features.')
        ,@('WDigest','Critical','','Passwords are kept in memory in readable form','Attackers switch this on so they can copy passwords from memory.','Set WDigest UseLogonCredential to 0, restart, and investigate who changed it.')
        ,@('LmLevel','','Medium','Old, weak sign-in protocols allowed','LM/NTLMv1 sign-ins can be cracked quickly.','Set "LAN Manager authentication level" to send NTLMv2 only (level 3 or higher).')
        ,@('AutoLogon','High','Medium','Automatic sign-in is on','Anyone who switches the computer on is signed in; the saved password is readable by administrators.','Turn off automatic sign-in unless it is a locked-down kiosk.')
        ,@('BuiltinAdmin','','Medium','Built-in Administrator account is enabled','It is the first account attackers try.','Disable it and use named administrator accounts (or LAPS).')
        ,@('Guest','High','','Guest account is enabled','Anyone can sign in without a password.','Disable the Guest account.')
        ,@('NoPw:*','High','','Account allowed to have no password','The account can be used without a password.','Set a password or disable the account.')
        ,@('Admins','','Medium','Several people have administrator rights','Every administrator account is a way for malware to take over the whole computer.','Remove administrator rights from people who do not need them every day.')
        ,@('PwLen','','Low','Short passwords allowed for local accounts','Short passwords are guessed quickly.','Set a minimum length of at least 12 (local policy or Intune).')
        ,@('Lockout','','Low','No lock-out after wrong passwords','Unlimited guessing of local passwords is possible.','Set an account lock-out threshold (for example 10 attempts).')
        ,@('AuditLogon','Medium','','Sign-in auditing is off','Failed and successful sign-ins are not recorded, so break-ins cannot be traced.','Turn on Logon auditing (success and failure).')
        ,@('Ports','','Medium','Remote-access ports open to the network','These services accept connections from other devices.','Confirm each one is needed; close or firewall the rest.')
        ,@('Share:*','','Medium','Shared folder open to everyone','Anyone on the network can change or delete the files - ransomware spreads through such shares.','Limit share and folder permissions to the people who need them.')
        ,@('RemoteTools','','Medium','Remote-access programs installed','Remote-access tools are the main way scammers and attackers take control of a computer.','Confirm each tool is company-approved; uninstall the rest.')
        ,@('OddTasks','','High','Scheduled tasks that look unusual','Malware often hides in scheduled tasks that run encoded PowerShell or programs from user folders.','Review each task in the table and delete anything not recognized.')
        ,@('UnsignedAutoruns','','Low','Start-up items without a verified signature','Unsigned programs that start automatically deserve a check; most are harmless.','Review the list; look up anything unfamiliar.')
        ,@('WeakServices','High','','Services ordinary users can reconfigure','A standard user or malware can use these to become administrator.','Fix the service permissions or update the program that installed the service.')
        ,@('NewRoots','','Medium','New root certificates','A root certificate added by someone else can let them read encrypted web traffic.','Confirm each new certificate belongs to known software (for example the company firewall).')
        ,@('SmartScreen','','Low','SmartScreen is off','Windows does not warn before running unknown downloaded programs.','Turn SmartScreen back on.')
        ,@('OsSupport','Critical','Medium','Windows version is out of support','No more security fixes are released for this version.','Upgrade to a supported Windows version (Settings > Windows Update), or replace the computer if it cannot run Windows 11.')
        ,@('LastUpdate','High','Medium','Windows updates are behind','Each missed month leaves known security holes open.','Run Windows Update now and find out why it stopped (failed updates are listed below).')
        ,@('WuService','High','','Windows Update service is disabled','The computer cannot get security updates.','Set the Windows Update service back to Manual and run updates.')
        ,@('NoAuto','','Medium','Automatic updates turned off by policy','Updates only happen if someone runs them by hand.','Confirm updates are pushed another way (WSUS, Intune, RMM); otherwise turn automatic updates on.')
        ,@('RebootPending','','Low','Restart needed to finish updates','Updates are not active until the computer restarts.','Restart the computer.')
        ,@('C2R','','Medium','Microsoft 365 Apps updates are off','Office does not get security fixes.','Turn Office updates back on (File > Account > Update Options).')
        ,@('EosSoftware','High','','Programs past end of support','These programs no longer get security fixes and are common ways in for attackers.','Upgrade or uninstall them (see the installed programs table).')
        ,@('UnsignedDrivers','','Low','Unsigned drivers','Unsigned drivers can be unstable or malicious.','Replace with signed drivers from the device maker.')
        ,@('WingetUpgrades','','Medium','Program updates available from the makers','Out-of-date programs keep security holes the maker has already fixed.','Update them (the Fix-it script can do this with winget, which downloads from each maker''s published package).')
        ,@('Missing','High','Medium','Updates waiting to be installed','Known security holes stay open until these are installed.','Install the listed updates.')
        ,@('Bios','','Low','Firmware (BIOS/UEFI) is more than 3 years old','Firmware updates fix security flaws and stability problems.','Check the maker''s support site for a firmware update.')
        ,@('Disk:*','Critical','Medium','Disk health problem','A failing disk can lose everything on it without warning.','Make sure backups are current today, then replace the disk.')
        ,@('Smart:*','Critical','','Disk predicts its own failure','The disk''s own monitoring says it is about to fail.','Back up now and replace the disk.')
        ,@('Free:*','High','Medium','Drive almost full','Updates fail and Windows slows down when the drive is nearly full.','Free space (Disk Cleanup, old downloads, OneDrive "free up space") or fit a larger drive.')
        ,@('Battery','High','Medium','Battery worn out','The laptop runs for a short time unplugged and may shut off suddenly.','Replace the battery.')
        ,@('Temp:*','High','','Running hot','Overheating slows the computer and shortens its life.','Clean the vents and fan; check the fan works.')
        ,@('BadDevices','','Low','Devices not working','Hardware with a driver problem may not work or may crash Windows.','Update or reinstall the drivers listed.')
        ,@('WifiSignal','','Low','Weak Wi-Fi signal','Weak signal causes slow and dropped connections.','Move closer to the access point, add an access point, or use a cable.')
        ,@('Gateway','Medium','Low','Connection to the router is unreliable','Lost or slow replies to the router point to a Wi-Fi, cable or router problem.','Test with a network cable; check the switch port, cable and access point.')
        ,@('DnsTest','Medium','Low','Name lookups slow or failing','Every website and cloud service starts with a name lookup.','Check the DNS servers set on the network adapter and router.')
        ,@('TimeSource','','Medium','Clock not synchronizing','A wrong clock breaks Microsoft 365 sign-ins and makes logs misleading.','Set the time source (w32tm /resync, or domain time).')
        ,@('Prt','','Medium','Microsoft 365 single sign-on token missing','Users get repeated Microsoft 365 / Teams sign-in prompts.','Run dsregcmd /status in the user''s own session; re-register the device if needed.')
    )
}
function Get-HcFindings {
    param($HM)
    $found=New-Object 'System.Collections.Generic.List[object]'
    $add={param($one) $found.Add($one)}
    $days=[Math]::Max(1.0,((Get-HcT $HM.End)-(Get-HcT $HM.Start)).TotalDays)
    $areas=@($HM.Areas)

    # --- Performance & reliability (events) ---
    if($areas -contains 'Performance'){
        $bs=@(Get-HcEv $HM 'BlueScreen')
        if($bs.Count){& $add (New-HcFinding 'Performance' $(if($bs.Count -ge 2){'Critical'}else{'High'}) ('Windows crashed with a blue screen '+$bs.Count+' time(s)') ('Last on '+$bs[-1].Time+'. Stop codes: '+(Format-HcTop @($bs | ForEach-Object {($_.Detail -replace '^Stop code ','' -split ' ')[0]}))+'.') 'Blue screens are usually caused by a faulty driver, failing memory or disk, or overheating. Work in progress is lost each time.' 'Update chipset, graphics and network drivers and the firmware; run Windows Memory Diagnostic; check the disk health section. Search the stop code for the likely cause.' 'timeline.csv (BlueScreen)')}
        $ur=@(Get-HcEv $HM 'UnexpectedRestart')
        $urOnly=@($ur | Where-Object {$_.Detail -notmatch '^Bug check'})
        if($urOnly.Count){& $add (New-HcFinding 'Performance' $(if($urOnly.Count -ge 3){'High'}else{'Medium'}) ('Computer lost power or froze '+$urOnly.Count+' time(s)') ('Unclean restarts on: '+((@($urOnly | Select-Object -Last 6 | ForEach-Object {$_.Time.Substring(0,16)})) -join ', ')+'.') 'An unclean restart means the computer froze, lost power, or was switched off with the power button. Repeated freezes point to hardware, drivers or power problems; files being saved at the time can be damaged.' 'Ask the user what happened at those times. Check the power supply, battery and UPS; update drivers and firmware.' 'timeline.csv (UnexpectedRestart)')}
        $cr=@(Get-HcEv $HM 'AppCrash');$crApps=@($cr | ForEach-Object {(($_.Detail -split ' \(')[0])} | Group-Object | Where-Object {$_.Count -ge 3} | Sort-Object Count -Descending)
        if($crApps.Count){& $add (New-HcFinding 'Performance' $(if(($crApps[0].Count/$days) -ge 1){'High'}else{'Medium'}) ('Programs crashing repeatedly: '+((@($crApps | Select-Object -First 3 | ForEach-Object {$_.Name})) -join ', ')) ('Crashes in the period: '+((@($crApps | Select-Object -First 6 | ForEach-Object {$_.Name+' '+$_.Count+'x'})) -join ', ')+' ('+$cr.Count+' crashes in all).') 'Repeated crashes lose work and usually have one fix: an update, a repair, or a bad add-in.' 'Update or repair the programs listed (for Office: Quick Repair; for Outlook: start in safe mode to test add-ins). The failing part is shown in the timeline.' 'timeline.csv (AppCrash)')}
        $hg=@(Get-HcEv $HM 'AppHang');$hgApps=@($hg | Group-Object Detail | Where-Object {$_.Count -ge 5} | Sort-Object Count -Descending)
        if($hgApps.Count){& $add (New-HcFinding 'Performance' 'Medium' ('Programs freezing: '+((@($hgApps | Select-Object -First 3 | ForEach-Object {$_.Name})) -join ', ')) ('"Not responding" events: '+((@($hgApps | Select-Object -First 6 | ForEach-Object {$_.Name+' '+$_.Count+'x'})) -join ', ')+'.') 'Freezes waste time and often lead to force-closing and lost work. They usually come from low memory, a busy disk, or a slow network share.' 'Check memory and disk findings; update the program; check mapped drives and network speed if it opens files from the network.' 'timeline.csv (AppHang)')}
        $boot=@(Get-HcEv $HM 'Boot' | ForEach-Object {$v=0.0;[void][double]::TryParse((Get-HcData $_ 'BootTime'),[ref]$v);$v/1000} | Where-Object {$_ -gt 0} | Sort-Object)
        if($boot.Count){
            $med=$boot[[int][Math]::Floor(($boot.Count-1)/2)]
            if($med -gt 90){
                $slow=Format-HcTop @(Get-HcEv $HM 'BootSlowItem' | ForEach-Object {($_.Detail -split ' added ')[0]})
                & $add (New-HcFinding 'Performance' $(if($med -gt 180){'High'}else{'Medium'}) ('Slow start-up: typically '+[Math]::Round($med)+' seconds') ('Median of '+$boot.Count+' start-ups: '+[Math]::Round($med)+' s (slowest '+[Math]::Round($boot[-1])+' s).'+$(if($slow){' Items Windows blamed: '+$slow+'.'}else{''})) 'A healthy computer with an SSD is ready in under a minute. Slow start-ups cost time every day and often point to too many start-up programs, an old hard drive or a slow network.' 'Remove unneeded start-up programs, replace a spinning hard drive with an SSD, update the drivers and services listed.' 'timeline.csv (Boot, BootSlowItem)')
            }
        }
        $sd=@(Get-HcEv $HM 'Shutdown' | ForEach-Object {$v=0.0;[void][double]::TryParse((Get-HcData $_ 'ShutdownTime'),[ref]$v);$v/1000} | Where-Object {$_ -gt 0} | Sort-Object)
        if($sd.Count){$med=$sd[[int][Math]::Floor(($sd.Count-1)/2)];if($med -gt 90){& $add (New-HcFinding 'Performance' 'Low' ('Slow shut-down: typically '+[Math]::Round($med)+' seconds') ('Items Windows blamed: '+(Format-HcTop @(Get-HcEv $HM 'ShutdownSlowItem' | ForEach-Object {($_.Detail -split ' added ')[0]}))+'.') 'Users may switch off with the power button instead, which can damage files and updates.' 'Update or remove the programs and services listed.' 'timeline.csv (ShutdownSlowItem)')}}
        $lm=@(Get-HcEv $HM 'LowMemory')
        if($lm.Count){& $add (New-HcFinding 'Performance' $(if($lm.Count -ge 5){'High'}else{'Medium'}) ('Windows ran out of memory '+$lm.Count+' time(s)') ($(if(Get-HcFact $HM 'RamGB'){'Memory installed: '+(Get-HcFact $HM 'RamGB')+' GB. '}else{''})+'Windows closes or freezes programs when this happens. '+$lm[-1].Message) 'Programs are being slowed or closed because memory is full.' 'Add memory or reduce what runs at once (browser tabs, start-up programs). Check the busiest programs list for a program using too much.' 'timeline.csv (LowMemory)')}
        $sc=@(Get-HcEv $HM 'ServiceCrash','ServiceFail' | Group-Object Detail | Where-Object {$_.Count -ge 3} | Sort-Object Count -Descending)
        if($sc.Count){& $add (New-HcFinding 'Performance' 'Medium' ('Background services failing: '+((@($sc | Select-Object -First 3 | ForEach-Object {$_.Name})) -join ', ')) ((@($sc | Select-Object -First 6 | ForEach-Object {$_.Name+' '+$_.Count+'x'})) -join ', ') 'A failing service usually means a program is broken or half-uninstalled; it can also slow start-up.' 'Repair or reinstall the program that owns each service, or remove it if no longer used.' 'timeline.csv (ServiceCrash, ServiceFail)')}
    }
    # --- Hardware (events) ---
    if($areas -contains 'Hardware'){
        $de=@(Get-HcEv $HM 'DiskError')
        if($de.Count){& $add (New-HcFinding 'Hardware' $(if($de.Count -ge 10){'Critical'}else{'High'}) ('Disk errors recorded ('+$de.Count+')') ('Last on '+$de[-1].Time+': '+$de[-1].Detail) 'Read/write errors are an early sign of a failing disk, cable or controller. Data loss can follow.' 'Make sure the backup is current, then check the disk health section; replace the disk if errors continue.' 'timeline.csv (DiskError)')}
        $dr=@(Get-HcEv $HM 'DiskReset');if($dr.Count -ge 5){& $add (New-HcFinding 'Hardware' 'Medium' ('Disk controller resets ('+$dr.Count+')') 'The disk stopped responding and Windows had to reset it.' 'This causes freezes of several seconds and can come before a disk failure.' 'Update the storage/chipset driver and firmware; check the disk health.' 'timeline.csv (DiskReset)')}
        $fs=@(Get-HcEv $HM 'FileSystem');if($fs.Count){& $add (New-HcFinding 'Hardware' 'Medium' ('File system problems found ('+$fs.Count+')') $fs[-1].Detail 'Damaged file system structures can make files unreadable.' 'Run chkdsk /scan on the drive; check disk health and backups.' 'timeline.csv (FileSystem)')}
        $wh=@(Get-HcEv $HM 'Whea');if($wh.Count){& $add (New-HcFinding 'Hardware' $(if(@($wh | Where-Object {$_.Detail -match 'fatal'}).Count -or $wh.Count -ge 10){'High'}else{'Medium'}) ('Hardware errors reported ('+$wh.Count+')') ('Last: '+$wh[-1].Detail) 'The processor, memory or a PCI device reported an error. These come before crashes and blue screens.' 'Update firmware and chipset drivers; run memory diagnostics; contact the maker if under warranty.' 'timeline.csv (Whea)')}
        $th=@(Get-HcEv $HM 'Thermal');if($th.Count -ge 20){& $add (New-HcFinding 'Hardware' 'Medium' ('Processor slowed down '+$th.Count+' times (heat or power limits)') 'The firmware reduced processor speed.' 'This makes the computer feel slow; the usual cause is dust in the fan or vents, a failing fan, or a weak power adapter.' 'Clean the fan and vents, check the fan works, and use the correct power adapter.' 'timeline.csv (Thermal)')}
        $dp=@(Get-HcEv $HM 'DisplayReset');if($dp.Count -ge 3){& $add (New-HcFinding 'Hardware' 'Medium' ('Display driver crashed '+$dp.Count+' times') 'The screen went black or froze for a moment and recovered.' 'Usually an outdated graphics driver or docking-station firmware.' 'Update the graphics driver and dock firmware.' 'timeline.csv (DisplayReset)')}
        $dl=@(Get-HcEv $HM 'DriverLoad');if($dl.Count -ge 3){& $add (New-HcFinding 'Hardware' 'Low' ('Drivers failing to load ('+$dl.Count+')') $dl[-1].Detail 'A device may not work properly.' 'Check Device Manager and update the driver.' 'timeline.csv (DriverLoad)')}
        $mt=@(Get-HcEv $HM 'MemoryTest' | Where-Object {$_.Detail -match 'error|detected'});if($mt.Count){& $add (New-HcFinding 'Hardware' 'High' 'Memory test found errors' $mt[-1].Detail 'Faulty memory causes crashes and damaged files.' 'Replace the faulty memory module.' 'timeline.csv (MemoryTest)')}
        # --- Network (events) ---
        $wd=@(Get-HcEv $HM 'WifiDrop');$wdDays=@($wd | Group-Object {$_.Time.Substring(0,10)})
        if($wd.Count -and ($wd.Count/[double][Math]::Max(1,$wdDays.Count)) -gt 5){& $add (New-HcFinding 'Network' 'Medium' ('Wi-Fi dropping often ('+$wd.Count+' disconnects)') ('About '+[Math]::Round($wd.Count/[double]$wdDays.Count,0)+' per day on days with drops. Networks: '+(Format-HcTop @($wd | ForEach-Object {Get-HcData $_ 'SSID'}))+'.') 'Each drop interrupts Teams calls, file saves and cloud apps.' 'Check the signal where the user sits, update the Wi-Fi driver, turn off power saving on the Wi-Fi adapter, check the access point.' 'timeline.csv (WifiDrop)')}
        $dn=@(Get-HcEv $HM 'DnsTimeout');if($dn.Count -ge 20){& $add (New-HcFinding 'Network' 'Medium' ('Name lookups timing out ('+$dn.Count+')') ('Names most affected: '+(Format-HcTop @($dn | ForEach-Object {Get-HcData $_ 'QueryName'}))) 'Websites and cloud apps feel slow or fail to load.' 'Check the DNS servers on the adapter and router; on a domain, check the domain controller''s DNS.' 'timeline.csv (DnsTimeout)')}
        $dh=@(Get-HcEv $HM 'Dhcp');if($dh.Count -ge 5){& $add (New-HcFinding 'Network' 'Medium' ('Trouble getting a network address ('+$dh.Count+')') $dh[-1].Detail 'Without an address the computer has no network.' 'Check the router''s DHCP pool size and lease settings.' 'timeline.csv (Dhcp)')}
        $ic=@(Get-HcEv $HM 'IpConflict');if($ic.Count){& $add (New-HcFinding 'Network' 'Medium' 'IP address conflict' $ic[-1].Detail 'Two devices with the same address both lose their connection intermittently.' 'Find the device with the same address (shown in the event) and fix its static address or DHCP reservation.' 'timeline.csv (IpConflict)')}
        $ts=@(Get-HcEv $HM 'TimeSync');if($ts.Count -ge 5){& $add (New-HcFinding 'Network' 'Low' ('Clock sync failures ('+$ts.Count+')') $ts[-1].Detail 'A drifting clock causes sign-in failures.' 'Check the time source (w32tm /query /status).' 'timeline.csv (TimeSync)')}
        $gp=@(Get-HcEv $HM 'GroupPolicy');if($gp.Count -ge 3){& $add (New-HcFinding 'Network' 'Medium' ('Group Policy failing ('+$gp.Count+')') $gp[-1].Detail 'Company settings and security policies are not being applied.' 'Check connection to the domain controller, DNS and the computer account.' 'timeline.csv (GroupPolicy)')}
        $ee=@(Get-HcEv $HM 'EntraError');if($ee.Count -ge 10){& $add (New-HcFinding 'Network' 'Low' ('Microsoft 365 sign-in token errors ('+$ee.Count+')') $ee[-1].Detail 'Users may see repeated sign-in prompts in Outlook and Teams.' 'Check the device''s Entra ID registration (dsregcmd /status) and the user''s account.' 'timeline.csv (EntraError)')}
        $pe=@(Get-HcEv $HM 'PrintError');if($pe.Count -ge 5){& $add (New-HcFinding 'Network' 'Low' ('Printing errors ('+$pe.Count+')') $pe[-1].Detail 'Print jobs fail or printers disappear.' 'Update or reinstall the printer driver; check the printer port.' 'timeline.csv (PrintError)')}
    }
    # --- Security (events) ---
    if($areas -contains 'Security'){
        $mw=@(Get-HcEv $HM 'Malware')
        if($mw.Count){& $add (New-HcFinding 'Security' 'Critical' ('Malware detected ('+$mw.Count+' detection(s))') ('Threats: '+(Format-HcTop @($mw | ForEach-Object {Get-HcData $_ 'Threat Name'}))+'. Last on '+$mw[-1].Time+'.') 'Antivirus found malicious or unwanted software. Check that it was removed and how it got in.' 'Confirm the action taken for each detection (timeline), run a full scan, and check the browser downloads and email around those times. Change passwords used on this computer if the threat was a password stealer or remote-access tool.' 'timeline.csv (Malware, MalwareAction)')}
        $lc=@(Get-HcEv $HM 'LogCleared');if($lc.Count){& $add (New-HcFinding 'Security' 'Critical' ('Windows logs were cleared ('+$lc.Count+')') ('On: '+((@($lc | ForEach-Object {$_.Time.Substring(0,16)})) -join ', ')+'.') 'Clearing logs removes the record of what happened. Attackers do this to cover their tracks; IT staff rarely need to.' 'Find out who cleared them and why. If nobody can explain it, treat the computer as compromised.' 'timeline.csv (LogCleared)')}
        $off=@(Get-HcEv $HM 'AvOff');if($off.Count){& $add (New-HcFinding 'Security' 'High' ('Antivirus protection was turned off ('+$off.Count+' time(s))') ('Last on '+$off[-1].Time+'.') 'While protection is off, malware can run undetected. Malware and scammers often switch it off first.' 'Find out who turned it off and why; turn on tamper protection.' 'timeline.csv (AvOff)')}
        $ac=@(Get-HcEv $HM 'AuditChange');if($ac.Count){& $add (New-HcFinding 'Security' 'High' ('Audit policy changed ('+$ac.Count+')') ('Last on '+$ac[-1].Time+'.') 'Changing what Windows records can hide later activity.' 'Confirm the change was planned by IT.' 'timeline.csv (AuditChange)')}
        $gc=@(Get-HcEv $HM 'GroupChange');if($gc.Count){& $add (New-HcFinding 'Security' 'High' ('Accounts added to security groups ('+$gc.Count+')') ((@($gc | Select-Object -Last 5 | ForEach-Object {$_.Time.Substring(0,16)+' '+$_.Detail})) -join '; ') 'Being added to Administrators gives full control of the computer. Attackers add themselves to keep access.' 'Confirm each change was approved; remove any that were not.' 'timeline.csv (GroupChange)')}
        $acc=@(Get-HcEv $HM 'AccountChange' | Where-Object {$_.Source -match '#4720$'});if($acc.Count){& $add (New-HcFinding 'Security' 'Medium' ('New local accounts created ('+$acc.Count+')') ((@($acc | ForEach-Object {$_.Time.Substring(0,16)+' '+$_.Detail})) -join '; ') 'A new local account nobody asked for is a common way attackers keep access.' 'Confirm each account is needed; disable unknown ones.' 'timeline.csv (AccountChange)')}
        $failed=@(Get-HcEv $HM 'FailedSignIn')
        if($failed.Count -ge 10){
            $net=@($failed | Where-Object {(Get-HcData $_ 'LogonType') -in '3','10' -and (Get-HcData $_ 'IpAddress') -notin '','-','127.0.0.1','::1'})
            $sev=if($net.Count -ge 50){'High'}elseif($failed.Count -ge 50 -or $net.Count -ge 10){'Medium'}else{'Low'}
            & $add (New-HcFinding 'Security' $sev ('Failed sign-ins: '+$failed.Count) ('Accounts tried: '+(Format-HcTop @($failed | ForEach-Object {Get-HcData $_ 'TargetUserName'}))+'.'+$(if($net.Count){' From the network: '+$net.Count+' attempts, from '+(Format-HcTop @($net | ForEach-Object {Get-HcData $_ 'IpAddress'}))+'.'}else{' All at this computer (typing mistakes, or a saved old password).'})) 'Many failed sign-ins from the network mean someone or something is guessing passwords. A few at the keyboard are normal typing mistakes; a steady stream from one account usually means an old saved password.' $(if($net.Count -ge 10){'Block the source addresses, make sure Remote Desktop and file sharing are not reachable from the internet, and check the accounts tried use strong passwords.'}else{'Look for a program or mapped drive using an old password for the accounts listed.'}) 'timeline.csv (FailedSignIn)')
        }
        $lo=@(Get-HcEv $HM 'Lockout');if($lo.Count){& $add (New-HcFinding 'Security' 'Medium' ('Accounts locked out ('+$lo.Count+')') ('Accounts: '+(Format-HcTop @($lo | ForEach-Object {Get-HcData $_ 'TargetUserName'}))) 'Lock-outs stop people working and can be a sign of password guessing.' 'Find the source of the wrong passwords (old saved credentials on a phone or mapped drive, or an attack).' 'timeline.csv (Lockout)')}
        $ns=@(Get-HcEv $HM 'NewService' | Where-Object {$_.Detail -notmatch '(?i)\\Windows\\|\\Program Files|\\ProgramData\\Microsoft\\Windows Defender'})
        if($ns.Count){& $add (New-HcFinding 'Security' 'Medium' ('New services installed from unusual places ('+$ns.Count+')') ((@($ns | Select-Object -Last 5 | ForEach-Object {$_.Time.Substring(0,16)+' '+$_.Detail})) -join '; ') 'Services run with full control of the computer. Remote-access tools and malware install themselves as services.' 'Check each one is known software.' 'timeline.csv (NewService)')}
        $rs=@(Get-HcEv $HM 'RemoteSignIn');if($rs.Count){& $add (New-HcFinding 'Security' 'Low' ('Remote Desktop sign-ins ('+$rs.Count+')') ('Who and from where: '+(Format-HcTop @($rs | ForEach-Object {$_.Detail}))) 'Someone connected to this computer remotely.' 'Confirm each connection was expected.' 'timeline.csv (RemoteSignIn)')}
        $au=@(Get-HcEv $HM 'AvUpdateFail');if($au.Count -ge 3){& $add (New-HcFinding 'Security' 'Medium' ('Antivirus updates failing ('+$au.Count+')') $au[-1].Detail 'Antivirus falls behind on new threats.' 'Check internet access to Microsoft update servers and the update source settings.' 'timeline.csv (AvUpdateFail)')}
        $ci=@(Get-HcEv $HM 'CodeIntegrity');if($ci.Count -ge 5){& $add (New-HcFinding 'Security' 'Low' ('Windows blocked unsigned files ('+$ci.Count+')') $ci[-1].Detail 'Something tried to load a driver or file Windows does not trust.' 'Check which program the blocked file belongs to.' 'timeline.csv (CodeIntegrity)')}
    }
    # --- Updates (events) ---
    if($areas -contains 'Updates'){
        $uf=@(Get-HcEv $HM 'UpdateFailed')
        if($uf.Count){
            $grp=@($uf | Group-Object {if($_.Detail -match '(KB\d{6,8})'){$Matches[1]}else{$_.Detail}} | Sort-Object Count -Descending)
            & $add (New-HcFinding 'Updates' $(if($grp[0].Count -ge 3){'High'}else{'Medium'}) ('Windows updates failing ('+$uf.Count+' failures)') ('Most failed: '+((@($grp | Select-Object -First 4 | ForEach-Object {$_.Name+' '+$_.Count+'x'})) -join ', ')+'.') 'An update that keeps failing blocks the ones after it, leaving security holes open.' 'Run the Windows Update troubleshooter, free disk space, then install the update manually from the Microsoft Update Catalog. Error codes are in update-history.csv.' 'update-history.csv, timeline.csv (UpdateFailed)')
        }
    }
    # --- Checklist items turned into findings ---
    $rules=Get-HcCheckRules
    foreach($c in @($HM.Checks | Where-Object {$_.Status -in 'Problem','Warning'})){
        $hit=$null;foreach($r in $rules){if($c.Key -like $r[0]){$hit=$r;break}}
        if($hit){
            $sev=if($c.Status -eq 'Problem'){$hit[1]}else{$hit[2]}
            if(-not $sev){$sev=if($c.Status -eq 'Problem'){'High'}else{'Low'}}
            $title=$hit[3];if($c.Key -match ':'){$title=$title+' ('+($c.Key -split ':',2)[1]+')'}
            & $add (New-HcFinding $c.Area $sev $title ((Join-HcCheck $c)+$(if($c.Note){'. '+$c.Note}else{''})+'.') $hit[4] $hit[5] 'checklist.csv')
        }else{
            & $add (New-HcFinding $c.Area $(if($c.Status -eq 'Problem'){'High'}else{'Low'}) (Join-HcCheck $c) $c.Note '' 'Review this item.' 'checklist.csv')
        }
    }
    @($found.ToArray() | Sort-Object @{e={$script:HcSevOrder[$_.Severity]}},Area,Title)
}
function Get-HcScores {
    param($HM,$Findings)
    $out=New-Object 'System.Collections.Generic.List[object]'
    $present=@($HM.Areas);if($present -contains 'Hardware'){$present+='Network'}
    foreach($k in $script:HcAreaNames.Keys){
        if($present -notcontains $k){continue}
        $f=@($Findings | Where-Object {$_.Area -eq $k})
        $score=100;foreach($x in $f){$score-=@{Critical=35;High=20;Medium=8;Low=3}[$x.Severity]}
        $score=[Math]::Max(0,$score)
        $grade=if(@($f | Where-Object {$_.Severity -eq 'Critical'}).Count){'Act now'}elseif($score -ge 85){'Good'}elseif($score -ge 65){'Fair'}elseif($score -ge 40){'Needs attention'}else{'Poor'}
        $good=@($HM.Checks | Where-Object {$_.Area -eq $k -and $_.Status -eq 'Good'}).Count
        $out.Add([pscustomobject]@{Area=$k;Name=$script:HcAreaNames[$k];Score=$score;Grade=$grade;Findings=$f.Count;ChecksPassed=$good})
    }
    $out.ToArray()
}
function Get-HcSummary {
    param($HM,$Findings,$Scores)
    $n=@{};foreach($s in 'Critical','High','Medium','Low'){$n[$s]=@($Findings | Where-Object {$_.Severity -eq $s}).Count}
    $overall=if($n.Critical){'Act now'}elseif($n.High){'Needs attention'}elseif($n.Medium){'Fair'}else{'Good'}
    $osTxt=[string](Get-HcFact $HM 'OsName' '');if(Get-HcFact $HM 'OsVersion'){$osTxt+=' '+(Get-HcFact $HM 'OsVersion')}
    $model=(([string](Get-HcFact $HM 'Maker' ''))+' '+([string](Get-HcFact $HM 'Model' ''))).Trim()
    $inner=(@($model,$osTxt) | Where-Object {$_}) -join ', '
    $desc=$HM.Computer;if($inner){$desc+=' ('+$inner+')'}
    $areasTxt=(@($Scores | ForEach-Object {$_.Name.ToLowerInvariant()})) -join ', '
    $p1=$desc+$(if([bool](Get-HcProp $HM 'Offline' $false)){' (examined offline, from the tool USB)'}else{''})+' was checked for '+$areasTxt+', using its own records from '+(Get-HcT $HM.Start).ToString('MMMM d')+' to '+(Get-HcT $HM.End).AddSeconds(-1).ToString('MMMM d, yyyy')+'. Overall: '+$overall.ToUpperInvariant()+'.'
    $parts=New-Object 'System.Collections.Generic.List[string]'
    if($n.Critical){$parts.Add([string]$n.Critical+' issue(s) need action now')}
    if($n.High){$parts.Add([string]$n.High+' should be fixed soon')}
    if($n.Medium){$parts.Add([string]$n.Medium+' should be planned')}
    if($n.Low){$parts.Add([string]$n.Low+' are worth a look')}
    $p2=if($parts.Count -eq 0){'No problems were found by the checks that could run.'}else{($parts.ToArray() -join ', ').Substring(0,1).ToUpperInvariant()+($parts.ToArray() -join ', ').Substring(1)}
    if($p2 -notmatch '\.$'){$p2+='.'}
    $top=@($Findings | Where-Object {$_.Severity -in 'Critical','High'} | Select-Object -First 5)
    if(-not $top.Count){$top=@($Findings | Select-Object -First 3)}
    $goodKeys=@('DefRtp','Fw:*','Bl:*','LastUpdate','OsSupport','Disk:*','SecureBoot','Smb1','Uac','Stability','Battery','WDigest','AuditLogon')
    $good=New-Object 'System.Collections.Generic.List[string]'
    foreach($g in $goodKeys){foreach($c in @($HM.Checks | Where-Object {$_.Key -like $g -and $_.Status -eq 'Good'})){if($good.Count -lt 8){$good.Add((Join-HcCheck $c))}}}
    $gaps=@($HM.Coverage | Where-Object {$_.Status -ne 'Collected' -and $_.Status -ne 'Log not present on this computer'})
    $tried=@($HM.Coverage | Where-Object {$_.Status -notmatch '^Skipped|Log not present'}).Count
    if($tried -gt 0 -and $gaps.Count/[double]$tried -gt 0.5 -and $overall -ne 'Act now'){$overall='Incomplete check';$p1=$p1 -replace 'Overall: [A-Z ]+\.$','Overall: INCOMPLETE CHECK - more than half of the sources could not be read.'}
    [pscustomobject]@{Overall=$overall;Counts=$n;Lead=$p1;CountsText=$p2;Top=$top;Good=$good.ToArray();GapCount=$gaps.Count;NotAdmin=(-not $HM.IsAdmin)}
}
function Get-HcTimeline {
    # Notable events, with repeats of the same thing in the same hour folded into one row.
    param($HM)
    $keep=@('Startup','PlannedRestart','UpdateInstalled','UpdateHistory','SoftwareInstalled','SoftwareRemoved','SoftwareInstalledDate','NewTask','RemoteSignIn','Boot','MemoryTest','FirewallChange','Vpn')
    $rows=@($HM.Events | Where-Object {$_.Severity -ne 'Info' -or $keep -contains $_.Kind})
    $groups=@{};$order=New-Object 'System.Collections.Generic.List[string]'
    foreach($e in $rows){
        $k=$e.Kind+'|'+$e.Detail+'|'+$e.Time.Substring(0,13)
        if(-not $groups.ContainsKey($k)){$groups[$k]=[pscustomobject]@{Time=$e.Time;Until='';Area=$e.Area;Severity=$e.Severity;What=$e.What;Detail=$e.Detail;Count=0;Source=$e.Source;Kind=$e.Kind};$order.Add($k)}
        $g=$groups[$k];$g.Count++;if($e.Time -lt $g.Time){$g.Time=$e.Time};if($e.Time -gt $g.Until){$g.Until=$e.Time}
    }
    @($order | ForEach-Object {$g=$groups[$_];if($g.Until -eq $g.Time){$g.Until=''};$g} | Sort-Object Time)
}
function Get-HcDaily {
    param($HM)
    $s=(Get-HcT $HM.Start).Date;$e=(Get-HcT $HM.End)
    $byDay=@{};foreach($x in @($HM.Events | Where-Object {$_.Severity -ne 'Info'})){$d=$x.Time.Substring(0,10);if(-not $byDay.ContainsKey($d)){$byDay[$d]=@{Critical=0;Problem=0;Warning=0}};$byDay[$d][$x.Severity]++}
    $out=New-Object 'System.Collections.Generic.List[object]'
    for($d=$s;$d -lt $e;$d=$d.AddDays(1)){$k=$d.ToString('yyyy-MM-dd');$v=if($byDay.ContainsKey($k)){$byDay[$k]}else{@{Critical=0;Problem=0;Warning=0}};$out.Add([pscustomobject]@{Date=$k;Serious=($v.Critical+$v.Problem);Warnings=$v.Warning})}
    $out.ToArray()
}

# ---------- output ----------
function Save-HcCsv {
    param($Rows,[string]$Path)
    $r=@(@($Rows) | Where-Object {$null -ne $_})
    if(-not $r.Count){[IO.File]::WriteAllText($Path,'"(no rows)"'+"`r`n",(New-Object Text.UTF8Encoding $true));return}
    $r | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
}
function ConvertTo-HcHtmlText {param($Text) [System.Net.WebUtility]::HtmlEncode([string]$Text)}
function Write-HcHtml {
    param($HM,$Findings,$Scores,$Sum,$Timeline,$Daily,[string]$Path)
    $enc={param($t) ConvertTo-HcHtmlText $t}
    $sb=New-Object Text.StringBuilder;$w={param($s) [void]$sb.Append($s)}
    $chip={param($sev) '<span class="chip" style="background:'+$script:HcSevColor[$sev]+'">'+$script:HcSevLabel[$sev]+'</span>'}
    $stCol=@{Good='#1b8a6f';Warning='#9A6408';Problem='#A12C32';Info='#5a6a77';Unknown='#5a6a77'}
    & $w @"
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>IT health check - $(& $enc $HM.Computer)</title>
<style>
:root{--ink:#14232f;--muted:#5a6a77;--line:#d8dfe5;--panel:#f4f7f9}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 "Segoe UI",Arial,sans-serif;color:var(--ink);background:#fff}
.wrap{max-width:1200px;margin:0 auto;padding:22px 20px 60px}
header{background:#142d40;color:#fff;padding:20px 24px;border-radius:8px}header h1{margin:0 0 4px;font-size:24px}header p{margin:2px 0;color:#cfe0ea}
nav{position:sticky;top:0;background:#fff;padding:8px 0;border-bottom:1px solid var(--line);z-index:5;display:flex;flex-wrap:wrap;gap:6px}
nav a{font-size:13px;color:#142d40;text-decoration:none;padding:4px 10px;border:1px solid var(--line);border-radius:14px}nav a:hover{background:var(--panel)}
h2{font-size:18px;margin:30px 0 8px;color:#142d40;border-bottom:2px solid var(--line);padding-bottom:4px}h3{font-size:15px;margin:18px 0 6px}
.note{color:var(--muted);font-size:12.5px;max-width:100ch}
.lead{font-size:15.5px;max-width:95ch}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;margin-top:14px}
.tile{background:var(--panel);border-radius:6px;padding:12px;border-top:4px solid #2F6AA3}.tile b{display:block;font-size:26px}.tile span{color:var(--muted);font-size:12.5px}
.meter{height:8px;background:#e6edf2;border-radius:4px;margin-top:6px}.meter i{display:block;height:8px;border-radius:4px}
table{border-collapse:collapse;width:100%;font-size:12.5px}th{background:var(--panel);text-align:left;padding:6px 7px;border-bottom:1px solid var(--line);position:sticky;top:44px}
td{padding:5px 7px;border-bottom:1px solid #edf1f4;vertical-align:top}.scroll th{top:0}.scroll{max-height:620px;overflow:auto;border:1px solid var(--line);border-radius:6px}
.chip{color:#fff;font-size:11px;padding:2px 8px;border-radius:9px;white-space:nowrap;font-weight:600}
.find{border:1px solid var(--line);border-left:5px solid #999;border-radius:6px;padding:10px 14px;margin:10px 0}.find h3{margin:2px 0 6px}
.find dl{display:grid;grid-template-columns:130px 1fr;gap:3px 12px;margin:0;font-size:13px}.find dt{color:var(--muted)}.find dd{margin:0}
.st{font-weight:600}
.days{display:flex;align-items:flex-end;gap:2px;height:120px;border-bottom:1px solid var(--line);padding-top:6px}.days div{flex:1;display:flex;flex-direction:column-reverse;min-width:3px}
.days i{display:block}
select,input[type=search]{padding:6px 8px;border:1px solid var(--line);border-radius:5px;font:inherit}
details{margin:6px 0;border:1px solid var(--line);border-radius:6px;padding:6px 10px}summary{cursor:pointer;font-weight:600}
@media print{nav{display:none}.scroll{max-height:none;overflow:visible}th{position:static}}
</style></head><body><div class="wrap">
<header><h1>IT health check</h1><p>$(& $enc $HM.Computer) &middot; $(& $enc $HM.Start.Substring(0,16)) to $(& $enc $HM.End.Substring(0,16))</p><p>$(if($HM.CaseNumber){'Ticket/case '+(& $enc $HM.CaseNumber)+' &middot; '})$(if($HM.Examiner){'by '+(& $enc $HM.Examiner)+' &middot; '})produced $(& $enc $HM.Produced) by traceCORE $(& $enc $HM.Version)</p></header>
<nav><a href="#summary">Summary</a><a href="#findings">Findings</a><a href="#checklist">Checklist</a><a href="#timeline">Timeline</a><a href="#data">Details</a><a href="#coverage">What was checked</a></nav>
<h2 id="summary">Summary</h2>
<p class="lead">$(& $enc $Sum.Lead) $(& $enc $Sum.CountsText)</p>
"@
    if($Sum.NotAdmin){& $w '<p class="note" style="color:#A12C32"><b>Not run as administrator:</b> the Security log, disk health, BitLocker and several settings could not be read. Run again as administrator for a complete check.</p>'}
    & $w '<div class="tiles">'
    foreach($s in $Scores){$col=if($s.Grade -eq 'Act now' -or $s.Score -lt 40){'#A12C32'}elseif($s.Score -lt 65){'#C4521C'}elseif($s.Score -lt 85){'#9A6408'}else{'#1b8a6f'};& $w ('<div class="tile" style="border-top-color:'+$col+'"><span>'+(& $enc $s.Name)+'</span><b style="color:'+$col+'">'+(& $enc $s.Grade)+'</b><span>'+$s.Findings+' finding(s), '+$s.ChecksPassed+' checks passed &middot; score '+$s.Score+'/100</span><div class="meter"><i style="width:'+$s.Score+'%;background:'+$col+'"></i></div></div>')}
    & $w '</div>'
    if(@($Sum.Top).Count){& $w '<h3>Most important</h3><ol>';foreach($f in $Sum.Top){& $w ('<li>'+(& $chip $f.Severity)+' <b>'+(& $enc $f.Title)+'</b> &mdash; '+(& $enc $f.WhatToDo)+'</li>')};& $w '</ol>'}
    if(@($Sum.Good).Count){& $w '<h3>Working well</h3><ul>';foreach($g in $Sum.Good){& $w ('<li>'+(& $enc $g)+'</li>')};& $w '</ul>'}
    # Findings
    & $w ('<h2 id="findings">Findings ('+@($Findings).Count+')</h2><p class="note">Each finding says what the computer recorded, why it matters and what to do. Priorities: <b>Act now</b> (today), <b>Fix soon</b> (this week), <b>Plan to fix</b> (this month), <b>Worth a look</b>. They come from fixed rules; check the evidence before acting on anything serious.</p>')
    foreach($f in $Findings){& $w ('<div class="find" style="border-left-color:'+$script:HcSevColor[$f.Severity]+'"><h3>'+(& $chip $f.Severity)+' '+(& $enc $f.Title)+' <span class="note">&middot; '+(& $enc $script:HcAreaNames[$f.Area])+'</span></h3><dl><dt>What we found</dt><dd>'+(& $enc $f.WhatWeFound)+'</dd>'+$(if($f.WhyItMatters){'<dt>Why it matters</dt><dd>'+(& $enc $f.WhyItMatters)+'</dd>'}else{''})+'<dt>What to do</dt><dd>'+(& $enc $f.WhatToDo)+'</dd><dt>Evidence</dt><dd class="note">'+(& $enc $f.Evidence)+'</dd></dl></div>')}
    # Checklist
    & $w '<h2 id="checklist">Checklist</h2>'
    foreach($k in $script:HcAreaNames.Keys){
        $cs=@($HM.Checks | Where-Object {$_.Area -eq $k});if(-not $cs.Count){continue}
        & $w ('<h3>'+(& $enc $script:HcAreaNames[$k])+'</h3><table><tr><th style="width:90px">Result</th><th>Check</th><th>Value</th><th>Note</th></tr>')
        foreach($c in $cs){& $w ('<tr><td class="st" style="color:'+$stCol[$c.Status]+'">'+(& $enc $c.Status)+'</td><td>'+(& $enc $c.Check)+'</td><td>'+(& $enc $c.Value)+'</td><td class="note">'+(& $enc $c.Note)+'</td></tr>')}
        & $w '</table>'
    }
    # Timeline
    $mx=1;foreach($d in $Daily){if($d.Serious+$d.Warnings -gt $mx){$mx=$d.Serious+$d.Warnings}}
    & $w ('<h2 id="timeline">Timeline</h2><p class="note">Problems and warnings per day (red: problems, amber: warnings). Hover a bar for the numbers.</p><div class="days">')
    foreach($d in $Daily){& $w ('<div title="'+$d.Date+': '+$d.Serious+' problems, '+$d.Warnings+' warnings"><i style="height:'+[Math]::Round(110*$d.Serious/$mx)+'px;background:#A12C32"></i><i style="height:'+[Math]::Round(110*$d.Warnings/$mx)+'px;background:#E2A43B"></i></div>')}
    & $w ('</div><div class="note" style="display:flex;justify-content:space-between"><span>'+$Daily[0].Date+'</span><span>'+$Daily[-1].Date+'</span></div>')
    & $w ('<p style="margin-top:14px"><select id="ta" aria-label="Area"><option value="">All areas</option>'+((@($script:HcAreaNames.Keys | ForEach-Object {'<option>'+$_+'</option>'})) -join '')+'</select> <select id="ts" aria-label="Severity"><option value="">All levels</option><option>Critical</option><option>Problem</option><option>Warning</option><option>Info</option></select> <input type="search" id="tq" placeholder="Filter timeline" aria-label="Filter timeline"> <span class="note">'+@($Timeline).Count+' rows (repeats in the same hour are folded; "x" = how many)</span></p>')
    & $w '<div class="scroll"><table id="tt"><tr><th>Time</th><th>Area</th><th>Level</th><th>What</th><th>Detail</th><th>x</th><th>Source</th></tr>'
    foreach($t in $Timeline){& $w ('<tr data-a="'+$t.Area+'" data-s="'+$t.Severity+'"><td style="white-space:nowrap">'+$t.Time.Substring(0,16)+$(if($t.Until){'<br><span class="note">to '+$t.Until.Substring(5,11)+'</span>'}else{''})+'</td><td>'+(& $enc $t.Area)+'</td><td class="st" style="color:'+$(switch($t.Severity){'Critical'{'#A12C32'}'Problem'{'#C4521C'}'Warning'{'#9A6408'}default{'#5a6a77'}})+'">'+$t.Severity+'</td><td>'+(& $enc $t.What)+'</td><td>'+(& $enc $t.Detail)+'</td><td>'+$t.Count+'</td><td class="note">'+(& $enc $t.Source)+'</td></tr>')}
    & $w '</table></div>'
    # Details tables
    & $w '<h2 id="data">Details</h2><p class="note">Everything the checks read, one table per source (also saved as CSV files in this folder).</p>'
    foreach($p in $HM.Tables.PSObject.Properties){
        $rows=@(@($p.Value) | Where-Object {$null -ne $_});if(-not $rows.Count){continue}
        $cols=@($rows[0].PSObject.Properties | ForEach-Object {$_.Name})
        & $w ('<details><summary>'+(& $enc $p.Name)+' ('+$rows.Count+')</summary><div class="scroll"><table><tr>'+((@($cols | ForEach-Object {'<th>'+(& $enc $_)+'</th>'})) -join '')+'</tr>')
        foreach($r in @($rows | Select-Object -First 2000)){& $w ('<tr>'+((@($cols | ForEach-Object {'<td>'+(& $enc (Get-HcProp $r $_ ''))+'</td>'})) -join '')+'</tr>')}
        & $w '</table></div></details>'
    }
    # Coverage
    & $w '<h2 id="coverage">What was checked</h2><p class="note">Every source the tool tried. "Not available" means the information could not be read (often because the tool was not run as administrator, or the feature does not exist on this computer); it is not a clean result.</p><div class="scroll"><table><tr><th>Area</th><th>Source</th><th>Result</th><th>Records</th><th>Note</th></tr>'
    foreach($c in $HM.Coverage){& $w ('<tr><td>'+(& $enc $c.Area)+'</td><td>'+(& $enc $c.Source)+'</td><td>'+(& $enc $c.Status)+'</td><td>'+$c.Count+'</td><td class="note">'+(& $enc $c.Note)+'</td></tr>')}
    & $w '</table></div>'
    if(@($HM.HostChanges).Count){& $w ('<p class="note"><b>Changes the check made to this computer:</b> '+(& $enc ((@($HM.HostChanges)) -join '; '))+'. Nothing else was changed.</p>')}
    & $w @'
<p class="note">Method: Windows event logs for the period, current settings read from Windows (CIM/WMI, registry, built-in commands), and Microsoft Sysinternals programs linked on the drive (when present). Read-only; nothing was installed, repaired or uploaded. BitLocker recovery keys, saved passwords and the automatic sign-in password were not read. "Now" values (load, memory, Wi-Fi signal) are a snapshot from the moment of the check.</p>
<script>
(function(){var a=document.getElementById('ta'),s=document.getElementById('ts'),q=document.getElementById('tq'),t=document.getElementById('tt');
function f(){var av=a.value,sv=s.value,qv=q.value.toLowerCase();for(var k=1;k<t.rows.length;k++){var r=t.rows[k];var ok=(!av||r.getAttribute('data-a')==av)&&(!sv||r.getAttribute('data-s')==sv)&&(!qv||r.textContent.toLowerCase().indexOf(qv)>=0);r.style.display=ok?'':'none'}}
a.onchange=f;s.onchange=f;q.oninput=f;})();
</script></div></body></html>
'@
    [IO.File]::WriteAllText($Path,$sb.ToString(),(New-Object Text.UTF8Encoding $true))
}
function Write-HcPdf {
    param($HM,$Findings,$Scores,$Sum,$Timeline,$Daily,[string]$Path,[string]$Root)
    $D=New-ReviewPdf $Path ('IT health check - '+$HM.Computer) (Join-Path $Root 'pdf-font-widths.json')
    $D.Brand='IT HEALTH CHECK / V'+$script:HcVersion;$D.Continued='IT health check (continued)'
    $sub=$HM.Computer+' | '+$HM.Start.Substring(0,10)+' to '+$HM.End.Substring(0,10)+' | produced '+$HM.Produced.Substring(0,16)
    Add-ReviewPdfPage $D 'IT health check' $sub
    $oc=@{'Act now'='#A12C32';'Needs attention'='#C4521C';'Fair'='#9A6408';'Good'='#1B8A6F';'Incomplete check'='#536677'}[$Sum.Overall]
    Add-PdfMetrics $D @([pscustomobject]@{Value=$Sum.Overall;Label='overall';Color=$oc},[pscustomobject]@{Value=[string]$Sum.Counts.Critical;Label='act now (today)';Color='#A12C32'},[pscustomobject]@{Value=[string]$Sum.Counts.High;Label='fix soon (this week)';Color='#C4521C'},[pscustomobject]@{Value=[string]($Sum.Counts.Medium+$Sum.Counts.Low);Label='plan to fix or worth a look';Color='#9A6408'})
    Add-PdfParagraph $D ($Sum.Lead+' '+$Sum.CountsText) 10.5
    if($Sum.NotAdmin){Add-PdfParagraph $D 'Not run as administrator: the Security log, disk health, BitLocker and several settings could not be read. Run again as administrator for a complete check.' 9 '#A12C32' $true}
    Add-PdfHeading $D 'Score by area (100 = no findings)'
    foreach($s in $Scores){$col=if($s.Grade -eq 'Act now' -or $s.Score -lt 40){'#A12C32'}elseif($s.Score -lt 65){'#C4521C'}elseif($s.Score -lt 85){'#9A6408'}else{'#1B8A6F'};Add-PdfBar $D ($s.Name+' - '+$s.Grade) $s.Score 100 $col}
    if(@($Sum.Good).Count){Add-PdfHeading $D 'Working well';foreach($g in $Sum.Good){Add-PdfParagraph $D ('+  '+$g) 9.5 '#1B8A6F' $false 0 2}}
    $big=@($Findings | Where-Object {$_.Severity -in 'Critical','High'})
    if($big.Count){
        Add-ReviewPdfPage $D 'What needs attention first' $sub
        foreach($f in $big){Add-PdfCallout $D ('['+$f.Priority+'] '+$f.Title) ('What we found: '+$f.WhatWeFound+'  Why it matters: '+$f.WhyItMatters+'  What to do: '+$f.WhatToDo) $script:HcSevColor[$f.Severity] '#F7F3EE'}
    }
    $rest=@($Findings | Where-Object {$_.Severity -in 'Medium','Low'})
    if($rest.Count){
        Add-ReviewPdfPage $D 'Other findings' $sub
        foreach($f in $rest){
            Add-PdfParagraph $D ('['+$f.Priority+'] '+$f.Title+'  ('+$script:HcAreaNames[$f.Area]+')') 10 $script:HcSevColor[$f.Severity] $true 0 2
            Add-PdfParagraph $D ($f.WhatWeFound+' What to do: '+$f.WhatToDo) 9 '#123047' $false 12 8
        }
    }
    Add-ReviewPdfPage $D 'Checklist' $sub
    $stCol=@{Good='#1B8A6F';Warning='#9A6408';Problem='#A12C32';Info='#536677';Unknown='#536677'}
    foreach($k in $script:HcAreaNames.Keys){
        $cs=@($HM.Checks | Where-Object {$_.Area -eq $k});if(-not $cs.Count){continue}
        Add-PdfHeading $D $script:HcAreaNames[$k]
        foreach($c in $cs){Add-PdfParagraph $D (($c.Status.ToUpperInvariant()).PadRight(8)+'  '+(Join-HcCheck $c)+$(if($c.Note){'  - '+$c.Note}else{''})) 8.5 $stCol[$c.Status] $false 0 2}
    }
    Add-ReviewPdfPage $D 'Timeline' $sub
    Add-PdfParagraph $D 'Problems and warnings per day. Full timeline with filters: HTML report and timeline.csv.' 9 '#536677'
    $mx=1;foreach($dy in $Daily){if($dy.Serious+$dy.Warnings -gt $mx){$mx=$dy.Serious+$dy.Warnings}}
    if(@($Daily).Count -le 14){
        foreach($dy in $Daily){Add-PdfBar $D ((Get-HcT ($dy.Date+' 00:00:00')).ToString('ddd MM/dd')+'  ('+$dy.Serious+' problems, '+$dy.Warnings+' warnings)') ($dy.Serious+$dy.Warnings) $mx $(if($dy.Serious){'#A12C32'}else{'#E2A43B'})}
    }else{
        $wk=@($Daily | Group-Object {$t0=Get-HcT ($_.Date+' 00:00:00');$t0.AddDays(-[int]$t0.DayOfWeek).ToString('yyyy-MM-dd')})
        $wmx=1;foreach($g in $wk){$v=($g.Group | Measure-Object Serious -Sum).Sum+($g.Group | Measure-Object Warnings -Sum).Sum;if($v -gt $wmx){$wmx=$v}}
        Add-PdfParagraph $D 'By week (Sunday to Saturday):' 9 '#536677' $true
        foreach($g in $wk){$se=[int]($g.Group | Measure-Object Serious -Sum).Sum;$wa=[int]($g.Group | Measure-Object Warnings -Sum).Sum;Add-PdfBar $D ('Week of '+(Get-HcT ($g.Name+' 00:00:00')).ToString('MM/dd')+'  ('+$se+' problems, '+$wa+' warnings)') ($se+$wa) $wmx $(if($se){'#A12C32'}else{'#E2A43B'})}
    }
    Add-PdfHeading $D 'Most serious events'
    foreach($t in @($Timeline | Where-Object {$_.Severity -in 'Critical','Problem'} | Select-Object -Last 80)){Add-PdfParagraph $D ($t.Time.Substring(0,16)+'  '+$t.What+$(if($t.Count -gt 1){' (x'+$t.Count+')'}else{''})+': '+$t.Detail) 8.5 $(if($t.Severity -eq 'Critical'){'#A12C32'}else{'#123047'}) $false 0 2}
    Add-ReviewPdfPage $D 'What was checked' $sub
    $byStatus=@($HM.Coverage | Group-Object Status | ForEach-Object {$_.Name+': '+$_.Count}) -join '; '
    Add-PdfParagraph $D ('Sources tried: '+@($HM.Coverage).Count+' ('+$byStatus+'). "Not available" is a gap in the check, not a clean result.') 9.5
    foreach($c in @($HM.Coverage | Where-Object {$_.Status -ne 'Collected'})){Add-PdfParagraph $D ($c.Area+' - '+$c.Source+': '+$c.Status+$(if($c.Note){' ('+$c.Note+')'}else{''})) 8 '#536677' $false 0 2}
    Add-PdfHeading $D 'Method and limits'
    Add-PdfParagraph $D 'Read-only check using Windows event logs for the period, current settings read from Windows (CIM/WMI, registry, built-in commands) and Microsoft Sysinternals programs linked on the drive, when present (hash- and signature-checked). Nothing was installed, repaired or uploaded; BitLocker recovery keys, saved passwords and the automatic sign-in password were not read. Findings come from fixed rules and thresholds; "now" values are a snapshot. Windows logs roll over, so older events may be missing.' 9 '#536677'
    if(@($HM.HostChanges).Count){Add-PdfParagraph $D ('Changes made by the check: '+((@($HM.HostChanges)) -join '; ')+'.') 8.5 '#536677'}
    [void](Save-ReviewPdf $D)
}
function Write-HcReports {
    # Builds every output from the model. Used by a live run and by "rebuild from collected.json".
    param($HM,[string]$Out,[string]$Root)
    $findings=@(Get-HcFindings $HM);$scores=@(Get-HcScores $HM $findings);$sum=Get-HcSummary $HM $findings $scores
    $tl=@(Get-HcTimeline $HM);$daily=@(Get-HcDaily $HM)
    Save-HcCsv $findings (Join-Path $Out 'findings.csv')
    Save-HcCsv $scores (Join-Path $Out 'scores.csv')
    Save-HcCsv $HM.Checks (Join-Path $Out 'checklist.csv')
    Save-HcCsv ($tl | Select-Object Time,Until,Area,Severity,What,Detail,Count,Source) (Join-Path $Out 'timeline.csv')
    Save-HcCsv (@($HM.Events) | Select-Object Time,Area,Kind,Severity,What,Detail,Source,Record) (Join-Path $Out 'events-all.csv')
    Save-HcCsv $HM.Coverage (Join-Path $Out 'coverage.csv')
    $dataDir=Join-Path $Out 'data';[void](New-Item -ItemType Directory -Force -Path $dataDir)
    foreach($p in $HM.Tables.PSObject.Properties){Save-HcCsv @($p.Value) (Join-Path $dataDir ($p.Name+'.csv'))}
    $tag=($HM.Computer -replace '[^A-Za-z0-9]+','_')+'_'+(Get-HcT $HM.Produced).ToString('yyyyMMdd_HHmm')
    $html=Join-Path $Out ('Health-Check_'+$tag+'.html');$pdf=Join-Path $Out ('Health-Check_'+$tag+'.pdf')
    Write-HcHtml $HM $findings $scores $sum $tl $daily $html
    try{Write-HcPdf $HM $findings $scores $sum $tl $daily $pdf $Root}catch{Write-HcLog ('PDF: '+$_.Exception.Message+' '+$_.ScriptStackTrace)}
    $fix=$null
    $caseOpen=$false;foreach($r in @($Root,$env:RAR_ROOT)){if($r -and (Test-Path -LiteralPath (Join-Path $r 'config\open-case.json'))){$caseOpen=$true}}
    if($caseOpen -and [bool](Get-HcProp (Get-HcProp $HM 'Options' $null) 'FixScript' $false)){Write-HcLog 'Fix-it script not written: a case is open, and a case must never contain changes made by traceCORE. Close the case first.'}
    elseif([bool](Get-HcProp (Get-HcProp $HM 'Options' $null) 'FixScript' $false)){
        try{$fix=New-HcFixScript $HM $findings (Join-Path $Out ('Fix-It_'+$tag+'.ps1'));Write-HcLog ('Fix-it script: '+$fix.Automatic+' automatic items, '+$fix.Manual+' manual')}catch{Write-HcLog ('Fix-it script: '+$_.Exception.Message)}
    }
    [pscustomobject]@{Html=$html;Pdf=$pdf;Summary=$sum;Findings=$findings.Count;Fix=$fix}
}
function Invoke-HealthCheck {
    param([string]$RequestPath,[string]$Root)
    $q=Get-Content -LiteralPath $RequestPath -Raw | ConvertFrom-Json
    $out=[string]$q.OutputDirectory;[void](New-Item -ItemType Directory -Force -Path $out)
    $tempBase=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$Root}) 'Reports\_temp';[void](New-Item -ItemType Directory -Force -Path $tempBase)
    $isAdmin=$false;try{$isAdmin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)}catch{}
    $script:Hc=[pscustomobject]@{Root=$Root;Out=$out;Log=(Join-Path $out 'run-log.txt');Progress=(Join-Path $out 'progress.json');Work=(Join-Path $tempBase ('health-'+[guid]::NewGuid().ToString('N').Substring(0,8)))
        Start=[datetime]::ParseExact([string]$q.Start,'yyyy-MM-dd HH:mm',[Globalization.CultureInfo]::InvariantCulture);End=[datetime]::ParseExact([string]$q.End,'yyyy-MM-dd HH:mm',[Globalization.CultureInfo]::InvariantCulture)
        IsAdmin=$isAdmin;Facts=[ordered]@{};Checks=(New-Object 'System.Collections.Generic.List[object]');Coverage=(New-Object 'System.Collections.Generic.List[object]');Events=(New-Object 'System.Collections.Generic.List[object]')
        Tables=[ordered]@{};ToolCache=@{};HostChanges=(New-Object 'System.Collections.Generic.List[string]');Support=$null;Options=(Get-HcProp $q 'Options' $null)}
    [void](New-Item -ItemType Directory -Force -Path $script:Hc.Work)
    $off=Get-HcProp $q 'Offline' $null
    if($off){
        # Offline: logs and registry come from copies of another Windows installation; times use that computer's time zone.
        $script:Hc | Add-Member -NotePropertyName EvtxDir -NotePropertyValue ([string]$off.Evtx)
        $script:Hc | Add-Member -NotePropertyName OfflineRoot -NotePropertyValue ([string]$off.Root)
        $script:Hc | Add-Member -NotePropertyName WasUnlocked -NotePropertyValue ([bool](Get-HcProp $off 'WasUnlocked' $false))
        $script:Hc | Add-Member -NotePropertyName Hives -NotePropertyValue (Mount-OffHives ([string]$off.Hives))
        $tzName=$null;if($script:Hc.Hives.ContainsKey('CCS')){$tzName=[string](Get-HcRegValue ($script:Hc.Hives['CCS']+'\Control\TimeZoneInformation') 'TimeZoneKeyName')}
        $tz=[TimeZoneInfo]::Local;if($tzName){try{$tz=[TimeZoneInfo]::FindSystemTimeZoneById($tzName.Trim([char]0))}catch{Write-HcLog ('Time zone '+$tzName+' not known here; using '+$tz.Id)}}
        $script:Hc | Add-Member -NotePropertyName TargetTz -NotePropertyValue $tz
        $script:Hc.IsAdmin=$true
    }
    try{
        if($script:Hc.End -le $script:Hc.Start){throw 'The end of the period must be after the start.'}
        Write-HcLog ('IT health check '+$q.Start+' to '+$q.End+'; areas: '+(@($q.Areas) -join ', ')+'; administrator: '+$isAdmin)
        Invoke-HcCollect $q $Root
        Set-HcProgress 88 'Saving the collected data'
        $HM=ConvertTo-HcModel $q
        [IO.File]::WriteAllText((Join-Path $out 'collected.json'),($HM | ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding $false))
        Set-HcProgress 91 'Writing the findings and reports'
        $res=Write-HcReports $HM $out $Root
        Copy-Item -LiteralPath $RequestPath -Destination (Join-Path $out 'request.json') -Force -ErrorAction SilentlyContinue
        Set-HcProgress 97 'Fingerprinting the results'
        $hashes=@(Get-ChildItem -LiteralPath $out -File -Recurse | Where-Object {$_.Name -notin @('progress.json','SHA256-results.csv')} | ForEach-Object {[pscustomobject]@{File=$_.FullName.Substring($out.Length).TrimStart('\');Bytes=$_.Length;SHA256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash}})
        Save-HcCsv $hashes (Join-Path $out 'SHA256-results.csv')
        $c=$res.Summary.Counts
        $done=[pscustomobject]@{Percent=100;Text=('Finished: '+$res.Summary.Overall+' - '+$c.Critical+' act now, '+$c.High+' fix soon, '+($c.Medium+$c.Low)+' other findings'+$(if(-not $isAdmin){' (not run as administrator: partial check)'}else{''})+$(if($res.Fix){'. Fix-it script written ('+$res.Fix.Automatic+' items) - review it before running.'}else{''}));Time=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Done=$true;Report=$res.Html;Error=''}
        [IO.File]::WriteAllText($script:Hc.Progress,($done|ConvertTo-Json),[Text.Encoding]::UTF8)
        Write-HcLog $done.Text
    }catch{
        Write-HcLog ('FAILED: '+$_.Exception.Message+' '+$_.ScriptStackTrace)
        $f=[pscustomobject]@{Percent=100;Text='Stopped';Time=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Done=$true;Report='';Error=$_.Exception.Message}
        try{[IO.File]::WriteAllText($script:Hc.Progress,($f|ConvertTo-Json),[Text.Encoding]::UTF8)}catch{}
    }finally{
        if($off){try{Dismount-OffHives}catch{}}
        Remove-Item -LiteralPath $script:Hc.Work -Recurse -Force -ErrorAction SilentlyContinue
    }
}
function Invoke-HealthRebuild {
    # Rebuilds the reports from a saved collected.json (for example after the rules or thresholds were edited).
    param([string]$CollectedPath,[string]$Root,[string]$OutDir='')
    $HM=Get-Content -LiteralPath $CollectedPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if(-not $OutDir){$OutDir=Join-Path (Split-Path $CollectedPath -Parent) ('rebuilt_'+(Get-Date).ToString('yyyyMMdd_HHmmss'))}
    [void](New-Item -ItemType Directory -Force -Path $OutDir)
    $script:Hc=[pscustomobject]@{Log=(Join-Path $OutDir 'run-log.txt');Progress=$null}
    $HM.Produced=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    Write-HcReports $HM $OutDir $Root
}
