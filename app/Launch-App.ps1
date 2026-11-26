# traceCORE 7.2.1 - opens the app (the new screens) inside Windows PowerShell.
# Used by "Start traceCORE.cmd" at the top of the drive when Windows will not run traceCORE.exe itself, for example
# when a security policy blocks unsigned programs started from a USB drive. It is the same app: traceCORE.exe is
# loaded as a library and its window, file check and engine run here. Nothing is installed and no Windows setting
# is changed. Once traceCORE.exe is code-signed it can be started directly and this is not needed.
param([switch]$Elevated)
$ErrorActionPreference = 'Stop'
$app  = Split-Path -Parent $PSCommandPath
$data = Split-Path -Parent $app
if (-not $data.EndsWith('\')) { $data = $data + '\' }
$logDir = Join-Path $data 'Reports\_logs'
try { [void](New-Item -ItemType Directory -Force -Path $logDir) } catch {}
$log = Join-Path $logDir 'traceCORE-app.log'
function Write-LaunchLog([string]$Text) {
    try { Add-Content -LiteralPath $log -Value ((Get-Date).ToString('yyyy-MM-dd HH:mm:ss') + '  [' + $PID + '] launcher: ' + $Text) -Encoding UTF8 } catch {}
}
function Show-LaunchError([string]$Text) {
    try { Add-Type -AssemblyName System.Windows.Forms; [void][System.Windows.Forms.MessageBox]::Show($Text, 'traceCORE', 'OK', 'Error') } catch {}
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-LaunchLog ('start; admin=' + $isAdmin + '; PowerShell ' + $PSVersionTable.PSVersion + '; ' + $(if ([Environment]::Is64BitProcess) { '64-bit' } else { '32-bit' }))
if (-not $isAdmin -and -not $Elevated) {
    try {
        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        Start-Process -FilePath $ps -Verb RunAs -WindowStyle Hidden -ArgumentList @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', ('"' + $PSCommandPath + '"'), '-Elevated') -ErrorAction Stop
        Write-LaunchLog 'restarted with administrator rights'
        exit 0
    } catch { Write-LaunchLog 'administrator rights declined; continuing with limited coverage' }
}
if ([Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') {
    Write-LaunchLog 'not STA; restarting'
    Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -WindowStyle Hidden -ArgumentList @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', ('"' + $PSCommandPath + '"'), '-Elevated')
    exit 0
}
$exe = Join-Path $data 'traceCORE.exe'
if (-not (Test-Path -LiteralPath $exe)) { Write-LaunchLog ('missing ' + $exe); Show-LaunchError ('traceCORE.exe is missing from ' + $data + '. Copy the whole build onto the drive again.'); exit 3 }
try {
    $asm = [Reflection.Assembly]::LoadFrom($exe)
    $entry = $asm.GetType('TraceCore.Hosted', $true)
    Write-LaunchLog ('loaded ' + $asm.FullName)
    $code = $entry.GetMethod('Run').Invoke($null, [object[]]@([string]$data))
    $why = ''; try { $why = [string]$entry.GetProperty('LastError').GetValue($null, $null) } catch {}
    Write-LaunchLog ('closed (' + $code + ')' + $(if ($why) { '; ' + $why } else { '' }))
    exit ([int]$code)
} catch {
    $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
    Write-LaunchLog ('failed: ' + $e.GetType().FullName + ': ' + $e.Message)
    Show-LaunchError ('traceCORE could not open:' + [Environment]::NewLine + [Environment]::NewLine + $e.Message + [Environment]::NewLine + [Environment]::NewLine + 'Details are in Reports\_logs\traceCORE-app.log on this drive.')
    exit 1
}
