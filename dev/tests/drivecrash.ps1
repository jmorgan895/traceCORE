$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
$app=(Resolve-Path $args[0]).Path
$py=$env:TC_PYTHON;if(-not $py){$py='python3'}
& $py (Join-Path $PSScriptRoot 'drivecrash.py') $app ([Diagnostics.Process]::GetCurrentProcess().MainModule.FileName)
if($LASTEXITCODE -ne 0){exit $LASTEXITCODE}
