$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
$app=(Resolve-Path $args[0]).Path
$repo=Split-Path $app -Parent
$py=$env:TC_PYTHON;if(-not $py){$py='python3'}
& $py (Join-Path $PSScriptRoot 'sbom.py') $repo
if($LASTEXITCODE -ne 0){exit $LASTEXITCODE}
'0 failure(s)'
