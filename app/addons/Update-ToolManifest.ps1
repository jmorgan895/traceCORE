#Requires -Version 5.1
<#
.SYNOPSIS
  Rebuilds tools.manifest.json (SHA-256 of every tool on the kit). Run this ONCE on a clean, trusted
  machine after you add or update tools (e.g. Velociraptor, Hayabusa, WinPmem). The scanner refuses to
  run any tool whose hash or signature does not match this manifest.
#>
param([string]$KitRoot = $PSScriptRoot)
$files = Get-ChildItem -LiteralPath (Join-Path $KitRoot 'Tools') -Recurse -File -Include *.exe,*.dll,*.ps1,*.psm1,*.traineddata |
    Where-Object { $_.FullName -notmatch '\\_ManualDownloads\\' }
$files += Get-ChildItem -LiteralPath (Join-Path $KitRoot 'Modules') -File -Include *.psm1 -Recurse
$entries = foreach ($f in $files) {
    $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName
    [pscustomobject]@{
        path   = $f.FullName.Substring($KitRoot.TrimEnd('\').Length + 1)
        sha256 = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
        bytes  = $f.Length
        signer = $(if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' })
    }
}
[pscustomobject]@{ generatedUtc = (Get-Date).ToUniversalTime().ToString('u'); files = @($entries) } |
    ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $KitRoot 'tools.manifest.json') -Encoding UTF8
"Manifest written with $(@($entries).Count) files."
