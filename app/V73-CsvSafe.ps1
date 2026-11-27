#requires -Version 5.1
# traceCORE 7.4 - spreadsheet-safe CSV files.
# A cell that starts with = + - @ (or tab / carriage return) can run as a formula when a CSV is opened in Excel.
# Evidence text (command lines, email subjects, log details) can start with those characters, so every CSV this
# tool writes goes through Export-Csv below: such a cell gets a leading apostrophe, which Excel shows as plain text.
# Plain numbers (-5, +1.25) are left alone. Import-Csv below removes exactly that one apostrophe again, so the
# tool reads its own files back unchanged. A value that really starts with an apostrophe before one of those
# characters gets one more apostrophe on export, so the round trip is exact.
# Loaded by V72-Diag.ps1, which every entry script dot-sources.

Set-StrictMode -Version 2.0

# Patterns are literal strings (not script variables) so the functions work from any scope that calls them.

function ConvertTo-TcCsvCell {
    param([string]$Value)
    if([string]::IsNullOrEmpty($Value)){return $Value}
    if([regex]::IsMatch($Value,"^'*[=+\-@\t\r]") -and -not [regex]::IsMatch($Value,'^[+-]?(\d+([.,]\d+)*|\d*[.,]\d+)([eE][+-]?\d+)?$')){return "'"+$Value}
    return $Value
}
function ConvertFrom-TcCsvCell {
    param([string]$Value)
    if([string]::IsNullOrEmpty($Value)){return $Value}
    if([regex]::IsMatch($Value,"^'+[=+\-@\t\r]")){return $Value.Substring(1)}
    return $Value
}
function ConvertTo-TcCsvSafeObject {
    param($InputObject)
    if($null -eq $InputObject -or $InputObject -is [string] -or $InputObject.GetType().IsPrimitive){return $InputObject}
    $props=@($InputObject.PSObject.Properties | Where-Object {$_.MemberType -match 'Property'})
    $hit=$false
    foreach($p in $props){$v=$null;try{$v=$p.Value}catch{};if($v -is [string] -and (ConvertTo-TcCsvCell $v) -ne $v){$hit=$true;break}}
    if(-not $hit){return $InputObject}
    $o=[ordered]@{}
    foreach($p in $props){$v=$null;try{$v=$p.Value}catch{};if($v -is [string]){$o[$p.Name]=(ConvertTo-TcCsvCell $v)}else{$o[$p.Name]=$v}}
    return [pscustomobject]$o
}

function Export-Csv {
    [CmdletBinding(DefaultParameterSetName='Delimiter')]
    param(
        [Parameter(Mandatory=$true,ValueFromPipeline=$true)][AllowNull()]$InputObject,
        [Parameter(Position=0)][string]$Path,
        [Alias('PSPath')][string]$LiteralPath,
        [switch]$Force,[switch]$NoClobber,$Encoding,[switch]$Append,
        [Parameter(Position=1,ParameterSetName='Delimiter')][char]$Delimiter,
        [Parameter(ParameterSetName='UseCulture')][switch]$UseCulture,
        [switch]$NoTypeInformation
    )
    begin{
        $pass=@{}
        foreach($k in $PSBoundParameters.Keys){if($k -ne 'InputObject'){$pass[$k]=$PSBoundParameters[$k]}}
        $pipe={Microsoft.PowerShell.Utility\Export-Csv @pass}.GetSteppablePipeline($MyInvocation.CommandOrigin)
        $pipe.Begin($true)
    }
    process{ if($null -ne $InputObject){$pipe.Process((ConvertTo-TcCsvSafeObject $InputObject))} }
    end{ $pipe.End() }
}

function Import-Csv {
    [CmdletBinding(DefaultParameterSetName='Delimiter')]
    param(
        [Parameter(Position=0)][string[]]$Path,
        [Alias('PSPath')][string[]]$LiteralPath,
        [Parameter(Position=1,ParameterSetName='Delimiter')][char]$Delimiter,
        [Parameter(ParameterSetName='UseCulture')][switch]$UseCulture,
        [string[]]$Header,$Encoding
    )
    Microsoft.PowerShell.Utility\Import-Csv @PSBoundParameters | ForEach-Object {
        foreach($p in $_.PSObject.Properties){if($p.Value -is [string] -and [regex]::IsMatch($p.Value,"^'+[=+\-@\t\r]")){$p.Value=$p.Value.Substring(1)}}
        $_
    }
}
