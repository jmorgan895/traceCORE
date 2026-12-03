# Portable PDF 1.4 generation: standard fonts, vector shapes, no external renderer.
# Text is displayed as ASCII; full Unicode source evidence remains in JSON/CSV.
function Convert-PdfText {
    param($Value)
    $s=([string]$Value).Replace([string][char]0xB1,'+/-').Replace([string][char]0x2013,'-').Replace([string][char]0x2014,'-').Replace([string][char]0x2019,"'").Replace([string][char]0x201C,'"').Replace([string][char]0x201D,'"')
    [regex]::Replace($s,'[^\x20-\x7E]','?')
}
function Get-PdfWidth {
    param($D,[string]$Text,[double]$Size,[string]$Font='Helvetica')
    $sum=0.0
    foreach ($ch in $Text.ToCharArray()) {$key=[string][int]$ch;$p=$D.Widths.$Font.PSObject.Properties[$key];$sum+=if($p){[double]$p.Value}else{600}}
    $sum*$Size/1000
}
function New-ReviewPdf {
    param([string]$Path,[string]$Title,[string]$WidthsPath)
    [pscustomobject]@{Path=$Path;Title=$Title;Widths=(Get-Content -LiteralPath $WidthsPath -Raw | ConvertFrom-Json);Pages=(New-Object 'System.Collections.Generic.List[object]');Brand='INCIDENT TRACE / V7.2';Continued='Technical evidence (continued)';Commands=$null;Y=0.0;PageNumber=0;Bounds=(New-Object 'System.Collections.Generic.List[object]')}
}
function Add-PdfCommand {param($D,[string]$Command) [void]$D.Commands.Append($Command+"`n")}
function Format-PdfNumber {param([double]$N) $N.ToString('0.###',[Globalization.CultureInfo]::InvariantCulture)}
function Get-PdfColor {param([string]$Hex) (($Hex.TrimStart('#') -split '(..)' | Where-Object {$_}) | ForEach-Object {([Convert]::ToInt32($_,16)/255.0).ToString('0.###',[Globalization.CultureInfo]::InvariantCulture)}) -join ' '}
# 7.2: a document may set PageW/PageH (landscape timeline); everything else stays Letter portrait.
function Get-PdfPageHeight {param($D) if($D.PSObject.Properties['PageH'] -and $D.PageH){[double]$D.PageH}else{792.0}}
function Get-PdfPageWidth {param($D) if($D.PSObject.Properties['PageW'] -and $D.PageW){[double]$D.PageW}else{612.0}}
function Draw-PdfRectangle {
    param($D,[double]$X,[double]$Top,[double]$Width,[double]$Height,[string]$Color)
    Add-PdfCommand $D ((Get-PdfColor $Color)+' rg '+(Format-PdfNumber $X)+' '+(Format-PdfNumber ((Get-PdfPageHeight $D)-$Top-$Height))+' '+(Format-PdfNumber $Width)+' '+(Format-PdfNumber $Height)+' re f')
}
function Draw-PdfText {
    param($D,[string]$Text,[double]$X,[double]$Top,[double]$Size=10,[string]$Color='#123047',[string]$Font='Helvetica')
    $s=(Convert-PdfText $Text).Replace('\','\\').Replace('(','\(').Replace(')','\)')
    $f=if ($Font -eq 'Helvetica-Bold') {'F2'} elseif ($Font -eq 'Courier') {'F3'} else {'F1'}
    Add-PdfCommand $D ('BT /'+$f+' '+(Format-PdfNumber $Size)+' Tf '+(Get-PdfColor $Color)+' rg 1 0 0 1 '+(Format-PdfNumber $X)+' '+(Format-PdfNumber ((Get-PdfPageHeight $D)-$Top-$Size))+' Tm ('+$s+') Tj ET')
}
function Add-ReviewPdfPage {
    param($D,[string]$Heading,[string]$Subtitle='Executive evidence review')
    $D.Commands=New-Object Text.StringBuilder;$D.Pages.Add($D.Commands);$D.PageNumber++
    Draw-PdfRectangle $D 0 0 (Get-PdfPageWidth $D) 92 '#123047'
    Draw-PdfText $D ([string]$D.Brand) 42 19 8.5 '#72D6CE' 'Helvetica-Bold'
    $title=Convert-PdfText $Heading;$size=21.0
    while ((Get-PdfWidth $D $title $size 'Helvetica-Bold') -gt ((Get-PdfPageWidth $D)-84) -and $size -gt 14) {$size--}
    Draw-PdfText $D $title 42 39 $size '#FFFFFF' 'Helvetica-Bold'
    $subtitleLines=@(Get-PdfLines $D $Subtitle ((Get-PdfPageWidth $D)-84) 8.0)
    $subtitleTop=67
    foreach($sub in @($subtitleLines | Select-Object -First 2)){Draw-PdfText $D $sub 42 $subtitleTop 8.0 '#D8E5EE';$subtitleTop+=11}
    $foot='CONFIDENTIAL | Local evidence. Historical and current findings are separated.';if($D.PSObject.Properties['Footer'] -and $D.Footer){$foot=[string]$D.Footer}
    Draw-PdfText $D $foot 42 ((Get-PdfPageHeight $D)-27) 7.5 '#536677'
    Draw-PdfText $D ([string]$D.PageNumber) ((Get-PdfPageWidth $D)-54) ((Get-PdfPageHeight $D)-27) 8 '#536677'
    $D.Y=112.0
}
function Get-PdfLines {
    param($D,[string]$Text,[double]$Width,[double]$Size,[string]$Font='Helvetica')
    $text=Convert-PdfText $Text;$lines=New-Object 'System.Collections.Generic.List[string]';$line=''
    foreach ($word in @($text -split '\s+')) {
        $candidate=if ($line) {$line+' '+$word}else{$word}
        if ((Get-PdfWidth $D $candidate $Size $Font) -le $Width) {$line=$candidate;continue}
        if ($line) {$lines.Add($line);$line=''}
        $part=''
        foreach ($ch in $word.ToCharArray()) {
            if ($part -and (Get-PdfWidth $D ($part+$ch) $Size $Font) -gt $Width) {$lines.Add($part);$part=''}
            $part+=$ch
        }
        $line=$part
    }
    if ($line -or $lines.Count -eq 0) {$lines.Add($line)}
    $lines.ToArray()
}
function Add-PdfParagraph {
    param($D,[string]$Text,[double]$Size=10,[string]$Color='#123047',[bool]$Bold=$false,[double]$Indent=0,[double]$After=9)
    $font=if($Bold){'Helvetica-Bold'}else{'Helvetica'};$width=(Get-PdfPageWidth $D)-84-$Indent
    foreach($line in @(Get-PdfLines $D $Text $width $Size $font)) {
        if ($D.Y+$Size*1.4 -gt ((Get-PdfPageHeight $D)-54)) {Add-ReviewPdfPage $D $D.Continued $D.Title}
        Draw-PdfText $D $line (42+$Indent) $D.Y $Size $Color $font
        $D.Bounds.Add([pscustomobject]@{Page=$D.PageNumber;Y=$D.Y;Width=(Get-PdfWidth $D $line $Size $font);Available=$width;Size=$Size})
        $D.Y+=$Size*1.4
    }
    $D.Y+=$After
}
function Add-PdfHeading {
    param($D,[string]$Text)
    if ($D.Y+52 -gt ((Get-PdfPageHeight $D)-54)) {Add-ReviewPdfPage $D $D.Continued $D.Title}
    $D.Y+=8;Add-PdfParagraph $D $Text 13 '#123047' $true 0 9
}
function Add-PdfCallout {
    param($D,[string]$Title,[string]$Text,[string]$Accent='#A46A12',[string]$Fill='#FFF4DE')
    $titleLines=@(Get-PdfLines $D $Title ((Get-PdfPageWidth $D)-120) 11 'Helvetica-Bold');$bodyLines=@(Get-PdfLines $D $Text ((Get-PdfPageWidth $D)-120) 10)
    $h=24+($titleLines.Count*15)+($bodyLines.Count*14)+8
    if ($D.Y+$h -gt ((Get-PdfPageHeight $D)-54)) {Add-ReviewPdfPage $D $D.Continued $D.Title}
    Draw-PdfRectangle $D 42 $D.Y ((Get-PdfPageWidth $D)-84) $h $Fill;Draw-PdfRectangle $D 42 $D.Y 5 $h $Accent
    $t=$D.Y+12
    foreach($l in $titleLines){Draw-PdfText $D $l 58 $t 11 $Accent 'Helvetica-Bold';$t+=15}
    $t+=4;foreach($l in $bodyLines){Draw-PdfText $D $l 58 $t 10 '#123047';$t+=14}
    $D.Y+=$h+14
}
function Add-PdfMetrics {
    param($D,[object[]]$Items)
    if ($D.Y+85 -gt ((Get-PdfPageHeight $D)-54)) {Add-ReviewPdfPage $D $D.Continued $D.Title}
    $n=$Items.Count;$w=((Get-PdfPageWidth $D)-84-8*($n-1))/$n
    for($i=0;$i -lt $n;$i++) {
        $x=42+$i*($w+8);$item=$Items[$i];Draw-PdfRectangle $D $x $D.Y $w 76 '#F2F6F9'
        $size=24.0;while((Get-PdfWidth $D ([string]$item.Value) $size 'Helvetica-Bold') -gt $w-20 -and $size -gt 10){$size--}
        Draw-PdfText $D ([string]$item.Value) ($x+10) ($D.Y+9) $size $item.Color 'Helvetica-Bold'
        $t=$D.Y+45;foreach($l in @(Get-PdfLines $D $item.Label ($w-20) 8.2)){Draw-PdfText $D $l ($x+10) $t 8.2 '#536677';$t+=10}
    }
    $D.Y+=91
}
function Add-PdfBar {
    param($D,[string]$Label,[int]$Value,[int]$Max,[string]$Color='#007F83')
    if ($D.Y+31 -gt ((Get-PdfPageHeight $D)-54)){Add-ReviewPdfPage $D $D.Continued $D.Title}
    Draw-PdfText $D $Label 42 $D.Y 9
    $ratio=if($Max -gt 0){[math]::Min(1.0,$Value/[double]$Max)}else{0}
    Draw-PdfRectangle $D 255 ($D.Y+1) 260 11 '#E6EDF2'
    if($Value -gt 0){Draw-PdfRectangle $D 255 ($D.Y+1) (260*$ratio) 11 $Color}
    Draw-PdfText $D ([string]$Value) 530 ($D.Y-1) 10 '#123047' 'Helvetica-Bold';$D.Y+=27
}
function Save-ReviewPdf {
    param($D)
    $encoding=[Text.Encoding]::ASCII;$objects=New-Object 'System.Collections.Generic.List[string]'
    $objects.Add('<< /Type /Catalog /Pages 2 0 R >>');$objects.Add('')
    $objects.Add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>')
    $objects.Add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>')
    $objects.Add('<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>')
    $kids=New-Object 'System.Collections.Generic.List[string]'
    foreach ($commands in $D.Pages) {
        $pageId=$objects.Count+1;$contentId=$pageId+1;$kids.Add(([string]$pageId+' 0 R'))
        $objects.Add('<< /Type /Page /Parent 2 0 R /MediaBox [0 0 '+(Get-PdfPageWidth $D)+' '+(Get-PdfPageHeight $D)+'] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents '+$contentId+' 0 R >>')
        $stream=$commands.ToString();$objects.Add('<< /Length '+$encoding.GetByteCount($stream)+" >>`nstream`n"+$stream+"endstream")
    }
    $objects[1]='<< /Type /Pages /Kids ['+($kids.ToArray() -join ' ')+'] /Count '+$D.Pages.Count+' >>'
    $ms=New-Object IO.MemoryStream;$offsets=New-Object 'System.Collections.Generic.List[long]'
    try {
        $header=$encoding.GetBytes("%PDF-1.4`n%V3 local report`n");$ms.Write($header,0,$header.Length)
        for($i=0;$i -lt $objects.Count;$i++) {
            $offsets.Add($ms.Position);$bytes=$encoding.GetBytes(([string]($i+1)+" 0 obj`n"+$objects[$i]+"`nendobj`n"));$ms.Write($bytes,0,$bytes.Length)
        }
        $xref=$ms.Position;$sb=New-Object Text.StringBuilder
        [void]$sb.Append("xref`n0 "+($objects.Count+1)+"`n0000000000 65535 f `n")
        foreach($off in $offsets){[void]$sb.Append($off.ToString('0000000000',[Globalization.CultureInfo]::InvariantCulture)+" 00000 n `n")}
        [void]$sb.Append('trailer << /Size '+($objects.Count+1)+" /Root 1 0 R >>`nstartxref`n"+$xref+"`n%%EOF`n")
        $bytes=$encoding.GetBytes($sb.ToString());$ms.Write($bytes,0,$bytes.Length);[IO.File]::WriteAllBytes($D.Path,$ms.ToArray())
    }finally{$ms.Dispose()}
    $D.Bounds.ToArray()
}
