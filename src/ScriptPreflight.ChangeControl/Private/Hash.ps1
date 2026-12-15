# Content, text and script block hashes. Same algorithm as the server (_shared/change/hash.ts); the vectors in
# tests/fixtures/change-hash-vectors.json pin both. Bytes are hashed in memory and never run or sent.
#   contentSha256: SHA-256 of the raw bytes (BOM and line endings kept). For .ps1/.psm1/.psd1 a trailing, well-formed (R58)
#     Authenticode block is excluded. Unsigned files equal Get-FileHash -Algorithm SHA256.
#   textSha256: decoded text (BOM decides, else strict UTF-8), BOM dropped, same signature exclusion, CRLF and lone CR
#     to LF, UTF-8, SHA-256. $null when undecodable.
#   scriptBlockSha256: PowerShell names only; SHA-256 over UTF-16LE (no BOM) of the decoded text with the BOM dropped,
#     line endings and signature block kept. $null for other names or undecodable bytes.

$script:SPBomLength = @{ utf8 = 0; utf8bom = 3; utf16le = 2; utf16be = 2 }

function Get-SPEncodingName {
    param([Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Bytes)
    $n = $Bytes.Length
    if ($n -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) { return 'utf8bom' }
    if ($n -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) { return 'utf16le' }
    if ($n -ge 2 -and $Bytes[0] -eq 0xFE -and $Bytes[1] -eq 0xFF) { return 'utf16be' }
    'utf8'
}

function Get-SPByteRange {
    param([byte[]]$Bytes, [int]$Start, [int]$Count)
    $out = [byte[]]::new($Count)
    if ($Count -gt 0) { [Array]::Copy($Bytes, $Start, $out, 0, $Count) }
    , $out
}

# Strict decode of Bytes[Offset..]; $null when the bytes are not valid text in the encoding.
function ConvertFrom-SPByteArray {
    param([byte[]]$Bytes, [string]$Encoding, [int]$Offset, [int]$Count)
    try {
        switch ($Encoding) {
            { $_ -in 'utf8', 'utf8bom' } { $enc = [System.Text.UTF8Encoding]::new($false, $true) }
            'utf16le' { if ($Count % 2 -ne 0) { return $null }; $enc = [System.Text.UnicodeEncoding]::new($false, $false, $true) }
            'utf16be' { if ($Count % 2 -ne 0) { return $null }; $enc = [System.Text.UnicodeEncoding]::new($true, $false, $true) }
        }
        $enc.GetString($Bytes, $Offset, $Count)
    }
    catch { $null }
}

function Get-SPEncodedLiteral {
    param([string]$Text, [string]$Encoding)
    switch ($Encoding) {
        'utf16le' { , [System.Text.Encoding]::Unicode.GetBytes($Text) }
        'utf16be' { , [System.Text.Encoding]::BigEndianUnicode.GetBytes($Text) }
        default { , [System.Text.UTF8Encoding]::new($false).GetBytes($Text) }
    }
}

function Test-SPBytesAt {
    param([byte[]]$Bytes, [byte[]]$Needle, [int]$At, [int]$Base)
    if ($At -lt $Base -or ($At + $Needle.Length) -gt $Bytes.Length) { return $false }
    for ($j = 0; $j -lt $Needle.Length; $j++) { if ($Bytes[$At + $j] -ne $Needle[$j]) { return $false } }
    $true
}

function Find-SPLastAligned {
    param([byte[]]$Bytes, [byte[]]$Needle, [int]$From, [int]$Base, [int]$Step)
    $i = $From
    if ($i + $Needle.Length -gt $Bytes.Length) { $i = $Bytes.Length - $Needle.Length }
    if ($i -lt $Base) { return -1 }
    $i -= (($i - $Base) % $Step)
    $first = $Needle[0]
    while ($i -ge $Base) {
        if ($Bytes[$i] -eq $first -and (Test-SPBytesAt -Bytes $Bytes -Needle $Needle -At $i -Base $Base)) { return $i }
        $i -= $Step
    }
    -1
}

# Start offset of the Authenticode block (including the line break before Begin; the block runs to the end), or -1.
function Get-SPSignatureBlockStart {
    param([byte[]]$Bytes, [string]$Encoding)
    $base = $script:SPBomLength[$Encoding]
    $step = if ($Encoding -eq 'utf16le' -or $Encoding -eq 'utf16be') { 2 } else { 1 }
    $begin = Get-SPEncodedLiteral -Text '# SIG # Begin signature block' -Encoding $Encoding
    $end = Get-SPEncodedLiteral -Text '# SIG # End signature block' -Encoding $Encoding
    $lf = Get-SPEncodedLiteral -Text "`n" -Encoding $Encoding
    $cr = Get-SPEncodedLiteral -Text "`r" -Encoding $Encoding
    $lastEnd = Find-SPLastAligned -Bytes $Bytes -Needle $end -From ($Bytes.Length - $end.Length) -Base $base -Step $step
    if ($lastEnd -lt 0) { return -1 }
    $tail = $lastEnd + $end.Length
    $rest = $Bytes.Length - $tail
    $okTail = ($rest -eq 0) -or
    ($rest -eq $lf.Length -and (Test-SPBytesAt -Bytes $Bytes -Needle $lf -At $tail -Base $base)) -or
    ($rest -eq ($lf.Length + $cr.Length) -and (Test-SPBytesAt -Bytes $Bytes -Needle $cr -At $tail -Base $base) -and (Test-SPBytesAt -Bytes $Bytes -Needle $lf -At ($tail + $cr.Length) -Base $base))
    if (-not $okTail) { return -1 }
    $from = $lastEnd - $begin.Length
    while ($from -ge $base) {
        $b = Find-SPLastAligned -Bytes $Bytes -Needle $begin -From $from -Base $base -Step $step
        if ($b -lt 0) { return -1 }
        if (($b - $lf.Length) -ge $base -and (Test-SPBytesAt -Bytes $Bytes -Needle $lf -At ($b - $lf.Length) -Base $base)) {
            $start = $b - $lf.Length
            if (($start - $cr.Length) -ge $base -and (Test-SPBytesAt -Bytes $Bytes -Needle $cr -At ($start - $cr.Length) -Base $base)) { $start -= $cr.Length }
            return $start
        }
        $from = $b - $step
    }
    -1
}

# R58: the block is left out only if well formed. Begin and End lines are exactly the markers and every line between
# them (at least one) is '# ' plus base64 characters, each after removing one trailing CR. Anything else: not excluded.
function Test-SPSignatureBlockWellFormed {
    param([byte[]]$Bytes, [string]$Encoding, [int]$Start)
    $region = ConvertFrom-SPByteArray -Bytes $Bytes -Encoding $Encoding -Offset $Start -Count ($Bytes.Length - $Start)
    if ($null -eq $region) { return $false }
    if ($region.StartsWith("`r`n")) { $region = $region.Substring(2) }
    elseif ($region.StartsWith("`n")) { $region = $region.Substring(1) }
    else { return $false }
    if ($region.EndsWith("`r`n")) { $region = $region.Substring(0, $region.Length - 2) }
    elseif ($region.EndsWith("`n")) { $region = $region.Substring(0, $region.Length - 1) }
    $lines = $region.Split([char]10)
    if ($lines.Length -lt 3) { return $false }
    for ($i = 0; $i -lt $lines.Length; $i++) {
        $line = $lines[$i]
        if ($line.EndsWith("`r")) { $line = $line.Substring(0, $line.Length - 1) }
        if ($i -eq 0) {
            if (-not [string]::Equals($line, '# SIG # Begin signature block', [StringComparison]::Ordinal)) { return $false }
        }
        elseif ($i -eq ($lines.Length - 1)) {
            if (-not [string]::Equals($line, '# SIG # End signature block', [StringComparison]::Ordinal)) { return $false }
        }
        elseif ($line -cnotmatch '\A# [A-Za-z0-9+/=]+\z') { return $false }
    }
    $true
}

function Test-SPPowerShellName {
    param([AllowNull()][string]$FileName)
    $null -ne $FileName -and $FileName -match '\.(ps1|psm1|psd1)\z'
}

# The one hash entry point for every command. Returns ContentSha256, TextSha256, ScriptBlockSha256 (lowercase hex or $null).
function Get-SPHashFromBytes {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Name fixed by the module design: one entry point for every later task.')]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Bytes,
        [AllowNull()][string]$FileName
    )
    $enc = Get-SPEncodingName -Bytes $Bytes
    $bom = $script:SPBomLength[$enc]
    $isPs = Test-SPPowerShellName -FileName $FileName
    $effLen = $Bytes.Length
    if ($isPs) {
        $sigStart = Get-SPSignatureBlockStart -Bytes $Bytes -Encoding $enc
        if ($sigStart -ge 0 -and (Test-SPSignatureBlockWellFormed -Bytes $Bytes -Encoding $enc -Start $sigStart)) { $effLen = $sigStart }
    }
    $contentHash = Get-SPSha256Hex -Bytes (Get-SPByteRange -Bytes $Bytes -Start 0 -Count $effLen)

    $textHash = $null
    $kept = ConvertFrom-SPByteArray -Bytes $Bytes -Encoding $enc -Offset $bom -Count ($effLen - $bom)
    $whole = ConvertFrom-SPByteArray -Bytes $Bytes -Encoding $enc -Offset $bom -Count ($Bytes.Length - $bom)
    # Text hash needs the whole file to be valid text (the server decodes the whole file first), then the kept part.
    if ($null -ne $whole -and $null -ne $kept) {
        $norm = $kept.Replace("`r`n", "`n").Replace("`r", "`n")
        $textHash = Get-SPSha256Hex -Bytes ([System.Text.UTF8Encoding]::new($false).GetBytes($norm))
    }
    $sbHash = $null
    if ($isPs -and $null -ne $whole) {
        $sbHash = Get-SPSha256Hex -Bytes ([System.Text.Encoding]::Unicode.GetBytes($whole))
    }
    [pscustomobject]@{ ContentSha256 = $contentHash; TextSha256 = $textHash; ScriptBlockSha256 = $sbHash }
}
