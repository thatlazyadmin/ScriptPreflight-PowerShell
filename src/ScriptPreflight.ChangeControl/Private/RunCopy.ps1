# Private run copies for Invoke-WithPreflight (E-125 exception). The file's bytes are copied into a new folder run/r-<16 hex>
# under the store folder (current user only), the Mark of the Web is carried on Windows, the copy is set read-only and its
# bytes are read back. What is hashed and checked is the copy, and the copy is what runs. Folders are removed after each run;
# a folder left by a crash is removed after 24 hours on the next call.

$script:SPRunCopyMaxAgeHours = 24
$script:SPRunFolderPattern = '^r-[0-9a-f]{16}$'
$script:SPRunCopyName = 'script.ps1'
$script:SPRunLockName = 'lock'

function Get-SPRunRoot {
    Join-Path (Get-SPStoreRoot) 'run'
}

function Test-SPReparsePoint {
    param([Parameter(Mandatory)][string]$Path)
    try { ([System.IO.File]::GetAttributes($Path) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 }
    catch { $false }
}

# The run root, made private. A link (junction, symbolic link or other reparse point) in its place is refused.
function Initialize-SPRunRoot {
    $root = Join-Path (Initialize-SPStore) 'run'
    if ([System.IO.Directory]::Exists($root) -or [System.IO.File]::Exists($root)) {
        if (Test-SPReparsePoint -Path $root) { throw (Get-SPErrorRecord -Code 'run_root_reparse_point') }
    }
    else { [void][System.IO.Directory]::CreateDirectory($root) }
    if (Test-SPReparsePoint -Path $root) { throw (Get-SPErrorRecord -Code 'run_root_reparse_point') }
    Protect-SPFolder -Path $root
    $root
}

function Get-SPRandomHex {
    param([int]$Bytes = 8)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $b = [byte[]]::new($Bytes); $rng.GetBytes($b) } finally { $rng.Dispose() }
    [BitConverter]::ToString($b).Replace('-', '').ToLowerInvariant()
}

# Mark of the Web: the Zone.Identifier stream of a file on Windows, as bytes, or $null when there is none.
function Read-SPZoneIdentifier {
    param([Parameter(Mandatory)][string]$Path)
    $item = Get-Item -LiteralPath $Path -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue
    if ($null -eq $item) { return $null }
    $enc = if ($PSVersionTable.PSEdition -eq 'Desktop') { @{ Encoding = 'Byte' } } else { @{ AsByteStream = $true } }
    $bytes = Get-Content -LiteralPath $Path -Stream 'Zone.Identifier' -ReadCount 0 -ErrorAction Stop @enc
    if ($null -eq $bytes) { return $null }
    , [byte[]]$bytes
}

# Writes the stream and reads it back; throws when the copy does not carry exactly the same mark.
function Write-SPZoneIdentifier {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][byte[]]$Bytes)
    $enc = if ($PSVersionTable.PSEdition -eq 'Desktop') { @{ Encoding = 'Byte' } } else { @{ AsByteStream = $true } }
    Set-Content -LiteralPath $Path -Stream 'Zone.Identifier' -Value $Bytes -ErrorAction Stop @enc
    $back = Read-SPZoneIdentifier -Path $Path
    if ($null -eq $back -or (Get-SPSha256Hex -Bytes $back) -ne (Get-SPSha256Hex -Bytes $Bytes)) { throw 'zone_mismatch' }
}

$script:SPZoneReader = { param([string]$Path) Read-SPZoneIdentifier -Path $Path }
$script:SPZoneWriter = { param([string]$Path, [byte[]]$Bytes) Write-SPZoneIdentifier -Path $Path -Bytes $Bytes }

# Returns { Folder; Path; Bytes; Lock }: the copy's folder, its absolute path, the bytes read back from it and, with -Lock, the
# open handle of the folder's lock file (Lock is $null otherwise). -Root uses a run root the caller has already made private
# (the JEA run root) instead of the user's store; -Machine protects the copy folder for SYSTEM and Administrators instead of the
# current user. -Lock keeps a lock file open (no sharing) from the moment the folder exists, so another call's clean-up can tell
# a live copy from one left by a crash; the caller disposes it before Clear-SPRunCopy.
function New-SPRunCopy {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Private helper; Invoke-WithPreflight asks ShouldProcess before any copy is made.')]
    param([Parameter(Mandatory)][string]$Path, [string]$Root, [switch]$Machine, [switch]$Lock)
    $root = if ($Root) { $Root } else { Initialize-SPRunRoot }
    $dir = $null
    for ($i = 0; $i -lt 3 -and $null -eq $dir; $i++) {
        $candidate = Join-Path $root ('r-' + (Get-SPRandomHex -Bytes 8))
        if (-not [System.IO.Directory]::Exists($candidate) -and -not [System.IO.File]::Exists($candidate)) { $dir = $candidate }
    }
    if ($null -eq $dir) { throw (Get-SPErrorRecord -Code 'copy_failed') }
    [void][System.IO.Directory]::CreateDirectory($dir)
    $handle = $null
    try {
        if ($Lock) { $handle = [System.IO.File]::Open((Join-Path $dir $script:SPRunLockName), [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None) }
        if ($Machine) { Protect-SPMachineFolder -Path $dir } else { Protect-SPFolder -Path $dir }
        $bytes = [System.IO.File]::ReadAllBytes($Path)
        $copy = Join-Path $dir $script:SPRunCopyName
        $fs = [System.IO.FileStream]::new($copy, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try { $fs.Write($bytes, 0, $bytes.Length) } finally { $fs.Dispose() }
        if (Test-SPWindows) {
            $mark = & $script:SPZoneReader $Path
            if ($null -ne $mark -and @($mark).Count -gt 0) {
                # The original came from the internet; a copy without that mark would lose it, so nothing runs.
                try { & $script:SPZoneWriter $copy ([byte[]]$mark) }
                catch { throw (Get-SPErrorRecord -Code 'zone_not_carried') }
            }
            [System.IO.File]::SetAttributes($copy, [System.IO.FileAttributes]::ReadOnly)
        }
        else {
            & chmod 400 $copy
        }
        $back = [System.IO.File]::ReadAllBytes($copy)
        [pscustomobject]@{ Folder = $dir; Path = $copy; Bytes = $back; Lock = $handle }
    }
    catch {
        if ($null -ne $handle) { $handle.Dispose() }
        Clear-SPRunCopy -Folder $dir
        $t = $_.TargetObject
        if ($null -ne $t -and $t.PSObject.TypeNames -contains 'ScriptPreflight.ApiError') { throw }
        throw (Get-SPErrorRecord -Code 'copy_failed')
    }
}

# Removes one copy folder under the run root (read-only flags cleared first). Never throws.
function Clear-SPRunCopy {
    param([Parameter(Mandatory)][string]$Folder)
    try {
        if (-not [System.IO.Directory]::Exists($Folder)) { return }
        if ((Split-Path -Leaf $Folder) -notmatch $script:SPRunFolderPattern) { return }
        if (Test-SPReparsePoint -Path $Folder) { [System.IO.Directory]::Delete($Folder, $false); return }
        foreach ($f in [System.IO.Directory]::GetFiles($Folder)) {
            if (Test-SPWindows) { [System.IO.File]::SetAttributes($f, [System.IO.FileAttributes]::Normal) }
        }
        [System.IO.Directory]::Delete($Folder, $true)
    }
    catch { Write-Verbose 'a run copy folder could not be removed' }
}

# Copy folders older than 24 hours (left by a crash or a closed session) are removed. Never throws.
function Clear-SPStaleRunCopy {
    try {
        $root = Get-SPRunRoot
        if (-not [System.IO.Directory]::Exists($root) -or (Test-SPReparsePoint -Path $root)) { return }
        $now = (Get-SPNow).ToUniversalTime()
        foreach ($d in [System.IO.Directory]::GetDirectories($root)) {
            if ((Split-Path -Leaf $d) -notmatch $script:SPRunFolderPattern) { continue }
            $age = $now - [System.IO.Directory]::GetLastWriteTimeUtc($d)
            if ($age.TotalHours -ge $script:SPRunCopyMaxAgeHours) { Clear-SPRunCopy -Folder $d }
        }
    }
    catch { Write-Verbose 'stale run copies could not be listed' }
}
