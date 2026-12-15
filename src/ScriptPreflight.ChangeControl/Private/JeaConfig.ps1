# JEA endpoint (E-125 exception): machine configuration, the path rule, the machine run root and the sign-off decision for
# Invoke-SignedOffScript. Machine state lives under $env:ProgramData\ScriptPreflight (SYSTEM and Administrators only):
#   ChangeControl\jea.json          { allowedRoots, honourReceipts }
#   ChangeControl\checkkey.bin      the check key, DPAPI LocalMachine (MachineKey.ps1), and checkkey.entropy beside it
#   ChangeControl\jea-state.json    the workspace learned from this key's last online answer, its receipts and the key set
#   JEA\run\r-<16 hex>              private copies, removed after each call; a copy left by a crash is removed by the next call
# No file holds script text except a run copy, and no file holds output or machine data. The only connection is the sign-off
# check with the machine check key (and, with honourReceipts, the published receipt key set on scriptpreflight.com).

$script:SPDefaultMachineSids = @('S-1-5-18', 'S-1-5-32-544')
$script:SPMachineSids = $script:SPDefaultMachineSids
$script:SPProgramData = $null
$script:SPJeaFreshSeconds = 60
$script:SPJeaMaxReceipts = 500
$script:SPIsWindowsHost = { Test-SPWindows }
$script:SPIsAdmin = {
    $principal = [System.Security.Principal.WindowsPrincipal]::new([System.Security.Principal.WindowsIdentity]::GetCurrent())
    $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

# The ProgramData folder. Tests inject one under TestDrive:; with the test guard on, the real one is never used.
function Get-SPProgramDataRoot {
    if ($script:SPProgramData) { return $script:SPProgramData }
    Assert-SPNotGuarded -Kind run
    if ([string]::IsNullOrEmpty($env:ProgramData)) { throw (Get-SPErrorRecord -Code 'jea_not_configured') }
    $env:ProgramData
}

function Get-SPJeaConfigFolder { Join-Path (Get-SPProgramDataRoot) 'ScriptPreflight\ChangeControl' }

# SYSTEM and Administrators only (the shipped rule list): inheritance off, one full-control rule each, written only when different.
function Protect-SPMachineFolder {
    param([Parameter(Mandatory)][string]$Path)
    $want = @($script:SPMachineSids | Sort-Object -Unique)
    $full = [System.Security.AccessControl.FileSystemRights]::FullControl
    try {
        $now = Get-Acl -LiteralPath $Path
        $rules = @($now.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
        $have = @($rules | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
        $allFull = @($rules | Where-Object { $_.AccessControlType -ne 'Allow' -or ($_.FileSystemRights -band $full) -ne $full }).Count -eq 0
        if ($now.AreAccessRulesProtected -and $allFull -and $rules.Count -eq $want.Count -and ($have -join ',') -eq ($want -join ',')) { return }
    }
    catch { Write-Verbose 'folder rules could not be read; they are written' }
    $acl = [System.Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in $want) {
        $id = [System.Security.Principal.SecurityIdentifier]::new($sid)
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($id, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    $dir = [System.IO.DirectoryInfo]::new($Path)
    if ($PSVersionTable.PSEdition -eq 'Desktop') { $dir.SetAccessControl($acl) }
    else { [System.IO.FileSystemAclExtensions]::SetAccessControl($dir, $acl) }
}

# Makes (or checks) ProgramData\ScriptPreflight\<parts>, each level private to the machine rule list; a link refuses.
function Initialize-SPMachineFolder {
    param([Parameter(Mandatory)][string[]]$Part)
    $path = Get-SPProgramDataRoot
    foreach ($p in @('ScriptPreflight') + $Part) {
        $path = Join-Path $path $p
        if ([System.IO.Directory]::Exists($path) -or [System.IO.File]::Exists($path)) {
            if (Test-SPReparsePoint -Path $path) { throw (Get-SPErrorRecord -Code 'run_root_reparse_point') }
        }
        else { [void][System.IO.Directory]::CreateDirectory($path) }
        if (Test-SPReparsePoint -Path $path) { throw (Get-SPErrorRecord -Code 'run_root_reparse_point') }
        Protect-SPMachineFolder -Path $path
    }
    $path
}

function Initialize-SPJeaRunRoot { Initialize-SPMachineFolder -Part 'JEA', 'run' }

# ---- roots and the path rule ----

# True for a path that names a wildcard, a device path, an alternate data stream or a .. segment.
function Test-SPJeaPathShape {
    param([AllowEmptyString()][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    if ($Path.IndexOfAny([char[]]'*?[]') -ge 0) { return $false }
    if ($Path -match '^[\\/]{2}[?.][\\/]' -or $Path -match '^[\\/]\?\?[\\/]') { return $false }
    foreach ($seg in $Path -split '[\\/]') { if ($seg -eq '..') { return $false } }
    $true
}

# A root as stored: absolute local (C:\...) or UNC (\\server\share...), full form, no trailing separator except a drive root.
function ConvertTo-SPJeaRoot {
    param([AllowEmptyString()][string]$Root)
    if (-not (Test-SPJeaPathShape -Path $Root)) { throw (Get-SPErrorRecord -Code 'invalid_root') }
    $r = $Root.Trim()
    $local = $r -match '^[A-Za-z]:[\\/]'
    $unc = $r -match '^[\\/]{2}[^\\/:]+[\\/][^\\/:]+'
    if (-not $local -and -not $unc) { throw (Get-SPErrorRecord -Code 'invalid_root') }
    # a colon anywhere but after the drive letter is a stream
    if ($r.Substring(2).Contains(':')) { throw (Get-SPErrorRecord -Code 'invalid_root') }
    try { $full = [System.IO.Path]::GetFullPath($r) } catch { throw (Get-SPErrorRecord -Code 'invalid_root') }
    if (-not (Test-SPJeaPathShape -Path $full) -or $full.Substring(2).Contains(':')) { throw (Get-SPErrorRecord -Code 'invalid_root') }
    if ($full -match '^[A-Za-z]:\\$') { return $full }
    $full.TrimEnd('\')
}

# Separator boundary: C:\Scripts covers C:\Scripts\a.ps1, never C:\ScriptsOld\a.ps1 or C:\Scripts itself.
function Test-SPUnderRoot {
    param([Parameter(Mandatory)][string]$FullPath, [Parameter(Mandatory)][string]$Root)
    $prefix = if ($Root.EndsWith('\')) { $Root } else { $Root + '\' }
    $FullPath.Length -gt $prefix.Length -and $FullPath.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)
}

# Resolves Path to a full FileSystem path under an allowed root, or throws path_outside_root, unsupported or file_not_found.
function Resolve-SPJeaScriptPath {
    param([Parameter(Mandatory)]$Cmdlet, [AllowEmptyString()][string]$Path, [Parameter(Mandatory)][string[]]$AllowedRoot)
    if (-not (Test-SPJeaPathShape -Path $Path)) { throw (Get-SPErrorRecord -Code 'path_outside_root') }
    $given = $Path.Trim()
    if ($given -match '^[\\/]{2}') { $provPath = $given }
    else {
        $provider = $null; $drive = $null
        try { $provPath = $Cmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($given, [ref]$provider, [ref]$drive) }
        catch { throw (Get-SPErrorRecord -Code 'path_outside_root') }
        if ($null -eq $provider -or $provider.Name -ne 'FileSystem') { throw (Get-SPErrorRecord -Code 'path_outside_root') }
    }
    try { $full = [System.IO.Path]::GetFullPath($provPath) } catch { throw (Get-SPErrorRecord -Code 'path_outside_root') }
    $isLocal = $full -match '^[A-Za-z]:\\'
    if (-not (Test-SPJeaPathShape -Path $full) -or -not ($isLocal -or $full -match '^\\\\[^\\]')) { throw (Get-SPErrorRecord -Code 'path_outside_root') }
    if ($full.Substring(2).Contains(':')) { throw (Get-SPErrorRecord -Code 'path_outside_root') }
    $inside = $false
    foreach ($r in $AllowedRoot) { if (Test-SPUnderRoot -FullPath $full -Root $r) { $inside = $true; break } }
    if (-not $inside) { throw (Get-SPErrorRecord -Code 'path_outside_root') }
    if ([System.IO.Path]::GetExtension($full) -ne '.ps1') { throw (Get-SPErrorRecord -Code 'unsupported' -Message $script:SPCopy.JEA_PS1_ONLY) }
    if (-not [System.IO.File]::Exists($full)) { throw (Get-SPErrorRecord -Code 'file_not_found') }
    # no reparse point anywhere on the path: the file and every folder up to the volume or share root
    $p = $full
    while ($p) {
        if (Test-SPReparsePoint -Path $p) { throw (Get-SPErrorRecord -Code 'path_outside_root') }
        $parent = [System.IO.Path]::GetDirectoryName($p)
        if ([string]::IsNullOrEmpty($parent) -or $parent -eq $p) { break }
        $p = $parent
    }
    $full
}

# ---- jea.json ----

function Read-SPMachineJson {
    param([Parameter(Mandatory)][string]$Folder, [Parameter(Mandatory)][string]$Name)
    try {
        $file = Join-Path $Folder $Name
        if (-not [System.IO.File]::Exists($file)) { return $null }
        $text = [System.IO.File]::ReadAllText($file, [System.Text.UTF8Encoding]::new($false))
        if ([string]::IsNullOrWhiteSpace($text)) { return $null }
        $text | ConvertFrom-Json
    }
    catch { $null }
}

# Written to a uniquely named file first, then moved into place (two calls at once never share a temporary file).
function Write-SPMachineJson {
    param([Parameter(Mandatory)][string]$Folder, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)]$Object)
    $file = Join-Path $Folder $Name
    $tmp = Join-Path $Folder ("$Name." + (Get-SPRandomHex -Bytes 6) + '.tmp')
    try {
        [System.IO.File]::WriteAllText($tmp, (ConvertTo-Json -InputObject $Object -Depth 8), [System.Text.UTF8Encoding]::new($false))
        Move-Item -LiteralPath $tmp -Destination $file -Force
    }
    finally { if ([System.IO.File]::Exists($tmp)) { [System.IO.File]::Delete($tmp) } }
}

# Returns { AllowedRoots; HonourReceipts } or throws jea_not_configured (missing, unreadable, or any value out of shape).
function Read-SPJeaConfig {
    $folder = Get-SPJeaConfigFolder
    if ([System.IO.Directory]::Exists($folder) -and (Test-SPReparsePoint -Path $folder)) { throw (Get-SPErrorRecord -Code 'jea_not_configured') }
    $j = Read-SPMachineJson -Folder $folder -Name 'jea.json'
    if ($null -eq $j -or $j.honourReceipts -isnot [bool] -or $null -eq $j.allowedRoots) { throw (Get-SPErrorRecord -Code 'jea_not_configured') }
    $roots = @($j.allowedRoots)
    if ($roots.Count -eq 0) { throw (Get-SPErrorRecord -Code 'jea_not_configured') }
    $clean = foreach ($r in $roots) {
        if ($r -isnot [string]) { throw (Get-SPErrorRecord -Code 'jea_not_configured') }
        try { ConvertTo-SPJeaRoot -Root $r } catch { throw (Get-SPErrorRecord -Code 'jea_not_configured') }
    }
    [pscustomobject]@{ AllowedRoots = @($clean); HonourReceipts = [bool]$j.honourReceipts }
}

# ---- run copies ----

# Removes r-<16 hex> folders under the JEA run root that a crashed call left behind. A live call holds its lock file open, so
# it is never removed; a folder with no lock file is removed only once it is older than a minute (it may be being made). Never throws.
function Clear-SPJeaStaleRunCopy {
    param([Parameter(Mandatory)][string]$Root)
    try {
        foreach ($d in [System.IO.Directory]::GetDirectories($Root)) {
            if ((Split-Path -Leaf $d) -notmatch $script:SPRunFolderPattern) { continue }
            if (Test-SPReparsePoint -Path $d) { Clear-SPRunCopy -Folder $d; continue }
            $lock = Join-Path $d $script:SPRunLockName
            if ([System.IO.File]::Exists($lock)) {
                # Deleting fails while the owning call holds the handle (no sharing).
                try { [System.IO.File]::Delete($lock) } catch { continue }
            }
            elseif (([datetime]::UtcNow - [System.IO.Directory]::GetLastWriteTimeUtc($d)).TotalSeconds -lt $script:SPJeaFreshSeconds) { continue }
            Clear-SPRunCopy -Folder $d
        }
    }
    catch { Write-Verbose 'stale JEA run copies could not be listed' }
}

function Get-SPJeaExecutable {
    if ($PSVersionTable.PSEdition -eq 'Desktop') { Join-Path $PSHOME 'powershell.exe' } else { Join-Path $PSHOME 'pwsh.exe' }
}

# ---- learned workspace, receipts and key set (jea-state.json) ----
# Read-modify-write without a lock: when two calls save at once the last writer wins. That fails closed: the only loss is a
# stored receipt, so a later offline call may refuse where it could have used one.

function Read-SPJeaState {
    $s = Read-SPMachineJson -Folder (Get-SPJeaConfigFolder) -Name 'jea-state.json'
    $ws = if ($null -ne $s -and [string]$s.workspaceId -match $script:SPGuidPattern) { ([string]$s.workspaceId).ToLowerInvariant() } else { $null }
    $receipts = [ordered]@{}
    if ($null -ne $s -and $null -ne $s.receipts) { foreach ($p in $s.receipts.PSObject.Properties) { $receipts[$p.Name] = $p.Value } }
    $jwks = if ($null -ne $s) { $s.jwks } else { $null }
    [pscustomobject]@{ WorkspaceId = $ws; Receipts = $receipts; Jwks = $jwks }
}

# Never throws: a state that cannot be written only means no receipt is kept.
function Save-SPJeaState {
    param([Parameter(Mandatory)]$State)
    try {
        $nowEpoch = [DateTimeOffset]::new((Get-SPNow)).ToUnixTimeSeconds()
        $keep = [ordered]@{}
        $live = @($State.Receipts.GetEnumerator() | Where-Object { [long]$_.Value.exp -gt $nowEpoch } | Sort-Object { [long]$_.Value.exp } -Descending | Select-Object -First $script:SPJeaMaxReceipts)
        foreach ($e in $live) { $keep[$e.Key] = [ordered]@{ jws = [string]$e.Value.jws; exp = [long]$e.Value.exp } }
        Write-SPMachineJson -Folder (Get-SPJeaConfigFolder) -Name 'jea-state.json' -Object ([ordered]@{ workspaceId = $State.WorkspaceId; receipts = $keep; jwks = $State.Jwks })
    }
    catch { Write-Verbose 'the JEA state could not be saved' }
}

function Clear-SPJeaState {
    try {
        $file = Join-Path (Get-SPJeaConfigFolder) 'jea-state.json'
        if ([System.IO.File]::Exists($file)) { [System.IO.File]::Delete($file) }
    }
    catch { Write-Verbose 'the JEA state could not be removed' }
}

# An online signed_off answer: a receipt is kept (and its workspace learned) only when it verifies for this exact hash.
# The published key set comes from Get-SPKeySet (Receipt.ps1) with the JEA state as its cache, fetched only when receipts are
# honoured. Never throws: a receipt that cannot be read or verified is simply not stored.
function Save-SPJeaReceipt {
    param([Parameter(Mandatory)][string]$Sha256, [Parameter(Mandatory)][AllowEmptyString()][string]$Jws)
    try {
        $state = Read-SPJeaState
        $parts = $Jws.Split('.')
        if ($parts.Count -ne 3 -or [string]::IsNullOrEmpty($parts[1])) { return }
        $claimed = ConvertFrom-SPJsonByteArray -Bytes (ConvertFrom-SPBase64Url -Text $parts[1])
        if ($null -eq $claimed -or [string]$claimed.ws -notmatch $script:SPGuidPattern) { return }
        $keys = Get-SPKeySet -Cache $state -TimeoutMs $script:SPCheckTimeoutMs
        if ($null -eq $keys) { return }
        $payload = Test-SPReceipt -Jws $Jws -Jwks $keys -Now (Get-SPNow) -WorkspaceId ([string]$claimed.ws)
        if ($null -eq $payload -or $payload.sha -cne $Sha256) { return }
        $state.WorkspaceId = ([string]$payload.ws).ToLowerInvariant()
        $state.Receipts[$Sha256] = [ordered]@{ jws = $Jws; exp = [long]$payload.exp }
        Save-SPJeaState -State $state
    }
    catch { Write-Verbose 'a receipt could not be stored' }
}

# Offline: the stored receipt for this hash, verified with the cached key set, whose ws equals the learned workspace; or $null.
function Get-SPJeaReceipt {
    param([Parameter(Mandatory)][string]$Sha256)
    $state = Read-SPJeaState
    if (-not $state.WorkspaceId -or -not $state.Receipts.Contains($Sha256) -or $null -eq $state.Jwks) { return $null }
    $payload = Test-SPReceipt -Jws ([string]$state.Receipts[$Sha256].jws) -Jwks $state.Jwks.jwks -Now (Get-SPNow) -WorkspaceId $state.WorkspaceId
    if ($null -ne $payload -and $payload.sha -ceq $Sha256) { return $payload }
    $null
}

function Remove-SPJeaReceipt {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Private helper; drops a cached receipt the server no longer backs.')]
    param([string]$Sha256, [switch]$All)
    $state = Read-SPJeaState
    if ($All) { if ($state.Receipts.Count -eq 0) { return }; $state.Receipts.Clear() }
    elseif ($state.Receipts.Contains($Sha256)) { $state.Receipts.Remove($Sha256) }
    else { return }
    Save-SPJeaState -State $state
}

# ---- the decision ----

# A fresh online check with the machine check key. Returns { Via = signed_off|emergency|receipt; SignoffId; SignerInitials } or
# throws the refusal: the check's code when it could not be made or was refused, the state for every state but signed_off, and
# emergency_not_allowed for an open emergency unless the answer carries jeaEmergencyAllowed: true.
function Get-SPJeaDecision {
    param([Parameter(Mandatory)]$Hashes, [Parameter(Mandatory)][System.Security.SecureString]$CheckKey, [Parameter(Mandatory)]$Config)
    $session = [pscustomobject]@{ Kind = 'check_key'; WorkspaceId = $null; Role = $null; ExpiresAt = $null; Token = $CheckKey }
    $ans = Invoke-SPCheck -Sha256 $Hashes.ContentSha256 -TextSha256 $Hashes.TextSha256 -TimeoutMs $script:SPCheckTimeoutMs -Session $session
    if ($ans.state -eq 'unreachable') {
        $code = if ([string]$ans.code -match '^[a-z0-9_]{1,64}$') { [string]$ans.code } else { 'request_failed' }
        # A refusal (key errors, 403, the kill switch) is the server saying no: the stored receipts are dropped.
        if ($ans.reason -eq 'unauthenticated' -or $code -eq 'not_available') { Remove-SPJeaReceipt -All }
        elseif ($Config.HonourReceipts -and $ans.reason -in 'timeout', 'network', 'rate_limited') {
            $receipt = Get-SPJeaReceipt -Sha256 $Hashes.ContentSha256
            if ($null -ne $receipt) { return [pscustomobject]@{ Via = 'receipt'; SignoffId = [string]$receipt.sid; SignerInitials = $null } }
        }
        throw (Get-SPErrorRecord -Code $code -Message ([string]::Format($script:SPCopy.JEA_CHECK_FAILED, $code)))
    }
    if ($ans.state -eq 'signed_off') {
        if ($Config.HonourReceipts -and $ans.receipt -is [string] -and $ans.receipt) { Save-SPJeaReceipt -Sha256 $Hashes.ContentSha256 -Jws $ans.receipt }
        return [pscustomobject]@{ Via = 'signed_off'; SignoffId = (Get-SPOptText $ans.signoffId); SignerInitials = (Get-SPOptText $ans.signerInitials) }
    }
    if ($Config.HonourReceipts) { Remove-SPJeaReceipt -Sha256 $Hashes.ContentSha256 }
    if ($ans.state -eq 'emergency_open') {
        # Decision 15.7: off unless the workspace allows it for JEA (P2-5 field); anything but a JSON true refuses.
        if ($ans.jeaEmergencyAllowed -is [bool] -and $ans.jeaEmergencyAllowed) { return [pscustomobject]@{ Via = 'emergency'; SignoffId = $null; SignerInitials = $null } }
        throw (Get-SPErrorRecord -Code 'emergency_not_allowed')
    }
    throw (Get-SPErrorRecord -Code ([string]$ans.state) -Message ([string]::Format($script:SPCopy.JEA_NOT_SIGNED_OFF, [string]$ans.state)))
}
