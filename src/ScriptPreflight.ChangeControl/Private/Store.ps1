# Local state under %LOCALAPPDATA%/ScriptPreflight/ChangeControl: session.json (token only as DPAPI output, Windows),
# remembered.json, receipts.json, jwks.json, attest-queue.json, and run/ for the private run copies (removed after each run).
# No file other than a run copy holds script text, and no file holds output or machine data.

$script:SPMaxReceipts = 500
$script:SPMaxRemembered = 1000

function Get-SPStoreRoot {
    if ($script:SPStoreRoot) { return $script:SPStoreRoot }
    Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'ScriptPreflight/ChangeControl'
}

# Current-user-only folder: inheritance off with one full-control rule on Windows, mode 700 elsewhere.
function Protect-SPFolder {
    param([Parameter(Mandatory)][string]$Path)
    if (Test-SPWindows) {
        $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $full = [System.Security.AccessControl.FileSystemRights]::FullControl
        # Already private (protected, one full-control rule for this user): nothing to write. Two sessions may get here at once.
        try {
            $now = Get-Acl -LiteralPath $Path
            $rules = @($now.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
            if ($now.AreAccessRulesProtected -and $rules.Count -eq 1 -and $rules[0].IdentityReference -eq $sid -and
                $rules[0].AccessControlType -eq 'Allow' -and ($rules[0].FileSystemRights -band $full) -eq $full) { return }
        }
        catch { Write-Verbose 'folder rules could not be read; they are written' }
        # A new DACL with inheritance off and one rule; only the DACL is written (Set-Acl would also ask for the security privilege).
        $acl = [System.Security.AccessControl.DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true, $false)
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        $dir = [System.IO.DirectoryInfo]::new($Path)
        if ($PSVersionTable.PSEdition -eq "Desktop") { $dir.SetAccessControl($acl) }
        else { [System.IO.FileSystemAclExtensions]::SetAccessControl($dir, $acl) }
    }
    else {
        & chmod 700 $Path
    }
}

function Initialize-SPStore {
    $root = Get-SPStoreRoot
    if ($script:SPStoreReady -and [System.IO.Directory]::Exists($root)) { return $root }
    if (-not [System.IO.Directory]::Exists($root)) { [void][System.IO.Directory]::CreateDirectory($root) }
    Protect-SPFolder -Path $root
    $script:SPStoreReady = $true
    $root
}

function Read-SPStoreJson {
    param([Parameter(Mandatory)][string]$Name)
    try {
        $file = Join-Path (Get-SPStoreRoot) $Name
        if (-not [System.IO.File]::Exists($file)) { return $null }
        $text = [System.IO.File]::ReadAllText($file, [System.Text.UTF8Encoding]::new($false))
        if ([string]::IsNullOrWhiteSpace($text)) { return $null }
        $text | ConvertFrom-Json
    }
    catch { $null }
}

# Returns $true when written. A store that cannot be written never stops a check.
function Write-SPStoreJson {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)]$Object)
    try {
        $root = Initialize-SPStore
        $file = Join-Path $root $Name
        $tmp = "$file.tmp"
        $json = ConvertTo-Json -InputObject $Object -Depth 6
        [System.IO.File]::WriteAllText($tmp, $json, [System.Text.UTF8Encoding]::new($false))
        Move-Item -LiteralPath $tmp -Destination $file -Force
        $true
    }
    catch { $false }
}

function Clear-SPStoreFile {
    param([Parameter(Mandatory)][string]$Name)
    try {
        $file = Join-Path (Get-SPStoreRoot) $Name
        if ([System.IO.File]::Exists($file)) { [System.IO.File]::Delete($file) }
    }
    catch { Write-Verbose 'store file could not be removed' }
}

# ---- session ----

function Save-SPSession {
    param([Parameter(Mandatory)]$Session, [switch]$Persist)
    $script:SPSession = $Session
    if ($Persist -and ($Session.Kind -eq 'client_token' -or $Session.Kind -eq 'entra') -and (Test-SPWindows)) {
        # The client token, or for Microsoft sign-in the refresh token (never the short-lived access token), as DPAPI text only.
        $secret = if ($Session.Kind -eq 'entra') { $Session.RefreshToken } else { $Session.Token }
        $dpapi = ConvertFrom-SecureString -SecureString $secret
        $ok = Write-SPStoreJson -Name 'session.json' -Object ([ordered]@{
                kind = $Session.Kind; workspaceId = $Session.WorkspaceId; role = $Session.Role
                expiresAt = $Session.ExpiresAt; token = $dpapi
            })
        if (-not $ok) { Write-Warning 'The sign-in could not be saved on this machine; it lasts for this session only.' }
    }
}

function Test-SPEntraStale {
    param([Parameter(Mandatory)]$Session)
    if ($null -eq $Session.Token) { return $true }
    if ($Session.ExpiresAt) {
        $at = [datetime]::MinValue
        if ([datetime]::TryParse([string]$Session.ExpiresAt, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$at) -and $at -le (Get-SPNow).AddSeconds(60)) { return $true }
    }
    $false
}

function Get-SPSession {
    param([switch]$NoRefresh)
    $s = $script:SPSession
    if ($null -eq $s -and (Test-SPWindows)) {
        $j = Read-SPStoreJson -Name 'session.json'
        if ($null -ne $j -and ($j.kind -eq 'client_token' -or $j.kind -eq 'entra') -and $j.token) {
            try {
                $secure = ConvertTo-SecureString -String ([string]$j.token)
                $s = if ($j.kind -eq 'entra') {
                    [pscustomobject]@{ Kind = 'entra'; WorkspaceId = [string]$j.workspaceId; Role = [string]$j.role; ExpiresAt = $null; Token = $null; RefreshToken = $secure; Persist = $true }
                }
                else {
                    [pscustomobject]@{ Kind = 'client_token'; WorkspaceId = [string]$j.workspaceId; Role = [string]$j.role; ExpiresAt = (Get-SPText $j.expiresAt); Token = $secure }
                }
                $script:SPSession = $s
            }
            catch { $s = $null }
        }
    }
    if ($null -eq $s) { return $null }
    if ($s.Kind -eq 'entra') {
        # Microsoft sign-in: the access token lasts about an hour; ask for a new one with the refresh token when it is gone or near its end.
        if (-not $NoRefresh -and (Test-SPEntraStale -Session $s)) { return (Invoke-SPEntraRefresh -Session $s) }
        return $s
    }
    if ($s.ExpiresAt) {
        $exp = [datetime]::MinValue
        if ([datetime]::TryParse([string]$s.ExpiresAt, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$exp)) {
            if ($exp -le (Get-SPNow)) { return $null }
        }
    }
    $s
}

function Clear-SPSession {
    $script:SPSession = $null
    Clear-SPStoreFile -Name 'session.json'
}

# ---- remembered.json: full path to the last signed-off hashes ----

function Get-SPRemembered {
    param([Parameter(Mandatory)][string]$FullPath)
    $j = Read-SPStoreJson -Name 'remembered.json'
    if ($null -eq $j) { return $null }
    $p = $j.PSObject.Properties | Where-Object { $_.Name -eq $FullPath } | Select-Object -First 1
    if ($null -eq $p) { return $null }
    $p.Value
}

function Save-SPRemembered {
    param([Parameter(Mandatory)][string]$FullPath, [string]$ContentSha256, [string]$TextSha256, [string]$Signer, [string]$SignedOffAt)
    $map = [ordered]@{}
    $j = Read-SPStoreJson -Name 'remembered.json'
    if ($null -ne $j) {
        foreach ($p in $j.PSObject.Properties) { if ($p.Name -ne $FullPath) { $map[$p.Name] = $p.Value } }
    }
    $map[$FullPath] = [ordered]@{ contentSha256 = $ContentSha256; textSha256 = $TextSha256; signer = $Signer; signedOffAt = $SignedOffAt }
    while ($map.Count -gt $script:SPMaxRemembered) { $map.Remove(@($map.Keys)[0]) }
    [void](Write-SPStoreJson -Name 'remembered.json' -Object $map)
}

# ---- receipts.json: by content hash ----

function Get-SPStoredReceipt {
    param([Parameter(Mandatory)][string]$Sha256)
    $j = Read-SPStoreJson -Name 'receipts.json'
    if ($null -eq $j) { return $null }
    $p = $j.PSObject.Properties | Where-Object { $_.Name -eq $Sha256 } | Select-Object -First 1
    if ($null -eq $p) { return $null }
    [string]$p.Value.jws
}

function Save-SPStoredReceipt {
    param([Parameter(Mandatory)][string]$Sha256, [string]$Jws, [long]$Exp, [switch]$Remove)
    $nowEpoch = [DateTimeOffset]::new((Get-SPNow)).ToUnixTimeSeconds()
    $map = [ordered]@{}
    $j = Read-SPStoreJson -Name 'receipts.json'
    if ($null -ne $j) {
        foreach ($p in $j.PSObject.Properties) {
            if ($p.Name -eq $Sha256) { continue }
            if ([long]$p.Value.exp -le $nowEpoch) { continue }
            $map[$p.Name] = $p.Value
        }
    }
    if (-not $Remove) { $map[$Sha256] = [ordered]@{ jws = $Jws; exp = $Exp } }
    if ($map.Count -gt $script:SPMaxReceipts) {
        $keep = @($map.GetEnumerator() | Sort-Object { [long]$_.Value.exp } -Descending | Select-Object -First $script:SPMaxReceipts)
        $map = [ordered]@{}
        foreach ($e in $keep) { $map[$e.Key] = $e.Value }
    }
    [void](Write-SPStoreJson -Name 'receipts.json' -Object $map)
}

function Clear-SPStoredReceipt {
    param([Parameter(Mandatory)][string]$Sha256)
    Save-SPStoredReceipt -Sha256 $Sha256 -Jws '' -Exp 0 -Remove
}

# Deletes every cached receipt (they all belong to the signed-in workspace; a refusal means none may be used).
function Clear-SPReceiptStore {
    Clear-SPStoreFile -Name 'receipts.json'
}
