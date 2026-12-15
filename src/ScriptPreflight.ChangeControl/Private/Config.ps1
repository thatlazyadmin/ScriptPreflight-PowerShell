# Constants and small helpers shared by every command. ASCII only (Windows PowerShell 5.1 reads BOM-less files as ANSI).

$script:SPApiVersion = $script:SPManifest.ModuleVersion
$script:SPMaxUploadBytes = 204800
$script:SPCheckTimeoutMs = 2000
$script:SPCallTimeoutMs = 15000
$script:SPUploadTimeoutMs = 30000
$script:SPLanguages = @('powershell', 'bash', 'sh', 'tsql', 'json', 'cmd', 'yaml', 'js', 'python', 'bicep', 'postgres', 'sql')
$script:SPSignoffStates = @('signed_off', 'not_signed_off', 'rejected', 'revoked', 'emergency_open', 'expired')
$script:SPHostAllowlist = @('api.scriptpreflight.com', 'scriptpreflight.com')
$script:SPGuidPattern = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'

function Get-SPConfig {
    $script:SPManifest.PrivateData.ChangeControl
}

function Test-SPWindows {
    [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
}

function Get-SPNow {
    [datetime](& $script:SPClock)
}

function Invoke-SPSleep {
    param([int]$Milliseconds)
    & $script:SPSleep $Milliseconds
}

# Tests set SPCC_NO_NETWORK / SPCC_NO_RUN; the real transport and the real runners then fail closed instead of acting.
function Assert-SPNotGuarded {
    param([Parameter(Mandatory)][ValidateSet('network', 'run')][string]$Kind)
    if ($Kind -eq 'network' -and $env:SPCC_NO_NETWORK -eq '1') { throw 'test_guard' }
    if ($Kind -eq 'run' -and $env:SPCC_NO_RUN -eq '1') { throw 'test_guard' }
}

# An error record whose id is the contract code; TargetObject carries Status, Code and RetryAfter.
function Get-SPErrorRecord {
    param(
        [Parameter(Mandatory)][string]$Code,
        [string]$Message,
        [int]$Status = 0,
        $RetryAfter = $null
    )
    if (-not $Message) { $Message = Get-SPErrorText -Code $Code }
    $target = [pscustomobject]@{ PSTypeName = 'ScriptPreflight.ApiError'; Status = $Status; Code = $Code; RetryAfter = $RetryAfter }
    $ex = [System.InvalidOperationException]::new($Message)
    [System.Management.Automation.ErrorRecord]::new($ex, $Code, [System.Management.Automation.ErrorCategory]::InvalidOperation, $target)
}

function ConvertTo-SPBase64Url {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function ConvertFrom-SPBase64Url {
    param([Parameter(Mandatory)][string]$Text)
    if ($Text -notmatch '^[A-Za-z0-9_-]*$' -or ($Text.Length % 4) -eq 1) { return $null }
    $s = $Text.Replace('-', '+').Replace('_', '/')
    switch ($s.Length % 4) { 2 { $s += '==' } 3 { $s += '=' } }
    , [Convert]::FromBase64String($s)
}

function Get-SPSha256Hex {
    param([Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $h = $sha.ComputeHash($Bytes) } finally { $sha.Dispose() }
    [BitConverter]::ToString($h).Replace('-', '').ToLowerInvariant()
}

function Get-SPSha256Raw {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { , $sha.ComputeHash($Bytes) } finally { $sha.Dispose() }
}

function ConvertTo-SPSecureString {
    param([Parameter(Mandatory)][string]$Text)
    $s = [System.Security.SecureString]::new()
    foreach ($c in $Text.ToCharArray()) { $s.AppendChar($c) }
    $s.MakeReadOnly()
    $s
}

function ConvertFrom-SPSecureString {
    param([Parameter(Mandatory)][System.Security.SecureString]$Secure)
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secure)
    try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

# JSON text (ConvertFrom-Json turns ISO dates into DateTime on PowerShell 7): give back the ISO text.
function Get-SPText {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", [Globalization.CultureInfo]::InvariantCulture) }
    [string]$Value
}

# Same JSON for the same values on every edition, so an idempotency key is the same in 5.1 and 7.
function ConvertTo-SPJsonArray {
    param([object[]]$Items)
    $parts = foreach ($i in $Items) {
        if ($null -eq $i) { 'null' }
        elseif ($i -is [bool]) { if ($i) { 'true' } else { 'false' } }
        elseif ($i -is [int] -or $i -is [long]) { [string]$i }
        else {
            $sb = [System.Text.StringBuilder]::new('"')
            foreach ($c in ([string]$i).ToCharArray()) {
                $n = [int]$c
                if ($c -eq '"') { [void]$sb.Append('\"') }
                elseif ($c -eq '\') { [void]$sb.Append('\\') }
                elseif ($n -lt 32) { [void]$sb.AppendFormat('\u{0:x4}', $n) }
                else { [void]$sb.Append($c) }
            }
            [void]$sb.Append('"')
            $sb.ToString()
        }
    }
    '[' + ($parts -join ',') + ']'
}

function Get-SPIdempotencyKey {
    param([Parameter(Mandatory)][string]$Prefix, [object[]]$Items)
    $json = ConvertTo-SPJsonArray -Items $Items
    $raw = Get-SPSha256Raw -Bytes ([System.Text.UTF8Encoding]::new($false).GetBytes($json))
    $Prefix + (ConvertTo-SPBase64Url -Bytes $raw)
}

# Resolve one file on the FileSystem provider. -Path may hold wildcards, -LiteralPath never does.
function Resolve-SPScriptFile {
    param(
        [Parameter(Mandatory)]$Cmdlet,
        [string]$Path,
        [string]$LiteralPath
    )
    $given = if ($LiteralPath) { $LiteralPath } else { $Path }
    if ([string]::IsNullOrWhiteSpace($given)) { throw (Get-SPErrorRecord -Code 'invalid_path') }
    $provider = $null
    $drive = $null
    try {
        $full = $Cmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($given, [ref]$provider, [ref]$drive)
    }
    catch { throw (Get-SPErrorRecord -Code 'invalid_path') }
    if ($null -eq $provider -or $provider.Name -ne 'FileSystem') { throw (Get-SPErrorRecord -Code 'invalid_path') }
    if (-not $LiteralPath) {
        try {
            $prov2 = $null
            $all = @($Cmdlet.GetResolvedProviderPathFromPSPath($given, [ref]$prov2))
        }
        catch { throw (Get-SPErrorRecord -Code 'file_not_found') }
        if ($all.Count -ne 1) { throw (Get-SPErrorRecord -Code 'invalid_path') }
        $full = $all[0]
    }
    if (-not [System.IO.File]::Exists($full)) { throw (Get-SPErrorRecord -Code 'file_not_found') }
    $full
}

# A server text value or $null when absent or empty.
function Get-SPOptText {
    param($Value)
    $t = Get-SPText $Value
    if ([string]::IsNullOrEmpty($t)) { $null } else { $t }
}
