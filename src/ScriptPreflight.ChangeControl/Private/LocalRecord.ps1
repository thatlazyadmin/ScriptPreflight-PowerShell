# The JEA endpoint's local attestation record (owner ruling (3)): one Application log entry per call, source ScriptPreflight,
# event 41250 (run allowed) or 41251 (refused, with the code). Fields, one per line as Name=value: [Code,] ContentSha256,
# SignoffId, SignerInitials, ConnectedUser, Where, Time. Never script text, output, paths, file names or keys. Values are cleaned
# (no control, bidi or line break characters) so a typed value cannot forge another field.

$script:SPEventSource = 'ScriptPreflight'
$script:SPEventRunAllowed = 41250
$script:SPEventRefused = 41251

# Tests replace both; with the test guard on, the real ones refuse instead of writing to the machine.
$script:SPDefaultEventWriter = {
    param([int]$EventId, [string]$EntryType, [string]$Message)
    Assert-SPNotGuarded -Kind run
    [System.Diagnostics.EventLog]::WriteEntry($script:SPEventSource, $Message, [System.Diagnostics.EventLogEntryType]$EntryType, $EventId)
}
$script:SPEventWriter = $script:SPDefaultEventWriter

$script:SPDefaultEventSourceRegistrar = {
    Assert-SPNotGuarded -Kind run
    if (-not [System.Diagnostics.EventLog]::SourceExists($script:SPEventSource)) { [System.Diagnostics.EventLog]::CreateEventSource($script:SPEventSource, 'Application') }
}
$script:SPEventSourceRegistrar = $script:SPDefaultEventSourceRegistrar

# The user connected to the endpoint (the operator, not the virtual account); outside a remote session, the current user.
$script:SPConnectedUser = {
    $info = Get-Variable -Name PSSenderInfo -Scope Global -ValueOnly -ErrorAction SilentlyContinue
    if ($null -ne $info -and $info.ConnectedUser) { [string]$info.ConnectedUser }
    else { [System.Security.Principal.WindowsIdentity]::GetCurrent().Name }
}

function Format-SPRecordValue {
    param([AllowNull()][string]$Value, [int]$Max = 256)
    if ($null -eq $Value) { return '' }
    $t = [regex]::Replace($Value, '[\t\r\n]+', ' ')
    $t = $script:SPTypedStrip.Replace($t, '').Trim()
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) }
    $t
}

# Writes the record. Throws record_failed when the entry cannot be written (an allowed run then does not go ahead).
function Write-SPLocalRecord {
    param(
        [Parameter(Mandatory)][ValidateSet('allowed', 'refused')][string]$Kind,
        [string]$Code, [string]$ContentSha256, [string]$SignoffId, [string]$SignerInitials, [string]$Where
    )
    $fields = [ordered]@{}
    if ($Kind -eq 'refused') { $fields['Code'] = $(if ($Code -match '^[a-z0-9_]{1,64}$') { $Code } else { 'unknown' }) }
    $fields['ContentSha256'] = $(if ($ContentSha256 -cmatch '^[0-9a-f]{64}$') { $ContentSha256 } else { '' })
    $fields['SignoffId'] = $(if ($SignoffId -match $script:SPGuidPattern) { $SignoffId.ToLowerInvariant() } else { '' })
    $fields['SignerInitials'] = Format-SPRecordValue -Value $SignerInitials -Max 16
    $user = $null
    try { $user = [string](& $script:SPConnectedUser) } catch { $user = '' }
    $fields['ConnectedUser'] = Format-SPRecordValue -Value $user
    $fields['Where'] = Format-SPRecordValue -Value $Where -Max $script:SPMaxWhere
    $fields['Time'] = Get-SPText (Get-SPNow).ToUniversalTime()
    $message = ($fields.GetEnumerator() | ForEach-Object { $_.Key + '=' + $_.Value }) -join "`r`n"
    $id = if ($Kind -eq 'allowed') { $script:SPEventRunAllowed } else { $script:SPEventRefused }
    $type = if ($Kind -eq 'allowed') { 'Information' } else { 'Warning' }
    try { & $script:SPEventWriter $id $type $message }
    catch { throw (Get-SPErrorRecord -Code 'record_failed') }
}

# PSReadLine check gap (owner decision Q2, 23 Dec 2026, E-132 applied to the handler): when the sign-off check could not be
# completed and the person continues in audit mode, one local entry is written before the line goes through. Fields, in order:
# Event=check_gap_continued, Reason (a code), LineSha256 (SHA-256 of the line's UTF-8 text), ContentSha256 (only when the line
# names script files: their content hashes, comma-separated, in line order), Time. Never the line, a path, a file name, output
# or a key. Windows: Application log, source ScriptPreflight, event 41252 (Warning); when that cannot be written (for example
# the event source is not registered and the user is not an administrator), and on other systems: one line in check-gaps.log
# in the user's private store folder. Nothing about the gap is sent to scriptpreflight.com.
$script:SPEventCheckGap = 41252
$script:SPGapLogName = 'check-gaps.log'
$script:SPGapLogMaxBytes = 1048576
$script:SPGapReasons = 'check_unavailable', 'dynamic', 'parse_error', 'inline_unavailable', 'guardrail_error'

# Appends one line; at the size limit (1 MB) the file is first moved to check-gaps.1.log (one older file kept).
function Add-SPGapLogLine {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Text)
    if ([System.IO.File]::Exists($Path) -and ([System.IO.FileInfo]::new($Path)).Length -ge $script:SPGapLogMaxBytes) {
        $old = [System.IO.Path]::ChangeExtension($Path, '.1.log')
        if ([System.IO.File]::Exists($old)) { [System.IO.File]::Delete($old) }
        [System.IO.File]::Move($Path, $old)
    }
    [System.IO.File]::AppendAllText($Path, $Text + "`n", [System.Text.UTF8Encoding]::new($false))
}

# Tests replace it; with the test guard on, the real one refuses instead of writing to the machine.
$script:SPDefaultGapFileWriter = {
    param([string]$Path, [string]$Text)
    Assert-SPNotGuarded -Kind run
    Add-SPGapLogLine -Path $Path -Text $Text
}
$script:SPGapFileWriter = $script:SPDefaultGapFileWriter

function Get-SPLineSha256 {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Line)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash([System.Text.UTF8Encoding]::new($false).GetBytes($Line))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

# Writes the gap entry. Throws record_failed when neither the event log nor the local file could be written (the line is then
# held, never passed silently).
function Write-SPCheckGapRecord {
    param([Parameter(Mandatory)][string]$LineSha256, [Parameter(Mandatory)][string]$Reason, [string[]]$ContentSha256 = @())
    $fields = [ordered]@{
        Event      = 'check_gap_continued'
        Reason     = $(if ($Reason -cin $script:SPGapReasons) { $Reason } else { 'guardrail_error' })
        LineSha256 = $(if ($LineSha256 -cmatch '^[0-9a-f]{64}$') { $LineSha256 } else { '' })
    }
    # Hashes only: anything that is not a lowercase SHA-256 is dropped.
    $contents = @(@($ContentSha256) | Where-Object { $_ -cmatch '^[0-9a-f]{64}$' } | Select-Object -First $script:SPLineMaxFiles)
    if ($contents.Count -gt 0) { $fields['ContentSha256'] = $contents -join ',' }
    $fields['Time'] = Get-SPText (Get-SPNow).ToUniversalTime()
    $pairs = @($fields.GetEnumerator() | ForEach-Object { $_.Key + '=' + $_.Value })
    $windows = $false
    try { $windows = [bool](& $script:SPIsWindowsHost) } catch { $windows = $false }
    if ($windows) {
        try { & $script:SPEventWriter $script:SPEventCheckGap 'Warning' ($pairs -join "`r`n"); return }
        catch { Write-Verbose 'the Application log entry could not be written; the local log file is used' }
    }
    try {
        $root = Initialize-SPStore
        & $script:SPGapFileWriter (Join-Path $root $script:SPGapLogName) ($pairs -join "`t")
    }
    catch { throw (Get-SPErrorRecord -Code 'record_failed') }
}
