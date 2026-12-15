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
