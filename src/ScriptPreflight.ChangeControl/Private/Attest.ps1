# Decide, record and close a run for Invoke-WithPreflight (E-125 exception): the sign-off decision from a fresh online check,
# the typed "where" and reason, the record (POST /runs or POST /emergencies) before anything runs, and the outcome after.
# The typed "where" is only what the person types; nothing here reads the machine, the user or the environment.

$script:SPMaxWhere = 120
$script:SPMaxReason = 500
$script:SPMaxNote = 500
# Control characters, bidi marks, zero-width characters and the byte order mark (tab and line breaks become spaces first).
$script:SPTypedStrip = [regex]::new('[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]')
# 403 codes that say the sign-in itself is missing or no longer valid (anything else is a refusal of this request).
$script:SPAuthCodes = @('unauthenticated', 'forbidden', 'invalid_token', 'token_expired', 'authentication_required', 'not_signed_in')

# Cleans typed text and checks its length. Kind where (1 to 120), reason (1 to 500) or note (0 to 500). Never cut.
function Get-SPTypedText {
    param([Parameter(Mandatory)][ValidateSet('where', 'reason', 'note')][string]$Kind, [AllowNull()][AllowEmptyString()][string]$Text)
    $t = [regex]::Replace([string]$Text, '[\t\r\n]+', ' ')
    $t = $script:SPTypedStrip.Replace($t, '').Trim()
    $max = switch ($Kind) { 'where' { $script:SPMaxWhere } 'reason' { $script:SPMaxReason } default { $script:SPMaxNote } }
    if ($Kind -ne 'note' -and $t.Length -eq 0) { throw (Get-SPErrorRecord -Code "$($Kind)_required") }
    if ($t.Length -gt $max) { throw (Get-SPErrorRecord -Code "$($Kind)_too_long") }
    $t
}

# One random key per run (sp-ps-run- and 24 random bytes as base64url), reused for every retry of that run.
function Get-SPRunKey {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $b = [byte[]]::new(24); $rng.GetBytes($b) } finally { $rng.Dispose() }
    'sp-ps-run-' + (ConvertTo-SPBase64Url -Bytes $b)
}

function Test-SPApiError {
    param($ErrorRecord)
    $t = $ErrorRecord.TargetObject
    $null -ne $t -and $t.PSObject.TypeNames -contains 'ScriptPreflight.ApiError'
}

# A verified offline receipt payload for this content hash in the signed-in workspace (R43), or $null.
function Get-SPValidReceipt {
    param([Parameter(Mandatory)][string]$Sha256, $Session)
    if ($null -eq $Session -or [string]::IsNullOrEmpty([string]$Session.WorkspaceId)) { return $null }
    $jws = Get-SPStoredReceipt -Sha256 $Sha256
    if (-not $jws) { return $null }
    $keys = Get-SPKeySet
    if ($null -eq $keys) { return $null }
    $payload = Test-SPReceipt -Jws $jws -Jwks $keys -Now (Get-SPNow) -WorkspaceId ([string]$Session.WorkspaceId)
    if ($null -ne $payload -and $payload.sha -ceq $Sha256) { return $payload }
    $null
}

# Fails closed: anything but a clear "warn" from GET /policy is block (POLICY_UNKNOWN is shown when it could not be read).
function Get-SPPolicyMode {
    $mode = $null
    try {
        $p = Invoke-SPApi -Method GET -Path '/policy' -TimeoutMs $script:SPCallTimeoutMs
        if ($null -ne $p -and $null -ne $p.policy) { $mode = $p.policy.localMode }
    }
    catch { if (-not (Test-SPApiError $_)) { throw } }
    if ($mode -is [string] -and $mode -ceq 'warn') { return 'warn' }
    if (-not ($mode -is [string] -and $mode -ceq 'block')) { Write-Warning $script:SPCopy.POLICY_UNKNOWN }
    'block'
}

# Step 3: a fresh online check of the copy's hash. Returns { Via = signed_off|emergency|receipt; Reason; Receipt } or throws a
# refusal (cancelled when the person cancels).
function Get-SPRunDecision {
    param([Parameter(Mandatory)]$Hashes, $Session, [switch]$Emergency, [string]$Reason)
    while ($true) {
        $script:SPRefreshFault = $null
        $ans = Invoke-SPCheck -Sha256 $Hashes.ContentSha256 -TextSha256 $Hashes.TextSha256 -TimeoutMs $script:SPCheckTimeoutMs
        if ($ans.state -eq 'unreachable') {
            $reasonCode = [string]$ans.reason
            # A Microsoft refresh that could not connect is "could not check", not a refusal.
            if ($reasonCode -eq 'unauthenticated' -and $ans.code -eq 'not_signed_in' -and $script:SPRefreshFault -eq 'network') { $reasonCode = 'network' }
            if ($reasonCode -eq 'unauthenticated') {
                Clear-SPReceiptStore
                if ($ans.code -eq 'link_required') { throw (Get-SPErrorRecord -Code 'link_required') }
                throw (Get-SPErrorRecord -Code 'not_signed_in')
            }
            if ($ans.code -eq 'not_available') { Clear-SPReceiptStore }
            # E-112: ask. The receipt is offered only when the check could not be made (timeout, network, 429) and a valid receipt
            # for this hash and the signed-in workspace exists (R43).
            $receipt = $null
            if ($reasonCode -in 'timeout', 'network', 'rate_limited') { $receipt = Get-SPValidReceipt -Sha256 $Hashes.ContentSha256 -Session $Session }
            $keys = @('retry', 'cancel')
            if ($null -ne $receipt) { $keys += 'receipt' }
            $msg = if ($null -ne $receipt) { $script:SPCopy.RUN_UNREACHABLE_RECEIPT } else { $script:SPCopy.RUN_UNREACHABLE_CHECK }
            $choice = Read-SPChoice -Message $msg -Options (Get-SPChoiceOption -Key $keys)
            if ($choice -eq 'retry') { continue }
            if ($choice -eq 'receipt' -and $null -ne $receipt) { return [pscustomobject]@{ Via = 'receipt'; Reason = $null; Receipt = $receipt } }
            throw (Get-SPErrorRecord -Code 'cancelled')
        }
        Invoke-SPQueueReplay
        if ($ans.state -eq 'signed_off') { return [pscustomobject]@{ Via = 'signed_off'; Reason = $null; Receipt = $null } }
        if ($ans.state -ne 'emergency_open') {
            # Not signed off: warn and block both offer only a recorded emergency (R49).
            $mode = if ($ans.mode -is [string] -and $ans.mode -cin 'warn', 'block') { [string]$ans.mode } else { Get-SPPolicyMode }
            if (-not $Emergency) {
                $msg = if ($mode -eq 'warn') { $script:SPCopy.RUN_NOT_SIGNED_OFF_WARN } else { $script:SPCopy.RUN_NOT_SIGNED_OFF_BLOCK }
                $choice = Read-SPChoice -Message $msg -Options (Get-SPChoiceOption -Key 'emergency', 'cancel')
                if ($choice -ne 'emergency') { throw (Get-SPErrorRecord -Code $(if ($mode -eq 'warn') { 'not_signed_off' } else { 'block_mode' })) }
            }
        }
        # emergency_open (an emergency is already open for this hash) or a chosen emergency: recorded with a typed reason.
        $why = if ($Reason) { $Reason } else { Get-SPTypedText -Kind reason -Text (Read-SPText -Prompt $script:SPCopy.RUN_REASON_PROMPT) }
        return [pscustomobject]@{ Via = 'emergency'; Reason = $why; Receipt = $null }
    }
}

# Step 5: record before running. Returns { RunId; Queued }. One key for every retry of this run.
function Save-SPRunRecord {
    param([Parameter(Mandatory)]$Decision, [Parameter(Mandatory)]$Hashes, [Parameter(Mandatory)][string]$Where, [Parameter(Mandatory)][string]$Key, $Session)
    if ($Decision.Via -eq 'emergency') {
        $path = '/emergencies'
        $body = [ordered]@{ idempotencyKey = $Key; sha256 = $Hashes.ContentSha256; reason = $Decision.Reason; where = $Where; channel = 'powershell' }
    }
    else {
        $path = '/runs'
        $body = [ordered]@{ idempotencyKey = $Key; sha256 = $Hashes.ContentSha256 }
        if ($Hashes.TextSha256) { $body['textSha256'] = $Hashes.TextSha256 }
        $body['where'] = $Where
        $body['channel'] = 'powershell'
    }
    while ($true) {
        $script:SPRefreshFault = $null
        try {
            $r = Invoke-SPApi -Method POST -Path $path -Body $body -TimeoutMs $script:SPCallTimeoutMs
            if ($null -ne $r -and [string]$r.runId -match $script:SPGuidPattern) { return [pscustomobject]@{ RunId = ([string]$r.runId).ToLowerInvariant(); Queued = $false } }
        }
        catch {
            if (-not (Test-SPApiError $_)) { throw }
            $t = $_.TargetObject
            $unreachable = ($t.Status -eq 0 -and $t.Code -in 'timeout', 'network') -or $t.Status -eq 429 -or $t.Status -ge 500 -or $t.Code -eq 'malformed_answer' -or
            ($t.Code -eq 'not_signed_in' -and $script:SPRefreshFault -eq 'network')
            if (-not $unreachable) {
                if ($t.Code -eq 'not_signed_in' -or $t.Status -eq 401 -or ($t.Status -eq 403 -and $t.Code -in $script:SPAuthCodes)) { throw (Get-SPErrorRecord -Code 'not_signed_in') }
                if ($t.Code -eq 'resource_not_found') { throw (Get-SPErrorRecord -Code 'resource_not_found' -Message $script:SPCopy.RUN_CHANGED -Status $t.Status) }
                throw
            }
        }
        # Could not record. The receipt path keeps the attestation on this machine (R50); otherwise ask.
        if ($Decision.Via -eq 'receipt') {
            Add-SPQueueEntry -Entry ([ordered]@{
                    ws = ([string]$Session.WorkspaceId).ToLowerInvariant(); key = $Key; sha256 = $Hashes.ContentSha256; textSha256 = $Hashes.TextSha256
                    where = $Where; ranAt = (Get-SPText (Get-SPNow).ToUniversalTime()); decisionId = [string]$Decision.Receipt.sid
                })
            return [pscustomobject]@{ RunId = $null; Queued = $true }
        }
        $choice = Read-SPChoice -Message $script:SPCopy.RUN_UNREACHABLE_RECORD -Options (Get-SPChoiceOption -Key 'retry', 'cancel')
        if ($choice -ne 'retry') { throw (Get-SPErrorRecord -Code 'cancelled') }
    }
}

# Step 9: the outcome, asked after the run. It never reads the run's output. Never throws: the run has already happened.
function Request-SPRunOutcome {
    param([Parameter(Mandatory)][string]$RunId, [System.Management.Automation.ActionPreference]$InfoAction = 'Continue')
    $later = [string]::Format($script:SPCopy.RUN_OUTCOME_LATER, $RunId)
    try {
        if (-not (& $script:SPCanAsk)) { Write-Warning $later; return }
        $outcome = Read-SPChoice -Message $script:SPCopy.RUN_OUTCOME_PROMPT -Options (Get-SPChoiceOption -Key 'verified_yes', 'verified_no', 'failed', 'skip')
        if ($outcome -notin 'verified_yes', 'verified_no', 'failed') { Write-Information -MessageData $later -InformationAction $InfoAction; return }
        $note = Get-SPTypedText -Kind note -Text (Read-SPText -Prompt $script:SPCopy.RUN_OUTCOME_NOTE_PROMPT)
        while ($true) {
            try {
                $outcomeArgs = @{ RunId = $RunId; Outcome = $outcome }
                if ($note) { $outcomeArgs['Note'] = $note }
                [void](Complete-PreflightRun @outcomeArgs)
                Write-Information -MessageData $script:SPCopy.RUN_OUTCOME_RECORDED -InformationAction $InfoAction
                return
            }
            catch {
                if (-not (Test-SPApiError $_)) { throw }
                $t = $_.TargetObject
                $transient = ($t.Status -eq 0 -and $t.Code -in 'timeout', 'network') -or $t.Status -eq 429 -or $t.Status -ge 500
                if (-not $transient) { Write-Warning ((Get-SPErrorText -Code $t.Code) + ' ' + $later); return }
                $choice = Read-SPChoice -Message $script:SPCopy.RUN_UNREACHABLE_OUTCOME -Options (Get-SPChoiceOption -Key 'retry', 'skip')
                if ($choice -ne 'retry') { Write-Warning $later; return }
            }
        }
    }
    catch {
        if (-not (Test-SPApiError $_)) { throw }
        Write-Warning ((Get-SPErrorText -Code $_.TargetObject.Code) + ' ' + $later)
    }
}
