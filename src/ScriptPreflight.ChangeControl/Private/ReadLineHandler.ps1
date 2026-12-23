# The PSReadLine Enter handler (CLAUDE.md E-125 exception): it lets the user's own command line continue (AcceptLine) or stops
# it, only after a sign-off check of the exact content hash of every script file the line names. It never runs, imports or
# dot-sources anything itself: the line is parsed (LineParser.ps1), files are read as bytes and hashed, and only the hashes are
# sent (POST /signoff/check, free). Inline checks (opt-in) upload the line text for one preflight, once per text per session.
# PSReadLine is reached only through $script:SPReadLine, so tests drive the handler without a console.

$script:SPProductionSession = $false
$script:SPReadLineState = @{ Enabled = $false; Previous = $null; InlineChecks = $false; InlineThreshold = 300; Mode = 'audit' }
$script:SPReadLinePending = $null
$script:SPInlineCache = @{}
$script:SPReadLineAskSeconds = 30
$script:SPInlineTimeoutSec = 30
$script:SPInlineCacheMax = 1000
$script:SPReadLineHandlerName = 'ScriptPreflightGuardrail'

$script:SPReadLine = @{
    GetBuffer        = {
        $line = $null; $cursor = $null
        [Microsoft.PowerShell.PSConsoleReadLine]::GetBufferState([ref]$line, [ref]$cursor)
        $line
    }
    GetLocation      = { $ExecutionContext.SessionState.Path.CurrentFileSystemLocation.ProviderPath }
    # AcceptLine hands the line to the user's own session; under the test guard it refuses instead.
    Accept           = { Assert-SPNotGuarded -Kind run; [Microsoft.PowerShell.PSConsoleReadLine]::AcceptLine() }
    Notify           = {
        param([string]$Message)
        $Host.UI.WriteLine()
        $Host.UI.WriteWarningLine($Message)
        [Microsoft.PowerShell.PSConsoleReadLine]::InvokePrompt()
    }
    GetVersion       = {
        $m = Get-Module -Name PSReadLine | Sort-Object -Property Version -Descending | Select-Object -First 1
        if ($null -ne $m) { $m.Version } else { $null }
    }
    GetEnterFunction = {
        $h = Get-PSReadLineKeyHandler -Bound | Where-Object { $_.Key -eq 'Enter' } | Select-Object -First 1
        if ($null -ne $h) { [string]$h.Function } else { $null }
    }
    SetEnterHandler  = {
        param([scriptblock]$Handler)
        Set-PSReadLineKeyHandler -Chord Enter -BriefDescription $script:SPReadLineHandlerName -Description 'ScriptPreflight sign-off guardrail' -ScriptBlock $Handler
    }
    SetEnterFunction = { param([string]$Name) Set-PSReadLineKeyHandler -Chord Enter -Function $Name }
}

function Get-SPReadLineAnswer {
    param([Parameter(Mandatory)][ValidateSet('accept', 'hold')][string]$Action, [string]$Message)
    @{ Action = $Action; Message = $Message }
}

# The guardrail mode (owner decision Q2, 23 Dec 2026, E-132): audit (the default) or block, which the customer turns on.
function Get-SPReadLineMode {
    if ([string]$script:SPReadLineState.Mode -ceq 'block') { 'block' } else { 'audit' }
}

# The check could not be completed. Audit: hold and ask; the same line within 30 seconds goes through without a check, after the
# gap is recorded on this machine (Write-SPCheckGapRecord). Block: hold, with no continue.
function Get-SPReadLineAsk {
    param([AllowEmptyString()][string]$Line, [Parameter(Mandatory)][string]$Reason, [Parameter(Mandatory)][string]$Code, [string[]]$ContentSha256 = @())
    if ((Get-SPReadLineMode) -eq 'block') {
        $script:SPReadLinePending = $null
        return (Get-SPReadLineAnswer -Action hold -Message ($Reason + "`n" + $script:SPCopy.READLINE_ASK_BLOCKED))
    }
    $script:SPReadLinePending = @{ Line = $Line; At = (Get-SPNow); Code = $Code; ContentSha256 = @($ContentSha256) }
    Get-SPReadLineAnswer -Action hold -Message ($Reason + "`n" + $script:SPCopy.READLINE_ASK_AGAIN)
}

# Audit continue: the entry is written before the line goes through. When it cannot be written, the line is held.
function Get-SPReadLineContinue {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Line, [string]$Code, [string[]]$ContentSha256 = @())
    try { Write-SPCheckGapRecord -LineSha256 (Get-SPLineSha256 -Line $Line) -Reason $Code -ContentSha256 $ContentSha256 }
    catch { return (Get-SPReadLineAnswer -Action hold -Message $script:SPCopy.READLINE_GAP_NOT_RECORDED) }
    Get-SPReadLineAnswer -Action accept
}

# Sign-off state of one hash pair: Kind ok (signed off, open emergency, or a verified receipt for the signed-in workspace when
# the check could not be made), hold (not signed off, with the workspace mode) or ask (could not check).
# -Offline: the Microsoft sign-in could not be refreshed for lack of a connection, so the check is not attempted.
function Get-SPReadLineHashState {
    param([Parameter(Mandatory)]$Hashes, $Session, [switch]$Offline)
    $script:SPRefreshFault = $null
    $ans = if ($Offline) { [pscustomobject]@{ state = 'unreachable'; reason = 'network'; code = 'network'; retryAfter = $null } }
    else { Invoke-SPCheck -Sha256 $Hashes.ContentSha256 -TextSha256 $Hashes.TextSha256 -TimeoutMs $script:SPCheckTimeoutMs }
    $state = [string]$ans.state
    if ($state -eq 'unreachable') {
        $reason = [string]$ans.reason
        # A Microsoft refresh that could not connect is "could not check", not a refusal.
        if ($reason -eq 'unauthenticated' -and $ans.code -eq 'not_signed_in' -and $script:SPRefreshFault -eq 'network') { $reason = 'network' }
        # A refusal (401, 403) or the kill switch (503 not_available) is the server saying no: receipts are deleted, not used.
        if ($reason -eq 'unauthenticated' -or $ans.code -eq 'not_available') {
            Clear-SPReceiptStore
            return @{ Kind = 'ask'; Mode = $null }
        }
        if ($reason -in 'timeout', 'network', 'rate_limited') {
            $receipt = Get-SPValidReceipt -Sha256 $Hashes.ContentSha256 -Session $Session
            if ($null -ne $receipt) { return @{ Kind = 'ok'; Mode = $null } }
        }
        return @{ Kind = 'ask'; Mode = $null }
    }
    if ($state -eq 'signed_off' -or $state -eq 'emergency_open') {
        if ($state -eq 'signed_off' -and $ans.receipt -and $null -ne $Session -and $Session.WorkspaceId) {
            $keys = Get-SPKeySet
            $payload = if ($keys) { Test-SPReceipt -Jws ([string]$ans.receipt) -Jwks $keys -Now (Get-SPNow) -WorkspaceId ([string]$Session.WorkspaceId) } else { $null }
            if ($null -ne $payload -and $payload.sha -ceq $Hashes.ContentSha256) {
                Save-SPStoredReceipt -Sha256 $Hashes.ContentSha256 -Jws ([string]$ans.receipt) -Exp ([long]$payload.exp)
            }
        }
        return @{ Kind = 'ok'; Mode = $null }
    }
    # The online answer is the truth: a receipt for a hash that is no longer signed off is dropped.
    Clear-SPStoredReceipt -Sha256 $Hashes.ContentSha256
    $mode = if ($ans.mode -is [string] -and $ans.mode -cin 'warn', 'block') { [string]$ans.mode } else { $null }
    @{ Kind = 'hold'; Mode = $mode }
}

# Inline check (opt-in): the free sign-off check of the text first; otherwise one preflight per text per session (cached), with
# a key over the full body so a retry or a second prompt replays instead of using another preflight. Critical or High holds.
function Get-SPReadLineInlineState {
    param([Parameter(Mandatory)][string]$Line, $Session, [switch]$Offline)
    $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($Line)
    $hashes = Get-SPHashFromBytes -Bytes $bytes -FileName 'inline.ps1'
    $st = Get-SPReadLineHashState -Hashes $hashes -Session $Session -Offline:$Offline
    if ($Offline) { return @{ Kind = $(if ($st.Kind -eq 'ok') { 'ok' } else { 'ask' }) } }
    if ($st.Kind -eq 'ok') { return @{ Kind = 'ok' } }
    $cached = $script:SPInlineCache[$hashes.ContentSha256]
    if ($null -eq $cached) {
        if ($bytes.Length -gt $script:SPMaxUploadBytes) { return @{ Kind = 'ask' } }
        $r = $null
        try { $r = Invoke-SPByteCheck -Bytes $bytes -FileName 'inline.ps1' -Origin 'unknown' -TimeoutSec $script:SPInlineTimeoutSec -WarningAction SilentlyContinue }
        catch { return @{ Kind = 'ask' } }
        if ($null -eq $r -or $r.Status -ne 'completed') { return @{ Kind = 'ask' } }
        $high = @(@($r.Findings) | Where-Object { $null -ne $_ -and [string]$_.Severity -in 'critical', 'high' }).Count -gt 0
        $cached = @{ ScanId = [string]$r.ScanId; High = [bool]$high }
        if ($script:SPInlineCache.Count -ge $script:SPInlineCacheMax) { $script:SPInlineCache.Clear() }
        $script:SPInlineCache[$hashes.ContentSha256] = $cached
    }
    if ($cached.High) { return @{ Kind = 'hold'; ScanId = $cached.ScanId } }
    @{ Kind = 'ok' }
}

# A path for a copyable hint: hidden characters shown as [U+XXXX], single quotes doubled.
function Format-SPReadLinePath {
    param([string]$Path)
    (Format-SPVisibleText -Text $Path).Replace("'", "''")
}

# The decision for one Enter press: @{ Action = accept|hold; Message }. The key handler calls AcceptLine only on accept.
function Invoke-SPReadLineDecision {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Line, [Parameter(Mandatory)][AllowEmptyString()][string]$WorkingDirectory)
    try {
        $pending = $script:SPReadLinePending
        $script:SPReadLinePending = $null
        if ($null -ne $pending -and [string]$pending.Line -ceq $Line) {
            $age = ((Get-SPNow) - [datetime]$pending.At).TotalSeconds
            if ($age -ge 0 -and $age -le $script:SPReadLineAskSeconds -and (Get-SPReadLineMode) -eq 'audit') {
                return (Get-SPReadLineContinue -Line $Line -Code ([string]$pending.Code) -ContentSha256 @($pending.ContentSha256))
            }
        }
        if ([string]::IsNullOrWhiteSpace($Line)) { return (Get-SPReadLineAnswer -Action accept) }

        $settings = $script:SPReadLineState
        $t = Get-SPLineTargets -Line $Line -WorkingDirectory $WorkingDirectory -InlineThreshold ([int]$settings.InlineThreshold)
        if ($t.ParseErrors -gt 0) {
            # Unfinished input only: PSReadLine's AcceptLine adds a continuation line and runs nothing.
            if ($t.Incomplete) { return (Get-SPReadLineAnswer -Action accept) }
            return (Get-SPReadLineAsk -Line $Line -Reason $script:SPCopy.READLINE_ASK_PARSE -Code parse_error)
        }
        $files = @($t.Files)
        $inline = ($t.Inline -and $settings.InlineChecks)
        if ($files.Count -eq 0 -and -not $t.Dynamic -and -not $inline) { return (Get-SPReadLineAnswer -Action accept) }
        if ($files.Count -gt $script:SPLineMaxFiles) { return (Get-SPReadLineAsk -Line $Line -Reason $script:SPCopy.READLINE_ASK_DYNAMIC -Code dynamic) }

        $session = Get-SPSession -NoRefresh
        $offline = $false
        if ($null -ne $session -and $session.Kind -eq 'entra' -and (Test-SPEntraStale -Session $session)) {
            # At most one Microsoft refresh per Enter, within the 2 s bound. A refresh that cannot connect means "could not check"
            # (receipts may apply); a refused refresh signs the user out and the check then answers unauthenticated.
            $fresh = Invoke-SPEntraRefresh -Session $session -TimeoutMs $script:SPCheckTimeoutMs
            if ($null -ne $fresh) { $session = $fresh }
            elseif ($script:SPRefreshFault -eq 'network') { $offline = $true }
            else { $session = $null }
        }
        $held = [System.Collections.Generic.List[string]]::new()
        $mode = $null
        $askReason = $null
        $fileShas = [System.Collections.Generic.List[string]]::new()
        foreach ($f in $files) {
            try {
                $hashes = Get-SPHashFromBytes -Bytes ([System.IO.File]::ReadAllBytes($f)) -FileName ([System.IO.Path]::GetFileName($f))
                $fileShas.Add([string]$hashes.ContentSha256)
                $st = Get-SPReadLineHashState -Hashes $hashes -Session $session -Offline:$offline
            }
            catch {
                $askReason = $script:SPCopy.READLINE_ASK_ERROR
                continue
            }
            if ($st.Kind -eq 'hold') {
                $held.Add($f)
                if ($null -eq $mode -or $st.Mode -eq 'block') { $mode = $st.Mode }
            }
            elseif ($st.Kind -eq 'ask' -and $null -eq $askReason) { $askReason = $script:SPCopy.READLINE_ASK_UNREACHABLE }
        }
        $inlineHold = $null
        if ($inline) {
            $is = Get-SPReadLineInlineState -Line $Line -Session $session -Offline:$offline
            if ($is.Kind -eq 'hold') { $inlineHold = $is.ScanId }
            elseif ($is.Kind -eq 'ask' -and $null -eq $askReason) { $askReason = $script:SPCopy.READLINE_ASK_INLINE }
        }

        if ($held.Count -gt 0 -or $null -ne $inlineHold) {
            # Not signed off (warn and block both hold, R49) or Critical/High inline findings: no second-Enter pass.
            $lines = [System.Collections.Generic.List[string]]::new()
            foreach ($f in $held) {
                $p = Format-SPReadLinePath -Path $f
                $lines.Add([string]::Format($script:SPCopy.READLINE_HOLD_FILE, (Format-SPVisibleText -Text $f)))
                $lines.Add([string]::Format($script:SPCopy.READLINE_HINT_EMERGENCY, $p))
                $lines.Add([string]::Format($script:SPCopy.READLINE_HINT_SIGNOFF, $p))
            }
            if ($held.Count -gt 0 -and $mode -eq 'warn') { $lines.Add($script:SPCopy.READLINE_HOLD_WARN) }
            elseif ($held.Count -gt 0 -and $mode -eq 'block') { $lines.Add($script:SPCopy.READLINE_HOLD_BLOCK) }
            if ($null -ne $inlineHold) {
                $lines.Add([string]::Format($script:SPCopy.READLINE_HOLD_INLINE, $inlineHold))
                $lines.Add([string]::Format($script:SPCopy.READLINE_HINT_INLINE, $inlineHold))
            }
            $lines.Add($script:SPCopy.READLINE_NOT_RUN)
            return (Get-SPReadLineAnswer -Action hold -Message ($lines -join "`n"))
        }
        if ($askReason -eq $script:SPCopy.READLINE_ASK_ERROR) { return (Get-SPReadLineAsk -Line $Line -Reason $askReason -Code guardrail_error -ContentSha256 $fileShas) }
        if ($t.Dynamic) { return (Get-SPReadLineAsk -Line $Line -Reason $script:SPCopy.READLINE_ASK_DYNAMIC -Code dynamic -ContentSha256 $fileShas) }
        if ($askReason -eq $script:SPCopy.READLINE_ASK_INLINE) { return (Get-SPReadLineAsk -Line $Line -Reason $askReason -Code inline_unavailable -ContentSha256 $fileShas) }
        if ($null -ne $askReason) { return (Get-SPReadLineAsk -Line $Line -Reason $askReason -Code check_unavailable -ContentSha256 $fileShas) }
        Get-SPReadLineAnswer -Action accept
    }
    catch {
        # Never a silent block and never a silent pass: an error asks.
        Get-SPReadLineAsk -Line $Line -Reason $script:SPCopy.READLINE_ASK_ERROR -Code guardrail_error
    }
}

# Bound to Enter by Enable-PreflightReadLine.
function Invoke-SPReadLineKey {
    $line = $null
    try { $line = [string](& $script:SPReadLine.GetBuffer) }
    catch {
        $script:SPReadLinePending = $null
        & $script:SPReadLine.Notify $script:SPCopy.READLINE_BUFFER_ERROR
        return
    }
    $answer = $null
    try {
        $wd = [string](& $script:SPReadLine.GetLocation)
        $answer = Invoke-SPReadLineDecision -Line $line -WorkingDirectory $wd
    }
    catch { $answer = Get-SPReadLineAsk -Line $line -Reason $script:SPCopy.READLINE_ASK_ERROR -Code guardrail_error }
    if ($answer.Action -eq 'accept') { & $script:SPReadLine.Accept }
    else { & $script:SPReadLine.Notify ([string]$answer.Message) }
}
