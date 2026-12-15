# Calls to api.scriptpreflight.com. Invoke-SPApi returns the parsed body or throws an ErrorRecord whose id is the contract
# error code and whose TargetObject is ScriptPreflight.ApiError { Status; Code; RetryAfter }. Logs and errors carry codes only.

function Get-SPUserAgent {
    'ScriptPreflight.ChangeControl/' + $script:SPApiVersion
}

function Get-SPAuthHeaderValue {
    param($Session)
    if ($null -eq $Session) { return $null }
    'Bearer ' + (ConvertFrom-SPSecureString -Secure $Session.Token)
}

function Invoke-SPApi {
    param(
        [Parameter(Mandatory)][ValidateSet('GET', 'POST', 'DELETE')][string]$Method,
        [Parameter(Mandatory)][string]$Path,
        $Body,
        [int]$TimeoutMs = 15000,
        [switch]$NoAuth,
        [string]$BaseUrl,
        # The JEA endpoint passes its machine check key session here instead of the signed-in session.
        $Session
    )
    if (-not $BaseUrl) { $BaseUrl = (Get-SPConfig).ApiBase }
    $uri = $BaseUrl.TrimEnd('/') + $Path
    Assert-SPHost -Uri $uri
    $headers = @{ 'User-Agent' = (Get-SPUserAgent); 'Accept' = 'application/json' }
    if (-not $NoAuth) {
        $session = if ($PSBoundParameters.ContainsKey('Session')) { $Session } else { Get-SPSession }
        if ($null -eq $session) { throw (Get-SPErrorRecord -Code 'not_signed_in') }
        $headers['Authorization'] = Get-SPAuthHeaderValue -Session $session
        if ($session.WorkspaceId) { $headers['x-workspace-id'] = [string]$session.WorkspaceId }
    }
    $json = $null
    if ($null -ne $Body) {
        $json = if ($Body -is [string]) { $Body } else { ConvertTo-Json -InputObject $Body -Depth 6 -Compress }
        $headers['Content-Type'] = 'application/json'
    }
    try {
        $resp = & $script:SPTransport $Method $uri $headers $json $TimeoutMs
    }
    catch {
        $m = $_.Exception.Message
        if ($m -eq 'sp_timeout') { throw (Get-SPErrorRecord -Code 'timeout') }
        if ($m -eq 'sp_network') { throw (Get-SPErrorRecord -Code 'network') }
        throw
    }
    $status = 0
    if ($null -eq $resp -or -not [int]::TryParse([string]$resp.Status, [ref]$status)) { throw (Get-SPErrorRecord -Code 'malformed_answer') }
    $text = [string]$resp.Body
    if ($status -ge 200 -and $status -lt 300) {
        if ([string]::IsNullOrWhiteSpace($text)) { return $null }
        try { return ($text | ConvertFrom-Json) }
        catch { throw (Get-SPErrorRecord -Code 'malformed_answer' -Status $status) }
    }
    $code = 'request_failed'
    if ($status -eq 429) { $code = 'rate_limited' }
    try {
        $env = $text | ConvertFrom-Json
        if ($env.error.code -is [string] -and $env.error.code -match '^[a-z0-9_]{1,64}$') { $code = $env.error.code }
    }
    catch { Write-Verbose 'error body was not an error envelope' }
    $ra = $null
    if ($null -ne $resp.Headers) {
        $raText = [string]$resp.Headers['Retry-After']
        $n = 0
        if ($raText -and [int]::TryParse($raText, [ref]$n) -and $n -ge 0) { $ra = $n }
    }
    throw (Get-SPErrorRecord -Code $code -Status $status -RetryAfter $ra)
}

# Sign-off check for a hash pair: only { sha256, textSha256 } is sent. Never throws for a transport fault.
function Invoke-SPCheck {
    param([Parameter(Mandatory)][string]$Sha256, [string]$TextSha256, [int]$TimeoutMs = 2000, $Session)
    $body = [ordered]@{ sha256 = $Sha256 }
    if ($TextSha256) { $body['textSha256'] = $TextSha256 }
    $unreachable = {
        param($reason, $code, $retryAfter)
        [pscustomobject]@{ state = 'unreachable'; reason = $reason; code = $code; retryAfter = $retryAfter }
    }
    try {
        $extra = @{}
        if ($PSBoundParameters.ContainsKey('Session')) { $extra['Session'] = $Session }
        $r = Invoke-SPApi -Method POST -Path '/signoff/check' -Body $body -TimeoutMs $TimeoutMs @extra
    }
    catch {
        $t = $_.TargetObject
        if ($null -eq $t -or $t.PSObject.TypeNames -notcontains 'ScriptPreflight.ApiError') { throw }
        $reason = switch -Regex ($t.Code) {
            '^timeout$' { 'timeout'; break }
            '^network$' { 'network'; break }
            '^not_signed_in$' { 'unauthenticated'; break }
            '^malformed_answer$' { 'server'; break }
            default {
                if ($t.Status -eq 429) { 'rate_limited' }
                elseif ($t.Status -eq 401 -or $t.Status -eq 403) { 'unauthenticated' }
                elseif ($t.Status -ge 400) { 'server' }
                else { $null }
            }
        }
        if (-not $reason) { throw }
        return (& $unreachable $reason $t.Code $t.RetryAfter)
    }
    $state = if ($null -ne $r) { $r.state } else { $null }
    if ($state -isnot [string] -or $script:SPSignoffStates -notcontains $state -or $r.signedOff -isnot [bool] -or ($r.signedOff -ne ($state -eq 'signed_off'))) {
        return (& $unreachable 'server' 'malformed_answer' $null)
    }
    $r
}

# The byte-check path of Run Preflight (Invoke-Preflight, and the PSReadLine inline check): one POST /checks with a key over the
# full body, then polling until the report is final. Callers do the local refusals, the sign-in check and any confirmation first.
function Invoke-SPByteCheck {
    param(
        [Parameter(Mandatory)][byte[]]$Bytes,
        [Parameter(Mandatory)][string]$FileName,
        [string]$Origin = 'unknown',
        [string]$OriginTool,
        [string]$OriginNote,
        [string]$TicketSystem,
        [string]$TicketId,
        [string]$Language,
        [int]$TimeoutSec = 120
    )
    $leaf = $FileName
    $local = Get-SPHashFromBytes -Bytes $Bytes -FileName $leaf
    $attempt = 0
    $tool = if ($OriginTool) { $OriginTool } else { $null }
    $note = if ($OriginNote) { $OriginNote } else { $null }
    $lang = if ($Language) { $Language } else { $null }
    $tSystem = if ($TicketSystem) { $TicketSystem } else { $null }
    $tId = if ($TicketId) { $TicketId } else { $null }
    # The key covers the full body, so any change of option is another request and the same request is always the same key.
    $key = Get-SPIdempotencyKey -Prefix 'sp-ps-' -Items @($local.ContentSha256, $leaf, $lang, $Origin, $tool, $note, $tSystem, $tId, $attempt)

    $body = [ordered]@{ idempotencyKey = $key; contentBase64 = [Convert]::ToBase64String($Bytes); fileName = $leaf; origin = $Origin }
    if ($lang) { $body["language"] = $lang }
    if ($tool) { $body["originTool"] = $tool }
    if ($note) { $body["originNote"] = $note }
    if ($tSystem) { $body['ticket'] = [ordered]@{ system = $tSystem; id = $tId } }
    $up = Invoke-SPApi -Method POST -Path '/checks' -Body $body -TimeoutMs $script:SPUploadTimeoutMs
    if ($null -eq $up -or [string]$up.scanId -notmatch $script:SPGuidPattern) { throw (Get-SPErrorRecord -Code 'malformed_answer') }
    $scanId = ([string]$up.scanId).ToLowerInvariant()

    $deadline = (Get-SPNow).AddSeconds($TimeoutSec)
    $final = $null
    while ($null -eq $final) {
        $r = $null
        try { $r = Invoke-SPApi -Method GET -Path "/checks/$scanId" -TimeoutMs $script:SPCallTimeoutMs }
        catch {
            $t = $_.TargetObject
            if ($null -eq $t -or $t.PSObject.TypeNames -notcontains 'ScriptPreflight.ApiError') { throw }
            $transient = ($t.Status -eq 0 -and ($t.Code -eq 'timeout' -or $t.Code -eq 'network')) -or $t.Status -eq 429 -or $t.Status -ge 500
            if (-not $transient) { throw }
        }
        if ($null -ne $r -and $r.status -is [string] -and $r.status -in 'completed', 'failed_input', 'failed') { $final = $r; break }
        if ((Get-SPNow) -ge $deadline) { throw (Get-SPErrorRecord -Code 'timeout' -Message "The report for scan $scanId is not ready yet. Run the command again to keep waiting; no second preflight is used.") }
        Invoke-SPSleep -Milliseconds 2000
    }

    $report = $final.report
    $findings = [System.Collections.Generic.List[object]]::new()
    $add = {
        param($f)
        $findings.Add([pscustomobject]@{
                PSTypeName = 'ScriptPreflight.Finding'; RuleId = (Format-SPVisibleText ([string]$f.ruleId)); Severity = (Format-SPVisibleText ([string]$f.severity))
                LineStart = $f.span.lineStart; LineEnd = $f.span.lineEnd; Title = (Format-SPVisibleText ([string]$f.title))
            })
    }
    if ($null -ne $report) {
        # Deterministic findings first, then model findings, then the locked (trial) findings, each in the order sent.
        foreach ($f in @($report.findings)) { if ($null -ne $f -and $f.origin -ne 'model') { & $add $f } }
        foreach ($f in @($report.findings)) { if ($null -ne $f -and $f.origin -eq 'model') { & $add $f } }
        foreach ($f in @($report.lockedFindings)) { if ($null -ne $f) { & $add $f } }
    }
    if ($final.status -eq 'failed_input') { Write-Warning 'The file could not be read as text, so no report was made.' }
    $refValue = if ($null -ne $report) { if ($report.reportRef) { $report.reportRef } else { $report.reportId } } else { $null }
    [pscustomobject]@{
        PSTypeName = 'ScriptPreflight.CheckResult'
        ScanId = $scanId
        ContentSha256 = $(if ($up.contentSha256) { [string]$up.contentSha256 } else { $local.ContentSha256 })
        TextSha256 = $(if ($up.textSha256) { [string]$up.textSha256 } else { $local.TextSha256 })
        ScriptBlockSha256 = $(if ($up.scriptBlockSha256) { [string]$up.scriptBlockSha256 } else { $local.ScriptBlockSha256 })
        Replay = ($up.replay -eq $true)
        Status = [string]$final.status
        ReportRef = (Format-SPVisibleText ([string]$refValue))
        RiskBand = $(if ($null -ne $report) { Format-SPVisibleText ([string]$report.verdict.riskBand) } else { $null })
        Coverage = $(if ($null -ne $report) { Format-SPVisibleText ([string]$report.verdict.coverage) } else { $null })
        Projection = $(if ($null -ne $report) { [string]$report.projection } else { $null })
        Findings = @($findings)
    }
}
