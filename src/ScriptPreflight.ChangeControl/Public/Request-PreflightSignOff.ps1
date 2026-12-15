function Request-PreflightSignOff {
    <#
    .SYNOPSIS
    Asks for a sign-off of a completed preflight.
    .DESCRIPTION
    Sends a sign-off request for a scan made with Invoke-Preflight. It does not use a preflight. Trial and limited reports
    cannot be signed off. With -Path the file is sent again, for a request made after the 30-minute window; it must be
    the same content as the scan.
    .PARAMETER ScanId
    The scan ID from Invoke-Preflight.
    .PARAMETER TicketSystem
    The ticket system, with -TicketId.
    .PARAMETER TicketId
    A ticket ID, 1 to 64 characters, with -TicketSystem.
    .PARAMETER CustomerId
    A customer ID of the workspace.
    .PARAMETER ReviewerUserId
    The member who should review it.
    .PARAMETER Note
    A note for the reviewer, up to 500 characters. A longer note is refused, never cut.
    .PARAMETER NoSaveVersion
    Do not save a version of the file with the request.
    .PARAMETER Path
    The file, to send again after the 30-minute window.
    .EXAMPLE
    Request-PreflightSignOff -ScanId $result.ScanId -TicketSystem jira -TicketId OPS-1234
    #>
    [CmdletBinding()]
    [OutputType('ScriptPreflight.SignoffRequest')]
    param(
        [Parameter(Mandatory)][guid]$ScanId,
        [ValidateSet('servicenow', 'jira', 'connectwise', 'other')][string]$TicketSystem,
        [ValidateLength(1, 64)][string]$TicketId,
        [guid]$CustomerId,
        [guid]$ReviewerUserId,
        [string]$Note,
        [switch]$NoSaveVersion,
        [string]$Path
    )
    if ($PSBoundParameters.ContainsKey('TicketSystem') -ne $PSBoundParameters.ContainsKey('TicketId')) { throw (Get-SPErrorRecord -Code 'invalid_input' -Message 'TicketSystem and TicketId go together. Nothing was sent.') }
    if ($PSBoundParameters.ContainsKey('Note') -and $Note.Length -gt 500) { throw (Get-SPErrorRecord -Code 'invalid_input' -Message 'The note is longer than 500 characters. It was not cut and nothing was sent.') }
    if ($null -eq (Get-SPSession)) { throw (Get-SPErrorRecord -Code 'not_signed_in') }
    $scan = ([string]$ScanId).ToLowerInvariant()
    $body = [ordered]@{ scanId = $scan; saveVersion = (-not $NoSaveVersion.IsPresent); channel = 'powershell' }
    $tSystem = $null; $tId = $null
    if ($PSBoundParameters.ContainsKey('TicketSystem')) { $tSystem = $TicketSystem; $tId = $TicketId; $body['ticket'] = [ordered]@{ system = $tSystem; id = $tId } }
    if ($PSBoundParameters.ContainsKey('CustomerId')) { $body['customerId'] = ([string]$CustomerId).ToLowerInvariant() }
    if ($PSBoundParameters.ContainsKey('ReviewerUserId')) { $body['reviewerUserId'] = ([string]$ReviewerUserId).ToLowerInvariant() }
    if ($PSBoundParameters.ContainsKey('Note') -and $Note) { $body['note'] = $Note }
    $contentSha = $null
    if ($PSBoundParameters.ContainsKey('Path')) {
        $file = Resolve-SPScriptFile -Cmdlet $PSCmdlet -Path $Path
        $leaf = [System.IO.Path]::GetFileName($file)
        if (([System.IO.FileInfo]::new($file)).Length -gt $script:SPMaxUploadBytes) { throw (Get-SPErrorRecord -Code 'source_too_large') }
        $bytes = [System.IO.File]::ReadAllBytes($file)
        $local = Get-SPHashFromBytes -Bytes $bytes -FileName $leaf
        $meta = Invoke-SPApi -Method GET -Path "/checks/$scan" -TimeoutMs $script:SPCallTimeoutMs
        $scanHash = if ($null -ne $meta -and $null -ne $meta.meta) { [string]$meta.meta.contentSha256 } else { '' }
        if (-not $scanHash -or $scanHash -cne $local.ContentSha256) { throw (Get-SPErrorRecord -Code 'hash_mismatch') }
        $contentSha = $local.ContentSha256
        $body['contentBase64'] = [Convert]::ToBase64String($bytes)
        $body['fileName'] = $leaf
    }
    $body['idempotencyKey'] = Get-SPIdempotencyKey -Prefix 'sp-ps-so-' -Items @($scan, $tSystem, $tId, $body['customerId'], $body['reviewerUserId'], $body['note'], [bool]$body['saveVersion'], $contentSha)
    $r = Invoke-SPApi -Method POST -Path '/signoff/requests' -Body $body -TimeoutMs $script:SPCallTimeoutMs
    if ($null -eq $r -or [string]$r.requestId -notmatch $script:SPGuidPattern) { throw (Get-SPErrorRecord -Code 'malformed_answer') }
    [pscustomobject]@{
        PSTypeName = 'ScriptPreflight.SignoffRequest'
        RequestId = [string]$r.requestId; ScanId = [string]$r.scanId; ContentSha256 = [string]$r.contentSha256; TextSha256 = [string]$r.textSha256
        ScriptBlockSha256 = $(if ($r.scriptBlockSha256) { [string]$r.scriptBlockSha256 } else { $null })
        HashBasis = [string]$r.hashBasis; State = [string]$r.state; Replay = ($r.replay -eq $true)
        SavedVersionId = $(if ($r.savedVersionId) { [string]$r.savedVersionId } else { $null }); VersionUnavailable = ($r.versionUnavailable -eq $true)
    }
}
