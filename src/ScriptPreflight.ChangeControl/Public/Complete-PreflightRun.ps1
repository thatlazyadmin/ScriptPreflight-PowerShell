function Complete-PreflightRun {
    <#
    .SYNOPSIS
    Records how a run went.
    .DESCRIPTION
    Sends the outcome of a run that was recorded earlier. A run that already has an outcome stops with the code
    already_decided.
    .PARAMETER RunId
    The run ID.
    .PARAMETER Outcome
    verified_yes, verified_no or failed.
    .PARAMETER Note
    A note, up to 500 characters. A longer note is refused, never cut.
    .EXAMPLE
    Complete-PreflightRun -RunId $id -Outcome verified_yes
    #>
    [CmdletBinding()]
    [OutputType('ScriptPreflight.RunOutcome')]
    param(
        [Parameter(Mandatory)][guid]$RunId,
        [Parameter(Mandatory)][ValidateSet('verified_yes', 'verified_no', 'failed')][string]$Outcome,
        [string]$Note
    )
    if ($PSBoundParameters.ContainsKey('Note') -and $Note.Length -gt 500) { throw (Get-SPErrorRecord -Code 'invalid_input' -Message 'The note is longer than 500 characters. It was not cut and nothing was sent.') }
    if ($null -eq (Get-SPSession)) { throw (Get-SPErrorRecord -Code 'not_signed_in') }
    $run = ([string]$RunId).ToLowerInvariant()
    $noteText = if ($PSBoundParameters.ContainsKey('Note') -and $Note) { $Note } else { $null }
    # The outcome route takes no channel key (its schema is strict).
    $body = [ordered]@{ idempotencyKey = (Get-SPIdempotencyKey -Prefix 'sp-ps-oc-' -Items @($run, $Outcome, $noteText)); outcome = $Outcome }
    if ($noteText) { $body['note'] = $noteText }
    $r = Invoke-SPApi -Method POST -Path "/runs/$run/outcome" -Body $body -TimeoutMs $script:SPCallTimeoutMs
    [pscustomobject]@{
        PSTypeName = 'ScriptPreflight.RunOutcome'
        OutcomeId = [string]$r.outcomeId; RunId = [string]$r.runId; Outcome = [string]$r.outcome; Replay = ($r.replay -eq $true)
    }
}
