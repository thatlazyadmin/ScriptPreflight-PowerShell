function Invoke-WithPreflight {
    <#
    .SYNOPSIS
    Runs a PowerShell script in this session only after a sign-off check of its exact content.
    .DESCRIPTION
    Run after sign-off check, on your own machine, under your own identity (CLAUDE.md E-125 exception for client tools).
    ScriptPreflight's servers read scripts as text and never run them.

    Order, always: the file is copied to a private folder for your user only (the Mark of the Web is kept on Windows); the
    copy is hashed; scriptpreflight.com is asked whether that exact content hash is signed off; you type where it runs; the
    run is recorded (POST /runs, or POST /emergencies for an emergency run); the copy is hashed again; then the copy runs in
    this session, by its absolute path. The copy folder is removed afterwards. The script's output, errors and other streams
    come to you unchanged: this module never captures, reads, stores or sends them.

    Not signed off: in both warn and block mode the only way to run is a recorded emergency run (-Emergency and -Reason, or
    answer yes and type a reason). When scriptpreflight.com cannot be reached you are asked to try again or cancel; with a
    valid offline sign-off receipt for this exact content and your workspace you can also proceed, and the attestation is
    then kept on this machine and recorded later. A host that cannot ask questions (-NonInteractive) refuses instead.

    Only .ps1 files. $PSScriptRoot in the script points at the private copy folder, so a script that loads files next to it
    by a relative path needs absolute paths.

    The check and the record are a guardrail that helps people follow your policy. Enforcement needs code signing with WDAC or
    AppLocker, or the JEA endpoint.

    A refusal (for example block_mode, role_forbidden, copy_changed, cannot_ask) is written as an error whose ID is the code;
    nothing was run. A cancel writes no error.
    .PARAMETER Path
    The .ps1 file to run after the sign-off check.
    .PARAMETER Where
    Where the script runs, typed by you (1 to 120 characters). It is never read from this machine. Asked for when not given.
    .PARAMETER Emergency
    When the content is not signed off, record an emergency run (with -Reason) instead of being asked.
    .PARAMETER Reason
    The reason for an emergency run (1 to 500 characters). Asked for when needed and not given.
    .PARAMETER NoOutcomePrompt
    Do not ask how the run went. Record it later with Complete-PreflightRun.
    .PARAMETER PassThru
    Write a ScriptPreflight.RunResult after the run: State (ran, refused, cancelled, queued), Code, RunId, Via (signed_off,
    emergency, receipt) and ContentSha256.
    .EXAMPLE
    Invoke-WithPreflight -Path .\deploy.ps1 -Where 'Finance file server'
    .EXAMPLE
    Invoke-WithPreflight -Path .\fix.ps1 -Where 'Payroll SQL' -Emergency -Reason 'Outage INC-42' -Confirm:$false
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    [OutputType('ScriptPreflight.RunResult')]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Path,
        [string]$Where,
        [switch]$Emergency,
        [string]$Reason,
        [switch]$NoOutcomePrompt,
        [switch]$PassThru
    )
    $result = [pscustomobject]@{ PSTypeName = 'ScriptPreflight.RunResult'; State = 'refused'; Code = $null; RunId = $null; Via = $null; ContentSha256 = $null }
    $refusal = $null
    # Progress lines (recorded, queued, cancelled) are shown unless the caller set -InformationAction.
    $infoAction = if ($PSBoundParameters.ContainsKey('InformationAction')) { $InformationPreference } else { 'Continue' }
    $copy = $null
    $ran = $false
    try {
        try {
            # Local refusals first: nothing is copied, sent or recorded.
            $file = Resolve-SPScriptFile -Cmdlet $PSCmdlet -Path $Path
            if ([System.IO.Path]::GetExtension($file) -ne '.ps1') { throw (Get-SPErrorRecord -Code 'unsupported') }
            $whereText = if ($PSBoundParameters.ContainsKey('Where')) { Get-SPTypedText -Kind where -Text $Where } else { $null }
            $reasonText = if ($PSBoundParameters.ContainsKey('Reason')) { Get-SPTypedText -Kind reason -Text $Reason } else { $null }
            $session = Get-SPSession -NoRefresh
            if ($null -eq $session) { throw (Get-SPErrorRecord -Code 'not_signed_in') }
            if ($session.Kind -eq 'check_key') { throw (Get-SPErrorRecord -Code 'member_required') }
            $leaf = [System.IO.Path]::GetFileName($file)
            # The High-impact confirm needs a host that can ask; refuse with the usual code instead of a raw host error.
            if ($ConfirmPreference -ne 'None' -and -not $WhatIfPreference -and -not (& $script:SPCanAsk)) { throw (Get-SPErrorRecord -Code 'cannot_ask') }
            if (-not $PSCmdlet.ShouldProcess([string]::Format($script:SPCopy.RUN_WHATIF, (Format-SPVisibleText $leaf)), $script:SPCopy.RUN_CONFIRM, 'Run after sign-off check')) {
                $result.State = 'cancelled'
                return
            }

            # 1 and 2: private copy (copies left by a crash more than 24 hours ago are removed first), hashed.
            Clear-SPStaleRunCopy
            $copy = New-SPRunCopy -Path $file
            $hashes = Get-SPHashFromBytes -Bytes $copy.Bytes -FileName $script:SPRunCopyName
            $result.ContentSha256 = $hashes.ContentSha256
            $copySha = Get-SPSha256Hex -Bytes $copy.Bytes

            # 3: fresh online check of the copy's hash.
            $decision = Get-SPRunDecision -Hashes $hashes -Session $session -Emergency:$Emergency -Reason $reasonText
            $result.Via = $decision.Via
            if ($Emergency -and $decision.Via -eq 'signed_off') { Write-Information -MessageData $script:SPCopy.RUN_EMERGENCY_NOT_NEEDED -InformationAction $infoAction }

            # 4: typed where, never prefilled.
            if ($null -eq $whereText) { $whereText = Get-SPTypedText -Kind where -Text (Read-SPText -Prompt $script:SPCopy.RUN_WHERE_PROMPT) }

            # 5: record before running, one key for this run and its retries.
            $record = Save-SPRunRecord -Decision $decision -Hashes $hashes -Where $whereText -Key (Get-SPRunKey) -Session $session
            $result.RunId = $record.RunId

            # 6: the copy must still be byte for byte what was checked (SHA-256 of every byte, signature block included).
            $again = $null
            try { $again = [System.IO.File]::ReadAllBytes($copy.Path) } catch { Write-Verbose 'the copy could not be read again' }
            if ($null -eq $again -or (Get-SPSha256Hex -Bytes $again) -cne $copySha) {
                throw (Get-SPErrorRecord -Code 'copy_changed')
            }
            $result.State = if ($record.Queued) { 'queued' } else { 'ran' }
            $note = if ($record.Queued) { $script:SPCopy.RUN_QUEUED }
            elseif ($decision.Via -eq 'emergency') { [string]::Format($script:SPCopy.RUN_EMERGENCY_RECORDED, $record.RunId) }
            else { [string]::Format($script:SPCopy.RUN_RECORDED, $record.RunId) }
            Write-Information -MessageData $note -InformationAction $infoAction
            $ran = $true
        }
        catch {
            if (-not (Test-SPApiError $_)) { throw }
            $code = [string]$_.TargetObject.Code
            $result.Code = $code
            if ($code -eq 'cancelled') {
                $result.State = 'cancelled'
                Write-Information -MessageData $script:SPCopy.RUN_CANCELLED -InformationAction $infoAction
            }
            else {
                $result.State = 'refused'
                $refusal = $_
            }
        }
        # 7: hand the checked copy to this session, by its absolute path. Output and errors pass to the caller unchanged.
        if ($ran) {
            $handedOff = $false
            try {
                & $script:SPRunner $copy.Path $PSCmdlet.SessionState
                $handedOff = $true
            }
            finally {
                # A script that stops with an error skips the outcome question: say how to record it later.
                if (-not $handedOff -and $result.RunId) { Write-Warning ([string]::Format($script:SPCopy.RUN_OUTCOME_LATER, $result.RunId)) }
            }
        }
    }
    finally {
        # 8: the copy folder is always removed.
        if ($null -ne $copy) { Clear-SPRunCopy -Folder $copy.Folder }
    }
    # 9: how did it go (never reads the run's output).
    if ($ran -and $result.RunId -and -not $NoOutcomePrompt) { Request-SPRunOutcome -RunId $result.RunId -InfoAction $infoAction }
    if ($PassThru) { $result }
    if ($null -ne $refusal) { $PSCmdlet.WriteError($refusal) }
}
