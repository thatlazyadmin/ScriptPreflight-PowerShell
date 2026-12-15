function Disable-PreflightReadLine {
    <#
    .SYNOPSIS
    Turns the PSReadLine sign-off guardrail off and binds Enter as it was before.
    .DESCRIPTION
    Restores the Enter binding that was in place when Enable-PreflightReadLine ran. A custom Enter handler cannot be rebuilt;
    then Enter is bound to AcceptLine and a warning says so. Does nothing when the guardrail is off.
    .EXAMPLE
    Disable-PreflightReadLine
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param()
    if (-not $script:SPReadLineState.Enabled) { Write-Verbose 'The guardrail is not on.'; return }
    if (-not $PSBoundParameters.ContainsKey('InformationAction')) { $InformationPreference = 'Continue' }
    if (-not $PSCmdlet.ShouldProcess('Enter key in this PSReadLine session', 'Restore the earlier binding')) { return }
    $previous = [string]$script:SPReadLineState.Previous
    $restored = $false
    if ($previous -match '^[A-Za-z]+$') {
        try { & $script:SPReadLine.SetEnterFunction $previous; $restored = $true }
        catch { $restored = $false }
    }
    if (-not $restored) {
        & $script:SPReadLine.SetEnterFunction 'AcceptLine'
        if ($previous) { Write-Warning $script:SPCopy.READLINE_PREVIOUS_NOT_RESTORED }
    }
    $script:SPReadLineState.Enabled = $false
    $script:SPReadLineState.Previous = $null
    $script:SPReadLineState.InlineChecks = $false
    $script:SPReadLinePending = $null
    Write-Information $script:SPCopy.READLINE_DISABLED
}
