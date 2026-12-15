function Set-PreflightSession {
    <#
    .SYNOPSIS
    Marks the current PowerShell session as a production session, or clears the mark.
    .DESCRIPTION
    The mark lives in this module for the current session only. Nothing is written to disk and the prompt is not changed.
    Enable-PreflightReadLine works only in a production session. -Off clears the mark and, when the PSReadLine guardrail is
    on, turns it off and binds Enter as it was before.
    .PARAMETER Production
    Mark this session as production.
    .PARAMETER Off
    Clear the mark (and turn the PSReadLine guardrail off).
    .EXAMPLE
    Set-PreflightSession -Production
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Low', DefaultParameterSetName = 'Production')]
    param(
        [Parameter(ParameterSetName = 'Production')][switch]$Production,
        [Parameter(ParameterSetName = 'Off')][switch]$Off
    )
    if (-not $Production -and -not $Off) { throw (Get-SPErrorRecord -Code 'invalid_input' -Message 'Use -Production or -Off. Nothing was changed.') }
    if (-not $PSBoundParameters.ContainsKey('InformationAction')) { $InformationPreference = 'Continue' }
    if ($Production) {
        if (-not $PSCmdlet.ShouldProcess('this PowerShell session', 'Mark as production')) { return }
        $script:SPProductionSession = $true
        Write-Information $script:SPCopy.READLINE_SESSION_PRODUCTION
        return
    }
    if (-not $PSCmdlet.ShouldProcess('this PowerShell session', 'Clear the production mark')) { return }
    if ($script:SPReadLineState.Enabled) { Disable-PreflightReadLine -Confirm:$false }
    $script:SPProductionSession = $false
    Write-Information $script:SPCopy.READLINE_SESSION_OFF
}
