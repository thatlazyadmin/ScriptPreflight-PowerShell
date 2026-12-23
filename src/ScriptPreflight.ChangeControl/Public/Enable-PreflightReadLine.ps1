function Enable-PreflightReadLine {
    <#
    .SYNOPSIS
    Binds Enter in this PSReadLine session to a sign-off check of the script files a command line names.
    .DESCRIPTION
    This is a guardrail, not a boundary: it is a guardrail on typed lines, not a security boundary (the JEA endpoint is the
    boundary). It checks only command lines typed or pasted at this PSReadLine prompt and sent with Enter, and there are
    plain ways around it: starting PowerShell with -NoProfile (or without the line that turns it on),
    Remove-PSReadLineKeyHandler or another Set-PSReadLineKeyHandler on Enter, another host or shell (cmd, bash, the ISE, a
    remote session), scheduled tasks and services, pasting into a different shell, and an editor's run button. It cannot see
    code built at run time or downloaded content (Invoke-Expression, -Command strings, ScriptBlock::Create; these are held
    and asked about, not checked), code inside modules, scripts started by a checked script, child processes, profile code,
    or non-interactive sessions, and a file can change between the check and the moment PowerShell reads it.

    The editor and shell checks are guardrails that help people follow your policy. Enforcement needs code signing with
    WDAC or AppLocker, or the JEA endpoint, which your team configures. ScriptPreflight's servers read scripts as text and
    never run them; it produces change evidence for your process.

    When you press Enter, the line is parsed (never run) and every command in it is classified (default-deny). A command
    goes through without a question only when it is on the allowlist (built-in Microsoft commands that do not take code or
    a script to run, matched by module and name) or when it is a script path whose file is found: a path to a script file
    (with or without its extension), the call and dot-source operators, pwsh or powershell -File (after any other
    switches), bash, sh, python, py and node with a script, Import-Module with a module file, Start-Job and Invoke-Command
    -FilePath, Start-Process and Invoke-Item on a script, and aliases and session functions that lead to one. Everything
    else is held and asked about: an unknown command or program, cmd, Invoke-Expression, -Command and -EncodedCommand,
    bash -c, python -c and -m, script text piped into a host or interpreter, the stop-parsing token, a method call that is
    not on the pure-method list, any static method call, an alias, function or class defined on the line, and a variable or
    expression as the target. Each script file is hashed on this machine and only the hash is sent to scriptpreflight.com for
    a sign-off check (free, 2 seconds each). When every file is signed off for that exact content (or has an open emergency,
    or a valid offline sign-off receipt for your workspace while the check cannot be made), Enter goes through as before.

    Not signed off: the line is held with "Not signed off" and the Register-PreflightEmergency and Request-PreflightSignOff
    commands to use. Could not check (no connection, a command the guardrail cannot classify, parse errors, or an error in
    the guardrail): the line is held. In audit mode (the default) you can press Enter again within 30 seconds to run it
    without a check, and the gap is recorded on this machine first: the Application log (source ScriptPreflight, event
    41252) on Windows, or check-gaps.log in your ScriptPreflight folder when the event log cannot be written and on other
    systems. The entry holds only the line hash, the content hashes of the script files it names, the time and a reason code, never the line, and nothing about it is sent to
    scriptpreflight.com. If the entry cannot be written, the line is not run. In block mode there is no continue: the line is
    held until the check can be completed. Lines made only of allowlisted commands go through with no call.

    Works only in a production session (Set-PreflightSession -Production) and with PSReadLine 2.0 or later. The earlier
    Enter binding is kept and Disable-PreflightReadLine restores it.
    .PARAMETER InlineChecks
    Off by default. Long or multi-line commands (inline commands) are uploaded to scriptpreflight.com for a preflight: each
    checked inline command uses one preflight, and the same text is checked once per session. Critical or High findings hold
    the line with a Request-PreflightSignOff hint. You are asked to confirm unless you pass -Force.
    .PARAMETER InlineThreshold
    The length, 1 to 5000 characters, from which a one-line command counts as inline. Default 300.
    .PARAMETER Force
    With -InlineChecks: turn inline checks on without the question (the text is still shown).
    .PARAMETER Mode
    Audit or Block. Without -Mode the current mode is kept (audit the first time). Applies only when the check could not be
    completed. Audit: you can continue with a second Enter and the gap is recorded on this machine. Block: there is no continue. Not signed off holds the line in both modes.
    .EXAMPLE
    Set-PreflightSession -Production; Enable-PreflightReadLine
    .EXAMPLE
    Set-PreflightSession -Production; Enable-PreflightReadLine -Mode Block
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param(
        [ValidateSet('Audit', 'Block')][string]$Mode,
        [switch]$InlineChecks,
        [ValidateRange(1, 5000)][int]$InlineThreshold = 300,
        [switch]$Force
    )
    if (-not $script:SPProductionSession) { throw (Get-SPErrorRecord -Code 'not_production') }
    $version = $null
    try { $version = & $script:SPReadLine.GetVersion } catch { $version = $null }
    if ($null -eq $version -or ([version]$version) -lt [version]'2.0') { throw (Get-SPErrorRecord -Code 'psreadline_missing') }
    if (-not $PSBoundParameters.ContainsKey('InformationAction')) { $InformationPreference = 'Continue' }
    if (-not $PSCmdlet.ShouldProcess('Enter key in this PSReadLine session', 'Bind the ScriptPreflight sign-off guardrail')) { return }

    if ($InlineChecks) {
        if ($Force) { Write-Warning $script:SPCopy.READLINE_INLINE_ON }
        else {
            $choice = Read-SPChoice -Message $script:SPCopy.READLINE_INLINE_CONFIRM -Options (Get-SPChoiceOption -Key 'inline_on', 'cancel')
            if ($choice -ne 'inline_on') { Write-Information $script:SPCopy.READLINE_NOT_CHANGED; return }
        }
    }

    if (-not $script:SPReadLineState.Enabled) {
        $previous = $null
        try { $previous = & $script:SPReadLine.GetEnterFunction } catch { $previous = $null }
        & $script:SPReadLine.SetEnterHandler { Invoke-SPReadLineKey }
        $script:SPReadLineState.Previous = if ($null -ne $previous) { [string]$previous } else { $null }
    }
    $script:SPReadLineState.Enabled = $true
    $script:SPReadLineState.InlineChecks = [bool]$InlineChecks
    $script:SPReadLineState.InlineThreshold = $InlineThreshold
    if ($PSBoundParameters.ContainsKey('Mode')) { $script:SPReadLineState.Mode = $Mode.ToLowerInvariant() }
    elseif ([string]$script:SPReadLineState.Mode -cnotin 'audit', 'block') { $script:SPReadLineState.Mode = 'audit' }
    $script:SPReadLinePending = $null
    Write-Information $script:SPCopy.READLINE_ENABLED
}
