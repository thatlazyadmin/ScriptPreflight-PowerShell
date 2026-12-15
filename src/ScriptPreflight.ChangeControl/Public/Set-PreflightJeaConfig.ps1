function Set-PreflightJeaConfig {
    <#
    .SYNOPSIS
    Saves this machine's JEA endpoint settings: the allowed folders, the check key and whether offline receipts count.
    .DESCRIPTION
    For the ScriptPreflight.SignedOff JEA endpoint (see docs/JEA.md). Windows only, from an elevated PowerShell.
    ScriptPreflight's servers read scripts as text and never run them.

    Writes $env:ProgramData\ScriptPreflight\ChangeControl\jea.json ({ allowedRoots, honourReceipts }) and the check key as
    checkkey.bin (DPAPI, machine scope, with 16 random entropy bytes in checkkey.entropy beside it). The folder is for SYSTEM and
    Administrators only, with inheritance off. The key is never printed or written in plain text. A new key forgets the workspace
    and the offline receipts learned with the earlier one. Registers the event source ScriptPreflight in the Application log for
    the endpoint's local record, before anything else is written. It does not register the endpoint, change WinRM or change the execution policy.
    .PARAMETER AllowedRoot
    Folders whose .ps1 files the endpoint may run after a sign-off check: absolute local paths (C:\Scripts) or UNC shares
    (\\server\share\scripts), with no wildcards, no .., no streams and no device paths. A folder covers its subfolders only on a
    separator boundary (C:\Scripts does not cover C:\ScriptsOld).
    .PARAMETER CheckKey
    A check key (sck_ followed by 40 letters and digits) from an allowlisted workspace, as a SecureString.
    .PARAMETER HonourReceipts
    Let a verified offline sign-off receipt for this exact content and this key's workspace stand in when scriptpreflight.com
    cannot be reached (timeout, network, 429). Off by default.
    .EXAMPLE
    Set-PreflightJeaConfig -AllowedRoot 'C:\Scripts' -CheckKey (Read-Host -AsSecureString -Prompt 'Check key')
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string[]]$AllowedRoot,
        [Parameter(Mandatory)][System.Security.SecureString]$CheckKey,
        [switch]$HonourReceipts
    )
    $infoAction = if ($PSBoundParameters.ContainsKey('InformationAction')) { $InformationPreference } else { 'Continue' }
    if (-not (& $script:SPIsWindowsHost)) { throw (Get-SPErrorRecord -Code 'windows_only') }
    if (-not (& $script:SPIsAdmin)) { throw (Get-SPErrorRecord -Code 'elevation_required') }
    $roots = [System.Collections.Generic.List[string]]::new()
    foreach ($r in $AllowedRoot) {
        $n = ConvertTo-SPJeaRoot -Root $r
        if (-not ($roots | Where-Object { $_ -eq $n })) { $roots.Add($n) }
    }
    if ($roots.Count -eq 0) { throw (Get-SPErrorRecord -Code 'invalid_root') }
    if ((ConvertFrom-SPSecureString -Secure $CheckKey) -cnotmatch $script:SPCheckKeyPattern) { throw (Get-SPErrorRecord -Code 'invalid_check_key') }
    if (-not $PSCmdlet.ShouldProcess('this machine', 'Save the ScriptPreflight JEA settings and check key')) { return }

    # The event source first: if it cannot be registered nothing is written, so no endpoint holds a key it cannot record runs for.
    & $script:SPEventSourceRegistrar
    $folder = Initialize-SPMachineFolder -Part 'ChangeControl'
    Save-SPMachineCheckKey -Folder $folder -CheckKey $CheckKey
    Write-SPMachineJson -Folder $folder -Name 'jea.json' -Object ([ordered]@{ allowedRoots = @($roots); honourReceipts = [bool]$HonourReceipts })
    Clear-SPJeaState
    Write-Information -MessageData $script:SPCopy.JEA_CONFIG_SAVED -InformationAction $infoAction
}
