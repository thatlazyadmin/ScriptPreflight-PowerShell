function Invoke-SignedOffScript {
    <#
    .SYNOPSIS
    Runs a .ps1 file on this JEA endpoint only after a sign-off check of its exact content. The only command the ScriptPreflight.SignedOff role exposes.
    .DESCRIPTION
    Run after sign-off check on a JEA endpoint your team configures (CLAUDE.md E-125 exception for client tools).
    ScriptPreflight's servers read scripts as text and never run them.

    Order, always: the path must be a .ps1 file under a folder allowed by Set-PreflightJeaConfig (separator boundary; no link
    anywhere on the path, no stream, device path, wildcard or ..). The file is copied to a private folder under
    $env:ProgramData\ScriptPreflight\JEA\run (SYSTEM and Administrators only, Mark of the Web kept) and the copy is hashed.
    scriptpreflight.com is asked, with this machine's check key, whether that exact content hash is signed off (2 second
    limit). The call is recorded in this endpoint's Application log (source ScriptPreflight, event 41250 run allowed or 41251
    refused with the code; content hash, sign-off ID, signer initials, connected user, typed where and time, never script text
    or output). The copy is hashed again, then it runs in a child process of this endpoint's own PowerShell, by absolute path,
    with -NoProfile -NonInteractive -File. Its output comes to your session only. The copy folder is removed afterwards.

    Fails closed: could not check (unreachable, timeout, 429, 5xx, the kill switch), a refused check key, a missing key or
    configuration, a malformed answer and every state but signed off refuse with their code and nothing runs. An open emergency
    runs only when your workspace allows emergency runs on JEA endpoints (off by default). An offline sign-off receipt counts
    only when receipts are honoured (Set-PreflightJeaConfig -HonourReceipts) and it belongs to this key's workspace.

    A script run here runs with the privileges of the endpoint's virtual account, which is a local administrator on this machine
    unless you configure otherwise. That is the point of the endpoint: sign off only what may run with those rights.

    A refusal is written as an error whose ID is the code; nothing was run.
    .PARAMETER Path
    The .ps1 file to run, under an allowed folder of this endpoint.
    .PARAMETER Where
    Where the script runs, typed by you (1 to 120 characters). It is recorded in the local record and never read from the machine.
    .EXAMPLE
    Invoke-SignedOffScript -Path 'C:\Scripts\rotate-logs.ps1' -Where 'Finance file server'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Path,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Where
    )
    # Progress lines are shown unless the caller set -InformationAction.
    $infoAction = if ($PSBoundParameters.ContainsKey('InformationAction')) { $InformationPreference } else { 'Continue' }
    $record = @{ ContentSha256 = $null; SignoffId = $null; SignerInitials = $null; Where = $null }
    $copy = $null
    $decision = $null
    $refusal = $null
    try {
        try {
            # 1: local refusals first; nothing is copied or sent.
            if (-not (& $script:SPIsWindowsHost)) { throw (Get-SPErrorRecord -Code 'windows_only') }
            $record.Where = Get-SPTypedText -Kind where -Text $Where
            $config = Read-SPJeaConfig
            $file = Resolve-SPJeaScriptPath -Cmdlet $PSCmdlet -Path $Path -AllowedRoot $config.AllowedRoots
            $key = Read-SPMachineCheckKey

            # 2: private copy under the machine run root (copies left by a crashed call are removed first), hashed.
            $root = Initialize-SPJeaRunRoot
            Clear-SPJeaStaleRunCopy -Root $root
            $copy = New-SPRunCopy -Path $file -Root $root -Machine -Lock
            $hashes = Get-SPHashFromBytes -Bytes $copy.Bytes -FileName $script:SPRunCopyName
            $record.ContentSha256 = $hashes.ContentSha256
            $copySha = Get-SPSha256Hex -Bytes $copy.Bytes

            # 3: fresh check with the machine check key; fails closed.
            $decision = Get-SPJeaDecision -Hashes $hashes -CheckKey $key -Config $config
            $record.SignoffId = $decision.SignoffId
            $record.SignerInitials = $decision.SignerInitials

            # 4: the local record, before anything runs.
            Write-SPLocalRecord -Kind allowed -ContentSha256 $record.ContentSha256 -SignoffId $record.SignoffId -SignerInitials $record.SignerInitials -Where $record.Where

            # 5: the copy must still be byte for byte what was checked.
            $again = $null
            try { $again = [System.IO.File]::ReadAllBytes($copy.Path) } catch { Write-Verbose 'the copy could not be read again' }
            if ($null -eq $again -or (Get-SPSha256Hex -Bytes $again) -cne $copySha) { throw (Get-SPErrorRecord -Code 'copy_changed') }
        }
        catch {
            # Any failure without a code is still a recorded, coded refusal (internal_error); its text is never recorded.
            $refusal = if (Test-SPApiError $_) { $_ } else { Get-SPErrorRecord -Code 'internal_error' -Message $script:SPCopy.JEA_INTERNAL_ERROR }
            try {
                Write-SPLocalRecord -Kind refused -Code ([string]$refusal.TargetObject.Code) -ContentSha256 $record.ContentSha256 -SignoffId $record.SignoffId -SignerInitials $record.SignerInitials -Where $record.Where
            }
            catch { Write-Verbose 'the refusal could not be recorded' }
        }
        # 6: the checked copy, in a child process of this endpoint's own PowerShell by absolute path; output to the operator only.
        if ($null -eq $refusal) {
            $note = switch ($decision.Via) { 'emergency' { $script:SPCopy.JEA_EMERGENCY_RUN } 'receipt' { $script:SPCopy.JEA_RECEIPT_RUN } default { $script:SPCopy.JEA_RUN_ALLOWED } }
            Write-Information -MessageData $note -InformationAction $infoAction
            & $script:SPJeaRunner (Get-SPJeaExecutable) $copy.Path
        }
    }
    finally {
        # 7: the copy folder is always removed.
        if ($null -ne $copy) {
            if ($null -ne $copy.Lock) { $copy.Lock.Dispose() }
            Clear-SPRunCopy -Folder $copy.Folder
        }
    }
    if ($null -ne $refusal) { $PSCmdlet.WriteError($refusal) }
}
