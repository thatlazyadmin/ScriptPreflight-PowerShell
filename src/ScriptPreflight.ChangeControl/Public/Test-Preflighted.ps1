function Test-Preflighted {
    <#
    .SYNOPSIS
    Asks scriptpreflight.com whether the exact content of a file is signed off.
    .DESCRIPTION
    Hashes the file on this machine and sends only the content hash and the text hash. It never sends a path, a name or
    any script text, and it never uses a preflight. With -Quiet it returns an exit code for scripts and CI:
    0 signed off (including a verified offline receipt), 1 not signed off, 2 could not check.
    .PARAMETER Path
    The file to check.
    .PARAMETER Quiet
    Return 0, 1 or 2 instead of an object.
    .PARAMETER NoReceipt
    Do not use or store offline sign-off receipts.
    .EXAMPLE
    exit (Test-Preflighted -Path .\deploy.ps1 -Quiet)
    #>
    [CmdletBinding()]
    [OutputType('ScriptPreflight.SignoffStatus', [int])]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Path,
        [switch]$Quiet,
        [switch]$NoReceipt
    )
    $file = Resolve-SPScriptFile -Cmdlet $PSCmdlet -Path $Path
    $leaf = [System.IO.Path]::GetFileName($file)
    $hashes = Get-SPHashFromBytes -Bytes ([System.IO.File]::ReadAllBytes($file)) -FileName $leaf
    # The whole check stays inside its 2 s bound: an expired Microsoft access token is refreshed at most once, with that budget, and the
    # sign-off check gets what is left. A refresh that cannot finish (network, timeout) means the check could not be made: reason
    # timeout or network, so an offline receipt may apply. An identity refusal signs the user out (session cleared) and the check
    # then answers unauthenticated, which deletes the receipts.
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $budget = [int]$script:SPCheckTimeoutMs
    $session = Get-SPSession -NoRefresh
    $answer = $null
    if ($null -ne $session -and $session.Kind -eq 'entra' -and (Test-SPEntraStale -Session $session)) {
        $fresh = Invoke-SPEntraRefresh -Session $session -TimeoutMs $budget
        if ($null -ne $fresh) { $session = $fresh }
        elseif ($script:SPRefreshFault -eq 'network') {
            $answer = [pscustomobject]@{ state = 'unreachable'; reason = $(if ($clock.ElapsedMilliseconds -ge $budget) { 'timeout' } else { 'network' }); code = 'network'; retryAfter = $null }
        }
        else { $session = $null }
    }
    if ($null -eq $answer) {
        $left = $budget - [int]$clock.ElapsedMilliseconds
        if ($left -lt 100) { $answer = [pscustomobject]@{ state = 'unreachable'; reason = 'timeout'; code = 'timeout'; retryAfter = $null } }
        else { $answer = Invoke-SPCheck -Sha256 $hashes.ContentSha256 -TextSha256 $hashes.TextSha256 -TimeoutMs $left }
    }
    $remembered = Get-SPRemembered -FullPath $file

    $state = [string]$answer.state
    $source = 'online'
    $signoffId = $null; $signer = $null; $initials = $null; $signedOffAt = $null
    $reportRef = $null; $riskBand = $null; $scriptOrigin = $null; $mode = $null

    if ($state -eq 'unreachable') {
        $source = 'none'
        if ($answer.code -eq 'link_required') { Write-Warning $script:SPCopy.LINK_REQUIRED }
        # A receipt stands in only when the check could not be made (timeout, network error, 429). A refusal (401, 403) or the
        # kill switch (503 not_available) means the server said no: no receipt is used and the cached ones are deleted.
        $refused = ($answer.reason -eq 'unauthenticated' -or $answer.code -eq 'not_available')
        if ($refused) { Clear-SPReceiptStore }
        $receiptAllowed = ($answer.reason -in 'timeout', 'network', 'rate_limited')
        if ($receiptAllowed -and -not $NoReceipt -and $null -ne $session -and $session.WorkspaceId) {
            $jws = Get-SPStoredReceipt -Sha256 $hashes.ContentSha256
            $keys = if ($jws) { Get-SPKeySet } else { $null }
            $payload = if ($jws -and $keys) { Test-SPReceipt -Jws $jws -Jwks $keys -Now (Get-SPNow) -WorkspaceId $session.WorkspaceId } else { $null }
            if ($null -ne $payload -and $payload.sha -ceq $hashes.ContentSha256) {
                $state = 'signed_off'; $source = 'receipt'; $signoffId = [string]$payload.sid
                if ($null -ne $remembered -and $remembered.contentSha256 -ceq $hashes.ContentSha256) {
                    $signer = (Get-SPOptText $remembered.signer); $signedOffAt = Get-SPText $remembered.signedOffAt
                }
            }
        }
    }
    else {
        $mode = (Get-SPOptText $answer.mode)
        if ($state -eq 'signed_off') {
            $signoffId = (Get-SPOptText $answer.signoffId); $signer = (Get-SPOptText $answer.signer); $initials = (Get-SPOptText $answer.signerInitials)
            $signedOffAt = Get-SPText $answer.signedOffAt
            $reportRef = (Get-SPOptText $answer.reportRef); $riskBand = (Get-SPOptText $answer.riskBand); $scriptOrigin = (Get-SPOptText $answer.scriptOrigin)
            Save-SPRemembered -FullPath $file -ContentSha256 $hashes.ContentSha256 -TextSha256 $hashes.TextSha256 -Signer $signer -SignedOffAt $signedOffAt
            if (-not $NoReceipt -and $answer.receipt -and $session -and $session.WorkspaceId) {
                $keys = Get-SPKeySet
                $payload = if ($keys) { Test-SPReceipt -Jws ([string]$answer.receipt) -Jwks $keys -Now (Get-SPNow) -WorkspaceId $session.WorkspaceId } else { $null }
                if ($null -ne $payload -and $payload.sha -ceq $hashes.ContentSha256) {
                    Save-SPStoredReceipt -Sha256 $hashes.ContentSha256 -Jws ([string]$answer.receipt) -Exp ([long]$payload.exp)
                }
            }
        }
        else {
            # The online answer is the truth: a receipt for a hash that is no longer signed off is dropped.
            Clear-SPStoredReceipt -Sha256 $hashes.ContentSha256
        }
    }

    $signedOff = ($state -eq 'signed_off')
    if ($Quiet) {
        if ($signedOff) { return 0 }
        if ($state -eq 'unreachable') { return 2 }
        return 1
    }

    $changed = $false; $lineOnly = $false
    if (-not $signedOff -and $null -ne $remembered -and $remembered.contentSha256 -cne $hashes.ContentSha256) {
        $changed = $true
        $lineOnly = ($null -ne $hashes.TextSha256 -and $remembered.textSha256 -ceq $hashes.TextSha256)
    }
    if ($signedOff) { Write-Information (Get-SPSignedOffLine -Name $(if ($signer) { $signer } else { $initials }) -Date $signedOffAt) }
    elseif ($changed) { Write-Information $(if ($lineOnly) { $script:SPCopy.CHANGED_LINE_ENDINGS_ONLY } else { $script:SPCopy.CHANGED_SINCE_SIGNOFF }) }
    elseif ($state -eq 'unreachable') { Write-Information $script:SPCopy.UNREACHABLE }
    else { Write-Information $script:SPCopy.NOT_SIGNED_OFF }

    [pscustomobject]@{
        PSTypeName = 'ScriptPreflight.SignoffStatus'
        Path = $file; ContentSha256 = $hashes.ContentSha256; TextSha256 = $hashes.TextSha256
        SignedOff = $signedOff; State = $state; SignoffId = (Format-SPVisibleText $signoffId)
        Signer = (Format-SPVisibleText $signer); SignerInitials = (Format-SPVisibleText $initials); SignedOffAt = (Format-SPVisibleText $signedOffAt)
        ReportRef = (Format-SPVisibleText $reportRef); RiskBand = (Format-SPVisibleText $riskBand); ScriptOrigin = (Format-SPVisibleText $scriptOrigin)
        Mode = $mode; Source = $source; ChangedSinceSignoff = $changed; LineEndingsOnly = $lineOnly
    }
}
