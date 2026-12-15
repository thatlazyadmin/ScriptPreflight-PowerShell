function Disconnect-ScriptPreflight {
    <#
    .SYNOPSIS
    Signs out of scriptpreflight.com on this machine.
    .DESCRIPTION
    Revokes this machine's own browser sign-in token, deletes the stored sign-in and forgets any check key. If the revoke
    fails the local sign-in is still deleted, and the result says so.
    .EXAMPLE
    Disconnect-ScriptPreflight
    #>
    [CmdletBinding()]
    [OutputType('ScriptPreflight.Disconnect')]
    param()
    $session = Get-SPSession
    $revoked = $false
    if ($null -ne $session -and $session.Kind -eq 'client_token') {
        try {
            [void](Invoke-SPApi -Method DELETE -Path '/auth/tokens' -TimeoutMs $script:SPCallTimeoutMs)
            $revoked = $true
        }
        catch {
            $t = $_.TargetObject
            if ($null -eq $t -or $t.PSObject.TypeNames -notcontains 'ScriptPreflight.ApiError') { throw }
            Write-Warning $script:SPCopy.REVOKE_FAILED
        }
    }
    Clear-SPSession
    [pscustomobject]@{ PSTypeName = 'ScriptPreflight.Disconnect'; WasConnected = ($null -ne $session); Revoked = $revoked; LocalDeleted = $true }
}
