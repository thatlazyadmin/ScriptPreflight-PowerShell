function Connect-ScriptPreflight {
    <#
    .SYNOPSIS
    Signs in to scriptpreflight.com.
    .DESCRIPTION
    The default sign-in opens your browser at scriptpreflight.com, where you choose a workspace and get a one-time code.
    Paste the code at the prompt. On Windows the sign-in is kept for later sessions, protected for your user account only.
    -CheckKey uses a check key for this session only; it is never written to disk. -Entra signs in with Microsoft in your browser
    (loopback redirect) and -DeviceCode with a device code; only these two connect to Microsoft, for sign-in only. The
    client ID, authority and scopes come from the module configuration; an empty client ID stops them with entra_not_configured.
    .PARAMETER Entra
    Microsoft sign-in in your browser. The session refreshes itself; on Windows the refresh token is kept for your user only.
    .PARAMETER DeviceCode
    Microsoft sign-in with a code you enter on another device.
    .PARAMETER CheckKey
    A check key (sck_ followed by 40 characters) as a SecureString, for this session only.
    .PARAMETER NoPersist
    Keep the sign-in in memory for this session only.
    .EXAMPLE
    Connect-ScriptPreflight
    #>
    [CmdletBinding(DefaultParameterSetName = 'Browser')]
    [OutputType('ScriptPreflight.Session')]
    param(
        [Parameter(ParameterSetName = 'Entra')][switch]$Entra,
        [Parameter(ParameterSetName = 'DeviceCode')][switch]$DeviceCode,
        [Parameter(ParameterSetName = 'CheckKey', Mandatory)][System.Security.SecureString]$CheckKey,
        [Parameter(ParameterSetName = 'Browser')][Parameter(ParameterSetName = 'Entra')][Parameter(ParameterSetName = 'DeviceCode')][switch]$NoPersist
    )
    if ($Entra) { return (Invoke-SPEntraSignIn -Mode Browser -NoPersist:$NoPersist) }
    if ($DeviceCode) { return (Invoke-SPEntraSignIn -Mode Device -NoPersist:$NoPersist) }
    switch ($PSCmdlet.ParameterSetName) {
        'CheckKey' { Register-SPCheckKeySession -CheckKey $CheckKey }
        default { Invoke-SPBrowserSignIn -NoPersist:$NoPersist }
    }
}
