function Get-PreflightHash {
    <#
    .SYNOPSIS
    Hashes a script file on this machine. Nothing is sent anywhere.
    .DESCRIPTION
    Returns the content hash that a sign-off binds to, the text hash that ignores line endings and encoding, and for
    PowerShell files the script block hash. For an unsigned file the content hash equals Get-FileHash -Algorithm SHA256.
    A trailing Authenticode block is left out of the PowerShell hashes. The file is read as bytes only.
    .PARAMETER Path
    A file on a file system drive. Wildcards are allowed if they match exactly one file.
    .PARAMETER LiteralPath
    A file on a file system drive; no wildcards.
    .EXAMPLE
    Get-PreflightHash -Path .\deploy.ps1
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType('ScriptPreflight.Hash')]
    param(
        [Parameter(ParameterSetName = 'Path', Mandatory, Position = 0, ValueFromPipelineByPropertyName)]
        [string]$Path,
        [Parameter(ParameterSetName = 'Literal', Mandatory, ValueFromPipelineByPropertyName)]
        [Alias('PSPath')]
        [string]$LiteralPath
    )
    process {
        $file = if ($PSCmdlet.ParameterSetName -eq 'Literal') {
            Resolve-SPScriptFile -Cmdlet $PSCmdlet -LiteralPath $LiteralPath
        }
        else { Resolve-SPScriptFile -Cmdlet $PSCmdlet -Path $Path }
        $bytes = [System.IO.File]::ReadAllBytes($file)
        $h = Get-SPHashFromBytes -Bytes $bytes -FileName ([System.IO.Path]::GetFileName($file))
        [pscustomobject]@{
            PSTypeName = 'ScriptPreflight.Hash'; Path = $file
            ContentSha256 = $h.ContentSha256; TextSha256 = $h.TextSha256; ScriptBlockSha256 = $h.ScriptBlockSha256
        }
    }
}
