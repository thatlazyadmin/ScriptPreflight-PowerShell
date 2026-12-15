function Invoke-Preflight {
    <#
    .SYNOPSIS
    Run Preflight: uploads one file to scriptpreflight.com for one preflight and returns the findings.
    .DESCRIPTION
    This is the one command in the module that uploads a script, and only when you run it. It uses one preflight; the same
    file with the same options reuses the same request key, so a retry or a second run does not use another preflight.
    ScriptPreflight's servers read scripts as text and never run them. Only the file name (not the folder) is sent.
    .PARAMETER Path
    The file to upload (at most 204,800 bytes).
    .PARAMETER ScriptOrigin
    Where the script came from. Default unknown.
    .PARAMETER OriginTool
    The AI tool, only with -ScriptOrigin ai_generated.
    .PARAMETER OriginNote
    A short note about the origin, 1 to 40 characters.
    .PARAMETER TicketSystem
    The ticket system, with -TicketId.
    .PARAMETER TicketId
    A ticket ID, 1 to 64 characters, with -TicketSystem.
    .PARAMETER Language
    The script language, when the file name does not show it.
    .PARAMETER TimeoutSec
    How long to wait for the report, 10 to 600 seconds. Default 120.
    .EXAMPLE
    Invoke-Preflight -Path .\deploy.ps1 -ScriptOrigin ai_generated -OriginTool claude
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    [OutputType('ScriptPreflight.CheckResult')]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Path,
        [ValidateSet('in_house', 'third_party', 'ai_generated', 'unknown')][string]$ScriptOrigin = 'unknown',
        [ValidateSet('claude', 'claude_code', 'chatgpt', 'copilot', 'cursor', 'gemini', 'other')][string]$OriginTool,
        [ValidateLength(1, 40)][string]$OriginNote,
        [ValidateSet('servicenow', 'jira', 'connectwise', 'other')][string]$TicketSystem,
        [ValidateLength(1, 64)][string]$TicketId,
        [ValidateSet('powershell', 'bash', 'sh', 'tsql', 'json', 'cmd', 'yaml', 'js', 'python', 'bicep', 'postgres', 'sql')][string]$Language,
        [ValidateRange(10, 600)][int]$TimeoutSec = 120
    )
    # Local refusals first: nothing is read for upload and nothing is sent.
    if ($PSBoundParameters.ContainsKey('OriginTool') -and $ScriptOrigin -ne 'ai_generated') { throw (Get-SPErrorRecord -Code 'invalid_input' -Message 'OriginTool needs -ScriptOrigin ai_generated. Nothing was sent.') }
    if ($PSBoundParameters.ContainsKey('TicketSystem') -ne $PSBoundParameters.ContainsKey('TicketId')) { throw (Get-SPErrorRecord -Code 'invalid_input' -Message 'TicketSystem and TicketId go together. Nothing was sent.') }
    $file = Resolve-SPScriptFile -Cmdlet $PSCmdlet -Path $Path
    $leaf = [System.IO.Path]::GetFileName($file)
    if ($leaf.Length -gt 255) { throw (Get-SPErrorRecord -Code 'invalid_input') }
    if (([System.IO.FileInfo]::new($file)).Length -gt $script:SPMaxUploadBytes) { throw (Get-SPErrorRecord -Code 'source_too_large') }
    $bytes = [System.IO.File]::ReadAllBytes($file)
    if ($bytes.Length -gt $script:SPMaxUploadBytes) { throw (Get-SPErrorRecord -Code 'source_too_large') }
    if ($bytes.Length -eq 0) { throw (Get-SPErrorRecord -Code 'invalid_input' -Message 'The file is empty. Nothing was sent.') }
    if ($null -eq (Get-SPSession)) { throw (Get-SPErrorRecord -Code 'not_signed_in') }

    $tool = if ($PSBoundParameters.ContainsKey('OriginTool')) { $OriginTool } else { $null }
    $note = if ($PSBoundParameters.ContainsKey('OriginNote')) { $OriginNote } else { $null }
    $lang = if ($PSBoundParameters.ContainsKey('Language')) { $Language } else { $null }
    $tSystem = if ($PSBoundParameters.ContainsKey('TicketSystem')) { $TicketSystem } else { $null }
    $tId = if ($PSBoundParameters.ContainsKey('TicketId')) { $TicketId } else { $null }

    if (-not $PSCmdlet.ShouldProcess("Upload '$leaf' to scriptpreflight.com for one preflight", $script:SPCopy.UPLOAD_CONFIRM, 'Run Preflight')) { return }

    Invoke-SPByteCheck -Bytes $bytes -FileName $leaf -Origin $ScriptOrigin -OriginTool $tool -OriginNote $note -TicketSystem $tSystem -TicketId $tId -Language $lang -TimeoutSec $TimeoutSec
}
