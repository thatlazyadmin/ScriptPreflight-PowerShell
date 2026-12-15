function Register-PreflightEmergency {
    <#
    .SYNOPSIS
    Records an emergency run for the exact content of a file. Nothing runs.
    .DESCRIPTION
    Hashes the file on this machine (no copy is made and nothing runs) and records an emergency run for that content hash
    on scriptpreflight.com (POST /emergencies) with your typed reason and where. The emergency is reviewed afterwards. Only the
    hash, the reason and the where are sent, never the file. Your role must be one of the workspace's emergency roles,
    otherwise the answer is role_forbidden. The same declaration on the same day reuses one request key, so a retry never
    records twice.
    .PARAMETER Path
    The file whose exact content the emergency run is for.
    .PARAMETER Reason
    Why this is an emergency (1 to 500 characters). A longer reason is refused, never cut.
    .PARAMETER Where
    Where it runs, typed by you (1 to 120 characters). Asked for when not given; never read from this machine.
    .EXAMPLE
    Register-PreflightEmergency -Path .\fix.ps1 -Reason 'Outage INC-42' -Where 'Payroll SQL'
    #>
    [CmdletBinding()]
    [OutputType('ScriptPreflight.EmergencyRun')]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Path,
        [Parameter(Mandatory)][string]$Reason,
        [string]$Where
    )
    $file = Resolve-SPScriptFile -Cmdlet $PSCmdlet -Path $Path
    $reasonText = Get-SPTypedText -Kind reason -Text $Reason
    $whereText = if ($PSBoundParameters.ContainsKey('Where')) { Get-SPTypedText -Kind where -Text $Where } else { $null }
    $session = Get-SPSession -NoRefresh
    if ($null -eq $session) { throw (Get-SPErrorRecord -Code 'not_signed_in') }
    if ($session.Kind -eq 'check_key') { throw (Get-SPErrorRecord -Code 'member_required') }
    if ($null -eq $whereText) { $whereText = Get-SPTypedText -Kind where -Text (Read-SPText -Prompt $script:SPCopy.RUN_WHERE_PROMPT) }
    $hashes = Get-SPHashFromBytes -Bytes ([System.IO.File]::ReadAllBytes($file)) -FileName ([System.IO.Path]::GetFileName($file))
    $day = (Get-SPNow).ToUniversalTime().ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    $key = Get-SPIdempotencyKey -Prefix 'sp-ps-em-' -Items @([string]$session.WorkspaceId, $hashes.ContentSha256, $reasonText, $whereText, $day)
    $body = [ordered]@{ idempotencyKey = $key; sha256 = $hashes.ContentSha256; reason = $reasonText; where = $whereText; channel = 'powershell' }
    $r = Invoke-SPApi -Method POST -Path '/emergencies' -Body $body -TimeoutMs $script:SPCallTimeoutMs
    if ($null -eq $r -or [string]$r.runId -notmatch $script:SPGuidPattern) { throw (Get-SPErrorRecord -Code 'malformed_answer') }
    Invoke-SPQueueReplay
    [pscustomobject]@{
        PSTypeName = 'ScriptPreflight.EmergencyRun'
        RunId = ([string]$r.runId).ToLowerInvariant(); State = (Format-SPVisibleText ([string]$r.state)); RetroDueAt = (Format-SPVisibleText (Get-SPText $r.retroDueAt))
    }
}
