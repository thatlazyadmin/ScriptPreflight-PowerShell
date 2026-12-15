# ScriptPreflight Change Control module. Reads script files as bytes for hashing only; it never runs, imports or
# dot-sources a script it is given, with one exception (CLAUDE.md E-125): Invoke-WithPreflight hands the checked private copy
# of a .ps1 file to the caller's own session after a sign-off check, and the PSReadLine guardrail (Enable-PreflightReadLine) lets the user's
# own command line continue only after a sign-off check of the files it names, and on a JEA endpoint Invoke-SignedOffScript hands the
# checked private copy to a child process of the endpoint's own PowerShell after a sign-off check with the machine check key.
# Private helpers load first, then the public commands.
$script:SPManifest = Import-PowerShellDataFile -Path (Join-Path $PSScriptRoot 'ScriptPreflight.ChangeControl.psd1')

$script:SPSession = $null
$script:SPStoreRoot = $null
$script:SPStoreReady = $false
$script:SPClock = { [datetime]::UtcNow }
$script:SPSleep = { param([int]$Milliseconds) Start-Sleep -Milliseconds $Milliseconds }
$script:SPOpenUrl = { param([string]$Url) Start-Process -FilePath $Url | Out-Null }
$script:SPExtraHost = $null
$script:SPEntraAuthorize = { param([scriptblock]$BuildUrl, [int]$TimeoutSec, [string]$ExpectedState) Invoke-SPLoopbackAuthorize -BuildUrl $BuildUrl -TimeoutSec $TimeoutSec -ExpectedState $ExpectedState }
$script:SPReadSecret = { param([string]$Prompt) Read-Host -Prompt $Prompt -AsSecureString }

foreach ($name in 'Config', 'Copy', 'Hash', 'Store', 'Transport', 'Api', 'Auth', 'Receipt', 'RunCopy', 'Runner', 'Attest', 'Queue', 'LineParser', 'ReadLineHandler', 'JeaConfig', 'MachineKey', 'LocalRecord') {
    . (Join-Path $PSScriptRoot "Private/$name.ps1")
}
foreach ($name in 'Get-PreflightHash', 'Test-Preflighted', 'Invoke-Preflight', 'Request-PreflightSignOff',
    'Complete-PreflightRun', 'Connect-ScriptPreflight', 'Disconnect-ScriptPreflight', 'Invoke-WithPreflight', 'Register-PreflightEmergency',
    'Set-PreflightSession', 'Enable-PreflightReadLine', 'Disable-PreflightReadLine', 'Invoke-SignedOffScript', 'Set-PreflightJeaConfig') {
    . (Join-Path $PSScriptRoot "Public/$name.ps1")
}

Export-ModuleMember -Function $script:SPManifest.FunctionsToExport
