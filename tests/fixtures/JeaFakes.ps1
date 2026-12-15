# Fakes for the JEA template (P2-4): an injected ProgramData root under TestDrive:, a recording event writer (never the real
# Application log), a recording JEA runner (never a child process), a fake elevation answer and the folder rule list.
# The test host is not elevated, so the machine folders get SYSTEM, Administrators and the test user; the shipped default
# (SYSTEM and Administrators only) is asserted separately.

$script:JeaInitials = 'AL'
$script:JeaUser = 'CONTOSO\operator1'
$script:SystemSid = 'S-1-5-18'
$script:AdminsSid = 'S-1-5-32-544'

function Get-TestMachineSid {
    @($script:SystemSid, $script:AdminsSid, [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
}

function New-TestEventLog {
    $entries = [System.Collections.Generic.List[object]]::new()
    $registered = [System.Collections.Generic.List[object]]::new()
    $writer = {
        param([int]$EventId, [string]$EntryType, [string]$Message)
        $fields = [ordered]@{}
        foreach ($line in $Message.Replace("`r`n", "`n").Split("`n")) {
            $i = $line.IndexOf('=')
            if ($i -gt 0) { $fields[$line.Substring(0, $i)] = $line.Substring($i + 1) }
        }
        $entries.Add([pscustomobject]@{ EventId = $EventId; EntryType = $EntryType; Message = $Message; Fields = $fields })
    }.GetNewClosure()
    $registrar = { $registered.Add('ScriptPreflight') }.GetNewClosure()
    [pscustomobject]@{ Writer = $writer; Registrar = $registrar; Entries = $entries; Registered = $registered }
}

# Records (Executable, LiteralPath) and the copy's SHA-256; runs nothing.
function New-TestJeaRunner {
    param([scriptblock]$OnRun, [object[]]$Output = @())
    $calls = [System.Collections.Generic.List[object]]::new()
    $runner = {
        param([string]$Executable, [string]$LiteralPath)
        $bytes = [System.IO.File]::ReadAllBytes($LiteralPath)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $hex = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
        $calls.Add([pscustomobject]@{ Executable = $Executable; Path = $LiteralPath; Sha = $hex; ExtraArgs = $args.Count })
        if ($OnRun) { & $OnRun $LiteralPath }
        foreach ($o in $Output) { $o }
    }.GetNewClosure()
    [pscustomobject]@{ Runner = $runner; Calls = $calls }
}

function Initialize-JeaTestState {
    param($Fake, [Parameter(Mandatory)][string]$ProgramData, [bool]$IsAdmin = $true, $Events, $Runner, $TestClock, [string]$StoreRoot)
    $isAdminValue = $IsAdmin
    $p = @{
        Fake = $Fake; Pd = $ProgramData; Admin = { $isAdminValue }.GetNewClosure(); Events = $Events; Runner = $Runner; Clock = $TestClock
        Sids = (Get-TestMachineSid); User = $script:JeaUser; Store = $StoreRoot
    }
    Invoke-InSPModule -Parameters $p -ScriptBlock {
        param($p)
        $script:SPProgramData = $p.Pd
        $script:SPMachineSids = $p.Sids
        $script:SPIsAdmin = $p.Admin
        $user = $p.User
        $script:SPConnectedUser = { $user }.GetNewClosure()
        if ($p.Store) { $script:SPStoreRoot = $p.Store; $script:SPStoreReady = $false }
        $script:SPSession = $null
        if ($p.Fake) { $script:SPTransport = $p.Fake.Transport }
        if ($p.Events) { $script:SPEventWriter = $p.Events.Writer; $script:SPEventSourceRegistrar = $p.Events.Registrar }
        if ($p.Runner) { $script:SPJeaRunner = $p.Runner.Runner }
        if ($p.Clock) { $script:SPClock = $p.Clock.Clock; $script:SPSleep = $p.Clock.Sleep }
    }
}

function Set-TestJeaConfig {
    param([Parameter(Mandatory)][AllowEmptyString()][string[]]$Roots, [switch]$Honour, [string]$Key = $script:TestCheckKey)
    $secure = ConvertTo-SecureString -String $Key -AsPlainText -Force
    Set-PreflightJeaConfig -AllowedRoot $Roots -CheckKey $secure -HonourReceipts:$Honour -Confirm:$false -InformationAction SilentlyContinue
}

function New-JeaCheckResponse {
    param([string]$State = 'signed_off', [string]$Mode = 'block', $JeaEmergencyAllowed, [string]$Receipt)
    $b = [ordered]@{ signedOff = ($State -eq 'signed_off'); state = $State; mode = $Mode }
    if ($State -eq 'signed_off') { $b['signoffId'] = $script:DecisionId; $b['signerInitials'] = $script:JeaInitials; $b['signedOffAt'] = '2026-12-01T10:00:00Z' }
    if ($PSBoundParameters.ContainsKey('JeaEmergencyAllowed')) { $b['jeaEmergencyAllowed'] = $JeaEmergencyAllowed }
    if ($Receipt) { $b['receipt'] = $Receipt }
    New-FakeResponse -Body $b
}

# A signed receipt (ES256) for Sha in workspace Ws, with the key set that verifies it.
function New-TestJws {
    param([Parameter(Mandatory)]$Key, [Parameter(Mandatory)][string]$Ws, [Parameter(Mandatory)][string]$Sha, [Parameter(Mandatory)][datetime]$Now)
    $iat = [DateTimeOffset]::new($Now).ToUnixTimeSeconds()
    $payload = [ordered]@{ iss = 'https://scriptpreflight.com'; ws = $Ws; sha = $Sha; sid = $script:DecisionId; iat = [int]$iat; exp = [int]($iat + 86400) }
    $h = ConvertTo-TestB64Url ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject @{ alg = 'ES256'; typ = 'sp-signoff-receipt+jwt'; kid = $Key.Kid } -Compress)))
    $pl = ConvertTo-TestB64Url ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $payload -Compress)))
    $sig = $Key.Ec.SignData([Text.Encoding]::ASCII.GetBytes("$h.$pl"), [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    "$h.$pl." + (ConvertTo-TestB64Url $sig)
}

function Get-JeaRunRoot { param([string]$ProgramData) Join-Path $ProgramData 'ScriptPreflight\JEA\run' }
function Get-JeaConfigDir { param([string]$ProgramData) Join-Path $ProgramData 'ScriptPreflight\ChangeControl' }

function Get-JeaRunFolder {
    param([string]$ProgramData)
    $root = Get-JeaRunRoot $ProgramData
    if (-not [System.IO.Directory]::Exists($root)) { return }
    [System.IO.Directory]::GetDirectories($root)
}
