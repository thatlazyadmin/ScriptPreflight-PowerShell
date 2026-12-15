# Fakes for the run commands (P2-2): a scripted person (answers given in order), a recording runner that never runs anything,
# and offline receipt helpers. Scripts in tests are synthetic text; the fake runner only reads the copy's bytes to hash them.

$script:RunId = 'c0ffee00-1111-4222-8333-444444444444'
$script:RunId2 = 'c0ffee00-5555-4666-8777-888888888888'
$script:DecisionId = 'dddddddd-1111-4222-8333-444444444444'
$script:OtherWs = '99999999-8888-4777-8666-555555555555'

function New-TestUi {
    param([object[]]$Answers = @(), [bool]$CanAsk = $true)
    $seen = [System.Collections.Generic.List[object]]::new()
    $queue = [System.Collections.Generic.Queue[object]]::new()
    foreach ($a in $Answers) { $queue.Enqueue($a) }
    $choice = {
        param([string]$Message, [object[]]$Options)
        $seen.Add([pscustomobject]@{ Kind = 'choice'; Message = $Message; Keys = @($Options | ForEach-Object { $_.Key }) })
        if ($queue.Count -eq 0) { throw 'test_ui_no_answer' }
        [string]$queue.Dequeue()
    }.GetNewClosure()
    $text = {
        param([string]$Prompt)
        $seen.Add([pscustomobject]@{ Kind = 'text'; Message = $Prompt; Keys = @() })
        if ($queue.Count -eq 0) { throw 'test_ui_no_answer' }
        [string]$queue.Dequeue()
    }.GetNewClosure()
    $can = { $CanAsk }.GetNewClosure()
    [pscustomobject]@{ Choice = $choice; Text = $text; CanAsk = $can; Seen = $seen; Queue = $queue }
}

# A runner that records what it was given (and the transport log at that moment) and writes the given synthetic output.
function New-TestRunner {
    param($Fake, [object[]]$Output = @(), [switch]$Throw, [scriptblock]$OnRun)
    $calls = [System.Collections.Generic.List[object]]::new()
    $runner = {
        param([string]$LiteralPath)
        $bytes = [System.IO.File]::ReadAllBytes($LiteralPath)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $hex = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
        $log = @()
        if ($Fake) { $log = @($Fake.Log | ForEach-Object { "$($_.Method) " + ([uri]$_.Uri).AbsolutePath }) }
        $calls.Add([pscustomobject]@{ Path = $LiteralPath; Sha = $hex; Log = $log; ExtraArgs = $args.Count })
        if ($OnRun) { & $OnRun $LiteralPath }
        if ($Throw) { throw 'synthetic runner failure' }
        foreach ($o in $Output) { $o }
    }.GetNewClosure()
    [pscustomobject]@{ Runner = $runner; Calls = $calls }
}

function Set-TestRunHook {
    param($Ui, $Runner, $ZoneReader, $ZoneWriter)
    Invoke-InSPModule -Parameters @{ Ui = $Ui; Runner = $Runner; ZR = $ZoneReader; ZW = $ZoneWriter } -ScriptBlock {
        param($p)
        if ($p.Ui) { $script:SPAskChoice = $p.Ui.Choice; $script:SPAskText = $p.Ui.Text; $script:SPCanAsk = $p.Ui.CanAsk }
        if ($p.Runner) { Set-SPRunner -Runner $p.Runner.Runner }
        if ($p.ZR) { $script:SPZoneReader = $p.ZR }
        if ($p.ZW) { $script:SPZoneWriter = $p.ZW }
    }
}

function New-CheckResponse {
    param([string]$State = 'signed_off', [string]$Mode = 'warn', [switch]$NoMode)
    $b = [ordered]@{ signedOff = ($State -eq 'signed_off'); state = $State }
    if (-not $NoMode) { $b['mode'] = $Mode }
    if ($State -eq 'signed_off') { $b['signoffId'] = $script:DecisionId; $b['signer'] = 'Ann Lee'; $b['signedOffAt'] = '2026-12-01T10:00:00Z' }
    New-FakeResponse -Body $b
}

function New-RunsResponse { param([string]$Id = $script:RunId) New-FakeResponse -Status 201 -Body @{ runId = $Id; decisionId = $script:DecisionId; state = 'signed_off'; outcomeDueAt = '2026-12-15T10:00:00Z'; replay = $false } }
function New-EmergencyResponse { param([string]$Id = $script:RunId) New-FakeResponse -Status 201 -Body @{ runId = $Id; state = 'emergency_open'; retroDueAt = '2026-12-16T10:00:00Z'; replay = $false } }
function New-OutcomeResponse { param([string]$Id = $script:RunId) New-FakeResponse -Status 201 -Body @{ outcomeId = 'eeeeeeee-1111-4222-8333-444444444444'; runId = $Id; outcome = 'verified_yes'; replay = $false } }
function New-ErrorResponse { param([int]$Status, [string]$Code) New-FakeResponse -Status $Status -Body @{ error = @{ code = $Code; message = 'x' } } }

function New-RunRoutes {
    param($Check = (New-CheckResponse), $Runs = (New-RunsResponse), $Emergencies = (New-EmergencyResponse), $Policy = (New-FakeResponse -Body @{ policy = @{ localMode = 'block' } }))
    @{
        'POST /signoff/check'            = $Check
        'POST /runs'                     = $Runs
        'POST /emergencies'              = $Emergencies
        'GET /policy'                    = $Policy
        "POST /runs/$($script:RunId)/outcome" = (New-OutcomeResponse)
    }
}

function Get-TestSha256 {
    param([byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
}

function Get-PostBody {
    param($Fake, [string]$Path)
    $Fake.Log | Where-Object { $_.Method -eq 'POST' -and ([uri]$_.Uri).AbsolutePath -eq $Path } | ForEach-Object { $_.Body | ConvertFrom-Json }
}

function Get-RunFolder {
    param([string]$Store)
    $root = Join-Path $Store 'run'
    if (-not [System.IO.Directory]::Exists($root)) { return }
    [System.IO.Directory]::GetDirectories($root)
}

# ---- offline receipts (same shape as Receipt.Tests) ----

function ConvertTo-TestB64Url([byte[]]$b) { [Convert]::ToBase64String($b).TrimEnd('=').Replace('+', '-').Replace('/', '_') }

function New-TestReceiptKey {
    $ec = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    $p = $ec.ExportParameters($false)
    [pscustomobject]@{ Ec = $ec; Kid = 'k1'; Jwk = [ordered]@{ kid = 'k1'; kty = 'EC'; crv = 'P-256'; x = (ConvertTo-TestB64Url $p.Q.X); y = (ConvertTo-TestB64Url $p.Q.Y); alg = 'ES256'; use = 'sig' } }
}

# Stores a signed receipt for Sha in workspace Ws and caches the key set, as an earlier online check would have.
function Add-TestReceipt {
    param([string]$Sha, [string]$Ws = $script:TestWs, [datetime]$Now)
    $key = New-TestReceiptKey
    $iat = [DateTimeOffset]::new($Now).ToUnixTimeSeconds()
    $payload = @{ iss = 'https://scriptpreflight.com'; ws = $Ws; sha = $Sha; sid = $script:DecisionId; iat = [int]$iat; exp = [int]($iat + 86400) }
    $h = ConvertTo-TestB64Url ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject @{ alg = 'ES256'; typ = 'sp-signoff-receipt+jwt'; kid = 'k1' } -Compress)))
    $pl = ConvertTo-TestB64Url ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $payload -Compress)))
    $sig = $key.Ec.SignData([Text.Encoding]::ASCII.GetBytes("$h.$pl"), [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    $jws = "$h.$pl." + (ConvertTo-TestB64Url $sig)
    Invoke-InSPModule -Parameters @{ s = $Sha; j = $jws; e = [long]($iat + 86400); k = $key.Jwk; n = $Now } -ScriptBlock {
        param($p)
        Save-SPStoredReceipt -Sha256 $p.s -Jws $p.j -Exp $p.e
        [void](Write-SPStoreJson -Name 'jwks.json' -Object ([ordered]@{ fetchedAt = $p.n.ToUniversalTime().ToString('o'); jwks = [ordered]@{ keys = @($p.k) } }))
    }
}
