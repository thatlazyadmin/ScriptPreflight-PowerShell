# Offline sign-off receipts: a compact JWS (ES256) over { iss, ws, sha, sid, iat, exp }, verified with the published key set.
# Same checks as the server and the VS Code extension. Receipts and keys are never logged.

$script:SPReceiptTyp = 'sp-signoff-receipt+jwt'
$script:SPReceiptIssuer = 'https://scriptpreflight.com'
$script:SPReceiptMaxChars = 2048
$script:SPReceiptSkewSeconds = 120
$script:SPKeySetMaxAgeHours = 24

function ConvertFrom-SPJsonByteArray {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes) { return $null }
    try {
        $text = [System.Text.UTF8Encoding]::new($false, $true).GetString($Bytes)
        $v = $text | ConvertFrom-Json
        if ($v -is [System.Management.Automation.PSCustomObject]) { $v } else { $null }
    }
    catch { $null }
}

# Returns the payload or $null; never throws.
function Test-SPReceipt {
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Jws,
        [Parameter(Mandatory)]$Jwks,
        [Parameter(Mandatory)][datetime]$Now,
        [AllowNull()][string]$WorkspaceId
    )
    try {
        if ([string]::IsNullOrEmpty($Jws) -or $Jws.Length -gt $script:SPReceiptMaxChars -or [string]::IsNullOrEmpty($WorkspaceId)) { return $null }
        $parts = $Jws.Split('.')
        if ($parts.Count -ne 3) { return $null }
        $header = ConvertFrom-SPJsonByteArray -Bytes (ConvertFrom-SPBase64Url -Text $parts[0])
        $payload = ConvertFrom-SPJsonByteArray -Bytes (ConvertFrom-SPBase64Url -Text $parts[1])
        $sig = ConvertFrom-SPBase64Url -Text $parts[2]
        if ($null -eq $header -or $null -eq $payload -or $null -eq $sig -or $sig.Length -ne 64) { return $null }
        if ($header.alg -cne 'ES256' -or $header.typ -cne $script:SPReceiptTyp -or $header.kid -isnot [string]) { return $null }
        $jwk = @($Jwks.keys) | Where-Object { $_.kid -ceq $header.kid -and $_.kty -ceq 'EC' -and $_.crv -ceq 'P-256' } | Select-Object -First 1
        if ($null -eq $jwk) { return $null }
        $x = ConvertFrom-SPBase64Url -Text ([string]$jwk.x)
        $y = ConvertFrom-SPBase64Url -Text ([string]$jwk.y)
        if ($null -eq $x -or $null -eq $y -or $x.Length -ne 32 -or $y.Length -ne 32) { return $null }
        $ecParams = [System.Security.Cryptography.ECParameters]::new()
        $ecParams.Curve = [System.Security.Cryptography.ECCurve+NamedCurves]::nistP256
        $q = [System.Security.Cryptography.ECPoint]::new()
        $q.X = $x
        $q.Y = $y
        $ecParams.Q = $q
        $ecdsa = [System.Security.Cryptography.ECDsa]::Create($ecParams)
        try {
            $data = [System.Text.Encoding]::ASCII.GetBytes($parts[0] + '.' + $parts[1])
            if (-not $ecdsa.VerifyData($data, $sig, [System.Security.Cryptography.HashAlgorithmName]::SHA256)) { return $null }
        }
        finally { $ecdsa.Dispose() }
        if ($payload.iss -cne $script:SPReceiptIssuer) { return $null }
        foreach ($f in 'ws', 'sid') { if ($payload.$f -isnot [string] -or $payload.$f -notmatch $script:SPGuidPattern) { return $null } }
        if ($payload.sha -isnot [string] -or $payload.sha -cnotmatch '^[0-9a-f]{64}$') { return $null }
        foreach ($f in 'iat', 'exp') { if ($payload.$f -isnot [int] -and $payload.$f -isnot [long]) { return $null } }
        $t = [DateTimeOffset]::new($Now.ToUniversalTime()).ToUnixTimeSeconds()
        if ($t -ge [long]$payload.exp -or $t -lt ([long]$payload.iat - $script:SPReceiptSkewSeconds)) { return $null }
        # R43: a receipt counts only in the workspace the caller is signed in to.
        if (([string]$payload.ws).ToLowerInvariant() -ne $WorkspaceId.ToLowerInvariant()) { return $null }
        $payload
    }
    catch { $null }
}

# The key set, cached 24 hours. A stale cache is used when the fetch fails (verification needs no live key).
# The cache is the user's store (jwks.json) unless -Cache is given: an object whose Jwks property holds the cached
# { fetchedAt; jwks } and receives a fresh one (the JEA endpoint passes its machine state and saves it itself).
function Get-SPKeySet {
    param([int]$TimeoutMs = 2000, $Cache)
    $useStore = -not $PSBoundParameters.ContainsKey('Cache')
    $cached = if ($useStore) { Read-SPStoreJson -Name 'jwks.json' } else { $Cache.Jwks }
    $now = Get-SPNow
    if ($null -ne $cached -and $cached.fetchedAt) {
        $at = [datetime]::MinValue
        if ([datetime]::TryParse((Get-SPText $cached.fetchedAt), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$at) -and
            ($now - $at).TotalHours -lt $script:SPKeySetMaxAgeHours -and $now -ge $at) {
            return $cached.jwks
        }
    }
    try {
        $r = Invoke-SPApi -Method GET -Path '/.well-known/scriptpreflight-signoff-keys.json' -BaseUrl (Get-SPConfig).WebBase -NoAuth -TimeoutMs $TimeoutMs
        if ($null -ne $r -and $null -ne $r.keys) {
            $keys = @($r.keys | ForEach-Object { [ordered]@{ kid = $_.kid; kty = $_.kty; crv = $_.crv; x = $_.x; y = $_.y; alg = $_.alg; use = $_.use } })
            $set = [ordered]@{ keys = $keys }
            # an object, not a dictionary: on a dictionary .keys would be its key names, not the key list
            $entry = [ordered]@{ fetchedAt = $now.ToUniversalTime().ToString('o'); jwks = ([pscustomobject]$set) }
            if ($useStore) { [void](Write-SPStoreJson -Name 'jwks.json' -Object $entry) } else { $Cache.Jwks = $entry }
            return ([pscustomobject]$set)
        }
    }
    catch {
        $t = $_.TargetObject
        if ($null -eq $t -or $t.PSObject.TypeNames -notcontains 'ScriptPreflight.ApiError') { throw }
    }
    if ($null -ne $cached) { return $cached.jwks }
    $null
}
