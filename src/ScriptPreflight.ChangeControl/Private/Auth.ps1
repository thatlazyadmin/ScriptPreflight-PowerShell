# Browser handoff sign-in (PKCE S256) and check key. The token is an opaque sct_ value; check keys are sck_ values.
# Microsoft sign-in (E-127): client ID, authority and scopes come from PrivateData.ChangeControl (EntraClientId, EntraAuthority,
# EntraScopes), set to the G5a app by default; an empty client ID stops -Entra and -DeviceCode with entra_not_configured.

$script:SPClientTokenPattern = '^sct_[0-9A-Za-z]{40}$'
$script:SPCheckKeyPattern = '^sck_[A-Za-z0-9]{40}$'
$script:SPHandoffCodePattern = '^[A-Za-z0-9_-]{8,128}$'

function Get-SPPkcePair {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $b = [byte[]]::new(32)
        $rng.GetBytes($b)
    }
    finally { $rng.Dispose() }
    $verifier = ConvertTo-SPBase64Url -Bytes $b
    $challenge = ConvertTo-SPBase64Url -Bytes (Get-SPSha256Raw -Bytes ([System.Text.Encoding]::UTF8.GetBytes($verifier)))
    [pscustomobject]@{ Verifier = $verifier; Challenge = $challenge }
}

function Get-SPConnectUrl {
    param([Parameter(Mandatory)][string]$Challenge)
    (Get-SPConfig).WebBase + '/app/connect-editor?client=powershell&challenge=' + $Challenge
}

function Get-SPPublicSession {
    param($Session)
    if ($null -eq $Session) { return $null }
    [pscustomobject]@{ PSTypeName = 'ScriptPreflight.Session'; Kind = $Session.Kind; WorkspaceId = $Session.WorkspaceId; Role = $Session.Role; ExpiresAt = $Session.ExpiresAt }
}

function Invoke-SPBrowserSignIn {
    param([switch]$NoPersist)
    $pkce = Get-SPPkcePair
    $url = Get-SPConnectUrl -Challenge $pkce.Challenge
    Write-Information -MessageData $script:SPCopy.SIGNIN_OPENED -InformationAction Continue
    Write-Information -MessageData ([string]::Format($script:SPCopy.SIGNIN_URL_LINE, $url)) -InformationAction Continue
    try { & $script:SPOpenUrl $url } catch { Write-Verbose 'browser could not be opened' }
    $secret = & $script:SPReadSecret $script:SPCopy.SIGNIN_CODE_PROMPT
    $code = if ($secret -is [System.Security.SecureString]) { (ConvertFrom-SPSecureString -Secure $secret).Trim() } else { ([string]$secret).Trim() }
    if ($code -notmatch $script:SPHandoffCodePattern) { throw (Get-SPErrorRecord -Code 'invalid_input') }
    $r = Invoke-SPApi -Method POST -Path '/auth/exchange' -Body ([ordered]@{ code = $code; verifier = $pkce.Verifier }) -NoAuth
    $token = if ($null -ne $r) { [string]$r.token } else { '' }
    if ($token -notmatch $script:SPClientTokenPattern -or [string]$r.workspaceId -notmatch $script:SPGuidPattern -or [string]::IsNullOrWhiteSpace([string]$r.role)) {
        throw (Get-SPErrorRecord -Code 'malformed_answer')
    }
    $session = [pscustomobject]@{
        Kind = 'client_token'; WorkspaceId = ([string]$r.workspaceId).ToLowerInvariant(); Role = [string]$r.role
        ExpiresAt = (Get-SPText $r.expiresAt); Token = (ConvertTo-SPSecureString -Text $token)
    }
    Save-SPSession -Session $session -Persist:(-not $NoPersist)
    Get-SPPublicSession -Session $session
}

function Register-SPCheckKeySession {
    param([Parameter(Mandatory)][System.Security.SecureString]$CheckKey)
    $plain = ConvertFrom-SPSecureString -Secure $CheckKey
    if ($plain -notmatch $script:SPCheckKeyPattern) { throw (Get-SPErrorRecord -Code 'invalid_input' -Message 'The check key must look like sck_ followed by 40 letters and digits. Nothing was stored.') }
    $session = [pscustomobject]@{ Kind = 'check_key'; WorkspaceId = $null; Role = $null; ExpiresAt = $null; Token = $CheckKey }
    # Memory only: a check key is never written to disk.
    $script:SPSession = $session
    Get-SPPublicSession -Session $session
}

# ---- Microsoft sign-in (E-127): the only code that talks to the sign-in host, for sign-in and token refresh only ----

$script:SPLoginHost = 'login.microsoftonline.com'
$script:SPDefaultAuthority = 'https://login.microsoftonline.com/organizations'

# The v2.0 endpoint base of the configured authority (PrivateData.ChangeControl.EntraAuthority). Only the Microsoft sign-in host
# is accepted, with one tenant segment (organizations, common, a tenant ID or a tenant domain); anything else stops with
# host_not_allowed before any call.
function Get-SPLoginBase {
    $authority = [string](Get-SPConfig).EntraAuthority
    if ([string]::IsNullOrWhiteSpace($authority)) { $authority = $script:SPDefaultAuthority }
    $u = $null
    if (-not [Uri]::TryCreate($authority.Trim().TrimEnd('/'), [UriKind]::Absolute, [ref]$u) -or $u.Scheme -ne 'https' -or $u.UserInfo -or
        -not $u.IsDefaultPort -or $u.Host.ToLowerInvariant() -ne $script:SPLoginHost -or $u.Query -or $u.Fragment -or
        $u.AbsolutePath -notmatch '^/[A-Za-z0-9.-]{1,64}$') {
        throw (Get-SPErrorRecord -Code 'host_not_allowed')
    }
    'https://' + $script:SPLoginHost + $u.AbsolutePath + '/oauth2/v2.0/'
}

# The configured scopes (PrivateData.ChangeControl.EntraScopes), plus offline_access for the refresh token.
function Get-SPEntraScope {
    $scopes = @((Get-SPConfig).EntraScopes | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { ([string]$_).Trim() })
    if ($scopes.Count -eq 0) {
        $app = (Get-SPConfig).ApiAppId
        $scopes = @("api://$app/preflight.run", "api://$app/signoff.use")
    }
    (@($scopes) + 'offline_access') -join ' '
}

# One form post to the sign-in host. Returns Status and the parsed JSON (an OAuth error body is returned, not thrown).
function Invoke-SPLogin {
    param([Parameter(Mandatory)][ValidateSet('authorize', 'token', 'devicecode')][string]$Endpoint, [hashtable]$Form, [int]$TimeoutMs = 15000)
    $uri = (Get-SPLoginBase) + $Endpoint
    $pairs = foreach ($k in $Form.Keys) { [Uri]::EscapeDataString([string]$k) + '=' + [Uri]::EscapeDataString([string]$Form[$k]) }
    $headers = @{ 'User-Agent' = (Get-SPUserAgent); 'Accept' = 'application/json'; 'Content-Type' = 'application/x-www-form-urlencoded' }
    $script:SPExtraHost = $script:SPLoginHost
    try {
        Assert-SPHost -Uri $uri -ExtraHost $script:SPExtraHost
        try { $resp = & $script:SPTransport 'POST' $uri $headers ($pairs -join '&') $TimeoutMs }
        catch {
            $m = $_.Exception.Message
            if ($m -eq 'sp_timeout') { throw (Get-SPErrorRecord -Code 'timeout') }
            if ($m -eq 'sp_network') { throw (Get-SPErrorRecord -Code 'network') }
            throw
        }
    }
    finally { $script:SPExtraHost = $null }
    $json = $null
    try { $json = ([string]$resp.Body) | ConvertFrom-Json } catch { Write-Verbose 'sign-in answer was not JSON' }
    [pscustomobject]@{ Status = [int]$resp.Status; Json = $json }
}

function Get-SPOAuthError {
    param($Answer)
    if ($null -ne $Answer.Json -and $Answer.Json.error -is [string]) { return [string]$Answer.Json.error }
    $null
}

# Builds the session from a token answer and the server's own view of the caller (GET /auth/me).
function Complete-SPEntraSession {
    param([Parameter(Mandatory)]$TokenJson, [switch]$NoPersist)
    $access = [string]$TokenJson.access_token
    $refresh = [string]$TokenJson.refresh_token
    if ([string]::IsNullOrEmpty($access) -or [string]::IsNullOrEmpty($refresh)) { throw (Get-SPErrorRecord -Code 'signin_failed') }
    $expires = (Get-SPNow).AddSeconds([Math]::Max(60, [int]$TokenJson.expires_in)).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
    $session = [pscustomobject]@{
        Kind = 'entra'; WorkspaceId = $null; Role = $null; ExpiresAt = $expires
        Token = (ConvertTo-SPSecureString -Text $access); RefreshToken = (ConvertTo-SPSecureString -Text $refresh); Persist = (-not $NoPersist.IsPresent)
    }
    $script:SPSession = $session
    try {
        $me = Invoke-SPApi -Method GET -Path '/auth/me' -TimeoutMs $script:SPCallTimeoutMs
        if ($null -eq $me -or [string]$me.workspaceId -notmatch $script:SPGuidPattern -or [string]::IsNullOrWhiteSpace([string]$me.role)) { throw (Get-SPErrorRecord -Code 'malformed_answer') }
    }
    catch { $script:SPSession = $null; throw }
    $session.WorkspaceId = ([string]$me.workspaceId).ToLowerInvariant()
    $session.Role = [string]$me.role
    Save-SPSession -Session $session -Persist:(-not $NoPersist)
    Get-SPPublicSession -Session $session
}

function Invoke-SPEntraSignIn {
    param([Parameter(Mandatory)][ValidateSet('Browser', 'Device')][string]$Mode, [switch]$NoPersist)
    $clientId = [string](Get-SPConfig).EntraClientId
    if ([string]::IsNullOrWhiteSpace($clientId)) { throw (Get-SPErrorRecord -Code 'entra_not_configured') }
    $scope = Get-SPEntraScope
    if ($Mode -eq 'Browser') {
        $pkce = Get-SPPkcePair
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $sb = [byte[]]::new(24); $rng.GetBytes($sb) } finally { $rng.Dispose() }
        $state = ConvertTo-SPBase64Url -Bytes $sb
        $track = @{ Redirect = $null }
        $loginBase = Get-SPLoginBase
        $build = {
            param([string]$Redirect)
            $track.Redirect = $Redirect
            $q = [ordered]@{
                client_id = $clientId; response_type = 'code'; redirect_uri = $Redirect; response_mode = 'query'; scope = $scope
                state = $state; code_challenge = $pkce.Challenge; code_challenge_method = 'S256'
            }
            $loginBase + 'authorize?' + ((@($q.Keys | ForEach-Object { [Uri]::EscapeDataString($_) + '=' + [Uri]::EscapeDataString([string]$q[$_]) })) -join '&')
        }.GetNewClosure()
        $result = & $script:SPEntraAuthorize $build 300 $state
        if ($null -eq $result -or $result.error -or [string]::IsNullOrEmpty([string]$result.code) -or [string]$result.state -cne $state) { throw (Get-SPErrorRecord -Code 'signin_failed') }
        $ans = Invoke-SPLogin -Endpoint token -Form ([ordered]@{
                client_id = $clientId; grant_type = 'authorization_code'; code = [string]$result.code; redirect_uri = $track.Redirect
                code_verifier = $pkce.Verifier; scope = $scope
            })
        if ($ans.Status -ne 200 -or $null -eq $ans.Json) { throw (Get-SPErrorRecord -Code 'signin_failed') }
        return (Complete-SPEntraSession -TokenJson $ans.Json -NoPersist:$NoPersist)
    }
    # device code
    $dev = Invoke-SPLogin -Endpoint devicecode -Form ([ordered]@{ client_id = $clientId; scope = $scope })
    if ($dev.Status -ne 200 -or [string]::IsNullOrEmpty([string]$dev.Json.device_code) -or [string]::IsNullOrEmpty([string]$dev.Json.user_code)) { throw (Get-SPErrorRecord -Code 'signin_failed') }
    Write-Information -MessageData ([string]::Format($script:SPCopy.DEVICE_PROMPT, (Format-SPVisibleText ([string]$dev.Json.verification_uri)), (Format-SPVisibleText ([string]$dev.Json.user_code)))) -InformationAction Continue
    $interval = if ([int]$dev.Json.interval -gt 0) { [int]$dev.Json.interval } else { 5 }
    $deadline = (Get-SPNow).AddSeconds([Math]::Min(900, [Math]::Max(10, [int]$dev.Json.expires_in)))
    while ($true) {
        Invoke-SPSleep -Milliseconds ($interval * 1000)
        if ((Get-SPNow) -gt $deadline) { throw (Get-SPErrorRecord -Code 'signin_expired') }
        $ans = Invoke-SPLogin -Endpoint token -Form ([ordered]@{ client_id = $clientId; grant_type = 'urn:ietf:params:oauth:grant-type:device_code'; device_code = [string]$dev.Json.device_code })
        if ($ans.Status -eq 200 -and $null -ne $ans.Json -and $ans.Json.access_token) { return (Complete-SPEntraSession -TokenJson $ans.Json -NoPersist:$NoPersist) }
        switch (Get-SPOAuthError -Answer $ans) {
            'authorization_pending' { continue }
            'slow_down' { $interval += 5; continue }
            'expired_token' { throw (Get-SPErrorRecord -Code 'signin_expired') }
            { $_ -in 'authorization_declined', 'access_denied' } { throw (Get-SPErrorRecord -Code 'signin_declined') }
            default { throw (Get-SPErrorRecord -Code 'signin_failed') }
        }
    }
}

# New access token from the refresh token. Returns the updated session, or $null (and forgets the session when the refresh is refused).
# Sets $script:SPRefreshFault: $null on success, 'network' when the identity endpoint could not be reached, had a server fault or
# answered 408 or 429 (the refresh token is kept), 'refused' when it said no with any other 4xx (the session is cleared).
function Invoke-SPEntraRefresh {
    param([Parameter(Mandatory)]$Session, [int]$TimeoutMs = 15000)
    $script:SPRefreshFault = $null
    $clientId = [string](Get-SPConfig).EntraClientId
    if ([string]::IsNullOrWhiteSpace($clientId) -or $null -eq $Session.RefreshToken) { return $null }
    try {
        $ans = Invoke-SPLogin -Endpoint token -Form ([ordered]@{
                client_id = $clientId; grant_type = 'refresh_token'; refresh_token = (ConvertFrom-SPSecureString -Secure $Session.RefreshToken); scope = (Get-SPEntraScope)
            }) -TimeoutMs $TimeoutMs
    }
    catch {
        $t = $_.TargetObject
        if ($null -eq $t -or $t.PSObject.TypeNames -notcontains 'ScriptPreflight.ApiError') { throw }
        $script:SPRefreshFault = 'network'
        return $null   # no connection: no session for now, the refresh token is kept
    }
    if ($ans.Status -eq 200 -and $null -ne $ans.Json -and $ans.Json.access_token) {
        $Session.Token = ConvertTo-SPSecureString -Text ([string]$ans.Json.access_token)
        if ($ans.Json.refresh_token) { $Session.RefreshToken = ConvertTo-SPSecureString -Text ([string]$ans.Json.refresh_token) }
        $Session.ExpiresAt = (Get-SPNow).AddSeconds([Math]::Max(60, [int]$ans.Json.expires_in)).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
        $script:SPSession = $Session
        if ($Session.Persist) { Save-SPSession -Session $Session -Persist }
        return $Session
    }
    # 408 (request timeout) and 429 (too many requests) say nothing about the refresh token: treated as no connection.
    if ($ans.Status -ge 400 -and $ans.Status -lt 500 -and $ans.Status -ne 408 -and $ans.Status -ne 429) { $script:SPRefreshFault = 'refused'; Clear-SPSession }
    else { $script:SPRefreshFault = 'network' }
    $null
}

# Loopback redirect for the browser sign-in: a plain TCP listener on the IPv4 loopback address only (never HttpListener, which on Windows binds all
# addresses), one sign-in request on http://localhost:<random port>/, five minutes at most, then closed.
function Invoke-SPLoopbackAuthorize {
    param([Parameter(Mandatory)][scriptblock]$BuildUrl, [int]$TimeoutSec = 300, [string]$ExpectedState)
    $tcp = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $tcp.Start()
    try {
        $port = ([System.Net.IPEndPoint]$tcp.LocalEndpoint).Port
        $redirect = "http://localhost:$port/"
        $url = & $BuildUrl $redirect
        Write-Information -MessageData ([string]::Format($script:SPCopy.ENTRA_OPENED, $url)) -InformationAction Continue
        try { & $script:SPOpenUrl $url } catch { Write-Verbose 'browser could not be opened' }
        $deadline = [datetime]::UtcNow.AddSeconds($TimeoutSec)
        while ($true) {
            $left = [int][Math]::Max(0, ($deadline - [datetime]::UtcNow).TotalMilliseconds)
            $accept = $tcp.AcceptTcpClientAsync()
            if (-not $accept.Wait($left)) { throw (Get-SPErrorRecord -Code 'signin_timeout') }
            $client = $accept.Result
            try {
                $stream = $client.GetStream()
                $stream.ReadTimeout = 5000
                $buf = New-Object byte[] 8192
                $got = 0
                while ($got -lt $buf.Length) {
                    $n = $stream.Read($buf, $got, $buf.Length - $got)
                    if ($n -le 0) { break }
                    $got += $n
                    if ([System.Text.Encoding]::ASCII.GetString($buf, 0, $got).Contains("`r`n")) { break }
                }
                $first = ([System.Text.Encoding]::ASCII.GetString($buf, 0, $got) -split "`r`n")[0]
                $target = if ($first -match '^GET (\S+) HTTP/1\.[01]$') { $Matches[1] } else { $null }
                $qs = @{}
                $path = $null
                if ($null -ne $target) {
                    $parts = $target.Split('?', 2)
                    $path = $parts[0]
                    if ($parts.Count -gt 1) {
                        foreach ($pair in $parts[1].Split('&')) {
                            $kv = $pair.Split('=', 2)
                            try { $qs[[Uri]::UnescapeDataString($kv[0].Replace('+', ' '))] = $(if ($kv.Count -gt 1) { [Uri]::UnescapeDataString($kv[1].Replace('+', ' ')) } else { '' }) } catch { Write-Verbose 'bad query pair' }
                        }
                    }
                }
                $isSignIn = ($path -eq '/' -and $qs.Count -gt 0)
                $ok = ($isSignIn -and $qs['code'] -and -not $qs['error'] -and ([string]::IsNullOrEmpty($ExpectedState) -or [string]$qs['state'] -ceq $ExpectedState))
                $text = if ($ok) { $script:SPCopy.SIGNIN_DONE_PAGE } elseif ($isSignIn) { $script:SPCopy.SIGNIN_FAILED_PAGE } else { '' }
                $body = [System.Text.Encoding]::UTF8.GetBytes($text)
                $status = if ($isSignIn) { '200 OK' } else { '404 Not Found' }
                $head = [System.Text.Encoding]::ASCII.GetBytes("HTTP/1.1 $status`r`nContent-Type: text/plain; charset=utf-8`r`nContent-Length: $($body.Length)`r`nCache-Control: no-store`r`nConnection: close`r`n`r`n")
                $stream.Write($head, 0, $head.Length)
                if ($body.Length -gt 0) { $stream.Write($body, 0, $body.Length) }
                $stream.Flush()
            }
            catch { Write-Verbose 'loopback request could not be read'; $isSignIn = $false }
            finally { $client.Close() }
            if ($isSignIn) { break }
        }
        [pscustomobject]@{ code = $qs['code']; state = $qs['state']; error = $qs['error']; redirect = $redirect }
    }
    finally { $tcp.Stop() }
}
