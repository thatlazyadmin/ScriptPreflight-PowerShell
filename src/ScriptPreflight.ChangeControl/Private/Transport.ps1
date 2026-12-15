# Every HTTP call goes through $script:SPTransport (tests replace it). Real implementation: System.Net.HttpClient, TLS 1.2
# or later, no cookies, no default credentials, no redirects, only the hosts of the allowlist.
#   $script:SPTransport = { param([string]$Method, [string]$Uri, [hashtable]$Headers, [string]$Body, [int]$TimeoutMs) }
#   returns @{ Status = [int]; Body = [string]; Headers = [hashtable] }; throws 'sp_timeout' or 'sp_network' on a fault.

function Assert-SPHost {
    param([Parameter(Mandatory)][string]$Uri, [string]$ExtraHost)
    $u = $null
    if (-not [Uri]::TryCreate($Uri, [UriKind]::Absolute, [ref]$u) -or $u.Scheme -ne 'https' -or $u.UserInfo -or
        ($script:SPHostAllowlist -notcontains $u.Host.ToLowerInvariant() -and (-not $ExtraHost -or $u.Host.ToLowerInvariant() -ne $ExtraHost)) -or -not $u.IsDefaultPort) {
        throw (Get-SPErrorRecord -Code 'host_not_allowed')
    }
}

function Invoke-SPHttp {
    param([string]$Method, [string]$Uri, [hashtable]$Headers, [string]$Body, [int]$TimeoutMs)
    Assert-SPNotGuarded -Kind network
    # $script:SPExtraHost is set only while the Microsoft sign-in functions run.
    Assert-SPHost -Uri $Uri -ExtraHost $script:SPExtraHost
    Add-Type -AssemblyName System.Net.Http
    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.UseCookies = $false
    $handler.UseDefaultCredentials = $false
    $handler.AllowAutoRedirect = $false
    $protocols = [System.Security.Authentication.SslProtocols]::Tls12
    if ([System.Enum]::GetNames([System.Security.Authentication.SslProtocols]) -contains 'Tls13') {
        $protocols = $protocols -bor [System.Security.Authentication.SslProtocols]::Tls13
    }
    try { $handler.SslProtocols = $protocols }
    catch { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 }
    $client = [System.Net.Http.HttpClient]::new($handler)
    $client.Timeout = [TimeSpan]::FromMilliseconds($TimeoutMs)
    try {
        $req = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::new($Method), $Uri)
        $mediaType = if ($Headers.ContainsKey('Content-Type')) { [string]$Headers['Content-Type'] } else { 'application/json' }
        foreach ($k in $Headers.Keys) { if ($k -eq 'Content-Type') { continue }; [void]$req.Headers.TryAddWithoutValidation([string]$k, [string]$Headers[$k]) }
        if ($PSBoundParameters.ContainsKey('Body') -and -not [string]::IsNullOrEmpty($Body)) {
            $req.Content = [System.Net.Http.StringContent]::new($Body, [System.Text.UTF8Encoding]::new($false), $mediaType)
        }
        try {
            $resp = $client.SendAsync($req).GetAwaiter().GetResult()
            if ($resp.Content.Headers.ContentLength -gt 8MB) { throw 'sp_network' }
            $text = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        }
        catch {
            $e = $_.Exception
            while ($null -ne $e) {
                $n = $e.GetType().FullName
                if ($n -like '*TaskCanceledException' -or $n -like '*OperationCanceledException' -or $n -like '*TimeoutException') { throw 'sp_timeout' }
                $e = $e.InnerException
            }
            throw 'sp_network'
        }
        $h = @{}
        foreach ($kv in $resp.Headers) { $h[$kv.Key] = ($kv.Value -join ',') }
        @{ Status = [int]$resp.StatusCode; Body = $text; Headers = $h }
    }
    finally { $client.Dispose(); $handler.Dispose() }
}

$script:SPTransport = {
    param([string]$Method, [string]$Uri, [hashtable]$Headers, [string]$Body, [int]$TimeoutMs)
    Invoke-SPHttp -Method $Method -Uri $Uri -Headers $Headers -Body $Body -TimeoutMs $TimeoutMs
}
