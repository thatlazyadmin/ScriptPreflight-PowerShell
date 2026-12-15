BeforeAll {
    . $PSScriptRoot/_Guard.ps1
    . $PSScriptRoot/fixtures/FakeTransport.ps1
    Import-SPModuleForTest
    $script:ClientId = '592d352d-f13b-405f-a4a5-c26d6640d824'   # G5a default in the manifest
    $script:AppId = '78942878-1519-4782-9ed3-8c1f4ffa68da'
    $script:Authority = '/organizations/oauth2/v2.0'
    $script:Access1 = 'access-token-one.' + ('A' * 40)
    $script:Refresh1 = 'refresh-token-one.' + ('R' * 40)
    $script:Access2 = 'access-token-two.' + ('B' * 40)
    $script:Refresh2 = 'refresh-token-two.' + ('S' * 40)

    function Set-TestClientId([string]$Id) {
        Invoke-InSPModule -Parameters @{ id = $Id } -ScriptBlock { param($p) $script:SPManifest.PrivateData.ChangeControl.EntraClientId = $p.id }
    }
    function New-TokenResponse {
        param([string]$Access = $script:Access1, [string]$Refresh = $script:Refresh1, [int]$ExpiresIn = 3600)
        New-FakeResponse -Body @{ token_type = 'Bearer'; access_token = $Access; refresh_token = $Refresh; expires_in = $ExpiresIn; scope = 'x' }
    }
    function New-MeResponse { New-FakeResponse -Body @{ userId = '77777777-6666-4555-8444-333333333333'; workspaceId = $script:TestWs; role = 'admin' } }
    function ConvertFrom-FormBody([string]$Body) {
        $h = @{}
        foreach ($pair in $Body.Split('&')) {
            $kv = $pair.Split('=', 2)
            $h[[Uri]::UnescapeDataString($kv[0].Replace('+', ' '))] = [Uri]::UnescapeDataString($kv[1].Replace('+', ' '))
        }
        $h
    }
    function Get-UrlQuery([string]$Url) {
        $h = @{}
        foreach ($pair in ([uri]$Url).Query.TrimStart('?').Split('&')) {
            $kv = $pair.Split('=', 2)
            $h[[Uri]::UnescapeDataString($kv[0])] = [Uri]::UnescapeDataString($kv[1])
        }
        $h
    }
    # A fake loopback step: records the authorize URL and answers as the browser redirect would.
    function New-AuthorizeHook {
        param([string]$Mode = 'ok')
        $seen = @{ Url = $null; Redirect = $null; Calls = 0 }
        $hook = {
            param([scriptblock]$BuildUrl, [int]$TimeoutSec)
            $seen.Calls++
            $seen.Redirect = 'http://localhost:54321/'
            $seen.Url = & $BuildUrl $seen.Redirect
            $q = @{}
            foreach ($pair in ([uri]$seen.Url).Query.TrimStart('?').Split('&')) { $kv = $pair.Split('=', 2); $q[$kv[0]] = [Uri]::UnescapeDataString($kv[1]) }
            $state = if ($Mode -eq 'badstate') { 'not-the-state' } else { $q['state'] }
            [pscustomobject]@{ code = 'AUTHCODE-123'; state = $state; error = $null }
        }.GetNewClosure()
        [pscustomobject]@{ Hook = $hook; Seen = $seen }
    }
    function Set-AuthorizeHook($Hook) { Invoke-InSPModule -Parameters @{ h = $Hook } -ScriptBlock { param($p) $script:SPEntraAuthorize = $p.h } }
}

Describe 'Entra sign-in (E-127), fake identity endpoint only' {
    BeforeEach {
        $script:Clock = New-TestClock
        $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        Set-TestClientId $script:ClientId
    }
    AfterEach {
        Set-TestClientId $script:ClientId
        Invoke-InSPModule -ScriptBlock { param($p) $c = $script:SPManifest.PrivateData.ChangeControl; $c.EntraAuthority = 'https://login.microsoftonline.com/organizations'; $c.EntraScopes = @('api://78942878-1519-4782-9ed3-8c1f4ffa68da/preflight.run', 'api://78942878-1519-4782-9ed3-8c1f4ffa68da/signoff.use') }
    }

    It 'entra_not_configured_without_client_id (no call, no browser)' {
        Set-TestClientId ''
        $fake = New-FakeTransport -Routes @{}
        $hook = New-AuthorizeHook
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none
        Set-AuthorizeHook $hook.Hook
        foreach ($sw in @{ Entra = $true }, @{ DeviceCode = $true }) {
            { Connect-ScriptPreflight @sw } | Should -Throw -ErrorId 'entra_not_configured'
        }
        $fake.Log.Count | Should -Be 0
        $hook.Seen.Calls | Should -Be 0
    }

    It 'entra_scopes_exact and authorize request is PKCE S256 with a loopback redirect' {
        $fake = New-FakeTransport -Routes @{ "POST $($script:Authority)/token" = (New-TokenResponse); 'GET /auth/me' = (New-MeResponse) }
        $hook = New-AuthorizeHook
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none
        Set-AuthorizeHook $hook.Hook
        [void](Connect-ScriptPreflight -Entra -NoPersist 6>$null)
        $u = [uri]$hook.Seen.Url
        $u.Host | Should -Be 'login.microsoftonline.com'
        $u.AbsolutePath | Should -Be "$($script:Authority)/authorize"
        $q = Get-UrlQuery $hook.Seen.Url
        $q['client_id'] | Should -Be $script:ClientId
        $q['response_type'] | Should -Be 'code'
        $q['redirect_uri'] | Should -Match '^http://localhost:\d+/$'
        $q['scope'] | Should -BeExactly "api://$($script:AppId)/preflight.run api://$($script:AppId)/signoff.use offline_access"
        $q['code_challenge_method'] | Should -Be 'S256'
        $q['code_challenge'] | Should -Match '^[A-Za-z0-9_-]{43}$'
        $q['state'] | Should -Match '^[A-Za-z0-9_-]{20,}$'
    }

    It 'entra_defaults_are_the_g5a_app (manifest client ID, authority and scopes)' {
        $m = Import-PowerShellDataFile (Join-Path $script:ModuleDir 'ScriptPreflight.ChangeControl.psd1')
        $c = $m.PrivateData.ChangeControl
        $c.EntraClientId | Should -BeExactly '592d352d-f13b-405f-a4a5-c26d6640d824'
        $c.EntraAuthority | Should -BeExactly 'https://login.microsoftonline.com/organizations'
        @($c.EntraScopes) | Should -Be @("api://$($script:AppId)/preflight.run", "api://$($script:AppId)/signoff.use")
        # the freshly imported module uses them with no override: device code request goes to /organizations with the G5a client
        Import-SPModuleForTest
        $dev = New-FakeResponse -Body @{ device_code = 'DEV'; user_code = 'ABCD-EFGH'; verification_uri = 'https://microsoft.com/devicelogin'; expires_in = 900; interval = 5 }
        $fake = New-FakeTransport -Routes @{ "POST $($script:Authority)/devicecode" = $dev; "POST $($script:Authority)/token" = (New-TokenResponse); 'GET /auth/me' = (New-MeResponse) }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none
        [void](Connect-ScriptPreflight -DeviceCode -NoPersist 6>$null)
        $first = ConvertFrom-FormBody $fake.Log[0].Body
        ([uri]$fake.Log[0].Uri).AbsoluteUri | Should -Be 'https://login.microsoftonline.com/organizations/oauth2/v2.0/devicecode'
        $first['client_id'] | Should -BeExactly '592d352d-f13b-405f-a4a5-c26d6640d824'
        $first['scope'] | Should -BeExactly "api://$($script:AppId)/preflight.run api://$($script:AppId)/signoff.use offline_access"
    }

    It 'entra_authority_and_scopes_overridable_by_config (sign-in host only)' {
        Invoke-InSPModule -ScriptBlock { param($p) $c = $script:SPManifest.PrivateData.ChangeControl; $c.EntraAuthority = 'https://login.microsoftonline.com/0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d/'; $c.EntraScopes = @("api://$($c.ApiAppId)/signoff.use") }
        $tenantPath = '/0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d/oauth2/v2.0'
        $fake = New-FakeTransport -Routes @{ "POST $tenantPath/token" = (New-TokenResponse); 'GET /auth/me' = (New-MeResponse) }
        $hook = New-AuthorizeHook
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none
        Set-AuthorizeHook $hook.Hook
        [void](Connect-ScriptPreflight -Entra -NoPersist 6>$null)
        ([uri]$hook.Seen.Url).AbsolutePath | Should -Be "$tenantPath/authorize"
        (Get-UrlQuery $hook.Seen.Url)['scope'] | Should -BeExactly "api://$($script:AppId)/signoff.use offline_access"
        # an authority on any other host, scheme or shape is refused before any call or browser
        foreach ($bad in 'https://login.example.net/organizations', 'http://login.microsoftonline.com/organizations', 'https://login.microsoftonline.com:8443/organizations', 'https://login.microsoftonline.com/a/b', 'https://user@login.microsoftonline.com/organizations') {
            Invoke-InSPModule -Parameters @{ a = $bad } -ScriptBlock { param($p) $script:SPManifest.PrivateData.ChangeControl.EntraAuthority = $p.a }
            $fake2 = New-FakeTransport -Routes @{}
            $hook2 = New-AuthorizeHook
            Initialize-SPTestState -Fake $fake2 -TestClock $script:Clock -StoreRoot $script:Store -Session none
            Set-AuthorizeHook $hook2.Hook
            { Connect-ScriptPreflight -Entra -NoPersist 6>$null } | Should -Throw -ErrorId 'host_not_allowed' -Because $bad
            { Connect-ScriptPreflight -DeviceCode -NoPersist 6>$null } | Should -Throw -ErrorId 'host_not_allowed' -Because $bad
            $fake2.Log.Count | Should -Be 0
            $hook2.Seen.Calls | Should -Be 0
        }
    }

    It 'entra_token_request_has_verifier_for_the_challenge_and_no_secret' {
        $fake = New-FakeTransport -Routes @{ "POST $($script:Authority)/token" = (New-TokenResponse); 'GET /auth/me' = (New-MeResponse) }
        $hook = New-AuthorizeHook
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none
        Set-AuthorizeHook $hook.Hook
        [void](Connect-ScriptPreflight -Entra -NoPersist 6>$null)
        $tok = $fake.Log | Where-Object { $_.Uri -like '*/token' } | Select-Object -First 1
        $tok.Headers['Content-Type'] | Should -Be 'application/x-www-form-urlencoded'
        $f = ConvertFrom-FormBody $tok.Body
        $f['grant_type'] | Should -Be 'authorization_code'
        $f['client_id'] | Should -Be $script:ClientId
        $f['code'] | Should -Be 'AUTHCODE-123'
        $f['redirect_uri'] | Should -Be $hook.Seen.Redirect
        $f.ContainsKey('client_secret') | Should -BeFalse
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $calc = [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($f['code_verifier']))).TrimEnd('=').Replace('+', '-').Replace('/', '_')
        $calc | Should -Be (Get-UrlQuery $hook.Seen.Url)['code_challenge']
        # the verifier is not in the authorize URL
        $hook.Seen.Url | Should -Not -Match ([regex]::Escape($f['code_verifier']))
    }

    It 'entra_state_mismatch_refused (no token request)' {
        $fake = New-FakeTransport -Routes @{ "POST $($script:Authority)/token" = (New-TokenResponse); 'GET /auth/me' = (New-MeResponse) }
        $hook = New-AuthorizeHook -Mode badstate
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none
        Set-AuthorizeHook $hook.Hook
        { Connect-ScriptPreflight -Entra -NoPersist 6>$null } | Should -Throw -ErrorId 'signin_failed'
        $fake.Log.Count | Should -Be 0
    }

    It 'entra_me_stores_workspace_and_role (R48)' {
        $fake = New-FakeTransport -Routes @{ "POST $($script:Authority)/token" = (New-TokenResponse); 'GET /auth/me' = (New-MeResponse) }
        $hook = New-AuthorizeHook
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none
        Set-AuthorizeHook $hook.Hook
        $s = Connect-ScriptPreflight -Entra -NoPersist 6>$null
        $s.Kind | Should -Be 'entra'
        $s.WorkspaceId | Should -Be $script:TestWs
        $s.Role | Should -Be 'admin'
        @($s.PSObject.Properties.Name) | Should -Not -Contain 'Token'
        $me = $fake.Log | Where-Object { $_.Uri -like '*/auth/me' }
        $me.Uri | Should -Be 'https://api.scriptpreflight.com/auth/me'
        $me.Headers['Authorization'] | Should -Be "Bearer $($script:Access1)"
        # later calls carry the workspace
        $f = Write-TestFile -Dir $TestDrive -Name 'en.ps1' -Bytes (ConvertTo-TestBytes "Get-Date`n")
        $fake.Routes['POST /signoff/check'] = (New-FakeResponse -Body @{ signedOff = $false; state = 'not_signed_off'; mode = 'warn' })
        Test-Preflighted -Path $f -Quiet | Should -Be 1
        $fake.Log[-1].Headers['x-workspace-id'] | Should -Be $script:TestWs
        $fake.Log[-1].Headers['Authorization'] | Should -Be "Bearer $($script:Access1)"
    }

    It 'entra_link_required_shows_link_url (nothing stored)' {
        $me = New-FakeResponse -Status 403 -Body @{ error = @{ code = 'link_required'; message = 'link' } }
        $fake = New-FakeTransport -Routes @{ "POST $($script:Authority)/token" = (New-TokenResponse); 'GET /auth/me' = $me }
        $hook = New-AuthorizeHook
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none
        Set-AuthorizeHook $hook.Hook
        $err = $null
        try { Connect-ScriptPreflight -Entra 6>$null } catch { $err = $_ }
        $err.FullyQualifiedErrorId | Should -Be 'link_required'
        $err.Exception.Message | Should -Match 'https://scriptpreflight\.com/app/connect-copilot'
        (Invoke-InSPModule -ScriptBlock { param($p) $null -eq $script:SPSession }) | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $script:Store 'session.json') | Should -BeFalse
    }

    It 'device_code_flow (pending, slow_down, then tokens)' {
        $dev = New-FakeResponse -Body @{ device_code = 'DEVCODE-XYZ'; user_code = 'ABCD-1234'; verification_uri = 'https://login.microsoftonline.com/common/oauth2/deviceauth'; expires_in = 900; interval = 5 }
        $pending = New-FakeResponse -Status 400 -Body @{ error = 'authorization_pending' }
        $slow = New-FakeResponse -Status 400 -Body @{ error = 'slow_down' }
        $fake = New-FakeTransport -Routes @{
            "POST $($script:Authority)/devicecode" = $dev
            "POST $($script:Authority)/token"      = @($pending, $slow, (New-TokenResponse))
            'GET /auth/me'                         = (New-MeResponse)
        }
        $hook = New-AuthorizeHook
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none
        Set-AuthorizeHook $hook.Hook
        $s = Connect-ScriptPreflight -DeviceCode -NoPersist -InformationVariable info 6>$null
        $s.Kind | Should -Be 'entra'
        $hook.Seen.Calls | Should -Be 0
        ($info | Out-String) | Should -Match 'ABCD-1234'
        $dcall = $fake.Log | Where-Object { $_.Uri -like '*/devicecode' }
        $f = ConvertFrom-FormBody $dcall.Body
        $f['client_id'] | Should -Be $script:ClientId
        $f['scope'] | Should -BeExactly "api://$($script:AppId)/preflight.run api://$($script:AppId)/signoff.use offline_access"
        $polls = @($fake.Log | Where-Object { $_.Uri -like '*/token' })
        $polls.Count | Should -Be 3
        (ConvertFrom-FormBody $polls[0].Body)['grant_type'] | Should -Be 'urn:ietf:params:oauth:grant-type:device_code'
        (ConvertFrom-FormBody $polls[0].Body)['device_code'] | Should -Be 'DEVCODE-XYZ'
        # waits: 5 s, 5 s, then 10 s after slow_down = 20 s on the fake clock
        $script:Clock.State.Now | Should -Be ([datetime]::new(2026, 12, 14, 10, 0, 20, [DateTimeKind]::Utc))
    }

    It 'device_code_expired_and_declined_are_errors' {
        $dev = New-FakeResponse -Body @{ device_code = 'D'; user_code = 'U'; verification_uri = 'https://login.microsoftonline.com/common/oauth2/deviceauth'; expires_in = 900; interval = 5 }
        foreach ($case in @(@{ e = 'expired_token'; id = 'signin_expired' }, @{ e = 'authorization_declined'; id = 'signin_declined' }, @{ e = 'bad_verification_code'; id = 'signin_failed' })) {
            $fake = New-FakeTransport -Routes @{ "POST $($script:Authority)/devicecode" = $dev; "POST $($script:Authority)/token" = (New-FakeResponse -Status 400 -Body @{ error = $case.e }) }
            Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none
            { Connect-ScriptPreflight -DeviceCode -NoPersist 6>$null } | Should -Throw -ErrorId $case.id
        }
    }

    It 'device_code_gives_up_at_expiry' {
        $dev = New-FakeResponse -Body @{ device_code = 'D'; user_code = 'U'; verification_uri = 'https://login.microsoftonline.com/common/oauth2/deviceauth'; expires_in = 20; interval = 5 }
        $fake = New-FakeTransport -Routes @{ "POST $($script:Authority)/devicecode" = $dev; "POST $($script:Authority)/token" = (New-FakeResponse -Status 400 -Body @{ error = 'authorization_pending' }) }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none
        { Connect-ScriptPreflight -DeviceCode -NoPersist 6>$null } | Should -Throw -ErrorId 'signin_expired'
        @($fake.Log | Where-Object { $_.Uri -like '*/token' }).Count | Should -BeLessOrEqual 5
    }

    It 'entra_refresh_on_expiry (new tokens used, rotated refresh token kept)' {
        $fake = New-FakeTransport -Routes @{
            "POST $($script:Authority)/token" = (New-TokenResponse -Access $script:Access2 -Refresh $script:Refresh2)
            'POST /signoff/check'             = (New-FakeResponse -Body @{ signedOff = $false; state = 'not_signed_off'; mode = 'warn' })
        }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none
        Invoke-InSPModule -Parameters @{ a = $script:Access1; r = $script:Refresh1; w = $script:TestWs } -ScriptBlock {
            param($p)
            $script:SPSession = [pscustomobject]@{ Kind = 'entra'; WorkspaceId = $p.w; Role = 'admin'; ExpiresAt = '2026-12-14T09:59:00Z'; Token = (ConvertTo-SPSecureString $p.a); RefreshToken = (ConvertTo-SPSecureString $p.r); Persist = $false }
        }
        $f = Write-TestFile -Dir $TestDrive -Name 'rf.ps1' -Bytes (ConvertTo-TestBytes "Get-Date`n")
        Test-Preflighted -Path $f -Quiet | Should -Be 1
        $tok = $fake.Log[0]
        $tok.Uri | Should -BeLike 'https://login.microsoftonline.com/*/token'
        $form = ConvertFrom-FormBody $tok.Body
        $form['grant_type'] | Should -Be 'refresh_token'
        $form['refresh_token'] | Should -Be $script:Refresh1
        $form['client_id'] | Should -Be $script:ClientId
        $fake.Log[1].Headers['Authorization'] | Should -Be "Bearer $($script:Access2)"
        # a second call needs no refresh
        [void](Test-Preflighted -Path $f -Quiet)
        @($fake.Log | Where-Object { $_.Uri -like '*login*' }).Count | Should -Be 1
        # the next refresh uses the rotated refresh token
        $script:Clock.State.Now = $script:Clock.State.Now.AddHours(2)
        $fake.Routes["POST $($script:Authority)/token"] = (New-TokenResponse -Access 'a3' -Refresh 'r3')
        [void](Test-Preflighted -Path $f -Quiet)
        (ConvertFrom-FormBody (@($fake.Log | Where-Object { $_.Uri -like '*login*' })[1]).Body)['refresh_token'] | Should -Be $script:Refresh2
    }

    It 'entra_refresh_failure_is_no_session (exit 2, nothing sent to the API)' {
        $fake = New-FakeTransport -Routes @{ "POST $($script:Authority)/token" = (New-FakeResponse -Status 400 -Body @{ error = 'invalid_grant' }); 'POST /signoff/check' = (New-FakeResponse -Body @{ signedOff = $true; state = 'signed_off'; mode = 'warn' }) }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none
        Invoke-InSPModule -Parameters @{ a = $script:Access1; r = $script:Refresh1; w = $script:TestWs } -ScriptBlock {
            param($p)
            $script:SPSession = [pscustomobject]@{ Kind = 'entra'; WorkspaceId = $p.w; Role = 'admin'; ExpiresAt = '2026-12-14T09:59:00Z'; Token = (ConvertTo-SPSecureString $p.a); RefreshToken = (ConvertTo-SPSecureString $p.r); Persist = $false }
        }
        $f = Write-TestFile -Dir $TestDrive -Name 'rg.ps1' -Bytes (ConvertTo-TestBytes "Get-Date`n")
        Test-Preflighted -Path $f -Quiet | Should -Be 2
        @($fake.Log | Where-Object { $_.Uri -like '*api.scriptpreflight.com*' }).Count | Should -Be 0
        (Invoke-InSPModule -ScriptBlock { param($p) $null -eq $script:SPSession }) | Should -BeTrue
    }

    It 'entra_refresh_token_never_plain_on_disk (DPAPI, reloaded and refreshed later)' {
        $fake = New-FakeTransport -Routes @{ "POST $($script:Authority)/token" = @((New-TokenResponse), (New-TokenResponse -Access $script:Access2 -Refresh $script:Refresh2)); 'GET /auth/me' = (New-MeResponse); 'POST /signoff/check' = (New-FakeResponse -Body @{ signedOff = $false; state = 'not_signed_off'; mode = 'warn' }) }
        $hook = New-AuthorizeHook
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none
        Set-AuthorizeHook $hook.Hook
        [void](Connect-ScriptPreflight -Entra 6>$null)
        $text = if (Test-Path -LiteralPath $script:Store) { (Get-ChildItem -LiteralPath $script:Store -Recurse -File -Force | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }) -join "`n" } else { '' }
        $text | Should -Not -Match ([regex]::Escape($script:Refresh1))
        $text | Should -Not -Match ([regex]::Escape($script:Access1))
        if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
            $j = Get-Content -LiteralPath (Join-Path $script:Store 'session.json') -Raw | ConvertFrom-Json
            $j.kind | Should -Be 'entra'
            $j.token | Should -MatchExactly '^[0-9a-f]{100,}$'
            # a later process: memory empty, refresh token read back and used
            Invoke-InSPModule -ScriptBlock { param($p) $script:SPSession = $null }
            $f = Write-TestFile -Dir $TestDrive -Name 'rh.ps1' -Bytes (ConvertTo-TestBytes "Get-Date`n")
            Test-Preflighted -Path $f -Quiet | Should -Be 1
            $refresh = @($fake.Log | Where-Object { $_.Uri -like '*/token' })[1]
            (ConvertFrom-FormBody $refresh.Body)['refresh_token'] | Should -Be $script:Refresh1
            $j2 = Get-Content -LiteralPath (Join-Path $script:Store 'session.json') -Raw | ConvertFrom-Json
            $j2.token | Should -Not -Be $j.token
        }
        else { Test-Path -LiteralPath (Join-Path $script:Store 'session.json') | Should -BeFalse }
    }

    It 'login_host_only_in_sign_in (never for API calls, refused elsewhere)' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = (New-FakeResponse -Body @{ signedOff = $false; state = 'not_signed_off'; mode = 'warn' }) }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        { Invoke-InSPModule -ScriptBlock { param($p) Invoke-SPApi -Method GET -Path '/x' -BaseUrl 'https://login.microsoftonline.com' } } | Should -Throw -ErrorId 'host_not_allowed'
        { Invoke-InSPModule -ScriptBlock { param($p) Assert-SPHost -Uri 'https://login.microsoftonline.com/organizations/oauth2/v2.0/token' } } | Should -Throw -ErrorId 'host_not_allowed'
        { Invoke-InSPModule -ScriptBlock { param($p) Assert-SPHost -Uri 'https://evil.example.net/organizations/oauth2/v2.0/token' -ExtraHost 'login.microsoftonline.com' } } | Should -Throw -ErrorId 'host_not_allowed'
        $f = Write-TestFile -Dir $TestDrive -Name 'lh.ps1' -Bytes (ConvertTo-TestBytes "Get-Date`n")
        [void](Test-Preflighted -Path $f)
        foreach ($c in $fake.Log) { ([uri]$c.Uri).Host | Should -Be 'api.scriptpreflight.com' }
    }

    It 'loopback_listener_takes_one_request_then_closes (real listener on this machine only)' {
        $seen = @{ Redirect = $null; Client = $null; Task = $null }
        $open = {
            param([string]$Url)
            $q = @{}
            foreach ($pair in ([uri]$Url).Query.TrimStart('?').Split('&')) { $kv = $pair.Split('=', 2); $q[$kv[0]] = [Uri]::UnescapeDataString($kv[1]) }
            $seen.Redirect = $q['redirect_uri']
            Add-Type -AssemblyName System.Net.Http
            $seen.Client = [System.Net.Http.HttpClient]::new()
            $seen.Task = $seen.Client.GetAsync($q['redirect_uri'] + '?code=LOOPCODE&state=' + $q['state'])
        }.GetNewClosure()
        $fake = New-FakeTransport -Routes @{}
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none -OpenUrl $open
        $r = Invoke-InSPModule -ScriptBlock {
            param($p)
            Invoke-SPLoopbackAuthorize -TimeoutSec 20 -BuildUrl { param($redirect) 'https://login.microsoftonline.com/x/authorize?redirect_uri=' + [Uri]::EscapeDataString($redirect) + '&state=ST1' } 6>$null
        }
        $r.code | Should -Be 'LOOPCODE'
        $r.state | Should -Be 'ST1'
        $seen.Redirect | Should -Match '^http://localhost:\d+/$'
        [void]$seen.Task.Wait(10000)
        # closed: a second request to the same port fails
        $port = ([uri]$seen.Redirect).Port
        $tcp = [System.Net.Sockets.TcpClient]::new()
        $connected = $false
        try { $tcp.Connect([System.Net.IPAddress]::Loopback, $port); $connected = $true } catch { $connected = $false } finally { $tcp.Dispose() }
        $connected | Should -BeFalse
        $seen.Client.Dispose()
        $fake.Log.Count | Should -Be 0
    }
}

Describe 'Loopback listener (fix round 2)' {
    BeforeEach { $script:Clock = New-TestClock; $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N')) }
    BeforeAll { function Invoke-LoopbackProbe {
        param([string]$Tail, [string]$Expected = 'ST1')
        $seen = @{ Task = $null; Client = $null; Listeners = $null }
        $open = {
            param([string]$Url)
            $q = @{}
            foreach ($pair in ([uri]$Url).Query.TrimStart('?').Split('&')) { $kv = $pair.Split('=', 2); $q[$kv[0]] = [Uri]::UnescapeDataString($kv[1]) }
            $port = ([uri]$q['redirect_uri']).Port
            $seen.Listeners = @([System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() | Where-Object { $_.Port -eq $port } | ForEach-Object { $_.Address.ToString() })
            Add-Type -AssemblyName System.Net.Http
            $seen.Client = [System.Net.Http.HttpClient]::new()
            $seen.Task = $seen.Client.GetAsync($q['redirect_uri'] + '?' + $Tail)
        }.GetNewClosure()
        $fake = New-FakeTransport -Routes @{}
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none -OpenUrl $open
        $r = Invoke-InSPModule -Parameters @{ e = $Expected } -ScriptBlock {
            param($p)
            Invoke-SPLoopbackAuthorize -TimeoutSec 20 -ExpectedState $p.e -BuildUrl { param($redirect) 'https://x.invalid/a?redirect_uri=' + [Uri]::EscapeDataString($redirect) } 6>$null
        }
        $body = $seen.Task.Result.Content.ReadAsStringAsync().Result
        $seen.Client.Dispose()
        [pscustomobject]@{ Result = $r; Body = $body; Listeners = $seen.Listeners }
    } }

    It 'loopback_listener_binds_loopback_only' {
        $p = Invoke-LoopbackProbe -Tail 'code=C&state=ST1'
        @($p.Listeners).Count | Should -BeGreaterThan 0
        foreach ($a in $p.Listeners) { $a | Should -BeIn '127.0.0.1', '::1' }
    }

    It 'page_says_signed_in_only_on_success' {
        (Invoke-LoopbackProbe -Tail 'code=C&state=ST1').Body | Should -Match 'Signed in'
        foreach ($tail in 'code=C&state=WRONG', 'error=access_denied&state=ST1', 'state=ST1') {
            $b = (Invoke-LoopbackProbe -Tail $tail).Body
            $b | Should -Not -Match 'Signed in' -Because $tail
            $b | Should -Match 'did not complete' -Because $tail
        }
    }
}
