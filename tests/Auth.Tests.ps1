BeforeAll {
    . $PSScriptRoot/_Guard.ps1
    . $PSScriptRoot/fixtures/FakeTransport.ps1
    Import-SPModuleForTest
    $script:Code = 'ONE-TIME-code_1234'
    function New-ExchangeRoute {
        param([string]$Token = $script:TestToken, [string]$Ws = $script:TestWs, [string]$Role = 'analyst')
        New-FakeResponse -Body @{ token = $Token; workspaceId = $Ws; role = $Role; expiresAt = '2027-01-13T10:00:00Z' }
    }
    function New-BrowserHooks {
        param($Fake)
        $seen = @{ Urls = [System.Collections.Generic.List[string]]::new(); LogAtOpen = -1; Prompts = 0 }
        $open = { param([string]$Url) $seen.Urls.Add($Url); $seen.LogAtOpen = $Fake.Log.Count }.GetNewClosure()
        $read = { param([string]$Prompt) $seen.Prompts++; $s = [System.Security.SecureString]::new(); foreach ($c in 'ONE-TIME-code_1234'.ToCharArray()) { $s.AppendChar($c) }; $s }.GetNewClosure()
        [pscustomobject]@{ Seen = $seen; Open = $open; Read = $read }
    }
    function Get-StoreText {
        param([string]$Dir)
        if (-not (Test-Path -LiteralPath $Dir)) { return '' }
        (Get-ChildItem -LiteralPath $Dir -Recurse -File -Force | ForEach-Object { [System.IO.File]::ReadAllText($_.FullName) }) -join "`n"
    }
}

Describe 'Browser sign-in' {
    BeforeEach {
        $script:Clock = New-TestClock
        $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
    }

    It 'browser_signin_pkce_s256 (verifier never sent before the exchange)' {
        $fake = New-FakeTransport -Routes @{ 'POST /auth/exchange' = (New-ExchangeRoute) }
        $hooks = New-BrowserHooks -Fake $fake
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none -OpenUrl $hooks.Open -ReadSecret $hooks.Read
        [void](Connect-ScriptPreflight 6>$null)
        $hooks.Seen.Urls.Count | Should -Be 1
        $hooks.Seen.LogAtOpen | Should -Be 0
        $url = $hooks.Seen.Urls[0]
        $url | Should -Match '^https://scriptpreflight\.com/app/connect-editor\?client=powershell&challenge=[A-Za-z0-9_-]{43}$'
        $challenge = ($url -split 'challenge=')[1]
        $fake.Log.Count | Should -Be 1
        $call = $fake.Log[0]
        $call.Uri | Should -Be 'https://api.scriptpreflight.com/auth/exchange'
        $b = $call.Body | ConvertFrom-Json
        @($b.PSObject.Properties.Name | Sort-Object) | Should -Be @('code', 'verifier')
        $b.code | Should -Be $script:Code
        $b.verifier.Length | Should -Be 43
        $url | Should -Not -Match ([regex]::Escape($b.verifier))
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $expected = [Convert]::ToBase64String($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($b.verifier))).TrimEnd('=').Replace('+', '-').Replace('/', '_')
        $challenge | Should -Be $expected
        $call.Headers.ContainsKey('Authorization') | Should -BeFalse
    }

    It 'exchange_stores_workspace_and_role (R48)' {
        $fake = New-FakeTransport -Routes @{ 'POST /auth/exchange' = (New-ExchangeRoute -Role 'analyst') }
        $hooks = New-BrowserHooks -Fake $fake
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none -OpenUrl $hooks.Open -ReadSecret $hooks.Read
        $s = Connect-ScriptPreflight -NoPersist 6>$null
        $s.PSObject.TypeNames | Should -Contain 'ScriptPreflight.Session'
        $s.Kind | Should -Be 'client_token'
        $s.WorkspaceId | Should -Be $script:TestWs
        $s.Role | Should -Be 'analyst'
        $s.ExpiresAt | Should -Match '^2027-01-13T10:00:00'
        @($s.PSObject.Properties.Name) | Should -Not -Contain 'Token'
        $mem = Invoke-InSPModule -ScriptBlock { param($p) $script:SPSession.WorkspaceId + '|' + $script:SPSession.Role }
        $mem | Should -Be "$($script:TestWs)|analyst"
        Test-Path -LiteralPath (Join-Path $script:Store 'session.json') | Should -BeFalse
    }

    It 'exchange_malformed_or_refused_stores_nothing' {
        foreach ($route in @((New-ExchangeRoute -Token 'sct_short'), (New-ExchangeRoute -Ws 'nope'), (New-FakeResponse -Status 400 -Body @{ error = @{ code = 'invalid_input'; message = 'x' } }))) {
            $fake = New-FakeTransport -Routes @{ 'POST /auth/exchange' = $route }
            $hooks = New-BrowserHooks -Fake $fake
            Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none -OpenUrl $hooks.Open -ReadSecret $hooks.Read
            { Connect-ScriptPreflight 6>$null } | Should -Throw
            (Invoke-InSPModule -ScriptBlock { param($p) $null -eq $script:SPSession }) | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $script:Store 'session.json') | Should -BeFalse
        }
    }

    It 'bad_code_format_refused_before_any_call' {
        $fake = New-FakeTransport -Routes @{ 'POST /auth/exchange' = (New-ExchangeRoute) }
        $read = { param([string]$Prompt) $s = [System.Security.SecureString]::new(); foreach ($c in 'bad code!'.ToCharArray()) { $s.AppendChar($c) }; $s }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none -OpenUrl { param($u) } -ReadSecret $read
        { Connect-ScriptPreflight 6>$null } | Should -Throw -ErrorId 'invalid_input'
        $fake.Log.Count | Should -Be 0
    }

    It 'entra_not_configured_points_to_browser (only when the configured client ID is emptied)' {
        $fake = New-FakeTransport -Routes @{}
        $hooks = New-BrowserHooks -Fake $fake
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none -OpenUrl $hooks.Open -ReadSecret $hooks.Read
        $default = Invoke-InSPModule -ScriptBlock { param($p) $script:SPManifest.PrivateData.ChangeControl.EntraClientId }
        $default | Should -Be '592d352d-f13b-405f-a4a5-c26d6640d824'
        Invoke-InSPModule -ScriptBlock { param($p) $script:SPManifest.PrivateData.ChangeControl.EntraClientId = '' }
        try {
            foreach ($sw in @{ Entra = $true }, @{ DeviceCode = $true }) {
                $err = $null
                try { Connect-ScriptPreflight @sw } catch { $err = $_ }
                $err.FullyQualifiedErrorId | Should -Be 'entra_not_configured'
                $err.Exception.Message | Should -Match 'Connect-ScriptPreflight'
                $err.Exception.Message | Should -Match 'browser'
            }
        }
        finally { Invoke-InSPModule -Parameters @{ id = $default } -ScriptBlock { param($p) $script:SPManifest.PrivateData.ChangeControl.EntraClientId = $p.id } }
        # Switched off: no connection, no browser and no prompt.
        $fake.Log.Count | Should -Be 0
        $hooks.Seen.Urls.Count | Should -Be 0
        $hooks.Seen.Prompts | Should -Be 0
    }

    It 'link_required_shows_link_url (check answer)' {
        $f = Write-TestFile -Dir $TestDrive -Name 'lr.ps1' -Bytes (ConvertTo-TestBytes "Get-Date`n")
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = (New-FakeResponse -Status 403 -Body @{ error = @{ code = 'link_required'; message = 'link' } }) }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        Test-Preflighted -Path $f -Quiet -WarningVariable w -WarningAction SilentlyContinue | Should -Be 2
        ($w -join ' ') | Should -Match 'https://scriptpreflight\.com/app/connect-copilot'
    }
}

Describe 'Check key' {
    BeforeEach {
        $script:Clock = New-TestClock
        $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
    }

    It 'check_key_format_refused_locally' {
        $fake = New-FakeTransport -Routes @{}
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none
        foreach ($bad in 'sck_short', ('sck_' + ('a' * 41)), ('xck_' + ('a' * 40)), ('sck_' + ('a' * 39) + '!'), 'x') {
            $secure = [System.Security.SecureString]::new()
            foreach ($c in $bad.ToCharArray()) { $secure.AppendChar($c) }
            { Connect-ScriptPreflight -CheckKey $secure } | Should -Throw -ErrorId 'invalid_input' -Because $bad
        }
        (Invoke-InSPModule -ScriptBlock { param($p) $null -eq $script:SPSession }) | Should -BeTrue
        $fake.Log.Count | Should -Be 0
    }

    It 'check_key_never_written_to_disk' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = (New-FakeResponse -Body @{ signedOff = $false; state = 'not_signed_off'; mode = 'block' }) }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none
        $secure = [System.Security.SecureString]::new()
        foreach ($c in $script:TestCheckKey.ToCharArray()) { $secure.AppendChar($c) }
        $s = Connect-ScriptPreflight -CheckKey $secure
        $s.Kind | Should -Be 'check_key'
        $f = Write-TestFile -Dir $TestDrive -Name 'ck.ps1' -Bytes (ConvertTo-TestBytes "Get-Date`n")
        Test-Preflighted -Path $f -Quiet | Should -Be 1
        $fake.Log[0].Headers['Authorization'] | Should -Be "Bearer $($script:TestCheckKey)"
        Get-StoreText -Dir $script:Store | Should -Not -Match 'sck_'
        Test-Path -LiteralPath (Join-Path $script:Store 'session.json') | Should -BeFalse
        # nothing under the test drive holds the key either
        (Get-ChildItem -LiteralPath $TestDrive -Recurse -File -Force | ForEach-Object { [System.IO.File]::ReadAllText($_.FullName) }) -join '' | Should -Not -Match ([regex]::Escape($script:TestCheckKey))
    }
}

Describe 'Session and workspace' {
    BeforeEach {
        $script:Clock = New-TestClock
        $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:File = Write-TestFile -Dir $TestDrive -Name 'ws.ps1' -Bytes (ConvertTo-TestBytes "Get-Date`n")
    }

    It 'x_workspace_id_from_session' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = (New-FakeResponse -Body @{ signedOff = $false; state = 'not_signed_off'; mode = 'warn' }) }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        [void](Test-Preflighted -Path $script:File -Quiet)
        $fake.Log[0].Headers['x-workspace-id'] | Should -Be $script:TestWs
        $fake.Log[0].Headers['Authorization'] | Should -Be "Bearer $($script:TestToken)"
        # another session sends its own workspace, never the first one
        Invoke-InSPModule -Parameters @{ w = '99999999-8888-4777-8666-555555555555' } -ScriptBlock { param($p) $script:SPSession.WorkspaceId = $p.w }
        [void](Test-Preflighted -Path $script:File -Quiet)
        $fake.Log[1].Headers['x-workspace-id'] | Should -Be '99999999-8888-4777-8666-555555555555'
        # a check key has no workspace header
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session check_key
        [void](Test-Preflighted -Path $script:File -Quiet)
        $fake.Log[2].Headers.ContainsKey('x-workspace-id') | Should -BeFalse
    }

    It 'expired_session_is_no_session' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = (New-FakeResponse -Body @{ signedOff = $false; state = 'not_signed_off'; mode = 'warn' }) }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        Invoke-InSPModule -ScriptBlock { param($p) $script:SPSession.ExpiresAt = '2026-12-14T09:59:00Z' }
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2
        $fake.Log.Count | Should -Be 0
    }

    It 'token_never_plain_on_disk' {
        $fake = New-FakeTransport -Routes @{ 'POST /auth/exchange' = (New-ExchangeRoute) }
        $hooks = New-BrowserHooks -Fake $fake
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none -OpenUrl $hooks.Open -ReadSecret $hooks.Read
        [void](Connect-ScriptPreflight 6>$null)
        $text = Get-StoreText -Dir $script:Store
        $text | Should -Not -Match ([regex]::Escape($script:TestToken))
        $text | Should -Not -Match 'sct_'
        if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
            $j = Get-Content -LiteralPath (Join-Path $script:Store 'session.json') -Raw | ConvertFrom-Json
            $j.token.Length | Should -BeGreaterThan 100
            $j.token | Should -MatchExactly '^[0-9a-f]+$'
            # a later process can read the session back (same user)
            Invoke-InSPModule -ScriptBlock { param($p) $script:SPSession = $null }
            $fake.Routes['POST /signoff/check'] = (New-FakeResponse -Body @{ signedOff = $false; state = 'not_signed_off'; mode = 'warn' })
            [void](Test-Preflighted -Path $script:File -Quiet)
            $fake.Log[-1].Headers['Authorization'] | Should -Be "Bearer $($script:TestToken)"
            # the folder is current-user only: inheritance off
            (Get-Acl -LiteralPath $script:Store).AreAccessRulesProtected | Should -BeTrue
        }
        else {
            Test-Path -LiteralPath (Join-Path $script:Store 'session.json') | Should -BeFalse
        }
    }

    It 'disconnect_revokes_and_deletes' {
        $fake = New-FakeTransport -Routes @{ 'POST /auth/exchange' = (New-ExchangeRoute); 'DELETE /auth/tokens' = (New-FakeResponse -Status 200 -Body @{ revoked = $true }) }
        $hooks = New-BrowserHooks -Fake $fake
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none -OpenUrl $hooks.Open -ReadSecret $hooks.Read
        [void](Connect-ScriptPreflight 6>$null)
        $r = Disconnect-ScriptPreflight
        $r.Revoked | Should -BeTrue
        $r.LocalDeleted | Should -BeTrue
        $del = @($fake.Log | Where-Object { $_.Method -eq 'DELETE' })
        $del.Count | Should -Be 1
        $del[0].Headers['Authorization'] | Should -Be "Bearer $($script:TestToken)"
        Test-Path -LiteralPath (Join-Path $script:Store 'session.json') | Should -BeFalse
        (Invoke-InSPModule -ScriptBlock { param($p) $null -eq (Get-SPSession) }) | Should -BeTrue
        # a second call is quiet: nothing to revoke
        $again = Disconnect-ScriptPreflight
        $again.WasConnected | Should -BeFalse
        @($fake.Log | Where-Object { $_.Method -eq 'DELETE' }).Count | Should -Be 1
    }

    It 'disconnect_failed_revoke_still_deletes_locally' {
        $fake = New-FakeTransport -Routes @{ 'POST /auth/exchange' = (New-ExchangeRoute); 'DELETE /auth/tokens' = (New-FakeResponse -Status 500 -Body @{ error = @{ code = 'temporarily_unavailable'; message = 'x' } }) }
        $hooks = New-BrowserHooks -Fake $fake
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none -OpenUrl $hooks.Open -ReadSecret $hooks.Read
        [void](Connect-ScriptPreflight 6>$null)
        $r = Disconnect-ScriptPreflight -WarningVariable w -WarningAction SilentlyContinue
        $r.Revoked | Should -BeFalse
        $r.LocalDeleted | Should -BeTrue
        ($w -join ' ') | Should -Match 'removed anyway'
        Test-Path -LiteralPath (Join-Path $script:Store 'session.json') | Should -BeFalse
        (Invoke-InSPModule -ScriptBlock { param($p) $null -eq (Get-SPSession) }) | Should -BeTrue
    }

    It 'disconnect_check_key_forgets_key_without_a_call' {
        $fake = New-FakeTransport -Routes @{}
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session check_key
        $r = Disconnect-ScriptPreflight
        $r.LocalDeleted | Should -BeTrue
        $fake.Log.Count | Should -Be 0
        (Invoke-InSPModule -ScriptBlock { param($p) $null -eq (Get-SPSession) }) | Should -BeTrue
    }
}
