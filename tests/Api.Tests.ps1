BeforeAll {
    . $PSScriptRoot/_Guard.ps1
    . $PSScriptRoot/fixtures/FakeTransport.ps1
    Import-SPModuleForTest
}

Describe 'Sign-off check transport' {
    BeforeEach {
        $script:Clock = New-TestClock
        $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:File = Write-TestFile -Dir $TestDrive -Name 'api.ps1' -Bytes (ConvertTo-TestBytes "Write-Output 'synthetic'`n")
    }

    It 'check_body_is_hash_only' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = (New-FakeResponse -Body @{ signedOff = $false; state = 'not_signed_off'; mode = 'warn' }) }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        [void](Test-Preflighted -Path $script:File)
        $fake.Log.Count | Should -Be 1
        $call = $fake.Log[0]
        $call.Method | Should -Be 'POST'
        $call.Uri | Should -Be 'https://api.scriptpreflight.com/signoff/check'
        $o = $call.Body | ConvertFrom-Json
        @($o.PSObject.Properties.Name | Sort-Object) | Should -Be @('sha256', 'textSha256')
        $call.Body | Should -Not -Match 'api\.ps1'
        $call.Body | Should -Not -Match ([regex]::Escape($TestDrive))
        $call.Body | Should -Not -Match 'synthetic'
    }

    It 'timeout_2s_exit_2' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = 'sp_timeout' }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2
        $fake.Log[0].TimeoutMs | Should -Be 2000
    }

    It 'network_fault_exit_2' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = 'sp_network' }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2
    }

    It '429_exit_2_with_retry_after' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = (New-FakeResponse -Status 429 -Body @{ error = @{ code = 'rate_limited'; message = 'slow down' } } -Headers @{ 'Retry-After' = '7' }) }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2
        $r = Invoke-InSPModule -Parameters @{ s = $script:Sha1 } -ScriptBlock { param($p) Invoke-SPCheck -Sha256 $p.s }
        $r.state | Should -Be 'unreachable'
        $r.reason | Should -Be 'rate_limited'
        $r.retryAfter | Should -Be 7
    }

    It '5xx_and_503_exit_2' {
        foreach ($status in 500, 502, 503) {
            $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = (New-FakeResponse -Status $status -Body @{ error = @{ code = 'not_available'; message = 'off' } }) }
            Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
            Test-Preflighted -Path $script:File -Quiet | Should -Be 2 -Because "status $status"
            $r = Invoke-InSPModule -Parameters @{ s = $script:Sha1 } -ScriptBlock { param($p) Invoke-SPCheck -Sha256 $p.s }
            $r.reason | Should -Be 'server'
        }
    }

    It 'malformed_answer_exit_2' {
        foreach ($body in @('not json', '{}', '{"signedOff":true,"state":"bogus"}', '{"signedOff":true,"state":"not_signed_off"}', '{"state":"signed_off"}', '[]')) {
            $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = (New-FakeResponse -Status 200 -Body $body) }
            Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
            Test-Preflighted -Path $script:File -Quiet | Should -Be 2 -Because $body
        }
    }

    It 'unknown_answer_keys_ignored' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = (New-FakeResponse -Body @{ signedOff = $false; state = 'rejected'; mode = 'block'; extra = 'x' }) }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        Test-Preflighted -Path $script:File -Quiet | Should -Be 1
    }

    It 'error_code_read_from_envelope' {
        $fake = New-FakeTransport -Routes @{ 'POST /runs/x/outcome' = (New-FakeResponse -Status 409 -Body @{ error = @{ code = 'already_decided'; message = 'no' } }) }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $err = $null
        try { Invoke-InSPModule -Parameters @{} -ScriptBlock { param($p) Invoke-SPApi -Method POST -Path '/runs/x/outcome' -Body @{ a = 1 } } } catch { $err = $_ }
        $err.FullyQualifiedErrorId | Should -Be 'already_decided'
        $err.TargetObject.PSObject.TypeNames | Should -Contain 'ScriptPreflight.ApiError'
        $err.TargetObject.Status | Should -Be 409
        $err.TargetObject.Code | Should -Be 'already_decided'
    }

    It 'host_allowlist_refuses_other_hosts' {
        $fake = New-FakeTransport -Routes @{}
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        foreach ($base in 'https://evil.example.net', 'http://api.scriptpreflight.com', 'https://api.scriptpreflight.com.evil.net', 'https://user@api.scriptpreflight.com', 'https://api.scriptpreflight.com:8443') {
            { Invoke-InSPModule -Parameters @{ b = $base } -ScriptBlock { param($p) Invoke-SPApi -Method GET -Path '/x' -BaseUrl $p.b } } | Should -Throw -ErrorId 'host_not_allowed' -Because $base
        }
        $fake.Log.Count | Should -Be 0
        # The real transport enforces the same list before it would connect (the guard is lifted for this one call).
        $env:SPCC_NO_NETWORK = '0'
        try {
            { Invoke-InSPModule -Parameters @{} -ScriptBlock { param($p) Invoke-SPHttp -Method GET -Uri 'https://evil.example.net/x' -Headers @{} -Body '' -TimeoutMs 1000 } } | Should -Throw -ErrorId 'host_not_allowed'
        }
        finally { $env:SPCC_NO_NETWORK = '1' }
    }

    It 'user_agent_has_no_machine_detail' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = (New-FakeResponse -Body @{ signedOff = $false; state = 'not_signed_off'; mode = 'warn' }) }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        [void](Test-Preflighted -Path $script:File)
        $ua = $fake.Log[0].Headers['User-Agent']
        $ua | Should -Be 'ScriptPreflight.ChangeControl/0.1.0'
        foreach ($leak in $env:COMPUTERNAME, $env:USERNAME, $env:USERDOMAIN, [Environment]::OSVersion.VersionString) {
            if ($leak) { $ua | Should -Not -Match ([regex]::Escape($leak)) }
        }
    }

    It 'no_session_is_unreachable_and_sends_nothing' {
        $fake = New-FakeTransport -Routes @{}
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2
        $fake.Log.Count | Should -Be 0
    }

    It 'real_transport_fails_closed_under_guard' {
        # No fake installed: the default transport must refuse to connect while the guard is set.
        Import-SPModuleForTest
        Initialize-SPTestState -TestClock $script:Clock -StoreRoot $script:Store
        { Invoke-InSPModule -Parameters @{ s = $script:Sha1 } -ScriptBlock { param($p) Invoke-SPCheck -Sha256 $p.s } } | Should -Throw 'test_guard'
    }
}
