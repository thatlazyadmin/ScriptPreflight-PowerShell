BeforeAll {
    . $PSScriptRoot/_Guard.ps1
    . $PSScriptRoot/fixtures/FakeTransport.ps1
    Import-SPModuleForTest

    function ConvertTo-B64Url([byte[]]$b) { [Convert]::ToBase64String($b).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
    function New-TestKey {
        param([string]$Kid = 'k1')
        $ec = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        $p = $ec.ExportParameters($false)
        [pscustomobject]@{ Ec = $ec; Kid = $Kid; Jwk = [ordered]@{ kid = $Kid; kty = 'EC'; crv = 'P-256'; x = (ConvertTo-B64Url $p.Q.X); y = (ConvertTo-B64Url $p.Q.Y); alg = 'ES256'; use = 'sig' } }
    }
    function New-TestJws {
        param($Key, [hashtable]$Payload, [hashtable]$Header)
        if (-not $Header) { $Header = @{ alg = 'ES256'; typ = 'sp-signoff-receipt+jwt'; kid = $Key.Kid } }
        $h = ConvertTo-B64Url ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Header -Compress)))
        $p = ConvertTo-B64Url ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Payload -Compress)))
        $sig = $Key.Ec.SignData([Text.Encoding]::ASCII.GetBytes("$h.$p"), [System.Security.Cryptography.HashAlgorithmName]::SHA256)
        "$h.$p." + (ConvertTo-B64Url $sig)
    }
    function New-TestPayload {
        param([string]$Sha, [string]$Ws = $script:TestWs, [datetime]$Now, [int]$TtlSeconds = 86400)
        $iat = [DateTimeOffset]::new($Now).ToUnixTimeSeconds()
        @{ iss = 'https://scriptpreflight.com'; ws = $Ws; sha = $Sha; sid = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'; iat = [int]$iat; exp = [int]($iat + $TtlSeconds) }
    }
    function Test-ReceiptDirect {
        param($Jws, $Key, [datetime]$Now, [string]$Ws = $script:TestWs)
        Invoke-InSPModule -Parameters @{ j = $Jws; k = $Key.Jwk; n = $Now; w = $Ws } -ScriptBlock {
            param($p) Test-SPReceipt -Jws $p.j -Jwks ([pscustomobject]@{ keys = @([pscustomobject]$p.k) }) -Now $p.n -WorkspaceId $p.w
        }
    }
    function Get-ReceiptRoutes {
        param([string]$Jws, $KeysResponse)
        @{
            'POST /signoff/check'                               = @((New-FakeResponse -Body @{ signedOff = $true; state = 'signed_off'; mode = 'block'; signer = 'Ann Lee'; signedOffAt = '2026-12-01T10:00:00Z'; receipt = $Jws }), 'sp_timeout')
            'GET /.well-known/scriptpreflight-signoff-keys.json' = $KeysResponse
        }
    }
}

Describe 'Test-SPReceipt' {
    BeforeAll { $script:Now = [datetime]::new(2026, 12, 14, 10, 0, 0, [DateTimeKind]::Utc); $script:Key = New-TestKey }

    It 'accepts_a_valid_receipt' {
        $jws = New-TestJws -Key $script:Key -Payload (New-TestPayload -Sha $script:Sha1 -Now $script:Now)
        $p = Test-ReceiptDirect -Jws $jws -Key $script:Key -Now $script:Now
        $p.sha | Should -Be $script:Sha1
        $p.ws | Should -Be $script:TestWs
    }

    It 'bad_signature_receipt_ignored' {
        $jws = New-TestJws -Key $script:Key -Payload (New-TestPayload -Sha $script:Sha1 -Now $script:Now)
        $other = New-TestKey -Kid 'k1'
        Test-ReceiptDirect -Jws $jws -Key $other -Now $script:Now | Should -BeNullOrEmpty
        $parts = $jws.Split('.')
        $tampered = "$($parts[0]).$($parts[1])." + ($parts[2].Substring(0, 40) + 'AAAA')
        Test-ReceiptDirect -Jws $tampered -Key $script:Key -Now $script:Now | Should -BeNullOrEmpty
        $payload2 = New-TestPayload -Sha ('f' * 64) -Now $script:Now
        $forged = ($parts[0] + '.' + (ConvertTo-B64Url ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $payload2 -Compress)))) + '.' + $parts[2])
        Test-ReceiptDirect -Jws $forged -Key $script:Key -Now $script:Now | Should -BeNullOrEmpty
    }

    It 'unknown_kid_ignored' {
        $jws = New-TestJws -Key $script:Key -Payload (New-TestPayload -Sha $script:Sha1 -Now $script:Now) -Header @{ alg = 'ES256'; typ = 'sp-signoff-receipt+jwt'; kid = 'other' }
        Test-ReceiptDirect -Jws $jws -Key $script:Key -Now $script:Now | Should -BeNullOrEmpty
    }

    It 'wrong_alg_typ_or_issuer_ignored' {
        $good = New-TestPayload -Sha $script:Sha1 -Now $script:Now
        foreach ($h in @{ alg = 'none'; typ = 'sp-signoff-receipt+jwt'; kid = 'k1' }, @{ alg = 'ES256'; typ = 'JWT'; kid = 'k1' }, @{ alg = 'HS256'; typ = 'sp-signoff-receipt+jwt'; kid = 'k1' }) {
            Test-ReceiptDirect -Jws (New-TestJws -Key $script:Key -Payload $good -Header $h) -Key $script:Key -Now $script:Now | Should -BeNullOrEmpty
        }
        $bad = New-TestPayload -Sha $script:Sha1 -Now $script:Now
        $bad.iss = 'https://example.net'
        Test-ReceiptDirect -Jws (New-TestJws -Key $script:Key -Payload $bad) -Key $script:Key -Now $script:Now | Should -BeNullOrEmpty
    }

    It 'expired_receipt_ignored' {
        $jws = New-TestJws -Key $script:Key -Payload (New-TestPayload -Sha $script:Sha1 -Now $script:Now -TtlSeconds 3600)
        Test-ReceiptDirect -Jws $jws -Key $script:Key -Now $script:Now.AddMinutes(59) | Should -Not -BeNullOrEmpty
        Test-ReceiptDirect -Jws $jws -Key $script:Key -Now $script:Now.AddMinutes(61) | Should -BeNullOrEmpty
        Test-ReceiptDirect -Jws $jws -Key $script:Key -Now $script:Now.AddMinutes(-10) | Should -BeNullOrEmpty
    }

    It 'cross_workspace_receipt_ignored (R43)' {
        $other = '99999999-8888-4777-8666-555555555555'
        $jws = New-TestJws -Key $script:Key -Payload (New-TestPayload -Sha $script:Sha1 -Now $script:Now -Ws $other)
        Test-ReceiptDirect -Jws $jws -Key $script:Key -Now $script:Now -Ws $script:TestWs | Should -BeNullOrEmpty
        Test-ReceiptDirect -Jws $jws -Key $script:Key -Now $script:Now -Ws $other | Should -Not -BeNullOrEmpty
        Test-ReceiptDirect -Jws $jws -Key $script:Key -Now $script:Now -Ws '' | Should -BeNullOrEmpty
    }
}

Describe 'Offline receipts in Test-Preflighted' {
    BeforeEach {
        $script:Clock = New-TestClock
        $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:Key = New-TestKey
        $script:File = Write-TestFile -Dir $TestDrive -Name 'rc.ps1' -Bytes (ConvertTo-TestBytes "Write-Output 'synthetic'`n")
        $script:Sha = (Get-PreflightHash -LiteralPath $script:File).ContentSha256
        $script:KeysResponse = New-FakeResponse -Body @{ keys = @($script:Key.Jwk) }
    }

    It 'offline_receipt_counts_as_signed_off' {
        $jws = New-TestJws -Key $script:Key -Payload (New-TestPayload -Sha $script:Sha -Now $script:Clock.State.Now)
        $fake = New-FakeTransport -Routes (Get-ReceiptRoutes $jws $script:KeysResponse)
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $first = Test-Preflighted -Path $script:File
        $first.Source | Should -Be 'online'
        $second = Test-Preflighted -Path $script:File
        $second.SignedOff | Should -BeTrue
        $second.Source | Should -Be 'receipt'
        $second.State | Should -Be 'signed_off'
        $second.Signer | Should -Be 'Ann Lee'
        # the key set came from scriptpreflight.com once and is cached
        @($fake.Log | Where-Object { $_.Uri -like '*well-known*' }).Count | Should -Be 1
        foreach ($c in $fake.Log) { ([uri]$c.Uri).Host | Should -BeIn 'api.scriptpreflight.com', 'scriptpreflight.com' }
    }

    It 'offline_receipt_exit_0_in_quiet_mode' {
        $jws = New-TestJws -Key $script:Key -Payload (New-TestPayload -Sha $script:Sha -Now $script:Clock.State.Now)
        $fake = New-FakeTransport -Routes (Get-ReceiptRoutes $jws $script:KeysResponse)
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        Test-Preflighted -Path $script:File -Quiet | Should -Be 0
        Test-Preflighted -Path $script:File -Quiet | Should -Be 0
    }

    It 'expired_receipt_ignored (offline)' {
        $jws = New-TestJws -Key $script:Key -Payload (New-TestPayload -Sha $script:Sha -Now $script:Clock.State.Now -TtlSeconds 3600)
        $fake = New-FakeTransport -Routes (Get-ReceiptRoutes $jws $script:KeysResponse)
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        [void](Test-Preflighted -Path $script:File)
        $script:Clock.State.Now = $script:Clock.State.Now.AddHours(2)
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2
    }

    It 'bad_signature_receipt_ignored (never stored)' {
        $other = New-TestKey
        $jws = New-TestJws -Key $other -Payload (New-TestPayload -Sha $script:Sha -Now $script:Clock.State.Now)
        $fake = New-FakeTransport -Routes (Get-ReceiptRoutes $jws $script:KeysResponse)
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        [void](Test-Preflighted -Path $script:File)
        Test-Path -LiteralPath (Join-Path $script:Store 'receipts.json') | Should -BeFalse
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2
    }

    It 'unknown_kid_ignored (offline)' {
        $jws = New-TestJws -Key $script:Key -Payload (New-TestPayload -Sha $script:Sha -Now $script:Clock.State.Now) -Header @{ alg = 'ES256'; typ = 'sp-signoff-receipt+jwt'; kid = 'unknown' }
        $fake = New-FakeTransport -Routes (Get-ReceiptRoutes $jws $script:KeysResponse)
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        [void](Test-Preflighted -Path $script:File)
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2
    }

    It 'cross_workspace_receipt_ignored (offline, R43)' {
        $jws = New-TestJws -Key $script:Key -Payload (New-TestPayload -Sha $script:Sha -Now $script:Clock.State.Now -Ws '99999999-8888-4777-8666-555555555555')
        $fake = New-FakeTransport -Routes (Get-ReceiptRoutes $jws $script:KeysResponse)
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        [void](Test-Preflighted -Path $script:File)
        # even a receipt written to the store by hand is ignored in this workspace
        Invoke-InSPModule -Parameters @{ s = $script:Sha; j = $jws; e = [int]([DateTimeOffset]::new($script:Clock.State.Now).ToUnixTimeSeconds() + 86400) } -ScriptBlock { param($p) Save-SPStoredReceipt -Sha256 $p.s -Jws $p.j -Exp $p.e }
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2
    }

    It 'receipt_for_another_hash_ignored' {
        $jws = New-TestJws -Key $script:Key -Payload (New-TestPayload -Sha $script:Sha1 -Now $script:Clock.State.Now)
        $fake = New-FakeTransport -Routes (Get-ReceiptRoutes $jws $script:KeysResponse)
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        [void](Test-Preflighted -Path $script:File)
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2
    }

    It 'receipt_off_with_NoReceipt' {
        $jws = New-TestJws -Key $script:Key -Payload (New-TestPayload -Sha $script:Sha -Now $script:Clock.State.Now)
        $fake = New-FakeTransport -Routes (Get-ReceiptRoutes $jws $script:KeysResponse)
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        [void](Test-Preflighted -Path $script:File -NoReceipt)
        Test-Path -LiteralPath (Join-Path $script:Store 'receipts.json') | Should -BeFalse
        # a receipt stored by an earlier run is not used with -NoReceipt either
        $fake2 = New-FakeTransport -Routes (Get-ReceiptRoutes $jws $script:KeysResponse)
        Initialize-SPTestState -Fake $fake2 -TestClock $script:Clock -StoreRoot $script:Store
        [void](Test-Preflighted -Path $script:File)
        Test-Preflighted -Path $script:File -Quiet -NoReceipt | Should -Be 2
        Test-Preflighted -Path $script:File -Quiet | Should -Be 0
    }

    It 'revoked_online_answer_drops_the_receipt' {
        $jws = New-TestJws -Key $script:Key -Payload (New-TestPayload -Sha $script:Sha -Now $script:Clock.State.Now)
        $routes = Get-ReceiptRoutes $jws $script:KeysResponse
        $routes['POST /signoff/check'] = @($routes['POST /signoff/check'][0], (New-FakeResponse -Body @{ signedOff = $false; state = 'revoked'; mode = 'warn' }), 'sp_timeout')
        $fake = New-FakeTransport -Routes $routes
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        [void](Test-Preflighted -Path $script:File)
        Test-Preflighted -Path $script:File -Quiet | Should -Be 1
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2
    }

    It 'check_key_session_ignores_receipts (no workspace to match)' {
        $jws = New-TestJws -Key $script:Key -Payload (New-TestPayload -Sha $script:Sha -Now $script:Clock.State.Now)
        $fake = New-FakeTransport -Routes (Get-ReceiptRoutes $jws $script:KeysResponse)
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session check_key
        [void](Test-Preflighted -Path $script:File)
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2
    }

    It 'receipts_pruned_and_capped_at_500' {
        $fake = New-FakeTransport -Routes @{}
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        (Invoke-InSPModule -ScriptBlock { param($p) $script:SPMaxReceipts }) | Should -Be 500
        $now = [int][DateTimeOffset]::new($script:Clock.State.Now).ToUnixTimeSeconds()
        Invoke-InSPModule -Parameters @{ now = $now } -ScriptBlock {
            param($p)
            $script:SPMaxReceipts = 5
            Save-SPStoredReceipt -Sha256 ('0' * 64) -Jws 'old' -Exp ($p.now - 10)
            for ($i = 1; $i -le 8; $i++) { Save-SPStoredReceipt -Sha256 (('{0:x8}' -f $i).PadLeft(64, '0')) -Jws 'j' -Exp ($p.now + 1000 + $i) }
        }
        $j = Get-Content -LiteralPath (Join-Path $script:Store 'receipts.json') -Raw | ConvertFrom-Json
        @($j.PSObject.Properties).Count | Should -Be 5
        $j.PSObject.Properties.Name | Should -Not -Contain ('0' * 64)
        # the latest-expiring ones are kept
        $j.PSObject.Properties.Name | Should -Contain (('{0:x8}' -f 8).PadLeft(64, '0'))
        $j.PSObject.Properties.Name | Should -Not -Contain (('{0:x8}' -f 1).PadLeft(64, '0'))
    }

    It 'key_set_cached_24h_and_stale_used_when_offline' {
        $fake = New-FakeTransport -Routes @{ 'GET /.well-known/scriptpreflight-signoff-keys.json' = @($script:KeysResponse, $script:KeysResponse, 'sp_network') }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $get = { Invoke-InSPModule -ScriptBlock { param($p) Get-SPKeySet } }
        @((& $get).keys).Count | Should -Be 1
        [void](& $get)
        $fake.Log.Count | Should -Be 1
        $script:Clock.State.Now = $script:Clock.State.Now.AddHours(25)
        [void](& $get)
        $fake.Log.Count | Should -Be 2
        $script:Clock.State.Now = $script:Clock.State.Now.AddHours(25)
        @((& $get).keys).Count | Should -Be 1
        $fake.Log.Count | Should -Be 3
    }
}

Describe 'Receipts only on timeout, network error and 429 (fix round 1)' {
    BeforeEach {
        $script:Clock = New-TestClock
        $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:Key = New-TestKey
        $script:File = Write-TestFile -Dir $TestDrive -Name 'rf.ps1' -Bytes (ConvertTo-TestBytes "Write-Output 'synthetic'`n")
        $script:Sha = (Get-PreflightHash -LiteralPath $script:File).ContentSha256
        $script:KeysResponse = New-FakeResponse -Body @{ keys = @($script:Key.Jwk) }
        function script:New-RefusalFake {
            param($Second)
            $jws = New-TestJws -Key $script:Key -Payload (New-TestPayload -Sha $script:Sha -Now $script:Clock.State.Now)
            $routes = Get-ReceiptRoutes $jws $script:KeysResponse
            $routes['POST /signoff/check'] = @($routes['POST /signoff/check'][0], $Second, 'sp_timeout')
            $fake = New-FakeTransport -Routes $routes
            Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
            [void](Test-Preflighted -Path $script:File)
            $fake
        }
        function script:Get-StoredReceiptCount {
            $p = Join-Path $script:Store 'receipts.json'
            if (-not (Test-Path -LiteralPath $p)) { return 0 }
            $j = Get-Content -LiteralPath $p -Raw | ConvertFrom-Json
            if ($null -eq $j) { return 0 }
            @($j.PSObject.Properties).Count
        }
    }

    It 'receipt_not_used_after_401' {
        [void](New-RefusalFake (New-FakeResponse -Status 401 -Body @{ error = @{ code = 'authentication_required'; message = 'x' } }))
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2
        Get-StoredReceiptCount | Should -Be 0
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2   # now a timeout: the receipt is gone
    }

    It 'receipt_not_used_after_403' {
        [void](New-RefusalFake (New-FakeResponse -Status 403 -Body @{ error = @{ code = 'membership_required'; message = 'x' } }))
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2
        Get-StoredReceiptCount | Should -Be 0
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2
    }

    It 'receipt_not_used_after_503_not_available' {
        [void](New-RefusalFake (New-FakeResponse -Status 503 -Body @{ error = @{ code = 'not_available'; message = 'x' } }))
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2
        Get-StoredReceiptCount | Should -Be 0
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2
    }

    It 'receipt_not_used_after_other_5xx (kept, not honoured)' {
        [void](New-RefusalFake (New-FakeResponse -Status 500 -Body @{ error = @{ code = 'internal'; message = 'x' } }))
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2
    }

    It 'receipt_used_on_timeout_and_429' {
        [void](New-RefusalFake (New-FakeResponse -Status 429 -Body @{ error = @{ code = 'rate_limited'; message = 'x' } } -Headers @{ 'Retry-After' = '3' }))
        $s = Test-Preflighted -Path $script:File
        $s.Source | Should -Be 'receipt'
        $s.SignedOff | Should -BeTrue
        Test-Preflighted -Path $script:File -Quiet | Should -Be 0   # timeout
        Get-StoredReceiptCount | Should -Be 1
    }

    It 'receipt_used_on_network_error' {
        [void](New-RefusalFake 'sp_network')
        Test-Preflighted -Path $script:File -Quiet | Should -Be 0
    }
}

Describe 'Entra refresh failures and receipts (fix round 2)' {
    BeforeEach {
        $script:Clock = New-TestClock
        $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:Key = New-TestKey
        $script:File = Write-TestFile -Dir $TestDrive -Name 'er.ps1' -Bytes (ConvertTo-TestBytes "Write-Output 'synthetic'`n")
        $script:Sha = (Get-PreflightHash -LiteralPath $script:File).ContentSha256
        $script:TokenPath = 'POST /organizations/oauth2/v2.0/token'
        Invoke-InSPModule -ScriptBlock { param($p) $script:SPManifest.PrivateData.ChangeControl.EntraClientId = 'cccccccc-1111-4222-8333-444444444444' }
        $jws = New-TestJws -Key $script:Key -Payload (New-TestPayload -Sha $script:Sha -Now $script:Clock.State.Now)
        $routes = Get-ReceiptRoutes $jws (New-FakeResponse -Body @{ keys = @($script:Key.Jwk) })
        $routes['POST /signoff/check'] = @($routes['POST /signoff/check'][0], (New-FakeResponse -Body @{ signedOff = $true; state = 'signed_off'; mode = 'warn' }))
        $script:Fake = New-FakeTransport -Routes $routes
        Initialize-SPTestState -Fake $script:Fake -TestClock $script:Clock -StoreRoot $script:Store
        [void](Test-Preflighted -Path $script:File)   # online: receipt stored
        # now an Entra session whose access token has expired
        Invoke-InSPModule -Parameters @{ w = $script:TestWs } -ScriptBlock {
            param($p)
            $script:SPSession = [pscustomobject]@{ Kind = 'entra'; WorkspaceId = $p.w; Role = 'admin'; ExpiresAt = '2026-12-14T09:00:00Z'; Token = (ConvertTo-SPSecureString 'old-access'); RefreshToken = (ConvertTo-SPSecureString 'old-refresh'); Persist = $false }
        }
        $script:Fake.Log.Clear()
    }
    AfterEach { Invoke-InSPModule -ScriptBlock { param($p) $script:SPManifest.PrivateData.ChangeControl.EntraClientId = '592d352d-f13b-405f-a4a5-c26d6640d824' } }

    It 'entra_refresh_network_failure_uses_receipts' {
        foreach ($fault in 'sp_network', 'sp_timeout') {
            $script:Fake.Routes[$script:TokenPath] = $fault
            Test-Preflighted -Path $script:File -Quiet | Should -Be 0 -Because $fault
            (Test-Path -LiteralPath (Join-Path $script:Store 'receipts.json')) | Should -BeTrue
            @($script:Fake.Log | Where-Object { $_.Uri -like '*api.scriptpreflight.com/signoff*' }).Count | Should -Be 0
        }
        (Test-Preflighted -Path $script:File).Source | Should -Be 'receipt'
    }

    It 'entra_refresh_invalid_grant_clears_receipts' {
        $script:Fake.Routes[$script:TokenPath] = (New-FakeResponse -Status 400 -Body @{ error = 'invalid_grant' })
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2
        (Test-Path -LiteralPath (Join-Path $script:Store 'receipts.json')) | Should -BeFalse
        (Invoke-InSPModule -ScriptBlock { param($p) $null -eq $script:SPSession }) | Should -BeTrue
    }

    It 'entra_refresh_408_and_429_are_network_not_refusal (session and receipts kept)' {
        foreach ($status in 408, 429) {
            $script:Fake.Routes[$script:TokenPath] = (New-FakeResponse -Status $status -Body @{ error = 'temporarily_unavailable' })
            Test-Preflighted -Path $script:File -Quiet | Should -Be 0 -Because "$status uses the receipt"
            (Invoke-InSPModule -ScriptBlock { param($p) $script:SPRefreshFault }) | Should -Be 'network' -Because $status
            (Test-Path -LiteralPath (Join-Path $script:Store 'receipts.json')) | Should -BeTrue -Because $status
            $s = Invoke-InSPModule -ScriptBlock { param($p) $script:SPSession }
            $s | Should -Not -BeNullOrEmpty -Because $status
            $s.Kind | Should -Be 'entra'
            @($script:Fake.Log | Where-Object { $_.Uri -like '*api.scriptpreflight.com/signoff*' }).Count | Should -Be 0
        }
        # every other 4xx stays a refusal
        $script:Fake.Routes[$script:TokenPath] = (New-FakeResponse -Status 401 -Body @{ error = 'invalid_client' })
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2
        (Invoke-InSPModule -ScriptBlock { param($p) $script:SPRefreshFault }) | Should -Be 'refused'
    }

    It 'entra_refresh_once_within_the_2s_budget' {
        $script:Fake.Routes[$script:TokenPath] = 'sp_timeout'
        [void](Test-Preflighted -Path $script:File -Quiet)
        $tok = @($script:Fake.Log | Where-Object { $_.Uri -like '*/token' })
        $tok.Count | Should -Be 1
        $tok[0].TimeoutMs | Should -BeLessOrEqual 2000
        # a successful refresh leaves the check its remaining time, never more than 2 s
        $script:Fake.Log.Clear()
        $script:Fake.Routes[$script:TokenPath] = (New-FakeResponse -Body @{ access_token = 'new-access'; refresh_token = 'new-refresh'; expires_in = 3600 })
        $script:Clock.State.Now = $script:Clock.State.Now.AddMinutes(1)
        [void](Test-Preflighted -Path $script:File -Quiet)
        $chk = @($script:Fake.Log | Where-Object { $_.Uri -like '*/signoff/check' })
        $chk.Count | Should -Be 1
        $chk[0].TimeoutMs | Should -BeLessOrEqual 2000
    }
}
