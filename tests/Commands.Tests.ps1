BeforeAll {
    . $PSScriptRoot/_Guard.ps1
    . $PSScriptRoot/fixtures/FakeTransport.ps1
    Import-SPModuleForTest
    $script:ScanId = '3f2b8c1e-5d4a-4e6b-9c7d-0a1b2c3d4e5f'
    $script:ReqId = '9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d'

    function New-TestReport {
        param([string]$Projection = 'full', $Findings = @(), $Locked = @())
        @{
            projection = $Projection; reportId = '7b6a5948-3d2c-4b1a-8f0e-9d8c7b6a5948'
            verdict = @{ riskBand = 'medium'; coverage = 'full' }
            findings = $Findings; lockedFindings = $Locked
        }
    }
    function New-TestFinding {
        param([string]$Rule, [string]$Severity = 'medium', [string]$Origin = 'deterministic', [int]$Line = 3)
        @{ id = "f-$Rule"; ruleId = $Rule; severity = $Severity; origin = $Origin; title = "Title $Rule"; summary = 'sum'; span = @{ lineStart = $Line; lineEnd = $Line + 1 } }
    }
    function New-PreflightRoutes {
        param($Report = (New-TestReport), [string]$Status = 'completed', [bool]$Replay = $false)
        @{
            'POST /checks'                = (New-FakeResponse -Status 201 -Body @{ scanId = $script:ScanId; contentSha256 = ('b' * 64); textSha256 = ('c' * 64); scriptBlockSha256 = ('d' * 64); replay = $Replay })
            "GET /checks/$($script:ScanId)" = (New-FakeResponse -Body @{ status = $Status; report = $Report; meta = @{ contentSha256 = ('b' * 64) } })
        }
    }
    function Get-PostBodies {
        param($Fake, [string]$Path)
        , @($Fake.Log | Where-Object { $_.Method -eq 'POST' -and ([uri]$_.Uri).AbsolutePath -eq $Path } | ForEach-Object { $_.Body | ConvertFrom-Json })
    }
}

Describe 'Test-Preflighted' {
    BeforeEach {
        $script:Clock = New-TestClock
        $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:File = Write-TestFile -Dir $TestDrive -Name 'cmd.ps1' -Bytes (ConvertTo-TestBytes "Write-Output 'synthetic'`n")
    }

    It 'test_preflighted_exit_codes' {
        $cases = @(
            @{ state = 'signed_off'; code = 0 }, @{ state = 'not_signed_off'; code = 1 }, @{ state = 'rejected'; code = 1 },
            @{ state = 'revoked'; code = 1 }, @{ state = 'expired'; code = 1 }, @{ state = 'emergency_open'; code = 1 }
        )
        foreach ($c in $cases) {
            $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = (New-FakeResponse -Body @{ signedOff = ($c.state -eq 'signed_off'); state = $c.state; mode = 'warn' }) }
            Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
            Test-Preflighted -Path $script:File -Quiet | Should -Be $c.code -Because $c.state
        }
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = 'sp_network' }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        Test-Preflighted -Path $script:File -Quiet | Should -Be 2
    }

    It 'test_preflighted_never_uploads (only POST /signoff/check)' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = @(
                (New-FakeResponse -Body @{ signedOff = $true; state = 'signed_off'; mode = 'warn'; signer = 'A B'; signedOffAt = '2026-12-01T10:00:00Z' }),
                (New-FakeResponse -Body @{ signedOff = $false; state = 'revoked'; mode = 'warn' }), 'sp_timeout') }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        1..3 | ForEach-Object { [void](Test-Preflighted -Path $script:File) }
        $fake.Log.Count | Should -Be 3
        @($fake.Log | ForEach-Object { "$($_.Method) $(([uri]$_.Uri).AbsolutePath)" } | Sort-Object -Unique) | Should -Be @('POST /signoff/check')
    }

    It 'test_preflighted_object_shape' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = (New-FakeResponse -Body @{
                    signedOff = $true; state = 'signed_off'; mode = 'block'; signoffId = 'so-1'; signer = ("Ann" + [char]0x202E + "Lee"); signerInitials = 'AL'
                    signedOffAt = '2026-12-01T10:00:00Z'; reportRef = 'RPT-1'; riskBand = 'low'; scriptOrigin = 'in_house' }) }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $s = Test-Preflighted -Path $script:File
        $s.PSObject.TypeNames | Should -Contain 'ScriptPreflight.SignoffStatus'
        @($s.PSObject.Properties.Name) | Should -Be @('Path', 'ContentSha256', 'TextSha256', 'SignedOff', 'State', 'SignoffId', 'Signer', 'SignerInitials', 'SignedOffAt', 'ReportRef', 'RiskBand', 'ScriptOrigin', 'Mode', 'Source', 'ChangedSinceSignoff', 'LineEndingsOnly')
        $s.SignedOff | Should -BeTrue
        $s.State | Should -Be 'signed_off'
        $s.Source | Should -Be 'online'
        $s.Mode | Should -Be 'block'
        $s.Signer | Should -Be 'Ann[U+202E]Lee'
        $s.SignedOffAt | Should -Match '^2026-12-01T10:00:00'
        $s.Path | Should -Be $script:File
        $s.ChangedSinceSignoff | Should -BeFalse
    }

    It 'one_byte_edit_changed_since_signoff' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = @(
                (New-FakeResponse -Body @{ signedOff = $true; state = 'signed_off'; mode = 'warn' }),
                (New-FakeResponse -Body @{ signedOff = $false; state = 'not_signed_off'; mode = 'warn' })) }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        (Test-Preflighted -Path $script:File).SignedOff | Should -BeTrue
        [System.IO.File]::WriteAllBytes($script:File, (ConvertTo-TestBytes "Write-Output 'synthetiX'`n"))
        $s = Test-Preflighted -Path $script:File
        $s.SignedOff | Should -BeFalse
        $s.ChangedSinceSignoff | Should -BeTrue
        $s.LineEndingsOnly | Should -BeFalse
    }

    It 'crlf_flip_line_endings_only' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = @(
                (New-FakeResponse -Body @{ signedOff = $true; state = 'signed_off'; mode = 'warn' }),
                (New-FakeResponse -Body @{ signedOff = $false; state = 'not_signed_off'; mode = 'warn' })) }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        [void](Test-Preflighted -Path $script:File)
        [System.IO.File]::WriteAllBytes($script:File, (ConvertTo-TestBytes "Write-Output 'synthetic'`r`n"))
        $s = Test-Preflighted -Path $script:File
        $s.ChangedSinceSignoff | Should -BeTrue
        $s.LineEndingsOnly | Should -BeTrue
    }

    It 'never_signed_off_is_not_changed' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = (New-FakeResponse -Body @{ signedOff = $false; state = 'not_signed_off'; mode = 'warn' }) }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $s = Test-Preflighted -Path $script:File
        $s.ChangedSinceSignoff | Should -BeFalse
        $s.State | Should -Be 'not_signed_off'
    }
}

Describe 'Invoke-Preflight' {
    BeforeEach {
        $script:Clock = New-TestClock
        $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:File = Write-TestFile -Dir $TestDrive -Name 'run.ps1' -Bytes (ConvertTo-TestBytes "Write-Output 'synthetic'`n")
    }

    It 'invoke_preflight_one_upload_per_hash' {
        $fake = New-FakeTransport -Routes (New-PreflightRoutes)
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $r = Invoke-Preflight -Path $script:File -Confirm:$false
        (Get-PostBodies $fake '/checks').Count | Should -Be 1
        $r.PSObject.TypeNames | Should -Contain 'ScriptPreflight.CheckResult'
        $r.ScanId | Should -Be $script:ScanId
        $r.Status | Should -Be 'completed'
        $r.RiskBand | Should -Be 'medium'
        $r.Coverage | Should -Be 'full'
        $body = (Get-PostBodies $fake '/checks')[0]
        $body.idempotencyKey | Should -Match '^sp-ps-[A-Za-z0-9_-]{43}$'
        $body.origin | Should -Be 'unknown'
        [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($body.contentBase64)) | Should -Be "Write-Output 'synthetic'`n"
        # a second run of the same file sends the same key, so the server replays the first scan
        [void](Invoke-Preflight -Path $script:File -Confirm:$false)
        $keys = @(Get-PostBodies $fake '/checks' | ForEach-Object { $_.idempotencyKey } | Sort-Object -Unique)
        $keys.Count | Should -Be 1
    }

    It 'invoke_preflight_key_covers_full_body' {
        $fake = New-FakeTransport -Routes (New-PreflightRoutes)
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        [void](Invoke-Preflight -Path $script:File -Confirm:$false)
        [void](Invoke-Preflight -Path $script:File -ScriptOrigin ai_generated -Confirm:$false)
        [void](Invoke-Preflight -Path $script:File -ScriptOrigin ai_generated -OriginTool claude -Confirm:$false)
        [void](Invoke-Preflight -Path $script:File -ScriptOrigin ai_generated -OriginTool claude -OriginNote 'draft' -Confirm:$false)
        [void](Invoke-Preflight -Path $script:File -TicketSystem jira -TicketId 'OPS-1' -Confirm:$false)
        [void](Invoke-Preflight -Path $script:File -Language powershell -Confirm:$false)
        $keys = @(Get-PostBodies $fake '/checks' | ForEach-Object { $_.idempotencyKey })
        $keys.Count | Should -Be 6
        @($keys | Sort-Object -Unique).Count | Should -Be 6
        $b = Get-PostBodies $fake '/checks'
        $b[2].originTool | Should -Be 'claude'
        $b[3].originNote | Should -Be 'draft'
        $b[4].ticket.system | Should -Be 'jira'
        $b[4].ticket.id | Should -Be 'OPS-1'
        $b[5].language | Should -Be 'powershell'
    }

    It 'invoke_preflight_key_is_the_same_on_every_edition (pinned)' {
        # The same pinned value must come out under Windows PowerShell 5.1 and PowerShell 7 (non-ASCII name, quote and backslash in a note).
        $leaf = 'caf' + [char]0xE9 + '.ps1'
        $key = Invoke-InSPModule -Parameters @{ leaf = $leaf } -ScriptBlock {
            param($p) Get-SPIdempotencyKey -Prefix 'sp-ps-' -Items @(('ab' * 32), $p.leaf, $null, 'ai_generated', 'claude', 'quote " and \ back', 'jira', 'OPS-1', 0)
        }
        $key | Should -BeExactly 'sp-ps-2WHaszuiQKFRloE1y2dtyvDem2G9tuaPIt1QTs_KrRo'
    }

    It 'invoke_preflight_retry_after_timeout_same_key' {
        $routes = New-PreflightRoutes
        $routes['POST /checks'] = @('sp_timeout', (New-FakeResponse -Status 201 -Body @{ scanId = $script:ScanId; replay = $true }))
        $fake = New-FakeTransport -Routes $routes
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        { Invoke-Preflight -Path $script:File -Confirm:$false } | Should -Throw -ErrorId 'timeout'
        $r = Invoke-Preflight -Path $script:File -Confirm:$false
        $r.Replay | Should -BeTrue
        $keys = @(Get-PostBodies $fake '/checks' | ForEach-Object { $_.idempotencyKey })
        $keys.Count | Should -Be 2
        $keys[0] | Should -Be $keys[1]
    }

    It 'invoke_preflight_oversize_refused_locally' {
        $fake = New-FakeTransport -Routes (New-PreflightRoutes)
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $big = Write-TestFile -Dir $TestDrive -Name 'big.ps1' -Bytes ([Text.Encoding]::ASCII.GetBytes(('A' * 204801)))
        { Invoke-Preflight -Path $big -Confirm:$false } | Should -Throw -ErrorId 'source_too_large'
        $fake.Log.Count | Should -Be 0
        $edge = Write-TestFile -Dir $TestDrive -Name 'edge.ps1' -Bytes ([Text.Encoding]::ASCII.GetBytes(('A' * 204800)))
        [void](Invoke-Preflight -Path $edge -Confirm:$false)
        (Get-PostBodies $fake '/checks').Count | Should -Be 1
    }

    It 'invoke_preflight_local_refusals_send_nothing' {
        $fake = New-FakeTransport -Routes (New-PreflightRoutes)
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        { Invoke-Preflight -Path $script:File -OriginTool claude -Confirm:$false } | Should -Throw -ErrorId 'invalid_input'
        { Invoke-Preflight -Path $script:File -ScriptOrigin in_house -OriginTool claude -Confirm:$false } | Should -Throw -ErrorId 'invalid_input'
        { Invoke-Preflight -Path $script:File -TicketSystem jira -Confirm:$false } | Should -Throw -ErrorId 'invalid_input'
        { Invoke-Preflight -Path $script:File -TicketId 'X-1' -Confirm:$false } | Should -Throw -ErrorId 'invalid_input'
        $fake.Log.Count | Should -Be 0
    }

    It 'invoke_preflight_sends_leaf_name_only' {
        $fake = New-FakeTransport -Routes (New-PreflightRoutes)
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        [void](Invoke-Preflight -Path $script:File -Confirm:$false)
        $raw = $fake.Log[0].Body
        ($raw | ConvertFrom-Json).fileName | Should -Be 'run.ps1'
        $raw | Should -Not -Match ([regex]::Escape((Split-Path $script:File -Parent).Replace('\', '\\')))
        $raw | Should -Not -Match ([regex]::Escape($TestDrive))
    }

    It 'invoke_preflight_whatif_uploads_nothing' {
        $fake = New-FakeTransport -Routes (New-PreflightRoutes)
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $r = Invoke-Preflight -Path $script:File -WhatIf
        $r | Should -BeNullOrEmpty
        $fake.Log.Count | Should -Be 0
    }

    It 'invoke_preflight_not_signed_in_sends_nothing' {
        $fake = New-FakeTransport -Routes (New-PreflightRoutes)
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none
        { Invoke-Preflight -Path $script:File -Confirm:$false } | Should -Throw -ErrorId 'not_signed_in'
        $fake.Log.Count | Should -Be 0
    }

    It 'invoke_preflight_trial_limited_projection_passthrough' {
        $locked = @(@{ id = 'l1'; ruleId = 'PS-001'; severity = 'high'; title = 'Locked title'; span = @{ lineStart = 2; lineEnd = 2 }; summary = 'what we found' })
        $fake = New-FakeTransport -Routes (New-PreflightRoutes -Report (New-TestReport -Projection 'trial' -Locked $locked))
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $r = Invoke-Preflight -Path $script:File -Confirm:$false
        $r.Projection | Should -Be 'trial'
        @($r.Findings).Count | Should -Be 1
        @($r.Findings[0].PSObject.Properties.Name) | Should -Be @('RuleId', 'Severity', 'LineStart', 'LineEnd', 'Title')
        $r.Findings[0].RuleId | Should -Be 'PS-001'
        $r.Findings[0].LineStart | Should -Be 2
    }

    It 'findings_deterministic_first' {
        $f = @((New-TestFinding 'AI-1' 'low' 'model' 1), (New-TestFinding 'DET-1' 'high' 'deterministic' 5), (New-TestFinding 'CAT-1' 'medium' 'catalogue' 9))
        $locked = @(@{ id = 'l1'; ruleId = 'LOCK-1'; severity = 'high'; title = 'T'; span = @{ lineStart = 1; lineEnd = 1 } })
        $fake = New-FakeTransport -Routes (New-PreflightRoutes -Report (New-TestReport -Findings $f -Locked $locked))
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $r = Invoke-Preflight -Path $script:File -Confirm:$false
        @($r.Findings | ForEach-Object { $_.RuleId }) | Should -Be @('DET-1', 'CAT-1', 'AI-1', 'LOCK-1')
        $r.Findings[0].Title | Should -Be 'Title DET-1'
    }

    It 'polls_every_2s_until_completed' {
        $routes = New-PreflightRoutes
        $done = (New-FakeResponse -Body @{ status = 'completed'; report = (New-TestReport); meta = @{} })
        $routes["GET /checks/$($script:ScanId)"] = @((New-FakeResponse -Body @{ status = 'queued'; report = $null; meta = @{} }), (New-FakeResponse -Status 503 -Body @{ error = @{ code = 'temporarily_unavailable'; message = 'x' } }), $done)
        $fake = New-FakeTransport -Routes $routes
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $r = Invoke-Preflight -Path $script:File -Confirm:$false
        $r.Status | Should -Be 'completed'
        $script:Clock.State.Now | Should -Be ([datetime]::new(2026, 12, 14, 10, 0, 4, [DateTimeKind]::Utc))
    }

    It 'poll_timeout_is_an_error_with_no_second_upload' {
        $routes = New-PreflightRoutes
        $routes["GET /checks/$($script:ScanId)"] = (New-FakeResponse -Body @{ status = 'queued'; report = $null; meta = @{} })
        $fake = New-FakeTransport -Routes $routes
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        { Invoke-Preflight -Path $script:File -TimeoutSec 10 -Confirm:$false } | Should -Throw -ErrorId 'timeout'
        (Get-PostBodies $fake '/checks').Count | Should -Be 1
    }

    It 'link_required_shows_link_url' {
        $fake = New-FakeTransport -Routes @{ 'POST /checks' = (New-FakeResponse -Status 403 -Body @{ error = @{ code = 'link_required'; message = 'link' } }) }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $err = $null
        try { Invoke-Preflight -Path $script:File -Confirm:$false } catch { $err = $_ }
        $err.FullyQualifiedErrorId | Should -Be 'link_required'
        $err.Exception.Message | Should -Match 'https://scriptpreflight\.com/app/connect-copilot'
    }

    It 'parallel_invoke_preflight_same_key (two runspaces, same file)' {
        $work = {
            param($repo, $file, $store, $scan)
            . (Join-Path $repo 'tests/_Guard.ps1')
            . (Join-Path $repo 'tests/fixtures/FakeTransport.ps1')
            Import-SPModuleForTest
            $routes = @{
                'POST /checks'     = (New-FakeResponse -Status 201 -Body @{ scanId = $scan; replay = $false })
                "GET /checks/$scan" = (New-FakeResponse -Body @{ status = 'completed'; report = @{ projection = 'full'; verdict = @{ riskBand = 'low'; coverage = 'full' }; findings = @(); lockedFindings = @() }; meta = @{} })
            }
            $fake = New-FakeTransport -Routes $routes
            Initialize-SPTestState -Fake $fake -StoreRoot $store
            [void](Invoke-Preflight -Path $file -Confirm:$false)
            ($fake.Log | Where-Object { $_.Method -eq 'POST' } | Select-Object -First 1).Body
        }
        $pool = @()
        foreach ($n in 1, 2) {
            $rs = [runspacefactory]::CreateRunspace()
            $rs.Open()
            $ps = [powershell]::Create()
            $ps.Runspace = $rs
            [void]$ps.AddScript($work.ToString()).AddArgument($script:RepoRoot).AddArgument($script:File).AddArgument((Join-Path $TestDrive "par$n")).AddArgument($script:ScanId)
            $pool += [pscustomobject]@{ Ps = $ps; Rs = $rs; Handle = $ps.BeginInvoke() }
        }
        $bodies = foreach ($p in $pool) {
            try { $p.Ps.EndInvoke($p.Handle) } finally { $p.Ps.Dispose(); $p.Rs.Dispose() }
        }
        $keys = @($bodies | ForEach-Object { ($_ | ConvertFrom-Json).idempotencyKey })
        $keys.Count | Should -Be 2
        $keys[0] | Should -Match '^sp-ps-'
        $keys[0] | Should -Be $keys[1]
    }
}

Describe 'Request-PreflightSignOff and Complete-PreflightRun' {
    BeforeEach {
        $script:Clock = New-TestClock
        $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:File = Write-TestFile -Dir $TestDrive -Name 'so.ps1' -Bytes (ConvertTo-TestBytes "Write-Output 'synthetic'`n")
        $script:RequestOk = (New-FakeResponse -Status 201 -Body @{
                requestId = $script:ReqId; scanId = $script:ScanId; contentSha256 = ('b' * 64); textSha256 = ('c' * 64); scriptBlockSha256 = $null
                hashBasis = 'file_bytes'; state = 'requested'; replay = $false; savedVersionId = $null; versionUnavailable = $true })
    }

    It 'request_signoff_channel_powershell_save_version_default' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/requests' = $script:RequestOk }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $r = Request-PreflightSignOff -ScanId $script:ScanId -TicketSystem jira -TicketId 'OPS-9' -Note 'please review'
        $b = (Get-PostBodies $fake '/signoff/requests')[0]
        $b.channel | Should -Be 'powershell'
        $b.saveVersion | Should -BeTrue
        $b.scanId | Should -Be $script:ScanId
        $b.ticket.system | Should -Be 'jira'
        $b.idempotencyKey | Should -Match '^[A-Za-z0-9_-]{16,128}$'
        $b.PSObject.Properties.Name | Should -Not -Contain 'contentBase64'
        $r.RequestId | Should -Be $script:ReqId
        $r.VersionUnavailable | Should -BeTrue
        $r.State | Should -Be 'requested'
        [void](Request-PreflightSignOff -ScanId $script:ScanId -NoSaveVersion)
        (Get-PostBodies $fake '/signoff/requests')[1].saveVersion | Should -BeFalse
    }

    It 'request_signoff_path_hash_mismatch_refused_locally' {
        $other = @{ status = 'completed'; report = $null; meta = @{ contentSha256 = ('e' * 64) } }
        $fake = New-FakeTransport -Routes @{ "GET /checks/$($script:ScanId)" = (New-FakeResponse -Body $other); 'POST /signoff/requests' = $script:RequestOk }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        { Request-PreflightSignOff -ScanId $script:ScanId -Path $script:File } | Should -Throw -ErrorId 'hash_mismatch'
        (Get-PostBodies $fake '/signoff/requests').Count | Should -Be 0
        # same content: the file is sent again, leaf name only
        $hash = (Get-PreflightHash -LiteralPath $script:File).ContentSha256
        $fake.Routes["GET /checks/$($script:ScanId)"] = (New-FakeResponse -Body @{ status = 'completed'; report = $null; meta = @{ contentSha256 = $hash } })
        [void](Request-PreflightSignOff -ScanId $script:ScanId -Path $script:File)
        $b = (Get-PostBodies $fake '/signoff/requests')[0]
        $b.fileName | Should -Be 'so.ps1'
        [Convert]::FromBase64String($b.contentBase64).Length | Should -BeGreaterThan 0
    }

    It 'request_signoff_note_over_500_refused' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/requests' = $script:RequestOk }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        { Request-PreflightSignOff -ScanId $script:ScanId -Note ('n' * 501) } | Should -Throw -ErrorId 'invalid_input'
        $fake.Log.Count | Should -Be 0
        [void](Request-PreflightSignOff -ScanId $script:ScanId -Note ('n' * 500))
        (Get-PostBodies $fake '/signoff/requests')[0].note.Length | Should -Be 500
    }

    It 'complete_run_already_decided_error' {
        $run = '4d3c2b1a-0f9e-4d8c-8b7a-6f5e4d3c2b1a'
        $fake = New-FakeTransport -Routes @{ "POST /runs/$run/outcome" = @((New-FakeResponse -Body @{ outcomeId = $script:ReqId; runId = $run; outcome = 'verified_yes'; replay = $false }), (New-FakeResponse -Status 409 -Body @{ error = @{ code = 'already_decided'; message = 'x' } })) }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $r = Complete-PreflightRun -RunId $run -Outcome verified_yes
        $r.Outcome | Should -Be 'verified_yes'
        $b = (Get-PostBodies $fake "/runs/$run/outcome")[0]
        @($b.PSObject.Properties.Name | Sort-Object) | Should -Be @('idempotencyKey', 'outcome')
        $err = $null
        try { Complete-PreflightRun -RunId $run -Outcome verified_no -Note 'x' } catch { $err = $_ }
        $err.FullyQualifiedErrorId | Should -Be 'already_decided'
        $err.TargetObject.Status | Should -Be 409
    }
}
