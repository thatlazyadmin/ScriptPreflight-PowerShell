BeforeAll {
    . $PSScriptRoot/_Guard.ps1
    . $PSScriptRoot/fixtures/FakeTransport.ps1
    . $PSScriptRoot/fixtures/RunFakes.ps1
    Import-SPModuleForTest
    $script:Synthetic = "Write-Output 'synthetic queue text'`n"

    function Initialize-QueueTest {
        param($Routes, [object[]]$Answers = @())
        $script:Fake = New-FakeTransport -Routes $Routes
        $script:Ui = New-TestUi -Answers $Answers
        $script:Runner = New-TestRunner -Fake $script:Fake
        Initialize-SPTestState -Fake $script:Fake -TestClock $script:Clock -StoreRoot $script:Store
        Set-TestRunHook -Ui $script:Ui -Runner $script:Runner
    }
    function Invoke-QueueRun {
        $runErr = $null
        Invoke-WithPreflight -Path $script:File -Where 'Synthetic lab' -Confirm:$false -PassThru -NoOutcomePrompt -ErrorAction SilentlyContinue -ErrorVariable runErr 6>$null
        $script:LastErrors = @($runErr)
    }
    function Get-QueueFile { Join-Path $script:Store 'attest-queue.json' }
    function Get-QueueEntry {
        $f = Get-QueueFile
        if (-not (Test-Path -LiteralPath $f)) { return , @() }
        , @(([System.IO.File]::ReadAllText($f) | ConvertFrom-Json).entries)
    }
    function New-QueueEntry {
        param([string]$Ws = $script:TestWs, [int]$N = 1)
        [ordered]@{ ws = $Ws; key = ('sp-ps-run-' + ('{0:d4}' -f $N) + ('Q' * 28)); sha256 = ('a' * 63 + 'b'); textSha256 = ('c' * 64); where = "Synthetic lab $N"; ranAt = '2026-12-14T09:00:00.000Z'; decisionId = $script:DecisionId }
    }
    function Set-QueueEntry {
        param([object[]]$Entries)
        Invoke-InSPModule -Parameters @{ e = $Entries } -ScriptBlock { param($p) [void](Write-SPStoreJson -Name 'attest-queue.json' -Object ([ordered]@{ entries = @($p.e) })) }
    }
    function Invoke-Replay { Invoke-InSPModule -ScriptBlock { param($p) Invoke-SPQueueReplay } }
    # Offline path: check unreachable, the person uses the valid receipt, POST /runs unreachable.
    function Initialize-OfflineRun {
        param($Runs = 'sp_network')
        Initialize-QueueTest -Routes (New-RunRoutes -Check 'sp_timeout' -Runs $Runs) -Answers @('receipt')
        Add-TestReceipt -Sha $script:Sha -Now $script:Clock.State.Now
    }
}

Describe 'Queued attestations (R50)' {
    BeforeEach {
        $script:Clock = New-TestClock
        $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:File = Write-TestFile -Dir $TestDrive -Name 'queue-probe.ps1' -Bytes (ConvertTo-TestBytes $script:Synthetic)
        $script:Sha = Get-TestSha256 ([System.IO.File]::ReadAllBytes($script:File))
    }

    It 'offline_receipt_attestation_queued (receipt path, POST /runs unreachable: queued, then the run)' {
        Initialize-OfflineRun
        $r = Invoke-QueueRun
        $r.State | Should -Be 'queued'
        $r.Via | Should -Be 'receipt'
        $r.RunId | Should -BeNullOrEmpty
        $script:Runner.Calls.Count | Should -Be 1
        $script:Runner.Calls[0].Sha | Should -Be $script:Sha
        $q = Get-QueueEntry
        $q.Count | Should -Be 1
        $e = $q[0]
        $e.ws | Should -Be $script:TestWs
        $e.sha256 | Should -Be $script:Sha
        $e.textSha256 | Should -Match '^[0-9a-f]{64}$'
        $e.where | Should -Be 'Synthetic lab'
        $e.decisionId | Should -Be $script:DecisionId
        [System.IO.File]::ReadAllText((Get-QueueFile)) | Should -Match '"ranAt":\s*"2026-12-14T10:00:00(\.000)?Z"'
        $e.key | Should -Match '^sp-ps-run-[A-Za-z0-9_-]{32}$'
        # the key queued is the key the failed POST /runs used
        (Get-PostBody $script:Fake '/runs')[0].idempotencyKey | Should -BeExactly $e.key
        # only the receipt path queues: an online signed-off check with /runs unreachable asks instead
        $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        Initialize-QueueTest -Routes (New-RunRoutes -Runs 'sp_network') -Answers @('cancel')
        (Invoke-QueueRun).State | Should -Be 'cancelled'
        (Get-QueueEntry).Count | Should -Be 0
        $script:Runner.Calls.Count | Should -Be 0
    }

    It 'queue_replayed_with_first_key (next reachable call sends it once, then removes it)' {
        Initialize-OfflineRun
        [void](Invoke-QueueRun)
        $queued = (Get-QueueEntry)[0]
        # back online: the check answers, the queued attestation goes first with its own key, ranAt and decisionId
        $script:Fake.Log.Clear()
        $script:Fake.Routes['POST /signoff/check'] = (New-CheckResponse)
        $script:Fake.Routes['POST /runs'] = @((New-RunsResponse -Id $script:RunId2), (New-RunsResponse))
        $r = Invoke-QueueRun
        $r.State | Should -Be 'ran'
        $bodies = @(Get-PostBody $script:Fake '/runs')
        $bodies.Count | Should -Be 2
        $bodies[0].idempotencyKey | Should -BeExactly $queued.key
        $bodies[0].ranAt | Should -Be $queued.ranAt
        $bodies[0].decisionId | Should -Be $script:DecisionId
        $bodies[0].channel | Should -Be 'powershell'
        $bodies[0].where | Should -Be 'Synthetic lab'
        $bodies[1].idempotencyKey | Should -Not -Be $queued.key
        (Get-QueueEntry).Count | Should -Be 0
        # sent once only
        $script:Fake.Log.Clear()
        Invoke-Replay
        $script:Fake.Log.Count | Should -Be 0
    }

    It 'queue_drop_warns_code_and_count (R60: a definitive 4xx drop warns with the code and a count only)' {
        Initialize-QueueTest -Routes @{ 'POST /runs' = (New-ErrorResponse 404 'resource_not_found') }
        Set-QueueEntry @((New-QueueEntry -N 1), (New-QueueEntry -N 2), (New-QueueEntry -N 3))
        $warn = @(Invoke-Replay 3>&1 | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { [string]$_.Message })
        (Get-QueueEntry).Count | Should -Be 0
        $warn.Count | Should -Be 1
        $warn[0] | Should -BeExactly ([string]::Format((Invoke-InSPModule -ScriptBlock { param($p) $script:SPCopy.RUN_QUEUE_DROPPED }), 3, 'resource_not_found'))
        $e = New-QueueEntry -N 1
        foreach ($leak in $e.key, $e.sha256, $e.textSha256, $e.where, $script:TestWs, 'queue-probe') { $warn[0] | Should -Not -Match ([regex]::Escape($leak)) }
        # an unexpected code is never echoed (the API layer or the status stands in for it)
        Initialize-QueueTest -Routes @{ 'POST /runs' = (New-ErrorResponse 400 'Bad code <x>') }
        Set-QueueEntry @((New-QueueEntry -N 1))
        $warn = @(Invoke-Replay 3>&1 | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { [string]$_.Message })
        $warn.Count | Should -Be 1
        $warn[0] | Should -Not -Match 'Bad code'
        $warn[0] | Should -Match '\(code [a-z0-9_]+\)\.$'
        # a successful replay and a kept entry warn nothing
        foreach ($answer in (New-RunsResponse), (New-ErrorResponse 429 'rate_limited')) {
            Initialize-QueueTest -Routes @{ 'POST /runs' = $answer }
            Set-QueueEntry @((New-QueueEntry -N 1))
            @(Invoke-Replay 3>&1 | Where-Object { $_ -is [System.Management.Automation.WarningRecord] }).Count | Should -Be 0
        }
    }

    It 'queue_kept_on_401_403_408_429_5xx (and network); removed on 201 or another 4xx' {
        $Routes = @{ 'POST /runs' = $null }
        Initialize-QueueTest -Routes $Routes
        foreach ($answer in (New-ErrorResponse 401 'unauthenticated'), (New-ErrorResponse 403 'forbidden'), (New-ErrorResponse 408 'timeout'), (New-ErrorResponse 429 'rate_limited'), (New-ErrorResponse 500 'internal'), (New-ErrorResponse 503 'not_available'), 'sp_network', 'sp_timeout', (New-FakeResponse -Status 201 -Body 'not json')) {
            Set-QueueEntry @((New-QueueEntry -N 1), (New-QueueEntry -N 2))
            $script:Fake.Routes['POST /runs'] = $answer
            $script:Fake.Log.Clear()
            Invoke-Replay
            (Get-QueueEntry).Count | Should -Be 2 -Because "kept on $(if ($answer -is [string]) { $answer } else { $answer.Status })"
            # it stops at the first non-definitive answer
            $script:Fake.Log.Count | Should -Be 1
        }
        foreach ($answer in (New-RunsResponse), (New-ErrorResponse 400 'invalid_input'), (New-ErrorResponse 404 'resource_not_found'), (New-ErrorResponse 409 'idempotency_conflict')) {
            Set-QueueEntry @((New-QueueEntry -N 1))
            $script:Fake.Routes['POST /runs'] = $answer
            Invoke-Replay
            (Get-QueueEntry).Count | Should -Be 0 -Because "definitive $($answer.Status)"
        }
    }

    It 'queue_other_workspace_waits (only the signed-in workspace replays)' {
        Initialize-QueueTest -Routes @{ 'POST /runs' = (New-RunsResponse) }
        Set-QueueEntry @((New-QueueEntry -Ws $script:OtherWs -N 1), (New-QueueEntry -N 2), (New-QueueEntry -Ws $script:OtherWs -N 3))
        Invoke-Replay
        $left = Get-QueueEntry
        $left.Count | Should -Be 2
        @($left | ForEach-Object { $_.ws } | Sort-Object -Unique) | Should -Be @($script:OtherWs)
        $sent = @(Get-PostBody $script:Fake '/runs')
        $sent.Count | Should -Be 1
        $sent[0].where | Should -Be 'Synthetic lab 2'
        $script:Fake.Log[0].Headers['x-workspace-id'] | Should -Be $script:TestWs
        # no session, or a session with no workspace: nothing is sent
        $script:Fake.Log.Clear()
        Invoke-InSPModule -ScriptBlock { param($p) $script:SPSession = $null }
        Invoke-Replay
        $script:Fake.Log.Count | Should -Be 0
        (Get-QueueEntry).Count | Should -Be 2
    }

    It 'queue_full_refuses (100 waiting: nothing runs and nothing is dropped)' {
        Initialize-OfflineRun
        Set-QueueEntry @(1..100 | ForEach-Object { New-QueueEntry -Ws $script:OtherWs -N $_ })
        $r = Invoke-QueueRun
        $r.State | Should -Be 'refused'
        $r.Code | Should -Be 'queue_full'
        $script:Runner.Calls.Count | Should -Be 0
        $q = Get-QueueEntry
        $q.Count | Should -Be 100
        $q[0].where | Should -Be 'Synthetic lab 1'
        @(Get-RunFolder $script:Store).Count | Should -Be 0
        # 99 waiting: this one fits
        Set-QueueEntry @(1..99 | ForEach-Object { New-QueueEntry -Ws $script:OtherWs -N $_ })
        $script:Ui.Queue.Enqueue('receipt')
        (Invoke-QueueRun).State | Should -Be 'queued'
        (Get-QueueEntry).Count | Should -Be 100
    }

    It 'queue_holds_no_script_text (hashes, typed where and ids only)' {
        Initialize-OfflineRun
        [void](Invoke-QueueRun)
        $text = [System.IO.File]::ReadAllText((Get-QueueFile))
        $text | Should -Not -Match 'synthetic queue text'
        $text | Should -Not -Match 'Write-Output'
        $text | Should -Not -Match 'queue-probe'
        $text | Should -Not -Match ([regex]::Escape($TestDrive.ToString()))
        $text | Should -Not -Match ([regex]::Escape([Convert]::ToBase64String([System.IO.File]::ReadAllBytes($script:File))))
        @((Get-QueueEntry)[0].PSObject.Properties.Name | Sort-Object) | Should -Be @('decisionId', 'key', 'ranAt', 'sha256', 'textSha256', 'where', 'ws')
    }
}
