BeforeAll {
    . $PSScriptRoot/_Guard.ps1
    . $PSScriptRoot/fixtures/FakeTransport.ps1
    . $PSScriptRoot/fixtures/RunFakes.ps1
    Import-SPModuleForTest
    $script:InlineScan = '5c4b3a29-1807-4f6e-9d5c-4b3a29180716'

    # PSReadLine stand-ins: nothing here touches the real PSReadLine of this machine, and Accept only counts.
    function New-TestReadLine {
        param([string]$Buffer = '', [string]$Location, $Version = [version]'2.3.6', [string]$Previous = 'AcceptLine', [switch]$BufferThrows)
        $rec = @{ Buffer = $Buffer; Accepted = 0; Notes = [System.Collections.Generic.List[string]]::new(); Handlers = [System.Collections.Generic.List[object]]::new(); Functions = [System.Collections.Generic.List[string]]::new() }
        $throws = [bool]$BufferThrows
        $seams = @{
            GetBuffer        = { if ($throws) { throw 'synthetic buffer failure' }; $rec.Buffer }.GetNewClosure()
            GetLocation      = { $Location }.GetNewClosure()
            Accept           = { $rec['Accepted'] += 1 }.GetNewClosure()
            Notify           = { param([string]$Message) $rec.Notes.Add($Message) }.GetNewClosure()
            GetVersion       = { $Version }.GetNewClosure()
            GetEnterFunction = { $Previous }.GetNewClosure()
            SetEnterHandler  = { param([scriptblock]$Handler) $rec.Handlers.Add($Handler) }.GetNewClosure()
            SetEnterFunction = { param([string]$Name) $rec.Functions.Add($Name) }.GetNewClosure()
        }
        Invoke-InSPModule -Parameters @{ s = $seams } -ScriptBlock { param($p) $script:SPReadLine = $p.s }
        $rec
    }
    function Set-TestGuardrail {
        param([bool]$Inline = $false, [int]$Threshold = 300)
        Invoke-InSPModule -Parameters @{ i = $Inline; t = $Threshold } -ScriptBlock {
            param($p)
            $script:SPProductionSession = $true
            $script:SPReadLineState = @{ Enabled = $true; Previous = 'AcceptLine'; InlineChecks = $p.i; InlineThreshold = $p.t }
            $script:SPReadLinePending = $null
            $script:SPInlineCache = @{}
        }
    }
    function Invoke-TestDecision {
        param([string]$Line, [string]$Dir)
        Invoke-InSPModule -Parameters @{ l = $Line; w = $Dir } -ScriptBlock { param($p) Invoke-SPReadLineDecision -Line $p.l -WorkingDirectory $p.w }
    }
    function Get-Calls {
        param($Fake)
        @($Fake.Log | ForEach-Object { "$($_.Method) " + ([uri]$_.Uri).AbsolutePath })
    }
    function New-InlineRoutes {
        param([string]$Severity = 'medium', [string]$Check = 'not_signed_off')
        $finding = @{ id = 'f1'; ruleId = 'PS-001'; severity = $Severity; origin = 'deterministic'; title = 'T'; span = @{ lineStart = 1; lineEnd = 1 } }
        @{
            'POST /signoff/check' = (New-CheckResponse -State $Check -Mode 'warn')
            'POST /checks'        = (New-FakeResponse -Status 201 -Body @{ scanId = $script:InlineScan; replay = $false })
            "GET /checks/$($script:InlineScan)" = (New-FakeResponse -Body @{ status = 'completed'; report = @{ projection = 'full'; verdict = @{ riskBand = $Severity; coverage = 'full' }; findings = @($finding); lockedFindings = @() }; meta = @{} })
        }
    }
    function Get-LongLine { 'Write-Output ' + ("'" + ('x' * 320) + "'") }
}

Describe 'Invoke-SPReadLineDecision' {
    BeforeEach {
        $script:Clock = New-TestClock
        $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:Dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        [void][System.IO.Directory]::CreateDirectory($script:Dir)
        $script:Bytes = [byte[]](ConvertTo-TestBytes "Write-Output 'synthetic'`n")
        $script:File = Write-TestFile -Dir $script:Dir -Name 'deploy.ps1' -Bytes $script:Bytes
        $script:FileSha = Get-TestSha256 $script:Bytes
        Set-TestGuardrail
        Invoke-InSPModule -ScriptBlock { param($p) $script:SPGapFileWriter = { param([string]$Path, [string]$Text) Add-SPGapLogLine -Path $Path -Text $Text } }
    }

    It 'no_files_not_inline_accepts_without_a_call' {
        $fake = New-FakeTransport -Routes @{}
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        foreach ($line in 'Get-ChildItem', '', '   ', 'Write-Output $x') { (Invoke-TestDecision -Line $line -Dir $script:Dir).Action | Should -Be 'accept' -Because $line }
        $fake.Log.Count | Should -Be 0
    }

    It 'script_file_hash_checked_free' {
        $fake = New-FakeTransport -Routes (New-RunRoutes -Check (New-CheckResponse -State 'signed_off'))
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        [void](Invoke-TestDecision -Line '.\deploy.ps1 -WhatIf' -Dir $script:Dir)
        Get-Calls $fake | Should -Be @('POST /signoff/check')
        $body = $fake.Log[0].Body | ConvertFrom-Json
        $body.sha256 | Should -Be $script:FileSha
        @($body.PSObject.Properties.Name | Sort-Object) | Should -Be @('sha256', 'textSha256')
        $fake.Log[0].TimeoutMs | Should -BeLessOrEqual 2000
        $fake.Log[0].Body | Should -Not -Match 'deploy|synthetic|Write-Output'
    }

    It 'signed_off_accepts' {
        $fake = New-FakeTransport -Routes (New-RunRoutes -Check (New-CheckResponse -State 'signed_off'))
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'accept'
        (Invoke-TestDecision -Line "& '$($script:File)'" -Dir $TestDrive).Action | Should -Be 'accept'
    }

    It 'not_signed_off_holds_with_emergency_hint (warn and block both hold, R49)' {
        foreach ($mode in 'warn', 'block') {
            foreach ($state in 'not_signed_off', 'revoked', 'rejected', 'expired') {
                $fake = New-FakeTransport -Routes (New-RunRoutes -Check (New-CheckResponse -State $state -Mode $mode))
                Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
                $d = Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir
                $d.Action | Should -Be 'hold' -Because "$mode $state"
                $d.Message | Should -Match 'Not signed off'
                $d.Message | Should -BeLike "*Register-PreflightEmergency -Path '$($script:File)'*"
                $d.Message | Should -BeLike '*Request-PreflightSignOff*'
                $d.Message | Should -Not -BeLike '*Press Enter again*'
                if ($mode -eq 'warn') { $d.Message | Should -BeLike '*policy allows a recorded emergency*' }
                else { $d.Message | Should -Not -BeLike '*policy allows*' }
                Get-Calls $fake | Should -Be @('POST /signoff/check')
            }
        }
        # a second Enter does not get past a hold: it checks again and holds again
        $fake = New-FakeTransport -Routes (New-RunRoutes -Check (New-CheckResponse -State 'not_signed_off'))
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'hold'
        (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'hold'
        (Get-Calls $fake).Count | Should -Be 2
    }

    It 'quoted_path_in_hint_is_escaped_and_visible' {
        $odd = Write-TestFile -Dir $script:Dir -Name ("it's" + [char]0x202E + 'x.ps1') -Bytes $script:Bytes
        $fake = New-FakeTransport -Routes (New-RunRoutes -Check (New-CheckResponse -State 'not_signed_off'))
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $d = Invoke-TestDecision -Line ("& '" + $odd.Replace("'", "''") + "'") -Dir $script:Dir
        $d.Action | Should -Be 'hold'
        $d.Message | Should -BeLike "*it''s[[]U+202E[]]x.ps1'*"
        $d.Message.Contains([string][char]0x202E) | Should -BeFalse
    }

    It 'emergency_open_accepts' {
        $fake = New-FakeTransport -Routes (New-RunRoutes -Check (New-CheckResponse -State 'emergency_open'))
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'accept'
        Get-Calls $fake | Should -Be @('POST /signoff/check')
    }

    It 'two_files_one_not_signed_off_holds' {
        $other = Write-TestFile -Dir $script:Dir -Name 'other.ps1' -Bytes (ConvertTo-TestBytes "Get-Date`n")
        $otherSha = Get-TestSha256 ([System.IO.File]::ReadAllBytes($other))
        $no = New-CheckResponse -State 'not_signed_off'
        $yes = New-CheckResponse -State 'signed_off'
        $route = { param($m, $u, $h, $b) if (($b | ConvertFrom-Json).sha256 -eq $otherSha) { $no } else { $yes } }.GetNewClosure()
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = $route }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $d = Invoke-TestDecision -Line '.\deploy.ps1; .\other.ps1' -Dir $script:Dir
        $d.Action | Should -Be 'hold'
        $d.Message | Should -BeLike "*$other*"
        $d.Message | Should -Not -BeLike "*$($script:File)'*"
        (Get-Calls $fake).Count | Should -Be 2
    }

    It 'receipt_offline_accepts_same_workspace_only' {
        foreach ($fault in 'sp_timeout', 'sp_network') {
            # a receipt for this hash in the signed-in workspace: accepted while the check cannot be made
            $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = $fault }
            Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot (Join-Path $TestDrive "r1$fault")
            Add-TestReceipt -Sha $script:FileSha -Now $script:Clock.State.Now
            (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'accept' -Because $fault

            # the same receipt issued for another workspace: no proceed, the person is asked
            $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = $fault }
            Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot (Join-Path $TestDrive "r2$fault")
            Add-TestReceipt -Sha $script:FileSha -Ws $script:OtherWs -Now $script:Clock.State.Now
            Set-TestGuardrail
            $d = Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir
            $d.Action | Should -Be 'hold'
            $d.Message | Should -BeLike '*Press Enter again within 30 seconds*'

            # a receipt for another hash in this workspace: no proceed
            $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = $fault }
            Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot (Join-Path $TestDrive "r3$fault")
            Add-TestReceipt -Sha ('e' * 64) -Now $script:Clock.State.Now
            Set-TestGuardrail
            (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'hold'
        }
        # a refusal (401) is not "could not check": the receipt is not used and the stored ones are deleted
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = (New-ErrorResponse -Status 401 -Code 'unauthenticated') }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot (Join-Path $TestDrive 'r401')
        Add-TestReceipt -Sha $script:FileSha -Now $script:Clock.State.Now
        Set-TestGuardrail
        (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'hold'
        (Invoke-InSPModule -Parameters @{ s = $script:FileSha } -ScriptBlock { param($p) Get-SPStoredReceipt -Sha256 $p.s }) | Should -BeNullOrEmpty
    }

    It 'entra_refresh_once_within_the_2s_budget (network: receipt applies, no check; refused: asked, receipts gone)' {
        $tokenPath = 'POST /organizations/oauth2/v2.0/token'
        $two = Write-TestFile -Dir $script:Dir -Name 'two.ps1' -Bytes $script:Bytes
        foreach ($fault in 'sp_network', 'sp_timeout') {
            $fake = New-FakeTransport -Routes @{ $tokenPath = $fault; 'POST /signoff/check' = (New-CheckResponse -State 'not_signed_off') }
            Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot (Join-Path $TestDrive "en$fault")
            Add-TestReceipt -Sha $script:FileSha -Now $script:Clock.State.Now
            Invoke-InSPModule -Parameters @{ w = $script:TestWs } -ScriptBlock {
                param($p)
                $script:SPSession = [pscustomobject]@{ Kind = 'entra'; WorkspaceId = $p.w; Role = 'admin'; ExpiresAt = '2026-12-14T09:00:00Z'; Token = (ConvertTo-SPSecureString 'old-access'); RefreshToken = (ConvertTo-SPSecureString 'old-refresh'); Persist = $false }
            }
            Set-TestGuardrail
            (Invoke-TestDecision -Line ".\deploy.ps1; & '$two'" -Dir $script:Dir).Action | Should -Be 'accept' -Because $fault
            Get-Calls $fake | Should -Be @($tokenPath) -Because $fault
            $fake.Log[0].TimeoutMs | Should -BeLessOrEqual 2000
        }
        $fake = New-FakeTransport -Routes @{ $tokenPath = (New-FakeResponse -Status 400 -Body @{ error = 'invalid_grant' }) }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot (Join-Path $TestDrive 'en400')
        Add-TestReceipt -Sha $script:FileSha -Now $script:Clock.State.Now
        Invoke-InSPModule -Parameters @{ w = $script:TestWs } -ScriptBlock {
            param($p)
            $script:SPSession = [pscustomobject]@{ Kind = 'entra'; WorkspaceId = $p.w; Role = 'admin'; ExpiresAt = '2026-12-14T09:00:00Z'; Token = (ConvertTo-SPSecureString 'old-access'); RefreshToken = (ConvertTo-SPSecureString 'old-refresh'); Persist = $false }
        }
        Set-TestGuardrail
        $d = Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir
        $d.Action | Should -Be 'hold'
        $d.Message | Should -BeLike '*Press Enter again*'
        (Invoke-InSPModule -Parameters @{ s = $script:FileSha } -ScriptBlock { param($p) Get-SPStoredReceipt -Sha256 $p.s }) | Should -BeNullOrEmpty
    }

    It 'unreachable_second_enter_accepts (audit: the gap is recorded on this machine, nothing more is sent)' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = 'sp_network' }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $first = Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir
        $first.Action | Should -Be 'hold'
        $first.Message | Should -BeLike '*Press Enter again within 30 seconds to run it without a check*'
        $script:Clock.State.Now = $script:Clock.State.Now.AddSeconds(29)
        $second = Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir
        $second.Action | Should -Be 'accept'
        Get-Calls $fake | Should -Be @('POST /signoff/check')
        # the real event writer refuses under the test guard, so the entry falls back to the store's local log file
        @([System.IO.File]::ReadAllLines((Join-Path $script:Store 'check-gaps.log'))).Count | Should -Be 1
        # the pass is used once: the next Enter on the same line checks again
        (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'hold'
        (Get-Calls $fake).Count | Should -Be 2
        Get-Calls $fake | Should -Not -Contain 'POST /emergencies'
        Get-Calls $fake | Should -Not -Contain 'POST /runs'
    }

    It 'other_faults_ask (429, 5xx, 503 not_available, malformed, not signed in)' {
        $cases = @(
            (New-ErrorResponse -Status 429 -Code 'rate_limited'), (New-ErrorResponse -Status 500 -Code 'internal'),
            (New-ErrorResponse -Status 503 -Code 'not_available'), (New-FakeResponse -Body @{ state = 'nonsense' })
        )
        foreach ($c in $cases) {
            $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = $c }
            Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
            Set-TestGuardrail
            $d = Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir
            $d.Action | Should -Be 'hold'
            $d.Message | Should -BeLike '*Press Enter again*'
        }
        $fake = New-FakeTransport -Routes @{}
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store -Session none
        Set-TestGuardrail
        $d = Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir
        $d.Action | Should -Be 'hold'
        $d.Message | Should -BeLike '*Press Enter again*'
        $fake.Log.Count | Should -Be 0
    }

    It 'second_enter_other_buffer_rechecks' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = 'sp_timeout' }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'hold'
        (Invoke-TestDecision -Line '.\deploy.ps1 ' -Dir $script:Dir).Action | Should -Be 'hold'
        (Invoke-TestDecision -Line '.\Deploy.ps1' -Dir $script:Dir).Action | Should -Be 'hold'
        (Get-Calls $fake).Count | Should -Be 3
    }

    It 'second_enter_after_30s_rechecks' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = 'sp_timeout' }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'hold'
        $script:Clock.State.Now = $script:Clock.State.Now.AddSeconds(31)
        (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'hold'
        (Get-Calls $fake).Count | Should -Be 2
        # recovery: the check answers again and the line goes through
        $fake.Routes['POST /signoff/check'] = (New-CheckResponse -State 'signed_off')
        (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'accept'
    }

    It 'dynamic_target_asks' {
        $fake = New-FakeTransport -Routes @{}
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $d = Invoke-TestDecision -Line '& $script' -Dir $script:Dir
        $d.Action | Should -Be 'hold'
        $d.Message | Should -BeLike '*cannot see*'
        $d.Message | Should -BeLike '*Press Enter again within 30 seconds*'
        $fake.Log.Count | Should -Be 0
        (Invoke-TestDecision -Line '& $script' -Dir $script:Dir).Action | Should -Be 'accept'
        # more than 10 files: asked without checking any of them
        foreach ($n in 1..11) { [void](Write-TestFile -Dir $script:Dir -Name "f$n.ps1" -Bytes $script:Bytes) }
        $line = (1..11 | ForEach-Object { ".\f$_.ps1" }) -join '; '
        (Invoke-TestDecision -Line $line -Dir $script:Dir).Action | Should -Be 'hold'
        $fake.Log.Count | Should -Be 0
    }

    It 'dynamic_with_a_file_not_signed_off_holds_without_the_second_enter_pass' {
        $fake = New-FakeTransport -Routes (New-RunRoutes -Check (New-CheckResponse -State 'not_signed_off'))
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $d = Invoke-TestDecision -Line '.\deploy.ps1; & $x' -Dir $script:Dir
        $d.Action | Should -Be 'hold'
        $d.Message | Should -Not -BeLike '*Press Enter again*'
        (Invoke-TestDecision -Line '.\deploy.ps1; & $x' -Dir $script:Dir).Action | Should -Be 'hold'
    }

    It 'parse_error_asks' {
        $fake = New-FakeTransport -Routes @{}
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $d = Invoke-TestDecision -Line ".\deploy.ps1 )" -Dir $script:Dir
        $d.Action | Should -Be 'hold'
        $d.Message | Should -BeLike '*parse errors*'
        $d.Message | Should -BeLike '*Press Enter again within 30 seconds*'
        (Invoke-TestDecision -Line ".\deploy.ps1 )" -Dir $script:Dir).Action | Should -Be 'accept'
        $fake.Log.Count | Should -Be 0
        # unfinished input only: Enter goes to PSReadLine, which adds a continuation line and runs nothing
        (Invoke-TestDecision -Line 'if ($true) {' -Dir $script:Dir).Action | Should -Be 'accept'
    }

    It 'inline_off_by_default' {
        $fake = New-FakeTransport -Routes (New-InlineRoutes -Severity 'critical')
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        [void](New-TestReadLine -Location $script:Dir)
        Invoke-InSPModule -ScriptBlock { param($p) $script:SPProductionSession = $true; $script:SPReadLineState.Enabled = $false }
        Enable-PreflightReadLine -Confirm:$false
        (Invoke-InSPModule -ScriptBlock { param($p) $script:SPReadLineState.InlineChecks }) | Should -BeFalse
        (Invoke-InSPModule -ScriptBlock { param($p) $script:SPReadLineState.InlineThreshold }) | Should -Be 300
        (Invoke-TestDecision -Line (Get-LongLine) -Dir $script:Dir).Action | Should -Be 'accept'
        (Invoke-TestDecision -Line "Get-Date`nGet-Date" -Dir $script:Dir).Action | Should -Be 'accept'
        $fake.Log.Count | Should -Be 0
        Disable-PreflightReadLine -Confirm:$false
    }

    It 'inline_confirm_says_each_check_uses_one_preflight' {
        $fake = New-FakeTransport -Routes @{}
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        [void](New-TestReadLine -Location $script:Dir)
        Invoke-InSPModule -ScriptBlock { param($p) $script:SPProductionSession = $true; $script:SPReadLineState.Enabled = $false }
        $ui = New-TestUi -Answers @('cancel')
        Set-TestRunHook -Ui $ui
        Enable-PreflightReadLine -InlineChecks -Confirm:$false -InformationAction SilentlyContinue
        $ui.Seen[0].Message | Should -BeLike '*each*inline command*uses one preflight*'
        (Invoke-InSPModule -ScriptBlock { param($p) $script:SPReadLineState.Enabled }) | Should -BeFalse
        $ui = New-TestUi -Answers @('inline_on')
        Set-TestRunHook -Ui $ui
        Enable-PreflightReadLine -InlineChecks -InlineThreshold 120 -Confirm:$false
        (Invoke-InSPModule -ScriptBlock { param($p) $script:SPReadLineState.InlineChecks }) | Should -BeTrue
        (Invoke-InSPModule -ScriptBlock { param($p) $script:SPReadLineState.InlineThreshold }) | Should -Be 120
        { Enable-PreflightReadLine -InlineThreshold 0 -Confirm:$false } | Should -Throw
        { Enable-PreflightReadLine -InlineThreshold 5001 -Confirm:$false } | Should -Throw
        # a host that cannot ask: refused unless -Force
        Disable-PreflightReadLine -Confirm:$false
        Set-TestRunHook -Ui (New-TestUi -CanAsk $false)
        { Enable-PreflightReadLine -InlineChecks -Confirm:$false } | Should -Throw -ErrorId 'cannot_ask'
        Enable-PreflightReadLine -InlineChecks -Force -Confirm:$false -WarningAction SilentlyContinue
        (Invoke-InSPModule -ScriptBlock { param($p) $script:SPReadLineState.InlineChecks }) | Should -BeTrue
        Disable-PreflightReadLine -Confirm:$false
    }

    It 'inline_on_charges_once_per_line (same session: cache; two runspaces: one idempotency key)' {
        Set-TestGuardrail -Inline $true
        $fake = New-FakeTransport -Routes (New-InlineRoutes)
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $line = Get-LongLine
        (Invoke-TestDecision -Line $line -Dir $script:Dir).Action | Should -Be 'accept'
        (Invoke-TestDecision -Line $line -Dir $script:Dir).Action | Should -Be 'accept'
        $posts = @($fake.Log | Where-Object { $_.Method -eq 'POST' -and $_.Uri -like '*/checks' })
        $posts.Count | Should -Be 1
        $body = $posts[0].Body | ConvertFrom-Json
        $body.fileName | Should -Be 'inline.ps1'
        $body.origin | Should -Be 'unknown'
        [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($body.contentBase64)) | Should -BeExactly $line
        $body.idempotencyKey | Should -Match '^sp-ps-[A-Za-z0-9_-]{43}$'
        # the free sign-off check of the text hash comes first, every time
        @($fake.Log | Where-Object { $_.Uri -like '*/signoff/check' }).Count | Should -Be 2

        # concurrency: the same inline line from two prompts (runspaces) at once uses one idempotency key, so the server charges once
        $charged = [System.Collections.Concurrent.ConcurrentDictionary[string, int]]::new()
        $work = {
            param($repo, $store, $dir, $line, $scan, $charged)
            . (Join-Path $repo 'tests/_Guard.ps1')
            . (Join-Path $repo 'tests/fixtures/FakeTransport.ps1')
            Import-SPModuleForTest
            $post = { param($m, $u, $h, $b) [void]$charged.AddOrUpdate(($b | ConvertFrom-Json).idempotencyKey, 1, { param($k, $v) $v + 1 }); New-FakeResponse -Status 201 -Body @{ scanId = $scan; replay = $false } }.GetNewClosure()
            $fake = New-FakeTransport -Routes @{
                'POST /signoff/check' = (New-FakeResponse -Body @{ signedOff = $false; state = 'not_signed_off'; mode = 'warn' })
                'POST /checks'        = $post
                "GET /checks/$scan"   = (New-FakeResponse -Body @{ status = 'completed'; report = @{ projection = 'full'; verdict = @{ riskBand = 'low'; coverage = 'full' }; findings = @(); lockedFindings = @() }; meta = @{} })
            }
            Initialize-SPTestState -Fake $fake -StoreRoot $store
            Invoke-InSPModule -ScriptBlock { param($p) $script:SPProductionSession = $true; $script:SPReadLineState = @{ Enabled = $true; Previous = 'AcceptLine'; InlineChecks = $true; InlineThreshold = 300 }; $script:SPInlineCache = @{} }
            foreach ($i in 1, 2) { (Invoke-InSPModule -Parameters @{ l = $line; w = $dir } -ScriptBlock { param($p) Invoke-SPReadLineDecision -Line $p.l -WorkingDirectory $p.w }).Action }
        }
        $pool = @()
        foreach ($n in 1, 2) {
            $rs = [runspacefactory]::CreateRunspace()
            $rs.Open()
            $ps = [powershell]::Create()
            $ps.Runspace = $rs
            [void]$ps.AddScript($work.ToString()).AddArgument($script:RepoRoot).AddArgument((Join-Path $TestDrive "inl$n")).AddArgument($script:Dir).AddArgument($line).AddArgument($script:InlineScan).AddArgument($charged)
            $pool += [pscustomobject]@{ Ps = $ps; Rs = $rs; Handle = $ps.BeginInvoke() }
        }
        $actions = foreach ($p in $pool) { try { $p.Ps.EndInvoke($p.Handle) } finally { $p.Ps.Dispose(); $p.Rs.Dispose() } }
        @($actions) | Should -Be @('accept', 'accept', 'accept', 'accept')
        $charged.Keys.Count | Should -Be 1
        $charged.Values | Should -Be 2
        @($charged.Keys)[0] | Should -Be $body.idempotencyKey
    }

    It 'inline_high_offers_request_signoff' {
        foreach ($sev in 'high', 'critical', 'High') {
            Set-TestGuardrail -Inline $true
            $fake = New-FakeTransport -Routes (New-InlineRoutes -Severity $sev)
            Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
            $d = Invoke-TestDecision -Line (Get-LongLine) -Dir $script:Dir
            $d.Action | Should -Be 'hold' -Because $sev
            $d.Message | Should -BeLike "*Request-PreflightSignOff -ScanId $($script:InlineScan)*"
            $d.Message | Should -Not -BeLike '*Press Enter again*'
            # the cached result holds again without a second preflight
            (Invoke-TestDecision -Line (Get-LongLine) -Dir $script:Dir).Action | Should -Be 'hold'
            @($fake.Log | Where-Object { $_.Uri -like '*/checks' -and $_.Method -eq 'POST' }).Count | Should -Be 1
        }
        # once the text is signed off, the free check lets it through with no preflight
        Set-TestGuardrail -Inline $true
        $fake = New-FakeTransport -Routes (New-InlineRoutes -Severity 'high' -Check 'signed_off')
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        (Invoke-TestDecision -Line (Get-LongLine) -Dir $script:Dir).Action | Should -Be 'accept'
        Get-Calls $fake | Should -Be @('POST /signoff/check')
    }

    It 'inline_check_failure_asks (upload fault, report not ready, failed report)' {
        Set-TestGuardrail -Inline $true
        $routes = New-InlineRoutes
        $routes['POST /checks'] = (New-ErrorResponse -Status 402 -Code 'quota_exhausted')
        $fake = New-FakeTransport -Routes $routes
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $d = Invoke-TestDecision -Line (Get-LongLine) -Dir $script:Dir
        $d.Action | Should -Be 'hold'
        $d.Message | Should -BeLike '*Press Enter again*'
        (Invoke-TestDecision -Line (Get-LongLine) -Dir $script:Dir).Action | Should -Be 'accept'

        Set-TestGuardrail -Inline $true
        $routes = New-InlineRoutes
        $routes["GET /checks/$($script:InlineScan)"] = (New-FakeResponse -Body @{ status = 'failed'; report = $null; meta = @{} })
        $fake = New-FakeTransport -Routes $routes
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        (Invoke-TestDecision -Line (Get-LongLine) -Dir $script:Dir).Message | Should -BeLike '*Press Enter again*'
        # a failed report is not cached: the next new line is preflighted again
        Invoke-InSPModule -ScriptBlock { param($p) $script:SPReadLinePending = $null }
        [void](Invoke-TestDecision -Line (Get-LongLine) -Dir $script:Dir)
        @($fake.Log | Where-Object { $_.Uri -like '*/checks' -and $_.Method -eq 'POST' }).Count | Should -Be 2
    }

    It 'handler_exception_asks' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = { throw 'synthetic failure' } }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $d = Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir
        $d.Action | Should -Be 'hold'
        $d.Message | Should -BeLike '*stopped with an error*'
        $d.Message | Should -BeLike '*Press Enter again within 30 seconds*'
        $d.Message | Should -Not -BeLike '*synthetic failure*'
        (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'accept'
    }
}

Describe 'Invoke-SPReadLineKey (the Enter handler)' {
    BeforeEach {
        $script:Clock = New-TestClock
        $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:Dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        [void][System.IO.Directory]::CreateDirectory($script:Dir)
        [void](Write-TestFile -Dir $script:Dir -Name 'deploy.ps1' -Bytes (ConvertTo-TestBytes "Write-Output 'synthetic'`n"))
        Set-TestGuardrail
    }

    It 'accept_calls_Accept_only_on_accept' {
        $fake = New-FakeTransport -Routes (New-RunRoutes -Check (New-CheckResponse -State 'signed_off'))
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $rec = New-TestReadLine -Buffer '.\deploy.ps1' -Location $script:Dir
        Invoke-InSPModule -ScriptBlock { param($p) Invoke-SPReadLineKey }
        $rec.Accepted | Should -Be 1
        $rec.Notes.Count | Should -Be 0
        $fake.Routes['POST /signoff/check'] = (New-CheckResponse -State 'not_signed_off')
        Invoke-InSPModule -ScriptBlock { param($p) Invoke-SPReadLineKey }
        $rec.Accepted | Should -Be 1
        $rec.Notes.Count | Should -Be 1
        $rec.Notes[0] | Should -Match 'Not signed off'
    }

    It 'handler_exception_asks (buffer read fails: asked, never accepted silently)' {
        $fake = New-FakeTransport -Routes @{}
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $rec = New-TestReadLine -Location $script:Dir -BufferThrows
        Invoke-InSPModule -ScriptBlock { param($p) Invoke-SPReadLineKey }
        $rec.Accepted | Should -Be 0
        $rec.Notes.Count | Should -Be 1
        $rec.Notes[0] | Should -BeLike '*stopped with an error*'
    }

    It 'real_accept_fails_closed_under_the_test_guard' {
        Import-SPModuleForTest
        { Invoke-InSPModule -ScriptBlock { param($p) & $script:SPReadLine.Accept } } | Should -Throw 'test_guard'
    }
}

Describe 'Session and binding commands' {
    BeforeEach {
        Import-SPModuleForTest
        $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        Initialize-SPTestState -Fake (New-FakeTransport -Routes @{}) -StoreRoot $script:Store
    }

    It 'set_session_production_memory_only' {
        $promptBefore = (Get-Item function:prompt -ErrorAction SilentlyContinue).ScriptBlock
        (Invoke-InSPModule -ScriptBlock { param($p) $script:SPProductionSession }) | Should -BeFalse
        Set-PreflightSession -Production -Confirm:$false
        (Invoke-InSPModule -ScriptBlock { param($p) $script:SPProductionSession }) | Should -BeTrue
        (Get-Item function:prompt -ErrorAction SilentlyContinue).ScriptBlock | Should -Be $promptBefore
        Test-Path -LiteralPath $script:Store | Should -BeFalse
        Set-PreflightSession -Off -Confirm:$false
        (Invoke-InSPModule -ScriptBlock { param($p) $script:SPProductionSession }) | Should -BeFalse
    }

    It 'enable_refused_outside_production' {
        $rec = New-TestReadLine -Location $TestDrive
        { Enable-PreflightReadLine -Confirm:$false } | Should -Throw -ErrorId 'not_production'
        $rec.Handlers.Count | Should -Be 0
        Set-PreflightSession -Production -Confirm:$false
        foreach ($v in @($null, [version]'1.2.0', [version]'1.9.9')) {
            $rec = New-TestReadLine -Location $TestDrive -Version $v
            { Enable-PreflightReadLine -Confirm:$false } | Should -Throw -ErrorId 'psreadline_missing'
            $rec.Handlers.Count | Should -Be 0
        }
    }

    It 'enable_restores_previous_binding_on_disable (PSReadLine cmdlets mocked)' {
        Set-PreflightSession -Production -Confirm:$false
        $rec = New-TestReadLine -Location $TestDrive -Previous 'ValidateAndAcceptLine' -Version ([version]'2.0.0')
        Enable-PreflightReadLine -Confirm:$false
        $rec.Handlers.Count | Should -Be 1
        $rec.Functions.Count | Should -Be 0
        # enabling again keeps the first saved binding (not the guardrail itself)
        Enable-PreflightReadLine -Confirm:$false
        Disable-PreflightReadLine -Confirm:$false
        @($rec.Functions) | Should -Be @('ValidateAndAcceptLine')
        (Invoke-InSPModule -ScriptBlock { param($p) $script:SPReadLineState.Enabled }) | Should -BeFalse
        # disabling twice changes nothing
        Disable-PreflightReadLine -Confirm:$false
        @($rec.Functions).Count | Should -Be 1
        # a custom earlier handler cannot be rebuilt: Enter goes back to AcceptLine with a warning
        $rec = New-TestReadLine -Location $TestDrive -Previous 'My custom handler'
        Enable-PreflightReadLine -Confirm:$false
        Disable-PreflightReadLine -Confirm:$false -WarningVariable w -WarningAction SilentlyContinue
        @($rec.Functions) | Should -Be @('AcceptLine')
        "$w" | Should -BeLike '*AcceptLine*'
        # leaving production turns the guardrail off and restores the binding
        $rec = New-TestReadLine -Location $TestDrive -Previous 'AcceptLine'
        Enable-PreflightReadLine -Confirm:$false
        Set-PreflightSession -Off -Confirm:$false
        @($rec.Functions) | Should -Be @('AcceptLine')
    }

    It 'whatif_changes_no_binding' {
        Set-PreflightSession -Production -Confirm:$false
        $rec = New-TestReadLine -Location $TestDrive
        Enable-PreflightReadLine -WhatIf
        $rec.Handlers.Count | Should -Be 0
        (Invoke-InSPModule -ScriptBlock { param($p) $script:SPReadLineState.Enabled }) | Should -BeFalse
    }

    It 'handler_bound_calls_the_module_key_function' {
        Set-PreflightSession -Production -Confirm:$false
        $rec = New-TestReadLine -Location $TestDrive
        Enable-PreflightReadLine -Confirm:$false
        $rec.Handlers[0].ToString() | Should -Match 'Invoke-SPReadLineKey'
        Disable-PreflightReadLine -Confirm:$false
    }
}

Describe 'Help, docs and copy' {
    BeforeAll {
        $script:Bypasses = '-NoProfile', 'Remove-PSReadLineKeyHandler', 'another host or shell', 'scheduled task', 'pasting into a different shell', "editor's run button"
        $script:HonestLimits = Invoke-InSPModule -ScriptBlock { param($p) $script:SPCopy.HONEST_LIMITS }
        function Get-Flat { param([string]$Text) ([regex]::Replace($Text, '\s+', ' ')).Trim() }
    }

    It 'bypass_limits_documented_first_in_help' {
        $help = Get-Help Enable-PreflightReadLine -Full
        $desc = (@($help.Description) | ForEach-Object { $_.Text }) -join "`n`n"
        $paras = @([regex]::Split($desc.Replace("`r`n", "`n").Trim(), '\n\s*\n') | Where-Object { $_.Trim() })
        $first = Get-Flat $paras[0]
        foreach ($b in $script:Bypasses) { $first | Should -BeLike "*$b*" -Because $b }
        $first | Should -BeLike '*guardrail, not a boundary*'
        (Get-Flat $paras[1]) | Should -Be $script:HonestLimits

        $doc = [System.IO.File]::ReadAllText((Join-Path $script:RepoRoot 'docs/PSReadLine.md')).Replace("`r`n", "`n")
        $section = $doc.Substring(0, $doc.IndexOf("`n## "))
        $dparas = @([regex]::Split($section, '\n\s*\n') | Where-Object { $_.Trim() -and $_ -notmatch '^# ' })
        $dfirst = Get-Flat $dparas[0]
        foreach ($b in $script:Bypasses) { $dfirst | Should -BeLike "*$b*" -Because "docs $b" }
        $dfirst | Should -BeLike '*guardrail, not a boundary*'
        (Get-Flat $dparas[1]) | Should -Be $script:HonestLimits
    }

    It 'copy_clean_readline_strings' {
        $banned = 'approved', 'safe', 'compliant', 'guaranteed', 'secure', '100%', 'bulletproof', 'anonymous', 'break'
        $texts = [ordered]@{}
        $copy = Invoke-InSPModule -ScriptBlock { param($p) $script:SPCopy.GetEnumerator() | Where-Object { $_.Key -like 'READLINE_*' -or $_.Key -in 'ERR_not_production', 'ERR_psreadline_missing' } | ForEach-Object { [pscustomobject]@{ K = $_.Key; V = [string]$_.Value } } }
        @($copy).Count | Should -BeGreaterThan 10
        foreach ($c in $copy) { $texts[$c.K] = $c.V }
        foreach ($cmd in 'Set-PreflightSession', 'Enable-PreflightReadLine', 'Disable-PreflightReadLine') {
            $h = Get-Help $cmd -Full
            # the comment-based help parsed (an unknown keyword line makes PowerShell drop all of it)
            @($h.Description).Count | Should -BeGreaterThan 0 -Because $cmd
            $h.Synopsis | Should -Not -BeLike "$cmd *" -Because $cmd
            $texts["help $cmd"] = ($h | Out-String)
        }
        $texts['docs/PSReadLine.md'] = [System.IO.File]::ReadAllText((Join-Path $script:RepoRoot 'docs/PSReadLine.md'))
        $bad = foreach ($k in $texts.Keys) {
            $lower = $texts[$k].ToLowerInvariant()
            foreach ($w in $banned) { if ($lower -match ('(^|[^a-z0-9_])' + [regex]::Escape($w) + '($|[^a-z0-9_])')) { "$k : $w" } }
            if ($texts[$k].Contains([string][char]0x2014)) { "$k : em dash" }
        }
        @($bad).Count | Should -Be 0 -Because ($bad -join '; ')
        $c = Invoke-InSPModule -ScriptBlock { param($p) $script:SPCopy }
        $c.READLINE_ASK_AGAIN | Should -BeLike 'Press Enter again within 30 seconds to run it without a check*'
        $c.READLINE_INLINE_CONFIRM | Should -BeLike '*uses one preflight*'
        $c.READLINE_HOLD_WARN | Should -BeLike '*policy allows a recorded emergency*'
    }
}

Describe 'Check gap: audit continue is recorded, block mode holds (owner decision Q2, E-132)' {
    BeforeEach {
        $script:Clock = New-TestClock
        $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:Dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        [void][System.IO.Directory]::CreateDirectory($script:Dir)
        $script:Bytes = [byte[]](ConvertTo-TestBytes "Write-Output 'synthetic'`n")
        $script:File = Write-TestFile -Dir $script:Dir -Name 'deploy.ps1' -Bytes $script:Bytes
        $script:FileSha = Get-TestSha256 $script:Bytes
        $script:Events = [System.Collections.Generic.List[object]]::new()
        Set-TestGuardrail
        Set-TestGapLog -Events $script:Events
    }
    BeforeAll {
        # The event log stand-in captures entries; nothing is written to this machine's Application log.
        function Set-TestGapLog {
            param($Events, [bool]$Windows = $true, [switch]$EventFails, [switch]$FileFails)
            $ev = $Events; $evFails = [bool]$EventFails; $fFails = [bool]$FileFails
            $writer = { param([int]$EventId, [string]$EntryType, [string]$Message) if ($evFails) { throw 'synthetic event log failure' }; $ev.Add([pscustomobject]@{ Id = $EventId; Type = $EntryType; Message = $Message }) }.GetNewClosure()
            $win = { $Windows }.GetNewClosure()
            Invoke-InSPModule -Parameters @{ w = $writer; h = $win; f = $fFails } -ScriptBlock {
                param($p)
                $script:SPEventWriter = $p.w
                $script:SPIsWindowsHost = $p.h
                $script:SPGapFileWriter = if ($p.f) { { param([string]$Path, [string]$Text) throw 'synthetic file failure' } } else { { param([string]$Path, [string]$Text) Add-SPGapLogLine -Path $Path -Text $Text } }
            }
        }
        function Set-TestMode {
            param([string]$Mode)
            Invoke-InSPModule -Parameters @{ m = $Mode } -ScriptBlock { param($p) $script:SPReadLineState.Mode = $p.m }
        }
        function Get-LineSha { param([string]$Line) Get-TestSha256 ([byte[]](ConvertTo-TestBytes $Line)) }
        function Get-GapFile { Join-Path $script:Store 'check-gaps.log' }
        function Get-Fields {
            param([string]$Message)
            $h = [ordered]@{}
            foreach ($l in ($Message -split "`r?`n|`t")) { if ($l) { $i = $l.IndexOf('='); $h[$l.Substring(0, $i)] = $l.Substring($i + 1) } }
            $h
        }
    }

    It 'audit_continue_records_a_local_entry (hash, time and reason code only, no line text)' {
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = 'sp_network' }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $line = '.\deploy.ps1 -Target synthetic-host'
        $first = Invoke-TestDecision -Line $line -Dir $script:Dir
        $first.Action | Should -Be 'hold'
        $first.Message | Should -BeLike '*Press Enter again within 30 seconds to run it without a check*'
        $first.Message | Should -BeLike '*recorded in the local log*'
        $first.Message | Should -Not -BeLike '*Nothing is recorded*'
        $script:Events.Count | Should -Be 0 -Because 'nothing is recorded until the person continues'

        $script:Clock.State.Now = $script:Clock.State.Now.AddSeconds(29)
        (Invoke-TestDecision -Line $line -Dir $script:Dir).Action | Should -Be 'accept'
        $script:Events.Count | Should -Be 1
        $e = $script:Events[0]
        $e.Id | Should -Be 41252
        $e.Type | Should -Be 'Warning'
        $f = Get-Fields $e.Message
        @($f.Keys) | Should -Be @('Event', 'Reason', 'LineSha256', 'ContentSha256', 'Time')
        $f.ContentSha256 | Should -BeExactly $script:FileSha
        $f.Event | Should -BeExactly 'check_gap_continued'
        $f.Reason | Should -BeExactly 'check_unavailable'
        $f.LineSha256 | Should -BeExactly (Get-LineSha $line)
        $f.Time | Should -BeExactly '2026-12-14T10:00:29.000Z'
        foreach ($t in 'deploy', 'synthetic', '.ps1', $script:Dir, 'Target') { $e.Message | Should -Not -BeLike "*$t*" -Because $t }
        # nothing about the gap goes to scriptpreflight.com
        Get-Calls $fake | Should -Be @('POST /signoff/check')
        Test-Path -LiteralPath (Get-GapFile) | Should -BeFalse -Because 'on Windows the entry goes to the event log'
    }

    It 'audit_continue_reason_codes (parse error, dynamic, inline, guardrail error)' {
        $cases = @(
            @{ Line = '.\deploy.ps1 )'; Code = 'parse_error'; Routes = @{}; Inline = $false },
            @{ Line = '& $script'; Code = 'dynamic'; Routes = @{}; Inline = $false },
            @{ Line = (Get-LongLine); Code = 'inline_unavailable'; Routes = @{ 'POST /signoff/check' = 'sp_network' }; Inline = $true },
            @{ Line = '.\deploy.ps1'; Code = 'guardrail_error'; Routes = @{ 'POST /signoff/check' = { throw 'synthetic failure' } }; Inline = $false }
        )
        foreach ($c in $cases) {
            $script:Events.Clear()
            $fake = New-FakeTransport -Routes $c.Routes
            Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
            Set-TestGuardrail -Inline $c.Inline
            (Invoke-TestDecision -Line $c.Line -Dir $script:Dir).Action | Should -Be 'hold' -Because $c.Code
            (Invoke-TestDecision -Line $c.Line -Dir $script:Dir).Action | Should -Be 'accept' -Because $c.Code
            $script:Events.Count | Should -Be 1 -Because $c.Code
            $f = Get-Fields $script:Events[0].Message
            $f.Reason | Should -BeExactly $c.Code
            $f.LineSha256 | Should -BeExactly (Get-LineSha $c.Line)
            if ($c.Code -in 'parse_error', 'dynamic') { @($f.Keys) | Should -Not -Contain 'ContentSha256' -Because $c.Code }
            $script:Events[0].Message | Should -Not -BeLike '*synthetic*'
        }
    }

    It 'audit_continue_on_non_windows_writes_the_local_log_file' {
        Set-TestGapLog -Events $script:Events -Windows $false
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = 'sp_timeout' }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $line = '.\deploy.ps1'
        (Invoke-TestDecision -Line $line -Dir $script:Dir).Action | Should -Be 'hold'
        (Invoke-TestDecision -Line $line -Dir $script:Dir).Action | Should -Be 'accept'
        $script:Events.Count | Should -Be 0
        $lines = @([System.IO.File]::ReadAllLines((Get-GapFile)))
        $lines.Count | Should -Be 1
        $f = Get-Fields $lines[0]
        @($f.Keys) | Should -Be @('Event', 'Reason', 'LineSha256', 'ContentSha256', 'Time')
        $f.ContentSha256 | Should -BeExactly $script:FileSha
        $f.Reason | Should -BeExactly 'check_unavailable'
        $f.LineSha256 | Should -BeExactly (Get-LineSha $line)
        $lines[0] | Should -Not -BeLike '*deploy*'
        # a second continue appends
        (Invoke-TestDecision -Line $line -Dir $script:Dir).Action | Should -Be 'hold'
        (Invoke-TestDecision -Line $line -Dir $script:Dir).Action | Should -Be 'accept'
        @([System.IO.File]::ReadAllLines((Get-GapFile))).Count | Should -Be 2
    }

    It 'audit_continue_event_log_unavailable_falls_back_to_the_local_log_file' {
        Set-TestGapLog -Events $script:Events -EventFails
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = 'sp_network' }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'hold'
        (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'accept'
        (Get-Fields @([System.IO.File]::ReadAllLines((Get-GapFile)))[0]).Reason | Should -BeExactly 'check_unavailable'
    }

    It 'audit_continue_that_cannot_be_recorded_holds (never a silent pass)' {
        Set-TestGapLog -Events $script:Events -EventFails -FileFails
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = 'sp_network' }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'hold'
        $d = Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir
        $d.Action | Should -Be 'hold'
        $d.Message | Should -BeLike '*could not be recorded*'
        $d.Message | Should -BeLike '*not run*'
        $d.Message | Should -Not -BeLike '*synthetic*'
        # the pass is gone: the next Enter checks again
        (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'hold'
        (Get-Calls $fake).Count | Should -Be 2
    }

    It 'block_mode_holds_the_line_with_no_continue' {
        Set-TestMode 'block'
        $cases = @(
            @{ Line = '.\deploy.ps1'; Routes = @{ 'POST /signoff/check' = 'sp_network' } },
            @{ Line = '.\deploy.ps1 )'; Routes = @{} },
            @{ Line = '& $script'; Routes = @{} },
            @{ Line = '.\deploy.ps1'; Routes = @{ 'POST /signoff/check' = { throw 'synthetic failure' } } }
        )
        foreach ($c in $cases) {
            $fake = New-FakeTransport -Routes $c.Routes
            Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
            $d = Invoke-TestDecision -Line $c.Line -Dir $script:Dir
            $d.Action | Should -Be 'hold' -Because $c.Line
            $d.Message | Should -BeLike '*block mode*'
            $d.Message | Should -BeLike '*not run*'
            $d.Message | Should -Not -BeLike '*Press Enter again*'
            foreach ($s in 1, 5, 29) {
                $script:Clock.State.Now = $script:Clock.State.Now.AddSeconds($s)
                (Invoke-TestDecision -Line $c.Line -Dir $script:Dir).Action | Should -Be 'hold' -Because "$($c.Line) after $s s"
            }
        }
        $script:Events.Count | Should -Be 0
        Test-Path -LiteralPath (Get-GapFile) | Should -BeFalse
        # the key handler never calls AcceptLine in block mode
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = 'sp_network' }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $rec = New-TestReadLine -Buffer '.\deploy.ps1' -Location $script:Dir
        Invoke-InSPModule -ScriptBlock { param($p) Invoke-SPReadLineKey }
        Invoke-InSPModule -ScriptBlock { param($p) Invoke-SPReadLineKey }
        $rec.Accepted | Should -Be 0
        $rec.Notes.Count | Should -Be 2
        # recovery in block mode: the check answers again and the line goes through
        $fake.Routes['POST /signoff/check'] = (New-CheckResponse -State 'signed_off')
        (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'accept'
    }

    It 'signed_off_lines_run_as_before_in_both_modes (nothing recorded)' {
        foreach ($mode in 'audit', 'block') {
            Set-TestMode $mode
            $fake = New-FakeTransport -Routes (New-RunRoutes -Check (New-CheckResponse -State 'signed_off'))
            Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
            (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'accept' -Because $mode
            (Invoke-TestDecision -Line 'Get-ChildItem' -Dir $script:Dir).Action | Should -Be 'accept' -Because $mode
            $rec = New-TestReadLine -Buffer '.\deploy.ps1' -Location $script:Dir
            Invoke-InSPModule -ScriptBlock { param($p) Invoke-SPReadLineKey }
            $rec.Accepted | Should -Be 1 -Because $mode
        }
        $script:Events.Count | Should -Be 0
        Test-Path -LiteralPath (Get-GapFile) | Should -BeFalse
    }

    It 'emergency_path_unchanged_in_both_modes (open emergency accepts, not signed off holds with the emergency hint)' {
        foreach ($mode in 'audit', 'block') {
            Set-TestMode $mode
            $fake = New-FakeTransport -Routes (New-RunRoutes -Check (New-CheckResponse -State 'emergency_open'))
            Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
            (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'accept' -Because $mode
            Get-Calls $fake | Should -Be @('POST /signoff/check')

            $fake = New-FakeTransport -Routes (New-RunRoutes -Check (New-CheckResponse -State 'not_signed_off' -Mode 'warn'))
            Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
            $d = Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir
            $d.Action | Should -Be 'hold'
            $d.Message | Should -BeLike "*Register-PreflightEmergency -Path '$($script:File)'*"
            $d.Message | Should -Not -BeLike '*Press Enter again*'
            (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'hold'
        }
        $script:Events.Count | Should -Be 0
    }

    It 'enable_sets_audit_by_default_and_block_on_request' {
        $fake = New-FakeTransport -Routes @{}
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        [void](New-TestReadLine -Location $script:Dir)
        Invoke-InSPModule -ScriptBlock { param($p) $script:SPProductionSession = $true; $script:SPReadLineState.Enabled = $false }
        Enable-PreflightReadLine -Confirm:$false
        (Invoke-InSPModule -ScriptBlock { param($p) $script:SPReadLineState.Mode }) | Should -BeExactly 'audit'
        Enable-PreflightReadLine -Mode Block -Confirm:$false
        (Invoke-InSPModule -ScriptBlock { param($p) $script:SPReadLineState.Mode }) | Should -BeExactly 'block'
        Enable-PreflightReadLine -Mode Audit -Confirm:$false
        (Invoke-InSPModule -ScriptBlock { param($p) $script:SPReadLineState.Mode }) | Should -BeExactly 'audit'
        { Enable-PreflightReadLine -Mode Off -Confirm:$false } | Should -Throw
        Disable-PreflightReadLine -Confirm:$false
    }

    It 'check_unavailable_entry_carries_every_file_content_hash (hashes only)' {
        $other = Write-TestFile -Dir $script:Dir -Name 'other.ps1' -Bytes (ConvertTo-TestBytes "Get-Date`n")
        $otherSha = Get-TestSha256 ([System.IO.File]::ReadAllBytes($other))
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = 'sp_network' }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        $line = '.\deploy.ps1; .\other.ps1'
        (Invoke-TestDecision -Line $line -Dir $script:Dir).Action | Should -Be 'hold'
        (Invoke-TestDecision -Line $line -Dir $script:Dir).Action | Should -Be 'accept'
        $f = Get-Fields $script:Events[0].Message
        $f.ContentSha256 | Should -BeExactly ($script:FileSha + ',' + $otherSha)
        foreach ($t in 'deploy', 'other', 'Get-Date', 'synthetic') { $script:Events[0].Message | Should -Not -BeLike "*$t*" -Because $t }
    }

    It 're_enable_without_mode_keeps_block_mode' {
        $fake = New-FakeTransport -Routes @{}
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        [void](New-TestReadLine -Location $script:Dir)
        Invoke-InSPModule -ScriptBlock { param($p) $script:SPProductionSession = $true; $script:SPReadLineState.Enabled = $false }
        Enable-PreflightReadLine -Mode Block -Confirm:$false
        Enable-PreflightReadLine -Confirm:$false
        (Invoke-InSPModule -ScriptBlock { param($p) $script:SPReadLineState.Mode }) | Should -BeExactly 'block'
        Enable-PreflightReadLine -InlineChecks -Force -Confirm:$false -WarningAction SilentlyContinue
        (Invoke-InSPModule -ScriptBlock { param($p) $script:SPReadLineState.Mode }) | Should -BeExactly 'block'
        Enable-PreflightReadLine -Mode Audit -Confirm:$false
        (Invoke-InSPModule -ScriptBlock { param($p) $script:SPReadLineState.Mode }) | Should -BeExactly 'audit'
        Disable-PreflightReadLine -Confirm:$false
    }

    It 'default_writers_refuse_under_the_test_guard (the continue then holds)' {
        Invoke-InSPModule -ScriptBlock { param($p) $script:SPEventWriter = $script:SPDefaultEventWriter; $script:SPGapFileWriter = $script:SPDefaultGapFileWriter; $script:SPIsWindowsHost = { $true } }
        { Invoke-InSPModule -ScriptBlock { param($p) & $script:SPDefaultGapFileWriter (Join-Path $TestDrive 'x.log') 'Event=x' } } | Should -Throw '*test_guard*'
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = 'sp_network' }
        Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
        (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'hold'
        $d = Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir
        $d.Action | Should -Be 'hold'
        $d.Message | Should -BeLike '*could not be recorded*'
        Test-Path -LiteralPath (Get-GapFile) | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $TestDrive 'x.log') | Should -BeFalse
    }

    It 'local_log_file_rotates_to_check_gaps_1_log' {
        Set-TestGapLog -Events $script:Events -Windows $false
        Invoke-InSPModule -ScriptBlock { param($p) $script:SPGapLogMaxBytes = 300 }
        try {
            $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = 'sp_network' }
            Initialize-SPTestState -Fake $fake -TestClock $script:Clock -StoreRoot $script:Store
            foreach ($i in 1..4) {
                (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'hold'
                (Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir).Action | Should -Be 'accept' -Because "continue $i"
            }
            $old = Join-Path $script:Store 'check-gaps.1.log'
            Test-Path -LiteralPath $old | Should -BeTrue
            $kept = @([System.IO.File]::ReadAllLines($old)) + @([System.IO.File]::ReadAllLines((Get-GapFile)))
            $kept.Count | Should -Be 4
            # a second rotation replaces the older file: one older file is kept
            foreach ($i in 1..4) {
                [void](Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir)
                [void](Invoke-TestDecision -Line '.\deploy.ps1' -Dir $script:Dir)
            }
            @(Get-ChildItem -LiteralPath $script:Store -Filter 'check-gaps*').Name | Sort-Object | Should -Be @('check-gaps.1.log', 'check-gaps.log')
        }
        finally { Invoke-InSPModule -ScriptBlock { param($p) $script:SPGapLogMaxBytes = 1048576 } }
    }
}
