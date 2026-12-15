BeforeAll {
    . $PSScriptRoot/_Guard.ps1
    . $PSScriptRoot/fixtures/FakeTransport.ps1
    . $PSScriptRoot/fixtures/RunFakes.ps1
    Import-SPModuleForTest
    $script:Synthetic = "Write-Output 'synthetic'`n"

    function Initialize-RunTest {
        param($Routes = (New-RunRoutes), [object[]]$Answers = @(), [bool]$CanAsk = $true, [string]$Session = 'client_token', [object[]]$Output = @(), [scriptblock]$OnRun, [switch]$Throw)
        $script:Fake = New-FakeTransport -Routes $Routes
        $script:Ui = New-TestUi -Answers $Answers -CanAsk $CanAsk
        $script:Runner = New-TestRunner -Fake $script:Fake -Output $Output -OnRun $OnRun -Throw:$Throw
        Initialize-SPTestState -Fake $script:Fake -TestClock $script:Clock -StoreRoot $script:Store -Session $Session
        Set-TestRunHook -Ui $script:Ui -Runner $script:Runner
    }
    function Invoke-TestRun {
        param([hashtable]$Extra = @{})
        $p = @{ Path = $script:File; Confirm = $false; PassThru = $true; NoOutcomePrompt = $true; ErrorAction = 'SilentlyContinue'; InformationAction = 'SilentlyContinue'; WarningAction = 'SilentlyContinue' }
        if (-not $Extra.ContainsKey('Where') -and -not $Extra.ContainsKey('NoWhere')) { $p['Where'] = 'Synthetic lab' }
        foreach ($k in $Extra.Keys) { if ($k -ne 'NoWhere') { $p[$k] = $Extra[$k] } }
        $runErr = $null; $runWarn = $null
        Invoke-WithPreflight @p -ErrorVariable runErr -WarningVariable runWarn 2>$null
        $script:LastErrors = @($runErr)
        $script:LastWarnings = @($runWarn | ForEach-Object { [string]$_ })
    }
    function Get-Calls { $script:Fake.Log | ForEach-Object { "$($_.Method) " + ([uri]$_.Uri).AbsolutePath } }
}

Describe 'Invoke-WithPreflight (E-125 exception): fake transport, fake runner, synthetic text only' {
    BeforeEach {
        $script:Clock = New-TestClock
        $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:File = Write-TestFile -Dir $TestDrive -Name 'run.ps1' -Bytes (ConvertTo-TestBytes $script:Synthetic)
        $script:Sha = Get-TestSha256 ([System.IO.File]::ReadAllBytes($script:File))
    }

    It 'runs_copy_hash_equals_checked (the runner gets the copy; its bytes hash to the checked hash)' {
        Initialize-RunTest
        $r = Invoke-TestRun
        $r.State | Should -Be 'ran'
        $r.Via | Should -Be 'signed_off'
        $r.RunId | Should -Be $script:RunId
        $r.ContentSha256 | Should -Be $script:Sha
        $script:Runner.Calls.Count | Should -Be 1
        $call = $script:Runner.Calls[0]
        $call.Path | Should -Not -Be $script:File
        $call.Path | Should -Match '[\\/]run[\\/]r-[0-9a-f]{16}[\\/]script\.ps1$'
        $call.Sha | Should -Be $script:Sha
        (Get-PostBody $script:Fake '/signoff/check')[0].sha256 | Should -Be $script:Sha
        (Get-PostBody $script:Fake '/runs')[0].sha256 | Should -Be $script:Sha
    }

    It 'edit_between_check_and_run_not_run (original edited: the copy runs; copy changed: copy_changed, runner not called)' {
        # the original is edited after the check answered: the checked copy still runs, unchanged
        $routes = New-RunRoutes -Check { param($m, $u, $h, $b) [System.IO.File]::AppendAllText($script:File, "Write-Output 'edited'`n"); New-CheckResponse }
        Initialize-RunTest -Routes $routes
        $r = Invoke-TestRun
        $r.State | Should -Be 'ran'
        $script:Runner.Calls[0].Sha | Should -Be $script:Sha
        # the private copy is changed after the record: nothing runs
        [System.IO.File]::WriteAllBytes($script:File, (ConvertTo-TestBytes $script:Synthetic))
        $routes = New-RunRoutes -Runs {
            param($m, $u, $h, $b)
            foreach ($d in Get-RunFolder $script:Store) {
                $f = Join-Path $d 'script.ps1'
                [System.IO.File]::SetAttributes($f, [System.IO.FileAttributes]::Normal)
                [System.IO.File]::AppendAllText($f, "Write-Output 'changed'`n")
            }
            New-RunsResponse
        }
        Initialize-RunTest -Routes $routes
        $r = Invoke-TestRun
        $r.State | Should -Be 'refused'
        $r.Code | Should -Be 'copy_changed'
        $script:Runner.Calls.Count | Should -Be 0
        $script:LastErrors[-1].TargetObject.Code | Should -Be 'copy_changed'
        @(Get-RunFolder $script:Store).Count | Should -Be 0
    }

    It 'absolute_path_only (relative input; the runner gets the absolute copy path, never a bare name)' {
        Initialize-RunTest
        Push-Location -LiteralPath $TestDrive
        try { $r = Invoke-TestRun -Extra @{ Path = '.\run.ps1' } } finally { Pop-Location }
        $r.State | Should -Be 'ran'
        $p = $script:Runner.Calls[0].Path
        [System.IO.Path]::IsPathRooted($p) | Should -BeTrue
        $p | Should -BeLike ((Join-Path $script:Store 'run') + '*')
        $p | Should -Not -Be 'script.ps1'
        # the default runner calls the path it is given, after checking it is absolute (no lookup by name)
        $src = Get-Content -LiteralPath (Join-Path $script:ModuleDir 'Private/Runner.ps1') -Raw
        $src | Should -Match 'IsPathRooted'
        $src | Should -Not -Match 'Get-Command|\$env:PATH|Resolve-Path'
    }

    It 'record_before_run (transport order: check, runs, then the runner)' {
        Initialize-RunTest
        [void](Invoke-TestRun)
        $script:Runner.Calls[0].Log | Should -Be @('POST /signoff/check', 'POST /runs')
        $b = (Get-PostBody $script:Fake '/runs')[0]
        $b.channel | Should -Be 'powershell'
        $b.where | Should -Be 'Synthetic lab'
        $b.textSha256 | Should -Match '^[0-9a-f]{64}$'
        @($b.PSObject.Properties.Name | Sort-Object) | Should -Be @('channel', 'idempotencyKey', 'sha256', 'textSha256', 'where')
    }

    It 'block_mode_refuses (not signed off, block: only an emergency is offered; cancel runs nothing)' {
        Initialize-RunTest -Routes (New-RunRoutes -Check (New-CheckResponse -State 'not_signed_off' -Mode 'block')) -Answers @('cancel')
        $r = Invoke-TestRun
        $r.State | Should -Be 'refused'
        $r.Code | Should -Be 'block_mode'
        $script:Ui.Seen[0].Keys | Should -Be @('emergency', 'cancel')
        $script:Runner.Calls.Count | Should -Be 0
        Get-Calls | Should -Be @('POST /signoff/check')
    }

    It 'warn_mode_needs_recorded_emergency (R49: warn offers only a recorded emergency)' {
        foreach ($state in 'not_signed_off', 'rejected', 'revoked', 'expired') {
            Initialize-RunTest -Routes (New-RunRoutes -Check (New-CheckResponse -State $state -Mode 'warn')) -Answers @('cancel')
            $r = Invoke-TestRun
            $r.State | Should -Be 'refused' -Because $state
            $r.Code | Should -Be 'not_signed_off'
            $script:Ui.Seen[0].Keys | Should -Be @('emergency', 'cancel')
            $script:Runner.Calls.Count | Should -Be 0
            @(Get-Calls) -contains 'POST /runs' | Should -BeFalse
        }
        # an interactive yes with a typed reason records the emergency, then runs
        Initialize-RunTest -Routes (New-RunRoutes -Check (New-CheckResponse -State 'not_signed_off' -Mode 'warn')) -Answers @('emergency', 'Synthetic outage fix')
        $r = Invoke-TestRun
        $r.State | Should -Be 'ran'
        $r.Via | Should -Be 'emergency'
        (Get-PostBody $script:Fake '/emergencies')[0].reason | Should -Be 'Synthetic outage fix'
        @(Get-Calls) -contains 'POST /runs' | Should -BeFalse
    }

    It 'policy_unknown_fails_closed (no mode in the answer and /policy unreadable: block, POLICY_UNKNOWN)' {
        foreach ($policy in 'sp_network', (New-ErrorResponse 500 'internal'), (New-FakeResponse -Body @{ policy = @{ localMode = 'maybe' } }), (New-FakeResponse -Body @{ other = 1 })) {
            Initialize-RunTest -Routes (New-RunRoutes -Check (New-CheckResponse -State 'not_signed_off' -NoMode) -Policy $policy) -Answers @('cancel')
            $r = Invoke-TestRun
            $r.Code | Should -Be 'block_mode'
            $script:Ui.Seen[0].Keys | Should -Be @('emergency', 'cancel')
            $script:LastWarnings | Should -Contain (Invoke-InSPModule -ScriptBlock { param($p) $script:SPCopy.POLICY_UNKNOWN })
            $script:Runner.Calls.Count | Should -Be 0
        }
        # a clear warn from /policy is warn
        Initialize-RunTest -Routes (New-RunRoutes -Check (New-CheckResponse -State 'not_signed_off' -NoMode) -Policy (New-FakeResponse -Body @{ policy = @{ localMode = 'warn' } })) -Answers @('cancel')
        (Invoke-TestRun).Code | Should -Be 'not_signed_off'
    }

    It 'emergency_records_and_runs (-Emergency -Reason: POST /emergencies first, then the runner)' {
        Initialize-RunTest -Routes (New-RunRoutes -Check (New-CheckResponse -State 'not_signed_off' -Mode 'block'))
        $r = Invoke-TestRun -Extra @{ Emergency = $true; Reason = 'Synthetic outage fix' }
        $r.State | Should -Be 'ran'
        $r.Via | Should -Be 'emergency'
        $r.RunId | Should -Be $script:RunId
        $script:Runner.Calls[0].Log | Should -Be @('POST /signoff/check', 'POST /emergencies')
        $b = (Get-PostBody $script:Fake '/emergencies')[0]
        @($b.PSObject.Properties.Name | Sort-Object) | Should -Be @('channel', 'idempotencyKey', 'reason', 'sha256', 'where')
        $b.channel | Should -Be 'powershell'
        $b.sha256 | Should -Be $script:Sha
        $script:Ui.Seen.Count | Should -Be 0
    }

    It 'emergency_role_forbidden_runs_nothing' {
        Initialize-RunTest -Routes (New-RunRoutes -Check (New-CheckResponse -State 'not_signed_off' -Mode 'block') -Emergencies (New-ErrorResponse 403 'role_forbidden'))
        $r = Invoke-TestRun -Extra @{ Emergency = $true; Reason = 'Synthetic outage fix' }
        $r.State | Should -Be 'refused'
        $r.Code | Should -Be 'role_forbidden'
        $script:LastErrors[-1].TargetObject.Code | Should -Be 'role_forbidden'
        $script:Runner.Calls.Count | Should -Be 0
        @(Get-RunFolder $script:Store).Count | Should -Be 0
    }

    It 'emergency_open_state_allows (a recorded emergency for this hash: no extra question, emergency recorded, runs)' {
        Initialize-RunTest -Routes (New-RunRoutes -Check (New-CheckResponse -State 'emergency_open' -Mode 'block'))
        $r = Invoke-TestRun -Extra @{ Reason = 'Synthetic outage fix' }
        $r.State | Should -Be 'ran'
        $r.Via | Should -Be 'emergency'
        $script:Ui.Seen.Count | Should -Be 0
        $script:Runner.Calls[0].Log | Should -Be @('POST /signoff/check', 'POST /emergencies')
    }

    It 'unreachable_asks (retry and cancel; proceed offered only with a valid receipt)' {
        # unreachable then signed off: retry works
        Initialize-RunTest -Routes (New-RunRoutes -Check @('sp_timeout', (New-CheckResponse))) -Answers @('retry')
        $r = Invoke-TestRun
        $r.State | Should -Be 'ran'
        $script:Ui.Seen[0].Keys | Should -Be @('retry', 'cancel')
        # 429 and 5xx ask too; cancel runs nothing
        foreach ($fault in (New-FakeResponse -Status 429 -Body @{ error = @{ code = 'rate_limited' } }), (New-ErrorResponse 503 'internal'), 'sp_network') {
            Initialize-RunTest -Routes (New-RunRoutes -Check $fault) -Answers @('cancel')
            $r = Invoke-TestRun
            $r.State | Should -Be 'cancelled'
            $script:Ui.Seen[0].Keys | Should -Be @('retry', 'cancel')
            $script:Runner.Calls.Count | Should -Be 0
            @(Get-Calls) -contains 'POST /runs' | Should -BeFalse
        }
        # a valid receipt for this hash and workspace adds the proceed choice
        Initialize-RunTest -Routes (New-RunRoutes -Check 'sp_timeout') -Answers @('receipt')
        Add-TestReceipt -Sha $script:Sha -Now $script:Clock.State.Now
        $r = Invoke-TestRun
        $script:Ui.Seen[0].Keys | Should -Be @('retry', 'cancel', 'receipt')
        $r.State | Should -Be 'ran'
        $r.Via | Should -Be 'receipt'
        # a receipt of another workspace (R43) or another hash does not
        foreach ($case in @{ ws = $script:OtherWs; sha = $script:Sha }, @{ ws = $script:TestWs; sha = ('f' * 64) }) {
            $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
            Initialize-RunTest -Routes (New-RunRoutes -Check 'sp_timeout') -Answers @('cancel')
            Add-TestReceipt -Sha $case.sha -Ws $case.ws -Now $script:Clock.State.Now
            (Invoke-TestRun).State | Should -Be 'cancelled'
            $script:Ui.Seen[0].Keys | Should -Be @('retry', 'cancel')
        }
        # a 5xx never offers the receipt (only timeout, network and 429 do)
        $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        Initialize-RunTest -Routes (New-RunRoutes -Check (New-ErrorResponse 500 'internal')) -Answers @('cancel')
        Add-TestReceipt -Sha $script:Sha -Now $script:Clock.State.Now
        [void](Invoke-TestRun)
        $script:Ui.Seen[0].Keys | Should -Be @('retry', 'cancel')
    }

    It 'non_interactive_refuses_instead_of_asking (cannot_ask, nothing recorded or run)' {
        $cases = @(
            @{ check = 'sp_timeout'; extra = @{} },
            @{ check = (New-CheckResponse -State 'not_signed_off' -Mode 'block'); extra = @{} },
            @{ check = (New-CheckResponse); extra = @{ NoWhere = $true } }
        )
        foreach ($c in $cases) {
            Initialize-RunTest -Routes (New-RunRoutes -Check $c.check) -CanAsk $false
            $r = Invoke-TestRun -Extra $c.extra
            $r.State | Should -Be 'refused'
            $r.Code | Should -Be 'cannot_ask'
            $script:Ui.Seen.Count | Should -Be 0
            $script:Runner.Calls.Count | Should -Be 0
            @(Get-Calls) -contains 'POST /runs' | Should -BeFalse
        }
        # with every answer given as a parameter, a non-interactive host runs (outcome prompt off)
        Initialize-RunTest -CanAsk $false
        (Invoke-TestRun).State | Should -Be 'ran'
        # the real host test reads -NonInteractive from the command line
        $src = Get-Content -LiteralPath (Join-Path $script:ModuleDir 'Private/Runner.ps1') -Raw
        $src | Should -Match 'GetCommandLineArgs'
    }

    It 'where_typed_never_hostname (no machine name read anywhere in src; an empty where is refused)' {
        $banned = 'COMPUTERNAME', 'MachineName', 'hostname', 'GetHostName', 'GetHostEntry', 'USERDOMAIN'
        foreach ($f in Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'src') -Recurse -File -Include *.ps1, *.psm1, *.psd1) {
            $tokens = $null; $errors = $null
            [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors)
            $bad = foreach ($t in $tokens) { foreach ($b in $banned) { if ($t.Text -match ('(?i)' + $b)) { "$($f.Name): $($t.Text)" } } }
            @($bad).Count | Should -Be 0 -Because ($bad -join '; ')
        }
        # the scan itself finds a probe (parse only, synthetic text)
        $probeTokens = $null
        [void][System.Management.Automation.Language.Parser]::ParseInput('$env:COMPUTERNAME; [Environment]::MachineName; hostname', [ref]$probeTokens, [ref]$null)
        @($probeTokens | Where-Object { $t = $_.Text; @($banned | Where-Object { $t -match ('(?i)' + $_) }).Count -gt 0 }).Count | Should -BeGreaterOrEqual 3
        # typed: the prompt is shown with no default, and what is typed is sent
        Initialize-RunTest -Answers @('  Synthetic' + [char]0x200B + ' lab ' + [char]0x202E)
        $r = Invoke-TestRun -Extra @{ NoWhere = $true }
        $r.State | Should -Be 'ran'
        $script:Ui.Seen[0].Kind | Should -Be 'text'
        (Get-PostBody $script:Fake '/runs')[0].where | Should -BeExactly 'Synthetic lab'
        # empty after cleaning, typed or given: refused
        foreach ($typed in '', '   ', ([string][char]0x200B + [char]0x2066)) {
            Initialize-RunTest -Answers @($typed)
            $r = Invoke-TestRun -Extra @{ NoWhere = $true }
            $r.Code | Should -Be 'where_required'
            $script:Runner.Calls.Count | Should -Be 0
            @(Get-Calls) -contains 'POST /runs' | Should -BeFalse
        }
        Initialize-RunTest
        (Invoke-TestRun -Extra @{ Where = "`t" }).Code | Should -Be 'where_required'
        Get-Calls | Should -BeNullOrEmpty
    }

    It 'where_over_120_refused_not_cut' {
        Initialize-RunTest
        (Invoke-TestRun -Extra @{ Where = ('w' * 121) }).Code | Should -Be 'where_too_long'
        Get-Calls | Should -BeNullOrEmpty
        $script:Runner.Calls.Count | Should -Be 0
        Initialize-RunTest -Answers @(('x' * 121))
        (Invoke-TestRun -Extra @{ NoWhere = $true }).Code | Should -Be 'where_too_long'
        @(Get-Calls) -contains 'POST /runs' | Should -BeFalse
        # exactly 120 after removing hidden characters is kept whole
        Initialize-RunTest
        $w = ('y' * 120) + [char]0x200B
        (Invoke-TestRun -Extra @{ Where = $w }).State | Should -Be 'ran'
        (Get-PostBody $script:Fake '/runs')[0].where | Should -BeExactly ('y' * 120)
        # reasons: over 500 refused, not cut
        Initialize-RunTest -Routes (New-RunRoutes -Check (New-CheckResponse -State 'not_signed_off' -Mode 'block'))
        (Invoke-TestRun -Extra @{ Emergency = $true; Reason = ('r' * 501) }).Code | Should -Be 'reason_too_long'
        @(Get-Calls) -contains 'POST /emergencies' | Should -BeFalse
    }

    It 'one_key_per_run_reused_on_retry (sp-ps-run- + 24 random bytes; same key on retry; new key per run)' {
        Initialize-RunTest -Routes (New-RunRoutes -Runs @('sp_timeout', (New-ErrorResponse 503 'internal'), (New-RunsResponse))) -Answers @('retry', 'retry')
        $r = Invoke-TestRun
        $r.State | Should -Be 'ran'
        $script:Ui.Seen | ForEach-Object { $_.Keys | Should -Be @('retry', 'cancel') }
        $keys = @((Get-PostBody $script:Fake '/runs') | ForEach-Object { $_.idempotencyKey })
        $keys.Count | Should -Be 3
        $keys[0] | Should -Match '^sp-ps-run-[A-Za-z0-9_-]{32}$'
        $keys[1] | Should -BeExactly $keys[0]
        $keys[2] | Should -BeExactly $keys[0]
        $first = $keys[0]
        Initialize-RunTest
        [void](Invoke-TestRun)
        (Get-PostBody $script:Fake '/runs')[0].idempotencyKey | Should -Not -Be $first
        # cancel at the record step: nothing runs
        Initialize-RunTest -Routes (New-RunRoutes -Runs 'sp_network') -Answers @('cancel')
        (Invoke-TestRun).State | Should -Be 'cancelled'
        $script:Runner.Calls.Count | Should -Be 0
    }

    It 'resource_not_found_refuses (no applicable sign-off any more)' {
        Initialize-RunTest -Routes (New-RunRoutes -Runs (New-ErrorResponse 404 'resource_not_found'))
        $r = Invoke-TestRun
        $r.Code | Should -Be 'resource_not_found'
        $script:Runner.Calls.Count | Should -Be 0
    }

    It 'outcome_prompt_after_run (runner first, then the outcome; nothing read from the run)' {
        Initialize-RunTest -Answers @('verified_yes', 'Synthetic note')
        $r = Invoke-TestRun -Extra @{ NoOutcomePrompt = $false }
        $r.State | Should -Be 'ran'
        $script:Runner.Calls[0].Log | Should -Be @('POST /signoff/check', 'POST /runs')
        Get-Calls | Should -Be @('POST /signoff/check', 'POST /runs', "POST /runs/$($script:RunId)/outcome")
        $o = (Get-PostBody $script:Fake "/runs/$($script:RunId)/outcome")[0]
        $o.outcome | Should -Be 'verified_yes'
        $o.note | Should -Be 'Synthetic note'
        $script:Ui.Seen[0].Keys | Should -Be @('verified_yes', 'verified_no', 'failed', 'skip')
        # skip records nothing; -NoOutcomePrompt asks nothing
        Initialize-RunTest -Answers @('skip')
        [void](Invoke-TestRun -Extra @{ NoOutcomePrompt = $false })
        @(Get-Calls) -like '*outcome' | Should -BeNullOrEmpty
        Initialize-RunTest
        [void](Invoke-TestRun)
        $script:Ui.Seen.Count | Should -Be 0
        # a host that cannot ask runs and leaves the outcome for Complete-PreflightRun
        Initialize-RunTest -CanAsk $false
        (Invoke-TestRun -Extra @{ NoOutcomePrompt = $false }).State | Should -Be 'ran'
        @(Get-Calls) -like '*outcome' | Should -BeNullOrEmpty
    }

    It 'no_output_collected (runner output reaches the caller unchanged; src never captures it)' {
        $marker = [pscustomobject]@{ Synthetic = 1 }
        Initialize-RunTest -Output @('synthetic line', 42, $marker)
        $out = @(Invoke-TestRun)
        $out.Count | Should -Be 4
        $out[0] | Should -BeExactly 'synthetic line'
        $out[1] | Should -Be 42
        [object]::ReferenceEquals($out[2], $marker) | Should -BeTrue
        $out[3].PSObject.TypeNames | Should -Contain 'ScriptPreflight.RunResult'
        # errors written by the run reach the caller's error stream unchanged
        Initialize-RunTest -OnRun { param($p) Write-Error -Message 'synthetic run error' -ErrorId 'synthetic_err' }
        [void](Invoke-TestRun)
        @($script:LastErrors | Where-Object { $_.FullyQualifiedErrorId -like 'synthetic_err*' }).Count | Should -Be 1
        # source: no transcript, tee or redirect, and the run call is a bare statement
        $files = Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'src') -Recurse -File -Include *.ps1, *.psm1
        $hits = 0
        foreach ($f in $files) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            foreach ($c in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
                $c.GetCommandName() | Should -Not -BeIn @('Start-Transcript', 'Tee-Object') -Because $f.Name
                if ($c.Extent.Text -like '& $script:SPRunner*' -or $c.Extent.Text -like '& $LiteralPath*' -or $c.Extent.Text -like '& $caller*') {
                    $hits++
                    $c.Redirections.Count | Should -Be 0
                    $pipe = $c.Parent
                    $pipe | Should -BeOfType [System.Management.Automation.Language.PipelineAst]
                    $pipe.PipelineElements.Count | Should -Be 1
                    $pipe.Parent | Should -Not -BeOfType [System.Management.Automation.Language.AssignmentStatementAst]
                    $pipe.Parent | Should -Not -BeOfType [System.Management.Automation.Language.CommandExpressionAst]
                }
            }
        }
        $hits | Should -BeGreaterOrEqual 2
    }

    It 'whatif_runs_nothing_records_nothing' {
        Initialize-RunTest
        $r = Invoke-WithPreflight -Path $script:File -Where 'Synthetic lab' -WhatIf -PassThru -NoOutcomePrompt
        $r | Should -BeNullOrEmpty
        $script:Fake.Log.Count | Should -Be 0
        $script:Runner.Calls.Count | Should -Be 0
        @(Get-RunFolder $script:Store).Count | Should -Be 0
        $cmd = Get-Command Invoke-WithPreflight
        $cmd.Parameters.ContainsKey('WhatIf') | Should -BeTrue
        $meta = [System.Management.Automation.CommandMetadata]::new($cmd)
        $meta.ConfirmImpact | Should -Be 'High'
    }

    It 'tampered_signature_block_changes_checked_hash (R58: a line inserted between the markers is checked, so it is not signed off)' {
        $body = "Write-Output 'synthetic'`r`nGet-Date"
        $good = $body + "`r`n# SIG # Begin signature block`r`n# MIIBszCCAVmgAwIBAgIU`r`n# AAAA+/==`r`n# QUJD`r`n# SIG # End signature block`r`n"
        $bad = $body + "`r`n# SIG # Begin signature block`r`n# MIIBszCCAVmgAwIBAgIU`r`nWrite-Output 'inserted'`r`n# QUJD`r`n# SIG # End signature block`r`n"
        $script:R58BodySha = Get-TestSha256 ([byte[]](ConvertTo-TestBytes $body))
        $bodySha = $script:R58BodySha
        # sign-off exists only for the body hash (the well-formed block is left out)
        $check = {
            param($m, $u, $h, $b)
            if (($b | ConvertFrom-Json).sha256 -eq $script:R58BodySha) { New-CheckResponse } else { New-CheckResponse -State 'not_signed_off' -Mode 'block' }
        }
        $script:File = Write-TestFile -Dir $TestDrive -Name 'run.ps1' -Bytes (ConvertTo-TestBytes $good)
        Initialize-RunTest -Routes (New-RunRoutes -Check $check)
        $r = Invoke-TestRun
        $r.State | Should -Be 'ran'
        $r.ContentSha256 | Should -Be $bodySha
        $script:Runner.Calls[0].Sha | Should -Be (Get-TestSha256 ([System.IO.File]::ReadAllBytes($script:File)))
        $script:File = Write-TestFile -Dir $TestDrive -Name 'run.ps1' -Bytes (ConvertTo-TestBytes $bad)
        $fullSha = Get-TestSha256 ([System.IO.File]::ReadAllBytes($script:File))
        Initialize-RunTest -Routes (New-RunRoutes -Check $check) -Answers @('cancel')
        $r = Invoke-TestRun
        $r.State | Should -Be 'refused'
        $r.Code | Should -Be 'block_mode'
        (Get-PostBody $script:Fake '/signoff/check')[0].sha256 | Should -Be $fullSha
        $fullSha | Should -Not -Be $bodySha
        $script:Runner.Calls.Count | Should -Be 0
        @(Get-Calls) -contains 'POST /runs' | Should -BeFalse
    }

    It 'emergency_flag_on_signed_off_content (POST /runs, no emergency, reason not sent, information line)' {
        Initialize-RunTest
        $iv = $null
        $r = Invoke-WithPreflight -Path $script:File -Where 'Synthetic lab' -Emergency -Reason 'Synthetic outage' -Confirm:$false -PassThru -NoOutcomePrompt -InformationAction SilentlyContinue -InformationVariable iv
        $r.State | Should -Be 'ran'
        $r.Via | Should -Be 'signed_off'
        @(Get-Calls) -contains 'POST /runs' | Should -BeTrue
        @(Get-Calls) -contains 'POST /emergencies' | Should -BeFalse
        ($script:Fake.Log | ForEach-Object { [string]$_.Body }) -join "`n" | Should -Not -Match 'Synthetic outage'
        $msg = Invoke-InSPModule -ScriptBlock { param($p) $script:SPCopy.RUN_EMERGENCY_NOT_NEEDED }
        @($iv | ForEach-Object { [string]$_.MessageData }) | Should -Contain $msg
    }

    It 'confirm_needed_host_cannot_ask (no -Confirm:$false and no way to ask: cannot_ask, nothing copied or sent)' {
        Initialize-RunTest -CanAsk $false
        $runErr = $null
        $r = Invoke-WithPreflight -Path $script:File -Where 'Synthetic lab' -PassThru -NoOutcomePrompt -ErrorAction SilentlyContinue -ErrorVariable runErr -InformationAction SilentlyContinue
        $r.State | Should -Be 'refused'
        $r.Code | Should -Be 'cannot_ask'
        @($runErr)[-1].TargetObject.Code | Should -Be 'cannot_ask'
        $script:Fake.Log.Count | Should -Be 0
        $script:Runner.Calls.Count | Should -Be 0
        @(Get-RunFolder $script:Store).Count | Should -Be 0
    }

    It 'runner_failure_warns_outcome_later (the script stops with an error: the error reaches the caller, copy removed)' {
        Initialize-RunTest -Throw
        $warn = $null
        $thrown = $null
        try { Invoke-WithPreflight -Path $script:File -Where 'Synthetic lab' -Confirm:$false -InformationAction SilentlyContinue -WarningAction SilentlyContinue -WarningVariable warn }
        catch { $thrown = $_ }
        [string]$thrown | Should -Be 'synthetic runner failure'
        $script:Runner.Calls.Count | Should -Be 1
        # no outcome question after a failed hand-off; the warning says how to record it later
        $script:Ui.Seen.Count | Should -Be 0
        $later = [string]::Format((Invoke-InSPModule -ScriptBlock { param($p) $script:SPCopy.RUN_OUTCOME_LATER }), $script:RunId)
        @($warn | ForEach-Object { [string]$_ }) | Should -Contain $later
        @(Get-RunFolder $script:Store).Count | Should -Be 0
    }

    It 'default_runner_refuses_under_guard (and is the runner after import)' {
        Import-SPModuleForTest
        $isDefault = Invoke-InSPModule -ScriptBlock { param($p) [object]::ReferenceEquals($script:SPRunner, $script:SPDefaultRunner) }
        $isDefault | Should -BeTrue
        $probe = Join-Path $TestDrive 'never-run.ps1'
        [System.IO.File]::WriteAllText($probe, "Write-Output 'synthetic'`n")
        { Invoke-InSPModule -Parameters @{ f = $probe } -ScriptBlock { param($p) & $script:SPRunner $p.f $null } } | Should -Throw 'test_guard'
        # end to end with the default runner: refused under the guard after the record, the copy is removed
        $script:Fake = New-FakeTransport -Routes (New-RunRoutes)
        Initialize-SPTestState -Fake $script:Fake -TestClock $script:Clock -StoreRoot $script:Store
        Set-TestRunHook -Ui (New-TestUi)
        { Invoke-WithPreflight -Path $script:File -Where 'Synthetic lab' -Confirm:$false -NoOutcomePrompt 6>$null } | Should -Throw 'test_guard'
        @(Get-RunFolder $script:Store).Count | Should -Be 0
    }

    It 'unsupported_extension_records_nothing (.ps1 only)' {
        foreach ($name in 'a.psm1', 'a.psd1', 'a.cmd', 'a.txt', 'a.ps1.txt') {
            $f = Write-TestFile -Dir $TestDrive -Name $name -Bytes (ConvertTo-TestBytes $script:Synthetic)
            Initialize-RunTest
            $r = Invoke-TestRun -Extra @{ Path = $f }
            $r.State | Should -Be 'refused' -Because $name
            $r.Code | Should -Be 'unsupported'
            $script:Fake.Log.Count | Should -Be 0
            @(Get-RunFolder $script:Store).Count | Should -Be 0
        }
    }

    It 'sign_in_required (no session, or a check key session: nothing copied or sent)' {
        foreach ($s in 'none', 'check_key') {
            Initialize-RunTest -Session $s
            $r = Invoke-TestRun
            $r.State | Should -Be 'refused'
            $r.Code | Should -Be $(if ($s -eq 'none') { 'not_signed_in' } else { 'member_required' })
            $script:Fake.Log.Count | Should -Be 0
        }
        # a 401 on the check signs nothing in and runs nothing
        Initialize-RunTest -Routes (New-RunRoutes -Check (New-ErrorResponse 401 'unauthenticated'))
        (Invoke-TestRun).Code | Should -Be 'not_signed_in'
        $script:Runner.Calls.Count | Should -Be 0
    }
}

Describe 'Register-PreflightEmergency' {
    BeforeEach {
        $script:Clock = New-TestClock
        $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:File = Write-TestFile -Dir $TestDrive -Name 'em.ps1' -Bytes (ConvertTo-TestBytes $script:Synthetic)
        $script:Sha = Get-TestSha256 ([System.IO.File]::ReadAllBytes($script:File))
    }

    It 'register_emergency_records_and_runs_nothing' {
        Initialize-RunTest
        $r = Register-PreflightEmergency -Path $script:File -Reason 'Synthetic outage fix' -Where 'Synthetic lab'
        $r.RunId | Should -Be $script:RunId
        $r.State | Should -Be 'emergency_open'
        $r.RetroDueAt | Should -Not -BeNullOrEmpty
        Get-Calls | Should -Be @('POST /emergencies')
        $b = (Get-PostBody $script:Fake '/emergencies')[0]
        $b.sha256 | Should -Be $script:Sha
        $b.channel | Should -Be 'powershell'
        $b.idempotencyKey | Should -Match '^sp-ps-em-'
        $script:Runner.Calls.Count | Should -Be 0
        @(Get-RunFolder $script:Store).Count | Should -Be 0
        # the same declaration again reuses the key (a retry never makes a second record)
        [void](Register-PreflightEmergency -Path $script:File -Reason 'Synthetic outage fix' -Where 'Synthetic lab')
        $k = @((Get-PostBody $script:Fake '/emergencies') | ForEach-Object { $_.idempotencyKey })
        $k[1] | Should -BeExactly $k[0]
    }

    It 'register_emergency_role_forbidden_and_typed_limits' {
        Initialize-RunTest -Routes (New-RunRoutes -Emergencies (New-ErrorResponse 403 'role_forbidden'))
        { Register-PreflightEmergency -Path $script:File -Reason 'Synthetic' -Where 'Synthetic lab' } | Should -Throw -ErrorId 'role_forbidden'
        Initialize-RunTest
        { Register-PreflightEmergency -Path $script:File -Reason ('r' * 501) -Where 'Synthetic lab' } | Should -Throw -ErrorId 'reason_too_long'
        { Register-PreflightEmergency -Path $script:File -Reason 'Synthetic' -Where ('w' * 121) } | Should -Throw -ErrorId 'where_too_long'
        $script:Fake.Log.Count | Should -Be 0
        # where asked when not given; a host that cannot ask refuses
        Initialize-RunTest -Answers @('Synthetic lab')
        (Register-PreflightEmergency -Path $script:File -Reason 'Synthetic').RunId | Should -Be $script:RunId
        Initialize-RunTest -CanAsk $false
        { Register-PreflightEmergency -Path $script:File -Reason 'Synthetic' } | Should -Throw -ErrorId 'cannot_ask'
    }
}
