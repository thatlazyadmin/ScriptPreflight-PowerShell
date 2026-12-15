BeforeAll {
    . $PSScriptRoot/_Guard.ps1
    . $PSScriptRoot/fixtures/FakeTransport.ps1
    . $PSScriptRoot/fixtures/RunFakes.ps1
    . $PSScriptRoot/fixtures/JeaFakes.ps1
    Import-SPModuleForTest
    $script:Synthetic = "Write-Output 'synthetic'`n"
    $script:IsWin = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
    $script:JeaDocPath = Join-Path $script:RepoRoot 'docs/JEA.md'

    function Initialize-SignedTest {
        param($Routes = @{ 'POST /signoff/check' = (New-JeaCheckResponse) }, [switch]$Honour, [string[]]$Roots = @($script:Root), [scriptblock]$OnRun, [switch]$NoConfig)
        $script:Fake = New-FakeTransport -Routes $Routes
        $script:Events = New-TestEventLog
        $script:Runner = New-TestJeaRunner -OnRun $OnRun -Output @('synthetic output')
        Initialize-JeaTestState -Fake $script:Fake -ProgramData $script:Pd -Events $script:Events -Runner $script:Runner -TestClock $script:Clock -StoreRoot $script:Store
        if (-not $NoConfig) { Set-TestJeaConfig -Roots $Roots -Honour:$Honour }
    }
    function Invoke-SignedTest {
        param([string]$Path = $script:File, [string]$Where = 'Synthetic lab')
        $runErr = $null
        $out = Invoke-SignedOffScript -Path $Path -Where $Where -ErrorAction SilentlyContinue -ErrorVariable runErr -InformationAction SilentlyContinue
        # the refusal the command writes (errors caught inside the module, such as a missing Mark of the Web, also reach -ErrorVariable)
        $script:LastErrors = @($runErr | Where-Object { $_.FullyQualifiedErrorId -like '*,Invoke-SignedOffScript' -and $_.TargetObject.PSObject.TypeNames -contains 'ScriptPreflight.ApiError' })
        $out
    }
    function Get-LastCode { if ($script:LastErrors.Count) { [string]$script:LastErrors[-1].TargetObject.Code } else { $null } }
    function Get-Calls { $script:Fake.Log | ForEach-Object { "$($_.Method) " + ([uri]$_.Uri).AbsolutePath } }
    function Assert-Refused {
        param([string]$Code, [string]$Because, [switch]$Sent)
        Get-LastCode | Should -Be $Code -Because $Because
        $script:Runner.Calls.Count | Should -Be 0 -Because $Because
        if (-not $Sent) { $script:Fake.Log.Count | Should -Be 0 -Because $Because }
        @(Get-JeaRunFolder $script:Pd).Count | Should -Be 0 -Because $Because
        $last = $script:Events.Entries[-1]
        $last.EventId | Should -Be 41251 -Because $Because
        $last.Fields.Code | Should -Be $Code -Because $Because
    }
}

Describe 'Invoke-SignedOffScript (JEA, E-125 exception): fake transport, fake runner, injected ProgramData, synthetic text only' -Skip:(-not ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT)) {
    BeforeEach {
        $script:Clock = New-TestClock
        $id = [guid]::NewGuid().ToString('N')
        $script:Pd = Join-Path $TestDrive "pd-$id"
        $script:Store = Join-Path $TestDrive "store-$id"
        $script:Root = Join-Path $TestDrive "Scripts-$id"
        [void][System.IO.Directory]::CreateDirectory($script:Pd)
        [void][System.IO.Directory]::CreateDirectory($script:Root)
        $script:File = Write-TestFile -Dir $script:Root -Name 'deploy.ps1' -Bytes (ConvertTo-TestBytes $script:Synthetic)
        $script:Sha = Get-TestSha256 ([System.IO.File]::ReadAllBytes($script:File))
    }

    It 'runs_signed_off_copy (functional: check with the machine key, record 41250, run the copy, folder removed)' {
        Initialize-SignedTest
        $out = Invoke-SignedTest
        $script:LastErrors.Count | Should -Be 0
        $out | Should -Be 'synthetic output'
        $script:Runner.Calls.Count | Should -Be 1
        Get-Calls | Should -Be @('POST /signoff/check')
        $req = $script:Fake.Log[0]
        $req.Headers['Authorization'] | Should -BeExactly ('Bearer ' + $script:TestCheckKey)
        $req.Headers.ContainsKey('x-workspace-id') | Should -BeFalse
        $req.TimeoutMs | Should -Be 2000
        $body = $req.Body | ConvertFrom-Json
        $body.sha256 | Should -Be $script:Sha
        @($body.PSObject.Properties.Name | Sort-Object) | Should -Be @('sha256', 'textSha256')
        $script:Events.Entries.Count | Should -Be 1
        $e = $script:Events.Entries[0]
        $e.EventId | Should -Be 41250
        $e.Fields.ContentSha256 | Should -Be $script:Sha
        $e.Fields.SignoffId | Should -Be $script:DecisionId
        $e.Fields.SignerInitials | Should -Be 'AL'
        $e.Fields.ConnectedUser | Should -Be $script:JeaUser
        $e.Fields.Where | Should -Be 'Synthetic lab'
        $e.Fields.Time | Should -Be '2026-12-14T10:00:00.000Z'
        @(Get-JeaRunFolder $script:Pd).Count | Should -Be 0
    }

    It 'path_outside_root_refused (sibling prefix, .., another UNC share, a.ps1:x, device paths, wildcards, junction)' {
        $sibling = $script:Root + 'Old'
        [void][System.IO.Directory]::CreateDirectory($sibling)
        $sibFile = Write-TestFile -Dir $sibling -Name 'x.ps1' -Bytes (ConvertTo-TestBytes $script:Synthetic)
        $outside = Join-Path $TestDrive ('outside-' + [guid]::NewGuid().ToString('N'))
        [void][System.IO.Directory]::CreateDirectory($outside)
        [void](Write-TestFile -Dir $outside -Name 'x.ps1' -Bytes (ConvertTo-TestBytes $script:Synthetic))
        [void][System.IO.Directory]::CreateDirectory((Join-Path $script:Root 'sub'))
        $cases = [ordered]@{
            'sibling prefix'            = $sibFile
            'dot dot out of the root'   = (Join-Path $script:Root ('..\' + (Split-Path -Leaf $outside) + '\x.ps1'))
            'dot dot inside the root'   = (Join-Path $script:Root 'sub\..\deploy.ps1')
            'another UNC share'         = '\\fs01\other\x.ps1'
            'UNC sibling prefix'        = '\\fs01\scriptsold\x.ps1'
            'alternate data stream'     = ($script:File + ':x')
            'win32 device path'         = ('\\?\' + $script:File)
            'dot device path'           = ('\\.\' + $script:File)
            'wildcard star'             = (Join-Path $script:Root '*.ps1')
            'wildcard question'         = (Join-Path $script:Root 'deplo?.ps1')
            'wildcard bracket'          = (Join-Path $script:Root '[d]eploy.ps1')
            'relative escape'           = '..\x.ps1'
        }
        foreach ($k in $cases.Keys) {
            Initialize-SignedTest -Roots @($script:Root, '\\fs01\scripts')
            [void](Invoke-SignedTest -Path $cases[$k])
            Assert-Refused -Code 'path_outside_root' -Because $k
        }
        # a junction inside a root that points elsewhere
        $link = Join-Path $script:Root 'link'
        $made = $false
        try { [void](New-Item -ItemType Junction -Path $link -Value $outside -ErrorAction Stop); $made = $true } catch { Set-ItResult -Skipped -Because 'this host cannot create a junction' }
        if ($made) {
            Initialize-SignedTest
            [void](Invoke-SignedTest -Path (Join-Path $link 'x.ps1'))
            Assert-Refused -Code 'path_outside_root' -Because 'junction'
        }
        # control: the same file under the root runs
        Initialize-SignedTest
        [void](Invoke-SignedTest)
        $script:Runner.Calls.Count | Should -Be 1
    }

    It 'ps1_only (psm1, psd1, txt, cmd and no extension refused before anything is sent)' {
        foreach ($name in 'mod.psm1', 'data.psd1', 'notes.txt', 'run.cmd', 'noext', 'deploy.ps1x') {
            $f = Write-TestFile -Dir $script:Root -Name $name -Bytes (ConvertTo-TestBytes $script:Synthetic)
            Initialize-SignedTest
            [void](Invoke-SignedTest -Path $f)
            Assert-Refused -Code 'unsupported' -Because $name
        }
        # a missing .ps1 under the root
        Initialize-SignedTest
        [void](Invoke-SignedTest -Path (Join-Path $script:Root 'missing.ps1'))
        Assert-Refused -Code 'file_not_found' -Because 'missing'
    }

    It 'fail_closed_unreachable (timeout, network, 429, 5xx, kill switch 503, malformed answer)' {
        $cases = [ordered]@{
            timeout          = 'sp_timeout'
            network          = 'sp_network'
            rate_limited     = (New-FakeResponse -Status 429 -Body '' -Headers @{ 'Retry-After' = '5' })
            internal_error   = (New-ErrorResponse -Status 500 -Code 'internal_error')
            request_failed   = (New-FakeResponse -Status 502 -Body 'gateway')
            not_available    = (New-ErrorResponse -Status 503 -Code 'not_available')
            malformed_answer = (New-FakeResponse -Body @{ state = 'weird'; signedOff = $true; mode = 'warn' })
        }
        foreach ($code in $cases.Keys) {
            Initialize-SignedTest -Routes @{ 'POST /signoff/check' = $cases[$code] }
            [void](Invoke-SignedTest)
            Assert-Refused -Code $code -Because $code -Sent
            Get-Calls | Should -Be @('POST /signoff/check') -Because $code
            $script:Fake.Log[0].TimeoutMs | Should -Be 2000
        }
    }

    It 'fail_closed_key_invalid (401 key_invalid, 401 check_key_invalid, 403 forbidden)' {
        foreach ($c in @(@(401, 'key_invalid'), @(401, 'check_key_invalid'), @(403, 'forbidden'))) {
            Initialize-SignedTest -Routes @{ 'POST /signoff/check' = (New-ErrorResponse -Status $c[0] -Code $c[1]) }
            [void](Invoke-SignedTest)
            Assert-Refused -Code $c[1] -Because $c[1] -Sent
        }
    }

    It 'fail_closed_missing_config_or_key (no config, no key, wrong entropy, malformed or empty config)' {
        $cfgDir = Get-JeaConfigDir $script:Pd
        Initialize-SignedTest -NoConfig
        [void](Invoke-SignedTest)
        Assert-Refused -Code 'jea_not_configured' -Because 'no config'

        Initialize-SignedTest
        [System.IO.File]::Delete((Join-Path $cfgDir 'checkkey.bin'))
        [void](Invoke-SignedTest)
        Assert-Refused -Code 'check_key_missing' -Because 'no key'

        Initialize-SignedTest
        [System.IO.File]::WriteAllBytes((Join-Path $cfgDir 'checkkey.entropy'), [byte[]]::new(16))
        [void](Invoke-SignedTest)
        Assert-Refused -Code 'check_key_missing' -Because 'wrong entropy'

        foreach ($bad in '{', '{"allowedRoots":[],"honourReceipts":false}', '{"allowedRoots":["C:\\x\\*"],"honourReceipts":false}', '{"allowedRoots":["relative"],"honourReceipts":false}', '{"allowedRoots":["C:\\x"],"honourReceipts":"yes"}') {
            Initialize-SignedTest
            [System.IO.File]::WriteAllText((Join-Path $cfgDir 'jea.json'), $bad)
            [void](Invoke-SignedTest)
            Assert-Refused -Code 'jea_not_configured' -Because $bad
        }
    }

    It 'fail_closed_policy_states (not_signed_off, rejected, revoked, expired)' {
        foreach ($state in 'not_signed_off', 'rejected', 'revoked', 'expired') {
            Initialize-SignedTest -Routes @{ 'POST /signoff/check' = (New-JeaCheckResponse -State $state) }
            [void](Invoke-SignedTest)
            Assert-Refused -Code $state -Because $state -Sent
        }
    }

    It 'emergency_refused_by_default (emergency_open without jeaEmergencyAllowed, false, or not a boolean)' {
        $answers = @((New-JeaCheckResponse -State 'emergency_open'), (New-JeaCheckResponse -State 'emergency_open' -JeaEmergencyAllowed $false), (New-JeaCheckResponse -State 'emergency_open' -JeaEmergencyAllowed 'true'), (New-JeaCheckResponse -State 'emergency_open' -JeaEmergencyAllowed 1))
        $i = 0
        foreach ($a in $answers) {
            Initialize-SignedTest -Routes @{ 'POST /signoff/check' = $a }
            [void](Invoke-SignedTest)
            Assert-Refused -Code 'emergency_not_allowed' -Because "answer $i" -Sent
            $i++
        }
    }

    It 'emergency_allowed_only_with_jeaEmergencyAllowed (true: the copy runs and 41250 is written)' {
        Initialize-SignedTest -Routes @{ 'POST /signoff/check' = (New-JeaCheckResponse -State 'emergency_open' -JeaEmergencyAllowed $true) }
        [void](Invoke-SignedTest)
        $script:LastErrors.Count | Should -Be 0
        $script:Runner.Calls.Count | Should -Be 1
        $script:Events.Entries[-1].EventId | Should -Be 41250
        $script:Events.Entries[-1].Fields.ContentSha256 | Should -Be $script:Sha
        # the field never turns another state into a run
        Initialize-SignedTest -Routes @{ 'POST /signoff/check' = (New-JeaCheckResponse -State 'not_signed_off' -JeaEmergencyAllowed $true) }
        [void](Invoke-SignedTest)
        Assert-Refused -Code 'not_signed_off' -Sent
    }

    It 'receipt_ignored_unless_honourReceipts (isolation: receipt ws must equal the key workspace learned online)' {
        $key = New-TestReceiptKey
        $now = $script:Clock.State.Now
        $jws = New-TestJws -Key $key -Ws $script:TestWs -Sha $script:Sha -Now $now
        $jwks = New-FakeResponse -Body @{ keys = @($key.Jwk) }
        $online = New-JeaCheckResponse -Receipt $jws

        # honourReceipts off: the receipt is not stored, no key set is fetched, and offline refuses
        Initialize-SignedTest -Routes @{ 'POST /signoff/check' = @($online, 'sp_timeout'); 'GET /.well-known/scriptpreflight-signoff-keys.json' = $jwks }
        [void](Invoke-SignedTest)
        $script:Runner.Calls.Count | Should -Be 1
        [void](Invoke-SignedTest)
        Get-LastCode | Should -Be 'timeout'
        $script:Runner.Calls.Count | Should -Be 1
        Get-Calls | Should -Not -Contain 'GET /.well-known/scriptpreflight-signoff-keys.json'

        # honourReceipts on: learned online, then the verified receipt stands in for a timeout
        Initialize-SignedTest -Honour -Routes @{ 'POST /signoff/check' = @($online, 'sp_timeout'); 'GET /.well-known/scriptpreflight-signoff-keys.json' = $jwks }
        [void](Invoke-SignedTest)
        [void](Invoke-SignedTest)
        $script:LastErrors.Count | Should -Be 0
        $script:Runner.Calls.Count | Should -Be 2
        $script:Events.Entries[-1].EventId | Should -Be 41250
        $script:Events.Entries[-1].Fields.SignoffId | Should -Be $script:DecisionId

        # not for a refusal: a 401 refuses and drops the stored receipts, so a later timeout refuses too
        Initialize-SignedTest -Honour -Routes @{ 'POST /signoff/check' = @($online, (New-ErrorResponse -Status 401 -Code 'key_invalid'), 'sp_timeout'); 'GET /.well-known/scriptpreflight-signoff-keys.json' = $jwks }
        [void](Invoke-SignedTest)
        [void](Invoke-SignedTest)
        Get-LastCode | Should -Be 'key_invalid'
        [void](Invoke-SignedTest)
        Get-LastCode | Should -Be 'timeout'
        $script:Runner.Calls.Count | Should -Be 1

        # not for a 5xx (the server answered)
        Initialize-SignedTest -Honour -Routes @{ 'POST /signoff/check' = @($online, (New-ErrorResponse -Status 500 -Code 'internal_error')); 'GET /.well-known/scriptpreflight-signoff-keys.json' = $jwks }
        [void](Invoke-SignedTest)
        [void](Invoke-SignedTest)
        Get-LastCode | Should -Be 'internal_error'
        $script:Runner.Calls.Count | Should -Be 1

        # isolation: offline, a stored receipt counts only when its ws equals the workspace learned from the key's last online
        # answer. R75: the workspace is learned from the server's own signed receipt (the server is trusted to sign for the key's
        # workspace), so an online receipt for OtherWs is accepted and sets the learned workspace to OtherWs; once the key's
        # last online answer is for TestWs, the stored OtherWs receipt no longer counts.
        $foreign = New-TestJws -Key $key -Ws $script:OtherWs -Sha $script:Sha -Now $now
        $other = Write-TestFile -Dir $script:Root -Name 'other.ps1' -Bytes (ConvertTo-TestBytes "Write-Output 'synthetic other'`n")
        $otherSha = Get-TestSha256 ([System.IO.File]::ReadAllBytes($other))
        $learn = New-JeaCheckResponse -Receipt (New-TestJws -Key $key -Ws $script:TestWs -Sha $otherSha -Now $now)
        Initialize-SignedTest -Honour -Routes @{ 'POST /signoff/check' = @((New-JeaCheckResponse -Receipt $foreign), $learn, 'sp_timeout'); 'GET /.well-known/scriptpreflight-signoff-keys.json' = $jwks }
        [void](Invoke-SignedTest)
        (Invoke-InSPModule -ScriptBlock { param($p) (Read-SPJeaState).WorkspaceId }) | Should -Be $script:OtherWs
        [void](Invoke-SignedTest -Path $other)
        (Invoke-InSPModule -ScriptBlock { param($p) (Read-SPJeaState).WorkspaceId }) | Should -Be $script:TestWs
        $script:Runner.Calls.Count | Should -Be 2
        [void](Invoke-SignedTest)
        Get-LastCode | Should -Be 'timeout'
        $script:Runner.Calls.Count | Should -Be 2

        # a new check key forgets the learned workspace and the stored receipts
        Initialize-SignedTest -Honour -Routes @{ 'POST /signoff/check' = @($online, 'sp_timeout'); 'GET /.well-known/scriptpreflight-signoff-keys.json' = $jwks }
        [void](Invoke-SignedTest)
        Set-TestJeaConfig -Roots @($script:Root) -Honour -Key ('sck_' + ('Q1w2E3r4T5' * 4))
        [void](Invoke-SignedTest)
        Get-LastCode | Should -Be 'timeout'
        $script:Runner.Calls.Count | Should -Be 1
    }

    It 'runs_copy_child_process_absolute_path (the runner gets the PSHOME executable and the copy, never the original)' {
        Initialize-SignedTest
        Push-Location -LiteralPath $script:Root
        try { [void](Invoke-SignedTest -Path '.\deploy.ps1') } finally { Pop-Location }
        $script:Runner.Calls.Count | Should -Be 1
        $call = $script:Runner.Calls[0]
        $exe = if ($PSVersionTable.PSEdition -eq 'Desktop') { Join-Path $PSHOME 'powershell.exe' } else { Join-Path $PSHOME 'pwsh.exe' }
        $call.Executable | Should -BeExactly $exe
        [System.IO.Path]::IsPathRooted($call.Path) | Should -BeTrue
        $call.Path | Should -Not -Be $script:File
        $call.Path | Should -BeLike ((Get-JeaRunRoot $script:Pd) + '\r-*\script.ps1')
        $call.Sha | Should -Be $script:Sha
        $call.ExtraArgs | Should -Be 0
        # the default runner starts that executable by its absolute path with -NoProfile -NonInteractive -File
        $src = Get-Content -LiteralPath (Join-Path $script:ModuleDir 'Private/Runner.ps1') -Raw
        $src | Should -Match ([regex]::Escape('& $Executable -NoProfile -NonInteractive -File $LiteralPath'))
        (Invoke-InSPModule -ScriptBlock { param($p) Get-SPJeaExecutable }) | Should -BeExactly $exe
        # the real runner refuses under the test guard
        { Invoke-InSPModule -ScriptBlock { param($p) & $script:SPDefaultJeaRunner 'C:\x.exe' 'C:\x.ps1' } } | Should -Throw 'test_guard'
    }

    It 'copy_changed_refuses (the copy is edited after the check: refused, recorded, nothing runs)' {
        $edit = {
            param($m, $u, $h, $b)
            foreach ($d in Get-JeaRunFolder $script:Pd) {
                $f = Join-Path $d 'script.ps1'
                [System.IO.File]::SetAttributes($f, [System.IO.FileAttributes]::Normal)
                [System.IO.File]::AppendAllText($f, "Write-Output 'changed'`n")
            }
            New-JeaCheckResponse
        }
        Initialize-SignedTest -Routes @{ 'POST /signoff/check' = $edit }
        [void](Invoke-SignedTest)
        Assert-Refused -Code 'copy_changed' -Sent
        # brief order: the 41250 record comes before the re-hash, so a 41250 followed by a 41251 copy_changed means nothing ran
        @($script:Events.Entries | ForEach-Object { $_.EventId }) | Should -Be @(41250, 41251)
        $script:Events.Entries[0].Fields.ContentSha256 | Should -Be $script:Sha
        $script:Events.Entries[1].Fields.ContentSha256 | Should -Be $script:Sha
        [System.IO.File]::ReadAllText($script:JeaDocPath).Contains('41250 followed by a 41251 with code `copy_changed` means nothing ran') | Should -BeTrue
    }

    It 'malformed_receipt_not_stored (an empty payload segment: the signed-off run goes ahead, no raw error, record kept)' {
        foreach ($bad in 'a..b', '..', 'a.b', 'x.e30.y', ('a.' + ('A' * 3000) + '.b')) {
            Initialize-SignedTest -Honour -Routes @{ 'POST /signoff/check' = @((New-JeaCheckResponse -Receipt $bad), 'sp_timeout'); 'GET /.well-known/scriptpreflight-signoff-keys.json' = (New-FakeResponse -Body @{ keys = @() }) }
            $raw = $null
            [void](Invoke-SignedOffScript -Path $script:File -Where 'Synthetic lab' -ErrorAction SilentlyContinue -ErrorVariable raw -InformationAction SilentlyContinue)
            @($raw | Where-Object { $_.FullyQualifiedErrorId -like '*,Invoke-SignedOffScript' }).Count | Should -Be 0 -Because $bad
            $script:Runner.Calls.Count | Should -Be 1 -Because $bad
            $script:Events.Entries.Count | Should -Be 1 -Because $bad
            $script:Events.Entries[0].EventId | Should -Be 41250 -Because $bad
            # nothing was stored, so offline refuses
            [void](Invoke-SignedTest)
            Get-LastCode | Should -Be 'timeout' -Because $bad
            $script:Runner.Calls.Count | Should -Be 1 -Because $bad
        }
    }

    It 'unexpected_error_recorded_internal_error (any non-coded failure: 41251 internal_error, coded error, nothing runs)' {
        Initialize-SignedTest -Routes @{ 'POST /signoff/check' = 'synthetic unexpected failure' }
        [void](Invoke-SignedTest)
        Assert-Refused -Code 'internal_error' -Sent
        $script:LastErrors[-1].FullyQualifiedErrorId | Should -BeLike 'internal_error,*'
        $script:Events.Entries[-1].Fields.ContentSha256 | Should -Be $script:Sha
        # the exception text never reaches the record
        $script:Events.Entries[-1].Message | Should -Not -Match 'synthetic unexpected failure'
        # the record itself cannot be written either: still a coded refusal, nothing runs
        Initialize-SignedTest -Routes @{ 'POST /signoff/check' = 'synthetic unexpected failure' }
        Invoke-InSPModule -ScriptBlock { param($p) $script:SPEventWriter = { param($i, $t, $m) throw 'synthetic event log failure' } }
        [void](Invoke-SignedTest)
        Get-LastCode | Should -Be 'internal_error'
        $script:Runner.Calls.Count | Should -Be 0
        @(Get-JeaRunFolder $script:Pd).Count | Should -Be 0
        $script:LastErrors[-1].Exception.Message | Should -BeExactly (Invoke-InSPModule -ScriptBlock { param($p) $script:SPCopy.JEA_INTERNAL_ERROR })
    }

    It 'where_required_never_prefilled (mandatory, no default; empty or blank refused; over 120 refused; typed text recorded as typed)' {
        $cmd = Get-Command Invoke-SignedOffScript
        $cmd.Parameters['Where'].Attributes | Where-Object { $_ -is [System.Management.Automation.ParameterAttribute] } | ForEach-Object { $_.Mandatory | Should -BeTrue }
        $ast = (Get-Command Invoke-SignedOffScript).ScriptBlock.Ast
        $param = $ast.Body.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'Where' }
        $param.DefaultValue | Should -BeNullOrEmpty
        foreach ($w in '', '   ', "`t") {
            Initialize-SignedTest
            [void](Invoke-SignedTest -Where $w)
            Assert-Refused -Code 'where_required' -Because "[$w]"
        }
        Initialize-SignedTest
        [void](Invoke-SignedTest -Where ('w' * 121))
        Assert-Refused -Code 'where_too_long'
        Initialize-SignedTest
        [void](Invoke-SignedTest -Where ("  Finance" + [char]0x202E + " SQL`r`nTime=forged  "))
        $script:Events.Entries[-1].Fields.Where | Should -BeExactly 'Finance SQL Time=forged'
        $script:Events.Entries[-1].Fields.Time | Should -Be '2026-12-14T10:00:00.000Z'
        # nothing reads the machine for it
        $src = Get-Content -LiteralPath (Join-Path $script:ModuleDir 'Public/Invoke-SignedOffScript.ps1') -Raw
        $src | Should -Not -Match 'COMPUTERNAME|MachineName|GetHostName|hostname'
    }

    It 'local_record_has_no_script_text (exact fields; no text, output, path, file name or key)' {
        $marker = 'SyntheticMarker7319'
        $f = Write-TestFile -Dir $script:Root -Name 'marker-name.ps1' -Bytes (ConvertTo-TestBytes "Write-Output '$marker'`n")
        Initialize-SignedTest
        [void](Invoke-SignedTest -Path $f)
        Initialize-SignedTest -Routes @{ 'POST /signoff/check' = (New-JeaCheckResponse -State 'rejected') }
        [void](Invoke-SignedTest -Path $f)
        $script:Events.Entries.Count | Should -Be 1
        $all = @($script:Events.Entries)
        Initialize-SignedTest
        [void](Invoke-SignedTest -Path $f)
        $all += @($script:Events.Entries)
        foreach ($e in $all) {
            $e.Message | Should -Not -Match $marker
            $e.Message | Should -Not -Match 'Write-Output|synthetic output|marker-name|Scripts-'
            $e.Message | Should -Not -Match ([regex]::Escape($script:TestCheckKey))
            $e.Message | Should -Not -Match 'sck_'
            $e.Message.Contains($script:Root) | Should -BeFalse
            $expected = if ($e.EventId -eq 41250) { @('ContentSha256', 'SignoffId', 'SignerInitials', 'ConnectedUser', 'Where', 'Time') } else { @('Code', 'ContentSha256', 'SignoffId', 'SignerInitials', 'ConnectedUser', 'Where', 'Time') }
            @($e.Fields.Keys) | Should -Be $expected
        }
        foreach ($e in $all) { $e.EntryType | Should -Be $(if ($e.EventId -eq 41250) { 'Information' } else { 'Warning' }) }
        @($all | Where-Object { $_.EventId -eq 41250 }).Count | Should -Be 1
    }

    It 'refusal_recorded_with_code (41251 Warning with the code and the hash; a failed record write refuses the run)' {
        Initialize-SignedTest -Routes @{ 'POST /signoff/check' = (New-JeaCheckResponse -State 'not_signed_off') }
        [void](Invoke-SignedTest)
        $e = $script:Events.Entries[-1]
        $e.EventId | Should -Be 41251
        $e.EntryType | Should -Be 'Warning'
        $e.Fields.Code | Should -Be 'not_signed_off'
        $e.Fields.ContentSha256 | Should -Be $script:Sha
        $e.Fields.ConnectedUser | Should -Be $script:JeaUser
        $script:LastErrors[-1].FullyQualifiedErrorId | Should -BeLike 'not_signed_off*'
        # the allowed record cannot be written: nothing runs
        Initialize-SignedTest
        Invoke-InSPModule -ScriptBlock { param($p) $script:SPEventWriter = { param($i, $t, $m) throw 'synthetic event log failure' } }
        [void](Invoke-SignedTest)
        Get-LastCode | Should -Be 'record_failed'
        $script:Runner.Calls.Count | Should -Be 0
        @(Get-JeaRunFolder $script:Pd).Count | Should -Be 0
        # the real writer and source registration refuse under the test guard
        { Invoke-InSPModule -ScriptBlock { param($p) & $script:SPDefaultEventWriter 41250 'Information' 'x' } } | Should -Throw 'test_guard'
    }

    It 'crash_copy_removed_by_next_call (recovery: stale r-<hex> folders removed; live, fresh and other folders kept)' {
        Initialize-SignedTest
        $root = Get-JeaRunRoot $script:Pd
        [void][System.IO.Directory]::CreateDirectory($root)
        $stale = Join-Path $root 'r-0123456789abcdef'
        $live = Join-Path $root 'r-fedcba9876543210'
        $other = Join-Path $root 'not-a-copy'
        foreach ($d in $stale, $live, $other) {
            [void][System.IO.Directory]::CreateDirectory($d)
            $f = Join-Path $d 'script.ps1'
            [System.IO.File]::WriteAllText($f, $script:Synthetic)
            [System.IO.File]::SetAttributes($f, [System.IO.FileAttributes]::ReadOnly)
            [System.IO.File]::WriteAllText((Join-Path $d 'lock'), '')
        }
        foreach ($d in $stale, $live, $other) { [System.IO.Directory]::SetLastWriteTimeUtc($d, [datetime]::new(2020, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)) }
        # a live call holds its lock open
        $held = [System.IO.File]::Open((Join-Path $live 'lock'), [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        try { [void](Invoke-SignedTest) } finally { $held.Dispose() }
        $script:Runner.Calls.Count | Should -Be 1
        [System.IO.Directory]::Exists($stale) | Should -BeFalse
        [System.IO.Directory]::Exists($live) | Should -BeTrue
        [System.IO.File]::Exists((Join-Path $live 'script.ps1')) | Should -BeTrue
        [System.IO.Directory]::Exists($other) | Should -BeTrue
        # a folder that is being made (no lock yet, written just now) is kept
        $fresh = Join-Path $root 'r-00112233aabbccdd'
        [void][System.IO.Directory]::CreateDirectory($fresh)
        [void](Invoke-SignedTest)
        [System.IO.Directory]::Exists($fresh) | Should -BeTrue
        # the next call after the live one ended removes it
        [void](Invoke-SignedTest)
        [System.IO.Directory]::Exists($live) | Should -BeFalse
    }

    It 'parallel_invocations_separate_copies (two runspaces at once: distinct folders, both run, both removed)' {
        Initialize-SignedTest
        $work = {
            param($repo, $file, $pd, $store, $root)
            . (Join-Path $repo 'tests/_Guard.ps1')
            . (Join-Path $repo 'tests/fixtures/FakeTransport.ps1')
            . (Join-Path $repo 'tests/fixtures/RunFakes.ps1')
            . (Join-Path $repo 'tests/fixtures/JeaFakes.ps1')
            Import-SPModuleForTest
            $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = (New-JeaCheckResponse) }
            $events = New-TestEventLog
            $seen = @{}
            # each run waits (up to 20 s) until both copies are live, so the two calls overlap for certain
            $runner = New-TestJeaRunner -Output @('synthetic output') -OnRun {
                param($p)
                $runRoot = Split-Path -Parent (Split-Path -Parent $p)
                $until = [datetime]::UtcNow.AddSeconds(20)
                do { $seen.Others = @([System.IO.Directory]::GetDirectories($runRoot)).Count; if ($seen.Others -ge 2) { break }; Start-Sleep -Milliseconds 50 } while ([datetime]::UtcNow -lt $until)
                Start-Sleep -Milliseconds 200
            }.GetNewClosure()
            Initialize-JeaTestState -Fake $fake -ProgramData $pd -Events $events -Runner $runner -StoreRoot $store
            $out = Invoke-SignedOffScript -Path $file -Where 'Synthetic lab' -InformationAction SilentlyContinue
            [pscustomobject]@{ Folder = (Split-Path -Parent $runner.Calls[0].Path); Sha = $runner.Calls[0].Sha; Out = $out; Event = $events.Entries[-1].EventId; Others = $seen.Others }
        }
        $pool = @()
        foreach ($n in 1, 2) {
            $rs = [runspacefactory]::CreateRunspace()
            $rs.Open()
            $ps = [powershell]::Create()
            $ps.Runspace = $rs
            [void]$ps.AddScript($work.ToString()).AddArgument($script:RepoRoot).AddArgument($script:File).AddArgument($script:Pd).AddArgument($script:Store).AddArgument($script:Root)
            $pool += [pscustomobject]@{ Ps = $ps; Rs = $rs; Handle = $ps.BeginInvoke() }
        }
        $res = foreach ($p in $pool) {
            try { $p.Ps.EndInvoke($p.Handle) } finally { $p.Ps.Dispose(); $p.Rs.Dispose() }
        }
        $res = @($res)
        $res.Count | Should -Be 2
        $res[0].Folder | Should -Not -Be $res[1].Folder
        foreach ($x in $res) {
            $x.Sha | Should -Be $script:Sha
            $x.Out | Should -Be 'synthetic output'
            $x.Event | Should -Be 41250
            [System.IO.Directory]::Exists($x.Folder) | Should -BeFalse
        }
        # the two calls overlapped and neither removed the other's live copy
        ($res | Measure-Object -Property Others -Maximum).Maximum | Should -Be 2
        @(Get-JeaRunFolder $script:Pd).Count | Should -Be 0
    }
}
