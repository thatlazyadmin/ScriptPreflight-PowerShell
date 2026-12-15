BeforeAll {
    . $PSScriptRoot/_Guard.ps1
    . $PSScriptRoot/fixtures/FakeTransport.ps1
    . $PSScriptRoot/fixtures/RunFakes.ps1
    Import-SPModuleForTest
    $script:Synthetic = "Write-Output 'synthetic'`n"
    $script:IsWin = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT

    function Initialize-CopyTest {
        param([scriptblock]$OnRun, [switch]$Throw, $ZoneReader, $ZoneWriter)
        $script:Fake = New-FakeTransport -Routes (New-RunRoutes)
        $script:Runner = New-TestRunner -Fake $script:Fake -OnRun $OnRun -Throw:$Throw
        Initialize-SPTestState -Fake $script:Fake -TestClock $script:Clock -StoreRoot $script:Store
        Set-TestRunHook -Ui (New-TestUi) -Runner $script:Runner -ZoneReader $ZoneReader -ZoneWriter $ZoneWriter
    }
    function Invoke-CopyRun {
        $runErr = $null
        Invoke-WithPreflight -Path $script:File -Where 'Synthetic lab' -Confirm:$false -PassThru -NoOutcomePrompt -ErrorAction SilentlyContinue -ErrorVariable runErr 6>$null
        $script:LastErrors = @($runErr)
    }
}

Describe 'Private run copy (New-SPRunCopy)' {
    BeforeEach {
        $script:Clock = New-TestClock
        $script:Store = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:File = Write-TestFile -Dir $TestDrive -Name 'copy.ps1' -Bytes (ConvertTo-TestBytes $script:Synthetic)
        $script:Sha = Get-TestSha256 ([System.IO.File]::ReadAllBytes($script:File))
    }

    It 'copy_folder_private_and_removed (current user only; gone after a run and after a runner that throws)' {
        $seen = @{ }
        $isWin = $script:IsWin
        $inspect = {
            param($p)
            $dir = Split-Path -Parent $p
            $seen.Dir = $dir
            $seen.Name = Split-Path -Leaf $dir
            $seen.ReadOnly = ([System.IO.File]::GetAttributes($p) -band [System.IO.FileAttributes]::ReadOnly) -ne 0
            if ($isWin) {
                $acl = Get-Acl -LiteralPath $dir
                $seen.Protected = $acl.AreAccessRulesProtected
                $seen.Rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value })
            }
        }.GetNewClosure()
        Initialize-CopyTest -OnRun $inspect
        $r = Invoke-CopyRun
        $r.State | Should -Be 'ran'
        $seen.Name | Should -Match '^r-[0-9a-f]{16}$'
        (Split-Path -Parent $seen.Dir) | Should -Be (Join-Path $script:Store 'run')
        $seen.ReadOnly | Should -BeTrue
        if ($script:IsWin) {
            $seen.Protected | Should -BeTrue
            $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            @($seen.Rules | Sort-Object -Unique) | Should -Be @($me)
        }
        [System.IO.Directory]::Exists($seen.Dir) | Should -BeFalse
        # a runner that throws: the error reaches the caller and the folder is still removed
        Initialize-CopyTest -OnRun $inspect -Throw
        { Invoke-WithPreflight -Path $script:File -Where 'Synthetic lab' -Confirm:$false -NoOutcomePrompt 6>$null } | Should -Throw 'synthetic runner failure'
        [System.IO.Directory]::Exists($seen.Dir) | Should -BeFalse
        @(Get-RunFolder $script:Store).Count | Should -Be 0
    }

    It 'run_root_reparse_point_refused (nothing copied, sent or run)' {
        $elsewhere = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        [void][System.IO.Directory]::CreateDirectory($elsewhere)
        [void][System.IO.Directory]::CreateDirectory($script:Store)
        $link = Join-Path $script:Store 'run'
        if ($script:IsWin) { [void](New-Item -ItemType Junction -Path $link -Value $elsewhere) }
        else { [void](New-Item -ItemType SymbolicLink -Path $link -Value $elsewhere) }
        Initialize-CopyTest
        $r = Invoke-CopyRun
        $r.State | Should -Be 'refused'
        $r.Code | Should -Be 'run_root_reparse_point'
        $script:Fake.Log.Count | Should -Be 0
        $script:Runner.Calls.Count | Should -Be 0
        @([System.IO.Directory]::GetFileSystemEntries($elsewhere)).Count | Should -Be 0
    }

    It 'mark_of_the_web_carried (Zone.Identifier stream on the copy)' -Skip:(-not ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT)) {
        $zone = "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=https://scriptpreflight.com/`r`n"
        Set-Content -LiteralPath $script:File -Stream 'Zone.Identifier' -Value $zone -NoNewline
        $seen = @{ }
        Initialize-CopyTest -OnRun { param($p) $seen.Zone = Get-Content -LiteralPath $p -Stream 'Zone.Identifier' -Raw }.GetNewClosure()
        $r = Invoke-CopyRun
        $r.State | Should -Be 'ran'
        $seen.Zone | Should -BeExactly $zone
        # the stream is not part of the content hash
        $r.ContentSha256 | Should -Be $script:Sha
        # a file without the mark gives a copy without it
        $plain = Write-TestFile -Dir $TestDrive -Name 'plain.ps1' -Bytes (ConvertTo-TestBytes $script:Synthetic)
        $script:File = $plain
        $seen2 = @{ }
        Initialize-CopyTest -OnRun { param($p) $seen2.Streams = @(Get-Item -LiteralPath $p -Stream * | ForEach-Object { $_.Stream }) }.GetNewClosure()
        [void](Invoke-CopyRun)
        $seen2.Streams | Should -Not -Contain 'Zone.Identifier'
    }

    It 'zone_not_carried_refuses (the mark cannot be written: folder removed, nothing sent or run)' {
        $reader = { param([string]$Path) , [byte[]](0x5B, 0x5A, 0x6F) }
        $writer = { param([string]$Path, [byte[]]$Bytes) throw 'synthetic zone write failure' }
        Initialize-CopyTest -ZoneReader $reader -ZoneWriter $writer
        $r = Invoke-CopyRun
        $r.State | Should -Be 'refused'
        $r.Code | Should -Be 'zone_not_carried'
        $script:Fake.Log.Count | Should -Be 0
        $script:Runner.Calls.Count | Should -Be 0
        @(Get-RunFolder $script:Store).Count | Should -Be 0
    }

    It 'stale_copies_removed_after_24h (left by a crash; fresh ones kept)' {
        $root = Join-Path $script:Store 'run'
        [void][System.IO.Directory]::CreateDirectory($root)
        $old = Join-Path $root 'r-0123456789abcdef'
        $fresh = Join-Path $root 'r-fedcba9876543210'
        $other = Join-Path $root 'not-a-copy'
        foreach ($d in $old, $fresh, $other) {
            [void][System.IO.Directory]::CreateDirectory($d)
            $f = Join-Path $d 'script.ps1'
            [System.IO.File]::WriteAllText($f, $script:Synthetic)
            [System.IO.File]::SetAttributes($f, [System.IO.FileAttributes]::ReadOnly)
        }
        $now = $script:Clock.State.Now
        [System.IO.Directory]::SetLastWriteTimeUtc($old, $now.AddHours(-25))
        [System.IO.Directory]::SetLastWriteTimeUtc($fresh, $now.AddHours(-23))
        [System.IO.Directory]::SetLastWriteTimeUtc($other, $now.AddHours(-48))
        Initialize-CopyTest
        [void](Invoke-CopyRun)
        [System.IO.Directory]::Exists($old) | Should -BeFalse
        [System.IO.Directory]::Exists($fresh) | Should -BeTrue
        [System.IO.Directory]::Exists($other) | Should -BeTrue
    }

    It 'parallel_runs_separate_folders (two runspaces at once: distinct folders and keys, each copy hash correct)' {
        $work = {
            param($repo, $file, $store)
            . (Join-Path $repo 'tests/_Guard.ps1')
            . (Join-Path $repo 'tests/fixtures/FakeTransport.ps1')
            . (Join-Path $repo 'tests/fixtures/RunFakes.ps1')
            Import-SPModuleForTest
            $fake = New-FakeTransport -Routes (New-RunRoutes)
            $runner = New-TestRunner -Fake $fake -OnRun { param($p) Start-Sleep -Milliseconds 400 }
            Initialize-SPTestState -Fake $fake -StoreRoot $store
            Set-TestRunHook -Ui (New-TestUi) -Runner $runner
            $r = Invoke-WithPreflight -Path $file -Where 'Synthetic lab' -Confirm:$false -PassThru -NoOutcomePrompt 6>$null
            [pscustomobject]@{
                Folder = (Split-Path -Parent $runner.Calls[0].Path); CopySha = $runner.Calls[0].Sha; Checked = $r.ContentSha256
                Key = (($fake.Log | Where-Object { ([uri]$_.Uri).AbsolutePath -eq '/runs' } | Select-Object -First 1).Body | ConvertFrom-Json).idempotencyKey
            }
        }
        $pool = @()
        foreach ($n in 1, 2) {
            $rs = [runspacefactory]::CreateRunspace()
            $rs.Open()
            $ps = [powershell]::Create()
            $ps.Runspace = $rs
            [void]$ps.AddScript($work.ToString()).AddArgument($script:RepoRoot).AddArgument($script:File).AddArgument($script:Store)
            $pool += [pscustomobject]@{ Ps = $ps; Rs = $rs; Handle = $ps.BeginInvoke() }
        }
        $res = foreach ($p in $pool) {
            try { $p.Ps.EndInvoke($p.Handle) } finally { $p.Ps.Dispose(); $p.Rs.Dispose() }
        }
        $res = @($res)
        $res.Count | Should -Be 2
        $res[0].Folder | Should -Not -Be $res[1].Folder
        $res[0].Key | Should -Not -Be $res[1].Key
        foreach ($x in $res) {
            $x.CopySha | Should -Be $script:Sha
            $x.Checked | Should -Be $script:Sha
            $x.Key | Should -Match '^sp-ps-run-'
            [System.IO.Directory]::Exists($x.Folder) | Should -BeFalse
        }
    }
}
