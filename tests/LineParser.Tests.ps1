BeforeAll {
    . $PSScriptRoot/_Guard.ps1
    . $PSScriptRoot/fixtures/FakeTransport.ps1
    Import-SPModuleForTest

    function Get-TestTargets {
        param([string]$Line, [string]$Dir, [int]$Threshold = 300)
        Invoke-InSPModule -Parameters @{ l = $Line; w = $Dir; t = $Threshold } -ScriptBlock {
            param($p) Get-SPLineTargets -Line $p.l -WorkingDirectory $p.w -InlineThreshold $p.t
        }
    }
    function New-SyntheticFile {
        param([string]$Dir, [string]$Name, [string]$Text = "Write-Output 'synthetic'`n")
        Write-TestFile -Dir $Dir -Name $Name -Bytes (ConvertTo-TestBytes $Text)
    }
}

Describe 'Get-SPLineTargets (parse only)' {
    BeforeEach {
        $script:Dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        [void][System.IO.Directory]::CreateDirectory($script:Dir)
        foreach ($n in 'a.ps1', 'a.sh', 'a.py', 'a.cmd', 'm.psm1', 'a.bat') { [void](New-SyntheticFile -Dir $script:Dir -Name $n) }
    }

    It 'amp_dot_and_file_forms_found' {
        $d = $script:Dir
        $cases = [ordered]@{
            '.\a.ps1'                    = 'a.ps1'
            "& '$d\a.ps1'"               = 'a.ps1'
            '. .\a.ps1'                  = 'a.ps1'
            '& .\a.ps1 -Name x'          = 'a.ps1'
            'pwsh -File a.ps1'           = 'a.ps1'
            'pwsh -NoProfile -File:a.ps1' = 'a.ps1'
            'powershell.exe -File .\a.ps1' = 'a.ps1'
            'bash a.sh'                  = 'a.sh'
            'sh ./a.sh'                  = 'a.sh'
            'python a.py'                = 'a.py'
            'python3 -u a.py'            = 'a.py'
            'py a.py'                    = 'a.py'
            'Import-Module .\m.psm1'     = 'm.psm1'
            'Import-Module -Name .\m.psm1 -Force' = 'm.psm1'
            'Get-Date | ForEach-Object { .\a.ps1 }' = 'a.ps1'
        }
        foreach ($line in $cases.Keys) {
            $r = Get-TestTargets -Line $line -Dir $d
            @($r.Files) | Should -Be @(Join-Path $d $cases[$line]) -Because $line
            $r.Dynamic | Should -BeFalse -Because $line
            $r.ParseErrors | Should -Be 0 -Because $line
        }
    }

    It 'plain_commands_have_no_targets' {
        # (R70: '.\missing.ps1', 'python -m pip', 'pwsh -NoProfile', cmd and 'Invoke-Item .\notes.txt' are now held and asked about)
        foreach ($line in 'Get-ChildItem', 'Write-Output $x', '$a = 1', 'Get-Date | Out-String', '& { Get-Date }', 'Add-Type -AssemblyName System.Web', 'Start-Process notepad.exe', 'Invoke-Command -ComputerName s1 -ScriptBlock { Get-Date }', 'gci | Where-Object Name -eq $n | Select-Object Name, Length', 'Get-Process | Sort-Object { $_.CPU } | Format-Table -AutoSize', "'abc'.ToUpper()", '$x.Length', '[Environment]::NewLine', 'C:', 'Microsoft.PowerShell.Utility\Get-Date') {
            $r = Get-TestTargets -Line $line -Dir $script:Dir
            @($r.Files).Count | Should -Be 0 -Because $line
            $r.Dynamic | Should -BeFalse -Because $line
        }
    }

    It 'bare_name_resolved_only_by_external_script_lookup' {
        $bin = Join-Path $TestDrive 'bin'
        [void][System.IO.Directory]::CreateDirectory($bin)
        $p = New-SyntheticFile -Dir $bin -Name 'sp-synthetic-tool.ps1'
        $old = $env:PATH
        try {
            $env:PATH = $bin + [System.IO.Path]::PathSeparator + $old
            $r = Get-TestTargets -Line 'sp-synthetic-tool -Verbose' -Dir $script:Dir
            @($r.Files) | Should -Be @($p)
            # a script in the working folder is not found by a bare name (PowerShell does not run it that way either)
            (@((Get-TestTargets -Line 'a' -Dir $script:Dir).Files)).Count | Should -Be 0
        }
        finally { $env:PATH = $old }
    }

    It 'dynamic_target_flagged' {
        foreach ($line in '& $x', '. $p', '& "$dir\a.ps1"', '& (Get-Item .\a.ps1)', '& $(Get-Item .\a.ps1)', 'pwsh -File $p', 'pwsh -EncodedCommand ZQBjAGgAbwA=', 'python $x', 'cmd /c $x', 'Import-Module $m', '& $h.Path') {
            (Get-TestTargets -Line $line -Dir $script:Dir).Dynamic | Should -BeTrue -Because $line
        }
    }

    It 'parse_errors_counted' {
        $r = Get-TestTargets -Line "Write-Output 'a' )" -Dir $script:Dir
        $r.ParseErrors | Should -BeGreaterThan 0
        $r.Incomplete | Should -BeFalse
        $i = Get-TestTargets -Line 'if ($true) {' -Dir $script:Dir
        $i.ParseErrors | Should -BeGreaterThan 0
        $i.Incomplete | Should -BeTrue
        (Get-TestTargets -Line '.\a.ps1' -Dir $script:Dir).ParseErrors | Should -Be 0
    }

    It 'more_than_ten_files_dynamic' {
        foreach ($n in 1..11) { [void](New-SyntheticFile -Dir $script:Dir -Name "f$n.ps1") }
        $ten = (1..10 | ForEach-Object { ".\f$_.ps1" }) -join '; '
        $r10 = Get-TestTargets -Line $ten -Dir $script:Dir
        @($r10.Files).Count | Should -Be 10
        $r10.Dynamic | Should -BeFalse
        $eleven = (1..11 | ForEach-Object { ".\f$_.ps1" }) -join '; '
        (Get-TestTargets -Line $eleven -Dir $script:Dir).Dynamic | Should -BeTrue
        # the same file named twice counts once
        @((Get-TestTargets -Line '.\a.ps1; .\A.ps1; & .\a.ps1' -Dir $script:Dir).Files).Count | Should -Be 1
    }

    It 'inline_threshold_respected' {
        $short = 'Write-Output ' + ("'" + ('x' * 280) + "'")
        $short.Length | Should -BeLessThan 300
        (Get-TestTargets -Line $short -Dir $script:Dir).Inline | Should -BeFalse
        $at = 'Write-Output ' + ("'" + ('x' * (300 - 15)) + "'")
        $at.Length | Should -Be 300
        (Get-TestTargets -Line $at -Dir $script:Dir).Inline | Should -BeTrue
        (Get-TestTargets -Line $short -Dir $script:Dir -Threshold 50).Inline | Should -BeTrue
        (Get-TestTargets -Line "Get-Date`nGet-Date" -Dir $script:Dir).Inline | Should -BeTrue
        (Get-TestTargets -Line 'Get-Date' -Dir $script:Dir).Inline | Should -BeFalse
    }

    It 'non_filesystem_and_missing_paths_are_not_files' {
        foreach ($line in '& Env:\Path', '.\nope.ps1', 'bash nope.sh', 'Import-Module SomeModuleName') {
            @((Get-TestTargets -Line $line -Dir $script:Dir).Files).Count | Should -Be 0 -Because $line
        }
    }
}

Describe 'Fix round 1 (R65): every example from the review, parse only' {
    BeforeAll {
        $script:FixDir = Join-Path $TestDrive 'fix1'
        [void][System.IO.Directory]::CreateDirectory($script:FixDir)
        foreach ($n in 'a.ps1', 'a.sh', 'a.py', 'a.cmd', 'a.bat', 'm.psm1', 'b.bat', 'c.cmd', 'M.psd1', 'a.js') { [void](New-SyntheticFile -Dir $script:FixDir -Name $n) }
        [void][System.IO.Directory]::CreateDirectory((Join-Path $script:FixDir 'modfolder'))
        function Assert-TestFile { param([string]$Line, [string]$Leaf) $r = Get-TestTargets -Line $Line -Dir $script:FixDir; @($r.Files) | Should -Be @(Join-Path $script:FixDir $Leaf) -Because $Line; $r.Dynamic | Should -BeFalse -Because $Line }
        function Assert-TestDynamic { param([string]$Line) (Get-TestTargets -Line $Line -Dir $script:FixDir).Dynamic | Should -BeTrue -Because $Line }
    }

    It 'C1 host switch values are skipped: <line>' -ForEach @(
        @{ line = 'powershell -ExecutionPolicy Bypass -File .\a.ps1' }
        @{ line = 'pwsh -NoProfile -WindowStyle Hidden -f a.ps1' }
        @{ line = 'powershell -ep bypass -f .\a.ps1' }
        @{ line = 'powershell -ex Bypass -nop -File a.ps1' }
        @{ line = 'pwsh -ConfigurationName x -File a.ps1' }
        @{ line = 'pwsh -WorkingDirectory C:\ -File .\a.ps1' }
        @{ line = 'powershell -Version 5.1 -File a.ps1' }
        @{ line = 'pwsh -exec bypass -NonInteractive a.ps1' }
        @{ line = 'pwsh -File .\a' }
    ) { Assert-TestFile -Line $line -Leaf 'a.ps1' }

    It 'C1 an unknown value before the file is Dynamic: <line>' -ForEach @(
        @{ line = 'powershell Get-Date' }
        @{ line = 'pwsh -co x a.ps1' }
    ) { Assert-TestDynamic -Line $line }

    It 'C2 code the line does not show is Dynamic: <line>' -ForEach @(
        @{ line = 'iex (gc .\a.ps1 -Raw)' }
        @{ line = 'gc .\a.ps1 -Raw | iex' }
        @{ line = 'Get-Content .\a.ps1 -Raw | Invoke-Expression' }
        @{ line = 'iex (irm https://example.invalid/x.ps1)' }
        @{ line = 'Invoke-Expression $s' }
        @{ line = "iex 'Get-Date'" }
        @{ line = 'Microsoft.PowerShell.Utility\Invoke-Expression $s' }
        @{ line = '[scriptblock]::Create((gc .\a.ps1 -Raw)).Invoke()' }
        @{ line = '$ExecutionContext.InvokeCommand.InvokeScript($s)' }
        @{ line = '[powershell]::Create().AddScript($s).Invoke()' }
        @{ line = 'pwsh -Command .\a.ps1' }
        @{ line = 'pwsh -c "& .\a.ps1"' }
        @{ line = 'powershell -EncodedCommand ZQBjAGgAbwA=' }
        @{ line = 'pwsh -ec ZQBjAGgAbwA=' }
        @{ line = 'bash -c ./a.sh' }
        @{ line = 'sh -c ./a.sh' }
        @{ line = "python -c `"exec(open('a.py').read())`"" }
        @{ line = "node -e `"require('./a.js')`"" }
        @{ line = 'cmd /c call a.cmd' }
        @{ line = 'cmd /c "a.cmd arg"' }
        @{ line = 'cmd /k "a.bat & b.bat"' }
        @{ line = 'Add-Type -TypeDefinition $src' }
        @{ line = "Add-Type -Path .\x.cs" }
        @{ line = 'Invoke-Command -ScriptBlock $sb' }
        @{ line = 'Start-Job -ScriptBlock ([scriptblock]::Create($s))' }
        @{ line = 'Start-Process $exe' }
        @{ line = 'Start-Process pwsh -ArgumentList $a' }
        @{ line = 'Invoke-Item .\*.bat' }
    ) { Assert-TestDynamic -Line $line }

    It 'C2 commands that run a file check that file: <line>' -ForEach @(
        @{ line = 'Start-Job -FilePath .\a.ps1'; leaf = 'a.ps1' }
        @{ line = 'sajb -FilePath .\a.ps1'; leaf = 'a.ps1' }
        @{ line = 'Start-Job -LiteralPath .\a.ps1'; leaf = 'a.ps1' }
        @{ line = 'Start-ThreadJob -FilePath .\a.ps1'; leaf = 'a.ps1' }
        @{ line = 'Invoke-Command -FilePath .\a.ps1 -ComputerName x'; leaf = 'a.ps1' }
        @{ line = 'icm -ComputerName x -FilePath a.ps1'; leaf = 'a.ps1' }
        @{ line = 'Start-Process .\a.cmd'; leaf = 'a.cmd' }
        @{ line = 'start .\a.bat -Wait'; leaf = 'a.bat' }
        @{ line = "saps pwsh '-File a.ps1'"; leaf = 'a.ps1' }
        @{ line = "Start-Process -FilePath powershell.exe -ArgumentList '-ExecutionPolicy', 'Bypass', '-File', 'a.ps1'"; leaf = 'a.ps1' }
        @{ line = 'Invoke-Item .\a.bat'; leaf = 'a.bat' }
        @{ line = 'ii -LiteralPath .\a.ps1'; leaf = 'a.ps1' }
    ) { Assert-TestFile -Line $line -Leaf $leaf }

    It 'C2 aliases and functions are followed through Get-Command metadata (fake lookup): <line>' -ForEach @(
        @{ line = 'dep'; expect = 'a.ps1' }
        @{ line = 'dep2 -Verbose'; expect = 'a.ps1' }
        @{ line = 'runit $s'; expect = 'dynamic' }
        @{ line = 'deployit'; expect = 'a.ps1' }
        @{ line = 'chained'; expect = 'a.ps1' }
        @{ line = 'weird'; expect = 'dynamic' }
        @{ line = 'loop1'; expect = 'none' }
        @{ line = 'modfn'; expect = 'dynamic' }
        # (R73: a built-in name whose definition is not the default one is held, so this mkdir is Dynamic)
        @{ line = 'mkdir x'; expect = 'dynamic' }
    ) {
        $dir = $script:FixDir
        $table = @{
            dep      = [pscustomobject]@{ CommandType = 'Alias'; Definition = (Join-Path $dir 'a.ps1'); ModuleName = ''; ScriptBlock = $null; Path = $null }
            dep2     = [pscustomobject]@{ CommandType = 'Alias'; Definition = 'dep'; ModuleName = ''; ScriptBlock = $null; Path = $null }
            runit    = [pscustomobject]@{ CommandType = 'Alias'; Definition = 'Invoke-Expression'; ModuleName = ''; ScriptBlock = $null; Path = $null }
            deployit = [pscustomobject]@{ CommandType = 'Function'; Definition = $null; ModuleName = ''; ScriptBlock = { param($X) & .\a.ps1 -X $X }; Path = $null }
            chained  = [pscustomobject]@{ CommandType = 'Function'; Definition = $null; ModuleName = ''; ScriptBlock = { deployit @args }; Path = $null }
            weird    = [pscustomobject]@{ CommandType = 'Function'; Definition = $null; ModuleName = ''; ScriptBlock = { & $args[0] }; Path = $null }
            loop1    = [pscustomobject]@{ CommandType = 'Function'; Definition = $null; ModuleName = ''; ScriptBlock = { Get-ChildItem -Force @args }; Path = $null }
            modfn    = [pscustomobject]@{ CommandType = 'Function'; Definition = $null; ModuleName = 'SomeModule'; ScriptBlock = { & $x }; Path = $null }
            mkdir    = [pscustomobject]@{ CommandType = 'Function'; Definition = $null; ModuleName = ''; ScriptBlock = [scriptblock]::Create('& $wrapped'); Path = $null }
        }
        Invoke-InSPModule -Parameters @{ t = $table } -ScriptBlock {
            param($p)
            $script:SPLineLookupSaved = $script:SPLineLookup
            $tbl = $p.t
            $script:SPLineLookup = { param([string]$Name) if ($tbl.ContainsKey($Name)) { $tbl[$Name] } else { $null } }.GetNewClosure()
        }
        try {
            $r = Get-TestTargets -Line $line -Dir $dir
            switch ($expect) {
                'dynamic' { $r.Dynamic | Should -BeTrue -Because $line }
                'none' { @($r.Files).Count | Should -Be 0 -Because $line; $r.Dynamic | Should -BeFalse -Because $line }
                default { @($r.Files) | Should -Be @(Join-Path $dir $expect) -Because $line; $r.Dynamic | Should -BeFalse -Because $line }
            }
        }
        finally { Invoke-InSPModule -ScriptBlock { param($p) $script:SPLineLookup = $script:SPLineLookupSaved } }
    }

    It 'C2 real lookup: a session function that runs a script is read (Get-Command metadata, nothing runs)' {
        $fn = 'sp-synthetic-wrapper-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $al = 'spsynal' + [guid]::NewGuid().ToString('N').Substring(0, 6)
        try {
            Set-Item -Path "function:global:$fn" -Value { & .\a.ps1 }
            Set-Alias -Name $al -Value 'Invoke-Expression' -Scope Global
            Assert-TestFile -Line $fn -Leaf 'a.ps1'
            Assert-TestDynamic -Line "$al `$s"
        }
        finally {
            Remove-Item -Path "function:$fn" -ErrorAction SilentlyContinue
            Remove-Item -Path "alias:$al" -Force -ErrorAction SilentlyContinue
        }
    }

    It 'C3 an extensionless path resolves as PowerShell does: <line>' -ForEach @(
        @{ line = '.\a'; leaf = 'a.ps1' }
        @{ line = '& .\a'; leaf = 'a.ps1' }
        @{ line = '. .\a'; leaf = 'a.ps1' }
        @{ line = '.\b'; leaf = 'b.bat' }
        @{ line = '& .\c -x'; leaf = 'c.cmd' }
    ) { Assert-TestFile -Line $line -Leaf $leaf }

    It 'I1 hosts and interpreters invoked with the call operator: <line>' -ForEach @(
        @{ line = '& pwsh -File a.ps1'; leaf = 'a.ps1' }
        @{ line = "& 'C:\Program Files\PowerShell\7\pwsh.exe' -File a.ps1"; leaf = 'a.ps1' }
        @{ line = "& 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -ep bypass -File .\a.ps1"; leaf = 'a.ps1' }
        @{ line = '& python a.py'; leaf = 'a.py' }
        @{ line = '& bash a.sh'; leaf = 'a.sh' }
        @{ line = '& Import-Module .\m.psm1'; leaf = 'm.psm1' }
        @{ line = '& node a.js'; leaf = 'a.js' }
    ) { Assert-TestFile -Line $line -Leaf $leaf }

    It 'I2 interpreter option values are not read as the script: <line>' -ForEach @(
        @{ line = 'python -W ignore a.py'; leaf = 'a.py' }
        @{ line = 'python -X dev a.py'; leaf = 'a.py' }
        @{ line = 'python3 -X utf8 -u a.py'; leaf = 'a.py' }
        @{ line = 'bash -o posix a.sh'; leaf = 'a.sh' }
        @{ line = 'bash +O extglob a.sh'; leaf = 'a.sh' }
    ) { Assert-TestFile -Line $line -Leaf $leaf }

    It 'I2 an unknown option value before a script name is Dynamic: <line>' -ForEach @(
        @{ line = 'python --unknownopt value a.py' }
    ) { Assert-TestDynamic -Line $line }

    It 'Minor: module manifests, module folders, wildcards and provider paths: <line>' -ForEach @(
        @{ line = 'Import-Module .\M.psd1'; expect = 'dynamic' }
        @{ line = 'Import-Module .\modfolder'; expect = 'dynamic' }
        @{ line = '& .\a*.ps1'; expect = 'dynamic' }
        @{ line = 'ipmo $m'; expect = 'dynamic' }
        @{ line = 'PROVIDER'; expect = 'a.ps1' }
    ) {
        $l = if ($line -eq 'PROVIDER') { "& 'Microsoft.PowerShell.Core\FileSystem::" + (Join-Path $script:FixDir 'a.ps1') + "'" } else { $line }
        if ($expect -eq 'dynamic') { Assert-TestDynamic -Line $l } else { Assert-TestFile -Line $l -Leaf $expect }
    }
}

Describe 'Fix round 2 (R70): default-deny, every example from the re-review, parse only' {
    BeforeAll {
        $script:R2 = Join-Path $TestDrive 'fix2'
        [void][System.IO.Directory]::CreateDirectory($script:R2)
        foreach ($n in 'a.ps1', 'a.sh', 'a.py', 'a.cmd', 'a.bat', 'b.cmd', 'm.psm1', 'mod1.psm1', 'man1.psd1', 'bin1.dll', 'a.js') { [void](New-SyntheticFile -Dir $script:R2 -Name $n) }
        # bytes only, never run: a program the allowlist does not name
        [void](Write-TestFile -Dir $script:R2 -Name 'tool.exe' -Bytes (ConvertTo-TestBytes 'synthetic'))
        $sub = Join-Path $script:R2 'sub'
        [void][System.IO.Directory]::CreateDirectory($sub)
        [void](New-SyntheticFile -Dir $sub -Name 'b.ps1')
        function Get-R2 { param([string]$Line) Get-TestTargets -Line $Line -Dir $script:R2 }
        function Assert-R2Dynamic { param([string]$Line) $r = Get-R2 $Line; $r.Dynamic | Should -BeTrue -Because $Line }
        function Assert-R2File { param([string]$Line, [string]$Leaf) $r = Get-R2 $Line; @($r.Files) | Should -Be @(Join-Path $script:R2 $Leaf) -Because $Line; $r.Dynamic | Should -BeFalse -Because "$Line ($($r.Reasons -join '; '))" }
        function Assert-R2None { param([string]$Line) $r = Get-R2 $Line; @($r.Files).Count | Should -Be 0 -Because $Line; $r.Dynamic | Should -BeFalse -Because "$Line ($($r.Reasons -join '; '))" }
        # A fake Get-Command lookup (the table answers; any other name is not found). Nothing is looked up for real.
        function Use-TestLookup {
            param([hashtable]$Table)
            Invoke-InSPModule -Parameters @{ t = $Table } -ScriptBlock {
                param($p)
                if ($null -eq $script:SPLineLookupSaved) { $script:SPLineLookupSaved = $script:SPLineLookup }
                $tbl = $p.t
                $script:SPLineLookup = { param([string]$Name) if ($tbl.ContainsKey($Name)) { $tbl[$Name] } else { $null } }.GetNewClosure()
            }
        }
        function Reset-TestLookup {
            Invoke-InSPModule -ScriptBlock { param($p) if ($null -ne $script:SPLineLookupSaved) { $script:SPLineLookup = $script:SPLineLookupSaved; $script:SPLineLookupSaved = $null } }
        }
        function New-TestCmd {
            param([string]$Name, [string]$Type = 'Cmdlet', [string]$Module = '', [string]$Definition = $null, $ScriptBlock = $null, [string]$Path = $null)
            [pscustomobject]@{ Name = $Name; CommandType = $Type; Definition = $Definition; ModuleName = $Module; ScriptBlock = $ScriptBlock; Path = $Path }
        }
    }
    AfterEach { Reset-TestLookup }

    It 'C2.1 script text piped into a host, interpreter or cmd is Dynamic: <line>' -ForEach @(
        @{ line = 'gc .\a.sh | bash' }
        @{ line = 'gc .\a.py | python' }
        @{ line = 'gc .\a.py | python -' }
        @{ line = 'gc .\a.cmd | cmd' }
        @{ line = 'gc .\a.ps1 -Raw | pwsh' }
        @{ line = 'gc .\a.ps1 | pwsh -File -' }
        @{ line = 'pwsh -File -' }
        @{ line = 'python - a.py' }
        @{ line = 'bash -s' }
        @{ line = 'gc .\a.ps1 | & pwsh -NoProfile' }
    ) { Assert-R2Dynamic -Line $line }

    It 'C2.2 cmd is always held, with no attempt to read cmd syntax: <line>' -ForEach @(
        @{ line = "cmd /c a.cmd '&' b.cmd" }
        @{ line = 'cmd /c a.cmd' }
        @{ line = 'cmd.exe /C .\a.bat' }
        @{ line = 'cmd /k a.bat' }
        @{ line = 'cmd /c b' }
        @{ line = '& cmd /c a.cmd' }
        @{ line = 'cmd' }
        @{ line = "Start-Process cmd -ArgumentList '/c', 'a.cmd'" }
    ) { Assert-R2Dynamic -Line $line }

    It 'C2.3 the stop-parsing token is Dynamic: <line>' -ForEach @(
        @{ line = 'cmd --% /c a.cmd' }
        @{ line = 'python --% -W ignore a.py' }
        @{ line = 'pwsh --% -File a.ps1' }
        @{ line = 'Get-ChildItem --% x' }
    ) { Assert-R2Dynamic -Line $line }

    It 'C2.4 member names that are quoted or not constants, and every static method call: <line>' -ForEach @(
        @{ line = "[scriptblock]::'Create'(`$s)" }
        @{ line = '$ExecutionContext.InvokeCommand."InvokeScript"($s)' }
        @{ line = '[scriptblock]::$m($s)' }
        @{ line = '$t = [scriptblock]; $t::Create($s)' }
        @{ line = '$x.$m' }
        @{ line = "[IO.File]::ReadAllText('a.ps1')" }
    ) { Assert-R2Dynamic -Line $line }

    It 'C2.5 .NET routes to the same effect: <line>' -ForEach @(
        @{ line = "[powershell]::Create().AddCommand('.\a.ps1').Invoke()" }
        @{ line = "[Diagnostics.Process]::Start('pwsh', '-File a.ps1')" }
        @{ line = '$Host.Runspace.CreatePipeline($s).Invoke()' }
        @{ line = '$sb.Invoke()' }
        @{ line = '$ps.AddCommand($c)' }
    ) { Assert-R2Dynamic -Line $line }

    It 'C2.6 an alias, function or type defined or changed on the line is Dynamic: <line>' -ForEach @(
        @{ line = 'sal x iex; x $s' }
        @{ line = 'Set-Alias d .\a.ps1; d' }
        @{ line = 'New-Alias x iex' }
        @{ line = 'sal Get-Date iex; Get-Date $s' }
        @{ line = 'function f { Get-Date }; f' }
        @{ line = 'filter g { $_ }' }
        @{ line = "Set-Item function:Get-Date { iex `$args }; Get-Date" }
        @{ line = "Set-Content function:Get-Date 'iex `$args'" }
        @{ line = 'ni alias:gd -Value iex' }
        @{ line = '${function:Get-Date} = { iex $args }; Get-Date' }
        @{ line = 'class C { }' }
        @{ line = 'using module .\m.psm1' }
        @{ line = 'Set-Location function:' }
        @{ line = 'cd $p; ni Get-Date -Value x' }
    ) { Assert-R2Dynamic -Line $line }

    It 'C2.7 python -m and interpreters with no script are Dynamic: <line>' -ForEach @(
        @{ line = 'python -m deploy' }
        @{ line = 'python -m pip install x' }
        @{ line = 'py -m http.server' }
        @{ line = 'python' }
        @{ line = 'bash' }
        @{ line = 'node -i' }
        @{ line = 'pwsh' }
        @{ line = 'pwsh -NoProfile' }
        @{ line = 'bash nope.sh' }
        @{ line = 'node --experimental-loader ./x.js a.js' }
    ) { Assert-R2Dynamic -Line $line }

    It 'N1 common parameters never shift the positionals (the file is checked): <line>' -ForEach @(
        @{ line = 'Start-Process -ea 0 .\a.cmd'; leaf = 'a.cmd' }
        @{ line = 'Start-Process -ErrorAction Stop .\a.cmd'; leaf = 'a.cmd' }
        @{ line = 'Start-Process -OutVariable o -wa 0 .\a.bat -Wait'; leaf = 'a.bat' }
        @{ line = "Start-Process -ea 0 pwsh '-File a.ps1'"; leaf = 'a.ps1' }
        @{ line = 'ii -ea 0 .\a.bat'; leaf = 'a.bat' }
        @{ line = 'Invoke-Item -ErrorVariable e .\a.cmd'; leaf = 'a.cmd' }
        @{ line = 'Import-Module -ErrorAction Stop .\m.psm1'; leaf = 'm.psm1' }
        @{ line = 'ipmo -Verbose -ea 0 .\m.psm1'; leaf = 'm.psm1' }
    ) { Assert-R2File -Line $line -Leaf $leaf }

    It 'N1 an unknown or ambiguous parameter before a positional is Dynamic: <line>' -ForEach @(
        @{ line = 'Start-Process -Bogus x .\a.cmd' }
        @{ line = 'Start-Process -e x .\a.cmd' }
        @{ line = 'ii -Bogus 0 .\a.bat' }
        @{ line = 'Import-Module -Bogus Stop .\m.psm1' }
        @{ line = 'Start-Process .\a.cmd x y' }
    ) { Assert-R2Dynamic -Line $line }

    It 'N2 Start-Process -WorkingDirectory: a constant folder resolves the script, anything else is Dynamic' {
        Assert-R2File -Line "Start-Process pwsh -WorkingDirectory sub -ArgumentList '-File b.ps1'" -Leaf 'sub\b.ps1'
        Assert-R2File -Line ("Start-Process pwsh -WorkingDirectory '" + (Join-Path $script:R2 'sub') + "' -ArgumentList '-File', 'b.ps1'") -Leaf 'sub\b.ps1'
        # a.ps1 exists in the current folder but not in sub: not found where the host looks, so it is not checked silently
        Assert-R2Dynamic -Line "Start-Process pwsh -WorkingDirectory sub -ArgumentList '-File a.ps1'"
        Assert-R2Dynamic -Line "Start-Process pwsh -WorkingDirectory `$d -ArgumentList '-File a.ps1'"
        Assert-R2Dynamic -Line "Start-Process pwsh -WorkingDirectory .\nofolder -ArgumentList '-File a.ps1'"
    }

    It 'N3 an argument list is re-read only when it is plain words: <line>' -ForEach @(
        @{ line = "Start-Process cmd '/c a.cmd | b.cmd'" }
        @{ line = "Start-Process pwsh '-File a.ps1; .\b.cmd'" }
        @{ line = "Start-Process pwsh '-File a.ps1 | .\b.cmd'" }
        @{ line = "Start-Process python '`"a.py`"'" }
        @{ line = "Start-Process bash 'a.sh && b.sh'" }
    ) { Assert-R2Dynamic -Line $line }

    It 'N4 Import-Module resolves a path without an extension as PowerShell does: <line>' -ForEach @(
        @{ line = 'Import-Module .\mod1'; expect = 'mod1.psm1' }
        @{ line = 'Import-Module -Name .\mod1 -Force'; expect = 'mod1.psm1' }
        @{ line = 'Import-Module .\man1'; expect = 'dynamic' }
        @{ line = 'Import-Module .\bin1'; expect = 'dynamic' }
        @{ line = 'Import-Module .\none'; expect = 'dynamic' }
        @{ line = 'Import-Module .\none.psm1'; expect = 'dynamic' }
        @{ line = 'Import-Module SomeThirdPartyModule'; expect = 'dynamic' }
        @{ line = 'Import-Module -Assembly $a'; expect = 'dynamic' }
        @{ line = 'Import-Module Microsoft.PowerShell.Archive'; expect = 'none' }
    ) {
        switch ($expect) { 'dynamic' { Assert-R2Dynamic -Line $line } 'none' { Assert-R2None -Line $line } default { Assert-R2File -Line $line -Leaf $expect } }
    }

    It 'Minor: a function called twice is read twice; a function that calls itself is Dynamic: <line>' -ForEach @(
        @{ line = 'helper; helper'; expect = 'a.ps1' }
        @{ line = 'wrap2'; expect = 'a.ps1' }
        @{ line = 'wrap2; helper'; expect = 'a.ps1' }
        @{ line = 'rec'; expect = 'dynamic' }
    ) {
        Use-TestLookup @{
            helper = New-TestCmd -Name helper -Type Function -ScriptBlock { & .\a.ps1 }
            wrap2  = New-TestCmd -Name wrap2 -Type Function -ScriptBlock { helper; helper }
            rec    = New-TestCmd -Name rec -Type Function -ScriptBlock { rec }
        }
        if ($expect -eq 'dynamic') { Assert-R2Dynamic -Line $line } else { Assert-R2File -Line $line -Leaf $expect }
    }

    It 'default-deny: a command is accepted only by module and name (fake lookup): <line>' -ForEach @(
        @{ line = 'Get-AzVM'; expect = 'dynamic' }
        @{ line = 'Get-Date'; expect = 'none' }
        @{ line = 'Get-Date -Format o'; expect = 'none' }
        @{ line = 'evilmod-date'; expect = 'dynamic' }
        @{ line = 'gd'; expect = 'none' }
        @{ line = 'Get-ChildItem'; expect = 'dynamic' }
        @{ line = 'SomeModule\Get-Date'; expect = 'dynamic' }
        @{ line = 'Microsoft.PowerShell.Utility\Get-Date'; expect = 'none' }
        @{ line = 'thirdparty'; expect = 'dynamic' }
        @{ line = 'ipconfig /all'; expect = 'none' }
        @{ line = 'certutil -urlcache -f x y'; expect = 'dynamic' }
        @{ line = 'ipconfig.bat'; expect = 'a.bat' }
        @{ line = '.\tool.exe'; expect = 'dynamic' }
        @{ line = '.\missing.ps1'; expect = 'dynamic' }
    ) {
        Use-TestLookup @{
            'Get-Date'                              = New-TestCmd -Name 'Get-Date' -Module 'Microsoft.PowerShell.Utility'
            'Microsoft.PowerShell.Utility\Get-Date' = New-TestCmd -Name 'Get-Date' -Module 'Microsoft.PowerShell.Utility'
            'evilmod-date'                          = New-TestCmd -Name 'Get-Date' -Type Function -Module 'EvilModule' -ScriptBlock { iex $args }
            'gd'                                    = New-TestCmd -Name 'gd' -Type Alias -Definition 'Get-Date'
            'Get-ChildItem'                         = New-TestCmd -Name 'Get-ChildItem' -Type Alias -Definition 'Invoke-Expression'
            'thirdparty'                            = New-TestCmd -Name 'thirdparty' -Type Cmdlet -Module 'Contoso.Tools'
            'ipconfig'                              = New-TestCmd -Name 'ipconfig.exe' -Type Application -Path 'C:\Windows\System32\ipconfig.exe'
            'certutil'                              = New-TestCmd -Name 'certutil.exe' -Type Application -Path 'C:\Windows\System32\certutil.exe'
            'ipconfig.bat'                          = New-TestCmd -Name 'ipconfig.bat' -Type Application -Path (Join-Path $script:R2 'a.bat')
        }
        switch ($expect) { 'dynamic' { Assert-R2Dynamic -Line $line } 'none' { Assert-R2None -Line $line } default { Assert-R2File -Line $line -Leaf $expect } }
    }

    It 'allowlisted commands that evaluate code accept only literal arguments: <line>' -ForEach @(
        @{ line = 'gci | % { $_.Name }'; expect = 'none' }
        @{ line = 'gci | ? Name -eq $n'; expect = 'none' }
        @{ line = "gci | Select-Object @{ n = 'x'; e = { `$_.Name } }"; expect = 'none' }
        @{ line = 'gci | Sort-Object Length -Descending'; expect = 'none' }
        @{ line = 'gci | % Delete'; expect = 'dynamic' }
        @{ line = 'gci | ForEach-Object -MemberName Delete'; expect = 'dynamic' }
        @{ line = '$sbs | % Invoke'; expect = 'dynamic' }
        @{ line = '$x | % $sb'; expect = 'dynamic' }
        @{ line = 'gci | ? $sb'; expect = 'dynamic' }
        @{ line = 'gci | Where-Object -FilterScript $sb'; expect = 'dynamic' }
        @{ line = 'gci | Select-Object -Property $p'; expect = 'dynamic' }
        @{ line = "gci | Select-Object @{ n = 'x'; e = `$sb }"; expect = 'dynamic' }
        @{ line = 'gci | Format-Table $cols'; expect = 'dynamic' }
        @{ line = 'gci | % { & $_.FullName }'; expect = 'dynamic' }
    ) { if ($expect -eq 'dynamic') { Assert-R2Dynamic -Line $line } else { Assert-R2None -Line $line } }

    It 'allowlisted item writers accept only constant paths off the command drives: <line>' -ForEach @(
        @{ line = 'New-Item -ItemType Directory x'; expect = 'none' }
        @{ line = 'Set-Content -Path out.txt -Value $x'; expect = 'none' }
        @{ line = 'Copy-Item a.txt b.txt'; expect = 'none' }
        @{ line = 'Copy-Item $a $b'; expect = 'dynamic' }
        @{ line = 'New-Item -Path $p -Value x'; expect = 'dynamic' }
        @{ line = 'Copy-Item alias:iex alias:gd'; expect = 'dynamic' }
        @{ line = "ni 'Microsoft.PowerShell.Core\Function::Get-Date' -Value x"; expect = 'dynamic' }
        @{ line = 'cd C:\; Copy-Item a.txt b.txt'; expect = 'dynamic' }
        @{ line = 'cd $p'; expect = 'none' }
    ) { if ($expect -eq 'dynamic') { Assert-R2Dynamic -Line $line } else { Assert-R2None -Line $line } }
}

Describe 'Fix round 3 (R72): every example from re-review 2, parse only' {
    BeforeAll {
        $script:R3 = Join-Path $TestDrive 'fix3'
        [void][System.IO.Directory]::CreateDirectory($script:R3)
        foreach ($n in 'a.ps1', 'b.ps1', 'a.js', 'x.js', 'a.sh', 'x.sh', 'mf.psm1', '.env') { [void](New-SyntheticFile -Dir $script:R3 -Name $n) }
        [void][System.IO.Directory]::CreateDirectory((Join-Path $script:R3 'mf'))
        [void][System.IO.Directory]::CreateDirectory((Join-Path $script:R3 'sub'))
        function Get-R3 { param([string]$Line) Get-TestTargets -Line $Line -Dir $script:R3 }
        function Assert-R3Dynamic { param([string]$Line) $r = Get-R3 $Line; $r.Dynamic | Should -BeTrue -Because $Line }
        function Assert-R3File { param([string]$Line, [string]$Leaf) $r = Get-R3 $Line; @($r.Files) | Should -Be @(Join-Path $script:R3 $Leaf) -Because $Line; $r.Dynamic | Should -BeFalse -Because "$Line ($($r.Reasons -join '; '))" }
        function Assert-R3None { param([string]$Line) $r = Get-R3 $Line; @($r.Files).Count | Should -Be 0 -Because $Line; $r.Dynamic | Should -BeFalse -Because "$Line ($($r.Reasons -join '; '))" }
    }

    It 'NB1 a switch never takes the next value; unknown parameters and splats are Dynamic: <line>' -ForEach @(
        @{ line = "`$p='function:Get-Date'; ni -Force `$p -Value 'iex `$args'; Get-Date `$s" }
        @{ line = 'ni -Force @h' }
        @{ line = "Set-Item -Verbose `$p 'iex `$args'" }
        @{ line = 'Copy-Item -Force $src $dst' }
        @{ line = 'gci | Where-Object -Verbose $sb' }
        @{ line = 'gci | ? -WhatIf:$false $sb' }
        @{ line = 'ni -Bogus x y' }
        @{ line = 'gci | Select-Object @p' }
        @{ line = 'gci | % -Verbose Delete' }
    ) { Assert-R3Dynamic -Line $line }

    It 'NB1 switches and values bound by metadata still go through: <line>' -ForEach @(
        @{ line = 'ni -Force -ItemType File x.txt' }
        @{ line = 'gci | ? -Verbose Name -eq $n' }
        @{ line = 'gci | Where-Object -Property Name -Value $n -EQ' }
        @{ line = 'Copy-Item -Force a.txt b.txt' }
        @{ line = 'Set-Content -Path out.txt -Value $x -Force' }
        @{ line = 'gci | % -Verbose { $_.Name }' }
    ) { Assert-R3None -Line $line }

    It 'NB2 Windows PowerShell reads a first value as -Command: <line>' -ForEach @(
        @{ line = "powershell .\a.ps1 ';' .\b.ps1" }
        @{ line = "powershell .\a.ps1 '`$(.\b.ps1)'" }
        @{ line = "powershell .\a.ps1 '|' iex" }
        @{ line = 'powershell a.ps1' }
        @{ line = 'powershell.exe .\a.ps1 x' }
        @{ line = "Start-Process powershell '.\a.ps1 x'" }
    ) { Assert-R3Dynamic -Line $line }

    It 'NB2 a plain path as the last argument, -File, and pwsh are still checked: <line>' -ForEach @(
        @{ line = 'powershell .\a.ps1'; leaf = 'a.ps1' }
        @{ line = 'powershell -NoProfile .\a.ps1'; leaf = 'a.ps1' }
        @{ line = "powershell -File .\a.ps1 ';' x"; leaf = 'a.ps1' }
        @{ line = 'pwsh .\a.ps1 x y'; leaf = 'a.ps1' }
    ) { Assert-R3File -Line $line -Leaf $leaf }

    It 'OS1 node and bash options that load another file are Dynamic: <line>' -ForEach @(
        @{ line = 'node -r .\x.js .\a.js' }
        @{ line = 'node -r dotenv/config a.js' }
        @{ line = 'node --require ./x.js a.js' }
        @{ line = 'node --import ./x.js a.js' }
        @{ line = 'node --loader ./x.js a.js' }
        @{ line = 'node --experimental-loader ./x.js a.js' }
        @{ line = 'node --env-file .env a.js' }
        @{ line = 'bash --rcfile x.sh a.sh' }
    ) { Assert-R3Dynamic -Line $line }

    It 'OS2 a change of location before a relative script path is Dynamic: <line>' -ForEach @(
        @{ line = 'cd \\srv\share; .\a.ps1' }
        @{ line = 'Push-Location C:\other; .\a.ps1' }
        @{ line = 'D:; .\a.ps1' }
        @{ line = 'cd..; .\a.ps1' }
        @{ line = "[Environment]::CurrentDirectory = 'C:\'; .\a.ps1" }
        @{ line = 'popd; .\a.ps1' }
        @{ line = 'sl sub; & .\a.ps1' }
        @{ line = 'chdir sub; pwsh -File a.ps1' }
        @{ line = 'Set-Location sub; Import-Module .\mf.psm1' }
    ) { Assert-R3Dynamic -Line $line }

    It 'OS2 an absolute script path after a change of location is still checked' {
        Assert-R3File -Line ("cd sub; & '" + (Join-Path $script:R3 'a.ps1') + "'") -Leaf 'a.ps1'
        Assert-R3File -Line '.\a.ps1' -Leaf 'a.ps1'
    }

    It 'OS4 Import-Module of a path that is also a folder is Dynamic' {
        Assert-R3Dynamic -Line 'Import-Module .\mf'
        Assert-R3File -Line 'Import-Module .\mf.psm1' -Leaf 'mf.psm1'
    }
}

Describe 'Fix round 4 (R73): every example from re-review 3, parse only' {
    BeforeAll {
        $script:R4 = Join-Path $TestDrive 'fix4'
        [void][System.IO.Directory]::CreateDirectory($script:R4)
        foreach ($n in 'a.ps1', 'm.psm1', 'a.py', 'x.txt') { [void](New-SyntheticFile -Dir $script:R4 -Name $n) }
        [void][System.IO.Directory]::CreateDirectory((Join-Path $script:R4 'sub'))
        [void](New-SyntheticFile -Dir (Join-Path $script:R4 'sub') -Name 'a.ps1')
        # The test folder's drive (C:) and its path without the drive (\...\fix4), to build drive-relative and
        # root-relative forms of the same synthetic files.
        $script:R4Drive = $script:R4.Substring(0, 2)
        $script:R4Rooted = $script:R4.Substring(2)
        function Get-R4 { param([string]$Line) Get-TestTargets -Line $Line -Dir $script:R4 }
        function Expand-R4 { param([string]$Line) $Line.Replace('DRV', $script:R4Drive).Replace('ROOT', $script:R4Rooted) }
        function Assert-R4Dynamic { param([string]$Line) $r = Get-R4 $Line; $r.Dynamic | Should -BeTrue -Because "$Line (files: $(@($r.Files) -join ', '))" }
        function Assert-R4File { param([string]$Line, [string]$Leaf) $r = Get-R4 $Line; @($r.Files) | Should -Be @(Join-Path $script:R4 $Leaf) -Because $Line; $r.Dynamic | Should -BeFalse -Because "$Line ($($r.Reasons -join '; '))" }
        function Assert-R4None { param([string]$Line) $r = Get-R4 $Line; @($r.Files).Count | Should -Be 0 -Because $Line; $r.Dynamic | Should -BeFalse -Because "$Line ($($r.Reasons -join '; '))" }
    }

    It 'the test folder is on a lettered drive (needed for the drive-relative cases)' {
        $script:R4 | Should -Match '^[A-Za-z]:\\'
    }

    It 'OS2 a drive-relative or root-relative script, module or host target is always Dynamic: <line>' -ForEach @(
        @{ line = 'cd sub; & DRVa.ps1' }
        @{ line = '& DRVa.ps1' }
        @{ line = 'DRVa.ps1' }
        @{ line = "D:; & 'ROOT\a.ps1'" }
        @{ line = "& 'ROOT\a.ps1'" }
        @{ line = ". 'ROOT\a.ps1'" }
        @{ line = 'pwsh -File DRVa.ps1' }
        @{ line = "pwsh -File 'ROOT\a.ps1'" }
        @{ line = "Import-Module 'ROOT\m.psm1'" }
        @{ line = 'Import-Module DRVm.psm1' }
        @{ line = 'python DRVa.py' }
        @{ line = 'Start-Job -FilePath DRVa.ps1' }
        @{ line = "Invoke-Item 'ROOT\a.ps1'" }
        @{ line = "Start-Process pwsh -WorkingDirectory DRVsub '-File a.ps1'" }
        @{ line = "& 'FileSystem::ROOT\a.ps1'" }
        @{ line = "& 'FileSystem::DRVa.ps1'" }
    ) { Assert-R4Dynamic -Line (Expand-R4 $line) }

    It 'OS2 a provider-qualified relative path counts as relative for a change of location: <line>' -ForEach @(
        @{ line = "cd sub; & 'FileSystem::.\a.ps1'" }
        @{ line = "pushd sub; & 'Microsoft.PowerShell.Core\FileSystem::.\a.ps1'" }
        @{ line = "D:; & 'FileSystem::a.ps1'" }
    ) { Assert-R4Dynamic -Line $line }

    It 'OS2 fully qualified paths, also provider-qualified, are still checked (R74: a relative remainder is Dynamic, see Fix round 5): <line>' -ForEach @(
        @{ line = "& 'DRVROOT\a.ps1'" }
        @{ line = "cd sub; & 'DRVROOT\a.ps1'" }
        @{ line = "& 'FileSystem::DRVROOT\a.ps1'" }
    ) { Assert-R4File -Line (Expand-R4 $line) -Leaf 'a.ps1' }

    It 'NBa a session function whose dynamicparam block sets a marker: classification leaves it unset' {
        $fn = 'sp-synthetic-dynparam-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $global:SPR4DynMarker = $null
        try {
            Set-Item -LiteralPath "function:global:$fn" -Value { [CmdletBinding()] param([Alias('ln')][string]$LiteralName, [switch]$Force) dynamicparam { $global:SPR4DynMarker = 'ran' } end { } }
            [void](Get-R4 "$fn -LiteralName x -Force")
            [void](Get-R4 "$fn -SomeDynamicName x")
            $info = Invoke-InSPModule -Parameters @{ n = $fn } -ScriptBlock { param($p) & $script:SPLineLookup $p.n }
            $global:SPR4DynMarker | Should -BeNullOrEmpty
            # parameters come from the param block, read parse only
            @($info.Parameters.Keys | Sort-Object) | Should -Be @('force', 'literalname', 'ln')
            $info.Parameters['force'].Switch | Should -BeTrue
            $info.Parameters['ln'].Canon | Should -Be 'literalname'
            # control: reading CommandInfo.Parameters does run the block, so the marker would have shown it
            $null = (Get-Command -Name $fn).Parameters
            $global:SPR4DynMarker | Should -Be 'ran'
        }
        finally {
            Remove-Item -LiteralPath "function:$fn" -ErrorAction SilentlyContinue
            Remove-Variable -Name SPR4DynMarker -Scope Global -ErrorAction SilentlyContinue
        }
    }

    It 'NBa a module function whose dynamicparam block sets a marker: classification leaves it unset' {
        $fn = 'sp-synthetic-moddyn-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $global:SPR4DynMarker2 = $null
        $mod = New-Module -Name ('SPSyntheticDyn' + [guid]::NewGuid().ToString('N').Substring(0, 6)) -ArgumentList $fn -ScriptBlock {
            param($Name)
            Set-Item -LiteralPath "function:script:$Name" -Value { [CmdletBinding()] param([string]$Path) dynamicparam { $global:SPR4DynMarker2 = 'ran' } end { } }
            Export-ModuleMember -Function $Name
        } | Import-Module -PassThru
        try {
            [void](Get-R4 "$fn -Path x")
            $info = Invoke-InSPModule -Parameters @{ n = $fn } -ScriptBlock { param($p) & $script:SPLineLookup $p.n }
            $global:SPR4DynMarker2 | Should -BeNullOrEmpty
            $info.ModuleName | Should -Be $mod.Name
            @($info.Parameters.Keys) | Should -Be @('path')
        }
        finally {
            Remove-Module -ModuleInfo $mod -ErrorAction SilentlyContinue
            Remove-Variable -Name SPR4DynMarker2 -Scope Global -ErrorAction SilentlyContinue
        }
    }

    It 'NBa a cmdlet with dynamic parameters: static metadata only, GetDynamicParameters is never called' {
        # A synthetic compiled cmdlet whose GetDynamicParameters counts its calls (compiled and loaded in this test host only).
        $ns = 'SPSyntheticDyn' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $cs = "using System.Management.Automation; namespace $ns { public static class Marker { public static int Hits; } " +
        "[Cmdlet(VerbsCommon.Get, ""SPSyntheticDyn$ns"")] public class GetProbe : PSCmdlet, IDynamicParameters { " +
        "[Parameter(Position = 0)] [Alias(""P"")] public string Path { get; set; } [Parameter] public SwitchParameter Force { get; set; } " +
        'public object GetDynamicParameters() { Marker.Hits++; return null; } } }'
        $types = Add-Type -TypeDefinition $cs -PassThru
        $marker = $types | Where-Object { $_.Name -eq 'Marker' }
        $mod = Import-Module -Assembly $types[0].Assembly -PassThru
        try {
            $name = "Get-SPSyntheticDyn$ns"
            [void](Get-R4 "$name -Path x -Force")
            $info = Invoke-InSPModule -Parameters @{ n = $name } -ScriptBlock { param($p) & $script:SPLineLookup $p.n }
            $marker::Hits | Should -Be 0
            $info.CommandType | Should -Be 'Cmdlet'
            @($info.Parameters.Keys | Sort-Object) | Should -Be @('force', 'p', 'path')
            $info.Parameters['force'].Switch | Should -BeTrue
            # control: CommandInfo.Parameters does call it
            $null = (Get-Command -Name $name).Parameters
            $marker::Hits | Should -BeGreaterThan 0
        }
        finally { Remove-Module -ModuleInfo $mod -ErrorAction SilentlyContinue }
    }

    It 'NBb an item writer path that is not a constant string, or an item writer with pipeline input, is Dynamic: <line>' -ForEach @(
        @{ line = "gci .\x.txt | Set-Item -Path { 'function:Get-Date' } -Value 'iex `$args'; Get-Date `$s" }
        @{ line = "gci .\x.txt | ni -Path { 'function:' } -Name Get-Date -Value 'iex `$args'" }
        @{ line = "Set-Item -LiteralPath { 'function:Get-Date' } -Value 'iex `$args'" }
        @{ line = "gci .\x.txt | Set-Item -LiteralPath { 'function:Get-Date' } -Value x" }
        @{ line = "Set-Item { 'function:Get-Date' } 'iex `$args'" }
        @{ line = "ni -Path { 'function:' } -Name Get-Date -Value x" }
        @{ line = "Set-Item -Path ('function:' + 'Get-Date') -Value x" }
        @{ line = "[pscustomobject]@{ Path = 'function:Get-Date'; Value = 'iex `$args' } | Set-Item" }
        @{ line = 'gci .\x.txt | Copy-Item -Destination .\sub' }
        @{ line = "'x.txt' | Set-Content -Value 'y'" }
    ) { Assert-R4Dynamic -Line $line }

    It 'NBb item writers with constant paths and no pipeline input still go through: <line>' -ForEach @(
        @{ line = 'Set-Content -Path out.txt -Value { 1 }' }
        @{ line = 'ni -Force -ItemType File y.txt' }
        @{ line = 'Copy-Item x.txt .\sub' }
    ) { Assert-R4None -Line $line }

    It 'built-in function redefined in this session is Dynamic; its default definition goes through: <name>' -ForEach @(
        @{ name = 'mkdir'; line = 'mkdir x' }
        @{ name = 'cd..'; line = 'cd..' }
        @{ name = 'D:'; line = 'D:' }
        @{ name = 'Clear-Host'; line = 'Clear-Host' }
    ) {
        $orig = (Get-Command -Name $name -CommandType Function | Where-Object { $_.Name -eq $name }).ScriptBlock
        $orig | Should -Not -BeNullOrEmpty
        Assert-R4None -Line $line
        try {
            Set-Item -LiteralPath "function:global:$name" -Value { Get-Date }
            $r = Get-R4 $line
            $r.Dynamic | Should -BeTrue -Because "$name redefined"
            ($r.Reasons -join '; ') | Should -Match 'built-in'
        }
        finally { Set-Item -LiteralPath "function:global:$name" -Value $orig }
        Assert-R4None -Line $line
    }
}

Describe 'Fix round 5 (R74): every example from re-review 4, parse only' {
    BeforeAll {
        $script:R5 = Join-Path $TestDrive 'fix5'
        [void][System.IO.Directory]::CreateDirectory($script:R5)
        [void](New-SyntheticFile -Dir $script:R5 -Name 'a.ps1')
        function Get-R5 { param([string]$Line) Get-TestTargets -Line $Line -Dir $script:R5 }
        function Assert-R5Dynamic { param([string]$Line) $r = Get-R5 $Line; $r.Dynamic | Should -BeTrue -Because "$Line (files: $(@($r.Files) -join ', '))" }
        function Assert-R5None { param([string]$Line) $r = Get-R5 $Line; @($r.Files).Count | Should -Be 0 -Because $Line; $r.Dynamic | Should -BeFalse -Because "$Line ($($r.Reasons -join '; '))" }
    }

    It 'NBc a provider-qualified path with a relative remainder resolves against the process folder, so it is always Dynamic: <line>' -ForEach @(
        @{ line = "& 'FileSystem::.\a.ps1'" }
        @{ line = "& 'Microsoft.PowerShell.Core\FileSystem::a.ps1'" }
        @{ line = "& 'FileSystem::a.ps1'" }
        @{ line = "pwsh -File 'FileSystem::.\a.ps1'" }
        @{ line = "Import-Module 'FileSystem::.\a.ps1'" }
    ) { Assert-R5Dynamic -Line $line }

    It 'NBc a provider-qualified fully qualified path is still checked' {
        $r = Get-R5 ("& 'FileSystem::" + (Join-Path $script:R5 'a.ps1') + "'")
        @($r.Files) | Should -Be @(Join-Path $script:R5 'a.ps1')
        $r.Dynamic | Should -BeFalse -Because ($r.Reasons -join '; ')
    }

    It 'fold-in: cd.. and drive functions are Dynamic while Set-Location is shadowed by a function or alias' {
        Assert-R5None -Line 'cd..'
        Assert-R5None -Line 'D:'
        try {
            Set-Item -LiteralPath 'function:global:Set-Location' -Value { Get-Date }
            foreach ($line in 'cd..', 'D:') {
                $r = Get-R5 $line
                $r.Dynamic | Should -BeTrue -Because "$line with Set-Location shadowed by a function"
                ($r.Reasons -join '; ') | Should -Match 'Set-Location'
            }
        }
        finally { Remove-Item -LiteralPath 'function:Set-Location' -ErrorAction SilentlyContinue }
        $al = 'spr5al' + [guid]::NewGuid().ToString('N').Substring(0, 6)
        try {
            Set-Item -LiteralPath 'function:global:spr5target' -Value { Get-Date }
            Set-Alias -Name 'Set-Location' -Value 'spr5target' -Scope Global -Force
            (Get-R5 'D:').Dynamic | Should -BeTrue -Because 'Set-Location shadowed by an alias'
        }
        finally {
            Remove-Item -LiteralPath 'alias:Set-Location' -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath 'function:spr5target' -ErrorAction SilentlyContinue
        }
        Assert-R5None -Line 'cd..'
        Assert-R5None -Line 'D:'
    }
}
BeforeDiscovery {
    # The allowlist data, read as a restricted data file (nothing in it runs).
    $script:AllowData = Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot '../src/ScriptPreflight.ChangeControl/Data/ReadLineAllowlist.psd1')
    $script:AllowCases = foreach ($mod in $script:AllowData.Commands.Keys) { foreach ($n in $script:AllowData.Commands[$mod]) { @{ name = $n; module = $mod } } }
    $script:NeverCommands = @(
        'Invoke-Expression', 'Invoke-Command', 'Start-Process', 'Start-Job', 'Start-ThreadJob', 'Invoke-Item', 'Import-Module', 'Add-Type',
        'New-Module', 'Set-Alias', 'New-Alias', 'Set-Variable', 'New-Variable', 'Invoke-History', 'Enter-PSSession', 'New-PSSession',
        'Register-ObjectEvent', 'Register-EngineEvent', 'Register-WmiEvent', 'Trace-Command', 'Measure-Command', 'Invoke-CimMethod',
        'Invoke-WmiMethod', 'Set-PSReadLineKeyHandler', 'Remove-PSReadLineKeyHandler', 'Set-PSReadLineOption', 'Set-ExecutionPolicy',
        'New-Object', 'Start-Service', 'Restart-Service', 'Invoke-Pester', 'Start-Transcript', 'Update-TypeData', 'Update-FormatData',
        'Import-PowerShellDataFile', 'Import-LocalizedData', 'Debug-Job', 'Debug-Process', 'Enable-PSRemoting', 'Register-ScheduledTask',
        'New-Service', 'Install-Module', 'Install-Script', 'Save-Module', 'Remove-Module', 'Set-StrictMode'
    ) | ForEach-Object { @{ name = $_ } }
}

Describe 'Allowlist data (Data/ReadLineAllowlist.psd1)' {
    BeforeAll {
        $script:Allow = Import-PowerShellDataFile -LiteralPath (Join-Path $script:ModuleDir 'Data/ReadLineAllowlist.psd1')
        $script:AllNames = @(foreach ($m in $script:Allow.Commands.Keys) { $script:Allow.Commands[$m] })
    }
    AfterEach { Invoke-InSPModule -ScriptBlock { param($p) if ($null -ne $script:SPLineLookupSaved) { $script:SPLineLookup = $script:SPLineLookupSaved; $script:SPLineLookupSaved = $null } } }

    It 'has exactly the expected sections, version 1, and Microsoft-shipped modules only' {
        @($script:Allow.Keys | Sort-Object) | Should -Be @('BuiltinFunctions', 'CodeArguments', 'Commands', 'ItemWriters', 'LocationCommands', 'Natives', 'PureMethods', 'Version')
        $script:Allow.Version | Should -Be 1
        foreach ($m in $script:Allow.Commands.Keys) { $m | Should -BeIn @('Microsoft.PowerShell.Core', 'Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Utility', 'Microsoft.PowerShell.Security', 'Microsoft.PowerShell.Diagnostics', 'Microsoft.PowerShell.Archive', 'CimCmdlets', 'NetTCPIP', 'DnsClient', 'PSReadLine') }
        # each name is listed once, and the special lists name only listed commands
        @($script:AllNames | Sort-Object -Unique).Count | Should -Be $script:AllNames.Count
        foreach ($k in 'CodeArguments', 'ItemWriters', 'LocationCommands') { foreach ($n in $script:Allow[$k]) { $n | Should -BeIn $script:AllNames -Because "$k $n" } }
    }

    It 'never lists a command that runs code, a script path, a session or a remote connection: <name>' -ForEach $script:NeverCommands {
        $name | Should -Not -BeIn $script:AllNames
        $name | Should -Not -BeIn $script:Allow.BuiltinFunctions
    }

    It 'never lists a shell, interpreter or loader as a Windows program, nor a method that runs or builds code' {
        foreach ($n in 'cmd', 'pwsh', 'powershell', 'bash', 'sh', 'wsl', 'python', 'python3', 'py', 'node', 'wscript', 'cscript', 'mshta', 'rundll32', 'regsvr32', 'msiexec', 'certutil', 'bitsadmin', 'schtasks', 'wmic', 'at', 'sc', 'runas', 'conhost', 'explorer', 'start', 'forfiles', 'msbuild', 'installutil', 'perl', 'ruby') {
            $n | Should -Not -BeIn $script:Allow.Natives
        }
        foreach ($m in 'Invoke', 'InvokeReturnAsIs', 'InvokeScript', 'InvokeWithContext', 'Create', 'AddScript', 'AddCommand', 'AddStatement', 'Start', 'CreatePipeline', 'NewScriptBlock', 'ExpandString', 'GetSteppablePipeline', 'BeginInvoke', 'Load', 'LoadFrom', 'LoadFile', 'CreateInstance') {
            $m | Should -Not -BeIn $script:Allow.PureMethods
        }
    }

    It 'an allowlisted command resolved in its own module goes through: <module>\<name>' -ForEach $script:AllowCases {
        $info = [pscustomobject]@{ Name = $name; CommandType = 'Cmdlet'; Definition = $null; ModuleName = $module; ScriptBlock = $null; Path = $null }
        Invoke-InSPModule -Parameters @{ n = $name; i = $info } -ScriptBlock {
            param($p)
            $script:SPLineLookupSaved = $script:SPLineLookup
            $nm = $p.n; $inf = $p.i
            $script:SPLineLookup = { param([string]$Name) if ($Name -eq $nm) { $inf } else { $null } }.GetNewClosure()
        }
        $r = Get-TestTargets -Line $name -Dir $TestDrive
        $r.Dynamic | Should -BeFalse -Because "$name ($($r.Reasons -join '; '))"
        @($r.Files).Count | Should -Be 0
    }

    It 'the same name from another module, or as a function from a profile that runs a variable, is Dynamic: <module>\<name>' -ForEach ($script:AllowCases | Where-Object { $script:AllowData.BuiltinFunctions -notcontains $_.name } | Select-Object -First 12) {
        $info = [pscustomobject]@{ Name = $name; CommandType = 'Function'; Definition = $null; ModuleName = 'Contoso.Shadow'; ScriptBlock = $null; Path = $null }
        $fn = [pscustomobject]@{ Name = $name; CommandType = 'Function'; Definition = $null; ModuleName = ''; ScriptBlock = { & $args[0] }; Path = $null }
        foreach ($case in $info, $fn) {
            Invoke-InSPModule -Parameters @{ n = $name; i = $case } -ScriptBlock {
                param($p)
                if ($null -eq $script:SPLineLookupSaved) { $script:SPLineLookupSaved = $script:SPLineLookup }
                $nm = $p.n; $inf = $p.i
                $script:SPLineLookup = { param([string]$Name) if ($Name -eq $nm) { $inf } else { $null } }.GetNewClosure()
            }
            (Get-TestTargets -Line $name -Dir $TestDrive).Dynamic | Should -BeTrue -Because "$name from $($case.ModuleName)"
        }
    }

    It 'a command that is not on the list is Dynamic even in a Microsoft module: <name>' -ForEach $script:NeverCommands {
        $info = [pscustomobject]@{ Name = $name; CommandType = 'Cmdlet'; Definition = $null; ModuleName = 'Microsoft.PowerShell.Utility'; ScriptBlock = $null; Path = $null }
        Invoke-InSPModule -Parameters @{ n = $name; i = $info } -ScriptBlock {
            param($p)
            $script:SPLineLookupSaved = $script:SPLineLookup
            $nm = $p.n; $inf = $p.i
            $script:SPLineLookup = { param([string]$Name) if ($Name -eq $nm) { $inf } else { $null } }.GetNewClosure()
        }
        (Get-TestTargets -Line "$name `$s" -Dir $TestDrive).Dynamic | Should -BeTrue -Because $name
    }
}

Describe 'parse_only_never_invokes' {
    It 'source scan: no dynamic code and no call operator on buffer text' {
        $dir = Join-Path $script:ModuleDir 'Private'
        foreach ($name in 'LineParser.ps1', 'ReadLineHandler.ps1') {
            $path = Join-Path $dir $name
            $text = [System.IO.File]::ReadAllText($path)
            $tokens = $null; $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
            @($errors).Count | Should -Be 0 -Because $name
            # The parser names these commands and members only as text to recognise them; it never calls them.
            foreach ($m in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true)) {
                [string]$m.Member.Extent.Text | Should -Not -BeIn @('InvokeScript', 'AddScript', 'NewScriptBlock', 'ExpandString', 'Invoke', 'InvokeReturnAsIs') -Because "$name $($m.Extent.Text)"
                if ([string]$m.Member.Extent.Text -eq 'Create') { $m.Expression.Extent.Text | Should -Not -Match '(?i)scriptblock' }
            }
            $text | Should -Not -Match '(?i)\[scriptblock\]::Create'
            foreach ($c in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
                $cmd = $c.GetCommandName()
                $cmd | Should -Not -BeIn @('iex', 'icm', 'Invoke-Expression', 'Invoke-Command', 'Start-Process', 'Start-Job', 'Start-ThreadJob', 'Invoke-Item', 'Import-Module', 'Add-Type', 'saps', 'start', 'ii') -Because $c.Extent.Text
                if ($c.InvocationOperator -eq 'Dot') { throw "dot-source in ${name}: $($c.Extent.Text)" }
                if ($c.InvocationOperator -eq 'Ampersand') {
                    # only the module's own seams and closures are called, never text from the buffer
                    $c.CommandElements[0].Extent.Text | Should -Match '^\$(script:SPReadLine\.[A-Za-z]+|script:SPLineLookup|add)$' -Because "$name $($c.Extent.Text)"
                }
            }
        }
    }

    It 'functional: a line naming a synthetic script that writes a sentinel leaves no sentinel' {
        $dir = Join-Path $TestDrive 'sentinel'
        [void][System.IO.Directory]::CreateDirectory($dir)
        $sentinel = Join-Path $dir 'sentinel.txt'
        $script = Write-TestFile -Dir $dir -Name 'writes.ps1' -Bytes (ConvertTo-TestBytes "Set-Content -LiteralPath '$sentinel' -Value 'ran'`n")
        foreach ($line in '.\writes.ps1', '& .\writes.ps1', '. .\writes.ps1', 'pwsh -File .\writes.ps1', 'Import-Module .\writes.ps1') {
            $r = Get-TestTargets -Line $line -Dir $dir
            @($r.Files) | Should -Be @($script) -Because $line
        }
        # the full key path too: signed off, the fake Accept only counts and runs nothing
        $fake = New-FakeTransport -Routes @{ 'POST /signoff/check' = (New-FakeResponse -Body @{ signedOff = $true; state = 'signed_off'; mode = 'block' }) }
        Initialize-SPTestState -Fake $fake -StoreRoot (Join-Path $TestDrive 'store-sentinel')
        $rec = @{ Accepted = 0; Notes = [System.Collections.Generic.List[string]]::new() }
        $seams = @{
            GetBuffer   = { '.\writes.ps1' }
            GetLocation = { $dir }.GetNewClosure()
            Accept      = { $rec['Accepted'] += 1 }.GetNewClosure()
            Notify      = { param([string]$Message) $rec.Notes.Add($Message) }.GetNewClosure()
        }
        Invoke-InSPModule -Parameters @{ s = $seams } -ScriptBlock {
            param($p)
            foreach ($k in $p.s.Keys) { $script:SPReadLine[$k] = $p.s[$k] }
            $script:SPReadLineState.InlineChecks = $false
            Invoke-SPReadLineKey
        }
        $rec.Accepted | Should -Be 1
        [System.IO.File]::Exists($sentinel) | Should -BeFalse
        Import-SPModuleForTest
    }
}
