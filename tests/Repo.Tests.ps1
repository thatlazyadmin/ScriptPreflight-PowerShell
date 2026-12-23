BeforeAll {
    . $PSScriptRoot/_Guard.ps1
    Import-SPModuleForTest

    # Verbatim from CHANGE_COPY in the web contract (src/contracts/change-control.ts).
    $script:ServersNeverRun = "ScriptPreflight's servers read scripts as text and never run them."
    $script:HonestLimits = "The editor and shell checks are guardrails that help people follow your policy. Enforcement needs code signing with WDAC or AppLocker, or the JEA endpoint, which your team configures. ScriptPreflight's servers read scripts as text and never run them; it produces change evidence for your process."
    $script:Banned = 'approved', 'safe', 'compliant', 'guaranteed', 'secure', '100%', 'bulletproof', 'anonymous'

    function Get-RepoFiles {
        $root = $script:RepoRoot
        Get-ChildItem -LiteralPath $root -Recurse -File -Force | Where-Object {
            $rel = $_.FullName.Substring($root.Length).Replace('\', '/')
            $rel -notmatch '^/(\.git|\.tools)/'
        }
    }
    # Port of copyViolations (web contract): banned words as whole words, case-insensitive, and the em dash.
    function Get-CopyViolation {
        param([string]$Text)
        $found = @()
        $lower = $Text.ToLowerInvariant()
        foreach ($w in $script:Banned) {
            if ($lower -match ('(^|[^a-z0-9_])' + [regex]::Escape($w) + '($|[^a-z0-9_])')) { $found += $w }
        }
        if ($Text.Contains([string][char]0x2014)) { $found += 'em dash' }
        $found
    }
    function Get-SrcFile { Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'src') -Recurse -File -Include *.ps1, *.psm1, *.psd1 }
    function Find-DynamicCode {
        param([System.Management.Automation.Language.Ast]$Ast)
        $hits = @()
        $cmdNames = 'Invoke-Expression', 'iex'
        foreach ($c in $Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
            $name = $c.GetCommandName()
            if ($name -and $cmdNames -contains $name) { $hits += "command $name" }
            if ($name -eq 'Add-Type') {
                foreach ($e in $c.CommandElements) {
                    if ($e -is [System.Management.Automation.Language.CommandParameterAst] -and $e.ParameterName -match '^(TypeDefinition|MemberDefinition|Path|LiteralPath)') { $hits += 'Add-Type compile' }
                }
            }
        }
        foreach ($m in $Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true)) {
            $member = [string]$m.Member.Extent.Text
            if ($member -in 'NewScriptBlock', 'AddScript', 'InvokeScript', 'ExpandString', 'AddCommand') { $hits += "member $member" }
            if ($member -eq 'Create' -and $m.Static -and $m.Expression.Extent.Text -match 'scriptblock') { $hits += 'scriptblock::Create' }
        }
        $hits
    }
}

Describe 'Repository rules' {
    It 'no_supabase_url_anywhere (every file except .git and .tools)' {
        $name = 'supa' + 'base'
        $url = [regex]::new('(?i)\b' + $name + '\.(co|in|net|com)\b')
        $bad = foreach ($f in Get-RepoFiles) {
            if ($url.IsMatch([System.IO.File]::ReadAllText($f.FullName))) { $f.FullName }
        }
        @($bad).Count | Should -Be 0 -Because ($bad -join ', ')
        # the product files (module, README) never name the hosting project at all
        $product = @(Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'src') -Recurse -File) + (Get-Item -LiteralPath (Join-Path $script:RepoRoot 'README.md'))
        foreach ($f in $product) { [System.IO.File]::ReadAllText($f.FullName) | Should -Not -Match ('(?i)' + $name) -Because $f.Name }
    }

    It 'no_em_dash_anywhere (every file except .git and .tools)' {
        $dash = [string][char]0x2014
        $bad = foreach ($f in Get-RepoFiles) { if ([System.IO.File]::ReadAllText($f.FullName).Contains($dash)) { $f.FullName } }
        @($bad).Count | Should -Be 0 -Because ($bad -join ', ')
    }

    It 'src_files_are_ascii (Windows PowerShell 5.1 reads BOM-less files as ANSI)' {
        $bad = foreach ($f in Get-SrcFile) { if ([System.IO.File]::ReadAllBytes($f.FullName) | Where-Object { $_ -gt 127 } | Select-Object -First 1) { $f.Name } }
        @($bad).Count | Should -Be 0 -Because ($bad -join ', ')
    }

    It 'copy_clean_module_strings (SPCopy, README, comment-based help, docs)' {
        $texts = [ordered]@{}
        $copy = Invoke-InSPModule -ScriptBlock { param($p) $script:SPCopy.GetEnumerator() | ForEach-Object { [pscustomobject]@{ K = $_.Key; V = [string]$_.Value } } }
        foreach ($c in $copy) { $texts["SPCopy.$($c.K)"] = $c.V }
        $texts['README.md'] = [System.IO.File]::ReadAllText((Join-Path $script:RepoRoot 'README.md'))
        $docs = Join-Path $script:RepoRoot 'docs'
        if (Test-Path -LiteralPath $docs) { foreach ($d in Get-ChildItem -LiteralPath $docs -Recurse -File) { $texts["docs/$($d.Name)"] = [System.IO.File]::ReadAllText($d.FullName) } }
        foreach ($f in Get-SrcFile) {
            $tokens = $null; $errors = $null
            [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors)
            $i = 0
            foreach ($t in $tokens | Where-Object { $_.Kind -eq 'Comment' }) { $texts["$($f.Name)#comment$i"] = $t.Text; $i++ }
        }
        $bad = foreach ($k in $texts.Keys) { $v = @(Get-CopyViolation $texts[$k]); if ($v.Count) { "$k : $($v -join ',')" } }
        @($bad).Count | Should -Be 0 -Because ($bad -join '; ')
        # the scanner itself works
        (Get-CopyViolation 'This is secure and 100% safe') | Should -Contain 'secure'
        (Get-CopyViolation 'unsafe and insecure') | Should -BeNullOrEmpty
        (Get-CopyViolation ('a ' + [char]0x2014 + ' b')) | Should -Contain 'em dash'
    }

    It 'copy_strings_match_the_web_contract (verbatim)' {
        $c = Invoke-InSPModule -ScriptBlock { param($p) $script:SPCopy }
        $c.SERVERS_NEVER_RUN | Should -BeExactly $script:ServersNeverRun
        $c.HONEST_LIMITS | Should -BeExactly $script:HonestLimits
        $c.NOT_SIGNED_OFF | Should -BeExactly 'Not signed off'
        $c.CHANGED_SINCE_SIGNOFF | Should -BeExactly 'Changed since sign-off'
        $c.CHANGED_LINE_ENDINGS_ONLY | Should -BeExactly 'Changed since sign-off: line endings or encoding only'
        (Invoke-InSPModule -ScriptBlock { param($p) Get-SPSignedOffLine -Name 'Ann Lee' -Date '1 Dec 2026' }) | Should -BeExactly 'Signed off by Ann Lee on 1 Dec 2026 for this exact file'
    }

    It 'visible_text_shows_hidden_characters_as_markers' {
        $in = "a" + [char]0x202E + "b" + [char]0x200B + "c" + [char]0x0007 + "d" + [char]0xFEFF + "`te"
        $out = Invoke-InSPModule -Parameters @{ t = $in } -ScriptBlock { param($p) Format-SPVisibleText -Text $p.t }
        $out | Should -BeExactly "a[U+202E]b[U+200B]c[U+0007]d[U+FEFF]`te"
    }

    It 'servers_never_run_sentence_in_readme' {
        [System.IO.File]::ReadAllText((Join-Path $script:RepoRoot 'README.md')) | Should -BeLike "*$($script:ServersNeverRun)*"
    }

    It 'honest_limits_first_section_of_readme' {
        $lines = [System.IO.File]::ReadAllText((Join-Path $script:RepoRoot 'README.md')).Replace("`r`n", "`n").Split("`n")
        $end = 0
        for ($i = 1; $i -lt $lines.Count; $i++) { if ($lines[$i] -match '^## ') { $end = $i; break } }
        $first = ($lines[0..($end - 1)]) -join "`n"
        $first | Should -BeLike "*$($script:HonestLimits)*"
        $first | Should -BeLike "*$($script:ServersNeverRun)*"
        $first.IndexOf($script:HonestLimits) | Should -BeLessThan $first.IndexOf('Limits of the guardrail')
    }

    It 'manifest_exports_exact_list' {
        $m = Import-PowerShellDataFile (Join-Path $script:ModuleDir 'ScriptPreflight.ChangeControl.psd1')
        $expected = 'Get-PreflightHash', 'Test-Preflighted', 'Invoke-Preflight', 'Request-PreflightSignOff', 'Complete-PreflightRun', 'Connect-ScriptPreflight', 'Disconnect-ScriptPreflight', 'Invoke-WithPreflight', 'Register-PreflightEmergency', 'Set-PreflightSession', 'Enable-PreflightReadLine', 'Disable-PreflightReadLine', 'Invoke-SignedOffScript', 'Set-PreflightJeaConfig'
        @($m.FunctionsToExport) | Should -Be $expected
        @($m.CmdletsToExport).Count | Should -Be 0
        @($m.VariablesToExport).Count | Should -Be 0
        @($m.AliasesToExport).Count | Should -Be 0
        $m.ModuleVersion | Should -Be '0.1.1'
        $m.PowerShellVersion | Should -Be '5.1'
        @($m.CompatiblePSEditions) | Should -Be @('Desktop', 'Core')
        @($m.PrivateData.PSData.Tags) | Should -Be @('ScriptPreflight', 'ChangeControl', 'SignOff')
        $m.PrivateData.PSData.ProjectUri | Should -Be 'https://scriptpreflight.com/change-control'
        $m.PrivateData.PSData.ContainsKey('IconUri') | Should -BeFalse
        $m.PrivateData.ChangeControl.ApiBase | Should -Be 'https://api.scriptpreflight.com'
        $m.PrivateData.ChangeControl.WebBase | Should -Be 'https://scriptpreflight.com'
        $m.PrivateData.ChangeControl.ApiAppId | Should -Be '78942878-1519-4782-9ed3-8c1f4ffa68da'
        $m.PrivateData.ChangeControl.EntraClientId | Should -Be '592d352d-f13b-405f-a4a5-c26d6640d824'
        @(Get-Command -Module $script:ModuleName | Select-Object -ExpandProperty Name | Sort-Object) | Should -Be @($expected | Sort-Object)
        $null = Test-ModuleManifest -Path (Join-Path $script:ModuleDir 'ScriptPreflight.ChangeControl.psd1')
    }

    It 'guard_blocks_real_transport_and_runner' {
        $env:SPCC_NO_NETWORK | Should -Be '1'
        $env:SPCC_NO_RUN | Should -Be '1'
        { Invoke-InSPModule -ScriptBlock { param($p) Invoke-SPHttp -Method GET -Uri 'https://api.scriptpreflight.com/x' -Headers @{} -Body '' -TimeoutMs 1000 } } | Should -Throw 'test_guard'
        { Invoke-InSPModule -ScriptBlock { param($p) Assert-SPNotGuarded -Kind run } } | Should -Throw 'test_guard'
        { Invoke-InSPModule -ScriptBlock { param($p) Assert-SPNotGuarded -Kind network } } | Should -Throw 'test_guard'
        $env:SPCC_NO_RUN = '0'
        try { { Invoke-InSPModule -ScriptBlock { param($p) Assert-SPNotGuarded -Kind run } } | Should -Not -Throw }
        finally { $env:SPCC_NO_RUN = '1' }
    }

    It 'no_dynamic_code_anywhere (AST scan of src)' {
        $all = foreach ($f in Get-SrcFile) {
            $tokens = $null; $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors)
            @($errors).Count | Should -Be 0 -Because $f.Name
            foreach ($h in Find-DynamicCode -Ast $ast) { "$($f.Name): $h" }
        }
        @($all).Count | Should -Be 0 -Because ($all -join '; ')
        # the scanner finds what it should (parse-only on synthetic text)
        $probe = [System.Management.Automation.Language.Parser]::ParseInput('iex "1"; Invoke-Expression "2"; [scriptblock]::Create("3"); $ExecutionContext.InvokeCommand.NewScriptBlock("4"); $ps.AddScript("5")', [ref]$null, [ref]$null)
        @(Find-DynamicCode -Ast $probe).Count | Should -BeGreaterOrEqual 5
    }

    It 'only_scriptpreflight_hosts_in_src (E-127: the sign-in host only in the Microsoft sign-in code)' {
        $login = 'login.microsoft' + 'online.com'
        $allowed = 'scriptpreflight.com', 'api.scriptpreflight.com', $login
        $text = (Get-SrcFile | ForEach-Object { [System.IO.File]::ReadAllText($_.FullName) }) -join "`n"
        $hosts = [regex]::Matches($text, '(?i)https?://([^/\s''"``?#:]+)') | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() } | Sort-Object -Unique
        foreach ($h in $hosts) { $h | Should -BeIn ($allowed + 'localhost') }
        foreach ($word in 'windows.net', 'azure', '127.0.0.1', 'github') {
            $text | Should -Not -Match ('(?i)' + [regex]::Escape($word)) -Because $word
        }
        # the sign-in host, the loopback listener and the extra-host switch appear only in the Auth sign-in code
        foreach ($f in Get-SrcFile) {
            $t = [System.IO.File]::ReadAllText($f.FullName)
            if ($f.Name -ne 'Auth.ps1') {
                if ($f.Name -eq 'ScriptPreflight.ChangeControl.psd1') {
                    # the manifest names the configured authority (E-127 config) and nothing else of the sign-in
                    $t | Should -Not -Match 'HttpListener|localhost|TcpListener|SPExtraHost' -Because $f.Name
                    continue
                }
                $t | Should -Not -Match ([regex]::Escape($login)) -Because $f.Name
                $t | Should -Not -Match 'HttpListener|localhost|TcpListener' -Because $f.Name
                $t | Should -Not -Match 'SPExtraHost\s*=\s*[^\s$]' -Because $f.Name
                $t | Should -Not -Match 'SPExtraHost\s*=\s*\$script:SPLoginHost' -Because $f.Name
            }
        }
        (Get-Content -LiteralPath (Join-Path $script:ModuleDir 'Private/Auth.ps1') -Raw) | Should -Match ([regex]::Escape($login))
        # the API transport allowlist is exactly those two hosts; the sign-in host is added only while a sign-in call runs
        (Invoke-InSPModule -ScriptBlock { param($p) $script:SPHostAllowlist -join ',' }) | Should -Be 'api.scriptpreflight.com,scriptpreflight.com'
        (Invoke-InSPModule -ScriptBlock { param($p) $null -eq $script:SPExtraHost }) | Should -BeTrue
        $m = Import-PowerShellDataFile (Join-Path $script:ModuleDir 'ScriptPreflight.ChangeControl.psd1')
        $m.PrivateData.ChangeControl.EntraClientId | Should -Be '592d352d-f13b-405f-a4a5-c26d6640d824'
    }

    It 'no_script_is_run_or_dot_sourced_from_input (only the module own files load)' {
        $dot = foreach ($f in Get-SrcFile) {
            $tokens = $null; $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors)
            foreach ($c in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.InvocationOperator -eq 'Dot' }, $true)) { "$($f.Name): $($c.Extent.Text)" }
        }
        # every dot-source is the module loading its own Private or Public file from $PSScriptRoot
        foreach ($d in $dot) { $d | Should -Match 'PSScriptRoot' }
        $callOps = foreach ($f in Get-SrcFile) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            foreach ($c in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.InvocationOperator -eq 'Ampersand' }, $true)) { [pscustomobject]@{ File = $f.Name; Text = $c.Extent.Text } }
        }
        # the call operator only runs the module's own scriptblocks and chmod, never a path from input
        $own = '^& (\$script:SP(Transport|Clock|Sleep|OpenUrl|ReadSecret|EntraAuthorize|Runner|ZoneReader|ZoneWriter|CanAsk|AskChoice|AskText|ReadLine\.[A-Za-z]+|LineLookup|JeaRunner|EventWriter|GapFileWriter|EventSourceRegistrar|IsAdmin|IsWindowsHost|ConnectedUser)|\$BuildUrl|\$unreachable|\$add|chmod)'
        # E-125 exception: the default runners (Runner.ps1 only) call the checked private copy by its absolute path: in the caller's
        # session (Invoke-WithPreflight) or in a child process of the endpoint's own PowerShell (Invoke-SignedOffScript, JEA)
        $handOff = @($callOps | Where-Object { $_.Text -notmatch $own })
        foreach ($c in $handOff) {
            $c.File | Should -Be 'Runner.ps1' -Because $c.Text
            $c.Text | Should -BeIn @('& $caller { param([string]$LiteralPath) & $LiteralPath } $LiteralPath', '& $LiteralPath', '& $Executable -NoProfile -NonInteractive -File $LiteralPath')
        }
        $handOff.Count | Should -Be 3
        # the runner is called from one place only: Invoke-WithPreflight, after the record and the second hash
        $runnerCalls = @($callOps | Where-Object { $_.Text -like '& $script:SPRunner*' })
        $runnerCalls.Count | Should -Be 1
        $runnerCalls[0].File | Should -Be 'Invoke-WithPreflight.ps1'
        $runnerCalls[0].Text | Should -BeExactly '& $script:SPRunner $copy.Path $PSCmdlet.SessionState'
        # the JEA runner is called from one place only: Invoke-SignedOffScript, after the local record and the second hash
        $jeaCalls = @($callOps | Where-Object { $_.Text -like '& $script:SPJeaRunner*' })
        $jeaCalls.Count | Should -Be 1
        $jeaCalls[0].File | Should -Be 'Invoke-SignedOffScript.ps1'
        $jeaCalls[0].Text | Should -BeExactly '& $script:SPJeaRunner (Get-SPJeaExecutable) $copy.Path'
    }
}
