BeforeAll {
    . $PSScriptRoot/_Guard.ps1
    . $PSScriptRoot/fixtures/FakeTransport.ps1
    . $PSScriptRoot/fixtures/RunFakes.ps1
    . $PSScriptRoot/fixtures/JeaFakes.ps1
    Import-SPModuleForTest
    $script:Psrc = Join-Path $script:ModuleDir 'RoleCapabilities/ScriptPreflight.SignedOff.psrc'
    $script:Pssc = Join-Path $script:ModuleDir 'JEA/ScriptPreflight.SignedOff.pssc'
    $script:JeaDoc = Join-Path $script:RepoRoot 'docs/JEA.md'
    $script:ServersNeverRun = "ScriptPreflight's servers read scripts as text and never run them."
    $script:Banned = 'approved', 'safe', 'compliant', 'guaranteed', 'secure', '100%', 'bulletproof', 'anonymous'

    function Initialize-ConfigTest {
        param([bool]$IsAdmin = $true)
        $script:Events = New-TestEventLog
        Initialize-JeaTestState -ProgramData $script:Pd -IsAdmin $IsAdmin -Events $script:Events -StoreRoot $script:Store
    }
    function Get-ConfigError {
        param([scriptblock]$Call)
        try { & $Call; $null } catch { [string]$_.TargetObject.Code }
    }
}

Describe 'JEA template files' {
    It 'role_capability_exposes_only_invoke_signedoffscript (exact keys and values)' {
        $d = Import-PowerShellDataFile -Path $script:Psrc
        @($d.Keys | Sort-Object) | Should -Be @('Author', 'Description', 'GUID', 'ModulesToImport', 'VisibleFunctions')
        $d.ModulesToImport | Should -BeExactly 'ScriptPreflight.ChangeControl'
        $d.VisibleFunctions | Should -BeExactly 'Invoke-SignedOffScript'
        @($d.VisibleFunctions).Count | Should -Be 1
        foreach ($k in 'VisibleCmdlets', 'VisibleExternalCommands', 'VisibleProviders', 'VisibleAliases', 'ScriptsToProcess', 'FunctionDefinitions', 'AliasDefinitions', 'VariableDefinitions', 'EnvironmentVariables', 'TypesToProcess', 'FormatsToProcess', 'AssembliesToLoad') {
            $d.ContainsKey($k) | Should -BeFalse -Because $k
        }
        [guid]::Parse($d.GUID) | Should -Not -BeNullOrEmpty
        # JEA finds role capabilities only in a module's RoleCapabilities folder
        (Split-Path -Leaf (Split-Path -Parent $script:Psrc)) | Should -BeExactly 'RoleCapabilities'
        $m = Import-PowerShellDataFile (Join-Path $script:ModuleDir 'ScriptPreflight.ChangeControl.psd1')
        @($m.FunctionsToExport) | Should -Contain 'Invoke-SignedOffScript'
    }

    It 'session_config_restricted_virtual_account_transcript (exact keys; valid file; nothing registered)' {
        $d = Import-PowerShellDataFile -Path $script:Pssc
        @($d.Keys | Sort-Object) | Should -Be @('Author', 'Description', 'GUID', 'LanguageMode', 'RoleDefinitions', 'RunAsVirtualAccount', 'SchemaVersion', 'SessionType', 'TranscriptDirectory')
        $d.SessionType | Should -BeExactly 'RestrictedRemoteServer'
        $d.RunAsVirtualAccount | Should -BeTrue
        $d.TranscriptDirectory | Should -BeExactly 'C:\ProgramData\ScriptPreflight\JEA\Transcripts'
        $d.LanguageMode | Should -BeExactly 'NoLanguage'
        @($d.RoleDefinitions.Keys) | Should -Be @('CONTOSO\ScriptPreflight-Operators')
        $d.RoleDefinitions['CONTOSO\ScriptPreflight-Operators'].RoleCapabilities | Should -BeExactly 'ScriptPreflight.SignedOff'
        @($d.RoleDefinitions['CONTOSO\ScriptPreflight-Operators'].Keys) | Should -Be @('RoleCapabilities')
        if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) { Test-PSSessionConfigurationFile -Path $script:Pssc | Should -BeTrue }
        # no module code registers an endpoint or changes WinRM or the execution policy
        foreach ($f in Get-ChildItem -LiteralPath $script:ModuleDir -Recurse -File -Include *.ps1, *.psm1) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            $names = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() }
            foreach ($bad in 'Register-PSSessionConfiguration', 'Set-PSSessionConfiguration', 'Enable-PSRemoting', 'Set-ExecutionPolicy', 'Set-WSManInstance', 'Set-Item') {
                $names | Should -Not -Contain $bad -Because "$($f.Name) $bad"
            }
        }
    }
}

Describe 'Set-PreflightJeaConfig (injected ProgramData under TestDrive:)' -Skip:(-not ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT)) {
    BeforeEach {
        $id = [guid]::NewGuid().ToString('N')
        $script:Pd = Join-Path $TestDrive "pd-$id"
        $script:Store = Join-Path $TestDrive "store-$id"
        [void][System.IO.Directory]::CreateDirectory($script:Pd)
        $script:Dir = Get-JeaConfigDir $script:Pd
    }

    It 'set_config_needs_elevation (elevation_required, windows_only; nothing written, no source registered)' {
        Initialize-ConfigTest -IsAdmin $false
        Get-ConfigError { Set-TestJeaConfig -Roots @('C:\Scripts') } | Should -Be 'elevation_required'
        [System.IO.Directory]::Exists((Join-Path $script:Pd 'ScriptPreflight')) | Should -BeFalse
        $script:Events.Registered.Count | Should -Be 0
        # the default elevation answer reads the Windows token (never a prompt)
        $src = Get-Content -LiteralPath (Join-Path $script:ModuleDir 'Private/JeaConfig.ps1') -Raw
        $src | Should -Match 'WindowsBuiltInRole\]::Administrator'
        # windows_only: another platform refuses first
        Initialize-ConfigTest
        Invoke-InSPModule -ScriptBlock { param($p) $script:SPIsWindowsHost = { $false } }
        try {
            Get-ConfigError { Set-TestJeaConfig -Roots @('C:\Scripts') } | Should -Be 'windows_only'
            $e = $null
            Invoke-SignedOffScript -Path 'C:\Scripts\x.ps1' -Where 'lab' -ErrorAction SilentlyContinue -ErrorVariable e
            [string]$e[-1].TargetObject.Code | Should -Be 'windows_only'
        }
        finally { Invoke-InSPModule -ScriptBlock { param($p) $script:SPIsWindowsHost = { Test-SPWindows } } }
        [System.IO.Directory]::Exists((Join-Path $script:Pd 'ScriptPreflight')) | Should -BeFalse
        # the real ProgramData is never used while the test guard is on
        Invoke-InSPModule -ScriptBlock { param($p) $script:SPProgramData = $null }
        { Invoke-InSPModule -ScriptBlock { param($p) Get-SPProgramDataRoot } } | Should -Throw 'test_guard'
        { Invoke-InSPModule -ScriptBlock { param($p) & $script:SPDefaultEventSourceRegistrar } } | Should -Throw 'test_guard'
    }

    It 'machine_key_dpapi_localmachine_acl (LocalMachine DPAPI with 16 entropy bytes; folder protected; config shape)' {
        Initialize-ConfigTest
        Set-TestJeaConfig -Roots @('C:\Scripts\', '\\fs01\share\scripts') -Honour
        $script:Events.Registered.Count | Should -Be 1
        $bin = [System.IO.File]::ReadAllBytes((Join-Path $script:Dir 'checkkey.bin'))
        $entropy = [System.IO.File]::ReadAllBytes((Join-Path $script:Dir 'checkkey.entropy'))
        $entropy.Length | Should -Be 16
        [System.Text.Encoding]::ASCII.GetString($bin) | Should -Not -Match 'sck_'
        # DPAPI blob flags at offset 40: CRYPTPROTECT_LOCAL_MACHINE (0x4)
        ([BitConverter]::ToUInt32($bin, 40) -band 4) | Should -Be 4
        if ($null -eq ('System.Security.Cryptography.ProtectedData' -as [type])) {
            try { Add-Type -AssemblyName System.Security.Cryptography.ProtectedData -ErrorAction Stop } catch { Add-Type -AssemblyName System.Security }
        }
        $plain = [System.Security.Cryptography.ProtectedData]::Unprotect($bin, $entropy, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
        [System.Text.Encoding]::UTF8.GetString($plain) | Should -BeExactly $script:TestCheckKey
        { [System.Security.Cryptography.ProtectedData]::Unprotect($bin, [byte[]]::new(16), [System.Security.Cryptography.DataProtectionScope]::LocalMachine) } | Should -Throw
        $back = Invoke-InSPModule -ScriptBlock { param($p) ConvertFrom-SPSecureString -Secure (Read-SPMachineCheckKey) }
        $back | Should -BeExactly $script:TestCheckKey
        # config: exactly { allowedRoots, honourReceipts }, roots normalised, no key in it
        $cfgText = [System.IO.File]::ReadAllText((Join-Path $script:Dir 'jea.json'))
        $cfgText | Should -Not -Match 'sck_'
        $cfg = $cfgText | ConvertFrom-Json
        @($cfg.PSObject.Properties.Name | Sort-Object) | Should -Be @('allowedRoots', 'honourReceipts')
        @($cfg.allowedRoots) | Should -Be @('C:\Scripts', '\\fs01\share\scripts')
        $cfg.honourReceipts | Should -BeTrue
        # folder: inheritance off, only the machine rule list (the shipped list is SYSTEM and Administrators only)
        (Invoke-InSPModule -ScriptBlock { param($p) $script:SPDefaultMachineSids }) | Should -Be @('S-1-5-18', 'S-1-5-32-544')
        foreach ($d in $script:Dir, (Join-Path $script:Pd 'ScriptPreflight')) {
            $acl = Get-Acl -LiteralPath $d
            $acl.AreAccessRulesProtected | Should -BeTrue -Because $d
            $sids = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
            $sids | Should -Be @(Get-TestMachineSid | Sort-Object -Unique) -Because $d
        }
        foreach ($f in 'checkkey.bin', 'checkkey.entropy', 'jea.json') {
            $acl = Get-Acl -LiteralPath (Join-Path $script:Dir $f)
            $sids = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
            $sids | Should -Be @(Get-TestMachineSid | Sort-Object -Unique) -Because $f
        }
        # the key is never echoed, and an invalid key is refused before anything is written
        $pd2 = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        [void][System.IO.Directory]::CreateDirectory($pd2)
        $script:Pd = $pd2
        Initialize-ConfigTest
        Get-ConfigError { Set-TestJeaConfig -Roots @('C:\Scripts') -Key 'sck_short' } | Should -Be 'invalid_check_key'
        [System.IO.Directory]::Exists((Join-Path $pd2 'ScriptPreflight')) | Should -BeFalse
        # a link in place of the config folder is refused
        $pd3 = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $elsewhere = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        [void][System.IO.Directory]::CreateDirectory((Join-Path $pd3 'ScriptPreflight'))
        [void][System.IO.Directory]::CreateDirectory($elsewhere)
        [void](New-Item -ItemType Junction -Path (Join-Path $pd3 'ScriptPreflight\ChangeControl') -Value $elsewhere)
        $script:Pd = $pd3
        Initialize-ConfigTest
        Get-ConfigError { Set-TestJeaConfig -Roots @('C:\Scripts') } | Should -Be 'run_root_reparse_point'
        @([System.IO.Directory]::GetFileSystemEntries($elsewhere)).Count | Should -Be 0
    }

    It 'set_config_registers_event_source_first (a failing registration writes nothing)' {
        Initialize-ConfigTest
        Invoke-InSPModule -ScriptBlock { param($p) $script:SPEventSourceRegistrar = { throw 'synthetic registration failure' } }
        { Set-TestJeaConfig -Roots @('C:\Scripts') } | Should -Throw
        [System.IO.Directory]::Exists((Join-Path $script:Pd 'ScriptPreflight')) | Should -BeFalse
    }

    It 'receipt_key_set_one_implementation (JEA uses Get-SPKeySet with its own cache object, never the user store)' {
        (Invoke-InSPModule -ScriptBlock { param($p) [bool](Get-Command Get-SPJeaKeySet -ErrorAction SilentlyContinue) }) | Should -BeFalse
        [System.IO.File]::ReadAllText((Join-Path $script:ModuleDir 'Private/JeaConfig.ps1')) | Should -Not -Match 'scriptpreflight-signoff-keys'
        $key = New-TestReceiptKey
        $fake = New-FakeTransport -Routes @{ 'GET /.well-known/scriptpreflight-signoff-keys.json' = (New-FakeResponse -Body @{ keys = @($key.Jwk) }) }
        $clock = New-TestClock
        Initialize-SPTestState -Fake $fake -TestClock $clock -StoreRoot $script:Store -Session none
        $r = Invoke-InSPModule -ScriptBlock {
            param($p)
            $cache = [pscustomobject]@{ Jwks = $null }
            $first = Get-SPKeySet -Cache $cache
            $second = Get-SPKeySet -Cache $cache
            [pscustomobject]@{ First = $first; Second = $second; Cache = $cache }
        }
        $fake.Log.Count | Should -Be 1
        @($r.First.keys)[0].kid | Should -Be 'k1'
        @($r.Second.keys)[0].kid | Should -Be 'k1'
        $r.Cache.Jwks.fetchedAt | Should -Not -BeNullOrEmpty
        [System.IO.File]::Exists((Join-Path $script:Store 'jwks.json')) | Should -BeFalse
        # a failed fetch falls back to the stale cache object
        $clock.State.Now = $clock.State.Now.AddHours(30)
        $fake.Routes['GET /.well-known/scriptpreflight-signoff-keys.json'] = 'sp_network'
        $stale = Invoke-InSPModule -Parameters @{ c = $r.Cache } -ScriptBlock { param($p) Get-SPKeySet -Cache $p.c }
        @($stale.keys)[0].kid | Should -Be 'k1'
        $fake.Log.Count | Should -Be 2
    }

    It 'roots_validated (absolute local or UNC; no wildcards, .., device paths or streams)' {
        $bad = @('Scripts', '.\Scripts', 'C:Scripts', '\Scripts', 'C:\Scripts\*', 'C:\Scr?pts', 'C:\[S]cripts', 'C:\Scripts\..\Windows', '\\?\C:\Scripts', '\\.\C:\Scripts', '\\?\UNC\fs01\share', 'C:\Scripts:ads', '\\fs01', '\\fs01\', '', '   ', 'HKLM:\Software', 'Env:\Path')
        foreach ($b in $bad) {
            Initialize-ConfigTest
            Get-ConfigError { Set-TestJeaConfig -Roots @('C:\Good', $b) } | Should -Be 'invalid_root' -Because "[$b]"
            [System.IO.Directory]::Exists((Join-Path $script:Pd 'ScriptPreflight')) | Should -BeFalse -Because "[$b]"
        }
        $map = [ordered]@{ 'C:\Scripts\' = 'C:\Scripts'; 'C:\Scripts' = 'C:\Scripts'; 'D:\' = 'D:\'; 'c:/ops/scripts/' = 'c:\ops\scripts'; '\\fs01\share' = '\\fs01\share'; '\\fs01\share\ops\' = '\\fs01\share\ops' }
        foreach ($k in $map.Keys) {
            (Invoke-InSPModule -Parameters @{ r = $k } -ScriptBlock { param($p) ConvertTo-SPJeaRoot -Root $p.r }) | Should -BeExactly $map[$k] -Because $k
        }
        # separator boundary: C:\Scripts covers C:\Scripts\a.ps1, not C:\ScriptsOld\a.ps1; D:\ covers D:\a.ps1
        $t = { param($p) Test-SPUnderRoot -FullPath $p.f -Root $p.r }
        (Invoke-InSPModule -Parameters @{ f = 'C:\Scripts\a.ps1'; r = 'C:\Scripts' } -ScriptBlock $t) | Should -BeTrue
        (Invoke-InSPModule -Parameters @{ f = 'c:\scripts\sub\a.ps1'; r = 'C:\Scripts' } -ScriptBlock $t) | Should -BeTrue
        (Invoke-InSPModule -Parameters @{ f = 'C:\ScriptsOld\a.ps1'; r = 'C:\Scripts' } -ScriptBlock $t) | Should -BeFalse
        (Invoke-InSPModule -Parameters @{ f = 'C:\Scripts'; r = 'C:\Scripts' } -ScriptBlock $t) | Should -BeFalse
        (Invoke-InSPModule -Parameters @{ f = 'D:\a.ps1'; r = 'D:\' } -ScriptBlock $t) | Should -BeTrue
        (Invoke-InSPModule -Parameters @{ f = '\\fs01\shareold\a.ps1'; r = '\\fs01\share' } -ScriptBlock $t) | Should -BeFalse
    }
}

Describe 'JEA guide and copy' {
    It 'jea_doc_states_privileges_and_servers_never_run' {
        $doc = [System.IO.File]::ReadAllText($script:JeaDoc)
        $doc | Should -BeLike "*$($script:ServersNeverRun)*"
        $copy = Invoke-InSPModule -ScriptBlock { param($p) $script:SPCopy }
        $doc | Should -BeLike "*$($copy.JEA_PRIVILEGES)*"
        $copy.JEA_PRIVILEGES | Should -Match 'virtual account'
        foreach ($needle in '$env:ProgramFiles\WindowsPowerShell\Modules', 'Set-PreflightJeaConfig', 'Register-PSSessionConfiguration -Name ScriptPreflight.SignedOff -Path', '41250', '41251', 'emergency_not_allowed', 'jeaEmergencyAllowed', 'off by default', 'path_outside_root', 'check_key_missing', 'jea_not_configured', 'copy_changed', 'not_available', 'key_invalid', 'timeout', 'internal_error', 'must be a member of the local Administrators group', 'separate steps') {
            $doc | Should -BeLike "*$needle*" -Because $needle
        }
        $readme = [System.IO.File]::ReadAllText((Join-Path $script:RepoRoot 'README.md'))
        $readme | Should -Match '(?m)^## JEA endpoint'
        $readme | Should -BeLike '*docs/JEA.md*'
        $readme | Should -BeLike '*Invoke-SignedOffScript*'
        # the run line and the command help carry the sentence wherever the tool runs
        $copy.JEA_RUN_ALLOWED | Should -BeLike "*$($script:ServersNeverRun)*"
        (Get-Help Invoke-SignedOffScript -Full | Out-String) | Should -BeLike "*$($script:ServersNeverRun)*"
        (Get-Help Set-PreflightJeaConfig -Full | Out-String) | Should -BeLike "*$($script:ServersNeverRun)*"
    }

    It 'copy_clean_jea_strings (JEA copy, guide, templates: no banned words, no em dash, ASCII)' {
        $texts = [ordered]@{}
        $copy = Invoke-InSPModule -ScriptBlock { param($p) $script:SPCopy.GetEnumerator() | Where-Object { $_.Key -like 'JEA_*' -or $_.Key -in 'ERR_path_outside_root', 'ERR_jea_not_configured', 'ERR_check_key_missing', 'ERR_emergency_not_allowed', 'ERR_windows_only', 'ERR_elevation_required', 'ERR_invalid_root', 'ERR_invalid_check_key', 'ERR_record_failed' } | ForEach-Object { [pscustomobject]@{ K = $_.Key; V = [string]$_.Value } } }
        @($copy).Count | Should -BeGreaterThan 9
        foreach ($c in $copy) { $texts[$c.K] = $c.V }
        $texts['docs/JEA.md'] = [System.IO.File]::ReadAllText($script:JeaDoc)
        $texts['psrc'] = [System.IO.File]::ReadAllText($script:Psrc)
        $texts['pssc'] = [System.IO.File]::ReadAllText($script:Pssc)
        foreach ($n in 'Invoke-SignedOffScript', 'Set-PreflightJeaConfig') { $texts["help $n"] = (Get-Help $n -Full | Out-String) }
        foreach ($k in $texts.Keys) {
            $lower = $texts[$k].ToLowerInvariant()
            foreach ($w in $script:Banned) { $lower | Should -Not -Match ('(^|[^a-z0-9_])' + [regex]::Escape($w) + '($|[^a-z0-9_])') -Because "$k : $w" }
            $texts[$k].Contains([string][char]0x2014) | Should -BeFalse -Because $k
            $texts[$k].ToLowerInvariant() | Should -Not -Match '\bbreak\b' -Because $k
        }
        foreach ($f in $script:Psrc, $script:Pssc) { @([System.IO.File]::ReadAllBytes($f) | Where-Object { $_ -gt 127 }).Count | Should -Be 0 -Because $f }
        # every JEA refusal code has its own text
        foreach ($code in 'path_outside_root', 'jea_not_configured', 'check_key_missing', 'emergency_not_allowed', 'windows_only', 'elevation_required', 'invalid_root', 'invalid_check_key', 'record_failed') {
            (Invoke-InSPModule -Parameters @{ c = $code } -ScriptBlock { param($p) Get-SPErrorText -Code $p.c }) | Should -Not -BeLike 'The request failed*' -Because $code
        }
    }
}
