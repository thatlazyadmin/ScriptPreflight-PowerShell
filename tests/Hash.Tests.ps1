BeforeAll {
    . $PSScriptRoot/_Guard.ps1
    . $PSScriptRoot/fixtures/FakeTransport.ps1
    Import-SPModuleForTest
    $script:FixturePath = Join-Path $PSScriptRoot 'fixtures/change-hash-vectors.json'
}

Describe 'Hash parity with the server' {
    It 'fixture_checksum_pinned' {
        # SHA-256 of the web fixture regenerated under R58 (web commit c2a50ce, copied byte for byte, LF).
        (Get-FileHash -Algorithm SHA256 -LiteralPath $script:FixturePath).Hash.ToLowerInvariant() |
            Should -Be 'ac19613d3c803752abcea314ae260543dca91b1182d9d316d3f632a88d937a10'
    }

    It 'vectors_match_server (all vectors: content, text and script block hash)' {
        $vectors = Get-Content -LiteralPath $script:FixturePath -Raw | ConvertFrom-Json
        @($vectors).Count | Should -Be 42
        foreach ($v in $vectors) {
            $bytes = [Convert]::FromBase64String($v.bytesBase64)
            $h = Invoke-InSPModule -Parameters @{ b = $bytes; n = $v.fileName } -ScriptBlock { param($p) Get-SPHashFromBytes -Bytes $p.b -FileName $p.n }
            $h.ContentSha256 | Should -Be $v.contentSha256 -Because $v.name
            $h.TextSha256 | Should -Be $v.textSha256 -Because $v.name
            $h.ScriptBlockSha256 | Should -Be $v.scriptBlockSha256 -Because $v.name
        }
    }
}

Describe 'Get-PreflightHash' {
    BeforeEach { $script:Dir = $TestDrive }

    It 'unsigned_equals_Get-FileHash (LF, CRLF, UTF-8 BOM, UTF-16LE)' {
        $body = "Write-Output 'synthetic'`nGet-Date`n"
        $cases = @{
            'lf.ps1'    = ConvertTo-TestBytes $body 'utf8'
            'crlf.ps1'  = ConvertTo-TestBytes ($body.Replace("`n", "`r`n")) 'utf8'
            'bom.ps1'   = ConvertTo-TestBytes $body 'utf8bom'
            'utf16.ps1' = ConvertTo-TestBytes $body 'utf16le'
        }
        foreach ($name in $cases.Keys) {
            $p = Write-TestFile -Dir $script:Dir -Name $name -Bytes $cases[$name]
            $h = Get-PreflightHash -LiteralPath $p
            $h.ContentSha256 | Should -Be (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLowerInvariant() -Because $name
            $h.PSObject.TypeNames | Should -Contain 'ScriptPreflight.Hash'
            $h.ContentSha256 | Should -MatchExactly '^[0-9a-f]{64}$'
        }
    }

    It 'signed_file_excludes_signature_block' {
        $body = "Write-Output 'synthetic'`r`nGet-Date"
        $sig = "`r`n# SIG # Begin signature block`r`n# MIIFakeSignatureBytes0123456789==`r`n# SIG # End signature block`r`n"
        $plain = Write-TestFile -Dir $script:Dir -Name 'plain.ps1' -Bytes (ConvertTo-TestBytes $body 'utf8')
        $signed = Write-TestFile -Dir $script:Dir -Name 'signed.ps1' -Bytes (ConvertTo-TestBytes ($body + $sig) 'utf8')
        $other = Write-TestFile -Dir $script:Dir -Name 'signed.txt' -Bytes (ConvertTo-TestBytes ($body + $sig) 'utf8')
        $a = Get-PreflightHash -LiteralPath $plain
        $b = Get-PreflightHash -LiteralPath $signed
        $b.ContentSha256 | Should -Be $a.ContentSha256
        $b.TextSha256 | Should -Be $a.TextSha256
        $b.ScriptBlockSha256 | Should -Not -Be $a.ScriptBlockSha256
        # A name that is not a PowerShell name keeps the whole file.
        $c = Get-PreflightHash -LiteralPath $other
        $c.ContentSha256 | Should -Be (Get-FileHash -Algorithm SHA256 -LiteralPath $other).Hash.ToLowerInvariant()
        $c.ScriptBlockSha256 | Should -BeNullOrEmpty
    }

    It 'invalid_utf8_text_hash_null' {
        $p = Write-TestFile -Dir $script:Dir -Name 'bad.ps1' -Bytes ([byte[]](0x57, 0xC3, 0x28, 0x0A))
        $h = Get-PreflightHash -LiteralPath $p
        $h.ContentSha256 | Should -Be (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLowerInvariant()
        $h.TextSha256 | Should -BeNullOrEmpty
        $h.ScriptBlockSha256 | Should -BeNullOrEmpty
    }

    It 'non_filesystem_path_refused' {
        { Get-PreflightHash -LiteralPath 'Env:\Path' } | Should -Throw -ErrorId 'invalid_path'
        { Get-PreflightHash -Path 'Variable:\PWD' } | Should -Throw -ErrorId 'invalid_path'
    }

    It 'missing_file_refused' {
        { Get-PreflightHash -LiteralPath (Join-Path $script:Dir 'nope.ps1') } | Should -Throw -ErrorId 'file_not_found'
    }

    It 'never_uploads (the fake transport sees nothing)' {
        $fake = New-FakeTransport -Routes @{}
        Initialize-SPTestState -Fake $fake -StoreRoot (Join-Path $TestDrive 'store')
        $p = Write-TestFile -Dir $script:Dir -Name 'n.ps1' -Bytes (ConvertTo-TestBytes "Get-Date`n")
        [void](Get-PreflightHash -LiteralPath $p)
        $fake.Log.Count | Should -Be 0
    }
}

Describe 'R58 signature block rule (only a well-formed block is left out)' {
    BeforeAll {
        $script:R58Body = "Write-Output 'synthetic'`nGet-Date"
        $script:R58Good = @('# MIIBszCCAVmgAwIBAgIU', '# AAAA+/==', '# QUJD')
        function Get-R58Text {
            param([string[]]$Middle, [string]$Nl)
            $lines = @('# SIG # Begin signature block') + $Middle + @('# SIG # End signature block')
            ($script:R58Body.Replace("`n", $Nl)) + $Nl + ($lines -join $Nl) + $Nl
        }
        function Get-R58Bytes {
            param([string]$Text, [string]$Encoding)
            if ($Encoding -eq 'utf16be') { return , ([byte[]](0xFE, 0xFF) + [System.Text.Encoding]::BigEndianUnicode.GetBytes($Text)) }
            , [byte[]](ConvertTo-TestBytes $Text $Encoding)
        }
        function Get-R58Hash {
            param([byte[]]$Bytes)
            Invoke-InSPModule -Parameters @{ b = $Bytes } -ScriptBlock { param($p) Get-SPHashFromBytes -Bytes $p.b -FileName 'script.ps1' }
        }
        function Get-R58TextSha {
            param([string]$Text)
            Get-TestSha256 -Bytes ([System.Text.UTF8Encoding]::new($false).GetBytes($Text.Replace("`r`n", "`n")))
        }
        $script:R58Encodings = @('utf8', 'utf8bom', 'utf16le', 'utf16be')
        $script:R58Newlines = @("`n", "`r`n")
    }
    BeforeEach { . $PSScriptRoot/fixtures/RunFakes.ps1 }

    It 'case1_well_formed_block_excluded (UTF-8, BOM, UTF-16 LE/BE; LF and CRLF)' {
        foreach ($e in $script:R58Encodings) {
            foreach ($nl in $script:R58Newlines) {
                $h = Get-R58Hash -Bytes (Get-R58Bytes -Text (Get-R58Text -Middle $script:R58Good -Nl $nl) -Encoding $e)
                $body = $script:R58Body.Replace("`n", $nl)
                $h.ContentSha256 | Should -Be (Get-TestSha256 -Bytes (Get-R58Bytes -Text $body -Encoding $e)) -Because "$e $($nl.Length)"
                $h.TextSha256 | Should -Be (Get-R58TextSha -Text $body) -Because "$e $($nl.Length)"
            }
        }
    }

    It 'case2_inserted_command_not_excluded (hash covers every byte)' {
        foreach ($e in $script:R58Encodings) {
            foreach ($nl in $script:R58Newlines) {
                $mid = @('# MIIBszCCAVmgAwIBAgIU', "Write-Output 'inserted'", '# AAAA+/==', '# QUJD')
                $text = Get-R58Text -Middle $mid -Nl $nl
                $bytes = Get-R58Bytes -Text $text -Encoding $e
                $good = Get-R58Hash -Bytes (Get-R58Bytes -Text (Get-R58Text -Middle $script:R58Good -Nl $nl) -Encoding $e)
                $h = Get-R58Hash -Bytes $bytes
                $h.ContentSha256 | Should -Be (Get-TestSha256 -Bytes $bytes) -Because "$e $($nl.Length)"
                $h.ContentSha256 | Should -Not -Be $good.ContentSha256
                $h.TextSha256 | Should -Be (Get-R58TextSha -Text $text) -Because "$e $($nl.Length)"
                $h.TextSha256 | Should -Not -Be $good.TextSha256
            }
        }
    }

    It 'case3_malformed_payload_lines_not_excluded (no space, inner space, empty, bare hash-space, other text)' {
        $bad = @('#MIIB', '# MIIB x', '', '# ', '# MIIB-', ' # MIIB', '# MIIB ')
        foreach ($line in $bad) {
            foreach ($e in $script:R58Encodings) {
                foreach ($nl in $script:R58Newlines) {
                    $bytes = Get-R58Bytes -Text (Get-R58Text -Middle @('# MIIBszCCAVmgAwIBAgIU', $line, '# QUJD') -Nl $nl) -Encoding $e
                    (Get-R58Hash -Bytes $bytes).ContentSha256 | Should -Be (Get-TestSha256 -Bytes $bytes) -Because "[$line] $e $($nl.Length)"
                }
            }
        }
    }

    It 'case4_begin_directly_followed_by_end_not_excluded' {
        foreach ($e in $script:R58Encodings) {
            foreach ($nl in $script:R58Newlines) {
                $bytes = Get-R58Bytes -Text (Get-R58Text -Middle @() -Nl $nl) -Encoding $e
                (Get-R58Hash -Bytes $bytes).ContentSha256 | Should -Be (Get-TestSha256 -Bytes $bytes) -Because "$e $($nl.Length)"
            }
        }
    }

    It 'marker_lines_must_be_exact (text after Begin, stray CR) and the tail rule still applies' {
        $t1 = "Get-Date`n# SIG # Begin signature block x`n# QUJD`n# SIG # End signature block`n"
        $t2 = "Get-Date`n# SIG # Begin signature block`n# QUJD`r`r`n# SIG # End signature block`n"
        $t3 = "Get-Date`n# SIG # Begin signature block`n# QUJD`n# SIG # End signature block`nGet-Date`n"
        foreach ($t in @($t1, $t2, $t3)) {
            $bytes = Get-R58Bytes -Text $t -Encoding 'utf8'
            (Get-R58Hash -Bytes $bytes).ContentSha256 | Should -Be (Get-TestSha256 -Bytes $bytes)
        }
        # No trailing line break after End is still a well-formed trailing block.
        $t4 = "Get-Date`n# SIG # Begin signature block`n# QUJD`n# SIG # End signature block"
        (Get-R58Hash -Bytes (Get-R58Bytes -Text $t4 -Encoding 'utf8')).ContentSha256 |
            Should -Be (Get-TestSha256 -Bytes (Get-R58Bytes -Text 'Get-Date' -Encoding 'utf8'))
    }

    It 'invalid_text_in_block_not_excluded' {
        $head = Get-R58Bytes -Text "Get-Date`n# SIG # Begin signature block`n# " -Encoding 'utf8'
        $tail = Get-R58Bytes -Text "`n# SIG # End signature block`n" -Encoding 'utf8'
        $bytes = [byte[]]($head + [byte[]](0xC3, 0x28) + $tail)
        (Get-R58Hash -Bytes $bytes).ContentSha256 | Should -Be (Get-TestSha256 -Bytes $bytes)
    }
}
