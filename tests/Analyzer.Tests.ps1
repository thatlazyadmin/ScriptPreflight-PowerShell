BeforeAll {
    . $PSScriptRoot/_Guard.ps1
    Import-Module (Join-Path $script:RepoRoot '.tools/PSScriptAnalyzer/1.24.0/PSScriptAnalyzer.psd1') -Force
}

Describe 'PSScriptAnalyzer' {
    It 'PSScriptAnalyzer_clean (zero Error and Warning results with the repo settings)' {
        $results = Invoke-ScriptAnalyzer -Path (Join-Path $script:RepoRoot 'src') -Recurse -Settings (Join-Path $script:RepoRoot 'PSScriptAnalyzerSettings.psd1')
        $bad = $results | Where-Object { $_.Severity -in 'Error', 'Warning' }
        $text = ($bad | ForEach-Object { "$($_.RuleName) $($_.ScriptName):$($_.Line) $($_.Message)" }) -join "`n"
        @($bad).Count | Should -Be 0 -Because $text
    }
}
