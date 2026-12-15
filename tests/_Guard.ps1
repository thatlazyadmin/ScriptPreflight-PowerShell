# Loaded by every BeforeAll. With these set, the real transport and the real runners throw test_guard instead of acting.
$env:SPCC_NO_NETWORK = '1'
$env:SPCC_NO_RUN = '1'

$script:RepoRoot = Split-Path -Parent $PSScriptRoot
$script:ModuleDir = Join-Path $script:RepoRoot 'src/ScriptPreflight.ChangeControl'
$script:ModuleName = 'ScriptPreflight.ChangeControl'
$script:TestWs = '11111111-2222-4333-8444-555555555555'
$script:TestToken = 'sct_' + ('aB3dE5gH7j' * 4)
$script:TestCheckKey = 'sck_' + ('Zy9xW8vU7t' * 4)
$script:Sha1 = ('a1' * 32)

function Import-SPModuleForTest {
    Remove-Module $script:ModuleName -Force -ErrorAction SilentlyContinue
    Import-Module (Join-Path $script:ModuleDir "$($script:ModuleName).psd1") -Force
}

# Runs a script block inside the module's scope with one hashtable argument.
function Invoke-InSPModule {
    param([Parameter(Mandatory)][scriptblock]$ScriptBlock, [hashtable]$Parameters = @{})
    & (Get-Module $script:ModuleName) $ScriptBlock $Parameters
}

function New-TestClock {
    param([datetime]$Start = [datetime]::new(2026, 12, 14, 10, 0, 0, [DateTimeKind]::Utc))
    $c = @{ Now = $Start }
    [pscustomobject]@{
        State = $c
        Clock = { $c.Now }.GetNewClosure()
        Sleep = { param([int]$Milliseconds) $c.Now = $c.Now.AddMilliseconds($Milliseconds) }.GetNewClosure()
    }
}

# Fresh module state for one test: own store folder, fixed clock, fake transport, no session unless asked for.
function Initialize-SPTestState {
    param(
        $Fake, $TestClock, [string]$StoreRoot,
        [ValidateSet('none', 'client_token', 'check_key')][string]$Session = 'client_token',
        $OpenUrl, $ReadSecret
    )
    $p = @{ Fake = $Fake; Clock = $TestClock; Store = $StoreRoot; Kind = $Session; Token = $script:TestToken; Key = $script:TestCheckKey; Ws = $script:TestWs; Open = $OpenUrl; Read = $ReadSecret }
    Invoke-InSPModule -Parameters $p -ScriptBlock {
        param($p)
        $script:SPStoreRoot = $p.Store
        $script:SPStoreReady = $false
        $script:SPSession = $null
        if ($p.Fake) { $script:SPTransport = $p.Fake.Transport }
        if ($p.Clock) { $script:SPClock = $p.Clock.Clock; $script:SPSleep = $p.Clock.Sleep }
        if ($p.Open) { $script:SPOpenUrl = $p.Open }
        if ($p.Read) { $script:SPReadSecret = $p.Read }
        if ($p.Kind -eq 'client_token') {
            $script:SPSession = [pscustomobject]@{ Kind = 'client_token'; WorkspaceId = $p.Ws; Role = 'admin'; ExpiresAt = $null; Token = (ConvertTo-SPSecureString -Text $p.Token) }
        }
        elseif ($p.Kind -eq 'check_key') {
            $script:SPSession = [pscustomobject]@{ Kind = 'check_key'; WorkspaceId = $null; Role = $null; ExpiresAt = $null; Token = (ConvertTo-SPSecureString -Text $p.Key) }
        }
    }
}

function Write-TestFile {
    param([string]$Dir, [string]$Name, [byte[]]$Bytes)
    $p = Join-Path $Dir $Name
    [System.IO.File]::WriteAllBytes($p, $Bytes)
    $p
}

function ConvertTo-TestBytes {
    param([string]$Text, [string]$Encoding = 'utf8')
    switch ($Encoding) {
        'utf8' { [System.Text.UTF8Encoding]::new($false).GetBytes($Text) }
        'utf8bom' { [byte[]](0xEF, 0xBB, 0xBF) + [System.Text.UTF8Encoding]::new($false).GetBytes($Text) }
        'utf16le' { [byte[]](0xFF, 0xFE) + [System.Text.Encoding]::Unicode.GetBytes($Text) }
    }
}
