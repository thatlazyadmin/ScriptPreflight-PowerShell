# The JEA endpoint's check key (owner ruling (2): DPAPI machine scope only in Phase 2, no Key Vault). Stored as
# ProtectedData.Protect output with DataProtectionScope.LocalMachine and 16 random entropy bytes kept beside it, in a folder for
# SYSTEM and Administrators only. The key is never printed, logged, sent anywhere but the sign-off check, or kept in plain text
# on disk; plain bytes are cleared after use.

function Import-SPProtectedData {
    if ($null -ne ('System.Security.Cryptography.ProtectedData' -as [type])) { return }
    try { Add-Type -AssemblyName System.Security.Cryptography.ProtectedData -ErrorAction Stop }
    catch { Add-Type -AssemblyName System.Security }
}

# Writes checkkey.entropy and checkkey.bin in Folder (already private to the machine rule list).
function Save-SPMachineCheckKey {
    param([Parameter(Mandatory)][string]$Folder, [Parameter(Mandatory)][System.Security.SecureString]$CheckKey)
    Import-SPProtectedData
    $entropy = [byte[]]::new(16)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($entropy) } finally { $rng.Dispose() }
    $plain = [System.Text.Encoding]::UTF8.GetBytes((ConvertFrom-SPSecureString -Secure $CheckKey))
    try { $blob = [System.Security.Cryptography.ProtectedData]::Protect($plain, $entropy, [System.Security.Cryptography.DataProtectionScope]::LocalMachine) }
    finally { [Array]::Clear($plain, 0, $plain.Length) }
    $tag = Get-SPRandomHex -Bytes 6
    foreach ($item in @(@('checkkey.entropy', $entropy), @('checkkey.bin', $blob))) {
        $file = Join-Path $Folder $item[0]
        $tmp = "$file.$tag.tmp"
        [System.IO.File]::WriteAllBytes($tmp, [byte[]]$item[1])
        Move-Item -LiteralPath $tmp -Destination $file -Force
    }
}

# The machine check key as a SecureString, or throws check_key_missing (absent, unreadable, wrong entropy or out of shape).
function Read-SPMachineCheckKey {
    $folder = Get-SPJeaConfigFolder
    $plain = $null
    try {
        Import-SPProtectedData
        $blob = [System.IO.File]::ReadAllBytes((Join-Path $folder 'checkkey.bin'))
        $entropy = [System.IO.File]::ReadAllBytes((Join-Path $folder 'checkkey.entropy'))
        if ($entropy.Length -ne 16) { throw 'entropy' }
        $plain = [System.Security.Cryptography.ProtectedData]::Unprotect($blob, $entropy, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
        $text = [System.Text.Encoding]::UTF8.GetString($plain)
        if ($text -cnotmatch $script:SPCheckKeyPattern) { throw 'shape' }
        ConvertTo-SPSecureString -Text $text
    }
    catch { throw (Get-SPErrorRecord -Code 'check_key_missing') }
    finally { if ($null -ne $plain) { [Array]::Clear($plain, 0, $plain.Length) } }
}
