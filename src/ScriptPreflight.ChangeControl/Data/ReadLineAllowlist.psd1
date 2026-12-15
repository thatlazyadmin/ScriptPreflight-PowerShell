# The PSReadLine guardrail's allowlist (ruling R70, default-deny). A typed line goes through without a question only when
# every command in it is on this list or is a script path whose file is found and checked. Everything else is held and
# asked about. Only Microsoft-shipped commands that do not take code, script paths or files to run are listed. Each entry
# is matched by module and name, so a function or alias of the same name defined elsewhere is not on the list.
# Changing this file changes what the guardrail lets through without a question: the tests in tests/LineParser.Tests.ps1
# pin its shape and the commands that must never be on it.
@{
    Version          = 1

    Commands         = @{
        'Microsoft.PowerShell.Core'        = @(
            'ForEach-Object', 'Where-Object', 'Get-Command', 'Get-Help', 'Get-Module', 'Get-History', 'Clear-History', 'Get-Job',
            'Receive-Job', 'Remove-Job', 'Wait-Job', 'Stop-Job', 'Out-Default', 'Out-Host', 'Out-Null', 'Get-PSSnapin'
        )
        'Microsoft.PowerShell.Management'  = @(
            'Get-ChildItem', 'Get-Item', 'Get-ItemProperty', 'Get-ItemPropertyValue', 'Get-Content', 'Get-Location', 'Set-Location',
            'Push-Location', 'Pop-Location', 'Test-Path', 'Resolve-Path', 'Split-Path', 'Join-Path', 'Convert-Path', 'Get-Process',
            'Stop-Process', 'Wait-Process', 'Get-Service', 'Get-PSDrive', 'Get-PSProvider', 'Get-ComputerInfo', 'Get-TimeZone',
            'Get-Clipboard', 'Set-Clipboard', 'Get-HotFix', 'Get-EventLog', 'Get-WmiObject', 'New-Item', 'Set-Item', 'Copy-Item',
            'Move-Item', 'Rename-Item', 'Remove-Item', 'Clear-Item', 'Set-Content', 'Add-Content', 'Clear-Content', 'New-ItemProperty',
            'Set-ItemProperty', 'Remove-ItemProperty', 'Rename-ItemProperty', 'Copy-ItemProperty', 'Clear-ItemProperty'
        )
        'Microsoft.PowerShell.Utility'     = @(
            'Get-Date', 'Write-Output', 'Write-Host', 'Write-Verbose', 'Write-Warning', 'Write-Error', 'Write-Information', 'Write-Debug',
            'Write-Progress', 'Out-String', 'Out-File', 'Out-GridView', 'Format-Table', 'Format-List', 'Format-Wide', 'Format-Custom',
            'Format-Hex', 'Select-Object', 'Sort-Object', 'Group-Object', 'Measure-Object', 'Compare-Object', 'Tee-Object',
            'ConvertTo-Json', 'ConvertFrom-Json', 'ConvertTo-Csv', 'ConvertFrom-Csv', 'Export-Csv', 'Import-Csv', 'ConvertTo-Html',
            'ConvertTo-Xml', 'Export-Clixml', 'Import-Clixml', 'Select-String', 'Select-Xml', 'Get-Unique', 'Get-Random', 'Get-Member',
            'Get-Variable', 'Get-Alias', 'Get-Host', 'Get-Culture', 'Get-UICulture', 'Get-Uptime', 'New-TimeSpan', 'Start-Sleep',
            'Get-FileHash', 'Get-Error', 'Get-TypeData', 'Get-FormatData', 'Invoke-RestMethod', 'Invoke-WebRequest',
            'ConvertFrom-StringData', 'Get-Verb', 'Join-String', 'Test-Json', 'New-Guid', 'Get-PSCallStack', 'Read-Host',
            'Get-SecureRandom', 'Get-Event', 'Get-EventSubscriber'
        )
        'Microsoft.PowerShell.Security'    = @(
            'Get-Acl', 'Get-AuthenticodeSignature', 'Get-ExecutionPolicy', 'Get-Credential', 'ConvertTo-SecureString',
            'ConvertFrom-SecureString', 'Get-PfxCertificate'
        )
        'Microsoft.PowerShell.Diagnostics' = @('Get-WinEvent', 'Get-Counter')
        'Microsoft.PowerShell.Archive'     = @('Compress-Archive', 'Expand-Archive')
        'CimCmdlets'                       = @('Get-CimInstance', 'Get-CimClass', 'Get-CimSession')
        'NetTCPIP'                         = @('Get-NetIPAddress', 'Get-NetIPConfiguration', 'Get-NetRoute', 'Get-NetTCPConnection', 'Test-NetConnection')
        'DnsClient'                        = @('Resolve-DnsName', 'Get-DnsClientServerAddress')
        'PSReadLine'                       = @('Get-PSReadLineOption', 'Get-PSReadLineKeyHandler')
    }

    # Listed commands that evaluate script blocks or calculated properties from their arguments: every argument must be a
    # constant, a parameter name, or a literal script block or hashtable (read with the rest of the line). ForEach-Object
    # with a member name calls a method, so only script blocks are accepted there.
    CodeArguments    = @(
        'ForEach-Object', 'Where-Object', 'Sort-Object', 'Select-Object', 'Group-Object', 'Measure-Object', 'Compare-Object',
        'Format-Table', 'Format-List', 'Format-Wide', 'Format-Custom', 'ConvertTo-Html', 'Join-String', 'Out-GridView'
    )

    # Listed commands that create or change items through a provider (the function and alias drives define commands): every
    # path must be a constant that is not on those drives, and the line must not change location.
    ItemWriters      = @('New-Item', 'Set-Item', 'Copy-Item', 'Move-Item', 'Rename-Item', 'Clear-Item', 'Set-Content', 'Add-Content', 'Clear-Content')
    LocationCommands = @('Set-Location', 'Push-Location', 'Pop-Location')

    # Functions PowerShell itself defines in every session (accepted only when not redefined from a file such as a profile).
    BuiltinFunctions = @('prompt', 'TabExpansion2', 'Clear-Host', 'cd..', 'cd\', 'cd~', 'help', 'mkdir', 'more', 'oss', 'Pause', 'Get-Verb')

    # Windows programs that report or change settings and do not run scripts, matched by file name (a .bat or .cmd of the
    # same name is a script and is checked instead).
    Natives          = @(
        'ipconfig', 'whoami', 'ping', 'nslookup', 'tracert', 'pathping', 'netstat', 'route', 'arp', 'getmac', 'tasklist',
        'systeminfo', 'klist', 'gpresult', 'quser', 'qwinsta', 'nltest', 'notepad', 'findstr', 'tree', 'w32tm', 'icacls', 'dsregcmd'
    )

    # Instance methods that only compute a value from the object they are called on. Any other method call, and every
    # static method call (Type::Method), is held and asked about.
    PureMethods      = @(
        'ToString', 'ToLower', 'ToUpper', 'ToLowerInvariant', 'ToUpperInvariant', 'Trim', 'TrimStart', 'TrimEnd', 'Split', 'Replace',
        'Contains', 'StartsWith', 'EndsWith', 'Substring', 'IndexOf', 'LastIndexOf', 'PadLeft', 'PadRight', 'Equals', 'CompareTo',
        'GetType'
    )
}
