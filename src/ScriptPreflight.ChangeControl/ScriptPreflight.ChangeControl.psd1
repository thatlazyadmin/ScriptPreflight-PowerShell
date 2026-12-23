@{
    RootModule            = 'ScriptPreflight.ChangeControl.psm1'
    ModuleVersion         = '0.1.1'
    GUID                  = '6f0b3c52-8d14-4f0e-9a7e-2b1d5c7e4a31'
    Author                = 'ScriptPreflight'
    CompanyName           = 'ScriptPreflight'
    Copyright             = '(c) 2026 ScriptPreflight. MIT licence.'
    Description           = 'Check whether the exact content hash of a script is signed off, run Run Preflight on a file, request a sign-off, and run a script in your own session only after a sign-off check of its exact content. ScriptPreflight servers read scripts as text and never run them.'
    PowerShellVersion     = '5.1'
    CompatiblePSEditions  = @('Desktop', 'Core')
    FunctionsToExport     = @(
        'Get-PreflightHash'
        'Test-Preflighted'
        'Invoke-Preflight'
        'Request-PreflightSignOff'
        'Complete-PreflightRun'
        'Connect-ScriptPreflight'
        'Disconnect-ScriptPreflight'
        'Invoke-WithPreflight'
        'Register-PreflightEmergency'
        'Set-PreflightSession'
        'Enable-PreflightReadLine'
        'Disable-PreflightReadLine'
        'Invoke-SignedOffScript'
        'Set-PreflightJeaConfig'
    )
    CmdletsToExport       = @()
    VariablesToExport     = @()
    AliasesToExport       = @()
    PrivateData           = @{
        PSData        = @{
            Tags       = @('ScriptPreflight', 'ChangeControl', 'SignOff')
            ProjectUri = 'https://scriptpreflight.com/change-control'
            ReleaseNotes = '0.1.1: not code-signed; AllSigned and JEA customers should wait for the signed release. Check the published SHA256 checksum before you install. PSReadLine guardrail: when the check cannot be completed, audit mode (the default) lets you continue and records the gap on this machine (line hash, time and reason code only); Enable-PreflightReadLine -Mode Block removes the continue.'
            # TODO: IconUri stays unset until scriptpreflight.com hosts logo-128.png (owner ruling).
        }
        ChangeControl = @{
            ApiBase        = 'https://api.scriptpreflight.com'
            WebBase        = 'https://scriptpreflight.com'
            ApiAppId       = '78942878-1519-4782-9ed3-8c1f4ffa68da'
            # Microsoft sign-in (E-127, owner gate G5a): public client "ScriptPreflight for PowerShell", no secret.
            # An empty EntraClientId switches -Entra and -DeviceCode off (entra_not_configured).
            EntraClientId  = '592d352d-f13b-405f-a4a5-c26d6640d824'
            EntraAuthority = 'https://login.microsoftonline.com/organizations'
            EntraScopes    = @(
                'api://78942878-1519-4782-9ed3-8c1f4ffa68da/preflight.run'
                'api://78942878-1519-4782-9ed3-8c1f4ffa68da/signoff.use'
            )
        }
    }
}
