# The hand-off (E-125 exception) and the questions Invoke-WithPreflight asks. The runner is called only by Invoke-WithPreflight,
# only with the absolute path of the checked private copy, and only after the run is recorded. It runs the copy in the caller's
# own session (not in this module's scope); its output, errors and other streams go to the caller unchanged and are never
# captured, read, stored or sent. Tests replace the runner with a fake (Set-SPRunner); with SPCC_NO_RUN set the default refuses.

$script:SPDefaultRunner = {
    param([string]$LiteralPath, $CallerSessionState)
    Assert-SPNotGuarded -Kind run
    # An absolute path to an existing file only: never a bare name, never found through PATH or the current folder.
    if ([string]::IsNullOrEmpty($LiteralPath) -or -not [System.IO.Path]::IsPathRooted($LiteralPath) -or -not [System.IO.File]::Exists($LiteralPath)) {
        throw (Get-SPErrorRecord -Code 'invalid_path')
    }
    if ($null -eq $CallerSessionState) { throw (Get-SPErrorRecord -Code 'invalid_input') }
    # Bind the call to the caller's session state, so the script sees the caller's variables, not the module's.
    $caller = [psmoduleinfo]::new($false)
    $caller.SessionState = $CallerSessionState
    & $caller { param([string]$LiteralPath) & $LiteralPath } $LiteralPath
}
$script:SPRunner = $script:SPDefaultRunner

# The JEA hand-off (E-125 exception, Invoke-SignedOffScript only): a child process of the endpoint's own PowerShell, started by
# its absolute path under $PSHOME with -NoProfile -NonInteractive -File and the absolute path of the checked private copy. It
# runs with the endpoint's virtual account privileges. Its output goes to the operator's session only; this module never
# captures, reads, stores or sends it. Tests replace it with a fake; with SPCC_NO_RUN set the default refuses.
$script:SPDefaultJeaRunner = {
    param([string]$Executable, [string]$LiteralPath)
    Assert-SPNotGuarded -Kind run
    foreach ($p in $Executable, $LiteralPath) {
        if ([string]::IsNullOrEmpty($p) -or -not [System.IO.Path]::IsPathRooted($p) -or -not [System.IO.File]::Exists($p)) { throw (Get-SPErrorRecord -Code 'invalid_path') }
    }
    & $Executable -NoProfile -NonInteractive -File $LiteralPath
}
$script:SPJeaRunner = $script:SPDefaultJeaRunner

# Tests only (through the module scope): replaces the runner.
function Set-SPRunner {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Test hook only; changes an in-memory value.')]
    param([Parameter(Mandatory)][scriptblock]$Runner)
    $script:SPRunner = $Runner
}

# ---- questions ----

# False for a host that cannot ask: started with -NonInteractive, not user-interactive, or with no user interface.
function Test-SPInteractiveHost {
    if (-not [Environment]::UserInteractive) { return $false }
    foreach ($a in [Environment]::GetCommandLineArgs()) { if ($a -match '^(-{1,2}|/)noni') { return $false } }
    if ($null -eq $Host -or $null -eq $Host.UI -or $Host.Name -eq 'Default Host' -or $Host.Name -eq 'ServerRemoteHost') { return $false }
    try { if ($null -eq $Host.UI.RawUI) { return $false } } catch { return $false }
    $true
}

$script:SPCanAsk = { Test-SPInteractiveHost }
# Options: @{ Key; Label }. Returns the chosen Key. The first option is the default (always a choice that runs nothing new).
$script:SPAskChoice = {
    param([string]$Message, [object[]]$Options)
    $choices = [System.Collections.ObjectModel.Collection[System.Management.Automation.Host.ChoiceDescription]]::new()
    foreach ($o in $Options) { $choices.Add([System.Management.Automation.Host.ChoiceDescription]::new([string]$o.Label)) }
    $cancelAt = 0
    for ($i = 0; $i -lt $Options.Count; $i++) { if ($Options[$i].Key -eq 'cancel' -or $Options[$i].Key -eq 'skip') { $cancelAt = $i } }
    $n = $Host.UI.PromptForChoice('ScriptPreflight', $Message, $choices, $cancelAt)
    if ($n -lt 0 -or $n -ge $Options.Count) { return 'cancel' }
    [string]$Options[$n].Key
}
# Typed text with no default value.
$script:SPAskText = { param([string]$Prompt) Read-Host -Prompt $Prompt }

function Read-SPChoice {
    param([Parameter(Mandatory)][string]$Message, [Parameter(Mandatory)][object[]]$Options)
    if (-not (& $script:SPCanAsk)) { throw (Get-SPErrorRecord -Code 'cannot_ask') }
    [string](& $script:SPAskChoice $Message $Options)
}

function Read-SPText {
    param([Parameter(Mandatory)][string]$Prompt)
    if (-not (& $script:SPCanAsk)) { throw (Get-SPErrorRecord -Code 'cannot_ask') }
    [string](& $script:SPAskText $Prompt)
}

function Get-SPChoiceOption {
    param([Parameter(Mandatory)][string[]]$Key)
    $labels = @{
        retry = $script:SPCopy.RUN_CHOICE_RETRY; cancel = $script:SPCopy.RUN_CHOICE_CANCEL; receipt = $script:SPCopy.RUN_CHOICE_RECEIPT
        emergency = $script:SPCopy.RUN_CHOICE_EMERGENCY; verified_yes = $script:SPCopy.RUN_CHOICE_YES; verified_no = $script:SPCopy.RUN_CHOICE_NO
        failed = $script:SPCopy.RUN_CHOICE_FAILED; skip = $script:SPCopy.RUN_CHOICE_SKIP; inline_on = $script:SPCopy.READLINE_CHOICE_INLINE
    }
    , @($Key | ForEach-Object { [pscustomobject]@{ Key = $_; Label = $labels[$_] } })
}
