# Classifies a typed command line by parsing only (ruling R70, default-deny). The line is parsed with the PowerShell parser
# and the resulting syntax tree is read; nothing in the line is run, imported, dot-sourced or expanded. A line goes through
# without a question only when every command in it is either on the allowlist (Data/ReadLineAllowlist.psd1, matched by
# module and name through Get-Command metadata with module autoloading off) or a script path whose file is found and
# checked. Everything else sets Dynamic, so the line is held and asked about: an unknown command or program, a call
# through a variable, a method call that is not on the pure-method list, a static method call, an alias, function or type
# defined on the line, the stop-parsing token, cmd, a host or interpreter that reads code from a pipe or a string, and
# more than 10 files. An alias is followed to its target and a function defined outside a module is read the same way.
# Command metadata is read from static sources only (a cmdlet's compiled attributes, a function's syntax tree, the default
# session's function text), never CommandInfo.Parameters, so no dynamicparam block or provider code runs (R73 NBa).

$script:SPLineScriptExt = @('.ps1', '.psm1', '.sh', '.py', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh')
$script:SPLineMaxFiles = 10
$script:SPLineMaxDepth = 6
$script:SPLineRelativeFiles = $null
$script:SPLineUnqualified = $null
$script:SPLinePowerShellHosts = @('pwsh', 'powershell')
$script:SPLineInterpreters = @('bash', 'sh', 'python', 'python3', 'py', 'node')
$script:SPLineHandlerModules = @('Microsoft.PowerShell.Core', 'Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Utility', 'ThreadJob', 'Microsoft.PowerShell.ThreadJob')

# The allowlist data, loaded once (restricted data file, read with Import-PowerShellDataFile).
$script:SPLineAllow = Import-PowerShellDataFile -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'Data/ReadLineAllowlist.psd1')
$script:SPLineAllowByName = @{}
foreach ($mod in $script:SPLineAllow.Commands.Keys) {
    foreach ($n in $script:SPLineAllow.Commands[$mod]) { $script:SPLineAllowByName[$n.ToLowerInvariant()] = $mod }
}
$script:SPLineCodeArgs = @($script:SPLineAllow.CodeArguments | ForEach-Object { $_.ToLowerInvariant() })
$script:SPLineItemWriters = @($script:SPLineAllow.ItemWriters | ForEach-Object { $_.ToLowerInvariant() })
$script:SPLineLocationCmds = @($script:SPLineAllow.LocationCommands | ForEach-Object { $_.ToLowerInvariant() })
$script:SPLineBuiltinFunctions = @($script:SPLineAllow.BuiltinFunctions)
$script:SPLineNatives = @($script:SPLineAllow.Natives | ForEach-Object { $_.ToLowerInvariant() })
$script:SPLinePureMethods = @($script:SPLineAllow.PureMethods)

# Host switches (pwsh and powershell). Value switches skip their value; code switches carry code the line does not show;
# a switch not in this table is Dynamic.
$script:SPHostParams = @{
    file = 'file'; command = 'code'; encodedcommand = 'code'; commandwithargs = 'code'; encodedarguments = 'code'; configurationfile = 'code'
    executionpolicy = 'value'; windowstyle = 'value'; version = 'value'; inputformat = 'value'; outputformat = 'value'
    configurationname = 'value'; workingdirectory = 'value'; settingsfile = 'value'; custompipename = 'value'; psconsolefile = 'code'
    noprofile = 'flag'; nologo = 'flag'; noexit = 'flag'; noninteractive = 'flag'; interactive = 'flag'; login = 'flag'; mta = 'flag'
    sta = 'flag'; help = 'flag'; sshservermode = 'code'; servermode = 'code'; namedpipeservermode = 'code'; socketservermode = 'code'
    noprofileloadtime = 'flag'
}
$script:SPHostParamAlias = @{
    f = 'file'; c = 'command'; e = 'encodedcommand'; ec = 'encodedcommand'; en = 'encodedcommand'; enc = 'encodedcommand'
    cwa = 'commandwithargs'; ea = 'encodedarguments'; ep = 'executionpolicy'; ex = 'executionpolicy'; w = 'windowstyle'; v = 'version'
    if = 'inputformat'; o = 'outputformat'; of = 'outputformat'; wd = 'workingdirectory'; config = 'configurationname'
    i = 'interactive'; l = 'login'; nop = 'noprofile'; noni = 'noninteractive'; noe = 'noexit'; nol = 'nologo'; s = 'servermode'
}
# Interpreter options (case-sensitive): those that take a value, those that are plain flags, and those that carry code or
# read code from standard input. An option in none of the lists is Dynamic.
$script:SPInterpValueOpts = @{
    python = @('W', 'X', 'Q'); bash = @('o', 'O'); sh = @('o', 'O')
    node   = @('conditions', 'C', 'title', 'input-type')
}
$script:SPInterpFlagOpts = @{
    python = @('b', 'B', 'd', 'E', 'i', 'I', 'O', 'OO', 'q', 'R', 's', 'S', 'u', 'v', 'x', 'P')
    bash   = @('e', 'u', 'x', 'v', 'n', 'l', 'i', 'r', 'norc', 'noprofile', 'posix', 'login', 'noediting', 'restricted', 'verbose')
    sh     = @('e', 'u', 'x', 'v', 'n', 'l', 'i')
    node   = @('no-warnings', 'trace-warnings', 'enable-source-maps', 'no-deprecation', 'trace-deprecation', 'inspect', 'inspect-brk')
}
# Options that load another file before the script (node -r, --require, --import, --loader, --env-file; bash --rcfile)
# are code options too (R72 OS1).
$script:SPInterpCodeOpts = @{
    python = @('c', 'm'); bash = @('c', 's', 'rcfile', 'init-file'); sh = @('c', 's')
    node   = @('e', 'eval', 'p', 'print', 'i', 'interactive', 'r', 'require', 'import', 'loader', 'experimental-loader', 'env-file')
}

# PowerShell common parameters (with their aliases): value parameters take the next element, switches do not.
$script:SPCommonParams = @{
    Value  = @('erroraction', 'warningaction', 'informationaction', 'progressaction', 'errorvariable', 'warningvariable',
        'informationvariable', 'outvariable', 'outbuffer', 'pipelinevariable')
    Switch = @('verbose', 'debug', 'whatif', 'confirm', 'usetransaction')
    Alias  = @{ ea = 'erroraction'; wa = 'warningaction'; infa = 'informationaction'; proga = 'progressaction'; ev = 'errorvariable'
        wv = 'warningvariable'; iv = 'informationvariable'; ov = 'outvariable'; ob = 'outbuffer'; pv = 'pipelinevariable'; vb = 'verbose'
        db = 'debug'; wi = 'whatif'; cf = 'confirm'; usetx = 'usetransaction' }
}

# Cmdlet parameters read by the handlers below (value parameters, switches, and aliases of parameter names).
$script:SPJobParams = @{
    Value  = @('filepath', 'literalpath', 'scriptblock', 'initializationscript', 'session', 'credential', 'argumentlist', 'inputobject',
        'jobname', 'port', 'authentication', 'configurationname', 'applicationname', 'connectionuri', 'throttlelimit', 'sessionoption', 'vmname', 'vmid',
        'containerid', 'username', 'keyfilepath', 'subsystem', 'certificatethumbprint', 'sessionname', 'name', 'psversion', 'definitionname',
        'definitionpath', 'type', 'workingdirectory', 'streaminghost', 'options')
    Switch = @('asjob', 'indisconnectedsession', 'enablenetworkaccess', 'nonewscope', 'allowredirection', 'usessl', 'remotedebug',
        'sshtransport', 'runasadministrator', 'runas32')
    Alias  = @{ args = 'argumentlist'; uri = 'connectionuri'; cu = 'connectionuri'; pspath = 'literalpath'; lp = 'literalpath'; init = 'initializationscript' }
}
$script:SPProcessParams = @{
    Value  = @('filepath', 'argumentlist', 'credential', 'workingdirectory', 'verb', 'windowstyle', 'redirectstandarderror', 'redirectstandardinput',
        'redirectstandardoutput', 'environment')
    Switch = @('loaduserprofile', 'nonewwindow', 'passthru', 'wait', 'usenewenvironment')
    Alias  = @{ path = 'filepath'; pspath = 'filepath'; args = 'argumentlist'; lup = 'loaduserprofile'; nnw = 'nonewwindow'; rse = 'redirectstandarderror'
        rsi = 'redirectstandardinput'; rso = 'redirectstandardoutput' }
}
$script:SPItemParams = @{
    Value  = @('path', 'literalpath', 'filter', 'include', 'exclude', 'credential')
    Switch = @()
    Alias  = @{ pspath = 'literalpath'; lp = 'literalpath' }
}
$script:SPImportParams = @{
    Value  = @('name', 'prefix', 'minimumversion', 'requiredversion', 'maximumversion', 'function', 'cmdlet', 'variable', 'alias', 'argumentlist',
        'scope', 'pssession', 'cimsession', 'cimresourceuri', 'cimnamespace', 'assembly', 'moduleinfo', 'fullyqualifiedname')
    Switch = @('usewindowspowershell', 'skipeditioncheck', 'global', 'force', 'passthru', 'ascustomobject', 'disablenamechecking', 'noclobber')
    Alias  = @{ version = 'minimumversion'; args = 'argumentlist' }
}
$script:SPAddTypeParams = @{
    Value  = @('typedefinition', 'memberdefinition', 'path', 'literalpath', 'assemblyname', 'name', 'namespace', 'usingnamespace', 'language',
        'referencedassemblies', 'outputassembly', 'outputtype', 'compileroptions', 'compilerparameters', 'codedomprovider')
    Switch = @('passthru', 'ignorewarnings')
    Alias  = @{ ra = 'referencedassemblies'; an = 'assemblyname'; ns = 'namespace'; using = 'usingnamespace'; oa = 'outputassembly'; ot = 'outputtype'; pspath = 'literalpath'; lp = 'literalpath' }
}

# Command lookup (metadata only). Module autoloading is off so no module is imported to answer it. Tests replace this.
$script:SPLineLookup = {
    param([string]$Name)
    $PSModuleAutoLoadingPreference = 'None'
    # Only an exact name counts (a name such as ? would otherwise match as a wildcard).
    $leafName = ([regex]::Split($Name, '\\'))[-1]
    $c = Get-Command -Name $Name -ErrorAction Ignore | Where-Object {
        $_.Name -eq $leafName -or ([string]$_.CommandType -in 'ExternalScript', 'Application' -and [System.IO.Path]::GetFileNameWithoutExtension($_.Name) -eq $leafName)
    } | Select-Object -First 1
    if ($null -eq $c) { return $null }
    $type = [string]$c.CommandType
    # Parameter metadata (name and alias to canonical name, and whether it is a switch), from static sources only (R73
    # NBa): a cmdlet's compiled parameter attributes (CommandMetadata over its type, which never creates the cmdlet or
    # calls GetDynamicParameters) and a function's param block read from its syntax tree. CommandInfo.Parameters is never
    # read, because it runs a function's dynamicparam block and provider dynamic parameters. Dynamic parameters are
    # therefore unknown, so a line that uses one on an allowlisted command is Dynamic.
    $params = $null
    try {
        if ($type -eq 'Cmdlet' -and $null -ne $c.ImplementingType) {
            $params = @{}
            foreach ($p in [System.Management.Automation.CommandMetadata]::new($c.ImplementingType).Parameters.Values) {
                $entry = @{ Canon = $p.Name.ToLowerInvariant(); Switch = [bool]$p.SwitchParameter }
                $params[$p.Name.ToLowerInvariant()] = $entry
                foreach ($al in $p.Aliases) { $params[$al.ToLowerInvariant()] = $entry }
            }
        }
        elseif ($type -in 'Function', 'Filter' -and $null -ne $c.ScriptBlock) { $params = Get-SPLineAstParameter -Ast $c.ScriptBlock.Ast }
    }
    catch { $params = $null }
    [pscustomobject]@{
        Name        = [string]$c.Name
        Parameters  = $params
        CommandType = $type
        Definition  = $(if ($type -eq 'Alias') { [string]$c.Definition } else { $null })
        ModuleName  = [string]$c.ModuleName
        ScriptBlock = $(if ($type -in 'Function', 'Filter') { $c.ScriptBlock } else { $null })
        Path        = $(if ($type -in 'ExternalScript', 'Application') { [string]$c.Path } else { $null })
    }
}

# The parameters a function declares in its param block (or function f($a) form), read from the syntax tree only: name and
# [Alias()] to canonical name, and whether the type is [switch]. A dynamicparam block is never read for parameters, so
# its parameters stay unknown. An alias that is not a constant is left out (that name is then unknown too).
function Get-SPLineAstParameter {
    param($Ast)
    $table = @{}
    $list = $null
    if ($Ast -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
        if ($null -ne $Ast.Parameters) { $list = $Ast.Parameters }
        elseif ($null -ne $Ast.Body.ParamBlock) { $list = $Ast.Body.ParamBlock.Parameters }
    }
    elseif ($Ast -is [System.Management.Automation.Language.ScriptBlockAst] -and $null -ne $Ast.ParamBlock) { $list = $Ast.ParamBlock.Parameters }
    if ($null -eq $list) { return $table }
    foreach ($p in $list) {
        $isSwitch = $false
        $aliases = [System.Collections.Generic.List[string]]::new()
        foreach ($a in $p.Attributes) {
            $tn = [string]$a.TypeName.FullName
            if ($a -is [System.Management.Automation.Language.TypeConstraintAst]) {
                if ($tn -match '^(?i)(System\.Management\.Automation\.)?Switch(Parameter)?$') { $isSwitch = $true }
            }
            elseif ($tn -match '^(?i)(System\.Management\.Automation\.)?Alias(Attribute)?$') {
                foreach ($arg in $a.PositionalArguments) {
                    $vals = Get-SPLineConstantList $arg
                    if ($null -ne $vals) { foreach ($v in $vals) { $aliases.Add($v) } }
                }
            }
        }
        $name = $p.Name.VariablePath.UserPath.ToLowerInvariant()
        $entry = @{ Canon = $name; Switch = $isSwitch }
        $table[$name] = $entry
        foreach ($al in $aliases) { $table[$al.ToLowerInvariant()] = $entry }
    }
    $table
}

# The default definitions of the functions PowerShell itself defines (InitialSessionState.CreateDefault2, read as text,
# loaded once on first use). A built-in name is exempt only while its definition is still the default one (R73).
$script:SPLineDefaultFunctions = $null
function Test-SPLineDefaultFunction {
    param([string]$Name, $Info)
    if ($null -eq $script:SPLineDefaultFunctions) {
        $map = @{}
        foreach ($e in [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault2().Commands) {
            if ($e -is [System.Management.Automation.Runspaces.SessionStateFunctionEntry]) { $map[$e.Name] = ([string]$e.Definition).Trim() }
        }
        $script:SPLineDefaultFunctions = $map
    }
    $default = $script:SPLineDefaultFunctions[$Name]
    if ($null -eq $default -or $null -eq $Info -or $null -eq $Info.ScriptBlock) { return $false }
    $Info.ScriptBlock.ToString().Trim() -ceq $default
}

# The lower-case extension of a name, or '' (never throws for characters a path cannot hold).
function Get-SPLineExtension {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    $m = [regex]::Match($Text, '(\.[A-Za-z0-9]+)$')
    if ($m.Success) { return $m.Groups[1].Value.ToLowerInvariant() }
    ''
}

# True for an element whose value the parser cannot know before it runs.
function Test-SPLineDynamicElement {
    param($Element)
    if ($null -eq $Element) { return $false }
    if ($Element -is [System.Management.Automation.Language.StringConstantExpressionAst]) { return $false }
    if ($Element -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) { return (@($Element.NestedExpressions).Count -gt 0) }
    if ($Element -is [System.Management.Automation.Language.ConstantExpressionAst]) { return $false }
    if ($Element -is [System.Management.Automation.Language.CommandParameterAst]) { return $false }
    $true
}

# The constant text of an element, or $null when it is not a constant.
function Get-SPLineElementText {
    param($Element)
    if ($Element -is [System.Management.Automation.Language.StringConstantExpressionAst]) { return [string]$Element.Value }
    if ($Element -is [System.Management.Automation.Language.ExpandableStringExpressionAst] -and @($Element.NestedExpressions).Count -eq 0) { return [string]$Element.Value }
    if ($Element -is [System.Management.Automation.Language.ConstantExpressionAst]) { return [string]$Element.Value }
    $null
}

# The constant texts of an element or of an array of constants (a, b), or $null when any part is not a constant.
function Get-SPLineConstantList {
    param($Element)
    if ($Element -is [System.Management.Automation.Language.ArrayLiteralAst]) {
        $out = foreach ($x in $Element.Elements) { $t = Get-SPLineElementText $x; if ($null -eq $t) { return $null }; $t }
        return , @($out)
    }
    $t = Get-SPLineElementText $Element
    if ($null -eq $t) { return $null }
    , @($t)
}

# True for an argument whose value is fixed by the line itself: a constant, a parameter name, or a literal script block or
# hashtable (whose contents are read with the rest of the line), or an array of those.
function Test-SPLineInertArgument {
    param($Element)
    if ($null -eq $Element) { return $true }
    if ($Element -is [System.Management.Automation.Language.CommandParameterAst]) { return (Test-SPLineInertArgument $Element.Argument) }
    if ($Element -is [System.Management.Automation.Language.ScriptBlockExpressionAst]) { return $true }
    if ($Element -is [System.Management.Automation.Language.ArrayLiteralAst]) {
        foreach ($x in $Element.Elements) { if (-not (Test-SPLineInertArgument $x)) { return $false } }
        return $true
    }
    if ($Element -is [System.Management.Automation.Language.HashtableAst]) {
        foreach ($pair in $Element.KeyValuePairs) {
            if (-not (Test-SPLineInertArgument $pair.Item1)) { return $false }
            $v = $pair.Item2
            if ($v -is [System.Management.Automation.Language.PipelineAst] -and @($v.PipelineElements).Count -eq 1 -and
                $v.PipelineElements[0] -is [System.Management.Automation.Language.CommandExpressionAst]) {
                if (-not (Test-SPLineInertArgument $v.PipelineElements[0].Expression)) { return $false }
            }
            else { return $false }
        }
        return $true
    }
    -not (Test-SPLineDynamicElement $Element)
}

function Test-SPLinePathLike {
    param([string]$Text)
    $Text -match '[\\/]' -or $Text -match '^[A-Za-z][A-Za-z0-9_.]*(\\[A-Za-z0-9_.]+)?:' -or $Text -match '^~'
}

function Test-SPLineWildcard { param([string]$Text) $Text -match '[\*\?\[\]]' }

# True for a path on the function or alias drive (where commands are defined).
function Test-SPLineCommandDrive {
    param([string]$Text)
    $Text -match '(?i)^\s*(microsoft\.powershell\.core\\)?(function|alias)::?'
}

# True for a path that names a drive without its root (C:a.ps1, Temp:a.ps1) or a root without its drive (\a.ps1 on
# Windows; not \\server\share). PowerShell resolves these against the drive's current location or the current drive,
# which the line can change and which .NET would read from the process folder instead, so they are never checked (R73).
function Test-SPLineUnqualifiedPath {
    param([string]$Text)
    if ($Text -match '^[A-Za-z][A-Za-z0-9_]*:(?![\\/:])') { return $true }
    (Test-SPWindows) -and $Text -match '^[\\/](?![\\/])'
}

# A full FileSystem path for an existing file, or $null (missing, a folder, another provider, or not a valid path). A
# drive-relative or root-relative path is noted (the line is then Dynamic) and returns $null.
function Resolve-SPLinePath {
    param([string]$Text, [Parameter(Mandatory)][string]$WorkingDirectory, [switch]$Directory)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    try {
        $candidate = $null
        $relative = $false
        if ($Text -match '^~[\\/]') {
            $candidate = Join-Path ([Environment]::GetFolderPath('UserProfile')) $Text.Substring(2)
        }
        elseif ($Text.Contains('::')) {
            # A provider-qualified path: only the FileSystem provider counts, and only with a fully qualified path after the
            # provider name. PowerShell resolves a relative remainder (FileSystem::.\a.ps1) against the process folder,
            # not the PowerShell location, so it is noted like a drive-relative path and the line is Dynamic (R74 NBc).
            $at = $Text.IndexOf('::')
            if ($Text.Substring(0, $at) -notmatch '^(?i)(Microsoft\.PowerShell\.Core\\)?FileSystem$') { return $null }
            $rest = $Text.Substring($at + 2)
            if ([string]::IsNullOrWhiteSpace($rest)) { return $null }
            if ((Test-SPLineUnqualifiedPath $rest) -or -not [System.IO.Path]::IsPathRooted($rest)) {
                if ($null -ne $script:SPLineUnqualified) { $script:SPLineUnqualified = $true }
                return $null
            }
            $candidate = $rest
        }
        elseif (Test-SPLineUnqualifiedPath $Text) { if ($null -ne $script:SPLineUnqualified) { $script:SPLineUnqualified = $true }; return $null }
        elseif ($Text -match '^[A-Za-z][A-Za-z0-9_]*:' -and $Text -notmatch '^[A-Za-z]:') {
            # A named drive: only the FileSystem provider counts.
            $provider = $null; $drive = $null
            $candidate = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Text, [ref]$provider, [ref]$drive)
            if ($null -eq $provider -or $provider.Name -ne 'FileSystem') { return $null }
        }
        elseif ([System.IO.Path]::IsPathRooted($Text)) { $candidate = $Text }
        else { $candidate = Join-Path $WorkingDirectory $Text; $relative = $true }
        $full = [System.IO.Path]::GetFullPath($candidate)
        if ($Directory) { if ([System.IO.Directory]::Exists($full)) { return $full } }
        elseif ([System.IO.File]::Exists($full)) {
            # Remembered so a change of location on the same line makes this file Dynamic (R72 OS2).
            if ($relative -and $null -ne $script:SPLineRelativeFiles) { [void]$script:SPLineRelativeFiles.Add($full) }
            return $full
        }
    }
    catch { Write-Verbose 'not a usable path' }
    $null
}

# The extensions tried for a command path given without one: .ps1 (PowerShell only), then PATHEXT, in that order.
function Get-SPLineCommandExtension {
    param([switch]$NoPowerShell)
    $pathExt = if ($env:PATHEXT) { $env:PATHEXT } else { '.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC' }
    $list = @()
    if (-not $NoPowerShell) { $list += '.ps1' }
    $list += @($pathExt.Split(';') | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
    $list
}

# A command path as PowerShell resolves it: the file itself, else the name plus each extension.
function Resolve-SPLineCommandPath {
    param([string]$Text, [Parameter(Mandatory)][string]$WorkingDirectory, [switch]$NoPowerShell)
    $f = Resolve-SPLinePath -Text $Text -WorkingDirectory $WorkingDirectory
    if ($null -ne $f -and ((Get-SPLineExtension $f) -ne '' -or -not (Test-SPWindows))) { return $f }
    foreach ($e in Get-SPLineCommandExtension -NoPowerShell:$NoPowerShell) {
        $f = Resolve-SPLinePath -Text ($Text + $e) -WorkingDirectory $WorkingDirectory
        if ($null -ne $f) { return $f }
    }
    $null
}

function Add-SPLineDynamic {
    param([Parameter(Mandatory)][hashtable]$Ctx, [string]$Reason)
    $Ctx.Dynamic = $true
    if ($Reason -and $Ctx.Reasons.Count -lt 20) { $Ctx.Reasons.Add($Reason) }
}

function Add-SPLineFile {
    param([Parameter(Mandatory)][hashtable]$Ctx, [string]$Path)
    if ($Path -and $Ctx.Seen.Add($Path)) { $Ctx.Files.Add($Path) }
}

# A file that is a script by its extension is a target; any other file (a program or a document) is Dynamic.
function Add-SPLineScriptFile {
    param([Parameter(Mandatory)][hashtable]$Ctx, [string]$Path)
    if ($Path -and ($script:SPLineScriptExt -contains (Get-SPLineExtension $Path))) { Add-SPLineFile -Ctx $Ctx -Path $Path; return }
    Add-SPLineDynamic -Ctx $Ctx -Reason 'not a script file'
}

# Splits cmdlet arguments into named values and positionals. Parameter names (the handler's and the common parameters)
# match exactly, by alias, or by a unique prefix, as PowerShell binds them. With -Strict an unknown or ambiguous parameter
# returns $null (the caller sets Dynamic) so a value can never shift the positionals; without it, it is read as a switch.
function Split-SPLineArgument {
    param([object[]]$Elements, [Parameter(Mandatory)][hashtable]$Spec, [switch]$Strict)
    $named = @{}
    $positional = [System.Collections.Generic.List[object]]::new()
    $values = @($Spec.Value) + @($script:SPCommonParams.Value)
    $switches = @($Spec.Switch) + @($script:SPCommonParams.Switch)
    $all = $values + $switches
    for ($i = 0; $i -lt $Elements.Count; $i++) {
        $e = $Elements[$i]
        if ($e -isnot [System.Management.Automation.Language.CommandParameterAst]) { $positional.Add($e); continue }
        $n = $e.ParameterName.ToLowerInvariant()
        $canon = if ($all -contains $n) { $n } elseif ($Spec.Alias.ContainsKey($n)) { $Spec.Alias[$n] } elseif ($script:SPCommonParams.Alias.ContainsKey($n)) { $script:SPCommonParams.Alias[$n] } else {
            $hits = @($all | Where-Object { $_.StartsWith($n) })
            if ($hits.Count -eq 1) { $hits[0] } else { $null }
        }
        if ($null -eq $canon) { if ($Strict) { return $null }; continue }
        if ($switches -contains $canon) { continue }
        $v = if ($null -ne $e.Argument) { $e.Argument } elseif ($i + 1 -lt $Elements.Count) { $Elements[++$i] } else { $null }
        $named[$canon] = $v
    }
    @{ Named = $named; Positional = $positional }
}

# The kind of a host switch: file, code, value, flag, ambiguous, or unknown.
function Get-SPHostParamKind {
    param([string]$Name)
    $n = $Name.ToLowerInvariant()
    if ($script:SPHostParamAlias.ContainsKey($n)) { $n = $script:SPHostParamAlias[$n] }
    if ($script:SPHostParams.ContainsKey($n)) { return @{ Kind = $script:SPHostParams[$n]; Name = $n } }
    $hits = @($script:SPHostParams.Keys | Where-Object { $_.StartsWith($n) })
    if ($hits.Count -eq 1) { return @{ Kind = $script:SPHostParams[$hits[0]]; Name = $hits[0] } }
    if ($hits.Count -gt 1) {
        $kinds = @($hits | ForEach-Object { $script:SPHostParams[$_] } | Sort-Object -Unique)
        if ($kinds.Count -eq 1 -and $kinds[0] -eq 'flag') { return @{ Kind = 'flag'; Name = $n } }
        return @{ Kind = 'ambiguous'; Name = $n }
    }
    @{ Kind = 'unknown'; Name = $n }
}

# pwsh / powershell: only -File <script> (after value and flag switches) or a .ps1 as the first value is checked. Input
# from a pipe, -File -, code switches, unknown switches, any other value, or no script at all (a new shell) is Dynamic.
# Windows PowerShell (powershell) reads a first value as -Command and joins the rest into code, so there the value form is
# accepted only for a plain path that is the last argument (R72 NB2); pwsh reads it as -File.
function Add-SPLineHost {
    param([hashtable]$Ctx, [object[]]$Arguments, [bool]$Piped, [string]$Base = 'pwsh')
    if ($Piped) { Add-SPLineDynamic -Ctx $Ctx -Reason 'host reads a pipe'; return }
    for ($i = 0; $i -lt $Arguments.Count; $i++) {
        $e = $Arguments[$i]
        if ($e -is [System.Management.Automation.Language.CommandParameterAst]) {
            # (if/elseif, not switch: continue inside a switch would only leave the switch)
            $kind = (Get-SPHostParamKind $e.ParameterName).Kind
            if ($kind -eq 'file') {
                $v = if ($null -ne $e.Argument) { $e.Argument } elseif ($i + 1 -lt $Arguments.Count) { $Arguments[$i + 1] } else { $null }
                Add-SPLineHostFile -Ctx $Ctx -Value $v -AnyExtension
                return
            }
            if ($kind -eq 'value') { if ($null -eq $e.Argument) { $i++ }; continue }
            if ($kind -eq 'flag') { continue }
            Add-SPLineDynamic -Ctx $Ctx -Reason "host switch $($e.ParameterName)"
            return
        }
        # The first positional value: a .ps1 path runs that script; anything else is code or unknown.
        if ($Base -eq 'powershell') {
            $pt = Get-SPLineElementText $e
            if ($i -ne $Arguments.Count - 1 -or $null -eq $pt -or $pt -notmatch '^[\w\-.\\/:~]+$' -or $pt -notmatch '[\\/]') {
                Add-SPLineDynamic -Ctx $Ctx -Reason 'Windows PowerShell reads this as -Command'
                return
            }
        }
        Add-SPLineHostFile -Ctx $Ctx -Value $e
        return
    }
    Add-SPLineDynamic -Ctx $Ctx -Reason 'host with no script'
}

function Add-SPLineHostFile {
    param([hashtable]$Ctx, $Value, [switch]$AnyExtension)
    if ($null -eq $Value -or (Test-SPLineDynamicElement $Value)) { Add-SPLineDynamic -Ctx $Ctx -Reason 'host file unknown'; return }
    $t = Get-SPLineElementText $Value
    if ($t -eq '-') { Add-SPLineDynamic -Ctx $Ctx -Reason 'host reads standard input'; return }
    $f = Resolve-SPLinePath -Text $t -WorkingDirectory $Ctx.Wd
    if ($null -eq $f -and (Get-SPLineExtension $t) -eq '') { $f = Resolve-SPLinePath -Text ($t + '.ps1') -WorkingDirectory $Ctx.Wd }
    if ($null -ne $f -and ($AnyExtension -or (Get-SPLineExtension $f) -eq '.ps1')) { Add-SPLineFile -Ctx $Ctx -Path $f; return }
    Add-SPLineDynamic -Ctx $Ctx -Reason 'host value is not a script'
}

# bash / sh / python / node: the first argument that is not an option (or an option value) is the script, and it must
# exist. Input from a pipe, code options, python -m, '-' (standard input), unknown options, or no script (an interactive
# interpreter) is Dynamic.
function Add-SPLineInterpreter {
    param([hashtable]$Ctx, [string]$Base, [object[]]$Arguments, [bool]$Piped)
    if ($Piped) { Add-SPLineDynamic -Ctx $Ctx -Reason 'interpreter reads a pipe'; return }
    $family = switch ($Base) { 'python3' { 'python' } 'py' { 'python' } default { $Base } }
    $valueOpts = @($script:SPInterpValueOpts[$family])
    $flagOpts = @($script:SPInterpFlagOpts[$family])
    $codeOpts = @($script:SPInterpCodeOpts[$family])
    for ($i = 0; $i -lt $Arguments.Count; $i++) {
        $e = $Arguments[$i]
        if ($e -is [System.Management.Automation.Language.CommandParameterAst]) {
            $n = $e.ParameterName.TrimStart('-')
            if ($valueOpts -ccontains $n) { if ($null -eq $e.Argument) { $i++ }; continue }
            if ($flagOpts -ccontains $n -and $null -eq $e.Argument) { continue }
            if ($codeOpts -ccontains $n) { Add-SPLineDynamic -Ctx $Ctx -Reason "interpreter option -$n"; return }
            Add-SPLineDynamic -Ctx $Ctx -Reason "unknown interpreter option -$n"
            return
        }
        if (Test-SPLineDynamicElement $e) { Add-SPLineDynamic -Ctx $Ctx -Reason 'interpreter script unknown'; return }
        $t = Get-SPLineElementText $e
        if ($family -in 'bash', 'sh' -and $t -cin '+o', '+O') { $i++; continue }
        if ($family -in 'bash', 'sh' -and $t -match '^\+[A-Za-z]+$') { continue }
        if ($t -eq '-' -or $t -eq '--') { Add-SPLineDynamic -Ctx $Ctx -Reason 'interpreter reads standard input'; return }
        $f = Resolve-SPLinePath -Text $t -WorkingDirectory $Ctx.Wd
        if ($null -ne $f) { Add-SPLineFile -Ctx $Ctx -Path $f; return }
        Add-SPLineDynamic -Ctx $Ctx -Reason 'interpreter script not found'
        return
    }
    Add-SPLineDynamic -Ctx $Ctx -Reason 'interactive interpreter'
}

# Import-Module: a .psm1 or .ps1 path is checked, and a path without an extension is resolved as PowerShell does (.psd1,
# .psm1, .dll). A manifest, a binary module, a folder, a missing path, or a module name that is not on the allowlist loads
# code the line does not show (Dynamic).
function Add-SPLineImport {
    param([hashtable]$Ctx, [object[]]$Arguments)
    $a = Split-SPLineArgument -Elements $Arguments -Spec $script:SPImportParams -Strict
    if ($null -eq $a) { Add-SPLineDynamic -Ctx $Ctx -Reason 'Import-Module parameter'; return }
    if ($a.Named.ContainsKey('moduleinfo') -or $a.Named.ContainsKey('assembly') -or $a.Named.ContainsKey('fullyqualifiedname')) { Add-SPLineDynamic -Ctx $Ctx -Reason 'Import-Module object'; return }
    $values = @()
    if ($a.Named.ContainsKey('name')) { $values += , $a.Named['name'] }
    if ($a.Positional.Count -gt 1 -or ($a.Positional.Count -gt 0 -and $a.Named.ContainsKey('name'))) { Add-SPLineDynamic -Ctx $Ctx -Reason 'Import-Module arguments'; return }
    if ($a.Positional.Count -gt 0) { $values += , $a.Positional[0] }
    foreach ($v in $values) {
        $list = Get-SPLineConstantList $v
        if ($null -eq $list) { Add-SPLineDynamic -Ctx $Ctx -Reason 'Import-Module name unknown'; return }
        foreach ($t in $list) { Add-SPLineModuleName -Ctx $Ctx -Text $t }
    }
}

function Add-SPLineModuleName {
    param([hashtable]$Ctx, [string]$Text)
    $ext = Get-SPLineExtension $Text
    if ($ext -in '.psm1', '.ps1') {
        $f = Resolve-SPLinePath -Text $Text -WorkingDirectory $Ctx.Wd
        if ($null -ne $f) { Add-SPLineFile -Ctx $Ctx -Path $f } else { Add-SPLineDynamic -Ctx $Ctx -Reason 'module file not found' }
        return
    }
    if ($ext -in '.psd1', '.dll', '.cdxml', '.xaml') { Add-SPLineDynamic -Ctx $Ctx -Reason 'module manifest or binary'; return }
    if (Test-SPLinePathLike $Text) {
        # A folder of that name is a module folder (its own manifest or module file loads), so it is Dynamic (R72 OS4).
        if ($null -ne (Resolve-SPLinePath -Text $Text -WorkingDirectory $Ctx.Wd -Directory)) { Add-SPLineDynamic -Ctx $Ctx -Reason 'module folder'; return }
        foreach ($e in '.psd1', '.psm1', '.dll') {
            $f = Resolve-SPLinePath -Text ($Text + $e) -WorkingDirectory $Ctx.Wd
            if ($null -eq $f) { continue }
            if ($e -eq '.psm1') { Add-SPLineFile -Ctx $Ctx -Path $f } else { Add-SPLineDynamic -Ctx $Ctx -Reason 'module manifest or binary' }
            return
        }
        Add-SPLineDynamic -Ctx $Ctx -Reason 'module path'
        return
    }
    # An installed module by name: only the modules the allowlist names.
    if (@($script:SPLineAllow.Commands.Keys | Where-Object { $_ -ieq $Text }).Count -eq 0) { Add-SPLineDynamic -Ctx $Ctx -Reason "module $Text" }
}

# Invoke-Command, Start-Job, Start-ThreadJob: -FilePath and -LiteralPath scripts are checked; a script block that is not a
# literal is Dynamic. A positional script path is checked; a positional that is not a constant is Dynamic.
function Add-SPLineJob {
    param([hashtable]$Ctx, [object[]]$Arguments)
    $a = Split-SPLineArgument -Elements $Arguments -Spec $script:SPJobParams
    foreach ($k in 'filepath', 'literalpath') { if ($a.Named.ContainsKey($k)) { Add-SPLinePathValue -Ctx $Ctx -Value $a.Named[$k] } }
    foreach ($k in 'scriptblock', 'initializationscript') {
        if ($a.Named.ContainsKey($k) -and $a.Named[$k] -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst]) { Add-SPLineDynamic -Ctx $Ctx -Reason 'script block value' }
    }
    foreach ($p in $a.Positional) {
        if ($p -is [System.Management.Automation.Language.ScriptBlockExpressionAst]) { continue }
        $list = Get-SPLineConstantList $p
        if ($null -eq $list) { Add-SPLineDynamic -Ctx $Ctx -Reason 'job argument unknown'; continue }
        foreach ($t in $list) { if ($script:SPLineScriptExt -contains (Get-SPLineExtension $t)) { Add-SPLinePathValue -Ctx $Ctx -Value $p } }
    }
}

# A -FilePath / -LiteralPath / -Path value: the script it names is checked; anything else is Dynamic.
function Add-SPLinePathValue {
    param([hashtable]$Ctx, $Value, [switch]$Wildcard)
    $list = Get-SPLineConstantList $Value
    if ($null -eq $list) { Add-SPLineDynamic -Ctx $Ctx -Reason 'path unknown'; return }
    foreach ($t in $list) {
        if ($Wildcard -and (Test-SPLineWildcard $t)) { Add-SPLineDynamic -Ctx $Ctx -Reason 'wildcard path'; continue }
        $f = Resolve-SPLinePath -Text $t -WorkingDirectory $Ctx.Wd
        if ($null -ne $f) { Add-SPLineScriptFile -Ctx $Ctx -Path $f } else { Add-SPLineDynamic -Ctx $Ctx -Reason 'path not found' }
    }
}

# Start-Process: a script is checked; a host or interpreter with a constant argument list made only of plain words is read
# as that command line (relative paths resolve against -WorkingDirectory); a listed Windows program goes through;
# anything else (cmd, a program not on the list, a document, a value that is not a constant) is Dynamic.
function Add-SPLineProcess {
    param([hashtable]$Ctx, [object[]]$Arguments, [int]$Depth)
    $a = Split-SPLineArgument -Elements $Arguments -Spec $script:SPProcessParams -Strict
    if ($null -eq $a) { Add-SPLineDynamic -Ctx $Ctx -Reason 'Start-Process parameter'; return }
    $hasFile = $a.Named.ContainsKey('filepath')
    $hasArgs = $a.Named.ContainsKey('argumentlist')
    $maxPos = 2 - [int]$hasFile - [int]$hasArgs
    if ($a.Positional.Count -gt $maxPos -or ($hasArgs -and -not $hasFile -and $a.Positional.Count -gt 1)) { Add-SPLineDynamic -Ctx $Ctx -Reason 'Start-Process arguments'; return }
    $pos = 0
    $file = if ($hasFile) { $a.Named['filepath'] } elseif ($a.Positional.Count -gt $pos) { $a.Positional[$pos++] } else { $null }
    $argList = if ($hasArgs) { $a.Named['argumentlist'] } elseif ($a.Positional.Count -gt $pos) { $a.Positional[$pos] } else { $null }
    if ($null -eq $file -or (Test-SPLineDynamicElement $file)) { Add-SPLineDynamic -Ctx $Ctx -Reason 'Start-Process file unknown'; return }
    $wd = $Ctx.Wd
    if ($a.Named.ContainsKey('workingdirectory')) {
        $w = Get-SPLineElementText $a.Named['workingdirectory']
        $wd = if ($null -ne $w) { Resolve-SPLinePath -Text $w -WorkingDirectory $Ctx.Wd -Directory } else { $null }
        if ($null -eq $wd) { Add-SPLineDynamic -Ctx $Ctx -Reason 'Start-Process working directory'; return }
    }
    $t = Get-SPLineElementText $file
    $leaf = ([regex]::Split($t, '[\\/]')[-1]).ToLowerInvariant()
    $base = if ($leaf.EndsWith('.exe')) { $leaf.Substring(0, $leaf.Length - 4) } else { $leaf }
    if ($base -in ($script:SPLinePowerShellHosts + $script:SPLineInterpreters)) {
        $parts = if ($null -eq $argList) { @() } else { Get-SPLineConstantList $argList }
        if ($null -eq $parts) { Add-SPLineDynamic -Ctx $Ctx -Reason 'Start-Process arguments unknown'; return }
        # Only plain words are re-read: quotes, separators and operators mean the program's own parsing could differ.
        foreach ($p in $parts) { if ($p -notmatch '^[\w\-.\\/:=+,~ ]*$') { Add-SPLineDynamic -Ctx $Ctx -Reason 'Start-Process argument text'; return } }
        $saved = $Ctx.Wd
        $Ctx.Wd = $wd
        try { Add-SPLineText -Ctx $Ctx -Text ("& '" + $base + "' " + ($parts -join ' ')) -Depth ($Depth + 1) }
        finally { $Ctx.Wd = $saved }
        return
    }
    if ($base -eq 'cmd') { Add-SPLineDynamic -Ctx $Ctx -Reason 'cmd'; return }
    $f = Resolve-SPLineCommandPath -Text $t -WorkingDirectory $Ctx.Wd
    if ($null -ne $f) {
        if ($script:SPLineScriptExt -contains (Get-SPLineExtension $f)) { Add-SPLineFile -Ctx $Ctx -Path $f; return }
        Add-SPLineDynamic -Ctx $Ctx -Reason 'Start-Process program'
        return
    }
    if (-not (Test-SPLinePathLike $t)) {
        $info = & $script:SPLineLookup $t
        if ($null -ne $info -and $info.CommandType -eq 'Application') {
            if ($script:SPLineScriptExt -contains (Get-SPLineExtension ([string]$info.Path))) { Add-SPLineFile -Ctx $Ctx -Path ([string]$info.Path); return }
            if ($script:SPLineNatives -contains $base) { return }
        }
    }
    Add-SPLineDynamic -Ctx $Ctx -Reason 'Start-Process target'
}

# Invoke-Item: a script path is checked (it runs through its file association); anything else (a document, a program, a
# wildcard, an unknown value) is Dynamic.
function Add-SPLineItem {
    param([hashtable]$Ctx, [object[]]$Arguments)
    $a = Split-SPLineArgument -Elements $Arguments -Spec $script:SPItemParams -Strict
    if ($null -eq $a) { Add-SPLineDynamic -Ctx $Ctx -Reason 'Invoke-Item parameter'; return }
    if ($a.Positional.Count -gt 1 -or $a.Named.ContainsKey('filter') -or $a.Named.ContainsKey('include')) { Add-SPLineDynamic -Ctx $Ctx -Reason 'Invoke-Item arguments'; return }
    if ($a.Named.ContainsKey('path')) { Add-SPLinePathValue -Ctx $Ctx -Value $a.Named['path'] -Wildcard }
    if ($a.Named.ContainsKey('literalpath')) { Add-SPLinePathValue -Ctx $Ctx -Value $a.Named['literalpath'] }
    if ($a.Positional.Count -gt 0) { Add-SPLinePathValue -Ctx $Ctx -Value $a.Positional[0] -Wildcard }
}

# Add-Type: only -AssemblyName goes through; source code, a source file or anything else is compiled or loaded (Dynamic).
function Add-SPLineAddType {
    param([hashtable]$Ctx, [object[]]$Arguments)
    $a = Split-SPLineArgument -Elements $Arguments -Spec $script:SPAddTypeParams -Strict
    if ($null -eq $a -or $a.Positional.Count -gt 0 -or @($a.Named.Keys | Where-Object { $_ -ne 'assemblyname' -and $script:SPCommonParams.Value -notcontains $_ }).Count -gt 0) {
        Add-SPLineDynamic -Ctx $Ctx -Reason 'Add-Type'
    }
}

# The arguments of an allowlisted command, bound by the command's own static parameter metadata (from the lookup: the
# cmdlet type or the function's param block, never dynamic parameters; the common parameters when there is none): each
# entry is a named value or a positional. A switch never takes the next element. An unknown or ambiguous parameter, or a
# splat, returns $null (the caller sets Dynamic).
function Split-SPLineBoundArgument {
    param([object[]]$Elements, $Parameters)
    $table = @{}
    foreach ($k in $script:SPCommonParams.Value) { $table[$k] = @{ Canon = $k; Switch = $false } }
    foreach ($k in $script:SPCommonParams.Switch) { $table[$k] = @{ Canon = $k; Switch = $true } }
    foreach ($k in $script:SPCommonParams.Alias.Keys) { $table[$k] = $table[$script:SPCommonParams.Alias[$k]] }
    if ($Parameters -is [hashtable]) { foreach ($k in $Parameters.Keys) { $table[$k] = $Parameters[$k] } }
    $out = [System.Collections.Generic.List[hashtable]]::new()
    $position = 0
    for ($i = 0; $i -lt $Elements.Count; $i++) {
        $el = $Elements[$i]
        if ($el -is [System.Management.Automation.Language.VariableExpressionAst] -and $el.Splatted) { return $null }
        if ($el -isnot [System.Management.Automation.Language.CommandParameterAst]) {
            $out.Add(@{ Param = $null; Position = $position; Value = $el })
            $position++
            continue
        }
        $n = $el.ParameterName.ToLowerInvariant()
        $entry = $table[$n]
        if ($null -eq $entry) {
            $canons = @($table.Keys | Where-Object { $_.StartsWith($n) } | ForEach-Object { $table[$_].Canon } | Sort-Object -Unique)
            if ($canons.Count -ne 1) { return $null }
            $entry = @($table.Values | Where-Object { $_.Canon -eq $canons[0] })[0]
        }
        if ($null -ne $el.Argument) { $out.Add(@{ Param = $entry.Canon; Position = -1; Value = $el.Argument }); continue }
        if ($entry.Switch) { $out.Add(@{ Param = $entry.Canon; Position = -1; Value = $null }); continue }
        $v = if ($i + 1 -lt $Elements.Count) { $Elements[++$i] } else { $null }
        $out.Add(@{ Param = $entry.Canon; Position = -1; Value = $v })
    }
    , $out
}

# A command on the allowlist: its arguments are checked for code (script blocks or calculated properties that are not
# literals), for command drives (function: and alias:), and item writers for paths the line does not fix. Arguments are
# bound with the command's parameter metadata, so a switch such as -Force or -Verbose never takes the next value (R72 NB1).
function Test-SPLineAllowedUse {
    param([hashtable]$Ctx, [string]$Name, [object[]]$Arguments, $Info, [bool]$Piped)
    $n = $Name.ToLowerInvariant()
    $isCode = $n -in $script:SPLineCodeArgs
    $isWriter = $n -in $script:SPLineItemWriters
    $isLocation = $n -in $script:SPLineLocationCmds
    if (-not ($isCode -or $isWriter -or $isLocation)) { return }
    # An item writer that receives pipeline input can bind its path from the objects piped in, which the line does not
    # show (R73 NBb).
    if ($isWriter -and $Piped) { Add-SPLineDynamic -Ctx $Ctx -Reason "$Name with pipeline input"; return }
    $parameters = if ($null -ne $Info -and $Info.PSObject.Properties['Parameters']) { $Info.Parameters } else { $null }
    $bound = Split-SPLineBoundArgument -Elements $Arguments -Parameters $parameters
    if ($null -eq $bound) { Add-SPLineDynamic -Ctx $Ctx -Reason "$Name parameter"; return }
    if ($isLocation) { $Ctx.LocationChange = $true }
    foreach ($b in $bound) {
        $v = $b.Value
        if ($null -eq $v) { continue }
        if ($isCode) {
            if ($b.Param -eq 'inputobject') { continue }
            if ($n -eq 'foreach-object') {
                if ($b.Param -eq 'membername' -or ($null -eq $b.Param -and $v -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst])) {
                    Add-SPLineDynamic -Ctx $Ctx -Reason 'ForEach-Object member'; return
                }
            }
            # Where-Object compares its -Value (the second positional); it never runs it.
            if ($n -eq 'where-object' -and ($b.Param -eq 'value' -or ($null -eq $b.Param -and $b.Position -ge 1))) { continue }
            if (-not (Test-SPLineInertArgument $v)) { Add-SPLineDynamic -Ctx $Ctx -Reason "$Name argument"; return }
            continue
        }
        $list = Get-SPLineConstantList $v
        if ($null -eq $list) {
            # An item writer's path (named or positional) must be a constant string: a script block (bound late, at run
            # time), a variable or an expression is Dynamic (R73 NBb).
            $isPath = $null -eq $b.Param -or $b.Param -in 'path', 'literalpath', 'destination', 'name', 'newname', 'target', 'stackname'
            if ($isWriter -and $isPath) { Add-SPLineDynamic -Ctx $Ctx -Reason "$Name path unknown"; return }
            continue
        }
        foreach ($t in $list) { if (Test-SPLineCommandDrive $t) { Add-SPLineDynamic -Ctx $Ctx -Reason 'command drive'; return } }
    }
    if ($isWriter) { $Ctx.ItemWriter = $true }
}
# The default bodies of cd.., cd\, cd~ and the drive functions (C:) call Set-Location by name. They are exempt only while
# that name resolves to the Microsoft.PowerShell.Management cmdlet (or is not found, when autoloading would load it); a
# function or alias that shadows it is Dynamic (R74 fold-in).
function Test-SPLineSetLocationCmdlet {
    $sl = & $script:SPLineLookup 'Set-Location'
    if ($null -eq $sl) { return $true }
    [string]$sl.CommandType -eq 'Cmdlet' -and [string]$sl.ModuleName -eq 'Microsoft.PowerShell.Management'
}

# One command: resolved through Get-Command metadata (alias, function, cmdlet, script, program) and classified.
function Add-SPLineCommand {
    param([hashtable]$Ctx, [string]$Name, [object[]]$Arguments, [int]$Depth, [bool]$Piped)
    if ($Depth -gt $script:SPLineMaxDepth) { Add-SPLineDynamic -Ctx $Ctx -Reason 'too deep'; return }
    $leaf = ([regex]::Split($Name, '[\\/]')[-1]).ToLowerInvariant()
    $base = if ($leaf.EndsWith('.exe')) { $leaf.Substring(0, $leaf.Length - 4) } else { $leaf }
    $qualified = $Name -match '^[A-Za-z][\w.]*\\[\w-]+$' -and $null -eq (Resolve-SPLineCommandPath -Text $Name -WorkingDirectory $Ctx.Wd)

    # A drive letter (C:) is a function PowerShell defines to change drive: a change of location (R72 OS2), while its
    # definition is still the default one; redefined, it is Dynamic (R73).
    if ($Name -match '^[A-Za-z]:$') {
        $drv = & $script:SPLineLookup $Name
        if ($null -ne $drv -and -not ([string]$drv.CommandType -in 'Function', 'Filter' -and -not $drv.ModuleName -and (Test-SPLineDefaultFunction -Name $Name -Info $drv))) {
            Add-SPLineDynamic -Ctx $Ctx -Reason "redefined built-in function $Name"
            return
        }
        if (-not (Test-SPLineSetLocationCmdlet)) { Add-SPLineDynamic -Ctx $Ctx -Reason "Set-Location shadowed ($Name)"; return }
        $Ctx.LocationChange = $true
        return
    }
    if ((Test-SPLinePathLike $Name) -and -not $qualified) {
        if (Test-SPLineWildcard $Name) { Add-SPLineDynamic -Ctx $Ctx -Reason 'wildcard command'; return }
        $f = Resolve-SPLineCommandPath -Text $Name -WorkingDirectory $Ctx.Wd
        if ($null -ne $f -and $script:SPLineScriptExt -contains (Get-SPLineExtension $f)) { Add-SPLineFile -Ctx $Ctx -Path $f; return }
        # A full path to a host or interpreter is read like the bare name.
        if ($base -in $script:SPLinePowerShellHosts) { Add-SPLineHost -Ctx $Ctx -Arguments $Arguments -Piped $Piped -Base $base; return }
        if ($base -in $script:SPLineInterpreters) { Add-SPLineInterpreter -Ctx $Ctx -Base $base -Arguments $Arguments -Piped $Piped; return }
        Add-SPLineDynamic -Ctx $Ctx -Reason 'path is not a script'
        return
    }
    $info = & $script:SPLineLookup $Name
    if ($null -eq $info -and (Test-SPLineWildcard $Name)) { Add-SPLineDynamic -Ctx $Ctx -Reason 'wildcard command'; return }
    $canon = $null
    $module = ''
    if ($null -ne $info) {
        $type = [string]$info.CommandType
        if ($type -eq 'Alias') {
            if ([string]::IsNullOrEmpty($info.Definition)) { Add-SPLineDynamic -Ctx $Ctx -Reason 'alias'; return }
            Add-SPLineCommand -Ctx $Ctx -Name ([string]$info.Definition) -Arguments $Arguments -Depth ($Depth + 1) -Piped $Piped
            return
        }
        if ($type -in 'Function', 'Filter' -and -not $info.ModuleName) {
            $sb = $info.ScriptBlock
            # A function PowerShell itself defines is exempt only while its definition text is the default one (compared as
            # text, nothing runs); a redefined built-in name (from a profile or typed earlier) is Dynamic (R73).
            if ($script:SPLineBuiltinFunctions -contains $Name) {
                if (-not (Test-SPLineDefaultFunction -Name $Name -Info $info)) { Add-SPLineDynamic -Ctx $Ctx -Reason "redefined built-in function $Name"; return }
                if ($Name -in 'cd..', 'cd\', 'cd~') {
                    # Their default body calls Set-Location by name (R74 fold-in).
                    if (-not (Test-SPLineSetLocationCmdlet)) { Add-SPLineDynamic -Ctx $Ctx -Reason "Set-Location shadowed ($Name)"; return }
                    $Ctx.LocationChange = $true
                }
                return
            }
            if ($null -eq $sb -or $Ctx.Stack.Contains($Name)) { Add-SPLineDynamic -Ctx $Ctx -Reason 'recursive function'; return }
            # A function defined outside a module (profile or session): its body is read with the same rules.
            $body = $sb.Ast
            if ($body -is [System.Management.Automation.Language.FunctionDefinitionAst]) { $body = $body.Body }
            [void]$Ctx.Stack.Add($Name)
            try { Add-SPLineAst -Ctx $Ctx -Ast $body -Depth ($Depth + 1) }
            finally { [void]$Ctx.Stack.Remove($Name) }
            return
        }
        if ($type -eq 'ExternalScript') { Add-SPLineFile -Ctx $Ctx -Path ([string]$info.Path); return }
        if ($type -eq 'Application') {
            $p = [string]$info.Path
            if ($script:SPLineScriptExt -contains (Get-SPLineExtension $p)) { Add-SPLineFile -Ctx $Ctx -Path $p; return }
            if ($base -in $script:SPLinePowerShellHosts) { Add-SPLineHost -Ctx $Ctx -Arguments $Arguments -Piped $Piped -Base $base; return }
            if ($base -in $script:SPLineInterpreters) { Add-SPLineInterpreter -Ctx $Ctx -Base $base -Arguments $Arguments -Piped $Piped; return }
            if ($base -eq 'cmd') { Add-SPLineDynamic -Ctx $Ctx -Reason 'cmd'; return }
            if ($script:SPLineNatives -contains $base) { return }
            Add-SPLineDynamic -Ctx $Ctx -Reason "program $base"
            return
        }
        # A cmdlet, or a function from a module (treated as a cmdlet; its code is not read).
        $canon = if ($info.Name) { [string]$info.Name } else { ([regex]::Split($Name, '\\')[-1]) }
        $module = [string]$info.ModuleName
    }
    else {
        # Not found with autoloading off: a host, interpreter or cmd not on PATH runs nothing; a name that only autoloading
        # would find is matched by name.
        if ($base -in $script:SPLinePowerShellHosts) { Add-SPLineHost -Ctx $Ctx -Arguments $Arguments -Piped $Piped -Base $base; return }
        if ($base -in $script:SPLineInterpreters) { Add-SPLineInterpreter -Ctx $Ctx -Base $base -Arguments $Arguments -Piped $Piped; return }
        if ($base -eq 'cmd') { Add-SPLineDynamic -Ctx $Ctx -Reason 'cmd'; return }
        $canon = [regex]::Split($Name, '\\')[-1]
        if ($qualified) { $module = [regex]::Split($Name, '\\')[0] }
    }

    $lc = $canon.ToLowerInvariant()
    $isHandlerModule = ($module -eq '') -or ($script:SPLineHandlerModules -contains $module)
    if ($isHandlerModule) {
        switch ($lc) {
            { $_ -in 'invoke-expression', 'iex' } { Add-SPLineDynamic -Ctx $Ctx -Reason 'Invoke-Expression'; return }
            { $_ -in 'invoke-command', 'icm', 'start-job', 'sajb', 'start-threadjob' } { Add-SPLineJob -Ctx $Ctx -Arguments $Arguments; return }
            { $_ -in 'start-process', 'saps', 'start' } { Add-SPLineProcess -Ctx $Ctx -Arguments $Arguments -Depth $Depth; return }
            { $_ -in 'invoke-item', 'ii' } { Add-SPLineItem -Ctx $Ctx -Arguments $Arguments; return }
            { $_ -in 'import-module', 'ipmo' } { Add-SPLineImport -Ctx $Ctx -Arguments $Arguments; return }
            'add-type' { Add-SPLineAddType -Ctx $Ctx -Arguments $Arguments; return }
        }
    }
    $allowModule = $script:SPLineAllowByName[$lc]
    if ($null -ne $allowModule -and ($module -eq '' -or $module -ieq $allowModule)) {
        Test-SPLineAllowedUse -Ctx $Ctx -Name $canon -Arguments $Arguments -Info $info -Piped $Piped
        return
    }
    Add-SPLineDynamic -Ctx $Ctx -Reason "not on the allowlist: $canon"
}

# Every node of a syntax tree: commands are classified one by one; definitions, method calls and the other forms R70
# lists are Dynamic.
function Add-SPLineAst {
    param([hashtable]$Ctx, [System.Management.Automation.Language.Ast]$Ast, [int]$Depth)
    if ($Depth -gt $script:SPLineMaxDepth) { Add-SPLineDynamic -Ctx $Ctx -Reason 'too deep'; return }
    foreach ($node in $Ast.FindAll({ $true }, $true)) {
        $kind = $node.GetType().Name
        if ($node -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) {
            $member = $node.Member
            if ($node.Static) { Add-SPLineDynamic -Ctx $Ctx -Reason 'static method call'; continue }
            if ($member -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) { Add-SPLineDynamic -Ctx $Ctx -Reason 'method name unknown'; continue }
            if ($script:SPLinePureMethods -notcontains [string]$member.Value) { Add-SPLineDynamic -Ctx $Ctx -Reason "method $($member.Value)" }
            continue
        }
        if ($node -is [System.Management.Automation.Language.MemberExpressionAst]) {
            if ($node.Member -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) { Add-SPLineDynamic -Ctx $Ctx -Reason 'member name unknown' }
            elseif ($node.Static -and [string]$node.Member.Value -eq 'CurrentDirectory') { $Ctx.LocationChange = $true }
            continue
        }
        if ($kind -in 'FunctionDefinitionAst', 'TypeDefinitionAst', 'UsingStatementAst', 'DynamicKeywordStatementAst', 'ConfigurationDefinitionAst') {
            Add-SPLineDynamic -Ctx $Ctx -Reason "definition on the line ($kind)"
            continue
        }
        if ($node -is [System.Management.Automation.Language.VariableExpressionAst]) {
            if ($node.VariablePath.DriveName -in 'function', 'alias') { Add-SPLineDynamic -Ctx $Ctx -Reason 'command drive variable' }
            continue
        }
        if ($node -is [System.Management.Automation.Language.FileRedirectionAst]) {
            $to = Get-SPLineElementText $node.Location
            if ($null -ne $to -and ($to.Contains('::') -or $to -match '^[A-Za-z][A-Za-z0-9_]+:')) { Add-SPLineDynamic -Ctx $Ctx -Reason 'redirection to a drive' }
            continue
        }
        if ($node -isnot [System.Management.Automation.Language.CommandAst]) { continue }
        $elements = @($node.CommandElements)
        if ($elements.Count -eq 0) { continue }
        foreach ($e in $elements) { if ($e.Extent.Text -eq '--%') { Add-SPLineDynamic -Ctx $Ctx -Reason 'stop-parsing token' } }
        $first = $elements[0]
        if (Test-SPLineDynamicElement $first) {
            # & $x, . $x, & (...), & "$a\b.ps1": what runs is only known when it runs. A literal block is read with the line.
            if ($first -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst]) { Add-SPLineDynamic -Ctx $Ctx -Reason 'call through a value' }
            continue
        }
        $name = Get-SPLineElementText $first
        if ([string]::IsNullOrEmpty($name)) { Add-SPLineDynamic -Ctx $Ctx -Reason 'empty command'; continue }
        $rest = if ($elements.Count -gt 1) { $elements[1..($elements.Count - 1)] } else { @() }
        $piped = $node.Parent -is [System.Management.Automation.Language.PipelineAst] -and [array]::IndexOf(@($node.Parent.PipelineElements), $node) -gt 0
        Add-SPLineCommand -Ctx $Ctx -Name $name -Arguments $rest -Depth $Depth -Piped $piped
    }
}

# A constant command line built from the line (for example Start-Process pwsh '-File a.ps1'), read the same way.
function Add-SPLineText {
    param([hashtable]$Ctx, [string]$Text, [int]$Depth)
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$tokens, [ref]$errors)
    if (@($errors).Count -gt 0) { Add-SPLineDynamic -Ctx $Ctx -Reason 'rebuilt line does not parse'; return }
    Add-SPLineAst -Ctx $Ctx -Ast $ast -Depth $Depth
}

function Get-SPLineTargets {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Name fixed by the task interface.')]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Line,
        [Parameter(Mandatory)][string]$WorkingDirectory,
        [ValidateRange(1, 5000)][int]$InlineThreshold = 300
    )
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($Line, [ref]$tokens, [ref]$errors)
    $errorList = @($errors)
    $script:SPLineRelativeFiles = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $script:SPLineUnqualified = $false
    $ctx = @{
        Files          = [System.Collections.Generic.List[string]]::new()
        Seen           = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        Stack          = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        Reasons        = [System.Collections.Generic.List[string]]::new()
        Dynamic        = $false
        ItemWriter     = $false
        LocationChange = $false
        Wd             = $WorkingDirectory
    }
    Add-SPLineAst -Ctx $ctx -Ast $ast -Depth 0
    if ($null -ne $ast.ScriptRequirements -and (@($ast.ScriptRequirements.RequiredModules).Count -gt 0 -or @($ast.ScriptRequirements.RequiredAssemblies).Count -gt 0)) {
        Add-SPLineDynamic -Ctx $ctx -Reason '#requires'
    }
    # A relative item path after a change of location could land on the function or alias drive.
    if ($ctx.ItemWriter -and $ctx.LocationChange) { Add-SPLineDynamic -Ctx $ctx -Reason 'location change with item writer' }
    # A relative script path resolves elsewhere once the line changes location; an absolute path is still checked (R72 OS2).
    if ($ctx.LocationChange -and @($ctx.Files | Where-Object { $script:SPLineRelativeFiles.Contains($_) }).Count -gt 0) {
        Add-SPLineDynamic -Ctx $ctx -Reason 'location change with a relative script path'
    }
    # A drive-relative (C:a.ps1), root-relative (\a.ps1) or provider-relative (FileSystem::.\a.ps1) target resolves against a
    # location the guardrail cannot fix, with or without a change of location on the line (R73 OS2, R74 NBc).
    if ($script:SPLineUnqualified) { Add-SPLineDynamic -Ctx $ctx -Reason 'drive-relative, root-relative or provider-relative path' }
    $script:SPLineRelativeFiles = $null
    $script:SPLineUnqualified = $null

    if ($ctx.Files.Count -gt $script:SPLineMaxFiles) { Add-SPLineDynamic -Ctx $ctx -Reason 'more than 10 files' }
    $incomplete = ($errorList.Count -gt 0 -and @($errorList | Where-Object { -not $_.IncompleteInput }).Count -eq 0)
    @{
        Files       = [string[]]$ctx.Files.ToArray()
        Dynamic     = [bool]$ctx.Dynamic
        Reasons     = [string[]]$ctx.Reasons.ToArray()
        Inline      = [bool]($Line.Contains("`n") -or $Line.Contains("`r") -or $Line.Length -ge $InlineThreshold)
        ParseErrors = [int]$errorList.Count
        Incomplete  = [bool]$incomplete
    }
}
