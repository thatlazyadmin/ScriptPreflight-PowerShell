# PSReadLine sign-off guardrail

This is a guardrail, not a boundary: it is a guardrail on typed lines, not a security boundary (the JEA endpoint is the boundary). It checks only command lines typed or pasted at a PSReadLine prompt where it is on and sent with Enter, and there are plain ways around it: starting PowerShell with -NoProfile (or without the line that turns it on), Remove-PSReadLineKeyHandler or another Set-PSReadLineKeyHandler on Enter, another host or shell (cmd, bash, the ISE, a remote session), scheduled tasks and services, pasting into a different shell, and an editor's run button. It cannot see code built at run time or downloaded content (Invoke-Expression, -Command strings, ScriptBlock::Create; these are held and asked about, not checked), code inside modules, scripts started by a checked script, child processes, profile code, or non-interactive sessions, and a file can change between the check and the moment PowerShell reads it (Invoke-WithPreflight runs a checked private copy for that reason).

The editor and shell checks are guardrails that help people follow your policy. Enforcement needs code signing with WDAC or AppLocker, or the JEA endpoint, which your team configures. ScriptPreflight's servers read scripts as text and never run them; it produces change evidence for your process.

## Turning it on

```powershell
Import-Module ScriptPreflight.ChangeControl
Connect-ScriptPreflight
Set-PreflightSession -Production
Enable-PreflightReadLine
```

- `Set-PreflightSession -Production` marks the current session only. Nothing is written to disk and the prompt is not changed. `Set-PreflightSession -Off` clears the mark and turns the guardrail off.
- `Enable-PreflightReadLine` is refused outside a production session (`not_production`) and without PSReadLine 2.0 or later (`psreadline_missing`). It keeps the earlier Enter binding; `Disable-PreflightReadLine` restores it. A custom Enter handler cannot be rebuilt, so Enter then goes back to `AcceptLine` with a warning.

## What happens when you press Enter

The line is parsed with the PowerShell parser and never run by the guardrail. Every command in it is classified default-deny (ruling R70): the line goes through without a question only when every command is one of these two kinds.

1. **On the allowlist.** `src/ScriptPreflight.ChangeControl/Data/ReadLineAllowlist.psd1` lists:
   - built-in Microsoft commands that do not take code, a script path or a file to run (for example `Get-ChildItem`, `Get-Content`, `Select-Object`, `Where-Object`, `Format-Table`, `Copy-Item`, `Get-Process`, `Test-NetConnection`);
   - a few Windows programs that do not run scripts (`ipconfig`, `whoami`, `ping`, `nslookup` and similar);
   - pure methods such as `.ToUpper()`.

   A command is matched by module and name through `Get-Command` (module autoloading off), so a function or alias of the same name from elsewhere is not on the list. Parameter names come from static sources only: a cmdlet's compiled parameter attributes and a function's `param` block, read as a syntax tree. The guardrail never reads a command's full parameter list, because that would run a function's `dynamicparam` block or a provider's dynamic parameters; nothing runs. A dynamic parameter is therefore unknown, and an allowlisted command that uses one on the line is asked about. A function PowerShell itself defines (`mkdir`, `prompt`, `Clear-Host`, `cd..`, the drive functions such as `D:`, and the others) goes through only while its definition is the default one; once redefined, from a profile or earlier at the prompt, it is asked about. `cd..`, `cd\`, `cd~` and the drive functions also call `Set-Location` by name, so they are asked about while a function or alias shadows `Set-Location`. Some listed commands have extra conditions:
   - `ForEach-Object`, `Where-Object`, `Select-Object`, `Sort-Object`, `Format-Table` and the others that evaluate script blocks or calculated properties accept only literal script blocks and hashtables, not a variable that might hold one. `ForEach-Object` with a member name (`% Delete`) calls a method, so it is asked about.
   - `New-Item`, `Set-Item`, `Copy-Item`, `Set-Content` and the other item writers need constant string paths (a script block, variable or expression as a path is asked about) that are not on the `function:` or `alias:` drive, on a line that does not also change location. An item writer that receives pipeline input (`gci | Copy-Item ...`) is asked about, because the objects piped in can supply its path.
2. **A script path whose file is found and checked:**
   - a path to a script file (`.ps1`, `.psm1`, `.sh`, `.py`, `.bat`, `.cmd`, `.vbs`, `.js`, `.wsf` and similar), with or without its extension. `.\deploy` is checked as `deploy.ps1`, then with the PATHEXT extensions, as PowerShell resolves it;
   - the `&` and `.` operators with a path, a script found on PATH, an alias (followed to its target), or a function defined outside a module (its body is read with the same rules);
   - `pwsh` or `powershell` with `-File <path>` after other known switches (`-ExecutionPolicy Bypass`, `-WindowStyle Hidden`, `-NoProfile` and so on), or a `.ps1` as the first value (for Windows PowerShell, `powershell`, only when it is a plain path and the last argument, because Windows PowerShell reads a first value as `-Command` and joins the rest into code);
   - `bash`, `sh`, `python`, `python3`, `py` or `node` with a script (known option values such as `python -W ignore` are skipped);
   - `Import-Module` with a `.psm1` or `.ps1` path, or a path without an extension that resolves to a `.psm1` (PowerShell tries `.psd1`, `.psm1`, `.dll` in that order);
   - `Start-Job`, `Start-ThreadJob` and `Invoke-Command` with `-FilePath`, or with a literal script block (read with the line);
   - `Start-Process` and `Invoke-Item` on a script;
   - `Start-Process` of a host or interpreter whose argument list is plain words (relative paths resolve against `-WorkingDirectory`).

Common parameters (`-ErrorAction`/`-ea`, `-OutVariable`/`-ov` and the rest) are read with their values, so they never change which value is taken as the script. An unknown or ambiguous parameter for `Start-Process`, `Invoke-Item` or `Import-Module` is asked about.

Everything else is held and asked about (see the table), including:

- a command or program that is not on the allowlist, or a name that `Get-Command` cannot find (with autoloading off) and that the allowlist does not name. An allowlisted name whose module is not imported yet goes through by name, and PowerShell then loads it by autoloading: if another module on PSModulePath exports the same name, that module could load instead (part of the "code inside modules" limit). A command from a module that is not on the allowlist is asked about;
- `cmd` in any form (no attempt is made to read cmd syntax);
- `Invoke-Expression` (`iex`) anywhere in the line, `-Command`, `-c`, `-EncodedCommand`, `bash -c` and `-s`, `python -c` and `-m`, `node -e`, and options that load another file first (`node -r`, `--require`, `--import`, `--loader`, `--env-file`, `bash --rcfile`);
- script text piped into a host or interpreter (`gc a.sh | bash`), `-` as the script, and a host or interpreter with no script (a new shell);
- the stop-parsing token `--%`;
- a relative script path on a line that also changes location (`Set-Location`, `cd`, `Push-Location`, `Pop-Location`, a drive switch such as `D:`, or `[Environment]::CurrentDirectory`), because the path would resolve somewhere else. A fully qualified path (`C:\scripts\a.ps1`, `\\server\share\a.ps1`, `FileSystem::C:\scripts\a.ps1`) is still checked;
- a drive-relative path (`C:a.ps1`), a root-relative path (`\scripts\a.ps1`) or a provider-qualified path whose remainder is not fully qualified (`FileSystem::.\a.ps1`) as a script, module or host target, on any line, because PowerShell resolves it against that drive's current location, the current drive or the process folder, which can differ from the prompt's location;
- a parameter of an allowlisted command that its metadata does not know, or a splat (`@h`) on an item writer or a command that evaluates code. Switches such as `-Force` never take the next value;
- any static method call (`[Type]::Method()`), an instance method that is not on the pure-method list (`.Invoke()`, `.AddCommand()`, `.CreatePipeline()`), and a member name that is not a constant;
- an alias, function, filter, class or module `using` statement defined on the line, and the `function:` and `alias:` drives;
- `Import-Module` of a manifest, a binary module, a folder (also when a folder of that name exists next to a module file) or a module name the allowlist does not name;
- `Add-Type` with anything but `-AssemblyName`;
- a wildcard path, or a script file that is not found;
- a program or document opened with `Start-Process` or `Invoke-Item`;
- a function whose body runs a variable or calls itself;
- a variable or expression as the target.

Asking more often is the accepted cost of default-deny, because the guardrail works on typed lines and is not a boundary. Functions from installed modules are treated as commands and their code is not read (see "code inside modules" above). They are asked about unless the allowlist names them. A script block held in a variable from an earlier line and passed to a parameter that takes pipeline input is not seen (it was read when that earlier line was checked).

Paths resolve against the current folder on the FileSystem provider. Each file is hashed on this machine and only its content hash and text hash are sent to `https://api.scriptpreflight.com` for a sign-off check. The check is free (it never uses a preflight) and waits 2 seconds at most per file, so a line with 10 files can wait up to 20 seconds when the service is slow.

| What the check finds | What Enter does |
|---|---|
| Only allowlisted commands, no script file, and not an inline command (or inline checks off) | Goes through, with no call |
| Every file signed off for this exact content, or an open emergency | Goes through |
| The check could not be made (timeout, network, 429) and a valid offline sign-off receipt for this content and your workspace is stored | Goes through |
| Any file not signed off (warn or block mode) | Held with "Not signed off", the `Register-PreflightEmergency -Path '<file>'` and `Request-PreflightSignOff` commands. In warn mode the text says the policy allows a recorded emergency run. Pressing Enter again checks again. |
| The check could not be completed, a command the guardrail cannot classify (as listed above), more than 10 files, parse errors, or an error in the guardrail, in audit mode (the default) | Held with "Press Enter again within 30 seconds to run it without a check". A second Enter on the identical line within 30 seconds goes through after the gap is recorded on this machine (see "Check gaps" below). If the entry cannot be written, the line is not run. No emergency can be recorded while scriptpreflight.com cannot be reached. |
| The same, in block mode (`Enable-PreflightReadLine -Mode Block`) | Held, with no continue. Pressing Enter again checks again; the line goes through only once the check can be completed and finds it signed off. |

Unfinished input (an open brace or quote) goes to PSReadLine as usual, which adds a continuation line and runs nothing; the whole command is checked when it is complete.

## Check gaps (audit and block mode)

The guardrail follows the same rule as the ScriptPreflight agent hooks and gateway: when the check cannot be completed, the mode decides what happens. Without `-Mode`, `Enable-PreflightReadLine` keeps the current mode (audit the first time), so turning it on again never switches block mode back to audit.

- **Audit (the default).** You can continue with a second Enter within 30 seconds. Before the line goes through, one entry is written on this machine. On Windows it goes to the Application log, source `ScriptPreflight`, event 41252 (Warning). When the event log cannot be written (for example the `ScriptPreflight` event source is not registered and you are not an administrator) and on macOS and Linux, it goes to `check-gaps.log` in your private ScriptPreflight folder (`%LOCALAPPDATA%\ScriptPreflight\ChangeControl` on Windows, `~/.local/share/ScriptPreflight/ChangeControl` elsewhere). At 1 MB the file is moved to `check-gaps.1.log`. If neither can be written, the line is not run.
- **Block** (`Enable-PreflightReadLine -Mode Block`). There is no continue. The line is held until the check can be completed.

The entry has these fields and nothing else: `Event=check_gap_continued`, `Reason` (one of `check_unavailable`, `dynamic`, `parse_error`, `inline_unavailable`, `guardrail_error`), `LineSha256` (the SHA-256 of the line's UTF-8 text), `ContentSha256` (only when the line names script files: the SHA-256 content hash of each, comma-separated, in line order) and `Time` (UTC). It never holds the line, a path, a file name, output or a key, and nothing about the gap is sent to scriptpreflight.com. A short line can be guessed from its hash, so treat the log like other local logs.

To register the event source once, as an administrator: `New-EventLog -LogName Application -Source ScriptPreflight` (Windows PowerShell) or `[System.Diagnostics.EventLog]::CreateEventSource('ScriptPreflight', 'Application')`.

## Inline checks

`Enable-PreflightReadLine -InlineChecks` is off by default. With it on, a multi-line command or one of at least `-InlineThreshold` characters (default 300, 1 to 5000) is an inline command: its text is checked for sign-off first (free), and if it is not signed off it is uploaded to scriptpreflight.com for a preflight as `inline.ps1` with origin unknown. Each checked inline command uses one preflight; the same text is checked once per session, and the request key covers the full body so a retry or a second prompt does not use another preflight. Critical or High findings hold the line with `Request-PreflightSignOff -ScanId <id>`. You are asked to confirm when you turn inline checks on (`-Force` skips the question).

## What it never does

- Never runs, imports or dot-sources the script files it finds. It hands Enter back to PSReadLine (`AcceptLine`) only after the check, and only for your own command line, under your identity (CLAUDE.md E-125).
- Never uploads a script file. Only hashes are sent, except the opt-in inline checks above.
- Never collects output or results, and connects to nothing but scriptpreflight.com.
