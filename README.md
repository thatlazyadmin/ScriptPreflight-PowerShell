# ScriptPreflight Change Control for PowerShell

Check whether a script's exact content hash is signed off before a local run.

The editor and shell checks are guardrails that help people follow your policy. Enforcement needs code signing with WDAC or AppLocker, or the JEA endpoint, which your team configures. ScriptPreflight's servers read scripts as text and never run them; it produces change evidence for your process.

ScriptPreflight's servers read scripts as text and never run them.

Limits of the guardrail:

- Test-Preflighted answers one question: is this exact content signed off? It does not stop anyone from running a script some other way. Use code signing or the JEA endpoint for enforcement.
- When scriptpreflight.com cannot be reached, Test-Preflighted says so (exit code 2). A valid offline sign-off receipt for this exact content and your workspace counts as signed off until it ends; without one, treat exit code 2 as "could not check", not as a pass.
- `Invoke-WithPreflight` runs a script in your own PowerShell session only after a sign-off check of its exact content, and records the run first. It is a guardrail for people who choose to use it: it does not stop a script being run directly.
- The PSReadLine guardrail (`Enable-PreflightReadLine`) is a guardrail, not a boundary. It checks only lines sent with Enter at a PSReadLine prompt where it is on. It is not a security boundary (the JEA endpoint is). It does not see `-NoProfile` sessions, `Remove-PSReadLineKeyHandler`, another host or shell, scheduled tasks, pasting into a different shell or an editor's run button, and it cannot see code built at run time or downloaded content (`Invoke-Expression`, `-Command` strings; these lines are held and asked about), code inside modules, scripts or child processes started by a checked script, profile code or non-interactive sessions. See [docs/PSReadLine.md](docs/PSReadLine.md).

## Notice: this release is not code-signed

Version 0.1.1 is not code-signed. The module files have no Authenticode signature. A signed release will follow.

- If your machines use the AllSigned execution policy, the module will not load. Wait for the signed release.
- If you plan to use the JEA endpoint, wait for the signed release.
- Each release publishes a SHA256 checksum of its package (`ScriptPreflight.ChangeControl.<version>.nupkg.sha256`). Check it before you install: `Save-PSResource -Name ScriptPreflight.ChangeControl -Version 0.1.1 -AsNupkg -Path .`, then compare `(Get-FileHash -Algorithm SHA256 .\ScriptPreflight.ChangeControl.0.1.1.nupkg).Hash` with the published value. Do not install a package whose checksum differs.
- A copy downloaded from GitHub as a zip file is marked as coming from the internet. Under the RemoteSigned policy it loads only after you check it and run `Unblock-File` on its files.

## What this version does

- `Get-PreflightHash` hashes a file on your machine. Nothing is sent. For an unsigned file the content hash equals `Get-FileHash -Algorithm SHA256`.
- `Test-Preflighted` hashes the file and asks `https://api.scriptpreflight.com` whether that exact content hash is signed off. Only the content hash and the text hash are sent, never a path, a name or any text. `exit (Test-Preflighted -Path .\deploy.ps1 -Quiet)` gives 0 signed off, 1 not signed off, 2 could not check.
- `Invoke-Preflight` is Run Preflight, the primary action. It uploads the file you name to scriptpreflight.com for one preflight and returns the findings. It is the command that uploads a script for a preflight, and only when you run it; `Request-PreflightSignOff -Path` sends the file again only when you pass `-Path`. Use `-WhatIf` to see what would be uploaded without sending anything, or `-Confirm` to be asked first. The same file with the same options reuses one request key, so a retry does not use a second preflight.
- `Request-PreflightSignOff` asks for a sign-off of a completed preflight. `Complete-PreflightRun` records how a run went.
- `Connect-ScriptPreflight` signs in with your browser at `https://scriptpreflight.com/app/connect-editor`: you choose a workspace, copy the one-time code the page shows and paste it at the prompt. On Windows the sign-in is kept for your user account only (DPAPI); elsewhere it lasts for the session. `-CheckKey` uses a check key for this session only and never writes it to disk. `-Entra` (browser, with a loopback redirect on this machine) and `-DeviceCode` sign in with Microsoft (app "ScriptPreflight for PowerShell", authority `https://login.microsoftonline.com/organizations`); the client ID, authority and scopes are in the manifest under `PrivateData.ChangeControl` and an empty client ID switches them off (`entra_not_configured`).
- `Disconnect-ScriptPreflight` revokes this machine's sign-in and deletes it.
- `Invoke-WithPreflight` (Run after sign-off check, `.ps1` only) copies the file to a private folder for your user (keeping the Mark of the Web on Windows), hashes the copy, asks scriptpreflight.com whether that exact hash is signed off, asks you to type where it runs (never read from the machine), records the run (`POST /runs`, or `POST /emergencies` for an emergency run), hashes the copy again, and only then runs the copy in your session by its absolute path. The copy folder is removed afterwards. Output, errors and other streams come to you unchanged; the module never captures, reads, stores or sends them. Not signed off, in warn or block mode: the only way to run is a recorded emergency run with a typed reason. Could not check (timeout, network, 429, 5xx): you are asked to try again or cancel, and with a valid offline sign-off receipt for this exact content and your workspace you can proceed; if the run cannot be recorded then, the attestation is kept on this machine (at most 100, never script text) and recorded on the next call that reaches scriptpreflight.com. A host started with `-NonInteractive` refuses instead of asking. `$PSScriptRoot` in the script points at the private copy folder.
- `Register-PreflightEmergency` records an emergency run for a file's exact content hash with your typed reason and where. Nothing runs and only the hash is sent.
- `Set-PreflightSession -Production` marks the current session as production (memory only). `Enable-PreflightReadLine` then binds Enter to a sign-off check: the line is parsed (never run) and classified default-deny (only allowlisted commands and script paths whose files are found go through without a question; anything else is held and asked about), the script files it names are hashed, and only the hashes are checked (free). Signed off: Enter goes through. Not signed off: the line is held with the `Register-PreflightEmergency` and `Request-PreflightSignOff` commands. Could not check: the line is held. In audit mode (the default) a second Enter within 30 seconds runs it without a check, after the gap (line hash, script content hashes, time and reason code, never the line) is recorded on this machine: the Application log (event 41252) on Windows, or a local log file. Nothing about the gap is sent to scriptpreflight.com, and if it cannot be recorded the line is not run. With `-Mode Block` there is no continue. `-InlineChecks` (off by default) preflights long or multi-line commands; each checked inline command uses one preflight. `Disable-PreflightReadLine` restores the earlier Enter binding. Details: [docs/PSReadLine.md](docs/PSReadLine.md).

## Install and use

```powershell
Import-Module ./src/ScriptPreflight.ChangeControl
Connect-ScriptPreflight
Test-Preflighted -Path .\deploy.ps1
Invoke-Preflight -Path .\deploy.ps1 -ScriptOrigin ai_generated -OriginTool claude
Invoke-WithPreflight -Path .\deploy.ps1 -Where 'Finance file server'
Set-PreflightSession -Production; Enable-PreflightReadLine
```

Windows PowerShell 5.1 and PowerShell 7.2 or later. No other module is needed.

## What it never does

- Never uploads a script unless you run `Invoke-Preflight` (or turn on the PSReadLine inline checks, which upload the inline command text you send with Enter).
- Never collects output, results or data from your systems, and connects to nothing but scriptpreflight.com and api.scriptpreflight.com. The one exception (E-127): the opt-in Microsoft sign-in (`-Entra`, `-DeviceCode`) may also connect to login.microsoftonline.com, for sign-in only.
- Never runs, imports or dot-sources the scripts you give it, with one exception you choose (CLAUDE.md E-125): `Invoke-WithPreflight` hands the checked private copy to your own session, under your identity, only after the sign-off check for that exact content hash returned signed off or you recorded an emergency run. The PSReadLine guardrail only lets your own command line continue (`AcceptLine`) or stops it; it runs nothing itself. On a JEA endpoint your team configures, `Invoke-SignedOffScript` hands the checked private copy to a child process of the endpoint's own PowerShell, only after the sign-off check with the machine check key returned signed off (or an open emergency your workspace allows on JEA endpoints). Scripts are otherwise read as bytes for hashing, and for upload only on `Invoke-Preflight` or `Request-PreflightSignOff -Path`.

## JEA endpoint

The module ships a JEA template: the role capability `RoleCapabilities/ScriptPreflight.SignedOff.psrc`, which exposes only `Invoke-SignedOffScript`, and the sample session configuration `JEA/ScriptPreflight.SignedOff.pssc` (RestrictedRemoteServer, virtual account, NoLanguage, transcripts). An administrator runs `Set-PreflightJeaConfig -AllowedRoot <folders> -CheckKey <key>` (elevated, Windows only; the key is kept with DPAPI in machine scope, for SYSTEM and Administrators only) and registers the endpoint. Operators then run `Invoke-SignedOffScript -Path <file> -Where <place>`: a `.ps1` file under an allowed folder runs only after a sign-off check of its exact content, and every call is recorded in the endpoint's Application log (events 41250 and 41251, never script text or output). It fails closed: could not check, a refused key, a missing configuration and every state but signed off refuse. Emergencies are off by default. A script run there runs with the privileges of the endpoint's virtual account. We ship the template; you deploy it. ScriptPreflight's servers read scripts as text and never run them. See [docs/JEA.md](docs/JEA.md).

## Tests

Tests use Pester 5 and PSScriptAnalyzer saved under `.tools/` (git-ignored). No test opens a network connection or runs a script.

```powershell
pwsh -NoProfile -Command "Save-Module Pester -RequiredVersion 5.7.1 -Path ./.tools -Repository PSGallery"
pwsh -NoProfile -Command "Save-Module PSScriptAnalyzer -RequiredVersion 1.24.0 -Path ./.tools -Repository PSGallery"
pwsh -NoProfile -Command "Import-Module ./.tools/Pester/5.7.1/Pester.psd1; Invoke-Pester -Path ./tests -Output Detailed"
powershell -NoProfile -Command "Import-Module ./.tools/Pester/5.7.1/Pester.psd1; Invoke-Pester -Path ./tests -Output Detailed"
```

Learn more at https://scriptpreflight.com/change-control.
