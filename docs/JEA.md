# JEA endpoint: run only signed-off scripts

ScriptPreflight's servers read scripts as text and never run them.

The module ships a JEA (Just Enough Administration) template: a role capability that exposes one command, `Invoke-SignedOffScript`, and a sample session configuration. Operators who connect to the endpoint can run a `.ps1` file from an allowed folder only after a sign-off check of its exact content hash, and nothing else. Unlike the editor and shell guardrails, this is enforcement your team configures: the endpoint is the boundary.

We ship the template; you deploy it. No ScriptPreflight service or agent registers an endpoint, changes WinRM or changes the execution policy on your machines.

## Privileges

A script run through this endpoint runs with the privileges of the endpoint's virtual account, which is a local administrator on this machine unless you configure otherwise. That is the point of the endpoint: sign off only what may run with those rights.

The virtual account must be a member of the local Administrators group: the settings and the check key are readable by SYSTEM and Administrators only, so with a virtual account outside that group every call refuses (`jea_not_configured` or `check_key_missing`).

## What you deploy

1. Copy the module folder `ScriptPreflight.ChangeControl` to `$env:ProgramFiles\WindowsPowerShell\Modules` on the endpoint (signed release files only). The role capability `RoleCapabilities\ScriptPreflight.SignedOff.psrc` is inside the module, where JEA looks for it.
2. From an elevated PowerShell, save the settings and the check key (a check key from your allowlisted workspace):

   ```powershell
   Import-Module ScriptPreflight.ChangeControl
   Set-PreflightJeaConfig -AllowedRoot 'C:\Scripts', '\\fs01\ops\scripts' -CheckKey (Read-Host -AsSecureString -Prompt 'Check key')
   ```

   This writes `$env:ProgramData\ScriptPreflight\ChangeControl\jea.json` (`allowedRoots`, `honourReceipts`) and the check key as `checkkey.bin`, protected with DPAPI in machine scope and 16 random entropy bytes in `checkkey.entropy` beside it. The folder is for SYSTEM and Administrators only, with inheritance off. It also registers the event source `ScriptPreflight` in the Application log. Allowed folders are absolute local paths or UNC shares with no wildcards, no `..`, no streams and no device paths (`\\?\`, `\\.\`), refused with `invalid_root`. It needs an elevated session (`elevation_required`) on Windows (`windows_only`). Phase 2 reads the key from DPAPI only; a Key Vault source is not built.
3. Copy `JEA\ScriptPreflight.SignedOff.pssc` from the module, replace the placeholder group `CONTOSO\ScriptPreflight-Operators` with your operators' group, and register it yourself:

   ```powershell
   Register-PSSessionConfiguration -Name ScriptPreflight.SignedOff -Path .\ScriptPreflight.SignedOff.pssc
   ```

   The sample sets `SessionType = 'RestrictedRemoteServer'`, `RunAsVirtualAccount = $true`, `LanguageMode = 'NoLanguage'` and `TranscriptDirectory = 'C:\ProgramData\ScriptPreflight\JEA\Transcripts'`.
4. Operators connect and run:

   ```powershell
   Enter-PSSession -ComputerName fs01 -ConfigurationName ScriptPreflight.SignedOff
   Invoke-SignedOffScript -Path 'C:\Scripts\rotate-logs.ps1' -Where 'Finance file server'
   ```

## What Invoke-SignedOffScript does

1. Path rule: the path is resolved to a full file system path and must lie under an allowed folder on a separator boundary (`C:\Scripts` does not cover `C:\ScriptsOld`). A link (junction or symbolic link) anywhere on the path, an alternate data stream, a device path, a wildcard or `..` is refused with `path_outside_root`. Only `.ps1` files (`unsupported`).
2. The file is copied to `$env:ProgramData\ScriptPreflight\JEA\run\r-<random>` (SYSTEM and Administrators only) with the Mark of the Web kept, and the copy is hashed.
3. scriptpreflight.com is asked, with the machine check key, whether that exact content hash is signed off. Only the content hash and the text hash are sent.
4. The call is recorded in this endpoint's Application log (see below).
5. The copy is hashed again (`copy_changed` refuses).
6. The copy runs in a child process of this endpoint's own PowerShell, started by its absolute path (`powershell.exe` or `pwsh.exe` under `$PSHOME`) with `-NoProfile -NonInteractive -File`. Its output goes to the operator's session only; ScriptPreflight never captures, reads, stores or sends it.
7. The copy folder is always removed. A copy left by a crashed call is removed by the next call.

## Fails closed

Nothing runs unless the answer for this exact content is signed off, or an emergency run is open and your workspace allows emergency runs on JEA endpoints. Every refusal is an error whose ID is the code, and is recorded as event 41251.

| Situation | Code |
| --- | --- |
| scriptpreflight.com cannot be reached | `network` |
| No answer within 2 seconds | `timeout` |
| Too many requests (429) | `rate_limited` |
| Server error (5xx) | the server's code, or `request_failed` |
| Kill switch (503) | `not_available` |
| Check key refused (401) | `key_invalid` or `check_key_invalid` |
| Check key without the sign-off check scope (403) | `forbidden` |
| An answer the module cannot read | `malformed_answer` |
| No configuration, or a configuration out of shape | `jea_not_configured` |
| No check key, or one that cannot be read | `check_key_missing` |
| Not signed off, rejected, revoked, expired | `not_signed_off`, `rejected`, `revoked`, `expired` |
| Emergency open, not allowed for JEA | `emergency_not_allowed` |
| Path outside the allowed folders | `path_outside_root` |
| Where not typed, or over 120 characters | `where_required`, `where_too_long` |
| The copy changed after the check | `copy_changed` |
| The local record cannot be written | `record_failed` |
| Any other unexpected error before the run | `internal_error` |

Emergencies are off by default (decision 15.7): an open emergency runs only when the check answer carries `jeaEmergencyAllowed: true`, which your workspace policy sets. Offline sign-off receipts are off by default too: with `Set-PreflightJeaConfig -HonourReceipts`, a verified receipt stands in only when the check could not be made (timeout, network, 429), and only when its workspace is the workspace learned from this key's last online answer. A refusal by the server (401, 403, the kill switch) drops the stored receipts. A new check key forgets the learned workspace and its receipts.

## The local record

Owner ruling (3): because recording a run on scriptpreflight.com needs a signed-in member and a check key has none, the endpoint keeps its attestation in its own Windows event log. Each call writes one Application log entry, source `ScriptPreflight`:

- event 41250 (Information): run allowed;
- event 41251 (Warning): refused, with the code.

Fields, one per line: `Code` (41251 only), `ContentSha256`, `SignoffId`, `SignerInitials`, `ConnectedUser` (the operator connected to the endpoint), `Where` (as typed) and `Time` (UTC). Never script text, output, paths, file names or keys.

Event 41250 is written before the copy is hashed again (step 5), so a 41250 followed by a 41251 with code `copy_changed` means nothing ran. A server error code such as `internal_error` from a 5xx answer and the endpoint's own `internal_error` both mean the same thing for the record: nothing ran.

## Limits

The endpoint enforces only what reaches it: anyone with another way to run code on the machine (another endpoint, a local administrator session, scheduled tasks) is outside it. Review the allowed folders, who can write to them and who is in the operators' group. The check for links on the path and the copy of the file are separate steps, so someone who can write to an allowed folder could swap a folder for a link in between; the content hash still binds what runs (only signed-off content runs), but the allowed-folder boundary then rests on who can write there. The transcript directory records the operator's session; it is yours to protect and keep.
