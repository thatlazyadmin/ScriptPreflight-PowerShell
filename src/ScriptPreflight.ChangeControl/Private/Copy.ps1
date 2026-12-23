# Every user-facing string, from one place. Words and sentences follow CHANGE_COPY in the web contract.

$script:SPCopy = @{
    SERVERS_NEVER_RUN           = "ScriptPreflight's servers read scripts as text and never run them."
    HONEST_LIMITS               = "The editor and shell checks are guardrails that help people follow your policy. Enforcement needs code signing with WDAC or AppLocker, or the JEA endpoint, which your team configures. ScriptPreflight's servers read scripts as text and never run them; it produces change evidence for your process."
    SIGNED_OFF_TEMPLATE         = 'Signed off by {0} on {1} for this exact file'
    NOT_SIGNED_OFF              = 'Not signed off'
    CHANGED_SINCE_SIGNOFF       = 'Changed since sign-off'
    CHANGED_LINE_ENDINGS_ONLY   = 'Changed since sign-off: line endings or encoding only'
    UNREACHABLE                 = 'The sign-off check could not be completed.'
    UPLOAD_CONFIRM              = 'This uploads the file to scriptpreflight.com and uses one preflight.'
    LINK_REQUIRED               = 'Your account is not linked yet. Link it at https://scriptpreflight.com/app/connect-copilot and try again.'
    ENTRA_NOT_CONFIGURED        = 'Microsoft sign-in is switched off in this module configuration (EntraClientId is empty). Run Connect-ScriptPreflight with no switches to sign in with your browser.'
    SIGNIN_OPENED               = 'Opening your browser at scriptpreflight.com. Sign in, choose a workspace, then paste the one-time code shown there.'
    SIGNIN_URL_LINE             = 'If the browser did not open, go to this address: {0}'
    SIGNIN_CODE_PROMPT          = 'One-time code'
    REVOKE_FAILED               = 'The sign-in could not be revoked on scriptpreflight.com. The local sign-in was removed anyway; you can revoke it from the web app.'
    ERR_source_too_large        = 'The file is larger than 204,800 bytes, so it was not uploaded.'
    ERR_invalid_input           = 'One of the values is not allowed. Nothing was sent.'
    ERR_invalid_path            = 'The path must be a file on a file system drive.'
    ERR_file_not_found          = 'The file was not found.'
    ERR_hash_mismatch           = 'The file on disk is not the file that was checked. Nothing was sent.'
    ERR_not_signed_in           = 'Not signed in. Run Connect-ScriptPreflight first.'
    ERR_timeout                 = 'The request timed out. Run the command again; the same request key is reused, so no second preflight is used.'
    ERR_network                 = 'scriptpreflight.com could not be reached.'
    ERR_rate_limited            = 'Too many requests. Wait and run the command again.'
    ERR_malformed_answer        = 'scriptpreflight.com sent an answer this module could not read.'
    ERR_host_not_allowed        = 'This module only connects to scriptpreflight.com.'
    ERR_entra_not_configured    = 'Microsoft sign-in is switched off in this module configuration (EntraClientId is empty). Run Connect-ScriptPreflight with no switches to sign in with your browser.'
    ERR_signin_expired          = 'The sign-in code ran out of time. Run Connect-ScriptPreflight again.'
    ERR_signin_declined         = 'The sign-in was declined.'
    ERR_signin_failed           = 'The sign-in could not be completed. Nothing was stored.'
    ERR_signin_timeout          = 'The sign-in was not completed in time. Run Connect-ScriptPreflight again.'
    DEVICE_PROMPT               = 'To sign in, open {0} and enter the code {1}.'
    ENTRA_OPENED                = 'Opening your browser for Microsoft sign-in. If it did not open, go to this address: {0}'
    SIGNIN_FAILED_PAGE          = 'Sign-in did not complete. You can close this window and try again from PowerShell.'
    SIGNIN_DONE_PAGE            = 'Signed in. You can close this window and go back to PowerShell.'
    ERR_already_decided         = 'This run already has an outcome.'
    ERR_idempotency_conflict    = 'The same request key was used for different content.'
    ERR_trial_exhausted         = 'The trial preflights are used up.'
    ERR_quota_exhausted         = 'No preflights are left in this plan.'
    # ---- Invoke-WithPreflight and Register-PreflightEmergency (E-125 exception) ----
    RUN_CONFIRM                 = "This runs a private copy of the file in this PowerShell session after a sign-off check of that exact copy. ScriptPreflight's servers read scripts as text and never run them."
    RUN_WHATIF                  = "Run the checked private copy of '{0}' after a sign-off check"
    RUN_WHERE_PROMPT            = 'Where will this script run? Type a place name (1 to 120 characters). It is recorded with the attestation'
    RUN_REASON_PROMPT           = 'Type the reason for this emergency run (1 to 500 characters). It is recorded and reviewed afterwards'
    RUN_NOT_SIGNED_OFF_WARN     = 'This exact file is not signed off. Your workspace is in warn mode: it can run only as a recorded emergency run.'
    RUN_NOT_SIGNED_OFF_BLOCK    = 'This exact file is not signed off and your workspace blocks the run. Nothing runs unless you record an emergency run.'
    POLICY_UNKNOWN              = 'The workspace policy could not be read, so this run is treated as blocked.'
    RUN_UNREACHABLE_CHECK       = 'Could not reach scriptpreflight.com to check sign-off. Nothing runs until the check answers.'
    RUN_UNREACHABLE_RECEIPT     = 'Could not reach scriptpreflight.com to check sign-off. A valid offline sign-off receipt for this exact file and your workspace is available.'
    RUN_UNREACHABLE_RECORD      = 'Could not reach scriptpreflight.com to record the run. Nothing runs until it is recorded.'
    RUN_UNREACHABLE_OUTCOME     = 'Could not reach scriptpreflight.com to record the outcome.'
    RUN_CHOICE_RETRY            = '&Try again'
    RUN_CHOICE_CANCEL           = '&Cancel'
    RUN_CHOICE_RECEIPT          = '&Use the offline sign-off receipt'
    RUN_CHOICE_EMERGENCY        = '&Record an emergency run'
    RUN_CHOICE_YES              = '&Verified yes'
    RUN_CHOICE_NO               = 'Verified &no'
    RUN_CHOICE_FAILED           = '&Failed'
    RUN_CHOICE_SKIP             = '&Skip'
    RUN_RECORDED                = 'Attestation recorded (run {0}). Running the checked copy.'
    RUN_EMERGENCY_RECORDED      = 'Emergency run recorded (run {0}). Running the checked copy.'
    RUN_QUEUED                  = 'The attestation is saved on this machine and will be recorded when scriptpreflight.com can be reached. Running the checked copy.'
    RUN_CANCELLED               = 'Cancelled. Nothing was run.'
    RUN_OUTCOME_PROMPT          = 'How did the run go? ScriptPreflight reads nothing from the run.'
    RUN_OUTCOME_NOTE_PROMPT     = 'Note for the outcome (optional, up to 500 characters)'
    RUN_OUTCOME_RECORDED        = 'Outcome recorded.'
    RUN_OUTCOME_LATER           = 'The outcome was not recorded. Record it later with Complete-PreflightRun -RunId {0}.'
    RUN_CHANGED                 = 'This exact file has no current sign-off any more. Nothing was run.'
    RUN_EMERGENCY_NOT_NEEDED    = 'This exact file is signed off, so no emergency run is recorded and the reason is not sent.'
    RUN_QUEUE_DROPPED           = '{0} waiting attestation(s) could not be recorded and were removed from this machine (code {1}).'
    ERR_unsupported             = 'Invoke-WithPreflight runs PowerShell script files (.ps1) only. Nothing was recorded or run.'
    ERR_member_required         = 'Recording a run needs a signed-in member. A check key can check sign-off only. Run Connect-ScriptPreflight. Nothing was run.'
    ERR_cannot_ask              = 'This step needs an answer, and this PowerShell host cannot ask for one. Nothing was recorded or run. Pass -Where (and -Emergency with -Reason where needed) or use an interactive session.'
    ERR_where_required          = 'Type where the script will run (1 to 120 characters). Nothing was run.'
    ERR_where_too_long          = 'Where can hold up to 120 characters. It was not cut and nothing was run.'
    ERR_reason_required         = 'Type a reason (1 to 500 characters). Nothing was run.'
    ERR_reason_too_long         = 'A reason can hold up to 500 characters. It was not cut and nothing was run.'
    ERR_note_too_long           = 'A note can hold up to 500 characters. It was not cut and the outcome was not recorded.'
    ERR_block_mode              = 'This exact file is not signed off and your workspace blocks the run. Nothing was run.'
    ERR_not_signed_off          = 'This exact file is not signed off. Nothing was run.'
    ERR_role_forbidden          = 'Your role cannot record emergency runs in this workspace. Nothing was run.'
    ERR_copy_changed            = 'The private copy changed after the check. Nothing was run.'
    ERR_zone_not_carried        = 'This file came from the internet and that mark could not be carried to the private copy, so nothing was run.'
    ERR_run_root_reparse_point  = 'The private run folder is a link to another place, so nothing was copied or run.'
    ERR_copy_failed             = 'The private copy could not be made, so nothing was run.'
    ERR_queue_full              = 'Too many attestations are waiting to be recorded. Reconnect to scriptpreflight.com first. Nothing was run.'
    ERR_queue_not_saved         = 'The attestation could not be saved on this machine, so nothing was run.'
    # ---- PSReadLine guardrail (E-125 exception: lets the user's own command continue or stops it) ----
    ERR_not_production          = 'The PSReadLine guardrail works in a production session only. Run Set-PreflightSession -Production first. Nothing was changed.'
    ERR_psreadline_missing      = 'PSReadLine 2.0 or later is not loaded in this session, so the guardrail cannot be turned on. Nothing was changed.'
    READLINE_SESSION_PRODUCTION = 'This PowerShell session is marked as production until it ends or you run Set-PreflightSession -Off. Nothing was written to disk.'
    READLINE_SESSION_OFF        = 'This PowerShell session is no longer marked as production.'
    READLINE_ENABLED            = 'The ScriptPreflight sign-off guardrail is on for Enter in this session. It is a guardrail, not a boundary: Get-Help Enable-PreflightReadLine lists the ways around it.'
    READLINE_DISABLED           = 'The ScriptPreflight sign-off guardrail is off. Enter is bound as it was before.'
    READLINE_PREVIOUS_NOT_RESTORED = 'The earlier Enter binding could not be restored, so Enter is now bound to AcceptLine.'
    READLINE_INLINE_CONFIRM     = 'Inline checks upload each long or multi-line command to scriptpreflight.com for a preflight: each checked inline command uses one preflight (the same text is checked once per session). Turn inline checks on?'
    READLINE_INLINE_ON          = 'Inline checks are on: each checked inline command uses one preflight (the same text is checked once per session).'
    READLINE_NOT_CHANGED        = 'Nothing was changed.'
    READLINE_CHOICE_INLINE      = '&Turn on inline checks'
    READLINE_HOLD_FILE          = 'Not signed off: {0}'
    READLINE_HOLD_WARN          = 'Your workspace is in warn mode: the policy allows a recorded emergency run.'
    READLINE_HOLD_BLOCK         = 'Your workspace is in block mode: only a recorded emergency run can go ahead.'
    READLINE_HINT_EMERGENCY     = "To record an emergency run: Register-PreflightEmergency -Path '{0}' -Reason '<reason>'"
    READLINE_HINT_SIGNOFF       = "To ask for a sign-off: Invoke-Preflight -Path '{0}', then Request-PreflightSignOff -ScanId <scan id>"
    READLINE_HOLD_INLINE        = 'This inline command has Critical or High findings (scan {0}).'
    READLINE_HINT_INLINE        = 'To ask for a sign-off: Request-PreflightSignOff -ScanId {0}'
    READLINE_NOT_RUN            = 'The line was not run.'
    READLINE_ASK_UNREACHABLE    = 'The sign-off check could not be completed.'
    READLINE_ASK_DYNAMIC        = 'This line runs something the guardrail cannot see before it runs (a variable, an expression, an encoded command or more than 10 files), so it was not checked.'
    READLINE_ASK_PARSE          = 'This line has parse errors, so it was not checked.'
    READLINE_ASK_INLINE         = 'The inline check could not be completed.'
    READLINE_ASK_ERROR          = 'The guardrail stopped with an error, so the line was not checked.'
    READLINE_ASK_AGAIN          = 'Press Enter again within 30 seconds to run it without a check. The gap is recorded in the local log on this machine (the line hash, the time and the reason, never the line itself).'
    READLINE_ASK_BLOCKED        = 'The guardrail is in block mode, so there is no continue and the line was not run.'
    READLINE_GAP_NOT_RECORDED   = 'The gap could not be recorded in the local log, so the line was not run.'
    READLINE_BUFFER_ERROR       = 'The guardrail stopped with an error and could not read the line, so it was not run. Disable-PreflightReadLine turns the guardrail off.'
    # ---- JEA endpoint (E-125 exception: Invoke-SignedOffScript hands the checked copy to the endpoint's own PowerShell) ----
    JEA_RUN_ALLOWED             = "This exact content is signed off and the run is recorded in this endpoint's Application log. Running the checked copy. ScriptPreflight's servers read scripts as text and never run them."
    JEA_EMERGENCY_RUN           = "An emergency run is open for this exact content and your workspace allows it on this endpoint. The run is recorded in this endpoint's Application log. Running the checked copy. ScriptPreflight's servers read scripts as text and never run them."
    JEA_RECEIPT_RUN             = "scriptpreflight.com could not be reached, and a valid offline sign-off receipt for this exact content and this key's workspace is on this endpoint. The run is recorded in this endpoint's Application log. Running the checked copy. ScriptPreflight's servers read scripts as text and never run them."
    JEA_CONFIG_SAVED            = "The JEA settings and the check key are saved for this machine (SYSTEM and Administrators only). ScriptPreflight's servers read scripts as text and never run them."
    JEA_PRIVILEGES              = "A script run through this endpoint runs with the privileges of the endpoint's virtual account, which is a local administrator on this machine unless you configure otherwise. That is the point of the endpoint: sign off only what may run with those rights."
    JEA_CHECK_FAILED            = 'The sign-off check could not be completed or was refused (code {0}). Nothing was run.'
    JEA_PS1_ONLY                = 'Invoke-SignedOffScript runs PowerShell script files (.ps1) only. Nothing was run.'
    ERR_path_outside_root       = 'The path is not a .ps1 file under an allowed folder of this endpoint (no links, streams, device paths, wildcards or ..). Nothing was run.'
    ERR_jea_not_configured      = 'This endpoint is not configured. An administrator runs Set-PreflightJeaConfig first. Nothing was run.'
    ERR_check_key_missing       = 'The check key of this endpoint is missing or cannot be read. An administrator runs Set-PreflightJeaConfig again. Nothing was run.'
    ERR_emergency_not_allowed   = 'An emergency run is open for this content, but your workspace does not allow emergency runs on JEA endpoints (off by default). Nothing was run.'
    ERR_windows_only            = 'The JEA endpoint works on Windows only. Nothing was changed or run.'
    ERR_elevation_required      = 'Run this from an elevated PowerShell (Run as administrator). Nothing was changed.'
    ERR_invalid_root            = 'Each allowed folder must be an absolute local path (C:\...) or a UNC share (\\server\share), with no wildcards, no .., no streams and no device paths. Nothing was changed.'
    ERR_invalid_check_key       = 'The check key must look like sck_ followed by 40 letters and digits. Nothing was changed.'
    ERR_record_failed           = "The run could not be recorded in this endpoint's Application log, so nothing was run."
    JEA_INTERNAL_ERROR          = 'The endpoint stopped with an unexpected error before anything ran. The refusal is recorded in its Application log. Nothing was run.'
    JEA_NOT_SIGNED_OFF          = 'This exact content has no current sign-off (state {0}). Nothing was run.'
}

function Get-SPSignedOffLine {
    param([string]$Name, [string]$Date)
    [string]::Format($script:SPCopy.SIGNED_OFF_TEMPLATE, (Format-SPVisibleText -Text $Name), (Format-SPVisibleText -Text $Date))
}

function Get-SPErrorText {
    param([Parameter(Mandatory)][string]$Code)
    if ($Code -eq 'link_required') { return $script:SPCopy.LINK_REQUIRED }
    $k = "ERR_$Code"
    if ($script:SPCopy.ContainsKey($k)) { return $script:SPCopy[$k] }
    "The request failed ($Code)."
}

# Text that came from the server is shown with control, bidi, zero-width and byte order mark characters as [U+XXXX]
# markers, never silently deleted. Tab and newline are kept for multi-line text.
$script:SPInvisible = [regex]::new('[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]')

function Format-SPVisibleText {
    param([AllowNull()][string]$Text, [switch]$Multiline)
    if ($null -eq $Text) { return $null }
    $t = $Text.Replace("`r`n", "`n").Replace("`r", "`n")
    $t = $script:SPInvisible.Replace($t, { param($m) '[U+' + ([int][char]$m.Value).ToString('X4') + ']' })
    if ($Multiline) { $t } else { $t.Replace("`n", ' ') }
}
