# Attestations waiting to be recorded (R50). Only the offline receipt path queues: when POST /runs cannot be reached after a
# run allowed by a valid receipt, the attestation is kept in attest-queue.json as { ws, key, sha256, textSha256, where, ranAt,
# decisionId } (hashes, the typed where and IDs; never script text, a path or a name). At most 100 entries; a full queue refuses
# the run and nothing is dropped to make room. Entries are sent again with their first key on the next reachable call, only
# while their workspace is the signed-in one, and removed only after a definitive answer (2xx, or a 4xx other than 401, 403, 408, 429).
# A 4xx drop is reported as a warning with the error code and a count only (R60).

$script:SPMaxQueue = 100
$script:SPQueueFile = 'attest-queue.json'

# One writer at a time across sessions of this user (named mutex per store folder).
function Enter-SPQueueLock {
    $id = (Get-SPSha256Hex -Bytes ([System.Text.UTF8Encoding]::new($false).GetBytes((Get-SPStoreRoot).ToLowerInvariant()))).Substring(0, 16)
    $m = [System.Threading.Mutex]::new($false, "ScriptPreflight-ChangeControl-queue-$id")
    $held = $false
    try { $held = $m.WaitOne(5000) }
    catch [System.Threading.AbandonedMutexException] { $held = $true }
    if (-not $held) { $m.Dispose(); throw (Get-SPErrorRecord -Code 'queue_not_saved') }
    $m
}

function Exit-SPQueueLock {
    param([Parameter(Mandatory)][System.Threading.Mutex]$Mutex)
    try { $Mutex.ReleaseMutex() } finally { $Mutex.Dispose() }
}

function ConvertTo-SPQueueEntry {
    param([Parameter(Mandatory)]$Item)
    [ordered]@{
        ws = [string]$Item.ws; key = [string]$Item.key; sha256 = [string]$Item.sha256; textSha256 = (Get-SPOptText $Item.textSha256)
        where = [string]$Item.where; ranAt = (Get-SPText $Item.ranAt); decisionId = (Get-SPOptText $Item.decisionId)
    }
}

# The waiting entries. A queue file that exists but cannot be read stops a write (it is never overwritten).
function Read-SPQueue {
    param([switch]$ForWrite)
    $file = Join-Path (Get-SPStoreRoot) $script:SPQueueFile
    $j = Read-SPStoreJson -Name $script:SPQueueFile
    if ($null -eq $j) {
        if ($ForWrite -and [System.IO.File]::Exists($file) -and ([System.IO.FileInfo]::new($file)).Length -gt 0) { throw (Get-SPErrorRecord -Code 'queue_not_saved') }
        return , @()
    }
    , @(@($j.entries) | Where-Object { $null -ne $_ -and $_.key } | ForEach-Object { ConvertTo-SPQueueEntry -Item $_ })
}

function Add-SPQueueEntry {
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Entry)
    $lock = Enter-SPQueueLock
    try {
        $q = Read-SPQueue -ForWrite
        if (@($q | Where-Object { $_.key -ceq $Entry.key }).Count -gt 0) { return }
        if ($q.Count -ge $script:SPMaxQueue) { throw (Get-SPErrorRecord -Code 'queue_full') }
        $all = @($q) + @(ConvertTo-SPQueueEntry -Item ([pscustomobject]$Entry))
        if (-not (Write-SPStoreJson -Name $script:SPQueueFile -Object ([ordered]@{ entries = $all }))) { throw (Get-SPErrorRecord -Code 'queue_not_saved') }
    }
    finally { Exit-SPQueueLock -Mutex $lock }
}

function Clear-SPQueueEntry {
    param([Parameter(Mandatory)][string]$Key)
    $lock = Enter-SPQueueLock
    try {
        $q = Read-SPQueue -ForWrite
        $left = @($q | Where-Object { $_.key -cne $Key })
        [void](Write-SPStoreJson -Name $script:SPQueueFile -Object ([ordered]@{ entries = $left }))
    }
    finally { Exit-SPQueueLock -Mutex $lock }
}

# Sends waiting attestations of the signed-in workspace with their first key. Stops at the first answer that is not definitive.
# Never throws: a replay never stops the current command.
function Invoke-SPQueueReplay {
    try {
        $session = Get-SPSession -NoRefresh
        if ($null -eq $session -or [string]::IsNullOrEmpty([string]$session.WorkspaceId)) { return }
        $ws = ([string]$session.WorkspaceId).ToLowerInvariant()
        $entries = Read-SPQueue
        $dropped = [ordered]@{}
        foreach ($e in $entries) {
            if ($e.ws.ToLowerInvariant() -ne $ws) { continue }
            $body = [ordered]@{ idempotencyKey = $e.key; sha256 = $e.sha256 }
            if ($e.textSha256) { $body['textSha256'] = $e.textSha256 }
            if ($e.decisionId -and $e.decisionId -match $script:SPGuidPattern) { $body['decisionId'] = $e.decisionId }
            $body['where'] = $e.where
            if ($e.ranAt) { $body['ranAt'] = $e.ranAt }
            $body['channel'] = 'powershell'
            $definitive = $false
            try {
                [void](Invoke-SPApi -Method POST -Path '/runs' -Body $body -TimeoutMs $script:SPCallTimeoutMs)
                $definitive = $true
            }
            catch {
                $t = $_.TargetObject
                if ($null -eq $t -or $t.PSObject.TypeNames -notcontains 'ScriptPreflight.ApiError') { throw }
                if ($t.Status -ge 400 -and $t.Status -lt 500 -and $t.Status -notin 401, 403, 408, 429) {
                    $definitive = $true
                    $code = if ([string]$t.Code -cmatch '\A[a-z0-9_]{1,40}\z') { [string]$t.Code } else { 'http_' + [int]$t.Status }
                    $dropped[$code] = 1 + [int]$dropped[$code]
                }
            }
            if (-not $definitive) { break }
            Clear-SPQueueEntry -Key $e.key
        }
        # R60: code and count only (never a hash, path, name or key).
        foreach ($k in $dropped.Keys) { Write-Warning ([string]::Format($script:SPCopy.RUN_QUEUE_DROPPED, $dropped[$k], $k)) }
    }
    catch { Write-Verbose 'waiting attestations were not sent this time' }
}
