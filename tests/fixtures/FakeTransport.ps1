# Fake transport: records every call, answers from a route table keyed "METHOD /path".
# A route value is a response hashtable, a script block (param Method, Uri, Headers, Body) returning one, a string to throw
# (for example 'sp_timeout'), or an array of those used one per call (the last repeats).
function New-FakeResponse {
    param([int]$Status = 200, $Body = $null, [hashtable]$Headers = @{})
    $text = if ($null -eq $Body) { '' } elseif ($Body -is [string]) { $Body } else { ConvertTo-Json -InputObject $Body -Depth 8 -Compress }
    @{ Status = $Status; Body = $text; Headers = $Headers }
}

function New-FakeTransport {
    param([hashtable]$Routes = @{})
    $log = [System.Collections.Generic.List[object]]::new()
    $counts = @{}
    $transport = {
        param([string]$Method, [string]$Uri, [hashtable]$Headers, [string]$Body, [int]$TimeoutMs)
        $log.Add([pscustomobject]@{ Method = $Method; Uri = $Uri; Headers = $Headers; Body = $Body; TimeoutMs = $TimeoutMs })
        $key = "$Method " + ([uri]$Uri).AbsolutePath
        if (-not $Routes.ContainsKey($key)) { throw "fake_unrouted: $key" }
        $r = $Routes[$key]
        if ($r -is [array]) {
            $i = if ($counts.ContainsKey($key)) { $counts[$key] } else { 0 }
            $counts[$key] = $i + 1
            $r = $r[[Math]::Min($i, $r.Count - 1)]
        }
        if ($r -is [scriptblock]) { $r = & $r $Method $Uri $Headers $Body }
        if ($r -is [string]) { throw $r }
        $r
    }.GetNewClosure()
    [pscustomobject]@{ Transport = $transport; Log = $log; Routes = $Routes }
}
