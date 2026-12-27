$ErrorActionPreference = 'Stop'
$dir = Join-Path $PSScriptRoot 'target'
$measured = @{}
foreach ($name in 'lookup','extended','repeat','casbin10k') {
    $data = Get-Content -Raw "$dir/$name.json" | ConvertFrom-Json
    foreach ($entry in $data) {
        $key = "$($entry.params.engine)/$($entry.params.size)/$($entry.mode)"
        $measured[$key] = $entry
    }
}
$rows = foreach ($row in Import-Csv "$dir/footprint.csv") {
    $key = "$($row.engine)/$($row.size)"
    $rate = $measured["$key/thrpt"]
    $sample = $measured["$key/sample"]
    if ($rate.primaryMetric.scoreUnit -ne 'ops/us' -or $sample.primaryMetric.scoreUnit -ne 'us/op') {
        throw "Missing or unexpected metric for $key"
    }
    $samples = 0
    foreach ($fork in $sample.primaryMetric.rawDataHistogram) {
        foreach ($iteration in $fork) {
            foreach ($bucket in $iteration) { $samples += $bucket[1] }
        }
    }
    if ($samples -lt 1) { throw "Missing histogram for $key" }
    [pscustomobject]@{
        engine = $row.engine
        size = [int]$row.size
        lookupsPerSecond = [math]::Round($rate.primaryMetric.score * 1e6, 2)
        p99Microseconds = [math]::Round($sample.primaryMetric.scorePercentiles.'99.0', 4)
        samples = $samples
        allocatedBytesPerLookup = [math]::Round($rate.secondaryMetrics.'gc.alloc.rate.norm'.score, 2)
        graphBytes = [long]$row.graphBytes
    }
}
if ($rows.Count -ne 20) { throw 'Expected 20 rows' }
$rows | Export-Csv -Encoding utf8 "$dir/results.csv"
$rows | Format-Table -AutoSize
