# PowerShell 7. Use -Offline when the Maven dependencies are already cached.
param([switch]$Offline, [switch]$ChecksOnly)
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    $extra = @()
    if ($Offline) { $extra += '-o' }
    mvn @extra -B -ntp compile dependency:build-classpath '-Dmdep.outputFile=target/cp.txt'
    if ($LASTEXITCODE) { throw 'Benchmark compilation failed' }
    $cp = 'target/classes;' + (Get-Content -Raw target/cp.txt).Trim()
    java -Xmx3g '-Djol.magicFieldOffset=true' '-Djdk.attach.allowAttachSelf=true' -cp $cp pers.clare.firewall.rule.TrieComparison |
        Tee-Object -FilePath target/trie-size.txt
    if ($LASTEXITCODE) { throw 'Trie checks or heap measurement failed' }
    if ($ChecksOnly) { return }
    java -cp $cp org.openjdk.jmh.Main '^pers\.clare\.firewall\.rule\.TrieComparison\.' -t 1 -foe true -prof gc -rf json -rff target/trie.json *> target/trie.log
    if ($LASTEXITCODE) { throw 'JMH failed. Check benchmark/target/trie.log' }
    Get-Content -Raw target/trie.json | ConvertFrom-Json | ForEach-Object {
        [pscustomobject]@{
            benchmark = $_.benchmark.Split('.')[-1]
            score = [math]::Round($_.primaryMetric.score, 2)
            unit = $_.primaryMetric.scoreUnit
            bytesPerOp = [math]::Round($_.secondaryMetrics.'gc.alloc.rate.norm'.score, 2)
        }
    }
} finally {
    Pop-Location
}
