# Run with PowerShell 7, Maven and JDK 17 on PATH.
[CmdletBinding()]
param([string]$Settings, [switch]$ChecksOnly)

$ErrorActionPreference = 'Stop'
$extra = if ($Settings) { @('-s', (Resolve-Path -LiteralPath $Settings).Path) } else { @() }
Push-Location $PSScriptRoot
try {
    & mvn @extra -B -ntp compile dependency:build-classpath '-Dmdep.outputFile=target/cp.txt'
    if ($LASTEXITCODE) { throw 'Maven build failed' }
    $cp = 'target/classes;' + (Get-Content -Raw target/cp.txt).Trim()
    & java -Xmx512m '-Djol.magicFieldOffset=true' '-Djdk.attach.allowAttachSelf=true' -cp $cp bench.RuleChecks
    if ($LASTEXITCODE) { throw 'Rule or footprint check failed' }
    if ($ChecksOnly) { return }

    function Invoke-CidrBenchmark([string]$Name, [string[]]$Options) {
        & java -cp $cp org.openjdk.jmh.Main 'bench.CidrLookup.lookup' -foe true -prof gc -rf json -rff "target/$Name.json" @Options
        if ($LASTEXITCODE) { throw "JMH failed ($Name)" }
    }
    Invoke-CidrBenchmark lookup @()
    # Extend measurements for slow cases to get more samples for percentile estimates.
    Invoke-CidrBenchmark extended @('-p','engine=Guardian,Spring,jCasbin','-p','size=100000','-i','6','-r','2s')
    Invoke-CidrBenchmark repeat @('-p','engine=Guardian','-p','size=10000','-bm','thrpt')
    Invoke-CidrBenchmark casbin10k @('-p','engine=jCasbin','-p','size=10000','-i','6','-r','2s')
    & "$PSScriptRoot/summarize.ps1"
} finally {
    Pop-Location
}
