# Runs the benchmark at a fixed clock of about 3.7 GHz.
# It creates a temporary power plan, records the clock, and always restores the
# Balanced plan and deletes the temporary one at the end.
param([int]$Reps = 100, [int]$Runs = 3, [string]$Out = 'results_final', [string[]]$Only)
$bench = 'b1b1b1b1-0000-4000-8000-000000002027'
$balanced = '381b4222-f694-41f0-9685-ff5bb260df2e'
$dir = Join-Path (Split-Path -Parent $PSScriptRoot) $Out
New-Item -ItemType Directory -Force $dir | Out-Null
$log = $null
try {
    powercfg /duplicatescheme $balanced $bench | Out-Null
    powercfg /changename $bench 'Benchmark (temporary)'
    foreach ($s in 'PROCFREQMAX', 'PROCFREQMAX1') { powercfg /setacvalueindex $bench SUB_PROCESSOR $s 3800 }
    foreach ($s in 'PROCTHROTTLEMIN', 'PROCTHROTTLEMIN1') { powercfg /setacvalueindex $bench SUB_PROCESSOR $s 100 }
    foreach ($s in 'STANDBYIDLE', 'HIBERNATEIDLE') { powercfg /setacvalueindex $bench SUB_SLEEP $s 0 }
    powercfg /setactive $bench
    $log = Start-Process typeperf -PassThru -WindowStyle Hidden -ArgumentList @(
        '"\Processor Information(0,0)\% Processor Performance"',
        '"\Processor Information(0,4)\% Processor Performance"',
        '"\Processor Information(0,8)\% Processor Performance"',
        '"\Processor Information(0,14)\% Processor Performance"', '-si', '10', '-f', 'CSV',
        '-o', "`"$dir\clock.csv`"", '-y')
    $extra = @(); if ($Only) { $extra = @('--only') + $Only }
    python "$PSScriptRoot\run.py" --reps $Reps --runs $Runs --out $dir @extra
    "benchmark exit code $LASTEXITCODE"
}
finally {
    if ($log -and -not $log.HasExited) { Stop-Process -Id $log.Id }
    powercfg /setactive $balanced
    powercfg /delete $bench
    powercfg /getactivescheme
}
