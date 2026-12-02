# Jalankan runner Linux lewat Docker Desktop dari PowerShell Windows.
param(
    [ValidateSet('prepare', 'smoke', 'benchmark')]
    [string]$Mode = 'smoke',
    [ValidateSet('auto', 'manual', 'both')]
    [string]$Method = 'both',
    [switch]$Detached
)

$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if ($projectRoot -notmatch '^[A-Za-z]:\\') {
    throw 'Script ini untuk Windows + Docker Desktop. Pada Linux, gunakan python -m experiments.run.'
}
# Bind layanan di topologi harus menunjuk path yang sama di runner dan daemon.
$daemonRoot = '/run/desktop/mnt/host/' + $projectRoot.Substring(0, 1).ToLower() + $projectRoot.Substring(2).Replace('\', '/')
$dockerArgs = @(
    'run', '--pull', 'never', '--name', "campus-acl-$Mode", '--init', '--privileged',
    '--network', 'host', '--pid', 'host',
    '--volume', '/var/run/docker.sock:/var/run/docker.sock',
    '--volume', '/var/run/netns:/var/run/netns',
    '--volume', '/var/lib/docker/containers:/var/lib/docker/containers:ro',
    '--volume', "${projectRoot}:${daemonRoot}", '--workdir', $daemonRoot
)
if ($Detached) { $dockerArgs += '--detach' } else { $dockerArgs += '--rm' }
$dockerArgs += @('campus-acl-runner:1.0', $Mode, '--method', $Method)
& docker @dockerArgs
if ($LASTEXITCODE -ne 0) { throw "Runner gagal (exit $LASTEXITCODE). Periksa keluaran Docker dan results/experiments/." }
