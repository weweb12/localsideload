# Developer-only experimental launcher. No downloads, no trust store changes.
param(
    [Parameter(Mandatory=$true)][string]$Worker,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$WorkerSha256,
    [ValidateSet('Offline','Machine','Preflight','SignIn','DeveloperCompatibility')][string]$Mode='Offline',
    [string]$Python='python'
)
$ErrorActionPreference = 'Stop'
$package = @(Get-AppxPackage AppleInc.iTunes | Where-Object {
    $_.PublisherId -eq 'nzyj5cx40ttqa' -and $_.Architecture -eq 'X64'
})
if ($package.Count -ne 1) { throw 'One official x64 Store iTunes package is required.' }
if ($package[0].Version.ToString() -ne '12139.12003.62022.0') {
    throw 'Unvalidated iTunes package version. Do not try other versions automatically.'
}
$dll = Join-Path $package[0].InstallLocation 'CoreADI.dll'
if (!(Test-Path -LiteralPath $dll -PathType Leaf)) { throw 'Installed CoreADI.dll is unavailable. Do not change package permissions.' }
$workerPath = (Resolve-Path -LiteralPath $Worker).Path
if ((Get-FileHash -LiteralPath $workerPath -Algorithm SHA256).Hash -ne $WorkerSha256) {
    throw 'Worker does not match the reviewed build digest.'
}
$root = Join-Path (Split-Path $PSScriptRoot -Parent) 'engine\sideloader\resources\AppleIncRootCertificate.cer'
$flag = @{Offline='--offline';Machine='--live-machine';Preflight='--live-preflight';SignIn='--live-signin';DeveloperCompatibility='--live-developer-compatibility'}[$Mode]
# Password and 2FA are requested by the host's hidden input only, not PowerShell,
# command arguments, environment variables, or the worker.
& $Python (Join-Path $PSScriptRoot 'auth_provider.py') --worker $workerPath --worker-sha256 $WorkerSha256 --coreadi $dll --root $root $flag
exit $LASTEXITCODE
