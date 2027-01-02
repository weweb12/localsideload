# Developer-only, credential-free native load stage; no Apple sign-in.
param([string]$Python = 'python')
$ErrorActionPreference = 'Stop'
$package = @(Get-AppxPackage -Name 'AppleInc.AppleDevices' | Where-Object {
    $_.Name -eq 'AppleInc.AppleDevices' -and $_.PublisherId -eq 'nzyj5cx40ttqa' -and
    $_.Architecture -eq 'X64' -and $_.Status -eq 'Ok' -and $_.Version.ToString() -eq '1.1795.14600.0'
})
if ($package.Count -ne 1 -or !$package[0].InstallLocation) {
    throw 'Expected healthy pinned Apple Devices x64 package not available. No DLL loaded.'
}
Write-Host 'LocalSideload | experimental native AuthKitWin loader'
Write-Host 'Disconnect Wi-Fi, Ethernet, tethering and VPN first; remain offline until the command exits.'
Write-Host 'The loader will execute Apple DLL initialization in a separate process, but no account-validation API.'
Write-Host 'The adapter guard is not a security sandbox. No password, verification code or token is requested.'
if ((Read-Host 'Proceed with the offline native load test? Type OFFLINE') -cne 'OFFLINE') {
    Write-Host 'Canceled. No DLL loaded.'
    exit 1
}
& $Python -I -B (Join-Path $PSScriptRoot 'authkitwin_provider.py') --root $package[0].InstallLocation --version $package[0].Version.ToString()
exit $LASTEXITCODE
