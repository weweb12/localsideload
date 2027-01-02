# Local package capability inventory; never signs in, loads DLLs, or downloads.
param([string]$Python='python')
$ErrorActionPreference = 'Stop'
$arguments = @()
foreach ($name in @('AppleInc.AppleDevices','AppleInc.iTunes')) {
    $items = @(Get-AppxPackage -Name $name | Where-Object {
        $_.Name -eq $name -and $_.PublisherId -eq 'nzyj5cx40ttqa' -and $_.Architecture -eq 'X64' -and $_.Status -eq 'Ok'
    })
    if ($items.Count -ne 1 -or !$items[0].InstallLocation) {
        Write-Host "$name : one healthy Apple x64 package not available; skipped."
        continue
    }
    $arguments += @('--package',$name,$items[0].Version.ToString(),$items[0].InstallLocation)
}
if ($arguments.Count -eq 0) { throw 'No eligible Apple package present. No permissions changed.' }
& $Python -B (Join-Path $PSScriptRoot 'native_provider_probe.py') @arguments
exit $LASTEXITCODE
