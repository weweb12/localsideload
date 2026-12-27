# Read only. No package files, private keys, certificate names or USB identifiers are printed.
$ErrorActionPreference = 'Stop'
Write-Host 'LocalSideload 0.3.1 | Local readiness check'
try {
    $apple = Get-AppxPackage -Name AppleInc.AppleDevices | Select-Object -First 1
    if ($apple) { Write-Host "Apple Devices version $($apple.Version)" }
    else { Write-Host 'Apple Devices package not reported for this user.' }
} catch { Write-Host 'Unable to check the Apple Devices package.' }
try {
    $phones = @(Get-PnpDevice -PresentOnly | Where-Object { $_.FriendlyName -match 'Apple iPhone|Apple Mobile Device USB' -and $_.Status -eq 'OK' })
    Write-Host "Windows sees an Apple phone or USB interface = $($phones.Count -gt 0)"
} catch { Write-Host 'USB interface check unavailable. Check the phone in Apple Devices.' }
try {
    $now = Get-Date
    $identities = @(Get-ChildItem Cert:\CurrentUser\My | Where-Object {
        $_.Subject -match '(^|,\s*)CN="?((Apple Development)|(iPhone Developer)):' -and
        $_.Issuer -match 'Apple Worldwide Developer Relations' -and
        $_.NotBefore -le $now -and $_.NotAfter -gt $now -and $_.HasPrivateKey
    })
    Write-Host "Possible current Apple development keys in Windows Personal = $($identities.Count)"
    if (!$identities.Count) {
        Write-Host 'For an unsigned IPA you still need an existing .p12 or .pfx and a matching Apple profile.'
        Write-Host 'If you have neither, skip the build for now. It cannot create them.'
    }
} catch { Write-Host 'Certificate store unavailable. No conclusion about signing keys.' }
Write-Host 'A matching profile for this app and iPhone is checked separately. No login or install was attempted.'
