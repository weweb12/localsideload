# Read only. No account access, key access, DLL loading or USB identifiers.
$ErrorActionPreference = 'Stop'
Write-Host 'LocalSideload 0.3.1 | Readiness and Apple Devices capability check'
try {
    $apple = Get-AppxPackage -Name AppleInc.AppleDevices | Select-Object -First 1
    if ($apple) { Write-Host "Apple Devices version $($apple.Version)" }
    else { Write-Host 'Apple Devices package not reported for this user.' }
} catch { Write-Host 'Unable to check the Apple Devices package.' }
try {
    $phones = @(Get-PnpDevice -PresentOnly | Where-Object { $_.FriendlyName -match 'Apple iPhone|Apple Mobile Device USB' -and $_.Status -eq 'OK' })
    if ($phones.Count) { Write-Host 'Windows reports a matching iPhone or Apple USB interface.' }
    else {
        $usb = @(Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'USB\VID_05AC&*' })
        if ($usb.Count) { Write-Host 'Apple USB hardware present. Use Apple Devices to confirm the iPhone.' }
        else { Write-Host 'USB scan inconclusive. If Apple Devices shows the iPhone over cable, skip driver troubleshooting.' }
    }
} catch { Write-Host 'USB interface check unavailable. Check the phone in Apple Devices.' }
# Inventory only. Presence of a private Apple DLL does not prove that it can
# authenticate a developer client. Never invoke private functions or alter ACLs.
try {
    if ($apple -and $apple.InstallLocation) {
        $wanted = @('AOSKit.dll','iCloud_main.dll','AuthKitWin.dll','CoreADI.dll','CoreADI64.dll')
        $components = @(Get-ChildItem -LiteralPath $apple.InstallLocation -File -Recurse -Filter '*.dll' -ErrorAction SilentlyContinue |
            Where-Object { $wanted -contains $_.Name })
        foreach ($name in $wanted) {
            $entry = $components | Where-Object Name -eq $name | Select-Object -First 1
            if ($entry) { Write-Host "$name present; version $($entry.VersionInfo.FileVersion)" }
            else { Write-Host "$name not reported" }
        }
        Write-Host 'Component inventory is informational. No authentication API has been verified.'
    }
} catch { Write-Host 'Apple component inventory unavailable. No DLLs were loaded.' }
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
        Write-Host 'Live Personal Team sign-in is still unavailable. Skip the build if you have no matching profile and key.'
    }
} catch { Write-Host 'Certificate store unavailable. No conclusion about signing keys.' }
Write-Host 'A matching profile for this app and iPhone is checked separately. No login or install was attempted.'
