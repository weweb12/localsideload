param([switch]$CheckOnly)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$runtime = Join-Path $root 'runtime'
if (!(Test-Path -LiteralPath "$runtime\LocalSideload.exe")) {
    if (!$CheckOnly -and (Test-Path -LiteralPath "$root\.build-cache\portable\app\LocalSideload.ps1")) {
        & "$root\.build-cache\portable\app\LocalSideload.ps1"
        return
    }
    throw 'This is the source branch. Run Import-Build.cmd after the manual build, or see BUILD.md.'
}
$manifest = Get-Content -LiteralPath "$root\runtime-manifest.json" -Raw -Encoding UTF8 | ConvertFrom-Json
$required = @('LocalSideload.exe','sideloader.exe','imobiledevice.dll','usbmuxd.dll','plist.dll','libcrypto-1_1-x64.dll','libssl-1_1-x64.dll','ca-bundle.crt','libcrypto-3-x64.dll','libssl-3-x64.dll')
$files = @(Get-ChildItem -LiteralPath $runtime -Force)
if ($files.Count -ne $required.Count -or $manifest.Count -ne $required.Count) { throw 'Unexpected runtime contents.' }
foreach ($name in $required) {
    $match = @($manifest | Where-Object { $_.File -eq $name })
    if ($match.Count -ne 1 -or (Get-FileHash -LiteralPath "$runtime\$name" -Algorithm SHA256).Hash -ne $match[0].Hash) {
        throw "Runtime integrity failure for $name"
    }
}
if ($CheckOnly) { return }
$env:LS_APPLE_VERSION = $null
try {
    $package = Get-AppxPackage -Name AppleInc.AppleDevices -ErrorAction Stop | Select-Object -First 1
    if ($package) { $env:LS_APPLE_VERSION = $package.Version.ToString() }
} catch {}
Start-Process -FilePath "$runtime\LocalSideload.exe" -WorkingDirectory $runtime
