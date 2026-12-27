param([switch]$UiPublished)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location -LiteralPath $root
$cache = Join-Path $root '.build-cache'
$out = Join-Path $cache 'portable'
if (Test-Path -LiteralPath $out) { throw 'Move your earlier .build-cache\portable folder before rebuilding.' }
$runtime = Join-Path $out 'runtime'
New-Item -ItemType Directory -Path $runtime -Force | Out-Null
New-Item -ItemType Directory -Path "$out\app" | Out-Null
$fixture = Join-Path $cache 'Synthetic app.ipa'
& python tests/check.py $fixture
if ($LASTEXITCODE -ne 0) { throw 'Build inputs failed verification.' }
if (!$UiPublished) {
    & dotnet publish app/LocalSideload.csproj -c Release -o .build-cache/ui
    if ($LASTEXITCODE -ne 0) { throw 'UI build failed.' }
}
Push-Location engine\sideloader
try {
    & dub build --build=release --compiler=ldc2 --arch=x86_64
    if ($LASTEXITCODE -ne 0) { throw 'Native build failed.' }
} finally { Pop-Location }
Copy-Item -Path '.\runtime\*' -Destination $runtime
Copy-Item -LiteralPath '.\engine\sideloader\bin\sideloader.exe','.\.build-cache\ui\LocalSideload.exe' -Destination $runtime
Copy-Item -LiteralPath '.\Launch.cmd','.\LICENSE','.\START-HERE.md','.\SECURITY.md' -Destination $out
Copy-Item -LiteralPath '.\licenses' -Destination $out -Recurse
Copy-Item -LiteralPath '.\app\LocalSideload.ps1' -Destination "$out\app"
$records = @(Get-ChildItem -LiteralPath $runtime -File | Sort-Object Name | ForEach-Object {
    [pscustomobject]@{File=$_.Name;Hash=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash}
})
ConvertTo-Json -InputObject $records | Set-Content -LiteralPath "$out\runtime-manifest.json" -Encoding UTF8
& "$out\app\LocalSideload.ps1" -CheckOnly
$original = (Get-FileHash -LiteralPath $fixture).Hash
$proc = Start-Process -FilePath "$runtime\LocalSideload.exe" -ArgumentList ('"'+$fixture+'"') -WorkingDirectory $runtime -PassThru
if (!$proc.WaitForExit(120000)) { $proc.Kill(); throw 'Signing test timed out.' }
if ($proc.ExitCode -ne 0) { throw "Offline signing test failed with code $($proc.ExitCode)." }
if ((Get-FileHash -LiteralPath $fixture).Hash -ne $original) { throw 'Input IPA changed.' }
Write-Host 'PASS profile rejection, two local signatures, pre-signed routing, unchanged source IPA. No device or account used.'
