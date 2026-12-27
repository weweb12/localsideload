# Rebuild only the signing executable against the versioned DLL runtime.
# The original runtime hashes must pass before any engine is replaced.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$runtime = Join-Path $root 'runtime'
$source = Join-Path $root 'engine\sideloader'
$requests = Join-Path $root 'engine\requests'
$manifest = Join-Path $root 'runtime-manifest.json'
$raw = Get-Content -Raw -LiteralPath $manifest -Encoding UTF8
$parsed = ConvertFrom-Json -InputObject $raw
$records = @(foreach ($item in $parsed) { $item })
$actual = @(Get-ChildItem -LiteralPath $runtime -File -Force)
if ($records.Count -ne $actual.Count) { throw 'Input runtime manifest count mismatch.' }
foreach ($record in $records) {
    $path = Join-Path $runtime $record.File
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $record.Hash) { throw "Input runtime checksum mismatch: $($record.File)" }
}
foreach ($tool in 'ldc2','dub','git') {
    if (!(Get-Command $tool -ErrorAction SilentlyContinue)) { throw "Missing compiler dependency: $tool" }
}
Push-Location $source
try {
    & dub add-local $requests 2.2.0
    if ($LASTEXITCODE -ne 0) { throw 'Hardened HTTP library registration failed.' }
    $describe = & dub describe --compiler=ldc2 --arch=x86_64
    if ($LASTEXITCODE -ne 0) { throw 'Dependency resolution failed.' }
    $descText = $describe -join "`n"
    $start = $descText.IndexOf('{')
    if ($start -lt 0) { throw 'Missing dependency description.' }
    $json = $descText.Substring($start) | ConvertFrom-Json
    $resolved = @($json.packages | Where-Object {$_.name -eq 'requests'})
    if ($resolved.Count -ne 1 -or ([IO.Path]::GetFullPath($resolved[0].path).TrimEnd('\') -ine [IO.Path]::GetFullPath($requests).TrimEnd('\'))) { throw 'Hardened HTTP dependency not selected.' }
    & dub build --build=release --compiler=ldc2 --arch=x86_64
    if ($LASTEXITCODE -ne 0) { throw 'Signing engine compilation failed.' }
} finally { Pop-Location }
Copy-Item -LiteralPath (Join-Path $source 'bin\sideloader.exe') -Destination (Join-Path $runtime 'sideloader.exe') -Force
Push-Location $runtime
try {
    $version = & .\sideloader.exe version
    if ($LASTEXITCODE -ne 0 -or ($version -join "`n") -notmatch 'LocalSideload-0.2.4-hardened') { throw 'Engine version test failed.' }
    $test = & .\sideloader.exe test-provisioning
    if ($LASTEXITCODE -ne 0 -or ($test -join "`n") -notmatch 'LOCAL_CHECK\|provisioning-tests-ok') { throw 'Native provisioning parser tests failed.' }
    if (($test -join "`n") -notmatch 'LOCAL_CHECK\|endpoint-policy-tests-ok') { throw 'Native endpoint policy tests failed.' }
    Write-Host 'PASS Windows native provisioning parser and endpoint policy tests'
} finally { Pop-Location }
# Only the newly compiled engine changes. Keep every original DLL/CA hash.
foreach ($record in $records) {
    if ($record.File -eq 'sideloader.exe') {
        $record.Hash = (Get-FileHash -LiteralPath (Join-Path $runtime $record.File) -Algorithm SHA256).Hash
    } elseif ((Get-FileHash -LiteralPath (Join-Path $runtime $record.File) -Algorithm SHA256).Hash -ne $record.Hash) {
        throw "Unexpected runtime change: $($record.File)"
    }
}
ConvertTo-Json -InputObject @($records) -Depth 5 | Set-Content -LiteralPath $manifest -Encoding UTF8
$out = Join-Path $root '.build-cache\provisioning-revision'
New-Item -ItemType Directory -Path $out -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $runtime 'sideloader.exe'),$manifest -Destination $out -Force
Write-Host 'Native revision built and tested. No Apple authentication or iPhone install was attempted.'
