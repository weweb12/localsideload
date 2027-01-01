# Developer-only local build. Network access is never enabled by this script.
# Prepare and review Cargo.lock and the dependency cache separately first.
$ErrorActionPreference = 'Stop'
$manifest = Join-Path $PSScriptRoot 'adi-worker\Cargo.toml'
$lock = Join-Path $PSScriptRoot 'adi-worker\Cargo.lock'
if (!(Test-Path -LiteralPath $lock -PathType Leaf)) {
    throw 'Unreviewed dependency graph. Generate and review Cargo.lock in a developer environment first.'
}
$expected = '1A5205E14959EB76832FB381E45771C7160DCAF425A7E9C61997B4A625513444'
if ((Get-FileHash -LiteralPath $lock -Algorithm SHA256).Hash -ne $expected) {
    throw 'Dependency lock does not match the reviewed file. Do not build until reviewed.'
}
$toolchain = '+1.100.1-x86_64-pc-windows-msvc'
if (!(Get-Command cargo -ErrorAction SilentlyContinue)) { throw 'Rust development toolchain unavailable.' }
& cargo $toolchain test --manifest-path $manifest --offline --locked
if ($LASTEXITCODE -ne 0) { throw 'Worker unit tests failed.' }
& cargo $toolchain build --manifest-path $manifest --release --offline --locked
if ($LASTEXITCODE -ne 0) { throw 'Worker build failed.' }
$exe = Join-Path $PSScriptRoot 'adi-worker\target\release\localsideload-adi-worker.exe'
if (!(Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Missing built Windows worker.' }
Get-FileHash -LiteralPath $exe -Algorithm SHA256
