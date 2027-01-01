# Developer-only local build. Network access is never enabled by this script.
# Prepare and review Cargo.lock and the dependency cache separately first.
$ErrorActionPreference = 'Stop'
$manifest = Join-Path $PSScriptRoot 'adi-worker\Cargo.toml'
$lock = Join-Path $PSScriptRoot 'adi-worker\Cargo.lock'
if (!(Test-Path -LiteralPath $lock -PathType Leaf)) {
    throw 'Unreviewed dependency graph. Generate and review Cargo.lock in a developer environment first.'
}
if (!(Get-Command cargo -ErrorAction SilentlyContinue)) { throw 'Rust development toolchain unavailable.' }
& cargo test --manifest-path $manifest --offline --locked
if ($LASTEXITCODE -ne 0) { throw 'Worker unit tests failed.' }
& cargo build --manifest-path $manifest --release --offline --locked
if ($LASTEXITCODE -ne 0) { throw 'Worker build failed.' }
$exe = Join-Path $PSScriptRoot 'adi-worker\target\release\localsideload-adi-worker.exe'
if (!(Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Missing built Windows worker.' }
Get-FileHash -LiteralPath $exe -Algorithm SHA256
