$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.IO.Compression.FileSystem
$root = Split-Path $PSScriptRoot -Parent
$folder = Join-Path $root '.build-cache\portable'
if (Test-Path -LiteralPath $folder) { throw 'A local build exists. Close it and move .build-cache\portable to a backup folder first.' }
$pick = New-Object System.Windows.Forms.OpenFileDialog
$pick.Filter = 'LocalSideload build (*.zip)|*.zip'
if ($pick.ShowDialog() -ne 'OK') { return }
$pin = (Read-Host 'Paste the 64 character Archive SHA-256 from your own successful GitHub run').Trim()
if ($pin -notmatch '^[0-9a-f]{64}$') { throw 'Invalid SHA-256.' }
$zip = [IO.File]::OpenRead($pick.FileName)
$stage = Join-Path $root ('.build-cache\import-'+[guid]::NewGuid().ToString('N'))
try {
    if ((Get-FileHash -InputStream $zip -Algorithm SHA256).Hash -ne $pin) { throw 'Archive checksum mismatch.' }
    [IO.Compression.ZipFile]::ExtractToDirectory($pick.FileName,$stage)
    if ((Get-FileHash -LiteralPath "$stage\app\LocalSideload.ps1").Hash -ne (Get-FileHash -LiteralPath "$PSScriptRoot\LocalSideload.ps1").Hash) {
        throw 'Build and checkout have different launchers. Check the branch.'
    }
    & "$stage\app\LocalSideload.ps1" -CheckOnly
    [IO.Directory]::Move($stage,$folder)
} finally {
    $zip.Dispose()
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
}
Write-Host 'Build verified. Opening LocalSideload.'
& "$PSScriptRoot\LocalSideload.ps1"
