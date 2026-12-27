param([string]$OpenSslBin = '', [string]$CaBundle = '', [switch]$Package)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$source=Join-Path $root 'engine\sideloader'
$requests=Join-Path $root 'engine\requests'
$runtime=Join-Path $root 'runtime'
if(-not [Environment]::Is64BitOperatingSystem){throw 'Windows x64 required.'}
foreach($name in 'ldc2','dub','git'){if(-not (Get-Command $name -ErrorAction SilentlyContinue)){throw "Missing build prerequisite: $name. See BUILD.md."}}
if(!$OpenSslBin){if($env:VCPKG_INSTALLATION_ROOT){$OpenSslBin=Join-Path $env:VCPKG_INSTALLATION_ROOT 'installed\x64-windows\bin'}}
if(!$OpenSslBin){throw "Supply -OpenSslBin."}
if(!(Test-Path (Join-Path $OpenSslBin 'libssl-3-x64.dll')) -or !(Test-Path (Join-Path $OpenSslBin 'libcrypto-3-x64.dll'))){throw 'Supply -OpenSslBin with x64 OpenSSL 3 DLLs from a supported build (see BUILD.md).'}
if(!$CaBundle){$CaBundle=Join-Path $root 'build\ca-bundle.crt'}
if(!(Test-Path -LiteralPath $CaBundle)){throw 'Supply a trusted public CA bundle via -CaBundle.'}
$work=Join-Path $root '.build-cache';New-Item -ItemType Directory -Force -Path $work|Out-Null
$zip=Join-Path $work 'device.zip'
if(!(Test-Path $zip)){
 [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
 Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/libimobiledevice-win32/imobiledevice-net/releases/download/v1.3.17/libimobiledevice.1.2.1-r1122-win-x64.zip' -OutFile $zip
}
if((Get-FileHash $zip -Algorithm SHA256).Hash.ToLower() -ne 'd7cb57a71270848c35c3f01006701535aadf6dfb52325863ea368c94a34a2cab'){throw 'Native driver archive checksum mismatch.'}
$native=Join-Path $work 'native';Expand-Archive -LiteralPath $zip -DestinationPath $native -Force
Push-Location $source
try{
 & dub add-local $requests 2.2.0
 if($LASTEXITCODE){throw 'Could not register hardened HTTP library.'}
 $desc=& dub describe --compiler=ldc2 --arch=x86_64
 if($LASTEXITCODE){throw 'Dependency resolution failed.'}
 $descText=$desc -join "`n";$index=$descText.IndexOf('{');if($index -lt 0){throw 'Missing dependency JSON.'};$json=$descText.Substring($index)|ConvertFrom-Json
 $resolved=@($json.packages|Where-Object {$_.name -eq 'requests'})
 if($resolved.Count -ne 1 -or ([IO.Path]::GetFullPath($resolved[0].path).TrimEnd('\') -ine [IO.Path]::GetFullPath($requests).TrimEnd('\'))){throw 'Hardened HTTP library was not selected. Aborting.'}
 & dub build --build=release --compiler=ldc2 --arch=x86_64
 if($LASTEXITCODE){throw 'Engine build failed.'}
}finally{Pop-Location}
New-Item -ItemType Directory -Force -Path $runtime|Out-Null
foreach($name in 'imobiledevice.dll','plist.dll','usbmuxd.dll','libssl-1_1-x64.dll','libcrypto-1_1-x64.dll'){
 Copy-Item (Join-Path $native $name) -Destination $runtime -Force
}
# Use current Microsoft redistributable from the build toolchain, not the older copy in the USB archive.
if($env:VCToolsRedistDir){
 $crt=Get-ChildItem (Join-Path $env:VCToolsRedistDir 'x64') -Directory -Filter 'Microsoft.VC*.CRT'|Select-Object -First 1
 if($crt){Get-ChildItem $crt.FullName -Filter '*.dll'|Copy-Item -Destination $runtime -Force}
}
# Use a supported OpenSSL 3 build for external HTTPS; legacy device DLLs link separately.
Copy-Item (Join-Path $OpenSslBin 'libssl-3-x64.dll'),(Join-Path $OpenSslBin 'libcrypto-3-x64.dll') -Destination $runtime -Force
Copy-Item -LiteralPath $CaBundle -Destination (Join-Path $runtime 'ca-bundle.crt') -Force
Copy-Item (Join-Path $source 'bin\sideloader.exe') (Join-Path $runtime 'sideloader.exe') -Force
Push-Location $runtime
try{
 $version=& .\sideloader.exe version
 if($LASTEXITCODE -ne 0 -or ($version -join "`n") -notmatch 'LocalSideload-0.2.0-hardened'){throw 'Patched engine smoke test failed.'}
}finally{Pop-Location}
Get-ChildItem $runtime -File | Get-FileHash -Algorithm SHA256 | Select-Object Hash,@{n='File';e={Split-Path $_.Path -Leaf}}|ConvertTo-Json|Set-Content (Join-Path $root 'runtime-manifest.json') -Encoding UTF8
if($Package){
 $out=Join-Path $root 'LocalSideload-Windows-x64.zip'
 Compress-Archive -Path @((Join-Path $root 'app'),(Join-Path $root 'engine'),$runtime,(Join-Path $root 'Launch.cmd'),(Join-Path $root 'README.md'),(Join-Path $root 'START-HERE.md'),(Join-Path $root 'BUILD.md'),(Join-Path $root 'SECURITY.md'),(Join-Path $root 'TESTS.md'),(Join-Path $root 'licenses'),(Join-Path $root 'build'),(Join-Path $root 'tests'),(Join-Path $root 'LICENSE'),(Join-Path $root 'runtime-manifest.json')) -DestinationPath $out -Force
}
Write-Host 'Build complete. Physical USB install and refresh still require testing on the target device.'
