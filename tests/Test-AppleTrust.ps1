# Run locally with the pinned Apple root bundled in the repository.
$ErrorActionPreference='Stop'
$packageRoot=Split-Path $PSScriptRoot -Parent
$source=[IO.File]::ReadAllText((Join-Path $packageRoot 'app/LocalSideload.ps1'))
$t=$null;$e=$null
$ast=[System.Management.Automation.Language.Parser]::ParseInput($source,[ref]$t,[ref]$e)
if($e.Count){throw ($e|Out-String)}
$fn=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Prepare-AppleTrust'},$true)
. ([ScriptBlock]::Create($fn.Extent.Text))
$baseCA=Join-Path $packageRoot 'runtime/ca-bundle.crt'
$rootCertPath=Join-Path $packageRoot 'engine/sideloader/resources/AppleIncRootCertificate.cer'
$local=Join-Path ([IO.Path]::GetTempPath()) ('localsideload-certtest-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $local | Out-Null
$appleRootPem=Join-Path $local 'apple-root-ca.pem'

try{
 Prepare-AppleTrust
 if(!(Test-Path -LiteralPath $ca)){throw 'Combined bundle missing'}
 $cache=Join-Path $local 'AppleIncRootCertificate.cer'
 if((Get-FileHash $cache -Algorithm SHA256).Hash -ne 'B0B1730ECBC7FF4505142C49F1295E6EDA6BCAED7E2C68C5BE91B5A11001F024'){throw 'Wrong certificate cached'}
 $pem=[IO.File]::ReadAllText($appleRootPem)
 $encoded=$pem.Replace('-----BEGIN CERTIFICATE-----','').Replace('-----END CERTIFICATE-----','')
 $decoded=[Convert]::FromBase64String($encoded)
 $decodedPath=Join-Path $local 'decoded.cer'
 [IO.File]::WriteAllBytes($decodedPath,$decoded)
 if((Get-FileHash $decodedPath -Algorithm SHA256).Hash -ne 'B0B1730ECBC7FF4505142C49F1295E6EDA6BCAED7E2C68C5BE91B5A11001F024'){throw 'PEM conversion changed certificate'}
 $combined=[IO.File]::ReadAllText($ca)
 if(!$combined.StartsWith(([IO.File]::ReadAllText($baseCA)).TrimEnd()) -or !$combined.EndsWith($pem)){throw 'Incorrect combined trust bundle'}
 Write-Host 'PASS exact Apple root and combined bundle.'
 # Direct the function at a corrupted fixture, leaving the bundled root untouched.
 $rootCertPath=Join-Path $local 'corrupted.cer'
 [IO.File]::WriteAllText($rootCertPath,'corrupted')
 $rejected=$false
 try{Prepare-AppleTrust}catch{if($_.Exception.Message -notmatch 'fingerprint mismatch'){throw};$rejected=$true}
 if(!$rejected){throw 'Corrupted certificate accepted'}
 Write-Host 'PASS altered root rejected.'
}finally{Remove-Item -LiteralPath $local -Recurse -Force}
