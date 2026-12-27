# Regression tests for the PowerShell 5.1/7 JSON collection problem and integrity failures.
$ErrorActionPreference = 'Stop'
$packageRoot = Split-Path $PSScriptRoot -Parent
$source = [IO.File]::ReadAllText((Join-Path $packageRoot 'app/LocalSideload.ps1'))
$errors = $null
$tokens = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors|Out-String)}
foreach($functionName in @('Read-JsonRecords','Verify-Runtime')){
 $node=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $functionName},$true)
 if(!$node){throw "Missing function: $functionName"}
 . ([ScriptBlock]::Create($node.Extent.Text))
}
$root=$packageRoot
$runtime=Join-Path $root 'runtime'
Verify-Runtime
Write-Host 'PASS original runtime manifest and all file hashes.'
$tempRoot=Join-Path ([IO.Path]::GetTempPath()) ('LocalSideload-integrity-'+[Guid]::NewGuid().ToString('N'))
try{
 New-Item -ItemType Directory -Path $tempRoot | Out-Null
 $root=$tempRoot
 $runtime=Join-Path $root 'runtime'
 Copy-Item -LiteralPath (Join-Path $packageRoot 'runtime') -Destination $runtime -Recurse
 $manifest=Join-Path $root 'runtime-manifest.json'
 Copy-Item -LiteralPath (Join-Path $packageRoot 'runtime-manifest.json') -Destination $manifest
 $originalManifest=Get-Content -Raw -LiteralPath $manifest
 $fixture=Join-Path $root 'array.json'
 foreach($case in @(@{Json='[]';Count=0},@{Json='[{"a":1}]';Count=1},@{Json='[{"a":1},{"a":2}]';Count=2})){
  Set-Content -LiteralPath $fixture -Value $case.Json -Encoding UTF8
  if(@(Read-JsonRecords $fixture).Count -ne $case.Count){throw 'JSON array normalization failed'}
 }
 Write-Host 'PASS empty, single and multiple JSON records.'
 function Expect-Failure([string]$pattern){
  $caught=$false
  try{Verify-Runtime}catch{if($_.Exception.Message -notmatch $pattern){throw};$caught=$true}
  if(!$caught){throw "Expected runtime rejection: $pattern"}
 }
 Set-Content -LiteralPath (Join-Path $runtime 'extra.txt') -Value 'extra'
 Expect-Failure 'Unexpected runtime file'
 Remove-Item -LiteralPath (Join-Path $runtime 'extra.txt')
 $target=Join-Path $runtime 'ca-bundle.crt'
 Remove-Item -LiteralPath $target
 Expect-Failure 'Runtime file missing'
 Copy-Item -LiteralPath (Join-Path $packageRoot 'runtime/ca-bundle.crt') -Destination $target
 Add-Content -LiteralPath $target -Value 'tampered'
 Expect-Failure 'Runtime integrity check failed'
 Copy-Item -LiteralPath (Join-Path $packageRoot 'runtime/ca-bundle.crt') -Destination $target -Force
 $entries=@(Read-JsonRecords $manifest)
 ConvertTo-Json -InputObject @($entries + $entries[0]) -Depth 4 | Set-Content -LiteralPath $manifest -Encoding UTF8
 Expect-Failure 'Duplicate runtime manifest filename'
 Set-Content -LiteralPath $manifest -Value $originalManifest -Encoding UTF8
 Verify-Runtime
 Write-Host 'PASS missing, modified, unexpected and duplicate runtime entries rejected.'
}finally{Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue}
