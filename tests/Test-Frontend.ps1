$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
foreach($file in Get-ChildItem $root -Filter *.ps1 -Recurse){
 $t=$null;$e=$null;[System.Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$t,[ref]$e)>$null
 if($e.Count){throw ($e|Out-String)}
 Write-Host "PASS parser: $($file.Name)"
}
Add-Type -AssemblyName System.IO.Compression,System.IO.Compression.FileSystem
$source=[IO.File]::ReadAllText((Join-Path $root 'app/LocalSideload.ps1'))
$ast=[System.Management.Automation.Language.Parser]::ParseInput($source,[ref]$null,[ref]$null)
$str=$ast.Find({param($node) $node -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $node.Value.Contains('public class LocalRunner')},$true)
Add-Type -TypeDefinition $str.Value
Write-Host 'PASS C# process bridge compilation'
$f=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-Ipa'},$true)
. ([ScriptBlock]::Create($f.Extent.Text))
$dir=Join-Path ([IO.Path]::GetTempPath()) ('localsideload-test-'+[Guid]::NewGuid());New-Item -ItemType Directory $dir|Out-Null
function New-FakeIPA($path,$entries){
 $zip=[IO.Compression.ZipFile]::Open($path,[IO.Compression.ZipArchiveMode]::Create)
 try{foreach($name in $entries){$entry=$zip.CreateEntry($name);$stream=$entry.Open();try{$stream.WriteByte(32)}finally{$stream.Dispose()}}}finally{$zip.Dispose()}
}
try{
 $valid=Join-Path $dir 'valid.ipa';New-FakeIPA $valid @('Payload/Test.app/Info.plist','Payload/Test.app/Test')
 if((Test-Ipa $valid).Length -ne 64){throw 'Valid IPA hash missing'}
 Write-Host 'PASS valid IPA structure and SHA256'
 foreach($case in @(
 @{Name='noapp';Entries=@('something.txt')},
 @{Name='traversal';Entries=@('Payload/Test.app/Info.plist','../outside.txt')},
 @{Name='multiapp';Entries=@('Payload/One.app/Info.plist','Payload/Two.app/Info.plist')})){
  $path=Join-Path $dir ($case.Name+'.ipa');New-FakeIPA $path $case.Entries
  $failed=$false;try{Test-Ipa $path|Out-Null}catch{$failed=$true}
  if(!$failed){throw "Invalid IPA accepted: $($case.Name)"}
  Write-Host "PASS invalid IPA rejected: $($case.Name)"
 }
 # Mock the protocol; no real credentials or network requests.
 $shell=if($IsWindows -or $env:OS -eq 'Windows_NT'){'powershell.exe'}else{(Get-Command pwsh).Source}
 $fixture=Join-Path $dir 'mock.ps1'
 @'
Write-Output 'LOCAL_INPUT|password'
$v=[Console]::ReadLine()
if($v -ne 'fixture-only'){exit 2}
Write-Output 'raw secret-looking log - must not reach UI'
Write-Output 'LOCAL_RESULT|TESTTEAM|org.test.app.TESTTEAM|testdevice'
exit 0
'@ | Set-Content $fixture
 $session=New-Object LocalRunner
 $session.Start($shell,('-NoProfile -ExecutionPolicy Bypass -File "'+$fixture+'"'),$dir,'fixture-ca',$dir,'TESTTEAM','org.test.app.TESTTEAM')
 $deadline=[DateTime]::UtcNow.AddSeconds(10);$line='';$prompt=$false;$result=$false
 while([DateTime]::UtcNow -lt $deadline){
  while($session.Lines.TryDequeue([ref]$line)){
   if($line -eq 'LOCAL_INPUT|password'){$prompt=$true;$session.Send('fixture-only')}
   elseif($line.StartsWith('LOCAL_RESULT|')){$result=$true}
   else{throw "Unexpected output entered GUI: $line"}
  }
  if($session.Done -and $session.Lines.IsEmpty){break}
  Start-Sleep -Milliseconds 20
 }
 if(!$prompt -or !$result -or !$session.Done -or $session.ExitCode -ne 0){$session.Cancel();throw 'Mock engine failed'}
 Write-Host 'PASS interactive prompt, output filtering, success marker and exit code'
}finally{Remove-Item -LiteralPath $dir -Recurse -Force}
