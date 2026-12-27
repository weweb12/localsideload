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
 # Test a real console executable rather than Windows PowerShell's own
 # redirected console semantics. No real credentials or network requests.
 $fixture=Join-Path $dir 'mock-engine.exe'
 $fixtureSource=Join-Path $dir 'mock-engine.cs'
 @'
using System;
using System.IO;
using System.Text;
public static class MockEngine {
 // Inspect the actual wire bytes, including first-line BOM and CRLF.
 static bool Match(Stream input,string expected) {
  byte[] bytes = new UTF8Encoding(false,true).GetBytes(expected+"\r\n");
  foreach(byte b in bytes) if(input.ReadByte()!=b) return false;
  return true;
 }
 public static int Main() {
  var input=Console.OpenStandardInput();
  Console.WriteLine("LOCAL_INPUT|account"); Console.Out.Flush();
  if (!Match(input,"fixture-only")) return 2;
  Console.WriteLine("LOCAL_INPUT|password"); Console.Out.Flush();
  if (!Match(input,"fixture-\u00e9")) return 3;
  Console.WriteLine("LOCAL_INPUT|2fa"); Console.Out.Flush();
  if (!Match(input,"123456")) return 4;
  Console.WriteLine("raw secret-looking log - must not reach UI");
  Console.Error.WriteLine("raw synthetic stderr - must not reach UI");
  Console.WriteLine("LOCAL_RESULT|TESTTEAM|org.test.app.TESTTEAM|testdevice");
  Console.Out.Flush();
  return 0;
 }
}
'@ | Set-Content -LiteralPath $fixtureSource -Encoding UTF8
 $csc=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
 if(!(Test-Path -LiteralPath $csc -PathType Leaf)){throw 'Windows .NET Framework C# compiler unavailable.'}
 & $csc /nologo /target:exe ("/out:$fixture") $fixtureSource
 if($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $fixture -PathType Leaf)){throw 'Mock console executable compilation failed.'}
 $session=New-Object LocalRunner
 $session.Start($fixture,'',$dir,'fixture-ca',$dir,'TESTTEAM','org.test.app.TESTTEAM')
 $deadline=[DateTime]::UtcNow.AddSeconds(10);$line='';$prompts=0;$result=$false
 while([DateTime]::UtcNow -lt $deadline){
  while($session.Lines.TryDequeue([ref]$line)){
   if($line -eq 'LOCAL_INPUT|account' -and $prompts -eq 0){$prompts++;$session.Send('fixture-only')}
   elseif($line -eq 'LOCAL_INPUT|password' -and $prompts -eq 1){$prompts++;$session.Send(('fixture-'+[char]0x00E9))}
   elseif($line -eq 'LOCAL_INPUT|2fa' -and $prompts -eq 2){$prompts++;$session.Send('123456')}
   elseif($line.StartsWith('LOCAL_RESULT|')){$result=$true}
   else{throw "Unexpected output entered GUI: $line"}
  }
  if($session.Done -and $session.Lines.IsEmpty){break}
  Start-Sleep -Milliseconds 20
 }
 if($prompts -ne 3 -or !$result -or !$session.Done -or $session.ExitCode -ne 0){$session.Cancel();throw "Mock engine failed: prompts=$prompts, result=$result, done=$($session.Done), exit=$($session.ExitCode)"}
 Write-Host 'PASS three interactive prompts, exact BOM-free UTF-8 input, output filtering, success marker and exit code'
}finally{Remove-Item -LiteralPath $dir -Recurse -Force}
