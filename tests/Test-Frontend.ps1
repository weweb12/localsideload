param([string]$NativeEngine = '')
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
 $session=$null
 $arguments=''
 if($NativeEngine){
  $fixture=(Resolve-Path -LiteralPath $NativeEngine).Path
  $working=Split-Path $fixture -Parent
  $arguments='test-input'
 }else{
 $working=$dir
 $fixture=Join-Path $dir 'mock-engine.exe'
 $fixtureSource=Join-Path $dir 'mock-engine.cs'
 @'
using System;
using System.IO;
using System.Text;
public static class MockEngine {
 // Inspect the actual wire bytes, including first-line BOM and CRLF.
 static bool Mismatch(int offset,int actual) {
  // Synthetic fixture only. Report byte position and value, never real data.
  Console.WriteLine("LOCAL_ERROR|FixtureMismatch."+offset+"."+actual); Console.Out.Flush();
  return false;
 }
 static bool Match(Stream input,string expected,bool handshake=false) {
  byte[] bytes = new UTF8Encoding(false,true).GetBytes(expected+"\r\n");
  int first = input.ReadByte();
  // The harmless first line is the ONLY line permitted to have a UTF-8 BOM.
  if(handshake && first==0xEF) {
   int second=input.ReadByte(); if(second!=0xBB) return Mismatch(1,second);
   int third=input.ReadByte(); if(third!=0xBF) return Mismatch(2,third);
   first=input.ReadByte();
  }
  if(first!=bytes[0]) return Mismatch(0,first);
  for(int i=1;i<bytes.Length;i++) {
   int actual=input.ReadByte(); if(actual!=bytes[i]) return Mismatch(i,actual);
  }
  return true;
 }
 public static int Main() {
  var input=Console.OpenStandardInput();
  Console.WriteLine("LOCAL_INPUT|handshake"); Console.Out.Flush();
  if (!Match(input,"LocalSideload-input-v1",true)) return 2;
  Console.WriteLine("LOCAL_INPUT|account"); Console.Out.Flush();
  if (!Match(input,"fixture-only")) return 3;
  Console.WriteLine("LOCAL_INPUT|password"); Console.Out.Flush();
  if (!Match(input,"fixture-\u00e9")) return 4;
  Console.WriteLine("LOCAL_INPUT|2fa"); Console.Out.Flush();
  if (!Match(input,"123456")) return 5;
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
 }
 $session=New-Object LocalRunner
 # Force the relevant Framework configuration on CI. Restore it even on failure.
 $savedEncoding=[Console]::InputEncoding
 $changedEncoding=$false
 try {
  if($env:GITHUB_ACTIONS -eq 'true' -and $savedEncoding.CodePage -ne 65001){
   try{[Console]::InputEncoding=[Text.UTF8Encoding]::new($true);$changedEncoding=$true}
   catch [System.IO.IOException]{Write-Host 'Detached console, testing inherited encoding.'}
  }
  $before=[Console]::InputEncoding
  $session.Start($fixture,$arguments,$working,'fixture-ca',$dir,'TESTTEAM','org.test.app.TESTTEAM')
  $after=[Console]::InputEncoding
  if($before.CodePage -ne $after.CodePage -or $before.GetPreamble().Length -ne $after.GetPreamble().Length){throw 'Console encoding not restored'}
  $prefix=$session.Process.StandardInput.Encoding.GetPreamble().Length
  Write-Host "Input code page $($before.CodePage), parent prefix bytes $($before.GetPreamble().Length), pipe prefix bytes $prefix"
  if($before.CodePage -eq 65001 -and $prefix -ne 0){throw 'Unexpected UTF-8 preamble in child writer'}
 }finally{
  if($changedEncoding){[Console]::InputEncoding=$savedEncoding}
 }
 $deadline=[DateTime]::UtcNow.AddSeconds(15);$line='';$prompts=0;$result=$false
 while([DateTime]::UtcNow -lt $deadline){
  while($session.Lines.TryDequeue([ref]$line)){
   if($line -eq 'LOCAL_INPUT|handshake' -and $prompts -eq 0){$prompts++;$session.SendHandshake()}
   elseif($line -eq 'LOCAL_INPUT|account' -and $prompts -eq 1){$prompts++;$session.Send('fixture-only')}
   elseif($line -eq 'LOCAL_INPUT|password' -and $prompts -eq 2){$prompts++;$session.Send(('fixture-'+[char]0x00E9))}
   elseif($line -eq 'LOCAL_INPUT|2fa' -and $prompts -eq 3){$prompts++;$session.Send('123456')}
   elseif($line -ceq 'LOCAL_RESULT|TESTTEAM|org.test.app.TESTTEAM|testdevice' -and $prompts -eq 4 -and !$result){$result=$true}
   else{throw "Unexpected output entered GUI: $line"}
  }
  if($session.Done -and $session.Lines.IsEmpty){break}
  Start-Sleep -Milliseconds 20
 }
 if($prompts -ne 4 -or !$result -or !$session.Done -or $session.ExitCode -ne 0){$session.Cancel();throw "Input pipe fixture failed: prompts=$prompts, result=$result, done=$($session.Done), exit=$($session.ExitCode)"}
 $kind=if($NativeEngine){'native engine'}else{'mock console engine'}
 Write-Host "PASS $kind handshake, three credential prompts, UTF-8, output filtering, result and exit code"
}finally{
 if($session){
  $session.Cancel()
  if($session.Process){$null=$session.Process.WaitForExit(3000)}
 }
 Remove-Item -LiteralPath $dir -Recurse -Force
}
