# LocalSideload - GPL-3.0. No telemetry or service other than engine's Apple endpoints.
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Windows.Forms,System.Drawing,System.IO.Compression,System.IO.Compression.FileSystem
Add-Type -TypeDefinition @'
using System;
using System.Diagnostics;
using System.Collections.Concurrent;
using System.Threading;
using System.Text;
public class LocalRunner {
 private static readonly object StartLock = new object();
 public Process Process;
 public readonly ConcurrentQueue<string> Lines = new ConcurrentQueue<string>();
 public volatile bool Done;
 public int ExitCode = -999;
 public void Start(string exe,string args,string work,string ca,string config,string team,string bundle) {
  var info = new ProcessStartInfo(exe,args);
  info.UseShellExecute=false; info.CreateNoWindow=true; info.WorkingDirectory=work;
  info.RedirectStandardOutput=true; info.RedirectStandardError=true; info.RedirectStandardInput=true;
  info.EnvironmentVariables["LOCAL_SIDELOAD_CA"]=ca;
  info.EnvironmentVariables["SSL_CERT_FILE"]=ca;
  info.EnvironmentVariables["SIDELOADER_CONFIG_DIR"]=config;
  info.EnvironmentVariables["LOCAL_SIDELOAD_GUI_PIPE"]="1";
  info.EnvironmentVariables.Remove("LOCAL_SIDELOAD_EXPECTED_TEAM");
  info.EnvironmentVariables.Remove("LOCAL_SIDELOAD_EXPECTED_BUNDLE");
  info.EnvironmentVariables.Remove("SSLKEYLOGFILE");
  foreach(var key in new[]{"OPENSSL_CONF","OPENSSL_MODULES","SSL_CERT_DIR"}) info.EnvironmentVariables.Remove(key);
  foreach(var key in new[]{"HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","http_proxy","https_proxy","all_proxy"}) info.EnvironmentVariables.Remove(key);
  if(!String.IsNullOrEmpty(team)) info.EnvironmentVariables["LOCAL_SIDELOAD_EXPECTED_TEAM"]=team;
  if(!String.IsNullOrEmpty(bundle)) info.EnvironmentVariables["LOCAL_SIDELOAD_EXPECTED_BUNDLE"]=bundle;
  Process = new Process(); Process.StartInfo=info;
  Process.OutputDataReceived += (s,e)=>{if(e.Data!=null && (e.Data.StartsWith("LOCAL_USB|") || e.Data.StartsWith("LOCAL_INPUT|") || e.Data.StartsWith("LOCAL_PROGRESS|") || e.Data.StartsWith("LOCAL_RESULT|") || e.Data.StartsWith("LOCAL_ERROR|") || e.Data.StartsWith("LOCAL_TLS|") || e.Data=="LocalSideload-0.2.4-hardened")) Lines.Enqueue(e.Data);};
  Process.ErrorDataReceived += (s,e)=>{}; // never persist sensitive upstream output
  // Framework constructs and auto-flushes StandardInput inside Start().
  // Keep the console code page unchanged. Only replace the UTF-8 encoding
  // object when it would emit a preamble. Restore it before returning.
  lock(StartLock) {
   var previous = Console.InputEncoding;
   bool change = previous.CodePage == 65001 && previous.GetPreamble().Length != 0;
   try {
    if(change) Console.InputEncoding = new UTF8Encoding(false,true);
    Process.Start();
   } finally {
    if(change) Console.InputEncoding = previous;
   }
  }
  Process.BeginOutputReadLine(); Process.BeginErrorReadLine();
  ThreadPool.QueueUserWorkItem(_=>{try{Process.WaitForExit();ExitCode=Process.ExitCode;}finally{Done=true;}});
 }
 // Write the exact UTF-8 bytes expected by D's readln on every Windows
 // code page. Do not let .NET Framework's console-derived StreamWriter
 // transform account/password bytes. Process.Start itself may already
 // have flushed a UTF-8 BOM; the engine consumes it in a harmless handshake.
 public void Send(string value) {
  if(String.IsNullOrEmpty(value) || value.IndexOfAny(new[]{'\r','\n','\0'}) >= 0)
   throw new ArgumentException("Invalid single-line input.");
  var bytes = new UTF8Encoding(false,true).GetBytes(value+"\r\n");
  try {
   var input = Process.StandardInput.BaseStream;
   input.Write(bytes,0,bytes.Length);
   input.Flush();
  } finally {Array.Clear(bytes,0,bytes.Length);}
 }
 public void SendHandshake(){Send("LocalSideload-input-v1");}
 public void Cancel(){try{if(!Process.HasExited)Process.Kill();}catch{}}
}
'@
$root=Split-Path $PSScriptRoot -Parent
$runtime=Join-Path $root 'runtime'
$engine=Join-Path $runtime 'sideloader.exe'
$local=Join-Path $env:LOCALAPPDATA 'LocalSideload'
New-Item -ItemType Directory -Force -Path $local | Out-Null
$stateFile=Join-Path $local 'installs.json'
$lock=[Threading.Mutex]::new($false,'Local\LocalSideload-User-'+[Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
try{$acquired=$lock.WaitOne(0)}catch [Threading.AbandonedMutexException]{$acquired=$true}
if(!$acquired){[Windows.Forms.MessageBox]::Show('LocalSideload is already running.','LocalSideload')|Out-Null;$lock.Dispose();exit}

$baseCA=Join-Path $runtime 'ca-bundle.crt'
$ca=$baseCA
$curlExe=Join-Path $env:SystemRoot 'System32\curl.exe'
$appleRootPem=Join-Path $local 'apple-root-ca.pem'
$rootCertPath=Join-Path $root 'engine\sideloader\resources\AppleIncRootCertificate.cer'
# Never install a system-wide root. Generate the application trust bundle from the
# original verified CA bundle and the exact official Apple root DER bytes.
function Prepare-AppleTrust {
 $expected='B0B1730ECBC7FF4505142C49F1295E6EDA6BCAED7E2C68C5BE91B5A11001F024'
 $cache=Join-Path $local 'AppleIncRootCertificate.cer'
 if(!(Test-Path -LiteralPath $rootCertPath -PathType Leaf)){throw 'Bundled Apple root certificate missing. Update or restore the repository.'}
 [byte[]]$bytes=[IO.File]::ReadAllBytes($rootCertPath)
 $sha=[Security.Cryptography.SHA256]::Create()
 try{$digest=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','')}finally{$sha.Dispose()}
 if($digest -ne $expected){throw 'Bundled Apple root certificate fingerprint mismatch. Refusing to connect.'}
 # Decode only the exact pinned DER bytes, no certificate-store trust changes.
 $cert=[Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$bytes)
 try{
  if($cert.NotBefore.ToUniversalTime() -gt [DateTime]::UtcNow -or $cert.NotAfter.ToUniversalTime() -lt [DateTime]::UtcNow){throw 'Apple root certificate not valid at current system time.'}
 }finally{$cert.Dispose()}
 $encoded=[Convert]::ToBase64String($bytes,[Base64FormattingOptions]::InsertLineBreaks)
 $pem="-----BEGIN CERTIFICATE-----`r`n$encoded`r`n-----END CERTIFICATE-----`r`n"
 $combined=Join-Path $local 'ca-bundle-apple.pem'
 # The runtime manifest must be checked before this function is invoked.
 [IO.File]::WriteAllBytes($cache,[byte[]]$bytes)
 [IO.File]::WriteAllText($appleRootPem,$pem,[Text.Encoding]::ASCII)
 $base=[IO.File]::ReadAllText($baseCA,[Text.Encoding]::ASCII)
 [IO.File]::WriteAllText($combined,$base.TrimEnd()+"`r`n"+$pem,[Text.Encoding]::ASCII)
 $script:ca=$combined
}

# Normalize JSON arrays before counting. Windows PowerShell 5.1 and PowerShell 7
# emit ConvertFrom-Json results differently; foreach enumerates the parsed value in either.
function Read-JsonRecords([string]$path){
 $raw = Get-Content -Raw -LiteralPath $path -Encoding UTF8
 if([string]::IsNullOrWhiteSpace($raw) -or !$raw.TrimStart().StartsWith('[') -or !$raw.TrimEnd().EndsWith(']')){
  throw 'Expected a JSON array.'
 }
 $parsed = ConvertFrom-Json -InputObject $raw
 foreach($item in $parsed){
  if($null -eq $item){throw 'Invalid null JSON record.'}
  Write-Output $item
 }
}
function Test-Ipa([string]$path){
 if(![IO.File]::Exists($path) -or [IO.Path]::GetExtension($path).ToLower() -ne '.ipa'){throw 'Select a valid .ipa file.'}
 if((Get-Item -LiteralPath $path).Length -gt 2GB){throw 'IPA exceeds the 2 GB input limit.'}
 $z=[IO.Compression.ZipFile]::OpenRead($path)
 try{
  if(@($z.Entries | Where-Object {$_.FullName -match '^Payload/[^/]+\.app/Info\.plist$'}).Count -ne 1){throw 'IPA must contain exactly one main iOS app.'}
  $total=[long]0
  foreach($entry in $z.Entries){$total+=$entry.Length;if($total -gt 12GB){throw 'IPA expands beyond the 12 GB safety limit.'};if($entry.FullName -match '(^|[/\\])\.\.([/\\]|$)|^[/\\]|^[A-Za-z]:'){throw 'Unsafe IPA archive path.'}}
 }finally{$z.Dispose()}
 (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
}
$records=@();$historyValid=$true
if(Test-Path $stateFile){
 try{
  $records=@(Read-JsonRecords $stateFile)
  foreach($r in $records){
   if(!$r -or !$r.IPA -or $r.Hash -notmatch '^[0-9A-Fa-f]{64}$' -or $r.Team -notmatch '^[A-Za-z0-9]{1,32}$' -or $r.Bundle -notmatch '^[A-Za-z0-9.-]+$' -or $r.Device -notmatch '^[0-9A-Fa-f-]+$'){throw 'Invalid history record.'}
   [void][DateTime]::Parse($r.RefreshBy)
  }
 }catch{[Windows.Forms.MessageBox]::Show('Local history is unreadable; installation and refresh are disabled until restored. Do not delete existing apps.','LocalSideload')|Out-Null;$records=@();$historyValid=$false}
}
function Save-Records{
 $tmp=$stateFile+'.tmp'
 ConvertTo-Json -InputObject @($script:records) -Depth 5|Set-Content -LiteralPath $tmp -Encoding UTF8
 Move-Item -LiteralPath $tmp -Destination $stateFile -Force
}
$form=New-Object Windows.Forms.Form
$form.Text='LocalSideload 0.2.4 (401 diagnostic) | Windows to iPhone';$form.Size=New-Object Drawing.Size(850,650);$form.MinimumSize=New-Object Drawing.Size(850,650);$form.StartPosition='CenterScreen';$form.BackColor=[Drawing.Color]::FromArgb(18,25,38);$form.ForeColor=[Drawing.Color]::White;$form.Font=New-Object Drawing.Font('Segoe UI',11)
function Label($text,$x,$y,$w,$h){$c=New-Object Windows.Forms.Label;$c.Text=$text;$c.SetBounds($x,$y,$w,$h);$form.Controls.Add($c);$c}
function Button($text,$x,$y,$w,$h){$c=New-Object Windows.Forms.Button;$c.Text=$text;$c.SetBounds($x,$y,$w,$h);$c.FlatStyle='Flat';$c.BackColor=[Drawing.Color]::FromArgb(37,99,235);$c.ForeColor=[Drawing.Color]::White;$form.Controls.Add($c);$c}
$title=Label 'LocalSideload' 24 18 790 38;$title.Font=New-Object Drawing.Font('Segoe UI Semibold',23)
$sub=Label 'Install and refresh your own iOS apps | Local USB | Apple signing' 25 62 785 28
$setup=Label '' 25 98 560 48
$net=Button 'Check Apple connection' 600 98 205 36
$null=Label '1. Connect and trust your iPhone' 25 150 650 28
$list=New-Object Windows.Forms.ComboBox;$list.DropDownStyle='DropDownList';$list.SetBounds(25,183,560,34);$form.Controls.Add($list)
$scan=Button 'Detect iPhone' 600 180 205 36
$null=Label '2. Select the original IPA' 25 231 650 28
$ipa=New-Object Windows.Forms.TextBox;$ipa.ReadOnly=$true;$ipa.SetBounds(25,265,560,34);$form.Controls.Add($ipa)
$choose=Button 'Browse IPA' 600 261 205 36
$install=Button 'Install IPA' 25 319 245 44
$refresh=Button 'Refresh selected app' 285 319 300 44
$stop=Button 'Cancel' 600 319 205 44;$stop.Enabled=$false
$progress=New-Object Windows.Forms.ProgressBar;$progress.SetBounds(25,382,780,18);$form.Controls.Add($progress)
$status=Label 'Connect a USB data cable, unlock your phone, and tap Trust.' 25 410 780 50
$null=Label 'Installed apps / estimated refresh deadlines' 25 466 780 28
$history=New-Object Windows.Forms.ListBox;$history.SetBounds(25,499,780,93);$form.Controls.Add($history)
function Update-History{
 $history.Items.Clear()
 foreach($r in $script:records){
  $due=[DateTime]::Parse($r.RefreshBy).ToLocalTime()
  [void]$history.Items.Add(('{0}  |  Refresh by {1:g}  |  {2}' -f $r.Bundle,$due,$r.Device))
 }
}
Update-History
$script:runner=$null;$script:operation='';$script:result=$null;$script:installPath='';$script:installHash='';$script:target='';$script:expectedTeam='';$script:expectedBundle='';$script:verified=$false;$script:networkVerified=$false
function Set-Busy([bool]$busy){$scan.Enabled=!$busy -and $script:verified;$net.Enabled=!$busy -and $script:verified;$choose.Enabled=!$busy;$install.Enabled=!$busy -and $script:verified -and $script:networkVerified -and $script:historyValid;$refresh.Enabled=!$busy -and $script:verified -and $script:networkVerified -and $script:historyValid;$stop.Enabled=$busy}
function Quote-Arg([string]$v){if($v.Contains('"')){throw 'Invalid path.'};'"'+$v+'"'}
function Ask-Secret([string]$kind){
 $d=New-Object Windows.Forms.Form;$d.Text='Apple authentication';$d.StartPosition='CenterParent';$d.Size=New-Object Drawing.Size(435,185);$d.FormBorderStyle='FixedDialog';$d.MaximizeBox=$false;$d.MinimizeBox=$false
 $l=New-Object Windows.Forms.Label;$l.SetBounds(15,15,390,32);$l.Text=switch($kind){'account'{'Apple Account email'}'password'{'Apple Account password (not saved)'}default{'Apple verification code (or resend)'}};$d.Controls.Add($l)
 $t=New-Object Windows.Forms.TextBox;$t.SetBounds(15,52,390,30);$t.UseSystemPasswordChar=($kind -ne 'account');$d.Controls.Add($t)
 $b=New-Object Windows.Forms.Button;$b.Text='Continue';$b.SetBounds(210,91,95,30);$b.DialogResult='OK';$d.Controls.Add($b);$d.AcceptButton=$b
 $c=New-Object Windows.Forms.Button;$c.Text='Cancel';$c.SetBounds(310,91,95,30);$c.DialogResult='Cancel';$d.Controls.Add($c);$d.CancelButton=$c
 try{if($d.ShowDialog($form) -eq 'OK' -and $t.Text.Length){return $t.Text};return $null}finally{$t.Clear();$d.Dispose()}
}
function Verify-Runtime {
 $manifest = Join-Path $root 'runtime-manifest.json'
 if(!(Test-Path -LiteralPath $manifest -PathType Leaf)){throw 'Build manifest missing; extract the entire ZIP again.'}
 if(!(Test-Path -LiteralPath $runtime -PathType Container)){throw 'Runtime folder missing; extract the entire ZIP again.'}
 $files = @(Read-JsonRecords $manifest)
 $actual = @(Get-ChildItem -LiteralPath $runtime -File -Force)
 if($files.Count -eq 0){throw 'Runtime manifest is empty.'}
 $seen = @{}
 foreach($f in $files){
  $name = [string]$f.File
  if($name -notmatch '^[A-Za-z0-9_-][A-Za-z0-9_.-]*$' -or $f.Hash -notmatch '^[0-9a-fA-F]{64}$'){throw 'Invalid manifest record.'}
  if($seen.ContainsKey($name)){throw "Duplicate runtime manifest filename: $name"}
  $seen[$name] = $true
  $p = Join-Path $runtime $name
  if(!(Test-Path -LiteralPath $p -PathType Leaf)){throw "Runtime file missing: $name. Extract the entire ZIP again."}
  if((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -ne $f.Hash){throw "Runtime integrity check failed: $name. Extract a fresh copy."}
 }
 foreach($entry in $actual){
  if(!$seen.ContainsKey($entry.Name)){throw "Unexpected runtime file: $($entry.Name). Extract a fresh copy into a new folder."}
 }
 if($files.Count -ne $actual.Count){throw "Runtime manifest mismatch: expected $($files.Count) files, found $($actual.Count)."}
 # Never run the engine if its executable or public CA bundle was omitted from the manifest.
 foreach($required in @('sideloader.exe','ca-bundle.crt','imobiledevice.dll','plist.dll','usbmuxd.dll','libssl-3-x64.dll','libcrypto-3-x64.dll','libssl-1_1-x64.dll','libcrypto-1_1-x64.dll')){
  if(!$seen.ContainsKey($required)){throw "Required runtime manifest entry missing: $required"}
 }
}
function Start-JobLocal($mode,$arguments,$team='',$bundle=''){
 if($script:runner -and !$script:runner.Done){return}
 $script:pipeReady=$false;$script:operation=$mode;$script:result=$null;$script:lastError='';$script:runner=New-Object LocalRunner
 Set-Busy $true
 try{Verify-Runtime}catch{$script:verified=$false;$script:networkVerified=$false;$setup.Text='Runtime verification failed.';$status.Text=$_.Exception.Message;$script:runner=$null;Set-Busy $false;return}
 try{
  $exe=$engine
  if($mode -eq 'network' -or $mode -eq 'install'){Prepare-AppleTrust}
  if($mode -eq 'network'){
   if(!(Test-Path -LiteralPath $curlExe -PathType Leaf)){throw 'Windows curl.exe is missing. Apple TLS test unavailable.'}
   $exe=$curlExe
   $arguments='--disable --noproxy "*" --proto "=https" --tlsv1.2 --connect-timeout 15 --max-time 30 --silent --show-error --output NUL --write-out "LOCAL_TLS|%{http_code}\n" --cacert '+(Quote-Arg $appleRootPem)+' "https://gsa.apple.com/grandslam/GsService2/lookup"'
   $script:tlsHttp=''
  }
  $script:runner.Start($exe,$arguments,$runtime,$ca,$local,$team,$bundle)
 }catch{$status.Text=$_.Exception.Message;$script:runner=$null;if($mode -eq 'network' -or $mode -eq 'install'){$script:networkVerified=$false};Set-Busy $false}
}
function Start-Install($record){
 try{
  if(!$script:historyValid){throw 'Repair local history before continuing.'}
  if($list.SelectedIndex -lt 0){throw 'Detect and select the connected iPhone first.'}
  $script:target=[string]$list.SelectedItem
  $path=$ipa.Text;$team='';$bundle=''
  if($record){
   if($record.Device -ne $script:target){throw 'Recorded device mismatch. Refresh cancelled.'}
   $path=$record.IPA;$team=$record.Team;$bundle=$record.Bundle
  }
  $hash=Test-Ipa $path
  if($record -and $hash -ne $record.Hash){throw 'Original IPA changed. Refresh refused to protect app identity.'}
  if(!(Test-Path (Join-Path $local 'lib\libCoreADI.so')) -or !(Test-Path (Join-Path $local 'lib\libstoreservicescore.so'))){
   $consent=[Windows.Forms.MessageBox]::Show('First signing may download Apple Music authentication libraries directly from Apple. No third-party provisioning server is used. Continue?','First-time setup','YesNo')
   if($consent -ne 'Yes'){return}
  }
  $script:installPath=$path;$script:installHash=$hash;$script:expectedTeam=$team;$script:expectedBundle=$bundle
  $progress.Value=0;$status.Text='Signing and installing. Do not disconnect the iPhone.'
  Start-JobLocal 'install' ('install '+(Quote-Arg $path)+' -i --singlethread --udid '+(Quote-Arg $script:target)) $team $bundle
 }catch{$status.Text=$_.Exception.Message}
}
$choose.Add_Click({$f=New-Object Windows.Forms.OpenFileDialog;$f.Filter='iOS application (*.ipa)|*.ipa';if($f.ShowDialog() -eq 'OK'){try{$null=Test-Ipa $f.FileName;$ipa.Text=$f.FileName;$status.Text='IPA structure checked. Ready to install.'}catch{$status.Text=$_.Exception.Message}};$f.Dispose()})
$net.Add_Click({$script:networkVerified=$false;$status.Text='Checking Apple connection without account credentials...';Start-JobLocal 'network' ''})
$scan.Add_Click({$list.Items.Clear();$status.Text='Detecting USB devices...';Start-JobLocal 'scan' 'usb-list'})
$install.Add_Click({Start-Install $null})
$refresh.Add_Click({if($history.SelectedIndex -lt 0){$status.Text='Select an installed app in the history first.';return};Start-Install $script:records[$history.SelectedIndex]})
$stop.Add_Click({if($script:runner){$script:runner.Cancel();$status.Text='Cancelled. Installation state may need checking on iPhone.'}})
$timer=New-Object Windows.Forms.Timer;$timer.Interval=150
$timer.Add_Tick({
 $r=$script:runner;if(!$r){return}
 $line=''
 while($r.Lines.TryDequeue([ref]$line)){
  if($line -eq 'LocalSideload-0.2.4-hardened'){$script:verified=$true}
  elseif($line -match '^LOCAL_TLS\|([0-9]{3})$'){if($script:operation -eq 'network'){$script:tlsHttp=$Matches[1]}}
  elseif($line.StartsWith('LOCAL_USB|')){[void]$list.Items.Add($line.Substring(10))}
  elseif($line.StartsWith('LOCAL_INPUT|')){
   $timer.Stop()
   try{
    if($script:operation -ne 'install'){throw 'Unexpected input request.'}
    if($line -ceq 'LOCAL_INPUT|handshake' -and !$script:pipeReady){$r.SendHandshake();$script:pipeReady=$true}
    elseif(!$script:pipeReady -or $line -cnotmatch '^LOCAL_INPUT\|(account|password|2fa)\z'){throw 'Unexpected authentication prompt.'}
    else{$answer=Ask-Secret $line.Substring(12);if($answer){$r.Send($answer)}else{$r.Cancel()}}
   }
   catch{$r.Cancel();$status.Text='Could not send authentication input. Operation cancelled.'}
   finally{$answer=$null;$timer.Start()}
  }
  elseif($line.StartsWith('LOCAL_PROGRESS|')){$p=$line.Split('|',3);$progress.Value=[Math]::Max(0,[Math]::Min(100,[int]$p[1]));$status.Text=$p[2]}
  elseif($line.StartsWith('LOCAL_ERROR|')){$script:lastError=($line.Substring(12) -replace '[^A-Za-z0-9_.-]','')}
  elseif($line.StartsWith('LOCAL_RESULT|')){$script:result=$line.Split('|')}
 }
 # The child may emit its final marker between draining and observing Done.
 if(!$r.Done -or !$r.Lines.IsEmpty){return}
 $script:runner=$null;Set-Busy $false
 if($script:operation -eq 'verify'){
  $script:verified=$script:verified -and ($r.ExitCode -eq 0);Set-Busy $false
  if($script:verified){$setup.Text='Engine version and runtime manifest verified.';$status.Text='Click Check Apple connection, then Detect iPhone.'}
  else{$setup.Text='Engine version check failed. Follow BUILD.md; do not use an unpatched binary.'}
 }elseif($script:operation -eq 'network'){
  $script:networkVerified=($r.ExitCode -eq 0 -and @('200','401') -contains $script:tlsHttp);Set-Busy $false
  if($script:networkVerified){$setup.Text='Runtime verified | Apple TLS reachable (Windows curl).';$status.Text="Apple HTTPS passed (HTTP $script:tlsHttp). Select a test IPA. Signing engine still verifies TLS."}
  else{$status.Text="Apple HTTPS check failed (curl $($r.ExitCode); HTTP $script:tlsHttp). Do not enter credentials."}
 }elseif($script:operation -eq 'scan'){
  if($r.ExitCode -ne 0){$list.Items.Clear();$status.Text="USB detection failed (exit $($r.ExitCode); $script:lastError). Check Apple USB drivers/service."}
  elseif($list.Items.Count -gt 0){$list.SelectedIndex=0;$status.Text='Device detected. Select IPA.'}
  else{$status.Text='No USB device detected. Unlock / trust the iPhone; check Apple Mobile Device Service and cable.'}
 }elseif($script:operation -eq 'install'){
  $parts=$script:result
  if($r.ExitCode -eq 0 -and $parts -and $parts.Length -eq 4 -and $parts[3] -eq $script:target -and $parts[1] -match '^[A-Za-z0-9]{1,32}$' -and $parts[2] -match '^[A-Za-z0-9.-]+$' -and (!$script:expectedTeam -or $parts[1] -eq $script:expectedTeam) -and (!$script:expectedBundle -or $parts[2] -eq $script:expectedBundle)){
   $script:records=@($script:records|Where-Object {!($_.Bundle -eq $parts[2] -and $_.Device -eq $parts[3])})
   $script:records+= [pscustomobject]@{Team=$parts[1];Bundle=$parts[2];Device=$parts[3];IPA=$script:installPath;Hash=$script:installHash;RefreshBy=[DateTime]::UtcNow.AddDays(6).ToString('o')}
   try{Save-Records;Update-History}catch{$script:historyValid=$false;Set-Busy $false;$status.Text='Device reported success but history could not be saved. Do not reinstall; contact support.';return};$progress.Value=100;$status.Text='Installation reported complete. Open the app on iPhone and enable Developer Mode if requested.'
  }elseif($script:lastError -like 'Provisioning.Finish.HTTP401*'){
   $status.Text="Apple rejected machine provisioning before sign-in ($script:lastError). Stop and share only this code."
  }else{$status.Text="Installation not confirmed (exit $($r.ExitCode); $script:lastError). Check Apple sign-in/2FA, device trust, signing limits and app compatibility. No app was deliberately uninstalled."}
 }
})
$form.Add_FormClosing({param($sender,$event) if($script:runner -and !$script:runner.Done){if([Windows.Forms.MessageBox]::Show('Cancel the running operation and exit?','LocalSideload','YesNo') -ne 'Yes'){$event.Cancel=$true}else{$script:runner.Cancel()}}})
$timer.Start()
try{if(Test-Path $engine){Start-JobLocal 'verify' 'version'}else{$setup.Text='Source edition: hardened engine not built. Follow BUILD.md before connecting or signing.';Set-Busy $false}}catch{$setup.Text=$_.Exception.Message;Set-Busy $false}
[void]$form.ShowDialog()
$timer.Stop();$form.Dispose();$lock.ReleaseMutex();$lock.Dispose()
