# Modern Apple Devices and iTunes static capability inventory. Windows PowerShell 5.1.
# Reads packaged binaries as files only. Does NOT load DLLs, invoke Apple APIs,
# read account credentials/keys, perform authentication, change ACLs, or use a network.
param([switch]$DevicesOnly, [switch]$SelfTestOnly)
$ErrorActionPreference = 'Stop'

function Get-PeInfo([string]$Path, [byte[]]$Fixture, [switch]$SkipExportNames) {
    if ($null -eq $Fixture) {
        $length = (Get-Item -LiteralPath $Path).Length
        if ($length -gt 268435456) { throw 'PE exceeds 256 MiB inventory limit' }
        $b = [IO.File]::ReadAllBytes($Path)
    } else { $b = $Fixture }
    if ($b.Length -lt 64) { throw 'Truncated PE' }
    function U16([long]$o) {
        if ($o -lt 0 -or $o -gt $b.LongLength - 2) { throw 'Invalid PE bounds' }
        [BitConverter]::ToUInt16($b, [int]$o)
    }
    function U32([long]$o) {
        if ($o -lt 0 -or $o -gt $b.LongLength - 4) { throw 'Invalid PE bounds' }
        [BitConverter]::ToUInt32($b, [int]$o)
    }
    if ((U16 0) -ne 0x5a4d) { throw 'Not a PE image' }
    $pe = [long](U32 60)
    if ((U32 $pe) -ne 0x4550) { throw 'Invalid PE signature' }
    $machine = U16 ($pe + 4)
    $architecture = switch ($machine) {
        0x014c { 'x86' }
        0x8664 { 'x64' }
        0xAA64 { 'ARM64' }
        default { 'other' }
    }
    $sections = U16 ($pe + 6)
    $optSize = U16 ($pe + 20)
    if ($sections -lt 1 -or $sections -gt 96) { throw 'Invalid sections' }
    $opt = $pe + 24
    $magic = U16 $opt
    if ($magic -eq 0x10b) { $dirOffset=96; $countOffset=92 }
    elseif ($magic -eq 0x20b) { $dirOffset=112; $countOffset=108 }
    else { throw 'Unknown optional header' }
    if ($optSize -lt $dirOffset + 8) { throw 'Invalid optional header' }
    $sectionBase = $opt + $optSize
    $sizeHeaders = U32 ($opt + 60)
    function RvaOffset([long]$rva, [long]$size) {
        if ($rva -le 0 -or $size -le 0) { throw 'Invalid RVA' }
        if ($rva -lt $sizeHeaders -and $rva + $size -le $sizeHeaders -and $rva + $size -le $b.LongLength) { return $rva }
        for ($j=0; $j -lt $sections; $j++) {
            $s = $sectionBase + 40*$j
            $vr = [long](U32 ($s+12))
            $rawSize = [long](U32 ($s+16))
            $raw = [long](U32 ($s+20))
            $delta = $rva-$vr
            if ($delta -ge 0 -and $delta + $size -le $rawSize) {
                $o = $raw+$delta
                if ($o -lt 0 -or $o+$size -gt $b.LongLength) { throw 'Invalid section range' }
                return $o
            }
        }
        throw 'Unmapped RVA'
    }
    function ReadPeAscii([long]$rva) {
        $p = RvaOffset $rva 1
        $len = 0
        while ($len -lt 512 -and ($p+$len) -lt $b.LongLength -and $b[$p+$len] -ne 0) { $len++ }
        if ($len -eq 512 -or $p+$len -ge $b.LongLength) { throw 'Invalid PE string' }
        if ((RvaOffset $rva ($len+1)) -ne $p) { throw 'Invalid PE string range' }
        $value = [Text.Encoding]::ASCII.GetString($b,[int]$p,$len)
        if ($value -notmatch '^[ -~]+$') { throw 'Invalid PE string encoding' }
        return $value
    }
    $exports = New-Object 'System.Collections.Generic.List[string]'
    $matched = New-Object 'System.Collections.Generic.List[string]'
    [long]$numberFunctions=0
    [long]$numberNames=0
    if ((U32 ($opt + $countOffset)) -gt 0) {
        $exp = U32 ($opt + $dirOffset)
        if ($exp -ne 0) {
            $e = RvaOffset $exp 40
            $numberFunctions = U32 ($e+20)
            $numberNames = U32 ($e+24)
            if ($numberNames -gt 100000) { throw 'Invalid export count' }
            if ($numberNames -gt 0 -and -not $SkipExportNames) {
                $table = RvaOffset (U32 ($e+32)) ($numberNames*4)
                for ($k=0; $k -lt $numberNames; $k++) {
                    $nameRva=U32 ($table+4*$k)
                    $name = ReadPeAscii $nameRva
                    if ($numberNames -le 120) { $exports.Add($name) }
                    if ($name -match '(?i)auth|anisette|adi|provision|account|token|otp|machine|device|login|sign|grandslam|session|store|aos|itunes|saps') { $matched.Add($name) }
                }
            }
        }
    }
    $imports = New-Object 'System.Collections.Generic.List[string]'
    if ($optSize -ge $dirOffset+16 -and (U32 ($opt+$countOffset)) -gt 1) {
        $importRva = [long](U32 ($opt+$dirOffset+8))
        $importSize = [long](U32 ($opt+$dirOffset+12))
        if ($importRva -ne 0 -and $importSize -ge 20) {
            $maxDescriptors = [Math]::Min(512,[Math]::Floor($importSize/20))
            for ($i=0; $i -lt $maxDescriptors; $i++) {
                $d = RvaOffset ($importRva+20*$i) 20
                $nameRva = U32 ($d+12)
                if ($nameRva -eq 0) { break }
                $imports.Add((ReadPeAscii $nameRva))
            }
        }
    }
    [pscustomobject]@{
        Architecture=$architecture
        NamedExports=$numberNames
        TotalExports=$numberFunctions
        Names=@($exports|Sort-Object -Unique)
        Matches=@($matched|Sort-Object -Unique)
        Imports=@($imports|Sort-Object -Unique)
    }
}
# Synthetic in-memory PE metadata fixture: no executable instructions, no DLL
# loading, files or network. Exercises x64 exports, imports and rejection.
function Test-PeParser {
    [byte[]]$fixture = New-Object byte[] 1024
    function Put16([int]$at,[UInt16]$v) { [BitConverter]::GetBytes($v).CopyTo($fixture,$at) }
    function Put32([int]$at,[UInt32]$v) { [BitConverter]::GetBytes($v).CopyTo($fixture,$at) }
    Put16 0 0x5a4d
    Put32 60 0x80
    Put32 0x80 0x4550
    Put16 0x84 0x8664
    Put16 0x86 1
    Put16 0x94 240
    Put16 0x98 0x20b
    Put32 (0x98+60) 512
    Put32 (0x98+108) 16
    Put32 (0x98+112) 0x1000
    Put32 (0x98+116) 40
    Put32 (0x98+120) 0x1100
    Put32 (0x98+124) 40
    $sec = 0x98+240
    Put32 ($sec+12) 0x1000
    Put32 ($sec+16) 512
    Put32 ($sec+20) 512
    Put32 (512+20) 1
    Put32 (512+24) 1
    Put32 (512+32) 0x1050
    Put32 0x250 0x1060
    [Text.Encoding]::ASCII.GetBytes('ExampleAuth').CopyTo($fixture,0x260)
    Put32 (0x300+12) 0x1150
    [Text.Encoding]::ASCII.GetBytes('ExampleLibrary.dll').CopyTo($fixture,0x350)
    $result=Get-PeInfo -Fixture $fixture
    if ($result.Architecture -ne 'x64' -or $result.NamedExports -ne 1 -or
        $result.Names.Count -ne 1 -or $result.Names[0] -ne 'ExampleAuth' -or
        $result.Imports.Count -ne 1 -or $result.Imports[0] -ne 'ExampleLibrary.dll') {
        throw 'PE inventory self-test failed'
    }
    $fixture[0]=0
    $rejected=$false
    try { $null=Get-PeInfo -Fixture $fixture } catch { $rejected=$true }
    if (-not $rejected) { throw 'Invalid PE was not rejected' }
    Write-Host 'PASS: in-memory PE export/import and invalid-header self-test'
}
Test-PeParser
if ($SelfTestOnly) { return }
# Enumerate only the package's own directories. Never follow reparse points
# into outside paths, and stop rather than claim a complete inventory if bounded.
function Find-AppleFiles([string]$Root) {
    $dirs = New-Object 'System.Collections.Generic.Queue[string]'
    $dirs.Enqueue($Root)
    $found = New-Object 'System.Collections.Generic.List[object]'
    $limit = 0
    $partial = $false
    $wanted = '(?i)^(?:iTunes(?:Core|Helper|MobileDevice|Store|Localized)?|AuthKit(?:Win)?|CoreADI(?:64)?|AppleMediaServices(?:Kit)?|AOSKit|AppleIDAuthSupport|AppleAccount(?:Kit)?|AppleAuthentication(?:Kit)?|MobileDevice|AppleMobileDevice(?:Process_main)?|iCloud_main|CoreFoundation|Foundation|objc|iTunesCore|StoreServices(?:Core)?|CoreFP(?:64)?|CryptoKit)\.(?:dll|exe)$'
    while ($dirs.Count -gt 0) {
        if (++$limit -gt 4000) { $partial = $true; break }
        $dir = $dirs.Dequeue()
        try {
            $children = @(Get-ChildItem -LiteralPath $dir -ErrorAction Stop)
            foreach($entry in $children) {
                if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { $partial = $true; continue }
                if ($entry.PSIsContainer) { $dirs.Enqueue($entry.FullName) }
                elseif ($entry.Name -match $wanted) { $found.Add($entry) }
            }
        } catch { $partial = $true }
    }
    if ($found.Count -gt 80) { $partial = $true }
    [pscustomobject]@{ Files=@($found|Sort-Object FullName|Select-Object -First 80); Partial=$partial }
}
Write-Host 'LocalSideload | Modern Apple authentication inventory (read only)'
Write-Host "Windows PowerShell: $($PSVersionTable.PSVersion); 64-bit Windows: $([Environment]::Is64BitOperatingSystem)"
$names = @('AppleInc.AppleDevices')
if (-not $DevicesOnly) { $names += 'AppleInc.iTunes' }
foreach ($name in $names) {
    Write-Host ''
    try { $pkg=Get-AppxPackage -Name $name | Select-Object -First 1 }
    catch { Write-Host "$name : package inventory unavailable"; continue }
    if (-not $pkg) { Write-Host "$name : not registered for this Windows user"; continue }
    Write-Host "$name : version $($pkg.Version); package architecture $($pkg.Architecture); status $($pkg.Status)"
    if ($pkg.PublisherId -ne 'nzyj5cx40ttqa') {
        Write-Host '  Unexpected publisher identity; skipped.'
        continue
    }
    if (-not $pkg.InstallLocation) { Write-Host '  Package path unavailable; skipped.'; continue }
    $root = $pkg.InstallLocation.TrimEnd('\')
    $inventory = Find-AppleFiles $root
    if ($inventory.Partial) { Write-Host '  Inventory incomplete (access or safety limit). Missing files are not proof of absence.' }
    if (-not $inventory.Files.Count) { Write-Host '  No selected binaries visible. No permissions changed.' }
    foreach($file in $inventory.Files) {
        $rel = $file.FullName.Substring($root.Length).TrimStart('\')
        try {
            $includeSymbols = $file.Name -match '(?i)^(?:AuthKit|CoreADI|AppleMediaServices|AOSKit|AppleIDAuthSupport|AppleAccount|AppleAuthentication|StoreServices)'
            $info=Get-PeInfo -Path $file.FullName -SkipExportNames:(-not $includeSymbols)
            Write-Host "  $rel : version $($file.VersionInfo.FileVersion); $($info.Architecture); named exports $($info.NamedExports); total exports $($info.TotalExports)"
            if ($includeSymbols) {
                if ($info.NamedExports -le 120) { $symbols = $info.Names }
                else { $symbols = @($info.Matches|Select-Object -First 60) }
                if ($symbols.Count) {
                    Write-Host '    Export names (not API compatibility evidence):'
                    $symbols | ForEach-Object { Write-Host "      $_" }
                }
            }
            if ($file.Name -match '(?i)^(?:iTunes(?:Core|Helper|MobileDevice)?|AuthKit|CoreADI|AppleMediaServices|AOSKit|AppleIDAuthSupport|AppleAccount|AppleAuthentication|StoreServices)') {
                if ($info.Imports.Count) { Write-Host "    Static imports: $($info.Imports -join ', ')" }
                else { Write-Host '    Static imports: none reported (dynamic imports not inspected)' }
            }
        } catch { Write-Host "  $rel : file unavailable or unsupported PE format (no permissions changed)" }
    }
}
Write-Host ''
Write-Host 'No Apple account details, device identifiers, session data, request headers or signing material were accessed.'
Write-Host 'No DLL was loaded or invoked. No network request was made. This inventory does not prove that a working authentication API exists.'
