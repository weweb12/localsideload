# Apple Devices static capability inventory. Compatible with Windows PowerShell 5.1.
# Reads packaged binaries as files only. Does NOT load DLLs, invoke Apple APIs,
# read account credentials/keys, perform authentication, change ACLs, or use a network.
$ErrorActionPreference = 'Stop'

function Get-PeInfo([string]$Path) {
    $b = [IO.File]::ReadAllBytes($Path)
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
    $exports = @()
    [long]$numberFunctions=0
    [long]$numberNames=0
    if ((U32 ($opt + $countOffset)) -gt 0) {
        $exp = U32 ($opt + $dirOffset)
        if ($exp -ne 0) {
            $e = RvaOffset $exp 40
            $numberFunctions = U32 ($e+20)
            $numberNames = U32 ($e+24)
            if ($numberNames -gt 100000) { throw 'Invalid export count' }
            if ($numberNames -gt 0) {
                $table = RvaOffset (U32 ($e+32)) ($numberNames*4)
                for ($k=0; $k -lt $numberNames; $k++) {
                    $nameRva=U32 ($table+4*$k)
                    $p=RvaOffset $nameRva 1
                    $len=0
                    while ($len -lt 512 -and ($p+$len) -lt $b.LongLength -and $b[$p+$len] -ne 0) { $len++ }
                    if ($len -eq 512 -or $p+$len -ge $b.LongLength) { throw 'Invalid export name' }
                    $name=[Text.Encoding]::ASCII.GetString($b,[int]$p,$len)
                    if ($name -match '^[ -~]+$' -and $name -match '(?i)auth|anisette|adi|provision|account|token|otp|machine|device|login|sign') { $exports += $name }
                }
            }
        }
    }
    [pscustomobject]@{ Architecture=$architecture; NamedExports=$numberNames; TotalExports=$numberFunctions; Matches=@($exports|Sort-Object -Unique) }
}
Write-Host 'LocalSideload | Apple Devices static authentication capability inventory'
Write-Host "Windows PowerShell: $($PSVersionTable.PSVersion); 64-bit Windows: $([Environment]::Is64BitOperatingSystem)"
try { $pkg=Get-AppxPackage -Name AppleInc.AppleDevices | Select-Object -First 1 }
catch { Write-Host 'Package inventory unavailable.'; exit 1 }
if (-not $pkg) { Write-Host 'Apple Devices package is not registered for this Windows user.'; exit 1 }
Write-Host "Apple Devices: $($pkg.Version); package architecture: $($pkg.Architecture)"
Write-Host "Package status: $($pkg.Status)"
$wanted=@('AuthKitWin.dll','CoreADI.dll','CoreADI64.dll','AppleMediaServicesKit.dll','AOSKit.dll','iCloud_main.dll','MobileDevice.dll')
$files=@(Get-ChildItem -LiteralPath $pkg.InstallLocation -File -Filter '*.dll' -ErrorAction SilentlyContinue)
foreach($name in $wanted) {
    $file=$files|Where-Object Name -eq $name|Select-Object -First 1
    if (-not $file) { Write-Host "$name : not visible at the package root"; continue }
    try {
        $info=Get-PeInfo $file.FullName
        Write-Host "$name : version $($file.VersionInfo.FileVersion); $($info.Architecture); named exports $($info.NamedExports); total exports $($info.TotalExports)"
        if ($info.Matches.Count) {
            Write-Host "  Potentially relevant symbol names ($($info.Matches.Count), maximum 40 shown; names do not establish API compatibility):"
            $info.Matches|Select-Object -First 40|ForEach-Object { Write-Host "    $_" }
        }
    } catch { Write-Host "$name : file unavailable or unsupported PE format (no permissions changed)" }
}
Write-Host 'No Apple account details, device identifiers, session data, request headers or signing material were accessed.'
Write-Host 'No DLL was loaded. This inventory does not prove that a working authentication API exists.'
