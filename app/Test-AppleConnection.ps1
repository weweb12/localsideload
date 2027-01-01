# Explicitly requested network diagnostic, not a login or provider.
# Only fixed Apple endpoints; no credentials, redirects, proxies or trust-store changes.
param([switch]$SelfTestOnly)
$ErrorActionPreference = 'Stop'
$ExpectedRoot = 'B0B1730ECBC7FF4505142C49F1295E6EDA6BCAED7E2C68C5BE91B5A11001F024'
$rootPath = Join-Path $PSScriptRoot '..\engine\sideloader\resources\AppleIncRootCertificate.cer'

function Convert-VerifiedRoot([byte[]]$der) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = [BitConverter]::ToString($sha.ComputeHash($der)).Replace('-', '')
    } finally {
        $sha.Dispose()
    }
    if ($hash -cne $ExpectedRoot) { throw 'Apple root certificate hash mismatch.' }
    $base64 = [Convert]::ToBase64String($der, [Base64FormattingOptions]::InsertLineBreaks)
    return "-----BEGIN CERTIFICATE-----`r`n$base64`r`n-----END CERTIFICATE-----`r`n"
}

function Test-RootPin([byte[]]$der) {
    $pem = Convert-VerifiedRoot $der
    $body = $pem.Replace('-----BEGIN CERTIFICATE-----','').Replace('-----END CERTIFICATE-----','')
    if ([Convert]::ToBase64String([Convert]::FromBase64String($body)) -cne [Convert]::ToBase64String($der)) {
        throw 'PEM conversion test failed.'
    }
    $changed = [byte[]]$der.Clone()
    $changed[0] = $changed[0] -bxor 1
    $rejected = $false
    try { $null = Convert-VerifiedRoot $changed } catch { $rejected = $true }
    if (!$rejected) { throw 'Invalid root was accepted.' }
    Write-Host 'PASS: the root pin and PEM conversion self-test.'
}

function Invoke-Probe([string]$label, [string]$uri, [string]$cafile) {
    # Disable curl configuration and constrain the protocol before making the request.
    $arguments = @('-q', '--noproxy', '*', '--proto', '=https', '--connect-timeout', '15',
        '--max-time', '30', '--silent', '--show-error', '--output', 'NUL', '--write-out', '%{http_code}')
    if ($cafile) { $arguments += @('--cacert', $cafile) }
    $arguments += $uri
    $ErrorActionPreference = 'Continue' # Native stderr must not abort the remaining probes.
    $code = & $curl @arguments 2>$null
    $exit = $LASTEXITCODE
    if ($exit -eq 0 -and ([string]$code -match '^[1-5][0-9]{2}$')) {
        Write-Host "$label : TLS reached Apple; HTTP $code (not an authentication result)."
    } else {
        Write-Host "$label : HTTPS failed, curl exit $exit."
    }
}

Write-Host 'LocalSideload | Direct Apple connection check (no account access)'
$der = [IO.File]::ReadAllBytes($rootPath)
Test-RootPin $der
if ($SelfTestOnly) { return }
$curl = Join-Path $env:SystemRoot 'System32\curl.exe'
if (!(Test-Path -LiteralPath $curl -PathType Leaf)) { throw 'Windows curl is unavailable.' }
$temp = [IO.Path]::GetTempFileName()
try {
    [IO.File]::WriteAllText($temp, (Convert-VerifiedRoot $der), [Text.Encoding]::ASCII)
    Invoke-Probe 'GSA / Windows trust' 'https://gsa.apple.com/grandslam/GsService2/lookup' ''
    Invoke-Probe 'GSA / scoped verified Apple root' 'https://gsa.apple.com/grandslam/GsService2/lookup' $temp
    Invoke-Probe 'Developer services / Windows trust' 'https://developerservices2.apple.com/' ''
} finally {
    Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
}
Write-Host 'No certificate was installed, no sign-in attempted, no app or profile requested.'
