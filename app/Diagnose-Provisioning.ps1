# Credential-free diagnostic for the pinned Provision library's URL bag lookup.
# Never print machine IDs, response bodies, OTPs, or any other authentication data.
param([switch]$SelfTest)
$ErrorActionPreference = 'Stop'
$stage = 'temporary directory'
function Test-UrlBag([string]$path) {
    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Ignore
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 1048576
    $reader = $null
    try {
        $reader = [System.Xml.XmlReader]::Create($path, $settings)
        $doc = New-Object System.Xml.XmlDocument
        $doc.XmlResolver = $null
        $doc.Load($reader)
        $bag = $doc.SelectSingleNode('/plist/dict/key[text()="urls"]/following-sibling::*[1][self::dict]')
        $start = $null
        $finish = $null
        if ($bag) {
            $start = $bag.SelectSingleNode('key[text()="midStartProvisioning"]/following-sibling::*[1][self::string]')
            $finish = $bag.SelectSingleNode('key[text()="midFinishProvisioning"]/following-sibling::*[1][self::string]')
        }
        [pscustomobject]@{
            Plist = ($null -ne $doc.SelectSingleNode('/plist/dict'))
            UrlBag = ($null -ne $bag)
            StartField = ($null -ne $start -and ![string]::IsNullOrWhiteSpace($start.InnerText))
            FinishField = ($null -ne $finish -and ![string]::IsNullOrWhiteSpace($finish.InnerText))
        }
    } catch {
        [pscustomobject]@{Plist=$false;UrlBag=$false;StartField=$false;FinishField=$false}
    } finally {
        if ($reader) { $reader.Dispose() }
    }
}
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('LocalSideload-diag-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($tmp)
try {
    $body = Join-Path $tmp 'response.xml'
    if ($SelfTest) {
        $stage = 'offline response fixtures'
        foreach ($length in 16,64) {
            if (('A' * $length) -notmatch '^(?:[0-9a-fA-F]{16}|[0-9a-fA-F]{64})\z') { throw 'Identifier length fixture failed.' }
        }
        [IO.File]::WriteAllText($body, '<?xml version="1.0"?><plist version="1.0"><dict><key>urls</key><dict><key>midStartProvisioning</key><string>https://example.invalid/start</string><key>midFinishProvisioning</key><string>https://example.invalid/finish</string></dict></dict></plist>')
        $good = Test-UrlBag $body
        if (!$good.Plist -or !$good.UrlBag -or !$good.StartField -or !$good.FinishField) { throw 'Valid URL bag fixture failed.' }
        [IO.File]::WriteAllText($body, '<plist><dict><key>error</key><string>Unauthorized</string></dict></plist>')
        $missing = Test-UrlBag $body
        if (!$missing.Plist -or $missing.UrlBag -or $missing.StartField -or $missing.FinishField) { throw 'Missing URL bag fixture failed.' }
        [IO.File]::WriteAllText($body, 'Unauthorized')
        $bad = Test-UrlBag $body
        if ($bad.Plist -or $bad.UrlBag) { throw 'Invalid XML fixture failed.' }
        Write-Output 'LocalSideload diagnostic fixtures passed.'
        exit 0
    }
    Write-Output 'LocalSideload | Apple machine-provisioning lookup diagnostic'
    $stage = 'Apple root certificate verification'
    $root = Split-Path $PSScriptRoot -Parent
    $local = Join-Path $env:LOCALAPPDATA 'LocalSideload'
    $cert = Join-Path $root 'engine\sideloader\resources\AppleIncRootCertificate.cer'
    if ((Get-FileHash -LiteralPath $cert -Algorithm SHA256).Hash -ne 'B0B1730ECBC7FF4505142C49F1295E6EDA6BCAED7E2C68C5BE91B5A11001F024') { throw 'Pinned Apple root verification failed.' }
    Write-Output 'Pinned Apple root: verified'
    $stage = 'temporary Apple root PEM'
    $pem = Join-Path $tmp 'apple-root.pem'
    $bytes = [IO.File]::ReadAllBytes($cert)
    $encoded = [Convert]::ToBase64String($bytes,[Base64FormattingOptions]::InsertLineBreaks)
    [IO.File]::WriteAllText($pem, "-----BEGIN CERTIFICATE-----`r`n$encoded`r`n-----END CERTIFICATE-----`r`n", [Text.Encoding]::ASCII)
    $stage = 'read local device configuration'
    $devicePath = Join-Path $local 'device.json'
    if (!(Test-Path -LiteralPath $devicePath -PathType Leaf)) { throw 'No local provisioning identity exists. Run LocalSideload once.' }
    $device = Get-Content -LiteralPath $devicePath -Raw -Encoding UTF8 | ConvertFrom-Json
    # The D engine reinterprets eight random uints as bytes, yielding 64 hex
    # characters, rather than eight individual bytes (16 hex characters).
    # Accept both historical sizes; never accept headers containing control characters.
    $stage = 'validate local device configuration'
    $uuidOK = ([string]$device.UUID -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z')
    $localUUIDOK = ([string]$device.localUUID -match '^(?:[0-9a-fA-F]{16}|[0-9a-fA-F]{64})\z')
    $clientOK = ([string]$device.clientInfo -ceq '<MacBookPro13,2> <macOS;13.1;22C65> <com.apple.AuthKit/1 (com.apple.akd/1.0)>')
    Write-Output "Device UUID format valid: $uuidOK"
    Write-Output "Local UUID format valid: $localUUIDOK"
    Write-Output "Client description valid: $clientOK"
    if (!$uuidOK -or !$localUUIDOK -or !$clientOK) { throw 'Existing local provisioning identity is not in the expected format.' }
    $headers = @(
        'Content-Type: application/x-www-form-urlencoded'
        'Connection: keep-alive'
        "X-Mme-Device-Id: $($device.UUID)"
        "X-Mme-Client-Info: $($device.clientInfo)"
        "X-Apple-I-MD-LU: $($device.localUUID)"
        'X-Apple-Client-App-Name: Setup'
    )
    $stage = 'Windows curl check'
    $curl = Join-Path $env:SystemRoot 'System32\curl.exe'
    if (!(Test-Path -LiteralPath $curl -PathType Leaf)) { throw 'Windows curl.exe unavailable.' }
    # Fixed Apple URL only. No redirects, no proxy, no credential or raw response output.
    # Feed device headers through stdin rather than process arguments.
    $stage = 'Apple HTTPS URL bag request'
    $status = $headers | & $curl --disable --noproxy '*' --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 30 --max-filesize 1048576 --silent --http1.1 --cacert $pem --user-agent 'akd/1.0 CFNetwork/1404.0.5 Darwin/22.3.0' --header '@-' --output $body --write-out '%{http_code}' 'https://gsa.apple.com/grandslam/GsService2/lookup'
    $code = $LASTEXITCODE
    Write-Output "Curl exit: $code"
    if ([string]$status -match '^[0-9]{3}$') { Write-Output "Lookup HTTP: $status" } else { Write-Output 'Lookup HTTP: unavailable' }
    $stage = 'response field inspection'
    if ($code -eq 0 -and (Test-Path -LiteralPath $body -PathType Leaf)) {
        $result = Test-UrlBag $body
        Write-Output "Valid plist: $($result.Plist)"
        Write-Output "URL bag present: $($result.UrlBag)"
        Write-Output "Start provisioning field present: $($result.StartField)"
        Write-Output "Finish provisioning field present: $($result.FinishField)"
    }
    Write-Output 'Diagnostic finished. No Apple account information requested; no app installed or removed.'
} catch {
    # Do not render exceptions that might include private data.
    Write-Output "Diagnostic stopped at: $stage"
    Write-Output 'No private details displayed. Share the stage and check results, not device.json.'
    exit 1
} finally {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
}
