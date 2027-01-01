# Personal Team research branch

Status as of December 30, 2026 — post-authentication developer workflow prototype. No verified Windows Personal Team sign-in provider. This branch is not ready to sign a user's unsigned IPA without existing signing material.

## Findings

- Apple's documented free account route creates a Personal Team in Xcode. App IDs, device registrations and installed-app provisioning are subject to seven-day limits. See [Apple Developer account overview](https://developer.apple.com/help/account/basics/about-your-developer-account/).
- [Apple Devices for Windows](https://support.apple.com/guide/devices-windows/welcome/windows) documents synchronization, device management, backup and restore. USB discovery and trust are distinct from developer account authentication. No supported free developer sign-in API was identified in this Windows app.
- [Sideloadly's changelog](https://sideloadly.io/changelog.html) describes local iTunes authentication data and a newer built-in alternative. Its [setup page](https://sideloadly.io/) still lists desktop iTunes and iCloud for Windows. Its [privacy policy](https://sideloadly.io/privacy.html) separately describes optional remote authentication data. Public documentation is insufficient to independently implement its proprietary local method for Apple Devices.
- An [isideload issue](https://github.com/nab138/isideload/issues/27) reported successful Windows signing in October using classic iCloud components. That is community evidence for a particular setup, not validation of the current Apple Devices package.
- A [November SideStore issue](https://github.com/SideStore/SideStore/issues/1745) describes the same -29003 failure during Android-based machine provisioning. This agrees with the failure observed before LocalSideload's Apple sign-in. A public or self-hosted relay is not part of this project.

## December 30, 2026 — tested Apple Devices capability inventory

The user successfully ran `app/Inspect-AppleDevicesAuth.ps1` in Windows PowerShell 5.1 against the x64 Microsoft Store Apple Devices package version 1.1795.14600.0 (package status Ok). The read-only PE inspection reported:

| Library | Version | Architecture | Named / total exports |
| --- | --- | --- | --- |
| AuthKitWin.dll | 1.0.349.1 | x64 | 96 / 96 |
| CoreADI.dll | 7.2.0 | x64 | 2 / 2 |
| CoreADI64.dll | 7.2.0 | x64 | 2 / 2 |
| AppleMediaServicesKit.dll | 2026.42.4 | x64 | 2 / 2 |
| MobileDevice.dll | 1860.49.2.1 | x64 | 586 / 586 |

AOSKit.dll and iCloud_main.dll were not visible at the package root. The AuthKit library exposes a C++ symbol named AKValidateAppleIDCredentials and developer-mode authentication key; these are evidence of native account authentication capability, **not** evidence of a callable or supported API for obtaining a Personal Team developer session. MobileDevice exports include AMDeviceCopyProvisioningProfiles (device-side profile enumeration) and connection functions. None establishes an ability to issue new Apple-signed profiles. No DLL was loaded, no credentials accessed, no Apple requests made, no profile issued, and no IPA installed by the diagnostic.

A new potential first-party-only fallback: [AltStore's documentation repository](https://github.com/altstoreio/FAQ/blob/main/altstore-world/how-to-install-altstore-windows.md) now specifies Microsoft Store iTunes and says iCloud is no longer required. Its older published FAQ still lists desktop iTunes and iCloud. [Recent Windows reports](https://github.com/altstoreio/AltStore/issues/1906) show failures as well as successful configurations. This suggests investigating current official iTunes as an optional local component, not adopting AltStore, a third-party relay, a legacy installer, or assuming the newer method works on this PC. Apple's [Windows app download guidance](https://support.apple.com/118290) documents both current Apple Devices and Microsoft Store iTunes. Do not alter the user's existing Apple Devices installation. The user has now approved current Microsoft Store iTunes alongside Apple Devices; legacy iCloud, third-party authentication servers and paid services remain excluded.

Release gate remains unchanged: identify a supported or sufficiently verified local authentication interface; independently prove the authenticated Apple session can identify the free Personal Team; acquire and validate an Apple-issued profile; only then test signing/USB installation and refresh. Avoid guessing private ABI or collecting account secrets. No CI or installation is justified by static export evidence alone.

## Implementation

The developer operations in the original Sideloader DeveloperSession were used as a reference for the experimental Apple-only transport. It uses normal Windows TLS verification and no automatic redirects or retries. A built-in authorized session provider must supply a confirmed free team and valid Apple authorization. There is no production implementation of that provider yet, and no UI path for entering Apple passwords, codes or session tokens.

The proposed post-login sequence checks the personal team, exact app ID and device, existing certificate and App ID availability, obtains explicit user consent, generates or reopens a Windows CNG key, sends only a CSR public signing request, confirms the returned certificate matches that key, registers missing items, then requests a profile. The existing signature checks must verify the Apple-issued profile before installation. The engine refuses mismatched receipt identities on update. There are no automatic deletion or revocation endpoints. A partially completed registration may still use a free account's quota. A local key can survive a failed request and be reused.

This uses private historical Apple developer endpoints, not a current supported Windows Personal Team API. The fixture's success is not proof Apple still accepts this protocol. No live account or Apple device has been used. In the normal application the unsigned-IPA route remains unavailable unless the user supplies existing signing material. The only IPersonalSession implementation in the branch is a synthetic test fixture.

## Read-only validation before spending CI minutes

Run Check-PC.cmd while Apple Devices shows the trusted iPhone. An inconclusive PnP scan is not a failed USB connection. The script also inventories installed Apple component names and versions, without loading any DLLs or requesting credentials. The presence of an authentication library does not establish its compatibility with developer sign-in.

For developers with the .NET 10 SDK, run `dotnet run --project tests/ProvisioningTests.csproj` from the checkout. This does not need the native engine, a real phone or an account. An SDK/package restore can need internet. The manual Windows workflow runs this test before rebuilding the native engine. It is never triggered by a push.

The next real milestone is a direct, locally generated Apple-authentication session that is accepted by the developer services and returns the confirmed Personal Team. Establish that independently before enabling real provisioning. Do not collect or share account credentials, change trust settings, install legacy iCloud, or spend money to run a build for this milestone.

## Listen and Note and the browser option

The reviewed native IPA bundles a large local ONNX speech model (encoder and decoder totaling about 413 MB, plus voice-activity detection), the shared HTML and JavaScript UI, and a native audio bridge. Its browser fallback currently supports typing and basic storage. It does not implement voice or the native reminder and desktop synchronization interfaces. The iOS bundle declares background audio. A browser build could reuse parts of the interface and note-processing logic. It would need a new microphone bridge, on-device speech inference with browser-compatible model/runtime, durable storage and synchronization. Reliable background microphone transcription and closed-app offline scheduled reminders would require separate validation and may not have equivalent PWA capabilities. The native project is unchanged.

References: [ONNX Runtime Web](https://onnxruntime.ai/docs/tutorials/web/), [WebKit storage policy](https://webkit.org/blog/14403/updates-to-storage-policy/), [WebKit web push](https://webkit.org/blog/13878/web-push-for-web-apps-on-ios-and-ipados/).

## Modern iTunes experiment — December 30, 2026

The user approved the free, official [Microsoft Store iTunes package](https://www.microsoft.com/en-us/p/itunes/9pb2mz1zmb1s), alongside their existing Apple Devices installation. Install only that modern package; do not enroll in any subscription or install legacy iCloud. No additional software or Apple account sign-in is required for the static inventory. Keep Apple Devices installed and confirm the trusted USB connection remains working.

The updated `app/Inspect-AppleDevicesAuth.ps1` inventories both current Store packages, checks the installed Apple publisher identity, enumerates selected package-local binaries without following reparse points, reads PE architecture and ordinary static import tables, and lists relevant authentication export names (all names for small authentication libraries). It includes a synthetic in-memory PE parser self-test before inventory and offers `-SelfTestOnly` for manual CI. It never loads Apple's DLLs or invokes an authentication function. A missing, denied or incomplete inventory is not evidence of absence. Static imports omit runtime-resolved and delay imports. The script has not yet been executed on Windows with iTunes installed.

The build checker now recognizes the exact read-only diagnostic path, which previously could fail because of the prohibition on private Apple DLL names even when used only as inventory labels. It checks both diagnostic scripts for network, dynamic loading, process execution, credential prompts and permissions-changing commands. These source checks are guardrails rather than proof of a complete security audit. The normal application's live authentication remains disabled until an authorized compatible provider is verified. No CI run was started.

User decision: the PWA preview is discontinued as a development target. Work will focus on installing the original native Listen and Note IPA, retaining its original native speech and other features, and safely refreshing it.


## January 1, 2027 — modern Store iTunes installed; Windows inventory verified

The user ran the updated static inventory from commit `cd5e930d171eb1594ed5dc6c9846a53b4ad20884` using Windows PowerShell 5.1 on x64 Windows. The in-memory PE export/import and invalid-header self-test passed. Both official Store packages reported status Ok; iTunes was opened successfully.

| Component | Apple Devices | iTunes |
| --- | --- | --- |
| Store package | 1.1795.14600.0 | 12139.12003.62022.0 |
| iTunes executable | — | 12.13.12.3 x64 |
| CoreADI / CoreADI64 | 7.2.0 x64 | 4.17.0 x64 |
| CoreFoundation | 1,750,444,0 | 1,750,443,0 |
| AuthKitWin | 1.0.349.1 x64; 96 exports | Not found in selected inventory |

Apple Devices AuthKitWin includes names for constructing Apple ID request headers, responding to authentication requests, validating credentials and handling two-factor authentication. Names alone do not establish behavior, ABI, supported use, or developer-session compatibility. CoreADI has only two named exports in each inspected package. Do not mix DLLs from these different package versions or change package permissions. The iTunes executable's ordinary static import table did not show AuthKitWin; this does not exclude runtime-resolved components. No Apple DLL was loaded by the inventory, and no account details or signing secrets were accessed.

The next minimal experiment is to have the user sign in themselves in the official iTunes interface with their free Apple Account and complete Apple's own 2FA if requested. No paid subscription, purchase, computer authorization for purchased media, or legacy Apple software is needed for this diagnostic. Report only success or a sanitized error, never passwords, codes, tokens or account screenshots. Successful iTunes sign-in would establish only that Apple's official Windows client can authenticate the account, not that LocalSideload can acquire a Personal Team session or a provisioning profile.

The production authentication provider is still unimplemented; do not enable it based on these results or use another client's stored credentials. Further development requires a verified local interface with explicit account authorization and an accepted developer-services session. A documentation-only update does not require a Windows build. The branch workflow remains manual dispatch only; no CI run was requested.


## January 1, 2027 — Apple TLS and iTunes authentication observations

Initial iTunes sign-in failed with a generic Apple Account server connection error. Windows curl separately failed validation for `gsa.apple.com` (Schannel SEC_E_UNTRUSTED_ROOT); `idmsa.apple.com`, `account.apple.com` and `itunes.apple.com` completed TLS with HTTP 200, 403 and 301 respectively. The inspected GSA chain terminated in Apple Root CA, SHA-1 thumbprint 611E5B662C593A08FF58D14AE22452D198DF6C60, with UntrustedRoot. The root was absent from the examined CurrentUser and LocalMachine Root and Disallowed stores.

The user downloaded the root from [Apple's official PKI page](https://www.apple.com/certificateauthority/) and verified its SHA-256 fingerprint against [Apple's published root list](https://support.apple.com/en-ae/103254): B0B1730ECBC7FF4505142C49F1295E6EDA6BCAED7E2C68C5BE91B5A11001F024. With that certificate supplied only to curl using --cacert, the credential-free GSA lookup produced HTTP 401. Thus this direct TLS connection succeeds with the verified, specifically selected CA; it does not establish a developer login.

After the user was guided through a temporary current-user trust experiment, the official iTunes client reached the two-factor challenge, delivered a code to the iPhone and then displayed unknown error (301) upon user submission. The code was not shared. The standard curl result after import and eventual removal of the temporary root have not yet been independently reported. A successful challenge is not a successful final authentication. iTunes error number 301 is not established to be an HTTP redirect. [Recent public Windows users report similar errors](https://learn.microsoft.com/en-us/answers/questions/6112854/pc-cannot-sign-in-to-itunes-app); [some report intermittent recovery](https://www.reddit.com/r/ITunes/comments/1yw5sxo/itunes_login_troubles/). These are community observations, not confirmation of Apple's service-side root cause.

Do not require or automate a global trust store modification in LocalSideload; remove the temporarily added root after the experiment and prefer carefully scoped Apple-specific validation for applicable hosts. Do not disable TLS validation or reuse iTunes credentials, session tokens or other authentication state. Check the user's free developer account through Apple's official website separately, and avoid repeated iTunes sign-in attempts. Neither the challenge nor the failure constitutes proof of free Windows provisioning. No production authentication interface has been validated; no account details, passwords, codes, session data or identifying device information are recorded here. No CI run or release build was started.


The user subsequently showed the signed-in Apple Developer account page, with a completed profile and the offer to enroll in the Apple Developer Program. This confirms portal access and is consistent with free registration, but the screenshot alone does not establish a fresh sign-in or issuance of a Personal Team development profile. No enrollment or purchase is requested. [Apple's documented free Personal Team workflow](https://developer.apple.com/help/account/basics/about-your-developer-account/) remains Xcode-based. The experimental ApplePortal in `app/Provisioning/DeveloperServices.cs` only contacts developerservices2.apple.com using normal TLS validation, and has no production IPersonalSession provider. The GSA-specific certificate finding does not justify altering that transport's certificate validation or trusting the CA for unrelated endpoints. Do not request another Windows build or repeated account tests based solely on portal access. The unresolved milestone is independent, explicitly authorized and locally executed Apple developer authentication; current public examples using remote anisette are outside the user's constraints. No application code was changed.

## January 1, 2027 — scoped connection probe and free-only issuance guardrails

This source update does **not** enable direct account sign-in or live Personal Team issuance. Windows Apple Devices and iTunes have installed native authentication libraries, not a documented, verified developer-authentication interface. The latest [AltStore installation documentation](https://github.com/altstoreio/FAQ/blob/main/altstore-world/how-to-install-altstore-windows.md) mentions Store iTunes without iCloud, but its [ongoing Windows login reports](https://github.com/altstoreio/AltStore/issues/1906) include invalid authentication data and HTTP 503. [Other documented patches](https://github.com/nab138/iloader/issues/971) require remote authentication providers, which are excluded here. No guessing private DLL calls, account/session extraction, third-party runtime or service, or Android fallback was added. The free developer account login is not proof of compatible native Windows authorization.

The optional `Check-Apple-Connection.cmd` script checks only Apple GSA and developer services with the Windows curl executable and normal TLS, then specifically tests GSA with the verified repository Apple root converted to temporary PEM. No root is installed; curl configuration, proxies, redirects, credential input and other hosts are excluded. HTTP 401 confirms a connection with no credentials, not a login. This reproduces the user's verified GSA certificate workaround without a permanent Windows trust change. The usual application transport and provider release gate remain unchanged.

The dormant post-authentication workflow now requires the historical listAppIds response to include a maximum of **10** App IDs and a valid available quantity, and checks the documented three-device limit before any account mutation. A selected team name or ID alone is insufficient. The expected quota fields are based on the historical Sideloader schema and [Apple's free-team documented limits](https://developer.apple.com/help/account/basics/about-your-developer-account/); if the modern API omits the expected fields or reports different limits, the implementation deliberately stops, including renewals. A quota match is evidence consistent with free provisioning, not definitive proof of membership; a real provider must still independently verify free-team membership. Newly acquired profiles must have an authenticated signed CMS, exact app/team/iPhone identity, get-task-allow, at most three devices and a lifetime of no more than seven days from CreationDate. Existing manually supplied profile behavior is unchanged. This gate is *after* requesting a profile: earlier successful registrations may still consume free account slots. No purchase, enrollment, revocation, deletion or retry endpoint was added.

Validation performed in this environment: pinned certificate hash, scoped curl policy against a temporary local synthetic TLS server (default missing root, unrelated CA and hostname mismatch rejected; scoped CA returns HTTP 401; no redirect followed even with a deliberately permissive curl config), Python source guardrails and non-runnable IPA fixture generation. These tests passed using Linux/OpenSSL curl; they do not validate the Windows Schannel implementation or the new PowerShell script's runtime. Expanded C# fixture cases for unknown/nonfree/inconsistent quotas, device limits, duration and development entitlement were added but could not be compiled or run here because .NET/Windows and PowerShell are unavailable. No GitHub Actions run was started. Full runtime manifest verification also needs the full repository checkout; only the relevant source files and embedded certificates were retrieved here. A real local Windows developer login, Apple-issued profile, install and refresh remain unverified. Do not run the build purely to test signing this unsigned IPA yet.


## January 1, 2027 — exact modern iTunes implementation found

A new independent open-source implementation, [anisette-server-rs](https://github.com/fdkevin0/anisette-server-rs), publishes a [binary compatibility manifest for iTunes 12.13.12.3](https://github.com/fdkevin0/anisette-server-rs/blob/main/assets/manifests/windows-itunes-12.13.12.3.json), the exact executable version independently observed on this PC. It describes a Windows x64 CoreADI.dll version 4.17.0.0, size 1720672 bytes, SHA-256 1a75abd4891fab507a6fae3ab112f42a43da0c45b9e0fec7cbef45b946c7dcae. The user's installed DLL has not yet been checked against this byte-level fingerprint. The [compatibility notes](https://github.com/fdkevin0/anisette-server-rs/blob/main/docs/compatibility.md) report real machine provisioning, restored state, OTP and GSA SRP with trusted-device verification for this profile; these are upstream reports, not LocalSideload tests. Native Windows API differential validation and successful Personal Team developer-token/profile acquisition have not been established. The implementation emulates the guest binary with Unicorn and private guest storage; it is not evidence that undocumented DLL calls on the host safely reproduce the same behavior. The source is GPL-2.0-only; do not copy it directly into an incompatible GPL-3.0 project. No server, emulator, guest binary, third-party service or new dependency has been installed or added here.

An independent Windows sideloader's [authentication notes](https://github.com/smmisha/iReSign/blob/main/ANISETTE.md) report that its previous native Windows CoreADI authentication was removed after Apple began rejecting the Xcode developer service token (-80046) despite successful account authentication, and that an inconsistent Windows/macOS identity was rejected (-22410). Its replacement uses a separate macOS iTunes binary in emulation and does not meet the user's existing-installation-only constraint. This is project-specific evidence, not an Apple announcement or proof every Windows method fails. A successful Apple Store sign-in, OTP generation, or GSA SRP is not equivalent to getting developer authorization. The next meaningful test after confirming the exact installed binary is an isolated, locally running candidate that uses authorized Apple authentication and proves a developer-services session before exposing any signing action. Do not reuse another application's sessions, guess host DLL ABI, change the existing iTunes data, misrepresent the machine, send secrets to a third party, or promise provisioning until the developer token and Apple-signed seven-day profile have been validated on the actual Windows machine.

The recovered Claude 0.3.0 source was also reviewed: its identity helper relies on legacy 32-bit iCloud AOSKit/iCloud_main and version-specific offsets, and emits authentication data to its process output. Those assumptions do not hold for the existing x64 Apple Devices package. This helper is not an appropriate drop-in provider.

Pending user-side read-only fingerprint verification (Windows PowerShell; no DLL is executed and no account/state data or file content is printed):

```powershell
$p = Get-AppxPackage AppleInc.iTunes
Get-ChildItem -LiteralPath $p.InstallLocation -Filter 'CoreADI*.dll' -File |
    ForEach-Object {
        [PSCustomObject]@{
            Name = $_.Name
            Size = $_.Length
            SHA256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
        }
    } | Format-Table -AutoSize
```

Implementation status: no live provider was enabled, no user authentication attempted, no provisioning or installation tested, and no CI run requested. This research-only documentation update does not change application behavior.


## January 1, 2027 — both installed CoreADI fingerprints confirmed

The user supplied the hashes from the existing Microsoft Store iTunes installation (read-only file inspection). Both files are 1720672 bytes:

| File | SHA-256 | Evidence status |
| --- | --- | --- |
| CoreADI.dll | 1a75abd4891fab507a6fae3ab112f42a43da0c45b9e0fec7cbef45b946c7dcae | Exact byte-level match to anisette-server-rs iTunes 12.13.12.3 manifest |
| CoreADI64.dll | c83a2b4ae2a6abc6a52330527bb6c4c0c6583048973c39f262648731251995ad | Exact match to the file hash published in [AltStore issue #1828](https://github.com/altstoreio/AltStore/issues/1828?timeline_page=1) for AutoSign's October Windows CoreADI experiment |

This is no longer a missing-library or version-identification problem. It does not establish that either DLL will work when run directly on the user's Windows host. The user also confirmed the temporarily imported Apple Root CA is absent from all four checked CurrentUser/LocalMachine Root and Disallowed stores; the official certificate download remains SHA-256 verified.

Additional source evidence: [AutoSign's helper](https://github.com/tignioj/auto-sign/blob/main/SelfHostedAnisette/coreadi-helper.c) uses the Windows DLL through a private dispatcher inside Wine, and its [server](https://github.com/tignioj/auto-sign/blob/main/SelfHostedAnisette/server.py) deliberately clears and restores ADI files **within a separate Wine prefix**. Do not copy that file-clearing behavior onto the actual Windows host; it could disrupt iTunes. [The upstream real-device report](https://github.com/tignioj/auto-sign/blob/main/docs/profile-refresh-verification.md) records two successful 168-hour free-account profile renewals on October 16, 2026 using isolated locally hosted Windows anisette on macOS. It reports a later first install with an existing certificate but not brand-new certificate issuance. This is independent historical evidence that particular Windows-derived authentication data once supported free developer operations, not proof the current Apple services still accept it or that a Windows-native client works. The implementation requires macOS/Xcode/Docker for its documented setup; no such software or service is a requirement for LocalSideload and none has been adopted. Its source license is not established for copying; the two exact hashes are factual compatibility references, not a code import.

The remaining design and validation milestone is an isolated in-process or privately communicating local authentication component that uses only the installed Apple binary, does not write or clear shared Apple machine identity storage, and does not expose authentication material to any server other than Apple. It must establish an actual free developer session before provisioning. If that session is rejected, stop and retain the experimental gate; do not simulate successful issuance. There is no need for more library inventory, certificate import, iTunes login attempts, or an Actions build at present. No executable auth provider was completed in this update; it records the evidence and narrows the unresolved problem.


## January 1, 2027 — independent direct-authentication lab implemented

A source-level experimental provider is now available in [auth-lab/](auth-lab/README.md). The normal LocalSideload UI is unchanged; it still refuses unsigned IPA installation without a verified signing identity. Unlike the earlier inventories, the new lab implements local Windows CoreADI guest execution, a private subprocess protocol, direct machine provisioning, SRP account authorization, trusted-device 2FA, developer-token authentication and read-only team/quota verification. It intentionally does not connect the session to profile issuance before acceptance is established on real Windows. There is no public or local HTTP authentication server or other runtime authentication service, no legacy iCloud/Android fallback, no host Apple credential extraction, no ADI state files persisted, and no paid enrollment or signing action. The host uses a historically documented service protocol and a real Windows/iTunes client description rather than identifying the PC as a Mac; Apple may reject that combination. All new live modes are gated by explicit local confirmation.

18 offline Python protocol tests passed with independent synthetic SRP server proofs, trusted-device flows, GCM token tamper detection, -80046 rejection, redirect and host restrictions, trust and executable hash validation, and synthetic subprocess pipes. The two existing scoped TLS tests and available legacy static guardrail/fixture checks passed as well. The Rust worker depends on an exact upstream GPL-2.0-only emulator revision and is a separately compiled executable, not linked into the GPL-3.0 app. A Windows worker binary and reviewed dependency lock are **not** available: this Linux environment lacks Rust and Windows tooling. Its compilation, Rust tests, actual Apple binary execution, real Apple authorization, free profile creation, and the Windows integration remain unverified. This is a substantive but experimental implementation, not a completed production fix. No GitHub Actions workflow was changed or triggered; no live Apple request or user credential was used in these tests. No action is required of the user until the worker can be compiled and reviewed.

## January 2027 — Windows host fixtures and locked worker dependencies

The user confirmed Rust 1.100.1 installed side-by-side with default Rust, MSVC/CMake/Ninja available in Developer PowerShell and LLVM 23.1.7 x64 with libclang.dll. The lab's Python tests passed on the actual Windows PC using Python 3.12.4 and cryptography 46.0.3 (16 pass, 2 Linux-specific skips). The local Cargo.lock was generated by Cargo using the pinned toolchain and supplied by the user. The lock is committed with exact SHA-256 1a5205e14959eb76832fb381e45771c7160dcaf425a7e9c61997b4a625513444. Structural review found 201 package entries, 198 registry checksums, two Git crates from the exact expected commit and no unexpected source or unresolved dependency edges. Shared upstream library includes network-capable dependencies, but not the server crate; the worker uses its local emulator API only. This was a structural/source review, not a complete advisory, build-script, license or dependency-source audit. The local build script pins the reviewed lock hash and the correct MSVC Rust toolchain and uses offline/locked Cargo test and build. The next step is explicitly fetching locked build packages, then compiling and running the worker's tests; no credentials or Apple requests are needed. No CI work was requested.
