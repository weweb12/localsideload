# LocalSideload 0.2.3 — Git-managed Windows pilot
Independent Windows GUI for regular Apple personal-team IPA deployment. Based on Dadoum/Sideloader (GPL-3.0), pinned to commit 631abccace368ececbbd4ed82c35a245834e3af0. No account or subscription with a sideloading provider is required.

**STATUS: cross-compiled Windows x64 pilot, not a hardware-verified release. A newly built hardened engine and runtime DLLs are included; no original Sideloader binary is used. Start with the credential-free checks in START-HERE.md and do not use your primary Apple Account or important app data.**

## Requirements
- Windows 10/11 x64, built-in Windows PowerShell 5.1 and .NET Framework GUI support.
- iPhone connected using a data-capable USB cable; unlocked, Trust This Computer accepted.
- Apple Mobile Device USB transport/service if not already installed. Obtain Apple drivers from Apple/Apple Devices, not random driver downloads. This is an Apple OS/device component, not a third-party sideloading service.
- An Apple account registered for free developer personal-team provisioning, including 2FA. A separate account used just for deployment is preferable.
- An authorized, compatible, unencrypted IPA (apps containing encrypted App Store binaries or special entitlements may not work).
- Apple authentication, developer provisioning and certificate servers reachable; no external anisette relay is necessary in the reviewed source.
- Developer Mode may need enabling on the phone. iPhone 14 Pro Max itself is not a compatibility guarantee: installed iOS version and IPA requirements matter.

## Start the packaged app
1. Extract the whole Windows package to a normal user-owned folder.
2. Double-click Launch.cmd. The GUI verifies the runtime hash manifest, then checks the patched engine version. No administrator privileges are requested by the GUI.
3. Click Check Apple connection before sign-in; this verifies the local plist round-trip and Apple HTTPS endpoint without credentials. Then connect the iPhone, unlock it, accept Trust and click Detect iPhone.
4. Select the original IPA. File checks reject obvious invalid or path-traversal archives.
5. Click Install IPA. Sign in locally when prompted; first run may download Apple authentication libraries directly from Apple (consent required). No password or verification code is saved by the graphical wrapper.
6. Confirm the app opens on the iPhone.
7. Keep the original IPA and the app's local configuration directory. Refresh from the history list with the same device and signing team before its provisioning expires. Refresh by day six is a conservative reminder, not a measured profile expiration.

## Refresh and data
Refreshing normally replaces the installed app in place and preserves its sandbox, provided the bundle identifier and Apple team match and iOS accepts the update. A fresh seven-day personal-team profile is issued subject to Apple's limits. No intentional uninstall or revocation is included in the GUI. The engine derives an identifier by appending the team ID. The app checks device, original IPA SHA256, expected team and expected bundle identifier on refresh. Never delete the installed app to fix an expired profile unless data has been backed up and you accept the loss. Verify preservation with a non-sensitive test app first.

## Local files
%LOCALAPPDATA%\LocalSideload holds the install-history JSON, machine provisioning identity and signing keys used by the engine, first-run Apple libraries. The runtime includes an explicit public CA bundle. Keep the configuration private. Password and 2FA values are sent through local stdin, are not command-line parameters, and are not stored by the wrapper. They still exist transiently in memory. Keys are stored by the upstream certificate manager as PEM files in the user-owned directory, not an encrypted vault.

## Limitations
- Cross-compiled Windows x64 PE executable included. Native Windows execution and iPhone installation are untested. Official Microsoft Visual C++ x64 runtime and Apple USB transport may be needed. See START-HERE.md.
- No assurance that Apple private endpoints continue working or that an arbitrary IPA can be re-signed; Apple does not guarantee this workflow.
- Apple limits on free profiles (7 days), app IDs and devices apply. No jailbreak, DRM bypass, certificate-revocation automation or exploit-based signing is exposed.
- Secure failures are deliberate: no TLS verification bypass, non-Apple destination, proxy or redirect fallback is allowed in the patched HTTP client. Apple endpoint changes can stop installation until re-reviewed.
- A first-party Apple APK library is proprietary and not part of the open-source audit. The device runtime build recipe references a legacy package for the local USB ABI; security review/modernization remains open. See SECURITY.md.
- No automatic background refresh or scheduling: manually select Refresh in the app, with Apple login as prompted.

See START-HERE.md for detailed steps, BUILD.md for rebuild, SECURITY.md for review and TESTS.md for validation.

## Launcher hotfix 0.2.1
See HOTFIX-0.2.1.md. Engine version remains 0.2.0-hardened; runtime hashes are identical.

## Apple TLS hotfix 0.2.2
See APPLE-TRUST.md. The Windows curl preflight checks Apple TLS using the exact official root (HTTP 200/401); the existing original engine uses the newly combined app-local trust bundle and its original mandatory TLS verification.

## Git-managed installation (recommended)
This private repository includes the original cross-compiled Windows x64 engine, runtime DLLs and hash manifest. Clone once using Git for Windows or GitHub Desktop; no separate archive extraction, compiler or build tool is required to run the pilot.
```powershell
git clone https://github.com/weweb12/localsideload.git
cd localsideload
.\Launch.cmd
```
Close the application, then double-click Update.cmd or run git pull --ff-only to update the same folder. Open Launch.cmd again after updating. Your signing configuration and install history stay under %LOCALAPPDATA%\LocalSideload and are not committed. Do not put IPA files, credentials, signing certificates/private keys, provisioning data, or device pairing records into this repository.
0.2.3 includes the official Apple root DER already in the original source, validated against its published SHA-256. No manual certificate download or Windows trust-store change is necessary. The engine remains 0.2.0-hardened. Actual signing and in-place refresh are not yet validated on the iPhone.

## Machine-provisioning diagnostic (27 December 2026)
If installation fails with `plist.InvalidIndexException` before Apple account prompts, close the GUI and run `Diagnose.cmd`. It performs a secure, credential-free lookup with the existing local provisioning identity, reporting HTTP status and whether expected URL-bag fields are present. After a successful lookup, you may explicitly approve one start-provisioning POST to the validated Apple endpoint. This may create a temporary server session but does not complete provisioning, install anything, print identifiers/challenges, or change local provisioning files. Share only its displayed diagnostic summary. This diagnostic is not a signing-engine fix.

## Native provisioning revision 0.2.4 (build branch)
**Candidate source only until the Windows Actions build succeeds and the new executable and manifest are published together. Do not launch this branch with the old runtime.** The native flow now validates Apple HTTP status, plist types, required fields, explicit error codes, and completion of the ADI handshake, emitting fixed stage labels for failure. Unused routing metadata is no longer mandatory. The original Apple TLS and host restrictions remain in force. No alternate signing provider or relay has been introduced. The main branch remains on the last verified runtime until the build passes.
