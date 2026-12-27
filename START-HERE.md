# LocalSideload 0.2.0 — pilot setup and acceptance test

This is a Windows x64 cross-compiled pilot, not a hardware-verified release. No third-party sideloading application or hosted anisette relay is required by the reviewed code. Apple must issue the development certificate and profile. Private Apple APIs and proprietary Apple ADI libraries remain a dependency. Do not use a primary Apple Account, irreplaceable app data, or an IPA from an untrusted source in this pilot.

## 1. What to prepare on Windows
1. Settings > System > About: confirm Windows 10 or 11 and “64-bit operating system, x64-based processor.” ARM64 Windows is not verified.
2. A data-capable USB-to-Lightning cable for an iPhone 14 Pro Max. Charge the phone and unlock it.
3. Your original, authorized, unencrypted arm64 IPA, preferably a small test app first. No attempt is made to decrypt App Store software. The input limit is 2 GB and extracted limit 12 GB.
4. Microsoft Visual C++ x64 Redistributable: if missing, use the official Microsoft link https://aka.ms/vc14/vc_redist.x64.exe and choose Install or Repair. Do not download random DLLs.
5. Apple Mobile Device USB transport/service: if the computer already detects and trusts the device, no reinstall is necessary. Otherwise use the official free Apple Devices app in Microsoft Store (Apple Inc.) to obtain its driver and verify detection. If Apple Devices does not supply a usable usbmux service on this machine, report that instead of installing an arbitrary driver. The Apple software is not our signing application and is not a third-party service.
6. Internet access to Apple, not a VPN or relay. Do not disable antivirus, SmartScreen, TLS verification, or firewall to troubleshoot.
7. Create a separate free Apple Account at https://account.apple.com/ and register at https://developer.apple.com/account/; accept the free developer agreement, enable 2FA and do not enroll in the paid Developer Program. The iPhone does not need to sign out of iCloud.

## 2. Launch and run tests before sign-in
1. Extract the whole ZIP to a local user-owned folder, e.g. C:\Users\YourName\Documents\LocalSideload. Do not open Launch.cmd from inside the ZIP.
2. Double-click Launch.cmd. It runs the local PowerShell GUI; not as administrator. It does not change machine-wide script policy.
3. Check that the engine version and hash manifest pass. If startup fails, send the error text, not your credentials. This pilot is unsigned; do not bypass your organization's security controls.
4. Click **Check Apple connection**. This makes a credential-free HTTPS request to Apple's provisioning endpoint and checks the local plist library. If it fails, stop. No Apple ID is needed for this check. The install/refresh buttons remain disabled until it succeeds.
5. Connect the unlocked iPhone and tap **Trust** on “Trust This Computer?”, enter device passcode on the phone if asked, then click **Detect iPhone**. Select your phone from the connected USB devices. If not found, try a data cable, another port and confirm Apple Devices sees the phone.
6. Please report these results and iOS version (Settings > General > About > iOS Version) for the first hardware acceptance pass. Do not send email/password/2FA, UDID, pairing records or local private keys.

## 3. Install a harmless test IPA (after initial checks)
1. Make a backup of any existing important app data using Apple/device or in-app backup. Start with an authorized test app containing no important data. The first installation changes its identifier to an identifier associated with your signing team; it is not an update to the original App Store app.
2. Click Browse IPA and choose the original file. Click Install IPA.
3. The first signing attempt may prompt for consent to download authentication libraries directly from Apple. The files are proprietary Apple libraries; the pilot does not claim to audit their binary behavior. A failure may mean Apple changed this package or its available architectures. Do not source alternate libraries from unknown websites.
4. Enter your separate Apple Account and password only in the local application's dialog. Approve/enter 2FA when prompted, on your own device. The GUI does not store the password or code. Do not send either in chat. Apple issues the certificate/profile.
5. Keep the phone unlocked and connected until the operation reports completion. Do not interrupt the USB transfer. If it fails, copy only the error type/code. Do not delete any installed apps or revoke certificates.
6. If prompted, enable Developer Mode: iPhone Settings > Privacy & Security > Developer Mode > On > Restart > Enable, confirm device passcode. The toggle may appear after pairing or attempted developer installation. This reduces some device security protections. Do not force it if absent.
7. If iOS requires you to trust the developer, follow its prompt in Settings > General > VPN & Device Management and trust only the Apple Account you used. Menu availability varies by iOS. Do not install an unfamiliar configuration profile or trust an unrelated developer.
8. Open the app manually. Installation success from the device is not evidence that the app actually launches. Record whether it launches and create harmless test data.

## 4. Refresh and verify data
- Apple personal-team profiles expire 7 days from issuance. A free account currently supports up to 3 apps on a device, 10 App IDs and 3 registered devices; extensions may consume additional IDs.
- Keep the same original IPA bytes, Apple signing account/team, phone and local configuration (%LOCALAPPDATA%\LocalSideload).
- The history gives a reminder around day six (an estimate, not the profile's actual timestamp). Refresh earlier if uncertain.
- Connect the same phone. Open LocalSideload, Check Apple connection, Detect iPhone. Select its record in the history and click Refresh selected app. Follow local authentication prompts. Do not delete the app before refreshing.
- Engine refuses missing/mismatched team, changed IPA hash, wrong device, mismatched bundle identity and accidental replacement of unrecorded existing app. It uses the installation proxy's in-place upgrade; it never invokes uninstall.
- Open the app and check that your harmless test data remains and the app operates normally. Repeat before expiration; preservation must be verified on this device. An expired app generally stops opening rather than deleting its data; a same-identity successful re-sign can restore launch, but this path is not yet tested.
- If history is corrupt, a previous install succeeded but history failed to save, or data disappears, STOP. Preserve the history/configuration and installed app. Do not reinstall, delete the app or clear signing state.

## 5. Report results
Windows edition and architecture; iOS version; engine readiness; Apple connection result; USB detection result; non-sensitive error code or app-launch/refresh outcome. Never send Apple credentials, 2FA, UDID, certificates/private keys, provisioning data or pairing files. Test only with your own authorized app and phone.

Official references:
- https://developer.apple.com/help/account/basics/about-your-developer-account
- https://developer.apple.com/documentation/xcode/enabling-developer-mode-on-a-device/
- https://support.apple.com/en-gb/108643
- https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist
