# Start here — 0.3.1 Personal Team research preview

1. Leave Apple Devices installed. Connect your unlocked iPhone over USB, trust this computer and check that Apple Devices lists it.
2. In a source checkout you can run Check-PC.cmd before building. It reports package and USB status and counts possible local development identities. It does not open a private key, search your files, sign in or install anything. A nonzero count still requires a matching profile.
3. For an unsigned app you need a valid Apple-issued .mobileprovision for your exact bundle and iPhone, plus the matching development certificate with private key. If you have neither, stop here. A Windows build alone cannot issue them.
4. Use the portable artifact or follow BUILD.md to import it in your checkout. Open Launch.cmd. You should see LocalSideload 0.3.1 research and the USB device.
5. Choose the original .ipa. For a pre-signed IPA leave both other fields empty. For local signing choose the profile, then choose a .p12 or .pfx if your key is outside Windows Personal.
6. Choose Check IPA only. The optional password prompt is only for the local certificate file. Never enter an Apple ID password or a verification code. Checking a signing operation uses a temporary copy and does not install anything.
7. If the displayed app, team and expiry are correct, choose Install new app. Keep the phone connected. After iOS confirms installation, verify that the app launches. iOS may require Developer Mode under Settings > Privacy & Security and trust under Settings > General > VPN & Device Management.
8. For a later update, back up important data first. Use the same team, bundle and device, supply fresh valid signing material if necessary and choose Update recorded app. This cannot extend a profile's expiry. Updating in place normally retains app data, but migrations and iOS behavior are outside this tool's control. Do not delete the app to resolve an error.

Send only a sanitized error or failed workflow step. Keep device IDs, passwords, profiles, certificates and private keys to yourself.
