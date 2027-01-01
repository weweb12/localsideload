# LocalSideload 0.3.1 Personal Team research preview

Experimental offline USB installer and local development signer. The Personal Team branch also contains a disabled developer-service prototype and simulated tests. Read [FREE-PROVISIONING.md](FREE-PROVISIONING.md) before building. This is a source branch for manual validation. See [Start here](START-HERE.md), [Build](BUILD.md), [Tests](TESTS.md) and [Security](SECURITY.md).

Keep the Apple Devices app installed. It supplies Windows device connectivity. LocalSideload detects the package version and uses the USB connection through libimobiledevice. It does not load private Apple Devices DLLs or require iCloud, iTunes, an Android runtime, a sideloading service, or an Apple password.

**Important limitation** — The previous Apple machine registration request failed with -29003. This branch removes that request. It cannot register an Apple account, create signing materials or renew a free profile. An unsigned app still needs a current matching Apple profile plus a signing identity with its private key. Windows device pairing does not supply them. Apple's documented Personal Team path uses [Xcode](https://developer.apple.com/support/compare-memberships/).

## What's included

- Install an already development-signed IPA with an embedded profile, or re-sign a temporary copy with your existing local credentials.
- Verify the profile CMS signature and pinned chain, current expiry, exact team and bundle ID, device membership, and local identity for signing. Read from Windows Personal or use an ephemeral PFX import.
- Apply the 0.3.0 single-thread framework signing fix and Mach-O changes to the D engine. Handle a single arm64 slice. No classic iCloud helper or prebuilt application executables from the 0.3.0 archive.
- Use a separate update operation with a local receipt. No deliberate uninstall function or automatic certificate revocation.
- Build both executables and test with simulated app structures using a manual GitHub Actions workflow. No automatic build or publishing.

## Scope

Test only with trusted, personally built, simple iOS development IPAs. One app, no extensions, no encrypted content, no wildcard app IDs. Local signing targets single-slice arm64, RSA 2048, Apple WWDR G3, and simple entitlements. Apps requiring complex capabilities, extra provisioning profiles or different signing chains may fail. iOS decides whether the app can be installed and launched. The pre-signed path checks the profile and presence of signature resources, without validating every executable signature locally.

The active build is defined by engine/sideloader/dub.json and app/LocalSideload.csproj. Unused upstream UI and HTTP library sources are historical references only. Their instructions are not applicable to this build. See [notices](licenses/NOTICE.md).

## Optional Apple connectivity diagnostic

On the research branch, `Check-Apple-Connection.cmd` tests direct Apple HTTPS without passwords, additional installations, certificate store changes or any signing request. Its scoped GSA trust check addresses the diagnosed Windows root error, not free account authentication. Free provisioning is still unavailable for an unsigned IPA without signing material. See [tests](TESTS.md) for what has and has not been verified.
