# Personal Team research branch

Status as of December 29, 2026 — post-authentication developer workflow prototype. No verified Windows Personal Team sign-in provider. This branch is not ready to sign a user's unsigned IPA without existing signing material.

## Findings

- Apple's documented free account route creates a Personal Team in Xcode. App IDs, device registrations and installed-app provisioning are subject to seven-day limits. See [Apple Developer account overview](https://developer.apple.com/help/account/basics/about-your-developer-account/).
- [Apple Devices for Windows](https://support.apple.com/guide/devices-windows/welcome/windows) documents synchronization, device management, backup and restore. USB discovery and trust are distinct from developer account authentication. No supported free developer sign-in API was identified in this Windows app.
- [Sideloadly's changelog](https://sideloadly.io/changelog.html) describes local iTunes authentication data and a newer built-in alternative. Its [setup page](https://sideloadly.io/) still lists desktop iTunes and iCloud for Windows. Its [privacy policy](https://sideloadly.io/privacy.html) separately describes optional remote authentication data. Public documentation is insufficient to independently implement its proprietary local method for Apple Devices.
- An [isideload issue](https://github.com/nab138/isideload/issues/27) reported successful Windows signing in October using classic iCloud components. That is community evidence for a particular setup, not validation of the current Apple Devices package.
- A [November SideStore issue](https://github.com/SideStore/SideStore/issues/1745) describes the same -29003 failure during Android-based machine provisioning. This agrees with the failure observed before LocalSideload's Apple sign-in. A public or self-hosted relay is not part of this project.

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
