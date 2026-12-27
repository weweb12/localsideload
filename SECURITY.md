# Source review and security acceptance gate
## Scope and findings
Reviewed upstream CLI, application extraction, signing dispatch, certificate identity, USB and installation flow, hardcoded network destinations, GrandSlam authentication, and the pinned Provision library's network call sites. Also inspected the requests dependency's redirect/proxy handling and OpenSSL transport. This is targeted static source review, not a full independent audit of all transitive packages or Apple's proprietary binary libraries.

| Component | Finding | Change |
|---|---|---|
| Sideloader Apple account & APK requests | TLS peer check disabled | Enable verification |
| Provision v645d56d | Also disables peer verification; looks up URL bag directly from Apple | Hardened requests dependency ignores requests to disable verification |
| requests HTTP | Can follow redirects, use proxy environment, lacks explicit hostname check; handshake checks only -1 | Apple/mzstatic HTTPS suffix+port+userinfo allowlist; no redirects/proxies; mandatory CA and hostname verification; TLS >=1.2, require handshake return 1 |
| Windows password input | Upstream printed cleartext password entry in terminal | GUI provides masked prompt via stdin; raw engine output discarded; trace disabled |
| IPA extraction | Predictable temporary directory removed recursively, unchecked archive entry paths | Random unique staging directory, path checks, cleanup after install; engine and GUI limit expanded size, input limit 2 GB, reserved name/path checks, executable path validation, reject encrypted Mach-O |
| Refresh identity | First team selected silently, bundle ID rewritten | Restrict to one team; expected team/bundle checked; wrapper also checks USB device/hash; engine performs explicit install or upgrade after lookup |
| Extensions | Main app profile requested for each extension | Request matching profile per app ID |
| Old native build | Legacy Windows USB library bundle (2021) | SHA256 pinned; OpenSSL 3 required for HTTPS; local USB compatibility and dependency security still not verified |

## 0.2.0 hardening
- Restrict the CLI to install, USB enumeration, credential-free Apple HTTPS/plist check and version. Do not expose TrollStore signing, SideStore pairing-file extraction, device/certificate administration or revocation.
- Require USB device selection and a trusted lockdown handshake before account login. Check whether the final app identifier is already installed before Apple certificate/device mutations. Refuse unrecorded replacement or missing refresh target. Invoke synchronous install or upgrade and require the installed app lookup to succeed.
- Random per-operation PublicStaging directory; never erase shared PublicStaging. Stream chunks with partial write handling. Cleanup only own directory where safe. If an operation fails after installation begins, preserve uncertain staging rather than deleting active transfer data.
- Normalize the code-resource path separators for iOS; reject encrypted Mach-O binaries and malformed basic load command/header boundaries. Do not unconditionally request app groups for ordinary apps. Apps requiring special entitlements are not supported.
- Explicit public trust bundle for HTTPS, checked by runtime manifest. No default CA-directory trust, system root modification or custom proxy fallback. The GUI removes proxy, keylog and OpenSSL configuration environment variables. This is not public-key pinning or a network sandbox.
- History corruption disables both install and refresh, exact result validation includes expected bundle/team/device, one GUI instance per user.
- Credential-free preflight is a valid TLS and plist smoke test only; it does not establish full provisioning functionality.

## Runtime destinations
- gsa.apple.com: GrandSlam account, 2FA and machine provisioning.
- developerservices2.apple.com: personal team, certificate, device, app identifiers and profiles.
- apps.mzstatic.com: first-use Apple Music package providing Apple's local ADI libraries.
- Other HTTPS hosts strictly within apple.com or mzstatic.com may be returned by authenticated Apple URL bag. No third-party relays are intended. The patched requests client checks domain boundary, HTTPS/443, no credentials in URI, rejects redirect following and disables proxy configuration.
- GitHub URLs in code are attribution/documentation or dependency acquisition during build, not runtime authentication endpoints.

The allowlist applies to the reviewed D HTTP library. **It is not an OS-enforced network sandbox**; proprietary Apple shared libraries and other native DLLs cannot be statically certified by this review. No traffic capture or credential-bearing test was performed. If absolute network enforcement is required, implement a narrowly scoped outbound policy using OS-level application firewall and DNS/endpoint validation, and test it with the exact artifact before credentials are used.

## Required before live credentials
1. Cross-compiled pilot built from pinned source. Confirm its runtime manifest and run the credential-free connection check on Windows. Confirm native rebuild from the hardened requests copy for release.
2. Test HTTP client using synthetic inputs: non-Apple host, HTTP, userinfo, non-443 port, redirect, invalid CA, wrong hostname, and handshake failure must fail closed. Confirm valid Apple server certificate accepted. Use a test setup without real credentials.
3. Inspect runtime manifest and dependencies; confirm supported OpenSSL 3 and update legacy USB transport. Verify source/licenses for binary distribution.
4. Verify no non-Apple DNS/HTTPS connections by capture on a clean test machine. Ordinary Windows system traffic is distinct from app process traffic.
5. With a non-primary test Apple account, test login, 2FA, profile generation, and app install on a consenting test phone; verify app launches.
6. Create non-sensitive data in test app; refresh in place with original IPA, same team and device. Verify data remains and a new profile is effective. Test wrong device, changed IPA, wrong team, network failure, expired app and cancellation.
7. Recoverable failure must not automatically uninstall apps, revoke other certificates, alter global trust stores, or change security settings. Keep device/app backups.

## Residual risks
Apple private APIs and the Apple Music ADI library may change or fail; these cannot be substituted by our own server while maintaining standard Apple-trusted provisioning. The base engine stores key material locally. The upstream sign/install code and all third-party dependency code require further independent review. The GUI has no telemetry or update service, and does not expose exploit-based signing.
