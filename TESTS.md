# 0.2.0 verification record (26 December 2026)

## Executed in this workspace
- Pinned DUB dependency archives acquired and hashed; local patched requests selected.
- LDC 1.34.0 cross compiler and linker successfully produced a Windows x64 PE console executable from the complete hardened engine, including provisioning, signing, USB and preflight paths.
- PE/COFF import inspection: KERNEL32, USER32, ADVAPI32, WS2_32, vcruntime140, ucrtbase; runtime DLL imports inspected separately. The required USB wrapper symbols matched the candidate DLL exports. Legacy plist binding uses its existing plist-to-XML/bin free functions, not the newer plist_mem_free export.
- PowerShell script parser checks; C# process bridge compilation; valid synthetic IPA SHA256; missing app, path traversal and multiple-app rejection; mock prompt/output isolation/result/exit-code protocol. See tests/Test-Frontend.ps1.
- D allowlist function compiled and unit tested, covering Apple domains, scheme, port, userinfo, suffix attacks and loopback.
- Runtime manifest generated and verified for every shipped file. ZIP integrity checked after packaging.

## Pending physical acceptance
- Actual Windows process start and DLL binding, credential-free Apple HTTPS check, USB device enumeration and trusted handshake.
- Current Apple APK authentication libraries, free-team login, 2FA and personal-team device/certificate/profile APIs.
- Install and launch on actual iPhone, refresh without data loss, expiration recovery, different device/team/IPA rejection, network and cancellation cases. Use a test account and harmless test IPA.
- Actual network capture verifying no third-party destinations, comprehensive TLS integration tests, independent code/dependency security review, modern USB DLL replacement, and native Windows reproducibility.

Passing cross-compilation, static review and mock tests are not substitutes for execution on Windows and a physical iPhone. This pilot is not a claim of guaranteed compatibility or perfection.

## 0.2.1 launcher hotfix (27 December 2026)
Original ZIP recovered and all nine runtime file hashes revalidated. New ZIP checked for corruption and runtime files compared byte-for-byte against original. JSON array normalization, missing/extra/modified/duplicate runtime regression tests included in tests/Test-RuntimeIntegrity.ps1; executing them on Windows PowerShell 5.1 remains pending. No new engine build or physical device test.

## 0.2.2 launcher trust hotfix
Native runtime files and manifest compared byte-for-byte to 0.2.1. ZIP integrity and SHA-256 verified. Test-AppleTrust.ps1 supplied for actual PowerShell 5.1 execution; not run in this Linux workspace. Actual engine provisioning TLS and sign-in remain pending.

## 0.2.3 Git-managed pilot
The bundled Apple root DER fingerprint matches Apple official documentation; verified using SHA256 and OpenSSL certificate inspection. Changed launcher to use this root rather than the temp file. Added git checkout byte preservation and update script. Windows execution of revised launcher still pending; native engine unchanged.

## Provisioning lookup diagnostic
Added Diagnose.cmd and app/Diagnose-Provisioning.ps1 to isolate pre-login URL bag errors. The original pinned Provision dependency consumes plist fields without checking response status or field presence. The diagnostic does not modify the native signing engine or Apple provisioning identity. It checks the SHA-256-pinned root, uses Windows curl with certificate validation and the same URL-bag request headers, prints only status/field-presence booleans, and removes any temporary response. Run the offline XML fixtures with `powershell -NoProfile -ExecutionPolicy Bypass -File app\Diagnose-Provisioning.ps1 -SelfTest`. Windows PowerShell execution and live Apple endpoint results are pending.

### Diagnostic revision
First Windows run stopped before network lookup. The script had assumed a 16-character local UUID, while the pinned engine reinterprets a uint array as bytes, potentially producing 64 hexadecimal characters. Both lengths are now accepted and checked by offline fixtures; safe step labels and field-format booleans are printed. The Apple signing engine is unchanged. Windows execution remains pending.

### Start-provisioning probe
The Windows lookup diagnostic returned HTTP 200 with both expected URL fields present. Added a single optional start-provisioning request, only with explicit user consent, against an HTTPS Apple-domain URL from the validated response. It checks the response dictionary and challenge presence and prints only numeric status codes, not response bodies or identifiers. Does not finish provisioning. Added offline fixtures for URL policy, successful challenge and numeric error responses. Native runtime remains unchanged; live start request and PowerShell fixture execution are pending.

## 0.2.4 native provisioning candidate
The user's Windows curl diagnostic succeeded for both URL lookup and start challenge (HTTP 200, challenge present, ec=0). This isolates failure to the native request or ADI handshake, not USB or initial Apple server availability. Replaced the pinned library's unchecked provisioning response parsing with a local validated session preserving ADI's start/end protocol, explicit safe stage errors, and optional unused routing information. Added synthetic parser tests in the CLI and a bounded manual Windows workflow that verifies and reuses the existing DLLs, builds just the executable, tests it, and produces a paired hash manifest. Source inspection only: compilation, Windows execution, Apple machine-provisioning, authentication and installation are not yet verified. Do not promote to main until a successful build artifact is inspected.

### Windows CI first attempt
Run 52115742372 successfully installed the D compiler and MSVC environment. All seven PowerShell files parsed successfully and the C# process bridge compiled. The test harness stopped on a missing System.IO.Compression assembly when constructing a ZIP fixture; native engine compilation did not run. Explicitly load both compression assemblies and use process-scoped execution policy only for the synthetic child fixture. Re-run the updated branch to verify.

### Windows CI second attempt
Run 52116159771 passed all PowerShell parser checks, the C# process bridge compile, and real ZIP/IPA validity and malicious-path fixtures. The external PowerShell mock process failed its stdin/stdout test before native compilation. Replace it with a synthetic C# console executable compiled with the installed Windows .NET Framework compiler, retaining the same prompt/response, output-filter and exit assertions and printing safe failure flags. The GUI defers completion when final protocol lines remain queued. Run independent offline policy checks and native compilation even when an earlier frontend test fails, but do not upload a release artifact unless all steps pass. No new native binary yet.

### Windows CI third attempt
Run 52117419017 built and linked the native Windows x64 engine with the hardened local requests library, executed its version and synthetic provisioning parser tests successfully, and passed the credential-free PowerShell diagnostic fixtures. The mock console engine received incorrect first-line input (exit 2); the exact bytes were not logged. To remove dependence on .NET Framework's console-derived encoding, the bridge now writes explicit BOM-free UTF-8 bytes and the fixture checks account, non-ASCII password and 2FA bytes directly. The separate debug-mode LDC endpoint test invocation crashed with illegal instruction 0xC000001D; endpoint tests now run inside the release executable with enforced checks retained in release builds, and the build requires their success marker. Artifact upload was skipped because the full run failed. No usable new package or physical installation yet. These corrections require Windows CI validation.

### Windows CI fourth attempt
Run 52118360409 passed the compiled native engine version, policy and provisioning parser tests, as well as the independent diagnostic fixtures. The input fixture failed on the first line even with explicit raw UTF-8 writes. Inspection of Microsoft's .NET Framework reference source shows Process.Start initializes a console-encoding StreamWriter and sets AutoFlush immediately, which can write a BOM before the bridge gets control. The correction adds a fixed non-secret handshake before any Apple request; the engine accepts exactly the token with or without a leading UTF-8 BOM, and all later credential bytes remain unmodified. The GUI automatically responds to the handshake without a dialog. Windows CI now also uses the newly built native executable to exercise the actual handshake, synthetic account/password/2FA flow, result marker and exit code. No credentials or network access in these fixtures. The workflow now fails fast on the cheap mock and diagnostic checks before acquiring the compiler, to avoid unnecessary runner time. All Windows checks must pass before promotion.

## Windows run 52120077040 (commit 1a71fe6)
Passed offline diagnostics, IPA fixtures, native provisioning parser, endpoint policy and synthetic account/password/2FA on both mock and real engines. Parent prefix 3 bytes, child prefix 0. Verified artifact SHA-256 387f5a7ab35f6e829d0b323141a3da26f044352c9f1faf5773041941404f9439, PE x64 header and all nine runtime hashes. Only sideloader.exe changed in runtime. Live Apple services and iPhone installation remain unverified.
