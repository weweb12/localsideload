# Validation

Run python tests/check.py locally for input hash checks, embedded certificate pins, workflow triggers and source checks. These are guardrails, not a security audit. An optional output path generates a non-runnable IPA with a small existing app signature slot and an unsigned arm64 framework in a one-slice universal binary.

The Windows workflow checks the compiled engine version and plist handling. It uses an ephemeral synthetic key and a synthetic profile to test the signing pipe, requires two verified RSA operations, checks that the pre-signed branch does not request signing and confirms source bytes are unchanged. The synthetic profile can enter the test harness only. Test mode cannot deploy. The normal profile verifier must reject the fake unsigned input. Additional negative cases include the wrong app, wrong device and expired date.

Test exit codes indicate the last stage. 10 means engine startup, 11 archive, 12 fixture key, 13 negative profile cases, 14 fixture parsing, 15 native bundle, 16 nested signing, 17 check-only completion, 18 pre-signed routing.

Passing CI does not demonstrate real profile acceptance, independent Apple code-signature validation, USB trust, installation, launch or data retention. Validate those manually on a backed-up device. The workflow never tests a real Apple account. Use START-HERE.md. A missing profile or unrelated key must stop before device staging. A new install must reject an existing app. An update with no matching receipt must be blocked.


Stage 19 runs PortalTests with an in-memory HTTP handler and synthetic certificates. The separate console test project can run it without the native D program. It checks new registrations, existing-identity reuse, full App ID quota, wrong team, consent refusal, redirect and HTTP failure, certificate mismatch, certificate trust rejection, malformed status and rejection of an invalid profile. The mocks cannot establish real account sign-in, CNG persistence, Apple profile issuance or iOS installation.

## Scoped connection and free-team guards (January 1, 2027)

- `python tests/test_connection_policy.py` uses only local synthetic TLS certificates and loopback, requires OpenSSL and curl, and checks the bundled root SHA-256, rejection of default/unrelated roots and wrong hostname, explicit CA HTTP 401 and blocked redirect even in the presence of a permissive curl configuration. This is a portable policy test, not a Schannel/PowerShell test.
- `powershell.exe -NoProfile -File app/Test-AppleConnection.ps1 -SelfTestOnly` verifies the pinned DER-to-PEM conversion and rejects a changed root without making any network requests. The optional `Check-Apple-Connection.cmd` makes three credential-free checks against fixed Apple HTTPS hosts. It does not install certificates or authenticate.
- The mock portal tests additionally reject a missing or unexpected App ID quota ceiling, impossible availability and a full device list before mutations. Parse-only fixtures verify seven-day lifetime, get-task-allow and device count; real production material must still pass CMS verification. Run the existing .NET test project on a suitable development machine.
- Local results: Python loopback tests, static diagnostic/provisioning guardrails and synthetic IPA fixture generation passed. Windows script execution, compiled fixtures, real authentication, profile issuance and USB install are not confirmed. No workflows run.
