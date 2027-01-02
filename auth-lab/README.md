# LocalSideload direct Apple authentication laboratory

Status: **experimental lab; Windows worker initialization, live Apple machine provisioning, SRP proof and trusted-device verification confirmed by the user. Developer-token issuance and free signing are still unverified.**
The normal LocalSideload UI and the existing `IPersonalSession` release gate are unchanged.

This is executable authentication logic, not another library inventory. It is an independent
developer test host for the user's verified Microsoft Store iTunes 12.13.12.3 x64
`CoreADI.dll` (SHA-256 `1a75abd4891fab507a6fae3ab112f42a43da0c45b9e0fec7cbef45b946c7dcae`).
No Apple binary is included, downloaded or installed by the laboratory.

## Architecture and boundaries

- `adi-worker` is a standalone GPL-2.0-only Rust executable, independently built,
  using the `adi-windows` guest runtime at the exact
  [upstream revision](https://github.com/fdkevin0/anisette-server-rs/tree/e0bbbd455b5b48528c7973e8beba0b6e35e9fb76).
  Despite the upstream repository name, this executable imports **only** its Windows
  ADI emulator library, not the HTTP server. It reads a pinned DLL as data, initializes
  the isolated guest, performs native ADI start/finish/OTP commands and keeps
  the virtual filesystem in memory. It uses a bounded JSON-lines protocol over
  inherited private subprocess pipes. It never intentionally invokes host Apple
  libraries, reads iTunes' ADI state, writes ADI files to the host, starts a server,
  or receives Apple Account passwords or verification codes.
- `auth_provider.py` (GPL-3.0-only) is a separate test program. The lab only
  communicates with the independently executed worker via a small stdio protocol;
  no GPL-2.0-only code is linked into LocalSideload. The worker's license and
  upstream source reference are retained. Do not distribute a worker binary
  without reviewing license notices and providing required corresponding source.
- The host handles the Apple machine challenge, server reply and OTP generation.
  It implements SHA-256 SRP (`s2k`, `s2k_fo`), server proof verification,
  session decryption, trusted-device verification, one reauthentication after
  successful 2FA, token request and AES-GCM token authentication, and read-only
  developer team/quota queries. Based on the historical GPL-3.0 Sideloader
  authentication flow (see [Dadoum/Sideloader](https://github.com/Dadoum/Sideloader)).
  The SRP arithmetic is experimental Python big-integer code, not a constant-time
  cryptographic library. AES and padding use the local `cryptography` package.
  Independent review is required before production credential input.
- The host constructs a profile from the real Windows version and verified
  installed iTunes version, rather than representing the PC as a Mac. The
  historical CFNetwork user-agent is not a verified modern iTunes client
  implementation. The upstream emulator used a different older Windows client
  profile; this profile has passed live machine provisioning and local OTP generation;
  account authentication remains unverified. There is no automatic alternate-profile or Android fallback.
- Only HTTPS to `gsa.apple.com`, `gsd.apple.com`, and
  `developerservices2.apple.com` is allowed, separated by service type.
  Direct `http.client` does not consult proxy environment variables; redirects
  fail rather than being followed. GSA uses only the hash-verified Apple Root CA
  in a dedicated TLS context with hostname verification. Developer services
  use ordinary OS/Python TLS trust, with explicit contexts that do not enable
  TLS session-key logging from SSLKEYLOGFILE; no Windows root-store modification or TLS
  verification bypass. TLS revocation policy has not been independently audited.
- Each run has a fresh dedicated guest identity and does not persist credentials,
  session tokens, or ADI state. This is intentional for the first experiment;
  persistent identity, refresh, secure storage and recoverability remain future
  integration tasks. Python immutable strings/bytes are not guaranteed to be
  zeroized, and private process pipes are not a security boundary against
  local administrators or hostile processes running as the same user.
- A verified worker SHA-256 supplied by the developer is required to run the host.
  This is a build-integrity check, not an independent code-signing trust system.
  Review the build output and dependency sources before supplying the digest.
- The lab does not create developer certificates or profiles, register devices,
  add app IDs, revoke anything, enroll in Apple Developer Program, purchase
  anything or install an IPA. A successful quota match is not definitive proof
  of free team membership. Apple device provisioning itself may create a
  server-side machine authentication record. Real sign-in can trigger Apple's
  account security policies; use only a spare account you control, stop after
  rejection, do not repeatedly try to sign in, and do not send secrets to chat.

## Validation conducted in the development environment

```
cd auth-lab
python -m unittest -v test_auth_provider
```

22 tests passed after the January 1 account-request correction (Linux Python 3.12, cryptography 50.0.0). Tests do not contact Apple.
An independent synthetic SRP **server** computes the verifier and shared secret,
validates the host's proof and creates authenticated session/token fixtures.
The suite exercises both password transforms, 2FA with and without explicit
challenge, developer rejection (-80046), wrong code, repeated 2FA, bad proof,
tampered GCM tag, duplicate plist keys, invalid public key and PBKDF iteration
limits, developer read-only endpoint restriction, untrusted URL bags and HTTP
redirect, root/binary/worker pin failures, pipe cleanup and offline-only mode.
A synthetic subprocess exercises the actual inherited-pipe implementation.
The additional tests enforce account-app metadata without changing machine provisioning, early rejection without a password prompt/retry, one password prompt after a valid challenge even with 2FA, and no environment-enabled TLS key log. Fixtures alone do not prove live Apple compatibility.

## Developer build (not ready for end users)

No GitHub Actions run is required to review the source. The laboratory is not
part of the existing Windows workflow or the portable LocalSideload app.
This Linux environment has no Rust or Windows SDK. The user built and tested the worker on Windows, including real DLL initialization and machine provisioning. The user's generated Cargo.lock has now passed a structural source and checksum review and is committed; this is not a complete security audit of every dependency.
A developer machine with Rust 1.100.1, MSVC/CMake/Ninja/Clang tooling needed
by Unicorn and Python with the reviewed cryptography dependency is required
to prepare a dependency lock/cache and compile. Dependency retrieval is a
separate build-time operation, never performed by the runtime. Before building:

1. Use the committed Cargo.lock, whose SHA-256 is pinned in Build-Worker.ps1.
   In a controlled developer environment, fetch locked dependencies only:
   `cargo +1.100.1-x86_64-pc-windows-msvc fetch --locked --manifest-path ./adi-worker/Cargo.toml --target x86_64-pc-windows-msvc` from auth-lab. Review dependency licenses and advisories before distribution or real account sign-in.
2. Run the offline unit tests and build in `Build-Worker.ps1`. This script
   deliberately fails without a lock and a populated cache; it installs nothing.
3. Review the worker and record its expected SHA-256. On the actual x64 Windows PC,
   run the offline worker initialization using the exact installed DLL. The
   development launcher checks package identity and worker hash, and changes no
   permissions. The source test host requires a developer-provided Python
   runtime; eventual distribution should bundle the reviewed runtime so the
   user does not need to install Python or Rust.

Developer example (only after the worker has been independently built and reviewed):
```powershell
.\auth-lab\Run-AuthLab.ps1 -Worker C:\path\to\localsideload-adi-worker.exe -WorkerSha256 VERIFIED_BUILD_HASH -Mode Offline
```

Use the same trusted worker/hash, change only `-Mode Machine` to opt into the
real credential-free Apple machine exchange. If that succeeds, and only after
reviewing the credential-handling implementation, `-Mode SignIn` performs a
real account login and read-only developer lookup. Each live mode requires
explicit interactive confirmation. If any stage fails, stop and report only
the sanitized stage code. Do not share credentials, tokens or raw response
data. Do not use these development commands until a worker build is available.

The remaining end-to-end validation gate is:
Windows compilation + offline real DLL execution -> Apple machine provisioning
-> actual Apple sign-in + trusted-device 2FA -> accepted read-only developer
service -> confirm free Personal Team -> integrate the session with the existing
profile issuance/signing path -> actual signed profile/IPA install and refresh.
No step has been represented as live-tested merely because a fixture passed.

## User-side Windows preparation and lockfile review (January 2027)

The user installed the exact Rust 1.100.1 x64 MSVC toolchain alongside the unchanged default, confirmed MSVC/CMake/Ninja, and installed LLVM 23.1.7 with the x64 libclang.dll available. Python 3.12.4 with existing cryptography 46.0.3 passed 16 offline host tests; 2 Linux-only synthetic subprocess tests were skipped as designed. No Apple login was attempted.

The uploaded Cargo.lock (format 4; 48,300 bytes, SHA-256 1a5205e14959eb76832fb381e45771c7160dcaf425a7e9c61997b4a625513444) contains 201 package entries, including the root worker, 198 crates.io registry entries with valid-format SHA-256 checksums and two Git crates at the exact pinned revision. All 469 dependency references resolve uniquely; no additional repositories or local path dependencies were found. The `anisette-server` executable crate is absent; upstream's shared `anisette` library includes reqwest, hyper, rustls, quinn and related network-capable dependencies. Their presence is not itself a runtime service or proof of contact. The worker does not call the upstream network API, but the entire transitive dependency source, build scripts, licenses and security advisories have not been fully audited. Do not present this review as an assurance that every dependency is safe. Fetching the pinned crates is a build-time download only, not a third-party Apple authentication service. A real Windows build, offline guest initialization and live machine provisioning subsequently succeeded, as recorded below.


## January 1, 2027 — live machine success and account-init correction

The user's Windows release compilation, offline real DLL initialization, and two explicit live machine exchanges succeeded; the second was part of SignIn. The account exchange stopped at `SignInInit.ec=-20970`, before an SRP password proof or 2FA. The original host prompted for a password before initiating the exchange, but the init request contained no password or password proof. This response is not evidence that the password was wrong.

The [December 26 xtool report](https://github.com/xtool-org/xtool/issues/566), [merged December 27 correction](https://github.com/xtool-org/xtool/pull/569), and [SideSign PR 17](https://github.com/SideStore/SideSign/pull/17) document an added app-context requirement. Our account requests lacked `capp`, removed the app-name from CPD, and used Setup rather than the requested developer-token app context. The host now names the Xcode service context consistently in the account request headers and CPD, including verification requests; it does not claim the host is a Mac or change the machine provisioning request. It does not use a third-party authentication server. This is an undocumented interoperability protocol, not an officially supported Apple Windows API.

A [January 1 SideInstaller release](https://github.com/FrizzleM/SideInstaller/releases/tag/v2.7.5) also reports a separate new rejection involving its shared serial number. That does not establish our Windows identity is affected, and we do not adopt borrowed serials, identity rotation, or automatic retries. The observed code may still represent an invalid account address or an environment rejection. A successful init is only evidence that Apple supplied the SRP challenge, not authentication or authorization. The password prompt is deferred until after a successful init with validated challenge fields; failure stops before any password prompt. The account check is still limited to read-only developer endpoints. TLS contexts now explicitly load the applicable trust roots without honoring SSLKEYLOGFILE.

No worker binary, dependencies, Apple libraries, machine metadata, workflow triggers, or release UI changed. The existing locally built worker can be reused. All 22 offline Python tests passed; no live network requests were made by the development environment. Real post-patch sign-in, 2FA, accepted developer session, free profile generation, installation, and refresh remain unverified.


## January 1, 2027 — account-init rejection persists; account-free diagnostic

After the app metadata correction, the user's live SignIn run again completed machine provisioning and local OTP generation. It stopped at `SignInInit.ec=-20970` before the revised password prompt. No password proof or account authorization occurred. This is not proof of an invalid password, and the metadata correction did not resolve the observed live rejection.

Independent reports on January 1 include [atvloadly #393](https://github.com/bitxeno/atvloadly/issues/393) and [SideInstaller 2.7.5](https://github.com/FrizzleM/SideInstaller/releases/tag/v2.7.5). Some projects report server rejection of shared serial values; these do not establish the cause for this Windows identity, and the lab does not copy or generate a Mac serial, misrepresent the host as a Mac, or loop through identities. [Sidelight's protocol notes](https://github.com/second-light/Sidelight/blob/main/docs/apple-changes.md) report an empty-account init distinguishes a request rejected before account lookup (-20970) from one returning the empty-account error (-80002). Those statuses are community observations from an undocumented protocol, not a guarantee for Windows.

A new explicit `-Mode Preflight` repeats the previously successful machine exchange once, then sends exactly one normal SRP init request using a fresh ephemeral public key and an empty account field. It never requests an account address, password, proof or verification code, never completes SRP, and never queries developer endpoints. It returns only a numeric status and stops on every result, including unexpected success. It uses the same request builder and unchanged real Windows/iTunes metadata and allowlisted TLS transport as SignIn. Because the lab uses a fresh in-memory machine identity on every run, the result is evidence for the tested client request, not a controlled comparison of the exact prior machine identity. This experiment may create an Apple machine authentication record; no personal account is submitted and no paid action exists.

Run once with the already built worker and its verified hash, using the launcher with `-Mode Preflight` instead of SignIn. Do not reattempt account sign-in in response to this diagnostic alone. The host has 25 passing offline Python tests; additions verify just one empty-account init on each possible status, early stop on malformed status, and CLI confirmation without any account/password/code prompt. No live request or GitHub Actions run was started in the development environment. The worker build and release gate are unchanged. Free developer authentication remains blocked.


## January 1, 2027 — refusal reproduced with no account; Windows request consistency

The user's one-shot Preflight at d8e1748498bc14508f5fe4a4b0d2abb4e77ec6d2 completed machine provisioning and returned -20970 with the account field empty. No account address, password, proof, code, or developer request was submitted. This demonstrates that the observed response can occur without an Apple Account, but does not isolate a particular Apple server rule, and each guest run uses a fresh machine record.

A source comparison with the [apple-auth Windows protocol implementation](https://github.com/apple-auth/apple-auth/blob/main/src/client/authentication.cpp) and [format documentation](https://github.com/apple-auth/apple-auth/blob/main/docs/formats.md) identified differences in the previously implemented account envelope. The prior code sent fresh machine authentication material only in CPD, removed the Windows client descriptor from CPD, and always supplied a zero serial sentinel. The reference client supplies associated headers and the client descriptor to the account payload and omits a serial for Windows by default. [Poki issue 1205](https://github.com/JosssphZhou/poki/issues/1205) and [BariStore notes](https://github.com/barismd/BariStore/blob/main/AGENTS.md) report use of the requesting app's own app name and bundle context. These are community references, not official Apple APIs or proof of current Windows developer authorization.

The account envelope now derives HTTP headers and CPD from one native OTP/time snapshot, preserves the actual Windows/iTunes client descriptor in the payload, and omits the no-serial sentinel for account requests. The successfully tested machine setup request structure, including its sentinel, is unchanged. The name LocalSideload and identifier io.github.weweb12.localsideload are honest local application metadata (not an Apple-registered bundle ID); the requested developer token service remains com.apple.gs.xcode.auth. No borrowed or synthesized Apple serial, alternate operating system, or identity cycling was added. No third-party library or service from these source references is imported.

The host also checks native output, without rewriting it: a 60-byte machine ID and 28-byte GrandSlam format-5 OTP envelope with a 16-byte value and Windows platform trailer 2. A format mismatch fails closed with a nonsecret stage code before any account-init request. This verifies format only, not cryptographic validity or acceptance by Apple; actual output of the user's worker under this additional check remains to be observed.

26 offline Python tests pass, including header/payload equality, correct app context, unchanged setup metadata, exactly one preflight request, and refusal to send invalid native envelopes (bad sizes, format versions, or other platform markers). No new packages, worker build, account login, live Apple request by the assistant, or CI run is required. Run at most one new Preflight with the same worker. If the result is still -20970, do not run SignIn or repeat the probe: the Windows route is still blocked and further changes need independent evidence, not serial substitution or repeated identity creation. Real sign-in, free-team authorization, signing and installation are not verified.

## January 2, 2027 — account initialization accepted; 2FA response handling

The user's real account-free init returned -80002 after the Windows request
consistency correction. The subsequent real account init accepted the SRP
challenge, and the user received a trusted-device notification/code after
entering the password. The lab stopped with InvalidApplePlist before displaying
the verification prompt. This is progress, but it does not demonstrate verified
server proof, a completed login or free-team authorization.

The former parser accepted only complete plist documents. The
[apple-auth interoperability implementation](https://github.com/apple-auth/apple-auth/blob/main/src/client/authentication.cpp)
documents decrypted SPD dictionary fragments without an enclosing plist.
The revised host recognizes exactly one bounded XML dictionary fragment after
the existing SRP M2 verification and AES-CBC/padding validation. It preserves
normal XML and binary plist support, rejects duplicate keys and malformed or
multiple-root fragments, and reports a fixed stage-specific parsing error rather
than response contents. This is a likely explanation for the observed failure;
the real response was not captured and the precise failing format remains
unconfirmed until a new test.

The 2FA state check now recognizes both outer and decrypted-session status,
including a trusted-device action with a 200 outer status. A received code
can be entered immediately in the hidden prompt without sending a second
notification. Only if Apple explicitly requested the trusted-device action and
no code arrived can the user enter REQUEST to initiate one notification;
repeated requests, unsupported SMS/other actions, invalid codes, ambiguous
verification responses and repeated challenges stop. The code is submitted
only to the allowlisted Apple HTTPS validation endpoint, with explicit Apple
success required before SRP reauthentication and read-only developer lookup.

All 31 offline tests passed, including synthetic authenticated fragment and
binary sessions, nested verification status, one optional notification,
malformed fragments and bad server proofs. No real Apple request, credentials,
CI workflow, dependency change, or Rust rebuild was used for this correction.
Reuse the already verified worker and run SignIn once with the updated Python
source. Use a new code from that attempt, not the code from a stopped session.
Actual sign-in, verification, free provisioning, IPA signing and installation
remain unverified. If the run stops, share only the sanitized stage code.


## January 2, 2027 — live SRP and trusted-device 2FA accepted; developer authorization refused

At commit 06919a1ca19f5c1177cb6474d254f48f0aee5561, the user's real Windows test completed native machine provisioning, account-init, password proof with server M2 verification, trusted-device code validation and a second authenticated SRP exchange. The next request, the `apptokens` exchange for the developer-service scope, returned `DeveloperToken.ec=-80046`. This validates the earlier session parsing/2FA correction on the user's PC. No account address, password, security code, raw response or token is recorded here.

The user has authenticated the Apple Account successfully. Authorization for Developer Services is a separate, still blocked stage. The lab stopped rather than retrying or requesting a different service token. It did not reach listTeams, listAppIds, profile/certificate/device registration, app signing or installation.

The [independent iPASide issue 10](https://github.com/pwnapplehat/iPASide/issues/10) reports the same post-2FA application-token rejection and a change to Mac-based authentication material. [xtool issue 378](https://github.com/xtool-org/xtool/issues/378) also describes the rejection. [AltServer release notes](https://github.com/altstoreio/FAQ/blob/main/release-notes/altserver.md) document fixes, but are not proof of an Apple-only, Windows-only native provisioning path. These are reports from other client configurations, not a definitive determination of the rule applied to this Windows request.

Review of the [apple-auth developer-session exchange](https://github.com/apple-auth/apple-auth/blob/main/src/client/authentication.cpp) confirms that our request uses the same SRP-session key, account identifier, session challenge, IDMS token, developer-service scope and HMAC construction. Header profiles differ; that library's Xcode defaults and its synthetic device presets do not establish acceptance with truthful native Windows machine material. No independently verified compatible Windows-only remedy for this precise rejection was identified. Apple's [developer account overview](https://developer.apple.com/help/account/basics/about-your-developer-account/) documents Personal Team provisioning in Xcode.

The code intentionally remains unchanged: do not claim a Mac/Xcode installation or borrow another machine's identity, guess alternative scopes, import browser credentials, switch to a remote auth service, or loop through real account sign-ins. The three focused offline regression tests for developer rejection, authenticated fragment/2FA sessions, and read-only developer methods passed. The native Windows login lab remains experimental and separate from the release UI. No additional real sign-in or workflow is needed for this documentation update. Free provisioning remains unverified; resume live developer-token testing only if there is a concrete compatible change to evaluate.

## Experimental check for a developer grant in the completed account response

The previous Windows run confirmed trusted-device verification and a refusal
at the separate developer token exchange. The lab now checks the final
successful sign-in response for an already issued com.apple.gs.xcode.auth
grant before requesting one. Whether Apple includes this grant on Windows
is unknown. No other service token is accepted. The account must remain
the same across 2FA. The regular exchange still runs once if the grant is
absent and stops on refusal. Encrypted developer replies can contain a
dictionary fragment after authenticated decryption. Supplied nonzero expiry
values are checked as Unix milliseconds.

All 36 synthetic host tests passed on Linux. No live token was obtained in
development. Reuse the existing local worker. If testing, run SignIn once
and report only the grant-presence message and final status. Never share
credentials or response bodies. A second -80046 with no included grant
means neither path provided developer access for that attempt. Stop there.
This is a read-only developer check and cannot issue profiles or install an IPA.


## January 2, 2027 — live check of the inline developer-grant path

The user's Windows run at 82e53a562b9ffe6667dac9d058a5d90fcbd9e823
again completed native Windows machine provisioning, password proof,
trusted-device verification, and the subsequent authenticated account exchange.
The final account response did not include the requested developer grant.
The single application-token exchange returned DeveloperToken.ec=-80046; no
team lookup, signing or installation was attempted.

This eliminates the already-issued grant as a solution for the observed
session. The account-authentication stage is reproducibly successful, while
the developer-service authorization remains blocked. A source comparison
again found the same token-request fields in apple-auth's developer-session
exchange; header profiles and optional resynchronization behavior differ,
but no evidence establishes that either difference caused this rejection.
No raw response, account identifier, password or code is recorded here.
No new compatible native-Windows token exchange has been demonstrated.
The current code is unchanged and all 36 offline authentication tests still
pass in the development environment. There is no reason to rerun this live
experiment until there is a specific new compatible change or new evidence
to test. GitHub Actions is manual-only and no workflow was requested.


## January 2, 2027 — registration confirmed and SRP challenge consistency correction

The user confirmed a free Apple Developer account, an accepted developer
agreement, a completed developer profile, and no App Store Connect access.
These are consistent with Apple's [free developer account documentation](https://developer.apple.com/help/account/basics/about-your-developer-account/).
A personal team and developer-token entitlement have not been verified. No
paid enrollment has been performed or is required for this experiment.

A further source comparison found one concrete protocol difference.
[apple-auth's GrandSlam login](https://github.com/apple-auth/apple-auth/blob/main/src/client/authentication.cpp)
constructs one authentication-header/CPD snapshot for both the SRP init and
complete messages belonging to a single challenge. The historical
[AltSign authentication implementation](https://github.com/rileytestut/AltSign/blob/master/AltSign/Apple%20API/ALTAppleAPI%2BAuthentication.m)
also constructs its client data once and uses it for both authentication
messages. The prior LocalSideload code generated a new native proof and
timestamp for each message. The revised host keeps the native Windows proof
and timestamp consistent within one challenge, including the first exchange
and, independently, the second exchange after successful 2FA. This is a
protocol consistency experiment, not evidence that this difference caused
-80046. The machine identity, native OTP format, application identification,
token scope and TLS checks are unchanged. Fresh proofs are still generated
for each distinct challenge, code request/verification, developer token
request and read-only developer operation. A snapshot cannot be passed for
a developer-token request. No persistent tokens, alternate scopes,
identity substitution, third-party network service or extra retries were
introduced. The optional bounded numeric hsc field is displayed on
-80046 if present; raw Apple responses and messages remain private.

All 39 offline host tests passed on the development Linux environment.
The synthetic server asserts exact header/CPD equality within each SRP
challenge, fresh proofs for independent transactions, proper snapshot scope,
unchanged refusal behavior and redaction. No live credential was submitted
by the development environment. A single user-authorized Windows test is
needed to evaluate this specific change; use the existing reviewed worker,
and stop after one refusal. Report the final stage and optional hsc value
only. A successful token and read-only developer-team lookup would still
need to be followed by verified profile issuance and IPA installation.
No workflow or dependency changes are needed.


## January 2, 2027 — challenge-consistency live test still refused

The user's Windows test at eb1e78d8e878787d7dbee7d1d35b9146a89e6d83
again completed trusted-device verification and the second password proof.
Apple did not include the developer grant. The separate request was denied
with ec=-80046 and hsc=400. This matches the reported response pair in
[iPASide issue 10](https://github.com/pwnapplehat/iPASide/issues/10).
That report used a different authentication provider, so the precise server
rule in our Windows experiment is still unknown. The challenge-consistency
correction did not resolve developer authorization. No team lookup, signing,
certificate or profile creation, or installation occurred. No account
identifier or private authentication material is recorded here.

The 39 synthetic offline tests from the previous commit remain the latest
test suite result. This is a documentation-only update and no live request
or build was performed. Further real-account retries without a concrete new
compatible authorization method will not provide useful evidence. Apple's
official free Personal Team enrollment documentation describes Xcode;
the user's free developer registration and agreement are confirmed, but a
Windows-only Personal Team authorization path is not verified.

## January 2, 2027 — Apple Auth 0.1.7 developer-exchange comparison

Audited the MIT-licensed [apple-auth release source at 0572bdb](https://github.com/apple-auth/apple-auth/tree/0572bdb9210367117d24947d4ea44b61b1cc7961), specifically its `src/client/authentication.cpp`, `src/client/client.cpp`, `src/client/client_support.cpp`, `src/client/transport.cpp`, license and notices, Windows build configuration, dependency manifest, and session documentation. [Existing upstream build run 52740439342](https://github.com/apple-auth/apple-auth/actions/runs/52740439342) reports a successful Windows build and Python wheel build. It does **not** demonstrate a live Windows developer-token exchange, a free team, or IPA installation. The library's ADI implementation uses internally generated hardware-binding state; its Windows default also describes an older Windows/iCloud client. We did not import the library, code, recovered cryptographic tables, binaries, or dependencies. Its default developer headers name Xcode, which is not installed here; those claims are deliberately not adopted. Its generic transport supports Apple URLs, optional Store/download code and libcurl configuration; that is not a comprehensive security audit or approval to run the SDK with credentials. No upstream binaries were downloaded or executed.

### Focused implementation, preserving the successful Windows sign-in

The upstream account-state check requires a usable account-service PET before exchanging authenticated account state for a developer token. Its developer-exchange `client_data` carries only the selected machine fields, a routing value encoded as a string, and the ordinary protocol flags; it does not duplicate account-init application metadata in that dictionary. It exchanges the token on the canonical GSA endpoint with its own fresh native proof. The previous LocalSideload implementation used its SRP CPD for the token, including numeric routing and account application metadata. This difference is now isolated to the one developer exchange: the successful SRP initialization, password proof, two-factor path, real Windows description, pinned iTunes CoreADI binary, and native OTP format remain unchanged. LocalSideload still identifies itself honestly in HTTP headers, requests only the developer scope, and never claims a Mac, Xcode installation, or borrowed serial. The developer-specific CPD uses string routing and the reduced field set; the request has a fixed Apple destination, an independent OTP, and accepts only a validated session response. If a developer grant is absent, the PET must exist in the authenticated final session and be usable (nonempty, bounded, unexpired when expiry is supplied). The PET itself is never transmitted in the app-token exchange; the existing authenticated session fields are used. A genuine inline developer grant continues to work without another request. Conflicting success/HTTP-style status, excessive challenge lengths, or unavailable account grant fail closed. A refused token cannot be retried through the same GrandSlam instance, another scope, or an alternate backend. Upstream's resync path is for explicit -22421/hsc 434, not the user's -80046/hsc 400; we do not automatically reprovision or try it.

This is an evidence-based **candidate**, not an established server-side fix. The changes make the developer request closer to the reviewed schema while preserving honest client identity. Apple's exact -80046 policy is undocumented; no evidence yet proves that this schema is sufficient. No new provider dependency, state persistence, remote service, fee, legacy iCloud, macOS, trust-store change, developer mutation or install was introduced.

### Test results and single next test

Baseline: 39/39 Python tests passed before changes. Revised: **45/45** passed on Linux Python 3.12.16 / cryptography 50.0.0, including real subprocess fixture tests. The entire revised suite also passed with Python socket connect/connect_ex, address resolution, and connection creation blocked. Synthetic server assertions cover the exact separate token payload, string routing, canonical endpoint, native proof freshness, unchanged account envelope and honest Windows description, no Xcode claim, no PET transmission or secret logging, missing/expired/malformed account grants after 2FA, inline grant, oversized challenges, inconsistent success status, single attempt/scope, and explicit stop on -80046 or resync refusal. Python compilation succeeded. These are offline contract tests, not a real Apple authorization or Windows build. Preserve the existing release gate and worker binary; the worker and launcher have not changed. No workflow was dispatched.

If you choose one final controlled Windows test of this specific change, pull the reviewed branch into your existing detached test worktree, rerun the host test suite, and use your existing worker and locally verified SHA-256 in `Run-AuthLab.ps1 -Mode SignIn`. No worker rebuild is necessary. Stop on any refusal, especially `DeveloperToken.AccountGrantUnavailable` or `DeveloperToken.ec=-80046`. Send only the final sanitized stage/code and whether the account-grant-present line appeared. Do not send account credentials, codes, tokens, raw payloads, or device identifiers. If the team and quota checks succeed, we may proceed to separately authorized provisioning and installation tests; a quota match alone does not authorize signing. If rejected, no more retries without new evidence.

### Live Windows result — 2027-01-02

The user tested candidate commit `cc0634297d17a7b8739bdd9ce0d3426045bbd36f`: password proof verified, trusted-device verification accepted, password proof verified again, and a usable account grant was present. The single service-specific developer-token request was refused with `DeveloperToken.ec=-80046` and embedded `hsc=400`. No team lookup, developer mutation, signing, or installation was attempted. This is a live negative result, not a failed offline test. In particular, the absent account grant hypothesis and the revised payload alone do not explain or resolve this refusal.

Independent corroboration: [Apple Auth issue #2](https://github.com/apple-auth/apple-auth/issues/2) documents the same native Windows ADI / successful SRP plus 2FA / developer-token -80046 sequence. Its [December 30 response](https://github.com/apple-auth/apple-auth/issues/2#issuecomment-8214195221) suggests Windows ADI identities may not be authorized for Xcode scope, but explicitly expresses uncertainty; it is not an official Apple policy statement. As reviewed on January 2, issue #2 remained open and Apple Auth v0.1.7 (0572bdb9210367117d24947d4ea44b61b1cc7961) provided no verified Windows developer-token success for this case. Its separate resync and Store V1 work does not establish a fix for this refusal.

**Stop gate:** the candidate above did not pass live validation. Do not repeat sign-in, change account registration, rebuild the worker, or enable alternate identity/backend retries solely on the basis of this result. Preserve the successful local machine provisioning and account authentication work. Require materially new evidence of Apple-authorized Windows developer-token issuance before another credential-bearing test. An optional no-cost, authorized genuine Mac/Xcode Personal Team control test can help separate account eligibility from this Windows flow; it does not demonstrate Windows compatibility or solve Windows renewal. No secrets or account identifiers are recorded. This documentation-only follow-up does not change the implementation or dispatch CI.

### Deeper cross-project investigation — 2027-01-02

- [isideload #44](https://github.com/nab138/isideload/issues/44) (Dec 29) independently asks whether any Windows ADI identity has obtained the Xcode developer token since Oct 21, after observing the same refusal. Open with no replies at review time. [isideload #27](https://github.com/nab138/isideload/issues/27)'s successful classic iCloud Windows procedure was Oct 13, before the later change.
- [iPASide #10](https://github.com/pwnapplehat/iPASide/issues/10), [xtool PR #380](https://github.com/xtool-org/xtool/pull/380), [Impactor #298](https://github.com/claration/impactor/issues/298), and [SideStore #1693](https://github.com/SideStore/SideStore/issues/1693) describe fixes relying on Mac-based remote provisioning/authentication services, outside our runtime constraints. The xtool PR says its test ran on macOS and retires its old provider. The current iLoader commit `094395cf45` dated Dec 26 changes the default to a remote anisette service; Dec 26/Jan 1 updates address -29004/-20970, not proof of native Windows developer authorization.
- [AltServer release notes](https://github.com/altstoreio/FAQ/blob/main/release-notes/altserver.md) list -80046 as fixed, but the public [AltServer-Windows](https://github.com/rileytestut/AltServer-Windows) repo was last pushed Sept 8, 2026 and lacks the October Windows fix. The public AltStore Classic history around October documents remote provider adaptations (e.g. `3c53aa8f0ac0fcb5fafab1ecbcfbe5f384e088f5`, `9d0c33403073464a3230ee27234ec23da1af616b`), not verified direct Windows token issuance. Reports about Sideloadly Fake2 are useful leads, but do not establish its implementation, Apple-only network dependencies, or fresh Windows token issuance.
- The pinned [anisette-server-rs compatibility docs](https://github.com/fdkevin0/anisette-server-rs/blob/e0bbbd455b5b48528c7973e8beba0b6e35e9fb76/docs/compatibility.md) explicitly record Windows SRP and trusted-device 2FA success only. Its [live tests](https://github.com/fdkevin0/anisette-server-rs/blob/e0bbbd455b5b48528c7973e8beba0b6e35e9fb76/crates/anisette-server/src/live_tests.rs) are device-only provisioning/header tests. The Mac backend's V3 fallback is experimental, not a validated developer-token fix. Find My or general account-login success is not proof of Xcode token issuance. No evidence justifies substituting unsupported machine identity or reusing another machine's credentials.
- Apple's [developer account overview](https://developer.apple.com/help/account/basics/about-your-developer-account/) describes creating the free Personal Team signing resources in Xcode. The documented browser account is not a demonstrated substitute for this flow.

Gate for a new credential-bearing candidate: current reproducible evidence of developer-token issuance (not just OTP/2FA) on a Windows-only setup using its own authorized local provider, direct Apple connections, no paid membership, no remote authentication service, and no borrowed machine identity/token. Obtain the exact software version and redacted success stage; review architecture, privacy and authorization before any live test. Until then, no additional authentication code or retries are justified. This is a documentation-only update, with no workflows or fees requested.

## 2027-01-02 — isolated developer compatibility experiment

The 2026 Apparition investigation documented a past client-compatibility workaround
for the same developer-token failure: https://blog.illixion.com/2026/10/sideloading-error-80046/.
Historical changes are visible in
https://github.com/illixion/Apparition/commit/21775775dd27236a8a40b98894c0ca7afcf87157
and https://github.com/illixion/Apparition/commit/3c4c1fd2b48cc3ec0fbbac9dd54819bb7d5603d6.
However, the Android provider was disabled/removed in a later change
(https://github.com/illixion/Apparition/commit/c5cf9d8b21c4d69dd8cc8b836d3a5ec672a0d087);
the current upstream README describes a Mac requirement for free Apple Account signing.
None of those results proves that the present native Windows CoreADI provider will
obtain a real developer token today.

The new opt-in `DeveloperCompatibility` launcher mode is an isolated, unofficial
experiment, not an authentication fix demonstrated against live Apple services.
It presents a published generic macOS **client descriptor** on the developer token
request and the ensuing read-only developer calls, not the real operating system.
It deliberately leaves Windows provisioning, native machine proofs, account SRP
initialization and completion, trusted-device verification, service-specific account
grant, routing, and application identifiers unchanged. A token already supplied
by normal sign-in uses the native read-only session. The default SignIn and
Preflight modes are unchanged. No retries/fallback are added. User consent
(`COMPAT`, case-sensitive) is required before worker initialization and networking.
Apple may reject this unsupported client metadata or restrict the account;
do not run this mode if that risk is unacceptable. Do not repeatedly attempt it.

Validation on the development host: 53/53 mocked Python protocol tests passed,
including a run with network socket connections and name resolution blocked,
and Python syntax checks passed. Tests include descriptor scope, unchanged native
proofs, consent, 2FA, refusal without fallback, and read-only team checks.
No real Apple request, Windows worker rebuild, account login, signing, installation,
paid service or GitHub Actions run was performed for this change.

The Windows launcher can use the existing reviewed native worker and its original
digest with `-Mode DeveloperCompatibility` instead of `-Mode SignIn`.
If the user elects to test, run once and share only the sanitized stage/error code
or team/free-quota confirmation. No credentials, verification code, headers,
request body, device identifier or token should be shared.
Even successful team access does not mean profile creation or installation works.
The experimental lab is read-only and not wired into the production installer.

A separate Swift phone app would itself need first-time signing/installing.
Quill's on-device free-account implementation uses remote anisette helpers
(https://github.com/NuzProjects/Quill/blob/main/Quill/Services/AppleID/AppleIDAnisette.swift);
it is not a suitable third-party-server-free bootstrap. A genuine Mac with Xcode
and the source project can use Apple's supported free Personal Team workflow
(https://developer.apple.com/help/account/basics/about-your-developer-account).
Existing valid device-compatible signed IPAs or matching development identity/profile
imports remain the independent installation path in LocalSideload.

### 2027-01-02 live result: compatibility mode rejected

The owner ran the opt-in experiment once on their Windows host. Native
provisioning and OTP generation, password proof, trusted-device verification,
and the account grant all succeeded. The single compatibility-mode developer
token request returned `DeveloperToken.ec=-22410`. No developer token,
team lookup, signing, profile generation, or installation was confirmed.

This is a failed experiment, not a workaround to repeat. Prior reports associate
-22410 with a machine identity/client descriptor mismatch:
https://github.com/nab138/iloader/issues/1304 and
https://github.com/xtool-org/xtool/issues/538. Those reports use a remote Mac
anisette provider; they do not demonstrate a Windows-only direct Apple solution.
The lab already creates a new Windows identity in RAM on every run, with no
persistent ADI state. Deleting a cache is therefore not a relevant next step here.
The deliberate developer-stage client descriptor change is a plausible cause
of the new rejection, but Apple has not published a definitive diagnosis for
this particular request.

Keep the real native Windows provider intact. Do not repeat either failed
token-exchange experiment, randomly alter client identities, remove system
certificates, reset device pairing or revoke signing certificates in response.
Further live account tests require a materially new, independently evidenced
local-native authentication approach. The supported no-membership-cost
alternative remains Xcode Personal Team on a real, authorized Mac with the
app source, or installation using valid Apple-issued signing material.
No user credentials, identifiers, token, or account data are recorded here.

### Native Windows provider investigation (2027-01-02)

The user has no Mac, wants no third-party authentication servers, no paid
services, no old iCloud and no GitHub Actions runs. The historical native
Windows AltServer implementation
(https://github.com/rileytestut/AltServer-Windows/blob/master/AltServer/AnisetteDataManager.cpp)
loads classic iCloud AOSKit and Objective-C runtime libraries. Its construction
of client identity is not evidence that a truthful Windows-native provider
currently receives the developer token. That repository was last pushed
before the Oct 2026 authentication changes. Do not copy its private patching,
identity substitutions, or shared system ADI-state handling.

Sideloadly's current public release notes (https://sideloadly.io/changelog)
mention iTunes-local provisioning, GSA fixes and the rewrite to Rust, but do not
expose a verified compatible open-source provider implementation for our specific
developer-token error. Its optional remote mode is outside the requirements.
The current open reports
https://github.com/apple-auth/apple-auth/issues/2 and
https://github.com/nab138/isideload/issues/44 still describe the same native
Windows proof accepted through 2FA and developer-token rejection. No verified
replacement local provider was found. Apple's documented free Personal Team
route is Xcode; its developer web portal is not an alternative free signing API.

The new `Inspect-NativeProvider.ps1` / `native_provider_probe.py` implements an
offline, bounded provider capability check for the actually installed healthy
x64 Apple Devices and Store iTunes packages. It examines selected public-facing
binary names, PE architecture, SHA-256, and presence of fixed static marker
strings for AuthKit account validation, the historical AOSUtilities OTP
interface, Objective-C runtime and the developer-service/token-exchange scope.
The output differentiates native account-authentication clues from developer
authorization. Binary markers are not proof of an exported callable method,
ABI, supported account operation, or server acceptance. A missing marker isn't
proof of absence, especially if the inventory is incomplete.

No library is loaded, no patching, no credential/session or system ADI
inventory, no network requests, no trust-store changes, and no writes to
installed package directories. Symlinks/reparse points and oversized/non-PE
files are excluded; scan bounds and access problems are reported as incomplete.
The probe's only output is known package names/versions, selected binary names,
architectures, binary hashes and fixed marker labels, not user's file paths.
The existing authentication and signing code remains unchanged. This is an
investigation tool, not a functional alternative free provisioning provider.

From the existing detached worktree after saving any local edits to the named
files, the owner can fetch and restore just the three new probe files, then run
`python -B -m unittest -v test_native_provider_probe` and
`.\Inspect-NativeProvider.ps1` from auth-lab. No previous worker or Rust rebuild,
Apple sign-in, paid subscription, iCloud install, or workflow is needed. The
output should be reviewed before a decision to implement any native API calls;
do not invoke guessed symbols or run another live account test.

Validation: 53/53 existing Python tests and 9/9 new synthetic probe tests passed.
The new probe tests also passed with socket connect/connect_ex, DNS and
create_connection blocked. Python syntax checks passed. Windows PowerShell and
the real installed Apple binaries were not available to the development host,
so the actual Windows launcher/package inventory must still be tested by the
owner. This does not establish live developer authorization or IPA installation.

#### Windows direct-path inventory correction (2027-01-02)

The first user run discovered both official package versions but returned zero
binary rows and incomplete inventories. This cannot prove interface absence;
the earlier PowerShell inventory had seen package files. A likely cause is
WindowsApps directory or ancestor access/metadata checks, but the first probe
did not distinguish the failure reasons.

The corrected Windows path opens only fixed, allowlisted binary filenames at
the registered package root and the two known VFS Apple Application Support
directories. It requires a matching Apple package full name, version, x64 and
publisher in the root basename. It verifies the normalized DOS path of each
opened read-only handle with GetFinalPathNameByHandleW before mapping/reading
any bytes and rejects an unverified or different resolved path. No recursive
directory enumeration, no permissions/ownership changes, no Apple DLL
execution, no network, no login, no credential store access. It reports
attempted/inspected/missing/denied/unverified/invalid counts. A zero-row result
is explicitly UNKNOWN. Fixed path probing is necessarily an incomplete
inventory; a missing marker is not evidence of an unavailable interface.

13/13 synthetic probe tests passed, again with network connection and DNS
functions blocked; Python syntax checks passed. The Windows handle check was
not run on the development host; the owner must run the corrected probe locally
to determine whether direct access works. No change was made to the actual
authentication provider; developer-token issuance remains unresolved.

#### Local direct-path result and comparison investigation (2027-01-02)

The corrected static probe succeeded on the user's Windows PC. It inspected
10 selected Apple Devices binaries (1.1795.14600.0) and 9 selected Store
iTunes binaries (12139.12003.62022.0), with zero denied/unverified/unreadable
paths. AuthKitWin in Apple Devices shows account-validation, anisette-domain,
and authkit-session markers. Neither package showed the historical AOSKit OTP
interface nor the developer-service or developer-exchange literals in the
inspected x64 files. This is not proof that a developer API does not exist.
The results are static only and no account request was made.

Apple Devices' two x64 CoreADI files have different full-file digests from
the iTunes equivalents. The existing adi-windows worker dependency pins
the exact iTunes coreadi.dll SHA-256
1a75abd4891fab507a6fae3ab112f42a43da0c45b9e0fec7cbef45b946c7dcae
(https://github.com/fdkevin0/anisette-server-rs/blob/e0bbbd455b5b48528c7973e8beba0b6e35e9fb76/crates/adi-windows/src/lib.rs).
It cannot safely be pointed to the other files or made compatible merely by
changing the digest. It runs the selected DLL in an isolated emulation
runtime, not by calling installed Windows AuthKit directly. Different hashes
may reflect packaging/signature changes or actual section changes.
AuthKit's account-validation export is not evidence of a developer-token API.

The extended offline probe compares the two CoreADI variants by executable
section fingerprint, mapped section fingerprint and export-table fingerprint.
It reports named export count/ordinal slots and classifies the account
validation name by section or forwarder; it counts developer-related export
names, not values or tokens. PE parsing is bounded and rejects malformed
ranges, overlaps, bad export ordinals, and unterminated names. See
https://learn.microsoft.com/en-us/windows/win32/debug/pe-format for format
details. Fingerprints exclude non-section overlay/certificate bytes, so a
signature-only difference can be distinguished from a different executable
section. Equal fingerprints do not establish identical entire PE semantics,
ABI compatibility, server acceptance or safety of executing an alternative.
No Apple DLL is loaded, no credentials read, no network or package writes.

Current public research still lacks an independently verified local Windows
free-account developer-token solution after the reported refusal. See
https://github.com/apple-auth/apple-auth/issues/2 and
https://github.com/nab138/isideload/issues/44 (both open as reviewed Jan 2);
https://sideloadly.io/changelog (the latest Sideloadly release describes
authentication improvements but not the source or verified local-only
resolution of this exact developer-token issue). A reported Jan 1
Sideloadly v0.80 Windows login error also shows the newest version is not
universally reliable. Do not treat a remote Mac solution as local Windows
support. No further live account experiments or unverified ABI calls.

Validation: all 17 synthetic probe tests passed with socket connect,
connect_ex, DNS and create_connection blocked; Python syntax checks passed.
The existing 53 authentication tests also passed. The extended comparison
needs the real files on the owner's PC. No changes to the existing
authentication worker, keys, profiles, or installer were made. Free
provisioning is not fixed. No workflow or paid service is required.

## January 2, 2027 — separate native AuthKitWin loader stage

The owner's comparison reported **different** executable sections, mapped
section fingerprints and export tables for both Apple Devices CoreADI DLLs
versus iTunes. This rules out a certificate-only difference, but does not
establish an ABI or a developer-token interface. The previously tested iTunes
worker remains unchanged.

New `authkitwin_provider.py` and `Run-AuthKitWin.ps1` form a separate native
compatibility host, not an implementation of Apple Account sign-in or free
provisioning. The only permitted version is the owner's observed Apple Devices
1.1795.14600.0 x64 Store package with publisher nzyj5cx40ttqa and exact
AuthKitWin.dll SHA-256
`f2bfdb87d7f2b4e132b9ddd53c6e23249036c1f680eff031deee2cd6916c4ddb`.
Unknown versions fail closed. The launcher checks Appx registration; the child
validates the actual resolved file handle, hash, architecture and executable
account-validation export. A separate 64-bit Python process uses the native
Windows loader (not Unicorn), with restricted dependency lookup (DLL directory
and System32), verifies the actual module path, and resolves the previously
observed decorated account-validation symbol without casting it or calling it.
No arbitrary ordinal, function address, credential, session token, or private
Apple API input is accepted. The child is given a 30-second timeout; its result
is reduced to a fixed status and optional numeric Win32 error. No retry occurs.

**Important safety boundary:** normal LoadLibraryExW loads dependencies and
executes DLL initialization; FreeLibrary may execute detach code. Unlike the
previous static inventory this executes installed Apple code on Windows.
No account data is requested or intentionally read by our host, but Apple's
internal initialization/detach behavior is not verified. A separate process
is not a security sandbox. Run only while physically disconnected from every
external network (Wi-Fi, Ethernet, VPN, tethering), and stay disconnected until
the child exits. The local IP Helper adapter-state check stops on connected,
dormant or unknown non-loopback interfaces before load and rechecks afterward.
It does not provide network isolation, cannot prevent a network transition
during the load, and may conservatively refuse to run on virtual adapters.
Do not override the guard or change permissions; do not disable adapters
managed by someone else. The host intentionally makes no network connection,
changes no network configuration, installs nothing, and contains no signing,
account mutation, enrollment, payment or third-party service code.

Developer test (fetch files first, disconnect afterward; no admin or rebuild):
```powershell
cd "$env:USERPROFILE\localsideload-auth-build"
git fetch origin personal-team-research
git restore --source=origin/personal-team-research --worktree -- auth-lab/authkitwin_provider.py auth-lab/test_authkitwin_provider.py auth-lab/Run-AuthKitWin.ps1
cd auth-lab
python -B -m unittest -v test_authkitwin_provider
# Disconnect all external network links before running the native load.
.\Run-AuthKitWin.ps1
```
Type OFFLINE only after disconnecting. Report only the native status and any
numeric Windows error; reconnect after the command completes. Do not retry
after an error. Success means native module load and symbol resolution only,
not even account-validation success. No login or install is part of this
stage. If Windows refuses loading, do not copy package files or alter ACLs.

Research: public documentation describes the supported free Personal Team
workflow in Xcode (https://developer.apple.com/help/account/basics/about-your-developer-account/).
No published contract has been identified for invoking the private
AuthKitWin account-validation callback and obtaining a Personal Team developer
session from it. The exported symbol alone does not describe the required
dictionaries, callback lifetime, package context, account grant, or developer
authorization. The open apple-auth issue 2 reproduces the exact live -80046
failure; its maintainer suspects Windows ADI identities are not granted the
Xcode scope, not a confirmed Apple policy. The SideStore -80045/-80046 YouTube
tutorial (https://www.youtube.com/watch?v=FpMijjTFHxE; Oct 26, 2026) describes
switching to remote anisette servers. The Nov 12 Sideloadly tutorial
(https://www.youtube.com/watch?v=EY-nPA-0qxs) and Dec 7 tutorial
(https://www.youtube.com/watch?v=S2fKI1TG8hs) describe installing IPAs, but their
indexed descriptions do not establish local-only authentication details or
a reproducible developer-token solution. No remote service was adopted.

Loader API documentation:
https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexw
and https://learn.microsoft.com/en-us/windows/desktop/api/iphlpapi/nf-iphlpapi-getadaptersaddresses.

Validation: 15 new synthetic loader-gate tests, 17 static inventory tests,
53 existing authentication tests, all 85 passed on Linux using the verified
existing root fixture. The Windows-specific calls are mocked; no live Apple
library, Windows runtime, actual account, machine provisioning, developer
token request or OTA/USB install was tested in this environment. No workflow,
dependency download, third-party authentication, or paid services required.
Normal LocalSideload UI, existing worker and release gate stay unchanged.
Free provisioning is still not implemented or verified through AuthKitWin.
