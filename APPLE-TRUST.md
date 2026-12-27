# LocalSideload 0.2.3 - application-local Apple trust

The Pinned Apple Root CA is bundled at engine/sideloader/resources/AppleIncRootCertificate.cer, whose SHA-256 B0B1730ECBC7FF4505142C49F1295E6EDA6BCAED7E2C68C5BE91B5A11001F024 matches Apple's official root certificate list (https://support.apple.com/en-gb/105116). The launcher checks those exact bytes and validity dates every time. It builds the application-local CA bundle under %LOCALAPPDATA%\LocalSideload, with no Windows trust-store modifications. The prior diagnostic download is no longer needed.

The no-credential Apple connectivity check uses Windows curl.exe, with TLS verification, no proxy, no redirects, and the verified Apple root. HTTP 200 or 401 with exit code zero proves HTTPS reachability only. The actual signing engine independently enforces its original TLS verification with the combined trust bundle. No account authentication, signing or data preservation is claimed from the connectivity check.

Use Launch.cmd after cloning or updating the repository. Select Check Apple connection, then Detect iPhone. Use only a test IPA and separate Apple Account during the remaining validation.

Official certificate source: https://www.apple.com/certificateauthority/
