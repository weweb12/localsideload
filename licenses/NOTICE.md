# Third-party components and provenance
LocalSideload is a private evaluation fork of Sideloader under GPL-3.0. Project source is available in the repository. The original GPL text is included. The archived requests and Provision references below are outside the active 0.3.1 build.
- Sideloader: https://github.com/Dadoum/Sideloader/tree/631abccace368ececbbd4ed82c35a245834e3af0
- requests: https://github.com/ikod/dlang-requests/tree/v2.2.0
- Provision: https://github.com/Dadoum/Provision/tree/645d56d8e8c86c057893321843db00b21f1aaeb2
- dynamic-loader: https://github.com/Dadoum/dynamicloader/tree/9202b389affa6be0740e7295dea8f0146537a784
- plist-d: https://github.com/Dadoum/libplist-d/tree/6fdaa60d62bbf7c55044069e8f03cbe74401c444
- DUB package selections are in engine/sideloader/dub.selections.json.
- USB libraries: libimobiledevice, libplist, libusbmuxd, candidate legacy Windows builds from https://github.com/libimobiledevice-win32/imobiledevice-net/releases/tag/v1.3.17 (LGPL family; see upstream for exact source revision and notices; exact binary build not independently reproduced).
- OpenSSL 3.5.9 DLLs and public CA bundle from MinGit 2.56.0.windows.2: https://github.com/git-for-windows/git/releases/tag/v2.56.0.windows.2. OpenSSL 3 license included. Git is not installed or used at runtime.
- Legacy OpenSSL 1.1 DLLs are USB transport dependencies only, not selected for HTTPS. OpenSSL upstream: https://github.com/openssl/openssl. This unsupported local transport is a known residual security concern.
- LDC 1.34.0 / D runtime: https://github.com/ldc-developers/ldc/releases/tag/v1.34.0.
- No Apple authentication libraries are bundled or fetched. Microsoft .NET Windows Desktop and System.Security.Cryptography.Pkcs are used under their respective Microsoft and open source notices. See https://github.com/dotnet/runtime and https://github.com/dotnet/winforms.
The exact licensing and source obligations of the full native/D dependency set must be resolved before public redistribution. Do not redistribute this pilot as a public release.
