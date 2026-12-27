# Rebuild and package
The source is intended for a private local build or a new private GitHub repository of your choosing. There is no hosted runtime backend. Build-time tools are not needed to use a packaged application. A GitHub Actions build is optional; it is an external build service only, not a runtime service.

## Option A: Windows build
1. Install Git for Windows, LDC 1.34.0 (D compiler + DUB), Visual Studio C++ Build Tools with Windows SDK, and a supported x64 OpenSSL 3 build. For OpenSSL, vcpkg's openssl:x64-windows package supplies the DLLs. Use a Visual Studio x64 developer PowerShell prompt, with ldc2/dub/git on PATH.
2. From the unpacked source folder, run:

    powershell -NoProfile -ExecutionPolicy Bypass -File .\build\Build-Windows.ps1 -OpenSslBin "C:\vcpkg\installed\x64-windows\bin" -Package

   The process-scoped ExecutionPolicy option does not modify system-wide settings. Review scripts first.
3. The bundled public CA bundle in build/ca-bundle.crt is used unless you supply -CaBundle. The script resolves the pinned D dependencies, verifies that the hardened requests package is selected, builds the CLI, downloads the pinned device-library archive and verifies its SHA256, uses the supplied OpenSSL 3 binaries for remote HTTPS, assembles runtime and manifest, and executes a version smoke test.
4. Extract LocalSideload-Windows-x64.zip separately and run Launch.cmd. The current device-runtime selection is a legacy interface-compatible candidate; resolving compatibility and security is a release gate.

## Option B: GitHub Actions
Import all files including hidden .github/workflows/windows.yml into an empty private repository you control. Run the workflow **Build patched LocalSideload for Windows**. If it passes, download the artifact, extract the inner Windows ZIP and run Launch.cmd. A passing build is not the same as testing authentication and installation; follow SECURITY.md acceptance criteria. GitHub/VCPKG/DUB dependency downloads occur only at build time. A fresh repository is not created without your authorization.

## Upstream provenance
- Sideloader source: https://github.com/Dadoum/Sideloader/tree/631abccace368ececbbd4ed82c35a245834e3af0 (GPL-3.0; license retained).
- Hardened HTTP library, original tag v2.2.0: https://github.com/ikod/dlang-requests/tree/v2.2.0 (Boost Software License; license retained).
- Provision pinned dependency: https://github.com/Dadoum/Provision/tree/645d56d8e8c86c057893321843db00b21f1aaeb2. Only library configuration is used; no anisette-server executable or server.
- USB library candidate: https://github.com/libimobiledevice-win32/imobiledevice-net/releases/tag/v1.3.17, asset libimobiledevice.1.2.1-r1122-win-x64.zip. Contains older library DLLs for local transport; not a sideloading app.
- OpenSSL: https://github.com/openssl/openssl; assemble supported OpenSSL 3 x64 using vcpkg.
- Apple libraries are fetched directly from Apple at first use, not redistributed here.
- Keep original licensing and source provenance with any redistributed binaries. The pilot includes candidate native DLLs. Before broader distribution, resolve corresponding source and license requirements for the full native/D dependency set.

## Actual 0.2.0 cross-build
LDC 1.34.0 for Linux and Windows x64 from the official LDC releases were used; DUB archives were obtained at the pinned versions and registered as local packages. Dependency archive SHA256 values are in build/dependency-archives.json.
The Linux-host LDC cross compiler passed --arch=x86_64-windows-msvc, with its bundled LLD linker, Windows LDC runtime libraries and mingw import libraries. The build/cross-ldc2.sh wrapper is supplied for provenance; it expects the compiler and Windows libs in the same relative buildcache layout as the original build. For x64 stack probes it passes the linker alternate name __chkstk=___chkstk_ms. The native Windows build is preferable for subsequent reproducibility and is available through the supplied script; the cross-compiled pilot is not asserted to be byte-for-byte equivalent.
Runtime selection: Windows USB DLLs from the pinned libimobiledevice-net archive SHA256 d7cb57a71270848c35c3f01006701535aadf6dfb52325863ea368c94a34a2cab; OpenSSL 3.5.9 DLLs and CA bundle from https://github.com/git-for-windows/git/releases/download/v2.56.0.windows.2/MinGit-2.56.0.2-64-bit.zip SHA256 da35e72aa21c005a5a0d298cfbae110bc1609a815730ea0dde84b01a1b3cd3be. No Git executable is bundled. Windows system UCRT and Microsoft Visual C++ x64 redistributable may be required; do not use obsolete redistributable copies from the legacy USB archive.
