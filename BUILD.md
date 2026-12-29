# Build 0.3.1

## Manual Windows workflow

This research preview does not solve sign-in. If you lack signing materials, do not spend workflow minutes just to try an unsigned IPA. To run the offline provisioning mock independently, use `dotnet run --project tests/ProvisioningTests.csproj` with .NET 10 SDK.

In GitHub Actions open the existing windows.yml workflow. Its label on main may still read “Build patched LocalSideload for Windows”. Select Run workflow, choose personal-team-research and launch once. A push does not trigger this build. It uses one standard Windows runner with a 20 minute timeout and two days of artifact retention. The runner and artifact consume GitHub allowances. Keep the account Actions spending block enabled and check available usage first. No secrets, phone or IPA are required.

On success download LocalSideload-0.3.1-personal-team-preview-win-x64.zip from the run. Copy the 64-character Archive SHA-256 from that same run's summary. In GitHub Desktop fetch and switch to windows-local-031, open the repository folder and run Import-Build.cmd. Select the unmodified ZIP and paste the checksum. This verifies the ZIP, extracts to an ignored local folder and starts the checked launcher. Later use Launch.cmd. Updating source does not replace an installed build. Back up an earlier .build-cache/portable folder outside the checkout before importing a replacement.

Alternatively verify the archive with Get-FileHash, extract the complete artifact to an empty local folder and run Launch.cmd there. The source tree has no compiled app or signing engine. Do not mix versions. The portable artifact is unsigned.

## Local build without GitHub Actions

Use Windows x64, a Visual Studio x64 developer terminal, LDC 1.34.0 with DUB, Git, .NET 10 SDK and Python 3.10+. Run powershell.exe -NoProfile -File .\build\Build-Windows.ps1 from the source root. Start with a clean checkout. Output goes to .build-cache/portable. Build dependencies are downloaded from GitHub, the DUB registry and NuGet. The published Windows application bundles its .NET runtime. The existing USB DLLs may require Microsoft's x64 Visual C++ runtime.
