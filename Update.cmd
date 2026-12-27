@echo off
cd /d "%~dp0"
where git >nul 2>&1
if errorlevel 1 (
  echo Git for Windows is required. Install it or use GitHub Desktop.
  pause
  exit /b 1
)
git pull --ff-only
if errorlevel 1 (
  echo Update failed. Your local files were not forcibly overwritten.
  pause
  exit /b 1
)
echo Source updated. Use Import-Build.cmd for a new manual build. Existing local builds are unchanged.
pause
