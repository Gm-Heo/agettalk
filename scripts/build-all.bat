@echo off
rem Double-clickable wrapper for build-all.ps1. Example: build-all.bat -Only windows,android -SkipTests
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0build-all.ps1" %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
  echo.
  echo [agettalk] build-all.ps1 failed, exit code %RC%. See the summary above.
  pause
)
endlocal & exit /b %RC%
