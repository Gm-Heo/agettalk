@echo off
rem Double-clickable wrapper for build.ps1 (agettalk Windows installer). Arguments are passed on.
rem Set CARGO_NET_OFFLINE=true to forbid cargo downloads, CARGO_TARGET_DIR / TMP / TEMP to move build files.
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0build.ps1" %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
  echo.
  echo [agettalk] build.ps1 failed, exit code %RC%. See the messages above.
  pause
)
endlocal & exit /b %RC%
