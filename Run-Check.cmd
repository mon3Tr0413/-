@echo off
rem NIKKE launcher compromise self-check (read-only). Double-click to run.
cd /d "%~dp0"
powershell.exe -NoProfile -File "%~dp0scripts\Check-NikkeInfection.ps1" %*
set "SCAN_EXIT=%ERRORLEVEL%"
echo.
echo Exit code: %SCAN_EXIT%  (0=no known indicators, 1=suspicious, 2=likely infected, 3=incomplete/error)
pause
exit /b %SCAN_EXIT%
