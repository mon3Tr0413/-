@echo off
rem NIKKE launcher compromise self-check (read-only). Double-click to run.
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\Check-NikkeInfection.ps1" %*
echo.
echo Exit code: %ERRORLEVEL%  (0=clean, 1=suspicious, 2=likely infected)
pause
