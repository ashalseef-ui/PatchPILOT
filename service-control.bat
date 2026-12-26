@echo off
setlocal enabledelayedexpansion
title SeefPatchPulse Windows Service Manager

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
cd /d "%SCRIPT_DIR%"

net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [*] Requesting Administrator privileges to manage the SeefPatchPulse Windows Service...
    set "SELF_FILE=%~f0"
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$q=[char]34; $d=$env:SCRIPT_DIR; $f=$env:SELF_FILE; Start-Process cmd.exe -ArgumentList ('/k cd /d '+$q+$d+$q+' && '+$q+$f+$q) -Verb RunAs" >nul 2>&1
    if !errorLevel! equ 0 exit /b 0
    echo [!] Please right-click service-control.bat and choose "Run as administrator".
    pause
    exit /b 1
)

if not defined PORT set "PORT=3000"

:menu
echo.
echo ========================================================
echo   SeefPatchPulse Windows Service Manager (Port %PORT%)
echo ========================================================
echo   1. Check Service Status ^& Admin Browser URLs
echo   2. Install / Reinstall ^& Start Windows Service
echo   3. Start Service
echo   4. Stop Service
echo   5. Restart Service
echo   6. Uninstall Windows Service (keeps database ^& backups)
echo   0. Exit
echo.
set /p "CHOICE=Select an option [1-6, 0]: "

if "%CHOICE%"=="1" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "scripts\windows-service.ps1" -Action status -Port %PORT%
    goto :menu
)
if "%CHOICE%"=="2" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "scripts\windows-service.ps1" -Action install -Port %PORT%
    goto :menu
)
if "%CHOICE%"=="3" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "scripts\windows-service.ps1" -Action start -Port %PORT%
    goto :menu
)
if "%CHOICE%"=="4" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "scripts\windows-service.ps1" -Action stop -Port %PORT%
    goto :menu
)
if "%CHOICE%"=="5" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "scripts\windows-service.ps1" -Action restart -Port %PORT%
    goto :menu
)
if "%CHOICE%"=="6" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "scripts\windows-service.ps1" -Action uninstall -Port %PORT%
    goto :menu
)
if "%CHOICE%"=="0" exit /b 0
echo [!] Invalid choice. Please enter 0-6.
goto :menu
