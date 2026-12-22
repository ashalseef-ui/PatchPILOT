@echo off
setlocal enabledelayedexpansion
title PatchPilot Enterprise Installer & Dependency Check

echo ========================================================
echo   PatchPilot Enterprise Server & Agent Installer
echo   Checking system prerequisites and dependencies...
echo ========================================================

:: 1. Check Administrator Elevation
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [!] ERROR: Please run this installer as Administrator (Right click -> Run as administrator).
    pause
    exit /b 1
)
echo [OK] Running with Administrator privileges.

:: 2. Check Node.js Runtime
where node >nul 2>&1
if %errorLevel% neq 0 (
    echo [!] Node.js is not installed on this system.
    echo [*] Attempting automatic download and installation of Node.js LTS...
    powershell -Command "Invoke-WebRequest -Uri 'https://nodejs.org/dist/v20.11.0/node-v20.11.0-x64.msi' -OutFile '%TEMP%\node_installer.msi'"
    if exist "%TEMP%\node_installer.msi" (
        echo [*] Installing Node.js silently...
        msiexec.exe /i "%TEMP%\node_installer.msi" /qn /norestart
        timeout /t 5 /nobreak >nul
    ) else (
        echo [!] Failed to download Node.js automatically. Please install Node.js v18+ manually from https://nodejs.org
        pause
        exit /b 1
    )
)

for /f "tokens=3" %%g in ('node --version') do (
    set NODE_VER=%%g
)
echo [OK] Node.js version !NODE_VER! detected.

:: 3. Check NPM
where npm >nul 2>&1
if %errorLevel% neq 0 (
    echo [!] npm is missing. Please reinstall Node.js.
    pause
    exit /b 1
)
echo [OK] npm package manager ready.

:: 4. Install Application Dependencies
echo [*] Installing application dependencies via npm...
call npm install
if %errorLevel% neq 0 (
    echo [!] Failed to install node modules. Please check your network connection.
    pause
    exit /b 1
)
echo [OK] Dependencies installed successfully.

:: 5. Build Production Artifacts
echo [*] Building production bundle (Vite + Esbuild)...
call npm run build
if %errorLevel% neq 0 (
    echo [!] Build failed. Please check TypeScript lints.
    pause
    exit /b 1
)
echo [OK] Production build successfully compiled.

:: 6. Configure Windows Firewall & Port 3000
echo [*] Opening Windows Firewall port 3000 for PatchPilot control plane...
netsh advfirewall firewall add rule name="PatchPilot Web Console (TCP 3000)" dir=in action=allow protocol=TCP localport=3000 >nul 2>&1
echo [OK] Firewall rule configured.

:: 7. Create Windows Service or Startup shortcut / Launcher script
echo [*] Creating production start script (start-patchpilot.bat)...
echo @echo off > start-patchpilot.bat
echo cd /d "%~dp0" >> start-patchpilot.bat
echo echo Starting PatchPilot Enterprise Server on port 3000... >> start-patchpilot.bat
echo set PORT=3000 >> start-patchpilot.bat
echo npm run start >> start-patchpilot.bat

echo ========================================================
echo   INSTALLATION COMPLETE (100/100 READY)
echo ========================================================
echo.
echo You can now start PatchPilot by running:
echo   start-patchpilot.bat
echo.
echo Or access the web console locally at:
echo   http://localhost:3000
echo.
pause
