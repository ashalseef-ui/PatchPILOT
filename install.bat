@echo off
setlocal enabledelayedexpansion
title PatchPilot Enterprise Installer ^& Dependency Check

echo ========================================================
echo   PatchPilot Enterprise Server ^& Agent Installer
echo   Checking system prerequisites and dependencies...
echo ========================================================

:: 1. Check Administrator Elevation
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [!] ERROR: Please run this installer as Administrator ^(Right click -^> Run as administrator^).
    pause
    exit /b 1
)
echo [OK] Running with Administrator privileges.

:: 2. Check Node.js Runtime (Node 22.5+ required for built-in SQLite)
set "NEED_NODE=0"
where node >nul 2>&1
if %errorLevel% neq 0 (
    set "NEED_NODE=1"
) else (
    for /f "delims=" %%g in ('node --version 2^>nul') do set "NODE_VER=%%g"
    for /f "tokens=1 delims=." %%m in ("!NODE_VER:v=!") do set "NODE_MAJOR=%%m"
    if not defined NODE_MAJOR set "NEED_NODE=1"
    if !NODE_MAJOR! lss 22 (
        echo [!] Node.js !NODE_VER! is older than required v22.5+.
        set "NEED_NODE=1"
    )
)

if "!NEED_NODE!"=="1" (
    echo [*] Downloading and installing Node.js 22 LTS...
    powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -UseBasicParsing -Uri 'https://nodejs.org/dist/v22.14.0/node-v22.14.0-x64.msi' -OutFile (Join-Path $env:TEMP 'node_installer.msi')"
    if !errorLevel! neq 0 (
        echo [!] Failed to download Node.js automatically. Please install Node.js v22 LTS manually from https://nodejs.org
        if exist "%TEMP%\node_installer.msi" del /q "%TEMP%\node_installer.msi" >nul 2>&1
        pause
        exit /b 1
    )
    if exist "%TEMP%\node_installer.msi" (
        echo [*] Installing Node.js silently...
        msiexec.exe /i "%TEMP%\node_installer.msi" /qn /norestart
        set "MSI_RC=!errorLevel!"
        del /q "%TEMP%\node_installer.msi" >nul 2>&1
        if not "!MSI_RC!"=="0" if not "!MSI_RC!"=="3010" (
            echo [!] Node.js installer exited with code !MSI_RC!. Please install Node.js v22 LTS manually from https://nodejs.org
            pause
            exit /b 1
        )
        if "!MSI_RC!"=="3010" echo [*] Node.js installed; a reboot may be required later.
        set "PATH=%ProgramFiles%\nodejs;!PATH!"
    ) else (
        echo [!] Node.js installer file missing after download. Please install Node.js v22 LTS manually from https://nodejs.org
        pause
        exit /b 1
    )
)

set "NODE_VER="
for /f "delims=" %%g in ('node --version 2^>nul') do set "NODE_VER=%%g"
if not defined NODE_VER (
    echo [!] Node.js still not found in PATH. Restart this terminal and try again.
    pause
    exit /b 1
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
echo [*] Building production bundle ^(Vite + Esbuild^)...
call npm run build
if %errorLevel% neq 0 (
    echo [!] Build failed. Please check TypeScript lints.
    pause
    exit /b 1
)
echo [OK] Production build successfully compiled.

:: 6. Configure Windows Firewall ^& Port 3000 (idempotent)
echo [*] Opening Windows Firewall port 3000 for PatchPilot control plane...
netsh advfirewall firewall delete rule name="PatchPilot Web Console (TCP 3000)" >nul 2>&1
netsh advfirewall firewall add rule name="PatchPilot Web Console (TCP 3000)" dir=in action=allow protocol=TCP localport=3000 >nul 2>&1
if %errorLevel% neq 0 (
    echo [!] WARNING: Could not add Windows Firewall rule automatically. Allow TCP 3000 manually if remote devices need access.
) else (
    echo [OK] Firewall rule configured.
)

:: 7. Ensure Launcher Script Exists (do not overwrite existing start-patchpilot.bat)
if not exist "%~dp0start-patchpilot.bat" (
    echo [*] Creating start-patchpilot.bat launcher...
    (
        echo @echo off
        echo setlocal
        echo cd /d "%%~dp0"
        echo if not defined PORT set "PORT=3000"
        echo set "NODE_ENV=production"
        echo echo Starting PatchPilot Enterprise Server on http://localhost:%%PORT%%...
        echo call npm run start
        echo endlocal
    ) > "%~dp0start-patchpilot.bat"
) else (
    echo [OK] Existing start-patchpilot.bat preserved.
)

echo ========================================================
echo   INSTALLATION COMPLETE
echo ========================================================
echo.
echo You can now start PatchPilot by running:
echo   start-patchpilot.bat
echo.
echo Or access the web console locally at:
echo   http://localhost:3000
echo.
pause
