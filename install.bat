@echo off
setlocal enabledelayedexpansion
title SeefPatchPulse Enterprise Installer ^& Dependency Check

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
cd /d "%SCRIPT_DIR%"

echo ========================================================
echo   SeefPatchPulse Enterprise Server ^& Agent Installer
echo   Checking system prerequisites and dependencies...
echo ========================================================

:: 1. Check Administrator Elevation (Auto-elevate via UAC if double-clicked)
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [*] Administrator privileges required for Node.js setup and firewall rules.
    echo [*] Requesting Administrator elevation...
    set "SELF_FILE=%~f0"
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$q=[char]34; $d=$env:SCRIPT_DIR; $f=$env:SELF_FILE; Start-Process cmd.exe -ArgumentList ('/k cd /d '+$q+$d+$q+' && '+$q+$f+$q) -Verb RunAs" >nul 2>&1
    if !errorLevel! equ 0 exit /b 0
    echo [!] ERROR: Please run this installer as Administrator ^(Right click -^> Run as administrator^).
    pause
    exit /b 1
)
echo [OK] Running with Administrator privileges.

:: 2. Check Node.js Runtime (Node.js 26 LTS target; 22.5+ minimum for built-in SQLite)
set "NEED_NODE=0"
where node >nul 2>&1
if %errorLevel% neq 0 (
    set "NEED_NODE=1"
) else (
    for /f "delims=" %%g in ('node --version 2^>nul') do set "NODE_VER=%%g"
    for /f "tokens=1,2 delims=." %%a in ("!NODE_VER:v=!") do (
        set "NODE_MAJOR=%%a"
        set "NODE_MINOR=%%b"
    )
    if not defined NODE_MAJOR set "NEED_NODE=1"
    if defined NODE_MAJOR (
        if !NODE_MAJOR! lss 26 (
            echo [!] Node.js !NODE_VER! is older than target Node.js 26 LTS.
            set "NEED_NODE=1"
        )
    )
)

if "!NEED_NODE!"=="1" (
    echo [*] Downloading and verifying latest Node.js 26 LTS installer...
    powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $base='https://nodejs.org/dist/latest-v26.x'; $sums=(Invoke-WebRequest -UseBasicParsing -Uri ($base+'/SHASUMS256.txt')).Content; $line=(($sums -split '\r?\n') | Where-Object { $_ -match '^([0-9a-fA-F]{64})\s+(node-v26\.\d+\.\d+-x64\.msi)\s*$' } | Select-Object -First 1); if(-not $line){ throw 'Could not locate latest Node.js 26 x64 MSI checksum.' }; $parts=$line.Trim() -split '\s+'; $expected=$parts[0].ToLower(); $file=$parts[1]; $out=Join-Path $env:TEMP 'node_installer.msi'; Invoke-WebRequest -UseBasicParsing -Uri ($base+'/'+$file) -OutFile $out; $actual=(Get-FileHash -Path $out -Algorithm SHA256).Hash.ToLower(); if($actual -ne $expected){ Remove-Item -Force $out -ErrorAction SilentlyContinue; throw ('SHA-256 verification failed for '+$file) }; Write-Output ('Verified '+$file+' (SHA-256 '+$actual.Substring(0,12)+'...)')"
    if !errorLevel! neq 0 (
        echo [!] Failed to download or verify Node.js 26 LTS automatically. Please install Node.js v26 LTS manually from https://nodejs.org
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
            echo [!] Node.js installer exited with code !MSI_RC!. Please install Node.js v26 LTS manually from https://nodejs.org
            pause
            exit /b 1
        )
        if "!MSI_RC!"=="3010" echo [*] Node.js installed; a reboot may be required later.
        set "PATH=%ProgramFiles%\nodejs;!PATH!"
    ) else (
        echo [!] Node.js installer file missing after download. Please install Node.js v26 LTS manually from https://nodejs.org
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

:: 5. Initialize .env configuration
if not exist ".env" (
    if exist ".env.example" (
        copy /Y ".env.example" ".env" >nul
        echo [OK] Initialized .env configuration from template.
    )
)

:: 6. Build Production Artifacts
echo [*] Building production bundle ^(Vite + Esbuild^)...
call npm run build
if %errorLevel% neq 0 (
    echo [!] Build failed. Please check TypeScript lints.
    pause
    exit /b 1
)
echo [OK] Production build successfully compiled.

:: 7. Configure Windows Firewall ^& Port 3000 (idempotent)
echo [*] Opening Windows Firewall port 3000 for SeefPatchPulse control plane...
netsh advfirewall firewall delete rule name="PatchPilot Web Console (TCP 3000)" >nul 2>&1
netsh advfirewall firewall delete rule name="SeefPatchPulse Web Console (TCP 3000)" >nul 2>&1
netsh advfirewall firewall add rule name="SeefPatchPulse Web Console (TCP 3000)" dir=in action=allow protocol=TCP localport=3000 >nul 2>&1
if %errorLevel% neq 0 (
    echo [!] WARNING: Could not add Windows Firewall rule automatically. Allow TCP 3000 manually if remote devices need access.
) else (
    echo [OK] Firewall rule configured.
)

:: 8. Optional/Default Windows Service Registration (runs silently at boot before login)
set "INSTALL_SVC=prompt"
if /i "%~1"=="--service" set "INSTALL_SVC=yes"
if /i "%~1"=="--no-service" set "INSTALL_SVC=no"

if /i "!INSTALL_SVC!"=="prompt" (
    echo.
    choice /c YN /n /t 10 /d Y /m "Install and start SeefPatchPulse as an automatic Windows Service? [Y/N, default Y in 10s]: "
    if errorlevel 2 (
        set "INSTALL_SVC=no"
    ) else (
        set "INSTALL_SVC=yes"
    )
)

set "SERVICE_INSTALLED=0"
if /i "!INSTALL_SVC!"=="yes" (
    if not defined PORT set "PORT=3000"
    echo [*] Installing and starting SeefPatchPulse Windows Service...
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "scripts\windows-service.ps1" -Action install -InstallDir "%SCRIPT_DIR%" -Port !PORT!
    if !errorLevel! neq 0 (
        echo [!] WARNING: Could not register Windows Service automatically. You can retry with service-control.bat or run start-patchpilot.bat.
    ) else (
        set "SERVICE_INSTALLED=1"
    )
)

echo.
echo ========================================================
echo   INSTALLATION COMPLETE
echo ========================================================
echo.
if "!SERVICE_INSTALLED!"=="1" (
    echo SeefPatchPulse is running as an automatic Windows Service!
    echo Admins on this network can open in their browser:
    echo   http://%COMPUTERNAME%:3000
    echo   http://localhost:3000
    echo.
    echo Manage the service anytime ^(Start / Stop / Restart / Uninstall^):
    echo   service-control.bat
) else (
    echo You can now start SeefPatchPulse interactively by running:
    echo   start-patchpilot.bat
    echo Or install the Windows Service later using:
    echo   service-control.bat
    echo.
    echo Local console URL:
    echo   http://localhost:3000
)
echo.
pause

