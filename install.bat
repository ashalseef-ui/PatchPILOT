@echo off
setlocal enabledelayedexpansion
title PatchPilot Enterprise Installer ^& Dependency Check

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
cd /d "%SCRIPT_DIR%"

echo ========================================================
echo   PatchPilot Enterprise Server ^& Agent Installer
echo   Checking system prerequisites and dependencies...
echo ========================================================

:: 1. Check Administrator Elevation (Auto-elevate via UAC if double-clicked)
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [*] Administrator privileges required for Node.js setup and firewall rules.
    echo [*] Requesting Administrator elevation...
    set "SELF_FILE=%~f0"
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$d=$env:SCRIPT_DIR; $f=$env:SELF_FILE; Start-Process cmd.exe -ArgumentList ('/k cd /d \"' + $d + '\" && \"' + $f + '\"') -Verb RunAs" >nul 2>&1
    if !errorLevel! equ 0 exit /b 0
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
    for /f "tokens=1,2 delims=." %%a in ("!NODE_VER:v=!") do (
        set "NODE_MAJOR=%%a"
        set "NODE_MINOR=%%b"
    )
    if not defined NODE_MAJOR set "NEED_NODE=1"
    if defined NODE_MAJOR (
        if !NODE_MAJOR! lss 22 (
            echo [!] Node.js !NODE_VER! is older than required v22.5+.
            set "NEED_NODE=1"
        )
        if !NODE_MAJOR! equ 22 (
            if defined NODE_MINOR if !NODE_MINOR! lss 5 (
                echo [!] Node.js !NODE_VER! does not support native SQLite ^(v22.5+ required^).
                set "NEED_NODE=1"
            )
        )
    )
)

if "!NEED_NODE!"=="1" (
    echo [*] Downloading and verifying latest Node.js 22 LTS installer...
    powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $base='https://nodejs.org/dist/latest-v22.x'; $sums=(Invoke-WebRequest -UseBasicParsing -Uri ($base+'/SHASUMS256.txt')).Content; $line=(($sums -split '\r?\n') | Where-Object { $_ -match '^([0-9a-fA-F]{64})\s+(node-v22\.\d+\.\d+-x64\.msi)\s*$' } | Select-Object -First 1); if(-not $line){ throw 'Could not locate latest Node.js 22 x64 MSI checksum.' }; $parts=$line.Trim() -split '\s+'; $expected=$parts[0].ToLower(); $file=$parts[1]; $out=Join-Path $env:TEMP 'node_installer.msi'; Invoke-WebRequest -UseBasicParsing -Uri ($base+'/'+$file) -OutFile $out; $actual=(Get-FileHash -Path $out -Algorithm SHA256).Hash.ToLower(); if($actual -ne $expected){ Remove-Item -Force $out -ErrorAction SilentlyContinue; throw ('SHA-256 verification failed for '+$file) }; Write-Output ('Verified '+$file+' (SHA-256 '+$actual.Substring(0,12)+'...)')"
    if !errorLevel! neq 0 (
        echo [!] Failed to download or verify Node.js 22 LTS automatically. Please install Node.js v22 LTS manually from https://nodejs.org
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
echo [*] Opening Windows Firewall port 3000 for PatchPilot control plane...
netsh advfirewall firewall delete rule name="PatchPilot Web Console (TCP 3000)" >nul 2>&1
netsh advfirewall firewall add rule name="PatchPilot Web Console (TCP 3000)" dir=in action=allow protocol=TCP localport=3000 >nul 2>&1
if %errorLevel% neq 0 (
    echo [!] WARNING: Could not add Windows Firewall rule automatically. Allow TCP 3000 manually if remote devices need access.
) else (
    echo [OK] Firewall rule configured.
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
