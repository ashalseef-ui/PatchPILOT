@echo off
setlocal enabledelayedexpansion
title SeefPatchPulse Control Plane

:: 1. Normalize working directory (handles spaces and trailing slashes safely)
set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
cd /d "%SCRIPT_DIR%"

echo ==================================================
echo   SeefPatchPulse - Patch Management ^& Inventory Console
echo ==================================================
echo.

:: 2. Check Node.js availability and version (Node.js 26 LTS recommended; 22.5+ minimum for native node:sqlite)
where node >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Node.js is not installed or not in PATH.
  echo [HINT]  Run install.bat to auto-install Node.js 26 LTS, or download
  echo         the installer manually from https://nodejs.org/
  echo.
  pause
  exit /b 1
)

for /f "delims=" %%g in ('node --version 2^>nul') do set "NODE_VER=%%g"
for /f "tokens=1,2 delims=." %%a in ("!NODE_VER:v=!") do (
  set "NODE_MAJOR=%%a"
  set "NODE_MINOR=%%b"
)
if defined NODE_MAJOR (
  if !NODE_MAJOR! lss 22 (
    echo [ERROR] Node.js !NODE_VER! detected; SeefPatchPulse requires Node.js 22.5 or newer ^(Node.js 26 LTS recommended^).
    echo [HINT]  Run install.bat to auto-upgrade to Node.js 26 LTS.
    echo.
    pause
    exit /b 1
  )
  if !NODE_MAJOR! equ 22 (
    if defined NODE_MINOR if !NODE_MINOR! lss 5 (
      echo [ERROR] Node.js !NODE_VER! detected; SeefPatchPulse requires Node.js 22.5 or newer for native SQLite.
      echo [HINT]  Run install.bat to auto-upgrade to Node.js 26 LTS.
      echo.
      pause
      exit /b 1
    )
  )
)

:: 3. Check npm availability
where npm >nul 2>nul
if errorlevel 1 (
  echo [ERROR] npm is not available in PATH. Please reinstall Node.js.
  echo.
  pause
  exit /b 1
)

:: 4. Ensure node_modules are installed
if not exist "node_modules" (
  echo [INFO] First run: Installing application dependencies via npm...
  call npm install
  if errorlevel 1 (
    echo [ERROR] Dependency installation failed. Please check your network connection.
    echo.
    pause
    exit /b 1
  )
  echo [OK] Dependencies installed successfully.
  echo.
)

:: 5. Ensure .env file exists
if not exist ".env" (
  if exist ".env.example" (
    copy /Y ".env.example" ".env" >nul
    echo [INFO] Created .env configuration from .env.example template.
  )
)

:: 6. Validate PORT
if not defined PORT set "PORT=3000"
echo !PORT!| findstr /r "^[0-9][0-9]*$" >nul
if errorlevel 1 (
  echo [WARN] Invalid PORT "!PORT!" specified; falling back to 3000.
  set "PORT=3000"
)

:: 7. Check if port is already listening
netstat -ano 2>nul | findstr /r /c:":!PORT! .*LISTENING" >nul 2>&1
if !errorLevel! equ 0 (
  echo [WARN] Port !PORT! is already in use by another process.
  echo [WARN] If SeefPatchPulse is already running, you can connect at http://localhost:!PORT!
  echo [WARN] To use a different port, set PORT before running: set PORT=3001 ^&^& start-patchpilot.bat
  echo.
)

:: 8. Ensure production build exists and is up to date (prevents slow dev-server cold start & stale server bundles)
set "USE_DEV_SERVER=0"
set "NEED_BUILD=0"
if not exist "dist-server\server.js" set "NEED_BUILD=1"
if not exist "dist\index.html" set "NEED_BUILD=1"
if not "!NEED_BUILD!"=="0" goto :after_stale_check
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$out1='dist-server\server.js'; $out2='dist\index.html'; $t=[datetime]([math]::Min((Get-Item -LiteralPath $out1).LastWriteTimeUtc.Ticks,(Get-Item -LiteralPath $out2).LastWriteTimeUtc.Ticks)); $files=@('server.ts','index.html','package.json'); foreach($f in $files){ if((Test-Path -LiteralPath $f) -and ((Get-Item -LiteralPath $f).LastWriteTimeUtc -gt $t)){ exit 42 } }; $dirs=@('server','shared','src'); foreach($d in $dirs){ if(Test-Path -LiteralPath $d){ $newer=Get-ChildItem -LiteralPath $d -Recurse -File -ErrorAction SilentlyContinue | Where-Object { ($_.Extension -in '.ts','.tsx','.css','.html') -and ($_.LastWriteTimeUtc -gt $t) } | Select-Object -First 1; if($newer){ exit 42 } } }; exit 0" >nul 2>&1
if !errorLevel! equ 42 set "NEED_BUILD=1"
:after_stale_check

if "!NEED_BUILD!"=="1" (
  echo [INFO] Production bundle is missing or outdated. Rebuilding web console and server...
  echo [INFO] This takes ~8-12 seconds.
  call npm run build
  if errorlevel 1 (
    echo [WARN] Production build encountered an issue. Falling back to development server...
    set "USE_DEV_SERVER=1"
  ) else (
    echo [OK] Production build compiled successfully.
    echo.
  )
)

echo [INFO] Starting SeefPatchPulse on http://localhost:!PORT!
echo [INFO] The web console will open in your default browser once the server is ready.
echo [INFO] Press Ctrl+C in this window at any time to stop the server.
echo.

:: 9. Background port watcher: opens the browser the EXACT millisecond the TCP port is listening
:: (Avoids premature ERR_CONNECTION_REFUSED caused by hardcoded timeouts)
start "" /b powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$port=[int]!PORT!; $t=(Get-Date).AddSeconds(45); while((Get-Date) -lt $t){ try{ $c=New-Object System.Net.Sockets.TcpClient('127.0.0.1',$port); $c.Close(); Start-Process ('http://localhost:' + $port); break }catch{ Start-Sleep -Milliseconds 350 } }" >nul 2>&1

:: 10. Run the server
if "!USE_DEV_SERVER!"=="1" (
  echo [INFO] Running in development mode ^(tsx server.ts^)...
  call npm run dev
) else (
  if not defined NODE_ENV set "NODE_ENV=production"
  set "HAS_ENV_SECRETS=0"
  set "HAS_DISK_FLAG_IN_ENV=0"
  if defined PATCHPILOT_SESSION_SECRET if defined PATCHPILOT_CONNECTOR_SECRET if defined PATCHPILOT_VAULT_KEY set "HAS_ENV_SECRETS=1"
  if exist ".env" (
    findstr /r /c:"^PATCHPILOT_SESSION_SECRET=..*" ".env" >nul && findstr /r /c:"^PATCHPILOT_CONNECTOR_SECRET=..*" ".env" >nul && findstr /r /c:"^PATCHPILOT_VAULT_KEY=..*" ".env" >nul && set "HAS_ENV_SECRETS=1"
    findstr /r /c:"^PATCHPILOT_ALLOW_DISK_KEYS=..*" ".env" >nul && set "HAS_DISK_FLAG_IN_ENV=1"
  )
  if "!HAS_ENV_SECRETS!"=="0" if not defined PATCHPILOT_ALLOW_DISK_KEYS if "!HAS_DISK_FLAG_IN_ENV!"=="0" (
    set "PATCHPILOT_ALLOW_DISK_KEYS=true"
    echo [INFO] Single-node mode: persisting generated keys in data\.patchpilot-keys.json.
  )
  echo [INFO] Running in production mode ^(NODE_ENV=!NODE_ENV!^)...
  node dist-server\server.js
)

if errorlevel 1 (
  echo.
  echo ==================================================
  echo [ERROR] SeefPatchPulse stopped unexpectedly ^(code: !errorLevel!^).
  echo ==================================================
  echo [HINT] Common causes:
  echo   1. Port !PORT! is already in use by another app or another SeefPatchPulse window.
  echo   2. Missing dependencies: Run install.bat to repair.
  echo   3. Node.js version conflict: Node.js 22.5+ ^(26 LTS recommended^) is required.
  echo   4. Stale build output: Run install.bat or npm run build to rebuild dist and dist-server.
  echo.
  pause
)

endlocal
