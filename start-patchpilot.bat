@echo off
setlocal enabledelayedexpansion
title PatchPilot Control Plane
cd /d "%~dp0"

echo ==================================================
echo   PatchPilot - Patch Management ^& Inventory Console
echo ==================================================
echo.

where node >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Node.js is not installed or not in PATH.
  echo Please install Node.js 22 LTS+ from https://nodejs.org/ and try again.
  pause
  exit /b 1
)

for /f "delims=" %%g in ('node --version 2^>nul') do set "NODE_VER=%%g"
for /f "tokens=1 delims=." %%m in ("!NODE_VER:v=!") do set "NODE_MAJOR=%%m"
if defined NODE_MAJOR if !NODE_MAJOR! lss 22 (
  echo [ERROR] Node.js !NODE_VER! detected; PatchPilot requires Node.js 22.5 or newer.
  echo Please upgrade from https://nodejs.org/ and try again.
  pause
  exit /b 1
)

where npm >nul 2>nul
if errorlevel 1 (
  echo [ERROR] npm is not available in PATH.
  pause
  exit /b 1
)

if not exist "node_modules" (
  echo [INFO] Installing dependencies for first run...
  call npm install
  if errorlevel 1 (
    echo [ERROR] Dependency installation failed.
    pause
    exit /b 1
  )
  echo.
)

if not exist ".env" (
  if exist ".env.example" (
    copy /Y ".env.example" ".env" >nul
    echo [INFO] Created .env from .env.example - edit if needed.
  )
)

if not defined PORT set "PORT=3000"
echo !PORT!| findstr /r "^[0-9][0-9]*$" >nul
if errorlevel 1 (
  echo [WARN] Invalid PORT "!PORT!" - falling back to 3000.
  set "PORT=3000"
)

echo [INFO] Starting PatchPilot on http://localhost:!PORT!
echo [INFO] Press Ctrl+C in this window to stop the server.
echo.

start "" cmd /c "timeout /t 3 /nobreak >nul && start http://localhost:!PORT!"
if exist "dist-server\server.js" if exist "dist\index.html" (
  if not defined NODE_ENV set "NODE_ENV=production"
  echo [INFO] Running production bundle ^(NODE_ENV=!NODE_ENV!^)...
  call npm run start
) else (
  echo [INFO] Production bundle not found - running development server...
  call npm run dev
)

if errorlevel 1 (
  echo.
  echo [ERROR] PatchPilot stopped with an error.
  pause
)

endlocal
