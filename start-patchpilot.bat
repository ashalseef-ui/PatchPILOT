@echo off
setlocal
title PatchPilot Control Plane
cd /d "%~dp0"

echo ==================================================
echo   PatchPilot - Read-Only Asset Inventory Console
echo ==================================================
echo.

where node >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Node.js is not installed or not in PATH.
  echo Please install Node.js 20+ from https://nodejs.org/ and try again.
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

echo [INFO] Starting PatchPilot on http://localhost:%PORT%
echo [INFO] Press Ctrl+C in this window to stop the server.
echo.

start "" cmd /c "timeout /t 3 /nobreak >nul && start http://localhost:%PORT%"
call npm run dev

if errorlevel 1 (
  echo.
  echo [ERROR] PatchPilot stopped with an error.
  pause
)

endlocal
