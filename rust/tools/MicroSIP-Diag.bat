@echo off
chcp 65001 >nul
setlocal
set "SCRIPT=%~dp0MicroSIP-Diag.ps1"
if not exist "%SCRIPT%" (
  echo [LOI] Khong tim thay "%SCRIPT%" cung thu muc.
  pause
  exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" %*
echo.
pause
