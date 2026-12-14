@echo off
setlocal
title DRISHTI Desktop Application Installer
echo ========================================================================
echo   DRISHTI // Digital Reconnaissance ^& Threat Intelligence Platform
echo   Desktop Application Installer (Windows x64)
echo ========================================================================
echo.

set "SRC_DIR=%~dp0"
set "INSTALL_DIR=%LOCALAPPDATA%\DRISHTI"

if not exist "%SRC_DIR%DRISHTI.exe" (
    echo [ERROR] DRISHTI.exe not found next to Install-DRISHTI.bat!
    echo Please extract the entire ZIP folder first, then run Install-DRISHTI.bat.
    pause
    exit /b 1
)

echo [1/3] Installing DRISHTI to %INSTALL_DIR%...
if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"
copy /Y "%SRC_DIR%DRISHTI.exe" "%INSTALL_DIR%\DRISHTI.exe" >nul
if exist "%SRC_DIR%data" (
    if not exist "%INSTALL_DIR%\data" mkdir "%INSTALL_DIR%\data"
    xcopy /Y /Q "%SRC_DIR%data\*.*" "%INSTALL_DIR%\data\" >nul 2>&1
)

echo [2/3] Creating Desktop and Start Menu shortcuts...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ws = New-Object -ComObject WScript.Shell; " ^
  "$desk = [Environment]::GetFolderPath('Desktop'); " ^
  "$s1 = $ws.CreateShortcut((Join-Path $desk 'DRISHTI.lnk')); " ^
  "$s1.TargetPath = '%INSTALL_DIR%\DRISHTI.exe'; " ^
  "$s1.WorkingDirectory = '%INSTALL_DIR%'; " ^
  "$s1.IconLocation = '%INSTALL_DIR%\DRISHTI.exe,0'; " ^
  "$s1.Description = 'DRISHTI Security Platform'; " ^
  "$s1.Save(); " ^
  "$startMenu = Join-Path ([Environment]::GetFolderPath('Programs')) 'DRISHTI.lnk'; " ^
  "$s2 = $ws.CreateShortcut($startMenu); " ^
  "$s2.TargetPath = '%INSTALL_DIR%\DRISHTI.exe'; " ^
  "$s2.WorkingDirectory = '%INSTALL_DIR%'; " ^
  "$s2.IconLocation = '%INSTALL_DIR%\DRISHTI.exe,0'; " ^
  "$s2.Description = 'DRISHTI Security Platform'; " ^
  "$s2.Save()"

echo [3/3] Installation complete!
echo.
echo   - Installed at : %INSTALL_DIR%\DRISHTI.exe
echo   - Desktop Icon : DRISHTI (ready to double-click)
echo   - Start Menu   : DRISHTI
echo.
set /p LAUNCH="Launch DRISHTI now? (Y/N): "
if /I "%LAUNCH%"=="Y" start "" "%INSTALL_DIR%\DRISHTI.exe"
endlocal
