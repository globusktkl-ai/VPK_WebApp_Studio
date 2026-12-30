@echo off
setlocal enabledelayedexpansion

echo ====================================================================
echo  VPK WebApp Studio ^& Batch Publisher - Windows 64-bit Build Script
echo  Target: VPK_WebApp_Studio_Portable.exe (UNSIGNED BUILD)
echo ====================================================================
echo.

where python >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Python 3.11+ was not found on PATH.
    echo Install Python 3.11+ 64-bit and re-run this script.
    exit /b 1
)

echo [1/5] Creating isolated build virtual environment...
python -m venv .build_venv
call .build_venv\Scripts\activate.bat

echo [2/5] Installing pinned dependencies...
python -m pip install --upgrade pip
pip install -r requirements.txt
if errorlevel 1 (
    echo [ERROR] Dependency installation failed.
    exit /b 1
)

echo [3/5] Running automated test suite...
pytest -v tests\test_vpk_studio.py
if errorlevel 1 (
    echo [ERROR] Tests failed. Aborting EXE build.
    exit /b 1
)

echo [4/5] Building portable directory distribution (recommended for fast startup)...
pyinstaller --noconfirm --clean --windowed ^
    --name VPK_WebApp_Studio_Portable ^
    --icon assets\app_icon.ico ^
    --add-data "ui\studio.html;ui" ^
    --add-data "assets;assets" ^
    --hidden-import webview.platforms.edgechromium ^
    --hidden-import PIL.Image ^
    --hidden-import bs4 ^
    --hidden-import qrcode ^
    app.py

if errorlevel 1 (
    echo [ERROR] Portable directory build failed.
    exit /b 1
)

echo [5/5] Building single-file portable executable (optional distribution)...
pyinstaller --noconfirm --clean --windowed --onefile ^
    --distpath dist_onefile ^
    --name VPK_WebApp_Studio_Portable ^
    --icon assets\app_icon.ico ^
    --add-data "ui\studio.html;ui" ^
    --add-data "assets;assets" ^
    --hidden-import webview.platforms.edgechromium ^
    --hidden-import PIL.Image ^
    --hidden-import bs4 ^
    --hidden-import qrcode ^
    app.py

echo.
echo ====================================================================
echo  BUILD COMPLETE (UNSIGNED EXECUTABLE)
echo  Portable folder: dist\VPK_WebApp_Studio_Portable\VPK_WebApp_Studio_Portable.exe
echo  Single-file EXE: dist_onefile\VPK_WebApp_Studio_Portable.exe
echo.
echo  NOTE: This build is UNSIGNED. Windows SmartScreen may display a
echo  warning unless signed with a code-signing certificate (signtool.exe).
echo  Target PCs require Microsoft Edge WebView2 Evergreen Runtime
echo  (pre-installed on Windows 11 and most updated Windows 10 PCs).
echo ====================================================================
endlocal
