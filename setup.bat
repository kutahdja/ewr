@echo off
REM Windows-native setup: local .venv + pinned deps + CloakBrowser stealth Chromium.
setlocal
set "DIR=%~dp0"
cd /d "%DIR%"

where python >nul 2>nul
if errorlevel 1 (
  echo [setup] ERROR: python not found on PATH. Install Python 3.10+ and tick "Add to PATH".
  exit /b 1
)

if not exist "%DIR%.venv" (
  echo [setup] creating .venv ...
  python -m venv "%DIR%.venv"
)

echo [setup] upgrading pip ...
"%DIR%.venv\Scripts\python.exe" -m pip install --upgrade pip >nul

echo [setup] installing pinned deps from requirements.txt ...
"%DIR%.venv\Scripts\pip.exe" install -r "%DIR%requirements.txt"
if errorlevel 1 (
  echo [setup] ERROR: pip install failed.
  exit /b 1
)

echo [setup] downloading CloakBrowser stealth Chromium binary ...
"%DIR%.venv\Scripts\python.exe" -m cloakbrowser install

echo.
echo [setup] DONE. Next:
echo   1. copy .env.example .env   then fill GMAIL_USER / GMAIL_APP_PASSWORD
echo   2. edit domains.txt         add your catch-all domains
echo   3. (optional) edit proxies.txt for OAuth/provision rotation
echo   4. run.bat --jumlah 3 --proxy proxies.txt
endlocal
