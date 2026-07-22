@echo off
REM Windows-native runner — uses local .venv
setlocal
set "DIR=%~dp0"
if not exist "%DIR%.venv\Scripts\python.exe" (
  echo [run.bat] .venv not found — run setup.bat first 1>&2
  exit /b 1
)
"%DIR%.venv\Scripts\python.exe" "%DIR%grok_farm.py" %*
endlocal
