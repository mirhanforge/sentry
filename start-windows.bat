@echo off
REM ============================================================
REM  Sentry - START (Windows). Double-click this file whenever
REM  you want to run Sentry. A browser window opens at
REM  https://localhost:<port> (self-signed certificate - the
REM  browser warning is expected; accept it to continue).
REM ============================================================
cd /d "%~dp0"
set "SENTRY_PORT=8377"
set "SENTRY_HOST=127.0.0.1"
if exist sentry.env for /f "usebackq tokens=1,* delims== eol=#" %%a in ("sentry.env") do set "%%a=%%b"
REM Loopback by default; the installer wrote SENTRY_HOST=0.0.0.0 only when
REM the user opted into exposing the UI on the local network. Keep plain IP
REM literals only - anything else falls back to loopback.
if not defined SENTRY_HOST set "SENTRY_HOST=127.0.0.1"
if "%SENTRY_HOST%"=="" set "SENTRY_HOST=127.0.0.1"
echo %SENTRY_HOST%| findstr /r "^[0-9A-Fa-f.:][0-9A-Fa-f.:]*$" >nul 2>nul || set "SENTRY_HOST=127.0.0.1"
echo Starting Sentry... press Ctrl+C to stop.
start "" /b cmd /c "timeout /t 5 >nul & start https://localhost:%SENTRY_PORT%"
.venv\Scripts\python.exe sentry.py --host %SENTRY_HOST% --port %SENTRY_PORT%
pause
