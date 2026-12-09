@echo off
REM ============================================================
REM  Sentry - START (Windows). Double-click this file whenever
REM  you want to run Sentry. A browser window opens at
REM  https://localhost:<port> (self-signed certificate - the
REM  browser warning is expected; accept it to continue).
REM ============================================================
cd /d "%~dp0"
set "SENTRY_PORT=8377"
if exist sentry.env for /f "usebackq tokens=1,* delims== eol=#" %%a in ("sentry.env") do set "%%a=%%b"
echo Starting Sentry... press Ctrl+C to stop.
start "" /b cmd /c "timeout /t 5 >nul & start https://localhost:%SENTRY_PORT%"
.venv\Scripts\python.exe sentry.py --host 0.0.0.0 --port %SENTRY_PORT%
pause
