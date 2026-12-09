@echo off
REM ============================================================
REM  Sentry - INSTALL (Windows 10/11)
REM  Double-click this file. It installs everything and asks
REM  you a few simple questions, then sets up your login.
REM  (Tip: choose a passphrase WITHOUT spaces or # characters.)
REM ============================================================
cd /d "%~dp0"
echo.
echo   ===============================================
echo    Sentry - setup (Windows)
echo   ===============================================
echo.

REM ---------- 1. find Python 3.12+ ----------
set "PYCMD="
py -3.14 --version >nul 2>nul && set "PYCMD=py -3.14"
if not defined PYCMD py -3.13 --version >nul 2>nul && set "PYCMD=py -3.13"
if not defined PYCMD py -3.12 --version >nul 2>nul && set "PYCMD=py -3.12"
if not defined PYCMD python --version >nul 2>nul && (
  python -c "import sys;sys.exit(0 if sys.version_info>=(3,12) else 1)" >nul 2>nul && set "PYCMD=python"
)
if not defined PYCMD (
  echo Python 3.12 or newer is needed - it is not installed yet.
  echo Sentry can install it for you automatically.
  echo.
  choice /c YN /m "Download and install Python now? Takes about 2 minutes."
  if errorlevel 2 (
    echo Without Python the app cannot run.
    echo Download it yourself from https://www.python.org/downloads/ - tick
    echo "Add python.exe to PATH" during the install - then run this file again.
    pause
    exit /b 1
  )
  where winget >nul 2>nul
  if not errorlevel 1 (
    echo Installing Python with winget...
    winget install -e --id Python.Python.3.12
  ) else (
    echo winget is not available on this Windows - downloading Python
    echo directly from python.org instead...
    if /i "%PROCESSOR_ARCHITECTURE%"=="ARM64" (
      set "PY_URL=https://www.python.org/ftp/python/3.12.10/python-3.12.10-arm64.exe"
    ) else (
      set "PY_URL=https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe"
    )
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Invoke-WebRequest -UseBasicParsing -Uri $env:PY_URL -OutFile $env:TEMP\python-setup.exe"
    if errorlevel 1 (
      echo The download failed - check your internet connection and run this
      echo file again, or install Python yourself from https://www.python.org/downloads/
      pause
      exit /b 1
    )
    echo Verifying the Authenticode signature of the downloaded installer...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "$s=Get-AuthenticodeSignature $env:TEMP\python-setup.exe; Write-Host signature-status $s.Status; if ($s.Status -ne 'Valid') { exit 1 }"
    if errorlevel 1 (
      echo The downloaded file did not pass Authenticode signature verification.
      echo It will NOT be run. Check your network connection and try again, or
      echo install Python yourself from https://www.python.org/downloads/
      pause
      exit /b 1
    )
    echo Download complete. Running the Python installer - a window may
    echo appear briefly, this takes about a minute...
    start "" /wait "%TEMP%\python-setup.exe" /quiet PrependPath=1 Include_launcher=1
    if errorlevel 1 (
      echo The Python installer failed. Try once more, or install Python
      echo yourself from https://www.python.org/downloads/ then run this file again.
      pause
      exit /b 1
    )
    echo Python installed successfully.
  )
  echo.
  echo Looking for the new Python right away - setup will continue here
  echo without needing a second run...
  goto :findpython
)
goto :havepython

REM ---------- 1b. find Python just installed in this same window ----------
:findpython
set "PYCMD="
py -3.12 --version >nul 2>nul && set "PYCMD=py -3.12"
if not defined PYCMD if exist "%LocalAppData%\Programs\Python\Python312\python.exe" set "PYCMD=\"%LocalAppData%\Programs\Python\Python312\python.exe\""
if not defined PYCMD if exist "%ProgramFiles%\Python312\python.exe" set "PYCMD=\"%ProgramFiles%\Python312\python.exe\""
if not defined PYCMD (
  echo Python was installed, but this window cannot see it yet.
  echo CLOSE this window and double-click install-windows.bat one more
  echo time - it will find Python instantly and continue.
  pause
  exit /b 0
)

:havepython
echo Using: %PYCMD%
echo.

REM ---------- 2. download the program's parts ----------
if not exist .venv (
  echo Creating your private Python environment - first run only...
  %PYCMD% -m venv .venv || (echo Could not create the environment. Screenshot this and ask for help. & pause & exit /b 1)
)
echo Installing required components - a few minutes, needs internet...
.venv\Scripts\python.exe -m pip install -q --upgrade pip
.venv\Scripts\python.exe -m pip install -q -r requirements.txt
if errorlevel 1 (echo Download failed - check your internet connection and run again. & pause & exit /b 1)
echo Done.
echo.

REM ---------- 3. ask for settings ----------
if exist sentry.env (
  echo You already have a settings file called sentry.env. Keeping it.
  echo To change later: open sentry.env in Notepad, or delete it and run this again.
  goto :startask
)
echo A few quick questions:
echo.
echo 1) Passphrase to encrypt stored SSH/WinRM credentials.
echo    Recommended. Leave blank to let Sentry generate a key file
echo    (data\.master_key) instead - back that file up if you do.
echo    (Avoid spaces and # characters.)
set "STT_PASS="
for /f "delims=" %%p in ('powershell -NoProfile -ExecutionPolicy Bypass -Command "$s=Read-Host 'Passphrase, hidden, blank for auto' -AsSecureString; [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))"') do set "STT_PASS=%%p"
set "STT_PORT="
set /p "STT_PORT=2) Port for the web UI (just press Enter for 8377): "
if "%STT_PORT%"=="" set "STT_PORT=8377"
echo %STT_PORT%| findstr /r "^[0-9][0-9]*$" >nul || set "STT_PORT=8377"
echo 3) Who should be able to reach the web UI?
echo    1) This PC only - recommended, default
echo    2) The whole local network - 0.0.0.0
set "STT_BIND="
set /p "STT_BIND=   Choice (Enter = 1): "
set "STT_HOST=127.0.0.1"
if "%STT_BIND%"=="2" set "STT_HOST=0.0.0.0"
REM write sentry.env through Python so passphrases with symbols survive
.venv\Scripts\python.exe scripts\write_sentry_env.py
if errorlevel 1 (echo Could not save settings. & pause & exit /b 1)
echo Settings saved (and kept private).

:startask
echo.
echo   ===============================================
echo    Setup complete!
echo   ===============================================
echo.
choice /c YN /m "Start Sentry now?"
if errorlevel 2 (
  echo No problem - double-click start-windows.bat whenever you want.
  pause
  exit /b 0
)
REM Launch with the settings just written (or the existing sentry.env)
set "STT_PORT="
set "STT_HOST="
if exist sentry.env for /f "usebackq tokens=1,* delims== eol=#" %%a in ("sentry.env") do (
  if /i "%%a"=="SENTRY_PORT" set "STT_PORT=%%b"
  if /i "%%a"=="SENTRY_HOST" set "STT_HOST=%%b"
)
if not defined STT_PORT set "STT_PORT=8377"
if not defined STT_HOST set "STT_HOST=127.0.0.1"
echo %STT_HOST%| findstr /r "^[0-9A-Fa-f.:][0-9A-Fa-f.:]*$" >nul 2>nul || set "STT_HOST=127.0.0.1"
echo Starting... a browser will open at https://localhost:%STT_PORT% shortly.
echo (Self-signed certificate - the browser warning is expected; accept it.)
start "" /b cmd /c "timeout /t 5 >nul & start https://localhost:%STT_PORT%"
.venv\Scripts\python.exe sentry.py --host %STT_HOST% --port %STT_PORT%
pause
