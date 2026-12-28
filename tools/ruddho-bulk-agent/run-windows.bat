@echo off
rem IlmAIS Fortify bulk agent installer - Windows launcher.
rem Double-click to be asked for everything, or pass options:  run-windows.bat --check
cd /d "%~dp0"
set PY=py
where py >nul 2>nul || set PY=python
%PY% -c "import paramiko" >nul 2>nul || (
  echo Installing paramiko for this user...
  %PY% -m pip install --user -q -r requirements.txt || (echo pip failed: install Python 3 from python.org and tick "Add to PATH". & pause & exit /b 1)
)
%PY% baak-bulk-agent.py %*
echo.
pause
