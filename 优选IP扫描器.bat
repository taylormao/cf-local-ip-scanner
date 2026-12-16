@echo off
setlocal
set "DIR=%~dp0"
set "PYW="
if exist "%USERPROFILE%\scoop\apps\python\current\pythonw.exe" set "PYW=%USERPROFILE%\scoop\apps\python\current\pythonw.exe"
if not defined PYW (
  for /f "delims=" %%I in ('where pythonw 2^>nul') do if not defined PYW set "PYW=%%I"
)
if not defined PYW (
  echo [ERROR] pythonw.exe not found. Install Python 3.10+ with tkinter and add it to PATH.
  pause
  exit /b 1
)
start "" "%PYW%" "%DIR%local_scan_gui.pyw"
endlocal
