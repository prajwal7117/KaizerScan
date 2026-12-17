@echo off
setlocal EnableExtensions
title KaizerScan
cd /d "%~dp0"

rem ------------------------------------------------------------------ python
set "PYEXE="
set "PYARGS="
set "PYW="

where python.exe >nul 2>&1
if not errorlevel 1 set "PYEXE=python.exe"
if not defined PYEXE (
  where py.exe >nul 2>&1
  if not errorlevel 1 (
    set "PYEXE=py.exe"
    set "PYARGS=-3"
  )
)
if not defined PYEXE (
  echo.
  echo Python 3 was not found on PATH.
  echo Install it from https://www.python.org/downloads/ and tick
  echo "Add python.exe to PATH", then run this launcher again.
  pause
  exit /b 1
)
where pythonw.exe >nul 2>&1
if not errorlevel 1 set "PYW=pythonw.exe"

rem ------------------------------------------------------------------ packages
%PYEXE% %PYARGS% -c "import tkinter, requests, bs4" >nul 2>&1
if errorlevel 1 (
  echo Installing required packages...
  %PYEXE% %PYARGS% -m pip install --upgrade pip
  %PYEXE% %PYARGS% -m pip install -r requirements.txt
)

rem ------------------------------------------------------------------ launch
echo Starting KaizerScan...
if defined PYW (
  start "KaizerScan" "%PYW%" run.py >nul 2>> "%~dp0error.log"
) else (
  start "KaizerScan" %PYEXE% %PYARGS% run.py >nul 2>> "%~dp0error.log"
)
exit /b 0
