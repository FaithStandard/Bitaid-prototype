@echo off
title Bitaid Core App
cd /d "%~dp0"
python "%~dp0bitaid_core_app.py" %*
if errorlevel 1 (
  echo.
  echo Failed to start Bitaid Core App. Make sure Python 3 is installed on Windows.
  pause
)
