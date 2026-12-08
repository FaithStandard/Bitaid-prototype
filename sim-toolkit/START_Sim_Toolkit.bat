@echo off
title Bitaid Simulation Toolkit (Testnet / Regtest Only)
cd /d "%~dp0"
python "%~dp0sim_toolkit.py" %*
if errorlevel 1 (
  echo.
  echo Failed to start Bitaid Simulation Toolkit. Make sure Python 3 is installed on Windows.
  pause
)
