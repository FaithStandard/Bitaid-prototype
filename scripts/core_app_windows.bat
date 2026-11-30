@echo off
REM Windows / WSL launcher for Bitaid Core app (dashboard on http://127.0.0.1:7490)
REM Test chains only until key derivation and pool key pinning are reviewed.
setlocal
set REPO_DIR=%~dp0..
echo Starting Bitaid Core app dashboard on http://127.0.0.1:7490 ...
echo Press Ctrl+C to stop.
wsl.exe bash -lc "cd \"$(wslpath '%REPO_DIR%')\" && cargo run --release --bin bitaid-core-app -- --bind 127.0.0.1:7490 --tier2-bind 127.0.0.1:7482"
endlocal
