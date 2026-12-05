# Bitaid Core App (PC)

Local desktop control plane for running and inspecting the Bitaid Core node on PC (Windows via WSL, or directly on Linux/WSL). Zero external dependencies (Python 3 stdlib only, binds strictly to `127.0.0.1:8787`).

## Quick Start
- **Windows:** Double-click `START_Core_App.bat` (or run `python core-app/bitaid_core_app.py`). Opens in a standalone Edge/Chrome app window (falls back to default browser).
- **Linux / WSL:** `python3 core-app/bitaid_core_app.py`

## Compatibility with `PC_20.bat`
- You can either **start/stop the Core directly from the app** (`Overview → Start Core (APP=1)`), or **attach live to a running `PC_20.bat` session** — the app reads the same WSL processes, `own.keys`, `app_light.txt`, `app_light_qr.png`, and `pc_logs/*.log`.
- **Pair Phones tab:** Shows the live pairing QR (`app_light_qr.png`), lets you mint a fresh one-time QR for an additional phone without restarting Core (`scripts/net_pc.sh newpair`), and lists/pairs keys in `own.keys`.
- **Test Case tab:** Sends a PC caller alert (`scripts/net_pc.sh alert`) at custom coordinates and streams live case milestones from `caller.log`, plus one-click Audit and Wallet Balances.
- **Logs tab:** Live filtered log viewer across Core, Caller, Pool 1–4, Archivist, Arbitrators 1–3, Block Producer, and Action Console.
