# Bitaid Home Node & Core App (PC)

Local PC desktop app for Bitaid (Windows via WSL, or directly on Linux/WSL). Zero external dependencies (Python 3 stdlib only, binds strictly to `127.0.0.1:8787`).

## Quick Start
- **Windows:** Double-click `START_Core_App.bat` (or run `python core-app/bitaid_core_app.py`).
- **Linux / WSL:** `python3 core-app/bitaid_core_app.py`

## Two Modes (top-right switch)

### 1. Home Node (default — standalone responder companion, zero simulation)
Backed by `scripts/home_node.sh` (`~/.bitaid-home/`), aligned with Spec §7.1, §7.2, and Appendix B.4:
- **Node & Chain Audit:** Connects to your real/test Bitcoin Core full node (`bitcoind` RPC: Public Signet, Local Signet, or Regtest), runs **only** your own `bitaid-node --role core` + Tor hidden service (`7700`), verifies chain sync/IBD/bestblockhash/anchor trustlessly, and streams `LightAsk` / `LightAnswer` proofs served to your paired phone.
- **Paired Device (Key-Pair):** Scannable one-time Pairing QR (`home_pair_qr.png`), 1-click mint new QR without restart, authorised devices list (`own.keys`) with **Unpair**, and **2-of-2 Co-Sign Guardrails** (`~/.bitaid-home/policy.json`: max exposure sats, operating area lat/lon/radius, active hours).
- **Wallet & Funding:** Real Bitcoin Core wallet balance (confirmed/unconfirmed), Bond-ready vs Fee UTXO counts, **Generate Receive Address** + BIP-21 QR for realistic funding, and UTXO table. Cold wallet keys never leave your Bitcoin wallet (§7.1).
- **Home Core Log:** Live filtered view of `~/.bitaid-home/home_core.log` and Action Console.

### 2. Test Lab (`PC_20.bat` compatibility)
Wraps `scripts/net_pc.sh` for full simulated APK testing (pool 1–4, archivist, 3 arbitrators, block producer, PC caller alert + milestone timeline, audit, test balances). Can start/stop or attach live to a running `PC_20.bat` session.
