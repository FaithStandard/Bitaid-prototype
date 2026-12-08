#!/usr/bin/env python3
"""
Bitaid External Simulation Toolkit (127.0.0.1:8788).

Strictly separated from the real Home Node product app (`core-app/`).
Holds ONLY regtest/signet test conveniences:
- Start/stop simulated Oracle pool, Archivist, Arbitrators, and Caller (`net_pc.sh` / PC_20)
- Trigger simulated Caller alerts & chain audits
- Regtest faucet (send test BTC to an external Sparrow address) & manual block mining
"""

import argparse
import json
import re
import secrets
import shlex
import sys
import threading
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TOOLKIT_DIR = Path(__file__).resolve().parent
REPO_DIR = TOOLKIT_DIR.parent
sys.path.insert(0, str(REPO_DIR / "core-app"))

import bitaid_core_app as core_mod  # noqa: E402

SIM_PORT = 8788

SIM_HTML = """<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Bitaid Simulation Toolkit (Test Only)</title>
<style>
  :root { --bg:#16161a; --card:#212127; --border:#33333d; --text:#f3f2ee; --muted:#a4a199; --orange:#f7931a; --red:#d32f2f; --green:#18d65a; --mono:ui-monospace,Consolas,monospace; }
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); }
  main { max-width:960px; margin:0 auto; padding:20px; }
  .banner { background:rgba(247,147,26,0.14); border:1.5px solid var(--orange); border-radius:12px; padding:10px 14px; font-size:12px; margin-bottom:16px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:16px; margin-bottom:14px; }
  h1 { font-size:18px; margin:0 0 4px; } h2 { font-size:14px; margin:0 0 10px; color:var(--orange); }
  .row { display:flex; gap:8px; flex-wrap:wrap; align-items:center; }
  input, select { background:#18181d; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:7px 10px; font-size:12px; }
  .btn { border:0; border-radius:9px; padding:8px 13px; font-size:12px; font-weight:700; cursor:pointer; }
  .btn-p { background:var(--orange); color:#19191c; } .btn-d { background:var(--red); color:#fff; } .btn-o { background:transparent; color:var(--text); border:1px solid var(--border); }
  .term { background:#0e0e12; border:1px solid var(--border); border-radius:10px; padding:10px; font-family:var(--mono); font-size:11px; height:210px; overflow:auto; white-space:pre-wrap; }
  .toast { position:fixed; bottom:16px; right:16px; background:#2b2b33; border:1px solid var(--orange); padding:9px 14px; border-radius:10px; font-size:12px; display:none; }
</style>
</head>
<body>
<main>
  <div class="banner">
    <strong>SIMULATION TOOLKIT (TESTNET / REGTEST ONLY)</strong> — Strictly separated from the real Home Node app (<code>127.0.0.1:8787</code>). Never use real funds.
  </div>

  <div class="card">
    <h2>1. Regtest External Wallet Faucet &amp; Block Mining</h2>
    <div class="row" style="margin-bottom:10px;">
      <input id="faucetAddr" type="text" placeholder="External Sparrow address (bcrt1q... / bcrt1p...)" style="flex:1;min-width:280px;font-family:var(--mono);" />
      <input id="faucetBtc" type="number" value="10" min="0.01" max="50" step="0.5" style="width:90px;" />
      <button class="btn btn-p" onclick="sendFaucet()">Send Regtest BTC</button>
    </div>
    <div class="row">
      <button class="btn btn-o" onclick="mineBlocks(1)">Mine 1 Block (regtest)</button>
      <button class="btn btn-o" onclick="mineBlocks(6)">Mine 6 Blocks</button>
      <button class="btn btn-o" onclick="mineBlocks(101)">Mine 101 Blocks</button>
    </div>
  </div>

  <div class="card">
    <h2>2. Simulated Network Roles (Oracle Pool 1–4, Archivist, Arbitrators, Caller — PC_20)</h2>
    <div class="row" style="margin-bottom:10px;">
      <select id="chainSel"><option value="regtest" selected>regtest</option><option value="signet">signet</option><option value="public">public</option></select>
      <input id="blockInput" type="number" value="20" style="width:80px;" title="Block interval (s)" />
      <input id="poolInput" type="text" value="bitaid" style="width:110px;" />
      <button class="btn btn-p" onclick="simAction('start')">Start Simulated Pool (APP=1)</button>
      <button class="btn btn-d" onclick="simAction('stop')">Stop Pool</button>
      <button class="btn btn-o" onclick="simAction('alert')">Trigger Simulated Caller Alert</button>
      <button class="btn btn-o" onclick="simAction('audit')">Run Audit</button>
    </div>
    <div id="simLog" class="term">(ready)</div>
  </div>
</main>
<div id="toast" class="toast"></div>
<script>
const SIM_TOKEN = '__BITAID_SIM_TOKEN__';
function toast(m){ const t=document.getElementById('toast'); t.textContent=m; t.style.display='block'; setTimeout(()=>t.style.display='none', 3200); }
async function post(url, body){
  const r = await fetch(url, { method:'POST', headers:{'Content-Type':'application/json','X-Bitaid-Token':SIM_TOKEN}, body:JSON.stringify(body||{}) });
  const d = await r.json().catch(()=>({ok:false,message:'Bad response'}));
  toast(d.message || (r.ok ? 'OK' : 'Error'));
  if (d.message) { const el=document.getElementById('simLog'); el.textContent += '\\n' + d.message; el.scrollTop=el.scrollHeight; }
}
function sendFaucet(){ post('/api/sim/faucet', { address: document.getElementById('faucetAddr').value.trim(), btc: parseFloat(document.getElementById('faucetBtc').value)||10 }); }
function mineBlocks(n){ post('/api/sim/mine', { blocks: n }); }
function simAction(act){ post('/api/sim/' + act, { chain: document.getElementById('chainSel').value, block_secs: parseInt(document.getElementById('blockInput').value,10)||20, pool: document.getElementById('poolInput').value.trim()||'bitaid' }); }
</script>
</body>
</html>
"""


def make_sim_handler(ctrl: core_mod.CoreController, port: int):
    session_token = secrets.token_urlsafe(32)
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    allowed_origins = {f"http://{h}" for h in allowed_hosts}

    class SimHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _host_ok(self) -> bool:
            if (self.headers.get("Host") or "").strip().lower() not in allowed_hosts:
                self.send_error(HTTPStatus.FORBIDDEN, "Bad Host")
                return False
            return True

        def _post_ok(self) -> bool:
            origin = (self.headers.get("Origin") or "").strip().lower()
            if origin not in allowed_origins:
                self.send_error(HTTPStatus.FORBIDDEN, "Bad Origin")
                return False
            if not secrets.compare_digest((self.headers.get("X-Bitaid-Token") or "").strip(), session_token):
                self.send_error(HTTPStatus.FORBIDDEN, "Missing or invalid session token")
                return False
            return True

        def _send_json(self, obj, status=HTTPStatus.OK):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if not self._host_ok():
                return
            path = urllib.parse.urlparse(self.path).path
            if path in ("/", "/index.html"):
                body = SIM_HTML.replace("__BITAID_SIM_TOKEN__", session_token).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_error(HTTPStatus.NOT_FOUND)

        def do_POST(self):
            if not self._host_ok() or not self._post_ok():
                return
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw = self.rfile.read(min(length, 65536)) if length > 0 else b"{}"
            try:
                body = json.loads(raw.decode("utf-8"))
            except Exception:
                body = {}
            path = urllib.parse.urlparse(self.path).path
            try:
                self._route(path, body if isinstance(body, dict) else {})
            except (TypeError, ValueError):
                self._send_json({"ok": False, "message": "Bad request field"}, HTTPStatus.BAD_REQUEST)

        def _route(self, path, body):
            if path == "/api/sim/mine":
                n = max(1, min(int(body.get("blocks", 1)), 101))
                rc, out = ctrl._run_sh(ctrl._home_script_cmd(f"mine {n}"), timeout=20)
                ok = rc == 0 and "MINE_OK" in out
                self._send_json({"ok": ok, "message": out.strip().splitlines()[-1] if out.strip() else "Done"})
                return

            if path == "/api/sim/faucet":
                addr = str(body.get("address", "")).strip()
                btc = max(0.001, min(float(body.get("btc", 10.0)), 50.0))
                if not re.fullmatch(r"bcrt1[0-9a-zA-Z]{20,80}", addr):
                    self._send_json({"ok": False, "message": "Expected a regtest bcrt1... address"}, HTTPStatus.BAD_REQUEST)
                    return
                cmd = (
                    'CLI="$HOME/bitcoin-31.1/bin/bitcoin-cli -regtest -rpcport=18443 -rpcuser=bitaid -rpcpassword=regtest"; '
                    '$CLI loadwallet faucet >/dev/null 2>&1 || $CLI createwallet faucet >/dev/null 2>&1 || true; '
                    'BAL=$($CLI -rpcwallet=faucet getbalance 2>/dev/null || echo 0); '
                    'if [ "$BAL" = "0.00000000" ] || [ "$BAL" = "0" ]; then FA=$($CLI -rpcwallet=faucet getnewaddress); $CLI -rpcwallet=faucet generatetoaddress 101 "$FA" >/dev/null; fi; '
                    f'TX=$($CLI -rpcwallet=faucet sendtoaddress {shlex.quote(addr)} {btc:.4f}) && '
                    'FA=$($CLI -rpcwallet=faucet getnewaddress) && $CLI -rpcwallet=faucet generatetoaddress 1 "$FA" >/dev/null && '
                    '{ $CLI unloadwallet faucet >/dev/null 2>&1 || true; } && '
                    '[ -n "$TX" ] && echo "FAUCET_OK txid=$TX"'
                )
                rc, out = ctrl._run_sh(cmd, timeout=25)
                ok = rc == 0 and "FAUCET_OK" in out
                self._send_json({"ok": ok, "message": out.strip().splitlines()[-1] if out.strip() else "Faucet failed"})
                return

            chain = str(body.get("chain", "regtest")).strip().lower()
            if chain not in core_mod.ALLOWED_CHAINS:
                chain = "regtest"
            pool = re.sub(r"[^a-zA-Z0-9_-]", "", str(body.get("pool", "bitaid"))) or "bitaid"
            block_secs = max(2, min(int(body.get("block_secs", 20)), 300))

            if path == "/api/sim/start":
                ok, msg = ctrl.start_async_action("Start Simulated Pool", f"APP=1 CHAIN={chain} BLOCK={block_secs} POOL={pool} sh scripts/net_pc.sh start")
                self._send_json({"ok": ok, "message": msg})
                return
            if path == "/api/sim/stop":
                ok, msg = ctrl.start_async_action("Stop Simulated Pool", f"CHAIN={chain} sh scripts/net_pc.sh stop")
                self._send_json({"ok": ok, "message": msg})
                return
            if path == "/api/sim/alert":
                ok, msg = ctrl.start_async_action("Simulated Caller Alert", f"APP=1 CHAIN={chain} POOL={pool} sh scripts/net_pc.sh alert")
                self._send_json({"ok": ok, "message": msg})
                return
            if path == "/api/sim/audit":
                ok, msg = ctrl.start_async_action("Simulated Audit", f"APP=1 CHAIN={chain} sh scripts/net_pc.sh audit")
                self._send_json({"ok": ok, "message": msg})
                return

            self.send_error(HTTPStatus.NOT_FOUND)

    return SimHandler


def main() -> None:
    parser = argparse.ArgumentParser(description="Bitaid External Simulation Toolkit")
    parser.add_argument("--port", type=int, default=SIM_PORT)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    ctrl = core_mod.CoreController(REPO_DIR, core_mod.find_win_dir(None))
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_sim_handler(ctrl, args.port))
    url = f"http://127.0.0.1:{args.port}/"
    print(f"Bitaid Simulation Toolkit listening at {url}")
    if not args.no_browser:
        threading.Timer(0.4, lambda: core_mod.open_desktop_window(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()


if __name__ == "__main__":
    main()
