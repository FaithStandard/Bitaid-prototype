#!/bin/sh
# Bitaid Home Node — standalone responder companion node (no test-harness simulation).
#
# Runs ONLY:
#   1. Connection to the owner's Bitcoin Core full node (existing RPC or local signet/regtest bitcoind)
#   2. Private Tor hidden service for this Core's gossip port (7700)
#   3. One `bitaid-node --role core` serving trustless chain proofs (LightAsk/LightAnswer) to paired phones
#
# Usage:
#   CHAIN=public|signet|regtest RPC_URL=http://user:pass@127.0.0.1:38332 WALLET=bitaid sh scripts/home_node.sh start
#   sh scripts/home_node.sh status | stop | newpair | pair <64-hex> | unpair <64-hex> | wallet | newaddress
set -u
[ -f "$0" ] && cd "$(dirname "$0")/.."
# (a missing file here ends sh at once, without a word, whatever follows it)
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"

HOME_DIR="${BITAID_HOME_DIR:-$HOME/.bitaid-home}"
mkdir -p "$HOME_DIR"
CONF_FILE="$HOME_DIR/config.env"
# Keep explicit caller env vars ahead of persisted config.env
REQ_CHAIN="${CHAIN:-}"
REQ_WALLET="${WALLET:-}"
REQ_TIP_SOURCES="${TIP_SOURCES:-}"
REQ_RPC_URL="${RPC_URL:-}"
[ -f "$CONF_FILE" ] && . "$CONF_FILE"

CHAIN="${REQ_CHAIN:-${CHAIN:-regtest}}"
WALLET="${REQ_WALLET:-${WALLET:-bitaid}}"
TIP_SOURCES="${REQ_TIP_SOURCES:-${TIP_SOURCES:-}}"
RPC_URL="${REQ_RPC_URL:-${RPC_URL:-}}"
V=31.1
B="${BITCOIN_BIN:-$HOME/bitcoin-$V/bin}"
NODE_BIN="${BITAID_NODE_BIN:-target/release/bitaid-node}"
[ -x "$NODE_BIN" ] || NODE_BIN="target/debug/bitaid-node"

# Resolve Bitcoin Core RPC credentials (prefer explicit RPC_URL, else auto-detect Windows/local signet)
resolve_rpc() {
  if [ -n "$RPC_URL" ]; then
    # Parse http://user:pass@host:port
    rest="${RPC_URL#http://}"
    rest="${rest#https://}"
    creds="${rest%%@*}"
    hostport="${rest#*@}"
    RPC_USER="${creds%%:*}"
    RPC_PASS="${creds#*:}"
    RPC_HOST="${hostport%%:*}"
    RPC_PORT="${hostport#*:}"
    RPC_PORT="${RPC_PORT%%/*}"
    return 0
  fi
  if [ "$CHAIN" = public ]; then
    WCONF="/mnt/c/Users/alber/bitaid-signet/bitcoin.conf"
    if [ -f "$WCONF" ]; then
      RPC_PASS=$(sed -n 's/^rpcpassword=//p' "$WCONF" 2>/dev/null | tr -d '\r' | head -1)
      RPC_USER=$(sed -n 's/^rpcuser=//p' "$WCONF" 2>/dev/null | tr -d '\r' | head -1)
      [ -z "$RPC_USER" ] && RPC_USER="bitaid"
      RPC_HOST="127.0.0.1"
      RPC_PORT="38332"
      RPC_URL="http://$RPC_USER:$RPC_PASS@$RPC_HOST:$RPC_PORT"
      return 0
    fi
    echo "NO_BITCOIN_RPC: provide RPC_URL or start your Bitcoin Core signet node first"
    return 1
  elif [ "$CHAIN" = signet ]; then
    RPC_USER="bitaid"; RPC_PASS="regtest"; RPC_HOST="127.0.0.1"; RPC_PORT="18443"
    RPC_URL="http://$RPC_USER:$RPC_PASS@$RPC_HOST:$RPC_PORT"
    return 0
  else
    RPC_USER="bitaid"; RPC_PASS="regtest"; RPC_HOST="127.0.0.1"; RPC_PORT="18443"
    RPC_URL="http://$RPC_USER:$RPC_PASS@$RPC_HOST:$RPC_PORT"
    return 0
  fi
}

cli_cmd() {
  if [ "$CHAIN" = public ]; then
    "$B/bitcoin-cli" -signet -rpcconnect="$RPC_HOST" -rpcport="$RPC_PORT" -rpcuser="$RPC_USER" -rpcpassword="$RPC_PASS" "$@"
  elif [ "$CHAIN" = signet ]; then
    "$B/bitcoin-cli" -signet -signetchallenge=51 -rpcconnect="$RPC_HOST" -rpcport="$RPC_PORT" -rpcuser="$RPC_USER" -rpcpassword="$RPC_PASS" "$@"
  else
    "$B/bitcoin-cli" -regtest -rpcconnect="$RPC_HOST" -rpcport="$RPC_PORT" -rpcuser="$RPC_USER" -rpcpassword="$RPC_PASS" "$@"
  fi
}

write_pair_qr() {
  TOK="$1"
  ONION=$(cat "$HOME_DIR/onion.txt" 2>/dev/null || true)
  PUB=$(cat "$HOME_DIR/core.pub" 2>/dev/null || true)
  ANCHOR=$(cat "$HOME_DIR/anchor.txt" 2>/dev/null || true)
  COLD_LINE=""
  COLD_ORIG_LINE=""
  if [ -s "$HOME_DIR/cold_key.json" ]; then
    COLD_META=$(python3 - "$HOME_DIR/cold_key.json" <<'PY'
import json, re, sys
try:
    d = json.load(open(sys.argv[1], encoding="utf-8"))
    pk = str(d.get("p_cold", "")).strip().lower()
    org = str(d.get("cold_origin", "")).strip()
    if re.fullmatch(r"[0-9a-f]{64}", pk):
        print("COLD:" + pk)
        if org and "\n" not in org and "\r" not in org:
            print("ORIG:" + org)
except Exception:
    pass
PY
)
    COLD_LINE=$(printf '%s\n' "$COLD_META" | sed -n 's/^COLD://p' | head -n 1)
    COLD_ORIG_LINE=$(printf '%s\n' "$COLD_META" | sed -n 's/^ORIG://p' | head -n 1)
  fi
  [ -n "$ONION" ] && [ -n "$PUB" ] || { echo "QR_FAILED: Home Core not initialized yet"; return 1; }
  {
    echo "Core peer: $ONION:7700"
    echo "Core pubkey: $PUB"
    [ -n "$TIP_SOURCES" ] && echo "Tip sources: $TIP_SOURCES"
    [ -n "$ANCHOR" ] && echo "Anchor: $ANCHOR"
    [ -n "$COLD_LINE" ] && echo "Bond cold key: $COLD_LINE"
    [ -n "$COLD_ORIG_LINE" ] && echo "Bond cold origin: $COLD_ORIG_LINE"
  } > "$HOME_DIR/home_light.txt"
  if command -v qrencode >/dev/null 2>&1; then
    {
      cat "$HOME_DIR/home_light.txt"
      if [ "$CHAIN" != public ] && [ "$CHAIN" != mainnet ] && [ -n "${RPC_PASS:-}" ]; then
        echo "Wallet: http://$RPC_USER:$RPC_PASS@$ONION:18443"
      fi
      [ -n "$TOK" ] && echo "Pair: $TOK"
    } | qrencode -s 6 -o "$HOME_DIR/home_pair_qr.png"
    echo "HOME_PAIR_QR updated ($HOME_DIR/home_pair_qr.png)"
  else
    echo "QR_SKIPPED: qrencode not installed (pairing details written to $HOME_DIR/home_light.txt)"
  fi
}

case "${1:-status}" in
start)
  [ -x "$NODE_BIN" ] || { echo "NODE_BINARY_MISSING: build bitaid-node first (cargo build --release -p bitaid-node)"; exit 1; }
  resolve_rpc || exit 1

  # Auto-start local bitcoind for regtest / local signet when no external RPC_URL was provided
  if [ -z "$REQ_RPC_URL" ] && { [ "$CHAIN" = regtest ] || [ "$CHAIN" = signet ]; }; then
    [ -x "$B/bitcoind" ] || { echo "BITCOIND_MISSING: expected $B/bitcoind (run PC_20 once or install Bitcoin Core $V)"; exit 1; }
    if [ "$CHAIN" = signet ]; then
      NET="-signet -signetchallenge=51"; D="${SIGNET_DIR:-$HOME/bitaid-signet}"; P2P=38333; WANT="signet"
    else
      NET="-regtest"; D="${REGTEST_DIR:-$HOME/bitaid-regtest}"; P2P=18444; WANT="regtest"
    fi
    mkdir -p "$D"
    GOT=$(cli_cmd getblockchaininfo 2>/dev/null | sed -n 's/.*"chain": "\([a-z]*\)".*/\1/p')
    if [ -n "$GOT" ] && [ "$GOT" != "$WANT" ]; then
      echo "Stopping existing $GOT bitcoind to switch to $WANT..."
      cli_cmd stop >/dev/null 2>&1 || true
      sleep 5
    fi
    if ! cli_cmd getblockcount >/dev/null 2>&1; then
      echo "Starting local Bitcoin Core ($CHAIN)..."
      "$B/bitcoind" $NET -datadir="$D" -rpcuser="$RPC_USER" -rpcpassword="$RPC_PASS" -rpcport="$RPC_PORT" \
        -rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -port="$P2P" -listen=0 -fallbackfee=0.0001 -txindex=1 -daemon
      for _ in $(seq 1 40); do
        cli_cmd getblockcount >/dev/null 2>&1 && break
        sleep 1
      done
    fi
  fi

  if ! cli_cmd getblockchaininfo >/dev/null 2>&1; then
    echo "BITCOIN_RPC_UNREACHABLE: cannot reach bitcoind at $RPC_HOST:$RPC_PORT ($CHAIN)."
    [ "$CHAIN" = public ] && echo "Start your Windows Bitcoin Core signet node first, or switch Network to Regtest to auto-start locally."
    exit 1
  fi
  echo "Bitcoin Core connected ($CHAIN, height $(cli_cmd getblockcount))"

  # Persist non-secret config for subsequent commands (wallet/newpair/status)
  {
    printf 'CHAIN=%s\n' "$CHAIN"
    printf 'WALLET=%s\n' "$WALLET"
    printf 'TIP_SOURCES=%s\n' "$TIP_SOURCES"
  } > "$CONF_FILE"

  # Ensure wallet is loaded (create if missing on test chains)
  cli_cmd loadwallet "$WALLET" >/dev/null 2>&1 || cli_cmd createwallet "$WALLET" >/dev/null 2>&1 || true
  # On regtest, ensure phone test wallets (r1, caller) exist; auto-fund unless AUTO_FUND=0 (Sparrow manual mode)
  if [ "$CHAIN" = regtest ]; then
    for pw in r1 caller; do
      cli_cmd loadwallet "$pw" >/dev/null 2>&1 || cli_cmd createwallet "$pw" >/dev/null 2>&1 || true
    done
    if [ "${AUTO_FUND:-1}" = "1" ]; then
      H_NOW=$(cli_cmd getblockcount)
      BAL_W=$(cli_cmd -rpcwallet="$WALLET" getbalance 2>/dev/null || echo 0)
      if [ "$H_NOW" -lt 101 ] || [ "$BAL_W" = "0.00000000" ] || [ "$BAL_W" = "0" ]; then
        echo "Mining regtest blocks so test wallet '$WALLET' has spendable coins..."
        ADDR=$(cli_cmd -rpcwallet="$WALLET" getnewaddress)
        cli_cmd -rpcwallet="$WALLET" generatetoaddress 101 "$ADDR" >/dev/null
      fi
      NEED_MINE=0
      for pw in r1 caller; do
        PBAL=$(cli_cmd -rpcwallet="$pw" getbalance 2>/dev/null || echo 0)
        if [ "$PBAL" = "0.00000000" ] || [ "$PBAL" = "0" ]; then
          echo "Funding regtest phone test wallet '$pw' (3 BTC)..."
          PADDR=$(cli_cmd -rpcwallet="$pw" getnewaddress)
          cli_cmd -rpcwallet="$WALLET" sendtoaddress "$PADDR" 3 >/dev/null 2>&1 && NEED_MINE=1
        fi
      done
      if [ "$NEED_MINE" = 1 ]; then
        ADDR=$(cli_cmd -rpcwallet="$WALLET" getnewaddress)
        cli_cmd -rpcwallet="$WALLET" generatetoaddress 1 "$ADDR" >/dev/null
      fi
    fi
  elif [ "$CHAIN" = signet ]; then
    # Load existing phone test wallets on local signet if present
    for pw in r1 caller; do
      cli_cmd loadwallet "$pw" >/dev/null 2>&1 || true
    done
  fi

  # Stop ALL prior Core processes holding port 7700 (SIGKILL if still alive after 2s so no zombie stays bound!)
  if [ -f "$HOME_DIR/core.pid" ]; then
    OLD_PID=$(cat "$HOME_DIR/core.pid" 2>/dev/null || true)
    [ -n "$OLD_PID" ] && kill "$OLD_PID" 2>/dev/null || true
    rm -f "$HOME_DIR/core.pid"
  fi
  pkill -f "bitaid-node --role core" 2>/dev/null || true
  sleep 1
  if pgrep -f "bitaid-node --role core" >/dev/null 2>&1; then
    pkill -9 -f "bitaid-node --role core" 2>/dev/null || true
    sleep 1
  fi

  # Bring up Tor hidden service ONLY for this Home Core (7700) and optional test-chain wallet RPC
  TOR_PORTS="7700"
  if [ "$CHAIN" != public ] && [ "$CHAIN" != mainnet ]; then
    TOR_PORTS="7700 18443:$RPC_PORT"
  fi
  echo "Connecting to Tor (usually under a minute; up to 8 if the first tries fail)..."
  OUT=$(tr -d '\r' < scripts/tor_up.sh | sh -s -- $TOR_PORTS) || { echo "$OUT"; exit 1; }
  ONION=$(echo "$OUT" | sed -n 's/^ONION=//p')
  [ -n "$ONION" ] || { echo "TOR_FAILED: no onion address returned"; exit 1; }
  echo "$ONION" > "$HOME_DIR/onion.txt"

  # Compute chain anchor (retarget boundary on signet/public, recent block on regtest)
  H=$(cli_cmd getblockcount)
  AH=$(( H - 12 )); [ "$AH" -lt 0 ] && AH=0
  if [ "$CHAIN" = signet ] || [ "$CHAIN" = public ]; then
    AH=$(( AH / 2016 * 2016 ))
  fi
  AHASH=$(cli_cmd getblockhash "$AH")
  echo "$AH:$AHASH" > "$HOME_DIR/anchor.txt"

  # Persist stable Core identity secret (umask 077) so Home Node restarts never change Core pubkey or break paired phones
  if [ ! -s "$HOME_DIR/core.sec" ]; then
    CORE_SEC=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
    (umask 077; printf '%s\n' "$CORE_SEC" > "$HOME_DIR/core.sec")
  fi

  # Mint initial one-time pairing token
  PAIR_TOK=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
  (umask 077; printf '%s %s\n' "$PAIR_TOK" "$(date +%s)" > "$HOME_DIR/pending_pair.tok")
  touch "$HOME_DIR/own.keys"

  export BITAID_RPC="$RPC_URL"
  export BITAID_WALLET="$WALLET"
  export BITAID_SELF_ONION="$ONION"
  export BITAID_SOCKS="127.0.0.1:${TOR_SOCKS:-9160}"
  export BITAID_SECRET_FILE="$HOME_DIR/core.sec"
  export BITAID_PAIR_TOKEN_FILE="$HOME_DIR/pending_pair.tok"
  export BITAID_OWN_KEYS_FILE="$HOME_DIR/own.keys"
  export BITAID_POLICY_FILE="$HOME_DIR/policy.json"
  export BITAID_PUBKEY_FILE="$HOME_DIR/core.pub"
  export BITAID_LINK_NAMES="${ONION%.onion}.onion:7700"
  export BITAID_INDEX_FROM="$(( H > 1 ? H - 1 : 0 ))"
  export BITAID_CHECKPOINT_BLOCKS="${CHECKPOINT_BLOCKS:-1}"

  rm -f "$HOME_DIR/core.pub"
  nohup "$NODE_BIN" --role core --name home-core --listen-gossip 127.0.0.1:7700 \
    >/dev/null 2>"$HOME_DIR/home_core.log" </dev/null &
  CORE_PID=$!
  echo "$CORE_PID" > "$HOME_DIR/core.pid"

  for _ in $(seq 1 20); do
    kill -0 "$CORE_PID" 2>/dev/null || { echo "HOME_CORE_EXITED:"; tail -10 "$HOME_DIR/home_core.log"; exit 1; }
    [ -s "$HOME_DIR/core.pub" ] && break
    sleep 1
  done
  kill -0 "$CORE_PID" 2>/dev/null || { echo "HOME_CORE_EXITED:"; tail -10 "$HOME_DIR/home_core.log"; exit 1; }
  write_pair_qr "$PAIR_TOK"
  echo "HOME_NODE_READY chain=$CHAIN height=$H onion=$ONION wallet=$WALLET"
  ;;

stop)
  if [ -f "$HOME_DIR/core.pid" ]; then
    PID=$(cat "$HOME_DIR/core.pid" 2>/dev/null || true)
    [ -n "$PID" ] && kill "$PID" 2>/dev/null || true
    rm -f "$HOME_DIR/core.pid"
  fi
  pkill -f "bitaid-node --role core --name home-core" 2>/dev/null || true
  echo "HOME_NODE_STOPPED"
  ;;

newpair)
  resolve_rpc >/dev/null 2>&1 || true
  PAIR_TOK=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
  (umask 077; printf '%s %s\n' "$PAIR_TOK" "$(date +%s)" >> "$HOME_DIR/pending_pair.tok")
  write_pair_qr "$PAIR_TOK"
  ;;

pair)
  KEY=$(printf %s "${2:-}" | tr -d ' \r\n' | tr 'A-F' 'a-f')
  if ! printf %s "$KEY" | grep -Eq '^[0-9a-f]{64}$'; then
    echo "PAIR_FAILED: expected a 64-character hex phone identity key"
    exit 1
  fi
  touch "$HOME_DIR/own.keys"
  if ! grep -qx "$KEY" "$HOME_DIR/own.keys"; then
    echo "$KEY" >> "$HOME_DIR/own.keys"
  fi
  echo "PAIRED $KEY"
  ;;

unpair)
  KEY=$(printf %s "${2:-}" | tr -d ' \r\n' | tr 'A-F' 'a-f')
  if ! printf %s "$KEY" | grep -Eq '^[0-9a-f]{64}$'; then
    echo "UNPAIR_FAILED: expected a 64-character hex key"
    exit 1
  fi
  if [ -f "$HOME_DIR/own.keys" ]; then
    TMP="$HOME_DIR/own.keys.tmp"
    grep -vx "$KEY" "$HOME_DIR/own.keys" > "$TMP" || true
    mv "$TMP" "$HOME_DIR/own.keys"
  fi
  echo "UNPAIRED $KEY"
  ;;

wallet)
  resolve_rpc || exit 1
  cli_cmd loadwallet "$WALLET" >/dev/null 2>&1 || true
  BAL=$(cli_cmd -rpcwallet="$WALLET" getbalances 2>/dev/null || echo '{}')
  UTXOS=$(cli_cmd -rpcwallet="$WALLET" listunspent 0 2>/dev/null || echo '[]')
  R1_BAL=$(cli_cmd -rpcwallet=r1 getbalances 2>/dev/null || echo '{}')
  CALL_BAL=$(cli_cmd -rpcwallet=caller getbalances 2>/dev/null || echo '{}')
  python3 - "$BAL" "$UTXOS" "$WALLET" "$R1_BAL" "$CALL_BAL" <<'PY'
import json, sys
bal = json.loads(sys.argv[1] or '{}')
utxos = json.loads(sys.argv[2] or '[]')
r1 = json.loads(sys.argv[4] or '{}').get('mine', {})
ca = json.loads(sys.argv[5] or '{}').get('mine', {})
mine = bal.get('mine', {})
out = {
    "wallet": sys.argv[3],
    "confirmed": mine.get("trusted", 0.0),
    "unconfirmed": mine.get("untrusted_pending", 0.0),
    "immature": mine.get("immature", 0.0),
    "r1_confirmed": r1.get("trusted", 0.0),
    "r1_unconfirmed": r1.get("untrusted_pending", 0.0),
    "caller_confirmed": ca.get("trusted", 0.0),
    "caller_unconfirmed": ca.get("untrusted_pending", 0.0),
    "utxo_count": len(utxos),
    "bond_ready_utxos": sum(1 for u in utxos if u.get("amount", 0) >= 0.0005),
    "fee_utxos": sum(1 for u in utxos if 0.0001 <= u.get("amount", 0) < 0.0005),
    "utxos": [
        {
            "txid": u.get("txid", ""),
            "vout": u.get("vout", 0),
            "amount": u.get("amount", 0.0),
            "confirmations": u.get("confirmations", 0),
        }
        for u in sorted(utxos, key=lambda x: -x.get("amount", 0))[:25]
    ],
}
print(json.dumps(out))
PY
  ;;

autofund)
  resolve_rpc || exit 1
  if [ "$CHAIN" != regtest ]; then
    echo "AUTOFUND_REGTEST_ONLY: auto-fund is only available on regtest (current: $CHAIN)"
    exit 1
  fi
  cli_cmd loadwallet "$WALLET" >/dev/null 2>&1 || cli_cmd createwallet "$WALLET" >/dev/null 2>&1 || true
  H_NOW=$(cli_cmd getblockcount 2>/dev/null || echo 0)
  BAL_W=$(cli_cmd -rpcwallet="$WALLET" getbalance 2>/dev/null || echo 0)
  if [ "$H_NOW" -lt 101 ] || [ "$BAL_W" = "0.00000000" ] || [ "$BAL_W" = "0" ]; then
    ADDR=$(cli_cmd -rpcwallet="$WALLET" getnewaddress)
    cli_cmd -rpcwallet="$WALLET" generatetoaddress 101 "$ADDR" >/dev/null
  fi
  for pw in r1 caller; do
    cli_cmd loadwallet "$pw" >/dev/null 2>&1 || cli_cmd createwallet "$pw" >/dev/null 2>&1 || true
    PADDR=$(cli_cmd -rpcwallet="$pw" getnewaddress)
    cli_cmd -rpcwallet="$WALLET" sendtoaddress "$PADDR" 3 >/dev/null 2>&1 || true
  done
  ADDR=$(cli_cmd -rpcwallet="$WALLET" getnewaddress)
  cli_cmd -rpcwallet="$WALLET" generatetoaddress 1 "$ADDR" >/dev/null
  echo "AUTOFUND_OK: funded $WALLET, r1, and caller on regtest (height $(cli_cmd getblockcount))"
  ;;

mine)
  resolve_rpc || exit 1
  if [ "$CHAIN" != regtest ]; then
    echo "MINE_REGTEST_ONLY: mining is only available on regtest (current: $CHAIN)"
    exit 1
  fi
  N="${2:-1}"
  case "$N" in
    *[!0-9]*|"") N=1 ;;
  esac
  [ "$N" -lt 1 ] && N=1
  [ "$N" -gt 101 ] && N=101
  cli_cmd loadwallet "$WALLET" >/dev/null 2>&1 || cli_cmd createwallet "$WALLET" >/dev/null 2>&1 || true
  ADDR=$(cli_cmd -rpcwallet="$WALLET" getnewaddress)
  cli_cmd -rpcwallet="$WALLET" generatetoaddress "$N" "$ADDR" >/dev/null
  echo "MINE_OK: mined $N block(s) (height $(cli_cmd getblockcount))"
  ;;

newaddress)
  resolve_rpc || exit 1
  cli_cmd loadwallet "$WALLET" >/dev/null 2>&1 || true
  ADDR=$(cli_cmd -rpcwallet="$WALLET" getnewaddress "bitaid-home" bech32 2>/dev/null || cli_cmd -rpcwallet="$WALLET" getnewaddress)
  echo "$ADDR"
  if command -v qrencode >/dev/null 2>&1 && [ -n "$ADDR" ]; then
    printf 'bitcoin:%s' "$ADDR" | qrencode -s 5 -o "$HOME_DIR/receive_qr.png"
  fi
  ;;

status)
  resolve_rpc >/dev/null 2>&1 || true
  CHAIN_JSON=$(cli_cmd getblockchaininfo 2>/dev/null || echo '{}')
  CORE_UP=0
  pgrep -f "bitaid-node --role core --name home-core" >/dev/null 2>&1 && CORE_UP=1
  TOR_UP=0
  pgrep -f "tor -f" >/dev/null 2>&1 && TOR_UP=1
  ONION=$(cat "$HOME_DIR/onion.txt" 2>/dev/null || true)
  PUB=$(cat "$HOME_DIR/core.pub" 2>/dev/null || true)
  ANCHOR=$(cat "$HOME_DIR/anchor.txt" 2>/dev/null || true)
  KEYS=$(cat "$HOME_DIR/own.keys" 2>/dev/null || true)
  PENDING=$(wc -l < "$HOME_DIR/pending_pair.tok" 2>/dev/null || echo 0)
  QR_MTIME=0
  [ -f "$HOME_DIR/home_pair_qr.png" ] && QR_MTIME=$(stat -c %Y "$HOME_DIR/home_pair_qr.png" 2>/dev/null || echo 0)
  python3 - "$CHAIN_JSON" "$CORE_UP" "$TOR_UP" "$ONION" "$PUB" "$ANCHOR" "$KEYS" "$PENDING" "$QR_MTIME" "$CHAIN" "$WALLET" "$TIP_SOURCES" <<'PY'
import json, re, sys
info = json.loads(sys.argv[1] or '{}')
keys = [k.strip().lower() for k in sys.argv[7].splitlines() if re.fullmatch(r"[0-9a-fA-F]{64}", k.strip())]
out = {
    "bitcoind_ok": bool(info.get("chain")),
    "chain": info.get("chain", sys.argv[10]),
    "blocks": info.get("blocks", 0),
    "headers": info.get("headers", 0),
    "bestblockhash": info.get("bestblockhash", ""),
    "ibd": bool(info.get("initialblockdownload", False)),
    "verificationprogress": info.get("verificationprogress", 0.0),
    "pruned": bool(info.get("pruned", False)),
    "core_running": sys.argv[2] == "1",
    "tor_running": sys.argv[3] == "1",
    "onion": sys.argv[4],
    "core_pubkey": sys.argv[5],
    "anchor": sys.argv[6],
    "paired_keys": keys,
    "pending_tokens": int((sys.argv[8] or "0").strip() or 0),
    "qr_mtime": int((sys.argv[9] or "0").strip() or 0),
    "configured_chain": sys.argv[10],
    "wallet": sys.argv[11],
    "tip_sources": sys.argv[12],
}
print(json.dumps(out))
PY
  ;;

*)
  echo "Usage: $0 {start|stop|status|newpair|pair <key>|unpair <key>|wallet|newaddress}"
  exit 1
  ;;
esac
