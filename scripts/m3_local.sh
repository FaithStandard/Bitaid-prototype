#!/bin/sh
# M3 end to end on one machine: a gossip Core, a 4-member oracle pool, two archivists, caller, three responders (one sends a
# bad partial signature and is dropped), all separate processes, over Nostr, on Bitcoin Core regtest.
#   BITAID_CLI="bitcoin-cli -regtest -rpcuser=u -rpcpassword=p -rpcport=18543" \
#   BITAID_RPC=http://u:p@127.0.0.1:18543 sh scripts/m3_local.sh
cd "$(dirname "$0")/.."
BIN=target/release; CLI=${BITAID_CLI:?set BITAID_CLI}; mkdir -p m3logs; rm -f m3logs/*
H=$($CLI getblockcount)
# every node reads the chain's records (postings, registrations) from the same height
export BITAID_INDEX_FROM=$($CLI getblockcount)
# timed messages are anchored by a checkpoint every block here (blocks come every 2 s)
export BITAID_CHECKPOINT_BLOCKS=${BITAID_CHECKPOINT_BLOCKS:-1}
[ "$H" -lt 110 ] && $CLI -rpcwallet=w generatetoaddress 110 $($CLI -rpcwallet=w getnewaddress) >/dev/null
for w in caller r1 r2 r3; do
  $CLI createwallet $w >/dev/null 2>&1 || $CLI loadwallet $w >/dev/null 2>&1
  for i in 1 2 3; do $CLI -rpcwallet=w sendtoaddress $($CLI -rpcwallet=$w getnewaddress) 3 >/dev/null; done
done
$CLI -rpcwallet=w generatetoaddress 1 $($CLI -rpcwallet=w getnewaddress) >/dev/null
# transport: gossip through a Core (Specification §7); RELAY_STANDIN=1 uses the earlier Nostr-relay stand-in
if [ -n "$RELAY_STANDIN" ]; then
  R=--relay; RELAY=ws://127.0.0.1:7447
  $BIN/bitaid-relay 127.0.0.1:7447 2>m3logs/relay.log & PIDS="$!"
else
  R=--peer; RELAY=127.0.0.1:7700
  OWNK=m3logs/r1.pub,m3logs/caller.pub
  # PAIR_PROBE=1: the Core gets a one-time pairing token and a fresh own-keys file first in its list
  if [ -n "${PAIR_PROBE:-}" ]; then
    PTOK=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n'); printf '%s %s\n' "$PTOK" "$(date +%s)" > m3logs/pair.tok
    : > m3logs/own_pair.keys; OWNK=m3logs/own_pair.keys,$OWNK
  fi
  BITAID_PAIR_TOKEN_FILE=m3logs/pair.tok BITAID_OWN_KEYS_FILE=$OWNK BITAID_PUBKEY_FILE=m3logs/core.pub BITAID_WALLET=w $BIN/bitaid-node --role core --name core --listen-gossip 127.0.0.1:7700 2>m3logs/core.log & PIDS="$!"
fi
sleep 0.5
# PAIR_PROBE=1: the phone side of automatic pairing end to end through the Core's gossip port, then exit
if [ -n "${PAIR_PROBE:-}" ]; then
  for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s m3logs/core.pub ] && break; sleep 0.5; done
  CPK=$(tr -d ' \r\n' < m3logs/core.pub); P=$BIN/examples/pair_probe; F=0
  S1=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n'); S2=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
  WRONG=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
  chk() { if [ "$2" = "$3" ]; then echo "PASS $1"; else echo "FAIL $1 (got: $2)"; F=$((F+1)); fi; }
  R=$($P 127.0.0.1:7700 "$CPK" "$S1" "$WRONG"); chk "wrong token refused" "${R%% *}" ERR
  R=$($P 127.0.0.1:7700 "$CPK" "$S1" "$PTOK"); chk "valid token pairs the phone" "${R%% *}" OK
  chk "phone key written once" "$(grep -c . m3logs/own_pair.keys)" 1
  R=$($P 127.0.0.1:7700 "$CPK" "$S1" "$PTOK"); chk "retry from the same phone is paired" "${R%% *}" OK
  R=$($P 127.0.0.1:7700 "$CPK" "$S2" "$PTOK"); chk "burnt token refused for another phone" "${R%% *}" ERR
  chk "other phone not added" "$(grep -c . m3logs/own_pair.keys)" 1
  if grep -q "$PTOK" m3logs/core.log; then echo "FAIL token appears in core log"; F=$((F+1)); else echo "PASS token never logged"; fi
  echo "[pair] $((7-F)) passed, $F failed"
  kill $PIDS 2>/dev/null; exit $F
fi
# protocol deadlines are block heights: on regtest a block clock makes a block every BLOCK seconds
# (default 2, or 10 in RELEASE_PROMOTE=1 so v0 stays unconfirmed during pre-conf replacement)
[ -n "${RELEASE_PROMOTE:-}" ] && BLOCK=${BLOCK:-10}
# RELEASE_PROMOTE=1: regtest mines on demand (each responder confirms its bond with its own block),
# so r1's release lands ~4 blocks after its accept and the 2-block deadline sized for 10-minute blocks
# would call it late; every node gets the same grace (set before any node starts)
[ -n "${RELEASE_PROMOTE:-}" ] && export BITAID_SEAT_GRACE_BLOCKS=${BITAID_SEAT_GRACE_BLOCKS:-20}
[ "$CHAIN" = signet ] || { CLI="$CLI" BLOCK=${BLOCK:-2} HOLD=m3logs/hold_blocks sh scripts/block_producer.sh & PIDS="$PIDS $!"; }
# RELEASE_PROMOTE=1: the block clock must not confirm v0 while the pre-confirmation replacement is
# under way (a 10 s clock can land a block in that ~8 s window, and the pool then rightly refuses v1). Hold blocks from roster v0 until the replacement incident is accepted (the
# caller mines it itself), a check fails, or 120 s pass.
if [ -n "${RELEASE_PROMOTE:-}" ]; then
  ( t=0; until grep -q "ROSTER v0" m3logs/caller.log 2>/dev/null; do sleep 0.2; t=$((t+1)); [ $t -ge 3000 ] && exit 0; done
    touch m3logs/hold_blocks; t=0
    while [ $t -lt 240 ]; do
      [ "$(grep -c "PASS incident transaction" m3logs/caller.log)" -ge 2 ] && break
      grep -q "FAIL" m3logs/caller.log && break
      sleep 0.5; t=$((t+1))
    done
    rm -f m3logs/hold_blocks ) & PIDS="$PIDS $!"
fi
# oracle pool: 4 members, threshold 3; member 3 stalls on co-signing, member 4 attests a different outcome
# POOL_N / POOL_T: pool size and threshold (default 4 and 3)
for i in $(seq 1 ${POOL_N:-4}); do
  extra=""; [ $i = 3 ] && extra="--stall"; [ $i = 4 ] && extra="--liar"
  # a pool member stops after this long with no message; it must outlast the quiet stretch of the joining
# window (WINDOW) plus the alert delay, or a slow run's members are gone when the nonce request comes
POOL_IDLE=${POOL_IDLE:-$(( 120 + ${WINDOW:-6} + ${ALERT_DELAY:-3} ))}
# LIGHT_R1=1 or LIGHT_CALLER=1: pool1 and pool2 also listen on gossip as 2 independent TipSources (§7.2)
  lg=""; pkf=""
  if { [ -n "${LIGHT_R1:-}" ] || [ -n "${LIGHT_CALLER:-}" ]; } && [ -z "$RELAY_STANDIN" ] && { [ $i = 1 ] || [ $i = 2 ]; }; then
    lg="--listen-gossip 127.0.0.1:770$i"; pkf="BITAID_PUBKEY_FILE=m3logs/pool$i.pub"
  fi
  # LAG4: pool member 4 on a far slower link than the rest (a phone over Tor running behind)
  [ $i = 4 ] && [ -n "${LAG4:-}" ] && L4="BITAID_LAG=$LAG4" || L4=
  PX=""; [ -n "${RANKED_SEAT:-}" ] && PX="--test-labor-pubkey-file m3logs/r3.pub"
  env $L4 $pkf BITAID_WALLET=w $BIN/bitaid-node --role pool-member --name pool$i --id $i --n ${POOL_N:-4} --t ${POOL_T:-3} $extra $lg $PX --window ${WINDOW:-6} $R $RELAY --exit-after $POOL_IDLE 2>m3logs/pool$i.log & PIDS="$PIDS $!"
done
for a in 1 2; do
  BITAID_WALLET=w $BIN/bitaid-node --role archivist --name archivist$a $R $RELAY --listen 127.0.0.1:748$a --exit-after 120 2>m3logs/archivist$a.log & PIDS="$PIDS $!"
done
sleep 1
COMMON="$R $RELAY --archivists 2 --mine"
# APP=1: r1 and the caller run as the Android app will (M4): the library driven through its events
# and commands by examples/app_drive (accept on the alert event, ballot I,D on the ballot event, the
# alert raised on the ready event), with its settings passed in rather than read from the environment
R1=$BIN/bitaid-node; CALLER=$BIN/bitaid-node; R1X=""; CX=""
# the harness is the simulation toolkit: it funds the app's bond from the test wallet
[ -n "$APP" ] && export BITAID_FUND_BOND_FROM_RPC=1
[ -n "$APP" ] && { R1=$BIN/examples/app_drive; CALLER=$BIN/examples/app_drive; R1X="--ask-accept --ask-vote"; CX="--ask-alert"; export BITAID_APP_BALLOT=I,D; }
[ -n "$R1_EXTRA" ] && R1X="$R1X $R1_EXTRA"   # e.g. R1_EXTRA="--auto-accept --max-distance-m 2000" (tests)
# LIGHT_R1=1 / LIGHT_CALLER=1: run r1 and/or caller with BITAID_CHAIN=core, pinned Core key,
# BITAID_ANCHOR, and 2 independent worker TipSources (pool1 + pool2).
R1_ENV="BITAID_RPC_COUNT=1"; R1_PEERS=""
CALLER_ENV="BITAID_RPC_COUNT=1"; CALLER_PEERS=""
if { [ -n "${LIGHT_R1:-}" ] || [ -n "${LIGHT_CALLER:-}" ]; } && [ -z "$RELAY_STANDIN" ]; then
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    [ -s m3logs/core.pub ] && [ -s m3logs/pool1.pub ] && [ -s m3logs/pool2.pub ] && break
    sleep 0.5
  done
  CORE_PK=$(cat m3logs/core.pub)
  P1_PK=$(cat m3logs/pool1.pub)
  P2_PK=$(cat m3logs/pool2.pub)
  ANCHOR_H=$($CLI getblockcount)
  ANCHOR_H=$((ANCHOR_H > 12 ? ANCHOR_H - 12 : 0))
  ANCHOR_HASH=$($CLI getblockhash $ANCHOR_H)
  if [ -n "${LIGHT_R1_NEG:-}" ]; then
    TIP_SRCS="$P1_PK@127.0.0.1:7701"
    LIGHT_PEERS="--peer 127.0.0.1:7701"
  else
    TIP_SRCS="$P1_PK@127.0.0.1:7701,$P2_PK@127.0.0.1:7702"
    LIGHT_PEERS="--peer 127.0.0.1:7701 --peer 127.0.0.1:7702"
  fi
  LIGHT_ENV="BITAID_CHAIN=core BITAID_CORE_KEY=$CORE_PK BITAID_CORE_PEER=127.0.0.1:7700 BITAID_ANCHOR=$ANCHOR_H:$ANCHOR_HASH BITAID_TIP_SOURCES=$TIP_SRCS"
  # r1 and the caller stand for the Core owner's own phone: each writes its key where the Core reads
  # its own devices' keys (BITAID_OWN_KEYS_FILE), so its asks get the owner's budget, not a stranger's
  rm -f m3logs/r1.pub m3logs/caller.pub
  # like the APK: a fixed identity key (--secret) that the Core lists in own.keys, and the own-Core
  # link proves with it and no stake; the foreign tip sources still get a staked link key
  od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > m3logs/r1.sec
  od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > m3logs/caller.sec
  LIGHT_ENV="$LIGHT_ENV BITAID_OWN_CORE=${OWN_CORE:-1}"
  if [ -n "${LIGHT_R1:-}" ]; then
    R1_ENV="$R1_ENV $LIGHT_ENV BITAID_PUBKEY_FILE=m3logs/r1.pub BITAID_SECRET_FILE=m3logs/r1.sec"
    R1_PEERS="$LIGHT_PEERS"
  fi
  if [ -n "${LIGHT_CALLER:-}" ]; then
    CALLER_ENV="$CALLER_ENV $LIGHT_ENV BITAID_PUBKEY_FILE=m3logs/caller.pub BITAID_SECRET_FILE=m3logs/caller.sec"
    CALLER_PEERS="$LIGHT_PEERS"
  fi
fi
# RELEASE_PROMOTE=1: pre-confirmation Release + standby promotion end-to-end test (PR #48):
# r1 and r2 post a larger bond (4M vs 2M) and r3 accepts 3 s late (the caller seats the first accepts
# to arrive, so a quick r3 could take r1's seat and leave nothing to release): v0 seats {r1, r2} and
# places r3 on standby; caller holds v0 unconfirmed, r1 releases on v0, r3 is promoted into v1.
if [ -n "${RELEASE_PROMOTE:-}" ]; then
  R1X="$R1X --bond 4000000 --release-on-v0"
  R2X="--bond 4000000"
  R3X=""   # ranked seating waits out the window; 4M bonds on r1/r2 deterministically seat {r1, r2} and put r3 on standby
  CX="$CX --max-signers 2 --hold-incident --preconf-wait-secs 6 --preconf-batch-secs 2"
elif [ -n "${CANCEL_AFTER_SEAT:-}" ]; then
  # PR #50: caller cancels after seating; every accepted non-released seat (r1 and r2) shares the
  # arrival bounty equally (no movement exclusion), while reward & deposit return to caller (0 labor).
  R1X="$R1X --bond 4000000 --wait-cancel"
  R2X="--bond 4000000 --wait-cancel"
  R3X=""
  CX="$CX --max-signers 2 --cancel-after-seat"
elif [ -n "${RANKED_SEAT:-}" ]; then
  # §5.2 ranked seating test: r1 (fresh, 4M bond) and r2 (fresh, 2M bond) accept immediately;
  # r3 (established labor=5, 2M bond) accepts 2 s later inside the 6 s window.
  # Pass = r3 (established) + r1 (better-bonded fresh) are seated and settle; r2 stands by cleanly.
  rm -f m3logs/r3.pub
  R1X="$R1X --bond 4000000"
  R2X=""
  R3_ENV="BITAID_PUBKEY_FILE=m3logs/r3.pub"
  R3X="--accept-delay-ms 2000"
  CX="$CX --max-signers 2 --test-labor-pubkey-file m3logs/r3.pub"
  # SEAT_CLASS=COUNT:MIN_BOND:MIN_LABOR adds a restricted seat class (§5.2): with 1:3000000:0 only
  # r1 (4M) qualifies for the restricted seat and r3 (labor) takes the open seat
  [ -n "${SEAT_CLASS:-}" ] && CX="$CX --seat-class $SEAT_CLASS"
else
  R2X=""
  R3X="--bad-partial --accept-delay-ms 300"
fi
env $R1_ENV BITAID_RPC_DELAY_MS=${R1_RPC_DELAY_MS:-0} BITAID_WALLET=r1 $R1 $R1X --role responder --name r1 $COMMON $R1_PEERS --ballot I,D --lat 13.6935 --lon -89.2190 --broadcast > m3logs/r1.out 2>m3logs/r1.log & RP="$!"
BITAID_WALLET=r2 $BIN/bitaid-node --role responder --name r2 $COMMON $R2X --ballot I,D --lat 13.6920 --lon -89.2170 > m3logs/r2.out 2>m3logs/r2.log & RP="$RP $!"
env ${R3_ENV:-} BITAID_WALLET=r3 $BIN/bitaid-node --role responder --name r3 $COMMON --ballot I,D $R3X > m3logs/r3.out 2>m3logs/r3.log & RP="$RP $!"
if [ -n "${RANKED_SEAT:-}" ]; then
  for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s m3logs/r3.pub ] && break; sleep 0.5; done
fi
sleep 2
env $CALLER_ENV BITAID_RPC_DELAY_MS=${CALLER_RPC_DELAY_MS:-0} BITAID_WALLET=caller $CALLER $CX --role caller --name caller $COMMON $CALLER_PEERS --alert-delay ${ALERT_DELAY:-3} --window ${WINDOW:-6} --dispute-blocks 3 --commit-blocks ${COMMIT_BLOCKS:-30} --reveal-blocks ${REVEAL_BLOCKS:-6} > m3logs/caller.out 2>m3logs/caller.log
for p in $RP; do wait $p; done
kill $PIDS 2>/dev/null
cat m3logs/caller.out m3logs/r1.out m3logs/r2.out m3logs/r3.out | tee m3_result.txt
grep -h "FAIL" m3logs/*.out >/dev/null && exit 1 || exit 0
