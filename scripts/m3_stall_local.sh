#!/bin/sh
# The pre-incident stall exit end to end on one machine (Specification §3.6, B.1): a caller raises an
# alert, responders come, and the caller never lets the case start. The pool and the committee drawn for
# its escrow pay the responders from it without the caller.
#   MODE=silent    the caller vanishes once they accepted: they share the bounty, it gets the rest back
#   MODE=leaveout  the caller leaves the last one out, is told, and signs again without it: they share
#                  the bounty and the deposit
#   MODE=ordinary  an ordinary caller with a stall exit it never needs: the case runs as always
#   MODE=forged    a silent caller whose escrow names a committee the chain did not draw: no exit
#   WITHHOLD_PREF=1  two of the four pool members withhold their preferred shares: the same payout goes
#                  through the ordinary key and three of the five archivists
#   BITAID_CLI=... BITAID_RPC=... MODE=silent sh scripts/m3_stall_local.sh
cd "$(dirname "$0")/.."
BIN=target/release; CLI=${BITAID_CLI:?set BITAID_CLI}; L=stalllogs; rm -rf $L; mkdir -p $L; MODE=${MODE:-silent}
export BITAID_TWO_DOORS=1 BITAID_INDEX_FROM=$($CLI getblockcount) BITAID_CHECKPOINT_BLOCKS=1
# the committee's seniority, 90 days in production, is a few blocks here (honoured on regtest only)
export BITAID_TEST_SENIOR_LAG=5
export BITAID_LINK_DIR=$PWD/$L/home; mkdir -p "$BITAID_LINK_DIR"
for w in caller r1 r2 r3; do
  $CLI createwallet $w >/dev/null 2>&1 || $CLI loadwallet $w >/dev/null 2>&1
  for i in 1 2 3; do $CLI -rpcwallet=w sendtoaddress $($CLI -rpcwallet=$w getnewaddress) 3 >/dev/null; done
done
$CLI -rpcwallet=w generatetoaddress 1 $($CLI -rpcwallet=w getnewaddress) >/dev/null
P="--peer 127.0.0.1:7700 --pool stall"
CLI="$CLI" BLOCK=${BLOCK:-2} sh scripts/block_producer.sh & PIDS="$!"
BITAID_WALLET=w $BIN/bitaid-node --role core --name core --listen-gossip 127.0.0.1:7700 2>$L/core.log & PIDS="$PIDS $!"
sleep 0.5
for i in 1 2 3 4; do
  X=""; [ -n "$WITHHOLD_PREF" ] && [ $i -ge 3 ] && X="--withhold-preferred"
  BITAID_WALLET=w $BIN/bitaid-node --role pool-member --name pool$i --id $i --n 4 --t 3 $X $P --exit-after 600 >$L/pool$i.out 2>$L/pool$i.log & PIDS="$PIDS $!"
done
BITAID_WALLET=w $BIN/bitaid-node --role archivist --name archivist $P --listen 127.0.0.1:7481 --exit-after 900 >$L/archivist.out 2>$L/archivist.log & PIDS="$PIDS $!"
for i in $(seq 1 ${HOSTS:-7}); do
  BITAID_WALLET=w $BIN/bitaid-node --role archivist --name host$i $P --host-bond --host-only --listen 127.0.0.1:$((7580 + i)) --exit-after 900 >$L/host$i.out 2>$L/host$i.log & PIDS="$PIDS $!"
done
COMMON="$P --mine --archivists 1 --settle-wait 300"
BITAID_WALLET=r1 $BIN/bitaid-node --role responder --name r1 $COMMON --act I >$L/r1.out 2>$L/r1.log & RP="$!"
BITAID_WALLET=r2 $BIN/bitaid-node --role responder --name r2 $COMMON --act D --accept-delay-ms 300 >$L/r2.out 2>$L/r2.log & RP="$RP $!"
BITAID_WALLET=r3 $BIN/bitaid-node --role responder --name r3 $COMMON --act D --accept-delay-ms 1500 >$L/r3.out 2>$L/r3.log & RP="$RP $!"
T=""; [ $MODE = silent ] && T="--go-silent"; [ $MODE = leaveout ] && T="--leave-out"
[ $MODE = forged ] && T="--go-silent --own-committee"
if [ $MODE = forged ]; then
  BITAID_WALLET=caller $BIN/bitaid-node --role caller --name caller $COMMON --stall-exit $T --window ${WINDOW:-20} --alert-delay 4 >$L/caller.out 2>$L/caller.log & RP="$RP $!"
  for i in $(seq 1 200); do [ $(grep -l "no stall exit: its committee is not the one the chain drew" $L/host*.log 2>/dev/null | wc -l) -ge ${HOSTS:-7} ] && break; sleep 2; done
  sleep 60; n=$(grep -l "no stall exit: its committee is not" $L/host*.log | wc -l)
  { [ $n -ge ${HOSTS:-7} ] && echo "[PASS] all $n archivists refuse a committee the chain did not draw" || echo "[FAIL] only $n refused"
    grep -hq "voting so\|co-signing the stall" $L/pool*.log && echo "[FAIL] a pool member acted on it" || echo "[PASS] no pool member voted or signed"; } | tee stall_result.txt
  kill $PIDS $RP 2>/dev/null; grep -q FAIL stall_result.txt && exit 1; exit 0
fi
BITAID_WALLET=caller $BIN/bitaid-node --role caller --name caller $COMMON --stall-exit $T --window ${WINDOW:-20} --alert-delay 4 >$L/caller.out 2>$L/caller.log
for p in $RP; do wait $p; done
sleep 5
kill $PIDS 2>/dev/null
{ if [ $MODE = ordinary ]; then
    grep -q "committee of 5 archivists drawn" $L/caller.log && echo "[PASS] the escrow has a stall exit" || echo "[FAIL] the escrow has no stall exit"
    grep -hq "stall payout\|stall exit paid" $L/*.log $L/*.out && echo "[FAIL] a stall was paid in an ordinary case" || echo "[PASS] no stall was signed in an ordinary case"
  else
    door=Preferred; [ -n "$WITHHOLD_PREF" ] && door=Fallback; row=Silence; [ $MODE = leaveout ] && row=ActiveStall
    grep -hq "stall exit paid on chain through the $door door ($row): 3 responder" $L/host*.out && echo "[PASS] paid through the $door door, row $row, all three" || echo "[FAIL] not paid through the $door door, row $row, all three"
  fi; } > $L/expect.out
cat $L/caller.out $L/r1.out $L/r2.out $L/r3.out $L/host*.out $L/expect.out | tee stall_result.txt
grep -q "FAIL" stall_result.txt && exit 1 || exit 0
