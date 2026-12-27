#!/bin/sh
# The unsigned-case exit end to end on one machine (Specification §3.6, B.1): an alert is raised,
# responders come, and the caller's side signs late or never. What happens is read from the chain.
#   MODE=late      the caller is out of reach for 25 blocks, then signs: the case runs as always
#   MODE=silent    nobody ever signs and no seat opens a panel: each drawn archival node is paid the budget
#                  of its storage slot, and the rest goes back to the caller's wallet
#   MODE=leaveout  the caller only ever signs rosters without the last responder: that is not signing
#   MODE=ordinary  the caller signs at once
#   MODE=opened    the caller opens the right roster, every seat does its part, and the caller's side
#                  never signs: that is not signing, and the deposit is lost as in MODE=silent
#   MODE=nopart    the same, but one seat does nothing: nobody is charged, and the case stays pending
#   MODE=partial   as opened, but two archivists never receive the seats' parts, which the chain says exist.
#                  One finds them in the archive and rules like the rest. The other cannot, and so never rules
#   MODE=claim     nobody signs, and one seat claims: the pool certifies it, a panel of three rules on the
#                  seats' footage, and the escrow is paid by that ruling without the caller
#   MODE=forged    the escrow names a committee the chain did not draw: no exit
#   WITHHOLD_PREF=1  two of the four pool members withhold their preferred shares: the same payout goes
#                  through the ordinary key and three of the five archivists
#   BITAID_CLI=... BITAID_RPC=... MODE=silent sh scripts/m3_stall_local.sh
cd "$(dirname "$0")/.."
BIN=target/release; CLI=${BITAID_CLI:?set BITAID_CLI}; L=stalllogs; rm -rf $L; mkdir -p $L; MODE=${MODE:-silent}
export BITAID_TWO_DOORS=1 BITAID_INDEX_FROM=$($CLI getblockcount) BITAID_CHECKPOINT_BLOCKS=1
# the committee's seniority, 90 days in production, is a few blocks here (honoured on regtest only)
export BITAID_TEST_SENIOR_LAG=5
# and the week to sign (and to open a panel) a few minutes of blocks
export BITAID_TEST_SIGN_BLOCKS=${SIGN_BLOCKS:-75}
# with a panel, time for arbitrators to offer: the same for every node, or they read different deadlines
[ $MODE = claim ] && export BITAID_DRAW_BLOCKS=${BITAID_DRAW_BLOCKS:-40}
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
  BITAID_WALLET=w $BIN/bitaid-node --role pool-member --name pool$i --id $i --n 4 --t 3 $X $P --exit-after 900 >$L/pool$i.out 2>$L/pool$i.log & PIDS="$PIDS $!"
done
BITAID_WALLET=w $BIN/bitaid-node --role archivist --name archivist $P --listen 127.0.0.1:7481 --exit-after 900 >$L/archivist.out 2>$L/archivist.log & PIDS="$PIDS $!"
for i in $(seq 1 ${HOSTS:-7}); do
  LOSE=""; ALL=""; [ $MODE = partial ] && { [ $i = 1 ] && LOSE=seat-part; [ $i = 2 ] && ALL=seat-part; }
  BITAID_TEST_LOSE=$LOSE BITAID_TEST_LOSE_ALL=$ALL BITAID_WALLET=w $BIN/bitaid-node --role archivist --name host$i $P --host-bond --host-only --listen 127.0.0.1:$((7580 + i)) --exit-after 900 >$L/host$i.out 2>$L/host$i.log & PIDS="$PIDS $!"
done
if [ $MODE = claim ]; then
  # APPEAL=1: a first panel of three that misreads every recorder, and an honest one above it
  for i in $([ -n "$APPEAL" ] && echo 1 2 3 4 5 6 7 8 9 10 || echo 1 2 3 4 5); do
    x=""; [ -n "$APPEAL" ] && { [ $i -le 3 ] && x="--corrupt --tiers 1" || x="--tiers 2"; }
    BITAID_WALLET=w $BIN/bitaid-node --role arbitrator --name arb$i $P $x --offer-window 8 --exit-after 900 >$L/arb$i.out 2>$L/arb$i.log & PIDS="$PIDS $!"
  done
fi
R3=""; [ $MODE = nopart ] && R3="--no-part"; R1=""; [ $MODE = claim ] && R1="--claim"
COMMON="$P --mine --archivists 1 --settle-wait 300"
[ $MODE = claim ] && COMMON="$COMMON --unsigned-wait 800"
BITAID_WALLET=r1 $BIN/bitaid-node --role responder --name r1 $COMMON --act ${ACT1:-I} $R1 >$L/r1.out 2>$L/r1.log & RP="$!"
BITAID_WALLET=r2 $BIN/bitaid-node --role responder --name r2 $COMMON --act D --accept-delay-ms 300 >$L/r2.out 2>$L/r2.log & RP="$RP $!"
BITAID_WALLET=r3 $BIN/bitaid-node --role responder --name r3 $COMMON --act D --accept-delay-ms 1500 $R3 >$L/r3.out 2>$L/r3.log & RP="$RP $!"
T=""; [ $MODE = late ] && T="--sign-late 25"; [ $MODE = silent ] && T="--go-silent"; [ $MODE = claim ] && T="--go-silent --commit-blocks 12 --dispute-blocks 6"; [ $MODE = leaveout ] && T="--leave-out"; { [ $MODE = opened ] || [ $MODE = partial ]; } && T="--open-only"
[ $MODE = forged ] && T="--go-silent --own-committee"
if [ $MODE = forged ]; then
  BITAID_WALLET=caller $BIN/bitaid-node --role caller --name caller $COMMON --stall-exit $T --window ${WINDOW:-20} --alert-delay 4 >$L/caller.out 2>$L/caller.log & RP="$RP $!"
  for i in $(seq 1 200); do [ $(grep -l "no exit yet: its committee is not the one the chain drew" $L/host*.log 2>/dev/null | wc -l) -ge ${HOSTS:-7} ] && break; sleep 2; done
  sleep 60; n=$(grep -l "no exit yet: its committee is not" $L/host*.log | wc -l)
  { [ $n -ge ${HOSTS:-7} ] && echo "[PASS] all $n archivists refuse a committee the chain did not draw" || echo "[FAIL] only $n refused"
    grep -hq "co-signing the stall" $L/pool*.log && echo "[FAIL] a pool member acted on it" || echo "[PASS] no pool member signed"; } | tee stall_result.txt
  kill $PIDS $RP 2>/dev/null; grep -q FAIL stall_result.txt && exit 1; exit 0
fi
if [ $MODE = nopart ]; then
  BITAID_WALLET=caller $BIN/bitaid-node --role caller --name caller $COMMON --stall-exit --open-only --window ${WINDOW:-20} --alert-delay 4 >$L/caller.out 2>$L/caller.log & RP="$RP $!"
  for i in $(seq 1 280); do [ $(grep -l "did not do their part" $L/host*.log 2>/dev/null | wc -l) -ge ${HOSTS:-7} ] && break; sleep 2; done
  sleep $((${SIGN_BLOCKS:-75} * ${BLOCK:-2} + 40)); n=$(grep -l "did not do their part" $L/host*.log | wc -l)
  { [ $n -ge ${HOSTS:-7} ] && echo "[PASS] all $n archivists leave the deposit alone" || echo "[FAIL] only $n saw the silent seat"
    grep -hq "co-signing the stall" $L/pool*.log && echo "[FAIL] a pool member paid it out" || echo "[PASS] no pool member signed"; } | tee stall_result.txt
  kill $PIDS $RP 2>/dev/null; grep -q FAIL stall_result.txt && exit 1; exit 0
fi
BITAID_WALLET=caller $BIN/bitaid-node --role caller --name caller $COMMON --stall-exit $T --window ${WINDOW:-20} --alert-delay 4 >$L/caller.out 2>$L/caller.log
for p in $RP; do wait $p; done
sleep 5
kill $PIDS 2>/dev/null
{ if [ $MODE = ordinary ] || [ $MODE = late ]; then
    grep -q "committee of 5 archivists drawn" $L/caller.log && echo "[PASS] the escrow has an unsigned-case exit" || echo "[FAIL] the escrow has no exit"
    grep -hq "stall payout\|unsigned case paid" $L/*.log $L/*.out && echo "[FAIL] a signed case was paid as unsigned" || echo "[PASS] nothing but the incident was signed"
    if [ $MODE = late ]; then grep -q "back in reach; signing now" $L/caller.log && grep -q "incident transaction: scoped key" $L/caller.out && echo "[PASS] signed late, and the case ran" || echo "[FAIL] not signed late"; fi
  elif [ $MODE = claim ]; then
    door=Preferred; [ -n "$WITHHOLD_PREF" ] && door=Fallback
    # r1 intervened, r2 and r3 documented: 70/30 of 900,000. Its panel's 60,000 come back out of the deposit,
    # two storage budgets of 2,000 are paid, and the other eighteen go back to the caller
    want="690000 135000 135000 2000 2000 36000"
    # ACT1=N: the claimant's own footage shows it never came. It is paid nothing and its fees stay lost; the
    # two that documented share the bounty, the reward goes back because nobody intervened (as in a signed
    # case), and the deposit's budgets are 5,000 each
    # APPEAL=1: r1 is paid as the one that intervened, and the fees of both tiers take the whole deposit
    [ -n "$APPEAL" ] && want="730000 135000 135000"
    [ "$ACT1" = N ] && want="150000 150000 5000 5000 690000"
    for x in $L/host*.out; do grep -h "through the $door door (Panel)" $x; done | head -1 > $L/panel.txt
    got=$(sed -n 's/.*budget, \[\(.*\)\] sats.*/\1/p' $L/panel.txt | tr -d ,)
    [ "$(echo $got | tr ' ' '\n' | sort -n | tr '\n' ' ')" = "$(echo $want | tr ' ' '\n' | sort -n | tr '\n' ' ')" ] && echo "[PASS] paid by the panel's ruling through the $door door: $got" || echo "[FAIL] paid \"$got\", expected \"$want\""
    grep -q "PASS.*a panel ruled on the claim" $L/r1.out && echo "[PASS] a panel ruled on the claim" || echo "[FAIL] no panel ruled"
    grep -hq "(NoClaim)" $L/host*.out && echo "[FAIL] it was paid out as unclaimed" || echo "[PASS] never treated as unclaimed"
  else
    door=Preferred; [ -n "$WITHHOLD_PREF" ] && door=Fallback
    grep -hq "unsigned case paid out on chain through the $door door (NoClaim): 2 host" $L/host*.out && echo "[PASS] paid through the $door door: two storage budgets paid" || echo "[FAIL] not paid through the $door door to two storage nodes"
    if [ $MODE = partial ]; then
      for i in 1 2; do grep -q "a part of the log is missing here" $L/host$i.log && echo "[PASS] all right: host$i sees that messages are missing" || echo "[FAIL] host$i did not notice the gap"; done
      grep -q "read from the archive" $L/host1.log && grep -q "(NoClaim\|: NoClaim" $L/host1.log && echo "[PASS] all right: host1 read them from the archive and ruled like the rest" || echo "[FAIL] host1 did not recover"
      grep -q "nobody signed for the caller\|did not do their part" $L/host2.log && echo "[FAIL] host2 ruled on a partial log" || echo "[PASS] all right: host2 never ruled"
    fi
  fi; } > $L/expect.out
cat $L/caller.out $L/r1.out $L/r2.out $L/r3.out $L/host*.out $(ls $L/arb*.out 2>/dev/null) $L/expect.out | tee stall_result.txt
grep -q "FAIL" stall_result.txt && exit 1 || exit 0
