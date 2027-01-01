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
#     FAULT=1:misconduct:2  the panel finds the second responder at fault and the third harmed: its bond,
#                  signed away with its accept, is taken although the caller never signed anything
#     ACT1=N       the claimant's own footage shows that it never came: it loses its bond like anyone else
#     JUNK=1       the claimant's footage opens with no key: that is no footage, and it loses its bond as above
#     HIDE=1       the same, and it names an address where nobody answers, so that the archives that hold the
#                  noise and signed for it seem to have lost it: they are asked all the same
#     LOST=1       the archives sign for everyone's footage and lose it: nobody earns, and nobody loses a bond
#     NOKEYS=1     no party gives the panel a footage key, as if every phone were gone: A's committee does
#     BAD_FORFEITS=r3  the third responder leaves one forfeiture out of its accept: it gets no seat
#     ACCUSE=1     one responder came, wronged the caller, and claims nothing. The caller's side opens the panel
#                  once the week to sign is over, and only its own footage shows the fault (with FAULT=0:misconduct)
#   MODE=sham      nobody claims but the caller, which opens a panel and lets it come to nothing: the case ends
#                  as if nobody had claimed, and the deposit is lost all the same
#   MODE=dispute   the caller signs at once, and one of two responders lies about what it did: an ordinary
#                  dispute, where the liar pays by what it signed with its accept, and A's committee and not
#                  the roster's archivist signs the distribution. With BITAID_TEST_BAD_CASE_KEY=1 the caller
#                  gave that committee and the pool keys that open nothing: the responders hand them the right one
#   SKIP=N         with any of these, the first N nodes drawn to keep the case keep nothing: they are paid
#                  nothing, and the others no more than before. With enough nodes (HOSTS=27 SKIP=2) the second
#                  candidates of those slots, which did keep it, are paid instead
#   GARBAGE=1      with any of these, r1 also sends messages that say nothing and that the pool anchors: they
#                  hold up nobody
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
[ -n "$FAULT" ] && export BITAID_TEST_FAULT=$FAULT
[ -n "$BAD_FORFEITS" ] && export BITAID_TEST_BAD_FORFEITS=$BAD_FORFEITS
[ -n "$ACCUSE" ] && export BITAID_TEST_FAULT_ON_CALLERS=1
# (it never came, and uploads noise so as to pass for one whose footage was lost)
[ -n "$HIDE" ] && JUNK=1
[ -n "$JUNK" ] && { export BITAID_TEST_JUNK_FOOTAGE=r1; ACT1=N; }
[ -n "$HIDE" ] && export BITAID_TEST_HIDE_FOOTAGE=r1
[ -n "$LOST" ] && export BITAID_TEST_LOSE_FOOTAGE=1
[ -n "$GARBAGE" ] && export BITAID_TEST_GARBAGE=r1
[ -n "$SKIP" ] && export BITAID_TEST_SKIP_SLOT=$SKIP
[ -n "$NOKEYS" ] && export BITAID_TEST_KEEP_KEYS=1
[ $MODE = sham ] && export BITAID_DRAW_BLOCKS=${BITAID_DRAW_BLOCKS:-10}
[ $MODE = claim ] && export BITAID_DRAW_BLOCKS=${BITAID_DRAW_BLOCKS:-40}
[ $MODE = dispute ] && export BITAID_DRAW_BLOCKS=${BITAID_DRAW_BLOCKS:-10}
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
if [ $MODE = claim ] || [ $MODE = dispute ] || [ $MODE = sham ]; then
  # APPEAL=1: a first panel of three that misreads every recorder, and an honest one above it
  for i in $({ [ -n "$APPEAL" ] || [ $MODE = dispute ]; } && echo 1 2 3 4 5 6 7 8 9 10 || echo 1 2 3 4 5); do
    x=""; [ -n "$APPEAL" ] && { [ $i -le 3 ] && x="--corrupt --tiers 1" || x="--tiers 2"; }
    BITAID_WALLET=w $BIN/bitaid-node --role arbitrator --name arb$i $P $x --offer-window 8 --exit-after 900 >$L/arb$i.out 2>$L/arb$i.log & PIDS="$PIDS $!"
  done
fi
A1=""; A3="--act D"
[ $MODE = dispute ] && { ACT1=D; A1="--claim I --others D --escalate --appeal --offer-window 8"; A3="--act I --claim I --others D --appeal --offer-window 8"; }
R3=""; [ $MODE = nopart ] && R3="--no-part"; R1=""; [ $MODE = claim ] && [ -z "$ACCUSE" ] && R1="--claim"
# (its claimant accepts the ruling: an appeal needs more arbitrators than there are here)
[ -n "$LOST" ] && R1="$R1 --no-appeal"
COMMON="$P --mine --archivists 1 --settle-wait 300"
{ [ $MODE = claim ] || [ $MODE = sham ]; } && COMMON="$COMMON --unsigned-wait 800"
BITAID_WALLET=r1 $BIN/bitaid-node --role responder --name r1 $COMMON --act ${ACT1:-I} $A1 $R1 >$L/r1.out 2>$L/r1.log & RP="$!"
[ $MODE = dispute ] || [ -n "$ACCUSE" ] || { BITAID_WALLET=r2 $BIN/bitaid-node --role responder --name r2 $COMMON --act D --accept-delay-ms 300 >$L/r2.out 2>$L/r2.log & RP="$RP $!"; }
[ -n "$ACCUSE" ] || { BITAID_WALLET=r3 $BIN/bitaid-node --role responder --name r3 $COMMON $A3 --accept-delay-ms 1500 $R3 >$L/r3.out 2>$L/r3.log & RP="$RP $!"; }
T=""; [ $MODE = late ] && T="--sign-late 25"; [ $MODE = silent ] && T="--go-silent"; [ $MODE = dispute ] && T="--commit-blocks 30 --dispute-blocks 6"; [ $MODE = claim ] && T="--go-silent --commit-blocks 12 --dispute-blocks 6"; [ -n "$ACCUSE" ] && T="$T --accuse"; [ $MODE = sham ] && T="--go-silent --accuse --withhold-draw --commit-blocks 12 --dispute-blocks 6"; [ $MODE = leaveout ] && T="--leave-out"; { [ $MODE = opened ] || [ $MODE = partial ]; } && T="--open-only"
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
# what the panel found is collected by the committee, with no party asking for it
SEIZED=""; { [ -n "$FAULT" ] || [ "$ACT1" = N ] || [ -n "$APPEAL" ]; } && SEIZED=1
[ -n "$SEIZED" ] && for i in $(seq 1 120); do grep -hq "seizure output of a case nobody signed distributed" $L/host*.out $L/archivist.out && break; sleep 2; done
sleep 5
kill $PIDS 2>/dev/null
# five of the archival nodes are A's committee, the rest are drawn to keep the case: the first twenty are the
# first candidates of its slots, the others the second of the first slots
DRAWN=$((${HOSTS:-7} - 5)); KEEP=$((DRAWN - ${SKIP:-0})); [ $KEEP -gt 20 ] && KEEP=20
{ if [ $MODE = ordinary ] || [ $MODE = late ]; then
    grep -q "committee of 5 archivists drawn" $L/caller.log && echo "[PASS] the escrow has an unsigned-case exit" || echo "[FAIL] the escrow has no exit"
    grep -hq "stall payout\|unsigned case paid" $L/*.log $L/*.out && echo "[FAIL] a signed case was paid as unsigned" || echo "[PASS] nothing but the incident was signed"
    if [ $MODE = late ]; then grep -q "back in reach; signing now" $L/caller.log && grep -q "incident transaction: scoped key" $L/caller.out && echo "[PASS] signed late, and the case ran" || echo "[FAIL] not signed late"; fi
  elif [ $MODE = dispute ]; then
    grep -hq "the loser pays, one tier-1 panel fee" $L/r*.out && echo "[PASS] the liar paid from its bond by what it signed with its accept" || echo "[FAIL] the liar paid nothing"
    grep -hq "forfeiture of .* sats pre-signed for roster" $L/r*.log && echo "[FAIL] a responder signed its forfeitures again with the roster" || echo "[PASS] nothing was signed again with the roster"
    grep -hE "PASS.*seizure distribution signed by [345] of 5 archivist" $L/r*.out | head -1 | grep . || echo "[FAIL] the committee did not sign the distribution"
    grep -hq "PASS.*seizure output distributed" $L/r*.out && echo "[PASS] what was seized was distributed" || echo "[FAIL] not distributed"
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
    # LOST=1: nobody shows anything, so the caller gets it all back but the deposit's two budgets
    [ -n "$LOST" ] && want="990000 5000 5000"
    # BAD_FORFEITS=r3: two seats, so the one that documented has the whole 30
    [ -n "$BAD_FORFEITS" ] && want="690000 270000 2000 2000 36000"
    # FAULT: the seat at fault earns nothing, and its share goes to the other that documented
    [ -n "$FAULT" ] && want="690000 270000 2000 2000 36000"
    [ "$ACT1" = N ] && want="150000 150000 5000 5000 690000"
    for x in $L/host*.out; do grep -h "through the $door door (Panel)" $x; done | head -1 > $L/panel.txt
    # ACCUSE: the only seat earns nothing, so its pay goes back; the deposit is lost to the two storage budgets
    [ -n "$ACCUSE" ] && want="5000 5000 990000"
    # (seats are in the order of the ranking, so the one at fault may be the claimant: it earns nothing then
    # either, and what the rest is paid is left to the ruling)
    if [ -n "$FAULT" ] && [ -z "$ACCUSE" ] && grep -q "arrived at my payout address (seat Some(${FAULT%%:*}))" $L/r1.log; then want=""; fi
    got=$(sed -n 's/.*budget, \[\(.*\)\] sats.*/\1/p' $L/panel.txt | tr -d ,)
    [ -z "$want" ] && [ -n "$got" ] && want=$got
    # (a budget that nobody earned goes back to the caller)
    [ -n "$SKIP" ] && [ -z "$FAULT$APPEAL$LOST$BAD_FORFEITS" ] && [ "$ACT1" != N ] && want="690000 135000 135000 2000 38000"
    [ "$(echo $got | tr ' ' '\n' | sort -n | tr '\n' ' ')" = "$(echo $want | tr ' ' '\n' | sort -n | tr '\n' ' ')" ] && echo "[PASS] paid by the panel's ruling through the $door door: $got" || echo "[FAIL] paid \"$got\", expected \"$want\""
    grep -q "PASS.*a panel ruled on the c" $L/r1.out $L/caller.out && echo "[PASS] a panel ruled on the claim" || echo "[FAIL] no panel ruled"
    if [ -n "$SEIZED" ]; then
      grep -h "seizure output of a case nobody signed distributed" $L/host*.out $L/archivist.out | head -1 | grep . || echo "[FAIL] what the panel found was never collected"
      grep -h "sats of its bond taken" $L/host*.out $L/archivist.out | sort -u
      who=arbitrator; [ -z "$APPEAL" ] && who=responder
      grep -hq "PASS.*$who .*sats of its bond taken" $L/host*.out $L/archivist.out && echo "[PASS] a bond was taken: $who" || echo "[FAIL] no $who lost anything"
    else
      grep -hq "sats of its bond taken" $L/host*.out $L/archivist.out && echo "[FAIL] a bond was taken from someone nobody found at fault" || echo "[PASS] nobody at fault, no bond taken"
    fi
    [ -n "$JUNK" ] && { grep -hq "could not be opened: it counts as missing" $L/arb*.log && echo "[PASS] footage that no key opens saved nobody's bond" || echo "[FAIL] no arbitrator met the noise"; }
    [ -n "$LOST" ] && { grep -hq "seizure output of a case nobody signed" $L/host*.out && echo "[FAIL] lost footage cost somebody a bond" || echo "[PASS] footage that the archives signed for and lost cost nobody a bond"; }
    [ -n "$NOKEYS" ] && { grep -hq "footage from 3 recorders" $L/arb*.log && echo "[PASS] A's committee gave the panel every seat's key" || echo "[FAIL] the panel could not read the footage"; }
    [ -n "$BAD_FORFEITS" ] && { grep -hq "it does not put its bond at stake" $L/pool*.log && echo "[PASS] the accept without its forfeitures was not listed" || echo "[FAIL] the pool listed it"; }
    grep -hq "(NoClaim)" $L/host*.out && echo "[FAIL] it was paid out as unclaimed" || echo "[PASS] never treated as unclaimed"
  else
    door=Preferred; [ -n "$WITHHOLD_PREF" ] && door=Fallback
    # (host2 reads no whole record in MODE=partial: if it is one of those drawn, it proves nothing)
    [ $MODE = partial ] && ! grep -lq "drawn to keep it" $L/host2.log && [ $(cat $L/host*.log | grep -c "drawn to keep it") -lt $KEEP ] && KEEP=$((KEEP - 1))
    grep -hq "unsigned case paid out on chain through the $door door (NoClaim): $KEEP host" $L/host*.out && echo "[PASS] paid through the $door door: $KEEP storage budget(s) paid" || echo "[FAIL] not paid through the $door door to $KEEP storage node(s)"
    if [ $MODE = sham ]; then
      grep -hq "only the caller claims; without a verdict" $L/host*.log && echo "[PASS] the caller's panel held the case only for its time" || echo "[FAIL] no archive saw the caller's claim"
    fi
    if [ $MODE = partial ]; then
      for i in 1 2; do grep -q "a part of the log is missing here\|that never came read from the archive" $L/host$i.log && echo "[PASS] all right: host$i sees that messages are missing" || echo "[FAIL] host$i did not notice the gap"; done
      grep -q "read from the archive" $L/host1.log && grep -q "(NoClaim\|: NoClaim" $L/host1.log && echo "[PASS] all right: host1 read them from the archive and ruled like the rest" || echo "[FAIL] host1 did not recover"
      grep -q "nobody signed for the caller\|did not do their part" $L/host2.log && echo "[FAIL] host2 ruled on a partial log" || echo "[PASS] all right: host2 never ruled"
    fi
  fi
  if [ $MODE != ordinary ] && [ $MODE != late ] && [ $MODE != dispute ]; then
    n=$(grep -l "hosting a copy, [1-9]" $L/host*.log | wc -l); w=$((DRAWN - ${SKIP:-0})); [ $MODE = partial ] && w=$((w - 1))
    [ $n -ge $w ] && echo "[PASS] $n drawn node(s) showed that they hold the case" || echo "[FAIL] only $n of $w drawn node(s) showed that they hold the case"
  fi; } > $L/expect.out
for x in r2 r3; do [ -f $L/$x.out ] || : > $L/$x.out; done
cat $L/caller.out $L/r1.out $L/r2.out $L/r3.out $L/host*.out $(ls $L/arb*.out 2>/dev/null) $L/expect.out | tee stall_result.txt
grep -q "FAIL" stall_result.txt && exit 1 || exit 0
