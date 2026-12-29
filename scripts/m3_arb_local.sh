#!/bin/sh
# Arbitration end to end on one machine (Specification §10): a responder who documented claims in its
# ballot that it intervened, the attending vote deadlocks, it escalates; nine arbitrators (two corrupt)
# offer seats blind; a panel of 3 is drawn from a block, reviews the encrypted footage and votes by
# commit-reveal; the liar appeals to 7; the oracle pool checks the record and attests the final verdict.
#   BITAID_CLI=... BITAID_RPC=... sh scripts/m3_arb_local.sh
cd "$(dirname "$0")/.."
BIN=target/release; CLI=${BITAID_CLI:?set BITAID_CLI}; L=arblogs; mkdir -p $L; rm -f $L/*
# CHAIN=signet: a chain where nobody mines on demand (a block producer runs beside it); wait for blocks
mine1() { if [ "$CHAIN" = signet ]; then h=$($CLI getblockcount); while [ $($CLI getblockcount) -le $h ]; do sleep 1; done; else $CLI -rpcwallet=w generatetoaddress 1 $($CLI -rpcwallet=w getnewaddress) >/dev/null; fi; }
H=$($CLI getblockcount); [ "$H" -lt 110 ] && $CLI -rpcwallet=w generatetoaddress 110 $($CLI -rpcwallet=w getnewaddress) >/dev/null
# every node reads the chain's records (postings, registrations) from the same height
export BITAID_INDEX_FROM=$($CLI getblockcount)
# timed messages are anchored by a checkpoint every block here (blocks come every 2 s)
export BITAID_CHECKPOINT_BLOCKS=${BITAID_CHECKPOINT_BLOCKS:-1}
for w in caller r1 r3; do
  $CLI createwallet $w >/dev/null 2>&1 || $CLI loadwallet $w >/dev/null 2>&1
  for i in 1 2 3; do $CLI -rpcwallet=w sendtoaddress $($CLI -rpcwallet=$w getnewaddress) 3 >/dev/null; done
done
mine1
P="--peer 127.0.0.1:7700 --pool arb"
# a panel is drawn from the block draw_blocks() after its escalation; at 2 s blocks plus the blocks
# mined on demand, 10 leave arbitrators time to offer
export BITAID_DRAW_BLOCKS=${BITAID_DRAW_BLOCKS:-10}
# protocol deadlines are block heights: on regtest a block clock makes a block every BLOCK seconds
# (default 2), as a real chain would, beside the blocks nodes mine on demand
[ "$CHAIN" = signet ] || { CLI="$CLI" BLOCK=${BLOCK:-2} sh scripts/block_producer.sh & PIDS="$!"; }
BITAID_WALLET=w $BIN/bitaid-node --role core --name core --listen-gossip 127.0.0.1:7700 2>$L/core.log & PIDS="$PIDS $!"
sleep 0.5
# DEAF=1: pool member 3 loses every case message from its link once tier 1 is committed (a device whose
# link keeps dropping), and member 4 lies: the case settles only if member 3 reads what it missed from
# the archive and attests the final ruling (public signet run 2026-11-22: the tablet's member attested
# the tier-1 ruling under a tier 2 it never received)
for i in 1 2 3 4; do
  D=""; X=""; [ -n "$DEAF" ] && [ $i = 3 ] && D="tier-committed"; [ -n "$DEAF" ] && [ $i = 4 ] && X="--liar"
  # WITHHOLD_PREF=1 (two doors): pool3 and pool4 commit to every preferred round and then withhold their
  # shares, so the preferred door (3 of 4) fails after commitments and the fallback carries the move
  [ -n "$WITHHOLD_PREF" ] && [ $i -ge 3 ] && X="$X --withhold-preferred"
  BITAID_DEAF_AFTER=$D BITAID_WALLET=w $BIN/bitaid-node --role pool-member --name pool$i --id $i --n 4 --t 3 $X $P --exit-after 300 2>$L/pool$i.log & PIDS="$PIDS $!"
done
[ -n "$Q4_PROTECTED" ] && ARCHIVISTS=${ARCHIVISTS:-3}
for i in $(seq 1 ${ARCHIVISTS:-1}); do
  aname="archivist"; [ $i -gt 1 ] && aname="archivist$i"
  aout="$L/archivist.out"; alog="$L/archivist.log"
  [ $i -gt 1 ] && { aout="$L/archivist$i.out"; alog="$L/archivist$i.log"; }
  BITAID_WALLET=w $BIN/bitaid-node --role archivist --name $aname $P ${CRASH_RELAYER:+--stop-after-seating} --listen 127.0.0.1:$((7480 + i)) --exit-after 600 >$aout 2>$alog & PIDS="$PIDS $!"
done
# HOSTS=3: that many bonded archives beside the case's own, drawn as its independent hosts when a
# review opens; each copies the evidence, proves it and shares what the seizure leaves over (§12).
# HOST_ABSENT=1: the last one is stopped before the case, so its share is nobody's to enlarge
for i in $(seq 1 ${HOSTS:-0}); do
  BITAID_WALLET=w $BIN/bitaid-node --role archivist --name host$i $P --host-bond --host-only --listen 127.0.0.1:$((7580 + i)) --exit-after 900 >$L/host$i.out 2>$L/host$i.log & HOSTPID="$!"; PIDS="$PIDS $!"
done
[ -n "$HOST_ABSENT" ] && ( for t in $(seq 1 60); do grep -q "registered as an independent host" $L/host$HOSTS.log && break; sleep 1; done; sleep 15; kill $HOSTPID ) &
# MISCONDUCT=1: r3 (seat 0) finds r1-liar (seat 1) at fault, having harmed it; so does the panel's
# footage. r1-liar's whole bond is forfeited and r3 repaid its pot share from it first (§11.8, §12)
[ -n "$MISCONDUCT" ] && export BITAID_TEST_FAULT="1:misconduct:0"
# OUTCOME_LIE=1 (with CAPTURE): the corrupt pair also denies that the outcome was achieved, an error of
# direction: a flag that proves it gets its cost back and a reward, both from their units (§10.3)
[ -n "$OUTCOME_LIE" ] && export BITAID_TEST_OUTCOME_LIE=1
# Q4_PROTECTED=1: seat 0 (r3 Intervention) draws a Q4 safety/conduct breach beside paid documenter r1;
# reward and bounty route onto protected outputs and settle via signed, replicated distribution children
[ -n "$Q4_PROTECTED" ] && export BITAID_TEST_Q4="0"
# ARBS=16: enough arbitrators beyond the case's panels for review panels of 5 (REVIEW_PCT=100)
for i in $(seq 1 ${ARBS:-10}); do
  extra=""; [ $i = 4 ] && extra="--corrupt"; [ $i = 8 ] && extra="--corrupt"
  # CAPTURE=1: a captured first panel, deterministically — only arb1 (honest), arb4 and arb8 (corrupt)
  # serve tier 1; arb1 and the six other honest arbitrators serve tier 2
  if [ -n "$CAPTURE" ]; then case $i in 1) extra="--tiers 1,2";; 4|8) extra="--corrupt --tiers 1";; *) extra="--tiers 2";; esac; fi
  # BLOC=1 (with CAPTURE): arb1 joins the corrupt pair on tier 1, so the captured verdict is unanimous;
  # the wronged party's appeal overturns it and its tier-2 fees come back from the bloc's forfeitures
  [ -n "$BLOC" ] && [ -n "$CAPTURE" ] && [ $i = 1 ] && extra="--corrupt --tiers 1"
  # CHALLENGE=1: no party appeals; arb1, the honest dissenter, buys the re-roll and opens tier 2 itself
  [ -n "$CHALLENGE" ] && [ $i = 1 ] && extra="$extra --challenge"
  # (the challenger cannot sit on the tier it opens, so the corrupt pair also serve tier 2: 6 honest of 8)
  [ -n "$CHALLENGE" ] && [ -n "$CAPTURE" ] && { [ $i = 4 ] || [ $i = 8 ]; } && extra="--corrupt --tiers 1,2"
  # CHALLENGE=bad: an honest tier 1 (arb1, arb2) outvotes corrupt arb4, which re-rolls anyway and loses its fees
  if [ "$CHALLENGE" = bad ]; then case $i in 1|2) extra="--tiers 1,2";; 4) extra="--corrupt --tiers 1 --challenge";; 8) extra="--corrupt --tiers 2";; *) extra="--tiers 2";; esac; fi
  # STALL: arb9 and arb10 serve tier 2 but never vote: a seated one misses its commit deadline, its seat
  # forfeiture refunds the fee and a replacement is drawn (§10.4); arb10 otherwise sits idle
  [ $i = 10 ] && extra="--tiers 2"
  [ $i = 1 ] && extra="$extra --greedy-release"
  # review duty (§10.3): every arbitrator takes a replacement seat only at 25,000 sats or more; with
  # ARBS=26, arb21-24 pay their way out of any review seat they are drawn for and arb25-26 stay silent
  extra="$extra --review-price 25000"
  { [ $i -ge 21 ] && [ $i -le 24 ]; } && extra="$extra --review-leave"
  { [ $i = 25 ] || [ $i = 26 ]; } && extra="$extra --review-silent"
  # LATE_BILLS=1 (with NOVOTE): they pay their bills only after the deadline, once the entry bond
  # answers too: the replacement is paid once, and the late payment comes back whole
  # NOVOTE=1: arb9..arb14 accept review seats and never vote, so rounds come back with votes
  # missing and need supplementary panels (no-show bills)
  [ -n "$NOVOTE" ] && [ $i -ge 9 ] && [ $i -le $((8 + ${NOVOTE_N:-6})) ] && extra="$extra --no-vote${LATE_BILLS:+ --late-bills}"
  [ -n "$STALL" ] && { [ $i = 9 ] || [ $i = 10 ]; } && extra="--tiers 2 --no-vote"
  # UNSTAKED=1 (with ARBS=12): arb9 and arb10 offer for tier 2 and, once drawn, never put up their
  # stake; each is replaced unpaid by a draw from the offers left (§10.4), arb11 and arb12 serve tier 2
  [ -n "$UNSTAKED" ] && { [ $i = 9 ] || [ $i = 10 ]; } && extra="--tiers 2 --no-forfeits"
  [ -n "$UNSTAKED" ] && { [ $i = 11 ] || [ $i = 12 ]; } && extra="--tiers 2"
  # LAPSE=1 (with CAPTURE): arb8 is seated on tier 1 and never puts up its stake; no offer is left to
  # replace it, so tier 1 lapses (§10.5) and r1-liar carries the case to tier 2, which every pool
  # member must follow and attest (public signet run, 2026-11-24)
  # (arb8 offers for tier 2 too: having put up no stake on tier 1, it must not be drawn there)
  [ -n "$LAPSE" ] && [ $i = 8 ] && extra="--corrupt --tiers 1,2 --no-forfeits"
  BITAID_WALLET=w $BIN/bitaid-node --role arbitrator --name arb$i $P $extra --offer-window 8 --exit-after 600 >$L/arb$i.out 2>$L/arb$i.log & PIDS="$PIDS $!"
done
# FLAG=40: an independent hunter (registered, on no tier of the case, never a review seat) flags the
# closed case 40 s after it is final (§10.3); with REVIEW_PCT=0 the draw passes it over and the flagged
# review decides. A flag from anyone seated on the case does not count.
[ -n "$FLAG" ] && { BITAID_WALLET=w $BIN/bitaid-node --role arbitrator --name hunter $P --tiers 99 --flag-after $FLAG --review-price 25000 --offer-window 8 --exit-after 600 >$L/hunter.out 2>$L/hunter.log & PIDS="$PIDS $!"; }
# RIVAL_FLAG=1 (with FLAG): a second hunter flags the same case at the same moment, its budget whole
# too. The first on chain funds the review; the other's comes back whole
[ -n "$FLAG" ] && [ -n "$RIVAL_FLAG" ] && { BITAID_WALLET=w $BIN/bitaid-node --role arbitrator --name rival $P --tiers 99 --flag-after $FLAG --review-price 25000 --offer-window 8 --exit-after 600 >$L/rival.out 2>$L/rival.log & PIDS="$PIDS $!"; }
# NEXT_FLAG=S (with FLAG): two more hunters try to flag the case from S seconds after it is final, until the
# first flag's review ends with a unanimous preliminary clearance. Whoever pays first opens a new review.
# (Two, since the first review may have drawn one of them, and a reviewer cannot flag the case it sat on)
[ -n "$FLAG" ] && [ -n "$NEXT_FLAG" ] && for i in 1 2; do BITAID_WALLET=w $BIN/bitaid-node --role arbitrator --name next$i $P --tiers 99 --flag-after $NEXT_FLAG --flag-again --review-price 25000 --offer-window 8 --exit-after 900 >$L/next$i.out 2>$L/next$i.log & PIDS="$PIDS $!"; done
# LATE_ARBS=N (with LATE_AFTER=seconds): N more arbitrators join that long after the start, on no
# tier, so a flagged review waiting in a network below the floor can resume when it grows
[ -n "$LATE_ARBS" ] && ( sleep ${LATE_AFTER:-200}; for j in $(seq 1 $LATE_ARBS); do BITAID_WALLET=w $BIN/bitaid-node --role arbitrator --name late$j $P --tiers 99 --review-price 25000 --offer-window 8 --exit-after 600 >$L/late$j.out 2>$L/late$j.log & echo $! >> $L/late.pids; done; wait ) & PIDS="$PIDS $!"
sleep 2
COMMON="$P --mine --archivists ${ARCHIVISTS:-1} --settle-wait ${SETTLE_WAIT:-600}"
R3APPEAL="--appeal --greedy"; [ -n "$CHALLENGE" ] && R3APPEAL=""
[ -n "$MISCONDUCT" ] && R3APPEAL="--fault 1:misconduct:0"
[ -n "$Q4_PROTECTED" ] && R3APPEAL=""
# DOUBLE=1: r3 posts the case on the fee market too. The posting first on the chain opens the tier and
# pays the panel; the other party stands down and the pool lets its escrow go, whole (§10.6)
[ -n "$DOUBLE" ] && R3APPEAL="$R3APPEAL --escalate"
# WITHHOLD=1 (with DOUBLE): whichever party's posting opens tier 1 never publishes the draw; the other,
# having posted too, must carry it from the same block and pay it from its own posting (issue #39)
[ -n "$WITHHOLD" ] && R3APPEAL="$R3APPEAL --withhold-draw"
# NOAPPEAL=1: a captured tier 1 stands; with REVIEW_PCT=100 the staged review must catch it
[ -n "$NOAPPEAL" ] && R3APPEAL=""
R1APPEAL="--appeal"; [ "$CHALLENGE" = bad ] && R1APPEAL=""
[ -n "$Q4_PROTECTED" ] && R1APPEAL=""
# STALLAPPEAL=1 (with CAPTURE and CHALLENGE): r1-liar, favoured by the captured tier 1, opens tier 2
# itself and never draws it; the dissenter, appealing too, must carry the tier from its draw block
[ -n "$STALLAPPEAL" ] && R1APPEAL="$R1APPEAL --stall-appeal"
# OMIT=1: r1-liar, escalating, posts a tier commitment that leaves one seat's reveal out; the commitment
# counting every reveal stands all the same (§10.4)
[ -n "$OMIT" ] && R1APPEAL="$R1APPEAL --omit-reveal"
# STUFF=n: r1-liar first posts n cases that do not exist on the fee market, each with its escrow. A
# posting counts only for a case whose incident transaction the pool co-signed, so none of them holds
# a place in the queue.
[ -n "$STUFF" ] && R1APPEAL="$R1APPEAL --stuff $STUFF"
[ -n "$WITHHOLD" ] && R1APPEAL="$R1APPEAL --withhold-draw"
# CASES=2: the same network takes a second case (with CAPTURE, the same pair captures it again: a
# second confirmed overturn costs them their entry bonds, §12)
for c in $(seq 1 ${CASES:-1}); do
[ $c -gt 1 ] && for f in caller r1 r3; do mv $L/$f.out $L/$f.$((c-1)).out; done
[ $c -gt 1 ] && { for w in caller r1 r3; do for i in 1 2 3; do $CLI -rpcwallet=w sendtoaddress $($CLI -rpcwallet=$w getnewaddress) 3 >/dev/null; done; done; mine1; }
# HOSTILE=1: an outsider with coins and a link forges what the chain's records might seem to allow: a
# posting for the real case before its parties', an incident record and posting for an invented case,
# tier records no panel made, an empty anchor and checkpoint, a seat offer on no bond, an escalation
# that is not a party's. The case must be heard as if none of it existed.
[ -n "$HOSTILE" ] && [ $c = 1 ] && { BITAID_TEST_FAULT= BITAID_TEST_Q4= BITAID_WALLET=w $BIN/bitaid-node --role hostile --name hostile $P --wait 900 > $L/hostile.out 2>$L/hostile.log & HP="$!"; }
BITAID_TEST_FAULT= BITAID_TEST_Q4= BITAID_WALLET=r3 $BIN/bitaid-node --role responder --name r3 $COMMON --act I --claim I --others D $R3APPEAL --offer-window 8 --broadcast > $L/r3.out 2>$L/r3.log & RP="$!"
# LOSE_VOTES=1: r1-liar receives the votes of tier 1 and none of tier 2's, though it learns that tier 2 is
# recorded. It has to read them from the archive
# POST_LATE=1: r1 agrees with the others, then asks for the first panel just after the window. The pool cannot
# be sure at once that it is late: it reads the archive, and pays out on the ballots some blocks later
R1CLAIM="--claim I --others D --escalate $R1APPEAL"; [ -n "$POST_LATE" ] && R1CLAIM="--claim D --others I --post-late"
BITAID_TEST_LOSE=${LOSE_VOTES:+verdict-reveal+3} BITAID_TEST_FAULT= BITAID_TEST_Q4= BITAID_WALLET=r1 $BIN/bitaid-node --role responder --name r1-liar $COMMON --act D $R1CLAIM --offer-window 8 --accept-delay-ms 300 > $L/r1.out 2>$L/r1.log & RP="$RP $!"
sleep 2
# (the window to appeal is ten blocks of two seconds: with six, the losing side's appeal was sometimes
# anchored one block late. DISPUTE_BLOCKS=3 makes it late on purpose: the first ruling must be paid out)
BITAID_WALLET=caller $BIN/bitaid-node --role caller --name caller $COMMON --window ${WINDOW:-6} --dispute-blocks ${DISPUTE_BLOCKS:-10} --alert-delay 4 --commit-blocks ${COMMIT_BLOCKS:-30} --reveal-blocks ${REVEAL_BLOCKS:-6} ${REVIEW_PCT:+--review-pct $REVIEW_PCT} ${ARB_FEE:+--arb-fee $ARB_FEE} > $L/caller.out 2>$L/caller.log
for p in $RP; do wait $p; done
# §10.2-10.3: every seated arbitrator waits for the case's review draw and, if passed over, releases its
# units with the pool's co-signature; give them time before stopping the network
for i in $(seq 1 ${RELEASE_WAIT:-90}); do
  n=0; for f in $(grep -l "case unit" $L/arb*.log 2>/dev/null); do grep -q "passed over\|staged review cleared\|staged review confirmed" ${f%.log}.out || n=$((n+1)); done
  [ $n = 0 ] && break; sleep 2
done
# with a review, wait for it to settle before the next case
[ -n "$REVIEW_PCT" ] && for i in $(seq 1 ${REVIEW_WAIT:-300}); do [ $(grep -c "cleared the verdict\|seizure distributed\|passed it over\|verdict stands" $L/archivist.out 2>/dev/null) -ge $c ] && break; sleep 2; done
done
# EXPECT="a|b#2|...": the exact outcomes this run must show (substrings in the nodes' output); "#N"
# asks for N distinct lines (two seized bonds: two moves, not one seen twice). The run waits for all
# of them and fails if any is missing, instead of passing on the absence of FAIL
seen() { p="${1%#*}"; want=1; [ "$p" != "$1" ] && want="${1##*#}"; got=$(grep -hF -- "$p" $L/*.out 2>/dev/null | sed 's/^\[[^]]*\] *//' | sort -u | wc -l); [ "$got" -ge "$want" ]; }
expect_all() { [ -z "$EXPECT" ] && return 1; echo "$EXPECT" | tr '|' '\n' | while IFS= read -r pat; do seen "$pat" || exit 1; done; }
[ -n "$FLAG" ] && for i in $(seq 1 ${FLAG_WAIT:-400}); do
  if [ -n "$EXPECT" ]; then expect_all && break; else grep -q "seizure distributed\|cleared the verdict\|FAIL" $L/archivist.out 2>/dev/null && break; fi
  grep -q "FAIL" $L/archivist.out 2>/dev/null && break; sleep 2
done
sleep 20
grep -h "review\|FAIL" $L/archivist.out
grep -h "review\|unit of\|FAIL" $L/arb*.out | sort | uniq -c | tee arb_release.txt
# AUDIT=1: two fresh nodes read every arbitrator's record, one from its links, one from the chain and
# the archivist's logs alone; the two must agree (with HOSTILE, past the outsider's tier records)
if [ -n "$AUDIT" ]; then
  BITAID_WALLET=w $BIN/bitaid-node --role audit --name audit-links $P --links > $L/audit-links.out 2>$L/audit-links.log
  BITAID_WALLET=w $BIN/bitaid-node --role audit --name audit-archive $P > $L/audit-archive.out 2>$L/audit-archive.log
  ra=$(grep '^record' $L/audit-links.out | sort | sha256sum); rb=$(grep '^record' $L/audit-archive.out | sort | sha256sum)
  if [ "$ra" = "$rb" ] && grep -q '^record momentum' $L/audit-archive.out && ! grep -q FAIL $L/audit-links.out $L/audit-archive.out; then
    { echo "[PASS] audit the record read from the archivist's logs alone equals the record read from the links"; echo "[audit] 1 passed, 0 failed"; } > $L/audit.out
  else
    { echo "[FAIL] audit the record read from the archivist's logs differs from the record read from the links, or a case went unread"; echo "[audit] 0 passed, 1 failed"; } > $L/audit.out
  fi
  grep -h "PASS\|FAIL" $L/audit-links.out $L/audit-archive.out
fi
# EXPECT_MOVES="Preferred:2": that many distinct seized entry bonds (by outpoint) moved through that
# door, each move read from the chain: its transaction confirmed, and the door the node read from
# its witness (one bond's move cannot stand in for two)
moves_ok() {
  door="${1%%:*}"; want="${1##*:}"
  grep -h "^\[PASS\].*seized entry bond .* confirmed on chain in .* through the $door door" $L/*.out 2>/dev/null \
    | sed 's/.*seized entry bond \([0-9a-f]*:[0-9]*\) confirmed on chain in \([0-9a-f]*\) .*/\1 \2/' | sort -u > $L/moves.$door
  ok=0
  while read -r op tx; do
    c=$($CLI getrawtransaction "$tx" 1 2>/dev/null | grep -o '"confirmations": *[0-9]*' | grep -o '[0-9]*$')
    [ "${c:-0}" -gt 0 ] && ok=$((ok + 1))
  done < $L/moves.$door
  ops=$(cut -d' ' -f1 $L/moves.$door | sort -u | wc -l)
  [ "$ops" -ge "$want" ] && [ "$ok" -ge "$want" ]
}
if [ -n "$EXPECT_MOVES" ]; then
  if moves_ok "$EXPECT_MOVES"; then { echo "[PASS] moves $EXPECT_MOVES: distinct bonds, each move confirmed on chain"; echo "[moves] 1 passed, 0 failed"; } > $L/moves.out
  else { echo "[FAIL] moves expected $EXPECT_MOVES; seen: $(tr '\n' ';' < $L/moves.${EXPECT_MOVES%%:*})"; echo "[moves] 0 passed, 1 failed"; } > $L/moves.out; fi
fi
if [ -n "$EXPECT" ]; then
  miss=$(echo "$EXPECT" | tr '|' '\n' | while IFS= read -r pat; do seen "$pat" || echo "$pat"; done)
  if [ -n "$miss" ]; then { echo "$miss" | sed 's/^/[FAIL] expect expected outcome never shown: /'; echo "[expect] 0 passed, 1 failed"; } > $L/expect.out
  else { echo "[PASS] expect every expected outcome shown: $EXPECT"; echo "[expect] 1 passed, 0 failed"; } > $L/expect.out; fi
fi
kill $PIDS 2>/dev/null
[ -f $L/late.pids ] && kill $(cat $L/late.pids) 2>/dev/null
[ "$CHALLENGE" = bad ] && CHALLENGER=4
[ -n "$CHALLENGE" ] && for i in $(seq 1 150); do grep -q "passed" $L/arb${CHALLENGER:-1}.out 2>/dev/null && break; sleep 2; done
[ -n "$HOSTILE" ] && { for i in $(seq 1 60); do grep -q "passed" $L/hostile.out 2>/dev/null && break; sleep 2; done; kill $HP 2>/dev/null; }
cat $L/caller.out $L/r1.out $L/r3.out $L/arb${CHALLENGER:-1}.out $([ -n "$EXPECT" ] && echo $L/expect.out) $([ -n "$EXPECT_MOVES" ] && echo $L/moves.out) $([ -n "$HOSTILE" ] && echo $L/hostile.out) $([ -n "$AUDIT" ] && echo $L/audit.out) | tee arb_result.txt
grep -h "FAIL" $L/*.out >/dev/null && exit 1 || exit 0
