#!/bin/sh
# Block producer for a custom signet: one block every BLOCK seconds (default 20) to a fresh address of
# wallet w, with real proof of work. Nodes never mine on such a chain; they wait for these blocks.
#   CLI="bitcoin-cli -signet -signetchallenge=51 ..." BLOCK=20 sh scripts/block_producer.sh
A=$($CLI -rpcwallet=w getnewaddress)
while true; do
  # HOLD=<file>: no block while that file exists (a test holding an unconfirmed transaction)
  if [ -n "$HOLD" ] && [ -e "$HOLD" ]; then sleep 0.5; continue; fi
  t0=$(date +%s)
  if $CLI generatetoaddress 1 $A 1000000000 >/dev/null 2>"${TMPDIR:-/tmp}/bp_err.$$"; then
    dt=$(( $(date +%s) - t0 ))
    # a slow block is the first sign the chain is getting too hard (see net_pc.sh, signet reset)
    [ "$dt" -gt 10 ] && echo "$(date +%T) block $($CLI getblockcount) took ${dt} s"
  else
    echo "$(date +%T) generatetoaddress failed: $(head -c 300 "${TMPDIR:-/tmp}/bp_err.$$")"
  fi
  sleep ${BLOCK:-20}
done
