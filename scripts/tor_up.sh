#!/bin/sh
# Starts this device's own Tor (separate from any system Tor) with an onion service for the given
# local ports, and prints the onion address.  sh scripts/tor_up.sh 7700 7480 18443:38332
# (PORT:LOCAL publishes a local port under another number)
# Tor's SOCKS port for outgoing onion connections is TOR_SOCKS (default 9160).
D=$HOME/bitaid-tor; S=${TOR_SOCKS:-9160}
# NO_TOR=1: a dry run on one machine without Tor (services reached at 127.0.0.1)
if [ -n "$NO_TOR" ]; then echo "TOR_READY (dry run, no Tor)"; [ $# -gt 0 ] && echo "ONION=127.0.0.1"; exit 0; fi
command -v tor >/dev/null || { [ -n "$PREFIX" ] && pkg install -y tor; }
command -v tor >/dev/null || { echo "TOR_NOT_INSTALLED"; exit 1; }
mkdir -p $D/hs $D/data; chmod 700 $D/hs
{
  echo "SocksPort $S"; echo "DataDirectory $D/data"; echo "Log notice file $D/tor.log"; echo "RunAsDaemon 1"
  if [ $# -gt 0 ]; then echo "HiddenServiceDir $D/hs"; for p in "$@"; do echo "HiddenServicePort ${p%%:*} 127.0.0.1:${p##*:}"; done; fi
} > $D/torrc
# up to 3 tries of 2.5 min: a bootstrap that stalls (often at "10% conn_done", a slow first relay) is
# restarted with a fresh choice of relays rather than failing the whole run
for try in 1 2 3; do
  pkill -f "tor -f $D/torrc" 2>/dev/null; sleep 1
  # a fresh log: an old "Bootstrapped 100" from the last run must not count as this one ready
  : > $D/tor.log
  tor -f $D/torrc >/dev/null 2>&1
  for i in $(seq 1 75); do grep -q "Bootstrapped 100" $D/tor.log 2>/dev/null && break; sleep 2; done
  grep -q "Bootstrapped 100" $D/tor.log && break
  echo "tor: not connected after 2.5 min (try $try of 3): $(grep -o 'Bootstrapped [0-9]*%[^"]*' $D/tor.log | tail -1)"
done
grep -q "Bootstrapped 100" $D/tor.log || { echo "TOR_NOT_BOOTSTRAPPED"; tail -5 $D/tor.log; echo "Check the PC's internet connection and that its clock is right, then run this again."; exit 1; }
[ $# -gt 0 ] && for i in $(seq 1 30); do [ -s $D/hs/hostname ] && break; sleep 1; done
echo "TOR_READY socks 127.0.0.1:$S"
[ -s $D/hs/hostname ] && echo "ONION=$(cat $D/hs/hostname)"
exit 0
