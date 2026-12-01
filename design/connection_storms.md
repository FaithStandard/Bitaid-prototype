# Open design note: connection storms before a stake is proven

Status: gap identified 2026-11-20, not designed or built. To be designed.

## The gap

A Core opens every incoming link with a challenge; the peer must prove a stake on chain (an unspent
output committing its link key) before it is sent anything. That prices every identity once it is
connected. It does not price the moment before: a stranger that has not yet shown a stake.

What a stranger can already do (and not do) before its proof:

- it receives nothing, and what it sends is dropped;
- after 10 s without a proof its slot can go to the next newcomer;
- it can never push out a link that has proved its stake, not even one that only listens.

So a storm cannot cut off peers that are already connected. What it can still do:

- keep the Core's free incoming slots (64) filled with unproven strangers, recycling every 10 s;
- make the Core pay for every attempt: handshakes, challenges, and over Tor the onion service's
  circuit work for each connection, the most expensive part.

The cost falls on honest nodes connecting during the storm: a new phone joining, or a responder whose
link dropped and is reconnecting (both devices dropped and rejoined links in the 2026-11-19 runs). In
an emergency, being locked out for the length of an attack is a real cost, and no stake can prevent
it, because no stake has been shown yet.

## Proposed direction

Proof of work at the connection attempt, adaptive, only under load. Not per message: the honest
sender is often a phone on battery in an emergency while an attacker can rent hardware, so per-message
work handicaps the weakest honest device most and adds latency when it matters.

Tor already offers this for onion services (since 0.4.8): a proof-of-work defense at the introduction
step, before the connection reaches the node's program. Off until the service is under load; then
clients solve a small puzzle, and those that did more work are served first. One line in the Core's
torrc: `HiddenServicePoWDefensesEnabled 1`. No protocol change.

Resulting layers:

1. Tor's adaptive puzzle on connection attempts, under attack only.
2. The coin stake per identity once connected.
3. Cut and ban for abuse, which makes an abuser start over at both layers.

## Gap found in review (2026-11-22): a staked eclipse

Tor's puzzle and the 10 s proof window only protect the moment before a stake is shown. Once proven,
a link is never evicted, and stakes are never slashed. An attacker holding 32 stakes (2 links each,
64 incoming slots) can fill a Core with idle proven links and lock out every newcomer and every node
reconnecting, for 32 × the stake in recoverable capital (0.0064 BTC at 20,000 sats). Directions:

- when full, evict the proven link that has carried the least useful traffic for the longest, so idle
  stakes buy no lasting seat;
- reserve some slots for links proven by protocol outputs (a bond, an escrow) over bare link stakes;
- the Core's own stake price (above) rises when its slots stay full of idle links.

Weighed 2026-11-22, not built. Evicting the idlest link is wrong as stated: an honest phone waiting for
an alert is idle too, by design, and would be the first evicted, at the moment it matters. Directions
kept: (1) callers and responders hold links to several Cores (design/alert_fast_path.md §2), so an
attacker must buy out every one of them, and the cost multiplies by the number of Cores; (2) each Core
prices its own stake and raises it while its slots stay full, so a lasting eclipse costs more over time;
(3) slots reserved for links proven by protocol outputs (bonds, escrows), which an attacker cannot mint
without putting real stake at risk in cases. Eviction, if any, should pick among bare link stakes only,
at random, never by idleness.

### Slots by tier (proposed by FaithStandard, 2026-11-22)

A Core sorts incoming links by what their stake shows, and gives each tier its own share of the slots,
so a crowd in one tier can never take the slots of another:

| Tier | Stake proven | Guaranteed slots of 64 |
| --- | --- | --- |
| Protocol | an output the protocol itself recognises: a responder's, arbitrator's or archivist's bond, a caller's funding output, an insurer's buffer, a Core's relay stake | 56 |
| Link | a bare link stake (20,000 sats today), nothing else | 4 |
| Open | proof still pending (the 10 s window) | 4 |

Who holds a bare link stake: outsiders who only read, such as an auditor replaying the record (the
prototype's audit node), a researcher, a journalist, someone checking the protocol before joining.
Rare, and none of them in a hurry; evidence itself is fetched from the archivists, not through a
Core's link slots, so even a police request for a case's footage does not sit here. Four slots keep
the door open for independent checking, which is part of the protocol's security, without letting
them weigh on the relays.

The guarantees are floors, not fences: a slot no one in its tier is using may be lent to another
tier, so that nothing sits idle on a quiet Core, and lending only flows down: a protocol link
reclaims a lent slot by closing a lower-tier link holding it above that tier's floor, never the
reverse. Within a tier, a full tier refuses newcomers or replaces one of its own links at random. A watcher who only wants to look in gets one of the few link slots, and a
thousand watchers' stakes still keep only those four: the responders, callers and arbitrators keep
theirs. To crowd the protocol tier, an attacker must post real bonds that the chain shows to be bonds,
two links per bond, each bond at risk in cases if used, and at 0.1 BTC per arbitrator bond 24 of them
cost 2.4 BTC per Core, multiplied by every Core the victims also link to.

Why tiers and not ranking by stake size: if a larger stake could displace a smaller one, a rich
attacker would push out the honest by outbidding them, which is the attack again, bought with capital
that is returned. Size decides the tier, never the order inside it.

Questions for the design:
- Privacy: proving a link with a role's bond tells the Core which bond is behind that link, so it
  learns which responder is listening through it (over Tor it still never learns where). A
  responder's key could sign a link key for the epoch, with the bond's scoped key, so the Core learns
  "a bonded responder" without the bond being reused in the clear; or the Core learns it and is bound
  not to tell (weaker).
- How a phone with no bond yet (a new caller before funding) enters: through the link tier, as today.
- The shares, per Core, set by each Core within limits the specification gives.

## Questions for the design

- Is Tor's defense enough, or should the Core's own handshake also carry a puzzle (for Cores reached
  outside Tor, or for clients whose Tor lacks the feature)?
- Effort parameters and how a phone on battery fares under an attack (measure).
- Whether the 64-slot cap and the 10 s proof window should adapt under load too.

## Related: the size of the link stake

The specification's figures (20,000 sats for a link that receives, 1,000,000 for a relaying Core)
may be more than spam deterrence needs, and any fixed number of sats drifts with bitcoin's price over
decades. Not indexed to dollars (that needs a price oracle, a trusted party). Options:

- each Core sets its own price: the specification gives a default, a Core that asks too much gets no
  peers, one that asks too little gets spammed and raises it; the protocol fixes only the floor (a
  coin worth spending, a chain fact);
- or a default tied to the fee market: a multiple of what it costs to create and spend a coin at
  recent fee rates, since the cost of minting identities is what deters a swarm.

Most users already hold a protocol output (a caller's escrow, a responder's or arbitrator's bond)
that counts as their stake, so the link stake mostly falls on strangers and observers.
