# Design note: the Bitaid Core app, and the three ways to run Bitaid

Status: brief for review by Neon, 2026-11-29. Agreed in outline with Albert; the decisions marked
**open** are for Neon to weigh in on first. Nothing here is to be built before the current phone fixes
(round 2: the caller light client, the SOS countdown, the duty state, the map) are merged.

## Why

Today `PC_20_APP_RUN.bat` and the pairing QR do the Core's job by hand: start bitcoind and the Core,
make keys, print the pairing details. A real user needs an app that sets all of this up and leads them
through funding their escrows or bond, without trusting the PC with their money.

## Three tiers (how a user runs Bitaid)

| Tier | Runs | Keeps | Checks itself | Answers come from | For |
|---|---|---|---|---|---|
| 1. Home node (recommended) | phone + a home device running Bitaid Core and a **pruned Bitcoin node started from assumeutxo** | headers on the phone; 10–20 GB on the home device | everything the light path checks, and the home node validates blocks | its own Core first; bonded workers only for the cross-check | anyone with a spare device (an old phone, a Pi, a PC) |
| 2. Phone only (fallback) | the phone, as a light client of **bonded Bitaid workers** | headers only (a few MB) | proof of work on headers, Merkle proofs, the Core-key or worker signature over each answer | several bonded workers, cross-checked | casual callers with no second device; **automatically**, anyone whose home node is unreachable (a power cut, unplugged) |
| 3. Full node | phone + a Core with a **full** Bitcoin node | the whole chain | every block and transaction | its own node | professionals and the workers who serve tier 2 |

Why tier 1 is the default: the caller's emergency path barely touches the chain (the escrow is
confirmed at setup; raising the alert is a signed message; responders check the funding through their
own Cores), so a home node does not make the alert faster. What it gives is privacy (no worker learns
which transactions you care about), availability (no dependence on workers being online), less load on
the workers, and simpler trust. The two-source cross-check before signing stays in every tier: even your
own Core can hide a newer block.

## Tier 1: the pruned home node

- **First sync with assumeutxo:** Bitcoin Core loads a UTXO snapshot whose hash is compiled into the
  release (`m_assumeutxo_data`), so the node is usable in hours and validates the history in the
  background. Trust sits where it already sits, in the Bitcoin Core release. **Archivists can host the
  snapshot file** (a few GB) as one more mirror: Core rejects a file whose hash doesn't match, so a bad
  mirror costs only a download. Bonded attestors cannot bless a snapshot at a height Core doesn't know,
  and we don't try.
- **Pruning and old proofs:** the Core answers proofs from the blocks it keeps. When a proof needs a
  block pruned away, in order:
  1. `getblockfrompeer <hash> <peer>` (Bitcoin Core ≥ 24): fetch that one block from an ordinary P2P
     peer, answer, let it be pruned again. No third party; peers see only a block request.
  2. Only if that fails: a **public Electrum server** over Tor (prefer onion addresses; rotate among
     several), `blockchain.transaction.get` + `blockchain.transaction.get_merkle`. The answer is checked
     against our own headers like any other, so the server is a source, never trusted.
     - only on a miss (a few times a year per user), one transaction per request, never address or
       scripthash subscriptions, cached forever (buried proofs don't change), a hard rate limit (a few
       an hour) with backoff on refusals.
- **Measure first:** how often a real case needs a block older than the prune depth (bonds and escrows
  can be months old). **Open:** the prune size to default to (`prune=10000` vs more).

## Tier 2: the phone-only light client

The §7.2 light path, with bonded workers in place of the user's own Core:
- **Sources:** archivists with labor score, arbitrators, other bonded workers: Sybil costs a bond.
  Choose them from different bond holders. The same `LightAsk` / `LightAnswer`, `covers`, records cursor.
- **The starting block:** instead of the QR's anchor, several independent bonded workers each sign the
  retarget block they see; the phone starts only if all agree, and refuses on any disagreement. To
  mislead it, every chosen attestor must collude **and** mine a fake proof-of-work chain from that block;
  a lie leaves a signed contradiction that convicts them later.
- **Signing gate:** unchanged: verified proofs plus ≥ 2 independent sources agreeing on the tip and the
  outputs.
- **Fallback from tier 1:** when the home Core is unreachable for N minutes, the phone switches to this
  mode for reads (credible), keeps the gate for signing, shows "Home node unreachable: using the
  network", and goes back when its Core answers. **Open:** N, and whether signing waits for the home
  Core or accepts tier-2 verification.

## The Core app

- **Shape:** a background service plus a page in the browser on the home network (localhost or LAN,
  with a pairing code), not a desktop GUI. One package for: Windows (installer, WSL or native), Linux,
  Umbrel / Start9 app stores, and **Android (a recycled phone as the home device)**.
- **What it does, in setup order:**
  1. installs and starts bitcoind (pruned, assumeutxo snapshot), Bitaid Core and its Tor onion;
  2. creates the keys: the seed and its 2-of-2 split between Core and phone (`design/key_derivation.md`,
     still waiting on Q2/Q3);
  3. pairs the phone: the QR on its page (as `app_light_qr.png` does now; test chains only for the
     wallet line, never mainnet);
  4. funds the caller's escrow or the responder's bond (below);
  5. a dashboard: synced or not, phone linked, onion reachable, escrows and bonds, logs, updates.

## Funding with the address checked on two screens

The escrow is one output spendable only with the caller's key **and** the oracle pool's FROST key (one
key on chain), no key path, a timeout path back to the caller, the offer's terms committed in the
template. The flow:
1. The caller chooses the offer (deposit, bounty, outcome reward) on the phone or the Core page.
2. The Core builds the funding PSBT from the caller's key, the pool's key and the template, and shows
   the escrow address.
3. **The phone derives the same address on its own** from the same three inputs and shows it; the user
   compares (at least the first and last characters). A compromised PC that swaps in its own address
   gets a mismatch, and the phone, which holds the other half of the 2-of-2, does not sign.
4. **The pool's key is pinned in the app** and checked against a published fingerprint, never taken
   from the PC alone; otherwise a compromised PC could present a "pool" it controls.
5. The phone confirms; the Core broadcasts; the app shows "Network confirms"; the pool co-signs; ready.

A responder's bond: the same, one output, the address checked on both devices.

## The home device as a recycled phone

- Steady state is light: pruned bitcoind with `dbcache=300`, `maxmempool=100` is ~0.5–1 GB RAM and a few
  seconds of CPU per block; the Core is tens of MB. Data ~7–8 GB a month on Wi-Fi; keep normal relay
  (not `blocksonly`: the Core needs unconfirmed transactions to check an alert's funding early);
  `maxuploadtarget` keeps upload modest.
- Minimum: 64-bit (arm64), 4 GB RAM, 64 GB storage or microSD for the chain, Android 10+.
- **Power and network:** runs for hours on its battery in a power cut; **a SIM with mobile data as a
  fallback** keeps it reachable when the router dies with the power (the onion address doesn't change).
- **Battery safety:** the app tells the user to set the phone's ~80% charge limit and keep it
  ventilated; a battery held at 100% for months swells.
- **Android:** a foreground service, battery optimisation off, restart after updates.
- **It is a physical target:** hide it. A Core alone cannot move money (2-of-2 with the phone; the pool
  signs only by the verdict), but while it is down the phone falls back to tier 2.
- **Backups:** the seed is the backup of every key. Bitaid's working state (pre-signed sets, open
  cases) is backed up encrypted to the SD card and off the device; a card inside the phone is lost with
  the phone.

## For Neon

Please review before anything is built. In particular:
- the tier-2 attested starting block: how many attestors, chosen how (by bond, labor score, role),
  and what the phone does when it can't find enough;
- the fallback switch from tier 1 to tier 2, and whether signing may proceed on tier-2 verification;
- the prune default, and whether `getblockfrompeer` is reliable enough to make the Electrum step rare;
- the Core app's packaging targets, in order (I'd start with Windows + Android, since that is what
  Albert has).

Test chains only until the keys and the pool key pinning are reviewed.

## Decisions after Neon's review (2026-11-29)

Neon's review (`handoff/to-claude/2026-11-29-core-app-review.md`) is accepted; it replaces the parts
above where they differ.

- **Tier 2's starting block is pinned in the signed app release**, not attested by workers: a fresh
  phone cannot check an attestor's bond before it has headers, so worker attestation was circular. The
  release pins a recent retarget `(height, hash)` (the same trust boundary as the binary and Bitcoin
  Core's `m_assumeutxo_data`); the phone syncs headers from there, then checks workers' bonds against
  its own chain.
- **Tier 2 quorum:** `k = 5` distinct bond holders for routine reads, `k = 8` for absence and anything
  that signs (spec §7.2), on separate Tor circuits, failing closed to "unknown". Stratified, one per
  bond: 4–5 archivists weighted by labor score, 1–2 aged arbitrators or pool members behind a tight
  stranger ask budget (never the sole source), the rest tenured arbitrators or Cores. One honest node
  among the 8 catches the rest by signed contradiction.
- **Tier 2 is served on its own stateless port** (one request, one answer, close; its own connection cap
  and ask budget), never on the 64-slot bonded gossip port, so a query flood can't take a worker's
  bonded links.
- **Fallback from tier 1:** reads switch to tier 2 after 30–60 s (two failed asks to the home Core).
  Emergency signing (a caller's pre-signing, the incident) may proceed on a full tier-2 quorum of 8 with
  no contradictions; routine wallet actions (funding, bond top-up, reclaim) wait for the home Core or an
  explicit override. **Unreachable and distrusted are different:** a home Core that served a bad proof
  stays distrusted and signing stays blocked; the fallback never bypasses a distrusted Core.
- **Pruning:** the Core **caches the raw transaction and Merkle proof (~1 KB) of every watched output
  and anchor record as soon as it confirms**, while the block is still there; buried proofs don't change.
  Defaults `prune=20000` on a PC or Pi, `prune=10000` on a recycled phone (10 GB is about 34 days of
  mainnet; escrows and bonds live longer, hence the cache). `getblockfrompeer` (needs a `NODE_NETWORK`
  peer; fetches a whole block for one proof) stays fallback 1, for a stranger's bond older than our
  watch; Tor-only Electrum stays fallback 2.
- **Recycled phone:** keep `chainstate/` on internal flash (LevelDB's random writes wear out cheap
  microSD cards); microSD only for `blocks/` and encrypted backups. Many Android 10–12 phones have no
  built-in charge limit: then a smart plug on a cycle (e.g. 2 h on, 4 h off), and a ventilated,
  non-flammable spot, never wrapped or sealed.
- **Keys pinned in the release:** the pool's FROST co-signing key and its attestation key, with a hard
  warning on any change.
- **Packaging order:** Windows and Android first, with a Linux binary and Dockerfile alongside (which
  gives Umbrel and Start9 almost for free).
