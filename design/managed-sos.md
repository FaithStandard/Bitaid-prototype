# Managed SOS with independent activation

Design proposal and offline experiment. No live authority changes. Baseline is [v6 §4](https://github.com/FaithStandard/BitAid-whitepaper/blob/9918720e4726a77fb852a82dc363cd20e21e6d51/ai/bitaid_v6_specification.md#L359) and [prototype 41ea97c](https://github.com/FaithStandard/Bitaid-prototype/tree/41ea97c8372fbbbcb89d0135500f2ff1e93573b9).

A customer buys protection privately, pairs a phone once and presses SOS. The insurer runs Core, provides funds and remains responsible for false calls. The customer needs no wallet, Bitcoin payment, stake, node, incoming listener or relay duties. The phone must still control a secret and have an independent way out. If the insurer controls the only device software, key or route, it can suppress the press before anyone else sees it.

**First product decision** — keep screened alarms and automatic SOS separate. Under §4 an operator may dismiss a sensor alarm. Even a perfect receipt for that alarm gives no authority to open an escrow. Offer a separate manual button for which the insurer explicitly agrees in advance to issue an alert on a valid press. Both routes can then carry the same authority immediately. Nobody has to prove an omission or wait for a timeout.

## What changes

| Stage | Existing rule | Proposed addition |
| --- | --- | --- |
| Enrollment | [§3](https://github.com/FaithStandard/BitAid-whitepaper/blob/9918720e4726a77fb852a82dc363cd20e21e6d51/ai/bitaid_v6_specification.md#L164) permits withdrawal when idle. A signed registration fixes economic terms. | Reserve a specific funding output A for one grant, including when idle. Enforce the reservation at every signing and admission path. |
| Publication | [§7.1](https://github.com/FaithStandard/BitAid-whitepaper/blob/9918720e4726a77fb852a82dc363cd20e21e6d51/ai/bitaid_v6_specification.md#L557) limits network access. The legacy alert checker requires the registered sender. | Bonded gateways carry a versioned proof of delegated activation. Anyone with the proof can forward it unchanged. |
| Response | [§3.6](https://github.com/FaithStandard/BitAid-whitepaper/blob/9918720e4726a77fb852a82dc363cd20e21e6d51/ai/bitaid_v6_specification.md#L248) witnesses signed applications after an alert. | Feed one validated alert into that process. Authorize private place delivery from the enrolled device. |
| Settlement | [§3.6](https://github.com/FaithStandard/BitAid-whitepaper/blob/9918720e4726a77fb852a82dc363cd20e21e6d51/ai/bitaid_v6_specification.md#L293) limits unsigned cases to A. | Preserve those limits. No relay vote, additional payout path or power to set destinations. |

A voucher alone leaves a gap. The insurer could sign it, withdraw the next day and leave the customer holding a valid signature over an empty promise. The first engineering priority is enforcing the reservation.

## Pair once

1. The phone generates a fresh device key per grant. A pairing exchange authenticates the provider, registers the public key and supplies the insurer onion address plus independent gateways. Allow the client to choose and refresh gateways independently. Keep the private key on the device. A QR copied by another person must confer no activation power.
2. The insurer funds A with the unsigned-case exit already available under [B.1](https://github.com/FaithStandard/BitAid-whitepaper/blob/9918720e4726a77fb852a82dc363cd20e21e6d51/ai/bitaid_v6_specification.md#L1723). Its identity signs the registration and its wallet signs a separate automatic-dispatch grant binding the exact registration, device key, chain, mode, version and half-open validity interval. The registration commits to A, the scoped key, terms and pool. The device can trigger once and deliver location. It cannot change prices, sign a transaction, withdraw, cancel a case or issue grants.
3. Before reporting readiness, anchor the reservation commitment and make the required records independently retrievable even if the insurer disappears. Cache the signed package on the phone for retransmission. Publish no subscriber directory, permanent customer identifier, payment details or home address. An incident archive alone supplies no pre-call reservation rule.
4. Verify A, the canonical draw, capacity, prior withdrawal authorizations, conflicting spends, history completeness and fallback margin. Reject overlapping grants, earlier conflicting authorizations and incompatible registrations. Require the whole advertised service window to fit before the exit cutoff. Renew in advance. Recheck at activation and before departure.

Use the same durable state for withdrawal, re-lock, substitution, ordinary alerts and managed alerts. While reserved, refuse conflicting use even by the insurer. Persist each transition before releasing a signature that could affect A. Permit early release only with agreed independent customer authorization, for example a separately held recovery credential. A stolen phone must not release A. Define lost-device suspension and replacement before deployment. An accepted case survives subsequent expiry or revocation. After expiry allow for pending admissible events and replay reconciliation before releasing unused funds. Never override a confirmed spend or the absolute wallet fallback. Review every existing spend path before claiming the current script suffices.

**Cost** — one independently assured concurrent call needs one available slot. The fixture reserves 1,000,000 sats split into 100,000 deposit, 600,000 outcome reward and 300,000 bounty. A thousand simultaneous guarantees at that size tie up 10 BTC before pool limits. Sharing one slot across customers sells contingent availability. Show that distinction at purchase. [§3.6](https://github.com/FaithStandard/BitAid-whitepaper/blob/9918720e4726a77fb852a82dc363cd20e21e6d51/ai/bitaid_v6_specification.md#L311) also caps each exit at a quarter of the smallest qualifying group's entry bonds and aggregate live exposure at those bonds. Its provisional fallback margin exceeds 60 days for up to five seats.

## Press once

- Persist one signed request before sending. Bind the grant digest, random nonce, routing cell, salted exact-place commitment, evidence commitment and short validity window. Use the same request for retries over parallel outbound Tor sessions to the insurer and independent gateways. Derive the case ID from grant and nonce. Never generate a fresh case on a network retry.
- Use prepaid, rate-limited service endpoints. The gateway bears the network link cost and signs its forwarding envelope. The own-Core pairing exemption does not automatically cover a foreign insurer. Require a protocol decision on admission and costs before deploying. Forward only to the appropriate geographic audience.
- Verify both signatures, registration and reservation independently of the carrier. Keep the insurer as economic caller throughout ranking, draw and settlement. Give the new envelope its own validation branch. Preserve the legacy sender check in [case.rs](../crates/bitaid-node/src/case.rs). Never synthesize an insurer signature. A cooperative insurer uses the identical delegated case.
- For production bind a recent reference height inside the signed request, obtain fresh heads over independent connections and enforce [§7.2](https://github.com/FaithStandard/BitAid-whitepaper/blob/9918720e4726a77fb852a82dc363cd20e21e6d51/ai/bitaid_v6_specification.md#L590) at admission, including its two-block tolerance. Specify a maximum request lifetime separately from policy expiry. Reprocess historical events at their admission context. A gateway cannot refresh a stale press. On missing or contradictory state show uncertainty.
- Apply §7.2 chain precedence, invalidations before postings before alerts, then event hash within kind. Order by the canonical inner event independent of gateway wrapping. Duplicate requests collapse. Different requests for A compete for one slot, including different payloads with the same case ID. Persist the winner, replay after reorganizations and flag conflicts to responders. Local arrival order provides only provisional status.

A signed acknowledgment establishes what that signer attested to receiving. Anchoring bounds when the record existed. Neither proves a real emergency, insurer intent or an eligible responder. Missing acknowledgment can mean an outage. Preserve signed conflicting statements for audit. Never punish silence alone. Keep precise location out of public receipts.

## Get help to the right place

The roster is unknown at press time. Keep a short outbound session or poll for signed accepts and eligibility proofs through either route. Independently validate the recipient under the existing disclosure rules, then seal the coordinates and salt to that responder. Bind the case, recipient and enrolled sender. Check the opening against the commitment and cell. Today's [roles.rs](../crates/bitaid-node/src/roles.rs) expects the caller as sender. Extend it only for a validated grant. Reconcile the prototype's resolution 9 with the specification's routing grid before interoperability tests.

If the phone dies after sending only the commitment and the insurer is down, a responder may have only a coarse cell. Test that failure explicitly. A separate opt-in location custodian would introduce another privacy dependency. Leave it out of the first version.

Show distinct facts in plain language. “Sent”, “gateway acknowledged”, “funding verified”, “responder accepted” and “location received” each need separate evidence. Identify who verified funding. A phone relying on gateway reports lacks the independent checks of the [§7.2 header client](https://github.com/FaithStandard/BitAid-whitepaper/blob/9918720e4726a77fb852a82dc363cd20e21e6d51/ai/bitaid_v6_specification.md#L599). Show stale or missing confirmation and keep other emergency calling options accessible. Never imply that help is coming from an acknowledgment alone.

## When the insurer disappears

If it cooperates, use the normal incident signing process, including any authorized backup. Otherwise the verified alert starts ordinary applications. Only eligible responders committing their own bonds can qualify. Follow [§3.6](https://github.com/FaithStandard/BitAid-whitepaper/blob/9918720e4726a77fb852a82dc363cd20e21e6d51/ai/bitaid_v6_specification.md#L260) for anchored witness lists, roster, signing deadline, claims, adjudication and terminal recording. A gateway receipt cannot substitute for an AcceptWitness. Missing lists are distinct from an empty roster. Without the required majority within 144 blocks the exit cannot proceed. No eligible seats returns A under the specified rules. An unavailable signing route may leave settlement pending.

The insurer has two possible economic roles. Its own caller funds in A are available under the unsigned exit. Separate insurer cover and signing commission are excluded. A caller-side signature is needed for additional cover. Keep the oracle restricted to checking the authorized record and signing the prescribed terminal transaction. A bare press never orders payment.

## Experiment and release gates

Run `cargo test --locked -p bitaid-node --lib -- replay_checks managed_sos --nocapture`. The [test module](../crates/bitaid-node/src/managed_sos.rs) uses regtest fixtures, existing registration checks and a separate BIP340 authentication key. It checks consent, request tampering, funding, expiry, duplicate delivery, conflicting requests and a private location round trip. The key choice reuses a library and requires no customer wallet.

The supplied view assumes a complete replay, exclusive reservation and an exit eligibility flag. It does not derive them. The book is in memory. The fixture checks expiry only, uses a fixed test salt and preselects a recipient. It neither validates a real roster nor sends a packet or spends funds.

| Order | Work | Evidence required to proceed |
| --- | --- | --- |
| 1 | Specify reservation events, authority, recovery, release delay and all spend paths in §§3–4, 7 and B.1. | Two nodes replay opposite arrival orders identically. Test prior signed withdrawals, idle withdrawal attempts, ordinary alerts, double grants, crash recovery, expiry boundaries and reorgs. Stop if A can be reassigned. |
| 2 | Add versioned wire validation and durable replay behind a regtest gate. | Reject stale, cross-network, altered and unauthorized requests. Verify a silent insurer and two carriers produce one case. Legacy checks remain unchanged. |
| 3 | Connect a real regtest draw and [stall_live.rs](../crates/bitaid-node/src/stall_live.rs). | Drop insurer before publication and again after acceptance. Exercise cooperative settlement, unsigned claim, no seats, missing quorum and no claim. Verify every output and exclude double settlement and extra insurer funds. |
| 4 | Build the walletless client and two independently operated gateways. | Measure cold and warm Tor median and p95 to acknowledgment, acceptance and place delivery. Kill each route and the phone in turn. Test unauthorized location requests, lost devices and misleading readiness reports. |

Keep automatic dispatch experimental until these gates pass. Screened dispatch remains available under its existing terms.
