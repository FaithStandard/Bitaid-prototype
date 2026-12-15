# Private asset records: core library notes (`bitaid-core::registry`)

This module implements Specification §5.1.1 (PRs #71 and #72): signed record framing, the BAAR v1
registry batch, the direct Bitcoin proof and the OpenTimestamps reader. It is pure and offline. The
wallet and app (keys, encryption, HPKE grants, storage, calendar submission over Tor) are later work.

## Choices the Specification leaves open (PROVISIONAL)
Change these only together with the test vectors.

- **Length-delimited fields.** Each field is a Bitcoin CompactSize length followed by its bytes,
  fixed-size fields included. Non-minimal lengths are rejected, so one body has one serialization.
- **Signed record.** `domain || body || BIP340 signature`.
  - `domain` is the ASCII `bitaid-asset-TYPE-v1`.
  - The key signs `SHA256(domain || body)`.
  - A record checked under any other type's domain is rejected.
- **Manifest body:**
  - fields: `version`, `item x-only key`, `salt`, `acquisition` (1 receipt, 2 bill of sale,
    3 signed transfer, 4 prior possession only), `mark` (1 serial, 2 distinguishing marks), and the
    attachment count (u32 LE);
  - then, per attachment sorted by file ID: `file_id`, `role`, `commitment`;
  - duplicate file IDs are rejected.
- **File commitment:** `SHA256("bitaid-asset-file-v1" || file_id || role || salt || SHA256(bytes))`,
  variable fields length-delimited.
- **Hashes:** all tags are plain `SHA256(ASCII tag || data)`, as the Specification writes them, not
  BIP340 tagged hashes.

## Fixed by the Specification, implemented as written
- **Batch:**
  - leaf tags per type (item, transfer, release, history, summary);
  - nodes `SHA256("bitaid-asset-node-v1" || left || right)`;
  - an odd final node promoted unchanged;
  - a single leaf is its own root;
  - the path is checked against the batch size, so an extra or missing sibling fails.
- **Payload:** `BAAR || 0x01 || root`, 37 bytes.
- **Direct proof:**
  - the OP_RETURN carries exactly the 37 bytes in one push;
  - the transaction ID is recomputed;
  - the branch length is fixed by the transaction count;
  - the header Merkle root is bytes 36..68, compared without reversal;
  - 64-byte transactions are refused, because of their ambiguity with inner Merkle nodes.
- **OpenTimestamps profile:**
  - magic, version 1, SHA-256 file hash equal to `SHA256(payload)`;
  - operations SHA-256, append and prepend only;
  - limits: 64 KiB file, 4,096-byte operands and results, 128 operations per path, 512 per tree,
    16 terminals;
  - trailing bytes reject the whole file;
  - pending and unknown attestations are skipped;
  - a Bitcoin attestation whose header is outside the local range is reported as unverifiable, never
    assumed;
  - no network access.
- **Credit:** prior-record credit needs six confirmations counting the inclusion block
  (`prior_credit`).

## Checked against real proofs (local run, files not committed)
The example proofs of `opentimestamps-client` were run through `ots::parse`:
- **Accepted:**
  - a 2025 calendar proof (Bitcoin block 912,095, 40 operations);
  - the pending-only, two-calendar, Merkle and unknown-notary examples.
- **Rejected by the profile:**
  - older proofs using RIPEMD-160 (`0x03`; around 2016);
  - Keccak (`0x67`; an Ethereum notary);
  - a SHA-1 file hash.

Today's calendars emit only SHA-256, append and prepend. If one ever returns RIPEMD-160 again, its
proofs would be rejected; the wallet should then fall back to another calendar or a direct anchor, as
§5.1.1 already allows.

## Test vectors
- `tools/make_ots_vectors.py` is an independent OTS writer using only the Python standard library.
  It produces `crates/bitaid-core/tests/ots_vectors.json`:
  - a proof with Bitcoin, pending and Litecoin branches, plus a header made to match;
  - seven malformed files.
- `crates/bitaid-core/tests/registry.rs` checks both routes against those vectors and a synthetic
  block for the direct route.
- Not yet: interoperability with the reference OTS client. Running the downloaded reference library
  was not permitted in this session; Neon's tests can add it.
