# BLE Mesh Envelope Fallback (Post-M4 Design Note)

**Status:** Deferred until core M4 Android app (Tor/gossip, PR #48, PR #49) is field-tested on real phones.  
**Scope:** Transport fallback only — zero changes to Bitaid wire messages, custody, or UI.

## 1. Problem & Applicability

BLE mesh is **not** a replacement for Tor/gossip dispatch, voice radio, or anti-jamming comms (a 2.4 GHz jammer defeats BLE, Wi-Fi, and civilian drones simultaneously; UHF/VHF walkies survive it). It solves three narrow, high-value on-scene failures:

1. **Dead zones on scene** (parking garages, concrete stairwells, basements, rural shadows) or **localized cell blackouts/congestion** (riots, disasters) once units are already within 10–50 m (or 100–200 m over 2–3 phone hops).
2. **Walkie / radio net bootstrap between strangers:** the coordinator's scene-directory packet (UHF/VHF frequency, CTCSS/DCS tone, DMR slot, AES key) is ~100–150 bytes. One BLE hop delivers it to another firm's phone in a zero-signal basement so units can immediately switch to real radios.
3. **Life-safety calls & store-and-forward:** few-byte signed tactical calls (`HOLD`, `CLEAR`, `CHALLENGE`, `BANG`, `TASER`, `SHOTS`) and `Msg::Release` can hop from a dead-zone responder to a nearby unit's phone that still has cell/Tor signal, or buffer until someone exits the dead zone.

## 2. Why In-App BLE Transport (Not External Bitchat App)

Do **not** shell out to the standalone Bitchat app via hashtag rooms:
- **OPSEC / ACL leak:** public/hashtag rooms expose scene traffic to any nearby BLE scanner (including aggressors) and bypass `scene_key` / `UnitMember` isolation.
- **Lost provenance:** messages in an external app are not BIP340-signed by the responder's Bitaid key, lack per-device acks, and do not hash into the case's BCAEN transcript for arbitration.
- **UX failure under stress:** switching apps and typing room tags/passwords during an emergency fails in practice.

Instead, borrow **only** the open-source BLE mesh transport patterns from Bitchat (e.g. `bitchat-android` — dual advertising/GATT store-and-forward, TTL/dedup ring buffer, MTU chunking, Android OEM scan-throttling workarounds) as a ~300–500 line Kotlin transport module inside the Bitaid Android app, or port/reference its BLE service layer directly under its permissive license (Unlicense / public domain — verify license header at implementation time).

## 3. Architecture

- **Payload:** raw, already-signed, already-encrypted Bitaid `Envelope` CBOR bytes (`SceneEvent`, `CoordPost`, `UnitMember`, `Release`, `CallerUpdate`, scene directory `dir`).
  - Nearby BLE sniffers see only opaque ChaCha20-Poly1305 ciphertext + a truncated 4-byte case tag.
  - Every received envelope is injected into the same `Node` message pipeline (`n.history` + `ChannelRateLimiter` + `UnitMemberRegistry` + BCAEN transcript hash).
- **Transport rules:**
  - **Active only during an active case** (en-route / standby / caller-active); disabled when idle or off-duty to save battery and avoid passive BLE tracking.
  - **Priority queue:** `SceneCall::is_priority()` (`HOLD`, `CHALLENGE`, `SHOTS`, `BANG`, `TASER`) and `dir` (walkie bootstrap) preempt normal text posts.
  - **Bounded flooding:** 3-hop TTL max, 32-byte `sha256(envelope)` dedup cache (last 512 packets), max packet payload 512 bytes (drops voice clips — BLE carries short packets only).
  - **Opportunistic bridge:** any phone that has both BLE peers and an active Tor/gossip link bridges verified, rate-limited case envelopes between BLE and the case links automatically.
  - **Permissions:** `BLUETOOTH_SCAN` (`neverForLocation`), `BLUETOOTH_ADVERTISE`, `BLUETOOTH_CONNECT` requested as an optional item on `PermissionsStepScreen` ("Offline dead-zone relay").

## 4. Implementation Checklist (Post-M4)

1. Add `BleMeshTransport.kt` in `android/app/src/main/java/com/bitaid/app/` (GATT server + scanner + TTL dedup + priority queue, referencing Bitchat's Android BLE layer for OEM quirks).
2. Add two JNI entry points in `crates/bitaid-jni/src/lib.rs`:
   - `injectBleEnvelope(bytes: ByteArray)` -> pushes verified `Envelope` into `Node`'s incoming queue.
   - Outgoing callback `onBleBroadcast(caseTag: ByteArray, bytes: ByteArray, priority: Boolean)` triggered by `send_case` for eligible small messages (`<= 512 B`).
3. Field-test two Android phones in airplane mode (Bluetooth ON) exchanging `HOLD`, `CHALLENGE`, `dir`, and `CoordPost`, then verify the bridging phone forwards buffered envelopes to the Core/archivist once signal returns.
