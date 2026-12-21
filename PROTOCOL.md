# offroom v2.2.1 Protocol Specification

**Status:** implementation reference for the single-file app in [`index.html`](./index.html).  
**Date:** 2026-12-21  
**Normative source:** the DOM-free `OFFROOM CORE` block between `/* === OFFROOM CORE START === */` and `/* === OFFROOM CORE END === */` in `index.html`, plus the application wiring that follows it. The automated suite in [`tests/crypto-and-protocol.test.mjs`](./tests/crypto-and-protocol.test.mjs) extracts that block verbatim from the shipped file and checks the labels, lengths, and state transitions below.

This is an engineering specification, not a third-party standard or certification. See [`THREAT_MODEL.md`](./THREAT_MODEL.md) for guarantees, assumptions, and residual risks.

## Application feedback UI (v2.2.1)

Transient action feedback is rendered through the single global `#toast` status element. The element is fixed at the bottom center, respects `safe-area-inset-bottom`, and is positioned above the chat composer by the existing `body.mode-chat` class. Repeated messages replace the current text and reset one timeout. Clipboard success messages are shown only after the browser Clipboard API or the fallback reports success; failures use the same toast. In-stream peer chat and Presence notices remain in the message stream.

---

## 1. Conventions and constants

- Hex strings are lowercase unless stated otherwise. Raw byte lengths are exact.
- `||` means byte concatenation. Integers in headers are unsigned 32-bit big-endian (`uint32 BE`).
- JSON is UTF-8. Outbound wire payloads are serialized with `JSON.stringify`; inbound JSON is parsed with the hardened parser in §5.5.
- Base64url uses the URL-safe alphabet without `=` padding and must be canonical (re-encoding decoded bytes must reproduce the input exactly).
- `HKDF(ikm, salt, info, L)` means HKDF-SHA-256 producing `L` bytes; `AES-256-GCM(key, nonce, plaintext, aad)` uses a 12-byte nonce and a 16-byte tag.

| Constant | Value | Meaning |
|---|---:|---|
| `WIRE_BYTES` | 2178 | Exact decoded wire packet size |
| `WIRE_CHARS` | 2904 | Exact unpadded base64url packet size (2178 / 3 × 4) |
| `PACKET_SIZE` | 2048 | Padded body plaintext size |
| `HEADER_PLAINTEXT_BYTES` | 74 | Header plaintext before AEAD |
| `HEADER_CIPHERTEXT_BYTES` | 90 | Header ciphertext + GCM tag (74 + 16) |
| `BODY_CIPHERTEXT_BYTES` | 2064 | Body ciphertext + GCM tag (2048 + 16) |
| `MAX_SKIPPED_KEYS` | 64 | Newest skipped message keys retained |
| `MAX_RATCHET_JUMP` | 256 | Maximum chain steps skipped in one receive |
| `MAX_MESSAGE_BYTES` | 1900 | Maximum UTF-8 bytes of `MSG.text` |
| `MAX_MESSAGE_SKEW_MS` | 600000 | Allowed `MSG.ts` clock skew (±10 min) |
| `MAX_EVENT_SKEW_SECONDS` | 120 | Allowed relay event `created_at` skew (seconds) |
| `SEEN_MAX_AGE_MS` | 300000 | Expiry for seen events/nonces and skipped keys (5 min) |
| `MAX_SEEN_CACHE` | 4096 | Capacity of seen-event/nonce caches |
| `MAX_OUTBOX` | 25 | Queued messages waiting for key confirmation |
| `MAX_INCOMING_BACKLOG` | 64 | Queued inbound events awaiting serialized processing |
| `MAX_RELAY_FRAME_CHARS` | 65536 | Maximum accepted raw relay WebSocket frame length |
| `MAX_RATE_BUCKETS` | 512 | LRU capacity for per-peer rate buckets |
| `SCHNORR_VERIFY_BUDGET` | 40 | Global Schnorr verifications per second |
| `PRE_VERIFY_EVENT_BUDGET` | 240 | Global pre-verification event budget per 10 seconds |
| `HEARTBEAT_MIN_MS` / `MAX_MS` | 12000 / 18000 | Randomized heartbeat interval |
| `COVER_MIN_MS` / `MAX_MS` | 7000 / 15000 | Randomized cover-traffic interval |
| `SESSION_CHANNEL_GRACE_MS` | 10000 | Bootstrap-subscription grace after confirmation |
| `PEER_OFFLINE_TIMEOUT_MS` | 45000 | Inactivity before `Peer offline` |
| `CORE_RELAY_COUNT` / `MAX_ACTIVE_RELAYS` | 3 / 6 | Initial core relays / maximum active relays |
| `RELAY_ROTATION_FAILURES` | 3 | Pre-open WebSocket failures before relay slot rotation |
| Handshake nonce | 32 hex / 16 bytes | Fresh per room |
| Session ID | 16 hex / 8 bytes | Fresh random per peer per room |
| Relay identity | 64 hex / 32 bytes | secp256k1 x-only BIP-340 public key |
| ECDH public key | 130 hex / 65 bytes | Uncompressed P-256 point (`0x04 || X || Y`) |

---

## 2. Cryptographic primitives

| Purpose | Primitive | Implementation |
|---|---|---|
| Room token / secret | 32 random bytes, base64url token | `crypto.getRandomValues` |
| Handshake and ratchet ECDH | ECDH P-256, 256-bit shared secret | WebCrypto; private keys generated **non-extractable** (`extractable=false`) |
| Key derivation | HKDF-SHA-256 | WebCrypto for all session, bootstrap, header, chain, message, cover, channel, and SAS keys |
| Packet encryption | AES-256-GCM, 12-byte nonce, 16-byte tag, additional authenticated data | WebCrypto |
| Relay envelope ID | SHA-256 | Pure-JS implementation in the core block, KAT-tested against FIPS 180-4 / NIST and Node |
| Relay envelope signature | BIP-340 Schnorr over secp256k1 (x-only pubkeys, 64-byte signatures) | Pure-JS variable-time BigInt affine implementation in the core block, KAT-tested against official vectors 0–14 |

The core block also contains pure-JS `hmacSha256` and `hkdfSha256` reference implementations used by the test suite as known-answer and cross-implementation checks; production key derivation calls `webCryptoHkdf`. Pure-JS BIP-340 is used only to sign and verify public Nostr envelope events. Its field/scalar arithmetic and affine elliptic-curve point operations (`pointAdd`, `pointMul`, `modInv`) use JavaScript `BigInt`; they are **variable-time, not constant-time**, and are not implemented in Jacobian/projective coordinates. See [`THREAT_MODEL.md`](./THREAT_MODEL.md).

### 2.1 Relay signing key and signature randomness

Each room entry generates an independent per-room secp256k1 signing key from 32 CSPRNG bytes (reduced modulo the curve order; zero is mapped to 1). Its x-only public key is `relayPubHex`, the event `pubkey` and the `senderRelayPubHex` bound into every AES-GCM AAD. The key is discarded and zeroized on room destroy; it is never persisted.

`schnorrSign(msgHash32, privBytes32[, aux32])` follows BIP-340:

- Production callers omit `aux32`. The implementation computes `aux = SHA-256(privBytes32 || msgHash32 || fresh32)` where `fresh32` is 32 bytes from the CSPRNG. This guarantees fresh signing randomness even if the message or key were ever repeated.
- The optional third parameter is an explicit 32-byte `aux_rand`, used **only** by the test suite to replay the official BIP-340 test vectors deterministically.
- Temporary byte buffers (hash input, nonce inputs, aux state, tagged-hash buffers) are zeroized in `finally` paths where ownership is local. JavaScript `BigInt` temporaries and the 64-byte signature output cannot be zeroized in place.

---

## 3. Identities, transcript, and key schedule

### 3.1 Room token

A room token is exactly **43 canonical base64url characters** decoding to **32 non-zero bytes** (the 256-bit `roomSecret`). Sixteen-byte tokens (22 or 24 characters), non-canonical encodings (non-zero trailing bits), zero secrets, and wrong lengths are rejected before any room state is touched. The token lives only in the URL fragment (`#<token>`), is never sent to the server, and is removed with `history.replaceState` after room entry or on wipe. `Copy Link` reconstructs the same token from RAM.

### 3.2 Bootstrap keys and rendezvous channel

At room entry, from `roomSecret` alone:

```text
bootstrap header key  = HKDF(ikm=roomSecret, salt="offroom-salt-v2", info="offroom-hdr-bootstrap-v2",  L=32)
bootstrap body key    = HKDF(ikm=roomSecret, salt="offroom-salt-v2", info="offroom-bootstrap-body-v2", L=32)
bootstrapChannelBytes = HKDF(ikm=roomSecret, salt="offroom-salt-v2", info="offroom-channel-v2",       L=32)
bootstrapChannelHex   = hex(bootstrapChannelBytes)
```

`bootstrapChannelHex` is the 64-hex Nostr `#p` tag used for initial discovery. Anyone holding the token can derive it and read bootstrap-mode envelopes (`HELLO`, `HELLO_ACK`, `LOCKED`), but bootstrap mode never carries chat messages.

### 3.3 Handshake identities

Each peer also generates:

- one ephemeral P-256 ECDH key pair (`ecdhPubHex`, 65-byte uncompressed point hex);
- one random 8-byte `sessionId` (16 lowercase hex);
- one random secp256k1 relay signing key (`relayPubHex`, 64 hex);
- one fresh 16-byte handshake nonce (`nonce`, 32 hex) reused across `HELLO` retries until lock/close.

### 3.4 Canonical transcript hash

For two peers with ECDH public hexes `ecdhA`, `ecdhB`, relay public hexes `relayA`, `relayB`, and session IDs `sidA`, `sidB`:

```text
transcriptHash = SHA-256(
  UTF8("offroom-transcript-v2|") ||
  roomSecret ||
  sort(ecdhA, ecdhB)[0] || sort(ecdhA, ecdhB)[1] ||
  sort(relayA, relayB)[0] || sort(relayA, relayB)[1] ||
  sort(sidA, sidB)[0] || sort(sidA, sidB)[1]
)
```

Each pair is sorted lexicographically ascending by its lowercase hex string. The fields have fixed lengths, so the concatenation is unambiguous. All six identity values plus the room secret are bound into the transcript.

The role bit is `localIsA = (localEcPubHex < peerEcPubHex)`. It is derived only from the two ECDH public hexes and agrees on both peers.

### 3.5 Session key derivation

Inputs: `roomSecret` (32 bytes), ECDH shared secret `ecdhShared` (32 bytes), and `transcriptHash` (32 bytes). All derivations use the same HKDF salt `transcriptHash` unless noted:

```text
rootKey              = HKDF(ikm = roomSecret || ecdhShared, salt=transcriptHash, info="offroom-root-v2",              L=32)
chainA2B             = HKDF(ikm = rootKey,                  salt=transcriptHash, info="offroom-chain-a2b-v2",          L=32)
chainB2A             = HKDF(ikm = rootKey,                  salt=transcriptHash, info="offroom-chain-b2a-v2",          L=32)
hdrA2B0              = HKDF(ikm = rootKey,                  salt=transcriptHash, info="offroom-hdr-a2b-v2",            L=32)
hdrA2B1              = HKDF(ikm = rootKey,                  salt=transcriptHash, info="offroom-hdr-a2b-next-v2",       L=32)
hdrB2A0              = HKDF(ikm = rootKey,                  salt=transcriptHash, info="offroom-hdr-b2a-v2",            L=32)
hdrB2A1              = HKDF(ikm = rootKey,                  salt=transcriptHash, info="offroom-hdr-b2a-next-v2",       L=32)
sessionChannelBytes  = HKDF(ikm = rootKey,                  salt=transcriptHash, info="offroom-session-channel-v2",    L=32)
sessionChannelHex    = hex(sessionChannelBytes)
coverHeaderKey       = HKDF(ikm = rootKey,                  salt=transcriptHash, info="offroom-hdr-cover-v2",          L=32)
coverBodyKey         = HKDF(ikm = rootKey,                  salt=transcriptHash, info="offroom-cover-body-v2",         L=32)
safetyCodeRaw        = HKDF(ikm = rootKey,                  salt=transcriptHash, info="offroom-sas-v2",                L=8)
```

Peer A (`localIsA === true`) uses:

- send chain `chainA2B`, receive chain `chainB2A`;
- send header `hdrA2B0`, next send header `hdrA2B1`;
- receive header `hdrB2A0`, next receive header `hdrB2A1`.

Peer B mirrors each direction.

#### Safety Code

`safetyCodeRaw` (8 bytes) is rendered as 16 uppercase hex characters grouped in fours:

```text
XXXX-XXXX-XXXX-XXXX
```

It is a **64-bit** code derived from the initial `rootKey` and the full transcript. Both peers compute the same value only if they agree on the room secret, both ephemeral ECDH public keys, both relay signing public keys, both session IDs, and the same ECDH shared secret. It is displayed only after ratchet key confirmation succeeds, is click-to-copy, and is formatted to fit a 360 px viewport. It is a comparison aid, not an authentication protocol; see `THREAT_MODEL.md`.

#### Session channel

`sessionChannelHex` is derived from the ratchet root key and transcript, so a passive observer who does not know the ephemeral ECDH shared secret cannot link it to the bootstrap channel. All post-confirmation ratchet packets and cover packets use this channel as the Nostr `#p` tag and as the first AAD field.

---

## 4. Uniform wire format

Every packet is exactly **2178 bytes**, encoded as exactly **2904 unpadded base64url characters**. There is one wire shape for bootstrap, ratchet, and cover traffic.

### 4.1 Wire layout (2178 bytes)

| Offset | Length | Field | Contents |
|---:|---:|---|---|
| 0 | 12 | `hdrNonce` | CSPRNG AES-GCM nonce for the header |
| 12 | 90 | `headerCt` | AES-256-GCM ciphertext (74-byte header + 16-byte tag) |
| 102 | 12 | `bodyNonce` | CSPRNG AES-GCM nonce for the body |
| 114 | 2064 | `bodyCt` | AES-256-GCM ciphertext (2048-byte padded body + 16-byte tag) |

`12 + 90 + 12 + 2064 = 2178` bytes; `2178 / 3 × 4 = 2904` base64url characters. Parsers reject any other byte length, any other string length, non-canonical base64url, and padding characters.

### 4.2 Header plaintext (74 bytes)

| Offset | Length | Mode `0x00` bootstrap | Mode `0x01` ratchet | Mode `0x02` cover |
|---:|---:|---|---|---|
| 0 | 1 | `0x00` | `0x01` | `0x02` |
| 1 | 65 | CSPRNG filler | `dhPubRaw` (uncompressed P-256 point, validated) | CSPRNG filler |
| 66 | 4 | CSPRNG filler | `pn` (uint32 BE) | CSPRNG filler |
| 70 | 4 | CSPRNG filler | `n` (uint32 BE) | CSPRNG filler |

Filler bytes are random for modes `0x00` and `0x02`, so the encrypted header is uniformly sized and opaque. For modes `0x00` and `0x02`, the parsed header returns `{mode, dhPubHex:"", pn:0, n:0}`. For mode `0x01`, `parseHeaderPlain` validates the P-256 point (length 65, `0x04`, coordinates in `[1, p−1]`, on curve) and rejects any other mode or length.

### 4.3 Header encryption and AAD

```text
headerCt = AES-256-GCM(
  key        = header key for the mode/direction,
  nonce      = hdrNonce (12 random bytes),
  plaintext  = 74-byte header plaintext,
  aad        = UTF8("offroom-hdr-v2|" + channelHex + "|" + senderRelayPubHex)
)
```

### 4.4 Body padding and encryption

The body plaintext is always 2048 bytes:

```text
byte 0..1   : L = JSON byte length, uint16 big-endian (1..2046)
byte 2..2+L-1 : UTF-8 JSON payload
remaining   : CSPRNG random filler
```

Before writing the JSON, the entire 2048-byte buffer is filled with CSPRNG bytes. The receiver reads `L`, rejects `L < 1` or `L > 2046`, decodes UTF-8 fatally, and runs the safe JSON parser on exactly those `L` bytes. In mode `0x02` cover traffic, the 2048-byte body plaintext is CSPRNG filler with no length prefix or JSON; `decryptCoverWire` checks the header mode and body AEAD tag only.

```text
bodyCt = AES-256-GCM(
  key        = bootstrap body key | message key | cover body key,
  nonce      = bodyNonce (12 random bytes),
  plaintext  = 2048-byte padded body,
  aad        = UTF8(
                 "offroom-body-v2|" + channelHex + "|" + senderRelayPubHex +
                 "|" + hdrNonceHex + "|" + headerCtHex
               )
)
```

The body AAD binds the channel, sender relay public key, and the exact encrypted header bytes. Header and body use independent random nonces.

### 4.5 Modes

| Mode | Header key | Body key | Channel | Payload | Advances ratchet? |
|---:|---|---|---|---|---|
| `0x00` bootstrap | `bootstrap header key` | `bootstrap body key` | `bootstrapChannelHex` | JSON packet (§5.4) | No |
| `0x01` ratchet | `sendHeaderKey` / `recvHeaderKey` / `nextRecvHeaderKey` / skipped header key | per-message chain key | `bootstrapChannelHex` before confirmation, then `sessionChannelHex` | JSON packet or presence packet (§5.4) | Yes |
| `0x02` cover | `coverHeaderKey` | `coverBodyKey` | `sessionChannelHex` | 2048 random bytes, no JSON; already encrypted body plaintext is random | No |

Bootstrap wire helpers accept only mode `0x00`; the ratchet `decrypt()` accepts only mode `0x01`; `decryptCoverWire` accepts only mode `0x02` on `sessionChannelHex`. On the bootstrap channel, `handleIncomingEvent` tries bootstrap decryption first and then ratchet decryption (so pre-confirmation `CONFIRM` and any early ratchet packets are accepted). The local cover scheduler may be enabled before confirmation, but actual mode `0x02` packets are emitted only after key confirmation and on the session channel by the app layer. Each device controls its own scheduler; the peer's Cover setting is not consulted.

A failed authentication or parse never mutates ratchet state or deletes a skipped key; the application's `NonceGuard` releases its nonce reservation so a later legitimate packet can still be processed.

---

## 5. Payload schemas and hardened parsing

### 5.1 Common field rules

- `t`: exact packet type string.
- `sid`: 16 lowercase hex; must differ from the receiver's own `sessionId`.
- `HELLO` / `HELLO_ACK`:
  - `pub`: 130 lowercase hex (65-byte P-256 public key);
  - `nonce`: 32 lowercase hex (16-byte handshake nonce);
  - `relayPub`: 64 lowercase hex (event signer public key).
- `HELLO_ACK` additionally has `targetSid` (16 hex); `replyNonce` (32 hex) is the only optional field in any packet schema.
- `LOCKED`: `targetSid` (16 hex).
- `CONFIRM`, `PING`, `BURN`: only `t` and `sid`; `TYPING` and `TYPING_STOP` also accept an optional positive safe-integer `seq` for backward compatibility.
- `MSG`: `text` (string, at least 1 character and at most 1900 UTF-8 bytes), `ts` (safe integer within ±600000 ms of the local clock), `ttl` (exact number `0`, `15`, or `30`).
- Any extra key, missing required key, wrong type, wrong length, uppercase hex, or wrong prototype-like field fails validation. All fields are required except `HELLO_ACK.replyNonce`.

### 5.2 Packet field allowlist

| Type | Allowed keys |
|---|---|
| `HELLO` | `t`, `sid`, `pub`, `nonce`, `relayPub` |
| `HELLO_ACK` | `t`, `sid`, `pub`, `nonce`, `targetSid`, `relayPub`, optional `replyNonce` |
| `LOCKED` | `t`, `sid`, `targetSid` |
| `CONFIRM` | `t`, `sid` |
| `PING` | `t`, `sid` |
| `TYPING` | `t`, `sid`, optional `seq` |
| `TYPING_STOP` | `t`, `sid`, optional `seq` |
| `MSG` | `t`, `sid`, `text`, `ts`, `ttl` |
| `BURN` | `t`, `sid` |

### 5.3 Presence packet

Presence is a separate encrypted ratchet-mode payload. New senders emit exactly three keys: `{ "type": "presence", "state": "away" | "active", "seq": positive-safe-integer }`. For backward compatibility, the validator also accepts the historical two-key form without `seq`. Sequenced packets are accepted only from the locked peer, after key confirmation, at most 12 per 10 s; the receiver rejects any `seq` less than or equal to the last accepted sequence and suppresses consecutive identical states. Once a sequenced packet has been observed, unsequenced legacy packets are ignored because they cannot be ordered safely. The sender and receiver maintain separate state; inbound notice deduplication never changes the sender's state machine.

Presence is an independent per-user send control (default off), not a mutual-opt-in feature. A device with Presence On sends its own encrypted focus/visibility state to the locked peer. The receiver renders valid notices regardless of its own Presence setting; that setting controls only its outbound Presence. A 220 ms debounce coalesces overlapping `visibilitychange`, `blur`, and `focus` events and reads the final settled document visibility/focus state when the timer expires. Only transitions are emitted, with a monotonically increasing per-session `seq`. `pageshow` and successful relay `onopen` events request a settled-state check. If all relay sockets are down, the Presence debounce machine is stopped and restarted on the next successful relay open. `pagehide` destroys and wipes the local room rather than attempting a final asynchronous Presence send. Off invalidates queued sends, detaches listeners, and cancels the debounce timer. If a ratchet encryption was already in progress at the instant of Off, that single packet is dispatched atomically rather than dropping a committed chain step and desynchronizing the session.

### 5.4 Safe JSON parser

`safeJsonParse(text, maxLength)`:

- rejects non-strings, empty strings, and strings longer than the supplied limit (2048 for packet bodies; 65536 for relay frames before parsing);
- rejects JSON `null` at the top level when a packet object is required;
- clones the parsed value into null-prototype objects;
- rejects keys `__proto__`, `prototype`, and `constructor` at any depth;
- rejects non-finite numbers;
- limits nesting depth to 12, arrays to 256 elements, and objects to 64 keys.

---

## 6. Relay envelope and event verification

Packets are published as NIP-01 events with kind **20420**:

```json
{
  "id": "<64 lowercase hex>",
  "pubkey": "<64 lowercase hex x-only secp256k1>",
  "created_at": 1800000000,
  "kind": 20420,
  "tags": [["p", "<64 lowercase hex channel>"]],
  "content": "<2904-char base64url wire>",
  "sig": "<128 lowercase hex BIP-340 signature>"
}
```

Event ID:

```text
id = hex(SHA-256(UTF8(JSON.stringify([0, pubkey, created_at, kind, tags, content]))))
sig = BIP-340-Schnorr(sign with per-room relay private key over the 32-byte id hash)
```

The relay subscription filter is `{"kinds":[20420],"#p":[channelHex]}` with a random subscription ID.

### 6.1 Validation order (`verifyRelayEventWithContext`)

Validation fails closed without throwing. Checks run in this order so cheap rejection happens before expensive signature verification:

1. `ev` is a non-array object; `id` is 64 hex, `pubkey` is 64 hex, `sig` is 128 hex.
2. `ev.kind === 20420`; `created_at` is a positive integer and within ±120 s of the current time (context `nowSec` for tests, local clock otherwise).
3. `ev.content` is a string of **exactly 2904 characters**.
4. `ev.tags` is an array of exactly one tag, that tag is exactly `["p", <64 hex>]`.
5. If `allowedChannels` is provided, the tag channel must be in that list (bootstrap channel while bootstrap is subscribed; session channel while session is subscribed).
6. If `selfRelayPubHex` is provided, events signed by our own relay key are rejected (ignores relay echoes and self-published events).
7. If `lockedPeerRelayPub` is set and `rejectOtherPubkeys` is true (session-channel events, or a confirmed session with bootstrap closed), any other signer is rejected before any budget is spent.
8. The global fixed-window pre-verification budget is charged: `rateLimiter.allow("in_event_preverify", "*", 240, 10000, true)` via `preVerifyEventRate()`.
9. The global fixed-window Schnorr budget is charged: `rateLimiter.allow("schnorr", "*", 40, 1000, true)`. Rejections above consume no budget; a 41st verification attempt in the same second is declined.
10. Recompute the event ID from the canonical serialization and compare with `ev.id`.
11. Verify the BIP-340 signature against the ID hash and `ev.pubkey`.

After verification, the application deduplicates by event ID and applies per-pubkey event rate limiting before decryption.

`handleIncomingEvent()` performs only cheap pre-checks (object shape, 64-hex event ID, seen-cache lookup, channel tag, allowed-channel subscription) and calls `verifyRelayEvent()`, which builds the session context and delegates to `verifyRelayEventWithContext()`. It does not charge the pre-verification budget itself. Because all free O(1) rejections in steps 1–7 run first, malformed, wrong-kind, bad-length, self-relay, and locked-filtered wrong-signer events consume neither the pre-verification budget nor the Schnorr budget. The pre-verification cap is deliberately global rather than keyed by `ev.pubkey`: that field is unauthenticated before Schnorr verification, so a per-pubkey pre-verify bucket would let an attacker spoof the legitimate peer's pubkey and exhaust the peer's allowance. Tradeoff: a global flood can still deny service for the window; the pre-verify cap, the 40/s Schnorr budget, and the post-verify per-peer bucket bound work and allow recovery after the window.

### 6.2 Relay refusal classification

Relay `OK` false or `NOTICE` text is passed through anchored patterns in `classifyRelayRefusal`:

- `auth`: `auth-required…` at the start, `auth:…`, a standalone `nip-42` token, or `restricted: auth…`;
- `kind20420`: `unsupported kind…` at the start, or a message mentioning `kind 20420` together with a refusal word (`not allowed`, `blocked`, `restricted`, `unsupported`, `rejected`, `banned`, `forbidden`, `disabled`).

These patterns are anchored so a benign word such as `author` or `kindness` does not mark a relay unhealthy. A classified refusal marks that relay unhealthy, detaches and closes its socket, and moves to a standby relay if under the active cap.

Relay socket failures are tracked per slot. Each socket's `onclose` and `onerror` share a one-shot `socketDownHandled` guard, so one socket can increment at most once even if both events fire. If the socket had never opened, the slot's `failures` count is incremented; the first successful `onopen` sets `hasOpened` and resets `failures` to `0`. When the count reaches `RELAY_ROTATION_FAILURES` (`3`), the slot is marked unhealthy and the next unused standby relay from the pinned 18-entry `RELAY_CANDIDATES` list is opened if a healthy standby exists (core candidates are preferred first). A socket that closes after having opened reconnects to the same slot with exponential backoff and does not count as a pre-open failure. A synchronous `new WebSocket()` throw still marks the slot unhealthy and rotates to a standby immediately. `countActiveRelays()` counts every slot with a reserved socket, including `CONNECTING`, so the six-connection cap holds while handshakes are in flight; only `WebSocket.OPEN` sockets are used for sending.

---

## 7. Session lifecycle, key confirmation, and channel migration

### 7.1 Room entry and bootstrap discovery

On create or join:

1. Validate/generate the 32-byte room secret; wipe the URL fragment with `history.replaceState`.
2. Generate ephemeral P-256 ECDH key pair (private key non-extractable), session ID, relay signing key, and handshake nonce.
3. Derive bootstrap header/body keys and `bootstrapChannelHex`.
4. Open up to six relay WebSockets: the first three pinned core relays plus standby relays until six active slots are reserved (or candidates are exhausted); the active cap counts `CONNECTING` sockets as well as `OPEN` ones. Also open a same-origin `BroadcastChannel("offroom_" + bootstrapChannelHex)` for local tab pairing.
5. Subscribe to the bootstrap channel with a fresh `subId` and broadcast `HELLO` in bootstrap mode (`0x00`) every 1600 ms until peer lock or bootstrap close.

`HELLO` payload: `{t:"HELLO", sid, pub, nonce, relayPub}`. The event signer `pubkey` must equal `relayPub`.

### 7.2 ACK-based peer locking

When a peer receives a valid `HELLO` (bootstrap mode):

- it stores the sender's `sid` and `nonce` as deferred candidate data;
- it responds with `HELLO_ACK` echoing the sender's `nonce` in `nonce`, setting `targetSid` to the sender's `sid`, and setting `replyNonce` to its own current `nonce` (when replying to an initial `HELLO`);
- a peer becomes locked to a candidate only when it receives a valid `HELLO_ACK` whose `targetSid` is its own `sid`, whose `nonce` equals its current pending `HELLO` nonce, and whose `relayPub` equals the event signer. `establishSession()` then locks `lockedPeerSid`, `lockedPeerPub` (ECDH public key), and `lockedPeerRelayPub` (relay signer), and computes the ratchet state from the handshake identities.

After locking, if the peer receives another valid `HELLO_ACK` from the same locked identity, the handshake completes; if it receives a conflicting `HELLO` or `HELLO_ACK`, it sends a targeted rate-limited `LOCKED` (`{t:"LOCKED", sid, targetSid}`) to that candidate. A candidate receiving a `LOCKED` with its own `targetSid` while unlocked immediately wipes its room. `HELLO_ACK` and `LOCKED` are still bootstrap-mode packets and are rate-limited.

Because both peers lock only on a validated ACK, a spoofed `HELLO` alone cannot lock or hijack a peer. The lexicographically lower session ID is not used for locking; ACK ordering and nonces decide. A third token holder arriving after a lock cannot displace the locked peer.

### 7.3 Key confirmation (HELLO_ACK does not mean connected)

Receiving a valid matching `HELLO_ACK` sets `handshakeAcked = true` and shows **`Verifying…`**. It never shows connected. At this point:

- the application announces the `CONFIRM` packet, encrypted with the ratchet in mode `0x01`, on the **bootstrap channel** (because `keyConfirmed` is still false);
- `CONFIRM` is `{t:"CONFIRM", sid}`;
- it retries approximately every 1.8–2.7 s up to 30 times while waiting for confirmation.

A peer transitions to connected **only** when it decrypts a valid ratchet-mode packet (`0x01`) from the locked peer on an allowed channel that passes schema validation with `sid === lockedPeerSid`, and whose type is one of **`CONFIRM`, `MSG`, or `PING`**, while `handshakeAcked` is true. `TYPING`, `BURN`, presence, bootstrap-mode packets, cover packets, and packets from non-locked signers cannot confirm the session.

On first valid confirmation (`confirmKeyFromPeer`):

1. Set `keyConfirmed = true` and call `ratchet.confirm()` (which schedules the first post-confirmation DH rotation for the lower-hex ECDH public key; see §8).
2. Set the status pill to **`Connected • E2EE`**.
3. Reveal the 64-bit Safety Code (click-to-copy).
4. If presence is enabled, broadcast encrypted presence.
5. Flush queued outbox messages through the ratchet.
6. Start or schedule bootstrap-subscription close (next section); start cover traffic if enabled.

Any valid peer ratchet `CONFIRM`/`PING` after confirmation refreshes peer liveness and rate-limits the packet type; duplicate confirmations are harmless.

During the bootstrap and grace window, `handleIncomingEvent()` first tries bootstrap decryption when on the bootstrap channel. If that fails and a ratchet exists, it calls `ratchet.decrypt()` only when no peer is locked yet or `ev.pubkey === lockedPeerRelayPub`. A non-locked signer therefore cannot reach or advance ratchet state even when bootstrap decryption fails, while the locked peer's bootstrap replies and ratchet-mode `CONFIRM` still decrypt during `Verifying…` and the 10 s grace window.

### 7.4 Channel migration and bootstrap grace

`subscribeSessionChannel()` is called as soon as `establishSession()` creates the ratchet, adding a second `REQ` subscription for `sessionChannelHex` with a fresh `sessionSubId`. The bootstrap subscription stays active alongside it briefly:

- Outgoing ratchet packets use `bootstrapChannelHex` while `keyConfirmed === false`, and switch to `sessionChannelHex` once `keyConfirmed === true`.
- Bootstrap-mode control traffic (`HELLO`, `HELLO_ACK`, `LOCKED`) stops once bootstrap closes.
- If confirmation arrives on the **session channel**, bootstrap closes immediately.
- If confirmation arrives on the bootstrap channel, a **10 s grace timer** (`SESSION_CHANNEL_GRACE_MS`) starts. Bootstrap closes at the first authenticated session-channel peer packet (ratchet, cover, or presence) or when the grace timer expires, whichever comes first.
- Closing sends `["CLOSE", subId]` to all open relays, clears the bootstrap grace timer, and sets `bootstrapClosed = true`. Bootstrap events are no longer accepted or sent. The session channel remains subscribed for the rest of the room.

The session channel uses the same wire format and AAD strings with `channelHex = sessionChannelHex`.

### 7.5 Liveness, heartbeat, and offline detection

- A randomized heartbeat runs every **12–18 s** while a room is active (`randomHeartbeatDelayMs`, with uniform-range test hooks).
- Depending on state it sends: `HELLO` (unlocked), `HELLO_ACK` (locked but no ACK yet), ratchet `CONFIRM` (ACKed but not confirmed), or ratchet `PING` (confirmed). Application `PING` is rate-limited to 12 per 10 s per peer on receipt.
- After confirmation, any valid ratchet packet from the locked peer refreshes `lastPeerSeen`. A periodic check (every 2 s) marks the peer **`Peer offline`** after **45 s** of inactivity. An incoming packet transitions back to `Connected • E2EE` and flushes the outbox if needed. Going offline does not destroy the room.
- Relay `onopen` schedules a 250 ms liveness send; visibility/focus/pageshow/online wake resubscribes open relays, reconnects stale core relays, and sends liveness—unless the room is destroying.

### 7.6 Sending, outbox, and app-level message policy

- A message is limited to **1900 UTF-8 bytes**. The composer also accepts at most 7600 UTF-16 code units (`maxlength="7600"`) to accommodate multi-byte UTF-8. A live byte counter is shown only when fewer than 400 bytes remain (`N bytes left`), and turns into an over-limit warning (`N bytes over`) with Send disabled. The full JSON envelope must also fit the 2046-byte body payload; escape-heavy or otherwise expanding text below 1900 bytes can still be refused with `Message too large after encoding`.
- If the session is confirmed, connected, and `handshakeAcked`, `MSG` is encrypted immediately. Otherwise the message is queued in the outbox (maximum **25** entries; oldest is dropped with a toast beyond that) and flushed after key confirmation. While unconfirmed, queued text is not transmitted; only `CONFIRM`/`HELLO` control packets are sent.
- Each `MSG` carries explicit `ttl` (`0`, `15`, or `30` seconds). The receiver validates `ttl` and `ts`; `ttl > 0` renders a live countdown and removes the message from DOM/RAM when the local timer fires. TTL expiration is local and best-effort.
- Typing packets are sent only when the opt-in toggle is on and the session is confirmed/connected. Input is debounced by 220 ms; active typing is refreshed no more often than every 1.4 s. A local 2.4 s inactivity timer sends `TYPING_STOP`; the sender also sends it on Off, blur, and peer-offline transition. New senders attach a per-session monotonic `seq` to both control types; the receiver rejects duplicate or lower sequence values so a delayed `TYPING` cannot resurrect an indicator after a newer `TYPING_STOP`. Legacy two-field controls are accepted until a sequenced control is observed. Incoming `TYPING` and `TYPING_STOP` are rate-limited separately; the receiver shows one indicator with a 3.5 s expiry, and explicitly clears that timeout when the indicator is hidden by stop, message, offline, transport loss, or Destroy. When all relay transports are down, local typing timers and any peer indicator are cleared until transport recovers.
- `privacy` defaults are all **off**: cover traffic, presence, and typing. Presence and cover traffic require an explicit local toggle. Presence controls only local outbound activity: an enabled sender broadcasts its focus/visibility away/active state, and the receiver displays valid notices even when its own Presence toggle is Off. Off invalidates queued sends and clears the listener/debounce timer; a ratchet packet whose encryption already started is allowed to finish atomically so the send chain is not advanced without delivery. When enabled on a confirmed session, Presence sends the current settled focus/visibility state after a 220 ms debounce of `visibilitychange`, `blur`, `focus`, and `pageshow` wake checks; duplicate states are suppressed and each outgoing packet carries a monotonic `seq`. Cover traffic is independently controlled on each device. On starts a local 7–15 s timer loop without consulting the peer's Cover setting; it emits padded mode `0x02` packets only after key confirmation on `sessionChannelHex`. Off and Destroy cancel the timer and invalidate queued/in-flight cover sends. Cover packets do not advance ratchet state.

### 7.7 Destroy vs. tab close

- **Destroy** requires two clicks (`Destroy` → `Confirm?` for 3 s). If the room is active, confirmed, and has a ratchet, it encrypts and dispatches an authenticated ratchet-mode `BURN` (`{t:"BURN", sid}`) and awaits its queue task while the room epoch is still current, then invalidates the room epoch, zeroizes secrets, scrubs DOM/outbox, waits up to 800 ms for open relay sockets to drain, and runs `performWipe()`. If unconfirmed, it cannot send an authenticated `BURN`, so it wipes immediately. An incoming valid `BURN` from the locked peer wipes immediately and shows `Room destroyed by peer`.
- **Closing the tab / pagehide / beforeunload** calls an immediate local wipe (keys, DOM, URL fragment, sockets); it does **not** send `BURN`. The peer observes silence and shows `Peer offline` after 45 s. On the network, either peer disappearing leaves the other room waiting until it also closes/destroys.
- Any destroy path clears every room-owned timeout/interval (`roomTimeouts`/`roomIntervals`), detaches both `visibilitychange` listeners, closes sockets/`BroadcastChannel` synchronously at wipe, and clears message DOM text before node removal. The self-destroy flush wait stores a one-shot pending resolver; `performWipe()` clears all room timers and then resolves that pending flush promise, so an immediate wipe during the wait (for example incoming `BURN`, `pagehide`, or a valid hash-switch destroy) cannot leave a dangling promise. Secrets are still zeroized strictly before the flush wait begins.

### 7.8 Hash changes and token validation

`evaluateHashChange(fragment, {entering, active})`:

- Empty/absent fragment → `ignore`.
- Fragment string > 100 characters, or token not exactly 43 canonical base64url characters decoding to 32 non-zero bytes → `invalid`.
- While entering a room → `ignore`.
- While an active room exists and the token is valid → `switch` (destroy current room immediately, then enter the new token).
- Otherwise → `join`.

An invalid token only clears the URL fragment; it **never** destroys an active room. A valid switch token destroys the current room and starts the new one.

---

## 8. Double Ratchet with Header Encryption

The core class is `DoubleRatchet`. It uses the initial root/chain/header keys from §3.5, ECDH P-256 for DH ratchet steps, and per-message chain keys for symmetric steps.

Public ratchet operations (`encrypt`, `decrypt`, and `encryptCover`) are serialized through a per-ratchet FIFO promise queue (`_runExclusive`). Because `session.sendQueue` and `session.receiveQueue` are independent, this ratchet-level lock is what prevents an outbound encryption from interleaving its WebCrypto awaits with an inbound DH-turn commit (or two receives from advancing the same chain concurrently across awaits). `destroy()` is immediate and not queued; in-flight and queued operations re-run `_check()` and reject with `ratchet destroyed`.

### 8.1 Initial state

```text
rootKey            = initial rootKey
sendChainKey       = local send chain (A→B or B→A)
recvChainKey       = local receive chain
sendHeaderKey      = current send header key (hdrA2B0 or hdrB2A0)
recvHeaderKey      = current receive header key (hdrB2A0 or hdrA2B0)
nextSendHeaderKey  = next send header key (hdrA2B1 or hdrB2A1)
nextRecvHeaderKey  = next receive header key (hdrB2A1 or hdrA2B1)
dhs                = local ephemeral P-256 key pair (private key non-extractable)
dhr                = imported peer P-256 public key
sendN = recvN = sendPN = 0
skippedMsgKeys     = Map<key, {headerKey, n, msgKeyBytes, ts}>
transcriptHash     = canonical transcript hash
localIsA           = localEcPubHex < peerEcPubHex
pendingSendDhTurn  = false
coverHeaderKey, coverBodyKey = initial cover keys
```

`skippedMsgKeys` keys are `dhrPubHex + "|" + n` (the DH public key of the chain the message belongs to, then the 32-bit chain index).

### 8.2 `confirm()`

`ratchet.confirm()` sets `pendingSendDhTurn = localIsA`. Both peers call this on first confirmation. Therefore the peer with the lexicographically smaller ECDH public hex performs the first DH rotation on its first post-confirmation send; the other peer waits until it receives that new-DH packet. Both peers may send pre-rotation messages in the meantime using the current symmetric chain.

### 8.3 Ratchet KDFs

```text
kdfRootStep(rootKey, dhShared, transcriptHash):
  out = HKDF(ikm = rootKey || dhShared, salt = transcriptHash, info = "offroom-dr-root-v2", L = 96)
  return { newRoot: out[0..32), chainKey: out[32..64), nextHeaderKey: out[64..96) }

stepChainKey(chainKey):
  msgKeyBytes   = HKDF(ikm = chainKey, salt = empty, info = "offroom-msg-v2",          L = 32)
  nextChainKey  = HKDF(ikm = chainKey, salt = empty, info = "offroom-chain-step-v2", L = 32)
  return { msgKeyBytes, nextChainKey }
```

(A zero-length HKDF salt is equivalent to 32 zero bytes under RFC 5869; WebCrypto and the tests agree.)

### 8.4 `encrypt(payload, {channelHex, senderRelayPubHex})`

1. Reject if destroyed or `stillCurrent()` reports the room superseded.
2. If `pendingSendDhTurn`:
   - generate a fresh P-256 key pair and export its 65-byte public key;
   - compute `shared = ECDH(newPrivate, dhr)`;
   - run `kdfRootStep(rootKey, shared, transcriptHash)`;
   - zeroize the old `rootKey`, `sendChainKey`, and `sendHeaderKey`;
   - set `rootKey = newRoot`, `sendChainKey = chainKey`, `sendHeaderKey = nextSendHeaderKey`, `nextSendHeaderKey = nextHeaderKey`;
   - set `sendPN = sendN`, `sendN = 0`;
   - replace `dhs` and `dhsPubRaw/Hex` with the fresh key, clear `pendingSendDhTurn`.
3. JSON-encode the payload; reject if >2046 bytes or if `sendN`/`sendPN` would exceed `0xffffffff`.
4. Build the 2048-byte random-padded body and the 74-byte mode-`0x01` header (`dhPubRaw = dhsPubRaw`, `pn = sendPN`, `n = sendN`).
5. Generate 12-byte `hdrNonce` and `bodyNonce`.
6. Derive `{msgKeyBytes, nextChainKey} = stepChainKey(sendChainKey)`.
7. Encrypt header with `sendHeaderKey` and header AAD; encrypt body with `msgKeyBytes` and body AAD.
8. On success, zeroize old `sendChainKey`, set `sendChainKey = nextChainKey`, increment `sendN`, assemble the 2178-byte wire, return its 2904-char base64url string. All temporaries and keys not retained are zeroized in `finally`.
9. If any step throws or `stillCurrent()` fails before commit, the old send chain and sequence remain unchanged; the next send retries from the same state (the fresh DH key from a failed pending rotation is discarded).

### 8.5 `decrypt(wireBytes, {channelHex, senderRelayPubHex})`

Preconditions: exact 2178-byte `Uint8Array`; hex `channelHex` (64) and `senderRelayPubHex` (64); not destroyed; `stillCurrent()` true. Parse the wire into nonces/ciphertexts, prune skipped entries older than 5 minutes, then attempt decryption in three stages:

#### Stage 1 — retained skipped keys

Iterate over current skipped entries, attempting header decryption once per distinct `entry.headerKey`:

- Header must decrypt with mode `0x01`.
- Compute `lookup = header.dhPubHex + "|" + header.n`.
- If no skipped entry exists under `lookup`, continue to the next distinct header key (this header key may be a current chain header key; the normal path handles it).
- If the decrypted header came from a key equal to the current `recvHeaderKey`, cache that header for Stage 2 so the same header is not decrypted twice.
- The entry's `headerKey` must equal the key that decrypted the header.
- Decrypt the body with the entry's `msgKeyBytes` and the full body AAD.
- On success: delete the skipped entry, zeroize its `headerKey` and `msgKeyBytes`, return `{mode: 0x01, data, skipped: true}`.
- On body failure: return `null` and **leave the skipped entry intact** (never delete on failed authentication).

#### Stage 2 — current receiving header key (same chain)

Try `recvHeaderKey` (or reuse the cached header decrypted with that same key in Stage 1); header must decrypt and have mode `0x01` and `header.dhPubHex === dhrPubHex`. Then `_decryptOnCurrentChain`:

1. Reject if `n < recvN`; reject if `n - recvN > MAX_RATCHET_JUMP` (256).
2. Copy `recvChainKey` into a temporary chain; step it from `recvN` through `n`, deriving intermediate `msgKeyBytes` into a temporary skipped list (capped at the newest 64 intermediate entries; older intermediates' key bytes are zeroized as dropped).
3. Decrypt the body with the message key for `n`.
4. On body failure or superseded room: return `null`; `recvChainKey`, `recvN`, and `skippedMsgKeys` are unchanged.
5. On success (commit barrier): zeroize old `recvChainKey`, install the new chain, set `recvN = n + 1`, store intermediate skipped entries with `headerKey = recvHeaderKey` (a copy), zeroize the consumed message key, return `{mode: 0x01, data}`.

#### Stage 3 — next receiving header key (new DH turn)

Try `nextRecvHeaderKey`; header must decrypt and have mode `0x01` and `header.dhPubHex !== dhrPubHex`. Then `_decryptNewDhTurn`:

1. Reject if `pn < recvN`, `pn - recvN > MAX_RATCHET_JUMP`, or `n > MAX_RATCHET_JUMP`.
2. Retain old-chain skipped keys: step a copy of `recvChainKey` from `recvN` up to `pn - 1`, collecting up to the newest 64 entries keyed by `(old dhrPubHex, i)` with `headerKey = old recvHeaderKey`.
3. Import `header.dhPubRaw` as a P-256 public key; compute `sharedRecv = ECDH(dhs.privateKey, newDhr)`; run `kdfRootStep(rootKey, sharedRecv, transcriptHash)` → `stepRecv`.
4. Generate a fresh local P-256 key pair `newDhs`; compute `sharedSend = ECDH(newDhs.privateKey, newDhr)`; run `kdfRootStep(stepRecv.newRoot, sharedSend, transcriptHash)` → `stepSend`.
5. Using `stepRecv.chainKey`, step the new receiving chain from `0` through `n`, retaining intermediates (keyed by `(header.dhPubHex, i)`, `headerKey = nextRecvHeaderKey`) up to the newest 64 and producing the message key for `n`.
6. Decrypt the body for `n`.
7. On any failure before commit (invalid point, ECDH/KDF error, body auth failure, superseded room): return `null`; **all** ratchet state and existing skipped entries remain untouched, and all newly derived temp keys are zeroized. Nothing is committed to `skippedMsgKeys`.
8. On success (synchronous commit barrier):
   - store old-chain paused keys and new-chain skipped keys, zeroizing any replaced entries;
   - zeroize and replace: `rootKey = stepSend.newRoot`, `sendChainKey = stepSend.chainKey`, `sendHeaderKey = promoted nextSendHeaderKey`, `nextSendHeaderKey = stepSend.nextHeaderKey`, `recvHeaderKey = promoted nextRecvHeaderKey`, `nextRecvHeaderKey = stepRecv.nextHeaderKey`, `recvChainKey = new chain`;
   - set `recvN = n + 1`, `sendPN = sendN`, `sendN = 0`;
   - replace `dhr` with the peer's new public key; replace `dhs` with `newDhs` (and its public raw/hex); clear `pendingSendDhTurn`;
   - return `{mode: 0x01, data}`.

If none of the three stages authenticate the header/body, return `null` with no state change.

### 8.6 Skipped-key management

- Keyed by `dhPubHex + "|" + n`; each entry stores a copy of the header key, `n`, the 32-byte message key, and a timestamp.
- Pruned when older than 5 minutes and whenever the map exceeds 64 entries; eviction always drops the **oldest** inserted keys (newest 64 retained).
- Replacing an existing key entry zeroizes the replaced key material first.
- Deletion (successful decrypt, expiry, eviction, or `destroy()`) zeroizes both `headerKey` and `msgKeyBytes` in place before removing the map entry.
- Body authentication failure never deletes a skipped entry.

### 8.7 Cover traffic (`encryptCover`)

Requires live cover keys and passes the same `stillCurrent()` check. Builds a 74-byte mode-`0x02` header (byte 0 = `0x02`, next 73 bytes CSPRNG filler) and a 2048-byte CSPRNG body, encrypts both with `coverHeaderKey`/`coverBodyKey` and the standard AAD strings, assembles a 2178-byte wire, and returns 2904 base64url characters. It never touches root, chain, header, DH, or sequence state. `decryptCoverWire` accepts only mode `0x02` on the established session channel (`options.channelHex === ratchet.sessionChannelHex`); bootstrap-channel or other-channel cover packets are rejected, returns `{mode: 0x02, data: null}`, and is tried by the app only after bootstrap/ratchet decryption fails.

### 8.8 `destroy()`

Idempotently sets `destroyed = true`, zeroizes and nulls `rootKey`, `sendChainKey`, `recvChainKey`, `sendHeaderKey`, `recvHeaderKey`, `nextSendHeaderKey`, `nextRecvHeaderKey`, `coverHeaderKey`, `coverBodyKey`, `dhsPubRaw`, and `transcriptHash`; drops `dhs`/`dhr` key references; zeroizes and deletes every skipped entry; clears the Safety Code and session channel strings. Subsequent `encrypt`, `decrypt`, and `encryptCover` calls (including already-queued operations) reject with `ratchet destroyed`.

---

## 9. Application-layer bounds and rate limits

### 9.1 Map and queue bounds

| Structure | Bound / expiry | Notes |
|---|---|---|
| `seenEventIds` | 4096 entries, 5 min | Pruned every 10 s or before eviction; checked before verify, recorded after verify |
| `NonceGuard` seen header/body nonces | 4096 entries, 5 min | In-flight reservations rejected while pending; committed only after successful decrypt; released on any failure |
| `skippedMsgKeys` | newest 64, 5 min | Zeroized on expiry/eviction/use/destroy |
| Per-peer rate buckets | 512 LRU | `peerRates` map; global buckets live in a separate never-evicted `globalRates` map |
| Incoming backlog | 64 events | Serialized by `session.receiveQueue` |
| Outbox queue | 25 messages | FIFO, oldest dropped with notice |
| Relay frames | 65536 characters | Rejected before JSON parsing |
| Active relays | 3 core + up to 6 total | Standby relays replace unhealthy/closed ones |
| Skipped ratchet jump | 256 steps | Applies to current chain gap, new-DH `pn` gap, and new-DH `n` |

`BoundedExpiryMap.remember` prunes all expired entries when `Date.now() >= nextPruneAt` (every 10 s), then evicts the oldest key if at capacity. `RateLimiter` keeps `globalRates` fixed (never evicted) and `peerRates` LRU-capped at 512; a denied peer bucket is moved to most-recently-used to preserve an active abuser's bucket instead of letting LRU churn evict it.

### 9.2 Rate limit buckets (per room, reset on entry/wipe)

| Bucket | Scope | Limit |
|---|---|---:|
| `schnorr` | global fixed | 40 / 1 s |
| `in_event_preverify` | global fixed | 240 / 10 s (charged only after free O(1) structural/locked-signer checks; deliberately not keyed by unauthenticated `ev.pubkey`) |
| `in_event_peer` | per signer pubkey | 60 / 10 s |
| `in_event_global` | global fixed | 200 / 10 s (authenticated non-cover packets only) |
| `in_msg` | per peer sid | 30 / 10 s |
| `in_ping` | per peer sid | 12 / 10 s |
| `in_confirm` | per peer sid | 12 / 10 s |
| `in_typing` | per peer sid | 5 / 5 s |
| `in_presence` | per peer sid | 12 / 10 s |
| `in_locked` | per signer pubkey | 2 / 10 s |
| `in_hello_peer` | per peer sid | 6 / 10 s |
| `in_hello_global` | global fixed | 20 / 10 s |
| `in_ack_peer` | per peer sid | 6 / 10 s |
| `in_ack_global` | global fixed | 12 / 10 s |
| `out_ack_target` | per target sid | 6 / 10 s |
| `out_ack_global` | global fixed | 12 / 10 s |
| `out_locked_target` | per target sid | 1 / 2.5 s |
| `out_locked_global` | global fixed | 5 / 5 s |

`HELLO_ACK` sends are additionally deduplicated by `targetSid|nonce` for 1200 ms in a bounded map (512).

### 9.3 Room identity, async safety, and queues

- `captureRoomIdentity()` snapshots `{epoch, sessionId, bootstrapChannelHex, ecdhPubHex, roomSecret}`. `roomIdentityCurrent(identity, allowDestroying)` verifies all fields plus `active`, not `destroyed`, and (unless allowed) not `destroying`.
- All socket callbacks, queued inbound/outbound tasks, relay reconnects, and async handshake/ratchet continuations revalidate the captured room identity before mutating state or dispatching frames. Channel migration does **not** change `bootstrapChannelHex` or the epoch, so in-flight work for the same room survives migration; a new/destroyed room invalidates it.
- `session.sendQueue` serializes all outbound encryption/dispatch in FIFO order; `session.receiveQueue` serializes all inbound event handling. Outgoing `MSG` order and ratchet `sendN` increments are therefore consistent even under rapid sends. The two queues are independent, so `DoubleRatchet` also serializes public `encrypt`, `decrypt`, and `encryptCover` operations through its own FIFO queue; an inbound DH-turn commit cannot interleave with an outbound send.
- `destroyRoom("self")` allows the final `BURN` to encrypt via `allowDestroying` while the epoch is still current, then immediately calls `invalidateRoomInit()` and zeroizes secrets before waiting for the relay flush. The flush wait stores `pendingFlushResolve`; `performWipe()` calls `resolvePendingFlush()` after clearing all room timers, so an interrupting immediate wipe (incoming `BURN`, `pagehide`, or valid hash switch) settles the pending promise cleanly.
- `wakeNetworkAndPresence()` returns immediately if `session.destroying` is true, so a focus/pageshow/online event cannot reopen sockets or resubscribe during teardown.
- Relay socket handlers (`onopen/onmessage/onclose/onerror`) and reconnect timers verify both the room identity and the exact captured relay pool entry/socket before acting; `onclose` and `onerror` share a one-shot down guard so a socket is counted once, and pre-open failures rotate to a standby when one is available after `RELAY_ROTATION_FAILURES` attempts (§6.2). `wakeNetworkAndPresence()` detaches all four handlers before clearing a `CLOSING`/`CLOSED` socket, and wipe detaches handlers and closes transports synchronously.

---

## 10. Verification and known-answer coverage

Run from the repository root with Node 20+ and no dependencies:

```sh
node --test tests/crypto-and-protocol.test.mjs
node scripts/build-csp.mjs --check
```

The 45-test suite covers:

- FIPS 180-4 / NIST SHA-256 vectors, RFC 4231 HMAC-SHA-256, RFC 5869 HKDF-SHA-256, and Node/WebCrypto cross-checks;
- all official BIP-340 vectors 0–14 (signing with explicit aux and verification-only), plus production CSPRNG aux behavior and malformed inputs;
- P-256 validation/ECDH, safe JSON defenses, and static core checks (DOM-free, no storage, no forbidden sinks);
- token canonicalization, fragment/hash-change safety, confirmation state machine, relay refusal classification, packet/presence schema validation, bounded maps, nonce guard, split rate limiter, global pre-verification budget that cannot be keyed by spoofed `ev.pubkey` and is charged only after free structural/locked-signer checks (malformed or filtered wrong-signer events consume no budget), heartbeat/cover delay helpers, event channel and signed event verification, exact 2904 content length, the 40/s global Schnorr budget with pre-verify filtering, relay close-without-open failure counting and standby rotation, the locked-signer gate around `ratchet.decrypt()` during bootstrap/grace, and clean resolution of an interrupted self-destroy flush wait;
- transcript ordering/binding, every HKDF label and length against independent Node `hkdfSync`, derivation rejection/supersession barriers, header/body/wire layout (74/90/12/2064/2178/2904), base64url canonicality;
- complete Double Ratchet + header-encryption handshake, crossed pre-confirm sends, `CONFIRM` exchange, DH rotations, out-of-order skipped-key delivery, replay rejection, 64-key retention, 256-step jump refusal, tamper atomicity on current and new-DH paths, skipped-key zeroization, cover and bootstrap isolation, cover rejection on non-session channels, reuse of the current-chain header decryption during skipped-key probing, serialization of concurrent encrypt/decrypt across a DH turn, `destroy()`, a full 1900-byte UTF-8 message, CLOSING-socket handler detachment, the zoom-friendly mobile viewport / 16px composer rule, global `_headers` no-store, and meta/edge CSP synchronization.

See `SECURITY_AUDIT.md` Part II for the audit record, CSP hashes, and limitations.
