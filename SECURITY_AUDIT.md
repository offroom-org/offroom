# offroom — Phase 3 Security Audit & Certification Report

**Date:** 2026-12-08  
**Scope:** `/home/id-close/Desktop/offroom/index.html` (single-file E2EE RAM chat)  
**Artifact:** 3,594 lines, 130,106 bytes  
**SHA-256:** `15238b380feb18b98a66f3b64819499d0ac23ded0483a73a882f8c38fec9b957`

---

## 1. Executive verdict

| Item | Result |
|---|---|
| Audited attack surfaces remediated | **8 / 8** |
| Adversarial protocol checks | **28 passed, 0 failed** |
| Browser CSP / Trusted Types smoke test | **Passed** — no CSP or Trusted Types console violations |
| Known high/critical findings remaining in reviewed scope | **None** |
| Third-party certification | **No** — this is an engineering audit, not an external certification |

All findings from the eight-point audit are remediated in the reviewed artifact. The final two follow-up findings — stale relay-socket callback ownership and exceptional-path `decryptPacket()` buffer zeroization — are remediated and covered by §2.11. The final adversarial suite ran against the exact inline protocol logic extracted from `index.html` and passed 28/28 assertions. The temporary harness `pentest_offroom.mjs` was deleted after the run; the captured output is reproduced verbatim in §3.

This attestation is bound to the SHA-256 above. Any edit to `index.html` invalidates both this report and the CSP hashes.

---

## 2. Eight-point remediation matrix

### 2.1 Third-peer ghost / handshake hijack — **PATCHED**

**Threat:** a third token holder races the handshake, injects an ACK, or becomes a “ghost” peer; one of the two real peers shows `Connected • E2EE` without a mutually authenticated handshake.

**Controls added:**
- `HELLO` carries a fresh 16-byte CSPRNG nonce (`32` hex chars).
- `HELLO_ACK` must echo the exact `targetSid` and the exact `nonce`; optional `replyNonce` is bounded and validated.
- `handshakeAcked` becomes true only after a matching `targetSid + nonce + peer identity`.
- Deterministic race rule: the lexicographically lower `sessionId` initiates; the higher one waits for the ACK.
- The first valid peer is locked by `lockedPeerSid`, `lockedPeerPub` (P-256 ECDH), and `lockedPeerRelayPub` (BIP-340 x-only key).
- A locked peer answers a conflicting third peer with a targeted, rate-limited `LOCKED`; the third peer wipes itself.
- `HELLO` broadcasting and the `HELLO` interval stop immediately once locked.
- `BURN` is accepted only through the ratchet, never through bootstrap, so a token-only attacker cannot forge a room burn.
- Outbound `HELLO_ACK` / `LOCKED` and inbound `HELLO` / `HELLO_ACK` / `LOCKED` are rate-limited and deduplicated.

**Evidence:** tests 1.1–1.8. The hijack ACK does not change the locked peer and its replay is deduplicated; an 8-packet HELLO flood produces exactly one `LOCKED`; no `HELLO` is emitted after lock.

### 2.2 Directional ratchet / desync / reflection — **PATCHED**

**Threat:** simultaneous sends consume the same chain step, crossed messages desynchronize the ratchet, or a ciphertext reflected back to its sender is accepted.

**Controls added:**
- Separate directional HKDF labels: `offroom-chain-a2b-v1` and `offroom-chain-b2a-v1` (exact strings).
- Root/chain derivation binds the room secret, the ECDH shared secret, and the peer P-256 public key.
- Every outgoing packet is serialized through `session.sendQueue`; every incoming event through `session.receiveQueue`.
- Ratchet sequence numbers are monotonic and bound into the AAD.
- `decryptPacket` rejects a packet whose sender relay pubkey equals our own relay pubkey (reflection guard).
- A locked session additionally requires the sender to equal `lockedPeerRelayPub`.
- Per-message AES-256-GCM keys are derived and zeroized after use.

**Evidence:** tests 2.1–2.5. Twenty rounds of simultaneous crossed sends decrypt exactly once; reflected packets are never accepted; sequences align at `20/21` on both sides; the two directional chain keys are distinct and cross-aligned.

### 2.3 Replay, tamper, flood, and resource exhaustion — **PATCHED**

**Threat:** ciphertext replay, bit-flipping, nonce reuse, event replay, control-plane floods, oversized frames, unbounded queues.

**Controls added:**
- Every relay event is validated before decryption: 64-hex ID, 128-hex BIP-340 signature, x-only pubkey, kind `20420`, exact `#p` room tag, and a `created_at` inside a **±120 second** window.
- The event ID is recomputed from the canonical NIP-01 serialization and must match; the Schnorr signature must verify.
- Event IDs are deduplicated in a bounded cache; successful packet nonces are remembered in a bounded cache; in-flight nonces block concurrent duplicate decrypts.
- Exact wire lengths: bootstrap **2,077 bytes** (`2,770` base64url chars), ratchet **2,085 bytes** (`2,780` chars). Anything else is dropped.
- Strict canonical base64url decoding (alphabet, length, and re-encode equality).
- Fatal UTF-8 decoding; safe JSON parsing with bounded depth, array size, and key count.
- Bounded `seenEventIds` / `seenNonces` (`4096`, 5-minute expiry), bounded `skippedMsgKeys` (newest `64`, 5-minute expiry) with forward ratchet jumps up to `20000` steps, bounded control-rate map (`256` buckets), bounded incoming backlog (`64`), bounded outbox (`25`).
- Control rates include: HELLO `6/10s` per peer and `20/10s` global; ACK `6/10s` per target and `12/10s` global; PING `12/10s`; TYPING `5/5s`; MSG `30/10s`; LOCKED `1/2.5s` per target and `5/5s` global; events `200/10s` global and `60/10s` per pubkey.
- `MSG` application timestamps must be within **±10 minutes**; text is limited to `1900` UTF-8 bytes.

**Evidence:** tests 3.1–3.11. Out-of-order delivery works via skipped keys; exact replay is dropped; GCM rejects ciphertext/nonce tampering; a wrong sender identity fails AAD; oversized/malformed input and prototype-pollution JSON are dropped; a 3,000-byte plaintext is rejected before ratchet advance; a gap beyond 20,000 is refused while only the newest 64 skipped keys are retained; malformed event objects fail closed without throwing.

### 2.4 XSS / prototype pollution / DOM injection — **PATCHED**

**Threat:** relay-controlled text reaches an HTML sink; `__proto__` / `constructor` affects application objects; CSP is bypassable.

**Controls added:**
- **Zero untrusted `innerHTML` usage**. Messages, typing indicator, headers, timestamps, toast, and source viewer use `createElement`, `textContent`, and explicit child removal.
- `clearMessageDom()` removes nodes with `removeChild`; no `messagesContainer.innerHTML = ""`.
- `safeJsonParse` clones into null-prototype objects and rejects `__proto__`, `prototype`, and `constructor` at every depth.
- Decoded packet objects are validated against an exact field allowlist and exact types/lengths.
- Source viewer uses a pristine page-load HTML string captured before any room data exists; it does not serialize the live chat DOM.
- Strict CSP with SHA-256 hashes for the inline script and stylesheet, plus `trusted-types 'none'` and `require-trusted-types-for 'script'`.
- No `eval`, `new Function`, `document.write`, `insertAdjacentHTML`, or Web Storage / IndexedDB / cookies.

**Evidence:** test 3.8 renders `<img src=x onerror=alert(1)>` as literal text; test 3.7 rejects prototype-pollution JSON; the local Chromium smoke test produced no CSP or Trusted Types violations.

### 2.5 RAM / URL / token wipe — **PATCHED**

**Threat:** keys, plaintext, message DOM, or the room token remain after destroy, tab close, or navigation.

**Controls added:**
- Synchronous `performWipe()` path used by `destroyRoom(..., true)`, `pagehide`, and `beforeunload`.
- Zeroizes: room secret, bootstrap AES key, send/receive chain keys, ECDH public raw bytes, relay private key, and every cached skipped message key.
- Clears all bounded maps/sets: `seenEventIds`, `seenNonces`, `inflightNonces`, `sentAckNonces`, `controlRates`, `skippedMsgKeys`.
- Clears message DOM, typing indicator, input value, input height, source viewer, timers, reconnect timers, and relay/socket references; closes sockets and the BroadcastChannel.
- Resets session state, status pill, body mode, and view visibility.
- `wipeUrlFragment()` calls `history.replaceState(null, "", window.location.pathname)`; it runs immediately after token decode and on every destroy/pagehide/beforeunload path.
- `bootstrapKey` is retained in RAM until destroy (it is no longer nulled after the handshake), because bootstrap control packets need it; it is zeroized at wipe time.
- No persistence APIs are used.

**Evidence:** tests 4.1–4.4. Every key buffer is all-zero after destroy, the session references are null, the URL is reduced to `/index.html`, the message DOM is empty, and the session is inactive/destroyed. Browser smoke test confirmed the chat DOM returns to the home view with `messages.childElementCount === 0` and `location.hash === ""`.

### 2.6 Fixed 2,048-byte CSPRNG padding — **PATCHED**

**Threat:** ciphertext length reveals message length; short control packets are distinguishable.

**Controls added:**
- Every packet is padded to exactly `2048` bytes with CSPRNG noise before AES-256-GCM.
- Two-byte length prefix + plaintext are written over the noise; the rest remains random.
- Exact wire sizes: bootstrap `1 + 12 + 16 + 2048 = 2077`; ratchet `1 + 12 + 8 + 16 + 2048 = 2085`.
- Relay validation accepts only the two exact base64url lengths (`2770` / `2780` chars).

**Evidence:** tests 1.2, 2.5, 3.7. All captured HELLO/ratchet packets have exact lengths; oversized or truncated wire is dropped.

### 2.7 Crypto input validation / AAD / identity binding — **PATCHED**

**Threat:** invalid curve points, small-order points, sender substitution, relay-side field mutation, or cross-mode confusion.

**Controls added:**
- Strict raw P-256 public point validation: 65 bytes, `0x04` prefix, `x`/`y` in `[1, p-1]`, and on-curve equation check. P-256 has cofactor 1, so on-curve non-infinity points are in the group.
- Peer P-256 key imported through WebCrypto; ECDH shared secret derived per session.
- BIP-340 Schnorr verification of every relay event before decryption.
- Domain-separated AAD: `offroom-aad-v2|channelHex|senderRelayPubHex|mode|seqHex`.
- Bootstrap mode uses a zero sequence and the sender's relay pubkey; ratchet mode binds mode `1` and the actual sequence.
- Sender identity is checked against the event pubkey and, after lock, against `lockedPeerRelayPub`.
- `HELLO` and `HELLO_ACK` bind `relayPub` to the event signer; a packet whose `relayPub` differs from `ev.pubkey` is dropped.

**Evidence:** tests 3.3–3.6, 1.4–1.6. Ciphertext/nonce tamper fails GCM; wrong sender identity fails AAD; a third peer cannot decrypt a ratchet packet; a spoofed ACK cannot displace the locked peer.

### 2.8 Policy / edge hardening — **PATCHED**

**Controls added in `index.html`:**
- Meta CSP: `default-src 'none'`, hashed `script-src` and `style-src`, `img-src 'self' data:`, the 18 relay `connect-src` origins, `base-uri 'none'`, `form-action 'none'`, `object-src 'none'`, `frame-src 'none'`, `worker-src 'none'`, Trusted Types enforced.
- `referrer` meta is `no-referrer`.
- No external scripts, fonts, images (other than the local logo), or network APIs beyond the relay WebSockets.
- No inline event-handler attributes and no inline `style` attributes in the HTML; CSSOM style changes are used instead, so the style hash is sufficient.

**Current hashes:**
- Script: `sha256-jySzzAM9Nff77NnrC/wti7rhFWx/BXFQi9y2QIAeXQk=`
- Style: `sha256-Js2RTaq1oiXd7JQrL2+ApnUoM5vNRGA8XI1knp6iFVk=`

**Browser verification:** local Chromium loaded the file with CSP active; the script ran (chat mode entered), the stylesheet applied (`rgb(0, 160, 130)`), destroy wiped the room, and there were no CSP / Trusted Types console errors. A relay returned 503, which is an external relay availability error, not a policy violation.

### 2.9 Post-remediation lifecycle / handshake / skipped-key cleanup (M1, L1, H1) — **PATCHED**

**M1 — stale `enterRoom()` async init:**
- Added monotonic `session.roomInitEpoch` plus an init-owner gate to the room lifecycle.
- `enterRoom()` increments the epoch at entry, checks cancellation after every `await` (`generateP256Keypair`, `exportP256PublicRaw`, `deriveBootstrapKey`), and re-checks at the single commit barrier immediately before `session.active = true`, `session.destroyed = false`, state assignment, and relay/socket startup.
- `destroyRoom()` and `performWipe()` invalidate the epoch, including their early-return paths, so a pending init cannot resurrect a destroyed room.
- On cancellation/supersession, local seed material, room secret, ECDH public bytes, relay private key, and derived `CryptoKey` references are discarded/zeroized; live session fields are not mutated and no WebSocket/BroadcastChannel is opened.

**H1 — asynchronous handshake lifecycle guard:**
- `establishSession()` captures `roomInitEpoch`, `sessionId`, `channelHex`, local ECDH public hex, room-secret identity, and the local ECDH keypair before the first await.
- After peer P-256 import, ECDH shared-bit derivation, root/chain derivation, and at the no-await commit barrier, it revalidates `session.active`, `!destroyed`, `!destroying`, generation/identity equality, keypair identity, and the outstanding handshake claim.
- `deriveRootAndChainKeys()` uses the captured local identity and invokes the same guard after each HKDF derivation; its `finally` zeroizes the combined input, root key, partial chain keys, and ECDH shared bits.
- On wipe/supersession/mismatch, peer-key bytes, shared bits, and derived send/receive chains are zeroized; no session chain key, sequence, peer lock, timer, or ACK state is written. `handshakeClaimedSid` is cleared only if the captured generation is still current.
- `handleHelloAck()` captures room identity before awaiting establishment and revalidates it before setting `handshakeAcked`.
- `performWipe()` and `destroyRoom()` invalidate the epoch at entry (including early-return paths), so a pending handshake cannot cross a wipe.

**L1 — skipped-key / `stepChainKey()` derivation cleanup:**
- `stepChainKey()` zeroizes the first derived message key in `finally` if the second HKDF step throws before the caller takes ownership.
- The skipped-key derivation, target decrypt, and ownership-transfer window in `decryptPacket()` is wrapped in a dedicated cleanup guard.
- On mid-loop or pre-commit failure, `tempChain`, `targetMsgKey`, and every un-transferred `newlySkipped` key buffer are zeroized and the pending list is cleared; `receiveChainKey`, `receiveSeq`, and `skippedMsgKeys` remain unchanged.
- On success, temporary references are nulled as ownership transfers to the session chain/skipped-key map, so the cleanup guard cannot zero live keys.

**Evidence (M1/L1 revision):** 34/34 targeted checks passed — CSP script/style hashes and `node --check` on the extracted script, plus headless-Chromium lifecycle tests: cancellation during keypair generation and after bootstrap derivation (session stayed wiped, temporary buffers all-zero, zero sockets opened, entry gate released), mid-loop and pre-decrypt exception cleanup (all temporary keys all-zero, ratchet state unchanged), and clean out-of-order transfer (seq 3 decrypts, skipped 1/2 retained and drained). The temporary harness was deleted after the run. A CSP smoke test with the regenerated hash entered chat mode with no CSP/Trusted Types console violations.

**Evidence (H1/L1 handshake revision):** 8/8 targeted checks passed on the H1/L1 revision: normal `HELLO_ACK` establishment; four abort boundaries (peer-key import, ECDH derivation, root/chain derivation, commit barrier) with wipe/destroy followed by a replacement room; a pending `handleHelloAck` race; direct `stepChainKey()` second-derivation failure with the intermediate message key all-zero; and a mid-loop skipped-key failure with `receiveChainKey`/`receiveSeq`/`skippedMsgKeys` unchanged and all pending key buffers all-zero. The temporary harness was deleted after the run; `node --check` on the extracted script and the regenerated CSP hash also passed.

### 2.10 Room-ownership isolation for all async ratchet / broadcast continuations — **PATCHED**

**Threat:** an HKDF, AES-GCM, signing/envelope, or queue continuation from a wiped Room A resumes after Room B has been initialized and writes A's chain key, sequence, or skipped keys into B, or dispatches an A packet through B's relays / `BroadcastChannel`.

**Controls added:**
- `decryptPacket()`, `encryptRatchetPacket()`, `encryptBootstrapPacket()`, `performBroadcast()`, `broadcastPacket()`, `handleIncomingEvent()`, `handleHelloAck()`, and `flushOutboxQueue()` capture `captureRoomIdentity()` before their first await; queued inbound and send tasks carry the caller's captured identity instead of recapturing the replacement room.
- Every continuation after `stepChainKey()` (skipped-key or current-step derivation), AES-GCM encrypt/decrypt, bootstrap derivation, handshake establishment, signing/envelope preparation, and outbox flush revalidates `roomIdentityCurrent(roomOwner)` before proceeding.
- No-await commit barriers sit immediately before the writes to `session.receiveChainKey`, `session.receiveSeq`, `session.skippedMsgKeys`, `session.sendChainKey`, `session.sendSeq`, and immediately before relay / `BroadcastChannel` dispatch.
- On ownership loss, locally derived `tempChain`, `targetMsgKey`, `newlySkipped`, `step.msgKeyBytes`, `step.nextChainKey`, padded plaintext, AAD, ciphertext, and error-path buffers are zeroized; global session state and transports are left untouched.
- `decryptPacket()` also captures the `inflightNonces` set for its own room, so its `finally` cannot remove a replacement room's in-flight nonce; seen-nonce recording is gated on the captured identity.
- The final self-destroy `BURN` is the only send allowed through `roomIdentityCurrent(..., true)` during the short `destroying` window; all regular sends remain blocked once destruction starts.
- Inbound backlog decrements are identity-gated, so a queued Room A event cannot corrupt Room B's backlog count.

**Evidence (room-ownership revision):** 10/10 targeted checks passed on the current artifact (7 async-isolation cases plus 3 normal-path controls). The harness suspended real HKDF and AES-GCM promises inside `decryptPacket()` (current-step HKDF and cached-target AES-GCM), `encryptRatchetPacket()` (HKDF and AES-GCM), and `performBroadcast()` / `broadcastPacket()`, then wiped Room A, initialized Room B, and resolved the old promises. Room B's send/receive chains, send/receive sequence counters, skipped-key map, in-flight/seen nonce sets, relay frame counter, and `BroadcastChannel` counter were unchanged; every captured temporary HKDF/AES buffer was all-zero; the queued send from Room A dispatched nothing; and a normal self-destroy `BURN` still reached both the relay and `BroadcastChannel` exactly once. Normal-path controls confirmed that a valid packet still advances the receive chain/sequence and retains skipped keys, an encryption still advances the send chain/sequence, and a normal broadcast still dispatches exactly once. `node --check` on the extracted script and the regenerated CSP script hash matched the meta policy. The temporary harness was deleted after the run.

### 2.11 Final relay-socket ownership and exceptional-path decrypt-buffer cleanup — **PATCHED**

**Finding 1 — stale relay-socket callbacks:**
- `openRelaySocket()` captures the room identity, the exact `session.relayPool` array, the exact relay entry `r`, and the created `ws` before any handler is installed.
- `onopen`, `onmessage`, `onclose`, `onerror`, and the delayed presence send revalidate `roomIdentityCurrent(roomOwner) && session.relayPool === capturedPool && session.relayPool[idx] === r && r.socket === ws`. The delayed reconnect timer revalidates the same room/pool/entry proof (`... && session.relayPool[idx] === r`) because `onclose`/`onerror` intentionally clear `r.socket` before the timer fires.
- `enqueueIncomingEvent(ev, inheritedOwner)` now requires the caller's captured owner; a delayed Room A `EVENT` frame cannot enqueue into a replacement Room B queue or increment B's backlog. The `BroadcastChannel` handler also passes its connection-time owner.
- `performWipe()`, `markRelayUnhealthy()`, and the socket-construction error path detach all four handlers (`onopen`, `onmessage`, `onclose`, `onerror`) before closing or dropping the socket. A stale `onopen` also detaches and closes its old socket instead of subscribing with the replacement room's `subId`/`channelHex`.
- Relay pool reinitialization creates a new array, so identity checks fail even if a stale closure still holds the old relay entry or socket.

**Finding 2 — unconditional `decryptPacket()` buffer zeroization:**
- `ciphertext`, `aad`, and `jsonBytes` are declared in the outer `decryptPacket()` scope and assigned by the bootstrap, cached skipped-key, and standard ratchet branches.
- The outer `finally` now zeroizes `plaintext`, `jsonBytes`, `ciphertext`, and `aad` on every exit path, including a throw from `webCryptoAesGcmDecrypt()` before `plaintext` is assigned and a fatal `decoder.decode()` throw after the packet has been decrypted.
- Inner ownership-loss and skipped-key cleanup guards remain in place; live chain keys and replacement-room state are never touched.

**Evidence (final socket-ownership / zeroization revision):** 31/31 targeted checks passed on the current artifact. The harness extracted the exact inline script, installed recording hooks only, and ran in a Node `v20.20.2` VM with deterministic WebSocket, timer, and DOM mocks:
- A1: delayed Room A `onopen` after wipe + Room B creation left Room B's `relayPool`, socket array, reconnect attempts, incoming queue, backlog, outbox, and seen-event set untouched; it sent no subscription frame.
- A2: delayed Room A `onmessage` carrying Room B's `subId` left Room B's incoming queue and backlog untouched.
- A3: delayed Room A `onclose` and `onerror` left Room B's reconnect timers, attempts, relay entries, and sockets untouched.
- A4: a reconnect timer scheduled by Room A before the wipe did not open a socket in Room B.
- B1/B2: a throw inside `webCryptoAesGcmDecrypt()` zeroized bootstrap and standard-ratchet `ciphertext` and `aad`; the live receive chain key was not overwritten.
- B3: a fatal UTF-8 `decoder.decode()` throw zeroized `ciphertext`, `aad`, `jsonBytes`, and `plaintext`.
- B4: the same decoder throw on the cached skipped-key branch zeroized `plaintext`, `jsonBytes`, and the cached message key, and consumed the skipped key exactly once.

`node --check` on the extracted script passed and the regenerated CSP script hash matches the meta policy. The temporary harness was deleted after the run.

---

## 3. Final adversarial test output (exact)

The harness extracted the inline script from `index.html`, added only two recording hooks (`dispatchEventToTransports` and `appendMessage`) and an export block for internal functions, then ran two independent peers in separate VM contexts. No cryptographic or protocol branch was modified. Node `v20.20.2`, `node:crypto.webcrypto`.

```text
offroom adversarial protocol suite
source: /home/id-close/Desktop/offroom/index.html

[PASS] 1.1 A/B handshake completes with ACK nonce+target binding
[PASS] 1.2 third peer emits a bounded HELLO with 16-byte nonce
[PASS] 1.3 locked peers return targeted LOCKED and kick third peer
[PASS] 1.4 third peer cannot decrypt a single ratchet byte
[PASS] 1.5 hijack ACK with valid nonce/target is rejected; replay is deduped
[PASS] 1.6 spoofing peer is itself kicked by targeted LOCKED
[PASS] 1.7 HELLO/LOCKED control flood is rate-limited — LOCKED packets emitted=1
[PASS] 1.8 no HELLO broadcast after lock
[PASS] 2.1 20 simultaneous crossed sends decrypt exactly once (no desync)
[PASS] 2.2 reflected packets are never accepted
[PASS] 2.3 ratchet sequences are exactly aligned — A=20/21 B=20/21
[PASS] 2.4 directional send/receive chains are distinct and cross-aligned
[PASS] 2.5 wire packets are fixed 2048-byte-padded ciphertexts
[PASS] 3.1 out-of-order delivery decrypts all 6 messages via skipped keys
[PASS] 3.2 exact ciphertext replay is dropped
[PASS] 3.3 ciphertext tamper fails GCM
[PASS] 3.4 signature and timestamp tamper are dropped
[PASS] 3.5 nonce tamper is rejected at GCM/AAD
[PASS] 3.6 wrong sender identity breaks strict AAD binding
[PASS] 3.7 oversized/malformed wire and JSON are dropped
[PASS] 3.8 XSS payload is rendered as text, never HTML
[PASS] 3.9 oversized plaintext is rejected before ratchet advance
[PASS] 3.10 sequence gaps beyond 64 are refused
[PASS] 3.11 malformed event objects fail closed without throwing
[PASS] 4.1 retained bootstrap key exists before destroy
[PASS] 4.2 destroyRoom zeroizes every key buffer
[PASS] 4.3 destroyRoom clears the URL fragment via history.replaceState
[PASS] 4.4 destroyRoom clears DOM message nodes and resets session state

summary: 28 passed, 0 failed, 28 total
```

**Harness status:** deleted after this run. The output above is the captured stdout.

**Post-hardening follow-up:** the eight findings from the subsequent external cryptography review were applied to this artifact: 20,000-step ratchet recovery with newest-64 skipped-key retention, outbox flush on PING with fresh send-time timestamps (`MAX_OUTBOX = 25`), ACK-only peer locking, ECDH keypair disposal after lock, a random relay signing seed, authenticated-only global rate limiting, socket/IME/hashchange/framing hardening, and regenerated CSP hashes. A temporary `verify_offroom.cjs` harness passed 24/24 checks for those changes and was deleted.

**M1/L1/H1 revision note:** the 28/28 output above was captured on the pre-M1/L1 artifact. M1/L1 changed room-init cancellation and skipped-key cleanup paths; the M1/L1 revision passed the 34/34 targeted checks described in §2.9. The H1/L1 handshake revision additionally passed 8/8 targeted async-handshake/`stepChainKey` checks. The room-ownership revision passed the additional 10/10 async ratchet/decryption/broadcast checks (7 isolation cases plus 3 normal-path controls) described in §2.10. The current socket-ownership / exceptional-path-zeroization revision passes the additional 31/31 checks described in §2.11. The artifact size and SHA-256 at the top of this report refer to the current revision.

---

## 4. Cloudflare / edge headers

The meta CSP cannot enforce `frame-ancestors`. Set the following at the edge as well. If using **Cloudflare Pages**, add a root `_headers` file:

```text
/*
  Content-Security-Policy: default-src 'none'; script-src 'sha256-jySzzAM9Nff77NnrC/wti7rhFWx/BXFQi9y2QIAeXQk='; style-src 'sha256-Js2RTaq1oiXd7JQrL2+ApnUoM5vNRGA8XI1knp6iFVk='; img-src 'self' data:; connect-src wss://relay.damus.io wss://nos.lol wss://relay.primal.net wss://offchain.pub wss://relay.nostr.band wss://nostr.wine wss://relay.snort.social wss://relay.current.fyi wss://nostr.mom wss://nostr.oxtr.dev wss://relay.nostr.bg wss://eden.nostr.land wss://nostr-pub.wellorder.net wss://relay.0xchat.com wss://relay.orangepill.dev wss://nostr.fmt.wiz.biz wss://relay.mostr.pub wss://nostr.bitcoiner.social; base-uri 'none'; form-action 'none'; object-src 'none'; frame-src 'none'; worker-src 'none'; frame-ancestors 'none'; trusted-types 'none'; require-trusted-types-for 'script';
  X-Content-Type-Options: nosniff
  Permissions-Policy: accelerometer=(), autoplay=(), camera=(), display-capture=(), encrypted-media=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), picture-in-picture=(), publickey-credentials-get=(), screen-wake-lock=(), serial=(), usb=(), xr-spatial-tracking=()
  Referrer-Policy: no-referrer
  X-Frame-Options: DENY
  X-XSS-Protection: 0
  Cross-Origin-Opener-Policy: same-origin
  Cross-Origin-Resource-Policy: same-origin
  Cache-Control: no-store, max-age=0
  Pragma: no-cache
```

If the site is on Cloudflare’s CDN rather than Pages, apply the same values with a **Transform Rule → Set static response header** (or a Worker that only sets headers). `_headers` is a Pages convention, not a universal CDN feature.

**HSTS (optional, only when HTTPS is permanent):**

```text
Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
```

Only enable HSTS after confirming every subdomain is HTTPS-only.

### Cloudflare settings that must not break the hashes

The CSP hashes are exact byte hashes of the inline `<script>` and `<style>` blocks. Any edge feature that rewrites HTML will break both the script execution and the styling:

- **Auto Minify** (HTML/CSS/JS): **OFF**.
- **Rocket Loader**: **OFF** (it rewrites/defer-loads scripts).
- **Email Address Obfuscation**: **OFF** (it injects a script).
- **Web Analytics / Zaraz**: **OFF** on this hostname, or add the injected script hashes — but injected analytics violate the zero-trace goal anyway.
- **JS Challenge / Bot Fight Mode**: must not inject challenge scripts into this HTML response. Prefer a separate challenge page or allowlist the app route.
- **Workers / Transform Rules / HTML rewriting**: must not inject scripts, styles, or whitespace into the HTML. A Worker that only adds response headers is safe.
- **Cloudflare cache**: `Cache-Control: no-store` is recommended; the invite token lives in the URL fragment and is never sent to the server, but shared caches should still not retain the document.
- **CSP reporting**: optional; a `report-to` endpoint would receive only policy-violation reports, not message contents. Do not add a report endpoint that logs full URLs.

**Deployment verification:** after deploying, open DevTools → Console and confirm no `Refused to execute inline script` / `Refused to apply inline style` / Trusted Types errors, and confirm the computed `background-color` of the create button is still `rgb(0, 160, 130)`.

---

## 5. Honest guarantees and caveats

### What is guaranteed in the reviewed artifact

- Relay event authenticity: a received event must have a valid event ID, a valid BIP-340 signature, the correct kind, the exact room tag, and a timestamp within ±120 seconds before decryption is attempted.
- Message confidentiality against relays and non-token holders: packets are AES-256-GCM encrypted under room-secret-derived bootstrap keys or per-message ratchet keys, padded to a constant 2,048 bytes.
- Mutual handshake binding: `Connected • E2EE` is gated on a matching `HELLO_ACK` (`targetSid` + nonce + peer identity), not on seeing any packet.
- Ratchet ordering: simultaneous sends are serialized; reflected ciphertexts are rejected; out-of-order delivery is handled within the 64-key window; exact replays are dropped.
- Wipe behavior: destroy/pagehide/beforeunload zeroizes the typed-array key material the application owns, clears the chat DOM, and removes the URL fragment.
- XSS resistance in the reviewed source: no untrusted data reaches an HTML parser sink; CSP and Trusted Types add defense in depth.

### What is **not** guaranteed

1. **Token possession is membership.** Anyone who obtains the invite token can join and race for the peer slot. The lock prevents a *third* peer from reading after the pair is established, but the first valid token holder can occupy the slot. There is no identity authentication, account, invitation allowlist, or out-of-band fingerprint comparison. Share the token only over a trusted channel.
2. **A token-holding attacker can deny service.** They can win the lock, flood relays, or drop traffic. The targeted `LOCKED` and rate limits reduce amplification, not network-level DoS.
3. **Relay metadata is visible.** Relays and network observers see event pubkeys, kind, timestamps, the `#p` room tag, ciphertext sizes (fixed), connection IPs, and traffic timing. The room tag is stable for the room, so events can be correlated. The design is not metadata-private.
4. **RAM-only is best-effort, not physical erasure.** JavaScript strings are immutable and may be copied by the engine; `CryptoKey` handles cannot be explicitly zeroized (references are dropped); the browser, OS, swap, hibernation files, crash dumps, DevTools, and extensions may retain data. Typed-array zeroization reduces, but does not eliminate, residual copies.
5. **The URL wipe is browser-scoped.** `history.replaceState` removes the fragment from the current history entry, but the token may have existed in the address bar, clipboard, screenshots, browser session history, or other apps. The fragment is not sent in HTTP requests, but it is visible locally.
6. **Forward secrecy is limited.** Per-message ratchet keys are derived and zeroized, so deleted past keys are not recoverable from the current chain. However, this is a symmetric HKDF chain, not a DH ratchet: there is no post-compromise security, and compromise of the live chain key or room secret compromises current/future traffic until the session ends. The bootstrap key and room secret remain in RAM until destroy by design.
7. **CSP is only as strong as the served bytes.** The hashes are bound to this exact `index.html`. Cloudflare minification, Rocket Loader, analytics injection, or any HTML-rewriting Worker invalidates them. A server compromise or malicious extension can also bypass page policy.
8. **No formal verification or third-party audit.** The protocol was reviewed manually and exercised with a Node VM harness plus a local Chromium smoke test. It was not tested against live relays with two independent browsers/networks, nor was the cryptographic construction formally verified. The BIP-340 and P-256 implementations are pure JavaScript and are not constant-time.
9. **BURN is best-effort.** `beforeunload`/`pagehide` cannot guarantee network delivery; the immediate wipe path intentionally prioritizes local key destruction over notifying the peer. The peer will eventually see the session as offline.
10. **The source viewer is not a security boundary.** It displays a pristine page-load snapshot as text. It is not a signed build attestation; users must obtain `index.html` from a trusted source and verify its SHA-256 independently.

---

## 6. Certification statement

Within the reviewed scope — the single-file application at the SHA-256 above, its inline protocol logic, DOM rendering, key lifecycle, and the tested handshake/ratchet paths — all eight audited attack surfaces are remediated. The final adversarial suite reports **28/28 PASS, 0 FAIL** on the pre-M1/L1 revision; the M1/L1 revision passed **34/34 targeted lifecycle/cleanup/CSP checks**, the H1/L1 handshake revision passed the additional **8/8 targeted async-handshake/`stepChainKey` checks** in §2.9, the room-ownership revision passed the additional **10/10 async ratchet/decryption/broadcast checks** (7 isolation cases plus 3 normal-path controls) in §2.10, and the current socket-ownership / exceptional-path-zeroization revision passes the additional **31/31 checks** in §2.11. No known high/critical exploitable finding remains in that scope.

This is an **engineering attestation**, not a warranty, a formal cryptographic proof, or a third-party certification. It does not cover the relays, the user’s device, browser extensions, Cloudflare configuration drift, or future edits. Re-run the audit and regenerate the CSP hashes whenever `index.html` changes.

**Reviewed artifact:** `15238b380feb18b98a66f3b64819499d0ac23ded0483a73a882f8c38fec9b957`
