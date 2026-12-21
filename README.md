<p align="center">
</p>

<h1 align="center">[ offroom ] v2.2.1</h1>

<p align="center">
  <strong>End-to-end encrypted chat rooms in a single HTML file.</strong><br/>
  No accounts, application server, database, or intentional message storage.
</p>

<p align="center">
  <a href="./PROTOCOL.md"><strong>Protocol</strong></a> &bull;
  <a href="./THREAT_MODEL.md"><strong>Threat Model</strong></a> &bull;
  <a href="./SECURITY_AUDIT.md"><strong>Security Audit</strong></a>
</p>

---

## Overview

`[ offroom ]` is a single-file, zero-server web application built on native browser cryptography. A room is a 256-bit bearer token carried in the URL fragment (`#<43-char token>`); the fragment never reaches a web server and is scrubbed from the address bar on entry. Two peers rendezvous through public Nostr relays (kind `20420`) using a bootstrap channel, confirm keys with an encrypted ratchet handshake, compare a 64-bit Safety Code out of band, and then move to a per-session channel for Double Ratchet messages.

Network routing is not Tor-only: users may optionally choose Tor Browser or a VPN, but this client does not enforce Tor and this repository does not include an onion service. Keys, messages, and protocol state exist only in RAM. There is no `localStorage`, `sessionStorage`, cookie, IndexedDB, or analytics. The app makes no third-party runtime requests: scripts and styles are inline, the only non-inline asset reference is the same-origin favicon/social-preview image `./offroom-logo.png` declared in `<head>`, and the only network transports are the pinned relay WebSockets (plus a self-fetch of the document for the live hash when served over HTTP(S)).

## v2.2.1 implementation

### Unified feedback toast

- All transient action feedback uses one global `role="status"` toast. It is fixed to the horizontal center at the bottom, respects the device safe-area inset, and moves above the chat composer while a room is open.
- Repeated actions replace the current message and restart one hide timer. The toast does not intercept pointer input. Clipboard feedback reports success only after the Clipboard API or the fallback confirms the copy operation; failures are reported through the same toast. Destroy confirmation and completion notices also use this helper.

### Double Ratchet with Header Encryption

- **Primitives:** native WebCrypto **ECDH P-256** (private keys generated non-extractable), **HKDF-SHA-256**, and **AES-256-GCM** (12-byte nonces, 16-byte tags, AAD-bound header and body). Relay envelopes use a per-room ephemeral secp256k1 key and pure-JS **BIP-340 Schnorr** signatures with fresh CSPRNG auxiliary randomness mixed on every production signature.
- **Uniform wire format:** every packet is exactly **2,178 bytes** and exactly **2,904 base64url characters**:
  `hdrNonce(12) || headerCt(90) || bodyNonce(12) || bodyCt(2064)`.
  The 74-byte header plaintext is `mode(1) || dhPub(65) || pn(4 BE) || n(4 BE)`; the body plaintext is a 2,048-byte CSPRNG-padded buffer with a 2-byte length prefix. Modes: `0x00` bootstrap, `0x01` Double Ratchet, `0x02` cover traffic (unused fields filled with CSPRNG bytes in modes `0x00` and `0x02`).
- **Domain-separated AAD:** headers bind `offroom-hdr-v2|channelHex|senderRelayPubHex`; bodies additionally bind the header nonce and header ciphertext (`offroom-body-v2|...`).
- **DH ratchet + symmetric chain ratchet:** fresh P-256 key pairs rotate on DH turns; per-message chain keys are derived and zeroized. Out-of-order delivery is handled with at most 64 retained skipped keys (5-minute expiry, zeroized on use/eviction) and a maximum 256-step ratchet jump. A failed body authentication leaves ratchet state and skipped keys untouched. Public ratchet operations (`encrypt`, `decrypt`, `encryptCover`) are serialized through a per-ratchet FIFO queue so outbound encryption cannot interleave with an inbound DH-turn commit.
- **Transcript-bound key schedule:** the SHA-256 transcript binds the room secret, both ECDH public keys, both relay public keys, and both session IDs. All labels carry `-v2`.

### Key confirmation, Safety Code, and channel migration

- **`Verifying…` is not connected.** A matching `HELLO_ACK` only moves the room to `Verifying…`; the client then sends ratchet-mode `CONFIRM`. `Connected • E2EE` appears only after a valid ratchet-mode `CONFIRM`, `MSG`, or `PING` from the locked peer.
- **64-bit Safety Code:** `XXXX-XXXX-XXXX-XXXX`, derived with HKDF label `offroom-sas-v2` from the root key and transcript. It appears only after key confirmation, is click-to-copy, and fits a 360 px viewport. Compare it out of band to detect interception; see `THREAT_MODEL.md`.
- **Session channel migration:** the session channel (`offroom-session-channel-v2`) is derived from the ratchet root key. The client subscribes to it at session establishment, keeps the bootstrap subscription for at most about 10 seconds after confirmation (or until the first authenticated session-channel event), then sends `CLOSE` for the bootstrap subscription. Cover traffic and post-confirmation ratchet packets use the session channel.

### Privacy controls and messaging

- **Privacy panel with independent local controls, all off by default:** Presence controls only whether this device sends its own encrypted `away`/`active` state. Receivers render valid peer notices regardless of their own Presence toggle. A 220 ms canonical state machine coalesces focus and visibility events, emits only state transitions, and attaches a monotonically increasing `seq`; receivers reject duplicate and stale sequenced notices. Legacy two-field Presence packets remain accepted until a sequenced packet is observed. Off removes listeners, cancels the debounce timer, and invalidates Presence packets still waiting in the send queue. A packet whose ratchet encryption has already started is dispatched atomically; dropping a committed ratchet step would desynchronize the session. `pagehide` destroys the local room rather than sending an unreliable final Presence notice; `pageshow` and successful relay reconnects recheck the settled state. When no relay is open, the Presence state machine and local Typing timers stop until a relay is available again. Cover traffic remains per-device: On starts a local 7–15 s scheduling loop without consulting the peer's setting; actual padded mode `0x02` relay packets are emitted only after E2EE key confirmation. Off and Destroy cancel the local timer and invalidate queued/in-flight sends.
- **Randomized 12–18 s liveness heartbeat**; the peer is marked `Peer offline` after 45 s without a valid ratchet packet from the locked peer.
- **1,900 UTF-8 byte message limit.** The composer accepts up to 7,600 UTF-16 code units so multibyte text can be composed; a live byte counter appears only when fewer than 400 bytes remain and turns into an over-limit warning that disables Send. Escape-heavy payloads that still exceed the 2,046-byte encrypted body payload are refused before ratchet advance.
- **Typing indicator:** input is debounced before sending `TYPING`; activity refreshes are rate-limited, and a `TYPING_STOP` packet is sent on idle, Off, blur, or peer-offline transitions. Both sender-side timers and the receiver's 3.5 s indicator timeout are explicitly cancelled on stop/Destroy/reconnect cleanup.
- **Self-destruct timer (`Off | 15s | 30s`)** is local and best-effort: TTL is carried inside the encrypted payload, countdowns render on both sides, and expired messages are removed from DOM and RAM. TTL is not remote erasure.
- **Destroy vs. tab close:** when confirmed, **Destroy** sends an authenticated ratchet-mode `BURN` (best-effort), then wipes local secrets, DOM, timers, listeners, sockets, and URL fragment. **Closing the tab** wipes only that device immediately and sends no `BURN`; the peer sees an offline timeout.

### Input and resource limits

- **Strict room tokens:** exactly 43 canonical base64url characters decoding to 32 non-zero bytes; 16-byte tokens and malformed encodings are rejected before any room state is touched. Invalid hash-change tokens clear the fragment but never destroy an active room.
- **Event verification before decryption:** free O(1) checks run first — object shape, 64/64/128-hex `id`/`pubkey`/`sig`, kind `20420`, positive `created_at` within ±120 s, exact 2,904-character content, a single `#p` tag matching an allowed channel, rejection of our own relay pubkey, and (once locked/session-only) rejection of non-locked signers. Only then is the global **240 candidate events per 10 seconds** pre-verification budget charged, immediately before the **40 Schnorr verifications/second** budget, NIP-01 ID recomputation, and signature verification; malformed events and non-locked signers rejected by the locked-signer filter consume neither budget. Both buckets are global rather than keyed by unauthenticated `ev.pubkey`, so spoofing the peer's pubkey cannot exhaust a per-peer bucket. A global flood can still deny service for the window; this tradeoff is documented in `PROTOCOL.md`. During bootstrap/grace, only the locked peer's signer may reach `ratchet.decrypt()`, while locked-peer bootstrap replies and ratchet `CONFIRM` still decrypt.
- **Bounded maps and split rate limiting:** never-evicted fixed `globalRates` buckets plus LRU-capped `peerRates` (512); periodic/threshold pruning for seen IDs, nonces, and skipped keys; bounded inbound backlog (64) and outbox (25); 65,536-character relay frame cap.
- **Relay failure tracking and rotation:** a WebSocket that closes or errors before ever opening increments its slot's failure count once per socket (shared guard prevents `onerror`+`onclose` double counting); opening resets the count. After **3** pre-open failures the slot is marked unhealthy and rotated to an unused standby from the 18 pinned candidates when one is available. Explicit auth/kind-`20420` `OK`/`NOTICE` refusals and synchronous `new WebSocket()` throws still rotate immediately. The active-relay cap counts reserved/`CONNECTING` sockets; frames are sent only to `OPEN` sockets.
- **Hardened DOM and CSP:** `textContent`/`createElement` only, no `innerHTML`, `outerHTML`, `eval(`, `new Function`, or `document.write`; null-prototype safe JSON parser rejecting prototype-pollution keys and enforcing depth/size limits; SHA-256-pinned CSP in both `<meta>` and `_headers` with Trusted Types, `frame-ancestors 'none'`, and an exact 18-relay `wss://` allowlist. `scripts/build-csp.mjs` also fails if inline `style=` or `on*=` HTML attributes appear outside comments and raw `<script>`/`<style>` blocks. Relay refusal classification uses anchored patterns so benign words cannot mark relays unhealthy. The viewport allows pinch zoom, while the composer stays at `16px` on small screens to avoid iOS focus auto-zoom. Cover packets are accepted only on the established session channel.
- Tor Browser or a VPN may be used as an optional network-routing choice. The application does not enforce Tor, provide an onion service, or guarantee anonymity. Relays may see connection IPs and metadata.

## Verification

Everything here is verifiable from the repository with Node 20+ and zero npm dependencies.

### 1. Inspect the artifact

`index.html` is the shipped single-file app. Its inline protocol core is delimited by:

```js
/* === OFFROOM CORE START === */
...
/* === OFFROOM CORE END === */
```

The automated test suite extracts the core **from `index.html`** so it tests the shipped bytes. There are no external/third-party scripts, stylesheets, fonts, or images; the only non-inline asset is the same-origin `./offroom-logo.png` referenced for the favicon and social-preview meta tags.

### 2. Check integrity against a trusted reference

Current release artifact:

```text
SHA-256: 9cff87cc8ef5712a3511f5d4e06e6fbb174ee1e66584c0e1ad300c040d441aeb
Size:    236,175 bytes
Lines:   6,389 logical lines (6,388 newline characters; no final newline)
```

```sh
sha256sum index.html
```

When served over HTTP(S), the landing page displays a `SHA-256` line by fetching its own document bytes with `cache: "no-store"` and hashing them via WebCrypto. Clicking copies the digest. **This self-display alone cannot detect a compromised host**: compare it with the published release checksum (or a Minisign signature over the checksum) obtained from GitHub Releases or another trusted channel. Under `file://`, browser `fetch` of the local file may be unavailable, in which case use `sha256sum index.html`.

### 3. Run the automated tests and CSP checks

```sh
node --test tests/crypto-and-protocol.test.mjs
node scripts/build-csp.mjs --check
```

- The Node suite has **30 tests**: the six v2.0.0 cryptographic/input checks plus focused regressions for Presence coalescing, monotonic sequence rejection, independent receiver rendering, cancellation and ratchet-safe send ordering, local Cover scheduling/cancellation, Typing debounce/stop/timeout cleanup, and UI text invariants. It does not replace two-browser testing or exercise live relay delivery.
- `scripts/build-csp.mjs --update` recomputes and writes the inline script/style hashes into the HTML meta CSP and `_headers`. `scripts/build-csp.mjs --check` then verifies exact synchronization and requires `frame-ancestors 'none'` in `_headers` (a meta policy cannot enforce it).
- Current CSP hashes (identical in `<meta>` and `_headers`; regenerate with the commands below):
  - script: `sha256-zBH2m2TfGs2jOdaYt/eidgXz+hyBBFa+WO9pEKAUK0I=`
  - style: `sha256-fn/alf+rxfL1GsZNpznBfBEqOmrm8H2pgWwkZgiiUuk=`

### 4. Compare the Safety Code out of band

Open the room link on both devices. Wait until both show `Connected • E2EE` and the Safety Code (`XXXX-XXXX-XXXX-XXXX`). Compare the codes through a channel you already trust. If they differ, stop. See `THREAT_MODEL.md` for what the code does and does not prove.

### 5. Run offline or self-host

Open `index.html` directly via `file://` (no server and no third-party requests; relays still require Internet access, and the local favicon reference resolves only if `offroom-logo.png` is beside the file), or deploy it to any static host with `_headers` if supported. If the host rewrites or minifies HTML, CSP hashes will break; disable HTML rewriting. The hosted `_headers` applies `Cache-Control: no-store` and `Pragma: no-cache` to `/*` (all paths), plus HSTS, `X-Frame-Options: DENY`, COOP/CORP, Permissions-Policy, and `Referrer-Policy: no-referrer`.

### Testing limits

The included suite contains 30 tests, including focused state-machine and lifecycle regressions. The historical 45-test suite and synthetic two-peer relay/DOM harness were not rerun against this package. Known limitations are listed in `THREAT_MODEL.md`: variable-time BigInt affine Schnorr arithmetic, best-effort JavaScript memory wiping, bearer-token membership, relay metadata and IP visibility, limits of the page-displayed hash, and no remote deletion. The repository contains no onion-service address or configuration, and the client does not detect or enforce Tor.


### 6. Rebuild the release archive and checksums

Run from the repository root (Node 20+ and the `zip`/`sha256sum` utilities are required):

```sh
node scripts/build-csp.mjs --update
node scripts/build-csp.mjs --check
node --test tests/crypto-and-protocol.test.mjs
node --check scripts/build-csp.mjs
node --check tests/crypto-and-protocol.test.mjs

find . -type f ! -name SHA256SUMS.txt -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt
cd ..
rm -f offroom-v2.2.1-release.zip offroom-v2.2.1-release.zip.sha256
zip -qr offroom-v2.2.1-release.zip offroom-v2.2.1
sha256sum offroom-v2.2.1-release.zip > offroom-v2.2.1-release.zip.sha256
unzip -t offroom-v2.2.1-release.zip
sha256sum -c offroom-v2.2.1-release.zip.sha256
```

## Project Structure

```text
offroom/
├── index.html                        # Shipped single-file v2.2.1 app (HTML + CSS + inline JS)
├── _headers                          # Static-host headers: CSP, HSTS, COOP/CORP, no-store for /*, etc.
├── scripts/
│   └── build-csp.mjs                 # CSP hash updater and verifier
├── tests/
│   └── crypto-and-protocol.test.mjs  # Cryptographic and privacy-lifecycle regression tests
├── PROTOCOL.md                       # v2 wire format, key schedule, ratchet, lifecycle spec
├── THREAT_MODEL.md                   # Assets, adversaries, guarantees, residual limitations
├── SECURITY_AUDIT.md                 # Historical v1.2.0/v2.0.0/v2.1.0 notes and v2.2.1 change review
└── README.md
```

`offroom-logo.png` was not included in the supplied source snapshot. The HTML retains its optional same-origin favicon/social-preview reference; add the project’s authentic logo asset beside `index.html` if one is available. No substitute image has been fabricated for this package.

## License

License: GNU Affero General Public License v3.0 (AGPL-3.0).

## Disclaimer

This software is provided under the AGPL-3.0, without warranty of any kind, express or implied. It is not a guarantee of anonymity, availability, secure endpoints, or remote deletion. Review the threat model and deploy only if its limitations are acceptable.

