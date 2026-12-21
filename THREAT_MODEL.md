# offroom v2.2.1 — Threat Model

## Scope and deployment model

`offroom` is a client-side, single-file HTML application. It has no application server, account system, database, or application-side persistent message store. The supplied release consists of `index.html`, static-host response headers, protocol documentation, and local verification tooling. When hosted, the static host serves the file; peers rendezvous and exchange encrypted relay events through the pinned public Nostr relay WebSockets in the client.

**There is no Tor-only guarantee.** This repository contains no `.onion` address, onion-service configuration, or Tor enforcement code. Tor Browser or a VPN may be selected by the user as optional network-routing choices. The client does not detect, require, or verify either one. Relay operators and the network path may observe connection metadata, including source IP unless the user's chosen network setup masks it.

## Assets to protect

- Room bearer secret carried temporarily in the URL fragment and then scrubbed from the visible address bar.
- ECDH private key material, derived root/chain/header/message keys, relay signing material, and ratchet state.
- Plaintext messages and transient UI state.
- Peer identity binding and authenticated session state.
- Message integrity, ordering/ratchet continuity, and availability of the browser session.

## Trust boundaries and adversaries

- **Other room-token holders:** possession of the bearer token is a capability to attempt room participation. It is not an account identity or proof of a real-world identity.
- **Malicious or compromised relay:** can observe metadata, delay, drop, replay, reorder, or inject relay events. Cryptographic event and packet checks are intended to reject unauthenticated or modified content; relays can still deny service and observe timing/size/channel metadata.
- **Network observer:** can observe network destinations and traffic metadata. End-to-end encryption protects message contents, not all metadata or the user's network address.
- **Malicious peer:** an authenticated peer can send unwanted content, attempt resource exhaustion within protocol limits, or retain/copy plaintext they legitimately receive.
- **Compromised browser, operating system, extensions, or hosting origin:** can read or alter code and plaintext. Client-side cryptography cannot protect a device or origin that is already compromised.
- **Physical/local observer:** may capture the screen, browser process memory, crash artifacts, or user-copied content.

## Security controls present in the supplied client

- Native browser WebCrypto for P-256 ECDH, HKDF-SHA-256, and AES-256-GCM.
- BIP-340 Schnorr verification/signing logic for relay events.
- Transcript-bound key derivation, explicit confirmation flow, peer locking, and a Safety Code intended for out-of-band comparison.
- Double Ratchet-style chain progression, header encryption, bounded skipped-key storage, packet authentication, and serialization of ratchet operations.
- Fixed-size padded wire packets and strict message-size handling.
- Independent Presence send controls: focus and visibility changes are coalesced by a 220 ms state machine. Outgoing notices carry a per-session monotonic `seq`; the receiver rejects duplicate/stale sequence values and renders notices regardless of its local toggle. Local Off removes listeners, cancels the debounce timer, and invalidates unsent queued packets. A ratchet packet whose encryption already started is dispatched atomically so the send chain is not advanced without delivery. Legacy unsequenced notices are accepted only until a sequenced notice has been received. `pagehide` wipes the room; `pageshow` and successful relay reconnects request a settled-state recheck. If all relay sockets are down, Presence and Typing timers are stopped until transport returns.
- Per-device Cover traffic scheduling: local On starts a randomized 7–15 s timer loop without consulting the peer's setting. Actual padded mode `0x02` relay packets require an established E2EE session. Off and Destroy cancel the timer and invalidate queued/in-flight cover sends.
- Typing lifecycle: input is debounced before `TYPING` sends; `TYPING`/`TYPING_STOP` carry a per-session sequence so a delayed start cannot override a newer stop. `TYPING_STOP` is sent on inactivity, local Off, blur, and peer-offline transitions. The receiver's 3.5 s timeout is cleared explicitly when the indicator is removed. Transport loss, pagehide, and Destroy clear local typing timers and the indicator. Legacy two-field controls are accepted only until the first sequenced control.
- Safe JSON cloning with prototype-pollution key rejection, bounded parsing, and DOM construction using text APIs rather than HTML injection sinks.
- No Web Storage, IndexedDB, cookies, analytics, or third-party script/font/style dependencies identified in the supplied HTML.
- One global fixed-bottom ARIA status toast for action feedback, with pointer events disabled, safe-area-aware placement, chat-composer clearance, and a single replaceable auto-hide timer. Clipboard success is reported only when copying succeeds.
- SHA-256 hash-pinned inline script and stylesheet policies in the HTML meta CSP and `_headers`.
- Static response headers include no-store directives, framing restrictions, MIME sniffing protection, referrer policy, and cross-origin isolation policies.

These are code-level controls, not a guarantee that every browser, hosting provider, or deployment preserves them. The release verifier checks inline CSP hash synchronization only; it is not a complete security scanner.

## Guarantees and non-guarantees

### Intended guarantees

- A public relay should not be able to decrypt correctly encrypted message content merely by operating the relay.
- Modification of authenticated encrypted packet contents should fail authentication.
- A matching room token alone should not make an unauthenticated relay event equivalent to a confirmed peer session.
- The client avoids intentional application-level disk persistence of keys and messages.

### Explicit non-guarantees / residual risks

- **No Tor enforcement or onion service.** Optional Tor Browser/VPN usage is outside client verification. Do not describe this release as Tor-only, onion-hosted, or anonymity-guaranteeing.
- **Metadata and IP exposure:** relays can observe connection metadata, event timing, channel identifiers, and traffic patterns. User routing choices affect source-IP visibility.
- **Availability:** relays can censor, delay, replay, or drop traffic; a network attacker can block access. There is no availability SLA.
- **Bearer-token membership:** anyone who obtains the room token may attempt to join. The token is not an identity credential and can be forwarded or leaked.
- **Safety Code limitations:** users must compare it through an independent trusted channel. A mismatch is a stop condition; a match does not protect a compromised endpoint.
- **Best-effort memory wiping:** JavaScript engines, garbage collectors, browser internals, and operating systems may retain copies. Zeroization is best effort, not a proof of erasure.
- **Variable-time arithmetic:** the pure-JavaScript BigInt affine Schnorr arithmetic is not claimed to be constant-time.
- **No remote erasure:** self-destruct and local destroy cannot force a peer to delete plaintext, screenshots, backups, or copied content.
- **Host integrity:** the live hash displayed by a page cannot independently establish that the page itself is trustworthy. Compare a release checksum obtained through a separate trusted channel.
- **No third-party certification:** this package's checks are limited and are not a formal verification, penetration test, or independent cryptographic audit.

## Operational guidance

1. Obtain `index.html` and its checksum from a trusted release channel; do not trust a hash displayed only by the same page being checked.
2. If network anonymity is required, configure and verify the user's network path independently (for example, use Tor Browser). The application itself does not enforce or attest to Tor usage.
3. Compare the Safety Code out of band after both peers report `Connected • E2EE`.
4. Treat room links as secrets. Share them only with intended participants and assume a leaked token can be reused.
5. Keep browsers and operating systems updated; avoid untrusted extensions and compromised devices.
6. Use a static host that preserves the HTML bytes and applies `_headers`; disable HTML minification/rewriting because it changes the inline CSP hashes.

## Scope of this release verification

The v2.2.1 automated suite contains 30 tests: the six v2.0.0 cryptographic/input checks plus focused regressions for Presence event coalescing, monotonic sequence rejection, independent inbound rendering, Off cancellation and ratchet-safe dispatch, Cover scheduling/cancellation/Destroy ordering, Typing debounce and timer cleanup, and UI text invariants. `scripts/build-csp.mjs --update` writes current inline hashes to both CSP policies; `--check` verifies the hashes and selected CSP/source-sink constraints. These checks do not prove complete protocol correctness, browser compatibility, live relay delivery, Tor routing, or resistance to a compromised host.


## License and disclaimer

This project is licensed under the GNU Affero General Public License v3.0 (AGPL-3.0). The software is provided without warranty of any kind. It does not guarantee anonymity, availability, secure endpoints, or remote deletion; read the limitations above before use.
