<p align="center">
  <img src="./offroom-logo.png" alt="offroom logo" width="96" />
</p>

<h1 align="center">[ offroom ] v1.2.0</h1>

<p align="center">
  <strong>Zero-trace, end-to-end encrypted chat rooms that live strictly in RAM.</strong><br/>
  No accounts. No databases. Zero disk storage.
</p>

<p align="center">
  <a href="https://offroom.org"><strong>Live App: offroom.org</strong></a> •
  <a href="./SECURITY_AUDIT.md"><strong>Security Audit</strong></a> •
  <a href="./LICENSE"><strong>AGPL-3.0 License</strong></a>
</p>

---

## Overview

Most "private" messaging apps still require phone numbers, accounts, or central servers that store metadata. **`[ offroom ]`** is a single-file, zero-server web application built on native browser cryptography (**Web Crypto API**).

Every chat room is ephemeral: cryptographic keys and messages exist exclusively in volatile browser memory (**RAM**) and are permanently wiped the moment you close or destroy the session.

## v1.2.0 Zero-Trace Features

### Mobile-first interface polish

* **Segmented Self-Destruct Pill (`Off | 15s | 30s`):** The native `<select>` dialog is gone. An inline `role="radiogroup"` with three `role="radio"` pills sits directly above the composer, uses the warm Amber & Paper palette, and supports arrow-key navigation. It can only produce the audited numeric TTL values `0`, `15`, or `30`.
* **Left-Aligned Room Header:** The `[ offroom ]` wordmark sits above the connection badge (`● Connected • E2EE`) and 4-digit verification PIN; the tabular-numeral capsule is aligned to the left edge beneath the wordmark, while `Copy Link` and `Destroy` stay right-aligned with equal 38–40 px heights at 360–430 px and desktop widths. The home version pill is bottom-grounded against the wordmark rather than vertically centered.
* **Directional Chat Bubbles:** Outgoing messages are amber-tinted, right-aligned, and use a `14px 14px 4px 14px` radius. Incoming messages are parchment-toned, left-aligned, and use `14px 14px 14px 4px`. Bubbles cap at 82% width on mobile and 72% on desktop, with anywhere wrapping for long unbroken strings. Presence notices render as centered pill dividers.
* **Mobile Composer Dock:** The composer has a subtle top border, a clear green focus ring, 10 px input/Send radii, and `env(safe-area-inset-bottom)` padding. Home cards share the same refined spacing, type hierarchy, and radii.

### Privacy and lifecycle guarantees

* **Live `index.html` SHA-256 Verifier:** The landing page fetches its own raw HTML bytes into RAM with `cache: 'no-store'` and displays the SHA-256 above the footer. Compare it with the published checksum below; clicking the line copies only the 64-character digest and shows `SHA-256 copied!`.
* **4-Digit ECDH Safety PIN:** After the **ECDH P-256** handshake, both peers derive the same 4-digit code via **SHA-256** over the shared secret. Compare it out of band to detect man-in-the-middle tampering; mismatched PINs mean the peers are not talking directly.
* **Auto-Wipe Ephemeral Messages (`15s` / `30s`):** The sender selects a TTL, the encrypted payload carries the TTL metadata, and both peers show a live second-by-second countdown. At zero, the message is removed from RAM (including the sender outbox) and its DOM node is deleted; `Destroy` clears every pending timer immediately.
* **Encrypted Tab Visibility Alerts (`visibilitychange`):** When the tab is hidden or shown, the client sends a fixed-size-padded, **AES-256-GCM** encrypted presence packet. The peer sees `Peer left the screen` or `Peer is back`; duplicate states are suppressed, and the app performs no server-side or plaintext presence logging.
* **Explicit-Only Clipboard Access:** Creating or entering a room never writes to the clipboard automatically. Clipboard access happens only on an explicit user click: `Copy Link` copies the room URL and shows `Link copied!`; the `Live SHA-256` line copies the digest and shows `SHA-256 copied!`.
* **Post-Release Audit Hardening:** Every `MSG` packet must carry an explicit `ttl` of `0`, `15`, or `30`; missing or out-of-range values are rejected. Message DOM nodes are blanked before removal, and `Destroy` immediately scrubs plaintext, outbox copies, and key material before waiting for the best-effort `BURN` relay flush.
* **Final Lifecycle Hardening:** Both `visibilitychange` listeners are session-scoped and removed on every destroy/wipe path. Every room-owned timeout and interval—TTL wipes, countdowns, HELLO/PING/presence loops, reconnect timers, typing/presence debounces, the Destroy confirmation, and the relay `onopen` 250 ms presence send—runs through one centralized registry that is cleared synchronously on destruction. `performWipe()` then calls `closeTransports()` synchronously, so relay sockets and the `BroadcastChannel` are closed immediately and both registries remain empty after every manual `Destroy` and incoming `BURN` path. A top-of-function `session.destroying` guard makes repeated non-immediate `destroyRoom()` requests complete no-ops while a graceful `BURN` drain is in flight, while immediate `BURN`/pagehide teardown still takes precedence.

## Core Security Architecture

* **End-to-End Encryption (E2EE):** Ephemeral **ECDH P-256** key exchange combined with **HKDF** key derivation and forward-secret **AES-256-GCM** message encryption.
* **RAM-Only Lifecycle:** Zero `localStorage`, zero `sessionStorage`, zero cookies, and zero IndexedDB writes. Closing the tab destroys all session state.
* **Blind Relay Routing:** Messages travel as opaque ciphertext over stateless WebSocket relays—preventing direct peer-to-peer IP leaks while keeping the relay completely blind to plaintext content.
* **Strict Hash-Pinned CSP:** Protected by a strict Content Security Policy (`script-src` and `style-src` locked via `SHA-256` hashes, `object-src 'none'`, `base-uri 'none'`, and Trusted Types enforcement) to neutralize XSS and script injection.
* **Zero Tracking:** No analytics, no third-party CDNs, and no external scripts.

## Don't Trust — Verify

`offroom` is shipped as a self-contained single HTML file (`index.html`) so anyone can inspect every line of cryptographic and network logic directly:

1. **Inspect the Source:** Read `index.html` and review the cryptographic primitives and network handlers.
2. **Verify Release Integrity:** Compare the live `Live SHA-256` value shown above the footer (or a local `sha256sum index.html`) against the official [`v1.2.0` Release](https://github.com/offroom-org/offroom/releases) checksum:

   ```text
   2f62ad33f1e2d8db7045313b2b6fd2a451bacf3d2fca20d66a57be43310fdf25
   ```

   Artifact: **4,369 lines, 158,793 bytes** (UTF-8, single file). Click the verifier line to copy the digest (`SHA-256 copied!`), then compare it with the published release checksum.

3. **Self-Host Anywhere:** Download `index.html` and open it locally in any modern browser or deploy it to your own static host.

## Project Structure

```text
offroom/
├── index.html          # Self-contained E2EE application (HTML, CSS, Web Crypto JS)
├── _headers            # Production HTTP security headers (CSP, HSTS, Permissions-Policy)
├── SECURITY_AUDIT.md   # Threat model, cryptographic design, and security audit notes
├── offroom-logo.png    # Brand mark
└── LICENSE             # GNU Affero General Public License v3.0
```

## Disclaimer

For lawful private communication only. Users are solely responsible for all content shared.
