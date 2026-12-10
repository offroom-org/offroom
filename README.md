<p align="center">
  <img src="./offroom-logo.png" alt="offroom logo" width="96" />
</p>

<h1 align="center">[ offroom ] v1.0.1</h1>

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

## Core Security Architecture

* **End-to-End Encryption (E2EE):** Ephemeral **ECDH P-256** key exchange combined with **HKDF** key derivation and forward-secret **AES-256-GCM** message encryption.
* **RAM-Only Lifecycle:** Zero `localStorage`, zero `sessionStorage`, zero cookies, and zero IndexedDB writes. Closing the tab destroys all session state.
* **Blind Relay Routing:** Messages travel as opaque ciphertext over stateless WebSocket relays—preventing direct peer-to-peer IP leaks while keeping the relay completely blind to plaintext content.
* **Strict Hash-Pinned CSP:** Protected by a strict Content Security Policy (`script-src` and `style-src` locked via `SHA-256` hashes, `object-src 'none'`, `base-uri 'none'`, and Trusted Types enforcement) to neutralize XSS and script injection.
* **Zero Tracking:** No analytics, no third-party CDNs, and no external scripts.

## Don't Trust — Verify

`offroom` is shipped as a self-contained single HTML file (`index.html`) so anyone can inspect every line of cryptographic and network logic directly:

1. **Inspect the Source:** Read `index.html` and review the cryptographic primitives and network handlers.
2. **Verify Release Integrity:** Compare the `SHA-256` checksum of the live `index.html` served at [`offroom.org`](https://offroom.org) against the official [`v1.0.1` Release](https://github.com/offroom-org/offroom/releases) hash.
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
