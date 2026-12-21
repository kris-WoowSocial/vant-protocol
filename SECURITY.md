# Security Policy

## Reporting a vulnerability

If you believe you have found a security vulnerability in the Vant Chat
protocol, client, or relay — including a flaw in the cryptographic
construction described in this repository — please report it privately:

- **Email:** security@vant.chat
- **PGP:** *(key to be published)*

Please include:

- A description of the issue and its security impact
- Steps to reproduce, or a proof-of-concept if you have one
- The protocol version / app version affected

We aim to acknowledge reports within 72 hours and will coordinate a
disclosure timeline with you. We do not currently run a bug bounty
program.

## Scope

In scope:

- Cryptographic protocol flaws described in `spec/`
- Client implementation flaws reachable via the relay or a malicious peer
- Relay implementation flaws affecting confidentiality or integrity

Out of scope:

- Denial-of-service against the relay infrastructure itself
- Issues requiring physical access to an unlocked device
- Vulnerabilities in third-party components (Flutter, WebRTC, OS) —
  report those upstream

## Known limitations (as of draft 0.1)

These are documented in `spec/00-overview.md` and are **not**
vulnerabilities — they are honest boundaries of the current design:

- No independent third-party audit has been performed.
- The ML-KEM-768 implementation is pure Dart (`cipherlib`) and does not
  guarantee constant-time execution.
- The relay necessarily observes routing metadata (device identifiers,
  timestamps, IP addresses, timing) — see `spec/07-transport.md`.
- Notification previews may carry message text through Apple/Google push
  infrastructure unless the recipient disables previews — see
  `spec/07-transport.md` §Push notifications.
- A legacy XOR obfuscation layer (static key, compiled into the app)
  remains for backward compatibility with pre-E2EE builds — read-only
  decrypt path, see `spec/02-envelopes.md` §Legacy.
