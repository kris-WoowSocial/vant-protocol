# 00 — Overview: Threat Model and Protocol Map

> Source: `pear_messaging/lib/core/services/{message_crypto_service,
> identity_service, call_signaling_crypto, group_crypto_service,
> identity_announcement_service}.dart`, `lib/core/crypto/{pq_kem_service,
> media_crypto}.dart`, `vant_chatting/server/src/sockets/*`,
> `services/{fcm,apns,elasticache_message,privacy_prefs}.js`.
> Spec version: 0.1-draft.

## 1. What Vant Chat is

Vant Chat is a mobile messenger (iOS/Android) with a centralized relay.
There are no user accounts: each *install* receives a random device
identifier (a millisecond timestamp rendered as a decimal string) and
establishes a per-device cryptographic identity. Contacts are added by
scanning a QR code or opening an invite link that carries the peer's
device ID; there is no phone-number or email registration.

## 2. Design goals

1. **Message confidentiality** — a passive or active network observer,
   and the relay operator, cannot read message content.
2. **Forward secrecy** — compromising a device's long-term identity keys
   does not, by itself, decrypt past message chains (ephemeral ratchet
   keys are discarded).
3. **Post-quantum confidentiality (messages)** — v3 sessions combine
   X25519 with ML-KEM-768 so confidentiality survives a break of either
   primitive.
4. **Sender privacy (sealed sender)** — when both peers support it, the
   relay and the recipient's *transport metadata* do not expose the
   sender identity outside the ciphertext; the sender is authenticated
   inside the envelope by signature.
5. **Relay minimization** — the relay stores only what is needed to
   deliver offline messages, for a bounded time (45 hours).

## 3. What the threat model does NOT cover

Stated plainly, because a spec that hides its limits is worse than none:

- **Traffic analysis.** The relay sees who messages whom, when, how often,
  and approximate message sizes (ciphertext length). Padding buckets
  (§03) coarsen size leakage but do not eliminate timing/volume analysis.
- **IP addresses.** The relay terminates TLS and therefore sees the
  connecting IP of every client. There is no anonymity network (Tor,
  mixnet) layer.
- **Push infrastructure.** Apple Push Notification service (APNs) and
  Google Firebase Cloud Messaging (FCM) deliver wake-up pushes. By
  default, notification previews may carry message text (first ~100
  characters) through Apple/Google infrastructure unless the recipient
  enables "hide message content in notifications." See §07.
- **Endpoint compromise.** A compromised or seized unlocked device, a
  malicious OS, or forensic access to device storage defeats all
  guarantees. Keys are stored in platform secure storage, not a hardware
  security module.
- **First-contact / unidentified peers.** Sealed sender requires a pinned
  identity bundle. Messages to peers without a verified bundle fall back
  to the unsealed ratchet envelope (`v2:`/`v3:`), which still provides
  E2EE but exposes the sender ID to the relay at the transport layer.
- **Group metadata.** Group membership changes are visible to the relay
  (it routes group fan-out). Group *content* is protected by sender keys
  (§05).
- **Calls.** Call *signaling* is E2EE (§06); call *media* is WebRTC
  DTLS-SRTP, which is encrypted peer-to-peer but does not include the
  post-quantum KEM — it relies on classical DTLS key agreement.
- **No independent audit.** As of this writing no third-party security
  audit has been performed. The ML-KEM-768 implementation is pure Dart
  and does not guarantee constant-time execution (§01).

## 4. Protocol map

```
                         ┌─────────────────────────────┐
   Device A ──payload──▶ │        Vant relay           │
   (any prefix)          │  Socket.IO over WSS/TLS     │
                         │  routes by deviceId         │
                         │  queues offline msgs 45 h   │
                         │  pushes via FCM / APNs      │
                         └─────────────────────────────┘
                                  │
                    ┌─────────────┴──────────────┐
                    ▼                            ▼
            ┌───────────────┐          ┌──────────────────┐
            │ 1:1 message   │          │ group message    │
            │ payloads      │          │ payloads         │
            └───────────────┘          └──────────────────┘
```

### 4.1 Message payload envelope chain (1:1)

A 1:1 message plaintext is a JSON object with short keys (`t` text, `ts`
timestamp, `fn`/`fs` file name/size, `ex` expiry, `vo` view-once, `np`
no-preview, `fwd` forwarded, `auto` auto-message, `rt` reply-to, `w`
waveform, `d` duration, `c` compressed). It is:

1. JSON-encoded, then **ISO/IEC 7816-4 padded** to the next bucket in
   `{256, 512, 1024, 4096}` bytes (§03.4).
2. Encrypted under the per-peer **double ratchet** → `v2:` (classical) or
   `v3:` (post-quantum) envelope (§02, §03).
3. Optionally wrapped in a **sealed-sender** envelope → `v2s:`/`v3s:`,
   which hides the sender ID from the relay-visible transport fields and
   authenticates the sender by Ed25519 signature (§04).

### 4.2 Group payloads

Group messages bypass the pairwise ratchet: each sender generates a
random 256-bit **sender key** per membership epoch, distributes it to
each member over that member's pairwise sealed channel as a `VGK1:`
control message, and group frames are `v2g:`/`v3g:` AES-256-GCM under
the sender key (§05).

### 4.3 Calls

Call signaling (SDP offer/answer, ICE candidates) is encrypted with a
two-stage X25519 handshake and per-direction AES-256-GCM keys (§06).
Media flows over WebRTC DTLS-SRTP, peer-to-peer when possible, relayed
through the operator's TURN server (`turn.vant.chat`) when NAT traversal
requires it.

### 4.4 Media files

Images, voice notes, and documents are encrypted **per file** with a
fresh AES-256-GCM key before upload to object storage; the key and a
SHA-256 digest travel only inside the sealed message payload (§08).

## 5. Cryptographic primitives

| Primitive | Use | Implementation |
|---|---|---|
| X25519 | Identity key agreement, ratchet DH, sealed-sender DH, call DH | `package:cryptography` |
| Ed25519 | Identity signatures, all domain-separated signing | `package:cryptography` |
| ML-KEM-768 (FIPS 203) | Post-quantum KEM for v3 sessions and v3s seals | `cipherlib` (pure Dart) |
| AES-256-GCM | All bulk encryption (ratchet messages, seals, groups, media, call signaling) | `package:cryptography` |
| HMAC-SHA256 / HKDF-SHA256 | Ratchet chain keys, root-key derivation, seal keys | `package:cryptography` |
| SHA-256 | Group membership fingerprint, media integrity digest | `package:cryptography` |
| Legacy XOR | Read-only decrypt for pre-E2EE history | static key in binary |

## 6. Versioning and negotiation

- Envelope prefixes select the format: `v2:`/`v2s:` classical,
  `v3:`/`v3s:` post-quantum, `v2g:`/`v3g:` groups.
- Post-quantum is **capability-gated**: a peer must have announced the
  signed `pq_mlkem768` capability *and* a signature-certified ML-KEM
  public key before the client will emit `v3*` envelopes to it
  (§01.6, §03.7). Peers without the capability receive `v2*` — classical
  confidentiality only.
- There is no cryptographic downgrade *attack* path in the sealed-sender
  flow: if sealing fails for a peer that advertised E2EE capability, the
  client refuses to send rather than falling back (§04.4).

## 7. Honest summary

Vant Chat's message encryption is a real double-ratchet construction with
a post-quantum hybrid mode, sender authentication by signature, per-file
media encryption, and a bounded-retention relay. Its weaknesses are
structural and disclosed: centralized relay metadata exposure, push-provider
notification previews, no anonymity network, no independent audit, and a
legacy XOR layer kept for backward compatibility. This document describes
what the code does; whether that is *sufficient* for your threat model is
a judgment only you can make.
