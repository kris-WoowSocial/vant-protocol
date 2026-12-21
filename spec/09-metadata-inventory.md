# 09 — Metadata Inventory

Every piece of data the Vant Chat infrastructure or its subprocessors
can observe, why it is processed, how long it is retained, and how it
is deleted. This document exists because "we don't collect data" claims
are meaningless without a field-level inventory — readers should be
able to check each row against `spec/07-transport.md` and the published
client source.

**Scope note.** This inventory covers the relay, its datastore, the
offline queue, push providers (FCM/APNs), and named subprocessors. It
describes the shipping clients as of December 2026. Where a planned
change alters a row, the row says so.

## 9.1 Per-message fields the relay processes

| Field | Purpose | Persisted? | Retention |
|---|---|---|---|
| `messageId` | Dedup, delivery acks, reply threading | Queue entry only | ≤45 h (queue TTL) |
| Sender identity | Routing proof — the registered socket, not a claimed field (sealed) or `senderDeviceId` (legacy) | Queue entry (`originalSender`) | ≤45 h; stripped before recipient replay |
| `receiverDeviceId` | Delivery routing | Registrations + queue keys | Persistent while install active |
| `timestamp` | Ordering, expiry computation | Queue entry | ≤45 h |
| `encryptedPayload` | Opaque ciphertext relay | Queue entry | ≤45 h |
| `sealed` flag | Determines whether sender fields are stripped | Transient | Not stored |
| `body` (notification preview) | Push notification text | **Never stored, never logged** (`hasBody` boolean only) | Transient, in-memory |
| `mediaKind` / `mediaToken` | Download-count tracking for media | Transient + token record | Token TTL per media policy |
| `replyTo` metadata | Quoted-message rendering in pushes | Transient | Not persisted |
| `fileName`/`fileSize`/`duration`/`waveformData` | Push label derivation + receiver rendering | Transient (push path); file metadata inside sealed payload for content | Not persisted server-side |

**`body` preview — current vs. next release.** Shipping clients send up
to ~100 chars of plaintext when the *recipient* has previews enabled
(default). The next client release makes previews a *sender* opt-in
(default OFF → `body` carries only a type label). See audit F1.

## 9.2 Connection and session metadata

| Field | Purpose | Retention |
|---|---|---|
| Socket IP address | Transport routing, abuse prevention | Transient; not stored per-message |
| `deviceId` | Routing address for all traffic | Persistent while install active |
| Connection open/close times | Presence, socket lifecycle | Transient |
| Online/offline presence state | Delivery decisions | Transient |
| FCM registration token | Android push delivery | ~7 days sliding |
| APNs / VoIP push tokens | iOS push + call wake | ~30 days sliding |

## 9.3 Account-adjacent records (no accounts exist)

| Record | Contents | Retention |
|---|---|---|
| Device registration | `deviceId`, push tokens, capabilities, privacy prefs | Persistent while install active |
| Peer identity pins | Pinned bundles, signed capabilities, PQ keys | Persistent while install active |
| Blocks / connection requests | Device-id pairs, request state | Persistent while install active |
| Group metadata | Group id, member device ids, roles, VGK state | Persistent while install active |
| Display names | Optional self-chosen labels | Persistent while install active |

There is no phone number, email, contact list, or social graph stored
server-side. "Contacts" are device ids the user adds manually; the relay
learns messaging pairs transiently through routing, not through a
contact upload.

## 9.4 Call signaling metadata

| Field | Purpose | Notes |
|---|---|---|
| `callId`, caller/callee device ids | Call routing | Transient |
| Call type (voice/video), timestamps | State machine, UX | Transient |
| SDP/ICE candidates | WebRTC negotiation | Inside E2E-encrypted signaling envelopes |
| TURN credentials | Relay media traversal | Short-lived, scoped |

Call *media* is DTLS-SRTP encrypted device-to-device (or via TURN as
opaque ciphertext). The relay sees that a call happened between two
device ids and when — not the content.

## 9.5 What push providers (Apple/Google) can see

When the recipient is offline, the relay sends a push containing:

- `notification.title` — sender display name or `@user_<last5>`
  (generic `"Vant Chat"` when sealed + hide-preview)
- `notification.body` — type label, or up to ~100 chars of plaintext
  **only** when previews are enabled (see §9.1)
- `data` payload — routing fields; sealed messages carry no sender fields

Push providers necessarily see: recipient push token, payload contents,
and delivery metadata. This is why previews are opt-in.

## 9.6 Third-party processors

| Processor | Role | Data touched |
|---|---|---|
| AWS (EC2, ElastiCache Redis) | Relay host + offline queue | Ciphertext, routing metadata (§9.1–9.2) |
| Firebase Cloud Messaging (Google) | Android push | §9.5 payloads |
| Apple Push Notification service | iOS push | §9.5 payloads |
| TURN provider | Call media relay (when P2P fails) | Encrypted media ciphertext only |
| Stripe | License purchases (optional) | Payment data — no message content |

## 9.7 What never leaves the device

- Message plaintext (except the opt-in preview path above)
- Private identity keys, ratchet state, group sender keys
- Contact lists / address books (none are uploaded)
- Media file contents (per-file AES-256-GCM; keys inside sealed payloads)
- Local message history (no cloud backup exists)

## 9.8 Deletion behavior

| Data | Deletion trigger |
|---|---|
| Queue entries | 45-hour TTL, or `message_ack` on delivery |
| Push tokens | Sliding expiry (~7d FCM / ~30d APNs) |
| Registrations, prefs, group metadata | Until install removal / account reset |
| Push provider copies | Outside Vant's control — Apple/Google retention applies |

## 9.9 Known gaps (see audit)

- F4: Redis transport lacks AUTH/TLS today; fix in progress.
- F8: push-token TTLs exceed message TTL — tokens are routing
  identifiers, not content.
- The opt-in preview path means *some* message text can transit relay +
  push infrastructure by explicit user choice.
