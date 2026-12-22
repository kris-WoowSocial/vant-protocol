# Vant Chat — Security Self-Audit Report

**Date:** December 2026
**Scope:** Production client (`pear_messaging`, Flutter), relay
(`vant_chatting/server`, Node.js), public website claims, and the
protocol described in `spec/`.
**Type:** Internal self-audit. **This is not an independent third-party
audit** — it is our own structured review, published because we believe
disclosing findings (including unfixed ones) is more credible than
claiming perfection.
**Method:** Manual source review of all cryptographic paths, relay
handlers, storage layers, and every public claim on vant.chat, cross-
checked against the published specification. No fuzzing campaign or
formal verification was performed.

---

## 1. Summary

| Severity | Count | Status |
|---|---|---|
| Critical | 1 | Open — fix planned |
| High | 1 | Documented — wording corrected |
| Medium | 4 | 2 open, 2 resolved |
| Low | 3 | Documented |

The cryptographic architecture itself — double ratchet, sealed sender,
group sender keys, per-file media encryption, call-signaling handshake —
held up under review: fail-closed behavior, bounded skip caches,
transactional decrypt, domain-separated signatures, and low-order point
rejection are all correctly implemented. The significant findings are
concentrated in **metadata paths around the crypto** (notification
previews, key-storage wording, infrastructure assumptions) rather than
the primitives.

---

## 2. Findings

### F1 — CRITICAL — Notification preview sends plaintext through the relay and push providers

**Status: MITIGATED — opt-out control shipped (default remains ON)**

Every 1:1 text message includes a `body` field in the `send_message`
socket payload containing the first ~100 characters of the plaintext
message (`socket_service.dart`, `_notificationPreviewFor`). The relay
forwards this to FCM (Android) or APNs (iOS) when the recipient has not
enabled "Hide message content in notifications" — which is the **default
setting**. The preview is:

- visible to the relay in memory on every send (not persisted, not logged);
- transmitted to Apple/Google push infrastructure;
- displayed on the recipient's lock screen.

Exposure is gated by the **recipient's** privacy preference, not the
sender's — a sender cannot prevent their own message text from being
previewed to a peer who hasn't opted out.

**Impact:** The claim "the relay only ever sees ciphertext" is not
literally true for message *content* on the default configuration. The
relay and push providers can read message previews.

**Remediation shipped (Dec 2026):** a per-sender "Share message previews
in notifications" setting now controls whether `body` carries real text
or a generic `💬 Message` label, capped at 100 characters. Strict mode
forces previews off. **Default is ON** (product decision to preserve
prior UX); users who want ciphertext-only previews can opt out.
Residual exposure: on the default configuration the relay still sees
preview text in memory and push providers receive it — identical to
mainstream messengers' default behavior, but weaker than the ideal of
opt-in. Tracked for a future default flip. See
`spec/07-transport.md` §7.4.

---

### F2 — HIGH — Identity private keys are app-readable bytes, not hardware-bound keys

**Status: DOCUMENTED — public wording corrected**

X25519, Ed25519, and ML-KEM-768 private keys are extracted to bytes and
stored in `flutter_secure_storage` (Android EncryptedSharedPreferences /
iOS Keychain `first_unlock_this_device`). The hardware protects the
*storage encryption key*; the identity keys themselves are readable by
the app process. This is the same storage model Signal uses, but our
earlier documentation phrasing ("keys cannot be exported — not by the
app") overstated the guarantee. Corrected wording now appears in
`spec/01-identity.md` §1.4 and the website.

**Impact:** A compromised app process or jailbroken device can extract
identity keys. No remote attack path was identified.

---

### F3 — MEDIUM — Post-quantum scope is messages-only and capability-gated

**Status: DOCUMENTED**

ML-KEM-768 hybrid protection applies to `v3:`/`v3s:` message envelopes
and sealed-sender wraps. Call signaling and DTLS-SRTP media use classical
X25519/ECDHE only — no post-quantum component. Peers without the signed
`pq_mlkem768` capability receive classical `v2*` envelopes. This is
correct behavior (graceful downgrade by capability, not by attacker
choice) but narrower than "post-quantum everywhere" marketing implied.
Website copy now scopes the claim; `spec/00-overview.md` §3 states it
plainly.

---

### F4 — MEDIUM — ElastiCache/Redis has no AUTH or TLS configured

**Status: RESOLVED (2026-12-22)**

The replication group now has **in-transit encryption required**
(TLS 1.2+, `TransitEncryptionMode=required`) and an **AUTH token**
enforced (`AuthTokenEnabled=true`, SET strategy). The server connects
via `rediss://` with credentials from `ELASTICACHE_TLS` /
`ELASTICACHE_PASSWORD` env vars — never hardcoded. Verified live:
`Redis client connected` / `ready` in production logs.

---

### F5 — MEDIUM — Static XOR key remains as a legacy decrypt path

**Status: DOCUMENTED — read-only**

A hardcoded XOR key (`security_constants.dart`) still decrypts messages
and media sent by pre-E2EE app versions. New sends never use it. Anyone
with the app binary can decrypt legacy traffic — acceptable for
history compatibility, but it means "all messages are E2EE" is only
true for messages sent after the E2EE rollout. Documented in
`spec/02-envelopes.md` §2.6.

---

### F6 — MEDIUM — `secure_image_encryption.dart` is dead, broken code

**Status: RESOLVED (2026-12)**

A media-encryption helper generates a fresh random key per encrypt call
and a *different* fresh key per decrypt call, so it cannot round-trip.
It is referenced only by a legacy media path and is not on any live send
route (the real path is `MediaCrypto`, per-file AES-256-GCM). The broken
helper and its entire dead call chain (−1,639 lines:
`secure_image_encryption.dart`, `media_service.dart`,
`secure_image_picker.dart`, `image_message_bubble.dart`,
`secure_image_viewer.dart`) were removed from the client.

---

### F7 — LOW — Premium-tier storage/priority claims had no implementation

**Status: RESOLVED**

Pricing previously listed "priority message delivery" and "enhanced
offline storage"; no such backend behavior existed (universal 45-hour
TTL, single queue). Both bullets were removed from the pricing page.

---

### F8 — LOW — Push token TTLs exceed message TTL

**Status: DOCUMENTED**

FCM tokens (~7 days) and APNs/VoIP tokens (~30 days) persist in Redis
longer than message ciphertext (45 hours). Tokens are routing
identifiers, not content — disclosed in `spec/07-transport.md` §7.5.

---

## 3. What was verified as sound

- **Sealed sender fails closed** — unpinned senders are rejected; seal
  failure for E2EE-capable peers aborts the send rather than downgrading.
- **Ratchet decrypt is transactional** — state commits only after AEAD
  authentication; forged frames cannot corrupt session state.
- **DoS bounds** — skipped-key caches capped at 50; skip/exhaust loops
  clamped; call decrypt failures thresholded at 8.
- **Domain-separated signatures** — ten signing domains; cross-domain
  and cross-device replay blocked by construction.
- **Low-order point rejection** on all X25519 DH paths.
- **Per-file media keys** — fresh AES-256-GCM key per file, SHA-256
  integrity pre-check, keys only inside sealed payloads.
- **ML-KEM implicit rejection** handled correctly; hybrid combiner is
  confidential if either primitive survives.
- **No key material in logs** — audited logging paths emit booleans and
  IDs only.

## 4. What this audit did NOT cover

- Formal verification or side-channel analysis of the pure-Dart ML-KEM
  implementation (not constant-time).
- Fuzzing of socket handlers beyond the existing grey-box test suite.
- Penetration testing of the live infrastructure.
- The Flutter/WebRTC dependency tree.
- App-store binary equivalence to source (reproducible builds are
  planned, not yet implemented).

## 5. Disclosure

Found by internal review. Reports from external researchers are welcome
at **security@vant.chat** — see `SECURITY.md`.
