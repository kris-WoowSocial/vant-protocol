# 04 — Sealed Sender (v2s / v3s)

> Source: `lib/core/services/message_crypto_service.dart`
> (`sealEnvelope`, `openSealedEnvelope`, `canSealTo`, `canSealPqTo`).
> Spec version: 0.1-draft.

Sealed sender hides the sender's identity from the relay-visible
transport layer and from the recipient's *unencrypted* view of the
envelope, while the recipient still learns and authenticates the true
sender after decryption. It is the default for 1:1 text/media messages
whenever the peer has a pinned, capability-verified identity.

## 4.1 When sealing is used

`canSealTo(peer)` requires ALL of:

1. Local identity material present.
2. A **pinned** identity bundle for the peer (§01.7).
3. The peer's signed capability announcement includes `e2e_msg`.

`canSealPqTo(peer)` additionally requires `pq_mlkem768` capability, a
signature-certified 1184-byte ML-KEM public key, and local PQ identity.

Selection: `v3s:` iff `canSealPqTo`, else `v2s:`. If sealing fails for a
peer that advertised E2EE capability, the client **refuses to send**
rather than falling back to the unsealed `v2:`/`v3:` envelope — a relay
that stripped capability announcements cannot force a downgrade
(`socket_service.dart` send path).

Unsealed `v2:`/`v3:` envelopes remain for peers without pinned identity
(first contact before bundle exchange completes) — they are still E2EE
but expose `senderDeviceId` in transport fields.

## 4.2 Construction (sender side)

```
inner  = v2:/v3: ratchet envelope of the padded payload   (§02, §03)

sealEph        = fresh X25519 key pair (ephemeral, per message)
ssX25519       = X25519(sealEph.secret, peerIdentityX25519Pub)
                 // reject if shared secret is all-zero (low-order point)

if v3s:
    (kct, ssPq) = ML-KEM-768.encapsulate(peerCertifiedPqPub)   // 1088B ct
    sealInput   = HKDF-32(ikm = ssX25519 ‖ ssPq,
                          salt = "vant-chat-pq-hybrid-salt-v3",
                          info = "vant-chat-x25519-mlkem768-rk-v3")
    ssPq zeroed after use
else:
    sealInput   = ssX25519

sealKey        = HKDF-32(ikm = sealInput, salt = <empty>, info = "vant-seal")

sig            = Ed25519_sign( domainBound("vant-msg",
                                           utf8(recipientId) ‖ utf8(inner) ) )
innerJson      = UTF8( JSON({ "s": senderId, "sig": b64(sig), "m": inner }) )

nonce          = random 12 bytes
box            = AES-256-GCM-seal(innerJson, sealKey, nonce,
                                   aad = "v2s|"+ephPubB64            (v2s)
                                         "v3s|"+ephPubB64+"|"+kctB64  (v3s))

output         = "v2s:"/"v3s:" + base64url( JSON({
                     "e": b64(sealEph.public),
                     ["kct": b64(kct) for v3s],
                     "ct": b64(nonce ‖ ct ‖ tag) }) )
```

Notes:

- The seal DH is **ephemeral-static**: a fresh `sealEph` per message
  against the recipient's long-term identity key. No forward secrecy at
  the seal layer itself — but the sealed content is a ratchet envelope,
  which provides its own forward secrecy inside.
- The `sig` binds sender authentication to `(recipientId, inner
  envelope)` — a signature cannot be replayed to a different recipient or
  with a different inner payload.
- `ssPq` (ML-KEM shared secret) is zeroed immediately after the hybrid
  derivation; `sealInput`/`sealKey` buffers are not explicitly zeroed
  (Dart GC caveat, same as §03.9).

## 4.3 Open (recipient side)

```
parse envelope → reject on: wrong prefix for available PQ identity,
                missing/extra kct, malformed JSON, eph ≠ 32 bytes
ssX25519  = X25519(myIdentitySecret, ephPub)         // reject all-zero
if v3s:   ssPq = ML-KEM.decapsulate(kct, myMlKemSecret)  // implicit rejection OK
          sealInput = hybrid(ssX25519, ssPq);  zero(ssPq)
sealKey   = HKDF-32(sealInput, "", "vant-seal")
plaintext = AES-256-GCM-open(ct, sealKey, aad as above)
           // AEAD failure → drop
inner     = JSON(plaintext); require s:String, sig:String, m:String
verify    = Ed25519_verify(domainBound("vant-msg",
                                       utf8(myId) ‖ utf8(m)),
                           sig, ed25519Pub from PINNED bundle of `s`)
           // unpinned sender → reject
require m starts with "v2:" or "v3:" → feed to ratchet decrypt (§03)
```

Every failure mode returns `null` — the message is silently dropped.
There is no unauthenticated path into the ratchet.

## 4.4 What the relay sees for a sealed message

Transport fields on `send_message` for sealed packets:

- `receiverDeviceId` — required for routing (relay always knows the
  destination).
- `encryptedPayload` — the `v2s:`/`v3s:` envelope (opaque).
- `sealed: true` — set by client, but the server **re-detects** sealing
  from the payload prefix; a forged flag cannot smuggle fields.
- `timestamp`, `messageId`.
- `body` — notification preview (§07.4); NOT part of the sealed envelope.
- `mediaKind`, `mediaToken` — opaque media lifecycle hints only when the
  inner content was a media ref; the per-file key/digest stay inside the
  ciphertext (§08).

Critically, the relay-visible payload carries **no `senderDeviceId`**:
the server authenticates the sender by the registered socket (which it
already knows) and strips sender identity before forwarding — live
delivery emits `{messageId, sealed:true, encryptedPayload, timestamp}`
with no sender field, and the offline-queue replay strips it the same
way. The real sender is recoverable only by decrypting the envelope.

## 4.5 Honest limitations

- **The relay still knows the sending socket.** Sealed sender hides the
  sender *inside the message artifact* (queued copies, forwarded
  payloads, notification metadata), not the act of sending — the relay
  observes which connection emitted the frame and when. This matches
  WhatsApp's sealed-sender model: it protects message *contents and
  stored artifacts* from sender attribution, not real-time traffic
  analysis.
- **`body` preview bypasses the seal.** The notification-preview field is
  client-supplied plaintext outside the envelope (§07.4). For text
  messages this is the first ~100 characters of the plaintext, sent to
  the relay and onward to FCM/APNs unless the recipient hides previews.
  This is the single largest gap between "relay sees only ciphertext"
  and reality.
- First-contact messages to peers without pinned bundles use unsealed
  `v2:`/`v3:` and do expose `senderDeviceId` at transport.
- The seal is unauthenticated-identity based: it proves "holder of the
  pinned Ed25519 key sent this," i.e., device identity — not human
  identity.
