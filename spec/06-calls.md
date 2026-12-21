# 06 — Calls: Signaling and Media

> Source: `lib/core/services/call_signaling_crypto.dart`,
> `lib/core/services/webrtc_call_service.dart`,
> `vant_chatting/server/src/services/call_turn.service.js`.
> Spec version: 0.1-draft.

Calls have two distinct security layers:

1. **Signaling** (SDP offer/answer, ICE candidates) — end-to-end
   encrypted with the handshake below. Classical X25519 only; **no
   post-quantum KEM is used in call signaling.**
2. **Media** — WebRTC DTLS-SRTP peer-to-peer (DTLS 1.2 key agreement),
   relayed via the operator's TURN server only when NAT traversal
   requires it. Media is never handled by the application relay.

## 6.1 Identity binding

Both parties must hold each other's pinned identity bundle (§01.7). All
DH operations use the identity X25519 keys; all signatures use the
identity Ed25519 keys. Ephemeral X25519 key pairs are generated per call
and discarded at call end (`dispose()` clears all key state — best-effort,
Dart GC gives no wiping guarantee).

## 6.2 Key schedule

Notation: `IKa/IKb` = caller/callee identity X25519 keys;
`EKa/EKb` = caller/callee per-call ephemeral X25519 keys;
`‖` = concatenation; `HKDF(parts, salt, info)` = HKDF-SHA256 over the
concatenated DH outputs, output 32 bytes.

**Offer key** (caller → callee, usable before callee ephemeral exists —
enables cold-start answers on a killed app):

```
offerKey = HKDF( DH(IKa,IKb) ‖ DH(EKa,IKb),
                salt = callId, info = "vant-call-offer" )
```

**Session key** (derived at answer time, both sides):

```
sessionKey = HKDF( DH(IKa,IKb) ‖ DH(EKa,IKb)
                ‖ DH(IKa,EKb) ‖ DH(EKa,EKb),
                  salt = callId, info = "vant-call-session" )
kAB = HKDF(sessionKey, salt = callId, info = "vant-call A→B")  // caller→callee
kBA = HKDF(sessionKey, salt = callId, info = "vant-call B→A")  // callee→caller
```

All-zero DH outputs (low-order points) are rejected at every step.

## 6.3 Signaling encryption

Every signaling message (offer SDP, answer SDP, ICE candidates, call
control events) is AES-256-GCM encrypted:

- Directional keys `kAB`/`kBA` per §6.2; per-direction monotonic counters.
- Random 12-byte nonce per record.
- **AAD** = length-prefixed frame: `callId ‖ direction ∈ {a2b,b2a} ‖
  event ∥ u32be(counter)` — binds each record to call, direction, event
  type, and position.
- Wire record: `{ "n": b64(nonce12), "c": b64(ct‖tag16), "k": counter }`.
- Replay protection: sliding 64-bit window per direction; counters
  capped at 2³¹. Window is updated **only after** AEAD authentication —
  a forged record cannot poison it.
- Malformed records, out-of-range counters, and auth failures count
  toward `decryptFailures`; 8 failures → sticky `crypto_failed`, the
  call is torn down. UI must present this as "connection security check
  failed — retry," never as an accusation against the peer.

## 6.4 Fingerprint signatures (identity binding)

The DTLS-SRTP fingerprints inside the SDP are bound to the identity keys
by signature, so the relay cannot substitute SDP or downgrade the media
path:

- SDP fingerprints are extracted as `a=fingerprint:` lines; **all
  sections must agree** — differing values across m-lines are rejected
  (`sdp_fingerprint_mismatch`).
- **Caller signature** (`vant-call-fp-caller`, domain-bound):
  `frame(domain ‖ callId ‖ idA ‖ idB ‖ ephA ‖ u32(offerFps) ‖ offerFps…)`
- **Callee signature** (`vant-call-fp-callee`): same plus
  `ephB ‖ u32(answerFps) ‖ answerFps… ‖ SHA-256(callerSig)`.
- Verification uses the **pinned** bundle's Ed25519 key — never a
  key supplied inside the message.
- First-contact calls accept a wire-supplied bundle only through
  explicit `*FirstContact` paths that still enforce pin-consistency
  (`pinned_peer_bundle_conflict` on mismatch).

## 6.5 Call flow

1. Caller `beginOffer`: ephA generated, `offerKey` derived, caller
   fingerprint signed over the OFFER SDP's DTLS fingerprints.
2. Callee `decryptOffer`: derives `offerKey` from identity keys + ephA
   (no callee ephemeral needed — works on cold start), decrypts SDP.
   Optionally `prepareAnswer` pre-verifies the caller signature and
   pre-derives session keys during ringing.
3. Callee `beginAnswer` (at answer time): ephB generated, caller
   signature verified, callee fingerprint signed over BOTH SDPs'
   fingerprints + caller signature hash, session keys derived.
4. Caller `completeHandshake`: verifies callee signature, derives
   session keys. Per-direction AEAD begins.

## 6.6 Media path

- WebRTC peer connection: DTLS-SRTP media encryption (SRTP AES-GCM or
  AES-CBC suites per WebRTC defaults), DTLS handshake provides
  authentication via self-signed certificates whose fingerprints are
  the signed values above.
- ICE servers (§6.7): Google STUN for NAT discovery; TURN relay
  (`turn.vant.chat:3478` udp/tcp, `:443` tcp) for restrictive NATs.
- When the connection is relay-only (TURN), media transits the TURN
  server **still encrypted** (DTLS-SRTP end-to-end); the TURN server
  forwards opaque SRTP packets and cannot read them.
- There is an ICE-restart/resync path (`call_resync`, `ice_restart`)
  that re-runs fingerprint verification on new SDP.

## 6.7 TURN credentials

TURN uses coturn's REST API: per-call credentials
`username = <expiry>:<deviceId>`, `credential = base64(HMAC-SHA1(username,
TURN_SECRET))`, TTL 15 min default (env-configurable, max 60 min). The
shared secret never ships in the app; credentials are fetched over the
authenticated signaling channel (`call_ice_servers` event).

## 6.8 Honest limitations

- **No post-quantum in calls.** Call signaling is classical X25519; a
  future quantum adversary recording DTLS-SRTP media could decrypt it.
  PQ protection applies to *messages* (v3/v3s), not calls.
- DTLS-SRTP media keys are derived from the DTLS handshake, not from the
  signaling session keys — the fingerprint signatures bind the DTLS
  certificates to identities, but media confidentiality rests on DTLS
  (classical).
- A compromised relay can still drop/delay calls (DoS parity — it can
  refuse delivery anyway) and can inject garbage candidates bounded by
  the 8-failure crypto threshold.
- `prepareAnswer` does crypto work during ringing; failure falls back to
  the full path at answer time (correctness preserved).
- Voice-call *content* (audio) is not accessible to the relay in either
  P2P or TURN-relayed mode.
