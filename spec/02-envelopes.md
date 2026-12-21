# 02 — Envelope Formats

> Source: `lib/core/services/message_crypto_service.dart`,
> `lib/core/services/group_crypto_service.dart`,
> `lib/core/services/encryption_service.dart`,
> `lib/core/constants/security_constants.dart`.
> Spec version: 0.1-draft.

All multi-byte binary fields inside JSON envelopes are standard base64;
the outer JSON is UTF-8, base64url-encoded (no padding requirement), and
prefixed with a version tag. Unless stated otherwise, `ct` fields are
AES-256-GCM `SecretBox.concatenation()` = `nonce(12) || ciphertext ||
tag(16)`, base64-encoded.

## 2.1 Dispatch order

Inbound payloads are classified strictly by prefix:

```
v3s: → v2s: → v3: → v2: → v2g:/v3g: (group path) → legacy (XOR/base64)
```

Anything unrecognized falls to the legacy path (§2.6). A payload that
claims a prefix but fails to parse/decrypt is **dropped**, never
re-interpreted under a weaker format.

## 2.2 `v2:` — classical ratchet envelope

Produced by `RatchetCore.encrypt` for per-peer sessions without PQ.

```
v2: + base64url( UTF8( JSON({
  "e":   base64(ephemeralX25519Public, 32B),   // sender's current ratchet ephemeral
  "n":   int,                                   // message index on this chain
  "pn":  int,                                   // messages sent on previous chain
  "b":   1,                                     // optional — bootstrap chain flag
  "ct":  base64(nonce12 || ciphertext || tag16)
}) ))
```

- `e` is the sender's *ratchet ephemeral* public key (rotates on every
  DH ratchet step), NOT the identity key.
- `b:1` marks bootstrap-chain frames sent before the peer's ephemeral is
  known (§03.3). Omitted (=0/false) on ratcheted frames.
- AEAD AAD (§03.5): `"v2|" + e + "|" + n + "|" + pn` — all ASCII decimal
  except `e` which is the base64 string as transmitted.

## 2.3 `v3:` — post-quantum ratchet envelope

Identical structure to `v2:` with three additions:

```
v3: + base64url( JSON({
  "e", "n", "pn", "ct",               // as v2
  "pq":  int,                         // sender's current KEM epoch (≥1)
  "ka":  int,                         // latest peer epoch the sender has acked
  "kct": base64(ML-KEM-768 ciphertext, 1088B)  // present until acked
}) )
```

- `kct` carries the epoch's ML-KEM encapsulation ciphertext. It is
  re-attached to **every** outbound frame until a peer frame arrives with
  `ka >= pq` (proof the peer decapsulated it). This guarantees delivery
  of the epoch secret even if frames are reordered or lost.
- AEAD AAD: `"v3|" + e + "|" + n + "|" + pn + "|" + pq + "|" +
  (kct ?? "-") + "|" + ka`.
- Cross-protocol fields are rejected: a `v3:` frame with `b:1`, or a
  `v2:`-session receiving `pq`/`kct`, is malformed.

## 2.4 `v2s:` / `v3s:` — sealed sender

Sealed sender wraps a complete `v2:`/`v3:` envelope so the relay-visible
transport fields contain no sender identity. Full construction in §04;
wire shape:

```
v2s: + base64url( JSON({ "e": ephPubB64, "ct": boxB64 }) )
v3s: + base64url( JSON({ "e": ephPubB64, "kct": kemCtB64, "ct": boxB64 }) )
```

The decrypted `ct` plaintext is itself a JSON object:

```
{ "s": senderDeviceId, "sig": base64(Ed25519 sig), "m": "<inner v2:/v3: envelope>" }
```

- `sig` = Ed25519 signature (domain `vant-msg`, domain-bound framing)
  over `utf8(recipientDeviceId) || utf8(innerEnvelope)`.
- `v3s:` adds an ML-KEM-768 encapsulation to the recipient's certified PQ
  key; the seal key is the hybrid of X25519-DH and ML-KEM shared secrets
  (§04.2).

## 2.5 `v2g:` / `v3g:` — group frames

Group messages are NOT ratcheted. Each sender holds a random 256-bit
sender key per membership epoch (§05):

```
v2g:/v3g: + base64url( JSON({ "kid": keyId, "ct": boxB64 }) )
```

- `kid` = base64 of 9 random bytes identifying which sender key sealed
  the frame.
- `ct` = AES-256-GCM(`utf8(plaintext)`) under the sender key, random
  12-byte nonce, **no AAD**.
- `v3g:` vs `v2g:` is a label only — the group frame encryption is
  identical AES-256-GCM either way. The distinction records whether every
  member's *pairwise channel* was post-quantum when the sender key was
  generated (it describes how the key was distributed, not the frame
  cipher). See §05.4 for the honest caveat.

## 2.6 Legacy formats (read-only)

Two legacy encodings survive for history and un-upgraded peers:

1. **Legacy XOR** — base64 of `plaintext XOR 'pear_messaging_xor_key_2024'`
   (the key string is compiled into the app binary; this is obfuscation,
   not encryption). Decrypt path only; new sends never use it.
   `EncryptionService.decryptMessage` also accepts raw base64 as a
   fallback.
2. **`secure_image_encryption.dart`** — a per-call random-key "encrypt"
   that cannot round-trip (encrypt and decrypt each generate fresh
   random keys). Dead/broken code retained for media-service
   compatibility; it is not on any live send path.

## 2.7 Inner payload fields (inside the ratchet plaintext)

The JSON plaintext padded before ratchet encryption uses short keys:

| Key | Type | Meaning |
|---|---|---|
| `t` | string | Message text / media ref (`MEDIA:`, `IMAGE:`, `FILE:`, `AUDIO:`) / `VGK1:` key-distribution control |
| `ts` | int ms | Sender-side send timestamp (survives transport envelopes lacking `timestamp`) |
| `rt` | object | Reply-to `{messageId, content, senderName}` |
| `fn`,`fs` | string,int | File name, size |
| `c` | 0/1 | Compressed flag |
| `d` | int | Audio duration (ms) |
| `w` | string | Voice waveform data |
| `ex` | int ms | Disappearing-message expiry |
| `vo` | 0/1 | View-once |
| `np` | 0/1 | Disable link previews (peer renders plain URL) |
| `fwd` | 0/1 | Forwarded marker |
| `auto` | 0/1 | Auto-message (e.g., friend-request greeting) |

## 2.8 Size discipline

Ciphertext size is coarsened by §03.4 padding for ratchet envelopes.
Sealed envelopes (`v2s:`/`v3s:`) are padded *inside* — the inner ratchet
plaintext is bucket-padded before encryption, so the outer seal adds a
roughly constant overhead (~300–400 bytes for `v2s:`, ~1.5 KB for
`v3s:` due to the 1088-byte KEM ciphertext). Group frames and media are
not bucket-padded.
