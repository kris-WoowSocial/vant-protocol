# 08 — Media Files (Images, Voice, Documents)

> Source: `lib/core/crypto/media_crypto.dart`,
> `lib/core/services/media_service.dart` (call sites),
> `vant_chatting/server/src/services/s3_media.service.js`.
> Spec version: 0.1-draft.

## 8.1 Per-file encryption

Every uploaded media file gets a **fresh random 256-bit AES-GCM key and
12-byte nonce** — independent of the message ratchet and of every other
file:

```
key    = random 32 bytes
nonce  = random 12 bytes
packed = nonce ‖ AES-256-GCM-Encrypt(key, plaintext) ‖ tag16
blob   = base64(packed)                      // uploaded to object storage
digest = base64( SHA-256(packed) )           // integrity check
```

The object store (S3) receives only `blob` — it never sees the key,
the digest, or any plaintext metadata beyond the opaque token.

## 8.2 Key transport

The key and digest travel **only inside the sealed message payload** as
part of the media reference in the `t` field:

```
MEDIA:<token>|<keyB64>|<digestB64>     // also IMAGE:/FILE:/AUDIO:
token|key|digest  →  MediaRef{token,key,digest}
```

- `token` alone (no `|`) = legacy XOR blob (§02.6), decryptable for
  history only.
- The server may see the bare `mediaToken` outside the envelope for
  download-count lifecycle tracking — it is an opaque storage token,
  not key material.

## 8.3 Download and verification

```
download blob → base64 decode → packed
verify SHA-256(packed) == digest        // constant-time compare
       → reject BEFORE any decryption if mismatch
AES-256-GCM-open(packed, key)           // nonce from packed[0:12]
```

The digest check runs before AEAD open so a tampered or foreign blob is
rejected before plaintext is produced (defense in depth — GCM would
catch it anyway).

## 8.4 What the relay/storage sees

- Opaque ciphertext blob + token + file size (S3 object size reveals
  approximate plaintext size — padding is NOT applied to media).
- Upload/download timestamps and counts (lifecycle tracking).
- Inside the message: `mediaKind` + `mediaToken` transport hints.

The relay/storage **cannot** decrypt media: keys exist only inside the
sealed envelope on the two devices.

## 8.5 Limitations

- Media blobs are not size-padded — object size ≈ plaintext size.
- Legacy XOR blobs (`token` without key material) remain decryptable by
  anyone with the compiled-in static key — read-only history path.
- View-once (`vo:1`) is a client-side UX constraint: the media token is
  not pre-fetched, but the blob itself remains accessible to anyone
  holding the token+key until lifecycle cleanup. "View once" is not
  cryptographic expiration.
- `secure_image_encryption.dart` (random-key-per-call, cannot
  round-trip) is dead code on no live path — documented in §02.6.
