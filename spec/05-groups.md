# 05 — Group Messaging (Sender Keys)

> Source: `lib/core/services/group_crypto_service.dart`.
> Spec version: 0.1-draft.

Group messages use a **sender-key** construction: each member who sends
generates a random symmetric key, distributes it to every other member
over their pairwise sealed 1:1 channel, and encrypts group frames under
it. The relay routes and stores group frames but never holds a group key.

## 5.1 Sender key

- 256-bit random AES key, generated fresh whenever the membership
  fingerprint changes.
- `kid` = base64 of 9 random bytes — identifies which key epoch sealed a
  frame. Frames from different senders/epochs coexist; receivers keep up
  to **8 keyIds per sender** (oldest evicted first).
- Stored per group in secure storage (`vant_gk_v1:<groupId>`): own key
  plus `{senderDeviceId → {kid → keyB64}}` for peers.

## 5.2 Membership fingerprint and rotation

```
memberHash = base64( SHA-256( utf8( sorted(memberIds ∪ {self}).join(",") ) ) )
```

Before every group send, the sender recomputes `memberHash` over the
current roster. If it differs from the stored key's `memberHash` — i.e.,
anyone joined or left — a **new sender key is generated**, a `VGK1:`
distribution message is prepared, and the new key is distributed to all
members *before* the group frame is emitted.

Consequences:

- A removed member retains old keys (they can read history up to removal)
  but receives no new key — they cannot decrypt subsequent frames.
- A re-added member receives the new key and can read from re-addition
  forward, not the gap.
- Rotation is **lazy**: it happens on the next send after membership
  change, not at the moment of the change. Frames sent between the
  membership event and the next send still use the old key — the sender
  SHOULD distribute promptly; implementations trigger distribution as
  part of the membership-change flow.

## 5.3 Key distribution (`VGK1:`)

The group key travels as the `t` (text) field of a normal **sealed 1:1**
payload to each member:

```
VGK1: + base64url( JSON({ "g": groupId, "kid": keyId, "k": base64(key32) }) )
```

- Recipients MUST have a pinned identity bundle — members without one are
  skipped; **a group key never travels over the legacy XOR channel**.
- Because it rides the sealed pairwise channel, the relay sees only a
  1:1 ciphertext between the distributor and each member.
- Receivers store the key under the *sender's* device ID (the `s` field
  verified inside the seal), keyed by `kid`.
- Distribution payloads are consumed by `maybeHandleKeyDistribution`
  before bubble rendering and never displayed as chat messages.

## 5.4 Group frame encryption

```
frame = "v2g:"/"v3g:" + base64url( JSON({ "kid": keyId,
                                         "ct": b64(nonce12‖ct‖tag16) }) )
plaintext = UTF8(messageText)          // the same inner payload JSON
                                       // used for 1:1, unpadded
```

- AES-256-GCM under the 256-bit sender key, random 12-byte nonce,
  **no AAD**, no bucket padding.
- `v3g:` is emitted only when **every** current member's pairwise channel
  is post-quantum (`canSealPqTo` for all) — i.e., it certifies that key
  *distribution* was PQ-protected. The frame cipher itself is identical
  in `v2g:` and `v3g:`; there is no PQ primitive inside the group frame.
  Honest caveat: group *content* confidentiality rests on the symmetric
  sender key, which is information-theoretically secure against the
  relay regardless of `v2g:`/`v3g:`; the prefix only describes the
  distribution channel's strength.

## 5.5 What the relay sees for groups

- Group roster and membership events (it routes fan-out and stores group
  metadata).
- Per-member `VGK1:` deliveries as ordinary sealed 1:1 ciphertexts —
  indistinguishable from chat traffic.
- Group frames `v2g:`/`v3g:` addressed to the group, with sender
  attribution per the transport rules of §07 (group sends are not
  sealed-sender wrapped; the transport `senderDeviceId`/registered socket
  identifies the sender to the relay).
- Frame sizes and timing.

## 5.6 Limitations

- **No forward secrecy within an epoch**: the sender key is static until
  membership changes; compromise of a member device exposes that sender
  key's epoch. There is no per-message ratchet inside groups.
- **No post-compromise healing** specified.
- Removed members keep keys for epochs they legitimately received —
  standard sender-key semantics (same as Signal's Sender Keys / MLS
  without the tree).
- A malicious *member* can always read group traffic — sender keys
  protect against the relay, not insiders.
- Membership fingerprint uses device IDs; two members on the same device
  ID set ordering is deterministic but the hash is not keyed — it is a
  change detector, not a secret.
