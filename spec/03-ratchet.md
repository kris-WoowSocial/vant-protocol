# 03 — Double Ratchet (v2 / v3 sessions)

> Source: `lib/core/services/message_crypto_service.dart` (`RatchetCore`,
> `RatchetState`), `lib/core/crypto/pq_kem_service.dart`.
> Spec version: 0.1-draft.

The 1:1 message ratchet is a Signal-inspired double ratchet, simplified:
there is no signed-prekey bundle and no X3DH — the root key derives
directly from the two devices' long-term X25519 identity keys (§01).

## 3.1 Session establishment

For each peer device ID, the client keeps one `RatchetState`:

```
sharedSecret = X25519(myIdentitySecret, peerIdentityPublic)
              // from pinned bundle — §01.7
rootKey rk   = HKDF-SHA256(ikm = sharedSecret,
                           salt = <empty>,
                           info = "vant-msg-rk", outLen = 32)
```

A fresh local **ephemeral** X25519 key pair is generated per session.
Directional bootstrap chains are derived eagerly (see §3.3).

`iAmLow` = lexical comparison of the two device ID strings
(`myId.compareTo(peerId) < 0`). It selects which bootstrap tag each side
uses, so a reflected frame can never authenticate on the wrong chain.

## 3.2 KDFs and chain stepping

All HMAC/HKDF use SHA-256. Notation: `HKDF(x, salt, info, len)` =
extract(salt, x) then expand(info, len); `HMAC(k, m)` = HMAC-SHA256.

**Ratchet step (DH or KEM epoch):**

```
(rk', ck) = HKDF-64(ikm = dh_or_hybrid_secret,
                    salt = rk,          // previous root key as salt
                    info = "vant-rk",   // ASCII
                    outLen = 64)
// rk' = first 32 bytes, ck = last 32 bytes (new chain key)
```

**Message chain step:**

```
mk_i     = HMAC-SHA256(ck_i, 0x01)      // 32-byte message key
ck_{i+1} = HMAC-SHA256(ck_i, 0x02)      // chain key ratchets forward
```

Message key `mk` encrypts exactly one padded payload under AES-256-GCM
with the AAD of §3.5. After use, `mk` and the plaintext buffer are zeroed
in place (best-effort hygiene; Dart GC gives no wiping guarantee).

## 3.3 Bootstrap chains (v2 sessions only)

Before either side knows the peer's ephemeral, messages ride a
directional bootstrap chain derived directly from `rk`:

```
sendCK_boot = HKDF-32(rk, salt=<empty>, info = bootTag)
recvCK_boot = HKDF-32(rk, salt=<empty>, info = otherBootTag)
bootTag     = "vant-boot-a" if iAmLow else "vant-boot-b"
otherBootTag= "vant-boot-b" if iAmLow else "vant-boot-a"
```

Both directions' chain keys are derived **eagerly at session creation**,
because once any DH ratchet advances `rk`, the original root key is
unrecoverable and late bootstrap stragglers could never decrypt.
Bootstrap frames carry `b:1` and are counted on `brn`/`pn` like ratcheted
frames.

**PQ sessions have no bootstrap chains** — the KEM epoch mechanism (§3.7)
is the bootstrap; the first `v3:` frame triggers `startPqEpoch`.

## 3.4 Padding (traffic-analysis countermeasure)

Before encryption, the JSON plaintext is padded with **ISO/IEC 7816-4**
to the next bucket in `{256, 512, 1024, 4096}` bytes; payloads larger
than 4096 pad up to the next multiple of 4096. Pad byte `0x80` followed
by `0x00`s. On receive, malformed padding (no terminating `0x80`) is
treated as an **authentication failure** even though GCM already
verified — defense in depth.

## 3.5 AEAD and AAD

- Cipher: AES-256-GCM, 256-bit message key, random 96-bit nonce
  (library-generated per message).
- AAD binds each ciphertext to its position:
  - v2: `"v2|" + ephB64 + "|" + n + "|" + pn`
  - v3: `"v3|" + ephB64 + "|" + n + "|" + pn + "|" + pqEpoch + "|" +
         (kctB64 ?? "-") + "|" + ka`
- Reflected frames (peer ephemeral == our own current ephemeral pubkey)
  are rejected before any crypto.

## 3.6 Ratchet steps and out-of-order delivery

- **Send:** each message consumes `mk` from the current send chain at
  index `sn`, then `sn++`. When the peer's ephemeral is known and we are
  still on the bootstrap chain, the next send first performs a DH
  ratchet step (§3.7.1).
- **Receive:** a frame whose `e` differs from the stored peer ephemeral
  `te` (or carries a newer PQ epoch) triggers a ratchet step: exhaust
  the old receive chain up to the sender's declared `pn`, derive the new
  `(rk, rck)` via `KDF_RK(DH(mySeed, e))`, reset `rn`.
- **Skipped keys:** when `n > rn`, intermediate message keys are computed
  and cached in a bounded LRU map (`"ephB64:n" → mk`, max **50** entries)
  so out-of-order deliveries still decrypt. A cached key is consumed
  **only after** its frame authenticates — a forged frame cannot burn a
  key for a message still in flight.
- **Replay:** `n < rn` with no cached key → drop. Duplicate delivery of
  an already-consumed index fails.
- **DoS bounds:** bootstrap skip `n - brn` and ratchet skip are both
  capped at 50; `_exhaust` clamps `pn` to `[0, 50]`. A forged frame with a
  huge counter cannot burn unbounded HMACs.
- **Transactional decrypt:** all ratchet advancement runs on a *clone* of
  the state; the clone is committed only after AEAD authentication
  succeeds. A forged frame leaves the live session byte-identical, so
  the next genuine frame still decrypts.

## 3.7 Post-quantum epochs (v3 sessions)

PQ sessions replace bootstrap chains with periodic ML-KEM-768
encapsulation epochs.

### 3.7.1 Epoch start (`startPqEpoch`)

Every `pqEpochLength = 100` sent messages (and never while a previous
epoch ciphertext awaits its ack), the sender:

1. Generates a fresh local X25519 ephemeral (§3.7.2 step 1).
2. Encapsulates to the peer's certified ML-KEM-768 public key →
   `(kct 1088B, ssPq 32B)`.
3. Computes `hybrid = HKDF-32(ikm = ssX25519 ‖ ssPq,
   salt = "vant-chat-pq-hybrid-salt-v3",
   info = "vant-chat-x25519-mlkem768-rk-v3")` — concatenation of the
   32-byte X25519 identity shared secret and the 32-byte ML-KEM shared
   secret. Confidential if **either** primitive survives (FIPS 203
   hybrid intent).
4. Applies `KDF_RK(rk, hybrid)` → new `(rk, sck)`; stores the pending
   epoch material (`pendingKemCt`, `pendingHybrid`, `rkPreEpoch`) until
   the peer acks.
5. Increments `pqEpoch`; `kct` rides every outbound frame's header.

### 3.7.2 Inbound epoch (`_applyPeerEpoch`)

A frame with `pq > recvPqEpoch` decapsulates `kct` with our ML-KEM secret
key, recomputes the hybrid (using our stored identity X25519 shared
secret), and derives the peer's new receive chain.

**Simultaneous rotation:** if both sides started an epoch before either
saw the other's `kct` (the sender's `ka` field < our `pqEpoch`), both
hybrid secrets must be applied in a canonical order — the side with the
lexically lower device ID applies first — so both converge on the same
root key. Implementation detail: the peer's receive chain always derives
from the *shared pre-epoch root* via `KDF_RK(preRk, hPeer)` regardless of
merge order.

After any epoch step, `sck = null`: the next send performs a plain DH
ratchet step (§3.6), which converges identically on both sides.

### 3.7.3 Ack rule

A peer frame carrying `ka >= our pqEpoch` proves the peer decapsulated
our pending `kct`; the pending material is then discarded. Until then,
`kct` is re-sent on every frame.

## 3.8 State persistence

`RatchetState` serializes to JSON (base64 fields) in platform secure
storage under `vant_ratchet_v1:<peerDeviceId>`, including skipped keys,
PQ epoch counters, and pending-epoch material. On restore, injected
closures re-supply `ssX25519` (identity DH) and `myPqSecretKey` (ML-KEM
decapsulation key) — the KEM secret is never stored inside ratchet state.

## 3.9 Honest limitations

- **Root key is static-identity-derived.** `rk` derives from the two
  long-term identity keys once; forward secrecy comes from ephemeral DH
  ratchet steps *after* the first exchange, and from ML-KEM epochs in v3.
  The very first bootstrap-chain messages (v2) are protected by
  `rk = HKDF(identityDH)` with no ephemeral contribution — compromising
  both identity keys later would expose early bootstrap traffic. In v3
  sessions there are no bootstrap messages; the first frame already rides
  a KEM epoch.
- **No post-compromise security (PCS) healing guarantee** is specified
  beyond normal ratchet behavior.
- The ML-KEM implementation is pure Dart (`cipherlib`, reference port of
  pq-crystals/kyber with FIPS 203 §7.2 modulus check and implicit
  rejection). It is **not constant-time** — acceptable here only because
  the decapsulation key sits beside identity keys of similar sensitivity
  and the shared secret feeds a hybrid KDF.
- `iAmLow` tie-breaks rely on device IDs being distinct strings; equal
  IDs cannot form a session (same install).
