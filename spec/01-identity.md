# 01 — Identity

> Source: `lib/core/services/identity_service.dart`,
> `lib/core/crypto/pq_kem_service.dart`,
> `lib/core/services/identity_announcement_service.dart`.
> Spec version: 0.1-draft.

## 1.1 What an identity is

Each app install holds a **device identity** consisting of three
independent key pairs:

| Key | Algorithm | Purpose | Public size | Private size |
|---|---|---|---|---|
| Agreement | X25519 | Key agreement: ratchet root key, sealed-sender DH, call DH | 32 B | 32 B seed |
| Signing | Ed25519 | All signatures (see §1.5 domains) | 32 B | 32 B seed |
| Post-quantum | ML-KEM-768 (FIPS 203) | Encapsulation key for `v3:`/`v3s:` | 1184 B (ek) | 2400 B (dk) |

The X25519 and Ed25519 pairs are generated together at first launch; the
ML-KEM-768 pair is generated alongside them on fresh installs, or lazily
on upgrade for installs that predate PQ support. All private material is
generated on-device and never transmitted.

## 1.2 Identity bundle (wire format)

The public identity is published as a **bundle** — exactly 65 bytes:

```
[ version : 1 byte ][ x25519 public : 32 bytes ][ ed25519 public : 32 bytes ]
```

- `version` is currently `1`. Parsers MUST reject any other version or any
  length ≠ 65.
- The bundle is base64-encoded for transport (`identityBundle` field in
  `register`, announcements, first-contact call setup).
- The ML-KEM-768 public key is **not** inside the bundle; it is published
  separately, certified by an Ed25519 signature (§1.6).

## 1.3 Device identifier

The `deviceId` is a decimal string of `DateTime.now().millisecondsSinceEpoch`
at first launch. It contains **no** phone number, email, name, IMEI,
hardware fingerprint, or account reference. It is the routing address used
by the relay (§07) and is bound to the identity by proof-of-possession
signatures (§1.5).

**Orphan rule:** if the `device_id` preference survives but the identity
keys are confirmed absent (secure-storage read succeeded, returned
nothing), the device cannot prove ownership of that ID. The client sets
`requiresNewDeviceId` and mints a fresh ID + identity through a
user-confirmed flow. A *failed* secure-storage read is treated as
"unreadable," never as "missing" — the client never silently rotates IDs.

## 1.4 Key storage — the honest version

Private keys are `extract()`ed to raw bytes, base64-encoded, and written
to `flutter_secure_storage`:

- **Android:** EncryptedSharedPreferences — AES-256-GCM payload encryption
  with an RSA-OAEP-wrapped master key held in Android Keystore
  (`keyCipherAlgorithm: RSA_ECB_PKCS1Padding`,
  `storageCipherAlgorithm: AES_GCM_NoPadding`, `resetOnError: false`).
- **iOS:** Keychain items under account `VantIdentityKeys`, accessibility
  `first_unlock_this_device` — readable while the device is locked after
  first unlock (required to answer calls on a locked phone), excluded from
  iCloud backup and device-to-device transfer, `synchronizable: false`.

Consequences, stated precisely:

- The identity private keys are **app-readable bytes**, not opaque
  hardware-keystore key objects. The hardware protects the *storage
  encryption key*, not the key material itself. This is the same model
  Signal uses for its identity keys.
- **ML-KEM-768 cannot be a hardware-keystore key object at all** — neither
  Android Keystore nor the Secure Enclave supports ML-KEM. It is stored
  exactly like the classical keys.
- "Private keys cannot be exported" is true in the narrow sense that no
  app API, backup, or sync path exports them; it is false if read as "the
  bytes are hardware-bound." A root/jailbroken device or a compromised
  keystore can extract them.
- Ratchet session state and group sender keys use the same storage
  mechanism under separate accounts (`VantRatchetStore`,
  `VantGroupKeyStore`).

## 1.5 Signing domains

Every signature is domain-separated. Two framing conventions exist:

**Payload framing** (`_payload`, used by `signBinding`, `signRegistration`,
`signAnnouncement`, `signCapabilities`, `signCallMaterial`,
`signLicenseRedeem`):

```
utf8(domain) || '|' || utf8(deviceId) || '|' || material [ || '|' || utf8(nonce) ]
```

**Domain-bound framing** (`domainBoundMessage`, used by
`signBytes`/`verifyDomainSignature` for `vant-caps`, `vant-call-fp-*`,
`vant-msg`, `vant-pqkey`):

```
u32be(len(domain)) || utf8(domain) || message
```

Domains in use:

| Domain string | Purpose |
|---|---|
| `vant-bind` | Proof-of-possession at registration: binds deviceId + bundle + server nonce |
| `vant-reg` | Login/registration signature: deviceId + server nonce |
| `vant-announce` | Self-signed identity announcement: deviceId + bundle |
| `vant-caps` | Capability advertisement (domain-bound path) |
| `vant-call` | Per-call material signing |
| `vant-call-fp-caller` | Caller fingerprint signature (domain-bound) |
| `vant-call-fp-callee` | Callee fingerprint signature (domain-bound) |
| `vant-msg` | Sealed-sender sender authentication |
| `vant-pqkey` | ML-KEM public-key certification |
| `vant-lic-redeem` | License-file redemption proof |

The domain-bound allowlist is exactly `{vant-caps, vant-call-fp-caller,
vant-call-fp-callee, vant-msg, vant-pqkey}` — other domains cannot be
reached through `signBytes`. A signature produced for one domain is
invalid for every other; the `deviceId` inside every payload blocks
cross-device replay.

## 1.6 Capability announcements and PQ key certification

Capabilities (`e2e_msg`, `pq_mlkem768`, …) are advertised to contacts over
the relay inside a **signed** announcement:

- Canonical form: up to 16 capabilities, each ≤64 chars matching
  `^[a-z0-9_.:-]+$`, trimmed, lowercased, de-duplicated, sorted.
- Signed material (`capabilityMaterial`):
  `u16be(len(targetDeviceId)) || targetDeviceId || u64be(sequence) ||
  for each capability: u16be(len) || capability`.
- Sequence numbers are persisted and monotonic — a replayed older
  announcement is rejected. The signature covers the *target* device ID,
  so an announcement signed for one contact cannot be replayed to
  another.
- Verification uses the Ed25519 key inside the announced bundle; the
  bundle itself must already be pinned/verified (§1.7).

The ML-KEM-768 public key is certified separately: the owner signs
`domainBoundMessage('vant-pqkey', utf8(deviceId) || ek_bytes)` with its
Ed25519 identity key. Receivers verify against the pinned bundle's
Ed25519 key, require exactly 1184 bytes, and reject the all-zero key.
Peers MUST NOT send `v3*` envelopes to a device whose PQ key lacks a valid
certification.

## 1.7 Trust on first use (TOFU) and pinning

- A peer's identity bundle is **pinned** on first verified contact (QR
  scan, invite link, or accepted connection request). All later
  cryptographic operations resolve keys exclusively from the pinned
  bundle; wire-supplied bundles are accepted only in explicit
  first-contact paths and MUST match any existing pin or the operation
  fails (`pinned_peer_bundle_conflict`).
- Announcements are self-signed; the signature proves the sender holds
  the Ed25519 key inside the claimed bundle, not that the bundle belongs
  to a particular human. Identity is per-device, not per-person — losing
  a device means losing that device's identity (there is no multi-device
  or account recovery).
- There is no safety-number/verification UI requirement for messaging;
  calls additionally sign DTLS fingerprints with the identity keys (§06),
  which binds the WebRTC media path to the same identity.

## 1.8 What the relay sees of identity

At registration the client sends `identityBundle`, `identitySig`
(`vant-bind`), and `registerSig` (`vant-reg`) plus a server-issued nonce.
The relay stores the bundle and device→socket binding to route messages
and to verify that a sealed-sender claim is signed by the registered
identity. The relay **cannot** derive any private key from the bundle.
