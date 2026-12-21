# 07 — Transport and Relay

> Source: `vant_chatting/server/src/sockets/{connection,chat.handlers,
> group.handlers}.js`, `services/{elasticache_message,redis_message,
> fcm,apns,privacy_prefs,identity,block}.js`,
> `pear_messaging/lib/core/services/socket_service.dart`.
> Spec version: 0.1-draft.

## 7.1 Connection

- Socket.IO over **websocket-only** transport to the relay endpoint
  (TLS terminated at nginx/ALB in front of Node.js).
- On connect, the client emits `register`:

```
{ deviceId, platform, isForeground, clientVersion, capabilities[],
  identityBundle, identitySig ("vant-bind"), registerSig ("vant-reg"),
  lastProfileSyncAt?, privacyPrefs{blockUnknownMessages,
    silenceUnknownCallers, hideNotificationPreview}?,
  avatarUrl?, avatarUpdatedAt? }
```

- The server issues a nonce challenge; `identitySig`/`registerSig` are
  Ed25519 signatures over it (§01.5). Registrations that fail identity
  verification are rejected or flagged; only `identity_required` /
  `identity_conflict` rejections may trigger client-side ID recovery.
- The relay maintains `deviceId → socketId` and persistent device
  registration records (needed to route to offline devices).

## 7.2 Sending a 1:1 message

Client emits `send_message`:

```
{ messageId, receiverDeviceId, encryptedPayload, timestamp,
  sealed?(client hint — server re-derives from payload prefix),
  senderDeviceId? (legacy/unsealed only),
  body? (notification preview — see §7.4),
  replyTo?, fileName?, fileSize?, compressed?, duration?, waveformData?,
  expiresAt?, isViewOnce?, disablePreview?, mediaKind?, mediaToken? }
```

Server-side processing (`handleSendMessage`):

1. Detect sealing **from the payload prefix** (`v2s:`/`v3s:`), never the
   client flag. Sealed packets must not claim `senderDeviceId`.
2. Unsealed packets: `claimedSender` must equal the registered socket's
   device ID — identity mismatch → reject.
3. Sealed packets: sender = registered socket's device ID (proof is the
   socket registration + the in-envelope signature).
4. Rate limit per socket; block checks both directions.
5. Optional "block unknown messages" throttle on the recipient's pref.
6. Delivery:
   - **Recipient online:** emit `receive_message` with
     `{messageId, sealed:true?, encryptedPayload, timestamp}` — for
     sealed packets `senderDeviceId` and ALL metadata fields are
     stripped (they live inside the ciphertext). For unsealed packets,
     sender ID + metadata pass through.
   - **Always:** a replay copy is queued in Redis first
     (`queueMessageForReplay`) so a lost emit to a zombie socket
     self-heals; client `message_ack` deletes it.
   - **Recipient offline:** same payload shape into the offline queue.
7. `message_status` ack to sender; badge increment; optional push (§7.4).

Offline queue entry (Redis list `msg:<receiverDeviceId>`, TTL **45
hours**):

```
{ messageId, senderDeviceId, encryptedPayload, timestamp, expiresAt?,
  isViewOnce?, sealed, originalSender }
```

Note: `body`/preview text is **not** stored in the queue; `senderDeviceId`
is kept server-side for delivery acks and stripped before the
`pending_messages` replay reaches the recipient.

## 7.3 Group transport

`group_send_message` fans out `v2g:`/`v3g:` frames to online members and
queues for offline members; `VGK1:` key-distribution messages are ordinary
sealed 1:1 sends. Group frames are not sealed-sender wrapped — the
transport identifies the sender socket (see §05.5).

## 7.4 Push notifications — the honest picture

When the recipient is offline (or on Android always), the relay sends a
push via **FCM (Android) or APNs (iOS)**:

- `notification.title` = sender display name / `@user_<last5 of deviceId>`
  (or `"Vant Chat"` when sealed + hide-preview).
- `notification.body` =
  - `🎤 Voice message` / `📷 Photo` / `📎 Document` derived from file
    metadata, OR
  - **the client-supplied `body` field — up to 100 visible chars of the
    plaintext message** — when the receiver has NOT enabled
    "Hide message content in notifications" (default OFF; Strict mode
    forces it ON).
- `data` payload: message routing fields; for sealed messages only
  `{sealed:"true", messageId…}` — no sender fields.

The `body` preview is the principal exception to the ciphertext-only
rule: message plaintext transits the relay and Apple/Google
infrastructure **by default**. It is:

- capped at 100 chars, control characters stripped;
- gated by the **recipient's** preference, not the sender's — a sender
  cannot opt out of previewing their own message for a given peer;
- never logged server-side (`hasBody: !!` boolean only) and never stored
  in the offline queue.

Mitigation available today: recipient enables "Hide message content in
notifications" (or Strict mode). A code change to send only a type label
by default is the planned fix.

## 7.5 Retention

| Data | Where | TTL |
|---|---|---|
| Offline message queue (`msg:<deviceId>` lists) | ElastiCache Redis | **45 hours** from queue time |
| Replay copies for live deliveries | same | deleted on `message_ack` |
| FCM tokens | Redis | ~7 days sliding |
| APNs/VoIP tokens | Redis | ~30 days sliding |
| Device registrations, blocks, privacy prefs, group metadata | server datastore | persistent while install active |
| Identity bundles, capability state | server datastore | persistent while install active |

Messages queued before a retention change keep their original expiry —
the TTL is set at enqueue time.

## 7.6 What the relay necessarily sees

For every message: sender device ID (socket-authenticated), recipient
device ID, timestamp, ciphertext (and its size), delivery status, and the
connecting IP address. For groups: roster and fan-out pattern. For pushes:
display names and (unless hidden) the 100-char preview. For calls: call
timing, participant IDs, TURN allocation — but not SDP contents or media.

The relay **cannot** see: message plaintext (except the §7.4 preview
path), ratchet/group/seal keys, identity private keys, media file
contents (per-file keys stay inside sealed payloads — §08).

## 7.7 Transport security

- Client↔relay: WSS (TLS 1.2+ via nginx). Socket.IO websocket transport
  only — no polling fallback.
- Client↔object storage (media): presigned HTTPS URLs; blobs are
  ciphertext (§08).
- Relay↔Redis (ElastiCache): private network; no AUTH/TLS configured on
  the client — relies on VPC/subnet isolation. **Unverified** whether the
  endpoint is reachable outside the VPC; flagged for infrastructure audit.
- TURN: coturn on `turn.vant.chat`, time-limited HMAC credentials (§06.7).
