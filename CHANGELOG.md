# Changelog

## 0.1.0 — Draft

- Initial protocol specification, written directly from production source.
- Covers: identity bundles, `v2:`/`v2s:`/`v3:`/`v3s:`/`v2g:`/`v3g:`
  envelopes, double-ratchet state machine, sealed sender, group sender
  keys, call signaling handshake, per-file media encryption, and the
  relay transport/retention model.
- Documents known limitations explicitly (no audit, pure-Dart KEM,
  notification-preview path, legacy XOR layer).

## 0.1.1

- Added `audits/2026-12-self-audit.md` — internal security review with
  severity-rated findings, including open items (notification-preview
  plaintext path, Redis network-isolation assumption, dead crypto code).
- Device identifier documented as an opaque unique ID without
  generation-mechanism detail.

- `spec/09-metadata-inventory.md` — field-level inventory of everything
  the relay, push providers, and subprocessors can observe (audit
  remediation roadmap item).
- `audits/2026-12-self-audit.md` — added remediation status table.
