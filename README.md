# Vant Protocol

Public specification of the Vant Chat end-to-end encryption protocol and
relay transport, as implemented in the shipping iOS and Android clients.

This repository exists so that security researchers, auditors, and
privacy-conscious users can verify exactly what Vant Chat does — instead of
taking marketing claims on faith.

## Status

**Draft 0.1** — written directly from the production source code
(`pear_messaging` client, `vant_chatting` relay). Every parameter, domain
separator, and wire format in `spec/` reflects the code as of the commit
noted in each file's header. Where the implementation differs from common
practice, the spec says so explicitly rather than describing an idealized
version.

## Companion repositories

- **[`vant-crypto`](https://github.com/kris-WoowSocial/vant-crypto)** — the
  cryptographic implementation itself: the Dart source for identity,
  ratchets, envelopes, sealed sender, groups, calls, and media encryption,
  extracted from the shipping app with its test suite (89 tests, all
  passing). This spec describes what that code does; the code is the
  ground truth.

## What is here

| Document | Contents |
|---|---|
| [spec/00-overview.md](spec/00-overview.md) | Threat model, design goals, protocol map, honest limitations |
| [spec/01-identity.md](spec/01-identity.md) | Per-device identity keys, bundles, signing domains, storage |
| [spec/02-envelopes.md](spec/02-envelopes.md) | All wire formats: `v2:` `v2s:` `v3:` `v3s:` `v2g:` `v3g:` legacy |
| [spec/03-ratchet.md](spec/03-ratchet.md) | Double-ratchet state machine, KDFs, padding, skipped keys, PQ epochs |
| [spec/04-sealed-sender.md](spec/04-sealed-sender.md) | Sealed-sender construction and what the relay can observe |
| [spec/05-groups.md](spec/05-groups.md) | Group sender keys, membership rotation, `VGK1:` distribution |
| [spec/06-calls.md](spec/06-calls.md) | Call signaling key schedule, fingerprint signatures, media path |
| [spec/07-transport.md](spec/07-transport.md) | Relay protocol, offline queue, push notifications, retention |
| [spec/08-media.md](spec/08-media.md) | Per-file media encryption for object storage |
| [spec/09-metadata-inventory.md](spec/09-metadata-inventory.md) | Field-level inventory: what the relay, push providers, and subprocessors can observe |
| [audits/](audits/) | Security review reports — including our own self-audit with open findings |

## What is NOT here

- **Application source code.** The Flutter client and Node.js relay are
  closed-source. This spec is a precise description of their observable
  behavior, not the code itself. Cryptographic core extraction into this
  repository is planned; until then, "verifiable" means "the spec is exact
  and testable," not "reproducible builds."


## Verifying the spec

Each spec section lists the client source files it was derived from.
Known-answer test vectors are being added under `test-vectors/`; they can
be checked against any independent implementation of the described
primitives.

## Reporting vulnerabilities

See [SECURITY.md](SECURITY.md).

## License

The specification text is licensed under [MIT](LICENSE). It describes a
protocol; it does not grant rights to the Vant Chat software itself.
