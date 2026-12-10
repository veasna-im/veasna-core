# 0003 — Keep the existing wire labels

- Status: Accepted
- Date: 2026-12-10

## Context
The protocol's hash and signature labels (for example `"imcloud-dcert-v1"`) come from the app
where the protocol was first built. Renaming them would make the spec read cleaner.

## Decision
Every existing label stays byte for byte. New constructions use `veasna-` labels.

## Consequences
- Lite talks to existing apps from its first release. Certificates, cards and envelopes made by
  either side verify on the other.
- Some old labels name another product. They are just byte strings, and PROTOCOL.md says so.
- Renaming later would need a new protocol version and a long overlap. We don't plan to.
