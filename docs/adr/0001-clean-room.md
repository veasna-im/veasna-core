# 0001 — Clean-room implementation from the spec

- Status: Accepted
- Date: 2026-12-10

## Context
The Veasna P2P protocol is also spoken by apps whose source code is private. We want veasna-core
to be fully open and free of anyone's private code, and we still want it to talk to those apps.

## Decision
veasna-core is written only from PROTOCOL.md and public crates. No code is copied, ported or
paraphrased from any other code base. Test vectors prove that implementations agree, so shared
code is not needed for that. The dependency runs one way only: other apps may use veasna-core,
and veasna-core uses nothing of theirs.

## Consequences
- The first version takes longer than porting would.
- The spec has to be precise enough to implement from. Any gap we find becomes a spec fix.
- The repository's history and licence are clean, so anyone can fork, audit or contribute.
