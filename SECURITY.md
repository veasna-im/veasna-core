# Security

## Reporting a vulnerability

Please **don't** open a public issue. Use GitHub's private reporting instead: go to
**Security → Report a vulnerability** on this repository. We answer within 7 days. We agree a
disclosure date with you, normally within 90 days, and we credit you unless you ask us not to.

These are in scope: veasna-core, veasna-desktop, veasna-relay and the protocol itself.

## What Veasna protects

| Threat | Protection |
|---|---|
| Someone reads your messages on the network or a relay | End-to-end encryption: X25519 + ChaCha20-Poly1305 per envelope (PROTOCOL §4) |
| Someone forges a message from you | Each envelope is signed with Ed25519 by a device certified by your root key (§2.2, §4.2) |
| A relay learns who your contacts are | Mailbox passes reveal no identities (§9.1). The beacon changes daily (§6.3). |
| A man in the middle when you add a contact | Safety numbers (§2.5). Pairing codes use SPAKE2, so a wrong code fails (§3.2). |
| A lost or stolen device | Local data is encrypted with SQLCipher and the OS keychain. Remove the device in Settings → Devices (§4.7.1): the app on it stops, and contacts, groups and your other devices stop writing to it. See the limit below. |
| Spam from strangers | One pending request per sender, and no files until you accept (§3.3) |

## Known limits (v0.1)

- **No forward secrecy per message.** An envelope is wrapped to the device's long-term X25519
  key, so someone who steals a device key can read old envelopes that they recorded. A double
  ratchet (secret chats) is planned.
- **No post-quantum protection yet** in Lite (§2.4).
- **Metadata:** a relay sees that two endpoint ids exchange packets, and when. It never sees the
  content or the account behind them.
- **Device linking copies the root seed** to the new device (§8). Removing a lost device (§4.7.1)
  stops the app on it, but not someone who gets the seed out of it, for example because it was
  unlocked: they can add a device again, or remove yours (your messages stay on them). Then make a new account and tell your contacts. Messages
  already on the lost device stay there, and a device that never goes online never hears it was
  removed.
