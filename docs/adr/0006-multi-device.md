# 0006 — Telegram-style multi-device with QR linking

- Status: Accepted (the protocol in PROTOCOL §8 is a draft)
- Date: 2026-12-10

## Context
People expect to use the same account on their phone and computer, with the same history, like
Telegram. Lite has no server to store history or to vouch for a new device.

## Decision
- Every message is encrypted for all of the sender's own devices as well as the recipient's.
- A new device is linked by scanning a QR code on an existing device (PROTOCOL §8). The existing
  device signs its certificate and hands over the root seed and contacts.
- History moves device to device (§7.2). While a device is offline, relay mailboxes hold the new
  messages for it.

## Consequences
- A new device gets the full history only while another own device is online. Unlike Telegram,
  no server keeps a copy.
- Every linked device holds the root seed, so losing one means moving to a new root. That flow is
  still to be designed.
