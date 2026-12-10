# Loopback test account ("Jassica")

The project runs one public P2P account, **Jassica**, that anyone can add to check that their
app can send and receive. Jassica accepts every contact request and answers every message, so a
new user sees a working round trip in under a minute.

There is **no protocol change.** Everything here is ordinary contact requests, accepts and
messages (PROTOCOL §3.3, §4). This page describes what the app does around them.

## The account

| | |
|---|---|
| Name | Jassica |
| Root public key | `e141914bf86f31285f05f3887f7463c90297e9ac85f005c8cedd056bacbc703c` |
| Identity fingerprint | `E9B4-1379-5C07-01B0-F648-C3F0` (§2.5) |

The root key alone can't reach anyone, because requests are sealed to device keys (§4.2). So the
app also builds in:
- Jassica's current **device certificates** (200 bytes each, §2.2)
- a **relay-only hint** for each device: its home relay from the signed relay list, and **no
  addresses**

Take these from a contact card the project owner publishes for this purpose. Never use a card
that carries the owner's LAN addresses. Devices added to Jassica later reach testers through the
contact accept, which carries every certificate of the account. A test fails 30 days before a
built-in certificate expires, so new ones ship in time.

## For everyone: "Add Loopback Test"

- In Contacts, the **All** and **P2P** tabs show an offer card until Jassica is a contact. The
  card is hidden while searching.
- **Add Loopback Test** sends a contact request with the note *Loopback test* and opens the chat.
- While the request waits, the card says so and offers **Open chat**.
- **States:** `add`, `pending`, `contact`, `blocked`, and `self` (when this account *is* Jassica).
- This is for the desktop and mobile apps only, since P2P needs the native app.

## For the Jassica account itself

Settings shows a **Loopback Test** page **only** when the signed-in account's root key is
Jassica's. Every switch is **per account and per device**: it is stored in this device's local
data for this account, and never in the own-device sync of §7.1.

| Switch | Behaviour |
|---|---|
| Accept automatically + Welcome message (≤ 1 000 chars) | A new contact request is accepted at once, and the welcome text is sent. No request notification is shown. |
| Notify me about contact requests | When off, this device shows no notification for new requests. They still appear in the list. |
| Reply automatically | Each new incoming 1:1 message gets `Your message is: ` + its first 64 characters, plus `...` only if it was cut. A message with only an attachment gets `Your message is: [attachment]`. |

**Auto-reply never answers:**
- groups, or the account's own devices
- messages that start with `Your message is:`, so two loopback accounts can't loop
- messages sent before the switch was turned on
- messages older than 10 minutes when they arrive (a backlog)
- more than 20 times per chat per minute

**Run the automatic switches on one device only** (the always-on one). Otherwise testers get
every reply twice.

## Tests

- Adding Jassica from a fresh account produces a contact request with the note *Loopback test*,
  and the right states.
- With the switches on, a stand-in Jassica device accepts the request, sends the welcome, and
  answers with the exact reply text.
- No reply is sent for each excluded case above.
- The built-in certificates are valid for more than 30 days.
