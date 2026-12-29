# Architecture

This page explains how veasna-core is put together. Read it before your first code change. For
the bytes on the wire, see [PROTOCOL.md](PROTOCOL.md).

## 1. Principles

1. **The core does everything that isn't drawing pixels.** Apps hold no protocol logic, keys or
   message state. They call the core and render what it returns.
2. **One protocol section, one module.** Every module says which PROTOCOL.md sections it
   implements. A module with no section number is internal.
3. **Pure functions at the bottom, I/O at the top.** Crypto and encoding take bytes and return
   bytes, so they are easy to test against the vectors. Networking and storage sit above them.
4. **Offline-first.** Every outgoing message goes into the outbox first. Delivery is a background
   job that retries over every route it knows.
5. **Nothing secret leaves the device unencrypted.** That includes logs, crash reports and
   anything shown in the UI.

## 2. Crates and modules

```
veasna-core/                       Cargo workspace
├── crates/
│   ├── veasna-proto/              pure: no I/O, no async. Builds for wasm too.
│   │   ├── identity.rs            §2   keys, certificates, revocations, derived ids, 24 words
│   │   ├── card.rs                §3.1 contact cards v1/v2
│   │   ├── pairing.rs             §3.2 SPAKE2 pairing-code handshake (+ §8 link variant)
│   │   ├── envelope.rs            §4   seal, open, wrap, id
│   │   ├── body.rs                §4.5 body fields (serde, unknown fields ignored)
│   │   ├── blob.rs                §5   chunked file encryption
│   │   ├── frames.rs              §6.2, §7.2 frame types and codec
│   │   ├── group_sync.rs          §7.2.1 groups in the history sync
│   │   ├── relay_list.rs          §10  signed relay list
│   │   └── tests/vectors.rs       loads test-vectors/vectors.json
│   ├── veasna-core/               the engine (async, tokio)
│   │   ├── store/                 SQLCipher database: accounts, contacts, chats, messages, outbox
│   │   ├── net/endpoint.rs        §6.1 iroh endpoint, relay choice
│   │   ├── net/direct.rs          §6.2 push and receive
│   │   ├── net/beacon.rs          §6.3 LAN beacon
│   │   ├── net/mailbox.rs         §9   relay mailbox client
│   │   ├── sync/own.rs            §7   own-device sync
│   │   ├── link.rs                §8   linking a device
│   │   ├── delivery.rs            outbox → routes → retries
│   │   ├── events.rs              events pushed to the UI
│   │   └── api.rs                 the public API, the only thing apps see
│   ├── veasna-ffi/                UniFFI bindings for Kotlin and Swift
│   └── veasna-cli/                command-line client for tests and scripting
├── test-vectors/
└── docs/
```

**Rule:** `veasna-proto` must never depend on `veasna-core`. If a pure function needs the
database, the design is wrong.

## 3. Runtime

- **Runtime:** one tokio runtime per app, owned by the core.
- **Calls from apps:** these are `async` in Rust, or `suspend`/`async` across UniFFI. Each returns
  quickly. Long work happens in background tasks.
- **Background tasks:**
  - the iroh endpoint accept loop
  - the delivery loop, which wakes on new outbox items, a new route or a 30 s tick
  - the mailbox session (register, wait, fetch)
  - the beacon sender and listener
  - own-device sync when another own device comes online
- **Events:** apps subscribe to one event stream (`MessageAdded`, `MessageUpdated`,
  `ContactRequest`, `DeliveryChanged`, `LinkRequest` and so on). They never poll.

## 4. Storage

- **Database:** one SQLCipher database per account. The key is held by the OS keychain (macOS and
  iOS Keychain, Windows DPAPI, Linux Secret Service, Android Keystore).
- **Root seed:** stored inside the encrypted database. It is never written anywhere else.
- **Schema:** versioned migrations in `store/migrations/`, which only ever move forward.
- **Messages:** keyed by (sender root, conversation, random_id), the merge key from PROTOCOL §4.1.
  So the same message arriving by two routes is stored once.
- **Blobs:** files on disk named by their SHA-256, and kept encrypted. They are decrypted only
  when the user opens them.

## 5. Delivery

For each outgoing envelope and each recipient device, try in order:

1. an open connection
2. the LAN address from the beacon
3. the `hint` from the last `hello`
4. device hints from the contact card
5. a pkarr lookup
6. the recipient's relay mailbox (§9), which holds the envelope only, not its blobs

A device is done when it acknowledges the envelope. The envelope stays in the outbox, with
back-off, until every recipient device has it or 30 days pass.

## 6. Apps

| App | Repo | Talks to the core by |
|---|---|---|
| Desktop (Windows, macOS, Linux) | veasna-desktop | Tauri commands calling `veasna-core::api` directly |
| Android | veasna-android (later) | UniFFI Kotlin bindings |
| iOS / iPadOS | veasna-ios (later) | UniFFI Swift bindings |
| Test scripts | veasna-cli | the same Rust API |

## 7. Testing

| Layer | How |
|---|---|
| Pure protocol | unit tests + `test-vectors/vectors.json` |
| Engine | two or three in-process devices with an in-memory relay |
| Real network | `veasna-cli` on two machines through a real veasna-relay (manual, then a nightly CI job) |
| Interop | apps that speak the same protocol run the shared vectors in their own CI |
