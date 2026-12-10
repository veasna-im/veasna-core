# 0005 — Rust core, Tauri desktop, native mobile over UniFFI

- Status: Accepted
- Date: 2026-12-10

## Context
Lite must run on Windows, macOS and Linux now, and on Android and iOS later, with one protocol
implementation.

## Decision
- **Core:** all protocol, crypto, storage and networking code is in Rust (veasna-core).
- **Desktop:** Tauri 2 with a SolidJS interface. It calls the core directly.
- **Mobile:** native Kotlin and Swift apps, using UniFFI bindings of the same core.

## Consequences
- There is one implementation to audit and test.
- Mobile apps get native notifications, background work and battery behaviour. The cost is a
  second UI code base, compared with Tauri mobile.
- The core's public API must stay FFI-friendly: plain records, enums and async functions.
