---
title: Guides
children:
  - ./getting-started.md
  - ./modules-sessions-and-slots.md
  - ./objects-and-cryptography.md
  - ./uri-and-low-level.md
  - ./contributing.md
---

# Guides

- [Getting started](getting-started.md) — installation, ABI packing (`ck.createTypes`), quick start and entry points
- [Modules, sessions and slots](modules-sessions-and-slots.md) — `Module.load()`, `Slot`, `Session`, authentication, slot events and lifecycle
- [Objects and cryptography](objects-and-cryptography.md) — `ObjectProperties`, classification, `AES`, `RSA`, `ECDSA`, `ECDH`, `Hash`, `Random`, wrapping and multipart cancellation
- [PKCS 11 URIs and low-level API](uri-and-low-level.md) — RFC 7512 `URI` resolution and raw `@node-ctypes/cryptoki/low-level` (`ck.Cryptoki`)
- [Building, testing and internals](contributing.md) — SoftHSM2 test suites, mirror-mode tests, hardware test cards and `FLOWS.md`

See also [Examples](../examples/README.md) and [FLOWS.md](../FLOWS.md) (detailed internal flows in Italian).
