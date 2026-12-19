# node-cryptoki (`@node-ctypes/cryptoki`)

[![npm version](https://img.shields.io/npm/v/@node-ctypes/cryptoki.svg)](https://www.npmjs.com/package/@node-ctypes/cryptoki)
[![PKCS #11](https://img.shields.io/badge/PKCS%20%2311-2.20%20--%203.2-0B5FFF)](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/pkcs11-spec-v3.2.html)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**Typed PKCS #11 2.20–3.2 bindings and high-level cryptography for Node.js**, powered by
[node-ctypes](https://www.npmjs.com/package/node-ctypes) — pure TypeScript, zero C++ compilation.

- **Node.js 24+**, ESM, TypeScript declarations.
- **High-level & low-level APIs**: `Module`, `Slot`, `Session`, automatic object classification (`Certificate`, `AesKey`, `Rsa*Key`, `Ecdsa*Key`, `MlDsa*Key`, `SlhDsa*Key`), single-shot & multipart `AES`/`RSA`/`ECDSA`/`ECDH`/`MLDSA`/`SLHDSA`/`Hash`/`Random`, RFC 7512 `URI` resolution, plus complete OASIS PKCS #11 3.2 `ck` bindings (`@node-ctypes/cryptoki/low-level`).
- **PKCS #11 v3.2 Post-Quantum Cryptography (`v0.2.0`)**: High-level `MLDSA` (`MlDsa44`/`65`/`87`) and `SLHDSA` (all 12 FIPS 205 parameter sets) key-pair generation via `CKA_PARAMETER_SET`, canonical DER `publicKeyDer` (SubjectPublicKeyInfo) export, pure & pre-hash signing/verification with optional `CK_SIGN_ADDITIONAL_CONTEXT` (`context`, `hedge`), and a reusable provider compatibility harness (`npm run compat:provider`).
- **Non-blocking & memory-safe**: serialized async calls (`callAsync`), sensitive buffer wiping (`fill(0)`), session recovery/reload & `CKA_ID` rediscovery, and full Electron mirrored-buffer (`NODE_CTYPES_NO_EXTERNAL_BUFFERS=1`) support.

---

## Quick start

```sh
npm install @node-ctypes/cryptoki
```

```javascript
import { cryptoki } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";

const types = ck.createTypes({ packing: process.platform === "win32" ? 1 : null });
await using module = await cryptoki.Module.load(process.env.PKCS11_MODULE, { version: "auto", types });

const slots = await cryptoki.Slot.getAvailableSlots(module, true);
await using session = await cryptoki.Session.open(slots[0], false);
await session.login(cryptoki.UserType.User, process.env.PKCS11_PIN);

const random = await new cryptoki.Random(session).generate(32);
const digest = await new cryptoki.Hash(session, "SHA-256").digest(Buffer.from("Hello"));
console.log({ randomBytes: random.length, sha256: digest.toString("hex") });
```

> Confirm struct packing (`1` vs `null`) with your provider vendor; never send a PIN to an arbitrary token or auto-retry failed PIN attempts. To build from source, see [Getting started](guides/getting-started.md#building-from-source).

## Supported platforms

| Operating system | x64 | ARM64 |
| ---------------- | --- | ----- |
| Windows          | ✅  | ✅    |
| macOS            | ✅  | ✅    |
| Linux            | ✅  | ✅    |

Node.js 24 or later. Verified with SoftHSM2 in both normal and Electron mirrored-buffer mode (`npm run test:mirrored`).

---

## Guides

- [Getting started](guides/getting-started.md) — installation, ABI packing (`ck.createTypes`), quick start and entry points
- [Modules, sessions and slots](guides/modules-sessions-and-slots.md) — `Module.load()`, `Slot`, `Session`, authentication, slot events and lifecycle
- [Objects and cryptography](guides/objects-and-cryptography.md) — `ObjectProperties`, classification, `AES`, `RSA`, `ECDSA`, `ECDH`, `Hash`, `Random`, wrapping and multipart cancellation
- [PKCS 11 URIs and low-level API](guides/uri-and-low-level.md) — RFC 7512 `URI` resolution and raw `@node-ctypes/cryptoki/low-level` (`ck.Cryptoki`)
- [Building, testing and internals](guides/contributing.md) — SoftHSM2 test suites, mirror-mode tests, hardware test cards and `FLOWS.md`

Detailed lifecycle diagrams and ABI invariants (in Italian): [FLOWS.md](FLOWS.md).

---

## Examples

- [examples/bit4xpki.ts](examples/bit4xpki.ts) — Windows Bit4id hardware smart card walkthrough (use only an authorized test card); see [examples/README.md](examples/README.md).

---

## License

[MIT](LICENSE). See [NOTICE](NOTICE) for OASIS PKCS #11 attribution. Bundled test libraries retain their [SoftHSM2](tests/library/softhsm2/win32-x64/LICENSE-SoftHSM2) and [OpenSSL](tests/library/softhsm2/win32-x64/LICENSE-OpenSSL) licenses.
