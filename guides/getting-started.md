---
title: Getting started
---

# Getting started

## Installation

```sh
npm install @node-ctypes/cryptoki
```

- **Node.js 24+** and ESM (`"type": "module"` or `.mjs`).
- Powered by [node-ctypes](https://www.npmjs.com/package/node-ctypes) — no C++ build required.
- Requires a PKCS #11 provider library (HSM, smart card middleware, or SoftHSM2) matching Node.js's architecture.
- Supports PKCS #11 **2.20, 2.40, 3.0, 3.1 and 3.2** interface selection (provider capabilities still determine available functions and mechanisms).

## Choosing the provider ABI (`packing`)

`ck.createTypes()` defaults to **`packing: 1`** on every OS (matching the OASIS PKCS #11 Windows specification). Many Unix providers (including SoftHSM2 on Linux and macOS) use native C struct alignment (`packing: null`) instead. Always confirm your provider's ABI and pass the resulting `types` object to `Module.load()` or `new ck.Cryptoki()`:

```javascript
import { ck } from "@node-ctypes/cryptoki/low-level";

const types = ck.createTypes({ packing: process.platform === "win32" ? 1 : null });
```

## Quick start

```javascript
import { cryptoki } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";

const modulePath = process.env.PKCS11_MODULE;
const label = process.env.PKCS11_TOKEN_LABEL;
const serial = process.env.PKCS11_TOKEN_SERIAL;
const pin = process.env.PKCS11_PIN;
if (!modulePath || !label || !pin) {
  throw new Error("Set PKCS11_MODULE, PKCS11_TOKEN_LABEL and PKCS11_PIN");
}

const types = ck.createTypes({ packing: process.platform === "win32" ? 1 : null });
await using module = await cryptoki.Module.load(modulePath, { version: "auto", types });

const matches = [];
for (const slot of await cryptoki.Slot.getAvailableSlots(module, true)) {
  const info = await slot.getTokenInfo();
  if ((info.flags.value & cryptoki.Flag.TokenInitialized) !== 0n && info.label === label && (!serial || info.serialNumber === serial)) {
    matches.push(slot);
  }
}
if (matches.length !== 1) throw new Error(`Expected 1 matching initialized token, found ${matches.length}`);

// false = read/write session; true = read-only session.
await using session = await cryptoki.Session.open(matches[0], false);
await session.login(cryptoki.UserType.User, pin);

const random = await new cryptoki.Random(session).generate(32);
const digest = await new cryptoki.Hash(session, "SHA-256").digest(Buffer.from("Hello"));
console.log({ randomBytes: random.length, sha256: digest.toString("hex") });
```

> **Security reminder:** Never send a PIN to an arbitrarily selected token or retry failed PIN attempts automatically — repeated wrong PINs can lock hardware tokens.

## Entry points

| Subpath                           | Exports                                                                                                                                                                                                              |
| --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@node-ctypes/cryptoki`           | High-level `cryptoki` namespace + named exports (`Module`, `Slot`, `Session`, `ObjectProperties`, `Object`, `Certificate`, `AES`, `RSA`, `ECDSA`, `ECDH`, `Hash`, `Random`, `URI`, `Utils`, constants and DTO types) |
| `@node-ctypes/cryptoki/low-level` | `ck` namespace: all 1,050 PKCS #11 3.2 constants, 100 ctypes structs, 104 function signatures, `Cryptoki`, `createTypes`, `checkRV`, `CryptokiError`, `UnavailableFunctionError`                                     |

## Building from source

```sh
npm install
npm run build
npm test
```

See [Building, testing and internals](contributing.md) for SoftHSM2 test runs, mirrored-buffer tests and docs generation.
