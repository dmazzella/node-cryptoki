---
title: PKCS 11 URIs and low-level API
---

# PKCS 11 URIs and low-level API

## PKCS #11 URIs (RFC 7512)

`URI` parses, validates, serializes and resolves RFC 7512 `pkcs11:` URIs:

```typescript
import { LoginPolicy, URI } from "@node-ctypes/cryptoki";

const uri = new URI("pkcs11:token=example-token;object=example-key;type=private");

// For untrusted URIs, pass an explicit module and disable module/PIN-source resolution:
await using resolution = await uri.resolve({
  module,
  login: LoginPolicy.Never,
  allowModuleAttributes: false,
  allowedPinSources: [],
});

for (const { slot, session, objects } of resolution.matches) {
  console.log(slot.slotId, objects.length);
}
```

- `resolution` owns sessions it opened (and the `Module` only if `resolve()` loaded it itself), closing them cleanly on `await using`.
- A `Module` loaded from `module-path`/`module-name` uses `moduleOptions` (as `Module.load()` options): pass the provider ABI there, e.g. `resolve({ moduleOptions: { types: ck.createTypes({ packing: process.platform === "win32" ? 1 : null }) } })` for SoftHSM2 on Linux and macOS.
- `URI.toString()` preserves binary `id` and vendor `Buffer` attributes using uppercase percent-encoding (`%XX`).
- `pin-source=file:...` and `pin-source=env:...` are gated by `allowedPinSources`, and temporary PIN buffers are wiped in `finally`.

## Low-level API (`@node-ctypes/cryptoki/low-level`)

Import `ck` from `@node-ctypes/cryptoki/low-level` for direct access to all PKCS #11 3.2 constants, ctypes structs, function signatures and `ck.Cryptoki`:

### Asynchronous calls (`callAsync`)

```typescript
import * as ctypes from "node-ctypes";
import { ck } from "@node-ctypes/cryptoki/low-level";

const types = ck.createTypes({ packing: process.platform === "win32" ? 1 : null });
using provider = new ck.Cryptoki(modulePath, { version: "auto", types });

ck.checkRV(await provider.C_Initialize.callAsync(null), "C_Initialize");
try {
  const info = new types.CK_INFO();
  ck.checkRV(await provider.C_GetInfo.callAsync(ctypes.byref(info)), "C_GetInfo");
  console.log(info.cryptokiVersion.major, info.cryptokiVersion.minor);
} finally {
  ck.checkRV(await provider.C_Finalize.callAsync(null), "C_Finalize");
}
```

### Synchronous calls

```typescript
import * as ctypes from "node-ctypes";
import { ck } from "@node-ctypes/cryptoki/low-level";

const types = ck.createTypes({ packing: process.platform === "win32" ? 1 : null });
using provider = new ck.Cryptoki(modulePath, { version: "auto", types });

ck.checkRV(provider.C_Initialize(null), "C_Initialize");
try {
  const info = new types.CK_INFO();
  ck.checkRV(provider.C_GetInfo(ctypes.byref(info)), "C_GetInfo");
  console.log(info.cryptokiVersion.major, info.cryptokiVersion.minor);
} finally {
  ck.checkRV(provider.C_Finalize(null), "C_Finalize");
}
```

- Raw functions return `CK_RV` (`bigint`) unless `errcheck` is configured on the `Cryptoki` instance or on an individual function wrapper.
- Check optional functions with `provider.supports("C_SessionCancel")` before calling PKCS #11 3.0+ entry points.
- Use `provider.retain(...owners)` / `provider.release(...owners)` when a provider retains caller memory beyond a single call.
- Do not mix independent low-level lifecycle calls (`C_Initialize` / `C_Finalize` / `C_CloseSession`) with high-level `Module` / `Session` wrappers on the same provider.
