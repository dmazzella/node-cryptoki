---
title: Modules, sessions and slots
---

# Modules, sessions and slots

## Loading modules (`Module.load`)

`Module.load(path, options)` loads a PKCS #11 shared library, negotiates the requested Cryptoki interface (`"auto"`, `"2.20"`, `"2.40"`, `"3.0"`, `"3.1"`, or `"3.2"`), calls `C_Initialize` with `CKF_OS_LOCKING_OK` (borrowing gracefully if `CKR_CRYPTOKI_ALREADY_INITIALIZED`), and shares one serialized async queue per loaded provider image:

```typescript
import { Module } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";

const types = ck.createTypes({ packing: process.platform === "win32" ? 1 : null });
await using module = await Module.load(modulePath, { version: "auto", types });

const info = await module.getInfo();
console.log(module.version, info.libraryDescription, info.manufacturerID);
```

- Native handles, identifiers, constants, flags and integer attributes use **`bigint`** (e.g. `2048n`).
- Information DTOs return `{ name, value }` for named enums, `{ name, value, names }` for bitmask flags, and `null` for `CK_UNAVAILABLE_INFORMATION`.
- High-level provider calls run asynchronously and are serialized per shared provider runtime.

## Slots and slot events

```typescript
const slots = await module.getSlots(true); // tokenPresent = true
for (const slot of slots) {
  const slotInfo = await slot.getSlotInfo();
  const tokenInfo = await slot.getTokenInfo();
  const mechanisms = await slot.getMechanismList();
  console.log(slot.slotId, slotInfo.slotDescription, tokenInfo.label, mechanisms.length);
}
```

### Waiting for card insertion / removal

- `await module.waitForSlotEvent(Flag.DontBlock)` returns a changed `Slot` or rejects with `CKR_NO_EVENT`.
- `await module.waitForSlotEvent(0n)` waits asynchronously until a slot event occurs (cancelled automatically on `module.release()`).
- When a provider does not implement `C_WaitForSlotEvent` (or returns `CKR_FUNCTION_NOT_SUPPORTED`), `@node-ctypes/cryptoki` falls back to software polling every 100 ms.

## Sessions and authentication

```typescript
await using session = await slot.openSession({ readOnly: false });
await session.login(UserType.User, pin);

// Perform cryptographic operations...

await session.logout();
```

- `Session.open(slot, readOnly)` and `slot.openSession({ readOnly })` open a new session; `Session.adopt(slot, handle)` adopts an existing handle belonging to `slot`.
- `session.login(userType, pin)` copies the PIN into a temporary buffer, calls `C_Login`, and wipes the buffer (`fill(0)`) in `finally`. Pass `null` for a protected authentication path (PIN pad). Calling `login` when already logged in (`CKR_USER_ALREADY_LOGGED_IN`) succeeds without error.
- `session.logout()` calls `C_Logout` and marks cached private objects belonging to **that session's slot** as destroyed (leaving private objects on other slots untouched).
- `session.setPin(oldPin, newPin)` and `session.initPin(newPin)` wipe all temporary PIN buffers in `finally`.
- `session.detach()` detaches the JS wrapper without calling `C_CloseSession` and returns the raw handle.

## Lifecycle, suspension and reload

- Prefer `await using` for `Module`, `Session`, `URI` resolutions and multipart operations.
- **`module.release()` (`finalize = false`) suspends** the handle; **`module.release(true)`** (or `await using`) closes owned sessions and finalizes/unloads the library once the last `Module` reference is released.
- `await module.reload()` releases and re-loads the provider cleanly, retiring old `Slot` and `Session` objects so callers rediscover fresh handles.
- Native errors reject with `ck.CryptokiError` carrying `rv`, `code` and `functionName` (e.g. `C_GetAttributeValue:ObjectHandleInvalid:0x00000082`). Missing optional PKCS #11 functions throw `ck.UnavailableFunctionError`.
