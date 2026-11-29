---
title: Objects and cryptography
---

# Objects and cryptography

## Objects, templates and automatic classification

Build attribute templates with `ObjectProperties` and manage token/session objects through `Object`:

```typescript
import { AttributeType, Object as PkcsObject, ObjectClass, ObjectProperties } from "@node-ctypes/cryptoki";

const obj = await PkcsObject.create(
  session,
  new ObjectProperties([
    { type: AttributeType.Class, value: ObjectClass.Data },
    { type: AttributeType.Token, value: false },
    { type: AttributeType.Private, value: false },
    { type: AttributeType.Value, value: Buffer.from("Example data") },
  ]),
);
try {
  const value = await obj.getAttribute(AttributeType.Value);
  if (Buffer.isBuffer(value)) console.log(value.toString("utf8"));
} finally {
  await obj.destroy();
}
```

- `Object.search(session, filter)`, `Object.create()`, `Object.fromHandle()`, `obj.classify()`, `unwrapKey()` and `deriveKey()` automatically classify returned handles into `Certificate`, `AesKey`, `RsaPublicKey`, `RsaPrivateKey`, `EcdsaPublicKey`, `EcdsaPrivateKey`, or generic `Object` — narrow results with `instanceof`.
- Classification reads mandatory metadata attributes in a single batched `C_GetAttributeValue` call (falling back to per-attribute reads on partial errors) to minimize round-trips on smart cards and hardware HSMs.
- Recoverable classification errors emit a `CRYPTOKI_CLASSIFICATION_FALLBACK` warning and fall back to generic `Object`; fatal session/token errors propagate. Creation failures automatically attempt rollback (`C_DestroyObject`) and attach `creation` details to the error.
- `Token: true` creates persistent objects that survive session closure.

## Cryptographic operations

### RSA sign, verify, encrypt and decrypt

```typescript
import { RSA } from "@node-ctypes/cryptoki";

const { publicKey, privateKey } = await new RSA(session).generateKeyPair(pubProps, privProps);
const message = Buffer.from("Example message");

const signature = await privateKey.sign(message, "PKCS1v15(SHA-256)");
await publicKey.verify(message, signature, "PKCS1v15(SHA-256)");

const ciphertext = await publicKey.encrypt(message, "OAEP(SHA-256)");
const plaintext = await privateKey.decrypt(ciphertext, "OAEP(SHA-256)");
```

Supported RSA padding strings: `"Raw"`, `"PKCS1v15"`, `"ISO9796"`, `"X9.31(Raw)"`, `"X9.31(SHA-1)"`, `"PKCS1v15(SHA-*|Raw)"`, `"PSS(SHA-*|Raw)"`, `"OAEP(SHA-*)"`.

### AES single-shot and multipart

- Single-shot: `key.encrypt(data, params)` / `key.decrypt(data, params)` accept `"ECB"` or `{ mode: "ECB" | "CBC" | "CBC-PAD" | "OFB" | "CTR" | "GCM" | "CCM", ... }`.
- Multipart: `key.createEncrypt(params)` / `key.createDecrypt(params)` support `"ECB"`, `"CBC"`, `"CBC-PAD"`, `"OFB"` and `"CTR"` (GCM/CCM are single-shot only; never reuse a GCM IV with the same key).

### ECDSA, ECDH, Hash, Random and Key Wrapping

- **ECDSA**: `new ECDSA(session).generateKeyPair(...)`, `privateKey.sign(data, "SHA-256")`, `publicKey.verify(data, sig, "SHA-256")` (plus `"Raw"` and SHA-3 variants).
- **ECDH**: `new ECDH(session).deriveKey(baseKey, peerPoint, keyProps, kdfName?, useCofactor?, publicPointEncoding?)` supporting both raw SEC1 points and DER-encoded `OCTET STRING` (`PublicPointEncoding.Der`).
- **Hash**: `await new Hash(session, "SHA-256").digest(data)` or multipart `await using hash = new Hash(session, "SHA-256"); await hash.update(chunk); const digest = await hash.final();`.
- **Random**: `await new Random(session).generate(32)` and `seed(buffer)`.
- **Wrapping**: `key.wrapKey(targetKey, mechanism?)` and `key.unwrapKey(wrappedBytes, props, mechanism?)` supporting `"AES-KW"`, `"AES-KWP"`, `"RSA-PKCS"`, `"RSA-OAEP(SHA-*)"`, `"ECDH-AES-KEY-WRAP(128|192|256,SHA-*)"`.

## Context-specific authentication (`CKA_ALWAYS_AUTHENTICATE`)

`session.login()` never caches your PIN. Keys with `CKA_ALWAYS_AUTHENTICATE = true` accept `{ pin }` or `{ protectedAuthenticationPath: true }` as the final argument to private operations (`sign`, `decrypt`, `createSign`, `createDecrypt`):

```typescript
const sig = await privateKey.sign(message, "PKCS1v15(SHA-256)", { pin });
```

## Multipart lifecycle, cancellation and memory hygiene

- Key multipart operations (`createSign`, `createVerify`, `createEncrypt`, `createDecrypt`) and `Hash` support `await op.cancel()` and `await using`.
- Single-shot `verify()` resolves to `undefined`; multipart `verify()` resolves to `true`; invalid signatures reject with `CKR_SIGNATURE_INVALID` (never `false`).
- Single-shot `crypt()` and `verify()` cancel the native operation on failure so the session is not left in `CKR_OPERATION_ACTIVE`.
- Temporary PIN buffers, input copies, attribute template buffers, intermediate chunks and oversized output buffers are wiped (`Buffer.fill(0)`) in `finally` blocks, and native parameter/template owners stay pinned across every `callAsync` boundary.
