import assert from "node:assert/strict";
import { randomBytes, X509Certificate } from "node:crypto";
import { describe, it } from "node:test";
import { cryptoki as p, type Pkcs11Object, type Session } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";
import * as ctypes from "node-ctypes";
import { generateAesKey, openTestSession, props, uniqueLabel } from "./support/index.ts";
import { certificate, ec, isolatedMutation, rsa, TEST_CERTIFICATE } from "./support/object-fixtures.ts";
import { stateOf } from "../../dist/runtime.js";

const data = Buffer.from("Checked object\0binary value");
const template = (label: string) =>
  props([
    [ck.CKA_CLASS, ck.CKO_DATA],
    [ck.CKA_TOKEN, false],
    [ck.CKA_PRIVATE, false],
    [ck.CKA_LABEL, label],
    [ck.CKA_APPLICATION, "@node-ctypes/cryptoki"],
    [ck.CKA_VALUE, data],
  ]);

const search = (session: Session, objectClass: bigint, label: string) =>
  p.Object.search(
    session,
    props([
      [ck.CKA_CLASS, objectClass],
      [ck.CKA_LABEL, label],
    ]),
  );
const wrappable = (session: Session, extractable = false) =>
  generateAesKey(session, {
    attributes: [
      { type: ck.CKA_SENSITIVE, value: false },
      { type: ck.CKA_EXTRACTABLE, value: extractable },
      { type: ck.CKA_WRAP, value: true },
      { type: ck.CKA_UNWRAP, value: true },
    ],
  });
const unwrapTemplate = (label = uniqueLabel("unwrapped")) =>
  props([
    [ck.CKA_CLASS, ck.CKO_SECRET_KEY],
    [ck.CKA_KEY_TYPE, ck.CKK_AES],
    [ck.CKA_TOKEN, false],
    [ck.CKA_LABEL, label],
    [ck.CKA_ENCRYPT, true],
    [ck.CKA_DECRYPT, true],
  ]);

await describe("Objects and checked attributes", async () => {
  await it("rejects direct specialized construction even with a valid session and handle", async () => {
    await using test = await openTestSession();
    const key = await generateAesKey(test.session);
    const handle = await key.getHandle();
    for (const Type of [p.Certificate, p.AesKey, p.RsaPublicKey, p.RsaPrivateKey, p.EcdsaPublicKey, p.EcdsaPrivateKey]) {
      assert.throws(() => Reflect.construct(Type, [test.session, handle]), /internally constructed/, Type.name);
    }
    await key.destroy();
  });
  await it("falls back to a generic wrapper with a diagnostic for recoverable classification errors", async (t) => {
    await using test = await openTestSession();
    const warnings = t.mock.method(process, "emitWarning", () => {});
    const object = await p.Object.fromHandle(test.session, 0n);
    assert.equal(object.constructor, p.Object);
    assert.equal(await object.getHandle(), 0n);
    assert.equal(warnings.mock.callCount(), 1);
    assert.match(String(warnings.mock.calls[0].arguments[0]), /falling back to generic Object/);
    await assert.rejects(object.getAttribute(ck.CKA_CLASS), (error) => {
      assert(error instanceof ck.CryptokiError);
      assert.equal(error.message, "C_GetAttributeValue:ObjectHandleInvalid:0x00000082");
      assert.equal(Reflect.get(error, "code"), "CKR_OBJECT_HANDLE_INVALID");
      assert.equal(error.rv, ck.CKR_OBJECT_HANDLE_INVALID);
      assert.equal(error.functionName, "C_GetAttributeValue");
      return true;
    });
  });
  await it("never hides fatal session failures or unexpected classification exceptions", async (t) => {
    await using test = await openTestSession();
    const warnings = t.mock.method(process, "emitWarning", () => {});
    const read = stateOf(test.module).native.C_GetAttributeValue;
    const errcheck = read.errcheck;
    try {
      for (const rv of [ck.CKR_SESSION_HANDLE_INVALID, ck.CKR_SESSION_CLOSED, ck.CKR_DEVICE_REMOVED, ck.CKR_TOKEN_NOT_PRESENT, ck.CKR_CRYPTOKI_NOT_INITIALIZED]) {
        const failure = new ck.CryptokiError(rv, "C_GetAttributeValue");
        read.errcheck = () => {
          throw failure;
        };
        await assert.rejects(p.Object.fromHandle(test.session, 0n), (error) => error === failure);
      }
      const failure = new TypeError("Unexpected callback failure");
      read.errcheck = () => {
        throw failure;
      };
      await assert.rejects(p.Object.fromHandle(test.session, 0n), (error) => error === failure);
    } finally {
      read.errcheck = errcheck;
    }
    assert.equal(warnings.mock.callCount(), 0);
  });
  await it("diagnoses malformed classification attributes instead of returning an incomplete specialized wrapper", async (t) => {
    await using test = await openTestSession();
    const object = await p.Object.create(test.session, template(uniqueLabel("malformed-classification")));
    const warnings = t.mock.method(process, "emitWarning", () => {});
    const native = stateOf(test.module).native;
    const read = native.C_GetAttributeValue;
    const errcheck = read.errcheck;
    assert.ok(errcheck);
    try {
      for (const type of [ck.CKA_CLASS, ck.CKA_PRIVATE]) {
        read.errcheck = (rv, func, args) => {
          const result = errcheck(rv, func, args);
          assert.ok(Buffer.isBuffer(args[2]));
          const attribute = ctypes.cast(args[2], native.types.CK_ATTRIBUTE_PTR).contents;
          if (attribute.type === type && attribute.pValue) attribute.ulValueLen = type === ck.CKA_CLASS ? 1n : 0n;
          return result;
        };
        assert.equal((await p.Object.fromHandle(test.session, await object.getHandle())).constructor, p.Object);
      }
    } finally {
      read.errcheck = errcheck;
    }
    assert.equal(warnings.mock.callCount(), 2);
    for (const call of warnings.mock.calls) assert.match(String(call.arguments[0]), /malformed.*falling back|falling back.*malformed/);
    await object.destroy();
  });
  await it("keeps a successfully created object after recoverable classification fallback", async (t) => {
    await using test = await openTestSession();
    const label = uniqueLabel("fallback-create");
    const warnings = t.mock.method(process, "emitWarning", () => {});
    const read = stateOf(test.module).native.C_GetAttributeValue;
    const errcheck = read.errcheck;
    read.errcheck = () => {
      throw new ck.CryptokiError(ck.CKR_ATTRIBUTE_SENSITIVE, "C_GetAttributeValue");
    };
    let object: Pkcs11Object;
    try {
      object = await p.Object.create(test.session, template(label));
    } finally {
      read.errcheck = errcheck;
    }
    assert.equal(object.constructor, p.Object);
    assert.equal(warnings.mock.callCount(), 1);
    const found = await search(test.session, ck.CKO_DATA, label);
    assert.equal(found.length, 1);
    assert.equal(await found[0].getHandle(), await object.getHandle());
    await object.destroy();
  });
  await it("creates, reads and destroys only its own session object", async () => {
    await using test = await openTestSession();
    const label = uniqueLabel("object");
    const object = await p.Object.create(test.session, template(label));
    assert.equal(object.constructor, p.Object);
    assert.deepEqual(await object.getAttribute<Buffer>(ck.CKA_VALUE), data);
    assert.equal(await object.getAttribute<string>(ck.CKA_LABEL), label);
    assert.equal(await object.getAttribute<boolean>(ck.CKA_TOKEN), false);
    assert.equal(await object.getAttribute<bigint>(ck.CKA_CLASS), ck.CKO_DATA);
    assert.equal(await object.getAttribute<string>(ck.CKA_APPLICATION), "@node-ctypes/cryptoki");
    const [found] = await search(test.session, ck.CKO_DATA, label);
    const adopted = new p.Object(test.session, await found.getHandle());
    assert.equal(await adopted.getHandle(), await object.getHandle());
    assert.equal(await adopted.getAttribute<boolean>(ck.CKA_PRIVATE), false);
    await object.destroy();
    assert.equal((await p.Object.search(test.session, props([[ck.CKA_LABEL, label]]))).length, 0);
  });
  await it("classifies an existing data object without a requested class", async () => {
    await using test = await openTestSession();
    const label = uniqueLabel("classify");
    const object = await p.Object.create(test.session, template(label));
    assert.ok(object instanceof p.Object);
    const classified = await object.classify();
    assert.equal(classified.constructor, p.Object);
    assert.equal(await classified.getHandle(), await object.getHandle());
    assert.equal((await p.Object.search(test.session, props([[ck.CKA_LABEL, label]]))).length, 1);
    await object.destroy();
  });
  await it("rolls back a newly created object when classification fails", async () => {
    await using test = await openTestSession();
    const label = uniqueLabel("rollback");
    const failure = new Error("classification failed");
    const read = stateOf(test.module).native.C_GetAttributeValue;
    const errcheck = read.errcheck;
    read.errcheck = () => {
      throw failure;
    };
    try {
      await assert.rejects(p.Object.create(test.session, template(label)), (error: unknown) => {
        assert.equal(error, failure);
        assert.ok(error instanceof Error && "creation" in error);
        assert.partialDeepStrictEqual(error.creation, {
          operation: "createObject",
          deliveryStarted: false,
          objects: [
            {
              role: "object",
              cleanupStatus: "removed",
              cleanupAttempted: true,
              cleanupRvHex: null,
            },
          ],
        });
        return true;
      });
    } finally {
      read.errcheck = errcheck;
    }
    assert.equal((await p.Object.search(test.session, props([[ck.CKA_LABEL, label]]))).length, 0);
  });
  await it("finds objects across more than one native search batch", async () => {
    await using test = await openTestSession();
    const label = uniqueLabel("batch");
    for (let i = 0; i < 35; i++) await p.Object.create(test.session, template(label));
    const batch = await p.Object.search(test.session, props([[ck.CKA_LABEL, label]]));
    assert.equal(batch.length, 35);
    for (const object of batch) await object.destroy();
  });

  await it("propagates a refused creation template without delivery metadata", async () => {
    await using test = await openTestSession();
    await assert.rejects(p.Object.create(test.session, props([[ck.CKA_LABEL, uniqueLabel("no-class")]])), (error: unknown) => {
      assert.ok(error instanceof ck.CryptokiError);
      assert.equal(error.functionName, "C_CreateObject");
      assert.match(error.message, /TEMPLATE|Template/i);
      assert.equal("creation" in error, false);
      return true;
    });
  });

  await it("rejects a template where a raw handle is required", async () => {
    await using test = await openTestSession();
    assert.throws(() => new p.Object(test.session, props([]) as never), TypeError);
  });

  await it("fromHandle and classify deliver the automatic specialized class", async () => {
    await using test = await openTestSession();
    const aes = await generateAesKey(test.session);
    const handle = await aes.getHandle();
    const delivered = await p.Object.fromHandle<p.AesKey>(test.session, handle);
    assert.ok(delivered instanceof p.AesKey);
    assert.equal(await delivered.getHandle(), handle);
    const generic = new p.Object(test.session, handle);
    assert.ok((await generic.classify<p.AesKey>()) instanceof p.AesKey);
    const object = await p.Object.create(test.session, template(uniqueLabel("classify-data")));
    assert.ok((await p.Object.fromHandle<p.Object>(test.session, await object.getHandle())) instanceof p.Object);
    await object.destroy();
    await aes.destroy();
    await assert.rejects(async () => generic.classify<p.AesKey>(), /destroyed/i);
  });

  await it("fromHandle and classify preserve all specialized runtime classes", async () => {
    await using test = await openTestSession();
    const object = await p.Object.create(test.session, template(uniqueLabel("classes")));
    const aes = await generateAesKey(test.session);
    const cert = await certificate(test.session, uniqueLabel("cert-class"), Buffer.from("cert-class"));
    const rsaPair = await rsa(test.session),
      ecPair = await ec(test.session);
    for (const original of [object, aes, cert, rsaPair.publicKey, rsaPair.privateKey, ecPair.publicKey, ecPair.privateKey]) {
      const handle = await original.getHandle();
      const adopted = await p.Object.fromHandle(test.session, handle);
      const generic = new p.Object(test.session, handle);
      const classified = await generic.classify();
      assert.equal(adopted.constructor, original.constructor);
      assert.equal(classified.constructor, original.constructor);
      assert.equal(await adopted.getHandle(), handle);
      assert.equal(await classified.getHandle(), handle);
      assert.equal(generic.constructor, p.Object);
    }
    assert.equal(await object.getAttribute<bigint>(ck.CKA_CLASS), ck.CKO_DATA);
  });

  await it("TypeScript generics do not change runtime classification or attribute decoding", async () => {
    await using test = await openTestSession();
    const label = uniqueLabel("unchecked-generics");
    const object = await p.Object.create<p.AesKey>(test.session, template(label));
    assert.equal(object.constructor, p.Object);
    const generic = new p.Object(test.session, await object.getHandle());
    assert.equal((await generic.classify<p.RsaPrivateKey>()).constructor, p.Object);
    assert.equal((await p.Object.fromHandle<p.Certificate>(test.session, await object.getHandle())).constructor, p.Object);
    assert.equal(await generic.getAttribute<bigint>(ck.CKA_LABEL), label);
  });

  await it("destroy invalidates every alias locally and new objects remain usable", async () => {
    await using test = await openTestSession();
    const label = uniqueLabel("aliases");
    const created = await p.Object.create(test.session, template(label));
    assert.ok(created instanceof p.Object);
    const adopted = new p.Object(test.session, await created.getHandle());
    const [found] = await search(test.session, ck.CKO_DATA, label);
    await adopted.destroy();
    for (const alias of [created, adopted, found]) {
      await assert.rejects(async () => alias.getHandle(), /destroyed/i);
      await assert.rejects(async () => alias.getAttribute<string>(ck.CKA_LABEL), /destroyed/i);
    }
    await assert.rejects(async () => created.destroy(), /destroyed/i);
    await assert.rejects(async () => created.setAttribute(ck.CKA_LABEL, Buffer.from("x")), /destroyed/i);
    const next = await p.Object.create(test.session, template(uniqueLabel("next")));
    assert.equal(await next.getAttribute<bigint>(ck.CKA_CLASS), ck.CKO_DATA);
  });

  await it("creates and removes a uniquely labelled persistent Data object", async (t) => {
    if (isolatedMutation(t, "creates a persistent object")) return;
    await using test = await openTestSession();
    const label = uniqueLabel("persistent-data");
    const entries = await template(label).getProperties();
    const object = await p.Object.create(test.session, new p.ObjectProperties(entries.map((entry) => (entry.type === ck.CKA_TOKEN ? { ...entry, value: true } : entry))));
    try {
      assert.equal(await object.getAttribute<boolean>(ck.CKA_TOKEN), true);
      assert.equal(await object.getAttribute<string>(ck.CKA_APPLICATION), "@node-ctypes/cryptoki");
      assert.deepEqual(await object.getAttribute<Buffer>(ck.CKA_VALUE), data);
      const [found, ...rest] = await search(test.session, ck.CKO_DATA, label);
      assert.equal(rest.length, 0);
      assert.equal(await found.getHandle(), await object.getHandle());
      await object.destroy();
      assert.equal((await search(test.session, ck.CKO_DATA, label)).length, 0);
    } finally {
      for (const left of await search(test.session, ck.CKO_DATA, label)) await left.destroy();
    }
  });

  await it("setAttribute renames an object and updates search results", async () => {
    await using test = await openTestSession();
    const before = uniqueLabel("before"),
      after = uniqueLabel("after");
    const object = await p.Object.create(test.session, template(before));
    assert.ok(object instanceof p.Object);
    await object.setAttribute(ck.CKA_LABEL, Buffer.from(after));
    assert.equal(await object.getAttribute<string>(ck.CKA_LABEL), after);
    assert.equal((await search(test.session, ck.CKO_DATA, before)).length, 0);
    assert.equal(await (await search(test.session, ck.CKO_DATA, after))[0].getHandle(), await object.getHandle());
  });

  await it("search delivers a loaded X.509 Certificate", async () => {
    await using test = await openTestSession();
    const label = uniqueLabel("certificate"),
      id = Buffer.from(label);
    const created = await certificate(test.session, label, id);
    assert.ok(created instanceof p.Certificate);
    assert.deepEqual(created.value, TEST_CERTIFICATE);
    const [found, ...rest] = await search(test.session, ck.CKO_CERTIFICATE, label);
    assert.equal(rest.length, 0);
    assert.ok(found instanceof p.Certificate);
    assert.deepEqual(found.value, TEST_CERTIFICATE);
    assert.deepEqual(found.id, id);
    assert.equal(found.label, label);
    assert.equal(new X509Certificate(found.value).subject, "CN=node-cryptoki test certificate");
  });

  await it("empty-template search returns all objects with their specialized runtime classes", async () => {
    await using test = await openTestSession();
    const object = await p.Object.create(test.session, template(uniqueLabel("all")));
    const key = await generateAesKey(test.session);
    const cert = await certificate(test.session, uniqueLabel("all-cert"), Buffer.from("all-cert"));
    const rsaPair = await rsa(test.session),
      ecPair = await ec(test.session);
    const handles = new Map<bigint, Pkcs11Object>();
    for (const found of await p.Object.search(test.session, props([]))) handles.set(await found.getHandle(), found);
    for (const expected of [object, key, cert, rsaPair.publicKey, rsaPair.privateKey, ecPair.publicKey, ecPair.privateKey]) {
      const found = handles.get(await expected.getHandle());
      assert.ok(found);
      assert.equal(found.constructor, expected.constructor);
    }
  });

  await it("search delivers loaded RSA private modulus and optional public exponent", async () => {
    await using test = await openTestSession();
    const label = uniqueLabel("rsa-attributes");
    await rsa(test.session, { label });
    const found = await search(test.session, ck.CKO_PRIVATE_KEY, label);
    assert.equal(found.length, 1);
    assert.ok(found[0] instanceof p.RsaPrivateKey);
    assert.equal(found[0].modulus.length, 256);
    assert.deepEqual(found[0].publicExponent, Buffer.from([1, 0, 1]));
  });

  await it("search returns exactly one RSA private key with attributes already loaded", async () => {
    await using test = await openTestSession();
    const label = uniqueLabel("rsa-search");
    await rsa(test.session, { label });
    const found = await search(test.session, ck.CKO_PRIVATE_KEY, label);
    assert.equal(found.length, 1);
    assert.ok(found[0] instanceof p.RsaPrivateKey);
    assert.equal(found[0].modulus.length, 256);
  });

  await it("wrapKey accepts an AES key returned by search", async () => {
    await using test = await openTestSession();
    const wrapping = await wrappable(test.session);
    const original = await wrappable(test.session, true);
    const label = await original.getAttribute(ck.CKA_LABEL);
    assert.ok(typeof label === "string");
    const [found] = await search(test.session, ck.CKO_SECRET_KEY, label);
    assert.ok(found instanceof p.AesKey);
    assert.equal((await wrapping.wrapKey(found, "AES-KW")).length, 24);
  });

  await it("wrapKey accepts an RSA private key with padded key wrapping", async () => {
    await using test = await openTestSession();
    const wrapping = await wrappable(test.session);
    const { privateKey } = await rsa(test.session);
    assert.ok((await wrapping.wrapKey(privateKey, "AES-KEY-WRAP-PAD")).length > 1000);
  });

  await it("unwrapKey delivers a usable AES key and a reusable handle", async () => {
    await using test = await openTestSession();
    const wrapping = await wrappable(test.session),
      original = await wrappable(test.session, true);
    const label = uniqueLabel("unwrapped");
    const unwrapped = await wrapping.unwrapKey<p.AesKey>(await wrapping.wrapKey(original, "AES-KW"), unwrapTemplate(label), "AES-KW");
    assert.ok(unwrapped instanceof p.AesKey);
    const plaintext = randomBytes(16);
    assert.deepEqual(await unwrapped.decrypt(await original.encrypt(plaintext, "ECB"), "ECB"), plaintext);
    assert.equal(await new p.Object(test.session, await unwrapped.getHandle()).getAttribute<string>(ck.CKA_LABEL), label);
  });

  await it("a key returned by unwrapKey exposes its handle", async () => {
    await using test = await openTestSession();
    const wrapping = await wrappable(test.session),
      original = await wrappable(test.session, true);
    const label = uniqueLabel("unwrapped-handle");
    const unwrapped = await wrapping.unwrapKey<p.AesKey>(await wrapping.wrapKey(original, "AES-KW"), unwrapTemplate(label), "AES-KW");
    const handle = await unwrapped.getHandle();
    assert.equal(typeof handle, "bigint");
    assert.equal(await new p.Object(test.session, handle).getAttribute<string>(ck.CKA_LABEL), label);
  });

  await it("rejects wrong wrapper arguments with TypeError", async () => {
    await using test = await openTestSession();
    const properties = props([]);
    assert.throws(() => new p.RSA(properties as never), TypeError);
    assert.throws(() => p.Session.open(properties as never, false), TypeError);
    assert.throws(() => p.Object.create(properties as never, properties), TypeError);
    const wrapping = await wrappable(test.session);
    assert.throws(() => wrapping.wrapKey(properties as never, "AES-KW"), TypeError);
  });

  await it("search delivers an EC private key without requiring CKA_EC_POINT", async () => {
    await using test = await openTestSession();
    const label = uniqueLabel("ec-private");
    await ec(test.session, { label });
    const [found] = await search(test.session, ck.CKO_PRIVATE_KEY, label);
    assert.ok(found instanceof p.EcdsaPrivateKey);
    assert.equal(found.point.length, 0);
    assert.ok(found.params.length > 0);
  });

  await it("creates an EC public key with its specialized class and loaded attributes", async () => {
    await using test = await openTestSession();
    const { publicKey } = await ec(test.session);
    const created = await p.Object.create(
      test.session,
      props([
        [ck.CKA_CLASS, ck.CKO_PUBLIC_KEY],
        [ck.CKA_KEY_TYPE, ck.CKK_EC],
        [ck.CKA_TOKEN, false],
        [ck.CKA_LABEL, uniqueLabel("ec-import")],
        [ck.CKA_EC_PARAMS, publicKey.params],
        [ck.CKA_EC_POINT, publicKey.point],
        [ck.CKA_VERIFY, true],
      ]),
    );
    assert.ok(created instanceof p.EcdsaPublicKey);
    assert.deepEqual(created.params, publicKey.params);
    assert.deepEqual(created.point, publicKey.point);
  });

  await it("sensitive values remain inaccessible", async () => {
    await using test = await openTestSession();
    const key = await generateAesKey(test.session, { attributes: [{ type: ck.CKA_SENSITIVE, value: true }] });
    await assert.rejects(key.getAttribute(ck.CKA_VALUE), (error) => {
      assert.ok(error instanceof ck.CryptokiError);
      assert.equal(error.rv, ck.CKR_ATTRIBUTE_SENSITIVE);
      return true;
    });
  });

  await it("every specialized key handle reopens the same object", async () => {
    await using test = await openTestSession();
    const aes = await wrappable(test.session, true);
    const rsaPair = await rsa(test.session),
      ecPair = await ec(test.session);
    for (const key of [aes, rsaPair.publicKey, rsaPair.privateKey, ecPair.publicKey, ecPair.privateKey]) {
      const label = await key.getAttribute(ck.CKA_LABEL);
      const [found] = await p.Object.search(
        test.session,
        props([
          [ck.CKA_LABEL, label],
          [ck.CKA_CLASS, await key.getAttribute(ck.CKA_CLASS)],
        ]),
      );
      assert.equal(found.constructor, key.constructor);
      const handle = await found.getHandle();
      assert.equal(typeof handle, "bigint");
      assert.ok(handle > 0n);
      assert.equal(await new p.Object(test.session, handle).getAttribute<string>(ck.CKA_LABEL), label);
    }
  });
});
