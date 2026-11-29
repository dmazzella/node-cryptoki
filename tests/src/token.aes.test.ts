import assert from "node:assert/strict";
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { describe, it } from "node:test";
import { cryptoki, type AesParameters, type AesMultipartParameters } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { generateAesKey, openTestSession, props, skipIfMissing, uniqueLabel } from "./support/index.ts";

const data = Buffer.from("AES test\0binary message");
const parameters = { mode: "CBC-PAD", iv: Buffer.alloc(16, 6) } as const;
await describe("AES", async () => {
  for (const [mechanism, options] of [
    [ck.CKM_AES_CBC_PAD, parameters],
    [ck.CKM_AES_GCM, { mode: "GCM", iv: Buffer.alloc(12, 4), tagBits: 128 }],
    [ck.CKM_AES_CTR, { mode: "CTR", counter: Buffer.alloc(16, 5), counterBits: 128 }],
  ] satisfies [bigint, AesParameters][]) {
    await it(`round-trips ${typeof options === "string" ? options : options.mode}`, async (t) => {
      await using test = await openTestSession();
      if (await skipIfMissing(t, test.slot, ck.CKM_AES_KEY_GEN, mechanism)) return;
      const aes = await generateAesKey(test.session);
      assert.deepEqual(await aes.decrypt(await aes.encrypt(data, options), options), data);
    });
  }

  const nodeCipher = (algorithm: string, value: Buffer, iv: Buffer | null, message: Buffer, padding = true) => {
    const cipher = createCipheriv(algorithm, value, iv);
    cipher.setAutoPadding(padding);
    return Buffer.concat([cipher.update(message), cipher.final()]);
  };

  await describe("AES", async () => {
    await it("128/256-bit generation preserves template attributes and destroy removes keys", async () => {
      await using test = await openTestSession();
      for (const valueLen of [16n, 32n]) {
        const label = uniqueLabel("aes-generation");
        const key = await generateAesKey(test.session, { valueLen, attributes: [{ type: ck.CKA_LABEL, value: label }] });
        assert.equal(await key.getAttribute(ck.CKA_VALUE_LEN), valueLen);
        assert.equal(await key.getAttribute(ck.CKA_CLASS), ck.CKO_SECRET_KEY);
        assert.equal(await key.getAttribute(ck.CKA_KEY_TYPE), ck.CKK_AES);
        assert.equal(await key.getAttribute(ck.CKA_LABEL), label);
        const iv = randomBytes(16),
          message = randomBytes(37);
        const encrypted = await key.encrypt(message, { mode: "CBC-PAD", iv });
        assert.equal(encrypted.length % 16, 0);
        assert.notDeepEqual(encrypted.subarray(0, message.length), message);
        assert.deepEqual(await key.decrypt(encrypted, { mode: "CBC-PAD", iv }), message);
        await key.destroy();
        assert.equal(
          (
            await cryptoki.Object.search(
              test.session,
              props([
                [ck.CKA_CLASS, ck.CKO_SECRET_KEY],
                [ck.CKA_LABEL, label],
              ]),
            )
          ).length,
          0,
        );
      }
    });
    await it("imported sensitive nonextractable key encrypts exactly like Node", async () => {
      await using test = await openTestSession();
      const value = randomBytes(16);
      const key = await cryptoki.Object.create(
        test.session,
        props([
          [ck.CKA_CLASS, ck.CKO_SECRET_KEY],
          [ck.CKA_KEY_TYPE, ck.CKK_AES],
          [ck.CKA_VALUE, value],
          [ck.CKA_LABEL, uniqueLabel("imported")],
          [ck.CKA_TOKEN, false],
          [ck.CKA_SENSITIVE, true],
          [ck.CKA_EXTRACTABLE, false],
          [ck.CKA_ENCRYPT, true],
          [ck.CKA_DECRYPT, true],
        ]),
      );
      assert.ok(key instanceof cryptoki.AesKey);
      assert.equal(await key.getAttribute(ck.CKA_SENSITIVE), true);
      const iv = randomBytes(16),
        message = randomBytes(29);
      const encrypted = await key.encrypt(message, { mode: "CBC-PAD", iv });
      assert.deepEqual(encrypted, nodeCipher("aes-128-cbc", value, iv, message));
      assert.deepEqual(await key.decrypt(encrypted, { mode: "CBC-PAD", iv }), message);
    });
    await it("searched key retains handle and supports one-shot and multipart operations", async () => {
      await using test = await openTestSession();
      const label = uniqueLabel("search");
      const generated = await generateAesKey(test.session, { attributes: [{ type: ck.CKA_LABEL, value: label }] });
      const found = await cryptoki.Object.search(
        test.session,
        props([
          [ck.CKA_CLASS, ck.CKO_SECRET_KEY],
          [ck.CKA_LABEL, label],
        ]),
      );
      assert.equal(found.length, 1);
      const key = found[0];
      assert.ok(key instanceof cryptoki.AesKey);
      assert.equal(await key.getHandle(), await generated.getHandle());
      const iv = randomBytes(16),
        message = randomBytes(70);
      const encrypted = await key.encrypt(message, { mode: "CBC-PAD", iv });
      const encryptor = await key.createEncrypt({ mode: "CBC-PAD", iv });
      for (const part of [message.subarray(0, 10), message.subarray(10, 50), message.subarray(50)]) await encryptor.update(part);
      assert.deepEqual(await encryptor.encrypt(), encrypted);
      const decryptor = await key.createDecrypt({ mode: "CBC-PAD", iv });
      await decryptor.update(encrypted.subarray(0, 33));
      await decryptor.update(encrypted.subarray(33));
      assert.deepEqual(await decryptor.decrypt(), message);
    });
    for (const [mode, mechanism] of [
      ["CBC-PAD", ck.CKM_AES_CBC_PAD],
      ["CBC", ck.CKM_AES_CBC],
      ["CTR", ck.CKM_AES_CTR],
      ["GCM", ck.CKM_AES_GCM],
      ["OFB", ck.CKM_AES_OFB],
      ["CCM", ck.CKM_AES_CCM],
      ["ECB", ck.CKM_AES_ECB],
    ] as const) {
      await it(`${mode} matches independent Node encryption/decryption`, async (t) => {
        await using test = await openTestSession();
        if (await skipIfMissing(t, test.slot, mechanism)) return;
        const key = await generateAesKey(test.session, {
          attributes: [
            { type: ck.CKA_SENSITIVE, value: false },
            { type: ck.CKA_EXTRACTABLE, value: true },
          ],
        });
        const value = await key.getAttribute(ck.CKA_VALUE);
        assert.ok(Buffer.isBuffer(value));
        const message = randomBytes(mode === "CBC" || mode === "ECB" ? 32 : mode === "CCM" ? 24 : mode === "CBC-PAD" ? 53 : 45);
        const iv = randomBytes(mode === "GCM" || mode === "CCM" ? 12 : 16);
        if (mode === "GCM") {
          const aad = Buffer.from("node-cryptoki header");
          const cipher = createCipheriv("aes-128-gcm", value, iv);
          cipher.setAAD(aad);
          const expected = Buffer.concat([cipher.update(message), cipher.final(), cipher.getAuthTag()]);
          const options = { mode, iv, aad, tagBits: 128 } as const;
          const encrypted = await key.encrypt(message, options);
          assert.deepEqual(encrypted, expected);
          assert.deepEqual(await key.decrypt(encrypted, options), message);
          encrypted[encrypted.length - 1] ^= 1;
          await assert.rejects(key.decrypt(encrypted, options));
        } else if (mode === "CCM") {
          const options = { mode, nonce: iv, tagBytes: 16, dataLength: message.length } as const;
          const sealed = await key.encrypt(message, options);
          assert.deepEqual(await key.decrypt(sealed, options), message);
          const decipher = createDecipheriv("aes-128-ccm", value, iv, { authTagLength: 16 });
          decipher.setAuthTag(sealed.subarray(message.length));
          assert.deepEqual(Buffer.concat([decipher.update(sealed.subarray(0, message.length)), decipher.final()]), message);
        } else {
          const options: string | AesMultipartParameters = mode === "CTR" ? { mode, counter: iv, counterBits: 128 } : mode === "ECB" ? cryptoki.AesMechanism.AesEcb : { mode, iv };
          const expected = nodeCipher(`aes-128-${mode === "CBC-PAD" ? "cbc" : mode.toLowerCase()}`, value, mode === "ECB" ? null : iv, message, mode !== "CBC" && mode !== "ECB");
          assert.deepEqual(await key.encrypt(message, options), expected);
          assert.deepEqual(await key.decrypt(expected, options), message);
          if (mode === "CBC-PAD") {
            const encryptor = await key.createEncrypt(options);
            for (const part of [message.subarray(0, 7), message.subarray(7, 40), Buffer.alloc(0), message.subarray(40)]) await encryptor.update(part);
            assert.deepEqual(await encryptor.encrypt(), expected);
            const decryptor = await key.createDecrypt(options);
            await decryptor.update(expected.subarray(0, 20));
            await decryptor.update(expected.subarray(20));
            assert.deepEqual(await decryptor.decrypt(), message);
          }
        }
      });
    }
    for (const [name, invalid, error] of [
      ["missing CBC parameters", cryptoki.AesMechanism.AesCbcPad, /parameter|require/i],
      ["15-byte CBC IV", { mode: "CBC", iv: randomBytes(15) }, /iv.*16/i],
      ["100-bit GCM tag", { mode: "GCM", iv: randomBytes(12), tagBits: 100 }, /tagBits/i],
      ["unused ECB IV", { mode: "ECB", iv: randomBytes(16) }, /iv.*ECB|ECB.*iv/i],
      ["unsupported XTS", { mode: "XTS" }, /XTS|Unsupported AES/i],
      ["nonbuffer CBC IV", { mode: "CBC", iv: "not a buffer" }, TypeError],
      ["misspelled CBC ivv", { mode: "CBC", ivv: randomBytes(16) }, TypeError],
    ] as const) {
      await it(`rejects ${name}`, async () => {
        await using test = await openTestSession();
        const key = await generateAesKey(test.session);
        const message = randomBytes(16);
        // Reflect.apply intentionally bypasses the static contract to test untrusted JavaScript callers.
        const encrypt = (parameters: unknown) => Promise.resolve().then(() => Reflect.apply(key.encrypt, key, [message, parameters]));
        await assert.rejects(encrypt(invalid), error);
      });
    }
    await it("rejects multipart AEAD creation", async () => {
      await using test = await openTestSession();
      const key = await generateAesKey(test.session);
      for (const parameters of [
        { mode: "GCM", iv: randomBytes(12), tagBits: 128 },
        { mode: "CCM", nonce: randomBytes(12), tagBytes: 16, dataLength: 16 },
      ]) {
        for (const create of [key.createEncrypt, key.createDecrypt]) {
          await assert.rejects(
            Promise.resolve().then(() => Reflect.apply(create, key, [parameters])),
            /multipart|single.part/i,
          );
        }
      }
      assert.equal((await new cryptoki.Hash(test.session, "SHA-256").digest(data)).length, 32);
    });
  });
  await it("multipart CBC-PAD preserves every output chunk and matches node:crypto", async (t) => {
    await using test = await openTestSession();
    if (await skipIfMissing(t, test.slot, ck.CKM_AES_KEY_GEN, ck.CKM_AES_CBC_PAD)) return;
    const aes = await generateAesKey(test.session, {
      attributes: [
        { type: ck.CKA_SENSITIVE, value: false },
        { type: ck.CKA_EXTRACTABLE, value: true },
      ],
    });
    const value = await aes.getAttribute(ck.CKA_VALUE);
    assert.ok(Buffer.isBuffer(value));
    const cipher = createCipheriv("aes-128-cbc", value, parameters.iv);
    const expected = Buffer.concat([cipher.update(data), cipher.final()]);
    const encrypt = await aes.createEncrypt(parameters);
    await encrypt.update(data.subarray(0, 5));
    await encrypt.update(data.subarray(5));
    const encrypted = await encrypt.encrypt();
    assert.deepEqual(encrypted, expected);
    const decrypt = await aes.createDecrypt(parameters);
    await decrypt.update(encrypted.subarray(0, 16));
    await decrypt.update(encrypted.subarray(16));
    assert.deepEqual(await decrypt.decrypt(), data);
  });
  await it("wraps and unwraps a key with a checked delivery class", async (t) => {
    await using test = await openTestSession();
    if (await skipIfMissing(t, test.slot, ck.CKM_AES_KEY_GEN, ck.CKM_AES_KEY_WRAP, ck.CKM_AES_CBC_PAD)) return;
    const attributes = [
      { type: ck.CKA_WRAP, value: true },
      { type: ck.CKA_UNWRAP, value: true },
      { type: ck.CKA_EXTRACTABLE, value: true },
    ];
    const aes = await generateAesKey(test.session, { attributes });
    const target = await generateAesKey(test.session, { attributes });
    const unwrapped = await aes.unwrapKey<cryptoki.AesKey>(
      await aes.wrapKey(target, "AES-KW"),
      props([
        [ck.CKA_CLASS, ck.CKO_SECRET_KEY],
        [ck.CKA_KEY_TYPE, ck.CKK_AES],
        [ck.CKA_TOKEN, false],
        [ck.CKA_ENCRYPT, true],
        [ck.CKA_DECRYPT, true],
      ]),
      "AES-KW",
    );
    assert.deepEqual(await unwrapped.decrypt(await target.encrypt(data, parameters), parameters), data);
  });
});
