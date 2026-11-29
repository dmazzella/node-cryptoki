import assert from "node:assert/strict";
import { constants, publicEncrypt, randomBytes } from "node:crypto";
import { describe, it } from "node:test";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { generateRsaKeyPair, openTestSession, skipIfMissing } from "./support/index.ts";
import { toNodeRsaPublicKey } from "./support/crypto.ts";

await describe("RSA encryption", async () => {
  for (const [mechanism, padding] of [
    [ck.CKM_RSA_PKCS, "PKCS1v15"],
    [ck.CKM_RSA_PKCS_OAEP, "OAEP(SHA-1)"],
  ] as const) {
    await it(`round-trips ${padding}`, async (t) => {
      await using test = await openTestSession();
      if (await skipIfMissing(t, test.slot, ck.CKM_RSA_PKCS_KEY_PAIR_GEN, mechanism)) return;
      const rsa = await generateRsaKeyPair(test.session);
      const data = Buffer.from("RSA encryption test\0binary");
      assert.deepEqual(await rsa.privateKey.decrypt(await rsa.publicKey.encrypt(data, padding), padding), data);
    });
  }

  const padding = "OAEP(SHA-1)";
  const nodeEncrypt = (modulus: Buffer, message: Buffer) => publicEncrypt({ key: toNodeRsaPublicKey(modulus), padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha1" }, message);
  await describe("RSA encryption", async () => {
    for (const [name, options] of [
      ["PKCS1v15", { padding: constants.RSA_PKCS1_PADDING }],
      ["OAEP(SHA-1)", { padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha1" }],
    ] as const) {
      await it(`${name} decrypts Node ciphertext and randomized token ciphertexts`, async () => {
        await using test = await openTestSession();
        const { publicKey, privateKey } = await generateRsaKeyPair(test.session);
        const message = randomBytes(64);
        assert.deepEqual(await privateKey.decrypt(publicEncrypt({ key: toNodeRsaPublicKey(await publicKey.modulus), ...options }, message), name), message);
        const first = await publicKey.encrypt(message, name),
          second = await publicKey.encrypt(message, name);
        assert.equal(first.length, 256);
        assert.notDeepEqual(first, second);
        assert.deepEqual(await privateKey.decrypt(first, name), message);
        assert.deepEqual(await privateKey.decrypt(second, name), message);
      });
    }
    await it("createEncrypt accumulates parts including empty updates", async () => {
      await using test = await openTestSession();
      const { publicKey, privateKey } = await generateRsaKeyPair(test.session);
      const message = randomBytes(100);
      const encryptor = await publicKey.createEncrypt(padding);
      for (const part of [message.subarray(0, 40), Buffer.alloc(0), message.subarray(40)]) assert.equal(await encryptor.update(part), true);
      assert.deepEqual(await privateKey.decrypt(await encryptor.encrypt(), padding), message);
    });
    await it("RsaEncrypt resets between messages", async () => {
      await using test = await openTestSession();
      const { publicKey, privateKey } = await generateRsaKeyPair(test.session);
      const encryptor = await publicKey.createEncrypt(padding);
      for (const message of [randomBytes(50), randomBytes(60)]) {
        await encryptor.update(message);
        assert.deepEqual(await privateKey.decrypt(await encryptor.encrypt(), padding), message);
      }
    });
    await it("RsaDecrypt resets between ciphertexts and accumulates parts", async () => {
      await using test = await openTestSession();
      const { publicKey, privateKey } = await generateRsaKeyPair(test.session);
      const decryptor = await privateKey.createDecrypt(padding);
      for (const message of [randomBytes(50), randomBytes(60)]) {
        const encrypted = nodeEncrypt(await publicKey.modulus, message);
        assert.equal(await decryptor.update(encrypted.subarray(0, 100)), undefined);
        assert.equal(await decryptor.update(encrypted.subarray(100)), undefined);
        assert.deepEqual(await decryptor.decrypt(), message);
      }
    });
    await it("empty multipart, Node, and one-shot messages encrypt/decrypt", async () => {
      await using test = await openTestSession();
      const { publicKey, privateKey } = await generateRsaKeyPair(test.session);
      const encryptor = await publicKey.createEncrypt(padding);
      const encrypted = await encryptor.encrypt();
      assert.equal(encrypted.length, 256);
      assert.equal((await privateKey.decrypt(encrypted, padding)).length, 0);
      assert.equal((await privateKey.decrypt(nodeEncrypt(await publicKey.modulus, Buffer.alloc(0)), padding)).length, 0);
      assert.equal((await publicKey.encrypt(Buffer.alloc(0), padding)).length, 256);
    });
  });
});
