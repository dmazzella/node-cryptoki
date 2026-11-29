import assert from "node:assert/strict";
import { createHash, randomBytes, verify as nodeVerify } from "node:crypto";
import { describe, it } from "node:test";

import { cryptoki } from "@node-ctypes/cryptoki";
import { generateRsaKeyPair, openTestSession, openTestToken, toNodeRsaPublicKey } from "./support/index.ts";

const MECHANISM = "PKCS1v15(SHA-256)";
const BUSY = /operation_busy/;

await describe("Overlapping calls on one multi-part operation object (SoftHSM2)", async () => {
  // before: 200/200 signatures did not match the message, without any error
  await it("Promise.all of update() on one signer: the overlapping calls reject, no silent wrong signature", async () => {
    await using test = await openTestSession();
    const { session } = test;
    const { publicKey, privateKey } = await generateRsaKeyPair(session);
    const chunks = Array.from({ length: 8 }, () => randomBytes(64));

    const signer = await privateKey.createSign(MECHANISM);
    const results = await Promise.allSettled(chunks.map((chunk) => signer.update(chunk)));

    assert.equal(results[0].status, "fulfilled");
    for (const result of results.slice(1)) {
      assert.equal(result.status, "rejected");
      assert.match(String((result as PromiseRejectedResult).reason), BUSY);
    }
    // only the first chunk reached the operation
    assert.ok(nodeVerify("sha256", chunks[0], toNodeRsaPublicKey(publicKey.modulus), await signer.sign()));
  });

  await it("update() in sequence gives the right signature every time", async () => {
    await using test = await openTestSession();
    const { session } = test;
    const { publicKey, privateKey } = await generateRsaKeyPair(session);
    const key = toNodeRsaPublicKey(publicKey.modulus);

    for (let trial = 0; trial < 50; trial++) {
      const chunks = Array.from({ length: 8 }, () => randomBytes(64));
      const signer = await privateKey.createSign(MECHANISM);
      for (const chunk of chunks) {
        await signer.update(chunk);
      }
      assert.ok(nodeVerify("sha256", Buffer.concat(chunks), key, await signer.sign()), `trial ${trial}`);
    }
  });

  await it("the final call and cancel() while an update() is running reject, then work once it is awaited", async () => {
    await using test = await openTestSession();
    const { session } = test;
    const { publicKey, privateKey } = await generateRsaKeyPair(session);
    const message = randomBytes(64);

    const signer = await privateKey.createSign(MECHANISM);
    const pending = signer.update(message);
    await assert.rejects(signer.sign(), BUSY);
    await assert.rejects(signer.cancel(), BUSY);
    await pending;
    assert.ok(nodeVerify("sha256", message, toNodeRsaPublicKey(publicKey.modulus), await signer.sign()));

    const cancelled = await privateKey.createSign(MECHANISM);
    const running = cancelled.update(randomBytes(32));
    await assert.rejects(cancelled.cancel(), BUSY);
    await running;
    await cancelled.cancel();
    assert.ok(nodeVerify("sha256", message, toNodeRsaPublicKey(publicKey.modulus), await privateKey.sign(message, MECHANISM)));
  });

  await it("different operation objects on different sessions run concurrently", async () => {
    await using test = await openTestToken();
    const { slot } = test;
    await using sessionA = await cryptoki.Session.open(slot, false);
    await using sessionB = await cryptoki.Session.open(slot, false);
    await sessionA.login(cryptoki.UserType.User, test.config.pin);

    const pairA = await generateRsaKeyPair(sessionA);
    const pairB = await generateRsaKeyPair(sessionB);
    const messageA = randomBytes(64);
    const messageB = randomBytes(64);
    const signerA = await pairA.privateKey.createSign(MECHANISM);
    const signerB = await pairB.privateKey.createSign(MECHANISM);

    await Promise.all([signerA.update(messageA), signerB.update(messageB)]);
    const [signatureA, signatureB] = await Promise.all([signerA.sign(), signerB.sign()]);
    assert.ok(nodeVerify("sha256", messageA, toNodeRsaPublicKey(pairA.publicKey.modulus), signatureA));
    assert.ok(nodeVerify("sha256", messageB, toNodeRsaPublicKey(pairB.publicKey.modulus), signatureB));
  });

  await it("Hash: digest() while an update() is running rejects", async () => {
    await using test = await openTestSession();
    const { session } = test;
    const hash = new cryptoki.Hash(session, cryptoki.HashMechanism.Sha256);
    const data = randomBytes(48);

    const pending = hash.update(data);
    await assert.rejects(hash.digest(randomBytes(16)), BUSY);
    await pending;
    assert.deepEqual(await hash.final(), createHash("sha256").update(data).digest());
  });

  await it("the object is free again after a call that fails", async () => {
    await using test = await openTestSession();
    const { session } = test;
    const { privateKey } = await generateRsaKeyPair(session, { private: [{ type: cryptoki.AttributeType.Sign, value: false }] });

    const signer = await privateKey.createSign(MECHANISM);
    // CKA_SIGN false: the token refuses the operation, not the binding
    await assert.rejects(signer.update(randomBytes(16)), (error: Error) => !BUSY.test(error.message));
    await assert.rejects(signer.update(randomBytes(16)), (error: Error) => !BUSY.test(error.message));
  });
});
