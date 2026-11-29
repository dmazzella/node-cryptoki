import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { describe, it } from "node:test";
import { cryptoki } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { openTestSession, skipIfMissing } from "./support/index.ts";

const data = Buffer.from("Hash test\0binary message");
const expected = createHash("sha256").update(data).digest();
await describe("SHA-256", async () => {
  await it("matches node:crypto in one-shot and multipart operations", async (t) => {
    await using test = await openTestSession();
    if (await skipIfMissing(t, test.slot, ck.CKM_SHA256)) return;
    assert.deepEqual(await new cryptoki.Hash(test.session, "SHA-256").digest(data), expected);
    const hash = new cryptoki.Hash(test.session, "SHA-256");
    await hash.update(data.subarray(0, 5));
    await hash.update(data.subarray(5));
    assert.deepEqual(await hash.final(), expected);
  });

  await describe("Message digest", async () => {
    for (const [name, node, mechanism] of [
      ["SHA-1", "sha1", ck.CKM_SHA_1], ["SHA-224", "sha224", ck.CKM_SHA224],
      ["SHA-256", "sha256", ck.CKM_SHA256], ["SHA-384", "sha384", ck.CKM_SHA384],
      ["SHA-512", "sha512", ck.CKM_SHA512], [cryptoki.HashMechanism.Sha3224, "sha3-224", ck.CKM_SHA3_224],
      [cryptoki.HashMechanism.Sha3256, "sha3-256", ck.CKM_SHA3_256], [cryptoki.HashMechanism.Sha3384, "sha3-384", ck.CKM_SHA3_384],
      [cryptoki.HashMechanism.Sha3512, "sha3-512", ck.CKM_SHA3_512],
    ] as const) {
      await it(`${name} digest equals node:crypto without login`, async (t) => {
        await using test = await openTestSession({ login: false });
        if (await skipIfMissing(t, test.slot, mechanism)) return;
        const message = randomBytes(1000);
        assert.deepEqual(await new cryptoki.Hash(test.session, name).digest(message), createHash(node).update(message).digest());
      });
    }
    await it("multipart includes empty updates and restarts after final", async () => {
      await using test = await openTestSession({ login: false });
      const hash = new cryptoki.Hash(test.session, "SHA-256");
      const message = randomBytes(300);
      await hash.update(message.subarray(0, 100));
      await hash.update(Buffer.alloc(0));
      await hash.update(message.subarray(100));
      const digest = await hash.final();
      assert.deepEqual(digest, createHash("sha256").update(message).digest());
      assert.deepEqual(digest, await hash.digest(message));
      const next = randomBytes(50);
      await hash.update(next);
      assert.deepEqual(await hash.final(), createHash("sha256").update(next).digest());
    });
    await it("empty digest, empty update/final, and final alone agree", async () => {
      await using test = await openTestSession({ login: false });
      const hash = new cryptoki.Hash(test.session, "SHA-256");
      const empty = createHash("sha256").digest();
      assert.deepEqual(await hash.digest(Buffer.alloc(0)), empty);
      await hash.update(Buffer.alloc(0));
      assert.deepEqual(await hash.final(), empty);
      assert.deepEqual(await hash.final(), empty);
    });
  });
  await it("cancels multipart hashing and leaves the session usable", async (t) => {
    await using test = await openTestSession();
    if (await skipIfMissing(t, test.slot, ck.CKM_SHA256)) return;
    const hash = new cryptoki.Hash(test.session, "SHA-256");
    await hash.update(data);
    await hash[Symbol.asyncDispose]();
    assert.deepEqual(await new cryptoki.Hash(test.session, "SHA-256").digest(data), expected);
  });
});
