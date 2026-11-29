import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { cryptoki } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { openTestSession } from "./support/index.ts";

await describe("Random generation", async () => {
  await it("returns exactly the requested number of bytes", async () => {
    await using test = await openTestSession();
    assert.equal((await new cryptoki.Random(test.session).generate(32)).length, 32);
  });

  await describe("Random (without login)", async () => {
    await it("generates lengths 1, 32, 1000 and distinct random outputs", async () => {
      await using test = await openTestSession({ login: false });
      const random = new cryptoki.Random(test.session);
      for (const length of [1, 32, 1000]) assert.equal((await random.generate(length)).length, length);
      assert.notDeepEqual(await random.generate(32), await random.generate(32));
    });
    await it("accepts a seed or reports exactly CKR_RANDOM_SEED_NOT_SUPPORTED", async () => {
      await using test = await openTestSession({ login: false });
      const random = new cryptoki.Random(test.session);
      try {
        await random.seed(Buffer.from("node-cryptoki seed"));
      } catch (error) {
        assert.ok(error instanceof ck.CryptokiError);
        assert.equal(error.rv, ck.CKR_RANDOM_SEED_NOT_SUPPORTED);
      }
      assert.equal((await random.generate(16)).length, 16);
    });
  });
});
