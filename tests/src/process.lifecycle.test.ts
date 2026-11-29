import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { setImmediate as nextImmediate } from "node:timers/promises";

import { cryptoki } from "@node-ctypes/cryptoki";
import { findTestSlot, generateRsaKeyPair, openTestToken, testConfig, testTypes } from "./support/index.ts";

// Runs the GC and lets the deferred N-API finalizers execute
const collectGarbage = async () => {
  assert.ok(global.gc, "run with --expose-gc");
  for (let i = 0; i < 5; i++) {
    global.gc();
    await nextImmediate();
  }
};

// Tracks whether a JS object has really been collected, so GC tests cannot pass vacuously
const collected = new Set<string>();
const registry = new FinalizationRegistry<string>((name) => collected.add(name));

// Opens and logs in a session that is unreachable as soon as this function returns
const loginInTemporarySession = async (slot: InstanceType<typeof cryptoki.Slot>) => {
  const temporary = await cryptoki.Session.open(slot, false);
  registry.register(temporary, "temporary-session");
  await temporary.login(cryptoki.UserType.User, testConfig().pin);
};

const createRandomOnTemporarySession = async (slot: InstanceType<typeof cryptoki.Slot>) => {
  const temporary = await cryptoki.Session.open(slot, false);
  registry.register(temporary, "random-session");
  return new cryptoki.Random(temporary);
};
await describe("Lifecycle (SoftHSM2)", async () => {
  await it("closing an adopted Session retires all aliases", async (t) => {
    if (testConfig().provider !== "softhsm") {
      t.skip("requires SoftHSM2");
      return;
    }
    await using test = await openTestToken();
    const owner = await cryptoki.Session.open(test.slot, false);
    const handle = await owner.getHandle();
    const first = await cryptoki.Session.adopt(test.slot, handle);
    const second = await cryptoki.Session.adopt(test.slot, handle);
    try {
      await first.close();
      await assert.rejects(owner.getHandle(), /closed/);
      await assert.rejects(second.getHandle(), /closed/);
      await second.close();
      const fresh = await cryptoki.Session.open(test.slot, false);
      try {
        await owner.close();
        await second.close();
        await fresh.getInfo();
      } finally {
        await fresh.close();
      }
    } finally {
      await test.module.release(true);
      await owner.close();
      await first.close();
      await second.close();
    }
  });

  await it("repeated release leaves a fresh Module usable", async (t) => {
    if (testConfig().provider !== "softhsm") {
      t.skip("requires SoftHSM2");
      return;
    }
    await using old = await openTestToken();
    await old.module.release(true);
    await using fresh = await openTestToken();
    await old.module.release(true);
    await assert.rejects(old.slot.getSlotInfo(), {
      message: /closing or closed|retired/,
    });
    await fresh.slot.getTokenInfo();
  });

  await it("GC of a logged-in session does not log out the other sessions", async () => {
    await using test = await openTestToken();
    const { slot } = test;

    const survivor = await cryptoki.Session.open(slot, false);
    await loginInTemporarySession(slot);
    await collectGarbage();
    assert.ok(collected.has("temporary-session"), "temporary session was not collected");

    const info = await survivor.getInfo();
    assert.equal(info.state.value, cryptoki.SessionState.RwUserFunctions);
    await survivor.release();
  });

  await it("an operation object keeps working after its JS Session is collected", async () => {
    await using test = await openTestToken();
    const { slot } = test;

    const random = await createRandomOnTemporarySession(slot);
    await collectGarbage();
    assert.ok(collected.has("random-session"), "JS session was not collected");

    const bytes = await random.generate(16);
    assert.equal(bytes.length, 16);
  });

  await it("concurrent signs on the same session are serialized", async () => {
    await using test = await openTestToken();
    const { slot } = test;
    await using session = await cryptoki.Session.open(slot, false);
    await session.login(cryptoki.UserType.User, test.config.pin);

    const { publicKey, privateKey } = await generateRsaKeyPair(session, { private: [{ type: cryptoki.AttributeType.Private, value: true }] });
    const messages = Array.from({ length: 20 }, (_, i) => Buffer.from(`message-${i}`));
    const signatures = await Promise.all(messages.map((message) => privateKey.sign(message, "PKCS1v15(SHA-256)")));

    assert.equal(signatures.length, 20);
    for (let i = 0; i < messages.length; i++) {
      await publicKey.verify(messages[i], signatures[i], "PKCS1v15(SHA-256)");
    }
  });

  await it("two Modules on the same library coexist", async () => {
    const first = await cryptoki.Module.load(testConfig().modulePath, { types: testTypes() });
    await using second = await cryptoki.Module.load(testConfig().modulePath, { types: testTypes() });

    assert.ok(await findTestSlot(first));
    await first.release(true);

    // the library stays initialized for the second Module
    assert.ok(await findTestSlot(second));
  });

  await it("reload keeps the module usable", async () => {
    await using p11module = await cryptoki.Module.load(testConfig().modulePath, { types: testTypes() });
    await p11module.reload();

    assert.ok(await findTestSlot(p11module));
  });

  await it("concurrent reloads run one after the other", async () => {
    await using p11module = await cryptoki.Module.load(testConfig().modulePath, { types: testTypes() });
    // they used to reject with "lifecycle is busy" when they overlapped
    await Promise.all([p11module.reload(), p11module.reload(), p11module.reload()]);

    assert.ok(await findTestSlot(p11module));
  });

  await it("reload and release called together are serialized, release wins", async () => {
    for (let round = 0; round < 5; round++) {
      const p11module = await cryptoki.Module.load(testConfig().modulePath, { types: testTypes() });
      const [reload, release] = await Promise.allSettled([p11module.reload(), p11module.release(true)]);

      assert.equal(release.status, "fulfilled", `round ${round}: release`);
      // the order of the two workers is not fixed: a reload that runs second finds the module released
      if (reload.status === "rejected") {
        assert.match((reload.reason as Error).message, /Cannot reload a finalized module/, `round ${round}: reload`);
      }
      await assert.rejects(async () => p11module.getInfo(), /closed|finalized/, `round ${round}: released`);
    }
  });

  await it("a Session of the previous runtime closes locally after reload while the library stays initialized", async (t) => {
    if (testConfig().provider !== "softhsm") {
      t.skip("requires SoftHSM2");
      return;
    }
    // B keeps the library initialized: reloading A retires its runtime without C_Finalize
    const moduleA = await cryptoki.Module.load(testConfig().modulePath, { types: testTypes() });
    const moduleB = await cryptoki.Module.load(testConfig().modulePath, { types: testTypes() });
    try {
      const session = await cryptoki.Session.open(await findTestSlot(moduleA), false);
      assert.notEqual(await session.getHandle(), 0n);

      await moduleA.reload();

      // the old runtime no longer admits calls: the close is not sent to the provider, so its outcome is not
      // "unknown" (it used to leave a permanent "close outcome is unknown" state); the binding releases the handle
      await session.close();
      await assert.rejects(session.getHandle(), /closed/);
      await session.close();

      // both modules keep working
      assert.ok((await (await findTestSlot(moduleA)).getTokenInfo()).label);
      assert.ok((await (await findTestSlot(moduleB)).getTokenInfo()).label);
    } finally {
      await moduleA.release(true);
      await moduleB.release(true);
    }
  });

  await it("reload rejects old Slot access and Session construction", async (t) => {
    if (testConfig().provider !== "softhsm") {
      t.skip("requires SoftHSM2");
      return;
    }
    await using test = await openTestToken();
    const oldSlot = test.slot;
    await oldSlot.getTokenInfo();
    await test.module.reload();

    const freshSlot = await findTestSlot(test.module);
    await freshSlot.getTokenInfo();
    await assert.rejects(oldSlot.getTokenInfo(), { message: /closing or closed|retired/ });
    await assert.rejects(cryptoki.Session.open(oldSlot, false), { message: /closing or closed|retired/ });
    await freshSlot.getTokenInfo();
  });
});
