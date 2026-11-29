import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { cryptoki } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { openTestSession, openTestToken } from "./support/index.ts";

await describe("Slot, token and session information", async () => {
  await it("queries every information DTO and preserves compatibility aliases", async () => {
    await using test = await openTestSession();
    const { config, module, slot, session } = test;
    if (config.provider === "softhsm") assert.equal(module.version, "2.20");
    assert.equal(typeof (await module.getInfo()).cryptokiVersion.major, "number");
    await slot.getSlotInfo();
    const token = await slot.getTokenInfo();
    assert.equal(token.ulMaxPinLen, token.ulMaxPinLength);
    const info = await session.getInfo();
    assert.equal(info.slotID, info.slotId);
    const mechanisms = await slot.getMechanismList();
    assert(mechanisms.length > 0);
    assert.equal(typeof (await slot.getMechanismInfo(mechanisms[0].value)).flags.value, "bigint");
  });

  await it("trims fixed fields and includes every token-present slot in the full slot list", async () => {
    await using test = await openTestToken();
    const info = await test.module.getInfo();
    assert(info.cryptokiVersion.major >= 2);
    for (const field of [info.manufacturerID, info.libraryDescription]) {
      assert(field.length > 0);
      assert.equal(field, field.trimEnd());
    }
    const all = (await test.module.getSlots()).map((slot) => slot.slotId);
    const present = await test.module.getSlots(true);
    assert(present.some((slot) => slot.slotId === test.slot.slotId));
    for (const slot of present) {
      assert(all.includes(slot.slotId));
      const info = await slot.getSlotInfo();
      assert.notEqual(info.flags.value & ck.CKF_TOKEN_PRESENT, 0n);
      for (const value of [info.slotDescription, info.manufacturerID]) assert.equal(value, value.trimEnd());
    }
    const token = await test.slot.getTokenInfo();
    assert.equal(token.label, test.config.tokenLabel);
    if (test.config.tokenSerial) assert.equal(token.serialNumber, test.config.tokenSerial);
    assert.notEqual(token.flags.value & ck.CKF_TOKEN_INITIALIZED, 0n);
    assert.notEqual(token.flags.value & ck.CKF_USER_PIN_INITIALIZED, 0n);
    for (const value of [token.label, token.manufacturerID, token.model, token.serialNumber]) assert.equal(value, value.trimEnd());
    const pinLength = BigInt(Buffer.byteLength(test.config.pin));
    assert(token.ulMinPinLength !== null && token.ulMaxPinLength !== null);
    assert(token.ulMinPinLength <= pinLength && pinLength <= token.ulMaxPinLength);
    const reopened = new cryptoki.Slot(test.module, test.slot.slotId);
    const same = await reopened.getTokenInfo();
    assert.equal(same.label, token.label);
    assert.equal(same.serialNumber, token.serialNumber);
  });

  await it("matches every mechanism name and validates its key-size range", async () => {
    await using test = await openTestToken();
    const mechanisms = await test.slot.getMechanismList();
    assert(mechanisms.length > 0);
    for (const mechanism of mechanisms) {
      assert.equal(cryptoki.MechanismType[mechanism.name], mechanism.value);
      const info = await test.slot.getMechanismInfo(mechanism.value);
      if (info.minKeySize !== null && info.maxKeySize !== null) assert(info.minKeySize <= info.maxKeySize);
    }
    await assert.rejects(test.slot.getMechanismInfo(0x80001234n), (error) => error instanceof ck.CryptokiError && error.rv === ck.CKR_MECHANISM_INVALID);
  });

  await it("reports CKR_NO_EVENT for a nonblocking wait with no slot changes", { timeout: 5000 }, async () => {
    await using test = await openTestToken();
    await assert.rejects(test.module.waitForSlotEvent(cryptoki.Flag.DontBlock), (error) => error instanceof ck.CryptokiError && error.rv === ck.CKR_NO_EVENT);
  });

  await it("a blocking wait ends when its module is released without blocking other calls", { timeout: 5000 }, async (t) => {
    await using test = await openTestToken();
    t.after(() => test.module.release(true));
    const waiting = Promise.allSettled([test.module.waitForSlotEvent(0n)]);
    await test.module.getInfo();
    await test.module.release(true);
    const [result] = await waiting;
    assert.equal(result.status, "rejected");
    if (result.status === "rejected") assert(result.reason instanceof ck.CryptokiError && result.reason.rv === ck.CKR_CRYPTOKI_NOT_INITIALIZED);
  });

  await it("reload cancels an old wait and leaves the replacement module usable", { timeout: 5000 }, async (t) => {
    await using test = await openTestToken();
    t.after(() => test.module.release(true));
    const waiting = Promise.allSettled([test.module.waitForSlotEvent(0n)]);
    await test.module.getInfo();
    await test.module.reload();
    const [result] = await waiting;
    assert.equal(result.status, "rejected");
    if (result.status === "rejected") assert(result.reason instanceof ck.CryptokiError && result.reason.rv === ck.CKR_CRYPTOKI_NOT_INITIALIZED);
    await test.module.getInfo();
    await assert.rejects(test.module.waitForSlotEvent(cryptoki.Flag.DontBlock), (error) => error instanceof ck.CryptokiError && error.rv === ck.CKR_NO_EVENT);
  });
});
