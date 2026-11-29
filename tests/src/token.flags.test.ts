import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { cryptoki as p, type Flags } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { openTestToken } from "./support/index.ts";

const assertFlags = (flags: Flags, label: string) => {
  assert.ok(Array.isArray(flags.names), `${label}: names is an array`);
  assert.equal(flags.name, flags.names.join("|"), `${label}: name joins names`);
  let bits = 0n;
  for (const name of flags.names) {
    const bit = (p.Flag as Record<string, bigint>)[name];
    assert.equal(typeof bit, "bigint", `${label}: ${name} is a Flag`);
    bits |= bit;
  }
  assert.equal(bits, flags.value, `${label}: names cover every bit`);
};

await describe("Flags of the information structures", async () => {
  await it("exports the PKCS#11 3.0 mechanism flags and overlapping aliases", () => {
    for (const [name, value] of [
      ["MessageEncrypt", 0x2n], ["MessageDecrypt", 0x4n], ["MessageSign", 0x8n], ["MessageVerify", 0x10n],
      ["MultiMessage", 0x20n], ["FindObjects", 0x40n], ["EcOid", 0x800000n], ["EcCurvename", 0x4000000n],
      ["ExcludePin", 0x10n], ["RemovableDevice", 0x2n],
    ] as const) assert.equal(p.Flag[name], value, name);
    assert.equal(p.Flag.EcNamedcurve, p.Flag.EcOid);
    assert.equal(p.Flag.MessageEncrypt, ck.CKF_MESSAGE_ENCRYPT);
  });

  await it("module flags are reserved and have no names", async () => {
    await using test = await openTestToken();
    assert.deepEqual((await test.module.getInfo()).flags, { name: "", names: [], value: 0n });
  });

  await it("slot, token and session flags enumerate all known bits", async () => {
    await using test = await openTestToken();
    const slot = (await test.slot.getSlotInfo()).flags, token = (await test.slot.getTokenInfo()).flags;
    assertFlags(slot, "slot");
    assert.ok(slot.names.includes("TokenPresent"));
    assertFlags(token, "token");
    assert.ok(token.names.includes("TokenInitialized"));
    await using session = await p.Session.open(test.slot, false);
    await session.login(p.UserType.User, test.config.pin);
    const flags = (await session.getInfo()).flags;
    assertFlags(flags, "session");
    assert.deepEqual(flags.names, ["RwSession", "SerialSession"]);
  });

  await it("every mechanism's flags enumerate all known bits", async () => {
    await using test = await openTestToken();
    const mechanisms = await test.slot.getMechanismList();
    assert.ok(mechanisms.length > 0);
    for (const mechanism of mechanisms) assertFlags((await test.slot.getMechanismInfo(mechanism.value)).flags, mechanism.name);
  });
});
