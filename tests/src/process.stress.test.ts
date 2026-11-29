import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { inspect } from "node:util";

import { cryptoki } from "@node-ctypes/cryptoki";
import { findTestSlot, testConfig, testTypes } from "./support/index.ts";

const CYCLES = 1000;

// every cycle loads the library (dlopen + C_Initialize), reads the test token and unloads it (C_Finalize + dlclose)
await describe("Load and unload (SoftHSM2)", async () => {
  await it(`${CYCLES} load / unload cycles of the module`, async () => {
    const errors: string[] = [];

    for (let cycle = 0; cycle < CYCLES; cycle++) {
      const p11module = await cryptoki.Module.load(testConfig().modulePath, { types: testTypes() });
      try {
        const slot = await findTestSlot(p11module);
        assert.ok(((await slot.getSlotInfo()).flags.value & cryptoki.Flag.TokenPresent) !== 0n);
        assert.equal((await slot.getTokenInfo()).label, testConfig().tokenLabel);
      } catch (error) {
        errors.push(`cycle ${cycle}: ${inspect(error)}`);
      } finally {
        await p11module.release(true);
      }
    }

    assert.equal(errors.length, 0, `${errors.length} of ${CYCLES} cycles failed:\n${errors.slice(0, 5).join("\n")}`);
  });
});
