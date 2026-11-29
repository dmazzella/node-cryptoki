import assert from "node:assert/strict";
import { describe, it } from "node:test";
import * as ctypes from "node-ctypes";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { Module, construction } from "../../dist/runtime.js";

const types = ck.createTypes();
const eventError = (rv: bigint) => new ck.CryptokiError(rv, "C_WaitForSlotEvent");
const hasCode = (rv: bigint) => (error: unknown) => error instanceof ck.CryptokiError && error.rv === rv && error.functionName === "C_WaitForSlotEvent";
const writeUlong = (target: unknown, value: bigint) => {
  assert(Buffer.isBuffer(target));
  ctypes.memmove(target, ctypes.byref(new types.CK_ULONG(value)), ctypes.sizeof(types.CK_ULONG));
};
function signal() {
  let resolve!: () => void;
  const promise = new Promise<void>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

function provider(initial: readonly (readonly [bigint, boolean])[] = [[1n, false]]) {
  const state: {
    slots: Map<bigint, boolean>;
    nativeError: Error | undefined;
    nativeSlot: bigint;
    nativeCalls: number;
    scans: number;
    listError: Error | undefined;
    infoError: Error | undefined;
    disappearing: Map<bigint, number>;
    vanishedCode: bigint;
    pollStarted: (() => void) | undefined;
    pollGate: Promise<void> | undefined;
    finalized: number;
    closed: number;
  } = {
    slots: new Map(initial),
    nativeError: eventError(ck.CKR_FUNCTION_NOT_SUPPORTED),
    nativeSlot: 0n,
    nativeCalls: 0,
    scans: 0,
    listError: undefined,
    infoError: undefined,
    disappearing: new Map(),
    vanishedCode: ck.CKR_SLOT_ID_INVALID,
    pollStarted: undefined,
    pollGate: undefined,
    finalized: 0,
    closed: 0,
  };
  const native = {
    types,
    C_WaitForSlotEvent: {
      callAsync: async (...args: unknown[]) => {
        state.nativeCalls++;
        assert.equal(args[0], ck.CKF_DONT_BLOCK);
        assert.equal(args[2], null);
        state.pollStarted?.();
        await state.pollGate;
        if (state.nativeError) throw state.nativeError;
        writeUlong(args[1], state.nativeSlot);
      },
    },
    C_GetSlotList: {
      callAsync: async (...args: unknown[]) => {
        assert.equal(args[0], ck.CK_FALSE);
        if (state.listError) throw state.listError;
        writeUlong(args[2], BigInt(state.slots.size));
        const values = args[1];
        if (values !== null) {
          assert(typeof values === "object");
          state.scans++;
          [...state.slots.keys()].forEach((id, index) => Reflect.set(values, String(index), id));
        }
      },
    },
    C_GetSlotInfo: {
      callAsync: async (...args: unknown[]) => {
        const [id, output] = args;
        assert(typeof id === "bigint");
        assert(Buffer.isBuffer(output));
        if (state.infoError) throw state.infoError;
        const disappearing = state.disappearing.get(id) ?? 0;
        if (disappearing > 0) {
          state.disappearing.set(id, disappearing - 1);
          throw new ck.CryptokiError(state.vanishedCode, "C_GetSlotInfo");
        }
        const info = new types.CK_SLOT_INFO();
        info.flags = state.slots.get(id) ? ck.CKF_TOKEN_PRESENT : 0n;
        ctypes.memmove(output, ctypes.byref(info), ctypes.sizeof(info));
      },
    },
    C_Finalize: { callAsync: async () => state.finalized++ },
    close: () => state.closed++,
  };
  const runtime = {
    key: 0n,
    native,
    borrowed: false,
    ownsInitialization: true,
    references: 0,
    tail: Promise.resolve(),
    handles: new Map(),
    finalizing: false,
    slotEvents: { snapshot: new Map(initial), pending: [], software: false, active: false },
  };
  // Exercise the real Module API with a controlled native boundary, without loading a provider.
  const open = (): Module => {
    runtime.references++;
    return Reflect.construct(Module, [construction, runtime]);
  };
  return { state, open };
}

await describe("Slot events", async () => {
  await it("validates flags before calling the provider", async () => {
    const fake = provider();
    await using module = fake.open();
    for (const flags of [1, -1n, 2n, undefined]) {
      await assert.rejects(Reflect.apply(module.waitForSlotEvent, module, [flags]), TypeError);
    }
    assert.equal(fake.state.nativeCalls, 0);
    assert.equal(fake.state.scans, 0);
  });

  await it("prefers native events and accepts slot ID zero", async () => {
    const fake = provider();
    fake.state.nativeError = undefined;
    await using module = fake.open();
    assert.equal((await module.waitForSlotEvent(ck.CKF_DONT_BLOCK)).slotId, 0n);
    assert.equal(fake.state.nativeCalls, 1);
    assert.equal(fake.state.scans, 0);
  });

  await it("does not enable the software fallback on native CKR_NO_EVENT", async () => {
    const fake = provider();
    fake.state.nativeError = eventError(ck.CKR_NO_EVENT);
    await using module = fake.open();
    await assert.rejects(module.waitForSlotEvent(ck.CKF_DONT_BLOCK), hasCode(ck.CKR_NO_EVENT));
    assert.equal(fake.state.scans, 0);
  });

  await it("falls back on CKR_FUNCTION_NOT_SUPPORTED without reporting the baseline as an event", async () => {
    const fake = provider();
    await using module = fake.open();
    await assert.rejects(module.waitForSlotEvent(ck.CKF_DONT_BLOCK), hasCode(ck.CKR_NO_EVENT));
    await assert.rejects(module.waitForSlotEvent(ck.CKF_DONT_BLOCK), hasCode(ck.CKR_NO_EVENT));
    assert.equal(fake.state.nativeCalls, 1);
    assert.equal(fake.state.scans, 2);
  });

  await it("also falls back when the function pointer is unavailable", async () => {
    const fake = provider();
    fake.state.nativeError = new ck.UnavailableFunctionError("C_WaitForSlotEvent", "2.20");
    await using module = fake.open();
    fake.state.slots.set(1n, true);
    assert.equal((await module.waitForSlotEvent(ck.CKF_DONT_BLOCK)).slotId, 1n);
  });

  await it("queues insertions, removals and token-presence changes once in numeric slot order", async () => {
    const fake = provider([
      [1n, false],
      [10n, true],
      [20n, false],
    ]);
    await using module = fake.open();
    fake.state.slots = new Map([
      [1n, true],
      [2n, false],
    ]);
    for (const id of [1n, 2n, 10n, 20n]) {
      assert.equal((await module.waitForSlotEvent(ck.CKF_DONT_BLOCK)).slotId, id);
    }
    assert.equal(fake.state.scans, 1);
    await assert.rejects(module.waitForSlotEvent(ck.CKF_DONT_BLOCK), hasCode(ck.CKR_NO_EVENT));
  });

  await it("shares pending events between module owners instead of delivering duplicates", async () => {
    const fake = provider();
    await using first = fake.open();
    await using second = fake.open();
    fake.state.slots.set(1n, true);
    fake.state.slots.set(2n, true);
    assert.equal((await first.waitForSlotEvent(ck.CKF_DONT_BLOCK)).slotId, 1n);
    assert.equal((await second.waitForSlotEvent(ck.CKF_DONT_BLOCK)).slotId, 2n);
    await assert.rejects(first.waitForSlotEvent(ck.CKF_DONT_BLOCK), hasCode(ck.CKR_NO_EVENT));
  });

  await it("propagates other native errors without scanning slots", async () => {
    const fake = provider();
    const failure = eventError(ck.CKR_GENERAL_ERROR);
    fake.state.nativeError = failure;
    await using module = fake.open();
    await assert.rejects(module.waitForSlotEvent(ck.CKF_DONT_BLOCK), (error) => error === failure);
    assert.equal(fake.state.scans, 0);
  });

  for (const failureAt of ["listError", "infoError"] as const) {
    await it(`reports a ${failureAt} as CKR_FUNCTION_FAILED without corrupting the snapshot`, async () => {
      const fake = provider();
      const failure = new ck.CryptokiError(ck.CKR_DEVICE_ERROR, failureAt === "listError" ? "C_GetSlotList" : "C_GetSlotInfo");
      fake.state[failureAt] = failure;
      await using module = fake.open();
      await assert.rejects(module.waitForSlotEvent(ck.CKF_DONT_BLOCK), (error) => error instanceof ck.CryptokiError && hasCode(ck.CKR_FUNCTION_FAILED)(error) && error.cause === failure);
      fake.state[failureAt] = undefined;
      await assert.rejects(module.waitForSlotEvent(ck.CKF_DONT_BLOCK), hasCode(ck.CKR_NO_EVENT));
      fake.state.slots.set(1n, true);
      assert.equal((await module.waitForSlotEvent(ck.CKF_DONT_BLOCK)).slotId, 1n);
    });
  }

  for (const code of [ck.CKR_SLOT_ID_INVALID, ck.CKR_DEVICE_REMOVED]) {
    await it(`retries a complete scan when a slot disappears (${code}) between enumeration and information`, async () => {
      const fake = provider();
      fake.state.disappearing.set(1n, 1);
      fake.state.vanishedCode = code;
      await using module = fake.open();
      await assert.rejects(module.waitForSlotEvent(ck.CKF_DONT_BLOCK), hasCode(ck.CKR_NO_EVENT));
      assert.equal(fake.state.scans, 2);
    });
  }

  await it("bounds scan retries and reports a persistently vanished slot as removed", async () => {
    const fake = provider();
    fake.state.disappearing.set(1n, 100);
    await using module = fake.open();
    assert.equal((await module.waitForSlotEvent(ck.CKF_DONT_BLOCK)).slotId, 1n);
    assert.equal(fake.state.scans, 3);
  });

  await it("keeps the session queue usable while waiting for a software event", { timeout: 5000 }, async (t) => {
    const fake = provider();
    await using module = fake.open();
    t.after(() => module.release(true));
    const waiting = module.waitForSlotEvent(0n);
    await module.getSlots();
    fake.state.slots.set(1n, true);
    assert.equal((await waiting).slotId, 1n);
  });

  await it("can switch from native polling to software polling during a blocking wait", { timeout: 5000 }, async (t) => {
    const fake = provider();
    fake.state.nativeError = eventError(ck.CKR_NO_EVENT);
    await using module = fake.open();
    t.after(() => module.release(true));
    const waiting = module.waitForSlotEvent(0n);
    await module.getSlots();
    fake.state.nativeError = eventError(ck.CKR_FUNCTION_NOT_SUPPORTED);
    fake.state.slots.set(1n, true);
    assert.equal((await waiting).slotId, 1n);
    assert.equal(fake.state.nativeCalls, 2);
  });

  await it("does not deliver an in-flight native event after its owner starts closing", { timeout: 5000 }, async (t) => {
    const fake = provider();
    const started = signal();
    const gate = signal();
    fake.state.nativeError = undefined;
    fake.state.pollStarted = started.resolve;
    fake.state.pollGate = gate.promise;
    await using module = fake.open();
    t.after(() => {
      gate.resolve();
      return module.release(true);
    });
    const waiting = Promise.allSettled([module.waitForSlotEvent(0n)]);
    await started.promise;
    const released = module.release(true);
    gate.resolve();
    await released;
    const [result] = await waiting;
    assert.equal(result.status, "rejected");
    if (result.status === "rejected") assert(hasCode(ck.CKR_CRYPTOKI_NOT_INITIALIZED)(result.reason));
  });

  await it("keeps an owner's wait alive when a different module releases its reference", { timeout: 5000 }, async (t) => {
    const fake = provider();
    await using module = fake.open();
    await using other = fake.open();
    t.after(() => module.release(true));
    const waiting = module.waitForSlotEvent(0n);
    await module.getSlots();
    await other.release(true);
    fake.state.slots.set(1n, true);
    assert.equal((await waiting).slotId, 1n);
  });

  for (const native of [false, true]) {
    for (const finalize of [false, true]) {
      await it(`cancels a ${native ? "native" : "software"} wait on release(${finalize}) without affecting another owner`, { timeout: 5000 }, async (t) => {
        const fake = provider();
        if (native) fake.state.nativeError = eventError(ck.CKR_NO_EVENT);
        await using module = fake.open();
        await using other = fake.open();
        t.after(() => module.release(true));
        const waiting = Promise.allSettled([module.waitForSlotEvent(0n)]);
        await module.getSlots();
        await module.release(finalize);
        const [result] = await waiting;
        assert.equal(result.status, "rejected");
        if (result.status === "rejected") assert(hasCode(ck.CKR_CRYPTOKI_NOT_INITIALIZED)(result.reason));
        await other.getSlots();
        assert.equal(fake.state.finalized, 0);
      });
    }
  }

  await it("rejects simultaneous waits and releases the active-wait guard on cancellation", { timeout: 5000 }, async (t) => {
    const fake = provider();
    await using module = fake.open();
    await using other = fake.open();
    t.after(() => module.release(true));
    const waiting = Promise.allSettled([module.waitForSlotEvent(0n)]);
    await module.getSlots();
    await assert.rejects(other.waitForSlotEvent(ck.CKF_DONT_BLOCK), hasCode(ck.CKR_FUNCTION_FAILED));
    await module.release(true);
    const [result] = await waiting;
    assert.equal(result.status, "rejected");
    await assert.rejects(other.waitForSlotEvent(ck.CKF_DONT_BLOCK), hasCode(ck.CKR_NO_EVENT));
  });
});
