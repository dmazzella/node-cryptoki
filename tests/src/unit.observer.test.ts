import assert from "node:assert/strict";
import { describe, it, type TestContext } from "node:test";
import * as ctypes from "node-ctypes";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { softHsmPaths } from "./support/config.ts";

function provider(t: TestContext) {
  const types = ck.createTypes({ packing: process.platform === "win32" ? 1 : null });
  const table = new types.CK_FUNCTION_LIST_3_2();
  table.version = new types.CK_VERSION(3, 2);
  const codes = new Map<string, bigint>();
  const actions = new Map<string, (args: unknown[]) => void>();
  const callbacks: ctypes.ThreadSafeCallbackWrapper[] = [];
  const owners: object[] = [table];
  let lib: ck.Cryptoki | undefined;
  t.after(() => {
    try {
      if (lib?.loaded) {
        codes.set("C_Finalize", ck.CKR_OK);
        lib.C_Finalize.errcheck = null;
        lib.C_Finalize(null);
        lib.close();
      }
    } finally {
      for (const callback of callbacks) callback.release();
      owners.length = 0;
    }
  });
  const bind = <Args extends readonly ctypes.FFIType[]>(name: string, prototype: ctypes.FuncPtrFactory<typeof types.CK_RV, Args>) => {
    const callback = ctypes.threadSafeCallback(
      (...args: unknown[]) => {
        actions.get(name)?.(args);
        return codes.get(name) ?? ck.CKR_OK;
      },
      types.CK_RV,
      prototype.argtypes,
    );
    callbacks.push(callback);
    return prototype(callback.pointer);
  };
  const address = (value: unknown) => {
    assert(value !== null && typeof value === "object" && "address" in value);
    assert(typeof value.address === "bigint");
    return value.address;
  };
  const store = (output: unknown, value: bigint, Type: typeof ctypes.c_void_p | typeof types.CK_ULONG) => {
    ctypes.memmove(address(output), ctypes.byref(new Type(value)), ctypes.sizeof(Type));
  };
  table.C_Initialize = bind("C_Initialize", types.CK_C_Initialize);
  table.C_Finalize = bind("C_Finalize", types.CK_C_Finalize);
  table.C_GetInfo = bind("C_GetInfo", types.CK_C_GetInfo);
  table.C_OpenSession = bind("C_OpenSession", types.CK_C_OpenSession);
  table.C_CloseSession = bind("C_CloseSession", types.CK_C_CloseSession);
  table.C_CloseAllSessions = bind("C_CloseAllSessions", types.CK_C_CloseAllSessions);
  table.C_DigestUpdate = bind("C_DigestUpdate", types.CK_C_DigestUpdate);
  table.C_SignUpdate = bind("C_SignUpdate", types.CK_C_SignUpdate);
  table.C_AsyncComplete = bind("C_AsyncComplete", types.CK_C_AsyncComplete);
  table.C_AsyncGetID = bind("C_AsyncGetID", types.CK_C_AsyncGetID);
  table.C_AsyncJoin = bind("C_AsyncJoin", types.CK_C_AsyncJoin);
  const name = ctypes.create_string_buffer("PKCS 11");
  const nativeInterface = new types.CK_INTERFACE(ctypes.cast(name, types.CK_UTF8CHAR_PTR), ctypes.addressof(table), 0n);
  owners.push(name, nativeInterface);
  const getList = bind("C_GetFunctionList", types.CK_C_GetFunctionList);
  actions.set("C_GetFunctionList", (args) => store(args[0], ctypes.addressof(table), ctypes.c_void_p));
  const getInterface = bind("C_GetInterface", types.CK_C_GetInterface);
  actions.set("C_GetInterface", (args) => store(args[2], ctypes.addressof(nativeInterface), ctypes.c_void_p));
  // Only symbol discovery is mocked; calls still cross the actual ctypes ABI.
  t.mock.method(ctypes.CDLL.prototype, "symbol", (symbol: string) => {
    if (symbol === "C_GetFunctionList") return getList.address;
    if (symbol === "C_GetInterface") return getInterface.address;
    throw new Error(`Symbol '${symbol}' not found: synthetic provider`);
  });
  const modulePath = process.env.PKCS11_MODULE ?? softHsmPaths().modulePath;
  const loaded = new ck.Cryptoki(modulePath, { version: "3.2", types });
  lib = loaded;
  let nextHandle = 10n;
  actions.set("C_OpenSession", (args) => store(args[4], nextHandle++, types.CK_ULONG));
  const open = (slot: bigint) => {
    const handle = new types.CK_SESSION_HANDLE();
    loaded.C_OpenSession(slot, ck.CKF_SERIAL_SESSION, null, types.CK_NOTIFY(), ctypes.byref(handle));
    return handle.value;
  };
  return { lib: loaded, codes, open };
}

await describe("Low-level result observation", async () => {
  const data = Buffer.from([1]);
  // Operation names are CK_UTF8CHAR_PTR (POINTER(c_ubyte)): as in CPython, a char array needs a cast.
  const utf8 = (text: string) => ctypes.cast(ctypes.create_string_buffer(text), ctypes.POINTER(ctypes.c_ubyte));
  const operation = utf8("C_DigestUpdate");
  await it("preserves ordinary results, errors and closed-library rejection", (t) => {
    const { lib, codes } = provider(t);
    assert.equal(lib.C_DigestUpdate(1n, data, 1n), ck.CKR_OK);
    codes.set("C_DigestUpdate", ck.CKR_GENERAL_ERROR);
    assert.equal(lib.C_DigestUpdate(1n, data, 1n), ck.CKR_GENERAL_ERROR);
    lib.errcheck = (rv, fn) => ck.checkRV(rv, fn.funcName);
    assert.throws(
      () => lib.C_DigestUpdate(1n, data, 1n),
      (error) => error instanceof ck.CryptokiError && error.rv === ck.CKR_GENERAL_ERROR,
    );
    lib.close();
    assert.throws(() => lib.C_DigestUpdate(1n, data, 1n), /library is closed/);
  });

  await it("observes initialization before a throwing hook and handles already-finalized results", (t) => {
    const { lib, codes } = provider(t);
    const failure = new Error("hook failed");
    lib.C_Initialize.errcheck = () => {
      throw failure;
    };
    assert.throws(
      () => lib.C_Initialize(null),
      (error) => error === failure,
    );
    assert.throws(() => lib.close(), /C_Finalize successfully/);
    codes.set("C_Finalize", ck.CKR_CRYPTOKI_NOT_INITIALIZED);
    lib.C_Finalize.errcheck = () => 99n;
    assert.equal(lib.C_Finalize(null), 99n);
    lib.close();
  });

  await it("tracks owned sessions and ignores failed close results", (t) => {
    const { lib, codes, open } = provider(t);
    const first = open(7n);
    const second = open(8n);
    assert.throws(() => lib.close(), /owned sessions/);
    codes.set("C_CloseSession", ck.CKR_GENERAL_ERROR);
    lib.C_CloseSession(second);
    lib.C_CloseAllSessions(7n);
    assert.throws(() => lib.close(), /owned sessions/);
    codes.set("C_CloseSession", ck.CKR_OK);
    lib.C_CloseSession(second);
    assert.notEqual(first, second);
    lib.close();
  });

  await it("keeps active-call guards and hook snapshots during reentrant and asynchronous calls", async (t) => {
    const { lib } = provider(t);
    lib.C_DigestUpdate.errcheck = () => {
      assert.throws(() => lib.close(), /calls are in progress/);
      lib.C_DigestUpdate.errcheck = () => 22n;
      assert.equal(lib.C_GetInfo(null), ck.CKR_OK);
      return 11n;
    };
    assert.equal(lib.C_DigestUpdate(1n, data, 1n), 11n);
    assert.equal(lib.C_DigestUpdate(1n, data, 1n), 22n);
    lib.C_GetInfo.errcheck = () => 33n;
    const pending = lib.C_GetInfo.callAsync(null);
    try {
      lib.C_GetInfo.errcheck = () => 44n;
      assert.throws(() => lib.close(), /calls are in progress/);
      assert.equal(await pending, 33n);
    } finally {
      await pending;
    }
    assert.equal(await lib.C_GetInfo.callAsync(null), 44n);
    lib.close();
  });

  await it("retains pending calls until completion even when errcheck changes the returned code", (t) => {
    const { lib, codes } = provider(t);
    codes.set("C_DigestUpdate", ck.CKR_PENDING);
    lib.C_DigestUpdate.errcheck = () => ck.CKR_OK;
    assert.equal(lib.C_DigestUpdate(1n, data, 1n), ck.CKR_OK);
    assert.throws(() => lib.close(), /pending operations/);
    codes.set("C_AsyncComplete", ck.CKR_PENDING);
    lib.C_AsyncComplete(1n, operation, null);
    assert.throws(() => lib.close(), /pending operations/);
    codes.set("C_AsyncComplete", ck.CKR_GENERAL_ERROR);
    assert.equal(lib.C_AsyncComplete(1n, operation, null), ck.CKR_GENERAL_ERROR);
    lib.close();
  });

  await it("clears pending operations on successful GetID only, including asynchronous submission", async (t) => {
    const { lib, codes } = provider(t);
    codes.set("C_DigestUpdate", ck.CKR_PENDING);
    assert.equal(await lib.C_DigestUpdate.callAsync(2n, data, 1n), ck.CKR_PENDING);
    codes.set("C_AsyncGetID", ck.CKR_GENERAL_ERROR);
    lib.C_AsyncGetID(2n, operation, null);
    assert.throws(() => lib.close(), /pending operations/);
    codes.set("C_AsyncGetID", ck.CKR_OK);
    lib.C_AsyncGetID(2n, operation, null);
    lib.close();
  });

  await it("retains successful joins, not failed joins or calls with NULL operation names", (t) => {
    const { lib, codes } = provider(t);
    lib.C_AsyncJoin(3n, operation, 0n, null, 0n);
    assert.throws(() => lib.close(), /pending operations/);
    lib.C_AsyncComplete(3n, operation, null);
    codes.set("C_AsyncJoin", ck.CKR_GENERAL_ERROR);
    lib.C_AsyncJoin(3n, operation, 0n, null, 0n);
    codes.set("C_AsyncJoin", ck.CKR_OK);
    lib.C_AsyncJoin(3n, null, 0n, null, 0n);
    lib.close();
  });

  await it("partitions pending calls by operation/session and clears them with their sessions", (t) => {
    const { lib, codes, open } = provider(t);
    const first = open(7n);
    const second = open(8n);
    codes.set("C_DigestUpdate", ck.CKR_PENDING);
    codes.set("C_SignUpdate", ck.CKR_PENDING);
    lib.C_DigestUpdate(first, data, 1n);
    lib.C_DigestUpdate(second, data, 1n);
    lib.C_SignUpdate(second, data, 1n);
    lib.C_CloseAllSessions(7n);
    lib.C_AsyncComplete(second, operation, null);
    assert.throws(() => lib.close(), /owned sessions/);
    lib.C_CloseSession(second);
    lib.close();
  });

  await it("completing one session/operation does not release another pending call", (t) => {
    const { lib, codes } = provider(t);
    codes.set("C_DigestUpdate", ck.CKR_PENDING);
    codes.set("C_SignUpdate", ck.CKR_PENDING);
    lib.C_DigestUpdate(1n, data, 1n);
    lib.C_DigestUpdate(2n, data, 1n);
    lib.C_SignUpdate(2n, data, 1n);
    lib.C_AsyncComplete(1n, operation, null);
    assert.throws(() => lib.close(), /pending operations/);
    lib.C_AsyncComplete(2n, operation, null);
    assert.throws(() => lib.close(), /pending operations/);
    lib.C_AsyncComplete(2n, utf8("C_SignUpdate"), null);
    lib.close();
  });

  await it("finalization clears initialization, sessions, pending calls and explicit owners", (t) => {
    const { lib, codes, open } = provider(t);
    lib.C_Initialize(null);
    const session = open(7n);
    lib.retain(data);
    codes.set("C_DigestUpdate", ck.CKR_PENDING);
    lib.C_DigestUpdate(session, data, 1n);
    lib.C_Finalize(null);
    lib.close();
  });
});
