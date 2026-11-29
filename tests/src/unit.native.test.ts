import assert from "node:assert/strict";
import { describe, it } from "node:test";
import * as ctypes from "node-ctypes";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { enumerate, getInfo, output } from "../../dist/native.js";

const types = ck.createTypes();
const fake = (name: string, action: (...args: unknown[]) => void | Promise<void>, nativeTypes: object = types) => ({
  types: nativeTypes,
  [name]: {
    callAsync: async (...args: unknown[]) => {
      await action(...args);
      return ck.CKR_OK;
    },
  },
});
// These tests deliberately exercise the JavaScript/native boundary, including invalid function names.
async function invoke(helper: typeof enumerate | typeof getInfo | typeof output, ...args: unknown[]): Promise<unknown> {
  return Reflect.apply(helper, undefined, args);
}
const setSize = (buffer: Buffer, value: bigint, Type: typeof ctypes.c_ulong | typeof ctypes.c_uint64 = types.CK_ULONG) => {
  ctypes.memmove(buffer, ctypes.byref(new Type(value)), ctypes.sizeof(Type));
};
interface NativeArray {
  [index: number]: bigint;
  readonly length: number;
  readonly _buffer: Buffer;
}
function isNativeArray(value: unknown): value is NativeArray {
  return typeof value === "object" && value !== null && Buffer.isBuffer(Reflect.get(value, "_buffer")) && typeof Reflect.get(value, "length") === "number";
}
function tail(args: unknown[]) {
  const buffer = args.at(-2),
    count = args.at(-1);
  assert(buffer === null || Buffer.isBuffer(buffer) || isNativeArray(buffer));
  assert(Buffer.isBuffer(count));
  return { buffer, count };
}
const message = Buffer.from("ok");
const parameter = ctypes.byref(new types.CK_MECHANISM(ck.CKM_AES_KEY_WRAP, null, 0n));
const families = [
  ...["C_GetSlotList", "C_GetMechanismList"].map((name) => ({ name, prefix: [name === "C_GetSlotList" ? ck.CK_TRUE : 7n], enumeration: true })),
  ...["C_Encrypt", "C_Decrypt", "C_Sign", "C_Digest", "C_EncryptUpdate", "C_DecryptUpdate", "C_EncryptFinal", "C_DecryptFinal", "C_SignFinal", "C_DigestFinal", "C_WrapKey"].map((name) => ({
    name,
    prefix: name === "C_WrapKey" ? [4n, parameter, 5n, 6n] : name.endsWith("Final") ? [4n] : [4n, message, 2n],
    enumeration: false,
  })),
];
await describe("Native buffer helpers", async () => {
  for (const { name, prefix, enumeration } of families) {
    const call = (native: object) => invoke(enumeration ? enumerate : output, native, name, ...prefix);
    await it(`${name}: dispatch, BUFFER_TOO_SMALL retry and copied results`, async () => {
      let calls = 0;
      const native = fake(name, (...args) => {
        assert.equal(args.length, prefix.length + 2);
        args.slice(0, -2).forEach((value, i) => assert.equal(value, prefix[i]));
        const { buffer, count } = tail(args);
        calls++;
        if (buffer === null) {
          setSize(count, 1n);
          return;
        }
        if (calls === 2) {
          assert.equal(buffer.length, 1);
          setSize(count, 2n);
          throw new ck.CryptokiError(ck.CKR_BUFFER_TOO_SMALL, name);
        }
        assert.equal(buffer.length, 2);
        if (enumeration) {
          assert(isNativeArray(buffer));
          buffer[0] = 7n;
          buffer[1] = 9n;
        } else {
          assert(Buffer.isBuffer(buffer));
          buffer.set(message);
        }
        setSize(count, 2n);
      });
      assert.deepEqual(await call(native), enumeration ? [7n, 9n] : message);
      assert.equal(calls, 3);
    });
    await it(`${name}: empty results still use a non-NULL buffer`, async () => {
      let calls = 0;
      const result = await call(
        fake(name, (...args) => {
          const { buffer, count } = tail(args);
          calls++;
          setSize(count, 0n);
          if (calls === 2) {
            assert(buffer !== null);
            assert.equal(buffer.length, 1);
          }
        }),
      );
      assert.deepEqual(result, enumeration ? [] : Buffer.alloc(0));
      assert.equal(calls, 2);
    });
    await it(`${name}: provider capacity overflow is rejected`, async () => {
      await assert.rejects(
        call(
          fake(name, (...args) => {
            const { buffer, count } = tail(args);
            setSize(count, buffer === null ? 1n : 2n);
          }),
        ),
        /exceeded.*capacity/,
      );
    });
    await it(`${name}: retries are bounded and nonretryable errors propagate`, async () => {
      for (const rv of [ck.CKR_BUFFER_TOO_SMALL, ck.CKR_GENERAL_ERROR]) {
        let calls = 0;
        const error = new ck.CryptokiError(rv, name);
        await assert.rejects(
          call(
            fake(name, (...args) => {
              const { buffer, count } = tail(args);
              calls++;
              setSize(count, 1n);
              if (buffer !== null) throw error;
            }),
          ),
          (value) => value === error,
        );
        assert.equal(calls, rv === ck.CKR_BUFFER_TOO_SMALL ? 5 : 2);
      }
    });
    await it(`${name}: LP64 lengths exceeding safe integers are rejected before allocation`, async () => {
      const wide = { ...types, CK_ULONG: ctypes.c_uint64 };
      await assert.rejects(
        call(
          fake(
            name,
            (...args) => {
              const { buffer, count } = tail(args);
              assert.equal(buffer, null);
              setSize(count, BigInt(Number.MAX_SAFE_INTEGER) + 1n, wide.CK_ULONG);
            },
            wide,
          ),
        ),
        /unsafe array length|not safely representable/,
      );
    });
  }
});

const text = (array: ctypes.ArrayProxy<number>, value: string) => {
  for (let i = 0; i < array.length; i++) array[i] = 32;
  for (const [i, byte] of Buffer.from(value).entries()) array[i] = byte;
};
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}
function infoCase<T>(name: string, read: (buffer: Buffer) => T, fields: readonly [string, ctypes.FFIType][], prefix: unknown[], fill: (value: T) => void, check: (value: Record<string, unknown>) => void, aliases: string[] = []) {
  return {
    name,
    prefix,
    check,
    fields,
    aliases,
    native: fake(name, (...args) => {
      assert.deepEqual(args.slice(0, -1), prefix);
      const buffer = args.at(-1);
      assert(Buffer.isBuffer(buffer));
      fill(read(buffer));
    }),
  };
}
const infoCases = [
  infoCase(
    "C_GetInfo",
    (buffer) => types.CK_INFO.from_buffer(buffer),
    types.CK_INFO._fields_,
    [],
    (value) => {
      value.cryptokiVersion.major = 3;
      value.cryptokiVersion.minor = 2;
      text(value.manufacturerID, "Vendor\0ID");
      text(value.libraryDescription, "Description");
      value.libraryVersion.major = 1;
      value.libraryVersion.minor = 7;
    },
    (value) => {
      assert.deepEqual(value.cryptokiVersion, { major: 3, minor: 2 });
      assert.deepEqual(value.libraryVersion, { major: 1, minor: 7 });
      assert.equal(value.manufacturerID, "Vendor\0ID");
      assert.equal(value.libraryDescription, "Description");
      assert.deepEqual(value.flags, { value: 0n, names: [], name: "" });
    },
  ),
  infoCase(
    "C_GetSlotInfo",
    (buffer) => types.CK_SLOT_INFO.from_buffer(buffer),
    types.CK_SLOT_INFO._fields_,
    [7n],
    (value) => {
      text(value.slotDescription, "Slot");
      text(value.manufacturerID, "Vendor");
      value.flags = ck.CKF_TOKEN_PRESENT | ck.CKF_REMOVABLE_DEVICE;
    },
    (value) => {
      assert(isRecord(value.flags));
      assert.deepEqual(value.flags.names, ["TokenPresent", "RemovableDevice"]);
    },
  ),
  infoCase(
    "C_GetTokenInfo",
    (buffer) => types.CK_TOKEN_INFO.from_buffer(buffer),
    types.CK_TOKEN_INFO._fields_,
    [7n],
    (value) => {
      for (const field of [value.label, value.manufacturerID, value.model, value.serialNumber, value.utcTime]) text(field, "test");
      value.ulMaxSessionCount = ck.CK_UNAVAILABLE_INFORMATION;
      value.ulMaxRwSessionCount = 0n;
      value.ulMaxPinLen = 8n;
      value.ulMinPinLen = 4n;
    },
    (value) => {
      assert.equal(value.ulMaxSessionCount, null);
      assert.equal(value.ulMaxRwSessionCount, 0n);
      assert.equal(value.ulMaxPinLength, 8n);
      assert.equal(value.ulMinPinLength, 4n);
    },
    ["ulMaxPinLength", "ulMinPinLength"],
  ),
  infoCase(
    "C_GetSessionInfo",
    (buffer) => types.CK_SESSION_INFO.from_buffer(buffer),
    types.CK_SESSION_INFO._fields_,
    [8n],
    (value) => {
      value.slotID = 7n;
      value.state = ck.CKS_RW_USER_FUNCTIONS;
      value.flags = ck.CKF_RW_SESSION | ck.CKF_SERIAL_SESSION;
      value.ulDeviceError = ck.CK_UNAVAILABLE_INFORMATION;
    },
    (value) => {
      assert.equal(value.slotID, 7n);
      assert.equal(value.slotId, 7n);
      assert(isRecord(value.state));
      assert.equal(value.state.value, ck.CKS_RW_USER_FUNCTIONS);
      assert.equal(value.ulDeviceError, null);
      assert(isRecord(value.flags));
      assert.deepEqual(value.flags.names, ["RwSession", "SerialSession"]);
    },
    ["slotId"],
  ),
  infoCase(
    "C_GetMechanismInfo",
    (buffer) => types.CK_MECHANISM_INFO.from_buffer(buffer),
    types.CK_MECHANISM_INFO._fields_,
    [7n, ck.CKM_AES_GCM],
    (value) => {
      value.ulMinKeySize = 0n;
      value.ulMaxKeySize = ck.CK_UNAVAILABLE_INFORMATION;
      value.flags = ck.CKF_ENCRYPT | ck.CKF_DECRYPT;
    },
    (value) => {
      assert.equal(value.minKeySize, 0n);
      assert.equal(value.maxKeySize, null);
      assert(isRecord(value.flags));
      assert.deepEqual(value.flags.names, ["Encrypt", "Decrypt"]);
    },
    ["minKeySize", "maxKeySize"],
  ),
];
await describe("Native information DTOs", async () => {
  for (const entry of infoCases) {
    await it(`${entry.name}: values, sentinel handling, aliases and field ordering`, async () => {
      const value = await invoke(getInfo, entry.native, entry.name, ...entry.prefix);
      assert(isRecord(value));
      entry.check(value);
      assert.deepEqual(Object.keys(value), [...entry.fields.map(([field]) => field), ...entry.aliases]);
    });
  }
  await it("unsupported native helper families fail explicitly", async () => {
    await assert.rejects(invoke(getInfo, { types }, "C_Bogus"), /Unsupported native information query/);
    await assert.rejects(invoke(enumerate, { types }, "C_Bogus", 1n), /Unsupported native enumeration/);
    await assert.rejects(invoke(output, { types }, "C_Bogus", 1n), /Unsupported native output operation/);
  });
});
