import assert from "node:assert/strict";
import { describe, it } from "node:test";
import * as ctypes from "node-ctypes";
import * as api from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { checkResult, nativeError } from "../../dist/native.js";

await describe("Public API, ctypes ABI and URI validation", async () => {
  await it("ESM entry exposes the existing high-level API and frozen namespace", () => {
    assert.equal(Object.keys(api).length, 64);
    assert.equal(api.version, "0.2.0");
    assert(Object.isFrozen(api.cryptoki));
    for (const [name, value] of Object.entries(api.cryptoki)) assert.equal(Reflect.get(api, name), value, name);
  });

  await it("specialized wrappers expose only the reference instance API", () => {
    const objectMethods = ["getAttribute", "destroy", "getHandle"];
    const keyProperties = ["type", "id", "label"];
    const surfaces: [Function, string[]][] = [
      [api.Certificate, [...objectMethods, "value", "id", "label"]],
      [api.AesKey, [...objectMethods, "encrypt", "decrypt", "createEncrypt", "createDecrypt", "wrapKey", "unwrapKey"]],
      [api.RsaPublicKey, [...objectMethods, ...keyProperties, "modulus", "publicExponent", "verify", "createVerify", "encrypt", "createEncrypt", "wrapKey"]],
      [api.RsaPrivateKey, [...objectMethods, ...keyProperties, "modulus", "publicExponent", "alwaysAuthenticate", "sign", "createSign", "decrypt", "createDecrypt", "wrapKey", "unwrapKey"]],
      [api.EcdsaPublicKey, [...objectMethods, ...keyProperties, "params", "point", "verify", "createVerify", "wrapKey"]],
      [api.EcdsaPrivateKey, [...objectMethods, ...keyProperties, "params", "point", "alwaysAuthenticate", "sign", "createSign", "wrapKey", "unwrapKey"]],
      [api.MlDsaPublicKey, [...objectMethods, ...keyProperties, "parameterSet", "value", "publicKeyDer", "verify", "wrapKey"]],
      [api.MlDsaPrivateKey, [...objectMethods, ...keyProperties, "parameterSet", "alwaysAuthenticate", "sign", "wrapKey", "unwrapKey"]],
      [api.SlhDsaPublicKey, [...objectMethods, ...keyProperties, "parameterSet", "value", "publicKeyDer", "verify", "wrapKey"]],
      [api.SlhDsaPrivateKey, [...objectMethods, ...keyProperties, "parameterSet", "alwaysAuthenticate", "sign", "wrapKey", "unwrapKey"]],
      [api.Hash, ["update", "final", "digest", "cancel"]],
      [api.AesEncrypt, ["update", "encrypt", "cancel"]],
      [api.AesDecrypt, ["update", "decrypt", "cancel"]],
      [api.RsaSign, ["update", "sign", "cancel"]],
      [api.RsaVerify, ["update", "verify", "cancel"]],
      [api.RsaEncrypt, ["update", "encrypt", "cancel"]],
      [api.RsaDecrypt, ["update", "decrypt", "cancel"]],
      [api.EcdsaSign, ["update", "sign", "cancel"]],
      [api.EcdsaVerify, ["update", "verify", "cancel"]],
    ];
    for (const [Type, expected] of surfaces) {
      const actual = new Set<string>();
      for (let prototype = Type.prototype; prototype !== Object.prototype; prototype = Object.getPrototypeOf(prototype)) {
        for (const name of Object.getOwnPropertyNames(prototype)) if (name !== "constructor") actual.add(name);
      }
      assert.deepEqual([...actual].sort(), expected.sort(), Type.name);
      assert.equal(Reflect.has(Type, "create"), false, Type.name);
      assert.equal(Reflect.has(Type, "search"), false, Type.name);
      if (Type !== api.Hash) assert.throws(() => Reflect.construct(Type, []), /internally constructed/, Type.name);
    }
  });

  await it("formats only high-level errors using reference names and hexadecimal return values", () => {
    for (const [rv, name, code] of [
      [ck.CKR_OBJECT_HANDLE_INVALID, "ObjectHandleInvalid", "CKR_OBJECT_HANDLE_INVALID"],
      [ck.CKR_USER_NOT_LOGGED_IN, "UserNotLoggedIn", "CKR_USER_NOT_LOGGED_IN"],
      [0x7fffn, "VendorDefined", "CKR_UNKNOWN"],
      [ck.CKR_VENDOR_DEFINED + 1n, "VendorDefined", "CKR_VENDOR_DEFINED"],
    ] as const) {
      const error = nativeError(rv, "C_Test");
      assert(error instanceof ck.CryptokiError);
      assert.equal(error.message, `C_Test:${name}:0x${rv.toString(16).padStart(8, "0")}`);
      assert.equal(error.rv, rv);
      assert.equal(error.code, code);
      assert.equal(error.functionName, "C_Test");
      assert.throws(() => checkResult(rv, { funcName: "C_Test" }), { message: error.message });
    }
    assert.equal(checkResult(ck.CKR_OK, { funcName: "C_Test" }), ck.CKR_OK);
    assert.equal(new ck.CryptokiError(ck.CKR_OBJECT_HANDLE_INVALID, "C_Test").message, "C_Test: CKR_OBJECT_HANDLE_INVALID");
  });

  await it("low-level entry retains all constants, structures and native signatures", () => {
    assert.equal(Object.keys(ck.constants).length, 1050);
    assert.equal(Object.values(ck.types).filter((value) => typeof value === "function" && Array.isArray(value._fields_)).length, 100);
    assert.equal(Object.entries(ck.types).filter(([name, value]) => name.startsWith("CK_C_") && value._isFuncPtr).length, 104);
  });

  for (const packing of [1, null] as const) {
    await it(`ctypes structures retain typed values and ABI metadata (packing=${packing})`, () => {
      const types = ck.createTypes({ packing });
      const version = new types.CK_VERSION({ major: 3, minor: 2 });
      assert.equal(ctypes.sizeof(types.CK_VERSION), 2);
      assert.equal(version.major, 3);
      assert.equal(version.minor, 2);
      const info = new types.CK_INFO({ cryptokiVersion: version, flags: 7n });
      assert.equal(info.cryptokiVersion.minor, 2);
      assert.equal(info.flags, 7n);
      const view = types.CK_INFO.from_buffer(info);
      view.flags = 9n;
      assert.equal(info.flags, 9n);
      const bytes = Buffer.from([1, 2, 3]);
      const attribute = new types.CK_ATTRIBUTE(ck.CKA_VALUE, ctypes.cast(bytes, ctypes.c_void_p), 3n);
      assert.equal(attribute.ulValueLen, 3n);
      assert.equal(attribute.pValue, ctypes.addressof(bytes));
      if (packing === 1) assert.equal(ctypes.sizeof(types.CK_INFO), 68 + ctypes.sizeof(types.CK_ULONG));
      assert.equal(ctypes.sizeof(types.CK_FUNCTION_LIST_3_2) > ctypes.sizeof(types.CK_FUNCTION_LIST_3_0), true);
      assert.equal(ctypes.sizeof(types.CK_FUNCTION_LIST_3_0) > ctypes.sizeof(types.CK_FUNCTION_LIST), true);
    });
  }

  await it("packing factories are independent and reject unsupported packing", () => {
    assert.notEqual(ck.createTypes().CK_INFO, ck.createTypes({ packing: null }).CK_INFO);
    assert.throws(() => Reflect.apply(ck.createTypes, undefined, [{ packing: 4 }]), /packing must be/);
  });

  await it("default low-level exports retain the composed type identities", () => {
    assert(Object.isFrozen(ck.types));
    for (const [name, type] of Object.entries(ck.types)) {
      if (name !== "packing") assert.equal(Reflect.get(ck, name), type, name);
    }
    assert.equal(ck.TRUE, ck.CK_TRUE);
    assert.equal(ck.FALSE, ck.CK_FALSE);
  });

  await it("each packing factory composes function signatures and tables from its own types", () => {
    for (const packing of [1, null] as const) {
      const first = ck.createTypes({ packing });
      const second = ck.createTypes({ packing });
      assert(Object.isFrozen(first));
      assert.equal(first.packing, packing);
      assert.notEqual(first.CK_INFO, second.CK_INFO);
      assert.notEqual(first.CK_INFO_PTR, second.CK_INFO_PTR);
      assert.notEqual(first.CK_C_GetInfo, second.CK_C_GetInfo);
      for (const types of [first, second]) {
        assert.equal(types.CK_C_GetInfo.restype, types.CK_RV);
        assert.equal(types.CK_C_GetInfo.argtypes[0], types.CK_INFO_PTR);
        assert.equal(types.CK_C_GetFunctionList.argtypes[0], types.CK_FUNCTION_LIST_PTR_PTR);
        assert.equal(types.CK_C_GetInterfaceList.argtypes[0], types.CK_INTERFACE_PTR);
        assert.equal(types.CK_C_OpenSession.argtypes[3], types.CK_NOTIFY);
        assert.equal(types.CK_FUNCTION_LIST_PTR._pointerTo, types.CK_FUNCTION_LIST);
        assert.equal(types.CK_FUNCTION_LIST_3_0_PTR._pointerTo, types.CK_FUNCTION_LIST_3_0);
        assert.equal(types.CK_FUNCTION_LIST_3_2_PTR._pointerTo, types.CK_FUNCTION_LIST_3_2);
        for (const table of [types.CK_FUNCTION_LIST, types.CK_FUNCTION_LIST_3_0, types.CK_FUNCTION_LIST_3_2]) {
          for (const [name, type] of table._fields_) {
            assert.equal(type, name === "version" ? types.CK_VERSION : Reflect.get(types, `CK_${name}`), name);
          }
        }
      }
    }
  });

  await it("native errors preserve return code and function name", () => {
    assert.equal(ck.checkRV(ck.CKR_OK), ck.CKR_OK);
    assert.throws(
      () => ck.checkRV(ck.CKR_PIN_INCORRECT, "C_Login"),
      (error) => error instanceof ck.CryptokiError && error.rv === ck.CKR_PIN_INCORRECT && error.functionName === "C_Login",
    );
  });

  await it("module loading rejects an empty provider path", async () => {
    await assert.rejects(api.Module.load(""), TypeError);
  });

  await it("object templates reject invalid values and cyclic nested attributes", () => {
    assert.throws(() => Reflect.construct(api.ObjectProperties, [[{ type: 1, value: true }]]), /BigInt/);
    const entries: api.ObjectProperty[] = [];
    entries.push({ type: ck.CKA_WRAP_TEMPLATE, value: entries });
    assert.throws(() => new api.ObjectProperties(entries), /Cyclic/);
    assert.throws(() => Reflect.apply(api.Object.create, undefined, [{}, new api.ObjectProperties()]), /Cryptoki Session/);
    assert.throws(() => Reflect.apply(api.Object.create, undefined, [{}, {}]), /ObjectProperties/);
    assert.throws(() => Reflect.apply(api.Object.search, undefined, [{}, new api.ObjectProperties()]), /Cryptoki Session/);
    assert.throws(() => Reflect.apply(api.Object.search, undefined, [{}, {}]), /ObjectProperties/);
  });

  await it("URI binary IDs, Unicode text and version fields round-trip", () => {
    const uri = new api.URI("pkcs11:token=caf%C3%A9;id=%00%FF;type=private;slot-id=42;library-version=3.2");
    assert.equal(uri.attributes.token, "caf\u00e9");
    assert.equal(uri.attributes.slotId, 42n);
    assert.deepEqual(uri.attributes.libraryVersion, { major: 3, minor: 2 });
    assert.deepEqual(uri.attributes.id, Buffer.from([0, 255]));
    assert.deepEqual(new api.URI(uri.toString()).attributes, uri.attributes);
  });

  for (const uri of ["https://example.invalid", "pkcs11:token=a;token=b", "pkcs11:id=%GG", "pkcs11:type=invalid", "pkcs11:slot-id=-1", "pkcs11:library-version=256.0", "pkcs11:token=a#fragment", "pkcs11:?pin-value=example&pin-source=example"]) {
    await it(`URI rejects malformed or contradictory input: ${uri}`, () => assert.throws(() => new api.URI(uri), TypeError));
  }
});
