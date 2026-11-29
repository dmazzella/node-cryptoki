import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { cryptoki, Utils } from "@node-ctypes/cryptoki";

const ONE_DAY_MS = 24 * 60 * 60 * 1000;
const EXPONENT = 65537n;
const INTEGER_2048_BITS = (1n << 2047n) | EXPONENT;

await describe("Utils", async () => {
  await it("gets the bit length of numbers, bigints and buffers", () => {
    assert.equal(cryptoki.Utils, Utils);
    assert.equal(Utils.getBitLength(ONE_DAY_MS), 27);
    assert.equal(Utils.getBitLength(EXPONENT), 17);
    assert.equal(Utils.getBitLength(INTEGER_2048_BITS), 2048);
    assert.equal(Utils.getBitLength(Utils.toBuffer(INTEGER_2048_BITS)), 2048);
  });

  await it("converts integers to big-endian bytes without leading zeros", () => {
    assert.deepEqual(Utils.toBuffer(ONE_DAY_MS), Buffer.from([0x05, 0x26, 0x5c, 0x00]));
    assert.deepEqual(Utils.toBuffer(EXPONENT), Buffer.from([0x01, 0x00, 0x01]));
    const bytes = Utils.toBuffer(INTEGER_2048_BITS);
    assert.equal(bytes.length, 256);
    assert.equal(BigInt(`0x${bytes.toString("hex")}`), INTEGER_2048_BITS);
  });

  await it("handles zero integers, empty buffers and zero-filled buffers", () => {
    for (const value of [0, -0, 0n]) {
      assert.equal(Utils.getBitLength(value), 0);
      assert.deepEqual(Utils.toBuffer(value), Buffer.from([0]));
    }
    for (const bytes of [Buffer.alloc(0), Buffer.alloc(1), Buffer.alloc(16)]) {
      assert.equal(Utils.getBitLength(bytes), 0);
    }
  });

  await it("ignores leading zero bytes without changing the input buffer", () => {
    for (const [hex, expected] of [
      ["000001", 1],
      ["000080", 8],
      ["000100", 9],
      ["00ff00", 16],
    ] as const) {
      const bytes = Buffer.from(hex, "hex");
      const original = Buffer.from(bytes);
      assert.equal(Utils.getBitLength(bytes), expected);
      assert.deepEqual(bytes, original);
    }
  });

  await it("preserves byte and machine-word boundaries without truncation", () => {
    const cases = [
      [1n, 1],
      [127n, 7],
      [128n, 8],
      [255n, 8],
      [256n, 9],
      [65535n, 16],
      [65536n, 17],
      [(1n << 32n) - 1n, 32],
      [1n << 32n, 33],
      [(1n << 64n) - 1n, 64],
      [1n << 64n, 65],
      [(1n << 2048n) - 1n, 2048],
    ] as const;
    for (const [value, expectedBits] of cases) {
      const bytes = Utils.toBuffer(value);
      assert.equal(Utils.getBitLength(value), expectedBits);
      assert.equal(Utils.getBitLength(bytes), expectedBits);
      assert.equal(bytes.length, Math.ceil(expectedBits / 8));
      assert.notEqual(bytes[0], 0);
      assert.equal(BigInt(`0x${bytes.toString("hex")}`), value);
    }
  });

  await it("accepts the largest exactly representable safe integer", () => {
    assert.equal(Utils.getBitLength(Number.MAX_SAFE_INTEGER), 53);
    assert.deepEqual(Utils.toBuffer(Number.MAX_SAFE_INTEGER), Buffer.from("1fffffffffffff", "hex"));
  });

  await it("rejects fractional, nonfinite and unsafe numbers", () => {
    for (const value of [1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1, Number.MIN_SAFE_INTEGER - 1]) {
      assert.throws(() => Utils.getBitLength(value), RangeError);
      assert.throws(() => Utils.toBuffer(value), RangeError);
    }
  });

  await it("rejects negative integers instead of silently discarding their sign", () => {
    for (const value of [-1, -1n]) {
      assert.throws(() => Utils.getBitLength(value), TypeError);
      assert.throws(() => Utils.toBuffer(value), TypeError);
    }
  });

  await it("rejects unsupported JavaScript values at the runtime boundary", () => {
    for (const value of [undefined, null, true, "123", [], {}, new Uint8Array([1])]) {
      assert.throws(() => Reflect.apply(Utils.getBitLength, Utils, [value]), TypeError);
      assert.throws(() => Reflect.apply(Utils.toBuffer, Utils, [value]), TypeError);
    }
  });

  await it("rejects buffers in toBuffer even when their text could be coerced to an integer", () => {
    for (const value of [Buffer.alloc(0), Buffer.from("123"), Buffer.from("0x0100")]) {
      assert.throws(() => Reflect.apply(Utils.toBuffer, Utils, [value]), TypeError);
    }
  });

  await it("returns independent output buffers on repeated conversions", () => {
    const first = Utils.toBuffer(EXPONENT);
    const second = Utils.toBuffer(EXPONENT);
    assert.notEqual(first, second);
    first.fill(0);
    assert.deepEqual(second, Buffer.from([0x01, 0x00, 0x01]));
    assert.deepEqual(Utils.toBuffer(EXPONENT), second);
  });
});

await describe("Addon exports", async () => {
  await it("keeps operation wrappers out of the grouped API while exposing Hash", () => {
    for (const name of ["AesEncrypt", "AesDecrypt", "RsaSign", "RsaVerify", "RsaEncrypt", "RsaDecrypt", "EcdsaSign", "EcdsaVerify"]) {
      assert.equal(Object.hasOwn(cryptoki, name), false, name);
    }
    assert.equal(typeof cryptoki.Hash, "function");
  });

  await it("preserves the AES-KWP, AES-KEY-WRAP-KWP and AES-KEY-WRAP-PAD aliases", () => {
    assert.equal(cryptoki.WrapKeyMechanism.AesKwp, "AES-KWP");
    assert.equal(cryptoki.WrapKeyMechanism.AesKeyWrapPad, "AES-KEY-WRAP-PAD");
    assert.equal(cryptoki.WrapKeyMechanism.AesKeyWrapKwp, "AES-KEY-WRAP-KWP");
  });
});
