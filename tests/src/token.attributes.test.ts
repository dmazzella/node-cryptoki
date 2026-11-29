import assert from "node:assert/strict";
import { randomBytes, verify } from "node:crypto";
import { describe, it } from "node:test";
import { cryptoki as p } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { generateAesKey, openTestSession, props } from "./support/index.ts";
import { nodeRsa, rsa } from "./support/object-fixtures.ts";

await describe("Attribute values by PKCS#11 type", async () => {
  await it("CK_ULONG attributes are BigInts", async () => {
    await using test = await openTestSession();
    const key = await generateAesKey(test.session);
    for (const [type, value] of [
      [ck.CKA_VALUE_LEN, 16n],
      [ck.CKA_KEY_GEN_MECHANISM, ck.CKM_AES_KEY_GEN],
      [ck.CKA_CLASS, ck.CKO_SECRET_KEY],
      [ck.CKA_KEY_TYPE, ck.CKK_AES],
    ]) {
      assert.equal(await key.getAttribute(type), value);
    }
  });

  await it("CK_BBOOL includes SignRecover and VerifyRecover", async () => {
    await using test = await openTestSession();
    const { publicKey, privateKey } = await rsa(test.session);
    assert.equal(typeof (await privateKey.getAttribute(ck.CKA_SIGN_RECOVER)), "boolean");
    assert.equal(typeof (await publicKey.getAttribute(ck.CKA_VERIFY_RECOVER)), "boolean");
    assert.equal(await privateKey.getAttribute(ck.CKA_SIGN), true);
  });

  await it("CK_DATE values are YYYYMMDD strings and unset dates are null", async () => {
    const properties = props([
      [ck.CKA_START_DATE, "20260101"],
      [ck.CKA_END_DATE, ""],
    ]);
    const values = new Map((await properties.getProperties()).map(({ type, value }) => [type, value]));
    assert.equal(values.get(ck.CKA_START_DATE), "20260101");
    assert.equal(values.get(ck.CKA_END_DATE), null);
    await using test = await openTestSession();
    const key = await generateAesKey(test.session);
    assert.equal(await key.getAttribute(ck.CKA_START_DATE), null);
  });

  await it("a date set on a key is read back from the token", { todo: "SoftHSM2 2.7.0 cannot return a CK_DATE that is set (CKR_GENERAL_ERROR)" }, async () => {
    await using test = await openTestSession();
    const key = await generateAesKey(test.session, { attributes: [{ type: ck.CKA_START_DATE, value: "20260101" }] });
    assert.equal(await key.getAttribute(ck.CKA_START_DATE), "20260101");
  });

  await it("CKA_ALLOWED_MECHANISMS round-trips BigInt[] and restricts key use", async () => {
    await using test = await openTestSession();
    const allowed = [ck.CKM_SHA256_RSA_PKCS];
    const { publicKey, privateKey } = await rsa(test.session, { private: [{ type: ck.CKA_ALLOWED_MECHANISMS, value: allowed }] });
    assert.deepEqual(await privateKey.getAttribute(ck.CKA_ALLOWED_MECHANISMS), allowed);
    const message = randomBytes(32);
    assert.ok(verify("sha256", message, nodeRsa(publicKey.modulus), await privateKey.sign(message, "PKCS1v15(SHA-256)")));
    await assert.rejects(privateKey.sign(message, "PKCS1v15(SHA-1)"), (error: unknown) => {
      assert.ok(error instanceof ck.CryptokiError);
      assert.ok(error.rv === ck.CKR_MECHANISM_INVALID || error.rv === ck.CKR_KEY_FUNCTION_NOT_PERMITTED);
      return true;
    });
  });

  await it("a BigInt on CK_BBOOL is encoded as CK_BBOOL", async () => {
    await using test = await openTestSession();
    const { privateKey } = await rsa(test.session, {
      private: [
        { type: ck.CKA_DECRYPT, value: 0n },
        { type: ck.CKA_EXTRACTABLE, value: 1n },
      ],
    });
    assert.equal(await privateKey.getAttribute(ck.CKA_DECRYPT), false);
    assert.equal(await privateKey.getAttribute(ck.CKA_EXTRACTABLE), true);
  });

  await it("byte arrays stay Buffers and raw Buffers are written unchanged", async () => {
    await using test = await openTestSession();
    const id = Buffer.from([0, 1, 0xfe, 0xff]);
    const key = await generateAesKey(test.session, { attributes: [{ type: ck.CKA_ID, value: id }] });
    assert.deepEqual(await key.getAttribute(ck.CKA_ID), id);
    const { publicKey } = await rsa(test.session);
    assert.ok(Buffer.isBuffer(await publicKey.getAttribute(ck.CKA_MODULUS)));
    assert.equal(typeof (await publicKey.getAttribute(ck.CKA_MODULUS_BITS)), "bigint");
  });

  await it("ObjectProperties getProperties uses PKCS#11 type conversion", async () => {
    const values = new Map(
      (
        await props([
          [ck.CKA_VALUE_LEN, 32n],
          [ck.CKA_TOKEN, 1n],
          [ck.CKA_LABEL, "label"],
          [ck.CKA_ALLOWED_MECHANISMS, [ck.CKM_AES_KEY_GEN]],
        ]).getProperties()
      ).map(({ type, value }) => [type, value]),
    );
    assert.equal(values.get(ck.CKA_VALUE_LEN), 32n);
    assert.equal(values.get(ck.CKA_TOKEN), true);
    assert.equal(values.get(ck.CKA_LABEL), "label");
    assert.deepEqual(values.get(ck.CKA_ALLOWED_MECHANISMS), [ck.CKM_AES_KEY_GEN]);
  });

  await it("arrays are rejected unless the attribute accepts CK_ULONG[] of BigInts", () => {
    assert.throws(() => new p.ObjectProperties([{ type: ck.CKA_VALUE_LEN, value: [16n] }] as never), TypeError);
    assert.throws(() => new p.ObjectProperties([{ type: ck.CKA_ALLOWED_MECHANISMS, value: ["x"] }] as never), TypeError);
  });
});
