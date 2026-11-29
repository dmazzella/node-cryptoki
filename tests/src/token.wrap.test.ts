import assert from "node:assert/strict";
import { constants, createCipheriv, publicEncrypt, randomBytes } from "node:crypto";
import { describe, it } from "node:test";
import { cryptoki, type AesKey, type Session } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { generateAesKey, openTestSession, props, skipIfMissing, uniqueLabel } from "./support/index.ts";
import { p256KeyPair, rsaKeyPair, toNodeRsaPublicKey } from "./support/crypto.ts";

const readableAes = (session: Session, valueLen: bigint, usage: "wrap" | "data") =>
  generateAesKey(session, {
    valueLen,
    attributes: [
      { type: ck.CKA_SENSITIVE, value: false },
      { type: ck.CKA_EXTRACTABLE, value: true },
      { type: ck.CKA_WRAP, value: usage === "wrap" },
      { type: ck.CKA_UNWRAP, value: usage === "wrap" },
    ],
  });
const unwrapTemplate = (label: string) =>
  props([
    [ck.CKA_CLASS, ck.CKO_SECRET_KEY],
    [ck.CKA_KEY_TYPE, ck.CKK_AES],
    [ck.CKA_LABEL, label],
    [ck.CKA_TOKEN, false],
    [ck.CKA_ENCRYPT, true],
    [ck.CKA_DECRYPT, true],
  ]);
const message = Buffer.from("node-cryptoki key wrap: the unwrapped key must encrypt like the original");
const ciphertextOf = (key: AesKey, iv: Buffer) => key.encrypt(message, { mode: "CBC-PAD", iv });
const assertSameKey = async (unwrapped: AesKey, original: AesKey) => {
  const iv = randomBytes(16);
  assert.deepEqual(await ciphertextOf(unwrapped, iv), await ciphertextOf(original, iv));
};

await describe("Key wrap and unwrap", async () => {
  for (const [mechanism, type, algorithm, iv] of [
    ["AES-KW", ck.CKM_AES_KEY_WRAP, "aes256-wrap", Buffer.from("a6a6a6a6a6a6a6a6", "hex")],
    ["AES-KWP", ck.CKM_AES_KEY_WRAP_KWP, "aes256-wrap-pad", Buffer.from("a65959a6", "hex")],
    ["AES-KEY-WRAP-PAD", ck.CKM_AES_KEY_WRAP_PAD, "aes256-wrap-pad", Buffer.from("a65959a6", "hex")],
  ] as const) {
    await it(`${mechanism} matches Node RFC3394/RFC5649 and delivers a usable AesKey`, async (t) => {
      await using test = await openTestSession();
      if (await skipIfMissing(t, test.slot, type)) return;
      const kek = await readableAes(test.session, 32n, "wrap"),
        original = await readableAes(test.session, 16n, "data");
      const wrapped = await kek.wrapKey(original, mechanism);
      const kekValue = await kek.getAttribute(ck.CKA_VALUE);
      const originalValue = await original.getAttribute(ck.CKA_VALUE);
      assert.ok(Buffer.isBuffer(kekValue));
      assert.ok(Buffer.isBuffer(originalValue));
      const cipher = createCipheriv(algorithm, kekValue, iv);
      assert.deepEqual(wrapped, Buffer.concat([cipher.update(originalValue), cipher.final()]));
      const label = uniqueLabel("unwrapped");
      const unwrapped = await kek.unwrapKey<cryptoki.AesKey>(wrapped, unwrapTemplate(label), mechanism);
      assert.ok(unwrapped instanceof cryptoki.AesKey);
      assert.equal(await unwrapped.getAttribute(ck.CKA_LABEL), label);
      await assertSameKey(unwrapped, original);
    });
  }
  for (const [mechanism, type, options] of [
    ["RSA-PKCS", ck.CKM_RSA_PKCS, { padding: constants.RSA_PKCS1_PADDING }],
    ["RSA-OAEP(SHA-1)", ck.CKM_RSA_PKCS_OAEP, { padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha1" }],
  ] as const) {
    await it(`${mechanism} unwraps independent Node and token AES keys`, async (t) => {
      await using test = await openTestSession();
      if (await skipIfMissing(t, test.slot, type)) return;
      const { publicKey, privateKey } = await rsaKeyPair(test.session, { public: [{ type: ck.CKA_WRAP, value: true }], private: [{ type: ck.CKA_UNWRAP, value: true }] });
      const value = randomBytes(16),
        iv = randomBytes(16);
      const fromNode = await privateKey.unwrapKey<cryptoki.AesKey>(publicEncrypt({ key: toNodeRsaPublicKey(await publicKey.modulus), ...options }, value), unwrapTemplate(uniqueLabel("rsa-node")), mechanism);
      const cipher = createCipheriv("aes-128-cbc", value, iv);
      assert.deepEqual(await ciphertextOf(fromNode, iv), Buffer.concat([cipher.update(message), cipher.final()]));
      const original = await readableAes(test.session, 16n, "data");
      const wrapped = await publicKey.wrapKey(original, mechanism);
      assert.equal(wrapped.length, 256);
      await assertSameKey(await privateKey.unwrapKey<cryptoki.AesKey>(wrapped, unwrapTemplate(uniqueLabel("rsa-token")), mechanism), original);
    });
  }
  await it("ECDH-AES-KEY-WRAP round-trip", async (t) => {
    await using test = await openTestSession();
    if (await skipIfMissing(t, test.slot, ck.CKM_ECDH_AES_KEY_WRAP)) return;
    const { publicKey, privateKey } = await p256KeyPair(test.session, { public: [{ type: ck.CKA_WRAP, value: true }], private: [{ type: ck.CKA_UNWRAP, value: true }] });
    const original = await readableAes(test.session, 16n, "data");
    const wrapped = await publicKey.wrapKey(original, "ECDH-AES-KEY-WRAP");
    await assertSameKey(await privateKey.unwrapKey<cryptoki.AesKey>(wrapped, unwrapTemplate(uniqueLabel("ecdh")), "ECDH-AES-KEY-WRAP"), original);
  });
  await it("one KEK wraps three different keys, preserving each key independently", async () => {
    await using test = await openTestSession();
    const kek = await readableAes(test.session, 32n, "wrap");
    const originals = [await readableAes(test.session, 16n, "data"), await readableAes(test.session, 16n, "data"), await readableAes(test.session, 16n, "data")];
    const wrapped: Buffer[] = [];
    for (const original of originals) wrapped.push(await kek.wrapKey(original, "AES-KW"));
    const iv = randomBytes(16),
      ciphertexts = new Set<string>();
    for (let i = 0; i < originals.length; i++) {
      const unwrapped = await kek.unwrapKey<cryptoki.AesKey>(wrapped[i], unwrapTemplate(uniqueLabel(`chain-${i}`)), "AES-KW");
      const ciphertext = await ciphertextOf(unwrapped, iv);
      assert.deepEqual(ciphertext, await ciphertextOf(originals[i], iv));
      ciphertexts.add(ciphertext.toString("hex"));
    }
    assert.equal(ciphertexts.size, 3);
  });
  await it("wrong KEK fails in C_UnwrapKey with a nonzero native bigint return value", async () => {
    await using test = await openTestSession();
    const kek = await readableAes(test.session, 32n, "wrap"),
      other = await readableAes(test.session, 32n, "wrap");
    const wrapped = await kek.wrapKey(await readableAes(test.session, 16n, "data"), "AES-KW");
    await assert.rejects(
      other.unwrapKey<cryptoki.AesKey>(wrapped, unwrapTemplate(uniqueLabel("wrong-kek")), "AES-KW"),
      (error: unknown) => error instanceof ck.CryptokiError && error.functionName === "C_UnwrapKey" && typeof error.rv === "bigint" && error.rv !== ck.CKR_OK,
    );
  });
  await it("a nonextractable key cannot be wrapped", async () => {
    await using test = await openTestSession();
    const kek = await readableAes(test.session, 32n, "wrap");
    const locked = await generateAesKey(test.session, { attributes: [{ type: ck.CKA_EXTRACTABLE, value: false }] });
    await assert.rejects(kek.wrapKey(locked, "AES-KW"), { rv: ck.CKR_KEY_UNEXTRACTABLE });
  });
});
