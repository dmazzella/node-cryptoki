import assert from "node:assert/strict";
import { constants, publicEncrypt, randomBytes, verify } from "node:crypto";
import { describe, it } from "node:test";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { openTestSession, skipIfMissing } from "./support/index.ts";
import { ec, isolatedMutation, nodeEc, nodeRsa, rsa } from "./support/object-fixtures.ts";

const mechanism = "PKCS1v15(SHA-256)";
const authenticatedRsa = (session: Parameters<typeof rsa>[0], value = true) => rsa(session, { private: [{ type: ck.CKA_ALWAYS_AUTHENTICATE, value }] });
const userNotLoggedIn = (error: unknown) => {
  assert.ok(error instanceof ck.CryptokiError, String(error));
  assert.equal(error.rv, ck.CKR_USER_NOT_LOGGED_IN);
  return true;
};

await describe("Context-specific authentication CKA_ALWAYS_AUTHENTICATE", async () => {
  await it("RSA one-shot signature authenticates immediately after SignInit", async () => {
    await using test = await openTestSession();
    const { publicKey, privateKey } = await authenticatedRsa(test.session);
    assert.equal(privateKey.alwaysAuthenticate, true);
    const message = randomBytes(64);
    await assert.rejects(privateKey.sign(message, mechanism), userNotLoggedIn);
    assert.ok(verify("sha256", message, nodeRsa(publicKey.modulus), await privateKey.sign(message, mechanism, { pin: test.config.pin })));
  });

  await it("RSA multipart signature authenticates once per operation, including reuse", async () => {
    await using test = await openTestSession();
    const { publicKey, privateKey } = await authenticatedRsa(test.session);
    const message = randomBytes(300),
      key = nodeRsa(publicKey.modulus);
    const unauthenticated = await privateKey.createSign(mechanism);
    await assert.rejects(unauthenticated.update(message), userNotLoggedIn);
    const signer = await privateKey.createSign(mechanism, { pin: test.config.pin });
    await signer.update(message.subarray(0, 100));
    await signer.update(message.subarray(100));
    assert.ok(verify("sha256", message, key, await signer.sign()));
    await signer.update(message);
    assert.ok(verify("sha256", message, key, await signer.sign()));
  });

  await it("software-accumulated RSA Raw signs with authentication at finalization", async () => {
    await using test = await openTestSession();
    const { publicKey, privateKey } = await authenticatedRsa(test.session);
    const block = Buffer.concat([Buffer.from([0]), randomBytes(255)]);
    const signer = await privateKey.createSign("Raw", { pin: test.config.pin });
    await signer.update(block.subarray(0, 100));
    await signer.update(block.subarray(100));
    assert.deepEqual(publicEncrypt({ key: nodeRsa(publicKey.modulus), padding: constants.RSA_NO_PADDING }, await signer.sign()), block);
  });

  await it("RSA OAEP decryption authenticates for one-shot and multipart operations", async () => {
    await using test = await openTestSession();
    const { publicKey, privateKey } = await authenticatedRsa(test.session);
    const message = randomBytes(32);
    const encrypted = publicEncrypt({ key: nodeRsa(publicKey.modulus), padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha1" }, message);
    await assert.rejects(privateKey.decrypt(encrypted, "OAEP(SHA-1)"), userNotLoggedIn);
    assert.deepEqual(await privateKey.decrypt(encrypted, "OAEP(SHA-1)", { pin: test.config.pin }), message);
    const decryptor = await privateKey.createDecrypt("OAEP(SHA-1)", { pin: test.config.pin });
    await decryptor.update(encrypted);
    assert.deepEqual(await decryptor.decrypt(), message);
  });

  await it("ECDSA signature needs the context-specific PIN", async (t) => {
    await using test = await openTestSession();
    if (await skipIfMissing(t, test.slot, ck.CKM_EC_KEY_PAIR_GEN, ck.CKM_ECDSA_SHA256)) return;
    const { publicKey, privateKey } = await ec(test.session, { alwaysAuthenticate: true });
    assert.equal(privateKey.alwaysAuthenticate, true);
    const message = randomBytes(64);
    await assert.rejects(privateKey.sign(message, "SHA-256"), userNotLoggedIn);
    assert.ok(verify("sha256", message, { key: nodeEc(publicKey.point), dsaEncoding: "ieee-p1363" }, await privateKey.sign(message, "SHA-256", { pin: test.config.pin })));
  });

  await it("wrong PIN failures terminate operations and leave the session usable", async (t) => {
    if (isolatedMutation(t, "wrong context-specific PIN decrements the retry counter")) return;
    await using test = await openTestSession();
    const { publicKey, privateKey } = await authenticatedRsa(test.session);
    const message = randomBytes(64);
    const wrongPin = (error: unknown) => {
      assert.ok(error instanceof ck.CryptokiError);
      assert.equal(error.rv, ck.CKR_PIN_INCORRECT);
      assert.equal(error.functionName, "C_Login");
      return true;
    };
    await assert.rejects(privateKey.sign(message, mechanism, { pin: "00000000" }), wrongPin);
    const signer = await privateKey.createSign(mechanism, { pin: "00000000" });
    await assert.rejects(signer.update(message), wrongPin);
    assert.ok(verify("sha256", message, nodeRsa(publicKey.modulus), await privateKey.sign(message, mechanism, { pin: test.config.pin })));
  });

  await it("a key without ALWAYS_AUTHENTICATE ignores supplied authentication", async () => {
    await using test = await openTestSession();
    const { publicKey, privateKey } = await authenticatedRsa(test.session, false);
    assert.equal(privateKey.alwaysAuthenticate, false);
    const message = randomBytes(64);
    assert.ok(verify("sha256", message, nodeRsa(publicKey.modulus), await privateKey.sign(message, mechanism, { pin: test.config.pin })));
  });

  for (const [label, invalid] of [
    ["numeric PIN", { pin: 123 }],
    ["empty object", {}],
    ["bare PIN string", "12345678"],
    ["unknown option", { pin: "1234", extra: true }],
    ["false protected path", { protectedAuthenticationPath: false }],
  ] as const) {
    await it(`rejects invalid authentication: ${label}`, async () => {
      await using test = await openTestSession();
      const { privateKey } = await authenticatedRsa(test.session);
      const authentication = label === "unknown option" ? { pin: test.config.pin, extra: true } : invalid;
      assert.throws(() => privateKey.sign(randomBytes(16), mechanism, authentication as never), TypeError);
      assert.throws(() => privateKey.createSign(mechanism, authentication as never), TypeError);
    });
  }

  await it("protectedAuthenticationPath passes a NULL PIN and propagates C_Login failure", async (t) => {
    if (isolatedMutation(t, "protected-path login may change PIN retry counters")) return;
    await using test = await openTestSession();
    const { privateKey } = await authenticatedRsa(test.session);
    await assert.rejects(privateKey.sign(randomBytes(16), mechanism, { protectedAuthenticationPath: true }), (error: unknown) => {
      assert.ok(error instanceof ck.CryptokiError);
      assert.equal(error.functionName, "C_Login");
      return true;
    });
  });
});
