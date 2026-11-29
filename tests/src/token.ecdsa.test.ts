import assert from "node:assert/strict";
import { createHash, randomBytes, verify } from "node:crypto";
import { describe, it } from "node:test";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { generateP256KeyPair, openTestSession, skipIfMissing } from "./support/index.ts";
import { toNodeP256PublicKey } from "./support/crypto.ts";

await describe("ECDSA", async () => {
  await it("signs and verifies SHA-256 with a P-256 key", async (t) => {
    await using test = await openTestSession();
    if (await skipIfMissing(t, test.slot, ck.CKM_EC_KEY_PAIR_GEN, ck.CKM_ECDSA_SHA256)) return;
    const ec = await generateP256KeyPair(test.session);
    const data = Buffer.from("ECDSA test");
    assert.equal(await ec.publicKey.verify(data, await ec.privateKey.sign(data, "SHA-256"), "SHA-256"), undefined);
  });

  await describe("ECDSA", async () => {
    await it("P256 SHA256 raw r||s signature verifies independently and keys destroy", async (t) => {
      await using test = await openTestSession();
      if (await skipIfMissing(t, test.slot, ck.CKM_EC_KEY_PAIR_GEN, ck.CKM_ECDSA_SHA256)) return;
      const { publicKey, privateKey } = await generateP256KeyPair(test.session);
      const data = Buffer.from("node-cryptoki ECDSA test");
      const signature = await privateKey.sign(data, "SHA-256");
      assert.equal(signature.length, 64);
      assert.ok(verify("sha256", data, { key: toNodeP256PublicKey(await publicKey.point), dsaEncoding: "ieee-p1363" }, signature));
      await privateKey.destroy();
      await publicKey.destroy();
    });
    await it("token rejects a tampered SHA256 signature", async (t) => {
      await using test = await openTestSession();
      if (await skipIfMissing(t, test.slot, ck.CKM_EC_KEY_PAIR_GEN, ck.CKM_ECDSA_SHA256)) return;
      const { publicKey, privateKey } = await generateP256KeyPair(test.session);
      const data = Buffer.from("node-cryptoki ECDSA verify");
      const signature = await privateKey.sign(data, "SHA-256");
      await publicKey.verify(data, signature, "SHA-256");
      signature[0] ^= 0xff;
      await assert.rejects(publicKey.verify(data, signature, "SHA-256"), { rv: ck.CKR_SIGNATURE_INVALID });
    });
    await it("SHA256 multipart matches the message", { todo: "SoftHSM2 2.7.0: CKM_ECDSA_SHA* does not support multipart signing" }, async () => {
      await using test = await openTestSession();
      const { publicKey, privateKey } = await generateP256KeyPair(test.session);
      const signer = await privateKey.createSign("SHA-256");
      await signer.update(Buffer.from("part-1|"));
      await signer.update(Buffer.from("part-2"));
      assert.ok(verify("sha256", Buffer.from("part-1|part-2"), { key: toNodeP256PublicKey(await publicKey.point), dsaEncoding: "ieee-p1363" }, await signer.sign()));
    });
    await it("Raw multipart sign and verify buffer the digest and reject tampering", async () => {
      await using test = await openTestSession();
      const { publicKey, privateKey } = await generateP256KeyPair(test.session);
      const message = randomBytes(100);
      const digest = createHash("sha256").update(message).digest();
      const signer = await privateKey.createSign("Raw");
      await signer.update(digest.subarray(0, 10));
      await signer.update(digest.subarray(10));
      const signature = await signer.sign();
      assert.ok(verify("sha256", message, { key: toNodeP256PublicKey(await publicKey.point), dsaEncoding: "ieee-p1363" }, signature));
      const verifier = await publicKey.createVerify("Raw");
      await verifier.update(digest.subarray(0, 20));
      await verifier.update(digest.subarray(20));
      assert.equal(await verifier.verify(signature), true);
      const rejecting = await publicKey.createVerify("Raw");
      await rejecting.update(digest);
      signature[0] ^= 0xff;
      await assert.rejects(rejecting.verify(signature), { rv: ck.CKR_SIGNATURE_INVALID });
    });
  });
});
