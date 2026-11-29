import assert from "node:assert/strict";
import { createECDH } from "node:crypto";
import { describe, it } from "node:test";
import { cryptoki } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { generateP256KeyPair, openTestSession, props, skipIfMissing } from "./support/index.ts";
import { derEcPoint, rawEcPoint } from "./support/crypto.ts";

await describe("ECDH", async () => {
  await it("derives an AES key from a DER-encoded public EC point", async (t) => {
    await using test = await openTestSession();
    if (await skipIfMissing(t, test.slot, ck.CKM_EC_KEY_PAIR_GEN, ck.CKM_ECDH1_DERIVE, ck.CKM_AES_CBC_PAD)) return;
    const ec = await generateP256KeyPair(test.session);
    const peer = await generateP256KeyPair(test.session);
    const derived = await new cryptoki.ECDH(test.session).deriveKey<cryptoki.AesKey>(
      ec.privateKey,
      await peer.publicKey.point,
      props([
        [ck.CKA_CLASS, ck.CKO_SECRET_KEY],
        [ck.CKA_KEY_TYPE, ck.CKK_AES],
        [ck.CKA_VALUE_LEN, 16n],
        [ck.CKA_TOKEN, false],
        [ck.CKA_ENCRYPT, true],
        [ck.CKA_DECRYPT, true],
      ]),
      "Raw",
      false,
      cryptoki.PublicPointEncoding.Der,
    );
    const data = Buffer.from("ECDH-derived key");
    const options = { mode: "CBC-PAD", iv: Buffer.alloc(16, 8) } as const;
    assert.deepEqual(await derived.decrypt(await derived.encrypt(data, options), options), data);
  });

  const secretProperties = () =>
    props([
      [ck.CKA_CLASS, ck.CKO_SECRET_KEY],
      [ck.CKA_KEY_TYPE, ck.CKK_GENERIC_SECRET],
      [ck.CKA_VALUE_LEN, 32n],
      [ck.CKA_TOKEN, false],
      [ck.CKA_SENSITIVE, false],
      [ck.CKA_EXTRACTABLE, true],
    ]);
  await describe("ECDH", async () => {
    await it("DER-encoded peer and Raw KDF yield exactly the Node ECDH shared secret", async (t) => {
      await using test = await openTestSession();
      if (await skipIfMissing(t, test.slot, ck.CKM_EC_KEY_PAIR_GEN, ck.CKM_ECDH1_DERIVE)) return;
      const { publicKey, privateKey } = await generateP256KeyPair(test.session);
      const peer = createECDH("prime256v1");
      peer.generateKeys();
      const derived = await new cryptoki.ECDH(test.session).deriveKey<cryptoki.Object>(privateKey, derEcPoint(peer.getPublicKey()), secretProperties(), "Raw", false, cryptoki.PublicPointEncoding.Der);
      assert.deepEqual(await derived.getAttribute<Buffer>(ck.CKA_VALUE), peer.computeSecret(rawEcPoint(await publicKey.point)));
    });
    for (const curve of ["DER-as-Raw", "P384"] as const) {
      await it(`rejects ${curve} point against the P256 base curve before C_DeriveKey`, async (t) => {
        await using test = await openTestSession();
        if (await skipIfMissing(t, test.slot, ck.CKM_EC_KEY_PAIR_GEN, ck.CKM_ECDH1_DERIVE)) return;
        const { privateKey } = await generateP256KeyPair(test.session);
        const peer = createECDH(curve === "P384" ? "secp384r1" : "prime256v1");
        peer.generateKeys();
        const point = curve === "P384" ? peer.getPublicKey() : derEcPoint(peer.getPublicKey());
        await assert.rejects(
          Promise.resolve().then(() => new cryptoki.ECDH(test.session).deriveKey<cryptoki.Object>(privateKey, point, secretProperties(), "Raw")),
          /does not match the 32-byte coordinates/,
        );
      });
    }
    await it("compressed P256 passes local curve validation regardless of provider support", async () => {
      await using test = await openTestSession();
      const { privateKey } = await generateP256KeyPair(test.session);
      const peer = createECDH("prime256v1");
      peer.generateKeys();
      const point = peer.getPublicKey(undefined, "compressed");
      assert.equal(point.length, 33);
      try {
        await new cryptoki.ECDH(test.session).deriveKey<cryptoki.Object>(privateKey, point, secretProperties(), "Raw");
      } catch (error) {
        assert.ok(error instanceof Error);
        assert.doesNotMatch(error.message, /does not match the 32-byte coordinates/);
        assert.ok(error instanceof ck.CryptokiError, "only provider rejection is permitted");
      }
    });
  });
});
