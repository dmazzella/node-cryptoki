import assert from "node:assert/strict";
import { constants, createCipheriv, createHash, publicEncrypt, randomBytes, verify as nodeVerify } from "node:crypto";
import { describe, it } from "node:test";

import { cryptoki } from "@node-ctypes/cryptoki";
import { generateP256KeyPair, generateRsaKeyPair, openTestSession, toNodeP256PublicKey, toNodeRsaPublicKey } from "./support/index.ts";

const MECHANISM = "PKCS1v15(SHA-256)";

await describe("Multi-part operations: cancel() and [Symbol.asyncDispose] (SoftHSM2)", async () => {
  await it("cancel() frees the session at once, without garbage collection", async () => {
    await using test = await openTestSession();
    const { session } = test;
    const { publicKey, privateKey } = await generateRsaKeyPair(session);
    const message = randomBytes(64);

    const signer = await privateKey.createSign(MECHANISM);
    await signer.update(randomBytes(32));
    await assert.rejects(privateKey.sign(message, MECHANISM), /operation_busy/);

    await signer.cancel();
    assert.ok(nodeVerify("sha256", message, toNodeRsaPublicKey(publicKey.modulus), await privateKey.sign(message, MECHANISM)));
  });

  await it("after cancel() the object starts a new message, multi-part and single-part mechanisms", async () => {
    await using test = await openTestSession();
    const { session } = test;
    const { publicKey, privateKey } = await generateRsaKeyPair(session);
    const message = randomBytes(100);

    const signer = await privateKey.createSign(MECHANISM);
    await signer.update(randomBytes(40));
    await signer.cancel();
    await signer.update(message);
    assert.ok(nodeVerify("sha256", message, toNodeRsaPublicKey(publicKey.modulus), await signer.sign()));

    // CKM_RSA_X_509 accumulates the parts in software: cancel() discards them
    const block = Buffer.concat([Buffer.from([0x00]), randomBytes(255)]);
    const raw = await privateKey.createSign("Raw");
    await raw.update(Buffer.concat([Buffer.from([0x00]), randomBytes(255)]));
    await raw.cancel();
    await raw.update(block);
    const signature = await raw.sign();
    assert.deepEqual(publicEncrypt({ key: toNodeRsaPublicKey(publicKey.modulus), padding: constants.RSA_NO_PADDING }, signature), block);
  });

  await it("await using ends an unfinished operation, also on an exception", async () => {
    await using test = await openTestSession();
    const { session } = test;
    const { publicKey, privateKey } = await generateRsaKeyPair(session);
    const message = randomBytes(64);

    await assert.rejects(
      (async () => {
        await using signer = await privateKey.createSign(MECHANISM);
        await signer.update(randomBytes(32));
        throw new Error("stop in the middle");
      })(),
      /stop in the middle/,
    );
    assert.ok(nodeVerify("sha256", message, toNodeRsaPublicKey(publicKey.modulus), await privateKey.sign(message, MECHANISM)));

    // a finished operation: the dispose at the end of the scope does nothing
    {
      await using signer = await privateKey.createSign(MECHANISM);
      await signer.update(message);
      assert.ok(nodeVerify("sha256", message, toNodeRsaPublicKey(publicKey.modulus), await signer.sign()));
    }
    assert.ok(nodeVerify("sha256", message, toNodeRsaPublicKey(publicKey.modulus), await privateKey.sign(message, MECHANISM)));
  });

  await it("cancel() with no operation in progress does nothing", async () => {
    await using test = await openTestSession();
    const { session } = test;
    const { privateKey } = await generateRsaKeyPair(session);

    const signer = await privateKey.createSign(MECHANISM);
    await signer.cancel();
    await signer.update(randomBytes(16));
    await signer.sign();
    await signer.cancel();
    await signer.cancel();
  });

  await it("Hash, AES, verify, ECDSA and RSA decryption can be cancelled", async () => {
    await using test = await openTestSession();
    const { session } = test;
    const hash = new cryptoki.Hash(session, cryptoki.HashMechanism.Sha256);
    await hash.update(randomBytes(32));
    await hash.cancel();
    const data = randomBytes(48);
    assert.deepEqual(await hash.digest(data), createHash("sha256").update(data).digest());

    const aesKey = await new cryptoki.AES(session).generateKey(
      new cryptoki.ObjectProperties([
        { type: cryptoki.AttributeType.Class, value: cryptoki.ObjectClass.SecretKey },
        { type: cryptoki.AttributeType.KeyType, value: cryptoki.KeyType.Aes },
        { type: cryptoki.AttributeType.ValueLen, value: 16n },
        { type: cryptoki.AttributeType.Token, value: false },
        { type: cryptoki.AttributeType.Encrypt, value: true },
        { type: cryptoki.AttributeType.Sensitive, value: false },
        { type: cryptoki.AttributeType.Extractable, value: true },
      ]),
    );
    const iv = randomBytes(16);
    const encryptor = await aesKey.createEncrypt({ mode: "CBC-PAD", iv });
    await encryptor.update(randomBytes(40));
    await encryptor.cancel();
    await encryptor.update(data);
    const value = await aesKey.getAttribute(cryptoki.AttributeType.Value);
    assert.ok(Buffer.isBuffer(value));
    const nodeCipher = createCipheriv("aes-128-cbc", value, iv);
    assert.deepEqual(await encryptor.encrypt(), Buffer.concat([nodeCipher.update(data), nodeCipher.final()]));

    const { publicKey, privateKey } = await generateRsaKeyPair(session);
    const message = randomBytes(80);
    const signature = await privateKey.sign(message, MECHANISM);
    const verifier = await publicKey.createVerify(MECHANISM);
    await verifier.update(randomBytes(20));
    await verifier.cancel();
    await verifier.update(message);
    assert.equal(await verifier.verify(signature), true);

    const ec = await generateP256KeyPair(session);
    const digest = createHash("sha256").update(message).digest();
    const ecdsaSigner = await ec.privateKey.createSign("Raw");
    await ecdsaSigner.update(randomBytes(32));
    await ecdsaSigner.cancel();
    await ecdsaSigner.update(digest);
    assert.ok(nodeVerify("sha256", message, { key: toNodeP256PublicKey(ec.publicKey.point), dsaEncoding: "ieee-p1363" }, await ecdsaSigner.sign()));

    // SoftHSM2 accepts OAEP only with SHA-1 (MechParamCheckRSAPKCSOAEP)
    const secret = randomBytes(32);
    const ciphertext = publicEncrypt({ key: toNodeRsaPublicKey(publicKey.modulus), padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha1" }, secret);
    const decryptor = await privateKey.createDecrypt("OAEP(SHA-1)");
    await decryptor.update(randomBytes(100));
    await decryptor.cancel();
    await decryptor.update(ciphertext);
    assert.deepEqual(await decryptor.decrypt(), secret);
  });
});
