import assert from "node:assert/strict";
import { constants, createPublicKey, publicEncrypt, randomBytes, sign, verify } from "node:crypto";
import { describe, it } from "node:test";
import { cryptoki } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { generateRsaKeyPair, openTestSession, props, skipIfMissing, uniqueLabel } from "./support/index.ts";
import { fixedRsaPrivateKey, rsaKeyPair, toNodeRsaPublicKey } from "./support/crypto.ts";

const data = Buffer.from("RSA signing test\0binary");
await describe("RSA signatures", async () => {
  for (const [mechanism, padding] of [
    [ck.CKM_SHA256_RSA_PKCS, "PKCS1v15(SHA-256)"],
    [ck.CKM_SHA256_RSA_PKCS_PSS, "PSS(SHA-256)"],
  ] as const) {
    await it(`signs/verifies ${padding} and rejects a different message`, async (t) => {
      await using test = await openTestSession();
      if (await skipIfMissing(t, test.slot, ck.CKM_RSA_PKCS_KEY_PAIR_GEN, mechanism)) return;
      const rsa = await generateRsaKeyPair(test.session);
      const signature = await rsa.privateKey.sign(data, padding);
      assert.equal(await rsa.publicKey.verify(data, signature, padding), undefined);
      await assert.rejects(rsa.publicKey.verify(Buffer.from("different"), signature, padding), ck.CryptokiError);
      if (padding.startsWith("PKCS")) {
        const key = createPublicKey({ format: "jwk", key: { kty: "RSA", n: (await rsa.publicKey.modulus).toString("base64url"), e: (await rsa.publicKey.publicExponent).toString("base64url") } });
        assert(verify("sha256", data, key, signature));
      }
    });
  }

  await describe("RSA signature", async () => {
    await it("generated session pair preserves modulus, exponent, class, key type, label and ID", async () => {
      await using test = await openTestSession();
      const label = uniqueLabel("rsa-attributes"),
        id = Buffer.from(label);
      const { publicKey, privateKey } = await rsaKeyPair(test.session, { label, public: [{ type: ck.CKA_ID, value: id }], private: [{ type: ck.CKA_ID, value: id }] });
      assert.equal((await publicKey.modulus).length, 256);
      assert.deepEqual(await publicKey.publicExponent, Buffer.from([1, 0, 1]));
      assert.equal(await publicKey.getAttribute(ck.CKA_MODULUS_BITS), 2048n);
      assert.deepEqual(await privateKey.modulus, await publicKey.modulus);
      for (const [key, objectClass] of [
        [publicKey, ck.CKO_PUBLIC_KEY],
        [privateKey, ck.CKO_PRIVATE_KEY],
      ] as const) {
        assert.equal(await key.getAttribute(ck.CKA_CLASS), objectClass);
        assert.equal(await key.getAttribute(ck.CKA_KEY_TYPE), ck.CKK_RSA);
        assert.equal(await key.getAttribute(ck.CKA_LABEL), label);
        assert.deepEqual(await key.getAttribute(ck.CKA_ID), id);
      }
    });
    for (const [name, node, saltLength, pkcs, pss] of [
      ["SHA-1", "sha1", 20, ck.CKM_SHA1_RSA_PKCS, ck.CKM_SHA1_RSA_PKCS_PSS],
      ["SHA-224", "sha224", 28, ck.CKM_SHA224_RSA_PKCS, ck.CKM_SHA224_RSA_PKCS_PSS],
      ["SHA-256", "sha256", 32, ck.CKM_SHA256_RSA_PKCS, ck.CKM_SHA256_RSA_PKCS_PSS],
      ["SHA-384", "sha384", 48, ck.CKM_SHA384_RSA_PKCS, ck.CKM_SHA384_RSA_PKCS_PSS],
      ["SHA-512", "sha512", 64, ck.CKM_SHA512_RSA_PKCS, ck.CKM_SHA512_RSA_PKCS_PSS],
    ] as const) {
      for (const [mode, mechanism] of [
        ["PKCS1v15", pkcs],
        ["PSS", pss],
      ] as const) {
        await it(`${mode}(${name}) verifies independently and rejects tampering`, async (t) => {
          await using test = await openTestSession();
          if (await skipIfMissing(t, test.slot, mechanism)) return;
          const { publicKey, privateKey } = await generateRsaKeyPair(test.session);
          const message = randomBytes(100),
            padding = `${mode}(${name})`;
          const signature = await privateKey.sign(message, padding);
          const key = toNodeRsaPublicKey(await publicKey.modulus, await publicKey.publicExponent);
          assert.ok(verify(node, message, mode === "PSS" ? { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength } : key, signature));
          await publicKey.verify(message, signature, padding);
          signature[signature.length - 1] ^= 1;
          await assert.rejects(publicKey.verify(message, signature, padding), { rv: ck.CKR_SIGNATURE_INVALID });
        });
      }
    }
    await it("C_CreateObject imports every RSA CRT component and signs exactly like Node", async () => {
      await using test = await openTestSession();
      const nodeKey = fixedRsaPrivateKey();
      const jwk = nodeKey.export({ format: "jwk" });
      const component = (name: "n" | "e" | "d" | "p" | "q" | "dp" | "dq" | "qi") => {
        const value = jwk[name];
        assert.equal(typeof value, "string");
        assert.ok(value);
        return Buffer.from(value, "base64url");
      };
      const label = uniqueLabel("rsa-import");
      const privateKey = await cryptoki.Object.create(
        test.session,
        props([
          [ck.CKA_CLASS, ck.CKO_PRIVATE_KEY],
          [ck.CKA_KEY_TYPE, ck.CKK_RSA],
          [ck.CKA_LABEL, label],
          [ck.CKA_TOKEN, false],
          [ck.CKA_PRIVATE, true],
          [ck.CKA_SENSITIVE, true],
          [ck.CKA_SIGN, true],
          [ck.CKA_MODULUS, component("n")],
          [ck.CKA_PUBLIC_EXPONENT, component("e")],
          [ck.CKA_PRIVATE_EXPONENT, component("d")],
          [ck.CKA_PRIME_1, component("p")],
          [ck.CKA_PRIME_2, component("q")],
          [ck.CKA_EXPONENT_1, component("dp")],
          [ck.CKA_EXPONENT_2, component("dq")],
          [ck.CKA_COEFFICIENT, component("qi")],
        ]),
      );
      const publicKey = await cryptoki.Object.create(
        test.session,
        props([
          [ck.CKA_CLASS, ck.CKO_PUBLIC_KEY],
          [ck.CKA_KEY_TYPE, ck.CKK_RSA],
          [ck.CKA_LABEL, label],
          [ck.CKA_TOKEN, false],
          [ck.CKA_VERIFY, true],
          [ck.CKA_MODULUS, component("n")],
          [ck.CKA_PUBLIC_EXPONENT, component("e")],
        ]),
      );
      assert.ok(privateKey instanceof cryptoki.RsaPrivateKey);
      assert.ok(publicKey instanceof cryptoki.RsaPublicKey);
      assert.deepEqual(await publicKey.modulus, component("n"));
      assert.deepEqual(await publicKey.publicExponent, component("e"));
      const message = randomBytes(64),
        signature = await privateKey.sign(message, "PKCS1v15(SHA-256)");
      assert.deepEqual(signature, sign("sha256", message, nodeKey));
      await publicKey.verify(message, signature, "PKCS1v15(SHA-256)");
      signature[signature.length - 1] ^= 1;
      await assert.rejects(publicKey.verify(message, signature, "PKCS1v15(SHA-256)"), { rv: ck.CKR_SIGNATURE_INVALID });
    });
    await it("searched RSA keys sign one-shot and multipart and verify multipart", async () => {
      await using test = await openTestSession();
      const id = Buffer.from(uniqueLabel("rsa-search"));
      await rsaKeyPair(test.session, { public: [{ type: ck.CKA_ID, value: id }], private: [{ type: ck.CKA_ID, value: id }] });
      const publics = await cryptoki.Object.search(
        test.session,
        props([
          [ck.CKA_CLASS, ck.CKO_PUBLIC_KEY],
          [ck.CKA_KEY_TYPE, ck.CKK_RSA],
          [ck.CKA_ID, id],
        ]),
      );
      const privates = await cryptoki.Object.search(
        test.session,
        props([
          [ck.CKA_CLASS, ck.CKO_PRIVATE_KEY],
          [ck.CKA_KEY_TYPE, ck.CKK_RSA],
          [ck.CKA_ID, id],
        ]),
      );
      assert.equal(publics.length, 1);
      assert.equal(privates.length, 1);
      const publicKey = publics[0],
        privateKey = privates[0];
      assert.ok(publicKey instanceof cryptoki.RsaPublicKey);
      assert.ok(privateKey instanceof cryptoki.RsaPrivateKey);
      const message = randomBytes(300),
        oneShot = await privateKey.sign(message, "PKCS1v15(SHA-256)");
      assert.ok(verify("sha256", message, toNodeRsaPublicKey(await publicKey.modulus), oneShot));
      const signer = await privateKey.createSign("PKCS1v15(SHA-256)");
      for (const part of [message.subarray(0, 100), message.subarray(100, 200), message.subarray(200)]) await signer.update(part);
      assert.deepEqual(await signer.sign(), oneShot);
      const verifier = await publicKey.createVerify("PKCS1v15(SHA-256)");
      await verifier.update(message.subarray(0, 150));
      await verifier.update(message.subarray(150));
      assert.equal(await verifier.verify(oneShot), true);
    });
    await it("Raw X509 multipart buffers a full block and equals one-shot and Node public RSA", async () => {
      await using test = await openTestSession();
      const { publicKey, privateKey } = await generateRsaKeyPair(test.session);
      const block = Buffer.concat([Buffer.from([0]), randomBytes(255)]);
      const signer = await privateKey.createSign("Raw");
      await signer.update(block.subarray(0, 100));
      await signer.update(block.subarray(100));
      const signature = await signer.sign();
      assert.deepEqual(signature, await privateKey.sign(block, "Raw"));
      assert.deepEqual(publicEncrypt({ key: toNodeRsaPublicKey(await publicKey.modulus), padding: constants.RSA_NO_PADDING }, signature), block);
    });
    await it("PKCS1v15 multipart verification retains empty updates and rejects tampering", async () => {
      await using test = await openTestSession();
      const { publicKey, privateKey } = await generateRsaKeyPair(test.session);
      const message = randomBytes(300),
        signature = await privateKey.sign(message, "PKCS1v15(SHA-256)");
      const verifier = await publicKey.createVerify("PKCS1v15(SHA-256)");
      for (const part of [message.subarray(0, 123), Buffer.alloc(0), message.subarray(123)]) await verifier.update(part);
      assert.equal(await verifier.verify(signature), true);
      const rejecting = await publicKey.createVerify("PKCS1v15(SHA-256)");
      await rejecting.update(message);
      signature[10] ^= 1;
      await assert.rejects(rejecting.verify(signature), { rv: ck.CKR_SIGNATURE_INVALID });
    });
    await it("sign without updates signs the empty message identically to one-shot and Node verifies", async () => {
      await using test = await openTestSession();
      const { publicKey, privateKey } = await generateRsaKeyPair(test.session);
      const signature = await privateKey.sign(Buffer.alloc(0), "PKCS1v15(SHA-256)");
      assert.ok(verify("sha256", Buffer.alloc(0), toNodeRsaPublicKey(await publicKey.modulus), signature));
      const signer = await privateKey.createSign("PKCS1v15(SHA-256)");
      assert.deepEqual(await signer.sign(), signature);
    });
  });
  await it("multipart verification requires a signature without corrupting operation state", async (t) => {
    await using test = await openTestSession();
    if (await skipIfMissing(t, test.slot, ck.CKM_RSA_PKCS_KEY_PAIR_GEN, ck.CKM_SHA256_RSA_PKCS, ck.CKM_SHA256)) return;
    const rsa = await generateRsaKeyPair(test.session);
    const signer = await rsa.privateKey.createSign("PKCS1v15(SHA-256)");
    await signer.update(data);
    const signature = await signer.sign();
    const verifier = await rsa.publicKey.createVerify("PKCS1v15(SHA-256)");
    await assert.rejects(async () => Reflect.apply(verifier.verify, verifier, []), TypeError);
    await new cryptoki.Hash(test.session, "SHA-256").digest(data);
    await verifier.update(data);
    await assert.rejects(async () => Reflect.apply(verifier.verify, verifier, []), TypeError);
    assert.equal(await verifier.verify(signature), true);
  });
});
