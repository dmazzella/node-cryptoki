import assert from "node:assert/strict";
import { createHash, randomBytes, verify as nodeVerify } from "node:crypto";
import { describe, it } from "node:test";
import { setImmediate as nextImmediate } from "node:timers/promises";

import { cryptoki } from "@node-ctypes/cryptoki";
import { generateRsaKeyPair, openTestSession, openTestToken, type Session, toNodeRsaPublicKey } from "./support/index.ts";

// Runs the GC and lets the deferred N-API finalizers execute
const collectGarbage = async () => {
  assert.ok(global.gc, "run with --expose-gc");
  for (let i = 0; i < 5; i++) {
    global.gc();
    await nextImmediate();
  }
};

// Tracks whether a JS object has really been collected, so abandonment tests cannot pass vacuously
const collected = new Set<string>();
const registry = new FinalizationRegistry<string>((name) => collected.add(name));

type RsaPair = Awaited<ReturnType<typeof generateRsaKeyPair>>;

const MECHANISM = "PKCS1v15(SHA-256)";

// Starts a multi-part signature and drops it: C_SignInit + C_SignUpdate ran, nobody calls C_SignFinal
const abandonSign = async (privateKey: RsaPair["privateKey"], name: string) => {
  const signer = await privateKey.createSign(MECHANISM);
  registry.register(signer, name);
  await signer.update(Buffer.from("never finished"));
};

const abandonHash = async (session: Session, name: string) => {
  const hash = new cryptoki.Hash(session, cryptoki.HashMechanism.Sha256);
  registry.register(hash, name);
  await hash.update(Buffer.from("never finished"));
};

await describe("Session operations from Init to Final (SoftHSM2)", async () => {
  await it("an abandoned multi-part signature does not block the session once collected", async () => {
    await using test = await openTestSession();
    const { session } = test;
    const { publicKey, privateKey } = await generateRsaKeyPair(session);

    await abandonSign(privateKey, "abandoned-sign");
    await collectGarbage();
    assert.ok(collected.has("abandoned-sign"), "the abandoned RsaSign must be collected");

    const message = randomBytes(64);
    const signature = await privateKey.sign(message, MECHANISM);
    assert.ok(nodeVerify("sha256", message, toNodeRsaPublicKey(publicKey.modulus), signature));
  });

  await it("an abandoned multi-part digest does not block a later digest or signature", async () => {
    await using test = await openTestSession();
    const { session } = test;
    const { publicKey, privateKey } = await generateRsaKeyPair(session);

    await abandonHash(session, "abandoned-hash");
    await collectGarbage();
    assert.ok(collected.has("abandoned-hash"), "the abandoned Hash must be collected");

    const message = randomBytes(64);
    const digest = await new cryptoki.Hash(session, cryptoki.HashMechanism.Sha256).digest(message);
    assert.deepEqual(digest, createHash("sha256").update(message).digest());

    await abandonHash(session, "abandoned-hash-2");
    await collectGarbage();
    assert.ok(collected.has("abandoned-hash-2"), "the second abandoned Hash must be collected");

    // another operation type: the stale digest is terminated before C_SignInit
    const signature = await privateKey.sign(message, MECHANISM);
    assert.ok(nodeVerify("sha256", message, toNodeRsaPublicKey(publicKey.modulus), signature));
  });

  await it("a second multi-part signature is rejected by the binding, the first one completes", async () => {
    await using test = await openTestSession();
    const { session } = test;
    const { publicKey, privateKey } = await generateRsaKeyPair(session);
    const message = randomBytes(300);

    const first = await privateKey.createSign(MECHANISM);
    await first.update(message.subarray(0, 100));

    const second = await privateKey.createSign(MECHANISM);
    await assert.rejects(second.update(Buffer.from("other")), /operation_busy/);

    await first.update(message.subarray(100));
    const signature = await first.sign();
    assert.ok(nodeVerify("sha256", message, toNodeRsaPublicKey(publicKey.modulus), signature));

    // the rejected object never reached the token: it can start once the session is free
    await second.update(message);
    assert.ok(nodeVerify("sha256", message, toNodeRsaPublicKey(publicKey.modulus), await second.sign()));
  });

  await it("a one-shot signature is rejected during another object's multi-part one and accepted after it", async () => {
    await using test = await openTestSession();
    const { session } = test;
    const { publicKey, privateKey } = await generateRsaKeyPair(session);
    const other = await generateRsaKeyPair(session);
    const message = randomBytes(64);

    const signer = await privateKey.createSign(MECHANISM);
    await signer.update(message);

    await assert.rejects(other.privateKey.sign(message, MECHANISM), /operation_busy/);

    assert.ok(nodeVerify("sha256", message, toNodeRsaPublicKey(publicKey.modulus), await signer.sign()));
    assert.ok(nodeVerify("sha256", message, toNodeRsaPublicKey(other.publicKey.modulus), await other.privateKey.sign(message, MECHANISM)));
  });

  await it("one-shot operations on the same session still queue", async () => {
    await using test = await openTestSession();
    const { session } = test;
    const { publicKey, privateKey } = await generateRsaKeyPair(session);
    const messages = Array.from({ length: 10 }, () => randomBytes(32));

    const signatures = await Promise.all(messages.map((message) => privateKey.sign(message, MECHANISM)));
    signatures.forEach((signature, i) => assert.ok(nodeVerify("sha256", messages[i], toNodeRsaPublicKey(publicKey.modulus), signature)));
  });

  await it("multi-part signatures on two sessions of the same token proceed independently", async () => {
    await using test = await openTestToken();
    const { slot } = test;
    await using sessionA = await cryptoki.Session.open(slot, false);
    await using sessionB = await cryptoki.Session.open(slot, false);
    await sessionA.login(cryptoki.UserType.User, test.config.pin);

    const pairA = await generateRsaKeyPair(sessionA);
    const pairB = await generateRsaKeyPair(sessionB);
    const message = randomBytes(200);

    const signerA = await pairA.privateKey.createSign(MECHANISM);
    const signerB = await pairB.privateKey.createSign(MECHANISM);
    await signerA.update(message.subarray(0, 50));
    await signerB.update(message.subarray(0, 120));
    await signerA.update(message.subarray(50));
    await signerB.update(message.subarray(120));

    assert.ok(nodeVerify("sha256", message, toNodeRsaPublicKey(pairA.publicKey.modulus), await signerA.sign()));
    assert.ok(nodeVerify("sha256", message, toNodeRsaPublicKey(pairB.publicKey.modulus), await signerB.sign()));
  });
});
