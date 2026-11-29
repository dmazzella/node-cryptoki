import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { cryptoki as p } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { openTestSession, props, skipIfDestructive, uniqueLabel } from "./support/index.ts";
import { createUriCertificate, createUriKeyPair, isUserState, percentEncoded, resolveUri, URI_CERTIFICATE } from "./support/uri-fixtures.ts";

await describe("URI resolution", async () => {
  await it("finds object= and type=public as an RsaPublicKey without logging in", async () => {
    await using test = await openTestSession();
    const { publicKey, label } = await createUriKeyPair(test.session);
    await using resolution = await resolveUri(test, `object=${encodeURIComponent(label)};type=public`, { login: p.LoginPolicy.Never });
    assert.equal(resolution.matches.length, 1);
    const [{ slot, objects }] = resolution.matches;
    assert.equal(slot.slotId, test.slot.slotId);
    assert.equal(objects.length, 1);
    assert.ok(objects[0] instanceof p.RsaPublicKey);
    assert.deepEqual(objects[0].modulus, publicKey.modulus);
  });

  await it("selects CKA_ID with percent-encoded binary bytes", async () => {
    await using test = await openTestSession();
    const { publicKey, id } = await createUriKeyPair(test.session);
    await using resolution = await resolveUri(test, `id=${percentEncoded(id)};type=public`, { login: p.LoginPolicy.Never });
    const objects = resolution.matches.flatMap((match) => match.objects);
    assert.equal(objects.length, 1);
    assert.deepEqual(await objects[0].getAttribute<Buffer>(ck.CKA_ID), id);
    assert.equal(await objects[0].getHandle(), await publicKey.getHandle());
  });

  await it("Auto without credentials finds public keys without trying to log in", async () => {
    await using test = await openTestSession();
    const { publicKey, label } = await createUriKeyPair(test.session);
    await test.session.logout();
    await using resolution = await resolveUri(test, `object=${encodeURIComponent(label)};type=public`);
    assert.equal(resolution.matches.length, 1);
    const [match] = resolution.matches;
    assert.equal(match.objects.length, 1);
    assert.ok(match.objects[0] instanceof p.RsaPublicKey);
    assert.deepEqual(match.objects[0].modulus, publicKey.modulus);
    assert.ok(!isUserState((await match.session.getInfo()).state.value));
  });

  await it("Never does not read a missing or disallowed PIN source", async () => {
    await using test = await openTestSession();
    const { label } = await createUriKeyPair(test.session);
    await test.session.logout();
    await using resolution = await resolveUri(test, `object=${encodeURIComponent(label)};type=public`, { login: p.LoginPolicy.Never, allowedPinSources: [] }, "pin-source=env:NODE_CRYPTOKI_URI_PIN_MUST_NOT_BE_READ");
    assert.equal(resolution.matches.length, 1);
    const [match] = resolution.matches;
    assert.equal(match.objects.length, 1);
    assert.ok(match.objects[0] instanceof p.RsaPublicKey);
    assert.ok(!isUserState((await match.session.getInfo()).state.value));
  });

  await it("uses pin-value to log in and find a private key", async () => {
    await using test = await openTestSession();
    const { privateKey, label } = await createUriKeyPair(test.session, { survivesLogout: true });
    await test.session.logout();
    const path = `object=${encodeURIComponent(label)};type=private`;
    {
      await using unauthenticated = await resolveUri(test, path, { login: p.LoginPolicy.Never });
      assert.equal(unauthenticated.matches.length, 1);
      assert.ok(!isUserState((await unauthenticated.matches[0].session.getInfo()).state.value), "no login without a PIN");
    }
    await using resolution = await resolveUri(test, path, {}, `pin-value=${encodeURIComponent(test.config.pin)}`);
    assert.equal(resolution.matches.length, 1);
    const [match] = resolution.matches;
    assert.equal(match.objects.length, 1);
    assert.ok(match.objects[0] instanceof p.RsaPrivateKey);
    assert.equal(await match.objects[0].getHandle(), await privateKey.getHandle());
    assert.ok(isUserState((await match.session.getInfo()).state.value));
  });

  await it("logs into the only initialized token without token= despite SoftHSM's free slot", async () => {
    await using test = await openTestSession();
    const { privateKey, label } = await createUriKeyPair(test.session, { survivesLogout: true });
    await test.session.logout();
    assert.ok((await p.Slot.getAvailableSlots(test.module, true)).length > 1, "the free SoftHSM slot is present");
    await using resolution = await new p.URI(`pkcs11:object=${encodeURIComponent(label)};type=private?pin-value=${encodeURIComponent(test.config.pin)}`).resolve({ module: test.module });
    assert.equal(resolution.matches.length, 1);
    const [match] = resolution.matches;
    assert.equal(match.slot.slotId, test.slot.slotId);
    assert.equal(match.objects.length, 1);
    assert.equal(await match.objects[0].getHandle(), await privateKey.getHandle());
    assert.ok(isUserState((await match.session.getInfo()).state.value));
  });

  await it("uses pin-source=env: to log in and find a private key", async () => {
    await using test = await openTestSession();
    const { label } = await createUriKeyPair(test.session, { survivesLogout: true });
    await test.session.logout();
    const previous = process.env.NODE_CRYPTOKI_TEST_URI_PIN;
    process.env.NODE_CRYPTOKI_TEST_URI_PIN = test.config.pin;
    try {
      await using resolution = await resolveUri(test, `object=${encodeURIComponent(label)};type=private`, {}, "pin-source=env:NODE_CRYPTOKI_TEST_URI_PIN");
      assert.equal(resolution.matches.length, 1);
      const [match] = resolution.matches;
      assert.equal(match.objects.length, 1);
      assert.ok(match.objects[0] instanceof p.RsaPrivateKey);
      assert.ok(isUserState((await match.session.getInfo()).state.value), "logged in with the PIN from the environment");
    } finally {
      if (previous === undefined) delete process.env.NODE_CRYPTOKI_TEST_URI_PIN;
      else process.env.NODE_CRYPTOKI_TEST_URI_PIN = previous;
    }
  });

  await it("finds type=cert as a Certificate with the original DER value", async () => {
    await using test = await openTestSession();
    const label = uniqueLabel("uri-certificate");
    await createUriCertificate(test.session, label);
    await using resolution = await resolveUri(test, `object=${encodeURIComponent(label)};type=cert`, { login: p.LoginPolicy.Never });
    const objects = resolution.matches.flatMap((match) => match.objects);
    assert.equal(objects.length, 1);
    assert.ok(objects[0] instanceof p.Certificate);
    assert.deepEqual(objects[0].value, URI_CERTIFICATE);
  });

  await it("closes resolution sessions without releasing a caller-owned module", async () => {
    await using test = await openTestSession();
    const resolution = await resolveUri(test, "type=public", { login: p.LoginPolicy.Never });
    const handles = await Promise.all(resolution.matches.map((match) => match.session.getHandle()));
    assert.ok(handles.length > 0);
    await resolution[Symbol.asyncDispose]();
    for (const handle of handles) {
      await assert.rejects(p.Session.adopt(test.slot, handle), (error: unknown) => error instanceof ck.CryptokiError && error.rv === ck.CKR_SESSION_HANDLE_INVALID);
    }
    assert.ok((await test.module.getInfo()).cryptokiVersion.major >= 2, "the caller's module is not released");
  });

  await it("rejects an unknown serial with CKR_TOKEN_NOT_PRESENT", async () => {
    await using test = await openTestSession();
    await assert.rejects(new p.URI("pkcs11:serial=NO-SUCH-SERIAL-0000").resolve({ module: test.module, login: p.LoginPolicy.Never }), (error: unknown) => error instanceof ck.CryptokiError && error.rv === ck.CKR_TOKEN_NOT_PRESENT);
  });

  await it("resolves its own persistent object and disposes resources idempotently", async (t) => {
    if (skipIfDestructive(t)) return;
    await using test = await openTestSession();
    const label = uniqueLabel("uri");
    const object = await p.Object.create(
      test.session,
      props([
        [ck.CKA_CLASS, ck.CKO_DATA],
        [ck.CKA_TOKEN, true],
        [ck.CKA_PRIVATE, false],
        [ck.CKA_LABEL, label],
      ]),
    );
    try {
      const tokenLabel = encodeURIComponent(test.config.tokenLabel);
      const serial = test.config.tokenSerial ? `;serial=${encodeURIComponent(test.config.tokenSerial)}` : "";
      await using resolution = await new p.URI(`pkcs11:token=${tokenLabel}${serial};object=${label};type=data`).resolve({ module: test.module, login: p.LoginPolicy.Never });
      assert.equal(resolution.matches.length, 1);
      assert.equal(resolution.matches[0].objects.length, 1);
      await resolution[Symbol.asyncDispose]();
    } finally {
      await object.destroy();
    }
  });
});
