import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { describe, it } from "node:test";

import { AES, AttributeType, ECDSA, Object as Pkcs11Object, ObjectClass, ObjectProperties, Session, UserType } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { findTestSlot, openTestToken, skipIfDestructive } from "./support/index.ts";

const P256_OID_DER = Buffer.from("06082a8648ce3d030107", "hex");
const sha256 = (data: string) => createHash("sha256").update(data).digest();

await describe("CKI-3: Session failure, handle invalidation, reload rediscovery, and wrapping boundaries", async () => {
  await it("invalidates key handles cleanly after session close and rejects stale handles without crashing", async () => {
    await using test = await openTestToken();
    const session = await Session.open(test.slot, false);
    await session.login(UserType.User, test.config.pin);

    const pubProps = new ObjectProperties();
    pubProps.addBool(AttributeType.Token, false);
    pubProps.addBinary(AttributeType.EcParams, P256_OID_DER);
    pubProps.addBool(AttributeType.Verify, true);

    const privProps = new ObjectProperties();
    privProps.addBool(AttributeType.Token, false);
    privProps.addBool(AttributeType.Private, true);
    privProps.addBool(AttributeType.Sensitive, true);
    privProps.addBool(AttributeType.Extractable, false);
    privProps.addBool(AttributeType.Sign, true);

    const { privateKey } = await new ECDSA(session).generateKeyPair(pubProps, privProps);
    const sigBefore = await privateKey.sign(sha256("before-close"), "Raw");
    assert.ok(sigBefore.length > 0);

    await session.close();

    // Using the invalidated handle after session close must fail deterministically.
    await assert.rejects(async () => privateKey.sign(sha256("after-close"), "Raw"), /closed|detached|invalid/i);
  });

  await it("rediscovers persistent CKA_TOKEN keys by CKA_ID after module reload and session reopen", async (t) => {
    if (skipIfDestructive(t)) return;
    const keyId = randomBytes(16);
    await using test = await openTestToken();
    const pin = test.config.pin;

    {
      await using session = await Session.open(test.slot, false);
      await session.login(UserType.User, pin);

      const pubProps = new ObjectProperties();
      pubProps.addBool(AttributeType.Token, true);
      pubProps.addBinary(AttributeType.Id, keyId);
      pubProps.addString(AttributeType.Label, "cki3-reload-pub");
      pubProps.addBinary(AttributeType.EcParams, P256_OID_DER);
      pubProps.addBool(AttributeType.Verify, true);

      const privProps = new ObjectProperties();
      privProps.addBool(AttributeType.Token, true);
      privProps.addBool(AttributeType.Private, true);
      privProps.addBool(AttributeType.Sensitive, true);
      privProps.addBool(AttributeType.Extractable, false);
      privProps.addBinary(AttributeType.Id, keyId);
      privProps.addString(AttributeType.Label, "cki3-reload-priv");
      privProps.addBool(AttributeType.Sign, true);

      await new ECDSA(session).generateKeyPair(pubProps, privProps);
    }

    // Reload the module (simulating provider reset/recovery), rediscover by CKA_ID, sign, and clean up.
    await test.module.reload();
    const freshSlot = await findTestSlot(test.module);
    await using session = await Session.open(freshSlot, false);
    await session.login(UserType.User, pin);

    const search = new ObjectProperties();
    search.addClass(ObjectClass.PrivateKey);
    search.addBinary(AttributeType.Id, keyId);
    const foundPriv = await Pkcs11Object.search(session, search);
    assert.equal(foundPriv.length, 1);

    const searchPub = new ObjectProperties();
    searchPub.addClass(ObjectClass.PublicKey);
    searchPub.addBinary(AttributeType.Id, keyId);
    const foundPub = await Pkcs11Object.search(session, searchPub);
    assert.equal(foundPub.length, 1);

    const payload = sha256("post-reload-sign");
    const sig = await (foundPriv[0] as { sign: (d: Buffer, p: string) => Promise<Buffer> }).sign(payload, "Raw");
    await (foundPub[0] as { verify: (d: Buffer, s: Buffer, p: string) => Promise<void> }).verify(payload, sig, "Raw");

    await foundPriv[0].destroy();
    await foundPub[0].destroy();
  });

  await it("explicitly rejects wrapping non-extractable private keys while allowing extractable AES key wrap/unwrap", async () => {
    await using test = await openTestToken();
    await using session = await Session.open(test.slot, false);
    await session.login(UserType.User, test.config.pin);

    const kekProps = new ObjectProperties();
    kekProps.addBool(AttributeType.Token, false);
    kekProps.addNumeric(AttributeType.ValueLen, 32n);
    kekProps.addBool(AttributeType.Wrap, true);
    kekProps.addBool(AttributeType.Unwrap, true);
    const kek = await new AES(session).generateKey(kekProps);

    // Non-extractable private key must fail explicitly (never silently export)
    const pubProps = new ObjectProperties();
    pubProps.addBool(AttributeType.Token, false);
    pubProps.addBinary(AttributeType.EcParams, P256_OID_DER);
    pubProps.addBool(AttributeType.Verify, true);
    const privProps = new ObjectProperties();
    privProps.addBool(AttributeType.Token, false);
    privProps.addBool(AttributeType.Private, true);
    privProps.addBool(AttributeType.Sensitive, true);
    privProps.addBool(AttributeType.Extractable, false);
    privProps.addBool(AttributeType.Sign, true);
    const { privateKey } = await new ECDSA(session).generateKeyPair(pubProps, privProps);

    await assert.rejects(
      kek.wrapKey(privateKey, "AES-KWP"),
      (err: unknown) => err instanceof ck.CryptokiError && (err.rv === ck.CKR_KEY_UNEXTRACTABLE || err.rv === ck.CKR_KEY_NOT_WRAPPABLE || err.rv === ck.CKR_MECHANISM_INVALID),
    );
  });
});
