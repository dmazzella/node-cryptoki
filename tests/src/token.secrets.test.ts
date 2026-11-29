import { testSoPin, skipIfSoPinMissing } from "./support/index.ts";
import assert from "node:assert/strict";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { randomBytes, verify as nodeVerify } from "node:crypto";
import { describe, it } from "node:test";

import { cryptoki } from "@node-ctypes/cryptoki";
import { openTestToken, skipIfDestructive, testConfig, testTypes, toNodeRsaPublicKey } from "./support/index.ts";

const isUserState = (state: bigint) => state === cryptoki.SessionState.RoUserFunctions || state === cryptoki.SessionState.RwUserFunctions;

// PINs may be Buffers: the caller can wipe them with fill(0), which a JS string does not allow
await describe("PINs as string or Buffer (SoftHSM2)", async () => {
  await it("login accepts a Buffer PIN, and a wrong one is CKR_PIN_INCORRECT", async (t) => {
    if (skipIfDestructive(t)) return;
    await using test = await openTestToken();
    const { slot } = test;
    await using session = await cryptoki.Session.open(slot, false);

    const wrong = Buffer.from("00000000");
    await assert.rejects(session.login(cryptoki.UserType.User, wrong), (error: ck.CryptokiError) => error.rv === ck.CKR_PIN_INCORRECT);

    const pin = Buffer.from(test.config.pin);
    await session.login(cryptoki.UserType.User, pin);
    pin.fill(0);
    assert.ok(isUserState((await session.getInfo()).state.value));
  });

  await it("a PIN of another type is a TypeError", async () => {
    await using test = await openTestToken();
    const { slot } = test;
    await using session = await cryptoki.Session.open(slot, false);

    for (const invalid of [1234, { pin: test.config.pin }, [test.config.pin]]) {
      assert.throws(() => session.login(cryptoki.UserType.User, invalid as never), TypeError);
    }
  });

  await it("setPin and initPin accept Buffers", async (t) => {
    if (skipIfDestructive(t) || skipIfSoPinMissing(t)) return;
    await using test = await openTestToken();
    const { slot } = test;
    const temporary = Buffer.from("11223344");

    await using so = await cryptoki.Session.open(slot, false);
    await so.login(cryptoki.UserType.SO, Buffer.from(testSoPin()));
    await so.setPin(Buffer.from(testSoPin()), temporary);
    await so.setPin(temporary, Buffer.from(testSoPin()));
    await so.initPin(Buffer.from(test.config.pin));
    await so.logout();

    await using user = await cryptoki.Session.open(slot, false);
    await user.login(cryptoki.UserType.User, test.config.pin);
    assert.ok(isUserState((await user.getInfo()).state.value));
  });

  // UTF-8 from a JS string and the UTF-8 bytes of a Buffer are the same PIN
  await it("a non-ASCII PIN is the same as a string and as UTF-8 bytes", async (t) => {
    if (skipIfDestructive(t)) return;
    await using test = await openTestToken();
    const { slot } = test;
    const unicodePin = "pïn-ü-1234";

    await using session = await cryptoki.Session.open(slot, false);
    await session.login(cryptoki.UserType.User, test.config.pin);
    await session.setPin(test.config.pin, unicodePin);
    await session.logout();

    await session.login(cryptoki.UserType.User, Buffer.from(unicodePin, "utf8"));
    await session.logout();
    await session.login(cryptoki.UserType.User, unicodePin);

    await session.setPin(Buffer.from(unicodePin, "utf8"), test.config.pin);
    await session.logout();
    await session.login(cryptoki.UserType.User, test.config.pin);
  });

  await it("ContextAuthentication accepts a Buffer PIN", async () => {
    await using test = await openTestToken();
    const { slot } = test;
    await using session = await cryptoki.Session.open(slot, false);
    await session.login(cryptoki.UserType.User, test.config.pin);

    const { publicKey, privateKey } = await new cryptoki.RSA(session).generateKeyPair(
      new cryptoki.ObjectProperties([
        { type: cryptoki.AttributeType.Class, value: cryptoki.ObjectClass.PublicKey },
        { type: cryptoki.AttributeType.Token, value: false },
        { type: cryptoki.AttributeType.ModulusBits, value: 2048n },
        { type: cryptoki.AttributeType.PublicExponent, value: Buffer.from([0x01, 0x00, 0x01]) },
        { type: cryptoki.AttributeType.Verify, value: true },
      ]),
      new cryptoki.ObjectProperties([
        { type: cryptoki.AttributeType.Class, value: cryptoki.ObjectClass.PrivateKey },
        { type: cryptoki.AttributeType.Token, value: false },
        { type: cryptoki.AttributeType.Private, value: true },
        { type: cryptoki.AttributeType.Sign, value: true },
        { type: cryptoki.AttributeType.AlwaysAuthenticate, value: true },
      ]),
    );

    const message = randomBytes(64);
    const pin = Buffer.from(test.config.pin);
    const signature = await privateKey.sign(message, "PKCS1v15(SHA-256)", { pin });
    pin.fill(0);
    const key = toNodeRsaPublicKey(publicKey.modulus);
    assert.ok(nodeVerify("sha256", message, key, signature));
  });

  await it("URI.resolve accepts a Buffer PIN", async () => {
    const config = testConfig();
    await using resolution = await new cryptoki.URI(`pkcs11:token=${encodeURIComponent(config.tokenLabel)}?module-path=${encodeURIComponent(config.modulePath)}`).resolve({ pin: Buffer.from(config.pin), moduleOptions: { types: testTypes() } });

    assert.ok(resolution.matches.length > 0, "the test token matches");
    for (const { session } of resolution.matches) {
      assert.ok(isUserState((await session.getInfo()).state.value));
    }
  });
});
