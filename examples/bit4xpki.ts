import { createPublicKey, randomBytes, verify } from "node:crypto";
import { cryptoki } from "@node-ctypes/cryptoki";

async function main(): Promise<void> {
  const pin = process.env.BIT4XPKI_PIN;
  if (!pin) throw new Error("Set BIT4XPKI_PIN to the test card's user PIN before running this demo");

  await using module = await cryptoki.Module.load("bit4xpki.dll");
  console.log("Module info:", await module.getInfo());

  const initialized: cryptoki.Slot[] = [];
  for (const slot of await cryptoki.Slot.getAvailableSlots(module, true)) {
    console.log("Slot info:", await slot.getSlotInfo());
    const tokenInfo = await slot.getTokenInfo();
    console.log("Token info:", tokenInfo);
    console.log("Mechanisms:", await slot.getMechanismList());

    if ((tokenInfo.flags.value & cryptoki.Flag.TokenInitialized) !== 0n) initialized.push(slot);
  }

  if (initialized.length !== 1) throw new Error("Insert exactly one initialized test card to avoid using the PIN on an unintended token");
  await using session = await cryptoki.Session.open(initialized[0], false);
  console.log("Session info:", await session.getInfo());
  await session.login(cryptoki.UserType.User, pin);

  await using cleanup = new AsyncDisposableStack();
  cleanup.defer(() => session.logout());

  const label = `ctypes-demo-${randomBytes(8).toString("hex")}`;
  const value = Buffer.from("Temporary node-ctypes test object");
  const { AttributeType, ObjectClass } = cryptoki;
  const properties = new cryptoki.ObjectProperties([
    { type: AttributeType.Class, value: ObjectClass.Data },
    { type: AttributeType.Token, value: true },
    { type: AttributeType.Private, value: true },
    { type: AttributeType.Label, value: label },
    { type: AttributeType.Application, value: "node-ctypes-demo" },
    { type: AttributeType.Value, value },
  ]);
  const object = await cryptoki.Object.create(session, properties);
  let destroyed = false;
  cleanup.defer(async () => {
    if (!destroyed) await object.destroy();
  });
  console.log("Created test object:", { handle: await object.getHandle(), label });

  const filter = new cryptoki.ObjectProperties([
    { type: AttributeType.Class, value: ObjectClass.Data },
    { type: AttributeType.Token, value: true },
    { type: AttributeType.Label, value: label },
  ]);
  const found = await cryptoki.Object.search(session, filter);
  if (found.length !== 1) throw new Error(`Expected exactly one demo object, found ${found.length}`);
  const stored = await found[0].getAttribute(AttributeType.Value);
  if (!Buffer.isBuffer(stored)) throw new TypeError("The demo object's stored value must be a Buffer");
  if (!stored.equals(value)) throw new Error("The demo object's stored value does not match");
  console.log("Found test object:", { handle: await found[0].getHandle(), value: stored.toString("utf8") });

  await object.destroy();
  destroyed = true;
  if ((await cryptoki.Object.search(session, filter)).length !== 0) throw new Error("The demo object is still present after destruction");
  console.log("Deleted test object; search confirms no matching objects remain");

  const keyId = randomBytes(8);
  const keyLabel = `ctypes-rsa-${keyId.toString("hex")}`;
  const publicProperties = new cryptoki.ObjectProperties([
    { type: AttributeType.Token, value: true },
    { type: AttributeType.Private, value: false },
    { type: AttributeType.Id, value: keyId },
    { type: AttributeType.Label, value: keyLabel },
    { type: AttributeType.Verify, value: true },
    { type: AttributeType.ModulusBits, value: 2048n },
    { type: AttributeType.PublicExponent, value: Buffer.from("010001", "hex") },
  ]);
  const privateProperties = new cryptoki.ObjectProperties([
    { type: AttributeType.Token, value: true },
    { type: AttributeType.Private, value: true },
    { type: AttributeType.Id, value: keyId },
    { type: AttributeType.Label, value: keyLabel },
    { type: AttributeType.Sign, value: true },
    { type: AttributeType.Sensitive, value: true },
    { type: AttributeType.Extractable, value: false },
  ]);
  const { publicKey, privateKey } = await new cryptoki.RSA(session).generateKeyPair(publicProperties, privateProperties);
  const remainingKeys = new Set([privateKey, publicKey]);
  for (const key of remainingKeys) {
    cleanup.defer(async () => {
      if (remainingKeys.has(key)) await key.destroy();
    });
  }
  console.log("Generated RSA-2048 test key pair:", { publicHandle: await publicKey.getHandle(), privateHandle: await privateKey.getHandle(), label: keyLabel });

  const message = Buffer.from("node-ctypes RSA test\0binary message");
  const signing = cryptoki.RsaSignMechanism.Sha256RsaPkcs;
  const signature = await privateKey.sign(message, signing, { pin });
  if (signature.length !== 256) throw new Error("RSA-2048 signature must contain 256 bytes");
  await publicKey.verify(message, signature, signing);
  const nodePublicKey = createPublicKey({
    key: { kty: "RSA", n: publicKey.modulus.toString("base64url"), e: publicKey.publicExponent.toString("base64url") },
    format: "jwk",
  });
  if (!verify("sha256", message, nodePublicKey, signature)) throw new Error("Node.js could not verify the card's RSA signature");
  console.log(`RSA-2048 / SHA-256: ${signature.length}-byte signature verified by the token and Node.js`);

  for (const key of remainingKeys) {
    await key.destroy();
    remainingKeys.delete(key);
  }
  const keyFilter = new cryptoki.ObjectProperties([
    { type: AttributeType.Token, value: true },
    { type: AttributeType.Id, value: keyId },
    { type: AttributeType.Label, value: keyLabel },
  ]);
  if ((await cryptoki.Object.search(session, keyFilter)).length !== 0) throw new Error("The demo RSA keys are still present after destruction");
  console.log("Deleted test RSA key pair; search confirms no matching keys remain");
}

main().catch((error: unknown) => {
  console.error(error);
  process.exitCode = 1;
});
