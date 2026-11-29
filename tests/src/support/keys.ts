import { randomUUID } from "node:crypto";
import { cryptoki, type ObjectProperty, type PropertyValue, type Session } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";

export const uniqueLabel = (prefix: string) => `node-cryptoki-test-${prefix}-${randomUUID()}`;
export const props = (entries: readonly (readonly [bigint, PropertyValue])[]) => new cryptoki.ObjectProperties([...new Map(entries.map(([type, value]) => [type, { type, value }])).values()]);
const attributes = (entries: readonly (readonly [bigint, PropertyValue])[], extra: ObjectProperty[] = []) => props([...entries, ...extra.map(({ type, value }) => [type, value] as const)]);

export function generateAesKey(session: Session, options: { valueLen?: bigint; attributes?: ObjectProperty[] } = {}) {
  return new cryptoki.AES(session).generateKey(
    attributes(
      [
        [ck.CKA_TOKEN, false],
        [ck.CKA_LABEL, uniqueLabel("aes")],
        [ck.CKA_VALUE_LEN, options.valueLen ?? 16n],
        [ck.CKA_ENCRYPT, true],
        [ck.CKA_DECRYPT, true],
      ],
      options.attributes,
    ),
  );
}

export function generateRsaKeyPair(session: Session, options: { public?: ObjectProperty[]; private?: ObjectProperty[] } = {}) {
  return new cryptoki.RSA(session).generateKeyPair(
    attributes([
      [ck.CKA_TOKEN, false],
      [ck.CKA_LABEL, uniqueLabel("rsa-public")],
      [ck.CKA_MODULUS_BITS, 2048n],
      [ck.CKA_PUBLIC_EXPONENT, Buffer.from([1, 0, 1])],
      [ck.CKA_VERIFY, true],
      [ck.CKA_ENCRYPT, true],
    ], options.public),
    attributes([
      [ck.CKA_TOKEN, false],
      [ck.CKA_LABEL, uniqueLabel("rsa-private")],
      [ck.CKA_PRIVATE, true],
      [ck.CKA_SIGN, true],
      [ck.CKA_DECRYPT, true],
      [ck.CKA_SENSITIVE, true],
      [ck.CKA_EXTRACTABLE, false],
    ], options.private),
  );
}

export function generateP256KeyPair(session: Session) {
  return new cryptoki.ECDSA(session).generateKeyPair(
    props([
      [ck.CKA_TOKEN, false],
      [ck.CKA_LABEL, uniqueLabel("ec-public")],
      [ck.CKA_EC_PARAMS, Buffer.from("06082a8648ce3d030107", "hex")],
      [ck.CKA_VERIFY, true],
    ]),
    props([
      [ck.CKA_TOKEN, false],
      [ck.CKA_LABEL, uniqueLabel("ec-private")],
      [ck.CKA_SIGN, true],
      [ck.CKA_DERIVE, true],
      [ck.CKA_PRIVATE, true],
      [ck.CKA_SENSITIVE, true],
      [ck.CKA_EXTRACTABLE, false],
    ]),
  );
}
