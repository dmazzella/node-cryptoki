import { createPublicKey } from "node:crypto";
import type { TestContext } from "node:test";
import { cryptoki as p, type ObjectProperty, type Session } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { props, uniqueLabel } from "./keys.ts";
import { testConfig } from "./config.ts";

export function isolatedMutation(t: TestContext, reason: string): boolean {
  if (testConfig().provider === "softhsm" || testConfig().allowDestructive) return false;
  t.skip(`${reason}; requires isolated SoftHSM or PKCS11_ALLOW_DESTRUCTIVE=1`);
  return true;
}

export function rsa(session: Session, options: { label?: string; private?: ObjectProperty[] } = {}) {
  const label = options.label ?? uniqueLabel("rsa-object");
  return new p.RSA(session).generateKeyPair(
    props([
      [ck.CKA_TOKEN, false],
      [ck.CKA_LABEL, label],
      [ck.CKA_MODULUS_BITS, 2048n],
      [ck.CKA_PUBLIC_EXPONENT, Buffer.from([1, 0, 1])],
      [ck.CKA_VERIFY, true],
      [ck.CKA_ENCRYPT, true],
    ]),
    props([
      [ck.CKA_TOKEN, false],
      [ck.CKA_LABEL, label],
      [ck.CKA_PRIVATE, true],
      [ck.CKA_SIGN, true],
      [ck.CKA_DECRYPT, true],
      [ck.CKA_SENSITIVE, false],
      [ck.CKA_EXTRACTABLE, true],
      ...(options.private ?? []).map(({ type, value }) => [type, value] as const),
    ]),
  );
}

export function ec(session: Session, options: { label?: string; alwaysAuthenticate?: boolean } = {}) {
  const label = options.label ?? uniqueLabel("ec-object");
  return new p.ECDSA(session).generateKeyPair(
    props([
      [ck.CKA_TOKEN, false],
      [ck.CKA_LABEL, label],
      [ck.CKA_EC_PARAMS, Buffer.from("06082a8648ce3d030107", "hex")],
      [ck.CKA_VERIFY, true],
    ]),
    props([
      [ck.CKA_TOKEN, false],
      [ck.CKA_LABEL, label],
      [ck.CKA_PRIVATE, true],
      [ck.CKA_SIGN, true],
      [ck.CKA_ALWAYS_AUTHENTICATE, options.alwaysAuthenticate ?? false],
    ]),
  );
}

export const nodeRsa = (modulus: Buffer) => createPublicKey({ key: { kty: "RSA", n: modulus.toString("base64url"), e: "AQAB" }, format: "jwk" });
export const nodeEc = (point: Buffer) => {
  // CKA_EC_POINT is a DER OCTET STRING, whereas a JWK contains the coordinates.
  const raw = point.length === 67 && point[0] === 4 && point[1] === 65 ? point.subarray(2) : point;
  return createPublicKey({ key: { kty: "EC", crv: "P-256", x: raw.subarray(1, 33).toString("base64url"), y: raw.subarray(33, 65).toString("base64url") }, format: "jwk" });
};

export const TEST_CERTIFICATE = Buffer.from(
  "MIIBqDCCAU+gAwIBAgIUNOFvdeHREsu4Dw1JZtK5Bq2tcSowCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwwebm9kZS1jcnlwdG9raSB0" +
    "ZXN0IGNlcnRpZmljYXRlMCAXDTI2MDkyNTEwMTMzOVoYDzIxMjYwOTAxMTAxMzM5WjApMScwJQYDVQQDDB5ub2RlLWNyeXB0b2tp" +
    "IHRlc3QgY2VydGlmaWNhdGUwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARdGyYVQF1e3zmOww1jXKV1WuXU6TfpfNyLI08d74Vd" +
    "VcUwsZWz3/SXBOGtplFCyHqQ5nBc17HNQkjT2PtU8fuqo1MwUTAdBgNVHQ4EFgQUVsG46J9X5JnXyANYMRGdI4xM4WgwHwYDVR0j" +
    "BBgwFoAUVsG46J9X5JnXyANYMRGdI4xM4WgwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiAZ88/kp5R98HJZ5qnr" +
    "HDdsvp7Usbu1ROKcIeMUCso/pQIgafmy+zPcAlUa0E57qmqigLI7ywIEWuZUjpfIIBTH1xc=",
  "base64",
);

export function certificate(session: Session, label: string, id: Buffer) {
  return p.Object.create(
    session,
    props([
      [ck.CKA_CLASS, ck.CKO_CERTIFICATE],
      [ck.CKA_CERTIFICATE_TYPE, ck.CKC_X_509],
      [ck.CKA_TOKEN, false],
      [ck.CKA_LABEL, label],
      [ck.CKA_ID, id],
      [ck.CKA_SUBJECT, Buffer.from("MCkxJzAlBgNVBAMMHm5vZGUtY3J5cHRva2kgdGVzdCBjZXJ0aWZpY2F0ZQ==", "base64")],
      [ck.CKA_VALUE, TEST_CERTIFICATE],
    ]),
  );
}
