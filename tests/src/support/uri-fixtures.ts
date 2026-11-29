import { cryptoki, type Session, type UriResolveOptions } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { openTestSession, props, uniqueLabel } from "./index.ts";

export type UriTestSession = Awaited<ReturnType<typeof openTestSession>>;

export async function createUriKeyPair(session: Session, options: { survivesLogout?: boolean } = {}) {
  const label = uniqueLabel("uri");
  const id = Buffer.concat([Buffer.from([1, 0xab, 0xff]), Buffer.from(label)]);
  const pair = await new cryptoki.RSA(session).generateKeyPair(
    props([
      [ck.CKA_CLASS, ck.CKO_PUBLIC_KEY],
      [ck.CKA_TOKEN, false],
      [ck.CKA_PRIVATE, false],
      [ck.CKA_LABEL, label],
      [ck.CKA_ID, id],
      [ck.CKA_MODULUS_BITS, 2048n],
      [ck.CKA_PUBLIC_EXPONENT, Buffer.from([1, 0, 1])],
      [ck.CKA_VERIFY, true],
      [ck.CKA_ENCRYPT, true],
    ]),
    props([
      [ck.CKA_CLASS, ck.CKO_PRIVATE_KEY],
      [ck.CKA_TOKEN, false],
      [ck.CKA_LABEL, label],
      [ck.CKA_ID, id],
      [ck.CKA_PRIVATE, !options.survivesLogout],
      [ck.CKA_SIGN, true],
      [ck.CKA_DECRYPT, true],
    ]),
  );
  return { ...pair, label, id };
}

export const percentEncoded = (bytes: Buffer) => [...bytes].map((byte) => `%${byte.toString(16).padStart(2, "0")}`).join("");

export const resolveUri = (test: UriTestSession, path: string, options: UriResolveOptions = {}, query = "") =>
  new cryptoki.URI(`pkcs11:token=${encodeURIComponent(test.config.tokenLabel)};${path}${query ? `?${query}` : ""}`).resolve({ module: test.module, ...options });

export const isUserState = (state: bigint) => state === ck.CKS_RO_USER_FUNCTIONS || state === ck.CKS_RW_USER_FUNCTIONS;

export const URI_CERTIFICATE = Buffer.from(
  [
    "MIIBqDCCAU+gAwIBAgIUNOFvdeHREsu4Dw1JZtK5Bq2tcSowCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwwebm9kZS1jcnlwdG9raSB0",
    "ZXN0IGNlcnRpZmljYXRlMCAXDTI2MDkyNTEwMTMzOVoYDzIxMjYwOTAxMTAxMzM5WjApMScwJQYDVQQDDB5ub2RlLWNyeXB0b2tp",
    "IHRlc3QgY2VydGlmaWNhdGUwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARdGyYVQF1e3zmOww1jXKV1WuXU6TfpfNyLI08d74Vd",
    "VcUwsZWz3/SXBOGtplFCyHqQ5nBc17HNQkjT2PtU8fuqo1MwUTAdBgNVHQ4EFgQUVsG46J9X5JnXyANYMRGdI4xM4WgwHwYDVR0j",
    "BBgwFoAUVsG46J9X5JnXyANYMRGdI4xM4WgwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiAZ88/kp5R98HJZ5qnr",
    "HDdsvp7Usbu1ROKcIeMUCso/pQIgafmy+zPcAlUa0E57qmqigLI7ywIEWuZUjpfIIBTH1xc=",
  ].join(""),
  "base64",
);

export const createUriCertificate = (session: Session, label: string) =>
  cryptoki.Object.create(
    session,
    props([
      [ck.CKA_CLASS, ck.CKO_CERTIFICATE],
      [ck.CKA_CERTIFICATE_TYPE, ck.CKC_X_509],
      [ck.CKA_TOKEN, false],
      [ck.CKA_LABEL, label],
      [ck.CKA_ID, Buffer.from(label)],
      [ck.CKA_SUBJECT, Buffer.from("MCkxJzAlBgNVBAMMHm5vZGUtY3J5cHRva2kgdGVzdCBjZXJ0aWZpY2F0ZQ==", "base64")],
      [ck.CKA_VALUE, URI_CERTIFICATE],
    ]),
  );
