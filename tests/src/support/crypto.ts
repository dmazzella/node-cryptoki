import { createPrivateKey, createPublicKey } from "node:crypto";
import { cryptoki, type ObjectProperty, type Session } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { props, uniqueLabel } from "./keys.ts";

export const toNodeRsaPublicKey = (modulus: Buffer, exponent: Buffer = Buffer.from([1, 0, 1])) =>
  createPublicKey({ format: "jwk", key: { kty: "RSA", n: modulus.toString("base64url"), e: exponent.toString("base64url") } });

export const rawEcPoint = (point: Buffer) => point[0] === 4 && point[1] === point.length - 2 ? point.subarray(2) : point;
export const derEcPoint = (point: Buffer) => Buffer.concat([Buffer.from([4, point.length]), point]);
export const toNodeP256PublicKey = (point: Buffer) =>
  createPublicKey({ format: "der", type: "spki", key: Buffer.concat([Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex"), rawEcPoint(point)]) });

// Public test fixture, never a deployment credential.
const rsaFixture = {
  n: 0x00ab4b501fdb0e638eb9d30e7eb3824c37bf6cb6845b379cd045b1bc5c9aa49bda8671c4f5ccd0e13433a4ccce803bcc408aae6e74a47de805432d62ad5d0d1d957e238415a33fafb70964a6590c0d366f8fa33541f2fc97757e97f395d4b0888468187fb83df751ad7881e3c0e43490301e7f762554a18f01887f9e4dd4208ca19e84b6a4dd37567df515b98438344369cf7b80349c00d0bf89bf8ec002b7e9c39166ddbd10dc290035f83b514b9d0104188c303ebc28609f1d2d5fef3b031a69794e64dd3f1ce906339c6fdf5e8a7b15bc318d349ab1fa7890af1129ddb5e1dc586554bb38af77eba37dcc55784d622ba3ea6069d514259f3a323e76cc5df47fn,
  e: 0x010001n,
  d: 0x14fff22e3d9a497d4d6dc108aa742e68e5386c35d4c300200e73483ee81c8718e6c39adc7184281fd0b702fecbfcc8c11edf5c9e432e465c22ccb51cc0dc2344d9067ca2747591d2b43d992130978c15683c1f82dac9b9bdc74bd4aa893d2d376255a28ed155f936f59fa2eeda6b5143fcf12e684c345446615817edbdb451d9290e7244a6f38ad62e28a993ec0caa32716f0272fbb42cd553866ee82eb6d0d9c28dda77e75c31191b2fe6c30080b36a8453aa0b2b875edcec900761f67f2af980fb223998838cdb8f98aad4254b1f66ce3ba7b09c0fab8f4d4c287c7eea21160f07ed920734d96d0fcfa2491005913da300ce1ed4da226d35ca571e1da55be1n,
  p: 0x00e0eb291119d1c285f667eea9373de71e9ee810306a429c3a92ebb9b9020a6e3cf93b9de342340769adc6b4029d36a66b7ff85c1fefe50262a067e73e2cfd50de461c4a1d86dabfada646e6ea5615dc4178de8e9bb17c8deb3781ccf352ba0163fe3cece8049842dcc91101155844d57088a47b16b3055d4b4d9e89e443b54fa1n,
  q: 0x00c2f71b71379c018d92ecb292d0a3d41c0b7d47e6cfe762e949bdd95f771c68fab469595117200c228f1b7f47f327200aa806691d7515f7a530b3706030fcd5b5b4c2b4d02b4f42d92ece74b6e5a72e1e159631f7a165bd63700a1cebec82e5012a9a7459315ab84974f7deffc0be8235b0a9a340d843db52a89cca046f27501fn,
  dp: 0x4b7296f40595378b787ca4b25eb58531e05c3812059312951373bf7930160fa4a4763b2060b4d347bfe347bf18bd9c55b337bcaf79e978435d4b7d667df0fb8f943529277e7522973d8fcb26107a84c7f1a3b672c3b6e46462da47c5d79a4d9d1d4b92acc1ddd18ffe6295da7321a3f77bdeb0eb8c61e049c25fcc21a614cc01n,
  dq: 0x7582d552872f0bac964afe530958458765d16c1e0d5facb969cdf90fd64e14644f8b53df516dea8285f90fdd810c2afee14983dfd26b9c293fd257c052a681f5146f6ae631c483493e32081d190c8bfa6c0e6c2d92652d229b2c2d4471f86f2925d194a111e3594245330580e75eac42ca296511b78826d08a7a7e34effe2507n,
  qi: 0x0091f06e071d4c1d7bc0d8ff194b8cb5891902962eecc607048232b9c39c5c23d2ae11c2cf17c044ba3d11b05c050d65444de961b33f580498975e431d83b38856e9eaa5503b846bd698a4e385f80328513d8876abad0ba38ffd9b72d7238c1c429b00f83f9d15a9452e00ff37e6599101a8a0fb1db745cbd1450bcb514728509dn,
};
export const fixedRsaPrivateKey = () => createPrivateKey({
  format: "jwk",
  key: { kty: "RSA", ...Object.fromEntries(Object.entries(rsaFixture).map(([name, value]) => [name, Buffer.from(value.toString(16).padStart(Math.ceil(value.toString(16).length / 2) * 2, "0"), "hex").toString("base64url")])) },
});

export function rsaKeyPair(session: Session, options: { label?: string; public?: ObjectProperty[]; private?: ObjectProperty[] } = {}) {
  const label = options.label ?? uniqueLabel("rsa-test");
  return new cryptoki.RSA(session).generateKeyPair(
    props([
      [ck.CKA_TOKEN, false], [ck.CKA_LABEL, label], [ck.CKA_MODULUS_BITS, 2048n],
      [ck.CKA_PUBLIC_EXPONENT, Buffer.from([1, 0, 1])], [ck.CKA_VERIFY, true], [ck.CKA_ENCRYPT, true],
      ...(options.public ?? []).map(({ type, value }) => [type, value] as const),
    ]),
    props([
      [ck.CKA_TOKEN, false], [ck.CKA_LABEL, label], [ck.CKA_PRIVATE, true],
      [ck.CKA_SIGN, true], [ck.CKA_DECRYPT, true],
      ...(options.private ?? []).map(({ type, value }) => [type, value] as const),
    ]),
  );
}

export function p256KeyPair(session: Session, options: { public?: ObjectProperty[]; private?: ObjectProperty[] } = {}) {
  return new cryptoki.ECDSA(session).generateKeyPair(
    props([
      [ck.CKA_TOKEN, false], [ck.CKA_EC_PARAMS, Buffer.from("06082a8648ce3d030107", "hex")],
      [ck.CKA_VERIFY, true], ...(options.public ?? []).map(({ type, value }) => [type, value] as const),
    ]),
    props([
      [ck.CKA_TOKEN, false], [ck.CKA_PRIVATE, true], [ck.CKA_SENSITIVE, true],
      [ck.CKA_SIGN, true], [ck.CKA_DERIVE, true],
      ...(options.private ?? []).map(({ type, value }) => [type, value] as const),
    ]),
  );
}
