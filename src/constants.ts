import { ck } from "./low-level/index.ts";
import type { NamedValue } from "./types.ts";

export const JSObject = globalThis.Object;

export function constant(name: string): bigint {
  const value = ck[name as keyof typeof ck];
  if (typeof value !== "bigint") throw new TypeError(`Unknown PKCS #11 constant ${name}`);
  return value;
}

function enumeration(prefix: string, aliases: Record<string, bigint> = {}): Readonly<Record<string, bigint>> {
  const entries = JSObject.entries(ck).filter((entry): entry is [string, bigint] => entry[0].startsWith(prefix) && typeof entry[1] === "bigint");
  return JSObject.freeze(
    JSObject.assign(
      JSObject.fromEntries(
        entries.map(([name, value]) => [
          name
            .slice(prefix.length)
            .split("_")
            .map((part) => part[0] + part.slice(1).toLowerCase())
            .join("")
            .replaceAll("Chacha", "ChaCha")
            .replaceAll("Blake2b", prefix === "CKK_" ? "Blake2B" : "Blake2b")
            .replaceAll("X2ratchet", prefix === "CKM_" ? "X2ratchet" : "X2Ratchet"),
          value,
        ]),
      ),
      aliases,
    ),
  );
}

export const UserType = enumeration("CKU_", { SO: ck.CKU_SO });

export const ObjectClass = enumeration("CKO_");

export const AttributeType = enumeration("CKA_", {
  SubPrimeBits: ck.CKA_SUBPRIME_BITS,
  X2RatchetBagSize: ck.CKA_X2RATCHET_BAGSIZE,
  X2RatchetBobs1stMsg: ck.CKA_X2RATCHET_BOBS1STMSG,
  X2RatchetIsAlice: ck.CKA_X2RATCHET_ISALICE,
});

export const KeyType = enumeration("CKK_");

export const MechanismType = enumeration("CKM_");

export const SessionState = enumeration("CKS_", { Undefined: 0x80000000n });

export const Flag = enumeration("CKF_", { None: 0n, EcFP: ck.CKF_EC_F_P });

export const RsaPkcsMgfType = enumeration("CKG_", { MgfUnused: 0n });

export const KeyDerivation = enumeration("CKD_");

export const HardwareFeatureType = enumeration("CKH_");

export const Notification = enumeration("CKN_");

export const PseudoRandom = enumeration("CKP_");

export const CertificateType = enumeration("CKC_");

export const CertificateCategory = JSObject.freeze({ Unspecified: 0n, TokenUser: 1n, Authority: 2n, OtherEntity: 3n });

export const PublicPointEncoding = JSObject.freeze({ Raw: 0n, Der: 1n });

export const HashMechanism: Readonly<Record<string, string>> = JSObject.freeze(JSObject.fromEntries(["1", "224", "256", "384", "512", "3224", "3256", "3384", "3512"].map((bits) => [`Sha${bits}`, `SHA-${bits}`])));

const reverseNamedCache = new WeakMap<object, Map<bigint, string>>();

export function named(value: bigint, values: Readonly<Record<string, bigint>>): NamedValue {
  let reverse = reverseNamedCache.get(values);
  if (!reverse) {
    reverse = new Map<bigint, string>();
    for (const key of JSObject.keys(values)) {
      const v = values[key];
      if (!reverse.has(v)) reverse.set(v, key);
    }
    reverseNamedCache.set(values, reverse);
  }
  return { name: reverse.get(value) ?? "VendorDefined", value };
}

const hashBits = ["1", "224", "256", "384", "512", "3224", "3256", "3384", "3512"];

export const hashData = new Map(
  hashBits.map((bits) => {
    const suffix = bits.startsWith("3") && bits.length === 4 ? `SHA3_${bits.slice(1)}` : `SHA${bits}`;
    return [`SHA-${bits}`, { mechanism: constant(`CKM_${bits === "1" ? "SHA_1" : suffix}`), mgf: constant(`CKG_MGF1_${suffix}`), length: bits === "1" ? 20 : Number(bits.slice(-3)) / 8 }];
  }),
);

export const EcdsaSignMechanism: Readonly<Record<string, string>> = JSObject.freeze({ Ecdsa: "Raw", ...JSObject.fromEntries(hashBits.map((bits) => [`EcdsaSha${bits}`, `SHA-${bits}`])) });

export const EcdhMechanism: Readonly<Record<string, string>> = JSObject.freeze({ Raw: "Raw", ...HashMechanism });

export const RsaSignMechanism: Readonly<Record<string, string>> = JSObject.freeze({
  RsaPkcs: "Raw",
  RsaX931: "X9.31(Raw)",
  Sha1RsaX931: "X9.31(SHA-1)",
  RsaPkcsPss: "PSS(Raw)",
  Rsa9796: "ISO9796",
  ...JSObject.fromEntries(hashBits.map((bits) => [`Sha${bits}RsaPkcs`, `PKCS1v15(SHA-${bits})`])),
  ...JSObject.fromEntries(hashBits.map((bits) => [`Sha${bits}RsaPkcsPss`, `PSS(SHA-${bits})`])),
});

export const RsaCryptMechanism: Readonly<Record<string, string>> = JSObject.freeze({ RsaX509: "Raw", RsaPkcs: "PKCS1v15", ...JSObject.fromEntries(hashBits.map((bits) => [`Sha${bits}RsaPkcsOaep`, `OAEP(SHA-${bits})`])) });

export const AesMechanism = JSObject.freeze({ AesEcb: "ECB", AesCbc: "CBC", AesOfb: "OFB", AesCtr: "CTR", AesGcm: "GCM", AesCcm: "CCM", AesXts: "XTS", AesCbcPad: "CBC-PAD" } as const);

export const WrapKeyMechanism: Readonly<Record<string, string>> = JSObject.freeze({
  AesKw: "AES-KW",
  AesKeyWrap: "AES-KEY-WRAP",
  AesKwp: "AES-KWP",
  AesKeyWrapKwp: "AES-KEY-WRAP-KWP",
  AesKeyWrapPad: "AES-KEY-WRAP-PAD",
  RsaPkcs: "RSA-PKCS",
  RsaPkcs1: "RSA-PKCS1",
  RsaOaep: "RSA-OAEP",
  EcdhAesKeyWrap: "ECDH-AES-KEY-WRAP",
  ...JSObject.fromEntries(hashBits.map((bits) => [`RsaOaepSha${bits}`, `RSA-OAEP(${bits.startsWith("3") && bits.length === 4 ? `SHA3-${bits.slice(1)}` : `SHA-${bits}`})`])),
  ...JSObject.fromEntries([128, 192, 256].flatMap((bits) => ["1", "256", "384", "512"].map((hash) => [`EcdhAesKeyWrap${bits}Sha${hash}`, `ECDH-AES-KEY-WRAP(${bits},SHA-${hash})`]))),
});

export const LoginPolicy = JSObject.freeze({ Auto: 0n, Always: 1n, Never: 2n });
