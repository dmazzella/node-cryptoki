import * as ctypes from "node-ctypes";
import { ck } from "./low-level/index.ts";
import type { Native, NativeMemory, NativeTypes } from "./native.ts";
import { hashData, constant, KeyDerivation } from "./constants.ts";
import type { AesParameters, PqcSignParameters } from "./types.ts";
import { bytes, voidPointer } from "./native.ts";

export interface Mechanism {
  value: InstanceType<NativeTypes["CK_MECHANISM"]>;
  owners: unknown[];
}

export type Operation = "Encrypt" | "Decrypt" | "Sign" | "Verify" | "Digest";

export type MechanismBuilder = (native: Native) => Mechanism;

export function mechanism(native: Native, id: bigint, parameter: NativeMemory | null = null, owners: unknown[] = []): Mechanism {
  if (typeof id !== "bigint") throw new TypeError("Unknown mechanism");
  return { value: new native.types.CK_MECHANISM(id, parameter === null ? null : voidPointer(parameter), parameter === null ? 0n : BigInt(ctypes.sizeof(parameter))), owners: [parameter, ...owners] };
}

export function rsaMechanism(native: Native, padding: string, signing: boolean): Mechanism {
  if (typeof padding !== "string") throw new TypeError("RSA padding must be a mechanism string");
  if (padding === "Raw") return mechanism(native, ck.CKM_RSA_X_509);
  if (signing && padding === "ISO9796") return mechanism(native, ck.CKM_RSA_9796);
  if (signing && padding === "X9.31(Raw)") return mechanism(native, ck.CKM_RSA_X9_31);
  if (signing && padding === "X9.31(SHA-1)") return mechanism(native, ck.CKM_SHA1_RSA_X9_31);
  if (!signing && padding === "PKCS1v15") return mechanism(native, ck.CKM_RSA_PKCS);
  const match = /^(PKCS1v15|PSS|OAEP)\((SHA-(?:1|224|256|384|512|3224|3256|3384|3512)|Raw)\)$/.exec(padding);
  if (!match || (signing ? match[1] === "OAEP" : match[1] !== "OAEP")) throw new TypeError(`Unsupported RSA mechanism ${padding}`);
  const hash = hashData.get(match[2] === "Raw" ? "SHA-1" : match[2]);
  if (!hash) throw new TypeError(`Unsupported RSA hash ${match[2]}`);
  const prefix = match[2] === "Raw" ? "RSA" : `${match[2].replace("SHA-", "").length === 4 ? `SHA3_${match[2].slice(-3)}` : match[2].replace("-", "")}_RSA`;
  if (match[1] === "PKCS1v15") return mechanism(native, constant(`CKM_${prefix}_PKCS`));
  if (match[1] === "PSS") return mechanism(native, constant(`CKM_${prefix}_PKCS_PSS`), new native.types.CK_RSA_PKCS_PSS_PARAMS(hash.mechanism, hash.mgf, match[2] === "Raw" ? 0n : BigInt(hash.length)));
  return mechanism(native, ck.CKM_RSA_PKCS_OAEP, new native.types.CK_RSA_PKCS_OAEP_PARAMS(hash.mechanism, hash.mgf, ck.CKZ_DATA_SPECIFIED, null, 0n));
}

export function ecMechanism(native: Native, padding: string): Mechanism {
  if (padding === "Raw") return mechanism(native, ck.CKM_ECDSA);
  if (!hashData.has(padding)) throw new TypeError(`Unsupported ECDSA mechanism ${padding}`);
  const suffix = padding.slice(4);
  return mechanism(native, constant(`CKM_ECDSA_SHA${suffix.length === 4 ? `3_${suffix.slice(1)}` : suffix}`));
}

const VALID_HEDGE_VARIANTS = new Set<bigint>([ck.CKH_HEDGE_PREFERRED, ck.CKH_HEDGE_REQUIRED, ck.CKH_DETERMINISTIC_REQUIRED]);

const PQC_PREHASH_SUFFIXES: Readonly<Record<string, string>> = {
  "SHA-224": "SHA224",
  "SHA-256": "SHA256",
  "SHA-384": "SHA384",
  "SHA-512": "SHA512",
  "SHA-3224": "SHA3_224",
  "SHA-3256": "SHA3_256",
  "SHA-3384": "SHA3_384",
  "SHA-3512": "SHA3_512",
};

function pqcSignatureMechanism(native: Native, family: "ML_DSA" | "SLH_DSA", parameters: string | PqcSignParameters = "Pure"): Mechanism {
  let prehash: string | undefined;
  let context: Buffer | undefined;
  let hedge: bigint | undefined;

  if (typeof parameters === "string") {
    if (parameters !== "Pure") prehash = parameters;
  } else if (parameters && typeof parameters === "object" && !Array.isArray(parameters)) {
    prehash = parameters.prehash;
    context = parameters.context;
    hedge = parameters.hedge;
  } else {
    throw new TypeError(`${family} mechanism must be a string or PqcSignParameters object`);
  }

  let mechId: bigint;
  if (prehash === undefined || prehash === "Pure") {
    mechId = constant(`CKM_${family}`);
  } else {
    const suffix = PQC_PREHASH_SUFFIXES[prehash];
    if (!suffix) throw new TypeError(`Unsupported ${family} pre-hash mechanism ${prehash}`);
    mechId = constant(`CKM_HASH_${family}_${suffix}`);
  }

  if (context === undefined && hedge === undefined) {
    return mechanism(native, mechId);
  }
  const hedgeVariant = hedge ?? ck.CKH_HEDGE_PREFERRED;
  if (typeof hedgeVariant !== "bigint" || !VALID_HEDGE_VARIANTS.has(hedgeVariant)) {
    throw new TypeError(`Unsupported ${family} hedge variant`);
  }
  const ctx = context === undefined ? Buffer.alloc(0) : bytes(context, "context");
  if (ctx.length > 255) {
    throw new RangeError(`${family} context must not exceed 255 bytes`);
  }
  const param = new native.types.CK_SIGN_ADDITIONAL_CONTEXT(
    hedgeVariant,
    ctx.length > 0 ? ctypes.cast(ctx, native.types.CK_BYTE_PTR) : null,
    BigInt(ctx.length),
  );
  return mechanism(native, mechId, param, ctx.length > 0 ? [ctx] : []);
}

export function mldsaMechanism(native: Native, parameters: string | PqcSignParameters = "Pure"): Mechanism {
  return pqcSignatureMechanism(native, "ML_DSA", parameters);
}

export function slhdsaMechanism(native: Native, parameters: string | PqcSignParameters = "Pure"): Mechanism {
  return pqcSignatureMechanism(native, "SLH_DSA", parameters);
}

function integer(value: number, name: string, min: number, max: number): number {
  if (!Number.isSafeInteger(value) || value < min || value > max) throw new RangeError(`${name} must be an integer between ${min} and ${max}`);
  return value;
}

export function aesMechanism(native: Native, parameters: string | AesParameters, multipart = false): Mechanism {
  if (typeof parameters === "string") {
    if (parameters !== "ECB") throw new TypeError("AES modes other than ECB require a parameter object");
    parameters = { mode: parameters };
  }
  if (!parameters || typeof parameters !== "object") throw new TypeError("AES parameters must be an object");
  const mode = parameters.mode;
  const id = { ECB: ck.CKM_AES_ECB, CBC: ck.CKM_AES_CBC, "CBC-PAD": ck.CKM_AES_CBC_PAD, OFB: ck.CKM_AES_OFB, CTR: ck.CKM_AES_CTR, GCM: ck.CKM_AES_GCM, CCM: ck.CKM_AES_CCM }[mode];
  if (id === undefined) throw new TypeError(`Unsupported AES mode ${mode}`);
  if (mode === "ECB") {
    if (Object.keys(parameters).some((key) => key !== "mode")) throw new TypeError("AES-ECB does not accept IV or other parameters");
    return mechanism(native, id);
  }
  if (parameters.mode === "CBC" || parameters.mode === "CBC-PAD" || parameters.mode === "OFB") {
    const iv = bytes(parameters.iv, "IV");
    if (iv.length !== 16) throw new RangeError("AES IV must contain 16 bytes");
    return mechanism(native, id, iv);
  }
  if (parameters.mode === "CTR") {
    const counter = bytes(parameters.counter, "counter");
    if (counter.length !== 16) throw new RangeError("AES counter must contain 16 bytes");
    const param = new native.types.CK_AES_CTR_PARAMS();
    param.ulCounterBits = BigInt(integer(parameters.counterBits, "counterBits", 1, 128));
    for (let i = 0; i < 16; i++) param.cb[i] = counter[i];
    return mechanism(native, id, param);
  }
  if (multipart) throw new TypeError("AES-GCM and AES-CCM are single-part only");
  if (parameters.mode !== "GCM" && parameters.mode !== "CCM") throw new TypeError("Unsupported AES parameters");
  const aad = parameters.aad === undefined ? Buffer.alloc(0) : bytes(parameters.aad, "AAD");
  const iv = bytes(parameters.mode === "GCM" ? parameters.iv : parameters.nonce, parameters.mode === "GCM" ? "IV" : "nonce");
  if (parameters.mode === "GCM") {
    if (iv.length === 0) throw new RangeError("AES-GCM IV must not be empty");
    const bits = integer(parameters.tagBits, "tagBits", 32, 128);
    if (bits % 8) throw new RangeError("AES-GCM tagBits must be a multiple of 8");
    return mechanism(native, id, new native.types.CK_GCM_PARAMS(ctypes.cast(iv, native.types.CK_BYTE_PTR), BigInt(iv.length), BigInt(iv.length * 8), aad.length ? ctypes.cast(aad, native.types.CK_BYTE_PTR) : null, BigInt(aad.length), BigInt(bits)), [
      iv,
      aad,
    ]);
  }
  if (iv.length < 7 || iv.length > 13) throw new RangeError("AES-CCM nonce must contain 7 to 13 bytes");
  const tag = integer(parameters.tagBytes, "tagBytes", 4, 16);
  if (tag % 2) throw new RangeError("AES-CCM tagBytes must be even");
  const length = integer(parameters.dataLength, "dataLength", 0, Number.MAX_SAFE_INTEGER);
  return mechanism(native, id, new native.types.CK_CCM_PARAMS(BigInt(length), ctypes.cast(iv, native.types.CK_BYTE_PTR), BigInt(iv.length), aad.length ? ctypes.cast(aad, native.types.CK_BYTE_PTR) : null, BigInt(aad.length), BigInt(tag)), [iv, aad]);
}

export function wrapMechanism(native: Native, name: string) {
  const aes: Record<string, bigint> = { "AES-KW": ck.CKM_AES_KEY_WRAP, "AES-KEY-WRAP": ck.CKM_AES_KEY_WRAP, "AES-KWP": ck.CKM_AES_KEY_WRAP_KWP, "AES-KEY-WRAP-KWP": ck.CKM_AES_KEY_WRAP_KWP, "AES-KEY-WRAP-PAD": ck.CKM_AES_KEY_WRAP_PAD };
  if (aes[name] !== undefined) return mechanism(native, aes[name]);
  if (name === "RSA-PKCS" || name === "RSA-PKCS1") return mechanism(native, ck.CKM_RSA_PKCS);
  const oaep = /^RSA-OAEP(?:\((SHA(?:3)?-\d+)\))?$/.exec(name);
  if (oaep) return rsaMechanism(native, `OAEP(${(oaep[1] ?? "SHA-1").replace("SHA3-", "SHA-3")})`, false);
  const ecdh = /^ECDH-AES-KEY-WRAP(?:\((128|192|256),(SHA-(?:1|256|384|512))\))?$/.exec(name);
  if (ecdh) {
    const hash = ecdh[2] ?? "SHA-1";
    return mechanism(native, ck.CKM_ECDH_AES_KEY_WRAP, new native.types.CK_ECDH_AES_KEY_WRAP_PARAMS(BigInt(ecdh[1] ?? 128), KeyDerivation[`Sha${hash.slice(4)}Kdf`], 0n, null));
  }
  throw new TypeError(`Unsupported wrapping mechanism ${name}`);
}
