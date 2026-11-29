import * as ctypes from "node-ctypes";
import {
  cryptoki,
  Module,
  Object as TokenObject,
  RsaDecrypt,
  type RsaSign,
  type EcdsaSign,
  type AesEncrypt,
  type AesDecrypt,
  type RsaEncrypt,
  type RsaVerify,
  type EcdsaVerify,
  type AesMultipartParameters,
  type InterfaceVersion,
  type ObjectProperties,
} from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";

declare const session: cryptoki.Session;
declare const properties: ObjectProperties;
declare const module: Module;
declare const object: cryptoki.Object;
const types: ck.CryptokiTypes = ck.createTypes({ packing: null });
const version = new types.CK_VERSION({ major: 3, minor: 2 });
const info = new types.CK_INFO({ cryptokiVersion: version, flags: 0n });
const major: number = info.cryptokiVersion.major;
const flags: bigint = info.flags;
info.flags = new types.CK_ULONG(7n);
const aliased: bigint = types.CK_INFO.from_buffer(info).flags;
const table: InstanceType<typeof types.CK_FUNCTION_LIST> = new types.CK_FUNCTION_LIST();
const pointer: ctypes.PointerInstance<typeof types.CK_FUNCTION_LIST> = types.CK_FUNCTION_LIST_PTR.create();
const pointerFactory: ctypes.PointerTypeDef<typeof types.CK_FUNCTION_LIST_PTR> = types.CK_FUNCTION_LIST_PTR_PTR;
declare const raw: ck.Cryptoki;
const rv: Promise<bigint> = raw.C_GetInfo.callAsync(ctypes.byref(info));
const createFunction: ck.CryptokiFunction<"C_CreateObject"> = raw.C_CreateObject;
const selected: Exclude<InterfaceVersion, "auto"> = module.version;
const created: Promise<cryptoki.Pkcs11Object> = TokenObject.create(session, properties);
const typedCreated: Promise<cryptoki.AesKey> = TokenObject.create<cryptoki.AesKey>(session, properties);
const typedFound: Promise<cryptoki.RsaPrivateKey[]> = TokenObject.search<cryptoki.RsaPrivateKey>(session, properties);
const adopted: Promise<cryptoki.Pkcs11Object> = TokenObject.fromHandle(session, 1n);
const typedAdopted: Promise<cryptoki.RsaPublicKey> = TokenObject.fromHandle<cryptoki.RsaPublicKey>(session, 1n);
const classified: Promise<cryptoki.Pkcs11Object> = object.classify();
const typedClassified: Promise<cryptoki.Certificate> = object.classify<cryptoki.Certificate>();
declare const key: cryptoki.AesKey;
const unwrapped: Promise<cryptoki.Pkcs11Object> = key.unwrapKey(Buffer.alloc(24), properties);
const typedUnwrapped: Promise<cryptoki.AesKey> = key.unwrapKey<cryptoki.AesKey>(Buffer.alloc(24), properties, "AES-KW");
const derived: Promise<cryptoki.Pkcs11Object> = new cryptoki.ECDH(session).deriveKey(object, Buffer.alloc(65), properties);
const typedDerived: Promise<cryptoki.AesKey> = new cryptoki.ECDH(session).deriveKey<cryptoki.AesKey>(object, Buffer.alloc(65), properties, "Raw", false, cryptoki.PublicPointEncoding.Raw);
async function createdKey() {
  const result = await created;
  if (result instanceof cryptoki.AesKey) {
    const encrypted: Buffer = await result.encrypt(Buffer.from("message"), "ECB");
  }
  // @ts-expect-error Creation does not statically guarantee an AES key.
  const key: cryptoki.AesKey = result;
}
const found: Promise<cryptoki.Pkcs11Object[]> = TokenObject.search(session, properties);
async function searchedKeys() {
  const objects = await found;
  for (const result of objects) {
    if (result instanceof cryptoki.RsaPrivateKey) {
      const signature: Buffer = await result.sign(Buffer.from("message"), "PKCS1v15(SHA-256)");
    }
  }
  // @ts-expect-error Search results are not statically guaranteed to be RSA private keys.
  const keys: cryptoki.RsaPrivateKey[] = objects;
}
const bool: Promise<boolean> = object.getAttribute<boolean>(ck.CKA_TOKEN);
const text: Promise<string> = object.getAttribute<string>(ck.CKA_LABEL);
const integer: Promise<bigint> = object.getAttribute<bigint>(ck.CKA_CLASS);
const bytes: Promise<Buffer> = object.getAttribute<Buffer>(ck.CKA_VALUE);
const integers: Promise<bigint[]> = object.getAttribute<bigint[]>(ck.CKA_ALLOWED_MECHANISMS);
const absent: Promise<null> = object.getAttribute<null>(ck.CKA_VALUE);
const attribute: Promise<cryptoki.AttributeValue> = object.getAttribute(ck.CKA_LABEL);
const digest: Promise<Buffer<ArrayBuffer>> = new cryptoki.Hash(session, "SHA-256").final();
const uri = new cryptoki.URI("pkcs11:type=private");
// @ts-expect-error Structure getters retain primitive types.
const badMajor: string = version.major;
// @ts-expect-error Native ULONG fields are not strings.
info.flags = "invalid";
// @ts-expect-error Named structure arguments reject unknown fields.
new types.CK_VERSION({ unknownField: 1 });
// @ts-expect-error Positional version arguments are numeric.
new types.CK_VERSION("3", "2");
// @ts-expect-error Function pointers retain their native arguments.
raw.C_GetInfo.callAsync();
// @ts-expect-error No permissive C_* method index.
raw.C_Imaginary.callAsync();
// @ts-expect-error Slot handles are not strings.
raw.C_GetTokenInfo.callAsync("1", null);
// @ts-expect-error Creation determines the runtime class without a constructor argument.
TokenObject.create(session, properties, cryptoki.AesKey);
// @ts-expect-error Creation generic must be an object wrapper.
TokenObject.create<Buffer>(session, properties);
// @ts-expect-error Search determines the runtime class without a constructor argument.
TokenObject.search(session, properties, cryptoki.RsaPrivateKey);
// @ts-expect-error Search generic must be an object wrapper.
TokenObject.search<string>(session, properties);
// @ts-expect-error Handle classification no longer accepts a runtime constructor.
TokenObject.fromHandle(session, 1n, cryptoki.AesKey);
// @ts-expect-error Classification takes no runtime arguments.
object.classify(cryptoki.AesKey);
// @ts-expect-error The third unwrap argument is the mechanism, not a constructor.
key.unwrapKey(Buffer.alloc(24), properties, cryptoki.AesKey);
// @ts-expect-error The fourth derive argument is the KDF, not a constructor.
new cryptoki.ECDH(session).deriveKey(object, Buffer.alloc(65), properties, cryptoki.AesKey);
// @ts-expect-error Attribute reads no longer accept a runtime descriptor.
object.getAttribute(ck.CKA_LABEL, "string");
// @ts-expect-error Attribute generic must be a decoded attribute value.
object.getAttribute<Date>(ck.CKA_LABEL);
// @ts-expect-error Only supported Cryptoki versions are accepted.
const badVersion: InterfaceVersion = "4.0";

declare const aesMode: string;
key.encrypt(Buffer.alloc(16), aesMode);
key.decrypt(Buffer.alloc(16), aesMode);
key.createEncrypt(aesMode);
key.createDecrypt(aesMode);
const multipartParameters: AesMultipartParameters = { mode: "CBC", iv: Buffer.alloc(16) };
key.createEncrypt(multipartParameters);
key.createDecrypt(multipartParameters);
// @ts-expect-error GCM is a one-shot operation.
key.createEncrypt({ mode: "GCM", iv: Buffer.alloc(12), tagBits: 128 });
// @ts-expect-error CCM is a one-shot operation.
key.createDecrypt({ mode: "CCM", nonce: Buffer.alloc(12), tagBytes: 16, dataLength: 16 });
declare const hash: cryptoki.Hash;
declare const rsaSign: RsaSign;
declare const rsaDecrypt: RsaDecrypt;
declare const ecSign: EcdsaSign;
declare const aesEncrypt: AesEncrypt;
declare const aesDecrypt: AesDecrypt;
declare const rsaEncrypt: RsaEncrypt;
declare const rsaVerify: RsaVerify;
declare const ecVerify: EcdsaVerify;
const voidUpdates: Promise<void>[] = [hash.update(Buffer.alloc(1)), rsaSign.update(Buffer.alloc(1)), rsaDecrypt.update(Buffer.alloc(1)), ecSign.update(Buffer.alloc(1))];
const booleanUpdates: Promise<boolean>[] = [aesEncrypt.update(Buffer.alloc(1)), aesDecrypt.update(Buffer.alloc(1)), rsaEncrypt.update(Buffer.alloc(1)), rsaVerify.update(Buffer.alloc(1)), ecVerify.update(Buffer.alloc(1))];
// @ts-expect-error Specialized wrappers are created through classification or generators.
new cryptoki.AesKey(session, 1n);
// @ts-expect-error Certificate construction is internal.
new cryptoki.Certificate(session, 1n);
// @ts-expect-error RSA public key construction is internal.
new cryptoki.RsaPublicKey(session, 1n);
// @ts-expect-error RSA private key construction is internal.
new cryptoki.RsaPrivateKey(session, 1n);
// @ts-expect-error EC public key construction is internal.
new cryptoki.EcdsaPublicKey(session, 1n);
// @ts-expect-error EC private key construction is internal.
new cryptoki.EcdsaPrivateKey(session, 1n);
// @ts-expect-error RSA decryption wrapper construction is internal.
new RsaDecrypt();
// @ts-expect-error Multipart implementation helpers are not public API.
hash.finishOutput();
// @ts-expect-error Specialized keys do not expose generic reclassification.
key.classify();
// @ts-expect-error Specialized keys do not expose generic mutation.
key.setAttribute(ck.CKA_LABEL, "label");
// @ts-expect-error AES keys do not expose asymmetric-key cached properties.
key.label;
declare const rsaPublic: cryptoki.RsaPublicKey;
declare const ecPublic: cryptoki.EcdsaPublicKey;
// @ts-expect-error Public keys do not unwrap keys.
rsaPublic.unwrapKey(Buffer.alloc(24), properties);
// @ts-expect-error Public keys do not unwrap keys.
ecPublic.unwrapKey(Buffer.alloc(24), properties);
const specializedAttribute: Promise<cryptoki.AttributeValue> = key.getAttribute(ck.CKA_VALUE);
// @ts-expect-error Specialized attributes return the automatically decoded union.
key.getAttribute<Buffer>(ck.CKA_VALUE);
