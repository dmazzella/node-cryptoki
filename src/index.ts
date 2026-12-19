import {
  JSObject,
  LoginPolicy,
  AttributeType,
  CertificateType,
  CertificateCategory,
  SessionState,
  PublicPointEncoding,
  Flag,
  RsaPkcsMgfType,
  HardwareFeatureType,
  KeyDerivation,
  KeyType,
  MechanismType,
  Notification,
  ObjectClass,
  PseudoRandom,
  UserType,
  RsaSignMechanism,
  RsaCryptMechanism,
  EcdsaSignMechanism,
  HashMechanism,
  AesMechanism,
  WrapKeyMechanism,
  EcdhMechanism,
  MlDsaParameterSet,
  SlhDsaParameterSet,
  HedgeType,
  MlDsaSignMechanism,
  SlhDsaSignMechanism,
} from "./constants.ts";
import { Module, Slot, Session } from "./runtime.ts";
import { ObjectProperties, Object, Certificate, Random, Hash, AES, AesKey, RSA, RsaPublicKey, RsaPrivateKey, ECDSA, EcdsaPublicKey, EcdsaPrivateKey, MLDSA, MlDsaPublicKey, MlDsaPrivateKey, SLHDSA, SlhDsaPublicKey, SlhDsaPrivateKey, ECDH, Utils } from "./objects.ts";
import { URI } from "./uri.ts";
export type {
  InterfaceVersion,
  Pin,
  Version,
  NamedValue,
  Flags,
  ModuleInfo,
  SlotInfo,
  TokenInfo,
  SessionInfo,
  MechanismInfo,
  ModuleOptions,
  Authentication,
  AesMultipartParameters,
  AesParameters,
  PqcSignParameters,
  AttributeValue,
  Pkcs11Object,
  PropertyValue,
  ObjectProperty,
  CreationDetails,
  CreationError,
  UriAttributes,
  UriResolveOptions,
  UriResolution,
} from "./types.ts";
export {
  UserType,
  ObjectClass,
  AttributeType,
  KeyType,
  MechanismType,
  SessionState,
  Flag,
  RsaPkcsMgfType,
  KeyDerivation,
  HardwareFeatureType,
  Notification,
  PseudoRandom,
  CertificateType,
  CertificateCategory,
  PublicPointEncoding,
  HashMechanism,
  EcdsaSignMechanism,
  EcdhMechanism,
  RsaSignMechanism,
  RsaCryptMechanism,
  AesMechanism,
  WrapKeyMechanism,
  MlDsaParameterSet,
  SlhDsaParameterSet,
  HedgeType,
  MlDsaSignMechanism,
  SlhDsaSignMechanism,
  LoginPolicy,
} from "./constants.ts";
export { Module, Slot, Session, Delay } from "./runtime.ts";
export {
  ObjectProperties,
  Object,
  Certificate,
  Random,
  Utils,
  AesKey,
  RsaPublicKey,
  RsaPrivateKey,
  EcdsaPublicKey,
  EcdsaPrivateKey,
  MlDsaPublicKey,
  MlDsaPrivateKey,
  SlhDsaPublicKey,
  SlhDsaPrivateKey,
  AES,
  RSA,
  ECDSA,
  MLDSA,
  SLHDSA,
  ECDH,
  Hash,
  AesEncrypt,
  AesDecrypt,
  RsaSign,
  RsaVerify,
  RsaEncrypt,
  RsaDecrypt,
  EcdsaSign,
  EcdsaVerify,
} from "./objects.ts";
export { URI } from "./uri.ts";

export const cryptoki = JSObject.freeze({
  Module,
  Slot,
  Session,
  ObjectProperties,
  Object,
  Certificate,
  Random,
  Hash,
  AES,
  AesKey,
  RSA,
  RsaPublicKey,
  RsaPrivateKey,
  ECDSA,
  EcdsaPublicKey,
  EcdsaPrivateKey,
  MLDSA,
  MlDsaPublicKey,
  MlDsaPrivateKey,
  SLHDSA,
  SlhDsaPublicKey,
  SlhDsaPrivateKey,
  ECDH,
  Utils,
  URI,
  LoginPolicy,
  AttributeType,
  CertificateType,
  CertificateCategory,
  SessionState,
  PublicPointEncoding,
  Flag,
  RsaPkcsMgfType,
  HardwareFeatureType,
  KeyDerivation,
  KeyType,
  MechanismType,
  Notification,
  ObjectClass,
  PseudoRandom,
  UserType,
  RsaSignMechanism,
  RsaCryptMechanism,
  EcdsaSignMechanism,
  HashMechanism,
  AesMechanism,
  WrapKeyMechanism,
  EcdhMechanism,
  MlDsaParameterSet,
  SlhDsaParameterSet,
  HedgeType,
  MlDsaSignMechanism,
  SlhDsaSignMechanism,
  version: "0.2.0",
});

export const version = "0.2.0";

export declare namespace cryptoki {
  type Module = InstanceType<typeof cryptoki.Module>;
  type Slot = InstanceType<typeof cryptoki.Slot>;
  type Session = InstanceType<typeof cryptoki.Session>;
  type ObjectProperties = InstanceType<typeof cryptoki.ObjectProperties>;
  type Object = InstanceType<typeof cryptoki.Object>;
  type Certificate = import("./objects.ts").Certificate;
  type Random = InstanceType<typeof cryptoki.Random>;
  type Hash = InstanceType<typeof cryptoki.Hash>;
  type AES = InstanceType<typeof cryptoki.AES>;
  type AesKey = import("./objects.ts").AesKey;
  type RSA = InstanceType<typeof cryptoki.RSA>;
  type RsaPublicKey = import("./objects.ts").RsaPublicKey;
  type RsaPrivateKey = import("./objects.ts").RsaPrivateKey;
  type ECDSA = InstanceType<typeof cryptoki.ECDSA>;
  type EcdsaPublicKey = import("./objects.ts").EcdsaPublicKey;
  type EcdsaPrivateKey = import("./objects.ts").EcdsaPrivateKey;
  type MLDSA = InstanceType<typeof cryptoki.MLDSA>;
  type MlDsaPublicKey = import("./objects.ts").MlDsaPublicKey;
  type MlDsaPrivateKey = import("./objects.ts").MlDsaPrivateKey;
  type SLHDSA = InstanceType<typeof cryptoki.SLHDSA>;
  type SlhDsaPublicKey = import("./objects.ts").SlhDsaPublicKey;
  type SlhDsaPrivateKey = import("./objects.ts").SlhDsaPrivateKey;
  type ECDH = InstanceType<typeof cryptoki.ECDH>;
  type Utils = InstanceType<typeof cryptoki.Utils>;
  type URI = InstanceType<typeof cryptoki.URI>;
  type Pkcs11Object = import("./types.ts").Pkcs11Object;
  type AttributeValue = import("./types.ts").AttributeValue;
}
