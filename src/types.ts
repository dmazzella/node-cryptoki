import type { ck } from "./low-level/index.ts";
import type { Object, Certificate, AesKey, RsaPublicKey, RsaPrivateKey, EcdsaPublicKey, EcdsaPrivateKey, MlDsaPublicKey, MlDsaPrivateKey, SlhDsaPublicKey, SlhDsaPrivateKey } from "./objects.ts";
import type { Session, Module, Slot } from "./runtime.ts";

export type InterfaceVersion = "auto" | ck.CryptokiVersion;

export type Pin = string | Buffer | null;

export interface Version {
  major: number;
  minor: number;
}

export interface NamedValue {
  name: string;
  value: bigint;
}

export interface Flags extends NamedValue {
  names: string[];
}

export interface ModuleInfo {
  cryptokiVersion: Version;
  manufacturerID: string;
  flags: Flags;
  libraryDescription: string;
  libraryVersion: Version;
}

export interface SlotInfo {
  slotDescription: string;
  manufacturerID: string;
  flags: Flags;
  hardwareVersion: Version;
  firmwareVersion: Version;
}

export interface TokenInfo {
  label: string;
  manufacturerID: string;
  model: string;
  serialNumber: string;
  flags: Flags;
  ulMaxSessionCount: bigint | null;
  ulSessionCount: bigint | null;
  ulMaxRwSessionCount: bigint | null;
  ulRwSessionCount: bigint | null;
  ulMaxPinLen: bigint | null;
  ulMinPinLen: bigint | null;
  ulMaxPinLength: bigint | null;
  ulMinPinLength: bigint | null;
  ulTotalPublicMemory: bigint | null;
  ulFreePublicMemory: bigint | null;
  ulTotalPrivateMemory: bigint | null;
  ulFreePrivateMemory: bigint | null;
  hardwareVersion: Version;
  firmwareVersion: Version;
  utcTime: string;
}

export interface SessionInfo {
  slotID: bigint;
  slotId: bigint;
  state: NamedValue;
  flags: Flags;
  ulDeviceError: bigint | null;
}

export interface MechanismInfo {
  ulMinKeySize: bigint | null;
  ulMaxKeySize: bigint | null;
  minKeySize: bigint | null;
  maxKeySize: bigint | null;
  flags: Flags;
}

export interface ModuleOptions {
  version?: InterfaceVersion;
  types?: ck.CryptokiTypes;
  borrowedInitialization?: "serialized" | "concurrent";
}

export interface Authentication {
  pin?: Pin;
  protectedAuthenticationPath?: boolean;
}

export type AesMultipartParameters = { mode: "ECB" } | { mode: "CBC" | "CBC-PAD" | "OFB"; iv: Buffer } | { mode: "CTR"; counter: Buffer; counterBits: number };

export type AesParameters = AesMultipartParameters | { mode: "GCM"; iv: Buffer; aad?: Buffer; tagBits: number } | { mode: "CCM"; nonce: Buffer; aad?: Buffer; tagBytes: number; dataLength: number };

export interface PqcSignParameters {
  context?: Buffer;
  hedge?: bigint;
  prehash?: string;
}

export type AttributeValue = boolean | string | bigint | Buffer | null | bigint[];

export type Pkcs11Object = Object | Certificate | AesKey | RsaPublicKey | RsaPrivateKey | EcdsaPublicKey | EcdsaPrivateKey | MlDsaPublicKey | MlDsaPrivateKey | SlhDsaPublicKey | SlhDsaPrivateKey;

export type PropertyValue = boolean | string | bigint | Buffer | bigint[] | ObjectProperty[] | null;

export interface ObjectProperty {
  type: bigint;
  name?: string;
  value: PropertyValue;
}

export interface CreationDetails {
  operation: string;
  sessionHandleHex: string;
  deliveryStarted: boolean;
  objects: { role: string; objectHandleHex: string; cleanupStatus: string; cleanupAttempted: boolean; cleanupRvHex: string | null }[];
}

export interface CreationError extends Error {
  creation: CreationDetails;
}

export interface UriAttributes {
  token?: string;
  manufacturer?: string;
  serial?: string;
  model?: string;
  object?: string;
  type?: "public" | "private" | "cert" | "secret-key" | "data";
  id?: Buffer;
  libraryManufacturer?: string;
  libraryDescription?: string;
  libraryVersion?: Version;
  slotDescription?: string;
  slotManufacturer?: string;
  slotId?: bigint;
  pinValue?: string;
  pinSource?: string;
  moduleName?: string;
  modulePath?: string;
  vendorPath?: [string, string | Buffer][];
  vendorQuery?: [string, string | Buffer][];
  vendor?: Record<string, string | Buffer>;
}

export interface UriResolveOptions {
  module?: Module;
  login?: bigint;
  allowModuleAttributes?: boolean;
  allowedPinSources?: ("file" | "env")[];
  pin?: Pin;
  moduleSearchPaths?: string[];
  /** Options for the Module loaded from module-path/module-name, such as the provider `types` (struct packing). */
  moduleOptions?: ModuleOptions;
  readOnly?: boolean;
  userType?: bigint;
}

export interface UriResolution extends AsyncDisposable {
  module: Module;
  matches: { slot: Slot; session: Session; objects: Object[] }[];
}
