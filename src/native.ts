import * as ctypes from "node-ctypes";
import { ck } from "./low-level/index.ts";
import type { Version, Flags, ModuleInfo, SlotInfo, TokenInfo, SessionInfo, MechanismInfo, Pin } from "./types.ts";
import { JSObject, Flag, named, SessionState } from "./constants.ts";

export type Ulong = InstanceType<typeof ctypes.c_ulong>;
export type NativeTypes = ck.CryptokiTypes;
export type Native = ck.Cryptoki;

export type NativeMemory = Buffer | (Parameters<typeof ctypes.sizeof>[0] & Parameters<typeof ctypes.byref>[0]);

export function voidPointer(value: NativeMemory): InstanceType<typeof ctypes.c_void_p> {
  return ctypes.cast(Buffer.isBuffer(value) ? value : ctypes.byref(value), ctypes.c_void_p);
}

const flagNames = {
  CK_INFO: [],
  CK_SLOT_INFO: ["TokenPresent", "RemovableDevice", "HwSlot"],
  CK_SESSION_INFO: ["RwSession", "SerialSession"],
  CK_TOKEN_INFO: [
    "Rng",
    "WriteProtected",
    "LoginRequired",
    "UserPinInitialized",
    "RestoreKeyNotNeeded",
    "ClockOnToken",
    "ProtectedAuthenticationPath",
    "DualCryptoOperations",
    "TokenInitialized",
    "SecondaryAuthentication",
    "UserPinCountLow",
    "UserPinFinalTry",
    "UserPinLocked",
    "UserPinToBeChanged",
    "SoPinCountLow",
    "SoPinFinalTry",
    "SoPinLocked",
    "SoPinToBeChanged",
    "ErrorState",
  ],
  CK_MECHANISM_INFO: [
    "Hw",
    "MessageEncrypt",
    "MessageDecrypt",
    "MessageSign",
    "MessageVerify",
    "MultiMessage",
    "FindObjects",
    "Encrypt",
    "Decrypt",
    "Digest",
    "Sign",
    "SignRecover",
    "Verify",
    "VerifyRecover",
    "Generate",
    "GenerateKeyPair",
    "Wrap",
    "Unwrap",
    "Derive",
    "EcFP",
    "EcF2m",
    "EcEcparameters",
    "EcOid",
    "EcUncompress",
    "EcCompress",
    "EcCurvename",
    "Extension",
  ],
} as const;

const errorCodes = new Map(
  JSObject.entries(ck)
    .filter((entry): entry is [string, bigint] => entry[0].startsWith("CKR_") && typeof entry[1] === "bigint")
    .map(([name, value]) => [value, name]),
);

export function nativeError(rv: bigint, functionName: string) {
  const code = errorCodes.get(rv) ?? (rv >= ck.CKR_VENDOR_DEFINED ? "CKR_VENDOR_DEFINED" : "CKR_UNKNOWN");
  const name =
    code === "CKR_UNKNOWN"
      ? "VendorDefined"
      : code
          .slice(4)
          .split("_")
          .map((word) => word[0] + word.slice(1).toLowerCase())
          .join("");
  const error = new ck.CryptokiError(rv, functionName);
  error.message = `${functionName}:${name}:0x${rv.toString(16).padStart(8, "0")}`;
  return JSObject.assign(error, { code });
}

export function checkResult(rv: bigint, func: { funcName: string }): bigint {
  if (rv !== ck.CKR_OK) throw nativeError(rv, func.funcName);
  return rv;
}

export function identifier(value: bigint, Type: typeof ctypes.c_ulong, name: string): bigint {
  if (typeof value !== "bigint") throw new TypeError(`${name} must be a BigInt`);
  if (value < 0n || value > (1n << BigInt(ctypes.sizeof(Type) * 8)) - 1n) throw new RangeError(`${name} is outside the native unsigned range`);
  return value;
}

function decodeText(value: Iterable<number>): string {
  if (value === null || typeof value !== "object" || !(Symbol.iterator in value)) throw new TypeError("Malformed native text field");
  return Buffer.from(Array.from(value)).toString("utf8").replace(/ +$/, "");
}

function decodeVersion(value: Version): Version {
  if (value === null || typeof value !== "object" || typeof value.major !== "number" || typeof value.minor !== "number") throw new TypeError("Malformed native version");
  return { major: value.major, minor: value.minor };
}

function decodeFlags(value: bigint, type: keyof typeof flagNames): Flags {
  if (typeof value !== "bigint") throw new TypeError("Malformed native flags");
  const names = flagNames[type].filter((key) => Flag[key] !== undefined && (value & Flag[key]) === Flag[key]);
  return { value, names, name: names.join("|") };
}

function quantity(value: bigint): bigint | null {
  if (typeof value !== "bigint") throw new TypeError("Malformed native quantity");
  return value === ck.CK_UNAVAILABLE_INFORMATION ? null : value;
}

type InfoName = "C_GetInfo" | "C_GetSlotInfo" | "C_GetTokenInfo" | "C_GetSessionInfo" | "C_GetMechanismInfo";
type InfoArguments<Name extends InfoName> = Parameters<Native[Name]> extends readonly [...infer Args, unknown] ? Args : never;
type InfoRequest = { [Name in InfoName]: [name: Name, ...args: InfoArguments<Name>] }[InfoName];

export function getInfo(native: Native, name: "C_GetInfo", ...args: InfoArguments<"C_GetInfo">): Promise<ModuleInfo>;
export function getInfo(native: Native, name: "C_GetSlotInfo", ...args: InfoArguments<"C_GetSlotInfo">): Promise<SlotInfo>;
export function getInfo(native: Native, name: "C_GetTokenInfo", ...args: InfoArguments<"C_GetTokenInfo">): Promise<TokenInfo>;
export function getInfo(native: Native, name: "C_GetSessionInfo", ...args: InfoArguments<"C_GetSessionInfo">): Promise<SessionInfo>;
export function getInfo(native: Native, name: "C_GetMechanismInfo", ...args: InfoArguments<"C_GetMechanismInfo">): Promise<MechanismInfo>;
export async function getInfo(native: Native, ...request: InfoRequest): Promise<ModuleInfo | SlotInfo | TokenInfo | SessionInfo | MechanismInfo> {
  switch (request[0]) {
    case "C_GetInfo": {
      const info = new native.types.CK_INFO();
      await native.C_GetInfo.callAsync(ctypes.byref(info));
      return {
        cryptokiVersion: decodeVersion(info.cryptokiVersion),
        manufacturerID: decodeText(info.manufacturerID),
        flags: decodeFlags(info.flags, "CK_INFO"),
        libraryDescription: decodeText(info.libraryDescription),
        libraryVersion: decodeVersion(info.libraryVersion),
      };
    }
    case "C_GetSlotInfo": {
      const info = new native.types.CK_SLOT_INFO();
      await native.C_GetSlotInfo.callAsync(request[1], ctypes.byref(info));
      return {
        slotDescription: decodeText(info.slotDescription),
        manufacturerID: decodeText(info.manufacturerID),
        flags: decodeFlags(info.flags, "CK_SLOT_INFO"),
        hardwareVersion: decodeVersion(info.hardwareVersion),
        firmwareVersion: decodeVersion(info.firmwareVersion),
      };
    }
    case "C_GetTokenInfo": {
      const info = new native.types.CK_TOKEN_INFO();
      await native.C_GetTokenInfo.callAsync(request[1], ctypes.byref(info));
      const maxPin = quantity(info.ulMaxPinLen);
      const minPin = quantity(info.ulMinPinLen);
      return {
        label: decodeText(info.label),
        manufacturerID: decodeText(info.manufacturerID),
        model: decodeText(info.model),
        serialNumber: decodeText(info.serialNumber),
        flags: decodeFlags(info.flags, "CK_TOKEN_INFO"),
        ulMaxSessionCount: quantity(info.ulMaxSessionCount),
        ulSessionCount: quantity(info.ulSessionCount),
        ulMaxRwSessionCount: quantity(info.ulMaxRwSessionCount),
        ulRwSessionCount: quantity(info.ulRwSessionCount),
        ulMaxPinLen: maxPin,
        ulMinPinLen: minPin,
        ulTotalPublicMemory: quantity(info.ulTotalPublicMemory),
        ulFreePublicMemory: quantity(info.ulFreePublicMemory),
        ulTotalPrivateMemory: quantity(info.ulTotalPrivateMemory),
        ulFreePrivateMemory: quantity(info.ulFreePrivateMemory),
        hardwareVersion: decodeVersion(info.hardwareVersion),
        firmwareVersion: decodeVersion(info.firmwareVersion),
        utcTime: decodeText(info.utcTime),
        ulMaxPinLength: maxPin,
        ulMinPinLength: minPin,
      };
    }
    case "C_GetSessionInfo": {
      const info = new native.types.CK_SESSION_INFO();
      await native.C_GetSessionInfo.callAsync(request[1], ctypes.byref(info));
      if (typeof info.state !== "bigint") throw new TypeError("Malformed native session state");
      if (typeof info.slotID !== "bigint") throw new TypeError("Malformed native slot identifier");
      return { slotID: info.slotID, state: named(info.state, SessionState), flags: decodeFlags(info.flags, "CK_SESSION_INFO"), ulDeviceError: quantity(info.ulDeviceError), slotId: info.slotID };
    }
    case "C_GetMechanismInfo": {
      const info = new native.types.CK_MECHANISM_INFO();
      await native.C_GetMechanismInfo.callAsync(request[1], request[2], ctypes.byref(info));
      const minimum = quantity(info.ulMinKeySize);
      const maximum = quantity(info.ulMaxKeySize);
      return { ulMinKeySize: minimum, ulMaxKeySize: maximum, flags: decodeFlags(info.flags, "CK_MECHANISM_INFO"), minKeySize: minimum, maxKeySize: maximum };
    }
  }
  throw new TypeError("Unsupported native information query");
}

type EnumerationName = "C_GetSlotList" | "C_GetMechanismList";
type OutputName = "C_Encrypt" | "C_Decrypt" | "C_Sign" | "C_Digest" | "C_EncryptUpdate" | "C_DecryptUpdate" | "C_EncryptFinal" | "C_DecryptFinal" | "C_SignFinal" | "C_DigestFinal" | "C_WrapKey";
type BufferArguments<Name extends EnumerationName | OutputName> = Parameters<Native[Name]> extends readonly [...infer Args, unknown, unknown] ? Args : never;
type EnumerationRequest = { [Name in EnumerationName]: [name: Name, ...args: BufferArguments<Name>] }[EnumerationName];
type OutputRequest = { [Name in OutputName]: [name: Name, ...args: BufferArguments<Name>] }[OutputName];

export async function enumerate(native: Native, ...request: EnumerationRequest): Promise<bigint[]> {
  const functionName = request[0];
  const Type = functionName === "C_GetSlotList" ? native.types.CK_SLOT_ID : native.types.CK_MECHANISM_TYPE;
  const count = new native.types.CK_ULONG();
  const call = (values: ctypes.ArrayInstance<NativeTypes["CK_ULONG"]> | null) => {
    if (request[0] === "C_GetSlotList") return native.C_GetSlotList.callAsync(request[1], values, ctypes.byref(count));
    if (request[0] === "C_GetMechanismList") return native.C_GetMechanismList.callAsync(request[1], values, ctypes.byref(count));
    throw new TypeError("Unsupported native enumeration");
  };
  await call(null);
  for (let attempt = 0; attempt < 4; attempt++) {
    if (count.value > BigInt(Number.MAX_SAFE_INTEGER)) throw new RangeError(`${functionName} returned an unsafe array length`);
    const capacity = Number(count.value);
    // Keep a non-NULL buffer even for an empty list: NULL would repeat the size query.
    const values = ctypes.ARRAY(Type, Math.max(1, capacity))();
    try {
      await call(values);
    } catch (error) {
      if (error instanceof ck.CryptokiError && error.rv === ck.CKR_BUFFER_TOO_SMALL && attempt < 3) continue;
      throw error;
    }
    if (count.value > BigInt(capacity)) throw new Error(`${functionName} exceeded the supplied array capacity`);
    return Array.from({ length: Number(count.value) }, (_, i) => values[i]);
  }
  throw new Error(`${functionName} exhausted its retry limit`);
}

export function pinCopy(pin: Pin): Buffer | null {
  if (pin !== null && typeof pin !== "string" && !Buffer.isBuffer(pin)) throw new TypeError("PIN must be a string, Buffer or null for a protected authentication path");
  return pin === null ? null : Buffer.from(pin);
}

export function bytes(value: Buffer, name: string): Buffer {
  if (!Buffer.isBuffer(value)) throw new TypeError(`${name} must be a Buffer`);
  return Buffer.from(value);
}

export function nonNullBuffer(buffer: Buffer): Buffer {
  return buffer.length ? buffer : Buffer.alloc(1);
}

function callOutput(native: Native, request: OutputRequest, buffer: Buffer | null, size: Buffer): Promise<bigint> {
  switch (request[0]) {
    case "C_Encrypt":
    case "C_Decrypt":
    case "C_Sign":
    case "C_Digest":
    case "C_EncryptUpdate":
    case "C_DecryptUpdate":
      return native[request[0]].callAsync(request[1], Buffer.isBuffer(request[2]) ? nonNullBuffer(request[2]) : request[2], request[3], buffer, size);
    case "C_EncryptFinal":
    case "C_DecryptFinal":
    case "C_SignFinal":
    case "C_DigestFinal":
      return native[request[0]].callAsync(request[1], buffer, size);
    case "C_WrapKey":
      return native.C_WrapKey.callAsync(request[1], request[2], request[3], request[4], buffer, size);
  }
  throw new TypeError("Unsupported native output operation");
}

export async function output(native: Native, ...request: OutputRequest): Promise<Buffer> {
  const name = request[0];
  const size = new native.types.CK_ULONG();
  const sizeRef = ctypes.byref(size);
  await callOutput(native, request, null, sizeRef);
  for (let attempt = 0; attempt < 4; attempt++) {
    if (size.value > BigInt(Number.MAX_SAFE_INTEGER)) throw new RangeError(`${name} output length is not safely representable`);
    const capacity = size.value;
    const allocLen = Math.max(1, Number(capacity));
    const buffer = Buffer.allocUnsafe(allocLen);
    try {
      await callOutput(native, request, buffer, sizeRef);
    } catch (error) {
      buffer.fill(0);
      if (error instanceof ck.CryptokiError && error.rv === ck.CKR_BUFFER_TOO_SMALL && attempt < 3) continue;
      throw error;
    }
    if (size.value > capacity) {
      buffer.fill(0);
      throw new Error(`${name} exceeded output buffer capacity`);
    }
    const actual = Number(size.value);
    if (actual === 0) {
      buffer.fill(0);
      return Buffer.alloc(0);
    }
    if (actual === allocLen) return buffer;
    const result = Buffer.from(buffer.subarray(0, actual));
    buffer.fill(0);
    return result;
  }
  throw new Error(`${name} exhausted its retry limit`);
}
