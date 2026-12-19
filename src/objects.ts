import { endianness } from "node:os";
import { ck } from "./low-level/index.ts";
import * as ctypes from "node-ctypes";
import type { Session, SharedObject } from "./runtime.ts";
import type { AttributeValue, ObjectProperty, PropertyValue, CreationDetails, Pkcs11Object, Authentication, AesParameters, AesMultipartParameters, PqcSignParameters } from "./types.ts";
import { AttributeType, named, JSObject, PublicPointEncoding, hashData, KeyDerivation, constant } from "./constants.ts";
import { identifier, pinCopy, bytes, output, nonNullBuffer, nativeError, voidPointer } from "./native.ts";
import type { Native, NativeTypes, Ulong } from "./native.ts";
import { getSessionState, hasSession, sessionRun, stateOf, construction, run, getSessionOwner, retainSession, finishAbandonedOperation, operationBusy } from "./runtime.ts";
import type { MechanismBuilder, Operation, Mechanism } from "./mechanisms.ts";
import { wrapMechanism, aesMechanism, rsaMechanism, ecMechanism, mldsaMechanism, slhdsaMechanism, mechanism } from "./mechanisms.ts";

interface ObjectState {
  session: Session;
  key: bigint;
  shared: SharedObject;
  cache: Map<bigint, AttributeValue>;
}

const objects = new WeakMap<ObjectHandle, ObjectState>();

const objectFactories = new Map<object, (session: Session, key: bigint) => Pkcs11Object>();

const properties = new WeakMap<ObjectProperties, ObjectProperty[]>();

const attributeKinds = new Map<bigint, string>();

for (const [kind, names] of [
  [
    "ulong",
    "Class CertificateType CertificateCategory JavaMidpSecurityDomain NameHashAlgorithm KeyType ModulusBits PrimeBits SubprimeBits ValueBits ValueLen KeyGenMechanism AuthPinFlags OtpFormat OtpLength OtpTimeInterval OtpChallengeRequirement OtpTimeRequirement OtpCounterRequirement OtpPinRequirement HwFeatureType PixelX PixelY Resolution CharRows CharColumns BitsPerPixel MechanismType ProfileId ParameterSet X2RatchetBagSize X2RatchetNr X2RatchetNs X2RatchetPns HssLevels HssLmsType HssLmotsType HssKeysRemaining",
  ],
  [
    "bool",
    "Token Private Trusted Sensitive Encrypt Decrypt Wrap Unwrap Sign SignRecover Verify VerifyRecover Derive Extractable Local NeverExtractable AlwaysSensitive Modifiable Copyable Destroyable SecondaryAuth AlwaysAuthenticate WrapWithTrusted OtpUserFriendlyMode ResetOnInit HasReset Color X2RatchetBobs1stMsg X2RatchetIsAlice",
  ],
  ["utf8", "Label UniqueId Application Url OtpTime OtpUserIdentifier OtpServiceIdentifier OtpServiceLogoType CharSets EncodingMethods MimeTypes"],
  ["date", "StartDate EndDate"],
  ["array", "AllowedMechanisms HssLmsTypes HssLmotsTypes"],
  ["template", "WrapTemplate UnwrapTemplate DeriveTemplate"],
]) {
  for (const name of names.split(" ")) {
    if (AttributeType[name] !== undefined) attributeKinds.set(AttributeType[name], kind);
  }
}

function copyProperties(entries: unknown, ancestors = new Set<unknown>()): ObjectProperty[] {
  if (!Array.isArray(entries)) throw new TypeError("Expected an array of object properties");
  if (ancestors.has(entries)) throw new TypeError("Cyclic attribute templates are not supported");
  if (ancestors.size > 16) throw new RangeError("Attribute templates exceed 16 nested levels");
  ancestors.add(entries);
  try {
    return entries.map((entry) => {
      if (!entry || typeof entry !== "object" || typeof entry.type !== "bigint") throw new TypeError("Each property requires a BigInt type and a value");
      const { type, value } = entry;
      identifier(type, ck.CK_ATTRIBUTE_TYPE, "attribute type");
      const kind = attributeKinds.get(type);
      let copy: PropertyValue;
      if (kind === "template") copy = copyProperties(value, ancestors);
      else if (kind === "date" && (value === "" || value === null)) copy = null;
      else if (typeof value === "bigint") {
        identifier(value, ck.CK_ULONG, "attribute value");
        if (kind === "bool") {
          if (value !== 0n && value !== 1n) throw new RangeError("CK_BBOOL attributes must be 0n or 1n");
          copy = value === 1n;
        } else copy = value;
      } else if (Buffer.isBuffer(value)) copy = Buffer.from(value);
      else if (typeof value === "boolean" || typeof value === "string") copy = value;
      else if (Array.isArray(value) && kind === "array" && value.every((item) => typeof item === "bigint")) copy = value.map((item) => identifier(item, ck.CK_ULONG, "attribute array value"));
      else throw new TypeError("Attribute values must be boolean, string, BigInt, Buffer or an appropriate attribute array");
      return { type, name: named(type, AttributeType).name, value: copy };
    });
  } finally {
    ancestors.delete(entries);
  }
}

export class ObjectProperties {
  constructor(entries: readonly ObjectProperty[] = []) {
    properties.set(this, copyProperties(entries));
  }

  #add(type: bigint, value: PropertyValue, expected?: "bigint" | "string" | "boolean") {
    if (expected && typeof value !== expected) throw new TypeError(`Attribute value must be ${expected}`);
    const [entry] = copyProperties([{ type, value }]);
    const entries = properties.get(this)!;
    const index = entries.findIndex((item) => item.type === type);
    if (index < 0) entries.push(entry);
    else entries[index] = entry;
  }

  addClass(value: bigint) {
    this.#add(ck.CKA_CLASS, value, "bigint");
  }
  addString(type: bigint, value: string) {
    this.#add(type, value, "string");
  }
  addBinary(type: bigint, value: Buffer) {
    if (!Buffer.isBuffer(value)) throw new TypeError("Attribute value must be a Buffer");
    this.#add(type, value);
  }
  addBool(type: bigint, value: boolean) {
    this.#add(type, value, "boolean");
  }
  addNumeric(type: bigint, value: bigint) {
    this.#add(type, value, "bigint");
  }
  addTemplate(type: bigint, value: ObjectProperties) {
    if (!(value instanceof ObjectProperties) || attributeKinds.get(type) !== "template") throw new TypeError("Expected a standard template attribute and ObjectProperties");
    this.#add(type, properties.get(value)!);
  }
  async getProperties() {
    return copyProperties(properties.get(this)!);
  }
  async getCount() {
    return properties.get(this)!.length;
  }
}

const IS_LITTLE_ENDIAN = endianness() === "LE";

const CURVE_COORDINATE_LENGTHS = new Map<string, number>([
  ["06082a8648ce3d030107", 32],
  ["06052b81040022", 48],
  ["06052b81040023", 66],
  ["06052b8104000a", 32],
]);

function readNativeUlong(buffer: Buffer, offset: number, size: number): bigint {
  if (size === 4) return BigInt(IS_LITTLE_ENDIAN ? buffer.readUInt32LE(offset) : buffer.readUInt32BE(offset));
  return IS_LITTLE_ENDIAN ? buffer.readBigUInt64LE(offset) : buffer.readBigUInt64BE(offset);
}

interface NativeTemplate {
  attributes: ctypes.ArrayInstance<NativeTypes["CK_ATTRIBUTE"]>;
  count: bigint;
  owners: unknown[];
}

/** Pin template owners across async FFI calls and wipe temporary byte buffers afterwards. */
function releaseTemplate(tpl: NativeTemplate): void {
  for (const owner of tpl.owners) {
    if (Buffer.isBuffer(owner)) owner.fill(0);
    else if (owner && typeof owner === "object" && "owners" in owner && Array.isArray((owner as NativeTemplate).owners)) releaseTemplate(owner as NativeTemplate);
  }
}

function template(native: Native, entries: ObjectProperty[]): NativeTemplate {
  const owners: unknown[] = [];
  const attributes = ctypes.ARRAY(native.types.CK_ATTRIBUTE, Math.max(1, entries.length))();
  for (let i = 0; i < entries.length; i++) {
    const { type, value } = entries[i];
    let data;
    let length;
    if (attributeKinds.get(type) === "template") {
      const nested = template(native, copyProperties(value));
      owners.push(nested);
      data = nested.attributes;
      length = nested.count * BigInt(ctypes.sizeof(native.types.CK_ATTRIBUTE));
    } else if (Array.isArray(value)) {
      const numbers = value.map((item) => {
        if (typeof item !== "bigint") throw new TypeError("Attribute arrays require BigInt values");
        return identifier(item, native.types.CK_ULONG, "attribute array value");
      });
      data = ctypes.ARRAY(native.types.CK_ULONG, Math.max(1, numbers.length))(...numbers);
      length = BigInt(value.length * ctypes.sizeof(native.types.CK_ULONG));
    } else {
      data =
        value === null
          ? Buffer.alloc(0)
          : typeof value === "boolean"
            ? new native.types.CK_BBOOL(value ? ck.CK_TRUE : ck.CK_FALSE)
            : typeof value === "bigint"
              ? new native.types.CK_ULONG(identifier(value, native.types.CK_ULONG, "attribute value"))
              : typeof value === "string"
                ? Buffer.from(value)
                : Buffer.from(value);
      length = BigInt(ctypes.sizeof(data));
    }
    owners.push(data);
    attributes[i] = new native.types.CK_ATTRIBUTE(type, voidPointer(data), length);
  }
  return { attributes, count: BigInt(entries.length), owners };
}

function entriesOf(value: ObjectProperties): ObjectProperty[] {
  if (!(value instanceof ObjectProperties)) throw new TypeError("Expected ObjectProperties");
  return copyProperties(properties.get(value)!);
}

function decodeAttribute(native: Native, type: bigint, buffer: Buffer): AttributeValue {
  const kind = attributeKinds.get(type);
  const size = ctypes.sizeof(native.types.CK_ULONG);
  if (kind === "bool" && buffer.length === 1) return buffer[0] !== 0;
  if (kind === "utf8") return buffer.toString("utf8");
  if (kind === "date") return buffer.length === 0 ? null : buffer.length === 8 ? buffer.toString("ascii") : buffer;
  if (kind === "ulong" && buffer.length === size) return readNativeUlong(buffer, 0, size);
  if (kind === "array" && buffer.length % size === 0) {
    const count = buffer.length / size;
    const out = new Array<bigint>(count);
    for (let i = 0; i < count; i++) out[i] = readNativeUlong(buffer, i * size, size);
    return out;
  }
  return buffer;
}

async function readAttribute(native: Native, handle: bigint, key: bigint, type: bigint): Promise<AttributeValue> {
  identifier(type, native.types.CK_ATTRIBUTE_TYPE, "attribute type");
  if (attributeKinds.get(type) === "template") throw new TypeError("Nested token attribute reads require the raw ctypes API");
  const attribute = new native.types.CK_ATTRIBUTE(type, null, 0n);
  const attrRef = ctypes.byref(attribute);
  await native.C_GetAttributeValue.callAsync(handle, key, attrRef, 1n);
  for (let attempt = 0; attempt < 4; attempt++) {
    const length = attribute.ulValueLen;
    if (length === ck.CK_UNAVAILABLE_INFORMATION) throw new Error("Provider returned an unavailable attribute without a PKCS #11 error");
    if (length > BigInt(Number.MAX_SAFE_INTEGER)) throw new RangeError("Attribute length is not safely representable");
    const allocLen = Math.max(1, Number(length));
    const buffer = Buffer.allocUnsafe(allocLen);
    attribute.pValue = ctypes.cast(buffer, ctypes.c_void_p);
    attribute.ulValueLen = length;
    try {
      await native.C_GetAttributeValue.callAsync(handle, key, attrRef, 1n);
    } catch (error) {
      buffer.fill(0);
      if (error instanceof ck.CryptokiError && error.rv === ck.CKR_BUFFER_TOO_SMALL && attempt < 3) {
        // Unlike list/output calls, attributes may report an unavailable length on overflow.
        attribute.pValue = null;
        attribute.ulValueLen = 0n;
        await native.C_GetAttributeValue.callAsync(handle, key, attrRef, 1n);
        continue;
      }
      throw error;
    }
    if (attribute.ulValueLen > length) {
      buffer.fill(0);
      throw new Error("Provider exceeded the attribute buffer capacity");
    }
    const actual = Number(attribute.ulValueLen);
    let data: Buffer;
    if (actual === 0) {
      buffer.fill(0);
      data = Buffer.alloc(0);
    } else if (actual === allocLen) {
      data = buffer;
    } else {
      data = Buffer.from(buffer.subarray(0, actual));
      buffer.fill(0);
    }
    const decoded = decodeAttribute(native, type, data);
    // Wipe temporary raw bytes when decoded into a primitive/string/array.
    if (decoded !== data) data.fill(0);
    return decoded;
  }
  throw new Error("Attribute read exhausted its retry limit");
}

function objectState(object: ObjectHandle): ObjectState {
  const state = objects.get(object)!;
  if (!state) throw new TypeError("Expected a Cryptoki object");
  if (state.shared.destroyed) throw new Error("PKCS#11 object was destroyed");
  if (getSessionState(state.session)!.closed) throw new Error("Cryptoki session is closed or detached");
  return state;
}

function objectRun<T>(object: ObjectHandle, operation: (native: Native, handle: bigint, key: bigint) => T | Promise<T>, allowActiveOperation = false, operationName = "Object"): Promise<T> {
  const state = objectState(object);
  return sessionRun(
    state.session,
    (native, handle) => {
      objectState(object);
      return operation(native, handle, state.key);
    },
    allowActiveOperation,
    operationName,
  );
}

class ClassificationError extends TypeError {}

function validateClassificationValue(type: bigint, value: AttributeValue): AttributeValue {
  const kind = attributeKinds.get(type);
  if ((kind === "ulong" && typeof value !== "bigint") || (kind === "bool" && typeof value !== "boolean") || (kind === "utf8" && typeof value !== "string")) {
    throw new ClassificationError(`Provider returned a malformed ${named(type, AttributeType).name} value`);
  }
  return value;
}

async function classificationAttribute(native: Native, handle: bigint, key: bigint, type: bigint) {
  return validateClassificationValue(type, await readAttribute(native, handle, key, type));
}

/** Read multiple mandatory classification attributes in one batched 2-pass C_GetAttributeValue call. */
async function readClassificationBatch(native: Native, handle: bigint, key: bigint, types: readonly bigint[]): Promise<Map<bigint, AttributeValue>> {
  const result = new Map<bigint, AttributeValue>();
  if (types.length === 0) return result;
  const count = BigInt(types.length);
  const attrs = ctypes.ARRAY(native.types.CK_ATTRIBUTE, types.length)();
  for (let i = 0; i < types.length; i++) attrs[i] = new native.types.CK_ATTRIBUTE(types[i], null, 0n);
  const buffers: Buffer[] = [];
  try {
    await native.C_GetAttributeValue.callAsync(handle, key, attrs, count);
    const lengths: bigint[] = [];
    for (let i = 0; i < types.length; i++) {
      const length = attrs[i].ulValueLen;
      if (length === ck.CK_UNAVAILABLE_INFORMATION || length > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("Batch attribute unavailable");
      lengths.push(length);
      const buf = Buffer.allocUnsafe(Math.max(1, Number(length)));
      buffers.push(buf);
      attrs[i].pValue = ctypes.cast(buf, ctypes.c_void_p);
      attrs[i].ulValueLen = length;
    }
    await native.C_GetAttributeValue.callAsync(handle, key, attrs, count);
    for (let i = 0; i < types.length; i++) {
      const actual = attrs[i].ulValueLen;
      if (actual === ck.CK_UNAVAILABLE_INFORMATION || actual > lengths[i]) throw new Error("Batch attribute overflow");
      const raw = buffers[i];
      const n = Number(actual);
      let data: Buffer;
      if (n === 0) {
        raw.fill(0);
        data = Buffer.alloc(0);
      } else if (n === raw.length) {
        data = raw;
      } else {
        data = Buffer.from(raw.subarray(0, n));
        raw.fill(0);
      }
      const decoded = decodeAttribute(native, types[i], data);
      if (decoded !== data) data.fill(0);
      result.set(types[i], validateClassificationValue(types[i], decoded));
    }
    return result;
  } catch (error) {
    for (const buf of buffers) buf.fill(0);
    if (error instanceof ClassificationError) throw error;
    // Fall back to individual reads so per-attribute errors & BUFFER_TOO_SMALL retries behave identically.
    result.clear();
    for (const type of types) result.set(type, await classificationAttribute(native, handle, key, type));
    return result;
  }
}

async function classify(native: Native, session: Session, handle: bigint, key: bigint): Promise<Pkcs11Object> {
  const registry = getSessionState(session)!.objects;
  if (registry.get(key)?.destroyed) registry.delete(key);
  try {
    return await classifyObject(native, session, handle, key);
  } catch (error) {
    if (error instanceof ck.CryptokiError) {
      if ([ck.CKR_SESSION_HANDLE_INVALID, ck.CKR_SESSION_CLOSED, ck.CKR_DEVICE_REMOVED, ck.CKR_TOKEN_NOT_PRESENT, ck.CKR_CRYPTOKI_NOT_INITIALIZED].includes(error.rv)) throw error;
    } else if (!(error instanceof ClassificationError)) {
      throw error;
    }
    process.emitWarning(`Unable to classify PKCS#11 object - falling back to generic Object: ${error.message}`, { code: "CRYPTOKI_CLASSIFICATION_FALLBACK" });
    return new Object(session, key);
  }
}

async function classifyObject(native: Native, session: Session, handle: bigint, key: bigint): Promise<Pkcs11Object> {
  const objectClass = await classificationAttribute(native, handle, key, ck.CKA_CLASS);
  let Type: { readonly prototype: Pkcs11Object } = Object;
  let keyTypeValue: AttributeValue | undefined;
  if (objectClass === ck.CKO_CERTIFICATE) Type = Certificate;
  else if (typeof objectClass === "bigint" && [ck.CKO_PUBLIC_KEY, ck.CKO_PRIVATE_KEY, ck.CKO_SECRET_KEY].includes(objectClass)) {
    const kind = await classificationAttribute(native, handle, key, ck.CKA_KEY_TYPE);
    keyTypeValue = kind;
    if (kind === ck.CKK_AES && objectClass === ck.CKO_SECRET_KEY) Type = AesKey;
    if (kind === ck.CKK_RSA && objectClass === ck.CKO_PUBLIC_KEY) Type = RsaPublicKey;
    if (kind === ck.CKK_RSA && objectClass === ck.CKO_PRIVATE_KEY) Type = RsaPrivateKey;
    if (kind === ck.CKK_EC && objectClass === ck.CKO_PUBLIC_KEY) Type = EcdsaPublicKey;
    if (kind === ck.CKK_EC && objectClass === ck.CKO_PRIVATE_KEY) Type = EcdsaPrivateKey;
    if (kind === ck.CKK_ML_DSA && objectClass === ck.CKO_PUBLIC_KEY) Type = MlDsaPublicKey;
    if (kind === ck.CKK_ML_DSA && objectClass === ck.CKO_PRIVATE_KEY) Type = MlDsaPrivateKey;
    if (kind === ck.CKK_SLH_DSA && objectClass === ck.CKO_PUBLIC_KEY) Type = SlhDsaPublicKey;
    if (kind === ck.CKK_SLH_DSA && objectClass === ck.CKO_PRIVATE_KEY) Type = SlhDsaPrivateKey;
  }
  const result = Type === Object ? new Object(session, key) : objectFactories.get(Type)!(session, key);
  try {
    const privateValue = await classificationAttribute(native, handle, key, ck.CKA_PRIVATE);
    if (typeof privateValue !== "boolean") throw new ClassificationError("Provider returned a malformed CKA_PRIVATE value");
    objects.get(result)!.shared.private = privateValue;
  } catch (error) {
    if (!(error instanceof ck.CryptokiError) || error.rv !== ck.CKR_ATTRIBUTE_TYPE_INVALID) throw error;
  }
  const cache = objects.get(result)!.cache;
  if (
    keyTypeValue !== undefined &&
    (Type === RsaPublicKey ||
      Type === RsaPrivateKey ||
      Type === EcdsaPublicKey ||
      Type === EcdsaPrivateKey ||
      Type === MlDsaPublicKey ||
      Type === MlDsaPrivateKey ||
      Type === SlhDsaPublicKey ||
      Type === SlhDsaPrivateKey)
  ) {
    cache.set(ck.CKA_KEY_TYPE, keyTypeValue);
  }
  const fields =
    Type === Certificate
      ? [ck.CKA_VALUE, ck.CKA_ID, ck.CKA_LABEL]
      : Type === RsaPublicKey || Type === RsaPrivateKey
        ? [ck.CKA_ID, ck.CKA_LABEL, ck.CKA_MODULUS, ck.CKA_PUBLIC_EXPONENT]
        : Type === EcdsaPublicKey
          ? [ck.CKA_ID, ck.CKA_LABEL, ck.CKA_EC_PARAMS, ck.CKA_EC_POINT]
          : Type === EcdsaPrivateKey
            ? [ck.CKA_ID, ck.CKA_LABEL, ck.CKA_EC_PARAMS]
            : Type === MlDsaPublicKey || Type === SlhDsaPublicKey
              ? [ck.CKA_ID, ck.CKA_LABEL, ck.CKA_PARAMETER_SET, ck.CKA_VALUE]
              : Type === MlDsaPrivateKey || Type === SlhDsaPrivateKey
                ? [ck.CKA_ID, ck.CKA_LABEL, ck.CKA_PARAMETER_SET]
                : [];
  if (fields.length > 0) {
    const batch = await readClassificationBatch(native, handle, key, fields);
    for (const [type, value] of batch) cache.set(type, value);
  }
  if (Type === EcdsaPrivateKey) {
    try {
      cache.set(ck.CKA_EC_POINT, await classificationAttribute(native, handle, key, ck.CKA_EC_POINT));
    } catch (error) {
      if (!(error instanceof ck.CryptokiError) || ![ck.CKR_ATTRIBUTE_TYPE_INVALID, ck.CKR_ATTRIBUTE_SENSITIVE].includes(error.rv)) throw error;
      // Match node-cryptoki's documented optional private-key public point.
      cache.set(ck.CKA_EC_POINT, Buffer.alloc(0));
    }
  }
  if (Type === RsaPrivateKey || Type === EcdsaPrivateKey || Type === MlDsaPrivateKey || Type === SlhDsaPrivateKey) {
    try {
      cache.set(ck.CKA_ALWAYS_AUTHENTICATE, await classificationAttribute(native, handle, key, ck.CKA_ALWAYS_AUTHENTICATE));
    } catch (error) {
      if (!(error instanceof ck.CryptokiError) || ![ck.CKR_ATTRIBUTE_TYPE_INVALID, ck.CKR_ATTRIBUTE_SENSITIVE].includes(error.rv)) throw error;
      cache.set(ck.CKA_ALWAYS_AUTHENTICATE, null);
    }
  }
  return result;
}

function created(native: Native, session: Session, operation: string, count: number, create: (handles: Ulong[]) => Promise<unknown>): Promise<Pkcs11Object[]>;

function created<T>(native: Native, session: Session, operation: string, count: number, create: (handles: Ulong[]) => Promise<unknown>, deliver: (objects: Pkcs11Object[]) => T): Promise<T>;

async function created(native: Native, session: Session, operation: string, count: number, create: (handles: Ulong[]) => Promise<unknown>, deliver?: (objects: Pkcs11Object[]) => unknown): Promise<unknown> {
  const handles = Array.from({ length: count }, () => new native.types.CK_OBJECT_HANDLE());
  await create(handles);
  for (const handle of handles) getSessionState(session)!.objects.delete(handle.value);
  try {
    const results = [];
    for (const key of handles) results.push(await classify(native, session, getSessionState(session)!.handle, key.value));
    return deliver ? deliver(results) : results;
  } catch (error) {
    const details: CreationDetails["objects"] = [];
    const cleanupErrors: unknown[] = [];
    for (let i = 0; i < handles.length; i++) {
      const key = handles[i].value;
      let cleanupStatus = "removed";
      let cleanupRvHex: string | null = null;
      try {
        await native.C_DestroyObject.callAsync(getSessionState(session)!.handle, key);
        const shared = getSessionState(session)!.objects.get(key);
        if (shared) shared.destroyed = true;
      } catch (cleanupError) {
        cleanupErrors.push(cleanupError);
        cleanupStatus = "cleanup_pending";
        cleanupRvHex = cleanupError instanceof ck.CryptokiError ? `0x${cleanupError.rv.toString(16)}` : null;
      }
      details.push({ role: count === 1 ? "object" : i === 0 ? "publicKey" : "privateKey", objectHandleHex: `0x${key.toString(16)}`, cleanupStatus, cleanupAttempted: true, cleanupRvHex });
    }
    const failure = cleanupErrors.length ? new AggregateError([error, ...cleanupErrors], `${operation}: classification and rollback failed`) : error;
    if (failure instanceof Error) JSObject.assign(failure, { creation: { operation, sessionHandleHex: `0x${getSessionState(session)!.handle.toString(16)}`, deliveryStarted: false, objects: details } satisfies CreationDetails });
    throw failure;
  }
}

class ObjectHandle {
  constructor(session: Session, key: bigint, guard: typeof construction) {
    if (guard !== construction) throw new TypeError("Specialized wrappers must be internally constructed");
    const state = getSessionState(session)!;
    if (!state || state.closed) throw new TypeError("Expected an open Cryptoki Session");
    identifier(key, stateOf(state.module).native.types.CK_OBJECT_HANDLE, "object handle");
    let shared = state.objects.get(key);
    if (!shared) {
      shared = { destroyed: false };
      state.objects.set(key, shared);
    }
    objects.set(this, { session, key, shared, cache: new Map() });
  }

  async getHandle() {
    return objectState(this).key;
  }

  getAttribute(attrType: bigint): Promise<AttributeValue> {
    return objectRun(this, (native, handle, key) => readAttribute(native, handle, key, attrType), true);
  }

  destroy() {
    const state = objectState(this);
    return objectRun(this, async (native, handle, key) => {
      await native.C_DestroyObject.callAsync(handle, key);
      state.shared.destroyed = true;
    });
  }
}

export class Object extends ObjectHandle {
  constructor(session: Session, key: bigint) {
    super(session, key, construction);
  }

  static search<T extends Pkcs11Object = Pkcs11Object>(session: Session, objectProperties: ObjectProperties): Promise<T[]>;
  static search(session: Session, objectProperties: ObjectProperties): Promise<Pkcs11Object[]> {
    const entries = entriesOf(objectProperties);
    return sessionRun(session, async (native, handle) => {
      const filter = template(native, entries);
      try {
        await native.C_FindObjectsInit.callAsync(handle, filter.attributes, filter.count);
      } finally {
        releaseTemplate(filter);
      }
      const keys: bigint[] = [];
      let failure: unknown;
      try {
        const values = ctypes.ARRAY(native.types.CK_OBJECT_HANDLE, 32)();
        const count = new native.types.CK_ULONG();
        const countRef = ctypes.byref(count);
        do {
          await native.C_FindObjects.callAsync(handle, values, 32n, countRef);
          if (count.value > 32n) throw new Error("Provider exceeded the object search buffer capacity");
          for (let i = 0; i < Number(count.value); i++) keys.push(values[i]);
        } while (count.value !== 0n);
      } catch (error) {
        failure = error;
      }
      try {
        await native.C_FindObjectsFinal.callAsync(handle);
      } catch (error) {
        if (failure) throw new AggregateError([failure, error], "Object search and finalization failed");
        throw error;
      }
      if (failure) throw failure;
      const results = [];
      for (const key of keys) results.push(await classify(native, session, handle, key));
      return results;
    });
  }

  static create<T extends Pkcs11Object = Pkcs11Object>(session: Session, properties: ObjectProperties): Promise<T>;
  static create(session: Session, properties: ObjectProperties): Promise<Pkcs11Object> {
    const entries = entriesOf(properties);
    return sessionRun(session, async (native, handle) => {
      const attrs = template(native, entries);
      try {
        return await created(
          native,
          session,
          "createObject",
          1,
          ([key]) => native.C_CreateObject.callAsync(handle, attrs.attributes, attrs.count, ctypes.byref(key)),
          ([result]) => result,
        );
      } finally {
        releaseTemplate(attrs);
      }
    });
  }

  static fromHandle<T extends Pkcs11Object = Pkcs11Object>(session: Session, handle: bigint): Promise<T>;
  static fromHandle(session: Session, handle: bigint): Promise<Pkcs11Object> {
    const state = getSessionState(session)!;
    if (!state) throw new TypeError("Expected a Cryptoki Session");
    identifier(handle, stateOf(state.module).native.types.CK_OBJECT_HANDLE, "object handle");
    return sessionRun(session, (native, sessionHandle) => classify(native, session, sessionHandle, handle));
  }

  classify<T extends Pkcs11Object = Pkcs11Object>(): Promise<T>;
  classify(): Promise<Pkcs11Object> {
    const state = objectState(this);
    return objectRun(this, (native, handle, key) => classify(native, state.session, handle, key));
  }

  getAttribute<T extends AttributeValue>(attributeType: bigint): Promise<T>;
  getAttribute(attributeType: bigint): Promise<AttributeValue> {
    return super.getAttribute(attributeType);
  }

  setAttribute(type: bigint, value: Buffer) {
    if (!Buffer.isBuffer(value)) throw new TypeError("setAttribute expects a Buffer containing the native attribute encoding");
    const entries = copyProperties([{ type, value }]);
    return objectRun(this, async (native, handle, key) => {
      const attrs = template(native, entries);
      try {
        await native.C_SetAttributeValue.callAsync(handle, key, attrs.attributes, attrs.count);
      } finally {
        releaseTemplate(attrs);
      }
    });
  }
}

function cached(object: ObjectHandle, type: bigint, kind: "binary"): Buffer;

function cached(object: ObjectHandle, type: bigint, kind: "string"): string;

function cached(object: ObjectHandle, type: bigint, kind: "bigint"): bigint;

function cached(object: ObjectHandle, type: bigint, kind: "boolean"): boolean | null;

function cached(object: ObjectHandle, type: bigint, kind: "binary" | "string" | "bigint" | "boolean"): AttributeValue {
  const value = objectState(object).cache.get(type);
  if (value === undefined) throw new Error("Classify the object before reading cached properties");
  if (kind === "binary" ? !Buffer.isBuffer(value) : !(kind === "boolean" && value === null) && typeof value !== kind) throw new TypeError(`Malformed cached ${kind} attribute`);
  return Buffer.isBuffer(value) ? Buffer.from(value) : value;
}

export class Certificate extends ObjectHandle {
  private constructor(session: Session, key: bigint, guard: typeof construction) {
    super(session, key, guard);
  }
  static {
    objectFactories.set(this, (session, key) => new Certificate(session, key, construction));
  }
  get value() {
    return cached(this, ck.CKA_VALUE, "binary");
  }
  get id() {
    return cached(this, ck.CKA_ID, "binary");
  }
  get label() {
    return cached(this, ck.CKA_LABEL, "string");
  }
}

export class Random {
  #session: Session;
  constructor(session: Session) {
    if (!hasSession(session)) throw new TypeError("Expected a Cryptoki Session");
    this.#session = retainSession(session);
  }
  seed(buffer: Buffer) {
    if (!Buffer.isBuffer(buffer)) throw new TypeError("Random seed must be a Buffer");
    const data = Buffer.from(buffer);
    return sessionRun(this.#session, async (native, handle) => {
      await native.C_SeedRandom.callAsync(handle, data, BigInt(data.length));
    }).finally(() => data.fill(0));
  }
  generate(length: number) {
    if (!Number.isSafeInteger(length) || length < 0) throw new RangeError("Random length must be a nonnegative safe integer");
    return sessionRun(this.#session, async (native, handle) => {
      const result = Buffer.alloc(length);
      await native.C_GenerateRandom.callAsync(handle, result, BigInt(result.length));
      return result;
    });
  }
}

export class Utils {
  static getBitLength(value: Buffer | bigint | number): number {
    if (Buffer.isBuffer(value)) {
      const index = value.findIndex((byte) => byte !== 0);
      return index < 0 ? 0 : (value.length - index - 1) * 8 + 32 - Math.clz32(value[index]);
    }
    if (typeof value === "number") {
      if (!Number.isSafeInteger(value)) throw new RangeError("Expected a safe integer");
      value = BigInt(value);
    }
    if (typeof value !== "bigint" || value < 0n) throw new TypeError("Expected unsigned integer or Buffer");
    return value === 0n ? 0 : value.toString(2).length;
  }
  static toBuffer(value: bigint | number): Buffer {
    if (typeof value !== "bigint" && typeof value !== "number") throw new TypeError("Expected unsigned integer");
    Utils.getBitLength(value);
    const hex = BigInt(value).toString(16);
    return Buffer.from(hex.length % 2 ? `0${hex}` : hex, "hex");
  }
}

function validateAuthentication(authentication?: Authentication) {
  if (authentication === undefined) return;
  if (!authentication || typeof authentication !== "object" || Array.isArray(authentication)) throw new TypeError("Authentication must be a PIN or protected-path options object");
  if (JSObject.keys(authentication).some((key) => key !== "pin" && key !== "protectedAuthenticationPath")) throw new TypeError("Unknown authentication option");
  if (authentication.protectedAuthenticationPath !== undefined && typeof authentication.protectedAuthenticationPath !== "boolean") throw new TypeError("protectedAuthenticationPath must be boolean");
  const hasPin = authentication.pin !== undefined;
  if (hasPin && authentication.protectedAuthenticationPath === true) throw new TypeError("Provide either a PIN or a protected authentication path");
  if (!hasPin && authentication.protectedAuthenticationPath !== true) throw new TypeError("Provide a PIN or protectedAuthenticationPath: true");
  if (hasPin && authentication.pin !== null && typeof authentication.pin !== "string" && !Buffer.isBuffer(authentication.pin)) throw new TypeError("PIN must be a string, Buffer or null for a protected authentication path");
}

async function authenticate(native: Native, handle: bigint, key: bigint, authentication?: Authentication): Promise<void> {
  let required;
  try {
    required = await readAttribute(native, handle, key, ck.CKA_ALWAYS_AUTHENTICATE);
  } catch (error) {
    if (!(error instanceof ck.CryptokiError) || error.rv !== ck.CKR_ATTRIBUTE_TYPE_INVALID) throw error;
    required = false;
  }
  if (typeof required !== "boolean") throw new Error("Provider returned a malformed CKA_ALWAYS_AUTHENTICATE value");
  if (!required) return;
  if (!authentication) throw nativeError(ck.CKR_USER_NOT_LOGGED_IN, "C_Login");
  const pin = authentication.protectedAuthenticationPath === true ? null : pinCopy(authentication.pin!);
  try {
    await native.C_Login.callAsync(handle, ck.CKU_CONTEXT_SPECIFIC, pin, BigInt(pin?.length ?? 0));
  } finally {
    pin?.fill(0);
  }
}

function crypt(object: ObjectHandle, operation: "Sign" | "Encrypt" | "Decrypt", data: Buffer, build: MechanismBuilder, authentication?: Authentication): Promise<Buffer> {
  validateAuthentication(authentication);
  const input = bytes(data, "data");
  return objectRun(
    object,
    async (native, handle, key) => {
      const mech = build(native);
      const needsContext = operation === "Sign" || (operation === "Decrypt" && !(object instanceof AesKey));
      try {
        if (needsContext && !authentication) await authenticate(native, handle, key);
        await native[`C_${operation}Init`].callAsync(handle, ctypes.byref(mech.value), key);
        try {
          if (needsContext && authentication) await authenticate(native, handle, key, authentication);
          return await output(native, `C_${operation}`, handle, input, BigInt(input.length));
        } catch (error) {
          try {
            await cancelNative(native, handle, operation);
          } catch (cleanupError) {
            getSessionState(objectState(object).session)!.operation = { failed: true };
            throw new AggregateError([error, cleanupError], `${operation} and cancellation failed; close the session`);
          }
          throw error;
        }
      } finally {
        void mech.owners;
      }
    },
    false,
    operation,
  ).finally(() => input.fill(0));
}

function verify(object: ObjectHandle, data: Buffer, signature: Buffer, build: MechanismBuilder): Promise<void> {
  const input = bytes(data, "data");
  const sig = bytes(signature, "signature");
  return objectRun(
    object,
    async (native, handle, key) => {
      const mech = build(native);
      try {
        await native.C_VerifyInit.callAsync(handle, ctypes.byref(mech.value), key);
        try {
          await native.C_Verify.callAsync(handle, nonNullBuffer(input), BigInt(input.length), nonNullBuffer(sig), BigInt(sig.length));
        } catch (error) {
          try {
            await cancelNative(native, handle, "Verify");
          } catch (cleanupError) {
            getSessionState(objectState(object).session)!.operation = { failed: true };
            throw new AggregateError([error, cleanupError], "Verify and cancellation failed; close the session");
          }
          throw error;
        }
      } finally {
        void mech.owners;
      }
    },
    false,
    "Verify",
  ).finally(() => {
    input.fill(0);
    sig.fill(0);
  });
}

class Key extends ObjectHandle {
  wrapKey(keyToWrap: Pkcs11Object, mechanism?: string) {
    const source = objectState(this);
    const target = objectState(keyToWrap);
    if (getSessionState(source.session)! !== getSessionState(target.session)!) throw new TypeError("Wrapping keys must belong to the same Session");
    return objectRun(this, async (native, handle, key) => {
      objectState(keyToWrap);
      const mech = wrapMechanism(native, mechanism ?? (this instanceof AesKey ? "AES-KW" : this instanceof EcdsaPublicKey || this instanceof EcdsaPrivateKey ? "ECDH-AES-KEY-WRAP" : "RSA-PKCS"));
      try {
        return await output(native, "C_WrapKey", handle, ctypes.byref(mech.value), key, target.key);
      } finally {
        void mech.owners;
      }
    });
  }
}

function unwrapKey(object: ObjectHandle, wrappedKey: Buffer, keyProperties: ObjectProperties, mechanism?: string): Promise<Pkcs11Object> {
  const data = bytes(wrappedKey, "wrappedKey");
  const entries = entriesOf(keyProperties);
  const session = objectState(object).session;
  return objectRun(object, async (native, handle, key) => {
    const mech = wrapMechanism(native, mechanism ?? (object instanceof AesKey ? "AES-KW" : object instanceof EcdsaPrivateKey ? "ECDH-AES-KEY-WRAP" : "RSA-PKCS"));
    const attrs = template(native, entries);
    try {
      return await created(
        native,
        session,
        "unwrapKey",
        1,
        ([out]) => native.C_UnwrapKey.callAsync(handle, ctypes.byref(mech.value), key, data, BigInt(data.length), attrs.attributes, attrs.count, ctypes.byref(out)),
        ([result]) => result,
      );
    } finally {
      void mech.owners;
      releaseTemplate(attrs);
    }
  }).finally(() => data.fill(0));
}

export class AesKey extends Key {
  private constructor(session: Session, key: bigint, guard: typeof construction) {
    super(session, key, guard);
  }
  static {
    objectFactories.set(this, (session, key) => new AesKey(session, key, construction));
  }
  unwrapKey<T extends Pkcs11Object = Pkcs11Object>(wrappedKey: Buffer, keyProperties: ObjectProperties, mechanism?: string): Promise<T>;
  unwrapKey(wrappedKey: Buffer, keyProperties: ObjectProperties, mechanism?: string): Promise<Pkcs11Object> {
    return unwrapKey(this, wrappedKey, keyProperties, mechanism);
  }
  encrypt(data: Buffer, parameters: string | AesParameters) {
    return crypt(this, "Encrypt", data, (native) => aesMechanism(native, parameters));
  }
  decrypt(data: Buffer, parameters: string | AesParameters) {
    return crypt(this, "Decrypt", data, (native) => aesMechanism(native, parameters));
  }
  createEncrypt(parameters: string | AesMultipartParameters) {
    return createMultipart(this, "Encrypt", (native) => aesMechanism(native, parameters, true));
  }
  createDecrypt(parameters: string | AesMultipartParameters) {
    return createMultipart(this, "Decrypt", (native) => aesMechanism(native, parameters, true));
  }
}

class AsymmetricKey extends Key {
  get type() {
    return cached(this, ck.CKA_KEY_TYPE, "bigint");
  }
  get id() {
    return cached(this, ck.CKA_ID, "binary");
  }
  get label() {
    return cached(this, ck.CKA_LABEL, "string");
  }
}

class PrivateKey extends AsymmetricKey {
  unwrapKey<T extends Pkcs11Object = Pkcs11Object>(wrappedKey: Buffer, keyProperties: ObjectProperties, mechanism?: string): Promise<T>;
  unwrapKey(wrappedKey: Buffer, keyProperties: ObjectProperties, mechanism?: string): Promise<Pkcs11Object> {
    return unwrapKey(this, wrappedKey, keyProperties, mechanism);
  }
}

export class RsaPublicKey extends AsymmetricKey {
  private constructor(session: Session, key: bigint, guard: typeof construction) {
    super(session, key, guard);
  }
  static {
    objectFactories.set(this, (session, key) => new RsaPublicKey(session, key, construction));
  }
  get modulus() {
    return cached(this, ck.CKA_MODULUS, "binary");
  }
  get publicExponent() {
    return cached(this, ck.CKA_PUBLIC_EXPONENT, "binary");
  }
  verify(data: Buffer, signature: Buffer, padding: string) {
    return verify(this, data, signature, (native) => rsaMechanism(native, padding, true));
  }
  encrypt(data: Buffer, padding: string) {
    return crypt(this, "Encrypt", data, (native) => rsaMechanism(native, padding, false));
  }
  createVerify(padding: string) {
    return createMultipart(this, "Verify", (native) => rsaMechanism(native, padding, true));
  }
  createEncrypt(padding: string) {
    return createMultipart(this, "Encrypt", (native) => rsaMechanism(native, padding, false));
  }
}

export class RsaPrivateKey extends PrivateKey {
  private constructor(session: Session, key: bigint, guard: typeof construction) {
    super(session, key, guard);
  }
  static {
    objectFactories.set(this, (session, key) => new RsaPrivateKey(session, key, construction));
  }
  get modulus() {
    return cached(this, ck.CKA_MODULUS, "binary");
  }
  get publicExponent() {
    return cached(this, ck.CKA_PUBLIC_EXPONENT, "binary");
  }
  get alwaysAuthenticate() {
    return cached(this, ck.CKA_ALWAYS_AUTHENTICATE, "boolean");
  }
  sign(data: Buffer, padding: string, authentication?: Authentication) {
    return crypt(this, "Sign", data, (native) => rsaMechanism(native, padding, true), authentication);
  }
  decrypt(data: Buffer, padding: string, authentication?: Authentication) {
    return crypt(this, "Decrypt", data, (native) => rsaMechanism(native, padding, false), authentication);
  }
  createSign(padding: string, authentication?: Authentication) {
    return createMultipart(this, "Sign", (native) => rsaMechanism(native, padding, true), authentication);
  }
  createDecrypt(padding: string, authentication?: Authentication) {
    return createMultipart(this, "Decrypt", (native) => rsaMechanism(native, padding, false), authentication);
  }
}

export class EcdsaPublicKey extends AsymmetricKey {
  private constructor(session: Session, key: bigint, guard: typeof construction) {
    super(session, key, guard);
  }
  static {
    objectFactories.set(this, (session, key) => new EcdsaPublicKey(session, key, construction));
  }
  get params() {
    return cached(this, ck.CKA_EC_PARAMS, "binary");
  }
  get point() {
    return cached(this, ck.CKA_EC_POINT, "binary");
  }
  verify(data: Buffer, signature: Buffer, padding: string) {
    return verify(this, data, signature, (native) => ecMechanism(native, padding));
  }
  createVerify(padding: string) {
    return createMultipart(this, "Verify", (native) => ecMechanism(native, padding));
  }
}

export class EcdsaPrivateKey extends PrivateKey {
  private constructor(session: Session, key: bigint, guard: typeof construction) {
    super(session, key, guard);
  }
  static {
    objectFactories.set(this, (session, key) => new EcdsaPrivateKey(session, key, construction));
  }
  wrapKey(keyToWrap: Pkcs11Object, mechanism: string) {
    if (typeof mechanism !== "string") throw new TypeError("EC private-key wrapping requires a mechanism");
    return super.wrapKey(keyToWrap, mechanism);
  }
  get params() {
    return cached(this, ck.CKA_EC_PARAMS, "binary");
  }
  get point() {
    return cached(this, ck.CKA_EC_POINT, "binary");
  }
  get alwaysAuthenticate() {
    return cached(this, ck.CKA_ALWAYS_AUTHENTICATE, "boolean");
  }
  sign(data: Buffer, padding: string, authentication?: Authentication) {
    return crypt(this, "Sign", data, (native) => ecMechanism(native, padding), authentication);
  }
  createSign(padding: string, authentication?: Authentication) {
    return createMultipart(this, "Sign", (native) => ecMechanism(native, padding), authentication);
  }
}

const ML_DSA_SPKI_SPEC = new Map<bigint, { oidLastByte: number; keyLength: number }>([
  [ck.CKP_ML_DSA_44, { oidLastByte: 0x11, keyLength: 1312 }],
  [ck.CKP_ML_DSA_65, { oidLastByte: 0x12, keyLength: 1952 }],
  [ck.CKP_ML_DSA_87, { oidLastByte: 0x13, keyLength: 2592 }],
]);

const SLH_DSA_SPKI_SPEC = new Map<bigint, { oidLastByte: number; keyLength: number }>([
  [ck.CKP_SLH_DSA_SHA2_128S, { oidLastByte: 0x14, keyLength: 32 }],
  [ck.CKP_SLH_DSA_SHA2_128F, { oidLastByte: 0x15, keyLength: 32 }],
  [ck.CKP_SLH_DSA_SHA2_192S, { oidLastByte: 0x16, keyLength: 48 }],
  [ck.CKP_SLH_DSA_SHA2_192F, { oidLastByte: 0x17, keyLength: 48 }],
  [ck.CKP_SLH_DSA_SHA2_256S, { oidLastByte: 0x18, keyLength: 64 }],
  [ck.CKP_SLH_DSA_SHA2_256F, { oidLastByte: 0x19, keyLength: 64 }],
  [ck.CKP_SLH_DSA_SHAKE_128S, { oidLastByte: 0x1a, keyLength: 32 }],
  [ck.CKP_SLH_DSA_SHAKE_128F, { oidLastByte: 0x1b, keyLength: 32 }],
  [ck.CKP_SLH_DSA_SHAKE_192S, { oidLastByte: 0x1c, keyLength: 48 }],
  [ck.CKP_SLH_DSA_SHAKE_192F, { oidLastByte: 0x1d, keyLength: 48 }],
  [ck.CKP_SLH_DSA_SHAKE_256S, { oidLastByte: 0x1e, keyLength: 64 }],
  [ck.CKP_SLH_DSA_SHAKE_256F, { oidLastByte: 0x1f, keyLength: 64 }],
]);

function encodeDerLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  if (len < 0x100) return Buffer.from([0x81, len]);
  return Buffer.from([0x82, (len >> 8) & 0xff, len & 0xff]);
}

function encodePqcSpkiDer(specMap: ReadonlyMap<bigint, { oidLastByte: number; keyLength: number }>, parameterSet: bigint, rawValue: Buffer, family: string): Buffer {
  const spec = specMap.get(parameterSet);
  if (!spec) throw new RangeError(`Unsupported ${family} parameter set: 0x${parameterSet.toString(16)}`);
  if (rawValue.length !== spec.keyLength) {
    throw new RangeError(`Unexpected ${family} public key length ${rawValue.length} (expected ${spec.keyLength})`);
  }
  // 2.16.840.1.101.3.4.3.<oidLastByte> with absent AlgorithmIdentifier parameters (RFC 9881 / FIPS 205).
  const algId = Buffer.from([0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, spec.oidLastByte]);
  const bitStringPayloadLen = rawValue.length + 1;
  const bitStringHeader = Buffer.concat([Buffer.from([0x03]), encodeDerLength(bitStringPayloadLen), Buffer.from([0x00])]);
  const bodyLen = algId.length + bitStringHeader.length + rawValue.length;
  return Buffer.concat([Buffer.from([0x30]), encodeDerLength(bodyLen), algId, bitStringHeader, rawValue]);
}

export function encodeMlDsaSpkiDer(parameterSet: bigint, rawValue: Buffer): Buffer {
  return encodePqcSpkiDer(ML_DSA_SPKI_SPEC, parameterSet, rawValue, "ML-DSA");
}

export function encodeSlhDsaSpkiDer(parameterSet: bigint, rawValue: Buffer): Buffer {
  return encodePqcSpkiDer(SLH_DSA_SPKI_SPEC, parameterSet, rawValue, "SLH-DSA");
}

export class MlDsaPublicKey extends AsymmetricKey {
  private constructor(session: Session, key: bigint, guard: typeof construction) {
    super(session, key, guard);
  }
  static {
    objectFactories.set(this, (session, key) => new MlDsaPublicKey(session, key, construction));
  }
  get parameterSet() {
    return cached(this, ck.CKA_PARAMETER_SET, "bigint");
  }
  get value() {
    return cached(this, ck.CKA_VALUE, "binary");
  }
  get publicKeyDer() {
    return encodePqcSpkiDer(ML_DSA_SPKI_SPEC, this.parameterSet, this.value, "ML-DSA");
  }
  verify(data: Buffer, signature: Buffer, padding: string | PqcSignParameters = "Pure") {
    return verify(this, data, signature, (native) => mldsaMechanism(native, padding));
  }
}

export class MlDsaPrivateKey extends PrivateKey {
  private constructor(session: Session, key: bigint, guard: typeof construction) {
    super(session, key, guard);
  }
  static {
    objectFactories.set(this, (session, key) => new MlDsaPrivateKey(session, key, construction));
  }
  get parameterSet() {
    return cached(this, ck.CKA_PARAMETER_SET, "bigint");
  }
  get alwaysAuthenticate() {
    return cached(this, ck.CKA_ALWAYS_AUTHENTICATE, "boolean");
  }
  sign(data: Buffer, padding: string | PqcSignParameters = "Pure", authentication?: Authentication) {
    return crypt(this, "Sign", data, (native) => mldsaMechanism(native, padding), authentication);
  }
}

export class SlhDsaPublicKey extends AsymmetricKey {
  private constructor(session: Session, key: bigint, guard: typeof construction) {
    super(session, key, guard);
  }
  static {
    objectFactories.set(this, (session, key) => new SlhDsaPublicKey(session, key, construction));
  }
  get parameterSet() {
    return cached(this, ck.CKA_PARAMETER_SET, "bigint");
  }
  get value() {
    return cached(this, ck.CKA_VALUE, "binary");
  }
  get publicKeyDer() {
    return encodePqcSpkiDer(SLH_DSA_SPKI_SPEC, this.parameterSet, this.value, "SLH-DSA");
  }
  verify(data: Buffer, signature: Buffer, padding: string | PqcSignParameters = "Pure") {
    return verify(this, data, signature, (native) => slhdsaMechanism(native, padding));
  }
}

export class SlhDsaPrivateKey extends PrivateKey {
  private constructor(session: Session, key: bigint, guard: typeof construction) {
    super(session, key, guard);
  }
  static {
    objectFactories.set(this, (session, key) => new SlhDsaPrivateKey(session, key, construction));
  }
  get parameterSet() {
    return cached(this, ck.CKA_PARAMETER_SET, "bigint");
  }
  get alwaysAuthenticate() {
    return cached(this, ck.CKA_ALWAYS_AUTHENTICATE, "boolean");
  }
  sign(data: Buffer, padding: string | PqcSignParameters = "Pure", authentication?: Authentication) {
    return crypt(this, "Sign", data, (native) => slhdsaMechanism(native, padding), authentication);
  }
}

export class AES {
  #session: Session;
  constructor(session: Session) {
    if (!hasSession(session)) throw new TypeError("Expected a Cryptoki Session");
    this.#session = session;
  }
  generateKey(keyProperties: ObjectProperties) {
    const entries = entriesOf(keyProperties);
    return sessionRun(this.#session, async (native, handle) => {
      const attrs = template(native, entries);
      const mech = mechanism(native, ck.CKM_AES_KEY_GEN);
      try {
        return await created(
          native,
          this.#session,
          "generateKey",
          1,
          ([key]) => native.C_GenerateKey.callAsync(handle, ctypes.byref(mech.value), attrs.attributes, attrs.count, ctypes.byref(key)),
          ([result]) => {
            if (!(result instanceof AesKey)) throw new TypeError("Provider returned a non-AES key");
            return result;
          },
        );
      } finally {
        void mech.owners;
        releaseTemplate(attrs);
      }
    });
  }
}

type ObjectType<T extends ObjectHandle> = { readonly prototype: T };

function isObjectType<T extends ObjectHandle>(object: Pkcs11Object, Type: ObjectType<T>): object is T & Pkcs11Object {
  return JSObject.prototype.isPrototypeOf.call(Type.prototype, object);
}

class KeyPairGenerator<P extends Key, Q extends Key> {
  #session: Session;
  #mechanismType: bigint;
  #publicType: ObjectType<P>;
  #privateType: ObjectType<Q>;
  constructor(session: Session, mechanismType: bigint, publicType: ObjectType<P>, privateType: ObjectType<Q>) {
    if (!hasSession(session)) throw new TypeError("Expected a Cryptoki Session");
    this.#session = session;
    this.#mechanismType = mechanismType;
    this.#publicType = publicType;
    this.#privateType = privateType;
  }
  generateKeyPair(publicProperties: ObjectProperties, privateProperties: ObjectProperties): Promise<{ publicKey: P; privateKey: Q }> {
    const pubEntries = entriesOf(publicProperties);
    const privEntries = entriesOf(privateProperties);
    return sessionRun(this.#session, async (native, handle) => {
      const pub = template(native, pubEntries);
      const priv = template(native, privEntries);
      const mech = mechanism(native, this.#mechanismType);
      try {
        return await created(
          native,
          this.#session,
          "generateKeyPair",
          2,
          ([pubKey, privKey]) => native.C_GenerateKeyPair.callAsync(handle, ctypes.byref(mech.value), pub.attributes, pub.count, priv.attributes, priv.count, ctypes.byref(pubKey), ctypes.byref(privKey)),
          ([publicKey, privateKey]) => {
            if (!isObjectType(publicKey, this.#publicType) || !isObjectType(privateKey, this.#privateType)) throw new TypeError("Provider returned an unexpected key pair");
            return { publicKey, privateKey };
          },
        );
      } finally {
        void mech.owners;
        releaseTemplate(pub);
        releaseTemplate(priv);
      }
    });
  }
}

export class RSA extends KeyPairGenerator<RsaPublicKey, RsaPrivateKey> {
  constructor(session: Session) {
    super(session, ck.CKM_RSA_PKCS_KEY_PAIR_GEN, RsaPublicKey, RsaPrivateKey);
  }
}

export class ECDSA extends KeyPairGenerator<EcdsaPublicKey, EcdsaPrivateKey> {
  constructor(session: Session) {
    super(session, ck.CKM_EC_KEY_PAIR_GEN, EcdsaPublicKey, EcdsaPrivateKey);
  }
}

export class MLDSA extends KeyPairGenerator<MlDsaPublicKey, MlDsaPrivateKey> {
  constructor(session: Session) {
    super(session, ck.CKM_ML_DSA_KEY_PAIR_GEN, MlDsaPublicKey, MlDsaPrivateKey);
  }
}

export class SLHDSA extends KeyPairGenerator<SlhDsaPublicKey, SlhDsaPrivateKey> {
  constructor(session: Session) {
    super(session, ck.CKM_SLH_DSA_KEY_PAIR_GEN, SlhDsaPublicKey, SlhDsaPrivateKey);
  }
}

export class ECDH {
  #session: Session;
  constructor(session: Session) {
    if (!hasSession(session)) throw new TypeError("Expected a Cryptoki Session");
    this.#session = session;
  }
  deriveKey<T extends Pkcs11Object = Pkcs11Object>(baseKey: Pkcs11Object, publicKeyPoint: Buffer, keyProperties: ObjectProperties, kdfName?: string, useCofactor?: boolean, publicPointEncoding?: bigint): Promise<T>;
  deriveKey(baseKey: Pkcs11Object, publicKeyPoint: Buffer, keyProperties: ObjectProperties, kdfName: string = "Raw", useCofactor: boolean = false, publicPointEncoding: bigint = PublicPointEncoding.Raw): Promise<Pkcs11Object> {
    const base = objectState(baseKey);
    if (getSessionState(base.session)! !== getSessionState(this.#session)!) throw new TypeError("Base key must belong to the ECDH Session");
    let point = bytes(publicKeyPoint, "public key point");
    if (typeof useCofactor !== "boolean") throw new TypeError("useCofactor must be boolean");
    if (publicPointEncoding === PublicPointEncoding.Der) {
      if (point[0] !== 4 || point.length < 2) throw new TypeError("Expected a DER OCTET STRING");
      let offset = 2;
      let length = point[1];
      if (length & 0x80) {
        const n = length & 0x7f;
        if (n === 0 || n > 4 || point.length < 2 + n || point[2] === 0) throw new TypeError("Invalid DER length");
        length = 0;
        for (let i = 0; i < n; i++) length = length * 256 + point[offset++];
        if (length < 128) throw new TypeError("Noncanonical DER length");
      }
      if (offset + length !== point.length) throw new TypeError("DER point length mismatch");
      point = point.subarray(offset);
    } else if (publicPointEncoding !== PublicPointEncoding.Raw) throw new TypeError("Unknown public point encoding");
    if (point.length < 2 || ![2, 3, 4].includes(point[0])) throw new TypeError("Expected a SEC1 public point");
    if (kdfName !== "Raw" && !hashData.has(kdfName)) throw new TypeError(`Unsupported ECDH KDF ${kdfName}`);
    const kdf = kdfName === "Raw" ? ck.CKD_NULL : KeyDerivation[`Sha${kdfName.slice(4)}Kdf`];
    if (typeof kdf !== "bigint") throw new TypeError(`Unsupported ECDH KDF ${kdfName}`);
    const entries = entriesOf(keyProperties);
    return objectRun(baseKey, async (native, handle, key) => {
      const curveParams = base.cache.get(ck.CKA_EC_PARAMS);
      if (Buffer.isBuffer(curveParams)) {
        const coordinateLength = CURVE_COORDINATE_LENGTHS.get(curveParams.toString("hex"));
        if (coordinateLength !== undefined && point.length !== coordinateLength * (point[0] === 4 ? 2 : 1) + 1) {
          throw new TypeError(`EC public point of ${point.length} bytes does not match the ${coordinateLength}-byte coordinates of the base key curve (a DER OCTET STRING point requires PublicPointEncoding.Der)`);
        }
      }
      const attrs = template(native, entries);
      const params = new native.types.CK_ECDH1_DERIVE_PARAMS(kdf, 0n, null, BigInt(point.length), ctypes.cast(point, native.types.CK_BYTE_PTR));
      const mech = mechanism(native, useCofactor ? ck.CKM_ECDH1_COFACTOR_DERIVE : ck.CKM_ECDH1_DERIVE, params, [point]);
      try {
        return await created(
          native,
          this.#session,
          "deriveKey",
          1,
          ([out]) => native.C_DeriveKey.callAsync(handle, ctypes.byref(mech.value), key, attrs.attributes, attrs.count, ctypes.byref(out)),
          ([result]) => result,
        );
      } finally {
        void mech.owners;
        releaseTemplate(attrs);
      }
    });
  }
}

async function cancelNative(native: Native, handle: bigint, operation: Operation) {
  if (native.supports("C_SessionCancel")) {
    try {
      await native.C_SessionCancel.callAsync(handle, constant(`CKF_${operation.toUpperCase()}`));
      return;
    } catch (error) {
      if (!(error instanceof ck.CryptokiError) || ![ck.CKR_FUNCTION_NOT_SUPPORTED, ck.CKR_OPERATION_CANCEL_FAILED].includes(error.rv)) throw error;
    }
  }
  try {
    if (operation === "Verify") await native.C_VerifyFinal.callAsync(handle, Buffer.alloc(1), 1n);
    else {
      const discarded = await output(native, `C_${operation}Final`, handle);
      discarded.fill(0);
    }
  } catch (error) {
    if (
      !(error instanceof ck.CryptokiError) ||
      ![ck.CKR_OPERATION_NOT_INITIALIZED, ck.CKR_SIGNATURE_INVALID, ck.CKR_SIGNATURE_LEN_RANGE, ck.CKR_DATA_LEN_RANGE, ck.CKR_ENCRYPTED_DATA_INVALID, ck.CKR_ENCRYPTED_DATA_LEN_RANGE, ck.CKR_USER_NOT_LOGGED_IN].includes(error.rv)
    )
      throw error;
  }
}

function cancelMultipart(operation: Operation | null, native: Native, handle: bigint) {
  return operation === null ? Promise.resolve() : cancelNative(native, handle, operation);
}

function multipartLease(owner: Multipart, operation: Operation, singlePart: boolean) {
  return { owner: new WeakRef(owner), cancel: cancelMultipart.bind(null, singlePart ? null : operation) };
}

export class Multipart {
  #session: Session;
  #key: ObjectHandle | null;
  #operation: Operation;
  #mechanism: Mechanism;
  #authentication: Authentication | undefined;
  #busy = false;
  #started = false;
  #chunks: Buffer[] = [];
  #singlePart: boolean;
  #singleNativeStarted = false;

  constructor(key: typeof construction, session: Session, object: ObjectHandle | null, operation: Operation, mech: Mechanism, authentication?: Authentication) {
    if (key !== construction) throw new TypeError("Use a key's create method to create multipart operations");
    this.#session = session;
    this.#key = object;
    this.#operation = operation;
    this.#mechanism = mech;
    this.#authentication = authentication;
    this.#singlePart = object !== null && !(object instanceof AesKey) && [ck.CKM_RSA_PKCS, ck.CKM_RSA_X_509, ck.CKM_RSA_PKCS_PSS, ck.CKM_RSA_PKCS_OAEP, ck.CKM_RSA_9796, ck.CKM_RSA_X9_31, ck.CKM_ECDSA].includes(mech.value.mechanism);
  }

  #execute<T>(task: (native: Native, handle: bigint) => T | Promise<T>, { start = true, finish = false } = {}) {
    if (this.#busy) return Promise.reject(operationBusy(this.#operation));
    this.#busy = true;
    const state = getSessionState(this.#session)!;
    const promise = run(getSessionOwner(this.#session)!, async (native) => {
      if (state.closed) throw new Error("Cryptoki session is closed or detached");
      await finishAbandonedOperation(native, state);
      if (state.operation && (!("owner" in state.operation) || state.operation.owner.deref() !== this)) throw operationBusy(this.#operation);
      if (start && !this.#started) {
        const key = this.#key ? objectState(this.#key).key : null;
        const parameter = ctypes.byref(this.#mechanism.value);
        const needsContext = this.#operation === "Sign" || (this.#operation === "Decrypt" && !(this.#key instanceof AesKey));
        if (!this.#singlePart && needsContext && !this.#authentication && key !== null) await authenticate(native, state.handle, key);
        if (!this.#singlePart && this.#operation === "Digest") await native.C_DigestInit.callAsync(state.handle, parameter);
        else if (!this.#singlePart) {
          if (key === null) throw new TypeError("Keyed multipart operations require a key");
          await native[`C_${this.#operation}Init`].callAsync(state.handle, parameter, key);
        }
        state.operation = multipartLease(this, this.#operation, this.#singlePart);
        this.#started = true;
        if (!this.#singlePart && needsContext && this.#authentication) {
          try {
            if (key === null) throw new TypeError("Authentication requires a key");
            await authenticate(native, state.handle, key, this.#authentication);
          } catch (error) {
            try {
              await cancelNative(native, state.handle, this.#operation);
              state.operation = null;
              this.#started = false;
            } catch (cleanupError) {
              throw new AggregateError([error, cleanupError], "Multipart authentication and cancellation failed; close the session");
            }
            throw error;
          }
        }
      }
      let result: T;
      try {
        result = await task(native, state.handle);
      } catch (error) {
        if (this.#started && !(state.operation && "failed" in state.operation)) {
          try {
            if (!this.#singlePart || this.#singleNativeStarted) await cancelNative(native, state.handle, this.#operation);
            this.#singleNativeStarted = false;
            state.operation = null;
            this.#started = false;
            for (const chunk of this.#chunks) chunk.fill(0);
            this.#chunks = [];
          } catch (cleanupError) {
            state.operation = { failed: true };
            throw new AggregateError([error, cleanupError], "Multipart operation and cancellation failed; close the session");
          }
        }
        throw error;
      }
      if (finish) {
        state.operation = null;
        this.#started = false;
        this.#singleNativeStarted = false;
      }
      return result;
    });
    return promise.finally(() => {
      this.#busy = false;
    });
  }

  update(data: Buffer) {
    const input = bytes(data, "data");
    return this.#execute(async (native, handle) => {
      if (this.#singlePart) this.#chunks.push(input);
      else if (this.#operation === "Encrypt" || this.#operation === "Decrypt") this.#chunks.push(await output(native, `C_${this.#operation}Update`, handle, input, BigInt(input.length)));
      else await native[`C_${this.#operation}Update`].callAsync(handle, nonNullBuffer(input), BigInt(input.length));
    });
  }

  finishOutput(): Promise<Buffer<ArrayBuffer>> {
    const operation = this.#operation;
    if (operation === "Verify") return Promise.reject(new TypeError("Verification operations require a signature"));
    return this.#execute(
      async (native, handle) => {
        if (this.#singlePart) {
          await this.#initializeSingle(native, handle);
          const input = Buffer.concat(this.#chunks);
          try {
            return Buffer.concat([await output(native, `C_${operation}`, handle, input, BigInt(input.length))]);
          } finally {
            input.fill(0);
            for (const chunk of this.#chunks) chunk.fill(0);
            this.#chunks = [];
          }
        }
        const last = await output(native, `C_${operation}Final`, handle);
        const result = Buffer.concat([...this.#chunks, last]);
        for (const chunk of this.#chunks) chunk.fill(0);
        this.#chunks = [];
        last.fill(0);
        return result;
      },
      { finish: true },
    );
  }

  finishVerify(signature: Buffer) {
    const data = bytes(signature, "signature");
    return this.#execute(
      async (native, handle) => {
        if (this.#singlePart) {
          await this.#initializeSingle(native, handle);
          const input = Buffer.concat(this.#chunks);
          try {
            await native.C_Verify.callAsync(handle, nonNullBuffer(input), BigInt(input.length), nonNullBuffer(data), BigInt(data.length));
          } finally {
            input.fill(0);
            for (const chunk of this.#chunks) chunk.fill(0);
            this.#chunks = [];
          }
        } else await native.C_VerifyFinal.callAsync(handle, nonNullBuffer(data), BigInt(data.length));
        return true;
      },
      { finish: true },
    );
  }

  singleDigest(data: Buffer) {
    const input = bytes(data, "data");
    if (this.#started) return Promise.reject(operationBusy("Digest"));
    return this.#execute((native, handle) => output(native, "C_Digest", handle, input, BigInt(input.length)), { finish: true });
  }

  cancel() {
    if (!this.#started && !this.#busy) return Promise.resolve();
    return this.#execute(
      async (native, handle) => {
        if (this.#started && !this.#singlePart) await cancelNative(native, handle, this.#operation);
        for (const chunk of this.#chunks) chunk.fill(0);
        this.#chunks = [];
      },
      { start: false, finish: true },
    );
  }

  async #initializeSingle(native: Native, handle: bigint) {
    if (!this.#key || this.#operation === "Digest") throw new TypeError("Expected a keyed single-part operation");
    const key = objectState(this.#key).key;
    const needsContext = this.#operation === "Sign" || this.#operation === "Decrypt";
    if (needsContext && !this.#authentication) await authenticate(native, handle, key);
    await native[`C_${this.#operation}Init`].callAsync(handle, ctypes.byref(this.#mechanism.value), key);
    this.#singleNativeStarted = true;
    if (needsContext && this.#authentication) {
      try {
        await authenticate(native, handle, key, this.#authentication);
      } catch (error) {
        try {
          await cancelNative(native, handle, this.#operation);
          this.#singleNativeStarted = false;
        } catch (cleanupError) {
          getSessionState(this.#session)!.operation = { failed: true };
          throw new AggregateError([error, cleanupError], "Multipart authentication and cancellation failed; close the session");
        }
        throw error;
      }
    }
  }

  [Symbol.asyncDispose]() {
    if (getSessionState(this.#session)!.closed) {
      for (const chunk of this.#chunks) chunk.fill(0);
      this.#chunks = [];
      return Promise.resolve();
    }
    return this.cancel();
  }
}

const multipartFactories = new Map<object, (engine: Multipart) => MultipartOperation>();
const multipartStates = new WeakMap<MultipartOperation, Multipart>();

function operationEngine(operation: MultipartOperation) {
  const engine = multipartStates.get(operation);
  if (!engine) throw new TypeError("Expected a Cryptoki multipart operation");
  return engine;
}

class MultipartOperation {
  constructor(guard: typeof construction, engine: Multipart) {
    if (guard !== construction) throw new TypeError("Multipart wrappers must be internally constructed");
    multipartStates.set(this, engine);
  }
  cancel() {
    return operationEngine(this).cancel();
  }
  [Symbol.asyncDispose]() {
    return operationEngine(this)[Symbol.asyncDispose]();
  }
}

export class Hash extends MultipartOperation {
  constructor(session: Session, hashName: string) {
    const state = getSessionState(session)!;
    if (!state) throw new TypeError("Expected a Cryptoki Session");
    const hash = hashData.get(hashName);
    if (!hash) throw new TypeError(`Unsupported hash ${hashName}`);
    const native = stateOf(state.module).native;
    super(construction, new Multipart(construction, session, null, "Digest", mechanism(native, hash.mechanism)));
  }
  update(data: Buffer): Promise<void> {
    return operationEngine(this).update(data);
  }
  final() {
    return operationEngine(this).finishOutput();
  }
  digest(data: Buffer) {
    return operationEngine(this).singleDigest(data);
  }
}

export class AesEncrypt extends MultipartOperation {
  private constructor(guard: typeof construction, engine: Multipart) {
    super(guard, engine);
  }
  static {
    multipartFactories.set(this, (engine) => new AesEncrypt(construction, engine));
  }
  update(data: Buffer): Promise<boolean> {
    return operationEngine(this)
      .update(data)
      .then(() => true);
  }
  encrypt() {
    return operationEngine(this).finishOutput();
  }
}

export class AesDecrypt extends MultipartOperation {
  private constructor(guard: typeof construction, engine: Multipart) {
    super(guard, engine);
  }
  static {
    multipartFactories.set(this, (engine) => new AesDecrypt(construction, engine));
  }
  update(data: Buffer): Promise<boolean> {
    return operationEngine(this)
      .update(data)
      .then(() => true);
  }
  decrypt() {
    return operationEngine(this).finishOutput();
  }
}

export class RsaSign extends MultipartOperation {
  private constructor(guard: typeof construction, engine: Multipart) {
    super(guard, engine);
  }
  static {
    multipartFactories.set(this, (engine) => new RsaSign(construction, engine));
  }
  update(data: Buffer): Promise<void> {
    return operationEngine(this).update(data);
  }
  sign() {
    return operationEngine(this).finishOutput();
  }
}

export class RsaVerify extends MultipartOperation {
  private constructor(guard: typeof construction, engine: Multipart) {
    super(guard, engine);
  }
  static {
    multipartFactories.set(this, (engine) => new RsaVerify(construction, engine));
  }
  update(data: Buffer): Promise<boolean> {
    return operationEngine(this)
      .update(data)
      .then(() => true);
  }
  verify(signature: Buffer) {
    return operationEngine(this).finishVerify(signature);
  }
}

export class RsaEncrypt extends MultipartOperation {
  private constructor(guard: typeof construction, engine: Multipart) {
    super(guard, engine);
  }
  static {
    multipartFactories.set(this, (engine) => new RsaEncrypt(construction, engine));
  }
  update(data: Buffer): Promise<boolean> {
    return operationEngine(this)
      .update(data)
      .then(() => true);
  }
  encrypt() {
    return operationEngine(this).finishOutput();
  }
}

export class RsaDecrypt extends MultipartOperation {
  private constructor(guard: typeof construction, engine: Multipart) {
    super(guard, engine);
  }
  static {
    multipartFactories.set(this, (engine) => new RsaDecrypt(construction, engine));
  }
  update(data: Buffer): Promise<void> {
    return operationEngine(this).update(data);
  }
  decrypt() {
    return operationEngine(this).finishOutput();
  }
}

export class EcdsaSign extends MultipartOperation {
  private constructor(guard: typeof construction, engine: Multipart) {
    super(guard, engine);
  }
  static {
    multipartFactories.set(this, (engine) => new EcdsaSign(construction, engine));
  }
  update(data: Buffer): Promise<void> {
    return operationEngine(this).update(data);
  }
  sign() {
    return operationEngine(this).finishOutput();
  }
}

export class EcdsaVerify extends MultipartOperation {
  private constructor(guard: typeof construction, engine: Multipart) {
    super(guard, engine);
  }
  static {
    multipartFactories.set(this, (engine) => new EcdsaVerify(construction, engine));
  }
  update(data: Buffer): Promise<boolean> {
    return operationEngine(this)
      .update(data)
      .then(() => true);
  }
  verify(signature: Buffer) {
    return operationEngine(this).finishVerify(signature);
  }
}

function createMultipart(object: AesKey, operation: "Encrypt", build: MechanismBuilder): Promise<AesEncrypt>;

function createMultipart(object: AesKey, operation: "Decrypt", build: MechanismBuilder): Promise<AesDecrypt>;

function createMultipart(object: RsaPublicKey, operation: "Verify", build: MechanismBuilder): Promise<RsaVerify>;

function createMultipart(object: RsaPublicKey, operation: "Encrypt", build: MechanismBuilder): Promise<RsaEncrypt>;

function createMultipart(object: RsaPrivateKey, operation: "Sign", build: MechanismBuilder, authentication?: Authentication): Promise<RsaSign>;

function createMultipart(object: RsaPrivateKey, operation: "Decrypt", build: MechanismBuilder, authentication?: Authentication): Promise<RsaDecrypt>;

function createMultipart(object: EcdsaPublicKey, operation: "Verify", build: MechanismBuilder): Promise<EcdsaVerify>;

function createMultipart(object: EcdsaPrivateKey, operation: "Sign", build: MechanismBuilder, authentication?: Authentication): Promise<EcdsaSign>;

function createMultipart(object: ObjectHandle, operation: Exclude<Operation, "Digest">, build: MechanismBuilder, authentication?: Authentication) {
  validateAuthentication(authentication);
  const state = objectState(object);
  const native = stateOf(getSessionState(state.session)!.module).native;
  const Type =
    object instanceof AesKey
      ? operation === "Encrypt"
        ? AesEncrypt
        : AesDecrypt
      : object instanceof RsaPublicKey
        ? operation === "Verify"
          ? RsaVerify
          : RsaEncrypt
        : object instanceof RsaPrivateKey
          ? operation === "Sign"
            ? RsaSign
            : RsaDecrypt
          : object instanceof EcdsaPublicKey
            ? EcdsaVerify
            : EcdsaSign;
  const engine = new Multipart(construction, state.session, object, operation, build(native), authentication);
  return Promise.resolve(multipartFactories.get(Type)!(engine));
}
