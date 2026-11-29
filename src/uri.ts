import { ck } from "./low-level/index.ts";
import type { UriAttributes, UriResolveOptions, UriResolution, ObjectProperty } from "./types.ts";
import { JSObject, LoginPolicy } from "./constants.ts";
import { isAbsolute, join } from "node:path";
import { pinCopy, nativeError } from "./native.ts";
import { fileURLToPath } from "node:url";
import { readFileSync, existsSync, statSync } from "node:fs";
import type { Session, Slot } from "./runtime.ts";
import { Module } from "./runtime.ts";
import { Object, ObjectProperties } from "./objects.ts";

type UriTextKey = { [K in keyof UriAttributes]-?: NonNullable<UriAttributes[K]> extends string ? K : never }[keyof UriAttributes];

type UriFieldKey = UriTextKey | "id" | "slotId" | "libraryVersion";

const uriPathFields = {
  token: "token",
  manufacturer: "manufacturer",
  serial: "serial",
  model: "model",
  object: "object",
  type: "type",
  id: "id",
  "library-manufacturer": "libraryManufacturer",
  "library-description": "libraryDescription",
  "library-version": "libraryVersion",
  "slot-description": "slotDescription",
  "slot-manufacturer": "slotManufacturer",
  "slot-id": "slotId",
} as const satisfies Record<string, UriFieldKey>;

const uriQueryFields = { "pin-value": "pinValue", "pin-source": "pinSource", "module-name": "moduleName", "module-path": "modulePath" } as const satisfies Record<string, UriTextKey>;

function uriDecode(value: string) {
  let decoded: string;
  try {
    decoded = decodeURIComponent(value);
  } catch (error) {
    throw new TypeError("Invalid UTF-8 or percent encoding in PKCS #11 URI", { cause: error });
  }
  if (decoded.includes("\0")) throw new TypeError("embedded NUL byte in textual attribute");
  return decoded;
}

function validateUriValue(value: string, query: boolean) {
  const allowed = query ? /^[a-z\d\-._~:[\]@!$'()*+,=/?|]$/i : /^[a-z\d\-._~:[\]@!$'()*+,=&]$/i;
  for (let i = 0; i < value.length; i++) {
    if (value[i] === "%") {
      if (value.length - i < 3) throw new TypeError("truncated percent-encoding");
      if (!/^[\da-f]{2}$/i.test(value.slice(i + 1, i + 3))) throw new TypeError("invalid percent-encoding");
      i += 2;
    } else if (!allowed.test(value[i])) throw new TypeError("invalid raw character in URI attribute value");
  }
}

function uriId(value: string) {
  const result = [];
  for (let i = 0; i < value.length; i++) {
    if (value[i] === "%") {
      if (!/^[\da-f]{2}$/i.test(value.slice(i + 1, i + 3))) throw new TypeError("Invalid binary ID percent encoding");
      result.push(Number.parseInt(value.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      const code = value.charCodeAt(i);
      if (code > 0x7f) throw new TypeError("Binary URI IDs must use percent encoding for non-ASCII bytes");
      result.push(code);
    }
  }
  return Buffer.from(result);
}

function uriEncodeBytes(buffer: Buffer): string {
  let out = "";
  for (let i = 0; i < buffer.length; i++) out += `%${buffer[i].toString(16).padStart(2, "0").toUpperCase()}`;
  return out;
}

function uriEncode(value: string | Buffer) {
  if (Buffer.isBuffer(value)) return uriEncodeBytes(value);
  return encodeURIComponent(value).replace(/[!'()*]/g, (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`);
}

export class URI {
  #attributes: UriAttributes = {};

  constructor(uri: string, strict: boolean = true) {
    if (typeof uri !== "string" || !/^pkcs11:/i.test(uri)) throw new TypeError("missing 'pkcs11:' scheme");
    if (typeof strict !== "boolean") throw new TypeError("strict must be boolean");
    const body = uri.slice(7);
    const queryIndex = body.indexOf("?");
    const path = queryIndex < 0 ? body : body.slice(0, queryIndex);
    const query = queryIndex < 0 ? "" : body.slice(queryIndex + 1);
    const seen = new Set();
    const components: [string, string, Readonly<Record<string, UriFieldKey>>, "vendorPath" | "vendorQuery"][] = [
      [path, ";", uriPathFields, "vendorPath"],
      [query, "&", uriQueryFields, "vendorQuery"],
    ];
    for (const [part, separator, fields, vendorKey] of components) {
      if (!part) continue;
      for (const item of part.split(separator)) {
        const eq = item.indexOf("=");
        if (eq <= 0) throw new TypeError("URI attributes require a name and a value");
        const name = item.slice(0, eq);
        if (!/^[a-z][a-z0-9-]*$/.test(name)) throw new TypeError("Invalid URI attribute name");
        if (seen.has(name)) {
          const component = vendorKey === "vendorPath" ? "path" : name === "module-path" || name === "module-name" ? "module" : "query";
          throw new TypeError(`duplicate ${component} attribute '${name}'`);
        }
        seen.add(name);
        const key = JSObject.hasOwn(fields, name) ? fields[name] : undefined;
        const encoded = item.slice(eq + 1);
        validateUriValue(encoded, vendorKey === "vendorQuery");
        if (!key) {
          if (strict && (JSObject.hasOwn(uriPathFields, name) || JSObject.hasOwn(uriQueryFields, name))) throw new TypeError(`attribute '${name}' in the wrong URI component`);
          const value = name === "id" ? uriId(encoded) : uriDecode(encoded);
          (this.#attributes[vendorKey] ??= []).push([name, value]);
          (this.#attributes.vendor ??= {})[name] = value;
          continue;
        }
        if (key === "id") {
          this.#attributes.id = uriId(encoded);
          continue;
        }
        const value = uriDecode(encoded);
        if (key === "slotId") {
          if (!/^\d+$/.test(value)) throw new TypeError("URI slot-id must be an unsigned decimal integer");
          this.#attributes.slotId = BigInt(value);
        } else if (key === "libraryVersion") {
          const match = /^(\d+)(?:\.(\d+))?$/.exec(value);
          if (!match || Number(match[1]) > 255 || Number(match[2] ?? 0) > 255) throw new TypeError("Invalid URI library-version");
          this.#attributes.libraryVersion = { major: Number(match[1]), minor: Number(match[2] ?? 0) };
        } else if (key === "type") {
          if (value !== "public" && value !== "private" && value !== "cert" && value !== "secret-key" && value !== "data") throw new TypeError(`invalid object 'type': ${value}`);
          this.#attributes.type = value;
        } else {
          this.#attributes[key] = value;
        }
      }
    }
    if ("pinValue" in this.#attributes && "pinSource" in this.#attributes) throw new TypeError("both 'pin-source' and 'pin-value' present");
  }

  get attributes() {
    const result = structuredClone(this.#attributes);
    if (this.#attributes.id !== undefined) result.id = Buffer.from(this.#attributes.id);
    return result;
  }

  toString() {
    const path = [];
    const query = [];
    for (const [name, key] of JSObject.entries(uriPathFields)) {
      if (!(key in this.#attributes)) continue;
      const encoded =
        key === "id"
          ? [...this.#attributes.id!].map((byte) => `%${byte.toString(16).padStart(2, "0").toUpperCase()}`).join("")
          : key === "libraryVersion"
            ? `${this.#attributes.libraryVersion!.major}.${this.#attributes.libraryVersion!.minor}`
            : uriEncode(String(this.#attributes[key]));
      path.push(`${name}=${encoded}`);
    }
    for (const [name, value] of this.#attributes.vendorPath ?? []) path.push(`${name}=${uriEncode(value)}`);
    for (const [name, key] of JSObject.entries(uriQueryFields)) {
      if (key in this.#attributes) query.push(`${name}=${uriEncode(this.#attributes[key]!)}`);
    }
    for (const [name, value] of this.#attributes.vendorQuery ?? []) query.push(`${name}=${uriEncode(value)}`);
    return `pkcs11:${path.join(";")}${query.length ? `?${query.join("&")}` : ""}`;
  }

  resolve(options: UriResolveOptions = {}): Promise<UriResolution> {
    if (options === null || typeof options !== "object") throw new TypeError("URI resolution options must be an object");
    if (options.readOnly !== undefined && typeof options.readOnly !== "boolean") throw new TypeError("readOnly must be a boolean");
    if (options.moduleSearchPaths !== undefined && (!Array.isArray(options.moduleSearchPaths) || options.moduleSearchPaths.some((entry) => typeof entry !== "string" || !isAbsolute(entry))))
      throw new TypeError("Module search paths must be absolute directories");
    if (options.login !== undefined && ![LoginPolicy.Auto, LoginPolicy.Always, LoginPolicy.Never].some((value) => value === options.login)) throw new TypeError("login must be a LoginPolicy BigInt value (0n, 1n or 2n)");
    return this.#resolve(options);
  }

  async #resolve(options: UriResolveOptions): Promise<UriResolution> {
    const attr = this.#attributes;
    if ((attr.vendorPath?.length ?? 0) !== 0 || (attr.vendorQuery?.length ?? 0) !== 0) throw new TypeError("Vendor URI matching and resolution require a vendor-specific resolver");
    const policy = options.login ?? LoginPolicy.Auto;
    if (options.allowModuleAttributes !== undefined && typeof options.allowModuleAttributes !== "boolean") throw new TypeError("allowModuleAttributes must be boolean");
    if (!options.module && options.allowModuleAttributes === false && (attr.modulePath !== undefined || attr.moduleName !== undefined)) throw new TypeError("uri_module_attributes_not_allowed");
    const allowed = options.allowedPinSources ?? ["file", "env"];
    if (!Array.isArray(allowed) || allowed.some((scheme) => scheme !== "file" && scheme !== "env")) throw new TypeError("allowedPinSources may contain only file and env");
    let pin;
    if (policy !== LoginPolicy.Never && options.pin !== undefined) pin = pinCopy(options.pin);
    else if (policy !== LoginPolicy.Never && attr.pinValue !== undefined) pin = Buffer.from(attr.pinValue);
    else if (policy !== LoginPolicy.Never && attr.pinSource !== undefined) {
      const separator = attr.pinSource.indexOf(":");
      const scheme = attr.pinSource.slice(0, separator);
      if ((scheme !== "env" && scheme !== "file") || !allowed.includes(scheme)) throw new TypeError(`uri_pin_source_not_allowed: ${scheme}`);
      if (scheme === "env") {
        const name = attr.pinSource.slice(separator + 1);
        if (!name || !process.env[name]) throw new Error("URI PIN environment variable is not set or empty");
        pin = Buffer.from(process.env[name]);
      } else {
        const file = attr.pinSource.startsWith("file://") ? fileURLToPath(attr.pinSource) : attr.pinSource.slice(separator + 1);
        pin = readFileSync(file);
        let length = pin.length;
        while (length > 0 && (pin[length - 1] === 10 || pin[length - 1] === 13)) length--;
        pin.fill(0, length);
        pin = pin.subarray(0, length);
      }
    }
    let module = options.module;
    let owned = false;
    const opened: Session[] = [];
    const matches: UriResolution["matches"] = [];
    let disposal: Promise<void> | undefined;
    const dispose = (): Promise<void> => {
      if (disposal) return disposal;
      disposal = (async () => {
        const errors = [];
        for (const session of [...opened].reverse()) {
          try {
            await session.close();
          } catch (error) {
            errors.push(error);
          }
        }
        if (owned && module) {
          try {
            await module.release(true);
          } catch (error) {
            errors.push(error);
          }
        }
        if (errors.length) throw new AggregateError(errors, "URI resolution cleanup failed");
      })().catch((error) => {
        disposal = undefined;
        throw error;
      });
      return disposal;
    };
    try {
      if (module !== undefined && !(module instanceof Module)) throw new TypeError("URI module must be a high-level Module");
      if (!module) {
        let path = attr.modulePath;
        const paths = [...(options.moduleSearchPaths ?? [])];
        if (path !== undefined) {
          if (!isAbsolute(path)) throw new TypeError("uri_module_path_not_absolute");
          if (existsSync(path) && statSync(path).isDirectory()) {
            if (!attr.moduleName) throw new TypeError("uri_module_path_is_directory");
            paths.unshift(path);
            path = undefined;
          }
        }
        if (path === undefined && attr.moduleName !== undefined) {
          if (/[\\/]/.test(attr.moduleName) || attr.moduleName === "." || attr.moduleName === "..") throw new TypeError("uri_module_name_not_a_name");
          const names = [...new Set([attr.moduleName, attr.moduleName.toLowerCase()])].flatMap((name) => [name, `${name}.dll`, `lib${name}.so`, `${name}.so`, `lib${name}.dylib`, `${name}.dylib`]);
          path = paths.flatMap((directory) => names.map((name) => join(directory, name))).find((candidate) => existsSync(candidate) && statSync(candidate).isFile());
        }
        if (!path) throw new Error("URI resolution requires a Module or a resolvable module-path/module-name");
        module = await Module.load(path, options.moduleOptions ?? {});
        owned = true;
      }
      const info = await module.getInfo();
      const libraryMatches =
        (attr.libraryManufacturer === undefined || attr.libraryManufacturer === info.manufacturerID) &&
        (attr.libraryDescription === undefined || attr.libraryDescription === info.libraryDescription) &&
        (attr.libraryVersion === undefined || (attr.libraryVersion.major === info.libraryVersion.major && attr.libraryVersion.minor === info.libraryVersion.minor));
      const slots: Slot[] = [];
      if (libraryMatches)
        for (const slot of await module.getSlots(true)) {
          if (attr.slotId !== undefined && attr.slotId !== slot.slotId) continue;
          const slotInfo = await slot.getSlotInfo();
          if (attr.slotDescription !== undefined && attr.slotDescription !== slotInfo.slotDescription) continue;
          if (attr.slotManufacturer !== undefined && attr.slotManufacturer !== slotInfo.manufacturerID) continue;
          const token = await slot.getTokenInfo();
          if (
            (
              [
                ["token", "label"],
                ["manufacturer", "manufacturerID"],
                ["serial", "serialNumber"],
                ["model", "model"],
              ] as const
            ).some(([name, field]) => attr[name] !== undefined && attr[name] !== token[field])
          )
            continue;
          if (!(token.flags.value & ck.CKF_TOKEN_INITIALIZED)) continue;
          slots.push(slot);
        }
      if (slots.length === 0) throw nativeError(ck.CKR_TOKEN_NOT_PRESENT, "URI.resolve");
      const needsLogin = policy === LoginPolicy.Always || (policy === LoginPolicy.Auto && pin !== undefined);
      if (needsLogin && slots.length !== 1) throw new TypeError("uri_login_ambiguous: authentication requires a single matching token");
      for (const slot of slots) {
        const session = await slot.openSession({ readOnly: options.readOnly ?? true });
        opened.push(session);
        if (needsLogin) {
          const token = await slot.getTokenInfo();
          const protectedPath = (token.flags.value & ck.CKF_PROTECTED_AUTHENTICATION_PATH) !== 0n;
          if (pin === undefined && !protectedPath) throw new Error("URI token requires login but no PIN was provided");
          try {
            await session.login(options.userType ?? ck.CKU_USER, pin ?? null);
          } catch (error) {
            if (!(error instanceof ck.CryptokiError) || error.rv !== ck.CKR_USER_ALREADY_LOGGED_IN) throw error;
          }
        }
        const entries: ObjectProperty[] = [];
        if (attr.object !== undefined) entries.push({ type: ck.CKA_LABEL, value: attr.object });
        if (attr.id !== undefined) entries.push({ type: ck.CKA_ID, value: attr.id });
        if (attr.type !== undefined) entries.push({ type: ck.CKA_CLASS, value: { public: ck.CKO_PUBLIC_KEY, private: ck.CKO_PRIVATE_KEY, cert: ck.CKO_CERTIFICATE, "secret-key": ck.CKO_SECRET_KEY, data: ck.CKO_DATA }[attr.type] });
        matches.push({ slot, session, objects: await Object.search(session, new ObjectProperties(entries)) });
      }
      return { module, matches, [Symbol.asyncDispose]: dispose };
    } catch (error) {
      try {
        await dispose();
      } catch (cleanupError) {
        throw new AggregateError([error, cleanupError], "URI resolution and cleanup failed");
      }
      throw error;
    } finally {
      pin?.fill(0);
    }
  }
}
