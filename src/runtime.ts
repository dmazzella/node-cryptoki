import { ck } from "./low-level/index.ts";
import * as ctypes from "node-ctypes";
import { setTimeout as wait } from "node:timers/promises";
import type { Multipart } from "./objects.ts";
import type { Native } from "./native.ts";
import type { ModuleOptions, Pin } from "./types.ts";
import { JSObject, named, MechanismType } from "./constants.ts";
import { checkResult, nativeError, getInfo, enumerate, identifier, pinCopy } from "./native.ts";

export interface SharedObject {
  destroyed: boolean;
  private?: boolean;
}

interface SessionStateData {
  module: Module;
  slot: Slot;
  handle: bigint;
  closed: boolean;
  objects: Map<bigint, SharedObject>;
  operation: { owner: WeakRef<Multipart>; cancel: (native: Native, handle: bigint) => Promise<void> } | { failed: true } | null;
  aliases: Map<WeakRef<Session>, Module>;
}

interface SlotEventState {
  snapshot: Map<bigint, boolean>;
  pending: bigint[];
  software: boolean;
  active: boolean;
}

interface Runtime {
  key: bigint;
  native: Native;
  borrowed: boolean;
  ownsInitialization: boolean;
  references: number;
  tail: Promise<void>;
  handles: Map<bigint, SessionStateData>;
  finalizing: boolean;
  slotEvents: SlotEventState;
}

interface ModuleState {
  native: Native;
  runtime: Runtime;
  sessions: Map<WeakRef<Session>, SessionStateData>;
  handles: Runtime["handles"];
  closed: boolean;
  closing: boolean;
  suspended?: boolean;
  releaseFinalizing?: boolean;
  release: Promise<void> | null;
  tail: Promise<void>;
  path: string;
  options: ModuleOptions;
  slotEventAbort: AbortController;
  lifecycle: Promise<void>;
}

export const construction = Symbol("high-level Cryptoki resource");

const modules = new WeakMap<Module, ModuleState>();

const sessions = new WeakMap<Session, SessionStateData>();

const slotOwners = new WeakMap<Slot, Module>();
const slotStates = new WeakMap<Slot, ModuleState>();

const sessionOwners = new WeakMap<Session, Module>();

const runtimes = new Map<bigint, Runtime>();

let loading = Promise.resolve();

export function getSessionState(session: Session): SessionStateData | undefined {
  return sessions.get(session);
}

export function getSessionOwner(session: Session): Module | undefined {
  return sessionOwners.get(session);
}

export function hasSession(session: Session): boolean {
  return sessions.has(session);
}

export function retainSession(session: Session): Session {
  const state = sessions.get(session);
  if (!state || state.closed) throw new Error("Cryptoki session is closed or detached");
  return new Session(construction, sessionOwners.get(session)!, state.slot, state.handle);
}

export function stateOf(module: Module): ModuleState {
  const state = modules.get(module);
  if (!state) throw new TypeError("Expected a high-level Cryptoki Module");
  return state;
}

export function run<T>(module: Module, operation: (native: Native) => T | Promise<T>): Promise<T> {
  const state = stateOf(module);
  if (state.closed || state.closing || state.suspended) return Promise.reject(new Error("Cryptoki module is closing or closed"));
  const result = state.tail.then(() => operation(state.native));
  // Keep the queue usable after a failed call; the caller receives the original rejection.
  state.tail = result.then(
    () => undefined,
    () => undefined,
  );
  return result;
}

async function closeSessionState(native: Native, state: SessionStateData): Promise<void> {
  if (state.closed) return;
  await native.C_CloseSession.callAsync(state.handle);
  state.closed = true;
  for (const [alias, owner] of state.aliases) stateOf(owner).sessions.delete(alias);
  stateOf(state.module).handles.delete(state.handle);
}

const sessionFinalizers = new FinalizationRegistry<{ state: SessionStateData; alias: WeakRef<Session>; owner: Module }>(({ state, alias, owner }) => {
  state.aliases.delete(alias);
  const module = stateOf(owner);
  if (state.closed || [...state.aliases.keys()].some((reference) => reference.deref())) {
    module.sessions.delete(alias);
    return;
  }
  if (module.closed || module.closing || module.suspended) return;
  void run(owner, (native) => closeSessionState(native, state)).then(
    () => module.sessions.delete(alias),
    (error: unknown) => process.emitWarning(error instanceof Error ? error : String(error)),
  );
});

export async function finishAbandonedOperation(native: Native, state: SessionStateData) {
  const operation = state.operation;
  if (operation && "owner" in operation && !operation.owner.deref()) {
    try {
      await operation.cancel(native, state.handle);
      state.operation = null;
    } catch (error) {
      state.operation = { failed: true };
      throw error;
    }
  }
}

export function operationBusy(operation: string) {
  const error = nativeError(ck.CKR_OPERATION_ACTIVE, `begin_operation:${operation}`);
  error.message = `operation_busy: ${error.message}`;
  return error;
}

export function sessionRun<T>(session: Session, operation: (native: Native, handle: bigint, state: SessionStateData) => T | Promise<T>, allowActiveOperation = false, operationName = "Session"): Promise<T> {
  const state = sessions.get(session)!;
  if (!state) throw new TypeError("Expected a Cryptoki Session");
  return run(sessionOwners.get(session)!, async (native) => {
    if (state.closed) throw new Error("Cryptoki session is closed or detached");
    await finishAbandonedOperation(native, state);
    if (state.operation && !allowActiveOperation) throw operationBusy(operationName);
    return operation(native, state.handle, state);
  });
}

async function scanSlots(native: Native): Promise<Map<bigint, boolean>> {
  try {
    for (let attempt = 0; ; attempt++) {
      const ids = await enumerate(native, "C_GetSlotList", ck.CK_FALSE);
      const snapshot = new Map<bigint, boolean>();
      let vanished = false;
      for (const id of ids) {
        const info = new native.types.CK_SLOT_INFO();
        try {
          await native.C_GetSlotInfo.callAsync(id, ctypes.byref(info));
          snapshot.set(id, (info.flags & ck.CKF_TOKEN_PRESENT) !== 0n);
        } catch (error) {
          if (!(error instanceof ck.CryptokiError) || (error.rv !== ck.CKR_SLOT_ID_INVALID && error.rv !== ck.CKR_DEVICE_REMOVED)) throw error;
          vanished = true;
        }
      }
      if (!vanished || attempt === 2) return snapshot;
    }
  } catch (cause) {
    const error = nativeError(ck.CKR_FUNCTION_FAILED, "C_WaitForSlotEvent");
    error.cause = cause;
    throw error;
  }
}

async function pollSlotEvent(native: Native, events: SlotEventState): Promise<bigint> {
  if (!events.software) {
    const slot = new native.types.CK_SLOT_ID();
    try {
      await native.C_WaitForSlotEvent.callAsync(ck.CKF_DONT_BLOCK, ctypes.byref(slot), null);
      return slot.value;
    } catch (error) {
      if (!(error instanceof ck.UnavailableFunctionError) && !(error instanceof ck.CryptokiError && error.rv === ck.CKR_FUNCTION_NOT_SUPPORTED)) throw error;
      events.software = true;
    }
  }
  if (events.pending.length === 0) {
    const current = await scanSlots(native);
    events.pending = [...new Set([...events.snapshot.keys(), ...current.keys()])].filter((id) => events.snapshot.get(id) !== current.get(id)).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    events.snapshot = current;
  }
  const id = events.pending.shift();
  if (id === undefined) throw nativeError(ck.CKR_NO_EVENT, "C_WaitForSlotEvent");
  return id;
}

export class Module {
  constructor(key: typeof construction, runtime: Runtime) {
    if (key !== construction) throw new TypeError("Use Module.load() to create a module");
    const state: ModuleState = {
      native: runtime.native,
      runtime,
      sessions: new Map(),
      handles: runtime.handles,
      closed: false,
      closing: false,
      release: null,
      tail: runtime.tail,
      path: "",
      options: {},
      slotEventAbort: new AbortController(),
      lifecycle: Promise.resolve(),
    };
    JSObject.defineProperty(state, "tail", {
      get: () => runtime.tail,
      set: (value: Promise<void>) => {
        runtime.tail = value;
      },
    });
    modules.set(this, state);
  }

  static async load(path: string, options: ModuleOptions = {}): Promise<Module> {
    if (!options || typeof options !== "object" || Array.isArray(options)) throw new TypeError("options must be an object");
    const { version = "auto", types: rawTypes = ck.types, borrowedInitialization = "serialized" } = options;
    const types = rawTypes;
    if (typeof path !== "string" || path.length === 0) throw new TypeError("An explicit PKCS #11 library path is required");
    if (!["auto", "2.20", "2.40", "3.0", "3.1", "3.2"].includes(version)) throw new RangeError("Unsupported Cryptoki interface version");
    if (!types || typeof types.CK_C_GetFunctionList !== "function") throw new TypeError("types must be a createTypes() result");
    if (!["serialized", "concurrent"].includes(borrowedInitialization)) throw new TypeError("borrowedInitialization must be serialized or concurrent");
    const result = loading.then(async () => {
      // The export address identifies the loaded image even through path aliases.
      const probe = new ctypes.CDLL(path);
      try {
        const key = probe.symbol("C_GetFunctionList");
        let runtime = runtimes.get(key);
        if (runtime) {
          if (ctypes.sizeof(types.CK_FUNCTION_LIST) !== ctypes.sizeof(runtime.native.types.CK_FUNCTION_LIST) || ctypes.sizeof(types.CK_TOKEN_INFO) !== ctypes.sizeof(runtime.native.types.CK_TOKEN_INFO))
            throw new TypeError("A loaded Module already uses a different provider ABI");
          if (version !== "auto" && version !== runtime.native.version) throw new Error("Release existing Modules before selecting a different provider interface");
          if (runtime.finalizing) throw new Error("Provider runtime is being released; retry Module.load()");
        } else {
          const native = new ck.Cryptoki(path, { version, types: rawTypes });
          native.errcheck = checkResult;
          let borrowed = false;
          let initialized = false;
          try {
            try {
              const args = new types.CK_C_INITIALIZE_ARGS();
              args.flags = ck.CKF_OS_LOCKING_OK;
              await native.C_Initialize.callAsync(ctypes.byref(args));
              initialized = true;
            } catch (error) {
              if (error instanceof ck.CryptokiError && error.rv === ck.CKR_CRYPTOKI_ALREADY_INITIALIZED) borrowed = true;
              else throw error;
            }
            const snapshot = await scanSlots(native);
            runtime = { key, native, borrowed, ownsInitialization: !borrowed, references: 0, tail: Promise.resolve(), handles: new Map(), finalizing: false, slotEvents: { snapshot, pending: [], software: false, active: false } };
          } catch (error) {
            const errors: unknown[] = [error];
            if (initialized) {
              try {
                await native.C_Finalize.callAsync(null);
              } catch (cleanupError) {
                errors.push(cleanupError);
              }
            }
            try {
              native.close();
            } catch (cleanupError) {
              errors.push(cleanupError);
            }
            if (errors.length > 1) throw new AggregateError(errors, "Cryptoki initialization and library cleanup failed");
            throw error;
          }
          runtimes.set(key, runtime);
        }
        runtime.references++;
        const module = new Module(construction, runtime);
        stateOf(module).path = path;
        stateOf(module).options = { version, types: rawTypes, borrowedInitialization };
        return module;
      } finally {
        probe.close();
      }
    });
    loading = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }

  get version() {
    return stateOf(this).native.version;
  }

  getInfo() {
    return run(this, (native) => getInfo(native, "C_GetInfo"));
  }

  getInitialization() {
    return { borrowed: stateOf(this).runtime.borrowed, serialized: true };
  }

  reload(): Promise<void> {
    const state = stateOf(this);
    const result = state.lifecycle.then(async () => {
      const state = stateOf(this);
      if (state.closed && !state.suspended) throw new Error("Cannot reload a finalized module");
      await this.#release(true);
      const replacement = await Module.load(state.path, state.options);
      const current = stateOf(replacement);
      current.lifecycle = result;
      modules.set(this, current);
      modules.delete(replacement);
    });
    state.lifecycle = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }

  async waitForSlotEvent(flags: bigint): Promise<Slot> {
    if (flags !== 0n && flags !== ck.CKF_DONT_BLOCK) throw new TypeError("Slot event flags must be 0n or Flag.DontBlock");
    const state = stateOf(this);
    const events = state.runtime.slotEvents;
    const signal = state.slotEventAbort.signal;
    const assertActive = () => {
      if (signal.aborted || state.closed || state.closing || state.suspended || stateOf(this) !== state) throw nativeError(ck.CKR_CRYPTOKI_NOT_INITIALIZED, "C_WaitForSlotEvent");
    };
    assertActive();
    if (events.active) throw nativeError(ck.CKR_FUNCTION_FAILED, "C_WaitForSlotEvent");
    events.active = true;
    try {
      for (;;) {
        try {
          const id = await run(this, (native) => {
            assertActive();
            return pollSlotEvent(native, events);
          });
          assertActive();
          return new Slot(this, id);
        } catch (error) {
          assertActive();
          if (!(error instanceof ck.CryptokiError) || error.rv !== ck.CKR_NO_EVENT || flags === ck.CKF_DONT_BLOCK) throw error;
        }
        try {
          await wait(100, undefined, { signal });
        } catch (error) {
          assertActive();
          throw error;
        }
      }
    } finally {
      events.active = false;
    }
  }

  getSlots(tokenPresent = false) {
    if (typeof tokenPresent !== "boolean") throw new TypeError("tokenPresent must be a boolean");
    return run(this, async (native) => {
      const ids = await enumerate(native, "C_GetSlotList", tokenPresent ? ck.CK_TRUE : ck.CK_FALSE);
      return ids.map((id) => new Slot(this, id));
    });
  }

  release(finalize = false): Promise<void> {
    if (typeof finalize !== "boolean") throw new TypeError("finalize must be boolean");
    const state = stateOf(this);
    state.slotEventAbort.abort();
    const result = state.lifecycle.then(() => this.#release(finalize));
    state.lifecycle = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }

  #release(finalize: boolean): Promise<void> {
    if (typeof finalize !== "boolean") throw new TypeError("finalize must be boolean");
    const state = stateOf(this);
    state.slotEventAbort.abort();
    if (state.closed) return Promise.resolve();
    if (state.suspended && !finalize) return Promise.resolve();
    if (state.release) return finalize && !state.releaseFinalizing ? state.release.then(() => this.release(true)) : state.release;
    state.closing = true;
    state.releaseFinalizing = finalize;
    state.release = state.tail
      .then(async () => {
        if (!finalize) {
          state.suspended = true;
          return;
        }
        const errors: unknown[] = [];
        for (const session of new Set(state.sessions.values())) {
          try {
            await closeSessionState(state.native, session);
          } catch (error) {
            errors.push(error);
          }
        }
        // Do not finalize or unload while a session could still be in use.
        if (errors.length) throw new AggregateError(errors, "Could not close all Cryptoki sessions; release can be retried");
        const runtime = state.runtime;
        if (runtime.references === 1) {
          runtime.finalizing = true;
          try {
            if (runtime.ownsInitialization) {
              await state.native.C_Finalize.callAsync(null);
              runtime.ownsInitialization = false;
            }
            state.native.close();
            runtimes.delete(runtime.key);
          } finally {
            runtime.finalizing = false;
          }
        }
        runtime.references--;
        state.closed = true;
      })
      .finally(() => {
        state.closing = false;
        state.release = null;
      });
    state.tail = state.release.then(
      () => undefined,
      () => undefined,
    );
    return state.release;
  }

  [Symbol.asyncDispose]() {
    return this.release(true);
  }
}

export class Slot {
  #module: Module;
  #id: bigint;
  #state: ModuleState;

  constructor(module: Module, slotID: bigint) {
    const state = stateOf(module);
    this.#id = identifier(slotID, state.native.types.CK_SLOT_ID, "slotID");
    this.#state = state;
    this.#module = module;
    slotOwners.set(this, module);
    slotStates.set(this, state);
  }

  get slotID() {
    return this.#id;
  }

  get slotId() {
    return this.#id;
  }

  static getAvailableSlots(module: Module, tokenPresent = false) {
    return module.getSlots(tokenPresent);
  }

  getSlotInfo() {
    if (stateOf(this.#module) !== this.#state) return Promise.reject(new Error("Cryptoki slot belongs to a retired module"));
    return run(this.#module, (native) => getInfo(native, "C_GetSlotInfo", this.#id));
  }

  getTokenInfo() {
    if (stateOf(this.#module) !== this.#state) return Promise.reject(new Error("Cryptoki slot belongs to a retired module"));
    return run(this.#module, (native) => getInfo(native, "C_GetTokenInfo", this.#id));
  }

  getMechanismList() {
    if (stateOf(this.#module) !== this.#state) return Promise.reject(new Error("Cryptoki slot belongs to a retired module"));
    return run(this.#module, async (native) => (await enumerate(native, "C_GetMechanismList", this.#id)).map((value) => named(value, MechanismType)));
  }

  getMechanismInfo(mechanism: bigint) {
    if (stateOf(this.#module) !== this.#state) return Promise.reject(new Error("Cryptoki slot belongs to a retired module"));
    identifier(mechanism, stateOf(this.#module).native.types.CK_MECHANISM_TYPE, "mechanism");
    return run(this.#module, (native) => getInfo(native, "C_GetMechanismInfo", this.#id, mechanism));
  }

  initialize(label: string, soPin: Pin) {
    if (stateOf(this.#module) !== this.#state) return Promise.reject(new Error("Cryptoki slot belongs to a retired module"));
    if (typeof label !== "string" || Buffer.byteLength(label) > 32) throw new TypeError("Token label must be a UTF-8 string of at most 32 bytes");
    const encoded = Buffer.alloc(32, 0x20);
    encoded.write(label);
    const pin = pinCopy(soPin);
    return run(this.#module, async (native) => {
      await native.C_InitToken.callAsync(this.#id, pin, BigInt(pin?.length ?? 0), encoded);
    }).finally(() => pin?.fill(0));
  }

  openSession({ readOnly = true } = {}) {
    if (stateOf(this.#module) !== this.#state) return Promise.reject(new Error("Cryptoki slot belongs to a retired module"));
    if (typeof readOnly !== "boolean") throw new TypeError("readOnly must be a boolean");
    return run(this.#module, async (native) => {
      const handle = new native.types.CK_SESSION_HANDLE();
      const flags = ck.CKF_SERIAL_SESSION | (readOnly ? 0n : ck.CKF_RW_SESSION);
      await native.C_OpenSession.callAsync(this.#id, flags, null, native.types.CK_NOTIFY(), ctypes.byref(handle));
      const session = new Session(construction, this.#module, this, handle.value);
      return session;
    });
  }
}

export class Session {
  constructor(key: typeof construction, module: Module, slot: Slot, handle: bigint) {
    if (key !== construction) throw new TypeError("Use slot.openSession() to create a session");
    let shared = stateOf(module).handles.get(handle);
    if (!shared) {
      shared = { module, slot, handle, closed: false, objects: new Map(), operation: null, aliases: new Map() };
      stateOf(module).handles.set(handle, shared);
    }
    const alias = new WeakRef(this);
    shared.aliases.set(alias, module);
    stateOf(module).sessions.set(alias, shared);
    sessionFinalizers.register(this, { state: shared, alias, owner: module }, this);
    sessions.set(this, shared);
    sessionOwners.set(this, module);
  }

  static open(slot: Slot, readOnly: boolean) {
    if (!(slot instanceof Slot)) throw new TypeError("Expected a Cryptoki Slot");
    if (typeof readOnly !== "boolean") throw new TypeError("readOnly must be a boolean");
    return slot.openSession({ readOnly });
  }

  static adopt(slot: Slot, handle: bigint) {
    if (!(slot instanceof Slot)) throw new TypeError("Expected a Cryptoki Slot");
    const module = slotOwners.get(slot)!;
    if (slotStates.get(slot) !== stateOf(module)) return Promise.reject(new Error("Cryptoki slot belongs to a retired module"));
    identifier(handle, stateOf(module).native.types.CK_SESSION_HANDLE, "session handle");
    return run(module, async (native) => {
      const info = await getInfo(native, "C_GetSessionInfo", handle);
      if (info.slotId !== slot.slotId) throw new TypeError("Session handle belongs to a different slot");
      const session = new Session(construction, module, slot, handle);
      return session;
    });
  }

  get slot() {
    return sessions.get(this)!.slot;
  }

  async getHandle() {
    const state = sessions.get(this)!;
    if (state.closed) throw new Error("Cryptoki session is closed");
    return state.handle;
  }

  #run<T>(operation: (native: Native, handle: bigint, state: SessionStateData) => T | Promise<T>): Promise<T> {
    return sessionRun(this, operation);
  }

  getInfo() {
    return this.#run((native, handle) => getInfo(native, "C_GetSessionInfo", handle));
  }

  login(userType: bigint, pin: Pin) {
    identifier(userType, stateOf(sessions.get(this)!.module).native.types.CK_USER_TYPE, "userType");
    const data = pinCopy(pin);
    const result = this.#run(async (native, handle) => {
      try {
        await native.C_Login.callAsync(handle, userType, data, BigInt(data?.length ?? 0));
      } catch (error) {
        if (!(error instanceof ck.CryptokiError) || error.rv !== ck.CKR_USER_ALREADY_LOGGED_IN) throw error;
      }
    });
    return result.then(() => undefined).finally(() => data?.fill(0));
  }

  logout() {
    return this.#run(async (native, handle, current) => {
      await native.C_Logout.callAsync(handle);
      const slotId = current.slot.slotId;
      for (const state of stateOf(sessionOwners.get(this)!).handles.values()) {
        if (state.slot.slotId !== slotId) continue;
        for (const shared of state.objects.values()) if (shared.private) shared.destroyed = true;
      }
    });
  }

  setPin(oldPin: Pin, newPin: Pin) {
    const oldData = pinCopy(oldPin);
    let newData;
    try {
      newData = pinCopy(newPin);
    } catch (error) {
      oldData?.fill(0);
      throw error;
    }
    return this.#run(async (native, handle) => {
      await native.C_SetPIN.callAsync(handle, oldData, BigInt(oldData?.length ?? 0), newData, BigInt(newData?.length ?? 0));
    }).finally(() => {
      oldData?.fill(0);
      newData?.fill(0);
    });
  }

  initPin(newPin: Pin) {
    const data = pinCopy(newPin);
    return this.#run(async (native, handle) => {
      await native.C_InitPIN.callAsync(handle, data, BigInt(data?.length ?? 0));
    }).finally(() => data?.fill(0));
  }

  async release() {
    const handle = await this.getHandle();
    await this.close();
    return handle;
  }

  detach() {
    const state = sessions.get(this)!;
    return this.#run(async () => {
      state.closed = true;
      for (const [alias, owner] of state.aliases) stateOf(owner).sessions.delete(alias);
      stateOf(state.module).handles.delete(state.handle);
      return state.handle;
    });
  }

  close() {
    const state = sessions.get(this)!;
    if (state.closed) return Promise.resolve();
    return run(sessionOwners.get(this)!, (native) => closeSessionState(native, state));
  }

  [Symbol.asyncDispose]() {
    return this.close();
  }
}

export function Delay(milliseconds: number): Promise<void> {
  if (!Number.isFinite(milliseconds) || milliseconds < 0) throw new RangeError("Delay must be a nonnegative finite number");
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}
