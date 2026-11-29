import { cryptoki, type Module, type Session, type Slot } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { testConfig } from "./config.ts";

export async function findTestSlot(module: Module): Promise<Slot> {
  const config = testConfig();
  const matches: Slot[] = [];
  for (const slot of await cryptoki.Slot.getAvailableSlots(module, true)) {
    const info = await slot.getTokenInfo();
    if ((info.flags.value & cryptoki.Flag.TokenInitialized) !== 0n && info.label === config.tokenLabel && (!config.tokenSerial || info.serialNumber === config.tokenSerial)) matches.push(slot);
  }
  if (matches.length !== 1) throw new Error(`Expected exactly one initialized test token matching PKCS11_TOKEN_LABEL and PKCS11_TOKEN_SERIAL; found ${matches.length}`);
  return matches[0];
}

let types: ck.CryptokiTypes | undefined;
export async function openTestToken() {
  await using resources = new AsyncDisposableStack();
  const config = testConfig();
  types ??= ck.createTypes({ packing: process.platform === "win32" ? 1 : null });
  const module = resources.use(await cryptoki.Module.load(config.modulePath, { version: config.provider === "softhsm" ? "2.20" : "auto", types }));
  const slot = await findTestSlot(module);
  const cleanup = resources.move();
  return { config, module, slot, [Symbol.asyncDispose]: () => cleanup.disposeAsync() };
}

export async function openTestSession(options: { readOnly?: boolean; login?: boolean } = {}) {
  await using resources = new AsyncDisposableStack();
  const token = resources.use(await openTestToken());
  const session: Session = resources.use(await cryptoki.Session.open(token.slot, options.readOnly ?? false));
  if (options.login !== false) await session.login(cryptoki.UserType.User, token.config.pin);
  const cleanup = resources.move();
  return { config: token.config, module: token.module, slot: token.slot, session, [Symbol.asyncDispose]: () => cleanup.disposeAsync() };
}
