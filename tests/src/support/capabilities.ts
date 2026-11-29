import type { TestContext } from "node:test";
import { cryptoki, type Slot } from "@node-ctypes/cryptoki";
import { testConfig } from "./config.ts";

const mechanisms = new WeakMap<Slot, Promise<Set<bigint>>>();
export async function skipIfMissing(t: TestContext, slot: Slot, ...required: bigint[]): Promise<boolean> {
  let available = mechanisms.get(slot);
  if (!available) {
    available = slot.getMechanismList().then((values) => new Set(values.map((value) => value.value)));
    mechanisms.set(slot, available);
  }
  const values = await available;
  const missing = required.filter((value) => !values.has(value));
  if (!missing.length) return false;
  const names = missing.map((value) => Object.entries(cryptoki.MechanismType).find(([, candidate]) => candidate === value)?.[0] ?? `0x${value.toString(16)}`);
  t.skip(`Mechanisms not provided by the token: ${names.join(", ")}`);
  return true;
}

export function skipIfDestructive(t: TestContext): boolean {
  if (testConfig().allowDestructive) return false;
  t.skip("Persistent-token tests require PKCS11_ALLOW_DESTRUCTIVE=1");
  return true;
}

export function skipIfSoPinMissing(t: TestContext): boolean {
  if (testConfig().provider === "softhsm" && process.env.PKCS11_SO_PIN) return false;
  t.skip("SO credential tests require the isolated SoftHSM runner");
  return true;
}
