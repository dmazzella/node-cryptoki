import { existsSync } from "node:fs";
import { basename, isAbsolute, join } from "node:path";
import { fileURLToPath } from "node:url";

export const TESTS_DIR = fileURLToPath(new URL("../../", import.meta.url));

export interface TestConfig {
  provider: "softhsm" | "generic";
  modulePath: string;
  tokenLabel: string;
  tokenSerial?: string;
  pin: string;
  allowDestructive: boolean;
}

export function testSoPin() {
  const config = testConfig();
  if (config.provider !== "softhsm" || !process.env.PKCS11_SO_PIN) throw new Error("SO credential tests require the isolated SoftHSM test runner and PKCS11_SO_PIN");
  return process.env.PKCS11_SO_PIN;
}

function existingPath(configured: string | undefined, candidates: string[], name: string): string {
  if (configured !== undefined) {
    if (!isAbsolute(configured) || !existsSync(configured)) throw new Error(`${name} must identify an existing absolute path`);
    return configured;
  }
  const found = candidates.find(existsSync);
  if (!found) throw new Error(`SoftHSM2 was not found: set ${name} to its absolute path`);
  return found;
}

export function softHsmPaths(env: NodeJS.ProcessEnv = process.env) {
  const bundled = join(TESTS_DIR, "library", "softhsm2", `${process.platform}-${process.arch}`);
  const filename = process.platform === "win32" ? "softhsm2.dll" : process.platform === "darwin" ? "libsofthsm2.dylib" : "libsofthsm2.so";
  const systemModules =
    process.platform === "linux" ? ["/usr/lib/softhsm/libsofthsm2.so", "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"] : process.platform === "darwin" ? ["/opt/homebrew/lib/softhsm/libsofthsm2.so", "/usr/local/lib/softhsm/libsofthsm2.so"] : [];
  const systemUtilities = process.platform === "linux" ? ["/usr/bin/softhsm2-util"] : process.platform === "darwin" ? ["/opt/homebrew/bin/softhsm2-util", "/usr/local/bin/softhsm2-util"] : [];
  const modulePath = existingPath(env.PKCS11_MODULE ?? env.NODE_CRYPTOKI_SOFTHSM_LIBRARY, [join(bundled, filename), ...systemModules], "PKCS11_MODULE");
  if (!/^(?:softhsm2\.dll|libsofthsm2\.(?:dylib|so(?:\.\d+)*))$/i.test(basename(modulePath))) throw new Error("The softhsm profile requires a SoftHSM2 library; use PKCS11_PROVIDER=generic for hardware providers");
  const utility = existingPath(env.SOFTHSM2_UTIL ?? env.NODE_CRYPTOKI_SOFTHSM_UTIL, [join(bundled, `softhsm2-util${process.platform === "win32" ? ".exe" : ""}`), ...systemUtilities], "SOFTHSM2_UTIL");
  return { modulePath, utility };
}

export function resolveTestConfig(env: NodeJS.ProcessEnv): TestConfig {
  const provider = env.PKCS11_PROVIDER ?? "softhsm";
  if (provider !== "softhsm" && provider !== "generic") throw new Error("PKCS11_PROVIDER must be softhsm or generic");
  const modulePath = provider === "softhsm" ? softHsmPaths(env).modulePath : existingPath(env.PKCS11_MODULE, [], "PKCS11_MODULE");
  const tokenLabel = env.PKCS11_TOKEN_LABEL ?? (provider === "softhsm" ? "node-cryptoki-test" : undefined);
  const pin = env.PKCS11_PIN ?? (provider === "softhsm" ? "1234" : undefined);
  if (!tokenLabel || !pin) throw new Error("Set PKCS11_TOKEN_LABEL and PKCS11_PIN for the test token");
  if (provider === "softhsm" && (!env.SOFTHSM2_CONF || !existsSync(env.SOFTHSM2_CONF))) throw new Error("Run npm test to prepare the isolated SoftHSM2 token, or set SOFTHSM2_CONF");
  return { provider, modulePath, tokenLabel, tokenSerial: env.PKCS11_TOKEN_SERIAL, pin, allowDestructive: provider === "softhsm" || env.PKCS11_ALLOW_DESTRUCTIVE === "1" };
}

let resolved: TestConfig | undefined;
export function testConfig(): TestConfig {
  return (resolved ??= resolveTestConfig(process.env));
}
