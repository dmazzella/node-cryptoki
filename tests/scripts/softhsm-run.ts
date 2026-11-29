import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { softHsmPaths, TESTS_DIR } from "../src/support/config.ts";

if (process.env.PKCS11_PROVIDER && process.env.PKCS11_PROVIDER !== "softhsm") throw new Error("npm test initializes SoftHSM2 only; use npm run test:provider for a configured real provider");
const { modulePath, utility } = softHsmPaths();
const directory = mkdtempSync(join(tmpdir(), "node-cryptoki-tests-"));
try {
  const tokens = join(directory, "tokens");
  mkdirSync(tokens);
  const config = join(directory, "softhsm2.conf");
  writeFileSync(config, `directories.tokendir = ${tokens.replaceAll("\\", "/")}\nobjectstore.backend = file\nlog.level = ERROR\nslots.removable = false\n`);
  const env = {
    ...process.env,
    PKCS11_PROVIDER: "softhsm",
    PKCS11_MODULE: modulePath,
    SOFTHSM2_UTIL: utility,
    SOFTHSM2_CONF: config,
    PKCS11_TOKEN_LABEL: "node-cryptoki-test",
    PKCS11_TOKEN_SERIAL: "",
    PKCS11_PIN: "1234",
    PKCS11_SO_PIN: "12345678",
  };
  if (process.platform !== "win32" && utility.startsWith(join(TESTS_DIR, "library") + sep)) chmodSync(utility, 0o755);
  const setup = spawnSync(utility, ["--module", modulePath, "--init-token", "--free", "--label", env.PKCS11_TOKEN_LABEL, "--so-pin", "12345678", "--pin", env.PKCS11_PIN], { env, encoding: "utf8", timeout: 30_000 });
  if (setup.error) throw setup.error;
  if (setup.status !== 0) throw new Error(`SoftHSM2 setup failed (${setup.signal ?? setup.status}): ${setup.stderr || setup.stdout}`);
  const patterns = process.argv.slice(2);
  const result = spawnSync(process.execPath, ["--expose-gc", "--test", "--test-concurrency=1", ...(patterns.length ? patterns : ["tests/src/*.test.ts"])], {
    cwd: fileURLToPath(new URL("../../", import.meta.url)),
    env,
    stdio: "inherit",
  });
  if (result.error) throw result.error;
  if (result.signal) throw new Error(`Tests terminated by ${result.signal}`);
  process.exitCode = result.status;
} finally {
  rmSync(directory, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
}
