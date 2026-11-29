import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { resolveTestConfig } from "./support/config.ts";

await describe("Provider test configuration", async () => {
  const generic = { PKCS11_PROVIDER: "generic", PKCS11_MODULE: process.execPath, PKCS11_TOKEN_LABEL: "test-token", PKCS11_PIN: "test-pin" };
  await it("has no implicit hardware PIN or token label", () => {
    assert.throws(() => resolveTestConfig({ PKCS11_PROVIDER: "generic", PKCS11_MODULE: process.execPath }), /PKCS11_TOKEN_LABEL and PKCS11_PIN/);
  });
  await it("does not allow persistent token changes without explicit opt-in", () => {
    assert.equal(resolveTestConfig(generic).allowDestructive, false);
    assert.equal(resolveTestConfig({ ...generic, PKCS11_ALLOW_DESTRUCTIVE: "1" }).allowDestructive, true);
  });
  await it("rejects unknown profiles rather than silently loading a different provider", () => {
    assert.throws(() => resolveTestConfig({ PKCS11_PROVIDER: "unknown" }), /PKCS11_PROVIDER/);
  });
  await it("rejects a foreign library before applying SoftHSM credentials or destructive defaults", () => {
    assert.throws(() => resolveTestConfig({ PKCS11_PROVIDER: "softhsm", PKCS11_MODULE: process.execPath }), /requires a SoftHSM2 library/);
  });
  await it("reports invalid explicit paths instead of falling back to another module", () => {
    assert.throws(() => resolveTestConfig({ ...generic, PKCS11_MODULE: "relative-module.dll" }), /existing absolute path/);
  });
  await it("refuses automatic token initialization for a real-provider profile", () => {
    const result = spawnSync(process.execPath, [fileURLToPath(new URL("../scripts/softhsm-run.ts", import.meta.url))], {
      env: { ...process.env, PKCS11_PROVIDER: "generic" },
      encoding: "utf8",
      timeout: 30_000,
    });
    assert.ifError(result.error);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /initializes SoftHSM2 only/);
  });
  await it("preserves explicit token selection, including its serial", () => {
    const config = resolveTestConfig({ ...generic, PKCS11_TOKEN_SERIAL: "example-serial" });
    assert.equal(config.tokenLabel, "test-token");
    assert.equal(config.tokenSerial, "example-serial");
    assert.equal(config.pin, "test-pin");
  });
});
