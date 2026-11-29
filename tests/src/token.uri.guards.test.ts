import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { describe, it } from "node:test";
import { cryptoki, type UriResolution } from "@node-ctypes/cryptoki";
import { openTestToken, testConfig, testTypes } from "./support/index.ts";

import { isUserState } from "./support/uri-fixtures.ts";

const testModule = () => {
  const { modulePath, tokenLabel, pin } = testConfig();
  return {
    modulePath,
    pin,
    token: `token=${encodeURIComponent(tokenLabel)}`,
    moduleDirectory: dirname(modulePath),
    moduleName: basename(modulePath)
      .replace(/^lib/, "")
      .replace(/\.(so|dylib|dll)$/, ""),
  };
};

// Packed on Windows, natively aligned elsewhere: modules loaded from module-path/module-name need the platform types.
const moduleOptions = { types: testTypes() };

async function assertLoggedIn(resolution: UriResolution) {
  assert.ok(resolution.matches.length > 0, "the test token matches");
  for (const { session } of resolution.matches) assert.ok(isUserState((await session.getInfo()).state.value));
}

await describe("PKCS#11 URI modules and pin-source (RFC 7512, SoftHSM2)", async () => {
  await it("rejects a relative module-path when resolving, not when parsing", async () => {
    const { token, modulePath } = testModule();
    const uri = new cryptoki.URI(`pkcs11:${token}?module-path=${encodeURIComponent(basename(modulePath))}`);
    await assert.rejects(uri.resolve(), /uri_module_path_not_absolute/);
  });

  await it("rejects a module-name containing a path", async () => {
    const { token, moduleDirectory, moduleName } = testModule();
    await assert.rejects(new cryptoki.URI(`pkcs11:${token}?module-name=..%2Fsofthsm%2F${moduleName}`).resolve({ moduleSearchPaths: [moduleDirectory] }), /uri_module_name_not_a_name/);
  });

  await it("searches module-name in moduleSearchPaths", async () => {
    const { token, moduleDirectory, moduleName, pin } = testModule();
    await using resolution = await new cryptoki.URI(`pkcs11:${token}?module-name=${moduleName}`).resolve({ moduleSearchPaths: [moduleDirectory], pin, moduleOptions });
    assert.ok((await resolution.module.getInfo()).cryptokiVersion.major >= 2);
    await assertLoggedIn(resolution);
  });

  await it("uses a module-path directory only when a module-name is provided", async () => {
    const { token, moduleDirectory, moduleName, pin } = testModule();
    const directory = encodeURIComponent(moduleDirectory);
    {
      await using resolution = await new cryptoki.URI(`pkcs11:${token}?module-path=${directory}&module-name=${moduleName}`).resolve({ pin, moduleOptions });
      await assertLoggedIn(resolution);
    }
    await assert.rejects(new cryptoki.URI(`pkcs11:${token}?module-path=${directory}`).resolve(), /uri_module_path_is_directory/);
  });

  await it("disables URI module attributes but still honors an explicit caller module", async () => {
    const { token, modulePath, pin } = testModule();
    const uri = new cryptoki.URI(`pkcs11:${token}?module-path=${encodeURIComponent(modulePath)}`);
    await assert.rejects(uri.resolve({ allowModuleAttributes: false }), /uri_module_attributes_not_allowed/);
    await using test = await openTestToken();
    await using resolution = await uri.resolve({ module: test.module, allowModuleAttributes: false, pin });
    assert.equal(resolution.module, test.module);
    await assertLoggedIn(resolution);
  });

  await it("reads pin-source=env: by default and with permission, but rejects a denied source", async () => {
    const { token, modulePath, pin } = testModule();
    const previous = process.env.NODE_CRYPTOKI_TEST_PIN;
    process.env.NODE_CRYPTOKI_TEST_PIN = pin;
    try {
      const uri = new cryptoki.URI(`pkcs11:${token}?module-path=${encodeURIComponent(modulePath)}&pin-source=env:NODE_CRYPTOKI_TEST_PIN`);
      {
        await using byDefault = await uri.resolve({ moduleOptions });
        await assertLoggedIn(byDefault);
      }
      {
        await using allowed = await uri.resolve({ allowedPinSources: ["env"], moduleOptions });
        await assertLoggedIn(allowed);
      }
      await assert.rejects(uri.resolve({ allowedPinSources: [] }), /uri_pin_source_not_allowed: env/);
      await assert.rejects(uri.resolve({ allowedPinSources: ["file"] }), /uri_pin_source_not_allowed: env/);
    } finally {
      if (previous === undefined) delete process.env.NODE_CRYPTOKI_TEST_PIN;
      else process.env.NODE_CRYPTOKI_TEST_PIN = previous;
    }
  });

  await it("reads pin-source=file: by default and with permission, trimming its trailing newline", async () => {
    const { token, modulePath, pin } = testModule();
    const directory = mkdtempSync(join(process.cwd(), ".uri-pin-"));
    try {
      const pinFile = join(directory, "pin");
      writeFileSync(pinFile, `${pin}\n`, { mode: 0o600 });
      const uri = new cryptoki.URI(`pkcs11:${token}?module-path=${encodeURIComponent(modulePath)}&pin-source=file:${encodeURIComponent(pinFile)}`);
      {
        await using byDefault = await uri.resolve({ moduleOptions });
        await assertLoggedIn(byDefault);
      }
      {
        await using allowed = await uri.resolve({ allowedPinSources: ["file"], moduleOptions });
        await assertLoggedIn(allowed);
      }
      await assert.rejects(uri.resolve({ allowedPinSources: ["env"] }), /uri_pin_source_not_allowed: file/);
      writeFileSync(pinFile, `${pin}\r\n\r\n`, { mode: 0o600 });
      {
        await using trailingLines = await uri.resolve({ moduleOptions });
        await assertLoggedIn(trailingLines);
      }
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
});
