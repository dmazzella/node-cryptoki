import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { cryptoki } from "@node-ctypes/cryptoki";
import { findTestSlot, openTestSession, openTestToken, testConfig } from "./support/index.ts";

const root = fileURLToPath(new URL("../..", import.meta.url));
const entry = pathToFileURL(join(root, "dist", "index.js")).href;
const lowLevelEntry = pathToFileURL(join(root, "dist", "low-level", "index.js")).href;
function runChild(script: string, copy = false) {
  const config = testConfig();
  const directory = mkdtempSync(join(root, ".runtime-test-"));
  try {
    if (copy) cpSync(join(root, "dist"), join(directory, "copy"), { recursive: true });
    const file = join(directory, "child.mjs");
    writeFileSync(file, script);
    const result = spawnSync(process.execPath, [file], {
      env: { ...process.env, PKCS11_MODULE: config.modulePath, PKCS11_PIN: config.pin, PKCS11_TOKEN_LABEL: config.tokenLabel },
      encoding: "utf8",
      timeout: 60000,
    });
    assert.ifError(result.error);
    assert.equal(result.status, 0, `exit ${result.status}, signal ${result.signal}\n${result.stdout}${result.stderr}`);
    return result.stdout;
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

const common = `
import assert from "node:assert/strict";
const {cryptoki: a} = await import(${JSON.stringify(entry)});
// Packed on Windows, natively aligned elsewhere: each package copy builds its own types.
const typesOf = (low) => low.ck.createTypes({ packing: process.platform === "win32" ? 1 : null });
const typesA = typesOf(await import(${JSON.stringify(lowLevelEntry)}));
async function random(api, module) {
  const slots = await module.getSlots(true);
  const matches = [];
  for (const slot of slots) if ((await slot.getTokenInfo()).label === process.env.PKCS11_TOKEN_LABEL) matches.push(slot);
  assert.equal(matches.length, 1);
  await using session = await api.Session.open(matches[0], false);
  assert.equal((await new api.Random(session).generate(16)).length, 16);
}
`;

await describe("Shared runtime and lifecycle", async () => {
  await it("isolates module admission and preserves other owners across reload", async () => {
    await using test = await openTestSession();
    const { module, slot, session } = test;
    await using other = await openTestToken();
    await using otherSession = await cryptoki.Session.open(other.slot, false);
    await session.logout();
    await module.release(false);
    await assert.rejects(session.getInfo(), /closing or closed/);
    await otherSession.getInfo();
    await module.reload();
    await assert.rejects(session.getInfo(), /closed/);
    await assert.rejects(cryptoki.Session.open(slot, false), /retired/);
    await using reloaded = await cryptoki.Session.open(await findTestSlot(module), false);
    await other.module.release(true);
    await reloaded.getInfo();
  });

  await it("imports and uses the package from the main thread and a worker", () => {
    assert.match(
      runChild(`${common}
import {Worker, isMainThread, parentPort} from "node:worker_threads";
await using module = await a.Module.load(process.env.PKCS11_MODULE, {types: typesA});
if (isMainThread) {
  await new Promise((resolve, reject) => {
    const worker = new Worker(new URL(import.meta.url));
    let received = false;
    worker.on("message", value => { assert.equal(value, "worker random: 16"); received = true; });
    worker.on("error", reject);
    worker.on("exit", code => code === 0 && received ? resolve() : reject(new Error("worker exit " + code)));
  });
  await random(a, module);
  console.log("main and worker passed");
} else {
  await random(a, module);
  parentPort.postMessage("worker random: 16");
}
`),
      /main and worker passed/,
    );
  });

  await it("physically separate package copies borrow initialization and do not finalize another owner", () => {
    assert.match(
      runChild(
        `${common}
const {cryptoki: b} = await import(new URL("./copy/index.js", import.meta.url));
const typesB = typesOf(await import(new URL("./copy/low-level/index.js", import.meta.url)));
await using owner = await a.Module.load(process.env.PKCS11_MODULE, {types: typesA});
assert.deepEqual(owner.getInitialization(), {borrowed: false, serialized: true});
await random(a, owner);
for (const borrowedInitialization of ["serialized", "concurrent"]) {
  await using borrower = await b.Module.load(process.env.PKCS11_MODULE, {borrowedInitialization, types: typesB});
  assert.deepEqual(borrower.getInitialization(), {borrowed: true, serialized: true});
  await random(b, borrower);
}
await random(a, owner);
console.log("independent copies passed");
`,
        true,
      ),
      /independent copies passed/,
    );
  });

  await it("rejects malformed options and loading failures without poisoning later initialization", () => {
    assert.match(
      runChild(`${common}
for (const options of [{borrowedInitialization: "parallel"}, {borrowedInitialization: 1}, 5, null, []]) {
  await assert.rejects(a.Module.load(process.env.PKCS11_MODULE, options), TypeError);
}
assert.throws(() => Reflect.construct(a.Module, [process.env.PKCS11_MODULE]), TypeError);
const missing = a.Module.load(process.env.PKCS11_MODULE + ".missing");
assert(missing instanceof Promise);
await assert.rejects(missing);
await using module = await a.Module.load(process.env.PKCS11_MODULE, {borrowedInitialization: "serialized", types: typesA});
assert.deepEqual(module.getInitialization(), {borrowed: false, serialized: true});
await random(a, module);
console.log("validation passed");
`),
      /validation passed/,
    );
  });
});
