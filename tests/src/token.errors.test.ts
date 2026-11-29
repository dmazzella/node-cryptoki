import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { describe, it } from "node:test";
import { cryptoki as p } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { generateAesKey, openTestSession, openTestToken } from "./support/index.ts";
import { isolatedMutation, rsa } from "./support/object-fixtures.ts";

const pkcs11Error = (rv: bigint, functionName: string) => (error: unknown) => {
  assert.ok(error instanceof ck.CryptokiError, String(error));
  assert.equal(error.rv, rv);
  assert.equal(error.functionName, functionName);
  assert.ok(error.message.includes(functionName), "message identifies the function");
  assert.match(error.message, /CKR_|0x/i, "message identifies the PKCS#11 condition");
  return true;
};

await describe("PKCS#11 errors expose rv, functionName and readable messages", async () => {
  await it("a token error reports CKR_PIN_INCORRECT and C_Login", async (t) => {
    if (isolatedMutation(t, "wrong PIN decrements the retry counter")) return;
    await using test = await openTestToken();
    await using session = await p.Session.open(test.slot, false);
    await assert.rejects(session.login(p.UserType.User, "00000000"), pkcs11Error(ck.CKR_PIN_INCORRECT, "C_Login"));
  });

  await it("binding-detected operation conflicts use the same error contract", async () => {
    await using test = await openTestSession();
    const { privateKey } = await rsa(test.session);
    const first = await privateKey.createSign("PKCS1v15(SHA-256)");
    await first.update(randomBytes(16));
    const second = await privateKey.createSign("PKCS1v15(SHA-256)");
    await assert.rejects(second.update(randomBytes(16)), pkcs11Error(ck.CKR_OPERATION_ACTIVE, "begin_operation:Sign"));
    await first.sign();
  });

  await it("invalid adopted sessions report C_GetSessionInfo and CKR_SESSION_HANDLE_INVALID", async () => {
    await using test = await openTestToken();
    await assert.rejects(p.Session.adopt(test.slot, 0x7fffffffn), pkcs11Error(ck.CKR_SESSION_HANDLE_INVALID, "C_GetSessionInfo"));
  });

  await it("parameter errors have no PKCS#11 rv metadata", async () => {
    await using test = await openTestSession();
    const key = await generateAesKey(test.session);
    // CBC without an IV is intentionally invalid at the runtime boundary.
    await assert.rejects(async () => key.encrypt(randomBytes(16), "CBC" as never), (error: unknown) => {
      assert.ok(error instanceof Error);
      assert.match(error.message, /parameters|iv|mode|AES/i);
      assert.equal(error instanceof ck.CryptokiError, false);
      assert.equal((error as Error & { rv?: unknown }).rv, undefined);
      return true;
    });
  });
});
