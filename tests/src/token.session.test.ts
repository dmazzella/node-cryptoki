import { testSoPin, skipIfSoPinMissing } from "./support/index.ts";
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { cryptoki } from "@node-ctypes/cryptoki";
import { openTestToken, type Session, type Slot, skipIfDestructive } from "./support/index.ts";

const stateOf = async (session: Session) => (await session.getInfo()).state.value;

// Session.adopt validates the handle with C_GetSessionInfo: it rejects once the session is really closed
const assertClosed = (slot: Slot, handle: bigint) => assert.rejects(cryptoki.Session.adopt(slot, handle), { code: "CKR_SESSION_HANDLE_INVALID" }, `session ${handle} is closed on the token`);

await describe("Sessions (SoftHSM2)", async () => {
  await it("user login and logout on read-only and read-write sessions", async () => {
    await using test = await openTestToken();
    const { slot } = test;

    for (const [readOnly, publicState, userState, flags] of [
      [true, cryptoki.SessionState.RoPublicSession, cryptoki.SessionState.RoUserFunctions, ["SerialSession"]],
      [false, cryptoki.SessionState.RwPublicSession, cryptoki.SessionState.RwUserFunctions, ["RwSession", "SerialSession"]],
    ] as const) {
      await using session = await cryptoki.Session.open(slot, readOnly);
      const info = await session.getInfo();
      assert.equal(info.slotId, slot.slotId);
      assert.deepEqual(info.flags.names, flags);
      assert.equal(info.state.value, publicState);

      await session.login(cryptoki.UserType.User, test.config.pin);
      assert.equal(await stateOf(session), userState);

      await session.logout();
      assert.equal(await stateOf(session), publicState);
    }
  });

  await it("the login belongs to the token: other sessions share it, a logout ends it", async () => {
    await using test = await openTestToken();
    const { slot } = test;
    await using first = await cryptoki.Session.open(slot, false);
    await first.login(cryptoki.UserType.User, test.config.pin);

    await using second = await cryptoki.Session.open(slot, false);
    assert.equal(await stateOf(second), cryptoki.SessionState.RwUserFunctions, "a session opened after the login is logged in");
    // CKR_USER_ALREADY_LOGGED_IN from another session of the application is the right state: accepted by the binding
    await second.login(cryptoki.UserType.User, test.config.pin);

    await first.logout();
    assert.equal(await stateOf(second), cryptoki.SessionState.RwPublicSession, "the logout ends the login of every session");
  });

  await it("SO login is refused while a read-only session is open", async (t) => {
    if (skipIfDestructive(t) || skipIfSoPinMissing(t)) return;
    await using test = await openTestToken();
    const { slot } = test;
    await using readOnly = await cryptoki.Session.open(slot, true);

    // PKCS#11: the SO cannot log in while a read-only session exists (CKR_SESSION_READ_ONLY_EXISTS)
    await assert.rejects(readOnly.login(cryptoki.UserType.SO, testSoPin()), { code: "CKR_SESSION_READ_ONLY_EXISTS" });
  });

  await it("SO login on a read-write session", async (t) => {
    if (skipIfDestructive(t) || skipIfSoPinMissing(t)) return;
    await using test = await openTestToken();
    const { slot } = test;
    await using session = await cryptoki.Session.open(slot, false);

    await session.login(cryptoki.UserType.SO, testSoPin());
    assert.equal(await stateOf(session), cryptoki.SessionState.RwSoFunctions);
    await session.logout();
    assert.equal(await stateOf(session), cryptoki.SessionState.RwPublicSession);
  });

  await it("release() closes the session and returns its handle", async () => {
    await using test = await openTestToken();
    const { slot } = test;
    const session = await cryptoki.Session.open(slot, true);
    const handle = await session.getHandle();

    assert.equal(await session.release(), handle);
    await assertClosed(slot, handle);
  });

  await it("close() closes the session", async () => {
    await using test = await openTestToken();
    const { slot } = test;
    const session = await cryptoki.Session.open(slot, true);
    const handle = await session.getHandle();

    await session.close();
    await assertClosed(slot, handle);
  });

  await it("setPin and initPin change the PINs used by the next login", async (t) => {
    if (skipIfDestructive(t) || skipIfSoPinMissing(t)) return;
    await using test = await openTestToken();
    const { slot } = test;
    const { pin } = test.config;
    const soPin = testSoPin();
    const temporarySoPin = "11223344";
    await using so = await cryptoki.Session.open(slot, false);

    // the SoftHSM token is recreated for every run; the change is reversed here anyway
    await so.login(cryptoki.UserType.SO, soPin);
    await so.setPin(soPin, temporarySoPin);
    await so.logout();
    await so.login(cryptoki.UserType.SO, temporarySoPin);
    await so.setPin(temporarySoPin, soPin);
    await so.logout();
    await so.login(cryptoki.UserType.SO, soPin);

    await so.initPin(pin);
    await so.logout();
    await using user = await cryptoki.Session.open(slot, false);
    await user.login(cryptoki.UserType.User, pin);
    assert.equal(await stateOf(user), cryptoki.SessionState.RwUserFunctions);
  });

  // C_CloseSession (PKCS#11 3.1): "If this function is successful and it closes the last session between the application
  // and the token, the login state of the token for the application returns to public sessions"
  await it("await using closes the session, and the last one ends the login", async () => {
    await using test = await openTestToken();
    const { slot } = test;

    let handle: bigint;
    {
      await using session = await cryptoki.Session.open(slot, true);
      handle = await session.getHandle();
      await session.login(cryptoki.UserType.User, test.config.pin);
      assert.equal(await stateOf(session), cryptoki.SessionState.RoUserFunctions);
    }
    await assertClosed(slot, handle);

    await using next = await cryptoki.Session.open(slot, true);
    assert.equal(await stateOf(next), cryptoki.SessionState.RoPublicSession, "the login ended with the last session");
  });

  await it("detach() gives the handle up without closing it", async () => {
    await using test = await openTestToken();
    const { slot } = test;

    const original = await cryptoki.Session.open(slot, false);
    const handle = await original.getHandle();
    assert.equal(await original.detach(), handle);

    // the detached wrapper no longer uses the handle
    await assert.rejects(original.getInfo(), /closed or detached/);

    // the session is still open on the token and can be adopted
    const adopted = await cryptoki.Session.adopt(slot, handle);
    assert.equal((await adopted.getInfo()).slotId, slot.slotId);

    await adopted.close();
    // once closed, the handle cannot be adopted any more (Session.adopt validates it with C_GetSessionInfo)
    await assert.rejects(cryptoki.Session.adopt(slot, handle), { code: "CKR_SESSION_HANDLE_INVALID" });
  });

  await it("Session has no public constructor", async () => {
    await using test = await openTestToken();
    assert.throws(() => Reflect.construct(cryptoki.Session, [test.slot, false]), {
      name: "TypeError",
      message: /Session.open|openSession/,
    });
  });
});
