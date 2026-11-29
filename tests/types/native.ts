import { ck } from "@node-ctypes/cryptoki/low-level";
import { enumerate, getInfo, output, type Native } from "../../dist/native.js";
import type { ModuleInfo, SlotInfo, TokenInfo, SessionInfo, MechanismInfo } from "@node-ctypes/cryptoki";

declare const native: Native;
const moduleInfo: Promise<ModuleInfo> = getInfo(native, "C_GetInfo");
const slotInfo: Promise<SlotInfo> = getInfo(native, "C_GetSlotInfo", 1n);
const tokenInfo: Promise<TokenInfo> = getInfo(native, "C_GetTokenInfo", 1n);
const sessionInfo: Promise<SessionInfo> = getInfo(native, "C_GetSessionInfo", 1n);
const mechanismInfo: Promise<MechanismInfo> = getInfo(native, "C_GetMechanismInfo", 1n, ck.CKM_AES_GCM);
const slots: Promise<bigint[]> = enumerate(native, "C_GetSlotList", ck.CK_TRUE);
const mechanisms: Promise<bigint[]> = enumerate(native, "C_GetMechanismList", 1n);
output(native, "C_Encrypt", 1n, Buffer.alloc(0), 0n);
output(native, "C_SignFinal", 1n);
output(native, "C_WrapKey", 1n, null, 2n, 3n);
// @ts-expect-error Information result follows its selected method.
const wrongInfo: Promise<TokenInfo> = getInfo(native, "C_GetSlotInfo", 1n);
// @ts-expect-error Missing slot.
getInfo(native, "C_GetSlotInfo");
// @ts-expect-error No slot argument for module information.
getInfo(native, "C_GetInfo", 1n);
// @ts-expect-error Missing mechanism.
getInfo(native, "C_GetMechanismInfo", 1n);
// @ts-expect-error Native handles cannot be strings.
getInfo(native, "C_GetSessionInfo", "1");
// @ts-expect-error Cannot force an unrelated result via a type argument.
getInfo<SlotInfo>(native, "C_GetInfo");
// @ts-expect-error Only the enumeration family is accepted.
enumerate(native, "C_GetInfo");
// @ts-expect-error Missing token-present argument.
enumerate(native, "C_GetSlotList");
// @ts-expect-error Wrong slot argument.
enumerate(native, "C_GetMechanismList", "1");
// @ts-expect-error Extra enumeration arguments are rejected.
enumerate(native, "C_GetMechanismList", 1n, 2n);
// @ts-expect-error Function name cannot widen to match another prefix.
enumerate(native, "C_GetSlotList", 999n);
// @ts-expect-error Verification takes a signature, not an output buffer.
output(native, "C_VerifyFinal", 1n);
// @ts-expect-error Missing input and length.
output(native, "C_Encrypt", 1n);
// @ts-expect-error Final has no input data.
output(native, "C_DigestFinal", 1n, Buffer.alloc(0), 0n);
// @ts-expect-error Missing wrapped key.
output(native, "C_WrapKey", 1n, null, 2n);
// @ts-expect-error Function name cannot widen to match a wrap-key prefix.
output(native, "C_Encrypt", 1n, null, 2n, 3n);
