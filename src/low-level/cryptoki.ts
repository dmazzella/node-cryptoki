/*
 * Adapted from the OASIS PKCS #11 3.2 Standard headers:
 * https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/os/include/pkcs11-v3.2/
 * Copyright (c) OASIS Open 2016, 2019, 2024. All Rights Reserved.
 * Distributed under the terms of the OASIS IPR Policy,
 * [http://www.oasis-open.org/policies-guidelines/ipr], AS-IS, WITHOUT ANY
 * IMPLIED OR EXPRESS WARRANTY; there is no warranty of MERCHANTABILITY, FITNESS FOR A
 * PARTICULAR PURPOSE or NONINFRINGEMENT of the rights of others.
 */

import * as ctypes from "node-ctypes";
import type { CryptokiTypes, CryptokiVersion, TypeOptions } from "./cryptoki_typing.ts";
import { createDataTypes } from "./cryptoki_ctypes.ts";
import { CK_TRUE, CK_FALSE, CKR_OK, CKR_BUFFER_TOO_SMALL, CKR_CRYPTOKI_NOT_INITIALIZED, CKR_PENDING, constants } from "./cryptoki_constants.ts";
import { createFunctionTypes } from "./cryptoki_functions.ts";

export type { CryptokiTypes, CryptokiVersion, TypeOptions } from "./cryptoki_typing.ts";
export * from "./cryptoki_constants.ts";

export interface DiscoveredInterface {
  readonly name: string;
  readonly version: string;
  readonly flags: bigint;
  readonly address: bigint | null;
}
export interface FunctionInfo {
  readonly funcName: string;
  readonly restype: typeof ctypes.c_ulong;
  readonly argtypes: ctypes.FFIType[];
}
export type Errcheck = (rv: bigint, func: FunctionInfo, args: unknown[]) => unknown;
export interface CryptokiOptions {
  version?: CryptokiVersion | "auto";
  types?: CryptokiTypes;
  errcheck?: Errcheck | null;
}
export type FunctionName = { [K in keyof CryptokiTypes]: CryptokiTypes[K] extends { readonly _isFuncPtr: true } ? (K extends `CK_${infer N extends `C_${string}`}` ? N : never) : never }[keyof CryptokiTypes];
type FunctionArguments<N extends FunctionName> = CryptokiTypes[`CK_${N}`] extends ctypes.FuncPtrFactory<infer R, infer A> ? Parameters<ctypes.TypedFFIFunction<A, R>> : never;
export interface CryptokiFunction<N extends FunctionName> extends FunctionInfo {
  (...args: FunctionArguments<N>): bigint;
  callAsync(...args: FunctionArguments<N>): Promise<bigint>;
  readonly funcName: N;
  get errcheck(): Errcheck | null;
  set errcheck(value: Errcheck | null | undefined);
}
type CryptokiFunctions = { [N in FunctionName]: CryptokiFunction<N> };
export interface Cryptoki extends CryptokiFunctions {}
interface RawFunction {
  (...args: unknown[]): bigint;
  callAsync(...args: unknown[]): Promise<bigint>;
  errcheck: ((rv: bigint) => unknown) | null;
}
function argumentValue(value: unknown): unknown {
  return (typeof value === "object" || typeof value === "function") && value !== null && "value" in value ? value.value : value;
}
// byref supports pointer storage, but the dependency's declaration omits this overload.
const pointerByref = ctypes.byref as (pointer: ctypes.PointerInstance<unknown>) => Buffer;

export function createTypes({ packing = 1 }: TypeOptions = {}): CryptokiTypes {
  const data = createDataTypes({ packing });
  const functions = createFunctionTypes(data);
  return Object.freeze({ ...data, ...functions });
}

export const types: CryptokiTypes = createTypes();
export const CK_BYTE: CryptokiTypes["CK_BYTE"] = types.CK_BYTE;
export const CK_CHAR: CryptokiTypes["CK_CHAR"] = types.CK_CHAR;
export const CK_UTF8CHAR: CryptokiTypes["CK_UTF8CHAR"] = types.CK_UTF8CHAR;
export const CK_BBOOL: CryptokiTypes["CK_BBOOL"] = types.CK_BBOOL;
export const CK_ULONG: CryptokiTypes["CK_ULONG"] = types.CK_ULONG;
export const CK_LONG: CryptokiTypes["CK_LONG"] = types.CK_LONG;
export const CK_FLAGS: CryptokiTypes["CK_FLAGS"] = types.CK_FLAGS;
export const CK_BYTE_PTR: CryptokiTypes["CK_BYTE_PTR"] = types.CK_BYTE_PTR;
export const CK_CHAR_PTR: CryptokiTypes["CK_CHAR_PTR"] = types.CK_CHAR_PTR;
export const CK_UTF8CHAR_PTR: CryptokiTypes["CK_UTF8CHAR_PTR"] = types.CK_UTF8CHAR_PTR;
export const CK_ULONG_PTR: CryptokiTypes["CK_ULONG_PTR"] = types.CK_ULONG_PTR;
export const CK_VOID_PTR: CryptokiTypes["CK_VOID_PTR"] = types.CK_VOID_PTR;
export const CK_FLAGS_PTR: CryptokiTypes["CK_FLAGS_PTR"] = types.CK_FLAGS_PTR;
export const CK_VOID_PTR_PTR: CryptokiTypes["CK_VOID_PTR_PTR"] = types.CK_VOID_PTR_PTR;
export const CK_VERSION_PTR: CryptokiTypes["CK_VERSION_PTR"] = types.CK_VERSION_PTR;
export const CK_INFO_PTR: CryptokiTypes["CK_INFO_PTR"] = types.CK_INFO_PTR;
export const CK_NOTIFICATION: CryptokiTypes["CK_NOTIFICATION"] = types.CK_NOTIFICATION;
export const CK_SLOT_ID: CryptokiTypes["CK_SLOT_ID"] = types.CK_SLOT_ID;
export const CK_SLOT_ID_PTR: CryptokiTypes["CK_SLOT_ID_PTR"] = types.CK_SLOT_ID_PTR;
export const CK_SLOT_INFO_PTR: CryptokiTypes["CK_SLOT_INFO_PTR"] = types.CK_SLOT_INFO_PTR;
export const CK_TOKEN_INFO_PTR: CryptokiTypes["CK_TOKEN_INFO_PTR"] = types.CK_TOKEN_INFO_PTR;
export const CK_SESSION_HANDLE: CryptokiTypes["CK_SESSION_HANDLE"] = types.CK_SESSION_HANDLE;
export const CK_SESSION_HANDLE_PTR: CryptokiTypes["CK_SESSION_HANDLE_PTR"] = types.CK_SESSION_HANDLE_PTR;
export const CK_USER_TYPE: CryptokiTypes["CK_USER_TYPE"] = types.CK_USER_TYPE;
export const CK_STATE: CryptokiTypes["CK_STATE"] = types.CK_STATE;
export const CK_SESSION_INFO_PTR: CryptokiTypes["CK_SESSION_INFO_PTR"] = types.CK_SESSION_INFO_PTR;
export const CK_OBJECT_HANDLE: CryptokiTypes["CK_OBJECT_HANDLE"] = types.CK_OBJECT_HANDLE;
export const CK_OBJECT_HANDLE_PTR: CryptokiTypes["CK_OBJECT_HANDLE_PTR"] = types.CK_OBJECT_HANDLE_PTR;
export const CK_OBJECT_CLASS: CryptokiTypes["CK_OBJECT_CLASS"] = types.CK_OBJECT_CLASS;
export const CK_OBJECT_CLASS_PTR: CryptokiTypes["CK_OBJECT_CLASS_PTR"] = types.CK_OBJECT_CLASS_PTR;
export const CK_HW_FEATURE_TYPE: CryptokiTypes["CK_HW_FEATURE_TYPE"] = types.CK_HW_FEATURE_TYPE;
export const CK_KEY_TYPE: CryptokiTypes["CK_KEY_TYPE"] = types.CK_KEY_TYPE;
export const CK_CERTIFICATE_TYPE: CryptokiTypes["CK_CERTIFICATE_TYPE"] = types.CK_CERTIFICATE_TYPE;
export const CK_ATTRIBUTE_TYPE: CryptokiTypes["CK_ATTRIBUTE_TYPE"] = types.CK_ATTRIBUTE_TYPE;
export const CK_ATTRIBUTE_PTR: CryptokiTypes["CK_ATTRIBUTE_PTR"] = types.CK_ATTRIBUTE_PTR;
export const CK_MECHANISM_TYPE: CryptokiTypes["CK_MECHANISM_TYPE"] = types.CK_MECHANISM_TYPE;
export const CK_MECHANISM_TYPE_PTR: CryptokiTypes["CK_MECHANISM_TYPE_PTR"] = types.CK_MECHANISM_TYPE_PTR;
export const CK_MECHANISM_PTR: CryptokiTypes["CK_MECHANISM_PTR"] = types.CK_MECHANISM_PTR;
export const CK_MECHANISM_INFO_PTR: CryptokiTypes["CK_MECHANISM_INFO_PTR"] = types.CK_MECHANISM_INFO_PTR;
export const CK_RV: CryptokiTypes["CK_RV"] = types.CK_RV;
export const CK_FUNCTION_LIST_PTR: CryptokiTypes["CK_FUNCTION_LIST_PTR"] = types.CK_FUNCTION_LIST_PTR;
export const CK_FUNCTION_LIST_3_0_PTR: CryptokiTypes["CK_FUNCTION_LIST_3_0_PTR"] = types.CK_FUNCTION_LIST_3_0_PTR;
export const CK_FUNCTION_LIST_3_2_PTR: CryptokiTypes["CK_FUNCTION_LIST_3_2_PTR"] = types.CK_FUNCTION_LIST_3_2_PTR;
export const CK_FUNCTION_LIST_PTR_PTR: CryptokiTypes["CK_FUNCTION_LIST_PTR_PTR"] = types.CK_FUNCTION_LIST_PTR_PTR;
export const CK_FUNCTION_LIST_3_0_PTR_PTR: CryptokiTypes["CK_FUNCTION_LIST_3_0_PTR_PTR"] = types.CK_FUNCTION_LIST_3_0_PTR_PTR;
export const CK_FUNCTION_LIST_3_2_PTR_PTR: CryptokiTypes["CK_FUNCTION_LIST_3_2_PTR_PTR"] = types.CK_FUNCTION_LIST_3_2_PTR_PTR;
export const CK_INTERFACE_PTR: CryptokiTypes["CK_INTERFACE_PTR"] = types.CK_INTERFACE_PTR;
export const CK_INTERFACE_PTR_PTR: CryptokiTypes["CK_INTERFACE_PTR_PTR"] = types.CK_INTERFACE_PTR_PTR;
export const CK_C_INITIALIZE_ARGS_PTR: CryptokiTypes["CK_C_INITIALIZE_ARGS_PTR"] = types.CK_C_INITIALIZE_ARGS_PTR;
export const CK_RSA_PKCS_MGF_TYPE: CryptokiTypes["CK_RSA_PKCS_MGF_TYPE"] = types.CK_RSA_PKCS_MGF_TYPE;
export const CK_RSA_PKCS_MGF_TYPE_PTR: CryptokiTypes["CK_RSA_PKCS_MGF_TYPE_PTR"] = types.CK_RSA_PKCS_MGF_TYPE_PTR;
export const CK_RSA_PKCS_OAEP_SOURCE_TYPE: CryptokiTypes["CK_RSA_PKCS_OAEP_SOURCE_TYPE"] = types.CK_RSA_PKCS_OAEP_SOURCE_TYPE;
export const CK_RSA_PKCS_OAEP_SOURCE_TYPE_PTR: CryptokiTypes["CK_RSA_PKCS_OAEP_SOURCE_TYPE_PTR"] = types.CK_RSA_PKCS_OAEP_SOURCE_TYPE_PTR;
export const CK_RSA_PKCS_OAEP_PARAMS_PTR: CryptokiTypes["CK_RSA_PKCS_OAEP_PARAMS_PTR"] = types.CK_RSA_PKCS_OAEP_PARAMS_PTR;
export const CK_RSA_PKCS_PSS_PARAMS_PTR: CryptokiTypes["CK_RSA_PKCS_PSS_PARAMS_PTR"] = types.CK_RSA_PKCS_PSS_PARAMS_PTR;
export const CK_EC_KDF_TYPE: CryptokiTypes["CK_EC_KDF_TYPE"] = types.CK_EC_KDF_TYPE;
export const CK_EC_KDF_TYPE_PTR: CryptokiTypes["CK_EC_KDF_TYPE_PTR"] = types.CK_EC_KDF_TYPE_PTR;
export const CK_ECDH1_DERIVE_PARAMS_PTR: CryptokiTypes["CK_ECDH1_DERIVE_PARAMS_PTR"] = types.CK_ECDH1_DERIVE_PARAMS_PTR;
export const CK_ECDH2_DERIVE_PARAMS_PTR: CryptokiTypes["CK_ECDH2_DERIVE_PARAMS_PTR"] = types.CK_ECDH2_DERIVE_PARAMS_PTR;
export const CK_ECMQV_DERIVE_PARAMS_PTR: CryptokiTypes["CK_ECMQV_DERIVE_PARAMS_PTR"] = types.CK_ECMQV_DERIVE_PARAMS_PTR;
export const CK_X9_42_DH_KDF_TYPE: CryptokiTypes["CK_X9_42_DH_KDF_TYPE"] = types.CK_X9_42_DH_KDF_TYPE;
export const CK_X9_42_DH_KDF_TYPE_PTR: CryptokiTypes["CK_X9_42_DH_KDF_TYPE_PTR"] = types.CK_X9_42_DH_KDF_TYPE_PTR;
export const CK_X9_42_DH1_DERIVE_PARAMS_PTR: CryptokiTypes["CK_X9_42_DH1_DERIVE_PARAMS_PTR"] = types.CK_X9_42_DH1_DERIVE_PARAMS_PTR;
export const CK_X9_42_DH2_DERIVE_PARAMS_PTR: CryptokiTypes["CK_X9_42_DH2_DERIVE_PARAMS_PTR"] = types.CK_X9_42_DH2_DERIVE_PARAMS_PTR;
export const CK_X9_42_MQV_DERIVE_PARAMS_PTR: CryptokiTypes["CK_X9_42_MQV_DERIVE_PARAMS_PTR"] = types.CK_X9_42_MQV_DERIVE_PARAMS_PTR;
export const CK_KEA_DERIVE_PARAMS_PTR: CryptokiTypes["CK_KEA_DERIVE_PARAMS_PTR"] = types.CK_KEA_DERIVE_PARAMS_PTR;
export const CK_RC2_PARAMS: CryptokiTypes["CK_RC2_PARAMS"] = types.CK_RC2_PARAMS;
export const CK_RC2_PARAMS_PTR: CryptokiTypes["CK_RC2_PARAMS_PTR"] = types.CK_RC2_PARAMS_PTR;
export const CK_RC2_CBC_PARAMS_PTR: CryptokiTypes["CK_RC2_CBC_PARAMS_PTR"] = types.CK_RC2_CBC_PARAMS_PTR;
export const CK_RC2_MAC_GENERAL_PARAMS_PTR: CryptokiTypes["CK_RC2_MAC_GENERAL_PARAMS_PTR"] = types.CK_RC2_MAC_GENERAL_PARAMS_PTR;
export const CK_RC5_PARAMS_PTR: CryptokiTypes["CK_RC5_PARAMS_PTR"] = types.CK_RC5_PARAMS_PTR;
export const CK_RC5_CBC_PARAMS_PTR: CryptokiTypes["CK_RC5_CBC_PARAMS_PTR"] = types.CK_RC5_CBC_PARAMS_PTR;
export const CK_RC5_MAC_GENERAL_PARAMS_PTR: CryptokiTypes["CK_RC5_MAC_GENERAL_PARAMS_PTR"] = types.CK_RC5_MAC_GENERAL_PARAMS_PTR;
export const CK_MAC_GENERAL_PARAMS: CryptokiTypes["CK_MAC_GENERAL_PARAMS"] = types.CK_MAC_GENERAL_PARAMS;
export const CK_MAC_GENERAL_PARAMS_PTR: CryptokiTypes["CK_MAC_GENERAL_PARAMS_PTR"] = types.CK_MAC_GENERAL_PARAMS_PTR;
export const CK_DES_CBC_ENCRYPT_DATA_PARAMS_PTR: CryptokiTypes["CK_DES_CBC_ENCRYPT_DATA_PARAMS_PTR"] = types.CK_DES_CBC_ENCRYPT_DATA_PARAMS_PTR;
export const CK_AES_CBC_ENCRYPT_DATA_PARAMS_PTR: CryptokiTypes["CK_AES_CBC_ENCRYPT_DATA_PARAMS_PTR"] = types.CK_AES_CBC_ENCRYPT_DATA_PARAMS_PTR;
export const CK_SKIPJACK_PRIVATE_WRAP_PARAMS_PTR: CryptokiTypes["CK_SKIPJACK_PRIVATE_WRAP_PARAMS_PTR"] = types.CK_SKIPJACK_PRIVATE_WRAP_PARAMS_PTR;
export const CK_SKIPJACK_RELAYX_PARAMS_PTR: CryptokiTypes["CK_SKIPJACK_RELAYX_PARAMS_PTR"] = types.CK_SKIPJACK_RELAYX_PARAMS_PTR;
export const CK_PBE_PARAMS_PTR: CryptokiTypes["CK_PBE_PARAMS_PTR"] = types.CK_PBE_PARAMS_PTR;
export const CK_KEY_WRAP_SET_OAEP_PARAMS_PTR: CryptokiTypes["CK_KEY_WRAP_SET_OAEP_PARAMS_PTR"] = types.CK_KEY_WRAP_SET_OAEP_PARAMS_PTR;
export const CK_SSL3_MASTER_KEY_DERIVE_PARAMS_PTR: CryptokiTypes["CK_SSL3_MASTER_KEY_DERIVE_PARAMS_PTR"] = types.CK_SSL3_MASTER_KEY_DERIVE_PARAMS_PTR;
export const CK_SSL3_KEY_MAT_OUT_PTR: CryptokiTypes["CK_SSL3_KEY_MAT_OUT_PTR"] = types.CK_SSL3_KEY_MAT_OUT_PTR;
export const CK_SSL3_KEY_MAT_PARAMS_PTR: CryptokiTypes["CK_SSL3_KEY_MAT_PARAMS_PTR"] = types.CK_SSL3_KEY_MAT_PARAMS_PTR;
export const CK_TLS_PRF_PARAMS_PTR: CryptokiTypes["CK_TLS_PRF_PARAMS_PTR"] = types.CK_TLS_PRF_PARAMS_PTR;
export const CK_WTLS_RANDOM_DATA_PTR: CryptokiTypes["CK_WTLS_RANDOM_DATA_PTR"] = types.CK_WTLS_RANDOM_DATA_PTR;
export const CK_WTLS_MASTER_KEY_DERIVE_PARAMS_PTR: CryptokiTypes["CK_WTLS_MASTER_KEY_DERIVE_PARAMS_PTR"] = types.CK_WTLS_MASTER_KEY_DERIVE_PARAMS_PTR;
export const CK_WTLS_PRF_PARAMS_PTR: CryptokiTypes["CK_WTLS_PRF_PARAMS_PTR"] = types.CK_WTLS_PRF_PARAMS_PTR;
export const CK_WTLS_KEY_MAT_OUT_PTR: CryptokiTypes["CK_WTLS_KEY_MAT_OUT_PTR"] = types.CK_WTLS_KEY_MAT_OUT_PTR;
export const CK_WTLS_KEY_MAT_PARAMS_PTR: CryptokiTypes["CK_WTLS_KEY_MAT_PARAMS_PTR"] = types.CK_WTLS_KEY_MAT_PARAMS_PTR;
export const CK_CMS_SIG_PARAMS_PTR: CryptokiTypes["CK_CMS_SIG_PARAMS_PTR"] = types.CK_CMS_SIG_PARAMS_PTR;
export const CK_KEY_DERIVATION_STRING_DATA_PTR: CryptokiTypes["CK_KEY_DERIVATION_STRING_DATA_PTR"] = types.CK_KEY_DERIVATION_STRING_DATA_PTR;
export const CK_EXTRACT_PARAMS: CryptokiTypes["CK_EXTRACT_PARAMS"] = types.CK_EXTRACT_PARAMS;
export const CK_EXTRACT_PARAMS_PTR: CryptokiTypes["CK_EXTRACT_PARAMS_PTR"] = types.CK_EXTRACT_PARAMS_PTR;
export const CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE: CryptokiTypes["CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE"] = types.CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE;
export const CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE_PTR: CryptokiTypes["CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE_PTR"] = types.CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE_PTR;
export const CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE: CryptokiTypes["CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE"] = types.CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE;
export const CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE_PTR: CryptokiTypes["CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE_PTR"] = types.CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE_PTR;
export const CK_PKCS5_PBKD2_PARAMS_PTR: CryptokiTypes["CK_PKCS5_PBKD2_PARAMS_PTR"] = types.CK_PKCS5_PBKD2_PARAMS_PTR;
export const CK_PKCS5_PBKD2_PARAMS2_PTR: CryptokiTypes["CK_PKCS5_PBKD2_PARAMS2_PTR"] = types.CK_PKCS5_PBKD2_PARAMS2_PTR;
export const CK_OTP_PARAM_TYPE: CryptokiTypes["CK_OTP_PARAM_TYPE"] = types.CK_OTP_PARAM_TYPE;
export const CK_PARAM_TYPE: CryptokiTypes["CK_PARAM_TYPE"] = types.CK_PARAM_TYPE;
export const CK_OTP_PARAM_PTR: CryptokiTypes["CK_OTP_PARAM_PTR"] = types.CK_OTP_PARAM_PTR;
export const CK_OTP_PARAMS_PTR: CryptokiTypes["CK_OTP_PARAMS_PTR"] = types.CK_OTP_PARAMS_PTR;
export const CK_OTP_SIGNATURE_INFO_PTR: CryptokiTypes["CK_OTP_SIGNATURE_INFO_PTR"] = types.CK_OTP_SIGNATURE_INFO_PTR;
export const CK_KIP_PARAMS_PTR: CryptokiTypes["CK_KIP_PARAMS_PTR"] = types.CK_KIP_PARAMS_PTR;
export const CK_AES_CTR_PARAMS_PTR: CryptokiTypes["CK_AES_CTR_PARAMS_PTR"] = types.CK_AES_CTR_PARAMS_PTR;
export const CK_GCM_PARAMS_PTR: CryptokiTypes["CK_GCM_PARAMS_PTR"] = types.CK_GCM_PARAMS_PTR;
export const CK_GENERATOR_FUNCTION: CryptokiTypes["CK_GENERATOR_FUNCTION"] = types.CK_GENERATOR_FUNCTION;
export const CK_GCM_MESSAGE_PARAMS_PTR: CryptokiTypes["CK_GCM_MESSAGE_PARAMS_PTR"] = types.CK_GCM_MESSAGE_PARAMS_PTR;
export const CK_GCM_WRAP_PARAMS_PTR: CryptokiTypes["CK_GCM_WRAP_PARAMS_PTR"] = types.CK_GCM_WRAP_PARAMS_PTR;
export const CK_CCM_PARAMS_PTR: CryptokiTypes["CK_CCM_PARAMS_PTR"] = types.CK_CCM_PARAMS_PTR;
export const CK_CCM_MESSAGE_PARAMS_PTR: CryptokiTypes["CK_CCM_MESSAGE_PARAMS_PTR"] = types.CK_CCM_MESSAGE_PARAMS_PTR;
export const CK_CCM_WRAP_PARAMS_PTR: CryptokiTypes["CK_CCM_WRAP_PARAMS_PTR"] = types.CK_CCM_WRAP_PARAMS_PTR;
export const CK_AES_GCM_PARAMS_PTR: CryptokiTypes["CK_AES_GCM_PARAMS_PTR"] = types.CK_AES_GCM_PARAMS_PTR;
export const CK_AES_CCM_PARAMS_PTR: CryptokiTypes["CK_AES_CCM_PARAMS_PTR"] = types.CK_AES_CCM_PARAMS_PTR;
export const CK_CAMELLIA_CTR_PARAMS_PTR: CryptokiTypes["CK_CAMELLIA_CTR_PARAMS_PTR"] = types.CK_CAMELLIA_CTR_PARAMS_PTR;
export const CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS_PTR: CryptokiTypes["CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS_PTR"] = types.CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS_PTR;
export const CK_ARIA_CBC_ENCRYPT_DATA_PARAMS_PTR: CryptokiTypes["CK_ARIA_CBC_ENCRYPT_DATA_PARAMS_PTR"] = types.CK_ARIA_CBC_ENCRYPT_DATA_PARAMS_PTR;
export const CK_DSA_PARAMETER_GEN_PARAM_PTR: CryptokiTypes["CK_DSA_PARAMETER_GEN_PARAM_PTR"] = types.CK_DSA_PARAMETER_GEN_PARAM_PTR;
export const CK_ECDH_AES_KEY_WRAP_PARAMS_PTR: CryptokiTypes["CK_ECDH_AES_KEY_WRAP_PARAMS_PTR"] = types.CK_ECDH_AES_KEY_WRAP_PARAMS_PTR;
export const CK_JAVA_MIDP_SECURITY_DOMAIN: CryptokiTypes["CK_JAVA_MIDP_SECURITY_DOMAIN"] = types.CK_JAVA_MIDP_SECURITY_DOMAIN;
export const CK_CERTIFICATE_CATEGORY: CryptokiTypes["CK_CERTIFICATE_CATEGORY"] = types.CK_CERTIFICATE_CATEGORY;
export const CK_RSA_AES_KEY_WRAP_PARAMS_PTR: CryptokiTypes["CK_RSA_AES_KEY_WRAP_PARAMS_PTR"] = types.CK_RSA_AES_KEY_WRAP_PARAMS_PTR;
export const CK_TLS12_MASTER_KEY_DERIVE_PARAMS_PTR: CryptokiTypes["CK_TLS12_MASTER_KEY_DERIVE_PARAMS_PTR"] = types.CK_TLS12_MASTER_KEY_DERIVE_PARAMS_PTR;
export const CK_TLS12_KEY_MAT_PARAMS_PTR: CryptokiTypes["CK_TLS12_KEY_MAT_PARAMS_PTR"] = types.CK_TLS12_KEY_MAT_PARAMS_PTR;
export const CK_TLS_KDF_PARAMS_PTR: CryptokiTypes["CK_TLS_KDF_PARAMS_PTR"] = types.CK_TLS_KDF_PARAMS_PTR;
export const CK_TLS_MAC_PARAMS_PTR: CryptokiTypes["CK_TLS_MAC_PARAMS_PTR"] = types.CK_TLS_MAC_PARAMS_PTR;
export const CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS_PTR: CryptokiTypes["CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS_PTR"] = types.CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS_PTR;
export const CK_GOSTR3410_DERIVE_PARAMS_PTR: CryptokiTypes["CK_GOSTR3410_DERIVE_PARAMS_PTR"] = types.CK_GOSTR3410_DERIVE_PARAMS_PTR;
export const CK_GOSTR3410_KEY_WRAP_PARAMS_PTR: CryptokiTypes["CK_GOSTR3410_KEY_WRAP_PARAMS_PTR"] = types.CK_GOSTR3410_KEY_WRAP_PARAMS_PTR;
export const CK_SEED_CBC_ENCRYPT_DATA_PARAMS_PTR: CryptokiTypes["CK_SEED_CBC_ENCRYPT_DATA_PARAMS_PTR"] = types.CK_SEED_CBC_ENCRYPT_DATA_PARAMS_PTR;
export const CK_PROFILE_ID: CryptokiTypes["CK_PROFILE_ID"] = types.CK_PROFILE_ID;
export const CK_PROFILE_ID_PTR: CryptokiTypes["CK_PROFILE_ID_PTR"] = types.CK_PROFILE_ID_PTR;
export const CK_PRF_DATA_TYPE: CryptokiTypes["CK_PRF_DATA_TYPE"] = types.CK_PRF_DATA_TYPE;
export const CK_SP800_108_PRF_TYPE: CryptokiTypes["CK_SP800_108_PRF_TYPE"] = types.CK_SP800_108_PRF_TYPE;
export const CK_PRF_DATA_PARAM_PTR: CryptokiTypes["CK_PRF_DATA_PARAM_PTR"] = types.CK_PRF_DATA_PARAM_PTR;
export const CK_SP800_108_COUNTER_FORMAT_PTR: CryptokiTypes["CK_SP800_108_COUNTER_FORMAT_PTR"] = types.CK_SP800_108_COUNTER_FORMAT_PTR;
export const CK_SP800_108_DKM_LENGTH_METHOD: CryptokiTypes["CK_SP800_108_DKM_LENGTH_METHOD"] = types.CK_SP800_108_DKM_LENGTH_METHOD;
export const CK_SP800_108_DKM_LENGTH_FORMAT_PTR: CryptokiTypes["CK_SP800_108_DKM_LENGTH_FORMAT_PTR"] = types.CK_SP800_108_DKM_LENGTH_FORMAT_PTR;
export const CK_DERIVED_KEY_PTR: CryptokiTypes["CK_DERIVED_KEY_PTR"] = types.CK_DERIVED_KEY_PTR;
export const CK_SP800_108_KDF_PARAMS_PTR: CryptokiTypes["CK_SP800_108_KDF_PARAMS_PTR"] = types.CK_SP800_108_KDF_PARAMS_PTR;
export const CK_SP800_108_FEEDBACK_KDF_PARAMS_PTR: CryptokiTypes["CK_SP800_108_FEEDBACK_KDF_PARAMS_PTR"] = types.CK_SP800_108_FEEDBACK_KDF_PARAMS_PTR;
export const CK_EDDSA_PARAMS_PTR: CryptokiTypes["CK_EDDSA_PARAMS_PTR"] = types.CK_EDDSA_PARAMS_PTR;
export const CK_CHACHA20_PARAMS_PTR: CryptokiTypes["CK_CHACHA20_PARAMS_PTR"] = types.CK_CHACHA20_PARAMS_PTR;
export const CK_SALSA20_PARAMS_PTR: CryptokiTypes["CK_SALSA20_PARAMS_PTR"] = types.CK_SALSA20_PARAMS_PTR;
export const CK_SALSA20_CHACHA20_POLY1305_PARAMS_PTR: CryptokiTypes["CK_SALSA20_CHACHA20_POLY1305_PARAMS_PTR"] = types.CK_SALSA20_CHACHA20_POLY1305_PARAMS_PTR;
export const CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS_PTR: CryptokiTypes["CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS_PTR"] = types.CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS_PTR;
export const CK_X3DH_KDF_TYPE: CryptokiTypes["CK_X3DH_KDF_TYPE"] = types.CK_X3DH_KDF_TYPE;
export const CK_X3DH_KDF_TYPE_PTR: CryptokiTypes["CK_X3DH_KDF_TYPE_PTR"] = types.CK_X3DH_KDF_TYPE_PTR;
export const CK_X2RATCHET_KDF_TYPE: CryptokiTypes["CK_X2RATCHET_KDF_TYPE"] = types.CK_X2RATCHET_KDF_TYPE;
export const CK_X2RATCHET_KDF_TYPE_PTR: CryptokiTypes["CK_X2RATCHET_KDF_TYPE_PTR"] = types.CK_X2RATCHET_KDF_TYPE_PTR;
export const CK_X2RATCHET_INITIALIZE_PARAMS_PTR: CryptokiTypes["CK_X2RATCHET_INITIALIZE_PARAMS_PTR"] = types.CK_X2RATCHET_INITIALIZE_PARAMS_PTR;
export const CK_X2RATCHET_RESPOND_PARAMS_PTR: CryptokiTypes["CK_X2RATCHET_RESPOND_PARAMS_PTR"] = types.CK_X2RATCHET_RESPOND_PARAMS_PTR;
export const CK_XEDDSA_HASH_TYPE: CryptokiTypes["CK_XEDDSA_HASH_TYPE"] = types.CK_XEDDSA_HASH_TYPE;
export const CK_XEDDSA_HASH_TYPE_PTR: CryptokiTypes["CK_XEDDSA_HASH_TYPE_PTR"] = types.CK_XEDDSA_HASH_TYPE_PTR;
export const CK_XEDDSA_PARAMS_PTR: CryptokiTypes["CK_XEDDSA_PARAMS_PTR"] = types.CK_XEDDSA_PARAMS_PTR;
export const CK_HKDF_PARAMS_PTR: CryptokiTypes["CK_HKDF_PARAMS_PTR"] = types.CK_HKDF_PARAMS_PTR;
export const CK_HSS_LEVELS: CryptokiTypes["CK_HSS_LEVELS"] = types.CK_HSS_LEVELS;
export const CK_LMS_TYPE: CryptokiTypes["CK_LMS_TYPE"] = types.CK_LMS_TYPE;
export const CK_LMOTS_TYPE: CryptokiTypes["CK_LMOTS_TYPE"] = types.CK_LMOTS_TYPE;
export const CK_IKE2_PRF_PLUS_DERIVE_PARAMS_PTR: CryptokiTypes["CK_IKE2_PRF_PLUS_DERIVE_PARAMS_PTR"] = types.CK_IKE2_PRF_PLUS_DERIVE_PARAMS_PTR;
export const CK_IKE_PRF_DERIVE_PARAMS_PTR: CryptokiTypes["CK_IKE_PRF_DERIVE_PARAMS_PTR"] = types.CK_IKE_PRF_DERIVE_PARAMS_PTR;
export const CK_IKE1_PRF_DERIVE_PARAMS_PTR: CryptokiTypes["CK_IKE1_PRF_DERIVE_PARAMS_PTR"] = types.CK_IKE1_PRF_DERIVE_PARAMS_PTR;
export const CK_IKE1_EXTENDED_DERIVE_PARAMS_PTR: CryptokiTypes["CK_IKE1_EXTENDED_DERIVE_PARAMS_PTR"] = types.CK_IKE1_EXTENDED_DERIVE_PARAMS_PTR;
export const CK_ASYNC_DATA_PTR: CryptokiTypes["CK_ASYNC_DATA_PTR"] = types.CK_ASYNC_DATA_PTR;
export const CK_SESSION_VALIDATION_FLAGS_TYPE: CryptokiTypes["CK_SESSION_VALIDATION_FLAGS_TYPE"] = types.CK_SESSION_VALIDATION_FLAGS_TYPE;
export const CK_VALIDATION_TYPE: CryptokiTypes["CK_VALIDATION_TYPE"] = types.CK_VALIDATION_TYPE;
export const CK_VALIDATION_TYPE_PTR: CryptokiTypes["CK_VALIDATION_TYPE_PTR"] = types.CK_VALIDATION_TYPE_PTR;
export const CK_VALIDATION_AUTHORITY_TYPE: CryptokiTypes["CK_VALIDATION_AUTHORITY_TYPE"] = types.CK_VALIDATION_AUTHORITY_TYPE;
export const CK_VALIDATION_AUTHORITY_TYPE_PTR: CryptokiTypes["CK_VALIDATION_AUTHORITY_TYPE_PTR"] = types.CK_VALIDATION_AUTHORITY_TYPE_PTR;
export const CK_XMSSMT_PARAMETER_SET_TYPE: CryptokiTypes["CK_XMSSMT_PARAMETER_SET_TYPE"] = types.CK_XMSSMT_PARAMETER_SET_TYPE;
export const CK_XMSS_PARAMETER_SET_TYPE: CryptokiTypes["CK_XMSS_PARAMETER_SET_TYPE"] = types.CK_XMSS_PARAMETER_SET_TYPE;
export const CK_HEDGE_TYPE: CryptokiTypes["CK_HEDGE_TYPE"] = types.CK_HEDGE_TYPE;
export const CK_ML_DSA_PARAMETER_SET_TYPE: CryptokiTypes["CK_ML_DSA_PARAMETER_SET_TYPE"] = types.CK_ML_DSA_PARAMETER_SET_TYPE;
export const CK_SLH_DSA_PARAMETER_SET_TYPE: CryptokiTypes["CK_SLH_DSA_PARAMETER_SET_TYPE"] = types.CK_SLH_DSA_PARAMETER_SET_TYPE;
export const CK_ML_KEM_PARAMETER_SET_TYPE: CryptokiTypes["CK_ML_KEM_PARAMETER_SET_TYPE"] = types.CK_ML_KEM_PARAMETER_SET_TYPE;
export const CK_TRUST: CryptokiTypes["CK_TRUST"] = types.CK_TRUST;
export const CK_VERSION: CryptokiTypes["CK_VERSION"] = types.CK_VERSION;
export const CK_INFO: CryptokiTypes["CK_INFO"] = types.CK_INFO;
export const CK_SLOT_INFO: CryptokiTypes["CK_SLOT_INFO"] = types.CK_SLOT_INFO;
export const CK_TOKEN_INFO: CryptokiTypes["CK_TOKEN_INFO"] = types.CK_TOKEN_INFO;
export const CK_SESSION_INFO: CryptokiTypes["CK_SESSION_INFO"] = types.CK_SESSION_INFO;
export const CK_ATTRIBUTE: CryptokiTypes["CK_ATTRIBUTE"] = types.CK_ATTRIBUTE;
export const CK_DATE: CryptokiTypes["CK_DATE"] = types.CK_DATE;
export const CK_MECHANISM: CryptokiTypes["CK_MECHANISM"] = types.CK_MECHANISM;
export const CK_MECHANISM_INFO: CryptokiTypes["CK_MECHANISM_INFO"] = types.CK_MECHANISM_INFO;
export const CK_INTERFACE: CryptokiTypes["CK_INTERFACE"] = types.CK_INTERFACE;
export const CK_C_INITIALIZE_ARGS: CryptokiTypes["CK_C_INITIALIZE_ARGS"] = types.CK_C_INITIALIZE_ARGS;
export const CK_RSA_PKCS_OAEP_PARAMS: CryptokiTypes["CK_RSA_PKCS_OAEP_PARAMS"] = types.CK_RSA_PKCS_OAEP_PARAMS;
export const CK_RSA_PKCS_PSS_PARAMS: CryptokiTypes["CK_RSA_PKCS_PSS_PARAMS"] = types.CK_RSA_PKCS_PSS_PARAMS;
export const CK_ECDH1_DERIVE_PARAMS: CryptokiTypes["CK_ECDH1_DERIVE_PARAMS"] = types.CK_ECDH1_DERIVE_PARAMS;
export const CK_ECDH2_DERIVE_PARAMS: CryptokiTypes["CK_ECDH2_DERIVE_PARAMS"] = types.CK_ECDH2_DERIVE_PARAMS;
export const CK_ECMQV_DERIVE_PARAMS: CryptokiTypes["CK_ECMQV_DERIVE_PARAMS"] = types.CK_ECMQV_DERIVE_PARAMS;
export const CK_X9_42_DH1_DERIVE_PARAMS: CryptokiTypes["CK_X9_42_DH1_DERIVE_PARAMS"] = types.CK_X9_42_DH1_DERIVE_PARAMS;
export const CK_X9_42_DH2_DERIVE_PARAMS: CryptokiTypes["CK_X9_42_DH2_DERIVE_PARAMS"] = types.CK_X9_42_DH2_DERIVE_PARAMS;
export const CK_X9_42_MQV_DERIVE_PARAMS: CryptokiTypes["CK_X9_42_MQV_DERIVE_PARAMS"] = types.CK_X9_42_MQV_DERIVE_PARAMS;
export const CK_KEA_DERIVE_PARAMS: CryptokiTypes["CK_KEA_DERIVE_PARAMS"] = types.CK_KEA_DERIVE_PARAMS;
export const CK_RC2_CBC_PARAMS: CryptokiTypes["CK_RC2_CBC_PARAMS"] = types.CK_RC2_CBC_PARAMS;
export const CK_RC2_MAC_GENERAL_PARAMS: CryptokiTypes["CK_RC2_MAC_GENERAL_PARAMS"] = types.CK_RC2_MAC_GENERAL_PARAMS;
export const CK_RC5_PARAMS: CryptokiTypes["CK_RC5_PARAMS"] = types.CK_RC5_PARAMS;
export const CK_RC5_CBC_PARAMS: CryptokiTypes["CK_RC5_CBC_PARAMS"] = types.CK_RC5_CBC_PARAMS;
export const CK_RC5_MAC_GENERAL_PARAMS: CryptokiTypes["CK_RC5_MAC_GENERAL_PARAMS"] = types.CK_RC5_MAC_GENERAL_PARAMS;
export const CK_DES_CBC_ENCRYPT_DATA_PARAMS: CryptokiTypes["CK_DES_CBC_ENCRYPT_DATA_PARAMS"] = types.CK_DES_CBC_ENCRYPT_DATA_PARAMS;
export const CK_AES_CBC_ENCRYPT_DATA_PARAMS: CryptokiTypes["CK_AES_CBC_ENCRYPT_DATA_PARAMS"] = types.CK_AES_CBC_ENCRYPT_DATA_PARAMS;
export const CK_SKIPJACK_PRIVATE_WRAP_PARAMS: CryptokiTypes["CK_SKIPJACK_PRIVATE_WRAP_PARAMS"] = types.CK_SKIPJACK_PRIVATE_WRAP_PARAMS;
export const CK_SKIPJACK_RELAYX_PARAMS: CryptokiTypes["CK_SKIPJACK_RELAYX_PARAMS"] = types.CK_SKIPJACK_RELAYX_PARAMS;
export const CK_PBE_PARAMS: CryptokiTypes["CK_PBE_PARAMS"] = types.CK_PBE_PARAMS;
export const CK_KEY_WRAP_SET_OAEP_PARAMS: CryptokiTypes["CK_KEY_WRAP_SET_OAEP_PARAMS"] = types.CK_KEY_WRAP_SET_OAEP_PARAMS;
export const CK_SSL3_RANDOM_DATA: CryptokiTypes["CK_SSL3_RANDOM_DATA"] = types.CK_SSL3_RANDOM_DATA;
export const CK_SSL3_MASTER_KEY_DERIVE_PARAMS: CryptokiTypes["CK_SSL3_MASTER_KEY_DERIVE_PARAMS"] = types.CK_SSL3_MASTER_KEY_DERIVE_PARAMS;
export const CK_SSL3_KEY_MAT_OUT: CryptokiTypes["CK_SSL3_KEY_MAT_OUT"] = types.CK_SSL3_KEY_MAT_OUT;
export const CK_SSL3_KEY_MAT_PARAMS: CryptokiTypes["CK_SSL3_KEY_MAT_PARAMS"] = types.CK_SSL3_KEY_MAT_PARAMS;
export const CK_TLS_PRF_PARAMS: CryptokiTypes["CK_TLS_PRF_PARAMS"] = types.CK_TLS_PRF_PARAMS;
export const CK_WTLS_RANDOM_DATA: CryptokiTypes["CK_WTLS_RANDOM_DATA"] = types.CK_WTLS_RANDOM_DATA;
export const CK_WTLS_MASTER_KEY_DERIVE_PARAMS: CryptokiTypes["CK_WTLS_MASTER_KEY_DERIVE_PARAMS"] = types.CK_WTLS_MASTER_KEY_DERIVE_PARAMS;
export const CK_WTLS_PRF_PARAMS: CryptokiTypes["CK_WTLS_PRF_PARAMS"] = types.CK_WTLS_PRF_PARAMS;
export const CK_WTLS_KEY_MAT_OUT: CryptokiTypes["CK_WTLS_KEY_MAT_OUT"] = types.CK_WTLS_KEY_MAT_OUT;
export const CK_WTLS_KEY_MAT_PARAMS: CryptokiTypes["CK_WTLS_KEY_MAT_PARAMS"] = types.CK_WTLS_KEY_MAT_PARAMS;
export const CK_CMS_SIG_PARAMS: CryptokiTypes["CK_CMS_SIG_PARAMS"] = types.CK_CMS_SIG_PARAMS;
export const CK_KEY_DERIVATION_STRING_DATA: CryptokiTypes["CK_KEY_DERIVATION_STRING_DATA"] = types.CK_KEY_DERIVATION_STRING_DATA;
export const CK_PKCS5_PBKD2_PARAMS: CryptokiTypes["CK_PKCS5_PBKD2_PARAMS"] = types.CK_PKCS5_PBKD2_PARAMS;
export const CK_PKCS5_PBKD2_PARAMS2: CryptokiTypes["CK_PKCS5_PBKD2_PARAMS2"] = types.CK_PKCS5_PBKD2_PARAMS2;
export const CK_OTP_PARAM: CryptokiTypes["CK_OTP_PARAM"] = types.CK_OTP_PARAM;
export const CK_OTP_PARAMS: CryptokiTypes["CK_OTP_PARAMS"] = types.CK_OTP_PARAMS;
export const CK_OTP_SIGNATURE_INFO: CryptokiTypes["CK_OTP_SIGNATURE_INFO"] = types.CK_OTP_SIGNATURE_INFO;
export const CK_KIP_PARAMS: CryptokiTypes["CK_KIP_PARAMS"] = types.CK_KIP_PARAMS;
export const CK_AES_CTR_PARAMS: CryptokiTypes["CK_AES_CTR_PARAMS"] = types.CK_AES_CTR_PARAMS;
export const CK_GCM_PARAMS: CryptokiTypes["CK_GCM_PARAMS"] = types.CK_GCM_PARAMS;
export const CK_GCM_MESSAGE_PARAMS: CryptokiTypes["CK_GCM_MESSAGE_PARAMS"] = types.CK_GCM_MESSAGE_PARAMS;
export const CK_GCM_WRAP_PARAMS: CryptokiTypes["CK_GCM_WRAP_PARAMS"] = types.CK_GCM_WRAP_PARAMS;
export const CK_CCM_PARAMS: CryptokiTypes["CK_CCM_PARAMS"] = types.CK_CCM_PARAMS;
export const CK_CCM_MESSAGE_PARAMS: CryptokiTypes["CK_CCM_MESSAGE_PARAMS"] = types.CK_CCM_MESSAGE_PARAMS;
export const CK_CCM_WRAP_PARAMS: CryptokiTypes["CK_CCM_WRAP_PARAMS"] = types.CK_CCM_WRAP_PARAMS;
export const CK_AES_GCM_PARAMS: CryptokiTypes["CK_AES_GCM_PARAMS"] = types.CK_AES_GCM_PARAMS;
export const CK_AES_CCM_PARAMS: CryptokiTypes["CK_AES_CCM_PARAMS"] = types.CK_AES_CCM_PARAMS;
export const CK_CAMELLIA_CTR_PARAMS: CryptokiTypes["CK_CAMELLIA_CTR_PARAMS"] = types.CK_CAMELLIA_CTR_PARAMS;
export const CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS: CryptokiTypes["CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS"] = types.CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS;
export const CK_ARIA_CBC_ENCRYPT_DATA_PARAMS: CryptokiTypes["CK_ARIA_CBC_ENCRYPT_DATA_PARAMS"] = types.CK_ARIA_CBC_ENCRYPT_DATA_PARAMS;
export const CK_DSA_PARAMETER_GEN_PARAM: CryptokiTypes["CK_DSA_PARAMETER_GEN_PARAM"] = types.CK_DSA_PARAMETER_GEN_PARAM;
export const CK_ECDH_AES_KEY_WRAP_PARAMS: CryptokiTypes["CK_ECDH_AES_KEY_WRAP_PARAMS"] = types.CK_ECDH_AES_KEY_WRAP_PARAMS;
export const CK_RSA_AES_KEY_WRAP_PARAMS: CryptokiTypes["CK_RSA_AES_KEY_WRAP_PARAMS"] = types.CK_RSA_AES_KEY_WRAP_PARAMS;
export const CK_TLS12_MASTER_KEY_DERIVE_PARAMS: CryptokiTypes["CK_TLS12_MASTER_KEY_DERIVE_PARAMS"] = types.CK_TLS12_MASTER_KEY_DERIVE_PARAMS;
export const CK_TLS12_KEY_MAT_PARAMS: CryptokiTypes["CK_TLS12_KEY_MAT_PARAMS"] = types.CK_TLS12_KEY_MAT_PARAMS;
export const CK_TLS_KDF_PARAMS: CryptokiTypes["CK_TLS_KDF_PARAMS"] = types.CK_TLS_KDF_PARAMS;
export const CK_TLS_MAC_PARAMS: CryptokiTypes["CK_TLS_MAC_PARAMS"] = types.CK_TLS_MAC_PARAMS;
export const CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS: CryptokiTypes["CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS"] = types.CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS;
export const CK_GOSTR3410_DERIVE_PARAMS: CryptokiTypes["CK_GOSTR3410_DERIVE_PARAMS"] = types.CK_GOSTR3410_DERIVE_PARAMS;
export const CK_GOSTR3410_KEY_WRAP_PARAMS: CryptokiTypes["CK_GOSTR3410_KEY_WRAP_PARAMS"] = types.CK_GOSTR3410_KEY_WRAP_PARAMS;
export const CK_SEED_CBC_ENCRYPT_DATA_PARAMS: CryptokiTypes["CK_SEED_CBC_ENCRYPT_DATA_PARAMS"] = types.CK_SEED_CBC_ENCRYPT_DATA_PARAMS;
export const CK_PRF_DATA_PARAM: CryptokiTypes["CK_PRF_DATA_PARAM"] = types.CK_PRF_DATA_PARAM;
export const CK_SP800_108_COUNTER_FORMAT: CryptokiTypes["CK_SP800_108_COUNTER_FORMAT"] = types.CK_SP800_108_COUNTER_FORMAT;
export const CK_SP800_108_DKM_LENGTH_FORMAT: CryptokiTypes["CK_SP800_108_DKM_LENGTH_FORMAT"] = types.CK_SP800_108_DKM_LENGTH_FORMAT;
export const CK_DERIVED_KEY: CryptokiTypes["CK_DERIVED_KEY"] = types.CK_DERIVED_KEY;
export const CK_SP800_108_KDF_PARAMS: CryptokiTypes["CK_SP800_108_KDF_PARAMS"] = types.CK_SP800_108_KDF_PARAMS;
export const CK_SP800_108_FEEDBACK_KDF_PARAMS: CryptokiTypes["CK_SP800_108_FEEDBACK_KDF_PARAMS"] = types.CK_SP800_108_FEEDBACK_KDF_PARAMS;
export const CK_EDDSA_PARAMS: CryptokiTypes["CK_EDDSA_PARAMS"] = types.CK_EDDSA_PARAMS;
export const CK_CHACHA20_PARAMS: CryptokiTypes["CK_CHACHA20_PARAMS"] = types.CK_CHACHA20_PARAMS;
export const CK_SALSA20_PARAMS: CryptokiTypes["CK_SALSA20_PARAMS"] = types.CK_SALSA20_PARAMS;
export const CK_SALSA20_CHACHA20_POLY1305_PARAMS: CryptokiTypes["CK_SALSA20_CHACHA20_POLY1305_PARAMS"] = types.CK_SALSA20_CHACHA20_POLY1305_PARAMS;
export const CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS: CryptokiTypes["CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS"] = types.CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS;
export const CK_X3DH_INITIATE_PARAMS: CryptokiTypes["CK_X3DH_INITIATE_PARAMS"] = types.CK_X3DH_INITIATE_PARAMS;
export const CK_X3DH_RESPOND_PARAMS: CryptokiTypes["CK_X3DH_RESPOND_PARAMS"] = types.CK_X3DH_RESPOND_PARAMS;
export const CK_X2RATCHET_INITIALIZE_PARAMS: CryptokiTypes["CK_X2RATCHET_INITIALIZE_PARAMS"] = types.CK_X2RATCHET_INITIALIZE_PARAMS;
export const CK_X2RATCHET_RESPOND_PARAMS: CryptokiTypes["CK_X2RATCHET_RESPOND_PARAMS"] = types.CK_X2RATCHET_RESPOND_PARAMS;
export const CK_XEDDSA_PARAMS: CryptokiTypes["CK_XEDDSA_PARAMS"] = types.CK_XEDDSA_PARAMS;
export const CK_HKDF_PARAMS: CryptokiTypes["CK_HKDF_PARAMS"] = types.CK_HKDF_PARAMS;
export const specifiedParams: CryptokiTypes["specifiedParams"] = types.specifiedParams;
export const CK_IKE2_PRF_PLUS_DERIVE_PARAMS: CryptokiTypes["CK_IKE2_PRF_PLUS_DERIVE_PARAMS"] = types.CK_IKE2_PRF_PLUS_DERIVE_PARAMS;
export const CK_IKE_PRF_DERIVE_PARAMS: CryptokiTypes["CK_IKE_PRF_DERIVE_PARAMS"] = types.CK_IKE_PRF_DERIVE_PARAMS;
export const CK_IKE1_PRF_DERIVE_PARAMS: CryptokiTypes["CK_IKE1_PRF_DERIVE_PARAMS"] = types.CK_IKE1_PRF_DERIVE_PARAMS;
export const CK_IKE1_EXTENDED_DERIVE_PARAMS: CryptokiTypes["CK_IKE1_EXTENDED_DERIVE_PARAMS"] = types.CK_IKE1_EXTENDED_DERIVE_PARAMS;
export const CK_ASYNC_DATA: CryptokiTypes["CK_ASYNC_DATA"] = types.CK_ASYNC_DATA;
export const CK_SIGN_ADDITIONAL_CONTEXT: CryptokiTypes["CK_SIGN_ADDITIONAL_CONTEXT"] = types.CK_SIGN_ADDITIONAL_CONTEXT;
export const CK_HASH_SIGN_ADDITIONAL_CONTEXT: CryptokiTypes["CK_HASH_SIGN_ADDITIONAL_CONTEXT"] = types.CK_HASH_SIGN_ADDITIONAL_CONTEXT;
export const CK_FUNCTION_LIST: CryptokiTypes["CK_FUNCTION_LIST"] = types.CK_FUNCTION_LIST;
export const CK_FUNCTION_LIST_3_0: CryptokiTypes["CK_FUNCTION_LIST_3_0"] = types.CK_FUNCTION_LIST_3_0;
export const CK_FUNCTION_LIST_3_2: CryptokiTypes["CK_FUNCTION_LIST_3_2"] = types.CK_FUNCTION_LIST_3_2;
export const CK_NOTIFY: CryptokiTypes["CK_NOTIFY"] = types.CK_NOTIFY;
export const CK_CREATEMUTEX: CryptokiTypes["CK_CREATEMUTEX"] = types.CK_CREATEMUTEX;
export const CK_DESTROYMUTEX: CryptokiTypes["CK_DESTROYMUTEX"] = types.CK_DESTROYMUTEX;
export const CK_LOCKMUTEX: CryptokiTypes["CK_LOCKMUTEX"] = types.CK_LOCKMUTEX;
export const CK_UNLOCKMUTEX: CryptokiTypes["CK_UNLOCKMUTEX"] = types.CK_UNLOCKMUTEX;
export const CK_C_Initialize: CryptokiTypes["CK_C_Initialize"] = types.CK_C_Initialize;
export const CK_C_Finalize: CryptokiTypes["CK_C_Finalize"] = types.CK_C_Finalize;
export const CK_C_GetInfo: CryptokiTypes["CK_C_GetInfo"] = types.CK_C_GetInfo;
export const CK_C_GetFunctionList: CryptokiTypes["CK_C_GetFunctionList"] = types.CK_C_GetFunctionList;
export const CK_C_GetSlotList: CryptokiTypes["CK_C_GetSlotList"] = types.CK_C_GetSlotList;
export const CK_C_GetSlotInfo: CryptokiTypes["CK_C_GetSlotInfo"] = types.CK_C_GetSlotInfo;
export const CK_C_GetTokenInfo: CryptokiTypes["CK_C_GetTokenInfo"] = types.CK_C_GetTokenInfo;
export const CK_C_GetMechanismList: CryptokiTypes["CK_C_GetMechanismList"] = types.CK_C_GetMechanismList;
export const CK_C_GetMechanismInfo: CryptokiTypes["CK_C_GetMechanismInfo"] = types.CK_C_GetMechanismInfo;
export const CK_C_InitToken: CryptokiTypes["CK_C_InitToken"] = types.CK_C_InitToken;
export const CK_C_InitPIN: CryptokiTypes["CK_C_InitPIN"] = types.CK_C_InitPIN;
export const CK_C_SetPIN: CryptokiTypes["CK_C_SetPIN"] = types.CK_C_SetPIN;
export const CK_C_OpenSession: CryptokiTypes["CK_C_OpenSession"] = types.CK_C_OpenSession;
export const CK_C_CloseSession: CryptokiTypes["CK_C_CloseSession"] = types.CK_C_CloseSession;
export const CK_C_CloseAllSessions: CryptokiTypes["CK_C_CloseAllSessions"] = types.CK_C_CloseAllSessions;
export const CK_C_GetSessionInfo: CryptokiTypes["CK_C_GetSessionInfo"] = types.CK_C_GetSessionInfo;
export const CK_C_GetOperationState: CryptokiTypes["CK_C_GetOperationState"] = types.CK_C_GetOperationState;
export const CK_C_SetOperationState: CryptokiTypes["CK_C_SetOperationState"] = types.CK_C_SetOperationState;
export const CK_C_Login: CryptokiTypes["CK_C_Login"] = types.CK_C_Login;
export const CK_C_Logout: CryptokiTypes["CK_C_Logout"] = types.CK_C_Logout;
export const CK_C_CreateObject: CryptokiTypes["CK_C_CreateObject"] = types.CK_C_CreateObject;
export const CK_C_CopyObject: CryptokiTypes["CK_C_CopyObject"] = types.CK_C_CopyObject;
export const CK_C_DestroyObject: CryptokiTypes["CK_C_DestroyObject"] = types.CK_C_DestroyObject;
export const CK_C_GetObjectSize: CryptokiTypes["CK_C_GetObjectSize"] = types.CK_C_GetObjectSize;
export const CK_C_GetAttributeValue: CryptokiTypes["CK_C_GetAttributeValue"] = types.CK_C_GetAttributeValue;
export const CK_C_SetAttributeValue: CryptokiTypes["CK_C_SetAttributeValue"] = types.CK_C_SetAttributeValue;
export const CK_C_FindObjectsInit: CryptokiTypes["CK_C_FindObjectsInit"] = types.CK_C_FindObjectsInit;
export const CK_C_FindObjects: CryptokiTypes["CK_C_FindObjects"] = types.CK_C_FindObjects;
export const CK_C_FindObjectsFinal: CryptokiTypes["CK_C_FindObjectsFinal"] = types.CK_C_FindObjectsFinal;
export const CK_C_EncryptInit: CryptokiTypes["CK_C_EncryptInit"] = types.CK_C_EncryptInit;
export const CK_C_Encrypt: CryptokiTypes["CK_C_Encrypt"] = types.CK_C_Encrypt;
export const CK_C_EncryptUpdate: CryptokiTypes["CK_C_EncryptUpdate"] = types.CK_C_EncryptUpdate;
export const CK_C_EncryptFinal: CryptokiTypes["CK_C_EncryptFinal"] = types.CK_C_EncryptFinal;
export const CK_C_DecryptInit: CryptokiTypes["CK_C_DecryptInit"] = types.CK_C_DecryptInit;
export const CK_C_Decrypt: CryptokiTypes["CK_C_Decrypt"] = types.CK_C_Decrypt;
export const CK_C_DecryptUpdate: CryptokiTypes["CK_C_DecryptUpdate"] = types.CK_C_DecryptUpdate;
export const CK_C_DecryptFinal: CryptokiTypes["CK_C_DecryptFinal"] = types.CK_C_DecryptFinal;
export const CK_C_DigestInit: CryptokiTypes["CK_C_DigestInit"] = types.CK_C_DigestInit;
export const CK_C_Digest: CryptokiTypes["CK_C_Digest"] = types.CK_C_Digest;
export const CK_C_DigestUpdate: CryptokiTypes["CK_C_DigestUpdate"] = types.CK_C_DigestUpdate;
export const CK_C_DigestKey: CryptokiTypes["CK_C_DigestKey"] = types.CK_C_DigestKey;
export const CK_C_DigestFinal: CryptokiTypes["CK_C_DigestFinal"] = types.CK_C_DigestFinal;
export const CK_C_SignInit: CryptokiTypes["CK_C_SignInit"] = types.CK_C_SignInit;
export const CK_C_Sign: CryptokiTypes["CK_C_Sign"] = types.CK_C_Sign;
export const CK_C_SignUpdate: CryptokiTypes["CK_C_SignUpdate"] = types.CK_C_SignUpdate;
export const CK_C_SignFinal: CryptokiTypes["CK_C_SignFinal"] = types.CK_C_SignFinal;
export const CK_C_SignRecoverInit: CryptokiTypes["CK_C_SignRecoverInit"] = types.CK_C_SignRecoverInit;
export const CK_C_SignRecover: CryptokiTypes["CK_C_SignRecover"] = types.CK_C_SignRecover;
export const CK_C_VerifyInit: CryptokiTypes["CK_C_VerifyInit"] = types.CK_C_VerifyInit;
export const CK_C_Verify: CryptokiTypes["CK_C_Verify"] = types.CK_C_Verify;
export const CK_C_VerifyUpdate: CryptokiTypes["CK_C_VerifyUpdate"] = types.CK_C_VerifyUpdate;
export const CK_C_VerifyFinal: CryptokiTypes["CK_C_VerifyFinal"] = types.CK_C_VerifyFinal;
export const CK_C_VerifyRecoverInit: CryptokiTypes["CK_C_VerifyRecoverInit"] = types.CK_C_VerifyRecoverInit;
export const CK_C_VerifyRecover: CryptokiTypes["CK_C_VerifyRecover"] = types.CK_C_VerifyRecover;
export const CK_C_DigestEncryptUpdate: CryptokiTypes["CK_C_DigestEncryptUpdate"] = types.CK_C_DigestEncryptUpdate;
export const CK_C_DecryptDigestUpdate: CryptokiTypes["CK_C_DecryptDigestUpdate"] = types.CK_C_DecryptDigestUpdate;
export const CK_C_SignEncryptUpdate: CryptokiTypes["CK_C_SignEncryptUpdate"] = types.CK_C_SignEncryptUpdate;
export const CK_C_DecryptVerifyUpdate: CryptokiTypes["CK_C_DecryptVerifyUpdate"] = types.CK_C_DecryptVerifyUpdate;
export const CK_C_GenerateKey: CryptokiTypes["CK_C_GenerateKey"] = types.CK_C_GenerateKey;
export const CK_C_GenerateKeyPair: CryptokiTypes["CK_C_GenerateKeyPair"] = types.CK_C_GenerateKeyPair;
export const CK_C_WrapKey: CryptokiTypes["CK_C_WrapKey"] = types.CK_C_WrapKey;
export const CK_C_UnwrapKey: CryptokiTypes["CK_C_UnwrapKey"] = types.CK_C_UnwrapKey;
export const CK_C_DeriveKey: CryptokiTypes["CK_C_DeriveKey"] = types.CK_C_DeriveKey;
export const CK_C_SeedRandom: CryptokiTypes["CK_C_SeedRandom"] = types.CK_C_SeedRandom;
export const CK_C_GenerateRandom: CryptokiTypes["CK_C_GenerateRandom"] = types.CK_C_GenerateRandom;
export const CK_C_GetFunctionStatus: CryptokiTypes["CK_C_GetFunctionStatus"] = types.CK_C_GetFunctionStatus;
export const CK_C_CancelFunction: CryptokiTypes["CK_C_CancelFunction"] = types.CK_C_CancelFunction;
export const CK_C_WaitForSlotEvent: CryptokiTypes["CK_C_WaitForSlotEvent"] = types.CK_C_WaitForSlotEvent;
export const CK_C_GetInterfaceList: CryptokiTypes["CK_C_GetInterfaceList"] = types.CK_C_GetInterfaceList;
export const CK_C_GetInterface: CryptokiTypes["CK_C_GetInterface"] = types.CK_C_GetInterface;
export const CK_C_LoginUser: CryptokiTypes["CK_C_LoginUser"] = types.CK_C_LoginUser;
export const CK_C_SessionCancel: CryptokiTypes["CK_C_SessionCancel"] = types.CK_C_SessionCancel;
export const CK_C_MessageEncryptInit: CryptokiTypes["CK_C_MessageEncryptInit"] = types.CK_C_MessageEncryptInit;
export const CK_C_EncryptMessage: CryptokiTypes["CK_C_EncryptMessage"] = types.CK_C_EncryptMessage;
export const CK_C_EncryptMessageBegin: CryptokiTypes["CK_C_EncryptMessageBegin"] = types.CK_C_EncryptMessageBegin;
export const CK_C_EncryptMessageNext: CryptokiTypes["CK_C_EncryptMessageNext"] = types.CK_C_EncryptMessageNext;
export const CK_C_MessageEncryptFinal: CryptokiTypes["CK_C_MessageEncryptFinal"] = types.CK_C_MessageEncryptFinal;
export const CK_C_MessageDecryptInit: CryptokiTypes["CK_C_MessageDecryptInit"] = types.CK_C_MessageDecryptInit;
export const CK_C_DecryptMessage: CryptokiTypes["CK_C_DecryptMessage"] = types.CK_C_DecryptMessage;
export const CK_C_DecryptMessageBegin: CryptokiTypes["CK_C_DecryptMessageBegin"] = types.CK_C_DecryptMessageBegin;
export const CK_C_DecryptMessageNext: CryptokiTypes["CK_C_DecryptMessageNext"] = types.CK_C_DecryptMessageNext;
export const CK_C_MessageDecryptFinal: CryptokiTypes["CK_C_MessageDecryptFinal"] = types.CK_C_MessageDecryptFinal;
export const CK_C_MessageSignInit: CryptokiTypes["CK_C_MessageSignInit"] = types.CK_C_MessageSignInit;
export const CK_C_SignMessage: CryptokiTypes["CK_C_SignMessage"] = types.CK_C_SignMessage;
export const CK_C_SignMessageBegin: CryptokiTypes["CK_C_SignMessageBegin"] = types.CK_C_SignMessageBegin;
export const CK_C_SignMessageNext: CryptokiTypes["CK_C_SignMessageNext"] = types.CK_C_SignMessageNext;
export const CK_C_MessageSignFinal: CryptokiTypes["CK_C_MessageSignFinal"] = types.CK_C_MessageSignFinal;
export const CK_C_MessageVerifyInit: CryptokiTypes["CK_C_MessageVerifyInit"] = types.CK_C_MessageVerifyInit;
export const CK_C_VerifyMessage: CryptokiTypes["CK_C_VerifyMessage"] = types.CK_C_VerifyMessage;
export const CK_C_VerifyMessageBegin: CryptokiTypes["CK_C_VerifyMessageBegin"] = types.CK_C_VerifyMessageBegin;
export const CK_C_VerifyMessageNext: CryptokiTypes["CK_C_VerifyMessageNext"] = types.CK_C_VerifyMessageNext;
export const CK_C_MessageVerifyFinal: CryptokiTypes["CK_C_MessageVerifyFinal"] = types.CK_C_MessageVerifyFinal;
export const CK_C_EncapsulateKey: CryptokiTypes["CK_C_EncapsulateKey"] = types.CK_C_EncapsulateKey;
export const CK_C_DecapsulateKey: CryptokiTypes["CK_C_DecapsulateKey"] = types.CK_C_DecapsulateKey;
export const CK_C_VerifySignatureInit: CryptokiTypes["CK_C_VerifySignatureInit"] = types.CK_C_VerifySignatureInit;
export const CK_C_VerifySignature: CryptokiTypes["CK_C_VerifySignature"] = types.CK_C_VerifySignature;
export const CK_C_VerifySignatureUpdate: CryptokiTypes["CK_C_VerifySignatureUpdate"] = types.CK_C_VerifySignatureUpdate;
export const CK_C_VerifySignatureFinal: CryptokiTypes["CK_C_VerifySignatureFinal"] = types.CK_C_VerifySignatureFinal;
export const CK_C_GetSessionValidationFlags: CryptokiTypes["CK_C_GetSessionValidationFlags"] = types.CK_C_GetSessionValidationFlags;
export const CK_C_AsyncComplete: CryptokiTypes["CK_C_AsyncComplete"] = types.CK_C_AsyncComplete;
export const CK_C_AsyncGetID: CryptokiTypes["CK_C_AsyncGetID"] = types.CK_C_AsyncGetID;
export const CK_C_AsyncJoin: CryptokiTypes["CK_C_AsyncJoin"] = types.CK_C_AsyncJoin;
export const CK_C_WrapKeyAuthenticated: CryptokiTypes["CK_C_WrapKeyAuthenticated"] = types.CK_C_WrapKeyAuthenticated;
export const CK_C_UnwrapKeyAuthenticated: CryptokiTypes["CK_C_UnwrapKeyAuthenticated"] = types.CK_C_UnwrapKeyAuthenticated;

const defaultTypes = types;
export { CK_TRUE as TRUE, CK_FALSE as FALSE };
export const NULL_PTR = null;

const versions = ["2.20", "2.40", "3.0", "3.1", "3.2"];
const errorNames = new Map(
  Object.entries(constants)
    .filter(([name]) => name.startsWith("CKR_"))
    .map(([name, value]) => [value, name]),
);

export class CryptokiError extends Error {
  declare readonly rv: bigint;
  declare readonly functionName: string;
  constructor(rv: bigint, functionName: string) {
    super(`${functionName}: ${errorNames.get(rv) ?? `CK_RV(0x${rv.toString(16)})`}`);
    this.name = "CryptokiError";
    this.rv = rv;
    this.functionName = functionName;
  }
}

export function checkRV(rv: bigint, functionName = "Cryptoki", accepted: readonly bigint[] = []): bigint {
  if (typeof rv !== "bigint") throw new TypeError("CK_RV must be a BigInt");
  if (rv !== CKR_OK && !accepted.includes(rv)) throw new CryptokiError(rv, functionName);
  return rv;
}

export class UnavailableFunctionError extends Error {
  declare readonly functionName: string;
  constructor(name: string, version: string) {
    super(`${name} is unavailable in the loaded Cryptoki ${version} function list`);
    this.name = "UnavailableFunctionError";
    this.functionName = name;
  }
}

function optionalSymbol(library: ctypes.CDLL, name: string): bigint | null {
  try {
    return library.symbol(name);
  } catch (error) {
    // Missing discovery exports are expected for 2.x-only providers.
    if (error instanceof Error && error.message.startsWith(`Symbol '${name}' not found:`)) return null;
    throw error;
  }
}

function versionOf(address: bigint | null, types: CryptokiTypes): string {
  if (address === null || address === 0n) throw new Error("Provider returned a NULL function list");
  const value = ctypes.cast(address, ctypes.POINTER(types.CK_VERSION)).contents;
  return `${value.major}.${value.minor}`;
}

function tableType(version: string, types: CryptokiTypes) {
  if (version === "2.20" || version === "2.40") return types.CK_FUNCTION_LIST;
  if (version === "3.0" || version === "3.1") return types.CK_FUNCTION_LIST_3_0;
  if (version === "3.2") return types.CK_FUNCTION_LIST_3_2;
  throw new Error(`Unsupported provider interface version ${version}; supported range is 2.20-3.2`);
}

function interfaceName(pointer: ctypes.PointerInstance<typeof ctypes.c_ubyte> | null): string {
  if (pointer === null || pointer.isNull) throw new Error("Provider returned a NULL interface name");
  return ctypes.string_at(pointer.address)!;
}

function discover(library: ctypes.CDLL, types: CryptokiTypes, requested: CryptokiVersion | "auto") {
  const legacy = types.CK_C_GetFunctionList(["C_GetFunctionList", library]);
  const getListAddress = optionalSymbol(library, "C_GetInterfaceList");
  const getInterfaceAddress = optionalSymbol(library, "C_GetInterface");
  const interfaces: DiscoveredInterface[] = [];
  if (getListAddress !== null) {
    const getList = types.CK_C_GetInterfaceList(getListAddress);
    const count = new types.CK_ULONG();
    checkRV(getList(null, ctypes.byref(count)), "C_GetInterfaceList");
    for (let attempt = 0; ; attempt++) {
      if (count.value > 4096n) throw new RangeError("Provider returned more than 4096 interfaces");
      const buffer = ctypes.ARRAY(types.CK_INTERFACE, Number(count.value))();
      const capacity = count.value;
      const rv = getList(buffer, ctypes.byref(count));
      if (rv === CKR_BUFFER_TOO_SMALL && attempt < 3) continue;
      checkRV(rv, "C_GetInterfaceList");
      if (count.value > capacity) throw new Error("Provider exceeded the interface buffer capacity");
      for (let i = 0; i < Number(count.value); i++) {
        const value = buffer[i];
        interfaces.push(Object.freeze({ name: interfaceName(value.pInterfaceName), version: versionOf(value.pFunctionList, types), flags: value.flags, address: value.pFunctionList }));
      }
      break;
    }
  }
  const legacyRequested = requested === "2.20" || requested === "2.40";
  if (!legacyRequested && getInterfaceAddress !== null) {
    const getInterface = types.CK_C_GetInterface(getInterfaceAddress);
    const standard = interfaces.filter((entry) => entry.name === "PKCS 11" && versions.includes(entry.version));
    const selected = requested === "auto" ? standard.sort((a, b) => versions.indexOf(b.version) - versions.indexOf(a.version))[0]?.version : requested;
    if (selected !== undefined || getListAddress === null) {
      const version = selected === undefined ? null : new types.CK_VERSION(...(selected.split(".").map(Number) as [number, number]));
      const out = types.CK_INTERFACE_PTR.create();
      const name = ctypes.create_string_buffer("PKCS 11");
      // CK_UTF8CHAR_PTR is POINTER(CK_UTF8CHAR): as in CPython, a char array needs a cast.
      checkRV(getInterface(ctypes.cast(name, types.CK_UTF8CHAR_PTR), version === null ? null : ctypes.byref(version), pointerByref(out), 0n), "C_GetInterface");
      if (out.isNull) throw new Error("C_GetInterface returned NULL");
      const value = out.contents;
      const actual = versionOf(value.pFunctionList, types);
      if (interfaceName(value.pInterfaceName) !== "PKCS 11" || (selected !== undefined && actual !== selected)) throw new Error("C_GetInterface returned a different interface than requested");
      tableType(actual, types);
      return { address: value.pFunctionList, version: actual, interfaces, flags: value.flags };
    }
  }
  if (requested !== "auto" && !legacyRequested) throw new Error(`Provider does not offer a Cryptoki ${requested} interface`);
  const out = types.CK_FUNCTION_LIST_PTR.create();
  checkRV(legacy(pointerByref(out)), "C_GetFunctionList");
  const address = ctypes.cast(out, ctypes.c_void_p).value;
  const actual = versionOf(address, types);
  // C_GetFunctionList always returns the legacy table, even when its header
  // advertises a newer Cryptoki version. Never read a 3.x tail through it.
  if (!versions.includes(actual)) throw new Error(`Unsupported legacy function-list version ${actual}`);
  if (legacyRequested && versions.indexOf(actual) < versions.indexOf(requested)) throw new Error(`Provider does not offer a Cryptoki ${requested} interface`);
  return { address, version: legacyRequested ? requested : actual === "2.20" ? "2.20" : "2.40", interfaces, flags: 0n };
}

export class Cryptoki {
  declare readonly version: CryptokiVersion;
  declare readonly types: CryptokiTypes;
  declare readonly interfaces: readonly DiscoveredInterface[];
  declare readonly interfaceFlags: bigint;
  #library: ctypes.CDLL;
  #errcheck: Errcheck | null = null;
  #active = 0;
  #initialized = false;
  #initializationOwners: unknown[] | undefined;
  #sessions = new Map<string, { slot: string; args: unknown[] }>();
  #pending = new Map<string, unknown[]>();
  #available = new Set<string>();
  #retained = new Set<unknown>();

  constructor(path: string, { version = "auto", types = defaultTypes, errcheck = null }: CryptokiOptions = {}) {
    if (typeof path !== "string" || path.length === 0) throw new TypeError("An explicit PKCS #11 library path is required");
    if (version !== "auto" && !versions.includes(version)) throw new RangeError("version must be auto, 2.20, 2.40, 3.0, 3.1 or 3.2");
    if (!types || typeof types.CK_C_GetFunctionList !== "function") throw new TypeError("types must be a createTypes() result");
    this.errcheck = errcheck;
    this.#library = new ctypes.CDLL(path);
    try {
      const selected = discover(this.#library, types, version);
      const Table = tableType(selected.version, types);
      const table = ctypes.cast(selected.address, ctypes.POINTER(Table)).contents;
      Object.defineProperties(this, {
        version: { value: selected.version, enumerable: true },
        types: { value: types, enumerable: true },
        interfaces: { value: Object.freeze(selected.interfaces), enumerable: true },
        interfaceFlags: { value: selected.flags, enumerable: true },
      });
      const tableFields = new Set(Table._fields_.map(([field]) => field));
      for (const [name] of defaultTypes.CK_FUNCTION_LIST_3_2._fields_.slice(1)) {
        const present = tableFields.has(name);
        const raw = (present ? table[name] : null) as RawFunction | null;
        if (raw !== null) this.#available.add(name);
        let override: Errcheck | null | undefined;
        const call = (...args: unknown[]) => this.#invoke(name as FunctionName, raw, args, false, override);
        Object.defineProperties(call, {
          funcName: { value: name },
          restype: { value: types.CK_RV },
          argtypes: { value: types[`CK_${name as FunctionName}`].argtypes },
          callAsync: { value: (...args: unknown[]) => this.#invoke(name as FunctionName, raw, args, true, override) },
          errcheck: {
            get: () => (override === undefined ? this.#errcheck : override),
            set: (value: Errcheck | null | undefined) => {
              if (raw === null) throw new UnavailableFunctionError(name, this.version);
              if (value !== undefined && value !== null && typeof value !== "function") throw new TypeError("Function errcheck must be a function, null or undefined");
              override = value;
            },
          },
        });
        Object.defineProperty(this, name, { value: call, enumerable: true });
      }
    } catch (error) {
      this.#library.close();
      throw error;
    }
  }

  get errcheck() {
    return this.#errcheck;
  }

  set errcheck(value: Errcheck | null) {
    if (value !== null && typeof value !== "function") throw new TypeError("errcheck must be a function or null");
    this.#errcheck = value;
  }

  get loaded() {
    return this.#library.loaded;
  }

  supports(name: string): boolean {
    return this.#available.has(name);
  }

  // Retain additional owners when a provider keeps memory beyond a raw call.
  retain(...owners: unknown[]): void {
    if (!this.loaded) throw new Error("Cryptoki library is closed");
    for (const owner of owners) this.#retained.add(owner);
  }

  release(...owners: unknown[]): void {
    for (const owner of owners) this.#retained.delete(owner);
  }

  #invoke(name: FunctionName, raw: RawFunction | null, args: unknown[], async: boolean, checked: Errcheck | null | undefined): unknown {
    if (!this.loaded) throw new Error("Cryptoki library is closed");
    if (raw === null) throw new UnavailableFunctionError(name, this.version);
    const errcheck = checked === undefined ? this.#errcheck : checked;
    this.#active++;
    // Lifecycle accounting must observe CK_RV before a caller's errcheck can
    // replace it, throw, or start a reentrant call.
    const previous = raw.errcheck;
    raw.errcheck = (rv: bigint) => {
      this.#observe(name, rv, args);
      return errcheck === null ? rv : errcheck(rv, this[name], args);
    };
    if (async) {
      try {
        return raw.callAsync(...args).finally(() => this.#active--);
      } catch (error) {
        this.#active--;
        throw error;
      } finally {
        raw.errcheck = previous;
      }
    }
    try {
      return raw(...args);
    } finally {
      raw.errcheck = previous;
      this.#active--;
    }
  }

  #observe(name: FunctionName, rv: bigint, args: unknown[]): void {
    // Any function can return CKR_PENDING and require argument retention.
    if (rv !== CKR_PENDING) {
      switch (name) {
        case "C_Initialize":
        case "C_Finalize":
        case "C_OpenSession":
        case "C_CloseSession":
        case "C_CloseAllSessions":
        case "C_AsyncComplete":
        case "C_AsyncGetID":
        case "C_AsyncJoin":
          break;
        default:
          return;
      }
    }
    const first = argumentValue(args[0]) ?? args[0];
    const session = typeof first === "bigint" || typeof first === "number" ? BigInt(first).toString() : "";
    if (
      name.startsWith("C_Async") &&
      (args[1] == null || args[1] === 0n || ((typeof args[1] === "object" || typeof args[1] === "function") && args[1] !== null && "isNull" in args[1] && args[1].isNull === true) || argumentValue(args[1]) === null || argumentValue(args[1]) === 0n)
    )
      return;
    const functionName = name.startsWith("C_Async") ? ctypes.string_at(args[1] as Parameters<typeof ctypes.string_at>[0]) : name;
    const key = `${session}:${functionName}`;
    if (rv === CKR_PENDING && name !== "C_AsyncComplete" && name !== "C_AsyncGetID") this.#pending.set(key, [...(this.#pending.get(key) ?? []), ...args]);
    if ((name === "C_AsyncComplete" && rv !== CKR_PENDING) || (name === "C_AsyncGetID" && rv === CKR_OK)) this.#pending.delete(key);
    if (rv !== CKR_OK && !(name === "C_Finalize" && rv === CKR_CRYPTOKI_NOT_INITIALIZED)) return;
    if (name === "C_Initialize") {
      this.#initialized = true;
      this.#initializationOwners = args;
    } else if (name === "C_Finalize") {
      this.#initialized = false;
      this.#initializationOwners = undefined;
      this.#sessions.clear();
      this.#pending.clear();
      this.#retained.clear();
    } else if (name === "C_OpenSession") {
      const handle = ctypes.cast(args[4] as Parameters<typeof ctypes.cast>[0], ctypes.POINTER(this.types.CK_SESSION_HANDLE)).contents.value;
      this.#sessions.set(handle.toString(), { slot: session, args });
    } else if (name === "C_CloseSession") {
      this.#sessions.delete(session);
      for (const pending of this.#pending.keys()) if (pending.startsWith(`${session}:`)) this.#pending.delete(pending);
    } else if (name === "C_CloseAllSessions") {
      for (const [handle, owners] of this.#sessions) {
        if (owners.slot === session) {
          this.#sessions.delete(handle);
          for (const pending of this.#pending.keys()) if (pending.startsWith(`${handle}:`)) this.#pending.delete(pending);
        }
      }
    }
    if (name === "C_AsyncJoin") this.#pending.set(key, args);
  }

  close() {
    if (this.#active !== 0) throw new Error("Cannot close Cryptoki while calls are in progress");
    if (this.#initialized) throw new Error("Call C_Finalize successfully before closing Cryptoki");
    if (this.#sessions.size !== 0) throw new Error("Close owned sessions before closing Cryptoki");
    if (this.#pending.size !== 0) throw new Error("Cannot close Cryptoki with pending operations");
    if (this.#retained.size !== 0) throw new Error("Release retained owners before closing Cryptoki");
    this.#library.close();
  }

  [Symbol.dispose]() {
    this.close();
  }
}
