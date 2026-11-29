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
import type { CryptokiDataTypes, CryptokiFunctionTypes } from "./cryptoki_typing.ts";

export function createFunctionTypes(types: CryptokiDataTypes): CryptokiFunctionTypes {
  const {
    CK_RV,
    CK_VOID_PTR,
    CK_INFO_PTR,
    CK_FUNCTION_LIST_PTR_PTR,
    CK_BBOOL,
    CK_SLOT_ID_PTR,
    CK_ULONG_PTR,
    CK_SLOT_ID,
    CK_SLOT_INFO_PTR,
    CK_TOKEN_INFO_PTR,
    CK_MECHANISM_TYPE_PTR,
    CK_MECHANISM_TYPE,
    CK_MECHANISM_INFO_PTR,
    CK_UTF8CHAR_PTR,
    CK_ULONG,
    CK_SESSION_HANDLE,
    CK_FLAGS,
    CK_NOTIFY,
    CK_SESSION_HANDLE_PTR,
    CK_SESSION_INFO_PTR,
    CK_BYTE_PTR,
    CK_OBJECT_HANDLE,
    CK_USER_TYPE,
    CK_ATTRIBUTE_PTR,
    CK_OBJECT_HANDLE_PTR,
    CK_MECHANISM_PTR,
    CK_INTERFACE_PTR,
    CK_VERSION_PTR,
    CK_INTERFACE_PTR_PTR,
    CK_SESSION_VALIDATION_FLAGS_TYPE,
    CK_FLAGS_PTR,
    CK_ASYNC_DATA_PTR,
    CK_FUNCTION_LIST,
    CK_VERSION,
    CK_FUNCTION_LIST_3_0,
    CK_FUNCTION_LIST_3_2,
  } = types;
  const CK_C_Initialize = ctypes.CFUNCTYPE(CK_RV, CK_VOID_PTR);
  const CK_C_Finalize = ctypes.CFUNCTYPE(CK_RV, CK_VOID_PTR);
  const CK_C_GetInfo = ctypes.CFUNCTYPE(CK_RV, CK_INFO_PTR);
  const CK_C_GetFunctionList: ctypes.FuncPtrFactory<typeof CK_RV, readonly [typeof CK_FUNCTION_LIST_PTR_PTR]> = ctypes.CFUNCTYPE(CK_RV, CK_FUNCTION_LIST_PTR_PTR);
  const CK_C_GetSlotList = ctypes.CFUNCTYPE(CK_RV, CK_BBOOL, CK_SLOT_ID_PTR, CK_ULONG_PTR);
  const CK_C_GetSlotInfo = ctypes.CFUNCTYPE(CK_RV, CK_SLOT_ID, CK_SLOT_INFO_PTR);
  const CK_C_GetTokenInfo = ctypes.CFUNCTYPE(CK_RV, CK_SLOT_ID, CK_TOKEN_INFO_PTR);
  const CK_C_GetMechanismList = ctypes.CFUNCTYPE(CK_RV, CK_SLOT_ID, CK_MECHANISM_TYPE_PTR, CK_ULONG_PTR);
  const CK_C_GetMechanismInfo = ctypes.CFUNCTYPE(CK_RV, CK_SLOT_ID, CK_MECHANISM_TYPE, CK_MECHANISM_INFO_PTR);
  const CK_C_InitToken = ctypes.CFUNCTYPE(CK_RV, CK_SLOT_ID, CK_UTF8CHAR_PTR, CK_ULONG, CK_UTF8CHAR_PTR);
  const CK_C_InitPIN = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_UTF8CHAR_PTR, CK_ULONG);
  const CK_C_SetPIN = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_UTF8CHAR_PTR, CK_ULONG, CK_UTF8CHAR_PTR, CK_ULONG);
  const CK_C_OpenSession = ctypes.CFUNCTYPE(CK_RV, CK_SLOT_ID, CK_FLAGS, CK_VOID_PTR, CK_NOTIFY, CK_SESSION_HANDLE_PTR);
  const CK_C_CloseSession = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE);
  const CK_C_CloseAllSessions = ctypes.CFUNCTYPE(CK_RV, CK_SLOT_ID);
  const CK_C_GetSessionInfo = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_SESSION_INFO_PTR);
  const CK_C_GetOperationState = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_SetOperationState = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_OBJECT_HANDLE, CK_OBJECT_HANDLE);
  const CK_C_Login = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_USER_TYPE, CK_UTF8CHAR_PTR, CK_ULONG);
  const CK_C_Logout = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE);
  const CK_C_CreateObject = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_ATTRIBUTE_PTR, CK_ULONG, CK_OBJECT_HANDLE_PTR);
  const CK_C_CopyObject = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE_PTR, CK_ULONG, CK_OBJECT_HANDLE_PTR);
  const CK_C_DestroyObject = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_OBJECT_HANDLE);
  const CK_C_GetObjectSize = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ULONG_PTR);
  const CK_C_GetAttributeValue = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE_PTR, CK_ULONG);
  const CK_C_SetAttributeValue = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE_PTR, CK_ULONG);
  const CK_C_FindObjectsInit = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_ATTRIBUTE_PTR, CK_ULONG);
  const CK_C_FindObjects = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_OBJECT_HANDLE_PTR, CK_ULONG, CK_ULONG_PTR);
  const CK_C_FindObjectsFinal = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE);
  const CK_C_EncryptInit = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE);
  const CK_C_Encrypt = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_EncryptUpdate = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_EncryptFinal = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_DecryptInit = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE);
  const CK_C_Decrypt = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_DecryptUpdate = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_DecryptFinal = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_DigestInit = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_MECHANISM_PTR);
  const CK_C_Digest = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_DigestUpdate = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG);
  const CK_C_DigestKey = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_OBJECT_HANDLE);
  const CK_C_DigestFinal = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_SignInit = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE);
  const CK_C_Sign = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_SignUpdate = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG);
  const CK_C_SignFinal = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_SignRecoverInit = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE);
  const CK_C_SignRecover = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_VerifyInit = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE);
  const CK_C_Verify = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG);
  const CK_C_VerifyUpdate = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG);
  const CK_C_VerifyFinal = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG);
  const CK_C_VerifyRecoverInit = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE);
  const CK_C_VerifyRecover = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_DigestEncryptUpdate = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_DecryptDigestUpdate = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_SignEncryptUpdate = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_DecryptVerifyUpdate = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_GenerateKey = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_ATTRIBUTE_PTR, CK_ULONG, CK_OBJECT_HANDLE_PTR);
  const CK_C_GenerateKeyPair = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_ATTRIBUTE_PTR, CK_ULONG, CK_ATTRIBUTE_PTR, CK_ULONG, CK_OBJECT_HANDLE_PTR, CK_OBJECT_HANDLE_PTR);
  const CK_C_WrapKey = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE, CK_OBJECT_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_UnwrapKey = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_ATTRIBUTE_PTR, CK_ULONG, CK_OBJECT_HANDLE_PTR);
  const CK_C_DeriveKey = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE, CK_ATTRIBUTE_PTR, CK_ULONG, CK_OBJECT_HANDLE_PTR);
  const CK_C_SeedRandom = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG);
  const CK_C_GenerateRandom = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG);
  const CK_C_GetFunctionStatus = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE);
  const CK_C_CancelFunction = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE);
  const CK_C_WaitForSlotEvent = ctypes.CFUNCTYPE(CK_RV, CK_FLAGS, CK_SLOT_ID_PTR, CK_VOID_PTR);
  const CK_C_GetInterfaceList = ctypes.CFUNCTYPE(CK_RV, CK_INTERFACE_PTR, CK_ULONG_PTR);
  const CK_C_GetInterface = ctypes.CFUNCTYPE(CK_RV, CK_UTF8CHAR_PTR, CK_VERSION_PTR, CK_INTERFACE_PTR_PTR, CK_FLAGS);
  const CK_C_LoginUser = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_USER_TYPE, CK_UTF8CHAR_PTR, CK_ULONG, CK_UTF8CHAR_PTR, CK_ULONG);
  const CK_C_SessionCancel = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_FLAGS);
  const CK_C_MessageEncryptInit = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE);
  const CK_C_EncryptMessage = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_VOID_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_EncryptMessageBegin = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_VOID_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG);
  const CK_C_EncryptMessageNext = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_VOID_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR, CK_FLAGS);
  const CK_C_MessageEncryptFinal = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE);
  const CK_C_MessageDecryptInit = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE);
  const CK_C_DecryptMessage = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_VOID_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_DecryptMessageBegin = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_VOID_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG);
  const CK_C_DecryptMessageNext = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_VOID_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR, CK_FLAGS);
  const CK_C_MessageDecryptFinal = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE);
  const CK_C_MessageSignInit = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE);
  const CK_C_SignMessage = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_VOID_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_SignMessageBegin = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_VOID_PTR, CK_ULONG);
  const CK_C_SignMessageNext = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_VOID_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_MessageSignFinal = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE);
  const CK_C_MessageVerifyInit = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE);
  const CK_C_VerifyMessage = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_VOID_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG);
  const CK_C_VerifyMessageBegin = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_VOID_PTR, CK_ULONG);
  const CK_C_VerifyMessageNext = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_VOID_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG);
  const CK_C_MessageVerifyFinal = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE);
  const CK_C_EncapsulateKey = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE, CK_ATTRIBUTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR, CK_OBJECT_HANDLE_PTR);
  const CK_C_DecapsulateKey = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE, CK_ATTRIBUTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG, CK_OBJECT_HANDLE_PTR);
  const CK_C_VerifySignatureInit = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE, CK_BYTE_PTR, CK_ULONG);
  const CK_C_VerifySignature = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG);
  const CK_C_VerifySignatureUpdate = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG);
  const CK_C_VerifySignatureFinal = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE);
  const CK_C_GetSessionValidationFlags = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_SESSION_VALIDATION_FLAGS_TYPE, CK_FLAGS_PTR);
  const CK_C_AsyncComplete = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_UTF8CHAR_PTR, CK_ASYNC_DATA_PTR);
  const CK_C_AsyncGetID = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_UTF8CHAR_PTR, CK_ULONG_PTR);
  const CK_C_AsyncJoin = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_UTF8CHAR_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG);
  const CK_C_WrapKeyAuthenticated = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE, CK_OBJECT_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR);
  const CK_C_UnwrapKeyAuthenticated = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_ATTRIBUTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG, CK_OBJECT_HANDLE_PTR);
  CK_FUNCTION_LIST._fields_ = [
    ["version", CK_VERSION],
    ["C_Initialize", CK_C_Initialize],
    ["C_Finalize", CK_C_Finalize],
    ["C_GetInfo", CK_C_GetInfo],
    ["C_GetFunctionList", CK_C_GetFunctionList],
    ["C_GetSlotList", CK_C_GetSlotList],
    ["C_GetSlotInfo", CK_C_GetSlotInfo],
    ["C_GetTokenInfo", CK_C_GetTokenInfo],
    ["C_GetMechanismList", CK_C_GetMechanismList],
    ["C_GetMechanismInfo", CK_C_GetMechanismInfo],
    ["C_InitToken", CK_C_InitToken],
    ["C_InitPIN", CK_C_InitPIN],
    ["C_SetPIN", CK_C_SetPIN],
    ["C_OpenSession", CK_C_OpenSession],
    ["C_CloseSession", CK_C_CloseSession],
    ["C_CloseAllSessions", CK_C_CloseAllSessions],
    ["C_GetSessionInfo", CK_C_GetSessionInfo],
    ["C_GetOperationState", CK_C_GetOperationState],
    ["C_SetOperationState", CK_C_SetOperationState],
    ["C_Login", CK_C_Login],
    ["C_Logout", CK_C_Logout],
    ["C_CreateObject", CK_C_CreateObject],
    ["C_CopyObject", CK_C_CopyObject],
    ["C_DestroyObject", CK_C_DestroyObject],
    ["C_GetObjectSize", CK_C_GetObjectSize],
    ["C_GetAttributeValue", CK_C_GetAttributeValue],
    ["C_SetAttributeValue", CK_C_SetAttributeValue],
    ["C_FindObjectsInit", CK_C_FindObjectsInit],
    ["C_FindObjects", CK_C_FindObjects],
    ["C_FindObjectsFinal", CK_C_FindObjectsFinal],
    ["C_EncryptInit", CK_C_EncryptInit],
    ["C_Encrypt", CK_C_Encrypt],
    ["C_EncryptUpdate", CK_C_EncryptUpdate],
    ["C_EncryptFinal", CK_C_EncryptFinal],
    ["C_DecryptInit", CK_C_DecryptInit],
    ["C_Decrypt", CK_C_Decrypt],
    ["C_DecryptUpdate", CK_C_DecryptUpdate],
    ["C_DecryptFinal", CK_C_DecryptFinal],
    ["C_DigestInit", CK_C_DigestInit],
    ["C_Digest", CK_C_Digest],
    ["C_DigestUpdate", CK_C_DigestUpdate],
    ["C_DigestKey", CK_C_DigestKey],
    ["C_DigestFinal", CK_C_DigestFinal],
    ["C_SignInit", CK_C_SignInit],
    ["C_Sign", CK_C_Sign],
    ["C_SignUpdate", CK_C_SignUpdate],
    ["C_SignFinal", CK_C_SignFinal],
    ["C_SignRecoverInit", CK_C_SignRecoverInit],
    ["C_SignRecover", CK_C_SignRecover],
    ["C_VerifyInit", CK_C_VerifyInit],
    ["C_Verify", CK_C_Verify],
    ["C_VerifyUpdate", CK_C_VerifyUpdate],
    ["C_VerifyFinal", CK_C_VerifyFinal],
    ["C_VerifyRecoverInit", CK_C_VerifyRecoverInit],
    ["C_VerifyRecover", CK_C_VerifyRecover],
    ["C_DigestEncryptUpdate", CK_C_DigestEncryptUpdate],
    ["C_DecryptDigestUpdate", CK_C_DecryptDigestUpdate],
    ["C_SignEncryptUpdate", CK_C_SignEncryptUpdate],
    ["C_DecryptVerifyUpdate", CK_C_DecryptVerifyUpdate],
    ["C_GenerateKey", CK_C_GenerateKey],
    ["C_GenerateKeyPair", CK_C_GenerateKeyPair],
    ["C_WrapKey", CK_C_WrapKey],
    ["C_UnwrapKey", CK_C_UnwrapKey],
    ["C_DeriveKey", CK_C_DeriveKey],
    ["C_SeedRandom", CK_C_SeedRandom],
    ["C_GenerateRandom", CK_C_GenerateRandom],
    ["C_GetFunctionStatus", CK_C_GetFunctionStatus],
    ["C_CancelFunction", CK_C_CancelFunction],
    ["C_WaitForSlotEvent", CK_C_WaitForSlotEvent],
  ];
  CK_FUNCTION_LIST_3_0._fields_ = [
    ["version", CK_VERSION],
    ["C_Initialize", CK_C_Initialize],
    ["C_Finalize", CK_C_Finalize],
    ["C_GetInfo", CK_C_GetInfo],
    ["C_GetFunctionList", CK_C_GetFunctionList],
    ["C_GetSlotList", CK_C_GetSlotList],
    ["C_GetSlotInfo", CK_C_GetSlotInfo],
    ["C_GetTokenInfo", CK_C_GetTokenInfo],
    ["C_GetMechanismList", CK_C_GetMechanismList],
    ["C_GetMechanismInfo", CK_C_GetMechanismInfo],
    ["C_InitToken", CK_C_InitToken],
    ["C_InitPIN", CK_C_InitPIN],
    ["C_SetPIN", CK_C_SetPIN],
    ["C_OpenSession", CK_C_OpenSession],
    ["C_CloseSession", CK_C_CloseSession],
    ["C_CloseAllSessions", CK_C_CloseAllSessions],
    ["C_GetSessionInfo", CK_C_GetSessionInfo],
    ["C_GetOperationState", CK_C_GetOperationState],
    ["C_SetOperationState", CK_C_SetOperationState],
    ["C_Login", CK_C_Login],
    ["C_Logout", CK_C_Logout],
    ["C_CreateObject", CK_C_CreateObject],
    ["C_CopyObject", CK_C_CopyObject],
    ["C_DestroyObject", CK_C_DestroyObject],
    ["C_GetObjectSize", CK_C_GetObjectSize],
    ["C_GetAttributeValue", CK_C_GetAttributeValue],
    ["C_SetAttributeValue", CK_C_SetAttributeValue],
    ["C_FindObjectsInit", CK_C_FindObjectsInit],
    ["C_FindObjects", CK_C_FindObjects],
    ["C_FindObjectsFinal", CK_C_FindObjectsFinal],
    ["C_EncryptInit", CK_C_EncryptInit],
    ["C_Encrypt", CK_C_Encrypt],
    ["C_EncryptUpdate", CK_C_EncryptUpdate],
    ["C_EncryptFinal", CK_C_EncryptFinal],
    ["C_DecryptInit", CK_C_DecryptInit],
    ["C_Decrypt", CK_C_Decrypt],
    ["C_DecryptUpdate", CK_C_DecryptUpdate],
    ["C_DecryptFinal", CK_C_DecryptFinal],
    ["C_DigestInit", CK_C_DigestInit],
    ["C_Digest", CK_C_Digest],
    ["C_DigestUpdate", CK_C_DigestUpdate],
    ["C_DigestKey", CK_C_DigestKey],
    ["C_DigestFinal", CK_C_DigestFinal],
    ["C_SignInit", CK_C_SignInit],
    ["C_Sign", CK_C_Sign],
    ["C_SignUpdate", CK_C_SignUpdate],
    ["C_SignFinal", CK_C_SignFinal],
    ["C_SignRecoverInit", CK_C_SignRecoverInit],
    ["C_SignRecover", CK_C_SignRecover],
    ["C_VerifyInit", CK_C_VerifyInit],
    ["C_Verify", CK_C_Verify],
    ["C_VerifyUpdate", CK_C_VerifyUpdate],
    ["C_VerifyFinal", CK_C_VerifyFinal],
    ["C_VerifyRecoverInit", CK_C_VerifyRecoverInit],
    ["C_VerifyRecover", CK_C_VerifyRecover],
    ["C_DigestEncryptUpdate", CK_C_DigestEncryptUpdate],
    ["C_DecryptDigestUpdate", CK_C_DecryptDigestUpdate],
    ["C_SignEncryptUpdate", CK_C_SignEncryptUpdate],
    ["C_DecryptVerifyUpdate", CK_C_DecryptVerifyUpdate],
    ["C_GenerateKey", CK_C_GenerateKey],
    ["C_GenerateKeyPair", CK_C_GenerateKeyPair],
    ["C_WrapKey", CK_C_WrapKey],
    ["C_UnwrapKey", CK_C_UnwrapKey],
    ["C_DeriveKey", CK_C_DeriveKey],
    ["C_SeedRandom", CK_C_SeedRandom],
    ["C_GenerateRandom", CK_C_GenerateRandom],
    ["C_GetFunctionStatus", CK_C_GetFunctionStatus],
    ["C_CancelFunction", CK_C_CancelFunction],
    ["C_WaitForSlotEvent", CK_C_WaitForSlotEvent],
    ["C_GetInterfaceList", CK_C_GetInterfaceList],
    ["C_GetInterface", CK_C_GetInterface],
    ["C_LoginUser", CK_C_LoginUser],
    ["C_SessionCancel", CK_C_SessionCancel],
    ["C_MessageEncryptInit", CK_C_MessageEncryptInit],
    ["C_EncryptMessage", CK_C_EncryptMessage],
    ["C_EncryptMessageBegin", CK_C_EncryptMessageBegin],
    ["C_EncryptMessageNext", CK_C_EncryptMessageNext],
    ["C_MessageEncryptFinal", CK_C_MessageEncryptFinal],
    ["C_MessageDecryptInit", CK_C_MessageDecryptInit],
    ["C_DecryptMessage", CK_C_DecryptMessage],
    ["C_DecryptMessageBegin", CK_C_DecryptMessageBegin],
    ["C_DecryptMessageNext", CK_C_DecryptMessageNext],
    ["C_MessageDecryptFinal", CK_C_MessageDecryptFinal],
    ["C_MessageSignInit", CK_C_MessageSignInit],
    ["C_SignMessage", CK_C_SignMessage],
    ["C_SignMessageBegin", CK_C_SignMessageBegin],
    ["C_SignMessageNext", CK_C_SignMessageNext],
    ["C_MessageSignFinal", CK_C_MessageSignFinal],
    ["C_MessageVerifyInit", CK_C_MessageVerifyInit],
    ["C_VerifyMessage", CK_C_VerifyMessage],
    ["C_VerifyMessageBegin", CK_C_VerifyMessageBegin],
    ["C_VerifyMessageNext", CK_C_VerifyMessageNext],
    ["C_MessageVerifyFinal", CK_C_MessageVerifyFinal],
  ];
  CK_FUNCTION_LIST_3_2._fields_ = [
    ["version", CK_VERSION],
    ["C_Initialize", CK_C_Initialize],
    ["C_Finalize", CK_C_Finalize],
    ["C_GetInfo", CK_C_GetInfo],
    ["C_GetFunctionList", CK_C_GetFunctionList],
    ["C_GetSlotList", CK_C_GetSlotList],
    ["C_GetSlotInfo", CK_C_GetSlotInfo],
    ["C_GetTokenInfo", CK_C_GetTokenInfo],
    ["C_GetMechanismList", CK_C_GetMechanismList],
    ["C_GetMechanismInfo", CK_C_GetMechanismInfo],
    ["C_InitToken", CK_C_InitToken],
    ["C_InitPIN", CK_C_InitPIN],
    ["C_SetPIN", CK_C_SetPIN],
    ["C_OpenSession", CK_C_OpenSession],
    ["C_CloseSession", CK_C_CloseSession],
    ["C_CloseAllSessions", CK_C_CloseAllSessions],
    ["C_GetSessionInfo", CK_C_GetSessionInfo],
    ["C_GetOperationState", CK_C_GetOperationState],
    ["C_SetOperationState", CK_C_SetOperationState],
    ["C_Login", CK_C_Login],
    ["C_Logout", CK_C_Logout],
    ["C_CreateObject", CK_C_CreateObject],
    ["C_CopyObject", CK_C_CopyObject],
    ["C_DestroyObject", CK_C_DestroyObject],
    ["C_GetObjectSize", CK_C_GetObjectSize],
    ["C_GetAttributeValue", CK_C_GetAttributeValue],
    ["C_SetAttributeValue", CK_C_SetAttributeValue],
    ["C_FindObjectsInit", CK_C_FindObjectsInit],
    ["C_FindObjects", CK_C_FindObjects],
    ["C_FindObjectsFinal", CK_C_FindObjectsFinal],
    ["C_EncryptInit", CK_C_EncryptInit],
    ["C_Encrypt", CK_C_Encrypt],
    ["C_EncryptUpdate", CK_C_EncryptUpdate],
    ["C_EncryptFinal", CK_C_EncryptFinal],
    ["C_DecryptInit", CK_C_DecryptInit],
    ["C_Decrypt", CK_C_Decrypt],
    ["C_DecryptUpdate", CK_C_DecryptUpdate],
    ["C_DecryptFinal", CK_C_DecryptFinal],
    ["C_DigestInit", CK_C_DigestInit],
    ["C_Digest", CK_C_Digest],
    ["C_DigestUpdate", CK_C_DigestUpdate],
    ["C_DigestKey", CK_C_DigestKey],
    ["C_DigestFinal", CK_C_DigestFinal],
    ["C_SignInit", CK_C_SignInit],
    ["C_Sign", CK_C_Sign],
    ["C_SignUpdate", CK_C_SignUpdate],
    ["C_SignFinal", CK_C_SignFinal],
    ["C_SignRecoverInit", CK_C_SignRecoverInit],
    ["C_SignRecover", CK_C_SignRecover],
    ["C_VerifyInit", CK_C_VerifyInit],
    ["C_Verify", CK_C_Verify],
    ["C_VerifyUpdate", CK_C_VerifyUpdate],
    ["C_VerifyFinal", CK_C_VerifyFinal],
    ["C_VerifyRecoverInit", CK_C_VerifyRecoverInit],
    ["C_VerifyRecover", CK_C_VerifyRecover],
    ["C_DigestEncryptUpdate", CK_C_DigestEncryptUpdate],
    ["C_DecryptDigestUpdate", CK_C_DecryptDigestUpdate],
    ["C_SignEncryptUpdate", CK_C_SignEncryptUpdate],
    ["C_DecryptVerifyUpdate", CK_C_DecryptVerifyUpdate],
    ["C_GenerateKey", CK_C_GenerateKey],
    ["C_GenerateKeyPair", CK_C_GenerateKeyPair],
    ["C_WrapKey", CK_C_WrapKey],
    ["C_UnwrapKey", CK_C_UnwrapKey],
    ["C_DeriveKey", CK_C_DeriveKey],
    ["C_SeedRandom", CK_C_SeedRandom],
    ["C_GenerateRandom", CK_C_GenerateRandom],
    ["C_GetFunctionStatus", CK_C_GetFunctionStatus],
    ["C_CancelFunction", CK_C_CancelFunction],
    ["C_WaitForSlotEvent", CK_C_WaitForSlotEvent],
    ["C_GetInterfaceList", CK_C_GetInterfaceList],
    ["C_GetInterface", CK_C_GetInterface],
    ["C_LoginUser", CK_C_LoginUser],
    ["C_SessionCancel", CK_C_SessionCancel],
    ["C_MessageEncryptInit", CK_C_MessageEncryptInit],
    ["C_EncryptMessage", CK_C_EncryptMessage],
    ["C_EncryptMessageBegin", CK_C_EncryptMessageBegin],
    ["C_EncryptMessageNext", CK_C_EncryptMessageNext],
    ["C_MessageEncryptFinal", CK_C_MessageEncryptFinal],
    ["C_MessageDecryptInit", CK_C_MessageDecryptInit],
    ["C_DecryptMessage", CK_C_DecryptMessage],
    ["C_DecryptMessageBegin", CK_C_DecryptMessageBegin],
    ["C_DecryptMessageNext", CK_C_DecryptMessageNext],
    ["C_MessageDecryptFinal", CK_C_MessageDecryptFinal],
    ["C_MessageSignInit", CK_C_MessageSignInit],
    ["C_SignMessage", CK_C_SignMessage],
    ["C_SignMessageBegin", CK_C_SignMessageBegin],
    ["C_SignMessageNext", CK_C_SignMessageNext],
    ["C_MessageSignFinal", CK_C_MessageSignFinal],
    ["C_MessageVerifyInit", CK_C_MessageVerifyInit],
    ["C_VerifyMessage", CK_C_VerifyMessage],
    ["C_VerifyMessageBegin", CK_C_VerifyMessageBegin],
    ["C_VerifyMessageNext", CK_C_VerifyMessageNext],
    ["C_MessageVerifyFinal", CK_C_MessageVerifyFinal],
    ["C_EncapsulateKey", CK_C_EncapsulateKey],
    ["C_DecapsulateKey", CK_C_DecapsulateKey],
    ["C_VerifySignatureInit", CK_C_VerifySignatureInit],
    ["C_VerifySignature", CK_C_VerifySignature],
    ["C_VerifySignatureUpdate", CK_C_VerifySignatureUpdate],
    ["C_VerifySignatureFinal", CK_C_VerifySignatureFinal],
    ["C_GetSessionValidationFlags", CK_C_GetSessionValidationFlags],
    ["C_AsyncComplete", CK_C_AsyncComplete],
    ["C_AsyncGetID", CK_C_AsyncGetID],
    ["C_AsyncJoin", CK_C_AsyncJoin],
    ["C_WrapKeyAuthenticated", CK_C_WrapKeyAuthenticated],
    ["C_UnwrapKeyAuthenticated", CK_C_UnwrapKeyAuthenticated],
  ];
  return {
    CK_C_Initialize,
    CK_C_Finalize,
    CK_C_GetInfo,
    CK_C_GetFunctionList,
    CK_C_GetSlotList,
    CK_C_GetSlotInfo,
    CK_C_GetTokenInfo,
    CK_C_GetMechanismList,
    CK_C_GetMechanismInfo,
    CK_C_InitToken,
    CK_C_InitPIN,
    CK_C_SetPIN,
    CK_C_OpenSession,
    CK_C_CloseSession,
    CK_C_CloseAllSessions,
    CK_C_GetSessionInfo,
    CK_C_GetOperationState,
    CK_C_SetOperationState,
    CK_C_Login,
    CK_C_Logout,
    CK_C_CreateObject,
    CK_C_CopyObject,
    CK_C_DestroyObject,
    CK_C_GetObjectSize,
    CK_C_GetAttributeValue,
    CK_C_SetAttributeValue,
    CK_C_FindObjectsInit,
    CK_C_FindObjects,
    CK_C_FindObjectsFinal,
    CK_C_EncryptInit,
    CK_C_Encrypt,
    CK_C_EncryptUpdate,
    CK_C_EncryptFinal,
    CK_C_DecryptInit,
    CK_C_Decrypt,
    CK_C_DecryptUpdate,
    CK_C_DecryptFinal,
    CK_C_DigestInit,
    CK_C_Digest,
    CK_C_DigestUpdate,
    CK_C_DigestKey,
    CK_C_DigestFinal,
    CK_C_SignInit,
    CK_C_Sign,
    CK_C_SignUpdate,
    CK_C_SignFinal,
    CK_C_SignRecoverInit,
    CK_C_SignRecover,
    CK_C_VerifyInit,
    CK_C_Verify,
    CK_C_VerifyUpdate,
    CK_C_VerifyFinal,
    CK_C_VerifyRecoverInit,
    CK_C_VerifyRecover,
    CK_C_DigestEncryptUpdate,
    CK_C_DecryptDigestUpdate,
    CK_C_SignEncryptUpdate,
    CK_C_DecryptVerifyUpdate,
    CK_C_GenerateKey,
    CK_C_GenerateKeyPair,
    CK_C_WrapKey,
    CK_C_UnwrapKey,
    CK_C_DeriveKey,
    CK_C_SeedRandom,
    CK_C_GenerateRandom,
    CK_C_GetFunctionStatus,
    CK_C_CancelFunction,
    CK_C_WaitForSlotEvent,
    CK_C_GetInterfaceList,
    CK_C_GetInterface,
    CK_C_LoginUser,
    CK_C_SessionCancel,
    CK_C_MessageEncryptInit,
    CK_C_EncryptMessage,
    CK_C_EncryptMessageBegin,
    CK_C_EncryptMessageNext,
    CK_C_MessageEncryptFinal,
    CK_C_MessageDecryptInit,
    CK_C_DecryptMessage,
    CK_C_DecryptMessageBegin,
    CK_C_DecryptMessageNext,
    CK_C_MessageDecryptFinal,
    CK_C_MessageSignInit,
    CK_C_SignMessage,
    CK_C_SignMessageBegin,
    CK_C_SignMessageNext,
    CK_C_MessageSignFinal,
    CK_C_MessageVerifyInit,
    CK_C_VerifyMessage,
    CK_C_VerifyMessageBegin,
    CK_C_VerifyMessageNext,
    CK_C_MessageVerifyFinal,
    CK_C_EncapsulateKey,
    CK_C_DecapsulateKey,
    CK_C_VerifySignatureInit,
    CK_C_VerifySignature,
    CK_C_VerifySignatureUpdate,
    CK_C_VerifySignatureFinal,
    CK_C_GetSessionValidationFlags,
    CK_C_AsyncComplete,
    CK_C_AsyncGetID,
    CK_C_AsyncJoin,
    CK_C_WrapKeyAuthenticated,
    CK_C_UnwrapKeyAuthenticated,
  };
}
