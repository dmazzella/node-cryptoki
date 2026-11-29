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
import type {
  CK_AES_CBC_ENCRYPT_DATA_PARAMSValue,
  CK_AES_CCM_PARAMSValue,
  CK_AES_CTR_PARAMSValue,
  CK_AES_GCM_PARAMSValue,
  CK_ARIA_CBC_ENCRYPT_DATA_PARAMSValue,
  CK_ASYNC_DATAValue,
  CK_ATTRIBUTEValue,
  CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMSValue,
  CK_CAMELLIA_CTR_PARAMSValue,
  CK_CCM_MESSAGE_PARAMSValue,
  CK_CCM_PARAMSValue,
  CK_CCM_WRAP_PARAMSValue,
  CK_CHACHA20_PARAMSValue,
  CK_CMS_SIG_PARAMSValue,
  CK_C_INITIALIZE_ARGSValue,
  CK_DATEValue,
  CK_DERIVED_KEYValue,
  CK_DES_CBC_ENCRYPT_DATA_PARAMSValue,
  CK_DSA_PARAMETER_GEN_PARAMValue,
  CK_ECDH1_DERIVE_PARAMSValue,
  CK_ECDH2_DERIVE_PARAMSValue,
  CK_ECDH_AES_KEY_WRAP_PARAMSValue,
  CK_ECMQV_DERIVE_PARAMSValue,
  CK_EDDSA_PARAMSValue,
  CK_FUNCTION_LISTValue,
  CK_FUNCTION_LIST_3_0Value,
  CK_FUNCTION_LIST_3_2Value,
  CK_GCM_MESSAGE_PARAMSValue,
  CK_GCM_PARAMSValue,
  CK_GCM_WRAP_PARAMSValue,
  CK_GOSTR3410_DERIVE_PARAMSValue,
  CK_GOSTR3410_KEY_WRAP_PARAMSValue,
  CK_HASH_SIGN_ADDITIONAL_CONTEXTValue,
  CK_HKDF_PARAMSValue,
  CK_IKE1_EXTENDED_DERIVE_PARAMSValue,
  CK_IKE1_PRF_DERIVE_PARAMSValue,
  CK_IKE2_PRF_PLUS_DERIVE_PARAMSValue,
  CK_IKE_PRF_DERIVE_PARAMSValue,
  CK_INFOValue,
  CK_INTERFACEValue,
  CK_KEA_DERIVE_PARAMSValue,
  CK_KEY_DERIVATION_STRING_DATAValue,
  CK_KEY_WRAP_SET_OAEP_PARAMSValue,
  CK_KIP_PARAMSValue,
  CK_MECHANISMValue,
  CK_MECHANISM_INFOValue,
  CK_OTP_PARAMSValue,
  CK_OTP_PARAMValue,
  CK_OTP_SIGNATURE_INFOValue,
  CK_PBE_PARAMSValue,
  CK_PKCS5_PBKD2_PARAMS2Value,
  CK_PKCS5_PBKD2_PARAMSValue,
  CK_PRF_DATA_PARAMValue,
  CK_RC2_CBC_PARAMSValue,
  CK_RC2_MAC_GENERAL_PARAMSValue,
  CK_RC5_CBC_PARAMSValue,
  CK_RC5_MAC_GENERAL_PARAMSValue,
  CK_RC5_PARAMSValue,
  CK_RSA_AES_KEY_WRAP_PARAMSValue,
  CK_RSA_PKCS_OAEP_PARAMSValue,
  CK_RSA_PKCS_PSS_PARAMSValue,
  CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMSValue,
  CK_SALSA20_CHACHA20_POLY1305_PARAMSValue,
  CK_SALSA20_PARAMSValue,
  CK_SEED_CBC_ENCRYPT_DATA_PARAMSValue,
  CK_SESSION_INFOValue,
  CK_SIGN_ADDITIONAL_CONTEXTValue,
  CK_SKIPJACK_PRIVATE_WRAP_PARAMSValue,
  CK_SKIPJACK_RELAYX_PARAMSValue,
  CK_SLOT_INFOValue,
  CK_SP800_108_COUNTER_FORMATValue,
  CK_SP800_108_DKM_LENGTH_FORMATValue,
  CK_SP800_108_FEEDBACK_KDF_PARAMSValue,
  CK_SP800_108_KDF_PARAMSValue,
  CK_SSL3_KEY_MAT_OUTValue,
  CK_SSL3_KEY_MAT_PARAMSValue,
  CK_SSL3_MASTER_KEY_DERIVE_PARAMSValue,
  CK_SSL3_RANDOM_DATAValue,
  CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMSValue,
  CK_TLS12_KEY_MAT_PARAMSValue,
  CK_TLS12_MASTER_KEY_DERIVE_PARAMSValue,
  CK_TLS_KDF_PARAMSValue,
  CK_TLS_MAC_PARAMSValue,
  CK_TLS_PRF_PARAMSValue,
  CK_TOKEN_INFOValue,
  CK_VERSIONValue,
  CK_WTLS_KEY_MAT_OUTValue,
  CK_WTLS_KEY_MAT_PARAMSValue,
  CK_WTLS_MASTER_KEY_DERIVE_PARAMSValue,
  CK_WTLS_PRF_PARAMSValue,
  CK_WTLS_RANDOM_DATAValue,
  CK_X2RATCHET_INITIALIZE_PARAMSValue,
  CK_X2RATCHET_RESPOND_PARAMSValue,
  CK_X3DH_INITIATE_PARAMSValue,
  CK_X3DH_RESPOND_PARAMSValue,
  CK_X9_42_DH1_DERIVE_PARAMSValue,
  CK_X9_42_DH2_DERIVE_PARAMSValue,
  CK_X9_42_MQV_DERIVE_PARAMSValue,
  CK_XEDDSA_PARAMSValue,
  CryptokiDataTypes,
  CryptokiTypes,
  FieldInput,
  TypeOptions,
  specifiedParamsValue,
} from "./cryptoki_typing.ts";

// Function-list fields are completed with this set's prototypes before exposure.
export function createDataTypes({ packing = 1 }: TypeOptions = {}): CryptokiDataTypes {
  if (packing !== 1 && packing !== null) throw new TypeError("packing must be 1 (specification) or null (native alignment)");
  class CryptokiStructure<Fields extends Record<string, ctypes.FFIType> = Record<string, ctypes.FFIType>, Args extends unknown[] = unknown[]> extends ctypes.Structure<{}> {
    declare static _fields_: readonly [string, ctypes.FFIType][];
    [field: string]: unknown;
    constructor(...args: [] | Args | [values: { [K in keyof Fields]?: FieldInput<Fields[K]> }]) {
      super(...args);
    }
  }
  if (packing === 1) CryptokiStructure._pack_ = 1;
  class CK_VERSION extends CryptokiStructure<{ major: typeof CK_BYTE; minor: typeof CK_BYTE }, [major?: FieldInput<typeof CK_BYTE>, minor?: FieldInput<typeof CK_BYTE>]> {}
  interface CK_VERSION extends CK_VERSIONValue {}
  class CK_INFO extends CryptokiStructure<
    { cryptokiVersion: typeof CK_VERSION; manufacturerID: ctypes.ArrayTypeDef<typeof CK_UTF8CHAR>; flags: typeof CK_FLAGS; libraryDescription: ctypes.ArrayTypeDef<typeof CK_UTF8CHAR>; libraryVersion: typeof CK_VERSION },
    [
      cryptokiVersion?: FieldInput<typeof CK_VERSION>,
      manufacturerID?: FieldInput<ctypes.ArrayTypeDef<typeof CK_UTF8CHAR>>,
      flags?: FieldInput<typeof CK_FLAGS>,
      libraryDescription?: FieldInput<ctypes.ArrayTypeDef<typeof CK_UTF8CHAR>>,
      libraryVersion?: FieldInput<typeof CK_VERSION>,
    ]
  > {}
  interface CK_INFO extends CK_INFOValue {}
  class CK_SLOT_INFO extends CryptokiStructure<
    { slotDescription: ctypes.ArrayTypeDef<typeof CK_UTF8CHAR>; manufacturerID: ctypes.ArrayTypeDef<typeof CK_UTF8CHAR>; flags: typeof CK_FLAGS; hardwareVersion: typeof CK_VERSION; firmwareVersion: typeof CK_VERSION },
    [
      slotDescription?: FieldInput<ctypes.ArrayTypeDef<typeof CK_UTF8CHAR>>,
      manufacturerID?: FieldInput<ctypes.ArrayTypeDef<typeof CK_UTF8CHAR>>,
      flags?: FieldInput<typeof CK_FLAGS>,
      hardwareVersion?: FieldInput<typeof CK_VERSION>,
      firmwareVersion?: FieldInput<typeof CK_VERSION>,
    ]
  > {}
  interface CK_SLOT_INFO extends CK_SLOT_INFOValue {}
  class CK_TOKEN_INFO extends CryptokiStructure<
    {
      label: ctypes.ArrayTypeDef<typeof CK_UTF8CHAR>;
      manufacturerID: ctypes.ArrayTypeDef<typeof CK_UTF8CHAR>;
      model: ctypes.ArrayTypeDef<typeof CK_UTF8CHAR>;
      serialNumber: ctypes.ArrayTypeDef<typeof CK_CHAR>;
      flags: typeof CK_FLAGS;
      ulMaxSessionCount: typeof CK_ULONG;
      ulSessionCount: typeof CK_ULONG;
      ulMaxRwSessionCount: typeof CK_ULONG;
      ulRwSessionCount: typeof CK_ULONG;
      ulMaxPinLen: typeof CK_ULONG;
      ulMinPinLen: typeof CK_ULONG;
      ulTotalPublicMemory: typeof CK_ULONG;
      ulFreePublicMemory: typeof CK_ULONG;
      ulTotalPrivateMemory: typeof CK_ULONG;
      ulFreePrivateMemory: typeof CK_ULONG;
      hardwareVersion: typeof CK_VERSION;
      firmwareVersion: typeof CK_VERSION;
      utcTime: ctypes.ArrayTypeDef<typeof CK_CHAR>;
    },
    [
      label?: FieldInput<ctypes.ArrayTypeDef<typeof CK_UTF8CHAR>>,
      manufacturerID?: FieldInput<ctypes.ArrayTypeDef<typeof CK_UTF8CHAR>>,
      model?: FieldInput<ctypes.ArrayTypeDef<typeof CK_UTF8CHAR>>,
      serialNumber?: FieldInput<ctypes.ArrayTypeDef<typeof CK_CHAR>>,
      flags?: FieldInput<typeof CK_FLAGS>,
      ulMaxSessionCount?: FieldInput<typeof CK_ULONG>,
      ulSessionCount?: FieldInput<typeof CK_ULONG>,
      ulMaxRwSessionCount?: FieldInput<typeof CK_ULONG>,
      ulRwSessionCount?: FieldInput<typeof CK_ULONG>,
      ulMaxPinLen?: FieldInput<typeof CK_ULONG>,
      ulMinPinLen?: FieldInput<typeof CK_ULONG>,
      ulTotalPublicMemory?: FieldInput<typeof CK_ULONG>,
      ulFreePublicMemory?: FieldInput<typeof CK_ULONG>,
      ulTotalPrivateMemory?: FieldInput<typeof CK_ULONG>,
      ulFreePrivateMemory?: FieldInput<typeof CK_ULONG>,
      hardwareVersion?: FieldInput<typeof CK_VERSION>,
      firmwareVersion?: FieldInput<typeof CK_VERSION>,
      utcTime?: FieldInput<ctypes.ArrayTypeDef<typeof CK_CHAR>>,
    ]
  > {}
  interface CK_TOKEN_INFO extends CK_TOKEN_INFOValue {}
  class CK_SESSION_INFO extends CryptokiStructure<
    { slotID: typeof CK_SLOT_ID; state: typeof CK_STATE; flags: typeof CK_FLAGS; ulDeviceError: typeof CK_ULONG },
    [slotID?: FieldInput<typeof CK_SLOT_ID>, state?: FieldInput<typeof CK_STATE>, flags?: FieldInput<typeof CK_FLAGS>, ulDeviceError?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_SESSION_INFO extends CK_SESSION_INFOValue {}
  class CK_ATTRIBUTE extends CryptokiStructure<
    { type: typeof CK_ATTRIBUTE_TYPE; pValue: typeof CK_VOID_PTR; ulValueLen: typeof CK_ULONG },
    [type?: FieldInput<typeof CK_ATTRIBUTE_TYPE>, pValue?: FieldInput<typeof CK_VOID_PTR>, ulValueLen?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_ATTRIBUTE extends CK_ATTRIBUTEValue {}
  class CK_DATE extends CryptokiStructure<
    { year: ctypes.ArrayTypeDef<typeof CK_CHAR>; month: ctypes.ArrayTypeDef<typeof CK_CHAR>; day: ctypes.ArrayTypeDef<typeof CK_CHAR> },
    [year?: FieldInput<ctypes.ArrayTypeDef<typeof CK_CHAR>>, month?: FieldInput<ctypes.ArrayTypeDef<typeof CK_CHAR>>, day?: FieldInput<ctypes.ArrayTypeDef<typeof CK_CHAR>>]
  > {}
  interface CK_DATE extends CK_DATEValue {}
  class CK_MECHANISM extends CryptokiStructure<
    { mechanism: typeof CK_MECHANISM_TYPE; pParameter: typeof CK_VOID_PTR; ulParameterLen: typeof CK_ULONG },
    [mechanism?: FieldInput<typeof CK_MECHANISM_TYPE>, pParameter?: FieldInput<typeof CK_VOID_PTR>, ulParameterLen?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_MECHANISM extends CK_MECHANISMValue {}
  class CK_MECHANISM_INFO extends CryptokiStructure<
    { ulMinKeySize: typeof CK_ULONG; ulMaxKeySize: typeof CK_ULONG; flags: typeof CK_FLAGS },
    [ulMinKeySize?: FieldInput<typeof CK_ULONG>, ulMaxKeySize?: FieldInput<typeof CK_ULONG>, flags?: FieldInput<typeof CK_FLAGS>]
  > {}
  interface CK_MECHANISM_INFO extends CK_MECHANISM_INFOValue {}
  class CK_INTERFACE extends CryptokiStructure<
    { pInterfaceName: typeof CK_UTF8CHAR_PTR; pFunctionList: typeof CK_VOID_PTR; flags: typeof CK_FLAGS },
    [pInterfaceName?: FieldInput<typeof CK_UTF8CHAR_PTR>, pFunctionList?: FieldInput<typeof CK_VOID_PTR>, flags?: FieldInput<typeof CK_FLAGS>]
  > {}
  interface CK_INTERFACE extends CK_INTERFACEValue {}
  class CK_C_INITIALIZE_ARGS extends CryptokiStructure<
    { CreateMutex: typeof CK_CREATEMUTEX; DestroyMutex: typeof CK_DESTROYMUTEX; LockMutex: typeof CK_LOCKMUTEX; UnlockMutex: typeof CK_UNLOCKMUTEX; flags: typeof CK_FLAGS; pReserved: typeof CK_VOID_PTR },
    [
      CreateMutex?: FieldInput<typeof CK_CREATEMUTEX>,
      DestroyMutex?: FieldInput<typeof CK_DESTROYMUTEX>,
      LockMutex?: FieldInput<typeof CK_LOCKMUTEX>,
      UnlockMutex?: FieldInput<typeof CK_UNLOCKMUTEX>,
      flags?: FieldInput<typeof CK_FLAGS>,
      pReserved?: FieldInput<typeof CK_VOID_PTR>,
    ]
  > {}
  interface CK_C_INITIALIZE_ARGS extends CK_C_INITIALIZE_ARGSValue {}
  class CK_RSA_PKCS_OAEP_PARAMS extends CryptokiStructure<
    { hashAlg: typeof CK_MECHANISM_TYPE; mgf: typeof CK_RSA_PKCS_MGF_TYPE; source: typeof CK_RSA_PKCS_OAEP_SOURCE_TYPE; pSourceData: typeof CK_VOID_PTR; ulSourceDataLen: typeof CK_ULONG },
    [hashAlg?: FieldInput<typeof CK_MECHANISM_TYPE>, mgf?: FieldInput<typeof CK_RSA_PKCS_MGF_TYPE>, source?: FieldInput<typeof CK_RSA_PKCS_OAEP_SOURCE_TYPE>, pSourceData?: FieldInput<typeof CK_VOID_PTR>, ulSourceDataLen?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_RSA_PKCS_OAEP_PARAMS extends CK_RSA_PKCS_OAEP_PARAMSValue {}
  class CK_RSA_PKCS_PSS_PARAMS extends CryptokiStructure<
    { hashAlg: typeof CK_MECHANISM_TYPE; mgf: typeof CK_RSA_PKCS_MGF_TYPE; sLen: typeof CK_ULONG },
    [hashAlg?: FieldInput<typeof CK_MECHANISM_TYPE>, mgf?: FieldInput<typeof CK_RSA_PKCS_MGF_TYPE>, sLen?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_RSA_PKCS_PSS_PARAMS extends CK_RSA_PKCS_PSS_PARAMSValue {}
  class CK_ECDH1_DERIVE_PARAMS extends CryptokiStructure<
    { kdf: typeof CK_EC_KDF_TYPE; ulSharedDataLen: typeof CK_ULONG; pSharedData: typeof CK_BYTE_PTR; ulPublicDataLen: typeof CK_ULONG; pPublicData: typeof CK_BYTE_PTR },
    [kdf?: FieldInput<typeof CK_EC_KDF_TYPE>, ulSharedDataLen?: FieldInput<typeof CK_ULONG>, pSharedData?: FieldInput<typeof CK_BYTE_PTR>, ulPublicDataLen?: FieldInput<typeof CK_ULONG>, pPublicData?: FieldInput<typeof CK_BYTE_PTR>]
  > {}
  interface CK_ECDH1_DERIVE_PARAMS extends CK_ECDH1_DERIVE_PARAMSValue {}
  class CK_ECDH2_DERIVE_PARAMS extends CryptokiStructure<
    {
      kdf: typeof CK_EC_KDF_TYPE;
      ulSharedDataLen: typeof CK_ULONG;
      pSharedData: typeof CK_BYTE_PTR;
      ulPublicDataLen: typeof CK_ULONG;
      pPublicData: typeof CK_BYTE_PTR;
      ulPrivateDataLen: typeof CK_ULONG;
      hPrivateData: typeof CK_OBJECT_HANDLE;
      ulPublicDataLen2: typeof CK_ULONG;
      pPublicData2: typeof CK_BYTE_PTR;
    },
    [
      kdf?: FieldInput<typeof CK_EC_KDF_TYPE>,
      ulSharedDataLen?: FieldInput<typeof CK_ULONG>,
      pSharedData?: FieldInput<typeof CK_BYTE_PTR>,
      ulPublicDataLen?: FieldInput<typeof CK_ULONG>,
      pPublicData?: FieldInput<typeof CK_BYTE_PTR>,
      ulPrivateDataLen?: FieldInput<typeof CK_ULONG>,
      hPrivateData?: FieldInput<typeof CK_OBJECT_HANDLE>,
      ulPublicDataLen2?: FieldInput<typeof CK_ULONG>,
      pPublicData2?: FieldInput<typeof CK_BYTE_PTR>,
    ]
  > {}
  interface CK_ECDH2_DERIVE_PARAMS extends CK_ECDH2_DERIVE_PARAMSValue {}
  class CK_ECMQV_DERIVE_PARAMS extends CryptokiStructure<
    {
      kdf: typeof CK_EC_KDF_TYPE;
      ulSharedDataLen: typeof CK_ULONG;
      pSharedData: typeof CK_BYTE_PTR;
      ulPublicDataLen: typeof CK_ULONG;
      pPublicData: typeof CK_BYTE_PTR;
      ulPrivateDataLen: typeof CK_ULONG;
      hPrivateData: typeof CK_OBJECT_HANDLE;
      ulPublicDataLen2: typeof CK_ULONG;
      pPublicData2: typeof CK_BYTE_PTR;
      publicKey: typeof CK_OBJECT_HANDLE;
    },
    [
      kdf?: FieldInput<typeof CK_EC_KDF_TYPE>,
      ulSharedDataLen?: FieldInput<typeof CK_ULONG>,
      pSharedData?: FieldInput<typeof CK_BYTE_PTR>,
      ulPublicDataLen?: FieldInput<typeof CK_ULONG>,
      pPublicData?: FieldInput<typeof CK_BYTE_PTR>,
      ulPrivateDataLen?: FieldInput<typeof CK_ULONG>,
      hPrivateData?: FieldInput<typeof CK_OBJECT_HANDLE>,
      ulPublicDataLen2?: FieldInput<typeof CK_ULONG>,
      pPublicData2?: FieldInput<typeof CK_BYTE_PTR>,
      publicKey?: FieldInput<typeof CK_OBJECT_HANDLE>,
    ]
  > {}
  interface CK_ECMQV_DERIVE_PARAMS extends CK_ECMQV_DERIVE_PARAMSValue {}
  class CK_X9_42_DH1_DERIVE_PARAMS extends CryptokiStructure<
    { kdf: typeof CK_X9_42_DH_KDF_TYPE; ulOtherInfoLen: typeof CK_ULONG; pOtherInfo: typeof CK_BYTE_PTR; ulPublicDataLen: typeof CK_ULONG; pPublicData: typeof CK_BYTE_PTR },
    [kdf?: FieldInput<typeof CK_X9_42_DH_KDF_TYPE>, ulOtherInfoLen?: FieldInput<typeof CK_ULONG>, pOtherInfo?: FieldInput<typeof CK_BYTE_PTR>, ulPublicDataLen?: FieldInput<typeof CK_ULONG>, pPublicData?: FieldInput<typeof CK_BYTE_PTR>]
  > {}
  interface CK_X9_42_DH1_DERIVE_PARAMS extends CK_X9_42_DH1_DERIVE_PARAMSValue {}
  class CK_X9_42_DH2_DERIVE_PARAMS extends CryptokiStructure<
    {
      kdf: typeof CK_X9_42_DH_KDF_TYPE;
      ulOtherInfoLen: typeof CK_ULONG;
      pOtherInfo: typeof CK_BYTE_PTR;
      ulPublicDataLen: typeof CK_ULONG;
      pPublicData: typeof CK_BYTE_PTR;
      ulPrivateDataLen: typeof CK_ULONG;
      hPrivateData: typeof CK_OBJECT_HANDLE;
      ulPublicDataLen2: typeof CK_ULONG;
      pPublicData2: typeof CK_BYTE_PTR;
    },
    [
      kdf?: FieldInput<typeof CK_X9_42_DH_KDF_TYPE>,
      ulOtherInfoLen?: FieldInput<typeof CK_ULONG>,
      pOtherInfo?: FieldInput<typeof CK_BYTE_PTR>,
      ulPublicDataLen?: FieldInput<typeof CK_ULONG>,
      pPublicData?: FieldInput<typeof CK_BYTE_PTR>,
      ulPrivateDataLen?: FieldInput<typeof CK_ULONG>,
      hPrivateData?: FieldInput<typeof CK_OBJECT_HANDLE>,
      ulPublicDataLen2?: FieldInput<typeof CK_ULONG>,
      pPublicData2?: FieldInput<typeof CK_BYTE_PTR>,
    ]
  > {}
  interface CK_X9_42_DH2_DERIVE_PARAMS extends CK_X9_42_DH2_DERIVE_PARAMSValue {}
  class CK_X9_42_MQV_DERIVE_PARAMS extends CryptokiStructure<
    {
      kdf: typeof CK_X9_42_DH_KDF_TYPE;
      ulOtherInfoLen: typeof CK_ULONG;
      pOtherInfo: typeof CK_BYTE_PTR;
      ulPublicDataLen: typeof CK_ULONG;
      pPublicData: typeof CK_BYTE_PTR;
      ulPrivateDataLen: typeof CK_ULONG;
      hPrivateData: typeof CK_OBJECT_HANDLE;
      ulPublicDataLen2: typeof CK_ULONG;
      pPublicData2: typeof CK_BYTE_PTR;
      publicKey: typeof CK_OBJECT_HANDLE;
    },
    [
      kdf?: FieldInput<typeof CK_X9_42_DH_KDF_TYPE>,
      ulOtherInfoLen?: FieldInput<typeof CK_ULONG>,
      pOtherInfo?: FieldInput<typeof CK_BYTE_PTR>,
      ulPublicDataLen?: FieldInput<typeof CK_ULONG>,
      pPublicData?: FieldInput<typeof CK_BYTE_PTR>,
      ulPrivateDataLen?: FieldInput<typeof CK_ULONG>,
      hPrivateData?: FieldInput<typeof CK_OBJECT_HANDLE>,
      ulPublicDataLen2?: FieldInput<typeof CK_ULONG>,
      pPublicData2?: FieldInput<typeof CK_BYTE_PTR>,
      publicKey?: FieldInput<typeof CK_OBJECT_HANDLE>,
    ]
  > {}
  interface CK_X9_42_MQV_DERIVE_PARAMS extends CK_X9_42_MQV_DERIVE_PARAMSValue {}
  class CK_KEA_DERIVE_PARAMS extends CryptokiStructure<
    { isSender: typeof CK_BBOOL; ulRandomLen: typeof CK_ULONG; pRandomA: typeof CK_BYTE_PTR; pRandomB: typeof CK_BYTE_PTR; ulPublicDataLen: typeof CK_ULONG; pPublicData: typeof CK_BYTE_PTR },
    [
      isSender?: FieldInput<typeof CK_BBOOL>,
      ulRandomLen?: FieldInput<typeof CK_ULONG>,
      pRandomA?: FieldInput<typeof CK_BYTE_PTR>,
      pRandomB?: FieldInput<typeof CK_BYTE_PTR>,
      ulPublicDataLen?: FieldInput<typeof CK_ULONG>,
      pPublicData?: FieldInput<typeof CK_BYTE_PTR>,
    ]
  > {}
  interface CK_KEA_DERIVE_PARAMS extends CK_KEA_DERIVE_PARAMSValue {}
  class CK_RC2_CBC_PARAMS extends CryptokiStructure<{ ulEffectiveBits: typeof CK_ULONG; iv: ctypes.ArrayTypeDef<typeof CK_BYTE> }, [ulEffectiveBits?: FieldInput<typeof CK_ULONG>, iv?: FieldInput<ctypes.ArrayTypeDef<typeof CK_BYTE>>]> {}
  interface CK_RC2_CBC_PARAMS extends CK_RC2_CBC_PARAMSValue {}
  class CK_RC2_MAC_GENERAL_PARAMS extends CryptokiStructure<{ ulEffectiveBits: typeof CK_ULONG; ulMacLength: typeof CK_ULONG }, [ulEffectiveBits?: FieldInput<typeof CK_ULONG>, ulMacLength?: FieldInput<typeof CK_ULONG>]> {}
  interface CK_RC2_MAC_GENERAL_PARAMS extends CK_RC2_MAC_GENERAL_PARAMSValue {}
  class CK_RC5_PARAMS extends CryptokiStructure<{ ulWordsize: typeof CK_ULONG; ulRounds: typeof CK_ULONG }, [ulWordsize?: FieldInput<typeof CK_ULONG>, ulRounds?: FieldInput<typeof CK_ULONG>]> {}
  interface CK_RC5_PARAMS extends CK_RC5_PARAMSValue {}
  class CK_RC5_CBC_PARAMS extends CryptokiStructure<
    { ulWordsize: typeof CK_ULONG; ulRounds: typeof CK_ULONG; pIv: typeof CK_BYTE_PTR; ulIvLen: typeof CK_ULONG },
    [ulWordsize?: FieldInput<typeof CK_ULONG>, ulRounds?: FieldInput<typeof CK_ULONG>, pIv?: FieldInput<typeof CK_BYTE_PTR>, ulIvLen?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_RC5_CBC_PARAMS extends CK_RC5_CBC_PARAMSValue {}
  class CK_RC5_MAC_GENERAL_PARAMS extends CryptokiStructure<
    { ulWordsize: typeof CK_ULONG; ulRounds: typeof CK_ULONG; ulMacLength: typeof CK_ULONG },
    [ulWordsize?: FieldInput<typeof CK_ULONG>, ulRounds?: FieldInput<typeof CK_ULONG>, ulMacLength?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_RC5_MAC_GENERAL_PARAMS extends CK_RC5_MAC_GENERAL_PARAMSValue {}
  class CK_DES_CBC_ENCRYPT_DATA_PARAMS extends CryptokiStructure<
    { iv: ctypes.ArrayTypeDef<typeof CK_BYTE>; pData: typeof CK_BYTE_PTR; length: typeof CK_ULONG },
    [iv?: FieldInput<ctypes.ArrayTypeDef<typeof CK_BYTE>>, pData?: FieldInput<typeof CK_BYTE_PTR>, length?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_DES_CBC_ENCRYPT_DATA_PARAMS extends CK_DES_CBC_ENCRYPT_DATA_PARAMSValue {}
  class CK_AES_CBC_ENCRYPT_DATA_PARAMS extends CryptokiStructure<
    { iv: ctypes.ArrayTypeDef<typeof CK_BYTE>; pData: typeof CK_BYTE_PTR; length: typeof CK_ULONG },
    [iv?: FieldInput<ctypes.ArrayTypeDef<typeof CK_BYTE>>, pData?: FieldInput<typeof CK_BYTE_PTR>, length?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_AES_CBC_ENCRYPT_DATA_PARAMS extends CK_AES_CBC_ENCRYPT_DATA_PARAMSValue {}
  class CK_SKIPJACK_PRIVATE_WRAP_PARAMS extends CryptokiStructure<
    {
      ulPasswordLen: typeof CK_ULONG;
      pPassword: typeof CK_BYTE_PTR;
      ulPublicDataLen: typeof CK_ULONG;
      pPublicData: typeof CK_BYTE_PTR;
      ulPAndGLen: typeof CK_ULONG;
      ulQLen: typeof CK_ULONG;
      ulRandomLen: typeof CK_ULONG;
      pRandomA: typeof CK_BYTE_PTR;
      pPrimeP: typeof CK_BYTE_PTR;
      pBaseG: typeof CK_BYTE_PTR;
      pSubprimeQ: typeof CK_BYTE_PTR;
    },
    [
      ulPasswordLen?: FieldInput<typeof CK_ULONG>,
      pPassword?: FieldInput<typeof CK_BYTE_PTR>,
      ulPublicDataLen?: FieldInput<typeof CK_ULONG>,
      pPublicData?: FieldInput<typeof CK_BYTE_PTR>,
      ulPAndGLen?: FieldInput<typeof CK_ULONG>,
      ulQLen?: FieldInput<typeof CK_ULONG>,
      ulRandomLen?: FieldInput<typeof CK_ULONG>,
      pRandomA?: FieldInput<typeof CK_BYTE_PTR>,
      pPrimeP?: FieldInput<typeof CK_BYTE_PTR>,
      pBaseG?: FieldInput<typeof CK_BYTE_PTR>,
      pSubprimeQ?: FieldInput<typeof CK_BYTE_PTR>,
    ]
  > {}
  interface CK_SKIPJACK_PRIVATE_WRAP_PARAMS extends CK_SKIPJACK_PRIVATE_WRAP_PARAMSValue {}
  class CK_SKIPJACK_RELAYX_PARAMS extends CryptokiStructure<
    {
      ulOldWrappedXLen: typeof CK_ULONG;
      pOldWrappedX: typeof CK_BYTE_PTR;
      ulOldPasswordLen: typeof CK_ULONG;
      pOldPassword: typeof CK_BYTE_PTR;
      ulOldPublicDataLen: typeof CK_ULONG;
      pOldPublicData: typeof CK_BYTE_PTR;
      ulOldRandomLen: typeof CK_ULONG;
      pOldRandomA: typeof CK_BYTE_PTR;
      ulNewPasswordLen: typeof CK_ULONG;
      pNewPassword: typeof CK_BYTE_PTR;
      ulNewPublicDataLen: typeof CK_ULONG;
      pNewPublicData: typeof CK_BYTE_PTR;
      ulNewRandomLen: typeof CK_ULONG;
      pNewRandomA: typeof CK_BYTE_PTR;
    },
    [
      ulOldWrappedXLen?: FieldInput<typeof CK_ULONG>,
      pOldWrappedX?: FieldInput<typeof CK_BYTE_PTR>,
      ulOldPasswordLen?: FieldInput<typeof CK_ULONG>,
      pOldPassword?: FieldInput<typeof CK_BYTE_PTR>,
      ulOldPublicDataLen?: FieldInput<typeof CK_ULONG>,
      pOldPublicData?: FieldInput<typeof CK_BYTE_PTR>,
      ulOldRandomLen?: FieldInput<typeof CK_ULONG>,
      pOldRandomA?: FieldInput<typeof CK_BYTE_PTR>,
      ulNewPasswordLen?: FieldInput<typeof CK_ULONG>,
      pNewPassword?: FieldInput<typeof CK_BYTE_PTR>,
      ulNewPublicDataLen?: FieldInput<typeof CK_ULONG>,
      pNewPublicData?: FieldInput<typeof CK_BYTE_PTR>,
      ulNewRandomLen?: FieldInput<typeof CK_ULONG>,
      pNewRandomA?: FieldInput<typeof CK_BYTE_PTR>,
    ]
  > {}
  interface CK_SKIPJACK_RELAYX_PARAMS extends CK_SKIPJACK_RELAYX_PARAMSValue {}
  class CK_PBE_PARAMS extends CryptokiStructure<
    { pInitVector: typeof CK_BYTE_PTR; pPassword: typeof CK_UTF8CHAR_PTR; ulPasswordLen: typeof CK_ULONG; pSalt: typeof CK_BYTE_PTR; ulSaltLen: typeof CK_ULONG; ulIteration: typeof CK_ULONG },
    [
      pInitVector?: FieldInput<typeof CK_BYTE_PTR>,
      pPassword?: FieldInput<typeof CK_UTF8CHAR_PTR>,
      ulPasswordLen?: FieldInput<typeof CK_ULONG>,
      pSalt?: FieldInput<typeof CK_BYTE_PTR>,
      ulSaltLen?: FieldInput<typeof CK_ULONG>,
      ulIteration?: FieldInput<typeof CK_ULONG>,
    ]
  > {}
  interface CK_PBE_PARAMS extends CK_PBE_PARAMSValue {}
  class CK_KEY_WRAP_SET_OAEP_PARAMS extends CryptokiStructure<{ bBC: typeof CK_BYTE; pX: typeof CK_BYTE_PTR; ulXLen: typeof CK_ULONG }, [bBC?: FieldInput<typeof CK_BYTE>, pX?: FieldInput<typeof CK_BYTE_PTR>, ulXLen?: FieldInput<typeof CK_ULONG>]> {}
  interface CK_KEY_WRAP_SET_OAEP_PARAMS extends CK_KEY_WRAP_SET_OAEP_PARAMSValue {}
  class CK_SSL3_RANDOM_DATA extends CryptokiStructure<
    { pClientRandom: typeof CK_BYTE_PTR; ulClientRandomLen: typeof CK_ULONG; pServerRandom: typeof CK_BYTE_PTR; ulServerRandomLen: typeof CK_ULONG },
    [pClientRandom?: FieldInput<typeof CK_BYTE_PTR>, ulClientRandomLen?: FieldInput<typeof CK_ULONG>, pServerRandom?: FieldInput<typeof CK_BYTE_PTR>, ulServerRandomLen?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_SSL3_RANDOM_DATA extends CK_SSL3_RANDOM_DATAValue {}
  class CK_SSL3_MASTER_KEY_DERIVE_PARAMS extends CryptokiStructure<{ RandomInfo: typeof CK_SSL3_RANDOM_DATA; pVersion: typeof CK_VERSION_PTR }, [RandomInfo?: FieldInput<typeof CK_SSL3_RANDOM_DATA>, pVersion?: FieldInput<typeof CK_VERSION_PTR>]> {}
  interface CK_SSL3_MASTER_KEY_DERIVE_PARAMS extends CK_SSL3_MASTER_KEY_DERIVE_PARAMSValue {}
  class CK_SSL3_KEY_MAT_OUT extends CryptokiStructure<
    { hClientMacSecret: typeof CK_OBJECT_HANDLE; hServerMacSecret: typeof CK_OBJECT_HANDLE; hClientKey: typeof CK_OBJECT_HANDLE; hServerKey: typeof CK_OBJECT_HANDLE; pIVClient: typeof CK_BYTE_PTR; pIVServer: typeof CK_BYTE_PTR },
    [
      hClientMacSecret?: FieldInput<typeof CK_OBJECT_HANDLE>,
      hServerMacSecret?: FieldInput<typeof CK_OBJECT_HANDLE>,
      hClientKey?: FieldInput<typeof CK_OBJECT_HANDLE>,
      hServerKey?: FieldInput<typeof CK_OBJECT_HANDLE>,
      pIVClient?: FieldInput<typeof CK_BYTE_PTR>,
      pIVServer?: FieldInput<typeof CK_BYTE_PTR>,
    ]
  > {}
  interface CK_SSL3_KEY_MAT_OUT extends CK_SSL3_KEY_MAT_OUTValue {}
  class CK_SSL3_KEY_MAT_PARAMS extends CryptokiStructure<
    { ulMacSizeInBits: typeof CK_ULONG; ulKeySizeInBits: typeof CK_ULONG; ulIVSizeInBits: typeof CK_ULONG; bIsExport: typeof CK_BBOOL; RandomInfo: typeof CK_SSL3_RANDOM_DATA; pReturnedKeyMaterial: typeof CK_SSL3_KEY_MAT_OUT_PTR },
    [
      ulMacSizeInBits?: FieldInput<typeof CK_ULONG>,
      ulKeySizeInBits?: FieldInput<typeof CK_ULONG>,
      ulIVSizeInBits?: FieldInput<typeof CK_ULONG>,
      bIsExport?: FieldInput<typeof CK_BBOOL>,
      RandomInfo?: FieldInput<typeof CK_SSL3_RANDOM_DATA>,
      pReturnedKeyMaterial?: FieldInput<typeof CK_SSL3_KEY_MAT_OUT_PTR>,
    ]
  > {}
  interface CK_SSL3_KEY_MAT_PARAMS extends CK_SSL3_KEY_MAT_PARAMSValue {}
  class CK_TLS_PRF_PARAMS extends CryptokiStructure<
    { pSeed: typeof CK_BYTE_PTR; ulSeedLen: typeof CK_ULONG; pLabel: typeof CK_BYTE_PTR; ulLabelLen: typeof CK_ULONG; pOutput: typeof CK_BYTE_PTR; pulOutputLen: typeof CK_ULONG_PTR },
    [
      pSeed?: FieldInput<typeof CK_BYTE_PTR>,
      ulSeedLen?: FieldInput<typeof CK_ULONG>,
      pLabel?: FieldInput<typeof CK_BYTE_PTR>,
      ulLabelLen?: FieldInput<typeof CK_ULONG>,
      pOutput?: FieldInput<typeof CK_BYTE_PTR>,
      pulOutputLen?: FieldInput<typeof CK_ULONG_PTR>,
    ]
  > {}
  interface CK_TLS_PRF_PARAMS extends CK_TLS_PRF_PARAMSValue {}
  class CK_WTLS_RANDOM_DATA extends CryptokiStructure<
    { pClientRandom: typeof CK_BYTE_PTR; ulClientRandomLen: typeof CK_ULONG; pServerRandom: typeof CK_BYTE_PTR; ulServerRandomLen: typeof CK_ULONG },
    [pClientRandom?: FieldInput<typeof CK_BYTE_PTR>, ulClientRandomLen?: FieldInput<typeof CK_ULONG>, pServerRandom?: FieldInput<typeof CK_BYTE_PTR>, ulServerRandomLen?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_WTLS_RANDOM_DATA extends CK_WTLS_RANDOM_DATAValue {}
  class CK_WTLS_MASTER_KEY_DERIVE_PARAMS extends CryptokiStructure<
    { DigestMechanism: typeof CK_MECHANISM_TYPE; RandomInfo: typeof CK_WTLS_RANDOM_DATA; pVersion: typeof CK_BYTE_PTR },
    [DigestMechanism?: FieldInput<typeof CK_MECHANISM_TYPE>, RandomInfo?: FieldInput<typeof CK_WTLS_RANDOM_DATA>, pVersion?: FieldInput<typeof CK_BYTE_PTR>]
  > {}
  interface CK_WTLS_MASTER_KEY_DERIVE_PARAMS extends CK_WTLS_MASTER_KEY_DERIVE_PARAMSValue {}
  class CK_WTLS_PRF_PARAMS extends CryptokiStructure<
    { DigestMechanism: typeof CK_MECHANISM_TYPE; pSeed: typeof CK_BYTE_PTR; ulSeedLen: typeof CK_ULONG; pLabel: typeof CK_BYTE_PTR; ulLabelLen: typeof CK_ULONG; pOutput: typeof CK_BYTE_PTR; pulOutputLen: typeof CK_ULONG_PTR },
    [
      DigestMechanism?: FieldInput<typeof CK_MECHANISM_TYPE>,
      pSeed?: FieldInput<typeof CK_BYTE_PTR>,
      ulSeedLen?: FieldInput<typeof CK_ULONG>,
      pLabel?: FieldInput<typeof CK_BYTE_PTR>,
      ulLabelLen?: FieldInput<typeof CK_ULONG>,
      pOutput?: FieldInput<typeof CK_BYTE_PTR>,
      pulOutputLen?: FieldInput<typeof CK_ULONG_PTR>,
    ]
  > {}
  interface CK_WTLS_PRF_PARAMS extends CK_WTLS_PRF_PARAMSValue {}
  class CK_WTLS_KEY_MAT_OUT extends CryptokiStructure<
    { hMacSecret: typeof CK_OBJECT_HANDLE; hKey: typeof CK_OBJECT_HANDLE; pIV: typeof CK_BYTE_PTR },
    [hMacSecret?: FieldInput<typeof CK_OBJECT_HANDLE>, hKey?: FieldInput<typeof CK_OBJECT_HANDLE>, pIV?: FieldInput<typeof CK_BYTE_PTR>]
  > {}
  interface CK_WTLS_KEY_MAT_OUT extends CK_WTLS_KEY_MAT_OUTValue {}
  class CK_WTLS_KEY_MAT_PARAMS extends CryptokiStructure<
    {
      DigestMechanism: typeof CK_MECHANISM_TYPE;
      ulMacSizeInBits: typeof CK_ULONG;
      ulKeySizeInBits: typeof CK_ULONG;
      ulIVSizeInBits: typeof CK_ULONG;
      ulSequenceNumber: typeof CK_ULONG;
      bIsExport: typeof CK_BBOOL;
      RandomInfo: typeof CK_WTLS_RANDOM_DATA;
      pReturnedKeyMaterial: typeof CK_WTLS_KEY_MAT_OUT_PTR;
    },
    [
      DigestMechanism?: FieldInput<typeof CK_MECHANISM_TYPE>,
      ulMacSizeInBits?: FieldInput<typeof CK_ULONG>,
      ulKeySizeInBits?: FieldInput<typeof CK_ULONG>,
      ulIVSizeInBits?: FieldInput<typeof CK_ULONG>,
      ulSequenceNumber?: FieldInput<typeof CK_ULONG>,
      bIsExport?: FieldInput<typeof CK_BBOOL>,
      RandomInfo?: FieldInput<typeof CK_WTLS_RANDOM_DATA>,
      pReturnedKeyMaterial?: FieldInput<typeof CK_WTLS_KEY_MAT_OUT_PTR>,
    ]
  > {}
  interface CK_WTLS_KEY_MAT_PARAMS extends CK_WTLS_KEY_MAT_PARAMSValue {}
  class CK_CMS_SIG_PARAMS extends CryptokiStructure<
    {
      certificateHandle: typeof CK_OBJECT_HANDLE;
      pSigningMechanism: typeof CK_MECHANISM_PTR;
      pDigestMechanism: typeof CK_MECHANISM_PTR;
      pContentType: typeof CK_UTF8CHAR_PTR;
      pRequestedAttributes: typeof CK_BYTE_PTR;
      ulRequestedAttributesLen: typeof CK_ULONG;
      pRequiredAttributes: typeof CK_BYTE_PTR;
      ulRequiredAttributesLen: typeof CK_ULONG;
    },
    [
      certificateHandle?: FieldInput<typeof CK_OBJECT_HANDLE>,
      pSigningMechanism?: FieldInput<typeof CK_MECHANISM_PTR>,
      pDigestMechanism?: FieldInput<typeof CK_MECHANISM_PTR>,
      pContentType?: FieldInput<typeof CK_UTF8CHAR_PTR>,
      pRequestedAttributes?: FieldInput<typeof CK_BYTE_PTR>,
      ulRequestedAttributesLen?: FieldInput<typeof CK_ULONG>,
      pRequiredAttributes?: FieldInput<typeof CK_BYTE_PTR>,
      ulRequiredAttributesLen?: FieldInput<typeof CK_ULONG>,
    ]
  > {}
  interface CK_CMS_SIG_PARAMS extends CK_CMS_SIG_PARAMSValue {}
  class CK_KEY_DERIVATION_STRING_DATA extends CryptokiStructure<{ pData: typeof CK_BYTE_PTR; ulLen: typeof CK_ULONG }, [pData?: FieldInput<typeof CK_BYTE_PTR>, ulLen?: FieldInput<typeof CK_ULONG>]> {}
  interface CK_KEY_DERIVATION_STRING_DATA extends CK_KEY_DERIVATION_STRING_DATAValue {}
  class CK_PKCS5_PBKD2_PARAMS extends CryptokiStructure<
    {
      saltSource: typeof CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE;
      pSaltSourceData: typeof CK_VOID_PTR;
      ulSaltSourceDataLen: typeof CK_ULONG;
      iterations: typeof CK_ULONG;
      prf: typeof CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE;
      pPrfData: typeof CK_VOID_PTR;
      ulPrfDataLen: typeof CK_ULONG;
      pPassword: typeof CK_UTF8CHAR_PTR;
      ulPasswordLen: typeof CK_ULONG_PTR;
    },
    [
      saltSource?: FieldInput<typeof CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE>,
      pSaltSourceData?: FieldInput<typeof CK_VOID_PTR>,
      ulSaltSourceDataLen?: FieldInput<typeof CK_ULONG>,
      iterations?: FieldInput<typeof CK_ULONG>,
      prf?: FieldInput<typeof CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE>,
      pPrfData?: FieldInput<typeof CK_VOID_PTR>,
      ulPrfDataLen?: FieldInput<typeof CK_ULONG>,
      pPassword?: FieldInput<typeof CK_UTF8CHAR_PTR>,
      ulPasswordLen?: FieldInput<typeof CK_ULONG_PTR>,
    ]
  > {}
  interface CK_PKCS5_PBKD2_PARAMS extends CK_PKCS5_PBKD2_PARAMSValue {}
  class CK_PKCS5_PBKD2_PARAMS2 extends CryptokiStructure<
    {
      saltSource: typeof CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE;
      pSaltSourceData: typeof CK_VOID_PTR;
      ulSaltSourceDataLen: typeof CK_ULONG;
      iterations: typeof CK_ULONG;
      prf: typeof CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE;
      pPrfData: typeof CK_VOID_PTR;
      ulPrfDataLen: typeof CK_ULONG;
      pPassword: typeof CK_UTF8CHAR_PTR;
      ulPasswordLen: typeof CK_ULONG;
    },
    [
      saltSource?: FieldInput<typeof CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE>,
      pSaltSourceData?: FieldInput<typeof CK_VOID_PTR>,
      ulSaltSourceDataLen?: FieldInput<typeof CK_ULONG>,
      iterations?: FieldInput<typeof CK_ULONG>,
      prf?: FieldInput<typeof CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE>,
      pPrfData?: FieldInput<typeof CK_VOID_PTR>,
      ulPrfDataLen?: FieldInput<typeof CK_ULONG>,
      pPassword?: FieldInput<typeof CK_UTF8CHAR_PTR>,
      ulPasswordLen?: FieldInput<typeof CK_ULONG>,
    ]
  > {}
  interface CK_PKCS5_PBKD2_PARAMS2 extends CK_PKCS5_PBKD2_PARAMS2Value {}
  class CK_OTP_PARAM extends CryptokiStructure<
    { type: typeof CK_OTP_PARAM_TYPE; pValue: typeof CK_VOID_PTR; ulValueLen: typeof CK_ULONG },
    [type?: FieldInput<typeof CK_OTP_PARAM_TYPE>, pValue?: FieldInput<typeof CK_VOID_PTR>, ulValueLen?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_OTP_PARAM extends CK_OTP_PARAMValue {}
  class CK_OTP_PARAMS extends CryptokiStructure<{ pParams: typeof CK_OTP_PARAM_PTR; ulCount: typeof CK_ULONG }, [pParams?: FieldInput<typeof CK_OTP_PARAM_PTR>, ulCount?: FieldInput<typeof CK_ULONG>]> {}
  interface CK_OTP_PARAMS extends CK_OTP_PARAMSValue {}
  class CK_OTP_SIGNATURE_INFO extends CryptokiStructure<{ pParams: typeof CK_OTP_PARAM_PTR; ulCount: typeof CK_ULONG }, [pParams?: FieldInput<typeof CK_OTP_PARAM_PTR>, ulCount?: FieldInput<typeof CK_ULONG>]> {}
  interface CK_OTP_SIGNATURE_INFO extends CK_OTP_SIGNATURE_INFOValue {}
  class CK_KIP_PARAMS extends CryptokiStructure<
    { pMechanism: typeof CK_MECHANISM_PTR; hKey: typeof CK_OBJECT_HANDLE; pSeed: typeof CK_BYTE_PTR; ulSeedLen: typeof CK_ULONG },
    [pMechanism?: FieldInput<typeof CK_MECHANISM_PTR>, hKey?: FieldInput<typeof CK_OBJECT_HANDLE>, pSeed?: FieldInput<typeof CK_BYTE_PTR>, ulSeedLen?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_KIP_PARAMS extends CK_KIP_PARAMSValue {}
  class CK_AES_CTR_PARAMS extends CryptokiStructure<{ ulCounterBits: typeof CK_ULONG; cb: ctypes.ArrayTypeDef<typeof CK_BYTE> }, [ulCounterBits?: FieldInput<typeof CK_ULONG>, cb?: FieldInput<ctypes.ArrayTypeDef<typeof CK_BYTE>>]> {}
  interface CK_AES_CTR_PARAMS extends CK_AES_CTR_PARAMSValue {}
  class CK_GCM_PARAMS extends CryptokiStructure<
    { pIv: typeof CK_BYTE_PTR; ulIvLen: typeof CK_ULONG; ulIvBits: typeof CK_ULONG; pAAD: typeof CK_BYTE_PTR; ulAADLen: typeof CK_ULONG; ulTagBits: typeof CK_ULONG },
    [pIv?: FieldInput<typeof CK_BYTE_PTR>, ulIvLen?: FieldInput<typeof CK_ULONG>, ulIvBits?: FieldInput<typeof CK_ULONG>, pAAD?: FieldInput<typeof CK_BYTE_PTR>, ulAADLen?: FieldInput<typeof CK_ULONG>, ulTagBits?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_GCM_PARAMS extends CK_GCM_PARAMSValue {}
  class CK_GCM_MESSAGE_PARAMS extends CryptokiStructure<
    { pIv: typeof CK_BYTE_PTR; ulIvLen: typeof CK_ULONG; ulIvFixedBits: typeof CK_ULONG; ivGenerator: typeof CK_GENERATOR_FUNCTION; pTag: typeof CK_BYTE_PTR; ulTagBits: typeof CK_ULONG },
    [
      pIv?: FieldInput<typeof CK_BYTE_PTR>,
      ulIvLen?: FieldInput<typeof CK_ULONG>,
      ulIvFixedBits?: FieldInput<typeof CK_ULONG>,
      ivGenerator?: FieldInput<typeof CK_GENERATOR_FUNCTION>,
      pTag?: FieldInput<typeof CK_BYTE_PTR>,
      ulTagBits?: FieldInput<typeof CK_ULONG>,
    ]
  > {}
  interface CK_GCM_MESSAGE_PARAMS extends CK_GCM_MESSAGE_PARAMSValue {}
  class CK_GCM_WRAP_PARAMS extends CryptokiStructure<
    { pIv: typeof CK_BYTE_PTR; ulIvLen: typeof CK_ULONG; ulIvFixedBits: typeof CK_ULONG; ivGenerator: typeof CK_GENERATOR_FUNCTION; pAAD: typeof CK_BYTE_PTR; ulAADLen: typeof CK_ULONG; ulTagBits: typeof CK_ULONG },
    [
      pIv?: FieldInput<typeof CK_BYTE_PTR>,
      ulIvLen?: FieldInput<typeof CK_ULONG>,
      ulIvFixedBits?: FieldInput<typeof CK_ULONG>,
      ivGenerator?: FieldInput<typeof CK_GENERATOR_FUNCTION>,
      pAAD?: FieldInput<typeof CK_BYTE_PTR>,
      ulAADLen?: FieldInput<typeof CK_ULONG>,
      ulTagBits?: FieldInput<typeof CK_ULONG>,
    ]
  > {}
  interface CK_GCM_WRAP_PARAMS extends CK_GCM_WRAP_PARAMSValue {}
  class CK_CCM_PARAMS extends CryptokiStructure<
    { ulDataLen: typeof CK_ULONG; pNonce: typeof CK_BYTE_PTR; ulNonceLen: typeof CK_ULONG; pAAD: typeof CK_BYTE_PTR; ulAADLen: typeof CK_ULONG; ulMACLen: typeof CK_ULONG },
    [ulDataLen?: FieldInput<typeof CK_ULONG>, pNonce?: FieldInput<typeof CK_BYTE_PTR>, ulNonceLen?: FieldInput<typeof CK_ULONG>, pAAD?: FieldInput<typeof CK_BYTE_PTR>, ulAADLen?: FieldInput<typeof CK_ULONG>, ulMACLen?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_CCM_PARAMS extends CK_CCM_PARAMSValue {}
  class CK_CCM_MESSAGE_PARAMS extends CryptokiStructure<
    { ulDataLen: typeof CK_ULONG; pNonce: typeof CK_BYTE_PTR; ulNonceLen: typeof CK_ULONG; ulNonceFixedBits: typeof CK_ULONG; nonceGenerator: typeof CK_GENERATOR_FUNCTION; pMAC: typeof CK_BYTE_PTR; ulMACLen: typeof CK_ULONG },
    [
      ulDataLen?: FieldInput<typeof CK_ULONG>,
      pNonce?: FieldInput<typeof CK_BYTE_PTR>,
      ulNonceLen?: FieldInput<typeof CK_ULONG>,
      ulNonceFixedBits?: FieldInput<typeof CK_ULONG>,
      nonceGenerator?: FieldInput<typeof CK_GENERATOR_FUNCTION>,
      pMAC?: FieldInput<typeof CK_BYTE_PTR>,
      ulMACLen?: FieldInput<typeof CK_ULONG>,
    ]
  > {}
  interface CK_CCM_MESSAGE_PARAMS extends CK_CCM_MESSAGE_PARAMSValue {}
  class CK_CCM_WRAP_PARAMS extends CryptokiStructure<
    {
      ulDataLen: typeof CK_ULONG;
      pNonce: typeof CK_BYTE_PTR;
      ulNonceLen: typeof CK_ULONG;
      ulNonceFixedBits: typeof CK_ULONG;
      nonceGenerator: typeof CK_GENERATOR_FUNCTION;
      pAAD: typeof CK_BYTE_PTR;
      ulAADLen: typeof CK_ULONG;
      ulMACLen: typeof CK_ULONG;
    },
    [
      ulDataLen?: FieldInput<typeof CK_ULONG>,
      pNonce?: FieldInput<typeof CK_BYTE_PTR>,
      ulNonceLen?: FieldInput<typeof CK_ULONG>,
      ulNonceFixedBits?: FieldInput<typeof CK_ULONG>,
      nonceGenerator?: FieldInput<typeof CK_GENERATOR_FUNCTION>,
      pAAD?: FieldInput<typeof CK_BYTE_PTR>,
      ulAADLen?: FieldInput<typeof CK_ULONG>,
      ulMACLen?: FieldInput<typeof CK_ULONG>,
    ]
  > {}
  interface CK_CCM_WRAP_PARAMS extends CK_CCM_WRAP_PARAMSValue {}
  class CK_AES_GCM_PARAMS extends CryptokiStructure<
    { pIv: typeof CK_BYTE_PTR; ulIvLen: typeof CK_ULONG; ulIvBits: typeof CK_ULONG; pAAD: typeof CK_BYTE_PTR; ulAADLen: typeof CK_ULONG; ulTagBits: typeof CK_ULONG },
    [pIv?: FieldInput<typeof CK_BYTE_PTR>, ulIvLen?: FieldInput<typeof CK_ULONG>, ulIvBits?: FieldInput<typeof CK_ULONG>, pAAD?: FieldInput<typeof CK_BYTE_PTR>, ulAADLen?: FieldInput<typeof CK_ULONG>, ulTagBits?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_AES_GCM_PARAMS extends CK_AES_GCM_PARAMSValue {}
  class CK_AES_CCM_PARAMS extends CryptokiStructure<
    { ulDataLen: typeof CK_ULONG; pNonce: typeof CK_BYTE_PTR; ulNonceLen: typeof CK_ULONG; pAAD: typeof CK_BYTE_PTR; ulAADLen: typeof CK_ULONG; ulMACLen: typeof CK_ULONG },
    [ulDataLen?: FieldInput<typeof CK_ULONG>, pNonce?: FieldInput<typeof CK_BYTE_PTR>, ulNonceLen?: FieldInput<typeof CK_ULONG>, pAAD?: FieldInput<typeof CK_BYTE_PTR>, ulAADLen?: FieldInput<typeof CK_ULONG>, ulMACLen?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_AES_CCM_PARAMS extends CK_AES_CCM_PARAMSValue {}
  class CK_CAMELLIA_CTR_PARAMS extends CryptokiStructure<{ ulCounterBits: typeof CK_ULONG; cb: ctypes.ArrayTypeDef<typeof CK_BYTE> }, [ulCounterBits?: FieldInput<typeof CK_ULONG>, cb?: FieldInput<ctypes.ArrayTypeDef<typeof CK_BYTE>>]> {}
  interface CK_CAMELLIA_CTR_PARAMS extends CK_CAMELLIA_CTR_PARAMSValue {}
  class CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS extends CryptokiStructure<
    { iv: ctypes.ArrayTypeDef<typeof CK_BYTE>; pData: typeof CK_BYTE_PTR; length: typeof CK_ULONG },
    [iv?: FieldInput<ctypes.ArrayTypeDef<typeof CK_BYTE>>, pData?: FieldInput<typeof CK_BYTE_PTR>, length?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS extends CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMSValue {}
  class CK_ARIA_CBC_ENCRYPT_DATA_PARAMS extends CryptokiStructure<
    { iv: ctypes.ArrayTypeDef<typeof CK_BYTE>; pData: typeof CK_BYTE_PTR; length: typeof CK_ULONG },
    [iv?: FieldInput<ctypes.ArrayTypeDef<typeof CK_BYTE>>, pData?: FieldInput<typeof CK_BYTE_PTR>, length?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_ARIA_CBC_ENCRYPT_DATA_PARAMS extends CK_ARIA_CBC_ENCRYPT_DATA_PARAMSValue {}
  class CK_DSA_PARAMETER_GEN_PARAM extends CryptokiStructure<
    { hash: typeof CK_MECHANISM_TYPE; pSeed: typeof CK_BYTE_PTR; ulSeedLen: typeof CK_ULONG; ulIndex: typeof CK_ULONG },
    [hash?: FieldInput<typeof CK_MECHANISM_TYPE>, pSeed?: FieldInput<typeof CK_BYTE_PTR>, ulSeedLen?: FieldInput<typeof CK_ULONG>, ulIndex?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_DSA_PARAMETER_GEN_PARAM extends CK_DSA_PARAMETER_GEN_PARAMValue {}
  class CK_ECDH_AES_KEY_WRAP_PARAMS extends CryptokiStructure<
    { ulAESKeyBits: typeof CK_ULONG; kdf: typeof CK_EC_KDF_TYPE; ulSharedDataLen: typeof CK_ULONG; pSharedData: typeof CK_BYTE_PTR },
    [ulAESKeyBits?: FieldInput<typeof CK_ULONG>, kdf?: FieldInput<typeof CK_EC_KDF_TYPE>, ulSharedDataLen?: FieldInput<typeof CK_ULONG>, pSharedData?: FieldInput<typeof CK_BYTE_PTR>]
  > {}
  interface CK_ECDH_AES_KEY_WRAP_PARAMS extends CK_ECDH_AES_KEY_WRAP_PARAMSValue {}
  class CK_RSA_AES_KEY_WRAP_PARAMS extends CryptokiStructure<
    { ulAESKeyBits: typeof CK_ULONG; pOAEPParams: typeof CK_RSA_PKCS_OAEP_PARAMS_PTR },
    [ulAESKeyBits?: FieldInput<typeof CK_ULONG>, pOAEPParams?: FieldInput<typeof CK_RSA_PKCS_OAEP_PARAMS_PTR>]
  > {}
  interface CK_RSA_AES_KEY_WRAP_PARAMS extends CK_RSA_AES_KEY_WRAP_PARAMSValue {}
  class CK_TLS12_MASTER_KEY_DERIVE_PARAMS extends CryptokiStructure<
    { RandomInfo: typeof CK_SSL3_RANDOM_DATA; pVersion: typeof CK_VERSION_PTR; prfHashMechanism: typeof CK_MECHANISM_TYPE },
    [RandomInfo?: FieldInput<typeof CK_SSL3_RANDOM_DATA>, pVersion?: FieldInput<typeof CK_VERSION_PTR>, prfHashMechanism?: FieldInput<typeof CK_MECHANISM_TYPE>]
  > {}
  interface CK_TLS12_MASTER_KEY_DERIVE_PARAMS extends CK_TLS12_MASTER_KEY_DERIVE_PARAMSValue {}
  class CK_TLS12_KEY_MAT_PARAMS extends CryptokiStructure<
    {
      ulMacSizeInBits: typeof CK_ULONG;
      ulKeySizeInBits: typeof CK_ULONG;
      ulIVSizeInBits: typeof CK_ULONG;
      bIsExport: typeof CK_BBOOL;
      RandomInfo: typeof CK_SSL3_RANDOM_DATA;
      pReturnedKeyMaterial: typeof CK_SSL3_KEY_MAT_OUT_PTR;
      prfHashMechanism: typeof CK_MECHANISM_TYPE;
    },
    [
      ulMacSizeInBits?: FieldInput<typeof CK_ULONG>,
      ulKeySizeInBits?: FieldInput<typeof CK_ULONG>,
      ulIVSizeInBits?: FieldInput<typeof CK_ULONG>,
      bIsExport?: FieldInput<typeof CK_BBOOL>,
      RandomInfo?: FieldInput<typeof CK_SSL3_RANDOM_DATA>,
      pReturnedKeyMaterial?: FieldInput<typeof CK_SSL3_KEY_MAT_OUT_PTR>,
      prfHashMechanism?: FieldInput<typeof CK_MECHANISM_TYPE>,
    ]
  > {}
  interface CK_TLS12_KEY_MAT_PARAMS extends CK_TLS12_KEY_MAT_PARAMSValue {}
  class CK_TLS_KDF_PARAMS extends CryptokiStructure<
    { prfMechanism: typeof CK_MECHANISM_TYPE; pLabel: typeof CK_BYTE_PTR; ulLabelLength: typeof CK_ULONG; RandomInfo: typeof CK_SSL3_RANDOM_DATA; pContextData: typeof CK_BYTE_PTR; ulContextDataLength: typeof CK_ULONG },
    [
      prfMechanism?: FieldInput<typeof CK_MECHANISM_TYPE>,
      pLabel?: FieldInput<typeof CK_BYTE_PTR>,
      ulLabelLength?: FieldInput<typeof CK_ULONG>,
      RandomInfo?: FieldInput<typeof CK_SSL3_RANDOM_DATA>,
      pContextData?: FieldInput<typeof CK_BYTE_PTR>,
      ulContextDataLength?: FieldInput<typeof CK_ULONG>,
    ]
  > {}
  interface CK_TLS_KDF_PARAMS extends CK_TLS_KDF_PARAMSValue {}
  class CK_TLS_MAC_PARAMS extends CryptokiStructure<
    { prfHashMechanism: typeof CK_MECHANISM_TYPE; ulMacLength: typeof CK_ULONG; ulServerOrClient: typeof CK_ULONG },
    [prfHashMechanism?: FieldInput<typeof CK_MECHANISM_TYPE>, ulMacLength?: FieldInput<typeof CK_ULONG>, ulServerOrClient?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_TLS_MAC_PARAMS extends CK_TLS_MAC_PARAMSValue {}
  class CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS extends CryptokiStructure<
    { prfHashMechanism: typeof CK_MECHANISM_TYPE; pSessionHash: typeof CK_BYTE_PTR; ulSessionHashLen: typeof CK_ULONG; pVersion: typeof CK_VERSION_PTR },
    [prfHashMechanism?: FieldInput<typeof CK_MECHANISM_TYPE>, pSessionHash?: FieldInput<typeof CK_BYTE_PTR>, ulSessionHashLen?: FieldInput<typeof CK_ULONG>, pVersion?: FieldInput<typeof CK_VERSION_PTR>]
  > {}
  interface CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS extends CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMSValue {}
  class CK_GOSTR3410_DERIVE_PARAMS extends CryptokiStructure<
    { kdf: typeof CK_EC_KDF_TYPE; pPublicData: typeof CK_BYTE_PTR; ulPublicDataLen: typeof CK_ULONG; pUKM: typeof CK_BYTE_PTR; ulUKMLen: typeof CK_ULONG },
    [kdf?: FieldInput<typeof CK_EC_KDF_TYPE>, pPublicData?: FieldInput<typeof CK_BYTE_PTR>, ulPublicDataLen?: FieldInput<typeof CK_ULONG>, pUKM?: FieldInput<typeof CK_BYTE_PTR>, ulUKMLen?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_GOSTR3410_DERIVE_PARAMS extends CK_GOSTR3410_DERIVE_PARAMSValue {}
  class CK_GOSTR3410_KEY_WRAP_PARAMS extends CryptokiStructure<
    { pWrapOID: typeof CK_BYTE_PTR; ulWrapOIDLen: typeof CK_ULONG; pUKM: typeof CK_BYTE_PTR; ulUKMLen: typeof CK_ULONG; hKey: typeof CK_OBJECT_HANDLE },
    [pWrapOID?: FieldInput<typeof CK_BYTE_PTR>, ulWrapOIDLen?: FieldInput<typeof CK_ULONG>, pUKM?: FieldInput<typeof CK_BYTE_PTR>, ulUKMLen?: FieldInput<typeof CK_ULONG>, hKey?: FieldInput<typeof CK_OBJECT_HANDLE>]
  > {}
  interface CK_GOSTR3410_KEY_WRAP_PARAMS extends CK_GOSTR3410_KEY_WRAP_PARAMSValue {}
  class CK_SEED_CBC_ENCRYPT_DATA_PARAMS extends CryptokiStructure<
    { iv: ctypes.ArrayTypeDef<typeof CK_BYTE>; pData: typeof CK_BYTE_PTR; length: typeof CK_ULONG },
    [iv?: FieldInput<ctypes.ArrayTypeDef<typeof CK_BYTE>>, pData?: FieldInput<typeof CK_BYTE_PTR>, length?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_SEED_CBC_ENCRYPT_DATA_PARAMS extends CK_SEED_CBC_ENCRYPT_DATA_PARAMSValue {}
  class CK_PRF_DATA_PARAM extends CryptokiStructure<
    { type: typeof CK_PRF_DATA_TYPE; pValue: typeof CK_VOID_PTR; ulValueLen: typeof CK_ULONG },
    [type?: FieldInput<typeof CK_PRF_DATA_TYPE>, pValue?: FieldInput<typeof CK_VOID_PTR>, ulValueLen?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_PRF_DATA_PARAM extends CK_PRF_DATA_PARAMValue {}
  class CK_SP800_108_COUNTER_FORMAT extends CryptokiStructure<{ bLittleEndian: typeof CK_BBOOL; ulWidthInBits: typeof CK_ULONG }, [bLittleEndian?: FieldInput<typeof CK_BBOOL>, ulWidthInBits?: FieldInput<typeof CK_ULONG>]> {}
  interface CK_SP800_108_COUNTER_FORMAT extends CK_SP800_108_COUNTER_FORMATValue {}
  class CK_SP800_108_DKM_LENGTH_FORMAT extends CryptokiStructure<
    { dkmLengthMethod: typeof CK_SP800_108_DKM_LENGTH_METHOD; bLittleEndian: typeof CK_BBOOL; ulWidthInBits: typeof CK_ULONG },
    [dkmLengthMethod?: FieldInput<typeof CK_SP800_108_DKM_LENGTH_METHOD>, bLittleEndian?: FieldInput<typeof CK_BBOOL>, ulWidthInBits?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_SP800_108_DKM_LENGTH_FORMAT extends CK_SP800_108_DKM_LENGTH_FORMATValue {}
  class CK_DERIVED_KEY extends CryptokiStructure<
    { pTemplate: typeof CK_ATTRIBUTE_PTR; ulAttributeCount: typeof CK_ULONG; phKey: typeof CK_OBJECT_HANDLE_PTR },
    [pTemplate?: FieldInput<typeof CK_ATTRIBUTE_PTR>, ulAttributeCount?: FieldInput<typeof CK_ULONG>, phKey?: FieldInput<typeof CK_OBJECT_HANDLE_PTR>]
  > {}
  interface CK_DERIVED_KEY extends CK_DERIVED_KEYValue {}
  class CK_SP800_108_KDF_PARAMS extends CryptokiStructure<
    { prfType: typeof CK_SP800_108_PRF_TYPE; ulNumberOfDataParams: typeof CK_ULONG; pDataParams: typeof CK_PRF_DATA_PARAM_PTR; ulAdditionalDerivedKeys: typeof CK_ULONG; pAdditionalDerivedKeys: typeof CK_DERIVED_KEY_PTR },
    [
      prfType?: FieldInput<typeof CK_SP800_108_PRF_TYPE>,
      ulNumberOfDataParams?: FieldInput<typeof CK_ULONG>,
      pDataParams?: FieldInput<typeof CK_PRF_DATA_PARAM_PTR>,
      ulAdditionalDerivedKeys?: FieldInput<typeof CK_ULONG>,
      pAdditionalDerivedKeys?: FieldInput<typeof CK_DERIVED_KEY_PTR>,
    ]
  > {}
  interface CK_SP800_108_KDF_PARAMS extends CK_SP800_108_KDF_PARAMSValue {}
  class CK_SP800_108_FEEDBACK_KDF_PARAMS extends CryptokiStructure<
    {
      prfType: typeof CK_SP800_108_PRF_TYPE;
      ulNumberOfDataParams: typeof CK_ULONG;
      pDataParams: typeof CK_PRF_DATA_PARAM_PTR;
      ulIVLen: typeof CK_ULONG;
      pIV: typeof CK_BYTE_PTR;
      ulAdditionalDerivedKeys: typeof CK_ULONG;
      pAdditionalDerivedKeys: typeof CK_DERIVED_KEY_PTR;
    },
    [
      prfType?: FieldInput<typeof CK_SP800_108_PRF_TYPE>,
      ulNumberOfDataParams?: FieldInput<typeof CK_ULONG>,
      pDataParams?: FieldInput<typeof CK_PRF_DATA_PARAM_PTR>,
      ulIVLen?: FieldInput<typeof CK_ULONG>,
      pIV?: FieldInput<typeof CK_BYTE_PTR>,
      ulAdditionalDerivedKeys?: FieldInput<typeof CK_ULONG>,
      pAdditionalDerivedKeys?: FieldInput<typeof CK_DERIVED_KEY_PTR>,
    ]
  > {}
  interface CK_SP800_108_FEEDBACK_KDF_PARAMS extends CK_SP800_108_FEEDBACK_KDF_PARAMSValue {}
  class CK_EDDSA_PARAMS extends CryptokiStructure<
    { phFlag: typeof CK_BBOOL; ulContextDataLen: typeof CK_ULONG; pContextData: typeof CK_BYTE_PTR },
    [phFlag?: FieldInput<typeof CK_BBOOL>, ulContextDataLen?: FieldInput<typeof CK_ULONG>, pContextData?: FieldInput<typeof CK_BYTE_PTR>]
  > {}
  interface CK_EDDSA_PARAMS extends CK_EDDSA_PARAMSValue {}
  class CK_CHACHA20_PARAMS extends CryptokiStructure<
    { pBlockCounter: typeof CK_BYTE_PTR; blockCounterBits: typeof CK_ULONG; pNonce: typeof CK_BYTE_PTR; ulNonceBits: typeof CK_ULONG },
    [pBlockCounter?: FieldInput<typeof CK_BYTE_PTR>, blockCounterBits?: FieldInput<typeof CK_ULONG>, pNonce?: FieldInput<typeof CK_BYTE_PTR>, ulNonceBits?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_CHACHA20_PARAMS extends CK_CHACHA20_PARAMSValue {}
  class CK_SALSA20_PARAMS extends CryptokiStructure<
    { pBlockCounter: typeof CK_BYTE_PTR; pNonce: typeof CK_BYTE_PTR; ulNonceBits: typeof CK_ULONG },
    [pBlockCounter?: FieldInput<typeof CK_BYTE_PTR>, pNonce?: FieldInput<typeof CK_BYTE_PTR>, ulNonceBits?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_SALSA20_PARAMS extends CK_SALSA20_PARAMSValue {}
  class CK_SALSA20_CHACHA20_POLY1305_PARAMS extends CryptokiStructure<
    { pNonce: typeof CK_BYTE_PTR; ulNonceLen: typeof CK_ULONG; pAAD: typeof CK_BYTE_PTR; ulAADLen: typeof CK_ULONG },
    [pNonce?: FieldInput<typeof CK_BYTE_PTR>, ulNonceLen?: FieldInput<typeof CK_ULONG>, pAAD?: FieldInput<typeof CK_BYTE_PTR>, ulAADLen?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_SALSA20_CHACHA20_POLY1305_PARAMS extends CK_SALSA20_CHACHA20_POLY1305_PARAMSValue {}
  class CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS extends CryptokiStructure<
    { pNonce: typeof CK_BYTE_PTR; ulNonceLen: typeof CK_ULONG; pTag: typeof CK_BYTE_PTR },
    [pNonce?: FieldInput<typeof CK_BYTE_PTR>, ulNonceLen?: FieldInput<typeof CK_ULONG>, pTag?: FieldInput<typeof CK_BYTE_PTR>]
  > {}
  interface CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS extends CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMSValue {}
  class CK_X3DH_INITIATE_PARAMS extends CryptokiStructure<
    {
      kdf: typeof CK_X3DH_KDF_TYPE;
      pPeer_identity: typeof CK_OBJECT_HANDLE;
      pPeer_prekey: typeof CK_OBJECT_HANDLE;
      pPrekey_signature: typeof CK_BYTE_PTR;
      pOnetime_key: typeof CK_BYTE_PTR;
      pOwn_identity: typeof CK_OBJECT_HANDLE;
      pOwn_ephemeral: typeof CK_OBJECT_HANDLE;
    },
    [
      kdf?: FieldInput<typeof CK_X3DH_KDF_TYPE>,
      pPeer_identity?: FieldInput<typeof CK_OBJECT_HANDLE>,
      pPeer_prekey?: FieldInput<typeof CK_OBJECT_HANDLE>,
      pPrekey_signature?: FieldInput<typeof CK_BYTE_PTR>,
      pOnetime_key?: FieldInput<typeof CK_BYTE_PTR>,
      pOwn_identity?: FieldInput<typeof CK_OBJECT_HANDLE>,
      pOwn_ephemeral?: FieldInput<typeof CK_OBJECT_HANDLE>,
    ]
  > {}
  interface CK_X3DH_INITIATE_PARAMS extends CK_X3DH_INITIATE_PARAMSValue {}
  class CK_X3DH_RESPOND_PARAMS extends CryptokiStructure<
    { kdf: typeof CK_X3DH_KDF_TYPE; pIdentity_id: typeof CK_BYTE_PTR; pPrekey_id: typeof CK_BYTE_PTR; pOnetime_id: typeof CK_BYTE_PTR; pInitiator_identity: typeof CK_OBJECT_HANDLE; pInitiator_ephemeral: typeof CK_BYTE_PTR },
    [
      kdf?: FieldInput<typeof CK_X3DH_KDF_TYPE>,
      pIdentity_id?: FieldInput<typeof CK_BYTE_PTR>,
      pPrekey_id?: FieldInput<typeof CK_BYTE_PTR>,
      pOnetime_id?: FieldInput<typeof CK_BYTE_PTR>,
      pInitiator_identity?: FieldInput<typeof CK_OBJECT_HANDLE>,
      pInitiator_ephemeral?: FieldInput<typeof CK_BYTE_PTR>,
    ]
  > {}
  interface CK_X3DH_RESPOND_PARAMS extends CK_X3DH_RESPOND_PARAMSValue {}
  class CK_X2RATCHET_INITIALIZE_PARAMS extends CryptokiStructure<
    {
      sk: typeof CK_BYTE_PTR;
      peer_public_prekey: typeof CK_OBJECT_HANDLE;
      peer_public_identity: typeof CK_OBJECT_HANDLE;
      own_public_identity: typeof CK_OBJECT_HANDLE;
      bEncryptedHeader: typeof CK_BBOOL;
      eCurve: typeof CK_ULONG;
      aeadMechanism: typeof CK_MECHANISM_TYPE;
      kdfMechanism: typeof CK_X2RATCHET_KDF_TYPE;
    },
    [
      sk?: FieldInput<typeof CK_BYTE_PTR>,
      peer_public_prekey?: FieldInput<typeof CK_OBJECT_HANDLE>,
      peer_public_identity?: FieldInput<typeof CK_OBJECT_HANDLE>,
      own_public_identity?: FieldInput<typeof CK_OBJECT_HANDLE>,
      bEncryptedHeader?: FieldInput<typeof CK_BBOOL>,
      eCurve?: FieldInput<typeof CK_ULONG>,
      aeadMechanism?: FieldInput<typeof CK_MECHANISM_TYPE>,
      kdfMechanism?: FieldInput<typeof CK_X2RATCHET_KDF_TYPE>,
    ]
  > {}
  interface CK_X2RATCHET_INITIALIZE_PARAMS extends CK_X2RATCHET_INITIALIZE_PARAMSValue {}
  class CK_X2RATCHET_RESPOND_PARAMS extends CryptokiStructure<
    {
      sk: typeof CK_BYTE_PTR;
      own_prekey: typeof CK_OBJECT_HANDLE;
      initiator_identity: typeof CK_OBJECT_HANDLE;
      own_public_identity: typeof CK_OBJECT_HANDLE;
      bEncryptedHeader: typeof CK_BBOOL;
      eCurve: typeof CK_ULONG;
      aeadMechanism: typeof CK_MECHANISM_TYPE;
      kdfMechanism: typeof CK_X2RATCHET_KDF_TYPE;
    },
    [
      sk?: FieldInput<typeof CK_BYTE_PTR>,
      own_prekey?: FieldInput<typeof CK_OBJECT_HANDLE>,
      initiator_identity?: FieldInput<typeof CK_OBJECT_HANDLE>,
      own_public_identity?: FieldInput<typeof CK_OBJECT_HANDLE>,
      bEncryptedHeader?: FieldInput<typeof CK_BBOOL>,
      eCurve?: FieldInput<typeof CK_ULONG>,
      aeadMechanism?: FieldInput<typeof CK_MECHANISM_TYPE>,
      kdfMechanism?: FieldInput<typeof CK_X2RATCHET_KDF_TYPE>,
    ]
  > {}
  interface CK_X2RATCHET_RESPOND_PARAMS extends CK_X2RATCHET_RESPOND_PARAMSValue {}
  class CK_XEDDSA_PARAMS extends CryptokiStructure<{ hash: typeof CK_XEDDSA_HASH_TYPE }, [hash?: FieldInput<typeof CK_XEDDSA_HASH_TYPE>]> {}
  interface CK_XEDDSA_PARAMS extends CK_XEDDSA_PARAMSValue {}
  class CK_HKDF_PARAMS extends CryptokiStructure<
    {
      bExtract: typeof CK_BBOOL;
      bExpand: typeof CK_BBOOL;
      prfHashMechanism: typeof CK_MECHANISM_TYPE;
      ulSaltType: typeof CK_ULONG;
      pSalt: typeof CK_BYTE_PTR;
      ulSaltLen: typeof CK_ULONG;
      hSaltKey: typeof CK_OBJECT_HANDLE;
      pInfo: typeof CK_BYTE_PTR;
      ulInfoLen: typeof CK_ULONG;
    },
    [
      bExtract?: FieldInput<typeof CK_BBOOL>,
      bExpand?: FieldInput<typeof CK_BBOOL>,
      prfHashMechanism?: FieldInput<typeof CK_MECHANISM_TYPE>,
      ulSaltType?: FieldInput<typeof CK_ULONG>,
      pSalt?: FieldInput<typeof CK_BYTE_PTR>,
      ulSaltLen?: FieldInput<typeof CK_ULONG>,
      hSaltKey?: FieldInput<typeof CK_OBJECT_HANDLE>,
      pInfo?: FieldInput<typeof CK_BYTE_PTR>,
      ulInfoLen?: FieldInput<typeof CK_ULONG>,
    ]
  > {}
  interface CK_HKDF_PARAMS extends CK_HKDF_PARAMSValue {}
  class specifiedParams extends CryptokiStructure<
    { levels: typeof CK_HSS_LEVELS; lm_type: ctypes.ArrayTypeDef<typeof CK_LMS_TYPE>; lm_ots_type: ctypes.ArrayTypeDef<typeof CK_LMOTS_TYPE> },
    [levels?: FieldInput<typeof CK_HSS_LEVELS>, lm_type?: FieldInput<ctypes.ArrayTypeDef<typeof CK_LMS_TYPE>>, lm_ots_type?: FieldInput<ctypes.ArrayTypeDef<typeof CK_LMOTS_TYPE>>]
  > {}
  interface specifiedParams extends specifiedParamsValue {}
  class CK_IKE2_PRF_PLUS_DERIVE_PARAMS extends CryptokiStructure<
    { prfMechanism: typeof CK_MECHANISM_TYPE; bHasSeedKey: typeof CK_BBOOL; hSeedKey: typeof CK_OBJECT_HANDLE; pSeedData: typeof CK_BYTE_PTR; ulSeedDataLen: typeof CK_ULONG },
    [prfMechanism?: FieldInput<typeof CK_MECHANISM_TYPE>, bHasSeedKey?: FieldInput<typeof CK_BBOOL>, hSeedKey?: FieldInput<typeof CK_OBJECT_HANDLE>, pSeedData?: FieldInput<typeof CK_BYTE_PTR>, ulSeedDataLen?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_IKE2_PRF_PLUS_DERIVE_PARAMS extends CK_IKE2_PRF_PLUS_DERIVE_PARAMSValue {}
  class CK_IKE_PRF_DERIVE_PARAMS extends CryptokiStructure<
    { prfMechanism: typeof CK_MECHANISM_TYPE; bDataAsKey: typeof CK_BBOOL; bRekey: typeof CK_BBOOL; pNi: typeof CK_BYTE_PTR; ulNiLen: typeof CK_ULONG; pNr: typeof CK_BYTE_PTR; ulNrLen: typeof CK_ULONG; hNewKey: typeof CK_OBJECT_HANDLE },
    [
      prfMechanism?: FieldInput<typeof CK_MECHANISM_TYPE>,
      bDataAsKey?: FieldInput<typeof CK_BBOOL>,
      bRekey?: FieldInput<typeof CK_BBOOL>,
      pNi?: FieldInput<typeof CK_BYTE_PTR>,
      ulNiLen?: FieldInput<typeof CK_ULONG>,
      pNr?: FieldInput<typeof CK_BYTE_PTR>,
      ulNrLen?: FieldInput<typeof CK_ULONG>,
      hNewKey?: FieldInput<typeof CK_OBJECT_HANDLE>,
    ]
  > {}
  interface CK_IKE_PRF_DERIVE_PARAMS extends CK_IKE_PRF_DERIVE_PARAMSValue {}
  class CK_IKE1_PRF_DERIVE_PARAMS extends CryptokiStructure<
    {
      prfMechanism: typeof CK_MECHANISM_TYPE;
      bHasPrevKey: typeof CK_BBOOL;
      hKeygxy: typeof CK_OBJECT_HANDLE;
      hPrevKey: typeof CK_OBJECT_HANDLE;
      pCKYi: typeof CK_BYTE_PTR;
      ulCKYiLen: typeof CK_ULONG;
      pCKYr: typeof CK_BYTE_PTR;
      ulCKYrLen: typeof CK_ULONG;
      keyNumber: typeof CK_BYTE;
    },
    [
      prfMechanism?: FieldInput<typeof CK_MECHANISM_TYPE>,
      bHasPrevKey?: FieldInput<typeof CK_BBOOL>,
      hKeygxy?: FieldInput<typeof CK_OBJECT_HANDLE>,
      hPrevKey?: FieldInput<typeof CK_OBJECT_HANDLE>,
      pCKYi?: FieldInput<typeof CK_BYTE_PTR>,
      ulCKYiLen?: FieldInput<typeof CK_ULONG>,
      pCKYr?: FieldInput<typeof CK_BYTE_PTR>,
      ulCKYrLen?: FieldInput<typeof CK_ULONG>,
      keyNumber?: FieldInput<typeof CK_BYTE>,
    ]
  > {}
  interface CK_IKE1_PRF_DERIVE_PARAMS extends CK_IKE1_PRF_DERIVE_PARAMSValue {}
  class CK_IKE1_EXTENDED_DERIVE_PARAMS extends CryptokiStructure<
    { prfMechanism: typeof CK_MECHANISM_TYPE; bHasKeygxy: typeof CK_BBOOL; hKeygxy: typeof CK_OBJECT_HANDLE; pExtraData: typeof CK_BYTE_PTR; ulExtraDataLen: typeof CK_ULONG },
    [prfMechanism?: FieldInput<typeof CK_MECHANISM_TYPE>, bHasKeygxy?: FieldInput<typeof CK_BBOOL>, hKeygxy?: FieldInput<typeof CK_OBJECT_HANDLE>, pExtraData?: FieldInput<typeof CK_BYTE_PTR>, ulExtraDataLen?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_IKE1_EXTENDED_DERIVE_PARAMS extends CK_IKE1_EXTENDED_DERIVE_PARAMSValue {}
  class CK_ASYNC_DATA extends CryptokiStructure<
    { ulVersion: typeof CK_ULONG; pValue: typeof CK_BYTE_PTR; ulValue: typeof CK_ULONG; hObject: typeof CK_OBJECT_HANDLE; hAdditionalObject: typeof CK_OBJECT_HANDLE },
    [ulVersion?: FieldInput<typeof CK_ULONG>, pValue?: FieldInput<typeof CK_BYTE_PTR>, ulValue?: FieldInput<typeof CK_ULONG>, hObject?: FieldInput<typeof CK_OBJECT_HANDLE>, hAdditionalObject?: FieldInput<typeof CK_OBJECT_HANDLE>]
  > {}
  interface CK_ASYNC_DATA extends CK_ASYNC_DATAValue {}
  class CK_SIGN_ADDITIONAL_CONTEXT extends CryptokiStructure<
    { hedgeVariant: typeof CK_HEDGE_TYPE; pContext: typeof CK_BYTE_PTR; ulContextLen: typeof CK_ULONG },
    [hedgeVariant?: FieldInput<typeof CK_HEDGE_TYPE>, pContext?: FieldInput<typeof CK_BYTE_PTR>, ulContextLen?: FieldInput<typeof CK_ULONG>]
  > {}
  interface CK_SIGN_ADDITIONAL_CONTEXT extends CK_SIGN_ADDITIONAL_CONTEXTValue {}
  class CK_HASH_SIGN_ADDITIONAL_CONTEXT extends CryptokiStructure<
    { hedgeVariant: typeof CK_HEDGE_TYPE; pContext: typeof CK_BYTE_PTR; ulContextLen: typeof CK_ULONG; hash: typeof CK_MECHANISM_TYPE },
    [hedgeVariant?: FieldInput<typeof CK_HEDGE_TYPE>, pContext?: FieldInput<typeof CK_BYTE_PTR>, ulContextLen?: FieldInput<typeof CK_ULONG>, hash?: FieldInput<typeof CK_MECHANISM_TYPE>]
  > {}
  interface CK_HASH_SIGN_ADDITIONAL_CONTEXT extends CK_HASH_SIGN_ADDITIONAL_CONTEXTValue {}
  class CK_FUNCTION_LIST extends CryptokiStructure<
    {
      version: typeof CK_VERSION;
      C_Initialize: CryptokiTypes["CK_C_Initialize"];
      C_Finalize: CryptokiTypes["CK_C_Finalize"];
      C_GetInfo: CryptokiTypes["CK_C_GetInfo"];
      C_GetFunctionList: CryptokiTypes["CK_C_GetFunctionList"];
      C_GetSlotList: CryptokiTypes["CK_C_GetSlotList"];
      C_GetSlotInfo: CryptokiTypes["CK_C_GetSlotInfo"];
      C_GetTokenInfo: CryptokiTypes["CK_C_GetTokenInfo"];
      C_GetMechanismList: CryptokiTypes["CK_C_GetMechanismList"];
      C_GetMechanismInfo: CryptokiTypes["CK_C_GetMechanismInfo"];
      C_InitToken: CryptokiTypes["CK_C_InitToken"];
      C_InitPIN: CryptokiTypes["CK_C_InitPIN"];
      C_SetPIN: CryptokiTypes["CK_C_SetPIN"];
      C_OpenSession: CryptokiTypes["CK_C_OpenSession"];
      C_CloseSession: CryptokiTypes["CK_C_CloseSession"];
      C_CloseAllSessions: CryptokiTypes["CK_C_CloseAllSessions"];
      C_GetSessionInfo: CryptokiTypes["CK_C_GetSessionInfo"];
      C_GetOperationState: CryptokiTypes["CK_C_GetOperationState"];
      C_SetOperationState: CryptokiTypes["CK_C_SetOperationState"];
      C_Login: CryptokiTypes["CK_C_Login"];
      C_Logout: CryptokiTypes["CK_C_Logout"];
      C_CreateObject: CryptokiTypes["CK_C_CreateObject"];
      C_CopyObject: CryptokiTypes["CK_C_CopyObject"];
      C_DestroyObject: CryptokiTypes["CK_C_DestroyObject"];
      C_GetObjectSize: CryptokiTypes["CK_C_GetObjectSize"];
      C_GetAttributeValue: CryptokiTypes["CK_C_GetAttributeValue"];
      C_SetAttributeValue: CryptokiTypes["CK_C_SetAttributeValue"];
      C_FindObjectsInit: CryptokiTypes["CK_C_FindObjectsInit"];
      C_FindObjects: CryptokiTypes["CK_C_FindObjects"];
      C_FindObjectsFinal: CryptokiTypes["CK_C_FindObjectsFinal"];
      C_EncryptInit: CryptokiTypes["CK_C_EncryptInit"];
      C_Encrypt: CryptokiTypes["CK_C_Encrypt"];
      C_EncryptUpdate: CryptokiTypes["CK_C_EncryptUpdate"];
      C_EncryptFinal: CryptokiTypes["CK_C_EncryptFinal"];
      C_DecryptInit: CryptokiTypes["CK_C_DecryptInit"];
      C_Decrypt: CryptokiTypes["CK_C_Decrypt"];
      C_DecryptUpdate: CryptokiTypes["CK_C_DecryptUpdate"];
      C_DecryptFinal: CryptokiTypes["CK_C_DecryptFinal"];
      C_DigestInit: CryptokiTypes["CK_C_DigestInit"];
      C_Digest: CryptokiTypes["CK_C_Digest"];
      C_DigestUpdate: CryptokiTypes["CK_C_DigestUpdate"];
      C_DigestKey: CryptokiTypes["CK_C_DigestKey"];
      C_DigestFinal: CryptokiTypes["CK_C_DigestFinal"];
      C_SignInit: CryptokiTypes["CK_C_SignInit"];
      C_Sign: CryptokiTypes["CK_C_Sign"];
      C_SignUpdate: CryptokiTypes["CK_C_SignUpdate"];
      C_SignFinal: CryptokiTypes["CK_C_SignFinal"];
      C_SignRecoverInit: CryptokiTypes["CK_C_SignRecoverInit"];
      C_SignRecover: CryptokiTypes["CK_C_SignRecover"];
      C_VerifyInit: CryptokiTypes["CK_C_VerifyInit"];
      C_Verify: CryptokiTypes["CK_C_Verify"];
      C_VerifyUpdate: CryptokiTypes["CK_C_VerifyUpdate"];
      C_VerifyFinal: CryptokiTypes["CK_C_VerifyFinal"];
      C_VerifyRecoverInit: CryptokiTypes["CK_C_VerifyRecoverInit"];
      C_VerifyRecover: CryptokiTypes["CK_C_VerifyRecover"];
      C_DigestEncryptUpdate: CryptokiTypes["CK_C_DigestEncryptUpdate"];
      C_DecryptDigestUpdate: CryptokiTypes["CK_C_DecryptDigestUpdate"];
      C_SignEncryptUpdate: CryptokiTypes["CK_C_SignEncryptUpdate"];
      C_DecryptVerifyUpdate: CryptokiTypes["CK_C_DecryptVerifyUpdate"];
      C_GenerateKey: CryptokiTypes["CK_C_GenerateKey"];
      C_GenerateKeyPair: CryptokiTypes["CK_C_GenerateKeyPair"];
      C_WrapKey: CryptokiTypes["CK_C_WrapKey"];
      C_UnwrapKey: CryptokiTypes["CK_C_UnwrapKey"];
      C_DeriveKey: CryptokiTypes["CK_C_DeriveKey"];
      C_SeedRandom: CryptokiTypes["CK_C_SeedRandom"];
      C_GenerateRandom: CryptokiTypes["CK_C_GenerateRandom"];
      C_GetFunctionStatus: CryptokiTypes["CK_C_GetFunctionStatus"];
      C_CancelFunction: CryptokiTypes["CK_C_CancelFunction"];
      C_WaitForSlotEvent: CryptokiTypes["CK_C_WaitForSlotEvent"];
    },
    [
      version?: FieldInput<typeof CK_VERSION>,
      C_Initialize?: FieldInput<CryptokiTypes["CK_C_Initialize"]>,
      C_Finalize?: FieldInput<CryptokiTypes["CK_C_Finalize"]>,
      C_GetInfo?: FieldInput<CryptokiTypes["CK_C_GetInfo"]>,
      C_GetFunctionList?: FieldInput<CryptokiTypes["CK_C_GetFunctionList"]>,
      C_GetSlotList?: FieldInput<CryptokiTypes["CK_C_GetSlotList"]>,
      C_GetSlotInfo?: FieldInput<CryptokiTypes["CK_C_GetSlotInfo"]>,
      C_GetTokenInfo?: FieldInput<CryptokiTypes["CK_C_GetTokenInfo"]>,
      C_GetMechanismList?: FieldInput<CryptokiTypes["CK_C_GetMechanismList"]>,
      C_GetMechanismInfo?: FieldInput<CryptokiTypes["CK_C_GetMechanismInfo"]>,
      C_InitToken?: FieldInput<CryptokiTypes["CK_C_InitToken"]>,
      C_InitPIN?: FieldInput<CryptokiTypes["CK_C_InitPIN"]>,
      C_SetPIN?: FieldInput<CryptokiTypes["CK_C_SetPIN"]>,
      C_OpenSession?: FieldInput<CryptokiTypes["CK_C_OpenSession"]>,
      C_CloseSession?: FieldInput<CryptokiTypes["CK_C_CloseSession"]>,
      C_CloseAllSessions?: FieldInput<CryptokiTypes["CK_C_CloseAllSessions"]>,
      C_GetSessionInfo?: FieldInput<CryptokiTypes["CK_C_GetSessionInfo"]>,
      C_GetOperationState?: FieldInput<CryptokiTypes["CK_C_GetOperationState"]>,
      C_SetOperationState?: FieldInput<CryptokiTypes["CK_C_SetOperationState"]>,
      C_Login?: FieldInput<CryptokiTypes["CK_C_Login"]>,
      C_Logout?: FieldInput<CryptokiTypes["CK_C_Logout"]>,
      C_CreateObject?: FieldInput<CryptokiTypes["CK_C_CreateObject"]>,
      C_CopyObject?: FieldInput<CryptokiTypes["CK_C_CopyObject"]>,
      C_DestroyObject?: FieldInput<CryptokiTypes["CK_C_DestroyObject"]>,
      C_GetObjectSize?: FieldInput<CryptokiTypes["CK_C_GetObjectSize"]>,
      C_GetAttributeValue?: FieldInput<CryptokiTypes["CK_C_GetAttributeValue"]>,
      C_SetAttributeValue?: FieldInput<CryptokiTypes["CK_C_SetAttributeValue"]>,
      C_FindObjectsInit?: FieldInput<CryptokiTypes["CK_C_FindObjectsInit"]>,
      C_FindObjects?: FieldInput<CryptokiTypes["CK_C_FindObjects"]>,
      C_FindObjectsFinal?: FieldInput<CryptokiTypes["CK_C_FindObjectsFinal"]>,
      C_EncryptInit?: FieldInput<CryptokiTypes["CK_C_EncryptInit"]>,
      C_Encrypt?: FieldInput<CryptokiTypes["CK_C_Encrypt"]>,
      C_EncryptUpdate?: FieldInput<CryptokiTypes["CK_C_EncryptUpdate"]>,
      C_EncryptFinal?: FieldInput<CryptokiTypes["CK_C_EncryptFinal"]>,
      C_DecryptInit?: FieldInput<CryptokiTypes["CK_C_DecryptInit"]>,
      C_Decrypt?: FieldInput<CryptokiTypes["CK_C_Decrypt"]>,
      C_DecryptUpdate?: FieldInput<CryptokiTypes["CK_C_DecryptUpdate"]>,
      C_DecryptFinal?: FieldInput<CryptokiTypes["CK_C_DecryptFinal"]>,
      C_DigestInit?: FieldInput<CryptokiTypes["CK_C_DigestInit"]>,
      C_Digest?: FieldInput<CryptokiTypes["CK_C_Digest"]>,
      C_DigestUpdate?: FieldInput<CryptokiTypes["CK_C_DigestUpdate"]>,
      C_DigestKey?: FieldInput<CryptokiTypes["CK_C_DigestKey"]>,
      C_DigestFinal?: FieldInput<CryptokiTypes["CK_C_DigestFinal"]>,
      C_SignInit?: FieldInput<CryptokiTypes["CK_C_SignInit"]>,
      C_Sign?: FieldInput<CryptokiTypes["CK_C_Sign"]>,
      C_SignUpdate?: FieldInput<CryptokiTypes["CK_C_SignUpdate"]>,
      C_SignFinal?: FieldInput<CryptokiTypes["CK_C_SignFinal"]>,
      C_SignRecoverInit?: FieldInput<CryptokiTypes["CK_C_SignRecoverInit"]>,
      C_SignRecover?: FieldInput<CryptokiTypes["CK_C_SignRecover"]>,
      C_VerifyInit?: FieldInput<CryptokiTypes["CK_C_VerifyInit"]>,
      C_Verify?: FieldInput<CryptokiTypes["CK_C_Verify"]>,
      C_VerifyUpdate?: FieldInput<CryptokiTypes["CK_C_VerifyUpdate"]>,
      C_VerifyFinal?: FieldInput<CryptokiTypes["CK_C_VerifyFinal"]>,
      C_VerifyRecoverInit?: FieldInput<CryptokiTypes["CK_C_VerifyRecoverInit"]>,
      C_VerifyRecover?: FieldInput<CryptokiTypes["CK_C_VerifyRecover"]>,
      C_DigestEncryptUpdate?: FieldInput<CryptokiTypes["CK_C_DigestEncryptUpdate"]>,
      C_DecryptDigestUpdate?: FieldInput<CryptokiTypes["CK_C_DecryptDigestUpdate"]>,
      C_SignEncryptUpdate?: FieldInput<CryptokiTypes["CK_C_SignEncryptUpdate"]>,
      C_DecryptVerifyUpdate?: FieldInput<CryptokiTypes["CK_C_DecryptVerifyUpdate"]>,
      C_GenerateKey?: FieldInput<CryptokiTypes["CK_C_GenerateKey"]>,
      C_GenerateKeyPair?: FieldInput<CryptokiTypes["CK_C_GenerateKeyPair"]>,
      C_WrapKey?: FieldInput<CryptokiTypes["CK_C_WrapKey"]>,
      C_UnwrapKey?: FieldInput<CryptokiTypes["CK_C_UnwrapKey"]>,
      C_DeriveKey?: FieldInput<CryptokiTypes["CK_C_DeriveKey"]>,
      C_SeedRandom?: FieldInput<CryptokiTypes["CK_C_SeedRandom"]>,
      C_GenerateRandom?: FieldInput<CryptokiTypes["CK_C_GenerateRandom"]>,
      C_GetFunctionStatus?: FieldInput<CryptokiTypes["CK_C_GetFunctionStatus"]>,
      C_CancelFunction?: FieldInput<CryptokiTypes["CK_C_CancelFunction"]>,
      C_WaitForSlotEvent?: FieldInput<CryptokiTypes["CK_C_WaitForSlotEvent"]>,
    ]
  > {}
  interface CK_FUNCTION_LIST extends CK_FUNCTION_LISTValue {}
  class CK_FUNCTION_LIST_3_0 extends CryptokiStructure<
    {
      version: typeof CK_VERSION;
      C_Initialize: CryptokiTypes["CK_C_Initialize"];
      C_Finalize: CryptokiTypes["CK_C_Finalize"];
      C_GetInfo: CryptokiTypes["CK_C_GetInfo"];
      C_GetFunctionList: CryptokiTypes["CK_C_GetFunctionList"];
      C_GetSlotList: CryptokiTypes["CK_C_GetSlotList"];
      C_GetSlotInfo: CryptokiTypes["CK_C_GetSlotInfo"];
      C_GetTokenInfo: CryptokiTypes["CK_C_GetTokenInfo"];
      C_GetMechanismList: CryptokiTypes["CK_C_GetMechanismList"];
      C_GetMechanismInfo: CryptokiTypes["CK_C_GetMechanismInfo"];
      C_InitToken: CryptokiTypes["CK_C_InitToken"];
      C_InitPIN: CryptokiTypes["CK_C_InitPIN"];
      C_SetPIN: CryptokiTypes["CK_C_SetPIN"];
      C_OpenSession: CryptokiTypes["CK_C_OpenSession"];
      C_CloseSession: CryptokiTypes["CK_C_CloseSession"];
      C_CloseAllSessions: CryptokiTypes["CK_C_CloseAllSessions"];
      C_GetSessionInfo: CryptokiTypes["CK_C_GetSessionInfo"];
      C_GetOperationState: CryptokiTypes["CK_C_GetOperationState"];
      C_SetOperationState: CryptokiTypes["CK_C_SetOperationState"];
      C_Login: CryptokiTypes["CK_C_Login"];
      C_Logout: CryptokiTypes["CK_C_Logout"];
      C_CreateObject: CryptokiTypes["CK_C_CreateObject"];
      C_CopyObject: CryptokiTypes["CK_C_CopyObject"];
      C_DestroyObject: CryptokiTypes["CK_C_DestroyObject"];
      C_GetObjectSize: CryptokiTypes["CK_C_GetObjectSize"];
      C_GetAttributeValue: CryptokiTypes["CK_C_GetAttributeValue"];
      C_SetAttributeValue: CryptokiTypes["CK_C_SetAttributeValue"];
      C_FindObjectsInit: CryptokiTypes["CK_C_FindObjectsInit"];
      C_FindObjects: CryptokiTypes["CK_C_FindObjects"];
      C_FindObjectsFinal: CryptokiTypes["CK_C_FindObjectsFinal"];
      C_EncryptInit: CryptokiTypes["CK_C_EncryptInit"];
      C_Encrypt: CryptokiTypes["CK_C_Encrypt"];
      C_EncryptUpdate: CryptokiTypes["CK_C_EncryptUpdate"];
      C_EncryptFinal: CryptokiTypes["CK_C_EncryptFinal"];
      C_DecryptInit: CryptokiTypes["CK_C_DecryptInit"];
      C_Decrypt: CryptokiTypes["CK_C_Decrypt"];
      C_DecryptUpdate: CryptokiTypes["CK_C_DecryptUpdate"];
      C_DecryptFinal: CryptokiTypes["CK_C_DecryptFinal"];
      C_DigestInit: CryptokiTypes["CK_C_DigestInit"];
      C_Digest: CryptokiTypes["CK_C_Digest"];
      C_DigestUpdate: CryptokiTypes["CK_C_DigestUpdate"];
      C_DigestKey: CryptokiTypes["CK_C_DigestKey"];
      C_DigestFinal: CryptokiTypes["CK_C_DigestFinal"];
      C_SignInit: CryptokiTypes["CK_C_SignInit"];
      C_Sign: CryptokiTypes["CK_C_Sign"];
      C_SignUpdate: CryptokiTypes["CK_C_SignUpdate"];
      C_SignFinal: CryptokiTypes["CK_C_SignFinal"];
      C_SignRecoverInit: CryptokiTypes["CK_C_SignRecoverInit"];
      C_SignRecover: CryptokiTypes["CK_C_SignRecover"];
      C_VerifyInit: CryptokiTypes["CK_C_VerifyInit"];
      C_Verify: CryptokiTypes["CK_C_Verify"];
      C_VerifyUpdate: CryptokiTypes["CK_C_VerifyUpdate"];
      C_VerifyFinal: CryptokiTypes["CK_C_VerifyFinal"];
      C_VerifyRecoverInit: CryptokiTypes["CK_C_VerifyRecoverInit"];
      C_VerifyRecover: CryptokiTypes["CK_C_VerifyRecover"];
      C_DigestEncryptUpdate: CryptokiTypes["CK_C_DigestEncryptUpdate"];
      C_DecryptDigestUpdate: CryptokiTypes["CK_C_DecryptDigestUpdate"];
      C_SignEncryptUpdate: CryptokiTypes["CK_C_SignEncryptUpdate"];
      C_DecryptVerifyUpdate: CryptokiTypes["CK_C_DecryptVerifyUpdate"];
      C_GenerateKey: CryptokiTypes["CK_C_GenerateKey"];
      C_GenerateKeyPair: CryptokiTypes["CK_C_GenerateKeyPair"];
      C_WrapKey: CryptokiTypes["CK_C_WrapKey"];
      C_UnwrapKey: CryptokiTypes["CK_C_UnwrapKey"];
      C_DeriveKey: CryptokiTypes["CK_C_DeriveKey"];
      C_SeedRandom: CryptokiTypes["CK_C_SeedRandom"];
      C_GenerateRandom: CryptokiTypes["CK_C_GenerateRandom"];
      C_GetFunctionStatus: CryptokiTypes["CK_C_GetFunctionStatus"];
      C_CancelFunction: CryptokiTypes["CK_C_CancelFunction"];
      C_WaitForSlotEvent: CryptokiTypes["CK_C_WaitForSlotEvent"];
      C_GetInterfaceList: CryptokiTypes["CK_C_GetInterfaceList"];
      C_GetInterface: CryptokiTypes["CK_C_GetInterface"];
      C_LoginUser: CryptokiTypes["CK_C_LoginUser"];
      C_SessionCancel: CryptokiTypes["CK_C_SessionCancel"];
      C_MessageEncryptInit: CryptokiTypes["CK_C_MessageEncryptInit"];
      C_EncryptMessage: CryptokiTypes["CK_C_EncryptMessage"];
      C_EncryptMessageBegin: CryptokiTypes["CK_C_EncryptMessageBegin"];
      C_EncryptMessageNext: CryptokiTypes["CK_C_EncryptMessageNext"];
      C_MessageEncryptFinal: CryptokiTypes["CK_C_MessageEncryptFinal"];
      C_MessageDecryptInit: CryptokiTypes["CK_C_MessageDecryptInit"];
      C_DecryptMessage: CryptokiTypes["CK_C_DecryptMessage"];
      C_DecryptMessageBegin: CryptokiTypes["CK_C_DecryptMessageBegin"];
      C_DecryptMessageNext: CryptokiTypes["CK_C_DecryptMessageNext"];
      C_MessageDecryptFinal: CryptokiTypes["CK_C_MessageDecryptFinal"];
      C_MessageSignInit: CryptokiTypes["CK_C_MessageSignInit"];
      C_SignMessage: CryptokiTypes["CK_C_SignMessage"];
      C_SignMessageBegin: CryptokiTypes["CK_C_SignMessageBegin"];
      C_SignMessageNext: CryptokiTypes["CK_C_SignMessageNext"];
      C_MessageSignFinal: CryptokiTypes["CK_C_MessageSignFinal"];
      C_MessageVerifyInit: CryptokiTypes["CK_C_MessageVerifyInit"];
      C_VerifyMessage: CryptokiTypes["CK_C_VerifyMessage"];
      C_VerifyMessageBegin: CryptokiTypes["CK_C_VerifyMessageBegin"];
      C_VerifyMessageNext: CryptokiTypes["CK_C_VerifyMessageNext"];
      C_MessageVerifyFinal: CryptokiTypes["CK_C_MessageVerifyFinal"];
    },
    [
      version?: FieldInput<typeof CK_VERSION>,
      C_Initialize?: FieldInput<CryptokiTypes["CK_C_Initialize"]>,
      C_Finalize?: FieldInput<CryptokiTypes["CK_C_Finalize"]>,
      C_GetInfo?: FieldInput<CryptokiTypes["CK_C_GetInfo"]>,
      C_GetFunctionList?: FieldInput<CryptokiTypes["CK_C_GetFunctionList"]>,
      C_GetSlotList?: FieldInput<CryptokiTypes["CK_C_GetSlotList"]>,
      C_GetSlotInfo?: FieldInput<CryptokiTypes["CK_C_GetSlotInfo"]>,
      C_GetTokenInfo?: FieldInput<CryptokiTypes["CK_C_GetTokenInfo"]>,
      C_GetMechanismList?: FieldInput<CryptokiTypes["CK_C_GetMechanismList"]>,
      C_GetMechanismInfo?: FieldInput<CryptokiTypes["CK_C_GetMechanismInfo"]>,
      C_InitToken?: FieldInput<CryptokiTypes["CK_C_InitToken"]>,
      C_InitPIN?: FieldInput<CryptokiTypes["CK_C_InitPIN"]>,
      C_SetPIN?: FieldInput<CryptokiTypes["CK_C_SetPIN"]>,
      C_OpenSession?: FieldInput<CryptokiTypes["CK_C_OpenSession"]>,
      C_CloseSession?: FieldInput<CryptokiTypes["CK_C_CloseSession"]>,
      C_CloseAllSessions?: FieldInput<CryptokiTypes["CK_C_CloseAllSessions"]>,
      C_GetSessionInfo?: FieldInput<CryptokiTypes["CK_C_GetSessionInfo"]>,
      C_GetOperationState?: FieldInput<CryptokiTypes["CK_C_GetOperationState"]>,
      C_SetOperationState?: FieldInput<CryptokiTypes["CK_C_SetOperationState"]>,
      C_Login?: FieldInput<CryptokiTypes["CK_C_Login"]>,
      C_Logout?: FieldInput<CryptokiTypes["CK_C_Logout"]>,
      C_CreateObject?: FieldInput<CryptokiTypes["CK_C_CreateObject"]>,
      C_CopyObject?: FieldInput<CryptokiTypes["CK_C_CopyObject"]>,
      C_DestroyObject?: FieldInput<CryptokiTypes["CK_C_DestroyObject"]>,
      C_GetObjectSize?: FieldInput<CryptokiTypes["CK_C_GetObjectSize"]>,
      C_GetAttributeValue?: FieldInput<CryptokiTypes["CK_C_GetAttributeValue"]>,
      C_SetAttributeValue?: FieldInput<CryptokiTypes["CK_C_SetAttributeValue"]>,
      C_FindObjectsInit?: FieldInput<CryptokiTypes["CK_C_FindObjectsInit"]>,
      C_FindObjects?: FieldInput<CryptokiTypes["CK_C_FindObjects"]>,
      C_FindObjectsFinal?: FieldInput<CryptokiTypes["CK_C_FindObjectsFinal"]>,
      C_EncryptInit?: FieldInput<CryptokiTypes["CK_C_EncryptInit"]>,
      C_Encrypt?: FieldInput<CryptokiTypes["CK_C_Encrypt"]>,
      C_EncryptUpdate?: FieldInput<CryptokiTypes["CK_C_EncryptUpdate"]>,
      C_EncryptFinal?: FieldInput<CryptokiTypes["CK_C_EncryptFinal"]>,
      C_DecryptInit?: FieldInput<CryptokiTypes["CK_C_DecryptInit"]>,
      C_Decrypt?: FieldInput<CryptokiTypes["CK_C_Decrypt"]>,
      C_DecryptUpdate?: FieldInput<CryptokiTypes["CK_C_DecryptUpdate"]>,
      C_DecryptFinal?: FieldInput<CryptokiTypes["CK_C_DecryptFinal"]>,
      C_DigestInit?: FieldInput<CryptokiTypes["CK_C_DigestInit"]>,
      C_Digest?: FieldInput<CryptokiTypes["CK_C_Digest"]>,
      C_DigestUpdate?: FieldInput<CryptokiTypes["CK_C_DigestUpdate"]>,
      C_DigestKey?: FieldInput<CryptokiTypes["CK_C_DigestKey"]>,
      C_DigestFinal?: FieldInput<CryptokiTypes["CK_C_DigestFinal"]>,
      C_SignInit?: FieldInput<CryptokiTypes["CK_C_SignInit"]>,
      C_Sign?: FieldInput<CryptokiTypes["CK_C_Sign"]>,
      C_SignUpdate?: FieldInput<CryptokiTypes["CK_C_SignUpdate"]>,
      C_SignFinal?: FieldInput<CryptokiTypes["CK_C_SignFinal"]>,
      C_SignRecoverInit?: FieldInput<CryptokiTypes["CK_C_SignRecoverInit"]>,
      C_SignRecover?: FieldInput<CryptokiTypes["CK_C_SignRecover"]>,
      C_VerifyInit?: FieldInput<CryptokiTypes["CK_C_VerifyInit"]>,
      C_Verify?: FieldInput<CryptokiTypes["CK_C_Verify"]>,
      C_VerifyUpdate?: FieldInput<CryptokiTypes["CK_C_VerifyUpdate"]>,
      C_VerifyFinal?: FieldInput<CryptokiTypes["CK_C_VerifyFinal"]>,
      C_VerifyRecoverInit?: FieldInput<CryptokiTypes["CK_C_VerifyRecoverInit"]>,
      C_VerifyRecover?: FieldInput<CryptokiTypes["CK_C_VerifyRecover"]>,
      C_DigestEncryptUpdate?: FieldInput<CryptokiTypes["CK_C_DigestEncryptUpdate"]>,
      C_DecryptDigestUpdate?: FieldInput<CryptokiTypes["CK_C_DecryptDigestUpdate"]>,
      C_SignEncryptUpdate?: FieldInput<CryptokiTypes["CK_C_SignEncryptUpdate"]>,
      C_DecryptVerifyUpdate?: FieldInput<CryptokiTypes["CK_C_DecryptVerifyUpdate"]>,
      C_GenerateKey?: FieldInput<CryptokiTypes["CK_C_GenerateKey"]>,
      C_GenerateKeyPair?: FieldInput<CryptokiTypes["CK_C_GenerateKeyPair"]>,
      C_WrapKey?: FieldInput<CryptokiTypes["CK_C_WrapKey"]>,
      C_UnwrapKey?: FieldInput<CryptokiTypes["CK_C_UnwrapKey"]>,
      C_DeriveKey?: FieldInput<CryptokiTypes["CK_C_DeriveKey"]>,
      C_SeedRandom?: FieldInput<CryptokiTypes["CK_C_SeedRandom"]>,
      C_GenerateRandom?: FieldInput<CryptokiTypes["CK_C_GenerateRandom"]>,
      C_GetFunctionStatus?: FieldInput<CryptokiTypes["CK_C_GetFunctionStatus"]>,
      C_CancelFunction?: FieldInput<CryptokiTypes["CK_C_CancelFunction"]>,
      C_WaitForSlotEvent?: FieldInput<CryptokiTypes["CK_C_WaitForSlotEvent"]>,
      C_GetInterfaceList?: FieldInput<CryptokiTypes["CK_C_GetInterfaceList"]>,
      C_GetInterface?: FieldInput<CryptokiTypes["CK_C_GetInterface"]>,
      C_LoginUser?: FieldInput<CryptokiTypes["CK_C_LoginUser"]>,
      C_SessionCancel?: FieldInput<CryptokiTypes["CK_C_SessionCancel"]>,
      C_MessageEncryptInit?: FieldInput<CryptokiTypes["CK_C_MessageEncryptInit"]>,
      C_EncryptMessage?: FieldInput<CryptokiTypes["CK_C_EncryptMessage"]>,
      C_EncryptMessageBegin?: FieldInput<CryptokiTypes["CK_C_EncryptMessageBegin"]>,
      C_EncryptMessageNext?: FieldInput<CryptokiTypes["CK_C_EncryptMessageNext"]>,
      C_MessageEncryptFinal?: FieldInput<CryptokiTypes["CK_C_MessageEncryptFinal"]>,
      C_MessageDecryptInit?: FieldInput<CryptokiTypes["CK_C_MessageDecryptInit"]>,
      C_DecryptMessage?: FieldInput<CryptokiTypes["CK_C_DecryptMessage"]>,
      C_DecryptMessageBegin?: FieldInput<CryptokiTypes["CK_C_DecryptMessageBegin"]>,
      C_DecryptMessageNext?: FieldInput<CryptokiTypes["CK_C_DecryptMessageNext"]>,
      C_MessageDecryptFinal?: FieldInput<CryptokiTypes["CK_C_MessageDecryptFinal"]>,
      C_MessageSignInit?: FieldInput<CryptokiTypes["CK_C_MessageSignInit"]>,
      C_SignMessage?: FieldInput<CryptokiTypes["CK_C_SignMessage"]>,
      C_SignMessageBegin?: FieldInput<CryptokiTypes["CK_C_SignMessageBegin"]>,
      C_SignMessageNext?: FieldInput<CryptokiTypes["CK_C_SignMessageNext"]>,
      C_MessageSignFinal?: FieldInput<CryptokiTypes["CK_C_MessageSignFinal"]>,
      C_MessageVerifyInit?: FieldInput<CryptokiTypes["CK_C_MessageVerifyInit"]>,
      C_VerifyMessage?: FieldInput<CryptokiTypes["CK_C_VerifyMessage"]>,
      C_VerifyMessageBegin?: FieldInput<CryptokiTypes["CK_C_VerifyMessageBegin"]>,
      C_VerifyMessageNext?: FieldInput<CryptokiTypes["CK_C_VerifyMessageNext"]>,
      C_MessageVerifyFinal?: FieldInput<CryptokiTypes["CK_C_MessageVerifyFinal"]>,
    ]
  > {}
  interface CK_FUNCTION_LIST_3_0 extends CK_FUNCTION_LIST_3_0Value {}
  class CK_FUNCTION_LIST_3_2 extends CryptokiStructure<
    {
      version: typeof CK_VERSION;
      C_Initialize: CryptokiTypes["CK_C_Initialize"];
      C_Finalize: CryptokiTypes["CK_C_Finalize"];
      C_GetInfo: CryptokiTypes["CK_C_GetInfo"];
      C_GetFunctionList: CryptokiTypes["CK_C_GetFunctionList"];
      C_GetSlotList: CryptokiTypes["CK_C_GetSlotList"];
      C_GetSlotInfo: CryptokiTypes["CK_C_GetSlotInfo"];
      C_GetTokenInfo: CryptokiTypes["CK_C_GetTokenInfo"];
      C_GetMechanismList: CryptokiTypes["CK_C_GetMechanismList"];
      C_GetMechanismInfo: CryptokiTypes["CK_C_GetMechanismInfo"];
      C_InitToken: CryptokiTypes["CK_C_InitToken"];
      C_InitPIN: CryptokiTypes["CK_C_InitPIN"];
      C_SetPIN: CryptokiTypes["CK_C_SetPIN"];
      C_OpenSession: CryptokiTypes["CK_C_OpenSession"];
      C_CloseSession: CryptokiTypes["CK_C_CloseSession"];
      C_CloseAllSessions: CryptokiTypes["CK_C_CloseAllSessions"];
      C_GetSessionInfo: CryptokiTypes["CK_C_GetSessionInfo"];
      C_GetOperationState: CryptokiTypes["CK_C_GetOperationState"];
      C_SetOperationState: CryptokiTypes["CK_C_SetOperationState"];
      C_Login: CryptokiTypes["CK_C_Login"];
      C_Logout: CryptokiTypes["CK_C_Logout"];
      C_CreateObject: CryptokiTypes["CK_C_CreateObject"];
      C_CopyObject: CryptokiTypes["CK_C_CopyObject"];
      C_DestroyObject: CryptokiTypes["CK_C_DestroyObject"];
      C_GetObjectSize: CryptokiTypes["CK_C_GetObjectSize"];
      C_GetAttributeValue: CryptokiTypes["CK_C_GetAttributeValue"];
      C_SetAttributeValue: CryptokiTypes["CK_C_SetAttributeValue"];
      C_FindObjectsInit: CryptokiTypes["CK_C_FindObjectsInit"];
      C_FindObjects: CryptokiTypes["CK_C_FindObjects"];
      C_FindObjectsFinal: CryptokiTypes["CK_C_FindObjectsFinal"];
      C_EncryptInit: CryptokiTypes["CK_C_EncryptInit"];
      C_Encrypt: CryptokiTypes["CK_C_Encrypt"];
      C_EncryptUpdate: CryptokiTypes["CK_C_EncryptUpdate"];
      C_EncryptFinal: CryptokiTypes["CK_C_EncryptFinal"];
      C_DecryptInit: CryptokiTypes["CK_C_DecryptInit"];
      C_Decrypt: CryptokiTypes["CK_C_Decrypt"];
      C_DecryptUpdate: CryptokiTypes["CK_C_DecryptUpdate"];
      C_DecryptFinal: CryptokiTypes["CK_C_DecryptFinal"];
      C_DigestInit: CryptokiTypes["CK_C_DigestInit"];
      C_Digest: CryptokiTypes["CK_C_Digest"];
      C_DigestUpdate: CryptokiTypes["CK_C_DigestUpdate"];
      C_DigestKey: CryptokiTypes["CK_C_DigestKey"];
      C_DigestFinal: CryptokiTypes["CK_C_DigestFinal"];
      C_SignInit: CryptokiTypes["CK_C_SignInit"];
      C_Sign: CryptokiTypes["CK_C_Sign"];
      C_SignUpdate: CryptokiTypes["CK_C_SignUpdate"];
      C_SignFinal: CryptokiTypes["CK_C_SignFinal"];
      C_SignRecoverInit: CryptokiTypes["CK_C_SignRecoverInit"];
      C_SignRecover: CryptokiTypes["CK_C_SignRecover"];
      C_VerifyInit: CryptokiTypes["CK_C_VerifyInit"];
      C_Verify: CryptokiTypes["CK_C_Verify"];
      C_VerifyUpdate: CryptokiTypes["CK_C_VerifyUpdate"];
      C_VerifyFinal: CryptokiTypes["CK_C_VerifyFinal"];
      C_VerifyRecoverInit: CryptokiTypes["CK_C_VerifyRecoverInit"];
      C_VerifyRecover: CryptokiTypes["CK_C_VerifyRecover"];
      C_DigestEncryptUpdate: CryptokiTypes["CK_C_DigestEncryptUpdate"];
      C_DecryptDigestUpdate: CryptokiTypes["CK_C_DecryptDigestUpdate"];
      C_SignEncryptUpdate: CryptokiTypes["CK_C_SignEncryptUpdate"];
      C_DecryptVerifyUpdate: CryptokiTypes["CK_C_DecryptVerifyUpdate"];
      C_GenerateKey: CryptokiTypes["CK_C_GenerateKey"];
      C_GenerateKeyPair: CryptokiTypes["CK_C_GenerateKeyPair"];
      C_WrapKey: CryptokiTypes["CK_C_WrapKey"];
      C_UnwrapKey: CryptokiTypes["CK_C_UnwrapKey"];
      C_DeriveKey: CryptokiTypes["CK_C_DeriveKey"];
      C_SeedRandom: CryptokiTypes["CK_C_SeedRandom"];
      C_GenerateRandom: CryptokiTypes["CK_C_GenerateRandom"];
      C_GetFunctionStatus: CryptokiTypes["CK_C_GetFunctionStatus"];
      C_CancelFunction: CryptokiTypes["CK_C_CancelFunction"];
      C_WaitForSlotEvent: CryptokiTypes["CK_C_WaitForSlotEvent"];
      C_GetInterfaceList: CryptokiTypes["CK_C_GetInterfaceList"];
      C_GetInterface: CryptokiTypes["CK_C_GetInterface"];
      C_LoginUser: CryptokiTypes["CK_C_LoginUser"];
      C_SessionCancel: CryptokiTypes["CK_C_SessionCancel"];
      C_MessageEncryptInit: CryptokiTypes["CK_C_MessageEncryptInit"];
      C_EncryptMessage: CryptokiTypes["CK_C_EncryptMessage"];
      C_EncryptMessageBegin: CryptokiTypes["CK_C_EncryptMessageBegin"];
      C_EncryptMessageNext: CryptokiTypes["CK_C_EncryptMessageNext"];
      C_MessageEncryptFinal: CryptokiTypes["CK_C_MessageEncryptFinal"];
      C_MessageDecryptInit: CryptokiTypes["CK_C_MessageDecryptInit"];
      C_DecryptMessage: CryptokiTypes["CK_C_DecryptMessage"];
      C_DecryptMessageBegin: CryptokiTypes["CK_C_DecryptMessageBegin"];
      C_DecryptMessageNext: CryptokiTypes["CK_C_DecryptMessageNext"];
      C_MessageDecryptFinal: CryptokiTypes["CK_C_MessageDecryptFinal"];
      C_MessageSignInit: CryptokiTypes["CK_C_MessageSignInit"];
      C_SignMessage: CryptokiTypes["CK_C_SignMessage"];
      C_SignMessageBegin: CryptokiTypes["CK_C_SignMessageBegin"];
      C_SignMessageNext: CryptokiTypes["CK_C_SignMessageNext"];
      C_MessageSignFinal: CryptokiTypes["CK_C_MessageSignFinal"];
      C_MessageVerifyInit: CryptokiTypes["CK_C_MessageVerifyInit"];
      C_VerifyMessage: CryptokiTypes["CK_C_VerifyMessage"];
      C_VerifyMessageBegin: CryptokiTypes["CK_C_VerifyMessageBegin"];
      C_VerifyMessageNext: CryptokiTypes["CK_C_VerifyMessageNext"];
      C_MessageVerifyFinal: CryptokiTypes["CK_C_MessageVerifyFinal"];
      C_EncapsulateKey: CryptokiTypes["CK_C_EncapsulateKey"];
      C_DecapsulateKey: CryptokiTypes["CK_C_DecapsulateKey"];
      C_VerifySignatureInit: CryptokiTypes["CK_C_VerifySignatureInit"];
      C_VerifySignature: CryptokiTypes["CK_C_VerifySignature"];
      C_VerifySignatureUpdate: CryptokiTypes["CK_C_VerifySignatureUpdate"];
      C_VerifySignatureFinal: CryptokiTypes["CK_C_VerifySignatureFinal"];
      C_GetSessionValidationFlags: CryptokiTypes["CK_C_GetSessionValidationFlags"];
      C_AsyncComplete: CryptokiTypes["CK_C_AsyncComplete"];
      C_AsyncGetID: CryptokiTypes["CK_C_AsyncGetID"];
      C_AsyncJoin: CryptokiTypes["CK_C_AsyncJoin"];
      C_WrapKeyAuthenticated: CryptokiTypes["CK_C_WrapKeyAuthenticated"];
      C_UnwrapKeyAuthenticated: CryptokiTypes["CK_C_UnwrapKeyAuthenticated"];
    },
    [
      version?: FieldInput<typeof CK_VERSION>,
      C_Initialize?: FieldInput<CryptokiTypes["CK_C_Initialize"]>,
      C_Finalize?: FieldInput<CryptokiTypes["CK_C_Finalize"]>,
      C_GetInfo?: FieldInput<CryptokiTypes["CK_C_GetInfo"]>,
      C_GetFunctionList?: FieldInput<CryptokiTypes["CK_C_GetFunctionList"]>,
      C_GetSlotList?: FieldInput<CryptokiTypes["CK_C_GetSlotList"]>,
      C_GetSlotInfo?: FieldInput<CryptokiTypes["CK_C_GetSlotInfo"]>,
      C_GetTokenInfo?: FieldInput<CryptokiTypes["CK_C_GetTokenInfo"]>,
      C_GetMechanismList?: FieldInput<CryptokiTypes["CK_C_GetMechanismList"]>,
      C_GetMechanismInfo?: FieldInput<CryptokiTypes["CK_C_GetMechanismInfo"]>,
      C_InitToken?: FieldInput<CryptokiTypes["CK_C_InitToken"]>,
      C_InitPIN?: FieldInput<CryptokiTypes["CK_C_InitPIN"]>,
      C_SetPIN?: FieldInput<CryptokiTypes["CK_C_SetPIN"]>,
      C_OpenSession?: FieldInput<CryptokiTypes["CK_C_OpenSession"]>,
      C_CloseSession?: FieldInput<CryptokiTypes["CK_C_CloseSession"]>,
      C_CloseAllSessions?: FieldInput<CryptokiTypes["CK_C_CloseAllSessions"]>,
      C_GetSessionInfo?: FieldInput<CryptokiTypes["CK_C_GetSessionInfo"]>,
      C_GetOperationState?: FieldInput<CryptokiTypes["CK_C_GetOperationState"]>,
      C_SetOperationState?: FieldInput<CryptokiTypes["CK_C_SetOperationState"]>,
      C_Login?: FieldInput<CryptokiTypes["CK_C_Login"]>,
      C_Logout?: FieldInput<CryptokiTypes["CK_C_Logout"]>,
      C_CreateObject?: FieldInput<CryptokiTypes["CK_C_CreateObject"]>,
      C_CopyObject?: FieldInput<CryptokiTypes["CK_C_CopyObject"]>,
      C_DestroyObject?: FieldInput<CryptokiTypes["CK_C_DestroyObject"]>,
      C_GetObjectSize?: FieldInput<CryptokiTypes["CK_C_GetObjectSize"]>,
      C_GetAttributeValue?: FieldInput<CryptokiTypes["CK_C_GetAttributeValue"]>,
      C_SetAttributeValue?: FieldInput<CryptokiTypes["CK_C_SetAttributeValue"]>,
      C_FindObjectsInit?: FieldInput<CryptokiTypes["CK_C_FindObjectsInit"]>,
      C_FindObjects?: FieldInput<CryptokiTypes["CK_C_FindObjects"]>,
      C_FindObjectsFinal?: FieldInput<CryptokiTypes["CK_C_FindObjectsFinal"]>,
      C_EncryptInit?: FieldInput<CryptokiTypes["CK_C_EncryptInit"]>,
      C_Encrypt?: FieldInput<CryptokiTypes["CK_C_Encrypt"]>,
      C_EncryptUpdate?: FieldInput<CryptokiTypes["CK_C_EncryptUpdate"]>,
      C_EncryptFinal?: FieldInput<CryptokiTypes["CK_C_EncryptFinal"]>,
      C_DecryptInit?: FieldInput<CryptokiTypes["CK_C_DecryptInit"]>,
      C_Decrypt?: FieldInput<CryptokiTypes["CK_C_Decrypt"]>,
      C_DecryptUpdate?: FieldInput<CryptokiTypes["CK_C_DecryptUpdate"]>,
      C_DecryptFinal?: FieldInput<CryptokiTypes["CK_C_DecryptFinal"]>,
      C_DigestInit?: FieldInput<CryptokiTypes["CK_C_DigestInit"]>,
      C_Digest?: FieldInput<CryptokiTypes["CK_C_Digest"]>,
      C_DigestUpdate?: FieldInput<CryptokiTypes["CK_C_DigestUpdate"]>,
      C_DigestKey?: FieldInput<CryptokiTypes["CK_C_DigestKey"]>,
      C_DigestFinal?: FieldInput<CryptokiTypes["CK_C_DigestFinal"]>,
      C_SignInit?: FieldInput<CryptokiTypes["CK_C_SignInit"]>,
      C_Sign?: FieldInput<CryptokiTypes["CK_C_Sign"]>,
      C_SignUpdate?: FieldInput<CryptokiTypes["CK_C_SignUpdate"]>,
      C_SignFinal?: FieldInput<CryptokiTypes["CK_C_SignFinal"]>,
      C_SignRecoverInit?: FieldInput<CryptokiTypes["CK_C_SignRecoverInit"]>,
      C_SignRecover?: FieldInput<CryptokiTypes["CK_C_SignRecover"]>,
      C_VerifyInit?: FieldInput<CryptokiTypes["CK_C_VerifyInit"]>,
      C_Verify?: FieldInput<CryptokiTypes["CK_C_Verify"]>,
      C_VerifyUpdate?: FieldInput<CryptokiTypes["CK_C_VerifyUpdate"]>,
      C_VerifyFinal?: FieldInput<CryptokiTypes["CK_C_VerifyFinal"]>,
      C_VerifyRecoverInit?: FieldInput<CryptokiTypes["CK_C_VerifyRecoverInit"]>,
      C_VerifyRecover?: FieldInput<CryptokiTypes["CK_C_VerifyRecover"]>,
      C_DigestEncryptUpdate?: FieldInput<CryptokiTypes["CK_C_DigestEncryptUpdate"]>,
      C_DecryptDigestUpdate?: FieldInput<CryptokiTypes["CK_C_DecryptDigestUpdate"]>,
      C_SignEncryptUpdate?: FieldInput<CryptokiTypes["CK_C_SignEncryptUpdate"]>,
      C_DecryptVerifyUpdate?: FieldInput<CryptokiTypes["CK_C_DecryptVerifyUpdate"]>,
      C_GenerateKey?: FieldInput<CryptokiTypes["CK_C_GenerateKey"]>,
      C_GenerateKeyPair?: FieldInput<CryptokiTypes["CK_C_GenerateKeyPair"]>,
      C_WrapKey?: FieldInput<CryptokiTypes["CK_C_WrapKey"]>,
      C_UnwrapKey?: FieldInput<CryptokiTypes["CK_C_UnwrapKey"]>,
      C_DeriveKey?: FieldInput<CryptokiTypes["CK_C_DeriveKey"]>,
      C_SeedRandom?: FieldInput<CryptokiTypes["CK_C_SeedRandom"]>,
      C_GenerateRandom?: FieldInput<CryptokiTypes["CK_C_GenerateRandom"]>,
      C_GetFunctionStatus?: FieldInput<CryptokiTypes["CK_C_GetFunctionStatus"]>,
      C_CancelFunction?: FieldInput<CryptokiTypes["CK_C_CancelFunction"]>,
      C_WaitForSlotEvent?: FieldInput<CryptokiTypes["CK_C_WaitForSlotEvent"]>,
      C_GetInterfaceList?: FieldInput<CryptokiTypes["CK_C_GetInterfaceList"]>,
      C_GetInterface?: FieldInput<CryptokiTypes["CK_C_GetInterface"]>,
      C_LoginUser?: FieldInput<CryptokiTypes["CK_C_LoginUser"]>,
      C_SessionCancel?: FieldInput<CryptokiTypes["CK_C_SessionCancel"]>,
      C_MessageEncryptInit?: FieldInput<CryptokiTypes["CK_C_MessageEncryptInit"]>,
      C_EncryptMessage?: FieldInput<CryptokiTypes["CK_C_EncryptMessage"]>,
      C_EncryptMessageBegin?: FieldInput<CryptokiTypes["CK_C_EncryptMessageBegin"]>,
      C_EncryptMessageNext?: FieldInput<CryptokiTypes["CK_C_EncryptMessageNext"]>,
      C_MessageEncryptFinal?: FieldInput<CryptokiTypes["CK_C_MessageEncryptFinal"]>,
      C_MessageDecryptInit?: FieldInput<CryptokiTypes["CK_C_MessageDecryptInit"]>,
      C_DecryptMessage?: FieldInput<CryptokiTypes["CK_C_DecryptMessage"]>,
      C_DecryptMessageBegin?: FieldInput<CryptokiTypes["CK_C_DecryptMessageBegin"]>,
      C_DecryptMessageNext?: FieldInput<CryptokiTypes["CK_C_DecryptMessageNext"]>,
      C_MessageDecryptFinal?: FieldInput<CryptokiTypes["CK_C_MessageDecryptFinal"]>,
      C_MessageSignInit?: FieldInput<CryptokiTypes["CK_C_MessageSignInit"]>,
      C_SignMessage?: FieldInput<CryptokiTypes["CK_C_SignMessage"]>,
      C_SignMessageBegin?: FieldInput<CryptokiTypes["CK_C_SignMessageBegin"]>,
      C_SignMessageNext?: FieldInput<CryptokiTypes["CK_C_SignMessageNext"]>,
      C_MessageSignFinal?: FieldInput<CryptokiTypes["CK_C_MessageSignFinal"]>,
      C_MessageVerifyInit?: FieldInput<CryptokiTypes["CK_C_MessageVerifyInit"]>,
      C_VerifyMessage?: FieldInput<CryptokiTypes["CK_C_VerifyMessage"]>,
      C_VerifyMessageBegin?: FieldInput<CryptokiTypes["CK_C_VerifyMessageBegin"]>,
      C_VerifyMessageNext?: FieldInput<CryptokiTypes["CK_C_VerifyMessageNext"]>,
      C_MessageVerifyFinal?: FieldInput<CryptokiTypes["CK_C_MessageVerifyFinal"]>,
      C_EncapsulateKey?: FieldInput<CryptokiTypes["CK_C_EncapsulateKey"]>,
      C_DecapsulateKey?: FieldInput<CryptokiTypes["CK_C_DecapsulateKey"]>,
      C_VerifySignatureInit?: FieldInput<CryptokiTypes["CK_C_VerifySignatureInit"]>,
      C_VerifySignature?: FieldInput<CryptokiTypes["CK_C_VerifySignature"]>,
      C_VerifySignatureUpdate?: FieldInput<CryptokiTypes["CK_C_VerifySignatureUpdate"]>,
      C_VerifySignatureFinal?: FieldInput<CryptokiTypes["CK_C_VerifySignatureFinal"]>,
      C_GetSessionValidationFlags?: FieldInput<CryptokiTypes["CK_C_GetSessionValidationFlags"]>,
      C_AsyncComplete?: FieldInput<CryptokiTypes["CK_C_AsyncComplete"]>,
      C_AsyncGetID?: FieldInput<CryptokiTypes["CK_C_AsyncGetID"]>,
      C_AsyncJoin?: FieldInput<CryptokiTypes["CK_C_AsyncJoin"]>,
      C_WrapKeyAuthenticated?: FieldInput<CryptokiTypes["CK_C_WrapKeyAuthenticated"]>,
      C_UnwrapKeyAuthenticated?: FieldInput<CryptokiTypes["CK_C_UnwrapKeyAuthenticated"]>,
    ]
  > {}
  interface CK_FUNCTION_LIST_3_2 extends CK_FUNCTION_LIST_3_2Value {}
  const CK_BYTE = ctypes.c_ubyte;
  const CK_CHAR = CK_BYTE;
  const CK_UTF8CHAR = CK_BYTE;
  const CK_BBOOL = CK_BYTE;
  const CK_ULONG = ctypes.c_ulong;
  const CK_LONG = ctypes.c_long;
  const CK_FLAGS = CK_ULONG;
  const CK_BYTE_PTR = ctypes.POINTER(CK_BYTE);
  const CK_CHAR_PTR = ctypes.POINTER(CK_CHAR);
  const CK_UTF8CHAR_PTR = ctypes.POINTER(CK_UTF8CHAR);
  const CK_ULONG_PTR = ctypes.POINTER(CK_ULONG);
  const CK_VOID_PTR = ctypes.c_void_p;
  const CK_FLAGS_PTR = ctypes.POINTER(CK_ULONG);
  const CK_VOID_PTR_PTR = ctypes.POINTER(CK_VOID_PTR);
  const CK_VERSION_PTR = ctypes.POINTER(CK_VERSION);
  const CK_INFO_PTR = ctypes.POINTER(CK_INFO);
  const CK_NOTIFICATION = CK_ULONG;
  const CK_SLOT_ID = CK_ULONG;
  const CK_SLOT_ID_PTR = ctypes.POINTER(CK_SLOT_ID);
  const CK_SLOT_INFO_PTR = ctypes.POINTER(CK_SLOT_INFO);
  const CK_TOKEN_INFO_PTR = ctypes.POINTER(CK_TOKEN_INFO);
  const CK_SESSION_HANDLE = CK_ULONG;
  const CK_SESSION_HANDLE_PTR = ctypes.POINTER(CK_SESSION_HANDLE);
  const CK_USER_TYPE = CK_ULONG;
  const CK_STATE = CK_ULONG;
  const CK_SESSION_INFO_PTR = ctypes.POINTER(CK_SESSION_INFO);
  const CK_OBJECT_HANDLE = CK_ULONG;
  const CK_OBJECT_HANDLE_PTR = ctypes.POINTER(CK_OBJECT_HANDLE);
  const CK_OBJECT_CLASS = CK_ULONG;
  const CK_OBJECT_CLASS_PTR = ctypes.POINTER(CK_OBJECT_CLASS);
  const CK_HW_FEATURE_TYPE = CK_ULONG;
  const CK_KEY_TYPE = CK_ULONG;
  const CK_CERTIFICATE_TYPE = CK_ULONG;
  const CK_ATTRIBUTE_TYPE = CK_ULONG;
  const CK_ATTRIBUTE_PTR = ctypes.POINTER(CK_ATTRIBUTE);
  const CK_MECHANISM_TYPE = CK_ULONG;
  const CK_MECHANISM_TYPE_PTR = ctypes.POINTER(CK_MECHANISM_TYPE);
  const CK_MECHANISM_PTR = ctypes.POINTER(CK_MECHANISM);
  const CK_MECHANISM_INFO_PTR = ctypes.POINTER(CK_MECHANISM_INFO);
  const CK_RV = CK_ULONG;
  const CK_FUNCTION_LIST_PTR: ctypes.PointerTypeDef<typeof CK_FUNCTION_LIST> = ctypes.POINTER(CK_FUNCTION_LIST);
  const CK_FUNCTION_LIST_3_0_PTR = ctypes.POINTER(CK_FUNCTION_LIST_3_0);
  const CK_FUNCTION_LIST_3_2_PTR = ctypes.POINTER(CK_FUNCTION_LIST_3_2);
  const CK_FUNCTION_LIST_PTR_PTR: ctypes.PointerTypeDef<typeof CK_FUNCTION_LIST_PTR> = ctypes.POINTER(CK_FUNCTION_LIST_PTR);
  const CK_FUNCTION_LIST_3_0_PTR_PTR = ctypes.POINTER(CK_FUNCTION_LIST_3_0_PTR);
  const CK_FUNCTION_LIST_3_2_PTR_PTR = ctypes.POINTER(CK_FUNCTION_LIST_3_2_PTR);
  const CK_INTERFACE_PTR = ctypes.POINTER(CK_INTERFACE);
  const CK_INTERFACE_PTR_PTR = ctypes.POINTER(CK_INTERFACE_PTR);
  const CK_C_INITIALIZE_ARGS_PTR = ctypes.POINTER(CK_C_INITIALIZE_ARGS);
  const CK_RSA_PKCS_MGF_TYPE = CK_ULONG;
  const CK_RSA_PKCS_MGF_TYPE_PTR = ctypes.POINTER(CK_RSA_PKCS_MGF_TYPE);
  const CK_RSA_PKCS_OAEP_SOURCE_TYPE = CK_ULONG;
  const CK_RSA_PKCS_OAEP_SOURCE_TYPE_PTR = ctypes.POINTER(CK_RSA_PKCS_OAEP_SOURCE_TYPE);
  const CK_RSA_PKCS_OAEP_PARAMS_PTR = ctypes.POINTER(CK_RSA_PKCS_OAEP_PARAMS);
  const CK_RSA_PKCS_PSS_PARAMS_PTR = ctypes.POINTER(CK_RSA_PKCS_PSS_PARAMS);
  const CK_EC_KDF_TYPE = CK_ULONG;
  const CK_EC_KDF_TYPE_PTR = ctypes.POINTER(CK_EC_KDF_TYPE);
  const CK_ECDH1_DERIVE_PARAMS_PTR = ctypes.POINTER(CK_ECDH1_DERIVE_PARAMS);
  const CK_ECDH2_DERIVE_PARAMS_PTR = ctypes.POINTER(CK_ECDH2_DERIVE_PARAMS);
  const CK_ECMQV_DERIVE_PARAMS_PTR = ctypes.POINTER(CK_ECMQV_DERIVE_PARAMS);
  const CK_X9_42_DH_KDF_TYPE = CK_ULONG;
  const CK_X9_42_DH_KDF_TYPE_PTR = ctypes.POINTER(CK_X9_42_DH_KDF_TYPE);
  const CK_X9_42_DH1_DERIVE_PARAMS_PTR = ctypes.POINTER(CK_X9_42_DH1_DERIVE_PARAMS);
  const CK_X9_42_DH2_DERIVE_PARAMS_PTR = ctypes.POINTER(CK_X9_42_DH2_DERIVE_PARAMS);
  const CK_X9_42_MQV_DERIVE_PARAMS_PTR = ctypes.POINTER(CK_X9_42_MQV_DERIVE_PARAMS);
  const CK_KEA_DERIVE_PARAMS_PTR = ctypes.POINTER(CK_KEA_DERIVE_PARAMS);
  const CK_RC2_PARAMS = CK_ULONG;
  const CK_RC2_PARAMS_PTR = ctypes.POINTER(CK_RC2_PARAMS);
  const CK_RC2_CBC_PARAMS_PTR = ctypes.POINTER(CK_RC2_CBC_PARAMS);
  const CK_RC2_MAC_GENERAL_PARAMS_PTR = ctypes.POINTER(CK_RC2_MAC_GENERAL_PARAMS);
  const CK_RC5_PARAMS_PTR = ctypes.POINTER(CK_RC5_PARAMS);
  const CK_RC5_CBC_PARAMS_PTR = ctypes.POINTER(CK_RC5_CBC_PARAMS);
  const CK_RC5_MAC_GENERAL_PARAMS_PTR = ctypes.POINTER(CK_RC5_MAC_GENERAL_PARAMS);
  const CK_MAC_GENERAL_PARAMS = CK_ULONG;
  const CK_MAC_GENERAL_PARAMS_PTR = ctypes.POINTER(CK_MAC_GENERAL_PARAMS);
  const CK_DES_CBC_ENCRYPT_DATA_PARAMS_PTR = ctypes.POINTER(CK_DES_CBC_ENCRYPT_DATA_PARAMS);
  const CK_AES_CBC_ENCRYPT_DATA_PARAMS_PTR = ctypes.POINTER(CK_AES_CBC_ENCRYPT_DATA_PARAMS);
  const CK_SKIPJACK_PRIVATE_WRAP_PARAMS_PTR = ctypes.POINTER(CK_SKIPJACK_PRIVATE_WRAP_PARAMS);
  const CK_SKIPJACK_RELAYX_PARAMS_PTR = ctypes.POINTER(CK_SKIPJACK_RELAYX_PARAMS);
  const CK_PBE_PARAMS_PTR = ctypes.POINTER(CK_PBE_PARAMS);
  const CK_KEY_WRAP_SET_OAEP_PARAMS_PTR = ctypes.POINTER(CK_KEY_WRAP_SET_OAEP_PARAMS);
  const CK_SSL3_MASTER_KEY_DERIVE_PARAMS_PTR = ctypes.POINTER(CK_SSL3_MASTER_KEY_DERIVE_PARAMS);
  const CK_SSL3_KEY_MAT_OUT_PTR = ctypes.POINTER(CK_SSL3_KEY_MAT_OUT);
  const CK_SSL3_KEY_MAT_PARAMS_PTR = ctypes.POINTER(CK_SSL3_KEY_MAT_PARAMS);
  const CK_TLS_PRF_PARAMS_PTR = ctypes.POINTER(CK_TLS_PRF_PARAMS);
  const CK_WTLS_RANDOM_DATA_PTR = ctypes.POINTER(CK_WTLS_RANDOM_DATA);
  const CK_WTLS_MASTER_KEY_DERIVE_PARAMS_PTR = ctypes.POINTER(CK_WTLS_MASTER_KEY_DERIVE_PARAMS);
  const CK_WTLS_PRF_PARAMS_PTR = ctypes.POINTER(CK_WTLS_PRF_PARAMS);
  const CK_WTLS_KEY_MAT_OUT_PTR = ctypes.POINTER(CK_WTLS_KEY_MAT_OUT);
  const CK_WTLS_KEY_MAT_PARAMS_PTR = ctypes.POINTER(CK_WTLS_KEY_MAT_PARAMS);
  const CK_CMS_SIG_PARAMS_PTR = ctypes.POINTER(CK_CMS_SIG_PARAMS);
  const CK_KEY_DERIVATION_STRING_DATA_PTR = ctypes.POINTER(CK_KEY_DERIVATION_STRING_DATA);
  const CK_EXTRACT_PARAMS = CK_ULONG;
  const CK_EXTRACT_PARAMS_PTR = ctypes.POINTER(CK_EXTRACT_PARAMS);
  const CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE = CK_ULONG;
  const CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE_PTR = ctypes.POINTER(CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE);
  const CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE = CK_ULONG;
  const CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE_PTR = ctypes.POINTER(CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE);
  const CK_PKCS5_PBKD2_PARAMS_PTR = ctypes.POINTER(CK_PKCS5_PBKD2_PARAMS);
  const CK_PKCS5_PBKD2_PARAMS2_PTR = ctypes.POINTER(CK_PKCS5_PBKD2_PARAMS2);
  const CK_OTP_PARAM_TYPE = CK_ULONG;
  const CK_PARAM_TYPE = CK_OTP_PARAM_TYPE;
  const CK_OTP_PARAM_PTR = ctypes.POINTER(CK_OTP_PARAM);
  const CK_OTP_PARAMS_PTR = ctypes.POINTER(CK_OTP_PARAMS);
  const CK_OTP_SIGNATURE_INFO_PTR = ctypes.POINTER(CK_OTP_SIGNATURE_INFO);
  const CK_KIP_PARAMS_PTR = ctypes.POINTER(CK_KIP_PARAMS);
  const CK_AES_CTR_PARAMS_PTR = ctypes.POINTER(CK_AES_CTR_PARAMS);
  const CK_GCM_PARAMS_PTR = ctypes.POINTER(CK_GCM_PARAMS);
  const CK_GENERATOR_FUNCTION = CK_ULONG;
  const CK_GCM_MESSAGE_PARAMS_PTR = ctypes.POINTER(CK_GCM_MESSAGE_PARAMS);
  const CK_GCM_WRAP_PARAMS_PTR = ctypes.POINTER(CK_GCM_WRAP_PARAMS);
  const CK_CCM_PARAMS_PTR = ctypes.POINTER(CK_CCM_PARAMS);
  const CK_CCM_MESSAGE_PARAMS_PTR = ctypes.POINTER(CK_CCM_MESSAGE_PARAMS);
  const CK_CCM_WRAP_PARAMS_PTR = ctypes.POINTER(CK_CCM_WRAP_PARAMS);
  const CK_AES_GCM_PARAMS_PTR = ctypes.POINTER(CK_AES_GCM_PARAMS);
  const CK_AES_CCM_PARAMS_PTR = ctypes.POINTER(CK_AES_CCM_PARAMS);
  const CK_CAMELLIA_CTR_PARAMS_PTR = ctypes.POINTER(CK_CAMELLIA_CTR_PARAMS);
  const CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS_PTR = ctypes.POINTER(CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS);
  const CK_ARIA_CBC_ENCRYPT_DATA_PARAMS_PTR = ctypes.POINTER(CK_ARIA_CBC_ENCRYPT_DATA_PARAMS);
  const CK_DSA_PARAMETER_GEN_PARAM_PTR = ctypes.POINTER(CK_DSA_PARAMETER_GEN_PARAM);
  const CK_ECDH_AES_KEY_WRAP_PARAMS_PTR = ctypes.POINTER(CK_ECDH_AES_KEY_WRAP_PARAMS);
  const CK_JAVA_MIDP_SECURITY_DOMAIN = CK_ULONG;
  const CK_CERTIFICATE_CATEGORY = CK_ULONG;
  const CK_RSA_AES_KEY_WRAP_PARAMS_PTR = ctypes.POINTER(CK_RSA_AES_KEY_WRAP_PARAMS);
  const CK_TLS12_MASTER_KEY_DERIVE_PARAMS_PTR = ctypes.POINTER(CK_TLS12_MASTER_KEY_DERIVE_PARAMS);
  const CK_TLS12_KEY_MAT_PARAMS_PTR = ctypes.POINTER(CK_TLS12_KEY_MAT_PARAMS);
  const CK_TLS_KDF_PARAMS_PTR = ctypes.POINTER(CK_TLS_KDF_PARAMS);
  const CK_TLS_MAC_PARAMS_PTR = ctypes.POINTER(CK_TLS_MAC_PARAMS);
  const CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS_PTR = ctypes.POINTER(CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS);
  const CK_GOSTR3410_DERIVE_PARAMS_PTR = ctypes.POINTER(CK_GOSTR3410_DERIVE_PARAMS);
  const CK_GOSTR3410_KEY_WRAP_PARAMS_PTR = ctypes.POINTER(CK_GOSTR3410_KEY_WRAP_PARAMS);
  const CK_SEED_CBC_ENCRYPT_DATA_PARAMS_PTR = ctypes.POINTER(CK_SEED_CBC_ENCRYPT_DATA_PARAMS);
  const CK_PROFILE_ID = CK_ULONG;
  const CK_PROFILE_ID_PTR = ctypes.POINTER(CK_PROFILE_ID);
  const CK_PRF_DATA_TYPE = CK_ULONG;
  const CK_SP800_108_PRF_TYPE = CK_MECHANISM_TYPE;
  const CK_PRF_DATA_PARAM_PTR = ctypes.POINTER(CK_PRF_DATA_PARAM);
  const CK_SP800_108_COUNTER_FORMAT_PTR = ctypes.POINTER(CK_SP800_108_COUNTER_FORMAT);
  const CK_SP800_108_DKM_LENGTH_METHOD = CK_ULONG;
  const CK_SP800_108_DKM_LENGTH_FORMAT_PTR = ctypes.POINTER(CK_SP800_108_DKM_LENGTH_FORMAT);
  const CK_DERIVED_KEY_PTR = ctypes.POINTER(CK_DERIVED_KEY);
  const CK_SP800_108_KDF_PARAMS_PTR = ctypes.POINTER(CK_SP800_108_KDF_PARAMS);
  const CK_SP800_108_FEEDBACK_KDF_PARAMS_PTR = ctypes.POINTER(CK_SP800_108_FEEDBACK_KDF_PARAMS);
  const CK_EDDSA_PARAMS_PTR = ctypes.POINTER(CK_EDDSA_PARAMS);
  const CK_CHACHA20_PARAMS_PTR = ctypes.POINTER(CK_CHACHA20_PARAMS);
  const CK_SALSA20_PARAMS_PTR = ctypes.POINTER(CK_SALSA20_PARAMS);
  const CK_SALSA20_CHACHA20_POLY1305_PARAMS_PTR = ctypes.POINTER(CK_SALSA20_CHACHA20_POLY1305_PARAMS);
  const CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS_PTR = ctypes.POINTER(CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS);
  const CK_X3DH_KDF_TYPE = CK_ULONG;
  const CK_X3DH_KDF_TYPE_PTR = ctypes.POINTER(CK_X3DH_KDF_TYPE);
  const CK_X2RATCHET_KDF_TYPE = CK_ULONG;
  const CK_X2RATCHET_KDF_TYPE_PTR = ctypes.POINTER(CK_X2RATCHET_KDF_TYPE);
  const CK_X2RATCHET_INITIALIZE_PARAMS_PTR = ctypes.POINTER(CK_X2RATCHET_INITIALIZE_PARAMS);
  const CK_X2RATCHET_RESPOND_PARAMS_PTR = ctypes.POINTER(CK_X2RATCHET_RESPOND_PARAMS);
  const CK_XEDDSA_HASH_TYPE = CK_ULONG;
  const CK_XEDDSA_HASH_TYPE_PTR = ctypes.POINTER(CK_XEDDSA_HASH_TYPE);
  const CK_XEDDSA_PARAMS_PTR = ctypes.POINTER(CK_XEDDSA_PARAMS);
  const CK_HKDF_PARAMS_PTR = ctypes.POINTER(CK_HKDF_PARAMS);
  const CK_HSS_LEVELS = CK_ULONG;
  const CK_LMS_TYPE = CK_ULONG;
  const CK_LMOTS_TYPE = CK_ULONG;
  const CK_IKE2_PRF_PLUS_DERIVE_PARAMS_PTR = ctypes.POINTER(CK_IKE2_PRF_PLUS_DERIVE_PARAMS);
  const CK_IKE_PRF_DERIVE_PARAMS_PTR = ctypes.POINTER(CK_IKE_PRF_DERIVE_PARAMS);
  const CK_IKE1_PRF_DERIVE_PARAMS_PTR = ctypes.POINTER(CK_IKE1_PRF_DERIVE_PARAMS);
  const CK_IKE1_EXTENDED_DERIVE_PARAMS_PTR = ctypes.POINTER(CK_IKE1_EXTENDED_DERIVE_PARAMS);
  const CK_ASYNC_DATA_PTR = ctypes.POINTER(CK_ASYNC_DATA);
  const CK_SESSION_VALIDATION_FLAGS_TYPE = CK_ULONG;
  const CK_VALIDATION_TYPE = CK_ULONG;
  const CK_VALIDATION_TYPE_PTR = ctypes.POINTER(CK_VALIDATION_TYPE);
  const CK_VALIDATION_AUTHORITY_TYPE = CK_ULONG;
  const CK_VALIDATION_AUTHORITY_TYPE_PTR = ctypes.POINTER(CK_VALIDATION_AUTHORITY_TYPE);
  const CK_XMSSMT_PARAMETER_SET_TYPE = CK_ULONG;
  const CK_XMSS_PARAMETER_SET_TYPE = CK_ULONG;
  const CK_HEDGE_TYPE = CK_ULONG;
  const CK_ML_DSA_PARAMETER_SET_TYPE = CK_ULONG;
  const CK_SLH_DSA_PARAMETER_SET_TYPE = CK_ULONG;
  const CK_ML_KEM_PARAMETER_SET_TYPE = CK_ULONG;
  const CK_TRUST = CK_ULONG;
  const CK_NOTIFY = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_NOTIFICATION, CK_VOID_PTR);
  const CK_CREATEMUTEX = ctypes.CFUNCTYPE(CK_RV, CK_VOID_PTR_PTR);
  const CK_DESTROYMUTEX = ctypes.CFUNCTYPE(CK_RV, CK_VOID_PTR);
  const CK_LOCKMUTEX = ctypes.CFUNCTYPE(CK_RV, CK_VOID_PTR);
  const CK_UNLOCKMUTEX = ctypes.CFUNCTYPE(CK_RV, CK_VOID_PTR);
  CK_VERSION._fields_ = [
    ["major", CK_BYTE],
    ["minor", CK_BYTE],
  ];
  CK_INFO._fields_ = [
    ["cryptokiVersion", CK_VERSION],
    ["manufacturerID", ctypes.ARRAY(CK_UTF8CHAR, 32)],
    ["flags", CK_FLAGS],
    ["libraryDescription", ctypes.ARRAY(CK_UTF8CHAR, 32)],
    ["libraryVersion", CK_VERSION],
  ];
  CK_SLOT_INFO._fields_ = [
    ["slotDescription", ctypes.ARRAY(CK_UTF8CHAR, 64)],
    ["manufacturerID", ctypes.ARRAY(CK_UTF8CHAR, 32)],
    ["flags", CK_FLAGS],
    ["hardwareVersion", CK_VERSION],
    ["firmwareVersion", CK_VERSION],
  ];
  CK_TOKEN_INFO._fields_ = [
    ["label", ctypes.ARRAY(CK_UTF8CHAR, 32)],
    ["manufacturerID", ctypes.ARRAY(CK_UTF8CHAR, 32)],
    ["model", ctypes.ARRAY(CK_UTF8CHAR, 16)],
    ["serialNumber", ctypes.ARRAY(CK_CHAR, 16)],
    ["flags", CK_FLAGS],
    ["ulMaxSessionCount", CK_ULONG],
    ["ulSessionCount", CK_ULONG],
    ["ulMaxRwSessionCount", CK_ULONG],
    ["ulRwSessionCount", CK_ULONG],
    ["ulMaxPinLen", CK_ULONG],
    ["ulMinPinLen", CK_ULONG],
    ["ulTotalPublicMemory", CK_ULONG],
    ["ulFreePublicMemory", CK_ULONG],
    ["ulTotalPrivateMemory", CK_ULONG],
    ["ulFreePrivateMemory", CK_ULONG],
    ["hardwareVersion", CK_VERSION],
    ["firmwareVersion", CK_VERSION],
    ["utcTime", ctypes.ARRAY(CK_CHAR, 16)],
  ];
  CK_SESSION_INFO._fields_ = [
    ["slotID", CK_SLOT_ID],
    ["state", CK_STATE],
    ["flags", CK_FLAGS],
    ["ulDeviceError", CK_ULONG],
  ];
  CK_ATTRIBUTE._fields_ = [
    ["type", CK_ATTRIBUTE_TYPE],
    ["pValue", CK_VOID_PTR],
    ["ulValueLen", CK_ULONG],
  ];
  CK_DATE._fields_ = [
    ["year", ctypes.ARRAY(CK_CHAR, 4)],
    ["month", ctypes.ARRAY(CK_CHAR, 2)],
    ["day", ctypes.ARRAY(CK_CHAR, 2)],
  ];
  CK_MECHANISM._fields_ = [
    ["mechanism", CK_MECHANISM_TYPE],
    ["pParameter", CK_VOID_PTR],
    ["ulParameterLen", CK_ULONG],
  ];
  CK_MECHANISM_INFO._fields_ = [
    ["ulMinKeySize", CK_ULONG],
    ["ulMaxKeySize", CK_ULONG],
    ["flags", CK_FLAGS],
  ];
  CK_INTERFACE._fields_ = [
    ["pInterfaceName", CK_UTF8CHAR_PTR],
    ["pFunctionList", CK_VOID_PTR],
    ["flags", CK_FLAGS],
  ];
  CK_C_INITIALIZE_ARGS._fields_ = [
    ["CreateMutex", CK_CREATEMUTEX],
    ["DestroyMutex", CK_DESTROYMUTEX],
    ["LockMutex", CK_LOCKMUTEX],
    ["UnlockMutex", CK_UNLOCKMUTEX],
    ["flags", CK_FLAGS],
    ["pReserved", CK_VOID_PTR],
  ];
  CK_RSA_PKCS_OAEP_PARAMS._fields_ = [
    ["hashAlg", CK_MECHANISM_TYPE],
    ["mgf", CK_RSA_PKCS_MGF_TYPE],
    ["source", CK_RSA_PKCS_OAEP_SOURCE_TYPE],
    ["pSourceData", CK_VOID_PTR],
    ["ulSourceDataLen", CK_ULONG],
  ];
  CK_RSA_PKCS_PSS_PARAMS._fields_ = [
    ["hashAlg", CK_MECHANISM_TYPE],
    ["mgf", CK_RSA_PKCS_MGF_TYPE],
    ["sLen", CK_ULONG],
  ];
  CK_ECDH1_DERIVE_PARAMS._fields_ = [
    ["kdf", CK_EC_KDF_TYPE],
    ["ulSharedDataLen", CK_ULONG],
    ["pSharedData", CK_BYTE_PTR],
    ["ulPublicDataLen", CK_ULONG],
    ["pPublicData", CK_BYTE_PTR],
  ];
  CK_ECDH2_DERIVE_PARAMS._fields_ = [
    ["kdf", CK_EC_KDF_TYPE],
    ["ulSharedDataLen", CK_ULONG],
    ["pSharedData", CK_BYTE_PTR],
    ["ulPublicDataLen", CK_ULONG],
    ["pPublicData", CK_BYTE_PTR],
    ["ulPrivateDataLen", CK_ULONG],
    ["hPrivateData", CK_OBJECT_HANDLE],
    ["ulPublicDataLen2", CK_ULONG],
    ["pPublicData2", CK_BYTE_PTR],
  ];
  CK_ECMQV_DERIVE_PARAMS._fields_ = [
    ["kdf", CK_EC_KDF_TYPE],
    ["ulSharedDataLen", CK_ULONG],
    ["pSharedData", CK_BYTE_PTR],
    ["ulPublicDataLen", CK_ULONG],
    ["pPublicData", CK_BYTE_PTR],
    ["ulPrivateDataLen", CK_ULONG],
    ["hPrivateData", CK_OBJECT_HANDLE],
    ["ulPublicDataLen2", CK_ULONG],
    ["pPublicData2", CK_BYTE_PTR],
    ["publicKey", CK_OBJECT_HANDLE],
  ];
  CK_X9_42_DH1_DERIVE_PARAMS._fields_ = [
    ["kdf", CK_X9_42_DH_KDF_TYPE],
    ["ulOtherInfoLen", CK_ULONG],
    ["pOtherInfo", CK_BYTE_PTR],
    ["ulPublicDataLen", CK_ULONG],
    ["pPublicData", CK_BYTE_PTR],
  ];
  CK_X9_42_DH2_DERIVE_PARAMS._fields_ = [
    ["kdf", CK_X9_42_DH_KDF_TYPE],
    ["ulOtherInfoLen", CK_ULONG],
    ["pOtherInfo", CK_BYTE_PTR],
    ["ulPublicDataLen", CK_ULONG],
    ["pPublicData", CK_BYTE_PTR],
    ["ulPrivateDataLen", CK_ULONG],
    ["hPrivateData", CK_OBJECT_HANDLE],
    ["ulPublicDataLen2", CK_ULONG],
    ["pPublicData2", CK_BYTE_PTR],
  ];
  CK_X9_42_MQV_DERIVE_PARAMS._fields_ = [
    ["kdf", CK_X9_42_DH_KDF_TYPE],
    ["ulOtherInfoLen", CK_ULONG],
    ["pOtherInfo", CK_BYTE_PTR],
    ["ulPublicDataLen", CK_ULONG],
    ["pPublicData", CK_BYTE_PTR],
    ["ulPrivateDataLen", CK_ULONG],
    ["hPrivateData", CK_OBJECT_HANDLE],
    ["ulPublicDataLen2", CK_ULONG],
    ["pPublicData2", CK_BYTE_PTR],
    ["publicKey", CK_OBJECT_HANDLE],
  ];
  CK_KEA_DERIVE_PARAMS._fields_ = [
    ["isSender", CK_BBOOL],
    ["ulRandomLen", CK_ULONG],
    ["pRandomA", CK_BYTE_PTR],
    ["pRandomB", CK_BYTE_PTR],
    ["ulPublicDataLen", CK_ULONG],
    ["pPublicData", CK_BYTE_PTR],
  ];
  CK_RC2_CBC_PARAMS._fields_ = [
    ["ulEffectiveBits", CK_ULONG],
    ["iv", ctypes.ARRAY(CK_BYTE, 8)],
  ];
  CK_RC2_MAC_GENERAL_PARAMS._fields_ = [
    ["ulEffectiveBits", CK_ULONG],
    ["ulMacLength", CK_ULONG],
  ];
  CK_RC5_PARAMS._fields_ = [
    ["ulWordsize", CK_ULONG],
    ["ulRounds", CK_ULONG],
  ];
  CK_RC5_CBC_PARAMS._fields_ = [
    ["ulWordsize", CK_ULONG],
    ["ulRounds", CK_ULONG],
    ["pIv", CK_BYTE_PTR],
    ["ulIvLen", CK_ULONG],
  ];
  CK_RC5_MAC_GENERAL_PARAMS._fields_ = [
    ["ulWordsize", CK_ULONG],
    ["ulRounds", CK_ULONG],
    ["ulMacLength", CK_ULONG],
  ];
  CK_DES_CBC_ENCRYPT_DATA_PARAMS._fields_ = [
    ["iv", ctypes.ARRAY(CK_BYTE, 8)],
    ["pData", CK_BYTE_PTR],
    ["length", CK_ULONG],
  ];
  CK_AES_CBC_ENCRYPT_DATA_PARAMS._fields_ = [
    ["iv", ctypes.ARRAY(CK_BYTE, 16)],
    ["pData", CK_BYTE_PTR],
    ["length", CK_ULONG],
  ];
  CK_SKIPJACK_PRIVATE_WRAP_PARAMS._fields_ = [
    ["ulPasswordLen", CK_ULONG],
    ["pPassword", CK_BYTE_PTR],
    ["ulPublicDataLen", CK_ULONG],
    ["pPublicData", CK_BYTE_PTR],
    ["ulPAndGLen", CK_ULONG],
    ["ulQLen", CK_ULONG],
    ["ulRandomLen", CK_ULONG],
    ["pRandomA", CK_BYTE_PTR],
    ["pPrimeP", CK_BYTE_PTR],
    ["pBaseG", CK_BYTE_PTR],
    ["pSubprimeQ", CK_BYTE_PTR],
  ];
  CK_SKIPJACK_RELAYX_PARAMS._fields_ = [
    ["ulOldWrappedXLen", CK_ULONG],
    ["pOldWrappedX", CK_BYTE_PTR],
    ["ulOldPasswordLen", CK_ULONG],
    ["pOldPassword", CK_BYTE_PTR],
    ["ulOldPublicDataLen", CK_ULONG],
    ["pOldPublicData", CK_BYTE_PTR],
    ["ulOldRandomLen", CK_ULONG],
    ["pOldRandomA", CK_BYTE_PTR],
    ["ulNewPasswordLen", CK_ULONG],
    ["pNewPassword", CK_BYTE_PTR],
    ["ulNewPublicDataLen", CK_ULONG],
    ["pNewPublicData", CK_BYTE_PTR],
    ["ulNewRandomLen", CK_ULONG],
    ["pNewRandomA", CK_BYTE_PTR],
  ];
  CK_PBE_PARAMS._fields_ = [
    ["pInitVector", CK_BYTE_PTR],
    ["pPassword", CK_UTF8CHAR_PTR],
    ["ulPasswordLen", CK_ULONG],
    ["pSalt", CK_BYTE_PTR],
    ["ulSaltLen", CK_ULONG],
    ["ulIteration", CK_ULONG],
  ];
  CK_KEY_WRAP_SET_OAEP_PARAMS._fields_ = [
    ["bBC", CK_BYTE],
    ["pX", CK_BYTE_PTR],
    ["ulXLen", CK_ULONG],
  ];
  CK_SSL3_RANDOM_DATA._fields_ = [
    ["pClientRandom", CK_BYTE_PTR],
    ["ulClientRandomLen", CK_ULONG],
    ["pServerRandom", CK_BYTE_PTR],
    ["ulServerRandomLen", CK_ULONG],
  ];
  CK_SSL3_MASTER_KEY_DERIVE_PARAMS._fields_ = [
    ["RandomInfo", CK_SSL3_RANDOM_DATA],
    ["pVersion", CK_VERSION_PTR],
  ];
  CK_SSL3_KEY_MAT_OUT._fields_ = [
    ["hClientMacSecret", CK_OBJECT_HANDLE],
    ["hServerMacSecret", CK_OBJECT_HANDLE],
    ["hClientKey", CK_OBJECT_HANDLE],
    ["hServerKey", CK_OBJECT_HANDLE],
    ["pIVClient", CK_BYTE_PTR],
    ["pIVServer", CK_BYTE_PTR],
  ];
  CK_SSL3_KEY_MAT_PARAMS._fields_ = [
    ["ulMacSizeInBits", CK_ULONG],
    ["ulKeySizeInBits", CK_ULONG],
    ["ulIVSizeInBits", CK_ULONG],
    ["bIsExport", CK_BBOOL],
    ["RandomInfo", CK_SSL3_RANDOM_DATA],
    ["pReturnedKeyMaterial", CK_SSL3_KEY_MAT_OUT_PTR],
  ];
  CK_TLS_PRF_PARAMS._fields_ = [
    ["pSeed", CK_BYTE_PTR],
    ["ulSeedLen", CK_ULONG],
    ["pLabel", CK_BYTE_PTR],
    ["ulLabelLen", CK_ULONG],
    ["pOutput", CK_BYTE_PTR],
    ["pulOutputLen", CK_ULONG_PTR],
  ];
  CK_WTLS_RANDOM_DATA._fields_ = [
    ["pClientRandom", CK_BYTE_PTR],
    ["ulClientRandomLen", CK_ULONG],
    ["pServerRandom", CK_BYTE_PTR],
    ["ulServerRandomLen", CK_ULONG],
  ];
  CK_WTLS_MASTER_KEY_DERIVE_PARAMS._fields_ = [
    ["DigestMechanism", CK_MECHANISM_TYPE],
    ["RandomInfo", CK_WTLS_RANDOM_DATA],
    ["pVersion", CK_BYTE_PTR],
  ];
  CK_WTLS_PRF_PARAMS._fields_ = [
    ["DigestMechanism", CK_MECHANISM_TYPE],
    ["pSeed", CK_BYTE_PTR],
    ["ulSeedLen", CK_ULONG],
    ["pLabel", CK_BYTE_PTR],
    ["ulLabelLen", CK_ULONG],
    ["pOutput", CK_BYTE_PTR],
    ["pulOutputLen", CK_ULONG_PTR],
  ];
  CK_WTLS_KEY_MAT_OUT._fields_ = [
    ["hMacSecret", CK_OBJECT_HANDLE],
    ["hKey", CK_OBJECT_HANDLE],
    ["pIV", CK_BYTE_PTR],
  ];
  CK_WTLS_KEY_MAT_PARAMS._fields_ = [
    ["DigestMechanism", CK_MECHANISM_TYPE],
    ["ulMacSizeInBits", CK_ULONG],
    ["ulKeySizeInBits", CK_ULONG],
    ["ulIVSizeInBits", CK_ULONG],
    ["ulSequenceNumber", CK_ULONG],
    ["bIsExport", CK_BBOOL],
    ["RandomInfo", CK_WTLS_RANDOM_DATA],
    ["pReturnedKeyMaterial", CK_WTLS_KEY_MAT_OUT_PTR],
  ];
  CK_CMS_SIG_PARAMS._fields_ = [
    ["certificateHandle", CK_OBJECT_HANDLE],
    ["pSigningMechanism", CK_MECHANISM_PTR],
    ["pDigestMechanism", CK_MECHANISM_PTR],
    ["pContentType", CK_UTF8CHAR_PTR],
    ["pRequestedAttributes", CK_BYTE_PTR],
    ["ulRequestedAttributesLen", CK_ULONG],
    ["pRequiredAttributes", CK_BYTE_PTR],
    ["ulRequiredAttributesLen", CK_ULONG],
  ];
  CK_KEY_DERIVATION_STRING_DATA._fields_ = [
    ["pData", CK_BYTE_PTR],
    ["ulLen", CK_ULONG],
  ];
  CK_PKCS5_PBKD2_PARAMS._fields_ = [
    ["saltSource", CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE],
    ["pSaltSourceData", CK_VOID_PTR],
    ["ulSaltSourceDataLen", CK_ULONG],
    ["iterations", CK_ULONG],
    ["prf", CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE],
    ["pPrfData", CK_VOID_PTR],
    ["ulPrfDataLen", CK_ULONG],
    ["pPassword", CK_UTF8CHAR_PTR],
    ["ulPasswordLen", CK_ULONG_PTR],
  ];
  CK_PKCS5_PBKD2_PARAMS2._fields_ = [
    ["saltSource", CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE],
    ["pSaltSourceData", CK_VOID_PTR],
    ["ulSaltSourceDataLen", CK_ULONG],
    ["iterations", CK_ULONG],
    ["prf", CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE],
    ["pPrfData", CK_VOID_PTR],
    ["ulPrfDataLen", CK_ULONG],
    ["pPassword", CK_UTF8CHAR_PTR],
    ["ulPasswordLen", CK_ULONG],
  ];
  CK_OTP_PARAM._fields_ = [
    ["type", CK_OTP_PARAM_TYPE],
    ["pValue", CK_VOID_PTR],
    ["ulValueLen", CK_ULONG],
  ];
  CK_OTP_PARAMS._fields_ = [
    ["pParams", CK_OTP_PARAM_PTR],
    ["ulCount", CK_ULONG],
  ];
  CK_OTP_SIGNATURE_INFO._fields_ = [
    ["pParams", CK_OTP_PARAM_PTR],
    ["ulCount", CK_ULONG],
  ];
  CK_KIP_PARAMS._fields_ = [
    ["pMechanism", CK_MECHANISM_PTR],
    ["hKey", CK_OBJECT_HANDLE],
    ["pSeed", CK_BYTE_PTR],
    ["ulSeedLen", CK_ULONG],
  ];
  CK_AES_CTR_PARAMS._fields_ = [
    ["ulCounterBits", CK_ULONG],
    ["cb", ctypes.ARRAY(CK_BYTE, 16)],
  ];
  CK_GCM_PARAMS._fields_ = [
    ["pIv", CK_BYTE_PTR],
    ["ulIvLen", CK_ULONG],
    ["ulIvBits", CK_ULONG],
    ["pAAD", CK_BYTE_PTR],
    ["ulAADLen", CK_ULONG],
    ["ulTagBits", CK_ULONG],
  ];
  CK_GCM_MESSAGE_PARAMS._fields_ = [
    ["pIv", CK_BYTE_PTR],
    ["ulIvLen", CK_ULONG],
    ["ulIvFixedBits", CK_ULONG],
    ["ivGenerator", CK_GENERATOR_FUNCTION],
    ["pTag", CK_BYTE_PTR],
    ["ulTagBits", CK_ULONG],
  ];
  CK_GCM_WRAP_PARAMS._fields_ = [
    ["pIv", CK_BYTE_PTR],
    ["ulIvLen", CK_ULONG],
    ["ulIvFixedBits", CK_ULONG],
    ["ivGenerator", CK_GENERATOR_FUNCTION],
    ["pAAD", CK_BYTE_PTR],
    ["ulAADLen", CK_ULONG],
    ["ulTagBits", CK_ULONG],
  ];
  CK_CCM_PARAMS._fields_ = [
    ["ulDataLen", CK_ULONG],
    ["pNonce", CK_BYTE_PTR],
    ["ulNonceLen", CK_ULONG],
    ["pAAD", CK_BYTE_PTR],
    ["ulAADLen", CK_ULONG],
    ["ulMACLen", CK_ULONG],
  ];
  CK_CCM_MESSAGE_PARAMS._fields_ = [
    ["ulDataLen", CK_ULONG],
    ["pNonce", CK_BYTE_PTR],
    ["ulNonceLen", CK_ULONG],
    ["ulNonceFixedBits", CK_ULONG],
    ["nonceGenerator", CK_GENERATOR_FUNCTION],
    ["pMAC", CK_BYTE_PTR],
    ["ulMACLen", CK_ULONG],
  ];
  CK_CCM_WRAP_PARAMS._fields_ = [
    ["ulDataLen", CK_ULONG],
    ["pNonce", CK_BYTE_PTR],
    ["ulNonceLen", CK_ULONG],
    ["ulNonceFixedBits", CK_ULONG],
    ["nonceGenerator", CK_GENERATOR_FUNCTION],
    ["pAAD", CK_BYTE_PTR],
    ["ulAADLen", CK_ULONG],
    ["ulMACLen", CK_ULONG],
  ];
  CK_AES_GCM_PARAMS._fields_ = [
    ["pIv", CK_BYTE_PTR],
    ["ulIvLen", CK_ULONG],
    ["ulIvBits", CK_ULONG],
    ["pAAD", CK_BYTE_PTR],
    ["ulAADLen", CK_ULONG],
    ["ulTagBits", CK_ULONG],
  ];
  CK_AES_CCM_PARAMS._fields_ = [
    ["ulDataLen", CK_ULONG],
    ["pNonce", CK_BYTE_PTR],
    ["ulNonceLen", CK_ULONG],
    ["pAAD", CK_BYTE_PTR],
    ["ulAADLen", CK_ULONG],
    ["ulMACLen", CK_ULONG],
  ];
  CK_CAMELLIA_CTR_PARAMS._fields_ = [
    ["ulCounterBits", CK_ULONG],
    ["cb", ctypes.ARRAY(CK_BYTE, 16)],
  ];
  CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS._fields_ = [
    ["iv", ctypes.ARRAY(CK_BYTE, 16)],
    ["pData", CK_BYTE_PTR],
    ["length", CK_ULONG],
  ];
  CK_ARIA_CBC_ENCRYPT_DATA_PARAMS._fields_ = [
    ["iv", ctypes.ARRAY(CK_BYTE, 16)],
    ["pData", CK_BYTE_PTR],
    ["length", CK_ULONG],
  ];
  CK_DSA_PARAMETER_GEN_PARAM._fields_ = [
    ["hash", CK_MECHANISM_TYPE],
    ["pSeed", CK_BYTE_PTR],
    ["ulSeedLen", CK_ULONG],
    ["ulIndex", CK_ULONG],
  ];
  CK_ECDH_AES_KEY_WRAP_PARAMS._fields_ = [
    ["ulAESKeyBits", CK_ULONG],
    ["kdf", CK_EC_KDF_TYPE],
    ["ulSharedDataLen", CK_ULONG],
    ["pSharedData", CK_BYTE_PTR],
  ];
  CK_RSA_AES_KEY_WRAP_PARAMS._fields_ = [
    ["ulAESKeyBits", CK_ULONG],
    ["pOAEPParams", CK_RSA_PKCS_OAEP_PARAMS_PTR],
  ];
  CK_TLS12_MASTER_KEY_DERIVE_PARAMS._fields_ = [
    ["RandomInfo", CK_SSL3_RANDOM_DATA],
    ["pVersion", CK_VERSION_PTR],
    ["prfHashMechanism", CK_MECHANISM_TYPE],
  ];
  CK_TLS12_KEY_MAT_PARAMS._fields_ = [
    ["ulMacSizeInBits", CK_ULONG],
    ["ulKeySizeInBits", CK_ULONG],
    ["ulIVSizeInBits", CK_ULONG],
    ["bIsExport", CK_BBOOL],
    ["RandomInfo", CK_SSL3_RANDOM_DATA],
    ["pReturnedKeyMaterial", CK_SSL3_KEY_MAT_OUT_PTR],
    ["prfHashMechanism", CK_MECHANISM_TYPE],
  ];
  CK_TLS_KDF_PARAMS._fields_ = [
    ["prfMechanism", CK_MECHANISM_TYPE],
    ["pLabel", CK_BYTE_PTR],
    ["ulLabelLength", CK_ULONG],
    ["RandomInfo", CK_SSL3_RANDOM_DATA],
    ["pContextData", CK_BYTE_PTR],
    ["ulContextDataLength", CK_ULONG],
  ];
  CK_TLS_MAC_PARAMS._fields_ = [
    ["prfHashMechanism", CK_MECHANISM_TYPE],
    ["ulMacLength", CK_ULONG],
    ["ulServerOrClient", CK_ULONG],
  ];
  CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS._fields_ = [
    ["prfHashMechanism", CK_MECHANISM_TYPE],
    ["pSessionHash", CK_BYTE_PTR],
    ["ulSessionHashLen", CK_ULONG],
    ["pVersion", CK_VERSION_PTR],
  ];
  CK_GOSTR3410_DERIVE_PARAMS._fields_ = [
    ["kdf", CK_EC_KDF_TYPE],
    ["pPublicData", CK_BYTE_PTR],
    ["ulPublicDataLen", CK_ULONG],
    ["pUKM", CK_BYTE_PTR],
    ["ulUKMLen", CK_ULONG],
  ];
  CK_GOSTR3410_KEY_WRAP_PARAMS._fields_ = [
    ["pWrapOID", CK_BYTE_PTR],
    ["ulWrapOIDLen", CK_ULONG],
    ["pUKM", CK_BYTE_PTR],
    ["ulUKMLen", CK_ULONG],
    ["hKey", CK_OBJECT_HANDLE],
  ];
  CK_SEED_CBC_ENCRYPT_DATA_PARAMS._fields_ = [
    ["iv", ctypes.ARRAY(CK_BYTE, 16)],
    ["pData", CK_BYTE_PTR],
    ["length", CK_ULONG],
  ];
  CK_PRF_DATA_PARAM._fields_ = [
    ["type", CK_PRF_DATA_TYPE],
    ["pValue", CK_VOID_PTR],
    ["ulValueLen", CK_ULONG],
  ];
  CK_SP800_108_COUNTER_FORMAT._fields_ = [
    ["bLittleEndian", CK_BBOOL],
    ["ulWidthInBits", CK_ULONG],
  ];
  CK_SP800_108_DKM_LENGTH_FORMAT._fields_ = [
    ["dkmLengthMethod", CK_SP800_108_DKM_LENGTH_METHOD],
    ["bLittleEndian", CK_BBOOL],
    ["ulWidthInBits", CK_ULONG],
  ];
  CK_DERIVED_KEY._fields_ = [
    ["pTemplate", CK_ATTRIBUTE_PTR],
    ["ulAttributeCount", CK_ULONG],
    ["phKey", CK_OBJECT_HANDLE_PTR],
  ];
  CK_SP800_108_KDF_PARAMS._fields_ = [
    ["prfType", CK_SP800_108_PRF_TYPE],
    ["ulNumberOfDataParams", CK_ULONG],
    ["pDataParams", CK_PRF_DATA_PARAM_PTR],
    ["ulAdditionalDerivedKeys", CK_ULONG],
    ["pAdditionalDerivedKeys", CK_DERIVED_KEY_PTR],
  ];
  CK_SP800_108_FEEDBACK_KDF_PARAMS._fields_ = [
    ["prfType", CK_SP800_108_PRF_TYPE],
    ["ulNumberOfDataParams", CK_ULONG],
    ["pDataParams", CK_PRF_DATA_PARAM_PTR],
    ["ulIVLen", CK_ULONG],
    ["pIV", CK_BYTE_PTR],
    ["ulAdditionalDerivedKeys", CK_ULONG],
    ["pAdditionalDerivedKeys", CK_DERIVED_KEY_PTR],
  ];
  CK_EDDSA_PARAMS._fields_ = [
    ["phFlag", CK_BBOOL],
    ["ulContextDataLen", CK_ULONG],
    ["pContextData", CK_BYTE_PTR],
  ];
  CK_CHACHA20_PARAMS._fields_ = [
    ["pBlockCounter", CK_BYTE_PTR],
    ["blockCounterBits", CK_ULONG],
    ["pNonce", CK_BYTE_PTR],
    ["ulNonceBits", CK_ULONG],
  ];
  CK_SALSA20_PARAMS._fields_ = [
    ["pBlockCounter", CK_BYTE_PTR],
    ["pNonce", CK_BYTE_PTR],
    ["ulNonceBits", CK_ULONG],
  ];
  CK_SALSA20_CHACHA20_POLY1305_PARAMS._fields_ = [
    ["pNonce", CK_BYTE_PTR],
    ["ulNonceLen", CK_ULONG],
    ["pAAD", CK_BYTE_PTR],
    ["ulAADLen", CK_ULONG],
  ];
  CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS._fields_ = [
    ["pNonce", CK_BYTE_PTR],
    ["ulNonceLen", CK_ULONG],
    ["pTag", CK_BYTE_PTR],
  ];
  CK_X3DH_INITIATE_PARAMS._fields_ = [
    ["kdf", CK_X3DH_KDF_TYPE],
    ["pPeer_identity", CK_OBJECT_HANDLE],
    ["pPeer_prekey", CK_OBJECT_HANDLE],
    ["pPrekey_signature", CK_BYTE_PTR],
    ["pOnetime_key", CK_BYTE_PTR],
    ["pOwn_identity", CK_OBJECT_HANDLE],
    ["pOwn_ephemeral", CK_OBJECT_HANDLE],
  ];
  CK_X3DH_RESPOND_PARAMS._fields_ = [
    ["kdf", CK_X3DH_KDF_TYPE],
    ["pIdentity_id", CK_BYTE_PTR],
    ["pPrekey_id", CK_BYTE_PTR],
    ["pOnetime_id", CK_BYTE_PTR],
    ["pInitiator_identity", CK_OBJECT_HANDLE],
    ["pInitiator_ephemeral", CK_BYTE_PTR],
  ];
  CK_X2RATCHET_INITIALIZE_PARAMS._fields_ = [
    ["sk", CK_BYTE_PTR],
    ["peer_public_prekey", CK_OBJECT_HANDLE],
    ["peer_public_identity", CK_OBJECT_HANDLE],
    ["own_public_identity", CK_OBJECT_HANDLE],
    ["bEncryptedHeader", CK_BBOOL],
    ["eCurve", CK_ULONG],
    ["aeadMechanism", CK_MECHANISM_TYPE],
    ["kdfMechanism", CK_X2RATCHET_KDF_TYPE],
  ];
  CK_X2RATCHET_RESPOND_PARAMS._fields_ = [
    ["sk", CK_BYTE_PTR],
    ["own_prekey", CK_OBJECT_HANDLE],
    ["initiator_identity", CK_OBJECT_HANDLE],
    ["own_public_identity", CK_OBJECT_HANDLE],
    ["bEncryptedHeader", CK_BBOOL],
    ["eCurve", CK_ULONG],
    ["aeadMechanism", CK_MECHANISM_TYPE],
    ["kdfMechanism", CK_X2RATCHET_KDF_TYPE],
  ];
  CK_XEDDSA_PARAMS._fields_ = [["hash", CK_XEDDSA_HASH_TYPE]];
  CK_HKDF_PARAMS._fields_ = [
    ["bExtract", CK_BBOOL],
    ["bExpand", CK_BBOOL],
    ["prfHashMechanism", CK_MECHANISM_TYPE],
    ["ulSaltType", CK_ULONG],
    ["pSalt", CK_BYTE_PTR],
    ["ulSaltLen", CK_ULONG],
    ["hSaltKey", CK_OBJECT_HANDLE],
    ["pInfo", CK_BYTE_PTR],
    ["ulInfoLen", CK_ULONG],
  ];
  specifiedParams._fields_ = [
    ["levels", CK_HSS_LEVELS],
    ["lm_type", ctypes.ARRAY(CK_LMS_TYPE, 8)],
    ["lm_ots_type", ctypes.ARRAY(CK_LMOTS_TYPE, 8)],
  ];
  CK_IKE2_PRF_PLUS_DERIVE_PARAMS._fields_ = [
    ["prfMechanism", CK_MECHANISM_TYPE],
    ["bHasSeedKey", CK_BBOOL],
    ["hSeedKey", CK_OBJECT_HANDLE],
    ["pSeedData", CK_BYTE_PTR],
    ["ulSeedDataLen", CK_ULONG],
  ];
  CK_IKE_PRF_DERIVE_PARAMS._fields_ = [
    ["prfMechanism", CK_MECHANISM_TYPE],
    ["bDataAsKey", CK_BBOOL],
    ["bRekey", CK_BBOOL],
    ["pNi", CK_BYTE_PTR],
    ["ulNiLen", CK_ULONG],
    ["pNr", CK_BYTE_PTR],
    ["ulNrLen", CK_ULONG],
    ["hNewKey", CK_OBJECT_HANDLE],
  ];
  CK_IKE1_PRF_DERIVE_PARAMS._fields_ = [
    ["prfMechanism", CK_MECHANISM_TYPE],
    ["bHasPrevKey", CK_BBOOL],
    ["hKeygxy", CK_OBJECT_HANDLE],
    ["hPrevKey", CK_OBJECT_HANDLE],
    ["pCKYi", CK_BYTE_PTR],
    ["ulCKYiLen", CK_ULONG],
    ["pCKYr", CK_BYTE_PTR],
    ["ulCKYrLen", CK_ULONG],
    ["keyNumber", CK_BYTE],
  ];
  CK_IKE1_EXTENDED_DERIVE_PARAMS._fields_ = [
    ["prfMechanism", CK_MECHANISM_TYPE],
    ["bHasKeygxy", CK_BBOOL],
    ["hKeygxy", CK_OBJECT_HANDLE],
    ["pExtraData", CK_BYTE_PTR],
    ["ulExtraDataLen", CK_ULONG],
  ];
  CK_ASYNC_DATA._fields_ = [
    ["ulVersion", CK_ULONG],
    ["pValue", CK_BYTE_PTR],
    ["ulValue", CK_ULONG],
    ["hObject", CK_OBJECT_HANDLE],
    ["hAdditionalObject", CK_OBJECT_HANDLE],
  ];
  CK_SIGN_ADDITIONAL_CONTEXT._fields_ = [
    ["hedgeVariant", CK_HEDGE_TYPE],
    ["pContext", CK_BYTE_PTR],
    ["ulContextLen", CK_ULONG],
  ];
  CK_HASH_SIGN_ADDITIONAL_CONTEXT._fields_ = [
    ["hedgeVariant", CK_HEDGE_TYPE],
    ["pContext", CK_BYTE_PTR],
    ["ulContextLen", CK_ULONG],
    ["hash", CK_MECHANISM_TYPE],
  ];
  return {
    packing,
    CK_BYTE,
    CK_CHAR,
    CK_UTF8CHAR,
    CK_BBOOL,
    CK_ULONG,
    CK_LONG,
    CK_FLAGS,
    CK_BYTE_PTR,
    CK_CHAR_PTR,
    CK_UTF8CHAR_PTR,
    CK_ULONG_PTR,
    CK_VOID_PTR,
    CK_FLAGS_PTR,
    CK_VOID_PTR_PTR,
    CK_VERSION_PTR,
    CK_INFO_PTR,
    CK_NOTIFICATION,
    CK_SLOT_ID,
    CK_SLOT_ID_PTR,
    CK_SLOT_INFO_PTR,
    CK_TOKEN_INFO_PTR,
    CK_SESSION_HANDLE,
    CK_SESSION_HANDLE_PTR,
    CK_USER_TYPE,
    CK_STATE,
    CK_SESSION_INFO_PTR,
    CK_OBJECT_HANDLE,
    CK_OBJECT_HANDLE_PTR,
    CK_OBJECT_CLASS,
    CK_OBJECT_CLASS_PTR,
    CK_HW_FEATURE_TYPE,
    CK_KEY_TYPE,
    CK_CERTIFICATE_TYPE,
    CK_ATTRIBUTE_TYPE,
    CK_ATTRIBUTE_PTR,
    CK_MECHANISM_TYPE,
    CK_MECHANISM_TYPE_PTR,
    CK_MECHANISM_PTR,
    CK_MECHANISM_INFO_PTR,
    CK_RV,
    CK_FUNCTION_LIST_PTR,
    CK_FUNCTION_LIST_3_0_PTR,
    CK_FUNCTION_LIST_3_2_PTR,
    CK_FUNCTION_LIST_PTR_PTR,
    CK_FUNCTION_LIST_3_0_PTR_PTR,
    CK_FUNCTION_LIST_3_2_PTR_PTR,
    CK_INTERFACE_PTR,
    CK_INTERFACE_PTR_PTR,
    CK_C_INITIALIZE_ARGS_PTR,
    CK_RSA_PKCS_MGF_TYPE,
    CK_RSA_PKCS_MGF_TYPE_PTR,
    CK_RSA_PKCS_OAEP_SOURCE_TYPE,
    CK_RSA_PKCS_OAEP_SOURCE_TYPE_PTR,
    CK_RSA_PKCS_OAEP_PARAMS_PTR,
    CK_RSA_PKCS_PSS_PARAMS_PTR,
    CK_EC_KDF_TYPE,
    CK_EC_KDF_TYPE_PTR,
    CK_ECDH1_DERIVE_PARAMS_PTR,
    CK_ECDH2_DERIVE_PARAMS_PTR,
    CK_ECMQV_DERIVE_PARAMS_PTR,
    CK_X9_42_DH_KDF_TYPE,
    CK_X9_42_DH_KDF_TYPE_PTR,
    CK_X9_42_DH1_DERIVE_PARAMS_PTR,
    CK_X9_42_DH2_DERIVE_PARAMS_PTR,
    CK_X9_42_MQV_DERIVE_PARAMS_PTR,
    CK_KEA_DERIVE_PARAMS_PTR,
    CK_RC2_PARAMS,
    CK_RC2_PARAMS_PTR,
    CK_RC2_CBC_PARAMS_PTR,
    CK_RC2_MAC_GENERAL_PARAMS_PTR,
    CK_RC5_PARAMS_PTR,
    CK_RC5_CBC_PARAMS_PTR,
    CK_RC5_MAC_GENERAL_PARAMS_PTR,
    CK_MAC_GENERAL_PARAMS,
    CK_MAC_GENERAL_PARAMS_PTR,
    CK_DES_CBC_ENCRYPT_DATA_PARAMS_PTR,
    CK_AES_CBC_ENCRYPT_DATA_PARAMS_PTR,
    CK_SKIPJACK_PRIVATE_WRAP_PARAMS_PTR,
    CK_SKIPJACK_RELAYX_PARAMS_PTR,
    CK_PBE_PARAMS_PTR,
    CK_KEY_WRAP_SET_OAEP_PARAMS_PTR,
    CK_SSL3_MASTER_KEY_DERIVE_PARAMS_PTR,
    CK_SSL3_KEY_MAT_OUT_PTR,
    CK_SSL3_KEY_MAT_PARAMS_PTR,
    CK_TLS_PRF_PARAMS_PTR,
    CK_WTLS_RANDOM_DATA_PTR,
    CK_WTLS_MASTER_KEY_DERIVE_PARAMS_PTR,
    CK_WTLS_PRF_PARAMS_PTR,
    CK_WTLS_KEY_MAT_OUT_PTR,
    CK_WTLS_KEY_MAT_PARAMS_PTR,
    CK_CMS_SIG_PARAMS_PTR,
    CK_KEY_DERIVATION_STRING_DATA_PTR,
    CK_EXTRACT_PARAMS,
    CK_EXTRACT_PARAMS_PTR,
    CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE,
    CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE_PTR,
    CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE,
    CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE_PTR,
    CK_PKCS5_PBKD2_PARAMS_PTR,
    CK_PKCS5_PBKD2_PARAMS2_PTR,
    CK_OTP_PARAM_TYPE,
    CK_PARAM_TYPE,
    CK_OTP_PARAM_PTR,
    CK_OTP_PARAMS_PTR,
    CK_OTP_SIGNATURE_INFO_PTR,
    CK_KIP_PARAMS_PTR,
    CK_AES_CTR_PARAMS_PTR,
    CK_GCM_PARAMS_PTR,
    CK_GENERATOR_FUNCTION,
    CK_GCM_MESSAGE_PARAMS_PTR,
    CK_GCM_WRAP_PARAMS_PTR,
    CK_CCM_PARAMS_PTR,
    CK_CCM_MESSAGE_PARAMS_PTR,
    CK_CCM_WRAP_PARAMS_PTR,
    CK_AES_GCM_PARAMS_PTR,
    CK_AES_CCM_PARAMS_PTR,
    CK_CAMELLIA_CTR_PARAMS_PTR,
    CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS_PTR,
    CK_ARIA_CBC_ENCRYPT_DATA_PARAMS_PTR,
    CK_DSA_PARAMETER_GEN_PARAM_PTR,
    CK_ECDH_AES_KEY_WRAP_PARAMS_PTR,
    CK_JAVA_MIDP_SECURITY_DOMAIN,
    CK_CERTIFICATE_CATEGORY,
    CK_RSA_AES_KEY_WRAP_PARAMS_PTR,
    CK_TLS12_MASTER_KEY_DERIVE_PARAMS_PTR,
    CK_TLS12_KEY_MAT_PARAMS_PTR,
    CK_TLS_KDF_PARAMS_PTR,
    CK_TLS_MAC_PARAMS_PTR,
    CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS_PTR,
    CK_GOSTR3410_DERIVE_PARAMS_PTR,
    CK_GOSTR3410_KEY_WRAP_PARAMS_PTR,
    CK_SEED_CBC_ENCRYPT_DATA_PARAMS_PTR,
    CK_PROFILE_ID,
    CK_PROFILE_ID_PTR,
    CK_PRF_DATA_TYPE,
    CK_SP800_108_PRF_TYPE,
    CK_PRF_DATA_PARAM_PTR,
    CK_SP800_108_COUNTER_FORMAT_PTR,
    CK_SP800_108_DKM_LENGTH_METHOD,
    CK_SP800_108_DKM_LENGTH_FORMAT_PTR,
    CK_DERIVED_KEY_PTR,
    CK_SP800_108_KDF_PARAMS_PTR,
    CK_SP800_108_FEEDBACK_KDF_PARAMS_PTR,
    CK_EDDSA_PARAMS_PTR,
    CK_CHACHA20_PARAMS_PTR,
    CK_SALSA20_PARAMS_PTR,
    CK_SALSA20_CHACHA20_POLY1305_PARAMS_PTR,
    CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS_PTR,
    CK_X3DH_KDF_TYPE,
    CK_X3DH_KDF_TYPE_PTR,
    CK_X2RATCHET_KDF_TYPE,
    CK_X2RATCHET_KDF_TYPE_PTR,
    CK_X2RATCHET_INITIALIZE_PARAMS_PTR,
    CK_X2RATCHET_RESPOND_PARAMS_PTR,
    CK_XEDDSA_HASH_TYPE,
    CK_XEDDSA_HASH_TYPE_PTR,
    CK_XEDDSA_PARAMS_PTR,
    CK_HKDF_PARAMS_PTR,
    CK_HSS_LEVELS,
    CK_LMS_TYPE,
    CK_LMOTS_TYPE,
    CK_IKE2_PRF_PLUS_DERIVE_PARAMS_PTR,
    CK_IKE_PRF_DERIVE_PARAMS_PTR,
    CK_IKE1_PRF_DERIVE_PARAMS_PTR,
    CK_IKE1_EXTENDED_DERIVE_PARAMS_PTR,
    CK_ASYNC_DATA_PTR,
    CK_SESSION_VALIDATION_FLAGS_TYPE,
    CK_VALIDATION_TYPE,
    CK_VALIDATION_TYPE_PTR,
    CK_VALIDATION_AUTHORITY_TYPE,
    CK_VALIDATION_AUTHORITY_TYPE_PTR,
    CK_XMSSMT_PARAMETER_SET_TYPE,
    CK_XMSS_PARAMETER_SET_TYPE,
    CK_HEDGE_TYPE,
    CK_ML_DSA_PARAMETER_SET_TYPE,
    CK_SLH_DSA_PARAMETER_SET_TYPE,
    CK_ML_KEM_PARAMETER_SET_TYPE,
    CK_TRUST,
    CK_VERSION,
    CK_INFO,
    CK_SLOT_INFO,
    CK_TOKEN_INFO,
    CK_SESSION_INFO,
    CK_ATTRIBUTE,
    CK_DATE,
    CK_MECHANISM,
    CK_MECHANISM_INFO,
    CK_INTERFACE,
    CK_C_INITIALIZE_ARGS,
    CK_RSA_PKCS_OAEP_PARAMS,
    CK_RSA_PKCS_PSS_PARAMS,
    CK_ECDH1_DERIVE_PARAMS,
    CK_ECDH2_DERIVE_PARAMS,
    CK_ECMQV_DERIVE_PARAMS,
    CK_X9_42_DH1_DERIVE_PARAMS,
    CK_X9_42_DH2_DERIVE_PARAMS,
    CK_X9_42_MQV_DERIVE_PARAMS,
    CK_KEA_DERIVE_PARAMS,
    CK_RC2_CBC_PARAMS,
    CK_RC2_MAC_GENERAL_PARAMS,
    CK_RC5_PARAMS,
    CK_RC5_CBC_PARAMS,
    CK_RC5_MAC_GENERAL_PARAMS,
    CK_DES_CBC_ENCRYPT_DATA_PARAMS,
    CK_AES_CBC_ENCRYPT_DATA_PARAMS,
    CK_SKIPJACK_PRIVATE_WRAP_PARAMS,
    CK_SKIPJACK_RELAYX_PARAMS,
    CK_PBE_PARAMS,
    CK_KEY_WRAP_SET_OAEP_PARAMS,
    CK_SSL3_RANDOM_DATA,
    CK_SSL3_MASTER_KEY_DERIVE_PARAMS,
    CK_SSL3_KEY_MAT_OUT,
    CK_SSL3_KEY_MAT_PARAMS,
    CK_TLS_PRF_PARAMS,
    CK_WTLS_RANDOM_DATA,
    CK_WTLS_MASTER_KEY_DERIVE_PARAMS,
    CK_WTLS_PRF_PARAMS,
    CK_WTLS_KEY_MAT_OUT,
    CK_WTLS_KEY_MAT_PARAMS,
    CK_CMS_SIG_PARAMS,
    CK_KEY_DERIVATION_STRING_DATA,
    CK_PKCS5_PBKD2_PARAMS,
    CK_PKCS5_PBKD2_PARAMS2,
    CK_OTP_PARAM,
    CK_OTP_PARAMS,
    CK_OTP_SIGNATURE_INFO,
    CK_KIP_PARAMS,
    CK_AES_CTR_PARAMS,
    CK_GCM_PARAMS,
    CK_GCM_MESSAGE_PARAMS,
    CK_GCM_WRAP_PARAMS,
    CK_CCM_PARAMS,
    CK_CCM_MESSAGE_PARAMS,
    CK_CCM_WRAP_PARAMS,
    CK_AES_GCM_PARAMS,
    CK_AES_CCM_PARAMS,
    CK_CAMELLIA_CTR_PARAMS,
    CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS,
    CK_ARIA_CBC_ENCRYPT_DATA_PARAMS,
    CK_DSA_PARAMETER_GEN_PARAM,
    CK_ECDH_AES_KEY_WRAP_PARAMS,
    CK_RSA_AES_KEY_WRAP_PARAMS,
    CK_TLS12_MASTER_KEY_DERIVE_PARAMS,
    CK_TLS12_KEY_MAT_PARAMS,
    CK_TLS_KDF_PARAMS,
    CK_TLS_MAC_PARAMS,
    CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS,
    CK_GOSTR3410_DERIVE_PARAMS,
    CK_GOSTR3410_KEY_WRAP_PARAMS,
    CK_SEED_CBC_ENCRYPT_DATA_PARAMS,
    CK_PRF_DATA_PARAM,
    CK_SP800_108_COUNTER_FORMAT,
    CK_SP800_108_DKM_LENGTH_FORMAT,
    CK_DERIVED_KEY,
    CK_SP800_108_KDF_PARAMS,
    CK_SP800_108_FEEDBACK_KDF_PARAMS,
    CK_EDDSA_PARAMS,
    CK_CHACHA20_PARAMS,
    CK_SALSA20_PARAMS,
    CK_SALSA20_CHACHA20_POLY1305_PARAMS,
    CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS,
    CK_X3DH_INITIATE_PARAMS,
    CK_X3DH_RESPOND_PARAMS,
    CK_X2RATCHET_INITIALIZE_PARAMS,
    CK_X2RATCHET_RESPOND_PARAMS,
    CK_XEDDSA_PARAMS,
    CK_HKDF_PARAMS,
    specifiedParams,
    CK_IKE2_PRF_PLUS_DERIVE_PARAMS,
    CK_IKE_PRF_DERIVE_PARAMS,
    CK_IKE1_PRF_DERIVE_PARAMS,
    CK_IKE1_EXTENDED_DERIVE_PARAMS,
    CK_ASYNC_DATA,
    CK_SIGN_ADDITIONAL_CONTEXT,
    CK_HASH_SIGN_ADDITIONAL_CONTEXT,
    CK_FUNCTION_LIST,
    CK_FUNCTION_LIST_3_0,
    CK_FUNCTION_LIST_3_2,
    CK_NOTIFY,
    CK_CREATEMUTEX,
    CK_DESTROYMUTEX,
    CK_LOCKMUTEX,
    CK_UNLOCKMUTEX,
  };
}
