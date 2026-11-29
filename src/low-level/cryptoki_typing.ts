/*
 * Adapted from the OASIS PKCS #11 3.2 Standard headers:
 * https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/os/include/pkcs11-v3.2/
 * Copyright (c) OASIS Open 2016, 2019, 2024. All Rights Reserved.
 * Distributed under the terms of the OASIS IPR Policy,
 * [http://www.oasis-open.org/policies-guidelines/ipr], AS-IS, WITHOUT ANY
 * IMPLIED OR EXPRESS WARRANTY; there is no warranty of MERCHANTABILITY, FITNESS FOR A
 * PARTICULAR PURPOSE or NONINFRINGEMENT of the rights of others.
 */

import type * as ctypes from "node-ctypes";

export type CryptokiVersion = "2.20" | "2.40" | "3.0" | "3.1" | "3.2";

export interface TypeOptions {
  packing?: 1 | null;
}

interface StructureValue extends ctypes.Structure<{}> {
  [field: string]: unknown;
}

interface StructureStatics extends Omit<typeof ctypes.Structure, "prototype" | "_fields_"> {
  _fields_: readonly [string, ctypes.FFIType][];
}

type StructureArguments<Fields extends Record<string, ctypes.FFIType>, Args extends unknown[]> = [] | Args | [values: { [K in keyof Fields]?: FieldInput<Fields[K]> }];

interface CK_VERSIONType extends StructureStatics {
  new (...args: StructureArguments<{ major: CryptokiTypes["CK_BYTE"]; minor: CryptokiTypes["CK_BYTE"] }, [major?: FieldInput<CryptokiTypes["CK_BYTE"]>, minor?: FieldInput<CryptokiTypes["CK_BYTE"]>]>): CK_VERSIONValue;
  readonly prototype: CK_VERSIONValue;
}

interface CK_INFOType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        cryptokiVersion: CryptokiTypes["CK_VERSION"];
        manufacturerID: ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>;
        flags: CryptokiTypes["CK_FLAGS"];
        libraryDescription: ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>;
        libraryVersion: CryptokiTypes["CK_VERSION"];
      },
      [
        cryptokiVersion?: FieldInput<CryptokiTypes["CK_VERSION"]>,
        manufacturerID?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>>,
        flags?: FieldInput<CryptokiTypes["CK_FLAGS"]>,
        libraryDescription?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>>,
        libraryVersion?: FieldInput<CryptokiTypes["CK_VERSION"]>,
      ]
    >
  ): CK_INFOValue;
  readonly prototype: CK_INFOValue;
}

interface CK_SLOT_INFOType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        slotDescription: ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>;
        manufacturerID: ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>;
        flags: CryptokiTypes["CK_FLAGS"];
        hardwareVersion: CryptokiTypes["CK_VERSION"];
        firmwareVersion: CryptokiTypes["CK_VERSION"];
      },
      [
        slotDescription?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>>,
        manufacturerID?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>>,
        flags?: FieldInput<CryptokiTypes["CK_FLAGS"]>,
        hardwareVersion?: FieldInput<CryptokiTypes["CK_VERSION"]>,
        firmwareVersion?: FieldInput<CryptokiTypes["CK_VERSION"]>,
      ]
    >
  ): CK_SLOT_INFOValue;
  readonly prototype: CK_SLOT_INFOValue;
}

interface CK_TOKEN_INFOType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        label: ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>;
        manufacturerID: ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>;
        model: ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>;
        serialNumber: ctypes.ArrayTypeDef<CryptokiTypes["CK_CHAR"]>;
        flags: CryptokiTypes["CK_FLAGS"];
        ulMaxSessionCount: CryptokiTypes["CK_ULONG"];
        ulSessionCount: CryptokiTypes["CK_ULONG"];
        ulMaxRwSessionCount: CryptokiTypes["CK_ULONG"];
        ulRwSessionCount: CryptokiTypes["CK_ULONG"];
        ulMaxPinLen: CryptokiTypes["CK_ULONG"];
        ulMinPinLen: CryptokiTypes["CK_ULONG"];
        ulTotalPublicMemory: CryptokiTypes["CK_ULONG"];
        ulFreePublicMemory: CryptokiTypes["CK_ULONG"];
        ulTotalPrivateMemory: CryptokiTypes["CK_ULONG"];
        ulFreePrivateMemory: CryptokiTypes["CK_ULONG"];
        hardwareVersion: CryptokiTypes["CK_VERSION"];
        firmwareVersion: CryptokiTypes["CK_VERSION"];
        utcTime: ctypes.ArrayTypeDef<CryptokiTypes["CK_CHAR"]>;
      },
      [
        label?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>>,
        manufacturerID?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>>,
        model?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>>,
        serialNumber?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_CHAR"]>>,
        flags?: FieldInput<CryptokiTypes["CK_FLAGS"]>,
        ulMaxSessionCount?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulSessionCount?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulMaxRwSessionCount?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulRwSessionCount?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulMaxPinLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulMinPinLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulTotalPublicMemory?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulFreePublicMemory?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulTotalPrivateMemory?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulFreePrivateMemory?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        hardwareVersion?: FieldInput<CryptokiTypes["CK_VERSION"]>,
        firmwareVersion?: FieldInput<CryptokiTypes["CK_VERSION"]>,
        utcTime?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_CHAR"]>>,
      ]
    >
  ): CK_TOKEN_INFOValue;
  readonly prototype: CK_TOKEN_INFOValue;
}

interface CK_SESSION_INFOType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { slotID: CryptokiTypes["CK_SLOT_ID"]; state: CryptokiTypes["CK_STATE"]; flags: CryptokiTypes["CK_FLAGS"]; ulDeviceError: CryptokiTypes["CK_ULONG"] },
      [slotID?: FieldInput<CryptokiTypes["CK_SLOT_ID"]>, state?: FieldInput<CryptokiTypes["CK_STATE"]>, flags?: FieldInput<CryptokiTypes["CK_FLAGS"]>, ulDeviceError?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_SESSION_INFOValue;
  readonly prototype: CK_SESSION_INFOValue;
}

interface CK_ATTRIBUTEType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { type: CryptokiTypes["CK_ATTRIBUTE_TYPE"]; pValue: CryptokiTypes["CK_VOID_PTR"]; ulValueLen: CryptokiTypes["CK_ULONG"] },
      [type?: FieldInput<CryptokiTypes["CK_ATTRIBUTE_TYPE"]>, pValue?: FieldInput<CryptokiTypes["CK_VOID_PTR"]>, ulValueLen?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_ATTRIBUTEValue;
  readonly prototype: CK_ATTRIBUTEValue;
}

interface CK_DATEType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { year: ctypes.ArrayTypeDef<CryptokiTypes["CK_CHAR"]>; month: ctypes.ArrayTypeDef<CryptokiTypes["CK_CHAR"]>; day: ctypes.ArrayTypeDef<CryptokiTypes["CK_CHAR"]> },
      [year?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_CHAR"]>>, month?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_CHAR"]>>, day?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_CHAR"]>>]
    >
  ): CK_DATEValue;
  readonly prototype: CK_DATEValue;
}

interface CK_MECHANISMType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { mechanism: CryptokiTypes["CK_MECHANISM_TYPE"]; pParameter: CryptokiTypes["CK_VOID_PTR"]; ulParameterLen: CryptokiTypes["CK_ULONG"] },
      [mechanism?: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>, pParameter?: FieldInput<CryptokiTypes["CK_VOID_PTR"]>, ulParameterLen?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_MECHANISMValue;
  readonly prototype: CK_MECHANISMValue;
}

interface CK_MECHANISM_INFOType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { ulMinKeySize: CryptokiTypes["CK_ULONG"]; ulMaxKeySize: CryptokiTypes["CK_ULONG"]; flags: CryptokiTypes["CK_FLAGS"] },
      [ulMinKeySize?: FieldInput<CryptokiTypes["CK_ULONG"]>, ulMaxKeySize?: FieldInput<CryptokiTypes["CK_ULONG"]>, flags?: FieldInput<CryptokiTypes["CK_FLAGS"]>]
    >
  ): CK_MECHANISM_INFOValue;
  readonly prototype: CK_MECHANISM_INFOValue;
}

interface CK_INTERFACEType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { pInterfaceName: CryptokiTypes["CK_UTF8CHAR_PTR"]; pFunctionList: CryptokiTypes["CK_VOID_PTR"]; flags: CryptokiTypes["CK_FLAGS"] },
      [pInterfaceName?: FieldInput<CryptokiTypes["CK_UTF8CHAR_PTR"]>, pFunctionList?: FieldInput<CryptokiTypes["CK_VOID_PTR"]>, flags?: FieldInput<CryptokiTypes["CK_FLAGS"]>]
    >
  ): CK_INTERFACEValue;
  readonly prototype: CK_INTERFACEValue;
}

interface CK_C_INITIALIZE_ARGSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        CreateMutex: CryptokiTypes["CK_CREATEMUTEX"];
        DestroyMutex: CryptokiTypes["CK_DESTROYMUTEX"];
        LockMutex: CryptokiTypes["CK_LOCKMUTEX"];
        UnlockMutex: CryptokiTypes["CK_UNLOCKMUTEX"];
        flags: CryptokiTypes["CK_FLAGS"];
        pReserved: CryptokiTypes["CK_VOID_PTR"];
      },
      [
        CreateMutex?: FieldInput<CryptokiTypes["CK_CREATEMUTEX"]>,
        DestroyMutex?: FieldInput<CryptokiTypes["CK_DESTROYMUTEX"]>,
        LockMutex?: FieldInput<CryptokiTypes["CK_LOCKMUTEX"]>,
        UnlockMutex?: FieldInput<CryptokiTypes["CK_UNLOCKMUTEX"]>,
        flags?: FieldInput<CryptokiTypes["CK_FLAGS"]>,
        pReserved?: FieldInput<CryptokiTypes["CK_VOID_PTR"]>,
      ]
    >
  ): CK_C_INITIALIZE_ARGSValue;
  readonly prototype: CK_C_INITIALIZE_ARGSValue;
}

interface CK_RSA_PKCS_OAEP_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { hashAlg: CryptokiTypes["CK_MECHANISM_TYPE"]; mgf: CryptokiTypes["CK_RSA_PKCS_MGF_TYPE"]; source: CryptokiTypes["CK_RSA_PKCS_OAEP_SOURCE_TYPE"]; pSourceData: CryptokiTypes["CK_VOID_PTR"]; ulSourceDataLen: CryptokiTypes["CK_ULONG"] },
      [
        hashAlg?: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>,
        mgf?: FieldInput<CryptokiTypes["CK_RSA_PKCS_MGF_TYPE"]>,
        source?: FieldInput<CryptokiTypes["CK_RSA_PKCS_OAEP_SOURCE_TYPE"]>,
        pSourceData?: FieldInput<CryptokiTypes["CK_VOID_PTR"]>,
        ulSourceDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
      ]
    >
  ): CK_RSA_PKCS_OAEP_PARAMSValue;
  readonly prototype: CK_RSA_PKCS_OAEP_PARAMSValue;
}

interface CK_RSA_PKCS_PSS_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { hashAlg: CryptokiTypes["CK_MECHANISM_TYPE"]; mgf: CryptokiTypes["CK_RSA_PKCS_MGF_TYPE"]; sLen: CryptokiTypes["CK_ULONG"] },
      [hashAlg?: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>, mgf?: FieldInput<CryptokiTypes["CK_RSA_PKCS_MGF_TYPE"]>, sLen?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_RSA_PKCS_PSS_PARAMSValue;
  readonly prototype: CK_RSA_PKCS_PSS_PARAMSValue;
}

interface CK_ECDH1_DERIVE_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { kdf: CryptokiTypes["CK_EC_KDF_TYPE"]; ulSharedDataLen: CryptokiTypes["CK_ULONG"]; pSharedData: CryptokiTypes["CK_BYTE_PTR"]; ulPublicDataLen: CryptokiTypes["CK_ULONG"]; pPublicData: CryptokiTypes["CK_BYTE_PTR"] },
      [
        kdf?: FieldInput<CryptokiTypes["CK_EC_KDF_TYPE"]>,
        ulSharedDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pSharedData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulPublicDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pPublicData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
      ]
    >
  ): CK_ECDH1_DERIVE_PARAMSValue;
  readonly prototype: CK_ECDH1_DERIVE_PARAMSValue;
}

interface CK_ECDH2_DERIVE_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        kdf: CryptokiTypes["CK_EC_KDF_TYPE"];
        ulSharedDataLen: CryptokiTypes["CK_ULONG"];
        pSharedData: CryptokiTypes["CK_BYTE_PTR"];
        ulPublicDataLen: CryptokiTypes["CK_ULONG"];
        pPublicData: CryptokiTypes["CK_BYTE_PTR"];
        ulPrivateDataLen: CryptokiTypes["CK_ULONG"];
        hPrivateData: CryptokiTypes["CK_OBJECT_HANDLE"];
        ulPublicDataLen2: CryptokiTypes["CK_ULONG"];
        pPublicData2: CryptokiTypes["CK_BYTE_PTR"];
      },
      [
        kdf?: FieldInput<CryptokiTypes["CK_EC_KDF_TYPE"]>,
        ulSharedDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pSharedData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulPublicDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pPublicData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulPrivateDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        hPrivateData?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        ulPublicDataLen2?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pPublicData2?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
      ]
    >
  ): CK_ECDH2_DERIVE_PARAMSValue;
  readonly prototype: CK_ECDH2_DERIVE_PARAMSValue;
}

interface CK_ECMQV_DERIVE_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        kdf: CryptokiTypes["CK_EC_KDF_TYPE"];
        ulSharedDataLen: CryptokiTypes["CK_ULONG"];
        pSharedData: CryptokiTypes["CK_BYTE_PTR"];
        ulPublicDataLen: CryptokiTypes["CK_ULONG"];
        pPublicData: CryptokiTypes["CK_BYTE_PTR"];
        ulPrivateDataLen: CryptokiTypes["CK_ULONG"];
        hPrivateData: CryptokiTypes["CK_OBJECT_HANDLE"];
        ulPublicDataLen2: CryptokiTypes["CK_ULONG"];
        pPublicData2: CryptokiTypes["CK_BYTE_PTR"];
        publicKey: CryptokiTypes["CK_OBJECT_HANDLE"];
      },
      [
        kdf?: FieldInput<CryptokiTypes["CK_EC_KDF_TYPE"]>,
        ulSharedDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pSharedData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulPublicDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pPublicData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulPrivateDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        hPrivateData?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        ulPublicDataLen2?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pPublicData2?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        publicKey?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
      ]
    >
  ): CK_ECMQV_DERIVE_PARAMSValue;
  readonly prototype: CK_ECMQV_DERIVE_PARAMSValue;
}

interface CK_X9_42_DH1_DERIVE_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { kdf: CryptokiTypes["CK_X9_42_DH_KDF_TYPE"]; ulOtherInfoLen: CryptokiTypes["CK_ULONG"]; pOtherInfo: CryptokiTypes["CK_BYTE_PTR"]; ulPublicDataLen: CryptokiTypes["CK_ULONG"]; pPublicData: CryptokiTypes["CK_BYTE_PTR"] },
      [
        kdf?: FieldInput<CryptokiTypes["CK_X9_42_DH_KDF_TYPE"]>,
        ulOtherInfoLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pOtherInfo?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulPublicDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pPublicData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
      ]
    >
  ): CK_X9_42_DH1_DERIVE_PARAMSValue;
  readonly prototype: CK_X9_42_DH1_DERIVE_PARAMSValue;
}

interface CK_X9_42_DH2_DERIVE_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        kdf: CryptokiTypes["CK_X9_42_DH_KDF_TYPE"];
        ulOtherInfoLen: CryptokiTypes["CK_ULONG"];
        pOtherInfo: CryptokiTypes["CK_BYTE_PTR"];
        ulPublicDataLen: CryptokiTypes["CK_ULONG"];
        pPublicData: CryptokiTypes["CK_BYTE_PTR"];
        ulPrivateDataLen: CryptokiTypes["CK_ULONG"];
        hPrivateData: CryptokiTypes["CK_OBJECT_HANDLE"];
        ulPublicDataLen2: CryptokiTypes["CK_ULONG"];
        pPublicData2: CryptokiTypes["CK_BYTE_PTR"];
      },
      [
        kdf?: FieldInput<CryptokiTypes["CK_X9_42_DH_KDF_TYPE"]>,
        ulOtherInfoLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pOtherInfo?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulPublicDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pPublicData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulPrivateDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        hPrivateData?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        ulPublicDataLen2?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pPublicData2?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
      ]
    >
  ): CK_X9_42_DH2_DERIVE_PARAMSValue;
  readonly prototype: CK_X9_42_DH2_DERIVE_PARAMSValue;
}

interface CK_X9_42_MQV_DERIVE_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        kdf: CryptokiTypes["CK_X9_42_DH_KDF_TYPE"];
        ulOtherInfoLen: CryptokiTypes["CK_ULONG"];
        pOtherInfo: CryptokiTypes["CK_BYTE_PTR"];
        ulPublicDataLen: CryptokiTypes["CK_ULONG"];
        pPublicData: CryptokiTypes["CK_BYTE_PTR"];
        ulPrivateDataLen: CryptokiTypes["CK_ULONG"];
        hPrivateData: CryptokiTypes["CK_OBJECT_HANDLE"];
        ulPublicDataLen2: CryptokiTypes["CK_ULONG"];
        pPublicData2: CryptokiTypes["CK_BYTE_PTR"];
        publicKey: CryptokiTypes["CK_OBJECT_HANDLE"];
      },
      [
        kdf?: FieldInput<CryptokiTypes["CK_X9_42_DH_KDF_TYPE"]>,
        ulOtherInfoLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pOtherInfo?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulPublicDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pPublicData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulPrivateDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        hPrivateData?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        ulPublicDataLen2?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pPublicData2?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        publicKey?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
      ]
    >
  ): CK_X9_42_MQV_DERIVE_PARAMSValue;
  readonly prototype: CK_X9_42_MQV_DERIVE_PARAMSValue;
}

interface CK_KEA_DERIVE_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        isSender: CryptokiTypes["CK_BBOOL"];
        ulRandomLen: CryptokiTypes["CK_ULONG"];
        pRandomA: CryptokiTypes["CK_BYTE_PTR"];
        pRandomB: CryptokiTypes["CK_BYTE_PTR"];
        ulPublicDataLen: CryptokiTypes["CK_ULONG"];
        pPublicData: CryptokiTypes["CK_BYTE_PTR"];
      },
      [
        isSender?: FieldInput<CryptokiTypes["CK_BBOOL"]>,
        ulRandomLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pRandomA?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        pRandomB?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulPublicDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pPublicData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
      ]
    >
  ): CK_KEA_DERIVE_PARAMSValue;
  readonly prototype: CK_KEA_DERIVE_PARAMSValue;
}

interface CK_RC2_CBC_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { ulEffectiveBits: CryptokiTypes["CK_ULONG"]; iv: ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]> },
      [ulEffectiveBits?: FieldInput<CryptokiTypes["CK_ULONG"]>, iv?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>]
    >
  ): CK_RC2_CBC_PARAMSValue;
  readonly prototype: CK_RC2_CBC_PARAMSValue;
}

interface CK_RC2_MAC_GENERAL_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<{ ulEffectiveBits: CryptokiTypes["CK_ULONG"]; ulMacLength: CryptokiTypes["CK_ULONG"] }, [ulEffectiveBits?: FieldInput<CryptokiTypes["CK_ULONG"]>, ulMacLength?: FieldInput<CryptokiTypes["CK_ULONG"]>]>
  ): CK_RC2_MAC_GENERAL_PARAMSValue;
  readonly prototype: CK_RC2_MAC_GENERAL_PARAMSValue;
}

interface CK_RC5_PARAMSType extends StructureStatics {
  new (...args: StructureArguments<{ ulWordsize: CryptokiTypes["CK_ULONG"]; ulRounds: CryptokiTypes["CK_ULONG"] }, [ulWordsize?: FieldInput<CryptokiTypes["CK_ULONG"]>, ulRounds?: FieldInput<CryptokiTypes["CK_ULONG"]>]>): CK_RC5_PARAMSValue;
  readonly prototype: CK_RC5_PARAMSValue;
}

interface CK_RC5_CBC_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { ulWordsize: CryptokiTypes["CK_ULONG"]; ulRounds: CryptokiTypes["CK_ULONG"]; pIv: CryptokiTypes["CK_BYTE_PTR"]; ulIvLen: CryptokiTypes["CK_ULONG"] },
      [ulWordsize?: FieldInput<CryptokiTypes["CK_ULONG"]>, ulRounds?: FieldInput<CryptokiTypes["CK_ULONG"]>, pIv?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, ulIvLen?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_RC5_CBC_PARAMSValue;
  readonly prototype: CK_RC5_CBC_PARAMSValue;
}

interface CK_RC5_MAC_GENERAL_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { ulWordsize: CryptokiTypes["CK_ULONG"]; ulRounds: CryptokiTypes["CK_ULONG"]; ulMacLength: CryptokiTypes["CK_ULONG"] },
      [ulWordsize?: FieldInput<CryptokiTypes["CK_ULONG"]>, ulRounds?: FieldInput<CryptokiTypes["CK_ULONG"]>, ulMacLength?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_RC5_MAC_GENERAL_PARAMSValue;
  readonly prototype: CK_RC5_MAC_GENERAL_PARAMSValue;
}

interface CK_DES_CBC_ENCRYPT_DATA_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { iv: ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>; pData: CryptokiTypes["CK_BYTE_PTR"]; length: CryptokiTypes["CK_ULONG"] },
      [iv?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>, pData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, length?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_DES_CBC_ENCRYPT_DATA_PARAMSValue;
  readonly prototype: CK_DES_CBC_ENCRYPT_DATA_PARAMSValue;
}

interface CK_AES_CBC_ENCRYPT_DATA_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { iv: ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>; pData: CryptokiTypes["CK_BYTE_PTR"]; length: CryptokiTypes["CK_ULONG"] },
      [iv?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>, pData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, length?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_AES_CBC_ENCRYPT_DATA_PARAMSValue;
  readonly prototype: CK_AES_CBC_ENCRYPT_DATA_PARAMSValue;
}

interface CK_SKIPJACK_PRIVATE_WRAP_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        ulPasswordLen: CryptokiTypes["CK_ULONG"];
        pPassword: CryptokiTypes["CK_BYTE_PTR"];
        ulPublicDataLen: CryptokiTypes["CK_ULONG"];
        pPublicData: CryptokiTypes["CK_BYTE_PTR"];
        ulPAndGLen: CryptokiTypes["CK_ULONG"];
        ulQLen: CryptokiTypes["CK_ULONG"];
        ulRandomLen: CryptokiTypes["CK_ULONG"];
        pRandomA: CryptokiTypes["CK_BYTE_PTR"];
        pPrimeP: CryptokiTypes["CK_BYTE_PTR"];
        pBaseG: CryptokiTypes["CK_BYTE_PTR"];
        pSubprimeQ: CryptokiTypes["CK_BYTE_PTR"];
      },
      [
        ulPasswordLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pPassword?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulPublicDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pPublicData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulPAndGLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulQLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulRandomLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pRandomA?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        pPrimeP?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        pBaseG?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        pSubprimeQ?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
      ]
    >
  ): CK_SKIPJACK_PRIVATE_WRAP_PARAMSValue;
  readonly prototype: CK_SKIPJACK_PRIVATE_WRAP_PARAMSValue;
}

interface CK_SKIPJACK_RELAYX_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        ulOldWrappedXLen: CryptokiTypes["CK_ULONG"];
        pOldWrappedX: CryptokiTypes["CK_BYTE_PTR"];
        ulOldPasswordLen: CryptokiTypes["CK_ULONG"];
        pOldPassword: CryptokiTypes["CK_BYTE_PTR"];
        ulOldPublicDataLen: CryptokiTypes["CK_ULONG"];
        pOldPublicData: CryptokiTypes["CK_BYTE_PTR"];
        ulOldRandomLen: CryptokiTypes["CK_ULONG"];
        pOldRandomA: CryptokiTypes["CK_BYTE_PTR"];
        ulNewPasswordLen: CryptokiTypes["CK_ULONG"];
        pNewPassword: CryptokiTypes["CK_BYTE_PTR"];
        ulNewPublicDataLen: CryptokiTypes["CK_ULONG"];
        pNewPublicData: CryptokiTypes["CK_BYTE_PTR"];
        ulNewRandomLen: CryptokiTypes["CK_ULONG"];
        pNewRandomA: CryptokiTypes["CK_BYTE_PTR"];
      },
      [
        ulOldWrappedXLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pOldWrappedX?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulOldPasswordLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pOldPassword?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulOldPublicDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pOldPublicData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulOldRandomLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pOldRandomA?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulNewPasswordLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pNewPassword?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulNewPublicDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pNewPublicData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulNewRandomLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pNewRandomA?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
      ]
    >
  ): CK_SKIPJACK_RELAYX_PARAMSValue;
  readonly prototype: CK_SKIPJACK_RELAYX_PARAMSValue;
}

interface CK_PBE_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        pInitVector: CryptokiTypes["CK_BYTE_PTR"];
        pPassword: CryptokiTypes["CK_UTF8CHAR_PTR"];
        ulPasswordLen: CryptokiTypes["CK_ULONG"];
        pSalt: CryptokiTypes["CK_BYTE_PTR"];
        ulSaltLen: CryptokiTypes["CK_ULONG"];
        ulIteration: CryptokiTypes["CK_ULONG"];
      },
      [
        pInitVector?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        pPassword?: FieldInput<CryptokiTypes["CK_UTF8CHAR_PTR"]>,
        ulPasswordLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pSalt?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulSaltLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulIteration?: FieldInput<CryptokiTypes["CK_ULONG"]>,
      ]
    >
  ): CK_PBE_PARAMSValue;
  readonly prototype: CK_PBE_PARAMSValue;
}

interface CK_KEY_WRAP_SET_OAEP_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { bBC: CryptokiTypes["CK_BYTE"]; pX: CryptokiTypes["CK_BYTE_PTR"]; ulXLen: CryptokiTypes["CK_ULONG"] },
      [bBC?: FieldInput<CryptokiTypes["CK_BYTE"]>, pX?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, ulXLen?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_KEY_WRAP_SET_OAEP_PARAMSValue;
  readonly prototype: CK_KEY_WRAP_SET_OAEP_PARAMSValue;
}

interface CK_SSL3_RANDOM_DATAType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { pClientRandom: CryptokiTypes["CK_BYTE_PTR"]; ulClientRandomLen: CryptokiTypes["CK_ULONG"]; pServerRandom: CryptokiTypes["CK_BYTE_PTR"]; ulServerRandomLen: CryptokiTypes["CK_ULONG"] },
      [pClientRandom?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, ulClientRandomLen?: FieldInput<CryptokiTypes["CK_ULONG"]>, pServerRandom?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, ulServerRandomLen?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_SSL3_RANDOM_DATAValue;
  readonly prototype: CK_SSL3_RANDOM_DATAValue;
}

interface CK_SSL3_MASTER_KEY_DERIVE_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<{ RandomInfo: CryptokiTypes["CK_SSL3_RANDOM_DATA"]; pVersion: CryptokiTypes["CK_VERSION_PTR"] }, [RandomInfo?: FieldInput<CryptokiTypes["CK_SSL3_RANDOM_DATA"]>, pVersion?: FieldInput<CryptokiTypes["CK_VERSION_PTR"]>]>
  ): CK_SSL3_MASTER_KEY_DERIVE_PARAMSValue;
  readonly prototype: CK_SSL3_MASTER_KEY_DERIVE_PARAMSValue;
}

interface CK_SSL3_KEY_MAT_OUTType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        hClientMacSecret: CryptokiTypes["CK_OBJECT_HANDLE"];
        hServerMacSecret: CryptokiTypes["CK_OBJECT_HANDLE"];
        hClientKey: CryptokiTypes["CK_OBJECT_HANDLE"];
        hServerKey: CryptokiTypes["CK_OBJECT_HANDLE"];
        pIVClient: CryptokiTypes["CK_BYTE_PTR"];
        pIVServer: CryptokiTypes["CK_BYTE_PTR"];
      },
      [
        hClientMacSecret?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        hServerMacSecret?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        hClientKey?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        hServerKey?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        pIVClient?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        pIVServer?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
      ]
    >
  ): CK_SSL3_KEY_MAT_OUTValue;
  readonly prototype: CK_SSL3_KEY_MAT_OUTValue;
}

interface CK_SSL3_KEY_MAT_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        ulMacSizeInBits: CryptokiTypes["CK_ULONG"];
        ulKeySizeInBits: CryptokiTypes["CK_ULONG"];
        ulIVSizeInBits: CryptokiTypes["CK_ULONG"];
        bIsExport: CryptokiTypes["CK_BBOOL"];
        RandomInfo: CryptokiTypes["CK_SSL3_RANDOM_DATA"];
        pReturnedKeyMaterial: CryptokiTypes["CK_SSL3_KEY_MAT_OUT_PTR"];
      },
      [
        ulMacSizeInBits?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulKeySizeInBits?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulIVSizeInBits?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        bIsExport?: FieldInput<CryptokiTypes["CK_BBOOL"]>,
        RandomInfo?: FieldInput<CryptokiTypes["CK_SSL3_RANDOM_DATA"]>,
        pReturnedKeyMaterial?: FieldInput<CryptokiTypes["CK_SSL3_KEY_MAT_OUT_PTR"]>,
      ]
    >
  ): CK_SSL3_KEY_MAT_PARAMSValue;
  readonly prototype: CK_SSL3_KEY_MAT_PARAMSValue;
}

interface CK_TLS_PRF_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { pSeed: CryptokiTypes["CK_BYTE_PTR"]; ulSeedLen: CryptokiTypes["CK_ULONG"]; pLabel: CryptokiTypes["CK_BYTE_PTR"]; ulLabelLen: CryptokiTypes["CK_ULONG"]; pOutput: CryptokiTypes["CK_BYTE_PTR"]; pulOutputLen: CryptokiTypes["CK_ULONG_PTR"] },
      [
        pSeed?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulSeedLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pLabel?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulLabelLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pOutput?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        pulOutputLen?: FieldInput<CryptokiTypes["CK_ULONG_PTR"]>,
      ]
    >
  ): CK_TLS_PRF_PARAMSValue;
  readonly prototype: CK_TLS_PRF_PARAMSValue;
}

interface CK_WTLS_RANDOM_DATAType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { pClientRandom: CryptokiTypes["CK_BYTE_PTR"]; ulClientRandomLen: CryptokiTypes["CK_ULONG"]; pServerRandom: CryptokiTypes["CK_BYTE_PTR"]; ulServerRandomLen: CryptokiTypes["CK_ULONG"] },
      [pClientRandom?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, ulClientRandomLen?: FieldInput<CryptokiTypes["CK_ULONG"]>, pServerRandom?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, ulServerRandomLen?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_WTLS_RANDOM_DATAValue;
  readonly prototype: CK_WTLS_RANDOM_DATAValue;
}

interface CK_WTLS_MASTER_KEY_DERIVE_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { DigestMechanism: CryptokiTypes["CK_MECHANISM_TYPE"]; RandomInfo: CryptokiTypes["CK_WTLS_RANDOM_DATA"]; pVersion: CryptokiTypes["CK_BYTE_PTR"] },
      [DigestMechanism?: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>, RandomInfo?: FieldInput<CryptokiTypes["CK_WTLS_RANDOM_DATA"]>, pVersion?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>]
    >
  ): CK_WTLS_MASTER_KEY_DERIVE_PARAMSValue;
  readonly prototype: CK_WTLS_MASTER_KEY_DERIVE_PARAMSValue;
}

interface CK_WTLS_PRF_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        DigestMechanism: CryptokiTypes["CK_MECHANISM_TYPE"];
        pSeed: CryptokiTypes["CK_BYTE_PTR"];
        ulSeedLen: CryptokiTypes["CK_ULONG"];
        pLabel: CryptokiTypes["CK_BYTE_PTR"];
        ulLabelLen: CryptokiTypes["CK_ULONG"];
        pOutput: CryptokiTypes["CK_BYTE_PTR"];
        pulOutputLen: CryptokiTypes["CK_ULONG_PTR"];
      },
      [
        DigestMechanism?: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>,
        pSeed?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulSeedLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pLabel?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulLabelLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pOutput?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        pulOutputLen?: FieldInput<CryptokiTypes["CK_ULONG_PTR"]>,
      ]
    >
  ): CK_WTLS_PRF_PARAMSValue;
  readonly prototype: CK_WTLS_PRF_PARAMSValue;
}

interface CK_WTLS_KEY_MAT_OUTType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { hMacSecret: CryptokiTypes["CK_OBJECT_HANDLE"]; hKey: CryptokiTypes["CK_OBJECT_HANDLE"]; pIV: CryptokiTypes["CK_BYTE_PTR"] },
      [hMacSecret?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>, hKey?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>, pIV?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>]
    >
  ): CK_WTLS_KEY_MAT_OUTValue;
  readonly prototype: CK_WTLS_KEY_MAT_OUTValue;
}

interface CK_WTLS_KEY_MAT_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        DigestMechanism: CryptokiTypes["CK_MECHANISM_TYPE"];
        ulMacSizeInBits: CryptokiTypes["CK_ULONG"];
        ulKeySizeInBits: CryptokiTypes["CK_ULONG"];
        ulIVSizeInBits: CryptokiTypes["CK_ULONG"];
        ulSequenceNumber: CryptokiTypes["CK_ULONG"];
        bIsExport: CryptokiTypes["CK_BBOOL"];
        RandomInfo: CryptokiTypes["CK_WTLS_RANDOM_DATA"];
        pReturnedKeyMaterial: CryptokiTypes["CK_WTLS_KEY_MAT_OUT_PTR"];
      },
      [
        DigestMechanism?: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>,
        ulMacSizeInBits?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulKeySizeInBits?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulIVSizeInBits?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulSequenceNumber?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        bIsExport?: FieldInput<CryptokiTypes["CK_BBOOL"]>,
        RandomInfo?: FieldInput<CryptokiTypes["CK_WTLS_RANDOM_DATA"]>,
        pReturnedKeyMaterial?: FieldInput<CryptokiTypes["CK_WTLS_KEY_MAT_OUT_PTR"]>,
      ]
    >
  ): CK_WTLS_KEY_MAT_PARAMSValue;
  readonly prototype: CK_WTLS_KEY_MAT_PARAMSValue;
}

interface CK_CMS_SIG_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        certificateHandle: CryptokiTypes["CK_OBJECT_HANDLE"];
        pSigningMechanism: CryptokiTypes["CK_MECHANISM_PTR"];
        pDigestMechanism: CryptokiTypes["CK_MECHANISM_PTR"];
        pContentType: CryptokiTypes["CK_UTF8CHAR_PTR"];
        pRequestedAttributes: CryptokiTypes["CK_BYTE_PTR"];
        ulRequestedAttributesLen: CryptokiTypes["CK_ULONG"];
        pRequiredAttributes: CryptokiTypes["CK_BYTE_PTR"];
        ulRequiredAttributesLen: CryptokiTypes["CK_ULONG"];
      },
      [
        certificateHandle?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        pSigningMechanism?: FieldInput<CryptokiTypes["CK_MECHANISM_PTR"]>,
        pDigestMechanism?: FieldInput<CryptokiTypes["CK_MECHANISM_PTR"]>,
        pContentType?: FieldInput<CryptokiTypes["CK_UTF8CHAR_PTR"]>,
        pRequestedAttributes?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulRequestedAttributesLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pRequiredAttributes?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulRequiredAttributesLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
      ]
    >
  ): CK_CMS_SIG_PARAMSValue;
  readonly prototype: CK_CMS_SIG_PARAMSValue;
}

interface CK_KEY_DERIVATION_STRING_DATAType extends StructureStatics {
  new (...args: StructureArguments<{ pData: CryptokiTypes["CK_BYTE_PTR"]; ulLen: CryptokiTypes["CK_ULONG"] }, [pData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, ulLen?: FieldInput<CryptokiTypes["CK_ULONG"]>]>): CK_KEY_DERIVATION_STRING_DATAValue;
  readonly prototype: CK_KEY_DERIVATION_STRING_DATAValue;
}

interface CK_PKCS5_PBKD2_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        saltSource: CryptokiTypes["CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE"];
        pSaltSourceData: CryptokiTypes["CK_VOID_PTR"];
        ulSaltSourceDataLen: CryptokiTypes["CK_ULONG"];
        iterations: CryptokiTypes["CK_ULONG"];
        prf: CryptokiTypes["CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE"];
        pPrfData: CryptokiTypes["CK_VOID_PTR"];
        ulPrfDataLen: CryptokiTypes["CK_ULONG"];
        pPassword: CryptokiTypes["CK_UTF8CHAR_PTR"];
        ulPasswordLen: CryptokiTypes["CK_ULONG_PTR"];
      },
      [
        saltSource?: FieldInput<CryptokiTypes["CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE"]>,
        pSaltSourceData?: FieldInput<CryptokiTypes["CK_VOID_PTR"]>,
        ulSaltSourceDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        iterations?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        prf?: FieldInput<CryptokiTypes["CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE"]>,
        pPrfData?: FieldInput<CryptokiTypes["CK_VOID_PTR"]>,
        ulPrfDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pPassword?: FieldInput<CryptokiTypes["CK_UTF8CHAR_PTR"]>,
        ulPasswordLen?: FieldInput<CryptokiTypes["CK_ULONG_PTR"]>,
      ]
    >
  ): CK_PKCS5_PBKD2_PARAMSValue;
  readonly prototype: CK_PKCS5_PBKD2_PARAMSValue;
}

interface CK_PKCS5_PBKD2_PARAMS2Type extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        saltSource: CryptokiTypes["CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE"];
        pSaltSourceData: CryptokiTypes["CK_VOID_PTR"];
        ulSaltSourceDataLen: CryptokiTypes["CK_ULONG"];
        iterations: CryptokiTypes["CK_ULONG"];
        prf: CryptokiTypes["CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE"];
        pPrfData: CryptokiTypes["CK_VOID_PTR"];
        ulPrfDataLen: CryptokiTypes["CK_ULONG"];
        pPassword: CryptokiTypes["CK_UTF8CHAR_PTR"];
        ulPasswordLen: CryptokiTypes["CK_ULONG"];
      },
      [
        saltSource?: FieldInput<CryptokiTypes["CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE"]>,
        pSaltSourceData?: FieldInput<CryptokiTypes["CK_VOID_PTR"]>,
        ulSaltSourceDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        iterations?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        prf?: FieldInput<CryptokiTypes["CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE"]>,
        pPrfData?: FieldInput<CryptokiTypes["CK_VOID_PTR"]>,
        ulPrfDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pPassword?: FieldInput<CryptokiTypes["CK_UTF8CHAR_PTR"]>,
        ulPasswordLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
      ]
    >
  ): CK_PKCS5_PBKD2_PARAMS2Value;
  readonly prototype: CK_PKCS5_PBKD2_PARAMS2Value;
}

interface CK_OTP_PARAMType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { type: CryptokiTypes["CK_OTP_PARAM_TYPE"]; pValue: CryptokiTypes["CK_VOID_PTR"]; ulValueLen: CryptokiTypes["CK_ULONG"] },
      [type?: FieldInput<CryptokiTypes["CK_OTP_PARAM_TYPE"]>, pValue?: FieldInput<CryptokiTypes["CK_VOID_PTR"]>, ulValueLen?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_OTP_PARAMValue;
  readonly prototype: CK_OTP_PARAMValue;
}

interface CK_OTP_PARAMSType extends StructureStatics {
  new (...args: StructureArguments<{ pParams: CryptokiTypes["CK_OTP_PARAM_PTR"]; ulCount: CryptokiTypes["CK_ULONG"] }, [pParams?: FieldInput<CryptokiTypes["CK_OTP_PARAM_PTR"]>, ulCount?: FieldInput<CryptokiTypes["CK_ULONG"]>]>): CK_OTP_PARAMSValue;
  readonly prototype: CK_OTP_PARAMSValue;
}

interface CK_OTP_SIGNATURE_INFOType extends StructureStatics {
  new (
    ...args: StructureArguments<{ pParams: CryptokiTypes["CK_OTP_PARAM_PTR"]; ulCount: CryptokiTypes["CK_ULONG"] }, [pParams?: FieldInput<CryptokiTypes["CK_OTP_PARAM_PTR"]>, ulCount?: FieldInput<CryptokiTypes["CK_ULONG"]>]>
  ): CK_OTP_SIGNATURE_INFOValue;
  readonly prototype: CK_OTP_SIGNATURE_INFOValue;
}

interface CK_KIP_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { pMechanism: CryptokiTypes["CK_MECHANISM_PTR"]; hKey: CryptokiTypes["CK_OBJECT_HANDLE"]; pSeed: CryptokiTypes["CK_BYTE_PTR"]; ulSeedLen: CryptokiTypes["CK_ULONG"] },
      [pMechanism?: FieldInput<CryptokiTypes["CK_MECHANISM_PTR"]>, hKey?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>, pSeed?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, ulSeedLen?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_KIP_PARAMSValue;
  readonly prototype: CK_KIP_PARAMSValue;
}

interface CK_AES_CTR_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<{ ulCounterBits: CryptokiTypes["CK_ULONG"]; cb: ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]> }, [ulCounterBits?: FieldInput<CryptokiTypes["CK_ULONG"]>, cb?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>]>
  ): CK_AES_CTR_PARAMSValue;
  readonly prototype: CK_AES_CTR_PARAMSValue;
}

interface CK_GCM_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { pIv: CryptokiTypes["CK_BYTE_PTR"]; ulIvLen: CryptokiTypes["CK_ULONG"]; ulIvBits: CryptokiTypes["CK_ULONG"]; pAAD: CryptokiTypes["CK_BYTE_PTR"]; ulAADLen: CryptokiTypes["CK_ULONG"]; ulTagBits: CryptokiTypes["CK_ULONG"] },
      [
        pIv?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulIvLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulIvBits?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pAAD?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulAADLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulTagBits?: FieldInput<CryptokiTypes["CK_ULONG"]>,
      ]
    >
  ): CK_GCM_PARAMSValue;
  readonly prototype: CK_GCM_PARAMSValue;
}

interface CK_GCM_MESSAGE_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { pIv: CryptokiTypes["CK_BYTE_PTR"]; ulIvLen: CryptokiTypes["CK_ULONG"]; ulIvFixedBits: CryptokiTypes["CK_ULONG"]; ivGenerator: CryptokiTypes["CK_GENERATOR_FUNCTION"]; pTag: CryptokiTypes["CK_BYTE_PTR"]; ulTagBits: CryptokiTypes["CK_ULONG"] },
      [
        pIv?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulIvLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulIvFixedBits?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ivGenerator?: FieldInput<CryptokiTypes["CK_GENERATOR_FUNCTION"]>,
        pTag?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulTagBits?: FieldInput<CryptokiTypes["CK_ULONG"]>,
      ]
    >
  ): CK_GCM_MESSAGE_PARAMSValue;
  readonly prototype: CK_GCM_MESSAGE_PARAMSValue;
}

interface CK_GCM_WRAP_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        pIv: CryptokiTypes["CK_BYTE_PTR"];
        ulIvLen: CryptokiTypes["CK_ULONG"];
        ulIvFixedBits: CryptokiTypes["CK_ULONG"];
        ivGenerator: CryptokiTypes["CK_GENERATOR_FUNCTION"];
        pAAD: CryptokiTypes["CK_BYTE_PTR"];
        ulAADLen: CryptokiTypes["CK_ULONG"];
        ulTagBits: CryptokiTypes["CK_ULONG"];
      },
      [
        pIv?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulIvLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulIvFixedBits?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ivGenerator?: FieldInput<CryptokiTypes["CK_GENERATOR_FUNCTION"]>,
        pAAD?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulAADLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulTagBits?: FieldInput<CryptokiTypes["CK_ULONG"]>,
      ]
    >
  ): CK_GCM_WRAP_PARAMSValue;
  readonly prototype: CK_GCM_WRAP_PARAMSValue;
}

interface CK_CCM_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { ulDataLen: CryptokiTypes["CK_ULONG"]; pNonce: CryptokiTypes["CK_BYTE_PTR"]; ulNonceLen: CryptokiTypes["CK_ULONG"]; pAAD: CryptokiTypes["CK_BYTE_PTR"]; ulAADLen: CryptokiTypes["CK_ULONG"]; ulMACLen: CryptokiTypes["CK_ULONG"] },
      [
        ulDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pNonce?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulNonceLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pAAD?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulAADLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulMACLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
      ]
    >
  ): CK_CCM_PARAMSValue;
  readonly prototype: CK_CCM_PARAMSValue;
}

interface CK_CCM_MESSAGE_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        ulDataLen: CryptokiTypes["CK_ULONG"];
        pNonce: CryptokiTypes["CK_BYTE_PTR"];
        ulNonceLen: CryptokiTypes["CK_ULONG"];
        ulNonceFixedBits: CryptokiTypes["CK_ULONG"];
        nonceGenerator: CryptokiTypes["CK_GENERATOR_FUNCTION"];
        pMAC: CryptokiTypes["CK_BYTE_PTR"];
        ulMACLen: CryptokiTypes["CK_ULONG"];
      },
      [
        ulDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pNonce?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulNonceLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulNonceFixedBits?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        nonceGenerator?: FieldInput<CryptokiTypes["CK_GENERATOR_FUNCTION"]>,
        pMAC?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulMACLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
      ]
    >
  ): CK_CCM_MESSAGE_PARAMSValue;
  readonly prototype: CK_CCM_MESSAGE_PARAMSValue;
}

interface CK_CCM_WRAP_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        ulDataLen: CryptokiTypes["CK_ULONG"];
        pNonce: CryptokiTypes["CK_BYTE_PTR"];
        ulNonceLen: CryptokiTypes["CK_ULONG"];
        ulNonceFixedBits: CryptokiTypes["CK_ULONG"];
        nonceGenerator: CryptokiTypes["CK_GENERATOR_FUNCTION"];
        pAAD: CryptokiTypes["CK_BYTE_PTR"];
        ulAADLen: CryptokiTypes["CK_ULONG"];
        ulMACLen: CryptokiTypes["CK_ULONG"];
      },
      [
        ulDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pNonce?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulNonceLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulNonceFixedBits?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        nonceGenerator?: FieldInput<CryptokiTypes["CK_GENERATOR_FUNCTION"]>,
        pAAD?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulAADLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulMACLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
      ]
    >
  ): CK_CCM_WRAP_PARAMSValue;
  readonly prototype: CK_CCM_WRAP_PARAMSValue;
}

interface CK_AES_GCM_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { pIv: CryptokiTypes["CK_BYTE_PTR"]; ulIvLen: CryptokiTypes["CK_ULONG"]; ulIvBits: CryptokiTypes["CK_ULONG"]; pAAD: CryptokiTypes["CK_BYTE_PTR"]; ulAADLen: CryptokiTypes["CK_ULONG"]; ulTagBits: CryptokiTypes["CK_ULONG"] },
      [
        pIv?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulIvLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulIvBits?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pAAD?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulAADLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulTagBits?: FieldInput<CryptokiTypes["CK_ULONG"]>,
      ]
    >
  ): CK_AES_GCM_PARAMSValue;
  readonly prototype: CK_AES_GCM_PARAMSValue;
}

interface CK_AES_CCM_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { ulDataLen: CryptokiTypes["CK_ULONG"]; pNonce: CryptokiTypes["CK_BYTE_PTR"]; ulNonceLen: CryptokiTypes["CK_ULONG"]; pAAD: CryptokiTypes["CK_BYTE_PTR"]; ulAADLen: CryptokiTypes["CK_ULONG"]; ulMACLen: CryptokiTypes["CK_ULONG"] },
      [
        ulDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pNonce?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulNonceLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pAAD?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulAADLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulMACLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
      ]
    >
  ): CK_AES_CCM_PARAMSValue;
  readonly prototype: CK_AES_CCM_PARAMSValue;
}

interface CK_CAMELLIA_CTR_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<{ ulCounterBits: CryptokiTypes["CK_ULONG"]; cb: ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]> }, [ulCounterBits?: FieldInput<CryptokiTypes["CK_ULONG"]>, cb?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>]>
  ): CK_CAMELLIA_CTR_PARAMSValue;
  readonly prototype: CK_CAMELLIA_CTR_PARAMSValue;
}

interface CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { iv: ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>; pData: CryptokiTypes["CK_BYTE_PTR"]; length: CryptokiTypes["CK_ULONG"] },
      [iv?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>, pData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, length?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMSValue;
  readonly prototype: CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMSValue;
}

interface CK_ARIA_CBC_ENCRYPT_DATA_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { iv: ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>; pData: CryptokiTypes["CK_BYTE_PTR"]; length: CryptokiTypes["CK_ULONG"] },
      [iv?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>, pData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, length?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_ARIA_CBC_ENCRYPT_DATA_PARAMSValue;
  readonly prototype: CK_ARIA_CBC_ENCRYPT_DATA_PARAMSValue;
}

interface CK_DSA_PARAMETER_GEN_PARAMType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { hash: CryptokiTypes["CK_MECHANISM_TYPE"]; pSeed: CryptokiTypes["CK_BYTE_PTR"]; ulSeedLen: CryptokiTypes["CK_ULONG"]; ulIndex: CryptokiTypes["CK_ULONG"] },
      [hash?: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>, pSeed?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, ulSeedLen?: FieldInput<CryptokiTypes["CK_ULONG"]>, ulIndex?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_DSA_PARAMETER_GEN_PARAMValue;
  readonly prototype: CK_DSA_PARAMETER_GEN_PARAMValue;
}

interface CK_ECDH_AES_KEY_WRAP_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { ulAESKeyBits: CryptokiTypes["CK_ULONG"]; kdf: CryptokiTypes["CK_EC_KDF_TYPE"]; ulSharedDataLen: CryptokiTypes["CK_ULONG"]; pSharedData: CryptokiTypes["CK_BYTE_PTR"] },
      [ulAESKeyBits?: FieldInput<CryptokiTypes["CK_ULONG"]>, kdf?: FieldInput<CryptokiTypes["CK_EC_KDF_TYPE"]>, ulSharedDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>, pSharedData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>]
    >
  ): CK_ECDH_AES_KEY_WRAP_PARAMSValue;
  readonly prototype: CK_ECDH_AES_KEY_WRAP_PARAMSValue;
}

interface CK_RSA_AES_KEY_WRAP_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { ulAESKeyBits: CryptokiTypes["CK_ULONG"]; pOAEPParams: CryptokiTypes["CK_RSA_PKCS_OAEP_PARAMS_PTR"] },
      [ulAESKeyBits?: FieldInput<CryptokiTypes["CK_ULONG"]>, pOAEPParams?: FieldInput<CryptokiTypes["CK_RSA_PKCS_OAEP_PARAMS_PTR"]>]
    >
  ): CK_RSA_AES_KEY_WRAP_PARAMSValue;
  readonly prototype: CK_RSA_AES_KEY_WRAP_PARAMSValue;
}

interface CK_TLS12_MASTER_KEY_DERIVE_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { RandomInfo: CryptokiTypes["CK_SSL3_RANDOM_DATA"]; pVersion: CryptokiTypes["CK_VERSION_PTR"]; prfHashMechanism: CryptokiTypes["CK_MECHANISM_TYPE"] },
      [RandomInfo?: FieldInput<CryptokiTypes["CK_SSL3_RANDOM_DATA"]>, pVersion?: FieldInput<CryptokiTypes["CK_VERSION_PTR"]>, prfHashMechanism?: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>]
    >
  ): CK_TLS12_MASTER_KEY_DERIVE_PARAMSValue;
  readonly prototype: CK_TLS12_MASTER_KEY_DERIVE_PARAMSValue;
}

interface CK_TLS12_KEY_MAT_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        ulMacSizeInBits: CryptokiTypes["CK_ULONG"];
        ulKeySizeInBits: CryptokiTypes["CK_ULONG"];
        ulIVSizeInBits: CryptokiTypes["CK_ULONG"];
        bIsExport: CryptokiTypes["CK_BBOOL"];
        RandomInfo: CryptokiTypes["CK_SSL3_RANDOM_DATA"];
        pReturnedKeyMaterial: CryptokiTypes["CK_SSL3_KEY_MAT_OUT_PTR"];
        prfHashMechanism: CryptokiTypes["CK_MECHANISM_TYPE"];
      },
      [
        ulMacSizeInBits?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulKeySizeInBits?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        ulIVSizeInBits?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        bIsExport?: FieldInput<CryptokiTypes["CK_BBOOL"]>,
        RandomInfo?: FieldInput<CryptokiTypes["CK_SSL3_RANDOM_DATA"]>,
        pReturnedKeyMaterial?: FieldInput<CryptokiTypes["CK_SSL3_KEY_MAT_OUT_PTR"]>,
        prfHashMechanism?: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>,
      ]
    >
  ): CK_TLS12_KEY_MAT_PARAMSValue;
  readonly prototype: CK_TLS12_KEY_MAT_PARAMSValue;
}

interface CK_TLS_KDF_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        prfMechanism: CryptokiTypes["CK_MECHANISM_TYPE"];
        pLabel: CryptokiTypes["CK_BYTE_PTR"];
        ulLabelLength: CryptokiTypes["CK_ULONG"];
        RandomInfo: CryptokiTypes["CK_SSL3_RANDOM_DATA"];
        pContextData: CryptokiTypes["CK_BYTE_PTR"];
        ulContextDataLength: CryptokiTypes["CK_ULONG"];
      },
      [
        prfMechanism?: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>,
        pLabel?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulLabelLength?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        RandomInfo?: FieldInput<CryptokiTypes["CK_SSL3_RANDOM_DATA"]>,
        pContextData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulContextDataLength?: FieldInput<CryptokiTypes["CK_ULONG"]>,
      ]
    >
  ): CK_TLS_KDF_PARAMSValue;
  readonly prototype: CK_TLS_KDF_PARAMSValue;
}

interface CK_TLS_MAC_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { prfHashMechanism: CryptokiTypes["CK_MECHANISM_TYPE"]; ulMacLength: CryptokiTypes["CK_ULONG"]; ulServerOrClient: CryptokiTypes["CK_ULONG"] },
      [prfHashMechanism?: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>, ulMacLength?: FieldInput<CryptokiTypes["CK_ULONG"]>, ulServerOrClient?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_TLS_MAC_PARAMSValue;
  readonly prototype: CK_TLS_MAC_PARAMSValue;
}

interface CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { prfHashMechanism: CryptokiTypes["CK_MECHANISM_TYPE"]; pSessionHash: CryptokiTypes["CK_BYTE_PTR"]; ulSessionHashLen: CryptokiTypes["CK_ULONG"]; pVersion: CryptokiTypes["CK_VERSION_PTR"] },
      [prfHashMechanism?: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>, pSessionHash?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, ulSessionHashLen?: FieldInput<CryptokiTypes["CK_ULONG"]>, pVersion?: FieldInput<CryptokiTypes["CK_VERSION_PTR"]>]
    >
  ): CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMSValue;
  readonly prototype: CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMSValue;
}

interface CK_GOSTR3410_DERIVE_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { kdf: CryptokiTypes["CK_EC_KDF_TYPE"]; pPublicData: CryptokiTypes["CK_BYTE_PTR"]; ulPublicDataLen: CryptokiTypes["CK_ULONG"]; pUKM: CryptokiTypes["CK_BYTE_PTR"]; ulUKMLen: CryptokiTypes["CK_ULONG"] },
      [
        kdf?: FieldInput<CryptokiTypes["CK_EC_KDF_TYPE"]>,
        pPublicData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulPublicDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pUKM?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulUKMLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
      ]
    >
  ): CK_GOSTR3410_DERIVE_PARAMSValue;
  readonly prototype: CK_GOSTR3410_DERIVE_PARAMSValue;
}

interface CK_GOSTR3410_KEY_WRAP_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { pWrapOID: CryptokiTypes["CK_BYTE_PTR"]; ulWrapOIDLen: CryptokiTypes["CK_ULONG"]; pUKM: CryptokiTypes["CK_BYTE_PTR"]; ulUKMLen: CryptokiTypes["CK_ULONG"]; hKey: CryptokiTypes["CK_OBJECT_HANDLE"] },
      [
        pWrapOID?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulWrapOIDLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pUKM?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulUKMLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        hKey?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
      ]
    >
  ): CK_GOSTR3410_KEY_WRAP_PARAMSValue;
  readonly prototype: CK_GOSTR3410_KEY_WRAP_PARAMSValue;
}

interface CK_SEED_CBC_ENCRYPT_DATA_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { iv: ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>; pData: CryptokiTypes["CK_BYTE_PTR"]; length: CryptokiTypes["CK_ULONG"] },
      [iv?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>, pData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, length?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_SEED_CBC_ENCRYPT_DATA_PARAMSValue;
  readonly prototype: CK_SEED_CBC_ENCRYPT_DATA_PARAMSValue;
}

interface CK_PRF_DATA_PARAMType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { type: CryptokiTypes["CK_PRF_DATA_TYPE"]; pValue: CryptokiTypes["CK_VOID_PTR"]; ulValueLen: CryptokiTypes["CK_ULONG"] },
      [type?: FieldInput<CryptokiTypes["CK_PRF_DATA_TYPE"]>, pValue?: FieldInput<CryptokiTypes["CK_VOID_PTR"]>, ulValueLen?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_PRF_DATA_PARAMValue;
  readonly prototype: CK_PRF_DATA_PARAMValue;
}

interface CK_SP800_108_COUNTER_FORMATType extends StructureStatics {
  new (
    ...args: StructureArguments<{ bLittleEndian: CryptokiTypes["CK_BBOOL"]; ulWidthInBits: CryptokiTypes["CK_ULONG"] }, [bLittleEndian?: FieldInput<CryptokiTypes["CK_BBOOL"]>, ulWidthInBits?: FieldInput<CryptokiTypes["CK_ULONG"]>]>
  ): CK_SP800_108_COUNTER_FORMATValue;
  readonly prototype: CK_SP800_108_COUNTER_FORMATValue;
}

interface CK_SP800_108_DKM_LENGTH_FORMATType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { dkmLengthMethod: CryptokiTypes["CK_SP800_108_DKM_LENGTH_METHOD"]; bLittleEndian: CryptokiTypes["CK_BBOOL"]; ulWidthInBits: CryptokiTypes["CK_ULONG"] },
      [dkmLengthMethod?: FieldInput<CryptokiTypes["CK_SP800_108_DKM_LENGTH_METHOD"]>, bLittleEndian?: FieldInput<CryptokiTypes["CK_BBOOL"]>, ulWidthInBits?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_SP800_108_DKM_LENGTH_FORMATValue;
  readonly prototype: CK_SP800_108_DKM_LENGTH_FORMATValue;
}

interface CK_DERIVED_KEYType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { pTemplate: CryptokiTypes["CK_ATTRIBUTE_PTR"]; ulAttributeCount: CryptokiTypes["CK_ULONG"]; phKey: CryptokiTypes["CK_OBJECT_HANDLE_PTR"] },
      [pTemplate?: FieldInput<CryptokiTypes["CK_ATTRIBUTE_PTR"]>, ulAttributeCount?: FieldInput<CryptokiTypes["CK_ULONG"]>, phKey?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE_PTR"]>]
    >
  ): CK_DERIVED_KEYValue;
  readonly prototype: CK_DERIVED_KEYValue;
}

interface CK_SP800_108_KDF_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        prfType: CryptokiTypes["CK_SP800_108_PRF_TYPE"];
        ulNumberOfDataParams: CryptokiTypes["CK_ULONG"];
        pDataParams: CryptokiTypes["CK_PRF_DATA_PARAM_PTR"];
        ulAdditionalDerivedKeys: CryptokiTypes["CK_ULONG"];
        pAdditionalDerivedKeys: CryptokiTypes["CK_DERIVED_KEY_PTR"];
      },
      [
        prfType?: FieldInput<CryptokiTypes["CK_SP800_108_PRF_TYPE"]>,
        ulNumberOfDataParams?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pDataParams?: FieldInput<CryptokiTypes["CK_PRF_DATA_PARAM_PTR"]>,
        ulAdditionalDerivedKeys?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pAdditionalDerivedKeys?: FieldInput<CryptokiTypes["CK_DERIVED_KEY_PTR"]>,
      ]
    >
  ): CK_SP800_108_KDF_PARAMSValue;
  readonly prototype: CK_SP800_108_KDF_PARAMSValue;
}

interface CK_SP800_108_FEEDBACK_KDF_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        prfType: CryptokiTypes["CK_SP800_108_PRF_TYPE"];
        ulNumberOfDataParams: CryptokiTypes["CK_ULONG"];
        pDataParams: CryptokiTypes["CK_PRF_DATA_PARAM_PTR"];
        ulIVLen: CryptokiTypes["CK_ULONG"];
        pIV: CryptokiTypes["CK_BYTE_PTR"];
        ulAdditionalDerivedKeys: CryptokiTypes["CK_ULONG"];
        pAdditionalDerivedKeys: CryptokiTypes["CK_DERIVED_KEY_PTR"];
      },
      [
        prfType?: FieldInput<CryptokiTypes["CK_SP800_108_PRF_TYPE"]>,
        ulNumberOfDataParams?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pDataParams?: FieldInput<CryptokiTypes["CK_PRF_DATA_PARAM_PTR"]>,
        ulIVLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pIV?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulAdditionalDerivedKeys?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pAdditionalDerivedKeys?: FieldInput<CryptokiTypes["CK_DERIVED_KEY_PTR"]>,
      ]
    >
  ): CK_SP800_108_FEEDBACK_KDF_PARAMSValue;
  readonly prototype: CK_SP800_108_FEEDBACK_KDF_PARAMSValue;
}

interface CK_EDDSA_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { phFlag: CryptokiTypes["CK_BBOOL"]; ulContextDataLen: CryptokiTypes["CK_ULONG"]; pContextData: CryptokiTypes["CK_BYTE_PTR"] },
      [phFlag?: FieldInput<CryptokiTypes["CK_BBOOL"]>, ulContextDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>, pContextData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>]
    >
  ): CK_EDDSA_PARAMSValue;
  readonly prototype: CK_EDDSA_PARAMSValue;
}

interface CK_CHACHA20_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { pBlockCounter: CryptokiTypes["CK_BYTE_PTR"]; blockCounterBits: CryptokiTypes["CK_ULONG"]; pNonce: CryptokiTypes["CK_BYTE_PTR"]; ulNonceBits: CryptokiTypes["CK_ULONG"] },
      [pBlockCounter?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, blockCounterBits?: FieldInput<CryptokiTypes["CK_ULONG"]>, pNonce?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, ulNonceBits?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_CHACHA20_PARAMSValue;
  readonly prototype: CK_CHACHA20_PARAMSValue;
}

interface CK_SALSA20_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { pBlockCounter: CryptokiTypes["CK_BYTE_PTR"]; pNonce: CryptokiTypes["CK_BYTE_PTR"]; ulNonceBits: CryptokiTypes["CK_ULONG"] },
      [pBlockCounter?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, pNonce?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, ulNonceBits?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_SALSA20_PARAMSValue;
  readonly prototype: CK_SALSA20_PARAMSValue;
}

interface CK_SALSA20_CHACHA20_POLY1305_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { pNonce: CryptokiTypes["CK_BYTE_PTR"]; ulNonceLen: CryptokiTypes["CK_ULONG"]; pAAD: CryptokiTypes["CK_BYTE_PTR"]; ulAADLen: CryptokiTypes["CK_ULONG"] },
      [pNonce?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, ulNonceLen?: FieldInput<CryptokiTypes["CK_ULONG"]>, pAAD?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, ulAADLen?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_SALSA20_CHACHA20_POLY1305_PARAMSValue;
  readonly prototype: CK_SALSA20_CHACHA20_POLY1305_PARAMSValue;
}

interface CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { pNonce: CryptokiTypes["CK_BYTE_PTR"]; ulNonceLen: CryptokiTypes["CK_ULONG"]; pTag: CryptokiTypes["CK_BYTE_PTR"] },
      [pNonce?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, ulNonceLen?: FieldInput<CryptokiTypes["CK_ULONG"]>, pTag?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>]
    >
  ): CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMSValue;
  readonly prototype: CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMSValue;
}

interface CK_X3DH_INITIATE_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        kdf: CryptokiTypes["CK_X3DH_KDF_TYPE"];
        pPeer_identity: CryptokiTypes["CK_OBJECT_HANDLE"];
        pPeer_prekey: CryptokiTypes["CK_OBJECT_HANDLE"];
        pPrekey_signature: CryptokiTypes["CK_BYTE_PTR"];
        pOnetime_key: CryptokiTypes["CK_BYTE_PTR"];
        pOwn_identity: CryptokiTypes["CK_OBJECT_HANDLE"];
        pOwn_ephemeral: CryptokiTypes["CK_OBJECT_HANDLE"];
      },
      [
        kdf?: FieldInput<CryptokiTypes["CK_X3DH_KDF_TYPE"]>,
        pPeer_identity?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        pPeer_prekey?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        pPrekey_signature?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        pOnetime_key?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        pOwn_identity?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        pOwn_ephemeral?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
      ]
    >
  ): CK_X3DH_INITIATE_PARAMSValue;
  readonly prototype: CK_X3DH_INITIATE_PARAMSValue;
}

interface CK_X3DH_RESPOND_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        kdf: CryptokiTypes["CK_X3DH_KDF_TYPE"];
        pIdentity_id: CryptokiTypes["CK_BYTE_PTR"];
        pPrekey_id: CryptokiTypes["CK_BYTE_PTR"];
        pOnetime_id: CryptokiTypes["CK_BYTE_PTR"];
        pInitiator_identity: CryptokiTypes["CK_OBJECT_HANDLE"];
        pInitiator_ephemeral: CryptokiTypes["CK_BYTE_PTR"];
      },
      [
        kdf?: FieldInput<CryptokiTypes["CK_X3DH_KDF_TYPE"]>,
        pIdentity_id?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        pPrekey_id?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        pOnetime_id?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        pInitiator_identity?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        pInitiator_ephemeral?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
      ]
    >
  ): CK_X3DH_RESPOND_PARAMSValue;
  readonly prototype: CK_X3DH_RESPOND_PARAMSValue;
}

interface CK_X2RATCHET_INITIALIZE_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        sk: CryptokiTypes["CK_BYTE_PTR"];
        peer_public_prekey: CryptokiTypes["CK_OBJECT_HANDLE"];
        peer_public_identity: CryptokiTypes["CK_OBJECT_HANDLE"];
        own_public_identity: CryptokiTypes["CK_OBJECT_HANDLE"];
        bEncryptedHeader: CryptokiTypes["CK_BBOOL"];
        eCurve: CryptokiTypes["CK_ULONG"];
        aeadMechanism: CryptokiTypes["CK_MECHANISM_TYPE"];
        kdfMechanism: CryptokiTypes["CK_X2RATCHET_KDF_TYPE"];
      },
      [
        sk?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        peer_public_prekey?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        peer_public_identity?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        own_public_identity?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        bEncryptedHeader?: FieldInput<CryptokiTypes["CK_BBOOL"]>,
        eCurve?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        aeadMechanism?: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>,
        kdfMechanism?: FieldInput<CryptokiTypes["CK_X2RATCHET_KDF_TYPE"]>,
      ]
    >
  ): CK_X2RATCHET_INITIALIZE_PARAMSValue;
  readonly prototype: CK_X2RATCHET_INITIALIZE_PARAMSValue;
}

interface CK_X2RATCHET_RESPOND_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        sk: CryptokiTypes["CK_BYTE_PTR"];
        own_prekey: CryptokiTypes["CK_OBJECT_HANDLE"];
        initiator_identity: CryptokiTypes["CK_OBJECT_HANDLE"];
        own_public_identity: CryptokiTypes["CK_OBJECT_HANDLE"];
        bEncryptedHeader: CryptokiTypes["CK_BBOOL"];
        eCurve: CryptokiTypes["CK_ULONG"];
        aeadMechanism: CryptokiTypes["CK_MECHANISM_TYPE"];
        kdfMechanism: CryptokiTypes["CK_X2RATCHET_KDF_TYPE"];
      },
      [
        sk?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        own_prekey?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        initiator_identity?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        own_public_identity?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        bEncryptedHeader?: FieldInput<CryptokiTypes["CK_BBOOL"]>,
        eCurve?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        aeadMechanism?: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>,
        kdfMechanism?: FieldInput<CryptokiTypes["CK_X2RATCHET_KDF_TYPE"]>,
      ]
    >
  ): CK_X2RATCHET_RESPOND_PARAMSValue;
  readonly prototype: CK_X2RATCHET_RESPOND_PARAMSValue;
}

interface CK_XEDDSA_PARAMSType extends StructureStatics {
  new (...args: StructureArguments<{ hash: CryptokiTypes["CK_XEDDSA_HASH_TYPE"] }, [hash?: FieldInput<CryptokiTypes["CK_XEDDSA_HASH_TYPE"]>]>): CK_XEDDSA_PARAMSValue;
  readonly prototype: CK_XEDDSA_PARAMSValue;
}

interface CK_HKDF_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        bExtract: CryptokiTypes["CK_BBOOL"];
        bExpand: CryptokiTypes["CK_BBOOL"];
        prfHashMechanism: CryptokiTypes["CK_MECHANISM_TYPE"];
        ulSaltType: CryptokiTypes["CK_ULONG"];
        pSalt: CryptokiTypes["CK_BYTE_PTR"];
        ulSaltLen: CryptokiTypes["CK_ULONG"];
        hSaltKey: CryptokiTypes["CK_OBJECT_HANDLE"];
        pInfo: CryptokiTypes["CK_BYTE_PTR"];
        ulInfoLen: CryptokiTypes["CK_ULONG"];
      },
      [
        bExtract?: FieldInput<CryptokiTypes["CK_BBOOL"]>,
        bExpand?: FieldInput<CryptokiTypes["CK_BBOOL"]>,
        prfHashMechanism?: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>,
        ulSaltType?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pSalt?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulSaltLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        hSaltKey?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        pInfo?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulInfoLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
      ]
    >
  ): CK_HKDF_PARAMSValue;
  readonly prototype: CK_HKDF_PARAMSValue;
}

interface specifiedParamsType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { levels: CryptokiTypes["CK_HSS_LEVELS"]; lm_type: ctypes.ArrayTypeDef<CryptokiTypes["CK_LMS_TYPE"]>; lm_ots_type: ctypes.ArrayTypeDef<CryptokiTypes["CK_LMOTS_TYPE"]> },
      [levels?: FieldInput<CryptokiTypes["CK_HSS_LEVELS"]>, lm_type?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_LMS_TYPE"]>>, lm_ots_type?: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_LMOTS_TYPE"]>>]
    >
  ): specifiedParamsValue;
  readonly prototype: specifiedParamsValue;
}

interface CK_IKE2_PRF_PLUS_DERIVE_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { prfMechanism: CryptokiTypes["CK_MECHANISM_TYPE"]; bHasSeedKey: CryptokiTypes["CK_BBOOL"]; hSeedKey: CryptokiTypes["CK_OBJECT_HANDLE"]; pSeedData: CryptokiTypes["CK_BYTE_PTR"]; ulSeedDataLen: CryptokiTypes["CK_ULONG"] },
      [
        prfMechanism?: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>,
        bHasSeedKey?: FieldInput<CryptokiTypes["CK_BBOOL"]>,
        hSeedKey?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        pSeedData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulSeedDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
      ]
    >
  ): CK_IKE2_PRF_PLUS_DERIVE_PARAMSValue;
  readonly prototype: CK_IKE2_PRF_PLUS_DERIVE_PARAMSValue;
}

interface CK_IKE_PRF_DERIVE_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        prfMechanism: CryptokiTypes["CK_MECHANISM_TYPE"];
        bDataAsKey: CryptokiTypes["CK_BBOOL"];
        bRekey: CryptokiTypes["CK_BBOOL"];
        pNi: CryptokiTypes["CK_BYTE_PTR"];
        ulNiLen: CryptokiTypes["CK_ULONG"];
        pNr: CryptokiTypes["CK_BYTE_PTR"];
        ulNrLen: CryptokiTypes["CK_ULONG"];
        hNewKey: CryptokiTypes["CK_OBJECT_HANDLE"];
      },
      [
        prfMechanism?: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>,
        bDataAsKey?: FieldInput<CryptokiTypes["CK_BBOOL"]>,
        bRekey?: FieldInput<CryptokiTypes["CK_BBOOL"]>,
        pNi?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulNiLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pNr?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulNrLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        hNewKey?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
      ]
    >
  ): CK_IKE_PRF_DERIVE_PARAMSValue;
  readonly prototype: CK_IKE_PRF_DERIVE_PARAMSValue;
}

interface CK_IKE1_PRF_DERIVE_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        prfMechanism: CryptokiTypes["CK_MECHANISM_TYPE"];
        bHasPrevKey: CryptokiTypes["CK_BBOOL"];
        hKeygxy: CryptokiTypes["CK_OBJECT_HANDLE"];
        hPrevKey: CryptokiTypes["CK_OBJECT_HANDLE"];
        pCKYi: CryptokiTypes["CK_BYTE_PTR"];
        ulCKYiLen: CryptokiTypes["CK_ULONG"];
        pCKYr: CryptokiTypes["CK_BYTE_PTR"];
        ulCKYrLen: CryptokiTypes["CK_ULONG"];
        keyNumber: CryptokiTypes["CK_BYTE"];
      },
      [
        prfMechanism?: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>,
        bHasPrevKey?: FieldInput<CryptokiTypes["CK_BBOOL"]>,
        hKeygxy?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        hPrevKey?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        pCKYi?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulCKYiLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pCKYr?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulCKYrLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        keyNumber?: FieldInput<CryptokiTypes["CK_BYTE"]>,
      ]
    >
  ): CK_IKE1_PRF_DERIVE_PARAMSValue;
  readonly prototype: CK_IKE1_PRF_DERIVE_PARAMSValue;
}

interface CK_IKE1_EXTENDED_DERIVE_PARAMSType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { prfMechanism: CryptokiTypes["CK_MECHANISM_TYPE"]; bHasKeygxy: CryptokiTypes["CK_BBOOL"]; hKeygxy: CryptokiTypes["CK_OBJECT_HANDLE"]; pExtraData: CryptokiTypes["CK_BYTE_PTR"]; ulExtraDataLen: CryptokiTypes["CK_ULONG"] },
      [
        prfMechanism?: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>,
        bHasKeygxy?: FieldInput<CryptokiTypes["CK_BBOOL"]>,
        hKeygxy?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        pExtraData?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulExtraDataLen?: FieldInput<CryptokiTypes["CK_ULONG"]>,
      ]
    >
  ): CK_IKE1_EXTENDED_DERIVE_PARAMSValue;
  readonly prototype: CK_IKE1_EXTENDED_DERIVE_PARAMSValue;
}

interface CK_ASYNC_DATAType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { ulVersion: CryptokiTypes["CK_ULONG"]; pValue: CryptokiTypes["CK_BYTE_PTR"]; ulValue: CryptokiTypes["CK_ULONG"]; hObject: CryptokiTypes["CK_OBJECT_HANDLE"]; hAdditionalObject: CryptokiTypes["CK_OBJECT_HANDLE"] },
      [
        ulVersion?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        pValue?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>,
        ulValue?: FieldInput<CryptokiTypes["CK_ULONG"]>,
        hObject?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
        hAdditionalObject?: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>,
      ]
    >
  ): CK_ASYNC_DATAValue;
  readonly prototype: CK_ASYNC_DATAValue;
}

interface CK_SIGN_ADDITIONAL_CONTEXTType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { hedgeVariant: CryptokiTypes["CK_HEDGE_TYPE"]; pContext: CryptokiTypes["CK_BYTE_PTR"]; ulContextLen: CryptokiTypes["CK_ULONG"] },
      [hedgeVariant?: FieldInput<CryptokiTypes["CK_HEDGE_TYPE"]>, pContext?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, ulContextLen?: FieldInput<CryptokiTypes["CK_ULONG"]>]
    >
  ): CK_SIGN_ADDITIONAL_CONTEXTValue;
  readonly prototype: CK_SIGN_ADDITIONAL_CONTEXTValue;
}

interface CK_HASH_SIGN_ADDITIONAL_CONTEXTType extends StructureStatics {
  new (
    ...args: StructureArguments<
      { hedgeVariant: CryptokiTypes["CK_HEDGE_TYPE"]; pContext: CryptokiTypes["CK_BYTE_PTR"]; ulContextLen: CryptokiTypes["CK_ULONG"]; hash: CryptokiTypes["CK_MECHANISM_TYPE"] },
      [hedgeVariant?: FieldInput<CryptokiTypes["CK_HEDGE_TYPE"]>, pContext?: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>, ulContextLen?: FieldInput<CryptokiTypes["CK_ULONG"]>, hash?: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>]
    >
  ): CK_HASH_SIGN_ADDITIONAL_CONTEXTValue;
  readonly prototype: CK_HASH_SIGN_ADDITIONAL_CONTEXTValue;
}

interface CK_FUNCTION_LISTType extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        version: CryptokiTypes["CK_VERSION"];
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
        version?: FieldInput<CryptokiTypes["CK_VERSION"]>,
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
    >
  ): CK_FUNCTION_LISTValue;
  readonly prototype: CK_FUNCTION_LISTValue;
}

interface CK_FUNCTION_LIST_3_0Type extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        version: CryptokiTypes["CK_VERSION"];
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
        version?: FieldInput<CryptokiTypes["CK_VERSION"]>,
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
    >
  ): CK_FUNCTION_LIST_3_0Value;
  readonly prototype: CK_FUNCTION_LIST_3_0Value;
}

interface CK_FUNCTION_LIST_3_2Type extends StructureStatics {
  new (
    ...args: StructureArguments<
      {
        version: CryptokiTypes["CK_VERSION"];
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
        version?: FieldInput<CryptokiTypes["CK_VERSION"]>,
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
    >
  ): CK_FUNCTION_LIST_3_2Value;
  readonly prototype: CK_FUNCTION_LIST_3_2Value;
}

export interface CryptokiTypes extends CryptokiFunctionTypes {
  readonly packing: 1 | null;
  readonly CK_BYTE: typeof ctypes.c_ubyte;
  readonly CK_CHAR: CryptokiTypes["CK_BYTE"];
  readonly CK_UTF8CHAR: CryptokiTypes["CK_BYTE"];
  readonly CK_BBOOL: CryptokiTypes["CK_BYTE"];
  readonly CK_ULONG: typeof ctypes.c_ulong;
  readonly CK_LONG: typeof ctypes.c_long;
  readonly CK_FLAGS: CryptokiTypes["CK_ULONG"];
  readonly CK_BYTE_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_BYTE"]>;
  readonly CK_CHAR_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_CHAR"]>;
  readonly CK_UTF8CHAR_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_UTF8CHAR"]>;
  readonly CK_ULONG_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_ULONG"]>;
  readonly CK_VOID_PTR: typeof ctypes.c_void_p;
  readonly CK_FLAGS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_ULONG"]>;
  readonly CK_VOID_PTR_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_VOID_PTR"]>;
  readonly CK_VERSION_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_VERSION"]>;
  readonly CK_INFO_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_INFO"]>;
  readonly CK_NOTIFICATION: CryptokiTypes["CK_ULONG"];
  readonly CK_SLOT_ID: CryptokiTypes["CK_ULONG"];
  readonly CK_SLOT_ID_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_SLOT_ID"]>;
  readonly CK_SLOT_INFO_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_SLOT_INFO"]>;
  readonly CK_TOKEN_INFO_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_TOKEN_INFO"]>;
  readonly CK_SESSION_HANDLE: CryptokiTypes["CK_ULONG"];
  readonly CK_SESSION_HANDLE_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_SESSION_HANDLE"]>;
  readonly CK_USER_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_STATE: CryptokiTypes["CK_ULONG"];
  readonly CK_SESSION_INFO_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_SESSION_INFO"]>;
  readonly CK_OBJECT_HANDLE: CryptokiTypes["CK_ULONG"];
  readonly CK_OBJECT_HANDLE_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  readonly CK_OBJECT_CLASS: CryptokiTypes["CK_ULONG"];
  readonly CK_OBJECT_CLASS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_OBJECT_CLASS"]>;
  readonly CK_HW_FEATURE_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_KEY_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_CERTIFICATE_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_ATTRIBUTE_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_ATTRIBUTE_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_ATTRIBUTE"]>;
  readonly CK_MECHANISM_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_MECHANISM_TYPE_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_MECHANISM_TYPE"]>;
  readonly CK_MECHANISM_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_MECHANISM"]>;
  readonly CK_MECHANISM_INFO_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_MECHANISM_INFO"]>;
  readonly CK_RV: CryptokiTypes["CK_ULONG"];
  readonly CK_FUNCTION_LIST_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_FUNCTION_LIST"]>;
  readonly CK_FUNCTION_LIST_3_0_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_FUNCTION_LIST_3_0"]>;
  readonly CK_FUNCTION_LIST_3_2_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_FUNCTION_LIST_3_2"]>;
  readonly CK_FUNCTION_LIST_PTR_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_FUNCTION_LIST_PTR"]>;
  readonly CK_FUNCTION_LIST_3_0_PTR_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_FUNCTION_LIST_3_0_PTR"]>;
  readonly CK_FUNCTION_LIST_3_2_PTR_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_FUNCTION_LIST_3_2_PTR"]>;
  readonly CK_INTERFACE_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_INTERFACE"]>;
  readonly CK_INTERFACE_PTR_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_INTERFACE_PTR"]>;
  readonly CK_C_INITIALIZE_ARGS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_C_INITIALIZE_ARGS"]>;
  readonly CK_RSA_PKCS_MGF_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_RSA_PKCS_MGF_TYPE_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_RSA_PKCS_MGF_TYPE"]>;
  readonly CK_RSA_PKCS_OAEP_SOURCE_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_RSA_PKCS_OAEP_SOURCE_TYPE_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_RSA_PKCS_OAEP_SOURCE_TYPE"]>;
  readonly CK_RSA_PKCS_OAEP_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_RSA_PKCS_OAEP_PARAMS"]>;
  readonly CK_RSA_PKCS_PSS_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_RSA_PKCS_PSS_PARAMS"]>;
  readonly CK_EC_KDF_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_EC_KDF_TYPE_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_EC_KDF_TYPE"]>;
  readonly CK_ECDH1_DERIVE_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_ECDH1_DERIVE_PARAMS"]>;
  readonly CK_ECDH2_DERIVE_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_ECDH2_DERIVE_PARAMS"]>;
  readonly CK_ECMQV_DERIVE_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_ECMQV_DERIVE_PARAMS"]>;
  readonly CK_X9_42_DH_KDF_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_X9_42_DH_KDF_TYPE_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_X9_42_DH_KDF_TYPE"]>;
  readonly CK_X9_42_DH1_DERIVE_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_X9_42_DH1_DERIVE_PARAMS"]>;
  readonly CK_X9_42_DH2_DERIVE_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_X9_42_DH2_DERIVE_PARAMS"]>;
  readonly CK_X9_42_MQV_DERIVE_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_X9_42_MQV_DERIVE_PARAMS"]>;
  readonly CK_KEA_DERIVE_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_KEA_DERIVE_PARAMS"]>;
  readonly CK_RC2_PARAMS: CryptokiTypes["CK_ULONG"];
  readonly CK_RC2_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_RC2_PARAMS"]>;
  readonly CK_RC2_CBC_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_RC2_CBC_PARAMS"]>;
  readonly CK_RC2_MAC_GENERAL_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_RC2_MAC_GENERAL_PARAMS"]>;
  readonly CK_RC5_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_RC5_PARAMS"]>;
  readonly CK_RC5_CBC_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_RC5_CBC_PARAMS"]>;
  readonly CK_RC5_MAC_GENERAL_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_RC5_MAC_GENERAL_PARAMS"]>;
  readonly CK_MAC_GENERAL_PARAMS: CryptokiTypes["CK_ULONG"];
  readonly CK_MAC_GENERAL_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_MAC_GENERAL_PARAMS"]>;
  readonly CK_DES_CBC_ENCRYPT_DATA_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_DES_CBC_ENCRYPT_DATA_PARAMS"]>;
  readonly CK_AES_CBC_ENCRYPT_DATA_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_AES_CBC_ENCRYPT_DATA_PARAMS"]>;
  readonly CK_SKIPJACK_PRIVATE_WRAP_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_SKIPJACK_PRIVATE_WRAP_PARAMS"]>;
  readonly CK_SKIPJACK_RELAYX_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_SKIPJACK_RELAYX_PARAMS"]>;
  readonly CK_PBE_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_PBE_PARAMS"]>;
  readonly CK_KEY_WRAP_SET_OAEP_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_KEY_WRAP_SET_OAEP_PARAMS"]>;
  readonly CK_SSL3_MASTER_KEY_DERIVE_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_SSL3_MASTER_KEY_DERIVE_PARAMS"]>;
  readonly CK_SSL3_KEY_MAT_OUT_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_SSL3_KEY_MAT_OUT"]>;
  readonly CK_SSL3_KEY_MAT_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_SSL3_KEY_MAT_PARAMS"]>;
  readonly CK_TLS_PRF_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_TLS_PRF_PARAMS"]>;
  readonly CK_WTLS_RANDOM_DATA_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_WTLS_RANDOM_DATA"]>;
  readonly CK_WTLS_MASTER_KEY_DERIVE_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_WTLS_MASTER_KEY_DERIVE_PARAMS"]>;
  readonly CK_WTLS_PRF_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_WTLS_PRF_PARAMS"]>;
  readonly CK_WTLS_KEY_MAT_OUT_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_WTLS_KEY_MAT_OUT"]>;
  readonly CK_WTLS_KEY_MAT_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_WTLS_KEY_MAT_PARAMS"]>;
  readonly CK_CMS_SIG_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_CMS_SIG_PARAMS"]>;
  readonly CK_KEY_DERIVATION_STRING_DATA_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_KEY_DERIVATION_STRING_DATA"]>;
  readonly CK_EXTRACT_PARAMS: CryptokiTypes["CK_ULONG"];
  readonly CK_EXTRACT_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_EXTRACT_PARAMS"]>;
  readonly CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE"]>;
  readonly CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE"]>;
  readonly CK_PKCS5_PBKD2_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_PKCS5_PBKD2_PARAMS"]>;
  readonly CK_PKCS5_PBKD2_PARAMS2_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_PKCS5_PBKD2_PARAMS2"]>;
  readonly CK_OTP_PARAM_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_PARAM_TYPE: CryptokiTypes["CK_OTP_PARAM_TYPE"];
  readonly CK_OTP_PARAM_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_OTP_PARAM"]>;
  readonly CK_OTP_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_OTP_PARAMS"]>;
  readonly CK_OTP_SIGNATURE_INFO_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_OTP_SIGNATURE_INFO"]>;
  readonly CK_KIP_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_KIP_PARAMS"]>;
  readonly CK_AES_CTR_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_AES_CTR_PARAMS"]>;
  readonly CK_GCM_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_GCM_PARAMS"]>;
  readonly CK_GENERATOR_FUNCTION: CryptokiTypes["CK_ULONG"];
  readonly CK_GCM_MESSAGE_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_GCM_MESSAGE_PARAMS"]>;
  readonly CK_GCM_WRAP_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_GCM_WRAP_PARAMS"]>;
  readonly CK_CCM_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_CCM_PARAMS"]>;
  readonly CK_CCM_MESSAGE_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_CCM_MESSAGE_PARAMS"]>;
  readonly CK_CCM_WRAP_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_CCM_WRAP_PARAMS"]>;
  readonly CK_AES_GCM_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_AES_GCM_PARAMS"]>;
  readonly CK_AES_CCM_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_AES_CCM_PARAMS"]>;
  readonly CK_CAMELLIA_CTR_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_CAMELLIA_CTR_PARAMS"]>;
  readonly CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS"]>;
  readonly CK_ARIA_CBC_ENCRYPT_DATA_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_ARIA_CBC_ENCRYPT_DATA_PARAMS"]>;
  readonly CK_DSA_PARAMETER_GEN_PARAM_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_DSA_PARAMETER_GEN_PARAM"]>;
  readonly CK_ECDH_AES_KEY_WRAP_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_ECDH_AES_KEY_WRAP_PARAMS"]>;
  readonly CK_JAVA_MIDP_SECURITY_DOMAIN: CryptokiTypes["CK_ULONG"];
  readonly CK_CERTIFICATE_CATEGORY: CryptokiTypes["CK_ULONG"];
  readonly CK_RSA_AES_KEY_WRAP_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_RSA_AES_KEY_WRAP_PARAMS"]>;
  readonly CK_TLS12_MASTER_KEY_DERIVE_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_TLS12_MASTER_KEY_DERIVE_PARAMS"]>;
  readonly CK_TLS12_KEY_MAT_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_TLS12_KEY_MAT_PARAMS"]>;
  readonly CK_TLS_KDF_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_TLS_KDF_PARAMS"]>;
  readonly CK_TLS_MAC_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_TLS_MAC_PARAMS"]>;
  readonly CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS"]>;
  readonly CK_GOSTR3410_DERIVE_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_GOSTR3410_DERIVE_PARAMS"]>;
  readonly CK_GOSTR3410_KEY_WRAP_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_GOSTR3410_KEY_WRAP_PARAMS"]>;
  readonly CK_SEED_CBC_ENCRYPT_DATA_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_SEED_CBC_ENCRYPT_DATA_PARAMS"]>;
  readonly CK_PROFILE_ID: CryptokiTypes["CK_ULONG"];
  readonly CK_PROFILE_ID_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_PROFILE_ID"]>;
  readonly CK_PRF_DATA_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_SP800_108_PRF_TYPE: CryptokiTypes["CK_MECHANISM_TYPE"];
  readonly CK_PRF_DATA_PARAM_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_PRF_DATA_PARAM"]>;
  readonly CK_SP800_108_COUNTER_FORMAT_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_SP800_108_COUNTER_FORMAT"]>;
  readonly CK_SP800_108_DKM_LENGTH_METHOD: CryptokiTypes["CK_ULONG"];
  readonly CK_SP800_108_DKM_LENGTH_FORMAT_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_SP800_108_DKM_LENGTH_FORMAT"]>;
  readonly CK_DERIVED_KEY_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_DERIVED_KEY"]>;
  readonly CK_SP800_108_KDF_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_SP800_108_KDF_PARAMS"]>;
  readonly CK_SP800_108_FEEDBACK_KDF_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_SP800_108_FEEDBACK_KDF_PARAMS"]>;
  readonly CK_EDDSA_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_EDDSA_PARAMS"]>;
  readonly CK_CHACHA20_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_CHACHA20_PARAMS"]>;
  readonly CK_SALSA20_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_SALSA20_PARAMS"]>;
  readonly CK_SALSA20_CHACHA20_POLY1305_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_SALSA20_CHACHA20_POLY1305_PARAMS"]>;
  readonly CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS"]>;
  readonly CK_X3DH_KDF_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_X3DH_KDF_TYPE_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_X3DH_KDF_TYPE"]>;
  readonly CK_X2RATCHET_KDF_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_X2RATCHET_KDF_TYPE_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_X2RATCHET_KDF_TYPE"]>;
  readonly CK_X2RATCHET_INITIALIZE_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_X2RATCHET_INITIALIZE_PARAMS"]>;
  readonly CK_X2RATCHET_RESPOND_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_X2RATCHET_RESPOND_PARAMS"]>;
  readonly CK_XEDDSA_HASH_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_XEDDSA_HASH_TYPE_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_XEDDSA_HASH_TYPE"]>;
  readonly CK_XEDDSA_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_XEDDSA_PARAMS"]>;
  readonly CK_HKDF_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_HKDF_PARAMS"]>;
  readonly CK_HSS_LEVELS: CryptokiTypes["CK_ULONG"];
  readonly CK_LMS_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_LMOTS_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_IKE2_PRF_PLUS_DERIVE_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_IKE2_PRF_PLUS_DERIVE_PARAMS"]>;
  readonly CK_IKE_PRF_DERIVE_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_IKE_PRF_DERIVE_PARAMS"]>;
  readonly CK_IKE1_PRF_DERIVE_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_IKE1_PRF_DERIVE_PARAMS"]>;
  readonly CK_IKE1_EXTENDED_DERIVE_PARAMS_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_IKE1_EXTENDED_DERIVE_PARAMS"]>;
  readonly CK_ASYNC_DATA_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_ASYNC_DATA"]>;
  readonly CK_SESSION_VALIDATION_FLAGS_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_VALIDATION_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_VALIDATION_TYPE_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_VALIDATION_TYPE"]>;
  readonly CK_VALIDATION_AUTHORITY_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_VALIDATION_AUTHORITY_TYPE_PTR: ctypes.PointerTypeDef<CryptokiTypes["CK_VALIDATION_AUTHORITY_TYPE"]>;
  readonly CK_XMSSMT_PARAMETER_SET_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_XMSS_PARAMETER_SET_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_HEDGE_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_ML_DSA_PARAMETER_SET_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_SLH_DSA_PARAMETER_SET_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_ML_KEM_PARAMETER_SET_TYPE: CryptokiTypes["CK_ULONG"];
  readonly CK_TRUST: CryptokiTypes["CK_ULONG"];
  readonly CK_VERSION: CK_VERSIONType;
  readonly CK_INFO: CK_INFOType;
  readonly CK_SLOT_INFO: CK_SLOT_INFOType;
  readonly CK_TOKEN_INFO: CK_TOKEN_INFOType;
  readonly CK_SESSION_INFO: CK_SESSION_INFOType;
  readonly CK_ATTRIBUTE: CK_ATTRIBUTEType;
  readonly CK_DATE: CK_DATEType;
  readonly CK_MECHANISM: CK_MECHANISMType;
  readonly CK_MECHANISM_INFO: CK_MECHANISM_INFOType;
  readonly CK_INTERFACE: CK_INTERFACEType;
  readonly CK_C_INITIALIZE_ARGS: CK_C_INITIALIZE_ARGSType;
  readonly CK_RSA_PKCS_OAEP_PARAMS: CK_RSA_PKCS_OAEP_PARAMSType;
  readonly CK_RSA_PKCS_PSS_PARAMS: CK_RSA_PKCS_PSS_PARAMSType;
  readonly CK_ECDH1_DERIVE_PARAMS: CK_ECDH1_DERIVE_PARAMSType;
  readonly CK_ECDH2_DERIVE_PARAMS: CK_ECDH2_DERIVE_PARAMSType;
  readonly CK_ECMQV_DERIVE_PARAMS: CK_ECMQV_DERIVE_PARAMSType;
  readonly CK_X9_42_DH1_DERIVE_PARAMS: CK_X9_42_DH1_DERIVE_PARAMSType;
  readonly CK_X9_42_DH2_DERIVE_PARAMS: CK_X9_42_DH2_DERIVE_PARAMSType;
  readonly CK_X9_42_MQV_DERIVE_PARAMS: CK_X9_42_MQV_DERIVE_PARAMSType;
  readonly CK_KEA_DERIVE_PARAMS: CK_KEA_DERIVE_PARAMSType;
  readonly CK_RC2_CBC_PARAMS: CK_RC2_CBC_PARAMSType;
  readonly CK_RC2_MAC_GENERAL_PARAMS: CK_RC2_MAC_GENERAL_PARAMSType;
  readonly CK_RC5_PARAMS: CK_RC5_PARAMSType;
  readonly CK_RC5_CBC_PARAMS: CK_RC5_CBC_PARAMSType;
  readonly CK_RC5_MAC_GENERAL_PARAMS: CK_RC5_MAC_GENERAL_PARAMSType;
  readonly CK_DES_CBC_ENCRYPT_DATA_PARAMS: CK_DES_CBC_ENCRYPT_DATA_PARAMSType;
  readonly CK_AES_CBC_ENCRYPT_DATA_PARAMS: CK_AES_CBC_ENCRYPT_DATA_PARAMSType;
  readonly CK_SKIPJACK_PRIVATE_WRAP_PARAMS: CK_SKIPJACK_PRIVATE_WRAP_PARAMSType;
  readonly CK_SKIPJACK_RELAYX_PARAMS: CK_SKIPJACK_RELAYX_PARAMSType;
  readonly CK_PBE_PARAMS: CK_PBE_PARAMSType;
  readonly CK_KEY_WRAP_SET_OAEP_PARAMS: CK_KEY_WRAP_SET_OAEP_PARAMSType;
  readonly CK_SSL3_RANDOM_DATA: CK_SSL3_RANDOM_DATAType;
  readonly CK_SSL3_MASTER_KEY_DERIVE_PARAMS: CK_SSL3_MASTER_KEY_DERIVE_PARAMSType;
  readonly CK_SSL3_KEY_MAT_OUT: CK_SSL3_KEY_MAT_OUTType;
  readonly CK_SSL3_KEY_MAT_PARAMS: CK_SSL3_KEY_MAT_PARAMSType;
  readonly CK_TLS_PRF_PARAMS: CK_TLS_PRF_PARAMSType;
  readonly CK_WTLS_RANDOM_DATA: CK_WTLS_RANDOM_DATAType;
  readonly CK_WTLS_MASTER_KEY_DERIVE_PARAMS: CK_WTLS_MASTER_KEY_DERIVE_PARAMSType;
  readonly CK_WTLS_PRF_PARAMS: CK_WTLS_PRF_PARAMSType;
  readonly CK_WTLS_KEY_MAT_OUT: CK_WTLS_KEY_MAT_OUTType;
  readonly CK_WTLS_KEY_MAT_PARAMS: CK_WTLS_KEY_MAT_PARAMSType;
  readonly CK_CMS_SIG_PARAMS: CK_CMS_SIG_PARAMSType;
  readonly CK_KEY_DERIVATION_STRING_DATA: CK_KEY_DERIVATION_STRING_DATAType;
  readonly CK_PKCS5_PBKD2_PARAMS: CK_PKCS5_PBKD2_PARAMSType;
  readonly CK_PKCS5_PBKD2_PARAMS2: CK_PKCS5_PBKD2_PARAMS2Type;
  readonly CK_OTP_PARAM: CK_OTP_PARAMType;
  readonly CK_OTP_PARAMS: CK_OTP_PARAMSType;
  readonly CK_OTP_SIGNATURE_INFO: CK_OTP_SIGNATURE_INFOType;
  readonly CK_KIP_PARAMS: CK_KIP_PARAMSType;
  readonly CK_AES_CTR_PARAMS: CK_AES_CTR_PARAMSType;
  readonly CK_GCM_PARAMS: CK_GCM_PARAMSType;
  readonly CK_GCM_MESSAGE_PARAMS: CK_GCM_MESSAGE_PARAMSType;
  readonly CK_GCM_WRAP_PARAMS: CK_GCM_WRAP_PARAMSType;
  readonly CK_CCM_PARAMS: CK_CCM_PARAMSType;
  readonly CK_CCM_MESSAGE_PARAMS: CK_CCM_MESSAGE_PARAMSType;
  readonly CK_CCM_WRAP_PARAMS: CK_CCM_WRAP_PARAMSType;
  readonly CK_AES_GCM_PARAMS: CK_AES_GCM_PARAMSType;
  readonly CK_AES_CCM_PARAMS: CK_AES_CCM_PARAMSType;
  readonly CK_CAMELLIA_CTR_PARAMS: CK_CAMELLIA_CTR_PARAMSType;
  readonly CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS: CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMSType;
  readonly CK_ARIA_CBC_ENCRYPT_DATA_PARAMS: CK_ARIA_CBC_ENCRYPT_DATA_PARAMSType;
  readonly CK_DSA_PARAMETER_GEN_PARAM: CK_DSA_PARAMETER_GEN_PARAMType;
  readonly CK_ECDH_AES_KEY_WRAP_PARAMS: CK_ECDH_AES_KEY_WRAP_PARAMSType;
  readonly CK_RSA_AES_KEY_WRAP_PARAMS: CK_RSA_AES_KEY_WRAP_PARAMSType;
  readonly CK_TLS12_MASTER_KEY_DERIVE_PARAMS: CK_TLS12_MASTER_KEY_DERIVE_PARAMSType;
  readonly CK_TLS12_KEY_MAT_PARAMS: CK_TLS12_KEY_MAT_PARAMSType;
  readonly CK_TLS_KDF_PARAMS: CK_TLS_KDF_PARAMSType;
  readonly CK_TLS_MAC_PARAMS: CK_TLS_MAC_PARAMSType;
  readonly CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS: CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMSType;
  readonly CK_GOSTR3410_DERIVE_PARAMS: CK_GOSTR3410_DERIVE_PARAMSType;
  readonly CK_GOSTR3410_KEY_WRAP_PARAMS: CK_GOSTR3410_KEY_WRAP_PARAMSType;
  readonly CK_SEED_CBC_ENCRYPT_DATA_PARAMS: CK_SEED_CBC_ENCRYPT_DATA_PARAMSType;
  readonly CK_PRF_DATA_PARAM: CK_PRF_DATA_PARAMType;
  readonly CK_SP800_108_COUNTER_FORMAT: CK_SP800_108_COUNTER_FORMATType;
  readonly CK_SP800_108_DKM_LENGTH_FORMAT: CK_SP800_108_DKM_LENGTH_FORMATType;
  readonly CK_DERIVED_KEY: CK_DERIVED_KEYType;
  readonly CK_SP800_108_KDF_PARAMS: CK_SP800_108_KDF_PARAMSType;
  readonly CK_SP800_108_FEEDBACK_KDF_PARAMS: CK_SP800_108_FEEDBACK_KDF_PARAMSType;
  readonly CK_EDDSA_PARAMS: CK_EDDSA_PARAMSType;
  readonly CK_CHACHA20_PARAMS: CK_CHACHA20_PARAMSType;
  readonly CK_SALSA20_PARAMS: CK_SALSA20_PARAMSType;
  readonly CK_SALSA20_CHACHA20_POLY1305_PARAMS: CK_SALSA20_CHACHA20_POLY1305_PARAMSType;
  readonly CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS: CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMSType;
  readonly CK_X3DH_INITIATE_PARAMS: CK_X3DH_INITIATE_PARAMSType;
  readonly CK_X3DH_RESPOND_PARAMS: CK_X3DH_RESPOND_PARAMSType;
  readonly CK_X2RATCHET_INITIALIZE_PARAMS: CK_X2RATCHET_INITIALIZE_PARAMSType;
  readonly CK_X2RATCHET_RESPOND_PARAMS: CK_X2RATCHET_RESPOND_PARAMSType;
  readonly CK_XEDDSA_PARAMS: CK_XEDDSA_PARAMSType;
  readonly CK_HKDF_PARAMS: CK_HKDF_PARAMSType;
  readonly specifiedParams: specifiedParamsType;
  readonly CK_IKE2_PRF_PLUS_DERIVE_PARAMS: CK_IKE2_PRF_PLUS_DERIVE_PARAMSType;
  readonly CK_IKE_PRF_DERIVE_PARAMS: CK_IKE_PRF_DERIVE_PARAMSType;
  readonly CK_IKE1_PRF_DERIVE_PARAMS: CK_IKE1_PRF_DERIVE_PARAMSType;
  readonly CK_IKE1_EXTENDED_DERIVE_PARAMS: CK_IKE1_EXTENDED_DERIVE_PARAMSType;
  readonly CK_ASYNC_DATA: CK_ASYNC_DATAType;
  readonly CK_SIGN_ADDITIONAL_CONTEXT: CK_SIGN_ADDITIONAL_CONTEXTType;
  readonly CK_HASH_SIGN_ADDITIONAL_CONTEXT: CK_HASH_SIGN_ADDITIONAL_CONTEXTType;
  readonly CK_FUNCTION_LIST: CK_FUNCTION_LISTType;
  readonly CK_FUNCTION_LIST_3_0: CK_FUNCTION_LIST_3_0Type;
  readonly CK_FUNCTION_LIST_3_2: CK_FUNCTION_LIST_3_2Type;
  readonly CK_NOTIFY: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_NOTIFICATION"], CryptokiTypes["CK_VOID_PTR"]]>;
  readonly CK_CREATEMUTEX: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_VOID_PTR_PTR"]]>;
  readonly CK_DESTROYMUTEX: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_VOID_PTR"]]>;
  readonly CK_LOCKMUTEX: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_VOID_PTR"]]>;
  readonly CK_UNLOCKMUTEX: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_VOID_PTR"]]>;
}

export interface CK_VERSIONValue extends StructureValue {
  get major(): FieldValue<CryptokiTypes["CK_BYTE"]>;
  set major(value: FieldInput<CryptokiTypes["CK_BYTE"]>);
  get minor(): FieldValue<CryptokiTypes["CK_BYTE"]>;
  set minor(value: FieldInput<CryptokiTypes["CK_BYTE"]>);
}

export interface CK_INFOValue extends StructureValue {
  get cryptokiVersion(): FieldValue<CryptokiTypes["CK_VERSION"]>;
  set cryptokiVersion(value: FieldInput<CryptokiTypes["CK_VERSION"]>);
  get manufacturerID(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>>;
  set manufacturerID(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>>);
  get flags(): FieldValue<CryptokiTypes["CK_FLAGS"]>;
  set flags(value: FieldInput<CryptokiTypes["CK_FLAGS"]>);
  get libraryDescription(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>>;
  set libraryDescription(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>>);
  get libraryVersion(): FieldValue<CryptokiTypes["CK_VERSION"]>;
  set libraryVersion(value: FieldInput<CryptokiTypes["CK_VERSION"]>);
}

export interface CK_SLOT_INFOValue extends StructureValue {
  get slotDescription(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>>;
  set slotDescription(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>>);
  get manufacturerID(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>>;
  set manufacturerID(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>>);
  get flags(): FieldValue<CryptokiTypes["CK_FLAGS"]>;
  set flags(value: FieldInput<CryptokiTypes["CK_FLAGS"]>);
  get hardwareVersion(): FieldValue<CryptokiTypes["CK_VERSION"]>;
  set hardwareVersion(value: FieldInput<CryptokiTypes["CK_VERSION"]>);
  get firmwareVersion(): FieldValue<CryptokiTypes["CK_VERSION"]>;
  set firmwareVersion(value: FieldInput<CryptokiTypes["CK_VERSION"]>);
}

export interface CK_TOKEN_INFOValue extends StructureValue {
  get label(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>>;
  set label(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>>);
  get manufacturerID(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>>;
  set manufacturerID(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>>);
  get model(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>>;
  set model(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_UTF8CHAR"]>>);
  get serialNumber(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_CHAR"]>>;
  set serialNumber(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_CHAR"]>>);
  get flags(): FieldValue<CryptokiTypes["CK_FLAGS"]>;
  set flags(value: FieldInput<CryptokiTypes["CK_FLAGS"]>);
  get ulMaxSessionCount(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulMaxSessionCount(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulSessionCount(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulSessionCount(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulMaxRwSessionCount(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulMaxRwSessionCount(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulRwSessionCount(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulRwSessionCount(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulMaxPinLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulMaxPinLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulMinPinLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulMinPinLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulTotalPublicMemory(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulTotalPublicMemory(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulFreePublicMemory(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulFreePublicMemory(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulTotalPrivateMemory(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulTotalPrivateMemory(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulFreePrivateMemory(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulFreePrivateMemory(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get hardwareVersion(): FieldValue<CryptokiTypes["CK_VERSION"]>;
  set hardwareVersion(value: FieldInput<CryptokiTypes["CK_VERSION"]>);
  get firmwareVersion(): FieldValue<CryptokiTypes["CK_VERSION"]>;
  set firmwareVersion(value: FieldInput<CryptokiTypes["CK_VERSION"]>);
  get utcTime(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_CHAR"]>>;
  set utcTime(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_CHAR"]>>);
}

export interface CK_SESSION_INFOValue extends StructureValue {
  get slotID(): FieldValue<CryptokiTypes["CK_SLOT_ID"]>;
  set slotID(value: FieldInput<CryptokiTypes["CK_SLOT_ID"]>);
  get state(): FieldValue<CryptokiTypes["CK_STATE"]>;
  set state(value: FieldInput<CryptokiTypes["CK_STATE"]>);
  get flags(): FieldValue<CryptokiTypes["CK_FLAGS"]>;
  set flags(value: FieldInput<CryptokiTypes["CK_FLAGS"]>);
  get ulDeviceError(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulDeviceError(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_ATTRIBUTEValue extends StructureValue {
  get type(): FieldValue<CryptokiTypes["CK_ATTRIBUTE_TYPE"]>;
  set type(value: FieldInput<CryptokiTypes["CK_ATTRIBUTE_TYPE"]>);
  get pValue(): FieldValue<CryptokiTypes["CK_VOID_PTR"]>;
  set pValue(value: FieldInput<CryptokiTypes["CK_VOID_PTR"]>);
  get ulValueLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulValueLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_DATEValue extends StructureValue {
  get year(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_CHAR"]>>;
  set year(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_CHAR"]>>);
  get month(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_CHAR"]>>;
  set month(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_CHAR"]>>);
  get day(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_CHAR"]>>;
  set day(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_CHAR"]>>);
}

export interface CK_MECHANISMValue extends StructureValue {
  get mechanism(): FieldValue<CryptokiTypes["CK_MECHANISM_TYPE"]>;
  set mechanism(value: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>);
  get pParameter(): FieldValue<CryptokiTypes["CK_VOID_PTR"]>;
  set pParameter(value: FieldInput<CryptokiTypes["CK_VOID_PTR"]>);
  get ulParameterLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulParameterLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_MECHANISM_INFOValue extends StructureValue {
  get ulMinKeySize(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulMinKeySize(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulMaxKeySize(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulMaxKeySize(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get flags(): FieldValue<CryptokiTypes["CK_FLAGS"]>;
  set flags(value: FieldInput<CryptokiTypes["CK_FLAGS"]>);
}

export interface CK_INTERFACEValue extends StructureValue {
  get pInterfaceName(): FieldValue<CryptokiTypes["CK_UTF8CHAR_PTR"]>;
  set pInterfaceName(value: FieldInput<CryptokiTypes["CK_UTF8CHAR_PTR"]>);
  get pFunctionList(): FieldValue<CryptokiTypes["CK_VOID_PTR"]>;
  set pFunctionList(value: FieldInput<CryptokiTypes["CK_VOID_PTR"]>);
  get flags(): FieldValue<CryptokiTypes["CK_FLAGS"]>;
  set flags(value: FieldInput<CryptokiTypes["CK_FLAGS"]>);
}

export interface CK_C_INITIALIZE_ARGSValue extends StructureValue {
  get CreateMutex(): FieldValue<CryptokiTypes["CK_CREATEMUTEX"]>;
  set CreateMutex(value: FieldInput<CryptokiTypes["CK_CREATEMUTEX"]>);
  get DestroyMutex(): FieldValue<CryptokiTypes["CK_DESTROYMUTEX"]>;
  set DestroyMutex(value: FieldInput<CryptokiTypes["CK_DESTROYMUTEX"]>);
  get LockMutex(): FieldValue<CryptokiTypes["CK_LOCKMUTEX"]>;
  set LockMutex(value: FieldInput<CryptokiTypes["CK_LOCKMUTEX"]>);
  get UnlockMutex(): FieldValue<CryptokiTypes["CK_UNLOCKMUTEX"]>;
  set UnlockMutex(value: FieldInput<CryptokiTypes["CK_UNLOCKMUTEX"]>);
  get flags(): FieldValue<CryptokiTypes["CK_FLAGS"]>;
  set flags(value: FieldInput<CryptokiTypes["CK_FLAGS"]>);
  get pReserved(): FieldValue<CryptokiTypes["CK_VOID_PTR"]>;
  set pReserved(value: FieldInput<CryptokiTypes["CK_VOID_PTR"]>);
}

export interface CK_RSA_PKCS_OAEP_PARAMSValue extends StructureValue {
  get hashAlg(): FieldValue<CryptokiTypes["CK_MECHANISM_TYPE"]>;
  set hashAlg(value: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>);
  get mgf(): FieldValue<CryptokiTypes["CK_RSA_PKCS_MGF_TYPE"]>;
  set mgf(value: FieldInput<CryptokiTypes["CK_RSA_PKCS_MGF_TYPE"]>);
  get source(): FieldValue<CryptokiTypes["CK_RSA_PKCS_OAEP_SOURCE_TYPE"]>;
  set source(value: FieldInput<CryptokiTypes["CK_RSA_PKCS_OAEP_SOURCE_TYPE"]>);
  get pSourceData(): FieldValue<CryptokiTypes["CK_VOID_PTR"]>;
  set pSourceData(value: FieldInput<CryptokiTypes["CK_VOID_PTR"]>);
  get ulSourceDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulSourceDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_RSA_PKCS_PSS_PARAMSValue extends StructureValue {
  get hashAlg(): FieldValue<CryptokiTypes["CK_MECHANISM_TYPE"]>;
  set hashAlg(value: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>);
  get mgf(): FieldValue<CryptokiTypes["CK_RSA_PKCS_MGF_TYPE"]>;
  set mgf(value: FieldInput<CryptokiTypes["CK_RSA_PKCS_MGF_TYPE"]>);
  get sLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set sLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_ECDH1_DERIVE_PARAMSValue extends StructureValue {
  get kdf(): FieldValue<CryptokiTypes["CK_EC_KDF_TYPE"]>;
  set kdf(value: FieldInput<CryptokiTypes["CK_EC_KDF_TYPE"]>);
  get ulSharedDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulSharedDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pSharedData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pSharedData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulPublicDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPublicDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pPublicData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pPublicData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
}

export interface CK_ECDH2_DERIVE_PARAMSValue extends StructureValue {
  get kdf(): FieldValue<CryptokiTypes["CK_EC_KDF_TYPE"]>;
  set kdf(value: FieldInput<CryptokiTypes["CK_EC_KDF_TYPE"]>);
  get ulSharedDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulSharedDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pSharedData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pSharedData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulPublicDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPublicDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pPublicData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pPublicData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulPrivateDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPrivateDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get hPrivateData(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set hPrivateData(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get ulPublicDataLen2(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPublicDataLen2(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pPublicData2(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pPublicData2(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
}

export interface CK_ECMQV_DERIVE_PARAMSValue extends StructureValue {
  get kdf(): FieldValue<CryptokiTypes["CK_EC_KDF_TYPE"]>;
  set kdf(value: FieldInput<CryptokiTypes["CK_EC_KDF_TYPE"]>);
  get ulSharedDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulSharedDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pSharedData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pSharedData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulPublicDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPublicDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pPublicData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pPublicData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulPrivateDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPrivateDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get hPrivateData(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set hPrivateData(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get ulPublicDataLen2(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPublicDataLen2(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pPublicData2(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pPublicData2(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get publicKey(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set publicKey(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
}

export interface CK_X9_42_DH1_DERIVE_PARAMSValue extends StructureValue {
  get kdf(): FieldValue<CryptokiTypes["CK_X9_42_DH_KDF_TYPE"]>;
  set kdf(value: FieldInput<CryptokiTypes["CK_X9_42_DH_KDF_TYPE"]>);
  get ulOtherInfoLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulOtherInfoLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pOtherInfo(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pOtherInfo(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulPublicDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPublicDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pPublicData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pPublicData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
}

export interface CK_X9_42_DH2_DERIVE_PARAMSValue extends StructureValue {
  get kdf(): FieldValue<CryptokiTypes["CK_X9_42_DH_KDF_TYPE"]>;
  set kdf(value: FieldInput<CryptokiTypes["CK_X9_42_DH_KDF_TYPE"]>);
  get ulOtherInfoLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulOtherInfoLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pOtherInfo(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pOtherInfo(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulPublicDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPublicDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pPublicData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pPublicData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulPrivateDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPrivateDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get hPrivateData(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set hPrivateData(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get ulPublicDataLen2(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPublicDataLen2(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pPublicData2(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pPublicData2(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
}

export interface CK_X9_42_MQV_DERIVE_PARAMSValue extends StructureValue {
  get kdf(): FieldValue<CryptokiTypes["CK_X9_42_DH_KDF_TYPE"]>;
  set kdf(value: FieldInput<CryptokiTypes["CK_X9_42_DH_KDF_TYPE"]>);
  get ulOtherInfoLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulOtherInfoLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pOtherInfo(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pOtherInfo(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulPublicDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPublicDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pPublicData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pPublicData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulPrivateDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPrivateDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get hPrivateData(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set hPrivateData(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get ulPublicDataLen2(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPublicDataLen2(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pPublicData2(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pPublicData2(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get publicKey(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set publicKey(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
}

export interface CK_KEA_DERIVE_PARAMSValue extends StructureValue {
  get isSender(): FieldValue<CryptokiTypes["CK_BBOOL"]>;
  set isSender(value: FieldInput<CryptokiTypes["CK_BBOOL"]>);
  get ulRandomLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulRandomLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pRandomA(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pRandomA(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get pRandomB(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pRandomB(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulPublicDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPublicDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pPublicData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pPublicData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
}

export interface CK_RC2_CBC_PARAMSValue extends StructureValue {
  get ulEffectiveBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulEffectiveBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get iv(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>;
  set iv(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>);
}

export interface CK_RC2_MAC_GENERAL_PARAMSValue extends StructureValue {
  get ulEffectiveBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulEffectiveBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulMacLength(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulMacLength(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_RC5_PARAMSValue extends StructureValue {
  get ulWordsize(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulWordsize(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulRounds(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulRounds(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_RC5_CBC_PARAMSValue extends StructureValue {
  get ulWordsize(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulWordsize(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulRounds(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulRounds(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pIv(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pIv(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulIvLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulIvLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_RC5_MAC_GENERAL_PARAMSValue extends StructureValue {
  get ulWordsize(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulWordsize(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulRounds(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulRounds(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulMacLength(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulMacLength(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_DES_CBC_ENCRYPT_DATA_PARAMSValue extends StructureValue {
  get iv(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>;
  set iv(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>);
  get pData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get length(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set length(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_AES_CBC_ENCRYPT_DATA_PARAMSValue extends StructureValue {
  get iv(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>;
  set iv(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>);
  get pData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get length(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set length(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_SKIPJACK_PRIVATE_WRAP_PARAMSValue extends StructureValue {
  get ulPasswordLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPasswordLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pPassword(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pPassword(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulPublicDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPublicDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pPublicData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pPublicData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulPAndGLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPAndGLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulQLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulQLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulRandomLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulRandomLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pRandomA(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pRandomA(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get pPrimeP(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pPrimeP(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get pBaseG(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pBaseG(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get pSubprimeQ(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pSubprimeQ(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
}

export interface CK_SKIPJACK_RELAYX_PARAMSValue extends StructureValue {
  get ulOldWrappedXLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulOldWrappedXLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pOldWrappedX(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pOldWrappedX(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulOldPasswordLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulOldPasswordLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pOldPassword(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pOldPassword(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulOldPublicDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulOldPublicDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pOldPublicData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pOldPublicData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulOldRandomLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulOldRandomLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pOldRandomA(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pOldRandomA(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulNewPasswordLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulNewPasswordLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pNewPassword(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pNewPassword(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulNewPublicDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulNewPublicDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pNewPublicData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pNewPublicData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulNewRandomLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulNewRandomLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pNewRandomA(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pNewRandomA(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
}

export interface CK_PBE_PARAMSValue extends StructureValue {
  get pInitVector(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pInitVector(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get pPassword(): FieldValue<CryptokiTypes["CK_UTF8CHAR_PTR"]>;
  set pPassword(value: FieldInput<CryptokiTypes["CK_UTF8CHAR_PTR"]>);
  get ulPasswordLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPasswordLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pSalt(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pSalt(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulSaltLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulSaltLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulIteration(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulIteration(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_KEY_WRAP_SET_OAEP_PARAMSValue extends StructureValue {
  get bBC(): FieldValue<CryptokiTypes["CK_BYTE"]>;
  set bBC(value: FieldInput<CryptokiTypes["CK_BYTE"]>);
  get pX(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pX(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulXLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulXLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_SSL3_RANDOM_DATAValue extends StructureValue {
  get pClientRandom(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pClientRandom(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulClientRandomLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulClientRandomLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pServerRandom(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pServerRandom(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulServerRandomLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulServerRandomLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_SSL3_MASTER_KEY_DERIVE_PARAMSValue extends StructureValue {
  get RandomInfo(): FieldValue<CryptokiTypes["CK_SSL3_RANDOM_DATA"]>;
  set RandomInfo(value: FieldInput<CryptokiTypes["CK_SSL3_RANDOM_DATA"]>);
  get pVersion(): FieldValue<CryptokiTypes["CK_VERSION_PTR"]>;
  set pVersion(value: FieldInput<CryptokiTypes["CK_VERSION_PTR"]>);
}

export interface CK_SSL3_KEY_MAT_OUTValue extends StructureValue {
  get hClientMacSecret(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set hClientMacSecret(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get hServerMacSecret(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set hServerMacSecret(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get hClientKey(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set hClientKey(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get hServerKey(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set hServerKey(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get pIVClient(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pIVClient(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get pIVServer(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pIVServer(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
}

export interface CK_SSL3_KEY_MAT_PARAMSValue extends StructureValue {
  get ulMacSizeInBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulMacSizeInBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulKeySizeInBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulKeySizeInBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulIVSizeInBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulIVSizeInBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get bIsExport(): FieldValue<CryptokiTypes["CK_BBOOL"]>;
  set bIsExport(value: FieldInput<CryptokiTypes["CK_BBOOL"]>);
  get RandomInfo(): FieldValue<CryptokiTypes["CK_SSL3_RANDOM_DATA"]>;
  set RandomInfo(value: FieldInput<CryptokiTypes["CK_SSL3_RANDOM_DATA"]>);
  get pReturnedKeyMaterial(): FieldValue<CryptokiTypes["CK_SSL3_KEY_MAT_OUT_PTR"]>;
  set pReturnedKeyMaterial(value: FieldInput<CryptokiTypes["CK_SSL3_KEY_MAT_OUT_PTR"]>);
}

export interface CK_TLS_PRF_PARAMSValue extends StructureValue {
  get pSeed(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pSeed(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulSeedLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulSeedLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pLabel(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pLabel(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulLabelLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulLabelLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pOutput(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pOutput(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get pulOutputLen(): FieldValue<CryptokiTypes["CK_ULONG_PTR"]>;
  set pulOutputLen(value: FieldInput<CryptokiTypes["CK_ULONG_PTR"]>);
}

export interface CK_WTLS_RANDOM_DATAValue extends StructureValue {
  get pClientRandom(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pClientRandom(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulClientRandomLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulClientRandomLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pServerRandom(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pServerRandom(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulServerRandomLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulServerRandomLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_WTLS_MASTER_KEY_DERIVE_PARAMSValue extends StructureValue {
  get DigestMechanism(): FieldValue<CryptokiTypes["CK_MECHANISM_TYPE"]>;
  set DigestMechanism(value: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>);
  get RandomInfo(): FieldValue<CryptokiTypes["CK_WTLS_RANDOM_DATA"]>;
  set RandomInfo(value: FieldInput<CryptokiTypes["CK_WTLS_RANDOM_DATA"]>);
  get pVersion(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pVersion(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
}

export interface CK_WTLS_PRF_PARAMSValue extends StructureValue {
  get DigestMechanism(): FieldValue<CryptokiTypes["CK_MECHANISM_TYPE"]>;
  set DigestMechanism(value: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>);
  get pSeed(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pSeed(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulSeedLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulSeedLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pLabel(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pLabel(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulLabelLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulLabelLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pOutput(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pOutput(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get pulOutputLen(): FieldValue<CryptokiTypes["CK_ULONG_PTR"]>;
  set pulOutputLen(value: FieldInput<CryptokiTypes["CK_ULONG_PTR"]>);
}

export interface CK_WTLS_KEY_MAT_OUTValue extends StructureValue {
  get hMacSecret(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set hMacSecret(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get hKey(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set hKey(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get pIV(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pIV(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
}

export interface CK_WTLS_KEY_MAT_PARAMSValue extends StructureValue {
  get DigestMechanism(): FieldValue<CryptokiTypes["CK_MECHANISM_TYPE"]>;
  set DigestMechanism(value: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>);
  get ulMacSizeInBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulMacSizeInBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulKeySizeInBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulKeySizeInBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulIVSizeInBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulIVSizeInBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulSequenceNumber(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulSequenceNumber(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get bIsExport(): FieldValue<CryptokiTypes["CK_BBOOL"]>;
  set bIsExport(value: FieldInput<CryptokiTypes["CK_BBOOL"]>);
  get RandomInfo(): FieldValue<CryptokiTypes["CK_WTLS_RANDOM_DATA"]>;
  set RandomInfo(value: FieldInput<CryptokiTypes["CK_WTLS_RANDOM_DATA"]>);
  get pReturnedKeyMaterial(): FieldValue<CryptokiTypes["CK_WTLS_KEY_MAT_OUT_PTR"]>;
  set pReturnedKeyMaterial(value: FieldInput<CryptokiTypes["CK_WTLS_KEY_MAT_OUT_PTR"]>);
}

export interface CK_CMS_SIG_PARAMSValue extends StructureValue {
  get certificateHandle(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set certificateHandle(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get pSigningMechanism(): FieldValue<CryptokiTypes["CK_MECHANISM_PTR"]>;
  set pSigningMechanism(value: FieldInput<CryptokiTypes["CK_MECHANISM_PTR"]>);
  get pDigestMechanism(): FieldValue<CryptokiTypes["CK_MECHANISM_PTR"]>;
  set pDigestMechanism(value: FieldInput<CryptokiTypes["CK_MECHANISM_PTR"]>);
  get pContentType(): FieldValue<CryptokiTypes["CK_UTF8CHAR_PTR"]>;
  set pContentType(value: FieldInput<CryptokiTypes["CK_UTF8CHAR_PTR"]>);
  get pRequestedAttributes(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pRequestedAttributes(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulRequestedAttributesLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulRequestedAttributesLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pRequiredAttributes(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pRequiredAttributes(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulRequiredAttributesLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulRequiredAttributesLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_KEY_DERIVATION_STRING_DATAValue extends StructureValue {
  get pData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_PKCS5_PBKD2_PARAMSValue extends StructureValue {
  get saltSource(): FieldValue<CryptokiTypes["CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE"]>;
  set saltSource(value: FieldInput<CryptokiTypes["CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE"]>);
  get pSaltSourceData(): FieldValue<CryptokiTypes["CK_VOID_PTR"]>;
  set pSaltSourceData(value: FieldInput<CryptokiTypes["CK_VOID_PTR"]>);
  get ulSaltSourceDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulSaltSourceDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get iterations(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set iterations(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get prf(): FieldValue<CryptokiTypes["CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE"]>;
  set prf(value: FieldInput<CryptokiTypes["CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE"]>);
  get pPrfData(): FieldValue<CryptokiTypes["CK_VOID_PTR"]>;
  set pPrfData(value: FieldInput<CryptokiTypes["CK_VOID_PTR"]>);
  get ulPrfDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPrfDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pPassword(): FieldValue<CryptokiTypes["CK_UTF8CHAR_PTR"]>;
  set pPassword(value: FieldInput<CryptokiTypes["CK_UTF8CHAR_PTR"]>);
  get ulPasswordLen(): FieldValue<CryptokiTypes["CK_ULONG_PTR"]>;
  set ulPasswordLen(value: FieldInput<CryptokiTypes["CK_ULONG_PTR"]>);
}

export interface CK_PKCS5_PBKD2_PARAMS2Value extends StructureValue {
  get saltSource(): FieldValue<CryptokiTypes["CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE"]>;
  set saltSource(value: FieldInput<CryptokiTypes["CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE"]>);
  get pSaltSourceData(): FieldValue<CryptokiTypes["CK_VOID_PTR"]>;
  set pSaltSourceData(value: FieldInput<CryptokiTypes["CK_VOID_PTR"]>);
  get ulSaltSourceDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulSaltSourceDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get iterations(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set iterations(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get prf(): FieldValue<CryptokiTypes["CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE"]>;
  set prf(value: FieldInput<CryptokiTypes["CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE"]>);
  get pPrfData(): FieldValue<CryptokiTypes["CK_VOID_PTR"]>;
  set pPrfData(value: FieldInput<CryptokiTypes["CK_VOID_PTR"]>);
  get ulPrfDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPrfDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pPassword(): FieldValue<CryptokiTypes["CK_UTF8CHAR_PTR"]>;
  set pPassword(value: FieldInput<CryptokiTypes["CK_UTF8CHAR_PTR"]>);
  get ulPasswordLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPasswordLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_OTP_PARAMValue extends StructureValue {
  get type(): FieldValue<CryptokiTypes["CK_OTP_PARAM_TYPE"]>;
  set type(value: FieldInput<CryptokiTypes["CK_OTP_PARAM_TYPE"]>);
  get pValue(): FieldValue<CryptokiTypes["CK_VOID_PTR"]>;
  set pValue(value: FieldInput<CryptokiTypes["CK_VOID_PTR"]>);
  get ulValueLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulValueLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_OTP_PARAMSValue extends StructureValue {
  get pParams(): FieldValue<CryptokiTypes["CK_OTP_PARAM_PTR"]>;
  set pParams(value: FieldInput<CryptokiTypes["CK_OTP_PARAM_PTR"]>);
  get ulCount(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulCount(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_OTP_SIGNATURE_INFOValue extends StructureValue {
  get pParams(): FieldValue<CryptokiTypes["CK_OTP_PARAM_PTR"]>;
  set pParams(value: FieldInput<CryptokiTypes["CK_OTP_PARAM_PTR"]>);
  get ulCount(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulCount(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_KIP_PARAMSValue extends StructureValue {
  get pMechanism(): FieldValue<CryptokiTypes["CK_MECHANISM_PTR"]>;
  set pMechanism(value: FieldInput<CryptokiTypes["CK_MECHANISM_PTR"]>);
  get hKey(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set hKey(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get pSeed(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pSeed(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulSeedLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulSeedLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_AES_CTR_PARAMSValue extends StructureValue {
  get ulCounterBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulCounterBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get cb(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>;
  set cb(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>);
}

export interface CK_GCM_PARAMSValue extends StructureValue {
  get pIv(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pIv(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulIvLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulIvLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulIvBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulIvBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pAAD(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pAAD(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulAADLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulAADLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulTagBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulTagBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_GCM_MESSAGE_PARAMSValue extends StructureValue {
  get pIv(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pIv(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulIvLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulIvLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulIvFixedBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulIvFixedBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ivGenerator(): FieldValue<CryptokiTypes["CK_GENERATOR_FUNCTION"]>;
  set ivGenerator(value: FieldInput<CryptokiTypes["CK_GENERATOR_FUNCTION"]>);
  get pTag(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pTag(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulTagBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulTagBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_GCM_WRAP_PARAMSValue extends StructureValue {
  get pIv(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pIv(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulIvLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulIvLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulIvFixedBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulIvFixedBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ivGenerator(): FieldValue<CryptokiTypes["CK_GENERATOR_FUNCTION"]>;
  set ivGenerator(value: FieldInput<CryptokiTypes["CK_GENERATOR_FUNCTION"]>);
  get pAAD(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pAAD(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulAADLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulAADLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulTagBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulTagBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_CCM_PARAMSValue extends StructureValue {
  get ulDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pNonce(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pNonce(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulNonceLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulNonceLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pAAD(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pAAD(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulAADLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulAADLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulMACLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulMACLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_CCM_MESSAGE_PARAMSValue extends StructureValue {
  get ulDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pNonce(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pNonce(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulNonceLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulNonceLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulNonceFixedBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulNonceFixedBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get nonceGenerator(): FieldValue<CryptokiTypes["CK_GENERATOR_FUNCTION"]>;
  set nonceGenerator(value: FieldInput<CryptokiTypes["CK_GENERATOR_FUNCTION"]>);
  get pMAC(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pMAC(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulMACLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulMACLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_CCM_WRAP_PARAMSValue extends StructureValue {
  get ulDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pNonce(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pNonce(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulNonceLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulNonceLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulNonceFixedBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulNonceFixedBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get nonceGenerator(): FieldValue<CryptokiTypes["CK_GENERATOR_FUNCTION"]>;
  set nonceGenerator(value: FieldInput<CryptokiTypes["CK_GENERATOR_FUNCTION"]>);
  get pAAD(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pAAD(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulAADLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulAADLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulMACLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulMACLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_AES_GCM_PARAMSValue extends StructureValue {
  get pIv(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pIv(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulIvLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulIvLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulIvBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulIvBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pAAD(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pAAD(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulAADLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulAADLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulTagBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulTagBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_AES_CCM_PARAMSValue extends StructureValue {
  get ulDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pNonce(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pNonce(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulNonceLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulNonceLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pAAD(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pAAD(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulAADLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulAADLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulMACLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulMACLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_CAMELLIA_CTR_PARAMSValue extends StructureValue {
  get ulCounterBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulCounterBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get cb(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>;
  set cb(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>);
}

export interface CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMSValue extends StructureValue {
  get iv(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>;
  set iv(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>);
  get pData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get length(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set length(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_ARIA_CBC_ENCRYPT_DATA_PARAMSValue extends StructureValue {
  get iv(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>;
  set iv(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>);
  get pData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get length(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set length(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_DSA_PARAMETER_GEN_PARAMValue extends StructureValue {
  get hash(): FieldValue<CryptokiTypes["CK_MECHANISM_TYPE"]>;
  set hash(value: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>);
  get pSeed(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pSeed(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulSeedLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulSeedLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulIndex(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulIndex(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_ECDH_AES_KEY_WRAP_PARAMSValue extends StructureValue {
  get ulAESKeyBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulAESKeyBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get kdf(): FieldValue<CryptokiTypes["CK_EC_KDF_TYPE"]>;
  set kdf(value: FieldInput<CryptokiTypes["CK_EC_KDF_TYPE"]>);
  get ulSharedDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulSharedDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pSharedData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pSharedData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
}

export interface CK_RSA_AES_KEY_WRAP_PARAMSValue extends StructureValue {
  get ulAESKeyBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulAESKeyBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pOAEPParams(): FieldValue<CryptokiTypes["CK_RSA_PKCS_OAEP_PARAMS_PTR"]>;
  set pOAEPParams(value: FieldInput<CryptokiTypes["CK_RSA_PKCS_OAEP_PARAMS_PTR"]>);
}

export interface CK_TLS12_MASTER_KEY_DERIVE_PARAMSValue extends StructureValue {
  get RandomInfo(): FieldValue<CryptokiTypes["CK_SSL3_RANDOM_DATA"]>;
  set RandomInfo(value: FieldInput<CryptokiTypes["CK_SSL3_RANDOM_DATA"]>);
  get pVersion(): FieldValue<CryptokiTypes["CK_VERSION_PTR"]>;
  set pVersion(value: FieldInput<CryptokiTypes["CK_VERSION_PTR"]>);
  get prfHashMechanism(): FieldValue<CryptokiTypes["CK_MECHANISM_TYPE"]>;
  set prfHashMechanism(value: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>);
}

export interface CK_TLS12_KEY_MAT_PARAMSValue extends StructureValue {
  get ulMacSizeInBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulMacSizeInBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulKeySizeInBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulKeySizeInBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulIVSizeInBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulIVSizeInBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get bIsExport(): FieldValue<CryptokiTypes["CK_BBOOL"]>;
  set bIsExport(value: FieldInput<CryptokiTypes["CK_BBOOL"]>);
  get RandomInfo(): FieldValue<CryptokiTypes["CK_SSL3_RANDOM_DATA"]>;
  set RandomInfo(value: FieldInput<CryptokiTypes["CK_SSL3_RANDOM_DATA"]>);
  get pReturnedKeyMaterial(): FieldValue<CryptokiTypes["CK_SSL3_KEY_MAT_OUT_PTR"]>;
  set pReturnedKeyMaterial(value: FieldInput<CryptokiTypes["CK_SSL3_KEY_MAT_OUT_PTR"]>);
  get prfHashMechanism(): FieldValue<CryptokiTypes["CK_MECHANISM_TYPE"]>;
  set prfHashMechanism(value: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>);
}

export interface CK_TLS_KDF_PARAMSValue extends StructureValue {
  get prfMechanism(): FieldValue<CryptokiTypes["CK_MECHANISM_TYPE"]>;
  set prfMechanism(value: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>);
  get pLabel(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pLabel(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulLabelLength(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulLabelLength(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get RandomInfo(): FieldValue<CryptokiTypes["CK_SSL3_RANDOM_DATA"]>;
  set RandomInfo(value: FieldInput<CryptokiTypes["CK_SSL3_RANDOM_DATA"]>);
  get pContextData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pContextData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulContextDataLength(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulContextDataLength(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_TLS_MAC_PARAMSValue extends StructureValue {
  get prfHashMechanism(): FieldValue<CryptokiTypes["CK_MECHANISM_TYPE"]>;
  set prfHashMechanism(value: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>);
  get ulMacLength(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulMacLength(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get ulServerOrClient(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulServerOrClient(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMSValue extends StructureValue {
  get prfHashMechanism(): FieldValue<CryptokiTypes["CK_MECHANISM_TYPE"]>;
  set prfHashMechanism(value: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>);
  get pSessionHash(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pSessionHash(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulSessionHashLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulSessionHashLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pVersion(): FieldValue<CryptokiTypes["CK_VERSION_PTR"]>;
  set pVersion(value: FieldInput<CryptokiTypes["CK_VERSION_PTR"]>);
}

export interface CK_GOSTR3410_DERIVE_PARAMSValue extends StructureValue {
  get kdf(): FieldValue<CryptokiTypes["CK_EC_KDF_TYPE"]>;
  set kdf(value: FieldInput<CryptokiTypes["CK_EC_KDF_TYPE"]>);
  get pPublicData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pPublicData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulPublicDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulPublicDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pUKM(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pUKM(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulUKMLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulUKMLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_GOSTR3410_KEY_WRAP_PARAMSValue extends StructureValue {
  get pWrapOID(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pWrapOID(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulWrapOIDLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulWrapOIDLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pUKM(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pUKM(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulUKMLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulUKMLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get hKey(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set hKey(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
}

export interface CK_SEED_CBC_ENCRYPT_DATA_PARAMSValue extends StructureValue {
  get iv(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>;
  set iv(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_BYTE"]>>);
  get pData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get length(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set length(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_PRF_DATA_PARAMValue extends StructureValue {
  get type(): FieldValue<CryptokiTypes["CK_PRF_DATA_TYPE"]>;
  set type(value: FieldInput<CryptokiTypes["CK_PRF_DATA_TYPE"]>);
  get pValue(): FieldValue<CryptokiTypes["CK_VOID_PTR"]>;
  set pValue(value: FieldInput<CryptokiTypes["CK_VOID_PTR"]>);
  get ulValueLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulValueLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_SP800_108_COUNTER_FORMATValue extends StructureValue {
  get bLittleEndian(): FieldValue<CryptokiTypes["CK_BBOOL"]>;
  set bLittleEndian(value: FieldInput<CryptokiTypes["CK_BBOOL"]>);
  get ulWidthInBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulWidthInBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_SP800_108_DKM_LENGTH_FORMATValue extends StructureValue {
  get dkmLengthMethod(): FieldValue<CryptokiTypes["CK_SP800_108_DKM_LENGTH_METHOD"]>;
  set dkmLengthMethod(value: FieldInput<CryptokiTypes["CK_SP800_108_DKM_LENGTH_METHOD"]>);
  get bLittleEndian(): FieldValue<CryptokiTypes["CK_BBOOL"]>;
  set bLittleEndian(value: FieldInput<CryptokiTypes["CK_BBOOL"]>);
  get ulWidthInBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulWidthInBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_DERIVED_KEYValue extends StructureValue {
  get pTemplate(): FieldValue<CryptokiTypes["CK_ATTRIBUTE_PTR"]>;
  set pTemplate(value: FieldInput<CryptokiTypes["CK_ATTRIBUTE_PTR"]>);
  get ulAttributeCount(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulAttributeCount(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get phKey(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE_PTR"]>;
  set phKey(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE_PTR"]>);
}

export interface CK_SP800_108_KDF_PARAMSValue extends StructureValue {
  get prfType(): FieldValue<CryptokiTypes["CK_SP800_108_PRF_TYPE"]>;
  set prfType(value: FieldInput<CryptokiTypes["CK_SP800_108_PRF_TYPE"]>);
  get ulNumberOfDataParams(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulNumberOfDataParams(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pDataParams(): FieldValue<CryptokiTypes["CK_PRF_DATA_PARAM_PTR"]>;
  set pDataParams(value: FieldInput<CryptokiTypes["CK_PRF_DATA_PARAM_PTR"]>);
  get ulAdditionalDerivedKeys(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulAdditionalDerivedKeys(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pAdditionalDerivedKeys(): FieldValue<CryptokiTypes["CK_DERIVED_KEY_PTR"]>;
  set pAdditionalDerivedKeys(value: FieldInput<CryptokiTypes["CK_DERIVED_KEY_PTR"]>);
}

export interface CK_SP800_108_FEEDBACK_KDF_PARAMSValue extends StructureValue {
  get prfType(): FieldValue<CryptokiTypes["CK_SP800_108_PRF_TYPE"]>;
  set prfType(value: FieldInput<CryptokiTypes["CK_SP800_108_PRF_TYPE"]>);
  get ulNumberOfDataParams(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulNumberOfDataParams(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pDataParams(): FieldValue<CryptokiTypes["CK_PRF_DATA_PARAM_PTR"]>;
  set pDataParams(value: FieldInput<CryptokiTypes["CK_PRF_DATA_PARAM_PTR"]>);
  get ulIVLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulIVLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pIV(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pIV(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulAdditionalDerivedKeys(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulAdditionalDerivedKeys(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pAdditionalDerivedKeys(): FieldValue<CryptokiTypes["CK_DERIVED_KEY_PTR"]>;
  set pAdditionalDerivedKeys(value: FieldInput<CryptokiTypes["CK_DERIVED_KEY_PTR"]>);
}

export interface CK_EDDSA_PARAMSValue extends StructureValue {
  get phFlag(): FieldValue<CryptokiTypes["CK_BBOOL"]>;
  set phFlag(value: FieldInput<CryptokiTypes["CK_BBOOL"]>);
  get ulContextDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulContextDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pContextData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pContextData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
}

export interface CK_CHACHA20_PARAMSValue extends StructureValue {
  get pBlockCounter(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pBlockCounter(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get blockCounterBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set blockCounterBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pNonce(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pNonce(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulNonceBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulNonceBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_SALSA20_PARAMSValue extends StructureValue {
  get pBlockCounter(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pBlockCounter(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get pNonce(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pNonce(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulNonceBits(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulNonceBits(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_SALSA20_CHACHA20_POLY1305_PARAMSValue extends StructureValue {
  get pNonce(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pNonce(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulNonceLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulNonceLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pAAD(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pAAD(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulAADLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulAADLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMSValue extends StructureValue {
  get pNonce(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pNonce(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulNonceLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulNonceLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pTag(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pTag(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
}

export interface CK_X3DH_INITIATE_PARAMSValue extends StructureValue {
  get kdf(): FieldValue<CryptokiTypes["CK_X3DH_KDF_TYPE"]>;
  set kdf(value: FieldInput<CryptokiTypes["CK_X3DH_KDF_TYPE"]>);
  get pPeer_identity(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set pPeer_identity(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get pPeer_prekey(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set pPeer_prekey(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get pPrekey_signature(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pPrekey_signature(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get pOnetime_key(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pOnetime_key(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get pOwn_identity(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set pOwn_identity(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get pOwn_ephemeral(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set pOwn_ephemeral(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
}

export interface CK_X3DH_RESPOND_PARAMSValue extends StructureValue {
  get kdf(): FieldValue<CryptokiTypes["CK_X3DH_KDF_TYPE"]>;
  set kdf(value: FieldInput<CryptokiTypes["CK_X3DH_KDF_TYPE"]>);
  get pIdentity_id(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pIdentity_id(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get pPrekey_id(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pPrekey_id(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get pOnetime_id(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pOnetime_id(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get pInitiator_identity(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set pInitiator_identity(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get pInitiator_ephemeral(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pInitiator_ephemeral(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
}

export interface CK_X2RATCHET_INITIALIZE_PARAMSValue extends StructureValue {
  get sk(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set sk(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get peer_public_prekey(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set peer_public_prekey(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get peer_public_identity(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set peer_public_identity(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get own_public_identity(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set own_public_identity(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get bEncryptedHeader(): FieldValue<CryptokiTypes["CK_BBOOL"]>;
  set bEncryptedHeader(value: FieldInput<CryptokiTypes["CK_BBOOL"]>);
  get eCurve(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set eCurve(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get aeadMechanism(): FieldValue<CryptokiTypes["CK_MECHANISM_TYPE"]>;
  set aeadMechanism(value: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>);
  get kdfMechanism(): FieldValue<CryptokiTypes["CK_X2RATCHET_KDF_TYPE"]>;
  set kdfMechanism(value: FieldInput<CryptokiTypes["CK_X2RATCHET_KDF_TYPE"]>);
}

export interface CK_X2RATCHET_RESPOND_PARAMSValue extends StructureValue {
  get sk(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set sk(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get own_prekey(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set own_prekey(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get initiator_identity(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set initiator_identity(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get own_public_identity(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set own_public_identity(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get bEncryptedHeader(): FieldValue<CryptokiTypes["CK_BBOOL"]>;
  set bEncryptedHeader(value: FieldInput<CryptokiTypes["CK_BBOOL"]>);
  get eCurve(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set eCurve(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get aeadMechanism(): FieldValue<CryptokiTypes["CK_MECHANISM_TYPE"]>;
  set aeadMechanism(value: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>);
  get kdfMechanism(): FieldValue<CryptokiTypes["CK_X2RATCHET_KDF_TYPE"]>;
  set kdfMechanism(value: FieldInput<CryptokiTypes["CK_X2RATCHET_KDF_TYPE"]>);
}

export interface CK_XEDDSA_PARAMSValue extends StructureValue {
  get hash(): FieldValue<CryptokiTypes["CK_XEDDSA_HASH_TYPE"]>;
  set hash(value: FieldInput<CryptokiTypes["CK_XEDDSA_HASH_TYPE"]>);
}

export interface CK_HKDF_PARAMSValue extends StructureValue {
  get bExtract(): FieldValue<CryptokiTypes["CK_BBOOL"]>;
  set bExtract(value: FieldInput<CryptokiTypes["CK_BBOOL"]>);
  get bExpand(): FieldValue<CryptokiTypes["CK_BBOOL"]>;
  set bExpand(value: FieldInput<CryptokiTypes["CK_BBOOL"]>);
  get prfHashMechanism(): FieldValue<CryptokiTypes["CK_MECHANISM_TYPE"]>;
  set prfHashMechanism(value: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>);
  get ulSaltType(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulSaltType(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pSalt(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pSalt(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulSaltLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulSaltLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get hSaltKey(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set hSaltKey(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get pInfo(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pInfo(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulInfoLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulInfoLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface specifiedParamsValue extends StructureValue {
  get levels(): FieldValue<CryptokiTypes["CK_HSS_LEVELS"]>;
  set levels(value: FieldInput<CryptokiTypes["CK_HSS_LEVELS"]>);
  get lm_type(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_LMS_TYPE"]>>;
  set lm_type(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_LMS_TYPE"]>>);
  get lm_ots_type(): FieldValue<ctypes.ArrayTypeDef<CryptokiTypes["CK_LMOTS_TYPE"]>>;
  set lm_ots_type(value: FieldInput<ctypes.ArrayTypeDef<CryptokiTypes["CK_LMOTS_TYPE"]>>);
}

export interface CK_IKE2_PRF_PLUS_DERIVE_PARAMSValue extends StructureValue {
  get prfMechanism(): FieldValue<CryptokiTypes["CK_MECHANISM_TYPE"]>;
  set prfMechanism(value: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>);
  get bHasSeedKey(): FieldValue<CryptokiTypes["CK_BBOOL"]>;
  set bHasSeedKey(value: FieldInput<CryptokiTypes["CK_BBOOL"]>);
  get hSeedKey(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set hSeedKey(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get pSeedData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pSeedData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulSeedDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulSeedDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_IKE_PRF_DERIVE_PARAMSValue extends StructureValue {
  get prfMechanism(): FieldValue<CryptokiTypes["CK_MECHANISM_TYPE"]>;
  set prfMechanism(value: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>);
  get bDataAsKey(): FieldValue<CryptokiTypes["CK_BBOOL"]>;
  set bDataAsKey(value: FieldInput<CryptokiTypes["CK_BBOOL"]>);
  get bRekey(): FieldValue<CryptokiTypes["CK_BBOOL"]>;
  set bRekey(value: FieldInput<CryptokiTypes["CK_BBOOL"]>);
  get pNi(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pNi(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulNiLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulNiLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pNr(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pNr(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulNrLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulNrLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get hNewKey(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set hNewKey(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
}

export interface CK_IKE1_PRF_DERIVE_PARAMSValue extends StructureValue {
  get prfMechanism(): FieldValue<CryptokiTypes["CK_MECHANISM_TYPE"]>;
  set prfMechanism(value: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>);
  get bHasPrevKey(): FieldValue<CryptokiTypes["CK_BBOOL"]>;
  set bHasPrevKey(value: FieldInput<CryptokiTypes["CK_BBOOL"]>);
  get hKeygxy(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set hKeygxy(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get hPrevKey(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set hPrevKey(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get pCKYi(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pCKYi(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulCKYiLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulCKYiLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pCKYr(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pCKYr(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulCKYrLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulCKYrLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get keyNumber(): FieldValue<CryptokiTypes["CK_BYTE"]>;
  set keyNumber(value: FieldInput<CryptokiTypes["CK_BYTE"]>);
}

export interface CK_IKE1_EXTENDED_DERIVE_PARAMSValue extends StructureValue {
  get prfMechanism(): FieldValue<CryptokiTypes["CK_MECHANISM_TYPE"]>;
  set prfMechanism(value: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>);
  get bHasKeygxy(): FieldValue<CryptokiTypes["CK_BBOOL"]>;
  set bHasKeygxy(value: FieldInput<CryptokiTypes["CK_BBOOL"]>);
  get hKeygxy(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set hKeygxy(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get pExtraData(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pExtraData(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulExtraDataLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulExtraDataLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_ASYNC_DATAValue extends StructureValue {
  get ulVersion(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulVersion(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get pValue(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pValue(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulValue(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulValue(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get hObject(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set hObject(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
  get hAdditionalObject(): FieldValue<CryptokiTypes["CK_OBJECT_HANDLE"]>;
  set hAdditionalObject(value: FieldInput<CryptokiTypes["CK_OBJECT_HANDLE"]>);
}

export interface CK_SIGN_ADDITIONAL_CONTEXTValue extends StructureValue {
  get hedgeVariant(): FieldValue<CryptokiTypes["CK_HEDGE_TYPE"]>;
  set hedgeVariant(value: FieldInput<CryptokiTypes["CK_HEDGE_TYPE"]>);
  get pContext(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pContext(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulContextLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulContextLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
}

export interface CK_HASH_SIGN_ADDITIONAL_CONTEXTValue extends StructureValue {
  get hedgeVariant(): FieldValue<CryptokiTypes["CK_HEDGE_TYPE"]>;
  set hedgeVariant(value: FieldInput<CryptokiTypes["CK_HEDGE_TYPE"]>);
  get pContext(): FieldValue<CryptokiTypes["CK_BYTE_PTR"]>;
  set pContext(value: FieldInput<CryptokiTypes["CK_BYTE_PTR"]>);
  get ulContextLen(): FieldValue<CryptokiTypes["CK_ULONG"]>;
  set ulContextLen(value: FieldInput<CryptokiTypes["CK_ULONG"]>);
  get hash(): FieldValue<CryptokiTypes["CK_MECHANISM_TYPE"]>;
  set hash(value: FieldInput<CryptokiTypes["CK_MECHANISM_TYPE"]>);
}

export interface CK_FUNCTION_LISTValue extends StructureValue {
  get version(): FieldValue<CryptokiTypes["CK_VERSION"]>;
  set version(value: FieldInput<CryptokiTypes["CK_VERSION"]>);
  get C_Initialize(): FieldValue<CryptokiTypes["CK_C_Initialize"]>;
  set C_Initialize(value: FieldInput<CryptokiTypes["CK_C_Initialize"]>);
  get C_Finalize(): FieldValue<CryptokiTypes["CK_C_Finalize"]>;
  set C_Finalize(value: FieldInput<CryptokiTypes["CK_C_Finalize"]>);
  get C_GetInfo(): FieldValue<CryptokiTypes["CK_C_GetInfo"]>;
  set C_GetInfo(value: FieldInput<CryptokiTypes["CK_C_GetInfo"]>);
  get C_GetFunctionList(): FieldValue<CryptokiTypes["CK_C_GetFunctionList"]>;
  set C_GetFunctionList(value: FieldInput<CryptokiTypes["CK_C_GetFunctionList"]>);
  get C_GetSlotList(): FieldValue<CryptokiTypes["CK_C_GetSlotList"]>;
  set C_GetSlotList(value: FieldInput<CryptokiTypes["CK_C_GetSlotList"]>);
  get C_GetSlotInfo(): FieldValue<CryptokiTypes["CK_C_GetSlotInfo"]>;
  set C_GetSlotInfo(value: FieldInput<CryptokiTypes["CK_C_GetSlotInfo"]>);
  get C_GetTokenInfo(): FieldValue<CryptokiTypes["CK_C_GetTokenInfo"]>;
  set C_GetTokenInfo(value: FieldInput<CryptokiTypes["CK_C_GetTokenInfo"]>);
  get C_GetMechanismList(): FieldValue<CryptokiTypes["CK_C_GetMechanismList"]>;
  set C_GetMechanismList(value: FieldInput<CryptokiTypes["CK_C_GetMechanismList"]>);
  get C_GetMechanismInfo(): FieldValue<CryptokiTypes["CK_C_GetMechanismInfo"]>;
  set C_GetMechanismInfo(value: FieldInput<CryptokiTypes["CK_C_GetMechanismInfo"]>);
  get C_InitToken(): FieldValue<CryptokiTypes["CK_C_InitToken"]>;
  set C_InitToken(value: FieldInput<CryptokiTypes["CK_C_InitToken"]>);
  get C_InitPIN(): FieldValue<CryptokiTypes["CK_C_InitPIN"]>;
  set C_InitPIN(value: FieldInput<CryptokiTypes["CK_C_InitPIN"]>);
  get C_SetPIN(): FieldValue<CryptokiTypes["CK_C_SetPIN"]>;
  set C_SetPIN(value: FieldInput<CryptokiTypes["CK_C_SetPIN"]>);
  get C_OpenSession(): FieldValue<CryptokiTypes["CK_C_OpenSession"]>;
  set C_OpenSession(value: FieldInput<CryptokiTypes["CK_C_OpenSession"]>);
  get C_CloseSession(): FieldValue<CryptokiTypes["CK_C_CloseSession"]>;
  set C_CloseSession(value: FieldInput<CryptokiTypes["CK_C_CloseSession"]>);
  get C_CloseAllSessions(): FieldValue<CryptokiTypes["CK_C_CloseAllSessions"]>;
  set C_CloseAllSessions(value: FieldInput<CryptokiTypes["CK_C_CloseAllSessions"]>);
  get C_GetSessionInfo(): FieldValue<CryptokiTypes["CK_C_GetSessionInfo"]>;
  set C_GetSessionInfo(value: FieldInput<CryptokiTypes["CK_C_GetSessionInfo"]>);
  get C_GetOperationState(): FieldValue<CryptokiTypes["CK_C_GetOperationState"]>;
  set C_GetOperationState(value: FieldInput<CryptokiTypes["CK_C_GetOperationState"]>);
  get C_SetOperationState(): FieldValue<CryptokiTypes["CK_C_SetOperationState"]>;
  set C_SetOperationState(value: FieldInput<CryptokiTypes["CK_C_SetOperationState"]>);
  get C_Login(): FieldValue<CryptokiTypes["CK_C_Login"]>;
  set C_Login(value: FieldInput<CryptokiTypes["CK_C_Login"]>);
  get C_Logout(): FieldValue<CryptokiTypes["CK_C_Logout"]>;
  set C_Logout(value: FieldInput<CryptokiTypes["CK_C_Logout"]>);
  get C_CreateObject(): FieldValue<CryptokiTypes["CK_C_CreateObject"]>;
  set C_CreateObject(value: FieldInput<CryptokiTypes["CK_C_CreateObject"]>);
  get C_CopyObject(): FieldValue<CryptokiTypes["CK_C_CopyObject"]>;
  set C_CopyObject(value: FieldInput<CryptokiTypes["CK_C_CopyObject"]>);
  get C_DestroyObject(): FieldValue<CryptokiTypes["CK_C_DestroyObject"]>;
  set C_DestroyObject(value: FieldInput<CryptokiTypes["CK_C_DestroyObject"]>);
  get C_GetObjectSize(): FieldValue<CryptokiTypes["CK_C_GetObjectSize"]>;
  set C_GetObjectSize(value: FieldInput<CryptokiTypes["CK_C_GetObjectSize"]>);
  get C_GetAttributeValue(): FieldValue<CryptokiTypes["CK_C_GetAttributeValue"]>;
  set C_GetAttributeValue(value: FieldInput<CryptokiTypes["CK_C_GetAttributeValue"]>);
  get C_SetAttributeValue(): FieldValue<CryptokiTypes["CK_C_SetAttributeValue"]>;
  set C_SetAttributeValue(value: FieldInput<CryptokiTypes["CK_C_SetAttributeValue"]>);
  get C_FindObjectsInit(): FieldValue<CryptokiTypes["CK_C_FindObjectsInit"]>;
  set C_FindObjectsInit(value: FieldInput<CryptokiTypes["CK_C_FindObjectsInit"]>);
  get C_FindObjects(): FieldValue<CryptokiTypes["CK_C_FindObjects"]>;
  set C_FindObjects(value: FieldInput<CryptokiTypes["CK_C_FindObjects"]>);
  get C_FindObjectsFinal(): FieldValue<CryptokiTypes["CK_C_FindObjectsFinal"]>;
  set C_FindObjectsFinal(value: FieldInput<CryptokiTypes["CK_C_FindObjectsFinal"]>);
  get C_EncryptInit(): FieldValue<CryptokiTypes["CK_C_EncryptInit"]>;
  set C_EncryptInit(value: FieldInput<CryptokiTypes["CK_C_EncryptInit"]>);
  get C_Encrypt(): FieldValue<CryptokiTypes["CK_C_Encrypt"]>;
  set C_Encrypt(value: FieldInput<CryptokiTypes["CK_C_Encrypt"]>);
  get C_EncryptUpdate(): FieldValue<CryptokiTypes["CK_C_EncryptUpdate"]>;
  set C_EncryptUpdate(value: FieldInput<CryptokiTypes["CK_C_EncryptUpdate"]>);
  get C_EncryptFinal(): FieldValue<CryptokiTypes["CK_C_EncryptFinal"]>;
  set C_EncryptFinal(value: FieldInput<CryptokiTypes["CK_C_EncryptFinal"]>);
  get C_DecryptInit(): FieldValue<CryptokiTypes["CK_C_DecryptInit"]>;
  set C_DecryptInit(value: FieldInput<CryptokiTypes["CK_C_DecryptInit"]>);
  get C_Decrypt(): FieldValue<CryptokiTypes["CK_C_Decrypt"]>;
  set C_Decrypt(value: FieldInput<CryptokiTypes["CK_C_Decrypt"]>);
  get C_DecryptUpdate(): FieldValue<CryptokiTypes["CK_C_DecryptUpdate"]>;
  set C_DecryptUpdate(value: FieldInput<CryptokiTypes["CK_C_DecryptUpdate"]>);
  get C_DecryptFinal(): FieldValue<CryptokiTypes["CK_C_DecryptFinal"]>;
  set C_DecryptFinal(value: FieldInput<CryptokiTypes["CK_C_DecryptFinal"]>);
  get C_DigestInit(): FieldValue<CryptokiTypes["CK_C_DigestInit"]>;
  set C_DigestInit(value: FieldInput<CryptokiTypes["CK_C_DigestInit"]>);
  get C_Digest(): FieldValue<CryptokiTypes["CK_C_Digest"]>;
  set C_Digest(value: FieldInput<CryptokiTypes["CK_C_Digest"]>);
  get C_DigestUpdate(): FieldValue<CryptokiTypes["CK_C_DigestUpdate"]>;
  set C_DigestUpdate(value: FieldInput<CryptokiTypes["CK_C_DigestUpdate"]>);
  get C_DigestKey(): FieldValue<CryptokiTypes["CK_C_DigestKey"]>;
  set C_DigestKey(value: FieldInput<CryptokiTypes["CK_C_DigestKey"]>);
  get C_DigestFinal(): FieldValue<CryptokiTypes["CK_C_DigestFinal"]>;
  set C_DigestFinal(value: FieldInput<CryptokiTypes["CK_C_DigestFinal"]>);
  get C_SignInit(): FieldValue<CryptokiTypes["CK_C_SignInit"]>;
  set C_SignInit(value: FieldInput<CryptokiTypes["CK_C_SignInit"]>);
  get C_Sign(): FieldValue<CryptokiTypes["CK_C_Sign"]>;
  set C_Sign(value: FieldInput<CryptokiTypes["CK_C_Sign"]>);
  get C_SignUpdate(): FieldValue<CryptokiTypes["CK_C_SignUpdate"]>;
  set C_SignUpdate(value: FieldInput<CryptokiTypes["CK_C_SignUpdate"]>);
  get C_SignFinal(): FieldValue<CryptokiTypes["CK_C_SignFinal"]>;
  set C_SignFinal(value: FieldInput<CryptokiTypes["CK_C_SignFinal"]>);
  get C_SignRecoverInit(): FieldValue<CryptokiTypes["CK_C_SignRecoverInit"]>;
  set C_SignRecoverInit(value: FieldInput<CryptokiTypes["CK_C_SignRecoverInit"]>);
  get C_SignRecover(): FieldValue<CryptokiTypes["CK_C_SignRecover"]>;
  set C_SignRecover(value: FieldInput<CryptokiTypes["CK_C_SignRecover"]>);
  get C_VerifyInit(): FieldValue<CryptokiTypes["CK_C_VerifyInit"]>;
  set C_VerifyInit(value: FieldInput<CryptokiTypes["CK_C_VerifyInit"]>);
  get C_Verify(): FieldValue<CryptokiTypes["CK_C_Verify"]>;
  set C_Verify(value: FieldInput<CryptokiTypes["CK_C_Verify"]>);
  get C_VerifyUpdate(): FieldValue<CryptokiTypes["CK_C_VerifyUpdate"]>;
  set C_VerifyUpdate(value: FieldInput<CryptokiTypes["CK_C_VerifyUpdate"]>);
  get C_VerifyFinal(): FieldValue<CryptokiTypes["CK_C_VerifyFinal"]>;
  set C_VerifyFinal(value: FieldInput<CryptokiTypes["CK_C_VerifyFinal"]>);
  get C_VerifyRecoverInit(): FieldValue<CryptokiTypes["CK_C_VerifyRecoverInit"]>;
  set C_VerifyRecoverInit(value: FieldInput<CryptokiTypes["CK_C_VerifyRecoverInit"]>);
  get C_VerifyRecover(): FieldValue<CryptokiTypes["CK_C_VerifyRecover"]>;
  set C_VerifyRecover(value: FieldInput<CryptokiTypes["CK_C_VerifyRecover"]>);
  get C_DigestEncryptUpdate(): FieldValue<CryptokiTypes["CK_C_DigestEncryptUpdate"]>;
  set C_DigestEncryptUpdate(value: FieldInput<CryptokiTypes["CK_C_DigestEncryptUpdate"]>);
  get C_DecryptDigestUpdate(): FieldValue<CryptokiTypes["CK_C_DecryptDigestUpdate"]>;
  set C_DecryptDigestUpdate(value: FieldInput<CryptokiTypes["CK_C_DecryptDigestUpdate"]>);
  get C_SignEncryptUpdate(): FieldValue<CryptokiTypes["CK_C_SignEncryptUpdate"]>;
  set C_SignEncryptUpdate(value: FieldInput<CryptokiTypes["CK_C_SignEncryptUpdate"]>);
  get C_DecryptVerifyUpdate(): FieldValue<CryptokiTypes["CK_C_DecryptVerifyUpdate"]>;
  set C_DecryptVerifyUpdate(value: FieldInput<CryptokiTypes["CK_C_DecryptVerifyUpdate"]>);
  get C_GenerateKey(): FieldValue<CryptokiTypes["CK_C_GenerateKey"]>;
  set C_GenerateKey(value: FieldInput<CryptokiTypes["CK_C_GenerateKey"]>);
  get C_GenerateKeyPair(): FieldValue<CryptokiTypes["CK_C_GenerateKeyPair"]>;
  set C_GenerateKeyPair(value: FieldInput<CryptokiTypes["CK_C_GenerateKeyPair"]>);
  get C_WrapKey(): FieldValue<CryptokiTypes["CK_C_WrapKey"]>;
  set C_WrapKey(value: FieldInput<CryptokiTypes["CK_C_WrapKey"]>);
  get C_UnwrapKey(): FieldValue<CryptokiTypes["CK_C_UnwrapKey"]>;
  set C_UnwrapKey(value: FieldInput<CryptokiTypes["CK_C_UnwrapKey"]>);
  get C_DeriveKey(): FieldValue<CryptokiTypes["CK_C_DeriveKey"]>;
  set C_DeriveKey(value: FieldInput<CryptokiTypes["CK_C_DeriveKey"]>);
  get C_SeedRandom(): FieldValue<CryptokiTypes["CK_C_SeedRandom"]>;
  set C_SeedRandom(value: FieldInput<CryptokiTypes["CK_C_SeedRandom"]>);
  get C_GenerateRandom(): FieldValue<CryptokiTypes["CK_C_GenerateRandom"]>;
  set C_GenerateRandom(value: FieldInput<CryptokiTypes["CK_C_GenerateRandom"]>);
  get C_GetFunctionStatus(): FieldValue<CryptokiTypes["CK_C_GetFunctionStatus"]>;
  set C_GetFunctionStatus(value: FieldInput<CryptokiTypes["CK_C_GetFunctionStatus"]>);
  get C_CancelFunction(): FieldValue<CryptokiTypes["CK_C_CancelFunction"]>;
  set C_CancelFunction(value: FieldInput<CryptokiTypes["CK_C_CancelFunction"]>);
  get C_WaitForSlotEvent(): FieldValue<CryptokiTypes["CK_C_WaitForSlotEvent"]>;
  set C_WaitForSlotEvent(value: FieldInput<CryptokiTypes["CK_C_WaitForSlotEvent"]>);
}

export interface CK_FUNCTION_LIST_3_0Value extends StructureValue {
  get version(): FieldValue<CryptokiTypes["CK_VERSION"]>;
  set version(value: FieldInput<CryptokiTypes["CK_VERSION"]>);
  get C_Initialize(): FieldValue<CryptokiTypes["CK_C_Initialize"]>;
  set C_Initialize(value: FieldInput<CryptokiTypes["CK_C_Initialize"]>);
  get C_Finalize(): FieldValue<CryptokiTypes["CK_C_Finalize"]>;
  set C_Finalize(value: FieldInput<CryptokiTypes["CK_C_Finalize"]>);
  get C_GetInfo(): FieldValue<CryptokiTypes["CK_C_GetInfo"]>;
  set C_GetInfo(value: FieldInput<CryptokiTypes["CK_C_GetInfo"]>);
  get C_GetFunctionList(): FieldValue<CryptokiTypes["CK_C_GetFunctionList"]>;
  set C_GetFunctionList(value: FieldInput<CryptokiTypes["CK_C_GetFunctionList"]>);
  get C_GetSlotList(): FieldValue<CryptokiTypes["CK_C_GetSlotList"]>;
  set C_GetSlotList(value: FieldInput<CryptokiTypes["CK_C_GetSlotList"]>);
  get C_GetSlotInfo(): FieldValue<CryptokiTypes["CK_C_GetSlotInfo"]>;
  set C_GetSlotInfo(value: FieldInput<CryptokiTypes["CK_C_GetSlotInfo"]>);
  get C_GetTokenInfo(): FieldValue<CryptokiTypes["CK_C_GetTokenInfo"]>;
  set C_GetTokenInfo(value: FieldInput<CryptokiTypes["CK_C_GetTokenInfo"]>);
  get C_GetMechanismList(): FieldValue<CryptokiTypes["CK_C_GetMechanismList"]>;
  set C_GetMechanismList(value: FieldInput<CryptokiTypes["CK_C_GetMechanismList"]>);
  get C_GetMechanismInfo(): FieldValue<CryptokiTypes["CK_C_GetMechanismInfo"]>;
  set C_GetMechanismInfo(value: FieldInput<CryptokiTypes["CK_C_GetMechanismInfo"]>);
  get C_InitToken(): FieldValue<CryptokiTypes["CK_C_InitToken"]>;
  set C_InitToken(value: FieldInput<CryptokiTypes["CK_C_InitToken"]>);
  get C_InitPIN(): FieldValue<CryptokiTypes["CK_C_InitPIN"]>;
  set C_InitPIN(value: FieldInput<CryptokiTypes["CK_C_InitPIN"]>);
  get C_SetPIN(): FieldValue<CryptokiTypes["CK_C_SetPIN"]>;
  set C_SetPIN(value: FieldInput<CryptokiTypes["CK_C_SetPIN"]>);
  get C_OpenSession(): FieldValue<CryptokiTypes["CK_C_OpenSession"]>;
  set C_OpenSession(value: FieldInput<CryptokiTypes["CK_C_OpenSession"]>);
  get C_CloseSession(): FieldValue<CryptokiTypes["CK_C_CloseSession"]>;
  set C_CloseSession(value: FieldInput<CryptokiTypes["CK_C_CloseSession"]>);
  get C_CloseAllSessions(): FieldValue<CryptokiTypes["CK_C_CloseAllSessions"]>;
  set C_CloseAllSessions(value: FieldInput<CryptokiTypes["CK_C_CloseAllSessions"]>);
  get C_GetSessionInfo(): FieldValue<CryptokiTypes["CK_C_GetSessionInfo"]>;
  set C_GetSessionInfo(value: FieldInput<CryptokiTypes["CK_C_GetSessionInfo"]>);
  get C_GetOperationState(): FieldValue<CryptokiTypes["CK_C_GetOperationState"]>;
  set C_GetOperationState(value: FieldInput<CryptokiTypes["CK_C_GetOperationState"]>);
  get C_SetOperationState(): FieldValue<CryptokiTypes["CK_C_SetOperationState"]>;
  set C_SetOperationState(value: FieldInput<CryptokiTypes["CK_C_SetOperationState"]>);
  get C_Login(): FieldValue<CryptokiTypes["CK_C_Login"]>;
  set C_Login(value: FieldInput<CryptokiTypes["CK_C_Login"]>);
  get C_Logout(): FieldValue<CryptokiTypes["CK_C_Logout"]>;
  set C_Logout(value: FieldInput<CryptokiTypes["CK_C_Logout"]>);
  get C_CreateObject(): FieldValue<CryptokiTypes["CK_C_CreateObject"]>;
  set C_CreateObject(value: FieldInput<CryptokiTypes["CK_C_CreateObject"]>);
  get C_CopyObject(): FieldValue<CryptokiTypes["CK_C_CopyObject"]>;
  set C_CopyObject(value: FieldInput<CryptokiTypes["CK_C_CopyObject"]>);
  get C_DestroyObject(): FieldValue<CryptokiTypes["CK_C_DestroyObject"]>;
  set C_DestroyObject(value: FieldInput<CryptokiTypes["CK_C_DestroyObject"]>);
  get C_GetObjectSize(): FieldValue<CryptokiTypes["CK_C_GetObjectSize"]>;
  set C_GetObjectSize(value: FieldInput<CryptokiTypes["CK_C_GetObjectSize"]>);
  get C_GetAttributeValue(): FieldValue<CryptokiTypes["CK_C_GetAttributeValue"]>;
  set C_GetAttributeValue(value: FieldInput<CryptokiTypes["CK_C_GetAttributeValue"]>);
  get C_SetAttributeValue(): FieldValue<CryptokiTypes["CK_C_SetAttributeValue"]>;
  set C_SetAttributeValue(value: FieldInput<CryptokiTypes["CK_C_SetAttributeValue"]>);
  get C_FindObjectsInit(): FieldValue<CryptokiTypes["CK_C_FindObjectsInit"]>;
  set C_FindObjectsInit(value: FieldInput<CryptokiTypes["CK_C_FindObjectsInit"]>);
  get C_FindObjects(): FieldValue<CryptokiTypes["CK_C_FindObjects"]>;
  set C_FindObjects(value: FieldInput<CryptokiTypes["CK_C_FindObjects"]>);
  get C_FindObjectsFinal(): FieldValue<CryptokiTypes["CK_C_FindObjectsFinal"]>;
  set C_FindObjectsFinal(value: FieldInput<CryptokiTypes["CK_C_FindObjectsFinal"]>);
  get C_EncryptInit(): FieldValue<CryptokiTypes["CK_C_EncryptInit"]>;
  set C_EncryptInit(value: FieldInput<CryptokiTypes["CK_C_EncryptInit"]>);
  get C_Encrypt(): FieldValue<CryptokiTypes["CK_C_Encrypt"]>;
  set C_Encrypt(value: FieldInput<CryptokiTypes["CK_C_Encrypt"]>);
  get C_EncryptUpdate(): FieldValue<CryptokiTypes["CK_C_EncryptUpdate"]>;
  set C_EncryptUpdate(value: FieldInput<CryptokiTypes["CK_C_EncryptUpdate"]>);
  get C_EncryptFinal(): FieldValue<CryptokiTypes["CK_C_EncryptFinal"]>;
  set C_EncryptFinal(value: FieldInput<CryptokiTypes["CK_C_EncryptFinal"]>);
  get C_DecryptInit(): FieldValue<CryptokiTypes["CK_C_DecryptInit"]>;
  set C_DecryptInit(value: FieldInput<CryptokiTypes["CK_C_DecryptInit"]>);
  get C_Decrypt(): FieldValue<CryptokiTypes["CK_C_Decrypt"]>;
  set C_Decrypt(value: FieldInput<CryptokiTypes["CK_C_Decrypt"]>);
  get C_DecryptUpdate(): FieldValue<CryptokiTypes["CK_C_DecryptUpdate"]>;
  set C_DecryptUpdate(value: FieldInput<CryptokiTypes["CK_C_DecryptUpdate"]>);
  get C_DecryptFinal(): FieldValue<CryptokiTypes["CK_C_DecryptFinal"]>;
  set C_DecryptFinal(value: FieldInput<CryptokiTypes["CK_C_DecryptFinal"]>);
  get C_DigestInit(): FieldValue<CryptokiTypes["CK_C_DigestInit"]>;
  set C_DigestInit(value: FieldInput<CryptokiTypes["CK_C_DigestInit"]>);
  get C_Digest(): FieldValue<CryptokiTypes["CK_C_Digest"]>;
  set C_Digest(value: FieldInput<CryptokiTypes["CK_C_Digest"]>);
  get C_DigestUpdate(): FieldValue<CryptokiTypes["CK_C_DigestUpdate"]>;
  set C_DigestUpdate(value: FieldInput<CryptokiTypes["CK_C_DigestUpdate"]>);
  get C_DigestKey(): FieldValue<CryptokiTypes["CK_C_DigestKey"]>;
  set C_DigestKey(value: FieldInput<CryptokiTypes["CK_C_DigestKey"]>);
  get C_DigestFinal(): FieldValue<CryptokiTypes["CK_C_DigestFinal"]>;
  set C_DigestFinal(value: FieldInput<CryptokiTypes["CK_C_DigestFinal"]>);
  get C_SignInit(): FieldValue<CryptokiTypes["CK_C_SignInit"]>;
  set C_SignInit(value: FieldInput<CryptokiTypes["CK_C_SignInit"]>);
  get C_Sign(): FieldValue<CryptokiTypes["CK_C_Sign"]>;
  set C_Sign(value: FieldInput<CryptokiTypes["CK_C_Sign"]>);
  get C_SignUpdate(): FieldValue<CryptokiTypes["CK_C_SignUpdate"]>;
  set C_SignUpdate(value: FieldInput<CryptokiTypes["CK_C_SignUpdate"]>);
  get C_SignFinal(): FieldValue<CryptokiTypes["CK_C_SignFinal"]>;
  set C_SignFinal(value: FieldInput<CryptokiTypes["CK_C_SignFinal"]>);
  get C_SignRecoverInit(): FieldValue<CryptokiTypes["CK_C_SignRecoverInit"]>;
  set C_SignRecoverInit(value: FieldInput<CryptokiTypes["CK_C_SignRecoverInit"]>);
  get C_SignRecover(): FieldValue<CryptokiTypes["CK_C_SignRecover"]>;
  set C_SignRecover(value: FieldInput<CryptokiTypes["CK_C_SignRecover"]>);
  get C_VerifyInit(): FieldValue<CryptokiTypes["CK_C_VerifyInit"]>;
  set C_VerifyInit(value: FieldInput<CryptokiTypes["CK_C_VerifyInit"]>);
  get C_Verify(): FieldValue<CryptokiTypes["CK_C_Verify"]>;
  set C_Verify(value: FieldInput<CryptokiTypes["CK_C_Verify"]>);
  get C_VerifyUpdate(): FieldValue<CryptokiTypes["CK_C_VerifyUpdate"]>;
  set C_VerifyUpdate(value: FieldInput<CryptokiTypes["CK_C_VerifyUpdate"]>);
  get C_VerifyFinal(): FieldValue<CryptokiTypes["CK_C_VerifyFinal"]>;
  set C_VerifyFinal(value: FieldInput<CryptokiTypes["CK_C_VerifyFinal"]>);
  get C_VerifyRecoverInit(): FieldValue<CryptokiTypes["CK_C_VerifyRecoverInit"]>;
  set C_VerifyRecoverInit(value: FieldInput<CryptokiTypes["CK_C_VerifyRecoverInit"]>);
  get C_VerifyRecover(): FieldValue<CryptokiTypes["CK_C_VerifyRecover"]>;
  set C_VerifyRecover(value: FieldInput<CryptokiTypes["CK_C_VerifyRecover"]>);
  get C_DigestEncryptUpdate(): FieldValue<CryptokiTypes["CK_C_DigestEncryptUpdate"]>;
  set C_DigestEncryptUpdate(value: FieldInput<CryptokiTypes["CK_C_DigestEncryptUpdate"]>);
  get C_DecryptDigestUpdate(): FieldValue<CryptokiTypes["CK_C_DecryptDigestUpdate"]>;
  set C_DecryptDigestUpdate(value: FieldInput<CryptokiTypes["CK_C_DecryptDigestUpdate"]>);
  get C_SignEncryptUpdate(): FieldValue<CryptokiTypes["CK_C_SignEncryptUpdate"]>;
  set C_SignEncryptUpdate(value: FieldInput<CryptokiTypes["CK_C_SignEncryptUpdate"]>);
  get C_DecryptVerifyUpdate(): FieldValue<CryptokiTypes["CK_C_DecryptVerifyUpdate"]>;
  set C_DecryptVerifyUpdate(value: FieldInput<CryptokiTypes["CK_C_DecryptVerifyUpdate"]>);
  get C_GenerateKey(): FieldValue<CryptokiTypes["CK_C_GenerateKey"]>;
  set C_GenerateKey(value: FieldInput<CryptokiTypes["CK_C_GenerateKey"]>);
  get C_GenerateKeyPair(): FieldValue<CryptokiTypes["CK_C_GenerateKeyPair"]>;
  set C_GenerateKeyPair(value: FieldInput<CryptokiTypes["CK_C_GenerateKeyPair"]>);
  get C_WrapKey(): FieldValue<CryptokiTypes["CK_C_WrapKey"]>;
  set C_WrapKey(value: FieldInput<CryptokiTypes["CK_C_WrapKey"]>);
  get C_UnwrapKey(): FieldValue<CryptokiTypes["CK_C_UnwrapKey"]>;
  set C_UnwrapKey(value: FieldInput<CryptokiTypes["CK_C_UnwrapKey"]>);
  get C_DeriveKey(): FieldValue<CryptokiTypes["CK_C_DeriveKey"]>;
  set C_DeriveKey(value: FieldInput<CryptokiTypes["CK_C_DeriveKey"]>);
  get C_SeedRandom(): FieldValue<CryptokiTypes["CK_C_SeedRandom"]>;
  set C_SeedRandom(value: FieldInput<CryptokiTypes["CK_C_SeedRandom"]>);
  get C_GenerateRandom(): FieldValue<CryptokiTypes["CK_C_GenerateRandom"]>;
  set C_GenerateRandom(value: FieldInput<CryptokiTypes["CK_C_GenerateRandom"]>);
  get C_GetFunctionStatus(): FieldValue<CryptokiTypes["CK_C_GetFunctionStatus"]>;
  set C_GetFunctionStatus(value: FieldInput<CryptokiTypes["CK_C_GetFunctionStatus"]>);
  get C_CancelFunction(): FieldValue<CryptokiTypes["CK_C_CancelFunction"]>;
  set C_CancelFunction(value: FieldInput<CryptokiTypes["CK_C_CancelFunction"]>);
  get C_WaitForSlotEvent(): FieldValue<CryptokiTypes["CK_C_WaitForSlotEvent"]>;
  set C_WaitForSlotEvent(value: FieldInput<CryptokiTypes["CK_C_WaitForSlotEvent"]>);
  get C_GetInterfaceList(): FieldValue<CryptokiTypes["CK_C_GetInterfaceList"]>;
  set C_GetInterfaceList(value: FieldInput<CryptokiTypes["CK_C_GetInterfaceList"]>);
  get C_GetInterface(): FieldValue<CryptokiTypes["CK_C_GetInterface"]>;
  set C_GetInterface(value: FieldInput<CryptokiTypes["CK_C_GetInterface"]>);
  get C_LoginUser(): FieldValue<CryptokiTypes["CK_C_LoginUser"]>;
  set C_LoginUser(value: FieldInput<CryptokiTypes["CK_C_LoginUser"]>);
  get C_SessionCancel(): FieldValue<CryptokiTypes["CK_C_SessionCancel"]>;
  set C_SessionCancel(value: FieldInput<CryptokiTypes["CK_C_SessionCancel"]>);
  get C_MessageEncryptInit(): FieldValue<CryptokiTypes["CK_C_MessageEncryptInit"]>;
  set C_MessageEncryptInit(value: FieldInput<CryptokiTypes["CK_C_MessageEncryptInit"]>);
  get C_EncryptMessage(): FieldValue<CryptokiTypes["CK_C_EncryptMessage"]>;
  set C_EncryptMessage(value: FieldInput<CryptokiTypes["CK_C_EncryptMessage"]>);
  get C_EncryptMessageBegin(): FieldValue<CryptokiTypes["CK_C_EncryptMessageBegin"]>;
  set C_EncryptMessageBegin(value: FieldInput<CryptokiTypes["CK_C_EncryptMessageBegin"]>);
  get C_EncryptMessageNext(): FieldValue<CryptokiTypes["CK_C_EncryptMessageNext"]>;
  set C_EncryptMessageNext(value: FieldInput<CryptokiTypes["CK_C_EncryptMessageNext"]>);
  get C_MessageEncryptFinal(): FieldValue<CryptokiTypes["CK_C_MessageEncryptFinal"]>;
  set C_MessageEncryptFinal(value: FieldInput<CryptokiTypes["CK_C_MessageEncryptFinal"]>);
  get C_MessageDecryptInit(): FieldValue<CryptokiTypes["CK_C_MessageDecryptInit"]>;
  set C_MessageDecryptInit(value: FieldInput<CryptokiTypes["CK_C_MessageDecryptInit"]>);
  get C_DecryptMessage(): FieldValue<CryptokiTypes["CK_C_DecryptMessage"]>;
  set C_DecryptMessage(value: FieldInput<CryptokiTypes["CK_C_DecryptMessage"]>);
  get C_DecryptMessageBegin(): FieldValue<CryptokiTypes["CK_C_DecryptMessageBegin"]>;
  set C_DecryptMessageBegin(value: FieldInput<CryptokiTypes["CK_C_DecryptMessageBegin"]>);
  get C_DecryptMessageNext(): FieldValue<CryptokiTypes["CK_C_DecryptMessageNext"]>;
  set C_DecryptMessageNext(value: FieldInput<CryptokiTypes["CK_C_DecryptMessageNext"]>);
  get C_MessageDecryptFinal(): FieldValue<CryptokiTypes["CK_C_MessageDecryptFinal"]>;
  set C_MessageDecryptFinal(value: FieldInput<CryptokiTypes["CK_C_MessageDecryptFinal"]>);
  get C_MessageSignInit(): FieldValue<CryptokiTypes["CK_C_MessageSignInit"]>;
  set C_MessageSignInit(value: FieldInput<CryptokiTypes["CK_C_MessageSignInit"]>);
  get C_SignMessage(): FieldValue<CryptokiTypes["CK_C_SignMessage"]>;
  set C_SignMessage(value: FieldInput<CryptokiTypes["CK_C_SignMessage"]>);
  get C_SignMessageBegin(): FieldValue<CryptokiTypes["CK_C_SignMessageBegin"]>;
  set C_SignMessageBegin(value: FieldInput<CryptokiTypes["CK_C_SignMessageBegin"]>);
  get C_SignMessageNext(): FieldValue<CryptokiTypes["CK_C_SignMessageNext"]>;
  set C_SignMessageNext(value: FieldInput<CryptokiTypes["CK_C_SignMessageNext"]>);
  get C_MessageSignFinal(): FieldValue<CryptokiTypes["CK_C_MessageSignFinal"]>;
  set C_MessageSignFinal(value: FieldInput<CryptokiTypes["CK_C_MessageSignFinal"]>);
  get C_MessageVerifyInit(): FieldValue<CryptokiTypes["CK_C_MessageVerifyInit"]>;
  set C_MessageVerifyInit(value: FieldInput<CryptokiTypes["CK_C_MessageVerifyInit"]>);
  get C_VerifyMessage(): FieldValue<CryptokiTypes["CK_C_VerifyMessage"]>;
  set C_VerifyMessage(value: FieldInput<CryptokiTypes["CK_C_VerifyMessage"]>);
  get C_VerifyMessageBegin(): FieldValue<CryptokiTypes["CK_C_VerifyMessageBegin"]>;
  set C_VerifyMessageBegin(value: FieldInput<CryptokiTypes["CK_C_VerifyMessageBegin"]>);
  get C_VerifyMessageNext(): FieldValue<CryptokiTypes["CK_C_VerifyMessageNext"]>;
  set C_VerifyMessageNext(value: FieldInput<CryptokiTypes["CK_C_VerifyMessageNext"]>);
  get C_MessageVerifyFinal(): FieldValue<CryptokiTypes["CK_C_MessageVerifyFinal"]>;
  set C_MessageVerifyFinal(value: FieldInput<CryptokiTypes["CK_C_MessageVerifyFinal"]>);
}

export interface CK_FUNCTION_LIST_3_2Value extends StructureValue {
  get version(): FieldValue<CryptokiTypes["CK_VERSION"]>;
  set version(value: FieldInput<CryptokiTypes["CK_VERSION"]>);
  get C_Initialize(): FieldValue<CryptokiTypes["CK_C_Initialize"]>;
  set C_Initialize(value: FieldInput<CryptokiTypes["CK_C_Initialize"]>);
  get C_Finalize(): FieldValue<CryptokiTypes["CK_C_Finalize"]>;
  set C_Finalize(value: FieldInput<CryptokiTypes["CK_C_Finalize"]>);
  get C_GetInfo(): FieldValue<CryptokiTypes["CK_C_GetInfo"]>;
  set C_GetInfo(value: FieldInput<CryptokiTypes["CK_C_GetInfo"]>);
  get C_GetFunctionList(): FieldValue<CryptokiTypes["CK_C_GetFunctionList"]>;
  set C_GetFunctionList(value: FieldInput<CryptokiTypes["CK_C_GetFunctionList"]>);
  get C_GetSlotList(): FieldValue<CryptokiTypes["CK_C_GetSlotList"]>;
  set C_GetSlotList(value: FieldInput<CryptokiTypes["CK_C_GetSlotList"]>);
  get C_GetSlotInfo(): FieldValue<CryptokiTypes["CK_C_GetSlotInfo"]>;
  set C_GetSlotInfo(value: FieldInput<CryptokiTypes["CK_C_GetSlotInfo"]>);
  get C_GetTokenInfo(): FieldValue<CryptokiTypes["CK_C_GetTokenInfo"]>;
  set C_GetTokenInfo(value: FieldInput<CryptokiTypes["CK_C_GetTokenInfo"]>);
  get C_GetMechanismList(): FieldValue<CryptokiTypes["CK_C_GetMechanismList"]>;
  set C_GetMechanismList(value: FieldInput<CryptokiTypes["CK_C_GetMechanismList"]>);
  get C_GetMechanismInfo(): FieldValue<CryptokiTypes["CK_C_GetMechanismInfo"]>;
  set C_GetMechanismInfo(value: FieldInput<CryptokiTypes["CK_C_GetMechanismInfo"]>);
  get C_InitToken(): FieldValue<CryptokiTypes["CK_C_InitToken"]>;
  set C_InitToken(value: FieldInput<CryptokiTypes["CK_C_InitToken"]>);
  get C_InitPIN(): FieldValue<CryptokiTypes["CK_C_InitPIN"]>;
  set C_InitPIN(value: FieldInput<CryptokiTypes["CK_C_InitPIN"]>);
  get C_SetPIN(): FieldValue<CryptokiTypes["CK_C_SetPIN"]>;
  set C_SetPIN(value: FieldInput<CryptokiTypes["CK_C_SetPIN"]>);
  get C_OpenSession(): FieldValue<CryptokiTypes["CK_C_OpenSession"]>;
  set C_OpenSession(value: FieldInput<CryptokiTypes["CK_C_OpenSession"]>);
  get C_CloseSession(): FieldValue<CryptokiTypes["CK_C_CloseSession"]>;
  set C_CloseSession(value: FieldInput<CryptokiTypes["CK_C_CloseSession"]>);
  get C_CloseAllSessions(): FieldValue<CryptokiTypes["CK_C_CloseAllSessions"]>;
  set C_CloseAllSessions(value: FieldInput<CryptokiTypes["CK_C_CloseAllSessions"]>);
  get C_GetSessionInfo(): FieldValue<CryptokiTypes["CK_C_GetSessionInfo"]>;
  set C_GetSessionInfo(value: FieldInput<CryptokiTypes["CK_C_GetSessionInfo"]>);
  get C_GetOperationState(): FieldValue<CryptokiTypes["CK_C_GetOperationState"]>;
  set C_GetOperationState(value: FieldInput<CryptokiTypes["CK_C_GetOperationState"]>);
  get C_SetOperationState(): FieldValue<CryptokiTypes["CK_C_SetOperationState"]>;
  set C_SetOperationState(value: FieldInput<CryptokiTypes["CK_C_SetOperationState"]>);
  get C_Login(): FieldValue<CryptokiTypes["CK_C_Login"]>;
  set C_Login(value: FieldInput<CryptokiTypes["CK_C_Login"]>);
  get C_Logout(): FieldValue<CryptokiTypes["CK_C_Logout"]>;
  set C_Logout(value: FieldInput<CryptokiTypes["CK_C_Logout"]>);
  get C_CreateObject(): FieldValue<CryptokiTypes["CK_C_CreateObject"]>;
  set C_CreateObject(value: FieldInput<CryptokiTypes["CK_C_CreateObject"]>);
  get C_CopyObject(): FieldValue<CryptokiTypes["CK_C_CopyObject"]>;
  set C_CopyObject(value: FieldInput<CryptokiTypes["CK_C_CopyObject"]>);
  get C_DestroyObject(): FieldValue<CryptokiTypes["CK_C_DestroyObject"]>;
  set C_DestroyObject(value: FieldInput<CryptokiTypes["CK_C_DestroyObject"]>);
  get C_GetObjectSize(): FieldValue<CryptokiTypes["CK_C_GetObjectSize"]>;
  set C_GetObjectSize(value: FieldInput<CryptokiTypes["CK_C_GetObjectSize"]>);
  get C_GetAttributeValue(): FieldValue<CryptokiTypes["CK_C_GetAttributeValue"]>;
  set C_GetAttributeValue(value: FieldInput<CryptokiTypes["CK_C_GetAttributeValue"]>);
  get C_SetAttributeValue(): FieldValue<CryptokiTypes["CK_C_SetAttributeValue"]>;
  set C_SetAttributeValue(value: FieldInput<CryptokiTypes["CK_C_SetAttributeValue"]>);
  get C_FindObjectsInit(): FieldValue<CryptokiTypes["CK_C_FindObjectsInit"]>;
  set C_FindObjectsInit(value: FieldInput<CryptokiTypes["CK_C_FindObjectsInit"]>);
  get C_FindObjects(): FieldValue<CryptokiTypes["CK_C_FindObjects"]>;
  set C_FindObjects(value: FieldInput<CryptokiTypes["CK_C_FindObjects"]>);
  get C_FindObjectsFinal(): FieldValue<CryptokiTypes["CK_C_FindObjectsFinal"]>;
  set C_FindObjectsFinal(value: FieldInput<CryptokiTypes["CK_C_FindObjectsFinal"]>);
  get C_EncryptInit(): FieldValue<CryptokiTypes["CK_C_EncryptInit"]>;
  set C_EncryptInit(value: FieldInput<CryptokiTypes["CK_C_EncryptInit"]>);
  get C_Encrypt(): FieldValue<CryptokiTypes["CK_C_Encrypt"]>;
  set C_Encrypt(value: FieldInput<CryptokiTypes["CK_C_Encrypt"]>);
  get C_EncryptUpdate(): FieldValue<CryptokiTypes["CK_C_EncryptUpdate"]>;
  set C_EncryptUpdate(value: FieldInput<CryptokiTypes["CK_C_EncryptUpdate"]>);
  get C_EncryptFinal(): FieldValue<CryptokiTypes["CK_C_EncryptFinal"]>;
  set C_EncryptFinal(value: FieldInput<CryptokiTypes["CK_C_EncryptFinal"]>);
  get C_DecryptInit(): FieldValue<CryptokiTypes["CK_C_DecryptInit"]>;
  set C_DecryptInit(value: FieldInput<CryptokiTypes["CK_C_DecryptInit"]>);
  get C_Decrypt(): FieldValue<CryptokiTypes["CK_C_Decrypt"]>;
  set C_Decrypt(value: FieldInput<CryptokiTypes["CK_C_Decrypt"]>);
  get C_DecryptUpdate(): FieldValue<CryptokiTypes["CK_C_DecryptUpdate"]>;
  set C_DecryptUpdate(value: FieldInput<CryptokiTypes["CK_C_DecryptUpdate"]>);
  get C_DecryptFinal(): FieldValue<CryptokiTypes["CK_C_DecryptFinal"]>;
  set C_DecryptFinal(value: FieldInput<CryptokiTypes["CK_C_DecryptFinal"]>);
  get C_DigestInit(): FieldValue<CryptokiTypes["CK_C_DigestInit"]>;
  set C_DigestInit(value: FieldInput<CryptokiTypes["CK_C_DigestInit"]>);
  get C_Digest(): FieldValue<CryptokiTypes["CK_C_Digest"]>;
  set C_Digest(value: FieldInput<CryptokiTypes["CK_C_Digest"]>);
  get C_DigestUpdate(): FieldValue<CryptokiTypes["CK_C_DigestUpdate"]>;
  set C_DigestUpdate(value: FieldInput<CryptokiTypes["CK_C_DigestUpdate"]>);
  get C_DigestKey(): FieldValue<CryptokiTypes["CK_C_DigestKey"]>;
  set C_DigestKey(value: FieldInput<CryptokiTypes["CK_C_DigestKey"]>);
  get C_DigestFinal(): FieldValue<CryptokiTypes["CK_C_DigestFinal"]>;
  set C_DigestFinal(value: FieldInput<CryptokiTypes["CK_C_DigestFinal"]>);
  get C_SignInit(): FieldValue<CryptokiTypes["CK_C_SignInit"]>;
  set C_SignInit(value: FieldInput<CryptokiTypes["CK_C_SignInit"]>);
  get C_Sign(): FieldValue<CryptokiTypes["CK_C_Sign"]>;
  set C_Sign(value: FieldInput<CryptokiTypes["CK_C_Sign"]>);
  get C_SignUpdate(): FieldValue<CryptokiTypes["CK_C_SignUpdate"]>;
  set C_SignUpdate(value: FieldInput<CryptokiTypes["CK_C_SignUpdate"]>);
  get C_SignFinal(): FieldValue<CryptokiTypes["CK_C_SignFinal"]>;
  set C_SignFinal(value: FieldInput<CryptokiTypes["CK_C_SignFinal"]>);
  get C_SignRecoverInit(): FieldValue<CryptokiTypes["CK_C_SignRecoverInit"]>;
  set C_SignRecoverInit(value: FieldInput<CryptokiTypes["CK_C_SignRecoverInit"]>);
  get C_SignRecover(): FieldValue<CryptokiTypes["CK_C_SignRecover"]>;
  set C_SignRecover(value: FieldInput<CryptokiTypes["CK_C_SignRecover"]>);
  get C_VerifyInit(): FieldValue<CryptokiTypes["CK_C_VerifyInit"]>;
  set C_VerifyInit(value: FieldInput<CryptokiTypes["CK_C_VerifyInit"]>);
  get C_Verify(): FieldValue<CryptokiTypes["CK_C_Verify"]>;
  set C_Verify(value: FieldInput<CryptokiTypes["CK_C_Verify"]>);
  get C_VerifyUpdate(): FieldValue<CryptokiTypes["CK_C_VerifyUpdate"]>;
  set C_VerifyUpdate(value: FieldInput<CryptokiTypes["CK_C_VerifyUpdate"]>);
  get C_VerifyFinal(): FieldValue<CryptokiTypes["CK_C_VerifyFinal"]>;
  set C_VerifyFinal(value: FieldInput<CryptokiTypes["CK_C_VerifyFinal"]>);
  get C_VerifyRecoverInit(): FieldValue<CryptokiTypes["CK_C_VerifyRecoverInit"]>;
  set C_VerifyRecoverInit(value: FieldInput<CryptokiTypes["CK_C_VerifyRecoverInit"]>);
  get C_VerifyRecover(): FieldValue<CryptokiTypes["CK_C_VerifyRecover"]>;
  set C_VerifyRecover(value: FieldInput<CryptokiTypes["CK_C_VerifyRecover"]>);
  get C_DigestEncryptUpdate(): FieldValue<CryptokiTypes["CK_C_DigestEncryptUpdate"]>;
  set C_DigestEncryptUpdate(value: FieldInput<CryptokiTypes["CK_C_DigestEncryptUpdate"]>);
  get C_DecryptDigestUpdate(): FieldValue<CryptokiTypes["CK_C_DecryptDigestUpdate"]>;
  set C_DecryptDigestUpdate(value: FieldInput<CryptokiTypes["CK_C_DecryptDigestUpdate"]>);
  get C_SignEncryptUpdate(): FieldValue<CryptokiTypes["CK_C_SignEncryptUpdate"]>;
  set C_SignEncryptUpdate(value: FieldInput<CryptokiTypes["CK_C_SignEncryptUpdate"]>);
  get C_DecryptVerifyUpdate(): FieldValue<CryptokiTypes["CK_C_DecryptVerifyUpdate"]>;
  set C_DecryptVerifyUpdate(value: FieldInput<CryptokiTypes["CK_C_DecryptVerifyUpdate"]>);
  get C_GenerateKey(): FieldValue<CryptokiTypes["CK_C_GenerateKey"]>;
  set C_GenerateKey(value: FieldInput<CryptokiTypes["CK_C_GenerateKey"]>);
  get C_GenerateKeyPair(): FieldValue<CryptokiTypes["CK_C_GenerateKeyPair"]>;
  set C_GenerateKeyPair(value: FieldInput<CryptokiTypes["CK_C_GenerateKeyPair"]>);
  get C_WrapKey(): FieldValue<CryptokiTypes["CK_C_WrapKey"]>;
  set C_WrapKey(value: FieldInput<CryptokiTypes["CK_C_WrapKey"]>);
  get C_UnwrapKey(): FieldValue<CryptokiTypes["CK_C_UnwrapKey"]>;
  set C_UnwrapKey(value: FieldInput<CryptokiTypes["CK_C_UnwrapKey"]>);
  get C_DeriveKey(): FieldValue<CryptokiTypes["CK_C_DeriveKey"]>;
  set C_DeriveKey(value: FieldInput<CryptokiTypes["CK_C_DeriveKey"]>);
  get C_SeedRandom(): FieldValue<CryptokiTypes["CK_C_SeedRandom"]>;
  set C_SeedRandom(value: FieldInput<CryptokiTypes["CK_C_SeedRandom"]>);
  get C_GenerateRandom(): FieldValue<CryptokiTypes["CK_C_GenerateRandom"]>;
  set C_GenerateRandom(value: FieldInput<CryptokiTypes["CK_C_GenerateRandom"]>);
  get C_GetFunctionStatus(): FieldValue<CryptokiTypes["CK_C_GetFunctionStatus"]>;
  set C_GetFunctionStatus(value: FieldInput<CryptokiTypes["CK_C_GetFunctionStatus"]>);
  get C_CancelFunction(): FieldValue<CryptokiTypes["CK_C_CancelFunction"]>;
  set C_CancelFunction(value: FieldInput<CryptokiTypes["CK_C_CancelFunction"]>);
  get C_WaitForSlotEvent(): FieldValue<CryptokiTypes["CK_C_WaitForSlotEvent"]>;
  set C_WaitForSlotEvent(value: FieldInput<CryptokiTypes["CK_C_WaitForSlotEvent"]>);
  get C_GetInterfaceList(): FieldValue<CryptokiTypes["CK_C_GetInterfaceList"]>;
  set C_GetInterfaceList(value: FieldInput<CryptokiTypes["CK_C_GetInterfaceList"]>);
  get C_GetInterface(): FieldValue<CryptokiTypes["CK_C_GetInterface"]>;
  set C_GetInterface(value: FieldInput<CryptokiTypes["CK_C_GetInterface"]>);
  get C_LoginUser(): FieldValue<CryptokiTypes["CK_C_LoginUser"]>;
  set C_LoginUser(value: FieldInput<CryptokiTypes["CK_C_LoginUser"]>);
  get C_SessionCancel(): FieldValue<CryptokiTypes["CK_C_SessionCancel"]>;
  set C_SessionCancel(value: FieldInput<CryptokiTypes["CK_C_SessionCancel"]>);
  get C_MessageEncryptInit(): FieldValue<CryptokiTypes["CK_C_MessageEncryptInit"]>;
  set C_MessageEncryptInit(value: FieldInput<CryptokiTypes["CK_C_MessageEncryptInit"]>);
  get C_EncryptMessage(): FieldValue<CryptokiTypes["CK_C_EncryptMessage"]>;
  set C_EncryptMessage(value: FieldInput<CryptokiTypes["CK_C_EncryptMessage"]>);
  get C_EncryptMessageBegin(): FieldValue<CryptokiTypes["CK_C_EncryptMessageBegin"]>;
  set C_EncryptMessageBegin(value: FieldInput<CryptokiTypes["CK_C_EncryptMessageBegin"]>);
  get C_EncryptMessageNext(): FieldValue<CryptokiTypes["CK_C_EncryptMessageNext"]>;
  set C_EncryptMessageNext(value: FieldInput<CryptokiTypes["CK_C_EncryptMessageNext"]>);
  get C_MessageEncryptFinal(): FieldValue<CryptokiTypes["CK_C_MessageEncryptFinal"]>;
  set C_MessageEncryptFinal(value: FieldInput<CryptokiTypes["CK_C_MessageEncryptFinal"]>);
  get C_MessageDecryptInit(): FieldValue<CryptokiTypes["CK_C_MessageDecryptInit"]>;
  set C_MessageDecryptInit(value: FieldInput<CryptokiTypes["CK_C_MessageDecryptInit"]>);
  get C_DecryptMessage(): FieldValue<CryptokiTypes["CK_C_DecryptMessage"]>;
  set C_DecryptMessage(value: FieldInput<CryptokiTypes["CK_C_DecryptMessage"]>);
  get C_DecryptMessageBegin(): FieldValue<CryptokiTypes["CK_C_DecryptMessageBegin"]>;
  set C_DecryptMessageBegin(value: FieldInput<CryptokiTypes["CK_C_DecryptMessageBegin"]>);
  get C_DecryptMessageNext(): FieldValue<CryptokiTypes["CK_C_DecryptMessageNext"]>;
  set C_DecryptMessageNext(value: FieldInput<CryptokiTypes["CK_C_DecryptMessageNext"]>);
  get C_MessageDecryptFinal(): FieldValue<CryptokiTypes["CK_C_MessageDecryptFinal"]>;
  set C_MessageDecryptFinal(value: FieldInput<CryptokiTypes["CK_C_MessageDecryptFinal"]>);
  get C_MessageSignInit(): FieldValue<CryptokiTypes["CK_C_MessageSignInit"]>;
  set C_MessageSignInit(value: FieldInput<CryptokiTypes["CK_C_MessageSignInit"]>);
  get C_SignMessage(): FieldValue<CryptokiTypes["CK_C_SignMessage"]>;
  set C_SignMessage(value: FieldInput<CryptokiTypes["CK_C_SignMessage"]>);
  get C_SignMessageBegin(): FieldValue<CryptokiTypes["CK_C_SignMessageBegin"]>;
  set C_SignMessageBegin(value: FieldInput<CryptokiTypes["CK_C_SignMessageBegin"]>);
  get C_SignMessageNext(): FieldValue<CryptokiTypes["CK_C_SignMessageNext"]>;
  set C_SignMessageNext(value: FieldInput<CryptokiTypes["CK_C_SignMessageNext"]>);
  get C_MessageSignFinal(): FieldValue<CryptokiTypes["CK_C_MessageSignFinal"]>;
  set C_MessageSignFinal(value: FieldInput<CryptokiTypes["CK_C_MessageSignFinal"]>);
  get C_MessageVerifyInit(): FieldValue<CryptokiTypes["CK_C_MessageVerifyInit"]>;
  set C_MessageVerifyInit(value: FieldInput<CryptokiTypes["CK_C_MessageVerifyInit"]>);
  get C_VerifyMessage(): FieldValue<CryptokiTypes["CK_C_VerifyMessage"]>;
  set C_VerifyMessage(value: FieldInput<CryptokiTypes["CK_C_VerifyMessage"]>);
  get C_VerifyMessageBegin(): FieldValue<CryptokiTypes["CK_C_VerifyMessageBegin"]>;
  set C_VerifyMessageBegin(value: FieldInput<CryptokiTypes["CK_C_VerifyMessageBegin"]>);
  get C_VerifyMessageNext(): FieldValue<CryptokiTypes["CK_C_VerifyMessageNext"]>;
  set C_VerifyMessageNext(value: FieldInput<CryptokiTypes["CK_C_VerifyMessageNext"]>);
  get C_MessageVerifyFinal(): FieldValue<CryptokiTypes["CK_C_MessageVerifyFinal"]>;
  set C_MessageVerifyFinal(value: FieldInput<CryptokiTypes["CK_C_MessageVerifyFinal"]>);
  get C_EncapsulateKey(): FieldValue<CryptokiTypes["CK_C_EncapsulateKey"]>;
  set C_EncapsulateKey(value: FieldInput<CryptokiTypes["CK_C_EncapsulateKey"]>);
  get C_DecapsulateKey(): FieldValue<CryptokiTypes["CK_C_DecapsulateKey"]>;
  set C_DecapsulateKey(value: FieldInput<CryptokiTypes["CK_C_DecapsulateKey"]>);
  get C_VerifySignatureInit(): FieldValue<CryptokiTypes["CK_C_VerifySignatureInit"]>;
  set C_VerifySignatureInit(value: FieldInput<CryptokiTypes["CK_C_VerifySignatureInit"]>);
  get C_VerifySignature(): FieldValue<CryptokiTypes["CK_C_VerifySignature"]>;
  set C_VerifySignature(value: FieldInput<CryptokiTypes["CK_C_VerifySignature"]>);
  get C_VerifySignatureUpdate(): FieldValue<CryptokiTypes["CK_C_VerifySignatureUpdate"]>;
  set C_VerifySignatureUpdate(value: FieldInput<CryptokiTypes["CK_C_VerifySignatureUpdate"]>);
  get C_VerifySignatureFinal(): FieldValue<CryptokiTypes["CK_C_VerifySignatureFinal"]>;
  set C_VerifySignatureFinal(value: FieldInput<CryptokiTypes["CK_C_VerifySignatureFinal"]>);
  get C_GetSessionValidationFlags(): FieldValue<CryptokiTypes["CK_C_GetSessionValidationFlags"]>;
  set C_GetSessionValidationFlags(value: FieldInput<CryptokiTypes["CK_C_GetSessionValidationFlags"]>);
  get C_AsyncComplete(): FieldValue<CryptokiTypes["CK_C_AsyncComplete"]>;
  set C_AsyncComplete(value: FieldInput<CryptokiTypes["CK_C_AsyncComplete"]>);
  get C_AsyncGetID(): FieldValue<CryptokiTypes["CK_C_AsyncGetID"]>;
  set C_AsyncGetID(value: FieldInput<CryptokiTypes["CK_C_AsyncGetID"]>);
  get C_AsyncJoin(): FieldValue<CryptokiTypes["CK_C_AsyncJoin"]>;
  set C_AsyncJoin(value: FieldInput<CryptokiTypes["CK_C_AsyncJoin"]>);
  get C_WrapKeyAuthenticated(): FieldValue<CryptokiTypes["CK_C_WrapKeyAuthenticated"]>;
  set C_WrapKeyAuthenticated(value: FieldInput<CryptokiTypes["CK_C_WrapKeyAuthenticated"]>);
  get C_UnwrapKeyAuthenticated(): FieldValue<CryptokiTypes["CK_C_UnwrapKeyAuthenticated"]>;
  set C_UnwrapKeyAuthenticated(value: FieldInput<CryptokiTypes["CK_C_UnwrapKeyAuthenticated"]>);
}

type FieldValue<T> =
  T extends ctypes.FuncPtrFactory<infer R, infer A>
    ? ctypes.TypedFFIFunction<A, R> | null
    : T extends ctypes.PointerTypeDef<infer B>
      ? ctypes.PointerInstance<B> | null
      : T extends ctypes.ArrayTypeDef<infer E>
        ? ctypes.ArrayProxy<FieldValue<E>>
        : ctypes.JsFromCType<T>;

export type FieldInput<T> =
  T extends ctypes.SimpleCDataConstructor<infer Tag>
    ? InstanceType<T> | ctypes.JsArgFromTag<Tag> | { readonly _as_parameter_: unknown }
    : T extends ctypes.FuncPtrFactory<infer R, infer A>
      ? ctypes.TypedFFIFunction<A, R> | { readonly _as_parameter_: unknown } | bigint | null
      : T extends ctypes.StructureClass
        ? InstanceType<T> | Buffer | Record<string, unknown>
        : T extends ctypes.ArrayTypeDef<infer E>
          ? ctypes.ArrayProxy<FieldValue<E>> | readonly FieldInput<E>[] | Buffer
          : ctypes.JsArgFromCType<T> | { readonly _as_parameter_: unknown };

export type CryptokiDataTypes = Omit<CryptokiTypes, keyof CryptokiFunctionTypes>;

export interface CryptokiFunctionTypes {
  readonly CK_C_Initialize: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_VOID_PTR"]]>;
  readonly CK_C_Finalize: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_VOID_PTR"]]>;
  readonly CK_C_GetInfo: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_INFO_PTR"]]>;
  readonly CK_C_GetFunctionList: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_FUNCTION_LIST_PTR_PTR"]]>;
  readonly CK_C_GetSlotList: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_BBOOL"], CryptokiTypes["CK_SLOT_ID_PTR"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_GetSlotInfo: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SLOT_ID"], CryptokiTypes["CK_SLOT_INFO_PTR"]]>;
  readonly CK_C_GetTokenInfo: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SLOT_ID"], CryptokiTypes["CK_TOKEN_INFO_PTR"]]>;
  readonly CK_C_GetMechanismList: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SLOT_ID"], CryptokiTypes["CK_MECHANISM_TYPE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_GetMechanismInfo: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SLOT_ID"], CryptokiTypes["CK_MECHANISM_TYPE"], CryptokiTypes["CK_MECHANISM_INFO_PTR"]]>;
  readonly CK_C_InitToken: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SLOT_ID"], CryptokiTypes["CK_UTF8CHAR_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_UTF8CHAR_PTR"]]>;
  readonly CK_C_InitPIN: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_UTF8CHAR_PTR"], CryptokiTypes["CK_ULONG"]]>;
  readonly CK_C_SetPIN: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_UTF8CHAR_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_UTF8CHAR_PTR"], CryptokiTypes["CK_ULONG"]]>;
  readonly CK_C_OpenSession: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SLOT_ID"], CryptokiTypes["CK_FLAGS"], CryptokiTypes["CK_VOID_PTR"], CryptokiTypes["CK_NOTIFY"], CryptokiTypes["CK_SESSION_HANDLE_PTR"]]>;
  readonly CK_C_CloseSession: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"]]>;
  readonly CK_C_CloseAllSessions: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SLOT_ID"]]>;
  readonly CK_C_GetSessionInfo: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_SESSION_INFO_PTR"]]>;
  readonly CK_C_GetOperationState: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_SetOperationState: ctypes.FuncPtrFactory<
    CryptokiTypes["CK_RV"],
    readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_OBJECT_HANDLE"], CryptokiTypes["CK_OBJECT_HANDLE"]]
  >;
  readonly CK_C_Login: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_USER_TYPE"], CryptokiTypes["CK_UTF8CHAR_PTR"], CryptokiTypes["CK_ULONG"]]>;
  readonly CK_C_Logout: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"]]>;
  readonly CK_C_CreateObject: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_ATTRIBUTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_OBJECT_HANDLE_PTR"]]>;
  readonly CK_C_CopyObject: ctypes.FuncPtrFactory<
    CryptokiTypes["CK_RV"],
    readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_OBJECT_HANDLE"], CryptokiTypes["CK_ATTRIBUTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_OBJECT_HANDLE_PTR"]]
  >;
  readonly CK_C_DestroyObject: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_OBJECT_HANDLE"]]>;
  readonly CK_C_GetObjectSize: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_OBJECT_HANDLE"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_GetAttributeValue: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_OBJECT_HANDLE"], CryptokiTypes["CK_ATTRIBUTE_PTR"], CryptokiTypes["CK_ULONG"]]>;
  readonly CK_C_SetAttributeValue: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_OBJECT_HANDLE"], CryptokiTypes["CK_ATTRIBUTE_PTR"], CryptokiTypes["CK_ULONG"]]>;
  readonly CK_C_FindObjectsInit: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_ATTRIBUTE_PTR"], CryptokiTypes["CK_ULONG"]]>;
  readonly CK_C_FindObjects: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_OBJECT_HANDLE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_FindObjectsFinal: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"]]>;
  readonly CK_C_EncryptInit: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_MECHANISM_PTR"], CryptokiTypes["CK_OBJECT_HANDLE"]]>;
  readonly CK_C_Encrypt: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_EncryptUpdate: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_EncryptFinal: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_DecryptInit: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_MECHANISM_PTR"], CryptokiTypes["CK_OBJECT_HANDLE"]]>;
  readonly CK_C_Decrypt: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_DecryptUpdate: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_DecryptFinal: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_DigestInit: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_MECHANISM_PTR"]]>;
  readonly CK_C_Digest: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_DigestUpdate: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"]]>;
  readonly CK_C_DigestKey: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_OBJECT_HANDLE"]]>;
  readonly CK_C_DigestFinal: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_SignInit: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_MECHANISM_PTR"], CryptokiTypes["CK_OBJECT_HANDLE"]]>;
  readonly CK_C_Sign: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_SignUpdate: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"]]>;
  readonly CK_C_SignFinal: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_SignRecoverInit: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_MECHANISM_PTR"], CryptokiTypes["CK_OBJECT_HANDLE"]]>;
  readonly CK_C_SignRecover: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_VerifyInit: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_MECHANISM_PTR"], CryptokiTypes["CK_OBJECT_HANDLE"]]>;
  readonly CK_C_Verify: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"]]>;
  readonly CK_C_VerifyUpdate: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"]]>;
  readonly CK_C_VerifyFinal: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"]]>;
  readonly CK_C_VerifyRecoverInit: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_MECHANISM_PTR"], CryptokiTypes["CK_OBJECT_HANDLE"]]>;
  readonly CK_C_VerifyRecover: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_DigestEncryptUpdate: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_DecryptDigestUpdate: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_SignEncryptUpdate: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_DecryptVerifyUpdate: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_GenerateKey: ctypes.FuncPtrFactory<
    CryptokiTypes["CK_RV"],
    readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_MECHANISM_PTR"], CryptokiTypes["CK_ATTRIBUTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_OBJECT_HANDLE_PTR"]]
  >;
  readonly CK_C_GenerateKeyPair: ctypes.FuncPtrFactory<
    CryptokiTypes["CK_RV"],
    readonly [
      CryptokiTypes["CK_SESSION_HANDLE"],
      CryptokiTypes["CK_MECHANISM_PTR"],
      CryptokiTypes["CK_ATTRIBUTE_PTR"],
      CryptokiTypes["CK_ULONG"],
      CryptokiTypes["CK_ATTRIBUTE_PTR"],
      CryptokiTypes["CK_ULONG"],
      CryptokiTypes["CK_OBJECT_HANDLE_PTR"],
      CryptokiTypes["CK_OBJECT_HANDLE_PTR"],
    ]
  >;
  readonly CK_C_WrapKey: ctypes.FuncPtrFactory<
    CryptokiTypes["CK_RV"],
    readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_MECHANISM_PTR"], CryptokiTypes["CK_OBJECT_HANDLE"], CryptokiTypes["CK_OBJECT_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]
  >;
  readonly CK_C_UnwrapKey: ctypes.FuncPtrFactory<
    CryptokiTypes["CK_RV"],
    readonly [
      CryptokiTypes["CK_SESSION_HANDLE"],
      CryptokiTypes["CK_MECHANISM_PTR"],
      CryptokiTypes["CK_OBJECT_HANDLE"],
      CryptokiTypes["CK_BYTE_PTR"],
      CryptokiTypes["CK_ULONG"],
      CryptokiTypes["CK_ATTRIBUTE_PTR"],
      CryptokiTypes["CK_ULONG"],
      CryptokiTypes["CK_OBJECT_HANDLE_PTR"],
    ]
  >;
  readonly CK_C_DeriveKey: ctypes.FuncPtrFactory<
    CryptokiTypes["CK_RV"],
    readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_MECHANISM_PTR"], CryptokiTypes["CK_OBJECT_HANDLE"], CryptokiTypes["CK_ATTRIBUTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_OBJECT_HANDLE_PTR"]]
  >;
  readonly CK_C_SeedRandom: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"]]>;
  readonly CK_C_GenerateRandom: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"]]>;
  readonly CK_C_GetFunctionStatus: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"]]>;
  readonly CK_C_CancelFunction: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"]]>;
  readonly CK_C_WaitForSlotEvent: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_FLAGS"], CryptokiTypes["CK_SLOT_ID_PTR"], CryptokiTypes["CK_VOID_PTR"]]>;
  readonly CK_C_GetInterfaceList: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_INTERFACE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_GetInterface: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_UTF8CHAR_PTR"], CryptokiTypes["CK_VERSION_PTR"], CryptokiTypes["CK_INTERFACE_PTR_PTR"], CryptokiTypes["CK_FLAGS"]]>;
  readonly CK_C_LoginUser: ctypes.FuncPtrFactory<
    CryptokiTypes["CK_RV"],
    readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_USER_TYPE"], CryptokiTypes["CK_UTF8CHAR_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_UTF8CHAR_PTR"], CryptokiTypes["CK_ULONG"]]
  >;
  readonly CK_C_SessionCancel: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_FLAGS"]]>;
  readonly CK_C_MessageEncryptInit: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_MECHANISM_PTR"], CryptokiTypes["CK_OBJECT_HANDLE"]]>;
  readonly CK_C_EncryptMessage: ctypes.FuncPtrFactory<
    CryptokiTypes["CK_RV"],
    readonly [
      CryptokiTypes["CK_SESSION_HANDLE"],
      CryptokiTypes["CK_VOID_PTR"],
      CryptokiTypes["CK_ULONG"],
      CryptokiTypes["CK_BYTE_PTR"],
      CryptokiTypes["CK_ULONG"],
      CryptokiTypes["CK_BYTE_PTR"],
      CryptokiTypes["CK_ULONG"],
      CryptokiTypes["CK_BYTE_PTR"],
      CryptokiTypes["CK_ULONG_PTR"],
    ]
  >;
  readonly CK_C_EncryptMessageBegin: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_VOID_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"]]>;
  readonly CK_C_EncryptMessageNext: ctypes.FuncPtrFactory<
    CryptokiTypes["CK_RV"],
    readonly [
      CryptokiTypes["CK_SESSION_HANDLE"],
      CryptokiTypes["CK_VOID_PTR"],
      CryptokiTypes["CK_ULONG"],
      CryptokiTypes["CK_BYTE_PTR"],
      CryptokiTypes["CK_ULONG"],
      CryptokiTypes["CK_BYTE_PTR"],
      CryptokiTypes["CK_ULONG_PTR"],
      CryptokiTypes["CK_FLAGS"],
    ]
  >;
  readonly CK_C_MessageEncryptFinal: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"]]>;
  readonly CK_C_MessageDecryptInit: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_MECHANISM_PTR"], CryptokiTypes["CK_OBJECT_HANDLE"]]>;
  readonly CK_C_DecryptMessage: ctypes.FuncPtrFactory<
    CryptokiTypes["CK_RV"],
    readonly [
      CryptokiTypes["CK_SESSION_HANDLE"],
      CryptokiTypes["CK_VOID_PTR"],
      CryptokiTypes["CK_ULONG"],
      CryptokiTypes["CK_BYTE_PTR"],
      CryptokiTypes["CK_ULONG"],
      CryptokiTypes["CK_BYTE_PTR"],
      CryptokiTypes["CK_ULONG"],
      CryptokiTypes["CK_BYTE_PTR"],
      CryptokiTypes["CK_ULONG_PTR"],
    ]
  >;
  readonly CK_C_DecryptMessageBegin: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_VOID_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"]]>;
  readonly CK_C_DecryptMessageNext: ctypes.FuncPtrFactory<
    CryptokiTypes["CK_RV"],
    readonly [
      CryptokiTypes["CK_SESSION_HANDLE"],
      CryptokiTypes["CK_VOID_PTR"],
      CryptokiTypes["CK_ULONG"],
      CryptokiTypes["CK_BYTE_PTR"],
      CryptokiTypes["CK_ULONG"],
      CryptokiTypes["CK_BYTE_PTR"],
      CryptokiTypes["CK_ULONG_PTR"],
      CryptokiTypes["CK_FLAGS"],
    ]
  >;
  readonly CK_C_MessageDecryptFinal: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"]]>;
  readonly CK_C_MessageSignInit: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_MECHANISM_PTR"], CryptokiTypes["CK_OBJECT_HANDLE"]]>;
  readonly CK_C_SignMessage: ctypes.FuncPtrFactory<
    CryptokiTypes["CK_RV"],
    readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_VOID_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]
  >;
  readonly CK_C_SignMessageBegin: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_VOID_PTR"], CryptokiTypes["CK_ULONG"]]>;
  readonly CK_C_SignMessageNext: ctypes.FuncPtrFactory<
    CryptokiTypes["CK_RV"],
    readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_VOID_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG_PTR"]]
  >;
  readonly CK_C_MessageSignFinal: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"]]>;
  readonly CK_C_MessageVerifyInit: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_MECHANISM_PTR"], CryptokiTypes["CK_OBJECT_HANDLE"]]>;
  readonly CK_C_VerifyMessage: ctypes.FuncPtrFactory<
    CryptokiTypes["CK_RV"],
    readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_VOID_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"]]
  >;
  readonly CK_C_VerifyMessageBegin: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_VOID_PTR"], CryptokiTypes["CK_ULONG"]]>;
  readonly CK_C_VerifyMessageNext: ctypes.FuncPtrFactory<
    CryptokiTypes["CK_RV"],
    readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_VOID_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"]]
  >;
  readonly CK_C_MessageVerifyFinal: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"]]>;
  readonly CK_C_EncapsulateKey: ctypes.FuncPtrFactory<
    CryptokiTypes["CK_RV"],
    readonly [
      CryptokiTypes["CK_SESSION_HANDLE"],
      CryptokiTypes["CK_MECHANISM_PTR"],
      CryptokiTypes["CK_OBJECT_HANDLE"],
      CryptokiTypes["CK_ATTRIBUTE_PTR"],
      CryptokiTypes["CK_ULONG"],
      CryptokiTypes["CK_BYTE_PTR"],
      CryptokiTypes["CK_ULONG_PTR"],
      CryptokiTypes["CK_OBJECT_HANDLE_PTR"],
    ]
  >;
  readonly CK_C_DecapsulateKey: ctypes.FuncPtrFactory<
    CryptokiTypes["CK_RV"],
    readonly [
      CryptokiTypes["CK_SESSION_HANDLE"],
      CryptokiTypes["CK_MECHANISM_PTR"],
      CryptokiTypes["CK_OBJECT_HANDLE"],
      CryptokiTypes["CK_ATTRIBUTE_PTR"],
      CryptokiTypes["CK_ULONG"],
      CryptokiTypes["CK_BYTE_PTR"],
      CryptokiTypes["CK_ULONG"],
      CryptokiTypes["CK_OBJECT_HANDLE_PTR"],
    ]
  >;
  readonly CK_C_VerifySignatureInit: ctypes.FuncPtrFactory<
    CryptokiTypes["CK_RV"],
    readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_MECHANISM_PTR"], CryptokiTypes["CK_OBJECT_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"]]
  >;
  readonly CK_C_VerifySignature: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"]]>;
  readonly CK_C_VerifySignatureUpdate: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"]]>;
  readonly CK_C_VerifySignatureFinal: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"]]>;
  readonly CK_C_GetSessionValidationFlags: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_SESSION_VALIDATION_FLAGS_TYPE"], CryptokiTypes["CK_FLAGS_PTR"]]>;
  readonly CK_C_AsyncComplete: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_UTF8CHAR_PTR"], CryptokiTypes["CK_ASYNC_DATA_PTR"]]>;
  readonly CK_C_AsyncGetID: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_UTF8CHAR_PTR"], CryptokiTypes["CK_ULONG_PTR"]]>;
  readonly CK_C_AsyncJoin: ctypes.FuncPtrFactory<CryptokiTypes["CK_RV"], readonly [CryptokiTypes["CK_SESSION_HANDLE"], CryptokiTypes["CK_UTF8CHAR_PTR"], CryptokiTypes["CK_ULONG"], CryptokiTypes["CK_BYTE_PTR"], CryptokiTypes["CK_ULONG"]]>;
  readonly CK_C_WrapKeyAuthenticated: ctypes.FuncPtrFactory<
    CryptokiTypes["CK_RV"],
    readonly [
      CryptokiTypes["CK_SESSION_HANDLE"],
      CryptokiTypes["CK_MECHANISM_PTR"],
      CryptokiTypes["CK_OBJECT_HANDLE"],
      CryptokiTypes["CK_OBJECT_HANDLE"],
      CryptokiTypes["CK_BYTE_PTR"],
      CryptokiTypes["CK_ULONG"],
      CryptokiTypes["CK_BYTE_PTR"],
      CryptokiTypes["CK_ULONG_PTR"],
    ]
  >;
  readonly CK_C_UnwrapKeyAuthenticated: ctypes.FuncPtrFactory<
    CryptokiTypes["CK_RV"],
    readonly [
      CryptokiTypes["CK_SESSION_HANDLE"],
      CryptokiTypes["CK_MECHANISM_PTR"],
      CryptokiTypes["CK_OBJECT_HANDLE"],
      CryptokiTypes["CK_BYTE_PTR"],
      CryptokiTypes["CK_ULONG"],
      CryptokiTypes["CK_ATTRIBUTE_PTR"],
      CryptokiTypes["CK_ULONG"],
      CryptokiTypes["CK_BYTE_PTR"],
      CryptokiTypes["CK_ULONG"],
      CryptokiTypes["CK_OBJECT_HANDLE_PTR"],
    ]
  >;
}
