import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createPublicKey, generateKeyPairSync, verify as nodeVerify } from "node:crypto";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import * as ctypes from "node-ctypes";

import {
  AttributeType,
  HedgeType,
  KeyType,
  MLDSA,
  MlDsaParameterSet,
  MlDsaPrivateKey,
  MlDsaPublicKey,
  MlDsaSignMechanism,
  Module,
  Object as Pkcs11Object,
  ObjectClass,
  ObjectProperties,
  SLHDSA,
  Session,
  SlhDsaParameterSet,
  SlhDsaPrivateKey,
  SlhDsaPublicKey,
  SlhDsaSignMechanism,
  UserType,
} from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";
import { mldsaMechanism, slhdsaMechanism } from "../../dist/mechanisms.js";
import { encodeMlDsaSpkiDer, encodeSlhDsaSpkiDer } from "../../dist/objects.js";

const mockNative = { types: ck.types } as unknown as Parameters<typeof mldsaMechanism>[0];

// Compact OpenSSL 3.5+/4.x-backed PKCS #11 v3.2 C provider used only for end-to-end
// ML-DSA / SLH-DSA FFI tests when a local C compiler and OpenSSL 3.5+ headers exist.
const PKCS11_V32_MOCK_C = String.raw`
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "OpenSSL 3.5+ required for ML-DSA / SLH-DSA"
#endif

#ifdef _WIN32
#define P11_EXPORT __declspec(dllexport)
#else
#define P11_EXPORT __attribute__((visibility("default")))
#endif

#pragma pack(push, 1)

typedef unsigned char CK_BYTE;
typedef unsigned char CK_UTF8CHAR;
typedef unsigned char CK_BBOOL;
typedef unsigned long CK_ULONG;
typedef unsigned long CK_FLAGS;
typedef unsigned long CK_RV;
typedef unsigned long CK_SLOT_ID;
typedef unsigned long CK_SESSION_HANDLE;
typedef unsigned long CK_OBJECT_HANDLE;
typedef unsigned long CK_ATTRIBUTE_TYPE;
typedef unsigned long CK_MECHANISM_TYPE;
typedef unsigned long CK_USER_TYPE;
typedef unsigned long CK_STATE;
typedef unsigned long CK_NOTIFICATION;
typedef void* CK_VOID_PTR;
typedef CK_RV (*CK_NOTIFY)(CK_SESSION_HANDLE, CK_NOTIFICATION, CK_VOID_PTR);

#define CKR_OK 0UL
#define CKR_ARGUMENTS_BAD 0x07UL
#define CKR_ATTRIBUTE_TYPE_INVALID 0x12UL
#define CKR_BUFFER_TOO_SMALL 0x150UL
#define CKR_CRYPTOKI_NOT_INITIALIZED 0x190UL
#define CKR_CRYPTOKI_ALREADY_INITIALIZED 0x191UL
#define CKR_FUNCTION_NOT_SUPPORTED 0x54UL
#define CKR_MECHANISM_INVALID 0x70UL
#define CKR_OBJECT_HANDLE_INVALID 0x82UL
#define CKR_OPERATION_NOT_INITIALIZED 0x91UL
#define CKR_SESSION_HANDLE_INVALID 0xB3UL
#define CKR_SIGNATURE_INVALID 0xC0UL
#define CKR_SLOT_ID_INVALID 0x03UL
#define CKR_TEMPLATE_INCOMPLETE 0xD0UL
#define CKR_PARAMETER_SET_NOT_SUPPORTED 0x209UL

#define CKO_PUBLIC_KEY 2UL
#define CKO_PRIVATE_KEY 3UL
#define CKK_ML_DSA 0x4AUL
#define CKK_SLH_DSA 0x4BUL
#define CKA_CLASS 0x00UL
#define CKA_TOKEN 0x01UL
#define CKA_PRIVATE 0x02UL
#define CKA_LABEL 0x03UL
#define CKA_VALUE 0x11UL
#define CKA_KEY_TYPE 0x100UL
#define CKA_ID 0x102UL
#define CKA_SENSITIVE 0x103UL
#define CKA_EXTRACTABLE 0x162UL
#define CKA_ALWAYS_AUTHENTICATE 0x202UL
#define CKA_PARAMETER_SET 0x61DUL

#define CKM_ML_DSA_KEY_PAIR_GEN 0x1CUL
#define CKM_ML_DSA 0x1DUL
#define CKM_SLH_DSA_KEY_PAIR_GEN 0x2DUL
#define CKM_SLH_DSA 0x2EUL

#define CKP_ML_DSA_44 1UL
#define CKP_ML_DSA_65 2UL
#define CKP_ML_DSA_87 3UL
#define CKP_SLH_DSA_SHA2_128S 1UL

typedef struct { CK_BYTE major; CK_BYTE minor; } CK_VERSION;
typedef struct {
  CK_VERSION cryptokiVersion;
  CK_UTF8CHAR manufacturerID[32];
  CK_FLAGS flags;
  CK_UTF8CHAR libraryDescription[32];
  CK_VERSION libraryVersion;
} CK_INFO;
typedef struct {
  CK_UTF8CHAR slotDescription[64];
  CK_UTF8CHAR manufacturerID[32];
  CK_FLAGS flags;
  CK_VERSION hardwareVersion;
  CK_VERSION firmwareVersion;
} CK_SLOT_INFO;
typedef struct {
  CK_UTF8CHAR label[32];
  CK_UTF8CHAR manufacturerID[32];
  CK_UTF8CHAR model[16];
  CK_UTF8CHAR serialNumber[16];
  CK_FLAGS flags;
  CK_ULONG ulMaxSessionCount, ulSessionCount, ulMaxRwSessionCount, ulRwSessionCount;
  CK_ULONG ulMaxPinLen, ulMinPinLen, ulTotalPublicMemory, ulFreePublicMemory;
  CK_ULONG ulTotalPrivateMemory, ulFreePrivateMemory;
  CK_VERSION hardwareVersion, firmwareVersion;
  CK_UTF8CHAR utcTime[16];
} CK_TOKEN_INFO;
typedef struct { CK_SLOT_ID slotID; CK_STATE state; CK_FLAGS flags; CK_ULONG ulDeviceError; } CK_SESSION_INFO;
typedef struct { CK_ULONG ulMinKeySize; CK_ULONG ulMaxKeySize; CK_FLAGS flags; } CK_MECHANISM_INFO;
typedef struct { CK_ATTRIBUTE_TYPE type; CK_VOID_PTR pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_MECHANISM_TYPE mechanism; CK_VOID_PTR pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;
typedef struct { char* pInterfaceName; CK_VOID_PTR pFunctionList; CK_FLAGS flags; } CK_INTERFACE;

typedef struct {
  int used;
  CK_OBJECT_HANDLE handle;
  CK_ULONG objClass;
  CK_ULONG keyType;
  CK_ULONG paramSet;
  CK_BBOOL token;
  CK_BBOOL isPrivate;
  CK_BBOOL sensitive;
  CK_BBOOL extractable;
  unsigned char id[64];
  size_t idLen;
  char label[64];
  size_t labelLen;
  unsigned char pubRaw[4096];
  size_t pubRawLen;
  EVP_PKEY* pkey;
} MockObj;

#define MAX_OBJS 64
static MockObj g_objs[MAX_OBJS];
static CK_OBJECT_HANDLE g_nextHandle = 1;
static int g_inited = 0;
static CK_SESSION_HANDLE g_activeSession = 0;
static int g_loggedIn = 0;
static CK_OBJECT_HANDLE g_signKey = 0;
static CK_OBJECT_HANDLE g_verifyKey = 0;
static int g_findActive = 0;
static int g_findIdx = 0;
static int g_findHasClass = 0;
static CK_ULONG g_findClass = 0;
static int g_findHasId = 0;
static unsigned char g_findId[64];
static size_t g_findIdLen = 0;

static void pad_str(CK_UTF8CHAR* dst, size_t n, const char* src) {
  memset(dst, ' ', n);
  size_t len = strlen(src);
  if (len > n) len = n;
  memcpy(dst, src, len);
}

static MockObj* find_obj(CK_OBJECT_HANDLE h) {
  for (int i = 0; i < MAX_OBJS; i++) if (g_objs[i].used && g_objs[i].handle == h) return &g_objs[i];
  return NULL;
}

static const char* ossl_name(CK_ULONG keyType, CK_ULONG paramSet) {
  if (keyType == CKK_ML_DSA) {
    if (paramSet == CKP_ML_DSA_44) return "ML-DSA-44";
    if (paramSet == CKP_ML_DSA_65) return "ML-DSA-65";
    if (paramSet == CKP_ML_DSA_87) return "ML-DSA-87";
  } else if (keyType == CKK_SLH_DSA) {
    if (paramSet == CKP_SLH_DSA_SHA2_128S) return "SLH-DSA-SHA2-128s";
  }
  return NULL;
}

static CK_RV m_Initialize(CK_VOID_PTR p) { (void)p; if (g_inited) return CKR_CRYPTOKI_ALREADY_INITIALIZED; g_inited = 1; return CKR_OK; }
static CK_RV m_Finalize(CK_VOID_PTR p) {
  (void)p;
  if (!g_inited) return CKR_CRYPTOKI_NOT_INITIALIZED;
  for (int i = 0; i < MAX_OBJS; i++) { if (g_objs[i].used && g_objs[i].pkey) EVP_PKEY_free(g_objs[i].pkey); memset(&g_objs[i], 0, sizeof(MockObj)); }
  g_inited = 0; g_activeSession = 0; g_loggedIn = 0;
  return CKR_OK;
}
static CK_RV m_GetInfo(CK_INFO* info) {
  if (!info) return CKR_ARGUMENTS_BAD;
  info->cryptokiVersion.major = 3; info->cryptokiVersion.minor = 2;
  pad_str(info->manufacturerID, 32, "node-cryptoki-test");
  info->flags = 0;
  pad_str(info->libraryDescription, 32, "OpenSSL v3.2 PQC Mock");
  info->libraryVersion.major = 1; info->libraryVersion.minor = 0;
  return CKR_OK;
}
static CK_RV m_GetSlotList(CK_BBOOL tp, CK_SLOT_ID* list, CK_ULONG* count) {
  (void)tp;
  if (!count) return CKR_ARGUMENTS_BAD;
  if (!list) { *count = 1; return CKR_OK; }
  if (*count < 1) { *count = 1; return CKR_BUFFER_TOO_SMALL; }
  list[0] = 0; *count = 1; return CKR_OK;
}
static CK_RV m_GetSlotInfo(CK_SLOT_ID id, CK_SLOT_INFO* info) {
  if (id != 0 || !info) return CKR_SLOT_ID_INVALID;
  pad_str(info->slotDescription, 64, "Mock PQC Slot 0");
  pad_str(info->manufacturerID, 32, "node-cryptoki-test");
  info->flags = 1;
  info->hardwareVersion.major = 1; info->hardwareVersion.minor = 0;
  info->firmwareVersion.major = 1; info->firmwareVersion.minor = 0;
  return CKR_OK;
}
static CK_RV m_GetTokenInfo(CK_SLOT_ID id, CK_TOKEN_INFO* info) {
  if (id != 0 || !info) return CKR_SLOT_ID_INVALID;
  memset(info, 0, sizeof(*info));
  pad_str(info->label, 32, "PQC-TEST-TOKEN");
  pad_str(info->manufacturerID, 32, "node-cryptoki-test");
  pad_str(info->model, 16, "MockPQC");
  pad_str(info->serialNumber, 16, "0001");
  info->flags = 0x401;
  info->ulMinPinLen = 4; info->ulMaxPinLen = 32;
  return CKR_OK;
}
static CK_RV m_GetMechanismList(CK_SLOT_ID id, CK_MECHANISM_TYPE* list, CK_ULONG* count) {
  if (id != 0 || !count) return CKR_SLOT_ID_INVALID;
  static const CK_MECHANISM_TYPE mechs[] = { CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA, CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA };
  CK_ULONG n = 4;
  if (!list) { *count = n; return CKR_OK; }
  if (*count < n) { *count = n; return CKR_BUFFER_TOO_SMALL; }
  memcpy(list, mechs, sizeof(mechs)); *count = n; return CKR_OK;
}
static CK_RV m_GetMechanismInfo(CK_SLOT_ID id, CK_MECHANISM_TYPE type, CK_MECHANISM_INFO* info) {
  if (id != 0 || !info) return CKR_SLOT_ID_INVALID;
  info->ulMinKeySize = 0; info->ulMaxKeySize = 0;
  if (type == CKM_ML_DSA_KEY_PAIR_GEN || type == CKM_SLH_DSA_KEY_PAIR_GEN) info->flags = 0x10000;
  else if (type == CKM_ML_DSA || type == CKM_SLH_DSA) info->flags = 0x2800;
  else return CKR_MECHANISM_INVALID;
  return CKR_OK;
}
static CK_RV m_OpenSession(CK_SLOT_ID id, CK_FLAGS flags, CK_VOID_PTR app, CK_NOTIFY notify, CK_SESSION_HANDLE* ph) {
  (void)flags; (void)app; (void)notify;
  if (id != 0 || !ph) return CKR_SLOT_ID_INVALID;
  g_activeSession += 1; *ph = g_activeSession; return CKR_OK;
}
static CK_RV m_CloseSession(CK_SESSION_HANDLE h) {
  if (h == 0) return CKR_SESSION_HANDLE_INVALID;
  for (int i = 0; i < MAX_OBJS; i++) if (g_objs[i].used && !g_objs[i].token) { if (g_objs[i].pkey) EVP_PKEY_free(g_objs[i].pkey); memset(&g_objs[i], 0, sizeof(MockObj)); }
  g_loggedIn = 0;
  return CKR_OK;
}
static CK_RV m_CloseAllSessions(CK_SLOT_ID id) { (void)id; return m_CloseSession(g_activeSession ? g_activeSession : 1); }
static CK_RV m_GetSessionInfo(CK_SESSION_HANDLE h, CK_SESSION_INFO* info) {
  if (h == 0 || !info) return CKR_SESSION_HANDLE_INVALID;
  info->slotID = 0; info->state = g_loggedIn ? 3 : 2; info->flags = 6; info->ulDeviceError = 0;
  return CKR_OK;
}
static CK_RV m_Login(CK_SESSION_HANDLE h, CK_USER_TYPE u, CK_UTF8CHAR* pin, CK_ULONG len) { (void)h; (void)u; (void)pin; (void)len; g_loggedIn = 1; return CKR_OK; }
static CK_RV m_Logout(CK_SESSION_HANDLE h) { (void)h; g_loggedIn = 0; return CKR_OK; }

static CK_RV m_DestroyObject(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE obj) {
  (void)h;
  MockObj* o = find_obj(obj);
  if (!o) return CKR_OBJECT_HANDLE_INVALID;
  if (o->pkey) EVP_PKEY_free(o->pkey);
  memset(o, 0, sizeof(*o));
  return CKR_OK;
}

static CK_RV m_GetAttributeValue(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE obj, CK_ATTRIBUTE* tmpl, CK_ULONG count) {
  (void)h;
  MockObj* o = find_obj(obj);
  if (!o) return CKR_OBJECT_HANDLE_INVALID;
  CK_RV rv = CKR_OK;
  for (CK_ULONG i = 0; i < count; i++) {
    const void* src = NULL; CK_ULONG len = 0;
    CK_BBOOL bFalse = 0;
    switch (tmpl[i].type) {
      case CKA_CLASS: src = &o->objClass; len = sizeof(CK_ULONG); break;
      case CKA_KEY_TYPE: src = &o->keyType; len = sizeof(CK_ULONG); break;
      case CKA_PARAMETER_SET: src = &o->paramSet; len = sizeof(CK_ULONG); break;
      case CKA_TOKEN: src = &o->token; len = sizeof(CK_BBOOL); break;
      case CKA_PRIVATE: src = &o->isPrivate; len = sizeof(CK_BBOOL); break;
      case CKA_SENSITIVE: src = &o->sensitive; len = sizeof(CK_BBOOL); break;
      case CKA_EXTRACTABLE: src = &o->extractable; len = sizeof(CK_BBOOL); break;
      case CKA_ALWAYS_AUTHENTICATE: src = &bFalse; len = sizeof(CK_BBOOL); break;
      case CKA_ID: src = o->id; len = (CK_ULONG)o->idLen; break;
      case CKA_LABEL: src = o->label; len = (CK_ULONG)o->labelLen; break;
      case CKA_VALUE:
        if (o->objClass == CKO_PUBLIC_KEY) { src = o->pubRaw; len = (CK_ULONG)o->pubRawLen; break; }
        /* fallthrough */
      default:
        tmpl[i].ulValueLen = (CK_ULONG)-1;
        rv = CKR_ATTRIBUTE_TYPE_INVALID;
        continue;
    }
    if (!tmpl[i].pValue) { tmpl[i].ulValueLen = len; }
    else if (tmpl[i].ulValueLen < len) { tmpl[i].ulValueLen = (CK_ULONG)-1; rv = CKR_BUFFER_TOO_SMALL; }
    else { if (len > 0) memcpy(tmpl[i].pValue, src, len); tmpl[i].ulValueLen = len; }
  }
  return rv;
}

static CK_RV m_FindObjectsInit(CK_SESSION_HANDLE h, CK_ATTRIBUTE* tmpl, CK_ULONG count) {
  (void)h;
  g_findActive = 1; g_findIdx = 0; g_findHasClass = 0; g_findHasId = 0;
  for (CK_ULONG i = 0; i < count; i++) {
    if (tmpl[i].type == CKA_CLASS && tmpl[i].ulValueLen == sizeof(CK_ULONG)) { g_findHasClass = 1; memcpy(&g_findClass, tmpl[i].pValue, sizeof(CK_ULONG)); }
    if (tmpl[i].type == CKA_ID && tmpl[i].ulValueLen <= sizeof(g_findId)) { g_findHasId = 1; g_findIdLen = tmpl[i].ulValueLen; memcpy(g_findId, tmpl[i].pValue, g_findIdLen); }
  }
  return CKR_OK;
}
static CK_RV m_FindObjects(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE* out, CK_ULONG max, CK_ULONG* found) {
  (void)h;
  if (!g_findActive) return CKR_OPERATION_NOT_INITIALIZED;
  CK_ULONG n = 0;
  while (g_findIdx < MAX_OBJS && n < max) {
    MockObj* o = &g_objs[g_findIdx++];
    if (!o->used) continue;
    if (g_findHasClass && o->objClass != g_findClass) continue;
    if (g_findHasId && (o->idLen != g_findIdLen || memcmp(o->id, g_findId, g_findIdLen) != 0)) continue;
    out[n++] = o->handle;
  }
  *found = n;
  return CKR_OK;
}
static CK_RV m_FindObjectsFinal(CK_SESSION_HANDLE h) { (void)h; g_findActive = 0; return CKR_OK; }

static void apply_attrs(MockObj* o, CK_ATTRIBUTE* tmpl, CK_ULONG count) {
  for (CK_ULONG i = 0; i < count; i++) {
    if (tmpl[i].type == CKA_TOKEN && tmpl[i].ulValueLen == 1) o->token = *(CK_BBOOL*)tmpl[i].pValue;
    if (tmpl[i].type == CKA_PRIVATE && tmpl[i].ulValueLen == 1) o->isPrivate = *(CK_BBOOL*)tmpl[i].pValue;
    if (tmpl[i].type == CKA_SENSITIVE && tmpl[i].ulValueLen == 1) o->sensitive = *(CK_BBOOL*)tmpl[i].pValue;
    if (tmpl[i].type == CKA_EXTRACTABLE && tmpl[i].ulValueLen == 1) o->extractable = *(CK_BBOOL*)tmpl[i].pValue;
    if (tmpl[i].type == CKA_ID && tmpl[i].ulValueLen <= sizeof(o->id)) { o->idLen = tmpl[i].ulValueLen; memcpy(o->id, tmpl[i].pValue, o->idLen); }
    if (tmpl[i].type == CKA_LABEL && tmpl[i].ulValueLen <= sizeof(o->label)) { o->labelLen = tmpl[i].ulValueLen; memcpy(o->label, tmpl[i].pValue, o->labelLen); }
  }
}

static CK_RV m_GenerateKeyPair(CK_SESSION_HANDLE h, CK_MECHANISM* mech, CK_ATTRIBUTE* pubT, CK_ULONG pubC, CK_ATTRIBUTE* privT, CK_ULONG privC, CK_OBJECT_HANDLE* phPub, CK_OBJECT_HANDLE* phPriv) {
  (void)h;
  if (!mech || !phPub || !phPriv) return CKR_ARGUMENTS_BAD;
  CK_ULONG keyType = 0;
  if (mech->mechanism == CKM_ML_DSA_KEY_PAIR_GEN) keyType = CKK_ML_DSA;
  else if (mech->mechanism == CKM_SLH_DSA_KEY_PAIR_GEN) keyType = CKK_SLH_DSA;
  else return CKR_MECHANISM_INVALID;

  CK_ULONG paramSet = 0;
  for (CK_ULONG i = 0; i < pubC; i++) if (pubT[i].type == CKA_PARAMETER_SET && pubT[i].ulValueLen == sizeof(CK_ULONG)) memcpy(&paramSet, pubT[i].pValue, sizeof(CK_ULONG));
  if (paramSet == 0) return CKR_TEMPLATE_INCOMPLETE;
  const char* alg = ossl_name(keyType, paramSet);
  if (!alg) return CKR_PARAMETER_SET_NOT_SUPPORTED;

  EVP_PKEY* pkey = EVP_PKEY_Q_keygen(NULL, NULL, alg);
  if (!pkey) return CKR_PARAMETER_SET_NOT_SUPPORTED;

  int pubIdx = -1, privIdx = -1;
  for (int i = 0; i < MAX_OBJS; i++) if (!g_objs[i].used) { if (pubIdx < 0) pubIdx = i; else { privIdx = i; break; } }
  if (pubIdx < 0 || privIdx < 0) { EVP_PKEY_free(pkey); return CKR_ARGUMENTS_BAD; }

  size_t rawLen = sizeof(g_objs[pubIdx].pubRaw);
  if (EVP_PKEY_get_raw_public_key(pkey, g_objs[pubIdx].pubRaw, &rawLen) != 1) { EVP_PKEY_free(pkey); return CKR_ARGUMENTS_BAD; }

  MockObj* pub = &g_objs[pubIdx]; memset(pub, 0, sizeof(*pub));
  pub->used = 1; pub->handle = g_nextHandle++; pub->objClass = CKO_PUBLIC_KEY; pub->keyType = keyType; pub->paramSet = paramSet;
  EVP_PKEY_get_raw_public_key(pkey, pub->pubRaw, &rawLen); pub->pubRawLen = rawLen;
  EVP_PKEY_up_ref(pkey); pub->pkey = pkey;
  apply_attrs(pub, pubT, pubC);

  MockObj* priv = &g_objs[privIdx]; memset(priv, 0, sizeof(*priv));
  priv->used = 1; priv->handle = g_nextHandle++; priv->objClass = CKO_PRIVATE_KEY; priv->keyType = keyType; priv->paramSet = paramSet;
  priv->isPrivate = 1; priv->sensitive = 1; priv->extractable = 0;
  priv->pkey = pkey;
  apply_attrs(priv, privT, privC);

  *phPub = pub->handle; *phPriv = priv->handle;
  return CKR_OK;
}

static CK_RV m_SignInit(CK_SESSION_HANDLE h, CK_MECHANISM* mech, CK_OBJECT_HANDLE key) {
  (void)h;
  if (!mech || (mech->mechanism != CKM_ML_DSA && mech->mechanism != CKM_SLH_DSA)) return CKR_MECHANISM_INVALID;
  if (!find_obj(key)) return CKR_OBJECT_HANDLE_INVALID;
  g_signKey = key; return CKR_OK;
}
static CK_RV m_Sign(CK_SESSION_HANDLE h, CK_BYTE* data, CK_ULONG dataLen, CK_BYTE* sig, CK_ULONG* sigLen) {
  (void)h;
  MockObj* o = find_obj(g_signKey);
  if (!o || !o->pkey) return CKR_OPERATION_NOT_INITIALIZED;
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  size_t outLen = sig ? (size_t)(*sigLen) : 0;
  int ok = EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, o->pkey, NULL) == 1 &&
           EVP_DigestSign(ctx, sig, &outLen, data, (size_t)dataLen) == 1;
  EVP_MD_CTX_free(ctx);
  if (!ok) return CKR_ARGUMENTS_BAD;
  if (!sig) { *sigLen = (CK_ULONG)outLen; return CKR_OK; }
  *sigLen = (CK_ULONG)outLen;
  g_signKey = 0;
  return CKR_OK;
}

static CK_RV m_VerifyInit(CK_SESSION_HANDLE h, CK_MECHANISM* mech, CK_OBJECT_HANDLE key) {
  (void)h;
  if (!mech || (mech->mechanism != CKM_ML_DSA && mech->mechanism != CKM_SLH_DSA)) return CKR_MECHANISM_INVALID;
  if (!find_obj(key)) return CKR_OBJECT_HANDLE_INVALID;
  g_verifyKey = key; return CKR_OK;
}
static CK_RV m_Verify(CK_SESSION_HANDLE h, CK_BYTE* data, CK_ULONG dataLen, CK_BYTE* sig, CK_ULONG sigLen) {
  (void)h;
  MockObj* o = find_obj(g_verifyKey);
  g_verifyKey = 0;
  if (!o || !o->pkey) return CKR_OPERATION_NOT_INITIALIZED;
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  int ok = EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, o->pkey, NULL) == 1 &&
           EVP_DigestVerify(ctx, sig, (size_t)sigLen, data, (size_t)dataLen) == 1;
  EVP_MD_CTX_free(ctx);
  return ok ? CKR_OK : CKR_SIGNATURE_INVALID;
}

static CK_RV m_Stub(void) { return CKR_FUNCTION_NOT_SUPPORTED; }

typedef struct {
  CK_VERSION version;
  void* fns[110];
} MockFnList;
#pragma pack(pop)

static MockFnList g_list;
static CK_INTERFACE g_iface;

static void init_list(void) {
  if (g_list.version.major) return;
  g_list.version.major = 3; g_list.version.minor = 2;
  for (int i = 0; i < 110; i++) g_list.fns[i] = (void*)m_Stub;
  /* Standard PKCS#11 v2.20..3.2 function list indices (0-based after version): */
  g_list.fns[0] = (void*)m_Initialize;
  g_list.fns[1] = (void*)m_Finalize;
  g_list.fns[2] = (void*)m_GetInfo;
  g_list.fns[4] = (void*)m_GetSlotList;
  g_list.fns[5] = (void*)m_GetSlotInfo;
  g_list.fns[6] = (void*)m_GetTokenInfo;
  g_list.fns[7] = (void*)m_GetMechanismList;
  g_list.fns[8] = (void*)m_GetMechanismInfo;
  g_list.fns[12] = (void*)m_OpenSession;
  g_list.fns[13] = (void*)m_CloseSession;
  g_list.fns[14] = (void*)m_CloseAllSessions;
  g_list.fns[15] = (void*)m_GetSessionInfo;
  g_list.fns[18] = (void*)m_Login;
  g_list.fns[19] = (void*)m_Logout;
  g_list.fns[22] = (void*)m_DestroyObject;
  g_list.fns[24] = (void*)m_GetAttributeValue;
  g_list.fns[26] = (void*)m_FindObjectsInit;
  g_list.fns[27] = (void*)m_FindObjects;
  g_list.fns[28] = (void*)m_FindObjectsFinal;
  g_list.fns[42] = (void*)m_SignInit;
  g_list.fns[43] = (void*)m_Sign;
  g_list.fns[48] = (void*)m_VerifyInit;
  g_list.fns[49] = (void*)m_Verify;
  g_list.fns[59] = (void*)m_GenerateKeyPair;
  g_iface.pInterfaceName = "PKCS 11";
  g_iface.pFunctionList = &g_list;
  g_iface.flags = 0;
}

P11_EXPORT CK_RV C_GetFunctionList(void** pp) { init_list(); if (!pp) return CKR_ARGUMENTS_BAD; *pp = &g_list; return CKR_OK; }
P11_EXPORT CK_RV C_GetInterface(CK_UTF8CHAR* name, CK_VERSION* ver, CK_INTERFACE** pp, CK_FLAGS flags) {
  (void)name; (void)ver; (void)flags;
  init_list();
  if (!pp) return CKR_ARGUMENTS_BAD;
  *pp = &g_iface;
  return CKR_OK;
}
`;

function compilePqcV32MockModule(dir: string): string | null {
  const candidates: Array<{ inc: string; lib: string }> = [];
  if (process.env.OPENSSL_DIR) {
    candidates.push({
      inc: join(process.env.OPENSSL_DIR, "include"),
      lib: join(process.env.OPENSSL_DIR, "lib"),
    });
  }
  if (process.platform === "win32") {
    candidates.push(
      { inc: "C:\\Program Files\\OpenSSL-Win64\\include", lib: "C:\\Program Files\\OpenSSL-Win64\\lib" },
      { inc: "C:\\Program Files\\OpenSSL-Win64\\include", lib: "C:\\Program Files\\OpenSSL-Win64\\lib\\VC\\x64\\MD" },
      { inc: "C:\\msys64\\ucrt64\\include", lib: "C:\\msys64\\ucrt64\\lib" },
    );
  } else {
    candidates.push(
      { inc: "/opt/homebrew/opt/openssl@4/include", lib: "/opt/homebrew/opt/openssl@4/lib" },
      { inc: "/opt/homebrew/opt/openssl@3.5/include", lib: "/opt/homebrew/opt/openssl@3.5/lib" },
      { inc: "/opt/homebrew/include", lib: "/opt/homebrew/lib" },
      { inc: "/usr/include", lib: "/usr/lib" },
    );
  }
  const src = join(dir, "mock_pqc_p11.c");
  const ext = process.platform === "win32" ? "dll" : process.platform === "darwin" ? "dylib" : "so";
  const out = join(dir, `libmock_pqc_p11.${ext}`);
  for (const c of candidates) {
    if (!existsSync(join(c.inc, "openssl", "evp.h"))) continue;
    writeFileSync(src, PKCS11_V32_MOCK_C, "utf8");
    const attempts: Array<[string, string[]]> =
      process.platform === "win32"
        ? [
            ["clang", ["-shared", "-O2", `-I${c.inc}`, `-L${c.lib}`, src, "-llibcrypto", "-o", out]],
            ["gcc", ["-shared", "-O2", `-I${c.inc}`, `-L${c.lib}`, src, "-lcrypto", "-o", out]],
            ["cl", ["/nologo", "/LD", "/O2", `/I${c.inc}`, src, "/link", `/LIBPATH:${c.lib}`, "libcrypto.lib", `/OUT:${out}`]],
          ]
        : process.platform === "darwin"
          ? [["cc", ["-shared", "-fPIC", "-O2", `-I${c.inc}`, `-L${c.lib}`, `-Wl,-rpath,${c.lib}`, src, "-lcrypto", "-o", out]]]
          : [["cc", ["-shared", "-fPIC", "-O2", `-I${c.inc}`, `-L${c.lib}`, `-Wl,-rpath,${c.lib}`, src, "-lcrypto", "-o", out]]];
    for (const [compiler, args] of attempts) {
      try {
        execFileSync(compiler, args, { stdio: "pipe", cwd: dir });
        if (existsSync(out)) return out;
      } catch {
        // try next compiler / OpenSSL path
      }
    }
  }
  return null;
}

await describe("CKI-1: PKCS #11 v3.2 ML-DSA and SLH-DSA mechanisms and objects", async () => {
  await it("builds pure, pre-hash, and context-bearing ML-DSA / SLH-DSA mechanisms", () => {
    const pureMl = mldsaMechanism(mockNative, MlDsaSignMechanism.Pure);
    assert.equal(pureMl.value.mechanism, ck.CKM_ML_DSA);
    assert.equal(pureMl.value.ulParameterLen, 0n);

    const preMl = mldsaMechanism(mockNative, "SHA-256");
    assert.equal(preMl.value.mechanism, ck.CKM_HASH_ML_DSA_SHA256);

    const ctx = Buffer.from("eu-ca-context", "utf8");
    const ctxMl = mldsaMechanism(mockNative, { context: ctx, hedge: HedgeType.DeterministicRequired });
    assert.equal(ctxMl.value.mechanism, ck.CKM_ML_DSA);
    assert.equal(ctxMl.value.ulParameterLen, BigInt(ctypes.sizeof(ck.types.CK_SIGN_ADDITIONAL_CONTEXT)));

    const pureSlh = slhdsaMechanism(mockNative, SlhDsaSignMechanism.Pure);
    assert.equal(pureSlh.value.mechanism, ck.CKM_SLH_DSA);

    assert.throws(() => mldsaMechanism(mockNative, { context: Buffer.alloc(256) }), /255 bytes/);
    assert.throws(() => mldsaMechanism(mockNative, { hedge: 999n }), /hedge variant/);
    assert.throws(() => mldsaMechanism(mockNative, "MD5"), /Unsupported ML_DSA pre-hash/);
    assert.throws(() => slhdsaMechanism(mockNative, "SHA-1"), /Unsupported SLH_DSA pre-hash/);
  });

  await it("encodes CKA_PARAMETER_SET as CK_ULONG in ObjectProperties", async () => {
    const props = new ObjectProperties();
    props.addNumeric(AttributeType.ParameterSet, MlDsaParameterSet.MlDsa65);
    const list = await props.getProperties();
    assert.equal(list.length, 1);
    assert.equal(list[0].type, ck.CKA_PARAMETER_SET);
    assert.equal(list[0].value, ck.CKP_ML_DSA_65);
  });

  await it("encodes canonical DER SubjectPublicKeyInfo for all ML-DSA and SLH-DSA parameter sets (cross-platform)", () => {
    const extractRawFromSpki = (spkiDer: Buffer, rawLen: number): Buffer => spkiDer.subarray(spkiDer.length - rawLen);

    for (const [paramSet, nodeAlg, rawLen] of [
      [MlDsaParameterSet.MlDsa44, "ml-dsa-44", 1312],
      [MlDsaParameterSet.MlDsa65, "ml-dsa-65", 1952],
      [MlDsaParameterSet.MlDsa87, "ml-dsa-87", 2592],
    ] as const) {
      const { publicKey } = generateKeyPairSync(nodeAlg);
      const expected = publicKey.export({ format: "der", type: "spki" });
      const encoded = encodeMlDsaSpkiDer(paramSet, extractRawFromSpki(expected, rawLen));
      assert.deepEqual(encoded, expected);
      assert.equal(createPublicKey({ key: encoded, format: "der", type: "spki" }).asymmetricKeyType, nodeAlg);
    }

    for (const [paramSet, nodeAlg, rawLen] of [
      [SlhDsaParameterSet.Sha2_128s, "slh-dsa-sha2-128s", 32],
      [SlhDsaParameterSet.Sha2_128f, "slh-dsa-sha2-128f", 32],
      [SlhDsaParameterSet.Sha2_192s, "slh-dsa-sha2-192s", 48],
      [SlhDsaParameterSet.Sha2_192f, "slh-dsa-sha2-192f", 48],
      [SlhDsaParameterSet.Sha2_256s, "slh-dsa-sha2-256s", 64],
      [SlhDsaParameterSet.Sha2_256f, "slh-dsa-sha2-256f", 64],
      [SlhDsaParameterSet.Shake_128s, "slh-dsa-shake-128s", 32],
      [SlhDsaParameterSet.Shake_128f, "slh-dsa-shake-128f", 32],
      [SlhDsaParameterSet.Shake_192s, "slh-dsa-shake-192s", 48],
      [SlhDsaParameterSet.Shake_192f, "slh-dsa-shake-192f", 48],
      [SlhDsaParameterSet.Shake_256s, "slh-dsa-shake-256s", 64],
      [SlhDsaParameterSet.Shake_256f, "slh-dsa-shake-256f", 64],
    ] as const) {
      const { publicKey } = generateKeyPairSync(nodeAlg);
      const expected = publicKey.export({ format: "der", type: "spki" });
      const encoded = encodeSlhDsaSpkiDer(paramSet, extractRawFromSpki(expected, rawLen));
      assert.deepEqual(encoded, expected);
      assert.equal(createPublicKey({ key: encoded, format: "der", type: "spki" }).asymmetricKeyType, nodeAlg);
    }

    assert.throws(() => encodeMlDsaSpkiDer(0x99n, Buffer.alloc(1312)), /Unsupported ML-DSA parameter set/);
    assert.throws(() => encodeMlDsaSpkiDer(MlDsaParameterSet.MlDsa44, Buffer.alloc(16)), /Unexpected ML-DSA public key length/);
  });

  await it("runs end-to-end PKCS #11 v3.2 ML-DSA-44/65/87 and SLH-DSA keygen, DER SPKI export, sign, verify, reopen rediscovery, and unsupported parameter set handling", async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "cryptoki-pqc-v32-"));
    try {
      const modPath = compilePqcV32MockModule(dir);
      if (!modPath) {
        t.skip("No C compiler + OpenSSL 3.5+/4.x headers available to compile v3.2 PQC test provider");
        return;
      }

      await using mod = await Module.load(modPath, { version: "auto" });
      const info = await mod.getInfo();
      assert.equal(info.cryptokiVersion.major, 3);
      assert.equal(info.cryptokiVersion.minor, 2);

      const [slot] = await mod.getSlots(true);
      const mechs = await slot.getMechanismList();
      assert.ok(mechs.some((m) => m.value === ck.CKM_ML_DSA_KEY_PAIR_GEN));
      assert.ok(mechs.some((m) => m.value === ck.CKM_ML_DSA));
      assert.ok(mechs.some((m) => m.value === ck.CKM_SLH_DSA_KEY_PAIR_GEN));
      assert.ok(mechs.some((m) => m.value === ck.CKM_SLH_DSA));

      for (const [label, paramSet, nodeName] of [
        ["mldsa44", MlDsaParameterSet.MlDsa44, "ml-dsa-44"],
        ["mldsa65", MlDsaParameterSet.MlDsa65, "ml-dsa-65"],
        ["mldsa87", MlDsaParameterSet.MlDsa87, "ml-dsa-87"],
      ] as const) {
        const keyId = Buffer.from(`id-${label}`, "utf8");
        let spkiDer: Buffer;
        const message = Buffer.from(`PKCS#11 v3.2 ${label} TBS payload`, "utf8");

        {
          await using session = await Session.open(slot, false);
          await session.login(UserType.User, "1234");
          const pubProps = new ObjectProperties();
          pubProps.addBool(AttributeType.Token, true);
          pubProps.addString(AttributeType.Label, `${label}-pub`);
          pubProps.addBinary(AttributeType.Id, keyId);
          pubProps.addNumeric(AttributeType.ParameterSet, paramSet);

          const privProps = new ObjectProperties();
          privProps.addBool(AttributeType.Token, true);
          privProps.addBool(AttributeType.Private, true);
          privProps.addBool(AttributeType.Sensitive, true);
          privProps.addBool(AttributeType.Extractable, false);
          privProps.addString(AttributeType.Label, `${label}-priv`);
          privProps.addBinary(AttributeType.Id, keyId);

          const { publicKey, privateKey } = await new MLDSA(session).generateKeyPair(pubProps, privProps);
          assert.ok(publicKey instanceof MlDsaPublicKey);
          assert.ok(privateKey instanceof MlDsaPrivateKey);
          assert.equal(publicKey.type, KeyType.MlDsa);
          assert.equal(publicKey.parameterSet, paramSet);
          assert.equal(privateKey.parameterSet, paramSet);
          assert.equal(await privateKey.getAttribute(AttributeType.Sensitive), true);
          assert.equal(await privateKey.getAttribute(AttributeType.Extractable), false);

          spkiDer = publicKey.publicKeyDer;
          const nodePub = createPublicKey({ key: spkiDer, format: "der", type: "spki" });
          assert.equal(nodePub.asymmetricKeyType, nodeName);

          const sig = await privateKey.sign(message);
          await publicKey.verify(message, sig);
          assert.equal(nodeVerify(null, message, nodePub, sig), true);
        }

        // Reopen session and rediscover persistent key by CKA_ID
        {
          await using session = await Session.open(slot, false);
          await session.login(UserType.User, "1234");
          const searchProps = new ObjectProperties();
          searchProps.addClass(ObjectClass.PrivateKey);
          searchProps.addBinary(AttributeType.Id, keyId);
          const found = await Pkcs11Object.search(session, searchProps);
          assert.equal(found.length, 1);
          assert.ok(found[0] instanceof MlDsaPrivateKey);

          const sig2 = await found[0].sign(message);
          const nodePub = createPublicKey({ key: spkiDer, format: "der", type: "spki" });
          assert.equal(nodeVerify(null, message, nodePub, sig2), true);
        }
      }

      // SLH-DSA-SHA2-128s end-to-end
      {
        await using session = await Session.open(slot, false);
        await session.login(UserType.User, "1234");
        const pubProps = new ObjectProperties();
        pubProps.addBool(AttributeType.Token, false);
        pubProps.addString(AttributeType.Label, "slh-pub");
        pubProps.addNumeric(AttributeType.ParameterSet, SlhDsaParameterSet.Sha2_128s);
        const privProps = new ObjectProperties();
        privProps.addBool(AttributeType.Token, false);
        privProps.addBool(AttributeType.Sensitive, true);
        privProps.addBool(AttributeType.Extractable, false);
        privProps.addString(AttributeType.Label, "slh-priv");

        const { publicKey, privateKey } = await new SLHDSA(session).generateKeyPair(pubProps, privProps);
        assert.ok(publicKey instanceof SlhDsaPublicKey);
        assert.ok(privateKey instanceof SlhDsaPrivateKey);
        const spkiDer = publicKey.publicKeyDer;
        const nodePub = createPublicKey({ key: spkiDer, format: "der", type: "spki" });
        assert.equal(nodePub.asymmetricKeyType, "slh-dsa-sha2-128s");

        const msg = Buffer.from("SLH-DSA payload", "utf8");
        const sig = await privateKey.sign(msg);
        await publicKey.verify(msg, sig);
        assert.equal(nodeVerify(null, msg, nodePub, sig), true);
      }

      // Unsupported parameter set returns explicit CKR_PARAMETER_SET_NOT_SUPPORTED
      {
        await using session = await Session.open(slot, false);
        await session.login(UserType.User, "1234");
        const badPub = new ObjectProperties();
        badPub.addNumeric(AttributeType.ParameterSet, 0x9999n);
        const badPriv = new ObjectProperties();
        await assert.rejects(new MLDSA(session).generateKeyPair(badPub, badPriv), (err: unknown) => err instanceof ck.CryptokiError && err.rv === ck.CKR_PARAMETER_SET_NOT_SUPPORTED);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
