import { argv, env, exit } from "node:process";
import * as ctypes from "node-ctypes";
import {
  AttributeType,
  ECDSA,
  MLDSA,
  MlDsaParameterSet,
  Module,
  ObjectProperties,
  RSA,
  SLHDSA,
  Session,
  SlhDsaParameterSet,
  UserType,
} from "../dist/index.js";
import { ck } from "../dist/low-level/index.js";

type CheckStatus = "pass" | "unsupported" | "fail" | "skipped";

interface CheckResult {
  name: string;
  status: CheckStatus;
  detail: string;
  rv?: string;
}

interface CompatReport {
  modulePath: string;
  platform: string;
  arch: string;
  packing: "native" | "packed-1";
  cryptokiVersion: string | null;
  manufacturerID: string | null;
  libraryDescription: string | null;
  slotId: string | null;
  tokenLabel: string | null;
  supportedMechanisms: string[];
  checks: CheckResult[];
}

const TARGET_MECHANISMS: ReadonlyArray<[string, bigint]> = [
  ["CKM_RSA_PKCS_KEY_PAIR_GEN", ck.CKM_RSA_PKCS_KEY_PAIR_GEN],
  ["CKM_RSA_PKCS", ck.CKM_RSA_PKCS],
  ["CKM_SHA256_RSA_PKCS", ck.CKM_SHA256_RSA_PKCS],
  ["CKM_RSA_PKCS_PSS", ck.CKM_RSA_PKCS_PSS],
  ["CKM_SHA256_RSA_PKCS_PSS", ck.CKM_SHA256_RSA_PKCS_PSS],
  ["CKM_SHA384_RSA_PKCS_PSS", ck.CKM_SHA384_RSA_PKCS_PSS],
  ["CKM_EC_KEY_PAIR_GEN", ck.CKM_EC_KEY_PAIR_GEN],
  ["CKM_ECDSA", ck.CKM_ECDSA],
  ["CKM_ECDSA_SHA256", ck.CKM_ECDSA_SHA256],
  ["CKM_ECDSA_SHA384", ck.CKM_ECDSA_SHA384],
  ["CKM_ML_DSA_KEY_PAIR_GEN", ck.CKM_ML_DSA_KEY_PAIR_GEN],
  ["CKM_ML_DSA", ck.CKM_ML_DSA],
  ["CKM_SLH_DSA_KEY_PAIR_GEN", ck.CKM_SLH_DSA_KEY_PAIR_GEN],
  ["CKM_SLH_DSA", ck.CKM_SLH_DSA],
  ["CKM_AES_KEY_WRAP", ck.CKM_AES_KEY_WRAP],
  ["CKM_AES_KEY_WRAP_KWP", ck.CKM_AES_KEY_WRAP_KWP],
];

const UNSUPPORTED_RVS = new Set<bigint>([
  ck.CKR_MECHANISM_INVALID,
  ck.CKR_MECHANISM_PARAM_INVALID,
  ck.CKR_FUNCTION_NOT_SUPPORTED,
  ck.CKR_PARAMETER_SET_NOT_SUPPORTED,
]);

function rvHex(err: unknown): string | undefined {
  return err instanceof ck.CryptokiError ? `0x${err.rv.toString(16).padStart(8, "0")} (${err.message})` : undefined;
}

function classifyError(err: unknown): CheckStatus {
  return err instanceof ck.CryptokiError && UNSUPPORTED_RVS.has(err.rv) ? "unsupported" : "fail";
}

async function runCompat(): Promise<CompatReport> {
  const modulePath = env.PKCS11_MODULE ?? argv[2];
  if (!modulePath) {
    console.error("Usage: PKCS11_MODULE=/path/to/pkcs11.so [PKCS11_SLOT=0] [PKCS11_PIN=...] [PKCS11_PACKING=native|1] node scripts/provider-compat.ts");
    exit(2);
  }
  const packingOpt = env.PKCS11_PACKING === "1" ? 1 : env.PKCS11_PACKING === "native" ? null : process.platform === "win32" ? 1 : null;
  const types = ck.createTypes({ packing: packingOpt });
  const report: CompatReport = {
    modulePath,
    platform: process.platform,
    arch: process.arch,
    packing: packingOpt === 1 ? "packed-1" : "native",
    cryptokiVersion: null,
    manufacturerID: null,
    libraryDescription: null,
    slotId: null,
    tokenLabel: null,
    supportedMechanisms: [],
    checks: [],
  };

  report.checks.push({
    name: "struct-packing",
    status: "pass",
    detail: `CK_INFO=${ctypes.sizeof(types.CK_INFO)}B, CK_MECHANISM=${ctypes.sizeof(types.CK_MECHANISM)}B, CK_ATTRIBUTE=${ctypes.sizeof(types.CK_ATTRIBUTE)}B (${report.packing})`,
  });

  await using mod = await Module.load(modulePath, { version: "auto", types });
  const info = await mod.getInfo();
  report.cryptokiVersion = `${info.cryptokiVersion.major}.${info.cryptokiVersion.minor}`;
  report.manufacturerID = info.manufacturerID.trim();
  report.libraryDescription = info.libraryDescription.trim();
  report.checks.push({
    name: "interface-negotiation",
    status: "pass",
    detail: `Negotiated version="auto" -> Cryptoki ${report.cryptokiVersion}`,
  });

  const slots = await mod.getSlots(true);
  if (slots.length === 0) {
    report.checks.push({ name: "slot-discovery", status: "fail", detail: "No slots with token present" });
    return report;
  }
  const requestedSlot = env.PKCS11_SLOT !== undefined ? BigInt(env.PKCS11_SLOT) : null;
  const slot = requestedSlot !== null ? slots.find((s) => s.slotId === requestedSlot) : slots[0];
  if (!slot) {
    report.checks.push({ name: "slot-discovery", status: "fail", detail: `Requested slot ${requestedSlot} not found` });
    return report;
  }
  report.slotId = slot.slotId.toString();
  const tokenInfo = await slot.getTokenInfo();
  report.tokenLabel = tokenInfo.label.trim();
  report.checks.push({ name: "slot-discovery", status: "pass", detail: `slot=${report.slotId}, token="${report.tokenLabel}"` });

  const mechs = await slot.getMechanismList();
  const mechSet = new Set(mechs.map((m) => m.value));
  for (const [name, id] of TARGET_MECHANISMS) {
    if (mechSet.has(id)) report.supportedMechanisms.push(name);
  }
  report.checks.push({
    name: "mechanism-inventory",
    status: "pass",
    detail: `${mechs.length} total mechanisms (${report.supportedMechanisms.length}/${TARGET_MECHANISMS.length} target CA/PQC mechanisms advertised)`,
  });

  const pin = env.PKCS11_PIN;
  if (!pin) {
    report.checks.push({
      name: "crypto-probes",
      status: "skipped",
      detail: "Set PKCS11_PIN on an isolated test slot to execute ephemeral session keygen/sign probes",
    });
    return report;
  }

  await using session = await Session.open(slot, false);
  await session.login(UserType.User, pin);

  // 1. RSA-PSS (SHA-256)
  if (!mechSet.has(ck.CKM_RSA_PKCS_KEY_PAIR_GEN) || !mechSet.has(ck.CKM_SHA256_RSA_PKCS_PSS)) {
    report.checks.push({ name: "rsa-pss-sha256", status: "unsupported", detail: "Mechanism not advertised by token" });
  } else {
    try {
      const pub = new ObjectProperties();
      pub.addBool(AttributeType.Token, false);
      pub.addNumeric(AttributeType.ModulusBits, 2048n);
      pub.addBinary(AttributeType.PublicExponent, Buffer.from([0x01, 0x00, 0x01]));
      pub.addBool(AttributeType.Verify, true);
      const priv = new ObjectProperties();
      priv.addBool(AttributeType.Token, false);
      priv.addBool(AttributeType.Sign, true);
      const { publicKey, privateKey } = await new RSA(session).generateKeyPair(pub, priv);
      const msg = Buffer.from("provider-compat-rsa-pss");
      const sig = await privateKey.sign(msg, "PSS(SHA-256)");
      await publicKey.verify(msg, sig, "PSS(SHA-256)");
      await privateKey.destroy();
      await publicKey.destroy();
      report.checks.push({ name: "rsa-pss-sha256", status: "pass", detail: `Generated 2048-bit RSA key and signed/verified (${sig.length}B)` });
    } catch (err) {
      report.checks.push({ name: "rsa-pss-sha256", status: classifyError(err), detail: String(err), rv: rvHex(err) });
    }
  }

  // 2. ECDSA P-256 (SHA-256)
  if (!mechSet.has(ck.CKM_EC_KEY_PAIR_GEN) || !mechSet.has(ck.CKM_ECDSA_SHA256)) {
    report.checks.push({ name: "ecdsa-p256-sha256", status: "unsupported", detail: "Mechanism not advertised by token" });
  } else {
    try {
      const pub = new ObjectProperties();
      pub.addBool(AttributeType.Token, false);
      pub.addBinary(AttributeType.EcParams, Buffer.from("06082a8648ce3d030107", "hex"));
      pub.addBool(AttributeType.Verify, true);
      const priv = new ObjectProperties();
      priv.addBool(AttributeType.Token, false);
      priv.addBool(AttributeType.Sign, true);
      const { publicKey, privateKey } = await new ECDSA(session).generateKeyPair(pub, priv);
      const msg = Buffer.from("provider-compat-ecdsa");
      const sig = await privateKey.sign(msg, "SHA-256");
      await publicKey.verify(msg, sig, "SHA-256");
      await privateKey.destroy();
      await publicKey.destroy();
      report.checks.push({ name: "ecdsa-p256-sha256", status: "pass", detail: `Generated P-256 key and signed/verified (${sig.length}B)` });
    } catch (err) {
      report.checks.push({ name: "ecdsa-p256-sha256", status: classifyError(err), detail: String(err), rv: rvHex(err) });
    }
  }

  // 3. ML-DSA-65 (PKCS #11 v3.2)
  if (!mechSet.has(ck.CKM_ML_DSA_KEY_PAIR_GEN) || !mechSet.has(ck.CKM_ML_DSA)) {
    report.checks.push({ name: "ml-dsa-65", status: "unsupported", detail: "PKCS #11 v3.2 ML-DSA mechanism not advertised by token" });
  } else {
    try {
      const pub = new ObjectProperties();
      pub.addBool(AttributeType.Token, false);
      pub.addNumeric(AttributeType.ParameterSet, MlDsaParameterSet.MlDsa65);
      const priv = new ObjectProperties();
      priv.addBool(AttributeType.Token, false);
      priv.addBool(AttributeType.Sensitive, true);
      priv.addBool(AttributeType.Extractable, false);
      const { publicKey, privateKey } = await new MLDSA(session).generateKeyPair(pub, priv);
      const msg = Buffer.from("provider-compat-mldsa65");
      const sig = await privateKey.sign(msg, "Pure");
      await publicKey.verify(msg, sig, "Pure");
      const spkiLen = publicKey.publicKeyDer.length;
      await privateKey.destroy();
      await publicKey.destroy();
      report.checks.push({ name: "ml-dsa-65", status: "pass", detail: `Generated ML-DSA-65 (SPKI=${spkiLen}B) and signed/verified (${sig.length}B)` });
    } catch (err) {
      report.checks.push({ name: "ml-dsa-65", status: classifyError(err), detail: String(err), rv: rvHex(err) });
    }
  }

  // 4. SLH-DSA-SHA2-128s (PKCS #11 v3.2)
  if (!mechSet.has(ck.CKM_SLH_DSA_KEY_PAIR_GEN) || !mechSet.has(ck.CKM_SLH_DSA)) {
    report.checks.push({ name: "slh-dsa-sha2-128s", status: "unsupported", detail: "PKCS #11 v3.2 SLH-DSA mechanism not advertised by token" });
  } else {
    try {
      const pub = new ObjectProperties();
      pub.addBool(AttributeType.Token, false);
      pub.addNumeric(AttributeType.ParameterSet, SlhDsaParameterSet.Sha2_128s);
      const priv = new ObjectProperties();
      priv.addBool(AttributeType.Token, false);
      const { publicKey, privateKey } = await new SLHDSA(session).generateKeyPair(pub, priv);
      const msg = Buffer.from("provider-compat-slhdsa");
      const sig = await privateKey.sign(msg, "Pure");
      await publicKey.verify(msg, sig, "Pure");
      await privateKey.destroy();
      await publicKey.destroy();
      report.checks.push({ name: "slh-dsa-sha2-128s", status: "pass", detail: `Generated SLH-DSA-SHA2-128s and signed/verified (${sig.length}B)` });
    } catch (err) {
      report.checks.push({ name: "slh-dsa-sha2-128s", status: classifyError(err), detail: String(err), rv: rvHex(err) });
    }
  }

  return report;
}

const result = await runCompat();
console.log(JSON.stringify(result, null, 2));
if (result.checks.some((c) => c.status === "fail")) {
  exit(1);
}
